//! The HTTP edge: application state, the router, and the one middleware chain every request passes, in Java's
//! order (access record and WAF outermost, then org, canonical host, rate limits, API auth, current user, CSRF,
//! authentication, enrolment gate, admin access). Also what handlers are written with: typed extractors,
//! cookies, error pages, htmx helpers, fresh-auth checks. Handlers live in the sibling files.

pub mod admin;
pub mod api;
mod api_scim;
mod assets;
pub mod avatars;
pub mod auth;
pub mod banner;
pub mod connections;
pub mod delegation;
mod deletion_lock;
pub mod home;
pub mod internal;
pub mod stats;
pub mod journey_views;
pub mod journeys;
pub mod license_lock;
pub mod oidc;
pub mod page;
pub mod profile;
pub mod protocol;
mod rate_limits;
mod resume;
pub mod saml;
pub mod seats;
pub mod second_factor;
#[cfg(test)]
mod slice_tests;
pub mod vault;
pub mod waf;

use std::net::SocketAddr;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result};
use askama::Template;
use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{
    ConnectInfo, FromRequest, FromRequestParts, MatchedPath, Multipart, OptionalFromRequestParts, Request, State,
};
use axum::http::header::{self, HeaderMap, HeaderValue};
use axum::http::request::Parts;
use axum::http::{Method, StatusCode, Version};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use serde::Serialize;
use tracing::Instrument as _;

use crate::config::{Config, LANDING_HOST};
use crate::crypto::{self, Csrf, Keys, Marker, Mek};
use crate::domain::accounts::{self, RequestMeta, Session};
use crate::mail::Mailer;
use crate::tenancy::{self, BaseUrls, OrgHandle, Tenancy, Ts};
use page::{Branding, ErrorAlert, ErrorPage, HexColor, PageChrome, ThemeBranding};
pub use page::{CurrentUser, Page};
use rate_limits::{ADDRESS_LIMITS, CEILING_LIMITS, IDENTIFIER_LIMITED, PERSON_LIMITS, spec_for};
pub use rate_limits::{RateLimits, identifier_bucket};
use waf::Waf;

// ---- application state ------------------------------------------------------------------------------------------

pub struct App {
    pub cfg: Config,
    pub tenancy: Tenancy,
    pub csrf: Csrf,
    /// Signs reauthentication and form stamps and the delegation choice; drawn at boot.
    pub marker: Marker,
    pub limits: RateLimits,
    pub mail: Mailer,
    /// In-process TLS (qa, prod); none in local development.
    pub tls: Option<Arc<crate::tls::Tls>>,
    pub nodes: crate::node::Nodes,
    /// Java NodeSecret: `IDP_CSRF_SECRET`, or the one drawn for this run. Keys derived from it are bound to the node.
    pub node_secret: String,
    /// API calls waiting to be written to their grant's usage list (api.rs flushes them).
    pub api_usage: Arc<crate::oidc::UsageBuffer>,
    /// The one SCIM client of the web side: connection reuse and the DNS pins are shared by every request.
    pub sp_client: crate::scim::SpClient,
    pub license: Option<Arc<crate::license::Gate>>,
    pub agreements: Option<crate::agreements::Current>,
    waf: Waf,
    clock_offset_ms: AtomicI64,
}

pub type AppState = Arc<App>;

fn current_agreements(cfg: &Config) -> Result<Option<crate::agreements::Current>> {
    if cfg.require_terms {
        let origin = cfg
            .signup_origin
            .as_deref()
            .context("IDP_REQUIRE_TERMS=true needs IDP_SIGNUP_ORIGIN")?;
        return crate::agreements::Current::new(origin).map(Some);
    }
    Ok(None)
}

fn rate_limits_of(cfg: &Config) -> Result<RateLimits> {
    let limits = RateLimits::new(&cfg.org_rate_limits)?;
    if limits.overrides().is_empty() {
        return Ok(limits);
    }
    let listed: Vec<String> = limits
        .overrides()
        .iter()
        .map(|limit| format!("{} {}={}/{}s", limit.slug, limit.spec, limit.capacity, limit.period.as_secs()))
        .collect();
    tracing::info!("per-organization rate limits: {}", listed.join(", "));
    Ok(limits)
}

impl App {
    /// Loads the MEK, opens the data directory and the node database. Any failure fails the boot.
    pub fn start(cfg: Config, mail: Mailer) -> Result<AppState> {
        let mek = Mek::load(&cfg.mek, &cfg.data_dir.join("mek-fingerprint"))?;
        let secret = cfg.csrf_secret.clone().unwrap_or_else(|| {
            tracing::warn!("IDP_CSRF_SECRET is not set - generating a random one for this run; every restart invalidates open forms");
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, crypto::random_bytes::<32>())
        });
        let settings = tenancy::Settings {
            data_dir: cfg.data_dir.clone(),
            // The region comes from the peers file when paas provides one; a broken file fails the boot.
            urls: BaseUrls::new(&cfg.base_url, &crate::node::current(&cfg.node)?.region)?,
            regions: crate::node::regions(&cfg.node),
            cache_max: cfg.org_cache_max,
            idle: cfg.org_idle,
        };
        let tenancy = Tenancy::open(settings, Arc::new(Keys::new(mek)))?;
        let (tls, nodes) = crate::node::boot(&cfg, &tenancy)?;
        let app = Arc::new(App {
            tls,
            nodes,
            node_secret: secret.clone(),
            api_usage: Arc::default(),
            sp_client: crate::scim::SpClient::new()?.with_loopback(match cfg.dev {
                true => crate::url_guard::Loopback::AllowForDevelopment,
                false => crate::url_guard::Loopback::Reject,
            }),
            csrf: Csrf::new(&secret),
            license: cfg.variant().map(|variant| {
                let payments = Box::new(crate::billing::payments::DetailsArePayment);
                Arc::new(crate::license::Gate::new(variant, cfg.license_keys.clone(), payments))
            }),
            agreements: current_agreements(&cfg)?,
            marker: Marker::random(),
            limits: rate_limits_of(&cfg)?,
            waf: Waf::enforcing(),
            mail,
            tenancy,
            cfg,
            clock_offset_ms: AtomicI64::new(0),
        });
        oidc::register(&app);
        crate::delegation::register(&app);
        Ok(app)
    }

    /// The current time. Everything that stores or compares time asks here, so tests can move the clock.
    pub fn now(&self) -> Ts {
        let offset = self.clock_offset_ms.load(Ordering::Relaxed);
        let now = Ts::now();
        if offset >= 0 {
            now.plus(Duration::from_millis(offset as u64))
        } else {
            now.minus(Duration::from_millis(offset.unsigned_abs()))
        }
    }

    /// Makes `now()` return `to` at this moment and keep ticking from there; the past is allowed (tests: a replay of
    /// a recorded session).
    pub fn set_clock(&self, to: Ts) {
        let offset = to.epoch_milli() - Ts::now().epoch_milli();
        self.clock_offset_ms.store(offset, Ordering::Relaxed);
    }

    /// Moves the clock forward (tests: session expiry, fresh-auth windows).
    pub fn advance_clock(&self, by: Duration) {
        self.clock_offset_ms.fetch_add(by.as_millis() as i64, Ordering::Relaxed);
    }
}

/// Every route of the application, without the chain.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/ready", get(ready))
        .merge(auth::routes())
        .merge(resume::routes())
        .merge(journeys::routes())
        .merge(home::routes())
        .merge(delegation::routes())
        .merge(profile::routes())
        .merge(avatars::routes())
        .merge(second_factor::routes())
        .merge(protocol::routes())
        .merge(saml::routes())
        .merge(oidc::routes())
        .merge(api::routes())
        .merge(stats::routes())
        .merge(api_scim::routes())
        .merge(vault::routes())
        .merge(internal::routes())
        .merge(admin::routes())
}

/// Puts routes behind the chain and the static-file fallback. Tests use it to exercise the chain with
/// routes of their own.
pub fn with_chain(app: AppState, routes: Router<AppState>) -> Router {
    routes
        .fallback(fallback)
        .layer(middleware::from_fn_with_state(app.clone(), chain))
        .layer(middleware::from_fn_with_state(app.clone(), license_lock::lock))
        .layer(middleware::from_fn_with_state(app.clone(), deletion_lock::lock))
        .layer(middleware::from_fn_with_state(app.clone(), edge))
        .with_state(app)
}

pub fn router(app: AppState) -> Router {
    with_chain(app, routes())
}

/// Serves until `shutdown` resolves, then lets requests in flight finish.
pub async fn serve(
    app: AppState,
    listener: tokio::net::TcpListener,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<()> {
    serve_router(app.clone(), router(app), listener, shutdown).await
}

pub async fn serve_router(
    app: AppState,
    router: Router,
    listener: tokio::net::TcpListener,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<()> {
    let flushing = tokio::spawn(api::flush_usage_forever(app.clone()));
    let sweeping = tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(60)).await;
            app.tenancy.sweep();
        }
    });
    let service = router.into_make_service_with_connect_info::<SocketAddr>();
    let handle = axum_server::Handle::new();
    let stopping = handle.clone();
    tokio::spawn(async move {
        shutdown.await;
        stopping.graceful_shutdown(None);
    });
    let listener = listener.into_std().context("HTTP listener cannot be handed over")?;
    // axum::serve has no way to set a timeout on a connection; axum-server hands out hyper's builder.
    let mut server = axum_server::from_tcp(listener)
        .context("HTTP listener cannot be adopted")?
        .map(connections::Prompt);
    connections::bound(server.http_builder());
    let served = server.handle(handle).serve(service).await.context("HTTP server failed");
    sweeping.abort();
    flushing.abort();
    served
}

/// Deploy gate (Java ReadyController): healthy while the node certificate is loaded or its first issuance is
/// still in flight; unhealthy once issuance has failed. Without TLS there is nothing to wait for.
fn is_blank(text: &str) -> bool {
    text.trim().is_empty()
}

async fn ready(State(app): State<AppState>) -> Response {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Body {
        ready: bool,
        node_certificate: bool,
        issuing: bool,
        #[serde(skip_serializing_if = "is_blank")]
        error: String,
    }
    let Some(tls) = &app.tls else {
        return axum::Json(serde_json::json!({ "ready": true })).into_response();
    };
    let readiness = tls.readiness();
    let ready = readiness.certificate_loaded || readiness.issuing;
    let status = if ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    let body = Body {
        ready,
        node_certificate: readiness.certificate_loaded,
        issuing: readiness.issuing,
        error: readiness.last_error,
    };
    (status, axum::Json(body)).into_response()
}

async fn fallback(method: Method, uri: axum::http::Uri, headers: HeaderMap) -> Response {
    if (method == Method::GET || method == Method::HEAD)
        && let Some(asset) = assets::respond(uri.path(), &headers, method == Method::HEAD)
    {
        return asset;
    }
    Error::status(StatusCode::NOT_FOUND).into_response()
}

// ---- cookies ----------------------------------------------------------------------------------------------------

pub const CSRF_COOKIE: &str = "idp_csrf";
pub const CSRF_FIELD: &str = "csrf";
pub const CSRF_HEADER: &str = "x-csrf-token";
const CSRF_MAX_AGE: u64 = 60 * 60 * 48;
const THEME_COOKIE: &str = "idp_theme_marker";

/// The fixed half of a `Set-Cookie`: everything that does not change between writing and clearing.
pub struct CookieSpec {
    pub name: &'static str,
    pub path: &'static str,
    pub same_site: &'static str,
}

pub const SESSION_COOKIE: CookieSpec = CookieSpec {
    name: "idp_session",
    path: "/",
    same_site: "Lax",
};
/// The pending second step; never coexists with a session cookie.
pub const PENDING_FACTOR_COOKIE: CookieSpec = CookieSpec {
    name: "idp_mfa",
    path: "/login",
    same_site: "Strict",
};
pub const PENDING_FACTOR_MAX_AGE: u64 = 6 * 60;

impl CookieSpec {
    fn header(&self, value: &str, max_age: u64, app: &App) -> String {
        let secure = if app.cfg.cookies_secure { "; Secure" } else { "" };
        format!(
            "{}={value}; Path={}; HttpOnly; SameSite={}; Max-Age={max_age}{secure}",
            self.name, self.path, self.same_site
        )
    }

    pub fn set(&self, value: &str, max_age: u64, app: &App) -> String {
        self.header(value, max_age, app)
    }

    pub fn cleared(&self, app: &App) -> String {
        self.header("", 0, app)
    }

    /// The value when exactly one cookie of this name arrived. Organizations are siblings under a shared parent
    /// domain, so one can set a second cookie of the same name; taking the first would let it choose.
    pub fn read_single(&self, headers: &HeaderMap) -> Option<String> {
        single_cookie(headers, self.name)
    }
}

/// The value when exactly one non-empty cookie of that name arrived; two of a name read as none.
fn single_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    let mut found = cookies(headers)
        .filter(|(cookie, _)| *cookie == name)
        .map(|(_, value)| value);
    let only = found.next()?;
    if found.next().is_some() || only.is_empty() {
        return None;
    }
    Some(only.to_string())
}

/// Every `name=value` pair of the request's Cookie headers, in arrival order.
pub fn cookies(headers: &HeaderMap) -> impl Iterator<Item = (&str, &str)> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|line| line.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .map(|(name, value)| (name.trim(), value.trim().trim_matches('"')))
}

/// The first cookie of that name, as the servlet API hands it out. Not for a cookie that authenticates or
/// authorizes anything: those are read with [`CookieSpec::read_single`].
pub fn first_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    cookies(headers)
        .find(|(cookie, _)| *cookie == name)
        .map(|(_, value)| value.to_string())
}

fn csrf_cookie(token: &str, app: &App) -> String {
    let expires = app
        .now()
        .plus(Duration::from_secs(CSRF_MAX_AGE))
        .timestamp()
        .strftime("%a, %d %b %Y %H:%M:%S GMT");
    let secure = if app.cfg.cookies_secure { "; Secure" } else { "" };
    format!("{CSRF_COOKIE}={token}; Max-Age={CSRF_MAX_AGE}; Expires={expires}; Path=/{secure}; SameSite=Lax")
}

// ---- small response helpers -------------------------------------------------------------------------------------

/// 302 to a path of this origin; the chain turns the Location absolute, as the servlet container did.
pub fn redirect(location: &str) -> Response {
    (StatusCode::FOUND, [(header::LOCATION, location)]).into_response()
}

/// Marks a response whose relative `Location` must stay as written (Spring's `ResponseEntity.location(URI)`,
/// unlike `sendRedirect`, does not make it absolute).
#[derive(Clone)]
struct RelativeLocation;

/// 302 whose `Location` stays relative, as Java's `ResponseEntity` redirects answer.
pub fn relative_redirect(location: &str) -> Response {
    let mut response = redirect(location);
    response.extensions_mut().insert(RelativeLocation);
    response
}

/// htmx cannot follow a 302 into a full page load; it navigates on `HX-Redirect`.
pub fn hx_redirect(location: &str) -> Response {
    ([("hx-redirect", location)], Html(String::new())).into_response()
}

/// A rendered page or fragment with Java's content type.
pub struct Html(pub String);

impl IntoResponse for Html {
    fn into_response(self) -> Response {
        ([(header::CONTENT_TYPE, "text/html;charset=UTF-8")], self.0).into_response()
    }
}

pub fn render(template: &impl Template) -> Result<Response, Error> {
    Ok(Html(template.render().context("rendering a template")?).into_response())
}

/// Headers for responses that carry secrets or tokens (Java NoLeakHeaders).
pub fn no_leak(mut response: Response) -> Response {
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    headers.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    response
}

/// Spring's `UriUtils.encodeQueryParam`: keeps unreserved characters, sub-delimiters other than `=` and `&`,
/// and `: @ / ?`; escapes the rest as UTF-8.
pub fn encode_query_param(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~!$'()*+,;:@/?".contains(&byte) {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

pub fn with_next(path: &str, safe_next: Option<&str>) -> String {
    match safe_next {
        Some(next) => format!("{path}?next={}", encode_query_param(next)),
        None => path.to_string(),
    }
}

/// A `next` parameter that is safe to redirect to: a path of this origin, nothing else. Mirrors Java's
/// `LoginController.sanitizeNext`, including what `java.net.URI` refuses to parse.
pub fn sanitize_next(next: Option<&str>) -> Option<String> {
    const MAX_NEXT_LENGTH: usize = 6 * 1024;
    let next = next?;
    let plain = next
        .chars()
        .all(|c| c > ' ' && c != '\u{7f}' && !"\"<>\\^`{|}[]".contains(c));
    let escapes_ok = next
        .split('%')
        .skip(1)
        .all(|rest| rest.len() >= 2 && rest.as_bytes()[..2].iter().all(u8::is_ascii_hexdigit));
    let local = next.starts_with('/') && !next.starts_with("//");
    let sized = next.encode_utf16().count() <= MAX_NEXT_LENGTH;
    (plain && escapes_ok && local && sized && next.matches('#').count() <= 1).then(|| next.to_string())
}

/// `HX-Trigger` values that make toast.js show a toast (Java AdminToast). Text is escaped to ASCII JSON.
pub mod toast {
    fn escape(text: &str) -> String {
        let mut out = String::with_capacity(text.len());
        for unit in text.encode_utf16() {
            match unit {
                0x5c => out.push_str("\\\\"),
                0x22 => out.push_str("\\\""),
                0x0a | 0x0d => out.push(' '),
                0x20..=0x7e => out.push(unit as u8 as char),
                other => out.push_str(&format!("\\u{other:04x}")),
            }
        }
        out
    }

    fn fields(level: &str, title: &str, body: &str) -> String {
        format!(
            "{{\"showToast\":{{\"level\":\"{level}\",\"title\":\"{}\",\"body\":\"{}\"",
            escape(title),
            escape(body)
        )
    }

    pub fn info(title: &str, body: &str) -> String {
        fields("info", title, body) + "}}"
    }

    pub fn error(title: &str, body: &str) -> String {
        fields("error", title, body) + "}}"
    }

    /// A toast plus events other parts of the page listen for, e.g. `["usersChanged"]`.
    pub fn with_events(toast: String, events: &[&str]) -> String {
        let mut out = toast[..toast.len() - 1].to_string();
        for event in events {
            out.push_str(&format!(",\"{event}\":true"));
        }
        out + "}"
    }

    /// A toast with a button that posts `values` to `post` and swaps `target` (undo and the like).
    pub fn info_with_action(
        title: &str,
        body: &str,
        label: &str,
        post: &str,
        target: &str,
        values: &[(&str, &str)],
    ) -> String {
        let values: Vec<String> = values
            .iter()
            .map(|(key, value)| format!("\"{}\":\"{}\"", escape(key), escape(value)))
            .collect();
        format!(
            "{},\"action\":{{\"label\":\"{}\",\"post\":\"{}\",\"target\":\"{}\",\"values\":{{{}}}}}}}}}",
            fields("info", title, body),
            escape(label),
            escape(post),
            escape(target),
            values.join(",")
        )
    }
}

// ---- errors -----------------------------------------------------------------------------------------------------

/// What a handler returns instead of a page. The chain renders it, because only the chain knows whether the
/// caller is htmx, a browser or a program, and who is signed in.
#[derive(Debug)]
pub enum Error {
    /// The error page (or htmx alert, or JSON) for a status; the message replaces the default detail.
    Status(StatusCode, Option<String>),
    /// An admin action the service refused: a toast for htmx, the error page with the message otherwise.
    Rejected(StatusCode, String),
    /// No session: 401 with the sign-in prompt that comes back to this path.
    LoginRequired(String),
    /// The sign-in is older than five minutes: through `/login?reauth=1&next=...` first.
    Reauth(String),
    Internal(anyhow::Error),
}

impl Error {
    pub fn status(status: StatusCode) -> Error {
        Error::Status(status, None)
    }

    pub fn not_found() -> Error {
        Error::status(StatusCode::NOT_FOUND)
    }
}

impl From<anyhow::Error> for Error {
    fn from(error: anyhow::Error) -> Error {
        Error::Internal(error)
    }
}

#[derive(Clone, Debug)]
enum Failure {
    Status(StatusCode, Option<String>),
    Rejected(StatusCode, String),
    LoginRequired(String),
    Reauth(String),
}

impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let failure = match self {
            Error::Status(status, message) => Failure::Status(status, message),
            Error::Rejected(status, message) => Failure::Rejected(status, message),
            Error::LoginRequired(next) => Failure::LoginRequired(next),
            Error::Reauth(return_to) => Failure::Reauth(return_to),
            Error::Internal(error) => {
                tracing::error!("request failed: {error:#}");
                Failure::Status(StatusCode::INTERNAL_SERVER_ERROR, None)
            }
        };
        let status = match &failure {
            Failure::Status(status, _) | Failure::Rejected(status, _) => *status,
            Failure::LoginRequired(_) => StatusCode::UNAUTHORIZED,
            Failure::Reauth(_) => StatusCode::FOUND,
        };
        let mut response = status.into_response();
        response.extensions_mut().insert(failure);
        response
    }
}

/// Who is asking, as far as error rendering cares.
struct Caller {
    htmx: bool,
    wants_html: bool,
    path: String,
    /// The local page the request was sent from (htmx's HX-Current-URL, else the Referer).
    current: Option<String>,
}

async fn render_failure(app: &App, visit: &Visit, caller: &Caller, failure: Failure) -> Response {
    match failure {
        Failure::Status(status, message) => error_page(app, visit, caller, status, message).await,
        Failure::Rejected(status, message) if caller.htmx => {
            let trigger = toast::error("Action failed", &message);
            (status, [("hx-reswap", "none".to_string()), ("hx-trigger", trigger)]).into_response()
        }
        Failure::Rejected(status, message) => error_page(app, visit, caller, status, Some(message)).await,
        Failure::LoginRequired(next) => {
            let view = auth::LoginRequired {
                page: visit.page(app).await,
                next,
            };
            with_status(StatusCode::UNAUTHORIZED, render(&view))
        }
        Failure::Reauth(return_to) => reauth(app, visit, caller, return_to),
    }
}

/// Through the sign-in form and back. A form post is kept and sent again after it (`/login/resume`); anything
/// else returns to `return_to`.
fn reauth(app: &App, visit: &Visit, caller: &Caller, return_to: String) -> Response {
    let (kept, next) = match resume::keep(app, (visit, caller), &return_to) {
        Some((cookie, next)) => (Some(cookie), next),
        None => (None, return_to),
    };
    let url = format!("/login?{}=1&next={}", auth::REAUTH_PARAM, encode_query_param(&next));
    let mut response = if caller.htmx {
        ([("hx-redirect", url)], ()).into_response()
    } else {
        redirect(&url)
    };
    if let Some(cookie) = kept.and_then(|cookie| HeaderValue::from_str(&cookie).ok()) {
        response.headers_mut().append(header::SET_COOKIE, cookie);
    }
    response
}

fn with_status(status: StatusCode, rendered: Result<Response, Error>) -> Response {
    match rendered {
        Ok(mut response) => {
            *response.status_mut() = status;
            response
        }
        Err(error) => {
            tracing::error!("error page could not be rendered: {error:?}");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// The error page for browsers, an alert for htmx (which must not swap it into a table), JSON for programs.
async fn error_page(
    app: &App,
    visit: &Visit,
    caller: &Caller,
    status: StatusCode,
    message: Option<String>,
) -> Response {
    if !caller.wants_html {
        let body = serde_json::json!({
            "timestamp": app.now().epoch_milli(),
            "status": status.as_u16(),
            "error": status.canonical_reason().unwrap_or_default(),
            "path": caller.path,
        });
        return (status, axum::Json(body)).into_response();
    }
    if caller.htmx {
        let mut response = with_status(
            status,
            render(&ErrorAlert {
                status: Some(status.as_u16()),
            }),
        );
        if ["/admin", "/profile"]
            .iter()
            .any(|prefix| caller.path == *prefix || caller.path.starts_with(&format!("{prefix}/")))
        {
            response
                .headers_mut()
                .insert("hx-reswap", HeaderValue::from_static("none"));
        }
        return response;
    }
    with_status(
        status,
        render(&ErrorPage {
            status: Some(status.as_u16()),
            message,
            page: visit.page(app).await,
        }),
    )
}

// ---- access records ---------------------------------------------------------------------------------------------

const RAY_ID_HEADER: &str = "ray-id";
const RAY_ID_MAX: usize = 64;
pub fn is_asset_path(path: &str) -> bool {
    let lower = path.to_lowercase();
    ASSET_SUFFIXES.iter().any(|suffix| lower.ends_with(suffix))
}

const ASSET_SUFFIXES: &[&str] = &[
    ".css", ".js", ".mjs", ".map", ".ico", ".png", ".svg", ".jpg", ".jpeg", ".gif", ".webp", ".woff", ".woff2", ".ttf",
];

/// Stable lowercase letters for an address, as the Caddy ray-id module computes them: FNV-1a over the address,
/// then base 26 with a mix between letters. One client reads the same at the edge and here.
fn ip_hash(address: &str, length: usize) -> String {
    let mut hash: u64 = 0xcbf29ce484222325;
    for byte in address.bytes() {
        hash = (hash ^ byte as u64).wrapping_mul(0x100000001b3);
    }
    let mut out = String::with_capacity(length);
    for _ in 0..length {
        out.push((b'a' + (hash % 26) as u8) as char);
        // Golden ratio, as in the Go original: it keeps letters past the eighth from collapsing to 'a'.
        hash = (hash / 26) ^ 0x9e3779b97f4a7c15;
    }
    out
}

/// An inbound id is kept when it is a plain identifier, so a trace that started upstream stays one trace;
/// anything else is discarded, because the field is searchable fleet-wide.
fn ray_id(app: &App, inbound: Option<&str>, client_ip: &str) -> String {
    let plain = |id: &&str| {
        !id.is_empty()
            && id.len() <= RAY_ID_MAX
            && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    };
    if let Some(id) = inbound.filter(plain) {
        return id.to_string();
    }
    let shape = &app.cfg.ray_id;
    format!(
        "{}{}-{}",
        shape.prefix,
        ip_hash(client_ip, shape.hash_length),
        crypto::nano_id(shape.random_length)
    )
}

#[derive(Serialize)]
struct AccessRequest {
    method: String,
    uri: String,
    host: String,
    proto: &'static str,
    client_ip: String,
}

/// One finished request in the paas `type: http` convention. Never the query string, and only three headers.
#[derive(Serialize)]
struct AccessRecord {
    time: String,
    level: &'static str,
    r#type: &'static str,
    target_app: String,
    request: AccessRequest,
    status: u16,
    duration_ms: f64,
    ray_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    user_agent: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    referer: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    content_type: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    org: String,
    #[serde(skip_serializing_if = "is_zero")]
    user_id: i64,
}

fn is_zero(value: &i64) -> bool {
    *value == 0
}

/// Header values arrive attacker-sized; a record is budgeted at roughly 300 bytes.
fn bounded(value: &str, max: usize) -> String {
    value.chars().take(max).collect()
}

fn header_text(headers: &HeaderMap, name: impl header::AsHeaderName) -> String {
    bounded(
        headers
            .get(name)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default(),
        256,
    )
}

/// What the inner chain learned about the request, for the access record written after it.
#[derive(Default)]
struct Seen {
    org: OnceLock<String>,
    user_id: AtomicI64,
}

/// Facts fixed at the edge, available to every handler.
#[derive(Clone)]
pub struct Edge {
    /// The caller's address: the socket's, or `X-Forwarded-For` behind a trusted proxy. Rate limits and the
    /// access record use this one.
    pub client_ip: String,
    /// The socket address, never a forwarded one. Security events and session activity record this one.
    pub remote_addr: String,
    seen: Arc<Seen>,
}

fn request_host(request: &Request) -> String {
    let header = request
        .headers()
        .get(header::HOST)
        .and_then(|value| value.to_str().ok());
    // Over HTTP/2 the host travels as :authority, which lands in the URI.
    header
        .or_else(|| request.uri().authority().map(|authority| authority.as_str()))
        .unwrap_or_default()
        .to_string()
}

fn proto(version: Version) -> &'static str {
    match version {
        Version::HTTP_10 => "HTTP/1.0",
        Version::HTTP_2 => "HTTP/2.0",
        Version::HTTP_3 => "HTTP/3.0",
        _ => "HTTP/1.1",
    }
}

/// Outermost: mints the ray id, refuses what the WAF refuses, and writes one access record per request with
/// the status the client got. `/ready` and static assets are not recorded: probes would be most of the rate.
async fn edge(State(app): State<AppState>, mut request: Request, next: Next) -> Response {
    let remote_addr = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|info| info.0.ip().to_string())
        .unwrap_or_default();
    let forwarded = request
        .headers()
        .get("x-forwarded-for")
        .and_then(|value| value.to_str().ok())
        .and_then(|list| list.split(',').next())
        .map(str::trim)
        .filter(|first| !first.is_empty());
    let client_ip = match forwarded {
        Some(first) if app.cfg.trust_proxy => first.to_string(),
        _ => remote_addr.clone(),
    };
    let seen = Arc::new(Seen::default());
    request.extensions_mut().insert(Edge {
        client_ip: client_ip.clone(),
        remote_addr,
        seen: seen.clone(),
    });
    let refused = app
        .waf
        .refused_pattern(request.method(), request.uri(), request.headers());
    let path = request.uri().path().to_string();
    let lower = path.to_lowercase();
    if path == "/ready" || ASSET_SUFFIXES.iter().any(|suffix| lower.ends_with(suffix)) {
        return match refused {
            Some(pattern) => Waf::refusal_response(&pattern).into_response(),
            None => next.run(request).await,
        };
    }
    let (started, time) = (Instant::now(), app.now());
    let ray = ray_id(
        &app,
        request
            .headers()
            .get(RAY_ID_HEADER)
            .and_then(|value| value.to_str().ok()),
        &client_ip,
    );
    let mut record = AccessRecord {
        time: time.to_java_string(),
        level: "info",
        r#type: "http",
        target_app: if app.cfg.node.app.is_empty() {
            "idp".into()
        } else {
            app.cfg.node.app.clone()
        },
        request: AccessRequest {
            method: bounded(request.method().as_str(), 256),
            uri: bounded(&path, 512),
            host: bounded(&tenancy::host_only(&request_host(&request)), 256),
            proto: proto(request.version()),
            client_ip: bounded(&client_ip, 256),
        },
        status: 0,
        duration_ms: 0.0,
        ray_id: ray.clone(),
        user_agent: header_text(request.headers(), header::USER_AGENT),
        referer: header_text(request.headers(), header::REFERER),
        content_type: header_text(request.headers(), header::CONTENT_TYPE),
        org: String::new(),
        user_id: 0,
    };
    let mut response = match refused {
        Some(pattern) => Waf::refusal_response(&pattern).into_response(),
        None => {
            let served = next
                .run(request)
                .instrument(tracing::info_span!("request", ray_id = %ray));
            tenancy::with_ray_id(ray.clone(), served).await
        }
    };
    if let Ok(value) = HeaderValue::from_str(&ray) {
        response.headers_mut().insert(RAY_ID_HEADER, value);
    }
    record.status = response.status().as_u16();
    record.duration_ms = (started.elapsed().as_secs_f64() * 10_000.0).round() / 10.0;
    record.org = bounded(seen.org.get().map(String::as_str).unwrap_or_default(), 256);
    record.user_id = seen.user_id.load(Ordering::Relaxed);
    write_access_record(&record);
    response
}

/// Straight to stdout, one JSON object per line: the record must not be nested inside a log envelope.
fn write_access_record(record: &AccessRecord) {
    use std::io::Write as _;
    if let Ok(line) = serde_json::to_string(record) {
        let _ = writeln!(std::io::stdout().lock(), "{line}");
    }
}

// ---- the chain --------------------------------------------------------------------------------------------------

pub use crate::tls::OverTls;

/// What the chain established about a request; handlers read it through the extractors below.
#[derive(Clone, Default)]
struct Visit {
    org: Option<Arc<OrgHandle>>,
    session: Option<Arc<Session>>,
    csrf: String,
    theme: String,
    is_admin: bool,
    /// A form post, kept so a stale sign-in can finish it after signing in again.
    posted: Option<Arc<resume::Posted>>,
}

impl Visit {
    /// The shared page context: CSRF token, who is signed in, theme and the org's branding.
    async fn page(&self, app: &App) -> Page {
        Page {
            csrf_token: self.csrf.clone(),
            current_user: self.session.as_ref().map(|session| current_user(&session.user)),
            current_theme: if self.theme.is_empty() {
                "auto".into()
            } else {
                self.theme.clone()
            },
            chrome: PageChrome {
                branding: branding_of(self.org.as_ref()).await,
                env_prefix: app.cfg.env_prefix.clone(),
                banner: banner_of(app, self).await,
                signup_closed: journeys::signup_closed(app),
                license_nav: app.license.is_some(),
                selfhost: app.cfg.selfhost,
                analytics_url: app
                    .cfg
                    .analytics_url
                    .clone()
                    .filter(|_| self.org.is_none() && self.session.is_none()),
            },
            newsletter_link: app.cfg.newsletter.is_some(),
            ..Page::default()
        }
    }
}

async fn banner_of(app: &App, visit: &Visit) -> Option<banner::Banner> {
    let (org, user_id) = (visit.org.as_ref()?, visit.session.as_ref()?.user.id);
    if let Some(license) = license_banner(app, org, user_id, visit.is_admin).await {
        return Some(license);
    }
    terms_banner(app, org, user_id).await
}

async fn license_banner(app: &App, org: &Arc<OrgHandle>, user_id: i64, is_admin: bool) -> Option<banner::Banner> {
    let gate = app.license.as_ref()?;
    let slug = org.slug();
    let state = gate.state(app, slug).await.ok()?;
    let row = gate.row(app, slug).await.ok()?;
    let is_admin = is_admin || org.read(move |db| accounts::has_admin_access(db, user_id)).await.ok()?;
    let viewer = banner::Viewer {
        signed_in: true,
        is_admin,
    };
    banner::banner(gate.variant(), &state, &row, viewer, app.now())
}

async fn terms_banner(app: &App, org: &Arc<OrgHandle>, user_id: i64) -> Option<banner::Banner> {
    let current = app.agreements.as_ref()?;
    let slug = org.slug().to_string();
    let rows = app
        .tenancy
        .node()
        .read(move |db| crate::agreements::live(db, &slug))
        .await
        .ok()?;
    let is_owner = || org.read(move |db| crate::domain::groups::is_owner(db, user_id));
    let is_deleting = || crate::privacy::org_deletion::pending(app, org.slug());
    if crate::agreements::awaits_final_versions(&rows)
        && is_owner().await.ok()?
        && is_deleting().await.ok()?.is_none()
        && current.asks_owner(&rows).await
    {
        return Some(banner::Banner::terms_to_accept());
    }
    None
}

pub(crate) fn current_user(user: &accounts::User) -> CurrentUser {
    let email = match &user.email {
        None => page::EmailStatus::None,
        Some((canonical, original)) => {
            let email = page::Email {
                canonical: canonical.clone(),
                original: original.clone(),
            };
            if user.email_verified_at.is_some() {
                page::EmailStatus::Verified(email)
            } else {
                page::EmailStatus::Unverified(email)
            }
        }
    };
    CurrentUser {
        id: user.id,
        login: user.login.clone(),
        email,
        timezone: user.timezone.clone(),
        locale: user.locale.clone(),
    }
}

const BRANDING: &str =
    "SELECT app_name, title_prefix, dark_header_bg, dark_header_fg, light_header_bg, light_header_fg,
    dark_icon IS NOT NULL, light_icon IS NOT NULL, updated_at FROM org_branding WHERE id = 1";

type BrandingRow = (String, String, String, String, String, String, bool, bool, String);

fn branding_from(row: BrandingRow) -> Result<Branding> {
    let colour = |value: &str| {
        HexColor::new(value).map_err(|reason| anyhow::anyhow!("stored branding colour '{value}': {reason}"))
    };
    Ok(Branding {
        app_name: row.0,
        title_prefix: row.1,
        dark: ThemeBranding {
            header_bg: colour(&row.2)?,
            header_fg: colour(&row.3)?,
            has_icon: row.6,
        },
        light: ThemeBranding {
            header_bg: colour(&row.4)?,
            header_fg: colour(&row.5)?,
            has_icon: row.7,
        },
        version: Ts::parse(&row.8)?.epoch_milli(),
    })
}

/// Branding is cosmetic: a failed read must not take the sign-in page down with it.
async fn branding_of(org: Option<&Arc<OrgHandle>>) -> Branding {
    let Some(org) = org else {
        return Branding::default();
    };
    let read = org
        .read(|db| {
            tenancy::one::<BrandingRow>(db, BRANDING, [])?
                .map(branding_from)
                .transpose()
        })
        .await;
    read.unwrap_or_else(|error| {
        tracing::warn!(
            "branding read failed for org {}, rendering defaults: {error:#}",
            org.slug()
        );
        None
    })
    .unwrap_or_default()
}

/// Endpoints a relying party's server calls: no CSRF cookie is checked and none is issued.
const NON_BROWSER_PATHS: &[&str] = &[
    "/oidc/token",
    "/oidc/device_authorization",
    "/oidc/revoke",
    "/oidc/userinfo",
    "/oidc/register",
    "/.well-known/openid-configuration",
    "/oidc/jwks.json",
    "/internal/orgs",
    "/internal/slugs",
    "/internal/stats",
    stats::DAILY_PATH,
];

#[rustfmt::skip]
const PUBLIC_PATHS: &[&str] = &[
    "/", "/login", "/logout", "/register", "/register/challenge", "/register/slug", journeys::SIGNUP_JSON_PATH,
    // Reached with a password accepted but no session yet.
    "/login/verify",
    // "Forgot your password?": whoever is here has no session, only (at most) a mailed link.
    "/login/reset", "/login/reset/confirm", "/login/reset/code", "/login/reset/password", "/login/ask-admin",
    // Lost two-step sign-in: a pending sign-in, then a mailed link bound to this browser.
    "/login/verify/lost", "/login/recover", "/login/recover/begin", "/login/recover/confirm",
    "/verify-email", "/restore-email", "/restore-email/success", "/accept-invite", "/deleted", "/error", "/ready",
    // Icons show on the sign-in page, before there is a session.
    "/branding/icon/dark", "/branding/icon/light",
    // Global-host only; its gate is the explicit dev opt-in.
    "/dev/sites/delete-all",
    // Peer-to-peer over the mesh; the handler checks the socket address against the peers file.
    "/internal/orgs", "/internal/slugs", "/internal/stats",
    stats::DAILY_PATH,
];

/// A primary custom domain leaves the platform host except on the paths an admin needs to fix a broken domain.
fn is_recovery_path(path: &str) -> bool {
    ["/login", "/logout", "/admin/domain", "/ready", "/error"].contains(&path)
        || path.starts_with("/admin/domain/")
        || path.starts_with("/webjars/")
        || (path.rfind('/') == Some(0) && path.contains('.'))
}

fn starts_with_any(path: &str, prefixes: &[&str]) -> bool {
    prefixes.iter().any(|prefix| path.starts_with(prefix))
}

fn is_under(path: &str, root: &str) -> bool {
    path == root || path.strip_prefix(root).is_some_and(|rest| rest.starts_with('/'))
}

/// The form body (urlencoded or multipart) the chain buffers for the CSRF check, unless the route is listed below.
const FORM_LIMIT: usize = 64 * 1024;
/// Routes whose forms are legitimately larger. The larger limit needs a session, but the SAML
/// bindings are open by design and sized for a 64 KiB base64 message after percent-encoding.
#[rustfmt::skip]
const LARGE_FORMS: &[(&str, usize)] = &[
    // An organization backup can be tens of MB; the backup core checks its own 50 MB cap as well.
    ("POST /admin/backup/import", 51 * 1024 * 1024),
    // Pasted text up to 4 MB in UTF-8 plus a file; `oversized_invite` refuses a declared length over 6 MB first.
    ("POST /admin/users/invite", 7 * 1024 * 1024), ("POST /admin/users/invite/entries", 7 * 1024 * 1024),
    ("POST /admin/users/invite/start", 7 * 1024 * 1024),
    // Two icons of at most 128 KiB each; room for the handler to name an oversized one.
    ("POST /admin/branding", 1024 * 1024),
    // A photo of at most 2 MiB; room for the handler to name an oversized one.
    ("POST /profile/photo", 3 * 1024 * 1024), ("POST /admin/users/{id}/photo", 3 * 1024 * 1024),
    // SP metadata of at most 2 MiB, uploaded or pasted.
    ("POST /admin/applications/{id}/metadata/import", 4 * 1024 * 1024),
    ("POST /saml/{appSlug}/sso", 256 * 1024), ("POST /saml/{appSlug}/logout", 256 * 1024),
];

fn form_limit(route: &str, signed_in: bool) -> usize {
    let listed = LARGE_FORMS.iter().find(|(key, _)| *key == route);
    match listed {
        Some((key, limit)) if signed_in || key.starts_with("POST /saml/") => *limit,
        _ => FORM_LIMIT,
    }
}

/// Decodes `a=1&b=x+y%21` pairs (query strings and urlencoded bodies).
pub fn parse_urlencoded(input: &[u8]) -> Vec<(String, String)> {
    fn decode(part: &[u8]) -> String {
        let mut out = Vec::with_capacity(part.len());
        let mut bytes = part.iter().copied();
        while let Some(byte) = bytes.next() {
            match byte {
                b'+' => out.push(b' '),
                b'%' => {
                    let escape: Vec<u8> = bytes.clone().take(2).collect();
                    match std::str::from_utf8(&escape)
                        .ok()
                        .filter(|hex| hex.len() == 2)
                        .and_then(|hex| u8::from_str_radix(hex, 16).ok())
                    {
                        Some(decoded) => {
                            out.push(decoded);
                            bytes.nth(1);
                        }
                        None => out.push(b'%'),
                    }
                }
                other => out.push(other),
            }
        }
        String::from_utf8_lossy(&out).into_owned()
    }
    input
        .split(|byte| *byte == b'&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let mut halves = pair.splitn(2, |byte| *byte == b'=');
            (
                decode(halves.next().unwrap_or_default()),
                decode(halves.next().unwrap_or_default()),
            )
        })
        .collect()
}

const AXUM_MULTIPART_DEFAULT_LIMIT: usize = 2 * 1024 * 1024;

async fn multipart_field(content_type: &HeaderValue, body: Bytes, name: &str) -> Option<String> {
    let head = body.slice(..body.len().min(AXUM_MULTIPART_DEFAULT_LIMIT));
    let request = Request::builder()
        .header(header::CONTENT_TYPE, content_type)
        .body(Body::from(head))
        .ok()?;
    let mut parts = Multipart::from_request(request, &()).await.ok()?;
    while let Ok(Some(field)) = parts.next_field().await {
        if field.name() == Some(name) {
            return field.text().await.ok();
        }
    }
    None
}

/// The request's parameters as the servlet API merged them: query string first, then the form body. Reads a
/// form body into memory (at most `limit` bytes, else 413) and puts it back for the handler.
async fn parameters(request: &mut Request, limit: usize) -> Result<Vec<(String, String)>, StatusCode> {
    let mut found = parse_urlencoded(request.uri().query().unwrap_or_default().as_bytes());
    let Some(content_type) = request.headers().get(header::CONTENT_TYPE).cloned() else {
        return Ok(found);
    };
    let kind = content_type.to_str().unwrap_or_default().to_ascii_lowercase();
    let (urlencoded, multipart) = (
        kind.starts_with("application/x-www-form-urlencoded"),
        kind.starts_with("multipart/form-data"),
    );
    if !urlencoded && !multipart || [Method::GET, Method::HEAD].contains(request.method()) {
        return Ok(found);
    }
    let body = axum::body::to_bytes(std::mem::take(request.body_mut()), limit)
        .await
        .map_err(|_| StatusCode::PAYLOAD_TOO_LARGE)?;
    if urlencoded {
        found.extend(parse_urlencoded(&body));
    } else if let Some(token) = multipart_field(&content_type, body.clone(), CSRF_FIELD).await {
        found.push((CSRF_FIELD.to_string(), token));
    }
    *request.body_mut() = Body::from(body);
    Ok(found)
}

fn page_sent_from(headers: &HeaderMap) -> Option<String> {
    let url = header_text(headers, "hx-current-url");
    let url = if url.is_empty() {
        header_text(headers, header::REFERER)
    } else {
        url
    };
    let after_scheme = url.split_once("://")?.1;
    let path = &after_scheme[after_scheme.find('/')?..];
    sanitize_next(Some(path))
}

/// A url-encoded form post: its path with the query and the body's fields (they follow the query's in
/// `parameters`), without the CSRF token.
fn posted_form(request: &Request, parameters: &[(String, String)]) -> Option<resume::Posted> {
    let urlencoded = header_text(request.headers(), header::CONTENT_TYPE)
        .to_ascii_lowercase()
        .starts_with("application/x-www-form-urlencoded");
    if request.method() != Method::POST || !urlencoded {
        return None;
    }
    let query = request.uri().query().unwrap_or_default();
    let fields = parameters
        .iter()
        .skip(parse_urlencoded(query.as_bytes()).len())
        .filter(|(name, _)| name != CSRF_FIELD)
        .cloned()
        .collect();
    let path = request
        .uri()
        .path_and_query()
        .map_or("/", |path| path.as_str())
        .to_string();
    Some(resume::Posted { path, fields })
}

fn parameter<'a>(parameters: &'a [(String, String)], name: &str) -> Option<&'a str> {
    parameters
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
}

/// Why the chain stopped a request before its handler.
enum Stop {
    /// A bare status with an empty body, as `setStatus` gave.
    Bare(StatusCode),
    Respond(Box<Response>),
    Fail(Failure),
}

impl From<anyhow::Error> for Stop {
    fn from(error: anyhow::Error) -> Stop {
        tracing::error!("request chain failed: {error:#}");
        Stop::Fail(Failure::Status(StatusCode::INTERNAL_SERVER_ERROR, None))
    }
}

/// One request's walk through the chain: what it learned and the cookies it owes the browser.
struct Walk<'a> {
    app: &'a App,
    edge: Edge,
    route: Option<String>,
    path: String,
    visit: Visit,
    set_cookies: Vec<String>,
}

impl Walk<'_> {
    /// Resolves the host to an org and enters it (shared swap guard held until the response is done).
    async fn org_context(&mut self, host: &str) -> Result<(), Stop> {
        let Some(slug) = self.app.tenancy.slug_for_host(host).await? else {
            return Ok(());
        };
        // A reserved or malformed label (www., mail., scanner probes) names no org.
        if !tenancy::slugs::is_valid(&slug) {
            return Err(Stop::Bare(StatusCode::NOT_FOUND));
        }
        let org = self
            .app
            .tenancy
            .enter(&slug)
            .await?
            .ok_or(Stop::Bare(StatusCode::NOT_FOUND))?;
        let _ = self.edge.seen.org.set(slug);
        self.visit.org = Some(org);
        Ok(())
    }

    /// Keeps an org on one origin. 307, so no browser caches it and every method is preserved.
    async fn canonical_host(&self, host: &str, path_and_query: &str) -> Result<(), Stop> {
        let Some(org) = &self.visit.org else {
            return Ok(());
        };
        let Some(domain) = self.app.tenancy.custom_domain_of(org.slug()).await? else {
            return Ok(());
        };
        let (host, urls) = (tenancy::host_only(host), self.app.tenancy.urls());
        let target = if domain.primary {
            (host == urls.org_host(org.slug()) && !is_recovery_path(&self.path))
                .then(|| format!("https://{}{path_and_query}", domain.host))
        } else {
            // Only hosts we positively know are redirected; any other name reaching the org is served as before.
            (host == domain.host).then(|| urls.platform_url(org.slug(), path_and_query))
        };
        match target {
            Some(location) => Err(Stop::Respond(Box::new(
                (StatusCode::TEMPORARY_REDIRECT, [(header::LOCATION, location)]).into_response(),
            ))),
            None => Ok(()),
        }
    }

    fn try_consume(&self, spec: &str, client: &str) -> bool {
        let org = self.visit.org.as_ref().map_or(LANDING_HOST, |org| org.slug());
        self.app.limits.try_consume_in(org, spec, client)
    }

    /// Per client address; runs before the body is read, so a refused client costs no buffering.
    fn address_rate_limit(&self, route: &str) -> Result<(), Stop> {
        let spent = [CEILING_LIMITS, ADDRESS_LIMITS]
            .iter()
            .filter_map(|table| spec_for(table, route))
            .all(|spec| self.try_consume(spec, &self.edge.client_ip));
        if spent {
            return Ok(());
        }
        Err(Stop::Fail(Failure::Status(StatusCode::TOO_MANY_REQUESTS, None)))
    }

    /// Per identifier typed into the form, so one account cannot be ground from many addresses.
    fn identifier_rate_limit(&self, route: &str, parameters: &[(String, String)]) -> Result<(), Stop> {
        let too_many = Stop::Fail(Failure::Status(StatusCode::TOO_MANY_REQUESTS, None));
        let identifier = parameter(parameters, "identifier")
            .map(str::trim)
            .filter(|typed| !typed.is_empty());
        match (spec_for(IDENTIFIER_LIMITED, route), identifier, &self.visit.org) {
            (Some(spec), Some(identifier), Some(org))
                if !self.try_consume(spec, &identifier_bucket(org.slug(), identifier)) =>
            {
                Err(too_many)
            }
            _ => Ok(()),
        }
    }

    /// Resolves the `idp_session` cookie and notes where the session was seen. A cookie that names no live
    /// session is cleared. Two session cookies are no session: a sibling org could have set the other one.
    async fn current_user(&mut self, headers: &HeaderMap) -> Result<(), Stop> {
        let (Some(org), Some(cookie)) = (self.visit.org.clone(), SESSION_COOKIE.read_single(headers)) else {
            return Ok(());
        };
        let now = self.app.now();
        let (ip, agent) = (self.edge.remote_addr.clone(), header_text(headers, header::USER_AGENT));
        // Read only: a write transaction per signed-in request would queue every request of the org behind
        // one lock. The activity row is written when it is due, at most every five minutes per place.
        let seen = (cookie.clone(), ip.clone(), agent.clone());
        let (session, activity_due) = org
            .read(move |db| {
                let (cookie, ip, agent) = seen;
                let session = accounts::resolve_session(db, &cookie, now)?;
                let due = match &session {
                    Some(session) => accounts::is_activity_due(db, session.session_token_id, (&ip, &agent), now)?,
                    None => false,
                };
                Ok((session, due))
            })
            .await?;
        let session = if activity_due {
            // Resolved again inside the write: the session may have ended since the read.
            org.write(move |tx| {
                let session = accounts::resolve_session(tx, &cookie, now)?;
                if let Some(session) = &session {
                    accounts::record_activity(tx, session.session_token_id, &ip, &agent, now)?;
                }
                Ok(session)
            })
            .await?
        } else {
            session
        };
        match session {
            Some(session) => {
                self.edge.seen.user_id.store(session.user.id, Ordering::Relaxed);
                self.visit.session = Some(Arc::new(session));
            }
            None => self.set_cookies.push(SESSION_COOKIE.cleared(self.app)),
        }
        Ok(())
    }

    fn person_rate_limit(&self, route: &str) -> Result<(), Stop> {
        let Some(spec) = spec_for(PERSON_LIMITS, route) else {
            return Ok(());
        };
        let client = match (&self.visit.org, &self.visit.session) {
            (Some(org), Some(session)) => format!("user:{}:{}", org.slug(), session.user.id),
            _ => self.edge.client_ip.clone(),
        };
        if self.try_consume(spec, &client) {
            return Ok(());
        }
        Err(Stop::Fail(Failure::Status(StatusCode::TOO_MANY_REQUESTS, None)))
    }

    /// Double-submit CSRF: a safe request gets a token (a cookie when it has none that verifies); an unsafe one
    /// must repeat the cookie's value in the `csrf` parameter or the `X-CSRF-Token` header.
    fn csrf(&mut self, method: &Method, headers: &HeaderMap, parameters: &[(String, String)]) -> Result<(), Stop> {
        // Exact paths, not a prefix: the consent screen under /oidc/ is a browser form and needs the check.
        if NON_BROWSER_PATHS.contains(&self.path.as_str()) {
            return Ok(());
        }
        let cookie = single_cookie(headers, CSRF_COOKIE);
        let safe = method == Method::GET || method == Method::HEAD;
        // SP-facing SAML bindings: the service provider posts cross-origin by design.
        let saml_binding = self
            .path
            .strip_prefix("/saml/")
            .and_then(|rest| rest.split_once('/'))
            .is_some_and(|(app, end)| !app.is_empty() && (end == "sso" || end == "logout"));
        if !safe && saml_binding {
            return Ok(());
        }
        // The website's sign-up form posts from its own site, which never carries this server's cookie.
        if !safe && self.path == journeys::SIGNUP_JSON_PATH {
            if journeys::is_signup_origin(self.app, headers) {
                return Ok(());
            }
            return Err(Stop::Fail(Failure::Status(StatusCode::FORBIDDEN, None)));
        }
        // POST /oidc/authorize only answers with a redirect to its own GET. It mints nothing: arriving cross-site
        // without the cookie, a new token would replace the one every open page of this browser still holds.
        if !safe && self.path == "/oidc/authorize" {
            self.visit.csrf = cookie.filter(|token| self.app.csrf.is_valid(token)).unwrap_or_default();
            return Ok(());
        }
        // A relying party may POST /oidc/logout cross-site; it only renders a confirmation form, which needs a token.
        if safe || self.path == "/oidc/logout" {
            let token = cookie.filter(|token| self.app.csrf.is_valid(token)).unwrap_or_else(|| {
                let minted = self.app.csrf.mint();
                self.set_cookies.push(csrf_cookie(&minted, self.app));
                minted
            });
            self.visit.csrf = token;
            return Ok(());
        }
        let submitted = parameter(parameters, CSRF_FIELD)
            .or_else(|| headers.get(CSRF_HEADER).and_then(|value| value.to_str().ok()));
        if !self.app.csrf.matches(cookie.as_deref(), submitted) {
            return Err(Stop::Fail(Failure::Status(StatusCode::FORBIDDEN, None)));
        }
        self.visit.csrf = cookie.unwrap_or_default();
        Ok(())
    }

    fn require_authenticated(&self, path_and_query: &str) -> Result<(), Stop> {
        let open = PUBLIC_PATHS.contains(&self.path.as_str())
            || starts_with_any(&self.path, &["/saml/", "/oidc/", "/.well-known/", "/avatars/"]);
        if open || self.visit.session.is_some() {
            return Ok(());
        }
        Err(Stop::Fail(Failure::LoginRequired(path_and_query.to_string())))
    }

    /// Sends a session that owes a second factor to set one up before any other page. A page comes back once a
    /// factor is added; a form post or an htmx call cannot be replayed, so it does not.
    async fn enrolment_gate(&self, method: &Method, htmx: bool, path_and_query: &str) -> Result<(), Stop> {
        const ENROL: &str = "/login/enrol";
        let exempt = ["/login", "/logout", "/error"].contains(&self.path.as_str())
            || starts_with_any(
                &self.path,
                &["/login/", "/branding/", "/saml/", "/oidc/", "/.well-known/", "/avatars/"],
            );
        let (Some(org), Some(session), false) = (&self.visit.org, self.visit.session.clone(), exempt) else {
            return Ok(());
        };
        if !crate::mfa::enrolment_blocks(org, &session, self.app.now()).await? {
            return Ok(());
        }
        let response = if htmx {
            (StatusCode::NO_CONTENT, [("hx-redirect", ENROL)]).into_response()
        } else if method == Method::GET {
            redirect(&with_next(ENROL, sanitize_next(Some(path_and_query)).as_deref()))
        } else {
            (StatusCode::SEE_OTHER, [(header::LOCATION, ENROL)]).into_response()
        };
        Err(Stop::Respond(Box::new(response)))
    }

    /// `/admin/**` is for members of Owners and Admins. Scoped by the route pattern, never the raw URI, so an
    /// encoded spelling cannot reach an admin handler unguarded.
    async fn admin_access(&mut self, route: &str, locked: Option<&license_lock::LockedOrganization>) -> Result<(), Stop> {
        let pattern = route.split_once(' ').map(|(_, pattern)| pattern).unwrap_or_default();
        if !is_under(pattern, "/admin") {
            return Ok(());
        }
        let refused = || match locked {
            Some(locked) => Stop::Respond(Box::new(license_lock::page(locked))),
            None => Stop::Bare(StatusCode::FORBIDDEN),
        };
        let (Some(org), Some(session)) = (&self.visit.org, &self.visit.session) else {
            return Err(refused());
        };
        let user_id = session.user.id;
        if !org.read(move |db| accounts::has_admin_access(db, user_id)).await? {
            return Err(refused());
        }
        self.visit.is_admin = true;
        Ok(())
    }

    /// The steps in Java's interceptor order. Static files and unknown paths (no route) stop after the host steps.
    async fn admit(&mut self, request: &mut Request) -> Result<(), Stop> {
        let host = request_host(request);
        let path_and_query = request
            .uri()
            .path_and_query()
            .map(|pq| pq.as_str().to_string())
            .unwrap_or_else(|| self.path.clone());
        self.org_context(&host).await?;
        self.canonical_host(&host, &path_and_query).await?;
        let Some(route) = self.route.clone() else {
            return Ok(());
        };
        if let Some(refusal) = admin::users::oversized_invite(request) {
            return Err(Stop::Respond(Box::new(refusal)));
        }
        self.address_rate_limit(&route)?;
        if is_under(&self.path, "/api") && self.path != stats::DAILY_PATH {
            // The API authenticates by bearer token alone: a session cookie neither signs a call in nor is asked for a CSRF token.
            return api::authenticate(self.app, self.visit.org.as_ref(), request)
                .await
                .map_err(Stop::Respond);
        }
        let (method, headers) = (request.method().clone(), request.headers().clone());
        self.visit.theme = first_cookie(&headers, THEME_COOKIE).unwrap_or_default();
        self.current_user(&headers).await?;
        // After the address limit and the session: only then is it known how much of a body to buffer.
        let limit = form_limit(&route, self.visit.session.is_some());
        let parameters = parameters(request, limit)
            .await
            .map_err(|status| Stop::Fail(Failure::Status(status, None)))?;
        self.identifier_rate_limit(&route, &parameters)?;
        self.person_rate_limit(&route)?;
        self.csrf(&method, &headers, &parameters)?;
        self.visit.posted = posted_form(request, &parameters).map(Arc::new);
        self.require_authenticated(&path_and_query)?;
        self.enrolment_gate(&method, headers.contains_key("hx-request"), &path_and_query)
            .await?;
        let locked = request.extensions().get::<license_lock::LockedOrganization>().cloned();
        self.admin_access(&route, locked.as_ref()).await
    }
}

pub async fn signed_in_admin(app: &App, slug: &str, headers: &HeaderMap) -> Result<bool> {
    signed_in_as(app, slug, headers, accounts::has_admin_access).await
}

pub async fn signed_in_owner(app: &App, slug: &str, headers: &HeaderMap) -> Result<bool> {
    signed_in_as(app, slug, headers, crate::domain::groups::is_owner).await
}

async fn signed_in_as(
    app: &App,
    slug: &str,
    headers: &HeaderMap,
    role: fn(&rusqlite::Connection, i64) -> Result<bool>,
) -> Result<bool> {
    let (Some(org), Some(cookie)) = (app.tenancy.enter(slug).await?, SESSION_COOKIE.read_single(headers)) else {
        return Ok(false);
    };
    let now = app.now();
    org.read(move |db| match accounts::resolve_session(db, &cookie, now)? {
        Some(session) => role(db, session.user.id),
        None => Ok(false),
    })
    .await
}

async fn chain(State(app): State<AppState>, mut request: Request, next: Next) -> Response {
    let route = request
        .extensions()
        .get::<MatchedPath>()
        .map(|matched| format!("{} {}", request.method(), matched.as_str()));
    let edge = request.extensions().get::<Edge>().cloned().unwrap_or_else(|| Edge {
        client_ip: String::new(),
        remote_addr: String::new(),
        seen: Arc::default(),
    });
    let accept = header_text(request.headers(), header::ACCEPT);
    let caller = Caller {
        htmx: request.headers().contains_key("hx-request"),
        wants_html: accept.contains("text/html"),
        path: request.uri().path().to_string(),
        current: page_sent_from(request.headers()),
    };
    let origin = format!(
        "{}://{}",
        if request.extensions().get::<OverTls>().is_some() || (app.cfg.selfhost && app.cfg.base_url.starts_with("https://")) {
            "https"
        } else {
            "http"
        },
        request_host(&request)
    );
    let signup_cors = journeys::signup_cors(&app, &caller.path, request.headers());
    let mut walk = Walk {
        app: &app,
        edge,
        route,
        path: caller.path.clone(),
        visit: Visit::default(),
        set_cookies: Vec::new(),
    };
    let admitted = walk.admit(&mut request).await;
    let Walk {
        visit,
        set_cookies,
        route,
        edge,
        ..
    } = walk;
    let response = match admitted {
        Ok(()) => {
            request.extensions_mut().insert(visit.clone());
            next.run(request).await
        }
        Err(Stop::Bare(status)) => status.into_response(),
        Err(Stop::Respond(response)) => *response,
        Err(Stop::Fail(failure)) => Error::into_response(match failure {
            Failure::Status(status, message) => Error::Status(status, message),
            Failure::Rejected(status, message) => Error::Rejected(status, message),
            Failure::LoginRequired(next) => Error::LoginRequired(next),
            Failure::Reauth(return_to) => Error::Reauth(return_to),
        }),
    };
    let succeeded = response.extensions().get::<AttemptSucceeded>().is_some();
    if let Some(spec) = route
        .as_deref()
        .and_then(|route| spec_for(ADDRESS_LIMITS, route))
        .filter(|_| succeeded)
    {
        let org = visit.org.as_ref().map_or(LANDING_HOST, |org| org.slug());
        app.limits.give_back(org, spec, &edge.client_ip);
    }
    let mut response = match response.extensions().get::<Failure>().cloned() {
        Some(failure) => render_failure(&app, &visit, &caller, failure).await,
        None => response,
    };
    finish(&mut response, &origin, route.is_some(), set_cookies);
    if let Some(allowed) = signup_cors {
        response.headers_mut().insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, allowed);
    }
    protect_page(&mut response, visit.session.as_deref());
    response
}

#[derive(Clone, Copy)]
pub struct AttemptSucceeded;

/// Marks a page a relying party may load in a frame of its own: a click on it does only what the page does
/// by itself.
#[derive(Clone, Copy)]
pub struct MayBeFramed;

/// No page of this application is meant to be shown inside another site's frame (the front-channel logout
/// page frames the applications, nothing frames it), and a page rendered for a signed-in person stays out of
/// caches unless its handler chose a cache policy itself. Java sent neither; a deliberate deviation.
fn protect_page(response: &mut Response, session: Option<&Session>) {
    let stays_unframed = response.extensions().get::<MayBeFramed>().is_none();
    let headers = response.headers_mut();
    let is_html = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|kind| kind.to_ascii_lowercase().starts_with("text/html"));
    if !is_html {
        return;
    }
    if stays_unframed {
        headers
            .entry(header::CONTENT_SECURITY_POLICY)
            .or_insert(HeaderValue::from_static("frame-ancestors 'none'"));
        headers
            .entry(header::X_FRAME_OPTIONS)
            .or_insert(HeaderValue::from_static("DENY"));
    }
    if session.is_some() {
        headers
            .entry(header::CACHE_CONTROL)
            .or_insert(HeaderValue::from_static("no-store"));
    }
}

/// What the servlet container and Spring added to every handler response: owed cookies, the CORS `Vary`
/// triple, the content language, and an absolute `Location`.
fn finish(response: &mut Response, origin: &str, is_handler: bool, set_cookies: Vec<String>) {
    let headers = response.headers_mut();
    for cookie in set_cookies.iter().rev() {
        if let Ok(value) = HeaderValue::from_str(cookie) {
            // Before what the handler set: the chain's cookies were added first in Java too.
            let later: Vec<HeaderValue> = headers.get_all(header::SET_COOKIE).iter().cloned().collect();
            headers.insert(header::SET_COOKIE, value);
            later.into_iter().for_each(|cookie| {
                headers.append(header::SET_COOKIE, cookie);
            });
        }
    }
    if is_handler {
        for vary in [
            "Origin",
            "Access-Control-Request-Method",
            "Access-Control-Request-Headers",
        ] {
            headers.append(header::VARY, HeaderValue::from_static(vary));
        }
        headers.insert(header::CONTENT_LANGUAGE, HeaderValue::from_static("en-US"));
    }
    let keeps_relative = response.extensions().get::<RelativeLocation>().is_some();
    let headers = response.headers_mut();
    let absolute = headers
        .get(header::LOCATION)
        .filter(|_| !keeps_relative)
        .and_then(|value| value.to_str().ok())
        .filter(|location| location.starts_with('/'))
        .map(|location| format!("{origin}{location}"));
    if let Some(Ok(value)) = absolute.map(|location| HeaderValue::from_str(&location)) {
        headers.insert(header::LOCATION, value);
    }
}

// ---- extractors -------------------------------------------------------------------------------------------------

fn visit(parts: &Parts) -> Visit {
    parts.extensions.get::<Visit>().cloned().unwrap_or_default()
}

macro_rules! extractor {
    ($(#[$doc:meta])* $name:ty, |$parts:ident, $app:ident| $body:expr) => {
        $(#[$doc])*
        impl FromRequestParts<AppState> for $name {
            type Rejection = Error;

            async fn from_request_parts($parts: &mut Parts, $app: &AppState) -> Result<Self, Error> {
                $body
            }
        }
    };
}

/// The organization of the request's host: `org.read(|db| ...)`, `org.write(|tx| ...)`, `org.slug()`.
/// 404 on the global host; take `Option<OrgCtx>` where the global host has a page too.
#[derive(Clone)]
pub struct OrgCtx(pub Arc<OrgHandle>);

impl std::ops::Deref for OrgCtx {
    type Target = OrgHandle;

    fn deref(&self) -> &OrgHandle {
        &self.0
    }
}

extractor!(OrgCtx, |parts, _app| visit(parts)
    .org
    .map(OrgCtx)
    .ok_or_else(Error::not_found));

impl OptionalFromRequestParts<AppState> for OrgCtx {
    type Rejection = Error;

    async fn from_request_parts(parts: &mut Parts, _app: &AppState) -> Result<Option<Self>, Error> {
        Ok(visit(parts).org.map(OrgCtx))
    }
}

fn path_and_query(parts: &Parts) -> String {
    parts
        .uri
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| parts.uri.path().to_string())
}

/// The signed-in session (account, session row id, sign-in time). Rejects with the 401 sign-in prompt.
#[derive(Clone)]
pub struct SignedIn(pub Arc<Session>);

impl std::ops::Deref for SignedIn {
    type Target = Session;

    fn deref(&self) -> &Session {
        &self.0
    }
}

extractor!(SignedIn, |parts, _app| visit(parts)
    .session
    .map(SignedIn)
    .ok_or_else(|| Error::LoginRequired(path_and_query(parts))));

impl OptionalFromRequestParts<AppState> for SignedIn {
    type Rejection = Error;

    async fn from_request_parts(parts: &mut Parts, _app: &AppState) -> Result<Option<Self>, Error> {
        Ok(visit(parts).session.map(SignedIn))
    }
}

extractor!(
    /// The signed-in account as pages show it.
    CurrentUser,
    |parts, _app| visit(parts).session.map(|session| current_user(&session.user)).ok_or_else(|| Error::LoginRequired(path_and_query(parts)))
);

/// A signed-in member of Owners or Admins, on a route under `/admin`. Anywhere else it answers 403, so an
/// admin handler mounted outside `/admin` by mistake fails closed.
pub struct Admin(pub Arc<Session>);

extractor!(Admin, |parts, _app| {
    let visit = visit(parts);
    visit
        .session
        .filter(|_| visit.is_admin)
        .map(Admin)
        .ok_or(Error::Status(StatusCode::FORBIDDEN, None))
});

/// A session whose sign-in is younger than five minutes. An older one goes through `/login?reauth=1` and
/// comes back to this URL, so use it on pages; a POST handler names its own return page with
/// [`App::require_fresh`].
pub struct Fresh(pub Arc<Session>);

extractor!(Fresh, |parts, app| {
    let SignedIn(session) = <SignedIn as FromRequestParts<AppState>>::from_request_parts(parts, app).await?;
    app.require_fresh(&session, &path_and_query(parts))?;
    Ok(Fresh(session))
});

/// Whether htmx made the request (`HX-Request` is present).
pub struct Htmx(pub bool);

extractor!(Htmx, |parts, _app| Ok(Htmx(parts.headers.contains_key("hx-request"))));

extractor!(
    /// The page context for templates. Reads the org's branding, so only handlers that render a layout ask for it.
    Page,
    |parts, app| Ok(visit(parts).page(app).await)
);

extractor!(Edge, |parts, _app| parts
    .extensions
    .get::<Edge>()
    .cloned()
    .ok_or(Error::Status(StatusCode::INTERNAL_SERVER_ERROR, None)));

extractor!(
    /// The socket address and User-Agent, as security events record them.
    RequestMeta,
    |parts, _app| {
        let source_ip = parts.extensions.get::<Edge>().map(|edge| edge.remote_addr.clone());
        Ok(RequestMeta { source_ip, user_agent: parts.headers.get(header::USER_AGENT).and_then(|value| value.to_str().ok()).map(String::from) })
    }
);

/// A urlencoded form body. The chain has already checked the CSRF token; a body that does not fit `T` is a 400.
pub struct Form<T>(pub T);

impl<T: serde::de::DeserializeOwned> FromRequest<AppState> for Form<T> {
    type Rejection = Error;

    async fn from_request(request: Request, app: &AppState) -> Result<Self, Error> {
        match axum::Form::<T>::from_request(request, app).await {
            Ok(axum::Form(form)) => Ok(Form(form)),
            Err(_) => Err(Error::status(StatusCode::BAD_REQUEST)),
        }
    }
}

// ---- fresh authentication ---------------------------------------------------------------------------------------

/// Changing what proves an account needs a sign-in this young.
pub const FRESH_WINDOW: Duration = Duration::from_secs(5 * 60);
/// A form opened on a fresh sign-in may be sent this long after, carried by its signed stamp.
pub const FRESH_FORM_WINDOW: Duration = Duration::from_secs(30 * 60);
/// The form field that carries the stamp.
pub const FRESH_FORM_STAMP: &str = "fresh";

impl App {
    pub fn is_fresh(&self, session: &Session) -> bool {
        !session.authenticated_at.plus(FRESH_WINDOW).is_before(self.now())
    }

    /// Refuses a sign-in older than five minutes with a trip through `/login?reauth=1`: a form post is offered again
    /// afterwards (`web::resume`), anything else returns to `return_to`.
    pub fn require_fresh(&self, session: &Session, return_to: &str) -> Result<(), Error> {
        if self.is_fresh(session) {
            Ok(())
        } else {
            Err(Error::Reauth(return_to.to_string()))
        }
    }

    /// As [`App::require_fresh`], but a form carrying a stamp of its fresh opening passes too.
    pub fn require_fresh_or_stamp(
        &self,
        org: &OrgHandle,
        session: &Session,
        return_to: &str,
        stamp: Option<&str>,
    ) -> Result<(), Error> {
        if self.is_fresh(session) || self.is_stamp_of(org.slug(), session, stamp) {
            Ok(())
        } else {
            Err(Error::Reauth(return_to.to_string()))
        }
    }

    /// The stamp to put into a form opened now: the posted one when it still holds (a redrawn form keeps its
    /// opening time), else a new one, which needs a fresh sign-in.
    pub fn form_stamp(&self, org: &OrgHandle, session: &Session, posted: Option<&str>) -> Result<String> {
        if let Some(stamp) = posted.filter(|stamp| self.is_stamp_of(org.slug(), session, Some(stamp))) {
            return Ok(stamp.to_string());
        }
        if !self.is_fresh(session) {
            anyhow::bail!(
                "a form stamp was asked for without a fresh sign-in (session {})",
                session.session_token_id
            );
        }
        let opened = format!("{}|{}", session.session_token_id, self.now().epoch_second());
        Ok(format!(
            "{opened}.{}",
            self.marker.sign(
                crypto::DOMAIN_FRESH_FORM,
                &format!("{slug}|{opened}", slug = org.slug())
            )
        ))
    }

    /// `<session token id>|<epoch second>.<signature>`, bound to the org and the session.
    fn is_stamp_of(&self, slug: &str, session: &Session, stamp: Option<&str>) -> bool {
        let Some(stamp) = stamp else {
            return false;
        };
        let parts: Vec<&str> = stamp.split(['|', '.']).collect();
        if parts.len() != 3 || parts[0] != session.session_token_id.to_string() {
            return false;
        }
        if !self.marker.is_signature_of(
            crypto::DOMAIN_FRESH_FORM,
            &format!("{slug}|{}|{}", parts[0], parts[1]),
            parts[2],
        ) {
            return false;
        }
        let opened = parts[1]
            .parse()
            .ok()
            .and_then(|seconds| Ts::from_epoch_second(seconds).ok());
        opened.is_some_and(|opened| !opened.plus(FRESH_FORM_WINDOW).is_before(self.now()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.append(*name, HeaderValue::from_str(value).unwrap());
        }
        map
    }

    #[test]
    fn should_take_the_page_a_post_came_from_from_htmx_first_then_the_referer() {
        // given
        let cases = [
            (
                headers(&[
                    ("hx-current-url", "https://acme.sovrain.net/admin/users/2?tab=mfa"),
                    ("referer", "https://acme.sovrain.net/home"),
                ]),
                Some("/admin/users/2?tab=mfa"),
            ),
            (
                headers(&[("referer", "https://acme.sovrain.net/profile/security")]),
                Some("/profile/security"),
            ),
            (headers(&[]), None),
            (headers(&[("referer", "not a url")]), None),
            (headers(&[("referer", "https://acme.sovrain.net")]), None),
            (
                headers(&[("hx-current-url", "https://acme.sovrain.net//evil.example/x")]),
                None,
            ),
        ];
        // when
        let found: Vec<Option<String>> = cases.iter().map(|(sent, _)| page_sent_from(sent)).collect();
        // then
        let wanted: Vec<Option<String>> = cases.iter().map(|(_, page)| page.map(str::to_string)).collect();
        assert_eq!(found, wanted);
    }

    #[test]
    fn should_match_the_caddy_module_letters_for_an_address() {
        // given: values produced by running the Go module itself (Java IpHashTest)
        let golden = [
            ("203.0.113.7", "qndurljomblr"),
            ("10.8.0.1", "ntqkfpbsjhfn"),
            ("127.0.0.1", "wnbgffzsetij"),
            ("", "btvgjbwwlaas"),
            ("2001:db8::1", "zemxzmqlsits"),
            ("192.168.1.254", "oeczmepucrzl"),
        ];
        // when / then
        for (address, letters) in golden {
            assert_eq!(ip_hash(address, 12), letters);
            assert_eq!(ip_hash(address, 6), &letters[..6]);
            assert_eq!(ip_hash(address, 3), &letters[..3]);
        }
        assert!(
            ip_hash("198.51.100.42", 9).len() == 9
                && ip_hash("198.51.100.42", 9).bytes().all(|b| b.is_ascii_lowercase())
        );
    }

    #[test]
    fn should_render_the_access_record_in_the_paas_convention() {
        // given
        let record = AccessRecord {
            time: Ts::parse("2026-09-18T10:12:03.41Z").unwrap().to_java_string(),
            level: "info",
            r#type: "http",
            target_app: "idp".into(),
            request: AccessRequest {
                method: "POST".into(),
                uri: "/login".into(),
                host: "acme.example.com".into(),
                proto: "HTTP/2.0",
                client_ip: "203.0.113.7".into(),
            },
            status: 302,
            duration_ms: 12.4,
            ray_id: "rid-qndurl-V1StGXR8_Z".into(),
            user_agent: String::new(),
            referer: String::new(),
            content_type: String::new(),
            org: "acme".into(),
            user_id: 42,
        };
        // when
        let line = serde_json::to_string(&record).unwrap();
        // then
        assert_eq!(
            line,
            r#"{"time":"2026-09-18T10:12:03.410Z","level":"info","type":"http","target_app":"idp","request":{"method":"POST","uri":"/login","host":"acme.example.com","proto":"HTTP/2.0","client_ip":"203.0.113.7"},"status":302,"duration_ms":12.4,"ray_id":"rid-qndurl-V1StGXR8_Z","org":"acme","user_id":42}"#
        );
    }

    #[test]
    fn should_leave_absent_context_out_of_the_access_record() {
        // given
        let record = AccessRecord {
            time: "t".into(),
            level: "info",
            r#type: "http",
            target_app: "backend".into(),
            request: AccessRequest {
                method: "GET".into(),
                uri: "/".into(),
                host: "h".into(),
                proto: "HTTP/1.1",
                client_ip: "c".into(),
            },
            status: 200,
            duration_ms: 0.0,
            ray_id: "r".into(),
            user_agent: "curl".into(),
            referer: String::new(),
            content_type: String::new(),
            org: String::new(),
            user_id: 0,
        };
        // when
        let line = serde_json::to_string(&record).unwrap();
        // then
        assert!(
            line.contains(r#""user_agent":"curl""#)
                && !line.contains("org")
                && !line.contains("user_id")
                && !line.contains("referer"),
            "{line}"
        );
        assert_eq!(bounded(&"x".repeat(600), 512).len(), 512);
    }

    #[test]
    fn should_read_cookies_and_refuse_a_duplicated_one() {
        // given
        let single = headers(&[("cookie", "a=1; idp_mfa=tok; idp_session=s1")]);
        let doubled = headers(&[
            ("cookie", "idp_mfa=tok; idp_session=s1"),
            ("cookie", "idp_mfa=evil; idp_session=s2"),
        ]);
        let empty = headers(&[("cookie", "idp_mfa=")]);
        // when / then
        assert_eq!(PENDING_FACTOR_COOKIE.read_single(&single).as_deref(), Some("tok"));
        assert_eq!(PENDING_FACTOR_COOKIE.read_single(&doubled), None);
        assert_eq!(PENDING_FACTOR_COOKIE.read_single(&empty), None);
        assert_eq!(PENDING_FACTOR_COOKIE.read_single(&HeaderMap::new()), None);
        assert_eq!(first_cookie(&doubled, "idp_session").as_deref(), Some("s1"));
        assert_eq!(SESSION_COOKIE.read_single(&doubled), None);
        assert_eq!(SESSION_COOKIE.read_single(&single).as_deref(), Some("s1"));
        let csrf_twice = headers(&[("cookie", "idp_csrf=a.b; x=1; idp_csrf=c.d")]);
        assert_eq!(single_cookie(&csrf_twice, CSRF_COOKIE), None);
        assert_eq!(single_cookie(&csrf_twice, "x").as_deref(), Some("1"));
    }

    #[test]
    fn should_accept_only_local_paths_as_next() {
        // given
        let long = format!("/{}", "a".repeat(6 * 1024));
        let safe = [
            "/home",
            "/oidc/authorize?client_id=x&redirect_uri=http%3A%2F%2Fa",
            "/a#frag",
            "/ż",
        ];
        let unsafe_ones = [
            "",
            " ",
            "//evil.example",
            "https://evil.example",
            "/a b",
            "/a\tb",
            "/\\evil",
            "javascript:alert(1)",
            "home",
            "/%zz",
            "/a%2",
            long.as_str(),
            "/a\u{7f}",
            "/a#b#c",
            "/a[1]",
        ];
        // when / then
        for next in safe {
            assert_eq!(sanitize_next(Some(next)).as_deref(), Some(next));
        }
        for next in unsafe_ones {
            assert_eq!(sanitize_next(Some(next)), None, "{next:?}");
        }
        assert_eq!(sanitize_next(None), None);
    }

    #[test]
    fn should_encode_a_query_parameter_as_spring_does() {
        // given: the Location Java sent for an OIDC authorize request (tests/fixtures/java golden flow)
        let next =
            "/oidc/authorize?client_id=ogd&redirect_uri=http%3A%2F%2F127.0.0.1%3A9999%2Fcb&scope=openid%20profile";
        // when
        let url = with_next("/login", Some(next));
        // then
        assert_eq!(
            url,
            "/login?next=/oidc/authorize?client_id%3Dogd%26redirect_uri%3Dhttp%253A%252F%252F127.0.0.1%253A9999%252Fcb%26scope%3Dopenid%2520profile"
        );
        assert_eq!(encode_query_param("a+b c/ż"), "a+b%20c/%C5%BC");
        assert_eq!(with_next("/login/verify", None), "/login/verify");
    }

    #[test]
    fn should_decode_form_parameters() {
        // given
        let body = b"identifier=Ada+L%40x.io&password=p%26%3D%25&empty=&csrf=a.b&bad=%zz";
        // when
        let pairs = parse_urlencoded(body);
        // then
        assert_eq!(parameter(&pairs, "identifier"), Some("Ada L@x.io"));
        assert_eq!(parameter(&pairs, "password"), Some("p&=%"));
        assert_eq!(
            (
                parameter(&pairs, "empty"),
                parameter(&pairs, "bad"),
                parameter(&pairs, "none")
            ),
            (Some(""), Some("%zz"), None)
        );
    }

    #[test]
    fn should_give_a_large_form_limit_only_to_upload_routes_and_only_with_a_session_but_for_saml() {
        // given
        let import = "POST /admin/backup/import";
        // when / then
        assert_eq!(form_limit("POST /login", true), 64 * 1024);
        assert_eq!(form_limit("POST /oidc/token", false), 64 * 1024);
        assert_eq!(form_limit(import, true), 51 * 1024 * 1024);
        assert_eq!(form_limit(import, false), 64 * 1024);
        assert_eq!(form_limit("POST /saml/{appSlug}/sso", false), 256 * 1024);
        assert_eq!(form_limit("POST /profile/photo", false), 64 * 1024);
        assert!(
            LARGE_FORMS
                .iter()
                .all(|(route, limit)| route.starts_with("POST /") && *limit > FORM_LIMIT)
        );
    }

    #[test]
    fn should_build_toast_triggers_as_java_does() {
        // given / when
        let info = toast::info("Saved", "Żółw \"x\"\nline");
        let with_events = toast::with_events(toast::error("Action failed", "No"), &["usersChanged"]);
        let action = toast::info_with_action(
            "Removed",
            "1 user",
            "Undo",
            "/admin/users/undo",
            "#users",
            &[("ids", "1,2")],
        );
        // then
        assert_eq!(
            info,
            r#"{"showToast":{"level":"info","title":"Saved","body":"\u017b\u00f3\u0142w \"x\" line"}}"#
        );
        assert_eq!(
            with_events,
            r#"{"showToast":{"level":"error","title":"Action failed","body":"No"},"usersChanged":true}"#
        );
        assert_eq!(
            action,
            r##"{"showToast":{"level":"info","title":"Removed","body":"1 user","action":{"label":"Undo","post":"/admin/users/undo","target":"#users","values":{"ids":"1,2"}}}}"##
        );
    }

    #[test]
    fn should_know_the_recovery_paths_of_a_custom_domain() {
        // given
        let recovery = [
            "/login",
            "/logout",
            "/admin/domain",
            "/admin/domain/check",
            "/webjars/x/y.js",
            "/styles.css",
            "/ready",
        ];
        let ordinary = ["/home", "/admin/users", "/login/verify", "/profile/a.b"];
        // when / then
        assert!(recovery.iter().all(|path| is_recovery_path(path)));
        assert!(!ordinary.iter().any(|path| is_recovery_path(path)));
        assert!(
            is_under("/admin", "/admin")
                && is_under("/admin/users/{id}", "/admin")
                && !is_under("/administrator", "/admin")
        );
    }
}

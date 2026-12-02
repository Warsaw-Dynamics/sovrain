//! The OpenID Provider's endpoints: discovery, JWKS, authorize, consent, token, userinfo, revoke, device
//! authorization, the `/device` approval pages and RP-initiated logout. Handlers parse the request, call
//! `crate::oidc` and render; every decision is there. Java: web/Oidc*Controller, web/device/**.

use std::sync::Arc;

use askama::Template;
use axum::Router;
use axum::extract::{FromRequest, FromRequestParts, Path, Request, State};
use axum::http::header::{self, HeaderMap, HeaderValue};
use axum::http::request::Parts;
use axum::http::{Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde_json::{Value, json};

use super::page::{Page, filters};
use super::{
    App, AppState, Edge, Error, OrgCtx, SESSION_COOKIE, SignedIn, encode_query_param, no_leak, parse_urlencoded,
    redirect, render, with_next,
};
use crate::domain::accounts::{self, Session};
use crate::oidc::{
    self, ApiScope, AuthorizeOutcome, AuthorizeRequest, ConsentAnswer, Delivery, DeviceAuthorization, LogoutRequest,
    OidcError, ProtocolError, Provider, ScopeRelease, Selection, TokenOutcome, TokenRequest,
};
use crate::saml::SloDelivery;
use crate::tenancy::OrgHandle;

mod registration;

const DEVICE_PAGE: &str = "/device";
/// The endpoints a public client reaches from the browser rather than from its own server.
const CROSS_ORIGIN_METHODS: &str = "GET,POST";

pub fn routes() -> Router<AppState> {
    let cross_origin = Router::new()
        .route(
            "/.well-known/openid-configuration",
            get(configuration).options(preflight),
        )
        .route("/oidc/jwks.json", get(jwks).options(preflight))
        .route("/oidc/token", post(token).options(preflight))
        .route(
            "/oidc/device_authorization",
            post(device_authorization).options(preflight),
        )
        .route("/oidc/revoke", post(revoke).options(preflight))
        .route("/oidc/userinfo", get(userinfo).post(userinfo).options(preflight))
        .layer(middleware::from_fn(allow_any_origin));
    Router::new()
        .route("/oidc/authorize", get(authorize).post(authorize_post))
        .route("/oidc/consent", get(consent).post(consent))
        .route("/oidc/logout", get(logout_form).post(logout_form))
        .route("/oidc/logout/confirm", post(logout_confirm))
        .route(DEVICE_PAGE, get(device_enter_code).post(device_review))
        .route("/device/{id}/approve", post(device_approve))
        .route("/device/{id}/deny", post(device_deny))
        .merge(cross_origin)
        .merge(registration::routes())
}

/// The organization of a request as an OpenID Provider.
pub async fn provider(app: &App, org: &Arc<OrgHandle>) -> anyhow::Result<Provider> {
    let shared: &Arc<crate::tenancy::Org> = org;
    Ok(Provider {
        org: shared.clone(),
        keys: app.tenancy.keys().clone(),
        issuer: app.tenancy.org_url(org.slug(), "").await?,
        dev: app.cfg.dev,
    })
}

/// Lets `oidc::sessions_ended` find this application's provider for an org: the sessions service only knows
/// the org, while a logout token needs the key hierarchy and the issuer.
pub fn register(app: &AppState) {
    let app = Arc::downgrade(app);
    oidc::register_provider_resolver(Arc::new(move |org| {
        let app = app.clone();
        Box::pin(async move {
            let app = app.upgrade()?;
            let mine = app.tenancy.org(org.slug()).await.ok()??;
            if !mine.is_same_org(&org) {
                return None;
            }
            let provider = Provider {
                keys: app.tenancy.keys().clone(),
                issuer: app.tenancy.org_url(org.slug(), "").await.ok()?,
                dev: app.cfg.dev,
                org,
            };
            Some((provider, app.now()))
        })
    }));
}

// ---- request plumbing -------------------------------------------------------------------------------------------

/// The parameters as the servlet API merged them (query string first, then the form body), and the raw query.
struct Params {
    pairs: Vec<(String, String)>,
    raw_query: Option<String>,
    parts: Parts,
}

impl FromRequest<AppState> for Params {
    type Rejection = Error;

    async fn from_request(request: Request, _app: &AppState) -> Result<Self, Error> {
        let (parts, body) = request.into_parts();
        let raw_query = parts.uri.query().map(String::from);
        let mut pairs = parse_urlencoded(raw_query.as_deref().unwrap_or_default().as_bytes());
        let is_form = parts
            .headers
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|kind| {
                kind.to_ascii_lowercase()
                    .starts_with("application/x-www-form-urlencoded")
            });
        if is_form && ![Method::GET, Method::HEAD].contains(&parts.method) {
            let body = axum::body::to_bytes(body, 8 * 1024 * 1024)
                .await
                .map_err(|_| Error::status(StatusCode::PAYLOAD_TOO_LARGE))?;
            pairs.extend(parse_urlencoded(&body));
        }
        Ok(Params {
            pairs,
            raw_query,
            parts,
        })
    }
}

impl Params {
    fn get(&self, name: &str) -> Option<String> {
        oidc::parameter(&self.pairs, name)
    }

    fn all(&self, name: &str) -> Vec<String> {
        self.pairs
            .iter()
            .filter(|(key, _)| key == name)
            .map(|(_, value)| value.clone())
            .collect()
    }

    fn header(&self, name: header::HeaderName) -> Option<&str> {
        self.parts.headers.get(name).and_then(|v| v.to_str().ok())
    }

    /// Extracts what the chain established; only pages that render ask for the `Page`.
    async fn take<T: FromRequestParts<AppState, Rejection = Error>>(&mut self, app: &AppState) -> Result<T, Error> {
        T::from_request_parts(&mut self.parts, app).await
    }

    async fn session(&mut self, app: &AppState) -> Option<Arc<Session>> {
        let found: Result<SignedIn, Error> = self.take(app).await;
        found.ok().map(|SignedIn(session)| session)
    }

    async fn provider(&mut self, app: &AppState) -> Result<Provider, Error> {
        let org: OrgCtx = self.take(app).await?;
        Ok(provider(app, &org.0).await?)
    }

    /// The authorize parameters, with where they arrived: the org, and the browser as its CSRF token names it.
    fn authorize_request(&self, provider: &Provider) -> AuthorizeRequest {
        AuthorizeRequest {
            arrival: oidc::Arrival {
                org_slug: provider.org.slug().to_string(),
                browser: super::visit(&self.parts).csrf,
            },
            ..AuthorizeRequest::from(&self.pairs)
        }
    }

    /// The socket address, as the servlet's `getRemoteAddr` gave it.
    fn remote_addr(&self) -> String {
        let edge = self.parts.extensions.get::<Edge>();
        edge.map(|edge| edge.remote_addr.clone()).unwrap_or_default()
    }

    fn client_ip(&self) -> String {
        let edge = self.parts.extensions.get::<Edge>();
        edge.map(|edge| edge.client_ip.clone()).unwrap_or_default()
    }

    /// The one page shown when an OIDC request cannot be answered at the client's own address; any other
    /// failure stays a 500.
    async fn failed(&mut self, app: &AppState, error: anyhow::Error) -> Result<Response, Error> {
        let rejected = error.downcast::<ProtocolError>()?;
        tracing::warn!("OIDC request rejected: {}", rejected.message);
        let view = ProtocolErrorPage {
            page: self.take(app).await?,
            message: rejected.user_message,
        };
        with_status(StatusCode::BAD_REQUEST, render(&view))
    }

    async fn deliver(&mut self, app: &AppState, delivery: Delivery) -> Result<Response, Error> {
        match delivery {
            Delivery::Redirect(location) => Ok(redirect(&location)),
            Delivery::FormPost { action, fields } => {
                let mut posting = render(&FormPostPage {
                    page: self.take(app).await?,
                    action,
                    fields,
                })?;
                // A silent check runs in the client's frame; in query mode it met no page of ours at all.
                posting.extensions_mut().insert(super::MayBeFramed);
                Ok(posting)
            }
        }
    }
}

fn with_status(status: StatusCode, rendered: Result<Response, Error>) -> Result<Response, Error> {
    let mut response = rendered?;
    *response.status_mut() = status;
    Ok(response)
}

/// JSON answers of the back-channel OAuth endpoints. RFC 6749 §5.1 makes both headers mandatory: the body
/// may carry credentials.
fn no_store_json(status: u16, body: String) -> Response {
    (
        StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
        [
            (header::CACHE_CONTROL, "no-store"),
            (header::PRAGMA, "no-cache"),
            (header::CONTENT_TYPE, "application/json"),
        ],
        body,
    )
        .into_response()
}

fn oauth_error(status: u16, error: OidcError) -> Response {
    no_store_json(status, error.body().to_string())
}

// ---- CORS, as Java's WebConfig set it on six endpoints ----------------------------------------------------------

fn is_cross_origin(headers: &HeaderMap) -> bool {
    let origin = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok());
    let host = headers.get(header::HOST).and_then(|v| v.to_str().ok());
    match (origin, host) {
        (Some(origin), Some(host)) => origin.split_once("://").is_none_or(|(_, authority)| authority != host),
        (Some(_), None) => true,
        (None, _) => false,
    }
}

/// Any origin, no credentials: the tokens are the credential, not a cookie. Headers are wildcarded rather
/// than listed: each one a list fails to guess is a preflight refused in the browser, where we see nothing.
pub(super) fn preflight_answer(headers: &HeaderMap, methods: &'static str) -> Response {
    let requested = headers
        .get(header::ACCESS_CONTROL_REQUEST_METHOD)
        .and_then(|v| v.to_str().ok());
    let (true, Some(method)) = (is_cross_origin(headers), requested) else {
        return (StatusCode::OK, [(header::ALLOW, methods)]).into_response();
    };
    if !methods.split(',').any(|allowed| allowed == method) {
        return (StatusCode::FORBIDDEN, "Invalid CORS request").into_response();
    }
    let mut response = (
        StatusCode::OK,
        [
            (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*"),
            (header::ACCESS_CONTROL_ALLOW_METHODS, methods),
            (header::ACCESS_CONTROL_MAX_AGE, "1800"),
        ],
    )
        .into_response();
    if let Some(asked) = headers.get(header::ACCESS_CONTROL_REQUEST_HEADERS) {
        response
            .headers_mut()
            .insert(header::ACCESS_CONTROL_ALLOW_HEADERS, asked.clone());
    }
    response
}

async fn preflight(headers: HeaderMap) -> Response {
    preflight_answer(&headers, CROSS_ORIGIN_METHODS)
}

pub(super) async fn allow_any_origin(request: Request, next: Next) -> Response {
    let cross_origin = is_cross_origin(request.headers());
    let mut response = next.run(request).await;
    if cross_origin {
        response
            .headers_mut()
            .insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
    }
    response
}

// ---- discovery --------------------------------------------------------------------------------------------------

/// Long enough to spare a fetch per sign-in, short enough that a rotated key travels quickly.
fn cached_json(body: String) -> Response {
    (
        [
            (header::CACHE_CONTROL, "max-age=300, public"),
            (header::CONTENT_TYPE, "application/json"),
        ],
        body,
    )
        .into_response()
}

async fn configuration(State(app): State<AppState>, org: Option<OrgCtx>) -> Result<Response, Error> {
    let Some(org) = org else {
        return Ok(StatusCode::NOT_FOUND.into_response());
    };
    let provider = provider(&app, &org.0).await?;
    Ok(cached_json(provider.run(|p| p.discovery()).await?))
}

async fn jwks(State(app): State<AppState>, org: Option<OrgCtx>) -> Result<Response, Error> {
    let Some(org) = org else {
        return Ok(StatusCode::NOT_FOUND.into_response());
    };
    let now = app.now();
    let provider = provider(&app, &org.0).await?;
    Ok(cached_json(provider.run(move |p| p.jwks(now)).await?))
}

// ---- authorize and consent --------------------------------------------------------------------------------------

/// A forced re-authentication asks the sign-in page for a password, it does not end the session first: this
/// endpoint is reached cross-site by design, so any page could otherwise sign a victim out with a link.
/// `POST /login` replaces the session once the password checks out.
fn login_path(next_path: &str, reauthenticate: bool) -> String {
    let reauth = if reauthenticate {
        format!("&{}=1", super::auth::REAUTH_PARAM)
    } else {
        String::new()
    };
    format!("/login?next={}{reauth}", encode_query_param(next_path))
}

const ENROL_PATH: &str = "/login/enrol";
const MAX_REPLAYED_QUERY: usize = 8 * 1024;

/// OIDC Core 3.1.2.1: the request may arrive as a POST. It is replayed as the GET it stands for, because
/// `SameSite=Lax` withholds the session cookie from a cross-site POST and the GET is the one place that decides.
async fn authorize_post(params: Params) -> Result<Response, Error> {
    let query: Vec<String> = params
        .pairs
        .iter()
        .map(|(name, value)| format!("{}={}", oidc::form_encode(name), oidc::form_encode(value)))
        .collect();
    let query = query.join("&");
    if query.len() > MAX_REPLAYED_QUERY {
        return Err(Error::status(StatusCode::URI_TOO_LONG));
    }
    let location = format!("{}?{query}", oidc::AUTHORIZE_PATH);
    Ok(no_leak(
        (StatusCode::SEE_OTHER, [(header::LOCATION, location)]).into_response(),
    ))
}

async fn authorize(State(app): State<AppState>, mut params: Params) -> Result<Response, Error> {
    let provider = params.provider(&app).await?;
    let session = params.session(&app).await;
    let (now, source_ip) = (app.now(), params.remote_addr());
    let request = params.authorize_request(&provider);
    let decided = {
        let (app, session, raw_query) = (app.clone(), session.clone(), params.raw_query.clone());
        provider
            .run(move |p| {
                oidc::reject_duplicate_parameters(raw_query.as_deref())?;
                p.authorize(&request, session.as_deref(), &source_ip, &app.marker, now)
            })
            .await
    };
    let outcome = match decided {
        Ok(outcome) => outcome,
        Err(error) => return params.failed(&app, error).await,
    };
    // The authorization code travels in the Location header or the form, so neither a cache nor a referrer may
    // keep it.
    let response = match outcome {
        AuthorizeOutcome::Deliver(delivery) => params.deliver(&app, delivery).await?,
        AuthorizeOutcome::ConsentRequired(location) | AuthorizeOutcome::ChooseAccount(location) => redirect(&location),
        AuthorizeOutcome::LoginRequired {
            next_path,
            reauthenticate,
        } => redirect(&login_path(&next_path, reauthenticate)),
        AuthorizeOutcome::EnrolmentRequired { next_path } => redirect(&with_next(ENROL_PATH, Some(&next_path))),
        // Someone with a factor signs in again with it, as `prompt=login` asks; someone without one sets one up.
        AuthorizeOutcome::SecondFactorRequired { app_slug, next_path } => {
            let user_id = session.as_ref().map_or(0, |session| session.user.id);
            let has_factor = provider
                .org
                .read(move |db| crate::mfa::requires_second_factor(db, user_id))
                .await?;
            if has_factor {
                redirect(&login_path(&next_path, true))
            } else {
                redirect(&format!(
                    "{}&app={}",
                    with_next(ENROL_PATH, Some(&next_path)),
                    encode_query_param(&app_slug)
                ))
            }
        }
        // Switching account is that same re-authentication, for the same reason.
        AuthorizeOutcome::AccessDenied {
            application_name,
            signed_in_as,
            next_path,
        } => with_status(
            StatusCode::FORBIDDEN,
            render(&AccessDeniedPage {
                page: params.take(&app).await?,
                application_name,
                signed_in_as,
                switch_account_url: login_path(&next_path, true),
            }),
        )?,
    };
    Ok(no_leak(response))
}

async fn consent(State(app): State<AppState>, mut params: Params) -> Result<Response, Error> {
    let provider = params.provider(&app).await?;
    let session = params.session(&app).await;
    let (now, request) = (app.now(), params.authorize_request(&provider));
    let posted = params.parts.method == Method::POST;
    let (allow, marked) = (posted && params.get("allow").is_some(), app.clone());
    let answer = provider
        .run(move |p| {
            if posted {
                p.consent_decision(&request, session.as_deref(), allow, &marked.marker, now)
            } else {
                p.consent_screen(&request, session.as_deref(), &marked.marker, now)
            }
        })
        .await;
    match answer {
        Ok(ConsentAnswer::Redirect(location)) => Ok(redirect(&location)),
        Ok(ConsentAnswer::Deliver(delivery)) => Ok(no_leak(params.deliver(&app, delivery).await?)),
        Ok(ConsentAnswer::Screen(screen)) => render(&ConsentPage {
            page: params.take(&app).await?,
            application_name: screen.application_name,
            scopes: screen.scopes,
            query: screen.query,
            acting_as: screen.acting_as,
        }),
        Err(error) => params.failed(&app, error).await,
    }
}

// ---- token, userinfo, revoke, device authorization: called by programs ------------------------------------------

async fn token(State(app): State<AppState>, mut params: Params) -> Result<Response, Error> {
    let provider = params.provider(&app).await?;
    // The servlet container merged the query string into the parameters and let it win, so an appended
    // ?code=... would decide what we redeem.
    if params.raw_query.is_some() {
        return Ok(oauth_error(400, OidcError::InvalidRequest));
    }
    let request = TokenRequest::from(
        &params.pairs,
        params.header(header::AUTHORIZATION),
        &params.remote_addr(),
    );
    let now = app.now();
    Ok(match provider.run(move |p| p.token(&request, now)).await? {
        TokenOutcome::Issued(body) => no_store_json(200, body),
        TokenOutcome::Failed {
            error,
            status,
            challenge,
        } => {
            let mut response = oauth_error(status, error);
            if challenge {
                response.headers_mut().insert(
                    header::WWW_AUTHENTICATE,
                    HeaderValue::from_static("Basic realm=\"oidc\""),
                );
            }
            response
        }
    })
}

/// A refusal never says why: expired, foreign, forged and deleted-account all get the same answer, so
/// nothing can be probed. GET and POST both; the token comes in the header or in a POST's form body
/// (RFC 6750 2.2), never in the query string, which ends up in logs.
async fn userinfo(
    State(app): State<AppState>,
    org: Option<OrgCtx>,
    edge: Edge,
    params: Params,
) -> Result<Response, Error> {
    let Some(org) = org else {
        return Ok(StatusCode::NOT_FOUND.into_response());
    };
    let unauthorized = |error: &str| {
        (
            StatusCode::UNAUTHORIZED,
            [
                (header::WWW_AUTHENTICATE, format!("Bearer error=\"{error}\"")),
                (header::CACHE_CONTROL, "no-store".to_string()),
            ],
        )
            .into_response()
    };
    let in_header = oidc::bearer_token(params.header(header::AUTHORIZATION)).map(String::from);
    // The query string's parameters come first in `pairs`, so what follows them was in the body.
    let named = params.all("access_token");
    let query = params.raw_query.as_deref().unwrap_or_default();
    let in_query = parse_urlencoded(query.as_bytes())
        .iter()
        .filter(|(name, _)| name == "access_token")
        .count();
    let token = match (in_header, &named[in_query..]) {
        (Some(token), []) => token,
        (None, [token]) if in_query == 0 && !token.trim().is_empty() => token.clone(),
        _ => return Ok(unauthorized("invalid_request")),
    };
    let now = app.now();
    let provider = provider(&app, &org.0).await?;
    let claims = provider
        .run(move |p| p.userinfo(&token, &edge.remote_addr, now))
        .await?;
    // Never cached: it describes a person, and the answer changes when their account does.
    Ok(match claims {
        Some(claims) => no_store_json(200, Value::Object(claims).to_string()),
        None => unauthorized("invalid_token"),
    })
}

/// RFC 7009 token revocation, for the `cli` client's refresh tokens. Any other token is answered 200 and
/// left alone, as the RFC asks, so the answer reveals nothing.
async fn revoke(State(app): State<AppState>, mut params: Params) -> Result<Response, Error> {
    let org: OrgCtx = params.take(&app).await?;
    let token = params.get("token").filter(|token| !token.trim().is_empty());
    let (Some(token), None) = (token, &params.raw_query) else {
        return Ok(oauth_error(400, OidcError::InvalidRequest));
    };
    if params.get("client_id").as_deref() == Some(oidc::CLI_CLIENT_ID) {
        let now = app.now();
        org.write(move |tx| oidc::revoke_by_refresh_token(tx, &token, now))
            .await?;
    }
    Ok(no_store_json(200, "{}".into()))
}

/// RFC 8628 §3.1: a script asks to be authorized and is told which code a person should approve, and where.
async fn device_authorization(State(app): State<AppState>, mut params: Params) -> Result<Response, Error> {
    let provider = params.provider(&app).await?;
    // Same reason as the token endpoint: a query string would win over the form body.
    if params.raw_query.is_some() {
        return Ok(oauth_error(400, OidcError::InvalidRequest));
    }
    if params.get("client_id").as_deref() != Some(oidc::CLI_CLIENT_ID) {
        return Ok(oauth_error(401, OidcError::InvalidClient));
    }
    let scope = params.get("scope").unwrap_or_default();
    let requested = ApiScope::parse_known(&scope);
    // Unknown values beside known ones are dropped (RFC 6749 §3.3); only unknown ones is a typo, and
    // treating it as "nothing requested" would offer the approver every scope there is.
    if requested.is_empty() && !scope.trim().is_empty() {
        return Ok(oauth_error(400, OidcError::InvalidScope));
    }
    let (ip, now) = (params.client_ip(), app.now());
    let user_agent = params.header(header::USER_AGENT).unwrap_or_default().to_string();
    let verification_uri = format!("{}{DEVICE_PAGE}", provider.issuer);
    let issued = provider
        .run(move |p| p.issue_device_authorization(&requested, &ip, &user_agent, now))
        .await?;
    let user_code = oidc::display_user_code(&issued.user_code);
    Ok(no_store_json(
        200,
        oidc::ordered_json(&[
            ("device_code", json!(issued.device_code)),
            ("user_code", json!(user_code)),
            ("verification_uri", json!(verification_uri)),
            (
                "verification_uri_complete",
                json!(format!("{verification_uri}?code={user_code}")),
            ),
            ("expires_in", json!(issued.expires_in_seconds)),
            ("interval", json!(issued.interval_seconds)),
        ]),
    ))
}

// ---- /device: where a person approves a script's device authorization -------------------------------------------
// The code is always typed or confirmed, never acted on from the link alone, so a phished link cannot approve
// anything by itself.

const EXPIRED: &str = "This code has expired or was already used.";
const NOTHING_CHOSEN: &str = "Choose at least one scope.";
const TOO_MANY: &str = "Too many codes tried. Wait a few minutes, then try again.";

/// One checkbox on the approval screen.
pub struct ScopeChoice {
    pub value: &'static str,
    pub area: &'static str,
    pub dangerous: bool,
    pub checked: bool,
    /// The first choice of its area: the area's heading goes above it.
    pub starts_area: bool,
}

/// The approval screen: who is asking, from where, for what, and whether this person may say yes.
pub struct DeviceApprovalView {
    pub id: i64,
    pub user_code: String,
    pub client_name: &'static str,
    pub request_ip: String,
    pub request_user_agent: String,
    pub requested_ago: String,
    pub choices: Vec<ScopeChoice>,
    pub requested_some: bool,
    pub admin: bool,
}

fn ago(minutes: i64) -> String {
    match minutes {
        ..1 => "just now".into(),
        1 => "1 minute ago".into(),
        more => format!("{more} minutes ago"),
    }
}

impl DeviceApprovalView {
    /// Requested scopes start ticked, so approving as-is grants the request; the pool starts empty.
    fn of(pending: &DeviceAuthorization, age_seconds: i64, admin: bool) -> DeviceApprovalView {
        let requested = pending.requested();
        let offered = oidc::offered_scopes(&requested);
        let choices = offered
            .iter()
            .enumerate()
            .map(|(index, scope)| ScopeChoice {
                value: scope.value(),
                area: scope.area(),
                dangerous: scope.is_dangerous(),
                checked: !requested.is_empty(),
                starts_area: index == 0 || offered[index - 1].area() != scope.area(),
            })
            .collect();
        DeviceApprovalView {
            id: pending.id,
            user_code: oidc::display_user_code(&pending.user_code),
            client_name: oidc::CLI_CLIENT_NAME,
            request_ip: pending.request_ip.clone(),
            request_user_agent: pending.request_user_agent.clone(),
            requested_ago: ago(age_seconds / 60),
            choices,
            requested_some: !requested.is_empty(),
            admin,
        }
    }
}

async fn enter_code(
    params: &mut Params,
    app: &AppState,
    status: StatusCode,
    error: Option<&str>,
) -> Result<Response, Error> {
    let view = EnterCodePage {
        page: params.take(app).await?,
        code: params.get("code").unwrap_or_default(),
        error: error.map(String::from),
    };
    with_status(status, render(&view))
}

async fn done(params: &mut Params, app: &AppState, approved: bool) -> Result<Response, Error> {
    render(&DeviceDonePage {
        page: params.take(app).await?,
        approved,
    })
}

async fn device_enter_code(State(app): State<AppState>, mut params: Params) -> Result<Response, Error> {
    enter_code(&mut params, &app, StatusCode::OK, None).await
}

/// What every `/device` POST starts with: a fresh sign-in (a stale one signs in again and the post is sent
/// once more, see `web::resume`; one too large to keep comes back to the code form) and the pending
/// authorization the typed code names, with whether this person may approve it.
struct Review {
    org: OrgCtx,
    session: Arc<Session>,
    pending: Option<DeviceAuthorization>,
    admin: bool,
}

async fn review(params: &mut Params, app: &AppState) -> Result<Review, Error> {
    let SignedIn(session) = params.take(app).await?;
    let org: OrgCtx = params.take(app).await?;
    let code = params.get("code").unwrap_or_default();
    let return_to = format!("{DEVICE_PAGE}?code={}", encode_query_param(&code));
    app.require_fresh(&session, &return_to)?;
    let (now, user_id) = (app.now(), session.user.id);
    let (pending, admin) = org
        .read(move |db| {
            Ok((
                oidc::find_pending_device_authorization(db, &code, now)?,
                accounts::has_admin_access(db, user_id)?,
            ))
        })
        .await?;
    Ok(Review {
        org,
        session,
        pending,
        admin,
    })
}

async fn approval_page(
    params: &mut Params,
    app: &AppState,
    (pending, admin): (&DeviceAuthorization, bool),
    refusal: Option<String>,
) -> Result<Response, Error> {
    let age = app.now().epoch_second() - pending.inserted_at.epoch_second();
    let status = match refusal {
        Some(_) => StatusCode::UNPROCESSABLE_ENTITY,
        None => StatusCode::OK,
    };
    let view = DeviceApprovePage {
        page: params.take(app).await?,
        view: DeviceApprovalView::of(pending, age, admin),
        error: refusal,
    };
    with_status(status, render(&view))
}

async fn device_review(State(app): State<AppState>, mut params: Params) -> Result<Response, Error> {
    let found = review(&mut params, &app).await?;
    // Per person as well as per address: guessing codes from many addresses still hits this bucket.
    let bucket = format!("user:{}", found.session.user.id);
    if !app.limits.is_available("device-code", &bucket) {
        return enter_code(&mut params, &app, StatusCode::TOO_MANY_REQUESTS, Some(TOO_MANY)).await;
    }
    let Some(pending) = found.pending else {
        app.limits.try_consume("device-code", &bucket);
        return enter_code(&mut params, &app, StatusCode::NOT_FOUND, Some(EXPIRED)).await;
    };
    approval_page(&mut params, &app, (&pending, found.admin), None).await
}

async fn device_approve(
    State(app): State<AppState>,
    Path(id): Path<i64>,
    mut params: Params,
) -> Result<Response, Error> {
    let found = review(&mut params, &app).await?;
    let Some(pending) = found.pending.filter(|pending| pending.id == id) else {
        return enter_code(&mut params, &app, StatusCode::NOT_FOUND, Some(EXPIRED)).await;
    };
    if !found.admin {
        return with_status(StatusCode::FORBIDDEN, done(&mut params, &app, false).await);
    }
    let selection = match params.get("selection").as_deref() {
        None | Some("PICKED") => Selection::Picked,
        Some("ALL") => Selection::All,
        Some(_) => return Err(Error::status(StatusCode::BAD_REQUEST)),
    };
    let offered = oidc::offered_scopes(&pending.requested());
    let granted = match oidc::accept_scopes(&offered, &params.all("scope"), selection) {
        Ok(granted) if granted.is_empty() => Err(NOTHING_CHOSEN.to_string()),
        other => other,
    };
    let granted = match granted {
        Ok(granted) => granted,
        Err(refusal) => {
            return approval_page(&mut params, &app, (&pending, true), Some(refusal)).await;
        }
    };
    let (now, user_id) = (app.now(), found.session.user.id);
    let approved = found
        .org
        .write(move |tx| oidc::approve_device_authorization(tx, id, user_id, &granted, now))
        .await?;
    if approved {
        return done(&mut params, &app, true).await;
    }
    enter_code(&mut params, &app, StatusCode::NOT_FOUND, Some(EXPIRED)).await
}

async fn device_deny(State(app): State<AppState>, Path(id): Path<i64>, mut params: Params) -> Result<Response, Error> {
    let found = review(&mut params, &app).await?;
    if found.pending.is_none_or(|pending| pending.id != id) {
        return enter_code(&mut params, &app, StatusCode::NOT_FOUND, Some(EXPIRED)).await;
    }
    let now = app.now();
    found
        .org
        .write(move |tx| oidc::deny_device_authorization(tx, id, now))
        .await?;
    done(&mut params, &app, false).await
}

// ---- RP-initiated logout ----------------------------------------------------------------------------------------
// `/oidc/logout` has no side effects. Sessions end only at `/oidc/logout/confirm`, a same-site form carrying
// a CSRF token. Every parameter here is public, so a GET that ended sessions would make any <img> tag on the
// web a forced-logout button.

/// POST arrives cross-site, so `SameSite=Lax` usually withholds the session cookie.
async fn logout_form(State(app): State<AppState>, mut params: Params) -> Result<Response, Error> {
    let refusal = if params.parts.method == Method::POST {
        query_string_refusal(&params)
    } else {
        oidc::reject_duplicate_parameters(params.raw_query.as_deref()).err()
    };
    if let Some(refusal) = refusal {
        return params.failed(&app, refusal).await;
    }
    confirmation_screen(&app, params).await
}

/// The servlet container merged the query string into the parameters and let it win, as at `/oidc/token`.
fn query_string_refusal(params: &Params) -> Option<anyhow::Error> {
    let query = params.raw_query.as_ref()?;
    Some(ProtocolError::new(format!("Sign-out POST carried a query string: {query}")).into())
}

async fn confirmation_screen(app: &AppState, mut params: Params) -> Result<Response, Error> {
    let provider = params.provider(app).await?;
    let session = params.session(app).await;
    let request = LogoutRequest::from(&params.pairs, &params.remote_addr());
    let now = app.now();
    let resolved = {
        let (request, session) = (request.clone(), session.clone());
        provider
            .run(move |p| p.resolve_logout(&request, session.as_deref(), now))
            .await
    };
    let target = match resolved {
        Ok(target) => target,
        Err(error) => return params.failed(app, error).await,
    };
    // Repeated back as hidden fields so the confirmation can re-derive everything for itself.
    let view = LogoutConfirmPage {
        page: params.take(app).await?,
        application_name: target.application.as_ref().map(|a| a.name.clone()),
        unconfirmed_application: target.application.is_none() && request.names_an_application(),
        signed_in: session.is_some(),
        login: session.map(|s| s.user.login.clone()).unwrap_or_default(),
        destination: target.destination_or_sign_in(),
        id_token_hint: request.id_token_hint,
        client_id: request.client_id,
        post_logout_redirect_uri: request.post_logout_redirect_uri,
        state: request.state,
    };
    Ok(no_leak(render(&view)?))
}

async fn logout_confirm(State(app): State<AppState>, mut params: Params) -> Result<Response, Error> {
    if let Some(smuggled) = query_string_refusal(&params) {
        return params.failed(&app, smuggled).await;
    }
    let provider = params.provider(&app).await?;
    let session = params.session(&app).await;
    let (now, source_ip) = (app.now(), params.remote_addr());
    // Re-resolved from the submitted parameters: the hidden fields came back through a browser, so they are
    // exactly as untrusted as the original query was.
    let request = LogoutRequest::from(&params.pairs, &source_ip);
    let resolved = {
        let session = session.clone();
        provider
            .run(move |p| p.resolve_logout(&request, session.as_deref(), now))
            .await
    };
    let target = match resolved {
        Ok(target) => target,
        Err(error) => return params.failed(&app, error).await,
    };
    // Read what the sign-out will still need before ending the session that makes it readable.
    let frames = sign_out_frames(&provider, session.as_deref()).await?;
    if let Some(cookie) = SESSION_COOKIE.read_single(&params.parts.headers) {
        accounts::logout(&provider.org, &cookie).await?;
    }
    let destination = target.destination_or_sign_in();
    let cascade = super::saml::cascade_leg(&app, &provider.org, session.as_deref(), Some(destination.clone())).await;
    provider
        .run(move |p| p.record_logout_completed(&target, session.as_deref(), &source_ip, now))
        .await?;
    let mut response = sign_out_response(params.take(&app).await?, frames, destination, cascade)?;
    let cleared =
        HeaderValue::from_str(&SESSION_COOKIE.cleared(&app)).map_err(|e| anyhow::anyhow!("cookie header: {e}"))?;
    response.headers_mut().append(header::SET_COOKIE, cleared);
    Ok(no_leak(response))
}

/// Java SignOutJourney.begin: the front-channel frame addresses of the applications this browser session
/// signed in to. Call before ending the session: afterwards its rows are closed and nothing is found.
pub async fn sign_out_frames(provider: &Provider, session: Option<&Session>) -> anyhow::Result<Vec<String>> {
    match session {
        Some(session) => frame_urls(provider, session.session_token_id, None).await,
        None => Ok(Vec::new()),
    }
}

/// The frame addresses of one browser session, narrowed to one client (row id) for a disconnect.
pub async fn frame_urls(
    provider: &Provider,
    session_token_id: i64,
    client_row_id: Option<i64>,
) -> anyhow::Result<Vec<String>> {
    let issuer = provider.issuer.clone();
    provider
        .org
        .read(move |db| {
            let targets = oidc::frontchannel_targets(db, session_token_id, client_row_id)?;
            Ok(targets.iter().map(|t| t.frame_url(&issuer)).collect())
        })
        .await
}

/// Java ConnectedApplicationsController.disconnectOidc: the page that loads the frames, then moves on to
/// `continue_url`. The person stays signed in here: only the application loses its session.
pub fn disconnect_frames_response(page: Page, frames: Vec<String>, continue_url: &str) -> Result<Response, Error> {
    render(&FrontChannelLogoutPage {
        page: without_banner(page),
        frames,
        message: "Disconnecting…",
        subtitle: "Telling the application it is no longer connected. You stay signed in here.",
        continue_url: Some(continue_url.to_string()),
        continue_form: None,
    })
    .map(no_leak)
}

/// Java SignOutJourney.finish, once the session has ended: what the browser does next is the first leg of
/// the SAML logout cascade when there is one (`cascade`, from `web::saml::cascade_leg`), else `destination`.
/// With front-channel frames to load first, the frames page moves on to that leg or address afterwards.
pub fn sign_out_response(
    page: Page,
    frames: Vec<String>,
    destination: String,
    cascade: Option<SloDelivery>,
) -> Result<Response, Error> {
    let (continue_url, continue_form) = match cascade {
        Some(delivery) if frames.is_empty() => {
            return super::saml::deliver_logout_request(page, delivery);
        }
        Some(SloDelivery::Redirect { location }) => (location, None),
        Some(SloDelivery::Post {
            destination,
            message,
            relay_state,
        }) => (
            destination.clone(),
            Some(ContinueForm {
                destination,
                saml_request: message,
                relay_state,
            }),
        ),
        None if frames.is_empty() => return Ok(redirect(&destination)),
        None => (destination, None),
    };
    render(&FrontChannelLogoutPage {
        page: without_banner(page),
        frames,
        message: "Signing you out…",
        subtitle: "Telling the applications you used that this session has ended.",
        continue_url: Some(continue_url),
        continue_form,
    })
    .map(no_leak)
}

/// The page was read before the session ended, and this page posts no form a banner could carry its CSRF in.
fn without_banner(mut page: Page) -> Page {
    page.chrome.banner = None;
    page
}

// ---- views ------------------------------------------------------------------------------------------------------

#[derive(Template)]
#[template(path = "oidc/form-post.html")]
struct FormPostPage {
    page: Page,
    action: String,
    fields: Vec<(String, String)>,
}

#[derive(Template)]
#[template(path = "oidc/protocol-error.html")]
pub struct ProtocolErrorPage {
    pub page: Page,
    pub message: String,
}

#[derive(Template)]
#[template(path = "oidc/access-denied.html")]
pub struct AccessDeniedPage {
    pub page: Page,
    pub application_name: String,
    pub signed_in_as: String,
    pub switch_account_url: String,
}

#[derive(Template)]
#[template(path = "oidc/consent.html")]
pub struct ConsentPage {
    pub page: Page,
    pub application_name: String,
    pub scopes: Vec<ScopeRelease>,
    pub query: String,
    pub acting_as: Option<String>,
}

#[derive(Template)]
#[template(path = "oidc/logout-confirm.html")]
pub struct LogoutConfirmPage {
    pub page: Page,
    pub application_name: Option<String>,
    /// The request spoke for an application we could not identify, or one with sign-out switched off.
    pub unconfirmed_application: bool,
    pub signed_in: bool,
    pub login: String,
    pub destination: String,
    pub id_token_hint: Option<String>,
    pub client_id: Option<String>,
    pub post_logout_redirect_uri: Option<String>,
    pub state: Option<String>,
}

/// The session has already ended by the time this renders; the frames only reach applications whose cookie
/// never comes to us.
#[derive(Template)]
#[template(path = "oidc/front-channel-logout.html")]
pub struct FrontChannelLogoutPage {
    pub page: Page,
    pub frames: Vec<String>,
    pub message: &'static str,
    pub subtitle: &'static str,
    pub continue_url: Option<String>,
    /// The SAML cascade leg of an HTTP-POST application: the form the page submits when the frames are done.
    pub continue_form: Option<ContinueForm>,
}

pub struct ContinueForm {
    pub destination: String,
    pub saml_request: String,
    pub relay_state: Option<String>,
}

impl FrontChannelLogoutPage {
    fn continue_or_home(&self) -> &str {
        self.continue_url.as_deref().unwrap_or("/")
    }
}

#[derive(Template)]
#[template(path = "device/enter-code.html")]
pub struct EnterCodePage {
    pub page: Page,
    pub code: String,
    pub error: Option<String>,
}

#[derive(Template)]
#[template(path = "device/approve.html")]
pub struct DeviceApprovePage {
    pub page: Page,
    pub view: DeviceApprovalView,
    pub error: Option<String>,
}

#[derive(Template)]
#[template(path = "device/done.html")]
pub struct DeviceDonePage {
    pub page: Page,
    pub approved: bool,
}

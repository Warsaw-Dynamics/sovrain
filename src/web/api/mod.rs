//! The admin API under `/api/v1`: bearer tokens only, never cookies. This file authenticates every call, checks
//! the scope its route declared, limits calls per grant, records each authorized call and holds what every
//! endpoint module shares (route table, JSON bodies, error answers); the decisions are in `crate::oidc`.
//! Endpoints: `users` (with invites), `groups`, `apps`, `oidc`; SAML and SCIM slot in as `saml` and `scim`.
//! Java: web/api/ApiAuthInterceptor, ApiError, ApiErrorAdvice, RequiresScope, api/usage/ApiUsageRecorder.

mod apps;
mod groups;
mod oidc;
mod saml;
mod users;

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use axum::Router;
use axum::extract::{FromRequest, FromRequestParts, MatchedPath, Request};
use axum::handler::Handler;
use axum::http::header::{self, HeaderMap, HeaderValue};
use axum::http::request::Parts;
use axum::http::{Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{MethodRouter, any};
use serde::Serialize;
use serde::de::DeserializeOwned;

use super::{App, AppState, Edge, Error};
use crate::domain::{Refusal, refusal_of, users::INVITE_MAIL_LIMIT_REACHED};
use crate::oidc::{ApiCall, ApiPrincipal, ApiRejection, ApiScope, UsageBuffer};
use crate::tenancy::OrgHandle;

const UNKNOWN_PATHS: &str = "/api/{*path}";
const CROSS_ORIGIN_METHODS: &str = "GET,POST,PUT,PATCH,DELETE";
const FLUSH_EVERY: Duration = Duration::from_secs(5);

pub fn routes() -> Router<AppState> {
    // Nothing mapped: the authenticated caller gets the ordinary 404, and nobody else learns which paths exist.
    let known = Routes::new()
        .merge(users::routes())
        .merge(groups::routes())
        .merge(apps::routes())
        .merge(oidc::routes())
        .merge(saml::routes());
    with_api_layers(
        known
            .into_router()
            .route(UNKNOWN_PATHS, any(unknown).options(preflight)),
    )
}

/// What every router under `/api` carries: usage recording and CORS. Bearer tokens, never cookies, so any
/// origin may call; a browser cannot be tricked into sending one.
pub fn with_api_layers(routes: Router<AppState>) -> Router<AppState> {
    routes
        .layer(middleware::from_fn(record_usage))
        .layer(middleware::from_fn(super::oidc::allow_any_origin))
}

async fn unknown() -> Error {
    Error::not_found()
}

async fn preflight(headers: HeaderMap) -> Response {
    super::oidc::preflight_answer(&headers, CROSS_ORIGIN_METHODS)
}

/// The routes of the API, each with the scope it needs: adding one declares the scope, so a route cannot exist
/// without one. Paths are relative to `/api/v1`; every path also answers the CORS preflight.
#[derive(Default)]
pub struct Routes(BTreeMap<String, MethodRouter<AppState>>);

macro_rules! route_methods {
    ($($method:ident => $verb:ident),+ $(,)?) => {$(
        pub fn $method<H: Handler<T, AppState>, T: 'static>(
            self,
            path: &str,
            scope: ApiScope,
            h: H,
        ) -> Routes {
            self.add(Method::$verb, path, scope, |methods| methods.$method(h))
        }
    )+};
}

impl Routes {
    pub fn new() -> Routes {
        Routes::default()
    }

    pub fn merge(mut self, other: Routes) -> Routes {
        self.0.extend(other.0);
        self
    }

    pub fn into_router(self) -> Router<AppState> {
        self.0
            .into_iter()
            .fold(Router::new(), |router, (path, methods)| router.route(&path, methods))
    }

    fn add(
        mut self,
        verb: Method,
        path: &str,
        scope: ApiScope,
        attach: impl FnOnce(MethodRouter<AppState>) -> MethodRouter<AppState>,
    ) -> Routes {
        let full = format!("/api/v1{path}");
        requires_scope(&format!("{verb} {full}"), scope);
        let methods = self
            .0
            .remove(&full)
            .unwrap_or_else(|| MethodRouter::new().options(preflight));
        self.0.insert(full, attach(methods));
        self
    }

    route_methods! {
        get => GET,
        post => POST,
        put => PUT,
        patch => PATCH,
        delete => DELETE,
    }
}

/// The scope each route needs, by `METHOD pattern` (Java `@RequiresScope`). A route under `/api` that
/// declared none is refused with 500 before its handler runs.
static ROUTE_SCOPES: RwLock<Option<HashMap<String, ApiScope>>> = RwLock::new(None);

/// Declares the scope of a route, e.g. `requires_scope("GET /api/v1/users/{id}", ApiScope::UsersRead)`.
/// Call it where the route is added.
pub fn requires_scope(route: &str, scope: ApiScope) {
    let mut scopes = ROUTE_SCOPES.write().expect("API scope table lock");
    scopes.get_or_insert_with(HashMap::new).insert(route.to_string(), scope);
}

fn scope_of(route: &str) -> Option<ApiScope> {
    let scopes = ROUTE_SCOPES.read().expect("API scope table lock");
    scopes.as_ref().and_then(|scopes| scopes.get(route).copied())
}

/// Who is calling the API, through which grant, using which scope. Handlers take it as an extractor.
#[derive(Clone)]
pub struct ApiCaller {
    pub principal: ApiPrincipal,
    pub scope: ApiScope,
    org_slug: String,
    usage: Arc<UsageBuffer>,
    at: crate::tenancy::Ts,
}

impl FromRequestParts<AppState> for ApiCaller {
    type Rejection = Error;

    async fn from_request_parts(parts: &mut Parts, _app: &AppState) -> Result<Self, Error> {
        let caller = parts.extensions.get::<ApiCaller>().cloned();
        caller
            .ok_or_else(|| anyhow::anyhow!("No API principal on {}; is the route under /api?", parts.uri.path()).into())
    }
}

/// The body of every API error, shaped like an OAuth error so one client parser handles both.
pub fn error(status: StatusCode, error: &str, description: &str) -> Response {
    let body = serde_json::json!({ "error": error, "error_description": description });
    (status, axum::Json(body)).into_response()
}

/// What a handler answers: the JSON body, or the refusal rendered as `{error, error_description}`.
pub type ApiResult<T> = Result<T, ApiError>;

/// Java ApiErrorAdvice: a rule's refusal (404 for an unknown thing, 422 for a refused one), a bad request,
/// or a fault, which the chain renders as 500.
pub enum ApiError {
    Failed(anyhow::Error),
    /// 400 `invalid_request`: the request is not what the endpoint takes.
    BadRequest(String),
    /// Anything else with its own status and `error` code (403 `insufficient_scope`, 429 `rate_limited`).
    Answer(Box<Response>),
}

impl From<anyhow::Error> for ApiError {
    fn from(error: anyhow::Error) -> ApiError {
        ApiError::Failed(error)
    }
}

impl From<Error> for ApiError {
    fn from(error: Error) -> ApiError {
        ApiError::Answer(Box::new(error.into_response()))
    }
}

impl From<Refusal> for ApiError {
    fn from(refusal: Refusal) -> ApiError {
        ApiError::Failed(refusal.into())
    }
}

impl ApiError {
    /// A value that is not in the form the endpoint takes, e.g. a number that is not one.
    pub fn bad_value() -> ApiError {
        ApiError::BadRequest("A value in the request is not in the form this endpoint expects.".into())
    }

    pub fn missing(field: &str) -> ApiError {
        let message = format!("The request body is not the JSON this endpoint expects: Send '{field}'");
        ApiError::BadRequest(message)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let failure = match self {
            ApiError::Answer(response) => return *response,
            ApiError::BadRequest(message) => {
                return error(StatusCode::BAD_REQUEST, "invalid_request", &message);
            }
            ApiError::Failed(failure) => failure,
        };
        match refusal_of(&failure) {
            Some(Refusal::NotFound(message)) => error(StatusCode::NOT_FOUND, "not_found", message),
            Some(Refusal::Rejected(message)) if message == INVITE_MAIL_LIMIT_REACHED => {
                error(StatusCode::TOO_MANY_REQUESTS, "rate_limited", message)
            }
            Some(Refusal::Rejected(message) | Refusal::NotAllowed(message)) => {
                error(StatusCode::UNPROCESSABLE_ENTITY, "refused", message)
            }
            _ => Error::Internal(failure).into_response(),
        }
    }
}

/// A request body, read as Java's Jackson read it: unknown members and wrong types are refused with 400.
/// An empty body is refused too; take [`MaybeBody`] where the body may be left out.
pub struct Body<T>(pub T);

pub struct MaybeBody<T>(pub Option<T>);

async fn read_json<T: DeserializeOwned>(request: Request, state: &AppState) -> ApiResult<Option<T>> {
    let bytes = axum::body::Bytes::from_request(request, state)
        .await
        .map_err(|_| ApiError::bad_value())?;
    if bytes.iter().all(u8::is_ascii_whitespace) {
        return Ok(None);
    }
    serde_json::from_slice(&bytes).map(Some).map_err(|error| {
        ApiError::BadRequest(format!(
            "The request body is not the JSON this endpoint expects: {error}"
        ))
    })
}

impl<T: DeserializeOwned> FromRequest<AppState> for Body<T> {
    type Rejection = ApiError;

    async fn from_request(request: Request, state: &AppState) -> ApiResult<Body<T>> {
        let body = read_json(request, state).await?;
        let missing = || {
            ApiError::BadRequest(
                "The request body is not the JSON this endpoint expects: Required request body is missing".into(),
            )
        };
        body.map(Body).ok_or_else(missing)
    }
}

impl<T: DeserializeOwned> FromRequest<AppState> for MaybeBody<T> {
    type Rejection = ApiError;

    async fn from_request(request: Request, state: &AppState) -> ApiResult<MaybeBody<T>> {
        read_json(request, state).await.map(MaybeBody)
    }
}

/// One page of a list; `next_cursor` is null on the last page.
#[derive(Serialize)]
pub struct Page<T> {
    pub items: Vec<T>,
    pub next_cursor: Option<String>,
}

/// A path variable or query value that must be a number.
pub fn number(text: &str) -> ApiResult<i64> {
    text.parse().map_err(|_| ApiError::bad_value())
}

fn refusal(rejection: &ApiRejection, cross_origin: bool) -> Box<Response> {
    let status = StatusCode::from_u16(rejection.status()).unwrap_or(StatusCode::FORBIDDEN);
    let mut response = (status, axum::Json(rejection.body())).into_response();
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    let challenge = rejection.challenge();
    if let Some(Ok(challenge)) = challenge.map(|value| HeaderValue::from_str(&value)) {
        headers.insert(header::WWW_AUTHENTICATE, challenge);
    }
    if cross_origin {
        headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
    }
    Box::new(response)
}

/// Java ApiAuthInterceptor: authenticates every `/api` call by its bearer token alone and checks, on every
/// call, that the grant is still active, its user still an admin, and the route's scope granted. Puts the
/// caller into the request for the handler.
pub async fn authenticate(app: &App, org: Option<&Arc<OrgHandle>>, request: &mut Request) -> Result<(), Box<Response>> {
    let cross_origin = request.headers().contains_key(header::ORIGIN);
    let refuse = |rejection: ApiRejection| refusal(&rejection, cross_origin);
    // A preflight carries no credentials by design.
    if request.method() == Method::OPTIONS {
        return Ok(());
    }
    let Some(org) = org else {
        return Err(refuse(ApiRejection::NoOrganization));
    };
    let failed = |error: anyhow::Error| {
        tracing::error!("API authentication failed: {error:#}");
        Box::new(StatusCode::INTERNAL_SERVER_ERROR.into_response())
    };
    let authorization = request.headers().get(header::AUTHORIZATION);
    let token = crate::oidc::bearer_token(authorization.and_then(|value| value.to_str().ok())).map(String::from);
    let now = app.now();
    let provider = super::oidc::provider(app, org).await.map_err(failed)?;
    let principal = provider
        .run(move |p| p.authenticate_api(token.as_deref(), now))
        .await
        .map_err(failed)?
        .map_err(refuse)?;
    let pattern = request.extensions().get::<MatchedPath>();
    let pattern = pattern.map(|matched| matched.as_str().to_string());
    if pattern.as_deref().is_none_or(|p| p == UNKNOWN_PATHS) {
        return Ok(());
    }
    let route = format!("{} {}", request.method(), pattern.unwrap_or_default());
    let required = scope_of(&route);
    crate::oidc::api_scope(&principal.grant.scope_list(), required, &route).map_err(refuse)?;
    let grant_key = format!("grant:{}", principal.grant.external_id);
    if !app.limits.try_consume("api", &grant_key) {
        return Err(refuse(ApiRejection::RateLimited));
    }
    if let Some(scope) = required {
        request.extensions_mut().insert(ApiCaller {
            principal,
            scope,
            org_slug: org.slug().to_string(),
            usage: app.api_usage.clone(),
            at: app.now(),
        });
    }
    Ok(())
}

/// Reports each authorized call once its status is known; never blocks the request.
async fn record_usage(request: Request, next: Next) -> Response {
    let caller = request.extensions().get::<ApiCaller>().cloned();
    let method = request.method().to_string();
    let pattern = request.extensions().get::<MatchedPath>();
    let path_template = pattern.map(|matched| matched.as_str().to_string());
    let edge = request.extensions().get::<Edge>();
    let ip = edge.map(|edge| edge.client_ip.clone()).unwrap_or_default();
    let response = next.run(request).await;
    if let Some(caller) = caller {
        let call = ApiCall {
            grant_id: caller.principal.grant.id,
            at: caller.at,
            method,
            path_template: path_template.unwrap_or_default(),
            scope: caller.scope,
            status: response.status().as_u16(),
            ip,
        };
        caller.usage.record(&caller.org_slug, call);
    }
    response
}

/// Writes the buffered calls, one transaction per organization. Calls of an organization that no longer
/// exists are dropped.
pub async fn flush_usage(app: &App) {
    let mut by_slug: HashMap<String, Vec<ApiCall>> = HashMap::new();
    for (slug, call) in app.api_usage.drain() {
        by_slug.entry(slug).or_default().push(call);
    }
    for (slug, calls) in by_slug {
        let (count, now) = (calls.len(), app.now());
        let written = match app.tenancy.enter(&slug).await {
            Ok(Some(org)) => org.write(move |tx| crate::oidc::write_usage(tx, &calls, now)).await,
            Ok(None) => {
                tracing::info!("Dropped {count} API usage rows for org {slug}, which no longer exists");
                Ok(())
            }
            Err(error) => Err(error),
        };
        if let Err(error) = written {
            tracing::warn!("Dropped {count} API usage rows for org {slug}: {error:#}");
        }
    }
}

pub async fn flush_usage_forever(app: AppState) {
    loop {
        tokio::time::sleep(FLUSH_EVERY).await;
        flush_usage(&app).await;
    }
}

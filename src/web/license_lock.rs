use askama::Template;
use axum::extract::{MatchedPath, Request, State};
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

use crate::license::{LockReason, Variant};
use crate::web::AppState;

#[rustfmt::skip]
pub const ALLOWED_WHILE_LOCKED: &[&str] = &[
    "/ready",
    "/login", "/logout",
    "/login/reset", "/login/reset/confirm", "/login/reset/code", "/login/reset/password", "/login/ask-admin",
    "/login/verify/lost", "/login/recover", "/login/recover/begin", "/login/recover/confirm",
    "/login/verify", "/login/enrol", "/login/enrol/totp", "/login/enrol/totp/confirm", "/login/enrol/keys",
    "/login/enrol/passkeys", "/login/enrol/keys/confirm", "/login/enrol/skip", "/login/resume",
    "/admin/license", "/admin/license/billing", "/admin/license/trial-notice/close",
    "/admin/organization", "/admin/organization/delete", "/admin/organization/cancel",
    "/admin/organization/accept-terms",
];

const LICENSE_PAGE: &str = "/admin/license";

#[derive(Clone, Debug, PartialEq)]
pub struct LockedOrganization {
    pub reason: LockReason,
    pub variant: Variant,
}

#[derive(Template)]
#[template(path = "license-locked.html")]
struct Locked {
    heading: &'static str,
    reason: String,
    returns_when: &'static str,
}

pub async fn lock(State(app): State<AppState>, mut request: Request, next: Next) -> Response {
    let Some(gate) = app.license.clone() else {
        return next.run(request).await;
    };
    let host = super::request_host(&request);
    let Some(slug) = organization_of(&app, &host).await else {
        return next.run(request).await;
    };
    let reason = match gate.state(&app, &slug).await {
        Ok(crate::license::State::Locked { reason }) => reason,
        _ => return next.run(request).await,
    };
    let path = request.uri().path().to_string();
    let method = request.method().clone();
    if (method == Method::GET || method == Method::HEAD)
        && let Some(asset) = super::assets::respond(&path, request.headers(), method == Method::HEAD)
    {
        return asset;
    }
    let locked = LockedOrganization { reason, variant: gate.variant() };
    let admin = is_admin(&app, &slug, request.headers()).await;
    let ended = if admin { None } else { end_session(&app, &slug, request.headers()).await };
    let response = if is_allowed(&request) {
        request.extensions_mut().insert(locked);
        next.run(request).await
    } else if wants_html(&request) && method == Method::GET && admin {
        super::redirect(LICENSE_PAGE)
    } else if wants_html(&request) {
        page(&locked)
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, axum::Json(serde_json::json!({ "error": "license_required" }))).into_response()
    };
    with_cleared_session(response, ended)
}

pub(super) async fn end_session(app: &AppState, slug: &str, headers: &HeaderMap) -> Option<String> {
    let cookie = super::SESSION_COOKIE.read_single(headers)?;
    match app.tenancy.org(slug).await {
        Ok(Some(org)) => {
            if let Err(error) = crate::domain::accounts::logout(&org, &cookie).await {
                tracing::error!("ending a member session of the locked organization {slug} failed: {error:#}");
            }
        }
        Ok(None) => {}
        Err(error) => tracing::error!("opening the locked organization {slug} to end a member session failed: {error:#}"),
    }
    Some(super::SESSION_COOKIE.cleared(app))
}

pub(super) fn with_cleared_session(mut response: Response, cleared: Option<String>) -> Response {
    if let Some(value) = cleared.and_then(|cookie| header::HeaderValue::from_str(&cookie).ok()) {
        response.headers_mut().append(header::SET_COOKIE, value);
    }
    response
}

fn is_allowed(request: &Request) -> bool {
    request
        .extensions()
        .get::<MatchedPath>()
        .is_some_and(|matched| ALLOWED_WHILE_LOCKED.contains(&matched.as_str()))
}

pub(super) async fn organization_of(app: &AppState, host: &str) -> Option<String> {
    let slug = app.tenancy.slug_for_host(host).await.ok()??;
    (crate::tenancy::slugs::is_valid(&slug) && app.tenancy.exists(&slug)).then_some(slug)
}

pub(super) fn wants_html(request: &Request) -> bool {
    let accept = request.headers().get(header::ACCEPT).and_then(|value| value.to_str().ok()).unwrap_or("");
    accept.contains("text/html") || (request.method() == Method::GET && accept.is_empty())
}

async fn is_admin(app: &AppState, slug: &str, headers: &HeaderMap) -> bool {
    match super::signed_in_admin(app, slug, headers).await {
        Ok(admin) => admin,
        Err(error) => {
            tracing::error!("checking the session of a locked organization {slug} failed: {error:#}");
            false
        }
    }
}

const CLOCK_RIGHT_AGAIN: &str = "the server clock shows the right time again";

pub fn members_locked_out(locked: &LockedOrganization) -> String {
    let until = match (&locked.reason, locked.variant) {
        (LockReason::ClockMovedBack, _) => CLOCK_RIGHT_AGAIN,
        (_, Variant::Cloud) => "billing details are added",
        (_, Variant::SelfHosted) => "a license is activated",
    };
    format!("This Sovrain is locked. Only administrators can sign in until {until}.")
}

fn returns_when(locked: &LockedOrganization) -> &'static str {
    match (&locked.reason, locked.variant) {
        (LockReason::ClockMovedBack, _) => CLOCK_RIGHT_AGAIN,
        (_, Variant::Cloud) => "billing details are added",
        (_, Variant::SelfHosted) => "a valid license is activated",
    }
}

pub fn page(locked: &LockedOrganization) -> Response {
    let heading = match (&locked.reason, locked.variant) {
        (LockReason::ClockMovedBack, _) | (_, Variant::Cloud) => "This Sovrain is locked",
        (_, Variant::SelfHosted) => "This Sovrain needs a license",
    };
    let page = Locked { heading, reason: reason_text(&locked.reason), returns_when: returns_when(locked) };
    let status = StatusCode::SERVICE_UNAVAILABLE;
    match page.render() {
        Ok(html) => (status, [(header::CONTENT_TYPE, "text/html; charset=utf-8"), (header::CACHE_CONTROL, "no-store")], html).into_response(),
        Err(_) => status.into_response(),
    }
}

fn reason_text(reason: &LockReason) -> String {
    match reason {
        LockReason::TrialEnded(at) => format!("The 30-day trial ended on {}.", &at.to_string()[..10]),
        LockReason::LicenseExpired(at) => format!("The license expired on {}.", &at.to_string()[..10]),
        LockReason::Unpaid(at) => format!("The payment for the period that started on {} is missing.", &at.to_string()[..10]),
        LockReason::Revoked => "The license of this organization was revoked.".to_string(),
        LockReason::ClockMovedBack => "The server clock was moved back, so the license cannot be checked.".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::path::{Path, PathBuf};

    use super::*;

    const ROUTE_CALL: &str = ".route(";

    fn sources(dir: &Path) -> Vec<String> {
        let mut found = Vec::new();
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                found.extend(sources(&path));
            } else if path.extension().is_some_and(|extension| extension == "rs") && !path.ends_with("license_lock.rs") {
                found.push(std::fs::read_to_string(&path).unwrap());
            }
        }
        found
    }

    fn literal_after(text: &str, start: usize) -> Option<String> {
        let rest = text[start..].strip_prefix('"')?;
        rest.split_once('"').map(|(literal, _)| literal.to_string())
    }

    fn constant(files: &[String], name: &str) -> Option<String> {
        let declaration = format!("const {name}: &str = ");
        files.iter().find_map(|file| {
            let at = file.find(&declaration)?;
            literal_after(file, at + declaration.len())
        })
    }

    fn first_argument(files: &[String], file: &str, start: usize) -> Option<String> {
        let rest = file[start..].trim_start();
        let offset = file.len() - rest.len();
        if rest.starts_with('"') {
            return literal_after(file, offset);
        }
        let name: String = rest.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
        if name.is_empty() || name.starts_with(|c: char| c.is_ascii_lowercase()) {
            return None;
        }
        Some(constant(files, &name).unwrap_or_else(|| panic!("the route constant {name} has no &str declaration")))
    }

    fn registered_routes() -> BTreeSet<String> {
        let files = sources(&PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src"));
        let mut routes = BTreeSet::new();
        for file in &files {
            for (at, _) in file.match_indices(ROUTE_CALL) {
                routes.extend(first_argument(&files, file, at + ROUTE_CALL.len()));
            }
        }
        routes
    }

    #[test]
    fn should_list_every_sign_in_and_license_route_as_allowed_while_locked() {
        // given
        let routes = registered_routes();
        // when
        let missing: Vec<&String> = routes
            .iter()
            .filter(|route| ["/login", "/logout", "/admin/license"].iter().any(|root| crate::web::is_under(route, root)))
            .filter(|route| !ALLOWED_WHILE_LOCKED.contains(&route.as_str()))
            .collect();
        // then
        assert!(routes.contains("/login/enrol/totp/confirm"), "{routes:?}");
        assert!(routes.contains("/login/verify"), "{routes:?}");
        assert!(missing.is_empty(), "sign-in or license routes missing from ALLOWED_WHILE_LOCKED: {missing:?}");
    }

    #[test]
    fn should_allow_only_routes_that_exist() {
        // given
        let routes = registered_routes();
        // when
        let unknown: Vec<&&str> = ALLOWED_WHILE_LOCKED.iter().filter(|allowed| !routes.contains(**allowed)).collect();
        // then
        assert!(unknown.is_empty(), "{unknown:?}");
    }

    #[test]
    fn should_keep_api_saml_oidc_vault_profile_and_home_routes_out_of_the_list() {
        // given
        let closed = ["/api", "/saml", "/oidc", "/vault", "/profile", "/home", "/register", "/accept-invite", "/.well-known"];
        // when
        let opened: Vec<&&str> = ALLOWED_WHILE_LOCKED
            .iter()
            .filter(|allowed| closed.iter().any(|root| crate::web::is_under(allowed, root)) || **allowed == "/")
            .collect();
        // then
        assert!(opened.is_empty(), "{opened:?}");
    }

    #[test]
    fn should_name_the_missing_payment_by_the_start_of_its_period() {
        // given
        let started = crate::tenancy::Ts::parse("2027-01-10T00:00:00Z").unwrap();
        // when
        let text = reason_text(&LockReason::Unpaid(started));
        // then
        assert_eq!(text, "The payment for the period that started on 2027-01-10 is missing.");
    }

    #[test]
    fn should_not_ask_for_billing_details_or_a_license_when_the_clock_moved_back() {
        // given
        let clock = |variant| LockedOrganization { reason: LockReason::ClockMovedBack, variant };
        let trial = LockedOrganization { reason: LockReason::TrialEnded(crate::tenancy::Ts::parse("2027-01-10T00:00:00Z").unwrap()), variant: Variant::SelfHosted };
        // when
        let texts = [members_locked_out(&clock(Variant::Cloud)), members_locked_out(&clock(Variant::SelfHosted))];
        let unclocked = members_locked_out(&trial);
        // then
        for text in texts {
            assert_eq!(text, "This Sovrain is locked. Only administrators can sign in until the server clock shows the right time again.");
            assert!(!text.contains("billing details are added") && !text.contains("license is activated"), "{text}");
        }
        assert_eq!(unclocked, "This Sovrain is locked. Only administrators can sign in until a license is activated.");
        assert!(returns_when(&clock(Variant::SelfHosted)).contains("clock"));
    }
}

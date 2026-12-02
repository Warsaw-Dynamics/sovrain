//! Finishing a form post that a stale sign-in interrupted, as GitHub's sudo mode does: the post waits in a signed,
//! short-lived cookie of its own while the person signs in again, and `/login/resume` then sends it once more.

use askama::Template;
use axum::Router;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, HeaderValue, header};
use axum::response::Response;
use axum::routing::get;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};

use super::page::{Page, filters};
use super::{App, AppState, Caller, Error, Fresh, OrgCtx, Visit, encode_query_param, no_leak, redirect, render};
use crate::crypto;
use crate::tenancy::Ts;

pub const RESUME_PATH: &str = "/login/resume";
const COOKIE_PREFIX: &str = "idp_resume_";
/// Over HTTPS the kept post is a `__Host-` cookie: a sibling subdomain cannot set one, so it can only come from
/// this host.
const HOST_COOKIE_PREFIX: &str = "__Host-idp_resume_";
const RESUME_SECONDS: u64 = 10 * 60;
const ID_BYTES: usize = 6;
/// Browsers keep about 4 KB a cookie; a bigger post goes back to the page instead.
const MAX_COOKIE_VALUE: usize = 3000;

/// A form post as the chain admitted it: the path with its query and the body's fields, the CSRF token left out.
#[derive(Clone, Serialize, Deserialize)]
pub struct Posted {
    pub path: String,
    pub fields: Vec<(String, String)>,
}

#[derive(Serialize, Deserialize)]
struct Pending {
    org: String,
    user: i64,
    at: i64,
    /// The keyed hash of the CSRF token of the browser the post was interrupted in: the token outlives the sign-in,
    /// so a kept post planted in another browser of the same person does nothing there.
    browser: String,
    /// Sent by htmx: its answer is a fragment or a bare 204, so the page sends it in the background and then opens
    /// `after`, the page the post came from.
    htmx: bool,
    after: String,
    posted: Posted,
}

pub(super) fn routes() -> Router<AppState> {
    Router::new().route(RESUME_PATH, get(resume))
}

/// The post of a request that needs a fresh sign-in, kept for after it: the `Set-Cookie` and the `next` of the
/// sign-in. `None` when there is no url-encoded post to keep or it is too large; the sign-in then returns to
/// `return_to`. Without the cookie `/login/resume` goes to `return_to` too, or to the page the post came from when
/// `return_to` is the post's own address.
pub(super) fn keep(app: &App, (visit, caller): (&Visit, &Caller), return_to: &str) -> Option<(String, String)> {
    let (org, session, posted) = (visit.org.as_ref()?, visit.session.as_ref()?, visit.posted.as_deref()?);
    let current = caller.current.as_deref();
    let own_address = return_to == posted.path;
    let after = current
        .or((!own_address).then_some(return_to))
        .unwrap_or("/home")
        .to_string();
    let back = if own_address {
        after.clone()
    } else {
        return_to.to_string()
    };
    let pending = Pending {
        org: org.slug().to_string(),
        user: session.user.id,
        at: app.now().epoch_second(),
        browser: app.marker.sign(crypto::DOMAIN_RESUME_BROWSER, &visit.csrf),
        htmx: caller.htmx,
        after,
        posted: posted.clone(),
    };
    let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&pending).ok()?);
    let value = format!("{payload}.{}", app.marker.sign(crypto::DOMAIN_RESUME, &payload));
    if value.len() > MAX_COOKIE_VALUE {
        return None;
    }
    let id = URL_SAFE_NO_PAD.encode(crypto::random_bytes::<ID_BYTES>());
    let next = format!("{RESUME_PATH}?k={id}&back={}", encode_query_param(&back));
    Some((cookie(&id, &value, RESUME_SECONDS, app), next))
}

/// Every kept post of this browser, cleared: a sign-out drops what it left unfinished.
pub(super) fn forget_all(app: &App, headers: &HeaderMap) -> Vec<String> {
    super::cookies(headers)
        .filter_map(|(name, _)| name.strip_prefix(cookie_prefix(app.cfg.cookies_secure)))
        .map(|id| cookie(id, "", 0, app))
        .collect()
}

fn cookie(id: &str, value: &str, max_age: u64, app: &App) -> String {
    let secure = if app.cfg.cookies_secure { "; Secure" } else { "" };
    let prefix = cookie_prefix(app.cfg.cookies_secure);
    format!("{prefix}{id}={value}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age}{secure}")
}

fn cookie_prefix(secure: bool) -> &'static str {
    if secure { HOST_COOKIE_PREFIX } else { COOKIE_PREFIX }
}

fn is_id(id: &str) -> bool {
    id.len() == ID_BYTES * 4 / 3 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn pending_of(app: &App, headers: &HeaderMap, id: &str) -> Option<Pending> {
    let value = super::single_cookie(headers, &format!("{}{id}", cookie_prefix(app.cfg.cookies_secure)))?;
    let (payload, signature) = value.split_once('.')?;
    if !app.marker.is_signature_of(crypto::DOMAIN_RESUME, payload, signature) {
        return None;
    }
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).ok()?).ok()
}

fn is_for(pending: &Pending, org: &str, user: i64, now: Ts) -> bool {
    let kept = Ts::from_epoch_second(pending.at).ok();
    let young = kept.is_some_and(|at| !at.plus(std::time::Duration::from_secs(RESUME_SECONDS)).is_before(now));
    pending.org == org && pending.user == user && young
}

#[derive(Template)]
#[template(path = "auth/resume-post.html")]
struct ResumePage {
    page: Page,
    pending: Pending,
    back: String,
}

#[derive(Deserialize)]
struct ResumeQuery {
    k: Option<String>,
    back: Option<String>,
}

/// Sends the kept post once, from the browser, with this page's CSRF token. A post kept for someone else (the
/// sign-in form takes any account), for another org, in another browser or too long ago goes back to `back` instead.
async fn resume(
    State(app): State<AppState>,
    org: OrgCtx,
    Fresh(session): Fresh,
    page: Page,
    headers: HeaderMap,
    Query(query): Query<ResumeQuery>,
) -> Result<Response, Error> {
    let back = super::sanitize_next(query.back.as_deref()).unwrap_or_else(|| "/home".to_string());
    let Some(id) = query.k.filter(|id| is_id(id)) else {
        return Ok(redirect(&back));
    };
    let pending = pending_of(&app, &headers, &id)
        .filter(|pending| is_for(pending, org.slug(), session.user.id, app.now()))
        .filter(|pending| {
            app.marker
                .is_signature_of(crypto::DOMAIN_RESUME_BROWSER, &page.csrf_token, &pending.browser)
        });
    let mut response = match pending {
        Some(pending) => no_leak(render(&ResumePage { page, pending, back })?),
        None => redirect(&back),
    };
    let cleared = HeaderValue::from_str(&cookie(&id, "", 0, &app)).map_err(anyhow::Error::from)?;
    response.headers_mut().append(header::SET_COOKIE, cleared);
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pending(org: &str, user: i64, at: Ts) -> Pending {
        Pending {
            org: org.to_string(),
            user,
            at: at.epoch_second(),
            browser: String::new(),
            htmx: false,
            after: "/admin/users/2".into(),
            posted: Posted {
                path: "/admin/users/2/reset-link".into(),
                fields: vec![("scope".into(), "PASSWORD".into())],
            },
        }
    }

    #[test]
    fn should_resume_only_for_the_same_person_and_org_within_ten_minutes() {
        // given
        let now = Ts::from_epoch_second(1_800_000_000).unwrap();
        let kept = pending("acme", 7, now);
        let old = pending("acme", 7, Ts::from_epoch_second(now.epoch_second() - 11 * 60).unwrap());
        // when
        let answers = [
            is_for(&kept, "acme", 7, now),
            is_for(&kept, "acme", 8, now),
            is_for(&kept, "beta", 7, now),
            is_for(&old, "acme", 7, now),
        ];
        // then
        assert_eq!(answers, [true, false, false, false]);
    }

    #[test]
    fn should_take_only_the_ids_it_hands_out() {
        // given
        let issued = URL_SAFE_NO_PAD.encode(crypto::random_bytes::<ID_BYTES>());
        // when
        let answers = [
            is_id(&issued),
            is_id("short"),
            is_id("../../etc/x"),
            is_id("abcdefgh;x=1"),
        ];
        // then
        assert_eq!(answers, [true, false, false, false]);
    }
}

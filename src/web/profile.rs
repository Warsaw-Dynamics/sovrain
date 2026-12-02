//! The signed-in user's own profile pages: account (password, email, preferences), sessions, connected
//! applications, mail log and account deletion (Java web/profile/{ProfileController, SessionController,
//! ConnectedApplicationsController, MailLogController}, web/account/DeleteAccountController).
//! Security, delegations and API access are other areas'; their links stay in the profile navigation.

mod account;
mod applications;
mod delete;
mod mail_log;
mod newsletter;
mod sessions;

use anyhow::Result;
use axum::Router;
use axum::http::StatusCode;
use axum::http::header::{HeaderValue, SET_COOKIE};
use axum::response::Response;
use axum::routing::{get, post};

use super::page::Page;
use super::{AppState, Htmx, OrgCtx};
use crate::tenancy::{Ts, scalar};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/profile", get(account::profile))
        .route("/profile/password", post(account::change_password))
        .route("/profile/email", post(account::change_email))
        .route("/profile/email/resend", post(account::resend_email))
        .route("/profile/preferences", post(account::update_preferences))
        .route("/profile/photo", post(account::upload_photo).layer(axum::extract::DefaultBodyLimit::disable()))
        .route("/profile/photo/remove", post(account::remove_photo))
        .route("/profile/preferences/preview", get(account::preview_preferences))
        .route("/profile/session", get(sessions::list_sessions))
        .route("/profile/session/terminate-others", post(sessions::terminate_others))
        .route("/profile/session/{id}/terminate", post(sessions::terminate_session))
        .route("/profile/applications", get(applications::list_applications))
        .route(
            "/profile/applications/{applicationId}/disconnect",
            post(applications::disconnect),
        )
        .route("/profile/mail-log", get(mail_log::mail_log))
        .route("/profile/newsletter", get(newsletter::show).post(newsletter::save))
        .route("/profile/newsletter/unsubscribe", post(newsletter::unsubscribe))
        .route("/profile/delete", get(delete::delete_form).post(delete::delete_account))
}

/// Java ProfileNavAdvice: the profile navigation offers "Shared accounts" unless delegation is off; an htmx
/// answer prints no navigation, so it is not asked.
pub async fn with_nav(org: &OrgCtx, mut page: Page, htmx: Htmx) -> Result<Page> {
    if !htmx.0 {
        let mode = org
            .read(|db| scalar::<String>(db, "SELECT mode FROM delegation_policy WHERE id = 1", []))
            .await?;
        page.shared_accounts_link = mode.is_some_and(|mode| mode != "OFF");
    }
    Ok(page)
}

pub(super) fn with_status(status: StatusCode, mut response: Response) -> Response {
    *response.status_mut() = status;
    response
}

pub(super) fn with_cookie(mut response: Response, cookie: &str) -> Result<Response> {
    response
        .headers_mut()
        .append(SET_COOKIE, HeaderValue::from_str(cookie)?);
    Ok(response)
}

pub(super) const TIME_MEDIUM: &str = "%-I:%M:%S\u{202f}%p";
pub(super) const TIME_SHORT: &str = "%-I:%M\u{202f}%p";

pub(super) fn zoned(at: Ts, zone: &str) -> jiff::Zoned {
    let tz = jiff::tz::TimeZone::get(zone).unwrap_or(jiff::tz::TimeZone::UTC);
    at.timestamp().to_zoned(tz)
}

/// Java `trim()` then null for empty: the form fields of the toolbar and the deletion page.
pub(super) fn trim_to_none(raw: &Option<String>) -> Option<&str> {
    raw.as_deref()
        .map(|text| text.trim_matches(|c: char| c <= ' '))
        .filter(|text| !text.is_empty())
}

//! Admin pages under `/admin` (users, groups, applications, attributes, security, recovery, delegations,
//! domain, branding, backup, API access). The chain has already required a member of Owners or Admins.
//!
//! Java: web/admin/**.
//! One file per page group (users.rs, groups.rs, ...); merge each one's `routes()` below.

use anyhow::Result;
use axum::Router;

mod api_access;
mod applications;
mod applications_oidc;
mod applications_saml;
mod oidc_keys;
mod oidc_registration;
pub mod scim;
pub mod scim_views;
mod service_mek;
mod user_photo;

use super::page::{AdminNav, NavApp, Page};
use super::{AppState, Error};
use crate::domain::{Refusal, refusal_of};
use crate::tenancy::{OrgHandle, Ts, all, value};
use axum::http::StatusCode;

pub mod attributes;
pub mod backup;
pub mod branding;
pub mod domain;
pub mod groups;
pub mod license;
pub mod organization;
pub mod price;
pub mod recovery;
pub mod security;
pub mod users;

/// A rule that said no: 422 (404 for an unknown row) with its message, as Java's AdminErrorAdvice answered.
pub fn refused(error: anyhow::Error) -> Error {
    match refusal_of(&error) {
        Some(Refusal::NotFound(message)) => Error::Rejected(StatusCode::NOT_FOUND, message.clone()),
        Some(refusal) => Error::Rejected(StatusCode::UNPROCESSABLE_ENTITY, refusal.message().to_string()),
        None => Error::Internal(error),
    }
}

pub fn routes() -> Router<AppState> {
    Router::new()
        .merge(api_access::routes())
        .merge(applications::routes())
        .merge(applications_saml::routes())
        .merge(oidc_keys::routes())
        .merge(oidc_registration::routes())
        .merge(service_mek::routes())
        .merge(users::routes())
        .merge(user_photo::routes())
        .merge(groups::routes())
        .merge(attributes::routes())
        .merge(branding::routes())
        .merge(backup::routes())
        .merge(domain::routes())
        .merge(recovery::routes())
        .merge(security::routes())
        .merge(scim::routes())
        .merge(license::routes())
        .merge(organization::routes())
}

const OPEN_DELEGATIONS: &str = "SELECT count(*) FROM delegations WHERE status = 'PENDING' OR (status = 'ACTIVE' AND starts_at <= ?1 AND ends_at > ?1)";

/// Adds what the admin sidebar shows (Java AdminNavAdvice, AdminNavAppsAdvice): the org name beside the
/// brand, the counts and the application list. An htmx fragment prints no sidebar, so pass the plain `Page`
/// there and save the queries.
pub async fn with_admin_nav(mut page: Page, org: &OrgHandle, now: Ts) -> Result<Page> {
    page.org_name = Some(org.slug().to_string());
    let user_id = page.current_user.as_ref().map(|user| user.id);
    page.nav = org
        .read(move |db| {
            Ok(AdminNav {
                user_count: value(db, "SELECT count(*) FROM users WHERE deleted_at IS NULL", [])?,
                group_count: value(db, "SELECT count(*) FROM groups", [])?,
                attribute_count: value(db, "SELECT COUNT(*) FROM attribute_definitions", [])?,
                delegation_count: value(db, OPEN_DELEGATIONS, [now])?,
                apps: all::<(i64, String, String)>(db, "SELECT id, name, type FROM applications ORDER BY name", [])?
                    .into_iter()
                    .map(|(id, name, protocol)| NavApp { id, name, protocol })
                    .collect(),
                owner: user_id.map_or(Ok(false), |id| crate::domain::groups::is_owner(db, id))?,
            })
        })
        .await?;
    Ok(page)
}

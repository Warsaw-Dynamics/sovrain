//! API grants: every grant of the organization for admins, and the signed-in person's own on the profile
//! (Java ApiAccessAdminController, web/profile/ApiAccessController).

use std::collections::HashMap;
use std::collections::hash_map::Entry;

use anyhow::Result;
use askama::Template;
use axum::Router;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::{get, post};

use super::with_admin_nav;
use crate::domain::accounts;
use crate::oidc::{self, ApiGrant, ApiScope};
use crate::tenancy::{Ts, scalar};
use crate::web::page::{Page, filters};
use crate::web::{AppState, Error, OrgCtx, SignedIn, redirect, render};

const ADMIN_PATH: &str = "/admin/api-access";
const PROFILE_PATH: &str = "/profile/api-access";

pub fn routes() -> Router<AppState> {
    Router::new()
        .route(ADMIN_PATH, get(admin_list))
        .route("/admin/api-access/{external_id}/revoke", post(admin_revoke))
        .route("/admin/api-access/{external_id}/usage", get(admin_usage))
        .route(PROFILE_PATH, get(profile_list))
        .route("/profile/api-access/{external_id}/revoke", post(profile_revoke))
        .route("/profile/api-access/{external_id}/usage", get(profile_usage))
}

#[derive(Clone, Copy, PartialEq)]
enum GrantState {
    Active,
    Expired,
    Revoked,
}

/// One row on the API access pages; times are Java's ISO instants.
pub struct ApiGrantRowView {
    external_id: String,
    client_name: &'static str,
    owner_login: String,
    scopes: Vec<String>,
    approved_at: String,
    last_used_at: Option<String>,
    expires_at: String,
    request_ip: String,
    request_user_agent: String,
    state: GrantState,
}

impl ApiGrantRowView {
    fn of(grant: &ApiGrant, owner_login: String, now: Ts) -> ApiGrantRowView {
        let ends = grant.expires_at.min(grant.hard_expires_at);
        let state = match (grant.revoked_at, grant.is_active_at(now)) {
            (Some(_), _) => GrantState::Revoked,
            (None, true) => GrantState::Active,
            (None, false) => GrantState::Expired,
        };
        ApiGrantRowView {
            external_id: grant.external_id.clone(),
            client_name: oidc::CLI_CLIENT_NAME,
            owner_login,
            scopes: grant.scope_list().iter().map(|s| s.value().into()).collect(),
            approved_at: grant.approved_at.to_java_string(),
            last_used_at: grant.last_used_at.map(Ts::to_java_string),
            expires_at: ends.to_java_string(),
            request_ip: grant.request_ip.clone(),
            request_user_agent: grant.request_user_agent.clone(),
            state,
        }
    }

    fn active(&self) -> bool {
        self.state == GrantState::Active
    }

    fn state_label(&self) -> &'static str {
        match self.state {
            GrantState::Active => "Active",
            GrantState::Expired => "Expired",
            GrantState::Revoked => "Revoked",
        }
    }
}

struct ScopeUse {
    value: &'static str,
    used: bool,
}

struct CallView {
    at: String,
    method: String,
    path_template: String,
    scope: ApiScope,
    status: u16,
    ip: String,
}

/// A grant's last 24 hours: each call, and each granted scope marked used or not.
pub struct ApiGrantUsageView {
    calls: Vec<CallView>,
    scopes: Vec<ScopeUse>,
}

#[derive(Template)]
#[template(path = "admin/api-access.html")]
struct AdminApiAccess {
    page: Page,
    grants: Vec<ApiGrantRowView>,
}

#[derive(Template)]
#[template(path = "profile/api-access.html")]
struct ProfileApiAccess {
    page: Page,
    grants: Vec<ApiGrantRowView>,
    admin: bool,
}

#[derive(Template)]
#[template(path = "partials/api-grant-usage.html")]
struct GrantUsage {
    usage: ApiGrantUsageView,
}

fn unknown_grant(external_id: &str) -> Error {
    Error::Rejected(StatusCode::NOT_FOUND, format!("Unknown API grant: {external_id}"))
}

async fn admin_list(State(app): State<AppState>, org: OrgCtx, page: Page) -> Result<Response, Error> {
    let now = app.now();
    let grants = org
        .read(move |db| {
            let mut logins: HashMap<i64, String> = HashMap::new();
            let mut rows = Vec::new();
            for grant in oidc::grants_of_org(db, now)? {
                if let Entry::Vacant(slot) = logins.entry(grant.user_id) {
                    let user = accounts::find_user(db, grant.user_id)?;
                    slot.insert(user.map_or_else(|| "(removed)".to_string(), |user| user.login));
                }
                let login = logins[&grant.user_id].clone();
                rows.push(ApiGrantRowView::of(&grant, login, now));
            }
            Ok(rows)
        })
        .await?;
    let page = with_admin_nav(page, &org, now).await?;
    render(&AdminApiAccess { page, grants })
}

async fn admin_revoke(
    State(app): State<AppState>,
    org: OrgCtx,
    Path(external_id): Path<String>,
) -> Result<Response, Error> {
    let (now, id) = (app.now(), external_id.clone());
    let found = org
        .write(move |tx| {
            let found = oidc::find_grant(tx, &id)?.is_some();
            oidc::revoke_grant(tx, &id, now)?;
            Ok(found)
        })
        .await?;
    if found {
        return Ok(redirect(ADMIN_PATH));
    }
    Err(unknown_grant(&external_id))
}

async fn admin_usage(
    State(app): State<AppState>,
    org: OrgCtx,
    Path(external_id): Path<String>,
) -> Result<Response, Error> {
    let usage = usage_of(&app, &org, external_id.clone(), None).await?;
    usage.map_or_else(
        || Err(unknown_grant(&external_id)),
        |usage| render(&GrantUsage { usage }),
    )
}

async fn profile_list(
    State(app): State<AppState>,
    org: OrgCtx,
    SignedIn(session): SignedIn,
    mut page: Page,
) -> Result<Response, Error> {
    let now = app.now();
    let user = session.user.clone();
    let (grants, admin, delegation_off) = org
        .read(move |db| {
            let rows = oidc::grants_of_user(db, user.id, now)?
                .iter()
                .map(|grant| ApiGrantRowView::of(grant, user.login.clone(), now))
                .collect();
            // Java ProfileNavAdvice: "Shared accounts" is offered unless the delegation policy is OFF (no row = OFF).
            let mode: Option<String> = scalar(db, "SELECT mode FROM delegation_policy WHERE id = 1", [])?;
            let off = mode.is_none_or(|mode| mode == "OFF");
            Ok((rows, accounts::has_admin_access(db, user.id)?, off))
        })
        .await?;
    page.shared_accounts_link = !delegation_off;
    render(&ProfileApiAccess { page, grants, admin })
}

async fn profile_revoke(
    State(app): State<AppState>,
    org: OrgCtx,
    SignedIn(session): SignedIn,
    Path(external_id): Path<String>,
) -> Result<Response, Error> {
    let (now, user_id, id) = (app.now(), session.user.id, external_id.clone());
    let revoked = org
        .write(move |tx| oidc::revoke_own_grant(tx, &id, user_id, now))
        .await?;
    if revoked {
        return Ok(redirect(PROFILE_PATH));
    }
    Err(not_yours(&external_id))
}

async fn profile_usage(
    State(app): State<AppState>,
    org: OrgCtx,
    SignedIn(session): SignedIn,
    Path(external_id): Path<String>,
) -> Result<Response, Error> {
    let usage = usage_of(&app, &org, external_id.clone(), Some(session.user.id)).await?;
    usage.map_or_else(|| Err(not_yours(&external_id)), |usage| render(&GrantUsage { usage }))
}

fn not_yours(external_id: &str) -> Error {
    Error::Status(
        StatusCode::NOT_FOUND,
        Some(format!("No API grant of yours with id {external_id}")),
    )
}

/// The usage of a grant in any state; `None` when there is none, or it is not `only_of`'s.
async fn usage_of(
    app: &AppState,
    org: &OrgCtx,
    external_id: String,
    only_of: Option<i64>,
) -> Result<Option<ApiGrantUsageView>> {
    let now = app.now();
    org.read(move |db| {
        let Some(grant) =
            oidc::find_grant(db, &external_id)?.filter(|grant| only_of.is_none_or(|user| grant.user_id == user))
        else {
            return Ok(None);
        };
        let (calls, used) = oidc::grant_usage(db, grant.id, now)?;
        Ok(Some(ApiGrantUsageView {
            scopes: grant
                .scope_list()
                .into_iter()
                .map(|scope| ScopeUse {
                    value: scope.value(),
                    used: used.contains(&scope),
                })
                .collect(),
            calls: calls
                .into_iter()
                .map(|call| CallView {
                    at: call.at.to_java_string(),
                    method: call.method,
                    path_template: call.path_template,
                    scope: call.scope,
                    status: call.status,
                    ip: call.ip,
                })
                .collect(),
        }))
    })
    .await
}

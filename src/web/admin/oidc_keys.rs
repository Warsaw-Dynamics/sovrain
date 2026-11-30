//! The organization's OIDC signing keys: one set for every OIDC application (Java OidcAdminController).

use std::sync::Arc;

use anyhow::Result;
use askama::Template;
use axum::Router;
use axum::extract::{Path, State};
use axum::response::Response;
use axum::routing::{get, post};

use super::applications::{refused, with_nav_apps};
use crate::oidc::{self, KeyStatus, SigningKey};
use crate::tenancy::OrgHandle;
use crate::web::oidc::provider;
use crate::web::page::{Page, filters};
use crate::web::{AppState, Error, Htmx, OrgCtx, redirect, render};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/admin/oidc", get(keys))
        .route("/admin/oidc/keys", post(generate_next))
        .route("/admin/oidc/keys/{key_id}/promote", post(promote))
        .route("/admin/oidc/keys/{key_id}/discard", post(discard))
        .route("/admin/oidc/keys/{key_id}/retire", post(retire))
}

pub struct KeyRow {
    id: i64,
    kid: String,
    status: &'static str,
    algorithm: String,
    inserted_at: String,
    retired_at: Option<String>,
}

impl KeyRow {
    fn of(key: SigningKey) -> KeyRow {
        KeyRow {
            id: key.id,
            kid: key.kid,
            status: match key.status {
                KeyStatus::Active => "active",
                KeyStatus::Next => "next",
                KeyStatus::Retired => "retired",
            },
            algorithm: key.signature_algorithm,
            inserted_at: key.inserted_at.to_java_string(),
            retired_at: key.retired_at.map(|at| at.to_java_string()),
        }
    }

    fn is_active(&self) -> bool {
        self.status == "active"
    }

    fn is_next(&self) -> bool {
        self.status == "next"
    }
}

#[derive(Template)]
#[template(path = "admin/oidc.html")]
struct OidcKeysPage {
    page: Page,
    keys: Vec<KeyRow>,
    grace_label: String,
}

#[derive(Template)]
#[template(path = "admin/oidc-keys.html")]
struct OidcKeys {
    keys: Vec<KeyRow>,
    grace_label: String,
}

async fn keys(State(app): State<AppState>, org: OrgCtx, Htmx(htmx): Htmx, page: Page) -> Result<Response, Error> {
    let (keys, grace_label) = key_region(&app, &org.0).await?;
    if htmx {
        return render(&OidcKeys { keys, grace_label });
    }
    let page = with_nav_apps(page, &org).await?;
    render(&OidcKeysPage {
        page,
        keys,
        grace_label,
    })
}

async fn generate_next(State(app): State<AppState>, org: OrgCtx, Htmx(htmx): Htmx) -> Result<Response, Error> {
    let (now, provider) = (app.now(), provider(&app, &org.0).await?);
    provider.run(move |p| p.generate_next_key(now)).await.map_err(refused)?;
    changed(&app, &org.0, htmx).await
}

macro_rules! key_action {
    ($($handler:ident => $method:ident),+ $(,)?) => {$(
        async fn $handler(
            State(app): State<AppState>,
            org: OrgCtx,
            Htmx(htmx): Htmx,
            Path(key_id): Path<i64>,
        ) -> Result<Response, Error> {
            let (now, provider) = (app.now(), provider(&app, &org.0).await?);
            provider
                .run(move |p| p.$method(key_id, now))
                .await
                .map_err(refused)?;
            changed(&app, &org.0, htmx).await
        }
    )+};
}

key_action! { promote => promote_key, retire => deactivate_key }

async fn discard(
    State(app): State<AppState>,
    org: OrgCtx,
    Htmx(htmx): Htmx,
    Path(key_id): Path<i64>,
) -> Result<Response, Error> {
    let provider = provider(&app, &org.0).await?;
    provider.run(move |p| p.discard_key(key_id)).await.map_err(refused)?;
    changed(&app, &org.0, htmx).await
}

async fn changed(app: &AppState, org: &Arc<OrgHandle>, htmx: bool) -> Result<Response, Error> {
    if !htmx {
        return Ok(redirect("/admin/oidc"));
    }
    let (keys, grace_label) = key_region(app, org).await?;
    render(&OidcKeys { keys, grace_label })
}

/// Tidying rides along with the screen that lists the keys, the way the other registries do it.
async fn key_region(app: &AppState, org: &Arc<OrgHandle>) -> Result<(Vec<KeyRow>, String)> {
    let (now, provider) = (app.now(), provider(app, org).await?);
    let keys = provider
        .run(move |p| {
            p.prune_retired_keys(now)?;
            p.all_keys(now)
        })
        .await?;
    let grace = humanize(oidc::RETIRED_GRACE.as_secs() / 60);
    Ok((keys.into_iter().map(KeyRow::of).collect(), grace))
}

fn humanize(minutes: u64) -> String {
    if minutes.is_multiple_of(60) {
        return format!("{} hours", minutes / 60);
    }
    format!("{minutes} minutes")
}

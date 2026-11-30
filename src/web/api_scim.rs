//! `/api/v1/apps/{slug}/scim`: an application's SCIM provisioning for the admin API, through the same
//! `crate::scim` functions the admin UI calls. Java: web/api/ApiScimController, ApiErrorAdvice, dto/Scim*.

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use serde::Deserialize;
use serde_json::{Value as Json, json};

use super::admin::scim::scim_for;
use super::api::{error, requires_scope, with_api_layers};
use super::{AppState, OrgCtx};
use crate::domain::{Refusal, Switch, applications, groups, refusal_of, users};
use crate::oidc::ApiScope;
use crate::scim::{
    self, Connection, ConnectionEdits, Deprov, Mapping, MappingUpdate, Options, ReconcileOutcome, Scim, ScopeEntry,
    ScopeUpdate, UsernameSource,
};

pub fn routes() -> Router<AppState> {
    let base = "/api/v1/apps/{slug}/scim";
    for (route, scope) in [
        (format!("GET {base}"), ApiScope::AppsRead),
        (format!("PUT {base}"), ApiScope::AppsWrite),
        (format!("PUT {base}/provisioning"), ApiScope::AppsWrite),
        (format!("PUT {base}/token"), ApiScope::AppsWrite),
        (format!("POST {base}/test"), ApiScope::AppsWrite),
        (format!("PUT {base}/mapping"), ApiScope::AppsWrite),
        (format!("PUT {base}/scope"), ApiScope::AppsWrite),
        (format!("POST {base}/jobs/retry-all"), ApiScope::AppsWrite),
        (format!("POST {base}/reconcile"), ApiScope::AppsWrite),
    ] {
        requires_scope(&route, scope);
    }
    with_api_layers(
        Router::new()
            .route(base, get(describe_connection).put(save_connection))
            .route(&format!("{base}/provisioning"), put(set_provisioning))
            .route(&format!("{base}/token"), put(save_token))
            .route(&format!("{base}/test"), post(test))
            .route(&format!("{base}/mapping"), put(save_mapping))
            .route(&format!("{base}/scope"), put(save_scope))
            .route(&format!("{base}/jobs/retry-all"), post(retry_all))
            .route(&format!("{base}/reconcile"), post(reconcile)),
    )
}

// ---- bodies ----------------------------------------------------------------------------------------------------

#[derive(Deserialize)]
struct ConnectionBody {
    enabled: Option<bool>,
    base_url: Option<String>,
    options: Option<OptionsBody>,
}

#[derive(Deserialize)]
struct OptionsBody {
    #[serde(default)]
    create_users: bool,
    #[serde(default)]
    update_users: bool,
    #[serde(default)]
    deactivate_users: bool,
    deprov_behavior: Option<String>,
}

#[derive(Deserialize)]
struct SwitchBody {
    #[serde(default)]
    enabled: bool,
}

#[derive(Deserialize)]
struct TokenBody {
    token: Option<String>,
}

#[derive(Deserialize, Default)]
struct TestBody {
    mode: Option<String>,
    base_url: Option<String>,
    token: Option<String>,
}

#[derive(Deserialize)]
struct MappingBody {
    username_source: Option<String>,
    mappings: Option<Vec<EntryBody>>,
}

#[derive(Deserialize)]
struct EntryBody {
    source: Option<String>,
    path: Option<String>,
}

#[derive(Deserialize)]
struct ScopeBody {
    #[serde(default)]
    everyone: bool,
    groups: Option<Vec<GroupBody>>,
    users: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct GroupBody {
    id: String,
    #[serde(default)]
    sync: bool,
    sp_name: Option<String>,
}

#[derive(Deserialize, Default)]
struct DryRun {
    #[serde(default)]
    dry_run: bool,
}

/// A body that does not fit is 400, with the reason, before any SCIM work runs.
macro_rules! read_body {
    ($body:expr) => {
        match serde_json::from_slice($body) {
            Ok(body) => body,
            Err(failure) => {
                let reason = format!("The request body is not the JSON this endpoint expects: {failure}");
                return error(StatusCode::BAD_REQUEST, "invalid_request", &reason);
            }
        }
    };
}

// ---- the call --------------------------------------------------------------------------------------------------

/// Runs `work` on the blocking pool; `None` answers 204, a value answers 200 with it as JSON.
async fn answer(
    app: &AppState,
    org: &OrgCtx,
    work: impl FnOnce(&Scim) -> anyhow::Result<Option<Json>> + Send + 'static,
) -> Response {
    let scim = scim_for(app, org);
    match scim::blocking(move || work(&scim)).await {
        Ok(Some(body)) => axum::Json(body).into_response(),
        Ok(None) => StatusCode::NO_CONTENT.into_response(),
        Err(failure) => match refusal_of(&failure) {
            Some(Refusal::NotFound(message)) => error(StatusCode::NOT_FOUND, "not_found", message),
            Some(refusal) => error(StatusCode::UNPROCESSABLE_ENTITY, "refused", refusal.message()),
            None => {
                tracing::error!("SCIM API call failed: {failure:#}");
                StatusCode::INTERNAL_SERVER_ERROR.into_response()
            }
        },
    }
}

fn rejected<T>(message: String) -> anyhow::Result<T> {
    Err(Refusal::Rejected(message).into())
}

fn application_id(scim: &Scim, slug: &str) -> anyhow::Result<i64> {
    Ok(scim.read(|db| applications::get_by_slug(db, slug))?.id)
}

fn connection_of(scim: &Scim, slug: &str) -> anyhow::Result<Connection> {
    scim.ensure_connection(application_id(scim, slug)?)
}

/// An application's connection as the API shows it. The token is write-only: only whether one is stored.
fn describe(scim: &Scim, slug: &str) -> anyhow::Result<Json> {
    let id = application_id(scim, slug)?;
    let Some(c) = scim.find_connection(id)? else {
        return Err(Refusal::NotFound(format!("Not found: SCIM connection of application {slug}")).into());
    };
    let mappings = scim.read(|db| scim::mappings_of(db, c.id))?;
    Ok(json!({
        "enabled": c.enabled,
        "base_url": c.base_url,
        "has_token": c.token_ciphertext.is_some(),
        "last_test_status": c.last_test_status.map(|s| s.as_str().to_lowercase()),
        "last_test_detail": c.last_test_detail,
        "paused_since": c.paused_since.map(|at| at.to_java_string()),
        "pause_reason": c.pause_reason,
        "username_source": c.username_source.as_str(),
        "options": {
            "create_users": c.op_create,
            "update_users": c.op_update,
            "deactivate_users": c.op_deactivate,
            "deprov_behavior": c.deprov_behavior.as_str(),
        },
        "scope_everyone": c.scope_everyone,
        "mappings": mappings.iter().map(|m| json!({ "source": m.idp_attribute, "path": m.scim_path })).collect::<Vec<_>>(),
    }))
}

// ---- endpoints -------------------------------------------------------------------------------------------------

async fn describe_connection(State(app): State<AppState>, org: OrgCtx, Path(slug): Path<String>) -> Response {
    answer(&app, &org, move |scim| describe(scim, &slug).map(Some)).await
}

async fn save_connection(State(app): State<AppState>, org: OrgCtx, Path(slug): Path<String>, body: Bytes) -> Response {
    let body: ConnectionBody = read_body!(&body);
    let deprov = match body
        .options
        .as_ref()
        .map(|o| o.deprov_behavior.as_deref().unwrap_or("DEACTIVATE"))
    {
        Some(name) => match Deprov::parse(name) {
            Some(deprov) => Some(deprov),
            None => {
                return error(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    &format!(
                        "The request body is not the JSON this endpoint expects: unknown deprov_behavior '{name}'"
                    ),
                );
            }
        },
        None => None,
    };
    answer(&app, &org, move |scim| {
        let id = application_id(scim, &slug)?;
        if let Some(url) = &body.base_url {
            scim.save_base_url(id, url)?;
        }
        if let (Some(o), Some(deprov_behavior)) = (&body.options, deprov) {
            let options = Options {
                create_users: o.create_users,
                update_users: o.update_users,
                deactivate_users: o.deactivate_users,
                deprov_behavior,
            };
            scim.update_options(scim.ensure_connection(id)?.id, options)?;
        }
        if let Some(enabled) = body.enabled {
            scim.set_enabled(id, Switch::from(enabled))?;
        }
        describe(scim, &slug).map(Some)
    })
    .await
}

async fn set_provisioning(State(app): State<AppState>, org: OrgCtx, Path(slug): Path<String>, body: Bytes) -> Response {
    let body: SwitchBody = read_body!(&body);
    answer(&app, &org, move |scim| {
        scim.set_provisioning(application_id(scim, &slug)?, Switch::from(body.enabled))?;
        Ok(None)
    })
    .await
}

async fn save_token(State(app): State<AppState>, org: OrgCtx, Path(slug): Path<String>, body: Bytes) -> Response {
    let body: TokenBody = read_body!(&body);
    answer(&app, &org, move |scim| {
        scim.save_token(application_id(scim, &slug)?, body.token.as_deref().unwrap_or_default())?;
        Ok(None)
    })
    .await
}

async fn test(State(app): State<AppState>, org: OrgCtx, Path(slug): Path<String>, body: Bytes) -> Response {
    let body: TestBody = if body.is_empty() {
        TestBody::default()
    } else {
        read_body!(&body)
    };
    answer(&app, &org, move |scim| {
        let id = application_id(scim, &slug)?;
        let edits = ConnectionEdits {
            base_url: body.base_url,
            token: body.token,
        };
        let with_user = body.mode.as_deref() == Some("user");
        let status = match with_user {
            true => scim.test_with_user(id, &edits)?,
            false => scim.test_connection(id, &edits)?,
        };
        let detail = scim.ensure_connection(id)?.last_test_detail.unwrap_or_default();
        Ok(Some(
            json!({ "status": status.as_str().to_lowercase(), "detail": detail }),
        ))
    })
    .await
}

fn impact(preview: &scim::ImpactPreview) -> Json {
    use scim::JobKind::*;
    json!({
        "user_creates": preview.count(UserCreate), "user_updates": preview.count(UserUpdate),
        "user_deactivates": preview.count(UserDeactivate), "user_deletes": preview.count(UserDelete),
        "group_creates": preview.count(GroupCreate), "group_updates": preview.count(GroupUpdate),
        "group_deletes": preview.count(GroupDelete), "skip_reasons": preview.skip_reasons,
    })
}

async fn save_mapping(
    State(app): State<AppState>,
    org: OrgCtx,
    Path(slug): Path<String>,
    Query(dry): Query<DryRun>,
    body: Bytes,
) -> Response {
    let body: MappingBody = read_body!(&body);
    answer(&app, &org, move |scim| {
        let connection = connection_of(scim, &slug)?;
        let Some(source) = &body.username_source else {
            return rejected("Mapping update needs a userName source".into());
        };
        let source = UsernameSource::parse(source)
            .ok_or_else(|| Refusal::Rejected(format!("Unknown userName source '{source}'")))?;
        let mappings = body.mappings.unwrap_or_default();
        let mappings = mappings
            .into_iter()
            .map(|e| Mapping {
                idp_attribute: e.source.unwrap_or_default(),
                scim_path: e.path.unwrap_or_default(),
            })
            .collect();
        let update = MappingUpdate {
            username_source: source,
            mappings,
        };
        if dry.dry_run {
            return Ok(Some(impact(&scim.preview_mapping(connection.id, &update)?.ops)));
        }
        Ok(Some(json!({ "queued": scim.update_mapping(connection.id, &update)? })))
    })
    .await
}

/// Public ids in, row ids out; an unknown group in the body is bad input, so 422 rather than 404.
fn scope_update(scim: &Scim, body: ScopeBody) -> anyhow::Result<ScopeUpdate> {
    let mut entries = Vec::new();
    for group in body.groups.unwrap_or_default() {
        let found = scim.read(|db| groups::find_by_external_id(db, &group.id))?;
        let Some(found) = found else {
            return rejected(format!("Unknown group in 'groups': '{}'", group.id));
        };
        entries.push(match group.sync {
            true => ScopeEntry::synced(found.id, group.sp_name.as_deref(), None)?,
            false => ScopeEntry::members_only(found.id),
        });
    }
    let mut user_ids = Vec::new();
    for external_id in body.users.unwrap_or_default() {
        user_ids.push(scim.read(|db| users::get_by_external_id(db, &external_id))?.user.id);
    }
    Ok(ScopeUpdate {
        everyone: body.everyone,
        groups: entries,
        user_ids,
        accepted_sp_group_ids: Vec::new(),
    })
}

async fn save_scope(
    State(app): State<AppState>,
    org: OrgCtx,
    Path(slug): Path<String>,
    Query(dry): Query<DryRun>,
    body: Bytes,
) -> Response {
    let body: ScopeBody = read_body!(&body);
    answer(&app, &org, move |scim| {
        let connection = connection_of(scim, &slug)?;
        let update = scope_update(scim, body)?;
        if dry.dry_run {
            return Ok(Some(impact(&scim.preview_scope(connection.id, &update)?.preview)));
        }
        let outcome = scim.update_scope(connection.id, &update)?;
        Ok(Some(json!({ "queued": outcome.queued, "canceled": outcome.canceled })))
    })
    .await
}

async fn retry_all(State(app): State<AppState>, org: OrgCtx, Path(slug): Path<String>) -> Response {
    answer(&app, &org, move |scim| {
        let retried = scim.retry_all_failing(application_id(scim, &slug)?)?;
        Ok(Some(json!({ "retried": retried })))
    })
    .await
}

async fn reconcile(State(app): State<AppState>, org: OrgCtx, Path(slug): Path<String>) -> Response {
    answer(&app, &org, move |scim| {
        let outcome = scim.reconcile_now(&connection_of(scim, &slug)?)?;
        let name = match outcome {
            ReconcileOutcome::NotOperational => "not_operational",
            ReconcileOutcome::SpUnreadable => "sp_unreadable",
            ReconcileOutcome::Done => "done",
        };
        Ok(Some(json!({ "outcome": name, "message": outcome.message() })))
    })
    .await
}

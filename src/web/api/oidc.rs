//! `/api/v1/apps/{slug}/oidc`: an application's OIDC client. Every write answers the client.
//! Java: web/api/ApiOidcController, dto/OidcDto, OidcWrites.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use rusqlite::Connection;
use serde::{Deserialize, Deserializer, Serialize};

use super::{ApiError, ApiResult, Body, Routes, number};
use crate::domain::applications;
use crate::oidc::ApiScope::{AppsRead, AppsWrite};
use crate::oidc::{self as core, ClientSettings, ClientType, UriList};
use crate::tenancy::Ts;
use crate::web::{AppState, OrgCtx};

pub fn routes() -> Routes {
    Routes::new()
        .get("/apps/{slug}/oidc", AppsRead, show)
        .put("/apps/{slug}/oidc/settings", AppsWrite, save_settings)
        .put("/apps/{slug}/oidc/client-type", AppsWrite, change_client_type)
        .post("/apps/{slug}/oidc/secret", AppsWrite, rotate_secret)
        .post("/apps/{slug}/oidc/redirect-uris", AppsWrite, add_redirect_uri)
        .delete(
            "/apps/{slug}/oidc/redirect-uris/{uriId}",
            AppsWrite,
            remove_redirect_uri,
        )
        .put("/apps/{slug}/oidc/logout", AppsWrite, save_logout)
        .post("/apps/{slug}/oidc/post-logout-uris", AppsWrite, add_post_logout_uri)
        .delete(
            "/apps/{slug}/oidc/post-logout-uris/{uriId}",
            AppsWrite,
            remove_post_logout_uri,
        )
        .post("/apps/{slug}/oidc/claims", AppsWrite, add_claim)
        .delete("/apps/{slug}/oidc/claims/{mappingId}", AppsWrite, remove_claim)
        .post("/apps/{slug}/oidc/disconnect-everyone", AppsWrite, disconnect_everyone)
}

#[derive(Serialize)]
struct Uri {
    id: i64,
    uri: String,
}

#[derive(Serialize)]
struct Claim {
    id: i64,
    source: String,
    claim_name: String,
    scope: String,
}

#[derive(Serialize)]
struct OidcDto {
    client_id: String,
    client_type: String,
    has_secret: bool,
    scopes: Vec<String>,
    require_consent: bool,
    require_pkce: bool,
    allow_refresh_tokens: bool,
    logout_enabled: bool,
    backchannel_logout_uri: Option<String>,
    frontchannel_logout_uri: Option<String>,
    redirect_uris: Vec<Uri>,
    post_logout_redirect_uris: Vec<Uri>,
    claims: Vec<Claim>,
}

fn uris(db: &Connection, list: UriList, client: i64) -> anyhow::Result<Vec<Uri>> {
    let rows = core::registered_uris(db, list, client)?;
    Ok(rows.into_iter().map(|r| Uri { id: r.id, uri: r.uri }).collect())
}

/// The client of the application with this slug, created on first read, as the DTO.
fn describe(tx: &rusqlite::Transaction<'_>, app_id: i64, now: Ts) -> anyhow::Result<OidcDto> {
    let client = core::client_for(tx, app_id, now)?;
    let claims = core::claim_mappings(tx, client.id)?
        .into_iter()
        .map(|c| Claim {
            id: c.id,
            source: c.source_attribute,
            claim_name: c.claim_name,
            scope: c.scope,
        })
        .collect();
    Ok(OidcDto {
        scopes: client.scope_list().into_iter().map(String::from).collect(),
        client_type: client.client_type.name().to_lowercase(),
        has_secret: client.secret_hash.is_some(),
        redirect_uris: uris(tx, UriList::Redirect, client.id)?,
        post_logout_redirect_uris: uris(tx, UriList::PostLogout, client.id)?,
        claims,
        client_id: client.client_id,
        require_consent: client.require_consent,
        require_pkce: client.require_pkce,
        allow_refresh_tokens: client.allow_refresh_tokens,
        logout_enabled: client.logout_enabled,
        backchannel_logout_uri: client.backchannel_logout_uri,
        frontchannel_logout_uri: client.frontchannel_logout_uri,
    })
}

/// Looks the application up (404), applies `change` and answers the client, in one transaction.
async fn change(
    app: &AppState,
    org: &OrgCtx,
    slug: String,
    change: impl FnOnce(&rusqlite::Transaction<'_>, i64, Ts) -> anyhow::Result<()> + Send + 'static,
) -> ApiResult<Json<OidcDto>> {
    let now = app.now();
    let dto = org
        .write(move |tx| {
            let app_id = applications::get_by_slug(tx, &slug)?.id;
            change(tx, app_id, now)?;
            describe(tx, app_id, now)
        })
        .await?;
    Ok(Json(dto))
}

async fn show(State(app): State<AppState>, org: OrgCtx, Path(slug): Path<String>) -> ApiResult<Json<OidcDto>> {
    change(&app, &org, slug, |_, _, _| Ok(())).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    scopes: Option<Vec<String>>,
    require_consent: Option<bool>,
    require_pkce: Option<bool>,
    allow_refresh_tokens: Option<bool>,
}

async fn save_settings(
    State(app): State<AppState>,
    org: OrgCtx,
    Path(slug): Path<String>,
    Body(body): Body<Settings>,
) -> ApiResult<Json<OidcDto>> {
    let settings = ClientSettings {
        scopes: body.scopes.unwrap_or_default(),
        require_consent: body.require_consent == Some(true),
        require_pkce: body.require_pkce == Some(true),
        allow_refresh_tokens: body.allow_refresh_tokens == Some(true),
    };
    change(&app, &org, slug, move |tx, id, now| {
        core::save_client_settings(tx, id, &settings, now)
    })
    .await
}

/// Jackson's enum reading: the constant's exact upper-case name.
fn client_type<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<ClientType>, D::Error> {
    match Option::<String>::deserialize(deserializer)?.as_deref() {
        None => Ok(None),
        Some("CONFIDENTIAL") => Ok(Some(ClientType::Confidential)),
        Some("PUBLIC") => Ok(Some(ClientType::Public)),
        Some(other) => Err(serde::de::Error::custom(format!(
            "Cannot deserialize value of type ClientType from String \"{other}\": not one of the values accepted for Enum class: [CONFIDENTIAL, PUBLIC]"
        ))),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TypePut {
    #[serde(default, deserialize_with = "client_type")]
    client_type: Option<ClientType>,
}

async fn change_client_type(
    State(app): State<AppState>,
    org: OrgCtx,
    Path(slug): Path<String>,
    Body(body): Body<TypePut>,
) -> ApiResult<Json<OidcDto>> {
    let kind = body.client_type.ok_or_else(|| ApiError::missing("client_type"))?;
    change(&app, &org, slug, move |tx, id, now| {
        core::change_client_type(tx, id, kind, now)
    })
    .await
}

#[derive(Serialize)]
struct Secret {
    client_id: String,
    client_secret: String,
}

/// The only time the secret is readable: nothing stores it in the clear.
async fn rotate_secret(State(app): State<AppState>, org: OrgCtx, Path(slug): Path<String>) -> ApiResult<Response> {
    let now = app.now();
    let secret = org
        .write(move |tx| {
            let app_id = applications::get_by_slug(tx, &slug)?.id;
            let client_secret = core::generate_client_secret(tx, app_id, now)?;
            let client_id = core::client_for(tx, app_id, now)?.client_id;
            Ok(Secret {
                client_id,
                client_secret,
            })
        })
        .await?;
    let mut response = Json(secret).into_response();
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    Ok(response)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UriBody {
    uri: Option<String>,
}

macro_rules! uri_handlers {
    ($add:ident, $remove:ident, $list:ident) => {
        async fn $add(
            State(app): State<AppState>,
            org: OrgCtx,
            Path(slug): Path<String>,
            Body(body): Body<UriBody>,
        ) -> ApiResult<Json<OidcDto>> {
            let uri = body.uri.unwrap_or_default();
            change(&app, &org, slug, move |tx, id, now| {
                core::add_uri(tx, UriList::$list, id, &uri, now)
            })
            .await
        }

        async fn $remove(
            State(app): State<AppState>,
            org: OrgCtx,
            Path((slug, uri_id)): Path<(String, String)>,
        ) -> ApiResult<Json<OidcDto>> {
            let uri_id = number(&uri_id)?;
            change(&app, &org, slug, move |tx, id, now| {
                core::remove_uri(tx, UriList::$list, id, uri_id, now)
            })
            .await
        }
    };
}

uri_handlers!(add_redirect_uri, remove_redirect_uri, Redirect);
uri_handlers!(add_post_logout_uri, remove_post_logout_uri, PostLogout);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Logout {
    enabled: Option<bool>,
    backchannel_uri: Option<String>,
    frontchannel_uri: Option<String>,
}

/// Each step commits on its own, as in Java: a refused address leaves the earlier steps in place.
async fn save_logout(
    State(app): State<AppState>,
    org: OrgCtx,
    Path(slug): Path<String>,
    Body(body): Body<Logout>,
) -> ApiResult<Json<OidcDto>> {
    let enabled = body.enabled == Some(true);
    let dev = app.cfg.dev;
    let _ = change(&app, &org, slug.clone(), move |tx, id, now| {
        core::set_logout_enabled(tx, id, enabled, now)
    })
    .await?;
    if let Some(uri) = body.backchannel_uri {
        let checked = uri.clone();
        let refusal = tokio::task::spawn_blocking(move || core::callable_address_refusal(&checked, dev))
            .await
            .map_err(anyhow::Error::from)?;
        let _ = change(&app, &org, slug.clone(), move |tx, id, now| {
            core::save_backchannel_logout_uri(tx, id, &uri, refusal, now)
        })
        .await?;
    }
    if let Some(uri) = body.frontchannel_uri {
        let _ = change(&app, &org, slug.clone(), move |tx, id, now| {
            core::save_frontchannel_logout_uri(tx, id, &uri, now)
        })
        .await?;
    }
    change(&app, &org, slug, |_, _, _| Ok(())).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClaimBody {
    source: Option<String>,
    claim_name: Option<String>,
    scope: Option<String>,
}

async fn add_claim(
    State(app): State<AppState>,
    org: OrgCtx,
    Path(slug): Path<String>,
    Body(body): Body<ClaimBody>,
) -> ApiResult<Json<OidcDto>> {
    let source = body.source.ok_or_else(|| ApiError::missing("source"))?;
    let claim = body.claim_name.ok_or_else(|| ApiError::missing("claim_name"))?;
    let scope = body.scope.ok_or_else(|| ApiError::missing("scope"))?;
    change(&app, &org, slug, move |tx, id, now| {
        let client = core::client_for(tx, id, now)?;
        core::add_claim_mapping(tx, client.id, &source, &claim, &scope, now)
    })
    .await
}

async fn remove_claim(
    State(app): State<AppState>,
    org: OrgCtx,
    Path((slug, mapping_id)): Path<(String, String)>,
) -> ApiResult<Json<OidcDto>> {
    let mapping_id = number(&mapping_id)?;
    change(&app, &org, slug, move |tx, id, now| {
        let client = core::client_for(tx, id, now)?;
        core::remove_claim_mapping(tx, client.id, mapping_id)
    })
    .await
}

async fn disconnect_everyone(
    State(app): State<AppState>,
    org: OrgCtx,
    Path(slug): Path<String>,
) -> ApiResult<StatusCode> {
    let now = app.now();
    let client_row_id = org
        .write(move |tx| {
            let app_id = applications::get_by_slug(tx, &slug)?.id;
            Ok(core::client_for(tx, app_id, now)?.id)
        })
        .await?;
    let provider = crate::web::oidc::provider(&app, &org.0).await?;
    provider.run(move |p| p.disconnect_everyone(client_row_id, now)).await?;
    Ok(StatusCode::NO_CONTENT)
}

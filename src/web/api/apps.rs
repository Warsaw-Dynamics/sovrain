//! `/api/v1/apps`: applications and who may use them. Java: web/api/ApiAppsController, dto/App*.

use anyhow::bail;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use rusqlite::{Connection, Transaction};
use serde::{Deserialize, Deserializer, Serialize};

use super::groups::{GroupRef, group_row_id};
use super::{ApiError, ApiResult, Body, MaybeBody, Page, Routes};
use crate::crypto::Keys;
use crate::domain::applications::{self, App, AppKind, Identity, NewApp};
use crate::domain::hooks::EndedBy;
use crate::domain::{Refusal, groups};
use crate::oidc::ApiScope::{AppsDelete, AppsRead, AppsWrite};
use crate::saml::{self, GeneratedKey, SigningAlgorithm};
use crate::scim;
use crate::tenancy::Ts;
use crate::web::{AppState, OrgCtx};

pub fn routes() -> Routes {
    Routes::new()
        .get("/apps", AppsRead, list)
        .post("/apps", AppsWrite, create)
        .get("/apps/{slug}", AppsRead, show)
        .patch("/apps/{slug}", AppsWrite, patch)
        .delete("/apps/{slug}", AppsDelete, remove)
        .put("/apps/{slug}/type", AppsWrite, change_type)
        .post("/apps/{slug}/enable", AppsWrite, enable)
        .post("/apps/{slug}/disable", AppsWrite, disable)
        .put("/apps/{slug}/groups/{groupId}", AppsWrite, set_group_access)
        .delete("/apps/{slug}/groups/{groupId}", AppsWrite, revoke_group_access)
}

#[derive(Serialize)]
struct Access {
    group: GroupRef,
    role: Option<String>,
}

#[derive(Serialize)]
struct AppDto {
    slug: String,
    name: String,
    #[serde(rename = "type")]
    kind: String,
    status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    launcher_url: Option<String>,
    /// Present on a single application, absent in lists.
    #[serde(skip_serializing_if = "Option::is_none")]
    access: Option<Vec<Access>>,
}

impl AppDto {
    fn of(app: App, access: Option<Vec<Access>>) -> AppDto {
        AppDto {
            slug: app.slug,
            name: app.name,
            kind: app.kind.name().to_lowercase(),
            status: app.status.name().to_lowercase(),
            description: app.description,
            launcher_url: app.launcher_url,
            access,
        }
    }
}

fn detail(db: &Connection, app_id: i64) -> anyhow::Result<AppDto> {
    let app = applications::get(db, app_id)?;
    let access = applications::group_access_of(db, app_id)?
        .into_iter()
        .map(|row| {
            let group = groups::get(db, row.group_id)?;
            Ok(Access {
                group: GroupRef::from(&group),
                role: row.role,
            })
        })
        .collect::<anyhow::Result<_>>()?;
    Ok(AppDto::of(app, Some(access)))
}

async fn list(org: OrgCtx) -> ApiResult<Json<Page<AppDto>>> {
    let items = org
        .read(|db| {
            let summaries = applications::list(db)?;
            Ok(summaries.into_iter().map(|s| AppDto::of(s.app, None)).collect())
        })
        .await?;
    Ok(Json(Page {
        items,
        next_cursor: None,
    }))
}

async fn show(org: OrgCtx, Path(slug): Path<String>) -> ApiResult<Json<AppDto>> {
    let dto = org
        .read(move |db| detail(db, applications::get_by_slug(db, &slug)?.id))
        .await?;
    Ok(Json(dto))
}

/// Jackson's enum reading: the constant's exact upper-case name.
fn kind_name<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<AppKind>, D::Error> {
    let Some(text) = Option::<String>::deserialize(deserializer)? else {
        return Ok(None);
    };
    match AppKind::parse(&text) {
        Some(kind) => Ok(Some(kind)),
        None => Err(serde::de::Error::custom(format!(
            "Cannot deserialize value of type ApplicationType from String \"{text}\": not one of the values accepted for Enum class: [OIDC, SCIM, SAML]"
        ))),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AppCreate {
    #[serde(rename = "type", default, deserialize_with = "kind_name")]
    kind: Option<AppKind>,
    name: Option<String>,
    slug: Option<String>,
    provisioning: Option<bool>,
}

/// Java provisionSamlConfig: the first signing key is generated here, before the write transaction.
async fn first_signing_key(kind: AppKind, slug: String, now: Ts) -> anyhow::Result<Option<GeneratedKey>> {
    if kind != AppKind::Saml {
        return Ok(None);
    }
    let generate = move || saml::generate_key(SigningAlgorithm::Rsa2048Sha256, &slug, now);
    Ok(Some(tokio::task::spawn_blocking(generate).await??))
}

/// The `SamlSetup` of `applications::create` and `change_type` over the key made by [`first_signing_key`].
fn saml_setup<'a>(
    keys: &'a Keys,
    first_key: &'a Option<GeneratedKey>,
) -> impl Fn(&Transaction<'_>, &App, Ts) -> anyhow::Result<()> + 'a {
    move |tx, app, now| match first_key {
        Some(key) => saml::provision(keys, key)(tx, app, now),
        None => bail!(
            "No signing key was generated for application '{}': it is not a SAML application",
            app.slug
        ),
    }
}

async fn create(State(app): State<AppState>, org: OrgCtx, Body(body): Body<AppCreate>) -> ApiResult<Response> {
    let kind = body.kind.ok_or_else(|| ApiError::missing("type"))?;
    let name = body.name.unwrap_or_default();
    let slug = match body.slug {
        Some(slug) => slug,
        None if name.trim().is_empty() => String::new(),
        None => {
            return Err(Refusal::rejected("Invalid slug 'null': Slug must not be empty.").into());
        }
    };
    let provisions = kind == AppKind::Scim || (kind == AppKind::Saml && body.provisioning == Some(true));
    let now = app.now();
    let first_key = first_signing_key(kind, slug.clone(), now).await?;
    let keys = app.tenancy.keys().clone();
    let dto = org
        .write(move |tx| {
            let setup = saml_setup(&keys, &first_key);
            let created = applications::create(tx, &NewApp { kind, name, slug }, now, &setup)?;
            if provisions {
                scim::ensure_connection(tx, created.id, now)?;
            }
            detail(tx, created.id)
        })
        .await?;
    Ok((StatusCode::CREATED, Json(dto)).into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AppPatch {
    name: Option<String>,
    slug: Option<String>,
    description: Option<String>,
    launcher_url: Option<String>,
}

async fn patch(
    State(app): State<AppState>,
    org: OrgCtx,
    Path(slug): Path<String>,
    Body(body): Body<AppPatch>,
) -> ApiResult<Json<AppDto>> {
    let now = app.now();
    let dto = org
        .write(move |tx| {
            let current = applications::get_by_slug(tx, &slug)?;
            let identity = Identity {
                name: body.name.as_deref().unwrap_or(&current.name),
                slug: body.slug.as_deref().unwrap_or(&current.slug),
                description: body.description.as_deref().or(current.description.as_deref()),
            };
            applications::rename(tx, current.id, &identity, now)?;
            if let Some(url) = &body.launcher_url {
                applications::update_launcher_url(tx, current.id, Some(url), now)?;
            }
            detail(tx, current.id)
        })
        .await?;
    Ok(Json(dto))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TypePut {
    #[serde(rename = "type", default, deserialize_with = "kind_name")]
    kind: Option<AppKind>,
}

async fn change_type(
    State(app): State<AppState>,
    org: OrgCtx,
    Path(slug): Path<String>,
    Body(body): Body<TypePut>,
) -> ApiResult<Json<AppDto>> {
    let now = app.now();
    let keys = app.tenancy.keys().clone();
    let first_key = match body.kind {
        Some(kind) => {
            let slug = slug.clone();
            let current = org.read(move |db| applications::get_by_slug(db, &slug)).await?;
            first_signing_key(kind, current.slug, now).await?
        }
        None => None,
    };
    let dto = org
        .write(move |tx| {
            let current = applications::get_by_slug(tx, &slug)?;
            let Some(kind) = body.kind else {
                let message = match current.kind {
                    AppKind::Oidc => format!(
                        "Cannot change application id={} from OIDC to null: an OIDC application keeps its protocol",
                        current.id
                    ),
                    _ => "Send 'type', the new application type".to_string(),
                };
                return Err(Refusal::Rejected(message).into());
            };
            applications::change_type(tx, current.id, kind, now, &saml_setup(&keys, &first_key))?;
            detail(tx, current.id)
        })
        .await?;
    Ok(Json(dto))
}

async fn enable(State(app): State<AppState>, org: OrgCtx, Path(slug): Path<String>) -> ApiResult<StatusCode> {
    let now = app.now();
    org.write(move |tx| applications::enable(tx, applications::get_by_slug(tx, &slug)?.id, now))
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn disable(State(app): State<AppState>, org: OrgCtx, Path(slug): Path<String>) -> ApiResult<StatusCode> {
    let id = org.read(move |db| Ok(applications::get_by_slug(db, &slug)?.id)).await?;
    applications::disable(&org, id, app.now()).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn remove(org: OrgCtx, Path(slug): Path<String>) -> ApiResult<StatusCode> {
    let id = org.read(move |db| Ok(applications::get_by_slug(db, &slug)?.id)).await?;
    applications::delete(&org, id, EndedBy::System).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RolePut {
    role: Option<String>,
}

async fn set_group_access(
    State(app): State<AppState>,
    org: OrgCtx,
    Path((slug, group_id)): Path<(String, String)>,
    MaybeBody(body): MaybeBody<RolePut>,
) -> ApiResult<StatusCode> {
    let now = app.now();
    let role = body.and_then(|body| body.role);
    org.write(move |tx| {
        let app_id = applications::get_by_slug(tx, &slug)?.id;
        let group = group_row_id(tx, &group_id)?.id;
        applications::set_group_role(tx, app_id, group, role.as_deref(), now)
    })
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn revoke_group_access(org: OrgCtx, Path((slug, group_id)): Path<(String, String)>) -> ApiResult<StatusCode> {
    org.write(move |tx| {
        let app_id = applications::get_by_slug(tx, &slug)?.id;
        applications::revoke_group(tx, app_id, group_row_id(tx, &group_id)?.id)
    })
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

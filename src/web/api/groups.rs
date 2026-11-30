//! `/api/v1/groups`: list, read, create, rename, delete and membership. Java: web/api/ApiGroupsController.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};

use super::{ApiCaller, ApiResult, Body, Page, Routes};
use crate::domain::groups::{self, Group, GroupForm, GroupMember};
use crate::domain::{Refusal, Switch, accounts, users};
use crate::oidc::ApiScope::{GroupsDelete, GroupsRead, GroupsWrite};
use crate::web::{AppState, OrgCtx};

pub fn routes() -> Routes {
    Routes::new()
        .get("/groups", GroupsRead, list)
        .post("/groups", GroupsWrite, create)
        .get("/groups/{id}", GroupsRead, show)
        .patch("/groups/{id}", GroupsWrite, patch)
        .delete("/groups/{id}", GroupsDelete, remove)
        .put("/groups/{id}/members/{userId}", GroupsWrite, add_member)
        .delete("/groups/{id}/members/{userId}", GroupsWrite, remove_member)
}

#[derive(Serialize)]
pub struct GroupRef {
    pub id: String,
    pub name: String,
}

impl From<&Group> for GroupRef {
    fn from(group: &Group) -> GroupRef {
        GroupRef {
            id: group.external_id.clone(),
            name: group.name.clone(),
        }
    }
}

#[derive(Serialize)]
struct Member {
    id: String,
    login: String,
    display_name: Option<String>,
    suspended: bool,
}

#[derive(Serialize)]
struct GroupDto {
    id: String,
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    default_group: bool,
    built_in: bool,
    member_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    members: Option<Vec<Member>>,
}

impl GroupDto {
    fn of(group: Group, member_count: usize, members: Option<Vec<Member>>) -> GroupDto {
        GroupDto {
            id: group.external_id,
            name: group.name,
            description: group.description,
            default_group: group.default_group,
            built_in: group.system,
            member_count,
            members,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GroupWrite {
    name: Option<String>,
    description: Option<String>,
    default_group: Option<bool>,
}

fn detail(db: &rusqlite::Connection, group_id: i64) -> anyhow::Result<GroupDto> {
    let (group, members) = groups::get_detail(db, group_id)?;
    let members: Vec<Member> = members
        .into_iter()
        .map(|member: GroupMember| {
            let id = accounts::external_id_of(db, member.user_id)?.unwrap_or_default();
            Ok(Member {
                id,
                login: member.login,
                display_name: member.display_name,
                suspended: member.suspended,
            })
        })
        .collect::<anyhow::Result<_>>()?;
    Ok(GroupDto::of(group, members.len(), Some(members)))
}

pub fn group_row_id(db: &rusqlite::Connection, external_id: &str) -> anyhow::Result<Group> {
    groups::find_by_external_id(db, external_id)?
        .ok_or_else(|| Refusal::NotFound(format!("Unknown group: external id '{external_id}'")).into())
}

async fn list(org: OrgCtx) -> ApiResult<Json<Page<GroupDto>>> {
    let items = org
        .read(|db| {
            Ok(groups::list(db)?
                .into_iter()
                .map(|(group, count)| GroupDto::of(group, count as usize, None))
                .collect())
        })
        .await?;
    Ok(Json(Page {
        items,
        next_cursor: None,
    }))
}

async fn show(org: OrgCtx, Path(id): Path<String>) -> ApiResult<Json<GroupDto>> {
    let dto = org.read(move |db| detail(db, group_row_id(db, &id)?.id)).await?;
    Ok(Json(dto))
}

async fn create(State(app): State<AppState>, org: OrgCtx, Body(body): Body<GroupWrite>) -> ApiResult<Response> {
    let now = app.now();
    let name = body.name.ok_or_else(|| super::ApiError::missing("name"))?;
    let dto = org
        .write(move |tx| {
            let form = GroupForm {
                name: &name,
                description: body.description.as_deref(),
                default_group: Switch::from(body.default_group == Some(true)),
            };
            let group = groups::create(tx, &form, now)?;
            detail(tx, group.id)
        })
        .await?;
    Ok((StatusCode::CREATED, Json(dto)).into_response())
}

async fn patch(
    State(app): State<AppState>,
    org: OrgCtx,
    Path(id): Path<String>,
    Body(body): Body<GroupWrite>,
) -> ApiResult<Json<GroupDto>> {
    let now = app.now();
    let dto = org
        .write(move |tx| {
            let current = group_row_id(tx, &id)?;
            let form = GroupForm {
                name: body.name.as_deref().unwrap_or(&current.name),
                description: body.description.as_deref().or(current.description.as_deref()),
                default_group: Switch::from(body.default_group.unwrap_or(current.default_group)),
            };
            groups::update(tx, current.id, &form, now)?;
            detail(tx, current.id)
        })
        .await?;
    Ok(Json(dto))
}

async fn remove(State(app): State<AppState>, org: OrgCtx, Path(id): Path<String>) -> ApiResult<StatusCode> {
    let now = app.now();
    org.write(move |tx| groups::delete(tx, group_row_id(tx, &id)?.id, now))
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn add_member(
    State(app): State<AppState>,
    org: OrgCtx,
    Path((id, user_id)): Path<(String, String)>,
) -> ApiResult<StatusCode> {
    let (group, user) = org
        .read(move |db| {
            let group = group_row_id(db, &id)?.id;
            Ok((group, users::get_by_external_id(db, &user_id)?.user.id))
        })
        .await?;
    groups::add_member(&org, group, user, app.now()).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn remove_member(
    State(app): State<AppState>,
    org: OrgCtx,
    caller: ApiCaller,
    Path((id, user_id)): Path<(String, String)>,
) -> ApiResult<StatusCode> {
    let (now, actor) = (app.now(), caller.principal.user.id);
    org.write(move |tx| {
        let group = group_row_id(tx, &id)?.id;
        let user = users::get_by_external_id(tx, &user_id)?.user.id;
        groups::remove_member(tx, actor, group, user, now)
    })
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

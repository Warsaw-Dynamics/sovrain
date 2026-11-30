//! `/api/v1/users` and `/api/v1/invites`: people, their profile, groups and invitations.
//! Java: web/api/ApiUsersController, ApiInvitesController, dto/User*, Invite*.

use std::collections::{BTreeMap, HashSet};

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};

use super::groups::GroupRef;
use super::{ApiCaller, ApiResult, Body, Page, Routes, error, number};
use crate::domain::attributes::{self, ProfileUpdate};
use crate::domain::invites::{self, InviteBatchOutcome, InviteEntries, InviteOutcome};
use crate::domain::users::{self, MembershipChange, PageRequest, UserDetail, UserListFilter, list_page};
use crate::domain::{Refusal, accounts, groups};
use crate::mail::{self, MailResult, MailType};
use crate::oidc::ApiScope::{InvitesWrite, UsersDelete, UsersRead, UsersWrite};
use crate::web::{App, AppState, OrgCtx};

pub fn routes() -> Routes {
    Routes::new()
        .get("/users", UsersRead, list)
        .get("/users/{id}", UsersRead, show)
        .patch("/users/{id}", UsersWrite, patch)
        .put("/users/{id}/attributes", UsersWrite, put_attributes)
        .put("/users/{id}/groups", UsersWrite, put_groups)
        .post("/users/{id}/suspend", UsersWrite, suspend)
        .post("/users/{id}/restore", UsersWrite, restore)
        .post("/users/{id}/invite", InvitesWrite, resend_invite)
        .delete("/users/{id}", UsersDelete, remove)
        .post("/invites", InvitesWrite, invite)
}

#[derive(Serialize)]
struct UserSummary {
    id: String,
    login: String,
    email: Option<String>,
    display_name: Option<String>,
    status: &'static str,
    suspended: bool,
    owner: bool,
    admin: bool,
    created_at: String,
}

#[derive(Serialize)]
struct UserDto {
    id: String,
    login: String,
    email: Option<String>,
    display_name: Option<String>,
    first_name: Option<String>,
    last_name: Option<String>,
    status: &'static str,
    suspended: bool,
    groups: Vec<GroupRef>,
    attributes: BTreeMap<String, Option<String>>,
    created_at: String,
}

impl UserDto {
    fn of(detail: UserDetail, id: &str) -> UserDto {
        let UserDetail {
            user,
            status,
            profile,
            attributes,
            all_groups,
            member_of,
        } = detail;
        let (display_name, first_name, last_name) = profile
            .map(|p| (p.display_name, p.first_name, p.last_name))
            .unwrap_or_default();
        UserDto {
            id: id.to_string(),
            login: user.login,
            email: user.email.map(|(_, original)| original),
            display_name,
            first_name,
            last_name,
            status: status.name(),
            suspended: user.suspended_at.is_some(),
            groups: all_groups
                .iter()
                .filter(|group| member_of.contains(&group.id))
                .map(GroupRef::from)
                .collect(),
            attributes: attributes.into_iter().collect(),
            created_at: user.inserted_at.to_java_string(),
        }
    }
}

#[derive(Deserialize)]
struct ListQuery {
    q: Option<String>,
    status: Option<String>,
    limit: Option<String>,
    cursor: Option<String>,
}

async fn list(org: OrgCtx, Query(query): Query<ListQuery>) -> ApiResult<Json<Page<UserSummary>>> {
    let limit = query.limit.filter(|text| !text.is_empty());
    let limit = limit.as_deref().map(number).transpose()?;
    let page = PageRequest::of(limit, query.cursor.as_deref())?;
    let filter = UserListFilter::parse(query.q.as_deref(), query.status.as_deref());
    let (rows, next_cursor) = org.read(move |db| list_page(db, &filter, page)).await?;
    let items = rows
        .into_iter()
        .map(|row| UserSummary {
            status: row.status().name(),
            suspended: row.suspended_at.is_some(),
            created_at: row.inserted_at.to_java_string(),
            id: row.external_id,
            login: row.login,
            email: row.email_original,
            display_name: row.display_name,
            owner: row.owner,
            admin: row.admin,
        })
        .collect();
    Ok(Json(Page { items, next_cursor }))
}

fn dto(db: &rusqlite::Connection, id: &str) -> anyhow::Result<UserDto> {
    Ok(UserDto::of(users::get_by_external_id(db, id)?, id))
}

fn user_row_id(db: &rusqlite::Connection, id: &str) -> anyhow::Result<i64> {
    Ok(users::get_by_external_id(db, id)?.user.id)
}

async fn show(org: OrgCtx, Path(id): Path<String>) -> ApiResult<Json<UserDto>> {
    Ok(Json(org.read(move |db| dto(db, &id)).await?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfilePatch {
    display_name: Option<String>,
    first_name: Option<String>,
    last_name: Option<String>,
}

async fn patch(
    State(app): State<AppState>,
    org: OrgCtx,
    Path(id): Path<String>,
    Body(body): Body<ProfilePatch>,
) -> ApiResult<Json<UserDto>> {
    let now = app.now();
    let result = org
        .write(move |tx| {
            let detail = users::get_by_external_id(tx, &id)?;
            let current = detail.profile.as_ref();
            let keep = |sent: &Option<String>, stored: Option<&Option<String>>| {
                sent.clone().or_else(|| stored.cloned().flatten())
            };
            let display_name = keep(&body.display_name, current.map(|p| &p.display_name));
            let first_name = keep(&body.first_name, current.map(|p| &p.first_name));
            let last_name = keep(&body.last_name, current.map(|p| &p.last_name));
            let update = ProfileUpdate {
                display_name: display_name.as_deref(),
                first_name: first_name.as_deref(),
                last_name: last_name.as_deref(),
            };
            attributes::update_profile(tx, detail.user.id, &update, now)?;
            dto(tx, &id)
        })
        .await?;
    Ok(Json(result))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AttributesPut {
    attributes: Option<BTreeMap<String, Option<String>>>,
}

async fn put_attributes(
    State(app): State<AppState>,
    org: OrgCtx,
    Path(id): Path<String>,
    Body(body): Body<AttributesPut>,
) -> ApiResult<Json<UserDto>> {
    let Some(values) = body.attributes else {
        return Err(Refusal::rejected("Send 'attributes', the complete map; {} removes every attribute").into());
    };
    let now = app.now();
    let result = org
        .write(move |tx| {
            let user_id = user_row_id(tx, &id)?;
            let values: Vec<_> = values.into_iter().collect();
            attributes::replace_custom_values(tx, user_id, &values, now)?;
            dto(tx, &id)
        })
        .await?;
    Ok(Json(result))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GroupsPut {
    groups: Option<Vec<String>>,
}

async fn put_groups(
    State(app): State<AppState>,
    org: OrgCtx,
    caller: ApiCaller,
    Path(id): Path<String>,
    Body(body): Body<GroupsPut>,
) -> ApiResult<Json<UserDto>> {
    let Some(wanted) = body.groups else {
        return Err(Refusal::rejected("Send 'groups', the complete list of group ids; [] leaves only All").into());
    };
    let (actor_id, now) = (caller.principal.user.id, app.now());
    let change = org
        .read(move |db| {
            let user_id = user_row_id(db, &id)?;
            let group_ids = group_ids::<HashSet<_>>(db, &wanted)?;
            Ok((
                MembershipChange {
                    actor_id,
                    user_id,
                    group_ids,
                },
                id,
            ))
        })
        .await?;
    let (change, id) = change;
    users::set_memberships(&org, change, now).await?;
    Ok(Json(org.read(move |db| dto(db, &id)).await?))
}

/// A group named in a request body is bad input, not a missing resource: 422 rather than 404.
fn group_ids<C: FromIterator<i64>>(db: &rusqlite::Connection, ids: &[String]) -> anyhow::Result<C> {
    ids.iter()
        .map(|id| {
            groups::find_by_external_id(db, id)?
                .map(|group| group.id)
                .ok_or_else(|| Refusal::rejected(format!("Unknown group in 'groups': '{id}'")).into())
        })
        .collect()
}

macro_rules! user_actions {
    ($($action:ident),+ $(,)?) => {$(
        async fn $action(
            State(app): State<AppState>,
            org: OrgCtx,
            Path(id): Path<String>,
        ) -> ApiResult<StatusCode> {
            let user_id = org.read(move |db| user_row_id(db, &id)).await?;
            users::$action(&org, user_id, app.now()).await?;
            Ok(StatusCode::NO_CONTENT)
        }
    )+};
}

user_actions!(suspend);

async fn remove(State(app): State<AppState>, org: OrgCtx, Path(id): Path<String>) -> ApiResult<StatusCode> {
    let user_id = org.read(move |db| user_row_id(db, &id)).await?;
    let removal = users::Removal {
        user_id,
        log: &app.cfg.data_dir.join(users::DELETION_LOG),
    };
    users::remove(&app.tenancy, &org, removal, app.now()).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn restore(State(app): State<AppState>, org: OrgCtx, Path(id): Path<String>) -> ApiResult<StatusCode> {
    let now = app.now();
    org.write(move |tx| users::restore(tx, user_row_id(tx, &id)?, now))
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// The invitation budget is per user, not per grant: approving more grants must not multiply it.
fn reserve_mail(app: &App, caller: &ApiCaller, emails: usize) -> bool {
    let key = format!("user:{}", caller.principal.user.id);
    emails == 0 || app.limits.try_consume_many("invite", &key, emails as u32)
}

async fn mail_invite(app: &App, org: &OrgCtx, to: &str, token: &str) -> anyhow::Result<MailResult> {
    let base = app.tenancy.org_url(org.slug(), "").await?;
    mail::send(
        app,
        org,
        MailType::OrgInvite,
        to,
        &[("baseUrl", &base), ("token", token)],
    )
    .await
}

#[derive(Serialize)]
struct ResendDto {
    status: &'static str,
    reason: Option<String>,
}

async fn resend_invite(
    State(app): State<AppState>,
    org: OrgCtx,
    caller: ApiCaller,
    Path(id): Path<String>,
) -> ApiResult<Json<ResendDto>> {
    let user_id = org.read(move |db| user_row_id(db, &id)).await?;
    let now = app.now();
    let budget_app = app.clone();
    let budget_caller = caller.clone();
    let issued = org
        .write(move |tx| {
            let mut reserve = |emails| reserve_mail(&budget_app, &budget_caller, emails);
            users::resend_invite(tx, user_id, &mut reserve, now)
        })
        .await?;
    let result = mail_invite(&app, &org, &issued.email, &issued.invite_token).await?;
    if result.is_sent() {
        let token = issued.invite_token;
        org.read(move |db| users::keep_only_invite(db, user_id, &token)).await?;
    }
    let (status, reason) = match result {
        MailResult::Sent => ("sent", None),
        MailResult::Failed(reason) => ("failed", Some(reason)),
        MailResult::Suppressed(why) => ("suppressed", Some(why.to_string())),
    };
    Ok(Json(ResendDto { status, reason }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InvitesPost {
    entries: Option<Vec<String>>,
    groups: Option<Vec<String>>,
}

#[derive(Serialize)]
struct InviteResult {
    entry: String,
    outcome: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    user: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    invite_url: Option<String>,
}

async fn invite(
    State(app): State<AppState>,
    org: OrgCtx,
    caller: ApiCaller,
    Body(body): Body<InvitesPost>,
) -> ApiResult<Response> {
    let wanted = body.groups.unwrap_or_default();
    // Group membership is groups:write power; without this an invite into Owners would mint an owner.
    if !wanted.is_empty()
        && !caller
            .principal
            .grant
            .scope_list()
            .contains(&crate::oidc::ApiScope::GroupsWrite)
    {
        return Ok(scope_required());
    }
    let group_ids = org.read(move |db| group_ids::<Vec<_>>(db, &wanted)).await?;
    let entries = InviteEntries::plain(&body.entries.unwrap_or_default());
    let adding = entries.entries.iter().filter(|entry| entry.is_ready()).count();
    let seats = crate::web::seats::hold(&app).await;
    if let Some(room) = crate::web::seats::room(&app, org.slug()).await?
        && !room.fits(adding)
    {
        return Ok(error(StatusCode::FORBIDDEN, "license_seats", &room.message()));
    }
    let reserve = |emails| reserve_mail(&app, &caller, emails);
    let batch = invites::invite_batch(&org, entries, reserve, app.now()).await?;
    drop(seats);
    let outcomes = match batch {
        InviteBatchOutcome::Invited(outcomes) => outcomes,
        InviteBatchOutcome::Invalid(entries) => {
            let message = not_added_message(entries.not_added);
            return Ok(error(StatusCode::UNPROCESSABLE_ENTITY, "refused", &message));
        }
        InviteBatchOutcome::LimitReached => {
            let message = crate::domain::users::INVITE_MAIL_LIMIT_REACHED;
            return Ok(error(StatusCode::TOO_MANY_REQUESTS, "rate_limited", message));
        }
    };
    let mut results = Vec::with_capacity(outcomes.len());
    for outcome in outcomes {
        results.push(invited_result(&app, &org, outcome, &group_ids).await?);
    }
    Ok(Json(serde_json::json!({ "results": results })).into_response())
}

fn scope_required() -> Response {
    let scope = crate::oidc::ApiScope::GroupsWrite.value();
    let message = format!("This token lacks the scope '{scope}', needed to add invited users to groups.");
    let mut response = error(StatusCode::FORBIDDEN, "insufficient_scope", &message);
    let challenge = format!("Bearer error=\"insufficient_scope\", scope=\"{scope}\"");
    if let Ok(value) = challenge.parse() {
        response
            .headers_mut()
            .insert(axum::http::header::WWW_AUTHENTICATE, value);
    }
    response
}

fn not_added_message(not_added: usize) -> String {
    let what = if not_added == 1 {
        "1 entry was not added".to_string()
    } else {
        format!("{not_added} entries were not added")
    };
    format!(
        "{what} (at most {} entries of at most {} characters); nothing was sent.",
        invites::MAX_ENTRIES,
        invites::MAX_ENTRY_LENGTH
    )
}

/// Mails an email invite, puts the new user into the groups and reports what happened to the entry.
async fn invited_result(app: &App, org: &OrgCtx, outcome: InviteOutcome, group_ids: &[i64]) -> ApiResult<InviteResult> {
    let result = |entry: String, outcome| InviteResult {
        entry,
        outcome,
        reason: None,
        user: None,
        invite_url: None,
    };
    let (entry, invited, created) = match outcome {
        InviteOutcome::Emailed { entry, invited } => (entry, invited, false),
        InviteOutcome::Created { entry, invited } => (entry, invited, true),
        InviteOutcome::Failed { entry, reason } => {
            return Ok(InviteResult {
                reason: Some(reason),
                ..result(entry.value, "failed")
            });
        }
        InviteOutcome::Skipped(entry) => {
            return Ok(InviteResult {
                reason: Some(entry.reason),
                ..result(entry.value, "skipped")
            });
        }
    };
    if !created {
        mail_invite(app, org, &entry.value, &invited.invite_token).await?;
    }
    for group_id in group_ids {
        groups::add_member(org, *group_id, invited.user_id, app.now()).await?;
    }
    let user_id = invited.user_id;
    let user = org.read(move |db| accounts::external_id_of(db, user_id)).await?;
    let invite_url = if created {
        let path = format!("/accept-invite?token={}", invited.invite_token);
        Some(app.tenancy.org_url(org.slug(), &path).await?)
    } else {
        None
    };
    let outcome = if created { "created" } else { "emailed" };
    Ok(InviteResult {
        user,
        invite_url,
        ..result(entry.value, outcome)
    })
}

//! The groups pages: the list with its bulk changes, one group (details, two-step switch, delete, the members
//! tab and the "Add members" panel with its JSON endpoints). Java: web/admin/{GroupsAdminController,
//! GroupMembersController, GroupListView, GroupMembersView, BulkAction, BulkTarget}.

use std::collections::{BTreeSet, HashSet};

use anyhow::Context;
use askama::Template;
use axum::Json;
use axum::Router;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};

use super::scim::scim_for;
use super::users::Params;
use super::with_admin_nav;
use super::{refused, security};
use crate::domain::groups::{
    self, BulkMembership, Copied, Group, GroupForm, GroupMemberRow, GroupOption, MAX_PEOPLE, MemberChange, PickQuery,
    Transfer,
};
use crate::domain::users::{UserListFilter, UserStatusCounts};
use crate::domain::{Refusal, require_count};
use crate::scim::{self, MembershipChange};
use crate::web::page::{Page, Sort, SortDir, TablePage, filters, utf16_prefix};
use crate::web::{Admin, AppState, Error, Htmx, OrgCtx, redirect, render, toast};

const LIST_PAGE_SIZE: i32 = 25;
const SORT_KEYS: [&str; 3] = ["name", "members", "created"];
const UNDO_MAX: usize = 500;
const REGION: &str = "#members-region";

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/admin/groups", get(list).post(create))
        .route("/admin/groups/search", get(search))
        .route("/admin/groups/new", get(create_form))
        .route("/admin/groups/members", post(change_members))
        .route("/admin/groups/members/preview", post(preview_members))
        .route("/admin/groups/{id}", get(page).post(update))
        .route("/admin/groups/{id}/two-step", post(security::group_two_step_switch))
        .route("/admin/groups/{id}/delete", post(delete))
        .route("/admin/groups/{id}/members/add", post(add_members))
        .route("/admin/groups/{id}/members/remove", post(remove_members))
        .route("/admin/groups/{id}/members/copy", post(copy_members))
        .route("/admin/groups/{id}/members/scim-impact", post(scim_impact))
        .route("/admin/groups/{id}/members/{user_id}/remove", post(remove_one))
        .route("/admin/groups/{id}/pick", get(pick))
        .route("/admin/groups/{id}/pick/rows", post(picked_rows))
        .route("/admin/groups/{id}/pick/resolve", post(resolve))
}

/// Whether the saved policy looks at group switches (Java `requirement().usesGroups()`).
fn groups_use_two_step(db: &Connection) -> anyhow::Result<bool> {
    Ok(crate::mfa::load_policy(db)?.requirement.uses_groups())
}

/// One line of the "SCIM impact" answer: the SP accounts a membership change would deactivate or delete.
#[derive(Serialize)]
pub struct ScimAccountLoss {
    application: String,
    accounts: usize,
    behavior: &'static str,
}

/// Java ScimRemovalImpact.preview: the accounts the change would newly deprovision, per enabled connection.
async fn scim_losses(app: &AppState, org: &OrgCtx, change: MembershipChange) -> Result<Vec<ScimAccountLoss>, Error> {
    let scim = scim_for(app, org);
    let losses = scim::blocking(move || scim.removal_impact(&change))
        .await
        .map_err(refused)?;
    Ok(losses
        .into_iter()
        .map(|loss| ScimAccountLoss {
            application: loss.application,
            accounts: loss.accounts,
            behavior: loss.behavior.as_str(),
        })
        .collect())
}

// ---- the list ---------------------------------------------------------------------------------------------------

pub struct GroupListItem {
    pub group: Group,
    pub member_count: i64,
}

impl GroupListItem {
    /// System groups change one user at a time, from the user page; bulk changes skip them.
    pub fn is_selectable(&self) -> bool {
        !self.group.system
    }

    pub fn description(&self) -> &str {
        self.group
            .description
            .as_deref()
            .filter(|text| !text.is_empty())
            .unwrap_or("—")
    }

    pub fn created(&self) -> String {
        self.group.inserted_at.to_java_string()[..10].to_string()
    }
}

/// The groups list: search, kind filter, sort and paging over every group of the org.
pub struct GroupListView {
    pub rows: Vec<GroupListItem>,
    pub sort: Sort,
    pub q: String,
    pub kind: String,
    pub page: TablePage,
    pub selectable: usize,
}

fn normal_kind(kind: Option<&str>) -> String {
    match kind.map(str::to_lowercase).as_deref() {
        Some(known @ ("default" | "system" | "custom")) => known.to_string(),
        _ => "all".to_string(),
    }
}

fn matching(all: Vec<GroupListItem>, q: Option<&str>, kind: &str) -> Vec<GroupListItem> {
    let needle = q.unwrap_or_default().trim().to_lowercase();
    let contains = |value: Option<&str>| value.is_some_and(|text| text.to_lowercase().contains(&needle));
    all.into_iter()
        .filter(|item| match kind {
            "default" => item.group.default_group,
            "system" => item.group.system,
            "custom" => !item.group.system,
            _ => true,
        })
        .filter(|item| {
            needle.is_empty() || contains(Some(&item.group.name)) || contains(item.group.description.as_deref())
        })
        .collect()
}

impl GroupListView {
    fn of(all: Vec<GroupListItem>, q: Option<&str>, kind: Option<&str>, sort: Sort, page_number: i32) -> GroupListView {
        let kind = normal_kind(kind);
        let mut found = matching(all, q, &kind);
        found.sort_by(|a, b| {
            let order = match sort.key() {
                "members" => a.member_count.cmp(&b.member_count),
                "created" => a.group.inserted_at.cmp(&b.group.inserted_at),
                _ => a.group.name.to_lowercase().cmp(&b.group.name.to_lowercase()),
            };
            (if sort.dir() == SortDir::Desc {
                order.reverse()
            } else {
                order
            })
            .then(a.group.id.cmp(&b.group.id))
        });
        let page = TablePage::of(page_number, LIST_PAGE_SIZE, found.len() as i64);
        let selectable = found.iter().filter(|item| item.is_selectable()).count();
        let (from, to) = (page.offset() as usize, page.last_row() as usize);
        let rows = found.into_iter().skip(from).take(to - from).collect();
        GroupListView {
            rows,
            sort,
            q: q.unwrap_or_default().trim().to_string(),
            kind,
            page,
            selectable,
        }
    }
}

fn list_items(db: &Connection) -> anyhow::Result<Vec<GroupListItem>> {
    Ok(groups::list(db)?
        .into_iter()
        .map(|(group, member_count)| GroupListItem { group, member_count })
        .collect())
}

#[derive(Template)]
#[template(path = "admin/groups.html")]
struct GroupsPage {
    page: Page,
    view: GroupListView,
    groups_use_two_step: bool,
}

#[derive(Template)]
#[template(path = "admin/groups-region.html")]
struct GroupsRegion {
    view: GroupListView,
    groups_use_two_step: bool,
}

#[derive(Deserialize)]
struct ListQuery {
    q: Option<String>,
    kind: Option<String>,
    sort: Option<String>,
    dir: Option<String>,
    page: Option<String>,
}

fn list_sort(sort: Option<&str>, dir: Option<&str>) -> Sort {
    Sort::of(sort, dir, &SORT_KEYS, Sort::new("name", SortDir::Asc))
}

fn page_number(raw: Option<&str>) -> i32 {
    raw.and_then(|text| text.trim().parse().ok()).unwrap_or(1)
}

async fn list(
    org: OrgCtx,
    State(app): State<AppState>,
    _admin: Admin,
    Htmx(htmx): Htmx,
    page: Page,
    Query(query): Query<ListQuery>,
) -> Result<Response, Error> {
    let sort = list_sort(query.sort.as_deref(), query.dir.as_deref());
    let (items, use_two_step) = org.read(|db| Ok((list_items(db)?, groups_use_two_step(db)?))).await?;
    let view = GroupListView::of(
        items,
        query.q.as_deref(),
        query.kind.as_deref(),
        sort,
        page_number(query.page.as_deref()),
    );
    if htmx {
        return render(&GroupsRegion {
            view,
            groups_use_two_step: use_two_step,
        });
    }
    render(&GroupsPage {
        page: with_admin_nav(page, &org, app.now()).await?,
        view,
        groups_use_two_step: use_two_step,
    })
}

#[derive(Deserialize)]
struct SearchQuery {
    q: Option<String>,
    user: Option<String>,
}

/// Up to 30 groups, All left out, whose name contains `q`; `member` is for `user`.
async fn search(org: OrgCtx, _admin: Admin, Query(query): Query<SearchQuery>) -> Result<Json<Vec<GroupOption>>, Error> {
    let user: i64 = query
        .user
        .as_deref()
        .map_or(Ok(0), str::parse)
        .map_err(|_| Error::status(StatusCode::BAD_REQUEST))?;
    let q = query.q.unwrap_or_default();
    let found = org
        .read(move |db| groups::search(db, &q, user))
        .await
        .map_err(refused)?;
    Ok(Json(found))
}

// ---- bulk changes on the list ------------------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq)]
enum BulkAction {
    Add,
    Remove,
}

fn bulk_action(raw: &str) -> Result<BulkAction, Error> {
    match raw {
        "add" => Ok(BulkAction::Add),
        "remove" => Ok(BulkAction::Remove),
        other => Err(refused(
            Refusal::rejected(format!("Unknown bulk action: '{other}'.")).into(),
        )),
    }
}

fn long_ids(values: Vec<String>) -> Result<Vec<i64>, Error> {
    values
        .iter()
        .map(|raw| raw.trim().parse().map_err(|_| Error::status(StatusCode::BAD_REQUEST)))
        .collect()
}

/// The groups of a bulk change: the picked ids, or with `all` every custom group matching the list's filter.
async fn bulk_groups(org: &OrgCtx, params: &Params) -> Result<BTreeSet<i64>, Error> {
    if !params.flag("all") {
        return Ok(long_ids(params.all("group"))?.into_iter().collect());
    }
    let (q, kind) = (
        params.get("q").map(str::to_string),
        params.get("kind").map(str::to_string),
    );
    let items = org.read(list_items).await?;
    let found = matching(items, q.as_deref(), &normal_kind(kind.as_deref()));
    Ok(found
        .into_iter()
        .filter(GroupListItem::is_selectable)
        .map(|item| item.group.id)
        .collect())
}

async fn bulk_change(org: &OrgCtx, params: &Params) -> Result<BulkMembership, Error> {
    let (group_ids, users) = (bulk_groups(org, params).await?, long_ids(params.all("user"))?);
    BulkMembership::new(group_ids, users).map_err(|refusal| refused(refusal.into()))
}

#[derive(Serialize)]
struct MembersPreview {
    change: i64,
    same: i64,
    scim: Vec<ScimAccountLoss>,
}

/// What a bulk change would do: memberships it changes, ones already as asked, and SP accounts a removal costs.
async fn preview_members(
    org: OrgCtx,
    State(app): State<AppState>,
    _admin: Admin,
    params: Params,
) -> Result<Json<MembersPreview>, Error> {
    let action = bulk_action(params.text("action"))?;
    let change = bulk_change(&org, &params).await?;
    let (pairs, existing) = (change.pairs() as i64, {
        let counted = change.clone();
        org.read(move |db| groups::count_existing(db, &counted)).await?
    });
    Ok(Json(match action {
        BulkAction::Add => MembersPreview {
            change: pairs - existing,
            same: existing,
            scim: Vec::new(),
        },
        BulkAction::Remove => MembersPreview {
            change: existing,
            same: pairs - existing,
            scim: scim_losses(
                &app,
                &org,
                MembershipChange {
                    leaving: change.group_ids().iter().copied().collect(),
                    user_ids: change.user_ids().iter().copied().collect(),
                    ..MembershipChange::default()
                },
            )
            .await?,
        },
    }))
}

/// Adds the users to, or takes them out of, the picked groups and answers the refreshed list.
async fn change_members(
    org: OrgCtx,
    State(app): State<AppState>,
    _admin: Admin,
    params: Params,
) -> Result<Response, Error> {
    let action = bulk_action(params.text("action"))?;
    let change = bulk_change(&org, &params).await?;
    let now = app.now();
    let count = match action {
        BulkAction::Add => groups::add_members(&org, change, now).await,
        BulkAction::Remove => org.write(move |tx| groups::remove_members(tx, &change, now)).await,
    }
    .map_err(refused)?;
    let verb = if action == BulkAction::Add { "Added" } else { "Removed" };
    let body = format!(
        "{verb} {count} {}.",
        if count == 1 { "membership" } else { "memberships" }
    );
    let sort = list_sort(params.get("sort"), params.get("dir"));
    let (items, use_two_step) = org.read(|db| Ok((list_items(db)?, groups_use_two_step(db)?))).await?;
    let view = GroupListView::of(
        items,
        params.get("q"),
        params.get("kind"),
        sort,
        page_number(params.get("page")),
    );
    toasted(
        toast::info("Group members", &body),
        render(&GroupsRegion {
            view,
            groups_use_two_step: use_two_step,
        }),
    )
}

fn toasted(trigger: String, response: Result<Response, Error>) -> Result<Response, Error> {
    let mut response = response?;
    response
        .headers_mut()
        .insert("hx-trigger", trigger.parse().context("a toast header")?);
    Ok(response)
}

// ---- one group: create, update, switches, delete ------------------------------------------------------------------

/// The group page's members tab; `fresh` are the people just added, marked "new".
pub struct GroupMembersView {
    pub group: Group,
    filter: UserListFilter,
    pub rows: Vec<GroupMemberRow>,
    pub page: TablePage,
    pub counts: UserStatusCounts,
    fresh: HashSet<i64>,
    /// The table has one order, newest first; the shared footer still wants a sort for its links.
    pub sort: Sort,
}

impl GroupMembersView {
    /// Everyone is in All, so its members are only listed.
    pub fn read_only(&self) -> bool {
        self.group.builtin_kind == Some(groups::BuiltinKind::All)
    }

    pub fn q(&self) -> &str {
        self.filter.q.as_deref().unwrap_or_default()
    }

    pub fn status(&self) -> &str {
        self.filter.status.unwrap_or_default()
    }

    pub fn is_fresh(&self, user_id: &i64) -> bool {
        self.fresh.contains(user_id)
    }

    pub fn url(&self) -> String {
        format!("/admin/groups/{}", self.group.id)
    }

    pub fn initials(&self) -> String {
        let name = self.group.name.trim_matches(crate::web::page::is_java_whitespace);
        let mut words = name.split(char::is_whitespace).filter(|word| !word.is_empty());
        let letters = match (words.next(), words.next()) {
            (Some(first), Some(second)) => utf16_prefix(first, 1) + &utf16_prefix(second, 1),
            (Some(only), None) => utf16_prefix(only, 2),
            _ => String::new(),
        };
        letters.to_uppercase()
    }
}

#[derive(Template)]
#[template(path = "admin/group-detail.html")]
struct GroupDetail {
    page: Page,
    view: Option<GroupMembersView>,
    two_step_off_unsaved: bool,
    groups_use_two_step: bool,
}

impl GroupDetail {
    fn title(&self) -> String {
        match &self.view {
            Some(view) => format!("{} · Groups", view.group.name),
            None => "New group".to_string(),
        }
    }
}

async fn create_form(org: OrgCtx, State(app): State<AppState>, _admin: Admin, page: Page) -> Result<Response, Error> {
    let page = with_admin_nav(page, &org, app.now()).await?;
    render(&GroupDetail {
        page,
        view: None,
        two_step_off_unsaved: false,
        groups_use_two_step: true,
    })
}

async fn create(org: OrgCtx, State(app): State<AppState>, _admin: Admin, params: Params) -> Result<Response, Error> {
    let name = params
        .get("name")
        .ok_or_else(|| Error::status(StatusCode::BAD_REQUEST))?
        .to_string();
    let (description, default_group, now) = (
        params.get("description").map(str::to_string),
        params.flag("default_group"),
        app.now(),
    );
    let group = org
        .write(move |tx| {
            groups::create(
                tx,
                &GroupForm {
                    name: &name,
                    description: description.as_deref(),
                    default_group: default_group.into(),
                },
                now,
            )
        })
        .await
        .map_err(refused)?;
    Ok(redirect(&format!("/admin/groups/{}", group.id)))
}

async fn update(
    org: OrgCtx,
    State(app): State<AppState>,
    _admin: Admin,
    Htmx(htmx): Htmx,
    Path(id): Path<i64>,
    params: Params,
) -> Result<Response, Error> {
    let name = params
        .get("name")
        .ok_or_else(|| Error::status(StatusCode::BAD_REQUEST))?
        .to_string();
    let (description, default_group, now) = (
        params.get("description").map(str::to_string),
        params.flag("default_group"),
        app.now(),
    );
    org.write(move |tx| {
        groups::update(
            tx,
            id,
            &GroupForm {
                name: &name,
                description: description.as_deref(),
                default_group: default_group.into(),
            },
            now,
        )
    })
    .await
    .map_err(refused)?;
    Ok(if htmx {
        StatusCode::NO_CONTENT.into_response()
    } else {
        redirect(&format!("/admin/groups/{id}"))
    })
}

async fn delete(
    org: OrgCtx,
    State(app): State<AppState>,
    _admin: Admin,
    Path(id): Path<i64>,
) -> Result<Response, Error> {
    let now = app.now();
    org.write(move |tx| groups::delete(tx, id, now))
        .await
        .map_err(refused)?;
    Ok(redirect("/admin/groups"))
}

// ---- the group page: members -----------------------------------------------------------------------------------

fn filter_of(params: &Params) -> UserListFilter {
    UserListFilter::parse(params.get("q"), params.get("status"))
}

fn people(count: usize) -> String {
    format!("{count} {}", if count == 1 { "member" } else { "members" })
}

/// The people to act on: the `users` ids, or with `all` every member matching the filter.
async fn picked(org: &OrgCtx, id: i64, params: &Params) -> Result<BTreeSet<i64>, Error> {
    if params.flag("all") {
        let filter = filter_of(params);
        return Ok(org
            .read(move |db| groups::matching_ids(db, id, &filter))
            .await
            .map_err(refused)?
            .into_iter()
            .collect());
    }
    ids(params.get("users"))
}

/// A comma-separated id list, as the page sends it: one field however many people are picked.
fn ids(csv: Option<&str>) -> Result<BTreeSet<i64>, Error> {
    let numbers = csv
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|piece| !piece.is_empty());
    numbers
        .map(|piece| {
            piece
                .parse()
                .map_err(|_| refused(Refusal::rejected(format!("For input string: \"{piece}\"")).into()))
        })
        .collect()
}

async fn members_view(
    org: &OrgCtx,
    id: i64,
    filter: UserListFilter,
    page: i64,
    fresh: HashSet<i64>,
) -> Result<GroupMembersView, Error> {
    let shown = filter.clone();
    let (group, members, counts) = org
        .read(move |db| {
            Ok((
                groups::get(db, id)?,
                groups::members_page(db, id, &filter, page)?,
                groups::member_counts(db, id)?,
            ))
        })
        .await
        .map_err(refused)?;
    let paging = TablePage::new(members.page as i32, groups::MEMBERS_PAGE_SIZE as i32, members.total);
    Ok(GroupMembersView {
        group,
        filter: shown,
        rows: members.rows,
        page: paging,
        counts,
        fresh,
        sort: Sort::new("added", SortDir::Desc),
    })
}

#[derive(Template)]
#[template(path = "admin/group-members.html")]
struct MembersRegion {
    view: GroupMembersView,
    oob: bool,
}

/// The members region with the counters beside it; with `fresh` people just added it opens on page 1.
async fn region(org: &OrgCtx, id: i64, params: &Params, fresh: HashSet<i64>) -> Result<Response, Error> {
    let page = if fresh.is_empty() {
        params.number::<i64>("page")?.unwrap_or(1)
    } else {
        1
    };
    render(&MembersRegion {
        view: members_view(org, id, filter_of(params), page, fresh).await?,
        oob: true,
    })
}

#[derive(Deserialize)]
struct PageQuery {
    q: Option<String>,
    status: Option<String>,
    page: Option<String>,
    two_step_off_unsaved: Option<String>,
}

async fn page(
    org: OrgCtx,
    _admin: Admin,
    Htmx(htmx): Htmx,
    page: Page,
    Path(id): Path<i64>,
    Query(query): Query<PageQuery>,
) -> Result<Response, Error> {
    let filter = UserListFilter::parse(query.q.as_deref(), query.status.as_deref());
    let view = members_view(
        &org,
        id,
        filter,
        i64::from(page_number(query.page.as_deref())),
        HashSet::new(),
    )
    .await?;
    if htmx {
        return render(&MembersRegion { view, oob: true });
    }
    let groups_use_two_step = org.read(groups_use_two_step).await?;
    let two_step_off_unsaved = query.two_step_off_unsaved.is_some() && view.group.require_two_step;
    // Java's nav advices do not cover GroupMembersController: this page has no org bar and no counts.
    render(&GroupDetail {
        page,
        view: Some(view),
        two_step_off_unsaved,
        groups_use_two_step,
    })
}

fn undo_action(group_id: i64, verb: &str, user_ids: &[i64], page: i64) -> impl Fn(&str, &str) -> String {
    let csv = user_ids.iter().map(i64::to_string).collect::<Vec<_>>().join(",");
    let (post, page) = (format!("/admin/groups/{group_id}/members/{verb}"), page.to_string());
    move |title, body| {
        toast::info_with_action(
            title,
            body,
            "Undo",
            &post,
            REGION,
            &[("users", &csv), ("undo", "true"), ("page", &page)],
        )
    }
}

async fn add_members(
    org: OrgCtx,
    State(app): State<AppState>,
    _admin: Admin,
    Path(id): Path<i64>,
    params: Params,
) -> Result<Response, Error> {
    let users = params
        .get("users")
        .ok_or_else(|| Error::status(StatusCode::BAD_REQUEST))?;
    let wanted = ids(Some(users))?;
    let group = org.read(move |db| groups::get(db, id)).await.map_err(refused)?;
    let added = groups::add(&org, id, wanted, app.now()).await.map_err(refused)?;
    if params.flag("undo") {
        let trigger = toast::info(
            "Undone",
            &format!("Put {} back in {}.", people(added.len()), group.name),
        );
        return toasted(trigger, region(&org, id, &params, HashSet::new()).await);
    }
    let trigger = match added.len() {
        0 => toast::info(
            "Nothing to add",
            &format!("Everyone picked is in {} already.", group.name),
        ),
        count => {
            let (title, body) = (
                format!("Added {} to {}", people(count), group.name),
                "Access starts at their next sign-in.",
            );
            if count > UNDO_MAX {
                toast::info(&title, body)
            } else {
                undo_action(id, "remove", &added, 1)(&title, body)
            }
        }
    };
    toasted(trigger, region(&org, id, &params, added.into_iter().collect()).await)
}

async fn take_out(org: &OrgCtx, app: &AppState, actor: i64, id: i64, wanted: BTreeSet<i64>) -> Result<Vec<i64>, Error> {
    let now = app.now();
    org.write(move |tx| {
        groups::remove(
            tx,
            &MemberChange {
                actor_id: actor,
                group_id: id,
                user_ids: wanted,
            },
            now,
        )
    })
    .await
    .map_err(refused)
}

async fn remove_members(
    org: OrgCtx,
    State(app): State<AppState>,
    Admin(session): Admin,
    Path(id): Path<i64>,
    params: Params,
) -> Result<Response, Error> {
    let group = org.read(move |db| groups::get(db, id)).await.map_err(refused)?;
    let removed = take_out(&org, &app, session.user.id, id, picked(&org, id, &params).await?).await?;
    let (undo, title) = (
        params.flag("undo"),
        format!("Removed {} from {}", people(removed.len()), group.name),
    );
    let page = params.number::<i64>("page")?.unwrap_or(1);
    let trigger = if undo {
        toast::info("Undone", &format!("{title}."))
    } else if removed.is_empty() || removed.len() > UNDO_MAX {
        toast::info(&title, "Their accounts stay.")
    } else {
        undo_action(id, "add", &removed, page)(&title, "Their accounts stay.")
    };
    toasted(trigger, region(&org, id, &params, HashSet::new()).await)
}

async fn remove_one(
    org: OrgCtx,
    State(app): State<AppState>,
    Admin(session): Admin,
    Path((id, user_id)): Path<(i64, i64)>,
    params: Params,
) -> Result<Response, Error> {
    let group = org.read(move |db| groups::get(db, id)).await.map_err(refused)?;
    let user = org
        .read(move |db| crate::domain::users::find_list_row(db, user_id))
        .await?;
    let removed = take_out(&org, &app, session.user.id, id, BTreeSet::from([user_id])).await?;
    let response = region(&org, id, &params, HashSet::new()).await;
    let (Some(user), false) = (user, removed.is_empty()) else {
        return response;
    };
    let who = match &user.display_name {
        Some(name) => format!("{name} ({})", user.email()),
        None => user.email().to_string(),
    };
    let page = params.number::<i64>("page")?.unwrap_or(1);
    toasted(
        undo_action(id, "add", &removed, page)(&format!("Removed from {}", group.name), &who),
        response,
    )
}

async fn copy_members(
    org: OrgCtx,
    State(app): State<AppState>,
    Admin(session): Admin,
    Path(id): Path<i64>,
    params: Params,
) -> Result<Response, Error> {
    let target: i64 = params
        .number("target")?
        .ok_or_else(|| Error::status(StatusCode::BAD_REQUEST))?;
    let (group, target_group) = org
        .read(move |db| Ok((groups::get(db, id)?, groups::get(db, target)?)))
        .await
        .map_err(refused)?;
    let change = MemberChange {
        actor_id: session.user.id,
        group_id: id,
        user_ids: picked(&org, id, &params).await?,
    };
    let moving = params.flag("move");
    let kind = if moving { Transfer::Move } else { Transfer::Copy };
    let copied = groups::transfer(&org, change, target, kind, app.now())
        .await
        .map_err(refused)?;
    toasted(
        copied_toast(&copied, moving, &group, &target_group.name),
        region(&org, id, &params, HashSet::new()).await,
    )
}

fn copied_toast(copied: &Copied, moving: bool, group: &Group, target_name: &str) -> String {
    let picked = copied.members.len();
    if picked == 0 {
        return toast::info(
            &format!("Nothing to {}", if moving { "move" } else { "add" }),
            &format!("None of the picked people are in {} any more.", group.name),
        );
    }
    let already = picked - copied.added.len();
    let body = match already {
        0 => String::new(),
        1 => format!("1 was in {target_name} already."),
        _ => format!("{already} were in {target_name} already."),
    };
    toast::info(
        &format!(
            "{} {} to {target_name}",
            if moving { "Moved" } else { "Added" },
            people(picked)
        ),
        &body,
    )
}

/// SP accounts that taking the picked members out of the group would deactivate or delete; with a `target`,
/// moving them there instead. Nothing is saved.
async fn scim_impact(
    org: OrgCtx,
    State(app): State<AppState>,
    _admin: Admin,
    Path(id): Path<i64>,
    params: Params,
) -> Result<Json<Vec<ScimAccountLoss>>, Error> {
    org.read(move |db| groups::get(db, id)).await.map_err(refused)?;
    let wanted = picked(&org, id, &params).await?;
    require_count("people", wanted.len(), MAX_PEOPLE).map_err(|refusal| refused(refusal.into()))?;
    let target = params.number("target")?.unwrap_or(0);
    let change = MembershipChange {
        leaving: HashSet::from([id]),
        joining: if target == 0 {
            HashSet::new()
        } else {
            HashSet::from([target])
        },
        user_ids: wanted.into_iter().collect(),
    };
    Ok(Json(scim_losses(&app, &org, change).await?))
}

// ---- the "Add members" panel ---------------------------------------------------------------------------------------

#[derive(Serialize)]
struct PickPerson {
    id: i64,
    email: String,
    name: Option<String>,
    status: &'static str,
    member: bool,
}

impl From<groups::PickRow> for PickPerson {
    fn from(row: groups::PickRow) -> PickPerson {
        PickPerson {
            id: row.id,
            email: row.email().to_string(),
            status: row.status().name(),
            name: row.display_name,
            member: row.member,
        }
    }
}

#[derive(Serialize)]
struct PickJson {
    rows: Vec<PickPerson>,
    total: i64,
    inside: i64,
    #[serde(rename = "newCount")]
    new_count: i64,
    #[serde(rename = "newIds")]
    new_ids: Vec<i64>,
}

/// People in the organization, or in group `from`, matching `q`; 50 from `offset`.
async fn pick(org: OrgCtx, _admin: Admin, Path(id): Path<i64>, params: Params) -> Result<Json<PickJson>, Error> {
    let query = PickQuery {
        q: params.get("q").map(str::to_string),
        from_id: params.number("from")?.unwrap_or(0),
        hide: params
            .get("hide")
            .is_none_or(|value| value.eq_ignore_ascii_case("true")),
        offset: params.number("offset")?.unwrap_or(0),
    };
    let found = org
        .read(move |db| groups::pick(db, id, &query))
        .await
        .map_err(refused)?;
    Ok(Json(PickJson {
        rows: found.rows.into_iter().map(PickPerson::from).collect(),
        total: found.total,
        inside: found.inside,
        new_count: found.new_count,
        new_ids: found.new_ids,
    }))
}

/// The picked people by name, 50 from `offset`.
async fn picked_rows(
    org: OrgCtx,
    _admin: Admin,
    Path(id): Path<i64>,
    params: Params,
) -> Result<Json<Vec<PickPerson>>, Error> {
    let users = params
        .get("users")
        .ok_or_else(|| Error::status(StatusCode::BAD_REQUEST))?;
    let (wanted, offset) = (ids(Some(users))?, params.number("offset")?.unwrap_or(0));
    let rows = org
        .read(move |db| groups::picked_rows(db, id, wanted, offset))
        .await
        .map_err(refused)?;
    Ok(Json(rows.into_iter().map(PickPerson::from).collect()))
}

#[derive(Serialize)]
struct Missing {
    raw: String,
    kind: &'static str,
}

#[derive(Serialize)]
struct Ambiguous {
    raw: String,
    count: usize,
}

#[derive(Serialize)]
struct PasteJson {
    entries: usize,
    #[serde(rename = "notRead")]
    not_read: usize,
    found: Vec<PickPerson>,
    already: Vec<PickPerson>,
    missing: Vec<Missing>,
    ambiguous: Vec<Ambiguous>,
}

async fn resolve(org: OrgCtx, _admin: Admin, Path(id): Path<i64>, params: Params) -> Result<Json<PasteJson>, Error> {
    let text = params
        .get("text")
        .ok_or_else(|| Error::status(StatusCode::BAD_REQUEST))?
        .to_string();
    let matched = org
        .read(move |db| groups::resolve_pasted(db, id, &text))
        .await
        .map_err(refused)?;
    let kind = |kind: groups::PastedKind| match kind {
        groups::PastedKind::Email => "email",
        groups::PastedKind::Login => "login",
        groups::PastedKind::Name => "name",
    };
    Ok(Json(PasteJson {
        entries: matched.entries,
        not_read: matched.not_read,
        found: matched.found.into_iter().map(PickPerson::from).collect(),
        already: matched.already.into_iter().map(PickPerson::from).collect(),
        missing: matched
            .missing
            .into_iter()
            .map(|entry| Missing {
                kind: kind(entry.kind),
                raw: entry.raw,
            })
            .collect(),
        ambiguous: matched
            .ambiguous
            .into_iter()
            .map(|(raw, count)| Ambiguous { raw, count })
            .collect(),
    }))
}

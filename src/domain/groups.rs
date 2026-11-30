//! Groups and memberships: the `groups` and `group_memberships` tables, the built-in groups All, Admins and
//! Owners, and the rules of changing who is in a group. Java org/groups (GroupsDao, GroupsAdminService,
//! GroupMembersDao, GroupMembersService, PastedList) and org/memberships (GroupMembershipsDao, MemberRole,
//! ApiGrantRevocation).

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use anyhow::Result;
use rusqlite::{Connection, Row, Transaction, named_params, params};

use super::accounts::{self, UserStatus};
use super::users::{self, LIST_FILTER, STATUS_COUNTS, UserListFilter, UserStatusCounts};
use super::{PICKER_LIMIT, Refusal, Switch, escape_like, hooks, id_list, require_count, require_search_text};
use crate::crypto;
use crate::rules;
use crate::tenancy::{FromRow, Org, Ts, all, exec, insert, one, value};

text_enum! {
    /// The three groups every organization has. All holds everyone and never changes by hand; admin access
    /// comes from Owners and Admins only.
    BuiltinKind { All => "ALL", Owners => "OWNERS", Admins => "ADMINS" }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Group {
    pub id: i64,
    pub name: String,
    pub description: Option<String>,
    pub builtin_kind: Option<BuiltinKind>,
    pub system: bool,
    pub default_group: bool,
    pub inserted_at: Ts,
    pub updated_at: Ts,
    /// Never null: two triggers refuse a row without one.
    pub external_id: String,
    pub require_two_step: bool,
}

pub(crate) const COLUMNS: &str = "id, name, description, builtin_kind, \"system\", default_group,
    inserted_at, updated_at, external_id, require_two_step";

impl FromRow for Group {
    fn from_row(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Group {
            id: row.get(0)?,
            name: row.get(1)?,
            description: row.get(2)?,
            builtin_kind: row.get(3)?,
            system: row.get(4)?,
            default_group: row.get(5)?,
            inserted_at: row.get(6)?,
            updated_at: row.get(7)?,
            external_id: row.get(8)?,
            require_two_step: row.get(9)?,
        })
    }
}

pub fn find_by_id(db: &Connection, id: i64) -> Result<Option<Group>> {
    one(db, &format!("SELECT {COLUMNS} FROM groups WHERE id = ?1"), [id])
}

/// The group, or `Refusal::NotFound("Unknown group: id=7")`.
pub fn get(db: &Connection, id: i64) -> Result<Group> {
    find_by_id(db, id)?.ok_or_else(|| Refusal::NotFound(format!("Unknown group: id={id}")).into())
}

pub fn find_by_name(db: &Connection, name: &str) -> Result<Option<Group>> {
    one(db, &format!("SELECT {COLUMNS} FROM groups WHERE name = ?1"), [name])
}

pub fn find_by_external_id(db: &Connection, external_id: &str) -> Result<Option<Group>> {
    one(
        db,
        &format!("SELECT {COLUMNS} FROM groups WHERE external_id = ?1"),
        [external_id],
    )
}

pub fn find_by_kind(db: &Connection, kind: BuiltinKind) -> Result<Option<Group>> {
    one(
        db,
        &format!("SELECT {COLUMNS} FROM groups WHERE builtin_kind = ?1"),
        [kind],
    )
}

pub fn find_all(db: &Connection) -> Result<Vec<Group>> {
    all(db, &format!("SELECT {COLUMNS} FROM groups ORDER BY id"), [])
}

pub fn find_default_groups(db: &Connection) -> Result<Vec<Group>> {
    all(
        db,
        &format!("SELECT {COLUMNS} FROM groups WHERE default_group = 1 ORDER BY id"),
        [],
    )
}

pub fn find_requiring_two_step(db: &Connection) -> Result<Vec<Group>> {
    all(
        db,
        &format!("SELECT {COLUMNS} FROM groups WHERE require_two_step = 1 ORDER BY name COLLATE NOCASE, id"),
        [],
    )
}

pub fn groups_of(db: &Connection, user_id: i64) -> Result<Vec<Group>> {
    all(
        db,
        &format!(
            "SELECT {COLUMNS} FROM groups WHERE id IN
             (SELECT group_id FROM group_memberships WHERE user_id = ?1) ORDER BY id"
        ),
        [user_id],
    )
}

pub fn group_ids_of(db: &Connection, user_id: i64) -> Result<Vec<i64>> {
    all::<(i64,)>(
        db,
        "SELECT group_id FROM group_memberships WHERE user_id = ?1",
        [user_id],
    )
    .map(ids_of)
}

pub fn is_member(db: &Connection, group_id: i64, user_id: i64) -> Result<bool> {
    value(
        db,
        "SELECT EXISTS(SELECT 1 FROM group_memberships WHERE group_id = ?1 AND user_id = ?2)",
        [group_id, user_id],
    )
}

/// Member of Owners or Admins: what opens `/admin`.
pub fn is_admin(db: &Connection, user_id: i64) -> Result<bool> {
    const SQL: &str = "SELECT EXISTS(
        SELECT 1 FROM group_memberships gm JOIN groups g ON g.id = gm.group_id
        WHERE gm.user_id = ?1 AND g.builtin_kind IN ('OWNERS', 'ADMINS'))";
    value(db, SQL, [user_id])
}

pub fn is_owner(db: &Connection, user_id: i64) -> Result<bool> {
    const SQL: &str = "SELECT EXISTS(
        SELECT 1 FROM group_memberships gm JOIN groups g ON g.id = gm.group_id
        WHERE gm.user_id = ?1 AND g.builtin_kind = 'OWNERS')";
    value(db, SQL, [user_id])
}

/// What a person is in the organization; suspension wins, then the stronger role.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemberRole {
    Owner,
    Admin,
    Member,
    Suspended,
}

#[derive(Clone, Debug, PartialEq)]
pub struct GroupMember {
    pub user_id: i64,
    pub login: String,
    pub email_original: Option<String>,
    pub display_name: Option<String>,
    pub joined_at: Ts,
    pub suspended: bool,
    pub owner: bool,
    pub admin: bool,
}

impl GroupMember {
    pub fn role(&self) -> MemberRole {
        match (self.suspended, self.owner, self.admin) {
            (true, _, _) => MemberRole::Suspended,
            (_, true, _) => MemberRole::Owner,
            (_, _, true) => MemberRole::Admin,
            _ => MemberRole::Member,
        }
    }
}

impl FromRow for GroupMember {
    fn from_row(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(GroupMember {
            user_id: row.get(0)?,
            login: row.get(1)?,
            email_original: row.get(2)?,
            display_name: row.get(3)?,
            joined_at: row.get(4)?,
            suspended: row.get(5)?,
            owner: row.get(6)?,
            admin: row.get(7)?,
        })
    }
}

/// The group's members that are not removed accounts, by login.
pub fn members_of(db: &Connection, group_id: i64) -> Result<Vec<GroupMember>> {
    const SQL: &str = "SELECT u.id, u.login, u.email_original, p.display_name, gm.inserted_at,
               (u.suspended_at IS NOT NULL),
               EXISTS(SELECT 1 FROM group_memberships o JOIN groups og ON og.id = o.group_id
                      WHERE o.user_id = u.id AND og.builtin_kind = 'OWNERS'),
               EXISTS(SELECT 1 FROM group_memberships a JOIN groups ag ON ag.id = a.group_id
                      WHERE a.user_id = u.id AND ag.builtin_kind = 'ADMINS')
        FROM group_memberships gm
        JOIN users u ON u.id = gm.user_id
        LEFT JOIN user_profiles p ON p.user_id = u.id
        WHERE gm.group_id = ?1 AND u.deleted_at IS NULL
        ORDER BY u.login";
    all(db, SQL, [group_id])
}

/// Where news for the org's administrators goes: Owners and Admins members who are active and verified.
pub fn admin_mailboxes(db: &Connection) -> Result<Vec<String>> {
    const SQL: &str = "SELECT DISTINCT u.email_original FROM group_memberships gm
        JOIN groups g ON g.id = gm.group_id
        JOIN users u ON u.id = gm.user_id
        WHERE g.builtin_kind IN ('OWNERS', 'ADMINS')
          AND u.email_verified_at IS NOT NULL AND u.suspended_at IS NULL AND u.deleted_at IS NULL
        ORDER BY u.email_original";
    let rows = all::<(String,)>(db, SQL, [])?;
    Ok(rows.into_iter().map(|(mailbox,)| mailbox).collect())
}

// ---- memberships: single rows -----------------------------------------------------------------------------------

pub fn insert_membership(db: &Connection, group_id: i64, user_id: i64, now: Ts) -> Result<()> {
    exec(
        db,
        "INSERT INTO group_memberships (group_id, user_id, inserted_at) VALUES (?1, ?2, ?3)",
        params![group_id, user_id, now],
    )?;
    Ok(())
}

/// Revokes a user's API grants once a membership change leaves them without admin access.
pub fn revoke_api_grants_unless_admin(tx: &Transaction<'_>, user_id: i64, now: Ts) -> Result<()> {
    if is_admin(tx, user_id)? {
        return Ok(());
    }
    crate::oidc::revoke_grants_of_user(tx, user_id, now)
}

fn ids_of(rows: Vec<(i64,)>) -> Vec<i64> {
    rows.into_iter().map(|(id,)| id).collect()
}

// ---- groups administration --------------------------------------------------------------------------------------

/// Every group with its member count, by id.
pub fn list(db: &Connection) -> Result<Vec<(Group, i64)>> {
    let counts: HashMap<i64, i64> = all::<(i64, i64)>(
        db,
        "SELECT group_id, count(*) FROM group_memberships GROUP BY group_id",
        [],
    )?
    .into_iter()
    .collect();
    Ok(find_all(db)?
        .into_iter()
        .map(|group| {
            let members = counts.get(&group.id).copied().unwrap_or(0);
            (group, members)
        })
        .collect())
}

pub fn count_all(db: &Connection) -> Result<i64> {
    value(db, "SELECT count(*) FROM groups", [])
}

/// A group offered by a picker; `member` tells whether the user the picker is for already belongs.
#[derive(Clone, Debug, PartialEq, serde::Serialize)]
pub struct GroupOption {
    pub id: i64,
    pub name: String,
    pub description: Option<String>,
    pub system: bool,
    #[serde(rename = "memberCount")]
    pub member_count: i64,
    pub member: bool,
}

/// Up to 30 groups, All left out, whose name contains `query` (LIKE wildcards taken literally), by name.
pub fn search(db: &Connection, query: &str, user_id: i64) -> Result<Vec<GroupOption>> {
    const SQL: &str = "SELECT g.id, g.name, g.description, g.\"system\",
               (SELECT count(*) FROM group_memberships m WHERE m.group_id = g.id),
               EXISTS(SELECT 1 FROM group_memberships m WHERE m.group_id = g.id AND m.user_id = ?2)
        FROM (SELECT id, name, description, \"system\" FROM groups
              WHERE (builtin_kind IS NULL OR builtin_kind <> 'ALL') AND name LIKE ?1 ESCAPE '\\'
              ORDER BY name COLLATE NOCASE, id
              LIMIT ?3) g
        ORDER BY g.name COLLATE NOCASE, g.id";
    let needle = query.trim();
    require_search_text(needle)?;
    let like = format!("%{}%", escape_like(needle));
    let rows = all::<(i64, String, Option<String>, bool, i64, bool)>(db, SQL, params![like, user_id, PICKER_LIMIT])?;
    Ok(rows
        .into_iter()
        .map(|(id, name, description, system, member_count, member)| GroupOption {
            id,
            name,
            description,
            system,
            member_count,
            member,
        })
        .collect())
}

pub const MAX_BULK_GROUPS: usize = 2000;
pub const MAX_BULK_USERS: usize = 500;

/// Users to add to, or take out of, several groups at once: 1 to 2000 groups, 1 to 500 users.
#[derive(Clone, Debug, PartialEq)]
pub struct BulkMembership {
    group_ids: BTreeSet<i64>,
    user_ids: BTreeSet<i64>,
}

impl BulkMembership {
    pub fn new(
        group_ids: impl IntoIterator<Item = i64>,
        user_ids: impl IntoIterator<Item = i64>,
    ) -> Result<BulkMembership, Refusal> {
        let change = BulkMembership {
            group_ids: group_ids.into_iter().collect(),
            user_ids: user_ids.into_iter().collect(),
        };
        require_count("groups", change.group_ids.len(), MAX_BULK_GROUPS)?;
        require_count("users", change.user_ids.len(), MAX_BULK_USERS)?;
        Ok(change)
    }

    pub fn pairs(&self) -> usize {
        self.group_ids.len() * self.user_ids.len()
    }

    pub fn group_ids(&self) -> &BTreeSet<i64> {
        &self.group_ids
    }

    pub fn user_ids(&self) -> &BTreeSet<i64> {
        &self.user_ids
    }

    fn lists(&self) -> (String, String) {
        (id_list(&self.group_ids), id_list(&self.user_ids))
    }
}

fn require_groups(db: &Connection, group_ids: &BTreeSet<i64>) -> Result<Vec<Group>> {
    let found: Vec<Group> = all(
        db,
        &format!("SELECT {COLUMNS} FROM groups WHERE id IN (SELECT value FROM json_each(?1)) ORDER BY id"),
        [id_list(group_ids)],
    )?;
    if found.len() < group_ids.len() {
        let missing: Vec<String> = group_ids
            .iter()
            .filter(|id| found.iter().all(|group| group.id != **id))
            .map(i64::to_string)
            .collect();
        return Err(Refusal::NotFound(format!("Unknown group: ids=[{}]", missing.join(", "))).into());
    }
    Ok(found)
}

fn require_custom_groups(db: &Connection, group_ids: &BTreeSet<i64>) -> Result<()> {
    let system: Vec<String> = require_groups(db, group_ids)?
        .into_iter()
        .filter(|g| g.system)
        .map(|g| g.name)
        .collect();
    if system.is_empty() {
        return Ok(());
    }
    Err(Refusal::Rejected(format!(
        "System groups change one user at a time, from the user page: {}.",
        system.join(", ")
    ))
    .into())
}

/// Adds every user to every group and answers how many memberships were new. Removed users and existing
/// pairs are skipped; refused when a group is unknown or a system group (those change one user at a time).
pub async fn add_members(org: &Arc<Org>, change: BulkMembership, now: Ts) -> Result<usize> {
    const SQL: &str = "INSERT OR IGNORE INTO group_memberships (group_id, user_id, inserted_at)
        SELECT g.id, u.id, ?3 FROM groups g, users u
        WHERE g.id IN (SELECT value FROM json_each(?1)) AND g.\"system\" = 0
          AND u.id IN (SELECT value FROM json_each(?2)) AND u.deleted_at IS NULL";
    let (groups, users): (Vec<i64>, Vec<i64>) = (
        change.group_ids.iter().copied().collect(),
        change.user_ids.iter().copied().collect(),
    );
    let added = org
        .write(move |tx| {
            require_custom_groups(tx, &change.group_ids)?;
            let (group_list, user_list) = change.lists();
            exec(tx, SQL, params![group_list, user_list, now])
        })
        .await?;
    if added > 0 {
        hooks::delegation_revoke_for_group_joins(org, &groups, &users).await?;
    }
    Ok(added)
}

/// Takes every user out of every group and answers how many memberships went; same rules as `add_members`.
pub fn remove_members(tx: &Transaction<'_>, change: &BulkMembership, now: Ts) -> Result<usize> {
    const PAIRS: &str = "FROM group_memberships
        WHERE group_id IN (SELECT id FROM groups WHERE id IN (SELECT value FROM json_each(?1)) AND \"system\" = 0)
          AND user_id IN (SELECT value FROM json_each(?2))";
    require_custom_groups(tx, &change.group_ids)?;
    let (group_list, user_list) = change.lists();
    // Only real memberships cost vault access: a pair that never existed must not mark entries for rotation.
    let leaving = all::<(i64, i64)>(
        tx,
        &format!("SELECT group_id, user_id {PAIRS}"),
        [&group_list, &user_list],
    )?;
    let removed = exec(tx, &format!("DELETE {PAIRS}"), [&group_list, &user_list])?;
    for (group_id, user_id) in leaving {
        hooks::vault_after_member_removed(tx, group_id, user_id, now)?;
    }
    Ok(removed)
}

/// How many of the user-group pairs in `change` are memberships already.
pub fn count_existing(db: &Connection, change: &BulkMembership) -> Result<i64> {
    let (group_list, user_list) = change.lists();
    value(
        db,
        "SELECT count(*) FROM group_memberships WHERE group_id IN (SELECT value FROM json_each(?1))
         AND user_id IN (SELECT value FROM json_each(?2))",
        [group_list, user_list],
    )
}

/// Adds one user to the listed groups, system ones included, and answers the groups that were new, by name.
pub async fn add_to_groups(
    org: &Arc<Org>,
    user_id: i64,
    group_ids: impl IntoIterator<Item = i64>,
    now: Ts,
) -> Result<Vec<Group>> {
    let ids: BTreeSet<i64> = group_ids.into_iter().collect();
    require_count("groups", ids.len(), MAX_BULK_GROUPS)?;
    let mut added = org
        .write(move |tx| {
            let groups = require_groups(tx, &ids)?;
            let current = group_ids_of(tx, user_id)?;
            exec(
                tx,
                "INSERT OR IGNORE INTO group_memberships (group_id, user_id, inserted_at)
                 SELECT g.id, ?1, ?3 FROM groups g WHERE g.id IN (SELECT value FROM json_each(?2))",
                params![user_id, id_list(&ids), now],
            )?;
            Ok(groups
                .into_iter()
                .filter(|g| !current.contains(&g.id))
                .collect::<Vec<_>>())
        })
        .await?;
    added.sort_by_key(|group| group.name.to_lowercase());
    let joined: Vec<i64> = added.iter().map(|group| group.id).collect();
    hooks::delegation_revoke_for_group_joins(org, &joined, &[user_id]).await?;
    Ok(added)
}

/// The group and its members.
pub fn get_detail(db: &Connection, group_id: i64) -> Result<(Group, Vec<GroupMember>)> {
    Ok((get(db, group_id)?, members_of(db, group_id)?))
}

pub fn get_detail_by_external_id(db: &Connection, external_id: &str) -> Result<(Group, Vec<GroupMember>)> {
    let group = find_by_external_id(db, external_id)?
        .ok_or_else(|| Refusal::NotFound(format!("Unknown group: external id '{external_id}'")))?;
    let members = members_of(db, group.id)?;
    Ok((group, members))
}

/// What an admin types for a custom group.
pub struct GroupForm<'a> {
    pub name: &'a str,
    pub description: Option<&'a str>,
    /// Whether new accounts join it.
    pub default_group: Switch,
}

/// Creates a custom group with a freshly minted external id.
pub fn create(tx: &Transaction<'_>, form: &GroupForm<'_>, now: Ts) -> Result<Group> {
    let id = insert(
        tx,
        "INSERT INTO groups (name, external_id, description, builtin_kind, \"system\", default_group, inserted_at, updated_at)
         VALUES (?1, ?2, ?3, NULL, 0, ?4, ?5, ?5)",
        params![form.name, crypto::global_id(), form.description, form.default_group.is_on(), now],
    )?;
    get(tx, id)
}

pub fn update(tx: &Transaction<'_>, group_id: i64, form: &GroupForm<'_>, now: Ts) -> Result<()> {
    let changed = exec(
        tx,
        "UPDATE groups SET name = ?2, description = ?3, default_group = ?4, updated_at = ?5 WHERE id = ?1 AND \"system\" = 0",
        params![group_id, form.name, form.description, form.default_group.is_on(), now],
    )?;
    if changed == 0 {
        return Err(Refusal::Rejected(format!("Cannot update built-in or unknown group: id={group_id}")).into());
    }
    Ok(())
}

/// The group as saved, or `None` when it already was so. Refused for a built-in or unknown group.
pub fn set_require_two_step(tx: &Transaction<'_>, group_id: i64, required: Switch, now: Ts) -> Result<Option<Group>> {
    let Some(before) = find_by_id(tx, group_id)?.filter(|group| !group.system) else {
        return Err(Refusal::Rejected(format!(
            "Cannot require two-step sign-in in a built-in or unknown group: id={group_id}"
        ))
        .into());
    };
    if before.require_two_step == required.is_on() {
        return Ok(None);
    }
    exec(
        tx,
        "UPDATE groups SET require_two_step = ?2, updated_at = ?3 WHERE id = ?1 AND \"system\" = 0",
        params![group_id, required.is_on(), now],
    )?;
    find_by_id(tx, group_id)
}

/// Deletes a custom group. Its vault grants are retired first, and entries its members can no longer read
/// marked for rotation.
pub fn delete(tx: &Transaction<'_>, group_id: i64, now: Ts) -> Result<()> {
    hooks::vault_before_group_deleted(tx, group_id, now)?;
    if exec(tx, "DELETE FROM groups WHERE id = ?1 AND \"system\" = 0", [group_id])? == 0 {
        return Err(Refusal::Rejected(format!("Cannot delete built-in or unknown group: id={group_id}")).into());
    }
    Ok(())
}

/// Adds one user to a group, system ones included; a repeated add changes nothing.
pub async fn add_member(org: &Arc<Org>, group_id: i64, user_id: i64, now: Ts) -> Result<()> {
    let added = org
        .write(move |tx| {
            if is_member(tx, group_id, user_id)? {
                return Ok(false);
            }
            insert_membership(tx, group_id, user_id, now).map(|()| true)
        })
        .await?;
    if added {
        hooks::delegation_revoke_for_group_joins(org, &[group_id], &[user_id]).await?;
    }
    Ok(())
}

// ---- the group page: members ------------------------------------------------------------------------------------

pub const MEMBERS_PAGE_SIZE: i64 = 10;
pub const PICK_PAGE_SIZE: i64 = 50;
pub const MAX_PEOPLE: usize = 10_000;

/// Who changes a group's members, and which.
pub struct MemberChange {
    /// The administrator; nobody takes themselves out of Owners or Admins.
    pub actor_id: i64,
    pub group_id: i64,
    pub user_ids: BTreeSet<i64>,
}

fn bounded(user_ids: impl IntoIterator<Item = i64>) -> Result<BTreeSet<i64>, Refusal> {
    let ids: BTreeSet<i64> = user_ids.into_iter().collect();
    require_count("people", ids.len(), MAX_PEOPLE)?;
    Ok(ids)
}

rules! {
    fn members_can_change(group: &Group) -> Result<(), Refusal> {
        not_the_all_group: group.builtin_kind != Some(BuiltinKind::All)
            => Refusal::Rejected(format!("Everyone is in {}; its members cannot be changed.", group.name)),
    }
}

/// What removing `leaving` from `group` needs to know.
struct Removal<'a> {
    group: &'a Group,
    actor_leaves: bool,
    an_active_owner_stays: bool,
}

rules! {
    /// Nobody takes themselves out of Owners or Admins, and Owners keeps an active member.
    fn removal(r: &Removal<'_>) -> Result<(), Refusal> {
        not_yourself_from_a_role_group: !(is_role_group(r.group) && r.actor_leaves) => Refusal::Rejected(format!(
            "You cannot remove yourself from {}; another admin must do it.", r.group.name)),
        an_active_owner_stays: r.group.builtin_kind != Some(BuiltinKind::Owners) || r.an_active_owner_stays
            => Refusal::rejected("You cannot remove the last owner of this organization from Owners."),
    }
}

fn is_role_group(group: &Group) -> bool {
    matches!(group.builtin_kind, Some(BuiltinKind::Admins | BuiltinKind::Owners))
}

/// The group, when its members can change: refused for the All group, `NotFound` for an unknown id.
pub fn editable(db: &Connection, group_id: i64) -> Result<Group> {
    let group = get(db, group_id)?;
    members_can_change(&group)?;
    Ok(group)
}

fn present_in(db: &Connection, group_id: i64, ids: &BTreeSet<i64>) -> Result<Vec<i64>> {
    all::<(i64,)>(
        db,
        "SELECT user_id FROM group_memberships WHERE group_id = ?1 AND user_id IN (SELECT value FROM json_each(?2))",
        params![group_id, id_list(ids)],
    )
    .map(ids_of)
}

fn add_in(tx: &Transaction<'_>, group_id: i64, ids: &BTreeSet<i64>, now: Ts) -> Result<Vec<i64>> {
    // Of the ids, the ones that are live users and not in the group yet.
    let addable = ids_of(all::<(i64,)>(
        tx,
        "SELECT u.id FROM users u WHERE u.id IN (SELECT value FROM json_each(?2)) AND u.deleted_at IS NULL
         AND NOT EXISTS(SELECT 1 FROM group_memberships m WHERE m.group_id = ?1 AND m.user_id = u.id)",
        params![group_id, id_list(ids)],
    )?);
    if !addable.is_empty() {
        exec(
            tx,
            "INSERT OR IGNORE INTO group_memberships (group_id, user_id, inserted_at)
             SELECT ?1, u.id, ?3 FROM users u WHERE u.id IN (SELECT value FROM json_each(?2)) AND u.deleted_at IS NULL",
            params![group_id, id_list(&addable), now],
        )?;
    }
    Ok(addable)
}

fn remove_in(tx: &Transaction<'_>, actor_id: i64, group: &Group, ids: &BTreeSet<i64>, now: Ts) -> Result<Vec<i64>> {
    let present = present_in(tx, group.id, ids)?;
    if present.is_empty() {
        return Ok(present);
    }
    let facts = Removal {
        group,
        actor_leaves: present.contains(&actor_id),
        an_active_owner_stays: members_of(tx, group.id)?
            .iter()
            .any(|m| !present.contains(&m.user_id) && !m.suspended),
    };
    removal(&facts)?;
    exec(
        tx,
        "DELETE FROM group_memberships WHERE group_id = ?1 AND user_id IN (SELECT value FROM json_each(?2))",
        params![group.id, id_list(&present)],
    )?;
    for user_id in &present {
        hooks::vault_after_member_removed(tx, group.id, *user_id, now)?;
    }
    // Admin access comes from Owners and Admins only, so other groups never cost API grants.
    if is_role_group(group) {
        for user_id in &present {
            revoke_api_grants_unless_admin(tx, *user_id, now)?;
        }
    }
    Ok(present)
}

/// Adds the users to the group and answers the ones that were new to it. Owners and Admins change here like
/// any group; All never does.
pub async fn add(org: &Arc<Org>, group_id: i64, user_ids: impl IntoIterator<Item = i64>, now: Ts) -> Result<Vec<i64>> {
    let ids = bounded(user_ids)?;
    let added = org
        .write(move |tx| {
            editable(tx, group_id)?;
            add_in(tx, group_id, &ids, now)
        })
        .await?;
    hooks::delegation_revoke_for_group_joins(org, &[group_id], &added).await?;
    Ok(added)
}

/// Takes the users out of the group and answers the ones that were in it. Nobody takes themselves out of
/// Owners or Admins, and Owners keeps an active member; losing admin access revokes API grants.
pub fn remove(tx: &Transaction<'_>, change: &MemberChange, now: Ts) -> Result<Vec<i64>> {
    require_count("people", change.user_ids.len(), MAX_PEOPLE)?;
    let group = editable(tx, change.group_id)?;
    remove_in(tx, change.actor_id, &group, &change.user_ids, now)
}

/// Takes one user out of the group under the rules of [`remove`].
pub fn remove_member(tx: &Transaction<'_>, actor_id: i64, group_id: i64, user_id: i64, now: Ts) -> Result<()> {
    let change = MemberChange {
        actor_id,
        group_id,
        user_ids: BTreeSet::from([user_id]),
    };
    remove(tx, &change, now).map(|_| ())
}

/// A copy or move to another group: the picked people who were members, and the ones new to the target.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Copied {
    pub members: BTreeSet<i64>,
    pub added: Vec<i64>,
}

fn copy_in(tx: &Transaction<'_>, source: &Group, target_id: i64, ids: &BTreeSet<i64>, now: Ts) -> Result<Copied> {
    editable(tx, target_id)?;
    let members: BTreeSet<i64> = present_in(tx, source.id, ids)?.into_iter().collect();
    if members.is_empty() {
        return Ok(Copied::default());
    }
    let added = add_in(tx, target_id, &members, now)?;
    Ok(Copied { members, added })
}

/// Whether the picked people also leave the source group.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transfer {
    Copy,
    Move,
}

/// Adds the picked members of the change's group to `target_id`; picked people who are not members are
/// skipped. A move then takes them out of the source under the rules of [`remove`], in the same transaction.
pub async fn transfer(org: &Arc<Org>, change: MemberChange, target_id: i64, kind: Transfer, now: Ts) -> Result<Copied> {
    if target_id == change.group_id {
        return Err(Refusal::Rejected(format!("Pick a group other than this one, got id={target_id}.")).into());
    }
    require_count("people", change.user_ids.len(), MAX_PEOPLE)?;
    let copied = org
        .write(move |tx| {
            let source = editable(tx, change.group_id)?;
            let copied = copy_in(tx, &source, target_id, &change.user_ids, now)?;
            if kind == Transfer::Move {
                remove_in(tx, change.actor_id, &source, &copied.members, now)?;
            }
            Ok(copied)
        })
        .await?;
    hooks::delegation_revoke_for_group_joins(org, &[target_id], &copied.added).await?;
    Ok(copied)
}

#[derive(Clone, Debug, PartialEq)]
pub struct GroupMemberRow {
    pub id: i64,
    pub login: String,
    pub email_original: Option<String>,
    pub display_name: Option<String>,
    pub has_password: bool,
    pub suspended_at: Option<Ts>,
    pub added_at: Ts,
}

impl GroupMemberRow {
    pub fn status(&self) -> UserStatus {
        UserStatus::of(self.has_password, self.suspended_at)
    }

    pub fn email(&self) -> &str {
        self.email_original.as_deref().unwrap_or(&self.login)
    }

    /// The name, or the email when there is none.
    pub fn label(&self) -> &str {
        self.display_name
            .as_deref()
            .filter(|name| !name.trim().is_empty())
            .unwrap_or_else(|| self.email())
    }
}

impl FromRow for GroupMemberRow {
    fn from_row(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            id: row.get(0)?,
            login: row.get(1)?,
            email_original: row.get(2)?,
            display_name: row.get(3)?,
            has_password: row.get(4)?,
            suspended_at: row.get(5)?,
            added_at: row.get(6)?,
        })
    }
}

const MEMBER_FROM: &str = "FROM group_memberships gm
    JOIN users u ON u.id = gm.user_id
    LEFT JOIN user_profiles p ON p.user_id = u.id
    WHERE gm.group_id = :group AND ";

/// One page of members, newest first so people just added are on top.
#[derive(Clone, Debug, PartialEq)]
pub struct MembersPage {
    pub rows: Vec<GroupMemberRow>,
    /// Clamped to the pages there are.
    pub page: i64,
    pub total: i64,
}

fn count_members(db: &Connection, group_id: i64, filter: &UserListFilter) -> Result<i64> {
    value(
        db,
        &format!("SELECT count(*) {MEMBER_FROM}{LIST_FILTER}"),
        named_params! { ":group": group_id, ":q": filter.q, ":q_like": filter.q_like(), ":status": filter.status },
    )
}

pub fn members_page(db: &Connection, group_id: i64, filter: &UserListFilter, page: i64) -> Result<MembersPage> {
    require_search_text(filter.q.as_deref().unwrap_or_default())?;
    let total = count_members(db, group_id, filter)?;
    let pages = ((total + MEMBERS_PAGE_SIZE - 1) / MEMBERS_PAGE_SIZE).max(1);
    let page = page.clamp(1, pages);
    let sql = format!(
        "SELECT u.id, u.login, u.email_original, p.full_name, (u.hashed_password IS NOT NULL), u.suspended_at,
         gm.inserted_at {MEMBER_FROM}{LIST_FILTER} ORDER BY gm.inserted_at DESC, u.id DESC LIMIT :limit OFFSET :offset"
    );
    let rows = all(
        db,
        &sql,
        named_params! { ":group": group_id, ":q": filter.q, ":q_like": filter.q_like(), ":status": filter.status,
        ":limit": MEMBERS_PAGE_SIZE, ":offset": (page - 1) * MEMBERS_PAGE_SIZE },
    )?;
    Ok(MembersPage { rows, page, total })
}

pub fn member_counts(db: &Connection, group_id: i64) -> Result<UserStatusCounts> {
    let sql = format!(
        "{STATUS_COUNTS} FROM group_memberships gm JOIN users u ON u.id = gm.user_id
         WHERE gm.group_id = ?1 AND u.deleted_at IS NULL"
    );
    Ok(one(db, &sql, [group_id])?.unwrap_or_default())
}

/// Ids of every member matching `filter`, for "select all matching". Refused when more than 10000 match.
pub fn matching_ids(db: &Connection, group_id: i64, filter: &UserListFilter) -> Result<Vec<i64>> {
    require_search_text(filter.q.as_deref().unwrap_or_default())?;
    let total = count_members(db, group_id, filter)?;
    if total > MAX_PEOPLE as i64 {
        return Err(Refusal::Rejected(format!(
            "{total} members match; narrow the search to {MAX_PEOPLE} or fewer to change them at once."
        ))
        .into());
    }
    all::<(i64,)>(
        db,
        &format!("SELECT u.id {MEMBER_FROM}{LIST_FILTER} ORDER BY u.id LIMIT :limit"),
        named_params! { ":group": group_id, ":q": filter.q, ":q_like": filter.q_like(), ":status": filter.status,
        ":limit": MAX_PEOPLE as i64 },
    )
    .map(ids_of)
}

// ---- the "Add members" panel ------------------------------------------------------------------------------------

/// A person offered by the "Add members" panel; `member` is for the group being edited.
#[derive(Clone, Debug, PartialEq)]
pub struct PickRow {
    pub id: i64,
    pub login: String,
    pub email_original: Option<String>,
    pub display_name: Option<String>,
    pub has_password: bool,
    pub suspended_at: Option<Ts>,
    pub member: bool,
    pub first_last: Option<String>,
}

impl PickRow {
    pub fn status(&self) -> UserStatus {
        UserStatus::of(self.has_password, self.suspended_at)
    }

    pub fn email(&self) -> &str {
        self.email_original.as_deref().unwrap_or(&self.login)
    }
}

impl FromRow for PickRow {
    fn from_row(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(PickRow {
            id: row.get(0)?,
            login: row.get(1)?,
            email_original: row.get(2)?,
            display_name: row.get(3)?,
            has_password: row.get(4)?,
            suspended_at: row.get(5)?,
            member: row.get(6)?,
            first_last: row.get(7)?,
        })
    }
}

const IS_MEMBER: &str = "EXISTS(SELECT 1 FROM group_memberships m WHERE m.group_id = :group AND m.user_id = u.id)";
const PICK_COLUMNS: &str =
    "u.id, u.login, u.email_original, p.full_name, (u.hashed_password IS NOT NULL), u.suspended_at";
const PEOPLE: &str = "FROM users u LEFT JOIN user_profiles p ON p.user_id = u.id";
const FROM_GROUP: &str = "FROM group_memberships src
    JOIN users u ON u.id = src.user_id
    LEFT JOIN user_profiles p ON p.user_id = u.id
    WHERE src.group_id = :from AND ";
const BY_NAME: &str = "ORDER BY COALESCE(p.full_name, u.email_original, u.login) COLLATE NOCASE, u.id";

fn pick_select() -> String {
    format!("SELECT {PICK_COLUMNS}, {IS_MEMBER}, p.first_last")
}

/// What the panel lists: people matching `q` in the organization, or with `from_id > 0` the members of that
/// group, where `hide` leaves out the ones in the edited group already; a page from `offset`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PickQuery {
    pub q: Option<String>,
    pub from_id: i64,
    pub hide: bool,
    pub offset: i64,
}

/// One page of the panel list. `total` counts every row the list would show; `inside` is how many members of
/// an imported group are in this group already and `new_count` how many are not. `new_ids` are those new
/// people, loaded or not, for "Select all": sent with the first page only and capped at 10000.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PickPage {
    pub rows: Vec<PickRow>,
    pub total: i64,
    pub inside: i64,
    pub new_count: i64,
    pub new_ids: Vec<i64>,
}

pub fn pick(db: &Connection, group_id: i64, query: &PickQuery) -> Result<PickPage> {
    require_search_text(query.q.as_deref().unwrap_or_default())?;
    let filter = UserListFilter::parse(query.q.as_deref(), None);
    let offset = query.offset.max(0);
    let (q, q_like) = (&filter.q, filter.q_like());
    if query.from_id <= 0 {
        let sql = format!(
            "{} {PEOPLE} WHERE {LIST_FILTER} {BY_NAME} LIMIT :limit OFFSET :offset",
            pick_select()
        );
        let rows = all(
            db,
            &sql,
            named_params! { ":group": group_id, ":q": q, ":q_like": q_like, ":status": filter.status,
            ":limit": PICK_PAGE_SIZE, ":offset": offset },
        )?;
        return Ok(PickPage {
            rows,
            total: users::count(db, &filter)?,
            ..PickPage::default()
        });
    }
    let all_from: i64 = value(
        db,
        &format!("SELECT count(*) {FROM_GROUP}{LIST_FILTER}"),
        named_params! { ":from": query.from_id, ":q": q, ":q_like": q_like, ":status": filter.status },
    )?;
    let inside: i64 = value(
        db,
        &format!("SELECT count(*) {FROM_GROUP}{LIST_FILTER} AND {IS_MEMBER}"),
        named_params! { ":group": group_id, ":from": query.from_id, ":q": q, ":q_like": q_like, ":status": filter.status },
    )?;
    let rows = all(
        db,
        &format!(
            "{} {FROM_GROUP}{LIST_FILTER} AND (:hide = 0 OR NOT {IS_MEMBER}) {BY_NAME} LIMIT :limit OFFSET :offset",
            pick_select()
        ),
        named_params! { ":group": group_id, ":from": query.from_id, ":q": q, ":q_like": q_like, ":status": filter.status,
        ":hide": query.hide, ":limit": PICK_PAGE_SIZE, ":offset": offset },
    )?;
    let new_ids = match offset {
        0 => ids_of(all::<(i64,)>(
            db,
            &format!("SELECT u.id {FROM_GROUP}{LIST_FILTER} AND NOT {IS_MEMBER} ORDER BY u.id LIMIT :limit"),
            named_params! { ":group": group_id, ":from": query.from_id, ":q": q, ":q_like": q_like, ":status": filter.status,
            ":limit": MAX_PEOPLE as i64 },
        )?),
        _ => Vec::new(),
    };
    let new_count = all_from - inside;
    Ok(PickPage {
        rows,
        total: if query.hide { new_count } else { all_from },
        inside,
        new_count,
        new_ids,
    })
}

/// The picked people by name, a page at a time, for the panel's "Selected users" view.
pub fn picked_rows(
    db: &Connection,
    group_id: i64,
    user_ids: impl IntoIterator<Item = i64>,
    offset: i64,
) -> Result<Vec<PickRow>> {
    let ids = bounded(user_ids)?;
    let sql = format!(
        "{} {PEOPLE} WHERE u.id IN (SELECT value FROM json_each(:ids)) AND u.deleted_at IS NULL {BY_NAME} LIMIT :limit OFFSET :offset",
        pick_select()
    );
    all(
        db,
        &sql,
        named_params! { ":group": group_id, ":ids": id_list(&ids), ":limit": PICK_PAGE_SIZE, ":offset": offset.max(0) },
    )
}

// ---- pasted lists -----------------------------------------------------------------------------------------------

pub const MAX_PASTED_ENTRIES: usize = 1000;
pub const MAX_PASTED_TEXT: usize = 200_000;
/// The longest email address there can be (RFC 5321).
pub const MAX_PIECE: usize = 254;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PastedKind {
    Email,
    Login,
    Name,
}

/// `key` is what is looked up: the lower-cased email or login, or the name with single spaces.
#[derive(Clone, Debug, PartialEq)]
pub struct PastedEntry {
    pub kind: PastedKind,
    pub key: String,
    pub raw: String,
}

/// People pasted into the "Add members" panel. A line with emails counts by its emails, so
/// `Ada Lovelace <ada@x.io>` is one entry; other lines split on commas, semicolons and tabs, where one word
/// is a login and several words a full name. Repeats count once; pieces longer than 254 characters are not
/// read, nor are entries past the first 1000: `not_read` counts both.
#[derive(Clone, Debug, PartialEq)]
pub struct PastedList {
    pub entries: Vec<PastedEntry>,
    pub not_read: usize,
}

fn is_java_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\u{000B}' | '\u{000C}' | '\r')
}

impl PastedList {
    /// Refused for a text over 200000 characters.
    pub fn parse(text: &str) -> Result<PastedList, Refusal> {
        let length = text.encode_utf16().count();
        if length > MAX_PASTED_TEXT {
            return Err(Refusal::Rejected(format!(
                "A pasted list holds at most {MAX_PASTED_TEXT} characters, got {length}."
            )));
        }
        let mut found: Vec<PastedEntry> = Vec::new();
        let mut seen = HashSet::new();
        let mut not_read = 0;
        let mut add = |kind: PastedKind, key: String, raw: &str| {
            if seen.insert((kind, key.clone())) {
                found.push(PastedEntry {
                    kind,
                    key,
                    raw: raw.to_string(),
                });
            }
        };
        for line in text.split(['\n', '\r']) {
            not_read += read_line(&visible(line), &mut add);
        }
        not_read += found.len().saturating_sub(MAX_PASTED_ENTRIES);
        found.truncate(MAX_PASTED_ENTRIES);
        Ok(PastedList {
            entries: found,
            not_read,
        })
    }

    pub fn keys(&self, kind: PastedKind) -> Vec<String> {
        self.entries
            .iter()
            .filter(|e| e.kind == kind)
            .map(|e| e.key.clone())
            .collect()
    }
}

/// Pasted text carries zero-width spaces and BOMs that look like nothing: dropped. Odd spaces become plain.
fn visible(line: &str) -> String {
    line.chars()
        .filter(|c| is_java_space(*c) || !(c.is_control() || accounts::is_format(*c)))
        .map(|c| if c.is_whitespace() && !c.is_control() { ' ' } else { c })
        .collect()
}

/// Reads one line and answers how many pieces were too long to read.
fn read_line(line: &str, add: &mut impl FnMut(PastedKind, String, &str)) -> usize {
    // Cut into tokens first, so the email shape is only tried on short tokens. No break on the apostrophe:
    // o'brien@x.io is a valid address; quotes around a token are taken off afterwards.
    let emails: Vec<&str> = line
        .split(|c: char| is_java_space(c) || "<>,;:\"()[]".contains(c))
        .map(|token| token.trim_matches('\''))
        .filter(|token| accounts::email_validation_error(token).is_none())
        .collect();
    if !emails.is_empty() {
        emails
            .iter()
            .for_each(|email| add(PastedKind::Email, email.to_lowercase(), email));
        return 0;
    }
    let mut skipped = 0;
    for piece in line.split([',', ';', '\t']) {
        let raw = unquote(piece.trim());
        if raw.encode_utf16().count() > MAX_PIECE {
            skipped += 1;
            continue;
        }
        let words: Vec<&str> = raw.split(is_java_space).filter(|word| !word.is_empty()).collect();
        match words.len() {
            0 => {}
            1 => add(PastedKind::Login, raw.to_lowercase(), raw),
            _ => add(PastedKind::Name, words.join(" ").to_lowercase(), raw),
        }
    }
    skipped
}

/// One quote off each end.
fn unquote(text: &str) -> &str {
    let text = text.strip_prefix(['"', '\'']).unwrap_or(text);
    text.strip_suffix(['"', '\'']).unwrap_or(text).trim()
}

/// What a pasted list found: people to add, people already in the group, entries nobody matched, and
/// (raw entry, how many people) for entries that match several.
#[derive(Clone, Debug, PartialEq)]
pub struct PasteMatch {
    pub entries: usize,
    pub not_read: usize,
    pub found: Vec<PickRow>,
    pub already: Vec<PickRow>,
    pub missing: Vec<PastedEntry>,
    pub ambiguous: Vec<(String, usize)>,
}

/// SQLite's LIKE folds ASCII case only, so a run of other characters stands as `%` and the pattern still
/// finds the name in any case; `%` between words also takes any run of spaces.
fn like_pattern(name: &str) -> String {
    let mut pattern = String::from("%");
    let mut wildcard = true;
    for c in name.chars() {
        let plain = c > ' ' && c.is_ascii();
        if plain && "%_\\".contains(c) {
            pattern.push('\\');
        }
        if plain || !wildcard {
            pattern.push(if plain { c } else { '%' });
        }
        wildcard = !plain;
    }
    if !wildcard {
        pattern.push('%');
    }
    pattern
}

fn name_key(name: &str) -> String {
    name.split(|c: char| c.is_whitespace())
        .filter(|word| !word.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

/// Matches a pasted list against the organization. Exact names are matched here, where case folding covers
/// every script; the LIKE patterns only narrow the read.
pub fn resolve_pasted(db: &Connection, group_id: i64, text: &str) -> Result<PasteMatch> {
    let list = PastedList::parse(text)?;
    let select = pick_select();
    let lookup = |condition: &str, keys: Vec<String>| -> Result<Vec<PickRow>> {
        if keys.is_empty() {
            return Ok(Vec::new());
        }
        all(
            db,
            &format!("{select} {PEOPLE} WHERE u.deleted_at IS NULL AND {condition}"),
            named_params! { ":group": group_id, ":keys": id_list(&keys) },
        )
    };
    let by_email = lookup(
        "u.email_canonical IN (SELECT value FROM json_each(:keys))",
        list.keys(PastedKind::Email),
    )?;
    let by_login = lookup(
        "lower(u.login) IN (SELECT value FROM json_each(:keys))",
        list.keys(PastedKind::Login),
    )?;
    let patterns = list
        .keys(PastedKind::Name)
        .iter()
        .map(|name| like_pattern(name))
        .collect();
    let by_name = lookup(
        "EXISTS (SELECT 1 FROM json_each(:keys) j
         WHERE p.full_name LIKE j.value ESCAPE char(92) OR p.first_last LIKE j.value ESCAPE char(92))",
        patterns,
    )?;
    let hits_for = |entry: &PastedEntry| -> Vec<&PickRow> {
        let is_hit = |row: &&PickRow| match entry.kind {
            PastedKind::Email => row
                .email_original
                .as_ref()
                .is_some_and(|email| email.to_lowercase() == entry.key),
            PastedKind::Login => row.login.to_lowercase() == entry.key,
            // A person is found by their name and by first + last name, once even when the two are the same.
            PastedKind::Name => [&row.display_name, &row.first_last]
                .into_iter()
                .flatten()
                .any(|name| name_key(name) == entry.key),
        };
        let rows = match entry.kind {
            PastedKind::Email => &by_email,
            PastedKind::Login => &by_login,
            PastedKind::Name => &by_name,
        };
        rows.iter().filter(is_hit).collect()
    };
    let mut result = PasteMatch {
        entries: list.entries.len(),
        not_read: list.not_read,
        found: Vec::new(),
        already: Vec::new(),
        missing: Vec::new(),
        ambiguous: Vec::new(),
    };
    for entry in &list.entries {
        match hits_for(entry).as_slice() {
            [] => result.missing.push(entry.clone()),
            [row] => {
                let bucket = if row.member {
                    &mut result.already
                } else {
                    &mut result.found
                };
                if bucket.iter().all(|known| known.id != row.id) {
                    bucket.push((*row).clone());
                }
            }
            several => result.ambiguous.push((entry.raw.clone(), several.len())),
        }
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::testing::{self, now};
    use crate::tenancy::exec;

    #[tokio::test]
    async fn should_tell_owners_admins_and_plain_members_apart() {
        // given
        let t = testing::org().await;
        let owner = t.owner_id;
        // when
        let facts = t
            .org
            .write(move |tx| {
                let (ada, bob) = (testing::user(tx, "ada"), testing::user(tx, "bob"));
                testing::join(tx, testing::builtin(tx, "ADMINS"), ada);
                exec(
                    tx,
                    "UPDATE users SET suspended_at = ?1 WHERE id = ?2",
                    rusqlite::params![now(), bob],
                )?;
                let roles: Vec<_> = members_of(tx, testing::builtin(tx, "ALL"))?
                    .iter()
                    .map(|m| (m.login.clone(), m.role()))
                    .collect();
                Ok((
                    [is_admin(tx, owner)?, is_admin(tx, ada)?, is_admin(tx, bob)?],
                    [is_owner(tx, owner)?, is_owner(tx, ada)?],
                    roles,
                    groups_of(tx, ada)?.into_iter().map(|g| g.name).collect::<Vec<_>>(),
                    admin_mailboxes(tx)?,
                ))
            })
            .await
            .unwrap();
        // then
        assert_eq!(facts.0, [true, true, false]);
        assert_eq!(facts.1, [true, false]);
        assert_eq!(
            facts.2,
            [
                ("ada".to_string(), MemberRole::Admin),
                ("bob".to_string(), MemberRole::Suspended),
                ("owner".to_string(), MemberRole::Owner)
            ]
        );
        assert_eq!(facts.3, ["All", "Admins"]);
        assert_eq!(facts.4, ["ada@example.com", "owner@example.com"]);
    }

    #[tokio::test]
    async fn should_find_builtin_groups_by_kind_and_refuse_a_group_without_an_external_id() {
        // given
        let t = testing::org().await;
        // when
        let (owners, defaults, missing, no_id, cleared) = t
            .org
            .write(|tx| {
                let owners = find_by_kind(tx, BuiltinKind::Owners)?.unwrap();
                let no_id = exec(
                    tx,
                    "INSERT INTO groups (name, inserted_at, updated_at) VALUES ('X', ?1, ?1)",
                    [now()],
                );
                let cleared = exec(tx, "UPDATE groups SET external_id = NULL WHERE id = ?1", [owners.id]);
                Ok((
                    owners,
                    find_default_groups(tx)?,
                    get(tx, 999),
                    no_id.is_err(),
                    cleared.is_err(),
                ))
            })
            .await
            .unwrap();
        // then
        assert_eq!(
            (owners.name.as_str(), owners.system, owners.external_id.len()),
            ("Owners", true, 22)
        );
        assert_eq!(
            defaults.iter().map(|g| g.builtin_kind).collect::<Vec<_>>(),
            [Some(BuiltinKind::All)]
        );
        assert_eq!(
            crate::domain::refusal_of(&missing.unwrap_err()),
            Some(&Refusal::NotFound("Unknown group: id=999".into()))
        );
        assert!(no_id && cleared);
    }
}

#[cfg(test)]
mod service_tests {
    use super::*;
    use crate::domain::refusal_of;
    use crate::domain::testing::{self, TestOrg, now};

    fn message(result: Result<impl std::fmt::Debug>) -> String {
        refusal_of(&result.unwrap_err())
            .expect("a refusal")
            .message()
            .to_string()
    }

    fn form(name: &str) -> GroupForm<'_> {
        GroupForm {
            name,
            description: Some("d"),
            default_group: Switch::Off,
        }
    }

    fn change(actor_id: i64, group_id: i64, user_ids: &[i64]) -> MemberChange {
        MemberChange {
            actor_id,
            group_id,
            user_ids: user_ids.iter().copied().collect(),
        }
    }

    fn name(db: &Connection, user_id: i64, display: Option<&str>, first_last: (Option<&str>, Option<&str>)) {
        exec(
            db,
            "UPDATE user_profiles SET display_name = ?2, first_name = ?3, last_name = ?4 WHERE user_id = ?1",
            params![user_id, display, first_last.0, first_last.1],
        )
        .unwrap();
    }

    /// The owner, ada and bob; a custom group Engineers holding ada.
    async fn fixture() -> (TestOrg, i64, i64, i64) {
        let t = testing::org().await;
        let (eng, ada, bob) = t
            .org
            .write(|tx| {
                let (ada, bob) = (testing::user(tx, "ada"), testing::user(tx, "bob"));
                let eng = create(tx, &form("Engineers"), now())?.id;
                testing::join(tx, eng, ada);
                Ok((eng, ada, bob))
            })
            .await
            .unwrap();
        (t, eng, ada, bob)
    }

    #[tokio::test]
    async fn should_create_update_and_delete_custom_groups_but_not_builtin_ones() {
        // given
        let (t, eng, ..) = fixture().await;
        // when
        let facts = t
            .org
            .write(move |tx| {
                let owners = testing::builtin(tx, "OWNERS");
                update(
                    tx,
                    eng,
                    &GroupForm {
                        name: "Eng",
                        description: None,
                        default_group: Switch::On,
                    },
                    now(),
                )?;
                let updated = get(tx, eng)?;
                let two_step = set_require_two_step(tx, eng, Switch::On, now())?;
                let same = set_require_two_step(tx, eng, Switch::On, now())?;
                let requiring: Vec<String> = find_requiring_two_step(tx)?.into_iter().map(|g| g.name).collect();
                let refusals = [
                    message(update(tx, owners, &form("X"), now())),
                    message(set_require_two_step(tx, owners, Switch::On, now())),
                    message(delete(tx, owners, now())),
                ];
                delete(tx, eng, now())?;
                Ok((
                    updated,
                    two_step.is_some() && same.is_none(),
                    requiring,
                    refusals,
                    find_by_id(tx, eng)?,
                    list(tx)?,
                ))
            })
            .await
            .unwrap();
        // then
        assert_eq!(
            (
                facts.0.name.as_str(),
                facts.0.description.clone(),
                facts.0.default_group,
                facts.0.external_id.len()
            ),
            ("Eng", None, true, 22)
        );
        assert!(facts.1);
        assert_eq!(facts.2, ["Eng"]);
        assert!(facts.3[0].starts_with("Cannot update built-in or unknown group: id="));
        assert!(facts.3[1].starts_with("Cannot require two-step sign-in in a built-in or unknown group: id="));
        assert!(facts.3[2].starts_with("Cannot delete built-in or unknown group: id="));
        assert_eq!(facts.4, None);
        let counts: Vec<_> = facts.5.iter().map(|(g, n)| (g.name.as_str(), *n)).collect();
        assert_eq!(counts, [("All", 3), ("Admins", 0), ("Owners", 1)]);
    }

    #[tokio::test]
    async fn should_add_only_people_not_in_the_group_yet_and_refuse_changing_the_all_group() {
        // given
        let (t, eng, ada, bob) = fixture().await;
        let everyone = t.org.read(|db| Ok(testing::builtin(db, "ALL"))).await.unwrap();
        // when
        let added = add(&t.org, eng, [ada, bob, 999], now()).await.unwrap();
        let all_refused = add(&t.org, everyone, [bob], now()).await;
        let unknown = add(&t.org, 999, [bob], now()).await;
        let none = add(&t.org, eng, [], now()).await;
        let too_many = add(&t.org, eng, 1..=(MAX_PEOPLE as i64 + 1), now()).await;
        add_member(&t.org, eng, bob, now()).await.unwrap();
        let members = t.org.read(move |db| members_of(db, eng)).await.unwrap().len();
        // then
        assert_eq!((added, members), (vec![bob], 2));
        assert_eq!(
            message(all_refused),
            "Everyone is in All; its members cannot be changed."
        );
        assert_eq!(
            refusal_of(&unknown.unwrap_err()),
            Some(&Refusal::NotFound("Unknown group: id=999".into()))
        );
        assert_eq!(message(none), "Pick 1 to 10000 people, got 0.");
        assert_eq!(message(too_many), "Pick 1 to 10000 people, got 10001.");
    }

    #[tokio::test]
    async fn should_protect_the_last_active_owner_and_ones_own_role_membership_and_revoke_api_grants() {
        // given
        let (t, _, ada, bob) = fixture().await;
        let owner = t.owner_id;
        // when
        let facts = t
            .org
            .write(move |tx| {
                let (owners, admins) = (testing::builtin(tx, "OWNERS"), testing::builtin(tx, "ADMINS"));
                testing::join(tx, admins, ada);
                testing::join(tx, admins, bob);
                testing::join(tx, owners, bob);
                exec(
                    tx,
                    "UPDATE users SET suspended_at = ?1 WHERE id = ?2",
                    params![now(), bob],
                )?;
                testing::api_grant(tx, ada);
                let last_owner = message(remove(tx, &change(ada, owners, &[owner]), now()));
                let yourself = message(remove(tx, &change(ada, admins, &[ada, bob]), now()));
                let removed = remove(tx, &change(owner, admins, &[ada, 999]), now())?;
                let revoked: Option<Ts> = value(tx, "SELECT revoked_at FROM api_grants", [])?;
                let all_group = message(remove_member(tx, owner, testing::builtin(tx, "ALL"), ada, now()));
                let unknown = remove_member(tx, owner, 999, ada, now());
                Ok((last_owner, yourself, removed, revoked, all_group, unknown.is_err()))
            })
            .await
            .unwrap();
        // then
        assert_eq!(
            facts.0,
            "You cannot remove the last owner of this organization from Owners."
        );
        assert_eq!(
            facts.1,
            "You cannot remove yourself from Admins; another admin must do it."
        );
        assert_eq!(facts.2, [ada]);
        assert_eq!(facts.3, Some(now()));
        assert_eq!(facts.4, "Everyone is in All; its members cannot be changed.");
        assert!(facts.5);
        assert_eq!(
            removal::RULES,
            ["not_yourself_from_a_role_group", "an_active_owner_stays"]
        );
    }

    #[tokio::test]
    async fn should_copy_and_move_only_the_picked_people_who_are_still_members() {
        // given
        let (t, eng, ada, bob) = fixture().await;
        let owner = t.owner_id;
        let (ops, everyone, admins) = t
            .org
            .write(move |tx| {
                Ok((
                    create(tx, &form("Ops"), now())?.id,
                    testing::builtin(tx, "ALL"),
                    testing::builtin(tx, "ADMINS"),
                ))
            })
            .await
            .unwrap();
        add_member(&t.org, admins, ada, now()).await.unwrap();
        // when
        let copied = transfer(&t.org, change(owner, eng, &[ada, bob]), ops, Transfer::Copy, now())
            .await
            .unwrap();
        let same = transfer(&t.org, change(owner, eng, &[ada]), eng, Transfer::Copy, now()).await;
        let into_all = transfer(&t.org, change(owner, eng, &[ada]), everyone, Transfer::Copy, now()).await;
        let own_role = transfer(&t.org, change(ada, admins, &[ada]), ops, Transfer::Move, now()).await;
        let moved = transfer(&t.org, change(owner, eng, &[ada]), ops, Transfer::Move, now())
            .await
            .unwrap();
        let (in_eng, in_ops, still_admin) = t
            .org
            .read(move |db| {
                Ok((
                    members_of(db, eng)?.len(),
                    members_of(db, ops)?.len(),
                    is_member(db, admins, ada)?,
                ))
            })
            .await
            .unwrap();
        // then
        assert_eq!((copied.members, copied.added), (BTreeSet::from([ada]), vec![ada]));
        assert_eq!(
            message(same),
            format!("Pick a group other than this one, got id={eng}.")
        );
        assert_eq!(message(into_all), "Everyone is in All; its members cannot be changed.");
        assert_eq!(
            message(own_role),
            "You cannot remove yourself from Admins; another admin must do it."
        );
        assert_eq!((moved.members, moved.added), (BTreeSet::from([ada]), vec![]));
        assert_eq!((in_eng, in_ops, still_admin), (0, 1, true));
    }

    #[tokio::test]
    async fn should_change_memberships_in_bulk_for_custom_groups_only() {
        // given
        let (t, eng, ada, bob) = fixture().await;
        let (ops, owners) = t
            .org
            .write(|tx| Ok((create(tx, &form("Ops"), now())?.id, testing::builtin(tx, "OWNERS"))))
            .await
            .unwrap();
        let both = BulkMembership::new([eng, ops], [ada, bob]).unwrap();
        // when
        let existing = t
            .org
            .read({
                let both = both.clone();
                move |db| count_existing(db, &both)
            })
            .await
            .unwrap();
        let added = add_members(&t.org, both.clone(), now()).await.unwrap();
        let system = add_members(&t.org, BulkMembership::new([eng, owners], [ada]).unwrap(), now()).await;
        let unknown = add_members(&t.org, BulkMembership::new([eng, 999], [ada]).unwrap(), now()).await;
        let removed = t
            .org
            .write(move |tx| remove_members(tx, &BulkMembership::new([eng], [ada, bob, 999])?, now()))
            .await
            .unwrap();
        let to_groups = add_to_groups(&t.org, ada, [eng, ops, owners], now()).await.unwrap();
        let no_groups = add_to_groups(&t.org, ada, [], now()).await;
        // then
        assert_eq!((existing, added, removed), (1, 3, 2));
        assert_eq!(
            message(system),
            "System groups change one user at a time, from the user page: Owners."
        );
        assert_eq!(
            refusal_of(&unknown.unwrap_err()),
            Some(&Refusal::NotFound("Unknown group: ids=[999]".into()))
        );
        assert_eq!(
            to_groups.iter().map(|g| g.name.as_str()).collect::<Vec<_>>(),
            ["Engineers", "Owners"]
        );
        assert_eq!(message(no_groups), "Pick 1 to 2000 groups, got 0.");
        assert_eq!(
            BulkMembership::new([], [1]).unwrap_err().message(),
            "Pick 1 to 2000 groups, got 0."
        );
        assert_eq!(
            BulkMembership::new([1], 1..=501).unwrap_err().message(),
            "Pick 1 to 500 users, got 501."
        );
    }

    #[tokio::test]
    async fn should_search_groups_with_like_wildcards_taken_literally_and_all_left_out() {
        // given
        let (t, _, ada, _) = fixture().await;
        // when
        let (by_name, literal, everything, long) = t
            .org
            .write(move |tx| {
                create(tx, &form("100% remote"), now())?;
                create(tx, &form("1000 remote"), now())?;
                Ok((
                    search(tx, " engin ", ada)?,
                    search(tx, "100%", ada)?,
                    search(tx, "", ada)?,
                    message(search(tx, &"x".repeat(201), ada)),
                ))
            })
            .await
            .unwrap();
        // then
        assert_eq!(
            by_name
                .iter()
                .map(|g| (g.name.as_str(), g.member, g.member_count))
                .collect::<Vec<_>>(),
            [("Engineers", true, 1)]
        );
        assert_eq!(
            literal.iter().map(|g| g.name.as_str()).collect::<Vec<_>>(),
            ["100% remote"]
        );
        assert_eq!(
            everything.iter().map(|g| g.name.as_str()).collect::<Vec<_>>(),
            ["100% remote", "1000 remote", "Admins", "Engineers", "Owners"]
        );
        assert_eq!(long, "Search text is longer than 200 characters, got 201.");
    }

    #[tokio::test]
    async fn should_page_members_newest_first_filter_by_status_and_offer_an_imported_group() {
        // given
        let (t, eng, ada, bob) = fixture().await;
        // when
        let facts = t
            .org
            .write(move |tx| {
                name(tx, ada, Some("Ada Lovelace"), (None, None));
                name(tx, bob, None, (Some("Bob"), Some("Byron")));
                exec(tx, "UPDATE users SET hashed_password = NULL WHERE id = ?1", [bob])?;
                exec(
                    tx,
                    "INSERT INTO group_memberships (group_id, user_id, inserted_at) VALUES (?1, ?2, ?3)",
                    params![eng, bob, now().plus(std::time::Duration::from_secs(60))],
                )?;
                let ops = create(tx, &form("Ops"), now())?.id;
                testing::join(tx, ops, ada);
                let none = UserListFilter::default();
                let from = |hide, offset| PickQuery {
                    q: None,
                    from_id: eng,
                    hide,
                    offset,
                };
                Ok((
                    members_page(tx, eng, &none, 7)?,
                    members_page(tx, eng, &UserListFilter::parse(None, Some("invited")), 1)?,
                    member_counts(tx, eng)?,
                    matching_ids(tx, eng, &UserListFilter::parse(Some("LOVE"), None))?,
                    pick(tx, ops, &from(false, 0))?,
                    pick(tx, ops, &from(true, 0))?,
                    pick(tx, ops, &from(false, 50))?,
                    pick(
                        tx,
                        eng,
                        &PickQuery {
                            q: Some("byron".into()),
                            ..PickQuery::default()
                        },
                    )?,
                    picked_rows(tx, eng, [ada, bob], 0)?,
                ))
            })
            .await
            .unwrap();
        // then
        assert_eq!((facts.0.page, facts.0.total), (1, 2));
        assert_eq!(
            facts.0.rows.iter().map(|r| r.label()).collect::<Vec<_>>(),
            ["Bob Byron", "Ada Lovelace"]
        );
        assert_eq!(
            facts.1.rows.iter().map(|r| (r.id, r.status())).collect::<Vec<_>>(),
            [(bob, UserStatus::Invited)]
        );
        assert_eq!(
            facts.2,
            UserStatusCounts {
                total: 2,
                active: 1,
                invited: 1,
                suspended: 0
            }
        );
        assert_eq!(facts.3, [ada]);
        assert_eq!(
            (
                facts.4.total,
                facts.4.inside,
                facts.4.new_count,
                facts.4.new_ids.clone()
            ),
            (2, 1, 1, vec![bob])
        );
        assert_eq!(
            facts.4.rows.iter().map(|r| (r.id, r.member)).collect::<Vec<_>>(),
            [(ada, true), (bob, false)]
        );
        assert_eq!((facts.5.total, facts.5.rows.len()), (1, 1));
        assert!(facts.6.new_ids.is_empty() && facts.6.rows.is_empty());
        assert_eq!(
            facts
                .7
                .rows
                .iter()
                .map(|r| (r.id, r.member, r.first_last.as_deref()))
                .collect::<Vec<_>>(),
            [(bob, true, Some("Bob Byron"))]
        );
        assert_eq!(facts.7.total, 1);
        assert_eq!(facts.8.iter().map(|r| r.id).collect::<Vec<_>>(), [ada, bob]);
    }

    #[test]
    fn should_read_a_pasted_list_by_emails_logins_and_names() {
        // given
        let text = "Ada Lovelace <ada@x.io>, bob@x.io\n'o'brien@x.io'; a@@x.io\nŁukasz   Żółć, \"dan\" ;DAN\n\u{FEFF}eve\u{200B}\u{00A0}adams\n\nada@X.io";
        // when
        let list = PastedList::parse(text).unwrap();
        // then
        let read: Vec<_> = list
            .entries
            .iter()
            .map(|e| (e.kind, e.key.as_str(), e.raw.as_str()))
            .collect();
        assert_eq!(
            read,
            [
                (PastedKind::Email, "ada@x.io", "ada@x.io"),
                (PastedKind::Email, "bob@x.io", "bob@x.io"),
                (PastedKind::Email, "o'brien@x.io", "o'brien@x.io"),
                (PastedKind::Name, "łukasz żółć", "Łukasz   Żółć"),
                (PastedKind::Login, "dan", "dan"),
                (PastedKind::Name, "eve adams", "eve adams"),
            ]
        );
        assert_eq!(list.not_read, 0);
    }

    #[test]
    fn should_bound_a_pasted_list() {
        // given
        let many: String = (0..1005).map(|i| format!("user{i}\n")).collect();
        let long_piece = format!("{}, ok", "x".repeat(255));
        let no_spaces = "a".repeat(150_000);
        // when
        let (capped, skipped, quick) = (
            PastedList::parse(&many).unwrap(),
            PastedList::parse(&long_piece).unwrap(),
            PastedList::parse(&no_spaces).unwrap(),
        );
        let refused = PastedList::parse(&"x".repeat(MAX_PASTED_TEXT + 1));
        let blank = PastedList::parse(" \n\t\n").unwrap();
        // then
        assert_eq!((capped.entries.len(), capped.not_read), (1000, 5));
        assert_eq!(
            (skipped.keys(PastedKind::Login), skipped.not_read),
            (vec!["ok".to_string()], 1)
        );
        assert_eq!((quick.entries.len(), quick.not_read), (0, 1));
        assert_eq!(
            refused.unwrap_err().message(),
            "A pasted list holds at most 200000 characters, got 200001."
        );
        assert!(blank.entries.is_empty() && blank.not_read == 0);
    }

    #[tokio::test]
    async fn should_resolve_a_pasted_list_in_any_case_and_spacing_without_taking_like_wildcards() {
        // given
        let (t, eng, ada, bob) = fixture().await;
        let text = "ADA@example.com\nBOB\nŁUKASZ żÓŁĆ\nann 10% sure\nann_lee smith\nsam smith\nnobody@x.io\nghost";
        // when
        let (matched, lukasz) = t
            .org
            .write(move |tx| {
                let lukasz = testing::user(tx, "lukasz");
                name(tx, lukasz, Some("Łukasz  Żółć"), (None, None));
                for (login, display, first_last) in [
                    ("p1", Some("Ann 100% Sure"), (None, None)),
                    ("p2", Some("Ann 1000 Sure"), (None, None)),
                    ("u1", Some("Ann_Lee Smith"), (None, None)),
                    ("u2", Some("AnnXLee Smith"), (None, None)),
                    ("s1", Some("Sammy"), (Some("Sam"), Some("Smith"))),
                    ("s2", Some("Sam Smith"), (Some("Sam"), Some("Smith"))),
                ] {
                    let id = testing::user(tx, login);
                    name(tx, id, display, first_last);
                }
                Ok((resolve_pasted(tx, eng, text)?, lukasz))
            })
            .await
            .unwrap();
        // then
        assert_eq!((matched.entries, matched.not_read), (8, 0));
        assert_eq!(matched.already.iter().map(|r| r.id).collect::<Vec<_>>(), [ada]);
        let found: Vec<_> = matched.found.iter().map(|r| r.login.as_str()).collect();
        assert_eq!(found, ["bob", "lukasz", "u1"]);
        assert_eq!(matched.found[0].id, bob);
        assert_eq!(matched.found[1].id, lukasz);
        assert_eq!(
            matched.missing.iter().map(|e| e.raw.as_str()).collect::<Vec<_>>(),
            ["ann 10% sure", "nobody@x.io", "ghost"]
        );
        assert_eq!(matched.ambiguous, [("sam smith".to_string(), 2)]);
    }
}

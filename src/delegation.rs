//! Delegation: user B signs in to an SSO application as user A (Java `org/delegation/**`, readme "Delegation").
//!
//! Single-file core: every decision about a delegation and all SQL of `delegation_policy`,
//! `delegation_protected_groups`, `delegations` and `delegation_events` live here, top to bottom: (1) policy
//! and protected groups, (2) rows and derived state, (3) the sign-in gates, the chooser's choice and its
//! marker, (4) lifecycle (create, approve, reject, revoke, expire), (5) taking back what a delegated sign-in
//! issued, (6) mail, (7) the lists of the profile and admin pages, (8) the expiry sweep and its org markers,
//! (9) the entry points of other cores (`domain::hooks`, OIDC, SAML, backup).
//!
//! A gate never trusts the status column alone: "live" is `ACTIVE` and `starts_at <= now < ends_at`.
//! Synchronous functions take a connection and run inside the caller's `read`/`write`; [`Delegations`] is the
//! service for work that also sends mail and signs applications out after its transaction.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use anyhow::{Context, Result};
use rusqlite::types::{FromSql, FromSqlError, FromSqlResult, ToSql, ToSqlOutput, ValueRef};
use rusqlite::{Connection, Row, Transaction, params};
use serde::Serialize;

use crate::crypto::{DOMAIN_DELEGATION, Marker};
use crate::domain::accounts::{self, User};
use crate::domain::applications::{self, AppKind};
pub use crate::domain::hooks::EndedBy;
use crate::domain::id_list;
use crate::mail::{self, MailType, QueuedMail};
use crate::rules;
use crate::tenancy::{FromRow, Org, Tenancy, Ts, all, exec, insert, one, scalar, slugs, value};
use crate::web::{App, AppState};

/// An enum stored as one of a fixed set of TEXT names (the Java enum constants).
macro_rules! names {
    ($(#[$meta:meta])* $name:ident { $($variant:ident => $text:literal),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum $name { $($variant),+ }

        impl $name {
            pub const ALL: &'static [$name] = &[$($name::$variant),+];

            pub fn name(self) -> &'static str {
                match self { $($name::$variant => $text),+ }
            }

            pub fn parse(text: &str) -> Option<$name> {
                match text { $($text => Some($name::$variant),)+ _ => None }
            }
        }

        impl ToSql for $name {
            fn to_sql(&self) -> rusqlite::Result<ToSqlOutput<'_>> {
                Ok(ToSqlOutput::from(self.name()))
            }
        }

        impl FromSql for $name {
            fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
                let text = value.as_str()?;
                $name::parse(text).ok_or_else(|| {
                    FromSqlError::Other(format!("unknown {} '{text}'", stringify!($name)).into())
                })
            }
        }
    };
}

// ---- 1. policy and protected groups -----------------------------------------------------------------------------

names! {
    /// Who may create delegations; ordered from the tightest to the loosest.
    Mode { Off => "OFF", AdminOnly => "ADMIN_ONLY", UserWithApproval => "USER_WITH_APPROVAL", UserFree => "USER_FREE" }
}

/// The org's delegation rules; the defaults apply until an admin saves the first row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy {
    pub mode: Mode,
    pub max_days: i32,
    pub require_mfa: bool,
    pub notify_owner: bool,
    pub actor_claim: bool,
}

pub const MIN_DAYS: i32 = 1;
pub const MAX_DAYS: i32 = 365;
/// The names under which a delegated sign-in tells the application who acts for the owner (RFC 8693 `act` in
/// the ID token, the SAML attribute `actor`). No attribute mapping may take them.
pub const ACTOR_CLAIM_OIDC: &str = "act";
pub const ACTOR_CLAIM_SAML: &str = "actor";

impl Policy {
    pub const DEFAULT: Policy = Policy {
        mode: Mode::Off,
        max_days: 30,
        require_mfa: true,
        notify_owner: true,
        actor_claim: false,
    };

    pub fn is_off(&self) -> bool {
        self.mode == Mode::Off
    }

    /// The detail of the `DELEGATION_POLICY_CHANGED` event.
    pub fn describe(&self) -> String {
        let on_off = |on: bool| if on { "on" } else { "off" };
        format!(
            "mode: {}; max {} days; require 2FA {}; email the owner {}; actor claim {}",
            self.mode.name(),
            self.max_days,
            on_off(self.require_mfa),
            on_off(self.notify_owner),
            on_off(self.actor_claim)
        )
    }
}

pub fn load_policy(db: &Connection) -> Result<Policy> {
    let stored = one::<(Mode, i32, bool, bool, bool)>(
        db,
        "SELECT mode, max_days, require_mfa, notify_owner, actor_claim FROM delegation_policy WHERE id = 1",
        [],
    )?;
    Ok(stored.map_or(
        Policy::DEFAULT,
        |(mode, max_days, require_mfa, notify_owner, actor_claim)| Policy {
            mode,
            max_days,
            require_mfa,
            notify_owner,
            actor_claim,
        },
    ))
}

/// Writes the singleton row. The caller validated the values ([`PolicyForm::validated`]); the backup import
/// writes what the bundle holds.
pub fn save_policy(db: &Connection, policy: &Policy, now: Ts) -> Result<()> {
    const UPSERT: &str =
        "INSERT INTO delegation_policy (id, mode, max_days, require_mfa, notify_owner, actor_claim, updated_at)
        VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6)
        ON CONFLICT (id) DO UPDATE SET
            mode = excluded.mode, max_days = excluded.max_days, require_mfa = excluded.require_mfa,
            notify_owner = excluded.notify_owner, actor_claim = excluded.actor_claim,
            updated_at = excluded.updated_at";
    exec(
        db,
        UPSERT,
        params![
            policy.mode,
            policy.max_days,
            policy.require_mfa,
            policy.notify_owner,
            policy.actor_claim,
            now
        ],
    )?;
    Ok(())
}

/// The policy as submitted: `max_days` is raw text until validated; `mode` is `None` for text that is no mode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyForm {
    pub mode: Option<Mode>,
    pub max_days: Option<String>,
    pub require_mfa: bool,
    pub notify_owner: bool,
    pub actor_claim: bool,
}

/// Which field of a policy form was refused, with the message for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyRefusal {
    MaxDays(&'static str),
    Mode(&'static str),
}

rules! {
    /// Java DelegationPolicyService.validate. The day count is asked first: its message has a place on the
    /// page, and Java showed it whenever both were wrong.
    pub fn policy_form(form: &PolicyForm) -> Result<(), PolicyRefusal> {
        day_count_is_1_to_365: form.days().is_some_and(|days| (MIN_DAYS..=MAX_DAYS).contains(&days))
            => PolicyRefusal::MaxDays("Enter a number from 1 to 365."),
        mode_is_known: form.mode.is_some() => PolicyRefusal::Mode("Choose who may share accounts."),
    }
}

impl PolicyForm {
    fn days(&self) -> Option<i32> {
        self.max_days.as_deref()?.trim().parse().ok()
    }

    /// Whether saving this would let more people share, for longer or with fewer checks than `stored`.
    /// Turning delegation off or tightening a rule only takes access away.
    pub fn loosens(&self, stored: &Policy) -> bool {
        self.mode.is_some_and(|mode| mode > stored.mode)
            || self.days().unwrap_or(0) > stored.max_days
            || stored.require_mfa && !self.require_mfa
            || stored.notify_owner && !self.notify_owner
            || stored.actor_claim && !self.actor_claim
    }

    /// The policy this form would show, with what does not parse taken from `stored`.
    pub fn shown_over(&self, stored: &Policy) -> Policy {
        let days = self.days().filter(|d| (MIN_DAYS..=MAX_DAYS).contains(d));
        Policy {
            mode: self.mode.unwrap_or(stored.mode),
            max_days: days.unwrap_or(stored.max_days),
            require_mfa: self.require_mfa,
            notify_owner: self.notify_owner,
            actor_claim: self.actor_claim,
        }
    }

    /// The policy to store, or which field is wrong.
    pub fn validated(&self) -> Result<Policy, PolicyRefusal> {
        policy_form(self)?;
        Ok(self.shown_over(&Policy::DEFAULT))
    }
}

pub fn protect(db: &Connection, group_id: i64, now: Ts) -> Result<()> {
    exec(
        db,
        "INSERT OR IGNORE INTO delegation_protected_groups (group_id, inserted_at) VALUES (?1, ?2)",
        params![group_id, now],
    )?;
    Ok(())
}

pub fn unprotect(db: &Connection, group_id: i64) -> Result<usize> {
    exec(
        db,
        "DELETE FROM delegation_protected_groups WHERE group_id = ?1",
        [group_id],
    )
}

/// The protected groups by id, for the backup bundle.
pub fn protected_group_ids(db: &Connection) -> Result<Vec<i64>> {
    all::<(i64,)>(
        db,
        "SELECT group_id FROM delegation_protected_groups ORDER BY group_id",
        [],
    )
    .map(|rows| rows.into_iter().map(|(id,)| id).collect())
}

/// The first protected group (by name) the user belongs to, for "X is in Admins" messages.
pub fn protected_group_name_of(db: &Connection, user_id: i64) -> Result<Option<String>> {
    scalar(
        db,
        "SELECT g.name FROM group_memberships m
         JOIN delegation_protected_groups p ON p.group_id = m.group_id
         JOIN groups g ON g.id = m.group_id
         WHERE m.user_id = ?1 ORDER BY g.name LIMIT 1",
        [user_id],
    )
}

fn is_protected(db: &Connection, user_id: i64) -> Result<bool> {
    value(
        db,
        "SELECT EXISTS(SELECT 1 FROM group_memberships m JOIN delegation_protected_groups p ON p.group_id = m.group_id
         WHERE m.user_id = ?1)",
        [user_id],
    )
}

fn any_protected_group(db: &Connection, group_ids: &[i64]) -> Result<bool> {
    value(
        db,
        "SELECT EXISTS(SELECT 1 FROM delegation_protected_groups WHERE group_id IN (SELECT value FROM json_each(?1)))",
        [id_list(group_ids)],
    )
}

pub fn protected_owner_message(name: &str, group: &str) -> String {
    format!("{name} is in {group}. Accounts of {group} members can’t be shared.")
}

// ---- 2. rows and derived state ----------------------------------------------------------------------------------

names! {
    /// What `delegations.status` stores; see [`State`] for what a reader should show.
    Status { Pending => "PENDING", Active => "ACTIVE", Rejected => "REJECTED", Revoked => "REVOKED", Expired => "EXPIRED" }
}

names! {
    /// The status as of a moment: an ACTIVE row before its start is SCHEDULED, and one past its end is EXPIRED
    /// even while the sweep has not flipped the stored status yet.
    State { Pending => "PENDING", Scheduled => "SCHEDULED", Active => "ACTIVE", Expired => "EXPIRED", Rejected => "REJECTED", Revoked => "REVOKED" }
}

names! {
    EventType { Created => "CREATED", Approved => "APPROVED", Rejected => "REJECTED", Revoked => "REVOKED", Expired => "EXPIRED", SignedInAs => "SIGNED_IN_AS" }
}

impl State {
    pub fn of(status: Status, starts_at: Ts, ends_at: Ts, now: Ts) -> State {
        match status {
            Status::Pending => State::Pending,
            Status::Rejected => State::Rejected,
            Status::Revoked => State::Revoked,
            Status::Expired => State::Expired,
            Status::Active if now.is_before(starts_at) => State::Scheduled,
            Status::Active if now.is_before(ends_at) => State::Active,
            Status::Active => State::Expired,
        }
    }

    /// Whether a person can still end it: waiting for approval, not started, or running.
    pub fn is_revocable(self) -> bool {
        matches!(self, State::Pending | State::Scheduled | State::Active)
    }
}

/// One row of `delegations`: the owner's account, shared with the delegate for one application.
#[derive(Clone, Debug, PartialEq)]
pub struct Delegation {
    pub id: i64,
    pub owner_user_id: i64,
    pub delegate_user_id: i64,
    pub application_id: i64,
    pub starts_at: Ts,
    pub ends_at: Ts,
    pub status: Status,
    pub reason: Option<String>,
    pub created_by_user_id: Option<i64>,
    pub decided_by_user_id: Option<i64>,
    pub decided_at: Option<Ts>,
    pub ended_by_user_id: Option<i64>,
    pub ended_at: Option<Ts>,
    pub inserted_at: Ts,
}

impl Delegation {
    pub fn state(&self, now: Ts) -> State {
        State::of(self.status, self.starts_at, self.ends_at, now)
    }

    /// The gate every sign-in uses: ACTIVE and inside its window, `starts_at <= now < ends_at`.
    pub fn is_live(&self, now: Ts) -> bool {
        self.state(now) == State::Active
    }
}

impl FromRow for Delegation {
    fn from_row(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Delegation {
            id: row.get(0)?,
            owner_user_id: row.get(1)?,
            delegate_user_id: row.get(2)?,
            application_id: row.get(3)?,
            starts_at: row.get(4)?,
            ends_at: row.get(5)?,
            status: row.get(6)?,
            reason: row.get(7)?,
            created_by_user_id: row.get(8)?,
            decided_by_user_id: row.get(9)?,
            decided_at: row.get(10)?,
            ended_by_user_id: row.get(11)?,
            ended_at: row.get(12)?,
            inserted_at: row.get(13)?,
        })
    }
}

const SELECT: &str = "SELECT id, owner_user_id, delegate_user_id, application_id, starts_at, ends_at, status, reason,
    created_by_user_id, decided_by_user_id, decided_at, ended_by_user_id, ended_at, inserted_at FROM delegations";
const LIVE: &str = "status = 'ACTIVE' AND starts_at <= ?1 AND ends_at > ?1";
const OPEN: &str = "status IN ('PENDING', 'ACTIVE')";

pub fn find(db: &Connection, id: i64) -> Result<Option<Delegation>> {
    one(db, &format!("{SELECT} WHERE id = ?1"), [id])
}

/// The delegation, only when the user is its owner or its delegate. Anyone else gets `None`, which a page
/// answers as "not found": telling a stranger that an id exists, but is not theirs, would map the ids.
pub fn find_involving(db: &Connection, user_id: i64, id: i64) -> Result<Option<Delegation>> {
    Ok(find(db, id)?.filter(|d| d.owner_user_id == user_id || d.delegate_user_id == user_id))
}

/// A SCIM-only application has no sign-in through the IdP, so a share of it would give the delegate nothing.
fn app_allows_delegation(db: &Connection, application_id: i64) -> Result<bool> {
    value(
        db,
        "SELECT EXISTS(SELECT 1 FROM applications WHERE id = ?1 AND status = 'ACTIVE' AND allow_delegation = 1 AND type <> 'SCIM')",
        [application_id],
    )
}

/// What to call a person in a message: their name (`user_profiles.full_name`), or the login when there is none.
pub fn display_name(db: &Connection, user_id: i64) -> Result<Option<String>> {
    scalar(
        db,
        "SELECT COALESCE(p.full_name, u.login) FROM users u LEFT JOIN user_profiles p ON p.user_id = u.id WHERE u.id = ?1",
        [user_id],
    )
}

/// [`display_name`] for several people in one query; a person who does not exist is left out.
pub fn display_names(db: &Connection, user_ids: &[i64]) -> Result<HashMap<i64, String>> {
    let rows = all::<(i64, String)>(
        db,
        "SELECT u.id, COALESCE(p.full_name, u.login) FROM users u LEFT JOIN user_profiles p ON p.user_id = u.id
         WHERE u.id IN (SELECT value FROM json_each(?1))",
        [id_list(user_ids)],
    )?;
    Ok(rows.into_iter().collect())
}

/// Not invited, suspended or deleted: the only users who can own or use a delegation.
pub fn is_active(user: Option<&User>) -> bool {
    user.is_some_and(|u| u.deleted_at.is_none() && u.suspended_at.is_none() && u.hashed_password.is_some())
}

/// Where an action came from, for the trail.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Origin {
    pub source_ip: Option<String>,
}

impl Origin {
    pub fn from_ip(source_ip: Option<&str>) -> Origin {
        Origin {
            source_ip: source_ip.map(String::from),
        }
    }
}

struct Event<'a> {
    kind: EventType,
    /// `None` when the system acted: the clock, or an account or application going away.
    actor_user_id: Option<i64>,
    origin: &'a Origin,
    detail: Option<&'a str>,
}

fn record(db: &Connection, d: &Delegation, event: &Event<'_>, now: Ts) -> Result<()> {
    insert(
        db,
        "INSERT INTO delegation_events (delegation_id, event_type, actor_user_id, owner_user_id, delegate_user_id,
            application_id, source_ip, ray_id, detail, occurred_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            d.id,
            event.kind,
            event.actor_user_id,
            d.owner_user_id,
            d.delegate_user_id,
            d.application_id,
            event.origin.source_ip,
            crate::tenancy::current_ray_id(),
            event.detail,
            now
        ],
    )?;
    Ok(())
}

// ---- 3. sign-in: who may act as whom, the choice and its marker -------------------------------------------------

/// A live delegation the delegate may use right now, judged under the policy of the same moment: a sign-in
/// reads `actor_claim` and `notify_owner` from here instead of loading them again later.
#[derive(Clone, Debug, PartialEq)]
pub struct Usable {
    pub id: i64,
    pub delegate_user_id: i64,
    pub application_id: i64,
    pub ends_at: Ts,
    pub owner: User,
    /// Whether picking this owner asks the delegate for a second factor their session has not proved.
    pub require_mfa: bool,
    pub notify_owner: bool,
    /// Whether the policy releases the delegate as the `act` claim or the `actor` attribute.
    pub actor_claim: bool,
}

/// An owner as the gates see them. `user` is `None` when the account is gone.
struct Standing {
    user: Option<User>,
    has_access: bool,
    protected: bool,
}

impl Standing {
    fn of(db: &Connection, owner_id: i64, application_id: i64) -> Result<Standing> {
        Ok(Standing {
            user: accounts::find_user(db, owner_id)?,
            has_access: applications::user_has_access(db, application_id, owner_id)?,
            protected: is_protected(db, owner_id)?,
        })
    }
}

/// What every gate of one sign-in shares: the policy, the delegate and the application.
struct Scene {
    policy: Policy,
    delegate_active: bool,
    application_open: bool,
}

rules! {
    /// The readme's "usable delegation", after "live": Java DelegationService.usableAmong and usableOwner.
    fn usable_gate(scene: &Scene, owner: &Standing) -> bool {
        policy_not_off: !scene.policy.is_off() => return false,
        delegate_active: scene.delegate_active => return false,
        application_active_and_allows_delegation: scene.application_open => return false,
        owner_active: is_active(owner.user.as_ref()) => return false,
        owner_has_access: owner.has_access => return false,
        owner_not_protected: !owner.protected => return false,
        _ => true,
    }
}

rules! {
    /// An owner the chooser may show: as [`usable_gate`], but an owner who lost access is listed (disabled).
    /// Owners who are gone, suspended or protected are left out: showing them would only tell the delegate
    /// something about an account they have no business with.
    fn chooser_gate(scene: &Scene, owner: &Standing) -> bool {
        policy_not_off: !scene.policy.is_off() => return false,
        delegate_active: scene.delegate_active => return false,
        application_active_and_allows_delegation: scene.application_open => return false,
        owner_active: is_active(owner.user.as_ref()) => return false,
        owner_not_protected: !owner.protected => return false,
        _ => true,
    }
}

fn scene(db: &Connection, policy: Policy, delegate_id: i64, application_id: i64) -> Result<Scene> {
    Ok(Scene {
        policy,
        delegate_active: is_active(accounts::find_user(db, delegate_id)?.as_ref()),
        application_open: app_allows_delegation(db, application_id)?,
    })
}

fn usable_of(d: &Delegation, owner: &User, policy: &Policy) -> Usable {
    Usable {
        id: d.id,
        delegate_user_id: d.delegate_user_id,
        application_id: d.application_id,
        ends_at: d.ends_at,
        owner: owner.clone(),
        require_mfa: policy.require_mfa,
        notify_owner: policy.notify_owner,
        actor_claim: policy.actor_claim,
    }
}

/// The rows of one delegate and one application that pass `gate`, with whether the owner has access.
fn passing(
    db: &Connection,
    policy: Policy,
    live: Vec<Delegation>,
    gate: fn(&Scene, &Standing) -> bool,
) -> Result<Vec<ChooserEntry>> {
    // The selective query came first: most people have nothing shared with them, and that was one query.
    let Some(first) = live.first() else {
        return Ok(Vec::new());
    };
    let scene = scene(db, policy, first.delegate_user_id, first.application_id)?;
    let mut owners: HashMap<i64, Standing> = HashMap::new();
    let mut entries = Vec::new();
    for d in &live {
        if let std::collections::hash_map::Entry::Vacant(e) = owners.entry(d.owner_user_id) {
            let standing = Standing::of(db, d.owner_user_id, d.application_id)?;
            e.insert(standing);
        }
        let owner = &owners[&d.owner_user_id];
        if let (true, Some(user)) = (gate(&scene, owner), owner.user.as_ref()) {
            entries.push(ChooserEntry {
                usable: usable_of(d, user, &policy),
                owner_has_access: owner.has_access,
            });
        }
    }
    Ok(entries)
}

fn live_for(db: &Connection, delegate_id: i64, application_id: i64, now: Ts) -> Result<Vec<Delegation>> {
    all(
        db,
        &format!("{SELECT} WHERE {LIVE} AND delegate_user_id = ?2 AND application_id = ?3 ORDER BY id"),
        params![now, delegate_id, application_id],
    )
}

/// The live delegations the user may pick at sign-in to the application: policy not off, application active
/// and allowing delegation, owner active with access, owner outside every protected group.
pub fn usable_for_sign_in(db: &Connection, delegate_id: i64, application_id: i64, now: Ts) -> Result<Vec<Usable>> {
    let policy = load_policy(db)?;
    if policy.is_off() {
        return Ok(Vec::new());
    }
    let live = live_for(db, delegate_id, application_id, now)?;
    Ok(passing(db, policy, live, usable_gate)?
        .into_iter()
        .map(|entry| entry.usable)
        .collect())
}

/// The one delegation, if its delegate may use it right now: every gate of [`usable_for_sign_in`] plus the
/// delegation belonging to this application. Runs on the caller's connection, so an OIDC code or token or a
/// SAML assertion is issued in the same transaction as the check; the policy is read from it too.
pub fn find_usable(db: &Connection, delegation_id: i64, application_id: i64, now: Ts) -> Result<Option<Usable>> {
    let Some(d) = find(db, delegation_id)?.filter(|d| d.application_id == application_id && d.is_live(now)) else {
        return Ok(None);
    };
    // Only this row: the delegate's other shares for the application are none of this check's business.
    let passed = passing(db, load_policy(db)?, vec![d], usable_gate)?;
    Ok(passed.into_iter().next().map(|entry| entry.usable))
}

/// A row of the chooser: a usable delegation, or one whose owner can no longer sign in to the application.
#[derive(Clone, Debug, PartialEq)]
pub struct ChooserEntry {
    pub usable: Usable,
    pub owner_has_access: bool,
}

/// What the chooser lists for the delegate: every live delegation for the application, flagged when its owner
/// can no longer sign in there.
pub fn chooser_entries(db: &Connection, delegate_id: i64, application_id: i64, now: Ts) -> Result<Vec<ChooserEntry>> {
    let policy = load_policy(db)?;
    if policy.is_off() {
        return Ok(Vec::new());
    }
    let live = live_for(db, delegate_id, application_id, now)?;
    passing(db, policy, live, chooser_gate)
}

/// Every delegation the user can use to sign in to some application right now: the home page shows apps the
/// user reaches only this way. Same gates as [`usable_for_sign_in`].
pub fn usable_across_apps(db: &Connection, policy: &Policy, delegate_id: i64, now: Ts) -> Result<Vec<Usable>> {
    if policy.is_off() {
        return Ok(Vec::new());
    }
    let live: Vec<Delegation> = all(
        db,
        &format!("{SELECT} WHERE {LIVE} AND delegate_user_id = ?2 ORDER BY id"),
        params![now, delegate_id],
    )?;
    let mut by_app: Vec<(i64, Vec<Delegation>)> = Vec::new();
    for d in live {
        match by_app.iter_mut().find(|(app, _)| *app == d.application_id) {
            Some((_, rows)) => rows.push(d),
            None => by_app.push((d.application_id, vec![d])),
        }
    }
    let mut usable = Vec::new();
    for (_, rows) in by_app {
        usable.extend(passing(db, *policy, rows, usable_gate)?.into_iter().map(|e| e.usable));
    }
    usable.sort_by_key(|u| u.id);
    Ok(usable)
}

/// Whose account the person picked on the chooser: their own, or the owner behind one delegation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Choice {
    Own,
    AsOwner(i64),
}

impl Choice {
    /// The wire value of [`Choice::Own`].
    pub const SELF: &'static str = "self";

    /// The text that goes into the marker: `self` or the delegation id.
    pub fn value(self) -> String {
        match self {
            Choice::Own => Choice::SELF.to_string(),
            Choice::AsOwner(id) => id.to_string(),
        }
    }

    /// `self` or up to 18 digits; anything else is `None`.
    pub fn parse(value: Option<&str>) -> Option<Choice> {
        let value = value?;
        if value == Choice::SELF {
            return Some(Choice::Own);
        }
        let digits = !value.is_empty() && value.len() <= 18 && value.bytes().all(|b| b.is_ascii_digit());
        digits.then(|| value.parse().ok().map(Choice::AsOwner)).flatten()
    }
}

/// What the delegation rules say to do with a sign-in request, before any access check of the person's own.
#[derive(Clone, Debug, PartialEq)]
pub enum Decision {
    /// Nothing is shared with this person, or the request may not use it: their own account, their own access.
    Own,
    /// They may pick an account and have not, or what they picked is not good any more.
    Choose(Vec<Usable>),
    /// The chooser's answer holds: sign in as the owner.
    Act(Box<Usable>),
}

/// Java DelegationDecision.decide. The chooser is shown whenever the person has a usable delegation and no
/// valid marker for this session. The marker only names what they picked, so a picked delegation is looked up
/// again among the ones usable now, and picking oneself needs access of one's own.
pub fn decide(usable: Vec<Usable>, choice: Option<Choice>, has_own_access: bool) -> Decision {
    match (usable.is_empty(), choice) {
        // A pick of an owner whose share ended since is not a pick of oneself: someone with access of their
        // own gets the chooser back rather than being signed in as themselves without a word.
        (true, Some(Choice::AsOwner(_))) if has_own_access => Decision::Choose(Vec::new()),
        (true, _) => Decision::Own,
        (false, Some(Choice::Own)) if has_own_access => Decision::Own,
        (false, Some(Choice::AsOwner(id))) => match usable.iter().find(|u| u.id == id) {
            Some(picked) => Decision::Act(Box::new(picked.clone())),
            None => Decision::Choose(usable),
        },
        (false, _) => Decision::Choose(usable),
    }
}

/// What a protocol endpoint knows when it asks whose account a sign-in is for.
pub struct SignIn<'a> {
    pub marker: &'a Marker,
    pub slug: &'a str,
    pub session_token_id: i64,
    pub delegate_user_id: i64,
    pub application_id: i64,
    /// The `_as` parameter of the request, as sent.
    pub choice_marker: Option<&'a str>,
}

/// The whole decision for an interactive sign-in (SAML SSO and launch; OIDC composes the same pieces). A
/// passive request (`IsPassive`, `prompt=none`) must not call this: it never shows the chooser and never acts
/// as the owner, so its decision is [`Decision::Own`].
pub fn decide_for_sign_in(db: &Connection, sign_in: &SignIn<'_>, now: Ts) -> Result<Decision> {
    let usable = usable_for_sign_in(db, sign_in.delegate_user_id, sign_in.application_id, now)?;
    let choice = read_choice(
        sign_in.marker,
        (sign_in.slug, sign_in.session_token_id),
        sign_in.choice_marker,
        now,
    );
    let own = applications::user_has_access(db, sign_in.application_id, sign_in.delegate_user_id)?;
    Ok(decide(usable, choice, own))
}

/// The query parameter the choice marker travels in.
pub const MARKER_PARAM: &str = "_as";
pub const MARKER_TTL: Duration = Duration::from_secs(5 * 60);
pub const CHOOSER_PATH: &str = "/delegation/choose";
/// Asks the chooser to start on one shared account; the chooser checks the hint.
pub const HINT_PARAM: &str = "as";

/// The chooser's answer as `_as=<value>.<expires>.<hmac>`. The signature covers
/// `dlg|slug|sessionTokenId|value|expires`, so a marker works for one org, one browser session and one answer,
/// for five minutes. It proves only that the chooser accepted this session's choice; the endpoint still
/// re-checks that the delegation is usable before it acts on it.
pub fn stamp_choice(marker: &Marker, (slug, session_token_id): (&str, i64), choice: Choice, now: Ts) -> String {
    let expires = now.plus(MARKER_TTL).epoch_second();
    let value = choice.value();
    let signature = marker.sign(
        DOMAIN_DELEGATION,
        &format!("{slug}|{session_token_id}|{value}|{expires}"),
    );
    format!("{value}.{expires}.{signature}")
}

rules! {
    /// A marker that fails any of these reads as absent, which shows the chooser again and never acts as
    /// anyone else (Java DelegationChoiceMarker.read).
    fn choice_marker(parts: &[&str], signed: bool, now: Ts) -> bool {
        has_three_parts: parts.len() == 3 => return false,
        expiry_is_1_to_18_digits: (1..=18).contains(&parts[1].len()) && parts[1].bytes().all(|b| b.is_ascii_digit()) => return false,
        signed_for_this_org_session_and_answer: signed => return false,
        not_expired: parts[1].parse::<i64>().is_ok_and(|expires| expires > now.epoch_second()) => return false,
        _ => true,
    }
}

/// The choice, or `None` when the marker is absent, malformed, forged, expired or for another session.
pub fn read_choice(
    marker: &Marker,
    (slug, session_token_id): (&str, i64),
    raw: Option<&str>,
    now: Ts,
) -> Option<Choice> {
    let parts: Vec<&str> = raw?.split('.').collect();
    let signed = parts.len() == 3
        && marker.is_signature_of(
            DOMAIN_DELEGATION,
            &format!("{slug}|{session_token_id}|{}|{}", parts[0], parts[1]),
            parts[2],
        );
    if !choice_marker(&parts, signed, now) {
        return None;
    }
    Choice::parse(Some(parts[0]))
}

/// The chooser's verified answer as a protocol core takes it, so only the HTTP layer needs the marker key.
/// `session_index` is the fresh SAML `SessionIndex` of a delegated sign-in under it; `None` for one's own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Chosen {
    pub choice: Choice,
    pub session_index: Option<String>,
}

/// Reads `_as` for this org and browser session ([`read_choice`]); `None` when it does not verify.
pub fn chosen(marker: &Marker, (slug, session_token_id): (&str, i64), raw: Option<&str>, now: Ts) -> Option<Chosen> {
    let choice = read_choice(marker, (slug, session_token_id), raw, now)?;
    Some(Chosen {
        choice,
        session_index: match choice {
            Choice::Own => None,
            Choice::AsOwner(id) => Some(delegated_session_index(marker, session_token_id, id)),
        },
    })
}

/// A fresh SAML `SessionIndex` for a delegated sign-in: an HMAC over the delegate's session and the
/// delegation, which cannot be linked to the delegate's own index or to another delegation without the key.
/// The key is drawn on every start, so it is stable for that pair only until a restart; the SSO service
/// reuses the index of an open session instead (`federated_sp_sessions`, owned by saml.rs).
pub fn delegated_session_index(marker: &Marker, session_token_id: i64, delegation_id: i64) -> String {
    format!(
        "_{}",
        marker.sign("samlidx|", &format!("{session_token_id}|{delegation_id}"))
    )
}

/// The path the SSO and authorize endpoints send the browser to, for `next` (already encoded).
pub fn chooser_path_for(app_slug: &str, encoded_next: &str) -> String {
    format!(
        "{CHOOSER_PATH}?app={}&next={encoded_next}",
        crate::web::encode_query_param(app_slug)
    )
}

/// The path of the IdP-initiated launch of the application, which only a POST can reach.
pub fn launch_path(app_slug: &str) -> String {
    format!("/apps/{app_slug}/launch")
}

/// The chooser for an IdP-initiated launch: the answer goes back to the launch endpoint, so the chooser posts
/// it there. With a delegation id the chooser starts on that shared account.
pub fn chooser_path_for_launch(app_slug: &str, delegation_id: Option<i64>) -> String {
    let path = chooser_path_for(app_slug, &crate::web::encode_query_param(&launch_path(app_slug)));
    match delegation_id {
        Some(id) => format!("{path}&{HINT_PARAM}={id}"),
        None => path,
    }
}

/// One sign-in as the owner, for the delegate's own trail: who did it, to whom, where from. Call in the
/// transaction that issues the code or the assertion, after [`find_usable`] held.
pub fn record_signed_in_as(tx: &Transaction<'_>, usable: &Usable, source_ip: Option<&str>, now: Ts) -> Result<()> {
    let d = find(tx, usable.id)?
        .with_context(|| format!("delegation {} vanished inside the sign-in that uses it", usable.id))?;
    let event = Event {
        kind: EventType::SignedInAs,
        actor_user_id: Some(d.delegate_user_id),
        origin: &Origin::from_ip(source_ip),
        detail: None,
    };
    record(tx, &d, &event, now)
}

/// Tells the owner, when the policy says to. Call after the sign-in is committed, from inside the runtime;
/// never fails the sign-in: mail is a courtesy.
pub fn announce_signed_in(org: &Arc<Org>, usable: &Usable, source_ip: Option<&str>) {
    if !usable.notify_owner {
        return;
    }
    let (org, id, ip) = (org.clone(), usable.id, source_ip.map(String::from));
    tokio::runtime::Handle::current().spawn(async move {
        let Some(service) = Delegations::for_org(&org).await else {
            tracing::warn!(
                "Delegation notification failed; the action itself succeeded: no running application owns org {}",
                org.slug()
            );
            return;
        };
        let now = service.app.now();
        service
            .tell(Pace::Single, vec![id], Vec::new(), move |lookup| {
                lookup.signed_in_as(id, ip.as_deref(), now)
            })
            .await;
    });
}

// ---- 4. lifecycle: create, approve, reject, revoke, expire ------------------------------------------------------

pub const DELEGATION_OFF: &str = "Sharing accounts is disabled by your organization. Ask an admin if you need it.";
pub const DELEGATION_OFF_FOR_ADMIN: &str = "Delegation is turned off. Turn it on in the delegation settings first.";
const ADMIN_ONLY: &str = "Only admins can share accounts in this organization.";
const ONLY_OWN_ACCOUNT: &str = "You can only share your own account.";
pub const NOT_FOUND: &str = "This delegation no longer exists.";
const NOT_PENDING: &str = "This request was already handled.";
const NOT_ADMIN: &str = "Only admins can do this.";
const OWN_REQUEST: &str = "You can’t decide a request for your own account.";
const NOT_YOURS: &str = "You can’t revoke this delegation.";
const WINDOW_PASSED: &str = "This request’s end date has already passed, so it can’t be approved.";
const APPROVE_WHILE_OFF: &str = "Delegation is turned off, so this request can’t be approved. Turn it on in the delegation settings first, or reject the request.";
const APPROVE_APP_CLOSED: &str = "This application no longer allows delegation, so the request can’t be approved.";
const APPROVE_OWNER_NO_ACCESS: &str = "The owner no longer has access to this application, so the request can’t be approved. Give them access first, or reject the request.";
const ALREADY_ENDED: &str = "This delegation has already ended.";

const PICK_OWNER: &str = "Pick an owner from the suggestions.";
const PICK_DELEGATE: &str = "Pick someone from the suggestions.";
const SAME_PERSON: &str = "Owner and delegate must be different people.";
const NO_APPS: &str = "Choose at least one application.";
const ONLY_LISTED_APPS: &str = "Choose only applications from the list.";
const NO_DATES: &str = "Set both dates.";
const IN_THE_PAST: &str = "Start cannot be in the past.";
const TOO_FAR_AHEAD: &str = "Start cannot be more than 365 days ahead.";
const END_BEFORE_START: &str = "End must be after the start.";
const REASON_TOO_LONG: &str = "Keep the reason under 500 characters.";
const REASON_MAX: usize = 500;
/// The dialog prefills "now" to the minute and takes a while to fill in, so a start this far back still
/// counts as now. Anything older is a mistake.
const PAST_TOLERANCE: Duration = Duration::from_secs(10 * 60);
/// A share has to start within a year: a start years out would sit dormant and go live unseen.
const START_HORIZON: Duration = Duration::from_secs(365 * 24 * 3600);
/// Per table and sweep: a backlog is worked off over several sweeps instead of in one long one.
const LEFTOVER_BATCH: i64 = 100;

/// Who asks for a delegation; the caller derives the role (the admin pages are behind the admin guard, the
/// profile page always asks as the owner).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Actor {
    OwnerSelf(i64),
    Admin(i64),
}

impl Actor {
    pub fn user_id(self) -> i64 {
        match self {
            Actor::OwnerSelf(id) | Actor::Admin(id) => id,
        }
    }

    fn is_admin(self) -> bool {
        matches!(self, Actor::Admin(_))
    }
}

/// One share request; one delegation is created per application, all or nothing. `zone` is the one the dates
/// were typed in: the person who filled in the form, who is the admin when an admin creates it.
#[derive(Clone, Debug, PartialEq)]
pub struct NewRequest {
    pub owner_user_id: i64,
    pub delegate_user_id: i64,
    pub app_ids: Vec<i64>,
    pub from: Option<Ts>,
    pub until: Option<Ts>,
    pub reason: String,
    pub zone: String,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Creation {
    Created(Vec<Delegation>),
    /// Field (`delegate`, `owner`, `apps`, `from`, `until`, `reason`) to message; nothing was written.
    Invalid(Vec<(&'static str, String)>),
    /// The actor may not create this at all; the reason is shown as is.
    Forbidden(&'static str),
}

/// A lifecycle change: the delegation as it is now, or why nothing changed.
pub type Lifecycle = std::result::Result<Delegation, &'static str>;

rules! {
    /// Java DelegationService.forbiddenReason.
    fn may_create(policy: &Policy, actor: Actor, owner_user_id: i64) -> Result<(), &'static str> {
        delegation_is_on: !policy.is_off() => if actor.is_admin() { DELEGATION_OFF_FOR_ADMIN } else { DELEGATION_OFF },
        users_may_share: actor.is_admin() || policy.mode != Mode::AdminOnly => ADMIN_ONLY,
        own_account_only: actor.is_admin() || owner_user_id == actor.user_id() => ONLY_OWN_ACCOUNT,
    }
}

/// What the checks of one requested application look at.
struct AppFacts {
    name: Option<String>,
    /// The owner's access comes first: an owner sharing their own account sees only the active applications
    /// they can open, so any other id gets the same answer as one that does not exist.
    visible_to_asker: bool,
    allows_delegation: bool,
    owner_has_access: bool,
    overlaps: bool,
    owner_name: String,
    delegate_name: String,
}

rules! {
    /// Java DelegationRules.checkApp and checkOverlap.
    fn requested_app(app: &AppFacts) -> Result<(), String> {
        listed_for_the_asker: app.name.is_some() && app.visible_to_asker => ONLY_LISTED_APPS.to_string(),
        allows_delegation: app.allows_delegation
            => format!("{} doesn’t allow delegation.", app.name.as_deref().unwrap_or_default()),
        owner_has_access: app.owner_has_access
            => format!("{} has no access to {}.", app.owner_name, app.name.as_deref().unwrap_or_default()),
        no_overlap_for_the_same_trio: !app.overlaps
            => format!("{} is already shared with {} in this period.", app.name.as_deref().unwrap_or_default(), app.delegate_name),
    }
}

rules! {
    /// Java DelegationRules.checkWhen; the refusal names the field it is shown under.
    fn requested_window(from: Ts, until: Ts, latest_end: jiff::Timestamp, max_days: i32, now: Ts) -> Result<(), (&'static str, String)> {
        start_not_in_the_past: !from.is_before(now.minus(PAST_TOLERANCE)) => ("from", IN_THE_PAST.to_string()),
        start_within_a_year: !now.plus(START_HORIZON).is_before(from) => ("from", TOO_FAR_AHEAD.to_string()),
        end_after_start: from.is_before(until) => ("until", END_BEFORE_START.to_string()),
        within_max_days: until.timestamp() <= latest_end => ("until", format!("Too long: the limit is {max_days} days.")),
    }
}

/// The create validation of a share request: every field's problems, a second one on a field appended.
struct Problems(Vec<(&'static str, String)>);

impl Problems {
    fn report(&mut self, field: &'static str, message: String) {
        match self.0.iter_mut().find(|(name, _)| *name == field) {
            Some((_, first)) => *first = format!("{first} {message}"),
            None => self.0.push((field, message)),
        }
    }
}

pub fn zone_of(name: &str) -> jiff::tz::TimeZone {
    jiff::tz::TimeZone::get(name).unwrap_or(jiff::tz::TimeZone::UTC)
}

fn problems(
    db: &Connection,
    policy: &Policy,
    actor: Actor,
    request: &NewRequest,
    now: Ts,
) -> Result<Vec<(&'static str, String)>> {
    let mut found = Problems(Vec::new());
    let name_of =
        |id: i64| -> Result<String> { Ok(display_name(db, id)?.unwrap_or_else(|| "This person".to_string())) };
    // people
    let owner = accounts::find_user(db, request.owner_user_id)?;
    if !is_active(owner.as_ref()) {
        found.report("owner", PICK_OWNER.to_string());
    } else if let Some(group) = protected_group_name_of(db, request.owner_user_id)? {
        found.report(
            "owner",
            protected_owner_message(&name_of(request.owner_user_id)?, &group),
        );
    }
    if !is_active(accounts::find_user(db, request.delegate_user_id)?.as_ref()) {
        found.report("delegate", PICK_DELEGATE.to_string());
    } else if request.owner_user_id == request.delegate_user_id {
        found.report("delegate", SAME_PERSON.to_string());
    }
    // applications
    let app_ids = distinct(&request.app_ids);
    if app_ids.is_empty() {
        found.report("apps", NO_APPS.to_string());
    }
    for app_id in app_ids {
        let app = applications::find_by_id(db, app_id)?;
        let access = app.is_some() && applications::user_has_access(db, app_id, request.owner_user_id)?;
        let window = request
            .from
            .zip(request.until)
            .filter(|(from, until)| from.is_before(*until));
        let facts = AppFacts {
            visible_to_asker: actor.is_admin() || (access && app.as_ref().is_some_and(|a| a.is_active())),
            allows_delegation: app_allows_delegation(db, app_id)?,
            owner_has_access: access,
            overlaps: match window {
                Some((from, until)) => value(
                    db,
                    &format!(
                        "SELECT EXISTS(SELECT 1 FROM delegations WHERE owner_user_id = ?1 AND delegate_user_id = ?2
                        AND application_id = ?3 AND {OPEN} AND starts_at < ?5 AND ends_at > ?4)"
                    ),
                    params![request.owner_user_id, request.delegate_user_id, app_id, from, until],
                )?,
                None => false,
            },
            owner_name: name_of(request.owner_user_id)?,
            delegate_name: name_of(request.delegate_user_id)?,
            name: app.map(|a| a.name),
        };
        if let Err(message) = requested_app(&facts) {
            found.report("apps", message);
        }
    }
    // when
    match request.from.zip(request.until) {
        None => found.report("from", NO_DATES.to_string()),
        Some((from, until)) => {
            // Days on the calendar the dates were typed in: N local days are N days long whatever the clock change.
            let latest_end = from
                .timestamp()
                .to_zoned(zone_of(&request.zone))
                .checked_add(jiff::Span::new().days(i64::from(policy.max_days)))
                .map_or(jiff::Timestamp::MAX, |end| end.timestamp());
            if let Err((field, message)) = requested_window(from, until, latest_end, policy.max_days, now) {
                found.report(field, message);
            }
        }
    }
    if request.reason.encode_utf16().count() > REASON_MAX {
        found.report("reason", REASON_TOO_LONG.to_string());
    }
    Ok(found.0)
}

fn distinct(ids: &[i64]) -> Vec<i64> {
    let mut seen = HashSet::new();
    ids.iter().copied().filter(|id| seen.insert(*id)).collect()
}

/// One delegation per application, all or nothing (Java DelegationService.create and createIn).
fn create_in(tx: &Transaction<'_>, actor: Actor, sent: &NewRequest, origin: &Origin, now: Ts) -> Result<Creation> {
    let policy = load_policy(tx)?;
    if let Err(reason) = may_create(&policy, actor, sent.owner_user_id) {
        return Ok(Creation::Forbidden(reason));
    }
    // A start within the tolerance before now becomes now; other starts stay as sent.
    let clamp = |from: Ts| !now.is_before(from) && !from.is_before(now.minus(PAST_TOLERANCE));
    let request = NewRequest {
        from: sent.from.map(|from| if clamp(from) { now } else { from }),
        ..sent.clone()
    };
    let errors = problems(tx, &policy, actor, &request, now)?;
    let (Some(from), Some(until), true) = (request.from, request.until, errors.is_empty()) else {
        return Ok(Creation::Invalid(errors));
    };
    // Only a plain user under the approval policy waits for an admin; admins create running delegations.
    let waits = policy.mode == Mode::UserWithApproval && !actor.is_admin();
    let status = if waits { Status::Pending } else { Status::Active };
    let reason = Some(request.reason.trim()).filter(|reason| !reason.is_empty());
    let mut created = Vec::new();
    for app_id in distinct(&request.app_ids) {
        let id = insert(
            tx,
            "INSERT INTO delegations (owner_user_id, delegate_user_id, application_id, starts_at, ends_at, status,
                reason, created_by_user_id, inserted_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                request.owner_user_id,
                request.delegate_user_id,
                app_id,
                from,
                until,
                status,
                reason,
                actor.user_id(),
                now
            ],
        )?;
        let d = find(tx, id)?.context("the delegation just inserted is not there")?;
        // The status says whether the share is waiting for an admin, which the owner's activity tells.
        let event = Event {
            kind: EventType::Created,
            actor_user_id: Some(actor.user_id()),
            origin,
            detail: Some(status.name()),
        };
        record(tx, &d, &event, now)?;
        created.push(d);
    }
    Ok(Creation::Created(created))
}

/// What an approval or a rejection looks at, read in its transaction.
struct DecisionFacts {
    approving: bool,
    admin: bool,
    status: Status,
    own_request: bool,
    window_open: bool,
    policy_on: bool,
    application_open: bool,
    owner_has_access: bool,
}

rules! {
    /// Java DelegationService.decisionRefusal, windowRefusal and gateRefusal. Approving makes the row ACTIVE
    /// and tells the delegate they may sign in as the owner; while the policy is off, the application does
    /// not take part or the owner has lost access, no gate would honour that, so the promise is not made.
    /// Rejecting is always fine, also late.
    fn may_decide(f: &DecisionFacts) -> Result<(), &'static str> {
        decided_by_an_admin: f.admin => NOT_ADMIN,
        still_pending: f.status == Status::Pending => NOT_PENDING,
        not_the_admins_own_request: !f.own_request => OWN_REQUEST,
        end_not_passed: !f.approving || f.window_open => WINDOW_PASSED,
        delegation_is_on: !f.approving || f.policy_on => APPROVE_WHILE_OFF,
        application_open_to_delegation: !f.approving || f.application_open => APPROVE_APP_CLOSED,
        owner_still_has_access: !f.approving || f.owner_has_access => APPROVE_OWNER_NO_ACCESS,
    }
}

fn decide_in(
    tx: &Transaction<'_>,
    admin_user_id: i64,
    id: i64,
    decision: EventType,
    origin: &Origin,
    now: Ts,
) -> Result<Lifecycle> {
    let Some(d) = find(tx, id)? else {
        return Ok(Err(NOT_FOUND));
    };
    let approving = decision == EventType::Approved;
    let facts = DecisionFacts {
        approving,
        admin: accounts::has_admin_access(tx, admin_user_id)?,
        status: d.status,
        own_request: d.owner_user_id == admin_user_id,
        window_open: now.is_before(d.ends_at),
        policy_on: !load_policy(tx)?.is_off(),
        application_open: app_allows_delegation(tx, d.application_id)?,
        owner_has_access: applications::user_has_access(tx, d.application_id, d.owner_user_id)?,
    };
    if let Err(refusal) = may_decide(&facts) {
        return Ok(Err(refusal));
    }
    let status = if approving { Status::Active } else { Status::Rejected };
    let changed = exec(
        tx,
        "UPDATE delegations SET status = ?2, decided_by_user_id = ?3, decided_at = ?4 WHERE id = ?1 AND status = 'PENDING'",
        params![id, status, admin_user_id, now],
    )?;
    if changed == 0 {
        return Ok(Err(NOT_PENDING));
    }
    let event = Event {
        kind: decision,
        actor_user_id: Some(admin_user_id),
        origin,
        detail: None,
    };
    record(tx, &d, &event, now)?;
    Ok(Ok(find(tx, id)?.context("the delegation just decided is not there")?))
}

rules! {
    /// Owner, delegate or an admin may end a pending or running delegation (Java revokeRefusal).
    fn may_revoke(involved: bool, admin: bool, state: State) -> Result<(), &'static str> {
        owner_delegate_or_admin: involved || admin => NOT_YOURS,
        not_ended_yet: state.is_revocable() => ALREADY_ENDED,
    }
}

/// `by` is `None` for a revoke the system makes. A request not yet approved can be revoked too.
fn revoke_row(tx: &Transaction<'_>, id: i64, by: Option<i64>, now: Ts) -> Result<bool> {
    let changed = exec(
        tx,
        &format!(
            "UPDATE delegations SET status = 'REVOKED', ended_by_user_id = ?2, ended_at = ?3 WHERE id = ?1 AND {OPEN}"
        ),
        params![id, by, now],
    )?;
    Ok(changed == 1)
}

/// The delegation as revoked and whether it was still a request, or the refusal.
fn revoke_in(
    tx: &Transaction<'_>,
    actor_user_id: i64,
    id: i64,
    origin: &Origin,
    now: Ts,
) -> Result<std::result::Result<Ended, &'static str>> {
    let Some(before) = find(tx, id)? else {
        return Ok(Err(NOT_FOUND));
    };
    let involved = actor_user_id == before.owner_user_id || actor_user_id == before.delegate_user_id;
    let admin = involved || accounts::has_admin_access(tx, actor_user_id)?;
    if let Err(refusal) = may_revoke(involved, admin, before.state(now)) {
        return Ok(Err(refusal));
    }
    if !revoke_row(tx, id, Some(actor_user_id), now)? {
        return Ok(Err(ALREADY_ENDED));
    }
    let event = Event {
        kind: EventType::Revoked,
        actor_user_id: Some(actor_user_id),
        origin,
        detail: None,
    };
    record(tx, &before, &event, now)?;
    Ok(Ok(Ended {
        delegation: find(tx, id)?.context("the delegation just revoked is not there")?,
        was_pending: before.status == Status::Pending,
    }))
}

/// A delegation that was just ended, and whether it was still a request nobody had approved.
#[derive(Clone, Debug, PartialEq)]
struct Ended {
    delegation: Delegation,
    was_pending: bool,
}

/// Which pending or running delegations a bulk end takes.
#[derive(Clone, Debug, PartialEq)]
enum Which {
    All,
    OfUser(i64),
    OwnedBy(i64),
    OfApplication(i64),
    WithProtectedOwner,
}

fn open_ids(db: &Connection, which: &Which) -> Result<Vec<i64>> {
    let (filter, id) = match which {
        Which::All => ("1 = 1 OR ?1", 0),
        Which::OfUser(id) => ("(owner_user_id = ?1 OR delegate_user_id = ?1)", *id),
        Which::OwnedBy(id) => ("owner_user_id = ?1", *id),
        Which::OfApplication(id) => ("application_id = ?1", *id),
        Which::WithProtectedOwner => (
            "EXISTS (SELECT 1 FROM group_memberships m JOIN delegation_protected_groups p ON p.group_id = m.group_id
                WHERE m.user_id = delegations.owner_user_id) AND ?1 = 0",
            0,
        ),
    };
    let rows = all::<(i64,)>(
        db,
        &format!("SELECT id FROM delegations WHERE {OPEN} AND ({filter}) ORDER BY id"),
        [id],
    )?;
    Ok(rows.into_iter().map(|(id,)| id).collect())
}

fn revoke_many_in(tx: &Transaction<'_>, which: &Which, by: &EndedBy, now: Ts) -> Result<Vec<Ended>> {
    let (actor, source_ip) = match by {
        EndedBy::Person { user_id, source_ip } => (Some(*user_id), source_ip.clone()),
        _ => (None, None),
    };
    let origin = Origin { source_ip };
    let mut ended = Vec::new();
    for id in open_ids(tx, which)? {
        let before = find(tx, id)?.context("a delegation listed a moment ago is not there")?;
        if !revoke_row(tx, id, actor, now)? {
            continue;
        }
        let event = Event {
            kind: EventType::Revoked,
            actor_user_id: actor,
            origin: &origin,
            detail: None,
        };
        record(tx, &before, &event, now)?;
        ended.push(Ended {
            delegation: find(tx, id)?.context("the delegation just revoked is not there")?,
            was_pending: before.status == Status::Pending,
        });
    }
    Ok(ended)
}

/// A delegation that no longer works: ended in any way, or ACTIVE with its end passed but not yet swept.
const ENDED: &str = "(d.status IN ('REVOKED', 'EXPIRED', 'REJECTED') OR (d.status = 'ACTIVE' AND d.ends_at <= ?1))";
/// What a delegated sign-in leaves behind: refresh tokens, codes, open OIDC sessions, open SAML sessions.
const ARTIFACTS: [(&str, &str); 4] = [
    ("oidc_refresh_tokens", ""),
    ("oidc_authorization_codes", ""),
    ("oidc_sessions", "AND t.terminated_at IS NULL"),
    ("federated_sp_sessions", "AND t.terminated_at IS NULL"),
];

/// Ids of ended delegations that still have artifacts: the cleanup after their end did not finish. Bounded
/// by `limit` per table; the next sweep takes the rest.
fn ended_with_leftovers(db: &Connection, now: Ts, limit: i64) -> Result<BTreeSet<i64>> {
    let mut ids = BTreeSet::new();
    for (table, open) in ARTIFACTS {
        let sql = format!(
            "SELECT DISTINCT t.delegation_id FROM {table} t JOIN delegations d ON d.id = t.delegation_id
             WHERE t.delegation_id IS NOT NULL {open} AND {ENDED} ORDER BY t.delegation_id LIMIT ?2"
        );
        ids.extend(
            all::<(i64,)>(db, &sql, params![now, limit])?
                .into_iter()
                .map(|(id,)| id),
        );
    }
    Ok(ids)
}

/// Whether the org still needs the sweep: a delegation that is pending or running (scheduled ones included),
/// or an ended one that left tokens or sessions behind.
pub fn has_work(db: &Connection, now: Ts) -> Result<bool> {
    let open: bool = value(
        db,
        &format!("SELECT EXISTS(SELECT 1 FROM delegations WHERE {OPEN})"),
        [],
    )?;
    Ok(open || !ended_with_leftovers(db, now, 1)?.is_empty())
}

/// Flips every pending or running delegation whose end has passed to EXPIRED. A request nobody decided before
/// its end expires too: approving it afterwards would make a dead row. No actor and no source address: the
/// clock did it.
fn expire_in(tx: &Transaction<'_>, due: &[Delegation], now: Ts) -> Result<Vec<i64>> {
    let mut expired = Vec::new();
    for d in due {
        let changed = exec(
            tx,
            &format!("UPDATE delegations SET status = 'EXPIRED', ended_at = ?2 WHERE id = ?1 AND {OPEN}"),
            params![d.id, now],
        )?;
        if changed == 1 {
            let event = Event {
                kind: EventType::Expired,
                actor_user_id: None,
                origin: &Origin::default(),
                detail: None,
            };
            record(tx, d, &event, now)?;
            expired.push(d.id);
        }
    }
    Ok(expired)
}

/// Marks a delegation's SAML session rows terminated. SAML has no back-channel, so ending a delegation ends
/// the IdP-side rows only; the SP session lives until the SP expires it.
pub fn terminate_federated_sessions(tx: &Transaction<'_>, delegation_id: i64, now: Ts) -> Result<usize> {
    exec(
        tx,
        "UPDATE federated_sp_sessions SET terminated_at = ?2 WHERE delegation_id = ?1 AND terminated_at IS NULL",
        params![delegation_id, now],
    )
}

/// The delegate behind a delegation, so an audit row is filed under who actually asked
/// (`application_auth_events.acting_user_id`).
pub fn delegate_of(db: &Connection, delegation_id: i64) -> Result<Option<i64>> {
    scalar(
        db,
        "SELECT delegate_user_id FROM delegations WHERE id = ?1",
        [delegation_id],
    )
}

/// One organization's delegation service: the lifecycle with what follows its transaction (signing
/// applications out, mail, the sweep's org mark).
#[derive(Clone)]
pub struct Delegations {
    pub app: AppState,
    pub org: Arc<Org>,
}

static APPS: Mutex<Vec<Weak<App>>> = Mutex::new(Vec::new());

/// Lets work that only knows an org (`domain::hooks`, a protocol core) find its running application: mail
/// and back-channel logout need the mailer, the key hierarchy and the issuer.
pub fn register(app: &AppState) {
    let mut apps = APPS.lock().expect("delegation registry lock");
    apps.retain(|known| known.strong_count() > 0);
    apps.push(Arc::downgrade(app));
}

impl Delegations {
    pub fn of(app: &AppState, org: &Arc<Org>) -> Delegations {
        Delegations {
            app: app.clone(),
            org: org.clone(),
        }
    }

    /// The service of the running application that owns `org`.
    pub async fn for_org(org: &Arc<Org>) -> Option<Delegations> {
        let apps: Vec<AppState> = {
            let known = APPS.lock().expect("delegation registry lock");
            known.iter().filter_map(Weak::upgrade).collect()
        };
        for app in apps {
            let mine = app.tenancy.org(org.slug()).await.ok().flatten();
            if mine.is_some_and(|mine| mine.is_same_org(org)) {
                return Some(Delegations::of(&app, org));
            }
        }
        None
    }

    pub async fn create(&self, actor: Actor, request: NewRequest, origin: Origin) -> Result<Creation> {
        let now = self.app.now();
        let outcome = self
            .org
            .write(move |tx| create_in(tx, actor, &request, &origin, now))
            .await?;
        if let Creation::Created(created) = &outcome {
            // After the commit, so a sweep that unmarks the org just before cannot undo it. A failure is only
            // logged: the delegation exists, and the next start marks the org again.
            if let Err(error) = set_mark(&self.app.tenancy, self.org.slug(), true) {
                tracing::error!(
                    "Could not mark org {} as having delegations; its expiry waits for the next start: {error:#}",
                    self.org.slug()
                );
            }
            let ids: Vec<i64> = created.iter().map(|d| d.id).collect();
            self.tell(Pace::Single, ids.clone(), vec![actor.user_id()], move |lookup| {
                ids.iter().for_each(|id| lookup.created(*id, actor));
            })
            .await;
        }
        Ok(outcome)
    }

    pub async fn approve(&self, admin_user_id: i64, id: i64, origin: Origin) -> Result<Lifecycle> {
        self.decide(admin_user_id, id, EventType::Approved, origin).await
    }

    pub async fn reject(&self, admin_user_id: i64, id: i64, origin: Origin) -> Result<Lifecycle> {
        self.decide(admin_user_id, id, EventType::Rejected, origin).await
    }

    async fn decide(&self, admin_user_id: i64, id: i64, decision: EventType, origin: Origin) -> Result<Lifecycle> {
        let now = self.app.now();
        let outcome = self
            .org
            .write(move |tx| decide_in(tx, admin_user_id, id, decision, &origin, now))
            .await?;
        if let Ok(decided) = &outcome {
            let approved = decided.status == Status::Active;
            self.tell(Pace::Single, vec![id], Vec::new(), move |lookup| {
                if approved {
                    lookup.approved(id)
                } else {
                    lookup.rejected(id)
                }
            })
            .await;
        }
        Ok(outcome)
    }

    /// Owner, delegate or an admin may end a pending or running delegation; a request is revoked too.
    pub async fn revoke(&self, actor_user_id: i64, id: i64, origin: Origin) -> Result<Lifecycle> {
        let now = self.app.now();
        let outcome = self
            .org
            .write(move |tx| revoke_in(tx, actor_user_id, id, &origin, now))
            .await?;
        let ended = match outcome {
            Ok(ended) => ended,
            Err(refusal) => return Ok(Err(refusal)),
        };
        self.take_back(vec![id]).await;
        let was_pending = ended.was_pending;
        self.tell(Pace::Single, vec![id], Vec::new(), move |lookup| {
            if was_pending {
                lookup.request_ended(id, actor_user_id)
            } else {
                lookup.revoked(id, actor_user_id)
            }
        })
        .await;
        Ok(Ok(ended.delegation))
    }

    async fn revoke_many(&self, which: Which, by: EndedBy) -> Result<Vec<i64>> {
        let now = self.app.now();
        let ended = {
            let by = by.clone();
            self.org.write(move |tx| revoke_many_in(tx, &which, &by, now)).await?
        };
        let ids: Vec<i64> = ended.iter().map(|e| e.delegation.id).collect();
        self.take_back(ids.clone()).await;
        // A revoke the system makes has no actor, and still has someone to tell: whoever is left.
        let pending: HashSet<i64> = ended
            .iter()
            .filter(|e| e.was_pending)
            .map(|e| e.delegation.id)
            .collect();
        let listed = ids.clone();
        self.tell(Pace::Burst, ids.clone(), Vec::new(), move |lookup| {
            listed
                .iter()
                .for_each(|id| lookup.ended(*id, pending.contains(id), &by));
        })
        .await;
        Ok(ids)
    }

    /// Ends every pending or running delegation in the org, for "Revoke all". No permission check.
    pub async fn revoke_all(&self, admin_user_id: i64, origin: &Origin) -> Result<Vec<i64>> {
        let by = EndedBy::Person {
            user_id: admin_user_id,
            source_ip: origin.source_ip.clone(),
        };
        self.revoke_many(Which::All, by).await
    }

    /// The account is suspended, removed or deleted by its person: every delegation where it is owner or
    /// delegate ends. Whoever shared with it, or used its share, is told, and it is not.
    pub async fn revoke_for_user(&self, ended_by: EndedBy) -> Result<()> {
        let (EndedBy::AccountGone(user_id) | EndedBy::AccountDeletedByItsPerson(user_id)) = ended_by else {
            anyhow::bail!("revoke_for_user needs the account that is going away, got {ended_by:?}");
        };
        self.revoke_many(Which::OfUser(user_id), ended_by).await.map(drop)
    }

    /// The application is being removed; `ended_by` names the admin, or no one for an API call.
    pub async fn revoke_for_application(&self, application_id: i64, ended_by: EndedBy) -> Result<()> {
        self.revoke_many(Which::OfApplication(application_id), ended_by)
            .await
            .map(drop)
    }

    /// The application no longer takes delegated sign-ins (disabled, or closed to delegation): what was
    /// signed in through its shares is taken back, and the shares stay for when it opens again.
    pub async fn sign_out_for_application(&self, application_id: i64) -> Result<()> {
        let ids = self
            .org
            .read(move |db| open_ids(db, &Which::OfApplication(application_id)))
            .await?;
        self.take_back(ids).await;
        Ok(())
    }

    /// Delegation was turned off: every delegated session is taken back, as for a closed application, and
    /// the delegations stay for when it is turned on again.
    pub async fn sign_out_all(&self) -> Result<()> {
        let ids = self.org.read(|db| open_ids(db, &Which::All)).await?;
        self.take_back(ids).await;
        Ok(())
    }

    /// Every user in `user_ids` joined every group in `group_ids`. When one of the groups is protected, a
    /// member can no longer be an owner, so every pending or running delegation of theirs as owner ends; a
    /// delegation where they are the delegate stays. One look at the protected list for the whole change.
    pub async fn revoke_for_group_joins(&self, group_ids: &[i64], user_ids: &[i64]) -> Result<()> {
        if group_ids.is_empty() || user_ids.is_empty() {
            return Ok(());
        }
        let groups = group_ids.to_vec();
        if !self.org.read(move |db| any_protected_group(db, &groups)).await? {
            return Ok(());
        }
        for user_id in user_ids {
            self.revoke_many(Which::OwnedBy(*user_id), EndedBy::System).await?;
        }
        Ok(())
    }

    /// Puts the group on the protected list and ends what its members, now barred as owners, had shared, as
    /// the admin who protected it.
    pub async fn protect_group(&self, group_id: i64, admin_user_id: i64, origin: &Origin) -> Result<()> {
        let now = self.app.now();
        self.org.write(move |tx| protect(tx, group_id, now)).await?;
        let by = EndedBy::Person {
            user_id: admin_user_id,
            source_ip: origin.source_ip.clone(),
        };
        self.revoke_many(Which::WithProtectedOwner, by).await.map(drop)
    }

    /// Flips every delegation whose end has passed to EXPIRED and takes back what it issued; also retries
    /// the cleanup of ended delegations that still have tokens or sessions, so a failed one is not forgotten.
    /// The sign-in gates already refuse an overdue row, so this only has to catch up. Returns the expired ids.
    pub async fn expire_due(&self) -> Result<Vec<i64>> {
        let now = self.app.now();
        // Read first: the write transaction takes the org's writer lock, which most sweeps do not need.
        let due: Vec<Delegation> = self
            .org
            .read(move |db| {
                all(
                    db,
                    &format!("{SELECT} WHERE {OPEN} AND ends_at <= ?1 ORDER BY id"),
                    [now],
                )
            })
            .await?;
        let expired = match due.is_empty() {
            true => Vec::new(),
            false => self.org.write(move |tx| expire_in(tx, &due, now)).await?,
        };
        let mut all_ended = self
            .org
            .read(move |db| ended_with_leftovers(db, now, LEFTOVER_BATCH))
            .await?;
        all_ended.extend(expired.iter().copied());
        self.take_back(all_ended.into_iter().collect()).await;
        Ok(expired)
    }

    /// Expires this org's overdue delegations and marks the org as having work or not; returns how many ended.
    pub async fn sweep_org(&self) -> Result<usize> {
        let expired = self.expire_due().await?;
        if !expired.is_empty() {
            tracing::info!(
                "Delegation expiry ended {} delegations in org {}",
                expired.len(),
                self.org.slug()
            );
        }
        let (tenancy, slug) = (&self.app.tenancy, self.org.slug());
        if self.has_work().await? {
            set_mark(tenancy, slug, true)?;
            return Ok(expired.len());
        }
        // Unmarks first and looks again, so a delegation created between the look and the unmark, which
        // marked the org itself, is not left unmarked.
        set_mark(tenancy, slug, false)?;
        if self.has_work().await? {
            set_mark(tenancy, slug, true)?;
        }
        Ok(expired.len())
    }

    async fn has_work(&self) -> Result<bool> {
        let now = self.app.now();
        self.org.read(move |db| has_work(db, now)).await
    }

    // ---- 5. taking back what a delegated sign-in issued ---------------------------------------------------------

    /// Revoke, expiry, a closed application and "off" do the same cleanup: delete the refresh tokens and unused
    /// codes of each delegation, close its `oidc_sessions` rows and send an OIDC back-channel logout, mark its
    /// `federated_sp_sessions` rows terminated. The delegations are already ended (or closed), so a failure
    /// here is logged and never undoes that; the sweep finds what was left behind.
    async fn take_back(&self, ids: Vec<i64>) {
        if ids.is_empty() {
            return;
        }
        let (now, saml_ids) = (self.app.now(), ids.clone());
        let closed = self
            .org
            .write(move |tx| {
                saml_ids
                    .iter()
                    .try_for_each(|id| terminate_federated_sessions(tx, *id, now).map(drop))
            })
            .await;
        if let Err(error) = closed {
            tracing::error!(
                "Could not close the SAML sessions of delegations {ids:?} in org {}; they are still ended: {error:#}",
                self.org.slug()
            );
        }
        let issuer = match self.app.tenancy.org_url(self.org.slug(), "").await {
            Ok(issuer) => issuer,
            Err(error) => {
                tracing::error!(
                    "Could not take back the OIDC artifacts of delegations {ids:?} in org {}; they are still ended: {error:#}",
                    self.org.slug()
                );
                return;
            }
        };
        let provider = crate::oidc::Provider {
            org: self.org.clone(),
            keys: self.app.tenancy.keys().clone(),
            issuer,
            dev: self.app.cfg.dev,
        };
        let listed = ids.clone();
        let done = provider
            .run(move |provider| {
                provider.delegations_ended(&listed, now);
                Ok(())
            })
            .await;
        if let Err(error) = done {
            tracing::error!(
                "Could not take back the OIDC artifacts of delegations {ids:?} in org {}; they are still ended: {error:#}",
                self.org.slug()
            );
        }
    }

    // ---- 6. mail ------------------------------------------------------------------------------------------------

    /// Builds the mails of one action and queues them. Names, addresses and dates are read here, before the
    /// mail is queued: the caller may be deleting the very account the mail names. Mail is a courtesy: its
    /// failure never fails the action.
    async fn tell(
        &self,
        pace: Pace,
        ids: Vec<i64>,
        also_named: Vec<i64>,
        say: impl FnOnce(&mut Lookup) + Send + 'static,
    ) {
        if ids.is_empty() {
            return;
        }
        let prepared: Result<Vec<QueuedMail>> = async {
            let link = self
                .app
                .tenancy
                .org_url(self.org.slug(), "/profile/delegations")
                .await?;
            self.org
                .read(move |db| {
                    let mut lookup = Lookup::read(db, &ids, &also_named, link)?;
                    say(&mut lookup);
                    Ok(lookup.mails)
                })
                .await
        }
        .await;
        let mails = match prepared {
            Ok(mails) => mails,
            Err(error) => {
                tracing::warn!("Delegation notification failed; the action itself succeeded: {error:#}");
                return;
            }
        };
        let (queue, slug) = (self.app.mail.queue(), self.org.slug());
        // The mails of one bulk end are one task, so ending hundreds never waits for room.
        let dropped: Vec<QueuedMail> = match pace {
            Pace::Burst if queue.submit_all(&self.app, "ended", slug, mails.clone()) => Vec::new(),
            Pace::Burst => mails,
            Pace::Single => mails
                .into_iter()
                .filter(|mail| !queue.submit(&self.app, "single", slug, mail.clone()))
                .collect(),
        };
        for mail in dropped {
            if let Err(error) = mail::log_dropped(&self.app, &self.org, &mail).await {
                tracing::warn!("Delegation mail dropped for lack of room could not be logged: {error:#}");
            }
        }
    }
}

/// A single mail is queued at once; the mails of a burst are queued together.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Pace {
    Single,
    Burst,
}

/// A name or an address goes into a subject line, where a line break would start a new header.
fn clean(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut in_run = false;
    for c in text.chars() {
        if c.is_control() {
            in_run = true;
            continue;
        }
        if std::mem::take(&mut in_run) {
            out.push(' ');
        }
        out.push(c);
    }
    if in_run {
        out.push(' ');
    }
    out.trim().to_string()
}

/// `d MMM yyyy, HH:mm z` in English.
fn mail_time(when: Ts, zone: &str) -> String {
    when.timestamp()
        .to_zoned(zone_of(zone))
        .strftime("%-d %b %Y, %H:%M %Z")
        .to_string()
}

/// What the mails of one action say about the people and applications they name, read in one go, and the
/// mails collected so far. Every mail goes to someone who is still an active user with an address; the mail
/// service holds back unverified ones.
struct Lookup {
    delegations: HashMap<i64, Delegation>,
    apps: HashMap<i64, String>,
    names: HashMap<i64, String>,
    users: HashMap<i64, User>,
    link: String,
    mails: Vec<QueuedMail>,
}

struct Facts<'a> {
    d: &'a Delegation,
    app: &'a str,
    owner: String,
    delegate: String,
}

impl Lookup {
    fn read(db: &Connection, ids: &[i64], also_named: &[i64], link: String) -> Result<Lookup> {
        let delegations: Vec<Delegation> = all(
            db,
            &format!("{SELECT} WHERE id IN (SELECT value FROM json_each(?1))"),
            [id_list(ids)],
        )?;
        let mut user_ids: Vec<i64> = also_named.to_vec();
        let mut apps = HashMap::new();
        for d in &delegations {
            user_ids.extend([d.owner_user_id, d.delegate_user_id]);
            if let std::collections::hash_map::Entry::Vacant(e) = apps.entry(d.application_id) {
                let name = applications::find_by_id(db, d.application_id)?
                    .map_or_else(|| "the application".to_string(), |app| clean(&app.name));
                e.insert(name);
            }
        }
        Ok(Lookup {
            names: display_names(db, &user_ids)?,
            users: accounts::find_by_ids(db, &user_ids)?
                .into_iter()
                .map(|u| (u.id, u))
                .collect(),
            delegations: delegations.into_iter().map(|d| (d.id, d)).collect(),
            apps,
            link,
            mails: Vec::new(),
        })
    }

    fn facts(&self, id: i64) -> Option<Facts<'_>> {
        let d = self.delegations.get(&id)?;
        Some(Facts {
            d,
            app: self
                .apps
                .get(&d.application_id)
                .map_or("the application", String::as_str),
            owner: self.name(d.owner_user_id),
            delegate: self.name(d.delegate_user_id),
        })
    }

    fn name(&self, user_id: i64) -> String {
        clean(self.names.get(&user_id).map_or("Someone", String::as_str))
    }

    /// Someone who can still read it: not suspended, removed or waiting on an invitation.
    fn active_user(&self, user_id: i64) -> Option<&User> {
        self.users.get(&user_id).filter(|user| is_active(Some(user)))
    }

    fn enqueue(&mut self, user_id: i64, mail_type: MailType, title: String, message: String) {
        let Some((_, to)) = self.active_user(user_id).and_then(|user| user.email.clone()) else {
            return;
        };
        self.mails.push(QueuedMail {
            mail_type,
            to,
            params: vec![("title".to_string(), title), ("message".to_string(), message)],
        });
    }

    fn send(&mut self, user_id: i64, title: String, message: String) {
        self.enqueue(user_id, MailType::Delegation, clean(&title), message);
    }

    /// The window in the zone of the person the mail is for.
    fn window(&self, d: &Delegation, recipient: i64) -> String {
        let zone = self.active_user(recipient).map_or("UTC", |user| user.timezone.as_str());
        format!(
            "from {} until {}",
            mail_time(d.starts_at, zone),
            mail_time(d.ends_at, zone)
        )
    }

    fn tell_delegate_it_is_active(&mut self, id: i64) {
        let Some(f) = self.facts(id) else { return };
        let (delegate, app, owner) = (f.d.delegate_user_id, f.app, &f.owner);
        let title = format!("{owner} shared {app} with you");
        let message = format!(
            "{owner} shared their {app} account with you {}.{}\n\nWhen you sign in to {app}, pick their account on the page that opens. See your shared accounts: {}",
            self.window(f.d, delegate),
            reason_line(f.d),
            self.link
        );
        self.send(delegate, title, message);
    }

    fn created(&mut self, id: i64, actor: Actor) {
        let Some(f) = self.facts(id).filter(|f| f.d.status == Status::Active) else {
            return;
        };
        let (owner, by_other_admin) = (
            f.d.owner_user_id,
            actor.is_admin() && actor.user_id() != f.d.owner_user_id,
        );
        let title = format!("An administrator shared your {} account", f.app);
        let message = format!(
            "{} shared your {} account with {} {}.{}\n\nIf this is unexpected, revoke the share: {}",
            self.name(actor.user_id()),
            f.app,
            f.delegate,
            self.window(f.d, owner),
            reason_line(f.d),
            self.link
        );
        self.tell_delegate_it_is_active(id);
        if by_other_admin {
            self.send(owner, title, message);
        }
    }

    fn approved(&mut self, id: i64) {
        self.tell_delegate_it_is_active(id);
        let Some(f) = self.facts(id) else { return };
        let owner = f.d.owner_user_id;
        let title = format!("Your request to share {} was approved", f.app);
        let message = format!(
            "An administrator approved sharing your {} account with {} {}.\n\nSee your shares: {}",
            f.app,
            f.delegate,
            self.window(f.d, owner),
            self.link
        );
        self.send(owner, title, message);
    }

    fn rejected(&mut self, id: i64) {
        let Some(f) = self.facts(id) else { return };
        let owner = f.d.owner_user_id;
        let title = format!("Your request to share {} was rejected", f.app);
        let message = format!(
            "An administrator rejected your request to share your {} account with {}.\n\nSee your shares: {}",
            f.app, f.delegate, self.link
        );
        self.send(owner, title, message);
    }

    /// A running or scheduled share ended by a person: the other side is told; an admin's revoke tells both.
    fn revoked(&mut self, id: i64, by_user_id: i64) {
        let Some(f) = self.facts(id) else { return };
        let (owner_id, delegate_id, app, owner, delegate) =
            (f.d.owner_user_id, f.d.delegate_user_id, f.app, &f.owner, &f.delegate);
        if by_user_id == owner_id {
            let title = format!("{owner} stopped sharing {app} with you");
            let message =
                format!("{owner} ended the share of their {app} account. You can no longer sign in to {app} as them.");
            return self.send(delegate_id, title, message);
        }
        if by_user_id == delegate_id {
            let title = format!("{delegate} stopped using your {app} share");
            let message = format!(
                "{delegate} ended the share of your {app} account, so they can no longer sign in to {app} as you.\n\nSee your shares: {}",
                self.link
            );
            return self.send(owner_id, title, message);
        }
        self.tell_both_ended(id, &EndedBy::System);
    }

    fn tell_both_ended(&mut self, id: i64, by: &EndedBy) {
        let Some(f) = self.facts(id) else { return };
        let (owner_id, delegate_id, app, owner, delegate) =
            (f.d.owner_user_id, f.d.delegate_user_id, f.app, &f.owner, &f.delegate);
        let title = format!("The share of {owner}'s {app} account was ended");
        let account = format!("{owner}'s {app} account with {delegate}");
        let message = match by {
            EndedBy::AccountDeletedByItsPerson(gone) => format!(
                "{} deleted their account, so the share of {account} ended. {delegate} can no longer sign in to {app} as {owner}.",
                if *gone == owner_id { owner } else { delegate }
            ),
            _ => format!(
                "An administrator ended the share of {account}. {delegate} can no longer sign in to {app} as {owner}."
            ),
        };
        let message = format!("{message}\n\nSee your shares: {}", self.link);
        for user_id in [owner_id, delegate_id] {
            if gone_user(by) != Some(user_id) {
                self.send(user_id, title.clone(), message.clone());
            }
        }
    }

    /// A request that was never approved ended by someone. The delegate never heard of it and is not told;
    /// the owner is, unless the owner ended it.
    fn request_ended(&mut self, id: i64, by_user_id: i64) {
        let Some(f) = self.facts(id) else { return };
        let (owner_id, delegate_id, app, delegate) = (f.d.owner_user_id, f.d.delegate_user_id, f.app, &f.delegate);
        if by_user_id == owner_id {
            return;
        }
        if by_user_id == delegate_id {
            let title = format!("{delegate} ended the request to share {app}");
            let message = format!(
                "{delegate} ended the request to share your {app} account with them.\n\nSee your shares: {}",
                self.link
            );
            return self.send(owner_id, title, message);
        }
        self.tell_owner_the_request_ended(id, &EndedBy::System);
    }

    /// Only the owner is told, unless the owner is the one going away.
    fn tell_owner_the_request_ended(&mut self, id: i64, by: &EndedBy) {
        let Some(f) = self.facts(id) else { return };
        let (owner_id, app, owner, delegate) = (f.d.owner_user_id, f.app, &f.owner, &f.delegate);
        if gone_user(by) == Some(owner_id) {
            return;
        }
        let title = format!("The request to share {owner}'s {app} account was ended");
        let account = format!("{owner}'s {app} account with {delegate}");
        let message = match by {
            EndedBy::AccountDeletedByItsPerson(_) => {
                format!("{delegate} deleted their account, so the request to share {account} ended.")
            }
            _ => format!("An administrator ended the request to share {account}."),
        };
        self.send(owner_id, title, format!("{message}\n\nSee your shares: {}", self.link));
    }

    /// Delegations ended together: "Revoke all", a protected group, an account or an application going away.
    /// This is the one place that decides who hears about each of them.
    fn ended(&mut self, id: i64, was_pending: bool, by: &EndedBy) {
        match (by, was_pending) {
            (EndedBy::Person { user_id, .. }, true) => self.request_ended(id, *user_id),
            (EndedBy::Person { user_id, .. }, false) => self.revoked(id, *user_id),
            (_, true) => self.tell_owner_the_request_ended(id, by),
            (_, false) => self.tell_both_ended(id, by),
        }
    }

    /// The delegate just signed in to the application as the owner.
    fn signed_in_as(&mut self, id: i64, source_ip: Option<&str>, now: Ts) {
        let Some(f) = self.facts(id) else { return };
        let owner_id = f.d.owner_user_id;
        let Some(owner) = self.active_user(owner_id) else {
            return;
        };
        let message = format!(
            "{} signed in to {} as you on {} from {}.\n\nIf this is unexpected, revoke the share: {}",
            f.delegate,
            f.app,
            mail_time(now, &owner.timezone),
            clean(source_ip.unwrap_or("an unknown address")),
            self.link
        );
        self.enqueue(
            owner_id,
            MailType::DelegationSignIn,
            "Someone signed in as you".to_string(),
            message,
        );
    }
}

/// The account that is being removed, which is not told.
fn gone_user(by: &EndedBy) -> Option<i64> {
    match by {
        EndedBy::AccountGone(id) | EndedBy::AccountDeletedByItsPerson(id) => Some(*id),
        _ => None,
    }
}

/// The reason typed when the share was made, as its own paragraph; nothing when none was given.
fn reason_line(d: &Delegation) -> String {
    match d.reason.as_deref().map(str::trim).filter(|reason| !reason.is_empty()) {
        Some(reason) => format!("\n\nReason: {reason}"),
        None => String::new(),
    }
}

// ---- 7. the lists of the profile and admin pages ----------------------------------------------------------------

/// `%text%` in lower case, for `fold(column) LIKE ... ESCAPE '!'`: what the user typed is text, never a wildcard.
pub fn like_pattern(text: &str) -> String {
    let escaped = text
        .to_lowercase()
        .replace('!', "!!")
        .replace('%', "!%")
        .replace('_', "!_");
    format!("%{escaped}%")
}

/// A search box's text: trimmed, `None` when nothing is left (which matches everything).
pub fn search_text(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim).filter(|q| !q.is_empty()).map(String::from)
}

/// Whether a user may share their own account right now, and if not, why. The profile page words each case
/// differently. Only the user's own account is ever shared from there, so no admin case.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SharingAbility {
    /// The organization has turned delegation off.
    Disabled,
    /// Only admins create delegations; the user can still use shares made for them.
    AdminsOnly,
    /// The user is in a protected group, whose accounts can never be shared.
    Barred(String),
    /// The user may share; `needs_approval` says a request waits for an admin first.
    Allowed { policy: Policy, needs_approval: bool },
}

pub fn sharing_for(db: &Connection, user_id: i64) -> Result<SharingAbility> {
    let policy = load_policy(db)?;
    Ok(match (policy.mode, protected_group_name_of(db, user_id)?) {
        (Mode::Off, _) => SharingAbility::Disabled,
        (Mode::AdminOnly, _) => SharingAbility::AdminsOnly,
        (_, Some(group)) => SharingAbility::Barred(group),
        (mode, None) => SharingAbility::Allowed {
            policy,
            needs_approval: mode == Mode::UserWithApproval,
        },
    })
}

/// An application as the delegation screens list it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DelegationApp {
    pub id: i64,
    pub name: String,
    pub kind: AppKind,
    pub allows_delegation: bool,
}

fn delegation_apps(db: &Connection, sql: &str, params: impl rusqlite::Params) -> Result<Vec<DelegationApp>> {
    let rows = all::<(i64, String, AppKind, bool)>(db, sql, params)?;
    Ok(rows
        .into_iter()
        .map(|(id, name, kind, allows_delegation)| DelegationApp {
            id,
            name,
            kind,
            allows_delegation,
        })
        .collect())
}

/// The active applications the owner can access ("M" of the share dialog's "N of M"); the dialog offers the
/// ones that allow delegation.
pub fn accessible_apps(db: &Connection, owner_id: i64) -> Result<Vec<DelegationApp>> {
    delegation_apps(
        db,
        "SELECT a.id, a.name, a.type, a.allow_delegation FROM applications a
         WHERE a.status = 'ACTIVE' AND a.type <> 'SCIM'
           AND EXISTS (SELECT 1 FROM application_group_access g JOIN group_memberships m ON m.group_id = g.group_id
                       WHERE g.application_id = a.id AND m.user_id = ?1)
         ORDER BY a.name COLLATE NOCASE, a.id",
        [owner_id],
    )
}

/// Active applications that allow delegation, for the admin dialog: the owner's access is checked on save.
pub fn offered_apps(db: &Connection) -> Result<Vec<DelegationApp>> {
    delegation_apps(
        db,
        "SELECT a.id, a.name, a.type, a.allow_delegation FROM applications a
         WHERE a.status = 'ACTIVE' AND a.allow_delegation = 1 AND a.type <> 'SCIM' ORDER BY a.name COLLATE NOCASE, a.id",
        [],
    )
}

/// A person in a picker. Login and first + last name travel too: the picker filters on the text it shows.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PersonRow {
    pub id: i64,
    pub name: String,
    pub email: Option<String>,
    pub login: String,
    pub first_last: Option<String>,
}

const PERSON: &str = "SELECT u.id, COALESCE(p.full_name, u.login) AS name, u.email_original, u.login, p.first_last
    FROM users u LEFT JOIN user_profiles p ON p.user_id = u.id
    WHERE u.deleted_at IS NULL AND u.suspended_at IS NULL AND u.hashed_password IS NOT NULL";

fn person((id, name, email, login, first_last): (i64, String, Option<String>, String, Option<String>)) -> PersonRow {
    PersonRow {
        id,
        name,
        email,
        login,
        first_last,
    }
}

/// Users who can sign in, other than `self_id` (0 for nobody), whose name, login or email contains the text.
pub fn people(db: &Connection, self_id: i64, typed: &str, limit: i64) -> Result<Vec<PersonRow>> {
    let sql = format!(
        "{PERSON} AND u.id <> ?1
           AND (fold(u.login) LIKE ?2 ESCAPE '!' OR fold(u.email_original) LIKE ?2 ESCAPE '!'
                OR fold(p.full_name) LIKE ?2 ESCAPE '!' OR fold(p.first_last) LIKE ?2 ESCAPE '!')
         ORDER BY name COLLATE NOCASE, u.id LIMIT ?3"
    );
    Ok(all(db, &sql, params![self_id, like_pattern(typed), limit])?
        .into_iter()
        .map(person)
        .collect())
}

/// The person, only if they can sign in: the dialog names a picked person back after a rejected save.
pub fn find_person(db: &Connection, id: i64) -> Result<Option<PersonRow>> {
    Ok(one(db, &format!("{PERSON} AND u.id = ?1"), [id])?.map(person))
}

#[derive(Clone, Debug, PartialEq)]
pub struct SharedByMeRow {
    pub id: i64,
    pub delegate_name: String,
    pub delegate_email: Option<String>,
    pub application_name: String,
    pub starts_at: Ts,
    pub ends_at: Ts,
    pub status: Status,
    pub reason: Option<String>,
}

/// The application's type, launcher URL and IdP-initiated flag say where the "Open" button can go.
#[derive(Clone, Debug, PartialEq)]
pub struct SharedWithMeRow {
    pub id: i64,
    pub owner_name: String,
    pub application_name: String,
    pub application_slug: String,
    pub application_kind: AppKind,
    pub launcher_url: Option<String>,
    pub initiate_login_uri: Option<String>,
    pub allow_idp_initiated: bool,
    pub starts_at: Ts,
    pub ends_at: Ts,
    pub reason: Option<String>,
}

/// Names and the application are `None` once what they point to is gone; `actor_name` also when the system acted.
#[derive(Clone, Debug, PartialEq)]
pub struct ActivityRow {
    pub id: i64,
    pub event_type: EventType,
    pub actor_user_id: Option<i64>,
    pub owner_user_id: Option<i64>,
    pub delegate_user_id: Option<i64>,
    pub detail: Option<String>,
    pub source_ip: Option<String>,
    pub occurred_at: Ts,
    pub application_name: Option<String>,
    pub owner_name: Option<String>,
    pub delegate_name: Option<String>,
    pub actor_name: Option<String>,
}

impl FromRow for ActivityRow {
    fn from_row(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(ActivityRow {
            id: row.get(0)?,
            event_type: row.get(1)?,
            actor_user_id: row.get(2)?,
            owner_user_id: row.get(3)?,
            delegate_user_id: row.get(4)?,
            detail: row.get(5)?,
            source_ip: row.get(6)?,
            occurred_at: row.get(7)?,
            application_name: row.get(8)?,
            owner_name: row.get(9)?,
            delegate_name: row.get(10)?,
            actor_name: row.get(11)?,
        })
    }
}

/// One user's view of a list: ?1 the user, ?2 the search text or NULL, ?3 its LIKE pattern.
#[derive(Clone, Debug, PartialEq)]
pub struct Search {
    pub user_id: i64,
    pub q: Option<String>,
    pub now: Ts,
}

impl Search {
    pub fn of(user_id: i64, raw_query: Option<&str>, now: Ts) -> Search {
        Search {
            user_id,
            q: search_text(raw_query),
            now,
        }
    }

    fn like(&self) -> Option<String> {
        self.q.as_deref().map(like_pattern)
    }
}

/// A page of a list and how many rows the whole list has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Slice {
    pub limit: i64,
    pub offset: i64,
}

const BY_ME_FROM: &str = "FROM delegations d
    JOIN users u ON u.id = d.delegate_user_id
    LEFT JOIN user_profiles p ON p.user_id = u.id
    JOIN applications a ON a.id = d.application_id
    WHERE d.owner_user_id = ?1
      AND (?2 IS NULL OR fold(u.login) LIKE ?3 ESCAPE '!' OR fold(u.email_original) LIKE ?3 ESCAPE '!'
           OR fold(p.full_name) LIKE ?3 ESCAPE '!' OR fold(p.first_last) LIKE ?3 ESCAPE '!' OR fold(a.name) LIKE ?3 ESCAPE '!')";

pub fn count_shared_by_me(db: &Connection, search: &Search) -> Result<i64> {
    value(
        db,
        &format!("SELECT count(*) {BY_ME_FROM}"),
        params![search.user_id, search.q, search.like()],
    )
}

pub fn shared_by_me(db: &Connection, search: &Search, slice: Slice) -> Result<Vec<SharedByMeRow>> {
    let sql = format!(
        "SELECT d.id, COALESCE(p.full_name, u.login), u.email_original, a.name, d.starts_at, d.ends_at, d.status, d.reason
         {BY_ME_FROM} ORDER BY d.inserted_at DESC, d.id DESC LIMIT ?4 OFFSET ?5"
    );
    let rows = all::<(i64, String, Option<String>, String, Ts, Ts, Status, Option<String>)>(
        db,
        &sql,
        params![search.user_id, search.q, search.like(), slice.limit, slice.offset],
    )?;
    Ok(rows
        .into_iter()
        .map(
            |(id, delegate_name, delegate_email, application_name, starts_at, ends_at, status, reason)| SharedByMeRow {
                id,
                delegate_name,
                delegate_email,
                application_name,
                starts_at,
                ends_at,
                status,
                reason,
            },
        )
        .collect())
}

/// Running or scheduled shares only, the ones the user can still use or give up. Shares that cannot be used
/// now (application closed to delegation, owner suspended, no access, protected) are left out, as in the
/// sign-in gate.
const WITH_ME_FROM: &str = "FROM delegations d
    JOIN users u ON u.id = d.owner_user_id
    LEFT JOIN user_profiles p ON p.user_id = u.id
    JOIN applications a ON a.id = d.application_id
    LEFT JOIN saml_configs c ON c.application_id = a.id
    WHERE d.delegate_user_id = ?1 AND d.status = 'ACTIVE' AND d.ends_at > ?4
      AND a.status = 'ACTIVE' AND a.allow_delegation = 1 AND a.type <> 'SCIM'
      AND u.deleted_at IS NULL AND u.suspended_at IS NULL AND u.hashed_password IS NOT NULL
      AND EXISTS (SELECT 1 FROM application_group_access g JOIN group_memberships m ON m.group_id = g.group_id
                  WHERE g.application_id = a.id AND m.user_id = u.id)
      AND NOT EXISTS (SELECT 1 FROM group_memberships pm JOIN delegation_protected_groups pg ON pg.group_id = pm.group_id
                      WHERE pm.user_id = u.id)
      AND (?2 IS NULL OR fold(u.login) LIKE ?3 ESCAPE '!' OR fold(u.email_original) LIKE ?3 ESCAPE '!'
           OR fold(p.full_name) LIKE ?3 ESCAPE '!' OR fold(p.first_last) LIKE ?3 ESCAPE '!' OR fold(a.name) LIKE ?3 ESCAPE '!')";

/// The count on the "Shared with me" tab and in the home page's hint.
pub fn count_shared_with_me(db: &Connection, search: &Search) -> Result<i64> {
    value(
        db,
        &format!("SELECT count(*) {WITH_ME_FROM}"),
        params![search.user_id, search.q, search.like(), search.now],
    )
}

/// Soonest start first, so what can be opened now comes before what is still scheduled.
pub fn shared_with_me(db: &Connection, search: &Search, slice: Slice) -> Result<Vec<SharedWithMeRow>> {
    let sql = format!(
        "SELECT d.id, COALESCE(p.full_name, u.login), a.name, a.slug, a.type, a.launcher_url,
                COALESCE(c.allow_idp_initiated, 0), d.starts_at, d.ends_at, d.reason,
                (SELECT oc.initiate_login_uri FROM oidc_clients oc WHERE oc.application_id = a.id AND a.type = 'OIDC')
         {WITH_ME_FROM} ORDER BY d.starts_at, d.id LIMIT ?5 OFFSET ?6"
    );
    let rows = all::<(
        i64,
        String,
        String,
        String,
        AppKind,
        Option<String>,
        bool,
        Ts,
        Ts,
        Option<String>,
        Option<String>,
    )>(
        db,
        &sql,
        params![
            search.user_id,
            search.q,
            search.like(),
            search.now,
            slice.limit,
            slice.offset
        ],
    )?;
    Ok(rows
        .into_iter()
        .map(|row| SharedWithMeRow {
            id: row.0,
            owner_name: row.1,
            application_name: row.2,
            application_slug: row.3,
            application_kind: row.4,
            launcher_url: row.5,
            initiate_login_uri: row.10,
            allow_idp_initiated: row.6,
            starts_at: row.7,
            ends_at: row.8,
            reason: row.9,
        })
        .collect())
}

/// Pending, scheduled or running shares as owner, for the home page hint.
pub fn count_owned(db: &Connection, user_id: i64, now: Ts) -> Result<i64> {
    value(
        db,
        "SELECT count(*) FROM delegations WHERE owner_user_id = ?1 AND (status = 'PENDING' OR (status = 'ACTIVE' AND ends_at > ?2))",
        params![user_id, now],
    )
}

const EVENT_COLUMNS: &str = "e.occurred_at, a.name, COALESCE(po.full_name, uo.login), COALESCE(pd.full_name, ud.login),
    COALESCE(pa.full_name, ua.login)";
const EVENT_JOINS: &str = "FROM delegation_events e
    LEFT JOIN applications a ON a.id = e.application_id
    LEFT JOIN users uo ON uo.id = e.owner_user_id
    LEFT JOIN user_profiles po ON po.user_id = uo.id
    LEFT JOIN users ud ON ud.id = e.delegate_user_id
    LEFT JOIN user_profiles pd ON pd.user_id = ud.id
    LEFT JOIN users ua ON ua.id = e.actor_user_id
    LEFT JOIN user_profiles pa ON pa.user_id = ua.id";
/// An address is shown, and searched, only on sign-ins and on events the viewer caused. Another person's
/// address on a lifecycle event (an admin revoking, the other party creating) is not the viewer's to see.
const VISIBLE_IP: &str = "CASE WHEN e.event_type = 'SIGNED_IN_AS' OR e.actor_user_id = ?1 THEN e.source_ip END";

fn activity_where() -> String {
    format!(
        "WHERE (e.owner_user_id = ?1 OR e.delegate_user_id = ?1)
           AND (?2 IS NULL OR fold(a.name) LIKE ?3 ESCAPE '!'
                OR fold(uo.login) LIKE ?3 ESCAPE '!' OR fold(po.full_name) LIKE ?3 ESCAPE '!' OR fold(po.first_last) LIKE ?3 ESCAPE '!'
                OR fold(ud.login) LIKE ?3 ESCAPE '!' OR fold(pd.full_name) LIKE ?3 ESCAPE '!' OR fold(pd.first_last) LIKE ?3 ESCAPE '!'
                OR fold({VISIBLE_IP}) LIKE ?3 ESCAPE '!')"
    )
}

pub fn count_activity(db: &Connection, search: &Search) -> Result<i64> {
    value(
        db,
        &format!("SELECT count(*) {EVENT_JOINS} {}", activity_where()),
        params![search.user_id, search.q, search.like()],
    )
}

/// One user's trail, newest first.
pub fn activity(db: &Connection, search: &Search, slice: Slice) -> Result<Vec<ActivityRow>> {
    let sql = format!(
        "SELECT e.id, e.event_type, e.actor_user_id, e.owner_user_id, e.delegate_user_id, e.detail, {VISIBLE_IP}, {EVENT_COLUMNS}
         {EVENT_JOINS} {} ORDER BY e.occurred_at DESC, e.id DESC LIMIT ?4 OFFSET ?5",
        activity_where()
    );
    all(
        db,
        &sql,
        params![search.user_id, search.q, search.like(), slice.limit, slice.offset],
    )
}

/// The org's latest events, for the admin page: every address is the admin's to see.
pub fn recent_events(db: &Connection, limit: i64) -> Result<Vec<ActivityRow>> {
    let sql = format!(
        "SELECT e.id, e.event_type, e.actor_user_id, e.owner_user_id, e.delegate_user_id, e.detail, e.source_ip, {EVENT_COLUMNS}
         {EVENT_JOINS} ORDER BY e.occurred_at DESC, e.id DESC LIMIT ?1"
    );
    all(db, &sql, [limit])
}

/// `created_by_name` is `None` when the creator is not recorded or is gone.
#[derive(Clone, Debug, PartialEq)]
pub struct AdminRow {
    pub id: i64,
    pub owner_user_id: i64,
    pub owner_name: String,
    pub owner_email: Option<String>,
    pub delegate_name: String,
    pub delegate_email: Option<String>,
    pub application_name: String,
    pub starts_at: Ts,
    pub ends_at: Ts,
    pub status: Status,
    pub created_by_user_id: Option<i64>,
    pub created_by_name: Option<String>,
    pub reason: Option<String>,
}

impl FromRow for AdminRow {
    fn from_row(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(AdminRow {
            id: row.get(0)?,
            owner_user_id: row.get(1)?,
            owner_name: row.get(2)?,
            owner_email: row.get(3)?,
            delegate_name: row.get(4)?,
            delegate_email: row.get(5)?,
            application_name: row.get(6)?,
            starts_at: row.get(7)?,
            ends_at: row.get(8)?,
            status: row.get(9)?,
            created_by_user_id: row.get(10)?,
            created_by_name: row.get(11)?,
            reason: row.get(12)?,
        })
    }
}

/// The admin list's filters: `None` matches everything; `now` derives the state of an ACTIVE row.
#[derive(Clone, Debug, PartialEq)]
pub struct AdminSearch {
    pub q: Option<String>,
    pub application_id: Option<i64>,
    pub state: Option<State>,
    pub now: Ts,
}

/// The columns the admin list may be sorted by: the request picks a variant, never SQL text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdminOrder {
    Owner,
    Delegate,
    Application,
    From,
    Until,
    State,
}

impl AdminOrder {
    pub fn parse(key: &str) -> Option<AdminOrder> {
        Some(match key {
            "owner" => AdminOrder::Owner,
            "delegate" => AdminOrder::Delegate,
            "app" => AdminOrder::Application,
            "from" => AdminOrder::From,
            "until" => AdminOrder::Until,
            "status" => AdminOrder::State,
            _ => return None,
        })
    }

    fn column(self) -> &'static str {
        match self {
            AdminOrder::Owner => "owner_name COLLATE NOCASE",
            AdminOrder::Delegate => "delegate_name COLLATE NOCASE",
            AdminOrder::Application => "a.name COLLATE NOCASE",
            AdminOrder::From => "d.starts_at",
            AdminOrder::Until => "d.ends_at",
            AdminOrder::State => ADMIN_STATE,
        }
    }
}

/// Ascending or descending, where Java passes its `SortDir`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Ascending,
    Descending,
}

const ADMIN_ROW: &str =
    "SELECT d.id, d.owner_user_id, COALESCE(po.full_name, uo.login) AS owner_name, uo.email_original,
    COALESCE(pd.full_name, ud.login) AS delegate_name, ud.email_original, a.name, d.starts_at, d.ends_at, d.status,
    d.created_by_user_id, COALESCE(pc.full_name, uc.login), d.reason";
const ADMIN_FROM: &str = "FROM delegations d
    JOIN users uo ON uo.id = d.owner_user_id
    LEFT JOIN user_profiles po ON po.user_id = uo.id
    JOIN users ud ON ud.id = d.delegate_user_id
    LEFT JOIN user_profiles pd ON pd.user_id = ud.id
    JOIN applications a ON a.id = d.application_id
    LEFT JOIN users uc ON uc.id = d.created_by_user_id
    LEFT JOIN user_profiles pc ON pc.user_id = uc.id";
/// The state of a row at ?5, as [`State::of`] derives it.
const ADMIN_STATE: &str = "CASE WHEN d.status = 'ACTIVE' AND d.starts_at > ?5 THEN 'SCHEDULED'
    WHEN d.status = 'ACTIVE' AND d.ends_at <= ?5 THEN 'EXPIRED' ELSE d.status END";

/// ?1 the search text or NULL, ?2 its pattern, ?3 the application or NULL, ?4 the state name or NULL, ?5 now.
fn admin_filter() -> String {
    format!(
        "(?1 IS NULL OR fold(uo.login) LIKE ?2 ESCAPE '!' OR fold(uo.email_original) LIKE ?2 ESCAPE '!'
             OR fold(po.full_name) LIKE ?2 ESCAPE '!' OR fold(po.first_last) LIKE ?2 ESCAPE '!'
             OR fold(ud.login) LIKE ?2 ESCAPE '!' OR fold(ud.email_original) LIKE ?2 ESCAPE '!'
             OR fold(pd.full_name) LIKE ?2 ESCAPE '!' OR fold(pd.first_last) LIKE ?2 ESCAPE '!'
             OR fold(a.name) LIKE ?2 ESCAPE '!')
         AND (?3 IS NULL OR d.application_id = ?3)
         AND (?4 IS NULL OR ?4 = {ADMIN_STATE})"
    )
}

/// Which rows an admin list holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdminList {
    All(AdminOrder, Direction),
    /// Requests waiting for a decision, oldest first.
    Pending,
}

impl AdminList {
    fn scope(self) -> &'static str {
        match self {
            AdminList::All(..) => "",
            AdminList::Pending => "d.status = 'PENDING' AND ",
        }
    }
}

pub fn count_admin_rows(db: &Connection, list: AdminList, search: &AdminSearch) -> Result<i64> {
    let like = search.q.as_deref().map(like_pattern);
    value(
        db,
        &format!("SELECT count(*) {ADMIN_FROM} WHERE {}{}", list.scope(), admin_filter()),
        params![
            search.q,
            like,
            search.application_id,
            search.state.map(State::name),
            search.now
        ],
    )
}

pub fn admin_rows(db: &Connection, list: AdminList, search: &AdminSearch, slice: Slice) -> Result<Vec<AdminRow>> {
    let order = match list {
        AdminList::All(order, Direction::Ascending) => format!("{} ASC, d.id ASC", order.column()),
        AdminList::All(order, Direction::Descending) => {
            format!("{} DESC, d.id ASC", order.column())
        }
        AdminList::Pending => "d.inserted_at, d.id".to_string(),
    };
    let like = search.q.as_deref().map(like_pattern);
    let sql = format!(
        "{ADMIN_ROW} {ADMIN_FROM} WHERE {}{} ORDER BY {order} LIMIT ?6 OFFSET ?7",
        list.scope(),
        admin_filter()
    );
    all(
        db,
        &sql,
        params![
            search.q,
            like,
            search.application_id,
            search.state.map(State::name),
            search.now,
            slice.limit,
            slice.offset
        ],
    )
}

/// Which of the given ids are requests still waiting for a decision.
pub fn pending_among(db: &Connection, ids: &[i64]) -> Result<Vec<i64>> {
    let rows = all::<(i64,)>(
        db,
        "SELECT id FROM delegations WHERE status = 'PENDING' AND id IN (SELECT value FROM json_each(?1)) ORDER BY id",
        [id_list(ids)],
    )?;
    Ok(rows.into_iter().map(|(id,)| id).collect())
}

/// Pending, or running now: what the sidebar counts. Scheduled rows are not open yet.
pub fn count_open(db: &Connection, now: Ts) -> Result<i64> {
    value(
        db,
        &format!("SELECT count(*) FROM delegations WHERE status = 'PENDING' OR ({LIVE})"),
        [now],
    )
}

/// What "Revoke all" would end: every pending or active row, scheduled and unswept ones included.
pub fn count_revocable(db: &Connection) -> Result<i64> {
    value(db, &format!("SELECT count(*) FROM delegations WHERE {OPEN}"), [])
}

const APPS_FROM: &str = "FROM applications a WHERE a.type <> 'SCIM'
    AND (?1 IS NULL OR fold(a.name) LIKE ?2 ESCAPE '!' OR fold(a.type) LIKE ?2 ESCAPE '!')
    AND (?3 IS NULL OR a.allow_delegation = ?3)";

/// `allowed` narrows the list to the applications that allow delegation, or to those that do not.
pub fn count_apps(db: &Connection, q: Option<&str>, allowed: Option<bool>) -> Result<i64> {
    value(
        db,
        &format!("SELECT count(*) {APPS_FROM}"),
        params![q, q.map(like_pattern), allowed],
    )
}

pub fn apps(db: &Connection, q: Option<&str>, allowed: Option<bool>, slice: Slice) -> Result<Vec<DelegationApp>> {
    delegation_apps(
        db,
        &format!(
            "SELECT a.id, a.name, a.type, a.allow_delegation {APPS_FROM} ORDER BY a.name COLLATE NOCASE, a.id LIMIT ?4 OFFSET ?5"
        ),
        params![q, q.map(like_pattern), allowed, slice.limit, slice.offset],
    )
}

/// (applications that allow delegation, applications one can sign in to): "N of M allowed".
pub fn app_counts(db: &Connection) -> Result<(i64, i64)> {
    Ok(one(
        db,
        "SELECT COALESCE(SUM(allow_delegation), 0), count(*) FROM applications WHERE type <> 'SCIM'",
        [],
    )?
    .unwrap_or_default())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupRow {
    pub id: i64,
    pub name: String,
    pub member_count: i64,
}

pub fn protected_groups(db: &Connection) -> Result<Vec<GroupRow>> {
    let rows = all::<(i64, String, i64)>(
        db,
        "SELECT g.id, g.name, (SELECT count(*) FROM group_memberships m WHERE m.group_id = g.id)
         FROM delegation_protected_groups p JOIN groups g ON g.id = p.group_id ORDER BY g.name COLLATE NOCASE, g.id",
        [],
    )?;
    Ok(rows
        .into_iter()
        .map(|(id, name, member_count)| GroupRow { id, name, member_count })
        .collect())
}

/// A group the admin may protect, with how many pending or running shares of its members that would end.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupChoice {
    pub id: i64,
    pub name: String,
    pub member_count: i64,
    pub live_share_count: i64,
}

/// Groups not yet protected whose name contains the text.
pub fn unprotected_groups(db: &Connection, typed: &str, limit: i64) -> Result<Vec<GroupChoice>> {
    let sql = format!(
        "SELECT g.id, g.name, (SELECT count(*) FROM group_memberships m WHERE m.group_id = g.id),
                (SELECT count(*) FROM delegations d WHERE d.{OPEN}
                    AND d.owner_user_id IN (SELECT m.user_id FROM group_memberships m WHERE m.group_id = g.id))
         FROM groups g
         WHERE fold(g.name) LIKE ?1 ESCAPE '!' AND g.id NOT IN (SELECT group_id FROM delegation_protected_groups)
         ORDER BY g.name COLLATE NOCASE, g.id LIMIT ?2"
    );
    let rows = all::<(i64, String, i64, i64)>(db, &sql, params![like_pattern(typed), limit])?;
    Ok(rows
        .into_iter()
        .map(|(id, name, member_count, live_share_count)| GroupChoice {
            id,
            name,
            member_count,
            live_share_count,
        })
        .collect())
}

pub fn group_name(db: &Connection, id: i64) -> Result<Option<String>> {
    scalar(db, "SELECT name FROM groups WHERE id = ?1", [id])
}

// ---- 8. the expiry sweep and its org markers --------------------------------------------------------------------

const MARK_SUFFIX: &str = ".delegations";
/// Orgs whose databases the rebuild opens per tick, on top of the marked ones.
pub const REBUILD_PER_TICK: usize = 20;

fn mark_path(tenancy: &Tenancy, slug: &str) -> Result<PathBuf> {
    if !slugs::is_valid(slug) {
        anyhow::bail!("Invalid slug: {slug}");
    }
    Ok(tenancy.orgs_dir().join(format!("{slug}{MARK_SUFFIX}")))
}

/// Writes or removes the marker file (`<slug>.delegations` next to the org databases) that tells the sweep
/// the org has a delegation that is pending or running, or one that left tokens or sessions behind, so it
/// never has to open every org database every minute to find out.
pub fn set_mark(tenancy: &Tenancy, slug: &str, marked: bool) -> Result<()> {
    let path = mark_path(tenancy, slug)?;
    let done = match marked {
        true => std::fs::write(&path, b""),
        false => match std::fs::remove_file(&path) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error),
            _ => Ok(()),
        },
    };
    done.with_context(|| format!("Failed to update the delegation marker for org {slug}"))
}

/// Marked slugs whose org database actually exists (a stale marker is ignored), sorted.
pub fn marked_slugs(tenancy: &Tenancy) -> Result<Vec<String>> {
    let dir = tenancy.orgs_dir();
    let entries =
        std::fs::read_dir(dir).with_context(|| format!("Failed to list the orgs directory: {}", dir.display()))?;
    let mut marked: Vec<String> = entries
        .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
        .filter_map(|name| name.strip_suffix(MARK_SUFFIX).map(String::from))
        .filter(|slug| slugs::is_valid(slug) && tenancy.exists(slug))
        .collect();
    marked.sort();
    Ok(marked)
}

/// What the sweep remembers between ticks, per data directory: whether its first tick passed, and the orgs
/// still to look at once after the start (`None` until the directory has been listed).
#[derive(Default)]
struct SweepState {
    ticks: u64,
    to_rebuild: Option<VecDeque<String>>,
}

static SWEEPS: Mutex<Vec<(PathBuf, SweepState)>> = Mutex::new(Vec::new());

fn with_sweep_state<T>(tenancy: &Tenancy, work: impl FnOnce(&mut SweepState) -> T) -> T {
    let mut sweeps = SWEEPS.lock().expect("delegation sweep lock");
    let dir = tenancy.orgs_dir();
    let at = match sweeps.iter().position(|(known, _)| known == dir) {
        Some(at) => at,
        None => {
            sweeps.push((dir.to_path_buf(), SweepState::default()));
            sweeps.len() - 1
        }
    };
    work(&mut sweeps[at].1)
}

/// The minute tick of `jobs::LOOPS`. The first tick is skipped, which makes Java's initial delay of 120 s:
/// the rebuild opens org databases, so it waits until the application is up and serving.
pub async fn sweep_tick(app: &AppState) {
    let first = with_sweep_state(&app.tenancy, |state| {
        state.ticks += 1;
        state.ticks == 1
    });
    if !first {
        sweep_all(app).await;
    }
}

/// Ends the delegations whose time ran out in the orgs that can have such work, so their refresh tokens and
/// sessions go with them. Only marked orgs are visited; after a start, every org is also looked at once, a few
/// per tick, to rebuild marks that were lost (a failed marker write is only logged). A per-org failure is
/// logged and skipped.
pub async fn sweep_all(app: &AppState) {
    let mut slugs = marked_slugs(&app.tenancy).unwrap_or_else(|error| {
        tracing::warn!("Delegation expiry sweep could not list the marked orgs: {error:#}");
        Vec::new()
    });
    let rebuild = with_sweep_state(&app.tenancy, |state| {
        let waiting = state
            .to_rebuild
            .get_or_insert_with(|| app.tenancy.list_slugs().unwrap_or_default().into());
        let take = waiting.len().min(REBUILD_PER_TICK);
        waiting.drain(..take).collect::<Vec<String>>()
    });
    for slug in rebuild {
        if !slugs.contains(&slug) {
            slugs.push(slug);
        }
    }
    for slug in slugs {
        if let Err(error) = sweep_org(app, &slug).await {
            tracing::warn!("Delegation expiry sweep failed for org {slug}: {error:#}");
        }
    }
}

/// One org's sweep under its shared swap guard, so an import never swaps the file under it.
pub async fn sweep_org(app: &AppState, slug: &str) -> Result<usize> {
    let Some(org) = app.tenancy.enter(slug).await? else {
        return Ok(0);
    };
    Delegations::of(app, &org).sweep_org().await
}

/// Keeps an org's mark in step with its live database after an import swapped it in (Java
/// backup/DelegationSweep): marked when the database has delegation work, unmarked when it has none. It never
/// fails the import: when the database cannot be asked, the org is marked as if it had work, and the sweep
/// looks for itself.
pub async fn follow_mark(app: &AppState, org: &Arc<Org>) {
    let now = app.now();
    let work = org.read(move |db| has_work(db, now)).await.unwrap_or_else(|error| {
        tracing::warn!(
            "Could not ask org {} whether it has delegation work, assuming it has: {error:#}",
            org.slug()
        );
        true
    });
    if let Err(error) = set_mark(&app.tenancy, org.slug(), work) {
        tracing::warn!(
            "Could not update the delegation mark of org {}; the next restart looks at it again: {error:#}",
            org.slug()
        );
    }
}

// ---- 9. entry points of other cores -----------------------------------------------------------------------------

/// The service behind a `domain::hooks::delegation_*` call. An org no running application owns (a unit test
/// of another layer) has nobody to mail and no provider to sign out with; its delegations are still ended.
pub async fn service_for_hook(org: &Arc<Org>) -> Result<Delegations> {
    Delegations::for_org(org).await.with_context(|| {
        format!(
            "no running application owns org {}; its delegations were not ended",
            org.slug()
        )
    })
}

/// Whether anything in the org could be affected by a hook: lets the hooks of an org without delegations
/// return before they look for the running application.
pub async fn has_open(org: &Arc<Org>) -> Result<bool> {
    org.read(|db| {
        value(
            db,
            &format!("SELECT EXISTS(SELECT 1 FROM delegations WHERE {OPEN})"),
            [],
        )
    })
    .await
}

#[cfg(test)]
#[path = "delegation_tests.rs"]
mod tests;

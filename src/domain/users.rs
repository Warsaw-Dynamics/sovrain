//! Accounts as an administrator handles them: the users list and its filter, one user's detail, invitations,
//! administrator reset links, memberships of one user, suspend / restore / remove with the last-owner
//! protection, and what deleting an account means for the organization. Java org/accounts: UsersAdminService,
//! UsersDao (listing), UserListFilter, UserQueries, DeletionClassifier, AccountDeletionService,
//! shared/PageRequest, shared/UserDeletionLog.
//!
//! Mail is the caller's: a function that owes one returns the token to send.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rusqlite::{Connection, Row, Transaction, named_params, params};

use super::accounts::{self, RequestMeta, SecurityEventType, TokenContext, User, UserStatus};
use super::attributes::{self, Profile, blank_to_none};
use super::groups::{self, BuiltinKind, Group, MemberRole};
use super::hooks::{self, EndedBy};
use super::{Refusal, id_list, sessions};
use crate::crypto;
use crate::privacy::erasure::{erase_user, forget_login_in_node};
use crate::rules;
use crate::tenancy::{FromRow, Org, Tenancy, Ts, all, exec, insert, one, value};

// ---- the list ---------------------------------------------------------------------------------------------------

/// The users-list filter. `q` is trimmed text or none; `status` is `active`, `invited`, `suspended` or none.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct UserListFilter {
    pub q: Option<String>,
    pub status: Option<&'static str>,
}

impl UserListFilter {
    pub fn parse(q: Option<&str>, status: Option<&str>) -> UserListFilter {
        let status = status
            .map(|s| s.trim().to_lowercase())
            .and_then(|s| ["active", "invited", "suspended"].into_iter().find(|known| *known == s));
        UserListFilter {
            q: q.map(str::trim).filter(|q| !q.is_empty()).map(str::to_string),
            status,
        }
    }

    /// `%q%` in lower case, for `fold(column) LIKE`.
    pub fn q_like(&self) -> Option<String> {
        self.q.as_ref().map(|q| format!("%{}%", q.to_lowercase()))
    }
}

/// The WHERE clause of every people list, over `users u LEFT JOIN user_profiles p`. Binds `:q`, `:q_like`
/// and `:status`. The LIKE wildcards of `q` are not escaped, as in Java.
pub(crate) const LIST_FILTER: &str = "u.deleted_at IS NULL
      AND (:q IS NULL
           OR fold(u.login) LIKE :q_like
           OR fold(u.email_original) LIKE :q_like
           OR fold(p.full_name) LIKE :q_like OR fold(p.first_last) LIKE :q_like)
      AND (
          :status IS NULL
          OR (:status = 'active'    AND u.suspended_at IS NULL     AND u.hashed_password IS NOT NULL)
          OR (:status = 'invited'   AND u.suspended_at IS NULL     AND u.hashed_password IS NULL)
          OR (:status = 'suspended' AND u.suspended_at IS NOT NULL)
      )";

const LIST_SELECT: &str = concat!("SELECT u.id, u.login, u.email_original, p.full_name,
           (u.hashed_password IS NOT NULL), u.suspended_at, u.invited_at,
           EXISTS(SELECT 1 FROM group_memberships gm JOIN groups g ON g.id = gm.group_id
                  WHERE gm.user_id = u.id AND g.builtin_kind = 'OWNERS'),
           EXISTS(SELECT 1 FROM group_memberships gm JOIN groups g ON g.id = gm.group_id
                  WHERE gm.user_id = u.id AND g.builtin_kind = 'ADMINS'),
           u.inserted_at, p.first_last, u.external_id,
           ", crate::domain::avatars::path_sql!(), "
    FROM users u
    LEFT JOIN user_profiles p ON p.user_id = u.id
    LEFT JOIN user_photos ph ON ph.user_id = u.id");

/// A row of the users list (and, with `external_id`, of the API listing).
#[derive(Clone, Debug, PartialEq)]
pub struct OrgUserRow {
    pub id: i64,
    pub login: String,
    pub email_original: Option<String>,
    /// `user_profiles.full_name`: the display name, or first + last name.
    pub display_name: Option<String>,
    pub has_password: bool,
    pub suspended_at: Option<Ts>,
    pub invited_at: Option<Ts>,
    pub owner: bool,
    pub admin: bool,
    pub inserted_at: Ts,
    pub first_last: Option<String>,
    pub external_id: String,
    pub avatar_path: String,
}

impl OrgUserRow {
    pub fn status(&self) -> UserStatus {
        UserStatus::of(self.has_password, self.suspended_at)
    }

    pub fn role(&self) -> MemberRole {
        match (self.suspended_at.is_some(), self.owner, self.admin) {
            (true, _, _) => MemberRole::Suspended,
            (_, true, _) => MemberRole::Owner,
            (_, _, true) => MemberRole::Admin,
            _ => MemberRole::Member,
        }
    }

    /// The email, or the login for users who have none.
    pub fn email(&self) -> &str {
        self.email_original.as_deref().unwrap_or(&self.login)
    }

    /// Combined role/status label for list rows: "Owner", "Admin", "Member", "Invited", "Suspended".
    pub fn role_label(&self) -> &'static str {
        match (self.status(), self.role()) {
            (UserStatus::Invited, _) => "Invited",
            (UserStatus::Suspended, _) | (_, MemberRole::Suspended) => "Suspended",
            (_, MemberRole::Owner) => "Owner",
            (_, MemberRole::Admin) => "Admin",
            (_, MemberRole::Member) => "Member",
        }
    }
}

impl FromRow for OrgUserRow {
    fn from_row(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(OrgUserRow {
            id: row.get(0)?,
            login: row.get(1)?,
            email_original: row.get(2)?,
            display_name: row.get(3)?,
            has_password: row.get(4)?,
            suspended_at: row.get(5)?,
            invited_at: row.get(6)?,
            owner: row.get(7)?,
            admin: row.get(8)?,
            inserted_at: row.get(9)?,
            first_last: row.get(10)?,
            external_id: row.get(11)?,
            avatar_path: row.get(12)?,
        })
    }
}

/// Whitelisted sort keys of the users list. Status is absent on purpose: it is derived, not a column.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UserSort {
    Email,
    Name,
    Created,
}

impl UserSort {
    /// Refused for any other key: `unknown sort key: x`.
    pub fn parse(key: &str) -> Result<UserSort, Refusal> {
        match key {
            "email" => Ok(UserSort::Email),
            "name" => Ok(UserSort::Name),
            "created" => Ok(UserSort::Created),
            other => Err(Refusal::Rejected(format!("unknown sort key: {other}"))),
        }
    }

    fn column(self) -> &'static str {
        match self {
            UserSort::Email => "u.login",
            UserSort::Name => "p.full_name",
            UserSort::Created => "u.inserted_at",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Ascending,
    Descending,
}

/// One page of an offset-paged list.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Slice {
    pub limit: i64,
    pub offset: i64,
}

/// A page of the admin users list, ties broken by id.
pub fn list(
    db: &Connection,
    filter: &UserListFilter,
    order: (UserSort, Direction),
    slice: Slice,
) -> Result<Vec<OrgUserRow>> {
    let direction = if order.1 == Direction::Ascending { "ASC" } else { "DESC" };
    let sql = format!(
        "{LIST_SELECT} WHERE {LIST_FILTER} ORDER BY {} {direction}, u.id ASC LIMIT :limit OFFSET :offset",
        order.0.column()
    );
    all(
        db,
        &sql,
        named_params! { ":q": filter.q, ":q_like": filter.q_like(), ":status": filter.status,
        ":limit": slice.limit, ":offset": slice.offset },
    )
}

/// Every matching user, by id.
pub fn list_all(db: &Connection, filter: &UserListFilter) -> Result<Vec<OrgUserRow>> {
    all(
        db,
        &format!("{LIST_SELECT} WHERE {LIST_FILTER} ORDER BY u.id"),
        named_params! { ":q": filter.q, ":q_like": filter.q_like(), ":status": filter.status },
    )
}

pub fn count(db: &Connection, filter: &UserListFilter) -> Result<i64> {
    value(
        db,
        &format!("SELECT count(*) FROM users u LEFT JOIN user_profiles p ON p.user_id = u.id WHERE {LIST_FILTER}"),
        named_params! { ":q": filter.q, ":q_like": filter.q_like(), ":status": filter.status },
    )
}

pub fn find_list_row(db: &Connection, user_id: i64) -> Result<Option<OrgUserRow>> {
    one(
        db,
        &format!("{LIST_SELECT} WHERE u.id = ?1 AND u.deleted_at IS NULL"),
        [user_id],
    )
}

/// Tallies for a list header, independent of the active filter.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct UserStatusCounts {
    pub total: i64,
    pub active: i64,
    pub invited: i64,
    pub suspended: i64,
}

impl FromRow for UserStatusCounts {
    fn from_row(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(UserStatusCounts {
            total: row.get(0)?,
            active: row.get(1)?,
            invited: row.get(2)?,
            suspended: row.get(3)?,
        })
    }
}

pub(crate) const STATUS_COUNTS: &str = "SELECT count(*),
       COALESCE(SUM(CASE WHEN u.suspended_at IS NULL AND u.hashed_password IS NOT NULL THEN 1 ELSE 0 END), 0),
       COALESCE(SUM(CASE WHEN u.suspended_at IS NULL AND u.hashed_password IS NULL     THEN 1 ELSE 0 END), 0),
       COALESCE(SUM(CASE WHEN u.suspended_at IS NOT NULL                                THEN 1 ELSE 0 END), 0)";

pub fn status_counts(db: &Connection) -> Result<UserStatusCounts> {
    Ok(one(
        db,
        &format!("{STATUS_COUNTS} FROM users u WHERE u.deleted_at IS NULL"),
        [],
    )?
    .unwrap_or_default())
}

pub const DEFAULT_PAGE_LIMIT: i64 = 50;
pub const MAX_PAGE_LIMIT: i64 = 200;
const CURSOR_PREFIX: &str = "after:";

/// One page of a keyset-paged API list: at most `limit` rows after the row the cursor names.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PageRequest {
    pub limit: i64,
    /// 0 for the first page.
    pub after_id: i64,
}

impl PageRequest {
    /// From the query parameters; both may be absent. Refused for a limit outside 1..=200 or a cursor that
    /// was not handed out by [`cursor_after`].
    pub fn of(limit: Option<i64>, cursor: Option<&str>) -> Result<PageRequest, Refusal> {
        let limit = limit.unwrap_or(DEFAULT_PAGE_LIMIT);
        if !(1..=MAX_PAGE_LIMIT).contains(&limit) {
            return Err(Refusal::Rejected(format!(
                "limit must be between 1 and {MAX_PAGE_LIMIT}, got {limit}"
            )));
        }
        let Some(cursor) = cursor.filter(|cursor| !cursor.trim().is_empty()) else {
            return Ok(PageRequest { limit, after_id: 0 });
        };
        let after_id = URL_SAFE_NO_PAD
            .decode(cursor.trim_end_matches('='))
            .ok()
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .and_then(|text| text.strip_prefix(CURSOR_PREFIX)?.parse().ok());
        after_id
            .map(|after_id| PageRequest { limit, after_id })
            .ok_or_else(|| Refusal::Rejected(format!("Invalid cursor: '{cursor}'; pass back next_cursor unchanged")))
    }
}

pub fn cursor_after(id: i64) -> String {
    URL_SAFE_NO_PAD.encode(format!("{CURSOR_PREFIX}{id}"))
}

/// Keyset paging for the API, stable while rows are added: the rows and the next cursor, `None` on the last
/// page.
pub fn list_page(
    db: &Connection,
    filter: &UserListFilter,
    page: PageRequest,
) -> Result<(Vec<OrgUserRow>, Option<String>)> {
    let sql = format!("{LIST_SELECT} WHERE u.id > :after AND {LIST_FILTER} ORDER BY u.id LIMIT :limit");
    let mut rows: Vec<OrgUserRow> = all(
        db,
        &sql,
        named_params! { ":q": filter.q, ":q_like": filter.q_like(), ":status": filter.status,
        ":after": page.after_id, ":limit": page.limit + 1 },
    )?;
    if rows.len() as i64 <= page.limit {
        return Ok((rows, None));
    }
    rows.truncate(page.limit as usize);
    let next = rows.last().map(|row| cursor_after(row.id));
    Ok((rows, next))
}

// ---- one user ---------------------------------------------------------------------------------------------------

fn not_found(what: impl std::fmt::Display) -> anyhow::Error {
    Refusal::NotFound(format!("Unknown user: {what}")).into()
}

fn not_allowed(message: String) -> anyhow::Error {
    Refusal::NotAllowed(message).into()
}

/// The live account, or `Refusal::NotFound("Unknown user: id=7")` for an unknown or removed one.
pub fn get_user(db: &Connection, user_id: i64) -> Result<User> {
    accounts::find_user(db, user_id)?
        .filter(|user| user.deleted_at.is_none())
        .ok_or_else(|| not_found(format!("id={user_id}")))
}

#[derive(Clone, Debug, PartialEq)]
pub struct UserDetail {
    pub user: User,
    pub status: UserStatus,
    pub profile: Option<Profile>,
    pub attributes: Vec<(String, Option<String>)>,
    pub all_groups: Vec<Group>,
    pub member_of: HashSet<i64>,
}

pub fn get(db: &Connection, user_id: i64) -> Result<UserDetail> {
    let user = get_user(db, user_id)?;
    Ok(UserDetail {
        status: user.status(),
        profile: attributes::profile_of(db, user_id)?,
        attributes: attributes::custom_values_of(db, user_id)?,
        all_groups: groups::find_all(db)?,
        member_of: groups::group_ids_of(db, user_id)?.into_iter().collect(),
        user,
    })
}

pub fn get_by_external_id(db: &Connection, external_id: &str) -> Result<UserDetail> {
    let user = accounts::find_by_external_id(db, external_id)?
        .filter(|user| user.deleted_at.is_none())
        .ok_or_else(|| not_found(format!("external id '{external_id}'")))?;
    get(db, user.id)
}

// ---- invitations ------------------------------------------------------------------------------------------------

/// A new invited account and the plaintext invitation token: mailed for an email invite (template
/// ORG_INVITE), shown once to the admin for a login-only one. Never stored in this form.
#[derive(Clone, Debug, PartialEq)]
pub struct Invited {
    pub user_id: i64,
    pub invite_token: String,
}

fn start_invited(
    tx: &Transaction<'_>,
    user_id: i64,
    name: Option<&str>,
    sent_to: Option<&str>,
    now: Ts,
) -> Result<Invited> {
    exec(
        tx,
        "INSERT INTO user_profiles (user_id, display_name, first_name, last_name, inserted_at, updated_at)
         VALUES (?1, ?2, NULL, NULL, ?3, ?3)",
        params![user_id, blank_to_none(name), now],
    )?;
    for group in groups::find_default_groups(tx)? {
        groups::insert_membership(tx, group.id, user_id, now)?;
    }
    let invite_token = accounts::issue_token(tx, user_id, TokenContext::Invite.name(), sent_to, now)?;
    Ok(Invited { user_id, invite_token })
}

/// Invites by email (already validated): the login is the address as typed, a non-blank `name` becomes the
/// display name, and the account joins the default groups. `Refusal::Conflict` when a live account has the
/// address.
pub fn invite(tx: &Transaction<'_>, email: &str, name: Option<&str>, now: Ts) -> Result<Invited> {
    let canonical = email.to_lowercase();
    if accounts::find_by_email_canonical(tx, &canonical)?.is_some() {
        return Err(Refusal::Conflict(format!("User already exists with email: {email}")).into());
    }
    let user_id = insert(
        tx,
        "INSERT INTO users (login, external_id, email_canonical, email_original, hashed_password, invited_at,
         timezone, locale, inserted_at, updated_at) VALUES (?1, ?2, ?3, ?1, NULL, ?4, 'UTC', 'en', ?4, ?4)",
        params![email, crypto::global_id(), canonical, now],
    )?;
    start_invited(tx, user_id, name, Some(email), now)
}

/// Creates a login-only invite, whose link the admin hands over. `Refusal::Conflict` when the login exists.
pub fn create_with_login(tx: &Transaction<'_>, login: &str, name: Option<&str>, now: Ts) -> Result<Invited> {
    if accounts::find_by_login(tx, login)?.is_some() {
        return Err(Refusal::Conflict(format!("User already exists with login: {login}")).into());
    }
    let user_id = insert(
        tx,
        "INSERT INTO users (login, external_id, hashed_password, invited_at, timezone, locale, inserted_at, updated_at)
         VALUES (?1, ?2, NULL, ?3, 'UTC', 'en', ?3, ?3)",
        params![login, crypto::global_id(), now],
    )?;
    start_invited(tx, user_id, name, None, now)
}

fn pending_invite(db: &Connection, user_id: i64) -> Result<User> {
    let user = get_user(db, user_id)?;
    if user.status() == UserStatus::Invited {
        return Ok(user);
    }
    Err(not_allowed(format!(
        "Only invited users can be sent an invite; {} is {}.",
        user.login,
        user.status().name()
    )))
}

pub const INVITE_MAIL_LIMIT_REACHED: &str = "Invitation email limit reached. Try again in an hour.";

/// A fresh invitation link to mail to `email`. Earlier links keep working until the caller, once the relay
/// accepted the mail, calls [`keep_only_invite`].
#[derive(Clone, Debug, PartialEq)]
pub struct ReissuedInvite {
    pub user_id: i64,
    pub email: String,
    pub invite_token: String,
}

/// Issues a new invitation link for an emailed invite. `reserve_mail` is the caller's mail budget, charged
/// one mail only once the user turns out to be resendable; `Refusal::Rejected(INVITE_MAIL_LIMIT_REACHED)`
/// when it refuses. `NotFound` for an unknown or removed user, `NotAllowed` when the user is not invited or
/// has no email.
pub fn resend_invite(
    tx: &Transaction<'_>,
    user_id: i64,
    reserve_mail: &mut dyn FnMut(usize) -> bool,
    now: Ts,
) -> Result<ReissuedInvite> {
    let user = pending_invite(tx, user_id)?;
    let Some((_, email)) = user.email else {
        return Err(not_allowed(format!(
            "{} has no email address; create a new invite link instead.",
            user.login
        )));
    };
    if !reserve_mail(1) {
        return Err(Refusal::rejected(INVITE_MAIL_LIMIT_REACHED).into());
    }
    let invite_token = accounts::issue_token(tx, user_id, TokenContext::Invite.name(), Some(&email), now)?;
    Ok(ReissuedInvite {
        user_id,
        email,
        invite_token,
    })
}

/// After the mail with `invite_token` was accepted by the relay: every other invitation link of the user
/// stops working.
pub fn keep_only_invite(db: &Connection, user_id: i64, invite_token: &str) -> Result<()> {
    exec(
        db,
        "DELETE FROM user_tokens WHERE user_id = ?1 AND context = 'INVITE' AND token <> ?2",
        params![user_id, crypto::token_hash(invite_token)],
    )?;
    Ok(())
}

/// A new link for a login-only invite, replacing the earlier ones; no mail. `NotAllowed` when the user is
/// not invited or has an email.
pub fn reissue_invite_link(tx: &Transaction<'_>, user_id: i64, now: Ts) -> Result<String> {
    let user = pending_invite(tx, user_id)?;
    if user.email.is_some() {
        return Err(not_allowed(format!(
            "{} has an email address; use Resend invite instead.",
            user.login
        )));
    }
    accounts::delete_tokens_of(tx, user_id, TokenContext::Invite)?;
    accounts::issue_token(tx, user_id, TokenContext::Invite.name(), None, now)
}

/// (user id, address) of invited users an invitation can be mailed to: no password, not suspended, an email.
pub fn pending_email_invites(db: &Connection) -> Result<Vec<(i64, String)>> {
    all(
        db,
        "SELECT id, email_original FROM users WHERE deleted_at IS NULL AND suspended_at IS NULL
         AND hashed_password IS NULL AND email_canonical IS NOT NULL ORDER BY id",
        [],
    )
}

// ---- administrator reset links ----------------------------------------------------------------------------------

/// Longer than a mailed self-service link: the administrator may hand it over in chat or in person.
pub const ADMIN_RESET_LINK_TTL: Duration = Duration::from_secs(24 * 3600);
/// Every row an administrator's link leaves in `user_tokens`; a new link replaces them all.
pub const ADMIN_RESET_CONTEXTS: [TokenContext; 3] = [
    TokenContext::AdminReset,
    TokenContext::AdminResetTwoStep,
    TokenContext::AdminResetProven,
];

/// What an administrator's reset link lets the user replace.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdminResetScope {
    Password,
    PasswordAndTwoStep,
}

impl AdminResetScope {
    pub fn token_context(self) -> TokenContext {
        match self {
            AdminResetScope::Password => TokenContext::AdminReset,
            AdminResetScope::PasswordAndTwoStep => TokenContext::AdminResetTwoStep,
        }
    }

    /// How the security events trail names it.
    pub fn label(self) -> &'static str {
        match self {
            AdminResetScope::Password => "password",
            AdminResetScope::PasswordAndTwoStep => "password and two-step sign-in",
        }
    }

    /// Appended to the mail after a blank line, or empty when the link only changes the password.
    pub fn mail_note(self) -> &'static str {
        match self {
            AdminResetScope::Password => "",
            AdminResetScope::PasswordAndTwoStep => {
                "\n\nThis also removes your authenticators, passkeys, security keys and backup codes; you will set up two-step sign-in again."
            }
        }
    }
}

/// An administrator asking for a reset link for `user_id`; the admin is who asked, for the trail.
pub struct AdminResetRequest<'a> {
    pub user_id: i64,
    pub scope: AdminResetScope,
    pub admin_id: i64,
    pub admin_login: &'a str,
    pub meta: &'a RequestMeta,
}

/// How the link reaches the user.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResetDelivery {
    /// The administrator hands it over.
    HandedOver,
    /// Mailed to the verified address (template ADMIN_PASSWORD_RESET), which the account must have.
    Mailed,
}

/// The facts the reset rules read about the administrator and the target.
struct ResetFacts {
    is_self: bool,
    target_is_admin: bool,
    actor_is_owner: bool,
}

impl ResetFacts {
    fn read(db: &Connection, admin_id: i64, user_id: i64) -> Result<ResetFacts> {
        Ok(ResetFacts {
            is_self: admin_id == user_id,
            target_is_admin: groups::is_admin(db, user_id)?,
            actor_is_owner: groups::is_owner(db, admin_id)?,
        })
    }
}

rules! {
    /// A link signs whoever holds it in as the user, so it may not be used on yourself (use your profile,
    /// which asks for your password) and only an owner may use it on an owner or another administrator.
    fn password_reset(f: &ResetFacts) -> Result<(), &'static str> {
        not_yourself: !f.is_self => "Use your own profile to change your password.",
        owner_for_admins: !f.target_is_admin || f.actor_is_owner
            => "Only an owner can reset another administrator's sign-in.",
    }
}

rules! {
    /// As `password_reset`, for taking away the user's second factors.
    fn two_step_reset(f: &ResetFacts) -> Result<(), &'static str> {
        not_yourself: !f.is_self => "Use your own profile to change your two-step sign-in.",
        owner_for_admins: !f.target_is_admin || f.actor_is_owner
            => "Only an owner can reset another administrator's sign-in.",
    }
}

/// Why this administrator may not issue a reset link for this user; `None` when they may.
pub fn reset_refusal(db: &Connection, admin_id: i64, user_id: i64) -> Result<Option<&'static str>> {
    Ok(password_reset(&ResetFacts::read(db, admin_id, user_id)?).err())
}

/// Why this administrator may not take away this user's second factors; `None` when they may.
pub fn two_step_refusal(db: &Connection, admin_id: i64, user_id: i64) -> Result<Option<&'static str>> {
    Ok(two_step_reset(&ResetFacts::read(db, admin_id, user_id)?).err())
}

/// `action` completes "Only active users can …" in the refusal.
fn active_user(db: &Connection, user_id: i64, action: &str) -> Result<User> {
    let user = get_user(db, user_id)?;
    if user.status() == UserStatus::Active {
        return Ok(user);
    }
    Err(not_allowed(format!(
        "Only active users can {action}; {} is {}.",
        user.login,
        user.status().name()
    )))
}

/// The account whose second factors this administrator is about to take away: active, and
/// [`two_step_refusal`] has nothing against it.
pub fn two_step_target(db: &Connection, admin_id: i64, user_id: i64) -> Result<User> {
    let user = active_user(db, user_id, "have two-step sign-in changed")?;
    match two_step_refusal(db, admin_id, user_id)? {
        Some(reason) => Err(not_allowed(reason.to_string())),
        None => Ok(user),
    }
}

/// Issues an administrator's reset link, replacing the administrator links the user had (self-service links
/// stay), and writes the trail entry. Returns the account and the plaintext token; the link is checked
/// again when it is used. `NotAllowed` when the user is not active, the administrator may not
/// ([`reset_refusal`]), the scope resets two-step sign-in the account does not have, or the link is to be
/// mailed and the account has no verified email.
pub fn issue_reset_link(
    tx: &Transaction<'_>,
    request: &AdminResetRequest<'_>,
    delivery: ResetDelivery,
    now: Ts,
) -> Result<(User, String)> {
    let user = active_user(tx, request.user_id, "get a reset link")?;
    if let Some(reason) = reset_refusal(tx, request.admin_id, user.id)? {
        return Err(not_allowed(reason.to_string()));
    }
    if request.scope == AdminResetScope::PasswordAndTwoStep && !crate::mfa::requires_second_factor(tx, user.id)? {
        return Err(not_allowed(format!("{} has no two-step sign-in to reset.", user.login)));
    }
    let sent_to = match delivery {
        ResetDelivery::HandedOver => None,
        ResetDelivery::Mailed if user.has_verified_email() => user.email.as_ref().map(|(_, original)| original.clone()),
        ResetDelivery::Mailed => {
            return Err(not_allowed(format!(
                "{} has no verified email; generate a link and hand it over instead.",
                user.login
            )));
        }
    };
    for context in ADMIN_RESET_CONTEXTS {
        accounts::delete_tokens_of(tx, user.id, context)?;
    }
    let event = accounts::NewSecurityEvent {
        user_id: user.id,
        subject: &user.login,
        event_type: SecurityEventType::AdminResetLinkIssued,
        detail: Some(&format!("{}, by {}", request.scope.label(), request.admin_login)),
        meta: request.meta,
    };
    accounts::record_security_event(tx, &event, now)?;
    let token = accounts::issue_token(
        tx,
        user.id,
        request.scope.token_context().name(),
        sent_to.as_deref(),
        now,
    )?;
    Ok((user, token))
}

// ---- memberships, suspension, removal ---------------------------------------------------------------------------

/// Whether taking `user_id` out of Owners (or out of action) would leave the organization without an active
/// owner: they are an owner and no other owner is active.
fn is_last_active_owner(db: &Connection, user_id: i64) -> Result<bool> {
    let Some(owners) = groups::find_by_kind(db, BuiltinKind::Owners)? else {
        return Ok(false);
    };
    let members = groups::members_of(db, owners.id)?;
    let is_owner = members.iter().any(|m| m.user_id == user_id);
    let another_active = members.iter().any(|m| m.user_id != user_id && !m.suspended);
    Ok(is_owner && !another_active)
}

/// Set `user_id`'s groups to exactly `group_ids`, as `actor_id`.
pub struct MembershipChange {
    pub actor_id: i64,
    pub user_id: i64,
    pub group_ids: HashSet<i64>,
}

/// Applies the change in the caller's transaction and answers the groups the user joined. The All group is
/// always kept; nobody strips their own Admins or Owners membership (another admin must: the role groups an
/// actor holds are silently kept); the last active owner cannot be taken out of Owners; whoever is left
/// without admin access loses their API grants.
pub fn set_memberships_in(tx: &Transaction<'_>, change: &MembershipChange, now: Ts) -> Result<Vec<i64>> {
    let user_id = change.user_id;
    let current: HashSet<i64> = groups::group_ids_of(tx, user_id)?.into_iter().collect();
    let mut desired = change.group_ids.clone();
    desired.extend(groups::find_by_kind(tx, BuiltinKind::All)?.map(|all| all.id));
    let owners = groups::find_by_kind(tx, BuiltinKind::Owners)?.map(|group| group.id);
    let admins = groups::find_by_kind(tx, BuiltinKind::Admins)?.map(|group| group.id);
    if change.actor_id == user_id {
        desired.extend([admins, owners].into_iter().flatten().filter(|id| current.contains(id)));
    }
    if owners.is_some_and(|owners| !desired.contains(&owners)) && is_last_active_owner(tx, user_id)? {
        return Err(not_allowed(
            "You cannot remove the last owner of this organization from Owners.".to_string(),
        ));
    }
    let mut added: Vec<i64> = desired.difference(&current).copied().collect();
    added.sort_unstable();
    for group_id in &added {
        groups::insert_membership(tx, *group_id, user_id, now)?;
    }
    for group_id in current.difference(&desired) {
        exec(
            tx,
            "DELETE FROM group_memberships WHERE group_id = ?1 AND user_id = ?2",
            [*group_id, user_id],
        )?;
        hooks::vault_after_member_removed(tx, *group_id, user_id, now)?;
    }
    groups::revoke_api_grants_unless_admin(tx, user_id, now)?;
    Ok(added)
}

/// [`set_memberships_in`], then ends the delegations a join of a protected group makes invalid.
pub async fn set_memberships(org: &Arc<Org>, change: MembershipChange, now: Ts) -> Result<()> {
    let user_id = change.user_id;
    let joined = org.write(move |tx| set_memberships_in(tx, &change, now)).await?;
    hooks::delegation_revoke_for_group_joins(org, &joined, &[user_id]).await
}

/// A grant must not outlive the access it was approved under: a restored account, or a re-granted admin
/// role, starts with no API access until someone approves it again.
pub use crate::oidc::revoke_grants_of_user as revoke_api_grants;

/// What suspending does to access, without suspending: every session here ends and every API grant goes.
pub async fn end_sessions_and_api_grants(org: &Arc<Org>, user_id: i64, now: Ts) -> Result<()> {
    sessions::terminate_all(org, user_id).await?;
    org.write(move |tx| revoke_api_grants(tx, user_id, now)).await
}

fn guard_last_owner(db: &Connection, user_id: i64) -> Result<()> {
    if is_last_active_owner(db, user_id)? {
        return Err(not_allowed(
            "You cannot suspend or remove the last owner of this organization.".to_string(),
        ));
    }
    Ok(())
}

/// Suspends the account: its reset links go (a link handed out earlier must not wake up when the account is
/// restored), its sessions end, its API grants are revoked and what it shared ends. Refused for the last
/// active owner.
pub async fn suspend(org: &Arc<Org>, user_id: i64, now: Ts) -> Result<()> {
    org.write(move |tx| {
        guard_last_owner(tx, user_id)?;
        exec(
            tx,
            "UPDATE users SET suspended_at = ?2, updated_at = ?2 WHERE id = ?1 AND deleted_at IS NULL",
            params![user_id, now],
        )?;
        accounts::delete_reset_links(tx, user_id)
    })
    .await?;
    end_sessions_and_api_grants(org, user_id, now).await?;
    hooks::delegation_revoke_for_user(org, EndedBy::AccountGone(user_id)).await
}

pub fn restore(db: &Connection, user_id: i64, now: Ts) -> Result<()> {
    exec(
        db,
        "UPDATE users SET suspended_at = NULL, updated_at = ?2 WHERE id = ?1 AND deleted_at IS NULL",
        params![user_id, now],
    )?;
    Ok(())
}

pub struct Removal<'a> {
    pub user_id: i64,
    pub log: &'a Path,
}

pub async fn remove(tenancy: &Tenancy, org: &Arc<Org>, removal: Removal<'_>, now: Ts) -> Result<()> {
    let user_id = removal.user_id;
    let Some(user) = org.write(move |tx| mark_removed(tx, user_id, now)).await? else {
        return Ok(());
    };
    end_sessions_and_api_grants(org, user_id, now).await?;
    hooks::delegation_revoke_for_user(org, EndedBy::AccountGone(user_id)).await?;
    let canonical = user.email.as_ref().map(|(canonical, _)| canonical.clone());
    org.write(move |tx| erase_user(tx, user_id, canonical.as_deref(), now))
        .await?;
    forget_login_in_node(tenancy, org.slug(), &user.login).await;
    let line = deletion_log_line(org.slug(), &user, Bucket::Leave, None, now);
    append_deletion_log(removal.log, &line)
}

fn mark_removed(tx: &Transaction<'_>, user_id: i64, now: Ts) -> Result<Option<User>> {
    guard_last_owner(tx, user_id)?;
    exec(tx, "UPDATE users SET deleted_at = ?2 WHERE id = ?1", params![user_id, now])?;
    accounts::find_user(tx, user_id)
}

// ---- deleting one's own account ---------------------------------------------------------------------------------

/// What deleting a user means for the organization: the last member takes the org down with them; the sole
/// admin must hand over to a successor first; anybody else just leaves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bucket {
    DeleteOrg,
    PromoteAdmin,
    Leave,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Classification {
    pub bucket: Bucket,
    /// (user id, login, display name) of who could take over, by login; only for `PromoteAdmin`.
    pub candidates: Vec<(i64, String, String)>,
}

impl Classification {
    /// The sole admin cannot leave: every other member is suspended, so nobody can take over.
    pub fn is_blocked(&self) -> bool {
        self.bucket == Bucket::PromoteAdmin && self.candidates.is_empty()
    }
}

pub fn classify_deletion(db: &Connection, user_id: i64) -> Result<Classification> {
    const ADMINS: &str = "SELECT gm.user_id FROM group_memberships gm JOIN groups g ON g.id = gm.group_id
        WHERE g.builtin_kind IN ('OWNERS', 'ADMINS')";
    const CANDIDATES: &str = "SELECT u.id, u.login, COALESCE(p.full_name, '') FROM users u
        LEFT JOIN user_profiles p ON p.user_id = u.id
        WHERE u.id != ?1 AND u.deleted_at IS NULL AND u.suspended_at IS NULL ORDER BY u.login";
    let simple = |bucket| Classification {
        bucket,
        candidates: Vec::new(),
    };
    let members: i64 = value(db, "SELECT COUNT(*) FROM users WHERE deleted_at IS NULL", [])?;
    if members <= 1 {
        return Ok(simple(Bucket::DeleteOrg));
    }
    let admins: Vec<i64> = all::<(i64,)>(db, ADMINS, [])?.into_iter().map(|(id,)| id).collect();
    if admins.contains(&user_id) && admins.iter().all(|id| *id == user_id) {
        return Ok(Classification {
            bucket: Bucket::PromoteAdmin,
            candidates: all(db, CANDIDATES, [user_id])?,
        });
    }
    Ok(simple(Bucket::Leave))
}

pub const DELETION_LOG: &str = "user-deletions.log";

/// One line of `/data/user-deletions.log` (Java DeletionLogEntry): millisecond timestamp, the three org lists.
pub(crate) fn deletion_log_line(slug: &str, user: &User, bucket: Bucket, successor: Option<i64>, now: Ts) -> String {
    let stamp = deletion_log_stamp(now);
    let slugs = |wanted| {
        if bucket == wanted {
            serde_json::json!([slug])
        } else {
            serde_json::json!([])
        }
    };
    let promoted = match (bucket, successor) {
        (Bucket::PromoteAdmin, Some(to)) => serde_json::json!([{ "slug": slug, "to_user_id": to }]),
        _ => serde_json::json!([]),
    };
    // serde_json keeps insertion order only with a feature this crate does not enable, so the line is put
    // together by hand in Java's field order.
    format!(
        "{{\"ts\":{},\"user_id\":{},\"orgs_deleted\":{},\"orgs_promoted\":{},\"orgs_left\":{}}}\n",
        serde_json::json!(stamp),
        user.id,
        slugs(Bucket::DeleteOrg),
        promoted,
        slugs(Bucket::Leave)
    )
}

pub(crate) fn deletion_log_stamp(now: Ts) -> String {
    jiff::fmt::strtime::format("%Y-%m-%dT%H:%M:%S%.3fZ", now.timestamp()).unwrap_or_else(|_| now.to_java_string())
}

pub(crate) fn append_deletion_log(path: &Path, line: &str) -> Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("opening the deletion log {}", path.display()))?;
    file.write_all(line.as_bytes())
        .with_context(|| format!("appending to the deletion log {}", path.display()))
}

/// What [`delete_account`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Deleted {
    /// The account was unknown; nothing happened.
    Nothing,
    Account,
    /// The last member left: the org database and its files are gone. The caller runs
    /// `org_deletion::finish` and must not touch the org again.
    Organization,
}

/// Where and as what an account is deleted.
pub struct AccountDeletion<'a> {
    pub user_id: i64,
    pub bucket: Bucket,
    /// Required for `PromoteAdmin`: who joins Owners.
    pub successor_user_id: Option<i64>,
    /// `/data/user-deletions.log`.
    pub log: &'a Path,
}

/// A person deletes their own account. Sessions and delegations end first: the rows naming the relying
/// parties to notify go with the account.
pub async fn delete_account(
    tenancy: &Tenancy,
    org: &Arc<Org>,
    deletion: AccountDeletion<'_>,
    now: Ts,
) -> Result<Deleted> {
    let (user_id, bucket, successor) = (deletion.user_id, deletion.bucket, deletion.successor_user_id);
    let Some(user) = org.read(move |db| accounts::find_user(db, user_id)).await? else {
        return Ok(Deleted::Nothing);
    };
    sessions::terminate_all(org, user_id).await?;
    hooks::delegation_revoke_for_user(org, EndedBy::AccountDeletedByItsPerson(user_id)).await?;
    let line = deletion_log_line(org.slug(), &user, bucket, successor, now);
    if bucket == Bucket::DeleteOrg {
        append_deletion_log(deletion.log, &line)?;
        delete_org_files(tenancy, org.slug())?;
        return Ok(Deleted::Organization);
    }
    if bucket == Bucket::PromoteAdmin {
        let Some(successor) = successor else {
            return Err(Refusal::Rejected(format!("Missing successor pick for org {}", org.slug())).into());
        };
        let owners = org
            .write(move |tx| {
                exec(
                    tx,
                    "INSERT OR IGNORE INTO group_memberships(group_id, user_id, inserted_at)
                     VALUES ((SELECT id FROM groups WHERE builtin_kind = 'OWNERS'), ?1, ?2)",
                    params![successor, now],
                )?;
                Ok(groups::find_by_kind(tx, BuiltinKind::Owners)?.map(|group| group.id))
            })
            .await?;
        let owners: Vec<i64> = owners.into_iter().collect();
        hooks::delegation_revoke_for_group_joins(org, &owners, &[successor]).await?;
    }
    let canonical = user.email.as_ref().map(|(canonical, _)| canonical.clone());
    org.write(move |tx| erase_user(tx, user_id, canonical.as_deref(), now))
        .await?;
    forget_login_in_node(tenancy, org.slug(), &user.login).await;
    append_deletion_log(deletion.log, &line)?;
    Ok(Deleted::Account)
}

pub(crate) fn delete_org_files(tenancy: &Tenancy, slug: &str) -> Result<()> {
    tenancy.forget(slug);
    OrgFiles::of(tenancy, slug)?.remove()
}

pub(crate) struct OrgFiles {
    main: PathBuf,
    files: [PathBuf; 5],
    dirs: [PathBuf; 2],
}

impl OrgFiles {
    pub(crate) fn of(tenancy: &Tenancy, slug: &str) -> Result<OrgFiles> {
        let main = tenancy.org_file(slug)?;
        let sibling = |suffix: &str| PathBuf::from(format!("{}{suffix}", main.display()));
        Ok(OrgFiles {
            files: [
                sibling("-wal"),
                sibling("-shm"),
                sibling("-journal"),
                tenancy.pre_import_file(slug)?,
                tenancy.orgs_dir().join(format!("{slug}.delegations")),
            ],
            dirs: [tenancy.blobs_dir(slug)?, tenancy.pre_import_blobs_dir(slug)?],
            main,
        })
    }

    pub(crate) fn remove(&self) -> Result<()> {
        for file in std::iter::once(&self.main).chain(&self.files) {
            match std::fs::remove_file(file) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(e).with_context(|| format!("Failed to delete org DB files at {}", self.main.display()));
                }
            }
        }
        for dir in &self.dirs {
            if dir.exists() {
                std::fs::remove_dir_all(dir).with_context(|| format!("Failed to delete {}", dir.display()))?;
            }
        }
        Ok(())
    }
}

// ---- the invitation mail log ------------------------------------------------------------------------------------

/// How a logged mail went (Java MailStatus).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MailStatus {
    Sent,
    Failed,
    Suppressed,
}

impl MailStatus {
    /// `mail_log.result` is null for a mail the relay took; `suppressed_reason` set means held back.
    pub fn of(result: Option<&str>, suppressed_reason: Option<&str>) -> MailStatus {
        match (suppressed_reason, result) {
            (Some(_), _) => MailStatus::Suppressed,
            (None, None) => MailStatus::Sent,
            (None, Some(_)) => MailStatus::Failed,
        }
    }

    pub fn query_token(self) -> &'static str {
        match self {
            MailStatus::Sent => "sent",
            MailStatus::Failed => "failed",
            MailStatus::Suppressed => "suppressed",
        }
    }

    pub fn by_query_token(token: &str) -> Option<MailStatus> {
        [MailStatus::Sent, MailStatus::Failed, MailStatus::Suppressed]
            .into_iter()
            .find(|status| status.query_token() == token)
    }

    pub fn is_sent(&self) -> bool {
        *self == MailStatus::Sent
    }

    pub fn is_failed(&self) -> bool {
        *self == MailStatus::Failed
    }

    pub fn is_suppressed(&self) -> bool {
        *self == MailStatus::Suppressed
    }
}

/// The newest invitation mail logged for an address; `reason` is `throttle` when held back, else the failure.
#[derive(Clone, Debug, PartialEq)]
pub struct InviteMail {
    pub status: MailStatus,
    pub sent_at: Ts,
    pub reason: String,
}

impl InviteMail {
    pub fn is_sent(&self) -> bool {
        self.status.is_sent()
    }

    pub fn is_failed(&self) -> bool {
        self.status.is_failed()
    }

    pub fn is_suppressed(&self) -> bool {
        self.status.is_suppressed()
    }

    /// `Instant.toString()`.
    pub fn sent_at_iso(&self) -> String {
        self.sent_at.to_java_string()
    }

    /// `2026-11-14 01:38`, as the invitation card prints it.
    pub fn sent_at_minutes(&self) -> String {
        self.sent_at.to_java_string()[..16].replace('T', " ")
    }

    /// `11-14 01:38`, as a users-list row prints it.
    pub fn sent_at_short(&self) -> String {
        self.sent_at.to_java_string()[5..16].replace('T', " ")
    }
}

/// The newest ORG_INVITE mail per canonical address; addresses never invited are absent.
pub fn last_invite_mails(
    db: &Connection,
    addresses: &[String],
) -> Result<std::collections::HashMap<String, InviteMail>> {
    const SQL: &str = "SELECT m.to_address, m.sent_at, m.result, m.suppressed_reason FROM mail_log m
        WHERE m.mail_type = 'ORG_INVITE' AND m.to_address IN (SELECT value FROM json_each(?1))
          AND m.id = (SELECT m2.id FROM mail_log m2 WHERE m2.to_address = m.to_address AND m2.mail_type = 'ORG_INVITE'
                      ORDER BY m2.sent_at DESC, m2.id DESC LIMIT 1)";
    let rows = all::<(String, Ts, Option<String>, Option<String>)>(db, SQL, [id_list(addresses)])?;
    Ok(rows
        .into_iter()
        .map(|(address, sent_at, result, suppressed)| {
            let status = MailStatus::of(result.as_deref(), suppressed.as_deref());
            let reason = match (status, result) {
                (MailStatus::Suppressed, _) => "throttle".to_string(),
                (_, result) => result.unwrap_or_default(),
            };
            (
                address,
                InviteMail {
                    status,
                    sent_at,
                    reason,
                },
            )
        })
        .collect())
}

/// [`last_invite_mails`] for the users of a list, keyed by user id.
pub fn last_invite_mails_of(
    db: &Connection,
    rows: &[OrgUserRow],
) -> Result<std::collections::HashMap<i64, InviteMail>> {
    let by_address: std::collections::HashMap<String, i64> = rows
        .iter()
        .filter_map(|row| Some((row.email_original.as_ref()?.to_lowercase(), row.id)))
        .collect();
    let addresses: Vec<String> = by_address.keys().cloned().collect();
    let mut mails = last_invite_mails(db, &addresses)?;
    Ok(by_address
        .into_iter()
        .filter_map(|(address, id)| Some((id, mails.remove(&address)?)))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::accounts::{Amr, issue_session, issue_token};
    use crate::domain::refusal_of;
    use crate::domain::testing::{self, TestOrg, now};

    fn refusal(result: Result<impl std::fmt::Debug>) -> Refusal {
        refusal_of(&result.unwrap_err()).expect("a refusal").clone()
    }

    fn not_allowed(message: &str) -> Refusal {
        Refusal::NotAllowed(message.to_string())
    }

    async fn fixture() -> (TestOrg, i64, i64) {
        let t = testing::org().await;
        let (ada, bob) = t
            .org
            .write(|tx| Ok((testing::user(tx, "ada"), testing::user(tx, "bob"))))
            .await
            .unwrap();
        (t, ada, bob)
    }

    fn request<'a>(
        admin_id: i64,
        user_id: i64,
        scope: AdminResetScope,
        meta: &'a RequestMeta,
    ) -> AdminResetRequest<'a> {
        AdminResetRequest {
            user_id,
            scope,
            admin_id,
            admin_login: "owner",
            meta,
        }
    }

    #[test]
    fn should_parse_the_list_filter_the_sort_key_and_the_page_cursor() {
        // given
        let filter = UserListFilter::parse(Some("  Ada "), Some(" INVITED "));
        // when
        let cursor = cursor_after(42);
        // then
        assert_eq!(
            (filter.q.as_deref(), filter.status, filter.q_like().as_deref()),
            (Some("Ada"), Some("invited"), Some("%ada%"))
        );
        assert_eq!(
            UserListFilter::parse(Some(" "), Some("deleted")),
            UserListFilter::default()
        );
        assert_eq!(cursor, "YWZ0ZXI6NDI");
        assert_eq!(
            PageRequest::of(None, Some(&cursor)),
            Ok(PageRequest {
                limit: 50,
                after_id: 42
            })
        );
        assert_eq!(
            PageRequest::of(Some(10), Some(" ")),
            Ok(PageRequest { limit: 10, after_id: 0 })
        );
        assert_eq!(
            PageRequest::of(Some(201), None).unwrap_err().message(),
            "limit must be between 1 and 200, got 201"
        );
        assert_eq!(
            PageRequest::of(None, Some("nope")).unwrap_err().message(),
            "Invalid cursor: 'nope'; pass back next_cursor unchanged"
        );
        assert_eq!(
            UserSort::parse("status").unwrap_err().message(),
            "unknown sort key: status"
        );
    }

    #[tokio::test]
    async fn should_list_filter_sort_count_and_page_users() {
        // given
        let (t, ada, bob) = fixture().await;
        let owner = t.owner_id;
        // when
        let facts = t
            .org
            .write(move |tx| {
                exec(
                    tx,
                    "UPDATE user_profiles SET first_name = 'Ada', last_name = 'Łovelace' WHERE user_id = ?1",
                    [ada],
                )?;
                exec(
                    tx,
                    "UPDATE users SET suspended_at = ?1 WHERE id = ?2",
                    params![now(), bob],
                )?;
                let invited = invite(tx, "New@Example.com", Some(" "), now())?.user_id;
                exec(
                    tx,
                    "UPDATE users SET deleted_at = ?1 WHERE id = ?2",
                    params![now(), testing::user(tx, "gone")],
                )?;
                let none = UserListFilter::default();
                let by = |q, status| UserListFilter::parse(q, status);
                let ids = |rows: Vec<OrgUserRow>| rows.into_iter().map(|row| row.id).collect::<Vec<_>>();
                let first = list_page(tx, &none, PageRequest { limit: 3, after_id: 0 })?;
                let second = list_page(tx, &none, PageRequest::of(Some(3), first.1.as_deref())?)?;
                Ok((
                    list(
                        tx,
                        &none,
                        (UserSort::Email, Direction::Descending),
                        Slice { limit: 2, offset: 1 },
                    )?,
                    ids(list_all(tx, &by(Some("łOVE"), None))?),
                    ids(list_all(tx, &by(None, Some("suspended")))?),
                    ids(list_all(tx, &by(None, Some("invited")))?),
                    count(tx, &by(Some("example.com"), Some("active")))?,
                    status_counts(tx)?,
                    (ids(first.0), ids(second.0), second.1),
                    find_list_row(tx, owner)?.map(|row| row.role_label()),
                    invited,
                ))
            })
            .await
            .unwrap();
        // then
        assert_eq!(
            facts.0.iter().map(|r| (r.email(), r.role_label())).collect::<Vec<_>>(),
            [("bob@example.com", "Suspended"), ("ada@example.com", "Member")]
        );
        assert_eq!(facts.0[1].display_name.as_deref(), Some("Ada Łovelace"));
        assert_eq!((facts.1, facts.2, facts.3), (vec![ada], vec![bob], vec![facts.8]));
        assert_eq!(facts.4, 2);
        assert_eq!(
            facts.5,
            UserStatusCounts {
                total: 4,
                active: 2,
                invited: 1,
                suspended: 1
            }
        );
        assert_eq!(facts.6, (vec![owner, ada, bob], vec![facts.8], None));
        assert_eq!(facts.7, Some("Owner"));
    }

    #[tokio::test]
    async fn should_invite_by_email_or_login_into_the_default_groups_and_refuse_duplicates() {
        // given
        let (t, ..) = fixture().await;
        // when
        let facts = t
            .org
            .write(|tx| {
                let mailed = invite(tx, "New@Example.com", Some("New Person"), now())?;
                let handed = create_with_login(tx, "newbie", None, now())?;
                let detail = get(tx, mailed.user_id)?;
                let everyone = testing::builtin(tx, "ALL");
                Ok((
                    detail,
                    everyone,
                    accounts::find_token(tx, &mailed.invite_token, TokenContext::Invite)?.map(|(id, _)| id)
                        == Some(mailed.user_id),
                    get(tx, handed.user_id)?.user,
                    refusal(invite(tx, "new@example.com", None, now())),
                    refusal(create_with_login(tx, "newbie", None, now())),
                    refusal(get(tx, 999)),
                    refusal(get_by_external_id(tx, "nope")),
                    pending_email_invites(tx)?,
                ))
            })
            .await
            .unwrap();
        // then
        let detail = facts.0;
        assert_eq!(
            (detail.user.login.as_str(), detail.status),
            ("New@Example.com", UserStatus::Invited)
        );
        assert_eq!(
            detail.user.email,
            Some(("new@example.com".into(), "New@Example.com".into()))
        );
        assert_eq!(
            detail.profile.and_then(|p| p.display_name).as_deref(),
            Some("New Person")
        );
        assert_eq!(detail.member_of, HashSet::from([facts.1]));
        assert!(facts.2 && facts.3.email.is_none() && facts.3.invited_at.is_some());
        assert_eq!(
            facts.4,
            Refusal::Conflict("User already exists with email: new@example.com".into())
        );
        assert_eq!(
            facts.5,
            Refusal::Conflict("User already exists with login: newbie".into())
        );
        assert_eq!(facts.6, Refusal::NotFound("Unknown user: id=999".into()));
        assert_eq!(facts.7, Refusal::NotFound("Unknown user: external id 'nope'".into()));
        assert_eq!(facts.8, [(detail.user.id, "New@Example.com".to_string())]);
    }

    #[tokio::test]
    async fn should_resend_and_reissue_invitations_only_for_the_right_kind_of_invite() {
        // given
        let (t, ada, _) = fixture().await;
        // when
        let facts = t
            .org
            .write(move |tx| {
                let mailed = invite(tx, "new@example.com", None, now())?;
                let handed = create_with_login(tx, "newbie", None, now())?;
                let mut charged = 0;
                let mut budget = |mails: usize| {
                    charged += mails;
                    true
                };
                let again = resend_invite(tx, mailed.user_id, &mut budget, now())?;
                let refusals = [
                    refusal(resend_invite(tx, handed.user_id, &mut budget, now())),
                    refusal(resend_invite(tx, ada, &mut budget, now())),
                    refusal(resend_invite(tx, mailed.user_id, &mut |_| false, now())),
                    refusal(reissue_invite_link(tx, mailed.user_id, now())),
                    refusal(resend_invite(tx, 999, &mut budget, now())),
                ];
                let both_work = accounts::find_token(tx, &mailed.invite_token, TokenContext::Invite)?.is_some();
                keep_only_invite(tx, mailed.user_id, &again.invite_token)?;
                let old_gone = accounts::find_token(tx, &mailed.invite_token, TokenContext::Invite)?.is_none();
                let new_link = reissue_invite_link(tx, handed.user_id, now())?;
                let replaced = accounts::find_token(tx, &handed.invite_token, TokenContext::Invite)?.is_none()
                    && accounts::find_token(tx, &new_link, TokenContext::Invite)?.is_some();
                Ok((again.email, refusals, both_work && old_gone && replaced, charged))
            })
            .await
            .unwrap();
        // then
        assert_eq!(facts.0, "new@example.com");
        assert_eq!(
            facts.1[0],
            not_allowed("newbie has no email address; create a new invite link instead.")
        );
        assert_eq!(
            facts.1[1],
            not_allowed("Only invited users can be sent an invite; ada is active.")
        );
        assert_eq!(facts.1[2], Refusal::Rejected(INVITE_MAIL_LIMIT_REACHED.into()));
        assert_eq!(
            facts.1[3],
            not_allowed("new@example.com has an email address; use Resend invite instead.")
        );
        assert_eq!(facts.1[4], Refusal::NotFound("Unknown user: id=999".into()));
        assert!(facts.2);
        assert_eq!(facts.3, 1);
    }

    #[tokio::test]
    async fn should_issue_an_admin_reset_link_only_where_the_admin_may() {
        // given
        let (t, ada, bob) = fixture().await;
        let owner = t.owner_id;
        let meta = RequestMeta {
            source_ip: Some("10.0.0.1".into()),
            user_agent: None,
        };
        // when
        let facts = t
            .org
            .write(move |tx| {
                let admins = testing::builtin(tx, "ADMINS");
                testing::join(tx, admins, ada);
                testing::join(tx, admins, bob);
                let invited = create_with_login(tx, "newbie", None, now())?.user_id;
                exec(tx, "UPDATE users SET email_verified_at = NULL WHERE id = ?1", [bob])?;
                issue_token(tx, bob, "PASSWORD_RESET", None, now())?;
                let ask = |admin, user, scope, delivery| {
                    issue_reset_link(tx, &request(admin, user, scope, &meta), delivery, now())
                };
                let password = AdminResetScope::Password;
                let refusals = [
                    refusal(ask(owner, owner, password, ResetDelivery::HandedOver)),
                    refusal(ask(ada, bob, password, ResetDelivery::HandedOver)),
                    refusal(ask(owner, invited, password, ResetDelivery::HandedOver)),
                    refusal(ask(
                        owner,
                        bob,
                        AdminResetScope::PasswordAndTwoStep,
                        ResetDelivery::HandedOver,
                    )),
                    refusal(ask(owner, bob, password, ResetDelivery::Mailed)),
                    refusal(ask(owner, 999, password, ResetDelivery::HandedOver)),
                    refusal(two_step_target(tx, owner, owner)),
                ];
                let (_, first) = ask(owner, bob, password, ResetDelivery::HandedOver)?;
                let (user, second) = ask(owner, ada, password, ResetDelivery::Mailed)?;
                let (_, replaced) = ask(owner, bob, password, ResetDelivery::HandedOver)?;
                let tokens: Vec<(String, Option<String>)> = all(
                    tx,
                    "SELECT context, sent_to FROM user_tokens WHERE context LIKE '%RESET%' ORDER BY id",
                    [],
                )?;
                let trail = crate::domain::events::recent(tx, bob, 5)?;
                Ok((
                    refusals,
                    first != replaced && accounts::find_token(tx, &first, TokenContext::AdminReset)?.is_none(),
                    user.id,
                    second,
                    tokens,
                    trail,
                    two_step_target(tx, owner, ada)?.id,
                ))
            })
            .await
            .unwrap();
        // then
        assert_eq!(facts.0[0], not_allowed("Use your own profile to change your password."));
        assert_eq!(
            facts.0[1],
            not_allowed("Only an owner can reset another administrator's sign-in.")
        );
        assert_eq!(
            facts.0[2],
            not_allowed("Only active users can get a reset link; newbie is invited.")
        );
        assert_eq!(facts.0[3], not_allowed("bob has no two-step sign-in to reset."));
        assert_eq!(
            facts.0[4],
            not_allowed("bob has no verified email; generate a link and hand it over instead.")
        );
        assert_eq!(facts.0[5], Refusal::NotFound("Unknown user: id=999".into()));
        assert_eq!(
            facts.0[6],
            not_allowed("Use your own profile to change your two-step sign-in.")
        );
        assert!(facts.1);
        assert_eq!((facts.2, facts.6), (ada, ada));
        let tokens: Vec<_> = facts
            .4
            .iter()
            .map(|(context, sent_to)| (context.as_str(), sent_to.as_deref()))
            .collect();
        assert_eq!(
            tokens,
            [
                ("PASSWORD_RESET", None),
                ("ADMIN_RESET", Some("ada@example.com")),
                ("ADMIN_RESET", None)
            ]
        );
        assert_eq!(facts.5.len(), 2);
        assert_eq!(
            (
                facts.5[0].event_type.as_str(),
                facts.5[0].detail.as_deref(),
                facts.5[0].source_ip.as_deref()
            ),
            ("ADMIN_RESET_LINK_ISSUED", Some("password, by owner"), Some("10.0.0.1"))
        );
        assert_eq!(password_reset::RULES, ["not_yourself", "owner_for_admins"]);
    }

    #[tokio::test]
    async fn should_set_memberships_keeping_all_ones_own_roles_and_the_last_owner() {
        // given
        let (t, ada, bob) = fixture().await;
        let owner = t.owner_id;
        let (admins, owners, everyone, eng) = t
            .org
            .write(move |tx| {
                let ids = (
                    testing::builtin(tx, "ADMINS"),
                    testing::builtin(tx, "OWNERS"),
                    testing::builtin(tx, "ALL"),
                    testing::group(tx, "Engineers"),
                );
                testing::join(tx, ids.0, ada);
                testing::join(tx, ids.3, ada);
                testing::api_grant(tx, ada);
                Ok(ids)
            })
            .await
            .unwrap();
        let change = |actor_id, user_id, groups: &[i64]| MembershipChange {
            actor_id,
            user_id,
            group_ids: groups.iter().copied().collect(),
        };
        let of = |user| {
            t.org
                .read(move |db| Ok(groups::group_ids_of(db, user)?.into_iter().collect::<HashSet<i64>>()))
        };
        let grants = || {
            t.org
                .read(|db| value::<i64>(db, "SELECT count(*) FROM api_grants WHERE revoked_at IS NULL", []))
        };
        // when
        set_memberships(&t.org, change(ada, ada, &[]), now()).await.unwrap();
        let own = (of(ada).await.unwrap(), grants().await.unwrap());
        let last_owner = set_memberships(&t.org, change(ada, owner, &[]), now()).await;
        set_memberships(&t.org, change(owner, ada, &[eng]), now())
            .await
            .unwrap();
        let demoted = (of(ada).await.unwrap(), grants().await.unwrap());
        set_memberships(&t.org, change(owner, bob, &[owners]), now())
            .await
            .unwrap();
        set_memberships(&t.org, change(bob, owner, &[]), now()).await.unwrap();
        // then
        assert_eq!(own, (HashSet::from([everyone, admins]), 1));
        assert_eq!(
            refusal(last_owner),
            not_allowed("You cannot remove the last owner of this organization from Owners.")
        );
        assert_eq!(demoted, (HashSet::from([everyone, eng]), 0));
        assert_eq!(of(owner).await.unwrap(), HashSet::from([everyone]));
    }

    #[tokio::test]
    async fn should_suspend_restore_and_remove_but_never_the_last_active_owner() {
        // given
        let (t, ada, bob) = fixture().await;
        let owner = t.owner_id;
        t.org
            .write(move |tx| {
                issue_session(tx, ada, Amr::Password, now())?;
                issue_token(tx, ada, "ADMIN_RESET", None, now())?;
                testing::api_grant(tx, ada);
                testing::join(tx, testing::builtin(tx, "OWNERS"), bob);
                Ok(())
            })
            .await
            .unwrap();
        let later = now().plus(Duration::from_secs(5));
        // when
        suspend(&t.org, ada, later).await.unwrap();
        let suspended = t
            .org
            .read(move |db| {
                Ok((
                    get_user(db, ada)?,
                    value::<i64>(db, "SELECT count(*) FROM user_tokens WHERE user_id = ?1", [ada])?,
                    value::<Option<Ts>>(db, "SELECT revoked_at FROM api_grants", [])?,
                ))
            })
            .await
            .unwrap();
        t.org.write(move |tx| restore(tx, ada, later)).await.unwrap();
        suspend(&t.org, bob, later).await.unwrap();
        let last_suspend = suspend(&t.org, owner, later).await;
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("user-deletions.log");
        let removal = |user_id| Removal { user_id, log: &log };
        let last_remove = remove(&t.tenancy, &t.org, removal(owner), later).await;
        remove(&t.tenancy, &t.org, removal(ada), later).await.unwrap();
        let (removed, classification) = t
            .org
            .read(move |db| Ok((accounts::find_user(db, ada)?, get_user(db, ada))))
            .await
            .unwrap();
        // then
        assert_eq!(
            (suspended.0.status(), suspended.1, suspended.2),
            (UserStatus::Suspended, 0, Some(later))
        );
        let message = not_allowed("You cannot suspend or remove the last owner of this organization.");
        assert_eq!(
            (refusal(last_suspend), refusal(last_remove)),
            (message.clone(), message)
        );
        assert!(removed.is_none(), "{removed:?}");
        assert_eq!(
            refusal(classification),
            Refusal::NotFound(format!("Unknown user: id={ada}"))
        );
    }

    #[tokio::test]
    async fn should_classify_and_carry_out_the_deletion_of_ones_own_account() {
        // given
        let (t, ada, bob) = fixture().await;
        let owner = t.owner_id;
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("user-deletions.log");
        let classify = |user| t.org.read(move |db| classify_deletion(db, user));
        let delete = |user_id, bucket, successor_user_id| {
            delete_account(
                &t.tenancy,
                &t.org,
                AccountDeletion {
                    user_id,
                    bucket,
                    successor_user_id,
                    log: &log,
                },
                now(),
            )
        };
        t.org
            .write(move |tx| {
                exec(
                    tx,
                    "UPDATE users SET suspended_at = ?1 WHERE id = ?2",
                    params![now(), bob],
                )
            })
            .await
            .unwrap();
        // when
        let (member, sole_admin) = (classify(ada).await.unwrap(), classify(owner).await.unwrap());
        let no_successor = delete(owner, Bucket::PromoteAdmin, None).await;
        let promoted = delete(owner, Bucket::PromoteAdmin, Some(ada)).await.unwrap();
        let ada_owns = t
            .org
            .read(move |db| Ok((groups::is_owner(db, ada)?, accounts::find_user(db, owner)?)))
            .await
            .unwrap();
        let unknown = delete(999, Bucket::Leave, None).await.unwrap();
        let left = delete(bob, Bucket::Leave, None).await.unwrap();
        let last = classify(ada).await.unwrap();
        let file = t.tenancy.org_file("acme").unwrap();
        let gone = delete(ada, Bucket::DeleteOrg, None).await.unwrap();
        // then
        assert_eq!((member.bucket, member.is_blocked()), (Bucket::Leave, false));
        assert_eq!(
            (sole_admin.bucket, sole_admin.candidates),
            (Bucket::PromoteAdmin, vec![(ada, "ada".to_string(), String::new())])
        );
        assert_eq!(
            refusal(no_successor),
            Refusal::Rejected("Missing successor pick for org acme".into())
        );
        assert_eq!(
            (promoted, unknown, left, gone),
            (
                Deleted::Account,
                Deleted::Nothing,
                Deleted::Account,
                Deleted::Organization
            )
        );
        assert_eq!(ada_owns, (true, None));
        assert_eq!(last.bucket, Bucket::DeleteOrg);
        assert!(!file.exists());
        let lines: Vec<String> = std::fs::read_to_string(&log)
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect();
        assert_eq!(
            lines,
            [
                format!(
                    r#"{{"ts":"2026-01-01T00:00:00.000Z","user_id":{owner},"orgs_deleted":[],"orgs_promoted":[{{"slug":"acme","to_user_id":{ada}}}],"orgs_left":[]}}"#
                ),
                format!(
                    r#"{{"ts":"2026-01-01T00:00:00.000Z","user_id":{bob},"orgs_deleted":[],"orgs_promoted":[],"orgs_left":["acme"]}}"#
                ),
                format!(
                    r#"{{"ts":"2026-01-01T00:00:00.000Z","user_id":{ada},"orgs_deleted":["acme"],"orgs_promoted":[],"orgs_left":[]}}"#
                ),
            ]
        );
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(std::fs::metadata(&log).unwrap().permissions().mode() & 0o777, 0o600);
    }
}

//! Accounts: users, the `user_tokens` rows behind sessions and links, session activity, security events and
//! password sign-in (Java org/accounts: UsersDao, UserTokensDao, AccountsService, SessionsService,
//! SecurityEventsService), plus registration, email verification, accepting an invitation, the pending second
//! step and password changes. Mail is not sent here: a function that owes one returns what to send
//! ([`Verification`]). Slow hashing is the caller's, before the transaction: these take the bcrypt hash.
//! The admin side of accounts is users.rs; listing and ending sessions is sessions.rs.

use std::time::Duration;

use anyhow::{Context, Result};
use rusqlite::{Connection, Row, Transaction, params};

use crate::crypto;
use crate::rules;
use crate::tenancy::{FromRow, Org, Ts, all, exec, insert, one, scalar};

pub const SESSION_TTL: Duration = Duration::from_secs(60 * 86_400);
pub const MFA_PENDING_TTL: Duration = Duration::from_secs(5 * 60);
/// A session's activity row is touched at most this often, so a page load is not a write.
const ACTIVITY_REFRESH: Duration = Duration::from_secs(5 * 60);
/// The places (address and browser) remembered per session. A caller that sends a new User-Agent with every
/// request replaces the place seen longest ago instead of adding a row.
pub const MAX_ACTIVITY_PLACES: i64 = 10;

#[derive(Clone, Debug, PartialEq)]
pub struct User {
    pub id: i64,
    pub login: String,
    /// (canonical, original); canonical is the original in lower case.
    pub email: Option<(String, String)>,
    /// `None` for an invited account that has not set a password yet.
    pub hashed_password: Option<String>,
    pub email_verified_at: Option<Ts>,
    pub invited_at: Option<Ts>,
    pub suspended_at: Option<Ts>,
    pub deleted_at: Option<Ts>,
    pub timezone: String,
    pub locale: String,
    pub inserted_at: Ts,
    pub updated_at: Ts,
}

const USER: &str = "SELECT id, login, email_canonical, email_original, hashed_password, email_verified_at,
    invited_at, suspended_at, deleted_at, timezone, locale, inserted_at, updated_at FROM users";

impl FromRow for User {
    fn from_row(row: &Row<'_>) -> rusqlite::Result<Self> {
        let canonical: Option<String> = row.get(2)?;
        let original: Option<String> = row.get(3)?;
        Ok(User {
            id: row.get(0)?,
            login: row.get(1)?,
            email: canonical.map(|canonical| (canonical, original.unwrap_or_default())),
            hashed_password: row.get(4)?,
            email_verified_at: row.get(5)?,
            invited_at: row.get(6)?,
            suspended_at: row.get(7)?,
            deleted_at: row.get(8)?,
            timezone: row.get(9)?,
            locale: row.get(10)?,
            inserted_at: row.get(11)?,
            updated_at: row.get(12)?,
        })
    }
}

impl User {
    pub fn has_verified_email(&self) -> bool {
        self.email.is_some() && self.email_verified_at.is_some()
    }

    /// Deleted and suspended accounts hold no session and pass no sign-in.
    pub fn is_usable(&self) -> bool {
        self.deleted_at.is_none() && self.suspended_at.is_none()
    }
}

pub fn find_user(db: &Connection, id: i64) -> Result<Option<User>> {
    one(db, &format!("{USER} WHERE id = ?1"), [id])
}

/// A login name, or — when it holds `@` — a verified email, else a login name typed as an address (people invited
/// by email get their address as login). Trimmed and lowercased first.
pub fn find_by_identifier(db: &Connection, identifier: &str) -> Result<Option<User>> {
    let normalized = identifier.trim().to_lowercase();
    if normalized.contains('@') {
        let verified = one(
            db,
            &format!("{USER} WHERE email_canonical = ?1 AND email_verified_at IS NOT NULL AND deleted_at IS NULL"),
            [&normalized],
        )?;
        if verified.is_some() {
            return Ok(verified);
        }
        // An invitation stores the address as typed, so the login is matched case-blind; two logins that differ
        // only in case match neither.
        let mut logins: Vec<User> = all(
            db,
            &format!("{USER} WHERE fold(login) = ?1 AND deleted_at IS NULL"),
            [normalized],
        )?;
        return Ok(if logins.len() == 1 { logins.pop() } else { None });
    }
    one(db, &format!("{USER} WHERE login = ?1"), [normalized])
}

/// The `amr` recorded on a session: what proved the sign-in (RFC 8176).
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Amr {
    Password,
    PasswordAndOtp,
    PasswordAndHardwareKey,
    PasswordAndSoftwareKey,
}

impl Amr {
    pub fn value(self) -> &'static str {
        match self {
            Amr::Password => "pwd",
            Amr::PasswordAndOtp => "pwd otp mfa",
            Amr::PasswordAndHardwareKey => "pwd hwk mfa",
            Amr::PasswordAndSoftwareKey => "pwd swk mfa",
        }
    }
}

/// A signed-in browser: the account, its `user_tokens` SESSION row and when it signed in.
#[derive(Clone, Debug, PartialEq)]
pub struct Session {
    pub user: User,
    pub session_token_id: i64,
    pub authenticated_at: Ts,
}

/// Stores a fresh token of `context` for the user and returns its plaintext; only the SHA-256 is kept.
pub fn issue_token(
    tx: &Transaction<'_>,
    user_id: i64,
    context: &str,
    sent_to: Option<&str>,
    now: Ts,
) -> Result<String> {
    let plaintext = crypto::token();
    let sql = "INSERT INTO user_tokens (user_id, token, context, sent_to, inserted_at) VALUES (?1, ?2, ?3, ?4, ?5)";
    exec(
        tx,
        sql,
        params![user_id, crypto::token_hash(&plaintext), context, sent_to, now],
    )?;
    Ok(plaintext)
}

/// Starts a session. The account's sessions past their sixty days resolve to nothing, so they go here, with
/// their activity rows: the rows of an account are bounded by its live sessions.
pub fn issue_session(tx: &Transaction<'_>, user_id: i64, amr: Amr, now: Ts) -> Result<String> {
    exec(
        tx,
        "DELETE FROM user_tokens WHERE user_id = ?1 AND context = 'SESSION' AND inserted_at < ?2",
        params![user_id, now.minus(SESSION_TTL)],
    )?;
    let plaintext = crypto::token();
    let sql = "INSERT INTO user_tokens (user_id, token, context, inserted_at, amr) VALUES (?1, ?2, 'SESSION', ?3, ?4)";
    exec(
        tx,
        sql,
        params![user_id, crypto::token_hash(&plaintext), now, amr.value()],
    )?;
    Ok(plaintext)
}

/// The session behind an `idp_session` cookie: the row exists, is younger than 60 days, and its account is
/// neither deleted nor suspended.
pub fn resolve_session(db: &Connection, cookie: &str, now: Ts) -> Result<Option<Session>> {
    let sql = "SELECT id, user_id, inserted_at FROM user_tokens WHERE context = 'SESSION' AND token = ?1";
    let Some((session_token_id, user_id, authenticated_at)) =
        one::<(i64, i64, Ts)>(db, sql, [crypto::token_hash(cookie)])?
    else {
        return Ok(None);
    };
    if authenticated_at.is_before(now.minus(SESSION_TTL)) {
        return Ok(None);
    }
    let user = find_user(db, user_id)?.filter(User::is_usable);
    Ok(user.map(|user| Session {
        user,
        session_token_id,
        authenticated_at,
    }))
}

fn or_unknown(value: &str) -> String {
    if value.trim().is_empty() {
        "unknown".to_string()
    } else {
        value.to_string()
    }
}

/// When the session was last seen from this address and browser; `None` when never.
fn last_seen(db: &Connection, session_token_id: i64, ip: &str, ua: &str) -> Result<Option<Ts>> {
    let seen: Option<Option<Ts>> = scalar(
        db,
        "SELECT last_seen_at FROM session_activity WHERE session_token_id = ?1 AND ip_address = ?2 AND user_agent = ?3",
        params![session_token_id, ip, ua],
    )?;
    Ok(seen.flatten())
}

fn is_stale(last: Ts, now: Ts) -> bool {
    last.is_before(now.minus(ACTIVITY_REFRESH))
}

/// Whether [`record_activity`] would write: the session was never seen from this address and browser, or
/// last more than five minutes ago (Java SessionsService.recordActivity). A read, so a caller can skip the
/// write transaction.
pub fn is_activity_due(
    db: &Connection,
    session_token_id: i64,
    (ip, user_agent): (&str, &str),
    now: Ts,
) -> Result<bool> {
    let last = last_seen(db, session_token_id, &or_unknown(ip), &or_unknown(user_agent))?;
    Ok(last.is_none_or(|last| is_stale(last, now)))
}

/// Makes room for one more place of the session: all but the most recently seen ones go.
fn forget_oldest_places(tx: &Transaction<'_>, session_token_id: i64) -> Result<()> {
    exec(
        tx,
        "DELETE FROM session_activity WHERE session_token_id = ?1 AND id NOT IN
           (SELECT id FROM session_activity WHERE session_token_id = ?1 ORDER BY last_seen_at DESC, id DESC LIMIT ?2)",
        params![session_token_id, MAX_ACTIVITY_PLACES - 1],
    )?;
    Ok(())
}

/// Notes where a session was seen (address and browser), refreshing an existing pair at most every 5 minutes
/// and keeping at most [`MAX_ACTIVITY_PLACES`] of them.
pub fn record_activity(tx: &Transaction<'_>, session_token_id: i64, ip: &str, user_agent: &str, now: Ts) -> Result<()> {
    let (ip, ua) = (or_unknown(ip), or_unknown(user_agent));
    match last_seen(tx, session_token_id, &ip, &ua)? {
        None => {
            forget_oldest_places(tx, session_token_id)?;
            exec(
                tx,
                "INSERT INTO session_activity (session_token_id, ip_address, user_agent, first_seen_at, last_seen_at) VALUES (?1, ?2, ?3, ?4, ?4)",
                params![session_token_id, ip, ua, now],
            )?
        }
        Some(last) if is_stale(last, now) => exec(
            tx,
            "UPDATE session_activity SET last_seen_at = ?4 WHERE session_token_id = ?1 AND ip_address = ?2 AND user_agent = ?3",
            params![session_token_id, ip, ua, now],
        )?,
        Some(_) => 0,
    };
    Ok(())
}

/// Deletes the session behind a cookie. Returns (user id, session token id) when there was one, for the
/// protocol cores to end what hung on it.
pub fn end_session(tx: &Transaction<'_>, cookie: &str) -> Result<Option<(i64, i64)>> {
    let hash = crypto::token_hash(cookie);
    let row = one::<(i64, i64)>(
        tx,
        "SELECT user_id, id FROM user_tokens WHERE token = ?1 AND context = 'SESSION'",
        [hash],
    )?;
    exec(
        tx,
        "DELETE FROM user_tokens WHERE token = ?1 AND context = 'SESSION'",
        [hash],
    )?;
    Ok(row)
}

pub fn discard_pending_second_factor(tx: &Transaction<'_>, pending_token: &str) -> Result<()> {
    exec(
        tx,
        "DELETE FROM user_tokens WHERE token = ?1 AND context = 'MFA_PENDING'",
        [crypto::token_hash(pending_token)],
    )?;
    Ok(())
}

pub fn has_admin_access(db: &Connection, user_id: i64) -> Result<bool> {
    let sql = "SELECT EXISTS(SELECT 1 FROM group_memberships gm JOIN groups g ON g.id = gm.group_id
        WHERE gm.user_id = ?1 AND g.builtin_kind IN ('OWNERS', 'ADMINS'))";
    crate::tenancy::value(db, sql, [user_id])
}

// ---- lookups ----------------------------------------------------------------------------------------------------

pub use find_by_identifier as find_by_login_or_email;
pub use find_user as find_by_id;

/// Neither deleted nor suspended: the account may hold a session and be signed in to applications.
pub fn is_active(user: &User) -> bool {
    user.is_usable()
}

pub fn find_by_login(db: &Connection, login: &str) -> Result<Option<User>> {
    one(db, &format!("{USER} WHERE login = ?1"), [login])
}

/// The account behind an external id: what `sub` in a token points back to.
pub fn find_by_external_id(db: &Connection, external_id: &str) -> Result<Option<User>> {
    one(db, &format!("{USER} WHERE external_id = ?1"), [external_id])
}

/// The stable public id of the account, the OIDC `sub`.
pub fn external_id_of(db: &Connection, user_id: i64) -> Result<Option<String>> {
    scalar(db, "SELECT external_id FROM users WHERE id = ?1", [user_id])
}

/// Any live account holding the address, verified or pending.
pub fn find_by_email_canonical(db: &Connection, canonical: &str) -> Result<Option<User>> {
    one(
        db,
        &format!("{USER} WHERE email_canonical = ?1 AND deleted_at IS NULL"),
        [canonical],
    )
}

pub fn find_by_verified_email(db: &Connection, canonical: &str) -> Result<Option<User>> {
    one(
        db,
        &format!("{USER} WHERE email_canonical = ?1 AND email_verified_at IS NOT NULL AND deleted_at IS NULL"),
        [canonical],
    )
}

/// Several accounts in one query; one that does not exist is left out.
pub fn find_by_ids(db: &Connection, ids: &[i64]) -> Result<Vec<User>> {
    all(
        db,
        &format!("{USER} WHERE id IN (SELECT value FROM json_each(?1))"),
        [super::id_list(ids)],
    )
}

/// What the lists call an account. Suspension wins over a pending invitation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UserStatus {
    Invited,
    Suspended,
    Active,
}

impl UserStatus {
    pub fn of(has_password: bool, suspended_at: Option<Ts>) -> UserStatus {
        match (suspended_at, has_password) {
            (Some(_), _) => UserStatus::Suspended,
            (None, true) => UserStatus::Active,
            (None, false) => UserStatus::Invited,
        }
    }

    /// Lower case, as refusals and the list filter spell it.
    pub fn name(self) -> &'static str {
        match self {
            UserStatus::Invited => "invited",
            UserStatus::Suspended => "suspended",
            UserStatus::Active => "active",
        }
    }
}

impl User {
    pub fn status(&self) -> UserStatus {
        UserStatus::of(self.hashed_password.is_some(), self.suspended_at)
    }
}

// ---- input rules ------------------------------------------------------------------------------------------------

pub const PASSWORD_MIN_LENGTH: usize = 8;
pub const PASSWORD_TOO_LONG: &str =
    "Password must be at most 72 bytes. Accented letters and symbols count as two or more.";

/// Characters that arrive with pasted text and look like nothing or like a space: separators (`\p{Z}`),
/// controls and format characters such as the zero-width space and the BOM (`\p{C}`), private use.
/// Unassigned code points, which Java's `\p{C}` also covers, are not known without a Unicode table.
pub fn is_invisible(c: char) -> bool {
    c.is_whitespace()
        || c.is_control()
        || is_format(c)
        || matches!(c, '\u{E000}'..='\u{F8FF}' | '\u{F0000}'..='\u{10FFFF}')
}

/// Unicode format characters (`\p{Cf}`): soft hyphen, zero-width spaces and joiners, direction marks, BOM.
pub(crate) fn is_format(c: char) -> bool {
    matches!(c,
        '\u{00AD}' | '\u{0600}'..='\u{0605}' | '\u{061C}' | '\u{06DD}' | '\u{070F}' | '\u{180E}'
        | '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{206F}' | '\u{FEFF}'
        | '\u{FFF9}'..='\u{FFFB}')
}

/// Deliberately loose, the link proves ownership: one `@`, dot-separated non-empty domain labels, nothing
/// invisible.
fn is_email_shaped(address: &str) -> bool {
    let Some((local, domain)) = address.split_once('@') else {
        return false;
    };
    let labels: Vec<&str> = domain.split('.').collect();
    !local.is_empty()
        && labels.len() >= 2
        && labels.iter().all(|label| !label.is_empty())
        && !address.chars().any(is_invisible)
        && !domain.contains('@')
}

/// A human-readable error for a trimmed address, or `None` if it is acceptable (Java Email.validationError).
pub fn email_validation_error(trimmed: &str) -> Option<&'static str> {
    let length = trimmed.encode_utf16().count();
    if !(3..=254).contains(&length) {
        return Some("Email must be 3-254 characters.");
    }
    if is_email_shaped(trimmed) {
        return None;
    }
    Some("Not a valid email address.")
}

/// Trim, then lower case (Java Logins.normalize).
pub fn normalize_login(raw: &str) -> String {
    raw.trim().to_lowercase()
}

/// A human-readable error for an already-normalized login, or `None` if valid.
pub fn login_validation_error(normalized: &str) -> Option<&'static str> {
    if normalized.is_empty() {
        return Some("Login name is required.");
    }
    let allowed = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-');
    if (3..=32).contains(&normalized.len()) && normalized.chars().all(allowed) {
        return None;
    }
    Some("Login name must be 3-32 characters: lowercase letters, digits, dot, underscore, or hyphen.")
}

rules! {
    /// The rule a new password must meet wherever it is chosen: profile, invitation or reset.
    pub fn new_password(password: &str, confirmation: &str) -> Result<(), &'static str> {
        long_enough: password.encode_utf16().count() >= PASSWORD_MIN_LENGTH => "Password must be at least 8 characters.",
        fits_bcrypt: crypto::fits_bcrypt(password) => PASSWORD_TOO_LONG,
        confirmed:   password == confirmation => "Passwords do not match.",
    }
}

// ---- tokens -----------------------------------------------------------------------------------------------------

text_enum! {
    /// `user_tokens.context`: what a stored token is good for.
    TokenContext {
        EmailVerify => "EMAIL_VERIFY",
        EmailVerifyCode => "EMAIL_VERIFY_CODE",
        Session => "SESSION",
        MfaPending => "MFA_PENDING",
        ResumeCommunication => "RESUME_COMMUNICATION",
        Invite => "INVITE",
        PasswordReset => "PASSWORD_RESET",
        PasswordResetProven => "PASSWORD_RESET_PROVEN",
        TwoStepReset => "TWO_STEP_RESET",
        AdminReset => "ADMIN_RESET",
        AdminResetTwoStep => "ADMIN_RESET_TWO_STEP",
        AdminResetProven => "ADMIN_RESET_PROVEN",
        TwoStepUnproven => "TWO_STEP_UNPROVEN",
    }
}

/// Every `user_tokens` row a reset link can leave behind, in one list so no caller forgets one.
pub const RESET_LINK_CONTEXTS: [TokenContext; 6] = [
    TokenContext::PasswordReset,
    TokenContext::PasswordResetProven,
    TokenContext::TwoStepReset,
    TokenContext::AdminReset,
    TokenContext::AdminResetTwoStep,
    TokenContext::AdminResetProven,
];

pub fn delete_tokens_of(db: &Connection, user_id: i64, context: TokenContext) -> Result<usize> {
    exec(
        db,
        "DELETE FROM user_tokens WHERE user_id = ?1 AND context = ?2",
        params![user_id, context],
    )
}

/// The user a live token of `context` belongs to and when it was issued.
pub fn find_token(db: &Connection, plaintext: &str, context: TokenContext) -> Result<Option<(i64, Ts)>> {
    one(
        db,
        "SELECT user_id, inserted_at FROM user_tokens WHERE token = ?1 AND context = ?2",
        params![crypto::token_hash(plaintext), context],
    )
}

/// Spends a token: true when exactly this call deleted it.
pub fn spend_token(db: &Connection, plaintext: &str, context: TokenContext) -> Result<bool> {
    let deleted = exec(
        db,
        "DELETE FROM user_tokens WHERE token = ?1 AND context = ?2",
        params![crypto::token_hash(plaintext), context],
    )?;
    Ok(deleted == 1)
}

/// Spends a token only while it is younger than the caller's limit; the row count is the verdict.
pub fn spend_token_issued_since(db: &Connection, plaintext: &str, context: TokenContext, since: Ts) -> Result<bool> {
    let deleted = exec(
        db,
        "DELETE FROM user_tokens WHERE token = ?1 AND context = ?2 AND inserted_at >= ?3",
        params![crypto::token_hash(plaintext), context, since],
    )?;
    Ok(deleted == 1)
}

/// Call beside whatever changes the credentials, in its transaction, so a link issued before the change
/// cannot be used after it.
pub fn delete_reset_links(tx: &Transaction<'_>, user_id: i64) -> Result<()> {
    for context in RESET_LINK_CONTEXTS {
        delete_tokens_of(tx, user_id, context)?;
    }
    Ok(())
}

/// The TWO_STEP_UNPROVEN marker: set when a reset link changed the password of an account with two-step
/// sign-in and never asked for the second factor, cleared once one is proved. One row per user; the token is
/// random and never read.
pub fn mark_two_step_unproven(tx: &Transaction<'_>, user_id: i64, now: Ts) -> Result<()> {
    clear_two_step_unproven(tx, user_id)?;
    issue_token(tx, user_id, TokenContext::TwoStepUnproven.name(), None, now).map(|_| ())
}

pub fn clear_two_step_unproven(tx: &Transaction<'_>, user_id: i64) -> Result<()> {
    delete_tokens_of(tx, user_id, TokenContext::TwoStepUnproven).map(|_| ())
}

pub fn is_two_step_unproven(db: &Connection, user_id: i64) -> Result<bool> {
    crate::tenancy::value(
        db,
        "SELECT EXISTS(SELECT 1 FROM user_tokens WHERE user_id = ?1 AND context = 'TWO_STEP_UNPROVEN')",
        [user_id],
    )
}

// ---- the pending second step ------------------------------------------------------------------------------------

/// The user behind a live pending token, or `None` when it is unknown, stale or the account is gone.
pub fn resolve_pending_second_factor(db: &Connection, pending_token: &str, now: Ts) -> Result<Option<User>> {
    let Some((user_id, issued_at)) = find_token(db, pending_token, TokenContext::MfaPending)? else {
        return Ok(None);
    };
    if issued_at.plus(MFA_PENDING_TTL).is_before(now) {
        return Ok(None);
    }
    Ok(find_user(db, user_id)?.filter(User::is_usable))
}

/// Consumes the pending token and issues the session the second step earned, or `None` if it expired. Two
/// callers that both saw the row live do not both walk away with a session.
pub fn complete_second_factor(tx: &Transaction<'_>, pending_token: &str, amr: Amr, now: Ts) -> Result<Option<String>> {
    let Some((user_id, issued_at)) = find_token(tx, pending_token, TokenContext::MfaPending)? else {
        return Ok(None);
    };
    if issued_at.plus(MFA_PENDING_TTL).is_before(now) || !spend_token(tx, pending_token, TokenContext::MfaPending)? {
        return Ok(None);
    }
    // A code or backup code was just proved, so a password set from a bare link is now backed by it.
    clear_two_step_unproven(tx, user_id)?;
    issue_session(tx, user_id, amr, now).map(Some)
}

// ---- registration, email, invitation ----------------------------------------------------------------------------

pub const EMAIL_VERIFY_TTL: Duration = Duration::from_secs(7 * 86_400);

/// A verification the caller must mail (template REGISTER_VERIFY): the link token and the typed code.
#[derive(Clone, Debug, PartialEq)]
pub struct Verification {
    /// The address as typed.
    pub email: String,
    pub link_token: String,
    pub code: String,
}

pub struct NewAccount<'a> {
    pub login: &'a str,
    /// As typed, already validated; `None` registers without one.
    pub email: Option<&'a str>,
    pub hashed_password: &'a str,
    pub timezone: &'a str,
    pub locale: &'a str,
}

fn issue_verification(tx: &Transaction<'_>, user_id: i64, email: &str, now: Ts) -> Result<Verification> {
    let link_token = issue_token(tx, user_id, "EMAIL_VERIFY", Some(email), now)?;
    let code = crypto::typed_code(crypto::TYPED_CODE_LENGTH);
    exec(
        tx,
        "INSERT INTO user_tokens (user_id, token, context, sent_to, inserted_at) VALUES (?1, ?2, 'EMAIL_VERIFY_CODE', ?3, ?4)",
        params![user_id, crypto::token_hash(&code), email, now],
    )?;
    Ok(Verification {
        email: email.to_string(),
        link_token,
        code,
    })
}

/// Creates the account; with an email, also the verification to mail. Group membership is not given here.
pub fn register(tx: &Transaction<'_>, account: &NewAccount<'_>, now: Ts) -> Result<(User, Option<Verification>)> {
    const SQL: &str = "INSERT INTO users (login, external_id, email_canonical, email_original, hashed_password,
        timezone, locale, inserted_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?8)";
    let user_id = insert(
        tx,
        SQL,
        params![
            account.login,
            crypto::global_id(),
            account.email.map(str::to_lowercase),
            account.email,
            account.hashed_password,
            account.timezone,
            account.locale,
            now
        ],
    )?;
    let verification = account
        .email
        .map(|email| issue_verification(tx, user_id, email, now))
        .transpose()?;
    let user = find_user(tx, user_id)?.context("the account just registered is missing")?;
    Ok((user, verification))
}

#[derive(Clone, Debug, PartialEq)]
pub enum EmailVerification {
    Verified(User),
    AlreadyVerified(User),
    /// Another verified account already owns this address.
    EmailTaken,
    Invalid,
}

/// Redeems the mailed link token.
pub fn verify_email(tx: &Transaction<'_>, link_token: &str, now: Ts) -> Result<EmailVerification> {
    verify_by(tx, link_token, TokenContext::EmailVerify, now)
}

/// Redeems the typed code, however it was typed.
pub fn verify_email_code(tx: &Transaction<'_>, submitted: &str, now: Ts) -> Result<EmailVerification> {
    let normalized = crypto::normalize_typed_code(submitted);
    if normalized.chars().count() != crypto::TYPED_CODE_LENGTH {
        return Ok(EmailVerification::Invalid);
    }
    verify_by(tx, &normalized, TokenContext::EmailVerifyCode, now)
}

/// A token proves the inbox it was mailed to and nothing else: it verifies the account's address only while
/// that is still the address in its `sent_to`, and it is spent by doing so.
fn verify_by(tx: &Transaction<'_>, token: &str, context: TokenContext, now: Ts) -> Result<EmailVerification> {
    let row: Option<(i64, Option<String>, Ts)> = one(
        tx,
        "SELECT user_id, sent_to, inserted_at FROM user_tokens WHERE token = ?1 AND context = ?2",
        params![crypto::token_hash(token), context],
    )?;
    let Some((user_id, sent_to, _)) = row.filter(|(_, _, issued_at)| !issued_at.plus(EMAIL_VERIFY_TTL).is_before(now))
    else {
        return Ok(EmailVerification::Invalid);
    };
    let user = find_user(tx, user_id)?.filter(|user| user.deleted_at.is_none());
    let Some((user, canonical)) = user.and_then(|user| user.email.clone().map(|(canonical, _)| (user, canonical)))
    else {
        return Ok(EmailVerification::Invalid);
    };
    if sent_to.map(|address| address.to_lowercase()) != Some(canonical.clone()) {
        return Ok(EmailVerification::Invalid);
    }
    if user.email_verified_at.is_some() {
        return Ok(EmailVerification::AlreadyVerified(user));
    }
    if find_by_verified_email(tx, &canonical)?.is_some_and(|owner| owner.id != user.id) {
        return Ok(EmailVerification::EmailTaken);
    }
    if !spend_token(tx, token, context)? {
        return Ok(EmailVerification::Invalid);
    }
    exec(
        tx,
        "UPDATE users SET email_verified_at = ?2, updated_at = ?2
         WHERE id = ?1 AND email_verified_at IS NULL AND deleted_at IS NULL",
        params![user.id, now],
    )?;
    // The address is proved: nobody else keeps it as a pending one.
    exec(
        tx,
        "UPDATE users SET email_canonical = NULL, email_original = NULL, updated_at = ?3
         WHERE email_canonical = ?1 AND email_verified_at IS NULL AND id != ?2",
        params![canonical, user.id, now],
    )?;
    let verified = find_user(tx, user.id)?.context("the account just verified is missing")?;
    Ok(EmailVerification::Verified(verified))
}

/// Sets (or replaces) the pending address, clears any earlier verification and ends every reset link: they
/// were issued for the address that proved the account. The verification links and codes of the earlier
/// address go too. Returns the verification to mail.
pub fn add_or_replace_email(tx: &Transaction<'_>, user_id: i64, email: &str, now: Ts) -> Result<Verification> {
    set_pending_email(tx, user_id, email, now)?;
    delete_reset_links(tx, user_id)?;
    for context in [TokenContext::EmailVerify, TokenContext::EmailVerifyCode] {
        delete_tokens_of(tx, user_id, context)?;
    }
    issue_verification(tx, user_id, email, now)
}

fn set_pending_email(tx: &Transaction<'_>, user_id: i64, email: &str, now: Ts) -> Result<()> {
    exec(
        tx,
        "UPDATE users SET email_canonical = ?2, email_original = ?3, email_verified_at = NULL, updated_at = ?4
         WHERE id = ?1 AND deleted_at IS NULL",
        params![user_id, email.to_lowercase(), email, now],
    )?;
    Ok(())
}

/// A fresh link and code for the same pending address; `None` when there is nothing to verify. The reset
/// links stay: nothing that proves the account changed.
/// The address the user has yet to verify, as typed.
pub fn pending_email(db: &Connection, user_id: i64) -> Result<Option<String>> {
    Ok(find_user(db, user_id)?
        .filter(|user| user.email_verified_at.is_none())
        .and_then(|user| user.email)
        .map(|(_, original)| original))
}

pub fn resend_verification(tx: &Transaction<'_>, user_id: i64, now: Ts) -> Result<Option<Verification>> {
    let Some(original) = pending_email(tx, user_id)? else {
        return Ok(None);
    };
    set_pending_email(tx, user_id, &original, now)?;
    issue_verification(tx, user_id, &original, now).map(Some)
}

pub struct AcceptInvitation<'a> {
    pub token: &'a str,
    pub hashed_password: &'a str,
    /// Only read for a login-only invite; blank is none.
    pub email: Option<&'a str>,
}

/// `None` for an unknown invitation token. An emailed invite is verified by accepting it; a login-only one
/// that supplies an address gets the same verification as self-registration, to be mailed by the caller.
pub fn accept_invitation(
    tx: &Transaction<'_>,
    accept: &AcceptInvitation<'_>,
    now: Ts,
) -> Result<Option<(User, Option<Verification>)>> {
    let Some((user_id, _)) = find_token(tx, accept.token, TokenContext::Invite)? else {
        return Ok(None);
    };
    let existing = find_user(tx, user_id)?.context("the invited account is missing")?;
    let mut verification = None;
    if existing.email.is_some() {
        exec(
            tx,
            "UPDATE users SET hashed_password = ?2, email_verified_at = ?3, updated_at = ?3
             WHERE id = ?1 AND deleted_at IS NULL",
            params![user_id, accept.hashed_password, now],
        )?;
    } else {
        exec(
            tx,
            "UPDATE users SET hashed_password = ?2, updated_at = ?3 WHERE id = ?1 AND deleted_at IS NULL",
            params![user_id, accept.hashed_password, now],
        )?;
        if let Some(email) = accept.email.map(str::trim).filter(|email| !email.is_empty()) {
            exec(
                tx,
                "UPDATE users SET email_canonical = ?2, email_original = ?3, updated_at = ?4
                 WHERE id = ?1 AND deleted_at IS NULL",
                params![user_id, email.to_lowercase(), email, now],
            )?;
            verification = Some(issue_verification(tx, user_id, email, now)?);
        }
    }
    spend_token(tx, accept.token, TokenContext::Invite)?;
    let user = find_user(tx, user_id)?.context("the invited account is missing")?;
    Ok(Some((user, verification)))
}

/// Whether the invitation is a login-only one, whose form also asks for an email.
pub fn invite_needs_email(db: &Connection, token: &str) -> Result<bool> {
    let Some((user_id, _)) = find_token(db, token, TokenContext::Invite)? else {
        return Ok(false);
    };
    Ok(find_user(db, user_id)?.is_some_and(|user| user.email.is_none()))
}

// ---- password and preferences -----------------------------------------------------------------------------------

/// True when the account was updated.
pub fn update_preferences(db: &Connection, user_id: i64, timezone: &str, locale: &str, now: Ts) -> Result<bool> {
    let changed = exec(
        db,
        "UPDATE users SET timezone = ?2, locale = ?3, updated_at = ?4 WHERE id = ?1 AND deleted_at IS NULL",
        params![user_id, timezone, locale, now],
    )?;
    Ok(changed == 1)
}

/// Whether `password` is the account's. Slow: bcrypt on the blocking pool, outside any transaction.
pub async fn verify_password(org: &std::sync::Arc<Org>, user_id: i64, password: &str) -> Result<bool> {
    let user = org.read(move |db| find_user(db, user_id)).await?;
    let Some(hash) = user
        .filter(|user| user.deleted_at.is_none())
        .and_then(|user| user.hashed_password)
    else {
        return Ok(false);
    };
    let typed = password.to_string();
    tokio::task::spawn_blocking(move || crypto::verify_password(&typed, &hash))
        .await
        .context("password check panicked")
}

/// Stores a new password hash. Any reset link asked for before the change does not outlive the old password,
/// nor does API access approved under it, and the session that got here passed two-step sign-in.
pub fn set_password(tx: &Transaction<'_>, user_id: i64, hashed_password: &str, now: Ts) -> Result<()> {
    exec(
        tx,
        "UPDATE users SET hashed_password = ?2, updated_at = ?3 WHERE id = ?1 AND deleted_at IS NULL",
        params![user_id, hashed_password, now],
    )?;
    delete_reset_links(tx, user_id)?;
    crate::oidc::revoke_grants_of_user(tx, user_id, now)?;
    clear_two_step_unproven(tx, user_id)
}

/// A signed-in person's own password change: the current password, the new one and where the request came from.
pub struct PasswordChange<'a> {
    pub user_id: i64,
    pub current: &'a str,
    pub new: &'a str,
    pub meta: RequestMeta,
}

/// Changes the password when `current` is right, with a "Password changed" security event; false otherwise.
/// `cost` is the bcrypt cost of the new hash.
pub async fn change_password(
    org: &std::sync::Arc<Org>,
    change: PasswordChange<'_>,
    cost: u32,
    now: Ts,
) -> Result<bool> {
    let user_id = change.user_id;
    if !verify_password(org, user_id, change.current).await? {
        return Ok(false);
    }
    let new = change.new.to_string();
    let hashed = tokio::task::spawn_blocking(move || crypto::hash_password(&new, cost))
        .await
        .context("password hashing panicked")??;
    let meta = change.meta;
    org.write(move |tx| {
        set_password(tx, user_id, &hashed, now)?;
        super::events::record(tx, user_id, SecurityEventType::PasswordChanged, None, &meta, now)
    })
    .await?;
    Ok(true)
}

// ---- security events --------------------------------------------------------------------------------------------

macro_rules! security_events {
    ($($variant:ident => ($name:literal, $label:literal $(,)?)),+ $(,)?) => {
        /// `security_events.event_type` and its label (Java SecurityEventType).
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum SecurityEventType { $($variant),+ }

        impl SecurityEventType {
            pub fn name(self) -> &'static str {
                match self { $(Self::$variant => $name),+ }
            }

            /// None for a name a newer version wrote.
            pub fn parse(name: &str) -> Option<Self> {
                match name { $($name => Some(Self::$variant),)+ _ => None }
            }

            pub fn label(self) -> &'static str {
                match self { $(Self::$variant => $label),+ }
            }
        }
    };
}

security_events! {
    PasswordSignIn => ("PASSWORD_SIGN_IN", "Signed in with a password"),
    MfaSuccess => ("MFA_SUCCESS", "Signed in with a second factor"),
    MfaFailure => ("MFA_FAILURE", "Second factor rejected"),
    BackupCodeUsed => ("BACKUP_CODE_USED", "Signed in with a backup code"),
    BackupCodesGenerated => ("BACKUP_CODES_GENERATED", "Backup codes generated"),
    BackupCodesConfirmed => ("BACKUP_CODES_CONFIRMED", "Backup codes confirmed"),
    FactorAdded => ("FACTOR_ADDED", "Authenticator added"),
    FactorRemoved => ("FACTOR_REMOVED", "Authenticator removed"),
    SecurityKeyAdded => ("SECURITY_KEY_ADDED", "Security key added"),
    SecurityKeyRemoved => ("SECURITY_KEY_REMOVED", "Security key removed"),
    PasskeyAdded => ("PASSKEY_ADDED", "Passkey added"),
    PasskeyRemoved => ("PASSKEY_REMOVED", "Passkey removed"),
    SecurityKeyCounterWarning => (
        "SECURITY_KEY_COUNTER_WARNING",
        "Key refused: it may have been copied",
    ),
    PasswordResetRequested => ("PASSWORD_RESET_REQUESTED", "Password reset requested"),
    PasswordReset => ("PASSWORD_RESET", "Password reset"),
    PasswordChanged => ("PASSWORD_CHANGED", "Password changed"),
    ResetCodeAccepted => ("RESET_CODE_ACCEPTED", "Second factor passed for a password reset"),
    ResetBackupCodeUsed => ("RESET_BACKUP_CODE_USED", "Backup code used for a password reset"),
    DelegationCodeAccepted => (
        "DELEGATION_CODE_ACCEPTED",
        "Second factor passed to sign in as someone else",
    ),
    DelegationBackupCodeUsed => (
        "DELEGATION_BACKUP_CODE_USED",
        "Backup code used to sign in as someone else",
    ),
    TwoStepResetRequested => ("TWO_STEP_RESET_REQUESTED", "Two-step reset requested"),
    TwoStepReset => ("TWO_STEP_RESET", "Two-step sign-in reset"),
    AdminTwoStepReset => ("ADMIN_TWO_STEP_RESET", "Two-step sign-in reset by an administrator"),
    AdminFactorRemoved => ("ADMIN_FACTOR_REMOVED", "Authenticator removed by an administrator"),
    AdminSecurityKeyRemoved => (
        "ADMIN_SECURITY_KEY_REMOVED",
        "Security key removed by an administrator",
    ),
    AdminPasskeyRemoved => ("ADMIN_PASSKEY_REMOVED", "Passkey removed by an administrator"),
    AdminResetLinkIssued => ("ADMIN_RESET_LINK_ISSUED", "Reset link issued by an administrator"),
    RecoveryPolicyChanged => ("RECOVERY_POLICY_CHANGED", "Account recovery policy changed"),
    DelegationPolicyChanged => ("DELEGATION_POLICY_CHANGED", "Account sharing policy changed"),
    VaultUserMekWrapFetched => ("VAULT_USER_MEK_WRAP_FETCHED", "Password manager unlock attempted"),
    VaultUnlockFailed => ("VAULT_UNLOCK_FAILED", "Password manager unlock failed"),
    TwoStepSkipped => ("TWO_STEP_SKIPPED", "Two-step sign-in set-up skipped"),
    TwoStepPolicyChanged => ("TWO_STEP_POLICY_CHANGED", "Two-step sign-in policy changed"),
    ClientRegistrationChanged => (
        "CLIENT_REGISTRATION_CHANGED",
        "Dynamic client registration changed",
    ),
}

/// Where a request came from, as recorded with what it did: the socket address and the User-Agent.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct RequestMeta {
    pub source_ip: Option<String>,
    pub user_agent: Option<String>,
}

pub struct NewSecurityEvent<'a> {
    pub user_id: i64,
    /// The login at the time; stays readable after the account is gone.
    pub subject: &'a str,
    pub event_type: SecurityEventType,
    pub detail: Option<&'a str>,
    pub meta: &'a RequestMeta,
}

pub fn record_security_event(db: &Connection, event: &NewSecurityEvent<'_>, now: Ts) -> Result<()> {
    let sql = "INSERT INTO security_events (user_id, subject, event_type, detail, source_ip, user_agent, occurred_at)
        VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)";
    insert(
        db,
        sql,
        params![
            event.user_id,
            event.subject,
            event.event_type.name(),
            event.detail,
            event.meta.source_ip,
            event.meta.user_agent,
            now
        ],
    )?;
    Ok(())
}

// ---- password sign-in -------------------------------------------------------------------------------------------

pub enum SignIn {
    /// Unknown account, wrong password, no password yet, deleted or suspended: one answer for all of them.
    InvalidCredentials,
    Session {
        user: User,
        session_token: String,
    },
    /// The account has a second factor: a five-minute pending token instead of a session.
    SecondFactorRequired {
        user: User,
        pending_token: String,
    },
}

/// Checks a password and opens a session, or the pending second step when the account has a factor.
/// The bcrypt work runs outside any transaction, and at full cost for an unknown account too.
pub async fn authenticate(org: &std::sync::Arc<Org>, identifier: &str, password: &str, now: Ts) -> Result<SignIn> {
    let lookup = identifier.to_string();
    let user = org.read(move |db| find_by_identifier(db, &lookup)).await?;
    let stored = user.as_ref().and_then(|user| user.hashed_password.clone());
    let (typed, hash, known) = (
        password.to_string(),
        stored
            .clone()
            .unwrap_or_else(|| crypto::DUMMY_PASSWORD_HASH.to_string()),
        stored.is_some(),
    );
    let matches = tokio::task::spawn_blocking(move || crypto::verify_password(&typed, &hash) && known)
        .await
        .context("password check panicked")?;
    let Some(user) = user.filter(|user| matches && user.is_usable()) else {
        return Ok(SignIn::InvalidCredentials);
    };
    let user_id = user.id;
    let issued = org
        .write(move |tx| {
            if crate::mfa::requires_second_factor(tx, user_id)? {
                exec(
                    tx,
                    "DELETE FROM user_tokens WHERE user_id = ?1 AND context = 'MFA_PENDING'",
                    [user_id],
                )?;
                return Ok((true, issue_token(tx, user_id, "MFA_PENDING", None, now)?));
            }
            Ok((false, issue_session(tx, user_id, Amr::Password, now)?))
        })
        .await?;
    Ok(match issued {
        (true, pending_token) => SignIn::SecondFactorRequired { user, pending_token },
        (false, session_token) => SignIn::Session { user, session_token },
    })
}

/// Ends the session behind a cookie and tells the protocol cores, which end what hung on it. A failing
/// listener is logged; the session is ended regardless.
pub async fn logout(org: &std::sync::Arc<Org>, cookie: &str) -> Result<()> {
    let cookie = cookie.to_string();
    let Some((user_id, session_token_id)) = org.write(move |tx| end_session(tx, &cookie)).await? else {
        return Ok(());
    };
    for (listener, outcome) in [
        (
            "oidc",
            crate::oidc::sessions_ended(org, user_id, &[session_token_id]).await,
        ),
        (
            "saml",
            crate::saml::sessions_ended(org, user_id, &[session_token_id]).await,
        ),
    ] {
        if let Err(error) = outcome {
            tracing::warn!(
                "session termination listener {listener} failed for user {user_id}; the session is still ended: {error:#}"
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::testing::{self, now};

    fn account<'a>(login: &'a str, email: Option<&'a str>) -> NewAccount<'a> {
        NewAccount {
            login,
            email,
            hashed_password: "$2a$04$x",
            timezone: "Europe/Warsaw",
            locale: "pl",
        }
    }

    #[test]
    fn should_accept_loose_emails_and_refuse_hidden_characters_and_bad_shapes() {
        // given
        let addresses = [
            "ada@example.com",
            "o'brien+tag@x.io",
            "a@b",
            "a@@b.io",
            "ada@.io",
            "ada@x..io",
            "ada lovelace@x.io",
            "ada\u{200B}@x.io",
            "ada@x.io\u{00A0}",
            "@x.io",
            "ab",
        ];
        // when
        let errors = addresses.map(email_validation_error);
        // then
        let invalid = Some("Not a valid email address.");
        assert_eq!(
            errors,
            [
                None,
                None,
                invalid,
                invalid,
                invalid,
                invalid,
                invalid,
                invalid,
                invalid,
                invalid,
                Some("Email must be 3-254 characters.")
            ]
        );
    }

    #[test]
    fn should_validate_logins_and_new_passwords() {
        // given
        let logins = ["ada", "a.b_c-9", "", "ab", "Ada", "ada lovelace", &"a".repeat(33)];
        let long = "ż".repeat(37);
        // when
        let login_errors = logins.map(|login| login_validation_error(login).is_some());
        let passwords = [
            new_password("short", "short"),
            new_password(&long, &long),
            new_password("long enough", "different"),
            new_password("long enough", "long enough"),
        ];
        // then
        assert_eq!(login_errors, [false, false, true, true, true, true, true]);
        assert_eq!(normalize_login("  Ada "), "ada");
        assert_eq!(
            passwords,
            [
                Err("Password must be at least 8 characters."),
                Err(PASSWORD_TOO_LONG),
                Err("Passwords do not match."),
                Ok(())
            ]
        );
        assert_eq!(new_password::RULES, ["long_enough", "fits_bcrypt", "confirmed"]);
    }

    #[tokio::test]
    async fn should_register_with_an_email_and_verify_it_by_link_or_typed_code_once() {
        // given
        let t = testing::org().await;
        // when
        let facts = t
            .org
            .write(|tx| {
                let (ada, mail) = register(tx, &account("ada", Some("Ada@Example.com")), now())?;
                let mail = mail.unwrap();
                let (bob, none) = register(tx, &account("bob", None), now())?;
                let typed = format!(" {}-{} ", &mail.code[..4], mail.code[4..].to_lowercase());
                Ok((
                    ada.clone(),
                    bob.email.is_none() && none.is_none(),
                    verify_email_code(tx, "123", now())?,
                    verify_email(tx, "unknown", now())?,
                    verify_email_code(tx, &typed, now())?,
                    verify_email(tx, &mail.link_token, now())?,
                    verify_email(
                        tx,
                        &mail.link_token,
                        now().plus(EMAIL_VERIFY_TTL).plus(Duration::from_secs(1)),
                    )?,
                    find_by_login_or_email(tx, "ADA@example.com")?.map(|user| user.id),
                ))
            })
            .await
            .unwrap();
        // then
        let ada = facts.0;
        assert_eq!(
            (ada.email.clone(), ada.timezone.as_str(), ada.locale.as_str()),
            (
                Some(("ada@example.com".into(), "Ada@Example.com".into())),
                "Europe/Warsaw",
                "pl"
            )
        );
        assert!(facts.1);
        assert_eq!(
            (facts.2, facts.3),
            (EmailVerification::Invalid, EmailVerification::Invalid)
        );
        assert!(matches!(facts.4, EmailVerification::Verified(ref user) if user.has_verified_email()));
        assert!(matches!(facts.5, EmailVerification::AlreadyVerified(_)));
        assert_eq!(facts.6, EmailVerification::Invalid);
        assert_eq!(facts.7, Some(ada.id));
    }

    #[tokio::test]
    async fn should_find_a_login_typed_as_an_address_unless_someone_has_it_as_a_verified_email() {
        // given Tom, invited by email, replaced his address and has not verified the new one yet;
        // Ada has a verified email that is also someone else's login
        let t = testing::org().await;
        let (tom, ada) = t
            .org
            .write(|tx| {
                let tom = testing::user(tx, "Tom.Becker@acme.example");
                set_pending_email(tx, tom, "tom@new.example", now())?;
                let ada = testing::user(tx, "ada");
                exec(
                    tx,
                    "UPDATE users SET email_canonical = 'shared@acme.example' WHERE id = ?1",
                    [ada],
                )?;
                testing::user(tx, "shared@acme.example");
                testing::user(tx, "Łukasz.Nowak@acme.example");
                testing::user(tx, "Dup@acme.example");
                testing::user(tx, "dup@acme.example");
                Ok((tom, ada))
            })
            .await
            .unwrap();
        // when
        let (by_login, by_email, accented, ambiguous) = t
            .org
            .read(|db| {
                let by_login = find_by_identifier(db, " tom.becker@ACME.example ")?.map(|user| user.id);
                let by_email = find_by_identifier(db, "shared@acme.example")?.map(|user| user.id);
                let accented = find_by_identifier(db, "łukasz.nowak@acme.example")?.map(|user| user.login);
                let ambiguous = find_by_identifier(db, "dup@acme.example")?.map(|user| user.login);
                Ok((by_login, by_email, accented, ambiguous))
            })
            .await
            .unwrap();
        // then
        assert_eq!(by_login, Some(tom));
        assert_eq!(by_email, Some(ada));
        assert_eq!(accented.as_deref(), Some("Łukasz.Nowak@acme.example"));
        assert_eq!(ambiguous, None, "two logins that differ only in case match neither");
    }

    #[tokio::test]
    async fn should_verify_only_the_address_a_token_was_sent_to_and_spend_it() {
        // given
        let t = testing::org().await;
        // when
        let (replayed, pending, verified, again, tokens_left) = t
            .org
            .write(|tx| {
                let (ada, _) = register(tx, &account("ada", None), now())?;
                let earlier = add_or_replace_email(tx, ada.id, "me@attacker.test", now())?;
                let mailed = add_or_replace_email(tx, ada.id, "Ceo@Victim.test", now())?;
                let replayed = [
                    verify_email(tx, &earlier.link_token, now())?,
                    verify_email_code(tx, &earlier.code, now())?,
                ];
                let pending = find_user(tx, ada.id)?.is_some_and(|ada| ada.has_verified_email());
                let verified = verify_email(tx, &mailed.link_token, now())?;
                let again = verify_email(tx, &mailed.link_token, now())?;
                let tokens_left = crate::tenancy::value::<i64>(
                    tx,
                    "SELECT count(*) FROM user_tokens WHERE user_id = ?1 AND context IN ('EMAIL_VERIFY', 'EMAIL_VERIFY_CODE')",
                    [ada.id],
                )?;
                Ok((replayed, pending, verified, again, tokens_left))
            })
            .await
            .unwrap();
        // then
        assert_eq!(replayed, [EmailVerification::Invalid, EmailVerification::Invalid]);
        assert!(!pending);
        assert!(matches!(verified, EmailVerification::Verified(ref user) if user.has_verified_email()));
        assert_eq!(again, EmailVerification::Invalid);
        // the earlier address's pair went with the address; of the mailed pair only the unspent code is left
        assert_eq!(tokens_left, 1);
    }

    #[tokio::test]
    async fn should_refuse_an_address_someone_verified_and_clear_it_from_others_once_verified() {
        // given
        let t = testing::org().await;
        // when
        let (taken, cleared, resent, links_left) = t
            .org
            .write(|tx| {
                let (ada, _) = register(tx, &account("ada", None), now())?;
                let (bob, _) = register(tx, &account("bob", None), now())?;
                let for_owner = add_or_replace_email(tx, ada.id, "Owner@example.com", now())?;
                let taken = verify_email(tx, &for_owner.link_token, now())?;
                issue_token(tx, ada.id, "PASSWORD_RESET", None, now())?;
                let shared = add_or_replace_email(tx, ada.id, "new@example.com", now())?;
                let links_left = find_user(tx, ada.id)?
                    .map(|_| {
                        crate::tenancy::value::<i64>(
                            tx,
                            "SELECT count(*) FROM user_tokens WHERE context = 'PASSWORD_RESET'",
                            [],
                        )
                    })
                    .transpose()?;
                add_or_replace_email(tx, bob.id, "new@example.com", now())?;
                let resent = resend_verification(tx, bob.id, now())?.map(|v| v.email);
                verify_email(tx, &shared.link_token, now())?;
                Ok((taken, find_user(tx, bob.id)?.unwrap().email, resent, links_left))
            })
            .await
            .unwrap();
        // then
        assert_eq!(taken, EmailVerification::EmailTaken);
        assert_eq!(cleared, None);
        assert_eq!(resent.as_deref(), Some("new@example.com"));
        assert_eq!(links_left, Some(0));
    }

    #[tokio::test]
    async fn should_accept_an_emailed_invitation_as_verified_and_a_login_one_with_a_pending_email() {
        // given
        let t = testing::org().await;
        // when
        let (emailed, by_login, needs, again) = t
            .org
            .write(|tx| {
                let invited = |login: &str, email: Option<&str>| -> Result<(i64, String)> {
                    let id = insert(
                        tx,
                        "INSERT INTO users (login, external_id, email_canonical, email_original, invited_at, inserted_at, updated_at)
                         VALUES (?1, ?2, ?3, ?3, ?4, ?4, ?4)",
                        params![login, crypto::global_id(), email, now()],
                    )?;
                    Ok((id, issue_token(tx, id, "INVITE", email, now())?))
                };
                let (_, mailed) = invited("eve@example.com", Some("eve@example.com"))?;
                let (_, handed) = invited("dan", None)?;
                let needs = [invite_needs_email(tx, &mailed)?, invite_needs_email(tx, &handed)?, invite_needs_email(tx, "nope")?];
                let accept = |token, email| AcceptInvitation { token, hashed_password: "$2a$04$y", email };
                let emailed = accept_invitation(tx, &accept(&mailed, Some("ignored@example.com")), now())?;
                let by_login = accept_invitation(tx, &accept(&handed, Some(" Dan@Example.com ")), now())?;
                let again = accept_invitation(tx, &accept(&handed, None), now())?;
                Ok((emailed, by_login, needs, again))
            })
            .await
            .unwrap();
        // then
        let (eve, eve_mail) = emailed.unwrap();
        let (dan, dan_mail) = by_login.unwrap();
        assert!(eve.has_verified_email() && eve_mail.is_none() && eve.status() == UserStatus::Active);
        assert_eq!(eve.email.unwrap().0, "eve@example.com");
        assert_eq!(
            (dan.email.clone().unwrap().1.as_str(), dan.has_verified_email()),
            ("Dan@Example.com", false)
        );
        assert_eq!(dan_mail.map(|v| v.email).as_deref(), Some("Dan@Example.com"));
        assert_eq!(needs, [false, true, false]);
        assert!(again.is_none());
    }

    #[tokio::test]
    async fn should_spend_the_pending_second_step_once_and_not_after_five_minutes() {
        // given
        let t = testing::org().await;
        let owner = t.owner_id;
        let late = now().plus(MFA_PENDING_TTL).plus(Duration::from_secs(1));
        // when
        let (pending_user, session, replay, stale, stale_user, unproven) = t
            .org
            .write(move |tx| {
                mark_two_step_unproven(tx, owner, now())?;
                let pending = issue_token(tx, owner, "MFA_PENDING", None, now())?;
                let old = issue_token(tx, owner, "MFA_PENDING", None, now())?;
                let pending_user = resolve_pending_second_factor(tx, &pending, now())?.map(|user| user.id);
                let stale_user = resolve_pending_second_factor(tx, &old, late)?;
                let session = complete_second_factor(tx, &pending, Amr::PasswordAndOtp, now())?;
                let replay = complete_second_factor(tx, &pending, Amr::PasswordAndOtp, now())?;
                let stale = complete_second_factor(tx, &old, Amr::PasswordAndOtp, late)?;
                Ok((
                    pending_user,
                    session,
                    replay,
                    stale,
                    stale_user,
                    is_two_step_unproven(tx, owner)?,
                ))
            })
            .await
            .unwrap();
        let resolved = t
            .org
            .read(move |db| resolve_session(db, &session.unwrap(), now()))
            .await
            .unwrap();
        // then
        assert_eq!(pending_user, Some(owner));
        assert_eq!(resolved.map(|s| s.user.id), Some(owner));
        assert!(replay.is_none() && stale.is_none() && stale_user.is_none() && !unproven);
    }

    #[tokio::test]
    async fn should_keep_ten_places_per_session_and_drop_expired_sessions_at_the_next_sign_in() {
        // given
        let t = testing::org().await;
        let owner = t.owner_id;
        // when: one session is seen with 25 different browsers, and the owner signs in again 61 days later
        let (kept, sessions, places) = t
            .org
            .write(move |tx| {
                let cookie = issue_session(tx, owner, Amr::Password, now())?;
                let session = resolve_session(tx, &cookie, now())?.context("no session")?;
                for n in 0..25 {
                    let seen = now().plus(Duration::from_secs(n));
                    let agent = format!("agent-{n}");
                    record_activity(tx, session.session_token_id, "10.0.0.1", &agent, seen)?;
                }
                let kept: Vec<(String,)> =
                    all(tx, "SELECT user_agent FROM session_activity ORDER BY last_seen_at", [])?;
                let later = now().plus(SESSION_TTL).plus(Duration::from_secs(86_400));
                issue_session(tx, owner, Amr::Password, later)?;
                let count =
                    |table: &str| crate::tenancy::value::<i64>(tx, &format!("SELECT count(*) FROM {table}"), []);
                Ok((
                    kept,
                    count("user_tokens WHERE context = 'SESSION'")?,
                    count("session_activity")?,
                ))
            })
            .await
            .unwrap();
        // then
        let kept: Vec<String> = kept.into_iter().map(|(agent,)| agent).collect();
        let newest: Vec<String> = (15..25).map(|n| format!("agent-{n}")).collect();
        assert_eq!(kept, newest);
        assert_eq!((sessions, places), (1, 0));
    }

    #[tokio::test]
    async fn should_revoke_api_grants_when_the_password_changes() {
        // given
        let t = testing::org().await;
        let owner = t.owner_id;
        let hash = crypto::hash_password("Old-Passw0rd!", 4).unwrap();
        t.org
            .write(move |tx| {
                exec(
                    tx,
                    "UPDATE users SET hashed_password = ?1 WHERE id = ?2",
                    params![hash, owner],
                )?;
                testing::api_grant(tx, owner);
                Ok(())
            })
            .await
            .unwrap();
        let live = || {
            t.org.read(|db| {
                crate::tenancy::value::<i64>(db, "SELECT count(*) FROM api_grants WHERE revoked_at IS NULL", [])
            })
        };
        // when
        let wrong = change_password(&t.org, own_change(owner, "nope"), 4, now())
            .await
            .unwrap();
        let after_wrong = live().await.unwrap();
        let right = change_password(&t.org, own_change(owner, "Old-Passw0rd!"), 4, now())
            .await
            .unwrap();
        // then
        assert!(!wrong && right);
        assert_eq!((after_wrong, live().await.unwrap()), (1, 0));
    }

    fn own_change(user_id: i64, current: &str) -> PasswordChange<'_> {
        PasswordChange {
            user_id,
            current,
            new: "New-Passw0rd!",
            meta: RequestMeta::default(),
        }
    }

    #[tokio::test]
    async fn should_change_the_password_only_with_the_current_one_and_end_reset_links() {
        // given
        let t = testing::org().await;
        let owner = t.owner_id;
        let hash = crypto::hash_password("Old-Passw0rd!", 4).unwrap();
        t.org
            .write(move |tx| {
                exec(
                    tx,
                    "UPDATE users SET hashed_password = ?1 WHERE id = ?2",
                    params![hash, owner],
                )?;
                issue_token(tx, owner, "ADMIN_RESET", None, now()).map(|_| ())
            })
            .await
            .unwrap();
        // when
        let wrong = change_password(&t.org, own_change(owner, "nope"), 4, now())
            .await
            .unwrap();
        let right = change_password(&t.org, own_change(owner, "Old-Passw0rd!"), 4, now())
            .await
            .unwrap();
        // then
        assert!(!wrong && right);
        assert!(verify_password(&t.org, owner, "New-Passw0rd!").await.unwrap());
        assert!(!verify_password(&t.org, 999, "New-Passw0rd!").await.unwrap());
        let links = t
            .org
            .read(move |db| {
                find_user(db, owner).map(|_| {
                    crate::tenancy::value::<i64>(
                        db,
                        "SELECT count(*) FROM user_tokens WHERE context = 'ADMIN_RESET'",
                        [],
                    )
                })
            })
            .await
            .unwrap()
            .unwrap();
        assert_eq!(links, 0);
    }
}

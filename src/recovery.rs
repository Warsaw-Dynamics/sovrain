//! Account recovery: the org's recovery policy, "forgot your password" links, an administrator's reset links
//! (the consuming half), and the reset of lost two-step sign-in by password plus a mailed link bound to the
//! browser. Java: org/recovery/** and org/accounts/{ResetLinks, UnprovenTwoStep, AdminResetScope}.
//!
//! Every token lives in `user_tokens` as a SHA-256, ages against `inserted_at`, and is spent by a conditional
//! DELETE whose row count is the verdict. The policy, the account and its address are read again at every
//! step: any of them may have changed since the mail went out.
//!
//! Second-factor work (checking a code, enrolling the replacement authenticator, backup codes, removing
//! factors) belongs to mfa.rs; the functions under "hooks into mfa.rs" at the end of this file call it.

use std::sync::{Arc, LazyLock};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use rusqlite::{Connection, Transaction, params};
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore};

use crate::crypto;
use crate::domain::accounts::{self, Amr, MFA_PENDING_TTL, NewSecurityEvent, RequestMeta, SecurityEventType, User};
use crate::mail::{self, MailResult, MailType};
use crate::mfa;
use crate::rules;
use crate::tenancy::{Org, Ts, all, exec, one, value};
use crate::web::{App, AppState};

// ---- policy -------------------------------------------------------------------------------------------------------

/// An org's account recovery policy (`org_account_recovery`, one row).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy {
    pub password_reset: bool,
    pub reset_requires_second_factor: bool,
    /// How long a self-service reset link works: 15, 30 or 60.
    pub reset_link_minutes: u32,
    /// Email as a backup factor: a user who knows the password resets lost two-step sign-in with a mailed link.
    pub email_two_step_reset: bool,
    /// Mail the org's admins when a user resets two-step sign-in by email.
    pub notify_admins: bool,
    pub end_other_sessions: bool,
    pub notify_user: bool,
}

impl Policy {
    /// In force while the org has no policy row.
    pub const DEFAULT: Policy = Policy {
        password_reset: true,
        reset_requires_second_factor: true,
        reset_link_minutes: 30,
        email_two_step_reset: false,
        notify_admins: true,
        end_other_sessions: true,
        notify_user: true,
    };

    pub fn reset_link_ttl(&self) -> Duration {
        Duration::from_secs(u64::from(self.reset_link_minutes) * 60)
    }
}

pub const RESET_LINK_MINUTES: [i64; 3] = [15, 30, 60];
pub const LONGEST_RESET_LINK: Duration = Duration::from_secs(longest(&RESET_LINK_MINUTES) * 60);

const fn longest(minutes: &[i64]) -> u64 {
    match minutes {
        [] => 0,
        [first, rest @ ..] => {
            let longest_of_rest = longest(rest);
            if *first as u64 > longest_of_rest {
                *first as u64
            } else {
                longest_of_rest
            }
        }
    }
}

/// Why `minutes` is not an offered reset link expiry; None when it is.
pub fn reset_link_minutes_problem(minutes: i64) -> Option<String> {
    if RESET_LINK_MINUTES.contains(&minutes) {
        return None;
    }
    Some(format!(
        "Reset link expiry must be 15, 30 or 60 minutes, got {minutes}."
    ))
}

pub fn load_policy(db: &Connection) -> Result<Policy> {
    type Row = (bool, bool, i64, bool, bool, bool, bool);
    let row: Option<Row> = one(
        db,
        "SELECT password_reset, reset_requires_second_factor, reset_link_minutes, email_two_step_reset,
                notify_admins, end_other_sessions, notify_user
         FROM org_account_recovery WHERE id = 1",
        [],
    )?;
    let Some((password_reset, requires, minutes, two_step, admins, sessions, user)) = row else {
        return Ok(Policy::DEFAULT);
    };
    if let Some(problem) = reset_link_minutes_problem(minutes) {
        bail!("org_account_recovery is unusable: {problem}");
    }
    Ok(Policy {
        password_reset,
        reset_requires_second_factor: requires,
        reset_link_minutes: minutes as u32,
        email_two_step_reset: two_step,
        notify_admins: admins,
        end_other_sessions: sessions,
        notify_user: user,
    })
}

pub fn save_policy(db: &Connection, policy: &Policy, now: Ts) -> Result<()> {
    if let Some(problem) = reset_link_minutes_problem(i64::from(policy.reset_link_minutes)) {
        bail!(problem);
    }
    exec(
        db,
        "INSERT INTO org_account_recovery (id, password_reset, reset_requires_second_factor, reset_link_minutes,
                                           email_two_step_reset, notify_admins, end_other_sessions, notify_user,
                                           updated_at)
         VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
         ON CONFLICT (id) DO UPDATE SET
             password_reset = excluded.password_reset,
             reset_requires_second_factor = excluded.reset_requires_second_factor,
             reset_link_minutes = excluded.reset_link_minutes,
             email_two_step_reset = excluded.email_two_step_reset,
             notify_admins = excluded.notify_admins,
             end_other_sessions = excluded.end_other_sessions,
             notify_user = excluded.notify_user,
             updated_at = excluded.updated_at",
        params![
            policy.password_reset,
            policy.reset_requires_second_factor,
            policy.reset_link_minutes,
            policy.email_two_step_reset,
            policy.notify_admins,
            policy.end_other_sessions,
            policy.notify_user,
            // Java writes Instant.toString() here, not the 9-digit form.
            now.to_java_string()
        ],
    )?;
    Ok(())
}

// ---- tokens -------------------------------------------------------------------------------------------------------

/// The `user_tokens.context` of a reset token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResetContext {
    /// A mailed self-service link; lives as long as the policy says.
    PasswordReset,
    /// A link whose second factor was just proved; carried only in a hidden form field.
    PasswordResetProven,
    /// An administrator's link; an account with two-step sign-in still passes it.
    AdminReset,
    /// An administrator's link that also removes every two-step method.
    AdminResetTwoStep,
    AdminResetProven,
}

impl ResetContext {
    pub fn name(self) -> &'static str {
        match self {
            ResetContext::PasswordReset => "PASSWORD_RESET",
            ResetContext::PasswordResetProven => "PASSWORD_RESET_PROVEN",
            ResetContext::AdminReset => "ADMIN_RESET",
            ResetContext::AdminResetTwoStep => "ADMIN_RESET_TWO_STEP",
            ResetContext::AdminResetProven => "ADMIN_RESET_PROVEN",
        }
    }
}

const TWO_STEP_RESET: &str = "TWO_STEP_RESET";
const TWO_STEP_UNPROVEN: &str = "TWO_STEP_UNPROVEN";
const MFA_PENDING: &str = "MFA_PENDING";
/// Every row a reset link can leave behind, in one list so no caller forgets one (Java ResetLinks.CONTEXTS).
pub const RESET_LINK_CONTEXTS: [&str; 6] = [
    "PASSWORD_RESET",
    "PASSWORD_RESET_PROVEN",
    TWO_STEP_RESET,
    "ADMIN_RESET",
    "ADMIN_RESET_TWO_STEP",
    "ADMIN_RESET_PROVEN",
];
/// Longer than a mailed self-service link: the administrator may hand it over in chat or in person.
pub const ADMIN_LINK_TTL: Duration = Duration::from_secs(24 * 3600);
pub const PROVEN_TTL: Duration = Duration::from_secs(10 * 60);
/// Issued tokens are 44 characters; anything much longer is not worth hashing.
const MAX_TOKEN_LENGTH: usize = 64;

/// A live reset token. `plaintext` is what the browser holds; only its hash is stored.
#[derive(Clone, PartialEq, Eq)]
pub struct ResetToken {
    pub plaintext: String,
    pub context: ResetContext,
    pub user_id: i64,
    pub sent_to: Option<String>,
}

impl std::fmt::Debug for ResetToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ResetToken[context={:?}, userId={}]", self.context, self.user_id)
    }
}

impl ResetToken {
    /// Issued by an administrator: no self-service switch gates it, and it needs no email.
    pub fn from_admin(&self) -> bool {
        matches!(
            self.context,
            ResetContext::AdminReset | ResetContext::AdminResetTwoStep | ResetContext::AdminResetProven
        )
    }

    /// The second factor was proved a moment ago, so this token may write the password.
    pub fn is_proven(&self) -> bool {
        matches!(
            self.context,
            ResetContext::PasswordResetProven | ResetContext::AdminResetProven
        )
    }

    /// The administrator's link that removes every two-step method along with the password.
    pub fn clears_two_step(&self) -> bool {
        self.context == ResetContext::AdminResetTwoStep
    }
}

fn is_bounded(plaintext: &str) -> bool {
    !plaintext.is_empty() && plaintext.chars().count() <= MAX_TOKEN_LENGTH
}

fn find_token(
    db: &Connection,
    plaintext: &str,
    context: ResetContext,
    ttl: Duration,
    now: Ts,
) -> Result<Option<ResetToken>> {
    if !is_bounded(plaintext) {
        return Ok(None);
    }
    let row: Option<(i64, Option<String>, Ts)> = one(
        db,
        "SELECT user_id, sent_to, inserted_at FROM user_tokens WHERE token = ?1 AND context = ?2",
        params![crypto::token_hash(plaintext), context.name()],
    )?;
    Ok(row
        .filter(|(_, _, inserted_at)| now.is_before(inserted_at.plus(ttl)))
        .map(|(user_id, sent_to, _)| ResetToken {
            plaintext: plaintext.to_string(),
            context,
            user_id,
            sent_to,
        }))
}

/// A link while it is young enough: the policy's time for a mailed one, a day for an administrator's.
fn find_link(db: &Connection, plaintext: &str, policy: &Policy, now: Ts) -> Result<Option<ResetToken>> {
    for (context, ttl) in [
        (ResetContext::PasswordReset, policy.reset_link_ttl()),
        (ResetContext::AdminReset, ADMIN_LINK_TTL),
        (ResetContext::AdminResetTwoStep, ADMIN_LINK_TTL),
    ] {
        if let Some(found) = find_token(db, plaintext, context, ttl, now)? {
            return Ok(Some(found));
        }
    }
    Ok(None)
}

/// What the password form may carry: a proven token, else a bare link.
fn find_for_password(db: &Connection, plaintext: &str, policy: &Policy, now: Ts) -> Result<Option<ResetToken>> {
    for context in [ResetContext::PasswordResetProven, ResetContext::AdminResetProven] {
        if let Some(found) = find_token(db, plaintext, context, PROVEN_TTL, now)? {
            return Ok(Some(found));
        }
    }
    find_link(db, plaintext, policy, now)
}

/// True for exactly one caller: two posts of one token must not both do the work.
fn spend(db: &Connection, token: &ResetToken) -> Result<bool> {
    if !is_bounded(&token.plaintext) {
        return Ok(false);
    }
    let spent = exec(
        db,
        "DELETE FROM user_tokens WHERE token = ?1 AND context = ?2",
        params![crypto::token_hash(&token.plaintext), token.context.name()],
    )?;
    Ok(spent == 1)
}

fn delete_by_context(db: &Connection, user_id: i64, context: &str) -> Result<usize> {
    exec(
        db,
        "DELETE FROM user_tokens WHERE user_id = ?1 AND context = ?2",
        params![user_id, context],
    )
}

/// Ends every reset link of the user, in the caller's transaction, beside whatever changes the credentials:
/// a link issued before the change cannot be used after it.
pub fn delete_all_reset_links(db: &Connection, user_id: i64) -> Result<()> {
    for context in RESET_LINK_CONTEXTS {
        delete_by_context(db, user_id, context)?;
    }
    Ok(())
}

/// Sets the marker that a reset link changed the password of an account with two-step sign-in without asking
/// for the second factor. One row per user; only its presence counts.
pub fn mark_two_step_unproven(db: &Connection, user_id: i64, now: Ts) -> Result<()> {
    clear_two_step_unproven(db, user_id)?;
    exec(
        db,
        "INSERT INTO user_tokens (user_id, token, context, sent_to, inserted_at) VALUES (?1, ?2, ?3, NULL, ?4)",
        params![user_id, crypto::token_hash(&crypto::token()), TWO_STEP_UNPROVEN, now],
    )?;
    Ok(())
}

/// Call once a second factor is proved (a completed second step): the password is backed by it again.
pub fn clear_two_step_unproven(db: &Connection, user_id: i64) -> Result<()> {
    delete_by_context(db, user_id, TWO_STEP_UNPROVEN).map(|_| ())
}

pub fn is_two_step_unproven(db: &Connection, user_id: i64) -> Result<bool> {
    value(
        db,
        "SELECT count(*) > 0 FROM user_tokens WHERE user_id = ?1 AND context = ?2",
        params![user_id, TWO_STEP_UNPROVEN],
    )
}

// ---- who may reset ------------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unusable {
    NoPassword,
    NoVerifiedEmail,
    Suspended,
    Deleted,
    SelfServiceOff,
    AddressChanged,
    NoAccount,
    SecondFactorOwed,
}

rules! {
    /// Active, with a password to replace and a verified address to send the link to.
    pub fn may_reset(user: &User) -> Result<(), Unusable> {
        has_password:       user.hashed_password.is_some() => Unusable::NoPassword,
        has_verified_email: user.has_verified_email()      => Unusable::NoVerifiedEmail,
        not_suspended:      user.suspended_at.is_none()    => Unusable::Suspended,
        not_deleted:        user.deleted_at.is_none()      => Unusable::Deleted,
    }
}

fn same_address(user: &User, sent_to: Option<&str>) -> bool {
    match (&user.email, sent_to) {
        (Some((canonical, _)), Some(sent_to)) => *canonical == sent_to.to_lowercase(),
        _ => false,
    }
}

rules! {
    /// A self-service link: the verified address must still be the one the link went to, or a former inbox
    /// could take the account.
    fn self_link_reaches(user: &User, token: &ResetToken) -> Result<(), Unusable> {
        may_reset:    may_reset(user).is_ok()                       => Unusable::NoVerifiedEmail,
        same_address: same_address(user, token.sent_to.as_deref())  => Unusable::AddressChanged,
    }
}

rules! {
    /// An administrator's link: active users only; a link the administrator had mailed also stops once that
    /// address is replaced.
    fn admin_link_reaches(user: &User, token: &ResetToken) -> Result<(), Unusable> {
        has_password:  user.hashed_password.is_some() => Unusable::NoPassword,
        not_suspended: user.suspended_at.is_none()    => Unusable::Suspended,
        not_deleted:   user.deleted_at.is_none()      => Unusable::Deleted,
        same_address:  token.sent_to.is_none() || same_address(user, token.sent_to.as_deref())
                                                      => Unusable::AddressChanged,
    }
}

fn still_reaches(user: &User, token: &ResetToken) -> bool {
    if token.from_admin() {
        return admin_link_reaches(user, token).is_ok();
    }
    self_link_reaches(user, token).is_ok()
}

/// An administrator's link is no better than the administrator who issued it: it stops once that account is
/// no longer an active administrator, or may no longer reset this one (the user became an administrator and
/// the issuer is no owner). The token row does not name its issuer; the trail entry written with it does
/// (`<scope>, by <login>`), and a new link replaces the earlier ones, so the newest entry is this link's.
/// No entry or no such administrator: no link.
fn admin_link_stands(db: &Connection, user_id: i64) -> Result<bool> {
    let issued: Option<(Option<String>,)> = one(
        db,
        "SELECT detail FROM security_events WHERE user_id = ?1 AND event_type = 'ADMIN_RESET_LINK_ISSUED'
         ORDER BY id DESC LIMIT 1",
        [user_id],
    )?;
    let login = issued
        .and_then(|(detail,)| detail)
        .and_then(|detail| detail.rsplit_once(", by ").map(|(_, login)| login.to_string()));
    let issuer = match login {
        Some(login) => accounts::find_by_login(db, &login)?.filter(accounts::is_active),
        None => None,
    };
    let Some(issuer) = issuer else {
        return Ok(false);
    };
    Ok(crate::domain::groups::is_admin(db, issuer.id)?
        && crate::domain::users::reset_refusal(db, issuer.id, user_id)?.is_none())
}

rules! {
    /// Self-service tokens stop when the switch goes off; an administrator's link is the admin's own tool.
    fn link_usable(token: &ResetToken, policy: &Policy, user: Option<&User>) -> Result<(), Unusable> {
        self_service_on: token.from_admin() || policy.password_reset        => Unusable::SelfServiceOff,
        account_exists:  user.is_some()                                     => Unusable::NoAccount,
        still_reaches:   user.is_some_and(|user| still_reaches(user, token)) => Unusable::AddressChanged,
    }
}

rules! {
    /// A bare link writes only while the account owes no second factor: one may have been enrolled since.
    fn may_write(token: &ResetToken, needs_code: bool) -> Result<(), Unusable> {
        second_factor_proved: !needs_code || token.is_proven() => Unusable::SecondFactorOwed,
    }
}

/// An administrator who left two-step alone gets it asked for, whatever the self-service switch says.
fn needs_code(db: &Connection, policy: &Policy, token: &ResetToken) -> Result<bool> {
    if token.clears_two_step() {
        return Ok(false);
    }
    if token.from_admin() || policy.reset_requires_second_factor {
        return crate::mfa::requires_second_factor(db, token.user_id);
    }
    Ok(false)
}

/// A token that passed every check of its step, with what the step needs to go on.
struct Usable {
    policy: Policy,
    token: ResetToken,
    user: User,
    needs_code: bool,
}

fn usable(db: &Connection, policy: Policy, token: Option<ResetToken>) -> Result<Option<Usable>> {
    let Some(token) = token else {
        return Ok(None);
    };
    let user = accounts::find_user(db, token.user_id)?;
    if link_usable(&token, &policy, user.as_ref()).is_err() {
        return Ok(None);
    }
    if token.from_admin() && !admin_link_stands(db, token.user_id)? {
        return Ok(None);
    }
    let needs_code = needs_code(db, &policy, &token)?;
    Ok(user.map(|user| Usable {
        policy,
        token,
        user,
        needs_code,
    }))
}

fn usable_link(db: &Connection, plaintext: &str, now: Ts) -> Result<Option<Usable>> {
    let policy = load_policy(db)?;
    let token = find_link(db, plaintext, &policy, now)?;
    usable(db, policy, token)
}

fn writable(db: &Connection, plaintext: &str, now: Ts) -> Result<Option<Usable>> {
    let policy = load_policy(db)?;
    let token = find_for_password(db, plaintext, &policy, now)?;
    Ok(usable(db, policy, token)?.filter(|found| may_write(&found.token, found.needs_code).is_ok()))
}

// ---- background work ----------------------------------------------------------------------------------------------

/// Recovery work nobody waits for runs after the request has answered, so its cost cannot be timed. Work past
/// this bound is refused, so a flood cannot pile up tasks.
const MAX_PENDING: usize = 64;
static PERMITS: LazyLock<Arc<Semaphore>> = LazyLock::new(|| Arc::new(Semaphore::new(MAX_PENDING)));
/// One mail-and-replace at a time per account, for every kind of reset link. The org's SQLite file is only
/// ever open in this process, so a lock here is enough; two accounts sharing a stripe only wait for each
/// other's mail.
static ACCOUNT_LOCKS: LazyLock<Vec<Mutex<()>>> = LazyLock::new(|| (0..64).map(|_| Mutex::new(())).collect());

fn account_lock(slug: &str, user_id: i64) -> &'static Mutex<()> {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    (slug, user_id).hash(&mut hasher);
    &ACCOUNT_LOCKS[(hasher.finish() % ACCOUNT_LOCKS.len() as u64) as usize]
}

/// Runs `work` on its own task, under the org's shared guard, holding `permit` until it ends.
fn run_in_background<F, Fut>(app: &AppState, slug: &str, permit: OwnedSemaphorePermit, work: F)
where
    F: FnOnce(AppState, Arc<Org>) -> Fut + Send + 'static,
    Fut: Future<Output = Result<()>> + Send,
{
    let (app, slug) = (app.clone(), slug.to_string());
    tokio::spawn(async move {
        let _permit = permit;
        let outcome = match app.tenancy.enter(&slug).await {
            Ok(Some(org)) => work(app.clone(), Arc::clone(&org)).await,
            Ok(None) => Ok(()),
            Err(error) => Err(error),
        };
        if outcome.is_err() {
            // The error may carry bound values such as the typed identifier, so it is not logged.
            tracing::warn!("Account recovery task for org {slug} failed");
        }
    });
}

// ---- mails --------------------------------------------------------------------------------------------------------

fn address(user: &User) -> Result<&str> {
    user.email
        .as_ref()
        .map(|(_, original)| original.as_str())
        .with_context(|| format!("user {} has no email to send a recovery mail to", user.id))
}

async fn send_link_mail(
    app: &App,
    org: &Arc<Org>,
    mail_type: MailType,
    user: &User,
    link: (&str, u32),
) -> Result<MailResult> {
    let base_url = app.tenancy.org_url(org.slug(), "").await?;
    let minutes = link.1.to_string();
    let params = [
        ("baseUrl", base_url.as_str()),
        ("login", user.login.as_str()),
        ("token", link.0),
        ("minutes", minutes.as_str()),
    ];
    mail::send(app, org, mail_type, address(user)?, &params).await
}

async fn send_notice(app: &App, org: &Arc<Org>, mail_type: MailType, user: &User) -> Result<MailResult> {
    mail::send(app, org, mail_type, address(user)?, &[("login", &user.login)]).await
}

pub async fn send_password_changed(app: &App, org: &Arc<Org>, user: &User) -> Result<MailResult> {
    send_notice(app, org, MailType::PasswordChanged, user).await
}

pub async fn send_password_changed_in_profile(app: &App, org: &Arc<Org>, user: &User) -> Result<MailResult> {
    send_notice(app, org, MailType::PasswordChangedInProfile, user).await
}

pub async fn send_two_step_changed(app: &App, org: &Arc<Org>, user: &User) -> Result<MailResult> {
    send_notice(app, org, MailType::TwoStepChanged, user).await
}

pub async fn send_two_step_reset_by_admin(app: &App, org: &Arc<Org>, user: &User) -> Result<MailResult> {
    send_notice(app, org, MailType::TwoStepResetByAdmin, user).await
}

/// Whether the factor an administrator removed left the account with none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FactorsLeft {
    Some,
    None,
}

/// `factor` reads in a sentence, as `the security key "YubiKey"`.
pub async fn send_factor_removed_by_admin(
    app: &App,
    org: &Arc<Org>,
    user: &User,
    removed: (&str, FactorsLeft),
) -> Result<MailResult> {
    let nothing_left = match removed.1 {
        FactorsLeft::Some => "",
        FactorsLeft::None => {
            "\n\nNo second factor is left, so your backup codes were removed too. Set two-step sign-in up again on your security page."
        }
    };
    let params = [
        ("login", user.login.as_str()),
        ("factor", removed.0),
        ("nothingLeft", nothing_left),
    ];
    mail::send(app, org, MailType::FactorRemovedByAdmin, address(user)?, &params).await
}

/// What an administrator's link replaces; `PasswordAndTwoStep` adds a note to the mail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdminResetScope {
    Password,
    PasswordAndTwoStep,
}

impl AdminResetScope {
    pub fn context(self) -> ResetContext {
        match self {
            AdminResetScope::Password => ResetContext::AdminReset,
            AdminResetScope::PasswordAndTwoStep => ResetContext::AdminResetTwoStep,
        }
    }

    /// How the security events trail names it.
    pub fn label(self) -> &'static str {
        match self {
            AdminResetScope::Password => "password",
            AdminResetScope::PasswordAndTwoStep => "password and two-step sign-in",
        }
    }

    fn mail_note(self) -> &'static str {
        match self {
            AdminResetScope::Password => "",
            AdminResetScope::PasswordAndTwoStep => {
                "\n\nThis also removes your authenticators, passkeys, security keys and backup codes; you will set up two-step sign-in again."
            }
        }
    }
}

/// Mails an administrator's reset link (issued by the users admin service) to the user's verified address.
pub async fn send_admin_reset_link(
    app: &App,
    org: &Arc<Org>,
    user: &User,
    link: (&str, AdminResetScope),
) -> Result<MailResult> {
    let base_url = app.tenancy.org_url(org.slug(), "").await?;
    let hours = (ADMIN_LINK_TTL.as_secs() / 3600).to_string();
    let params = [
        ("baseUrl", base_url.as_str()),
        ("login", user.login.as_str()),
        ("token", link.0),
        ("hours", hours.as_str()),
        ("twoStepNote", link.1.mail_note()),
    ];
    mail::send(app, org, MailType::AdminPasswordReset, address(user)?, &params).await
}

/// `2026-11-14 01:38:39 UTC`: several administrators in different time zones read the same notice.
pub(crate) fn when(at: Ts) -> String {
    let instant = at.to_string();
    format!("{} {} UTC", &instant[..10], &instant[11..19])
}

// ---- password reset: the request ------------------------------------------------------------------------------------

/// "Forgot your password?". Returns at once: whether the identifier names an account, and whether a mail goes
/// out, is decided on another task, so the request takes the same time either way.
pub fn request_reset_in_background(app: &AppState, slug: &str, identifier: String, meta: RequestMeta) {
    let Ok(permit) = PERMITS.clone().try_acquire_owned() else {
        // The response must not differ, so a refused task is only logged.
        tracing::warn!("Password reset request in org {slug} not processed: too much recovery work pending");
        return;
    };
    run_in_background(app, slug, permit, move |app, org| async move {
        request_reset(&app, &org, &identifier, &meta).await
    });
}

/// Issues and mails a link when the policy allows it, the account can take one and the mail budget is not
/// spent; otherwise changes nothing.
pub async fn request_reset(app: &App, org: &Arc<Org>, identifier: &str, meta: &RequestMeta) -> Result<()> {
    let lookup = identifier.to_string();
    let found = org
        .read(move |db| {
            let policy = load_policy(db)?;
            if !policy.password_reset {
                return Ok(None);
            }
            let user = accounts::find_by_identifier(db, &lookup)?;
            Ok(user.filter(|user| may_reset(user).is_ok()).map(|user| (policy, user)))
        })
        .await?;
    let Some((policy, user)) = found else {
        return Ok(());
    };
    // Two requests that both passed the budget check would each send a link, and the throttle could hold back
    // the second mail while the second link replaced the first, leaving the mail that went out dead.
    let _one_at_a_time = account_lock(org.slug(), user.id).lock().await;
    let (to, now) = (address(&user)?.to_string(), app.now());
    let within_budget = org
        .read(move |db| mail::would_deliver(db, MailType::PasswordReset, &to, now))
        .await?;
    if within_budget {
        return send_reset_link(app, org, &user, (&policy, meta)).await;
    }
    // Not sent, but the throttle still gets to tell the owner mail was paused, and how to lift it.
    let base_url = app.tenancy.org_url(org.slug(), "").await?;
    let minutes = policy.reset_link_minutes.to_string();
    let params = [
        ("baseUrl", base_url.as_str()),
        ("login", user.login.as_str()),
        ("token", ""),
        ("minutes", minutes.as_str()),
    ];
    mail::hold_back(app, org, MailType::PasswordReset, address(&user)?, &params).await
}

/// Adds the new link, mails it, and only once the mail went out ends the older links. A proven token is never
/// touched here: the password write ends it. A mail that fails takes the new link with it and leaves the old.
async fn send_reset_link(app: &App, org: &Arc<Org>, user: &User, request: (&Policy, &RequestMeta)) -> Result<()> {
    let (user_id, sent_to, now) = (user.id, address(user)?.to_string(), app.now());
    let token = org
        .write(move |tx| accounts::issue_token(tx, user_id, "PASSWORD_RESET", Some(&sent_to), now))
        .await?;
    let link = (token.as_str(), request.0.reset_link_minutes);
    let mailed = send_link_mail(app, org, MailType::PasswordReset, user, link).await;
    let hash = crypto::token_hash(&token);
    if !matches!(mailed, Ok(MailResult::Sent)) {
        org.write(move |tx| {
            for context in ["PASSWORD_RESET", "ADMIN_RESET", "ADMIN_RESET_TWO_STEP"] {
                exec(
                    tx,
                    "DELETE FROM user_tokens WHERE token = ?1 AND context = ?2",
                    params![hash, context],
                )?;
            }
            Ok(())
        })
        .await?;
        return mailed.map(|_| ());
    }
    let (login, meta, now) = (user.login.clone(), request.1.clone(), app.now());
    org.write(move |tx| {
        exec(
            tx,
            "DELETE FROM user_tokens WHERE user_id = ?1 AND context = 'PASSWORD_RESET' AND token <> ?2",
            params![user_id, hash],
        )?;
        let event = NewSecurityEvent {
            user_id,
            subject: &login,
            event_type: SecurityEventType::PasswordResetRequested,
            detail: None,
            meta: &meta,
        };
        accounts::record_security_event(tx, &event, now)
    })
    .await
}

// ---- password reset: the link ---------------------------------------------------------------------------------------

/// What the browser offered at the code step.
#[derive(Clone, PartialEq, Eq)]
pub enum SecondFactorProof {
    Code(String),
    /// A WebAuthn assertion, bound to the reset link it was asked for.
    KeyAnswer {
        credential_json: String,
    },
}

impl SecondFactorProof {
    /// Java SecondFactorProof.of: a posted credential wins over a code.
    pub fn of(code: Option<String>, credential_json: Option<String>) -> SecondFactorProof {
        match credential_json.filter(|json| !json.trim().is_empty()) {
            Some(credential_json) => SecondFactorProof::KeyAnswer { credential_json },
            None => SecondFactorProof::Code(code.unwrap_or_default()),
        }
    }
}

pub use mfa::Outcome as SecondFactorOutcome;

/// Where a reset link stands after a request; the handler renders one screen per value.
#[derive(Clone, PartialEq, Eq)]
pub enum ResetStep {
    /// Unknown, expired, spent, or no longer allowed: the screen says only that it does not work.
    Invalid,
    EnterCode {
        token: String,
        user_id: i64,
    },
    CodeRefused {
        token: String,
        outcome: SecondFactorOutcome,
        user_id: i64,
    },
    /// `token` is the bare link or a proven token, whichever the password form must carry.
    ChoosePassword {
        token: String,
        login: String,
    },
    Saved,
    /// An administrator's two-step link was used; `session` is the token of the session it earned.
    SignedIn {
        session: String,
    },
}

/// What opening the link shows. Never spends it: mail scanners fetch links too.
pub async fn open_reset_link(app: &App, org: &Arc<Org>, token: &str) -> Result<ResetStep> {
    let (plaintext, now) = (token.to_string(), app.now());
    let found = org.read(move |db| usable_link(db, &plaintext, now)).await?;
    Ok(match found {
        None => ResetStep::Invalid,
        Some(found) if found.needs_code => ResetStep::EnterCode {
            token: found.token.plaintext,
            user_id: found.user.id,
        },
        Some(found) => ResetStep::ChoosePassword {
            token: found.token.plaintext,
            login: found.user.login,
        },
    })
}

/// A passed code swaps the link for a proven token; a wrong one leaves the link as it was. An account that
/// owes no second factor goes on to the password without its code being checked, so nothing is spent.
pub async fn submit_reset_code(
    app: &App,
    org: &Arc<Org>,
    token: &str,
    attempt: (&SecondFactorProof, &RequestMeta),
) -> Result<ResetStep> {
    let (plaintext, now) = (token.to_string(), app.now());
    let Some(found) = org.read(move |db| usable_link(db, &plaintext, now)).await? else {
        return Ok(ResetStep::Invalid);
    };
    let (login, user_id) = (found.user.login.clone(), found.user.id);
    if !found.needs_code {
        return Ok(ResetStep::ChoosePassword {
            token: found.token.plaintext,
            login,
        });
    }
    let outcome = verify_for_reset(app, org, &found.user, (&found.token.plaintext, attempt.0, attempt.1)).await?;
    if outcome != SecondFactorOutcome::Accepted {
        return Ok(ResetStep::CodeRefused {
            token: found.token.plaintext,
            outcome,
            user_id,
        });
    }
    let (link, now) = (found.token, app.now());
    let proven = org.write(move |tx| prove(tx, &link, now)).await?;
    Ok(match proven {
        Some(token) => ResetStep::ChoosePassword { token, login },
        None => ResetStep::Invalid,
    })
}

/// Swaps a link whose code passed for a proven token of the same origin. Spending the link is the verdict,
/// so it works once. A proven token, or a link with no code step, has nothing to prove.
fn prove(tx: &Transaction<'_>, link: &ResetToken, now: Ts) -> Result<Option<String>> {
    let proven = match link.context {
        ResetContext::PasswordReset => ResetContext::PasswordResetProven,
        ResetContext::AdminReset => ResetContext::AdminResetProven,
        _ => return Ok(None),
    };
    if !spend(tx, link)? {
        return Ok(None);
    }
    accounts::issue_token(tx, link.user_id, proven.name(), link.sent_to.as_deref(), now).map(Some)
}

/// The password form again, for a token that could still write; used to show a rule the input broke.
pub async fn reset_password_step(app: &App, org: &Arc<Org>, token: &str) -> Result<ResetStep> {
    let (plaintext, now) = (token.to_string(), app.now());
    let found = org.read(move |db| writable(db, &plaintext, now)).await?;
    Ok(match found {
        Some(found) => ResetStep::ChoosePassword {
            token: token.to_string(),
            login: found.user.login,
        },
        None => ResetStep::Invalid,
    })
}

/// For a link whose code attempts ran out, whoever issued it.
pub async fn discard_reset_link(org: &Arc<Org>, token: &str) -> Result<()> {
    if !is_bounded(token) {
        return Ok(());
    }
    let hash = crypto::token_hash(token);
    org.write(move |tx| {
        for context in ["PASSWORD_RESET", "ADMIN_RESET", "ADMIN_RESET_TWO_STEP"] {
            exec(
                tx,
                "DELETE FROM user_tokens WHERE token = ?1 AND context = ?2",
                params![hash, context],
            )?;
        }
        Ok(())
    })
    .await
}

/// Spends the token and writes the password in one transaction, then applies the policy's after-effects.
/// `password` already passed the password rules.
pub async fn write_new_password(
    app: &App,
    org: &Arc<Org>,
    token: &str,
    change: (&str, &RequestMeta),
) -> Result<ResetStep> {
    let (plaintext, now) = (token.to_string(), app.now());
    let Some(found) = org.read(move |db| writable(db, &plaintext, now)).await? else {
        return Ok(ResetStep::Invalid);
    };
    // Hashed before the transaction: bcrypt inside it would hold the org's write lock for its duration.
    let (password, cost) = (change.0.to_string(), app.cfg.bcrypt_cost);
    let hashed = tokio::task::spawn_blocking(move || crypto::hash_password(&password, cost))
        .await
        .context("password hashing panicked")??;
    let (token, user, meta, now) = (found.token.clone(), found.user.clone(), change.1.clone(), app.now());
    let written = org
        .write(move |tx| write_in(tx, (&token, &user, &meta), &hashed, now))
        .await?;
    if !written {
        return Ok(ResetStep::Invalid);
    }
    if found.token.clears_two_step() {
        let session = after_two_step_cleared(app, org, &found.policy, &found.user).await?;
        return Ok(ResetStep::SignedIn { session });
    }
    after_reset(app, org, &found.policy, &found.user).await;
    Ok(ResetStep::Saved)
}

/// True for exactly one caller per token: spending it is the verdict. The account is read again inside the
/// transaction: it may have been suspended or re-addressed since the link was found.
fn write_in(tx: &Transaction<'_>, change: (&ResetToken, &User, &RequestMeta), hashed: &str, now: Ts) -> Result<bool> {
    let (token, user, meta) = change;
    let current = accounts::find_user(tx, user.id)?;
    let reaches = current.is_some_and(|current| still_reaches(&current, token))
        && (!token.from_admin() || admin_link_stands(tx, user.id)?);
    if !reaches || !spend(tx, token)? {
        return Ok(false);
    }
    exec(
        tx,
        "UPDATE users SET hashed_password = ?2, updated_at = ?3 WHERE id = ?1 AND deleted_at IS NULL",
        params![user.id, hashed, now],
    )?;
    delete_by_context(tx, user.id, MFA_PENDING)?;
    // No link asked for before the old password went may outlive it, an administrator's included: it could
    // later strip the authenticators of a user who reset already.
    delete_all_reset_links(tx, user.id)?;
    // Nor may API access approved under the old password: whoever held it could have approved a grant.
    crate::oidc::revoke_grants_of_user(tx, user.id, now)?;
    // A link that skipped the second factor on an account that has one leaves a marker, so the mailbox alone
    // cannot go on to reset two-step sign-in. Any other reset clears an earlier marker.
    clear_two_step_unproven(tx, user.id)?;
    if token.context == ResetContext::PasswordReset && crate::mfa::requires_second_factor(tx, user.id)? {
        mark_two_step_unproven(tx, user.id, now)?;
    }
    // The trail says when an administrator's link did it, since the user alone did not choose it.
    let detail = token.from_admin().then_some("by administrator");
    let record = |event_type| {
        let event = NewSecurityEvent {
            user_id: user.id,
            subject: &user.login,
            event_type,
            detail,
            meta,
        };
        accounts::record_security_event(tx, &event, now)
    };
    record(SecurityEventType::PasswordReset)?;
    if token.clears_two_step() {
        // In the password's transaction: no old factor may outlive the new password, even for a moment.
        for removed in delete_all_second_factors(tx, user.id)? {
            record(removed)?;
        }
    }
    Ok(true)
}

/// What follows a written password, as the policy says. Runs after the commit, never inside it: the password
/// is saved, so a failure here is logged loudly and the owner is still mailed.
async fn after_reset(app: &App, org: &Arc<Org>, policy: &Policy, user: &User) {
    if policy.end_other_sessions
        && let Err(error) = end_all_sessions(org, user.id).await
    {
        tracing::error!(
            "Password reset for user {} in org {} is saved, but its other sessions could not be ended: {error:#}",
            user.id,
            org.slug()
        );
    }
    if policy.notify_user && user.has_verified_email() && send_password_changed(app, org, user).await.is_err() {
        tracing::warn!("Password changed notice in org {} could not be sent", org.slug());
    }
}

/// After an administrator's two-step link. Every session ends whatever the policy says, since someone else
/// may hold the account; then the user gets a fresh one, so the security page lets them add an authenticator
/// at once. If the sessions cannot be ended it fails and issues no session.
async fn after_two_step_cleared(app: &App, org: &Arc<Org>, policy: &Policy, user: &User) -> Result<String> {
    end_all_sessions(org, user.id).await?;
    let (user_id, now) = (user.id, app.now());
    let session = org
        .write(move |tx| accounts::issue_session(tx, user_id, Amr::Password, now))
        .await?;
    if policy.notify_user && user.has_verified_email() {
        send_password_changed(app, org, user).await?;
        send_two_step_changed(app, org, user).await?;
    }
    Ok(session)
}

/// Ends every session of the user and tells the protocol cores, which close what hung on them (OIDC
/// sessions, refresh tokens). A failing listener is logged; the sessions are ended regardless.
pub async fn end_all_sessions(org: &Arc<Org>, user_id: i64) -> Result<()> {
    let ended: Vec<i64> = org
        .write(move |tx| {
            let ids: Vec<(i64,)> = all(
                tx,
                "SELECT id FROM user_tokens WHERE user_id = ?1 AND context = 'SESSION'",
                [user_id],
            )?;
            delete_by_context(tx, user_id, "SESSION")?;
            Ok(ids.into_iter().map(|(id,)| id).collect())
        })
        .await?;
    if ended.is_empty() {
        return Ok(());
    }
    for (listener, outcome) in [
        ("oidc", crate::oidc::sessions_ended(org, user_id, &ended).await),
        ("saml", crate::saml::sessions_ended(org, user_id, &ended).await),
    ] {
        if let Err(error) = outcome {
            tracing::warn!(
                "session termination listener {listener} failed for user {user_id}; the sessions are still ended: {error:#}"
            );
        }
    }
    Ok(())
}

// ---- lost two-step sign-in ------------------------------------------------------------------------------------------

/// The two halves of a two-step reset link: `token` travels in the mail, `browser_key` in a cookie. The row
/// stores the hash of both joined by a dot, so neither half alone finds it.
#[derive(Clone, PartialEq, Eq)]
pub struct TwoStepResetLink {
    pub token: String,
    pub browser_key: String,
}

impl TwoStepResetLink {
    fn is_well_formed(&self) -> bool {
        is_bounded(&self.token) && is_bounded(&self.browser_key)
    }

    fn hash(&self) -> [u8; 32] {
        crypto::token_hash(&format!("{}.{}", self.token, self.browser_key))
    }
}

/// Why an account may not reset two-step sign-in by email.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TwoStepRefusal {
    TurnedOff,
    NoVerifiedEmail,
    /// The password was reset from the inbox alone, so the inbox cannot also reset two-step.
    LostBoth,
}

rules! {
    fn two_step_reset_allowed(policy: &Policy, user: &User, unproven: bool) -> Result<(), TwoStepRefusal> {
        password_backed_by_factor: !unproven                  => TwoStepRefusal::LostBoth,
        switched_on:               policy.email_two_step_reset => TwoStepRefusal::TurnedOff,
        has_verified_email:        user.has_verified_email()   => TwoStepRefusal::NoVerifiedEmail,
    }
}

fn two_step_refusal_in(db: &Connection, user: &User) -> Result<(Policy, Option<TwoStepRefusal>)> {
    let policy = load_policy(db)?;
    let unproven = is_two_step_unproven(db, user.id)?;
    Ok((policy, two_step_reset_allowed(&policy, user, unproven).err()))
}

/// Why this account may not reset two-step sign-in by email; None when it may.
pub async fn two_step_refusal(org: &Arc<Org>, user: &User) -> Result<Option<TwoStepRefusal>> {
    let user = user.clone();
    org.read(move |db| Ok(two_step_refusal_in(db, &user)?.1)).await
}

/// The user behind a live pending sign-in, or None when it is unknown, stale or the account is gone.
pub fn resolve_pending_second_factor(db: &Connection, pending_token: &str, now: Ts) -> Result<Option<User>> {
    if pending_token.is_empty() {
        return Ok(None);
    }
    let row: Option<(i64, Ts)> = one(
        db,
        "SELECT user_id, inserted_at FROM user_tokens WHERE token = ?1 AND context = ?2",
        params![crypto::token_hash(pending_token), MFA_PENDING],
    )?;
    let Some((user_id, _)) = row.filter(|(_, inserted_at)| !inserted_at.plus(MFA_PENDING_TTL).is_before(now)) else {
        return Ok(None);
    };
    Ok(accounts::find_user(db, user_id)?.filter(User::is_usable))
}

pub enum TwoStepRequest {
    Refused(TwoStepRefusal),
    /// Too much recovery work is pending to queue the mail; nothing changed.
    MailPaused,
    /// The pending sign-in ran out, or was spent, between the page and the post.
    Expired,
    /// `browser_key` goes in the cookie; the other half is on its way by mail.
    Issued {
        browser_key: String,
        minutes: u32,
    },
}

/// "Lost access to two-step sign-in?" after a correct password: checks the policy before anything changes,
/// then swaps the pending sign-in for a link and mails it in the background.
pub async fn request_two_step_reset(
    app: &AppState,
    org: &Arc<Org>,
    user: &User,
    request: (&str, &RequestMeta),
) -> Result<TwoStepRequest> {
    let checked = user.clone();
    let (policy, refusal) = org.read(move |db| two_step_refusal_in(db, &checked)).await?;
    if let Some(refusal) = refusal {
        return Ok(TwoStepRequest::Refused(refusal));
    }
    // Reserved first: a sign-in is not spent for a mail that could not be queued.
    let Ok(permit) = PERMITS.clone().try_acquire_owned() else {
        return Ok(TwoStepRequest::MailPaused);
    };
    let (pending, user_id, sent_to, now) = (
        crypto::token_hash(request.0),
        user.id,
        address(user)?.to_string(),
        app.now(),
    );
    // One pending sign-in buys one link, an expired one buys none.
    let link = org
        .write(move |tx| {
            let spent = exec(
                tx,
                "DELETE FROM user_tokens WHERE token = ?1 AND context = ?2 AND inserted_at >= ?3",
                params![pending, MFA_PENDING, now.minus(MFA_PENDING_TTL)],
            )?;
            if spent != 1 {
                return Ok(None);
            }
            let link = TwoStepResetLink {
                token: crypto::token(),
                browser_key: crypto::token(),
            };
            exec(
                tx,
                "INSERT INTO user_tokens (user_id, token, context, sent_to, inserted_at) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![user_id, link.hash(), TWO_STEP_RESET, sent_to, now],
            )?;
            Ok(Some(link))
        })
        .await?;
    let Some(link) = link else {
        return Ok(TwoStepRequest::Expired);
    };
    let browser_key = link.browser_key.clone();
    let (user, meta, minutes) = (user.clone(), request.1.clone(), policy.reset_link_minutes);
    run_in_background(app, org.slug(), permit, move |app, org| async move {
        mail_two_step_link(&app, &org, &user, (&link, minutes, &meta)).await
    });
    Ok(TwoStepRequest::Issued { browser_key, minutes })
}

/// One mailing per account at a time. A mail that does not go out takes its link with it.
async fn mail_two_step_link(
    app: &App,
    org: &Arc<Org>,
    user: &User,
    mailing: (&TwoStepResetLink, u32, &RequestMeta),
) -> Result<()> {
    let (link, minutes, meta) = mailing;
    let _one_at_a_time = account_lock(org.slug(), user.id).lock().await;
    let hash = link.hash();
    let exists: bool = org
        .read(move |db| {
            value(
                db,
                "SELECT EXISTS(SELECT 1 FROM user_tokens WHERE token = ?1 AND context = ?2)",
                params![hash, TWO_STEP_RESET],
            )
        })
        .await?;
    if !exists {
        // Spent or expired and cleaned up meanwhile; mailing it now would send a dead link.
        return Ok(());
    }
    let mailed = send_link_mail(app, org, MailType::TwoStepReset, user, (&link.token, minutes)).await;
    let sent = matches!(mailed, Ok(MailResult::Sent));
    let (user_id, login, meta, now) = (user.id, user.login.clone(), meta.clone(), app.now());
    org.write(move |tx| {
        if !sent {
            exec(
                tx,
                "DELETE FROM user_tokens WHERE token = ?1 AND context = ?2",
                params![hash, TWO_STEP_RESET],
            )?;
            return Ok(());
        }
        let event = NewSecurityEvent {
            user_id,
            subject: &login,
            event_type: SecurityEventType::TwoStepResetRequested,
            detail: None,
            meta: &meta,
        };
        accounts::record_security_event(tx, &event, now)
    })
    .await?;
    mailed.map(|_| ())
}

rules! {
    /// The account must still take mail at the address the link went to, and its password must not have
    /// been reset from the inbox alone since.
    fn two_step_link_owner(user: Option<&User>, sent_to: Option<&str>, unproven: bool) -> Result<(), Unusable> {
        account_exists:            user.is_some()                                        => Unusable::NoAccount,
        may_reset:                 user.is_some_and(|user| may_reset(user).is_ok())      => Unusable::NoVerifiedEmail,
        same_address:              user.is_some_and(|user| same_address(user, sent_to))  => Unusable::AddressChanged,
        password_backed_by_factor: !unproven                                             => Unusable::SecondFactorOwed,
    }
}

/// The owner of a link that is young enough, in the right browser, with the switch still on.
fn two_step_link_user(db: &Connection, link: &TwoStepResetLink, now: Ts) -> Result<Option<(Policy, User)>> {
    let policy = load_policy(db)?;
    if !policy.email_two_step_reset || !link.is_well_formed() {
        return Ok(None);
    }
    let row: Option<(i64, Option<String>, Ts)> = one(
        db,
        "SELECT user_id, sent_to, inserted_at FROM user_tokens WHERE token = ?1 AND context = ?2",
        params![link.hash(), TWO_STEP_RESET],
    )?;
    let Some((user_id, sent_to, _)) =
        row.filter(|(_, _, inserted_at)| now.is_before(inserted_at.plus(policy.reset_link_ttl())))
    else {
        return Ok(None);
    };
    let user = accounts::find_user(db, user_id)?;
    let unproven = is_two_step_unproven(db, user_id)?;
    if two_step_link_owner(user.as_ref(), sent_to.as_deref(), unproven).is_err() {
        return Ok(None);
    }
    Ok(user.map(|user| (policy, user)))
}

/// A new authenticator being enrolled: the device row and the secret to show once.
#[derive(Clone, PartialEq, Eq)]
pub struct TotpEnrolment {
    pub device_id: i64,
    pub base32_secret: String,
}

pub struct TwoStepConfirmation<'a> {
    pub link: &'a TwoStepResetLink,
    pub device_id: i64,
    pub name: Option<&'a str>,
    pub code: &'a str,
    pub meta: &'a RequestMeta,
}

/// Where a two-step reset link stands after a request; the handler renders one screen per value.
pub enum RecoverStep {
    /// Unknown, expired, spent, opened in another browser, or no longer allowed.
    Invalid,
    Ready,
    Enrol {
        login: String,
        enrolment: TotpEnrolment,
    },
    /// The enrolment is cancelled; the link and the old devices are as they were.
    CodeRefused,
    /// `backup_codes` exist nowhere else: this is the only time they can be shown.
    Done {
        user: Box<User>,
        session_token: String,
        backup_codes: Vec<String>,
    },
    /// The reset is saved but the session or the codes could not be made: sign in again with the new device.
    SignInAgain,
}

/// What opening the link shows. Never spends it: mail scanners fetch links too.
pub async fn open_two_step_link(app: &App, org: &Arc<Org>, link: &TwoStepResetLink) -> Result<RecoverStep> {
    let (link, now) = (link.clone(), app.now());
    let found = org.read(move |db| two_step_link_user(db, &link, now)).await?;
    Ok(found.map_or(RecoverStep::Invalid, |_| RecoverStep::Ready))
}

/// A new authenticator; the old devices keep working until it is confirmed.
pub async fn begin_two_step_reset(app: &App, org: &Arc<Org>, link: &TwoStepResetLink) -> Result<RecoverStep> {
    let (lookup, now) = (link.clone(), app.now());
    let Some((_, user)) = org.read(move |db| two_step_link_user(db, &lookup, now)).await? else {
        return Ok(RecoverStep::Invalid);
    };
    let enrolment = begin_totp_enrolment(app, org, user.id).await?;
    Ok(RecoverStep::Enrol {
        login: user.login,
        enrolment,
    })
}

enum Replacement {
    Made,
    CodeRefused,
    NoLongerAllowed,
}

/// A right code replaces every old method and spends the link in one transaction; a wrong one changes nothing.
pub async fn confirm_two_step_reset(
    app: &App,
    org: &Arc<Org>,
    confirmation: &TwoStepConfirmation<'_>,
) -> Result<RecoverStep> {
    let (link, now) = (confirmation.link.clone(), app.now());
    let lookup = link.clone();
    let Some((policy, user)) = org.read(move |db| two_step_link_user(db, &lookup, now)).await? else {
        return Ok(RecoverStep::Invalid);
    };
    let keys = app.tenancy.keys().clone();
    let replacement = mfa::TotpConfirmation {
        user_id: user.id,
        device_id: confirmation.device_id,
        name: confirmation.name.map(String::from),
        code: confirmation.code.to_string(),
    };
    let meta = confirmation.meta.clone();
    let (user_id, login) = (user.id, user.login.clone());
    let replaced = org
        .write(move |tx| {
            // Read again first: the switch, the marker and the account may have changed since the link was
            // found, and nothing is written if so.
            if two_step_link_user(tx, &link, now)?.is_none() {
                return Ok(Replacement::NoLongerAllowed);
            }
            // The code is checked before the spend because a wrong one must leave the link alive. The device
            // confirm is conditional, so of two racing posts only one gets past it.
            if !mfa::confirm_replacement_in(tx, &keys, &replacement, now)? {
                return Ok(Replacement::CodeRefused);
            }
            let spent = exec(
                tx,
                "DELETE FROM user_tokens WHERE token = ?1 AND context = ?2",
                params![link.hash(), TWO_STEP_RESET],
            )?;
            if spent != 1 {
                // Failing rolls the new device back: the old methods must not go unless the link goes with them.
                bail!("two-step reset link vanished while its new authenticator was confirmed");
            }
            // Every other reset link, an administrator's included, predates the methods this just replaced.
            delete_all_reset_links(tx, user_id)?;
            // So does every API grant: it was approved with the methods that are gone.
            crate::oidc::revoke_grants_of_user(tx, user_id, now)?;
            for event_type in [SecurityEventType::TwoStepReset, SecurityEventType::FactorAdded] {
                let event = NewSecurityEvent {
                    user_id,
                    subject: &login,
                    event_type,
                    detail: None,
                    meta: &meta,
                };
                accounts::record_security_event(tx, &event, now)?;
            }
            Ok(Replacement::Made)
        })
        .await?;
    match replaced {
        Replacement::NoLongerAllowed => Ok(RecoverStep::Invalid),
        Replacement::CodeRefused => Ok(RecoverStep::CodeRefused),
        Replacement::Made => Ok(after_two_step_reset(app, org, &policy, (&user, confirmation.meta)).await),
    }
}

/// What follows a committed replacement: other sessions end, a new one starts, fresh backup codes, notices.
/// The factors are replaced already, so no failure here may turn the page into an error.
async fn after_two_step_reset(app: &App, org: &Arc<Org>, policy: &Policy, reset: (&User, &RequestMeta)) -> RecoverStep {
    let (user, meta) = reset;
    // Before the new session exists, so it survives.
    if policy.end_other_sessions
        && let Err(error) = end_all_sessions(org, user.id).await
    {
        tracing::error!(
            "Two-step reset for user {} in org {} is saved, but its other sessions could not be ended: {error:#}",
            user.id,
            org.slug()
        );
    }
    let signed_in = sign_in_after_two_step_reset(app, org, user, meta).await;
    send_two_step_notices(app, org, policy, (user, meta)).await;
    match signed_in {
        Ok((session_token, backup_codes)) => RecoverStep::Done {
            user: Box::new(user.clone()),
            session_token,
            backup_codes,
        },
        Err(_) => {
            // A 500 would leave the user with neither codes nor session.
            tracing::error!(
                "Two-step reset for user {} in org {} is saved, but the new session or backup codes failed",
                user.id,
                org.slug()
            );
            RecoverStep::SignInAgain
        }
    }
}

/// The session says `pwd` only: the proofs were the password and the inbox, and the device was enrolled a
/// moment ago by whoever holds those two. Telling applications `otp mfa` would claim a factor nobody showed,
/// and the delegation chooser would take it for a proved code.
async fn sign_in_after_two_step_reset(
    app: &App,
    org: &Arc<Org>,
    user: &User,
    meta: &RequestMeta,
) -> Result<(String, Vec<String>)> {
    let (user_id, now) = (user.id, app.now());
    let session = org
        .write(move |tx| accounts::issue_session(tx, user_id, Amr::Password, now))
        .await?;
    let codes = mfa::generate_backup_codes(&mfa_ctx(app, org).await?, user.id).await?;
    let (login, meta, now) = (user.login.clone(), meta.clone(), app.now());
    org.write(move |tx| {
        let event = NewSecurityEvent {
            user_id,
            subject: &login,
            event_type: SecurityEventType::BackupCodesGenerated,
            detail: None,
            meta: &meta,
        };
        accounts::record_security_event(tx, &event, now)
    })
    .await?;
    Ok((session, codes))
}

/// Who hears about a two-step reset, as the policy says. Sent inline, after the commit, and never dropped:
/// one failing mail must not stop the next.
async fn send_two_step_notices(app: &App, org: &Arc<Org>, policy: &Policy, reset: (&User, &RequestMeta)) {
    let (user, meta) = reset;
    let failed = || tracing::warn!("Two-step reset notice in org {} failed", org.slug());
    if policy.notify_user && send_two_step_changed(app, org, user).await.is_err() {
        failed();
    }
    if !policy.notify_admins {
        return;
    }
    let mailboxes: Result<Vec<(String,)>> = org
        .read(|db| {
            all(
                db,
                "SELECT DISTINCT u.email_original FROM group_memberships gm
                 JOIN groups g ON g.id = gm.group_id
                 JOIN users u ON u.id = gm.user_id
                 WHERE g.builtin_kind IN ('OWNERS', 'ADMINS')
                   AND u.email_verified_at IS NOT NULL AND u.suspended_at IS NULL AND u.deleted_at IS NULL
                 ORDER BY u.email_original",
                [],
            )
        })
        .await;
    let Ok(mailboxes) = mailboxes else {
        return failed();
    };
    let at = when(app.now());
    let params = [
        ("login", user.login.as_str()),
        ("at", at.as_str()),
        ("ip", meta.source_ip.as_deref().unwrap_or("an unknown address")),
    ];
    for (mailbox,) in mailboxes {
        if mail::send(app, org, MailType::TwoStepResetAdmin, &mailbox, &params)
            .await
            .is_err()
        {
            failed();
        }
    }
}

// ---- hooks into mfa.rs --------------------------------------------------------------------------------------------

/// Java SecondFactorService.verifyForPasswordReset: the proof against the account's factors, with the
/// account-wide budget, recorded as a reset. `attempt` is (reset link the ceremony is bound to, proof, request).
async fn verify_for_reset(
    app: &App,
    org: &Arc<Org>,
    user: &User,
    (token, proof, meta): (&str, &SecondFactorProof, &RequestMeta),
) -> Result<SecondFactorOutcome> {
    let binding = mfa::Binding::password_reset(token);
    let proof = match proof {
        SecondFactorProof::Code(code) => mfa::Proof::of(Some(code), None, binding),
        SecondFactorProof::KeyAnswer { credential_json } => mfa::Proof::of(None, Some(credential_json), binding),
    };
    let attempt = mfa::Attempt {
        user_id: user.id,
        subject: user.login.clone(),
        proof,
        meta: meta.clone(),
    };
    mfa::verify_for_reset(&mfa_ctx(app, org).await?, &attempt).await
}

async fn mfa_ctx(app: &App, org: &Arc<Org>) -> Result<mfa::Ctx> {
    mfa::Ctx::new(&app.tenancy, org, app.cfg.backup_code_scrypt_cost, app.now()).await
}

async fn begin_totp_enrolment(app: &App, org: &Arc<Org>, user_id: i64) -> Result<TotpEnrolment> {
    let enrolment = mfa::begin_authenticator(&mfa_ctx(app, org).await?, user_id).await?;
    Ok(TotpEnrolment {
        device_id: enrolment.device_id,
        base32_secret: enrolment.base32_secret,
    })
}

/// Java SecondFactors.deleteAllIn, as the trail events to record: FACTOR_REMOVED when an authenticator went,
/// then one per kind of key removed.
fn delete_all_second_factors(tx: &Transaction<'_>, user_id: i64) -> Result<Vec<SecurityEventType>> {
    let deleted = mfa::delete_all_in(tx, user_id)?;
    let authenticators = (deleted.authenticators > 0).then_some(SecurityEventType::FactorRemoved);
    let keys = deleted.key_kinds.iter().map(mfa::KeyKind::removed_event);
    Ok(authenticators.into_iter().chain(keys).collect())
}

// ---- the administrator's two-step actions ---------------------------------------------------------------------------
// Java org/recovery/AdminTwoStepService. An administrator never adds a factor: a secret the administrator has
// seen does not prove the user.

/// The administrator acting, and from where.
pub struct AdminActor<'a> {
    pub id: i64,
    pub login: &'a str,
    pub meta: &'a RequestMeta,
}

/// One factor of the user's, as the administrator's card names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdminFactor {
    Authenticator(i64),
    Key(i64),
}

/// The factor in a sentence of the mail, its name and whether it was the last one.
struct Taken {
    in_mail: String,
    name: String,
    last: bool,
}

fn not_allowed(message: String) -> anyhow::Error {
    crate::domain::Refusal::NotAllowed(message).into()
}

/// Takes one factor away; false when it was already gone. The factor, its trail event, any sign-in waiting at the
/// second step and, with nothing left, the backup codes go in one transaction; the sessions, API grants and the
/// mail follow the commit. `NotAllowed` when the account is not active or this administrator may not touch it.
pub async fn admin_remove_factor(
    app: &App,
    org: &Arc<Org>,
    user_id: i64,
    factor: AdminFactor,
    actor: &AdminActor<'_>,
) -> Result<bool> {
    let (admin_id, admin_login, meta, now) = (actor.id, actor.login.to_string(), actor.meta.clone(), app.now());
    let taken = org
        .write(move |tx| {
            let user = crate::domain::users::two_step_target(tx, admin_id, user_id)?;
            let removed = match factor {
                AdminFactor::Authenticator(id) => mfa::remove_authenticator_in(tx, user_id, id)?.map(|name| {
                    (
                        SecurityEventType::AdminFactorRemoved,
                        "the authenticator app".to_string(),
                        name,
                    )
                }),
                AdminFactor::Key(id) => mfa::remove_key_in(tx, user_id, id)?.map(|key| {
                    (
                        key.kind.admin_removed_event(),
                        format!("the {}", key.kind.noun()),
                        key.name,
                    )
                }),
            };
            let Some((event, in_mail, name)) = removed else {
                return Ok(None);
            };
            let detail = format!("{name}, by {admin_login}");
            let trail = NewSecurityEvent {
                user_id,
                subject: &user.login,
                event_type: event,
                detail: Some(&detail),
                meta: &meta,
            };
            accounts::record_security_event(tx, &trail, now)?;
            delete_by_context(tx, user_id, MFA_PENDING)?;
            let last = mfa::count_enrolled(tx, user_id)? == 0;
            if last {
                mfa::delete_backup_codes_in(tx, user_id)?;
            }
            Ok(Some((user, Taken { in_mail, name, last })))
        })
        .await?;
    let Some((user, taken)) = taken else {
        return Ok(false);
    };
    crate::domain::users::end_sessions_and_api_grants(org, user_id, now).await?;
    let factor = format!("{} \"{}\"", taken.in_mail, taken.name);
    let left = if taken.last {
        FactorsLeft::None
    } else {
        FactorsLeft::Some
    };
    if user.has_verified_email() {
        notify_logged(
            org,
            send_factor_removed_by_admin(app, org, &user, (&factor, left)).await,
        );
    }
    Ok(true)
}

/// Every authenticator, passkey, security key and backup code, with any sign-in waiting for one and any reset
/// link, in one transaction; then the user's sessions and API grants. `NotAllowed` when the account is not
/// active, has no second factor, or this administrator may not touch it.
pub async fn admin_reset_two_step(app: &App, org: &Arc<Org>, user_id: i64, actor: &AdminActor<'_>) -> Result<()> {
    let (admin_id, admin_login, meta, now) = (actor.id, actor.login.to_string(), actor.meta.clone(), app.now());
    let user = org
        .write(move |tx| {
            let user = crate::domain::users::two_step_target(tx, admin_id, user_id)?;
            if !mfa::requires_second_factor(tx, user_id)? {
                return Err(not_allowed(format!("{} has no two-step sign-in to reset.", user.login)));
            }
            mfa::delete_all_in(tx, user_id)?;
            delete_by_context(tx, user_id, MFA_PENDING)?;
            accounts::delete_reset_links(tx, user_id)?;
            // With the factors, not after the commit: a grant must not outlive them even for a moment.
            crate::oidc::revoke_grants_of_user(tx, user_id, now)?;
            let detail = format!("by {admin_login}");
            let trail = NewSecurityEvent {
                user_id,
                subject: &user.login,
                event_type: SecurityEventType::AdminTwoStepReset,
                detail: Some(&detail),
                meta: &meta,
            };
            accounts::record_security_event(tx, &trail, now)?;
            Ok(user)
        })
        .await?;
    crate::domain::users::end_sessions_and_api_grants(org, user_id, now).await?;
    if user.has_verified_email() {
        notify_logged(org, send_two_step_reset_by_admin(app, org, &user).await);
    }
    Ok(())
}

/// The change is saved already, so a mail that did not go out is logged, not raised.
fn notify_logged(org: &Arc<Org>, sent: Result<MailResult>) {
    if let Err(error) = sent {
        tracing::warn!(
            "two-step notice from an administrator in org {} failed: {error:#}",
            org.slug()
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user() -> User {
        let at = Ts::parse("2026-01-01T00:00:00.000000000Z").unwrap();
        User {
            id: 7,
            login: "ada".into(),
            email: Some(("ada@acme.test".into(), "Ada@Acme.test".into())),
            hashed_password: Some("$2a$04$x".into()),
            email_verified_at: Some(at),
            invited_at: None,
            suspended_at: None,
            deleted_at: None,
            timezone: "UTC".into(),
            locale: "en".into(),
            inserted_at: at,
            updated_at: at,
        }
    }

    fn token(context: ResetContext, sent_to: Option<&str>) -> ResetToken {
        ResetToken {
            plaintext: "t".into(),
            context,
            user_id: 7,
            sent_to: sent_to.map(String::from),
        }
    }

    #[test]
    fn should_let_only_an_active_account_with_password_and_verified_email_reset() {
        // given
        let at = user().inserted_at;
        let cases = [
            (user(), Ok(())),
            (
                User {
                    hashed_password: None,
                    ..user()
                },
                Err(Unusable::NoPassword),
            ),
            (
                User {
                    email_verified_at: None,
                    ..user()
                },
                Err(Unusable::NoVerifiedEmail),
            ),
            (User { email: None, ..user() }, Err(Unusable::NoVerifiedEmail)),
            (
                User {
                    suspended_at: Some(at),
                    ..user()
                },
                Err(Unusable::Suspended),
            ),
            (
                User {
                    deleted_at: Some(at),
                    ..user()
                },
                Err(Unusable::Deleted),
            ),
        ];
        for (user, expected) in cases {
            // when
            let verdict = may_reset(&user);
            // then
            assert_eq!(verdict, expected);
        }
        assert_eq!(
            may_reset::RULES,
            ["has_password", "has_verified_email", "not_suspended", "not_deleted"]
        );
    }

    #[test]
    fn should_stop_a_self_service_link_once_the_address_changed() {
        // given
        let same = token(ResetContext::PasswordReset, Some("ADA@acme.test"));
        let other = token(ResetContext::PasswordReset, Some("old@acme.test"));
        let none = token(ResetContext::PasswordReset, None);
        // when
        let verdicts = [&same, &other, &none].map(|token| still_reaches(&user(), token));
        // then
        assert_eq!(verdicts, [true, false, false]);
    }

    #[test]
    fn should_let_an_admin_link_reach_an_account_without_email_but_not_a_replaced_address() {
        // given
        let unverified = User {
            email_verified_at: None,
            ..user()
        };
        let handed_over = token(ResetContext::AdminReset, None);
        let mailed_elsewhere = token(ResetContext::AdminResetTwoStep, Some("old@acme.test"));
        let suspended = User {
            suspended_at: Some(user().inserted_at),
            ..user()
        };
        // when
        let verdicts = [
            still_reaches(&unverified, &handed_over),
            still_reaches(&user(), &mailed_elsewhere),
            still_reaches(&suspended, &handed_over),
        ];
        // then
        assert_eq!(verdicts, [true, false, false]);
    }

    #[test]
    fn should_gate_self_service_links_by_the_switch_but_never_an_admin_link() {
        // given
        let off = Policy {
            password_reset: false,
            ..Policy::DEFAULT
        };
        let own = token(ResetContext::PasswordReset, Some("ada@acme.test"));
        let admin = token(ResetContext::AdminReset, None);
        // when
        let verdicts = [
            link_usable(&own, &off, Some(&user())),
            link_usable(&admin, &off, Some(&user())),
            link_usable(&own, &Policy::DEFAULT, None),
            link_usable(&own, &Policy::DEFAULT, Some(&user())),
        ];
        // then
        assert_eq!(
            verdicts,
            [Err(Unusable::SelfServiceOff), Ok(()), Err(Unusable::NoAccount), Ok(())]
        );
        assert_eq!(
            link_usable::RULES,
            ["self_service_on", "account_exists", "still_reaches"]
        );
    }

    #[test]
    fn should_let_a_bare_link_write_only_while_no_second_factor_is_owed() {
        // given
        let bare = token(ResetContext::PasswordReset, None);
        let proven = token(ResetContext::PasswordResetProven, None);
        // when
        let verdicts = [
            may_write(&bare, false),
            may_write(&bare, true),
            may_write(&proven, true),
        ];
        // then
        assert_eq!(verdicts, [Ok(()), Err(Unusable::SecondFactorOwed), Ok(())]);
    }

    #[test]
    fn should_refuse_two_step_reset_in_javas_order() {
        // given
        let on = Policy {
            email_two_step_reset: true,
            ..Policy::DEFAULT
        };
        let unverified = User {
            email_verified_at: None,
            ..user()
        };
        // when
        let verdicts = [
            two_step_reset_allowed(&on, &user(), false),
            two_step_reset_allowed(&on, &user(), true),
            two_step_reset_allowed(&Policy::DEFAULT, &unverified, true),
            two_step_reset_allowed(&Policy::DEFAULT, &unverified, false),
            two_step_reset_allowed(&on, &unverified, false),
        ];
        // then
        use TwoStepRefusal::*;
        assert_eq!(
            verdicts,
            [
                Ok(()),
                Err(LostBoth),
                Err(LostBoth),
                Err(TurnedOff),
                Err(NoVerifiedEmail)
            ]
        );
    }

    #[test]
    fn should_classify_tokens_by_context() {
        // given
        let admin_two_step = token(ResetContext::AdminResetTwoStep, None);
        let admin_proven = token(ResetContext::AdminResetProven, None);
        let own = token(ResetContext::PasswordReset, None);
        // when / then
        assert!(admin_two_step.from_admin() && admin_two_step.clears_two_step() && !admin_two_step.is_proven());
        assert!(admin_proven.from_admin() && admin_proven.is_proven() && !admin_proven.clears_two_step());
        assert!(!own.from_admin() && !own.is_proven());
        assert_eq!(format!("{own:?}"), "ResetToken[context=PasswordReset, userId=7]");
    }

    #[test]
    fn should_bound_tokens_and_offer_only_three_expiries() {
        // given
        let long = "x".repeat(65);
        // when / then
        assert!(is_bounded(&"x".repeat(64)) && !is_bounded(&long) && !is_bounded(""));
        assert_eq!(reset_link_minutes_problem(30), None);
        assert_eq!(
            reset_link_minutes_problem(20).as_deref(),
            Some("Reset link expiry must be 15, 30 or 60 minutes, got 20.")
        );
        assert_eq!(
            when(Ts::parse("2026-11-14T01:38:39.339844353Z").unwrap()),
            "2026-11-14 01:38:39 UTC"
        );
    }
}

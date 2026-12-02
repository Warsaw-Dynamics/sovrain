//! Outgoing mail: the 19 mail types and their texts, the `mail_log` row with secrets masked, the per-address
//! throttle with its block notice and resume code, the transports (SMTP relay, log, memory) and the bounded
//! queue for delegation mails. Java: mail/**, web/auth/ResumeService, org/delegation/BoundedMailQueue.

use std::collections::HashMap;
use std::error::Error as _;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result};
use lettre::message::header::ContentType;
use lettre::transport::smtp::authentication::Credentials;
use lettre::transport::smtp::client::{Certificate, Tls, TlsParameters};
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use rusqlite::{Connection, params};
use tokio::sync::{Semaphore, watch};

use crate::config::Smtp;
use crate::crypto;
use crate::rules;
use crate::tenancy::{Org, Ts, exec, insert, one, scalar, value};
use crate::web::App;

// ---- types and texts --------------------------------------------------------------------------------------------

macro_rules! mail_types {
    ($($kind:ident => ($name:literal, $label:literal)),+ $(,)?) => {
        /// `mail_log.mail_type`. The numbers are the mail log's type filter (Java `displayNumber`).
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum MailType { $($kind),+ }

        impl MailType {
            pub const ALL: [MailType; 19] = [$(MailType::$kind),+];

            fn text(self) -> (&'static str, &'static str) {
                match self { $(MailType::$kind => ($name, $label)),+ }
            }
        }
    };
}

mail_types! {
    RegisterVerify => ("REGISTER_VERIFY", "Email verification"),
    LoginViaLink => ("LOGIN_VIA_LINK", "Sign-in link"),
    Notification => ("NOTIFICATION", "Notification"),
    BlockNotification => ("BLOCK_NOTIFICATION", "Mail paused"),
    OrgInvite => ("ORG_INVITE", "Invitation"),
    PasswordReset => ("PASSWORD_RESET", "Password reset link"),
    PasswordChanged => ("PASSWORD_CHANGED", "Password changed"),
    TwoStepReset => ("TWO_STEP_RESET", "Two-step reset link"),
    TwoStepChanged => ("TWO_STEP_CHANGED", "Two-step sign-in reset"),
    TwoStepResetAdmin => ("TWO_STEP_RESET_ADMIN", "Two-step reset, admin notice"),
    AdminPasswordReset => ("ADMIN_PASSWORD_RESET", "Admin reset link"),
    Delegation => ("DELEGATION", "Delegation"),
    DelegationSignIn => ("DELEGATION_SIGN_IN", "Signed in as you"),
    DelegationSignInLimit => ("DELEGATION_SIGN_IN_LIMIT", "Sign-in alerts paused"),
    TwoStepResetByAdmin => ("TWO_STEP_RESET_BY_ADMIN", "Two-step reset by an admin"),
    FactorRemovedByAdmin => ("FACTOR_REMOVED_BY_ADMIN", "Second factor removed by an admin"),
    OrgDeletionScheduled => ("ORG_DELETION_SCHEDULED", "Organization deletion scheduled"),
    ProfileEmailVerify => ("PROFILE_EMAIL_VERIFY", "Email verification from profile"),
    PasswordChangedInProfile => ("PASSWORD_CHANGED_IN_PROFILE", "Password changed in profile"),
}

/// Subject, body and the parameters the mail log must not keep.
type Template = (&'static str, &'static str, &'static [&'static str]);

impl MailType {
    pub fn name(self) -> &'static str {
        self.text().0
    }

    pub fn label(self) -> &'static str {
        self.text().1
    }

    pub fn display_number(self) -> usize {
        self as usize + 1
    }

    pub fn by_display_number(number: usize) -> Option<MailType> {
        MailType::ALL.get(number.checked_sub(1)?).copied()
    }

    pub fn by_name(name: &str) -> Option<MailType> {
        MailType::ALL.into_iter().find(|t| t.name() == name)
    }

    fn template(self) -> Template {
        match self {
            MailType::RegisterVerify => (
                "Verify your {{appName}} email — code: {{code}}",
                "Hi,\n\nTo finish creating your account, click this link:\n\n    {{baseUrl}}/verify-email?token={{token}}\n\nOr paste this code at {{baseUrl}}/verify-email:\n\n    {{code}}\n\nThe link and code expire in 7 days.\n",
                &["token", "code"],
            ),
            MailType::ProfileEmailVerify => (
                "Verify your {{appName}} email — code: {{code}}",
                "Hi,\n\nTo confirm this email address for your account, click this link:\n\n    {{baseUrl}}/verify-email?token={{token}}\n\nOr paste this code at {{baseUrl}}/verify-email:\n\n    {{code}}\n\nThe link and code expire in 7 days. If you did not add this address, ignore this email.\n",
                &["token", "code"],
            ),
            MailType::LoginViaLink => (
                "Your {{appName}} login link",
                "Sign in here: {{baseUrl}}/auth/magic?token={{token}}",
                &["token"],
            ),
            // DELEGATION has the shape of NOTIFICATION; a type of its own keeps these mails apart in the log.
            MailType::Notification | MailType::Delegation | MailType::DelegationSignIn => {
                ("{{title}}", "{{message}}", &[])
            }
            MailType::BlockNotification => (
                "We've paused emails to your address",
                "Hi,\n\nWe received an unusual number of email requests for {{to}}.\nFurther email communication will resume at {{resumeAt}}.\n\nIf those requests originated from you, visit:\n\n    {{baseUrl}}/restore-email\n\nand enter this code:\n\n    {{code}}\n",
                &["code"],
            ),
            MailType::OrgInvite => (
                "You've been invited to {{appName}}",
                "Hi,\n\nYou've been invited to join {{inviteTarget}}.\nClick this link to set your password and activate your account:\n\n    {{baseUrl}}/accept-invite?token={{token}}\n\nThe link expires in 7 days.\n",
                &["token"],
            ),
            MailType::PasswordReset => (
                "Reset your {{appName}} password",
                "Hi,\n\nSomeone asked to reset the password of {{login}}. If it was you, open this link\nto choose a new one:\n\n    {{baseUrl}}/login/reset/confirm?token={{token}}\n\nThe link works once and expires in {{minutes}} minutes. If you did not ask,\nignore this email: your password stays as it is.\n",
                &["token"],
            ),
            MailType::PasswordChanged => (
                "Your {{appName}} password was changed",
                "Hi,\n\nThe password of {{login}} was just changed with a reset link.\n\nIf this was not you, contact your administrator.\n",
                &[],
            ),
            MailType::PasswordChangedInProfile => (
                "Your {{appName}} password was changed",
                "Hi,\n\nThe password of {{login}} was just changed in Profile & settings, and every other session was\nsigned out.\n\nIf this was not you, contact your administrator.\n",
                &[],
            ),
            MailType::TwoStepReset => (
                "Reset two-step sign-in on {{appName}}",
                "Hi,\n\nSomeone signed in as {{login}} with the right password and asked to reset\ntwo-step sign-in. If it was you, open this link in the browser where you signed in:\n\n    {{baseUrl}}/login/recover?token={{token}}\n\nIt works only in that browser, once, for {{minutes}} minutes. If you did not ask,\nsomeone knows your password: change it and tell your administrator.\n",
                &["token"],
            ),
            MailType::TwoStepChanged => (
                "Two-step sign-in was reset on your {{appName}} account",
                "Hi,\n\nTwo-step sign-in for {{login}} was just reset. The old authenticators, passkeys,\nsecurity keys and backup codes no longer work.\n\nIf this was not you, contact your administrator.\n",
                &[],
            ),
            MailType::TwoStepResetAdmin => (
                "Two-step sign-in was reset for {{login}}",
                "Hi,\n\n{{login}} reset their two-step sign-in with their password and a link sent to their\nverified email.\n\n    When: {{at}}\n    From: {{ip}}\n\nTheir old authenticators, passkeys, security keys and backup codes no longer work.\nIf this looks wrong, suspend the account from its page under Users.\n",
                &[],
            ),
            MailType::TwoStepResetByAdmin => (
                "An administrator reset two-step sign-in on your {{appName}} account",
                "Hi,\n\nAn administrator reset two-step sign-in for {{login}}. The old authenticators,\npasskeys, security keys and backup codes no longer work, and you were signed out of\n{{appName}}.\n\nSign in with your password and set up two-step sign-in again on your security page.\nIf you did not ask for this, contact your administrator.\n",
                &[],
            ),
            MailType::FactorRemovedByAdmin => (
                "An administrator removed a second factor from your {{appName}} account",
                "Hi,\n\nAn administrator removed {{factor}} from {{login}}. It no longer works for\nsigning in, and you were signed out of {{appName}}.{{nothingLeft}}\n\nIf you did not ask for this, contact your administrator.\n",
                &[],
            ),
            MailType::AdminPasswordReset => (
                "Set a new {{appName}} password",
                "Hi,\n\nYour administrator sent you a link to set a new password for {{login}}:\n\n    {{baseUrl}}/login/reset/confirm?token={{token}}\n\nThe link works once and expires in {{hours}} hours. Your administrator\ndoes not see the password you choose.{{twoStepNote}}\n",
                &["token"],
            ),
            MailType::DelegationSignInLimit => (
                "Further sign-ins as you are not mailed",
                "Further sign-ins as you in the next hour are not mailed; see Profile > Shared accounts > Activity.",
                &[],
            ),
            MailType::OrgDeletionScheduled => (
                "{{slug}} will be deleted on {{deleteAfter}}",
                "The organization {{slug}} is locked and will be deleted with all its data on {{deleteAfter}}. An owner can cancel the deletion until then: {{cancelUrl}}",
                &[],
            ),
        }
    }

    /// Verification mail and invites may reach an unverified address; block notifications are the throttle's
    /// own. Everything else goes to a verified email only.
    fn requires_verified_recipient(self) -> bool {
        !matches!(
            self,
            MailType::RegisterVerify | MailType::ProfileEmailVerify | MailType::OrgInvite | MailType::BlockNotification
        )
    }
}

const MASKED: &str = "***";
pub const THROTTLE_WINDOW: Duration = Duration::from_secs(3600);
pub const THROTTLE_THRESHOLD: i64 = 5;
const BLOCK_NOTIFICATION_COOLDOWN: Duration = Duration::from_secs(3600);
const COUNTED_TYPES: &str = "'REGISTER_VERIFY', 'PROFILE_EMAIL_VERIFY', 'LOGIN_VIA_LINK', 'PASSWORD_RESET'";
pub const DELEGATION_LIMIT: i64 = 30;
pub(crate) const RESUME_TOKEN_TTL: Duration = Duration::from_secs(24 * 3600);
const RESUME_OVERRIDE: Duration = Duration::from_secs(24 * 3600);
const RESUME_CONTEXT: &str = "RESUME_COMMUNICATION";

/// What happened to one mail.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MailResult {
    /// Handed to the relay.
    Sent,
    Failed(String),
    /// Held back: `unverified recipient` or `throttle`.
    Suppressed(&'static str),
}

impl MailResult {
    pub fn is_sent(&self) -> bool {
        *self == MailResult::Sent
    }
}

/// One pass over the template: a value is never scanned again, so a display name holding `{{message}}` stays
/// literal text. A placeholder without a value stays as written.
pub fn render(template: &str, params: &HashMap<&str, String>) -> String {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(start) = rest.find("{{") {
        let after = &rest[start + 2..];
        let name_length = after
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
            .count();
        let closed = name_length > 0 && after[name_length..].starts_with("}}");
        match params.get(&after[..name_length]).filter(|_| closed) {
            Some(value) => {
                out.push_str(&rest[..start]);
                out.push_str(value);
                rest = &after[name_length + 2..];
            }
            None => {
                out.push_str(&rest[..start + 2]);
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

fn masked<'a>(params: &HashMap<&'a str, String>, sensitive: &[&str]) -> HashMap<&'a str, String> {
    params
        .iter()
        .map(|(key, value)| {
            let shown = if sensitive.contains(key) {
                MASKED.to_string()
            } else {
                value.clone()
            };
            (*key, shown)
        })
        .collect()
}

/// A mail as it leaves (`subject`, `body`) and as the log keeps it (`masked_body`).
#[derive(Clone, Debug, PartialEq)]
pub struct Rendered {
    pub subject: String,
    pub body: String,
    pub masked_body: String,
}

/// Renders a mail type with exactly these parameters; `send` adds `appName` and `inviteTarget` from branding.
pub fn render_mail(mail_type: MailType, params: &[(&str, &str)]) -> Rendered {
    let (subject, body, sensitive) = mail_type.template();
    let params: HashMap<&str, String> = params.iter().map(|(k, v)| (*k, v.to_string())).collect();
    Rendered {
        subject: render(subject, &params),
        body: render(body, &params),
        masked_body: render(body, &masked(&params, sensitive)),
    }
}

/// (app name, whether the organization still has the stock branding). Java `Branding.DEFAULT.equals`.
fn branding(db: &Connection) -> Result<(String, bool)> {
    type Row = (String, String, String, String, String, String, bool, String);
    let row: Option<Row> = one(
        db,
        "SELECT app_name, title_prefix, dark_header_bg, dark_header_fg, light_header_bg, light_header_fg,
                dark_icon IS NOT NULL OR light_icon IS NOT NULL, updated_at FROM org_branding WHERE id = 1",
        [],
    )?;
    let Some((app_name, prefix, dark_bg, dark_fg, light_bg, light_fg, has_icon, updated_at)) = row else {
        return Ok(("Sovrain".to_string(), true));
    };
    let stock = app_name == "Sovrain"
        && prefix == "Sovrain"
        && [&dark_bg, &dark_fg, &light_bg, &light_fg]
            .iter()
            .zip(["#0a0a0a", "#fafafa", "#ffffff", "#171717"])
            .all(|(have, want)| have.eq_ignore_ascii_case(want))
        && !has_icon
        && Ts::parse(&updated_at).is_ok_and(|at| at.epoch_milli() == 0);
    Ok((app_name, stock))
}

// ---- mail log and throttle ----------------------------------------------------------------------------------------

struct LogRow<'a> {
    mail_type: MailType,
    to: &'a str,
    subject: &'a str,
    body: &'a str,
    suppressed: Option<&'static str>,
}

fn log_mail(db: &Connection, from: &str, row: &LogRow<'_>, sent_at: Ts) -> Result<i64> {
    insert(
        db,
        "INSERT INTO mail_log (mail_type, from_address, to_address, subject, sent_at, body, result, suppressed_reason)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL, ?7)",
        params![
            row.mail_type.name(),
            from,
            row.to,
            row.subject,
            sent_at,
            row.body,
            row.suppressed
        ],
    )
}

fn count_sent(db: &Connection, to: &str, types: &str, since: Ts) -> Result<i64> {
    let sql = format!(
        "SELECT count(*) FROM mail_log WHERE to_address = ?1 AND mail_type IN ({types}) AND sent_at > ?2
           AND suppressed_reason IS NULL"
    );
    value(db, &sql, params![to, since])
}

fn has_recent(db: &Connection, to: &str, mail_type: MailType, since: Ts) -> Result<bool> {
    value(
        db,
        "SELECT EXISTS(SELECT 1 FROM mail_log WHERE to_address = ?1 AND mail_type = ?2 AND sent_at > ?3
           AND suppressed_reason IS NULL)",
        params![to, mail_type.name(), since],
    )
}

fn verified_owner(db: &Connection, canonical: &str) -> Result<Option<i64>> {
    scalar(
        db,
        "SELECT id FROM users WHERE email_canonical = ?1 AND email_verified_at IS NOT NULL AND deleted_at IS NULL",
        [canonical],
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Verdict {
    Deliver,
    DropSilently,
    Block,
    LimitNotice,
}

/// What the throttle rules look at, read in the caller's transaction.
struct Budget {
    counted: bool,
    override_active: bool,
    sent_in_window: i64,
    block_notice_recent: bool,
    has_verified_owner: bool,
    limit_notice_recent: bool,
}

rules! {
    /// Java MailThrottleService.evaluate for every type but the two delegation ones.
    fn throttle(b: &Budget) -> Verdict {
        counted_type: b.counted => return Verdict::Deliver,
        no_override: !b.override_active => return Verdict::Deliver,
        over_threshold: b.sent_in_window >= THROTTLE_THRESHOLD => return Verdict::Deliver,
        block_notice_cooled_down: !b.block_notice_recent => return Verdict::DropSilently,
        owner_is_verified: b.has_verified_owner => return Verdict::DropSilently,
        _ => Verdict::Block,
    }
}

rules! {
    /// Mails about a share: a counter of their own, dropped at the cap without a notice.
    fn delegation_throttle(b: &Budget) -> Verdict {
        over_limit: b.sent_in_window >= DELEGATION_LIMIT => return Verdict::Deliver,
        _ => Verdict::DropSilently,
    }
}

rules! {
    /// "Signed in as you" alerts: reaching the cap is said once per window.
    fn sign_in_alert_throttle(b: &Budget) -> Verdict {
        over_limit: b.sent_in_window >= DELEGATION_LIMIT => return Verdict::Deliver,
        notice_not_sent_yet: !b.limit_notice_recent => return Verdict::DropSilently,
        _ => Verdict::LimitNotice,
    }
}

fn budget(db: &Connection, mail_type: MailType, canonical: &str, now: Ts) -> Result<Budget> {
    let since = now.minus(THROTTLE_WINDOW);
    let own_counter = matches!(mail_type, MailType::Delegation | MailType::DelegationSignIn);
    let types = if own_counter {
        format!("'{}'", mail_type.name())
    } else {
        COUNTED_TYPES.to_string()
    };
    Ok(Budget {
        counted: COUNTED_TYPES.contains(&format!("'{}'", mail_type.name())),
        override_active: value(
            db,
            "SELECT EXISTS(SELECT 1 FROM mail_throttle_override WHERE to_address = ?1 AND expires_at > ?2)",
            params![canonical, now],
        )?,
        sent_in_window: count_sent(db, canonical, &types, since)?,
        block_notice_recent: has_recent(
            db,
            canonical,
            MailType::BlockNotification,
            now.minus(BLOCK_NOTIFICATION_COOLDOWN),
        )?,
        has_verified_owner: verified_owner(db, canonical)?.is_some(),
        limit_notice_recent: has_recent(db, canonical, MailType::DelegationSignInLimit, since)?,
    })
}

fn evaluate(db: &Connection, mail_type: MailType, canonical: &str, now: Ts) -> Result<Verdict> {
    let budget = budget(db, mail_type, canonical, now)?;
    Ok(match mail_type {
        MailType::Delegation => delegation_throttle(&budget),
        MailType::DelegationSignIn => sign_in_alert_throttle(&budget),
        _ => throttle(&budget),
    })
}

/// Whether a mail of this type to `email` would be delivered now. Reads only.
pub fn would_deliver(db: &Connection, mail_type: MailType, email: &str, now: Ts) -> Result<bool> {
    let budget = budget(db, mail_type, &email.to_lowercase(), now)?;
    Ok(!budget.counted || budget.override_active || budget.sent_in_window < THROTTLE_THRESHOLD)
}

/// Replaces the user's resume code and returns the block notice's parameters: (code, resume time).
fn block(db: &Connection, canonical: &str, now: Ts) -> Result<(String, Ts)> {
    let user_id = verified_owner(db, canonical)?
        .with_context(|| format!("no verified owner of {canonical} for a block notice"))?;
    let code = crypto::typed_code(crypto::TYPED_CODE_LENGTH);
    exec(
        db,
        "DELETE FROM user_tokens WHERE user_id = ?1 AND context = ?2",
        params![user_id, RESUME_CONTEXT],
    )?;
    exec(
        db,
        "INSERT INTO user_tokens (user_id, token, context, sent_to, inserted_at) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![user_id, crypto::token_hash(&code), RESUME_CONTEXT, canonical, now],
    )?;
    let sql = format!(
        "SELECT MIN(sent_at) FROM mail_log WHERE to_address = ?1 AND mail_type IN ({COUNTED_TYPES})
           AND sent_at > ?2 AND suppressed_reason IS NULL"
    );
    let oldest: Ts = value(db, &sql, params![canonical, now.minus(THROTTLE_WINDOW)])?;
    Ok((code, oldest.plus(THROTTLE_WINDOW)))
}

/// A mail whose `mail_log` row is committed and which now has to go out.
struct Pending {
    row_id: i64,
    mail_type: MailType,
    mail: Mail,
}

/// Everything `send` reads before its write transaction.
struct Draft {
    mail_type: MailType,
    to: String,
    canonical: String,
    rendered: Rendered,
    sent_at: Ts,
    org_url: String,
    from: String,
}

impl Draft {
    fn prepare_delivery(self, db: &Connection) -> Result<Pending> {
        let row = LogRow {
            mail_type: self.mail_type,
            to: &self.canonical,
            subject: &self.rendered.subject,
            body: &self.rendered.masked_body,
            suppressed: None,
        };
        let row_id = log_mail(db, &self.from, &row, self.sent_at)?;
        Ok(Pending {
            row_id,
            mail_type: self.mail_type,
            mail: Mail {
                to: self.to,
                subject: self.rendered.subject,
                body: self.rendered.body,
            },
        })
    }
}

/// Logs the held-back mail; returns the notice to deliver instead, or None when the drop is silent.
fn suppress(db: &Connection, draft: Draft, verdict: Verdict) -> Result<Option<Pending>> {
    let held = LogRow {
        mail_type: draft.mail_type,
        to: &draft.canonical,
        subject: &draft.rendered.subject,
        body: &draft.rendered.masked_body,
        suppressed: Some("THROTTLE"),
    };
    log_mail(db, &draft.from, &held, draft.sent_at)?;
    let (notice_type, notice) = match verdict {
        Verdict::Deliver => anyhow::bail!("a delivered mail is not suppressed"),
        Verdict::DropSilently => {
            tracing::warn!(
                "Suppressed mail (throttle drop): type={} to={}",
                draft.mail_type.name(),
                draft.canonical
            );
            return Ok(None);
        }
        Verdict::Block => {
            tracing::warn!(
                "Suppressed mail (throttle block): type={} to={}",
                draft.mail_type.name(),
                draft.canonical
            );
            let (code, resume_at) = block(db, &draft.canonical, draft.sent_at)?;
            let resume_at = resume_at.to_java_string();
            // /restore-email needs the org: on the global host it is a 404.
            let params = [
                ("to", draft.canonical.as_str()),
                ("code", code.as_str()),
                ("resumeAt", resume_at.as_str()),
                ("baseUrl", draft.org_url.as_str()),
            ];
            (
                MailType::BlockNotification,
                render_mail(MailType::BlockNotification, &params),
            )
        }
        Verdict::LimitNotice => {
            tracing::warn!(
                "Suppressed mail (throttle cap, notice sent): type={} to={}",
                draft.mail_type.name(),
                draft.canonical
            );
            (
                MailType::DelegationSignInLimit,
                render_mail(MailType::DelegationSignInLimit, &[]),
            )
        }
    };
    Draft {
        mail_type: notice_type,
        rendered: notice,
        ..draft
    }
    .prepare_delivery(db)
    .map(Some)
}

async fn draft(app: &App, org: &Arc<Org>, mail_type: MailType, to: &str, params: &[(&str, &str)]) -> Result<Draft> {
    let (app_name, stock) = org.read(branding).await?;
    // "join Sovrain" alone would not say an organization is behind the invite.
    let invite_target = if stock {
        format!("an organization on {app_name}")
    } else {
        app_name.clone()
    };
    let mut with_app: Vec<(&str, &str)> = params.to_vec();
    for (key, fallback) in [("appName", &app_name), ("inviteTarget", &invite_target)] {
        if !params.iter().any(|(name, _)| *name == key) {
            with_app.push((key, fallback));
        }
    }
    Ok(Draft {
        mail_type,
        to: to.to_string(),
        canonical: to.to_lowercase(),
        rendered: render_mail(mail_type, &with_app),
        sent_at: app.now(),
        org_url: app.tenancy.org_url(org.slug(), "").await?,
        from: app.cfg.mail_from.clone(),
    })
}

/// Renders, logs to `mail_log` and delivers one mail. A mail type other than verification, invitation and
/// the block notice only goes to a verified address. The result is also written to the app log.
pub async fn send(
    app: &App,
    org: &Arc<Org>,
    mail_type: MailType,
    to: &str,
    params: &[(&str, &str)],
) -> Result<MailResult> {
    let canonical = to.to_lowercase();
    if mail_type.requires_verified_recipient() {
        let lookup = canonical.clone();
        if org.read(move |db| verified_owner(db, &lookup)).await?.is_none() {
            tracing::warn!(
                "Suppressed mail to unverified address: type={} to={canonical}",
                mail_type.name()
            );
            return Ok(MailResult::Suppressed("unverified recipient"));
        }
    }
    let draft = draft(app, org, mail_type, to, params).await?;
    let pending = org
        .write(move |tx| {
            let verdict = evaluate(tx, draft.mail_type, &draft.canonical, draft.sent_at)?;
            if verdict != Verdict::Deliver {
                return suppress(tx, draft, verdict);
            }
            draft.prepare_delivery(tx).map(Some)
        })
        .await?;
    finish(app, org, pending, mail_type, &canonical).await
}

/// For a mail the caller will not send because the throttle would hold it back: runs the throttle as `send`
/// would, so the `mail_log` row and the block notice appear, but never delivers the mail itself.
pub async fn hold_back(
    app: &App,
    org: &Arc<Org>,
    mail_type: MailType,
    to: &str,
    params: &[(&str, &str)],
) -> Result<()> {
    let draft = draft(app, org, mail_type, to, params).await?;
    let canonical = draft.canonical.clone();
    let pending = org
        .write(
            move |tx| match evaluate(tx, draft.mail_type, &draft.canonical, draft.sent_at)? {
                Verdict::Deliver => Ok(None),
                verdict => suppress(tx, draft, verdict),
            },
        )
        .await?;
    finish(app, org, pending, mail_type, &canonical).await?;
    Ok(())
}

/// Records with the reason `QUEUE_FULL` a mail that was never attempted because the queue in front of the
/// sender had no room: one insert, no delivery, no throttle check and no branding read.
pub async fn log_dropped(app: &App, org: &Arc<Org>, mail: &QueuedMail) -> Result<()> {
    let params: Vec<(&str, &str)> = mail.params.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    let rendered = render_mail(mail.mail_type, &params);
    let (mail_type, canonical, from, now) = (
        mail.mail_type,
        mail.to.to_lowercase(),
        app.cfg.mail_from.clone(),
        app.now(),
    );
    org.write(move |tx| {
        let row = LogRow {
            mail_type,
            to: &canonical,
            subject: &rendered.subject,
            body: &rendered.masked_body,
            suppressed: Some("QUEUE_FULL"),
        };
        log_mail(tx, &from, &row, now)
    })
    .await?;
    Ok(())
}

/// The row was committed with result NULL (sent). Delivery runs outside that transaction, so a failure has
/// to be written back, or a failed send stays labelled sent.
async fn finish(
    app: &App,
    org: &Arc<Org>,
    pending: Option<Pending>,
    asked: MailType,
    canonical: &str,
) -> Result<MailResult> {
    let Some(pending) = pending else {
        return Ok(MailResult::Suppressed("throttle"));
    };
    let outcome = app.mail.deliver(app, &pending.mail).await;
    let (row_id, failure) = (pending.row_id, outcome.clone().err());
    org.write(move |tx| {
        exec(
            tx,
            "UPDATE mail_log SET result = ?2 WHERE id = ?1",
            params![row_id, failure],
        )
    })
    .await?;
    let name = pending.mail_type.name();
    let delivered = match outcome {
        Ok(()) => {
            tracing::info!("Mail sent: type={name} to={canonical}");
            MailResult::Sent
        }
        Err(reason) => {
            tracing::warn!("Mail delivery failed: type={name} to={canonical} reason={reason}");
            MailResult::Failed(reason)
        }
    };
    if pending.mail_type != asked {
        // A notice went out instead; the mail that was asked for did not.
        return Ok(MailResult::Suppressed("throttle"));
    }
    Ok(delivered)
}

/// The code of a block notice lifts the throttle for its address for a day. Returns that address, or None
/// for an unknown or expired code; either way the code is spent.
pub async fn resume(app: &App, org: &Arc<Org>, submitted: &str) -> Result<Option<String>> {
    let normalized = crypto::normalize_typed_code(submitted);
    if normalized.chars().count() != crypto::TYPED_CODE_LENGTH {
        return Ok(None);
    }
    let (hash, now) = (crypto::token_hash(&normalized), app.now());
    org.write(move |tx| {
        let row: Option<(Option<String>, Ts)> = one(
            tx,
            "SELECT sent_to, inserted_at FROM user_tokens WHERE token = ?1 AND context = ?2",
            params![hash, RESUME_CONTEXT],
        )?;
        let Some((sent_to, inserted_at)) = row else {
            return Ok(None);
        };
        exec(
            tx,
            "DELETE FROM user_tokens WHERE token = ?1 AND context = ?2",
            params![hash, RESUME_CONTEXT],
        )?;
        let Some(sent_to) = sent_to.filter(|_| !inserted_at.plus(RESUME_TOKEN_TTL).is_before(now)) else {
            return Ok(None);
        };
        exec(
            tx,
            "INSERT INTO mail_throttle_override (to_address, inserted_at, expires_at) VALUES (?1, ?2, ?3)",
            params![sent_to, now, now.plus(RESUME_OVERRIDE)],
        )?;
        Ok(Some(sent_to))
    })
    .await
}

// ---- transports -------------------------------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
pub struct Mail {
    pub to: String,
    pub subject: String,
    pub body: String,
}

/// After the relay could not be reached or timed out, sends fail fast for this long instead of each waiting
/// out the timeouts: a bulk invite of 100 against a wedged relay costs one timeout, not 100.
pub const RELAY_PAUSE: Duration = Duration::from_secs(30);
/// Java `mail.smtp.connectiontimeout`, `timeout` and `writetimeout`. lettre applies it to the TCP connect
/// only, so a relay that accepts and then says nothing is bounded by [`SMTP_SEND_LIMIT`] instead.
const SMTP_TIMEOUT: Duration = Duration::from_secs(5);
/// What one whole send may take (connect, TLS, login, envelope, data): JavaMail's 5 s for every single read
/// and write, in a dialogue of about eight, with room for a slow handshake.
const SMTP_SEND_LIMIT: Duration = Duration::from_secs(20);

enum Transport {
    /// Local development: the log instead of a relay.
    Log,
    /// Tests: captured, optionally failing with a reason.
    Memory {
        sent: Mutex<Vec<Mail>>,
        failure: Mutex<Option<String>>,
    },
    Smtp {
        relay: AsyncSmtpTransport<Tokio1Executor>,
        /// Epoch milliseconds until which the relay is taken to be unreachable; 0 when it is not.
        paused_until: AtomicU64,
        send_limit: Duration,
    },
}

/// Where mail goes, plus the queue in front of it for delegation mails.
pub struct Mailer {
    transport: Transport,
    queue: MailQueue,
}

impl Mailer {
    fn with(transport: Transport) -> Mailer {
        Mailer {
            transport,
            queue: MailQueue::new(QueueSizes::DEFAULT),
        }
    }

    pub fn log() -> Mailer {
        Mailer::with(Transport::Log)
    }

    pub fn in_memory() -> Mailer {
        Mailer::with(Transport::Memory {
            sent: Mutex::new(Vec::new()),
            failure: Mutex::new(None),
        })
    }

    /// Implicit TLS when `ssl` (port 465), else plain SMTP as JavaMail without STARTTLS; always authenticated.
    pub fn smtp(smtp: &Smtp) -> Result<Mailer> {
        Mailer::smtp_trusting(smtp, &[])
    }

    /// As [`Mailer::smtp`], and with `ssl` the DER certificates in `extra_roots` are trusted besides the system
    /// roots (a test relay with its own certificate). Production passes none.
    pub fn smtp_trusting(smtp: &Smtp, extra_roots: &[Vec<u8>]) -> Result<Mailer> {
        let builder = match (smtp.ssl, extra_roots.is_empty()) {
            (true, true) => AsyncSmtpTransport::<Tokio1Executor>::relay(&smtp.host)
                .with_context(|| format!("SMTP relay host '{}' is not usable", smtp.host))?,
            (true, false) => AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(&smtp.host)
                .tls(Tls::Wrapper(trusting(&smtp.host, extra_roots)?)),
            (false, _) => AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(&smtp.host),
        };
        let relay = builder
            .port(smtp.port)
            .credentials(Credentials::new(smtp.username.clone(), smtp.password.clone()))
            .timeout(Some(SMTP_TIMEOUT))
            .build();
        Ok(Mailer::with(Transport::Smtp {
            relay,
            paused_until: AtomicU64::new(0),
            send_limit: SMTP_SEND_LIMIT,
        }))
    }

    /// The same mailer with another bound on one whole SMTP send (tests); other transports are unchanged.
    pub fn with_send_limit(mut self, limit: Duration) -> Mailer {
        if let Transport::Smtp { send_limit, .. } = &mut self.transport {
            *send_limit = limit;
        }
        self
    }

    /// The relay of a deployed profile, the log otherwise.
    pub fn from_config(smtp: Option<&Smtp>) -> Result<Mailer> {
        match smtp {
            Some(smtp) => Mailer::smtp(smtp),
            None => Ok(Mailer::log()),
        }
    }

    /// Hands one mail to the transport. `Err` carries the reason that marks the `mail_log` row failed.
    pub async fn deliver(&self, app: &App, mail: &Mail) -> Result<(), String> {
        let from = &app.cfg.mail_from;
        match &self.transport {
            Transport::Log => {
                // Subject and body carry codes and links: outside development only the envelope is logged.
                if app.cfg.dev {
                    tracing::info!("Mail from={from} to={} subject={}", mail.to, mail.subject);
                    tracing::info!("{}", mail.body);
                } else {
                    tracing::info!(
                        "Mail from={from} to={} (subject and body withheld outside dev)",
                        mail.to
                    );
                }
                Ok(())
            }
            Transport::Memory { sent, failure } => {
                if let Some(reason) = failure.lock().expect("mail failure lock").clone() {
                    return Err(reason);
                }
                sent.lock().expect("mail capture lock").push(mail.clone());
                Ok(())
            }
            Transport::Smtp {
                relay,
                paused_until,
                send_limit,
            } => send_smtp(relay, paused_until, *send_limit, from, mail, app.now()).await,
        }
    }

    /// Everything captured so far; empty for a mailer that does not capture.
    pub fn sent(&self) -> Vec<Mail> {
        match &self.transport {
            Transport::Memory { sent, .. } => sent.lock().expect("mail capture lock").clone(),
            _ => Vec::new(),
        }
    }

    /// Makes the in-memory transport refuse every mail with `reason` (None: deliver again).
    pub fn set_failure(&self, reason: Option<&str>) {
        if let Transport::Memory { failure, .. } = &self.transport {
            *failure.lock().expect("mail failure lock") = reason.map(String::from);
        }
    }

    pub fn queue(&self) -> &MailQueue {
        &self.queue
    }
}

async fn send_smtp(
    relay: &AsyncSmtpTransport<Tokio1Executor>,
    paused_until: &AtomicU64,
    limit: Duration,
    from: &str,
    mail: &Mail,
    now: Ts,
) -> Result<(), String> {
    let to = &mail.to;
    let until = paused_until.load(Ordering::Relaxed);
    if (now.epoch_milli() as u64) < until {
        let until = Ts::from_epoch_second((until / 1000) as i64)
            .map(|ts| ts.to_java_string())
            .unwrap_or_default();
        return Err(format!(
            "SMTP relay unreachable; delivery to {to} skipped until {until}."
        ));
    }
    let failed = |reason: String| format!("SMTP delivery to {to} failed: {reason}");
    let message = Message::builder()
        .from(
            from.parse()
                .map_err(|e| failed(format!("sender address '{from}': {e}")))?,
        )
        .to(to.parse().map_err(|e| failed(format!("recipient address: {e}")))?)
        .subject(mail.subject.clone())
        .header(ContentType::TEXT_PLAIN)
        .body(mail.body.clone())
        .map_err(|e| failed(e.to_string()))?;
    let pause = || {
        let until = now.plus(RELAY_PAUSE).epoch_milli() as u64;
        paused_until.store(until, Ordering::Relaxed);
    };
    match tokio::time::timeout(limit, relay.send(message)).await {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(error)) => {
            if is_unreachable(&error) {
                pause();
            }
            Err(failed(error.to_string()))
        }
        Err(_) => {
            pause();
            Err(failed(format!("no answer within {} s", limit.as_secs())))
        }
    }
}

/// Java: a `ConnectException` or `SocketTimeoutException` anywhere in the cause chain.
fn is_unreachable(error: &lettre::transport::smtp::Error) -> bool {
    if error.is_timeout() {
        return true;
    }
    let mut cause = error.source();
    while let Some(inner) = cause {
        if let Some(io) = inner.downcast_ref::<std::io::Error>() {
            use std::io::ErrorKind::*;
            return matches!(
                io.kind(),
                ConnectionRefused | TimedOut | HostUnreachable | NetworkUnreachable
            );
        }
        cause = inner.source();
    }
    false
}

fn trusting(host: &str, extra_roots: &[Vec<u8>]) -> Result<TlsParameters> {
    let mut parameters = TlsParameters::builder(host.to_string());
    for der in extra_roots {
        let root = Certificate::from_der(der.clone()).context("SMTP root certificate is not DER")?;
        parameters = parameters.add_root_certificate(root);
    }
    parameters.build().context("SMTP TLS parameters are not usable")
}

/// How long `MailQueue::close` waits for the unsent mails to be logged, after the grace is over.
const CLOSE_LOGGING_LIMIT: Duration = Duration::from_secs(5);

// ---- the queue for delegation mails -----------------------------------------------------------------------------

/// A mail waiting for a worker: sent with [`send`], or recorded with [`log_dropped`] when it found no room.
#[derive(Clone, Debug, PartialEq)]
pub struct QueuedMail {
    pub mail_type: MailType,
    pub to: String,
    pub params: Vec<(String, String)>,
}

#[derive(Clone, Copy, Debug)]
pub struct QueueSizes {
    /// Mails sent at once, per pool.
    pub workers: usize,
    /// Single mails that may wait.
    pub waiting: usize,
    /// Mails of bursts that may wait, counted in mails, not bursts, so small bursts never push each other out.
    pub burst_mails: usize,
}

impl QueueSizes {
    pub const DEFAULT: QueueSizes = QueueSizes {
        workers: 2,
        waiting: 2000,
        burst_mails: 20_000,
    };
}

/// Hands delegation mails to two small bounded pools, so a slow relay never holds up the sign-in or request
/// that caused the mail. A mail that finds no room is refused at once and counted; the caller records it
/// with [`log_dropped`]: the action it reports has already happened. The mails of one bulk end are one task
/// on a pool of their own, so a burst neither waits for room nor crowds out the single mails of other orgs.
pub struct MailQueue {
    sizes: QueueSizes,
    singles: Arc<Semaphore>,
    bursts: Arc<Semaphore>,
    singles_held: Arc<AtomicUsize>,
    burst_mails_waiting: Arc<AtomicUsize>,
    dropped: AtomicUsize,
    /// Jobs that were accepted and have not finished.
    running: Arc<AtomicUsize>,
    closed: watch::Sender<bool>,
}

impl MailQueue {
    pub fn new(sizes: QueueSizes) -> MailQueue {
        MailQueue {
            sizes,
            singles: Arc::new(Semaphore::new(sizes.workers)),
            bursts: Arc::new(Semaphore::new(sizes.workers)),
            singles_held: Arc::new(AtomicUsize::new(0)),
            burst_mails_waiting: Arc::new(AtomicUsize::new(0)),
            dropped: AtomicUsize::new(0),
            running: Arc::new(AtomicUsize::new(0)),
            closed: watch::channel(false).0,
        }
    }

    fn job(&self, app: &Arc<App>, what: &'static str, slug: &str, mails: Vec<QueuedMail>) -> Job {
        self.running.fetch_add(1, Ordering::SeqCst);
        Job {
            app: app.clone(),
            what,
            slug: slug.to_string(),
            mails,
            closed: self.closed.subscribe(),
            running: self.running.clone(),
        }
    }

    /// Java BoundedMailQueue.close: lets the queued mails go out for `grace`; every mail still waiting then
    /// gets its `QUEUE_FULL` row in the mail log instead. Later submissions are refused.
    pub async fn close(&self, grace: Duration) {
        let drained = tokio::time::timeout(grace, self.wait_for_jobs()).await;
        if drained.is_ok() {
            self.closed.send_replace(true);
            return;
        }
        self.closed.send_replace(true);
        if tokio::time::timeout(CLOSE_LOGGING_LIMIT, self.wait_for_jobs())
            .await
            .is_err()
        {
            tracing::warn!("Delegation mail queue closed; some unsent mails were not logged in time");
        }
    }

    async fn wait_for_jobs(&self) {
        while self.running.load(Ordering::SeqCst) > 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// False when there was no room: nothing will be sent.
    pub fn submit(&self, app: &Arc<App>, what: &'static str, slug: &str, mail: QueuedMail) -> bool {
        if *self.closed.borrow() {
            return self.refuse(what, 1);
        }
        let room = self.sizes.workers + self.sizes.waiting;
        if self.singles_held.fetch_add(1, Ordering::SeqCst) >= room {
            self.singles_held.fetch_sub(1, Ordering::SeqCst);
            return self.refuse(what, 1);
        }
        let job = self.job(app, what, slug, vec![mail]);
        tokio::spawn(job.run(self.singles.clone(), self.singles_held.clone()));
        true
    }

    /// The mails of one bulk action, sent one by one; false (and nothing sent) when they do not all fit.
    pub fn submit_all(&self, app: &Arc<App>, what: &'static str, slug: &str, mails: Vec<QueuedMail>) -> bool {
        if mails.is_empty() {
            return true;
        }
        let count = mails.len();
        if *self.closed.borrow() {
            return self.refuse(what, count);
        }
        if self.burst_mails_waiting.fetch_add(count, Ordering::SeqCst) + count > self.sizes.burst_mails {
            self.burst_mails_waiting.fetch_sub(count, Ordering::SeqCst);
            return self.refuse(what, count);
        }
        let job = self.job(app, what, slug, mails);
        tokio::spawn(job.run(self.bursts.clone(), self.burst_mails_waiting.clone()));
        true
    }

    fn refuse(&self, what: &str, count: usize) -> bool {
        let so_far = self.dropped.fetch_add(count, Ordering::SeqCst) + count;
        tracing::warn!("Delegation mail queue is full; dropped {count} {what} mail(s) ({so_far} dropped so far)");
        false
    }

    /// The mails refused since start for lack of room.
    pub fn dropped(&self) -> usize {
        self.dropped.load(Ordering::SeqCst)
    }
}

struct Job {
    app: Arc<App>,
    what: &'static str,
    slug: String,
    mails: Vec<QueuedMail>,
    closed: watch::Receiver<bool>,
    running: Arc<AtomicUsize>,
}

impl Drop for Job {
    fn drop(&mut self) {
        self.running.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Job {
    /// `held` counts down once per mail, sent, failed or dropped because the queue was closed.
    async fn run(mut self, workers: Arc<Semaphore>, held: Arc<AtomicUsize>) {
        let mut closed = self.closed.clone();
        let permit = tokio::select! {
            permit = workers.acquire() => permit.ok(),
            _ = closed.wait_for(|closed| *closed) => None,
        };
        for index in 0..self.mails.len() {
            if *self.closed.borrow_and_update() {
                self.drop_rest(index, &held).await;
                break;
            }
            self.send(&self.mails[index]).await;
            held.fetch_sub(1, Ordering::SeqCst);
        }
        drop(permit);
    }

    async fn drop_rest(&self, from: usize, held: &AtomicUsize) {
        let (what, slug, count) = (self.what, &self.slug, self.mails.len() - from);
        tracing::warn!("Delegation mail queue closed; {count} {what} mail(s) of org {slug} not sent");
        for mail in &self.mails[from..] {
            held.fetch_sub(1, Ordering::SeqCst);
            if let Err(error) = self.log_unsent(mail).await {
                tracing::warn!("Dropped delegation {what} mail of org {slug} could not be logged: {error:#}");
            }
        }
    }

    async fn log_unsent(&self, mail: &QueuedMail) -> Result<()> {
        let org = self.app.tenancy.enter(&self.slug).await?;
        match org {
            Some(org) => log_dropped(&self.app, &org, mail).await,
            None => Ok(()),
        }
    }

    /// Each mail in a context of its own, under the org's shared guard for that one mail.
    async fn send(&self, mail: &QueuedMail) {
        let what = self.what;
        let org = match self.app.tenancy.enter(&self.slug).await {
            Ok(Some(org)) => org,
            Ok(None) => {
                tracing::info!("Delegation {what} mail not sent: org {} no longer exists", self.slug);
                return;
            }
            Err(error) => {
                tracing::warn!("Delegation {what} mail failed; the action itself succeeded: {error:#}");
                return;
            }
        };
        let params: Vec<(&str, &str)> = mail.params.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        if let Err(error) = send(&self.app, &org, mail.mail_type, &mail.to, &params).await {
            tracing::warn!("Delegation {what} mail failed; the action itself succeeded: {error:#}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params<'a>(pairs: &[(&'a str, &str)]) -> HashMap<&'a str, String> {
        pairs.iter().map(|(k, v)| (*k, v.to_string())).collect()
    }

    #[test]
    fn should_replace_each_placeholder_once_and_never_scan_a_value_again() {
        // given
        let values = params(&[("title", "{{message}}"), ("message", "secret")]);
        // when
        let rendered = render("{{title}} / {{message}} / {{unknown}} / {{ }} / {{a-b}}", &values);
        // then
        assert_eq!(rendered, "{{message}} / secret / {{unknown}} / {{ }} / {{a-b}}");
    }

    #[test]
    fn should_keep_dollar_and_backslash_values_literal() {
        // given
        let values = params(&[("message", "$1 \\ {{x")]);
        // when
        let rendered = render("a {{message}} b", &values);
        // then
        assert_eq!(rendered, "a $1 \\ {{x b");
    }

    #[test]
    fn should_mask_only_the_sensitive_parameters_in_the_logged_body() {
        // given
        let values = [("baseUrl", "http://acme.test"), ("token", "T0K"), ("code", "C0DE")];
        // when
        let mail = render_mail(MailType::RegisterVerify, &values);
        // then
        assert!(mail.body.contains("/verify-email?token=T0K") && mail.body.contains("    C0DE\n"));
        assert!(mail.masked_body.contains("http://acme.test/verify-email?token=***"));
        assert!(!mail.masked_body.contains("T0K") && !mail.masked_body.contains("C0DE"));
        // The subject carries the code as Java's does; only the body is masked.
        assert_eq!(mail.subject, "Verify your {{appName}} email — code: C0DE");
    }

    #[test]
    fn should_number_and_name_the_types_as_java_does() {
        // given
        let expected = [
            "REGISTER_VERIFY",
            "LOGIN_VIA_LINK",
            "NOTIFICATION",
            "BLOCK_NOTIFICATION",
            "ORG_INVITE",
            "PASSWORD_RESET",
            "PASSWORD_CHANGED",
            "TWO_STEP_RESET",
            "TWO_STEP_CHANGED",
            "TWO_STEP_RESET_ADMIN",
            "ADMIN_PASSWORD_RESET",
            "DELEGATION",
            "DELEGATION_SIGN_IN",
            "DELEGATION_SIGN_IN_LIMIT",
            "TWO_STEP_RESET_BY_ADMIN",
            "FACTOR_REMOVED_BY_ADMIN",
            "ORG_DELETION_SCHEDULED",
            "PROFILE_EMAIL_VERIFY",
            "PASSWORD_CHANGED_IN_PROFILE",
        ];
        // when
        let names: Vec<&str> = MailType::ALL.iter().map(|t| t.name()).collect();
        // then
        assert_eq!(names, expected);
        assert_eq!(MailType::TwoStepResetByAdmin.display_number(), 15);
        assert_eq!(MailType::by_display_number(4), Some(MailType::BlockNotification));
        assert_eq!(MailType::by_display_number(0), None);
        assert_eq!(MailType::by_display_number(20), None);
        assert_eq!(MailType::by_name("ORG_INVITE"), Some(MailType::OrgInvite));
    }

    #[test]
    fn should_require_a_verified_recipient_except_for_verify_invite_and_block() {
        // given
        let open = [
            MailType::RegisterVerify,
            MailType::ProfileEmailVerify,
            MailType::OrgInvite,
            MailType::BlockNotification,
        ];
        // when
        let unverified_ok: Vec<MailType> = MailType::ALL
            .into_iter()
            .filter(|t| !t.requires_verified_recipient())
            .collect();
        // then
        assert_eq!(
            unverified_ok,
            [
                MailType::RegisterVerify,
                MailType::BlockNotification,
                MailType::OrgInvite,
                MailType::ProfileEmailVerify
            ]
        );
        assert_eq!(open.len(), unverified_ok.len());
    }

    fn budget_of(sent: i64) -> Budget {
        Budget {
            counted: true,
            override_active: false,
            sent_in_window: sent,
            block_notice_recent: false,
            has_verified_owner: true,
            limit_notice_recent: false,
        }
    }

    #[test]
    fn should_block_at_the_threshold_once_per_cooldown_and_only_for_a_verified_owner() {
        // given
        let under = budget_of(4);
        let at = budget_of(5);
        let cooled = Budget {
            block_notice_recent: true,
            ..budget_of(5)
        };
        let unverified = Budget {
            has_verified_owner: false,
            ..budget_of(9)
        };
        let lifted = Budget {
            override_active: true,
            ..budget_of(9)
        };
        let uncounted = Budget {
            counted: false,
            ..budget_of(9)
        };
        // when
        let verdicts = [&under, &at, &cooled, &unverified, &lifted, &uncounted].map(throttle);
        // then
        use Verdict::*;
        assert_eq!(verdicts, [Deliver, Block, DropSilently, DropSilently, Deliver, Deliver]);
        assert_eq!(
            throttle::RULES,
            [
                "counted_type",
                "no_override",
                "over_threshold",
                "block_notice_cooled_down",
                "owner_is_verified"
            ]
        );
    }

    #[test]
    fn should_cap_delegation_mails_silently_and_sign_in_alerts_with_one_notice() {
        // given
        let under = budget_of(29);
        let at = budget_of(30);
        let noticed = Budget {
            limit_notice_recent: true,
            ..budget_of(30)
        };
        // when
        let shares = [&under, &at].map(delegation_throttle);
        let alerts = [&under, &at, &noticed].map(sign_in_alert_throttle);
        // then
        use Verdict::*;
        assert_eq!(shares, [Deliver, DropSilently]);
        assert_eq!(alerts, [Deliver, LimitNotice, DropSilently]);
    }
}

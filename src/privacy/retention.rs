use std::fmt;
use std::io::{ErrorKind, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result};
use rusqlite::{Transaction, params};
use serde::Deserialize;
use serde::de::{Deserializer, MapAccess, Visitor};
use serde_json::Value;

use crate::agreements;
use crate::crypto;
use crate::domain::accounts::{self, EMAIL_VERIFY_TTL, MFA_PENDING_TTL, SESSION_TTL, TokenContext};
use crate::domain::applications;
use crate::domain::users::{self, Bucket};
use crate::jobs::{Background, for_each_org};
use crate::privacy::erasure::{erase_user, forget_login_in_node_blocking};
use crate::privacy::org_deletion;
use crate::recovery::{ADMIN_LINK_TTL, LONGEST_RESET_LINK, PROVEN_TTL};
use crate::tenancy::{OrgCtx, Tenancy, Ts, all, exec};
use crate::web::{App, AppState};

pub use crate::domain::applications::EVENT_RETENTION as APPLICATION_EVENTS;
pub use crate::scim::RETENTION as SCIM_JOBS;

pub const SECURITY_EVENTS: Duration = Duration::from_secs(365 * 86_400);
pub const MAIL_LOG: Duration = Duration::from_secs(30 * 86_400);
pub const ENDED_API_GRANTS: Duration = Duration::from_secs(90 * 86_400);
pub const DELEGATION_EVENTS: Duration = Duration::from_secs(365 * 86_400);
pub const BACKUP_EVENTS: Duration = Duration::from_secs(365 * 86_400);
pub const PRE_IMPORT_COPY: Duration = Duration::from_secs(30 * 86_400);

pub const TOKEN_LIFETIMES: [(TokenContext, Duration); 12] = [
    (TokenContext::EmailVerify, EMAIL_VERIFY_TTL),
    (TokenContext::EmailVerifyCode, EMAIL_VERIFY_TTL),
    (TokenContext::Session, SESSION_TTL),
    (TokenContext::MfaPending, MFA_PENDING_TTL),
    (TokenContext::ResumeCommunication, crate::mail::RESUME_TOKEN_TTL),
    (TokenContext::Invite, crate::web::journeys::INVITE_TTL),
    (TokenContext::PasswordReset, LONGEST_RESET_LINK),
    (TokenContext::TwoStepReset, LONGEST_RESET_LINK),
    (TokenContext::PasswordResetProven, PROVEN_TTL),
    (TokenContext::AdminResetProven, PROVEN_TTL),
    (TokenContext::AdminReset, ADMIN_LINK_TTL),
    (TokenContext::AdminResetTwoStep, ADMIN_LINK_TTL),
];

const AGED_ROWS: [(&str, Duration); 5] = [
    ("DELETE FROM security_events WHERE user_id IS NULL OR occurred_at < ?1", SECURITY_EVENTS),
    ("DELETE FROM mail_log WHERE sent_at < ?1", MAIL_LOG),
    ("DELETE FROM api_grants WHERE revoked_at < ?1 OR hard_expires_at < ?1", ENDED_API_GRANTS),
    ("DELETE FROM delegation_events WHERE occurred_at < ?1", DELEGATION_EVENTS),
    ("DELETE FROM backup_events WHERE occurred_at < ?1", BACKUP_EVENTS),
];

const NAME: &str = "privacy retention";

pub async fn sweep(app: &AppState) {
    let job = Background::new(app, NAME);
    let now = app.now();
    let slugs = app.tenancy.list_slugs().unwrap_or_else(|error| {
        tracing::warn!("{NAME} cannot list the organizations: {error:#}");
        Vec::new()
    });
    let visiting = app.clone();
    for_each_org(&job, slugs, move |org| sweep_one(&visiting, &org, now)).await;
    match org_deletion::delete_due(app, now).await {
        Ok(0) => {}
        Ok(deleted) => tracing::info!("{NAME} deleted {deleted} organizations after their grace period"),
        Err(error) => tracing::warn!("{NAME} failed for the organizations due for deletion: {error:#}"),
    }
    let expired = app
        .tenancy
        .node()
        .write(move |tx| agreements::delete_expired(tx, now))
        .await;
    match expired {
        Ok(0) => {}
        Ok(deleted) => tracing::info!("{NAME} deleted {deleted} agreements of organizations deleted long ago"),
        Err(error) => tracing::warn!("{NAME} failed for the agreements of deleted organizations: {error:#}"),
    }
    let log = app.cfg.data_dir.join(users::DELETION_LOG);
    let scrubbed = tokio::task::spawn_blocking(move || scrub_deletion_log(&log)).await;
    match scrubbed {
        Ok(Ok(())) => {}
        Ok(Err(error)) => tracing::warn!("{NAME} failed for the deletion log: {error:#}"),
        Err(error) => tracing::warn!("{NAME} failed for the deletion log: {error}"),
    }
}

fn sweep_one(app: &App, org: &OrgCtx, now: Ts) -> Result<()> {
    let (erased, aged, logins) = org.write_blocking(|tx| {
        let erased = erase_marked_deleted(tx, org.slug(), now)?;
        Ok((erased, sweep_org(tx, now)?, live_logins(tx)?))
    })?;
    for (login, _) in &erased {
        forget_login_in_node_blocking(&app.tenancy, org.slug(), login);
    }
    if !erased.is_empty() {
        let lines: String = erased.iter().map(|(_, line)| line.as_str()).collect();
        users::append_deletion_log(&app.cfg.data_dir.join(users::DELETION_LOG), &lines)?;
    }
    let copies = sweep_pre_import(&app.tenancy, org.slug(), now)?;
    let orphans = app
        .tenancy
        .node()
        .write_blocking(|tx| agreements::forget_logins_except(tx, org.slug(), &logins))?;
    let rows = erased.len() + aged + orphans;
    if rows + copies > 0 {
        tracing::info!(
            "Privacy retention removed {rows} rows and {copies} pre-import copies in org {}",
            org.slug()
        );
    }
    Ok(())
}

pub fn sweep_org(tx: &Transaction<'_>, now: Ts) -> Result<usize> {
    let aged: usize = AGED_ROWS
        .iter()
        .map(|(sql, kept)| exec(tx, sql, [now.minus(*kept)]))
        .sum::<Result<usize>>()?;
    let tokens: usize = TOKEN_LIFETIMES
        .iter()
        .map(|(context, lifetime)| {
            exec(
                tx,
                "DELETE FROM user_tokens WHERE context = ?1 AND inserted_at < ?2",
                params![context, now.minus(*lifetime)],
            )
        })
        .sum::<Result<usize>>()?;
    let application_events = applications::sweep_events(tx, now.minus(APPLICATION_EVENTS))?;
    let scim_jobs = crate::scim::delete_jobs_older_than(tx, now.minus(SCIM_JOBS))?;
    Ok(aged + tokens + application_events + scim_jobs)
}

fn live_logins(tx: &Transaction<'_>) -> Result<Vec<String>> {
    let logins: Vec<(String,)> = all(tx, "SELECT login FROM users WHERE deleted_at IS NULL", [])?;
    Ok(logins.into_iter().map(|(login,)| login).collect())
}

fn erase_marked_deleted(tx: &Transaction<'_>, slug: &str, now: Ts) -> Result<Vec<(String, String)>> {
    let marked: Vec<(i64,)> = all(tx, "SELECT id FROM users WHERE deleted_at IS NOT NULL ORDER BY id", [])?;
    let mut erased = Vec::with_capacity(marked.len());
    for (user_id,) in marked {
        let Some(user) = accounts::find_user(tx, user_id)? else {
            continue;
        };
        let canonical = user.email.as_ref().map(|(canonical, _)| canonical.as_str());
        erase_user(tx, user_id, canonical, now)?;
        let line = users::deletion_log_line(slug, &user, Bucket::Leave, None, now);
        erased.push((user.login, line));
    }
    Ok(erased)
}

pub fn sweep_pre_import(tenancy: &Tenancy, slug: &str, now: Ts) -> Result<usize> {
    let cutoff = SystemTime::from(now.minus(PRE_IMPORT_COPY).timestamp());
    let file = remove_older_than(&tenancy.pre_import_file(slug)?, cutoff, |path| std::fs::remove_file(path))?;
    let blobs = remove_older_than(&tenancy.pre_import_blobs_dir(slug)?, cutoff, |path| {
        std::fs::remove_dir_all(path)
    })?;
    Ok(usize::from(file) + usize::from(blobs))
}

fn remove_older_than(path: &Path, cutoff: SystemTime, remove: fn(&Path) -> std::io::Result<()>) -> Result<bool> {
    let modified = match std::fs::symlink_metadata(path).and_then(|metadata| metadata.modified()) {
        Ok(modified) => modified,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error).with_context(|| format!("reading the age of {}", path.display())),
    };
    if cutoff <= modified {
        return Ok(false);
    }
    remove(path).with_context(|| format!("removing the pre-import copy {}", path.display()))?;
    Ok(true)
}

pub fn scrub_deletion_log(path: &Path) -> Result<()> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error).with_context(|| format!("reading the deletion log {}", path.display())),
    };
    let scrubbed: Vec<Option<String>> = text.lines().map(without_email).collect();
    if scrubbed.iter().all(Option::is_none) {
        return Ok(());
    }
    let content: String = text
        .lines()
        .zip(&scrubbed)
        .map(|(line, scrubbed)| format!("{}\n", scrubbed.as_deref().unwrap_or(line)))
        .collect();
    replace_file(path, &content).with_context(|| format!("rewriting the deletion log {}", path.display()))
}

fn without_email(line: &str) -> Option<String> {
    let Fields(fields) = serde_json::from_str(line).ok()?;
    let kept: Vec<String> = fields
        .iter()
        .filter(|(key, _)| key != "email")
        .map(|(key, value)| format!("{}:{value}", Value::from(key.as_str())))
        .collect();
    (kept.len() < fields.len()).then(|| format!("{{{}}}", kept.join(",")))
}

fn replace_file(path: &Path, content: &str) -> std::io::Result<()> {
    let permissions = std::fs::metadata(path)?.permissions();
    let name = path.file_name().map(|name| name.to_string_lossy()).unwrap_or_default();
    let temporary = path.with_file_name(format!("{name}.scrub-{}", crypto::uuid4()));
    let replaced = write_new(&temporary, content, permissions).and_then(|()| std::fs::rename(&temporary, path));
    if replaced.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    replaced
}

fn write_new(path: &Path, content: &str, permissions: std::fs::Permissions) -> std::io::Result<()> {
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(content.as_bytes())?;
    file.set_permissions(permissions)?;
    file.sync_all()
}

struct Fields(Vec<(String, Value)>);

impl<'de> Deserialize<'de> for Fields {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Fields, D::Error> {
        deserializer.deserialize_map(FieldsInOrder)
    }
}

struct FieldsInOrder;

impl<'de> Visitor<'de> for FieldsInOrder {
    type Value = Fields;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Fields, A::Error> {
        let mut fields = Vec::new();
        while let Some(field) = map.next_entry::<String, Value>()? {
            fields.push(field);
        }
        Ok(Fields(fields))
    }
}

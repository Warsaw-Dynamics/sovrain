use std::collections::HashMap;
use std::time::Duration;

use anyhow::{Result, anyhow};
use aws_lc_rs::signature::{ED25519, UnparsedPublicKey};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use rusqlite::{OptionalExtension as _, Transaction, params};
use std::sync::Arc;

use tokio::sync::{Mutex, OwnedMutexGuard, RwLock};

use crate::billing::payments::Payments;
use crate::billing::period::{add_months, period_at};
use crate::tenancy::Ts;
use crate::web::App;

pub const PREFIX: &str = "svl_";
pub const ISSUER: &str = "releases.sovrain.app";
pub const TRIAL: Duration = Duration::from_secs(30 * 86_400);
pub const GRACE: Duration = Duration::from_secs(14 * 86_400);
pub const GRACE_DAYS: u32 = 14;
const MAX_GRACE_DAYS: u64 = 365;
pub const WARN_ALL_DAYS: i64 = 5;
pub const WARN_BEFORE_EXPIRY_DAYS: i64 = 3;
pub const WARN_BEFORE_TRIAL_END_DAYS: i64 = 3;
const MAX_TERM_MONTHS: u64 = 120;
const CLOCK_SKEW: Duration = Duration::from_secs(3_600);
const MAX_LENGTH: usize = 4096;
pub const EMBEDDED_KEYS: &str = "sv-2026:9kwZGVSCkJC2E7hf0S1y6B+VMTxs65glne+z7vwHMWw=";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Variant {
    Cloud,
    SelfHosted,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Claims {
    pub sub: String,
    pub inst: String,
    pub users: u32,
    pub iat: Ts,
    pub exp: Ts,
    pub term_months: Option<u32>,
    pub use_by: Option<Ts>,
    pub installation: Option<String>,
    pub offline: bool,
    pub grace_days: u32,
}

impl Claims {
    pub fn grace(&self) -> Duration {
        Duration::from_secs(u64::from(self.grace_days) * 86_400)
    }
}

#[derive(Debug, PartialEq, thiserror::Error)]
pub enum LicenseError {
    #[error("This is not a Sovrain license. Paste the whole text that starts with svl_.")]
    Malformed,
    #[error("This license was not issued by releases.sovrain.app.")]
    BadSignature,
    #[error("This license expired on {0}. Generate a new one at releases.sovrain.app.")]
    Expired(String),
    #[error("This license was revoked at releases.sovrain.app. Generate a new one there.")]
    Revoked,
    #[error("This license had to be activated by {0}. Generate a new one at releases.sovrain.app.")]
    TooLate(String),
}

#[derive(Clone, Debug, PartialEq)]
pub struct Row {
    pub first_started_at: Ts,
    pub latest_seen_at: Ts,
    pub license: Option<String>,
    pub last_check_at: Option<Ts>,
    pub last_check_status: Option<String>,
    pub trial_notice_closed_at: Option<Ts>,
    pub valid_from: Option<Ts>,
    pub valid_until: Option<Ts>,
    pub term_subject: Option<String>,
    pub pending: Option<Pending>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Pending {
    pub license: String,
    pub valid_from: Ts,
    pub valid_until: Ts,
    pub term_subject: String,
}

impl Row {
    pub fn trial_ends(&self) -> Ts {
        self.first_started_at.plus(TRIAL)
    }

    pub fn has_pending_due(&self, now: Ts) -> bool {
        self.pending.as_ref().is_some_and(|pending| pending.valid_from <= now)
    }

    pub fn switched(&self, now: Ts) -> Row {
        match &self.pending {
            Some(pending) if pending.valid_from <= now => Row {
                license: Some(pending.license.clone()),
                last_check_at: None,
                last_check_status: None,
                valid_from: Some(pending.valid_from),
                valid_until: Some(pending.valid_until),
                term_subject: Some(pending.term_subject.clone()),
                pending: None,
                ..self.clone()
            },
            _ => self.clone(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Start {
    WhenCurrentEnds,
    Now,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Takeover {
    AsUsual,
    Now,
    After(Ts),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Placement {
    Current(Ts, Ts),
    Pending(Ts, Ts),
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Billing {
    pub completed_at: Option<Ts>,
    pub paid_through: Option<Ts>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum LockReason {
    TrialEnded(Ts),
    LicenseExpired(Ts),
    Unpaid(Ts),
    Revoked,
    ClockMovedBack,
}

#[derive(Clone, Debug, PartialEq)]
pub enum State {
    Trial { ends: Ts, ready: bool, seats: Option<u32> },
    Active { until: Ts, seats: Option<u32> },
    Grace { expired: Ts, locks: Ts, seats: Option<u32> },
    Locked { reason: LockReason },
}

impl State {
    pub fn is_locked(&self) -> bool {
        matches!(self, State::Locked { .. })
    }
}

pub type PublicKey = (String, [u8; 32]);

pub fn parse_keys(text: &str) -> Result<Vec<PublicKey>> {
    text.split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .map(|entry| {
            let (kid, key) = entry
                .split_once(':')
                .ok_or_else(|| anyhow!("license key '{entry}' must be '<kid>:<base64 of 32 bytes>'"))?;
            let raw = STANDARD
                .decode(key)
                .map_err(|e| anyhow!("license key '{kid}' is not base64: {e}"))?;
            let bytes: [u8; 32] = raw
                .try_into()
                .map_err(|raw: Vec<u8>| anyhow!("license key '{kid}' has {} bytes, an Ed25519 key has 32", raw.len()))?;
            Ok((kid.to_string(), bytes))
        })
        .collect()
}

pub fn verify(text: &str, keys: &[PublicKey], now: Ts) -> Result<Claims, LicenseError> {
    let claims = verify_signature(text, keys)?;
    if now.is_before(claims.exp) {
        return Ok(claims);
    }
    Err(LicenseError::Expired(claims.exp.to_string()[..10].to_string()))
}

fn verify_signature(text: &str, keys: &[PublicKey]) -> Result<Claims, LicenseError> {
    let text = text.trim();
    if text.len() > MAX_LENGTH {
        return Err(LicenseError::Malformed);
    }
    let body = text.strip_prefix(PREFIX).ok_or(LicenseError::Malformed)?;
    let parts: Vec<&str> = body.split('.').collect();
    let [header, payload, signature] = parts[..] else {
        return Err(LicenseError::Malformed);
    };
    let header: serde_json::Value = decode_json(header)?;
    if header["alg"] != "EdDSA" {
        return Err(LicenseError::Malformed);
    }
    let kid = header["kid"].as_str().ok_or(LicenseError::Malformed)?;
    let key = keys.iter().find(|(id, _)| id == kid).ok_or(LicenseError::BadSignature)?;
    let signature = URL_SAFE_NO_PAD.decode(signature).map_err(|_| LicenseError::Malformed)?;
    let input = format!("{}.{}", parts[0], parts[1]);
    UnparsedPublicKey::new(&ED25519, key.1)
        .verify(input.as_bytes(), &signature)
        .map_err(|_| LicenseError::BadSignature)?;
    let payload: serde_json::Value = decode_json(payload)?;
    claims(&payload).ok_or(LicenseError::Malformed)
}

fn decode_json(part: &str) -> Result<serde_json::Value, LicenseError> {
    let bytes = URL_SAFE_NO_PAD.decode(part).map_err(|_| LicenseError::Malformed)?;
    serde_json::from_slice(&bytes).map_err(|_| LicenseError::Malformed)
}

fn claims(payload: &serde_json::Value) -> Option<Claims> {
    if payload["iss"] != ISSUER {
        return None;
    }
    Some(Claims {
        sub: payload["sub"].as_str()?.to_string(),
        inst: payload["inst"].as_str()?.to_string(),
        users: u32::try_from(payload["users"].as_u64()?).ok()?,
        iat: Ts::from_epoch_second(payload["iat"].as_i64()?).ok()?,
        exp: Ts::from_epoch_second(payload["exp"].as_i64()?).ok()?,
        term_months: optional(&payload["term_months"], term_months)?,
        use_by: optional(&payload["use_by"], |value| Ts::from_epoch_second(value.as_i64()?).ok())?,
        installation: optional(&payload["ins"], |value| value.as_str().map(str::to_string))?,
        offline: optional(&payload["offline"], serde_json::Value::as_bool)?.unwrap_or(false),
        grace_days: optional(&payload["grace_days"], grace_days)?.unwrap_or(GRACE_DAYS),
    })
}

fn grace_days(value: &serde_json::Value) -> Option<u32> {
    let days = value.as_u64().filter(|days| *days <= MAX_GRACE_DAYS)?;
    u32::try_from(days).ok()
}

fn optional<T>(value: &serde_json::Value, read: impl Fn(&serde_json::Value) -> Option<T>) -> Option<Option<T>> {
    if value.is_null() {
        return Some(None);
    }
    read(value).map(Some)
}

fn term_months(value: &serde_json::Value) -> Option<u32> {
    let months = value.as_u64().filter(|months| (1..=MAX_TERM_MONTHS).contains(months))?;
    u32::try_from(months).ok()
}

pub fn state(variant: Variant, row: &Row, billing: &Billing, now: Ts, keys: &[PublicKey]) -> State {
    let row = &row.switched(now);
    if now.plus(CLOCK_SKEW).is_before(row.latest_seen_at) {
        return State::Locked { reason: LockReason::ClockMovedBack };
    }
    let license = verified(row, keys);
    if variant == Variant::SelfHosted && row.last_check_status.as_deref() == Some("revoked") && row.license.is_some() {
        return State::Locked { reason: LockReason::Revoked };
    }
    let ends = row.trial_ends();
    if now.is_before(ends) {
        return match variant {
            Variant::Cloud => State::Trial { ends, ready: billing.completed_at.is_some(), seats: None },
            Variant::SelfHosted => State::Trial { ends, ready: license.is_some(), seats: license.map(|claims| claims.users) },
        };
    }
    match variant {
        Variant::Cloud => cloud_state(row, billing, now),
        Variant::SelfHosted => self_hosted_state(row, license, now),
    }
}

fn cloud_state(row: &Row, billing: &Billing, now: Ts) -> State {
    let Some(start) = service_start(row, billing) else {
        return State::Locked { reason: LockReason::TrialEnded(row.trial_ends()) };
    };
    let current = period_at(start, now);
    let due = match billing.paid_through {
        Some(paid) => period_at(start, paid).ends_at,
        None => start,
    };
    if now.is_before(due) {
        return State::Active { until: current.ends_at, seats: None };
    }
    after_expiry(due, now, None, LockReason::Unpaid(due), GRACE)
}

fn self_hosted_state(row: &Row, license: Option<Claims>, now: Ts) -> State {
    let Some(claims) = license else {
        return State::Locked { reason: LockReason::TrialEnded(row.trial_ends()) };
    };
    let until = row.valid_until.unwrap_or(claims.exp);
    let seats = Some(claims.users);
    if now.is_before(until) {
        return State::Active { until, seats };
    }
    after_expiry(until, now, seats, LockReason::LicenseExpired(until), claims.grace())
}

fn after_expiry(expired: Ts, now: Ts, seats: Option<u32>, reason: LockReason, grace: Duration) -> State {
    let locks = expired.plus(grace);
    if now.is_before(locks) {
        return State::Grace { expired, locks, seats };
    }
    State::Locked { reason }
}

pub fn verified(row: &Row, keys: &[PublicKey]) -> Option<Claims> {
    row.license.as_deref().and_then(|text| verify_signature(text, keys).ok())
}

pub fn verified_pending(row: &Row, keys: &[PublicKey]) -> Option<Claims> {
    row.pending.as_ref().and_then(|pending| verify_signature(&pending.license, keys).ok())
}

pub fn service_start(row: &Row, billing: &Billing) -> Option<Ts> {
    billing.completed_at.map(|completed_at| completed_at.max(row.trial_ends()))
}

pub fn term(row: &Row, claims: &Claims, now: Ts) -> Result<(Ts, Ts), LicenseError> {
    if let (Some(from), Some(until)) = (row.valid_from, row.valid_until)
        && row.term_subject.as_deref() == Some(claims.sub.as_str())
    {
        return Ok((from, until));
    }
    usable(claims, now)?;
    let Some(months) = claims.term_months else {
        return Ok((claims.iat, claims.exp));
    };
    let start = match row.valid_until {
        _ if now.is_before(row.trial_ends()) => row.trial_ends(),
        Some(until) if now <= until.plus(GRACE) => until,
        _ => now,
    };
    Ok((start, add_months(start, months)))
}

pub fn takeover(state: &State, row: &Row, claims: &Claims, start: Start) -> Takeover {
    match (state, start) {
        (State::Active { .. }, _) if row.term_subject.as_deref() == Some(claims.sub.as_str()) => Takeover::AsUsual,
        (State::Active { until, .. }, Start::WhenCurrentEnds) => Takeover::After(*until),
        (State::Active { .. }, Start::Now) => Takeover::Now,
        _ => Takeover::AsUsual,
    }
}

pub fn place(row: &Row, claims: &Claims, now: Ts, takeover: Takeover) -> Result<Placement, LicenseError> {
    match takeover {
        Takeover::AsUsual => term(row, claims, now).map(|(from, until)| Placement::Current(from, until)),
        Takeover::Now => usable(claims, now).map(|()| {
            let (from, until) = span(claims, now);
            Placement::Current(from, until)
        }),
        Takeover::After(ends) => usable(claims, now).map(|()| {
            let (from, until) = span(claims, ends);
            Placement::Pending(from, until)
        }),
    }
}

fn usable(claims: &Claims, now: Ts) -> Result<(), LicenseError> {
    match claims.use_by {
        Some(use_by) if use_by.is_before(now) => Err(LicenseError::TooLate(use_by.to_string()[..10].to_string())),
        _ => Ok(()),
    }
}

fn span(claims: &Claims, start: Ts) -> (Ts, Ts) {
    match claims.term_months {
        Some(months) => (start, add_months(start, months)),
        None => (start.max(claims.iat), claims.exp),
    }
}

fn placed(current: &Row, text: String, subject: String, placement: Placement) -> Row {
    let same = current.term_subject.as_deref() == Some(subject.as_str());
    match placement {
        Placement::Current(from, until) if same => Row { license: Some(text), valid_from: Some(from), valid_until: Some(until), ..current.clone() },
        Placement::Current(from, until) => Row {
            license: Some(text),
            last_check_at: None,
            last_check_status: None,
            valid_from: Some(from),
            valid_until: Some(until),
            term_subject: Some(subject),
            pending: None,
            ..current.clone()
        },
        Placement::Pending(from, until) => {
            let pending = Pending { license: text, valid_from: from, valid_until: until, term_subject: subject };
            Row { pending: Some(pending), ..current.clone() }
        }
    }
}

pub struct Gate {
    rows: RwLock<HashMap<String, Row>>,
    variant: Variant,
    keys: Vec<PublicKey>,
    payments: Box<dyn Payments>,
    seats: Arc<Mutex<()>>,
}

impl Gate {
    pub fn new(variant: Variant, keys: Vec<PublicKey>, payments: Box<dyn Payments>) -> Gate {
        Gate { rows: RwLock::new(HashMap::new()), variant, keys, payments, seats: Arc::new(Mutex::new(())) }
    }

    pub fn variant(&self) -> Variant {
        self.variant
    }

    pub async fn hold_seats(&self) -> OwnedMutexGuard<()> {
        self.seats.clone().lock_owned().await
    }

    pub fn keys(&self) -> &[PublicKey] {
        &self.keys
    }

    pub async fn state(&self, app: &App, slug: &str) -> Result<State> {
        let row = self.row(app, slug).await?;
        let billing = self.billing(app, slug).await?;
        Ok(state(self.variant, &row, &billing, app.now(), &self.keys))
    }

    pub async fn billing(&self, app: &App, slug: &str) -> Result<Billing> {
        if self.variant == Variant::SelfHosted {
            return Ok(Billing::default());
        }
        let completed_at = crate::billing::store::load(app, slug).await?.map(|stored| stored.completed_at);
        Ok(Billing { completed_at, paid_through: self.payments.paid_through(completed_at, app.now()) })
    }

    pub async fn row(&self, app: &App, slug: &str) -> Result<Row> {
        let cached = self.rows.read().await.get(slug).cloned();
        match cached {
            Some(row) if row.has_pending_due(app.now()) => self.touch(app, slug).await,
            Some(row) => Ok(row),
            None => self.touch(app, slug).await,
        }
    }

    pub async fn touch(&self, app: &App, slug: &str) -> Result<Row> {
        let now = app.now();
        let key = slug.to_string();
        let row = app.tenancy.node().write(move |tx| init_and_touch(tx, &key, now)).await?;
        self.remember(slug, row).await
    }

    pub async fn save(&self, app: &App, slug: &str, text: &str, start: Start) -> Result<Result<Claims, LicenseError>> {
        let claims = match verify(text, &self.keys, app.now()) {
            Ok(claims) => claims,
            Err(error) => return Ok(Err(error)),
        };
        let stored = text.trim().to_string();
        let now = app.now();
        let (variant, keys) = (self.variant, self.keys.clone());
        let key = slug.to_string();
        let terms = claims.clone();
        let saved = app
            .tenancy
            .node()
            .write(move |tx| {
                let current = with_term_subject(init_and_touch(tx, &key, now)?, &keys);
                if revoked_before(&current, &terms.sub) {
                    return Ok(Err(LicenseError::Revoked));
                }
                let running = state(variant, &current, &Billing::default(), now, &keys);
                let placement = match place(&current, &terms, now, takeover(&running, &current, &terms, start)) {
                    Ok(placement) => placement,
                    Err(error) => return Ok(Err(error)),
                };
                let row = Row { latest_seen_at: now, ..placed(&current, stored, terms.sub.clone(), placement) };
                write_row(tx, &key, &row)?;
                read(tx, &key).map(Ok)
            })
            .await?;
        match saved {
            Ok(row) => {
                self.remember(slug, row).await?;
                Ok(Ok(claims))
            }
            Err(error) => Ok(Err(error)),
        }
    }

    pub async fn close_trial_notice(&self, app: &App, slug: &str) -> Result<()> {
        let now = app.now();
        let key = slug.to_string();
        let row = app
            .tenancy
            .node()
            .write(move |tx| {
                init_and_touch(tx, &key, now)?;
                tx.execute(
                    "UPDATE organization_license SET trial_notice_closed_at = ?2 WHERE slug = ?1 AND trial_notice_closed_at IS NULL",
                    params![key, now],
                )?;
                read(tx, &key)
            })
            .await?;
        self.remember(slug, row).await?;
        Ok(())
    }

    pub async fn record_check(&self, app: &App, slug: &str, checked: &str, status: &str) -> Result<()> {
        let now = app.now();
        let status = status.to_string();
        let checked = checked.to_string();
        let key = slug.to_string();
        let row = app
            .tenancy
            .node()
            .write(move |tx| {
                init_and_touch(tx, &key, now)?;
                tx.execute(
                    "UPDATE organization_license SET last_check_at = ?1, last_check_status = ?2 WHERE slug = ?3 AND license = ?4",
                    params![now, status, key, checked],
                )?;
                read(tx, &key)
            })
            .await?;
        self.remember(slug, row).await?;
        Ok(())
    }

    async fn remember(&self, slug: &str, row: Row) -> Result<Row> {
        self.rows.write().await.insert(slug.to_string(), row.clone());
        Ok(row)
    }

    async fn forget(&self, slug: &str) {
        self.rows.write().await.remove(slug);
    }
}

const ORGANIZATION_TABLES: [&str; 3] = ["organization_license", "organization_billing", "organization_billing_period"];

pub async fn forget(app: &App, slug: &str) -> Result<()> {
    let key = slug.to_string();
    app.tenancy
        .node()
        .write(move |tx| {
            for table in ORGANIZATION_TABLES {
                tx.execute(&format!("DELETE FROM {table} WHERE slug = ?1"), params![key])?;
            }
            Ok(())
        })
        .await?;
    if let Some(gate) = app.license.as_ref() {
        gate.forget(slug).await;
    }
    Ok(())
}

const CHECK_STATUSES: [&str; 4] = ["active", "revoked", "expired", "unknown"];

pub async fn check_online(app: &App) -> Result<()> {
    let Some(gate) = app.license.clone() else {
        return Ok(());
    };
    let mut failed = Vec::new();
    for slug in app.tenancy.list_slugs()? {
        if let Err(error) = check_organization(app, &gate, &slug).await {
            failed.push(format!("{slug}: {error:#}"));
        }
    }
    if failed.is_empty() {
        return Ok(());
    }
    Err(anyhow!("the license check failed for {}", failed.join("; ")))
}

async fn check_organization(app: &App, gate: &Gate, slug: &str) -> Result<()> {
    let row = gate.touch(app, slug).await?;
    let offline = verified(&row, gate.keys()).is_some_and(|claims| claims.offline);
    let (Some(license), Variant::SelfHosted, false) = (row.license.clone(), gate.variant(), offline) else {
        return Ok(());
    };
    let users = crate::web::seats::active_users(app, slug).await?;
    let installation = crate::installation::id(app).await?;
    let mut body = serde_json::json!({ "license": license, "version": env!("CARGO_PKG_VERSION"), "users": users, "installation": installation });
    if let Some(until) = row.valid_until {
        body["validUntil"] = serde_json::Value::String(until.timestamp().to_string());
    }
    let reply: serde_json::Value = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .build()?
        .post(&app.cfg.license_check_url)
        .json(&body)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let status = reply["status"].as_str().unwrap_or_default();
    if !CHECK_STATUSES.contains(&status) {
        return Err(anyhow!("{} answered an unknown license status '{status}'", app.cfg.license_check_url));
    }
    gate.record_check(app, slug, &license, status).await
}

pub fn check_delay(base_url: &str) -> Duration {
    let spread = base_url.bytes().fold(0u64, |hash, byte| hash.wrapping_mul(31).wrapping_add(u64::from(byte)));
    Duration::from_secs(spread % 3_600)
}

pub async fn touch(app: &App) -> Result<()> {
    let Some(gate) = app.license.clone() else {
        return Ok(());
    };
    for slug in app.tenancy.list_slugs()? {
        gate.touch(app, &slug).await?;
    }
    Ok(())
}

fn with_term_subject(row: Row, keys: &[PublicKey]) -> Row {
    if row.term_subject.is_some() {
        return row;
    }
    let term_subject = verified(&row, keys).map(|claims| claims.sub);
    Row { term_subject, ..row }
}

fn revoked_before(current: &Row, subject: &str) -> bool {
    current.last_check_status.as_deref() == Some("revoked") && current.term_subject.as_deref() == Some(subject)
}

fn init_and_touch(tx: &Transaction<'_>, slug: &str, now: Ts) -> Result<Row> {
    tx.execute(
        "INSERT OR IGNORE INTO organization_license (slug, first_started_at, latest_seen_at) VALUES (?1, ?2, ?2)",
        params![slug, now],
    )?;
    tx.execute(
        "UPDATE organization_license SET latest_seen_at = ?2 WHERE slug = ?1 AND latest_seen_at < ?2",
        params![slug, now],
    )?;
    let row = read(tx, slug)?;
    if row.has_pending_due(now) {
        let switched = row.switched(now);
        write_row(tx, slug, &switched)?;
        return Ok(switched);
    }
    Ok(row)
}

fn write_row(tx: &Transaction<'_>, slug: &str, row: &Row) -> Result<()> {
    let pending = row.pending.as_ref();
    tx.execute(
        "UPDATE organization_license SET latest_seen_at = ?2, license = ?3, last_check_at = ?4, last_check_status = ?5, license_valid_from = ?6, license_valid_until = ?7, license_term_subject = ?8, pending_license = ?9, pending_valid_from = ?10, pending_valid_until = ?11, pending_term_subject = ?12 WHERE slug = ?1",
        params![
            slug,
            row.latest_seen_at,
            row.license,
            row.last_check_at,
            row.last_check_status,
            row.valid_from,
            row.valid_until,
            row.term_subject,
            pending.map(|pending| &pending.license),
            pending.map(|pending| pending.valid_from),
            pending.map(|pending| pending.valid_until),
            pending.map(|pending| &pending.term_subject),
        ],
    )?;
    Ok(())
}

fn read(tx: &Transaction<'_>, slug: &str) -> Result<Row> {
    tx.query_row(
        "SELECT first_started_at, latest_seen_at, license, last_check_at, last_check_status, trial_notice_closed_at, license_valid_from, license_valid_until, license_term_subject, pending_license, pending_valid_from, pending_valid_until, pending_term_subject FROM organization_license WHERE slug = ?1",
        params![slug],
        |row| {
            let pending = match (row.get(9)?, row.get(10)?, row.get(11)?, row.get(12)?) {
                (Some(license), Some(valid_from), Some(valid_until), Some(term_subject)) => Some(Pending { license, valid_from, valid_until, term_subject }),
                _ => None,
            };
            Ok(Row {
                first_started_at: row.get(0)?,
                latest_seen_at: row.get(1)?,
                license: row.get(2)?,
                last_check_at: row.get(3)?,
                last_check_status: row.get(4)?,
                trial_notice_closed_at: row.get(5)?,
                valid_from: row.get(6)?,
                valid_until: row.get(7)?,
                term_subject: row.get(8)?,
                pending,
            })
        },
    )
    .optional()?
    .ok_or_else(|| anyhow!("organization_license has no row for '{slug}' after it was initialised"))
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};

    use super::*;
    use crate::billing::payments::{DetailsArePayment, Payments};

    const TRIAL_END: &str = "2026-12-10T00:00:00Z";
    const DAY: Duration = Duration::from_secs(86_400);

    pub fn sign(pair: &Ed25519KeyPair, kid: &str, payload: serde_json::Value) -> String {
        let header = URL_SAFE_NO_PAD.encode(serde_json::json!({"alg": "EdDSA", "kid": kid, "typ": "JWT"}).to_string());
        let body = URL_SAFE_NO_PAD.encode(payload.to_string());
        let signature = URL_SAFE_NO_PAD.encode(pair.sign(format!("{header}.{body}").as_bytes()).as_ref());
        format!("{PREFIX}{header}.{body}.{signature}")
    }

    fn pair() -> (Ed25519KeyPair, Vec<PublicKey>) {
        let pair = Ed25519KeyPair::generate().unwrap();
        let key: [u8; 32] = pair.public_key().as_ref().try_into().unwrap();
        (pair, vec![("sv-test".to_string(), key)])
    }

    fn at(text: &str) -> Ts {
        Ts::parse(text).unwrap()
    }

    fn payload(users: u64, exp: &str) -> serde_json::Value {
        terms("lic_7", users, "2026-11-17T00:00:00Z", "2027-01-16T00:00:00Z", exp)
    }

    fn terms(sub: &str, users: u64, iat: &str, use_by: &str, exp: &str) -> serde_json::Value {
        serde_json::json!({"iss": ISSUER, "sub": sub, "inst": "auth.acme.example", "users": users,
            "iat": at(iat).epoch_second(), "exp": at(exp).epoch_second(),
            "term_months": 12, "use_by": at(use_by).epoch_second()})
    }

    fn before_terms(users: u64, iat: &str, exp: &str) -> serde_json::Value {
        serde_json::json!({"iss": ISSUER, "sub": "lic_0", "inst": "auth.acme.example", "users": users,
            "iat": at(iat).epoch_second(), "exp": at(exp).epoch_second()})
    }

    fn row(license: Option<String>) -> Row {
        Row {
            first_started_at: at("2026-11-10T00:00:00Z"),
            latest_seen_at: at("2026-11-17T00:00:00Z"),
            license,
            last_check_at: None,
            last_check_status: None,
            trial_notice_closed_at: None,
            valid_from: None,
            valid_until: None,
            term_subject: None,
            pending: None,
        }
    }

    fn activate(previous: &Row, text: String, keys: &[PublicKey], now: Ts) -> Row {
        let claims = verify(&text, keys, now).unwrap();
        let (from, until) = term(previous, &claims, now).unwrap();
        Row { license: Some(text), valid_from: Some(from), valid_until: Some(until), term_subject: Some(claims.sub), ..previous.clone() }
    }

    fn completed(at_: &str) -> Billing {
        Billing { completed_at: Some(at(at_)), paid_through: None }
    }

    fn paid(completed_at: &str, now: Ts) -> Billing {
        let completed_at = Some(at(completed_at));
        Billing { completed_at, paid_through: DetailsArePayment.paid_through(completed_at, now) }
    }

    struct PaidThrough(Option<Ts>);

    impl Payments for PaidThrough {
        fn paid_through(&self, _completed_at: Option<Ts>, _now: Ts) -> Option<Ts> {
            self.0
        }
    }

    fn cloud(billing: &Billing, now: &str) -> State {
        state(Variant::Cloud, &row(None), billing, at(now), &[])
    }

    #[test]
    fn verifies_signed_license() {
        // given
        let (pair, keys) = pair();
        let text = sign(&pair, "sv-test", payload(10, "2027-11-17T00:00:00Z"));
        // when
        let claims = verify(&text, &keys, at("2026-11-18T00:00:00Z")).unwrap();
        // then
        assert_eq!((claims.users, claims.inst.as_str(), claims.sub.as_str()), (10, "auth.acme.example", "lic_7"));
        assert_eq!((claims.term_months, claims.use_by), (Some(12), Some(at("2027-01-16T00:00:00Z"))));
    }

    #[test]
    fn rejects_tampered_payload() {
        // given
        let (pair, keys) = pair();
        let text = sign(&pair, "sv-test", payload(10, "2027-11-17T00:00:00Z"));
        let parts: Vec<&str> = text.split('.').collect();
        let forged = format!("{}.{}.{}", parts[0], URL_SAFE_NO_PAD.encode(payload(1000, "2027-11-17T00:00:00Z").to_string()), parts[2]);
        // when / then
        assert_eq!(verify(&forged, &keys, at("2026-11-18T00:00:00Z")), Err(LicenseError::BadSignature));
    }

    #[test]
    fn rejects_unknown_kid_and_garbage() {
        // given
        let (pair, keys) = pair();
        let text = sign(&pair, "sv-other", payload(10, "2027-11-17T00:00:00Z"));
        // when / then
        assert_eq!(verify(&text, &keys, at("2026-11-18T00:00:00Z")), Err(LicenseError::BadSignature));
        assert_eq!(verify("wdl_abc", &keys, at("2026-11-18T00:00:00Z")), Err(LicenseError::Malformed));
        assert_eq!(verify("svl_a.b", &keys, at("2026-11-18T00:00:00Z")), Err(LicenseError::Malformed));
    }

    #[test]
    fn trial_lasts_thirty_days() {
        // given
        let row = row(None);
        // when
        let during = state(Variant::SelfHosted, &row, &Billing::default(), at("2026-12-09T23:00:00Z"), &[]);
        let after = state(Variant::SelfHosted, &row, &Billing::default(), at(TRIAL_END), &[]);
        // then
        assert_eq!(during, State::Trial { ends: at(TRIAL_END), ready: false, seats: None });
        assert_eq!(after, State::Locked { reason: LockReason::TrialEnded(at(TRIAL_END)) });
    }

    #[test]
    fn should_still_lock_when_the_clock_moves_back() {
        // given
        let (pair, keys) = pair();
        let licensed = activate(&row(None), sign(&pair, "sv-test", payload(10, "2028-01-31T00:00:00Z")), &keys, at("2026-11-17T00:00:00Z"));
        let back = at("2026-11-16T00:00:00Z");
        // when
        let selfhost = state(Variant::SelfHosted, &licensed, &Billing::default(), back, &keys);
        let cloud = state(Variant::Cloud, &row(None), &completed("2026-11-12T00:00:00Z"), back, &[]);
        // then
        assert_eq!(selfhost, State::Locked { reason: LockReason::ClockMovedBack });
        assert_eq!(cloud, State::Locked { reason: LockReason::ClockMovedBack });
    }

    #[test]
    fn revoked_check_locks_and_unknown_does_not() {
        // given
        let (pair, keys) = pair();
        let mut revoked = row(Some(sign(&pair, "sv-test", payload(10, "2027-11-17T00:00:00Z"))));
        revoked.last_check_status = Some("revoked".into());
        let mut unknown = revoked.clone();
        unknown.last_check_status = Some("unknown".into());
        let now = at("2026-12-20T00:00:00Z");
        // when
        let locked = state(Variant::SelfHosted, &revoked, &Billing::default(), now, &keys);
        let running = state(Variant::SelfHosted, &unknown, &Billing::default(), now, &keys);
        // then
        assert_eq!(locked, State::Locked { reason: LockReason::Revoked });
        assert!(!running.is_locked(), "{running:?}");
    }

    #[test]
    fn should_keep_the_trial_when_a_license_is_activated_early() {
        // given
        let (pair, keys) = pair();
        let licensed = activate(&row(None), sign(&pair, "sv-test", payload(10, "2028-01-31T00:00:00Z")), &keys, at("2026-11-15T00:00:00Z"));
        // when
        let state = state(Variant::SelfHosted, &licensed, &Billing::default(), at("2026-11-20T00:00:00Z"), &keys);
        // then
        assert_eq!(state, State::Trial { ends: at(TRIAL_END), ready: true, seats: Some(10) });
    }

    #[test]
    fn should_start_the_year_when_the_trial_ends() {
        // given
        let (pair, keys) = pair();
        let text = sign(&pair, "sv-test", terms("lic_1", 10, "2026-11-14T00:00:00Z", "2026-12-14T00:00:00Z", "2028-01-31T00:00:00Z"));
        // when
        let licensed = activate(&row(None), text, &keys, at("2026-11-15T00:00:00Z"));
        // then
        assert_eq!((licensed.valid_from, licensed.valid_until), (Some(at(TRIAL_END)), Some(at("2027-12-10T00:00:00Z"))));
    }

    #[test]
    fn should_start_the_year_at_activation_after_the_trial_lock() {
        // given
        let (pair, keys) = pair();
        let text = sign(&pair, "sv-test", terms("lic_1", 10, "2026-12-19T00:00:00Z", "2027-01-19T00:00:00Z", "2028-03-31T00:00:00Z"));
        // when
        let licensed = activate(&row(None), text, &keys, at("2026-12-20T08:00:00Z"));
        // then
        assert_eq!(licensed.valid_from, Some(at("2026-12-20T08:00:00Z")));
        assert_eq!(licensed.valid_until, Some(at("2027-12-20T08:00:00Z")));
    }

    fn year_one(pair: &Ed25519KeyPair, keys: &[PublicKey]) -> Row {
        let text = sign(pair, "sv-test", terms("lic_1", 10, "2026-11-14T00:00:00Z", "2026-12-14T00:00:00Z", "2028-01-31T00:00:00Z"));
        activate(&row(None), text, keys, at("2026-11-15T00:00:00Z"))
    }

    fn renewal(pair: &Ed25519KeyPair) -> String {
        sign(pair, "sv-test", terms("lic_2", 20, "2027-11-01T00:00:00Z", "2028-02-01T00:00:00Z", "2029-06-30T00:00:00Z"))
    }

    #[test]
    fn should_extend_from_the_old_end_when_renewed_within_the_grace() {
        // given
        let (pair, keys) = pair();
        let first = year_one(&pair, &keys);
        // when
        let renewed = activate(&first, renewal(&pair), &keys, at("2027-12-15T00:00:00Z"));
        // then
        assert_eq!(renewed.valid_from, Some(at("2027-12-10T00:00:00Z")));
        assert_eq!(renewed.valid_until, Some(at("2028-12-10T00:00:00Z")));
    }

    #[test]
    fn should_extend_from_the_old_end_when_renewed_early() {
        // given
        let (pair, keys) = pair();
        let first = year_one(&pair, &keys);
        // when
        let renewed = activate(&first, renewal(&pair), &keys, at("2027-11-20T00:00:00Z"));
        // then
        assert_eq!(renewed.valid_from, Some(at("2027-12-10T00:00:00Z")));
        assert_eq!(renewed.valid_until, Some(at("2028-12-10T00:00:00Z")));
    }

    #[test]
    fn should_start_at_activation_when_renewed_after_the_lock() {
        // given
        let (pair, keys) = pair();
        let first = year_one(&pair, &keys);
        // when
        let renewed = activate(&first, renewal(&pair), &keys, at("2027-12-30T06:00:00Z"));
        // then
        assert_eq!(renewed.valid_from, Some(at("2027-12-30T06:00:00Z")));
        assert_eq!(renewed.valid_until, Some(at("2028-12-30T06:00:00Z")));
    }

    #[test]
    fn should_keep_the_dates_when_the_same_license_is_pasted_again() {
        // given
        let (pair, keys) = pair();
        let first = year_one(&pair, &keys);
        let again = verify(first.license.as_deref().unwrap(), &keys, at("2027-03-01T00:00:00Z")).unwrap();
        // when
        let dates = term(&first, &again, at("2027-03-01T00:00:00Z")).unwrap();
        // then
        assert_eq!(dates, (at(TRIAL_END), at("2027-12-10T00:00:00Z")));
    }

    #[test]
    fn should_keep_the_dates_when_a_removed_license_is_pasted_again() {
        // given
        let (pair, keys) = pair();
        let first = year_one(&pair, &keys);
        let removed = Row { license: None, ..first.clone() };
        let again = verify(first.license.as_deref().unwrap(), &keys, at("2027-03-01T00:00:00Z")).unwrap();
        // when
        let dates = term(&removed, &again, at("2027-03-01T00:00:00Z")).unwrap();
        // then
        assert_eq!(dates, (at(TRIAL_END), at("2027-12-10T00:00:00Z")));
    }

    #[test]
    fn should_renew_from_the_old_end_when_another_license_follows_a_removed_one() {
        // given
        let (pair, keys) = pair();
        let removed = Row { license: None, ..year_one(&pair, &keys) };
        // when
        let early = activate(&removed, renewal(&pair), &keys, at("2027-11-20T00:00:00Z"));
        let late = activate(&removed, renewal(&pair), &keys, at("2027-12-30T06:00:00Z"));
        // then
        assert_eq!((early.valid_from, early.valid_until), (Some(at("2027-12-10T00:00:00Z")), Some(at("2028-12-10T00:00:00Z"))));
        assert_eq!((late.valid_from, late.valid_until), (Some(at("2027-12-30T06:00:00Z")), Some(at("2028-12-30T06:00:00Z"))));
    }

    #[test]
    fn should_refuse_a_license_past_its_use_by() {
        // given
        let (pair, keys) = pair();
        let text = sign(&pair, "sv-test", terms("lic_1", 10, "2026-11-14T00:00:00Z", "2026-12-14T00:00:00Z", "2028-01-31T00:00:00Z"));
        let claims = verify(&text, &keys, at("2026-12-15T00:00:00Z")).unwrap();
        // when
        let refused = term(&row(None), &claims, at("2026-12-15T00:00:00Z")).unwrap_err();
        // then
        assert_eq!(refused, LicenseError::TooLate("2026-12-14".into()));
        assert!(refused.to_string().contains("enerate a new one at releases.sovrain.app"), "{refused}");
    }

    #[test]
    fn should_run_the_whole_term_even_past_exp() {
        // given
        let (pair, keys) = pair();
        let text = sign(&pair, "sv-test", terms("lic_1", 10, "2026-12-19T00:00:00Z", "2027-01-19T00:00:00Z", "2027-06-01T00:00:00Z"));
        // when
        let licensed = activate(&row(None), text, &keys, at("2026-12-20T08:00:00Z"));
        // then
        assert_eq!(licensed.valid_until, Some(at("2027-12-20T08:00:00Z")));
    }

    #[test]
    fn should_start_a_license_replaced_in_the_trial_when_the_trial_ends() {
        // given
        let (pair, keys) = pair();
        let first = year_one(&pair, &keys);
        let other = sign(&pair, "sv-test", terms("lic_3", 30, "2026-11-20T00:00:00Z", "2026-12-20T00:00:00Z", "2028-01-31T00:00:00Z"));
        let now = at("2026-11-25T00:00:00Z");
        let claims = verify(&other, &keys, now).unwrap();
        // when
        let running = state(Variant::SelfHosted, &first, &Billing::default(), now, &keys);
        let placement = place(&first, &claims, now, takeover(&running, &first, &claims, Start::WhenCurrentEnds)).unwrap();
        // then
        assert_eq!(placement, Placement::Current(at(TRIAL_END), at("2027-12-10T00:00:00Z")));
    }

    fn replacement(pair: &Ed25519KeyPair) -> String {
        sign(pair, "sv-test", terms("lic_9", 50, "2027-05-01T00:00:00Z", "2027-06-01T00:00:00Z", "2029-06-30T00:00:00Z"))
    }

    fn update(current: &Row, text: &str, keys: &[PublicKey], now: Ts, start: Start) -> Row {
        let claims = verify(text, keys, now).unwrap();
        let running = state(Variant::SelfHosted, current, &Billing::default(), now, keys);
        let placement = place(current, &claims, now, takeover(&running, current, &claims, start)).unwrap();
        placed(current, text.to_string(), claims.sub, placement)
    }

    #[test]
    fn should_keep_the_current_license_until_its_end_when_the_next_one_waits() {
        // given
        let (pair, keys) = pair();
        let first = year_one(&pair, &keys);
        let now = at("2027-05-10T00:00:00Z");
        let ends = at("2027-12-10T00:00:00Z");
        // when
        let waiting = update(&first, &replacement(&pair), &keys, now, Start::WhenCurrentEnds);
        let before = state(Variant::SelfHosted, &waiting, &Billing::default(), ends.minus(Duration::from_secs(1)), &keys);
        let on_the_day = state(Variant::SelfHosted, &waiting, &Billing::default(), ends, &keys);
        // then
        assert_eq!(waiting.license, first.license);
        assert_eq!(waiting.pending.as_ref().map(|pending| (pending.valid_from, pending.valid_until)), Some((ends, at("2028-12-10T00:00:00Z"))));
        assert_eq!(before, State::Active { until: ends, seats: Some(10) });
        assert_eq!(on_the_day, State::Active { until: at("2028-12-10T00:00:00Z"), seats: Some(50) });
        assert_eq!(waiting.switched(ends).term_subject.as_deref(), Some("lic_9"));
        assert_eq!(waiting.switched(ends).pending, None);
    }

    #[test]
    fn should_start_a_term_today_when_the_current_license_is_replaced_now() {
        // given
        let (pair, keys) = pair();
        let first = year_one(&pair, &keys);
        let now = at("2027-05-10T08:00:00Z");
        // when
        let replaced = update(&first, &replacement(&pair), &keys, now, Start::Now);
        // then
        assert_eq!((replaced.valid_from, replaced.valid_until), (Some(now), Some(at("2028-05-10T08:00:00Z"))));
        assert_eq!(replaced.term_subject.as_deref(), Some("lic_9"));
        assert_eq!(replaced.pending, None);
        assert_eq!(state(Variant::SelfHosted, &replaced, &Billing::default(), now, &keys), State::Active { until: at("2028-05-10T08:00:00Z"), seats: Some(50) });
    }

    #[test]
    fn should_paste_after_the_expiry_as_before_whatever_the_choice() {
        // given
        let (pair, keys) = pair();
        let first = year_one(&pair, &keys);
        let now = at("2027-12-15T00:00:00Z");
        // when
        let renewed = update(&first, &renewal(&pair), &keys, now, Start::Now);
        // then
        assert_eq!((renewed.valid_from, renewed.valid_until), (Some(at("2027-12-10T00:00:00Z")), Some(at("2028-12-10T00:00:00Z"))));
        assert_eq!(renewed.pending, None);
    }

    #[test]
    fn should_keep_the_check_status_when_the_same_license_is_pasted_again() {
        // given
        let (pair, keys) = pair();
        let mut first = year_one(&pair, &keys);
        first.last_check_status = Some("active".into());
        let now = at("2027-05-10T00:00:00Z");
        // when
        let again = update(&first, first.license.as_deref().unwrap(), &keys, now, Start::Now);
        // then
        assert_eq!(again.last_check_status.as_deref(), Some("active"));
        assert_eq!((again.valid_from, again.valid_until), (first.valid_from, first.valid_until));
    }

    #[test]
    fn should_refuse_a_revoked_license_by_its_subject() {
        // given
        let (pair, keys) = pair();
        let revoked = Row { license: None, last_check_status: Some("revoked".into()), ..year_one(&pair, &keys) };
        // when / then
        assert!(revoked_before(&revoked, "lic_1"));
        assert!(!revoked_before(&revoked, "lic_2"));
    }

    #[test]
    fn should_read_a_license_issued_before_terms() {
        // given
        let (pair, keys) = pair();
        let text = sign(&pair, "sv-test", before_terms(10, "2026-11-17T00:00:00Z", "2027-11-17T00:00:00Z"));
        let now = at("2026-11-18T00:00:00Z");
        // when
        let claims = verify(&text, &keys, now).unwrap();
        let dates = term(&row(None), &claims, now).unwrap();
        // then
        assert_eq!((claims.term_months, claims.use_by), (None, None));
        assert_eq!(dates, (at("2026-11-17T00:00:00Z"), at("2027-11-17T00:00:00Z")));
    }

    #[test]
    fn should_give_fourteen_days_after_the_license_ends() {
        // given
        let (pair, keys) = pair();
        let licensed = year_one(&pair, &keys);
        let ends = at("2027-12-10T00:00:00Z");
        // when
        let active = state(Variant::SelfHosted, &licensed, &Billing::default(), ends.minus(Duration::from_secs(1)), &keys);
        let grace = state(Variant::SelfHosted, &licensed, &Billing::default(), ends.plus(DAY), &keys);
        let last = state(Variant::SelfHosted, &licensed, &Billing::default(), ends.plus(GRACE).minus(Duration::from_secs(1)), &keys);
        // then
        assert_eq!(active, State::Active { until: ends, seats: Some(10) });
        assert_eq!(grace, State::Grace { expired: ends, locks: ends.plus(GRACE), seats: Some(10) });
        assert!(matches!(last, State::Grace { .. }), "{last:?}");
    }

    #[test]
    fn should_lock_after_the_grace() {
        // given
        let (pair, keys) = pair();
        let licensed = year_one(&pair, &keys);
        let ends = at("2027-12-10T00:00:00Z");
        // when
        let locked = state(Variant::SelfHosted, &licensed, &Billing::default(), ends.plus(GRACE), &keys);
        // then
        assert_eq!(locked, State::Locked { reason: LockReason::LicenseExpired(ends) });
    }

    #[test]
    fn should_lock_cloud_right_after_the_trial_without_details() {
        // given
        let none = Billing::default();
        // when
        let trial = cloud(&none, "2026-12-09T23:59:59Z");
        let locked = cloud(&none, TRIAL_END);
        // then
        assert_eq!(trial, State::Trial { ends: at(TRIAL_END), ready: false, seats: None });
        assert_eq!(locked, State::Locked { reason: LockReason::TrialEnded(at(TRIAL_END)) });
        assert_eq!(service_start(&row(None), &none), None);
    }

    #[test]
    fn should_activate_cloud_with_details_at_the_trial_end() {
        // given
        let during = paid("2026-11-20T00:00:00Z", at("2026-11-25T00:00:00Z"));
        let after = paid("2026-11-20T00:00:00Z", at("2026-12-11T00:00:00Z"));
        let months_later = paid("2026-11-20T00:00:00Z", at("2027-03-15T00:00:00Z"));
        // when
        let trial = cloud(&during, "2026-11-25T00:00:00Z");
        let active = cloud(&after, "2026-12-11T00:00:00Z");
        let still = cloud(&months_later, "2027-03-15T00:00:00Z");
        // then
        assert_eq!(trial, State::Trial { ends: at(TRIAL_END), ready: true, seats: None });
        assert_eq!(active, State::Active { until: at("2027-01-10T00:00:00Z"), seats: None });
        assert_eq!(still, State::Active { until: at("2027-04-10T00:00:00Z"), seats: None });
        assert_eq!(service_start(&row(None), &after), Some(at(TRIAL_END)));
    }

    #[test]
    fn should_start_cloud_service_when_details_arrive_after_the_lock() {
        // given
        let billing = paid("2026-12-20T08:00:00Z", at("2026-12-21T00:00:00Z"));
        // when
        let active = cloud(&billing, "2026-12-21T00:00:00Z");
        // then
        assert_eq!(service_start(&row(None), &billing), Some(at("2026-12-20T08:00:00Z")));
        assert_eq!(active, State::Active { until: at("2027-01-20T08:00:00Z"), seats: None });
    }

    #[test]
    fn should_make_a_cloud_period_due_on_its_first_day() {
        // given
        let never = completed("2026-11-20T00:00:00Z");
        // when
        let first_day = cloud(&never, TRIAL_END);
        let next_day = cloud(&never, "2026-12-11T00:00:00Z");
        // then
        assert_eq!(first_day, State::Grace { expired: at(TRIAL_END), locks: at("2026-12-24T00:00:00Z"), seats: None });
        assert_eq!(next_day, State::Grace { expired: at(TRIAL_END), locks: at("2026-12-24T00:00:00Z"), seats: None });
    }

    #[test]
    fn should_give_fourteen_days_to_pay_a_cloud_period() {
        // given
        let completed_at = Some(at("2026-11-20T00:00:00Z"));
        let first_month = PaidThrough(Some(at(TRIAL_END)));
        let one_paid = Billing { completed_at, paid_through: first_month.paid_through(completed_at, at("2027-01-12T00:00:00Z")) };
        // when
        let paid_once = cloud(&one_paid, "2027-01-09T00:00:00Z");
        let second_due = cloud(&one_paid, "2027-01-10T00:00:00Z");
        let last_second = cloud(&one_paid, "2027-01-23T23:59:59Z");
        // then
        assert_eq!(paid_once, State::Active { until: at("2027-01-10T00:00:00Z"), seats: None });
        assert_eq!(second_due, State::Grace { expired: at("2027-01-10T00:00:00Z"), locks: at("2027-01-24T00:00:00Z"), seats: None });
        assert!(matches!(last_second, State::Grace { .. }), "{last_second:?}");
    }

    #[test]
    fn should_lock_cloud_fourteen_days_after_an_unpaid_period_started() {
        // given
        let billing = completed("2026-11-20T00:00:00Z");
        // when
        let locked = cloud(&billing, "2026-12-24T00:00:00Z");
        let later = cloud(&billing, "2027-05-01T00:00:00Z");
        // then
        assert_eq!(locked, State::Locked { reason: LockReason::Unpaid(at(TRIAL_END)) });
        assert_eq!(later, State::Locked { reason: LockReason::Unpaid(at(TRIAL_END)) });
    }

    #[test]
    fn verifies_a_license_signed_by_the_registry() {
        // given
        let keys = parse_keys("sv-dev:PxRiv+VW0Kyc4d2Zp9gukSCPR+oFe6jM+OtPYZ063ZQ=").unwrap();
        let issued = "svl_eyJhbGciOiJFZERTQSIsImtpZCI6InN2LWRldiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJyZWxlYXNlcy5zb3ZyYWluLmFwcCIsInN1YiI6ImxpY18xIiwiaW5zdCI6ImF1dGgubG9jYWxob3N0IiwidXNlcnMiOjEwLCJpYXQiOjE3OTQ5MzM2NzUsImV4cCI6MTgyNjQwOTYwMH0.XAsoIl0CktW9m0wGZH6AaKytUEmapCILOoC5CFyefaI9PcJKeQMnU8jQkeTyVeZzLD9fXp_acJ5ogwSbmKRkBg";
        // when
        let claims = verify(issued, &keys, at("2026-11-18T00:00:00Z")).unwrap();
        // then
        assert_eq!((claims.users, claims.inst.as_str(), claims.sub.as_str()), (10, "auth.localhost", "lic_1"));
        assert_eq!(claims.exp, at("2027-11-17T00:00:00Z"));
    }

    #[test]
    fn should_verify_a_term_license_signed_by_the_registry() {
        // given
        let keys = parse_keys("sv-task-11-fixture:+EnRbY07brvBDdHgvxYixhbrlpxg7jgQx/Ys6bs2z00=").unwrap();
        let issued = "svl_eyJhbGciOiJFZERTQSIsImtpZCI6InN2LXRhc2stMTEtZml4dHVyZSIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJyZWxlYXNlcy5zb3ZyYWluLmFwcCIsInN1YiI6ImxpY180MiIsImluc3QiOiJhdXRoLmFjbWUuZXhhbXBsZSIsInVzZXJzIjoxMCwiaWF0IjoxNzk1MDgyNDAwLCJ0ZXJtX21vbnRocyI6MTIsInVzZV9ieSI6MTgwMDI2NjQwMCwiZXhwIjoxODMxODAyNDAwfQ.VBqR6m8lLYlK2ToLTp5NC0o_Y2ksrmBFe0nGv70P8XiRrJOHI0G7GGcXjsqoe5XwPfH3HwDyaDpVwZ59_bPvAQ";
        let iat = at("2026-11-19T10:00:00Z");
        // when
        let claims = verify(issued, &keys, iat).unwrap();
        // then
        assert_eq!((claims.users, claims.inst.as_str(), claims.sub.as_str()), (10, "auth.acme.example", "lic_42"));
        assert_eq!(claims.iat, iat);
        assert_eq!(claims.iat.epoch_second(), 1_795_082_400);
        assert_eq!(claims.term_months, Some(12));
        assert_eq!(claims.use_by, Some(iat.plus(Duration::from_secs(60 * 86_400))));
        assert_eq!(claims.exp, at("2028-01-18T10:00:00Z"));
    }

    #[test]
    fn should_build_in_the_production_key_of_the_registry() {
        // when
        let keys = parse_keys(EMBEDDED_KEYS).unwrap();
        // then
        assert_eq!(keys.iter().map(|(kid, _)| kid.as_str()).collect::<Vec<_>>(), ["sv-2026"]);
    }

    #[test]
    fn parses_configured_keys() {
        // given
        let raw = STANDARD.encode([7u8; 32]);
        // when
        let keys = parse_keys(&format!("sv-2026:{raw}, sv-2027:{raw}")).unwrap();
        let short = parse_keys("sv-x:AAAA");
        // then
        assert_eq!(keys.iter().map(|(kid, _)| kid.as_str()).collect::<Vec<_>>(), ["sv-2026", "sv-2027"]);
        assert!(short.unwrap_err().to_string().contains("has 3 bytes"));
    }

    #[test]
    fn should_read_installation_offline_and_grace_days() {
        // given
        let mut payload = payload(10, "2027-11-17T00:00:00Z");
        payload["ins"] = serde_json::json!("ins_0123456789abcdefghijKL");
        payload["offline"] = serde_json::json!(true);
        payload["grace_days"] = serde_json::json!(14);
        // when
        let read = claims(&payload).unwrap();
        // then
        assert_eq!((read.installation.as_deref(), read.offline, read.grace_days), (Some("ins_0123456789abcdefghijKL"), true, 14));
    }

    #[test]
    fn should_default_offline_false_and_grace_14_for_old_licenses() {
        // given
        let payload = payload(10, "2027-11-17T00:00:00Z");
        // when
        let read = claims(&payload).unwrap();
        // then
        assert_eq!((read.installation, read.offline, read.grace_days), (None, false, 14));
    }

    #[test]
    fn should_lock_after_grace_days_from_license() {
        // given
        let (pair, keys) = pair();
        let mut terms = payload(10, "2028-02-17T00:00:00Z");
        terms["grace_days"] = serde_json::json!(20);
        let licensed = activate(&row(None), sign(&pair, "sv-test", terms), &keys, at("2026-11-17T00:00:00Z"));
        let ends = licensed.valid_until.unwrap();
        // when
        let late_grace = state(Variant::SelfHosted, &licensed, &Billing::default(), ends.plus(Duration::from_secs(15 * 86_400)), &keys);
        let locked = state(Variant::SelfHosted, &licensed, &Billing::default(), ends.plus(Duration::from_secs(20 * 86_400)), &keys);
        // then
        assert_eq!(late_grace, State::Grace { expired: ends, locks: ends.plus(Duration::from_secs(20 * 86_400)), seats: Some(10) });
        assert_eq!(locked, State::Locked { reason: LockReason::LicenseExpired(ends) });
    }
}

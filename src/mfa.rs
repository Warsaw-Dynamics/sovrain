//! Second factors: TOTP, backup codes, WebAuthn (CBOR, COSE, ceremonies) and the two-step policy.
//! Single-file core: every decision about a second factor is made here, top to bottom in this order:
//!
//! 1. vocabulary shared with the screens
//! 2. the gate: who is asked for a second factor (the pending sign-in itself is `domain::accounts`)
//! 3. the second step: one budget and one trail for every mechanism
//! 4. authenticator apps (RFC 6238)
//! 5. backup codes
//! 6. passkeys and security keys: CBOR, COSE keys, authenticator data, client data, the ceremony checks of
//!    WebAuthn Level 3 §7.1 and §7.2, challenges, adding, answering
//! 7. removing factors (by their owner, by an administrator)
//! 8. the organization's policy: who must have a factor, and by when
//!
//! Java: org/mfa/**. Checks are `rules!` blocks with stable names. Owns the SQL of the
//! `mfa_*` tables, `org_two_step_policy` and `users.two_step_*`.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use aws_lc_rs::signature::{self, ParsedPublicKey, RsaPublicKeyComponents};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rusqlite::{Connection, Row, Transaction, params};
use serde_json::{Value, json};

use crate::crypto::{self, KeyName, Keys};
use crate::domain::accounts::{
    self, Amr, MFA_PENDING_TTL, NewSecurityEvent, RequestMeta, SecurityEventType, Session, User,
};
use crate::domain::{events, sessions};
use crate::rules;
use crate::tenancy::{FromRow, Org, Tenancy, Ts, all, exec, insert, one, scalar, value};

// ---- 1. vocabulary ----------------------------------------------------------------------------------------------

pub const MAX_TOTP_DEVICES: usize = 5;
pub const MAX_KEYS: usize = 10;
/// Backup codes left at or under which the security page warns. Keycloak warns at four, GitHub at three.
pub const LOW_WATERMARK: i64 = 3;

/// What every operation here needs to know about the request's organization.
#[derive(Clone)]
pub struct Ctx {
    pub org: Arc<Org>,
    pub keys: Arc<Keys>,
    pub now: Ts,
    pub scrypt_cost: u8,
    /// The org at its one canonical address, the same one its OIDC issuer names: the only origin a key answer
    /// may come from. The request's own host is not asked.
    pub origin: String,
}

impl Ctx {
    pub async fn new(tenancy: &Tenancy, org: &Arc<Org>, scrypt_cost: u8, now: Ts) -> Result<Ctx> {
        Ok(Ctx {
            org: org.clone(),
            keys: tenancy.keys().clone(),
            now,
            scrypt_cost,
            origin: tenancy.org_url(org.slug(), "").await?,
        })
    }

    /// The host keys added now are bound to, and the only one whose keys can answer.
    pub fn rp_id(&self) -> &str {
        rp_id_of(&self.origin)
    }
}

/// The host of an origin, without scheme and port.
fn rp_id_of(origin: &str) -> &str {
    let host = origin.split_once("://").map_or(origin, |(_, rest)| rest);
    host.split([':', '/']).next().unwrap_or(host)
}

/// The two kinds of key a second step takes. They never share one `navigator.credentials.get`: Chrome on
/// Windows opens Windows Hello alone when any listed key is in it, and cancelling that ends the request.
/// Ordered as Java's enum: security keys first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KeyKind {
    SecurityKey,
    Passkey,
}

macro_rules! key_kind_properties {
    ($($(#[$doc:meta])* $visibility:vis $name:ident -> $ty:ty = $security:expr, $passkey:expr;)*) => {
        $($(#[$doc])* $visibility fn $name(&self) -> $ty {
            match self {
                KeyKind::SecurityKey => $security,
                KeyKind::Passkey => $passkey,
            }
        })*
    };
}

impl KeyKind {
    pub const ALL: [KeyKind; 2] = [KeyKind::SecurityKey, KeyKind::Passkey];

    key_kind_properties! {
        pub default_name -> &'static str = "Security key", "Passkey";
        pub plural -> &'static str = "Security keys", "Passkeys";
        pub noun -> &'static str = "security key", "passkey";
        /// How a page names the kind to `webauthn.js`, which words its prompts by it.
        pub param -> &'static str = "security-key", "passkey";
        /// The stored `kind` column and Java's enum name.
        pub name -> &'static str = "SECURITY_KEY", "PASSKEY";
        pub added_event -> SecurityEventType =
            SecurityEventType::SecurityKeyAdded, SecurityEventType::PasskeyAdded;
        pub removed_event -> SecurityEventType =
            SecurityEventType::SecurityKeyRemoved, SecurityEventType::PasskeyRemoved;
        pub admin_removed_event -> SecurityEventType =
            SecurityEventType::AdminSecurityKeyRemoved, SecurityEventType::AdminPasskeyRemoved;
        /// The `hints` a browser is given for the kind (WebAuthn §5.8.7).
        hints -> &'static [&'static str] = &["security-key"], &["client-device", "hybrid"];
    }

    pub fn from_name(name: &str) -> Option<KeyKind> {
        KeyKind::ALL.into_iter().find(|kind| kind.name() == name)
    }

    pub fn is_passkey(&self) -> bool {
        *self == KeyKind::Passkey
    }

    /// The kinds an account has, inside a sentence: "passkey", or "passkey or security key" for both.
    pub fn noun_of(kinds: &[KeyKind]) -> &'static str {
        match kinds {
            [only] => only.noun(),
            _ => "passkey or security key",
        }
    }
}

/// An account's keys of one kind that can answer here, by name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyGroup {
    pub kind: KeyKind,
    pub key_names: Vec<String>,
}

/// One kind's keys and the options naming only them: `{"publicKey": {...}}`, handed to the browser as is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Offer {
    pub group: KeyGroup,
    pub options_json: String,
}

/// Whether the account's passkeys and security keys can answer a code screen here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyPrompt {
    None,
    /// Keys that can answer here, named and grouped by kind, before any challenge is issued for them.
    Usable(Vec<KeyGroup>),
    /// One challenge for every key that can answer, handed out per kind. `time_left` is how long the server
    /// still takes an answer, counted from when the prompt was made; `account` is who the keys answer for.
    Ready {
        offers: Vec<Offer>,
        time_left: Duration,
        account: String,
    },
    /// The account has keys, but each was added on an earlier address of the org and cannot answer here.
    OnlyElsewhere(Vec<String>),
}

/// What a confirmed authenticator may say about itself outside this file.
#[derive(Clone, Debug, PartialEq)]
pub struct TotpDeviceSummary {
    pub id: i64,
    pub name: String,
    pub created_at: Ts,
    pub last_used_at: Option<Ts>,
}

/// What a key may say about itself outside this file: no credential id, no public key.
#[derive(Clone, Debug, PartialEq)]
pub struct SecurityKeySummary {
    pub id: i64,
    pub kind: KeyKind,
    pub name: String,
    pub rp_id: String,
    pub created_at: Ts,
    pub last_used_at: Option<Ts>,
}

/// What the security page needs about a backup code set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BackupCodesSummary {
    pub remaining: i64,
    pub confirmed: bool,
}

/// Every second factor of one account, for the security page and the administrator's card.
#[derive(Clone, Debug, PartialEq)]
pub struct Factors {
    pub authenticators: Vec<TotpDeviceSummary>,
    pub keys: Vec<SecurityKeySummary>,
    /// `None` for an account that has never had a set.
    pub backup_codes: Option<BackupCodesSummary>,
}

impl Factors {
    /// As the gate counts: confirmed authenticators and keys of any address. Backup codes are not a factor.
    pub fn count(&self) -> usize {
        self.authenticators.len() + self.keys.len()
    }
}

pub fn factors_of(db: &Connection, user_id: i64) -> Result<Factors> {
    Ok(Factors {
        authenticators: confirmed_devices(db, user_id)?
            .into_iter()
            .map(|device| TotpDeviceSummary {
                id: device.id,
                name: device.name,
                created_at: device.created_at,
                last_used_at: device.last_used_at,
            })
            .collect(),
        keys: keys_of(db, user_id)?.iter().map(SecurityKey::summary).collect(),
        backup_codes: summarise_backup_codes(db, user_id)?,
    })
}

/// The name a user gives a second factor: one line, at most sixty UTF-16 units, never blank.
fn factor_name(name: Option<&str>, fallback: &str) -> String {
    const MAX_LENGTH: usize = 60;
    let collapsed = name
        .unwrap_or_default()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if collapsed.is_empty() {
        return fallback.to_string();
    }
    let mut units = 0;
    collapsed
        .chars()
        .take_while(|c| {
            units += c.len_utf16();
            units <= MAX_LENGTH
        })
        .collect()
}

async fn blocking<T: Send + 'static>(work: impl FnOnce() -> Result<T> + Send + 'static) -> Result<T> {
    tokio::task::spawn_blocking(work)
        .await
        .context("second-factor task panicked")?
}

// ---- 2. the gate: who is asked for a second factor ------------------------------------------------------------------------

/// Java EnrolledFactorGate: an enrolled factor (a confirmed authenticator, or a key made on any address of the
/// org) is always asked for; there is no switch to turn it off. Backup codes do not count: they never outlive
/// the last factor. A key made on an earlier address still counts: it cannot answer here, but dropping to a
/// password alone because the org moved would be a silent downgrade.
pub fn requires_second_factor(db: &Connection, user_id: i64) -> Result<bool> {
    Ok(count_enrolled(db, user_id)? > 0)
}

pub fn count_enrolled(db: &Connection, user_id: i64) -> Result<i64> {
    value(
        db,
        "SELECT (SELECT count(*) FROM mfa_totp_devices WHERE user_id = ?1 AND confirmed_at IS NOT NULL)
              + (SELECT count(*) FROM mfa_webauthn_credentials WHERE user_id = ?1)",
        [user_id],
    )
}

// ---- 3. the second step: one budget, one trail ------------------------------------------------------------------

/// `Blocked` means too many recent failures, which the screen must word differently from a typo. `Expired` is a
/// key answer to a challenge that ran out: slowness, not a guess, so no attempt counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Accepted,
    Rejected,
    Blocked,
    Expired,
}

/// A sign-in's second step: `amr` names what the new session was proved with, `None` unless accepted.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Verdict {
    pub outcome: Outcome,
    pub amr: Option<Amr>,
}

/// Who a challenge was handed to. The answer must come back through the same pending sign-in, reset link or
/// session, so another browser holding the same password cannot answer, or replace, someone else's.
#[derive(Clone, PartialEq, Eq)]
pub struct Binding {
    ceremony: &'static str,
    value: String,
}

impl Binding {
    pub fn sign_in(pending_token: &str) -> Binding {
        Binding::of("SIGN_IN", pending_token)
    }

    pub fn password_reset(reset_token: &str) -> Binding {
        Binding::of("PASSWORD_RESET", reset_token)
    }

    pub fn delegated_sign_in(session_token_id: i64) -> Binding {
        Binding::of("DELEGATED_SIGN_IN", &session_token_id.to_string())
    }

    pub fn registration(session_token_id: i64) -> Binding {
        Binding::of("REGISTRATION", &session_token_id.to_string())
    }

    fn of(ceremony: &'static str, value: &str) -> Binding {
        Binding {
            ceremony,
            value: value.to_string(),
        }
    }

    /// A reset link's step is open to whoever holds the mail, so its screen names nothing about the account.
    pub fn is_password_reset(&self) -> bool {
        self.ceremony == "PASSWORD_RESET"
    }

    /// Hashed because two of the values are bearer tokens, which the database never holds in the clear.
    fn fingerprint(&self) -> [u8; 32] {
        crypto::token_hash(&format!("{}:{}", self.ceremony, self.value))
    }
}

impl std::fmt::Debug for Binding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Binding[{}]", self.ceremony)
    }
}

/// What was submitted: a typed code, or the browser's answer to a challenge issued to `binding`, in the JSON
/// form of WebAuthn L3.
#[derive(Clone)]
pub enum Proof {
    Code(String),
    KeyAnswer { credential_json: String, binding: Binding },
}

impl Proof {
    /// A screen posts a key answer or a code, never both: the key answer, when present, wins.
    pub fn of(code: Option<&str>, credential_json: Option<&str>, binding: Binding) -> Proof {
        match credential_json.filter(|json| !json.trim().is_empty()) {
            Some(json) => Proof::KeyAnswer {
                credential_json: json.to_string(),
                binding,
            },
            None => Proof::Code(code.unwrap_or_default().to_string()),
        }
    }

    pub fn is_key_answer(&self) -> bool {
        matches!(self, Proof::KeyAnswer { .. })
    }
}

/// `subject` is the login, kept on the security trail after the account is gone.
#[derive(Clone)]
pub struct Attempt {
    pub user_id: i64,
    pub subject: String,
    pub proof: Proof,
    pub meta: RequestMeta,
}

/// Counted across sign-ins, not within one, because whoever holds the password can start a fresh one whenever
/// a per-sign-in counter runs out.
const MAX_FAILURES: i64 = 10;
const FAILURE_WINDOW: Duration = Duration::from_secs(3600);
const MALFORMED: &str = "malformed code";

/// Where a proof is asked for; it decides only how the trail names an accepted one.
#[derive(Clone, Copy)]
enum Purpose {
    SignIn,
    PasswordReset,
    DelegatedSignIn,
}

/// What one mechanism did with a submitted proof. It names the event and the session's methods because only
/// the mechanism knows whether an authenticator, a backup code or a key opened the account. `amr` is `None`
/// exactly when the spend was refused.
struct Spend {
    event: SecurityEventType,
    detail: String,
    amr: Option<Amr>,
}

impl Spend {
    fn accepted(event: SecurityEventType, detail: &str, amr: Amr) -> Spend {
        Spend {
            event,
            detail: detail.to_string(),
            amr: Some(amr),
        }
    }

    fn refused(detail: &str) -> Spend {
        Spend::refused_as(SecurityEventType::MfaFailure, detail)
    }

    /// A refusal the trail names apart; it still counts as a failure toward the lockout.
    fn refused_as(event: SecurityEventType, detail: &str) -> Spend {
        Spend {
            event,
            detail: detail.to_string(),
            amr: None,
        }
    }

    /// A password reset and the delegation chooser sign nobody in, and must not read as a sign-in on the trail:
    /// the home page counts sign-ins from it.
    fn during(mut self, purpose: Purpose) -> Spend {
        use SecurityEventType::*;
        self.event = match (purpose, self.event) {
            (Purpose::PasswordReset, MfaSuccess) => ResetCodeAccepted,
            (Purpose::PasswordReset, BackupCodeUsed) => ResetBackupCodeUsed,
            (Purpose::DelegatedSignIn, MfaSuccess) => DelegationCodeAccepted,
            (Purpose::DelegatedSignIn, BackupCodeUsed) => DelegationBackupCodeUsed,
            (_, event) => event,
        };
        self
    }
}

/// The part of an attempt that runs in the transaction, with the expensive work already done: hashing a backup
/// code costs tens of milliseconds and a signature check is no faster, and SQLite refuses to promote a read
/// transaction to a write one while another connection writes. So the read and the hash happen first and the
/// transaction holds only the conditional update.
enum Prepared {
    Refuse(&'static str),
    Authenticator(String),
    BackupSpend([u8; 32]),
    BackupConfirmation([u8; 32]),
    Key {
        binding: Binding,
        challenge: Challenge,
        verified: Option<VerifiedAssertion>,
    },
}

/// The second step of signing in: any mechanism may answer it, and names what the session was proved with.
pub async fn verify(ctx: &Ctx, attempt: &Attempt) -> Result<Verdict> {
    verify_as(ctx, attempt, Purpose::SignIn).await
}

/// The code step of a password reset: the same budget and mechanisms as a sign-in, named apart on the trail.
pub async fn verify_for_reset(ctx: &Ctx, attempt: &Attempt) -> Result<Outcome> {
    Ok(verify_as(ctx, attempt, Purpose::PasswordReset).await?.outcome)
}

/// The code step of signing in as the owner of a shared account: the same budget and mechanisms as a sign-in,
/// named apart on the trail so the home page does not show it as the previous sign-in.
pub async fn verify_for_delegated_sign_in(ctx: &Ctx, attempt: &Attempt) -> Result<Outcome> {
    Ok(verify_as(ctx, attempt, Purpose::DelegatedSignIn).await?.outcome)
}

async fn verify_as(ctx: &Ctx, attempt: &Attempt, purpose: Purpose) -> Result<Verdict> {
    // No preparation for a key answer to a challenge that ran out, was spent or was replaced: that is slowness
    // or a second tab, not a guess, so it costs no attempt, leaves no trail and leaves the live challenge alone.
    // It cannot be turned into a free guess either, since only the live challenge can ever accept an answer.
    let prepared = match &attempt.proof {
        Proof::Code(text) => Some(prepare_code(ctx, attempt.user_id, text).await?),
        Proof::KeyAnswer {
            credential_json,
            binding,
        } => prepare_key_answer(ctx, attempt.user_id, credential_json, binding).await?,
    };
    match prepared {
        Some(prepared) => settle(ctx, attempt, prepared, purpose).await,
        None => Ok(Verdict {
            outcome: Outcome::Expired,
            amr: None,
        }),
    }
}

/// Typing a backup code back to prove the set was saved. The code survives it, but a guess here is still a
/// guess at a real credential, so it answers to the same budget and trail as a sign-in would.
pub async fn confirm_backup_codes(ctx: &Ctx, attempt: &Attempt) -> Result<Outcome> {
    let code = match &attempt.proof {
        Proof::Code(text) => normalize_backup_code(text),
        Proof::KeyAnswer { .. } => None,
    };
    let prepared = match code {
        Some(code) => prepare_backup_confirmation(ctx, attempt.user_id, code).await?,
        None => Prepared::Refuse(MALFORMED),
    };
    Ok(settle(ctx, attempt, prepared, Purpose::SignIn).await?.outcome)
}

/// The shape picks the mechanism, rather than trying one and falling back to the other, so a mistyped
/// authenticator code can never reach the backup codes and spend one.
async fn prepare_code(ctx: &Ctx, user_id: i64, text: &str) -> Result<Prepared> {
    if let Some(code) = normalize_totp(text) {
        return Ok(Prepared::Authenticator(code));
    }
    if let Some(code) = normalize_backup_code(text) {
        return prepare_backup_spend(ctx, user_id, code).await;
    }
    Ok(Prepared::Refuse(MALFORMED))
}

rules! {
    /// The account-wide lockout: wrong authenticator codes, backup codes and key answers of the last hour,
    /// from every screen, share ten attempts.
    fn failure_budget(recent_failures: i64) -> Result<(), Outcome> {
        fewer_than_ten_failures_in_an_hour: recent_failures < MAX_FAILURES => Outcome::Blocked,
    }
}

/// The budget is read inside the transaction that writes to it, so two attempts arriving together cannot both
/// see the last free slot. The trail entry is written in the same transaction as the spend: a failure row is
/// also an entry in the budget. A blocked attempt spends nothing, not even its key challenge.
async fn settle(ctx: &Ctx, attempt: &Attempt, prepared: Prepared, purpose: Purpose) -> Result<Verdict> {
    let (keys, now, attempt) = (ctx.keys.clone(), ctx.now, attempt.clone());
    ctx.org
        .write(move |tx| {
            let recent_failures = events::count_failures_since(tx, attempt.user_id, now.minus(FAILURE_WINDOW))?;
            if let Err(outcome) = failure_budget(recent_failures) {
                return Ok(Verdict { outcome, amr: None });
            }
            let spent = apply(tx, &keys, attempt.user_id, prepared, now)?.during(purpose);
            let event = NewSecurityEvent {
                user_id: attempt.user_id,
                subject: &attempt.subject,
                event_type: spent.event,
                detail: Some(&spent.detail),
                meta: &attempt.meta,
            };
            accounts::record_security_event(tx, &event, now)?;
            let outcome = match spent.amr {
                Some(_) => Outcome::Accepted,
                None => Outcome::Rejected,
            };
            Ok(Verdict {
                outcome,
                amr: spent.amr,
            })
        })
        .await
}

fn apply(tx: &Transaction<'_>, keys: &Keys, user_id: i64, prepared: Prepared, now: Ts) -> Result<Spend> {
    match prepared {
        Prepared::Refuse(reason) => Ok(Spend::refused(reason)),
        Prepared::Authenticator(code) => spend_totp(tx, keys, user_id, &code, now),
        Prepared::BackupSpend(fingerprint) => spend_backup_code(tx, user_id, &fingerprint, now),
        Prepared::BackupConfirmation(fingerprint) => confirm_backup_set(tx, user_id, &fingerprint, now),
        Prepared::Key {
            binding,
            challenge,
            verified,
        } => spend_key_answer(tx, user_id, (&binding, &challenge), verified, now),
    }
}

// ---- 4. authenticator apps (RFC 6238 over the HMAC-SHA1 construction of RFC 4226) -------------------------------
//
// SHA1, six digits and thirty seconds are fixed and offered nowhere as a setting: several authenticators ignore
// any other algorithm or period they are handed and compute these anyway.

pub const TOTP_DIGITS: u32 = 6;
const TOTP_SECRET_BYTES: usize = 20;
const TOTP_STEP_SECONDS: i64 = 30;
/// RFC 6238 §5.2 recommends one step of tolerance either way.
const TOTP_WINDOW_STEPS: i64 = 1;
const TOTP_MAX_DIGITS: u32 = 8;
const DEFAULT_AUTHENTICATOR_NAME: &str = "Authenticator";

pub fn totp_step_at(when: Ts) -> i64 {
    when.epoch_second() / TOTP_STEP_SECONDS
}

/// Dynamic truncation, RFC 4226 §5.3. `digits` is a parameter because the RFC vectors are eight. ASCII digits
/// whatever the locale: any other would be a code no authenticator can produce.
pub fn totp_code(secret: &[u8], counter: i64, digits: u32) -> Result<String> {
    if !(1..=TOTP_MAX_DIGITS).contains(&digits) {
        bail!("TOTP digits must be between 1 and {TOTP_MAX_DIGITS}, got {digits}");
    }
    let key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, secret);
    let tag = aws_lc_rs::hmac::sign(&key, &counter.to_be_bytes());
    let hmac = tag.as_ref();
    let offset = (hmac[hmac.len() - 1] & 0x0f) as usize;
    let binary = u32::from_be_bytes([
        hmac[offset] & 0x7f,
        hmac[offset + 1],
        hmac[offset + 2],
        hmac[offset + 3],
    ]);
    Ok(format!(
        "{:0width$}",
        binary % 10u32.pow(digits),
        width = digits as usize
    ))
}

/// The step within the accepted window whose code is `submitted`; the caller records it as spent. Every
/// comparison is constant-time.
fn matching_step(secret: &[u8], current_step: i64, submitted: &str) -> Result<Option<i64>> {
    for step in current_step - TOTP_WINDOW_STEPS..=current_step + TOTP_WINDOW_STEPS {
        let code = totp_code(secret, step, TOTP_DIGITS)?;
        if crypto::ct_eq(code.as_bytes(), submitted.as_bytes()) {
            return Ok(Some(step));
        }
    }
    Ok(None)
}

/// Six ASCII digits once spaces and dashes are gone, else `None`. Not the typed-code rules, whose Crockford
/// folding would turn a typed `O` into a zero; not `char::is_numeric`, which accepts Devanagari digits.
pub fn normalize_totp(submitted: &str) -> Option<String> {
    let stripped: String = submitted
        .chars()
        .filter(|c| !(matches!(c, ' ' | '\t' | '\n' | '\u{b}' | '\u{c}' | '\r' | '-')))
        .collect();
    let six_ascii_digits = stripped.len() == TOTP_DIGITS as usize && stripped.bytes().all(|b| b.is_ascii_digit());
    six_ascii_digits.then_some(stripped)
}

/// RFC 4648 base32 without padding, as authenticators take a secret.
fn base32(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::new();
    for chunk in bytes.chunks(5) {
        let mut block = [0u8; 8];
        block[3..3 + chunk.len()].copy_from_slice(chunk);
        let bits = u64::from_be_bytes(block);
        let symbols = (chunk.len() * 8).div_ceil(5);
        for i in 0..symbols {
            out.push(ALPHABET[((bits >> (35 - 5 * i)) & 0x1f) as usize] as char);
        }
    }
    out
}

/// A started enrolment: the row to confirm and the secret, which leaves the server only here.
pub struct TotpEnrolment {
    pub device_id: i64,
    pub base32_secret: String,
}

impl TotpEnrolment {
    /// The secret in groups of four, for typing.
    pub fn grouped(&self) -> String {
        self.base32_secret
            .as_bytes()
            .chunks(4)
            .map(|group| String::from_utf8_lossy(group).into_owned())
            .collect::<Vec<_>>()
            .join(" ")
    }
}

/// The secret provisions an authenticator: logs must not print it.
impl std::fmt::Debug for TotpEnrolment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "TotpEnrolment[deviceId={}, secret redacted]", self.device_id)
    }
}

/// The `otpauth://` URI an authenticator scans, per the Key URI Format. Issuer and account are encoded
/// separately so a colon inside either cannot split the label.
pub fn otpauth_uri(issuer: &str, account: &str, base32_secret: &str) -> Result<String> {
    const MAX_ISSUER_LENGTH: usize = 64;
    if issuer.trim().is_empty() {
        bail!("otpauth issuer must not be blank");
    }
    if account.trim().is_empty() {
        bail!("otpauth account must not be blank");
    }
    let encode = |value: &str| -> String {
        value
            .bytes()
            .map(|b| match b {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => (b as char).to_string(),
                other => format!("%{other:02X}"),
            })
            .collect()
    };
    let bounded: String = issuer.trim().chars().take(MAX_ISSUER_LENGTH).collect();
    let issuer = encode(&bounded);
    Ok(format!(
        "otpauth://totp/{issuer}:{}?secret={base32_secret}&issuer={issuer}&algorithm=SHA1&digits={TOTP_DIGITS}&period={TOTP_STEP_SECONDS}",
        encode(account.trim())
    ))
}

/// The QR code of `text` as an SVG. Every character of the output comes from the module grid or a fixed
/// literal, never from the input. Black on white regardless of theme: a QR inverted by dark mode stops scanning.
pub fn qr_svg(text: &str, quiet_zone: i32) -> Result<String> {
    if quiet_zone < 0 {
        bail!("QR quiet zone must not be negative, got {quiet_zone}");
    }
    let qr = qrcodegen::QrCode::encode_text(text, qrcodegen::QrCodeEcc::Medium)
        .map_err(|e| anyhow!("text of {} bytes does not fit a QR code: {e}", text.len()))?;
    let size = qr.size() + 2 * quiet_zone;
    let mut path = String::new();
    for y in 0..qr.size() {
        for x in 0..qr.size() {
            if qr.get_module(x, y) {
                path.push_str(&format!("M{} {}h1v1h-1z", x + quiet_zone, y + quiet_zone));
            }
        }
    }
    Ok(format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {size} {size}\" shape-rendering=\"crispEdges\" aria-hidden=\"true\"><rect width=\"100%\" height=\"100%\" fill=\"#ffffff\"/><path fill=\"#000000\" d=\"{path}\"/></svg>"
    ))
}

struct TotpDevice {
    id: i64,
    name: String,
    secret_ciphertext: Vec<u8>,
    dek_id: i64,
    created_at: Ts,
    last_used_at: Option<Ts>,
}

impl FromRow for TotpDevice {
    fn from_row(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(TotpDevice {
            id: row.get(0)?,
            name: row.get(1)?,
            secret_ciphertext: row.get(2)?,
            dek_id: row.get(3)?,
            created_at: row.get(4)?,
            last_used_at: row.get(5)?,
        })
    }
}

const TOTP_DEVICE: &str = "SELECT id, name, secret_ciphertext, dek_id, created_at, last_used_at FROM mfa_totp_devices";

fn confirmed_devices(db: &Connection, user_id: i64) -> Result<Vec<TotpDevice>> {
    all(
        db,
        &format!("{TOTP_DEVICE} WHERE user_id = ?1 AND confirmed_at IS NOT NULL ORDER BY id"),
        [user_id],
    )
}

pub fn count_confirmed_authenticators(db: &Connection, user_id: i64) -> Result<i64> {
    value(
        db,
        "SELECT count(*) FROM mfa_totp_devices WHERE user_id = ?1 AND confirmed_at IS NOT NULL",
        [user_id],
    )
}

fn secret_of(db: &Connection, keys: &Keys, device: &TotpDevice) -> Result<Vec<u8>> {
    keys.decrypt_with(db, &crypto::kid_for_id(db, device.dek_id)?, &device.secret_ciphertext)
}

/// Starts an enrolment: an unconfirmed row with a fresh secret, sealed under the org's MFA key. An earlier
/// unconfirmed row of the account goes. The caller has checked the sign-in is recent.
pub async fn begin_authenticator(ctx: &Ctx, user_id: i64) -> Result<TotpEnrolment> {
    let secret = crypto::random_bytes::<TOTP_SECRET_BYTES>();
    let (keys, now) = (ctx.keys.clone(), ctx.now);
    let device_id = ctx
        .org
        .write(move |tx| {
            exec(
                tx,
                "DELETE FROM mfa_totp_devices WHERE user_id = ?1 AND confirmed_at IS NULL",
                [user_id],
            )?;
            let sealed = keys.encrypt_under(tx, KeyName::MfaSecretEncryptionKey, &secret, now)?;
            insert(
                tx,
                "INSERT INTO mfa_totp_devices (user_id, name, secret_ciphertext, dek_id, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    user_id,
                    DEFAULT_AUTHENTICATOR_NAME,
                    sealed.ciphertext,
                    crypto::id_for_kid(tx, &sealed.kid)?,
                    now
                ],
            )
        })
        .await?;
    Ok(TotpEnrolment {
        device_id,
        base32_secret: base32(&secret),
    })
}

#[derive(Clone)]
pub struct TotpConfirmation {
    pub user_id: i64,
    pub device_id: i64,
    pub name: Option<String>,
    pub code: String,
}

/// The code is a live credential: logs must not print it.
impl std::fmt::Debug for TotpConfirmation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "TotpConfirmation[userId={}, deviceId={}, code redacted]",
            self.user_id, self.device_id
        )
    }
}

/// Confirms a started enrolment with its first code. A new authenticator changes what proves the account, so
/// any reset link issued before it ends with it. A wrong code writes nothing and leaves the row: this step has
/// no recent-sign-in gate in front of it, and deleting from here would let a stolen session cancel the owner's
/// enrolment over and over.
pub async fn confirm_authenticator(ctx: &Ctx, confirmation: TotpConfirmation) -> Result<bool> {
    let (keys, now) = (ctx.keys.clone(), ctx.now);
    ctx.org
        .write(move |tx| {
            let confirmed = confirm_authenticator_in(tx, &keys, &confirmation, now)?;
            if confirmed {
                accounts::delete_reset_links(tx, confirmation.user_id)?;
            }
            Ok(confirmed)
        })
        .await
}

/// The self-service two-step reset: confirms the new device, then removes every other confirmed one, the keys
/// and the backup codes in the caller's transaction, so the account never holds old and new methods at once,
/// nor none. A wrong code writes nothing. The caller ends its own reset links.
pub fn confirm_replacement_in(
    tx: &Transaction<'_>,
    keys: &Keys,
    confirmation: &TotpConfirmation,
    now: Ts,
) -> Result<bool> {
    if !confirm_authenticator_in(tx, keys, confirmation, now)? {
        return Ok(false);
    }
    exec(
        tx,
        "DELETE FROM mfa_totp_devices WHERE user_id = ?1 AND id <> ?2 AND confirmed_at IS NOT NULL",
        [confirmation.user_id, confirmation.device_id],
    )?;
    delete_all_keys_in(tx, confirmation.user_id)?;
    delete_backup_codes_in(tx, confirmation.user_id)?;
    Ok(true)
}

fn confirm_authenticator_in(
    tx: &Transaction<'_>,
    keys: &Keys,
    confirmation: &TotpConfirmation,
    now: Ts,
) -> Result<bool> {
    let Some(code) = normalize_totp(&confirmation.code) else {
        return Ok(false);
    };
    let unconfirmed = one::<TotpDevice>(
        tx,
        &format!("{TOTP_DEVICE} WHERE id = ?1 AND user_id = ?2 AND confirmed_at IS NULL"),
        [confirmation.device_id, confirmation.user_id],
    )?;
    let Some(device) = unconfirmed else {
        return Ok(false);
    };
    let secret = secret_of(tx, keys, &device)?;
    let Some(step) = matching_step(&secret, totp_step_at(now), &code)? else {
        return Ok(false);
    };
    let name = factor_name(confirmation.name.as_deref(), DEFAULT_AUTHENTICATOR_NAME);
    let confirmed = exec(
        tx,
        "UPDATE mfa_totp_devices SET confirmed_at = ?4, name = ?3
         WHERE id = ?1 AND user_id = ?2 AND confirmed_at IS NULL",
        params![device.id, confirmation.user_id, name, now],
    )?;
    if confirmed != 1 {
        return Ok(false);
    }
    // Spent like any other, so the code that switched the factor on cannot also answer the first sign-in.
    mark_totp_used(tx, device.id, step, now)?;
    Ok(true)
}

/// The replay guard: the row count is the verdict, so two requests with one code cannot both win, and a step
/// once spent (or any earlier one) never answers again.
fn mark_totp_used(tx: &Transaction<'_>, device_id: i64, step: i64, now: Ts) -> Result<usize> {
    exec(
        tx,
        "UPDATE mfa_totp_devices SET last_used_step = ?2, last_used_at = ?3
         WHERE id = ?1 AND confirmed_at IS NOT NULL AND last_used_step < ?2",
        params![device_id, step, now],
    )
}

/// In the caller's transaction so the spend and its trail entry commit together. A matching code that loses
/// the conditional update is a replay, and ends the whole attempt rather than moving to the next device.
fn spend_totp(tx: &Transaction<'_>, keys: &Keys, user_id: i64, code: &str, now: Ts) -> Result<Spend> {
    let step = totp_step_at(now);
    for device in confirmed_devices(tx, user_id)? {
        let Some(matched) = matching_step(&secret_of(tx, keys, &device)?, step, code)? else {
            continue;
        };
        if mark_totp_used(tx, device.id, matched, now)? == 1 {
            return Ok(Spend::accepted(
                SecurityEventType::MfaSuccess,
                &device.name,
                Amr::PasswordAndOtp,
            ));
        }
        return Ok(Spend::refused("code already used"));
    }
    Ok(Spend::refused("no matching device"))
}

// ---- 5. backup codes --------------------------------------------------------------------------------------------
//
// Ten single-use codes of ten Crockford characters, fifty bits each. Only a scrypt fingerprint is stored, salted
// per set rather than per code (as Login.gov does): verification then costs one hash, not ten.

pub const BACKUP_CODE_COUNT: usize = 10;
const BACKUP_CODE_LENGTH: usize = 10;
const BACKUP_SALT_BYTES: usize = 32;

/// `None` when what was typed is not a code of ours. Length alone decides, because this only has to tell the
/// shape apart from six digits: a wrong character matches no fingerprint anyway.
pub fn normalize_backup_code(submitted: &str) -> Option<String> {
    let stripped = crypto::normalize_typed_code(submitted);
    (stripped.chars().count() == BACKUP_CODE_LENGTH).then_some(stripped)
}

/// A code split in half for reading: `9T915-K7397`.
pub fn grouped_backup_code(code: &str) -> String {
    let (head, tail) = code.split_at(BACKUP_CODE_LENGTH / 2);
    format!("{head}-{tail}")
}

/// A fresh set, replacing whatever the account had. Only fingerprints are stored, so the return value is the
/// one and only time the codes exist outside the user's hands. The ten hashes run before the transaction.
pub async fn generate_backup_codes(ctx: &Ctx, user_id: i64) -> Result<Vec<String>> {
    let codes: Vec<String> = (0..BACKUP_CODE_COUNT)
        .map(|_| crypto::typed_code(BACKUP_CODE_LENGTH))
        .collect();
    let salt = crypto::random_bytes::<BACKUP_SALT_BYTES>();
    let (cost, hashed) = (ctx.scrypt_cost, codes.clone());
    let fingerprints = blocking(move || {
        hashed
            .iter()
            .map(|code| crypto::backup_code_fingerprint(&salt, code, cost))
            .collect::<Result<Vec<_>>>()
    })
    .await?;
    let now = ctx.now;
    ctx.org
        .write(move |tx| {
            delete_backup_codes_in(tx, user_id)?;
            let set_id = insert(
                tx,
                "INSERT INTO mfa_backup_code_sets (user_id, salt, created_at) VALUES (?1, ?2, ?3)",
                params![user_id, salt, now],
            )?;
            for fingerprint in fingerprints {
                exec(
                    tx,
                    "INSERT INTO mfa_backup_codes (set_id, fingerprint) VALUES (?1, ?2)",
                    params![set_id, fingerprint],
                )?;
            }
            Ok(())
        })
        .await?;
    Ok(codes)
}

/// (salt, confirmed) of the account's set.
async fn backup_set(ctx: &Ctx, user_id: i64) -> Result<Option<(Vec<u8>, bool)>> {
    ctx.org
        .read(move |db| {
            one(
                db,
                "SELECT salt, confirmed_at IS NOT NULL FROM mfa_backup_code_sets WHERE user_id = ?1",
                [user_id],
            )
        })
        .await
}

async fn backup_fingerprint(ctx: &Ctx, salt: Vec<u8>, code: String) -> Result<[u8; 32]> {
    let cost = ctx.scrypt_cost;
    blocking(move || crypto::backup_code_fingerprint(&salt, &code, cost)).await
}

/// Hashes outside the transaction; what comes back only runs the conditional update.
async fn prepare_backup_spend(ctx: &Ctx, user_id: i64, code: String) -> Result<Prepared> {
    let Some((salt, _)) = backup_set(ctx, user_id).await? else {
        // Hashed anyway, so the answer takes as long for an account with no codes as for one with.
        let salt = crypto::random_bytes::<BACKUP_SALT_BYTES>().to_vec();
        backup_fingerprint(ctx, salt, code).await?;
        return Ok(Prepared::Refuse("no backup codes"));
    };
    Ok(Prepared::BackupSpend(backup_fingerprint(ctx, salt, code).await?))
}

/// Reading a code back proves the set was saved; spending it would only take away what the user just proved
/// they have. An already-confirmed set refuses outright, so a revisit changes nothing.
async fn prepare_backup_confirmation(ctx: &Ctx, user_id: i64, code: String) -> Result<Prepared> {
    match backup_set(ctx, user_id).await? {
        Some((salt, false)) => Ok(Prepared::BackupConfirmation(backup_fingerprint(ctx, salt, code).await?)),
        _ => Ok(Prepared::Refuse("nothing to confirm")),
    }
}

/// The whole verification in one statement: the row count is the verdict, so two requests carrying the same
/// code cannot both win, and the owner subquery stops a code answering for another account.
fn spend_backup_code(tx: &Transaction<'_>, user_id: i64, fingerprint: &[u8; 32], now: Ts) -> Result<Spend> {
    let spent = exec(
        tx,
        "UPDATE mfa_backup_codes SET used_at = ?3 WHERE fingerprint = ?2 AND used_at IS NULL
         AND set_id IN (SELECT id FROM mfa_backup_code_sets WHERE user_id = ?1)",
        params![user_id, fingerprint, now],
    )?;
    if spent == 1 {
        return Ok(Spend::accepted(
            SecurityEventType::BackupCodeUsed,
            "backup code",
            Amr::PasswordAndOtp,
        ));
    }
    Ok(Spend::refused("no matching backup code"))
}

/// Same conditions as the spend, but leaves the code alone: proving is not using.
fn confirm_backup_set(tx: &Transaction<'_>, user_id: i64, fingerprint: &[u8; 32], now: Ts) -> Result<Spend> {
    let holds_unused: bool = value(
        tx,
        "SELECT EXISTS(SELECT 1 FROM mfa_backup_codes WHERE fingerprint = ?2 AND used_at IS NULL
         AND set_id IN (SELECT id FROM mfa_backup_code_sets WHERE user_id = ?1))",
        params![user_id, fingerprint],
    )?;
    if !holds_unused {
        return Ok(Spend::refused("no matching backup code"));
    }
    exec(
        tx,
        "UPDATE mfa_backup_code_sets SET confirmed_at = ?2 WHERE user_id = ?1 AND confirmed_at IS NULL",
        params![user_id, now],
    )?;
    Ok(Spend::accepted(
        SecurityEventType::BackupCodesConfirmed,
        "backup code",
        Amr::PasswordAndOtp,
    ))
}

pub fn summarise_backup_codes(db: &Connection, user_id: i64) -> Result<Option<BackupCodesSummary>> {
    let row = one::<(i64, bool)>(
        db,
        "SELECT (SELECT count(*) FROM mfa_backup_codes c WHERE c.set_id = s.id AND c.used_at IS NULL),
                s.confirmed_at IS NOT NULL
         FROM mfa_backup_code_sets s WHERE s.user_id = ?1",
        [user_id],
    )?;
    Ok(row.map(|(remaining, confirmed)| BackupCodesSummary { remaining, confirmed }))
}

pub fn delete_backup_codes_in(tx: &Transaction<'_>, user_id: i64) -> Result<()> {
    exec(tx, "DELETE FROM mfa_backup_code_sets WHERE user_id = ?1", [user_id])?;
    Ok(())
}

// ---- 6. passkeys and security keys (WebAuthn Level 3) -----------------------------------------------------------

/// As long as a pending sign-in. A code screen fetches a fresh challenge past it; the add page starts over.
pub const CHALLENGE_TTL: Duration = MFA_PENDING_TTL;
/// A browser's answer is a few hundred bytes; anything far larger is not worth parsing.
const MAX_ANSWER_LENGTH: usize = 16 * 1024;
const MAX_LOGGED_REASON: usize = 200;

/// Which check of a browser's answer failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    Malformed,
    UnrequestedCredential,
    UnknownCredential,
    UserHandleMismatch,
    CeremonyType,
    ChallengeMismatch,
    OriginMismatch,
    CrossOrigin,
    RpIdHashMismatch,
    UserNotPresent,
    BackupFlags,
    CredentialIdMismatch,
    UnsupportedKey,
    BadSignature,
}

/// A browser's answer failed one of the WebAuthn checks; the message names the check and the offending value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    pub refusal: Refusal,
    pub detail: String,
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}: {}", self.refusal, self.detail)
    }
}

fn refused(refusal: Refusal, detail: impl Into<String>) -> Refused {
    Refused {
        refusal,
        detail: detail.into(),
    }
}

fn malformed(detail: impl Into<String>) -> Refused {
    refused(Refusal::Malformed, detail)
}

fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// base64url as browsers write it, with or without padding.
fn b64_decode(text: &str) -> Option<Vec<u8>> {
    const LENIENT_PADDING: base64::engine::GeneralPurpose = base64::engine::GeneralPurpose::new(
        &base64::alphabet::URL_SAFE,
        base64::engine::GeneralPurposeConfig::new()
            .with_decode_padding_mode(base64::engine::DecodePaddingMode::Indifferent),
    );
    LENIENT_PADDING.decode(text).ok()
}

// -- CBOR (RFC 8949), only what WebAuthn uses --
//
// Attestation objects, COSE keys and extension outputs: definite lengths, integers, byte and text strings,
// arrays, maps keyed by integers or text, true and false. Everything else is refused.

/// Three levels hold a COSE key; one more for extension outputs, which arrive unasked and unknown.
const CBOR_MAX_DEPTH: usize = 4;
/// A compound attestation statement (§8.9) is a list of statements, each a map that can hold a certificate chain.
const ATTESTATION_DEPTH: usize = 6;

#[derive(Clone, Debug, PartialEq)]
pub enum Cbor {
    Int(i64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Cbor>),
    /// Keys are `Int` or `Text`, never repeated, in the order read.
    Map(Vec<(Cbor, Cbor)>),
    Bool(bool),
}

impl Cbor {
    fn entry(&self, key: &Cbor) -> Option<&Cbor> {
        match self {
            Cbor::Map(entries) => entries.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    fn at(&self, label: i64) -> Option<&Cbor> {
        self.entry(&Cbor::Int(label))
    }

    fn named(&self, name: &str) -> Option<&Cbor> {
        self.entry(&Cbor::Text(name.to_string()))
    }
}

struct CborReader<'a> {
    bytes: &'a [u8],
    position: usize,
    max_depth: usize,
}

/// One complete item starting at `offset`, and the offset of the first byte after it; the caller decides what
/// may follow.
pub fn cbor_read(bytes: &[u8], offset: usize) -> Result<(Cbor, usize), Refused> {
    let mut reader = CborReader {
        bytes,
        position: offset,
        max_depth: CBOR_MAX_DEPTH,
    };
    let item = reader.item(1)?;
    Ok((item, reader.position))
}

/// The one item `bytes` holds; anything after it is refused.
pub fn cbor_read_whole(bytes: &[u8], max_depth: usize) -> Result<Cbor, Refused> {
    let mut reader = CborReader {
        bytes,
        position: 0,
        max_depth,
    };
    let item = reader.item(1)?;
    if reader.position != bytes.len() {
        return Err(malformed(format!(
            "CBOR item followed by {} more bytes",
            bytes.len() - reader.position
        )));
    }
    Ok(item)
}

impl CborReader<'_> {
    fn item(&mut self, depth: usize) -> Result<Cbor, Refused> {
        if depth > self.max_depth {
            return Err(malformed(format!("CBOR nested deeper than {}", self.max_depth)));
        }
        let head = self.next_byte()?;
        let major = head >> 5;
        if major == 7 {
            return match head {
                0xf5 => Ok(Cbor::Bool(true)),
                0xf4 => Ok(Cbor::Bool(false)),
                other => Err(malformed(format!(
                    "CBOR simple value or float 0x{other:x} is not used by WebAuthn"
                ))),
            };
        }
        let argument = self.argument(head & 0x1f)?;
        match major {
            0 => Ok(Cbor::Int(argument as i64)),
            1 => Ok(Cbor::Int(-1 - argument as i64)),
            2 => Ok(Cbor::Bytes(self.take(argument)?.to_vec())),
            3 => String::from_utf8(self.take(argument)?.to_vec())
                .map(Cbor::Text)
                .map_err(|_| malformed("CBOR text string is not UTF-8")),
            4 => self.array(argument, depth),
            5 => self.map(argument, depth),
            _ => Err(malformed(format!("CBOR major type {major} (tag) is not used"))),
        }
    }

    /// Lengths and integers of up to four bytes cover everything WebAuthn sends; anything longer cannot fit in
    /// an answer the server accepts anyway. Indefinite lengths (31) are refused with the rest.
    fn argument(&mut self, info: u8) -> Result<u64, Refused> {
        let width = match info {
            0..24 => return Ok(info as u64),
            24 => 1,
            25 => 2,
            26 => 4,
            _ => {
                return Err(malformed(format!(
                    "CBOR additional information {info} is not supported"
                )));
            }
        };
        let mut value = 0u64;
        for _ in 0..width {
            value = (value << 8) | self.next_byte()? as u64;
        }
        Ok(value)
    }

    fn array(&mut self, length: u64, depth: usize) -> Result<Cbor, Refused> {
        self.require_available(length)?;
        (0..length)
            .map(|_| self.item(depth + 1))
            .collect::<Result<Vec<_>, _>>()
            .map(Cbor::Array)
    }

    fn map(&mut self, length: u64, depth: usize) -> Result<Cbor, Refused> {
        self.require_available(length * 2)?;
        let mut entries: Vec<(Cbor, Cbor)> = Vec::new();
        for _ in 0..length {
            let key = self.item(depth + 1)?;
            if !matches!(key, Cbor::Int(_) | Cbor::Text(_)) {
                return Err(malformed(format!("CBOR map key is neither integer nor text: {key:?}")));
            }
            if entries.iter().any(|(existing, _)| *existing == key) {
                return Err(malformed(format!("CBOR map repeats key {key:?}")));
            }
            let item = self.item(depth + 1)?;
            entries.push((key, item));
        }
        Ok(Cbor::Map(entries))
    }

    fn take(&mut self, length: u64) -> Result<&[u8], Refused> {
        self.require_available(length)?;
        let start = self.position;
        self.position += length as usize;
        Ok(&self.bytes[start..self.position])
    }

    /// Each element takes at least a byte, so a declared length longer than what is left is a lie told to make
    /// the reader allocate.
    fn require_available(&self, length: u64) -> Result<(), Refused> {
        let left = self.bytes.len().saturating_sub(self.position) as u64;
        if length > left {
            return Err(malformed(format!(
                "CBOR declares {length} items or bytes with {left} bytes left"
            )));
        }
        Ok(())
    }

    fn next_byte(&mut self) -> Result<u8, Refused> {
        let byte = self
            .bytes
            .get(self.position)
            .copied()
            .ok_or_else(|| malformed(format!("CBOR ends inside an item at byte {}", self.position)))?;
        self.position += 1;
        Ok(byte)
    }
}

// -- COSE keys (RFC 9052, RFC 9053, RFC 8230) --
//
// Limited to the three algorithms the server offers. A key is refused on parse unless aws-lc accepts it for
// verifying, so a stored key that parsed once verifies (Ed25519 point decoding excepted).

const COSE_ES256: i64 = -7;
const COSE_EDDSA: i64 = -8;
const COSE_RS256: i64 = -257;
/// The algorithms offered in `pubKeyCredParams`, in order of preference.
const OFFERED_ALGORITHMS: [i64; 3] = [COSE_ES256, COSE_EDDSA, COSE_RS256];
const COSE_KTY: i64 = 1;
const COSE_ALG: i64 = 3;
const COSE_CRV: i64 = -1;
const COSE_X: i64 = -2;
const COSE_Y: i64 = -3;
const COSE_RSA_N: i64 = -1;
const COSE_RSA_E: i64 = -2;
const KTY_OKP: i64 = 1;
const KTY_EC2: i64 = 2;
const KTY_RSA: i64 = 3;
const CRV_P256: i64 = 1;
const CRV_ED25519: i64 = 6;
const MIN_RSA_BITS: usize = 2048;
/// aws-lc's own limits, stated here so a key is refused when added rather than at its first sign-in.
const MAX_RSA_BITS: usize = 8192;
const MAX_RSA_EXPONENT_BITS: usize = 33;

pub struct CoseKey(ParsedPublicKey);

fn unsupported(detail: impl Into<String>) -> Refused {
    refused(Refusal::UnsupportedKey, detail)
}

fn cose_integer(map: &Cbor, label: i64) -> Result<i64, Refused> {
    match map.at(label) {
        Some(Cbor::Int(value)) => Ok(*value),
        _ => Err(malformed(format!("COSE key has no integer parameter {label}"))),
    }
}

fn cose_bytes(map: &Cbor, label: i64) -> Result<&[u8], Refused> {
    match map.at(label) {
        Some(Cbor::Bytes(value)) => Ok(value),
        _ => Err(malformed(format!("COSE key has no byte string parameter {label}"))),
    }
}

fn require_parameter(map: &Cbor, label: i64, expected: i64) -> Result<(), Refused> {
    let actual = cose_integer(map, label)?;
    if actual == expected {
        return Ok(());
    }
    Err(unsupported(format!(
        "COSE parameter {label} is {actual}, expected {expected}"
    )))
}

/// Bits of an unsigned big-endian number.
fn bit_length(bytes: &[u8]) -> usize {
    let significant = bytes
        .iter()
        .position(|byte| *byte != 0)
        .map_or(&[][..], |at| &bytes[at..]);
    significant
        .first()
        .map_or(0, |top| significant.len() * 8 - top.leading_zeros() as usize)
}

rules! {
    /// RFC 8230 §4 key of at least 2048 bits with an odd public exponent above one.
    fn rsa_key_rules(modulus: &[u8], exponent: &[u8]) -> Result<(), Refused> {
        modulus_at_least_2048_bits: bit_length(modulus) >= MIN_RSA_BITS
            => unsupported(format!("RSA key of {} bits", bit_length(modulus))),
        modulus_at_most_8192_bits: bit_length(modulus) <= MAX_RSA_BITS
            => unsupported(format!("RSA key of {} bits", bit_length(modulus))),
        exponent_above_one: bit_length(exponent) > 1
            => unsupported(format!("RSA exponent of {} bits", bit_length(exponent))),
        exponent_is_odd: exponent.last().is_some_and(|byte| byte & 1 == 1)
            => unsupported("RSA exponent is even"),
        exponent_at_most_33_bits: bit_length(exponent) <= MAX_RSA_EXPONENT_BITS
            => unsupported(format!("RSA exponent of {} bits", bit_length(exponent))),
    }
}

impl CoseKey {
    pub fn parse(cose: &[u8]) -> Result<CoseKey, Refused> {
        let map = cbor_read_whole(cose, CBOR_MAX_DEPTH)?;
        if !matches!(map, Cbor::Map(_)) {
            return Err(malformed("COSE key is not a CBOR map"));
        }
        match cose_integer(&map, COSE_ALG)? {
            COSE_ES256 => CoseKey::ec_p256(&map),
            COSE_EDDSA => CoseKey::ed25519(&map),
            COSE_RS256 => CoseKey::rsa(&map),
            other => Err(unsupported(format!("algorithm {other}"))),
        }
    }

    /// False for a signature that does not match, including one too mangled to decode.
    pub fn verifies(&self, signed_data: &[u8], signature: &[u8]) -> bool {
        self.0.verify_sig(signed_data, signature).is_ok()
    }

    /// aws-lc refuses a point that is not on the curve: such a point can make a verifier compute on another,
    /// weaker curve.
    fn ec_p256(map: &Cbor) -> Result<CoseKey, Refused> {
        require_parameter(map, COSE_KTY, KTY_EC2)?;
        require_parameter(map, COSE_CRV, CRV_P256)?;
        let mut point = vec![0x04];
        for label in [COSE_X, COSE_Y] {
            let coordinate = cose_bytes(map, label)?;
            if coordinate.len() != 32 {
                return Err(unsupported(format!("P-256 coordinate of {} bytes", coordinate.len())));
            }
            point.extend_from_slice(coordinate);
        }
        ParsedPublicKey::new(&signature::ECDSA_P256_SHA256_ASN1, &point)
            .map(CoseKey)
            .map_err(|_| unsupported(format!("P-256 point {} is not on the curve", crypto::hex(&point[1..]))))
    }

    fn ed25519(map: &Cbor) -> Result<CoseKey, Refused> {
        require_parameter(map, COSE_KTY, KTY_OKP)?;
        require_parameter(map, COSE_CRV, CRV_ED25519)?;
        let x = cose_bytes(map, COSE_X)?;
        if x.len() != 32 {
            return Err(unsupported(format!("Ed25519 key of {} bytes", x.len())));
        }
        ParsedPublicKey::new(&signature::ED25519, x)
            .map(CoseKey)
            .map_err(|e| unsupported(format!("Ed25519 key: {e}")))
    }

    fn rsa(map: &Cbor) -> Result<CoseKey, Refused> {
        require_parameter(map, COSE_KTY, KTY_RSA)?;
        let unsigned = |bytes: &[u8]| -> Vec<u8> {
            let zeros = bytes.iter().take_while(|byte| **byte == 0).count();
            bytes[zeros..].to_vec()
        };
        let n = unsigned(cose_bytes(map, COSE_RSA_N)?);
        let e = unsigned(cose_bytes(map, COSE_RSA_E)?);
        rsa_key_rules(&n, &e)?;
        RsaPublicKeyComponents { n: &n, e: &e }
            .to_parsed_public_key(&signature::RSA_PKCS1_2048_8192_SHA256)
            .map(CoseKey)
            .map_err(|e| unsupported(format!("RSA key of {} bits: {e}", bit_length(&n))))
    }
}

// -- authenticator data (§6.1): rpIdHash (32), flags (1), signCount (4), then attested credential data when
// AT is set and extensions when ED is --

const AUTH_DATA_HEADER: usize = 37;
const AAGUID_LENGTH: usize = 16;
const MAX_CREDENTIAL_ID_LENGTH: usize = 1023;
const FLAG_USER_PRESENT: u8 = 0x01;
const FLAG_BACKUP_ELIGIBLE: u8 = 0x08;
const FLAG_BACKED_UP: u8 = 0x10;
const FLAG_ATTESTED_DATA: u8 = 0x40;
const FLAG_EXTENSIONS: u8 = 0x80;

#[derive(Clone, Debug, PartialEq)]
pub struct AuthenticatorData {
    pub rp_id_hash: [u8; 32],
    pub flags: u8,
    pub sign_count: u32,
}

/// A registration's data: the new credential's id and its public key, cut out as the authenticator wrote them.
#[derive(Clone, Debug, PartialEq)]
pub struct Attested {
    pub data: AuthenticatorData,
    pub credential_id: Vec<u8>,
    pub public_key_cose: Vec<u8>,
}

impl AuthenticatorData {
    fn has(&self, flag: u8) -> bool {
        self.flags & flag != 0
    }

    pub fn user_present(&self) -> bool {
        self.has(FLAG_USER_PRESENT)
    }

    pub fn backup_eligible(&self) -> bool {
        self.has(FLAG_BACKUP_ELIGIBLE)
    }

    pub fn backed_up(&self) -> bool {
        self.has(FLAG_BACKED_UP)
    }
}

rules! {
    fn authenticator_data_header(bytes: &[u8]) -> Result<(), Refused> {
        holds_the_37_byte_header: bytes.len() >= AUTH_DATA_HEADER
            => malformed(format!("authenticator data of {} bytes is shorter than {AUTH_DATA_HEADER}", bytes.len())),
        // §6.1: a credential that cannot be backed up is never reported as backed up.
        backed_up_only_when_backup_eligible: bytes[32] & FLAG_BACKUP_ELIGIBLE != 0 || bytes[32] & FLAG_BACKED_UP == 0
            => refused(Refusal::BackupFlags, format!("BS is set without BE in flags 0x{:x}", bytes[32])),
    }
}

fn authenticator_header(bytes: &[u8]) -> Result<AuthenticatorData, Refused> {
    authenticator_data_header(bytes)?;
    let mut rp_id_hash = [0u8; 32];
    rp_id_hash.copy_from_slice(&bytes[..32]);
    Ok(AuthenticatorData {
        rp_id_hash,
        flags: bytes[32],
        sign_count: u32::from_be_bytes([bytes[33], bytes[34], bytes[35], bytes[36]]),
    })
}

/// The offset after the extensions, which must be a CBOR map when the ED flag announces them.
fn skip_extensions(data: &AuthenticatorData, bytes: &[u8], offset: usize) -> Result<usize, Refused> {
    if !data.has(FLAG_EXTENSIONS) {
        return Ok(offset);
    }
    match cbor_read(bytes, offset)? {
        (Cbor::Map(_), end) => Ok(end),
        _ => Err(malformed("authenticator extensions are not a CBOR map")),
    }
}

fn require_end(bytes: &[u8], end: usize) -> Result<(), Refused> {
    if end == bytes.len() {
        return Ok(());
    }
    Err(malformed(format!(
        "authenticator data has {} unexpected bytes at the end",
        bytes.len() - end
    )))
}

/// An assertion's data: no new credential may be in it.
pub fn parse_authenticator_data(bytes: &[u8]) -> Result<AuthenticatorData, Refused> {
    let data = authenticator_header(bytes)?;
    if data.has(FLAG_ATTESTED_DATA) {
        return Err(malformed(format!(
            "authenticator data of an assertion carries attested credential data, flags 0x{:x}",
            data.flags
        )));
    }
    require_end(bytes, skip_extensions(&data, bytes, AUTH_DATA_HEADER)?)?;
    Ok(data)
}

/// A registration's data, which must carry the new credential and its public key.
pub fn parse_attested_data(bytes: &[u8]) -> Result<Attested, Refused> {
    let data = authenticator_header(bytes)?;
    if !data.has(FLAG_ATTESTED_DATA) {
        return Err(malformed(format!(
            "authenticator data of a registration has no attested credential data, flags 0x{:x}",
            data.flags
        )));
    }
    let id_offset = AUTH_DATA_HEADER + AAGUID_LENGTH + 2;
    if bytes.len() < id_offset {
        return Err(malformed(format!(
            "authenticator data ends inside the attested credential data, at {} bytes",
            bytes.len()
        )));
    }
    let id_length = u16::from_be_bytes([bytes[id_offset - 2], bytes[id_offset - 1]]) as usize;
    let key_offset = id_offset + id_length;
    if id_length > MAX_CREDENTIAL_ID_LENGTH || bytes.len() < key_offset {
        return Err(malformed(format!(
            "credential ID of {id_length} bytes is too long or runs past the authenticator data"
        )));
    }
    let (_, key_end) = cbor_read(bytes, key_offset)?;
    require_end(bytes, skip_extensions(&data, bytes, key_end)?)?;
    Ok(Attested {
        data,
        credential_id: bytes[id_offset..key_offset].to_vec(),
        public_key_cose: bytes[key_offset..key_end].to_vec(),
    })
}

// -- client data (§5.8.1): what the browser wrote and the authenticator's signature covers --

/// `top_origin` is empty when the browser left it out, which it does unless the ceremony ran inside a frame.
#[derive(Clone, Debug, PartialEq)]
pub struct ClientData {
    pub kind: String,
    pub challenge: String,
    pub origin: String,
    pub cross_origin: bool,
    pub top_origin: String,
}

/// Walks a JSON document only to refuse an object that repeats a key, at any depth: which of two `challenge`
/// fields counts must never be a parser's choice.
struct NoRepeatedKeys;

impl<'de> serde::Deserialize<'de> for NoRepeatedKeys {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(NoRepeatedKeys)
    }
}

impl<'de> serde::de::Visitor<'de> for NoRepeatedKeys {
    type Value = NoRepeatedKeys;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("JSON")
    }

    fn visit_bool<E>(self, _: bool) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_i64<E>(self, _: i64) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_u64<E>(self, _: u64) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_f64<E>(self, _: f64) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_str<E>(self, _: &str) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_unit<E>(self) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self, A::Error> {
        while seq.next_element::<NoRepeatedKeys>()?.is_some() {}
        Ok(self)
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Self, A::Error> {
        let mut seen = std::collections::BTreeSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if !seen.insert(key.clone()) {
                return Err(serde::de::Error::custom(format!("duplicate field {key}")));
            }
            map.next_value::<NoRepeatedKeys>()?;
        }
        Ok(self)
    }
}

/// A JSON object with nothing after it and no key repeated anywhere.
fn strict_json_object(json: &str, what: &str) -> Result<Value, Refused> {
    let not_json = |e: serde_json::Error| malformed(format!("{what} is not JSON: {e}"));
    serde_json::from_str::<NoRepeatedKeys>(json).map_err(not_json)?;
    match serde_json::from_str::<Value>(json).map_err(not_json)? {
        object @ Value::Object(_) => Ok(object),
        _ => Err(malformed(format!("{what} is not a JSON object"))),
    }
}

impl ClientData {
    pub fn ran_in_frame(&self) -> bool {
        self.cross_origin || !self.top_origin.is_empty()
    }

    /// The WHATWG "UTF-8 decode" the spec names drops a leading byte order mark and refuses no input; a browser
    /// never sends invalid UTF-8, so it is refused here rather than replaced.
    pub fn parse(client_data_json: &[u8]) -> Result<ClientData, Refused> {
        let text = std::str::from_utf8(client_data_json)
            .map_err(|e| malformed(format!("clientDataJSON is not UTF-8: {e}")))?;
        let data = strict_json_object(text.strip_prefix('\u{feff}').unwrap_or(text), "clientDataJSON")?;
        let text_field = |field: &str| match data.get(field) {
            Some(Value::String(text)) => Ok(text.clone()),
            other => Err(malformed(format!(
                "clientDataJSON field {field} is {other:?}, not text"
            ))),
        };
        let cross_origin = match data.get("crossOrigin") {
            None => false,
            Some(Value::Bool(flag)) => *flag,
            Some(other) => {
                return Err(malformed(format!(
                    "clientDataJSON crossOrigin is {other}, not a boolean"
                )));
            }
        };
        let top_origin = match data.get("topOrigin") {
            None => String::new(),
            Some(Value::String(text)) => text.clone(),
            Some(other) => {
                return Err(malformed(format!("clientDataJSON topOrigin is {other}, not text")));
            }
        };
        Ok(ClientData {
            kind: text_field("type")?,
            challenge: text_field("challenge")?,
            origin: text_field("origin")?,
            cross_origin,
            top_origin,
        })
    }

    /// Read early to tell an answer to a stale challenge from a wrong one; `None` when there is nothing to read.
    fn of_answer(credential_json: &str) -> Option<ClientData> {
        let credential = strict_json_object(credential_json, "credential").ok()?;
        let encoded = credential.get("response")?.get("clientDataJSON")?.as_str()?;
        ClientData::parse(&b64_decode(encoded)?).ok()
    }
}

// -- the browser's answer: `PublicKeyCredential.toJSON()` as posted, with the byte fields decoded --

/// WebAuthn §5.4.5 `authenticatorAttachment`: where the key is, as the browser reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Attachment {
    Platform,
    CrossPlatform,
    /// Not reported, or a value the spec does not list.
    None,
}

/// A field the ceremony does not use is empty: an assertion has no attestation object, a registration no
/// signature, and `user_handle` is empty when the authenticator kept no account.
struct BrowserAnswer {
    raw_id: Vec<u8>,
    client_data_json: Vec<u8>,
    authenticator_data: Vec<u8>,
    signature: Vec<u8>,
    user_handle: Vec<u8>,
    attestation_object: Vec<u8>,
    transports: Vec<String>,
    attachment: Attachment,
}

impl BrowserAnswer {
    fn parse(credential_json: &str) -> Result<BrowserAnswer, Refused> {
        let credential = match serde_json::from_str::<Value>(credential_json) {
            Ok(object @ Value::Object(_)) => object,
            Ok(_) => return Err(malformed("credential is not a JSON object")),
            Err(e) => return Err(malformed(format!("credential is not JSON: {e}"))),
        };
        if credential.get("type").and_then(Value::as_str) != Some("public-key") {
            return Err(malformed(format!("credential type is {:?}", credential.get("type"))));
        }
        let raw_id = Self::bytes(&credential, "rawId")?;
        if raw_id != Self::bytes(&credential, "id")? {
            return Err(malformed(format!(
                "credential id {:?} and rawId {:?} differ",
                credential.get("id"),
                credential.get("rawId")
            )));
        }
        let response = credential.get("response").unwrap_or(&Value::Null);
        let transports = response
            .get("transports")
            .and_then(Value::as_array)
            .map(|list| list.iter().filter_map(Value::as_str).map(String::from).collect())
            .unwrap_or_default();
        let attachment = match credential.get("authenticatorAttachment").and_then(Value::as_str) {
            Some("platform") => Attachment::Platform,
            Some("cross-platform") => Attachment::CrossPlatform,
            _ => Attachment::None,
        };
        Ok(BrowserAnswer {
            raw_id,
            client_data_json: Self::bytes(response, "clientDataJSON")?,
            authenticator_data: Self::optional(response, "authenticatorData")?,
            signature: Self::optional(response, "signature")?,
            user_handle: Self::optional(response, "userHandle")?,
            attestation_object: Self::optional(response, "attestationObject")?,
            transports,
            attachment,
        })
    }

    fn bytes(node: &Value, field: &str) -> Result<Vec<u8>, Refused> {
        let value = node.get(field);
        match value.and_then(Value::as_str) {
            Some(text) => b64_decode(text)
                .filter(|bytes| !bytes.is_empty())
                .ok_or_else(|| malformed(format!("{field} is not base64url text with content"))),
            None => Err(malformed(format!(
                "credential field {field} is {value:?}, not base64url text"
            ))),
        }
    }

    fn optional(node: &Value, field: &str) -> Result<Vec<u8>, Refused> {
        match node.get(field) {
            None | Some(Value::Null) => Ok(Vec::new()),
            Some(Value::String(text)) if text.is_empty() => Ok(Vec::new()),
            Some(_) => Self::bytes(node, field),
        }
    }
}

// -- ceremony options: what a page passes to `navigator.credentials.get` or `create`, `{"publicKey": {...}}` in
// the JSON form of WebAuthn Level 3. The same text is stored with the challenge, so the challenge and the
// credentials an answer is checked against are exactly the ones the browser was given. --

const CHALLENGE_BYTES: usize = 32;

/// The system the browser runs on, as far as adding a key cares: only Android sorts its passkey managers apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientPlatform {
    Android,
    Other,
}

impl ClientPlatform {
    /// From the `Sec-CH-UA-Platform` hint, which Chromium sends (`"Android"` with the quotes), else from the
    /// User-Agent, for Firefox and the rest. Either header may be missing.
    pub fn of(platform_hint: Option<&str>, user_agent: Option<&str>) -> ClientPlatform {
        let android = match platform_hint {
            Some(hint) => hint.replace('"', "").trim().eq_ignore_ascii_case("Android"),
            None => user_agent.unwrap_or_default().to_lowercase().contains("android"),
        };
        if android {
            ClientPlatform::Android
        } else {
            ClientPlatform::Other
        }
    }
}

/// What the person asked to add, by the button they clicked, and on what system.
#[derive(Clone, Copy, Debug)]
pub struct KeyRequest {
    pub kind: KeyKind,
    pub platform: ClientPlatform,
}

/// The stored options as an answer is checked against them.
#[derive(Clone, Debug, PartialEq)]
pub struct CeremonyOptions {
    pub challenge: String,
    pub allow_credentials: Vec<String>,
}

fn new_challenge() -> String {
    b64(&crypto::random_bytes::<CHALLENGE_BYTES>())
}

fn descriptors<'a>(keys: impl Iterator<Item = &'a SecurityKey>) -> Value {
    keys.map(|key| {
        let mut descriptor = json!({"type": "public-key", "id": b64(&key.credential_id)});
        if !key.transports.is_empty() {
            descriptor["transports"] = json!(key.transports.split(',').collect::<Vec<_>>());
        }
        descriptor
    })
    .collect()
}

/// Sign-in with one of `keys`, which must all belong to `rp_id`. This is what is stored with the challenge; a
/// browser is handed `options_for_kind` of it.
fn assertion_options(rp_id: &str, keys: &[&SecurityKey]) -> String {
    json!({"publicKey": {
        "challenge": new_challenge(),
        "rpId": rp_id,
        "userVerification": "preferred",
        "timeout": CHALLENGE_TTL.as_millis() as u64,
        "allowCredentials": descriptors(keys.iter().copied()),
    }})
    .to_string()
}

fn stored_public_key(options_json: &str) -> Result<Value> {
    let options: Value =
        serde_json::from_str(options_json).map_err(|e| anyhow!("Stored WebAuthn options are not JSON: {e}"))?;
    match options.get("publicKey") {
        Some(public_key @ Value::Object(_)) => Ok(public_key.clone()),
        _ => bail!("Stored WebAuthn options have no publicKey object"),
    }
}

/// The stored assertion options narrowed to the keys of `kind`: the same challenge, that kind's hints.
fn options_for_kind(assertion_json: &str, kind: KeyKind, keys: &[&SecurityKey]) -> Result<String> {
    let mut public_key = stored_public_key(assertion_json)?;
    public_key["allowCredentials"] = descriptors(keys.iter().copied().filter(|key| key.kind == kind));
    public_key["hints"] = json!(kind.hints());
    Ok(json!({"publicKey": public_key}).to_string())
}

fn parse_options(options_json: &str) -> Result<CeremonyOptions> {
    let public_key = stored_public_key(options_json)?;
    let allowed = public_key
        .get("allowCredentials")
        .and_then(Value::as_array)
        .map(|list| {
            list.iter()
                .filter_map(|descriptor| descriptor.get("id")?.as_str())
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();
    Ok(CeremonyOptions {
        challenge: public_key
            .get("challenge")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
        allow_credentials: allowed,
    })
}

/// Who the new key is for: the account's never-changing external id, the login, and the name a passkey manager
/// shows beside it.
struct KeyAccount {
    user_handle: Vec<u8>,
    login: String,
    display_name: String,
}

impl KeyAccount {
    fn label(&self) -> String {
        if self.display_name == self.login {
            return self.login.clone();
        }
        format!("{} ({})", self.display_name, self.login)
    }
}

/// A second factor after the password, shaped for the kind the user asked to add; the server still files the
/// key by what it says of itself. A security key is asked for off the device.
///
/// `residentKey`: Chrome and Firefox on Android list Google Password Manager and other passkey providers only
/// when the key may keep the account. Elsewhere those make such a key anyway, while asking a security key for
/// one makes Chrome spend one of its few slots and set up a PIN on it.
fn registration_options(
    (rp_id, rp_name): (&str, &str),
    account: &KeyAccount,
    request: KeyRequest,
    existing: &[&SecurityKey],
) -> String {
    let lists_managers = request.kind == KeyKind::Passkey && request.platform == ClientPlatform::Android;
    let mut selection = json!({
        "residentKey": if lists_managers { "preferred" } else { "discouraged" },
        "requireResidentKey": false,
        "userVerification": "preferred",
    });
    if request.kind == KeyKind::SecurityKey {
        selection["authenticatorAttachment"] = json!("cross-platform");
    }
    let algorithms: Vec<Value> = OFFERED_ALGORITHMS
        .iter()
        .map(|alg| json!({"type": "public-key", "alg": alg}))
        .collect();
    json!({"publicKey": {
        "rp": {"id": rp_id, "name": rp_name},
        "user": {"id": b64(&account.user_handle), "name": account.login, "displayName": account.display_name},
        "challenge": new_challenge(),
        "pubKeyCredParams": algorithms,
        "excludeCredentials": descriptors(existing.iter().copied().filter(|key| excludes(request.kind, key))),
        "hints": request.kind.hints(),
        "authenticatorSelection": selection,
        "attestation": "none",
        "timeout": CHALLENGE_TTL.as_millis() as u64,
    }})
    .to_string()
}

/// Whether adding a key of `adding` names `existing` in `excludeCredentials`. Adding a passkey names every key.
/// Adding a security key leaves out a passkey kept only on this device: it cannot answer that call anyway, and
/// Chrome on Windows may open Windows Hello for it. A passkey on a phone or in a cloud stays, or a phone over QR
/// would replace it (one per account and site) with a new one.
fn excludes(adding: KeyKind, existing: &SecurityKey) -> bool {
    if adding == KeyKind::Passkey || existing.kind == KeyKind::SecurityKey {
        return true;
    }
    existing.backup_eligible || existing.transports.split(',').any(|t| t == "hybrid")
}

// -- the ceremony checks: WebAuthn Level 3 §7.1 for a new key, §7.2 for a sign-in --
//
// Each failed check names itself. What needs the database inside a transaction (spending the challenge, the
// signature counter, the key limit) comes after, with the stores.

/// The relying party: the only origin an answer may come from, and its host.
#[derive(Clone, Copy)]
pub struct Party<'a> {
    pub origin: &'a str,
    pub rp_id: &'a str,
}

#[derive(Clone, Debug, PartialEq)]
pub struct VerifiedAssertion {
    pub credential_id: Vec<u8>,
    pub sign_count: u32,
    pub backed_up: bool,
}

/// `transports` is comma-joined and sorted, as stored.
#[derive(Clone, Debug, PartialEq)]
pub struct VerifiedRegistration {
    pub credential_id: Vec<u8>,
    pub public_key_cose: Vec<u8>,
    pub sign_count: u32,
    pub backup_eligible: bool,
    pub backed_up: bool,
    pub transports: String,
    pub attachment: Attachment,
}

/// What an assertion is checked against: the account's user handle and its key of the answered id on this
/// address, when it has one.
struct AssertionFacts<'a> {
    id: String,
    key: Option<&'a SecurityKey>,
    user_handle: &'a [u8],
}

rules! {
    /// §7.2 steps 5 and 6: the credential is one the page offered, the account's on this address, and the
    /// authenticator names the same account when it names one.
    fn credential_rules(answer: &BrowserAnswer, options: &CeremonyOptions, facts: &AssertionFacts<'_>, rp_id: &str)
        -> Result<(), Refused> {
        credential_was_offered: options.allow_credentials.contains(&facts.id)
            => refused(Refusal::UnrequestedCredential, format!("credential {} was not offered", facts.id)),
        credential_is_the_accounts_on_this_address: facts.key.is_some()
            => refused(Refusal::UnknownCredential, format!("credential {} is not the account's on {rp_id}", facts.id)),
        user_handle_is_the_accounts: answer.user_handle.is_empty() || answer.user_handle == facts.user_handle
            => refused(Refusal::UserHandleMismatch, format!("user handle {} is not the account's", b64(&answer.user_handle))),
    }
}

rules! {
    /// §7.1 steps 7 to 10, §7.2 steps 10 to 13: the browser ran the ceremony the server asked for, on the
    /// challenge it was given, on the org's own origin and not inside a frame.
    fn client_data_rules(data: &ClientData, ceremony: &str, options: &CeremonyOptions, origin: &str)
        -> Result<(), Refused> {
        ceremony_type_matches: data.kind == ceremony
            => refused(Refusal::CeremonyType, format!("client data type is {}", data.kind)),
        answers_the_issued_challenge: options.challenge == data.challenge
            => refused(Refusal::ChallengeMismatch, format!("client data answers challenge {}", data.challenge)),
        origin_is_the_orgs: origin == data.origin
            => refused(Refusal::OriginMismatch, format!("client data origin is {}, expected {origin}", data.origin)),
        not_run_in_a_frame: !data.ran_in_frame()
            => refused(Refusal::CrossOrigin, format!("ceremony ran in a frame: crossOrigin {}, topOrigin '{}'", data.cross_origin, data.top_origin)),
    }
}

rules! {
    /// §7.1 steps 13 and 14, §7.2 steps 15 and 16: the authenticator signed for this relying party and a person
    /// touched it.
    fn authenticator_data_rules(data: &AuthenticatorData, rp_id: &str) -> Result<(), Refused> {
        rp_id_hash_is_this_hosts: data.rp_id_hash == crypto::sha256(rp_id.as_bytes())
            => refused(Refusal::RpIdHashMismatch, format!("rpIdHash {} is not the hash of {rp_id}", crypto::hex(&data.rp_id_hash))),
        user_was_present: data.user_present()
            => refused(Refusal::UserNotPresent, format!("UP flag is not set in flags 0x{:x}", data.flags)),
    }
}

rules! {
    /// §7.2 steps 18 and 21: the key is still the kind it was when added, and it signed this answer.
    fn assertion_proof_rules(data: &AuthenticatorData, key: &SecurityKey, signed: &[u8], signature: &[u8])
        -> Result<(), Refused> {
        backup_eligibility_unchanged: data.backup_eligible() == key.backup_eligible
            => refused(Refusal::BackupFlags, format!("BE is {} but was {} when the key was added", data.backup_eligible(), key.backup_eligible)),
        signature_verifies: CoseKey::parse(&key.public_key_cose).is_ok_and(|cose| cose.verifies(signed, signature))
            => refused(Refusal::BadSignature, format!("signature does not match credential {}", b64(&key.credential_id))),
    }
}

rules! {
    /// §7.1 step 18 onwards: the new credential is the one the browser says it is. Its key is then parsed,
    /// which refuses an algorithm that was not offered.
    fn new_credential_rules(attested: &Attested, answer: &BrowserAnswer) -> Result<(), Refused> {
        authenticator_names_the_answered_credential: attested.credential_id == answer.raw_id
            => refused(Refusal::CredentialIdMismatch, format!("authenticator data names credential {}, rawId is {}", b64(&attested.credential_id), b64(&answer.raw_id))),
    }
}

/// §7.2: a sign-in with one of `keys`, the account's keys of every address.
fn verify_assertion(
    party: Party<'_>,
    credential_json: &str,
    options: &CeremonyOptions,
    (user_handle, keys): (&[u8], &[SecurityKey]),
) -> Result<VerifiedAssertion, Refused> {
    let answer = BrowserAnswer::parse(credential_json)?;
    let facts = AssertionFacts {
        id: b64(&answer.raw_id),
        key: keys
            .iter()
            .find(|key| key.rp_id == party.rp_id && key.credential_id == answer.raw_id),
        user_handle,
    };
    credential_rules(&answer, options, &facts, party.rp_id)?;
    let Some(key) = facts.key else {
        return Err(refused(Refusal::UnknownCredential, "credential not found"));
    };
    let client_data = ClientData::parse(&answer.client_data_json)?;
    client_data_rules(&client_data, "webauthn.get", options, party.origin)?;
    let data = parse_authenticator_data(&answer.authenticator_data)?;
    authenticator_data_rules(&data, party.rp_id)?;
    let signed = [
        &answer.authenticator_data[..],
        &crypto::sha256(&answer.client_data_json),
    ]
    .concat();
    assertion_proof_rules(&data, key, &signed, &answer.signature)?;
    Ok(VerifiedAssertion {
        credential_id: key.credential_id.clone(),
        sign_count: data.sign_count,
        backed_up: data.backed_up(),
    })
}

/// §7.1: a new key. Steps 21 to 24 check the attestation statement; the server asks for none and trusts none,
/// so the object is read for its shape only (§6.5: a map of fmt, attStmt and authData), whatever format a
/// browser sends anyway.
pub fn verify_registration(
    party: Party<'_>,
    credential_json: &str,
    options: &CeremonyOptions,
) -> Result<VerifiedRegistration, Refused> {
    let answer = BrowserAnswer::parse(credential_json)?;
    let client_data = ClientData::parse(&answer.client_data_json)?;
    client_data_rules(&client_data, "webauthn.create", options, party.origin)?;
    let attested = attested_data(&answer.attestation_object)?;
    authenticator_data_rules(&attested.data, party.rp_id)?;
    new_credential_rules(&attested, &answer)?;
    CoseKey::parse(&attested.public_key_cose)?;
    Ok(VerifiedRegistration {
        sign_count: attested.data.sign_count,
        backup_eligible: attested.data.backup_eligible(),
        backed_up: attested.data.backed_up(),
        transports: stored_transports(&answer.transports),
        attachment: answer.attachment,
        credential_id: attested.credential_id,
        public_key_cose: attested.public_key_cose,
    })
}

fn attested_data(attestation_object: &[u8]) -> Result<Attested, Refused> {
    if attestation_object.is_empty() {
        return Err(malformed("registration has no attestationObject"));
    }
    let object = cbor_read_whole(attestation_object, ATTESTATION_DEPTH)?;
    match (object.named("fmt"), object.named("attStmt"), object.named("authData")) {
        (Some(Cbor::Text(_)), Some(_), Some(Cbor::Bytes(auth_data))) => parse_attested_data(auth_data),
        _ => Err(malformed("attestationObject is not a map of fmt, attStmt and authData")),
    }
}

/// The spec asks relying parties to store transports it does not list yet; this only bounds the column:
/// `[a-z0-9-]{1,32}` each, distinct, sorted, eight at most.
fn stored_transports(transports: &[String]) -> String {
    const MAX_TRANSPORTS: usize = 8;
    let well_formed = |transport: &&String| {
        (1..=32).contains(&transport.len())
            && transport
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    let distinct: std::collections::BTreeSet<&str> =
        transports.iter().filter(well_formed).map(String::as_str).collect();
    distinct.into_iter().take(MAX_TRANSPORTS).collect::<Vec<_>>().join(",")
}

/// What a new key is, by what it says of itself (§6.1.3 BE, §5.8.4 transports, §5.4.5 attachment): no browser
/// option can make a dialog offer only one kind, so the key's own word sorts it. A hardware key never sets BE; a
/// phone over `hybrid` is a passkey. A key that tells nothing is a passkey: "Use passkey" lets the browser offer
/// every kind of authenticator, while a security key's call may land in Windows Hello for it. The button the
/// user pressed only shapes the browser's dialog.
pub fn key_kind_of(key: &VerifiedRegistration) -> KeyKind {
    let reports = |transports: &[&str]| key.transports.split(',').any(|t| transports.contains(&t));
    if key.backup_eligible || reports(&["internal", "hybrid"]) || key.attachment == Attachment::Platform {
        return KeyKind::Passkey;
    }
    if reports(&["usb", "nfc", "ble"]) || key.attachment == Attachment::CrossPlatform {
        return KeyKind::SecurityKey;
    }
    KeyKind::Passkey
}

// -- the stores: keys and challenges --

#[derive(Clone, Debug, PartialEq)]
pub struct SecurityKey {
    pub id: i64,
    pub user_id: i64,
    pub kind: KeyKind,
    pub name: String,
    pub rp_id: String,
    pub credential_id: Vec<u8>,
    pub public_key_cose: Vec<u8>,
    pub sign_count: i64,
    /// The comma-joined list the browser reported, empty when it reported none.
    pub transports: String,
    pub backup_eligible: bool,
    pub backup_state: bool,
    pub created_at: Ts,
    pub last_used_at: Option<Ts>,
}

impl FromRow for SecurityKey {
    fn from_row(row: &Row<'_>) -> rusqlite::Result<Self> {
        let kind: String = row.get(2)?;
        Ok(SecurityKey {
            id: row.get(0)?,
            user_id: row.get(1)?,
            kind: KeyKind::from_name(&kind).ok_or_else(|| {
                rusqlite::Error::FromSqlConversionFailure(
                    2,
                    rusqlite::types::Type::Text,
                    format!("unknown key kind {kind}").into(),
                )
            })?,
            name: row.get(3)?,
            rp_id: row.get(4)?,
            credential_id: row.get(5)?,
            public_key_cose: row.get(6)?,
            sign_count: row.get(7)?,
            transports: row.get(8)?,
            backup_eligible: row.get(9)?,
            backup_state: row.get(10)?,
            created_at: row.get(11)?,
            last_used_at: row.get(12)?,
        })
    }
}

impl SecurityKey {
    fn summary(&self) -> SecurityKeySummary {
        SecurityKeySummary {
            id: self.id,
            kind: self.kind,
            name: self.name.clone(),
            rp_id: self.rp_id.clone(),
            created_at: self.created_at,
            last_used_at: self.last_used_at,
        }
    }

    /// RFC 8176: a key that may be copied to other devices (flag BE) is held in software, any other in hardware.
    fn amr(&self) -> Amr {
        if self.backup_eligible {
            Amr::PasswordAndSoftwareKey
        } else {
            Amr::PasswordAndHardwareKey
        }
    }
}

const SECURITY_KEY: &str = "SELECT id, user_id, kind, name, rp_id, credential_id, public_key_cose, sign_count,
    transports, backup_eligible, backup_state, created_at, last_used_at FROM mfa_webauthn_credentials";

fn keys_of(db: &Connection, user_id: i64) -> Result<Vec<SecurityKey>> {
    all(db, &format!("{SECURITY_KEY} WHERE user_id = ?1 ORDER BY id"), [user_id])
}

fn keys_by_credential_id(db: &Connection, credential_id: &[u8]) -> Result<Vec<SecurityKey>> {
    all(db, &format!("{SECURITY_KEY} WHERE credential_id = ?1"), [credential_id])
}

/// One group per kind the keys have, security keys first.
fn groups_of(keys: &[&SecurityKey]) -> Vec<KeyGroup> {
    let mut by_kind: BTreeMap<KeyKind, Vec<String>> = BTreeMap::new();
    for key in keys {
        by_kind.entry(key.kind).or_default().push(key.name.clone());
    }
    by_kind
        .into_iter()
        .map(|(kind, key_names)| KeyGroup { kind, key_names })
        .collect()
}

fn keys_here<'a>(keys: &'a [SecurityKey], rp_id: &str) -> Vec<&'a SecurityKey> {
    keys.iter().filter(|key| key.rp_id == rp_id).collect()
}

/// Whether the keys can answer here, without issuing a challenge for them.
fn describe(keys: &[SecurityKey], rp_id: &str) -> KeyPrompt {
    let here = keys_here(keys, rp_id);
    if !here.is_empty() {
        return KeyPrompt::Usable(groups_of(&here));
    }
    if keys.is_empty() {
        return KeyPrompt::None;
    }
    let mut hosts: Vec<String> = Vec::new();
    for key in keys {
        if !hosts.contains(&key.rp_id) {
            hosts.push(key.rp_id.clone());
        }
    }
    KeyPrompt::OnlyElsewhere(hosts)
}

/// `Usable`, `OnlyElsewhere` or `None`: what a code screen may say about the account's keys before any
/// challenge exists.
pub async fn describe_keys(ctx: &Ctx, user_id: i64) -> Result<KeyPrompt> {
    let rp_id = ctx.rp_id().to_string();
    ctx.org
        .read(move |db| Ok(describe(&keys_of(db, user_id)?, &rp_id)))
        .await
}

#[derive(Clone, Debug)]
struct Challenge {
    user_id: i64,
    request_json: String,
    created_at: Ts,
}

/// The challenge its asker holds now, if it is this user's and younger than five minutes.
fn fresh_challenge(db: &Connection, user_id: i64, binding: &Binding, now: Ts) -> Result<Option<Challenge>> {
    let found = one::<(i64, String, Ts)>(
        db,
        "SELECT user_id, request_json, created_at FROM mfa_challenges WHERE binding = ?1",
        [binding.fingerprint()],
    )?;
    Ok(found
        .map(|(user_id, request_json, created_at)| Challenge {
            user_id,
            request_json,
            created_at,
        })
        .filter(|found| found.user_id == user_id && found.created_at > now.minus(CHALLENGE_TTL)))
}

/// Replaces the challenge of the same binding, so one asker holds at most one at a time. Abandoned ceremonies
/// leave rows behind; each new one clears its user's stale ones.
fn store_challenge(tx: &Transaction<'_>, user_id: i64, binding: &Binding, request_json: &str, now: Ts) -> Result<()> {
    exec(
        tx,
        "DELETE FROM mfa_challenges WHERE user_id = ?1 AND created_at < ?2",
        params![user_id, now.minus(CHALLENGE_TTL)],
    )?;
    exec(
        tx,
        "INSERT INTO mfa_challenges (user_id, binding, request_json, created_at) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT (binding) DO UPDATE SET
            user_id = excluded.user_id, request_json = excluded.request_json, created_at = excluded.created_at",
        params![user_id, binding.fingerprint(), request_json, now],
    )?;
    Ok(())
}

/// The spend: deletes exactly the challenge the answer was checked against, not whatever the binding holds by
/// now. The row count is the verdict, so one challenge answers one ceremony.
fn spend_challenge(tx: &Transaction<'_>, user_id: i64, binding: &Binding, checked: &Challenge) -> Result<bool> {
    let spent = exec(
        tx,
        "DELETE FROM mfa_challenges WHERE binding = ?1 AND user_id = ?2 AND request_json = ?3",
        params![binding.fingerprint(), user_id, checked.request_json],
    )?;
    Ok(spent == 1)
}

/// The live challenge of `binding` when the answer is for it. `None` when the answer is not for the challenge
/// its asker holds now: it ran out, was spent or was replaced by another tab. Such an answer can never be
/// accepted, so callers neither count it nor let it spend the live one. A reply that is not shaped like an
/// answer, or too long to be one, counts as for the live one: it is then refused, and counted, as any wrong
/// answer is.
fn live_challenge_answered(
    db: &Connection,
    user_id: i64,
    binding: &Binding,
    credential_json: &str,
    now: Ts,
) -> Result<Option<Challenge>> {
    let Some(live) = fresh_challenge(db, user_id, binding, now)? else {
        return Ok(None);
    };
    if credential_json.len() > MAX_ANSWER_LENGTH {
        return Ok(Some(live));
    }
    let expected = parse_options(&live.request_json)?.challenge;
    let for_another = ClientData::of_answer(credential_json).is_some_and(|data| data.challenge != expected);
    Ok((!for_another).then_some(live))
}

fn key_account(db: &Connection, user_id: i64) -> Result<KeyAccount> {
    let (login, external_id) =
        one::<(String, String)>(db, "SELECT login, external_id FROM users WHERE id = ?1", [user_id])?
            .ok_or_else(|| anyhow!("no user {user_id} to issue a key challenge for"))?;
    let display_name = scalar::<Option<String>>(
        db,
        "SELECT display_name FROM user_profiles WHERE user_id = ?1",
        [user_id],
    )?
    .flatten()
    .map(|name| name.trim().to_string())
    .filter(|name| !name.is_empty())
    .unwrap_or_else(|| login.clone());
    Ok(KeyAccount {
        // The external id never changes and is already unguessable, so it can name the account to keys.
        user_handle: external_id.into_bytes(),
        login,
        display_name,
    })
}

/// The challenge for the keys that can answer on this address, handed out per kind. A live one of the same
/// binding, issued for the same keys, is handed out again with its time renewed, so a second tab, a redraw or a
/// mail scanner opening a reset link neither voids the one the user is answering nor leaves the page less than
/// the full time. A key added or removed since gets a new one, or the page would name a key the browser may not
/// use. Keys made only on other addresses are named instead: nothing here can use them.
pub async fn key_prompt(ctx: &Ctx, user_id: i64, binding: &Binding) -> Result<KeyPrompt> {
    let (rp_id, now, binding) = (ctx.rp_id().to_string(), ctx.now, binding.clone());
    ctx.org
        .write(move |tx| {
            let keys = keys_of(tx, user_id)?;
            let here = keys_here(&keys, &rp_id);
            if here.is_empty() {
                return Ok(describe(&keys, &rp_id));
            }
            let mut offered: Vec<String> = here.iter().map(|key| b64(&key.credential_id)).collect();
            offered.sort();
            let live = fresh_challenge(tx, user_id, &binding, now)?
                .map(|challenge| challenge.request_json)
                .filter(|json| {
                    parse_options(json).is_ok_and(|options| {
                        let mut allowed = options.allow_credentials;
                        allowed.sort();
                        allowed == offered
                    })
                });
            let request_json = match live {
                Some(json) => {
                    exec(
                        tx,
                        "UPDATE mfa_challenges SET created_at = ?3 WHERE binding = ?1 AND request_json = ?2",
                        params![binding.fingerprint(), json, now],
                    )?;
                    json
                }
                None => {
                    let json = assertion_options(&rp_id, &here);
                    store_challenge(tx, user_id, &binding, &json, now)?;
                    json
                }
            };
            let offers = groups_of(&here)
                .into_iter()
                .map(|group| {
                    Ok(Offer {
                        options_json: options_for_kind(&request_json, group.kind, &here)?,
                        group,
                    })
                })
                .collect::<Result<Vec<_>>>()?;
            Ok(KeyPrompt::Ready {
                offers,
                time_left: CHALLENGE_TTL,
                account: key_account(tx, user_id)?.label(),
            })
        })
        .await
}

/// The page adding a key: the options for `navigator.credentials.create`, and how long they stay good.
#[derive(Clone, Debug)]
pub struct RegistrationPrompt {
    pub options_json: String,
    pub time_left: Duration,
}

rules! {
    /// An account holds up to ten keys of both kinds together; a key already added on any address of the org
    /// is refused rather than added twice.
    fn key_may_be_added(keys_of_the_account: usize, already_added: bool) -> Result<(), ()> {
        account_has_room_for_a_key: keys_of_the_account < MAX_KEYS => (),
        key_is_new_to_the_org: !already_added => (),
    }
}

/// The options for adding a key, shaped for the kind asked for; `None` when the account already has as many
/// keys, of either kind, as allowed. The caller has checked the sign-in is recent.
pub async fn begin_key_registration(
    ctx: &Ctx,
    user_id: i64,
    request: KeyRequest,
    binding: &Binding,
) -> Result<Option<RegistrationPrompt>> {
    let (rp_id, now, binding) = (ctx.rp_id().to_string(), ctx.now, binding.clone());
    ctx.org
        .write(move |tx| {
            let keys = keys_of(tx, user_id)?;
            if key_may_be_added(keys.len(), false).is_err() {
                return Ok(None);
            }
            let rp_name: String = value(tx, "SELECT name FROM organization", [])?;
            let options_json = registration_options(
                (&rp_id, &rp_name),
                &key_account(tx, user_id)?,
                request,
                &keys_here(&keys, &rp_id),
            );
            store_challenge(tx, user_id, &binding, &options_json, now)?;
            Ok(Some(RegistrationPrompt {
                options_json,
                time_left: CHALLENGE_TTL,
            }))
        })
        .await
}

/// The browser's answer to `begin_key_registration`, with the name the user gave the key.
#[derive(Clone)]
pub struct KeyRegistration {
    pub user_id: i64,
    pub binding: Binding,
    pub name: Option<String>,
    pub credential_json: String,
}

/// How adding a key ended.
#[derive(Clone, Debug, PartialEq)]
pub enum KeyAdding {
    /// `amr` is what a sign-in with this key gives, so a first factor counts for the session it is added in.
    Added {
        name: String,
        kind: KeyKind,
        amr: Amr,
    },
    /// The answer was for a challenge that ran out, was spent, or that another tab replaced.
    Expired,
    Refused,
}

fn logged(reason: &Refused) -> String {
    reason.to_string().chars().take(MAX_LOGGED_REASON).collect()
}

/// Adds the key a browser made. A new key changes what proves the account, so reset links issued before it end
/// with it. An answer to a challenge that ran out, was spent or that another tab replaced is `Expired` and
/// leaves the live one alone; a refused answer deletes nothing but its own challenge: this route has no
/// recent-sign-in gate in front of it. A form sent without any answer, as Enter in its name field sends it, is
/// refused and spends nothing. The key is stored as the kind it says it is.
pub async fn confirm_key_registration(ctx: &Ctx, registration: KeyRegistration) -> Result<KeyAdding> {
    if registration.credential_json.trim().is_empty() {
        return Ok(KeyAdding::Refused);
    }
    let (user_id, now) = (registration.user_id, ctx.now);
    let (binding, json) = (registration.binding.clone(), registration.credential_json.clone());
    let live = ctx
        .org
        .read(move |db| live_challenge_answered(db, user_id, &binding, &json, now))
        .await?;
    let Some(challenge) = live else {
        return Ok(KeyAdding::Expired);
    };
    let party = Party {
        origin: &ctx.origin,
        rp_id: ctx.rp_id(),
    };
    let verified = if registration.credential_json.len() > MAX_ANSWER_LENGTH {
        None
    } else {
        verify_registration(
            party,
            &registration.credential_json,
            &parse_options(&challenge.request_json)?,
        )
        .inspect_err(|reason| {
            tracing::info!(
                "Security key registration refused for user {user_id} in org {}: {}",
                ctx.org.slug(),
                logged(reason)
            )
        })
        .ok()
    };
    let rp_id = ctx.rp_id().to_string();
    ctx.org
        .write(move |tx| {
            let spent = spend_challenge(tx, user_id, &registration.binding, &challenge)?;
            let (true, Some(verified)) = (spent, verified) else {
                return Ok(KeyAdding::Refused);
            };
            let kind = key_kind_of(&verified);
            let room = key_may_be_added(
                keys_of(tx, user_id)?.len(),
                !keys_by_credential_id(tx, &verified.credential_id)?.is_empty(),
            );
            if room.is_err() {
                return Ok(KeyAdding::Refused);
            }
            let name = factor_name(registration.name.as_deref(), kind.default_name());
            exec(
                tx,
                "INSERT INTO mfa_webauthn_credentials (user_id, kind, name, rp_id, credential_id, public_key_cose,
                    sign_count, transports, backup_eligible, backup_state, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                params![
                    user_id,
                    kind.name(),
                    name,
                    rp_id,
                    verified.credential_id,
                    verified.public_key_cose,
                    verified.sign_count,
                    verified.transports,
                    verified.backup_eligible,
                    verified.backed_up,
                    now
                ],
            )?;
            accounts::delete_reset_links(tx, user_id)?;
            let amr = if verified.backup_eligible {
                Amr::PasswordAndSoftwareKey
            } else {
                Amr::PasswordAndHardwareKey
            };
            Ok(KeyAdding::Added { name, kind, amr })
        })
        .await
}

/// The signature is checked before the transaction, as a backup code is hashed before it, so the org's database
/// is not held while it runs. `None` when the answer is not for the live challenge (see
/// `live_challenge_answered`).
async fn prepare_key_answer(
    ctx: &Ctx,
    user_id: i64,
    credential_json: &str,
    binding: &Binding,
) -> Result<Option<Prepared>> {
    let (now, asked, json) = (ctx.now, binding.clone(), credential_json.to_string());
    let read = ctx
        .org
        .read(move |db| {
            let Some(challenge) = live_challenge_answered(db, user_id, &asked, &json, now)? else {
                return Ok(None);
            };
            let owner = key_account(db, challenge.user_id)?.user_handle;
            Ok(Some((challenge, owner, keys_of(db, user_id)?)))
        })
        .await?;
    let Some((challenge, user_handle, keys)) = read else {
        return Ok(None);
    };
    let options = parse_options(&challenge.request_json)?;
    let (origin, rp_id, slug) = (ctx.origin.clone(), ctx.rp_id().to_string(), ctx.org.slug().to_string());
    let json = credential_json.to_string();
    let verified = blocking(move || {
        if json.len() > MAX_ANSWER_LENGTH {
            return Ok(None);
        }
        let party = Party {
            origin: &origin,
            rp_id: &rp_id,
        };
        // A forged, mangled or foreign answer: settled as a failed attempt.
        Ok(verify_assertion(party, &json, &options, (&user_handle, &keys))
            .inspect_err(|reason| {
                tracing::info!(
                    "Security key answer refused for user {user_id} in org {slug}: {}",
                    logged(reason)
                )
            })
            .ok())
    })
    .await?;
    Ok(Some(Prepared::Key {
        binding: binding.clone(),
        challenge,
        verified,
    }))
}

rules! {
    /// WebAuthn's rule (§7.2 step 22): a key that keeps no counter answers zero every time; any other must
    /// count up. A counter that did not go up means a copy of the key may be answering.
    fn signature_counter(stored: i64, answered: i64) -> Result<(), ()> {
        counter_went_up_or_is_not_kept: (stored == 0 && answered == 0) || answered > stored => (),
    }
}

/// The transaction's part of a key answer: spends the challenge, whatever the verdict, and moves the counter.
/// The counter is compared with the count read in this transaction, not the one the verifier saw before it:
/// two answers racing on different sign-ins must not both pass with the same count.
fn spend_key_answer(
    tx: &Transaction<'_>,
    user_id: i64,
    (binding, challenge): (&Binding, &Challenge),
    verified: Option<VerifiedAssertion>,
    now: Ts,
) -> Result<Spend> {
    if !spend_challenge(tx, user_id, binding, challenge)? {
        return Ok(Spend::refused("key challenge already used"));
    }
    let Some(verified) = verified else {
        return Ok(Spend::refused("key refused"));
    };
    let found = keys_by_credential_id(tx, &verified.credential_id)?
        .into_iter()
        .find(|key| key.user_id == user_id);
    let Some(key) = found else {
        return Ok(Spend::refused("key no longer registered"));
    };
    if signature_counter(key.sign_count, verified.sign_count as i64).is_err() {
        return Ok(Spend::refused_as(
            SecurityEventType::SecurityKeyCounterWarning,
            &key.name,
        ));
    }
    exec(
        tx,
        "UPDATE mfa_webauthn_credentials SET sign_count = ?2, backup_state = ?3, last_used_at = ?4 WHERE id = ?1",
        params![key.id, verified.sign_count, verified.backed_up, now],
    )?;
    Ok(Spend::accepted(
        SecurityEventType::MfaSuccess,
        &format!("{} {}", key.kind.noun(), key.name),
        key.amr(),
    ))
}

/// How many people would have to add their keys again if the org moved from `rp_id` to `target`: those with a
/// key on the first and none on the second.
pub fn count_users_stranded_by(db: &Connection, rp_id: &str, target: &str) -> Result<i64> {
    value(
        db,
        "SELECT count(DISTINCT k.user_id) FROM mfa_webauthn_credentials k JOIN users u ON u.id = k.user_id
         WHERE k.rp_id = ?1 AND u.deleted_at IS NULL
           AND NOT EXISTS (SELECT 1 FROM mfa_webauthn_credentials o WHERE o.user_id = k.user_id AND o.rp_id = ?2)",
        [rp_id, target],
    )
}

/// The people `count_users_stranded_by` counts who have no authenticator app to fall back on.
pub fn count_users_stranded_without_app(db: &Connection, rp_id: &str, target: &str) -> Result<i64> {
    value(
        db,
        "SELECT count(DISTINCT k.user_id) FROM mfa_webauthn_credentials k JOIN users u ON u.id = k.user_id
         WHERE k.rp_id = ?1 AND u.deleted_at IS NULL
           AND NOT EXISTS (SELECT 1 FROM mfa_webauthn_credentials o WHERE o.user_id = k.user_id AND o.rp_id = ?2)
           AND NOT EXISTS (SELECT 1 FROM mfa_totp_devices d WHERE d.user_id = k.user_id AND d.confirmed_at IS NOT NULL)",
        [rp_id, target],
    )
}

// ---- 7. the first factor, and removing factors ------------------------------------------------------------------

/// A fresh set of backup codes, recorded on the trail: the only way to see codes again, since the stored
/// fingerprints cannot show them. The caller has checked the sign-in is recent, or just added the first factor.
pub async fn issue_backup_codes(ctx: &Ctx, user: &User, meta: &RequestMeta) -> Result<Vec<String>> {
    let codes = generate_backup_codes(ctx, user.id).await?;
    record(ctx, user, SecurityEventType::BackupCodesGenerated, None, meta).await?;
    Ok(codes)
}

/// The first factor of an account ends its other sessions (which is why adding it is not reachable on a
/// session alone), counts for this one — its `amr` becomes what a sign-in with that factor gives, since it
/// proved the factor behind a sign-in from minutes ago — and hands out backup codes, returned here once.
pub async fn welcome_first_factor(ctx: &Ctx, session: &Session, amr: Amr, meta: &RequestMeta) -> Result<Vec<String>> {
    sessions::terminate_others(&ctx.org, session.user.id, session.session_token_id).await?;
    let session_token_id = session.session_token_id;
    ctx.org
        .write(move |tx| sessions::record_first_factor(tx, session_token_id, amr))
        .await?;
    issue_backup_codes(ctx, &session.user, meta).await
}

/// Writes one entry of the security trail for something the user did to their own factors.
pub async fn record(
    ctx: &Ctx,
    user: &User,
    event_type: SecurityEventType,
    detail: Option<String>,
    meta: &RequestMeta,
) -> Result<()> {
    let (user_id, subject, meta, now) = (user.id, user.login.clone(), meta.clone(), ctx.now);
    ctx.org
        .write(move |tx| {
            let event = NewSecurityEvent {
                user_id,
                subject: &subject,
                event_type,
                detail: detail.as_deref(),
                meta: &meta,
            };
            accounts::record_security_event(tx, &event, now)
        })
        .await
}

/// One second factor named in a form, as `totp:12` or `key:7`: the remove form lists both kinds in one select,
/// and the id alone would not say which table it points into.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FactorRef {
    Authenticator(i64),
    Key(i64),
}

impl FactorRef {
    /// `[a-z]+:\d{1,18}` with a known prefix, else `None`.
    pub fn parse(value: &str) -> Option<FactorRef> {
        let (prefix, id) = value.split_once(':')?;
        let well_formed = (1..=18).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_digit());
        let id = id.parse().ok().filter(|_| well_formed)?;
        match prefix {
            "totp" => Some(FactorRef::Authenticator(id)),
            "key" => Some(FactorRef::Key(id)),
            _ => None,
        }
    }

    pub fn value(&self) -> String {
        match self {
            FactorRef::Authenticator(id) => format!("totp:{id}"),
            FactorRef::Key(id) => format!("key:{id}"),
        }
    }
}

/// Whether the profile must keep this factor: it is the last one of someone the organization requires one of.
/// An administrator's Remove and Reset still can take it.
pub fn is_last_required(db: &Connection, user_id: i64) -> Result<bool> {
    Ok(count_enrolled(db, user_id)? == 1 && requires(db, user_id)?)
}

/// Removes one of the user's own factors; false when it was already gone. A removed factor changes what proves
/// the account, so reset links end with it; with no factor left the backup codes go too (nothing left for them
/// to back up, and a set nobody can use is only a secret to lose); the account's other sessions end. The caller
/// has checked `is_last_required` and that the sign-in is recent: a factor is not taken away on a session
/// alone, as it is the credential the factor exists to back up.
pub async fn remove_own_factor(ctx: &Ctx, session: &Session, factor: FactorRef, meta: &RequestMeta) -> Result<bool> {
    let (user_id, subject, meta, now) = (session.user.id, session.user.login.clone(), meta.clone(), ctx.now);
    let removed =
        ctx.org
            .write(move |tx| {
                let removed = match factor {
                    FactorRef::Authenticator(id) => remove_any_authenticator_in(tx, user_id, id)?
                        .then_some((SecurityEventType::FactorRemoved, None)),
                    FactorRef::Key(id) => {
                        remove_key_in(tx, user_id, id)?.map(|key| (key.kind.removed_event(), Some(key.name)))
                    }
                };
                let Some((event_type, detail)) = removed else {
                    return Ok(false);
                };
                let event = NewSecurityEvent {
                    user_id,
                    subject: &subject,
                    event_type,
                    detail: detail.as_deref(),
                    meta: &meta,
                };
                accounts::record_security_event(tx, &event, now)?;
                if count_enrolled(tx, user_id)? == 0 {
                    delete_backup_codes_in(tx, user_id)?;
                }
                Ok(true)
            })
            .await?;
    if removed {
        sessions::terminate_others(&ctx.org, user_id, session.session_token_id).await?;
    }
    Ok(removed)
}

/// The profile's removal: confirmed or not, as the form may name a row whose enrolment was never finished.
fn remove_any_authenticator_in(tx: &Transaction<'_>, user_id: i64, device_id: i64) -> Result<bool> {
    let removed = exec(
        tx,
        "DELETE FROM mfa_totp_devices WHERE id = ?1 AND user_id = ?2",
        [device_id, user_id],
    )?;
    if removed == 1 {
        accounts::delete_reset_links(tx, user_id)?;
    }
    Ok(removed == 1)
}

/// A confirmed authenticator's name once removed in the caller's transaction; `None` when it was not there. Reset links
/// end with it. For the administrator's card.
pub fn remove_authenticator_in(tx: &Transaction<'_>, user_id: i64, device_id: i64) -> Result<Option<String>> {
    let Some(device) = confirmed_devices(tx, user_id)?
        .into_iter()
        .find(|device| device.id == device_id)
    else {
        return Ok(None);
    };
    Ok(remove_any_authenticator_in(tx, user_id, device_id)?.then_some(device.name))
}

/// The removed key in the caller's transaction; `None` when it was already gone. Reset links end with it.
pub fn remove_key_in(tx: &Transaction<'_>, user_id: i64, key_id: i64) -> Result<Option<SecurityKeySummary>> {
    let Some(key) = keys_of(tx, user_id)?.into_iter().find(|key| key.id == key_id) else {
        return Ok(None);
    };
    let removed = exec(
        tx,
        "DELETE FROM mfa_webauthn_credentials WHERE id = ?1 AND user_id = ?2",
        [key_id, user_id],
    )?;
    if removed != 1 {
        return Ok(None);
    }
    accounts::delete_reset_links(tx, user_id)?;
    Ok(Some(key.summary()))
}

/// What a two-step reset took away.
#[derive(Clone, Debug, PartialEq)]
pub struct Deleted {
    pub authenticators: i64,
    pub key_kinds: Vec<KeyKind>,
}

/// Every second factor of one account at once, in the caller's transaction: authenticators (unconfirmed ones
/// too), keys, open key ceremonies and backup codes. For an administrator's reset, a reset link that also
/// resets two-step sign-in, and account removal.
pub fn delete_all_in(tx: &Transaction<'_>, user_id: i64) -> Result<Deleted> {
    let authenticators = count_confirmed_authenticators(tx, user_id)?;
    exec(tx, "DELETE FROM mfa_totp_devices WHERE user_id = ?1", [user_id])?;
    let key_kinds = delete_all_keys_in(tx, user_id)?;
    delete_backup_codes_in(tx, user_id)?;
    Ok(Deleted {
        authenticators,
        key_kinds,
    })
}

/// Every key and every open ceremony; the distinct kinds of the keys removed.
fn delete_all_keys_in(tx: &Transaction<'_>, user_id: i64) -> Result<Vec<KeyKind>> {
    exec(tx, "DELETE FROM mfa_challenges WHERE user_id = ?1", [user_id])?;
    let kinds = all::<(String,)>(
        tx,
        "DELETE FROM mfa_webauthn_credentials WHERE user_id = ?1 RETURNING kind",
        [user_id],
    )?;
    Ok(KeyKind::ALL
        .into_iter()
        .filter(|kind| kinds.iter().any(|(name,)| name == kind.name()))
        .collect())
}

// ---- 8. the organization's policy: who must have a second factor, and by when ------------------------------------

/// Whom an organization requires to have a second factor, on top of the groups that require it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Requirement {
    /// "Nobody": no one must have a second factor, though whoever added one is asked for it; groups are ignored.
    Off,
    /// "Groups only", the default.
    Optional,
    /// Members of the built-in Owners and Administrators groups, and the groups.
    Admins,
    Everyone,
}

impl Requirement {
    pub const ALL: [Requirement; 4] = [
        Requirement::Off,
        Requirement::Optional,
        Requirement::Admins,
        Requirement::Everyone,
    ];

    pub fn name(&self) -> &'static str {
        match self {
            Requirement::Off => "OFF",
            Requirement::Optional => "OPTIONAL",
            Requirement::Admins => "ADMINS",
            Requirement::Everyone => "EVERYONE",
        }
    }

    pub fn from_name(name: &str) -> Option<Requirement> {
        Requirement::ALL.into_iter().find(|r| r.name() == name)
    }

    /// Nobody ignores the groups and Everyone already covers their members, so only the two levels between use
    /// them.
    pub fn uses_groups(&self) -> bool {
        matches!(self, Requirement::Optional | Requirement::Admins)
    }
}

/// How long a user may skip setting up a second factor once first asked; the admin page offers exactly these.
pub const GRACE_DAYS: [u32; 5] = [0, 3, 7, 14, 30];

/// Why `days` is not an offered grace; `None` when it is.
pub fn grace_problem(days: i64) -> Option<String> {
    if GRACE_DAYS.iter().any(|offered| *offered as i64 == days) {
        return None;
    }
    Some(format!(
        "Time to set up two-step sign-in must be 0, 3, 7, 14 or 30 days, got {days}."
    ))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TwoStepPolicy {
    pub requirement: Requirement,
    grace_days: u32,
}

impl TwoStepPolicy {
    /// In force while the org has no policy row.
    pub const DEFAULT: TwoStepPolicy = TwoStepPolicy {
        requirement: Requirement::Optional,
        grace_days: 7,
    };

    pub fn new(requirement: Requirement, grace_days: i64) -> Result<TwoStepPolicy> {
        if let Some(problem) = grace_problem(grace_days) {
            bail!(problem);
        }
        Ok(TwoStepPolicy {
            requirement,
            grace_days: grace_days as u32,
        })
    }

    pub fn grace_days(&self) -> u32 {
        self.grace_days
    }

    pub fn requires(&self, standing: Standing) -> bool {
        match self.requirement {
            Requirement::Off => false,
            Requirement::Optional => standing.in_requiring_group,
            Requirement::Admins => standing.admin || standing.in_requiring_group,
            Requirement::Everyone => true,
        }
    }

    /// For the security trail.
    pub fn describe(&self) -> String {
        format!(
            "required of: {}; days to set it up: {}",
            self.requirement.name(),
            self.grace_days
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Standing {
    pub admin: bool,
    pub in_requiring_group: bool,
}

/// One read of everything the policy needs about one user.
struct TwoStepFacts {
    policy: TwoStepPolicy,
    has_factor: bool,
    standing: Standing,
    deadline: Option<Ts>,
    skipped_at: Option<Ts>,
}

rules! {
    /// Whether a user owes a second factor under a policy.
    fn owes(has_factor: bool, policy: &TwoStepPolicy, standing: Standing) -> bool {
        has_no_factor_yet: !has_factor => return false,
        _ => policy.requires(standing),
    }
}

impl TwoStepFacts {
    fn owes_under(&self, policy: &TwoStepPolicy) -> bool {
        owes(self.has_factor, policy, self.standing)
    }

    fn deadline(&self, org: &Org, user_id: i64, now: Ts) -> Result<Ts> {
        match self.deadline {
            Some(deadline) => Ok(deadline),
            None => {
                let grace = Duration::from_secs(self.policy.grace_days as u64 * 86_400);
                org.write_blocking(|tx| start_deadline(tx, user_id, now.plus(grace)))
            }
        }
    }
}

/// As the gate counts: a confirmed authenticator or any key.
const HAS_FACTOR: &str =
    "(EXISTS(SELECT 1 FROM mfa_totp_devices t WHERE t.user_id = u.id AND t.confirmed_at IS NOT NULL)
     OR EXISTS(SELECT 1 FROM mfa_webauthn_credentials k WHERE k.user_id = u.id))";
/// As `accounts::has_admin_access`.
const IS_ADMIN: &str = "EXISTS(SELECT 1 FROM group_memberships m JOIN groups g ON g.id = m.group_id
     WHERE m.user_id = u.id AND g.builtin_kind IN ('OWNERS', 'ADMINS'))";
const IN_REQUIRING_GROUP: &str = "EXISTS(SELECT 1 FROM group_memberships m JOIN groups g ON g.id = m.group_id
     WHERE m.user_id = u.id AND g.require_two_step = 1)";

fn policy_of(row: Option<(String, i64)>) -> Result<TwoStepPolicy> {
    let Some((requirement, grace_days)) = row else {
        return Ok(TwoStepPolicy::DEFAULT);
    };
    let requirement = Requirement::from_name(&requirement)
        .ok_or_else(|| anyhow!("org_two_step_policy holds unknown requirement {requirement}"))?;
    TwoStepPolicy::new(requirement, grace_days)
}

/// Read on every signed-in page, so in one statement.
fn facts_of(db: &Connection, user_id: i64) -> Result<TwoStepFacts> {
    type Facts = (Option<String>, Option<i64>, bool, bool, bool, Option<Ts>, Option<Ts>);
    let sql = format!(
        "SELECT p.requirement, p.grace_days, {HAS_FACTOR}, {IS_ADMIN}, {IN_REQUIRING_GROUP},
                u.two_step_deadline, u.two_step_skipped_at
         FROM users u LEFT JOIN org_two_step_policy p ON p.id = 1 WHERE u.id = ?1"
    );
    let (requirement, grace_days, has_factor, admin, in_requiring_group, deadline, skipped_at) =
        one::<Facts>(db, &sql, [user_id])?.ok_or_else(|| anyhow!("No user {user_id} in this org"))?;
    Ok(TwoStepFacts {
        policy: policy_of(requirement.zip(grace_days))?,
        has_factor,
        standing: Standing {
            admin,
            in_requiring_group,
        },
        deadline,
        skipped_at,
    })
}

/// The saved policy, or the default until an admin first saves one.
pub fn load_policy(db: &Connection) -> Result<TwoStepPolicy> {
    policy_of(one(
        db,
        "SELECT requirement, grace_days FROM org_two_step_policy WHERE id = 1",
        [],
    )?)
}

/// Saves `policy` and forgets the deadlines of everyone it no longer covers. The caller has checked
/// `would_newly_bind` for the administrator saving it.
pub fn save_policy(tx: &Transaction<'_>, policy: &TwoStepPolicy, now: Ts) -> Result<()> {
    exec(
        tx,
        "INSERT INTO org_two_step_policy (id, requirement, grace_days, updated_at) VALUES (1, ?1, ?2, ?3)
         ON CONFLICT (id) DO UPDATE SET requirement = excluded.requirement, grace_days = excluded.grace_days,
            updated_at = excluded.updated_at",
        params![policy.requirement.name(), policy.grace_days, now],
    )?;
    release_uncovered(tx, policy.requirement)
}

/// Forgets the deadline and skip of everyone `requirement` and the groups no longer cover, so a requirement
/// that comes back later starts its grace afresh. Call it with the saved requirement after a group stopped
/// requiring a second factor or lost a member.
pub fn release_uncovered(tx: &Transaction<'_>, requirement: Requirement) -> Result<()> {
    let sql = format!(
        "UPDATE users AS u SET two_step_deadline = NULL, two_step_skipped_at = NULL
         WHERE u.two_step_deadline IS NOT NULL AND NOT (
            ?1 = 'EVERYONE' OR (?1 = 'ADMINS' AND {IS_ADMIN}) OR (?1 <> 'OFF' AND {IN_REQUIRING_GROUP}))"
    );
    exec(tx, &sql, [requirement.name()])?;
    Ok(())
}

/// Whether a signed-in user still owes a second factor before going anywhere else.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnrolmentDecision {
    /// The user has a factor, or the policy does not ask for one.
    Settled,
    /// The user must add a factor; until `deadline` they may skip it, and `skipped` says they did so in the
    /// current session.
    Owed { deadline: Ts, skipped: bool },
}

impl EnrolmentDecision {
    /// Whether the session must be sent to set up a second factor now.
    pub fn blocks(&self) -> bool {
        matches!(self, EnrolmentDecision::Owed { skipped: false, .. })
    }

    pub fn can_skip_at(&self, now: Ts) -> bool {
        matches!(self, EnrolmentDecision::Owed { deadline, .. } if now < *deadline)
    }
}

/// Whether `session` must set up a second factor before anything else. The first time the answer is yes, the
/// user's deadline is set from the policy's grace and stays while the requirement lasts; once that ends, it
/// goes. "Skip for now" lasts for the sessions already signed in, and only until the deadline.
pub async fn decide(org: &Arc<Org>, session: &Session, now: Ts) -> Result<EnrolmentDecision> {
    let (org, session) = (org.clone(), session.clone());
    policy_task(move || decide_blocking(&org, &session, now)).await
}

/// The policy's reads and writes as one task of the blocking pool, with the request's ray id.
async fn policy_task<T: Send + 'static>(work: impl FnOnce() -> Result<T> + Send + 'static) -> Result<T> {
    crate::tenancy::spawn_blocking(work)
        .await
        .context("two-step policy task panicked")?
}

/// [`decide`] for code already on a blocking thread, which must never wait for the pool it runs on.
pub fn decide_blocking(org: &Org, session: &Session, now: Ts) -> Result<EnrolmentDecision> {
    let user_id = session.user.id;
    let facts = org.read_blocking(|db| facts_of(db, user_id))?;
    let policy = facts.policy;
    if facts.owes_under(&policy) {
        let deadline = facts.deadline(org, user_id, now)?;
        let skipped = facts
            .skipped_at
            .is_some_and(|skipped_at| skipped_at >= session.authenticated_at)
            && now < deadline;
        return Ok(EnrolmentDecision::Owed { deadline, skipped });
    }
    if facts.deadline.is_some() && !policy.requires(facts.standing) {
        org.write_blocking(|tx| release_uncovered(tx, policy.requirement))?;
    }
    Ok(EnrolmentDecision::Settled)
}

/// Only the first time: the deadline never moves while the requirement lasts. Started from the same `now` it
/// is compared with, so a grace of none is due at once; two first requests racing each other agree on whichever
/// deadline was written first.
fn start_deadline(tx: &Transaction<'_>, user_id: i64, deadline: Ts) -> Result<Ts> {
    exec(
        tx,
        "UPDATE users SET two_step_deadline = ?2 WHERE id = ?1 AND two_step_deadline IS NULL",
        params![user_id, deadline],
    )?;
    value(tx, "SELECT two_step_deadline FROM users WHERE id = ?1", [user_id])
}

/// The enrolment gate of the middleware chain (Java EnrolmentGateInterceptor asks this): whether the
/// organization's policy sends this session to `/login/enrol` before any other page.
pub async fn enrolment_blocks(org: &Arc<Org>, session: &Session, now: Ts) -> Result<bool> {
    Ok(decide(org, session, now).await?.blocks())
}

/// [`enrolment_blocks`] for code already on a blocking thread.
pub fn enrolment_blocks_blocking(org: &Org, session: &Session, now: Ts) -> Result<bool> {
    Ok(decide_blocking(org, session, now)?.blocks())
}

/// For what runs without a session, such as an API grant: whether the user owes a second factor and the time to
/// set it up has run out. "Skip for now" belongs to sessions, so it does not count here.
pub async fn is_overdue(org: &Arc<Org>, user_id: i64, now: Ts) -> Result<bool> {
    let org = org.clone();
    policy_task(move || is_overdue_blocking(&org, user_id, now)).await
}

/// [`is_overdue`] for code already on a blocking thread.
pub fn is_overdue_blocking(org: &Org, user_id: i64, now: Ts) -> Result<bool> {
    let facts = org.read_blocking(|db| facts_of(db, user_id))?;
    if !facts.owes_under(&facts.policy) {
        return Ok(false);
    }
    let deadline = facts.deadline(org, user_id, now)?;
    Ok(now >= deadline)
}

/// The lockout guard: whether saving `policy` would newly require a second factor of `user_id`, who has none.
/// A change that binds them no more than the saved policy already does is let through.
pub fn would_newly_bind(db: &Connection, user_id: i64, policy: &TwoStepPolicy) -> Result<bool> {
    let facts = facts_of(db, user_id)?;
    Ok(!facts.owes_under(&facts.policy) && facts.owes_under(policy))
}

/// As `would_newly_bind`, for turning the requirement on in a group the user is in. Under a policy that ignores
/// groups it binds nobody yet; `would_newly_bind` stops the policy that would later use the group.
pub fn would_newly_bind_in_group(db: &Connection, user_id: i64, group_id: i64) -> Result<bool> {
    let facts = facts_of(db, user_id)?;
    let in_group = Standing {
        in_requiring_group: true,
        ..facts.standing
    };
    if facts.owes_under(&facts.policy) || !owes(facts.has_factor, &facts.policy, in_group) {
        return Ok(false);
    }
    value(
        db,
        "SELECT EXISTS(SELECT 1 FROM group_memberships WHERE group_id = ?1 AND user_id = ?2)",
        [group_id, user_id],
    )
}

/// Whether the saved policy requires the user to have a second factor, whether or not they have one.
pub fn requires(db: &Connection, user_id: i64) -> Result<bool> {
    let facts = facts_of(db, user_id)?;
    Ok(facts.policy.requires(facts.standing))
}

/// "Skip for now": recorded with the time, so only the sessions signed in before it pass.
pub fn skip(tx: &Transaction<'_>, user_id: i64, now: Ts) -> Result<()> {
    exec(
        tx,
        "UPDATE users SET two_step_skipped_at = ?2 WHERE id = ?1",
        params![user_id, now],
    )?;
    Ok(())
}

// ---- backup: the policy's section of an organization bundle (Java backup/IdentityTables.TWO_STEP_POLICY) ---------

/// At most one row; none means the default policy. The groups' flag travels with the groups, and each user's
/// own progress towards a second factor stays behind, like the factors themselves.
pub const BACKUP_TABLE: crate::backup::Table = crate::backup::Table::new(
    "twoStepPolicy",
    "TwoStepPolicy",
    "requirement graceDays:int updatedAt",
    "SELECT requirement, grace_days, updated_at FROM org_two_step_policy",
    "INSERT INTO org_two_step_policy (id, requirement, grace_days, updated_at)
     VALUES (1, :requirement, :graceDays, :updatedAt)",
);

#[cfg(test)]
#[path = "mfa_tests.rs"]
mod tests;

//! The signed-out account journeys: sign-up on the landing host with its proof of work, email verification,
//! "forgot your password", lost two-step sign-in, restoring paused mail, accepting an invitation and the
//! "account deleted" page. Java: web/auth/{Register,Verify,PasswordReset,TwoStepRecovery,RestoreEmail}Controller,
//! web/admin/AcceptInviteController, web/account/DeletedController, registration/**, org/registration/**.
//!
//! The handlers parse, call `recovery`, `mail` or the functions below, and render; the views are in
//! `journey_views`. `HOOK` functions mark where node.rs (regions, slug pool) and mfa.rs (second-factor
//! screens) plug in.

use std::sync::{Arc, LazyLock};
use std::time::Duration;

use anyhow::{Context, Result};
use askama::Template;
use aws_lc_rs::{hkdf, hmac};
use axum::extract::{Query, RawQuery, State};
use axum::http::header::{CACHE_CONTROL, HeaderMap, ORIGIN, SET_COOKIE};
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rusqlite::{Connection, params};
use serde::Deserialize;
use tokio::sync::Semaphore;

use super::journey_views::{
    AcceptInvite, AskAdmin, AskAdminReason, Deleted, PowChallenge, RecoverElsewhere, RecoverLost, RecoverSent,
    RecoverStart, Register, RegisterErrors, RegisterForm, Registered, ResetInvalid, ResetPassword, ResetRequest,
    ResetSent, Resume, ResumeDone, SignupAnswer, SignupSetup, SlugCheck, SlugStatus, VerifyCode, VerifyResult,
};
use super::page::{Page, filters};
use super::second_factor::{self, MethodLinks, MethodRequest, SecondFactorCard};
use super::{
    AppState, CookieSpec, Error, Form, OrgCtx, PENDING_FACTOR_COOKIE, SESSION_COOKIE, first_cookie, no_leak, redirect,
    render, sanitize_next,
};
use crate::agreements::Agreement;
use crate::config;
use crate::crypto;
use crate::domain::accounts::{self, RequestMeta, User};
use crate::domain::avatars::AvatarStyle;
use crate::mail::{self, MailResult, MailType};
use crate::recovery::{
    self, RecoverStep, ResetStep, SecondFactorOutcome, SecondFactorProof, TwoStepConfirmation, TwoStepRefusal,
    TwoStepRequest, TwoStepResetLink,
};
use crate::rules;
use crate::tenancy::{Org, Provisioning, Ts, exec, one, scalar, slugs};
use crate::web::App;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/register", get(register_form).post(register_submit))
        .route("/register/challenge", get(register_challenge))
        .route("/register/slug", get(slug_status))
        .route(SIGNUP_JSON_PATH, get(signup_setup).post(signup_submit))
        .route("/verify-email", get(verify_link).post(verify_code))
        .route("/login/reset", get(reset_form).post(reset_request))
        .route("/login/reset/confirm", get(reset_confirm))
        .route("/login/reset/code", post(reset_code))
        .route("/login/reset/password", post(reset_password))
        .route("/login/ask-admin", get(ask_admin))
        .route("/login/verify/lost", get(lost).post(send_recover_link))
        .route("/login/recover", get(recover_open))
        .route("/login/recover/begin", post(recover_begin))
        .route("/login/recover/confirm", post(recover_confirm))
        .route("/restore-email", get(restore_form).post(restore_submit))
        .route("/restore-email/success", get(restore_done))
        .route("/accept-invite", get(invite_form).post(invite_submit))
        .route("/deleted", get(deleted))
}

pub(super) fn with_cookies(mut response: Response, cookies: &[String]) -> Result<Response, Error> {
    for cookie in cookies {
        let value = cookie.parse().map_err(|e| anyhow::anyhow!("cookie header: {e}"))?;
        response.headers_mut().append(SET_COOKIE, value);
    }
    Ok(response)
}

fn no_store(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(CACHE_CONTROL, axum::http::HeaderValue::from_static("no-store"));
    response
}

// ---- shared input rules -------------------------------------------------------------------------------------------

const PASSWORD_MIN_LENGTH: usize = 8;
const PASSWORD_TOO_LONG: &str = "Password must be at most 72 bytes. Accented letters and symbols count as two or more.";

rules! {
    /// The rule a new password must meet wherever it is chosen (Java PasswordRules.problem).
    pub fn password_rules(password: &str, confirmation: &str) -> Result<(), String> {
        long_enough:  password.encode_utf16().count() >= PASSWORD_MIN_LENGTH
            => format!("Password must be at least {PASSWORD_MIN_LENGTH} characters."),
        fits_bcrypt:  crypto::fits_bcrypt(password) => PASSWORD_TOO_LONG.to_string(),
        confirmed:    password == confirmation      => "Passwords do not match.".to_string(),
    }
}

/// Trim, then lower case (Java Logins.normalize).
pub fn normalize_login(raw: &str) -> String {
    raw.trim().to_lowercase()
}

/// Why a normalized login is refused; None when it is valid (Java Logins.validationError).
pub fn login_problem(login: &str) -> Option<&'static str> {
    if login.is_empty() {
        return Some("Login name is required.");
    }
    let grammar = (3..=32).contains(&login.len())
        && login
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b));
    if grammar {
        return None;
    }
    Some("Login name must be 3-32 characters: lowercase letters, digits, dot, underscore, or hyphen.")
}

/// Bean Validation's `@Email`, loosely: empty passes (the field is optional), else `local@domain` without
/// white space. Ownership is proved by the verification mail, not here.
fn is_well_formed_email(email: &str) -> bool {
    if email.is_empty() {
        return true;
    }
    match email.rsplit_once('@') {
        Some((local, domain)) => {
            !local.is_empty()
                && !domain.is_empty()
                && !local.contains('@')
                && !email.chars().any(char::is_whitespace)
                && !domain.starts_with('.')
                && !domain.ends_with('.')
        }
        None => false,
    }
}

// ---- proof of work ------------------------------------------------------------------------------------------------

const POW_AUDIENCE: &str = "idp-register";
const POW_KEY_INFO: &str = "idp registration pow v1";
/// A minted token is about 300 characters; anything far longer is not ours and is not parsed.
const POW_TOKEN_MAX: usize = 2048;
const CHALLENGE_LENGTH: usize = 32;
/// Each verification fills the puzzle's memory; a handful at once bounds what a burst of posts costs.
static VERIFICATIONS: LazyLock<Semaphore> = LazyLock::new(|| Semaphore::new(4));
const VERIFICATION_WAIT: Duration = Duration::from_secs(10);

#[derive(Debug, PartialEq)]
enum PowRefusal {
    /// Missing, forged, expired, spent or wrong.
    Rejected(String),
    /// No verification slot freed up in time; the proof was neither accepted nor spent.
    Busy(String),
}

fn rejected(message: impl Into<String>) -> PowRefusal {
    PowRefusal::Rejected(message.into())
}

/// One puzzle instance: find a 32-byte answer whose Argon2id hash, salted with the 32 challenge bytes,
/// ends in `zero_bits` zero bits.
#[derive(Clone, Debug, PartialEq)]
struct Challenge {
    /// The 32 random bytes as unpadded base64url.
    id: String,
    memory_mib: u32,
    zero_bits: u32,
    expires_at: Ts,
}

impl Challenge {
    /// Enough of the id to find it in a log line, never the whole token.
    fn short_id(&self) -> &str {
        &self.id[..8]
    }
}

/// HS256 key for challenge tokens: HKDF-SHA256 over the node secret and the node's name, so it never equals
/// the CSRF key and a token only reads on the node that minted it, whose node DB alone records it spent.
/// What keys and shapes a challenge (Java `ChallengeTokens.derivedFrom(NodeSecret, node, properties)`).
struct PowSigner<'a> {
    secret: &'a str,
    node: &'a str,
    pow: &'a config::Pow,
}

impl PowSigner<'_> {
    fn of(app: &App) -> PowSigner<'_> {
        PowSigner {
            secret: &app.node_secret,
            node: app.nodes.node_name(),
            pow: &app.cfg.pow,
        }
    }
}

fn pow_key(signer: &PowSigner<'_>) -> hmac::Key {
    let (secret, node) = (signer.secret, signer.node);
    let info = format!("{POW_KEY_INFO} node={node}");
    let mut key = [0u8; 32];
    hkdf::Salt::new(hkdf::HKDF_SHA256, &[])
        .extract(secret.as_bytes())
        .expand(&[info.as_bytes()], hkdf::HKDF_SHA256)
        .and_then(|okm| okm.fill(&mut key))
        .expect("HKDF-SHA256 yields 32 bytes");
    hmac::Key::new(hmac::HMAC_SHA256, &key)
}

fn mint(signer: &PowSigner<'_>, now: Ts) -> Result<PowChallenge> {
    // JWT times are whole seconds; truncating keeps the minted and the read-back challenge equal.
    let expires_at = Ts::from_epoch_second(now.plus(signer.pow.ttl).epoch_second())?;
    let challenge = Challenge {
        id: URL_SAFE_NO_PAD.encode(crypto::random_bytes::<CHALLENGE_LENGTH>()),
        memory_mib: signer.pow.memory_mib,
        zero_bits: signer.pow.zero_bits,
        expires_at,
    };
    let claims = serde_json::json!({
        "aud": POW_AUDIENCE, "jti": challenge.id, "mem": challenge.memory_mib, "bits": challenge.zero_bits,
        "iat": now.epoch_second(), "exp": expires_at.epoch_second(),
    });
    let signed = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(r#"{"alg":"HS256"}"#),
        URL_SAFE_NO_PAD.encode(claims.to_string())
    );
    let signature = hmac::sign(&pow_key(signer), signed.as_bytes());
    let token = format!("{signed}.{}", URL_SAFE_NO_PAD.encode(signature));
    Ok(offered(token, &challenge, "", now))
}

/// Relative, not an instant: the browser adds it to its own clock, so a skewed clock cannot make a live
/// challenge look expired (or the reverse).
fn offered(token: String, challenge: &Challenge, answer: &str, now: Ts) -> PowChallenge {
    PowChallenge {
        token,
        challenge: challenge.id.clone(),
        memory_mib: challenge.memory_mib,
        zero_bits: challenge.zero_bits,
        expires_in_millis: challenge.expires_at.epoch_milli() - now.epoch_milli(),
        answer: answer.to_string(),
    }
}

fn json_part(part: &str, what: &str) -> Result<serde_json::Value, PowRefusal> {
    let bytes = URL_SAFE_NO_PAD
        .decode(part)
        .map_err(|e| rejected(format!("proof-of-work token {what} is malformed: {e}")))?;
    serde_json::from_slice(&bytes).map_err(|e| rejected(format!("proof-of-work token {what} is malformed: {e}")))
}

/// What the claims of a token we signed must say. Only reachable with our own signature, so a failure here
/// means a bug in `mint`, not an attack.
fn challenge_of(claims: &serde_json::Value) -> Option<Challenge> {
    let id = claims["jti"].as_str()?;
    let bytes = URL_SAFE_NO_PAD.decode(id).ok()?;
    let memory_mib = u32::try_from(claims["mem"].as_u64()?).ok()?;
    let zero_bits = u32::try_from(claims["bits"].as_u64()?).ok()?;
    let in_bounds = bytes.len() == CHALLENGE_LENGTH
        && config::Pow::MEMORY_MIB.contains(&memory_mib)
        && config::Pow::ZERO_BITS.contains(&zero_bits);
    in_bounds.then_some(())?;
    Some(Challenge {
        id: id.to_string(),
        memory_mib,
        zero_bits,
        expires_at: Ts::from_epoch_second(claims["exp"].as_i64()?).ok()?,
    })
}

fn has_audience(claims: &serde_json::Value) -> bool {
    match &claims["aud"] {
        serde_json::Value::String(audience) => audience == POW_AUDIENCE,
        serde_json::Value::Array(audiences) => audiences.iter().any(|a| a == POW_AUDIENCE),
        _ => false,
    }
}

/// The challenge `token` carries, if we signed it for registration and it is unexpired at `now`.
fn read_challenge(signer: &PowSigner<'_>, token: &str, now: Ts) -> Result<Challenge, PowRefusal> {
    if token.is_empty() {
        return Err(rejected("proof-of-work token is missing"));
    }
    if token.len() > POW_TOKEN_MAX {
        let length = token.len();
        return Err(rejected(format!(
            "proof-of-work token is {length} characters, over {POW_TOKEN_MAX}"
        )));
    }
    let parts: Vec<&str> = token.split('.').collect();
    let [header, payload, signature] = parts[..] else {
        return Err(rejected("proof-of-work token is malformed: not three parts"));
    };
    let algorithm = json_part(header, "header")?["alg"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    let signed = &token[..header.len() + 1 + payload.len()];
    let verifies = URL_SAFE_NO_PAD
        .decode(signature)
        .is_ok_and(|tag| hmac::verify(&pow_key(signer), signed.as_bytes(), &tag).is_ok());
    if algorithm != "HS256" || !verifies {
        return Err(rejected(format!(
            "proof-of-work token signature does not verify (alg {algorithm})"
        )));
    }
    let claims = json_part(payload, "claims")?;
    if !has_audience(&claims) {
        return Err(rejected(format!(
            "proof-of-work token is for audience {}, expected {POW_AUDIENCE}",
            claims["aud"]
        )));
    }
    let challenge = challenge_of(&claims).ok_or_else(|| rejected("proof-of-work token claims are unusable"))?;
    if !now.is_before(challenge.expires_at) {
        return Err(rejected(format!(
            "proof-of-work token expired at {} (challenge {})",
            challenge.expires_at.to_java_string(),
            challenge.short_id()
        )));
    }
    Ok(challenge)
}

fn is_well_formed_answer(answer: &str) -> bool {
    answer.len() == 64 && answer.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .filter_map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok())
        .collect()
}

/// The last full bytes must be zero, then the low bits of the byte before them.
fn ends_in_zero_bits(hash: &[u8], zero_bits: u32) -> bool {
    let (full_bytes, remaining) = ((zero_bits / 8) as usize, zero_bits % 8);
    if hash[hash.len() - full_bytes..].iter().any(|byte| *byte != 0) {
        return false;
    }
    remaining == 0 || hash[hash.len() - 1 - full_bytes] & ((1u8 << remaining) - 1) == 0
}

/// Argon2id v1.3, one pass, one lane, 32-byte hash: the same bytes the browser's hash-wasm computes.
fn is_solved_by(challenge: &Challenge, answer: &[u8]) -> Result<bool> {
    let salt = URL_SAFE_NO_PAD
        .decode(&challenge.id)
        .context("challenge id is not base64url")?;
    let params = argon2::Params::new(challenge.memory_mib * 1024, 1, 1, Some(32))
        .map_err(|e| anyhow::anyhow!("argon2 parameters for {} MiB refused: {e}", challenge.memory_mib))?;
    let mut hash = [0u8; 32];
    argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
        .hash_password_into(answer, &salt, &mut hash)
        .map_err(|e| anyhow::anyhow!("argon2 hash of a proof-of-work answer failed: {e}"))?;
    Ok(ends_in_zero_bits(&hash, challenge.zero_bits))
}

/// The submitted challenge again while its token still reads, so a re-rendered form need not re-solve; else
/// a new one.
fn resume_challenge(app: &App, form: &RegisterForm) -> Result<PowChallenge> {
    let now = app.now();
    match read_challenge(&PowSigner::of(app), &form.pow_token, now) {
        Ok(challenge) => {
            let answer = Some(form.pow_answer.as_str()).filter(|answer| is_well_formed_answer(answer));
            Ok(offered(
                form.pow_token.clone(),
                &challenge,
                answer.unwrap_or_default(),
                now,
            ))
        }
        Err(_) => mint(&PowSigner::of(app), now),
    }
}

async fn release_challenge(app: &App, challenge: &Challenge) -> Result<()> {
    let id = challenge.id.clone();
    app.tenancy
        .node()
        .write(move |tx| exec(tx, "DELETE FROM spent_challenge WHERE challenge = ?1", [id]))
        .await?;
    Ok(())
}

/// Spends the challenge in `token` if `answer_hex` solves it; `release_challenge` undoes this. It is
/// recorded spent before the answer is verified, so a replay is refused without an Argon2 run.
async fn claim_challenge(app: &App, token: &str, answer_hex: &str) -> Result<Result<Challenge, PowRefusal>> {
    let challenge = match read_challenge(&PowSigner::of(app), token, app.now()) {
        Ok(challenge) => challenge,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let short_id = challenge.short_id().to_string();
    if !is_well_formed_answer(answer_hex) {
        return Ok(Err(rejected(format!(
            "proof-of-work answer is not 64 lowercase hex characters (challenge {short_id})"
        ))));
    }
    let (id, expires_at) = (challenge.id.clone(), challenge.expires_at);
    let newly_spent = app
        .tenancy
        .node()
        .write(move |tx| {
            exec(
                tx,
                "INSERT OR IGNORE INTO spent_challenge (challenge, expires_at) VALUES (?1, ?2)",
                params![id, expires_at],
            )
        })
        .await?;
    if newly_spent != 1 {
        return Ok(Err(rejected(format!(
            "proof-of-work challenge {short_id} was already spent"
        ))));
    }
    let verdict = verify_answer(&challenge, unhex(answer_hex)).await;
    if !matches!(verdict, Ok(Ok(()))) {
        release_challenge(app, &challenge).await?;
    }
    Ok(verdict?.map(|()| challenge))
}

async fn verify_answer(challenge: &Challenge, answer: Vec<u8>) -> Result<Result<(), PowRefusal>> {
    let Ok(Ok(_slot)) = tokio::time::timeout(VERIFICATION_WAIT, VERIFICATIONS.acquire()).await else {
        return Ok(Err(PowRefusal::Busy(format!(
            "proof-of-work verification slots stayed busy for {VERIFICATION_WAIT:?}"
        ))));
    };
    let puzzle = challenge.clone();
    let solved = tokio::task::spawn_blocking(move || is_solved_by(&puzzle, &answer))
        .await
        .context("proof-of-work verification panicked")??;
    if solved {
        return Ok(Ok(()));
    }
    Ok(Err(rejected(format!(
        "proof-of-work answer does not solve challenge {}",
        challenge.short_id()
    ))))
}

/// Forgets spent challenges once their tokens have expired and could not be replayed anyway. Java ran this
/// hourly (`0 7 * * * *`); jobs.rs calls it.
pub async fn sweep_spent_challenges(app: &App) -> Result<usize> {
    let now = app.now();
    app.tenancy
        .node()
        .write(move |tx| exec(tx, "DELETE FROM spent_challenge WHERE expires_at < ?1", [now]))
        .await
}

// ---- sign-up ------------------------------------------------------------------------------------------------------

const SESSION_EXPIRED: &str = "Your session expired — please submit again.";
pub(crate) const BUSY: &str = "The service is busy, try again in a moment.";
const TERMS_NOT_ACCEPTED: &str =
    "Accept the Terms of Service and the Data Processing Agreement to create an organization.";
const TERMS_CHANGED: &str = "The Terms of Service changed while you were registering. Read them again and confirm.";
const NO_LETTERS: &str = "Use letters, digits and hyphens.";

pub use crate::node::{RegistrationOutcome, RegistrationRequest};

#[derive(Debug)]
enum RegistrationFailure {
    SlugTaken,
    UnknownRegion,
    /// The peer node could not be reached or answered with a server error.
    RegionUnavailable,
    /// The region did not answer and may have created the org; the slug stays reserved.
    Unconfirmed,
    Other(anyhow::Error),
}

/// (this node's region, every region, whether this node is the landing node), from the peers file as it is
/// now (Java NodeIdentitySource.current()). An unreadable peers file reads as "not the landing node".
fn node_identity(app: &App) -> (String, Vec<String>, bool) {
    match app.nodes.current() {
        Ok(identity) => (identity.region.clone(), identity.region_names(), identity.landing),
        Err(error) => {
            tracing::error!("peers file unusable, signup is closed: {error:#}");
            (
                app.cfg.node.region.clone(),
                crate::node::regions(&app.cfg.node)(),
                false,
            )
        }
    }
}

/// True when any region holds or is creating an org under the slug (Java GlobalSlugs.isTaken), or an org
/// file of that name is here already.
async fn is_slug_taken(app: &App, slug: &str) -> Result<bool> {
    Ok(app.tenancy.exists(slug) || crate::node::is_slug_taken(app, slug).await?)
}

/// Registers in the requested region (Java RegistrationService.register): node.rs reserves the slug, writes
/// its DNS record, provisions here or forwards to the region's node, and gives the slug back on failure.
async fn register_in_region(
    app: &App,
    region: &str,
    request: RegistrationRequest,
) -> Result<RegistrationOutcome, RegistrationFailure> {
    use crate::node::RegistrationError;
    crate::node::register_org_in_region(app, region, request)
        .await
        .map_err(|error| match error {
            RegistrationError::SlugTaken(_) => RegistrationFailure::SlugTaken,
            RegistrationError::UnknownRegion { .. } => RegistrationFailure::UnknownRegion,
            RegistrationError::RegionUnavailable(_) => RegistrationFailure::RegionUnavailable,
            RegistrationError::Unconfirmed { .. } => RegistrationFailure::Unconfirmed,
            other => RegistrationFailure::Other(other.into()),
        })
}

/// Creates the org on this node: its database, its owner, and its verification mail (Java LocalRegistration).
/// `web/internal` calls this for a registration a peer forwarded.
pub async fn register_locally(app: &App, request: RegistrationRequest) -> Result<RegistrationOutcome> {
    if signup_closed(app) {
        anyhow::bail!("Sign-up is closed: this server already has an organization");
    }
    let provisioned = app
        .tenancy
        .provision(
            Provisioning {
                organization_name: request.organization_name,
                slug: request.slug.clone(),
                login: request.login,
                email: request.email.clone(),
                hashed_password: request.hashed_password,
                agreements: request.agreements,
                avatar_style: Some(
                    request
                        .avatar_style
                        .as_deref()
                        .and_then(AvatarStyle::from_slug)
                        .unwrap_or(AvatarStyle::DEFAULT),
                ),
            },
            app.now(),
        )
        .await?;
    let slug = &request.slug;
    let org_url = app.tenancy.org_url(slug, "").await?;
    if let (Some(email), Some(token), Some(code)) =
        (&request.email, &provisioned.verify_token, &provisioned.verify_code)
    {
        let org = app
            .tenancy
            .org(slug)
            .await?
            .with_context(|| format!("org {slug} vanished after provisioning"))?;
        send_verification_mail(app, &org, (MailType::RegisterVerify, email), (token, code)).await?;
    }
    Ok(RegistrationOutcome {
        slug: slug.clone(),
        login: provisioned.login,
        login_url: app.tenancy.org_url(slug, "/login").await?,
        org_url,
        has_email: request.email.is_some(),
    })
}

/// A verification link and code: `RegisterVerify` for a new account, `ProfileEmailVerify` for a replaced address.
pub(super) async fn send_verification_mail(
    app: &App,
    org: &Arc<Org>,
    (mail_type, email): (MailType, &str),
    secrets: (&str, &str),
) -> Result<MailResult> {
    let base_url = app.tenancy.org_url(org.slug(), "").await?;
    let params = [
        ("baseUrl", base_url.as_str()),
        ("token", secrets.0),
        ("code", secrets.1),
    ];
    mail::send(app, org, mail_type, email, &params).await
}

/// Only the landing node signs anyone up, because only it holds the slug pool: a region host serves the same
/// routes, and a signup there would skip the pool and could hand out a slug another region owns.
fn require_signup_host(app: &App, org: &Option<OrgCtx>) -> Result<(), Error> {
    if org.is_none() && node_identity(app).2 && !signup_closed(app) {
        return Ok(());
    }
    Err(Error::not_found())
}

pub fn signup_closed(app: &App) -> bool {
    app.cfg.selfhost && app.tenancy.list_slugs().map(|slugs| !slugs.is_empty()).unwrap_or(true)
}

fn register_page(
    app: &App,
    page: Page,
    state: (RegisterForm, RegisterErrors, PowChallenge),
) -> Result<Response, Error> {
    let (own_region, regions, _) = node_identity(app);
    let (form, errors, pow) = state;
    render(&Register {
        page,
        form,
        pow,
        errors,
        regions,
        own_region,
        host_suffix: host_suffix(app),
    })
}

/// What follows the slug in an organization's address, e.g. `.sovrain.net`.
fn host_suffix(app: &App) -> String {
    format!(".{}", app.tenancy.urls().landing_host())
}

async fn register_form(
    State(app): State<AppState>,
    org: Option<OrgCtx>,
    RawQuery(query): RawQuery,
    page: Page,
) -> Result<Response, Error> {
    require_signup_host(&app, &org)?;
    if let Some(origin) = &app.cfg.signup_origin {
        let query = query.map(|query| format!("?{query}")).unwrap_or_default();
        return Ok(redirect(&format!("{origin}/register/{query}")));
    }
    let pow = mint(&PowSigner::of(&app), app.now())?;
    register_page(&app, page, (RegisterForm::default(), RegisterErrors::default(), pow))
}

/// A new challenge for a page whose challenge is about to expire.
async fn register_challenge(State(app): State<AppState>, org: Option<OrgCtx>) -> Result<Response, Error> {
    require_signup_host(&app, &org)?;
    Ok(no_store(Json(mint(&PowSigner::of(&app), app.now())?).into_response()))
}

/// The website's sign-up form reads and posts here.
pub const SIGNUP_JSON_PATH: &str = "/register/json";
const SIGNUP_CORS_PATHS: [&str; 3] = [SIGNUP_JSON_PATH, "/register/challenge", "/register/slug"];

/// Whether the request comes from a page of the website named by `IDP_SIGNUP_ORIGIN`.
pub(super) fn is_signup_origin(app: &App, headers: &HeaderMap) -> bool {
    let origin = headers.get(ORIGIN).and_then(|value| value.to_str().ok());
    origin.is_some_and(|origin| app.cfg.signup_origin.as_deref() == Some(origin))
}

/// The `Access-Control-Allow-Origin` of a sign-up response to the website, refusals included, so its form can
/// tell "too many attempts" from an outage.
pub(super) fn signup_cors(app: &App, path: &str, headers: &HeaderMap) -> Option<HeaderValue> {
    let allowed = SIGNUP_CORS_PATHS.contains(&path) && is_signup_origin(app, headers);
    let origin = app.cfg.signup_origin.as_deref().filter(|_| allowed)?;
    HeaderValue::from_str(origin).ok()
}

async fn signup_setup(State(app): State<AppState>, org: Option<OrgCtx>) -> Result<Response, Error> {
    require_signup_host(&app, &org)?;
    if app.cfg.signup_origin.is_none() {
        return Err(Error::not_found());
    }
    let (own_region, regions, _) = node_identity(&app);
    let setup = SignupSetup {
        regions,
        own_region,
        host_suffix: host_suffix(&app),
        pow: mint(&PowSigner::of(&app), app.now())?,
    };
    Ok(no_store(Json(setup).into_response()))
}

/// The website's sign-up: the same checks as the form here, answered as JSON. The chain has checked the origin.
async fn signup_submit(
    State(app): State<AppState>,
    org: Option<OrgCtx>,
    Form(form): Form<RegisterForm>,
) -> Result<Response, Error> {
    require_signup_host(&app, &org)?;
    let response = match submit_registration(&app, &form).await? {
        Submitted::Registered(outcome) => Json(SignupAnswer::Registered(outcome)).into_response(),
        Submitted::Refused(errors, pow) => {
            let errors = *errors;
            (StatusCode::UNPROCESSABLE_ENTITY, Json(SignupAnswer::Refused { errors, pow })).into_response()
        }
    };
    Ok(no_store(response))
}

#[derive(Deserialize)]
struct SlugQuery {
    #[serde(default)]
    slug: String,
}

/// The problem with a typed slug and its normalized form. Text with no letters or digits at all, e.g. `--`,
/// normalizes to nothing, which is not the same as an empty field.
fn slug_problem(app: &App, raw: &str, normalized: &str) -> Option<String> {
    if normalized.is_empty() && !super::page::is_blank(raw) {
        return Some(NO_LETTERS.to_string());
    }
    slugs::validation_error(normalized).or_else(|| {
        let reserved = node_identity(app).1.iter().any(|region| region == normalized);
        reserved.then(|| "Slug is reserved.".to_string())
    })
}

/// A short name for why a normalized slug is refused: nothing left, the length and the reserved words are
/// all that can still fail after normalizing.
fn slug_problem_label(normalized: &str) -> &'static str {
    match normalized.chars().count() {
        0 => "Invalid",
        length if length < slugs::MIN_LENGTH => "Too short",
        length if length > slugs::MAX_LENGTH => "Too long",
        _ => "Reserved",
    }
}

/// The status line under the URL field for what the user typed so far, e.g. `Available`.
async fn slug_status(
    State(app): State<AppState>,
    org: Option<OrgCtx>,
    Query(query): Query<SlugQuery>,
) -> Result<Response, Error> {
    require_signup_host(&app, &org)?;
    let normalized = slugs::normalize(&query.slug);
    let check = if super::page::is_blank(&query.slug) {
        SlugCheck::none()
    } else if let Some(problem) = slug_problem(&app, &query.slug, &normalized) {
        SlugCheck::invalid(slug_problem_label(&normalized), &problem)
    } else if is_slug_taken(&app, &normalized).await? {
        SlugCheck::taken(&normalized)
    } else {
        SlugCheck::available(&normalized)
    };
    Ok(no_store(render(&SlugStatus { check })?))
}

/// Every field problem of a posted sign-up, the first per field as the page shows it: Bean Validation's
/// messages first, then the controller's own checks.
fn validate_registration(app: &App, form: &RegisterForm, slug: &str) -> RegisterErrors {
    let blank = |value: &str| super::page::is_blank(value).then(|| "must not be blank".to_string());
    let password_size = (form.password.encode_utf16().count() < PASSWORD_MIN_LENGTH)
        .then(|| "size must be between 8 and 2147483647".to_string());
    let too_long = (!crypto::fits_bcrypt(&form.password)).then(|| PASSWORD_TOO_LONG.to_string());
    let mismatch = (form.password != form.confirm_password).then(|| "Passwords do not match.".to_string());
    RegisterErrors {
        global: None,
        organization_name: blank(&form.organization_name),
        login: blank(&form.login).or_else(|| login_problem(&normalize_login(&form.login)).map(String::from)),
        slug: blank(&form.slug).or_else(|| slug_problem(app, &form.slug, slug)),
        email: (!is_well_formed_email(&form.email)).then(|| "must be a well-formed email address".to_string()),
        password: blank(&form.password).or(password_size).or(too_long),
        confirm_password: blank(&form.confirm_password).or(mismatch),
        region: None,
        terms: (app.agreements.is_some() && form.accept_terms != "on").then(|| TERMS_NOT_ACCEPTED.to_string()),
    }
}

async fn accepted_agreements(app: &App, form: &RegisterForm) -> Result<Vec<Agreement>, RegisterErrors> {
    let Some(current) = &app.agreements else {
        return Ok(Vec::new());
    };
    let matching = current
        .fetch_matching(|agreement| form.posted_version(&agreement.document) == agreement.version.to_string())
        .await
        .map_err(|error| {
            tracing::warn!("Registration deferred, the current terms are unknown: {error:#}");
            global_error(BUSY)
        })?;
    if let Some(fetched) = matching {
        return Ok(fetched);
    }
    Err(RegisterErrors {
        terms: Some(TERMS_CHANGED.into()),
        ..RegisterErrors::default()
    })
}

fn registration_errors(failure: &RegistrationFailure, region: &str, slug: &str) -> RegisterErrors {
    let mut errors = RegisterErrors::default();
    match failure {
        RegistrationFailure::SlugTaken => errors.slug = Some("This URL is already taken.".into()),
        RegistrationFailure::UnknownRegion => errors.region = Some("Pick a region from the list.".into()),
        RegistrationFailure::RegionUnavailable => {
            errors.region = Some(format!(
                "The {region} region is unavailable right now, try again in a few minutes."
            ))
        }
        RegistrationFailure::Unconfirmed => {
            errors.slug = Some(format!(
                "The {region} region did not confirm the registration, so the organization may have been created. Try signing in at {slug} before registering again."
            ))
        }
        RegistrationFailure::Other(_) => {}
    }
    errors
}

/// How a posted sign-up ended, before it is shown as a page or as JSON.
enum Submitted {
    Registered(RegistrationOutcome),
    /// The messages and the challenge for the next try.
    Refused(Box<RegisterErrors>, PowChallenge),
}

fn refused(errors: RegisterErrors, pow: PowChallenge) -> Submitted {
    Submitted::Refused(Box::new(errors), pow)
}

fn global_error(message: &str) -> RegisterErrors {
    RegisterErrors {
        global: Some(message.into()),
        ..RegisterErrors::default()
    }
}

async fn submit_registration(app: &App, form: &RegisterForm) -> Result<Submitted, Error> {
    let slug = slugs::normalize(&form.slug);
    let errors = validate_registration(app, form, &slug);
    if !errors.is_empty() {
        return Ok(refused(errors, resume_challenge(app, form)?));
    }
    let agreements = match accepted_agreements(app, form).await {
        Ok(agreements) => agreements,
        Err(errors) => return Ok(refused(errors, resume_challenge(app, form)?)),
    };
    // Claimed before the password is hashed, so a post without a valid proof of work costs no hashing;
    // everything after the claim gives the challenge back when it fails.
    let claimed = match claim_challenge(app, &form.pow_token, &form.pow_answer).await? {
        Ok(claimed) => claimed,
        Err(PowRefusal::Rejected(reason)) => {
            tracing::info!("Registration refused: {reason}");
            let pow = mint(&PowSigner::of(app), app.now())?;
            return Ok(refused(global_error(SESSION_EXPIRED), pow));
        }
        Err(PowRefusal::Busy(reason)) => {
            tracing::warn!("Registration deferred: {reason}");
            return Ok(refused(global_error(BUSY), resume_challenge(app, form)?));
        }
    };
    let region = form.selected_region(&node_identity(app).0).to_string();
    match register(app, &region, (form, &slug, agreements)).await {
        Ok(outcome) => Ok(Submitted::Registered(outcome)),
        Err(failure) => {
            release_challenge(app, &claimed).await?;
            if let RegistrationFailure::Other(error) = failure {
                return Err(error.into());
            }
            let errors = registration_errors(&failure, &region, &slug);
            Ok(refused(errors, resume_challenge(app, form)?))
        }
    }
}

async fn register_submit(
    State(app): State<AppState>,
    org: Option<OrgCtx>,
    page: Page,
    Form(form): Form<RegisterForm>,
) -> Result<Response, Error> {
    require_signup_host(&app, &org)?;
    match submit_registration(&app, &form).await? {
        Submitted::Registered(outcome) => render(&Registered {
            page,
            login_name: outcome.login,
            login_url: outcome.login_url,
            org_url: outcome.org_url,
            has_email: outcome.has_email,
        }),
        Submitted::Refused(errors, pow) => register_page(&app, page, (form, *errors, pow)),
    }
}

async fn register(
    app: &App,
    region: &str,
    posted: (&RegisterForm, &str, Vec<Agreement>),
) -> Result<RegistrationOutcome, RegistrationFailure> {
    let (form, slug, agreements) = posted;
    let (password, cost) = (form.password.clone(), app.cfg.bcrypt_cost);
    let hashed_password = tokio::task::spawn_blocking(move || crypto::hash_password(&password, cost))
        .await
        .context("password hashing panicked")
        .and_then(|hashed| hashed)
        .map_err(RegistrationFailure::Other)?;
    let request = RegistrationRequest {
        organization_name: form.organization_name.clone(),
        slug: slug.to_string(),
        login: normalize_login(&form.login),
        email: form.has_email().then(|| form.email.clone()),
        hashed_password,
        agreements,
        avatar_style: AvatarStyle::from_slug(&form.avatar_style)
            .filter(|style| *style != AvatarStyle::DEFAULT)
            .map(|style| style.slug().to_string()),
    };
    register_in_region(app, region, request).await
}

// ---- email verification -------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Verification {
    Verified,
    AlreadyVerified,
    EmailTaken,
    Invalid,
}

impl Verification {
    fn state(self) -> &'static str {
        match self {
            Verification::Verified => "verified",
            Verification::AlreadyVerified => "already_verified",
            Verification::EmailTaken => "email_taken",
            Verification::Invalid => "invalid",
        }
    }
}

/// What a verification token or code needs besides the account's own state.
struct VerifyAttempt<'a> {
    /// The token row is there and younger than seven days.
    token_live: bool,
    user: Option<&'a User>,
    /// The account's address is still the one the token was mailed to.
    sent_to_this_address: bool,
    /// Another account already verified this address.
    taken_by_other: bool,
}

rules! {
    fn verification(a: &VerifyAttempt<'_>) -> Verification {
        token_live:      a.token_live                                        => return Verification::Invalid,
        account_exists:  a.user.is_some_and(|user| user.deleted_at.is_none()) => return Verification::Invalid,
        has_email:       a.user.is_some_and(|user| user.email.is_some())     => return Verification::Invalid,
        sent_to_this_address: a.sent_to_this_address                        => return Verification::Invalid,
        not_yet_verified: a.user.is_some_and(|user| user.email_verified_at.is_none())
                                                                             => return Verification::AlreadyVerified,
        address_free:    !a.taken_by_other                                   => return Verification::EmailTaken,
        _ => Verification::Verified,
    }
}

fn verified_owner(db: &Connection, canonical: &str) -> Result<Option<i64>> {
    scalar(
        db,
        "SELECT id FROM users WHERE email_canonical = ?1 AND email_verified_at IS NOT NULL AND deleted_at IS NULL",
        [canonical],
    )
}

/// Verifies the address a token or code was mailed to, and no other: the account's address may have been
/// replaced since. A token that verifies is spent, so opening its link again says "invalid".
fn verify_email(db: &Connection, context: &str, hash: [u8; 32], now: Ts) -> Result<Verification> {
    let row: Option<(i64, Option<String>, Ts)> = one(
        db,
        "SELECT user_id, sent_to, inserted_at FROM user_tokens WHERE token = ?1 AND context = ?2",
        params![hash, context],
    )?;
    let live = row.filter(|(_, _, inserted_at)| !inserted_at.plus(accounts::EMAIL_VERIFY_TTL).is_before(now));
    let user = match &live {
        Some((user_id, _, _)) => accounts::find_user(db, *user_id)?,
        None => None,
    };
    let sent_to = live
        .as_ref()
        .and_then(|(_, sent_to, _)| sent_to.as_deref())
        .map(str::to_lowercase);
    let canonical = user
        .as_ref()
        .and_then(|user| user.email.as_ref())
        .map(|(canonical, _)| canonical.clone());
    let taken_by_other = match (&canonical, &user) {
        (Some(canonical), Some(user)) => verified_owner(db, canonical)?.is_some_and(|owner| owner != user.id),
        _ => false,
    };
    let attempt = VerifyAttempt {
        token_live: live.is_some(),
        user: user.as_ref(),
        sent_to_this_address: canonical.is_some() && sent_to == canonical,
        taken_by_other,
    };
    let verdict = verification(&attempt);
    let (Verification::Verified, Some(user), Some(canonical)) = (verdict, user, canonical) else {
        return Ok(verdict);
    };
    // Spending is the verdict: of two redemptions of one token only one verifies.
    let spent = exec(
        db,
        "DELETE FROM user_tokens WHERE token = ?1 AND context = ?2",
        params![hash, context],
    )?;
    if spent != 1 {
        return Ok(Verification::Invalid);
    }
    exec(
        db,
        "UPDATE users SET email_verified_at = ?2, updated_at = ?2
         WHERE id = ?1 AND email_verified_at IS NULL AND deleted_at IS NULL",
        params![user.id, now],
    )?;
    // The same address pending on other accounts can no longer be verified there.
    exec(
        db,
        "UPDATE users SET email_canonical = NULL, email_original = NULL, updated_at = ?3
         WHERE email_canonical = ?1 AND email_verified_at IS NULL AND id != ?2",
        params![canonical, user.id, now],
    )?;
    Ok(Verification::Verified)
}

#[derive(Deserialize)]
struct VerifyQuery {
    token: Option<String>,
    result: Option<String>,
}

async fn verify_link(
    State(app): State<AppState>,
    org: OrgCtx,
    page: Page,
    Query(query): Query<VerifyQuery>,
) -> Result<Response, Error> {
    if let Some(token) = query.token.filter(|token| !super::page::is_blank(token)) {
        let (hash, now) = (crypto::token_hash(&token), app.now());
        let verdict = org.write(move |tx| verify_email(tx, "EMAIL_VERIFY", hash, now)).await?;
        return render(&VerifyResult {
            page,
            result_state: verdict.state().to_string(),
        });
    }
    let shown = ["verified", "already_verified", "email_taken", "invalid"];
    if let Some(result_state) = query.result.filter(|result| shown.contains(&result.as_str())) {
        return render(&VerifyResult { page, result_state });
    }
    render(&VerifyCode {
        page,
        code: String::new(),
        code_error: None,
    })
}

#[derive(Deserialize)]
struct CodeForm {
    code: Option<String>,
}

async fn verify_code(
    State(app): State<AppState>,
    org: OrgCtx,
    page: Page,
    Form(form): Form<CodeForm>,
) -> Result<Response, Error> {
    let code = form.code.unwrap_or_default();
    let normalized = crypto::normalize_typed_code(&code);
    let verdict = if normalized.chars().count() == crypto::TYPED_CODE_LENGTH {
        let (hash, now) = (crypto::token_hash(&normalized), app.now());
        org.write(move |tx| verify_email(tx, "EMAIL_VERIFY_CODE", hash, now))
            .await?
    } else {
        Verification::Invalid
    };
    if verdict == Verification::Invalid {
        return render(&VerifyCode {
            page,
            code,
            code_error: Some("Invalid or expired code.".into()),
        });
    }
    render(&VerifyResult {
        page,
        result_state: verdict.state().to_string(),
    })
}

// ---- forgot your password -----------------------------------------------------------------------------------------

const MAX_IDENTIFIER_LENGTH: usize = 254;
/// Where an administrator's two-step link lands: the security page, saying what happened.
const ADMIN_RESET_LANDING: &str = "/profile/security?notice=admin-reset";

fn ask_admin_page(org: &OrgCtx, page: Page, reason: AskAdminReason) -> Result<Response, Error> {
    render(&AskAdmin {
        page,
        reason,
        org: org.slug().to_string(),
    })
}

async fn reset_form(org: OrgCtx, page: Page) -> Result<Response, Error> {
    if org.read(recovery::load_policy).await?.password_reset {
        return render(&ResetRequest {
            page,
            identifier_error: None,
        });
    }
    ask_admin_page(&org, page, AskAdminReason::PasswordResetOff)
}

#[derive(Deserialize)]
struct IdentifierForm {
    identifier: Option<String>,
}

/// The same answer for every identifier and every policy: the lookup runs in the background.
async fn reset_request(
    State(app): State<AppState>,
    org: OrgCtx,
    page: Page,
    meta: RequestMeta,
    Form(form): Form<IdentifierForm>,
) -> Result<Response, Error> {
    let identifier = form.identifier.unwrap_or_default();
    if super::page::is_blank(&identifier) || identifier.encode_utf16().count() > MAX_IDENTIFIER_LENGTH {
        return render(&ResetRequest {
            page,
            identifier_error: Some("Enter your email or login name.".into()),
        });
    }
    // Read before the hand-off: once the background work may be writing, a read here could wait on the org's
    // database for longer when a mail goes out, and that wait would be the timing leak.
    let minutes = org.read(recovery::load_policy).await?.reset_link_minutes;
    recovery::request_reset_in_background(&app, org.slug(), identifier, meta);
    render(&ResetSent { page, minutes })
}

#[derive(Deserialize)]
struct ResetLinkQuery {
    token: Option<String>,
    method: Option<String>,
}

async fn reset_confirm(
    State(app): State<AppState>,
    org: OrgCtx,
    page: Page,
    Query(query): Query<ResetLinkQuery>,
) -> Result<Response, Error> {
    let step = recovery::open_reset_link(&app, &org, query.token.as_deref().unwrap_or_default()).await?;
    let screen = CodeScreen {
        method: query.method,
        ..CodeScreen::default()
    };
    reset_step_page(&app, &org, page, (step, screen)).await.map(no_leak)
}

#[derive(Deserialize)]
struct ResetCodeForm {
    token: Option<String>,
    code: Option<String>,
    credential: Option<String>,
    method: Option<String>,
}

/// An empty bucket ends the link, as it ends a pending sign-in on the second step. A dead link is answered
/// before any bucket is made, so random tokens cannot fill the registry.
async fn reset_code(
    State(app): State<AppState>,
    org: OrgCtx,
    page: Page,
    meta: RequestMeta,
    Form(form): Form<ResetCodeForm>,
) -> Result<Response, Error> {
    let link = form.token.unwrap_or_default();
    if recovery::open_reset_link(&app, &org, &link).await? == ResetStep::Invalid {
        return render(&ResetInvalid { page }).map(no_leak);
    }
    let bucket = format!("reset:{}", crypto::hex(&crypto::token_hash(&link)));
    if !app.limits.try_consume("mfa-pending", &bucket) {
        recovery::discard_reset_link(&org, &link).await?;
        return render(&ResetInvalid { page }).map(no_leak);
    }
    let proof = SecondFactorProof::of(form.code, form.credential);
    let step = recovery::submit_reset_code(&app, &org, &link, (&proof, &meta)).await?;
    let screen = CodeScreen {
        method: form.method,
        proof: Some(proof),
        ..CodeScreen::default()
    };
    reset_step_page(&app, &org, page, (step, screen)).await.map(no_leak)
}

#[derive(Deserialize)]
struct NewPasswordForm {
    token: Option<String>,
    new_password: Option<String>,
    confirm_password: Option<String>,
}

async fn reset_password(
    State(app): State<AppState>,
    org: OrgCtx,
    page: Page,
    meta: RequestMeta,
    Form(form): Form<NewPasswordForm>,
) -> Result<Response, Error> {
    let link = form.token.unwrap_or_default();
    let password = form.new_password.unwrap_or_default();
    let problem = password_rules(&password, form.confirm_password.as_deref().unwrap_or_default()).err();
    let step = match problem {
        Some(_) => recovery::reset_password_step(&app, &org, &link).await?,
        None => recovery::write_new_password(&app, &org, &link, (&password, &meta)).await?,
    };
    let screen = CodeScreen {
        password_error: problem,
        ..CodeScreen::default()
    };
    reset_step_page(&app, &org, page, (step, screen)).await.map(no_leak)
}

/// What a reset screen shows besides its step.
#[derive(Default)]
struct CodeScreen {
    /// The `method` parameter: which second-factor method the code step should show.
    method: Option<String>,
    /// What was just refused, so the screen can tell a wrong code from a refused key.
    proof: Option<SecondFactorProof>,
    password_error: Option<String>,
}

async fn reset_step_page(
    app: &AppState,
    org: &OrgCtx,
    page: Page,
    shown: (ResetStep, CodeScreen),
) -> Result<Response, Error> {
    let (step, screen) = shown;
    let (token, user_id, refusal) = match step {
        ResetStep::EnterCode { token, user_id } => (token, user_id, None),
        ResetStep::CodeRefused {
            token,
            outcome,
            user_id,
        } => (token, user_id, screen.proof.map(|proof| (outcome, proof))),
        ResetStep::Invalid => return render(&ResetInvalid { page }),
        ResetStep::ChoosePassword { token, login } => {
            return render(&ResetPassword {
                page,
                token,
                login,
                password_error: screen.password_error,
            });
        }
        ResetStep::Saved => return Ok(redirect("/login?reason=password-reset")),
        // Two-step sign-in is gone, so the fresh session goes straight to setting it up again.
        ResetStep::SignedIn { session } => {
            let cookie = SESSION_COOKIE.set(&session, accounts::SESSION_TTL.as_secs(), app);
            return with_cookies(redirect(ADMIN_RESET_LANDING), &[cookie]);
        }
    };
    reset_code_page(
        app,
        org,
        page,
        CodeStep {
            token,
            user_id,
            method: screen.method,
            refusal,
        },
    )
    .await
}

#[derive(Deserialize)]
struct ReasonQuery {
    reason: Option<String>,
}

async fn ask_admin(org: OrgCtx, page: Page, Query(query): Query<ReasonQuery>) -> Result<Response, Error> {
    match query.reason.as_deref().and_then(AskAdminReason::find) {
        Some(reason) => ask_admin_page(&org, page, reason),
        None => Ok(redirect("/login")),
    }
}

// ---- lost two-step sign-in ----------------------------------------------------------------------------------------

/// The browser's half of a two-step reset link. `SameSite=Lax`, because the link is opened from a mail
/// client, a cross-site top-level GET that a Strict cookie would not ride along with.
const RECOVER_COOKIE: CookieSpec = CookieSpec {
    name: "idp_recover",
    path: "/login/recover",
    same_site: "Lax",
};

/// `Jane.Doe@Acme.com` becomes `J•••@Acme.com`: enough to recognise, not to learn.
fn masked_email(original: &str) -> String {
    let first: String = original.chars().take(1).collect();
    let domain = original.rfind('@').map_or("", |at| &original[at..]);
    format!("{first}•••{domain}")
}

#[derive(Deserialize)]
struct NextParam {
    next: Option<String>,
}

/// No pending sign-in is a fresh start, a stale one timed out.
fn abandon(app: &App, pending: Option<&str>) -> Result<Response, Error> {
    let target = if pending.is_some() {
        "/login?reason=timeout"
    } else {
        "/login"
    };
    with_cookies(redirect(target), &[PENDING_FACTOR_COOKIE.cleared(app)])
}

async fn pending_user(app: &App, org: &OrgCtx, pending: Option<&str>) -> Result<Option<User>> {
    let Some(pending) = pending.map(String::from) else {
        return Ok(None);
    };
    let now = app.now();
    org.read(move |db| recovery::resolve_pending_second_factor(db, &pending, now))
        .await
}

fn ask_admin_reason(refusal: TwoStepRefusal) -> AskAdminReason {
    match refusal {
        TwoStepRefusal::TurnedOff => AskAdminReason::TwoStepResetOff,
        TwoStepRefusal::NoVerifiedEmail => AskAdminReason::TwoStepNoEmail,
        TwoStepRefusal::LostBoth => AskAdminReason::TwoStepUnproven,
    }
}

fn lost_page(page: Page, user: &User, shown: (Option<String>, Option<&str>)) -> Result<Response, Error> {
    let original = user
        .email
        .as_ref()
        .map(|(_, original)| original.as_str())
        .unwrap_or_default();
    render(&RecoverLost {
        page,
        masked_email: masked_email(original),
        mail_error: shown.1.map(String::from),
        next: shown.0,
    })
}

/// Reached from the code step, so `idp_mfa` (Path=/login) arrives and names the user.
async fn lost(
    State(app): State<AppState>,
    org: OrgCtx,
    page: Page,
    headers: HeaderMap,
    Query(query): Query<NextParam>,
) -> Result<Response, Error> {
    let pending = PENDING_FACTOR_COOKIE.read_single(&headers);
    let Some(user) = pending_user(&app, &org, pending.as_deref()).await? else {
        return abandon(&app, pending.as_deref()).map(no_leak);
    };
    if let Some(refusal) = recovery::two_step_refusal(&org, &user).await? {
        return ask_admin_page(&org, page, ask_admin_reason(refusal)).map(no_leak);
    }
    lost_page(page, &user, (sanitize_next(query.next.as_deref()), None)).map(no_leak)
}

async fn send_recover_link(
    State(app): State<AppState>,
    org: OrgCtx,
    page: Page,
    meta: RequestMeta,
    headers: HeaderMap,
    Form(form): Form<NextParam>,
) -> Result<Response, Error> {
    let pending = PENDING_FACTOR_COOKIE.read_single(&headers);
    let Some(user) = pending_user(&app, &org, pending.as_deref()).await? else {
        return abandon(&app, pending.as_deref()).map(no_leak);
    };
    let request = (pending.as_deref().unwrap_or_default(), &meta);
    let response = match recovery::request_two_step_reset(&app, &org, &user, request).await? {
        TwoStepRequest::Refused(refusal) => ask_admin_page(&org, page, ask_admin_reason(refusal)),
        // Nothing changed: the pending sign-in is still live, so "Back to the code" keeps working.
        TwoStepRequest::MailPaused => {
            let busy = "The server is busy right now. Try again in a minute.";
            lost_page(page, &user, (sanitize_next(form.next.as_deref()), Some(busy)))
        }
        TwoStepRequest::Expired => abandon(&app, pending.as_deref()),
        TwoStepRequest::Issued { browser_key, minutes } => {
            // The cookie lives exactly as long as the link it completes.
            let cookies = [
                PENDING_FACTOR_COOKIE.cleared(&app),
                RECOVER_COOKIE.set(&browser_key, u64::from(minutes) * 60, &app),
            ];
            with_cookies(render(&RecoverSent { page, minutes })?, &cookies)
        }
    };
    response.map(no_leak)
}

#[derive(Deserialize)]
struct RecoverForm {
    token: Option<String>,
    #[serde(default)]
    device_id: Option<String>,
    name: Option<String>,
    code: Option<String>,
}

fn link_of(token: Option<&str>, headers: &HeaderMap) -> TwoStepResetLink {
    TwoStepResetLink {
        token: token.unwrap_or_default().to_string(),
        browser_key: RECOVER_COOKIE.read_single(headers).unwrap_or_default(),
    }
}

async fn recover_open(
    State(app): State<AppState>,
    org: OrgCtx,
    page: Page,
    headers: HeaderMap,
    Query(query): Query<ResetLinkQuery>,
) -> Result<Response, Error> {
    let link = link_of(query.token.as_deref(), &headers);
    let step = recovery::open_two_step_link(&app, &org, &link).await?;
    recover_step_page(&app, &org, page, (step, link.token))
        .await
        .map(no_leak)
}

async fn recover_begin(
    State(app): State<AppState>,
    org: OrgCtx,
    page: Page,
    headers: HeaderMap,
    Form(form): Form<RecoverForm>,
) -> Result<Response, Error> {
    let link = link_of(form.token.as_deref(), &headers);
    let step = recovery::begin_two_step_reset(&app, &org, &link).await?;
    recover_step_page(&app, &org, page, (step, link.token))
        .await
        .map(no_leak)
}

async fn recover_confirm(
    State(app): State<AppState>,
    org: OrgCtx,
    page: Page,
    meta: RequestMeta,
    headers: HeaderMap,
    Form(form): Form<RecoverForm>,
) -> Result<Response, Error> {
    let link = link_of(form.token.as_deref(), &headers);
    let device_id = match form.device_id.as_deref() {
        None => 0,
        Some(raw) => raw.parse().map_err(|_| Error::status(StatusCode::BAD_REQUEST))?,
    };
    let confirmation = TwoStepConfirmation {
        link: &link,
        device_id,
        name: form.name.as_deref(),
        code: form.code.as_deref().unwrap_or_default(),
        meta: &meta,
    };
    let step = recovery::confirm_two_step_reset(&app, &org, &confirmation).await?;
    recover_step_page(&app, &org, page, (step, link.token))
        .await
        .map(no_leak)
}

async fn recover_step_page(
    app: &AppState,
    org: &OrgCtx,
    page: Page,
    shown: (RecoverStep, String),
) -> Result<Response, Error> {
    let (step, token) = shown;
    match step {
        RecoverStep::Invalid => render(&RecoverElsewhere { page }),
        RecoverStep::Ready | RecoverStep::CodeRefused => render(&RecoverStart {
            page,
            token,
            code_error: matches!(step, RecoverStep::CodeRefused)
                .then(|| "That code is not right. Start again to scan a new one.".to_string()),
        }),
        RecoverStep::Enrol { login, enrolment } => {
            // Java EnrolmentView.of: the QR code of the `otpauth://` URI for this login and secret.
            let ctx = second_factor::mfa_ctx(app, org).await?;
            let qr_svg = second_factor::authenticator_qr_svg(&ctx, &login, &enrolment.base32_secret).await?;
            render(&RecoverEnrolment {
                page,
                token,
                device_id: enrolment.device_id,
                qr_svg,
                grouped_secret: grouped(&enrolment.base32_secret),
            })
        }
        // Ends as first enrolment does: the new backup codes, shown once, now on a session of its own.
        RecoverStep::Done {
            user,
            session_token,
            backup_codes,
        } => {
            let cookies = [
                RECOVER_COOKIE.cleared(app),
                SESSION_COOKIE.set(&session_token, accounts::SESSION_TTL.as_secs(), app),
            ];
            with_cookies(backup_codes_page(page, &user, &backup_codes)?, &cookies)
        }
        RecoverStep::SignInAgain => {
            with_cookies(redirect("/login?reason=two-step-reset"), &[RECOVER_COOKIE.cleared(app)])
        }
    }
}

/// `ABCDEFGH` as `ABCD EFGH`: the secret in groups of four, as authenticator apps show it.
fn grouped(base32_secret: &str) -> String {
    let chars: Vec<char> = base32_secret.chars().collect();
    chars
        .chunks(4)
        .map(|group| group.iter().collect::<String>())
        .collect::<Vec<_>>()
        .join(" ")
}

#[derive(Template)]
#[template(path = "auth/recover-enrolment.html")]
struct RecoverEnrolment {
    page: Page,
    token: String,
    device_id: i64,
    qr_svg: String,
    grouped_secret: String,
}

// ---- restoring paused mail ----------------------------------------------------------------------------------------

/// Carries the restored address across the redirect to the confirmation page, as Spring's flash attribute
/// did through the servlet session.
const RESTORED_COOKIE: CookieSpec = CookieSpec {
    name: "idp_restored",
    path: "/restore-email",
    same_site: "Strict",
};
const RESTORED_MAX_AGE: u64 = 60;

async fn restore_form(_org: OrgCtx, page: Page) -> Result<Response, Error> {
    render(&Resume {
        page,
        code: String::new(),
        global_error: None,
        code_error: None,
    })
}

async fn restore_submit(
    State(app): State<AppState>,
    org: OrgCtx,
    page: Page,
    Form(form): Form<CodeForm>,
) -> Result<Response, Error> {
    let code = form.code.unwrap_or_default();
    let code_error = if super::page::is_blank(&code) {
        Some("must not be blank")
    } else if code.encode_utf16().count() > 32 {
        Some("size must be between 0 and 32")
    } else {
        None
    };
    if let Some(code_error) = code_error {
        return render(&Resume {
            page,
            code,
            global_error: None,
            code_error: Some(code_error.into()),
        });
    }
    let Some(recipient) = mail::resume(&app, &org, &code).await? else {
        let global_error = Some("Invalid or expired code.".to_string());
        return render(&Resume {
            page,
            code,
            global_error,
            code_error: None,
        });
    };
    let flash = URL_SAFE_NO_PAD.encode(recipient);
    with_cookies(
        redirect("/restore-email/success"),
        &[RESTORED_COOKIE.set(&flash, RESTORED_MAX_AGE, &app)],
    )
}

async fn restore_done(State(app): State<AppState>, page: Page, headers: HeaderMap) -> Result<Response, Error> {
    let recipient = first_cookie(&headers, RESTORED_COOKIE.name)
        .and_then(|flash| URL_SAFE_NO_PAD.decode(flash).ok())
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .unwrap_or_default();
    with_cookies(
        render(&ResumeDone { page, recipient })?,
        &[RESTORED_COOKIE.cleared(&app)],
    )
}

// ---- accepting an invitation --------------------------------------------------------------------------------------

#[derive(Deserialize)]
struct InviteForm {
    token: String,
    password: Option<String>,
    confirm: Option<String>,
    email: Option<String>,
}

#[derive(Deserialize)]
struct InviteQuery {
    token: String,
}

/// As long as the invitation mail says.
pub(crate) const INVITE_TTL: Duration = Duration::from_secs(7 * 86_400);

/// The account a live invitation is for. An invitation older than seven days is none, and a mailed one
/// reaches only the address it went to: accepting it marks that address verified, so an address replaced
/// since (by an administrator or by SCIM) must not ride on it.
fn invited_user(db: &Connection, token: &str, now: Ts) -> Result<Option<User>> {
    let row: Option<(i64, Option<String>, Ts)> = one(
        db,
        "SELECT user_id, sent_to, inserted_at FROM user_tokens WHERE token = ?1 AND context = 'INVITE'",
        [crypto::token_hash(token)],
    )?;
    let Some((user_id, sent_to, _)) = row.filter(|(_, _, issued_at)| !issued_at.plus(INVITE_TTL).is_before(now)) else {
        return Ok(None);
    };
    let sent_to = sent_to.map(|address| address.to_lowercase());
    let user = accounts::find_user(db, user_id)?;
    Ok(user.filter(|user| sent_to.as_ref() == user.email.as_ref().map(|(canonical, _)| canonical)))
}

/// An account invited by login name has no address yet; the form then offers to add one.
async fn invite_needs_email(org: &OrgCtx, token: &str, now: Ts) -> Result<bool> {
    let token = token.to_string();
    let invited = org.read(move |db| invited_user(db, &token, now)).await?;
    Ok(invited.is_some_and(|user| user.email.is_none()))
}

/// The token travels in the address, so the page is neither cached nor named in a referrer.
async fn invite_form(
    State(app): State<AppState>,
    org: OrgCtx,
    page: Page,
    Query(query): Query<InviteQuery>,
) -> Result<Response, Error> {
    let collect_email = invite_needs_email(&org, &query.token, app.now()).await?;
    let view = AcceptInvite {
        page,
        token: query.token,
        error: None,
        collect_email,
    };
    render(&view).map(no_leak)
}

/// A verification to mail after an invitation was accepted with a new address: (address, link token, code).
type PendingVerification = (String, String, String);

/// Sets the password and spends the invitation. An invitation to an address proved the inbox, so that
/// address becomes verified; an address typed on the form gets the same verification token and code as
/// self-registration, or it would stay unverifiable.
fn accept_invitation(
    db: &rusqlite::Transaction<'_>,
    accepted: (&str, &str, Option<&str>),
    now: Ts,
) -> Result<Option<Option<PendingVerification>>> {
    let (token, hashed, email) = accepted;
    let Some(user) = invited_user(db, token, now)? else {
        return Ok(None);
    };
    let verified = if user.email.is_some() {
        ", email_verified_at = ?3"
    } else {
        ""
    };
    exec(
        db,
        &format!(
            "UPDATE users SET hashed_password = ?2{verified}, updated_at = ?3 WHERE id = ?1 AND deleted_at IS NULL"
        ),
        params![user.id, hashed, now],
    )?;
    let mut pending = None;
    if let (None, Some(email)) = (&user.email, email.map(str::trim).filter(|email| !email.is_empty())) {
        exec(
            db,
            "UPDATE users SET email_canonical = ?2, email_original = ?3, updated_at = ?4
             WHERE id = ?1 AND deleted_at IS NULL",
            params![user.id, email.to_lowercase(), email, now],
        )?;
        let link = accounts::issue_token(db, user.id, "EMAIL_VERIFY", Some(email), now)?;
        let code = crypto::typed_code(crypto::TYPED_CODE_LENGTH);
        exec(
            db,
            "INSERT INTO user_tokens (user_id, token, context, sent_to, inserted_at) VALUES (?1, ?2, 'EMAIL_VERIFY_CODE', ?3, ?4)",
            params![user.id, crypto::token_hash(&code), email, now],
        )?;
        pending = Some((email.to_string(), link, code));
    }
    exec(
        db,
        "DELETE FROM user_tokens WHERE token = ?1 AND context = 'INVITE'",
        [crypto::token_hash(token)],
    )?;
    Ok(Some(pending))
}

async fn invite_submit(
    State(app): State<AppState>,
    org: OrgCtx,
    page: Page,
    Form(form): Form<InviteForm>,
) -> Result<Response, Error> {
    let collect_email = invite_needs_email(&org, &form.token, app.now()).await?;
    let refused = |page: Page, token: String, message: String| {
        let view = AcceptInvite {
            page,
            token,
            error: Some(message),
            collect_email,
        };
        render(&view).map(|response| no_leak((StatusCode::BAD_REQUEST, response).into_response()))
    };
    let password = form.password.unwrap_or_default();
    if let Err(problem) = password_rules(&password, form.confirm.as_deref().unwrap_or_default()) {
        return refused(page, form.token, problem);
    }
    // Only where the form asks for an address: an invitation to an address ignores the field, as in Java.
    let typed = form.email.as_deref().map(str::trim).unwrap_or_default();
    let email_problem = (collect_email && !typed.is_empty())
        .then(|| accounts::email_validation_error(typed))
        .flatten();
    if let Some(problem) = email_problem {
        return refused(page, form.token, problem.into());
    }
    let (lookup, now) = (form.token.clone(), app.now());
    let invited = org.read(move |db| invited_user(db, &lookup, now)).await?;
    let accepted = match invited {
        None => None,
        Some(_) => {
            // Hashed before the transaction, and only for a live invitation.
            let cost = app.cfg.bcrypt_cost;
            let hashed = tokio::task::spawn_blocking(move || crypto::hash_password(&password, cost))
                .await
                .context("password hashing panicked")??;
            let (token, email, now) = (form.token.clone(), form.email.clone(), app.now());
            org.write(move |tx| accept_invitation(tx, (&token, &hashed, email.as_deref()), now))
                .await?
        }
    };
    let Some(pending) = accepted else {
        return refused(
            page,
            form.token,
            "This invitation link is invalid or has expired.".into(),
        );
    };
    if let Some((email, link, code)) = pending {
        send_verification_mail(&app, &org, (MailType::RegisterVerify, &email), (&link, &code)).await?;
    }
    Ok(redirect("/login"))
}

/// On an organization's host a member left it; on the landing host the whole organization went with the account.
/// The page is public, so it names the organization by the slug its address already shows.
async fn deleted(page: Page, org: Option<OrgCtx>) -> Result<Response, Error> {
    let left = org.map(|org| org.slug().to_string());
    render(&Deleted { page, left })
}

// ---- hooks into mfa.rs --------------------------------------------------------------------------------------------
//
// The reset link's code step and the last two screens of the lost two-step journey show second-factor UI that
// mfa.rs owns (Java SecondFactorScreens, EnrolmentView, profile/backup-codes).

struct CodeStep {
    token: String,
    user_id: i64,
    method: Option<String>,
    /// What the last post was refused for.
    refusal: Option<(SecondFactorOutcome, SecondFactorProof)>,
}

#[derive(Template)]
#[template(path = "auth/reset-code.html")]
struct ResetCode {
    page: Page,
    instruction: String,
    card: String,
}

impl ResetCode {
    fn both_lost_href(&self) -> String {
        AskAdminReason::BothLost.href()
    }
}

/// Java SecondFactorController.messageFor.
fn refusal_message(outcome: SecondFactorOutcome, proof: &SecondFactorProof) -> &'static str {
    match (outcome, proof) {
        (SecondFactorOutcome::Expired, _) => "That took too long. Try again.",
        (SecondFactorOutcome::Rejected, SecondFactorProof::KeyAnswer { .. }) => {
            "That passkey or security key was not accepted."
        }
        (SecondFactorOutcome::Blocked, _) => "Too many attempts. Wait a while before trying again.",
        _ => "That code is not right.",
    }
}

/// The code step of a reset link: the account's second-factor card, bound to the link.
async fn reset_code_page(app: &AppState, org: &OrgCtx, page: Page, step: CodeStep) -> Result<Response, Error> {
    let ctx = second_factor::mfa_ctx(app, org).await?;
    let binding = crate::mfa::Binding::password_reset(&step.token);
    let request = MethodRequest::parse(step.method.as_deref());
    let screen = second_factor::screen_for(&ctx, step.user_id, &binding, request).await?;
    let message = |wanted: bool| {
        step.refusal
            .as_ref()
            .filter(|(_, proof)| matches!(proof, SecondFactorProof::KeyAnswer { .. }) == wanted)
            .map(|(outcome, proof)| refusal_message(*outcome, proof).to_string())
    };
    let instruction = screen.instruction();
    let card = SecondFactorCard {
        screen,
        links: MethodLinks::Get {
            prefix: format!(
                "/login/reset/confirm?token={}&method=",
                super::encode_query_param(&step.token)
            ),
        },
        action: "/login/reset/code".to_string(),
        hidden: vec![("csrf".into(), page.csrf_token.clone()), ("token".into(), step.token)],
        code_error: message(false),
        key_error: message(true),
    };
    let card = card.render().context("rendering the second-factor card")?;
    render(&ResetCode {
        page,
        instruction,
        card,
    })
}

/// The page that shows fresh backup codes once. The request arrived without a session, so the profile layout
/// gets the user from here.
fn backup_codes_page(mut page: Page, user: &User, codes: &[String]) -> Result<Response, Error> {
    page.current_user = Some(super::current_user(user));
    second_factor::backup_codes_page(page, codes, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> config::Config {
        let vars = [
            ("HOME", "/tmp"),
            ("IDP_CSRF_SECRET", "node-secret"),
            ("IDP_REGISTRATION_POW_ZERO_BITS", "1"),
            ("IDP_REGISTRATION_POW_MEMORY_MIB", "8"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
        config::Config::from_vars(&vars).unwrap()
    }

    fn signer(cfg: &config::Config) -> PowSigner<'_> {
        PowSigner {
            secret: cfg.csrf_secret.as_deref().unwrap(),
            node: &cfg.node.name,
            pow: &cfg.pow,
        }
    }

    fn at(seconds: i64) -> Ts {
        Ts::from_epoch_second(seconds).unwrap()
    }

    #[test]
    fn should_read_back_the_challenge_it_minted() {
        // given
        let cfg = cfg();
        // when
        let minted = mint(&signer(&cfg), at(1_000)).unwrap();
        let read = read_challenge(&signer(&cfg), &minted.token, at(1_001)).unwrap();
        // then
        assert_eq!(
            (read.id.as_str(), read.memory_mib, read.zero_bits),
            (minted.challenge.as_str(), 8, 1)
        );
        assert_eq!(read.expires_at, at(1_000 + 20 * 60));
        assert_eq!(minted.expires_in_millis, 20 * 60 * 1000);
        assert_eq!(URL_SAFE_NO_PAD.decode(&read.id).unwrap().len(), 32);
    }

    #[test]
    fn should_refuse_expired_forged_foreign_and_oversized_tokens() {
        // given
        let cfg = cfg();
        let minted = mint(&signer(&cfg), at(1_000)).unwrap().token;
        let mut other_node = cfg.clone();
        other_node.node.name = "eu-1".into();
        let tampered = format!("{}x", minted);
        let unsigned = {
            let payload = minted.split('.').nth(1).unwrap();
            format!("{}.{payload}.", URL_SAFE_NO_PAD.encode(r#"{"alg":"none"}"#))
        };
        let cases = [
            (
                read_challenge(&signer(&cfg), &minted, at(1_000 + 20 * 60)),
                "expired at",
            ),
            (
                read_challenge(&signer(&other_node), &minted, at(1_001)),
                "does not verify",
            ),
            (read_challenge(&signer(&cfg), &tampered, at(1_001)), "does not verify"),
            (
                read_challenge(&signer(&cfg), &unsigned, at(1_001)),
                "does not verify (alg none)",
            ),
            (read_challenge(&signer(&cfg), "", at(1_001)), "is missing"),
            (read_challenge(&signer(&cfg), "a.b", at(1_001)), "not three parts"),
            (
                read_challenge(&signer(&cfg), &"a".repeat(2049), at(1_001)),
                "2049 characters",
            ),
        ];
        for (verdict, expected) in cases {
            // when
            let Err(PowRefusal::Rejected(message)) = verdict else {
                panic!("expected a rejection mentioning {expected}");
            };
            // then
            assert!(message.contains(expected), "{message}");
        }
    }

    #[test]
    fn should_refuse_a_token_signed_by_us_for_another_audience() {
        // given
        let cfg = cfg();
        let claims = serde_json::json!({"aud": "other", "jti": "x", "mem": 8, "bits": 1, "exp": 5_000});
        let signed = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(r#"{"alg":"HS256"}"#),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        let token = format!(
            "{signed}.{}",
            URL_SAFE_NO_PAD.encode(hmac::sign(&pow_key(&signer(&cfg)), signed.as_bytes()))
        );
        // when
        let verdict = read_challenge(&signer(&cfg), &token, at(1_000));
        // then
        assert!(matches!(verdict, Err(PowRefusal::Rejected(message)) if message.contains("audience")));
    }

    #[test]
    fn should_check_trailing_zero_bits_as_the_browser_worker_does() {
        // given
        let hash = |last_two: [u8; 2]| [[0xffu8; 30].as_slice(), last_two.as_slice()].concat();
        // when / then
        assert!(ends_in_zero_bits(&hash([0xff, 0x00]), 8));
        assert!(!ends_in_zero_bits(&hash([0xff, 0x01]), 8));
        assert!(ends_in_zero_bits(&hash([0xf0, 0x00]), 12));
        assert!(!ends_in_zero_bits(&hash([0xf8, 0x00]), 12));
        assert!(ends_in_zero_bits(&hash([0xff, 0xfe]), 1));
        assert!(!ends_in_zero_bits(&hash([0xff, 0xff]), 1));
        assert!(ends_in_zero_bits(&[0u8; 32], 32));
    }

    #[test]
    fn should_compute_the_argon2id_hash_of_the_reference_solver() {
        // given: an answer tools/pow-solve.js (hash-wasm, as the browser) found for this challenge at 8 MiB, 8 bits
        let challenge = Challenge {
            id: POW_VECTOR_CHALLENGE.into(),
            memory_mib: 8,
            zero_bits: 8,
            expires_at: at(0),
        };
        // when
        let solved = is_solved_by(&challenge, &unhex(POW_VECTOR_ANSWER)).unwrap();
        let wrong = is_solved_by(&challenge, &[7u8; 32]).unwrap();
        // then
        assert!(solved);
        assert!(!wrong);
    }

    const POW_VECTOR_CHALLENGE: &str = "INaxuUR5lZcWRiUas3Y4M5bnGwgYp480PcE32bQWWzc";
    const POW_VECTOR_ANSWER: &str = "044c072d5c1c83c0ae5a9031041c7a0c2c181800592308bbf917cc7745bee50d";

    #[test]
    fn should_accept_only_64_lowercase_hex_characters_as_an_answer() {
        // given
        let good = "0123456789abcdef".repeat(4);
        // when / then
        assert!(is_well_formed_answer(&good));
        assert!(!is_well_formed_answer(&good.to_uppercase()));
        assert!(!is_well_formed_answer(&good[1..]));
        assert!(!is_well_formed_answer(""));
    }

    #[test]
    fn should_apply_the_password_rules_in_javas_order() {
        // given
        let long = "é".repeat(37);
        // when / then
        assert_eq!(
            password_rules("short", "short").unwrap_err(),
            "Password must be at least 8 characters."
        );
        assert_eq!(password_rules(&long, "x").unwrap_err(), PASSWORD_TOO_LONG);
        assert_eq!(
            password_rules("long-enough", "different").unwrap_err(),
            "Passwords do not match."
        );
        assert_eq!(password_rules("long-enough", "long-enough"), Ok(()));
        assert_eq!(password_rules::RULES, ["long_enough", "fits_bcrypt", "confirmed"]);
    }

    #[test]
    fn should_validate_logins_as_java_does() {
        // given
        let cases = [
            ("", false),
            ("ab", false),
            ("abc", true),
            ("a.b_c-9", true),
            ("Abc", false),
            ("a b", false),
        ];
        for (login, valid) in cases {
            // when
            let problem = login_problem(login);
            // then
            assert_eq!(problem.is_none(), valid, "{login}");
        }
        assert_eq!(normalize_login("  Jane.Doe "), "jane.doe");
        assert_eq!(login_problem(""), Some("Login name is required."));
    }

    #[test]
    fn should_mask_an_address_and_group_a_secret() {
        // given / when / then
        assert_eq!(masked_email("Jane.Doe@Acme.com"), "J•••@Acme.com");
        assert_eq!(grouped("ABCDEFGHIJ"), "ABCD EFGH IJ");
        assert_eq!(slug_problem_label(""), "Invalid");
        assert_eq!(slug_problem_label("a"), "Too short");
        assert_eq!(slug_problem_label(&"a".repeat(64)), "Too long");
        assert_eq!(slug_problem_label("admin"), "Reserved");
    }

    #[test]
    fn should_order_the_verification_checks_as_java_does() {
        // given
        let verified_at = at(10);
        let user = User {
            id: 1,
            login: "ada".into(),
            email: Some(("ada@acme.test".into(), "ada@acme.test".into())),
            hashed_password: None,
            email_verified_at: None,
            invited_at: None,
            suspended_at: None,
            deleted_at: None,
            timezone: "UTC".into(),
            locale: "en".into(),
            inserted_at: verified_at,
            updated_at: verified_at,
        };
        let verified = User {
            email_verified_at: Some(verified_at),
            ..user.clone()
        };
        let deleted = User {
            deleted_at: Some(verified_at),
            ..user.clone()
        };
        let no_email = User {
            email: None,
            ..user.clone()
        };
        let attempt = |token_live, user, taken_by_other| VerifyAttempt {
            token_live,
            user,
            sent_to_this_address: true,
            taken_by_other,
        };
        let sent_elsewhere = VerifyAttempt {
            sent_to_this_address: false,
            ..attempt(true, Some(&verified), false)
        };
        // when
        let verdicts = [
            verification(&attempt(true, Some(&user), false)),
            verification(&attempt(false, Some(&user), false)),
            verification(&attempt(true, None, false)),
            verification(&attempt(true, Some(&deleted), false)),
            verification(&attempt(true, Some(&no_email), false)),
            verification(&attempt(true, Some(&verified), true)),
            verification(&attempt(true, Some(&user), true)),
            verification(&sent_elsewhere),
        ];
        // then
        use Verification::*;
        assert_eq!(
            verdicts,
            [
                Verified,
                Invalid,
                Invalid,
                Invalid,
                Invalid,
                AlreadyVerified,
                EmailTaken,
                Invalid
            ]
        );
    }

    #[test]
    fn should_accept_loose_email_shapes_only() {
        // given
        let cases = [
            ("", true),
            ("a@b", true),
            ("jane@acme.test", true),
            ("jane", false),
            ("@acme.test", false),
            ("jane@", false),
            ("ja ne@acme.test", false),
            ("a@b@c", false),
        ];
        for (email, valid) in cases {
            // when / then
            assert_eq!(is_well_formed_email(email), valid, "{email}");
        }
    }
}

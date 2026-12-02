//! OIDC OP: authorize, token, device, logout, keys, JWT/JWK, and the bearer authentication of the admin API.
//! Single-file core: every decision of the protocol and all SQL of its tables live here; `web/oidc.rs` and
//! `web/api.rs` only parse requests, call this file and render. Java: oidc/**, api/**. Dynamic client
//! registration is the one part with a file of its own, `oidc/registration.rs`.
//!
//! Reading order: errors, JOSE (JWT/JWK), signing keys, scopes and clients, redirect URIs, PKCE, claims,
//! authorize, consent, token endpoint, session registry and logout, userinfo, device flow and API grants,
//! API authentication, discovery, hooks (delegation, URL guard, application data).
//!
//! Every function here is synchronous and runs on a blocking thread through [`Provider::run`]; each Java
//! transaction is one `read`/`write` call, in Java's order.

use std::collections::{BTreeSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use aws_lc_rs::encoding::{AsDer, Pkcs8V1Der, PublicKeyX509Der};
use aws_lc_rs::signature::KeyPair as _;
use aws_lc_rs::{rand, rsa, signature};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use rusqlite::types::{FromSql, FromSqlResult, ValueRef};
use rusqlite::{Connection, Row, Transaction, params};
use serde_json::{Map, Value, json};

use crate::crypto::{self, KeyName, Keys, Marker};
use crate::domain::accounts::{self, Session, User};
use crate::domain::applications::{self, App, AppKind, AuthEvent, AuthEventKind, AuthResult, Rejection};
use crate::domain::{Refusal, attributes, avatars, sessions};
use crate::rules;
use crate::tenancy::{FromRow, Org, Ts, all, exec, insert, one, scalar, value};

pub mod registration;

/// Checked once, when the application turns it into a session; five minutes covers clock skew.
pub const ID_TOKEN_LIFETIME: Duration = Duration::from_secs(5 * 60);
/// What `expires_in` reports.
pub const ACCESS_TOKEN_LIFETIME: Duration = Duration::from_secs(3600);
/// A revoked delegation is noticed at userinfo at once; a resource server that only checks the signature waits this long.
pub const DELEGATED_ACCESS_TOKEN_LIFETIME: Duration = Duration::from_secs(5 * 60);
/// A revoked grant is refused on use anyway; this bounds a copy.
pub const API_ACCESS_TOKEN_LIFETIME: Duration = Duration::from_secs(10 * 60);
/// Long enough to reach a busy application, short enough that a captured copy stops being useful.
pub const LOGOUT_TOKEN_LIFETIME: Duration = Duration::from_secs(2 * 60);
/// The exchange happens immediately, so a longer window only helps a code copied from an address bar.
pub const CODE_TTL: Duration = Duration::from_secs(60);
/// A replaced key stays published as long as the longest-lived token it could have signed, plus five minutes.
pub const RETIRED_GRACE: Duration = Duration::from_secs(3600 + 5 * 60);
const KEY_VALIDITY: Duration = Duration::from_secs(730 * 86_400);
/// OpenID PAPE: the `acr` of a session proved with a second factor, whichever it was.
pub const MULTI_FACTOR_ACR: &str = "http://schemas.openid.net/pape/policies/2007/06/multi-factor";
/// Every `acr` meaning a second factor; the token carries the one the client asked for.
pub const MULTI_FACTOR_ACRS: [&str; 2] = [MULTI_FACTOR_ACR, "https://refeds.org/profile/mfa"];
/// The exact URI OpenID Connect Back-Channel Logout defines; a relying party matches on it verbatim.
pub const BACKCHANNEL_LOGOUT_EVENT: &str = "http://schemas.openid.net/event/backchannel-logout";
pub const DEVICE_CODE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";
/// The built-in public client for scripts; a constant rather than an application row, so backups never carry it.
pub const CLI_CLIENT_ID: &str = "cli";
pub const CLI_CLIENT_NAME: &str = "Command-line access";

// ---- the provider of one organization ---------------------------------------------------------------------------

/// One organization as an OpenID Provider: its database, the key hierarchy that seals its signing keys and
/// its issuer. Cheap to clone; built per request by the web layer.
#[derive(Clone)]
pub struct Provider {
    pub org: Arc<Org>,
    pub keys: Arc<Keys>,
    /// The org's canonical address without a trailing slash: `iss` of everything issued here.
    pub issuer: String,
    /// `idp.dev.enabled`: a loopback back-channel address may be called.
    pub dev: bool,
}

impl Provider {
    /// Runs synchronous protocol work on the blocking pool.
    pub async fn run<T: Send + 'static>(
        &self,
        work: impl FnOnce(&Provider) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let me = self.clone();
        crate::tenancy::spawn_blocking(move || work(&me))
            .await
            .context("OIDC task panicked")?
    }

    fn read<T>(&self, work: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        self.org.read_blocking(work)
    }

    fn write<T>(&self, work: impl FnOnce(&Transaction<'_>) -> Result<T>) -> Result<T> {
        self.org.write_blocking(work)
    }
}

/// Declares a record read from a result row whose columns come in field order.
macro_rules! row {
    ($(#[$meta:meta])* pub struct $name:ident { $($(#[$doc:meta])* pub $field:ident: $kind:ty,)+ }) => {
        $(#[$meta])*
        #[derive(Clone, Debug, PartialEq)]
        pub struct $name { $($(#[$doc])* pub $field: $kind,)+ }

        impl FromRow for $name {
            fn from_row(row: &Row<'_>) -> rusqlite::Result<Self> {
                let mut column = 0..;
                Ok($name { $($field: row.get(column.next().unwrap_or_default())?,)+ })
            }
        }
    };
}

/// An enum stored by its Java name; an unknown name reads as the last, least privileged variant.
macro_rules! stored_names {
    ($name:ident { $($variant:ident = $text:literal),+ ; else $fallback:ident }) => {
        impl $name {
            pub fn name(self) -> &'static str {
                match self { $($name::$variant => $text,)+ }
            }
        }

        impl FromSql for $name {
            fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
                Ok(match value.as_str()? { $($text => $name::$variant,)+ _ => $name::$fallback })
            }
        }
    };
}

fn is_blank(value: Option<&str>) -> bool {
    value.is_none_or(|text| text.trim().is_empty())
}

/// Java's `trim().split("\\s+")`: ASCII white space only.
fn words(text: &str) -> Vec<&str> {
    text.split(|c: char| c.is_ascii_whitespace() || c == '\x0B')
        .filter(|word| !word.is_empty())
        .collect()
}

/// `URLEncoder.encode(value, UTF_8)`: form encoding, a space becomes `+`.
pub fn form_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'*' => out.push(byte as char),
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// Spring's `UriUtils.encodeQueryParam`.
fn encode_query_param(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~!$'()*+,;:@/?".contains(&byte) {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

// ---- errors -----------------------------------------------------------------------------------------------------

/// The error codes we return. Descriptions are constants: echoing a rejected parameter back would put
/// attacker-chosen text onto somebody else's application page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OidcError {
    InvalidRequest,
    UnauthorizedClient,
    AccessDenied,
    UnsupportedResponseType,
    RequestNotSupported,
    RequestUriNotSupported,
    InvalidScope,
    ServerError,
    LoginRequired,
    InteractionRequired,
    UnmetAuthenticationRequirements,
    ConsentRequired,
    InvalidClient,
    InvalidGrant,
    /// Same wire code as `InvalidGrant`; only the text differs, so a refresh failure does not talk about codes.
    InvalidRefreshToken,
    UnsupportedGrantType,
    AuthorizationPending,
    SlowDown,
    ExpiredToken,
}

impl OidcError {
    /// (wire code, description).
    #[rustfmt::skip]
    fn wire(self) -> (&'static str, &'static str) {
        match self {
            OidcError::InvalidRequest => ("invalid_request", "The request is missing a required parameter or is otherwise malformed."),
            OidcError::UnauthorizedClient => ("unauthorized_client", "This client is not permitted to use this grant."),
            OidcError::AccessDenied => ("access_denied", "The request was refused."),
            OidcError::UnsupportedResponseType => ("unsupported_response_type", "Only the authorization code response type is supported."),
            OidcError::RequestNotSupported => ("request_not_supported", "Request objects are not supported; send the parameters in the query."),
            OidcError::RequestUriNotSupported => ("request_uri_not_supported", "request_uri is not supported; send the parameters in the query."),
            OidcError::InvalidScope => ("invalid_scope", "The requested scope is unavailable to this client."),
            OidcError::ServerError => ("server_error", "The request could not be completed."),
            OidcError::LoginRequired => ("login_required", "Interactive sign-in is required, which prompt=none forbids."),
            OidcError::InteractionRequired => ("interaction_required", "The user must complete a step on the sign-in page, which prompt=none forbids."),
            OidcError::UnmetAuthenticationRequirements => ("unmet_authentication_requirements", "The requested authentication context class cannot be met."),
            OidcError::ConsentRequired => ("consent_required", "The user has not consented and prompt=none forbids asking."),
            OidcError::InvalidClient => ("invalid_client", "Client authentication failed."),
            OidcError::InvalidGrant => ("invalid_grant", "The authorization code is invalid, expired, or already used."),
            OidcError::InvalidRefreshToken => ("invalid_grant", "The refresh token is invalid, expired, or already used."),
            OidcError::UnsupportedGrantType => ("unsupported_grant_type", "Only the authorization_code, refresh_token and device_code grants are supported."),
            OidcError::AuthorizationPending => ("authorization_pending", "The authorization request is still pending."),
            OidcError::SlowDown => ("slow_down", "Polling too fast; wait five more seconds between requests."),
            OidcError::ExpiredToken => ("expired_token", "The device code has expired or was already used; start a new authorization."),
        }
    }

    pub fn code(self) -> &'static str {
        self.wire().0
    }

    pub fn description(self) -> &'static str {
        self.wire().1
    }

    /// The JSON body of the back-channel endpoints.
    pub fn body(self) -> Value {
        json!({ "error": self.code(), "error_description": self.description() })
    }
}

/// A request we cannot answer at the client's redirect URI, because we do not yet know that the URI is
/// genuinely the client's. `message` is for the log, `user_message` for the error page. Travels inside
/// `anyhow::Error`; the web layer downcasts it into the 400 page.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
#[error("{message}")]
pub struct ProtocolError {
    pub message: String,
    pub user_message: String,
}

impl ProtocolError {
    const GENERIC: &'static str =
        "The sign-in request could not be processed. Contact your administrator if the problem persists.";

    pub fn new(message: impl Into<String>) -> ProtocolError {
        ProtocolError::shown(message, ProtocolError::GENERIC)
    }

    pub fn shown(message: impl Into<String>, user_message: &str) -> ProtocolError {
        ProtocolError {
            message: message.into(),
            user_message: user_message.to_string(),
        }
    }
}

/// An administrator's change this file refuses (Java ApplicationAdminException); the message is shown to them.
fn refuse<T>(message: impl Into<String>) -> Result<T> {
    Err(Refusal::Rejected(message.into()).into())
}

// ---- JOSE: JWK, JWS (RS256 only) --------------------------------------------------------------------------------

fn b64url(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// The public numbers of an RSA key stored as X.509 SubjectPublicKeyInfo, base64url as a JWK carries them.
fn rsa_numbers(public_key_der: &[u8]) -> Result<(String, String)> {
    let key =
        rsa::PublicKey::from_der(public_key_der).map_err(|e| anyhow!("stored OIDC public key is not readable: {e}"))?;
    Ok((
        b64url(key.modulus().big_endian_without_leading_zero()),
        b64url(key.exponent().big_endian_without_leading_zero()),
    ))
}

/// RFC 7638 thumbprint: derived from the key material, so two keys can never share a `kid`.
fn thumbprint(public_key_der: &[u8]) -> Result<String> {
    let (n, e) = rsa_numbers(public_key_der)?;
    let canonical = format!(r#"{{"e":"{e}","kty":"RSA","n":"{n}"}}"#);
    Ok(b64url(&crypto::sha256(canonical.as_bytes())))
}

/// One key as the JWKS publishes it, members in the order Java wrote them.
fn jwk(key: &SigningKey) -> Result<String> {
    let (n, e) = rsa_numbers(&key.public_key_der)?;
    Ok(format!(
        r#"{{"kty":"RSA","e":"{e}","use":"sig","kid":"{}","alg":"RS256","n":"{n}"}}"#,
        key.kid
    ))
}

/// Signs with the organization's active key. One per exchange: loading the private key is a read plus an unwrap.
pub struct Signer {
    pub kid: String,
    key: rsa::KeyPair,
}

pub type Claims = Map<String, Value>;

impl Signer {
    /// A compact JWS. `kid` lets a relying party pick the right key out of a cached JWKS instead of trying each.
    fn sign(&self, typ: &str, claims: &Claims) -> Result<String> {
        let header = format!(r#"{{"kid":"{}","typ":"{typ}","alg":"RS256"}}"#, self.kid);
        let input = format!("{}.{}", b64url(header.as_bytes()), b64url(&serde_json::to_vec(claims)?));
        let mut signed = vec![0u8; self.key.public_modulus_len()];
        self.key
            .sign(
                &signature::RSA_PKCS1_SHA256,
                &rand::SystemRandom::new(),
                input.as_bytes(),
                &mut signed,
            )
            .map_err(|_| anyhow!("failed to sign an OIDC token with kid {}", self.kid))?;
        Ok(format!("{input}.{}", b64url(&signed)))
    }
}

/// What the caller expects a presented token to be. The two callers need opposite rules over identical code.
#[derive(Clone, Copy, Debug)]
pub struct Expectation {
    typ: &'static str,
    /// Whether a missing `typ` counts as a match: true only for ID tokens.
    typ_optional: bool,
    require_unexpired: bool,
}

impl Expectation {
    pub const ID_TOKEN: Expectation = Expectation {
        typ: "JWT",
        typ_optional: true,
        require_unexpired: false,
    };
    pub const ACCESS_TOKEN: Expectation = Expectation {
        typ: "at+jwt",
        typ_optional: false,
        require_unexpired: true,
    };
    /// For a caller that checks expiry itself, to tell an expired token of ours from a foreign one.
    pub const ACCESS_TOKEN_ANY_AGE: Expectation = Expectation {
        typ: "at+jwt",
        typ_optional: false,
        require_unexpired: false,
    };
}

/// A compact JWS split into its parts; only the header is parsed before the signature is checked.
struct Jws<'a> {
    header: Claims,
    signing_input: &'a str,
    payload: &'a str,
    signature: Vec<u8>,
}

impl<'a> Jws<'a> {
    fn parse(raw: &'a str) -> Option<Jws<'a>> {
        let mut parts = raw.split('.');
        let (header, payload, signed) = (parts.next()?, parts.next()?, parts.next()?);
        if parts.next().is_some() {
            return None;
        }
        Some(Jws {
            header: serde_json::from_slice(&URL_SAFE_NO_PAD.decode(header).ok()?).ok()?,
            signing_input: &raw[..header.len() + 1 + payload.len()],
            payload,
            signature: URL_SAFE_NO_PAD.decode(signed).ok()?,
        })
    }

    fn header_text(&self, name: &str) -> Option<&str> {
        self.header.get(name).and_then(Value::as_str)
    }

    fn typ_matches(&self, expect: &Expectation) -> bool {
        match self.header.get("typ") {
            None => expect.typ_optional,
            Some(typ) => typ.as_str().is_some_and(|typ| typ.eq_ignore_ascii_case(expect.typ)),
        }
    }

    /// Only keys we still publish count: a token no relying party could verify either is not one to accept
    /// here. A `kid` narrows the search to that key; without one every published key is tried.
    fn is_signed_by(&self, published: &[SigningKey]) -> bool {
        let kid = self.header_text("kid");
        published
            .iter()
            .filter(|key| kid.is_none_or(|kid| kid == key.kid))
            .any(|key| {
                signature::UnparsedPublicKey::new(&signature::RSA_PKCS1_2048_8192_SHA256, &key.public_key_der)
                    .verify(self.signing_input.as_bytes(), &self.signature)
                    .is_ok()
            })
    }

    fn claims(&self) -> Option<Claims> {
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(self.payload).ok()?).ok()
    }
}

/// Comfortably past any token we issue; anything larger is not one.
const MAX_TOKEN_LENGTH: usize = 8 * 1024;

rules! {
    /// Before parsing: the parser would work through megabytes handed to it by an anonymous caller.
    fn token_bounds(raw: &str) -> Result<(), &'static str> {
        not_blank:    !raw.trim().is_empty()         => "blank",
        at_most_8_kib: raw.len() <= MAX_TOKEN_LENGTH  => "too long",
    }
}

rules! {
    /// Java TokenVerifier, before the claims are read. `alg` is checked by name: Java left it to the verifier,
    /// which also took RS384/RS512/PS*; only RS256 is ever issued, so nothing else is accepted.
    fn token_envelope(jws: &Jws<'_>, expect: &Expectation, published: &[SigningKey]) -> Result<(), &'static str> {
        alg_is_rs256:            jws.header_text("alg") == Some("RS256") => "alg is not RS256",
        typ_matches:             jws.typ_matches(expect)                 => "typ is not the expected one",
        signed_by_published_key: jws.is_signed_by(published)             => "not signed by a published key",
    }
}

rules! {
    /// Java TokenVerifier, once the signature holds.
    fn token_claims(claims: &Claims, expect: &Expectation, issuer: &str, now: Ts) -> Result<(), &'static str> {
        issued_by_this_org: claims.get("iss").and_then(Value::as_str) == Some(issuer)   => "another issuer",
        unexpired:          !expect.require_unexpired || !is_expired(claims, now)       => "expired",
    }
}

fn expiry(claims: &Claims) -> Option<Ts> {
    let exp = claims.get("exp")?;
    let seconds = exp.as_i64().or_else(|| exp.as_f64().map(|f| f as i64))?;
    Ts::from_epoch_second(seconds).ok()
}

/// A token without `exp` is expired.
fn is_expired(claims: &Claims, now: Ts) -> bool {
    expiry(claims).is_none_or(|exp| exp.is_before(now))
}

fn text<'a>(claims: &'a Claims, name: &str) -> Option<&'a str> {
    claims.get(name).and_then(Value::as_str)
}

/// The claims of a token we issued and of the kind the caller expects; `None` when the token is not ours,
/// not this kind, or no longer valid.
pub fn verify_token(
    raw: &str,
    expect: &Expectation,
    published: &[SigningKey],
    issuer: &str,
    now: Ts,
) -> Option<Claims> {
    token_bounds(raw).ok()?;
    let jws = Jws::parse(raw)?;
    token_envelope(&jws, expect, published).ok()?;
    let claims = jws.claims()?;
    token_claims(&claims, expect, issuer, now).ok()?;
    Some(claims)
}

impl Provider {
    pub fn verify(&self, raw: &str, expect: &Expectation, now: Ts) -> Result<Option<Claims>> {
        // Checked before the read too, so an oversized header costs no query.
        if token_bounds(raw).is_err() {
            return Ok(None);
        }
        let published = self.read(|db| publishable(db, now))?;
        Ok(verify_token(raw, expect, &published, &self.issuer, now))
    }
}

/// What an `id_token_hint` claims about a past sign-in. A hint, never a credential: it sits in logs and
/// browser history, so it may narrow what we show and never end anything. Expiry is ignored: a hint describes
/// a sign-in that already ended.
#[derive(Debug, Clone, PartialEq)]
pub struct IdTokenHint {
    pub client_id: Option<String>,
    pub subject: Option<String>,
    pub sid: Option<String>,
}

impl Provider {
    fn read_hint(&self, raw: Option<&str>, now: Ts) -> Result<Option<IdTokenHint>> {
        let Some(claims) = self.verify(raw.unwrap_or_default(), &Expectation::ID_TOKEN, now)? else {
            return Ok(None);
        };
        let audience = match claims.get("aud") {
            Some(Value::Array(all)) => all.first().and_then(Value::as_str),
            Some(one) => one.as_str(),
            None => None,
        };
        // A `sid` that is not a string is a hint that says nothing we can trust.
        if claims.get("sid").is_some_and(|sid| !sid.is_string()) {
            return Ok(None);
        }
        Ok(Some(IdTokenHint {
            client_id: audience.map(String::from),
            subject: text(&claims, "sub").map(String::from),
            sid: text(&claims, "sid").map(String::from),
        }))
    }
}

// ---- tokens we mint ---------------------------------------------------------------------------------------------

pub struct IdTokenSpec<'a> {
    pub subject: &'a str,
    pub client_id: &'a str,
    pub auth_time: Ts,
    pub nonce: Option<&'a str>,
    pub sid: &'a str,
    pub amr: &'a [String],
    pub extra_claims: Claims,
    /// One of [`MULTI_FACTOR_ACRS`], issued only when `amr` has a second factor.
    pub multi_factor_acr: &'a str,
}

fn lifetime_claims(claims: &mut Claims, now: Ts, lifetime: Duration) {
    claims.insert("iat".into(), json!(now.epoch_second()));
    claims.insert("exp".into(), json!(now.plus(lifetime).epoch_second()));
}

impl Provider {
    pub fn id_token(&self, signer: &Signer, spec: IdTokenSpec<'_>, now: Ts) -> Result<String> {
        let mut claims = Claims::new();
        claims.insert("iss".into(), json!(self.issuer));
        claims.insert("sub".into(), json!(spec.subject));
        claims.insert("aud".into(), json!(spec.client_id));
        claims.insert("azp".into(), json!(spec.client_id));
        lifetime_claims(&mut claims, now, ID_TOKEN_LIFETIME);
        claims.insert("auth_time".into(), json!(spec.auth_time.epoch_second()));
        // Unconditional: the discovery document advertises backchannel_logout_session_supported, which
        // promises every ID token carries one.
        claims.insert("sid".into(), json!(spec.sid));
        if let Some(nonce) = spec.nonce {
            claims.insert("nonce".into(), json!(nonce));
        }
        claims.extend(spec.extra_claims);
        // Absent rather than empty: RFC 8176 has no value for "unknown", which is what a session from
        // before methods were recorded is.
        if !spec.amr.is_empty() {
            claims.insert("amr".into(), json!(spec.amr));
        }
        // Absent without a second factor: PAPE names no level for a password alone.
        if sessions::is_multi_factor(spec.amr) {
            claims.insert("acr".into(), json!(spec.multi_factor_acr));
        }
        signer.sign("JWT", &claims)
    }

    /// RFC 9068: `aud` is the issuer because the only resource server we serve is our own. `sid` names the
    /// IdP-side session row, which is how userinfo finds out whether a delegated sign-in still stands.
    fn access_token(
        &self,
        signer: &Signer,
        (subject, client_id): (&str, &str),
        (scopes, sid, lifetime): (&[String], Option<&str>, Duration),
        now: Ts,
    ) -> Result<String> {
        let mut claims = self.access_claims(subject, client_id, &scopes.join(" "), now, lifetime);
        if let Some(sid) = sid {
            claims.insert("sid".into(), json!(sid));
        }
        signer.sign("at+jwt", &claims)
    }

    fn access_claims(&self, subject: &str, client_id: &str, scope: &str, now: Ts, lifetime: Duration) -> Claims {
        let mut claims = Claims::new();
        claims.insert("iss".into(), json!(self.issuer));
        claims.insert("sub".into(), json!(subject));
        claims.insert("aud".into(), json!(self.issuer));
        claims.insert("client_id".into(), json!(client_id));
        lifetime_claims(&mut claims, now, lifetime);
        claims.insert("jti".into(), json!(crypto::uuid4()));
        claims.insert("scope".into(), json!(scope));
        claims
    }

    /// An access token for our own API: like [`Provider::access_token`], plus `gid`, the grant it came from.
    fn api_access_token(&self, signer: &Signer, subject: &str, grant: &ApiGrant, now: Ts) -> Result<String> {
        let scope = ApiScope::join(&grant.scope_list());
        let mut claims = self.access_claims(subject, CLI_CLIENT_ID, &scope, now, API_ACCESS_TOKEN_LIFETIME);
        claims.insert("gid".into(), json!(grant.external_id));
        signer.sign("at+jwt", &claims)
    }

    /// The notification an application receives when a session it holds has ended. No `nonce`, so it can
    /// never pass as an ID token; `events` maps the event URI to an empty object, the only shape relying
    /// parties accept; one token per application, or one could replay it at another.
    pub fn logout_token(&self, signer: &Signer, subject: &str, client_id: &str, sid: &str, now: Ts) -> Result<String> {
        let mut claims = Claims::new();
        claims.insert("iss".into(), json!(self.issuer));
        claims.insert("sub".into(), json!(subject));
        claims.insert("aud".into(), json!(client_id));
        lifetime_claims(&mut claims, now, LOGOUT_TOKEN_LIFETIME);
        claims.insert("jti".into(), json!(crypto::uuid4()));
        claims.insert("sid".into(), json!(sid));
        claims.insert("events".into(), json!({ BACKCHANNEL_LOGOUT_EVENT: {} }));
        signer.sign("logout+jwt", &claims)
    }
}

// ---- signing keys: one set per organization, NEXT → ACTIVE → RETIRED --------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyStatus {
    Active,
    Next,
    Retired,
}

stored_names!(KeyStatus { Active = "ACTIVE", Next = "NEXT", Retired = "RETIRED" ; else Retired });

row! {
    /// One organization-wide OIDC signing key. `kid` is what an RP matches against the JWT header.
    pub struct SigningKey {
        pub id: i64,
        pub kid: String,
        pub status: KeyStatus,
        pub public_key_der: Vec<u8>,
        pub dek_id: i64,
        pub material_ciphertext: Vec<u8>,
        pub signature_algorithm: String,
        pub valid_from: Ts,
        pub valid_to: Ts,
        pub inserted_at: Ts,
        pub retired_at: Option<Ts>,
    }
}

const KEY: &str = "SELECT id, kid, status, public_key_der, dek_id, material_ciphertext, signature_algorithm,
    valid_from, valid_to, inserted_at, retired_at FROM oidc_signing_keys";

fn key_by_status(db: &Connection, status: KeyStatus) -> Result<Option<SigningKey>> {
    one(db, &format!("{KEY} WHERE status = ?1"), [status.name()])
}

fn key_by_id(db: &Connection, id: i64) -> Result<Option<SigningKey>> {
    one(db, &format!("{KEY} WHERE id = ?1"), [id])
}

/// Everything an RP may need to verify a token we issued: the current key, a staged one, and any retired
/// recently enough that its tokens are still alive.
pub fn publishable(db: &Connection, now: Ts) -> Result<Vec<SigningKey>> {
    all(
        db,
        &format!("{KEY} WHERE status <> 'RETIRED' OR retired_at >= ?1 ORDER BY id"),
        [now.minus(RETIRED_GRACE)],
    )
}

/// A fresh RSA-2048 pair: (PKCS#8 private key, X.509 public key). Slow; never inside a transaction.
fn generate_pair() -> Result<(Vec<u8>, Vec<u8>)> {
    let pair = rsa::KeyPair::generate(rsa::KeySize::Rsa2048).map_err(|_| anyhow!("RSA-2048 key generation failed"))?;
    let private: Pkcs8V1Der<'_> = pair
        .as_der()
        .map_err(|_| anyhow!("encoding the new OIDC private key failed"))?;
    let public: PublicKeyX509Der<'_> = pair
        .public_key()
        .as_der()
        .map_err(|_| anyhow!("encoding the new OIDC public key failed"))?;
    Ok((private.as_ref().to_vec(), public.as_ref().to_vec()))
}

rules! {
    /// What promoting, discarding and retiring ask of the key they are given.
    fn key_has_status(key: Option<&SigningKey>, status: KeyStatus, what: &str, id: i64) -> Result<(), Refusal> {
        exists_in_that_state: key.is_some_and(|key| key.status == status) => Refusal::Rejected(format!("Not a {what}: id={id}")),
    }
}

impl Provider {
    /// Stores a generated pair; the private half is sealed under the org's OIDC key-encryption key.
    fn store_key(&self, tx: &Transaction<'_>, status: KeyStatus, pair: &(Vec<u8>, Vec<u8>), now: Ts) -> Result<i64> {
        let sealed = self
            .keys
            .encrypt_under(tx, KeyName::OidcSigningKeyEncryptionKey, &pair.0, now)?;
        insert(
            tx,
            "INSERT INTO oidc_signing_keys (kid, status, public_key_der, dek_id, material_ciphertext,
                signature_algorithm, valid_from, valid_to, inserted_at)
             VALUES (?1, ?2, ?3, ?4, ?5, 'SHA256withRSA', ?6, ?7, ?6)",
            params![
                thumbprint(&pair.1)?,
                status.name(),
                pair.1,
                crypto::id_for_kid(tx, &sealed.kid)?,
                sealed.ciphertext,
                now,
                now.plus(KEY_VALIDITY)
            ],
        )
    }

    /// The key we sign with, created on first use: organizations were provisioned before OIDC existed. Two
    /// first requests may race; the one that finds a key already stored drops its own.
    pub fn active_key(&self, now: Ts) -> Result<SigningKey> {
        if let Some(active) = self.read(|db| key_by_status(db, KeyStatus::Active))? {
            return Ok(active);
        }
        let pair = generate_pair()?;
        self.write(|tx| {
            if let Some(by_the_other_request) = key_by_status(tx, KeyStatus::Active)? {
                return Ok(by_the_other_request);
            }
            let id = self.store_key(tx, KeyStatus::Active, &pair, now)?;
            key_by_id(tx, id)?.context("the OIDC signing key just stored is missing")
        })
    }

    pub fn signer(&self, now: Ts) -> Result<Signer> {
        let key = self.active_key(now)?;
        let der = self.read(|db| {
            let kid = crypto::kid_for_id(db, key.dek_id)?;
            self.keys.decrypt_with(db, &kid, &key.material_ciphertext)
        })?;
        let pair = rsa::KeyPair::from_pkcs8(&der)
            .map_err(|e| anyhow!("cannot build an OIDC signer for org {}: {e}", self.org.slug()))?;
        Ok(Signer {
            kid: key.kid,
            key: pair,
        })
    }

    /// The public half of every key an RP might still meet, in JWKS form. Never unwraps a private key.
    pub fn jwks(&self, now: Ts) -> Result<String> {
        self.active_key(now)?;
        let keys = self.read(|db| publishable(db, now))?;
        let members = keys.iter().map(jwk).collect::<Result<Vec<_>>>()?;
        Ok(format!(r#"{{"keys":[{}]}}"#, members.join(",")))
    }

    /// Everything the administrator sees on the key screen, newest first.
    pub fn all_keys(&self, now: Ts) -> Result<Vec<SigningKey>> {
        self.active_key(now)?;
        self.read(|db| all(db, &format!("{KEY} ORDER BY id DESC"), []))
    }

    /// Stages a replacement without signing anything with it yet. Published immediately, so relying parties
    /// that cache JWKS have met it before it starts signing: the whole reason rotation is two steps.
    pub fn generate_next_key(&self, now: Ts) -> Result<SigningKey> {
        self.active_key(now)?;
        let pair = generate_pair()?;
        self.write(|tx| {
            if key_by_status(tx, KeyStatus::Next)?.is_some() {
                return refuse("A next key is already staged. Promote or discard it before generating another.");
            }
            let id = self.store_key(tx, KeyStatus::Next, &pair, now)?;
            key_by_id(tx, id)?.context("the staged OIDC signing key is missing")
        })
    }

    /// Makes the staged key the signing one. The old key is retired, not deleted: see [`publishable`].
    pub fn promote_key(&self, key_id: i64, now: Ts) -> Result<()> {
        self.write(|tx| {
            key_has_status(
                key_by_id(tx, key_id)?.as_ref(),
                KeyStatus::Next,
                "promotable next key",
                key_id,
            )?;
            // Retire first: only one row may be ACTIVE, and the index enforces it per statement.
            if let Some(active) = key_by_status(tx, KeyStatus::Active)? {
                retire_key(tx, active.id, now)?;
            }
            activate_key(tx, key_id)
        })
    }

    pub fn discard_key(&self, key_id: i64) -> Result<()> {
        self.write(|tx| {
            key_has_status(
                key_by_id(tx, key_id)?.as_ref(),
                KeyStatus::Next,
                "discardable next key",
                key_id,
            )?;
            exec(tx, "DELETE FROM oidc_signing_keys WHERE id = ?1", [key_id])?;
            Ok(())
        })
    }

    /// Retires the signing key by promoting the staged one in its place. Refuses without a staged key: an
    /// organization with no active key cannot sign a single token, so every sign-in would fail.
    pub fn deactivate_key(&self, key_id: i64, now: Ts) -> Result<()> {
        self.write(|tx| {
            key_has_status(key_by_id(tx, key_id)?.as_ref(), KeyStatus::Active, "active key", key_id)?;
            let Some(next) = key_by_status(tx, KeyStatus::Next)? else {
                return refuse("Cannot retire the only signing key: generate a next key first, then retire this one.");
            };
            retire_key(tx, key_id, now)?;
            activate_key(tx, next.id)
        })
    }

    /// Drops keys nobody can still be holding a token from; rides along with the screen that lists them.
    pub fn prune_retired_keys(&self, now: Ts) -> Result<()> {
        self.write(|tx| {
            exec(
                tx,
                "DELETE FROM oidc_signing_keys WHERE status = 'RETIRED' AND retired_at < ?1",
                [now.minus(RETIRED_GRACE)],
            )?;
            Ok(())
        })
    }
}

fn retire_key(tx: &Transaction<'_>, id: i64, now: Ts) -> Result<()> {
    exec(
        tx,
        "UPDATE oidc_signing_keys SET status = 'RETIRED', retired_at = ?2 WHERE id = ?1",
        params![id, now],
    )?;
    Ok(())
}

fn activate_key(tx: &Transaction<'_>, id: i64) -> Result<()> {
    exec(tx, "UPDATE oidc_signing_keys SET status = 'ACTIVE' WHERE id = ?1", [id])?;
    Ok(())
}

// ---- scopes -----------------------------------------------------------------------------------------------------

/// The scopes this provider offers, with what the consent screen says each releases. Kept in step with
/// `scopes_supported` in the discovery document. `openid` is mandatory: without it the request is plain OAuth.
pub const SCOPES: [(&str, &str); 4] = [
    ("openid", "Required. Identifies the request as OpenID Connect."),
    ("profile", "name, given_name, family_name, preferred_username, picture"),
    ("email", "email, email_verified"),
    ("groups", "Access groups the user belongs to"),
];

/// The scopes of an incoming request that we actually offer, in the order asked and without repeats. Unknown
/// values are dropped, not rejected (RFC 6749 §3.3), because clients routinely send extras like `offline_access`.
pub fn parse_requested_scopes(requested: Option<&str>) -> Vec<String> {
    let mut offered: Vec<String> = Vec::new();
    for candidate in words(requested.unwrap_or_default()) {
        let known = SCOPES.iter().any(|(scope, _)| *scope == candidate);
        if known && !offered.iter().any(|kept| kept == candidate) {
            offered.push(candidate.to_string());
        }
    }
    offered
}

/// Keeps only scopes we offer, always includes `openid`, and returns them space separated.
pub fn normalize_scopes(requested: &[String]) -> String {
    SCOPES
        .iter()
        .map(|(scope, _)| *scope)
        .filter(|scope| *scope == "openid" || requested.iter().any(|asked| asked == scope))
        .collect::<Vec<_>>()
        .join(" ")
}

/// What an API grant may do. A ceiling on the user's own rights, never a grant of new ones.
macro_rules! api_scopes {
    ($count:literal; $($variant:ident = $value:literal),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum ApiScope { $($variant,)+ }

        impl ApiScope {
            pub const ALL: [Self; $count] = [$(Self::$variant,)+];

            pub fn value(self) -> &'static str {
                match self { $(Self::$variant => $value,)+ }
            }
        }
    };
}

api_scopes! {
    10;
    UsersRead = "users:read",
    UsersWrite = "users:write",
    UsersDelete = "users:delete",
    InvitesWrite = "invites:write",
    GroupsRead = "groups:read",
    GroupsWrite = "groups:write",
    GroupsDelete = "groups:delete",
    AppsRead = "apps:read",
    AppsWrite = "apps:write",
    AppsDelete = "apps:delete",
}

impl ApiScope {
    pub fn area(self) -> &'static str {
        self.value().split(':').next().unwrap_or_default()
    }

    /// Deletes cannot be undone; `apps:write` can read and rotate application secrets.
    pub fn is_dangerous(self) -> bool {
        self.value().ends_with(":delete") || self == ApiScope::AppsWrite
    }

    pub fn of(value: &str) -> Option<ApiScope> {
        ApiScope::ALL.into_iter().find(|scope| scope.value() == value)
    }

    /// The Java enum constant name (`USERS_READ`): what `api_usage.scope` holds, so each server reads the
    /// other's rows.
    pub fn stored_name(self) -> String {
        self.value().replace(':', "_").to_uppercase()
    }

    /// A scope as `api_usage.scope` holds it: Java's constant name, or the value this port wrote before.
    pub fn of_stored(stored: &str) -> Option<ApiScope> {
        ApiScope::ALL
            .into_iter()
            .find(|scope| scope.stored_name() == stored)
            .or_else(|| ApiScope::of(stored))
    }

    /// Unknown values are dropped (RFC 6749 §3.3); the result follows declaration order without duplicates.
    pub fn parse_known(space_separated: &str) -> Vec<ApiScope> {
        let requested = words(space_separated);
        ApiScope::ALL
            .into_iter()
            .filter(|scope| requested.contains(&scope.value()))
            .collect()
    }

    pub fn join(scopes: &[ApiScope]) -> String {
        let sorted: BTreeSet<ApiScope> = scopes.iter().copied().collect();
        sorted.into_iter().map(ApiScope::value).collect::<Vec<_>>().join(" ")
    }
}

// ---- clients ----------------------------------------------------------------------------------------------------

/// Whether the client can keep a secret. A browser or mobile app cannot, so it authenticates with PKCE alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientType {
    Confidential,
    Public,
}

stored_names!(ClientType { Public = "PUBLIC", Confidential = "CONFIDENTIAL" ; else Confidential });

row! {
    /// One registered relying party. Only the hash of the secret is held.
    pub struct Client {
        pub id: i64,
        pub application_id: i64,
        pub client_id: String,
        pub client_type: ClientType,
        pub secret_hash: Option<Vec<u8>>,
        pub scopes: String,
        pub require_consent: bool,
        pub require_pkce: bool,
        pub allow_refresh_tokens: bool,
        pub logout_enabled: bool,
        pub backchannel_logout_uri: Option<String>,
        pub frontchannel_logout_uri: Option<String>,
        pub inserted_at: Ts,
        pub updated_at: Ts,
        pub initiate_login_uri: Option<String>,
        pub registration_token_hash: Option<Vec<u8>>,
    }
}

impl Client {
    /// Whether our server will call this client when a session ends: switched on, and an address to call.
    pub fn has_backchannel_logout(&self) -> bool {
        self.logout_enabled && !is_blank(self.backchannel_logout_uri.as_deref())
    }

    pub fn has_registration_token(&self) -> bool {
        self.registration_token_hash.is_some()
    }

    pub fn has_frontchannel_logout(&self) -> bool {
        self.logout_enabled && !is_blank(self.frontchannel_logout_uri.as_deref())
    }

    /// Whether a sign-out can reach this client at all, either way round.
    pub fn is_reachable_on_sign_out(&self) -> bool {
        self.has_backchannel_logout() || self.has_frontchannel_logout()
    }

    /// Scopes are stored the way OAuth sends them: one string, space separated.
    pub fn scope_list(&self) -> Vec<&str> {
        words(&self.scopes)
    }

    pub fn has_scope(&self, scope: &str) -> bool {
        self.scope_list().contains(&scope)
    }

    /// The one place the PKCE rule lives, so the two endpoints cannot disagree. A public client keeps no
    /// secret, so the stored flag may only ever add to this, never take it away.
    pub fn must_use_pkce(&self) -> bool {
        self.client_type == ClientType::Public || self.require_pkce
    }
}

const CLIENT: &str = "SELECT id, application_id, client_id, client_type, secret_hash, scopes, require_consent,
    require_pkce, allow_refresh_tokens, logout_enabled, backchannel_logout_uri, frontchannel_logout_uri,
    inserted_at, updated_at, initiate_login_uri, registration_token_hash FROM oidc_clients";

pub fn client_by_client_id(db: &Connection, client_id: &str) -> Result<Option<Client>> {
    one(db, &format!("{CLIENT} WHERE client_id = ?1"), [client_id])
}

pub fn client_by_id(db: &Connection, id: i64) -> Result<Option<Client>> {
    one(db, &format!("{CLIENT} WHERE id = ?1"), [id])
}

pub fn client_of_application(db: &Connection, application_id: i64) -> Result<Option<Client>> {
    one(db, &format!("{CLIENT} WHERE application_id = ?1"), [application_id])
}

/// The application's client, created on first read, which keeps a "no client yet" case out of every caller.
/// It starts without a secret: one generated here would be hashed and lost before anyone saw it.
pub fn client_for(tx: &Transaction<'_>, application_id: i64, now: Ts) -> Result<Client> {
    if let Some(existing) = client_of_application(tx, application_id)? {
        return Ok(existing);
    }
    exec(
        tx,
        "INSERT INTO oidc_clients (application_id, client_id, client_type, scopes, require_consent, require_pkce,
            inserted_at, updated_at)
         VALUES (?1, ?2, 'CONFIDENTIAL', 'openid profile email', 0, 1, ?3, ?3)",
        params![application_id, crypto::global_id(), now],
    )?;
    client_of_application(tx, application_id)?.context("the OIDC client just created is missing")
}

/// Mints a secret and returns it, the only moment it is ever readable. Replaces any previous secret, which
/// stops working immediately.
pub fn generate_client_secret(tx: &Transaction<'_>, application_id: i64, now: Ts) -> Result<String> {
    let client = client_for(tx, application_id, now)?;
    if client.client_type != ClientType::Confidential {
        return refuse("A public client has no secret; cannot generate a secret");
    }
    let secret = crypto::token();
    set_client_secret(tx, client.id, Some(&crypto::token_hash(&secret)), now)?;
    Ok(secret)
}

fn set_client_secret(tx: &Transaction<'_>, id: i64, hash: Option<&[u8; 32]>, now: Ts) -> Result<()> {
    exec(
        tx,
        "UPDATE oidc_clients SET secret_hash = ?2, updated_at = ?3 WHERE id = ?1",
        params![id, hash.map(|hash| hash.as_slice()), now],
    )?;
    Ok(())
}

/// Switching to public drops the secret hash: a client that cannot keep one must not have one that still
/// authenticates. Switching back leaves it without a secret rather than minting a value nobody would see.
/// The stored PKCE flag is raised with it, so the row matches what [`Client::must_use_pkce`] enforces.
pub fn change_client_type(tx: &Transaction<'_>, application_id: i64, client_type: ClientType, now: Ts) -> Result<()> {
    let client = client_for(tx, application_id, now)?;
    if client.client_type == client_type {
        return Ok(());
    }
    exec(
        tx,
        "UPDATE oidc_clients SET client_type = ?2, updated_at = ?3 WHERE id = ?1",
        params![client.id, client_type.name(), now],
    )?;
    set_client_secret(tx, client.id, None, now)?;
    if client_type == ClientType::Public {
        exec(
            tx,
            "UPDATE oidc_clients SET require_pkce = 1, updated_at = ?2 WHERE id = ?1",
            params![client.id, now],
        )?;
    }
    Ok(())
}

pub struct ClientSettings {
    pub scopes: Vec<String>,
    pub require_consent: bool,
    pub require_pkce: bool,
    pub allow_refresh_tokens: bool,
}

pub fn save_client_settings(
    tx: &Transaction<'_>,
    application_id: i64,
    settings: &ClientSettings,
    now: Ts,
) -> Result<()> {
    let client = client_for(tx, application_id, now)?;
    // A public client has no other way to prove itself, so PKCE is not optional there.
    let pkce = client.client_type == ClientType::Public || settings.require_pkce;
    exec(
        tx,
        "UPDATE oidc_clients SET scopes = ?2, require_consent = ?3, require_pkce = ?4, allow_refresh_tokens = ?5,
            updated_at = ?6 WHERE id = ?1",
        params![
            client.id,
            normalize_scopes(&settings.scopes),
            settings.require_consent,
            pkce,
            settings.allow_refresh_tokens,
            now
        ],
    )?;
    Ok(())
}

/// Whether this application takes part in signing out. Switching it off keeps the addresses.
pub fn set_logout_enabled(tx: &Transaction<'_>, application_id: i64, enabled: bool, now: Ts) -> Result<()> {
    let client = client_for(tx, application_id, now)?;
    exec(
        tx,
        "UPDATE oidc_clients SET logout_enabled = ?2, updated_at = ?3 WHERE id = ?1",
        params![client.id, enabled, now],
    )?;
    Ok(())
}

/// Sets the address this server calls to announce a sign-out, or clears it when blank. Dialled by us, so
/// non-routable ranges are refused: `http://169.254.169.254/` would otherwise point the server at its own
/// metadata service. The address is resolved here: call it outside a transaction (`refusal` from
/// [`callable_address_refusal`]) and pass the verdict in.
pub fn save_backchannel_logout_uri(
    tx: &Transaction<'_>,
    application_id: i64,
    uri: &str,
    refusal: Option<String>,
    now: Ts,
) -> Result<()> {
    let client = client_for(tx, application_id, now)?;
    let trimmed = uri.trim();
    if let (false, Some(reason)) = (trimmed.is_empty(), refusal) {
        return refuse(format!("Back-channel logout URI rejected — {reason}"));
    }
    exec(
        tx,
        "UPDATE oidc_clients SET backchannel_logout_uri = ?2, updated_at = ?3 WHERE id = ?1",
        params![client.id, (!trimmed.is_empty()).then_some(trimmed), now],
    )?;
    Ok(())
}

/// Sets the address loaded in a hidden frame on the sign-out screen, or clears it. Held to the redirect-URI
/// rule: the browser loads this, and its loopback is the user's own machine.
pub fn save_frontchannel_logout_uri(tx: &Transaction<'_>, application_id: i64, uri: &str, now: Ts) -> Result<()> {
    let client = client_for(tx, application_id, now)?;
    let trimmed = uri.trim();
    if !trimmed.is_empty()
        && let Err(error) = redirect_uri_problem(trimmed)
    {
        return refuse(format!("Front-channel logout URI rejected — {error}"));
    }
    exec(
        tx,
        "UPDATE oidc_clients SET frontchannel_logout_uri = ?2, updated_at = ?3 WHERE id = ?1",
        params![client.id, (!trimmed.is_empty()).then_some(trimmed), now],
    )?;
    Ok(())
}

// ---- redirect URIs: where a code, or a browser after sign-out, may land -----------------------------------------

row! {
    pub struct RedirectUri {
        pub id: i64,
        pub oidc_client_id: i64,
        pub uri: String,
        pub inserted_at: Ts,
    }
}

/// The two lists of one client: receiving an authorization code is a different decision from landing after sign-out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UriList {
    Redirect,
    PostLogout,
}

impl UriList {
    fn table(self) -> &'static str {
        match self {
            UriList::Redirect => "oidc_redirect_uris",
            UriList::PostLogout => "oidc_post_logout_redirect_uris",
        }
    }

    fn label(self) -> &'static str {
        match self {
            UriList::Redirect => "Redirect URI",
            UriList::PostLogout => "Post-logout redirect URI",
        }
    }
}

pub fn registered_uris(db: &Connection, list: UriList, client_row_id: i64) -> Result<Vec<RedirectUri>> {
    let sql = format!(
        "SELECT id, oidc_client_id, uri, inserted_at FROM {} WHERE oidc_client_id = ?1 ORDER BY uri",
        list.table()
    );
    all(db, &sql, [client_row_id])
}

/// Matching is exact: a prefix match would accept `https://app.example.com.attacker.test` for
/// `https://app.example.com`.
pub fn is_registered(registered: &[RedirectUri], presented: Option<&str>) -> bool {
    !is_blank(presented) && registered.iter().any(|r| Some(r.uri.as_str()) == presented)
}

/// The parts of a URI the registration rule looks at, read the way `java.net.URI` read them.
struct UriParts<'a> {
    scheme: &'a str,
    host: Option<&'a str>,
    has_user_info: bool,
}

fn uri_parts(value: &str) -> Option<UriParts<'_>> {
    if value.chars().any(|c| "\"<>\\^`{|}".contains(c)) {
        return None;
    }
    let (scheme, rest) = value.split_once(':')?;
    let scheme_ok = scheme.starts_with(|c: char| c.is_ascii_alphabetic())
        && scheme.chars().all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c));
    if !scheme_ok {
        return None;
    }
    let authority = rest
        .strip_prefix("//")
        .map(|after| after.split(['/', '?', '#']).next().unwrap_or_default());
    let (user_info, host_port) = match authority.and_then(|a| a.rsplit_once('@')) {
        Some((user, host)) => (Some(user), Some(host)),
        None => (None, authority),
    };
    let host = host_port.and_then(|host_port| {
        let host = match host_port.strip_prefix('[') {
            Some(v6) => &host_port[..v6.find(']')? + 2],
            None => host_port.rsplit_once(':').map_or(host_port, |(host, port)| {
                if port.chars().all(|c| c.is_ascii_digit()) {
                    host
                } else {
                    host_port
                }
            }),
        };
        let named = !host.is_empty() && host.chars().all(|c| c.is_ascii_alphanumeric() || "-.".contains(c));
        (named || host.starts_with('[')).then_some(host)
    });
    Some(UriParts {
        scheme,
        host,
        has_user_info: user_info.is_some(),
    })
}

/// Loopback over plain HTTP is the one exception the OAuth security BCP grants, for local development.
fn scheme_is_safe(uri: &UriParts<'_>) -> bool {
    let host = uri.host.unwrap_or_default().to_ascii_lowercase();
    match uri.scheme.to_ascii_lowercase().as_str() {
        "https" => true,
        "http" => ["localhost", "127.0.0.1", "[::1]", "::1"].contains(&host.as_str()),
        _ => false,
    }
}

rules! {
    /// Java RedirectUriRule: what may be registered as a client's redirect URI, the boundary deciding where
    /// an authorization code may land.
    fn redirect_uri_rule(value: &str, uri: Option<&UriParts<'_>>) -> Result<(), String> {
        not_blank:           !value.trim().is_empty()
            => "Redirect URI must not be blank".into(),
        no_space_or_control: value.chars().all(|c| c > ' ')
            => "Redirect URI must not contain spaces or control characters".into(),
        is_a_uri:            uri.is_some()
            => format!("Redirect URI is not a valid URL: {value}"),
        absolute_with_host:  uri.is_some_and(|uri| uri.host.is_some())
            => format!("Redirect URI must be absolute and include a host: {value}"),
        no_fragment:         !value.contains('#')
            => "Redirect URI must not contain a fragment — a fragment never reaches the server".into(),
        no_credentials:      uri.is_some_and(|uri| !uri.has_user_info)
            => "Redirect URI must not embed credentials".into(),
        // Request-time matching compares against the decoded parameter, so an encoded character here could
        // never match: refused now rather than as a baffling sign-in failure later.
        no_percent_encoding: !value.contains('%')
            => format!("Redirect URI must not contain percent-encoding: {value}"),
        https_or_loopback:   uri.is_some_and(scheme_is_safe)
            => format!("Redirect URI must use https (plain http is allowed only on localhost): {value}"),
    }
}

/// `Err` names what is wrong with a URI offered for registration.
pub fn redirect_uri_problem(value: &str) -> Result<(), String> {
    redirect_uri_rule(value, uri_parts(value).as_ref())
}

/// Registers a redirect URI, or where the browser may be sent after signing out. Same rule for both: each is
/// an address we will send a browser to, with an attacker-chosen `state` attached.
pub fn add_uri(tx: &Transaction<'_>, list: UriList, application_id: i64, uri: &str, now: Ts) -> Result<()> {
    if let Err(problem) = redirect_uri_problem(uri) {
        return refuse(problem);
    }
    let client = client_for(tx, application_id, now)?;
    let trimmed = uri.trim();
    if registered_uris(tx, list, client.id)?.iter().any(|r| r.uri == trimmed) {
        return refuse(format!("{} already registered: {trimmed}", list.label()));
    }
    let sql = format!(
        "INSERT INTO {} (oidc_client_id, uri, inserted_at) VALUES (?1, ?2, ?3)",
        list.table()
    );
    exec(tx, &sql, params![client.id, trimmed, now])?;
    Ok(())
}

pub fn remove_uri(tx: &Transaction<'_>, list: UriList, application_id: i64, uri_id: i64, now: Ts) -> Result<()> {
    let client = client_for(tx, application_id, now)?;
    let sql = format!("DELETE FROM {} WHERE id = ?1 AND oidc_client_id = ?2", list.table());
    if exec(tx, &sql, params![uri_id, client.id])? == 0 {
        return refuse(format!(
            "Unknown {}: id={uri_id}",
            list.label().to_lowercase().replace("uri", "URI")
        ));
    }
    Ok(())
}

// ---- PKCE (RFC 7636), S256 only: `plain` sends the secret through the browser -----------------------------------

pub const S256: &str = "S256";

rules! {
    /// RFC 7636 §4.1: 43 to 128 characters of unreserved ASCII, for both the verifier and the challenge.
    fn pkce_value(value: &str, label: &str) -> Result<(), String> {
        not_empty:        !value.is_empty()
            => format!("{label} must not be empty"),
        length_43_to_128: (43..=128).contains(&value.encode_utf16().count())
            => format!("{label} must be 43 to 128 characters, got {}", value.encode_utf16().count()),
        unreserved_only:  value.chars().all(|c| c.is_ascii_alphanumeric() || "._~-".contains(c))
            => format!("{label} may only contain unreserved characters (A-Z a-z 0-9 - . _ ~)"),
    }
}

/// `BASE64URL(SHA256(verifier))`, unpadded: the value a client is expected to have sent us.
pub fn pkce_challenge_for(code_verifier: &str) -> String {
    b64url(&crypto::sha256(code_verifier.as_bytes()))
}

fn pkce_matches(stored_challenge: &str, presented_verifier: &str) -> bool {
    crypto::ct_eq(
        stored_challenge.as_bytes(),
        pkce_challenge_for(presented_verifier).as_bytes(),
    )
}

// ---- claims: what the granted scopes release --------------------------------------------------------------------

/// Names a mapping may not take: the protocol's own claims, and the built-in ones. A mapping shadowing
/// `email` would release an unverified address under a name relying parties trust.
const RESERVED_CLAIMS: [&str; 26] = [
    "sub",
    "iss",
    "aud",
    "exp",
    "iat",
    "jti",
    "nonce",
    "azp",
    "auth_time",
    "amr",
    "acr",
    "sid",
    "events",
    "scope",
    "client_id",
    "typ",
    "act",
    "name",
    "given_name",
    "family_name",
    "preferred_username",
    "picture",
    "email",
    "email_verified",
    "groups",
    "role",
];
/// `openid` is deliberately absent: it is granted on every request, so a claim attached to it would always be
/// released and consent would stop meaning anything.
const RELEASABLE_BY: [&str; 3] = ["profile", "email", "groups"];

fn is_reserved_claim(name: &str) -> bool {
    RESERVED_CLAIMS.contains(&name)
}

fn is_usable_claim_name(name: &str) -> bool {
    name.starts_with(|c: char| c.is_ascii_alphabetic())
        && name.len() <= 64
        && name.chars().all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c))
}

row! {
    /// Maps a user attribute name to a claim this application receives, and names the scope that releases it,
    /// so consent still governs what an application is told.
    pub struct ClaimMapping {
        pub id: i64,
        pub oidc_client_id: i64,
        pub source_attribute: String,
        pub claim_name: String,
        pub scope: String,
        pub inserted_at: Ts,
    }
}

pub fn claim_mappings(db: &Connection, client_row_id: i64) -> Result<Vec<ClaimMapping>> {
    all(
        db,
        "SELECT id, oidc_client_id, source_attribute, claim_name, scope, inserted_at FROM oidc_claim_mappings
         WHERE oidc_client_id = ?1 ORDER BY id",
        [client_row_id],
    )
}

rules! {
    /// Java ClaimMappingService.add: claims share one flat object with the protocol's own, so an unchecked
    /// mapping could overwrite `sub`.
    fn claim_mapping_rule((source, source_known): (&str, bool), claim_name: &str, scope: &str) -> Result<(), Refusal> {
        scope_is_consentable: RELEASABLE_BY.contains(&scope)
            => Refusal::Rejected(format!("A claim must be released by one of {}, not {scope}. The openid scope is always granted, so a claim on it would bypass consent.", RELEASABLE_BY.join(", "))),
        claim_name_usable:    is_usable_claim_name(claim_name)
            => Refusal::Rejected(format!("Not a usable claim name: {claim_name}. Use letters, digits, dot, dash or underscore, starting with a letter.")),
        claim_name_free:      !is_reserved_claim(claim_name)
            => Refusal::Rejected(format!("The claim name {claim_name} is reserved: it already means something in every token we issue.")),
        source_is_defined:    source_known
            => Refusal::Rejected(format!("Unknown source attribute: {source}")),
    }
}

pub fn add_claim_mapping(
    tx: &Transaction<'_>,
    client_row_id: i64,
    source_attribute: &str,
    claim_name: &str,
    scope: &str,
    now: Ts,
) -> Result<()> {
    let known = attributes::is_built_in(source_attribute)
        || attributes::definitions(tx)?
            .iter()
            .any(|defined| defined.name == source_attribute);
    claim_mapping_rule((source_attribute, known), claim_name, scope)?;
    let taken: bool = value(
        tx,
        "SELECT EXISTS(SELECT 1 FROM oidc_claim_mappings WHERE oidc_client_id = ?1 AND claim_name = ?2)",
        params![client_row_id, claim_name],
    )?;
    if taken {
        return refuse(format!("This application already has a claim named {claim_name}"));
    }
    exec(
        tx,
        "INSERT INTO oidc_claim_mappings (oidc_client_id, source_attribute, claim_name, scope, inserted_at)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![client_row_id, source_attribute, claim_name, scope, now],
    )?;
    Ok(())
}

pub fn remove_claim_mapping(tx: &Transaction<'_>, client_row_id: i64, mapping_id: i64) -> Result<()> {
    let removed = exec(
        tx,
        "DELETE FROM oidc_claim_mappings WHERE id = ?1 AND oidc_client_id = ?2",
        params![mapping_id, client_row_id],
    )?;
    if removed == 0 {
        return refuse(format!("Unknown claim mapping: id={mapping_id}"));
    }
    Ok(())
}

/// One scope and everything it hands over, so a screen can name all of it rather than the fixed half.
#[derive(Clone, Debug, PartialEq)]
pub struct ScopeRelease {
    pub scope: &'static str,
    pub description: &'static str,
    pub extra_claims: Vec<String>,
}

/// What each scope releases here: its defined claims plus whatever was mapped onto it.
pub fn describe_scopes(db: &Connection, client_row_id: i64, scopes: &[&'static str]) -> Result<Vec<ScopeRelease>> {
    let mappings = claim_mappings(db, client_row_id)?;
    Ok(SCOPES
        .iter()
        .filter(|(scope, _)| scopes.contains(scope))
        .map(|(scope, description)| ScopeRelease {
            scope,
            description,
            extra_claims: mappings
                .iter()
                .filter(|m| m.scope == *scope)
                .map(|m| m.claim_name.clone())
                .collect(),
        })
        .collect())
}

/// The identifier relying parties key accounts on. Resolved rather than derived so the internal row id never
/// leaves the organization.
pub fn subject_for(db: &Connection, user_id: i64) -> Result<String> {
    accounts::external_id_of(db, user_id)?.ok_or_else(|| anyhow!("User has no external id: userId={user_id}"))
}

fn put_if_present(claims: &mut Claims, name: &str, value: Option<&str>) {
    if let Some(value) = value.filter(|value| !value.trim().is_empty()) {
        claims.insert(name.to_string(), json!(value));
    }
}

/// Claims beyond the mandatory ones for the scopes actually granted. Each scope releases a fixed set, and a
/// claim with nothing behind it is omitted rather than sent empty. `issuer` is the base of the `picture` URL.
pub fn claims_for_scopes(
    db: &Connection,
    (user, issuer): (&User, &str),
    (application_id, client_row_id): (i64, i64),
    scopes: &[String],
) -> Result<Claims> {
    let granted = |scope: &str| scopes.iter().any(|s| s == scope);
    let mut claims = Claims::new();
    let mappings = claim_mappings(db, client_row_id)?;
    if !mappings.is_empty() || granted("profile") {
        let values = attributes::values_for(db, user)?;
        // Save-time validation refuses a reserved name, but the reserved set can grow after a mapping was
        // stored, and such a mapping must not speak for the IdP.
        for mapping in mappings
            .iter()
            .filter(|m| granted(&m.scope) && !is_reserved_claim(&m.claim_name))
        {
            put_if_present(
                &mut claims,
                &mapping.claim_name,
                values.value_for(&mapping.source_attribute).as_deref(),
            );
        }
        if granted("profile") {
            claims.insert("preferred_username".into(), json!(user.login));
            // The parts as well as the composed name: otherwise relying parties guess where the split is.
            put_if_present(&mut claims, "given_name", values.first_name.as_deref());
            put_if_present(&mut claims, "family_name", values.last_name.as_deref());
            put_if_present(&mut claims, "name", full_name(db, &values)?.as_deref());
            let picture = avatars::path(db, user.id)?.with_context(|| format!("no avatar for user {}", user.id))?;
            claims.insert("picture".into(), json!(format!("{issuer}{picture}")));
        }
    }
    // Only a verified address may become an identity; with none, both claims are omitted rather than sent as null.
    if let (true, Some((canonical, _)), true) = (granted("email"), &user.email, user.has_verified_email()) {
        claims.insert("email".into(), json!(canonical));
        claims.insert("email_verified".into(), json!(true));
    }
    // The groups that grant access here, and the roles the same screen assigns them: an application learns
    // which groups let its own users in, not the organization's whole group structure.
    if granted("groups") {
        claims.insert(
            "groups".into(),
            json!(applications::groups_of_user_for_app(db, application_id, user.id)?),
        );
        let roles = applications::roles_of(db, application_id, user.id)?;
        if !roles.is_empty() {
            claims.insert("role".into(), json!(roles));
        }
    }
    Ok(claims)
}

/// An explicit display name wins over the composed one.
fn full_name(db: &Connection, values: &attributes::AttributeValues) -> Result<Option<String>> {
    let display = attributes::profile_of(db, values.user_id)?.and_then(|profile| profile.display_name);
    if display.as_deref().is_some_and(|name| !name.trim().is_empty()) {
        return Ok(display);
    }
    let (first, last) = (values.first_name.as_deref(), values.last_name.as_deref());
    let composed = format!("{} {}", first.unwrap_or_default(), last.unwrap_or_default());
    Ok(Some(composed.trim().to_string()))
}

// ---- authorize: the request ---------------------------------------------------------------------------------------

/// The parameters of one authorization request, and the rules for sending the browser away and getting it
/// back here afterwards.
///
/// The return address is rebuilt from these fields, never copied from the incoming query string: a
/// carried-through `prompt=login` or `id_token_hint` would fire again after the sign-in it caused, and bounce
/// the browser forever.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct AuthorizeRequest {
    pub client_id: Option<String>,
    pub redirect_uri: Option<String>,
    pub response_type: Option<String>,
    pub response_mode: Option<String>,
    pub scope: Option<String>,
    pub state: Option<String>,
    pub nonce: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub prompts: Vec<String>,
    pub max_age: Option<String>,
    pub id_token_hint: Option<String>,
    /// `_ra`: marks the sign-in we sent the user to do, so returning with a fresher session settles the prompt.
    /// Signed: unsigned, a caller could backdate it and satisfy any prompt. Good for five minutes, for the
    /// org, client and browser it was made for.
    pub reauth_marker: Option<String>,
    /// Not a parameter: where the request arrived. The HTTP layer fills it in.
    pub arrival: Arrival,
    /// `_as`: what the account chooser sent the browser back with. Signed and bound to the browser session,
    /// and still checked before it is acted on.
    pub as_marker: Option<String>,
    pub acr_values: Option<String>,
    pub claims: Option<String>,
    pub has_request_object: bool,
    pub has_request_uri: bool,
}

/// The org and the browser an authorize request arrived at. The browser is named by its CSRF token: the one
/// thing that is the same before and after the sign-in a `_ra` marker asks for (the session is a new one).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Arrival {
    pub org_slug: String,
    pub browser: String,
}

/// How long the sign-in a `_ra` marker asks for may take, as the delegation choice marker.
pub const REAUTH_MARKER_TTL: Duration = Duration::from_secs(5 * 60);

pub const AUTHORIZE_PATH: &str = "/oidc/authorize";
pub const CONSENT_PATH: &str = "/oidc/consent";

/// `getParameter`: the first value of a name.
pub fn parameter(pairs: &[(String, String)], name: &str) -> Option<String> {
    pairs
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.clone())
}

/// `getParameter` answers with the first value, so a second `redirect_uri` could be the one a proxy or the
/// client itself reads. Names are compared verbatim, as sent.
pub fn reject_duplicate_parameters(raw_query: Option<&str>) -> Result<()> {
    let mut seen = BTreeSet::new();
    // `String.split` drops trailing empty strings.
    for pair in raw_query
        .iter()
        .flat_map(|query| query.trim_end_matches('&').split('&'))
    {
        let name = pair.split('=').next().unwrap_or_default();
        if !seen.insert(name) {
            bail!(ProtocolError::new(format!("Duplicate query parameter: {name}")));
        }
    }
    Ok(())
}

impl AuthorizeRequest {
    pub fn from(pairs: &[(String, String)]) -> AuthorizeRequest {
        let get = |name: &str| parameter(pairs, name);
        let mut prompts: Vec<String> = Vec::new();
        for prompt in words(&get("prompt").unwrap_or_default()) {
            if !prompts.iter().any(|kept| kept == prompt) {
                prompts.push(prompt.to_string());
            }
        }
        AuthorizeRequest {
            client_id: get("client_id"),
            redirect_uri: get("redirect_uri"),
            response_type: get("response_type"),
            response_mode: get("response_mode"),
            scope: get("scope"),
            state: get("state"),
            nonce: get("nonce"),
            code_challenge: get("code_challenge"),
            code_challenge_method: get("code_challenge_method"),
            prompts,
            max_age: get("max_age"),
            id_token_hint: get("id_token_hint"),
            reauth_marker: get("_ra"),
            arrival: Arrival::default(),
            as_marker: get("_as"),
            acr_values: get("acr_values"),
            claims: get("claims"),
            has_request_object: !is_blank(get("request").as_deref()),
            has_request_uri: !is_blank(get("request_uri").as_deref()),
        }
    }

    fn has_prompt(&self, prompt: &str) -> bool {
        self.prompts.iter().any(|p| p == prompt)
    }

    pub fn wants_no_interaction(&self) -> bool {
        self.has_prompt("none")
    }

    /// Seconds, or `None` when absent or unparseable; the caller decides which of those is an error.
    fn max_age_seconds(&self) -> Option<u64> {
        self.max_age
            .as_deref()?
            .trim()
            .parse::<i64>()
            .ok()
            .and_then(|seconds| u64::try_from(seconds).ok())
    }

    fn without(&self, removed: &str) -> Vec<&str> {
        self.prompts
            .iter()
            .map(String::as_str)
            .filter(|p| *p != removed)
            .collect()
    }

    /// Where to come back to after signing in. Drops the login prompt and `max_age`: the sign-in about to
    /// happen satisfies both, and leaving either would ask for it again.
    pub fn path_after_login(&self, authenticating_at: Ts, marker: &Marker) -> String {
        let stamp = stamp_reauth(marker, self, authenticating_at);
        format!(
            "{AUTHORIZE_PATH}?{}",
            self.rebuild(&self.without("login"), None, Some(&stamp), None)
        )
    }

    /// Where the account chooser, and setting up or proving a second factor, send the browser back to.
    /// Everything is kept as received: these come after the sign-in gates, so there is nothing left to drop.
    pub fn path_for_chooser(&self) -> String {
        let prompts: Vec<&str> = self.prompts.iter().map(String::as_str).collect();
        format!(
            "{AUTHORIZE_PATH}?{}",
            self.rebuild(&prompts, self.max_age.as_deref(), self.reauth_marker.as_deref(), None)
        )
    }

    /// The consent screen carries the same parameters, so it re-checks the client and redirect URI for
    /// itself rather than trusting what it was handed.
    pub fn consent_path(&self) -> String {
        format!("{CONSENT_PATH}?{}", self.settled_consent_query())
    }

    /// Where to come back to after the consent screen: that answer is what the consent prompt asked for.
    pub fn path_after_consent(&self) -> String {
        format!("{AUTHORIZE_PATH}?{}", self.settled_consent_query())
    }

    /// Carries the chooser's answer along, so the consent screen does not send the person back to the chooser.
    fn settled_consent_query(&self) -> String {
        self.rebuild(
            &self.without("consent"),
            self.max_age.as_deref(),
            self.reauth_marker.as_deref(),
            self.as_marker.as_deref(),
        )
    }

    /// Whether the session counts as the sign-in we sent the user to perform: established since the marker
    /// was stamped, and the marker still stands.
    fn is_satisfied_by(&self, session: &Session, marker: &Marker, now: Ts) -> bool {
        read_reauth(marker, self, now).is_some_and(|stamped_at| !session.authenticated_at.is_before(stamped_at))
    }

    /// What a `_ra` marker of this request signs besides its two instants. Digests, so no value can pose as
    /// the separator.
    fn reauth_binding(&self) -> String {
        let digest = |value: &str| crypto::hex(&crypto::sha256(value.as_bytes()));
        format!(
            "{}|{}|{}",
            self.arrival.org_slug,
            digest(self.client_id.as_deref().unwrap_or_default()),
            digest(&self.arrival.browser)
        )
    }

    fn rebuild(&self, prompts: &[&str], max_age: Option<&str>, marker: Option<&str>, choice: Option<&str>) -> String {
        let prompt = prompts.join(" ");
        let fields = [
            ("client_id", self.client_id.as_deref()),
            ("redirect_uri", self.redirect_uri.as_deref()),
            ("response_type", self.response_type.as_deref()),
            ("response_mode", self.response_mode.as_deref()),
            ("scope", self.scope.as_deref()),
            ("state", self.state.as_deref()),
            ("nonce", self.nonce.as_deref()),
            ("code_challenge", self.code_challenge.as_deref()),
            ("code_challenge_method", self.code_challenge_method.as_deref()),
            ("prompt", Some(prompt.as_str())),
            ("max_age", max_age),
            ("acr_values", self.acr_values.as_deref()),
            ("claims", self.claims.as_deref()),
            ("_ra", marker),
            ("_as", choice),
        ];
        // Percent-encoding with no `+` anywhere: this becomes another parameter's value and is decoded with
        // form rules on the way back, where `+` means space, which `scope` is full of.
        fields
            .iter()
            .filter_map(|(name, value)| value.filter(|v| !v.is_empty()).map(|v| (name, v)))
            .map(|(name, value)| format!("{name}={}", form_encode(value).replace('+', "%20")))
            .collect::<Vec<_>>()
            .join("&")
    }
}

/// `<epoch seconds>.<expires>.<HMAC>`: when we sent the user to authenticate and until when the answer
/// counts. The signature covers `ra|slug|client|browser|seconds|expires`, so a marker works for one org, one
/// client and one browser, for five minutes. Stricter than Java, whose marker signs the instant alone.
fn stamp_reauth(marker: &Marker, req: &AuthorizeRequest, at: Ts) -> String {
    let (seconds, expires) = (at.epoch_second(), at.plus(REAUTH_MARKER_TTL).epoch_second());
    let signed = format!("{}|{seconds}|{expires}", req.reauth_binding());
    format!("{seconds}.{expires}.{}", marker.sign(crypto::DOMAIN_REAUTH, &signed))
}

rules! {
    /// A marker that fails any of these reads as absent, which asks for the sign-in again.
    fn reauth_marker(parts: &[&str], signed: bool, now: Ts) -> bool {
        has_three_parts: parts.len() == 3 => return false,
        instants_are_1_to_18_digits: parts[..2].iter().all(|p| (1..=18).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit())) => return false,
        signed_for_this_org_client_and_browser: signed => return false,
        not_expired: parts[1].parse::<i64>().is_ok_and(|expires| expires > now.epoch_second()) => return false,
        _ => true,
    }
}

/// When the request's marker was stamped, or `None` when it is absent, malformed, expired, or not signed by
/// us for this org, client and browser.
fn read_reauth(marker: &Marker, req: &AuthorizeRequest, now: Ts) -> Option<Ts> {
    let parts: Vec<&str> = req.reauth_marker.as_deref()?.split('.').collect();
    let signed = parts.len() == 3
        && marker.is_signature_of(
            crypto::DOMAIN_REAUTH,
            &format!("{}|{}|{}", req.reauth_binding(), parts[0], parts[1]),
            parts[2],
        );
    if !reauth_marker(&parts, signed, now) {
        return None;
    }
    Ts::from_epoch_second(parts[0].parse().ok()?).ok()
}

/// The `acr` a client asked for: voluntary values from `acr_values`, and from `claims.id_token.acr` values
/// that are essential when it says so (OIDC Core 5.5.1.1). Every `acr` this provider issues means a second
/// factor, so an essential `acr` without values asks for one too.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct RequestedAcr {
    voluntary: Vec<String>,
    claimed: Vec<String>,
    essential: bool,
}

impl RequestedAcr {
    /// `None` when `claims` is not a JSON object, or its `id_token.acr` breaks OIDC Core 5.5.1, which the
    /// caller refuses as a malformed request: read leniently, `values` sent as a string would turn an
    /// essential request for REFEDS into one for any `acr`.
    pub fn parse(acr_values: Option<&str>, claims: Option<&str>) -> Option<RequestedAcr> {
        let voluntary: Vec<String> = words(acr_values.unwrap_or_default())
            .into_iter()
            .map(String::from)
            .collect();
        let plain = RequestedAcr {
            voluntary: voluntary.clone(),
            ..RequestedAcr::default()
        };
        if is_blank(claims) {
            return Some(plain);
        }
        let tree: Value = serde_json::from_str(claims?).ok()?;
        // `"acr": null` asks for it with no particulars, as OIDC Core 5.5 allows.
        let acr = match tree
            .as_object()?
            .get("id_token")
            .and_then(|id_token| id_token.get("acr"))
        {
            None | Some(Value::Null) => return Some(plain),
            Some(acr) => acr.as_object()?,
        };
        let strings = |node: &Value| {
            node.as_array().and_then(|items| {
                items
                    .iter()
                    .map(|v| v.as_str().map(String::from))
                    .collect::<Option<Vec<_>>>()
            })
        };
        let mut claimed = match acr.get("values") {
            None => Vec::new(),
            Some(values) => strings(values)?,
        };
        if let Some(one) = acr.get("value") {
            claimed.push(one.as_str()?.to_string());
        }
        let essential = match acr.get("essential") {
            None => false,
            Some(flag) => flag.as_bool()?,
        };
        Some(RequestedAcr {
            voluntary,
            claimed,
            essential,
        })
    }

    /// Claimed values first: a voluntary preference cannot outrank an essential one.
    fn first_issued(&self) -> Option<&str> {
        self.claimed
            .iter()
            .chain(&self.voluntary)
            .map(String::as_str)
            .find(|acr| MULTI_FACTOR_ACRS.contains(acr))
    }

    pub fn demands_second_factor(&self) -> bool {
        self.first_issued().is_some() || self.essential && self.claimed.is_empty()
    }

    /// An essential request naming only values this provider never issues: OIDC Core says to fail the sign-in.
    pub fn is_unmet(&self) -> bool {
        self.essential
            && !self.claimed.is_empty()
            && !self.claimed.iter().any(|acr| MULTI_FACTOR_ACRS.contains(&acr.as_str()))
    }

    /// The value the ID token answers with: the first one asked for that we issue, PAPE when none is.
    pub fn multi_factor_acr(&self) -> &str {
        self.first_issued().unwrap_or(MULTI_FACTOR_ACR)
    }
}

const FORM_POST: &str = "form_post";
const RESPONSE_MODES: [&str; 2] = ["query", FORM_POST];

/// `FormPost` is OAuth 2.0 Form Post Response Mode.
#[derive(Clone, Debug, PartialEq)]
pub enum Delivery {
    Redirect(String),
    FormPost {
        action: String,
        fields: Vec<(String, String)>,
    },
}

/// Builds the answer the browser carries back. Only ever called with a redirect URI already matched
/// against the client's registered list: this assembles, it does not decide.
fn authorize_response(req: &AuthorizeRequest, answer: &[(&str, &str)], issuer: &str) -> Delivery {
    let redirect_uri = req.redirect_uri.as_deref().unwrap_or_default();
    let mut params: Vec<(&str, &str)> = answer.to_vec();
    // Byte for byte, and only when the client sent one: an empty state= reads as a value it chose.
    if let Some(state) = req.state.as_deref() {
        params.push(("state", state));
    }
    // RFC 9207: a client registered with two organizations cannot otherwise tell which one answered, and
    // could be tricked into presenting the wrong secret.
    params.push(("iss", issuer));
    // The address becomes a form's action, where a script URL would run; a Location header never runs one.
    // Registration allows only web addresses, a restored backup may hold anything.
    let is_web_address = uri_parts(redirect_uri)
        .is_some_and(|uri| ["http", "https"].contains(&uri.scheme.to_ascii_lowercase().as_str()));
    if req.response_mode.as_deref() == Some(FORM_POST) && is_web_address {
        return Delivery::FormPost {
            action: redirect_uri.to_string(),
            fields: params
                .iter()
                .map(|(name, value)| (name.to_string(), value.to_string()))
                .collect(),
        };
    }
    let query: Vec<String> = params
        .iter()
        .map(|(name, value)| format!("{name}={}", form_encode(value)))
        .collect();
    let separator = if redirect_uri.contains('?') { '&' } else { '?' };
    Delivery::Redirect(format!("{redirect_uri}{separator}{}", query.join("&")))
}

// ---- authorize: the checks ----------------------------------------------------------------------------------------

/// The client a request names and its application, once both are known to exist.
#[derive(Clone, Debug)]
pub struct Target {
    pub client: Client,
    pub application: App,
}

/// An unknown client has no application to record against, so these failures stay in the log.
fn resolve_client(db: &Connection, req: &AuthorizeRequest) -> Result<Target> {
    let Some(client_id) = req.client_id.as_deref().filter(|id| !id.trim().is_empty()) else {
        bail!(ProtocolError::new("Authorization request without client_id"));
    };
    let Some(client) = client_by_client_id(db, client_id)? else {
        bail!(ProtocolError::new(format!("Unknown client_id: {client_id}")));
    };
    match applications::find_by_id(db, client.application_id)? {
        Some(application) if application.kind == AppKind::Oidc => Ok(Target { client, application }),
        _ => bail!(ProtocolError::new(format!(
            "Client {client_id} has no OIDC application"
        ))),
    }
}

rules! {
    /// Steps that must never redirect: until these hold, we do not know whose address that is, or nobody has
    /// vouched for it. A disabled application gets nothing sent to its address: a client that registered
    /// itself starts disabled, and its redirect URIs are whatever its author chose (RFC 9700 4.11.2).
    fn redirect_target(req: &AuthorizeRequest, target: &Target, registered: &[RedirectUri]) -> Result<(), ProtocolError> {
        application_active:      target.application.is_active()
            => ProtocolError::shown(
                format!("Sign-in refused for client {}: the application is disabled. Fix: enable it on the application page.", target.client.client_id),
                "This application is turned off. Contact its administrator."),
        redirect_uri_present:    !is_blank(req.redirect_uri.as_deref())
            => ProtocolError::shown(
                format!("Authorization request from client {} has no redirect_uri. Fix: configure the client to send redirect_uri.", target.client.client_id),
                "The application did not say where to send you back to. Contact its administrator."),
        redirect_uri_registered: is_registered(registered, req.redirect_uri.as_deref())
            => ProtocolError::shown(
                format!("Unregistered redirect_uri for client {}: {}. Fix: add it under \"Redirect URIs\" on the Relying Party (RP) tab; it must match exactly, path and query included.", target.client.client_id, req.redirect_uri.as_deref().unwrap_or_default()),
                "That return address is not registered for this application. Contact its administrator."),
    }
}

fn require_registered_redirect(db: &Connection, req: &AuthorizeRequest, target: &Target) -> Result<(), ProtocolError> {
    let registered =
        registered_uris(db, UriList::Redirect, target.client.id).map_err(|e| ProtocolError::new(format!("{e:#}")))?;
    redirect_target(req, target, &registered)
}

/// The client and its application, with the redirect URI proven to be the client's. The consent screen
/// re-runs it rather than trusting the parameters it was handed.
pub fn resolve_target(db: &Connection, req: &AuthorizeRequest) -> Result<Target> {
    let target = resolve_client(db, req)?;
    require_registered_redirect(db, req, &target)?;
    Ok(target)
}

/// Why a request is refused at the client's address: the code it gets, and the reason its admin sees.
#[derive(Debug, PartialEq)]
pub struct ParameterProblem(pub OidcError, pub String);

fn unregistered_scopes<'a>(requested: &'a [String], client: &Client) -> Vec<&'a str> {
    requested
        .iter()
        .map(String::as_str)
        .filter(|scope| !client.has_scope(scope))
        .collect()
}

rules! {
    /// Everything from here answers at the client's address (Java AuthorizeService.parameterProblem).
    fn authorize_parameters(req: &AuthorizeRequest, target: &Target, acr: Option<&RequestedAcr>, requested: &[String]) -> Result<(), ParameterProblem> {
        // OIDC Core 6.1: a request object carries its own parameters, so ignoring it would answer another request.
        request_object_absent:   !req.has_request_object
            => ParameterProblem(OidcError::RequestNotSupported, "The client sent a request object (the request parameter), which is not supported. Fix: configure the client to send plain query parameters.".into()),
        request_uri_absent:      !req.has_request_uri
            => ParameterProblem(OidcError::RequestUriNotSupported, "The client sent request_uri, which is not supported. Fix: configure the client to send plain query parameters.".into()),
        response_type_present:   !is_blank(req.response_type.as_deref())
            => ParameterProblem(OidcError::InvalidRequest, "Authorization request has no response_type. Fix: configure the client to send response_type=code.".into()),
        response_type_is_code:   req.response_type.as_deref() == Some("code")
            => ParameterProblem(OidcError::UnsupportedResponseType, format!("response_type {} is not supported; only code is. Fix: switch the client to the authorization code flow.", req.response_type.as_deref().unwrap_or_default())),
        response_mode_is_supported: req.response_mode.as_deref().is_none_or(|mode| RESPONSE_MODES.contains(&mode))
            => ParameterProblem(OidcError::InvalidRequest, format!("response_mode {} is not supported; only query and form_post are. Fix: remove response_mode from the client's settings or set it to one of those.", req.response_mode.as_deref().unwrap_or_default())),
        // RFC: `none` cannot be combined, because every other value asks for the UI it forbids.
        prompt_none_stands_alone: !(req.wants_no_interaction() && req.prompts.len() > 1)
            => ParameterProblem(OidcError::InvalidRequest, "prompt=none was combined with other prompt values. Fix: configure the client to send prompt=none on its own.".into()),
        max_age_is_whole_seconds: req.max_age.is_none() || req.max_age_seconds().is_some()
            => ParameterProblem(OidcError::InvalidRequest, format!("max_age {} is not a whole number of seconds. Fix: correct max_age in the client's settings.", req.max_age.as_deref().unwrap_or_default())),
        claims_well_formed:      acr.is_some()
            => ParameterProblem(OidcError::InvalidRequest, "claims is not a JSON object, or its id_token.acr breaks OIDC Core 5.5.1: essential must be a boolean, value a string and values an array of strings. Fix: send claims such as {\"id_token\":{\"acr\":{\"essential\":true,\"values\":[\"https://refeds.org/profile/mfa\"]}}}.".into()),
        essential_acr_is_issued: !acr.is_some_and(RequestedAcr::is_unmet)
            => ParameterProblem(OidcError::UnmetAuthenticationRequirements, format!("An essential acr was requested from [{}], and this provider issues only [{}]. Fix: request one of those, or make acr voluntary.", acr.map(|a| a.claimed.join(", ")).unwrap_or_default(), MULTI_FACTOR_ACRS.join(", "))),
        scope_includes_openid:   requested.iter().any(|scope| scope == "openid")
            => ParameterProblem(OidcError::InvalidScope, format!("Requested scope \"{}\" does not include openid. Fix: add openid to the scopes the client asks for.", requested.join(" "))),
        // Registered scopes are the ceiling: asking for more at request time must not widen anything.
        scopes_registered:       unregistered_scopes(requested, &target.client).is_empty()
            => ParameterProblem(OidcError::InvalidScope, format!("Client asked for scope(s) {} that are not allowed for it. Fix: tick them under \"Scopes\" on the Relying Party (RP) tab, or stop the client asking for them.", unregistered_scopes(requested, &target.client).join(" "))),
        pkce_sent_when_required: !is_blank(req.code_challenge.as_deref()) || !target.client.must_use_pkce()
            => ParameterProblem(OidcError::InvalidRequest, "Client sent no PKCE code_challenge, which this client must. Fix: turn on PKCE (S256) in the client; a confidential client can instead have \"Require PKCE\" turned off on the Relying Party (RP) tab.".into()),
        // RFC 7636 makes an absent method mean `plain`, and we advertise only S256: silence is a mismatch
        // to reject, not to quietly upgrade.
        pkce_method_is_s256:     is_blank(req.code_challenge.as_deref()) || req.code_challenge_method.as_deref() == Some(S256)
            => ParameterProblem(OidcError::InvalidRequest, format!("code_challenge_method {} is not supported; only S256 is. Fix: set the client's PKCE method to S256.", req.code_challenge_method.as_deref().unwrap_or("null"))),
        pkce_challenge_well_formed: is_blank(req.code_challenge.as_deref()) || pkce_value(req.code_challenge.as_deref().unwrap_or_default(), "code_challenge").is_ok()
            => ParameterProblem(OidcError::InvalidRequest, format!("Invalid PKCE: {}. Fix: the client is building its code_challenge wrongly.", pkce_value(req.code_challenge.as_deref().unwrap_or_default(), "code_challenge").err().unwrap_or_default())),
    }
}

/// What the gate chain reads; gathered before it runs, so the chain itself touches nothing.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct GateFacts {
    /// `prompt=none`: nobody is there to read a page.
    pub silent: bool,
    pub signed_in: bool,
    /// No session, a `prompt=login` or `max_age` the session does not satisfy, or an `id_token_hint` naming someone else.
    pub needs_interaction: bool,
    /// The sign-in is as the person themselves, not as an owner who shared their account.
    pub own_account: bool,
    pub has_group_access: bool,
    /// The application, or the request's `acr`, demands a second factor.
    pub second_factor_wanted: bool,
    pub session_is_multi_factor: bool,
    /// The organization's two-step policy sends this session to set a factor up first.
    pub enrolment_blocks: bool,
    pub must_choose_account: bool,
    pub consent_required: bool,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Gate {
    Refuse(OidcError),
    Login,
    AccessDenied,
    Reauthenticate,
    SecondFactor,
    Enrolment,
    ChooseAccount,
    Consent,
    IssueCode,
}

rules! {
    /// The authorization endpoint's gates (Java AuthorizeService.handle). Three orderings are load-bearing:
    /// nothing redirects before the redirect URI matched the client's list (done before this chain);
    /// `prompt=none` is answered before any sign-in; a forced re-authentication comes after the access check,
    /// or the screen itself tells a linking page who is signed in.
    pub fn authorize_gate(f: &GateFacts) -> Gate {
        silent_check_needs_no_sign_in: !(f.silent && f.needs_interaction)          => return Gate::Refuse(OidcError::LoginRequired),
        signed_in:                     f.signed_in                                 => return Gate::Login,
        group_grants_access:           !f.own_account || f.has_group_access        => return Gate::AccessDenied,
        authentication_fresh_enough:   !f.needs_interaction                        => return Gate::Reauthenticate,
        // The application first: its demand cannot be skipped, so the policy's page would only lead back to it.
        second_factor_proved:          !f.second_factor_wanted || f.session_is_multi_factor => return Gate::SecondFactor,
        second_factor_set_up:          !f.enrolment_blocks                         => return Gate::Enrolment,
        account_chosen:                !f.must_choose_account                      => return Gate::ChooseAccount,
        consent_given:                 !f.consent_required                         => return Gate::Consent,
        _ => Gate::IssueCode,
    }
}

/// What the authorization endpoint decided: a redirect, except when the answer is for the person in front of it.
#[derive(Clone, Debug, PartialEq)]
pub enum AuthorizeOutcome {
    /// Back to the application's registered address, carrying either a code or an error.
    Deliver(Delivery),
    /// To our own sign-in page. `reauthenticate` shows the form to someone already signed in.
    LoginRequired {
        next_path: String,
        reauthenticate: bool,
    },
    /// To our own page for setting up a second factor, which comes back to `next_path` afterwards.
    EnrolmentRequired {
        next_path: String,
    },
    /// The application asked for a second factor the session has not proved: someone with a factor signs in
    /// again, someone without one sets one up, then `next_path`.
    SecondFactorRequired {
        app_slug: String,
        next_path: String,
    },
    ConsentRequired(String),
    /// To our own account chooser; the path is complete and already encoded.
    ChooseAccount(String),
    /// Shown on the spot to a signed-in user no group lets in: sent back as an error, the application just
    /// starts the sign-in again. `next_path` replays this request after signing in as someone else.
    AccessDenied {
        application_name: String,
        signed_in_as: String,
        next_path: String,
    },
}

/// Who and where from, for the activity feed.
#[derive(Clone, Copy)]
struct Caller<'a> {
    session: Option<&'a Session>,
    source_ip: &'a str,
}

impl Provider {
    fn deliver_error(&self, req: &AuthorizeRequest, error: OidcError) -> AuthorizeOutcome {
        AuthorizeOutcome::Deliver(self.refusal(req, error))
    }

    /// The refusal for the client, once [`resolve_target`] has confirmed the redirect URI belongs to it.
    fn refusal(&self, req: &AuthorizeRequest, error: OidcError) -> Delivery {
        authorize_response(
            req,
            &[("error", error.code()), ("error_description", error.description())],
            &self.issuer,
        )
    }

    fn record_sign_in_rejection(&self, target: &Target, caller: Caller<'_>, detail: &str, now: Ts) {
        let user = caller.session.map(|session| &session.user);
        self.record_rejection(
            &Rejection {
                application_id: target.application.id,
                kind: AuthEventKind::SignIn,
                user_id: user.map(|user| user.id),
                subject: Some(user.map_or("anonymous", |user| user.login.as_str())),
                source_ip: Some(caller.source_ip),
                detail: &format!("OIDC sign-in rejected: {detail}"),
                acting_user_id: None,
            },
            now,
        );
    }

    /// `GET /oidc/authorize`. `Err` holding a [`ProtocolError`] is the one situation where the browser must be
    /// shown an error page instead: the request cannot be answered at the client's address.
    pub fn authorize(
        &self,
        req: &AuthorizeRequest,
        session: Option<&Session>,
        source_ip: &str,
        marker: &Marker,
        now: Ts,
    ) -> Result<AuthorizeOutcome> {
        let caller = Caller { session, source_ip };
        let target = self.read(|db| resolve_client(db, req))?;
        if let Err(unregistered) = self.read(|db| Ok(require_registered_redirect(db, req, &target)))? {
            self.record_sign_in_rejection(&target, caller, &unregistered.message, now);
            return Err(unregistered.into());
        }
        let acr = RequestedAcr::parse(req.acr_values.as_deref(), req.claims.as_deref());
        let granted = parse_requested_scopes(req.scope.as_deref());
        if let Err(ParameterProblem(error, reason)) = authorize_parameters(req, &target, acr.as_ref(), &granted) {
            self.record_sign_in_rejection(&target, caller, &reason, now);
            return Ok(self.deliver_error(req, error));
        }
        let acr = acr.unwrap_or_default();
        let delegation = self.decide_delegation(req, &target, session, marker, now)?;
        let mut facts = self.gate_facts(req, &target, session, &delegation, (&acr, &granted), marker, now)?;
        // Asked only once every earlier gate holds, as Java did: the first "yes" starts the user's deadline.
        let reached = !matches!(
            authorize_gate(&facts),
            Gate::Refuse(_) | Gate::Login | Gate::AccessDenied | Gate::Reauthenticate | Gate::SecondFactor
        );
        if let (true, Some(session)) = (reached, session) {
            facts.enrolment_blocks = crate::mfa::enrolment_blocks_blocking(&self.org, session, now)?;
        }
        let silent_refusal = |error| Ok(self.deliver_error(req, error));
        let after_login = || req.path_after_login(now, marker);
        match (authorize_gate(&facts), session) {
            (Gate::Refuse(error), _) => silent_refusal(error),
            (Gate::Login, _) | (_, None) => Ok(AuthorizeOutcome::LoginRequired {
                next_path: after_login(),
                reauthenticate: false,
            }),
            (Gate::AccessDenied, Some(session)) => {
                self.record_event(
                    &target,
                    &session.user,
                    (AuthResult::Denied, "no group grants access"),
                    source_ip,
                    now,
                )?;
                // A silent check has nobody to read a page, so only it gets the refusal at the client's address.
                if facts.silent {
                    return silent_refusal(OidcError::AccessDenied);
                }
                Ok(AuthorizeOutcome::AccessDenied {
                    application_name: target.application.name.clone(),
                    signed_in_as: session.user.login.clone(),
                    next_path: after_login(),
                })
            }
            (Gate::Reauthenticate, _) => Ok(AuthorizeOutcome::LoginRequired {
                next_path: after_login(),
                reauthenticate: true,
            }),
            (Gate::SecondFactor | Gate::Enrolment, _) if facts.silent => silent_refusal(OidcError::InteractionRequired),
            (Gate::SecondFactor, _) => Ok(AuthorizeOutcome::SecondFactorRequired {
                app_slug: target.application.slug.clone(),
                next_path: req.path_for_chooser(),
            }),
            (Gate::Enrolment, _) => Ok(AuthorizeOutcome::EnrolmentRequired {
                next_path: req.path_for_chooser(),
            }),
            (Gate::ChooseAccount, Some(session)) => {
                let usable = match &delegation {
                    DelegationDecision::Choose(usable) => usable.as_slice(),
                    _ => &[],
                };
                Ok(AuthorizeOutcome::ChooseAccount(self.chooser_path(
                    req,
                    &target,
                    Some((session, usable)),
                    now,
                )?))
            }
            (Gate::Consent, _) if facts.silent => silent_refusal(OidcError::ConsentRequired),
            (Gate::Consent, _) => Ok(AuthorizeOutcome::ConsentRequired(req.consent_path())),
            (Gate::IssueCode, Some(session)) => {
                let grant = CodeGrant {
                    req,
                    target: &target,
                    session,
                    scopes: &granted,
                    multi_factor_acr: acr.multi_factor_acr(),
                };
                match delegation {
                    DelegationDecision::Act(chosen) => self.issue_code_as_owner(&grant, &chosen, source_ip, now),
                    _ => self.issue_code(&grant, source_ip, now),
                }
            }
        }
    }

    /// `prompt=none` never reaches the chooser and never acts as anyone else: it cannot show a page, and a
    /// marker on it is ignored rather than honoured.
    fn decide_delegation(
        &self,
        req: &AuthorizeRequest,
        target: &Target,
        session: Option<&Session>,
        marker: &Marker,
        now: Ts,
    ) -> Result<DelegationDecision> {
        let Some(session) = session.filter(|_| !req.wants_no_interaction()) else {
            return Ok(DelegationDecision::Own);
        };
        let application_id = target.application.id;
        self.read(|db| {
            let usable = usable_delegations_for_sign_in(db, session.user.id, application_id, now)?;
            let choice = read_delegation_choice(
                marker,
                (self.org.slug(), session.session_token_id),
                req.as_marker.as_deref(),
                now,
            );
            let has_own_access = applications::user_has_access(db, application_id, session.user.id)?;
            Ok(decide_delegation(usable, choice, has_own_access))
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn gate_facts(
        &self,
        req: &AuthorizeRequest,
        target: &Target,
        session: Option<&Session>,
        delegation: &DelegationDecision,
        (acr, granted): (&RequestedAcr, &[String]),
        marker: &Marker,
        now: Ts,
    ) -> Result<GateFacts> {
        let silent = req.wants_no_interaction();
        let own_account = matches!(delegation, DelegationDecision::Own);
        let Some(session) = session else {
            return Ok(GateFacts {
                silent,
                needs_interaction: true,
                own_account,
                ..GateFacts::default()
            });
        };
        let matches_hint = self.signed_in_person_matches_hint(req, session, delegation, now)?;
        let second_factor_wanted = target.application.require_two_step || acr.demands_second_factor();
        let (application_id, client) = (target.application.id, &target.client);
        self.read(|db| {
            let consent_required = req.has_prompt("consent")
                || client.require_consent && {
                    let owner = match delegation {
                        DelegationDecision::Act(usable) => Some(usable.owner.id),
                        _ => None,
                    };
                    // A stored grant narrower than what is now requested does not count.
                    !find_consent(db, client.id, session.user.id, owner)?.is_some_and(|stored| covers(&stored, granted))
                };
            Ok(GateFacts {
                silent,
                signed_in: true,
                needs_interaction: session_needs_interaction(req, session, marker, now) || !matches_hint,
                own_account,
                has_group_access: applications::user_has_access(db, application_id, session.user.id)?,
                second_factor_wanted,
                session_is_multi_factor: sessions::is_multi_factor(&sessions::methods_of(
                    db,
                    session.session_token_id,
                )?),
                enrolment_blocks: false,
                must_choose_account: matches!(delegation, DelegationDecision::Choose(_)),
                consent_required,
            })
        })
    }

    /// A hint we cannot read is ignored rather than refused: its signing key may be long rotated out, and
    /// omitting the parameter buys the caller the same anyway.
    fn signed_in_person_matches_hint(
        &self,
        req: &AuthorizeRequest,
        session: &Session,
        delegation: &DelegationDecision,
        now: Ts,
    ) -> Result<bool> {
        if is_blank(req.id_token_hint.as_deref()) || matches!(delegation, DelegationDecision::Choose(_)) {
            return Ok(true);
        }
        let Some(hint) = self.read_hint(req.id_token_hint.as_deref(), now)? else {
            return Ok(true);
        };
        // The person the application knows is the owner, when the sign-in is as the owner.
        let shown_as = match delegation {
            DelegationDecision::Act(usable) => usable.owner.id,
            _ => session.user.id,
        };
        Ok(Some(self.read(|db| subject_for(db, shown_as))?) == hint.subject)
    }

    /// The chooser, starting on the row an `id_token_hint` points at when there is one: the owner of a
    /// usable delegation, or the signed-in person for their own row. It only decides which row starts
    /// selected; a hint that is unreadable or names anyone else changes nothing.
    fn chooser_path(
        &self,
        req: &AuthorizeRequest,
        target: &Target,
        hinted: Option<(&Session, &[UsableDelegation])>,
        now: Ts,
    ) -> Result<String> {
        let plain = format!(
            "/delegation/choose?app={}&next={}",
            encode_query_param(&target.application.slug),
            encode_query_param(&req.path_for_chooser())
        );
        let (Some((session, usable)), false) = (hinted, is_blank(req.id_token_hint.as_deref())) else {
            return Ok(plain);
        };
        let Some(subject) = self
            .read_hint(req.id_token_hint.as_deref(), now)?
            .and_then(|hint| hint.subject)
        else {
            return Ok(plain);
        };
        let row = self.read(|db| {
            if subject_for(db, session.user.id)? == subject {
                return Ok(Some("self".to_string()));
            }
            for candidate in usable {
                if subject_for(db, candidate.owner.id)? == subject {
                    return Ok(Some(candidate.id.to_string()));
                }
            }
            Ok(None)
        })?;
        Ok(row.map_or(plain.clone(), |row| format!("{plain}&as={}", encode_query_param(&row))))
    }

    fn record_event(
        &self,
        target: &Target,
        user: &User,
        (result, detail): (AuthResult, &str),
        source_ip: &str,
        now: Ts,
    ) -> Result<()> {
        self.write(|tx| {
            note_event(
                tx,
                &AuthEvent {
                    application_id: target.application.id,
                    user_id: Some(user.id),
                    subject: Some(&user.login),
                    kind: AuthEventKind::SignIn,
                    result,
                    source_ip: Some(source_ip),
                    detail: Some(detail),
                    acting_user_id: None,
                },
                now,
            )
        })
    }

    /// Run for the errors: everything that can fail must fail before a code exists, because the token
    /// endpoint has no way to tell the user why it could not finish.
    fn require_issuable(&self, user: &User, target: &Target, granted: &[String], now: Ts) -> Result<()> {
        self.signer(now)?;
        self.read(|db| {
            subject_for(db, user.id)?;
            claims_for_scopes(db, (user, &self.issuer), (target.application.id, target.client.id), granted).map(|_| ())
        })
    }

    fn issue_code(&self, grant: &CodeGrant<'_>, source_ip: &str, now: Ts) -> Result<AuthorizeOutcome> {
        let (target, user) = (grant.target, &grant.session.user);
        if let Err(not_issuable) = self.require_issuable(user, target, grant.scopes, now) {
            self.record_event(
                target,
                user,
                (AuthResult::Error, &format!("{not_issuable:#}")),
                source_ip,
                now,
            )?;
            return Ok(self.deliver_error(grant.req, OidcError::ServerError));
        }
        let code = self.write(|tx| insert_code(tx, grant, user.id, None, now))?;
        self.record_event(
            target,
            user,
            (AuthResult::Ok, "oidc authorization code issued"),
            source_ip,
            now,
        )?;
        Ok(self.deliver_code(grant.req, &code))
    }

    fn deliver_code(&self, req: &AuthorizeRequest, code: &str) -> AuthorizeOutcome {
        AuthorizeOutcome::Deliver(authorize_response(req, &[("code", code)], &self.issuer))
    }

    /// The code is for the owner's account, the session is the delegate's. The delegation is checked again
    /// in the transaction that writes the code, so a revoke that lands between the chooser and here cannot
    /// be outrun, and the code, the audit rows and that check commit or fail together.
    fn issue_code_as_owner(
        &self,
        grant: &CodeGrant<'_>,
        chosen: &UsableDelegation,
        source_ip: &str,
        now: Ts,
    ) -> Result<AuthorizeOutcome> {
        let (target, actor, owner) = (grant.target, &grant.session.user, &chosen.owner);
        if let Err(not_issuable) = self.require_issuable(owner, target, grant.scopes, now) {
            let detail = format!("{not_issuable:#} (signed in by {})", actor.login);
            self.write(|tx| {
                note_event(
                    tx,
                    &acting_event(target, owner, actor, (AuthResult::Error, &detail), source_ip),
                    now,
                )
            })?;
            return Ok(self.deliver_error(grant.req, OidcError::ServerError));
        }
        let issued = self.write(|tx| {
            let current = find_usable_delegation(tx, chosen.id, target.application.id, now)?;
            let Some(current) = current.filter(|current| current.delegate_user_id == actor.id) else {
                return Ok(None);
            };
            let code = insert_code(tx, grant, owner.id, Some(current.id), now)?;
            record_delegated_sign_in(tx, &current, Some(source_ip), now)?;
            let detail = format!("oidc authorization code issued (signed in by {})", actor.login);
            note_event(
                tx,
                &acting_event(target, owner, actor, (AuthResult::Ok, &detail), source_ip),
                now,
            )?;
            Ok(Some((code, current)))
        })?;
        match issued {
            Some((code, used)) => {
                crate::delegation::announce_signed_in(&self.org, &used, Some(source_ip));
                Ok(self.deliver_code(grant.req, &code))
            }
            None => Ok(AuthorizeOutcome::ChooseAccount(
                self.chooser_path(grant.req, target, None, now)?,
            )),
        }
    }
}

/// `owner` is who the application is told about, `actor` who actually signed in.
fn acting_event<'a>(
    target: &Target,
    owner: &'a User,
    actor: &User,
    (result, detail): (AuthResult, &'a str),
    source_ip: &'a str,
) -> AuthEvent<'a> {
    AuthEvent {
        application_id: target.application.id,
        user_id: Some(owner.id),
        subject: Some(&owner.login),
        kind: AuthEventKind::SignIn,
        result,
        source_ip: Some(source_ip),
        detail: Some(detail),
        acting_user_id: Some(actor.id),
    }
}

fn session_needs_interaction(req: &AuthorizeRequest, session: &Session, marker: &Marker, now: Ts) -> bool {
    let satisfied = req.is_satisfied_by(session, marker, now);
    if req.has_prompt("login") && !satisfied {
        return true;
    }
    match req.max_age_seconds() {
        Some(max_age) if !satisfied => session
            .authenticated_at
            .is_before(now.minus(Duration::from_secs(max_age.min(u32::MAX as u64)))),
        _ => false,
    }
}

// ---- authorization codes: 60 seconds, single use, only the hash stored ------------------------------------------

/// What the authorization endpoint decided, captured so the token endpoint can honour it without a session.
struct CodeGrant<'a> {
    req: &'a AuthorizeRequest,
    target: &'a Target,
    /// The session of whoever is at the keyboard: the delegate's, for a delegated sign-in.
    session: &'a Session,
    scopes: &'a [String],
    multi_factor_acr: &'a str,
}

row! {
    /// A redeemed authorization code. Everything the token endpoint needs was captured at issue time, because
    /// that endpoint is called server to server and has no session to consult.
    pub struct AuthorizationCode {
        pub id: i64,
        pub oidc_client_id: i64,
        pub user_id: i64,
        pub session_token_id: i64,
        pub redirect_uri: String,
        pub scopes: String,
        pub nonce: Option<String>,
        pub code_challenge: Option<String>,
        pub code_challenge_method: Option<String>,
        pub auth_time: Ts,
        pub issued_at: Ts,
        /// The delegation this sign-in acts under, or `None` for the person's own sign-in.
        pub delegation_id: Option<i64>,
        pub multi_factor_acr: String,
    }
}

/// Stores a fresh code for `user_id` and returns its plaintext, which from here exists only in the redirect
/// we are about to send. Nothing owns this table, so pruning rides along.
fn insert_code(
    tx: &Transaction<'_>,
    grant: &CodeGrant<'_>,
    user_id: i64,
    delegation_id: Option<i64>,
    now: Ts,
) -> Result<String> {
    let code = crypto::token();
    exec(
        tx,
        "DELETE FROM oidc_authorization_codes WHERE issued_at < ?1",
        [now.minus(CODE_TTL)],
    )?;
    exec(
        tx,
        "INSERT INTO oidc_authorization_codes (code_hash, oidc_client_id, user_id, session_token_id, redirect_uri,
            scopes, nonce, code_challenge, code_challenge_method, auth_time, issued_at, delegation_id, multi_factor_acr)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
        params![
            crypto::token_hash(&code),
            grant.target.client.id,
            user_id,
            grant.session.session_token_id,
            grant.req.redirect_uri,
            grant.scopes.join(" "),
            grant.req.nonce,
            grant.req.code_challenge,
            grant.req.code_challenge_method,
            grant.session.authenticated_at,
            now,
            delegation_id,
            grant.multi_factor_acr
        ],
    )?;
    Ok(code)
}

/// Burns the code and returns what it granted, destructive whatever happens next. Deletes and returns in one
/// statement: a SELECT then DELETE lets two concurrent redemptions both find the row and both mint tokens.
/// `None` when the code is unknown, expired, or already spent.
fn redeem_code(tx: &Transaction<'_>, presented: &str, now: Ts) -> Result<Option<AuthorizationCode>> {
    one(
        tx,
        "DELETE FROM oidc_authorization_codes WHERE code_hash = ?1 AND issued_at >= ?2
         RETURNING id, oidc_client_id, user_id, session_token_id, redirect_uri, scopes, nonce, code_challenge,
            code_challenge_method, auth_time, issued_at, delegation_id, multi_factor_acr",
        params![crypto::token_hash(presented), now.minus(CODE_TTL)],
    )
}

// ---- consent: what a user agreed to release, so the question is asked once --------------------------------------

/// The scopes of the stored grant: the person's own (`owner` none), or the delegate's for sign-ins as that owner.
fn find_consent(db: &Connection, client_row_id: i64, user_id: i64, owner: Option<i64>) -> Result<Option<String>> {
    scalar(
        db,
        "SELECT scopes FROM oidc_consents WHERE oidc_client_id = ?1 AND user_id = ?2 AND acting_for_user_id IS ?3",
        params![client_row_id, user_id, owner],
    )
}

/// Whether a stored consent already covers everything now being asked for.
fn covers(stored: &str, requested: &[String]) -> bool {
    let stored = words(stored);
    requested.iter().all(|scope| stored.contains(&scope.as_str()))
}

/// Re-consenting to a wider set replaces the narrower record rather than accumulating rows. A consent given
/// as `owner` is recorded for the delegate, who gave it, and used only for their sign-ins as that owner.
fn grant_consent(
    tx: &Transaction<'_>,
    client_row_id: i64,
    user_id: i64,
    owner: Option<i64>,
    scopes: &[&str],
    now: Ts,
) -> Result<()> {
    let conflict = match owner {
        None => "(oidc_client_id, user_id) WHERE acting_for_user_id IS NULL",
        Some(_) => "(oidc_client_id, user_id, acting_for_user_id) WHERE acting_for_user_id IS NOT NULL",
    };
    let sql = format!(
        "INSERT INTO oidc_consents (oidc_client_id, user_id, acting_for_user_id, scopes, granted_at)
         VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT {conflict} DO UPDATE SET scopes = ?4, granted_at = ?5"
    );
    exec(tx, &sql, params![client_row_id, user_id, owner, scopes.join(" "), now])?;
    Ok(())
}

/// The consent screen's content.
#[derive(Clone, Debug, PartialEq)]
pub struct ConsentScreen {
    pub application_name: String,
    /// The owner's login, when the request signs the person in as someone who shared their account.
    pub acting_as: Option<String>,
    pub scopes: Vec<ScopeRelease>,
    /// The query the form posts back with.
    pub query: String,
}

#[derive(Clone, Debug, PartialEq)]
pub enum ConsentAnswer {
    Screen(ConsentScreen),
    Redirect(String),
    Deliver(Delivery),
}

/// Registered scopes are the ceiling here too: this screen has its own address, so without the filter a link
/// asking for more would both show it and store it as a grant.
fn grantable_scopes(req: &AuthorizeRequest, client: &Client) -> Vec<&'static str> {
    let requested = parse_requested_scopes(req.scope.as_deref());
    SCOPES
        .iter()
        .map(|(scope, _)| *scope)
        .filter(|scope| requested.iter().any(|asked| asked == scope) && client.has_scope(scope))
        .collect()
}

impl Provider {
    /// The owner this request signs the person in as, for the consent screen to name and its answer to be
    /// filed under, or `None` when it signs them in as themselves. Reads the same marker and checks the same
    /// delegation as the sign-in does, so the name is only shown to the delegate it was shared with.
    fn acting_as(
        &self,
        db: &Connection,
        req: &AuthorizeRequest,
        target: &Target,
        session: &Session,
        marker: &Marker,
        now: Ts,
    ) -> Result<Option<User>> {
        let choice = read_delegation_choice(
            marker,
            (self.org.slug(), session.session_token_id),
            req.as_marker.as_deref(),
            now,
        );
        let Some(DelegationChoice::AsOwner(delegation_id)) = choice else {
            return Ok(None);
        };
        Ok(find_usable_delegation(db, delegation_id, target.application.id, now)?
            .filter(|usable| usable.delegate_user_id == session.user.id)
            .map(|usable| usable.owner))
    }

    fn sign_in_before_consent(req: &AuthorizeRequest) -> String {
        format!("/login?next={}", encode_query_param(&req.consent_path()))
    }

    /// `GET /oidc/consent`: re-resolves the client and redirect URI itself, rather than becoming a second,
    /// weaker copy of the authorization endpoint's checks.
    pub fn consent_screen(
        &self,
        req: &AuthorizeRequest,
        session: Option<&Session>,
        marker: &Marker,
        now: Ts,
    ) -> Result<ConsentAnswer> {
        self.read(|db| {
            let target = resolve_target(db, req)?;
            let Some(session) = session else {
                return Ok(ConsentAnswer::Redirect(Provider::sign_in_before_consent(req)));
            };
            Ok(ConsentAnswer::Screen(ConsentScreen {
                application_name: target.application.name.clone(),
                acting_as: self
                    .acting_as(db, req, &target, session, marker, now)?
                    .map(|owner| owner.login),
                scopes: describe_scopes(db, target.client.id, &grantable_scopes(req, &target.client))?,
                query: req.settled_consent_query(),
            }))
        })
    }

    /// `POST /oidc/consent`: where to send the browser next. A refusal is the client's answer, so it goes to
    /// the client, at the address just re-checked.
    pub fn consent_decision(
        &self,
        req: &AuthorizeRequest,
        session: Option<&Session>,
        allow: bool,
        marker: &Marker,
        now: Ts,
    ) -> Result<ConsentAnswer> {
        self.write(|tx| {
            let target = resolve_target(tx, req)?;
            let Some(session) = session else {
                return Ok(ConsentAnswer::Redirect(Provider::sign_in_before_consent(req)));
            };
            if !allow {
                return Ok(ConsentAnswer::Deliver(self.refusal(req, OidcError::AccessDenied)));
            }
            let owner = self.acting_as(tx, req, &target, session, marker, now)?;
            // False when the request carries an account pick that no longer holds: the marker expired or is
            // not ours, or the share behind it ended. Nothing is stored then, so a consent cannot land on the
            // person's own sign-ins after a screen that named an owner; the authorize endpoint asks again.
            let choice = read_delegation_choice(
                marker,
                (self.org.slug(), session.session_token_id),
                req.as_marker.as_deref(),
                now,
            );
            let pick_holds = req.as_marker.is_none()
                || match choice {
                    None => false,
                    Some(DelegationChoice::Own) => true,
                    Some(DelegationChoice::AsOwner(_)) => owner.is_some(),
                };
            if pick_holds {
                let scopes = grantable_scopes(req, &target.client);
                grant_consent(
                    tx,
                    target.client.id,
                    session.user.id,
                    owner.map(|owner| owner.id),
                    &scopes,
                    now,
                )?;
            }
            Ok(ConsentAnswer::Redirect(req.path_after_consent()))
        })
    }
}

// ---- token endpoint: the request and client authentication ------------------------------------------------------

/// One call to the token endpoint, including however the client chose to identify itself.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct TokenRequest {
    pub grant_type: Option<String>,
    pub code: Option<String>,
    pub redirect_uri: Option<String>,
    pub code_verifier: Option<String>,
    pub refresh_token: Option<String>,
    pub device_code: Option<String>,
    pub client_id_param: Option<String>,
    pub client_secret_param: Option<String>,
    pub authorization_header: Option<String>,
    pub source_ip: String,
}

/// `from_header` decides whether a rejection answers with `WWW-Authenticate`.
#[derive(Clone, Debug, PartialEq)]
pub struct ClientCredentials {
    pub client_id: Option<String>,
    pub secret: Option<String>,
    pub from_header: bool,
}

/// `URLDecoder.decode`; a value that is not form-encoded is taken as it is.
fn form_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        match bytes[at] {
            b'+' => out.push(b' '),
            b'%' => {
                let hex = value
                    .get(at + 1..at + 3)
                    .and_then(|pair| u8::from_str_radix(pair, 16).ok());
                let Some(byte) = hex else {
                    return value.to_string();
                };
                out.push(byte);
                at += 2;
            }
            byte => out.push(byte),
        }
        at += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

impl TokenRequest {
    pub fn from(pairs: &[(String, String)], authorization_header: Option<&str>, source_ip: &str) -> TokenRequest {
        let get = |name: &str| parameter(pairs, name);
        TokenRequest {
            grant_type: get("grant_type"),
            code: get("code"),
            redirect_uri: get("redirect_uri"),
            code_verifier: get("code_verifier"),
            refresh_token: get("refresh_token"),
            device_code: get("device_code"),
            client_id_param: get("client_id"),
            client_secret_param: get("client_secret"),
            authorization_header: authorization_header.map(String::from),
            source_ip: source_ip.to_string(),
        }
    }

    pub fn uses_authorization_header(&self) -> bool {
        !is_blank(self.authorization_header.as_deref())
    }

    fn sent_credentials(&self) -> bool {
        self.uses_authorization_header() || self.client_secret_param.is_some()
    }

    /// The credentials, or `None` when a header was sent that we cannot read. Both halves are
    /// percent-decoded after base64, as the spec has clients encode them.
    pub fn credentials(&self) -> Option<ClientCredentials> {
        let Some(header) = self
            .authorization_header
            .as_deref()
            .filter(|_| self.uses_authorization_header())
        else {
            return Some(ClientCredentials {
                client_id: self.client_id_param.clone(),
                secret: self.client_secret_param.clone(),
                from_header: false,
            });
        };
        let encoded = header.get(..6).filter(|scheme| scheme.eq_ignore_ascii_case("basic "))?;
        let decoded = STANDARD.decode(header[encoded.len()..].trim()).ok()?;
        let decoded = String::from_utf8_lossy(&decoded);
        let (client_id, secret) = decoded.split_once(':')?;
        Some(ClientCredentials {
            client_id: Some(form_decode(client_id)),
            secret: Some(form_decode(secret)),
            from_header: true,
        })
    }
}

/// The token endpoint's answer: an RFC 6749 token response (the JSON body), or an RFC 6749 error.
/// `challenge` is set only when the client authenticated through the `Authorization` header, because RFC 6749
/// §5.2 requires `WWW-Authenticate` on a 401 and forbids inventing one otherwise.
#[derive(Clone, Debug, PartialEq)]
pub enum TokenOutcome {
    Issued(String),
    Failed {
        error: OidcError,
        status: u16,
        challenge: bool,
    },
}

impl TokenOutcome {
    pub fn bad_request(error: OidcError) -> TokenOutcome {
        TokenOutcome::Failed {
            error,
            status: 400,
            challenge: false,
        }
    }

    fn unauthorized_client(from_header: bool) -> TokenOutcome {
        TokenOutcome::Failed {
            error: OidcError::InvalidClient,
            status: if from_header { 401 } else { 400 },
            challenge: from_header,
        }
    }
}

/// A JSON object with its members in the order given, as Java's `LinkedHashMap` bodies were written.
pub fn ordered_json(members: &[(&str, Value)]) -> String {
    let members: Vec<String> = members
        .iter()
        .map(|(name, value)| format!("{}:{value}", json!(name)))
        .collect();
    format!("{{{}}}", members.join(","))
}

fn secret_matches(client: &Client, secret: Option<&str>) -> bool {
    match (&client.secret_hash, secret) {
        (Some(stored), Some(secret)) => crypto::ct_eq(stored, &crypto::sha256(secret.as_bytes())),
        _ => false,
    }
}

rules! {
    /// Java TokenService.authenticationFailure. Branching on the registered type rather than on what
    /// arrived: read the other way round, omitting the secret is the way past the check. A confidential
    /// client whose secret was never generated is rejected outright: the public path would authenticate it
    /// on having no credentials.
    fn client_authentication(client: &Client, secret: Option<&str>) -> Result<(), &'static str> {
        public_client_sends_no_secret:    client.client_type != ClientType::Public || secret.is_none()
            => "public client sent a client secret. Fix: remove the secret from the client, or change its type to confidential on the Relying Party (RP) tab.",
        confidential_secret_generated:    client.client_type == ClientType::Public || client.secret_hash.is_some()
            => "confidential client has no secret generated yet. Fix: generate a client secret on the Relying Party (RP) tab and put it in the client.",
        confidential_client_sends_secret: client.client_type == ClientType::Public || secret.is_some()
            => "confidential client sent no client secret. Fix: configure the client with its secret (client_secret_basic or client_secret_post).",
        secret_is_the_stored_one:         client.client_type == ClientType::Public || secret_matches(client, secret)
            => "client secret is wrong. Fix: copy the current secret into the client; if it is lost, generate a new one on the Relying Party (RP) tab.",
    }
}

rules! {
    /// Why a code may not be redeemed (Java TokenService.grantRejection and pkceRejection). PKCE reads the
    /// challenge recorded with the code, never whether a verifier arrived, and all four combinations are
    /// decided, so there is no path where an absent verifier means "skip PKCE". The reason stays on our
    /// side: naming the failed check tells someone probing with a stolen code what to fix.
    fn code_grant(client: &Client, grant: &AuthorizationCode, req: &TokenRequest) -> Result<(), String> {
        issued_to_this_client:          grant.oidc_client_id == client.id
            => "code was issued to a different client. Fix: check that the client uses its own client_id for the token request.".into(),
        same_redirect_uri:              Some(grant.redirect_uri.as_str()) == req.redirect_uri.as_deref()
            => format!("redirect_uri differs from the one the code was issued for: issued for {}, presented {}. Fix: the client must send the same redirect_uri to the token endpoint.", grant.redirect_uri, req.redirect_uri.as_deref().unwrap_or("null")),
        no_verifier_without_challenge:  grant.code_challenge.is_some() || req.code_verifier.is_none()
            => "code_verifier presented but the code carries no challenge. Fix: the client must send code_challenge when it starts the sign-in, or no code_verifier here.".into(),
        challenge_recorded_when_required: grant.code_challenge.is_some() || !client.must_use_pkce()
            => "code redeemed without the PKCE challenge this client requires. Fix: turn on PKCE (S256) in the client.".into(),
        verifier_sent_for_challenge:    grant.code_challenge.is_none() || req.code_verifier.is_some()
            => "code_verifier missing, but the code carries a PKCE challenge. Fix: the client must send the code_verifier that matches its code_challenge.".into(),
        verifier_well_formed:           grant.code_challenge.is_none() || pkce_value(req.code_verifier.as_deref().unwrap_or_default(), "code_verifier").is_ok()
            => format!("{}. Fix: the client is building its code_verifier wrongly.", pkce_value(req.code_verifier.as_deref().unwrap_or_default(), "code_verifier").err().unwrap_or_default()),
        verifier_matches_challenge:     grant.code_challenge.as_deref().is_none_or(|challenge| pkce_matches(challenge, req.code_verifier.as_deref().unwrap_or_default()))
            => "code_verifier does not match the code_challenge sent with this code. Fix: it almost always belongs to a different sign-in; check the client keeps one verifier per sign-in.".into(),
    }
}

/// What a renewal re-checks; gathered in one read.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct RenewalFacts {
    pub account_active: bool,
    /// The session row exists and is younger than the session lifetime.
    pub session_alive: bool,
    pub enrolment_blocks: bool,
    pub application_active: bool,
    pub application_requires_two_step: bool,
    pub session_is_multi_factor: bool,
    pub has_group_access: bool,
}

rules! {
    /// Java TokenService.renewalRejection. Renewal replays a grant as old as the sign-in, so it re-runs
    /// every gate the authorization endpoint applied. Otherwise suspending an account or revoking a group
    /// means nothing until the session ends.
    pub fn renewal(f: &RenewalFacts) -> Result<(), &'static str> {
        account_active:        f.account_active
            => "renewal refused: the account has been removed or suspended. Fix: none needed unless the account should be active.",
        // The cascade takes the row with a deleted session, but a session also expires by ageing, which
        // leaves the row in place. Same rule as resolving a session cookie, same constant.
        session_alive:         f.session_alive
            => "renewal refused: the sign-in it came from has ended or expired. Fix: none needed; the user signs in again.",
        second_factor_set_up:  !f.enrolment_blocks
            => "renewal refused: the organization requires two-step sign-in and the user has not set it up. Fix: none needed; the user signs in again and adds a second step.",
        application_active:    f.application_active
            => "renewal refused: the application is disabled. Fix: enable it on the application page.",
        application_second_factor_proved: !f.application_requires_two_step || f.session_is_multi_factor
            => "renewal refused: the application requires two-step sign-in and the sign-in it came from used a password alone. Fix: none needed; the user signs in again with a second step.",
        group_grants_access:   f.has_group_access
            => "renewal refused: no group grants this user access to the application any more. Fix: add the user to a group under \"Group access\" if they should keep access.",
    }
}

// ---- refresh tokens: every use rotates, a replay kills the family -----------------------------------------------

row! {
    /// One refresh token as stored. Carries everything a renewal needs: the token endpoint is called server to
    /// server and has no session to consult. `used_at` set means a replay of it is theft.
    pub struct RefreshToken {
        pub id: i64,
        pub family_id: String,
        pub oidc_client_id: i64,
        pub user_id: i64,
        pub session_token_id: i64,
        pub scopes: String,
        pub nonce: Option<String>,
        pub auth_time: Ts,
        pub issued_at: Ts,
        pub used_at: Option<Ts>,
        pub delegation_id: Option<i64>,
        pub multi_factor_acr: String,
    }
}

const REFRESH_COLUMNS: &str = "id, family_id, oidc_client_id, user_id, session_token_id, scopes, nonce, auth_time,
    issued_at, used_at, delegation_id, multi_factor_acr";

/// What presenting a refresh token turned out to be.
#[derive(Debug, PartialEq)]
enum Redemption {
    Spent(RefreshToken),
    /// Presented after it was already used. Its family is gone by the time this exists.
    Replayed(RefreshToken),
    /// Unspent, but presented by a client it was not issued to. Left intact on purpose: a leak and an
    /// application pasting the wrong value look identical, and destroying a working sign-in on that evidence
    /// costs more than saying no.
    WrongClient(RefreshToken),
    Unknown,
}

/// The stored token when it could be renewed as things stand: unspent and this client's. Only a look; the
/// transaction that writes the successor spends it and has the last word.
fn find_renewable_token(db: &Connection, presented: Option<&str>, client_row_id: i64) -> Result<Option<RefreshToken>> {
    one::<RefreshToken>(
        db,
        &format!(
            "SELECT {REFRESH_COLUMNS} FROM oidc_refresh_tokens WHERE token_hash = ?1 AND used_at IS NULL AND oidc_client_id = ?2"
        ),
        params![crypto::token_hash(presented.unwrap_or_default()), client_row_id],
    )
}

fn redeem_refresh_token(
    tx: &Transaction<'_>,
    presented: Option<&str>,
    client_row_id: i64,
    now: Ts,
) -> Result<Redemption> {
    let Some(presented) = presented.filter(|token| !token.trim().is_empty()) else {
        return Ok(Redemption::Unknown);
    };
    let hash = crypto::token_hash(presented);
    // Stamps and returns in one statement, so two concurrent renewals cannot both win.
    let spent = one::<RefreshToken>(
        tx,
        &format!(
            "UPDATE oidc_refresh_tokens SET used_at = ?3 WHERE token_hash = ?1 AND used_at IS NULL AND oidc_client_id = ?2 RETURNING {REFRESH_COLUMNS}"
        ),
        params![hash, client_row_id, now],
    )?;
    if let Some(spent) = spent {
        return Ok(Redemption::Spent(spent));
    }
    // The stamp separates a replay from a value nobody ever issued. Deleted on use, the two would read the
    // same and the theft would pass as a typo.
    let row = one::<RefreshToken>(
        tx,
        &format!("SELECT {REFRESH_COLUMNS} FROM oidc_refresh_tokens WHERE token_hash = ?1"),
        [hash],
    )?;
    match row {
        None => Ok(Redemption::Unknown),
        Some(row) if row.used_at.is_some() => {
            exec(
                tx,
                "DELETE FROM oidc_refresh_tokens WHERE family_id = ?1",
                [&row.family_id],
            )?;
            Ok(Redemption::Replayed(row))
        }
        Some(row) => Ok(Redemption::WrongClient(row)),
    }
}

/// One grant, however it arrived: freshly authorized or replayed from a refresh token.
struct Granted<'a> {
    client: &'a Client,
    user: &'a User,
    session_token_id: i64,
    scopes: Vec<String>,
    /// Passed on a first issue only: Core 1.0 errata set 2 says a refreshed ID token SHOULD NOT carry one.
    nonce: Option<&'a str>,
    auth_time: Ts,
    delegation_id: Option<i64>,
    multi_factor_acr: &'a str,
    /// The family the refresh token to write belongs to: a new one for a first issue, the spent token's on
    /// renewal, `None` when the client gets no refresh token.
    refresh_family: Option<String>,
    /// On renewal, the presented refresh token: spent in the very transaction that writes its successor, so
    /// a replay arriving in between finds either an unspent token or a family that already holds the successor.
    spends: Option<&'a str>,
}

/// Why no tokens were issued although the grant looked good before the write.
enum Withheld {
    DelegationEnded(&'static str),
    /// The refresh token was not there to spend any more (replayed, revoked or redeemed by a concurrent call).
    NotRedeemed(Redemption),
}

/// Stores a refresh token for the grant and returns its plaintext. Same family, same grant, nothing widened.
/// Nothing owns this table, so pruning rides along.
fn insert_refresh_token(
    tx: &Transaction<'_>,
    granted: &Granted<'_>,
    family_id: &str,
    stored_nonce: Option<&str>,
    now: Ts,
) -> Result<String> {
    let token = crypto::token();
    exec(
        tx,
        "DELETE FROM oidc_refresh_tokens WHERE issued_at < ?1",
        [now.minus(accounts::SESSION_TTL)],
    )?;
    exec(
        tx,
        "INSERT INTO oidc_refresh_tokens (token_hash, family_id, oidc_client_id, user_id, session_token_id, scopes,
            nonce, auth_time, issued_at, delegation_id, multi_factor_acr)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        params![
            crypto::token_hash(&token),
            family_id,
            granted.client.id,
            granted.user.id,
            granted.session_token_id,
            granted.scopes.join(" "),
            stored_nonce,
            granted.auth_time,
            now,
            granted.delegation_id,
            granted.multi_factor_acr
        ],
    )?;
    Ok(token)
}

// ---- token endpoint: the exchange -------------------------------------------------------------------------------

/// What the transaction that opens the session wrote and decided.
struct Opened {
    sid: String,
    refresh_token: Option<String>,
    /// The delegate's subject, when the sign-in is delegated and the policy releases the actor.
    actor: Option<String>,
}

impl Provider {
    /// `POST /oidc/token`. Device grants always, and refresh for `cli` (whose tokens live in their own
    /// table), go to the API grant service; everything else is a relying party's exchange.
    pub fn token(&self, req: &TokenRequest, now: Ts) -> Result<TokenOutcome> {
        let grant = req.grant_type.as_deref();
        let for_cli = req.client_id_param.as_deref() == Some(CLI_CLIENT_ID);
        if grant == Some(DEVICE_CODE_GRANT) || grant == Some("refresh_token") && for_cli {
            return self.api_exchange(req, now);
        }
        self.exchange(req, now)
    }

    fn reject_token_request(
        &self,
        client: &Client,
        grant: Option<(i64, Option<i64>)>,
        req: &TokenRequest,
        reason: &str,
        now: Ts,
    ) {
        tracing::warn!("OIDC token request rejected for client {}: {reason}", client.client_id);
        // The delegate behind a delegated grant, so its refusal is filed under who actually asked.
        let acting_user_id = grant
            .and_then(|(_, delegation_id)| delegation_id)
            .and_then(|delegation_id| self.read(|db| delegate_of(db, delegation_id)).ok().flatten());
        self.record_rejection(
            &Rejection {
                application_id: client.application_id,
                kind: AuthEventKind::SignIn,
                user_id: grant.map(|(user_id, _)| user_id),
                subject: None,
                source_ip: Some(&req.source_ip),
                detail: &format!("OIDC token request rejected: {reason}"),
                acting_user_id,
            },
            now,
        );
    }

    /// Exchanges an authorization code or a refresh token for tokens. Both checks read stored state, never
    /// what arrived: whether a secret is required comes from the client's registered type, and whether PKCE
    /// applies from the challenge recorded with the code.
    fn exchange(&self, req: &TokenRequest, now: Ts) -> Result<TokenOutcome> {
        // RFC 6749 §2.3: more than one method leaves it ambiguous which one we actually checked.
        if req.uses_authorization_header() && req.client_secret_param.is_some() {
            return Ok(TokenOutcome::unauthorized_client(true));
        }
        let Some(credentials) = req.credentials().filter(|c| !is_blank(c.client_id.as_deref())) else {
            return Ok(TokenOutcome::unauthorized_client(req.uses_authorization_header()));
        };
        let client_id = credentials.client_id.as_deref().unwrap_or_default();
        let Some(client) = self.read(|db| client_by_client_id(db, client_id))? else {
            return Ok(TokenOutcome::unauthorized_client(credentials.from_header));
        };
        if let Err(failure) = client_authentication(&client, credentials.secret.as_deref()) {
            self.reject_token_request(&client, None, req, failure, now);
            return Ok(TokenOutcome::unauthorized_client(credentials.from_header));
        }
        match req.grant_type.as_deref() {
            Some("refresh_token") => self.renew(&client, req, now),
            Some("authorization_code") => self.redeem(&client, req, now),
            None => {
                self.reject_token_request(
                    &client,
                    None,
                    req,
                    "token request has no grant_type. Fix: configure the client to send grant_type=authorization_code.",
                    now,
                );
                Ok(TokenOutcome::bad_request(OidcError::InvalidRequest))
            }
            Some(other) => {
                let reason = format!(
                    "grant_type {other} is not supported; only authorization_code and refresh_token are. Fix: switch the client to the authorization code flow."
                );
                self.reject_token_request(&client, None, req, &reason, now);
                Ok(TokenOutcome::bad_request(OidcError::UnsupportedGrantType))
            }
        }
    }

    fn redeem(&self, client: &Client, req: &TokenRequest, now: Ts) -> Result<TokenOutcome> {
        let invalid = Ok(TokenOutcome::bad_request(OidcError::InvalidGrant));
        let Some(code) = req.code.as_deref().filter(|code| !code.trim().is_empty()) else {
            self.reject_token_request(
                client,
                None,
                req,
                "token request has no code. Fix: the client must send the code it received on its redirect URI.",
                now,
            );
            return Ok(TokenOutcome::bad_request(OidcError::InvalidRequest));
        };
        // Destructive from here whatever else goes wrong, so a thief who guesses the verifier wrong does
        // not get a second attempt.
        let Some(grant) = self.write(|tx| redeem_code(tx, code, now))? else {
            self.reject_token_request(client, None, req, "authorization code is unknown, expired or already used. Fix: a code lasts 60 seconds and works once; if this repeats, check that the client redeems it straight away and does not retry the token request.", now);
            return invalid;
        };
        let filed_under = Some((grant.user_id, grant.delegation_id));
        if let Err(rejection) = code_grant(client, &grant, req) {
            self.reject_token_request(client, filed_under, req, &rejection, now);
            return invalid;
        }
        let Some(user) = self
            .read(|db| accounts::find_user(db, grant.user_id))?
            .filter(User::is_usable)
        else {
            self.reject_token_request(client, filed_under, req, "the account was removed or suspended between sign-in and code redemption. Fix: none needed unless the account should be active.", now);
            return invalid;
        };
        let granted = Granted {
            client,
            user: &user,
            session_token_id: grant.session_token_id,
            scopes: words(&grant.scopes).into_iter().map(String::from).collect(),
            nonce: grant.nonce.as_deref(),
            auth_time: grant.auth_time,
            delegation_id: grant.delegation_id,
            multi_factor_acr: &grant.multi_factor_acr,
            refresh_family: client.allow_refresh_tokens.then(crypto::global_id),
            spends: None,
        };
        match self.token_set(&granted, grant.nonce.as_deref(), now)? {
            Ok(body) => Ok(TokenOutcome::Issued(body)),
            Err(Withheld::DelegationEnded(ended)) => {
                self.reject_token_request(client, filed_under, req, ended, now);
                invalid
            }
            Err(Withheld::NotRedeemed(_)) => Err(anyhow!(
                "a code exchange spends no refresh token, yet one was reported unredeemed (client {})",
                client.client_id
            )),
        }
    }

    fn renew(&self, client: &Client, req: &TokenRequest, now: Ts) -> Result<TokenOutcome> {
        let invalid = Ok(TokenOutcome::bad_request(OidcError::InvalidRefreshToken));
        if !client.allow_refresh_tokens {
            self.reject_token_request(client, None, req, "client asked to use a refresh token, but refresh tokens are off for it. Fix: tick \"Allow refresh tokens\" on the Relying Party (RP) tab.", now);
            return Ok(TokenOutcome::bad_request(OidcError::UnsupportedGrantType));
        }
        // Everything is read and decided first; one transaction then spends the token and writes its
        // successor. A value that cannot be renewed as it stands goes to that transaction alone, which tells
        // an unknown one from a replay and revokes the family of the latter.
        let presented = req.refresh_token.as_deref();
        let redeem = |tx: &Transaction<'_>| redeem_refresh_token(tx, presented, client.id, now);
        let Some(spent) = self.read(|db| find_renewable_token(db, presented, client.id))? else {
            let redemption = self.write(redeem)?;
            return self.refuse_redemption(client, req, redemption, now);
        };
        let filed_under = Some((spent.user_id, spent.delegation_id));
        let (user, signed_in, mut facts) = self.read(|db| renewal_facts(db, client, &spent, now))?;
        // In Java's order: the policy is asked only for a live account on a live session.
        if let (true, true, Some(session)) = (facts.account_active, facts.session_alive, &signed_in) {
            facts.enrolment_blocks = crate::mfa::enrolment_blocks_blocking(&self.org, session, now)?;
        }
        let user = match (renewal(&facts), user) {
            (Ok(()), Some(user)) => user,
            (verdict, _) => {
                // A refused renewal spends the token all the same, as it always did.
                let redemption = self.write(redeem)?;
                if !matches!(redemption, Redemption::Spent(_)) {
                    return self.refuse_redemption(client, req, redemption, now);
                }
                self.reject_token_request(
                    client,
                    filed_under,
                    req,
                    verdict.err().unwrap_or("renewal refused"),
                    now,
                );
                return invalid;
            }
        };
        let granted = Granted {
            client,
            user: &user,
            session_token_id: spent.session_token_id,
            scopes: words(&spent.scopes).into_iter().map(String::from).collect(),
            nonce: None,
            auth_time: spent.auth_time,
            delegation_id: spent.delegation_id,
            multi_factor_acr: &spent.multi_factor_acr,
            refresh_family: Some(spent.family_id.clone()),
            spends: presented,
        };
        match self.token_set(&granted, spent.nonce.as_deref(), now)? {
            Ok(body) => Ok(TokenOutcome::Issued(body)),
            Err(Withheld::DelegationEnded(ended)) => {
                self.reject_token_request(client, filed_under, req, ended, now);
                invalid
            }
            Err(Withheld::NotRedeemed(redemption)) => self.refuse_redemption(client, req, redemption, now),
        }
    }

    /// Records why a presented refresh token renewed nothing and answers `invalid_grant`.
    fn refuse_redemption(
        &self,
        client: &Client,
        req: &TokenRequest,
        redemption: Redemption,
        now: Ts,
    ) -> Result<TokenOutcome> {
        match redemption {
            Redemption::Unknown => {
                self.reject_token_request(
                    client,
                    None,
                    req,
                    "refresh token is unknown or expired. Fix: the client must sign the user in again.",
                    now,
                );
            }
            Redemption::Replayed(replayed) => {
                // Against the application that issued it, not the one that brought it back: those differ
                // exactly when the token leaked, which is when its owner most needs to see the entry.
                let owner = self.read(|db| client_by_id(db, replayed.oidc_client_id))?;
                self.reject_token_request(owner.as_ref().unwrap_or(client), Some((replayed.user_id, replayed.delegation_id)), req, "refresh token presented after it was already spent; its family is revoked. Fix: if the client did not retry a renewal, the token may have leaked; the user must sign in again.", now);
            }
            Redemption::WrongClient(wrong) => {
                self.reject_token_request(client, Some((wrong.user_id, wrong.delegation_id)), req, "client presented a refresh token issued to another client. Fix: check that the client stores tokens per client_id.", now);
            }
            // Spent here means it was spent with no successor written: it became renewable between the look and the write.
            Redemption::Spent(spent) => {
                self.reject_token_request(
                    client,
                    Some((spent.user_id, spent.delegation_id)),
                    req,
                    "refresh token changed while it was being renewed. Fix: the client must sign the user in again.",
                    now,
                );
            }
        }
        Ok(TokenOutcome::bad_request(OidcError::InvalidRefreshToken))
    }

    /// The token response, or why the delegation behind the grant stopped it. The session row, the
    /// delegation check and the refresh token are one transaction, so a revoke cannot land between them and
    /// leave a session or token that nothing will clean up; and the row is registered before the tokens
    /// exist: the other order can leave an application signed in with nothing recording that it is.
    fn token_set(
        &self,
        granted: &Granted<'_>,
        stored_nonce: Option<&str>,
        now: Ts,
    ) -> Result<Result<String, Withheld>> {
        let (client, user) = (granted.client, granted.user);
        let (subject, mut extra) = self.read(|db| {
            Ok((
                subject_for(db, user.id)?,
                claims_for_scopes(db, (user, &self.issuer), (client.application_id, client.id), &granted.scopes)?,
            ))
        })?;
        let signer = self.signer(now)?;
        let opened = self.write(|tx| {
            if granted.spends.is_some() {
                match redeem_refresh_token(tx, granted.spends, client.id, now)? {
                    Redemption::Spent(_) => {}
                    other => return Ok(Err(Withheld::NotRedeemed(other))),
                }
            }
            let actor = match delegated_actor(tx, granted, now)? {
                Ok(actor) => actor,
                Err(ended) => return Ok(Err(Withheld::DelegationEnded(ended))),
            };
            let sid = open_session(
                tx,
                (client.id, user.id, granted.session_token_id),
                granted.delegation_id,
                now,
            )?;
            let refresh_token = match &granted.refresh_family {
                Some(family) => Some(insert_refresh_token(tx, granted, family, stored_nonce, now)?),
                None => None,
            };
            Ok(Ok(Opened {
                sid,
                refresh_token,
                actor,
            }))
        })?;
        let opened = match opened {
            Ok(opened) => opened,
            Err(ended) => return Ok(Err(ended)),
        };
        // RFC 8693: `act` names who acts for the subject. Set last, so no mapped claim can stand in for it.
        if let Some(actor) = &opened.actor {
            extra.insert("act".into(), json!({ "sub": actor }));
        }
        let lifetime = match granted.delegation_id {
            None => ACCESS_TOKEN_LIFETIME,
            Some(_) => DELEGATED_ACCESS_TOKEN_LIFETIME,
        };
        let amr = self.read(|db| sessions::methods_of(db, granted.session_token_id))?;
        let access_token = self.access_token(
            &signer,
            (&subject, &client.client_id),
            (&granted.scopes, Some(&opened.sid), lifetime),
            now,
        )?;
        // auth_time and amr are repeated unchanged on renewal, as OIDC Core 12.2 requires.
        let id_token = self.id_token(
            &signer,
            IdTokenSpec {
                subject: &subject,
                client_id: &client.client_id,
                auth_time: granted.auth_time,
                nonce: granted.nonce,
                sid: &opened.sid,
                amr: &amr,
                extra_claims: extra,
                multi_factor_acr: granted.multi_factor_acr,
            },
            now,
        )?;
        let mut body = vec![
            ("access_token", json!(access_token)),
            ("token_type", json!("Bearer")),
            ("expires_in", json!(lifetime.as_secs())),
            ("id_token", json!(id_token)),
            ("scope", json!(granted.scopes.join(" "))),
        ];
        if let Some(refresh_token) = opened.refresh_token {
            body.push(("refresh_token", json!(refresh_token)));
        }
        Ok(Ok(ordered_json(&body)))
    }
}

/// The account behind a spent refresh token (when it may still renew), the session of whoever signed in, and
/// what the renewal rules read, the two-step policy aside.
fn renewal_facts(
    db: &Connection,
    client: &Client,
    spent: &RefreshToken,
    now: Ts,
) -> Result<(Option<User>, Option<Session>, RenewalFacts)> {
    let user = accounts::find_user(db, spent.user_id)?.filter(User::is_usable);
    let session = sessions::owner_of(db, spent.session_token_id)?;
    let session_started_at = session.map(|(_, started)| started);
    let session_alive = session_started_at.is_some_and(|started| !started.is_before(now.minus(accounts::SESSION_TTL)));
    // Who signed in: under a delegation the token names the owner, but the delegate's second step is asked for.
    let signed_in = match (spent.delegation_id, &user) {
        (None, user) => user.clone(),
        (Some(_), _) => match session {
            Some((delegate, _)) => accounts::find_user(db, delegate)?,
            None => None,
        },
    };
    let signed_in = match (signed_in, session_started_at) {
        (Some(user), Some(authenticated_at)) => Some(Session {
            user,
            session_token_id: spent.session_token_id,
            authenticated_at,
        }),
        _ => None,
    };
    let application = applications::find_by_id(db, client.application_id)?;
    let facts = RenewalFacts {
        account_active: user.is_some(),
        session_alive,
        enrolment_blocks: false,
        application_active: application.as_ref().is_some_and(App::is_active),
        application_requires_two_step: application.is_some_and(|application| application.require_two_step),
        session_is_multi_factor: sessions::is_multi_factor(&sessions::methods_of(db, spent.session_token_id)?),
        has_group_access: applications::user_has_access(db, client.application_id, spent.user_id)?,
    };
    Ok((user, signed_in, facts))
}

/// A token for a delegated sign-in belongs to the delegate's session and the owner's account, and stops
/// working the moment the delegation is not usable. Runs in the transaction that writes the tokens, for a
/// first issue and a renewal alike.
///
/// `Ok(None)` for the person's own sign-in, and for a delegated one when the policy does not release the
/// actor; otherwise the delegate's subject. `Err` is why the delegation ended the grant.
fn delegated_actor(
    tx: &Transaction<'_>,
    granted: &Granted<'_>,
    now: Ts,
) -> Result<Result<Option<String>, &'static str>> {
    let Some(delegation_id) = granted.delegation_id else {
        return Ok(Ok(None));
    };
    let usable = find_usable_delegation(tx, delegation_id, granted.client.application_id, now)?;
    let Some(usable) = usable.filter(|usable| usable.owner.id == granted.user.id) else {
        return Ok(Err(
            "the delegation this sign-in acted under is no longer usable. Fix: none needed; it was revoked, expired or its owner can no longer be signed in as.",
        ));
    };
    let session_user = sessions::owner_of(tx, granted.session_token_id)?.map(|(user, _)| user);
    if session_user != Some(usable.delegate_user_id) {
        return Ok(Err("the sign-in this grant came from is not the delegate's."));
    }
    if !usable.actor_claim {
        return Ok(Ok(None));
    }
    Ok(Ok(accounts::external_id_of(tx, usable.delegate_user_id)?))
}

// ---- session registry: which applications hold a session for which user -----------------------------------------
// Nothing else does: tokens are self-contained and leave no record, so without this table a sign-out cannot
// name who to tell.

/// Long enough to investigate a failed sign-out, short enough not to accumulate.
const TERMINATED_RETENTION: Duration = Duration::from_secs(30 * 86_400);
/// One page, one frame per application. Past this the page itself becomes the problem.
const MAX_FRAMES: usize = 20;
/// A ceiling on fan-out, so one sign-out cannot become a burst of outbound connections.
const MAX_BACKCHANNEL_TARGETS: usize = 20;

/// Returns the sid every application in this sign-in shares, and records the row. A delegated row never
/// shares the delegate's own sid: a logout token for the owner's subject would otherwise also match the
/// delegate's own session in applications that match on sid alone. A closed delegated row is skipped: a
/// sign-in after it was closed is a new session and gets a new sid.
fn open_session(
    tx: &Transaction<'_>,
    (client_row_id, user_id, session_token_id): (i64, i64, i64),
    delegation_id: Option<i64>,
    now: Ts,
) -> Result<String> {
    let existing: Option<String> = match delegation_id {
        None => scalar(
            tx,
            "SELECT sid FROM oidc_sessions WHERE session_token_id = ?1 AND delegation_id IS NULL LIMIT 1",
            [session_token_id],
        )?,
        Some(delegation_id) => scalar(
            tx,
            "SELECT sid FROM oidc_sessions WHERE session_token_id = ?1 AND delegation_id = ?2 AND terminated_at IS NULL LIMIT 1",
            [session_token_id, delegation_id],
        )?,
    };
    let sid = existing.unwrap_or_else(crypto::token);
    // INSERT OR IGNORE because repeat sign-in is routine; one statement, so two concurrent exchanges cannot
    // both find nothing and both insert.
    exec(
        tx,
        "INSERT OR IGNORE INTO oidc_sessions (oidc_client_id, user_id, session_token_id, sid, created_at, delegation_id)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![client_row_id, user_id, session_token_id, sid, now, delegation_id],
    )?;
    Ok(sid)
}

/// The sid already agreed for this browser session's own sign-ins. Delegated rows are skipped on purpose.
fn own_sid(db: &Connection, session_token_id: i64) -> Result<Option<String>> {
    scalar(
        db,
        "SELECT sid FROM oidc_sessions WHERE session_token_id = ?1 AND delegation_id IS NULL LIMIT 1",
        [session_token_id],
    )
}

row! {
    /// One application that must be told about a sign-out. `subject` and `login` are the same person for two
    /// readers: the protocol, and an administrator reading the activity table. For a session someone held as
    /// that person, `acting_user_id` and `acting_login` name who.
    pub struct BackchannelTarget {
        pub application_id: i64,
        pub oidc_client_id: i64,
        pub client_id: String,
        pub backchannel_logout_uri: String,
        pub sid: String,
        pub subject: String,
        pub user_id: Option<i64>,
        pub login: Option<String>,
        pub acting_user_id: Option<i64>,
        pub acting_login: Option<String>,
    }
}

/// Open sessions of applications that can be called. Must be read before the rows are closed. Applications
/// with sign-out switched off or no address are skipped, not returned.
fn notifiable(
    db: &Connection,
    scope: &str,
    order: &str,
    params: impl rusqlite::Params,
) -> Result<Vec<BackchannelTarget>> {
    let sql = format!(
        "SELECT c.application_id, s.oidc_client_id, c.client_id, c.backchannel_logout_uri, s.sid,
                u.external_id AS subject, u.id AS user_id, u.login, ua.id AS acting_user_id, ua.login AS acting_login
         FROM oidc_sessions s
         JOIN oidc_clients c ON c.id = s.oidc_client_id
         JOIN users u ON u.id = s.user_id
         LEFT JOIN delegations d ON d.id = s.delegation_id
         LEFT JOIN users ua ON ua.id = d.delegate_user_id
         WHERE {scope}
           AND s.terminated_at IS NULL
           AND c.logout_enabled = 1
           AND c.backchannel_logout_uri IS NOT NULL
           AND c.backchannel_logout_uri <> ''
         ORDER BY {order}"
    );
    all(db, &sql, params)
}

const HELD_BY_DELEGATE: &str = "delegation_id IN (SELECT d.id FROM delegations d WHERE d.delegate_user_id = ?2)";

/// Closes the registry rows of one browser session and returns what must be told. Reads before it closes.
fn close_session_rows(tx: &Transaction<'_>, session_token_id: i64, now: Ts) -> Result<Vec<BackchannelTarget>> {
    let found = notifiable(tx, "s.session_token_id = ?1", "s.oidc_client_id", [session_token_id])?;
    exec(
        tx,
        "UPDATE oidc_sessions SET terminated_at = ?2 WHERE session_token_id = ?1 AND terminated_at IS NULL",
        params![session_token_id, now],
    )?;
    Ok(found)
}

/// Closes every session one application holds, for one person across every device or (`user_id` none, when
/// an administrator withdraws the application) for everyone. For one person the rows they hold as someone
/// else stay: those belong to the share, which the owner revokes.
fn close_client_rows(
    tx: &Transaction<'_>,
    client_row_id: i64,
    user_id: Option<i64>,
    now: Ts,
) -> Result<Vec<BackchannelTarget>> {
    let found = notifiable(
        tx,
        "s.oidc_client_id = ?1 AND (?2 IS NULL OR (s.user_id = ?2 AND s.delegation_id IS NULL))",
        "s.user_id",
        params![client_row_id, user_id],
    )?;
    exec(
        tx,
        "UPDATE oidc_sessions SET terminated_at = ?3 WHERE oidc_client_id = ?1
            AND (?2 IS NULL OR (user_id = ?2 AND delegation_id IS NULL)) AND terminated_at IS NULL",
        params![client_row_id, user_id, now],
    )?;
    Ok(found)
}

/// Nothing owns these rows, so tidying rides along with closing them. Rows whose sign-in is gone are closed:
/// deliberately not keyed on whether the client can be reached today, or filling in a missing address
/// afterwards would never reach anyone already signed in.
fn prune_sessions(tx: &Transaction<'_>, now: Ts) -> Result<()> {
    exec(
        tx,
        "UPDATE oidc_sessions SET terminated_at = ?1 WHERE terminated_at IS NULL
            AND session_token_id NOT IN (SELECT id FROM user_tokens WHERE context = 'SESSION')",
        [now],
    )?;
    exec(
        tx,
        "DELETE FROM oidc_sessions WHERE terminated_at IS NOT NULL AND terminated_at < ?1",
        [now.minus(TERMINATED_RETENTION)],
    )?;
    Ok(())
}

row! {
    /// One application whose sign-out page the browser loads in a hidden frame. Nothing here is signed: the
    /// browser carries the application's own cookie.
    pub struct FrontchannelTarget {
        pub application_id: i64,
        pub client_id: String,
        pub frontchannel_logout_uri: String,
        pub sid: String,
    }
}

impl FrontchannelTarget {
    /// Both parameters always sent: without `sid` an application cannot tell which sign-in ended.
    pub fn frame_url(&self, issuer: &str) -> String {
        let separator = if self.frontchannel_logout_uri.contains('?') {
            '&'
        } else {
            '?'
        };
        format!(
            "{}{separator}iss={}&sid={}",
            self.frontchannel_logout_uri,
            form_encode(issuer),
            form_encode(&self.sid)
        )
    }
}

/// Must be called before the session ends: afterwards the rows are closed and this returns nothing. Scoped to
/// one browser session, the only one whose cookies this browser can present; `client_row_id` narrows it to
/// one application, for a disconnect.
pub fn frontchannel_targets(
    db: &Connection,
    session_token_id: i64,
    client_row_id: Option<i64>,
) -> Result<Vec<FrontchannelTarget>> {
    let mut targets = all::<FrontchannelTarget>(
        db,
        "SELECT c.application_id, c.client_id, c.frontchannel_logout_uri, s.sid
         FROM oidc_sessions s JOIN oidc_clients c ON c.id = s.oidc_client_id
         WHERE s.session_token_id = ?1 AND (?2 IS NULL OR s.oidc_client_id = ?2) AND s.terminated_at IS NULL
           AND c.logout_enabled = 1 AND c.frontchannel_logout_uri IS NOT NULL AND c.frontchannel_logout_uri <> ''
         ORDER BY s.oidc_client_id",
        params![session_token_id, client_row_id],
    )?;
    if targets.len() > MAX_FRAMES {
        tracing::warn!(
            "Front-channel sign-out capped at {MAX_FRAMES} of {} applications for session {session_token_id}",
            targets.len()
        );
        targets.truncate(MAX_FRAMES);
    }
    Ok(targets)
}

/// The innermost message of an error chain without the operating system's code, as Java's exception
/// message read for a refused connection: "Connection refused".
fn root_cause(error: &(dyn std::error::Error + 'static)) -> String {
    let mut deepest = error;
    while let Some(source) = deepest.source() {
        deepest = source;
    }
    let text = deepest.to_string();
    text.split(" (os error").next().unwrap_or(&text).to_string()
}

// ---- back-channel logout: telling applications, server to server ------------------------------------------------

/// A client for one back-channel call, connecting only to the addresses the check resolved (one client per
/// call: the pin belongs to the target; at most [`MAX_BACKCHANNEL_TARGETS`] calls per sign-out).
fn backchannel_client(checked: &crate::url_guard::Checked) -> reqwest::Result<reqwest::Client> {
    let builder = reqwest::Client::builder()
        .no_proxy()
        .connect_timeout(Duration::from_secs(3))
        .timeout(Duration::from_secs(5));
    checked.pin(builder).build()
}

impl Provider {
    /// Queues one notification per application, off the caller's thread: the person is already signed out,
    /// and one hanging application must not hold a request. Must run inside the tokio runtime.
    pub fn notify_all(&self, mut targets: Vec<BackchannelTarget>, now: Ts) {
        if targets.len() > MAX_BACKCHANNEL_TARGETS {
            tracing::warn!(
                "Back-channel logout for org {} capped at {MAX_BACKCHANNEL_TARGETS} of {} applications",
                self.org.slug(),
                targets.len()
            );
            targets.truncate(MAX_BACKCHANNEL_TARGETS);
        }
        let runtime = tokio::runtime::Handle::current();
        for target in targets {
            let me = self.clone();
            runtime.spawn(async move { me.notify_one(target, now).await });
        }
    }

    /// Our server dials an address supplied from outside, so it is re-checked here as well as at
    /// registration (DNS changes in between), redirects are refused, and the response is discarded unread:
    /// the body from an address we were tricked into calling is exactly what an attacker would want handed back.
    async fn notify_one(&self, target: BackchannelTarget, now: Ts) {
        let prepared = {
            let (uri, target) = (target.backchannel_logout_uri.clone(), target.clone());
            self.run(move |me| {
                let checked = match callable_address(&uri, me.dev) {
                    Ok(checked) => checked,
                    Err(rejection) => {
                        return Ok(Err(format!("back-channel logout address refused: {rejection}")));
                    }
                };
                let signer = me.signer(now)?;
                let token = me.logout_token(&signer, &target.subject, &target.client_id, &target.sid, now)?;
                Ok(Ok((checked, token)))
            })
            .await
        };
        let outcome = match prepared {
            Ok(Ok((checked, token))) => {
                let sent = match backchannel_client(&checked) {
                    Ok(client) => {
                        client
                            .post(checked.url().clone())
                            .header("Content-Type", "application/x-www-form-urlencoded")
                            .body(format!("logout_token={}", form_encode(&token)))
                            .send()
                            .await
                    }
                    Err(unbuildable) => Err(unbuildable),
                };
                match sent {
                    Ok(response) if response.status().is_success() => Ok(()),
                    Ok(response) => Err(format!(
                        "back-channel logout returned HTTP {}",
                        response.status().as_u16()
                    )),
                    // Never reaches the person, whose sign-out succeeded; always reaches the administrator, for
                    // whom an application that is down or has a stale address is the ordinary failure here.
                    Err(unreachable) => Err(format!(
                        "back-channel logout could not reach the application: {}",
                        root_cause(&unreachable)
                    )),
                }
            }
            Ok(Err(refused)) => Err(refused),
            Err(failed) => Err(format!(
                "back-channel logout could not reach the application: {failed:#}"
            )),
        };
        let recorded = self.run(move |me| me.record_backchannel(&target, outcome, now)).await;
        if let Err(not_recorded) = recorded {
            tracing::warn!("Back-channel logout result could not be recorded: {not_recorded:#}");
        }
    }

    /// Both outcomes are recorded, so the activity table does not show failures and nothing else, which
    /// reads as "sign-out never works"; a status code is the only confirmation this protocol offers. No
    /// source IP, because this request comes from our server rather than anyone's browser.
    fn record_backchannel(&self, target: &BackchannelTarget, outcome: Result<(), String>, now: Ts) -> Result<()> {
        let (result, detail) = match &outcome {
            Ok(()) => (
                AuthResult::Ok,
                "Application acknowledged the back-channel logout".to_string(),
            ),
            Err(detail) => {
                tracing::warn!("{detail} (client {})", target.client_id);
                (AuthResult::Error, detail.clone())
            }
        };
        // A session someone held as the person is logged as theirs, like the sign-in that opened it.
        let detail = match &target.acting_login {
            Some(acting) if target.acting_user_id.is_some() => {
                format!("{detail} (signed in by {acting})")
            }
            _ => detail,
        };
        self.write(|tx| {
            // The row belongs to the application, which an administrator may have deleted since the sign-out
            // that queued this; there is nobody left to show it to.
            if applications::find_by_id(tx, target.application_id)?.is_none() {
                return Ok(());
            }
            note_event(
                tx,
                &AuthEvent {
                    application_id: target.application_id,
                    user_id: target.user_id,
                    subject: target.login.as_deref(),
                    kind: AuthEventKind::Logout,
                    result,
                    source_ip: None,
                    detail: Some(&detail),
                    acting_user_id: target.acting_user_id,
                },
                now,
            )
        })
    }

    /// Closes the registry rows of ended browser sessions and tells the applications, whichever way the
    /// sessions ended. Housekeeping is isolated: it must never cost a sign-out its notifications.
    pub fn sessions_ended(&self, session_token_ids: &[i64], now: Ts) -> Result<()> {
        for session_token_id in session_token_ids {
            let targets = self.write(|tx| close_session_rows(tx, *session_token_id, now))?;
            if let Err(error) = self.write(|tx| prune_sessions(tx, now)) {
                tracing::warn!(
                    "Could not prune the OIDC session registry for org {}: {error:#}",
                    self.org.slug()
                );
            }
            self.notify_all(targets, now);
        }
        Ok(())
    }

    /// Takes back everything delegated sign-ins issued, whichever way the delegations ended: refresh tokens,
    /// unused codes and session rows. Applications are told only after the rows are closed. One delegation
    /// failing must not leave the next one's tokens alive.
    pub fn delegations_ended(&self, delegation_ids: &[i64], now: Ts) {
        for delegation_id in delegation_ids {
            let closed = self.write(|tx| {
                let targets = notifiable(tx, "s.delegation_id = ?1", "s.oidc_client_id", [delegation_id])?;
                exec(
                    tx,
                    "UPDATE oidc_sessions SET terminated_at = ?2 WHERE delegation_id = ?1 AND terminated_at IS NULL",
                    params![delegation_id, now],
                )?;
                exec(
                    tx,
                    "DELETE FROM oidc_refresh_tokens WHERE delegation_id = ?1",
                    [delegation_id],
                )?;
                exec(
                    tx,
                    "DELETE FROM oidc_authorization_codes WHERE delegation_id = ?1",
                    [delegation_id],
                )?;
                Ok(targets)
            });
            match closed {
                Ok(targets) => self.notify_all(targets, now),
                Err(error) => tracing::error!(
                    "Could not take back the artifacts of delegation {delegation_id} in org {}; the delegation is still ended: {error:#}",
                    self.org.slug()
                ),
            }
        }
    }
}

// ---- connections: the applications a person has connected, and taking one away ----------------------------------

row! {
    /// One OIDC application a person is connected to, by consent or by an open session. `released` holds the
    /// scopes, one per line; `granted_at` is `None` when nobody was ever asked.
    pub struct ConnectedApplication {
        pub application_id: i64,
        pub application_name: String,
        pub released: Option<String>,
        pub granted_at: Option<Ts>,
        pub open_sessions: i64,
    }
}

/// Every application this person is connected to, by consent or by an open session. Consents alone would
/// hide any application whose consent screen is switched off. Sessions that someone else holds as this
/// person are not theirs to see or to end by disconnecting.
pub fn connections_of(db: &Connection, user_id: i64) -> Result<Vec<ConnectedApplication>> {
    all(
        db,
        "SELECT a.id, a.name, replace(COALESCE(c.scopes, o.scopes), ' ', char(10)), c.granted_at,
                (SELECT COUNT(*) FROM oidc_sessions s WHERE s.oidc_client_id = o.id AND s.user_id = ?1
                    AND s.delegation_id IS NULL AND s.terminated_at IS NULL)
         FROM oidc_clients o
         JOIN applications a ON a.id = o.application_id
         LEFT JOIN oidc_consents c ON c.oidc_client_id = o.id AND c.user_id = ?1 AND c.acting_for_user_id IS NULL
         WHERE c.id IS NOT NULL
            OR EXISTS (SELECT 1 FROM oidc_sessions s WHERE s.oidc_client_id = o.id AND s.user_id = ?1
                        AND s.delegation_id IS NULL AND s.terminated_at IS NULL)
         ORDER BY a.name",
        [user_id],
    )
}

pub fn count_consents(db: &Connection, client_row_id: i64) -> Result<i64> {
    value(
        db,
        "SELECT COUNT(*) FROM oidc_consents WHERE oidc_client_id = ?1",
        [client_row_id],
    )
}

impl Provider {
    /// Takes one application away from one person. Revoking must also close the sessions: deleting the
    /// consent alone leaves the application running and lets it back in unasked. The consent is deleted
    /// rather than marked withdrawn: the table answers "may we skip asking", and no row already says no.
    pub fn disconnect(&self, client_row_id: i64, user_id: i64, now: Ts) -> Result<()> {
        let targets = self.write(|tx| {
            exec(tx, "DELETE FROM oidc_consents WHERE oidc_client_id = ?1 AND user_id = ?2", [client_row_id, user_id])?;
            // The session lives on, so nothing cascades these away and the application would renew back in.
            // The person's own tokens: what a delegate holds under a share is filed under the owner but is not theirs.
            exec(tx, "DELETE FROM oidc_refresh_tokens WHERE oidc_client_id = ?1 AND user_id = ?2 AND delegation_id IS NULL", [client_row_id, user_id])?;
            let mut targets = close_client_rows(tx, client_row_id, Some(user_id), now)?;
            // What the person signed in to this application as someone else is theirs to end too, though it
            // is filed under the owner. The share itself stays; the person can sign in as the owner again.
            for table in ["oidc_refresh_tokens", "oidc_authorization_codes"] {
                exec(tx, &format!("DELETE FROM {table} WHERE oidc_client_id = ?1 AND {HELD_BY_DELEGATE}"), [client_row_id, user_id])?;
            }
            targets.extend(notifiable(tx, &format!("s.oidc_client_id = ?1 AND s.{HELD_BY_DELEGATE}"), "s.id", [client_row_id, user_id])?);
            exec(
                tx,
                &format!("UPDATE oidc_sessions SET terminated_at = ?3 WHERE oidc_client_id = ?1 AND terminated_at IS NULL AND {HELD_BY_DELEGATE}"),
                params![client_row_id, user_id, now],
            )?;
            Ok(targets)
        })?;
        self.notify_all(targets, now);
        Ok(())
    }

    pub fn disconnect_everyone(&self, client_row_id: i64, now: Ts) -> Result<()> {
        let targets = self.write(|tx| {
            exec(
                tx,
                "DELETE FROM oidc_consents WHERE oidc_client_id = ?1",
                [client_row_id],
            )?;
            exec(
                tx,
                "DELETE FROM oidc_refresh_tokens WHERE oidc_client_id = ?1",
                [client_row_id],
            )?;
            close_client_rows(tx, client_row_id, None, now)
        })?;
        self.notify_all(targets, now);
        Ok(())
    }
}

// ---- RP-initiated logout: what a logout request is allowed to lead to -------------------------------------------

pub const LOGOUT_PATH: &str = "/oidc/logout";
/// The spec sets no ceiling on these parameters, so we set one.
const MAX_SHORT_PARAM: usize = 2048;

/// The parameters of one RP-initiated logout request. All optional and none a credential, which is why
/// nothing here on its own ends anything.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct LogoutRequest {
    pub id_token_hint: Option<String>,
    pub client_id: Option<String>,
    pub post_logout_redirect_uri: Option<String>,
    pub state: Option<String>,
    pub source_ip: String,
}

impl LogoutRequest {
    pub fn from(pairs: &[(String, String)], source_ip: &str) -> LogoutRequest {
        // Dropped rather than truncated: a truncated URL is a value nobody sent.
        let bounded =
            |name: &str| parameter(pairs, name).filter(|value| value.encode_utf16().count() <= MAX_SHORT_PARAM);
        LogoutRequest {
            id_token_hint: parameter(pairs, "id_token_hint"),
            client_id: bounded("client_id"),
            post_logout_redirect_uri: bounded("post_logout_redirect_uri"),
            state: bounded("state"),
            source_ip: source_ip.to_string(),
        }
    }

    /// Whether the request speaks for an application: with a hint, a client id or an address to return to.
    pub fn names_an_application(&self) -> bool {
        [&self.id_token_hint, &self.client_id, &self.post_logout_redirect_uri]
            .iter()
            .any(|value| !is_blank(value.as_deref()))
    }
}

/// What a logout request resolved to. No identified client means `application` and `final_redirect` are both
/// `None`, which is what keeps this from being an open redirector.
#[derive(Clone, Debug, Default)]
pub struct LogoutTarget {
    pub application: Option<App>,
    pub final_redirect: Option<String>,
    pub state: Option<String>,
    pub describes_current_session: bool,
}

impl LogoutTarget {
    /// Where to send the browser when there is nothing to sign out of, or once the sign-out is over: the
    /// client's address, else the sign-in page saying the person is signed out. The state is echoed back
    /// untouched, and only onto an address the client registered.
    pub fn destination_or_sign_in(&self) -> String {
        match (
            &self.final_redirect,
            self.state.as_deref().filter(|state| !state.is_empty()),
        ) {
            (None, _) => "/login?reason=signed-out".to_string(),
            (Some(uri), None) => uri.clone(),
            (Some(uri), Some(state)) => format!(
                "{uri}{}state={}",
                if uri.contains('?') { '&' } else { '?' },
                form_encode(state)
            ),
        }
    }
}

impl Provider {
    fn record_logout_rejection(&self, client: &Client, req: &LogoutRequest, detail: String, now: Ts) {
        self.record_rejection(
            &Rejection {
                application_id: client.application_id,
                kind: AuthEventKind::Logout,
                user_id: None,
                subject: Some("anonymous"),
                source_ip: Some(&req.source_ip),
                detail: &detail,
                acting_user_id: None,
            },
            now,
        );
    }

    /// Decides what a logout request is allowed to lead to. Runs identically for the confirmation screen and
    /// for the confirmed action, so nothing the form carries can widen what the confirmation was for. Free
    /// of side effects other than the activity feed, because it also runs for a screen that ends nothing.
    ///
    /// Order matters: the client is identified first, and an address is accepted only from that client's own
    /// list. `session` is used only to tell whether the hint describes this browser, never to widen what may
    /// happen.
    pub fn resolve_logout(&self, req: &LogoutRequest, session: Option<&Session>, now: Ts) -> Result<LogoutTarget> {
        let hint = self.read_hint(req.id_token_hint.as_deref(), now)?;
        let hinted_client = hint.as_ref().and_then(|hint| hint.client_id.as_deref());
        // Both name a client, so both must name the same one, or the screen and the redirect disagree.
        if let (Some(named), Some(hinted)) = (req.client_id.as_deref(), hinted_client)
            && named != hinted
        {
            let reason = format!(
                "client_id {named} does not match the id_token_hint, which was issued to {hinted}. Fix: the client must send its own client_id with an ID token issued to it."
            );
            if let Some(client) = self.read(|db| client_by_client_id(db, named))? {
                self.record_logout_rejection(&client, req, format!("OIDC sign-out rejected: {reason}"), now);
            }
            bail!(ProtocolError::shown(
                reason,
                "That sign-out request is inconsistent. Contact the application's administrator."
            ));
        }
        let client_id = req
            .client_id
            .as_deref()
            .or(hinted_client)
            .filter(|id| !id.trim().is_empty());
        let Some(client) = client_id
            .map(|id| self.read(|db| client_by_client_id(db, id)))
            .transpose()?
            .flatten()
        else {
            return Ok(LogoutTarget::default());
        };
        if !client.logout_enabled {
            // As though the client had never identified itself: the person still signs out, but nothing this
            // application registered is acted on. Indistinguishable from outside, hence the log line.
            tracing::warn!(
                "Sign-out request ignored: client {} has sign-out switched off",
                client.client_id
            );
            self.record_logout_rejection(&client, req, format!("OIDC sign-out request ignored: client {} asked to sign a user out, but sign-out is switched off for it, so the application was left out. Fix: tick \"Enable sign-out for this application\" on the Sign-out tab.", client.client_id), now);
            return Ok(LogoutTarget::default());
        }
        let (application, registered) = self.read(|db| {
            Ok((
                applications::find_by_id(db, client.application_id)?,
                registered_uris(db, UriList::PostLogout, client.id)?,
            ))
        })?;
        let Some(application) = application.filter(|application| application.kind == AppKind::Oidc) else {
            bail!(ProtocolError::new(format!(
                "Client {} has no OIDC application",
                client.client_id
            )));
        };
        let requested = req
            .post_logout_redirect_uri
            .as_deref()
            .filter(|uri| !uri.trim().is_empty());
        // Refused outright rather than quietly dropped: landing on our home page instead looks like a bug.
        if requested.is_some() && !is_registered(&registered, requested) {
            let reason = format!(
                "Unregistered post_logout_redirect_uri for client {}: {}. Fix: add it under \"Post-logout redirect URIs\" on the Sign-out tab; it must match exactly.",
                client.client_id,
                requested.unwrap_or_default()
            );
            self.record_logout_rejection(&client, req, format!("OIDC sign-out rejected: {reason}"), now);
            bail!(ProtocolError::shown(
                reason,
                "That return address is not registered for this application. Contact its administrator."
            ));
        }
        Ok(LogoutTarget {
            application: Some(application),
            final_redirect: requested.map(String::from),
            state: req.state.clone(),
            describes_current_session: self.hint_describes_session(hint.as_ref(), session)?,
        })
    }

    /// Whether the hint describes the session the browser actually holds. It may describe someone else
    /// entirely, and the screen should not name a session it is not ending.
    fn hint_describes_session(&self, hint: Option<&IdTokenHint>, session: Option<&Session>) -> Result<bool> {
        let (Some(hint), Some(session)) = (hint, session) else {
            return Ok(false);
        };
        self.read(|db| {
            if Some(subject_for(db, session.user.id)?) != hint.subject {
                return Ok(false);
            }
            // No sid on file: this browser has signed in to no OIDC application, so the subject is all the
            // hint can be matched against.
            Ok(own_sid(db, session.session_token_id)?.is_none_or(|current| Some(current) == hint.sid))
        })
    }

    /// Notes that a sign-out this application asked for actually happened.
    pub fn record_logout_completed(
        &self,
        target: &LogoutTarget,
        session: Option<&Session>,
        source_ip: &str,
        now: Ts,
    ) -> Result<()> {
        let Some(application) = &target.application else {
            return Ok(());
        };
        self.write(|tx| {
            note_event(
                tx,
                &AuthEvent {
                    application_id: application.id,
                    user_id: session.map(|session| session.user.id),
                    subject: session.map(|session| session.user.login.as_str()),
                    kind: AuthEventKind::Logout,
                    result: AuthResult::Ok,
                    source_ip: Some(source_ip),
                    detail: Some("Signed out at the application's request"),
                    acting_user_id: None,
                },
                now,
            )
        })
    }
}

// ---- userinfo ---------------------------------------------------------------------------------------------------

rules! {
    /// Why a token we signed is refused at userinfo (Java UserInfoService.refusal and delegationRefusal).
    /// Removed or suspended after the token was issued: the token is intact, but there is nobody left to
    /// describe. A token issued for a delegated sign-in is good only while the delegation is.
    /// A token whose `sid` names a session that has ended is refused for its remaining hour too.
    fn userinfo_token(claims: &Claims, user: Option<&User>, (delegation_stands, session_open): (bool, bool), now: Ts) -> Result<(), String> {
        unexpired:           !is_expired(claims, now)
            => format!("the access token for {} has expired{}. Fix: the client must use the refresh_token grant, or sign the user in again, before it calls userinfo.", text(claims, "sub").unwrap_or("null"), expiry(claims).map(|at| format!(" (at {})", at.to_java_string())).unwrap_or_default()),
        subject_is_an_account: user.is_some()
            => format!("the token's subject {} matches no account. Fix: none on the client - the account is gone; the user must sign in with another one.", text(claims, "sub").unwrap_or("null")),
        account_not_removed: user.is_some_and(|user| user.deleted_at.is_none())
            => format!("account {} was removed at {}. Fix: none on the client - the account is gone; the user must sign in with another one.", user.map(|u| u.login.as_str()).unwrap_or_default(), user.and_then(|u| u.deleted_at).map(Ts::to_java_string).unwrap_or_default()),
        account_not_suspended: user.is_some_and(|user| user.suspended_at.is_none())
            => format!("account {} is suspended since {}. Fix: none on the client; reactivate the account on the Users page if it should sign in.", user.map(|u| u.login.as_str()).unwrap_or_default(), user.and_then(|u| u.suspended_at).map(Ts::to_java_string).unwrap_or_default()),
        delegation_still_usable: delegation_stands
            => "the delegation this token was issued under is no longer usable. Fix: none needed; it was revoked, expired or its owner can no longer be signed in as.".into(),
        session_not_ended: session_open
            => format!("the sign-in this token was issued in has ended for {}. Fix: none needed; the user signed out or was signed out, and the client must sign the user in again.", user.map(|u| u.login.as_str()).unwrap_or_default()),
    }
}

impl Provider {
    /// Answers `/userinfo`: the claims to serve, or `None` when the token is not one of ours, not current, or
    /// not an access token. Scoped by the token rather than the stored consent: the token is the grant. A
    /// refused token we signed is recorded in its client's activity feed; a forged or foreign one names
    /// nobody we can trust and stays out of it.
    pub fn userinfo(&self, access_token: &str, source_ip: &str, now: Ts) -> Result<Option<Claims>> {
        // Any age: expiry is checked below, once the token is known to be ours and can name its client.
        let Some(verified) = self.verify(access_token, &Expectation::ACCESS_TOKEN_ANY_AGE, now)? else {
            return Ok(None);
        };
        let (Some(client_id), subject) = (text(&verified, "client_id"), text(&verified, "sub").unwrap_or_default())
        else {
            return Ok(None);
        };
        let Some(client) = self.read(|db| client_by_client_id(db, client_id))? else {
            return Ok(None);
        };
        let scopes: Vec<String> = words(text(&verified, "scope").unwrap_or_default())
            .into_iter()
            .map(String::from)
            .collect();
        let answer = self.read(|db| {
            let user = accounts::find_by_external_id(db, subject)?;
            // The token does not say it was delegated; its `sid` names the session row, and that row does:
            // the open row first, then the newest.
            let session: Option<(Option<Ts>, Option<i64>)> = match text(&verified, "sid") {
                Some(sid) => one(
                    db,
                    "SELECT terminated_at, delegation_id FROM oidc_sessions WHERE sid = ?1 AND oidc_client_id = ?2
                     ORDER BY terminated_at IS NOT NULL, id DESC LIMIT 1",
                    params![sid, client.id],
                )?,
                None => None,
            };
            let delegation_id = session.and_then(|(_, delegation_id)| delegation_id);
            let delegation_stands = match (delegation_id, session, &user) {
                (None, _, _) => true,
                (Some(delegation_id), Some((None, _)), Some(user)) => {
                    find_usable_delegation(db, delegation_id, client.application_id, now)?
                        .is_some_and(|usable| usable.owner.id == user.id)
                }
                _ => false,
            };
            // No row is no verdict: a token without a `sid` (the device grant) hangs on no browser session.
            let session_open = !matches!(session, Some((Some(_), _)));
            if let Err(refusal) = userinfo_token(&verified, user.as_ref(), (delegation_stands, session_open), now) {
                let acting = match delegation_id {
                    Some(delegation_id) => delegate_of(db, delegation_id)?,
                    None => None,
                };
                return Ok(Err((refusal, user.map(|user| user.id), acting)));
            }
            let user = user.context("userinfo rules passed without an account")?;
            let mut body = claims_for_scopes(db, (&user, &self.issuer), (client.application_id, client.id), &scopes)?;
            // The one required claim: without it a relying party cannot tell whose answer this is.
            body.insert("sub".into(), json!(subject));
            Ok(Ok(body))
        })?;
        match answer {
            Ok(body) => Ok(Some(body)),
            Err((refusal, user_id, acting_user_id)) => {
                let detail = format!("OIDC userinfo request rejected: {refusal}");
                tracing::warn!(
                    "OIDC userinfo request rejected for application id={}: {detail}",
                    client.application_id
                );
                self.record_rejection(
                    &Rejection {
                        application_id: client.application_id,
                        kind: AuthEventKind::SignIn,
                        user_id,
                        subject: Some(subject),
                        source_ip: Some(source_ip),
                        detail: &detail,
                        acting_user_id,
                    },
                    now,
                );
                Ok(None)
            }
        }
    }
}

// ---- device flow (RFC 8628): start, let a person decide, let the device collect ---------------------------------

const DEVICE_LIFETIME: Duration = Duration::from_secs(10 * 60);
const DEVICE_INTERVAL_SECONDS: i64 = 5;
const SLOW_DOWN_SECONDS: i64 = 5;
/// Kept a while past expiry so a late poll still reads "expired" rather than nothing at all.
const DEVICE_KEPT_AFTER_EXPIRY: Duration = Duration::from_secs(3600);
const USER_CODE_ATTEMPTS: usize = 5;
/// No vowels, so a user code never spells a word; no look-alikes.
const USER_CODE_ALPHABET: &[u8] = b"BCDFGHJKLMNPQRSTVWXZ";
const USER_CODE_LENGTH: usize = 8;
const MAX_USER_AGENT: usize = 256;

fn generate_user_code() -> String {
    let limit = 256 - 256 % USER_CODE_ALPHABET.len();
    let mut code = String::with_capacity(USER_CODE_LENGTH);
    while code.len() < USER_CODE_LENGTH {
        for byte in crypto::random_bytes::<16>() {
            if (byte as usize) < limit && code.len() < USER_CODE_LENGTH {
                code.push(USER_CODE_ALPHABET[byte as usize % USER_CODE_ALPHABET.len()] as char);
            }
        }
    }
    code
}

/// Upper-cases and drops spaces and dashes; any other character outside the alphabet means no code at all.
pub fn normalize_user_code(typed: &str) -> Option<String> {
    let cleaned: String = typed
        .to_uppercase()
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != '\x0B' && *c != '-')
        .collect();
    (cleaned.len() == USER_CODE_LENGTH && cleaned.bytes().all(|c| USER_CODE_ALPHABET.contains(&c))).then_some(cleaned)
}

pub fn display_user_code(normalized: &str) -> String {
    let (head, tail) = normalized.split_at(USER_CODE_LENGTH / 2);
    format!("{head}-{tail}")
}

row! {
    /// One device authorization as stored. `approved_user_id`, `granted_scopes` and `approved_at` are set
    /// together, once someone approved it.
    pub struct DeviceAuthorization {
        pub id: i64,
        pub user_code: String,
        pub client_id: String,
        pub requested_scopes: String,
        pub status: String,
        pub approved_user_id: Option<i64>,
        pub granted_scopes: Option<String>,
        pub request_ip: String,
        pub request_user_agent: String,
        pub interval_seconds: i64,
        pub last_polled_at: Option<Ts>,
        pub inserted_at: Ts,
        pub expires_at: Ts,
        pub approved_at: Option<Ts>,
    }
}

impl DeviceAuthorization {
    pub fn requested(&self) -> Vec<ApiScope> {
        ApiScope::parse_known(&self.requested_scopes)
    }
}

const DEVICE_COLUMNS: &str = "id, user_code, client_id, requested_scopes, status, approved_user_id, granted_scopes,
    request_ip, request_user_agent, interval_seconds, last_polled_at, inserted_at, expires_at, approved_at";

/// What the device authorization endpoint hands back; `device_code` exists only here, never stored.
#[derive(Clone, Debug, PartialEq)]
pub struct IssuedDeviceAuthorization {
    pub device_code: String,
    pub user_code: String,
    pub expires_in_seconds: u64,
    pub interval_seconds: i64,
}

fn or_unknown(value: &str) -> &str {
    if value.trim().is_empty() { "unknown" } else { value }
}

impl Provider {
    /// Starts a device authorization for the `cli` client. `ip` and `user_agent` say where it was started
    /// from, shown to the person approving it.
    pub fn issue_device_authorization(
        &self,
        requested: &[ApiScope],
        ip: &str,
        user_agent: &str,
        now: Ts,
    ) -> Result<IssuedDeviceAuthorization> {
        let device_code = b64url(&crypto::random_bytes::<32>());
        let user_agent: String = or_unknown(user_agent).chars().take(MAX_USER_AGENT).collect();
        for _attempt in 0..USER_CODE_ATTEMPTS {
            let user_code = generate_user_code();
            let stored = self.write(|tx| {
                exec(tx, "DELETE FROM device_authorizations WHERE expires_at < ?1", [now.minus(DEVICE_KEPT_AFTER_EXPIRY)])?;
                let taken: bool = value(tx, "SELECT EXISTS(SELECT 1 FROM device_authorizations WHERE user_code = ?1 AND status = 'PENDING')", [&user_code])?;
                if taken {
                    return Ok(false);
                }
                exec(
                    tx,
                    "INSERT INTO device_authorizations (device_code_hash, user_code, client_id, requested_scopes, status,
                        request_ip, request_user_agent, interval_seconds, inserted_at, expires_at)
                     VALUES (?1, ?2, ?3, ?4, 'PENDING', ?5, ?6, ?7, ?8, ?9)",
                    params![crypto::token_hash(&device_code), user_code, CLI_CLIENT_ID, ApiScope::join(requested), or_unknown(ip), user_agent, DEVICE_INTERVAL_SECONDS, now, now.plus(DEVICE_LIFETIME)],
                )?;
                Ok(true)
            })?;
            if stored {
                return Ok(IssuedDeviceAuthorization {
                    device_code,
                    user_code,
                    expires_in_seconds: DEVICE_LIFETIME.as_secs(),
                    interval_seconds: DEVICE_INTERVAL_SECONDS,
                });
            }
        }
        bail!(
            "No free user code after {USER_CODE_ATTEMPTS} attempts in org {}",
            self.org.slug()
        )
    }
}

/// The authorization a typed code names, while it can still be decided.
pub fn find_pending_device_authorization(
    db: &Connection,
    typed_user_code: &str,
    now: Ts,
) -> Result<Option<DeviceAuthorization>> {
    let Some(user_code) = normalize_user_code(typed_user_code) else {
        return Ok(None);
    };
    one(
        db,
        &format!(
            "SELECT {DEVICE_COLUMNS} FROM device_authorizations WHERE user_code = ?1 AND status = 'PENDING' AND expires_at > ?2"
        ),
        params![user_code, now],
    )
}

/// False when it was decided, or expired, in the meantime.
pub fn approve_device_authorization(
    tx: &Transaction<'_>,
    authorization_id: i64,
    user_id: i64,
    granted: &[ApiScope],
    now: Ts,
) -> Result<bool> {
    let changed = exec(
        tx,
        "UPDATE device_authorizations SET status = 'APPROVED', approved_user_id = ?2, granted_scopes = ?3, approved_at = ?4
         WHERE id = ?1 AND status = 'PENDING' AND expires_at > ?4",
        params![authorization_id, user_id, ApiScope::join(granted), now],
    )?;
    Ok(changed == 1)
}

pub fn deny_device_authorization(tx: &Transaction<'_>, authorization_id: i64, now: Ts) -> Result<bool> {
    let changed = exec(
        tx,
        "UPDATE device_authorizations SET status = 'DENIED' WHERE id = ?1 AND status = 'PENDING' AND expires_at > ?2",
        params![authorization_id, now],
    )?;
    Ok(changed == 1)
}

/// What the request offers: exactly what it asked for, or the whole pool when it asked for nothing.
pub fn offered_scopes(requested: &[ApiScope]) -> Vec<ApiScope> {
    if requested.is_empty() {
        ApiScope::ALL.to_vec()
    } else {
        requested.to_vec()
    }
}

/// Whether the approver ticked scopes one by one or chose "Select all".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Selection {
    Picked,
    All,
}

/// The scopes to grant. The approver may lower a request but never widen it: `Err` names a picked value that
/// is unknown or not offered.
pub fn accept_scopes(offered: &[ApiScope], picked: &[String], selection: Selection) -> Result<Vec<ApiScope>, String> {
    if selection == Selection::All {
        return Ok(offered.to_vec());
    }
    let mut accepted = BTreeSet::new();
    for value in picked {
        let scope = ApiScope::of(value).ok_or_else(|| format!("Unknown API scope: '{value}'"))?;
        if !offered.contains(&scope) {
            return Err(format!("Scope not offered by this request: '{value}'"));
        }
        accepted.insert(scope);
    }
    Ok(accepted.into_iter().collect())
}

/// What one poll of the token endpoint finds (RFC 8628 §3.5).
#[derive(Debug, PartialEq)]
enum Poll {
    Pending,
    SlowDown,
    Denied,
    /// Expired, already redeemed, or never issued: the client cannot tell these apart, and need not.
    Expired,
    /// Returned once: the same statement marks the authorization redeemed.
    Approved(Box<DeviceAuthorization>),
}

/// Within the caller's transaction, so redeeming and whatever follows commit or roll back together.
fn poll_device_authorization(tx: &Transaction<'_>, device_code: &str, now: Ts) -> Result<Poll> {
    let hash = crypto::token_hash(device_code);
    // Spends an approved authorization and returns it in one statement, so two polls cannot both win.
    let redeemed = one::<DeviceAuthorization>(
        tx,
        &format!(
            "UPDATE device_authorizations SET status = 'REDEEMED' WHERE device_code_hash = ?1 AND status = 'APPROVED' AND expires_at > ?2 RETURNING {DEVICE_COLUMNS}"
        ),
        params![hash, now],
    )?;
    if let Some(redeemed) = redeemed {
        return Ok(Poll::Approved(Box::new(redeemed)));
    }
    let row = one::<DeviceAuthorization>(
        tx,
        &format!("SELECT {DEVICE_COLUMNS} FROM device_authorizations WHERE device_code_hash = ?1"),
        [hash],
    )?;
    let Some(row) = row.filter(|row| row.status != "REDEEMED" && now.is_before(row.expires_at)) else {
        return Ok(Poll::Expired);
    };
    if row.status == "DENIED" {
        return Ok(Poll::Denied);
    }
    // RFC 8628 §3.5: polling faster than the interval earns slow_down, and the interval grows for good.
    let too_fast = row
        .last_polled_at
        .is_some_and(|last| now.is_before(last.plus(Duration::from_secs(row.interval_seconds.max(0) as u64))));
    let interval = if too_fast {
        row.interval_seconds + SLOW_DOWN_SECONDS
    } else {
        row.interval_seconds
    };
    exec(
        tx,
        "UPDATE device_authorizations SET last_polled_at = ?2, interval_seconds = ?3 WHERE id = ?1",
        params![row.id, now, interval],
    )?;
    Ok(if too_fast { Poll::SlowDown } else { Poll::Pending })
}

// ---- API grants: created from an approved device authorization, renewed by rotating refresh tokens --------------

const GRANT_SLIDING: Duration = Duration::from_secs(30 * 86_400);
const GRANT_HARD_CAP: Duration = Duration::from_secs(90 * 86_400);
/// A spent token is kept a day so that replaying it still reads as theft rather than as unknown.
const SPENT_KEPT: Duration = Duration::from_secs(86_400);
/// Revoked or lapsed grants stay listed this long, so their owner sees what happened to them.
const LISTED_AFTER_END: Duration = Duration::from_secs(7 * 86_400);

row! {
    /// One approved device authorization: who allowed which client to do what, and until when. `expires_at`
    /// slides forward with every renewal, never past `hard_expires_at`, which is fixed at approval.
    pub struct ApiGrant {
        pub id: i64,
        pub external_id: String,
        pub user_id: i64,
        pub client_id: String,
        pub scopes: String,
        pub request_ip: String,
        pub request_user_agent: String,
        pub approved_at: Ts,
        pub last_used_at: Option<Ts>,
        pub expires_at: Ts,
        pub hard_expires_at: Ts,
        pub revoked_at: Option<Ts>,
    }
}

impl ApiGrant {
    pub fn scope_list(&self) -> Vec<ApiScope> {
        ApiScope::parse_known(&self.scopes)
    }

    pub fn is_active_at(&self, now: Ts) -> bool {
        self.revoked_at.is_none() && now.is_before(self.expires_at) && now.is_before(self.hard_expires_at)
    }
}

const GRANT: &str = "SELECT id, external_id, user_id, client_id, scopes, request_ip, request_user_agent, approved_at,
    last_used_at, expires_at, hard_expires_at, revoked_at FROM api_grants";
const RECENT_GRANT: &str = "((revoked_at IS NULL AND expires_at > ?1) OR revoked_at > ?1)";

fn grant_by_id(db: &Connection, id: i64) -> Result<Option<ApiGrant>> {
    one(db, &format!("{GRANT} WHERE id = ?1"), [id])
}

/// The grant with this id whatever its state, for pages that show revoked and lapsed grants too.
pub fn find_grant(db: &Connection, external_id: &str) -> Result<Option<ApiGrant>> {
    one(db, &format!("{GRANT} WHERE external_id = ?1"), [external_id])
}

pub fn grants_of_user(db: &Connection, user_id: i64, now: Ts) -> Result<Vec<ApiGrant>> {
    all(
        db,
        &format!("{GRANT} WHERE {RECENT_GRANT} AND user_id = ?2 ORDER BY approved_at DESC, id DESC"),
        params![now.minus(LISTED_AFTER_END), user_id],
    )
}

pub fn grants_of_org(db: &Connection, now: Ts) -> Result<Vec<ApiGrant>> {
    all(
        db,
        &format!("{GRANT} WHERE {RECENT_GRANT} ORDER BY approved_at DESC, id DESC"),
        [now.minus(LISTED_AFTER_END)],
    )
}

pub fn revoke_grant(tx: &Transaction<'_>, external_id: &str, now: Ts) -> Result<()> {
    exec(
        tx,
        "UPDATE api_grants SET revoked_at = ?2 WHERE external_id = ?1 AND revoked_at IS NULL",
        params![external_id, now],
    )?;
    Ok(())
}

/// False when no active grant of that user has this id.
pub fn revoke_own_grant(tx: &Transaction<'_>, external_id: &str, user_id: i64, now: Ts) -> Result<bool> {
    let changed = exec(
        tx,
        "UPDATE api_grants SET revoked_at = ?3 WHERE external_id = ?1 AND user_id = ?2 AND revoked_at IS NULL",
        params![external_id, user_id, now],
    )?;
    Ok(changed == 1)
}

/// Ends every grant of a user: on suspension, removal, or loss of admin access.
pub fn revoke_grants_of_user(db: &Connection, user_id: i64, now: Ts) -> Result<()> {
    exec(
        db,
        "UPDATE api_grants SET revoked_at = ?2 WHERE user_id = ?1 AND revoked_at IS NULL",
        params![user_id, now],
    )?;
    Ok(())
}

fn revoke_grant_row(tx: &Transaction<'_>, grant_id: i64, now: Ts) -> Result<()> {
    exec(
        tx,
        "UPDATE api_grants SET revoked_at = ?2 WHERE id = ?1 AND revoked_at IS NULL",
        params![grant_id, now],
    )?;
    Ok(())
}

fn grant_of_refresh_token(db: &Connection, hash: &[u8; 32]) -> Result<Option<i64>> {
    scalar(
        db,
        "SELECT grant_id FROM api_grant_tokens WHERE token_hash = ?1",
        [hash],
    )
}

/// RFC 7009 for the `cli` client's refresh tokens: revoking one ends its grant. An unknown token is not an
/// error, so the caller learns nothing from the answer.
pub fn revoke_by_refresh_token(tx: &Transaction<'_>, refresh_token: &str, now: Ts) -> Result<()> {
    if let Some(grant_id) = grant_of_refresh_token(tx, &crypto::token_hash(refresh_token))? {
        revoke_grant_row(tx, grant_id, now)?;
    }
    Ok(())
}

fn insert_grant_token(tx: &Transaction<'_>, grant_id: i64, now: Ts) -> Result<String> {
    let token = crypto::token();
    exec(
        tx,
        "DELETE FROM api_grant_tokens WHERE used_at < ?1",
        [now.minus(SPENT_KEPT)],
    )?;
    exec(
        tx,
        "INSERT INTO api_grant_tokens (grant_id, token_hash, issued_at) VALUES (?1, ?2, ?3)",
        params![grant_id, crypto::token_hash(&token), now],
    )?;
    Ok(token)
}

/// A fresh grant and its first refresh token, which exists only here and in the response.
fn create_grant(tx: &Transaction<'_>, approved: &DeviceAuthorization, now: Ts) -> Result<(ApiGrant, String)> {
    let approved_at = approved.approved_at.unwrap_or(now);
    let id = insert(
        tx,
        "INSERT INTO api_grants (external_id, user_id, client_id, scopes, request_ip, request_user_agent, approved_at,
            expires_at, hard_expires_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            crypto::global_id(),
            approved.approved_user_id,
            approved.client_id,
            approved.granted_scopes,
            approved.request_ip,
            approved.request_user_agent,
            approved_at,
            now.plus(GRANT_SLIDING),
            approved_at.plus(GRANT_HARD_CAP)
        ],
    )?;
    let token = insert_grant_token(tx, id, now)?;
    Ok((
        grant_by_id(tx, id)?.context("the API grant just created is missing")?,
        token,
    ))
}

/// What a renewal of an API grant re-checks.
struct GrantRenewalFacts {
    grant_active: bool,
    account_active: bool,
    still_admin: bool,
}

rules! {
    /// Java ApiGrantService.refusalFor. The reason is for the log only; the client learns nothing beyond invalid_grant.
    fn grant_renewal(f: &GrantRenewalFacts) -> Result<(), &'static str> {
        grant_active:   f.grant_active   => "grant revoked or expired",
        account_active: f.account_active => "user removed or suspended",
        still_admin:    f.still_admin    => "user no longer has admin access",
    }
}

/// Rotates a grant's refresh token and slides its expiry; `Err` is why not. A spent token presented again
/// means someone copied it: the whole grant goes.
fn renew_grant(tx: &Transaction<'_>, refresh_token: &str, now: Ts) -> Result<Result<(ApiGrant, String), String>> {
    let hash = crypto::token_hash(refresh_token);
    // Stamps and returns in one statement, so two concurrent renewals cannot both win.
    let spent: Option<i64> = scalar(
        tx,
        "UPDATE api_grant_tokens SET used_at = ?2 WHERE token_hash = ?1 AND used_at IS NULL RETURNING grant_id",
        params![hash, now],
    )?;
    let Some(grant_id) = spent else {
        return Ok(Err(match grant_of_refresh_token(tx, &hash)? {
            None => "unknown refresh token".to_string(),
            Some(known) => {
                revoke_grant_row(tx, known, now)?;
                format!("refresh token replayed; grant {known} revoked")
            }
        }));
    };
    let grant = grant_by_id(tx, grant_id)?;
    let user = match &grant {
        Some(grant) => accounts::find_user(tx, grant.user_id)?,
        None => None,
    };
    let facts = GrantRenewalFacts {
        grant_active: grant.as_ref().is_some_and(|grant| grant.is_active_at(now)),
        account_active: user.as_ref().is_some_and(User::is_usable),
        still_admin: match &user {
            Some(user) => accounts::has_admin_access(tx, user.id)?,
            None => false,
        },
    };
    let (Ok(()), Some(grant)) = (grant_renewal(&facts), &grant) else {
        return Ok(Err(format!(
            "{} (grant {grant_id})",
            grant_renewal(&facts).err().unwrap_or_default()
        )));
    };
    let slid = now.plus(GRANT_SLIDING);
    let expires_at = if slid.is_before(grant.hard_expires_at) {
        slid
    } else {
        grant.hard_expires_at
    };
    exec(
        tx,
        "UPDATE api_grants SET expires_at = ?2 WHERE id = ?1",
        params![grant.id, expires_at],
    )?;
    let token = insert_grant_token(tx, grant.id, now)?;
    Ok(Ok((
        grant_by_id(tx, grant.id)?.context("the renewed API grant is missing")?,
        token,
    )))
}

impl Provider {
    /// The token endpoint's answers for the built-in `cli` client: the device grant and its renewals.
    fn api_exchange(&self, req: &TokenRequest, now: Ts) -> Result<TokenOutcome> {
        // `cli` is public: a secret or an Authorization header means someone else is pretending to be it.
        if req.sent_credentials() {
            return Ok(TokenOutcome::unauthorized_client(req.uses_authorization_header()));
        }
        if req.client_id_param.as_deref() != Some(CLI_CLIENT_ID) {
            return Ok(TokenOutcome::bad_request(OidcError::UnauthorizedClient));
        }
        let issued = if req.grant_type.as_deref() == Some(DEVICE_CODE_GRANT) {
            let Some(device_code) = req.device_code.as_deref().filter(|code| !code.trim().is_empty()) else {
                return Ok(TokenOutcome::bad_request(OidcError::InvalidRequest));
            };
            // Spending the code and creating the grant commit together: a failure leaves the code redeemable.
            let poll = self.write(|tx| match poll_device_authorization(tx, device_code, now)? {
                Poll::Approved(approved) => create_grant(tx, &approved, now).map(Ok),
                other => Ok(Err(other)),
            })?;
            match poll {
                Ok(issued) => issued,
                Err(Poll::SlowDown) => return Ok(TokenOutcome::bad_request(OidcError::SlowDown)),
                Err(Poll::Denied) => return Ok(TokenOutcome::bad_request(OidcError::AccessDenied)),
                Err(Poll::Expired) => {
                    return Ok(TokenOutcome::bad_request(OidcError::ExpiredToken));
                }
                Err(_) => return Ok(TokenOutcome::bad_request(OidcError::AuthorizationPending)),
            }
        } else {
            let Some(refresh_token) = req.refresh_token.as_deref().filter(|token| !token.trim().is_empty()) else {
                return Ok(TokenOutcome::bad_request(OidcError::InvalidRequest));
            };
            match self.write(|tx| renew_grant(tx, refresh_token, now))? {
                Ok(issued) => issued,
                Err(reason) => {
                    tracing::warn!("API token renewal refused in org {}: {reason}", self.org.slug());
                    return Ok(TokenOutcome::bad_request(OidcError::InvalidGrant));
                }
            }
        };
        let (grant, refresh_token) = issued;
        let subject = self.read(|db| subject_for(db, grant.user_id))?;
        let access_token = self.api_access_token(&self.signer(now)?, &subject, &grant, now)?;
        Ok(TokenOutcome::Issued(ordered_json(&[
            ("access_token", json!(access_token)),
            ("token_type", json!("Bearer")),
            ("expires_in", json!(API_ACCESS_TOKEN_LIFETIME.as_secs())),
            ("refresh_token", json!(refresh_token)),
            ("scope", json!(grant.scopes)),
        ])))
    }
}

// ---- API usage: the last 24 hours of calls per grant ------------------------------------------------------------

const USAGE_KEPT: Duration = Duration::from_secs(86_400);
const USAGE_LISTED: i64 = 500;
pub const USAGE_BUFFER_CAPACITY: usize = 10_000;

/// One authorized API call, as shown on the grant's usage list.
#[derive(Clone, Debug, PartialEq)]
pub struct ApiCall {
    pub grant_id: i64,
    pub at: Ts,
    pub method: String,
    pub path_template: String,
    pub scope: ApiScope,
    pub status: u16,
    pub ip: String,
}

/// Keeps API calls in memory until one task writes them in batches. A write per call would add a second
/// writer to every request on a database that serializes writers. A crash loses a few seconds of rows, which
/// is acceptable: this is a visibility aid, not an audit trail.
pub struct UsageBuffer {
    pending: Mutex<VecDeque<(String, ApiCall)>>,
    capacity: usize,
}

impl Default for UsageBuffer {
    fn default() -> UsageBuffer {
        UsageBuffer::with_capacity(USAGE_BUFFER_CAPACITY)
    }
}

impl UsageBuffer {
    pub fn with_capacity(capacity: usize) -> UsageBuffer {
        UsageBuffer {
            pending: Mutex::new(VecDeque::new()),
            capacity,
        }
    }

    /// Never blocks: when the buffer is full the oldest call makes room.
    pub fn record(&self, org_slug: &str, call: ApiCall) {
        let mut pending = self.pending.lock().expect("API usage buffer lock");
        if pending.len() >= self.capacity {
            pending.pop_front();
            tracing::warn!("API usage buffer was full; dropped the oldest call");
        }
        pending.push_back((org_slug.to_string(), call));
    }

    /// Everything buffered so far, oldest first, as (organization, call).
    pub fn drain(&self) -> Vec<(String, ApiCall)> {
        self.pending.lock().expect("API usage buffer lock").drain(..).collect()
    }
}

/// Writes one organization's buffered calls. A call whose grant was deleted meanwhile is dropped rather than
/// failing the whole batch.
pub fn write_usage(tx: &Transaction<'_>, calls: &[ApiCall], now: Ts) -> Result<()> {
    for call in calls {
        exec(
            tx,
            "INSERT INTO api_usage (grant_id, at, method, path_template, scope, status, ip)
             SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7 WHERE EXISTS (SELECT 1 FROM api_grants WHERE id = ?1)",
            params![
                call.grant_id,
                call.at,
                call.method,
                call.path_template,
                call.scope.stored_name(),
                call.status,
                call.ip
            ],
        )?;
    }
    for call in calls {
        exec(
            tx,
            "UPDATE api_grants SET last_used_at = ?2 WHERE id = ?1 AND (last_used_at IS NULL OR last_used_at < ?2)",
            params![call.grant_id, call.at],
        )?;
    }
    exec(tx, "DELETE FROM api_usage WHERE at < ?1", [now.minus(USAGE_KEPT)])?;
    Ok(())
}

/// A grant's calls in the last 24 hours, newest first, and which of its scopes those calls used.
pub fn grant_usage(db: &Connection, grant_id: i64, now: Ts) -> Result<(Vec<ApiCall>, BTreeSet<ApiScope>)> {
    let rows = all::<(i64, Ts, String, String, String, u16, String)>(
        db,
        "SELECT grant_id, at, method, path_template, scope, status, ip FROM api_usage
         WHERE grant_id = ?1 AND at >= ?2 ORDER BY at DESC, id DESC LIMIT ?3",
        params![grant_id, now.minus(USAGE_KEPT), USAGE_LISTED],
    )?;
    let calls: Vec<ApiCall> = rows
        .into_iter()
        .filter_map(|(grant_id, at, method, path_template, scope, status, ip)| {
            Some(ApiCall {
                grant_id,
                at,
                method,
                path_template,
                scope: ApiScope::of_stored(&scope)?,
                status,
                ip,
            })
        })
        .collect();
    let used = calls.iter().map(|call| call.scope).collect();
    Ok((calls, used))
}

// ---- API authentication: the bearer token alone, never a session cookie -----------------------------------------

/// Why an `/api` call is refused, shaped like an OAuth error so one client parser handles both.
#[derive(Clone, Debug, PartialEq)]
pub enum ApiRejection {
    NoOrganization,
    MissingToken,
    InvalidToken,
    NotAdmin,
    TwoStepRequired,
    InsufficientScope(ApiScope),
    RateLimited,
    UnscopedHandler(String),
}

impl ApiRejection {
    pub fn status(&self) -> u16 {
        match self {
            ApiRejection::NoOrganization => 404,
            ApiRejection::MissingToken | ApiRejection::InvalidToken => 401,
            ApiRejection::NotAdmin | ApiRejection::TwoStepRequired | ApiRejection::InsufficientScope(_) => 403,
            ApiRejection::RateLimited => 429,
            ApiRejection::UnscopedHandler(_) => 500,
        }
    }

    pub fn error(&self) -> &'static str {
        match self {
            ApiRejection::NoOrganization => "not_found",
            ApiRejection::MissingToken | ApiRejection::InvalidToken => "invalid_token",
            ApiRejection::NotAdmin | ApiRejection::TwoStepRequired => "access_denied",
            ApiRejection::InsufficientScope(_) => "insufficient_scope",
            ApiRejection::RateLimited => "rate_limited",
            ApiRejection::UnscopedHandler(_) => "server_error",
        }
    }

    pub fn description(&self) -> String {
        match self {
            ApiRejection::NoOrganization => "The API is served on an organization's own host.".into(),
            ApiRejection::MissingToken => "Send an access token as 'Authorization: Bearer <token>'.".into(),
            ApiRejection::InvalidToken => {
                "The access token is invalid, expired, or its grant was revoked; get a new one.".into()
            }
            ApiRejection::NotAdmin => "Your account no longer has admin access in this organization.".into(),
            ApiRejection::TwoStepRequired => {
                "Your organization requires two-step sign-in; set it up in the browser, then try again.".into()
            }
            ApiRejection::InsufficientScope(scope) => format!("This token lacks the scope '{}'.", scope.value()),
            ApiRejection::RateLimited => "Too many calls with this grant; wait a minute and try again.".into(),
            ApiRejection::UnscopedHandler(handler) => format!("API handler {handler} declares no @RequiresScope."),
        }
    }

    /// The `WWW-Authenticate` value, where RFC 6750 asks for one.
    pub fn challenge(&self) -> Option<String> {
        match self {
            ApiRejection::MissingToken | ApiRejection::InvalidToken => Some("Bearer error=\"invalid_token\"".into()),
            ApiRejection::InsufficientScope(scope) => Some(format!(
                "Bearer error=\"insufficient_scope\", scope=\"{}\"",
                scope.value()
            )),
            _ => None,
        }
    }

    pub fn body(&self) -> Value {
        json!({ "error": self.error(), "error_description": self.description() })
    }
}

/// RFC 6750 §2.1: the token from an `Authorization: Bearer` header, and only the header. The RFC also allows
/// a query parameter, which would put a live credential into access logs and `Referer`.
pub fn bearer_token(authorization: Option<&str>) -> Option<&str> {
    let header = authorization?;
    let scheme = header
        .get(..7)
        .filter(|scheme| scheme.eq_ignore_ascii_case("Bearer "))?;
    Some(header[scheme.len()..].trim()).filter(|token| !token.is_empty())
}

/// Who is calling the API, through which grant.
#[derive(Clone, Debug, PartialEq)]
pub struct ApiPrincipal {
    pub grant: ApiGrant,
    pub user: User,
}

/// What every API call is checked against, on every call.
#[derive(Default)]
struct ApiCallerFacts {
    /// A token of ours, unexpired, typed `at+jwt`, carrying a grant id and issued to `cli`.
    is_api_token: bool,
    grant_active: bool,
    /// The token's subject exists, is neither removed nor suspended, and is the grant's user.
    account_owns_grant: bool,
    still_admin: bool,
    two_step_overdue: bool,
}

rules! {
    /// Java ApiAuthInterceptor.authenticate.
    fn api_caller(f: &ApiCallerFacts) -> Result<(), ApiRejection> {
        token_is_an_api_access_token: f.is_api_token        => ApiRejection::InvalidToken,
        grant_active:                 f.grant_active        => ApiRejection::InvalidToken,
        account_active_and_owns_grant: f.account_owns_grant => ApiRejection::InvalidToken,
        still_admin:                  f.still_admin         => ApiRejection::NotAdmin,
        // A grant outlives the sessions the enrolment gate watches, so it answers to the deadline alone.
        two_step_not_overdue:         !f.two_step_overdue   => ApiRejection::TwoStepRequired,
    }
}

rules! {
    /// Java ApiAuthInterceptor.authorize: every handler under `/api` must declare a scope, and the grant must hold it.
    pub fn api_scope(granted: &[ApiScope], required: Option<ApiScope>, handler: &str) -> Result<(), ApiRejection> {
        handler_declares_scope: required.is_some()
            => ApiRejection::UnscopedHandler(handler.to_string()),
        scope_granted:          required.is_some_and(|scope| granted.contains(&scope))
            => ApiRejection::InsufficientScope(required.unwrap_or(ApiScope::UsersRead)),
    }
}

impl Provider {
    /// Authenticates an `/api` call and checks, on every call, that the grant is still active and its user
    /// still an admin.
    pub fn authenticate_api(&self, token: Option<&str>, now: Ts) -> Result<Result<ApiPrincipal, ApiRejection>> {
        let Some(token) = token else {
            return Ok(Err(ApiRejection::MissingToken));
        };
        let claims = self.verify(token, &Expectation::ACCESS_TOKEN, now)?.unwrap_or_default();
        let grant_id = text(&claims, "gid").filter(|_| text(&claims, "client_id") == Some(CLI_CLIENT_ID));
        let (grant, user, mut facts) = self.read(|db| {
            let grant = match grant_id {
                Some(grant_id) => find_grant(db, grant_id)?.filter(|grant| grant.is_active_at(now)),
                None => None,
            };
            let user = accounts::find_by_external_id(db, text(&claims, "sub").unwrap_or_default())?
                .filter(|user| user.is_usable() && grant.as_ref().is_some_and(|grant| grant.user_id == user.id));
            let facts = ApiCallerFacts {
                is_api_token: grant_id.is_some(),
                grant_active: grant.is_some(),
                account_owns_grant: user.is_some(),
                still_admin: match &user {
                    Some(user) => accounts::has_admin_access(db, user.id)?,
                    None => false,
                },
                two_step_overdue: false,
            };
            Ok((grant, user, facts))
        })?;
        // Last, and only for a caller every other rule lets in: asking may start the user's deadline.
        if let (Ok(()), Some(user)) = (api_caller(&facts), &user) {
            facts.two_step_overdue = crate::mfa::is_overdue_blocking(&self.org, user.id, now)?;
        }
        Ok(match (api_caller(&facts), grant, user) {
            (Ok(()), Some(grant), Some(user)) => Ok(ApiPrincipal { grant, user }),
            (verdict, _, _) => Err(verdict.err().unwrap_or(ApiRejection::InvalidToken)),
        })
    }
}

// ---- discovery --------------------------------------------------------------------------------------------------

impl Provider {
    /// The OpenID Provider metadata document. Only endpoints that exist are advertised: several relying-party
    /// libraries dial an advertised endpoint unconditionally and fail the sign-in on a 404.
    pub fn discovery(&self) -> Result<String> {
        let at = |path: &str| json!(format!("{}{path}", self.issuer));
        let registration = self
            .read(registration::is_open)?
            .then(|| ("registration_endpoint", at(registration::PATH)));
        let scopes: Vec<&str> = SCOPES
            .iter()
            .map(|(scope, _)| *scope)
            .chain(ApiScope::ALL.map(ApiScope::value))
            .collect();
        let endpoints = [
            ("issuer", json!(self.issuer)),
            ("authorization_endpoint", at("/oidc/authorize")),
            ("token_endpoint", at("/oidc/token")),
            ("jwks_uri", at("/oidc/jwks.json")),
            ("userinfo_endpoint", at("/oidc/userinfo")),
            ("end_session_endpoint", at(LOGOUT_PATH)),
            ("device_authorization_endpoint", at("/oidc/device_authorization")),
            ("revocation_endpoint", at("/oidc/revoke")),
        ];
        let capabilities = [
            ("scopes_supported", json!(scopes)),
            ("response_types_supported", json!(["code"])),
            ("response_modes_supported", json!(RESPONSE_MODES)),
            (
                "grant_types_supported",
                json!(["authorization_code", "refresh_token", DEVICE_CODE_GRANT]),
            ),
            ("subject_types_supported", json!(["public"])),
            ("id_token_signing_alg_values_supported", json!(["RS256"])),
            // "none" is how a public client identifies itself: it has no secret to present.
            (
                "token_endpoint_auth_methods_supported",
                json!(["client_secret_basic", "client_secret_post", "none"]),
            ),
            ("code_challenge_methods_supported", json!([S256])),
            // RFC 9207. One host serves many issuers here, so a client needs to know which one answered.
            ("authorization_response_iss_parameter_supported", json!(true)),
            ("backchannel_logout_supported", json!(true)),
            ("frontchannel_logout_supported", json!(true)),
            // Advertising this and then omitting sid is what makes libraries reject a logout token.
            ("backchannel_logout_session_supported", json!(true)),
            ("frontchannel_logout_session_supported", json!(true)),
            ("acr_values_supported", json!(MULTI_FACTOR_ACRS)),
            // Of the claims request only id_token.acr changes what is issued; the rest is ignored, as Core 5.5 allows.
            ("claims_parameter_supported", json!(true)),
            ("request_parameter_supported", json!(false)),
            // Absent means true (Discovery 3), so the refusal has to be said.
            ("request_uri_parameter_supported", json!(false)),
            // No request object is accepted, as the two members above say. The list is there for the OIDF
            // conformance suite: it runs its request object tests unless `none` is missing from it, and in the
            // Form Post plan they fail on a provider that refuses them. Discovery 4.2 forbids an empty list.
            ("request_object_signing_alg_values_supported", json!(["RS256"])),
            (
                "claims_supported",
                json!([
                    "sub",
                    "iss",
                    "aud",
                    "exp",
                    "iat",
                    "auth_time",
                    "nonce",
                    "azp",
                    "sid",
                    "amr",
                    "acr",
                    "act",
                    "name",
                    "given_name",
                    "family_name",
                    "preferred_username",
                    "picture",
                    "email",
                    "email_verified",
                    "groups",
                    "role"
                ]),
            ),
        ];
        let members: Vec<(&str, Value)> = endpoints.into_iter().chain(registration).chain(capabilities).collect();
        Ok(ordered_json(&members))
    }
}

// ---- the activity feed of an application ------------------------------------------------------------------------

fn note_event(tx: &Transaction<'_>, event: &AuthEvent<'_>, now: Ts) -> Result<()> {
    applications::record_auth_event(tx, event, now).map(|_| ())
}

impl Provider {
    /// Writes a refused protocol message to the application's activity feed, for its admin. The caller is
    /// already answering with the rejection; a failed write must not replace it.
    fn record_rejection(&self, rejection: &Rejection<'_>, now: Ts) {
        let recorded = self.write(|tx| {
            applications::record_rejection(tx, rejection, now);
            Ok(())
        });
        if let Err(error) = recorded {
            tracing::warn!(
                "Could not record rejection for application id={}: {error:#}",
                rejection.application_id
            );
        }
    }
}

// ---- sessions ending elsewhere ----------------------------------------------------------------------------------

/// Finds the provider of an organization for work that starts outside an OIDC request: the sessions service
/// only knows the org, while a logout token needs the key hierarchy and the issuer. The web layer registers
/// one resolver per running application.
pub type ProviderResolver =
    Arc<dyn Fn(Arc<Org>) -> std::pin::Pin<Box<dyn Future<Output = Option<(Provider, Ts)>> + Send>> + Send + Sync>;

static RESOLVERS: Mutex<Vec<ProviderResolver>> = Mutex::new(Vec::new());

pub fn register_provider_resolver(resolver: ProviderResolver) {
    RESOLVERS.lock().expect("OIDC resolver lock").push(resolver);
}

/// Java LogoutOnSessionEnd: sessions of a user ended; close their OIDC sessions and send back-channel logout.
pub async fn sessions_ended(org: &Arc<Org>, _user_id: i64, session_token_ids: &[i64]) -> Result<()> {
    let resolvers: Vec<ProviderResolver> = RESOLVERS.lock().expect("OIDC resolver lock").clone();
    let mut found = None;
    for resolver in resolvers {
        found = resolver(org.clone()).await;
        if found.is_some() {
            break;
        }
    }
    let Some((provider, now)) = found else {
        bail!(
            "no running application owns org {}; its OIDC sessions stay open and nobody is told",
            org.slug()
        );
    };
    let ids = session_token_ids.to_vec();
    // Inside the runtime, so the notifications can be spawned from the blocking thread.
    provider.run(move |provider| provider.sessions_ended(&ids, now)).await
}

// ---- delegation: thin calls into delegation.rs, which owns every decision -----------------------------------------

pub use crate::delegation::{
    Choice as DelegationChoice, Decision as DelegationDecision, Usable as UsableDelegation, decide as decide_delegation,
};

// Java DelegationService.usableForSignIn: the delegations `delegate_id` may use for this application now.
// Java DelegationService.findUsableIn: the one delegation, if its delegate may use it right now.
// Java DelegationChoiceMarker.read: the chooser's answer in `_as`, bound to this org and browser session;
// anything that does not verify reads as absent.
// Java DelegationService.recordSignedIn: note in the delegate's trail that they signed in as the owner.
// The owner is told after the commit (`delegation::announce_signed_in`).
// The delegate behind a delegation, so a refusal is filed under who actually asked.
use crate::delegation::{
    delegate_of, find_usable as find_usable_delegation, read_choice as read_delegation_choice,
    record_signed_in_as as record_delegated_sign_in, usable_for_sign_in as usable_delegations_for_sign_in,
};

// ---- hook: addresses this server may call (Java NonRoutableAddresses) -------------------------------------------

/// `None` when the URL is safe for this server to call, otherwise what is wrong with it
/// (`url_guard::check_non_routable`). An ordinary looking address may resolve to a database, an admin panel,
/// or the metadata service on `169.254.169.254`. Callers must also discard the response. Resolves the host:
/// call it outside a transaction.
pub fn callable_address_refusal(uri: &str, allow_loopback: bool) -> Option<String> {
    callable_address(uri, allow_loopback)
        .err()
        .map(|refusal| refusal.to_string())
}

/// The checked URL with the addresses it resolved to, for a client pinned to them.
fn callable_address(uri: &str, allow_loopback: bool) -> Result<crate::url_guard::Checked, crate::url_guard::Refusal> {
    let loopback = match allow_loopback {
        true => crate::url_guard::Loopback::AllowForDevelopment,
        false => crate::url_guard::Loopback::Reject,
    };
    crate::url_guard::check_non_routable(uri, loopback)
}

// ---- diagnostics: would this application work right now, without involving a user ------------------------------

impl Provider {
    /// Java DiagnosticsService.testSignIn: signs a sample ID token and verifies it against the PUBLISHED keys,
    /// the way a relying party would. Checking a key against itself only proves RSA works. `Ok` and `Err` are
    /// the message the administrator reads.
    pub fn sign_in_check(&self, client_id: &str, now: Ts) -> Result<String, String> {
        let broken = |error: anyhow::Error| format!("Sign-in pipeline failed: {error:#}");
        let signer = self.signer(now).map_err(broken)?;
        let spec = IdTokenSpec {
            subject: "diagnostic-subject",
            client_id,
            auth_time: now,
            nonce: None,
            sid: "diagnostic-sid",
            amr: &[],
            extra_claims: Claims::new(),
            multi_factor_acr: MULTI_FACTOR_ACR,
        };
        let sample = self.id_token(&signer, spec, now).map_err(broken)?;
        let published = self.read(|db| publishable(db, now)).map_err(broken)?;
        let kid = &signer.kid;
        if !published.iter().any(|key| &key.kid == kid) {
            return Err(format!(
                "Signed with a key that is not in the published JWKS: kid={kid}"
            ));
        }
        if verify_token(&sample, &Expectation::ID_TOKEN, &published, &self.issuer, now).is_none() {
            return Err(format!("Published key did not verify the token it signed: kid={kid}"));
        }
        Ok(format!(
            "Signed a sample ID token and verified it against the published JWKS (kid={kid})"
        ))
    }

    /// Java DiagnosticsService.testSignOut: whether the back-channel address answers. No logout token, so
    /// nobody is signed out; any HTTP answer counts, the point is whether the address is live.
    pub async fn sign_out_check(&self, client: &Client) -> Result<String, String> {
        let Some(uri) = client
            .backchannel_logout_uri
            .clone()
            .filter(|_| client.has_backchannel_logout())
        else {
            return Err(if client.logout_enabled {
                "No back-channel logout URI is set for this application".into()
            } else {
                "Sign-out is switched off for this application".into()
            });
        };
        let dev = self.dev;
        let target = uri.clone();
        let checked = tokio::task::spawn_blocking(move || callable_address(&target, dev))
            .await
            .map_err(|e| format!("Back-channel address could not be checked: {e}"))?
            .map_err(|reason| format!("Back-channel address refused: {reason}"))?;
        let pinned =
            backchannel_client(&checked).map_err(|_| "Back-channel address could not be reached".to_string())?;
        let answer = pinned
            .post(&uri)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .timeout(Duration::from_secs(3))
            .send()
            .await;
        match answer {
            Ok(response) => Ok(format!(
                "Back-channel address answered (HTTP {}); nobody was signed out",
                response.status().as_u16()
            )),
            Err(_) => Err("Back-channel address could not be reached".into()),
        }
    }
}

// ---- backup: this area's sections of an organization bundle (Java backup/OidcTables, BundleKeyChecks) -------------

/// The org's OIDC keys, and the one OIDC client per application with its child rows. In insert order.
pub const BACKUP_TABLES: [crate::backup::Table; 6] = [
    crate::backup::Table::new(
        "oidcSigningKeys",
        "OidcSigningKey",
        "kid status publicKeyDer:bytes privateKeyPkcs8:sealed signatureAlgorithm validFrom validTo insertedAt retiredAt",
        "SELECT kid, status, public_key_der, dek_id, material_ciphertext, signature_algorithm, valid_from, valid_to,
                inserted_at, retired_at FROM oidc_signing_keys ORDER BY id",
        "INSERT INTO oidc_signing_keys (kid, status, public_key_der, dek_id, material_ciphertext, signature_algorithm,
                valid_from, valid_to, inserted_at, retired_at)
         VALUES (:kid, :status, :publicKeyDer, :dekId, :materialCiphertext, :signatureAlgorithm, :validFrom, :validTo,
                :insertedAt, :retiredAt)",
    )
    .sealed(KeyName::OidcSigningKeyEncryptionKey, ":dekId", ":materialCiphertext"),
    crate::backup::Table::new(
        "oidcClients",
        "OidcClient",
        "application clientId clientType secretHash:bytes scopes requireConsent:bool requirePkce:bool
         allowRefreshTokens:bool logoutEnabled:bool backchannelLogoutUri frontchannelLogoutUri insertedAt updatedAt
         initiateLoginUri registrationTokenHash:bytes",
        "SELECT a.slug, o.client_id, o.client_type, o.secret_hash, o.scopes, o.require_consent, o.require_pkce,
                o.allow_refresh_tokens, o.logout_enabled, o.backchannel_logout_uri, o.frontchannel_logout_uri,
                o.inserted_at, o.updated_at, o.initiate_login_uri, o.registration_token_hash
         FROM oidc_clients o JOIN applications a ON a.id = o.application_id ORDER BY o.id",
        "INSERT INTO oidc_clients (application_id, client_id, client_type, secret_hash, scopes, require_consent,
                require_pkce, allow_refresh_tokens, logout_enabled, backchannel_logout_uri, frontchannel_logout_uri,
                inserted_at, updated_at, initiate_login_uri, registration_token_hash)
         VALUES ((SELECT id FROM applications WHERE slug = :application), :clientId, :clientType, :secretHash, :scopes,
                :requireConsent, :requirePkce, :allowRefreshTokens, :logoutEnabled, :backchannelLogoutUri,
                :frontchannelLogoutUri, :insertedAt, :updatedAt, :initiateLoginUri, :registrationTokenHash)",
    ),
    crate::backup::Table::new(
        "oidcRedirectUris",
        "OidcRedirectUri",
        "application uri insertedAt",
        "SELECT a.slug, r.uri, r.inserted_at FROM oidc_redirect_uris r JOIN oidc_clients o ON o.id =
         r.oidc_client_id JOIN applications a ON a.id = o.application_id ORDER BY r.id",
        "INSERT INTO oidc_redirect_uris (oidc_client_id, uri, inserted_at) VALUES ((SELECT o.id FROM
         oidc_clients o JOIN applications a ON a.id = o.application_id WHERE a.slug = :application), :uri,
         :insertedAt)",
    ),
    crate::backup::Table::new(
        "oidcPostLogoutRedirectUris",
        "OidcPostLogoutRedirectUri",
        "application uri insertedAt",
        "SELECT a.slug, r.uri, r.inserted_at FROM oidc_post_logout_redirect_uris r JOIN oidc_clients o ON
         o.id = r.oidc_client_id JOIN applications a ON a.id = o.application_id ORDER BY r.id",
        "INSERT INTO oidc_post_logout_redirect_uris (oidc_client_id, uri, inserted_at) VALUES ((SELECT o.id
         FROM oidc_clients o JOIN applications a ON a.id = o.application_id WHERE a.slug = :application),
         :uri, :insertedAt)",
    ),
    crate::backup::Table::new(
        "oidcClaimMappings",
        "OidcClaimMapping",
        "application sourceAttribute claimName scope insertedAt",
        "SELECT a.slug, r.source_attribute, r.claim_name, r.scope, r.inserted_at FROM oidc_claim_mappings r
         JOIN oidc_clients o ON o.id = r.oidc_client_id JOIN applications a ON a.id = o.application_id ORDER
         BY r.id",
        "INSERT INTO oidc_claim_mappings (oidc_client_id, source_attribute, claim_name, scope, inserted_at)
         VALUES ((SELECT o.id FROM oidc_clients o JOIN applications a ON a.id = o.application_id WHERE a.slug
         = :application), :sourceAttribute, :claimName, :scope, :insertedAt)",
    ),
    crate::backup::Table::new(
        "oidcRegistrationPolicy",
        "OidcRegistrationPolicy",
        "initialAccessTokenHash:bytes updatedAt",
        "SELECT initial_access_token_hash, updated_at FROM oidc_registration_policy",
        "INSERT INTO oidc_registration_policy (id, initial_access_token_hash, updated_at)
         VALUES (1, :initialAccessTokenHash, :updatedAt)",
    ),
];

/// The RFC 7638 thumbprint a signing key's `kid` must be (the backup validator).
pub fn key_thumbprint(public_key_der: &[u8]) -> Result<String> {
    thumbprint(public_key_der)
}

#[cfg(test)]
mod tests {
    use super::*;

    const RFC_VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    const RFC_CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    fn marker() -> Marker {
        Marker::with_key(b"test-marker-key-0000000000000000")
    }

    fn at(seconds: i64) -> Ts {
        Ts::from_epoch_second(seconds).unwrap()
    }

    fn uri(value: &str) -> RedirectUri {
        RedirectUri {
            id: 1,
            oidc_client_id: 1,
            uri: value.into(),
            inserted_at: at(0),
        }
    }

    fn client(client_type: ClientType, secret: Option<&str>) -> Client {
        Client {
            id: 1,
            application_id: 1,
            client_id: "client".into(),
            client_type,
            secret_hash: secret.map(|secret| crypto::sha256(secret.as_bytes()).to_vec()),
            scopes: "openid profile".into(),
            require_consent: false,
            require_pkce: false,
            allow_refresh_tokens: false,
            logout_enabled: true,
            backchannel_logout_uri: None,
            frontchannel_logout_uri: None,
            inserted_at: at(0),
            updated_at: at(0),
            initiate_login_uri: None,
            registration_token_hash: None,
        }
    }

    fn code(challenge: Option<&str>) -> AuthorizationCode {
        AuthorizationCode {
            id: 1,
            oidc_client_id: 1,
            user_id: 1,
            session_token_id: 1,
            redirect_uri: "https://app.example.com/cb".into(),
            scopes: "openid".into(),
            nonce: None,
            code_challenge: challenge.map(String::from),
            code_challenge_method: challenge.map(|_| S256.to_string()),
            auth_time: at(0),
            issued_at: at(0),
            delegation_id: None,
            multi_factor_acr: MULTI_FACTOR_ACR.into(),
        }
    }

    fn token_request(verifier: Option<&str>) -> TokenRequest {
        TokenRequest {
            redirect_uri: Some("https://app.example.com/cb".into()),
            code_verifier: verifier.map(String::from),
            ..TokenRequest::default()
        }
    }

    fn pairs(query: &[(&str, &str)]) -> Vec<(String, String)> {
        query.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    #[test]
    fn should_derive_the_challenge_the_spec_publishes() {
        // given the worked example from RFC 7636
        // when
        let challenge = pkce_challenge_for(RFC_VERIFIER);
        // then
        assert_eq!(challenge, RFC_CHALLENGE);
        assert!(pkce_matches(RFC_CHALLENGE, RFC_VERIFIER));
        assert!(!pkce_matches(RFC_CHALLENGE, &RFC_VERIFIER.replace("jXk", "jXj")));
    }

    #[test]
    fn should_hold_pkce_values_to_the_length_and_alphabet_of_the_spec() {
        // given
        let (too_short, too_long, plus) = ("a".repeat(42), "a".repeat(129), format!("{}+", "a".repeat(42)));
        // when
        let verdicts = [
            &too_short,
            &too_long,
            &plus,
            &"a".repeat(43),
            &"a".repeat(128),
            &String::new(),
        ]
        .map(|value| pkce_value(value, "code_verifier"));
        // then
        assert!(
            verdicts[0]
                .as_ref()
                .is_err_and(|e| e.contains("43 to 128, got 42") || e.contains("43 to 128"))
        );
        assert!(verdicts[1].as_ref().is_err_and(|e| e.contains("43 to 128")));
        assert!(verdicts[2].as_ref().is_err_and(|e| e.contains("unreserved")));
        assert_eq!((&verdicts[3], &verdicts[4]), (&Ok(()), &Ok(())));
        assert!(verdicts[5].as_ref().is_err_and(|e| e.contains("must not be empty")));
        assert_eq!(pkce_value::RULES, ["not_empty", "length_43_to_128", "unreserved_only"]);
    }

    #[test]
    fn should_accept_addresses_a_code_may_safely_reach() {
        // given
        let safe = [
            "https://app.example.com/callback",
            "https://app.example.com:8443/oauth/cb?tenant=acme",
            "http://localhost:3000/callback",
            "http://127.0.0.1:8080/cb",
            "HTTPS://APP.EXAMPLE.COM/CB",
            "HTTP://LOCALHOST:3000/cb",
            "http://[::1]:3000/cb",
        ];
        // when
        let verdicts = safe.map(redirect_uri_problem);
        // then
        assert_eq!(verdicts, safe.map(|_| Ok(())));
    }

    #[test]
    fn should_reject_addresses_that_are_unsafe_or_unusable() {
        // given
        let unsafe_ones = [
            ("http://app.example.com/callback", "https_or_loopback"),
            ("https://app.example.com/cb#fragment", "no_fragment"),
            ("/callback", "is_a_uri"),
            ("https:///callback", "absolute_with_host"),
            ("not a url", "no_space_or_control"),
            ("https://user:pass@app.example.com/cb", "no_credentials"),
            ("https://app.example.com/cb with space", "no_space_or_control"),
            ("https://app.example.com/c%20b", "no_percent_encoding"),
            ("", "not_blank"),
            ("   ", "not_blank"),
            ("ftp://app.example.com/cb", "https_or_loopback"),
            ("javascript:alert(1)", "absolute_with_host"),
        ];
        // when
        let rejected = unsafe_ones
            .iter()
            .filter(|(uri, _)| redirect_uri_problem(uri).is_err())
            .count();
        // then
        assert_eq!(rejected, unsafe_ones.len());
        let named: Vec<&str> = unsafe_ones.iter().map(|(_, rule)| *rule).collect();
        assert!(named.iter().all(|rule| redirect_uri_rule::RULES.contains(rule)));
    }

    #[test]
    fn should_match_only_the_exact_registered_address() {
        // given
        let registered = [uri("https://app.example.com/cb")];
        let others = [
            "https://app.example.com.attacker.test/cb",
            "https://app.example.com/cb/other",
            "https://app.example.com:8443/cb",
            "https://app.example.com/cb?x=1",
            "http://app.example.com/cb",
        ];
        // when
        let matched = others.map(|other| is_registered(&registered, Some(other)));
        // then: a prefix match here would hand the code to a domain the attacker owns
        assert_eq!(matched, [false; 5]);
        assert!(is_registered(&registered, Some("https://app.example.com/cb")));
        assert!(!is_registered(&registered, None) && !is_registered(&[], Some("https://app.example.com/cb")));
    }

    #[test]
    fn should_keep_only_offered_scopes_and_always_openid() {
        // given
        let requested = Some("profile offline_access openid profile  email");
        // when
        let parsed = parse_requested_scopes(requested);
        // then
        assert_eq!(parsed, ["profile", "openid", "email"]);
        assert_eq!(normalize_scopes(&["groups".into(), "admin".into()]), "openid groups");
        assert!(parse_requested_scopes(None).is_empty() && parse_requested_scopes(Some("  ")).is_empty());
    }

    #[test]
    fn should_parse_api_scopes_in_declaration_order_and_drop_unknown_ones() {
        // given
        let requested = "groups:read nonsense users:read users:read";
        // when
        let parsed = ApiScope::parse_known(requested);
        // then
        assert_eq!(parsed, [ApiScope::UsersRead, ApiScope::GroupsRead]);
        assert_eq!(
            ApiScope::join(&[ApiScope::AppsWrite, ApiScope::UsersRead]),
            "users:read apps:write"
        );
        assert!(
            ApiScope::AppsWrite.is_dangerous()
                && ApiScope::UsersDelete.is_dangerous()
                && !ApiScope::UsersWrite.is_dangerous()
        );
        assert_eq!(
            (ApiScope::InvitesWrite.area(), ApiScope::of("users:nope")),
            ("invites", None)
        );
    }

    #[test]
    fn should_let_the_approver_lower_a_request_but_never_widen_it() {
        // given
        let offered = [ApiScope::UsersRead, ApiScope::GroupsRead];
        // when
        let narrowed = accept_scopes(&offered, &["groups:read".into()], Selection::Picked);
        let widened = accept_scopes(&offered, &["apps:write".into()], Selection::Picked);
        let unknown = accept_scopes(&offered, &["nope".into()], Selection::Picked);
        let everything = accept_scopes(&offered, &[], Selection::All);
        // then
        assert_eq!(narrowed, Ok(vec![ApiScope::GroupsRead]));
        assert_eq!(widened, Err("Scope not offered by this request: 'apps:write'".into()));
        assert_eq!(unknown, Err("Unknown API scope: 'nope'".into()));
        assert_eq!(everything, Ok(offered.to_vec()));
        assert_eq!(offered_scopes(&[]), ApiScope::ALL);
    }

    #[test]
    fn should_normalize_and_display_user_codes() {
        // given
        let generated = generate_user_code();
        // when
        let normalized = normalize_user_code("bcdf-ghjk");
        // then
        assert_eq!(normalized.as_deref(), Some("BCDFGHJK"));
        assert_eq!(display_user_code("BCDFGHJK"), "BCDF-GHJK");
        assert_eq!(normalize_user_code(&generated), Some(generated));
        assert_eq!(
            [
                normalize_user_code("ABCDEFGH"),
                normalize_user_code("BCDF"),
                normalize_user_code("")
            ],
            [None, None, None]
        );
    }

    #[test]
    fn should_read_the_reauthentication_marker_only_as_signed_for_this_org_client_browser_and_time() {
        // given
        let (ours, theirs) = (marker(), Marker::with_key(b"another-key-00000000000000000000"));
        let arriving = |slug: &str, client: &str, browser: &str, stamp: Option<&str>| AuthorizeRequest {
            client_id: Some(client.into()),
            reauth_marker: stamp.map(String::from),
            arrival: Arrival {
                org_slug: slug.into(),
                browser: browser.into(),
            },
            ..AuthorizeRequest::default()
        };
        let stamped_at = at(1_700_000_000);
        let stamp = stamp_reauth(&ours, &arriving("acme", "abc", "b1", None), stamped_at);
        let presented = arriving("acme", "abc", "b1", Some(&stamp));
        let (in_time, too_late) = (at(1_700_000_299), at(1_700_000_300));
        // when
        let read = [
            read_reauth(&ours, &presented, in_time),
            read_reauth(&ours, &presented, too_late),
            read_reauth(&theirs, &presented, in_time),
            read_reauth(&ours, &arriving("beta", "abc", "b1", Some(&stamp)), in_time),
            read_reauth(&ours, &arriving("acme", "xyz", "b1", Some(&stamp)), in_time),
            read_reauth(&ours, &arriving("acme", "abc", "b2", Some(&stamp)), in_time),
            read_reauth(&ours, &arriving("acme", "abc", "b1", Some("0")), in_time),
            read_reauth(
                &ours,
                &arriving("acme", "abc", "b1", Some(&stamp.replace("1700000000", "0"))),
                in_time,
            ),
            read_reauth(
                &ours,
                &arriving("acme", "abc", "b1", Some(&stamp.replace("1700000300", "1800000000"))),
                in_time,
            ),
            read_reauth(&ours, &arriving("acme", "abc", "b1", None), in_time),
        ];
        // then: unsigned, backdated, prolonged or carried elsewhere, a caller could satisfy any prompt
        assert!(stamp.starts_with("1700000000.1700000300."), "{stamp}");
        let mut expected = [None; 10];
        expected[0] = Some(stamped_at);
        assert_eq!(read, expected);
        assert_eq!(
            reauth_marker::RULES,
            [
                "has_three_parts",
                "instants_are_1_to_18_digits",
                "signed_for_this_org_client_and_browser",
                "not_expired"
            ]
        );
    }

    #[test]
    fn should_rebuild_the_return_address_without_the_prompt_it_settles() {
        // given
        let request = AuthorizeRequest::from(&pairs(&[
            ("client_id", "abc"),
            ("redirect_uri", "https://app.example.com/cb"),
            ("response_type", "code"),
            ("scope", "openid profile"),
            ("state", "a b+c"),
            ("prompt", "login consent"),
            ("max_age", "60"),
            ("id_token_hint", "hint"),
        ]));
        // when
        let after_login = request.path_after_login(at(100), &marker());
        let after_consent = request.path_after_consent();
        // then: no `+` anywhere, the hint and the settled prompt are gone
        assert!(after_login.starts_with("/oidc/authorize?client_id=abc&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcb&response_type=code&scope=openid%20profile&state=a%20b%2Bc&prompt=consent&_ra=100.400."), "{after_login}");
        assert_eq!(
            after_consent,
            "/oidc/authorize?client_id=abc&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcb&response_type=code&scope=openid%20profile&state=a%20b%2Bc&prompt=login&max_age=60"
        );
        assert_eq!(
            request.consent_path(),
            after_consent.replace("/oidc/authorize", "/oidc/consent")
        );
    }

    #[test]
    fn should_reject_a_repeated_query_parameter() {
        // given
        let queries = [
            Some("a=1&b=2"),
            Some("redirect_uri=x&redirect_uri=y"),
            None,
            Some("a=1&"),
        ];
        // when
        let verdicts = queries.map(|query| reject_duplicate_parameters(query).is_ok());
        // then
        assert_eq!(verdicts, [true, false, true, true]);
    }

    #[test]
    fn should_read_the_requested_acr_strictly() {
        // given
        let refeds = MULTI_FACTOR_ACRS[1];
        let essential = format!(r#"{{"id_token":{{"acr":{{"essential":true,"values":["{refeds}"]}}}}}}"#);
        // when
        let asked = RequestedAcr::parse(None, Some(&essential)).unwrap();
        let bare = RequestedAcr::parse(None, Some(r#"{"id_token":{"acr":{"essential":true}}}"#)).unwrap();
        let unmet = RequestedAcr::parse(
            Some(MULTI_FACTOR_ACR),
            Some(r#"{"id_token":{"acr":{"essential":true,"value":"urn:other"}}}"#),
        )
        .unwrap();
        let voluntary = RequestedAcr::parse(Some("urn:other"), None).unwrap();
        let null = RequestedAcr::parse(None, Some(r#"{"id_token":{"acr":null}}"#)).unwrap();
        // then
        assert_eq!(
            (asked.demands_second_factor(), asked.multi_factor_acr()),
            (true, refeds)
        );
        assert!(bare.demands_second_factor() && !bare.is_unmet());
        assert!(unmet.is_unmet());
        assert!(
            !voluntary.demands_second_factor()
                && !voluntary.is_unmet()
                && voluntary.multi_factor_acr() == MULTI_FACTOR_ACR
        );
        assert!(!null.demands_second_factor());
        let malformed = [
            r#"["x"]"#,
            "not json",
            r#"{"id_token":{"acr":{"values":"x"}}}"#,
            r#"{"id_token":{"acr":{"essential":"yes"}}}"#,
            r#"{"id_token":{"acr":"x"}}"#,
            r#"{"id_token":{"acr":{"value":1}}}"#,
        ];
        assert!(
            malformed
                .iter()
                .all(|claims| RequestedAcr::parse(None, Some(claims)).is_none())
        );
    }

    #[test]
    fn should_check_the_gates_in_the_order_java_does() {
        // given
        let open = GateFacts {
            signed_in: true,
            own_account: true,
            has_group_access: true,
            ..GateFacts::default()
        };
        // when
        let decisions = [
            GateFacts {
                silent: true,
                needs_interaction: true,
                ..GateFacts::default()
            },
            GateFacts {
                needs_interaction: true,
                own_account: true,
                ..GateFacts::default()
            },
            GateFacts {
                has_group_access: false,
                needs_interaction: true,
                second_factor_wanted: true,
                ..open
            },
            GateFacts {
                needs_interaction: true,
                second_factor_wanted: true,
                enrolment_blocks: true,
                ..open
            },
            GateFacts {
                second_factor_wanted: true,
                enrolment_blocks: true,
                consent_required: true,
                ..open
            },
            GateFacts {
                second_factor_wanted: true,
                session_is_multi_factor: true,
                enrolment_blocks: true,
                ..open
            },
            GateFacts {
                must_choose_account: true,
                consent_required: true,
                ..open
            },
            GateFacts {
                consent_required: true,
                ..open
            },
            GateFacts {
                own_account: false,
                has_group_access: false,
                ..open
            },
            open,
        ]
        .map(|facts| authorize_gate(&facts));
        // then
        assert_eq!(
            decisions,
            [
                Gate::Refuse(OidcError::LoginRequired),
                Gate::Login,
                Gate::AccessDenied,
                Gate::Reauthenticate,
                Gate::SecondFactor,
                Gate::Enrolment,
                Gate::ChooseAccount,
                Gate::Consent,
                Gate::IssueCode,
                Gate::IssueCode,
            ]
        );
        assert_eq!(
            authorize_gate::RULES,
            [
                "silent_check_needs_no_sign_in",
                "signed_in",
                "group_grants_access",
                "authentication_fresh_enough",
                "second_factor_proved",
                "second_factor_set_up",
                "account_chosen",
                "consent_given"
            ]
        );
    }

    #[test]
    fn should_answer_by_form_post_only_at_a_web_address() {
        // given
        let asking = |redirect_uri: &str| AuthorizeRequest {
            redirect_uri: Some(redirect_uri.into()),
            response_mode: Some(FORM_POST.into()),
            ..AuthorizeRequest::default()
        };
        let issuer = "https://idp.example";
        // when
        let posted = authorize_response(&asking("https://rp.example/cb"), &[("code", "c")], issuer);
        let scripted = authorize_response(&asking("javascript:alert(1)//"), &[("code", "c")], issuer);
        // then
        assert!(matches!(posted, Delivery::FormPost { ref action, .. } if action == "https://rp.example/cb"));
        assert!(matches!(scripted, Delivery::Redirect(_)));
    }

    #[test]
    fn should_list_the_parameter_checks_in_order() {
        // given
        let expected = [
            "request_object_absent",
            "request_uri_absent",
            "response_type_present",
            "response_type_is_code",
            "response_mode_is_supported",
            "prompt_none_stands_alone",
            "max_age_is_whole_seconds",
            "claims_well_formed",
            "essential_acr_is_issued",
            "scope_includes_openid",
            "scopes_registered",
            "pkce_sent_when_required",
            "pkce_method_is_s256",
            "pkce_challenge_well_formed",
        ];
        // when
        let names = authorize_parameters::RULES;
        // then
        assert_eq!(names, expected);
        assert_eq!(
            redirect_target::RULES,
            ["application_active", "redirect_uri_present", "redirect_uri_registered"]
        );
        assert_eq!(
            renewal::RULES,
            [
                "account_active",
                "session_alive",
                "second_factor_set_up",
                "application_active",
                "application_second_factor_proved",
                "group_grants_access"
            ]
        );
        assert_eq!(
            token_envelope::RULES,
            ["alg_is_rs256", "typ_matches", "signed_by_published_key"]
        );
        assert_eq!(
            api_caller::RULES,
            [
                "token_is_an_api_access_token",
                "grant_active",
                "account_active_and_owns_grant",
                "still_admin",
                "two_step_not_overdue"
            ]
        );
    }

    #[test]
    fn should_authenticate_a_client_by_its_registered_type() {
        // given
        let (public, confidential, unset) = (
            client(ClientType::Public, None),
            client(ClientType::Confidential, Some("s3cret")),
            client(ClientType::Confidential, None),
        );
        // when
        let verdicts = [
            client_authentication(&public, None).is_ok(),
            client_authentication(&public, Some("anything")).is_ok(),
            client_authentication(&confidential, Some("s3cret")).is_ok(),
            client_authentication(&confidential, Some("wrong")).is_ok(),
            client_authentication(&confidential, None).is_ok(),
            // never generated: the public path would authenticate it on having no credentials
            client_authentication(&unset, None).is_ok(),
            client_authentication(&unset, Some("")).is_ok(),
        ];
        // then
        assert_eq!(verdicts, [true, false, true, false, false, false, false]);
    }

    #[test]
    fn should_decide_all_four_pkce_combinations() {
        // given
        let (plain, strict) = (
            client(ClientType::Confidential, Some("s")),
            client(ClientType::Public, None),
        );
        // when
        let verdicts = [
            code_grant(&plain, &code(None), &token_request(None)).is_ok(),
            code_grant(&plain, &code(None), &token_request(Some(RFC_VERIFIER))).is_ok(),
            code_grant(&strict, &code(None), &token_request(None)).is_ok(),
            code_grant(&plain, &code(Some(RFC_CHALLENGE)), &token_request(None)).is_ok(),
            code_grant(&plain, &code(Some(RFC_CHALLENGE)), &token_request(Some(RFC_VERIFIER))).is_ok(),
            code_grant(
                &plain,
                &code(Some(RFC_CHALLENGE)),
                &token_request(Some(&"a".repeat(43))),
            )
            .is_ok(),
            code_grant(&plain, &code(Some(RFC_CHALLENGE)), &token_request(Some("short"))).is_ok(),
        ];
        // then: there is no path where an absent verifier means "skip PKCE"
        assert_eq!(verdicts, [true, false, false, false, true, false, false]);
    }

    #[test]
    fn should_bind_a_code_to_its_client_and_redirect_uri() {
        // given
        let other_client = Client {
            id: 2,
            ..client(ClientType::Confidential, Some("s"))
        };
        let other_uri = TokenRequest {
            redirect_uri: Some("https://app.example.com/other".into()),
            ..token_request(None)
        };
        // when
        let verdicts = (
            code_grant(&other_client, &code(None), &token_request(None)),
            code_grant(&client(ClientType::Confidential, Some("s")), &code(None), &other_uri),
            code_grant(
                &client(ClientType::Confidential, Some("s")),
                &code(None),
                &TokenRequest::default(),
            ),
        );
        // then
        assert!(verdicts.0.is_err_and(|reason| reason.contains("different client")));
        assert!(verdicts.1.is_err_and(|reason| reason.contains("redirect_uri differs")));
        assert!(verdicts.2.is_err());
    }

    #[test]
    fn should_read_basic_credentials_and_percent_decode_both_halves() {
        // given
        let header = |raw: &str| TokenRequest {
            authorization_header: Some(format!("bAsIc {}", STANDARD.encode(raw))),
            ..TokenRequest::default()
        };
        // when
        let read = header("my%20client:p%2Bss+word:x").credentials().unwrap();
        // then
        assert_eq!(
            (read.client_id.as_deref(), read.secret.as_deref(), read.from_header),
            (Some("my client"), Some("p+ss word:x"), true)
        );
        assert_eq!(header("no-colon").credentials(), None);
        let bearer = TokenRequest {
            authorization_header: Some("Bearer abc".into()),
            ..TokenRequest::default()
        };
        assert_eq!(bearer.credentials(), None);
        let posted = TokenRequest {
            client_id_param: Some("c".into()),
            ..TokenRequest::default()
        };
        assert_eq!(posted.credentials().map(|c| c.from_header), Some(false));
    }

    #[test]
    fn should_take_the_bearer_token_from_the_header_in_any_case() {
        // given
        let headers = [
            Some("Bearer abc"),
            Some("bearer  abc "),
            Some("Basic abc"),
            Some("Bearer "),
            None,
        ];
        // when
        let tokens = headers.map(bearer_token);
        // then
        assert_eq!(tokens, [Some("abc"), Some("abc"), None, None, None]);
    }

    #[test]
    fn should_refuse_oversized_and_malformed_tokens_before_reading_them() {
        // given
        let oversized = "a".repeat(MAX_TOKEN_LENGTH + 1);
        let none_alg = format!("{}.{}.", b64url(br#"{"alg":"none"}"#), b64url(br#"{"iss":"x"}"#));
        // when
        let verdicts = ["", "   ", &oversized, "a.b", "a.b.c.d", &none_alg]
            .map(|raw| verify_token(raw, &Expectation::ID_TOKEN, &[], "x", at(0)));
        // then
        assert!(verdicts.iter().all(Option::is_none));
        assert!(token_bounds(&oversized).is_err() && token_bounds(&none_alg).is_ok());
    }

    #[test]
    fn should_sign_tokens_only_a_published_key_verifies() {
        // given
        let (private, public) = generate_pair().unwrap();
        let key = SigningKey {
            id: 1,
            kid: thumbprint(&public).unwrap(),
            status: KeyStatus::Active,
            public_key_der: public,
            dek_id: 1,
            material_ciphertext: Vec::new(),
            signature_algorithm: "SHA256withRSA".into(),
            valid_from: at(0),
            valid_to: at(0),
            inserted_at: at(0),
            retired_at: None,
        };
        let signer = Signer {
            kid: key.kid.clone(),
            key: rsa::KeyPair::from_pkcs8(&private).unwrap(),
        };
        let mut claims = Claims::new();
        claims.insert("iss".into(), json!("https://acme.example"));
        claims.insert("exp".into(), json!(1000));
        let (access, id) = (
            signer.sign("at+jwt", &claims).unwrap(),
            signer.sign("JWT", &claims).unwrap(),
        );
        let verify = |raw: &str, expect: &Expectation, keys: &[SigningKey], issuer: &str, now: i64| {
            verify_token(raw, expect, keys, issuer, at(now)).is_some()
        };
        let (other_private, other_public) = generate_pair().unwrap();
        let other = SigningKey {
            public_key_der: other_public,
            ..key.clone()
        };
        let forged = Signer {
            kid: key.kid.clone(),
            key: rsa::KeyPair::from_pkcs8(&other_private).unwrap(),
        }
        .sign("at+jwt", &claims)
        .unwrap();
        // when
        let verdicts = [
            verify(
                &access,
                &Expectation::ACCESS_TOKEN,
                std::slice::from_ref(&key),
                "https://acme.example",
                999,
            ),
            verify(
                &access,
                &Expectation::ACCESS_TOKEN,
                std::slice::from_ref(&key),
                "https://acme.example",
                1001,
            ),
            verify(
                &access,
                &Expectation::ACCESS_TOKEN_ANY_AGE,
                std::slice::from_ref(&key),
                "https://acme.example",
                1001,
            ),
            verify(
                &access,
                &Expectation::ACCESS_TOKEN,
                std::slice::from_ref(&key),
                "https://other.example",
                999,
            ),
            verify(
                &access,
                &Expectation::ID_TOKEN,
                std::slice::from_ref(&key),
                "https://acme.example",
                999,
            ),
            verify(
                &id,
                &Expectation::ACCESS_TOKEN,
                std::slice::from_ref(&key),
                "https://acme.example",
                999,
            ),
            verify(
                &id,
                &Expectation::ID_TOKEN,
                std::slice::from_ref(&key),
                "https://acme.example",
                5000,
            ),
            verify(&access, &Expectation::ACCESS_TOKEN, &[], "https://acme.example", 999),
            verify(
                &access,
                &Expectation::ACCESS_TOKEN,
                &[other],
                "https://acme.example",
                999,
            ),
            verify(
                &forged,
                &Expectation::ACCESS_TOKEN,
                std::slice::from_ref(&key),
                "https://acme.example",
                999,
            ),
        ];
        // then
        assert_eq!(
            verdicts,
            [true, false, true, false, false, false, true, false, false, false]
        );
        assert_eq!(key.kid.len(), 43);
    }

    #[test]
    fn should_decide_delegation_as_java_does() {
        // given
        let user = |id: i64| User {
            id,
            login: format!("user{id}"),
            email: None,
            hashed_password: None,
            email_verified_at: None,
            invited_at: None,
            suspended_at: None,
            deleted_at: None,
            timezone: "UTC".into(),
            locale: "en".into(),
            inserted_at: at(0),
            updated_at: at(0),
        };
        let shared = vec![UsableDelegation {
            id: 7,
            delegate_user_id: 1,
            application_id: 3,
            ends_at: at(600),
            owner: user(2),
            require_mfa: true,
            notify_owner: true,
            actor_claim: true,
        }];
        // when
        let decisions = [
            decide_delegation(Vec::new(), None, false),
            decide_delegation(Vec::new(), Some(DelegationChoice::AsOwner(7)), true),
            decide_delegation(Vec::new(), Some(DelegationChoice::AsOwner(7)), false),
            decide_delegation(shared.clone(), None, true),
            decide_delegation(shared.clone(), Some(DelegationChoice::Own), true),
            decide_delegation(shared.clone(), Some(DelegationChoice::Own), false),
            decide_delegation(shared.clone(), Some(DelegationChoice::AsOwner(7)), false),
            decide_delegation(shared.clone(), Some(DelegationChoice::AsOwner(8)), true),
        ];
        // then
        assert_eq!(
            decisions,
            [
                DelegationDecision::Own,
                DelegationDecision::Choose(Vec::new()),
                DelegationDecision::Own,
                DelegationDecision::Choose(shared.clone()),
                DelegationDecision::Own,
                DelegationDecision::Choose(shared.clone()),
                DelegationDecision::Act(Box::new(shared[0].clone())),
                DelegationDecision::Choose(shared.clone()),
            ]
        );
    }

    #[test]
    fn should_refuse_addresses_inside_our_own_network() {
        // given
        let addresses = [
            ("https://169.254.169.254/latest", false, true),
            ("https://10.0.0.5/logout", false, true),
            ("https://100.64.1.1/logout", false, true),
            ("http://127.0.0.1:9000/logout", false, true),
            ("http://127.0.0.1:9000/logout", true, false),
            ("https://[::1]/logout", false, true),
            ("https://[fd00::1]/logout", true, true),
            ("http://93.184.216.34/logout", true, true),
            ("https://93.184.216.34/logout", false, false),
            ("/relative", true, true),
        ];
        // when
        let refused = addresses.map(|(uri, allow_loopback, _)| callable_address_refusal(uri, allow_loopback).is_some());
        // then
        assert_eq!(refused, addresses.map(|(_, _, expected)| expected));
    }

    #[test]
    fn should_keep_the_newest_calls_when_the_usage_buffer_is_full() {
        // given
        let buffer = UsageBuffer::with_capacity(2);
        let call = |status: u16| ApiCall {
            grant_id: 1,
            at: at(0),
            method: "GET".into(),
            path_template: "/api/v1/ping".into(),
            scope: ApiScope::UsersRead,
            status,
            ip: "ip".into(),
        };
        // when
        [200, 201, 202]
            .into_iter()
            .for_each(|status| buffer.record("acme", call(status)));
        let drained: Vec<u16> = buffer.drain().into_iter().map(|(_, call)| call.status).collect();
        // then
        assert_eq!(drained, [201, 202]);
        assert!(buffer.drain().is_empty());
    }

    #[test]
    fn should_shape_errors_as_the_specs_define() {
        // given
        let insufficient = ApiRejection::InsufficientScope(ApiScope::UsersWrite);
        // when
        let body = insufficient.body();
        // then
        assert_eq!(
            body,
            json!({"error": "insufficient_scope", "error_description": "This token lacks the scope 'users:write'."})
        );
        assert_eq!(
            insufficient.challenge().as_deref(),
            Some("Bearer error=\"insufficient_scope\", scope=\"users:write\"")
        );
        assert_eq!(
            (ApiRejection::RateLimited.status(), ApiRejection::NotAdmin.challenge()),
            (429, None)
        );
        assert_eq!(OidcError::InvalidRefreshToken.code(), "invalid_grant");
        assert_eq!(
            ordered_json(&[("b", json!(1)), ("a", json!("x\"y"))]),
            r#"{"b":1,"a":"x\"y"}"#
        );
    }
}

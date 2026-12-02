//! SAML 2.0 Identity Provider: every decision of the protocol, in the order a reviewer needs.
//! Java: saml/** and the SAML half of org/applications/** (config, signing keys, SP trust, metadata import).
//!
//!  1. What is refused and how it is said (`Refusal`, `AdminRefusal`)
//!  2. Stored configuration: saml_configs, saml_acs_endpoints, saml_sp_certificates, saml_attribute_mappings
//!  3. X.509: reading SP certificates, writing the IdP's self-signed ones (DER by hand, no crate)
//!  4. Signing keys: saml_signing_keys, generation, rotation, the algorithms a key signs with
//!  5. Trust anchors: which pinned SP certificate may verify or receive what
//!  6. XML-DSig: enveloped signatures, signing and pinned verification
//!  7. Wire encodings and the HTTP-Redirect binding signature
//!  8. AuthnRequest: decode, parse, validate
//!  9. Requested authentication context classes
//! 10. SSO: gates, subject, replay guard, Response and Assertion, XML-Enc
//! 11. Single Logout: federated sessions, SP-initiated, IdP-initiated cascade
//! 12. Metadata: the IdP's own, and import of the SP's
//! 13. Hooks: what other modules own (applications, groups, attributes, delegation)
//!
//! `xml.rs` reads, writes and canonicalizes; `web/saml.rs` only parses the HTTP request, calls in here and
//! renders. Checks are `rules!` chains in Java's order; a rule's name is what the debug log shows.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{self, EcdsaKeyPair, KeyPair, RsaKeyPair, UnparsedPublicKey};
use aws_lc_rs::{aead, cipher, digest, rsa};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use rusqlite::types::{FromSql, FromSqlError, FromSqlResult, ToSql, ToSqlOutput, ValueRef};
use rusqlite::{Connection, Row, Transaction, params};

use crate::crypto::{self, KeyName, Keys};
use crate::delegation::{self, Chosen, Usable};
use crate::domain::accounts::{Session, User};
use crate::domain::applications::{self, App, AuthEventKind, AuthResult};
use crate::domain::{self, attributes, sessions};
use crate::rules;
use crate::tenancy::{FromRow, Org, Ts, all, exec, insert, one, scalar, value};
use crate::xml::{self, Attr, C14n, Element, Node};
use crate::{mfa, url_guard};

const SAMLP_NS: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
const SAML_NS: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
const MD_NS: &str = "urn:oasis:names:tc:SAML:2.0:metadata";
const DS_NS: &str = "http://www.w3.org/2000/09/xmldsig#";
const XENC_NS: &str = "http://www.w3.org/2001/04/xmlenc#";
const XENC11_NS: &str = "http://www.w3.org/2009/xmlenc11#";
const XS_NS: &str = "http://www.w3.org/2001/XMLSchema";
const XSI_NS: &str = "http://www.w3.org/2001/XMLSchema-instance";
const EXC_C14N: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
const ENVELOPED: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";

const BINDING_REDIRECT: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect";
const BINDING_POST: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST";
const STATUS_SUCCESS: &str = "urn:oasis:names:tc:SAML:2.0:status:Success";
const STATUS_RESPONDER: &str = "urn:oasis:names:tc:SAML:2.0:status:Responder";
const STATUS_PARTIAL_LOGOUT: &str = "urn:oasis:names:tc:SAML:2.0:status:PartialLogout";
/// What every sign-in without a second factor is sent, whatever the application chose.
pub const PASSWORD_CLASS: &str = "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport";
/// The SAML attribute that names the delegate of a shared account; no attribute mapping may take it.
pub const ACTOR_ATTRIBUTE: &str = "actor";

/// Clock difference tolerated between an SP's IssueInstant and our time, either way.
const MAX_SKEW: Duration = Duration::from_secs(5 * 60);
const MAX_ENCODED_BYTES: usize = 64 * 1024;
const MAX_INFLATED_BYTES: usize = 128 * 1024;
/// ADDED (Java reads the whole body): an SP metadata document larger than this is refused.
pub const MAX_METADATA_BYTES: usize = 2 * 1024 * 1024;

// =========================================================================================================
// 1. Refusals
// =========================================================================================================

const GENERIC_USER_MESSAGE: &str =
    "The sign-in request could not be processed. Contact your administrator if the problem persists.";

/// A SAML message we refuse (Java SsoProtocolException): bad encoding, bad XML, failed validation.
/// `detail` goes to the log and the application's activity feed; `user_message` is safe to show.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{detail}")]
pub struct Refusal {
    pub detail: String,
    pub user_message: String,
}

impl Refusal {
    fn new(detail: impl Into<String>) -> Refusal {
        Refusal {
            detail: detail.into(),
            user_message: GENERIC_USER_MESSAGE.to_string(),
        }
    }
}

fn refuse<T>(detail: impl Into<String>) -> Result<T, Refusal> {
    Err(Refusal::new(detail))
}

/// An admin's change we refuse (Java ApplicationAdminException) travels as `domain::Refusal::Rejected`; the
/// message is shown to the admin.
fn admin(message: impl Into<String>) -> domain::Refusal {
    domain::Refusal::rejected(message)
}

fn admin_refuse<T>(message: impl Into<String>) -> Result<T> {
    Err(admin(message).into())
}

/// What a request needs from the deployment: the org, its keys, its canonical address and the time.
#[derive(Clone)]
pub struct Idp {
    pub org: Arc<Org>,
    pub keys: Arc<Keys>,
    /// `https://acme.idp.example` (Java OrgUrls.orgUrl(slug, "")): no trailing slash.
    pub base_url: String,
    pub now: Ts,
}

impl Idp {
    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base_url)
    }

    /// The IdP entityID of one application.
    pub fn entity_id(&self, app_slug: &str) -> String {
        self.url(&format!("/saml/{app_slug}"))
    }
}

// =========================================================================================================
// 2. Stored configuration
// =========================================================================================================

/// An enum stored as its Java name.
macro_rules! stored_enum {
    ($(#[$meta:meta])* $name:ident { $($variant:ident = $text:literal),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum $name { $($variant),+ }

        impl $name {
            pub const ALL: &'static [$name] = &[$($name::$variant),+];

            pub fn as_str(self) -> &'static str {
                match self { $($name::$variant => $text),+ }
            }

            pub fn parse(text: &str) -> Option<$name> {
                match text { $($text => Some($name::$variant),)+ _ => None }
            }
        }

        impl ToSql for $name {
            fn to_sql(&self) -> rusqlite::Result<ToSqlOutput<'_>> {
                Ok(ToSqlOutput::from(self.as_str()))
            }
        }

        impl FromSql for $name {
            fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
                let text = value.as_str()?;
                $name::parse(text).ok_or_else(|| {
                    FromSqlError::Other(format!("{text} is not a {}", stringify!($name)).into())
                })
            }
        }
    };
}

/// A table row as a struct: the fields are the columns, in the order `SELECT` reads them.
macro_rules! stored_row {
    ($(#[$meta:meta])* $name:ident from $table:literal {
        $(#[$first_meta:meta])* $first:ident: $first_type:ty,
        $($(#[$field_meta:meta])* $field:ident: $field_type:ty),* $(,)?
    }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq)]
        pub struct $name {
            $(#[$first_meta])* pub $first: $first_type,
            $($(#[$field_meta])* pub $field: $field_type),*
        }

        impl $name {
            const SELECT: &'static str =
                concat!("SELECT ", stringify!($first), $(", ", stringify!($field),)* " FROM ", $table);
        }

        impl FromRow for $name {
            fn from_row(row: &Row<'_>) -> rusqlite::Result<Self> {
                let mut column = 0;
                let mut next = || {
                    column += 1;
                    column - 1
                };
                Ok($name { $first: row.get(next())?, $($field: row.get(next())?),* })
            }
        }
    };
}

stored_enum!(SignScope { Assertion = "ASSERTION", Response = "RESPONSE", Both = "BOTH" });
stored_enum!(EncryptionScope { Assertion = "ASSERTION", NameId = "NAMEID", Attributes = "ATTRIBUTES" });
stored_enum!(SloBinding { Redirect = "HTTP_REDIRECT", Post = "HTTP_POST" });
stored_enum!(AcsBinding { Post = "HTTP_POST", Artifact = "HTTP_ARTIFACT" });
stored_enum!(EndpointSource { Metadata = "METADATA", Manual = "MANUAL" });
stored_enum!(CertificateUse { Signing = "SIGNING", Encryption = "ENCRYPTION", SigningEncryption = "SIGNING_ENCRYPTION" });
stored_enum!(CertificateSource { MetadataUrl = "METADATA_URL", MetadataFile = "METADATA_FILE", Manual = "MANUAL" });
stored_enum!(KeyStatus { Active = "ACTIVE", Next = "NEXT", Retired = "RETIRED" });
stored_enum!(MetadataSourceType { Url = "URL", File = "FILE", Xml = "XML", Manual = "MANUAL" });
stored_enum!(
    /// The `AuthnContextClassRef` an application is sent after a sign-in with a second factor.
    MfaContextClass {
        RefedsMfa = "REFEDS_MFA",
        MicrosoftMultipleAuthn = "MICROSOFT_MULTIPLE_AUTHN",
        PasswordProtectedTransport = "PASSWORD_PROTECTED_TRANSPORT",
    }
);

impl MfaContextClass {
    pub fn uri(self) -> &'static str {
        match self {
            MfaContextClass::RefedsMfa => "https://refeds.org/profile/mfa",
            MfaContextClass::MicrosoftMultipleAuthn => "http://schemas.microsoft.com/claims/multipleauthn",
            MfaContextClass::PasswordProtectedTransport => PASSWORD_CLASS,
        }
    }

    pub fn title(self) -> &'static str {
        match self {
            MfaContextClass::RefedsMfa => "REFEDS MFA",
            MfaContextClass::MicrosoftMultipleAuthn => "Microsoft",
            MfaContextClass::PasswordProtectedTransport => "Password only",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            MfaContextClass::RefedsMfa => "The standard way to say two factors were used. The usual choice.",
            MfaContextClass::MicrosoftMultipleAuthn => "For Microsoft Entra ID and services built on it.",
            MfaContextClass::PasswordProtectedTransport => {
                "Say nothing about the second factor. For a service provider that rejects anything else."
            }
        }
    }
}

/// Standard NameID formats offered for the subject identifier (Java NameIdFormat).
pub const NAMEID_FORMATS: &[(&str, &str)] = &[
    (
        "EMAIL_ADDRESS",
        "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
    ),
    ("PERSISTENT", "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"),
    ("TRANSIENT", "urn:oasis:names:tc:SAML:2.0:nameid-format:transient"),
    ("UNSPECIFIED", "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified"),
];

stored_row! {
    /// One row of saml_configs.
    SamlConfig from "saml_configs" {
        id: i64,
        application_id: i64,
        entity_id: String,
        require_signed_authn_request: bool,
        allow_idp_initiated: bool,
        default_relay_state: Option<String>,
        nameid_source: String,
        nameid_format: String,
        sign_scope: SignScope,
        mfa_context_class: MfaContextClass,
        encryption_enabled: bool,
        encryption_scope: Option<EncryptionScope>,
        encryption_key_transport: Option<String>,
        encryption_data_algorithm: Option<String>,
        slo_enabled: bool,
        slo_sp_url: Option<String>,
        slo_sp_binding: Option<SloBinding>,
        slo_sign_logout_request: bool,
        slo_sign_logout_response: bool,
        slo_require_signed_logout_request: bool,
        slo_require_signed_logout_response: bool,
        metadata_source_type: Option<MetadataSourceType>,
        metadata_source_url: Option<String>,
        metadata_auto_refresh: bool,
        metadata_last_refreshed_at: Option<Ts>,
        metadata_last_refresh_status: Option<String>,
        inserted_at: Ts,
        updated_at: Ts,
    }
}

impl SamlConfig {
    /// Whether a logout can reach the SP at all.
    fn has_slo_url(&self) -> bool {
        self.slo_sp_url.as_deref().is_some_and(|url| !url.trim().is_empty())
    }

    fn posts_logout(&self) -> bool {
        self.slo_sp_binding == Some(SloBinding::Post)
    }
}

pub fn find_config(db: &Connection, application_id: i64) -> Result<Option<SamlConfig>> {
    one(
        db,
        &format!("{} WHERE application_id = ?1", SamlConfig::SELECT),
        [application_id],
    )
}

fn require_config(db: &Connection, application_id: i64) -> Result<SamlConfig> {
    find_config(db, application_id)?
        .ok_or_else(|| admin(format!("No SAML config for application: id={application_id}")).into())
}

/// What `domain::applications::create` and `change_type` run for a new SAML application (their `SamlSetup`,
/// Java provisionSamlConfig): the config row (entity id `urn:idp:app:<slug>`, NameID from the verified
/// email) and the first ACTIVE signing key. `first_key` is `generate_key(Rsa2048Sha256, slug, now)`, made
/// before the transaction because generating RSA keys is slow.
pub fn provision<'a>(
    keys: &'a Keys,
    first_key: &'a GeneratedKey,
) -> impl Fn(&Transaction<'_>, &App, Ts) -> Result<()> + 'a {
    move |tx, app, now| {
        let config_id = insert(
            tx,
            "INSERT INTO saml_configs (application_id, entity_id, nameid_source, nameid_format, inserted_at, updated_at)
             VALUES (?1, ?2, 'email', ?3, ?4, ?4)",
            params![app.id, format!("urn:idp:app:{}", app.slug), NAMEID_FORMATS[0].1, now],
        )?;
        store_signing_key(tx, keys, (config_id, KeyStatus::Active), first_key, now).map(|_| ())
    }
}

stored_row! {
    AcsEndpoint from "saml_acs_endpoints" {
        id: i64,
        saml_config_id: i64,
        acs_index: i32,
        binding: AcsBinding,
        location: String,
        source: EndpointSource,
        is_default: bool,
        inserted_at: Ts,
    }
}

pub fn acs_endpoints(db: &Connection, config_id: i64) -> Result<Vec<AcsEndpoint>> {
    all(
        db,
        &format!("{} WHERE saml_config_id = ?1 ORDER BY acs_index", AcsEndpoint::SELECT),
        [config_id],
    )
}

fn insert_acs(tx: &Transaction<'_>, config_id: i64, acs: &NewAcs<'_>, source: EndpointSource, now: Ts) -> Result<i64> {
    insert(
        tx,
        "INSERT INTO saml_acs_endpoints (saml_config_id, acs_index, binding, location, source, is_default, inserted_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            config_id,
            acs.index,
            acs.binding,
            acs.location,
            source,
            acs.is_default,
            now
        ],
    )
}

fn clear_default_acs(tx: &Transaction<'_>, config_id: i64) -> Result<usize> {
    exec(
        tx,
        "UPDATE saml_acs_endpoints SET is_default = 0 WHERE saml_config_id = ?1",
        [config_id],
    )
}

pub struct NewAcs<'a> {
    pub index: i32,
    pub binding: AcsBinding,
    pub location: &'a str,
    pub is_default: bool,
}

stored_row! {
    SpCertificate from "saml_sp_certificates" {
        id: i64,
        saml_config_id: i64,
        cert_use: CertificateUse,
        pem: String,
        fingerprint: String,
        algorithm: Option<String>,
        valid_from: Option<Ts>,
        valid_to: Option<Ts>,
        source: CertificateSource,
        note: Option<String>,
        added_by: Option<String>,
        dropped_from_metadata_at: Option<Ts>,
        inserted_at: Ts,
    }
}

pub fn sp_certificates(db: &Connection, config_id: i64) -> Result<Vec<SpCertificate>> {
    all(
        db,
        &format!(
            "{} WHERE saml_config_id = ?1 ORDER BY inserted_at",
            SpCertificate::SELECT
        ),
        [config_id],
    )
}

struct NewSpCertificate<'a> {
    cert_use: CertificateUse,
    parsed: &'a Certificate,
    source: CertificateSource,
    note: Option<&'a str>,
    added_by: Option<&'a str>,
}

fn insert_sp_certificate(tx: &Transaction<'_>, config_id: i64, new: &NewSpCertificate<'_>, now: Ts) -> Result<i64> {
    let cert = new.parsed;
    insert(
        tx,
        "INSERT INTO saml_sp_certificates
                (saml_config_id, cert_use, pem, fingerprint, algorithm, valid_from, valid_to,
                 source, note, added_by, dropped_from_metadata_at, inserted_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, NULL, ?11)",
        params![
            config_id,
            new.cert_use,
            cert.pem(),
            cert.fingerprint(),
            cert.key.java_name(),
            cert.not_before,
            cert.not_after,
            new.source,
            new.note,
            new.added_by,
            now
        ],
    )
}

stored_row! {
    AttributeMapping from "saml_attribute_mappings" {
        id: i64,
        saml_config_id: i64,
        source_attribute: String,
        saml_attribute_name: String,
        inserted_at: Ts,
    }
}

pub fn attribute_mappings(db: &Connection, config_id: i64) -> Result<Vec<AttributeMapping>> {
    all(
        db,
        &format!("{} WHERE saml_config_id = ?1 ORDER BY id", AttributeMapping::SELECT),
        [config_id],
    )
}

/// An application's SAML configuration with everything hanging off it (Java SamlSetup).
pub struct SamlSetup {
    pub config: SamlConfig,
    pub signing_keys: Vec<SigningKeyRow>,
    pub acs: Vec<AcsEndpoint>,
    pub sp_certificates: Vec<SpCertificate>,
    pub mappings: Vec<AttributeMapping>,
}

pub fn setup(db: &Connection, application_id: i64) -> Result<SamlSetup> {
    let Some(config) = find_config(db, application_id)? else {
        return admin_refuse(format!("Application {application_id} has no SAML configuration"));
    };
    Ok(SamlSetup {
        signing_keys: signing_keys(db, config.id)?,
        acs: acs_endpoints(db, config.id)?,
        sp_certificates: sp_certificates(db, config.id)?,
        mappings: attribute_mappings(db, config.id)?,
        config,
    })
}

// ---- what the admin pages save (Java SamlConfigService, SpTrustService) ---------------------------------

pub struct SpForm<'a> {
    pub entity_id: &'a str,
    pub require_signed_authn_request: bool,
    pub allow_idp_initiated: bool,
    pub default_relay_state: Option<&'a str>,
}

pub struct SloForm<'a> {
    pub enabled: bool,
    pub sp_url: Option<&'a str>,
    pub sp_binding: Option<SloBinding>,
    pub sign_logout_request: bool,
    pub sign_logout_response: bool,
    pub require_signed_logout_request: bool,
    pub require_signed_logout_response: bool,
}

pub struct EncryptionForm<'a> {
    pub enabled: bool,
    pub scope: Option<EncryptionScope>,
    pub key_transport: Option<&'a str>,
    pub data_algorithm: Option<&'a str>,
}

const MAX_RELAY_STATE_BYTES: usize = 80;

fn require_affected(changed: usize, message: impl Into<String>) -> Result<()> {
    if changed > 0 { Ok(()) } else { admin_refuse(message) }
}

fn require_changed(changed: usize, application_id: i64) -> Result<()> {
    require_affected(changed, format!("Unknown application config: appId={application_id}"))
}

rules! {
    /// SAML bindings 3.4.3 caps RelayState at 80 bytes. An SP-supplied one is the SP's problem, but this value
    /// is ours: we put it on the wire for IdP-initiated sign-in.
    fn sp_form(form: &SpForm<'_>) -> Result<(), domain::Refusal> {
        relay_state_fits: form.default_relay_state.is_none_or(|r| r.len() <= MAX_RELAY_STATE_BYTES) => admin(format!(
            "Default RelayState is {} bytes; SAML allows at most {MAX_RELAY_STATE_BYTES}. Keep a short token here and hold the real target server-side.",
            form.default_relay_state.map_or(0, str::len))),
    }
}

rules! {
    /// An unparsable or non-HTTP logout URL only fails much later, mid-logout, with the browser mid-flight.
    fn slo_form(form: &SloForm<'_>) -> Result<(), domain::Refusal> {
        url_is_set: !form.enabled || form.sp_url.is_some_and(|u| !u.trim().is_empty()) =>
            admin("Single Logout is enabled but no SP logout URL is set"),
        url_parses: !form.enabled || form.sp_url.is_some_and(is_java_uri) =>
            admin(format!("SP logout URL is not a valid URL: {}", form.sp_url.unwrap_or(""))),
        url_is_absolute_http: !form.enabled || form.sp_url.is_some_and(is_absolute_http_url) =>
            admin(format!("SP logout URL must be an absolute http(s) URL with a host: {}", form.sp_url.unwrap_or(""))),
    }
}

/// What `new java.net.URI(text)` accepts, to the extent an http(s) address can show: no blanks, controls or
/// characters RFC 2396 excludes.
fn is_java_uri(text: &str) -> bool {
    text.chars()
        .all(|c| c > ' ' && c != '\u{7f}' && !"\"<>\\^`{|}".contains(c))
}

fn is_absolute_http_url(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    let rest = lower.strip_prefix("https://").or_else(|| lower.strip_prefix("http://"));
    rest.is_some_and(|rest| !rest.is_empty() && !rest.starts_with(['/', '?', '#', ':']))
}

pub fn save_sp(tx: &Transaction<'_>, application_id: i64, form: &SpForm<'_>, now: Ts) -> Result<()> {
    sp_form(form)?;
    let changed = exec(
        tx,
        "UPDATE saml_configs SET entity_id = ?2, require_signed_authn_request = ?3, allow_idp_initiated = ?4,
                default_relay_state = ?5, updated_at = ?6
         WHERE application_id = ?1",
        params![
            application_id,
            form.entity_id,
            form.require_signed_authn_request,
            form.allow_idp_initiated,
            form.default_relay_state,
            now
        ],
    )?;
    require_changed(changed, application_id)
}

/// Kept apart from `save_sp`: the two are edited on different tabs.
pub fn save_sign_scope(tx: &Transaction<'_>, application_id: i64, scope: SignScope, now: Ts) -> Result<()> {
    let sql = "UPDATE saml_configs SET sign_scope = ?2, updated_at = ?3 WHERE application_id = ?1";
    require_changed(exec(tx, sql, params![application_id, scope, now])?, application_id)
}

pub fn save_mfa_context_class(
    tx: &Transaction<'_>,
    application_id: i64,
    class: MfaContextClass,
    now: Ts,
) -> Result<()> {
    let sql = "UPDATE saml_configs SET mfa_context_class = ?2, updated_at = ?3 WHERE application_id = ?1";
    require_changed(exec(tx, sql, params![application_id, class, now])?, application_id)
}

pub fn save_subject(tx: &Transaction<'_>, application_id: i64, subject: (&str, &str), now: Ts) -> Result<()> {
    let sql =
        "UPDATE saml_configs SET nameid_source = ?2, nameid_format = ?3, updated_at = ?4 WHERE application_id = ?1";
    require_changed(
        exec(tx, sql, params![application_id, subject.0, subject.1, now])?,
        application_id,
    )
}

pub fn save_slo(tx: &Transaction<'_>, application_id: i64, form: &SloForm<'_>, now: Ts) -> Result<()> {
    slo_form(form)?;
    let changed = exec(
        tx,
        "UPDATE saml_configs SET slo_enabled = ?2, slo_sp_url = ?3, slo_sp_binding = ?4,
                slo_sign_logout_request = ?5, slo_sign_logout_response = ?6,
                slo_require_signed_logout_request = ?7, slo_require_signed_logout_response = ?8, updated_at = ?9
         WHERE application_id = ?1",
        params![
            application_id,
            form.enabled,
            form.sp_url,
            form.sp_binding,
            form.sign_logout_request,
            form.sign_logout_response,
            form.require_signed_logout_request,
            form.require_signed_logout_response,
            now
        ],
    )?;
    require_changed(changed, application_id)
}

pub fn save_encryption(tx: &Transaction<'_>, application_id: i64, form: &EncryptionForm<'_>, now: Ts) -> Result<()> {
    let changed = exec(
        tx,
        "UPDATE saml_configs SET encryption_enabled = ?2, encryption_scope = ?3, encryption_key_transport = ?4,
                encryption_data_algorithm = ?5, updated_at = ?6
         WHERE application_id = ?1",
        params![
            application_id,
            form.enabled,
            form.scope,
            form.key_transport,
            form.data_algorithm,
            now
        ],
    )?;
    require_changed(changed, application_id)
}

fn is_unique_violation(error: &anyhow::Error) -> bool {
    matches!(
        error.downcast_ref::<rusqlite::Error>(),
        Some(rusqlite::Error::SqliteFailure(e, _)) if e.code == rusqlite::ErrorCode::ConstraintViolation
    )
}

pub fn add_manual_acs(tx: &Transaction<'_>, application_id: i64, acs: &NewAcs<'_>, now: Ts) -> Result<()> {
    let config = require_config(tx, application_id)?;
    match insert_acs(tx, config.id, acs, EndpointSource::Manual, now) {
        Ok(_) => Ok(()),
        Err(e) if is_unique_violation(&e) => admin_refuse(format!("ACS index already in use: {}", acs.index)),
        Err(e) => Err(e),
    }
}

pub fn remove_acs(tx: &Transaction<'_>, acs_id: i64) -> Result<()> {
    require_affected(
        exec(tx, "DELETE FROM saml_acs_endpoints WHERE id = ?1", [acs_id])?,
        format!("Unknown ACS endpoint: id={acs_id}"),
    )
}

pub fn set_default_acs(tx: &Transaction<'_>, application_id: i64, acs_id: i64) -> Result<()> {
    let config = require_config(tx, application_id)?;
    clear_default_acs(tx, config.id)?;
    exec(
        tx,
        "UPDATE saml_acs_endpoints SET is_default = 1 WHERE id = ?1",
        [acs_id],
    )?;
    Ok(())
}

pub fn add_mapping(tx: &Transaction<'_>, application_id: i64, mapping: (&str, &str), now: Ts) -> Result<()> {
    let (source_attribute, saml_name) = mapping;
    if saml_name == ACTOR_ATTRIBUTE {
        return admin_refuse(format!(
            "The SAML attribute name {saml_name} is reserved: it names who signs in for the owner of a shared account."
        ));
    }
    let config = require_config(tx, application_id)?;
    let is_known_source = attributes::is_built_in(source_attribute)
        || attributes::definitions(tx)?.iter().any(|d| d.name == source_attribute);
    if !is_known_source {
        return admin_refuse(format!(
            "Mapping source is not a built-in or bank attribute: {source_attribute}"
        ));
    }
    let inserted = insert(
        tx,
        "INSERT INTO saml_attribute_mappings (saml_config_id, source_attribute, saml_attribute_name, inserted_at)
         VALUES (?1, ?2, ?3, ?4)",
        params![config.id, source_attribute, saml_name, now],
    );
    match inserted {
        Ok(_) => Ok(()),
        Err(e) if is_unique_violation(&e) => admin_refuse(format!(
            "Attribute mapping already exists for SAML attribute name: {saml_name}"
        )),
        Err(e) => Err(e),
    }
}

pub fn remove_mapping(tx: &Transaction<'_>, mapping_id: i64) -> Result<()> {
    require_affected(
        exec(tx, "DELETE FROM saml_attribute_mappings WHERE id = ?1", [mapping_id])?,
        format!("Unknown attribute mapping: id={mapping_id}"),
    )
}

pub struct ManualCertificate<'a> {
    pub cert_use: CertificateUse,
    pub pem: &'a str,
    pub note: Option<&'a str>,
    pub added_by: Option<&'a str>,
}

pub fn add_manual_sp_certificate(
    tx: &Transaction<'_>,
    application_id: i64,
    new: &ManualCertificate<'_>,
    now: Ts,
) -> Result<()> {
    let parsed = Certificate::from_pem(new.pem).map_err(admin)?;
    let config = require_config(tx, application_id)?;
    let row = NewSpCertificate {
        cert_use: new.cert_use,
        parsed: &parsed,
        source: CertificateSource::Manual,
        note: new.note,
        added_by: new.added_by,
    };
    insert_sp_certificate(tx, config.id, &row, now)?;
    Ok(())
}

pub fn remove_sp_certificate(tx: &Transaction<'_>, cert_id: i64) -> Result<()> {
    require_affected(
        exec(tx, "DELETE FROM saml_sp_certificates WHERE id = ?1", [cert_id])?,
        format!("Unknown SP certificate: id={cert_id}"),
    )
}

/// Keeps a certificate the metadata dropped: it becomes a manual one.
pub fn keep_sp_certificate(tx: &Transaction<'_>, cert_id: i64) -> Result<()> {
    let sql = "UPDATE saml_sp_certificates SET source = 'MANUAL', dropped_from_metadata_at = NULL WHERE id = ?1";
    require_affected(
        exec(tx, sql, [cert_id])?,
        format!("Unknown SP certificate: id={cert_id}"),
    )
}

// =========================================================================================================
// 3. X.509
// =========================================================================================================
//
// aws-lc-rs verifies and signs but neither reads nor writes certificates, so the few DER structures needed
// are handled here: enough of RFC 5280 to take the public key, its type, the validity and the signature
// algorithm out of a certificate, and to write the IdP's own self-signed one (Java: BouncyCastle
// JcaX509v3CertificateBuilder with no extensions).

const TAG_INTEGER: u8 = 0x02;
const TAG_BIT_STRING: u8 = 0x03;
const TAG_NULL: u8 = 0x05;
const TAG_OID: u8 = 0x06;
const TAG_UTF8_STRING: u8 = 0x0c;
const TAG_UTC_TIME: u8 = 0x17;
const TAG_GENERALIZED_TIME: u8 = 0x18;
const TAG_SEQUENCE: u8 = 0x30;
const TAG_SET: u8 = 0x31;
const TAG_VERSION: u8 = 0xa0;

const OID_RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const OID_RSA_PSS: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a];
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_DSA: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x38, 0x04, 0x01];
const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];
const OID_P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const OID_P384: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];
const OID_P521: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x23];
const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];

/// One TLV of a DER stream.
struct Tlv<'a> {
    tag: u8,
    content: &'a [u8],
    whole: &'a [u8],
}

struct Der<'a>(&'a [u8]);

impl<'a> Der<'a> {
    fn next(&mut self) -> Result<Tlv<'a>, String> {
        let input = self.0;
        let [tag, first, ..] = *input else {
            return Err("DER value is truncated".into());
        };
        let (length, header) = match first {
            0..=0x7f => (first as usize, 2),
            0x81..=0x84 => {
                let count = (first & 0x7f) as usize;
                let bytes = input.get(2..2 + count).ok_or("DER length is truncated")?;
                (bytes.iter().fold(0usize, |n, b| n << 8 | *b as usize), 2 + count)
            }
            _ => return Err("DER length form is not supported".into()),
        };
        let end = header
            .checked_add(length)
            .filter(|end| *end <= input.len())
            .ok_or("DER value is truncated")?;
        self.0 = &input[end..];
        Ok(Tlv {
            tag,
            content: &input[header..end],
            whole: &input[..end],
        })
    }

    fn expect(&mut self, tag: u8) -> Result<Tlv<'a>, String> {
        let tlv = self.next()?;
        if tlv.tag == tag {
            return Ok(tlv);
        }
        Err(format!("DER tag 0x{:02x} where 0x{tag:02x} was expected", tlv.tag))
    }
}

fn der(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let length: usize = parts.iter().map(|p| p.len()).sum();
    let mut out = vec![tag];
    match length {
        0..=0x7f => out.push(length as u8),
        0x80..=0xff => out.extend([0x81, length as u8]),
        _ => out.extend([0x82, (length >> 8) as u8, length as u8]),
    }
    parts.iter().for_each(|p| out.extend_from_slice(p));
    out
}

/// A non-negative INTEGER from big-endian bytes: minimal, with the sign octet when the top bit is set.
fn der_unsigned(bytes: &[u8]) -> Vec<u8> {
    let significant = &bytes[bytes
        .iter()
        .take_while(|b| **b == 0)
        .count()
        .min(bytes.len().saturating_sub(1))..];
    match significant.first() {
        Some(first) if *first >= 0x80 => der(TAG_INTEGER, &[&[0], significant]),
        Some(_) => der(TAG_INTEGER, &[significant]),
        None => der(TAG_INTEGER, &[&[0]]),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Curve {
    P256,
    P384,
    P521,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyType {
    Rsa,
    Ec(Option<Curve>),
    /// A key we can store and show but never use; the name is Java's `PublicKey.getAlgorithm()`.
    Other(String),
}

impl KeyType {
    pub fn java_name(&self) -> &str {
        match self {
            KeyType::Rsa => "RSA",
            KeyType::Ec(_) => "EC",
            KeyType::Other(name) => name,
        }
    }
}

/// What we need to know about an X.509 certificate. Nothing here says the certificate is trusted: trust
/// comes from where it is stored (section 5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Certificate {
    pub der: Vec<u8>,
    /// SubjectPublicKeyInfo, DER.
    pub spki: Vec<u8>,
    pub key: KeyType,
    /// The algorithm the certificate itself is signed with; the IdP signs with the same one.
    pub signature_algorithm: Option<SigAlg>,
    pub not_before: Ts,
    pub not_after: Ts,
}

impl Certificate {
    /// Reads a PEM certificate (or its bare base64 body). The error is Java's message.
    pub fn from_pem(pem: &str) -> Result<Certificate, String> {
        const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
        let body = match pem.split_once(BEGIN) {
            Some((_, rest)) => rest.split_once("-----END CERTIFICATE-----").map(|(body, _)| body),
            None => Some(pem),
        };
        let der = body
            .map(|b| b.split_whitespace().collect::<String>())
            .filter(|b| !b.is_empty())
            .and_then(|b| STANDARD.decode(b).ok())
            .ok_or("Not a valid PEM X.509 certificate")?;
        Certificate::from_der(&der).map_err(|e| format!("Not a valid PEM X.509 certificate: {e}"))
    }

    pub fn from_der(input: &[u8]) -> Result<Certificate, String> {
        let certificate = Der(input).expect(TAG_SEQUENCE)?;
        let mut outer = Der(certificate.content);
        let mut tbs = Der(outer.expect(TAG_SEQUENCE)?.content);
        let signature_algorithm = Der(outer.expect(TAG_SEQUENCE)?.content).expect(TAG_OID)?.content;
        outer.expect(TAG_BIT_STRING)?;
        let mut field = tbs.next()?;
        if field.tag == TAG_VERSION {
            field = tbs.next()?;
        }
        if field.tag != TAG_INTEGER {
            return Err("certificate has no serial number".into());
        }
        tbs.expect(TAG_SEQUENCE)?;
        tbs.expect(TAG_SEQUENCE)?;
        let mut validity = Der(tbs.expect(TAG_SEQUENCE)?.content);
        let not_before = der_time(&validity.next()?)?;
        let not_after = der_time(&validity.next()?)?;
        tbs.expect(TAG_SEQUENCE)?;
        let spki = tbs.expect(TAG_SEQUENCE)?;
        Ok(Certificate {
            der: certificate.whole.to_vec(),
            spki: spki.whole.to_vec(),
            key: key_type(spki.content)?,
            signature_algorithm: SigAlg::ALL.iter().copied().find(|a| a.oid() == signature_algorithm),
            not_before,
            not_after,
        })
    }

    /// PEM as Java's `Pem.certificate` writes it: 64 columns, a trailing line feed.
    pub fn pem(&self) -> String {
        format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            wrapped_base64(&self.der, 64, "\n")
        )
    }

    pub fn fingerprint(&self) -> String {
        crypto::fingerprint(&self.der)
    }
}

fn key_type(spki: &[u8]) -> Result<KeyType, String> {
    let mut algorithm = Der(Der(spki).expect(TAG_SEQUENCE)?.content);
    let oid = algorithm.expect(TAG_OID)?.content;
    Ok(match oid {
        OID_RSA_ENCRYPTION => KeyType::Rsa,
        OID_EC_PUBLIC_KEY => KeyType::Ec(match algorithm.next().map(|p| p.content) {
            Ok(OID_P256) => Some(Curve::P256),
            Ok(OID_P384) => Some(Curve::P384),
            Ok(OID_P521) => Some(Curve::P521),
            _ => None,
        }),
        OID_DSA => KeyType::Other("DSA".into()),
        OID_ED25519 => KeyType::Other("EdDSA".into()),
        OID_RSA_PSS => KeyType::Other("RSASSA-PSS".into()),
        _ => KeyType::Other(crypto::hex(oid)),
    })
}

fn der_time(tlv: &Tlv<'_>) -> Result<Ts, String> {
    let text = std::str::from_utf8(tlv.content).map_err(|_| "certificate time is not text")?;
    let full = match (tlv.tag, text.len()) {
        (TAG_UTC_TIME, 13) if text.as_bytes()[0] < b'5' => format!("20{text}"),
        (TAG_UTC_TIME, 13) => format!("19{text}"),
        (TAG_GENERALIZED_TIME, 15) => text.to_string(),
        _ => {
            return Err(format!("certificate time {text} is not in a supported form"));
        }
    };
    let is_plain = full.ends_with('Z') && full[..14].bytes().all(|b| b.is_ascii_digit());
    if !is_plain {
        return Err(format!("certificate time {text} is not in a supported form"));
    }
    let iso = format!(
        "{}-{}-{}T{}:{}:{}Z",
        &full[0..4],
        &full[4..6],
        &full[6..8],
        &full[8..10],
        &full[10..12],
        &full[12..14]
    );
    Ts::parse(&iso).map_err(|e| e.to_string())
}

fn der_time_of(ts: Ts) -> Vec<u8> {
    let time = ts.timestamp();
    // RFC 5280 §4.1.2.5: UTCTime through 2049, GeneralizedTime from 2050.
    if time.strftime("%Y").to_string().as_str() < "2050" {
        return der(TAG_UTC_TIME, &[time.strftime("%y%m%d%H%M%SZ").to_string().as_bytes()]);
    }
    der(
        TAG_GENERALIZED_TIME,
        &[time.strftime("%Y%m%d%H%M%SZ").to_string().as_bytes()],
    )
}

/// A self-signed v3 certificate `CN=<common_name>` with a random 64-bit serial and no extensions.
fn self_signed_certificate(pair: &GeneratedPair, common_name: &str, validity: (Ts, Ts)) -> Result<Vec<u8>> {
    let algorithm = pair.algorithm.sig_alg();
    let algorithm_id = match algorithm.is_rsa() {
        true => der(TAG_SEQUENCE, &[&der(TAG_OID, &[algorithm.oid()]), &der(TAG_NULL, &[])]),
        false => der(TAG_SEQUENCE, &[&der(TAG_OID, &[algorithm.oid()])]),
    };
    let attribute = der(
        TAG_SEQUENCE,
        &[
            &der(TAG_OID, &[OID_COMMON_NAME]),
            &der(TAG_UTF8_STRING, &[common_name.as_bytes()]),
        ],
    );
    let name = der(TAG_SEQUENCE, &[&der(TAG_SET, &[&attribute])]);
    let tbs = der(
        TAG_SEQUENCE,
        &[
            &der(TAG_VERSION, &[&der(TAG_INTEGER, &[&[2]])]),
            &der_unsigned(&crypto::random_bytes::<8>()),
            &algorithm_id,
            &name,
            &der(TAG_SEQUENCE, &[&der_time_of(validity.0), &der_time_of(validity.1)]),
            &name,
            &pair.spki,
        ],
    );
    let signature = sign_with(&pair.pkcs8, algorithm, EcdsaFormat::Der, &tbs)?;
    Ok(der(
        TAG_SEQUENCE,
        &[&tbs, &algorithm_id, &der(TAG_BIT_STRING, &[&[0], &signature])],
    ))
}

// =========================================================================================================
// 4. Signing keys
// =========================================================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Digest {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl Digest {
    const ALL: &'static [Digest] = &[Digest::Sha1, Digest::Sha256, Digest::Sha384, Digest::Sha512];

    fn uri(self) -> &'static str {
        match self {
            Digest::Sha1 => "http://www.w3.org/2000/09/xmldsig#sha1",
            Digest::Sha256 => "http://www.w3.org/2001/04/xmlenc#sha256",
            Digest::Sha384 => "http://www.w3.org/2001/04/xmldsig-more#sha384",
            Digest::Sha512 => "http://www.w3.org/2001/04/xmlenc#sha512",
        }
    }

    fn hash(self, data: &[u8]) -> Vec<u8> {
        let algorithm = match self {
            Digest::Sha1 => &digest::SHA1_FOR_LEGACY_USE_ONLY,
            Digest::Sha256 => &digest::SHA256,
            Digest::Sha384 => &digest::SHA384,
            Digest::Sha512 => &digest::SHA512,
        };
        digest::digest(algorithm, data).as_ref().to_vec()
    }
}

/// An XML-DSig / redirect-binding signature algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigAlg {
    RsaSha1,
    RsaSha256,
    RsaSha384,
    RsaSha512,
    EcdsaSha256,
    EcdsaSha384,
    EcdsaSha512,
}

impl SigAlg {
    const ALL: &'static [SigAlg] = &[
        SigAlg::RsaSha1,
        SigAlg::RsaSha256,
        SigAlg::RsaSha384,
        SigAlg::RsaSha512,
        SigAlg::EcdsaSha256,
        SigAlg::EcdsaSha384,
        SigAlg::EcdsaSha512,
    ];

    pub fn uri(self) -> &'static str {
        match self {
            SigAlg::RsaSha1 => "http://www.w3.org/2000/09/xmldsig#rsa-sha1",
            SigAlg::RsaSha256 => "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
            SigAlg::RsaSha384 => "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384",
            SigAlg::RsaSha512 => "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512",
            SigAlg::EcdsaSha256 => "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256",
            SigAlg::EcdsaSha384 => "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384",
            SigAlg::EcdsaSha512 => "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512",
        }
    }

    fn from_uri(uri: &str) -> Option<SigAlg> {
        SigAlg::ALL.iter().copied().find(|a| a.uri() == uri)
    }

    /// The X.509 signature algorithm OID (content octets).
    fn oid(self) -> &'static [u8] {
        match self {
            SigAlg::RsaSha1 => &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05],
            SigAlg::RsaSha256 => &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b],
            SigAlg::RsaSha384 => &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c],
            SigAlg::RsaSha512 => &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d],
            SigAlg::EcdsaSha256 => &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02],
            SigAlg::EcdsaSha384 => &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03],
            SigAlg::EcdsaSha512 => &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x04],
        }
    }

    fn is_rsa(self) -> bool {
        matches!(
            self,
            SigAlg::RsaSha1 | SigAlg::RsaSha256 | SigAlg::RsaSha384 | SigAlg::RsaSha512
        )
    }

    fn digest(self) -> Digest {
        match self {
            SigAlg::RsaSha1 => Digest::Sha1,
            SigAlg::RsaSha256 | SigAlg::EcdsaSha256 => Digest::Sha256,
            SigAlg::RsaSha384 | SigAlg::EcdsaSha384 => Digest::Sha384,
            SigAlg::RsaSha512 | SigAlg::EcdsaSha512 => Digest::Sha512,
        }
    }
}

/// The verifier for a signature algorithm and a certificate's key, or None when they do not go together.
/// RSA keys under 2048 bits and SHA-1 have no verifier here. ECDSA signatures are expected in DER.
fn verifier(algorithm: SigAlg, key: &KeyType) -> Option<&'static dyn signature::VerificationAlgorithm> {
    use Curve::{P256, P384, P521};
    use SigAlg::{EcdsaSha256, EcdsaSha384, EcdsaSha512, RsaSha256, RsaSha384, RsaSha512};
    Some(match (algorithm, key) {
        (RsaSha256, KeyType::Rsa) => &signature::RSA_PKCS1_2048_8192_SHA256,
        (RsaSha384, KeyType::Rsa) => &signature::RSA_PKCS1_2048_8192_SHA384,
        (RsaSha512, KeyType::Rsa) => &signature::RSA_PKCS1_2048_8192_SHA512,
        (EcdsaSha256, KeyType::Ec(Some(P256))) => &signature::ECDSA_P256_SHA256_ASN1,
        (EcdsaSha384, KeyType::Ec(Some(P256))) => &signature::ECDSA_P256_SHA384_ASN1,
        (EcdsaSha512, KeyType::Ec(Some(P256))) => &signature::ECDSA_P256_SHA512_ASN1,
        (EcdsaSha256, KeyType::Ec(Some(P384))) => &signature::ECDSA_P384_SHA256_ASN1,
        (EcdsaSha384, KeyType::Ec(Some(P384))) => &signature::ECDSA_P384_SHA384_ASN1,
        (EcdsaSha512, KeyType::Ec(Some(P384))) => &signature::ECDSA_P384_SHA512_ASN1,
        (EcdsaSha256, KeyType::Ec(Some(P521))) => &signature::ECDSA_P521_SHA256_ASN1,
        (EcdsaSha384, KeyType::Ec(Some(P521))) => &signature::ECDSA_P521_SHA384_ASN1,
        (EcdsaSha512, KeyType::Ec(Some(P521))) => &signature::ECDSA_P521_SHA512_ASN1,
        _ => return None,
    })
}

fn verifies(algorithm: SigAlg, certificate: &Certificate, message: &[u8], signature: &[u8]) -> bool {
    verifier(algorithm, &certificate.key).is_some_and(|v| {
        UnparsedPublicKey::new(v, &certificate.spki)
            .verify(message, signature)
            .is_ok()
    })
}

/// How an ECDSA signature is written: XML-DSig wants the fixed-width `r ‖ s` (RFC 4050), the redirect
/// binding and X.509 the DER SEQUENCE that Java's JCA emits (pinned by Java's EcdsaRedirectSignatureTest).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EcdsaFormat {
    Raw,
    Der,
}

/// `r ‖ s` as the DER `SEQUENCE { r, s }` the verifiers take.
fn ecdsa_raw_to_der(raw: &[u8]) -> Option<Vec<u8>> {
    if raw.is_empty() || !raw.len().is_multiple_of(2) || raw.len() > 132 {
        return None;
    }
    let (r, s) = raw.split_at(raw.len() / 2);
    Some(der(TAG_SEQUENCE, &[&der_unsigned(r), &der_unsigned(s)]))
}

/// Signs with a PKCS#8 private key. RSA is PKCS#1 v1.5.
fn sign_with(pkcs8: &[u8], algorithm: SigAlg, format: EcdsaFormat, message: &[u8]) -> Result<Vec<u8>> {
    use EcdsaFormat::{Der, Raw};
    let rng = SystemRandom::new();
    let ecdsa = match (algorithm, format) {
        (SigAlg::RsaSha1, _) => {
            // aws-lc-rs exposes PKCS#1 v1.5 signing for SHA-256/384/512 only.
            return Err(anyhow!(
                "RSA signing with SHA-1 is not available: generate a SHA-256 signing key"
            ));
        }
        (SigAlg::RsaSha256, _) => return rsa_sign(pkcs8, &signature::RSA_PKCS1_SHA256, message),
        (SigAlg::RsaSha384, _) => return rsa_sign(pkcs8, &signature::RSA_PKCS1_SHA384, message),
        (SigAlg::RsaSha512, _) => return rsa_sign(pkcs8, &signature::RSA_PKCS1_SHA512, message),
        (SigAlg::EcdsaSha256, Raw) => &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
        (SigAlg::EcdsaSha256, Der) => &signature::ECDSA_P256_SHA256_ASN1_SIGNING,
        (SigAlg::EcdsaSha384, Raw) => &signature::ECDSA_P384_SHA384_FIXED_SIGNING,
        (SigAlg::EcdsaSha384, Der) => &signature::ECDSA_P384_SHA384_ASN1_SIGNING,
        (SigAlg::EcdsaSha512, Raw) => &signature::ECDSA_P521_SHA512_FIXED_SIGNING,
        (SigAlg::EcdsaSha512, Der) => &signature::ECDSA_P521_SHA512_ASN1_SIGNING,
    };
    let pair =
        EcdsaKeyPair::from_pkcs8(ecdsa, pkcs8).map_err(|e| anyhow!("Cannot load EC private key from DER: {e}"))?;
    let signed = pair.sign(&rng, message).map_err(|_| anyhow!("ECDSA signing failed"))?;
    Ok(signed.as_ref().to_vec())
}

fn rsa_sign(pkcs8: &[u8], encoding: &'static dyn signature::RsaEncoding, message: &[u8]) -> Result<Vec<u8>> {
    let pair = RsaKeyPair::from_pkcs8(pkcs8).map_err(|e| anyhow!("Cannot load RSA private key from DER: {e}"))?;
    let mut signed = vec![0; pair.public_modulus_len()];
    pair.sign(encoding, &SystemRandom::new(), message, &mut signed)
        .map_err(|_| anyhow!("RSA signing failed"))?;
    Ok(signed)
}

/// The key an application signs with: the decrypted private key and its certificate.
#[derive(Clone)]
pub struct SigningKey {
    pkcs8: Vec<u8>,
    pub certificate: Certificate,
    /// Follows the certificate's own algorithm, so what an admin chose for the key is what signs.
    pub algorithm: SigAlg,
}

impl SigningKey {
    fn new(pkcs8: Vec<u8>, certificate: Certificate) -> Result<SigningKey> {
        let algorithm = certificate
            .signature_algorithm
            .ok_or_else(|| anyhow!("Unsupported signing certificate signature algorithm"))?;
        Ok(SigningKey {
            pkcs8,
            certificate,
            algorithm,
        })
    }

    fn sign(&self, format: EcdsaFormat, message: &[u8]) -> Result<Vec<u8>> {
        sign_with(&self.pkcs8, self.algorithm, format, message)
    }
}

/// The signing algorithm matrix offered by the UI (Java SigningAlgorithm).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigningAlgorithm {
    Rsa2048Sha256,
    Rsa2048Sha512,
    Rsa2048Sha1,
    EcdsaP256Sha256,
    EcdsaP384Sha384,
    EcdsaP521Sha512,
}

impl SigningAlgorithm {
    pub const ALL: &'static [SigningAlgorithm] = &[
        SigningAlgorithm::Rsa2048Sha256,
        SigningAlgorithm::Rsa2048Sha512,
        SigningAlgorithm::Rsa2048Sha1,
        SigningAlgorithm::EcdsaP256Sha256,
        SigningAlgorithm::EcdsaP384Sha384,
        SigningAlgorithm::EcdsaP521Sha512,
    ];

    /// (Java enum name, JCA signature algorithm, label).
    fn names(self) -> (&'static str, &'static str, &'static str) {
        match self {
            SigningAlgorithm::Rsa2048Sha256 => ("RSA_2048_SHA256", "SHA256withRSA", "RSA-2048 · SHA-256"),
            SigningAlgorithm::Rsa2048Sha512 => ("RSA_2048_SHA512", "SHA512withRSA", "RSA-2048 · SHA-512"),
            SigningAlgorithm::Rsa2048Sha1 => ("RSA_2048_SHA1", "SHA1withRSA", "RSA-2048 · SHA-1"),
            SigningAlgorithm::EcdsaP256Sha256 => ("ECDSA_P256_SHA256", "SHA256withECDSA", "ECDSA-P256 · SHA-256"),
            SigningAlgorithm::EcdsaP384Sha384 => ("ECDSA_P384_SHA384", "SHA384withECDSA", "ECDSA-P384 · SHA-384"),
            SigningAlgorithm::EcdsaP521Sha512 => ("ECDSA_P521_SHA512", "SHA512withECDSA", "ECDSA-P521 · SHA-512"),
        }
    }

    pub fn name(self) -> &'static str {
        self.names().0
    }

    pub fn parse(name: &str) -> Option<SigningAlgorithm> {
        SigningAlgorithm::ALL.iter().copied().find(|a| a.name() == name)
    }

    pub fn label(self) -> &'static str {
        self.names().2
    }

    /// What `saml_signing_keys.signature_algorithm` stores (`SHA256withRSA`).
    pub fn jca_signature_algorithm(self) -> &'static str {
        self.names().1
    }

    fn digest_label(self) -> &'static str {
        self.label().split_once('·').map_or("", |(_, digest)| digest.trim())
    }

    fn sig_alg(self) -> SigAlg {
        match self {
            SigningAlgorithm::Rsa2048Sha256 => SigAlg::RsaSha256,
            SigningAlgorithm::Rsa2048Sha512 => SigAlg::RsaSha512,
            SigningAlgorithm::Rsa2048Sha1 => SigAlg::RsaSha1,
            SigningAlgorithm::EcdsaP256Sha256 => SigAlg::EcdsaSha256,
            SigningAlgorithm::EcdsaP384Sha384 => SigAlg::EcdsaSha384,
            SigningAlgorithm::EcdsaP521Sha512 => SigAlg::EcdsaSha512,
        }
    }
}

struct GeneratedPair {
    algorithm: SigningAlgorithm,
    pkcs8: Vec<u8>,
    spki: Vec<u8>,
}

/// A fresh key pair with its self-signed certificate, not stored yet.
pub struct GeneratedKey {
    algorithm: SigningAlgorithm,
    pkcs8: Vec<u8>,
    pub certificate: Certificate,
}

const KEY_VALIDITY: Duration = Duration::from_secs(730 * 86_400);

/// Generates a key pair and its certificate `CN=<common_name>`, valid for 730 days. Slow for RSA: call it
/// before `write`, then `store_signing_key` inside.
pub fn generate_key(algorithm: SigningAlgorithm, common_name: &str, now: Ts) -> Result<GeneratedKey> {
    let failed = |_| anyhow!("Key generation failed for {}", algorithm.name());
    let pair = match algorithm.sig_alg() {
        SigAlg::EcdsaSha256 => generate_ec(algorithm, &signature::ECDSA_P256_SHA256_ASN1_SIGNING),
        SigAlg::EcdsaSha384 => generate_ec(algorithm, &signature::ECDSA_P384_SHA384_ASN1_SIGNING),
        SigAlg::EcdsaSha512 => generate_ec(algorithm, &signature::ECDSA_P521_SHA512_ASN1_SIGNING),
        _ => {
            let pair = RsaKeyPair::generate(rsa::KeySize::Rsa2048).map_err(failed)?;
            let pkcs8 = AsDer::<aws_lc_rs::encoding::Pkcs8V1Der>::as_der(&pair).map_err(failed)?;
            let spki = AsDer::<aws_lc_rs::encoding::PublicKeyX509Der>::as_der(pair.public_key()).map_err(failed)?;
            Ok(GeneratedPair {
                algorithm,
                pkcs8: pkcs8.as_ref().to_vec(),
                spki: spki.as_ref().to_vec(),
            })
        }
    }?;
    let der = self_signed_certificate(&pair, common_name, (now, now.plus(KEY_VALIDITY)))
        .with_context(|| format!("Self-signed certificate generation failed for {common_name}"))?;
    Ok(GeneratedKey {
        algorithm,
        pkcs8: pair.pkcs8,
        certificate: Certificate::from_der(&der).map_err(|e| anyhow!("generated certificate does not parse: {e}"))?,
    })
}

fn generate_ec(algorithm: SigningAlgorithm, curve: &'static signature::EcdsaSigningAlgorithm) -> Result<GeneratedPair> {
    let failed = |_| anyhow!("Key generation failed for {}", algorithm.name());
    let pair = EcdsaKeyPair::generate(curve).map_err(failed)?;
    let spki = AsDer::<aws_lc_rs::encoding::PublicKeyX509Der>::as_der(pair.public_key()).map_err(failed)?;
    Ok(GeneratedPair {
        algorithm,
        pkcs8: pair.to_pkcs8v1().map_err(failed)?.as_ref().to_vec(),
        spki: spki.as_ref().to_vec(),
    })
}

stored_row! {
    /// One row of saml_signing_keys; the private key stays sealed in `material_ciphertext`.
    SigningKeyRow from "saml_signing_keys" {
        id: i64,
        saml_config_id: i64,
        status: KeyStatus,
        pem_certificate: String,
        dek_id: i64,
        material_ciphertext: Vec<u8>,
        signature_algorithm: String,
        digest_algorithm: String,
        fingerprint: String,
        valid_from: Ts,
        valid_to: Ts,
        inserted_at: Ts,
    }
}

/// ACTIVE first, then NEXT, then the retired ones, newest first.
pub fn signing_keys(db: &Connection, config_id: i64) -> Result<Vec<SigningKeyRow>> {
    let order = "ORDER BY CASE status WHEN 'ACTIVE' THEN 0 WHEN 'NEXT' THEN 1 ELSE 2 END, inserted_at DESC";
    all(
        db,
        &format!("{} WHERE saml_config_id = ?1 {order}", SigningKeyRow::SELECT),
        [config_id],
    )
}

fn signing_key_by_status(db: &Connection, config_id: i64, status: KeyStatus) -> Result<Option<SigningKeyRow>> {
    one(
        db,
        &format!("{} WHERE saml_config_id = ?1 AND status = ?2", SigningKeyRow::SELECT),
        params![config_id, status],
    )
}

fn set_key_status(tx: &Transaction<'_>, key_id: i64, status: KeyStatus) -> Result<usize> {
    exec(
        tx,
        "UPDATE saml_signing_keys SET status = ?2 WHERE id = ?1",
        params![key_id, status],
    )
}

/// Stores a generated key, its private half sealed under the org's SAML signing-key encryption key.
/// The first key of an application is stored ACTIVE (Java generateFirstActive), a staged one NEXT.
pub fn store_signing_key(
    tx: &Transaction<'_>,
    keys: &Keys,
    slot: (i64, KeyStatus),
    key: &GeneratedKey,
    now: Ts,
) -> Result<i64> {
    let (config_id, status) = slot;
    let sealed = keys.encrypt_under(tx, KeyName::SamlSigningKeyEncryptionKey, &key.pkcs8, now)?;
    let certificate = &key.certificate;
    insert(
        tx,
        "INSERT INTO saml_signing_keys (saml_config_id, status, pem_certificate, dek_id, material_ciphertext,
                signature_algorithm, digest_algorithm, fingerprint, valid_from, valid_to, inserted_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?9)",
        params![
            config_id,
            status,
            certificate.pem(),
            crypto::id_for_kid(tx, &sealed.kid)?,
            sealed.ciphertext,
            key.algorithm.names().1,
            key.algorithm.digest_label(),
            certificate.fingerprint(),
            now,
            now.plus(KEY_VALIDITY)
        ],
    )
}

/// The key of this application with that id and status, or the admin's refusal.
fn key_in_status(
    tx: &Transaction<'_>,
    application_id: i64,
    key_id: i64,
    wanted: (KeyStatus, &str),
) -> Result<SigningKeyRow> {
    let config = require_config(tx, application_id)?;
    let key: Option<SigningKeyRow> = one(tx, &format!("{} WHERE id = ?1", SigningKeyRow::SELECT), [key_id])?;
    match key {
        Some(key) if key.saml_config_id == config.id && key.status == wanted.0 => Ok(key),
        _ => admin_refuse(format!("{}: id={key_id}", wanted.1)),
    }
}

/// Stages a NEXT key (Java SamlSigningKeyService.generateNext). The application is checked before the slow
/// generation, which runs before the write transaction.
pub async fn generate_next_key(idp: &Idp, application_id: i64, algorithm: SigningAlgorithm) -> Result<()> {
    let (config_id, slug) = idp
        .org
        .read(move |db| {
            let slug = applications::get(db, application_id)?.slug;
            Ok((require_config(db, application_id)?.id, slug))
        })
        .await?;
    let (keys, now) = (idp.keys.clone(), idp.now);
    // An algorithm this build cannot generate (RSA with SHA-1) is the admin's refusal, not a server fault.
    let key = tokio::task::spawn_blocking(move || generate_key(algorithm, &slug, now))
        .await?
        .map_err(|e| admin(format!("{e:#}")))?;
    idp.org
        .write(move |tx| store_signing_key(tx, &keys, (config_id, KeyStatus::Next), &key, now).map(drop))
        .await
}

/// NEXT becomes ACTIVE; the key it replaces is retired.
pub fn promote_key(tx: &Transaction<'_>, application_id: i64, key_id: i64) -> Result<()> {
    let next = key_in_status(
        tx,
        application_id,
        key_id,
        (KeyStatus::Next, "Not a promotable next key"),
    )?;
    if let Some(active) = signing_key_by_status(tx, next.saml_config_id, KeyStatus::Active)? {
        set_key_status(tx, active.id, KeyStatus::Retired)?;
    }
    set_key_status(tx, key_id, KeyStatus::Active)?;
    Ok(())
}

pub fn discard_key(tx: &Transaction<'_>, application_id: i64, key_id: i64) -> Result<()> {
    key_in_status(
        tx,
        application_id,
        key_id,
        (KeyStatus::Next, "Not a discardable next key"),
    )?;
    exec(tx, "DELETE FROM saml_signing_keys WHERE id = ?1", [key_id])?;
    Ok(())
}

/// The application must always keep one ACTIVE key, so deactivating it promotes the staged next key in its
/// place; with none staged the change is refused rather than leaving the application unable to sign.
pub fn deactivate_key(tx: &Transaction<'_>, application_id: i64, key_id: i64) -> Result<()> {
    let active = key_in_status(tx, application_id, key_id, (KeyStatus::Active, "Not an active key"))?;
    let Some(next) = signing_key_by_status(tx, active.saml_config_id, KeyStatus::Next)? else {
        return admin_refuse("Cannot deactivate the only signing key: generate a next key first, then deactivate.");
    };
    set_key_status(tx, key_id, KeyStatus::Retired)?;
    set_key_status(tx, next.id, KeyStatus::Active)?;
    Ok(())
}

pub fn certificate_pem(db: &Connection, application_id: i64, key_id: i64) -> Result<String> {
    let keys = match find_config(db, application_id)? {
        Some(config) => signing_keys(db, config.id)?,
        None => Vec::new(),
    };
    match keys.into_iter().find(|k| k.id == key_id) {
        Some(key) => Ok(key.pem_certificate),
        None => admin_refuse(format!("Unknown signing key: id={key_id} application={application_id}")),
    }
}

/// The ACTIVE key of a configuration, private half decrypted. A missing key or an unreadable certificate is
/// a `Refusal`: the SP's request is refused and the admin reads why in the activity feed.
fn load_active_key(db: &Connection, keys: &Keys, config_id: i64) -> Result<SigningKey> {
    let Some(active) = signing_key_by_status(db, config_id, KeyStatus::Active)? else {
        return Err(Refusal::new(format!(
            "No active signing key for SAML config: id={config_id}. Fix: generate or activate a signing key on the Identity Provider tab, then give the SP the new certificate."
        ))
        .into());
    };
    let kid = crypto::kid_for_id(db, active.dek_id)?;
    let pkcs8 = keys.decrypt_with(db, &kid, &active.material_ciphertext)?;
    let certificate = Certificate::from_pem(&active.pem_certificate).map_err(|e| {
        Refusal::new(format!(
            "Active signing key id={} for SAML config id={config_id} is not a valid PEM certificate: {e}",
            active.id
        ))
    })?;
    SigningKey::new(pkcs8, certificate)
}

// =========================================================================================================
// 5. Trust anchors
// =========================================================================================================
//
// Single source of truth for which SP certificates are trusted, and for what (Java SpTrustAnchors). A
// certificate is an anchor because an admin or the SP's metadata put it into saml_sp_certificates; a
// certificate travelling inside a message (ds:KeyInfo) never is.

rules! {
    /// Both validity columns are nullable: an absent bound means unbounded.
    fn is_trusted_now(certificate: &SpCertificate, now: Ts) -> bool {
        still_in_metadata: certificate.dropped_from_metadata_at.is_none() => return false,
        already_valid:     certificate.valid_from.is_none_or(|from| from <= now) => return false,
        not_expired:       certificate.valid_to.is_none_or(|to| to >= now) => return false,
        _ => true,
    }
}

fn read_anchor(row: &SpCertificate) -> Result<Certificate, Refusal> {
    Certificate::from_pem(&row.pem).map_err(|e| {
        Refusal::new(format!(
            "SP certificate id={} for SAML config id={} is not a valid PEM certificate: {e}",
            row.id, row.saml_config_id
        ))
    })
}

/// Certificates allowed to verify a signature made by the SP. A `use="encryption"` certificate is never one
/// of them (SAML Metadata 2.4.1.1).
pub fn signing_anchors(db: &Connection, config_id: i64, now: Ts) -> Result<Vec<Certificate>> {
    sp_certificates(db, config_id)?
        .iter()
        .filter(|row| {
            matches!(
                row.cert_use,
                CertificateUse::Signing | CertificateUse::SigningEncryption
            ) && is_trusted_now(row, now)
        })
        .map(read_anchor)
        .collect::<Result<_, _>>()
        .map_err(Into::into)
}

/// The certificate to encrypt to: a dedicated ENCRYPTION one when present, else a dual-use one.
pub fn encryption_anchor(db: &Connection, config_id: i64, now: Ts) -> Result<Option<Certificate>> {
    let rows: Vec<SpCertificate> = sp_certificates(db, config_id)?
        .into_iter()
        .filter(|row| row.cert_use != CertificateUse::Signing && is_trusted_now(row, now))
        .collect();
    let chosen = rows
        .iter()
        .find(|r| r.cert_use == CertificateUse::Encryption)
        .or(rows.first());
    Ok(chosen.map(read_anchor).transpose()?)
}

// =========================================================================================================
// 6. XML-DSig
// =========================================================================================================

/// RFC 2045 base64 as the JDK's XML signer writes long values: 76 columns, CRLF between lines.
fn base64_mime(bytes: &[u8]) -> String {
    wrapped_base64(bytes, 76, "\r\n")
}

fn wrapped_base64(bytes: &[u8], width: usize, separator: &str) -> String {
    STANDARD
        .encode(bytes)
        .as_bytes()
        .chunks(width)
        .map(|line| std::str::from_utf8(line).unwrap_or(""))
        .collect::<Vec<_>>()
        .join(separator)
}

/// Base64 as the JDK's MIME decoder reads it: anything outside the alphabet is skipped, padding is optional.
fn base64_lenient(text: &str) -> Option<Vec<u8>> {
    let kept: String = text
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/'))
        .collect();
    STANDARD_NO_PAD.decode(kept).ok()
}

fn ds(name: &str) -> Element {
    Element::new(name, DS_NS)
}

fn algorithm(name: &str, uri: &str) -> Element {
    ds(name).with_attr("Algorithm", uri)
}

/// Signs `element` with an enveloped `ds:Signature` over `#ID`: exclusive c14n, the digest and signature
/// method of the key's certificate, the certificate in KeyInfo. The signature goes right after the element's
/// own `saml:Issuer`, where the SAML schema wants it, or first when there is none.
fn sign_enveloped(element: &mut Element, key: &SigningKey) -> Result<()> {
    let id = element
        .attr("ID")
        .filter(|id| !id.trim().is_empty())
        .ok_or_else(|| anyhow!("XML element signing failed: the element has no ID"))?;
    let digest = key.algorithm.digest();
    let digest_value = STANDARD.encode(digest.hash(&C14n::default().canonicalize(element)));
    let reference = ds("Reference")
        .with_attr("URI", &format!("#{id}"))
        .with_child(
            ds("Transforms")
                .with_child(algorithm("Transform", ENVELOPED))
                .with_child(algorithm("Transform", EXC_C14N)),
        )
        .with_child(algorithm("DigestMethod", digest.uri()))
        .with_child(ds("DigestValue").with_text(&digest_value));
    let signed_info = ds("SignedInfo")
        .with_child(algorithm("CanonicalizationMethod", EXC_C14N))
        .with_child(algorithm("SignatureMethod", key.algorithm.uri()))
        .with_child(reference);
    let value = key
        .sign(EcdsaFormat::Raw, &C14n::default().canonicalize(&signed_info))
        .with_context(|| format!("XML element signing failed for #{id}"))?;
    let signature = ds("Signature")
        .with_child(signed_info)
        .with_child(ds("SignatureValue").with_text(&base64_mime(&value)))
        .with_child(ds("KeyInfo").with_child(
            ds("X509Data").with_child(ds("X509Certificate").with_text(&base64_mime(&key.certificate.der))),
        ));
    let after_issuer = element
        .children
        .iter()
        .position(|node| matches!(node, Node::Element(e) if e.is(SAML_NS, "Issuer")))
        .map_or(0, |at| at + 1);
    element.children.insert(after_issuer, Node::Element(signature));
    Ok(())
}

/// What a `ds:Signature` claims, read without trusting any of it.
struct SignatureClaims<'a> {
    element: &'a Element,
    signed_info: &'a Element,
    canonicalization: &'a str,
    signed_info_prefixes: Vec<String>,
    method: &'a str,
    references: Vec<&'a Element>,
    value: Vec<u8>,
}

fn inclusive_prefixes(method: &Element) -> Vec<String> {
    method
        .children_named(EXC_C14N, "InclusiveNamespaces")
        .filter_map(|e| e.attr("PrefixList"))
        .flat_map(|list| list.split_whitespace().map(str::to_string))
        .collect()
}

/// None when the signature is not even well-formed, which Java reports as "did not validate".
fn signature_claims(signature: &Element) -> Option<SignatureClaims<'_>> {
    let signed_info = signature.children_named(DS_NS, "SignedInfo").next()?;
    let canonicalization = signed_info.children_named(DS_NS, "CanonicalizationMethod").next()?;
    let value = signature.children_named(DS_NS, "SignatureValue").next()?;
    Some(SignatureClaims {
        element: signature,
        signed_info,
        canonicalization: canonicalization.attr("Algorithm")?,
        signed_info_prefixes: inclusive_prefixes(canonicalization),
        method: signed_info
            .children_named(DS_NS, "SignatureMethod")
            .next()?
            .attr("Algorithm")?,
        references: signed_info.children_named(DS_NS, "Reference").collect(),
        value: base64_lenient(&value.text())?,
    })
}

/// The one reference of a signature, as far as it is in a shape we verify.
struct ReferenceClaims {
    transforms: Vec<String>,
    prefixes: Vec<String>,
    digest: Option<Digest>,
    digest_value: Vec<u8>,
}

fn reference_claims(reference: &Element) -> Option<ReferenceClaims> {
    let transforms: Vec<&Element> = reference
        .children_named(DS_NS, "Transforms")
        .flat_map(|t| t.children_named(DS_NS, "Transform"))
        .collect();
    let digest_method = reference
        .children_named(DS_NS, "DigestMethod")
        .next()?
        .attr("Algorithm")?;
    Some(ReferenceClaims {
        transforms: transforms
            .iter()
            .map(|t| t.attr("Algorithm").unwrap_or("").to_string())
            .collect(),
        prefixes: transforms.iter().flat_map(|t| inclusive_prefixes(t)).collect(),
        digest: Digest::ALL.iter().copied().find(|d| d.uri() == digest_method),
        digest_value: base64_lenient(&reference.children_named(DS_NS, "DigestValue").next()?.text())?,
    })
}

fn has_transforms(claims: &ReferenceClaims, wanted: &[&str]) -> bool {
    claims.transforms.iter().map(String::as_str).eq(wanted.iter().copied())
}

rules! {
    /// Core validation of one enveloped signature over `apex` with one certificate's key (XML-DSig §3.2).
    /// The accepted shape is the one SAML prescribes and nothing else: exclusive c14n (with an optional
    /// InclusiveNamespaces PrefixList), the enveloped-signature transform, SHA-2. Inclusive c14n, XPath or
    /// XSLT transforms and SHA-1 are refused; the JDK's secure validation refuses the last two as well.
    fn enveloped_signature(apex: &Element, s: &SignatureClaims<'_>, r: &ReferenceClaims, anchor: &Certificate, scope: &[(String, String)]) -> Result<(), &'static str> {
        signed_info_is_exclusive_c14n: s.canonicalization == EXC_C14N
            => "CanonicalizationMethod is not exclusive c14n",
        signature_method_is_known:     SigAlg::from_uri(s.method).is_some()
            => "SignatureMethod is not supported",
        signature_is_not_sha1:         SigAlg::from_uri(s.method) != Some(SigAlg::RsaSha1)
            => "SHA-1 signatures are not accepted",
        transforms_are_enveloped_c14n: has_transforms(r, &[ENVELOPED, EXC_C14N]) || has_transforms(r, &[EXC_C14N])
            => "Transforms are not enveloped-signature then exclusive c14n",
        digest_is_sha2:                r.digest.is_some_and(|d| d != Digest::Sha1)
            => "DigestMethod is not SHA-256, SHA-384 or SHA-512",
        digest_matches:                digest_matches(apex, s, r)
            => "DigestValue does not match the signed element",
        signature_verifies:            signed_info_verifies(s, anchor, scope)
            => "SignatureValue does not verify with this certificate",
    }
}

fn digest_matches(apex: &Element, s: &SignatureClaims<'_>, r: &ReferenceClaims) -> bool {
    let c14n = C14n {
        omit: has_transforms(r, &[ENVELOPED, EXC_C14N]).then_some(s.element),
        inclusive_prefixes: &r.prefixes,
        inherited: &[],
    };
    let computed = r.digest.map(|d| d.hash(&c14n.canonicalize(apex)));
    computed.is_some_and(|computed| crypto::ct_eq(&computed, &r.digest_value))
}

fn signed_info_verifies(s: &SignatureClaims<'_>, anchor: &Certificate, scope: &[(String, String)]) -> bool {
    let Some(algorithm) = SigAlg::from_uri(s.method) else {
        return false;
    };
    let c14n = C14n {
        omit: None,
        inclusive_prefixes: &s.signed_info_prefixes,
        inherited: scope,
    };
    let signature = match algorithm.is_rsa() {
        true => Some(s.value.clone()),
        false => ecdsa_raw_to_der(&s.value),
    };
    signature.is_some_and(|sig| verifies(algorithm, anchor, &c14n.canonicalize(s.signed_info), &sig))
}

/// Whether `signature` is a valid enveloped signature over the whole of `root` made with `anchor`'s key.
/// The caller has already decided that the reference names the root.
fn validates(root: &Element, signature: &Element, anchor: &Certificate) -> bool {
    let Some(claims) = signature_claims(signature) else {
        return false;
    };
    let Some(reference) = claims.references.first().and_then(|r| reference_claims(r)) else {
        return false;
    };
    let Some(scope) = xml::scope_of(root, claims.signed_info) else {
        return false;
    };
    enveloped_signature(root, &claims, &reference, anchor, &scope).is_ok()
}

/// What an SP does with a signed element: whether its enveloped signature validates with this certificate.
/// The logout diagnostic checks its own sample with it.
pub fn is_signed_with(element: &Element, certificate: &Certificate) -> bool {
    root_signatures(element)
        .first()
        .is_some_and(|signature| validates(element, signature, certificate))
}

fn root_signatures(root: &Element) -> Vec<&Element> {
    root.children_named(DS_NS, "Signature").collect()
}

/// Cheap existence check, so callers can decide whether to attempt verification at all.
fn has_root_signature(root: &Element) -> bool {
    !root_signatures(root).is_empty()
}

fn non_blank(value: Option<&str>) -> Option<&str> {
    value.filter(|v| !v.trim().is_empty())
}

rules! {
    /// Where a message signature may sit (Java PinnedXmlVerifier.singleRootChildSignature): exactly one, a
    /// direct child of the root, and none anywhere else: a second signature is how wrapping attacks start.
    fn root_signature_placement(root: &Element, under_root: usize, anywhere: usize) -> Result<(), Refusal> {
        at_most_one_under_root: under_root <= 1
            => Refusal::new("More than one ds:Signature under the root element"),
        none_outside_root:      anywhere == under_root
            => Refusal::new("ds:Signature found outside the root element"),
        one_under_root:         under_root == 1
            => Refusal::new("No ds:Signature under the root element"),
        root_has_id:            non_blank(root.attr("ID")).is_some()
            => Refusal::new("Signed root element has no ID attribute"),
    }
}

rules! {
    /// What the signature must cover (Java PinnedXmlVerifier.requireSingleRootReference): the root, by its ID.
    fn root_reference(references: &[&Element], root_id: &str) -> Result<(), Refusal> {
        exactly_one_reference: references.len() == 1
            => Refusal::new(format!("Signature must contain exactly one reference, has {}", references.len())),
        reference_is_the_root: references[0].attr("URI") == Some(format!("#{root_id}").as_str())
            => Refusal::new(format!(
                "Signature reference must target the root element #{root_id}, got: {}",
                references[0].attr("URI").unwrap_or("null"))),
    }
}

/// Validates the enveloped signature on the document element against the pinned certificates. The
/// signature's own KeyInfo is never consulted. `Ok(false)`: no pinned certificate validates it.
fn verify_root_signature(root: &Element, anchors: &[Certificate]) -> Result<bool, Refusal> {
    let under_root = root_signatures(root);
    root_signature_placement(root, under_root.len(), root.descendants(DS_NS, "Signature").len())?;
    let (signature, root_id) = (under_root[0], root.attr("ID").unwrap_or(""));
    if anchors.is_empty() {
        return Ok(false);
    }
    if let Some(claims) = signature_claims(signature) {
        root_reference(&claims.references, root_id)?;
    }
    Ok(anchors.iter().any(|anchor| validates(root, signature, anchor)))
}

// =========================================================================================================
// 7. Wire encodings and the HTTP-Redirect binding
// =========================================================================================================

/// How a message reached us, or how the SP wants one sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Binding {
    Redirect,
    Post,
}

rules! {
    /// Bounds enforced before any decoding work (Java AuthnRequestDecoder.base64).
    fn transport_bounds(encoded: &str) -> Result<(), Refusal> {
        not_empty:         !encoded.trim().is_empty()
            => Refusal::new("SAMLRequest is empty"),
        at_most_64k_bytes: encoded.len() <= MAX_ENCODED_BYTES
            => Refusal::new(format!("SAMLRequest exceeds 64 KiB encoded: {} bytes", encoded.len())),
    }
}

/// Decodes a SAMLRequest or SAMLResponse parameter: base64, then raw DEFLATE for HTTP-Redirect. Inflation
/// stops at `MAX_INFLATED_BYTES` instead of inflating first and measuring afterwards.
fn decode_message(binding: Binding, encoded: Option<&str>) -> Result<String, Refusal> {
    let encoded = encoded.unwrap_or("");
    transport_bounds(encoded)?;
    let Some(bytes) = base64_lenient(encoded) else {
        return refuse("SAMLRequest is not valid base64");
    };
    let xml = match binding {
        Binding::Post => bytes,
        Binding::Redirect => inflate(&bytes)?,
    };
    Ok(String::from_utf8_lossy(&xml).into_owned())
}

fn inflate(deflated: &[u8]) -> Result<Vec<u8>, Refusal> {
    use miniz_oxide::inflate::TINFLStatus;
    miniz_oxide::inflate::decompress_to_vec_with_limit(deflated, MAX_INFLATED_BYTES).map_err(|e| match e.status {
        TINFLStatus::HasMoreOutput => Refusal::new(format!(
            "SAMLRequest inflated past {MAX_INFLATED_BYTES} bytes; aborting"
        )),
        TINFLStatus::FailedCannotMakeProgress | TINFLStatus::NeedsMoreInput => {
            Refusal::new("SAMLRequest DEFLATE stream is truncated")
        }
        _ => Refusal::new("SAMLRequest is not valid DEFLATE data"),
    })
}

/// Raw DEFLATE (no zlib header) then base64, per SAML bindings 3.4.4.1.
fn deflate_base64(xml: &str) -> String {
    STANDARD.encode(miniz_oxide::deflate::compress_to_vec(xml.as_bytes(), 6))
}

fn base64_of(xml: &str) -> String {
    STANDARD.encode(xml.as_bytes())
}

/// Java `URLEncoder.encode(value, UTF_8)`.
fn url_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b' ' => out.push('+'),
            _ if byte.is_ascii_alphanumeric() || b".-*_".contains(&byte) => out.push(byte as char),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// Java `URLDecoder.decode(value, UTF_8)`; a broken escape is refused (Java throws).
fn url_decode(value: &str) -> Result<String, Refusal> {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        match bytes[at] {
            b'+' => out.push(b' '),
            b'%' => {
                let hex = value
                    .get(at + 1..at + 3)
                    .filter(|h| h.bytes().all(|b| b.is_ascii_hexdigit()));
                let byte = hex.and_then(|h| u8::from_str_radix(h, 16).ok());
                out.push(byte.ok_or_else(|| Refusal::new("Query parameter has a broken percent escape"))?);
                at += 2;
            }
            other => out.push(other),
        }
        at += 1;
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

/// Which message a redirect-binding query carries; the signed content starts with its parameter name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageType {
    Request,
    Response,
}

impl MessageType {
    fn parameter(self) -> &'static str {
        match self {
            MessageType::Request => "SAMLRequest",
            MessageType::Response => "SAMLResponse",
        }
    }
}

/// The `name=value` pairs of a query string verbatim, with no URL-decoding: the signature covers these very
/// octets. A repeated name is refused: it is a smuggling trick against parsers that pick different ones. So
/// is a name that is not written plainly (`%53AMLRequest`, `SAML+Request`): a decoding parser would read it
/// as a second parameter of a name the signature check does not see. Stricter than Java, on purpose.
fn raw_pairs(raw_query: &str) -> Result<Vec<(&str, &str)>, Refusal> {
    let mut pairs: Vec<(&str, &str)> = Vec::new();
    // Java's String.split drops trailing empty strings.
    for pair in raw_query.trim_end_matches('&').split('&') {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        if name.contains(['%', '+']) {
            return refuse(format!("Query parameter name is not in its plain form: {name}"));
        }
        if pairs.iter().any(|(seen, _)| *seen == name) {
            return refuse(format!("Duplicate query parameter: {name}"));
        }
        pairs.push((name, value));
    }
    Ok(pairs)
}

fn raw_value<'a>(pairs: &[(&'a str, &'a str)], name: &str) -> Option<&'a str> {
    pairs.iter().find(|(n, _)| *n == name).map(|(_, value)| *value)
}

/// The message and the RelayState of a redirect-binding request, decoded from the pairs its signature
/// covers. Whatever else decoded the query is not consulted, so the message consumed is the message verified.
fn redirect_parameters(
    kind: MessageType,
    raw_query: Option<&str>,
) -> Result<(Option<String>, Option<String>), Refusal> {
    let pairs = raw_pairs(raw_query.unwrap_or(""))?;
    let decoded = |name: &str| raw_value(&pairs, name).map(url_decode).transpose();
    Ok((decoded(kind.parameter())?, decoded("RelayState")?))
}

/// Whether the query carries a Signature parameter at all, valid or not.
fn has_redirect_signature(raw_query: Option<&str>) -> bool {
    raw_query
        .and_then(|q| raw_pairs(q).ok())
        .is_some_and(|pairs| raw_value(&pairs, "Signature").is_some())
}

/// Verifies an HTTP-Redirect query signature (SAML bindings 3.4.4.1) against the pinned certificates.
/// `Ok(false)`: no Signature or SigAlg, or nothing verifies. Malformed input is refused.
///
/// What an inbound signature may use excludes SHA-1: a peer choosing it for a message we are about to trust
/// is a downgrade.
fn redirect_signature_verifies(kind: MessageType, raw_query: &str, anchors: &[Certificate]) -> Result<bool, Refusal> {
    let pairs = raw_pairs(raw_query)?;
    let (Some(signature), Some(sig_alg)) = (raw_value(&pairs, "Signature"), raw_value(&pairs, "SigAlg")) else {
        return Ok(false);
    };
    let mut content = format!(
        "{}={}",
        kind.parameter(),
        raw_value(&pairs, kind.parameter()).unwrap_or("null")
    );
    if let Some(relay_state) = raw_value(&pairs, "RelayState") {
        content.push_str(&format!("&RelayState={relay_state}"));
    }
    content.push_str(&format!("&SigAlg={sig_alg}"));
    let Ok(signature) = STANDARD_NO_PAD.decode(url_decode(signature)?.trim_end_matches('=')) else {
        return refuse("Signature parameter is not valid base64");
    };
    let uri = url_decode(sig_alg)?;
    let algorithm = match SigAlg::from_uri(&uri) {
        Some(algorithm) if algorithm != SigAlg::RsaSha1 => algorithm,
        _ => return refuse(format!("Unsupported SigAlg: {uri}")),
    };
    Ok(anchors
        .iter()
        .any(|anchor| verifies(algorithm, anchor, content.as_bytes(), &signature)))
}

/// The query of an outbound redirect-binding message; signed when `key` is given. `encoded` is already
/// DEFLATE+base64. SigAlg follows the certificate's own algorithm; ECDSA signatures are DER, which is what
/// JCA emits and OpenSAML expects.
fn redirect_query(
    kind: MessageType,
    encoded: &str,
    relay_state: Option<&str>,
    key: Option<&SigningKey>,
) -> Result<String> {
    let mut query = format!("{}={}", kind.parameter(), url_encode(encoded));
    if let Some(relay_state) = relay_state {
        query.push_str(&format!("&RelayState={}", url_encode(relay_state)));
    }
    let Some(key) = key else {
        return Ok(query);
    };
    query.push_str(&format!("&SigAlg={}", url_encode(key.algorithm.uri())));
    let signature = key
        .sign(EcdsaFormat::Der, query.as_bytes())
        .context("Failed to sign a redirect-binding query")?;
    query.push_str(&format!("&Signature={}", url_encode(&STANDARD.encode(signature))));
    Ok(query)
}

/// The SP endpoint may already carry a query string of its own.
fn append_query(endpoint: &str, query: &str) -> String {
    let separator = if endpoint.contains('?') { '&' } else { '?' };
    format!("{endpoint}{separator}{query}")
}

// =========================================================================================================
// 8. AuthnRequest
// =========================================================================================================

rules! {
    /// The root of an inbound protocol message: the expected element, SAML 2.0.
    fn message_root(root: &Element, kind: &str) -> Result<(), Refusal> {
        is_the_expected_element: root.is(SAMLP_NS, kind)
            => Refusal::new(format!("Expected samlp:{kind} root, got {{{}}}{}",
                if root.ns.is_empty() { "null" } else { &root.ns }, root.local)),
        version_2_0:             root.attr("Version") == Some("2.0")
            => Refusal::new(format!("Unsupported SAML version: {}", root.attr("Version").unwrap_or(""))),
    }
}

/// Parses an inbound message with the strict reader (no DOCTYPE, no entities) and checks its root.
fn parse_message(xml: &str, kind: &str) -> Result<Element, Refusal> {
    let root = xml::parse(xml).map_err(|e| Refusal::new(format!("{kind} is not well-formed XML: {e}")))?;
    message_root(&root, kind)?;
    Ok(root)
}

fn required_attr(root: &Element, kind: &str, name: &str) -> Result<String, Refusal> {
    non_blank(root.attr(name))
        .map(str::to_string)
        .ok_or_else(|| Refusal::new(format!("{kind} is missing required attribute {name}")))
}

fn optional_attr(element: &Element, name: &str) -> Option<String> {
    non_blank(element.attr(name)).map(str::to_string)
}

fn issue_instant(root: &Element, kind: &str) -> Result<Ts, Refusal> {
    let value = required_attr(root, kind, "IssueInstant")?;
    Ts::parse(&value).map_err(|_| Refusal::new(format!("IssueInstant is not an ISO instant: {value}")))
}

/// The trimmed text of the first such element anywhere below the root, when it has any.
fn first_text(root: &Element, ns: &str, local: &str) -> Option<String> {
    let text = root.descendants(ns, local).first()?.text();
    non_blank(Some(text.trim())).map(str::to_string)
}

/// A structurally valid `samlp:AuthnRequest`; nothing in it is trusted yet.
#[derive(Debug, Clone, PartialEq)]
pub struct AuthnRequest {
    pub id: String,
    pub issue_instant: Ts,
    pub issuer: String,
    pub destination: Option<String>,
    pub acs_url: Option<String>,
    pub acs_index: Option<i32>,
    pub force_authn: bool,
    pub is_passive: bool,
    pub requested: RequestedAuthnContext,
    root: Element,
}

pub fn parse_authn_request(xml: &str) -> Result<AuthnRequest, Refusal> {
    const KIND: &str = "AuthnRequest";
    let root = parse_message(xml, KIND)?;
    let acs_index = optional_attr(&root, "AssertionConsumerServiceIndex")
        .map(|value| {
            value
                .parse::<i32>()
                .map_err(|_| Refusal::new(format!("AssertionConsumerServiceIndex is not an integer: {value}")))
        })
        .transpose()?;
    // Only the direct child counts: a nested one belongs to something else, such as an extension.
    let requested = match root.children_named(SAMLP_NS, "RequestedAuthnContext").next() {
        Some(element) => requested_authn_context(element)?,
        None => RequestedAuthnContext::none(),
    };
    Ok(AuthnRequest {
        id: required_attr(&root, KIND, "ID")?,
        issue_instant: issue_instant(&root, KIND)?,
        issuer: first_text(&root, SAML_NS, "Issuer").ok_or_else(|| Refusal::new("AuthnRequest has no saml:Issuer"))?,
        destination: optional_attr(&root, "Destination"),
        acs_url: optional_attr(&root, "AssertionConsumerServiceURL"),
        acs_index,
        force_authn: root.attr("ForceAuthn") == Some("true"),
        is_passive: root.attr("IsPassive") == Some("true"),
        requested,
        root,
    })
}

/// Real SPs name one to three; the bound only stops a request from making us walk an arbitrary list.
const MAX_REQUESTED_REFS: usize = 16;
/// Names no method, so asking for it asks for nothing; Shibboleth ignores it the same way.
const UNSPECIFIED_CLASS: &str = "urn:oasis:names:tc:SAML:2.0:ac:classes:unspecified";

/// Blank references and `unspecified` are skipped.
fn refs_of(requested: &Element, local: &str) -> Vec<String> {
    requested
        .children_named(SAML_NS, local)
        .map(|r| r.text().trim().to_string())
        .filter(|r| !r.is_empty() && r != UNSPECIFIED_CLASS)
        .collect()
}

fn java_list(items: &[String]) -> String {
    format!("[{}]", items.join(", "))
}

rules! {
    fn requested_refs(comparison: Option<Comparison>, raw: Option<&str>, classes: &[String], declarations: &[String]) -> Result<(), Refusal> {
        comparison_is_known: comparison.is_some()
            => Refusal::new(format!(
                "RequestedAuthnContext Comparison is not exact, minimum, maximum or better: {}", raw.unwrap_or(""))),
        at_most_16_refs:     classes.len() <= MAX_REQUESTED_REFS && declarations.len() <= MAX_REQUESTED_REFS
            => Refusal::new(format!("RequestedAuthnContext names more than {MAX_REQUESTED_REFS} references")),
        one_kind_of_ref:     classes.is_empty() || declarations.is_empty()
            => Refusal::new(format!(
                "RequestedAuthnContext names both class and declaration references: {} and {}",
                java_list(classes), java_list(declarations))),
    }
}

/// One that names nothing asks for nothing, as Keycloak sends it when its constraint fields are left empty.
/// Declarations are kept: we assert none, so they can only go unmet.
fn requested_authn_context(element: &Element) -> Result<RequestedAuthnContext, Refusal> {
    let raw = optional_attr(element, "Comparison");
    let comparison = match raw.as_deref() {
        None => Some(Comparison::Exact),
        Some(value) => Comparison::parse(value),
    };
    let classes = refs_of(element, "AuthnContextClassRef");
    let declarations = refs_of(element, "AuthnContextDeclRef");
    requested_refs(comparison, raw.as_deref(), &classes, &declarations)?;
    let are_classes = declarations.is_empty();
    Ok(RequestedAuthnContext {
        comparison: comparison.unwrap_or(Comparison::Exact),
        are_classes,
        refs: if are_classes { classes } else { declarations },
    })
}

/// The SAML messages an application can require signed, with the setting that requires it.
#[derive(Debug, Clone, Copy)]
enum SignedMessage {
    AuthnRequest,
    LogoutRequest,
    LogoutResponse,
}

/// Says why a message that had to be signed was refused and what the admin can change: the SP not signing,
/// the application holding no certificate for it, or a signature that matches none of those it holds.
fn unverified_reason(message: SignedMessage, issuer: &str, is_signed: bool, anchors: usize) -> String {
    const CERTIFICATE_HOME: &str = "Service Provider tab, \"SP trust certificates\"";
    let (element, setting) = match message {
        SignedMessage::AuthnRequest => (
            "AuthnRequest",
            "Service Provider tab, \"Require signed AuthnRequest from the SP\"",
        ),
        SignedMessage::LogoutRequest => ("LogoutRequest", "Sign-out tab, \"Require signed LogoutRequest\""),
        SignedMessage::LogoutResponse => ("LogoutResponse", "Sign-out tab, \"Require signed LogoutResponse\""),
    };
    let from = format!("{element} from {issuer}");
    if !is_signed {
        return format!(
            "{from} is unsigned, but the application requires signed {element}s. Fix: turn off {setting}, or configure the SP to sign its {element}s."
        );
    }
    if anchors == 0 {
        return format!(
            "{from} is signed, but the application has no valid SP signing certificate to check it against. Fix: import the SP metadata or add its signing certificate under {CERTIFICATE_HOME}."
        );
    }
    format!(
        "{from} is signed with a key that matches none of the {anchors} SP signing certificate(s) the application holds. Fix: the SP has probably changed its key; re-import its metadata or add the new certificate under {CERTIFICATE_HOME}."
    )
}

/// Everything the AuthnRequest checks need besides the parsed request.
struct Validation<'a> {
    config: &'a SamlConfig,
    anchors: &'a [Certificate],
    /// This application's SSO URL at the org's canonical address.
    expected_destination: &'a str,
    /// The query string exactly as received, for HTTP-Redirect only.
    raw_query: Option<&'a str>,
    now: Ts,
}

fn is_within_skew(instant: Ts, now: Ts) -> bool {
    instant >= now.minus(MAX_SKEW) && instant <= now.plus(MAX_SKEW)
}

/// Either a valid HTTP-Redirect query-string signature or a valid embedded XML-DSig signature is accepted,
/// regardless of transport: across the login redirect a POST-bound request comes back re-encoded as a
/// redirect-binding GET with its embedded signature intact. Both are pinned-certificate verifications that
/// need the SP's private key, so accepting either does not weaken what an attacker could forge.
fn is_signed_by_sp(root: &Element, raw_query: Option<&str>, anchors: &[Certificate]) -> Result<bool, Refusal> {
    if let Some(query) = raw_query
        && redirect_signature_verifies(MessageType::Request, query, anchors)?
    {
        return Ok(true);
    }
    Ok(has_root_signature(root) && verify_root_signature(root, anchors)?)
}

rules! {
    /// Java AuthnRequestValidator.validate, in its order. RelayState is opaque and echoed back verbatim, so
    /// its length is not validated: real SPs (Okta, ~82 bytes) exceed the 80-byte limit of the specification.
    fn authn_request(r: &AuthnRequest, v: &Validation<'_>) -> Result<(), Refusal> {
        issuer_is_the_sp: r.issuer == v.config.entity_id
            => Refusal::new(format!(
                "AuthnRequest issuer {0} does not match the configured SP entity ID {1}. Fix: if this SP is the right one, set Entity ID on the Service Provider tab to {0}.",
                r.issuer, v.config.entity_id)),
        // Destination is covered by the signature, so it binds the request to this endpoint only when
        // signing is required; an unsigned request has no integrity to bind anyway.
        destination_present_when_signature_required: r.destination.is_some() || !v.config.require_signed_authn_request
            => Refusal::new(format!(
                "AuthnRequest has no Destination, which signed requests must carry (expected {}). Fix: configure the SP to send Destination, or turn off \"Require signed AuthnRequest from the SP\" on the Service Provider tab.",
                v.expected_destination)),
        destination_is_this_sso_url: r.destination.as_deref().is_none_or(|d| d == v.expected_destination)
            => Refusal::new(format!(
                "AuthnRequest was sent to {0} but this application's SSO URL is {1}. Fix: set the IdP single sign-on URL in the SP to {1} (Identity Provider tab, \"IdP metadata\").",
                r.destination.as_deref().unwrap_or(""), v.expected_destination)),
        issued_within_five_minutes: is_within_skew(r.issue_instant, v.now)
            => Refusal::new(format!(
                "AuthnRequest IssueInstant {} is more than 5 minutes away from our time {}. Fix: check the SP server's clock; a request opened long ago also expires, so the user can retry from the SP.",
                r.issue_instant.to_java_string(), v.now.to_java_string())),
        signed_by_a_pinned_sp_certificate: !v.config.require_signed_authn_request || is_signed_by_sp(&r.root, v.raw_query, v.anchors)?
            => Refusal::new(unverified_reason(
                SignedMessage::AuthnRequest, &r.issuer,
                has_redirect_signature(v.raw_query) || has_root_signature(&r.root), v.anchors.len())),
        names_one_acs_at_most: r.acs_url.is_none() || r.acs_index.is_none()
            => Refusal::new("AuthnRequest carries both AssertionConsumerServiceURL and Index"),
    }
}

/// Where the Response goes: only an endpoint registered for the application, matched character for
/// character, and only over HTTP-POST. The request's own URL is never used as given.
fn resolve_acs<'a>(r: &AuthnRequest, endpoints: &'a [AcsEndpoint]) -> Result<&'a AcsEndpoint, Refusal> {
    let mut post = endpoints.iter().filter(|e| e.binding == AcsBinding::Post);
    let registered = || {
        let locations: Vec<&str> = endpoints
            .iter()
            .filter(|e| e.binding == AcsBinding::Post)
            .map(|e| e.location.as_str())
            .collect();
        if locations.is_empty() {
            "none".to_string()
        } else {
            locations.join(", ")
        }
    };
    match (&r.acs_url, r.acs_index) {
        (Some(url), _) => post.find(|e| e.location == *url).ok_or_else(|| Refusal::new(format!(
            "Unregistered ACS URL: {url} (HTTP_POST endpoints registered: {}). Fix: add {url} with binding HTTP_POST under \"ACS URLs\" on the Service Provider tab. It must match character for character, query string included.",
            registered()))),
        (None, Some(index)) => post.find(|e| e.acs_index == index).ok_or_else(|| Refusal::new(format!(
            "Unknown ACS index: {index} (HTTP_POST endpoints registered: {}). Fix: add an HTTP_POST ACS URL with index {index} on the Service Provider tab, or re-import the SP metadata.",
            registered()))),
        (None, None) => post.find(|e| e.is_default).ok_or_else(|| Refusal::new(
            "AuthnRequest names no ACS URL and the application has no default HTTP_POST ACS URL. Fix: add an HTTP_POST ACS URL on the Service Provider tab and mark it default.")),
    }
}

// =========================================================================================================
// 9. Requested authentication context classes
// =========================================================================================================
//
// What a RequestedAuthnContext asks of a sign-in, and the AuthnContextClassRef that answers it (Java
// RequestedClasses). The specification says classes cannot be ranked, so only two tiers are: a password,
// which every session has, below a second factor. A class outside both is one we never assert.

/// SAML core 3.3.2.2.1; `exact` when the attribute is absent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Comparison {
    Exact,
    Minimum,
    Maximum,
    Better,
}

impl Comparison {
    fn parse(value: &str) -> Option<Comparison> {
        match value.to_uppercase().as_str() {
            "EXACT" => Some(Comparison::Exact),
            "MINIMUM" => Some(Comparison::Minimum),
            "MAXIMUM" => Some(Comparison::Maximum),
            "BETTER" => Some(Comparison::Better),
            _ => None,
        }
    }
}

/// Class or declaration references in the SP's order of preference, and how ours must compare to them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestedAuthnContext {
    pub comparison: Comparison,
    /// The schema lets a request name classes or declarations, never both.
    pub are_classes: bool,
    pub refs: Vec<String>,
}

/// The SAML 2.0 classes, plus the names SAML 1.1, AD FS and REFEDS give the same sign-in.
const PASSWORD_TIER: &[&str] = &[
    PASSWORD_CLASS,
    "urn:oasis:names:tc:SAML:2.0:ac:classes:Password",
    "urn:oasis:names:tc:SAML:1.0:am:password",
    "http://schemas.microsoft.com/ws/2008/06/identity/authenticationmethod/password",
    "https://refeds.org/profile/sfa",
];
const SECOND_FACTOR_TIER: &[&str] = &[
    "https://refeds.org/profile/mfa",
    "http://schemas.microsoft.com/claims/multipleauthn",
];

impl RequestedAuthnContext {
    pub fn none() -> RequestedAuthnContext {
        RequestedAuthnContext {
            comparison: Comparison::Exact,
            are_classes: true,
            refs: Vec::new(),
        }
    }

    /// A declaration names no class, even one spelled like a class URI, so it never matches one.
    fn class_refs(&self) -> &[String] {
        if self.are_classes { &self.refs } else { &[] }
    }

    fn in_tier(&self, tier: &[&str]) -> Vec<&str> {
        self.class_refs()
            .iter()
            .map(String::as_str)
            .filter(|r| tier.contains(r))
            .collect()
    }

    /// Why no sign-in can meet the request, whoever signs in; None when one can.
    fn unmet_reason(&self) -> Option<String> {
        if self.refs.is_empty() {
            return None;
        }
        let password = self.in_tier(PASSWORD_TIER);
        if password.is_empty() && self.in_tier(SECOND_FACTOR_TIER).is_empty() {
            return Some(format!(
                "none of the requested authentication contexts is one this IdP asserts: {}",
                java_list(&self.refs)
            ));
        }
        if self.comparison == Comparison::Better && password.is_empty() {
            return Some(format!(
                "nothing this IdP asserts is stronger than {}",
                java_list(&self.refs)
            ));
        }
        None
    }

    /// Whether only a session with a second factor meets the request. Assumes `unmet_reason` found none.
    fn demands_second_factor(&self) -> bool {
        if self.refs.is_empty() {
            return false;
        }
        match self.comparison {
            Comparison::Exact | Comparison::Minimum => self.in_tier(PASSWORD_TIER).is_empty(),
            Comparison::Better => true,
            Comparison::Maximum => false,
        }
    }

    /// The class to assert for a session with or without a second factor. With no request it is the
    /// application's class after a second factor and the password class before one. `exact`, `minimum` and
    /// `maximum` answer with the strongest class they name that the session meets, since many SPs refuse
    /// any other. `better` names only password classes, so a second factor gets the application's class.
    fn class_for(&self, application_class: MfaContextClass, is_multi_factor: bool) -> String {
        let natural = if is_multi_factor {
            application_class.uri()
        } else {
            PASSWORD_CLASS
        };
        if self.refs.is_empty() {
            return natural.to_string();
        }
        let password = self.in_tier(PASSWORD_TIER);
        let second_factor = if is_multi_factor {
            self.in_tier(SECOND_FACTOR_TIER)
        } else {
            Vec::new()
        };
        let chosen = match self.comparison {
            Comparison::Exact => self
                .class_refs()
                .iter()
                .map(String::as_str)
                .find(|r| password.contains(r) || second_factor.contains(r)),
            Comparison::Minimum | Comparison::Maximum => second_factor.first().or(password.first()).copied(),
            // "Password only" names no second factor, which is not stronger than the password the SP named.
            Comparison::Better
                if is_multi_factor && application_class == MfaContextClass::PasswordProtectedTransport =>
            {
                Some(MfaContextClass::RefedsMfa.uri())
            }
            Comparison::Better => None,
        };
        chosen.unwrap_or(natural).to_string()
    }
}

// =========================================================================================================
// 10. SSO
// =========================================================================================================

/// One inbound SSO attempt as the HTTP layer received it. `raw_query` is the query string exactly as it was
/// sent (HTTP-Redirect only); `chosen` is the account chooser's answer in `_as`, already verified for this org
/// and browser session by `delegation::chosen` (the HTTP layer holds the marker key).
#[derive(Debug, Clone)]
pub struct SsoRequest {
    pub app_slug: String,
    pub binding: Binding,
    pub saml_request: Option<String>,
    pub relay_state: Option<String>,
    pub raw_query: Option<String>,
    pub source_ip: Option<String>,
    pub chosen: Option<Chosen>,
}

impl SsoRequest {
    /// This request with what HTTP-Redirect carries read from the raw query alone; HTTP-POST is left as is.
    fn bound_to_query(&self) -> Result<SsoRequest, Refusal> {
        if self.binding == Binding::Post {
            return Ok(self.clone());
        }
        let (saml_request, relay_state) = redirect_parameters(MessageType::Request, self.raw_query.as_deref())?;
        Ok(SsoRequest {
            saml_request,
            relay_state,
            ..self.clone()
        })
    }
}

/// One IdP-initiated sign-in (the launch button on the home page).
#[derive(Debug, Clone)]
pub struct LaunchRequest {
    pub app_slug: String,
    pub source_ip: Option<String>,
    pub chosen: Option<Chosen>,
}

/// What the HTTP layer should do next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SsoOutcome {
    /// Render the auto-submitting form that posts the Response to the ACS URL.
    Deliver {
        acs_url: String,
        saml_response: String,
        relay_state: Option<String>,
    },
    /// Send the user to /login with this (already component-encoded) next value. `reauthenticate`: the SP
    /// asked for ForceAuthn, so the current session is dropped and credentials are entered again.
    LoginRequired { encoded_next: String, reauthenticate: bool },
    /// Send the signed-in user to set up a second factor first.
    EnrolmentRequired { encoded_next: String },
    /// The application asked for a second factor the session has not proved: someone with a factor signs in
    /// again, someone without one sets one up.
    SecondFactorRequired { app_slug: String, encoded_next: String },
    /// Send the user to the account chooser (already encoded).
    ChooseAccount { chooser_path: String },
    /// Render the access-denied page.
    Denied { message: String },
}

/// The second-level status code of a Response that carries no assertion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Failure {
    NoPassive,
    RequestDenied,
    AuthnFailed,
    NoAuthnContext,
}

impl Failure {
    fn status(self) -> &'static str {
        match self {
            Failure::NoPassive => "urn:oasis:names:tc:SAML:2.0:status:NoPassive",
            Failure::RequestDenied => "urn:oasis:names:tc:SAML:2.0:status:RequestDenied",
            Failure::AuthnFailed => "urn:oasis:names:tc:SAML:2.0:status:AuthnFailed",
            Failure::NoAuthnContext => "urn:oasis:names:tc:SAML:2.0:status:NoAuthnContext",
        }
    }
}

/// The application an SSO or SLO message is for.
struct Target {
    app: App,
    config: SamlConfig,
    acs: Vec<AcsEndpoint>,
}

fn load_target(db: &Connection, app_slug: &str) -> Result<Target> {
    let Some(app) = applications::find_by_slug(db, app_slug)? else {
        return Err(Refusal::new(format!("Unknown application: slug={app_slug}")).into());
    };
    let Some(config) = find_config(db, app.id)? else {
        return Err(Refusal::new(format!("No SAML config for application: slug={app_slug}")).into());
    };
    Ok(Target {
        acs: acs_endpoints(db, config.id)?,
        app,
        config,
    })
}

// ---- gates ----------------------------------------------------------------------------------------------

/// Everything the gate chains look at, read before any of them runs.
struct Gates {
    app_active: bool,
    allow_idp_initiated: bool,
    context_unmet: Option<String>,
    signed_in: bool,
    passive: bool,
    /// ForceAuthn, and the session is older than the request.
    reauth_required: bool,
    /// The application or the request wants a second factor the session has not proved.
    lacks_second_factor: bool,
    /// Whether the org's two-step policy sends this session to set up a factor; None while nobody asked
    /// `mfa::enrolment_blocks` (it is asked only when the gates before it hold, as in Java).
    enrolment_blocks: Option<bool>,
    delegation: Delegation,
    has_access: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Gate {
    Disabled,
    NotIdpInitiated,
    NoAuthnContext,
    NoPassive,
    Login {
        reauthenticate: bool,
    },
    SecondFactor,
    /// The policy has to be asked first; the request is then planned again with its answer.
    AskEnrolment,
    Enrolment,
    ChooseAccount,
    NoAccess,
    Issue,
}

impl Gates {
    /// A passive request cannot show a page, so the SP hears NoPassive instead.
    fn page_or_no_passive(&self, page: Gate) -> Gate {
        if self.passive { Gate::NoPassive } else { page }
    }

    fn enrolment_gate(&self) -> Gate {
        match self.enrolment_blocks {
            None => Gate::AskEnrolment,
            Some(_) => self.page_or_no_passive(Gate::Enrolment),
        }
    }
}

rules! {
    /// SP-initiated SSO, after the AuthnRequest itself is valid (Java SsoService.answer and signedIn).
    /// The application's second factor comes before the org's enrolment policy: its demand cannot be
    /// skipped, so the policy's page with "Skip for now" would only lead back to it.
    fn sso_gate(g: &Gates) -> Gate {
        application_is_active:      g.app_active                    => return Gate::Disabled,
        requested_context_is_met:   g.context_unmet.is_none()       => return Gate::NoAuthnContext,
        passive_request_has_session: g.signed_in || !g.passive      => return Gate::NoPassive,
        signed_in:                  g.signed_in                     => return Gate::Login { reauthenticate: false },
        fresh_when_force_authn:     !g.reauth_required              => return Gate::Login { reauthenticate: true },
        second_factor_is_proved:    !g.lacks_second_factor          => return g.page_or_no_passive(Gate::SecondFactor),
        factor_is_enrolled:         g.enrolment_blocks == Some(false) => return g.enrolment_gate(),
        account_is_chosen:          g.delegation != Delegation::Choose => return Gate::ChooseAccount,
        has_group_access:           g.has_access || g.delegation.is_act() => return Gate::NoAccess,
        _ => Gate::Issue,
    }
}

rules! {
    /// IdP-initiated SSO (Java SsoService.launch): there is no AuthnRequest to validate or consume.
    fn launch_gate(g: &Gates) -> Gate {
        application_is_active:   g.app_active                    => return Gate::Disabled,
        idp_initiated_allowed:   g.allow_idp_initiated           => return Gate::NotIdpInitiated,
        second_factor_is_proved: !g.lacks_second_factor          => return Gate::SecondFactor,
        account_is_chosen:       g.delegation != Delegation::Choose => return Gate::ChooseAccount,
        has_group_access:        g.has_access || g.delegation.is_act() => return Gate::NoAccess,
        _ => Gate::Issue,
    }
}

/// What the gates need to know about one request. `requested` and `issued_at` are None for a launch.
struct GateInput<'a> {
    request: Option<&'a AuthnRequest>,
    session: Option<&'a Session>,
    chosen: Option<&'a Chosen>,
    enrolment_blocks: Option<bool>,
}

fn read_gates(db: &Connection, target: &Target, input: &GateInput<'_>, now: Ts) -> Result<Gates> {
    let none = RequestedAuthnContext::none();
    let requested = input.request.map_or(&none, |r| &r.requested);
    let passive = input.request.is_some_and(|r| r.is_passive);
    let force_authn = input.request.is_some_and(|r| r.force_authn);
    let user_id = input.session.map(|s| s.user.id);
    let has_access = match user_id {
        Some(user_id) => applications::user_has_access(db, target.app.id, user_id)?,
        None => false,
    };
    let is_multi_factor = match input.session {
        Some(session) => sessions::is_multi_factor(&sessions::methods_of(db, session.session_token_id)?),
        None => false,
    };
    // Someone the application refuses anyway is not asked for a second factor first: they hear about the
    // access instead.
    let may_enter = match user_id {
        Some(user_id) => has_access || has_usable_delegation(db, user_id, target.app.id, now)?,
        None => false,
    };
    let wants_second_factor = target.app.require_two_step || requested.demands_second_factor();
    // ForceAuthn is honoured unless the session was itself established after this request was issued (the
    // user just logged in for it), which stops an infinite re-login bounce. Never for passive requests.
    let is_older_than_request = |s: &Session| {
        input
            .request
            .is_some_and(|r| s.authenticated_at.is_before(r.issue_instant))
    };
    // Passive requests never reach the chooser and never act as anyone else; a marker on one is ignored.
    let delegation = match (user_id, passive) {
        (Some(user_id), false) => delegation_decision(db, (user_id, target.app.id), input.chosen, (has_access, now))?,
        _ => Delegation::Own,
    };
    Ok(Gates {
        app_active: target.app.is_active(),
        allow_idp_initiated: target.config.allow_idp_initiated,
        context_unmet: requested.unmet_reason(),
        signed_in: input.session.is_some(),
        passive,
        reauth_required: force_authn && !passive && input.session.is_none_or(is_older_than_request),
        lacks_second_factor: wants_second_factor && !is_multi_factor && may_enter,
        enrolment_blocks: input.enrolment_blocks,
        delegation,
        has_access,
    })
}

// ---- subject --------------------------------------------------------------------------------------------

/// NameID value plus mapped SAML attributes in mapping order; empty values are skipped.
struct Subject {
    nameid: String,
    attributes: Vec<(String, String)>,
}

/// Maps nameid_source and the attribute mappings onto one user's values (Java SsoSubjectResolver). The
/// values are `domain::attributes`': the same answer for SAML and OIDC, and `email` only when verified.
fn resolve_subject(
    values: &attributes::AttributeValues,
    nameid_source: &str,
    mappings: &[AttributeMapping],
) -> Result<Subject, Refusal> {
    let Some(nameid) = values.value_for(nameid_source).filter(|v| !v.trim().is_empty()) else {
        return Err(Refusal {
            detail: format!(
                "nameid_source '{nameid_source}' resolves to no value for user {}",
                values.login
            ),
            user_message: format!(
                "Your account is missing the '{nameid_source}' value this application requires for sign-in. Complete your profile or contact your administrator."
            ),
        });
    };
    let mut attributes: Vec<(String, String)> = Vec::new();
    for mapping in mappings {
        let Some(value) = values
            .value_for(&mapping.source_attribute)
            .filter(|v| !v.trim().is_empty())
        else {
            continue;
        };
        match attributes
            .iter_mut()
            .find(|(name, _)| *name == mapping.saml_attribute_name)
        {
            Some(existing) => existing.1 = value,
            None => attributes.push((mapping.saml_attribute_name.clone(), value)),
        }
    }
    Ok(Subject { nameid, attributes })
}

fn read_subject(db: &Connection, config: &SamlConfig, user: &User) -> Result<Result<Subject, Refusal>> {
    let values = attributes::values_for(db, user)?;
    Ok(resolve_subject(
        &values,
        &config.nameid_source,
        &attribute_mappings(db, config.id)?,
    ))
}

/// The subject's attributes, plus a `role` attribute carrying every "SAML role" mapped to an access group
/// the user belongs to: one AttributeValue per role, as SPs like OVHcloud match each against their own.
fn with_roles(subject: &Subject, roles: Vec<String>) -> Vec<(String, Vec<String>)> {
    let mut attributes: Vec<(String, Vec<String>)> = subject
        .attributes
        .iter()
        .map(|(name, value)| (name.clone(), vec![value.clone()]))
        .collect();
    if roles.is_empty() {
        return attributes;
    }
    match attributes.iter_mut().find(|(name, _)| name == "role") {
        Some(existing) => existing.1 = roles,
        None => attributes.push(("role".to_string(), roles)),
    }
    attributes
}

/// The `SessionIndex` an SP echoes back in a LogoutRequest to scope the logout. It is stable for the life of
/// one IdP session, so every assertion issued from a single sign-in shares it.
pub fn session_index(session_token_id: i64) -> String {
    format!(
        "_{}",
        crypto::hex(&crypto::token_hash(&format!("saml-session:{session_token_id}")))
    )
}

/// A message id: `xs:ID` may not start with a digit, hence the leading underscore.
fn random_id() -> String {
    format!("_{}", crypto::hex(&crypto::random_bytes::<16>()))
}

// ---- replay guard ---------------------------------------------------------------------------------------

const CONSUMED_ID_TTL: Duration = Duration::from_secs(10 * 60);

/// Single-use guard for request IDs: a request may mint at most one Response. Backed by the org database
/// (a unique `dedupe_key`), so the guard survives a restart. Fails closed: if the insert fails, the error
/// propagates and no Response is issued. Returns whether the id was not consumed before.
fn consume_request_id(tx: &Transaction<'_>, key: &str, now: Ts) -> Result<bool> {
    exec(
        tx,
        "DELETE FROM consumed_saml_request_ids WHERE consumed_at < ?1",
        [now.minus(CONSUMED_ID_TTL)],
    )?;
    let inserted = exec(
        tx,
        "INSERT OR IGNORE INTO consumed_saml_request_ids (dedupe_key, consumed_at) VALUES (?1, ?2)",
        params![key, now],
    )?;
    Ok(inserted == 1)
}

// ---- XML-Enc --------------------------------------------------------------------------------------------

/// Symmetric data-encryption algorithm for `xenc:CipherData` (Java DataEncryptionAlgorithm). GCM prepends a
/// 12-byte IV and appends the 16-byte tag; CBC prepends a 16-byte IV.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataEncryption {
    Aes128Gcm,
    Aes192Gcm,
    Aes256Gcm,
    Aes128Cbc,
    Aes256Cbc,
}

impl DataEncryption {
    pub const ALL: &'static [DataEncryption] = &[
        DataEncryption::Aes128Gcm,
        DataEncryption::Aes192Gcm,
        DataEncryption::Aes256Gcm,
        DataEncryption::Aes128Cbc,
        DataEncryption::Aes256Cbc,
    ];

    /// (stored name, URI, label, key bytes).
    fn spec(self) -> (&'static str, &'static str, &'static str, usize) {
        match self {
            DataEncryption::Aes128Gcm => (
                "AES_128_GCM",
                "http://www.w3.org/2009/xmlenc11#aes128-gcm",
                "AES-128-GCM",
                16,
            ),
            DataEncryption::Aes192Gcm => (
                "AES_192_GCM",
                "http://www.w3.org/2009/xmlenc11#aes192-gcm",
                "AES-192-GCM",
                24,
            ),
            DataEncryption::Aes256Gcm => (
                "AES_256_GCM",
                "http://www.w3.org/2009/xmlenc11#aes256-gcm",
                "AES-256-GCM",
                32,
            ),
            DataEncryption::Aes128Cbc => (
                "AES_128_CBC",
                "http://www.w3.org/2001/04/xmlenc#aes128-cbc",
                "AES-128-CBC (legacy)",
                16,
            ),
            DataEncryption::Aes256Cbc => (
                "AES_256_CBC",
                "http://www.w3.org/2001/04/xmlenc#aes256-cbc",
                "AES-256-CBC (legacy)",
                32,
            ),
        }
    }

    pub fn name(self) -> &'static str {
        self.spec().0
    }

    pub fn label(self) -> &'static str {
        self.spec().2
    }

    /// Blank or unknown falls back to AES-256-GCM.
    pub fn from_stored(value: Option<&str>) -> DataEncryption {
        let found = DataEncryption::ALL.iter().copied().find(|a| Some(a.name()) == value);
        found.unwrap_or(DataEncryption::Aes256Gcm)
    }

    /// IV ‖ ciphertext (‖ tag) under a one-time key.
    fn seal(self, key: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        let failed = |_| anyhow!("{} encryption failed", self.label());
        let mut data = plaintext.to_vec();
        let gcm = match self {
            DataEncryption::Aes128Gcm => &aead::AES_128_GCM,
            DataEncryption::Aes192Gcm => &aead::AES_192_GCM,
            DataEncryption::Aes256Gcm => &aead::AES_256_GCM,
            DataEncryption::Aes128Cbc => return cbc_seal(&cipher::AES_128, key, data),
            DataEncryption::Aes256Cbc => return cbc_seal(&cipher::AES_256, key, data),
        };
        let iv = crypto::random_bytes::<12>();
        let sealing = aead::LessSafeKey::new(aead::UnboundKey::new(gcm, key).map_err(failed)?);
        sealing
            .seal_in_place_append_tag(aead::Nonce::assume_unique_for_key(iv), aead::Aad::empty(), &mut data)
            .map_err(failed)?;
        Ok([iv.as_slice(), &data].concat())
    }
}

fn cbc_seal(algorithm: &'static cipher::Algorithm, key: &[u8], mut data: Vec<u8>) -> Result<Vec<u8>> {
    let failed = |_| anyhow!("AES-CBC encryption failed");
    let key = cipher::UnboundCipherKey::new(algorithm, key).map_err(failed)?;
    let context = cipher::PaddedBlockEncryptingKey::cbc_pkcs7(key)
        .map_err(failed)?
        .encrypt(&mut data)
        .map_err(failed)?;
    let cipher::DecryptionContext::Iv128(iv) = context else {
        return Err(anyhow!("AES-CBC encryption returned no IV"));
    };
    Ok([iv.as_ref().as_slice(), &data].concat())
}

/// How the one-time data key is wrapped under the SP's RSA public key (Java KeyTransportAlgorithm). Only the
/// two RSA-OAEP variants: SHA-256 (digest and MGF1) and the older SHA-1 form for SPs that reject the newer
/// one. RSA PKCS#1 v1.5 is deliberately not offered: padding-oracle attacks break it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyTransport {
    RsaOaepSha256,
    RsaOaepMgf1p,
}

impl KeyTransport {
    pub const ALL: &'static [KeyTransport] = &[KeyTransport::RsaOaepSha256, KeyTransport::RsaOaepMgf1p];

    pub fn name(self) -> &'static str {
        match self {
            KeyTransport::RsaOaepSha256 => "RSA_OAEP_SHA256",
            KeyTransport::RsaOaepMgf1p => "RSA_OAEP_MGF1P",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            KeyTransport::RsaOaepSha256 => "RSA-OAEP, SHA-256 (recommended)",
            KeyTransport::RsaOaepMgf1p => "RSA-OAEP, SHA-1 (legacy — for SPs that reject SHA-256)",
        }
    }

    /// Blank or unknown falls back to RSA-OAEP with SHA-256.
    pub fn from_stored(value: Option<&str>) -> KeyTransport {
        let found = KeyTransport::ALL.iter().copied().find(|a| Some(a.name()) == value);
        found.unwrap_or(KeyTransport::RsaOaepSha256)
    }

    fn uri(self) -> &'static str {
        match self {
            KeyTransport::RsaOaepSha256 => "http://www.w3.org/2009/xmlenc11#rsa-oaep",
            KeyTransport::RsaOaepMgf1p => "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p",
        }
    }

    fn wrap(self, recipient: &Certificate, key: &[u8]) -> Result<Vec<u8>> {
        let failed = |_| anyhow!("RSA-OAEP key wrap failed");
        let algorithm = match self {
            KeyTransport::RsaOaepSha256 => &rsa::OAEP_SHA256_MGF1SHA256,
            KeyTransport::RsaOaepMgf1p => &rsa::OAEP_SHA1_MGF1SHA1,
        };
        let public = rsa::PublicEncryptingKey::from_der(&recipient.spki)
            .map_err(|e| anyhow!("SP encryption key is not usable: {e}"))?;
        let oaep = rsa::OaepPublicEncryptingKey::new(public).map_err(failed)?;
        let mut wrapped = vec![0; oaep.ciphertext_size()];
        let length = oaep.encrypt(algorithm, key, &mut wrapped, None).map_err(failed)?.len();
        wrapped.truncate(length);
        Ok(wrapped)
    }
}

/// What to encrypt, the SP certificate to encrypt to, and the chosen algorithms.
#[derive(Debug, Clone)]
struct Encryption {
    scope: Option<EncryptionScope>,
    recipient: Certificate,
    data: DataEncryption,
    key_transport: KeyTransport,
}

/// An application's assertion-encryption parameters; None when encryption is off.
fn resolve_encryption(db: &Connection, config: &SamlConfig, now: Ts) -> Result<Option<Encryption>> {
    if !config.encryption_enabled {
        return Ok(None);
    }
    let Some(recipient) = encryption_anchor(db, config.id, now)? else {
        return Err(Refusal::new(format!(
            "Assertion encryption is on for {} but no valid SP encryption certificate is configured. Fix: add the SP's encryption certificate under \"SP trust certificates\" on the Service Provider tab, or turn encryption off.",
            config.entity_id
        ))
        .into());
    };
    Ok(Some(Encryption {
        scope: config.encryption_scope,
        recipient,
        data: DataEncryption::from_stored(config.encryption_data_algorithm.as_deref()),
        key_transport: KeyTransport::from_stored(config.encryption_key_transport.as_deref()),
    }))
}

fn xenc(name: &str) -> Element {
    Element::new(&format!("xenc:{name}"), XENC_NS)
}

fn dsp(name: &str) -> Element {
    Element::new(&format!("ds:{name}"), DS_NS)
}

fn cipher_data(value: &[u8]) -> Element {
    xenc("CipherData").with_child(xenc("CipherValue").with_text(&STANDARD.encode(value)))
}

/// `xenc:EncryptedData` for one element per XML-Encryption 1.1: the element's serialization sealed with a
/// one-time AES key, that key wrapped under the SP's RSA key. No canonicalization is needed: the SP
/// decrypts to the exact bytes.
fn encrypt_element(target: &Element, enc: &Encryption) -> Result<Element> {
    if enc.recipient.key != KeyType::Rsa {
        return Err(Refusal::new(format!(
            "SP encryption certificate must be RSA for RSA-OAEP key transport, got {}",
            enc.recipient.key.java_name()
        ))
        .into());
    }
    let session_key = &crypto::random_bytes::<32>()[..enc.data.spec().3];
    let sealed = enc.data.seal(session_key, target.to_xml().as_bytes());
    let wrapped = enc.key_transport.wrap(&enc.recipient, session_key);
    let (sealed, wrapped) = match (sealed, wrapped) {
        (Ok(sealed), Ok(wrapped)) => (sealed, wrapped),
        (Err(e), _) | (_, Err(e)) => {
            return Err(Refusal::new(format!("Failed to encrypt SAML element: {e}")).into());
        }
    };
    let mut method = xenc("EncryptionMethod").with_attr("Algorithm", enc.key_transport.uri());
    if enc.key_transport == KeyTransport::RsaOaepSha256 {
        method = method
            .with_child(dsp("DigestMethod").with_attr("Algorithm", Digest::Sha256.uri()))
            .with_child(
                Element::new("xenc11:MGF", XENC11_NS)
                    .with_attr("Algorithm", "http://www.w3.org/2009/xmlenc11#mgf1sha256"),
            );
    }
    let certificate =
        dsp("X509Data").with_child(dsp("X509Certificate").with_text(&STANDARD.encode(&enc.recipient.der)));
    let encrypted_key = xenc("EncryptedKey")
        .with_child(method)
        .with_child(dsp("KeyInfo").with_child(certificate))
        .with_child(cipher_data(&wrapped));
    Ok(xenc("EncryptedData")
        .with_attr("Type", "http://www.w3.org/2001/04/xmlenc#Element")
        .with_child(xenc("EncryptionMethod").with_attr("Algorithm", enc.data.spec().1))
        .with_child(dsp("KeyInfo").with_child(encrypted_key))
        .with_child(cipher_data(&sealed)))
}

/// Replaces `saml:<local>` elements below `parent` by `saml:<wrapper>` holding their encryption; only the
/// first one when `limit` is 1. Returns how many were replaced.
fn encrypt_descendants(parent: &mut Element, names: (&str, &str), limit: usize, enc: &Encryption) -> Result<usize> {
    let mut replaced = 0;
    for node in &mut parent.children {
        let Node::Element(child) = node else {
            continue;
        };
        if replaced >= limit {
            break;
        }
        if child.is(SAML_NS, names.0) {
            *child = saml(names.1).with_child(encrypt_element(child, enc)?);
            replaced += 1;
        } else {
            replaced += encrypt_descendants(child, names, limit - replaced, enc)?;
        }
    }
    Ok(replaced)
}

// ---- Response and Assertion -----------------------------------------------------------------------------

const NOT_BEFORE_SKEW: Duration = Duration::from_secs(30);
const ASSERTION_VALIDITY: Duration = Duration::from_secs(5 * 60);

/// What every Response carries, with or without an assertion.
#[derive(Debug, Clone)]
struct Envelope {
    idp_entity_id: String,
    acs_url: String,
    /// None for IdP-initiated (unsolicited) responses, which answer no AuthnRequest.
    in_response_to: Option<String>,
    now: Ts,
    sign_scope: SignScope,
}

/// Inputs for one successful `samlp:Response`.
#[derive(Debug, Clone)]
struct ResponseSpec {
    envelope: Envelope,
    sp_entity_id: String,
    nameid_format: String,
    nameid_value: String,
    attributes: Vec<(String, Vec<String>)>,
    session_index: String,
    authn_context_class: String,
    /// When the user actually authenticated, which is not when this response is minted: an SP enforcing its
    /// own maximum authentication age must not be told an hours-old session is brand new.
    authn_instant: Ts,
    encryption: Option<Encryption>,
}

fn samlp(name: &str) -> Element {
    Element::new(&format!("samlp:{name}"), SAMLP_NS)
}

fn saml(name: &str) -> Element {
    Element::new(&format!("saml:{name}"), SAML_NS)
}

fn with_optional(element: Element, name: &str, value: Option<&str>) -> Element {
    match value {
        Some(value) => element.with_attr(name, value),
        None => element,
    }
}

fn status(code: &str, nested: Option<&str>) -> Element {
    let mut status_code = samlp("StatusCode").with_attr("Value", code);
    if let Some(nested) = nested {
        status_code = status_code.with_child(samlp("StatusCode").with_attr("Value", nested));
    }
    samlp("Status").with_child(status_code)
}

/// Millisecond precision at most (SAML Core 1.3.3): Java's SimpleDateFormat, used by SPs such as Zoho, reads
/// nine fraction digits as milliseconds and lands days in the future.
fn saml_instant(ts: Ts) -> String {
    ts.timestamp().strftime("%Y-%m-%dT%H:%M:%S%.3fZ").to_string()
}

fn response_envelope(e: &Envelope, status_codes: (&str, Option<&str>)) -> Element {
    let response = samlp("Response")
        .with_attr("ID", &random_id())
        .with_attr("Version", "2.0")
        .with_attr("IssueInstant", &saml_instant(e.now))
        .with_attr("Destination", &e.acs_url);
    with_optional(response, "InResponseTo", e.in_response_to.as_deref())
        .with_child(saml("Issuer").with_text(&e.idp_entity_id))
        .with_child(status(status_codes.0, status_codes.1))
}

const ATTRNAME_FORMAT_BASIC: &str = "urn:oasis:names:tc:SAML:2.0:attrname-format:basic";
const ATTRNAME_FORMAT_URI: &str = "urn:oasis:names:tc:SAML:2.0:attrname-format:uri";

/// One `saml:Attribute` with a `saml:AttributeValue` per value. A bare word ("email", "role") goes as "basic";
/// a name with a colon (`http://schemas.xmlsoap.org/...`, `urn:oid:...`) is a URI reference and goes as "uri"
/// (SAML Core 8.2.2), which strict service providers expect for such names.
fn attribute(name: &str, values: &[String]) -> Element {
    let format = if name.contains(':') {
        ATTRNAME_FORMAT_URI
    } else {
        ATTRNAME_FORMAT_BASIC
    };
    let mut attribute = saml("Attribute")
        .with_attr("Name", name)
        .with_attr("NameFormat", format);
    for value in values {
        let mut attribute_value = saml("AttributeValue").with_text(value);
        attribute_value.decls = vec![("xs".into(), XS_NS.into()), ("xsi".into(), XSI_NS.into())];
        attribute_value.attrs.push(Attr {
            prefix: "xsi".into(),
            local: "type".into(),
            ns: XSI_NS.into(),
            value: "xs:string".into(),
        });
        attribute.children.push(Node::Element(attribute_value));
    }
    attribute
}

fn assertion(spec: &ResponseSpec) -> Element {
    let e = &spec.envelope;
    let expires = saml_instant(e.now.plus(ASSERTION_VALIDITY));
    let confirmation_data = with_optional(
        saml("SubjectConfirmationData").with_attr("Recipient", &e.acs_url),
        "InResponseTo",
        e.in_response_to.as_deref(),
    )
    .with_attr("NotOnOrAfter", &expires);
    let subject = saml("Subject")
        .with_child(
            saml("NameID")
                .with_attr("Format", &spec.nameid_format)
                .with_text(&spec.nameid_value),
        )
        .with_child(
            saml("SubjectConfirmation")
                .with_attr("Method", "urn:oasis:names:tc:SAML:2.0:cm:bearer")
                .with_child(confirmation_data),
        );
    let conditions = saml("Conditions")
        .with_attr("NotBefore", &saml_instant(e.now.minus(NOT_BEFORE_SKEW)))
        .with_attr("NotOnOrAfter", &expires)
        .with_child(saml("AudienceRestriction").with_child(saml("Audience").with_text(&spec.sp_entity_id)));
    let authn_statement = saml("AuthnStatement")
        .with_attr("AuthnInstant", &saml_instant(spec.authn_instant))
        .with_attr("SessionIndex", &spec.session_index)
        .with_child(saml("AuthnContext").with_child(saml("AuthnContextClassRef").with_text(&spec.authn_context_class)));
    let mut assertion = saml("Assertion")
        .with_attr("ID", &random_id())
        .with_attr("Version", "2.0")
        .with_attr("IssueInstant", &saml_instant(e.now))
        .with_child(saml("Issuer").with_text(&e.idp_entity_id))
        .with_child(subject)
        .with_child(conditions)
        .with_child(authn_statement);
    if !spec.attributes.is_empty() {
        let statement = spec
            .attributes
            .iter()
            .fold(saml("AttributeStatement"), |s, (name, values)| {
                s.with_child(attribute(name, values))
            });
        assertion = assertion.with_child(statement);
    }
    assertion
}

/// Builds, encrypts and signs a success Response (Java SamlResponseBuilder.build).
///
/// NameID and attribute encryption stay inside the assertion, so they run BEFORE signing: the assertion
/// signature then covers the ciphertext. Whole-assertion encryption runs AFTER signing, so the signature
/// travels sealed inside the EncryptedAssertion. The Response signature, when the scope asks for one, is
/// made last and covers everything.
fn build_response(spec: &ResponseSpec, key: &SigningKey) -> Result<String> {
    let scope = spec.envelope.sign_scope;
    let mut assertion = assertion(spec);
    let encrypts_whole = spec
        .encryption
        .as_ref()
        .is_some_and(|e| e.scope == Some(EncryptionScope::Assertion));
    match &spec.encryption {
        Some(enc) if enc.scope == Some(EncryptionScope::NameId) => {
            encrypt_descendants(&mut assertion, ("NameID", "EncryptedID"), 1, enc)?;
        }
        Some(enc) if enc.scope == Some(EncryptionScope::Attributes) => {
            encrypt_descendants(&mut assertion, ("Attribute", "EncryptedAttribute"), usize::MAX, enc)?;
        }
        _ => {}
    }
    if matches!(scope, SignScope::Assertion | SignScope::Both) {
        sign_enveloped(&mut assertion, key)?;
    }
    let assertion = match &spec.encryption {
        Some(enc) if encrypts_whole => saml("EncryptedAssertion").with_child(encrypt_element(&assertion, enc)?),
        _ => assertion,
    };
    let mut response = response_envelope(&spec.envelope, (STATUS_SUCCESS, None)).with_child(assertion);
    if matches!(scope, SignScope::Response | SignScope::Both) {
        sign_enveloped(&mut response, key)?;
    }
    Ok(response.to_xml())
}

/// A Status-bearing Response without an assertion: the SP asked over SAML and is owed a SAML answer; an
/// HTML page leaves it waiting forever. Signed only when the scope signs the Response.
fn build_error_response(envelope: &Envelope, failure: Failure, key: &SigningKey) -> Result<String> {
    let mut response = response_envelope(envelope, (STATUS_RESPONDER, Some(failure.status())));
    if matches!(envelope.sign_scope, SignScope::Response | SignScope::Both) {
        sign_enveloped(&mut response, key)?;
    }
    Ok(response.to_xml())
}

// ---- the flow -------------------------------------------------------------------------------------------

/// What the read phase decided. Nothing has been written or signed yet.
struct SsoPlan {
    records: Vec<Record>,
    step: SsoStep,
}

impl SsoPlan {
    fn done(outcome: SsoOutcome) -> Result<Self> {
        Ok(Self {
            records: Vec::new(),
            step: SsoStep::Done(outcome),
        })
    }
}

enum Record {
    Event(AuthEvent),
    /// Collapsed with identical ones of the last ten minutes.
    Rejection(AuthEvent),
    /// A delegated sign-in that failed: filed under the owner, with the delegate as the acting user.
    Acting(AuthEvent, Box<Acting>),
}

enum SsoStep {
    /// Plan again once `mfa::enrolment_blocks` has answered.
    AskEnrolment,
    Done(SsoOutcome),
    Fail(Box<Unsigned<(Envelope, Failure)>>),
    Issue(Box<Issue>),
}

/// A message that still has to be signed, and where it goes.
struct Unsigned<T> {
    message: T,
    key: SigningKey,
    relay_state: Option<String>,
}

struct Issue {
    response: Unsigned<ResponseSpec>,
    /// The replay-guard key and the request id it stands for; None for IdP-initiated sign-in.
    consume: Option<(String, String)>,
    issued: AuthEvent,
    federated: Option<FederatedSession>,
    /// Set for a sign-in as the owner of a shared account.
    acting: Option<Acting>,
}

const MAX_NEXT_BYTES: usize = 6 * 1024;

/// Spring's `UriUtils.encodeQueryParam`, as `web::encode_query_param` (this core does not depend on web).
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

/// This request as a path to come back to, component-encoded for a `next` parameter. A signed redirect
/// keeps its query exactly, signature included; anything else is re-encoded as a redirect-binding GET.
fn encoded_next(request: &SsoRequest, config: &SamlConfig, xml: &str) -> Result<String, Refusal> {
    let sso_path = format!("/saml/{}/sso", request.app_slug);
    let next = match (&request.raw_query, request.binding) {
        (Some(raw), Binding::Redirect) if config.require_signed_authn_request => {
            format!("{sso_path}?{raw}")
        }
        _ => {
            let query = format!("SAMLRequest={}", url_encode(&deflate_base64(xml)));
            match &request.relay_state {
                Some(relay_state) => {
                    format!("{sso_path}?{query}&RelayState={}", url_encode(relay_state))
                }
                None => format!("{sso_path}?{query}"),
            }
        }
    };
    let encoded = encode_query_param(&next);
    if encoded.len() > MAX_NEXT_BYTES {
        return refuse(format!(
            "Encoded next value exceeds {MAX_NEXT_BYTES} bytes: {} bytes",
            encoded.len()
        ));
    }
    Ok(encoded)
}

fn chooser_path(app_slug: &str, encoded_next: &str) -> String {
    format!(
        "/delegation/choose?app={}&next={encoded_next}",
        encode_query_param(app_slug)
    )
}

fn sign_in_event(
    app_id: i64,
    session: Option<&Session>,
    source_ip: &Option<String>,
    outcome: (AuthResult, String),
) -> AuthEvent {
    AuthEvent {
        application_id: app_id,
        user_id: session.map(|s| s.user.id),
        subject: Some(session.map_or("anonymous".to_string(), |s| s.user.login.clone())),
        kind: AuthEventKind::SignIn,
        result: outcome.0,
        source_ip: source_ip.clone(),
        detail: outcome.1,
    }
}

/// An SSO request with its message decoded and parsed. Made before a database connection is taken: reading a
/// document an unauthenticated caller sent must not hold one.
struct ReadSso {
    request: SsoRequest,
    xml: String,
    parsed: AuthnRequest,
}

fn read_sso_request(request: &SsoRequest) -> Result<ReadSso, Refusal> {
    let request = request.bound_to_query()?;
    let xml = decode_message(request.binding, request.saml_request.as_deref())?;
    let parsed = parse_authn_request(&xml)?;
    Ok(ReadSso { request, xml, parsed })
}

/// Validates the AuthnRequest, runs the gates and prepares the answer (Java SsoService.answer).
/// Everything that can fail must fail here, before the request ID is burned: subject resolution, key
/// material and the encryption certificate. The SP's request has to stay retryable once an admin fixes the
/// cause rather than coming back as a replay.
fn plan_sso(
    db: &Connection,
    idp: &Idp,
    target: &Target,
    read: &ReadSso,
    caller: (Option<&Session>, Option<bool>),
) -> Result<SsoPlan> {
    let (session, enrolment_blocks) = caller;
    let config = &target.config;
    let (request, xml, parsed) = (&read.request, read.xml.as_str(), &read.parsed);
    let is_redirect = request.binding == Binding::Redirect;
    let raw_query = request.raw_query.as_deref().filter(|_| is_redirect);
    let anchors = signing_anchors(db, config.id, idp.now)?;
    let expected_destination = idp.url(&format!("/saml/{}/sso", request.app_slug));
    let validation = Validation {
        config,
        anchors: &anchors,
        expected_destination: &expected_destination,
        raw_query,
        now: idp.now,
    };
    authn_request(parsed, &validation)?;
    let acs_url = resolve_acs(parsed, &target.acs)?.location.clone();

    let input = GateInput {
        request: Some(parsed),
        session,
        chosen: request.chosen.as_ref(),
        enrolment_blocks,
    };
    let gates = read_gates(db, target, &input, idp.now)?;
    let envelope = Envelope {
        idp_entity_id: idp.entity_id(&target.app.slug),
        acs_url,
        in_response_to: Some(parsed.id.clone()),
        now: idp.now,
        sign_scope: config.sign_scope,
    };
    let event = |outcome: (AuthResult, String)| sign_in_event(target.app.id, session, &request.source_ip, outcome);
    let fail = |records: Vec<Record>, failure: Failure| -> Result<SsoPlan> {
        Ok(SsoPlan {
            records,
            step: SsoStep::Fail(Box::new(Unsigned {
                message: (envelope.clone(), failure),
                key: load_active_key(db, &idp.keys, config.id)?,
                relay_state: request.relay_state.clone(),
            })),
        })
    };
    let session = match (sso_gate(&gates), session) {
        (Gate::Issue, Some(session)) => session,
        (Gate::Disabled, _) => {
            let denied = event((
                AuthResult::Denied,
                format!("Application is disabled: slug={}", target.app.slug),
            ));
            return fail(vec![Record::Event(denied)], Failure::RequestDenied);
        }
        (Gate::NoAuthnContext, _) => {
            let reason = gates.context_unmet.clone().unwrap_or_default();
            let unmet = event((
                AuthResult::Error,
                format!("Requested authentication context cannot be met: {reason}"),
            ));
            return fail(vec![Record::Rejection(unmet)], Failure::NoAuthnContext);
        }
        (Gate::NoPassive, _) => return fail(Vec::new(), Failure::NoPassive),
        (Gate::NoAccess, _) => {
            let denied = event((
                AuthResult::Denied,
                format!("No group access grants application: slug={}", target.app.slug),
            ));
            return fail(vec![Record::Event(denied)], Failure::RequestDenied);
        }
        (Gate::Login { reauthenticate }, _) => {
            return SsoPlan::done(SsoOutcome::LoginRequired {
                encoded_next: encoded_next(request, config, xml)?,
                reauthenticate,
            });
        }
        (Gate::SecondFactor, _) => {
            return SsoPlan::done(SsoOutcome::SecondFactorRequired {
                app_slug: request.app_slug.clone(),
                encoded_next: encoded_next(request, config, xml)?,
            });
        }
        (Gate::AskEnrolment, _) => {
            return Ok(SsoPlan {
                records: Vec::new(),
                step: SsoStep::AskEnrolment,
            });
        }
        (Gate::Enrolment, _) => {
            return SsoPlan::done(SsoOutcome::EnrolmentRequired {
                encoded_next: encoded_next(request, config, xml)?,
            });
        }
        (Gate::ChooseAccount, _) => {
            let chooser_path = chooser_path(&target.app.slug, &encoded_next(request, config, xml)?);
            return SsoPlan::done(SsoOutcome::ChooseAccount { chooser_path });
        }
        (Gate::Issue | Gate::NotIdpInitiated, _) => {
            return Err(anyhow!("SSO gate passed without a session"));
        }
    };

    let acting = Acting::of(
        db,
        target,
        session,
        (&gates.delegation, request.chosen.as_ref()),
        || Ok(chooser_path(&target.app.slug, &encoded_next(request, config, xml)?)),
    )?;
    let principal = acting.as_ref().map_or(&session.user, |a| &a.usable.owner);
    let subject = match read_subject(db, config, principal)? {
        Ok(subject) => subject,
        Err(unresolvable) => {
            let failed = event((AuthResult::Error, unresolvable.detail));
            return fail(vec![failed_event(failed, acting)], Failure::AuthnFailed);
        }
    };
    let key = load_active_key(db, &idp.keys, config.id)?;
    let encryption = resolve_encryption(db, config, idp.now)?;
    let is_multi_factor = sessions::is_multi_factor(&sessions::methods_of(db, session.session_token_id)?);
    let spec = ResponseSpec {
        envelope,
        sp_entity_id: config.entity_id.clone(),
        nameid_format: config.nameid_format.clone(),
        nameid_value: subject.nameid.clone(),
        attributes: {
            let own = with_roles(&subject, applications::roles_of(db, target.app.id, principal.id)?);
            acting.as_ref().map_or(own.clone(), |a| a.with_actor(own))
        },
        session_index: acting
            .as_ref()
            .map_or_else(|| session_index(session.session_token_id), |a| a.session_index.clone()),
        authn_context_class: parsed.requested.class_for(config.mfa_context_class, is_multi_factor),
        authn_instant: session.authenticated_at,
        encryption,
    };
    Ok(SsoPlan {
        records: Vec::new(),
        step: SsoStep::Issue(Box::new(Issue {
            consume: Some((
                format!("{}|{}|{}", idp.org.slug(), config.id, parsed.id),
                parsed.id.clone(),
            )),
            issued: event((
                AuthResult::Ok,
                format!("Issued SAML Response for request {}", parsed.id),
            )),
            federated: {
                let own = federated_session_of(target, principal.id, &spec);
                acting.as_ref().map_or(own.clone(), |a| a.federated(own))
            },
            acting,
            response: Unsigned {
                message: spec,
                key,
                relay_state: request.relay_state.clone(),
            },
        })),
    })
}

/// IdP-initiated (unsolicited) SSO: the user launches the application from our own UI. Gates on the
/// application allowing it and on group access, then prepares a Response for the default ACS endpoint.
fn plan_launch(
    db: &Connection,
    idp: &Idp,
    target: &Target,
    request: &LaunchRequest,
    session: &Session,
) -> Result<SsoPlan> {
    let config = &target.config;
    let slug = &target.app.slug;
    let input = GateInput {
        request: None,
        session: Some(session),
        chosen: request.chosen.as_ref(),
        enrolment_blocks: Some(false),
    };
    let gates = read_gates(db, target, &input, idp.now)?;
    let event =
        |outcome: (AuthResult, String)| sign_in_event(target.app.id, Some(session), &request.source_ip, outcome);
    let denied = |records: Vec<Record>, message: &str| {
        Ok(SsoPlan {
            records,
            step: SsoStep::Done(SsoOutcome::Denied {
                message: message.to_string(),
            }),
        })
    };
    match launch_gate(&gates) {
        Gate::Issue => {}
        Gate::Disabled => {
            let disabled = event((AuthResult::Denied, format!("Application is disabled: slug={slug}")));
            return denied(vec![Record::Event(disabled)], "This application is currently disabled.");
        }
        Gate::NotIdpInitiated => {
            return denied(Vec::new(), "This application does not allow IdP-initiated sign-in.");
        }
        // Back to the home page afterwards: the launch is a POST, which a redirect cannot repeat.
        Gate::SecondFactor => {
            return SsoPlan::done(SsoOutcome::SecondFactorRequired {
                app_slug: slug.clone(),
                encoded_next: "%2Fhome".to_string(),
            });
        }
        Gate::ChooseAccount => {
            let launch = encode_query_param(&format!("/apps/{slug}/launch"));
            return SsoPlan::done(SsoOutcome::ChooseAccount {
                chooser_path: chooser_path(slug, &launch),
            });
        }
        Gate::NoAccess => {
            let refused = event((
                AuthResult::Denied,
                format!("No group access grants application: slug={slug}"),
            ));
            return denied(
                vec![Record::Event(refused)],
                "You do not have access to this application.",
            );
        }
        other => return Err(anyhow!("launch gate cannot decide {other:?}")),
    }
    let Some(acs) = target.acs.iter().find(|e| e.is_default).or(target.acs.first()) else {
        return Err(Refusal::new(format!(
            "No ACS URL configured for application: slug={slug}. Fix: add an HTTP_POST ACS URL on the Service Provider tab."
        ))
        .into());
    };
    let acting = Acting::of(
        db,
        target,
        session,
        (&gates.delegation, request.chosen.as_ref()),
        || Ok(chooser_path(slug, &encode_query_param(&format!("/apps/{slug}/launch")))),
    )?;
    let principal = acting.as_ref().map_or(&session.user, |a| &a.usable.owner);
    let subject = match read_subject(db, config, principal)? {
        Ok(subject) => subject,
        Err(unresolvable) if acting.is_some() => {
            let failed = event((AuthResult::Error, unresolvable.detail.clone()));
            return denied(
                vec![failed_event(failed, acting)],
                "This application could not sign you in as that account.",
            );
        }
        Err(unresolvable) => return Err(unresolvable.into()),
    };
    let key = load_active_key(db, &idp.keys, config.id)?;
    let is_multi_factor = sessions::is_multi_factor(&sessions::methods_of(db, session.session_token_id)?);
    let spec = ResponseSpec {
        envelope: Envelope {
            idp_entity_id: idp.entity_id(slug),
            acs_url: acs.location.clone(),
            in_response_to: None,
            now: idp.now,
            sign_scope: config.sign_scope,
        },
        sp_entity_id: config.entity_id.clone(),
        nameid_format: config.nameid_format.clone(),
        nameid_value: subject.nameid.clone(),
        attributes: {
            let own = with_roles(&subject, applications::roles_of(db, target.app.id, principal.id)?);
            acting.as_ref().map_or(own.clone(), |a| a.with_actor(own))
        },
        session_index: acting
            .as_ref()
            .map_or_else(|| session_index(session.session_token_id), |a| a.session_index.clone()),
        authn_context_class: RequestedAuthnContext::none().class_for(config.mfa_context_class, is_multi_factor),
        authn_instant: session.authenticated_at,
        encryption: resolve_encryption(db, config, idp.now)?,
    };
    Ok(SsoPlan {
        records: Vec::new(),
        step: SsoStep::Issue(Box::new(Issue {
            consume: None,
            issued: event((AuthResult::Ok, "Issued IdP-initiated SAML Response".to_string())),
            federated: {
                let own = federated_session_of(target, principal.id, &spec);
                acting.as_ref().map_or(own.clone(), |a| a.federated(own))
            },
            acting,
            response: Unsigned {
                message: spec,
                key,
                relay_state: config.default_relay_state.clone().filter(|r| !r.trim().is_empty()),
            },
        })),
    })
}

fn write_records(tx: &Transaction<'_>, records: &[Record], now: Ts) -> Result<()> {
    for record in records {
        match record {
            Record::Event(event) => record_auth_event(tx, event, now)?,
            Record::Acting(event, acting) => acting.record(tx, event, now)?,
            Record::Rejection(event) => record_rejection(tx, event, now)?,
        }
    }
    Ok(())
}

/// Carries a plan out: the audit rows first, then, for an assertion, the replay guard, ONLY THEN the
/// signature, and last the sign-in event and the federated session.
async fn execute(idp: &Idp, plan: SsoPlan) -> Result<SsoOutcome> {
    let now = idp.now;
    if !plan.records.is_empty() {
        let records = plan.records;
        idp.org.write(move |tx| write_records(tx, &records, now)).await?;
    }
    let issue = match plan.step {
        SsoStep::AskEnrolment => {
            return Err(anyhow!("SSO plan still waits for the enrolment policy"));
        }
        SsoStep::Done(outcome) => return Ok(outcome),
        SsoStep::Fail(fail) => {
            let (envelope, failure) = &fail.message;
            return Ok(SsoOutcome::Deliver {
                acs_url: envelope.acs_url.clone(),
                saml_response: base64_of(&build_error_response(envelope, *failure, &fail.key)?),
                relay_state: fail.relay_state,
            });
        }
        SsoStep::Issue(issue) => *issue,
    };
    let mut issue = issue;
    if let Some(acting) = issue.acting.take() {
        return execute_as_owner(idp, issue, acting).await;
    }
    if let Some((key, request_id)) = issue.consume {
        let is_first_use = idp.org.write(move |tx| consume_request_id(tx, &key, now)).await?;
        if !is_first_use {
            return Err(request_id_reused(&request_id));
        }
    }
    let spec = issue.response.message;
    let xml = build_response(&spec, &issue.response.key)?;
    let (issued, federated) = (issue.issued, issue.federated);
    idp.org
        .write(move |tx| {
            record_auth_event(tx, &issued, now)?;
            federated
                .iter()
                .try_for_each(|session| open_federated_session(tx, session, now).map(|_| ()))
        })
        .await?;
    Ok(SsoOutcome::Deliver {
        acs_url: spec.envelope.acs_url,
        saml_response: base64_of(&xml),
        relay_state: issue.response.relay_state,
    })
}

/// Records a refusal in the application's activity feed, so its admin can see why the SP is refused without
/// the server log. A failed write must not replace the refusal the caller is already answering with.
async fn note_refusal(idp: &Idp, error: &anyhow::Error, rejection: AuthEvent) {
    let Some(refusal) = error.downcast_ref::<Refusal>() else {
        return;
    };
    let now = idp.now;
    let event = AuthEvent {
        detail: format!("{}{}", rejection.detail, refusal.detail),
        ..rejection
    };
    let app_id = event.application_id;
    if let Err(e) = idp.org.write(move |tx| record_rejection(tx, &event, now)).await {
        tracing::warn!("Could not record rejection for application id={app_id}: {e}");
    }
}

/// The read phase of one SSO attempt: the application's id for the activity feed, and the plan or the refusal.
async fn read_sso_plan(
    idp: &Idp,
    request: &SsoRequest,
    session: &Option<Arc<Session>>,
    enrolment_blocks: Option<bool>,
) -> Result<(i64, Result<SsoPlan>)> {
    let (planner, app_slug, session) = (idp.clone(), request.app_slug.clone(), session.clone());
    // Before the connection; a refusal still waits for the application lookup, which names the activity feed.
    let read = read_sso_request(request);
    idp.org
        .read(move |db| {
            let target = load_target(db, &app_slug)?;
            let caller = (session.as_deref(), enrolment_blocks);
            let plan = match read {
                Ok(read) => plan_sso(db, &planner, &target, &read, caller),
                Err(refusal) => Err(refusal.into()),
            };
            Ok((target.app.id, plan))
        })
        .await
}

/// SP-initiated SSO: one AuthnRequest in, one outcome out. A `Refusal` (as the error) is a 400 page.
pub async fn sso(idp: &Idp, request: SsoRequest, session: Option<Arc<Session>>) -> Result<SsoOutcome> {
    let (mut app_id, mut plan) = read_sso_plan(idp, &request, &session, None).await?;
    if let (
        Ok(SsoPlan {
            step: SsoStep::AskEnrolment,
            ..
        }),
        Some(asked),
    ) = (&plan, &session)
    {
        let blocks = mfa::enrolment_blocks(&idp.org, asked, idp.now).await?;
        (app_id, plan) = read_sso_plan(idp, &request, &session, Some(blocks)).await?;
    }
    let result = match plan {
        Ok(plan) => execute(idp, plan).await,
        Err(e) => Err(e),
    };
    if let Err(e) = &result {
        let rejection = sign_in_event(
            app_id,
            session.as_deref(),
            &request.source_ip,
            (AuthResult::Error, "SAML sign-in rejected: ".into()),
        );
        note_refusal(idp, e, rejection).await;
    }
    result
}

/// IdP-initiated SSO for a signed-in user.
pub async fn launch(idp: &Idp, request: LaunchRequest, session: Arc<Session>) -> Result<SsoOutcome> {
    let (planner, planning_session, planning_request) = (idp.clone(), session.clone(), request.clone());
    let (app_id, plan) = idp
        .org
        .read(move |db| {
            let target = load_target(db, &planning_request.app_slug)?;
            Ok((
                target.app.id,
                plan_launch(db, &planner, &target, &planning_request, &planning_session),
            ))
        })
        .await?;
    let result = match plan {
        Ok(plan) => execute(idp, plan).await,
        Err(e) => Err(e),
    };
    if let Err(e) = &result {
        let rejection = sign_in_event(
            app_id,
            Some(&session),
            &request.source_ip,
            (AuthResult::Error, "IdP-initiated sign-in failed: ".into()),
        );
        note_refusal(idp, e, rejection).await;
    }
    result
}

// =========================================================================================================
// 11. Single Logout
// =========================================================================================================
//
// federated_sp_sessions is the registry of SP sessions: one open row per successful Response to an
// SLO-enabled application, closed as a logout reaches that SP. A row with a delegation_id is a session
// someone else opened as the row's user; it ends with the delegate's logout, not with the owner's.

/// One federated SP session to open, as the person the SP was told about.
#[derive(Debug, Clone)]
struct FederatedSession {
    user_id: i64,
    application_id: i64,
    name_id: String,
    name_id_format: String,
    session_index: String,
    /// Set when someone else signed in as `user_id`; `actor_session_index` is then that someone's own index.
    delegation_id: Option<i64>,
    actor_session_index: Option<String>,
}

/// The session to register for a Response, when the application takes part in Single Logout at all.
fn federated_session_of(target: &Target, user_id: i64, spec: &ResponseSpec) -> Option<FederatedSession> {
    target.config.slo_enabled.then(|| FederatedSession {
        user_id,
        application_id: target.app.id,
        name_id: spec.nameid_value.clone(),
        name_id_format: spec.nameid_format.clone(),
        session_index: spec.session_index.clone(),
        delegation_id: None,
        actor_session_index: None,
    })
}

/// Opens a federated session, or leaves the existing open one alone: repeat SSO to the same application is
/// routine, and one row per Response would grow without bound while telling the cascade nothing new.
fn open_federated_session(tx: &Transaction<'_>, row: &FederatedSession, now: Ts) -> Result<usize> {
    exec(
        tx,
        "INSERT INTO federated_sp_sessions
             (user_id, application_id, name_id, name_id_format, session_index, delegation_id,
              actor_session_index, created_at)
         SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8
         WHERE NOT EXISTS (
             SELECT 1 FROM federated_sp_sessions
             WHERE user_id = ?1 AND application_id = ?2
               AND name_id = ?3 AND terminated_at IS NULL
               AND IFNULL(delegation_id, 0) = IFNULL(?6, 0)
               AND (?6 IS NULL OR session_index = ?5))",
        params![
            row.user_id,
            row.application_id,
            row.name_id,
            row.name_id_format,
            row.session_index,
            row.delegation_id,
            row.actor_session_index,
            now
        ],
    )
}

/// One LogoutRequest a logout owes. `session_index` is set only for a delegated sign-in, so the SP does not
/// end the owner's own sessions as well; own rows share one NameID, so there it stays None (unscoped).
#[derive(Debug, Clone, PartialEq)]
struct SloTarget {
    session_row_id: i64,
    app_id: i64,
    app_slug: String,
    name_id: String,
    name_id_format: String,
    session_index: Option<String>,
}

const SLO_REACHABLE: &str = "c.slo_enabled = 1 AND c.slo_sp_url IS NOT NULL AND c.slo_sp_url <> ''";

/// The LogoutRequests a logout of this person owes: per application one for the person's own rows (the
/// newest row's NameID) and one for each delegated session they hold. `session_index` narrows the delegated
/// ones to those opened from that browser session, plus those whose session ended without a logout.
/// `only_application` is a disconnect of one application: every session there, whichever browser opened it.
fn slo_targets(
    db: &Connection,
    user_id: i64,
    session_index: Option<&str>,
    only_application: Option<i64>,
) -> Result<Vec<SloTarget>> {
    let select = |scope: &str| {
        format!(
            "SELECT f.id, f.application_id, a.slug, f.name_id, f.name_id_format,
                    CASE WHEN f.delegation_id IS NULL THEN NULL ELSE f.session_index END,
                    MAX(f.created_at)
             FROM federated_sp_sessions f
             JOIN applications a ON a.id = f.application_id
             JOIN saml_configs c ON c.application_id = f.application_id
             WHERE f.terminated_at IS NULL AND {SLO_REACHABLE} AND {scope}
             GROUP BY f.application_id, CASE WHEN f.delegation_id IS NULL THEN '' ELSE f.session_index END
             ORDER BY f.application_id, f.delegation_id IS NOT NULL, f.session_index"
        )
    };
    type Row = (i64, i64, String, String, String, Option<String>, Ts);
    let rows: Vec<Row> = match only_application {
        None => all(
            db,
            &select(
                "((f.user_id = ?1 AND f.delegation_id IS NULL)
                  OR (f.delegation_id IN (SELECT d.id FROM delegations d WHERE d.delegate_user_id = ?1)
                      AND (f.actor_session_index IS NULL OR f.actor_session_index = ?2)))",
            ),
            params![user_id, session_index],
        )?,
        Some(application_id) => all(
            db,
            &select(
                "f.application_id = ?2
                 AND ((f.user_id = ?1 AND f.delegation_id IS NULL)
                      OR f.delegation_id IN (SELECT d.id FROM delegations d WHERE d.delegate_user_id = ?1))",
            ),
            params![user_id, application_id],
        )?,
    };
    let target = |(session_row_id, app_id, app_slug, name_id, name_id_format, session_index, _)| SloTarget {
        session_row_id,
        app_id,
        app_slug,
        name_id,
        name_id_format,
        session_index,
    };
    Ok(rows.into_iter().map(target).collect())
}

/// An application holding a session for a person, for the profile page (Java ConnectedApplication). Unlike
/// `slo_targets` it also lists applications no logout can reach: they are still signed in.
pub struct ConnectedApplication {
    pub application_id: i64,
    pub application_name: String,
    /// The SAML attribute names the application is sent, one per line.
    pub released: Option<String>,
    pub open_sessions: i64,
}

pub fn connections_of(db: &Connection, user_id: i64) -> Result<Vec<ConnectedApplication>> {
    let rows: Vec<(i64, String, Option<String>, i64)> = all(
        db,
        "SELECT a.id, a.name,
                (SELECT GROUP_CONCAT(m.saml_attribute_name, char(10))
                   FROM saml_attribute_mappings m
                   JOIN saml_configs sc ON sc.id = m.saml_config_id
                  WHERE sc.application_id = a.id),
                COUNT(*)
         FROM federated_sp_sessions f
         JOIN applications a ON a.id = f.application_id
         WHERE f.user_id = ?1 AND f.terminated_at IS NULL AND f.delegation_id IS NULL
         GROUP BY a.id, a.name
         ORDER BY a.name",
        [user_id],
    )?;
    let connected = |(application_id, application_name, released, open_sessions)| ConnectedApplication {
        application_id,
        application_name,
        released,
        open_sessions,
    };
    Ok(rows.into_iter().map(connected).collect())
}

/// Closes a person's own sessions at one application without telling the SP (no SLO endpoint to tell).
pub fn terminate_for_user_and_app(tx: &Transaction<'_>, user_id: i64, application_id: i64, now: Ts) -> Result<usize> {
    exec(
        tx,
        "UPDATE federated_sp_sessions SET terminated_at = ?3
         WHERE user_id = ?1 AND application_id = ?2 AND terminated_at IS NULL AND delegation_id IS NULL",
        params![user_id, application_id, now],
    )
}

/// SAML has no back-channel: the session ends here, the application keeps its own until it expires.
pub fn terminate_for_delegation(tx: &Transaction<'_>, delegation_id: i64, now: Ts) -> Result<usize> {
    exec(
        tx,
        "UPDATE federated_sp_sessions SET terminated_at = ?2 WHERE delegation_id = ?1 AND terminated_at IS NULL",
        params![delegation_id, now],
    )
}

/// Sessions of a user ended without the logout page (Java DelegatedSloRowsOnSessionEnd). What they signed in
/// to as someone else cannot be told, so those rows lose their session and go to the delegate's next logout.
/// The session is already gone and the caller must not fail for this.
pub async fn sessions_ended(org: &Arc<Org>, user_id: i64, session_token_ids: &[i64]) -> Result<()> {
    if session_token_ids.is_empty() {
        return Ok(());
    }
    let indexes: Vec<String> = session_token_ids.iter().map(|id| session_index(*id)).collect();
    let orphaned = org
        .write(move |tx| {
            let placeholders = vec!["?"; indexes.len()].join(", ");
            let sql = format!(
                "UPDATE federated_sp_sessions SET actor_session_index = NULL
                 WHERE actor_session_index IN ({placeholders}) AND delegation_id IS NOT NULL
                   AND terminated_at IS NULL"
            );
            exec(tx, &sql, rusqlite::params_from_iter(indexes))
        })
        .await;
    if let Err(e) = orphaned {
        tracing::warn!("Delegated SAML sessions of user {user_id} could not be handed to the next logout: {e}");
    }
    Ok(())
}

// ---- LogoutRequest and LogoutResponse messages ------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
struct LogoutRequest {
    id: String,
    issue_instant: Ts,
    issuer: String,
    destination: Option<String>,
    name_id: String,
    session_index: Option<String>,
    root: Element,
}

fn parse_logout_request(xml: &str) -> Result<LogoutRequest, Refusal> {
    const KIND: &str = "LogoutRequest";
    let root = parse_message(xml, KIND)?;
    Ok(LogoutRequest {
        id: required_attr(&root, KIND, "ID")?,
        issue_instant: issue_instant(&root, KIND)?,
        issuer: first_text(&root, SAML_NS, "Issuer").ok_or_else(|| Refusal::new("LogoutRequest has no saml:Issuer"))?,
        destination: optional_attr(&root, "Destination"),
        name_id: first_text(&root, SAML_NS, "NameID")
            .ok_or_else(|| Refusal::new("LogoutRequest has no saml:NameID"))?,
        session_index: first_text(&root, SAMLP_NS, "SessionIndex"),
        root,
    })
}

#[derive(Debug, Clone, PartialEq)]
struct LogoutResponse {
    id: String,
    in_response_to: Option<String>,
    issuer: Option<String>,
    status_code: String,
    root: Element,
}

fn parse_logout_response(xml: &str) -> Result<LogoutResponse, Refusal> {
    const KIND: &str = "LogoutResponse";
    let root = parse_message(xml, KIND)?;
    let Some(status_code) = root
        .descendants(SAMLP_NS, "StatusCode")
        .first()
        .map(|code| optional_attr(code, "Value"))
    else {
        return refuse("LogoutResponse has no samlp:StatusCode");
    };
    Ok(LogoutResponse {
        id: required_attr(&root, KIND, "ID")?,
        in_response_to: optional_attr(&root, "InResponseTo"),
        issuer: first_text(&root, SAML_NS, "Issuer"),
        status_code: status_code.ok_or_else(|| Refusal::new("LogoutResponse StatusCode has no Value"))?,
        root,
    })
}

/// A `samlp:LogoutRequest` for one target; returns its ID with the XML so the cascade can match the SP's
/// InResponseTo. Signed (enveloped) for HTTP-POST when `key` is given; HTTP-Redirect signs the query.
fn build_logout_request(
    idp_entity_id: &str,
    destination: &str,
    target: &SloTarget,
    now: Ts,
    key: Option<&SigningKey>,
) -> Result<(String, String)> {
    let id = random_id();
    let mut request = samlp("LogoutRequest")
        .with_attr("ID", &id)
        .with_attr("Version", "2.0")
        .with_attr("IssueInstant", &saml_instant(now))
        .with_attr("Destination", destination)
        .with_child(saml("Issuer").with_text(idp_entity_id))
        .with_child(
            saml("NameID")
                .with_attr("Format", &target.name_id_format)
                .with_text(&target.name_id),
        );
    if let Some(session_index) = &target.session_index {
        request = request.with_child(samlp("SessionIndex").with_text(session_index));
    }
    if let Some(key) = key {
        sign_enveloped(&mut request, key)?;
    }
    Ok((id, request.to_xml()))
}

/// What a LogoutResponse says. `partial`: the principal still holds sessions at other SPs that this logout
/// did not reach, so the answer must say so rather than claim a clean Success.
struct LogoutResponseSpec<'a> {
    idp_entity_id: &'a str,
    destination: &'a str,
    in_response_to: &'a str,
    now: Ts,
    partial: bool,
}

fn build_logout_response(spec: &LogoutResponseSpec<'_>, key: Option<&SigningKey>) -> Result<String> {
    let mut response = samlp("LogoutResponse")
        .with_attr("ID", &random_id())
        .with_attr("Version", "2.0")
        .with_attr("IssueInstant", &saml_instant(spec.now))
        .with_attr("Destination", spec.destination)
        .with_attr("InResponseTo", spec.in_response_to)
        .with_child(saml("Issuer").with_text(spec.idp_entity_id))
        .with_child(status(STATUS_SUCCESS, spec.partial.then_some(STATUS_PARTIAL_LOGOUT)));
    if let Some(key) = key {
        sign_enveloped(&mut response, key)?;
    }
    Ok(response.to_xml())
}

/// Whether a logout message carries a valid signature of the SP, for the binding it arrived over:
/// the enveloped XML signature for HTTP-POST, the query signature for HTTP-Redirect.
struct LogoutSignature<'a> {
    binding: Binding,
    kind: MessageType,
    root: &'a Element,
    raw_query: Option<&'a str>,
    anchors: &'a [Certificate],
}

impl LogoutSignature<'_> {
    fn verifies(&self) -> Result<bool, Refusal> {
        match (self.binding, self.raw_query) {
            (Binding::Post, _) => Ok(has_root_signature(self.root) && verify_root_signature(self.root, self.anchors)?),
            (Binding::Redirect, Some(query)) => redirect_signature_verifies(self.kind, query, self.anchors),
            (Binding::Redirect, None) => Ok(false),
        }
    }

    fn is_present(&self) -> bool {
        match self.binding {
            Binding::Post => has_root_signature(self.root),
            Binding::Redirect => has_redirect_signature(self.raw_query),
        }
    }
}

// ---- SP-initiated ---------------------------------------------------------------------------------------

/// One inbound SP-initiated logout as the HTTP layer received it. `browser` is the IdP session delivering
/// it (user id, session token id), or None when nobody is signed in.
#[derive(Debug, Clone)]
pub struct SloRequest {
    pub app_slug: String,
    pub binding: Binding,
    pub saml_request: Option<String>,
    pub relay_state: Option<String>,
    pub raw_query: Option<String>,
    pub source_ip: Option<String>,
    pub browser: Option<(i64, i64)>,
}

impl SloRequest {
    /// As [`SsoRequest::bound_to_query`].
    fn bound_to_query(&self) -> Result<SloRequest, Refusal> {
        if self.binding == Binding::Post {
            return Ok(self.clone());
        }
        let (saml_request, relay_state) = redirect_parameters(MessageType::Request, self.raw_query.as_deref())?;
        Ok(SloRequest {
            saml_request,
            relay_state,
            ..self.clone()
        })
    }
}

/// How to send a logout message to the SP: a redirect, or an auto-submitting form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SloDelivery {
    Redirect {
        location: String,
    },
    Post {
        destination: String,
        message: String,
        relay_state: Option<String>,
    },
}

impl SloDelivery {
    fn message(
        binding: Binding,
        kind: MessageType,
        destination: String,
        xml: &str,
        relay_state: Option<String>,
        key: Option<&SigningKey>,
    ) -> Result<Self> {
        Ok(match binding {
            Binding::Post => Self::Post {
                destination,
                message: base64_of(xml),
                relay_state,
            },
            Binding::Redirect => Self::Redirect {
                location: append_query(
                    &destination,
                    &redirect_query(kind, &deflate_base64(xml), relay_state.as_deref(), key)?,
                ),
            },
        })
    }
}

/// The result of one SP-initiated logout: what to send back, and whether the browser's own IdP session
/// belongs to the principal the SP named in a request whose signature was checked. Only then may the HTTP
/// layer end it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SloAnswer {
    pub delivery: SloDelivery,
    pub ends_browser_session: bool,
}

rules! {
    /// Whether an application takes LogoutRequests at all (Java SpInitiatedSloService.loadTarget).
    fn slo_configured(config: &SamlConfig, app_slug: &str) -> Result<(), Refusal> {
        slo_is_enabled: config.slo_enabled
            => Refusal::new(format!(
                "The SP sent a LogoutRequest, but Single Logout is not enabled for application: slug={app_slug}. Fix: enable Single Logout on the Sign-out tab and set the SP SLO URL, or turn off logout requests in the SP.")),
        sp_slo_url_is_set: config.has_slo_url()
            => Refusal::new(format!(
                "No SP SLO URL configured for application: slug={app_slug}. Fix: set \"SP SLO URL\" on the Sign-out tab.")),
    }
}

rules! {
    /// Java SpInitiatedSloService.validate. Destination is optional in the schema, but it is what binds a
    /// signed message to one endpoint: without it a signature lifted from another org's or application's
    /// logout endpoint would still verify here, so whenever a signature is required it is required too.
    fn logout_request(r: &LogoutRequest, config: &SamlConfig, expected_destination: &str, now: Ts, signature: &LogoutSignature<'_>) -> Result<(), Refusal> {
        issuer_is_the_sp: r.issuer == config.entity_id
            => Refusal::new(format!(
                "LogoutRequest issuer {0} does not match the configured SP entity ID {1}. Fix: if this SP is the right one, set Entity ID on the Service Provider tab to {0}.",
                r.issuer, config.entity_id)),
        destination_present_when_signature_required: r.destination.is_some() || !config.slo_require_signed_logout_request
            => Refusal::new(format!(
                "LogoutRequest from {} has no Destination, which signed requests must carry (expected {expected_destination}). Fix: configure the SP to send Destination, or turn off \"Require signed LogoutRequest\" on the Sign-out tab.",
                r.issuer)),
        destination_is_this_logout_url: r.destination.as_deref().is_none_or(|d| d == expected_destination)
            => Refusal::new(format!(
                "LogoutRequest was sent to {} but this application's logout URL is {expected_destination}. Fix: set the IdP logout URL in the SP to {expected_destination}.",
                r.destination.as_deref().unwrap_or(""))),
        issued_within_five_minutes: is_within_skew(r.issue_instant, now)
            => Refusal::new(format!(
                "LogoutRequest IssueInstant {} is more than 5 minutes away from our time {}. Fix: check the SP server's clock.",
                r.issue_instant.to_java_string(), now.to_java_string())),
        signed_by_a_pinned_sp_certificate: !config.slo_require_signed_logout_request || signature.verifies()?
            => Refusal::new(unverified_reason(
                SignedMessage::LogoutRequest, &r.issuer, signature.is_present(), signature.anchors.len())),
    }
}

/// Which federated sessions a logout reaches. A None `session_index` is the unnarrowed case: the SP named
/// only the principal.
struct SloScope<'a> {
    name_id: &'a str,
    application_id: i64,
    session_index: Option<&'a str>,
    /// The request's signature was verified against a pinned SP certificate. False for an application whose
    /// "Require signed LogoutRequest" is off: then anyone who knows a NameID can have written the request.
    signature_checked: bool,
}

/// What closing the origin session did.
struct Closed {
    ends_browser_session: bool,
    partial: bool,
}

const SCOPE_ROWS: &str = "name_id = ?1 AND application_id = ?2 AND terminated_at IS NULL
    AND (?3 IS NULL AND delegation_id IS NULL OR session_index = ?3)";

fn exists(db: &Connection, sql: &str, params: impl rusqlite::Params) -> Result<bool> {
    value(db, &format!("SELECT EXISTS ({sql})"), params)
}

/// Marks the sessions the request names closed and reports whether the principal still has sessions at
/// OTHER SLO-capable applications. Propagating to those is not done from here, so the answer must carry
/// PartialLogout. A request without a SessionIndex closes only the principal's own rows: a delegate's rows
/// carry the owner's NameID too and end with the delegate's session.
fn close_own_sessions(tx: &Transaction<'_>, scope: &SloScope<'_>, now: Ts) -> Result<bool> {
    exec(
        tx,
        &format!("UPDATE federated_sp_sessions SET terminated_at = ?4 WHERE {SCOPE_ROWS}"),
        params![scope.name_id, scope.application_id, scope.session_index, now],
    )?;
    let only_own = if scope.session_index.is_none() {
        "AND f.delegation_id IS NULL"
    } else {
        ""
    };
    let others: i64 = value(
        tx,
        &format!(
            "SELECT COUNT(*) FROM federated_sp_sessions f
             JOIN saml_configs c ON c.application_id = f.application_id
             WHERE f.name_id = ?1 AND f.terminated_at IS NULL AND f.application_id <> ?2 {only_own}
               AND {SLO_REACHABLE}"
        ),
        params![scope.name_id, scope.application_id],
    )?;
    Ok(others > 0)
}

/// A LogoutRequest names the owner's NameID whoever sent it, so the browser's IdP session says who logged
/// out (Java SpInitiatedSloService.closeOriginSession):
/// - no browser session (a cross-site POST never carries the cookie): without a SessionIndex, and with
///   someone signed in as the principal here too, owner and delegate cannot be told apart. Nothing is
///   closed then and the answer is partial;
/// - a delegate's browser session that signed in here as the owner ends only its own delegated sign-in and
///   the delegate's session;
/// - the principal's own browser session ends with the principal's rows;
/// - a delegate of the principal whose delegated row is gone never closes the principal's rows;
/// - anything else closes the principal's rows and ends no browser session.
///
/// A request whose signature was not checked proves nothing about its sender, so it ends no browser session
/// and closes only rows the browser's own session holds: never a stranger's, never without a browser.
fn close_origin_session(
    tx: &Transaction<'_>,
    scope: &SloScope<'_>,
    browser: Option<(i64, i64)>,
    now: Ts,
) -> Result<Closed> {
    let Some((browser_user, browser_session)) = browser else {
        let is_ambiguous = scope.session_index.is_none()
            && exists(
                tx,
                "SELECT 1 FROM federated_sp_sessions
                 WHERE name_id = ?1 AND application_id = ?2 AND delegation_id IS NOT NULL AND terminated_at IS NULL",
                params![scope.name_id, scope.application_id],
            )?;
        let leaves_open = is_ambiguous || !scope.signature_checked;
        let partial = leaves_open || close_own_sessions(tx, scope, now)?;
        return Ok(Closed {
            ends_browser_session: false,
            partial,
        });
    };
    let actor_index = session_index(browser_session);
    let holds_delegated_session = exists(
        tx,
        "SELECT 1 FROM federated_sp_sessions
         WHERE name_id = ?1 AND application_id = ?2 AND delegation_id IS NOT NULL AND actor_session_index = ?3",
        params![scope.name_id, scope.application_id, actor_index],
    )?;
    if holds_delegated_session {
        exec(
            tx,
            "UPDATE federated_sp_sessions SET terminated_at = ?4
             WHERE name_id = ?1 AND application_id = ?2 AND terminated_at IS NULL
               AND delegation_id IS NOT NULL AND actor_session_index = ?3",
            params![scope.name_id, scope.application_id, actor_index, now],
        )?;
        // The delegate's IdP session ends with this, so whatever he still holds, as himself or as any
        // owner, here or elsewhere, is what makes the answer partial.
        let others: i64 = value(
            tx,
            &format!(
                "SELECT COUNT(*) FROM federated_sp_sessions f
                 JOIN saml_configs c ON c.application_id = f.application_id
                 WHERE f.terminated_at IS NULL
                   AND ((f.user_id = ?1 AND f.delegation_id IS NULL)
                        OR (f.delegation_id IS NOT NULL AND f.actor_session_index = ?2))
                   AND {SLO_REACHABLE}"
            ),
            params![browser_user, actor_index],
        )?;
        return Ok(Closed {
            ends_browser_session: scope.signature_checked,
            partial: others > 0,
        });
    }
    let owner: Option<i64> = scalar(
        tx,
        &format!("SELECT user_id FROM federated_sp_sessions WHERE {SCOPE_ROWS} LIMIT 1"),
        params![scope.name_id, scope.application_id, scope.session_index],
    )?;
    let is_delegate_of_owner = match owner {
        Some(owner) if owner != browser_user => exists(
            tx,
            "SELECT 1 FROM delegations WHERE owner_user_id = ?1 AND delegate_user_id = ?2 AND application_id = ?3",
            params![owner, browser_user, scope.application_id],
        )?,
        _ => false,
    };
    if is_delegate_of_owner {
        // The principal's session is theirs to end; what is left open here is why the answer is partial.
        return Ok(Closed {
            ends_browser_session: false,
            partial: true,
        });
    }
    let is_principal = owner == Some(browser_user);
    if !(scope.signature_checked || is_principal) {
        return Ok(Closed {
            ends_browser_session: false,
            partial: true,
        });
    }
    Ok(Closed {
        ends_browser_session: is_principal && scope.signature_checked,
        partial: close_own_sessions(tx, scope, now)?,
    })
}

/// What the read phase of an SP-initiated logout hands on.
struct ValidLogout {
    app_id: i64,
    config: SamlConfig,
    request: LogoutRequest,
}

/// `parsed` is the request's message, read before the connection was taken; its refusal keeps its place after
/// the configuration checks.
fn validate_logout(
    db: &Connection,
    idp: &Idp,
    app: &App,
    (request, parsed): (&SloRequest, Result<LogoutRequest, Refusal>),
) -> Result<ValidLogout> {
    let Some(config) = find_config(db, app.id)? else {
        return Err(Refusal::new(format!("No SAML config for application: slug={}", app.slug)).into());
    };
    slo_configured(&config, &app.slug)?;
    let parsed = parsed?;
    let anchors = match config.slo_require_signed_logout_request {
        true => signing_anchors(db, config.id, idp.now)?,
        false => Vec::new(),
    };
    let signature = LogoutSignature {
        binding: request.binding,
        kind: MessageType::Request,
        root: &parsed.root,
        raw_query: request.raw_query.as_deref(),
        anchors: &anchors,
    };
    let expected_destination = idp.url(&format!("/saml/{}/logout", request.app_slug));
    logout_request(&parsed, &config, &expected_destination, idp.now, &signature)?;
    Ok(ValidLogout {
        app_id: app.id,
        config,
        request: parsed,
    })
}

fn logout_event(app_id: i64, user_id: Option<i64>, subject: Option<&str>, outcome: (AuthResult, String)) -> AuthEvent {
    AuthEvent {
        application_id: app_id,
        user_id,
        subject: subject.map(str::to_string),
        kind: AuthEventKind::Logout,
        result: outcome.0,
        source_ip: None,
        detail: outcome.1,
    }
}

async fn answer_logout_request(idp: &Idp, app: App, request: SloRequest) -> Result<SloAnswer> {
    let now = idp.now;
    let request = request.bound_to_query()?;
    let (reader, reading) = (idp.clone(), request.clone());
    let parsed =
        decode_message(request.binding, request.saml_request.as_deref()).and_then(|xml| parse_logout_request(&xml));
    let valid = idp
        .org
        .read(move |db| validate_logout(db, &reader, &app, (&reading, parsed)))
        .await?;
    let (config_id, app_id) = (valid.config.id, valid.app_id);
    let signature_checked = valid.config.slo_require_signed_logout_request;
    let (parsed, source_ip, browser, app_slug) = (valid.request, request.source_ip, request.browser, request.app_slug);
    let (request_id, name_id, index) = (parsed.id.clone(), parsed.name_id, parsed.session_index);
    // The same single-use guard as AuthnRequests: one LogoutRequest ID drives at most one LogoutResponse.
    let consume_key = format!("{app_slug}|{config_id}|{request_id}");
    let closed = idp
        .org
        .write(move |tx| {
            if !consume_request_id(tx, &consume_key, now)? {
                return Ok(None);
            }
            let processed = (AuthResult::Ok, "Processed SP-initiated LogoutRequest".to_string());
            let event = AuthEvent {
                source_ip,
                ..logout_event(app_id, None, Some(&name_id), processed)
            };
            record_auth_event(tx, &event, now)?;
            let scope = SloScope {
                name_id: &name_id,
                application_id: app_id,
                session_index: index.as_deref(),
                signature_checked,
            };
            close_origin_session(tx, &scope, browser, now).map(Some)
        })
        .await?;
    let Some(closed) = closed else {
        return Err(Refusal::new(format!(
            "LogoutRequest ID {request_id} was already used for application {app_slug}. Fix: usually the browser repeated an old request; if it keeps happening, the SP is reusing request IDs."
        ))
        .into());
    };
    let keys = idp.keys.clone();
    let key = idp.org.read(move |db| load_active_key(db, &keys, config_id)).await?;
    let config = valid.config;
    let destination = config.slo_sp_url.clone().unwrap_or_default();
    let spec = LogoutResponseSpec {
        idp_entity_id: &idp.entity_id(&app_slug),
        destination: &destination,
        in_response_to: &request_id,
        now,
        partial: closed.partial,
    };
    let signing = config.slo_sign_logout_response.then_some(&key);
    let binding = if config.posts_logout() {
        Binding::Post
    } else {
        Binding::Redirect
    };
    let xml = build_logout_response(&spec, signing.filter(|_| binding == Binding::Post))?;
    let delivery = SloDelivery::message(
        binding,
        MessageType::Response,
        destination,
        &xml,
        request.relay_state,
        signing,
    )?;
    Ok(SloAnswer {
        delivery,
        ends_browser_session: closed.ends_browser_session,
    })
}

/// SP-initiated Single Logout: validates the LogoutRequest, closes the sessions it names and builds the
/// LogoutResponse. Ending the local session is the HTTP layer's job (it holds the cookie); the answer says
/// whether that is the right thing to do.
pub async fn logout_request_received(idp: &Idp, request: SloRequest) -> Result<SloAnswer> {
    let slug = request.app_slug.clone();
    // An unknown slug has no activity feed to record into, so it is the one refusal left to the log.
    let Some(app) = idp.org.read(move |db| applications::find_by_slug(db, &slug)).await? else {
        return Err(Refusal::new(format!("Unknown application: slug={}", request.app_slug)).into());
    };
    let app_id = app.id;
    let source_ip = request.source_ip.clone();
    let result = answer_logout_request(idp, app, request).await;
    if let Err(e) = &result {
        let rejected = logout_event(
            app_id,
            None,
            Some("anonymous"),
            (AuthResult::Error, "SAML logout rejected: ".into()),
        );
        note_refusal(idp, e, AuthEvent { source_ip, ..rejected }).await;
    }
    result
}

// ---- IdP-initiated cascade ------------------------------------------------------------------------------
//
// Walks the browser through each SP's SLO endpoint, one round-trip per LogoutRequest, correlated by a
// RelayState token whose hash is the slo_cascades row. The local IdP session is ended by the caller before
// the cascade starts.

/// A front-channel cascade is one browser round-trip per SP; past this it has been abandoned. The RelayState
/// token is a bearer capability, so an abandoned cascade must stop being usable.
const CASCADE_TTL: Duration = Duration::from_secs(30 * 60);
/// Closed sessions are kept only long enough to be useful when reading back a recent logout.
const TERMINATED_RETENTION: Duration = Duration::from_secs(30 * 86_400);

/// Whose sessions a logout ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Leaving {
    /// Every own session of the user, from no browser session in particular.
    Everywhere,
    /// One browser session (its token id): also what the user signed in to as someone else from it.
    Session(i64),
    /// A disconnect of one application; the user stays signed in to the rest.
    Application(i64),
}

/// What the HTTP layer should do after an SP answered a cascade leg.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SloStep {
    /// Send the next SP its LogoutRequest.
    Continue(SloDelivery),
    /// No SPs remain. `final_redirect` is where the browser should land, None for "/".
    Done { final_redirect: Option<String> },
}

/// One inbound leg of a cascade: an SP's LogoutResponse.
#[derive(Debug, Clone)]
pub struct SloResponse {
    pub app_slug: String,
    pub binding: Binding,
    pub saml_response: Option<String>,
    pub relay_state: Option<String>,
    pub raw_query: Option<String>,
    pub source_ip: Option<String>,
}

impl SloResponse {
    /// As [`SsoRequest::bound_to_query`].
    fn bound_to_query(&self) -> Result<SloResponse, Refusal> {
        if self.binding == Binding::Post {
            return Ok(self.clone());
        }
        let (saml_response, relay_state) = redirect_parameters(MessageType::Response, self.raw_query.as_deref())?;
        Ok(SloResponse {
            saml_response,
            relay_state,
            ..self.clone()
        })
    }
}

/// Cursor for one in-flight cascade.
#[derive(Debug, Clone)]
struct Cascade {
    id: i64,
    user_id: i64,
    /// The application whose LogoutResponse is awaited, and the ID of the request it must answer.
    current_application_id: Option<i64>,
    current_request_id: Option<String>,
    final_redirect: Option<String>,
    only_application_id: Option<i64>,
    /// Session rows already sent a LogoutRequest, answered or not, oldest first.
    attempted: Vec<i64>,
    session_index: Option<String>,
}

fn token_hash_hex(token: &str) -> String {
    crypto::hex(&crypto::token_hash(token))
}

fn find_cascade(db: &Connection, relay_state: Option<&str>, now: Ts) -> Result<Option<Cascade>> {
    let Some(token) = non_blank(relay_state) else {
        return Ok(None);
    };
    one(
        db,
        "SELECT id, user_id, current_application_id, current_request_id, final_redirect, only_application_id,
                attempted_session_ids, session_index
         FROM slo_cascades WHERE token_hash = ?1 AND created_at >= ?2",
        params![token_hash_hex(token), now.minus(CASCADE_TTL)],
    )
}

impl FromRow for Cascade {
    fn from_row(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            id: row.get(0)?,
            user_id: row.get(1)?,
            current_application_id: row.get(2)?,
            current_request_id: row.get(3)?,
            final_redirect: row.get(4)?,
            only_application_id: row.get(5)?,
            attempted: row
                .get::<_, Option<String>>(6)?
                .unwrap_or_default()
                .split_whitespace()
                .filter_map(|id| id.parse().ok())
                .collect(),
            session_index: row.get(7)?,
        })
    }
}

/// Neither table has an owner that would clean it up, so pruning rides along with the operation that uses
/// them. Rows of applications no logout can reach any more are closed: left open they would never end.
fn prune_slo_rows(tx: &Transaction<'_>, now: Ts) -> Result<()> {
    exec(
        tx,
        "DELETE FROM slo_cascades WHERE created_at < ?1",
        [now.minus(CASCADE_TTL)],
    )?;
    exec(
        tx,
        "UPDATE federated_sp_sessions SET terminated_at = ?1
         WHERE terminated_at IS NULL AND application_id NOT IN (
             SELECT application_id FROM saml_configs
             WHERE slo_enabled = 1 AND slo_sp_url IS NOT NULL AND slo_sp_url <> '')",
        [now],
    )?;
    exec(
        tx,
        "DELETE FROM federated_sp_sessions WHERE terminated_at IS NOT NULL AND terminated_at < ?1",
        [now.minus(TERMINATED_RETENTION)],
    )?;
    Ok(())
}

/// Builds the LogoutRequest for one leg, records it as the cascade's current leg and says how to send it.
/// Each leg honours the application's binding: HTTP-Redirect (query signature) or HTTP-POST (enveloped XML).
async fn send_logout_request(idp: &Idp, cascade_id: i64, token: &str, target: SloTarget) -> Result<SloDelivery> {
    let (keys, app_id, now) = (idp.keys.clone(), target.app_id, idp.now);
    let (config, key) = idp
        .org
        .read(move |db| {
            let Some(config) = find_config(db, app_id)? else {
                return Err(Refusal::new(format!("No SAML config for application id={app_id}")).into());
            };
            let key = load_active_key(db, &keys, config.id)?;
            Ok((config, key))
        })
        .await?;
    let destination = config.slo_sp_url.clone().unwrap_or_default();
    let signing = config.slo_sign_logout_request.then_some(&key);
    let entity_id = idp.entity_id(&target.app_slug);
    let binding = if config.posts_logout() {
        Binding::Post
    } else {
        Binding::Redirect
    };
    let (request_id, xml) = build_logout_request(
        &entity_id,
        &destination,
        &target,
        now,
        signing.filter(|_| binding == Binding::Post),
    )?;
    let delivery = SloDelivery::message(
        binding,
        MessageType::Request,
        destination,
        &xml,
        Some(token.to_string()),
        signing,
    )?;
    let row_id = target.session_row_id;
    idp.org
        .write(move |tx| {
            exec(
                tx,
                "UPDATE slo_cascades
                 SET current_application_id = ?2, current_request_id = ?3,
                     attempted_session_ids = TRIM(COALESCE(attempted_session_ids, '') || ' ' || ?4)
                 WHERE id = ?1",
                params![cascade_id, app_id, request_id, row_id],
            )
        })
        .await?;
    Ok(delivery)
}

/// Starts a Single Logout for the user; None when no SLO-capable federated session is in reach.
/// `final_redirect` is where the browser should land once every SP has answered: a cascade is several
/// round-trips long, so the caller cannot simply hold it.
pub async fn begin_logout(
    idp: &Idp,
    user_id: i64,
    leaving: Leaving,
    final_redirect: Option<String>,
) -> Result<Option<SloDelivery>> {
    let now = idp.now;
    let token = crypto::token();
    let token_hash = token_hash_hex(&token);
    let (index, only_application) = match leaving {
        Leaving::Everywhere => (None, None),
        Leaving::Session(session_token_id) => (Some(session_index(session_token_id)), None),
        Leaving::Application(application_id) => (None, Some(application_id)),
    };
    let started = idp
        .org
        .write(move |tx| {
            prune_slo_rows(tx, now)?;
            let Some(first) = slo_targets(tx, user_id, index.as_deref(), only_application)?.into_iter().next() else {
                return Ok(None);
            };
            // A second cascade for the same user would leave the first one's row orphaned until its TTL.
            exec(tx, "DELETE FROM slo_cascades WHERE user_id = ?1", [user_id])?;
            let cascade_id = insert(
                tx,
                "INSERT INTO slo_cascades (token_hash, user_id, final_redirect, only_application_id, session_index, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![token_hash, user_id, final_redirect, only_application, index, now],
            )?;
            Ok(Some((cascade_id, first)))
        })
        .await?;
    match started {
        Some((cascade_id, first)) => Ok(Some(send_logout_request(idp, cascade_id, &token, first).await?)),
        None => Ok(None),
    }
}

rules! {
    /// Java IdpInitiatedSloService.consumeResponse. Issuer is optional in a LogoutResponse, but when present
    /// it must be the SP we asked. A mismatched InResponseTo means the answer belongs to a different
    /// LogoutRequest (a replay, or the back button): acting on it would close a session at an SP that was
    /// never asked.
    fn logout_response(r: &LogoutResponse, config: &SamlConfig, cascade: &Cascade, signature: &LogoutSignature<'_>) -> Result<(), Refusal> {
        issuer_is_the_sp_when_named: r.issuer.as_ref().is_none_or(|issuer| *issuer == config.entity_id)
            => Refusal::new(format!(
                "LogoutResponse issuer {0} does not match the configured SP entity ID {1}. Fix: if this SP is the right one, set Entity ID on the Service Provider tab to {0}.",
                r.issuer.as_deref().unwrap_or(""), config.entity_id)),
        signed_by_a_pinned_sp_certificate: !config.slo_require_signed_logout_response || signature.verifies()?
            => Refusal::new(unverified_reason(
                SignedMessage::LogoutResponse, r.issuer.as_deref().unwrap_or("the SP"),
                signature.is_present(), signature.anchors.len())),
        answers_the_pending_request: cascade.current_request_id.is_none() || cascade.current_request_id == r.in_response_to
            => Refusal::new(format!(
                "LogoutResponse InResponseTo {} does not answer the pending LogoutRequest {} of cascade {}. Fix: usually the browser repeated an earlier logout step; signing out again starts a new one.",
                r.in_response_to.as_deref().unwrap_or("null"), cascade.current_request_id.as_deref().unwrap_or(""), cascade.id)),
    }
}

/// Validates the SP's answer to the awaited leg and returns its status code. The RelayState token names the
/// cascade, but the endpoint path names the SP: a valid token replayed against another application's
/// endpoint would otherwise close that application's leg on its behalf.
fn accept_logout_response(
    db: &Connection,
    idp: &Idp,
    (cascade, awaited): (&Cascade, i64),
    (response, parsed): (&SloResponse, Result<LogoutResponse, Refusal>),
) -> Result<String> {
    if applications::find_by_slug(db, &response.app_slug)?.is_none_or(|app| app.id != awaited) {
        return Err(Refusal::new(format!(
            "LogoutResponse arrived at /saml/{}/logout but cascade {} is waiting on application id={awaited}",
            response.app_slug, cascade.id
        ))
        .into());
    }
    let Some(config) = find_config(db, awaited)? else {
        return Err(Refusal::new(format!("No SAML config for application id={awaited}")).into());
    };
    let parsed = parsed?;
    let anchors = match config.slo_require_signed_logout_response {
        true => signing_anchors(db, config.id, idp.now)?,
        false => Vec::new(),
    };
    let signature = LogoutSignature {
        binding: response.binding,
        kind: MessageType::Response,
        root: &parsed.root,
        raw_query: response.raw_query.as_deref(),
        anchors: &anchors,
    };
    logout_response(&parsed, &config, cascade, &signature)?;
    Ok(parsed.status_code)
}

/// What a logout leg closes once the SP answered: the person's own rows at that application when the leg is
/// an own one (and, as the SP ends every session of that NameID, a delegate's rows with the same NameID),
/// the delegated rows of that one session when it is a delegated one.
const TERMINATE_LEG: &str = "UPDATE federated_sp_sessions SET terminated_at = ?3
    WHERE terminated_at IS NULL
      AND application_id = (SELECT t.application_id FROM federated_sp_sessions t WHERE t.id = ?2)
      AND (
        (user_id = ?1
            AND (SELECT t.delegation_id FROM federated_sp_sessions t WHERE t.id = ?2) IS NULL
            AND (delegation_id IS NULL
                 OR name_id = (SELECT t.name_id FROM federated_sp_sessions t WHERE t.id = ?2)))
        OR (delegation_id IS NOT NULL
            AND (SELECT t.delegation_id FROM federated_sp_sessions t WHERE t.id = ?2) IS NOT NULL
            AND session_index = (SELECT t.session_index FROM federated_sp_sessions t WHERE t.id = ?2)
            AND delegation_id IN (SELECT d.id FROM delegations d WHERE d.delegate_user_id = ?1)))";

/// An SP answered a LogoutRequest of a cascade: closes the leg when the SP confirmed, then sends the next
/// request or finishes. A refused answer is an error (and lands in the awaited application's feed).
pub async fn logout_response_received(idp: &Idp, response: SloResponse) -> Result<SloStep> {
    let now = idp.now;
    let response = response.bound_to_query()?;
    let relay_state = response.relay_state.clone();
    let cascade = idp
        .org
        .read(move |db| find_cascade(db, relay_state.as_deref(), now))
        .await?;
    let (cascade, awaited) = match cascade {
        Some(cascade) => match cascade.current_application_id {
            Some(awaited) => (cascade, awaited),
            None => {
                return Ok(SloStep::Done {
                    final_redirect: cascade.final_redirect,
                });
            }
        },
        None => {
            return Ok(SloStep::Done { final_redirect: None });
        }
    };
    let (reader, reading, read_cascade) = (idp.clone(), response.clone(), cascade.clone());
    // Read before the connection is taken; a refusal keeps its place after the application checks.
    let parsed =
        decode_message(response.binding, response.saml_response.as_deref()).and_then(|xml| parse_logout_response(&xml));
    let accepted = idp
        .org
        .read(move |db| accept_logout_response(db, &reader, (&read_cascade, awaited), (&reading, parsed)))
        .await;
    let status_code = match accepted {
        Ok(status_code) => status_code,
        Err(e) => {
            let rejected = (AuthResult::Error, "SAML logout response rejected: ".to_string());
            let event = AuthEvent {
                source_ip: response.source_ip,
                ..logout_event(awaited, Some(cascade.user_id), None, rejected)
            };
            note_refusal(idp, &e, event).await;
            return Err(e);
        }
    };
    let (final_redirect, cascade_id) = (cascade.final_redirect.clone(), cascade.id);
    let next = idp
        .org
        .write(move |tx| {
            if status_code == STATUS_SUCCESS {
                exec(
                    tx,
                    TERMINATE_LEG,
                    params![cascade.user_id, cascade.attempted.last(), now],
                )?;
            } else {
                tracing::warn!(
                    "SLO cascade {}: application {awaited} did not confirm logout, status {status_code}",
                    cascade.id
                );
                let unconfirmed = (
                    AuthResult::Error,
                    format!("SP did not confirm IdP-initiated logout: status={status_code}"),
                );
                record_auth_event(
                    tx,
                    &logout_event(awaited, Some(cascade.user_id), None, unconfirmed),
                    now,
                )?;
            }
            // Every leg already attempted is skipped, not just this one: a declined leg stays open, and
            // re-reading the list would pick it again; two applications that both decline would bounce
            // the browser between them forever.
            let targets = slo_targets(
                tx,
                cascade.user_id,
                cascade.session_index.as_deref(),
                cascade.only_application_id,
            )?;
            let next = targets
                .into_iter()
                .find(|t| !cascade.attempted.contains(&t.session_row_id));
            if next.is_none() {
                exec(tx, "DELETE FROM slo_cascades WHERE id = ?1", [cascade.id])?;
            }
            Ok(next)
        })
        .await?;
    match next {
        Some(target) => {
            let token = response.relay_state.unwrap_or_default();
            Ok(SloStep::Continue(
                send_logout_request(idp, cascade_id, &token, target).await?,
            ))
        }
        None => Ok(SloStep::Done { final_redirect }),
    }
}

// =========================================================================================================
// 12. Metadata
// =========================================================================================================

/// Inputs for one application's published metadata; `slo_url` is None when SLO is disabled.
struct IdpMetadata<'a> {
    entity_id: &'a str,
    sso_url: &'a str,
    slo_url: Option<&'a str>,
    want_authn_requests_signed: bool,
    nameid_format: &'a str,
    /// ACTIVE first, then NEXT when staged, so SPs can pre-load the upcoming key.
    signing_certs_pem: Vec<&'a str>,
}

/// The EntityDescriptor, indented as the JDK transformer writes it. Not signed: it is served over HTTPS.
fn build_idp_metadata(spec: &IdpMetadata<'_>) -> Result<String> {
    if spec.signing_certs_pem.is_empty() {
        return Err(anyhow!(
            "IdP metadata requires at least one signing cert: entityID={}",
            spec.entity_id
        ));
    }
    let endpoints = |name: &str, location: &str| -> String {
        [BINDING_REDIRECT, BINDING_POST]
            .map(|binding| {
                format!(
                    "    <md:{name} Binding=\"{binding}\" Location=\"{}\"/>\n",
                    xml::escape_attr(location)
                )
            })
            .concat()
    };
    let mut out = format!(
        "<md:EntityDescriptor entityID=\"{}\" xmlns:md=\"{MD_NS}\">\n  <md:IDPSSODescriptor WantAuthnRequestsSigned=\"{}\" protocolSupportEnumeration=\"{SAMLP_NS}\">\n",
        xml::escape_attr(spec.entity_id),
        spec.want_authn_requests_signed
    );
    for pem in &spec.signing_certs_pem {
        let body: String = pem
            .lines()
            .filter(|line| !line.starts_with("-----"))
            .flat_map(str::split_whitespace)
            .collect();
        if body.is_empty() {
            return Err(anyhow!("Signing cert PEM has no base64 body"));
        }
        out.push_str(&format!(
            "    <md:KeyDescriptor use=\"signing\">\n      <ds:KeyInfo xmlns:ds=\"{DS_NS}\">\n        <ds:X509Data>\n          <ds:X509Certificate>{}</ds:X509Certificate>\n        </ds:X509Data>\n      </ds:KeyInfo>\n    </md:KeyDescriptor>\n",
            xml::escape_text(&body)
        ));
    }
    if let Some(slo_url) = spec.slo_url {
        out.push_str(&endpoints("SingleLogoutService", slo_url));
    }
    out.push_str(&format!(
        "    <md:NameIDFormat>{}</md:NameIDFormat>\n",
        xml::escape_text(spec.nameid_format)
    ));
    out.push_str(&endpoints("SingleSignOnService", spec.sso_url));
    out.push_str("  </md:IDPSSODescriptor>\n</md:EntityDescriptor>\n");
    Ok(out)
}

/// The published IdP metadata of one application; None for an unknown slug or an application that does
/// not speak SAML (the HTTP layer answers 404 for both).
pub fn idp_metadata(db: &Connection, idp: &Idp, app_slug: &str) -> Result<Option<String>> {
    let Some(app) = applications::find_by_slug(db, app_slug)? else {
        return Ok(None);
    };
    let Some(config) = find_config(db, app.id)? else {
        return Ok(None);
    };
    let keys = signing_keys(db, config.id)?;
    let slo_url = idp.url(&format!("/saml/{app_slug}/logout"));
    let spec = IdpMetadata {
        entity_id: &idp.entity_id(app_slug),
        sso_url: &idp.url(&format!("/saml/{app_slug}/sso")),
        slo_url: config.slo_enabled.then_some(slo_url.as_str()),
        want_authn_requests_signed: config.require_signed_authn_request,
        nameid_format: &config.nameid_format,
        signing_certs_pem: keys
            .iter()
            .filter(|k| k.status != KeyStatus::Retired)
            .map(|k| k.pem_certificate.as_str())
            .collect(),
    };
    build_idp_metadata(&spec).map(Some)
}

// ---- SP metadata import (Java SpMetadataParser, MetadataSignatureVerifier, SpMetadataService) -------------

/// One AssertionConsumerService endpoint of the SP metadata that we can deliver to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcsDescriptor {
    pub index: i32,
    pub binding: AcsBinding,
    pub location: String,
    pub is_default: bool,
}

/// What we take from an SP's metadata document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpMetadata {
    pub entity_id: String,
    pub acs: Vec<AcsDescriptor>,
    /// KeyDescriptors: the use and the certificate's base64 body.
    pub certs: Vec<(CertificateUse, String)>,
    /// The SingleLogoutService we can use: HTTP-Redirect when offered, else HTTP-POST.
    pub slo: Option<(SloBinding, String)>,
}

/// The element itself when it has that name, and every such descendant: XPath `//name`.
fn all_named<'a>(root: &'a Element, ns: &str, local: &str) -> Vec<&'a Element> {
    let mut found: Vec<&Element> = root.is(ns, local).then_some(root).into_iter().collect();
    found.extend(root.descendants(ns, local));
    found
}

fn acs_descriptor(position: usize, node: &Element) -> Result<Option<AcsDescriptor>, domain::Refusal> {
    let missing = |name: &str| {
        admin(format!(
            "AssertionConsumerService at position {position} is missing required @{name} attribute"
        ))
    };
    let binding = node.attr("Binding").ok_or_else(|| missing("Binding"))?;
    // SPs advertise ACS bindings we cannot deliver a Response over (HTTP-Redirect, which SAML forbids for
    // Responses); those endpoints are skipped rather than failing the whole import.
    let binding = match binding {
        b if b.ends_with("HTTP-POST") => AcsBinding::Post,
        b if b.ends_with("HTTP-Artifact") => AcsBinding::Artifact,
        _ => return Ok(None),
    };
    let index = node.attr("index").ok_or_else(|| missing("index"))?;
    let location = node.attr("Location").ok_or_else(|| missing("Location"))?;
    Ok(Some(AcsDescriptor {
        index: index
            .parse()
            .map_err(|_| admin(format!("For input string: \"{index}\"")))?,
        binding,
        location: location.to_string(),
        is_default: node.attr("isDefault") == Some("true"),
    }))
}

/// HTTP-Redirect wins over HTTP-POST; SOAP and other bindings are ignored. None when nothing usable is
/// published, so a refresh never wipes an SLO URL the admin typed in.
fn choose_slo(descriptors: &[&Element]) -> Option<(SloBinding, String)> {
    let usable = |binding: &str| {
        descriptors.iter().find_map(|node| {
            let location = node.attr("Location")?.trim();
            let lower = location.to_ascii_lowercase();
            let is_web = lower.starts_with("https://") || lower.starts_with("http://");
            (is_web && node.attr("Binding")?.ends_with(binding)).then(|| location.to_string())
        })
    };
    let redirect = usable("HTTP-Redirect").map(|location| (SloBinding::Redirect, location));
    redirect.or_else(|| usable("HTTP-POST").map(|location| (SloBinding::Post, location)))
}

/// Parses SP metadata with the strict reader. The error is what the admin reads.
pub fn parse_sp_metadata(root: &Element) -> Result<SpMetadata, domain::Refusal> {
    let entity_id = all_named(root, MD_NS, "EntityDescriptor")
        .first()
        .and_then(|e| non_blank(e.attr("entityID")))
        .ok_or_else(|| admin("Missing required EntityDescriptor/@entityID attribute"))?;
    let sp_descriptors = all_named(root, MD_NS, "SPSSODescriptor");
    let mut acs = Vec::new();
    let mut certs = Vec::new();
    let mut slo = Vec::new();
    let consumers = sp_descriptors
        .iter()
        .flat_map(|d| d.descendants(MD_NS, "AssertionConsumerService"));
    for (position, node) in consumers.enumerate() {
        acs.extend(acs_descriptor(position, node)?);
    }
    for descriptor in &sp_descriptors {
        for node in descriptor.descendants(MD_NS, "KeyDescriptor") {
            let cert_use = match node.attr("use").map(str::trim) {
                None | Some("") => CertificateUse::SigningEncryption,
                Some("signing") => CertificateUse::Signing,
                Some("encryption") => CertificateUse::Encryption,
                Some(other) => {
                    return Err(admin(format!("Unsupported KeyDescriptor use value: {other}")));
                }
            };
            let body = node
                .children_named(DS_NS, "KeyInfo")
                .flat_map(|k| k.children_named(DS_NS, "X509Data"))
                .flat_map(|d| d.children_named(DS_NS, "X509Certificate"))
                .next()
                .map(|c| c.text().split_whitespace().collect::<String>());
            certs.extend(body.filter(|b| !b.is_empty()).map(|b| (cert_use, b)));
        }
        slo.extend(descriptor.children_named(MD_NS, "SingleLogoutService"));
    }
    Ok(SpMetadata {
        entity_id: entity_id.to_string(),
        acs,
        certs,
        slo: choose_slo(&slo),
    })
}

rules! {
    /// A metadata signature must cover the whole document element (Java requireCoversRoot): the caller
    /// parses and trusts the root, so a signature over some nested element must never authenticate it.
    fn metadata_reference(references: &[&Element], root_id: Option<&str>) -> Result<(), domain::Refusal> {
        exactly_one_reference: references.len() == 1
            => admin(format!(
                "Could not import metadata: Metadata signature must contain exactly one reference, has {}",
                references.len())),
        reference_covers_the_document: references[0].attr("URI").is_some_and(|uri|
                uri.is_empty() || root_id.is_some_and(|id| uri.strip_prefix('#') == Some(id)))
            => admin(format!(
                "Could not import metadata: Metadata signature reference '{}' does not cover the document element (expected '' or '{}')",
                references[0].attr("URI").unwrap_or("null"), root_id.map(|id| format!("#{id}")).unwrap_or_default())),
    }
}

/// Verifies the enveloped signature of SP metadata (Java MetadataSignatureVerifier).
/// - No `ds:Signature`: `Ok(false)`. Unsigned metadata is accepted; the TLS connection it was fetched over
///   or the admin who pasted it vouches for it.
/// - Signature present and anchors pinned: it must validate against one of them, else the import is
///   refused. The certificate in the document's own KeyInfo is NOT trusted, so re-signed metadata fails.
/// - Signature present, no anchor yet (first import): trust on first use, validated against the KeyInfo
///   certificate.
fn verify_metadata_signature(root: &Element, anchors: &[Certificate]) -> Result<bool, domain::Refusal> {
    let Some(signature) = all_named(root, DS_NS, "Signature").into_iter().next() else {
        return Ok(false);
    };
    let Some(claims) = signature_claims(signature) else {
        return Err(admin(
            "Could not import metadata: XML signature validation failed: malformed ds:Signature",
        ));
    };
    metadata_reference(&claims.references, non_blank(root.attr("ID")))?;
    if anchors.is_empty() {
        let embedded = signature
            .children_named(DS_NS, "KeyInfo")
            .flat_map(|k| k.descendants(DS_NS, "X509Certificate"))
            .next()
            .and_then(|c| Certificate::from_pem(&c.text()).ok());
        return match embedded.is_some_and(|certificate| validates(root, signature, &certificate)) {
            true => Ok(true),
            false => Err(admin(
                "Could not import metadata: Metadata signature present but did not validate",
            )),
        };
    }
    if anchors.iter().any(|anchor| validates(root, signature, anchor)) {
        return Ok(true);
    }
    Err(admin(format!(
        "Could not import metadata: Metadata signature did not validate against any of the {} pinned SP signing certificate(s)",
        anchors.len()
    )))
}

/// Where SP metadata comes from.
#[derive(Debug, Clone)]
pub enum MetadataSource {
    Url(String),
    Xml(Vec<u8>),
    File(Vec<u8>),
}

/// One import asked for by an admin; `auto_refresh` keeps the daily refresh of a URL source on.
#[derive(Debug, Clone)]
pub struct MetadataImport {
    pub application_id: i64,
    pub source: MetadataSource,
    pub auto_refresh: bool,
}

struct MetadataStatus<'a> {
    source_type: MetadataSourceType,
    source_url: Option<&'a str>,
    auto_refresh: bool,
    refreshed_at: Option<Ts>,
    status: &'a str,
}

fn update_metadata_status(tx: &Transaction<'_>, application_id: i64, s: &MetadataStatus<'_>, now: Ts) -> Result<usize> {
    exec(
        tx,
        "UPDATE saml_configs SET metadata_source_type = ?2, metadata_source_url = ?3,
                metadata_auto_refresh = ?4, metadata_last_refreshed_at = ?5,
                metadata_last_refresh_status = ?6, updated_at = ?7
         WHERE application_id = ?1",
        params![
            application_id,
            s.source_type,
            s.source_url,
            s.auto_refresh,
            s.refreshed_at,
            s.status,
            now
        ],
    )
}

/// Fetches metadata over HTTPS: the URL passes the SSRF guard, the connection goes to the very addresses
/// the guard checked, no redirect is followed, and the body is capped (ADDED: Java reads without a cap).
async fn fetch_metadata(url: &str) -> Result<Vec<u8>> {
    let failed = |cause: String| admin(format!("Metadata fetch failed for {url}: {cause}"));
    let target = url.to_string();
    let checked = tokio::task::spawn_blocking(move || url_guard::check(&target))
        .await
        .context("metadata URL check panicked")?
        .map_err(|refusal| failed(refusal.to_string()))?;
    let client = checked
        .pin(reqwest::Client::builder().timeout(Duration::from_secs(10)))
        .build()
        .map_err(|e| failed(e.to_string()))?;
    let mut response = client
        .get(checked.url().clone())
        .send()
        .await
        .map_err(|e| failed(e.to_string()))?;
    if response.status() != reqwest::StatusCode::OK {
        return admin_refuse(format!(
            "Metadata fetch from {url} returned HTTP {}",
            response.status().as_u16()
        ));
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|e| failed(e.to_string()))? {
        body.extend_from_slice(&chunk);
        if body.len() > MAX_METADATA_BYTES {
            return Err(failed(format!("the document is larger than {MAX_METADATA_BYTES} bytes")).into());
        }
    }
    Ok(body)
}

/// Parses the bytes strictly and checks the signature against the stored anchors.
fn read_sp_metadata(xml: &[u8], anchors: &[Certificate]) -> Result<SpMetadata> {
    if xml.len() > MAX_METADATA_BYTES {
        return admin_refuse(format!(
            "Could not import metadata: the document is larger than {MAX_METADATA_BYTES} bytes"
        ));
    }
    let text = std::str::from_utf8(xml)
        .map_err(|_| admin("Could not import metadata: Failed to parse SP metadata XML: not UTF-8"))?;
    let root = xml::parse(text).map_err(|e| {
        admin(format!(
            "Could not import metadata: Failed to parse SP metadata XML: {e}"
        ))
    })?;
    verify_metadata_signature(&root, anchors)?;
    Ok(parse_sp_metadata(&root)?)
}

/// Diffs and applies SP metadata (Java SpMetadataService.reconcile).
/// - Entity ID and SLO: the metadata's entityID replaces the stored one (the SP names itself), and its
///   SingleLogoutService fills the SP logout URL and binding; no SLO endpoint in the metadata leaves the
///   stored one alone, and `slo_enabled` is never touched.
/// - ACS: replaces all METADATA rows and any row on an index the metadata declares; MANUAL rows on other
///   indices are untouched.
/// - Certificates: a returning one loses its drop timestamp, an absent non-manual one is marked dropped
///   (and stops being a trust anchor at once: section 5).
fn reconcile(tx: &Transaction<'_>, config_id: i64, doc: &SpMetadata, source: CertificateSource, now: Ts) -> Result<()> {
    let renamed = exec(
        tx,
        "UPDATE saml_configs SET entity_id = ?2, updated_at = ?3 WHERE id = ?1",
        params![config_id, doc.entity_id, now],
    );
    match renamed {
        Err(e) if is_unique_violation(&e) => {
            return admin_refuse(format!(
                "Entity ID {} is already used by another application",
                doc.entity_id
            ));
        }
        other => other?,
    };
    if let Some((binding, location)) = &doc.slo {
        exec(
            tx,
            "UPDATE saml_configs SET slo_sp_url = ?2, slo_sp_binding = ?3, updated_at = ?4 WHERE id = ?1",
            params![config_id, location, binding, now],
        )?;
    }

    exec(
        tx,
        "DELETE FROM saml_acs_endpoints WHERE saml_config_id = ?1 AND source = 'METADATA'",
        [config_id],
    )?;
    for existing in acs_endpoints(tx, config_id)? {
        if doc.acs.iter().any(|acs| acs.index == existing.acs_index) {
            exec(tx, "DELETE FROM saml_acs_endpoints WHERE id = ?1", [existing.id])?;
        }
    }
    let names_default = doc.acs.iter().any(|acs| acs.is_default);
    for acs in &doc.acs {
        let is_default = acs.is_default || (!names_default && acs.index == 0);
        if is_default {
            clear_default_acs(tx, config_id)?;
        }
        let row = NewAcs {
            index: acs.index,
            binding: acs.binding,
            location: &acs.location,
            is_default,
        };
        insert_acs(tx, config_id, &row, EndpointSource::Metadata, now)?;
    }

    // A certificate published under several KeyDescriptors (Okta lists one key as both signing and
    // encryption) records every role: the uses are merged per fingerprint before the upsert.
    let mut merged: Vec<(Certificate, CertificateUse)> = Vec::new();
    for (cert_use, body) in &doc.certs {
        let parsed = Certificate::from_pem(body).map_err(admin)?;
        match merged.iter_mut().find(|(known, _)| known.der == parsed.der) {
            Some((_, known_use)) if *known_use != *cert_use => *known_use = CertificateUse::SigningEncryption,
            Some(_) => {}
            None => merged.push((parsed, *cert_use)),
        }
    }
    let stored = sp_certificates(tx, config_id)?;
    for (parsed, cert_use) in &merged {
        let fingerprint = parsed.fingerprint();
        match stored.iter().find(|row| row.fingerprint == fingerprint) {
            Some(existing) => {
                exec(
                    tx,
                    "UPDATE saml_sp_certificates SET dropped_from_metadata_at = NULL, cert_use = ?2 WHERE id = ?1",
                    params![existing.id, cert_use],
                )?;
            }
            None => {
                let row = NewSpCertificate {
                    cert_use: *cert_use,
                    parsed,
                    source,
                    note: None,
                    added_by: None,
                };
                insert_sp_certificate(tx, config_id, &row, now)?;
            }
        }
    }
    for row in stored {
        let is_published = merged.iter().any(|(parsed, _)| parsed.fingerprint() == row.fingerprint);
        if row.source != CertificateSource::Manual && !is_published {
            exec(
                tx,
                "UPDATE saml_sp_certificates SET dropped_from_metadata_at = ?2 WHERE id = ?1 AND dropped_from_metadata_at IS NULL",
                params![row.id, now],
            )?;
        }
    }
    Ok(())
}

/// Verifies, parses and reconciles one metadata document, and records the OK status.
async fn apply_metadata(
    idp: &Idp,
    config_id: i64,
    xml: Vec<u8>,
    status: (i64, MetadataSourceType, Option<String>, bool),
) -> Result<()> {
    let now = idp.now;
    let anchors = idp.org.read(move |db| signing_anchors(db, config_id, now)).await?;
    let doc = read_sp_metadata(&xml, &anchors)?;
    let (application_id, source_type, source_url, auto_refresh) = status;
    let cert_source = match source_type {
        MetadataSourceType::File => CertificateSource::MetadataFile,
        _ => CertificateSource::MetadataUrl,
    };
    idp.org
        .write(move |tx| {
            reconcile(tx, config_id, &doc, cert_source, now)?;
            let ok = MetadataStatus {
                source_type,
                source_url: source_url.as_deref(),
                auto_refresh,
                refreshed_at: Some(now),
                status: "OK",
            };
            update_metadata_status(tx, application_id, &ok, now).map(|_| ())
        })
        .await
}

/// Fetches (for a URL), verifies, parses and reconciles SP metadata. Every source type is verified: a
/// signature that is present but invalid is refused, unsigned metadata is accepted, and a signature is
/// pinned to the SP's stored signing certificates. A refusal is an `AdminRefusal`.
pub async fn import_sp_metadata(idp: &Idp, import: MetadataImport) -> Result<()> {
    let application_id = import.application_id;
    let config = idp.org.read(move |db| require_config(db, application_id)).await?;
    let (source_type, url, xml) = match import.source {
        MetadataSource::Url(url) if url.trim().is_empty() => {
            return admin_refuse("Importing metadata from a URL needs a non-empty url");
        }
        MetadataSource::Url(url) => (MetadataSourceType::Url, Some(url.clone()), fetch_metadata(&url).await?),
        MetadataSource::Xml(xml) => (MetadataSourceType::Xml, None, xml),
        MetadataSource::File(xml) => (MetadataSourceType::File, None, xml),
    };
    apply_metadata(
        idp,
        config.id,
        xml,
        (application_id, source_type, url, import.auto_refresh),
    )
    .await
}

/// Re-reads metadata that was fetched from the stored URL (`fetched` is the outcome of that fetch). A
/// failing refresh must leave a visible FAILED status, not a stale OK.
async fn refresh_with(idp: &Idp, config: SamlConfig, url: String, fetched: Result<Vec<u8>>) -> Result<()> {
    let (application_id, auto_refresh, now) = (config.application_id, config.metadata_auto_refresh, idp.now);
    let status = (application_id, MetadataSourceType::Url, Some(url.clone()), auto_refresh);
    let applied = match fetched {
        Ok(xml) => apply_metadata(idp, config.id, xml, status).await,
        Err(e) => Err(e),
    };
    let Err(cause) = applied else {
        return Ok(());
    };
    let message: String = format!("FAILED: {cause}").chars().take(300).collect();
    let recorded = idp
        .org
        .write(move |tx| {
            let failed = MetadataStatus {
                source_type: MetadataSourceType::Url,
                source_url: Some(&url),
                auto_refresh,
                refreshed_at: config.metadata_last_refreshed_at,
                status: &message,
            };
            update_metadata_status(tx, application_id, &failed, now)
        })
        .await;
    if let Err(e) = recorded {
        tracing::warn!("Could not record metadata refresh failure for appId={application_id}: {e}");
    }
    match cause.downcast_ref::<domain::Refusal>() {
        Some(_) => Err(cause),
        None => admin_refuse(format!("Could not import metadata: {cause}")),
    }
}

/// Re-fetches metadata from the stored URL and reconciles.
pub async fn refresh_sp_metadata(idp: &Idp, application_id: i64) -> Result<()> {
    let config = idp.org.read(move |db| find_config(db, application_id)).await?;
    let Some(config) = config else {
        return admin_refuse(format!("No SAML config for appId={application_id}"));
    };
    let Some(url) = config.metadata_source_url.clone() else {
        return admin_refuse(format!("No metadata URL stored for appId={application_id}"));
    };
    let fetched = fetch_metadata(&url).await;
    refresh_with(idp, config, url, fetched).await
}

/// A dropped certificate is kept this long, so an SP that publishes its metadata wrongly for a day can be
/// repaired by hand before the certificate is gone.
const DROPPED_CERTIFICATE_GRACE: Duration = Duration::from_secs(7 * 86_400);

/// The daily sweep of one org (Java MetadataRefreshJob.refreshOrg): refreshes every auto-refresh
/// application, one failure never skipping the rest, then removes certificates dropped longer ago than the
/// grace period.
pub async fn refresh_all_metadata(idp: &Idp) -> Result<()> {
    let auto_refreshed: Vec<i64> = idp
        .org
        .read(|db| {
            all::<(i64,)>(
                db,
                "SELECT application_id FROM saml_configs WHERE metadata_auto_refresh = 1",
                [],
            )
        })
        .await?
        .into_iter()
        .map(|(id,)| id)
        .collect();
    for application_id in auto_refreshed {
        if let Err(e) = refresh_sp_metadata(idp, application_id).await {
            tracing::warn!(
                "Metadata refresh failed for org {} app {application_id}: {e}",
                idp.org.slug()
            );
        }
    }
    let cutoff = idp.now.minus(DROPPED_CERTIFICATE_GRACE);
    idp.org
        .write(move |tx| {
            exec(
                tx,
                "DELETE FROM saml_sp_certificates WHERE dropped_from_metadata_at IS NOT NULL AND dropped_from_metadata_at < ?1",
                [cutoff],
            )
        })
        .await?;
    Ok(())
}

// ---- diagnostics (Java SsoDiagnosticsService) -------------------------------------------------------------

/// What an admin's "test" button reports.
pub struct DiagnosticResult {
    pub ok: bool,
    pub detail: String,
}

/// Who pressed the button: (user id, login) and where from.
pub struct DiagnosticActor {
    pub user: Option<(i64, String)>,
    pub source_ip: Option<String>,
}

/// What a diagnostic signs: a sample Response through the real pipeline, or a minimal LogoutRequest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Diagnostic {
    SignIn,
    Logout,
}

fn sample_response(db: &Connection, idp: &Idp, config: &SamlConfig) -> Result<String> {
    let key = load_active_key(db, &idp.keys, config.id)?;
    let acs = acs_endpoints(db, config.id)?;
    let acs_url = acs
        .iter()
        .find(|e| e.is_default)
        .or(acs.first())
        .map(|e| e.location.as_str());
    let spec = ResponseSpec {
        envelope: Envelope {
            idp_entity_id: "urn:diagnostic:idp".into(),
            acs_url: acs_url.unwrap_or("https://diagnostic.invalid/acs").to_string(),
            in_response_to: None,
            now: idp.now,
            sign_scope: config.sign_scope,
        },
        sp_entity_id: config.entity_id.clone(),
        nameid_format: config.nameid_format.clone(),
        nameid_value: "diagnostic@example.test".into(),
        // Gives ATTRIBUTES-scope encryption something to encrypt.
        attributes: vec![("diagnostic".into(), vec!["sample".into()])],
        session_index: random_id(),
        authn_context_class: PASSWORD_CLASS.into(),
        authn_instant: idp.now,
        encryption: resolve_encryption(db, config, idp.now)?,
    };
    build_response(&spec, &key)
}

fn sample_logout(db: &Connection, idp: &Idp, config: &SamlConfig) -> Result<String> {
    let key = load_active_key(db, &idp.keys, config.id)?;
    let mut request = samlp("LogoutRequest")
        .with_attr("ID", "_diag-logout-test")
        .with_attr("Version", "2.0");
    sign_enveloped(&mut request, &key)?;
    let signed = xml::parse(&request.to_xml()).map_err(|e| anyhow!("signed sample does not parse: {e}"))?;
    match is_signed_with(&signed, &key.certificate) {
        true => Ok(String::new()),
        false => Err(anyhow!("Signature verification failed for the active key")),
    }
}

/// Drives the real signing pipeline (sign scope and encryption) so it fails exactly when a real login
/// would, and records the outcome as a TEST or ERROR event in the application's feed.
pub fn diagnose(
    tx: &Transaction<'_>,
    idp: &Idp,
    application_id: i64,
    what: (Diagnostic, DiagnosticActor),
) -> Result<DiagnosticResult> {
    let (diagnostic, actor) = what;
    let config = require_config(tx, application_id)?;
    let started = std::time::Instant::now();
    let built = match diagnostic {
        Diagnostic::SignIn => sample_response(tx, idp, &config),
        Diagnostic::Logout => sample_logout(tx, idp, &config),
    };
    let elapsed = started.elapsed().as_millis();
    let scope = match (config.encryption_enabled, config.encryption_scope) {
        (true, Some(scope)) => format!("sign={}, encrypt={}", config.sign_scope.as_str(), scope.as_str()),
        _ => format!("sign={}", config.sign_scope.as_str()),
    };
    let (kind, passed, failed) = match diagnostic {
        Diagnostic::SignIn => (
            AuthEventKind::SignIn,
            format!("Built + signed sample Response ({scope}) in {elapsed} ms"),
            "SSO pipeline failed: ",
        ),
        Diagnostic::Logout => (
            AuthEventKind::Logout,
            format!("Signed + verified sample in {elapsed} ms"),
            "",
        ),
    };
    let (ok, detail) = match built {
        Ok(_) => (true, passed),
        Err(e) => (false, format!("{failed}{e}")),
    };
    let event = AuthEvent {
        application_id,
        user_id: actor.user.as_ref().map(|(id, _)| *id),
        subject: actor.user.map(|(_, login)| login),
        kind,
        result: if ok { AuthResult::Test } else { AuthResult::Error },
        source_ip: actor.source_ip,
        detail: detail.clone(),
    };
    record_auth_event(tx, &event, idp.now)?;
    Ok(DiagnosticResult { ok, detail })
}

// =========================================================================================================
// 13. Hooks
// =========================================================================================================
//
// What this core still needs from a module that is not ported, and the adapters to domain::applications.

/// One row for the application's activity feed, owned so it can travel from the read phase to the write.
#[derive(Debug, Clone)]
struct AuthEvent {
    application_id: i64,
    user_id: Option<i64>,
    subject: Option<String>,
    kind: AuthEventKind,
    result: AuthResult,
    source_ip: Option<String>,
    detail: String,
}

fn record_auth_event(db: &Connection, e: &AuthEvent, now: Ts) -> Result<()> {
    let event = applications::AuthEvent {
        application_id: e.application_id,
        user_id: e.user_id,
        subject: e.subject.as_deref(),
        kind: e.kind,
        result: e.result,
        source_ip: e.source_ip.as_deref(),
        detail: Some(&e.detail),
        acting_user_id: None,
    };
    applications::record_auth_event(db, &event, now).map(|_| ())
}

/// A refused message as an ERROR event, collapsed with identical ones of the last ten minutes
/// (Java RejectionRecorder, in domain::applications).
fn record_rejection(db: &Connection, e: &AuthEvent, now: Ts) -> Result<()> {
    let rejection = applications::Rejection {
        application_id: e.application_id,
        kind: e.kind,
        user_id: e.user_id,
        subject: e.subject.as_deref(),
        source_ip: e.source_ip.as_deref(),
        detail: &e.detail,
        acting_user_id: None,
    };
    applications::record_rejection(db, &rejection, now);
    Ok(())
}

/// What the delegation rules say to do with a sign-in before any access check of the person's own
/// (`delegation::decide`, Java DelegationDecision).
#[derive(Debug, Clone, PartialEq)]
enum Delegation {
    /// Nothing is shared with this person, or the request may not use it: their own account and access.
    Own,
    /// They may pick an account and have not, or what they picked is not good any more.
    Choose,
    /// The chooser's answer holds: sign in as the owner.
    Act(Box<Usable>),
}

impl Delegation {
    fn is_act(&self) -> bool {
        matches!(self, Delegation::Act(_))
    }
}

fn delegation_decision(
    db: &Connection,
    (user_id, application_id): (i64, i64),
    chosen: Option<&Chosen>,
    (has_own_access, now): (bool, Ts),
) -> Result<Delegation> {
    let usable = delegation::usable_for_sign_in(db, user_id, application_id, now)?;
    let choice = chosen.map(|chosen| chosen.choice);
    Ok(match delegation::decide(usable, choice, has_own_access) {
        delegation::Decision::Own => Delegation::Own,
        delegation::Decision::Choose(_) => Delegation::Choose,
        delegation::Decision::Act(usable) => Delegation::Act(usable),
    })
}

/// Java DelegationService.usableForSignIn: whether someone shares their access to this application with the
/// user right now.
fn has_usable_delegation(db: &Connection, user_id: i64, application_id: i64, now: Ts) -> Result<bool> {
    Ok(!delegation::usable_for_sign_in(db, user_id, application_id, now)?.is_empty())
}

/// A sign-in as the owner of a shared account (Java SsoService.issueAsOwner, launchAsOwner). Everything the
/// application receives is the owner's, except the session: the index, the authentication time and the
/// context class are the delegate's, as they are what actually happened.
#[derive(Debug, Clone)]
struct Acting {
    usable: Usable,
    actor_id: i64,
    actor_login: String,
    /// The delegate's own index: kept server side (`actor_session_index`), never sent to an SP.
    actor_session_index: String,
    /// The index the SP gets: an HMAC of (the delegate's session, the delegation), or the one it already holds.
    session_index: String,
    /// Where the account is asked for again when the delegation ended between the chooser and the commit.
    chooser_path: String,
}

impl Acting {
    /// `None` for the person's own sign-in. While the application holds an open session for this delegation
    /// it keeps getting that index: the marker key is drawn anew on every start, and a new index would open
    /// a second row for one session. A row left by a delegate session that ended is taken over.
    fn of(
        db: &Connection,
        target: &Target,
        session: &Session,
        (decision, chosen): (&Delegation, Option<&Chosen>),
        chooser_path: impl FnOnce() -> Result<String>,
    ) -> Result<Option<Acting>> {
        let Delegation::Act(usable) = decision else {
            return Ok(None);
        };
        let actor_session_index = session_index(session.session_token_id);
        let held = scalar::<Option<String>>(
            db,
            "SELECT session_index FROM federated_sp_sessions
             WHERE application_id = ?1 AND delegation_id = ?2 AND terminated_at IS NULL
               AND (actor_session_index = ?3 OR actor_session_index IS NULL)
             ORDER BY actor_session_index IS NULL, created_at DESC, id DESC LIMIT 1",
            params![target.app.id, usable.id, actor_session_index],
        )?
        .flatten();
        let fresh = chosen.and_then(|chosen| chosen.session_index.clone());
        Ok(Some(Acting {
            session_index: held
                .or(fresh)
                .context("a delegated sign-in arrived without the chooser's session index")?,
            usable: (**usable).clone(),
            actor_id: session.user.id,
            actor_login: session.user.login.clone(),
            actor_session_index,
            chooser_path: chooser_path()?,
        }))
    }

    /// The row of the application's feed: `user_id` and subject are the owner's, `acting_user_id` the delegate's.
    fn record(&self, db: &Connection, e: &AuthEvent, now: Ts) -> Result<()> {
        let detail = format!("{} (signed in by {})", e.detail, self.actor_login);
        let event = applications::AuthEvent {
            application_id: e.application_id,
            user_id: Some(self.usable.owner.id),
            subject: Some(&self.usable.owner.login),
            kind: e.kind,
            result: e.result,
            source_ip: e.source_ip.as_deref(),
            detail: Some(&detail),
            acting_user_id: Some(self.actor_id),
        };
        applications::record_auth_event(db, &event, now).map(|_| ())
    }

    /// With `actor_claim` on, the assertion carries the attribute `actor`: the delegate's login.
    fn with_actor(&self, mut attributes: Vec<(String, Vec<String>)>) -> Vec<(String, Vec<String>)> {
        if self.usable.actor_claim {
            attributes.retain(|(name, _)| name != ACTOR_ATTRIBUTE);
            attributes.push((ACTOR_ATTRIBUTE.to_string(), vec![self.actor_login.clone()]));
        }
        attributes
    }

    /// The federated session of a delegated sign-in: the owner's NameID, this delegation, the delegate's index.
    fn federated(&self, own: Option<FederatedSession>) -> Option<FederatedSession> {
        own.map(|row| FederatedSession {
            delegation_id: Some(self.usable.id),
            actor_session_index: Some(self.actor_session_index.clone()),
            ..row
        })
    }
}

/// The audit row of a sign-in that did not happen, filed under the owner when it was a delegated one.
fn failed_event(event: AuthEvent, acting: Option<Acting>) -> Record {
    match acting {
        Some(acting) => Record::Acting(event, Box::new(acting)),
        None => Record::Event(event),
    }
}

fn request_id_reused(request_id: &str) -> anyhow::Error {
    Refusal::new(format!(
        "AuthnRequest ID already used: {request_id}. Fix: usually the browser repeated an old request (back button or refresh) and a new sign-in from the SP works; if it keeps happening, the SP is reusing request IDs."
    ))
    .into()
}

/// Java signAsOwner and commitSignIn. The assertion is built and signed first, so one that cannot be built
/// leaves only the application's error row. The delegation is then checked once more in the transaction that
/// uses up the request ID, records the sign-in and opens the federated session: a delegation that ended in
/// between gets the built assertion thrown away and the chooser again.
async fn execute_as_owner(idp: &Idp, issue: Issue, acting: Acting) -> Result<SsoOutcome> {
    let now = idp.now;
    let spec = issue.response.message;
    let xml = match build_response(&spec, &issue.response.key) {
        Ok(xml) => xml,
        Err(failure) => {
            let event = AuthEvent {
                result: AuthResult::Error,
                detail: format!("Could not issue SAML Response: {failure}"),
                ..issue.issued.clone()
            };
            let recorder = acting.clone();
            idp.org.write(move |tx| recorder.record(tx, &event, now)).await?;
            return Err(failure);
        }
    };
    let (issued, federated, consume) = (issue.issued, issue.federated, issue.consume);
    let (committing, source_ip) = (acting.clone(), issued.source_ip.clone());
    let committed = idp
        .org
        .write(move |tx| {
            let a = &committing;
            let current = delegation::find_usable(tx, a.usable.id, issued.application_id, now)?
                .filter(|current| current.delegate_user_id == a.actor_id);
            let Some(current) = current else {
                return Ok(None);
            };
            if let Some((key, request_id)) = &consume
                && !consume_request_id(tx, key, now)?
            {
                return Err(request_id_reused(request_id));
            }
            a.record(tx, &issued, now)?;
            delegation::record_signed_in_as(tx, &current, issued.source_ip.as_deref(), now)?;
            // A row whose delegate session ended is this session's now, so its next logout sends one request
            // for it; the other such rows were replaced at the SP by this sign-in.
            exec(
                tx,
                "UPDATE federated_sp_sessions SET actor_session_index = ?4
                 WHERE application_id = ?1 AND delegation_id = ?2 AND session_index = ?3
                   AND actor_session_index IS NULL AND terminated_at IS NULL",
                params![
                    issued.application_id,
                    a.usable.id,
                    a.session_index,
                    a.actor_session_index
                ],
            )?;
            exec(
                tx,
                "UPDATE federated_sp_sessions SET terminated_at = ?4
                 WHERE application_id = ?1 AND delegation_id = ?2 AND session_index <> ?3
                   AND actor_session_index IS NULL AND terminated_at IS NULL",
                params![issued.application_id, a.usable.id, a.session_index, now],
            )?;
            federated
                .iter()
                .try_for_each(|session| open_federated_session(tx, session, now).map(|_| ()))?;
            Ok(Some(current))
        })
        .await?;
    let Some(current) = committed else {
        return Ok(SsoOutcome::ChooseAccount {
            chooser_path: acting.chooser_path,
        });
    };
    delegation::announce_signed_in(&idp.org, &current, source_ip.as_deref());
    Ok(SsoOutcome::Deliver {
        acs_url: spec.envelope.acs_url,
        saml_response: base64_of(&xml),
        relay_state: issue.response.relay_state,
    })
}

// ---- backup: this area's sections of an organization bundle (Java backup/SamlTables, BundleKeyChecks) -------------

/// One SAML config per application; its child rows are addressed by the application's slug. In insert order.
pub const BACKUP_TABLES: [crate::backup::Table; 5] = [
    crate::backup::Table::new(
        "samlConfigs",
        "SamlConfig",
        "application entityId requireSignedAuthnRequest:bool allowIdpInitiated:bool defaultRelayState nameidSource
         nameidFormat signScope mfaContextClass encryptionEnabled:bool encryptionScope encryptionKeyTransport
         encryptionDataAlgorithm sloEnabled:bool sloSpUrl sloSpBinding sloSignLogoutRequest:bool
         sloSignLogoutResponse:bool sloRequireSignedLogoutRequest:bool sloRequireSignedLogoutResponse:bool
         metadataSourceType metadataSourceUrl metadataAutoRefresh:bool metadataLastRefreshedAt
         metadataLastRefreshStatus insertedAt updatedAt",
        "SELECT a.slug, c.entity_id, c.require_signed_authn_request, c.allow_idp_initiated, c.default_relay_state,
                c.nameid_source, c.nameid_format, c.sign_scope, c.mfa_context_class, c.encryption_enabled,
                c.encryption_scope, c.encryption_key_transport, c.encryption_data_algorithm, c.slo_enabled,
                c.slo_sp_url, c.slo_sp_binding, c.slo_sign_logout_request, c.slo_sign_logout_response,
                c.slo_require_signed_logout_request, c.slo_require_signed_logout_response, c.metadata_source_type,
                c.metadata_source_url, c.metadata_auto_refresh, c.metadata_last_refreshed_at,
                c.metadata_last_refresh_status, c.inserted_at, c.updated_at
         FROM saml_configs c JOIN applications a ON a.id = c.application_id ORDER BY c.id",
        "INSERT INTO saml_configs (application_id, entity_id, require_signed_authn_request, allow_idp_initiated,
                default_relay_state, nameid_source, nameid_format, sign_scope, mfa_context_class, encryption_enabled,
                encryption_scope, encryption_key_transport, encryption_data_algorithm, slo_enabled, slo_sp_url,
                slo_sp_binding, slo_sign_logout_request, slo_sign_logout_response, slo_require_signed_logout_request,
                slo_require_signed_logout_response, metadata_source_type, metadata_source_url, metadata_auto_refresh,
                metadata_last_refreshed_at, metadata_last_refresh_status, inserted_at, updated_at)
         VALUES ((SELECT id FROM applications WHERE slug = :application), :entityId, :requireSignedAuthnRequest,
                :allowIdpInitiated, :defaultRelayState, :nameidSource, :nameidFormat, :signScope, :mfaContextClass,
                :encryptionEnabled, :encryptionScope, :encryptionKeyTransport, :encryptionDataAlgorithm, :sloEnabled,
                :sloSpUrl, :sloSpBinding, :sloSignLogoutRequest, :sloSignLogoutResponse,
                :sloRequireSignedLogoutRequest, :sloRequireSignedLogoutResponse, :metadataSourceType,
                :metadataSourceUrl, :metadataAutoRefresh, :metadataLastRefreshedAt, :metadataLastRefreshStatus,
                :insertedAt, :updatedAt)",
    ),
    crate::backup::Table::new(
        "samlAcsEndpoints",
        "SamlAcsEndpoint",
        "application acsIndex:int binding location source isDefault:bool insertedAt",
        "SELECT a.slug, r.acs_index, r.binding, r.location, r.source, r.is_default, r.inserted_at FROM
         saml_acs_endpoints r JOIN saml_configs c ON c.id = r.saml_config_id JOIN applications a ON a.id =
         c.application_id ORDER BY r.id",
        "INSERT INTO saml_acs_endpoints (saml_config_id, acs_index, binding, location, source, is_default,
         inserted_at) VALUES ((SELECT c.id FROM saml_configs c JOIN applications a ON a.id = c.application_id
         WHERE a.slug = :application), :acsIndex, :binding, :location, :source, :isDefault, :insertedAt)",
    ),
    crate::backup::Table::new(
        "samlSpCertificates",
        "SamlSpCertificate",
        "application certUse pem fingerprint algorithm validFrom validTo source note addedBy droppedFromMetadataAt
         insertedAt",
        "SELECT a.slug, r.cert_use, r.pem, r.fingerprint, r.algorithm, r.valid_from, r.valid_to, r.source,
         r.note, r.added_by, r.dropped_from_metadata_at, r.inserted_at FROM saml_sp_certificates r JOIN
         saml_configs c ON c.id = r.saml_config_id JOIN applications a ON a.id = c.application_id ORDER BY
         r.id",
        "INSERT INTO saml_sp_certificates (saml_config_id, cert_use, pem, fingerprint, algorithm, valid_from,
         valid_to, source, note, added_by, dropped_from_metadata_at, inserted_at) VALUES ((SELECT c.id FROM
         saml_configs c JOIN applications a ON a.id = c.application_id WHERE a.slug = :application),
         :certUse, :pem, :fingerprint, :algorithm, :validFrom, :validTo, :source, :note, :addedBy,
         :droppedFromMetadataAt, :insertedAt)",
    ),
    crate::backup::Table::new(
        "samlSigningKeys",
        "SamlSigningKey",
        "application status pemCertificate privateKeyPkcs8:sealed signatureAlgorithm digestAlgorithm fingerprint
         validFrom validTo insertedAt",
        "SELECT a.slug, r.status, r.pem_certificate, r.dek_id, r.material_ciphertext, r.signature_algorithm,
         r.digest_algorithm, r.fingerprint, r.valid_from, r.valid_to, r.inserted_at FROM saml_signing_keys r
         JOIN saml_configs c ON c.id = r.saml_config_id JOIN applications a ON a.id = c.application_id ORDER
         BY r.id",
        "INSERT INTO saml_signing_keys (saml_config_id, status, pem_certificate, dek_id, material_ciphertext,
         signature_algorithm, digest_algorithm, fingerprint, valid_from, valid_to, inserted_at) VALUES
         ((SELECT c.id FROM saml_configs c JOIN applications a ON a.id = c.application_id WHERE a.slug =
         :application), :status, :pemCertificate, :dekId, :materialCiphertext, :signatureAlgorithm,
         :digestAlgorithm, :fingerprint, :validFrom, :validTo, :insertedAt)",
    )
    .sealed(KeyName::SamlSigningKeyEncryptionKey, ":dekId", ":materialCiphertext"),
    crate::backup::Table::new(
        "samlAttributeMappings",
        "SamlAttributeMapping",
        "application sourceAttribute samlAttributeName insertedAt",
        "SELECT a.slug, r.source_attribute, r.saml_attribute_name, r.inserted_at FROM saml_attribute_mappings
         r JOIN saml_configs c ON c.id = r.saml_config_id JOIN applications a ON a.id = c.application_id
         ORDER BY r.id",
        "INSERT INTO saml_attribute_mappings (saml_config_id, source_attribute, saml_attribute_name,
         inserted_at) VALUES ((SELECT c.id FROM saml_configs c JOIN applications a ON a.id = c.application_id
         WHERE a.slug = :application), :sourceAttribute, :samlAttributeName, :insertedAt)",
    ),
];

/// Whether the PKCS#8 key and the SubjectPublicKeyInfo are the two halves of one pair: a probe signed by the one
/// verifies under the other (the backup validator). `jca` is a stored signature algorithm (`SHA256withRSA`);
/// the error says why the material cannot be read.
pub fn key_pair_matches(pkcs8: &[u8], spki: &[u8], jca: &str) -> Result<bool, String> {
    const PROBE: &[u8] = b"idp-backup-key-check";
    let named = SigningAlgorithm::ALL
        .iter()
        .find(|algorithm| algorithm.names().1.eq_ignore_ascii_case(jca))
        .ok_or_else(|| format!("{jca} Signature not available"))?;
    // Any digest proves the pair, and SHA-1 cannot be signed with here.
    let algorithm = match named.sig_alg() {
        SigAlg::RsaSha1 => SigAlg::RsaSha256,
        other => other,
    };
    let key = key_type(Der(spki).expect(TAG_SEQUENCE)?.content)?;
    let signed = sign_with(pkcs8, algorithm, EcdsaFormat::Der, PROBE).map_err(|error| error.to_string())?;
    Ok(verifier(algorithm, &key).is_some_and(|v| UnparsedPublicKey::new(v, spki).verify(PROBE, &signed).is_ok()))
}

#[cfg(test)]
mod tests {
    use std::sync::OnceLock;

    use super::*;

    const NOW: &str = "2026-11-14T01:05:00Z";
    const SP: &str = "https://sp.example.com/metadata";
    const SSO_URL: &str = "https://acme.idp.test/saml/app/sso";

    fn now() -> Ts {
        Ts::parse(NOW).unwrap()
    }

    fn golden(name: &str) -> String {
        let path = format!("{}/tests/fixtures/java/golden/saml/{name}", env!("CARGO_MANIFEST_DIR"));
        std::fs::read_to_string(path).unwrap()
    }

    fn signing_key(algorithm: SigningAlgorithm) -> SigningKey {
        let generated = generate_key(algorithm, "test-sp", now()).unwrap();
        SigningKey::new(generated.pkcs8, generated.certificate).unwrap()
    }

    /// The SP's key in most tests: EC, because generating it is instant.
    fn sp_key() -> &'static SigningKey {
        static KEY: OnceLock<SigningKey> = OnceLock::new();
        KEY.get_or_init(|| signing_key(SigningAlgorithm::EcdsaP256Sha256))
    }

    fn rsa_key() -> &'static SigningKey {
        static KEY: OnceLock<SigningKey> = OnceLock::new();
        KEY.get_or_init(|| signing_key(SigningAlgorithm::Rsa2048Sha256))
    }

    fn other_key() -> &'static SigningKey {
        static KEY: OnceLock<SigningKey> = OnceLock::new();
        KEY.get_or_init(|| signing_key(SigningAlgorithm::EcdsaP256Sha256))
    }

    fn authn_request_xml(attributes: &str, children: &str) -> String {
        format!(
            "<samlp:AuthnRequest xmlns:samlp=\"{SAMLP_NS}\" xmlns:saml=\"{SAML_NS}\" ID=\"_req1\" Version=\"2.0\" IssueInstant=\"{NOW}\" {attributes}><saml:Issuer>{SP}</saml:Issuer>{children}</samlp:AuthnRequest>"
        )
    }

    fn signed(xml: &str, key: &SigningKey) -> Element {
        let mut root = xml::parse(xml).unwrap();
        sign_enveloped(&mut root, key).unwrap();
        xml::parse(&root.to_xml()).unwrap()
    }

    fn config() -> SamlConfig {
        SamlConfig {
            id: 7,
            application_id: 3,
            entity_id: SP.into(),
            require_signed_authn_request: false,
            allow_idp_initiated: false,
            default_relay_state: None,
            nameid_source: "email".into(),
            nameid_format: NAMEID_FORMATS[0].1.into(),
            sign_scope: SignScope::Assertion,
            mfa_context_class: MfaContextClass::RefedsMfa,
            encryption_enabled: false,
            encryption_scope: None,
            encryption_key_transport: None,
            encryption_data_algorithm: None,
            slo_enabled: true,
            slo_sp_url: Some("https://sp.example.com/slo".into()),
            slo_sp_binding: Some(SloBinding::Redirect),
            slo_sign_logout_request: true,
            slo_sign_logout_response: true,
            slo_require_signed_logout_request: true,
            slo_require_signed_logout_response: true,
            metadata_source_type: None,
            metadata_source_url: None,
            metadata_auto_refresh: false,
            metadata_last_refreshed_at: None,
            metadata_last_refresh_status: None,
            inserted_at: now(),
            updated_at: now(),
        }
    }

    fn acs(index: i32, location: &str, is_default: bool) -> AcsEndpoint {
        AcsEndpoint {
            id: index as i64 + 1,
            saml_config_id: 7,
            acs_index: index,
            binding: AcsBinding::Post,
            location: location.into(),
            source: EndpointSource::Manual,
            is_default,
            inserted_at: now(),
        }
    }

    /// Validates like the SSO flow does and returns the detail of the refusal, or the ACS location.
    fn validate(
        xml: &str,
        config: &SamlConfig,
        raw_query: Option<&str>,
        anchors: &[Certificate],
    ) -> Result<String, String> {
        let endpoints = [
            acs(0, "https://sp.example.com/acs", true),
            acs(1, "https://sp.example.com/acs2", false),
        ];
        let parsed = parse_authn_request(xml).map_err(|r| r.detail)?;
        let validation = Validation {
            config,
            anchors,
            expected_destination: SSO_URL,
            raw_query,
            now: now(),
        };
        authn_request(&parsed, &validation).map_err(|r| r.detail)?;
        resolve_acs(&parsed, &endpoints)
            .map(|e| e.location.clone())
            .map_err(|r| r.detail)
    }

    // ---- cross-verification with Java -------------------------------------------------------------------

    fn java_certificate() -> Certificate {
        let metadata = xml::parse(&golden("idp-metadata.xml")).unwrap();
        Certificate::from_pem(&metadata.descendants(DS_NS, "X509Certificate")[0].text()).unwrap()
    }

    #[test]
    fn should_validate_the_java_signed_assertion_with_the_java_metadata_certificate() {
        // given
        let response = xml::parse(&golden("saml-response.xml")).unwrap();
        let assertion = response.descendants(SAML_NS, "Assertion")[0];
        let signature = root_signatures(assertion)[0];
        // when
        let is_valid = validates(assertion, signature, &java_certificate());
        let claims = signature_claims(signature).unwrap();
        let with_other_key = validates(assertion, signature, &sp_key().certificate);
        // then
        assert!(is_valid);
        assert!(!with_other_key);
        assert_eq!(
            root_reference(&claims.references, assertion.attr("ID").unwrap()),
            Ok(())
        );
    }

    #[test]
    fn should_reproduce_the_digest_java_computed_over_the_assertion() {
        // given
        let response = xml::parse(&golden("saml-response.xml")).unwrap();
        let assertion = response.descendants(SAML_NS, "Assertion")[0];
        let signature = root_signatures(assertion)[0];
        let c14n = C14n {
            omit: Some(signature),
            ..C14n::default()
        };
        // when
        let digest = STANDARD.encode(Digest::Sha256.hash(&c14n.canonicalize(assertion)));
        // then
        assert_eq!(digest, signature.descendants(DS_NS, "DigestValue")[0].text());
    }

    #[test]
    fn should_refuse_the_java_assertion_once_it_is_tampered_with() {
        // given
        let tampered = golden("saml-response.xml").replace("user@acme.test", "owner@acme.test");
        let response = xml::parse(&tampered).unwrap();
        let assertion = response.descendants(SAML_NS, "Assertion")[0];
        // when
        let is_valid = validates(assertion, root_signatures(assertion)[0], &java_certificate());
        // then
        assert!(!is_valid);
    }

    #[test]
    fn should_read_the_certificate_java_generated() {
        // given
        let certificate = java_certificate();
        // when
        let reread = Certificate::from_pem(&certificate.pem()).unwrap();
        // then
        assert_eq!(certificate.key, KeyType::Rsa);
        assert_eq!(certificate.signature_algorithm, Some(SigAlg::RsaSha256));
        assert_eq!(certificate.not_before, Ts::parse("2026-11-14T01:04:25Z").unwrap());
        assert_eq!(certificate.not_after, Ts::parse("2028-11-13T01:04:25Z").unwrap());
        assert_eq!(
            certificate.fingerprint(),
            "90:a9:fd:e8:30:78:34:19:fb:24:1f:14:da:ec:11:21:f7:63:25:c6:bb:dd:26:82:56:31:52:5a:8f:e7:50:51"
        );
        assert_eq!(reread, certificate);
        assert!(certificate.pem().starts_with(
            "-----BEGIN CERTIFICATE-----\nMIICqDCCAZCgAwIBAgIINLhjxEsgiLwwDQYJKoZIhvcNAQELBQAwFDESMBAGA1UE\n"
        ));
    }

    #[test]
    fn should_publish_metadata_as_java_formats_it() {
        // given
        let pem = java_certificate().pem();
        let spec = IdpMetadata {
            entity_id: "http://acme.idp.localhost:8080/saml/demo-saml",
            sso_url: "http://acme.idp.localhost:8080/saml/demo-saml/sso",
            slo_url: None,
            want_authn_requests_signed: false,
            nameid_format: NAMEID_FORMATS[0].1,
            signing_certs_pem: vec![&pem],
        };
        // when
        let metadata = build_idp_metadata(&spec).unwrap();
        // then
        assert_eq!(metadata.trim_end(), golden("idp-metadata.xml").trim_end());
    }

    #[test]
    fn should_list_the_next_certificate_and_the_logout_endpoints() {
        // given
        let (active, next) = (sp_key().certificate.pem(), other_key().certificate.pem());
        let spec = IdpMetadata {
            entity_id: "https://idp/saml/a&b",
            sso_url: "https://idp/saml/app/sso",
            slo_url: Some("https://idp/saml/app/logout"),
            want_authn_requests_signed: true,
            nameid_format: NAMEID_FORMATS[1].1,
            signing_certs_pem: vec![&active, &next],
        };
        // when
        let root = xml::parse(&build_idp_metadata(&spec).unwrap()).unwrap();
        let none = build_idp_metadata(&IdpMetadata {
            signing_certs_pem: vec![],
            ..spec
        });
        // then
        assert_eq!(root.attr("entityID"), Some("https://idp/saml/a&b"));
        assert_eq!(root.descendants(MD_NS, "KeyDescriptor").len(), 2);
        assert_eq!(root.descendants(MD_NS, "SingleLogoutService").len(), 2);
        assert_eq!(
            root.descendants(MD_NS, "IDPSSODescriptor")[0].attr("WantAuthnRequestsSigned"),
            Some("true")
        );
        assert!(none.unwrap_err().to_string().contains("at least one signing cert"));
    }

    // ---- X.509 and keys ---------------------------------------------------------------------------------

    #[test]
    fn should_generate_a_self_signed_certificate_for_every_offered_algorithm() {
        // given
        let offered = SigningAlgorithm::ALL
            .iter()
            .filter(|a| **a != SigningAlgorithm::Rsa2048Sha1);
        for algorithm in offered {
            // when
            let key = generate_key(*algorithm, "demo-saml", now()).unwrap();
            let certificate = &key.certificate;
            let mut outer = Der(Der(&certificate.der).expect(TAG_SEQUENCE).unwrap().content);
            let tbs = outer.expect(TAG_SEQUENCE).unwrap().whole;
            outer.expect(TAG_SEQUENCE).unwrap();
            let self_signature = &outer.expect(TAG_BIT_STRING).unwrap().content[1..];
            // then
            assert_eq!(
                certificate.signature_algorithm,
                Some(algorithm.sig_alg()),
                "{algorithm:?}"
            );
            assert_eq!(certificate.not_before, now());
            assert_eq!(certificate.not_after, now().plus(KEY_VALIDITY));
            assert!(
                verifies(algorithm.sig_alg(), certificate, tbs, self_signature),
                "{algorithm:?}"
            );
            assert_eq!(
                key.algorithm.digest_label(),
                algorithm.label().rsplit(' ').next().unwrap()
            );
        }
    }

    #[test]
    fn should_say_why_a_sha1_key_cannot_be_generated() {
        // given
        let algorithm = SigningAlgorithm::parse("RSA_2048_SHA1").unwrap();
        // when
        let refused = generate_key(algorithm, "demo", now()).err().unwrap();
        // then
        assert!(
            format!("{refused:#}").contains("RSA signing with SHA-1 is not available"),
            "{refused:#}"
        );
    }

    #[test]
    fn should_refuse_what_is_not_a_certificate() {
        // given
        let inputs = [
            "",
            "not a certificate",
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----",
            "MAA=",
        ];
        // when
        let errors: Vec<_> = inputs
            .iter()
            .map(|pem| Certificate::from_pem(pem).unwrap_err())
            .collect();
        // then
        assert!(
            errors
                .iter()
                .all(|e| e.starts_with("Not a valid PEM X.509 certificate")),
            "{errors:?}"
        );
    }

    #[test]
    fn should_trust_a_certificate_only_while_valid_and_published() {
        // given
        let row = |from: Option<&str>, to: Option<&str>, dropped: Option<&str>| SpCertificate {
            id: 1,
            saml_config_id: 7,
            cert_use: CertificateUse::Signing,
            pem: String::new(),
            fingerprint: String::new(),
            algorithm: None,
            valid_from: from.map(|t| Ts::parse(t).unwrap()),
            valid_to: to.map(|t| Ts::parse(t).unwrap()),
            source: CertificateSource::Manual,
            note: None,
            added_by: None,
            dropped_from_metadata_at: dropped.map(|t| Ts::parse(t).unwrap()),
            inserted_at: now(),
        };
        let cases = [
            row(None, None, None),
            row(Some(NOW), Some(NOW), None),
            row(Some("2026-11-14T01:05:01Z"), None, None),
            row(None, Some("2026-11-14T01:04:59Z"), None),
            row(None, None, Some("2026-01-01T00:00:00Z")),
        ];
        // when
        let trusted = cases.map(|c| is_trusted_now(&c, now()));
        // then
        assert_eq!(trusted, [true, true, false, false, false]);
        assert_eq!(
            is_trusted_now::RULES,
            ["still_in_metadata", "already_valid", "not_expired"]
        );
    }

    // ---- XML-DSig ---------------------------------------------------------------------------------------

    #[test]
    fn should_verify_its_own_enveloped_signature_for_every_key_algorithm() {
        // given
        let algorithms = [
            SigningAlgorithm::Rsa2048Sha256,
            SigningAlgorithm::Rsa2048Sha512,
            SigningAlgorithm::EcdsaP256Sha256,
            SigningAlgorithm::EcdsaP384Sha384,
            SigningAlgorithm::EcdsaP521Sha512,
        ];
        for algorithm in algorithms {
            let key = signing_key(algorithm);
            // when
            let root = signed(&authn_request_xml("", ""), &key);
            let verified = verify_root_signature(&root, &[other_key().certificate.clone(), key.certificate.clone()]);
            let children: Vec<&str> = root.elements().map(|e| e.local.as_str()).collect();
            // then
            assert_eq!(verified, Ok(true), "{algorithm:?}");
            assert_eq!(children, ["Issuer", "Signature"]);
            assert_eq!(
                root.descendants(DS_NS, "SignatureMethod")[0].attr("Algorithm"),
                Some(algorithm.sig_alg().uri())
            );
            assert_eq!(
                root.descendants(DS_NS, "DigestMethod")[0].attr("Algorithm"),
                Some(algorithm.sig_alg().digest().uri())
            );
        }
    }

    #[test]
    fn should_not_verify_with_an_untrusted_certificate_or_after_tampering() {
        // given
        let root = signed(&authn_request_xml("", ""), sp_key());
        let tampered = xml::parse(&root.to_xml().replace(SP, "https://evil.example.com")).unwrap();
        let trusted = [sp_key().certificate.clone()];
        // when
        let untrusted = verify_root_signature(&root, &[other_key().certificate.clone()]);
        let no_anchor = verify_root_signature(&root, &[]);
        let after_tampering = verify_root_signature(&tampered, &trusted);
        // then
        assert_eq!(
            (untrusted, no_anchor, after_tampering),
            (Ok(false), Ok(false), Ok(false))
        );
    }

    #[test]
    fn should_ignore_the_key_info_of_the_message() {
        // given: the attacker signs with their own key and ships their own certificate in KeyInfo
        let root = signed(&authn_request_xml("", ""), other_key());
        // when
        let verified = verify_root_signature(&root, &[sp_key().certificate.clone()]);
        // then
        assert_eq!(verified, Ok(false));
        assert!(root.to_xml().contains(&base64_mime(&other_key().certificate.der)[..60]));
    }

    #[test]
    fn should_refuse_signatures_that_are_not_exactly_one_under_the_root() {
        // given
        let once = signed(&authn_request_xml("", ""), sp_key());
        let signature = root_signatures(&once)[0].clone();
        let mut twice = once.clone();
        twice.children.push(Node::Element(signature.clone()));
        let mut nested = xml::parse(&authn_request_xml("", "<samlp:Extensions/>")).unwrap();
        let Some(Node::Element(extensions)) = nested.children.last_mut() else {
            panic!()
        };
        extensions.children.push(Node::Element(signature.clone()));
        let mut both = once.clone();
        let Some(Node::Element(issuer)) = both.children.first_mut() else {
            panic!()
        };
        issuer.children.push(Node::Element(signature));
        let no_id = xml::parse(&once.to_xml().replace("ID=\"_req1\"", "")).unwrap();
        let anchors = [sp_key().certificate.clone()];
        // when
        let details: Vec<String> = [twice, nested, both, no_id]
            .iter()
            .map(|root| verify_root_signature(root, &anchors).unwrap_err().detail)
            .collect();
        // then
        assert_eq!(
            details,
            [
                "More than one ds:Signature under the root element",
                "ds:Signature found outside the root element",
                "ds:Signature found outside the root element",
                "Signed root element has no ID attribute",
            ]
        );
        assert_eq!(
            root_signature_placement::RULES,
            [
                "at_most_one_under_root",
                "none_outside_root",
                "one_under_root",
                "root_has_id"
            ]
        );
    }

    #[test]
    fn should_refuse_a_reference_that_is_not_the_root() {
        // given: signature wrapping — the signature covers some other element, or the whole document by ""
        let anchors = [sp_key().certificate.clone()];
        let xml = signed(&authn_request_xml("", ""), sp_key()).to_xml();
        let empty_uri = xml::parse(&xml.replace("URI=\"#_req1\"", "URI=\"\"")).unwrap();
        let other_id = xml::parse(&xml.replace("URI=\"#_req1\"", "URI=\"#_other\"")).unwrap();
        let second = "<Reference xmlns=\"http://www.w3.org/2000/09/xmldsig#\" URI=\"#x\"/></SignedInfo>";
        let two = xml::parse(&xml.replace("</SignedInfo>", second)).unwrap();
        // when
        let details: Vec<String> = [empty_uri, other_id, two]
            .iter()
            .map(|root| verify_root_signature(root, &anchors).unwrap_err().detail)
            .collect();
        // then
        assert_eq!(
            details,
            [
                "Signature reference must target the root element #_req1, got: ",
                "Signature reference must target the root element #_req1, got: #_other",
                "Signature must contain exactly one reference, has 2",
            ]
        );
    }

    #[test]
    fn should_refuse_sha1_and_shapes_other_than_enveloped_exclusive_c14n() {
        // given
        let root = signed(&authn_request_xml("", ""), sp_key());
        let signature = root_signatures(&root)[0];
        let claims = signature_claims(signature).unwrap();
        let reference = reference_claims(claims.references[0]).unwrap();
        let anchor = &sp_key().certificate;
        let check = |s: &SignatureClaims<'_>, r: &ReferenceClaims| enveloped_signature(&root, s, r, anchor, &[]);
        let with_transforms = |transforms: &[&str]| ReferenceClaims {
            transforms: transforms.iter().map(|t| t.to_string()).collect(),
            prefixes: Vec::new(),
            digest: reference.digest,
            digest_value: reference.digest_value.clone(),
        };
        // when
        let verdicts = [
            check(&claims, &reference),
            check(
                &SignatureClaims {
                    canonicalization: "http://www.w3.org/TR/2001/REC-xml-c14n-20010315",
                    ..signature_claims(signature).unwrap()
                },
                &reference,
            ),
            check(
                &SignatureClaims {
                    method: "http://www.w3.org/2001/04/xmldsig-more#rsa-md5",
                    ..signature_claims(signature).unwrap()
                },
                &reference,
            ),
            check(
                &SignatureClaims {
                    method: SigAlg::RsaSha1.uri(),
                    ..signature_claims(signature).unwrap()
                },
                &reference,
            ),
            check(&claims, &with_transforms(&[ENVELOPED])),
            check(&claims, &with_transforms(&[EXC_C14N, ENVELOPED])),
            check(
                &claims,
                &with_transforms(&[ENVELOPED, "http://www.w3.org/TR/1999/REC-xpath-19991116", EXC_C14N]),
            ),
            check(
                &claims,
                &ReferenceClaims {
                    digest: Some(Digest::Sha1),
                    ..with_transforms(&[ENVELOPED, EXC_C14N])
                },
            ),
            check(
                &claims,
                &ReferenceClaims {
                    digest_value: vec![0; 32],
                    ..with_transforms(&[ENVELOPED, EXC_C14N])
                },
            ),
            enveloped_signature(&root, &claims, &reference, &other_key().certificate, &[]),
        ];
        // then
        assert_eq!(
            verdicts,
            [
                Ok(()),
                Err("CanonicalizationMethod is not exclusive c14n"),
                Err("SignatureMethod is not supported"),
                Err("SHA-1 signatures are not accepted"),
                Err("Transforms are not enveloped-signature then exclusive c14n"),
                Err("Transforms are not enveloped-signature then exclusive c14n"),
                Err("Transforms are not enveloped-signature then exclusive c14n"),
                Err("DigestMethod is not SHA-256, SHA-384 or SHA-512"),
                Err("DigestValue does not match the signed element"),
                Err("SignatureValue does not verify with this certificate"),
            ]
        );
        assert_eq!(
            enveloped_signature::RULES,
            [
                "signed_info_is_exclusive_c14n",
                "signature_method_is_known",
                "signature_is_not_sha1",
                "transforms_are_enveloped_c14n",
                "digest_is_sha2",
                "digest_matches",
                "signature_verifies",
            ]
        );
    }

    #[test]
    fn should_honour_an_inclusive_namespaces_prefix_list() {
        // given: a signature whose reference keeps `xs`, which only an attribute value uses
        let xml = format!(
            "<samlp:LogoutRequest xmlns:samlp=\"{SAMLP_NS}\" xmlns:xs=\"{XS_NS}\" xmlns:xsi=\"{XSI_NS}\" ID=\"_r\" Version=\"2.0\"><samlp:Extensions xsi:type=\"xs:string\"/></samlp:LogoutRequest>"
        );
        let mut root = xml::parse(&xml).unwrap();
        let prefixes = vec!["xs".to_string()];
        let inclusive = C14n {
            inclusive_prefixes: &prefixes,
            ..C14n::default()
        };
        let digest = STANDARD.encode(Digest::Sha256.hash(&inclusive.canonicalize(&root)));
        let transform = algorithm("Transform", EXC_C14N)
            .with_child(Element::new("ec:InclusiveNamespaces", EXC_C14N).with_attr("PrefixList", "xs"));
        let signed_info = ds("SignedInfo")
            .with_child(algorithm("CanonicalizationMethod", EXC_C14N))
            .with_child(algorithm("SignatureMethod", sp_key().algorithm.uri()))
            .with_child(
                ds("Reference")
                    .with_attr("URI", "#_r")
                    .with_child(
                        ds("Transforms")
                            .with_child(algorithm("Transform", ENVELOPED))
                            .with_child(transform),
                    )
                    .with_child(algorithm("DigestMethod", Digest::Sha256.uri()))
                    .with_child(ds("DigestValue").with_text(&digest)),
            );
        let value = sp_key()
            .sign(EcdsaFormat::Raw, &C14n::default().canonicalize(&signed_info))
            .unwrap();
        root.children.push(Node::Element(
            ds("Signature")
                .with_child(signed_info)
                .with_child(ds("SignatureValue").with_text(&STANDARD.encode(value))),
        ));
        let root = xml::parse(&root.to_xml()).unwrap();
        // when
        let verified = verify_root_signature(&root, &[sp_key().certificate.clone()]);
        let exclusive_digest =
            STANDARD.encode(Digest::Sha256.hash(&C14n::default().canonicalize(&xml::parse(&xml).unwrap())));
        // then
        assert_eq!(verified, Ok(true));
        assert_ne!(digest, exclusive_digest);
    }

    // ---- encodings and the redirect binding -------------------------------------------------------------

    #[test]
    fn should_decode_both_bindings() {
        // given
        let xml = authn_request_xml("", "");
        // when
        let redirect = decode_message(Binding::Redirect, Some(&deflate_base64(&xml)));
        let post = decode_message(Binding::Post, Some(&format!("{}\r\n", base64_mime(xml.as_bytes()))));
        // then
        assert_eq!(redirect.as_ref(), Ok(&xml));
        assert_eq!(post, Ok(xml));
    }

    #[test]
    fn should_bound_the_transport_before_doing_any_work() {
        // given
        let oversized = "A".repeat(MAX_ENCODED_BYTES + 1);
        let bomb = deflate_base64(&"A".repeat(MAX_INFLATED_BYTES + 1));
        let at_cap = deflate_base64(&"A".repeat(MAX_INFLATED_BYTES));
        let truncated =
            STANDARD.encode(&miniz_oxide::deflate::compress_to_vec(authn_request_xml("", "").as_bytes(), 6)[..40]);
        let details = |binding, encoded: Option<&str>| decode_message(binding, encoded).unwrap_err().detail;
        // when
        let refusals = [
            details(Binding::Redirect, None),
            details(Binding::Post, Some("  ")),
            details(Binding::Post, Some(&oversized)),
            details(Binding::Post, Some("AAAAA")),
            details(Binding::Redirect, Some(&bomb)),
            details(Binding::Redirect, Some(&truncated)),
            details(Binding::Redirect, Some("////")),
        ];
        // then
        assert_eq!(
            refusals,
            [
                "SAMLRequest is empty",
                "SAMLRequest is empty",
                "SAMLRequest exceeds 64 KiB encoded: 65537 bytes",
                "SAMLRequest is not valid base64",
                "SAMLRequest inflated past 131072 bytes; aborting",
                "SAMLRequest DEFLATE stream is truncated",
                "SAMLRequest is not valid DEFLATE data",
            ]
        );
        assert!(decode_message(Binding::Redirect, Some(&at_cap)).is_ok());
        assert_eq!(transport_bounds::RULES, ["not_empty", "at_most_64k_bytes"]);
    }

    #[test]
    fn should_encode_and_decode_urls_as_java_does() {
        // given
        let value = "a b+c/d=e&f*g~h.é";
        // when
        let encoded = url_encode(value);
        // then
        assert_eq!(encoded, "a+b%2Bc%2Fd%3De%26f*g%7Eh.%C3%A9");
        assert_eq!(url_decode(&encoded).unwrap(), value);
        assert_eq!(
            url_decode("%zz").unwrap_err().detail,
            "Query parameter has a broken percent escape"
        );
        assert_eq!(
            url_decode("abc%2").unwrap_err().detail,
            "Query parameter has a broken percent escape"
        );
    }

    #[test]
    fn should_verify_a_redirect_signature_over_the_raw_query() {
        for key in [sp_key(), rsa_key()] {
            // given
            let query = redirect_query(MessageType::Request, "ZmFrZQ==", Some("relay state"), Some(key)).unwrap();
            let anchors = [key.certificate.clone()];
            let tampered = query.replace("relay+state", "other+state");
            // The same query with one escape spelled in lower case decodes equally but is other octets.
            let respelled = query.replace("%3D%3D", "%3d%3d");
            let unsigned = redirect_query(MessageType::Request, "ZmFrZQ==", None, None).unwrap();
            // when
            let verdicts = [
                redirect_signature_verifies(MessageType::Request, &query, &anchors),
                redirect_signature_verifies(MessageType::Request, &tampered, &anchors),
                redirect_signature_verifies(MessageType::Request, &respelled, &anchors),
                redirect_signature_verifies(MessageType::Response, &query, &anchors),
                redirect_signature_verifies(MessageType::Request, &query, &[other_key().certificate.clone()]),
                redirect_signature_verifies(MessageType::Request, &query, &[]),
                redirect_signature_verifies(MessageType::Request, &unsigned, &anchors),
            ];
            // then
            assert_eq!(
                verdicts,
                [
                    Ok(true),
                    Ok(false),
                    Ok(false),
                    Ok(false),
                    Ok(false),
                    Ok(false),
                    Ok(false)
                ]
            );
            assert!(query.starts_with("SAMLRequest=ZmFrZQ%3D%3D&RelayState=relay+state&SigAlg=http%3A%2F%2F"));
            assert!(has_redirect_signature(Some(&query)) && !has_redirect_signature(Some(&unsigned)));
        }
    }

    #[test]
    fn should_emit_a_der_encoded_ecdsa_signature_on_the_redirect_binding() {
        // given
        let query = redirect_query(MessageType::Response, "ZmFrZQ==", None, Some(sp_key())).unwrap();
        // when
        let pairs = raw_pairs(&query).unwrap();
        let signature = STANDARD
            .decode(url_decode(raw_value(&pairs, "Signature").unwrap()).unwrap())
            .unwrap();
        // then: a DER SEQUENCE of two INTEGERs, not the 64-byte r ‖ s concatenation XML-DSig uses
        assert_eq!(signature[0], TAG_SEQUENCE);
        assert_eq!(signature[1] as usize, signature.len() - 2);
        assert_eq!(signature[2], TAG_INTEGER);
        assert_ne!(signature.len(), 64);
        assert_eq!(
            ecdsa_raw_to_der(&[0x80, 0x01]),
            Some(vec![TAG_SEQUENCE, 7, TAG_INTEGER, 2, 0, 0x80, TAG_INTEGER, 1, 1])
        );
        assert_eq!(ecdsa_raw_to_der(&[1, 2, 3]), None);
    }

    #[test]
    fn should_refuse_duplicate_parameters_and_sha1_on_inbound_queries() {
        // given
        let anchors = [rsa_key().certificate.clone()];
        let sha1 = format!(
            "SAMLRequest=x&SigAlg={}&Signature=AAAA",
            url_encode(SigAlg::RsaSha1.uri())
        );
        let verify = |query: &str| {
            redirect_signature_verifies(MessageType::Request, query, &anchors)
                .unwrap_err()
                .detail
        };
        // when
        let refusals = [
            verify("SAMLRequest=a&SAMLRequest=b&SigAlg=x&Signature=y"),
            verify("SAMLRequest=a&SigAlg=x&Signature=y&Signature=z"),
            verify(&sha1),
            verify("SAMLRequest=x&SigAlg=urn%3Aunknown&Signature=AAAA"),
            verify("SAMLRequest=x&SigAlg=urn%3Aunknown&Signature=%21%21"),
        ];
        // then
        assert_eq!(
            refusals,
            [
                "Duplicate query parameter: SAMLRequest",
                "Duplicate query parameter: Signature",
                "Unsupported SigAlg: http://www.w3.org/2000/09/xmldsig#rsa-sha1",
                "Unsupported SigAlg: urn:unknown",
                "Signature parameter is not valid base64",
            ]
        );
        assert_eq!(raw_pairs("a=1&b&c=&").unwrap(), [("a", "1"), ("b", ""), ("c", "")]);
        assert_eq!(
            ["%53AMLRequest=a&SAMLRequest=b", "SAMLRequest=a&Relay+State=b"]
                .map(|query| raw_pairs(query).unwrap_err().detail),
            [
                "Query parameter name is not in its plain form: %53AMLRequest",
                "Query parameter name is not in its plain form: Relay+State"
            ]
        );
        assert_eq!(
            redirect_parameters(MessageType::Response, Some("SAMLResponse=a%2Bb&RelayState=x+y")).unwrap(),
            (Some("a+b".to_string()), Some("x y".to_string()))
        );
        assert_eq!(append_query("https://sp/slo", "a=1"), "https://sp/slo?a=1");
        assert_eq!(append_query("https://sp/slo?x=1", "a=1"), "https://sp/slo?x=1&a=1");
    }

    // ---- AuthnRequest -----------------------------------------------------------------------------------

    #[test]
    fn should_parse_an_authn_request() {
        // given
        let minimal = authn_request_xml("", "");
        let full = authn_request_xml(
            "Destination=\"https://idp/sso\" AssertionConsumerServiceURL=\"https://sp/acs\" ForceAuthn=\"true\" IsPassive=\"true\"",
            "",
        );
        let indexed = authn_request_xml("AssertionConsumerServiceIndex=\"2\"", "");
        // when
        let (minimal, full, indexed) = (
            parse_authn_request(&minimal).unwrap(),
            parse_authn_request(&full).unwrap(),
            parse_authn_request(&indexed).unwrap(),
        );
        // then
        assert_eq!(
            (minimal.id.as_str(), minimal.issuer.as_str(), minimal.issue_instant),
            ("_req1", SP, now())
        );
        assert_eq!(
            (minimal.destination, minimal.acs_url, minimal.acs_index),
            (None, None, None)
        );
        assert_eq!((minimal.force_authn, minimal.is_passive), (false, false));
        assert_eq!(minimal.requested, RequestedAuthnContext::none());
        assert_eq!(full.destination.as_deref(), Some("https://idp/sso"));
        assert_eq!(full.acs_url.as_deref(), Some("https://sp/acs"));
        assert_eq!((full.force_authn, full.is_passive), (true, true));
        assert_eq!(indexed.acs_index, Some(2));
    }

    #[test]
    fn should_refuse_a_malformed_authn_request() {
        // given
        let valid = authn_request_xml("", "");
        let cases = [
            valid.replace("samlp:AuthnRequest", "samlp:LogoutRequest"),
            valid.replace(SAMLP_NS, "urn:other"),
            valid.replace("Version=\"2.0\"", "Version=\"1.1\""),
            valid.replace("ID=\"_req1\"", "ID=\" \""),
            valid.replace(&format!("<saml:Issuer>{SP}</saml:Issuer>"), ""),
            valid.replace(NOW, "yesterday"),
            authn_request_xml("AssertionConsumerServiceIndex=\"one\"", ""),
            format!("<!DOCTYPE x [<!ENTITY e \"v\">]>{valid}"),
            "<AuthnRequest/>".to_string(),
        ];
        // when
        let details: Vec<String> = cases
            .iter()
            .map(|xml| parse_authn_request(xml).unwrap_err().detail)
            .collect();
        // then
        assert_eq!(
            details,
            [
                "Expected samlp:AuthnRequest root, got {urn:oasis:names:tc:SAML:2.0:protocol}LogoutRequest",
                "Expected samlp:AuthnRequest root, got {urn:other}AuthnRequest",
                "Unsupported SAML version: 1.1",
                "AuthnRequest is missing required attribute ID",
                "AuthnRequest has no saml:Issuer",
                "IssueInstant is not an ISO instant: yesterday",
                "AssertionConsumerServiceIndex is not an integer: one",
                "AuthnRequest is not well-formed XML: DOCTYPE is not allowed",
                "Expected samlp:AuthnRequest root, got {null}AuthnRequest",
            ]
        );
        assert_eq!(message_root::RULES, ["is_the_expected_element", "version_2_0"]);
    }

    fn requested_xml(comparison: &str, refs: &str) -> String {
        authn_request_xml(
            "",
            &format!("<samlp:RequestedAuthnContext {comparison}>{refs}</samlp:RequestedAuthnContext>"),
        )
    }

    fn class_ref(uri: &str) -> String {
        format!("<saml:AuthnContextClassRef>{uri}</saml:AuthnContextClassRef>")
    }

    #[test]
    fn should_read_the_requested_authentication_context() {
        // given
        let mfa = SECOND_FACTOR_TIER[0];
        let declaration = "<saml:AuthnContextDeclRef>urn:decl</saml:AuthnContextDeclRef>";
        let parse = |xml: String| parse_authn_request(&xml).map(|r| r.requested).map_err(|r| r.detail);
        let classes = |comparison, refs: &[&str]| RequestedAuthnContext {
            comparison,
            are_classes: true,
            refs: refs.iter().map(|r| r.to_string()).collect(),
        };
        // when
        let in_order = parse(requested_xml(
            "",
            &format!("{}{}", class_ref(mfa), class_ref(PASSWORD_CLASS)),
        ));
        let minimum = parse(requested_xml("Comparison=\"minimum\"", declaration));
        let blanks = parse(requested_xml(
            "",
            &format!("{}{}", class_ref("  "), class_ref(UNSPECIFIED_CLASS)),
        ));
        let nested = parse(authn_request_xml(
            "",
            &format!(
                "<samlp:Extensions>{}</samlp:Extensions>",
                requested_xml("", &class_ref(mfa))
            ),
        ));
        let unknown = parse(requested_xml("Comparison=\"strongest\"", &class_ref(mfa)));
        let both = parse(requested_xml("", &format!("{}{declaration}", class_ref(mfa))));
        let seventeen = parse(requested_xml("", &class_ref(mfa).repeat(17)));
        // then
        assert_eq!(in_order, Ok(classes(Comparison::Exact, &[mfa, PASSWORD_CLASS])));
        assert_eq!(
            minimum,
            Ok(RequestedAuthnContext {
                comparison: Comparison::Minimum,
                are_classes: false,
                refs: vec!["urn:decl".into()]
            })
        );
        assert_eq!(blanks, Ok(RequestedAuthnContext::none()));
        assert_eq!(nested, Ok(RequestedAuthnContext::none()));
        assert_eq!(
            unknown.unwrap_err(),
            "RequestedAuthnContext Comparison is not exact, minimum, maximum or better: strongest"
        );
        assert_eq!(
            both.unwrap_err(),
            format!("RequestedAuthnContext names both class and declaration references: [{mfa}] and [urn:decl]")
        );
        assert_eq!(
            seventeen.unwrap_err(),
            "RequestedAuthnContext names more than 16 references"
        );
    }

    #[test]
    fn should_validate_an_authn_request_in_javas_order() {
        // given
        let unsigned = config();
        let required = SamlConfig {
            require_signed_authn_request: true,
            ..config()
        };
        let destination = format!("Destination=\"{SSO_URL}\"");
        let ok = |result: Result<String, String>| result.unwrap();
        let detail = |result: Result<String, String>| result.unwrap_err();
        // when / then: resolution of the ACS endpoint
        assert_eq!(
            ok(validate(&authn_request_xml("", ""), &unsigned, None, &[])),
            "https://sp.example.com/acs"
        );
        assert_eq!(
            ok(validate(
                &authn_request_xml("AssertionConsumerServiceURL=\"https://sp.example.com/acs2\"", ""),
                &unsigned,
                None,
                &[]
            )),
            "https://sp.example.com/acs2"
        );
        assert_eq!(
            ok(validate(
                &authn_request_xml("AssertionConsumerServiceIndex=\"1\"", ""),
                &unsigned,
                None,
                &[]
            )),
            "https://sp.example.com/acs2"
        );
        assert!(detail(validate(&authn_request_xml("AssertionConsumerServiceURL=\"https://evil.example.com/acs\"", ""), &unsigned, None, &[]))
            .starts_with("Unregistered ACS URL: https://evil.example.com/acs (HTTP_POST endpoints registered: https://sp.example.com/acs, https://sp.example.com/acs2)."));
        assert!(
            detail(validate(
                &authn_request_xml("AssertionConsumerServiceURL=\"https://sp.example.com/acs/\"", ""),
                &unsigned,
                None,
                &[]
            ))
            .starts_with("Unregistered ACS URL")
        );
        assert!(
            detail(validate(
                &authn_request_xml("AssertionConsumerServiceIndex=\"9\"", ""),
                &unsigned,
                None,
                &[]
            ))
            .starts_with("Unknown ACS index: 9")
        );
        assert_eq!(
            detail(validate(
                &authn_request_xml(
                    "AssertionConsumerServiceIndex=\"1\" AssertionConsumerServiceURL=\"https://sp.example.com/acs\"",
                    ""
                ),
                &unsigned,
                None,
                &[]
            )),
            "AuthnRequest carries both AssertionConsumerServiceURL and Index"
        );
        // issuer, destination, freshness
        assert!(detail(validate(&authn_request_xml("", "").replace(SP, "https://other.example.com"), &unsigned, None, &[]))
            .starts_with("AuthnRequest issuer https://other.example.com does not match the configured SP entity ID https://sp.example.com/metadata."));
        assert!(detail(validate(&authn_request_xml("Destination=\"https://other.idp.test/saml/app/sso\"", ""), &unsigned, None, &[]))
            .starts_with("AuthnRequest was sent to https://other.idp.test/saml/app/sso but this application's SSO URL is https://acme.idp.test/saml/app/sso."));
        assert!(
            detail(validate(&authn_request_xml("", ""), &required, None, &[]))
                .starts_with("AuthnRequest has no Destination, which signed requests must carry")
        );
        assert!(detail(validate(&authn_request_xml("", "").replace(NOW, "2026-11-14T00:59:59Z"), &unsigned, None, &[]))
            .starts_with("AuthnRequest IssueInstant 2026-11-14T00:59:59Z is more than 5 minutes away from our time 2026-11-14T01:05:00Z."));
        assert!(
            detail(validate(
                &authn_request_xml("", "").replace(NOW, "2026-11-14T01:10:01Z"),
                &unsigned,
                None,
                &[]
            ))
            .contains("more than 5 minutes away")
        );
        assert!(
            validate(
                &authn_request_xml("", "").replace(NOW, "2026-11-14T01:00:00Z"),
                &unsigned,
                None,
                &[]
            )
            .is_ok()
        );
        assert!(
            validate(
                &authn_request_xml("", "").replace(NOW, "2026-11-14T01:10:00.000Z"),
                &unsigned,
                None,
                &[]
            )
            .is_ok()
        );
        // signature
        let anchors = [sp_key().certificate.clone()];
        let request = authn_request_xml(&destination, "");
        let embedded = signed(&request, sp_key()).to_xml();
        let query = redirect_query(
            MessageType::Request,
            &deflate_base64(&request),
            Some("rs"),
            Some(sp_key()),
        )
        .unwrap();
        let foreign_query = redirect_query(
            MessageType::Request,
            &deflate_base64(&request),
            Some("rs"),
            Some(other_key()),
        )
        .unwrap();
        assert!(
            detail(validate(&request, &required, None, &anchors)).starts_with(&format!(
                "AuthnRequest from {SP} is unsigned, but the application requires signed AuthnRequests."
            ))
        );
        assert!(detail(validate(&embedded, &required, None, &[])).starts_with(&format!(
            "AuthnRequest from {SP} is signed, but the application has no valid SP signing certificate"
        )));
        assert!(
            detail(validate(&request, &required, Some(&foreign_query), &anchors)).starts_with(&format!(
                "AuthnRequest from {SP} is signed with a key that matches none of the 1 SP signing certificate(s)"
            ))
        );
        assert!(validate(&request, &required, Some(&query), &anchors).is_ok());
        assert!(validate(&embedded, &required, None, &anchors).is_ok());
        // A POST-bound request re-encoded across the login redirect: no query signature, the embedded one holds.
        assert!(validate(&embedded, &required, Some("SAMLRequest=x&RelayState=rs"), &anchors).is_ok());
        assert!(validate(&signed(&request, other_key()).to_xml(), &unsigned, None, &anchors).is_ok());
        assert_eq!(
            authn_request::RULES,
            [
                "issuer_is_the_sp",
                "destination_present_when_signature_required",
                "destination_is_this_sso_url",
                "issued_within_five_minutes",
                "signed_by_a_pinned_sp_certificate",
                "names_one_acs_at_most",
            ]
        );
    }

    #[test]
    fn should_refuse_a_request_without_a_default_post_endpoint() {
        // given
        let parsed = parse_authn_request(&authn_request_xml("", "")).unwrap();
        let artifact = AcsEndpoint {
            binding: AcsBinding::Artifact,
            ..acs(0, "https://sp/artifact", true)
        };
        // when
        let refused = resolve_acs(&parsed, &[artifact, acs(1, "https://sp/acs", false)])
            .unwrap_err()
            .detail;
        let by_url = resolve_acs(
            &parse_authn_request(&authn_request_xml("AssertionConsumerServiceURL=\"https://sp/x\"", "")).unwrap(),
            &[],
        );
        // then
        assert!(
            refused.starts_with("AuthnRequest names no ACS URL and the application has no default HTTP_POST ACS URL.")
        );
        assert!(
            by_url
                .unwrap_err()
                .detail
                .contains("(HTTP_POST endpoints registered: none)")
        );
    }

    // ---- requested classes ------------------------------------------------------------------------------

    fn requested(comparison: Comparison, refs: &[&str]) -> RequestedAuthnContext {
        RequestedAuthnContext {
            comparison,
            are_classes: true,
            refs: refs.iter().map(|r| r.to_string()).collect(),
        }
    }

    #[test]
    fn should_answer_requested_classes_as_java_does() {
        // given
        const REFEDS: &str = "https://refeds.org/profile/mfa";
        const MICROSOFT: &str = "http://schemas.microsoft.com/claims/multipleauthn";
        const INTERNET: &str = "urn:oasis:names:tc:SAML:2.0:ac:classes:InternetProtocolPassword";
        let (refeds, microsoft, password_only) = (
            MfaContextClass::RefedsMfa,
            MfaContextClass::MicrosoftMultipleAuthn,
            MfaContextClass::PasswordProtectedTransport,
        );
        let none = RequestedAuthnContext::none();
        // (request, application class, multi-factor session) → class; then whether a second factor is demanded
        let cases = [
            (none.clone(), microsoft, false, PASSWORD_CLASS, false),
            (none, microsoft, true, MICROSOFT, false),
            (
                requested(Comparison::Exact, &[PASSWORD_CLASS]),
                refeds,
                true,
                PASSWORD_CLASS,
                false,
            ),
            (
                requested(Comparison::Exact, &[MICROSOFT]),
                refeds,
                true,
                MICROSOFT,
                true,
            ),
            (
                requested(Comparison::Exact, &[REFEDS, PASSWORD_CLASS]),
                microsoft,
                false,
                PASSWORD_CLASS,
                false,
            ),
            (
                requested(Comparison::Exact, &[REFEDS, PASSWORD_CLASS]),
                microsoft,
                true,
                REFEDS,
                false,
            ),
            (
                requested(Comparison::Minimum, &[PASSWORD_CLASS]),
                refeds,
                true,
                PASSWORD_CLASS,
                false,
            ),
            (
                requested(Comparison::Minimum, &[PASSWORD_CLASS, MICROSOFT]),
                refeds,
                true,
                MICROSOFT,
                false,
            ),
            (requested(Comparison::Minimum, &[REFEDS]), microsoft, true, REFEDS, true),
            (
                requested(Comparison::Maximum, &[REFEDS, PASSWORD_CLASS]),
                microsoft,
                true,
                REFEDS,
                false,
            ),
            (
                requested(Comparison::Maximum, &[REFEDS, PASSWORD_CLASS]),
                microsoft,
                false,
                PASSWORD_CLASS,
                false,
            ),
            (
                requested(Comparison::Maximum, &[REFEDS]),
                microsoft,
                false,
                PASSWORD_CLASS,
                false,
            ),
            (
                requested(Comparison::Better, &[PASSWORD_CLASS]),
                password_only,
                true,
                REFEDS,
                true,
            ),
            (
                requested(Comparison::Better, &[PASSWORD_CLASS]),
                microsoft,
                true,
                MICROSOFT,
                true,
            ),
            (
                requested(Comparison::Exact, &[PASSWORD_TIER[3]]),
                refeds,
                true,
                PASSWORD_TIER[3],
                false,
            ),
            (
                requested(Comparison::Exact, &[INTERNET, PASSWORD_CLASS]),
                refeds,
                false,
                PASSWORD_CLASS,
                false,
            ),
        ];
        for (request, application_class, is_multi_factor, expected, demands) in cases {
            // when
            let answered = request.class_for(application_class, is_multi_factor);
            // then
            assert_eq!(answered, expected, "{request:?}");
            assert_eq!(request.demands_second_factor(), demands, "{request:?}");
            assert_eq!(request.unmet_reason(), None, "{request:?}");
        }
        let declaration = RequestedAuthnContext {
            are_classes: false,
            ..requested(Comparison::Exact, &[PASSWORD_CLASS])
        };
        assert_eq!(
            requested(Comparison::Exact, &[INTERNET]).unmet_reason().unwrap(),
            format!("none of the requested authentication contexts is one this IdP asserts: [{INTERNET}]")
        );
        assert!(declaration.unmet_reason().unwrap().starts_with("none of the requested"));
        assert_eq!(
            requested(Comparison::Better, &[REFEDS]).unmet_reason().unwrap(),
            format!("nothing this IdP asserts is stronger than [{REFEDS}]")
        );
    }

    // ---- gates ------------------------------------------------------------------------------------------

    fn open_gates() -> Gates {
        Gates {
            app_active: true,
            allow_idp_initiated: true,
            context_unmet: None,
            signed_in: true,
            passive: false,
            reauth_required: false,
            lacks_second_factor: false,
            enrolment_blocks: Some(false),
            delegation: Delegation::Own,
            has_access: true,
        }
    }

    #[test]
    fn should_run_the_sso_gates_in_javas_order() {
        // given: every gate closed at once, then opened one by one from the top
        let closed = Gates {
            app_active: false,
            allow_idp_initiated: false,
            context_unmet: Some("unmet".into()),
            signed_in: false,
            passive: true,
            reauth_required: true,
            lacks_second_factor: true,
            enrolment_blocks: Some(true),
            delegation: Delegation::Choose,
            has_access: false,
        };
        let steps: [fn(&mut Gates); 9] = [
            |g| g.app_active = true,
            |g| g.context_unmet = None,
            |g| g.passive = false,
            |g| g.signed_in = true,
            |g| g.reauth_required = false,
            |g| g.lacks_second_factor = false,
            |g| g.enrolment_blocks = Some(false),
            |g| g.delegation = Delegation::Own,
            |g| g.has_access = true,
        ];
        // when
        let mut gates = closed;
        let mut decisions = vec![sso_gate(&gates)];
        for open in steps {
            open(&mut gates);
            decisions.push(sso_gate(&gates));
        }
        // then
        assert_eq!(
            decisions,
            [
                Gate::Disabled,
                Gate::NoAuthnContext,
                Gate::NoPassive,
                Gate::Login { reauthenticate: false },
                Gate::Login { reauthenticate: true },
                Gate::SecondFactor,
                Gate::Enrolment,
                Gate::ChooseAccount,
                Gate::NoAccess,
                Gate::Issue,
            ]
        );
        assert_eq!(
            sso_gate::RULES,
            [
                "application_is_active",
                "requested_context_is_met",
                "passive_request_has_session",
                "signed_in",
                "fresh_when_force_authn",
                "second_factor_is_proved",
                "factor_is_enrolled",
                "account_is_chosen",
                "has_group_access",
            ]
        );
    }

    #[test]
    fn should_answer_no_passive_where_a_passive_request_would_need_a_page() {
        // given
        let passive = Gates {
            passive: true,
            ..open_gates()
        };
        // when
        let decisions = [
            sso_gate(&Gates {
                lacks_second_factor: true,
                ..Gates {
                    passive: true,
                    ..open_gates()
                }
            }),
            sso_gate(&Gates {
                enrolment_blocks: Some(true),
                ..Gates {
                    passive: true,
                    ..open_gates()
                }
            }),
            sso_gate(&Gates {
                signed_in: false,
                ..Gates {
                    passive: true,
                    ..open_gates()
                }
            }),
            sso_gate(&passive),
        ];
        // then
        assert_eq!(
            decisions,
            [Gate::NoPassive, Gate::NoPassive, Gate::NoPassive, Gate::Issue]
        );
    }

    #[test]
    fn should_ask_the_enrolment_policy_only_when_the_gates_before_it_hold() {
        // given
        let unasked = || Gates {
            enrolment_blocks: None,
            ..open_gates()
        };
        // when
        let decisions = [
            sso_gate(&unasked()),
            sso_gate(&Gates {
                passive: true,
                ..unasked()
            }),
            sso_gate(&Gates {
                lacks_second_factor: true,
                ..unasked()
            }),
            sso_gate(&Gates {
                signed_in: false,
                has_access: false,
                ..unasked()
            }),
        ];
        // then
        assert_eq!(
            decisions,
            [
                Gate::AskEnrolment,
                Gate::AskEnrolment,
                Gate::SecondFactor,
                Gate::Login { reauthenticate: false }
            ]
        );
    }

    #[test]
    fn should_run_the_launch_gates_in_javas_order() {
        // given
        let cases = [
            Gates {
                app_active: false,
                allow_idp_initiated: false,
                ..open_gates()
            },
            Gates {
                allow_idp_initiated: false,
                lacks_second_factor: true,
                ..open_gates()
            },
            Gates {
                lacks_second_factor: true,
                has_access: false,
                ..open_gates()
            },
            Gates {
                delegation: Delegation::Choose,
                has_access: false,
                ..open_gates()
            },
            Gates {
                has_access: false,
                ..open_gates()
            },
            open_gates(),
        ];
        // when
        let decisions = cases.map(|g| launch_gate(&g));
        // then
        assert_eq!(
            decisions,
            [
                Gate::Disabled,
                Gate::NotIdpInitiated,
                Gate::SecondFactor,
                Gate::ChooseAccount,
                Gate::NoAccess,
                Gate::Issue
            ]
        );
    }

    // ---- subject ----------------------------------------------------------------------------------------

    fn values(verified_email: Option<&str>) -> attributes::AttributeValues {
        attributes::AttributeValues {
            user_id: 42,
            external_id: "ext-1".into(),
            login: "ada".into(),
            verified_email: verified_email.map(str::to_string),
            first_name: Some("Ada".into()),
            last_name: None,
            custom: [("department", "R&D"), ("empty", " ")]
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .into(),
        }
    }

    fn mapping(source: &str, name: &str) -> AttributeMapping {
        AttributeMapping {
            id: 1,
            saml_config_id: 7,
            source_attribute: source.into(),
            saml_attribute_name: name.into(),
            inserted_at: now(),
        }
    }

    #[test]
    fn should_resolve_the_subject_from_built_in_and_custom_attributes() {
        // given
        let source = values(Some("ada@acme.test"));
        let mappings = [
            mapping("lastName", "sn"),
            mapping("department", "dept"),
            mapping("firstName", "givenName"),
            mapping("empty", "blank"),
            mapping("missing", "absent"),
            mapping("email", "mail"),
            mapping("id", "uid"),
        ];
        // when
        let by_email = resolve_subject(&source, "email", &mappings).unwrap();
        let name_ids: Vec<String> = ["login", "externalId", "id", "department"]
            .iter()
            .map(|source_name| resolve_subject(&source, source_name, &[]).unwrap().nameid)
            .collect();
        // then
        assert_eq!(by_email.nameid, "ada@acme.test");
        assert_eq!(
            by_email.attributes,
            [
                ("dept", "R&D"),
                ("givenName", "Ada"),
                ("mail", "ada@acme.test"),
                ("uid", "42")
            ]
            .map(|(name, value)| (name.to_string(), value.to_string()))
        );
        assert_eq!(name_ids, ["ada", "ext-1", "42", "R&D"]);
    }

    #[test]
    fn should_never_assert_an_unverified_email() {
        // given: anyone can claim an arbitrary address on /profile/email
        let source = values(None);
        // when
        let as_nameid = resolve_subject(&source, "email", &[]).err().unwrap();
        let as_attribute = resolve_subject(&source, "login", &[mapping("email", "mail")]).unwrap();
        // then
        assert_eq!(
            as_nameid.detail,
            "nameid_source 'email' resolves to no value for user ada"
        );
        assert_eq!(
            as_nameid.user_message,
            "Your account is missing the 'email' value this application requires for sign-in. Complete your profile or contact your administrator."
        );
        assert!(as_attribute.attributes.is_empty());
    }

    #[test]
    fn should_add_every_role_as_one_multi_valued_attribute() {
        // given
        let subject = Subject {
            nameid: "ada".into(),
            attributes: vec![("mail".into(), "a@b".into())],
        };
        // when
        let with = with_roles(&subject, vec!["admin".into(), "dev".into()]);
        let without = with_roles(&subject, Vec::new());
        // then
        assert_eq!(
            with[1],
            ("role".to_string(), vec!["admin".to_string(), "dev".to_string()])
        );
        assert_eq!(without.len(), 1);
        assert_eq!(session_index(7).len(), 65);
        assert_eq!(session_index(7), session_index(7));
        assert_ne!(session_index(7), session_index(8));
    }

    // ---- Response ---------------------------------------------------------------------------------------

    fn response_spec(sign_scope: SignScope, encryption: Option<Encryption>) -> ResponseSpec {
        ResponseSpec {
            envelope: Envelope {
                idp_entity_id: "https://acme.idp.test/saml/app".into(),
                acs_url: "https://sp.example.com/acs".into(),
                in_response_to: Some("_req1".into()),
                now: Ts::parse("2026-11-14T01:05:00.396234885Z").unwrap(),
                sign_scope,
            },
            sp_entity_id: SP.into(),
            nameid_format: NAMEID_FORMATS[0].1.into(),
            nameid_value: "ada@acme.test".into(),
            attributes: vec![
                ("email".into(), vec!["ada@acme.test".into()]),
                ("role".into(), vec!["a<b".into(), "c".into()]),
            ],
            session_index: session_index(1),
            authn_context_class: PASSWORD_CLASS.into(),
            authn_instant: Ts::parse("2026-11-14T01:00:00Z").unwrap(),
            encryption,
        }
    }

    /// The element names of a document in document order, signatures collapsed to their name.
    fn shape(element: &Element, out: &mut Vec<String>) {
        out.push(format!("{}:{}", element.prefix, element.local));
        if element.is(DS_NS, "Signature") {
            return;
        }
        element.elements().for_each(|child| shape(child, out));
    }

    #[test]
    fn should_build_a_response_shaped_like_the_java_one_element_for_element() {
        // given
        let java = xml::parse(&golden("saml-response.xml")).unwrap();
        let spec = ResponseSpec {
            attributes: Vec::new(),
            ..response_spec(SignScope::Assertion, None)
        };
        // when
        let xml = build_response(&spec, rsa_key()).unwrap();
        let rust = xml::parse(&xml).unwrap();
        let (mut java_shape, mut rust_shape) = (Vec::new(), Vec::new());
        shape(&java, &mut java_shape);
        shape(&rust, &mut rust_shape);
        let attribute_names = |root: &Element| -> Vec<Vec<String>> {
            let mut all = vec![root];
            all.extend(root.descendants(SAML_NS, "Assertion"));
            all.extend(root.descendants(SAML_NS, "SubjectConfirmationData"));
            all.extend(root.descendants(SAML_NS, "Conditions"));
            all.extend(root.descendants(SAML_NS, "AuthnStatement"));
            all.extend(root.descendants(DS_NS, "Reference"));
            all.iter()
                .map(|e| e.attrs.iter().map(|a| a.local.clone()).collect())
                .collect()
        };
        // then
        assert_eq!(rust_shape, java_shape);
        assert_eq!(attribute_names(&rust), attribute_names(&java));
        assert!(xml.starts_with("<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" Destination=\"https://sp.example.com/acs\" ID=\"_"));
        assert!(xml.contains("InResponseTo=\"_req1\" IssueInstant=\"2026-11-14T01:05:00.396Z\" Version=\"2.0\"><saml:Issuer xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\">"));
        assert!(xml.contains("<Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><SignedInfo><CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/>"));
        assert!(
            xml.contains("&#13;\n"),
            "long base64 values are wrapped with CRLF as the JDK does"
        );
        assert!(
            xml.contains(
                "NotBefore=\"2026-11-14T01:04:30.396Z\" NotOnOrAfter=\"2026-11-14T01:10:00.396Z\""
            )
        );
        assert!(xml.contains("AuthnInstant=\"2026-11-14T01:00:00.000Z\""));
    }

    fn assertion_of(response: &Element) -> &Element {
        response.children_named(SAML_NS, "Assertion").next().unwrap()
    }

    #[test]
    fn should_sign_what_the_scope_says() {
        // given
        let anchors = [sp_key().certificate.clone()];
        for (scope, signs_assertion, signs_response) in [
            (SignScope::Assertion, true, false),
            (SignScope::Response, false, true),
            (SignScope::Both, true, true),
        ] {
            // when
            let xml = build_response(&response_spec(scope, None), sp_key()).unwrap();
            let response = xml::parse(&xml).unwrap();
            let assertion = assertion_of(&response);
            // then: each signature verifies on its own, the Response one over the signed assertion
            assert_eq!(has_root_signature(assertion), signs_assertion, "{scope:?}");
            assert_eq!(has_root_signature(&response), signs_response, "{scope:?}");
            if signs_assertion {
                assert!(
                    validates(assertion, root_signatures(assertion)[0], &anchors[0]),
                    "{scope:?}"
                );
            }
            if signs_response {
                assert!(
                    validates(&response, root_signatures(&response)[0], &anchors[0]),
                    "{scope:?}"
                );
            }
        }
    }

    #[test]
    fn should_name_a_uri_attribute_in_the_uri_format_and_a_word_in_the_basic_one() {
        // given
        let values = ["ada@acme.test".to_string()];
        // when
        let uri = attribute(
            "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress",
            &values,
        );
        let word = attribute("email", &values);
        // then
        assert_eq!(uri.attr("NameFormat"), Some(ATTRNAME_FORMAT_URI));
        assert_eq!(word.attr("NameFormat"), Some(ATTRNAME_FORMAT_BASIC));
    }

    #[test]
    fn should_carry_subject_conditions_and_multi_valued_attributes() {
        // given
        let spec = response_spec(SignScope::Assertion, None);
        // when
        let response = xml::parse(&build_response(&spec, sp_key()).unwrap()).unwrap();
        let assertion = assertion_of(&response);
        let text = |local: &str| assertion.descendants(SAML_NS, local)[0].text();
        let values: Vec<String> = assertion
            .descendants(SAML_NS, "AttributeValue")
            .iter()
            .map(|v| v.text())
            .collect();
        let value = assertion.descendants(SAML_NS, "AttributeValue")[0];
        let unsolicited = ResponseSpec {
            envelope: Envelope {
                in_response_to: None,
                ..spec.envelope.clone()
            },
            attributes: Vec::new(),
            ..spec.clone()
        };
        let unsolicited = xml::parse(&build_response(&unsolicited, sp_key()).unwrap()).unwrap();
        // then
        assert_eq!(text("NameID"), "ada@acme.test");
        assert_eq!(text("Audience"), SP);
        assert_eq!(text("AuthnContextClassRef"), PASSWORD_CLASS);
        assert_eq!(text("Issuer"), "https://acme.idp.test/saml/app");
        assert_eq!(values, ["ada@acme.test", "a<b", "c"]);
        assert_eq!(
            value.decls,
            [
                ("xs".to_string(), XS_NS.to_string()),
                ("xsi".to_string(), XSI_NS.to_string())
            ]
        );
        assert_eq!(value.attrs[0].value, "xs:string");
        assert_eq!(
            assertion.descendants(SAML_NS, "SubjectConfirmationData")[0].attr("Recipient"),
            Some("https://sp.example.com/acs")
        );
        assert_eq!(
            assertion.descendants(SAML_NS, "AuthnStatement")[0].attr("SessionIndex"),
            Some(session_index(1).as_str())
        );
        assert_eq!(
            response.descendants(SAMLP_NS, "StatusCode")[0].attr("Value"),
            Some(STATUS_SUCCESS)
        );
        assert_eq!(unsolicited.attr("InResponseTo"), None);
        assert_eq!(
            unsolicited.descendants(SAML_NS, "SubjectConfirmationData")[0].attr("InResponseTo"),
            None
        );
        assert!(unsolicited.descendants(SAML_NS, "AttributeStatement").is_empty());
    }

    #[test]
    fn should_answer_a_failure_with_a_status_and_no_assertion() {
        // given
        let envelope = |scope| Envelope {
            sign_scope: scope,
            ..response_spec(SignScope::Assertion, None).envelope
        };
        // when
        let unsigned =
            xml::parse(&build_error_response(&envelope(SignScope::Assertion), Failure::NoPassive, sp_key()).unwrap())
                .unwrap();
        let signed =
            xml::parse(&build_error_response(&envelope(SignScope::Both), Failure::RequestDenied, sp_key()).unwrap())
                .unwrap();
        let codes: Vec<&str> = signed
            .descendants(SAMLP_NS, "StatusCode")
            .iter()
            .filter_map(|c| c.attr("Value"))
            .collect();
        // then
        assert!(unsigned.descendants(SAML_NS, "Assertion").is_empty());
        assert!(!has_root_signature(&unsigned));
        assert_eq!(
            unsigned.descendants(SAMLP_NS, "StatusCode")[1].attr("Value"),
            Some("urn:oasis:names:tc:SAML:2.0:status:NoPassive")
        );
        assert_eq!(
            codes,
            [STATUS_RESPONDER, "urn:oasis:names:tc:SAML:2.0:status:RequestDenied"]
        );
        assert_eq!(
            verify_root_signature(&signed, &[sp_key().certificate.clone()]),
            Ok(true)
        );
        assert_eq!(signed.attr("InResponseTo"), Some("_req1"));
    }

    // ---- XML-Enc ----------------------------------------------------------------------------------------

    /// What an SP does with `xenc:EncryptedData`: unwraps the key with its RSA key and opens the data.
    fn decrypt(encrypted: &Element, recipient: &SigningKey) -> String {
        let cipher_values = encrypted.descendants(XENC_NS, "CipherValue");
        let wrapped = STANDARD.decode(cipher_values[0].text()).unwrap();
        let sealed = STANDARD.decode(cipher_values[1].text()).unwrap();
        let methods = encrypted.descendants(XENC_NS, "EncryptionMethod");
        let oaep = match methods[1].attr("Algorithm").unwrap() {
            "http://www.w3.org/2009/xmlenc11#rsa-oaep" => &rsa::OAEP_SHA256_MGF1SHA256,
            "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p" => &rsa::OAEP_SHA1_MGF1SHA1,
            other => panic!("{other}"),
        };
        let private =
            rsa::OaepPrivateDecryptingKey::new(rsa::PrivateDecryptingKey::from_pkcs8(&recipient.pkcs8).unwrap())
                .unwrap();
        let mut key = vec![0; private.min_output_size()];
        let key = private.decrypt(oaep, &wrapped, &mut key, None).unwrap().to_vec();
        let data = DataEncryption::ALL
            .iter()
            .find(|a| Some(a.spec().1) == methods[0].attr("Algorithm"))
            .unwrap();
        let gcm = match data {
            DataEncryption::Aes128Gcm => &aead::AES_128_GCM,
            DataEncryption::Aes192Gcm => &aead::AES_192_GCM,
            DataEncryption::Aes256Gcm => &aead::AES_256_GCM,
            cbc => {
                let algorithm = if *cbc == DataEncryption::Aes128Cbc {
                    &cipher::AES_128
                } else {
                    &cipher::AES_256
                };
                let opening = cipher::PaddedBlockDecryptingKey::cbc_pkcs7(
                    cipher::UnboundCipherKey::new(algorithm, &key).unwrap(),
                )
                .unwrap();
                let mut body = sealed[16..].to_vec();
                let iv: [u8; 16] = sealed[..16].try_into().unwrap();
                let plain = opening
                    .decrypt(&mut body, cipher::DecryptionContext::Iv128(iv.into()))
                    .unwrap();
                return String::from_utf8(plain.to_vec()).unwrap();
            }
        };
        let opening = aead::LessSafeKey::new(aead::UnboundKey::new(gcm, &key).unwrap());
        let mut body = sealed[12..].to_vec();
        let nonce = aead::Nonce::try_assume_unique_for_key(&sealed[..12]).unwrap();
        let plain = opening.open_in_place(nonce, aead::Aad::empty(), &mut body).unwrap();
        String::from_utf8(plain.to_vec()).unwrap()
    }

    fn encryption(scope: EncryptionScope, data: DataEncryption, key_transport: KeyTransport) -> Encryption {
        Encryption {
            scope: Some(scope),
            recipient: rsa_key().certificate.clone(),
            data,
            key_transport,
        }
    }

    #[test]
    fn should_round_trip_every_data_and_key_transport_algorithm() {
        // given
        let target = saml("NameID")
            .with_attr("Format", "urn:x")
            .with_text("ada@acme.test & co");
        for data in DataEncryption::ALL {
            for key_transport in KeyTransport::ALL {
                // when
                let encrypted =
                    encrypt_element(&target, &encryption(EncryptionScope::NameId, *data, *key_transport)).unwrap();
                let reparsed = xml::parse(&encrypted.to_xml()).unwrap();
                // then
                assert_eq!(
                    decrypt(&reparsed, rsa_key()),
                    target.to_xml(),
                    "{data:?} {key_transport:?}"
                );
                assert_eq!(
                    reparsed.descendants(XENC11_NS, "MGF").len(),
                    usize::from(*key_transport == KeyTransport::RsaOaepSha256)
                );
                assert_eq!(reparsed.attr("Type"), Some("http://www.w3.org/2001/04/xmlenc#Element"));
                assert_eq!(
                    reparsed.descendants(DS_NS, "X509Certificate")[0].text(),
                    STANDARD.encode(&rsa_key().certificate.der)
                );
            }
        }
        assert_eq!(DataEncryption::from_stored(None), DataEncryption::Aes256Gcm);
        assert_eq!(
            DataEncryption::from_stored(Some("AES_128_CBC")),
            DataEncryption::Aes128Cbc
        );
        assert_eq!(KeyTransport::from_stored(Some("bogus")), KeyTransport::RsaOaepSha256);
        assert_eq!(
            KeyTransport::from_stored(Some("RSA_OAEP_MGF1P")),
            KeyTransport::RsaOaepMgf1p
        );
    }

    #[test]
    fn should_refuse_to_encrypt_to_a_certificate_that_is_not_rsa() {
        // given
        let to_ec = Encryption {
            recipient: sp_key().certificate.clone(),
            ..encryption(
                EncryptionScope::Assertion,
                DataEncryption::Aes256Gcm,
                KeyTransport::RsaOaepSha256,
            )
        };
        // when
        let refused = build_response(&response_spec(SignScope::Assertion, Some(to_ec)), sp_key()).unwrap_err();
        // then
        assert_eq!(
            refused.downcast_ref::<Refusal>().unwrap().detail,
            "SP encryption certificate must be RSA for RSA-OAEP key transport, got EC"
        );
    }

    #[test]
    fn should_encrypt_the_whole_assertion_after_signing_it() {
        // given
        let enc = encryption(
            EncryptionScope::Assertion,
            DataEncryption::Aes256Gcm,
            KeyTransport::RsaOaepSha256,
        );
        // when
        let response =
            xml::parse(&build_response(&response_spec(SignScope::Both, Some(enc)), sp_key()).unwrap()).unwrap();
        let encrypted = response.children_named(SAML_NS, "EncryptedAssertion").next().unwrap();
        let assertion = xml::parse(&decrypt(encrypted.elements().next().unwrap(), rsa_key())).unwrap();
        // then: no plaintext assertion, the signature travels sealed, the Response signature covers the ciphertext
        assert!(response.descendants(SAML_NS, "Assertion").is_empty());
        assert!(response.descendants(SAML_NS, "NameID").is_empty());
        assert!(validates(
            &assertion,
            root_signatures(&assertion)[0],
            &sp_key().certificate
        ));
        assert_eq!(
            verify_root_signature(&response, &[sp_key().certificate.clone()]),
            Ok(true)
        );
        assert_eq!(assertion.descendants(SAML_NS, "NameID")[0].text(), "ada@acme.test");
    }

    #[test]
    fn should_encrypt_the_name_id_or_the_attributes_before_signing() {
        // given
        let name_id = encryption(
            EncryptionScope::NameId,
            DataEncryption::Aes128Gcm,
            KeyTransport::RsaOaepSha256,
        );
        let attributes = encryption(
            EncryptionScope::Attributes,
            DataEncryption::Aes256Cbc,
            KeyTransport::RsaOaepMgf1p,
        );
        // when
        let with_id =
            xml::parse(&build_response(&response_spec(SignScope::Assertion, Some(name_id)), sp_key()).unwrap())
                .unwrap();
        let with_attributes =
            xml::parse(&build_response(&response_spec(SignScope::Assertion, Some(attributes)), sp_key()).unwrap())
                .unwrap();
        let encrypted_id = with_id.descendants(SAML_NS, "EncryptedID")[0];
        let encrypted_attributes = with_attributes.descendants(SAML_NS, "EncryptedAttribute");
        let names: Vec<String> = encrypted_attributes
            .iter()
            .map(|e| {
                xml::parse(&decrypt(e.elements().next().unwrap(), rsa_key()))
                    .unwrap()
                    .attr("Name")
                    .unwrap()
                    .to_string()
            })
            .collect();
        // then: the assertion signature covers the ciphertext
        assert!(with_id.descendants(SAML_NS, "NameID").is_empty());
        assert_eq!(with_id.descendants(SAML_NS, "Attribute").len(), 2);
        assert!(decrypt(encrypted_id.elements().next().unwrap(), rsa_key()).contains(">ada@acme.test</saml:NameID>"));
        assert!(with_attributes.descendants(SAML_NS, "Attribute").is_empty());
        assert_eq!(with_attributes.descendants(SAML_NS, "NameID").len(), 1);
        assert_eq!(names, ["email", "role"]);
        for response in [&with_id, &with_attributes] {
            let assertion = assertion_of(response);
            assert!(validates(
                assertion,
                root_signatures(assertion)[0],
                &sp_key().certificate
            ));
        }
    }

    // ---- logout messages --------------------------------------------------------------------------------

    fn slo_target(session_index: Option<&str>) -> SloTarget {
        SloTarget {
            session_row_id: 1,
            app_id: 3,
            app_slug: "app".into(),
            name_id: "ada@acme.test".into(),
            name_id_format: NAMEID_FORMATS[0].1.into(),
            session_index: session_index.map(str::to_string),
        }
    }

    #[test]
    fn should_build_logout_requests_it_can_parse_back() {
        // given
        let (idp, slo) = ("https://acme.idp.test/saml/app", "https://sp.example.com/slo");
        // when
        let (id, unscoped) = build_logout_request(idp, slo, &slo_target(None), now(), None).unwrap();
        let (_, scoped) = build_logout_request(idp, slo, &slo_target(Some("_idx")), now(), Some(sp_key())).unwrap();
        let (unscoped, scoped) = (
            parse_logout_request(&unscoped).unwrap(),
            parse_logout_request(&scoped).unwrap(),
        );
        // then
        assert_eq!(unscoped.id, id);
        assert_eq!(
            (unscoped.issuer.as_str(), unscoped.name_id.as_str()),
            (idp, "ada@acme.test")
        );
        assert_eq!(unscoped.destination.as_deref(), Some(slo));
        assert_eq!(
            (unscoped.session_index, scoped.session_index.as_deref()),
            (None, Some("_idx"))
        );
        assert!(!has_root_signature(&unscoped.root));
        assert_eq!(
            verify_root_signature(&scoped.root, &[sp_key().certificate.clone()]),
            Ok(true)
        );
    }

    #[test]
    fn should_say_partial_logout_when_other_sessions_remain() {
        // given
        let spec = |partial| LogoutResponseSpec {
            idp_entity_id: "https://acme.idp.test/saml/app",
            destination: "https://sp.example.com/slo",
            in_response_to: "_lr1",
            now: now(),
            partial,
        };
        // when
        let clean = parse_logout_response(&build_logout_response(&spec(false), None).unwrap()).unwrap();
        let partial = xml::parse(&build_logout_response(&spec(true), Some(sp_key())).unwrap()).unwrap();
        let codes: Vec<&str> = partial
            .descendants(SAMLP_NS, "StatusCode")
            .iter()
            .filter_map(|c| c.attr("Value"))
            .collect();
        // then
        assert_eq!(
            (clean.status_code.as_str(), clean.in_response_to.as_deref()),
            (STATUS_SUCCESS, Some("_lr1"))
        );
        assert_eq!(clean.issuer.as_deref(), Some("https://acme.idp.test/saml/app"));
        assert_eq!(codes, [STATUS_SUCCESS, STATUS_PARTIAL_LOGOUT]);
        assert_eq!(
            verify_root_signature(&partial, &[sp_key().certificate.clone()]),
            Ok(true)
        );
    }

    #[test]
    fn should_refuse_malformed_logout_messages() {
        // given
        let request = |body: &str| {
            format!(
                "<samlp:LogoutRequest xmlns:samlp=\"{SAMLP_NS}\" xmlns:saml=\"{SAML_NS}\" ID=\"_l\" Version=\"2.0\" IssueInstant=\"{NOW}\">{body}</samlp:LogoutRequest>"
            )
        };
        let response = |attributes: &str, body: &str| {
            format!(
                "<samlp:LogoutResponse xmlns:samlp=\"{SAMLP_NS}\" {attributes} Version=\"2.0\">{body}</samlp:LogoutResponse>"
            )
        };
        // when
        let requests = [request(""), request("<saml:Issuer>sp</saml:Issuer>")]
            .map(|xml| parse_logout_request(&xml).unwrap_err().detail);
        let responses = [
            response("ID=\"_r\"", ""),
            response("ID=\"_r\"", "<samlp:Status><samlp:StatusCode/></samlp:Status>"),
            response("", "<samlp:Status><samlp:StatusCode Value=\"x\"/></samlp:Status>"),
        ]
        .map(|xml| parse_logout_response(&xml).unwrap_err().detail);
        let without_issuer = parse_logout_response(&response(
            "ID=\"_r\"",
            "<samlp:Status><samlp:StatusCode Value=\"urn:x\"/></samlp:Status>",
        ))
        .unwrap();
        // then
        assert_eq!(
            requests,
            ["LogoutRequest has no saml:Issuer", "LogoutRequest has no saml:NameID"]
        );
        assert_eq!(
            responses,
            [
                "LogoutResponse has no samlp:StatusCode",
                "LogoutResponse StatusCode has no Value",
                "LogoutResponse is missing required attribute ID",
            ]
        );
        assert_eq!(
            (
                without_issuer.issuer,
                without_issuer.in_response_to,
                without_issuer.status_code.as_str()
            ),
            (None, None, "urn:x")
        );
    }

    fn logout_request_xml(attributes: &str) -> String {
        format!(
            "<samlp:LogoutRequest xmlns:samlp=\"{SAMLP_NS}\" xmlns:saml=\"{SAML_NS}\" ID=\"_l1\" Version=\"2.0\" IssueInstant=\"{NOW}\" {attributes}><saml:Issuer>{SP}</saml:Issuer><saml:NameID>ada@acme.test</saml:NameID></samlp:LogoutRequest>"
        )
    }

    #[test]
    fn should_validate_a_logout_request_for_the_binding_it_arrived_over() {
        // given
        const LOGOUT_URL: &str = "https://acme.idp.test/saml/app/logout";
        let anchors = [sp_key().certificate.clone()];
        let plain = logout_request_xml(&format!("Destination=\"{LOGOUT_URL}\""));
        let embedded = signed(&plain, sp_key()).to_xml();
        let query = redirect_query(MessageType::Request, &deflate_base64(&plain), None, Some(sp_key())).unwrap();
        let check = |xml: &str, config: &SamlConfig, binding: Binding, raw_query: Option<&str>| {
            let parsed = parse_logout_request(xml).unwrap();
            let signature = LogoutSignature {
                binding,
                kind: MessageType::Request,
                root: &parsed.root,
                raw_query,
                anchors: &anchors,
            };
            logout_request(&parsed, config, LOGOUT_URL, now(), &signature).map_err(|r| r.detail)
        };
        let (required, lenient) = (
            config(),
            SamlConfig {
                slo_require_signed_logout_request: false,
                ..config()
            },
        );
        // when / then
        assert_eq!(check(&embedded, &required, Binding::Post, None), Ok(()));
        assert_eq!(check(&plain, &required, Binding::Redirect, Some(&query)), Ok(()));
        assert_eq!(check(&logout_request_xml(""), &lenient, Binding::Post, None), Ok(()));
        // An embedded signature does not count on the redirect binding, nor a query signature on POST.
        assert!(
            check(&embedded, &required, Binding::Redirect, None)
                .unwrap_err()
                .contains("is unsigned, but the application requires signed LogoutRequests")
        );
        assert!(
            check(&plain, &required, Binding::Post, Some(&query))
                .unwrap_err()
                .contains("is unsigned")
        );
        assert!(
            check(&signed(&plain, other_key()).to_xml(), &required, Binding::Post, None)
                .unwrap_err()
                .contains("matches none of the 1 SP signing certificate(s)")
        );
        assert!(
            check(&logout_request_xml(""), &required, Binding::Post, None)
                .unwrap_err()
                .starts_with(&format!("LogoutRequest from {SP} has no Destination"))
        );
        assert!(
            check(
                &logout_request_xml("Destination=\"https://acme.idp.test/saml/other/logout\""),
                &lenient,
                Binding::Post,
                None
            )
            .unwrap_err()
            .starts_with("LogoutRequest was sent to")
        );
        assert!(
            check(&plain.replace(SP, "https://other"), &lenient, Binding::Post, None)
                .unwrap_err()
                .starts_with("LogoutRequest issuer https://other does not match")
        );
        assert!(
            check(
                &plain.replace(NOW, "2026-11-14T00:00:00Z"),
                &lenient,
                Binding::Post,
                None
            )
            .unwrap_err()
            .contains("more than 5 minutes away")
        );
        assert_eq!(
            logout_request::RULES,
            [
                "issuer_is_the_sp",
                "destination_present_when_signature_required",
                "destination_is_this_logout_url",
                "issued_within_five_minutes",
                "signed_by_a_pinned_sp_certificate",
            ]
        );
        assert_eq!(
            slo_configured(
                &SamlConfig {
                    slo_enabled: false,
                    ..config()
                },
                "app"
            )
            .unwrap_err()
            .detail
            .split('.')
            .next(),
            Some("The SP sent a LogoutRequest, but Single Logout is not enabled for application: slug=app")
        );
        assert!(
            slo_configured(
                &SamlConfig {
                    slo_sp_url: Some(" ".into()),
                    ..config()
                },
                "app"
            )
            .unwrap_err()
            .detail
            .starts_with("No SP SLO URL configured")
        );
    }

    #[test]
    fn should_accept_a_logout_response_only_for_the_pending_request() {
        // given
        let anchors = [sp_key().certificate.clone()];
        let cascade = Cascade {
            id: 5,
            user_id: 42,
            current_application_id: Some(3),
            current_request_id: Some("_lr1".into()),
            final_redirect: None,
            only_application_id: None,
            attempted: vec![1],
            session_index: None,
        };
        let response_xml = |in_response_to: &str, issuer: &str| {
            format!(
                "<samlp:LogoutResponse xmlns:samlp=\"{SAMLP_NS}\" xmlns:saml=\"{SAML_NS}\" ID=\"_r1\" Version=\"2.0\" InResponseTo=\"{in_response_to}\">{issuer}<samlp:Status><samlp:StatusCode Value=\"{STATUS_SUCCESS}\"/></samlp:Status></samlp:LogoutResponse>"
            )
        };
        let issuer = format!("<saml:Issuer>{SP}</saml:Issuer>");
        let check = |xml: &str, config: &SamlConfig| {
            let parsed = parse_logout_response(xml).unwrap();
            let signature = LogoutSignature {
                binding: Binding::Post,
                kind: MessageType::Response,
                root: &parsed.root,
                raw_query: None,
                anchors: &anchors,
            };
            logout_response(&parsed, config, &cascade, &signature).map_err(|r| r.detail)
        };
        let lenient = SamlConfig {
            slo_require_signed_logout_response: false,
            ..config()
        };
        // when / then
        assert_eq!(
            check(&signed(&response_xml("_lr1", &issuer), sp_key()).to_xml(), &config()),
            Ok(())
        );
        assert_eq!(check(&response_xml("_lr1", ""), &lenient), Ok(()));
        assert!(
            check(&response_xml("_lr1", ""), &config())
                .unwrap_err()
                .starts_with("LogoutResponse from the SP is unsigned")
        );
        assert!(
            check(
                &response_xml("_lr1", "<saml:Issuer>https://other</saml:Issuer>"),
                &lenient
            )
            .unwrap_err()
            .starts_with("LogoutResponse issuer https://other does not match")
        );
        assert!(
            check(&response_xml("_old", &issuer), &lenient)
                .unwrap_err()
                .starts_with(
                    "LogoutResponse InResponseTo _old does not answer the pending LogoutRequest _lr1 of cascade 5."
                )
        );
        assert_eq!(
            logout_response::RULES,
            [
                "issuer_is_the_sp_when_named",
                "signed_by_a_pinned_sp_certificate",
                "answers_the_pending_request"
            ]
        );
    }

    // ---- SP metadata ------------------------------------------------------------------------------------

    fn sp_metadata(descriptor: &str, id: &str) -> String {
        format!(
            "<md:EntityDescriptor xmlns:md=\"{MD_NS}\" xmlns:ds=\"{DS_NS}\" {id} entityID=\"{SP}\"><md:SPSSODescriptor protocolSupportEnumeration=\"{SAMLP_NS}\">{descriptor}</md:SPSSODescriptor></md:EntityDescriptor>"
        )
    }

    fn key_descriptor(cert_use: &str, certificate: &Certificate) -> String {
        format!(
            "<md:KeyDescriptor {cert_use}><ds:KeyInfo><ds:X509Data><ds:X509Certificate>\n{}\n</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>",
            base64_mime(&certificate.der)
        )
    }

    fn endpoint(name: &str, binding: &str, rest: &str) -> String {
        format!("<md:{name} Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:{binding}\" {rest}/>")
    }

    #[test]
    fn should_parse_the_sample_sp_metadata_of_the_java_tests() {
        // given
        let path = format!(
            "{}/../communication/idp/src/test/resources/saml/sample-sp-metadata.xml",
            env!("CARGO_MANIFEST_DIR")
        );
        let root = xml::parse(&std::fs::read_to_string(path).unwrap()).unwrap();
        // when
        let doc = parse_sp_metadata(&root).unwrap();
        let certificate = Certificate::from_pem(&doc.certs[0].1).unwrap();
        // then
        assert_eq!(doc.entity_id, "https://sp.example.com/saml/metadata");
        assert_eq!(
            doc.acs,
            [
                AcsDescriptor {
                    index: 0,
                    binding: AcsBinding::Post,
                    location: "https://sp.example.com/saml/acs".into(),
                    is_default: true
                },
                AcsDescriptor {
                    index: 1,
                    binding: AcsBinding::Artifact,
                    location: "https://sp.example.com/saml/acs/artifact".into(),
                    is_default: false
                },
            ]
        );
        assert_eq!(
            (doc.certs.len(), doc.certs[0].0, doc.slo),
            (1, CertificateUse::Signing, None)
        );
        assert_eq!(certificate.key, KeyType::Rsa);
    }

    #[test]
    fn should_take_endpoints_and_certificates_from_sp_metadata() {
        // given
        let certificate = &sp_key().certificate;
        let descriptor = [
            key_descriptor("use=\"signing\"", certificate),
            key_descriptor("use=\"encryption\"", &rsa_key().certificate),
            key_descriptor("", certificate),
            "<md:KeyDescriptor><ds:KeyInfo/></md:KeyDescriptor>".to_string(),
            endpoint("SingleLogoutService", "SOAP", "Location=\"https://sp/soap\""),
            endpoint("SingleLogoutService", "HTTP-POST", "Location=\" https://sp/slo-post \""),
            endpoint(
                "SingleLogoutService",
                "HTTP-Redirect",
                "Location=\"javascript:alert(1)\"",
            ),
            endpoint("SingleLogoutService", "HTTP-Redirect", "Location=\"https://sp/slo\""),
            endpoint(
                "AssertionConsumerService",
                "HTTP-Redirect",
                "Location=\"https://sp/redirect\" index=\"0\"",
            ),
            endpoint(
                "AssertionConsumerService",
                "HTTP-POST",
                "Location=\"https://sp/acs\" index=\"1\"",
            ),
        ]
        .concat();
        let parse = |descriptor: &str| parse_sp_metadata(&xml::parse(&sp_metadata(descriptor, "")).unwrap());
        // when
        let doc = parse(&descriptor).unwrap();
        let post_only = parse(&descriptor.replace(
            "HTTP-Redirect\" Location=\"https://sp/slo\"",
            "PAOS\" Location=\"https://sp/slo\"",
        ))
        .unwrap();
        let refusals = [
            parse(&endpoint("AssertionConsumerService", "HTTP-POST", "index=\"1\"")),
            parse(&endpoint(
                "AssertionConsumerService",
                "HTTP-POST",
                "Location=\"https://sp/acs\"",
            )),
            parse(&endpoint(
                "AssertionConsumerService",
                "HTTP-POST",
                "Location=\"https://sp/acs\" index=\"x\"",
            )),
            parse("<md:AssertionConsumerService Location=\"https://sp/acs\" index=\"1\"/>"),
            parse(&key_descriptor("use=\"both\"", certificate)),
            parse_sp_metadata(&xml::parse(&sp_metadata("", "").replace(&format!("entityID=\"{SP}\""), "")).unwrap()),
        ]
        .map(|r| r.unwrap_err().to_string());
        // then
        assert_eq!(doc.entity_id, SP);
        assert_eq!(
            doc.acs,
            [AcsDescriptor {
                index: 1,
                binding: AcsBinding::Post,
                location: "https://sp/acs".into(),
                is_default: false
            }]
        );
        assert_eq!(
            doc.certs.iter().map(|(cert_use, _)| *cert_use).collect::<Vec<_>>(),
            [
                CertificateUse::Signing,
                CertificateUse::Encryption,
                CertificateUse::SigningEncryption
            ]
        );
        assert_eq!(doc.certs[0].1, STANDARD.encode(&certificate.der));
        assert_eq!(doc.slo, Some((SloBinding::Redirect, "https://sp/slo".to_string())));
        assert_eq!(
            post_only.slo,
            Some((SloBinding::Post, "https://sp/slo-post".to_string()))
        );
        assert_eq!(parse("").unwrap().slo, None);
        assert_eq!(
            refusals,
            [
                "AssertionConsumerService at position 0 is missing required @Location attribute",
                "AssertionConsumerService at position 0 is missing required @index attribute",
                "For input string: \"x\"",
                "AssertionConsumerService at position 0 is missing required @Binding attribute",
                "Unsupported KeyDescriptor use value: both",
                "Missing required EntityDescriptor/@entityID attribute",
            ]
        );
    }

    #[test]
    fn should_pin_a_metadata_signature_to_the_stored_certificates() {
        // given
        let unsigned = xml::parse(&sp_metadata("", "ID=\"_md\"")).unwrap();
        let by_id = signed(&sp_metadata("", "ID=\"_md\""), sp_key());
        let whole_document = xml::parse(&by_id.to_xml().replace("URI=\"#_md\"", "URI=\"\"")).unwrap();
        let resigned = signed(&sp_metadata("", "ID=\"_md\""), other_key());
        let nested = xml::parse(&by_id.to_xml().replace("URI=\"#_md\"", "URI=\"#_inner\"")).unwrap();
        let tampered = xml::parse(&by_id.to_xml().replace(SP, "https://evil.example.com")).unwrap();
        let pinned = [sp_key().certificate.clone()];
        // when / then
        assert_eq!(verify_metadata_signature(&unsigned, &pinned), Ok(false));
        assert_eq!(verify_metadata_signature(&by_id, &pinned), Ok(true));
        assert_eq!(verify_metadata_signature(&by_id, &[]), Ok(true), "trust on first use");
        assert_eq!(
            verify_metadata_signature(&resigned, &pinned).unwrap_err().to_string(),
            "Could not import metadata: Metadata signature did not validate against any of the 1 pinned SP signing certificate(s)"
        );
        assert_eq!(
            verify_metadata_signature(&tampered, &[]).unwrap_err().to_string(),
            "Could not import metadata: Metadata signature present but did not validate"
        );
        assert_eq!(
            verify_metadata_signature(&nested, &pinned).unwrap_err().to_string(),
            "Could not import metadata: Metadata signature reference '#_inner' does not cover the document element (expected '' or '#_md')"
        );
        // Rewriting the reference after signing breaks the signature over SignedInfo.
        assert!(verify_metadata_signature(&whole_document, &pinned).is_err());
        assert_eq!(
            metadata_reference::RULES,
            ["exactly_one_reference", "reference_covers_the_document"]
        );
    }

    #[test]
    fn should_refuse_metadata_that_is_too_large_or_not_xml() {
        // given
        let oversized = vec![b' '; MAX_METADATA_BYTES + 1];
        let doctype = format!(
            "<!DOCTYPE md [<!ENTITY x SYSTEM \"file:///etc/passwd\">]>{}",
            sp_metadata("", "")
        );
        let admin = |xml: &[u8]| {
            read_sp_metadata(xml, &[])
                .unwrap_err()
                .downcast::<domain::Refusal>()
                .unwrap()
                .message()
                .to_string()
        };
        // when
        let refusals = [admin(&oversized), admin(doctype.as_bytes()), admin(&[0xff, 0xfe])];
        // then
        assert_eq!(
            refusals,
            [
                "Could not import metadata: the document is larger than 2097152 bytes",
                "Could not import metadata: Failed to parse SP metadata XML: DOCTYPE is not allowed",
                "Could not import metadata: Failed to parse SP metadata XML: not UTF-8",
            ]
        );
    }

    // ---- admin forms ------------------------------------------------------------------------------------

    #[test]
    fn should_bound_what_the_admin_forms_save() {
        // given
        let sp = |relay_state: Option<&'static str>| SpForm {
            entity_id: SP,
            require_signed_authn_request: true,
            allow_idp_initiated: true,
            default_relay_state: relay_state,
        };
        let slo = |enabled, url| SloForm {
            enabled,
            sp_url: url,
            sp_binding: Some(SloBinding::Post),
            sign_logout_request: true,
            sign_logout_response: true,
            require_signed_logout_request: true,
            require_signed_logout_response: true,
        };
        let long = "é".repeat(41);
        // when
        let slo_refusals = [
            slo(true, None),
            slo(true, Some(" ")),
            slo(true, Some("https://sp example/slo")),
            slo(true, Some("ftp://sp/slo")),
            slo(true, Some("/slo")),
            slo(true, Some("https:///slo")),
        ]
        .map(|form| slo_form(&form).unwrap_err().to_string());
        // then
        assert_eq!(sp_form(&sp(Some("x".repeat(80).leak()))), Ok(()));
        assert_eq!(sp_form(&sp(None)), Ok(()));
        assert_eq!(
            sp_form(&sp(Some(long.leak()))).unwrap_err().to_string(),
            "Default RelayState is 82 bytes; SAML allows at most 80. Keep a short token here and hold the real target server-side."
        );
        assert_eq!(
            slo_refusals,
            [
                "Single Logout is enabled but no SP logout URL is set",
                "Single Logout is enabled but no SP logout URL is set",
                "SP logout URL is not a valid URL: https://sp example/slo",
                "SP logout URL must be an absolute http(s) URL with a host: ftp://sp/slo",
                "SP logout URL must be an absolute http(s) URL with a host: /slo",
                "SP logout URL must be an absolute http(s) URL with a host: https:///slo",
            ]
        );
        assert_eq!(slo_form(&slo(false, None)), Ok(()));
        assert_eq!(slo_form(&slo(true, Some("http://localhost:9998/slo"))), Ok(()));
    }

    /// Writes Rust-signed messages for an external verifier (the JDK's XML-DSig): set SAML_SAMPLES_DIR and run
    /// with `--ignored`.
    #[test]
    #[ignore]
    fn write_samples_for_external_verification() {
        let dir = std::path::PathBuf::from(std::env::var("SAML_SAMPLES_DIR").unwrap());
        for algorithm in SigningAlgorithm::ALL
            .iter()
            .filter(|a| **a != SigningAlgorithm::Rsa2048Sha1)
        {
            let key = signing_key(*algorithm);
            let xml = build_response(&response_spec(SignScope::Both, None), &key).unwrap();
            std::fs::write(dir.join(format!("{}.xml", algorithm.name())), xml).unwrap();
            std::fs::write(dir.join(format!("{}.pem", algorithm.name())), key.certificate.pem()).unwrap();
            let query = redirect_query(MessageType::Request, "ZmFrZQ==", Some("rs"), Some(&key)).unwrap();
            std::fs::write(dir.join(format!("{}.query", algorithm.name())), query).unwrap();
        }
        let enc = encryption(
            EncryptionScope::Assertion,
            DataEncryption::Aes256Gcm,
            KeyTransport::RsaOaepSha256,
        );
        let xml = build_response(&response_spec(SignScope::Response, Some(enc)), rsa_key()).unwrap();
        std::fs::write(dir.join("encrypted.xml"), xml).unwrap();
        std::fs::write(dir.join("encrypted.pem"), rsa_key().certificate.pem()).unwrap();
        std::fs::write(dir.join("encrypted.pkcs8"), &rsa_key().pkcs8).unwrap();
    }

    // ---- flows against an organization database ---------------------------------------------------------

    mod flows {
        use super::*;
        use crate::domain::accounts::{self, Amr};
        use crate::domain::applications::{AppKind, NewApp};
        use crate::domain::testing::{self, TestOrg};

        const BASE: &str = "http://acme.idp.localhost:8080";
        const ACS: &str = "https://sp.example.com/acs";

        struct Fixture {
            t: TestOrg,
            idp: Idp,
            ada: Arc<Session>,
            bob: Arc<Session>,
            crm: i64,
        }

        /// After the test certificates of the SP became valid.
        fn t0() -> Ts {
            Ts::parse("2026-11-14T02:00:00Z").unwrap()
        }

        async fn session(org: &Arc<Org>, user_id: i64, amr: Amr) -> Arc<Session> {
            let found = org
                .write(move |tx| {
                    let cookie = accounts::issue_session(tx, user_id, amr, t0())?;
                    accounts::resolve_session(tx, &cookie, t0())
                })
                .await
                .unwrap();
            Arc::new(found.unwrap())
        }

        /// A SAML application `slug` that the group Engineering (ada, not bob) may use, with one default
        /// HTTP-POST ACS, Single Logout on over HTTP-Redirect, and the SP's signing certificate pinned.
        async fn saml_app(t: &TestOrg, slug: &'static str) -> i64 {
            let keys = t.tenancy.keys().clone();
            let first_key = generate_key(SigningAlgorithm::EcdsaP256Sha256, slug, t0()).unwrap();
            t.org
                .write(move |tx| {
                    let form = NewApp {
                        kind: AppKind::Saml,
                        name: slug.into(),
                        slug: slug.into(),
                    };
                    let app = applications::create(tx, &form, t0(), &provision(&keys, &first_key))?;
                    let group: i64 = value(tx, "SELECT id FROM groups WHERE name = 'Engineering'", [])?;
                    applications::grant(tx, app.id, group, Some("editor"), t0())?;
                    let acs = NewAcs {
                        index: 0,
                        binding: AcsBinding::Post,
                        location: ACS,
                        is_default: true,
                    };
                    add_manual_acs(tx, app.id, &acs, t0())?;
                    let entity_id = match slug {
                        "crm" => SP.to_string(),
                        other => format!("https://{other}.example.com/metadata"),
                    };
                    let sp = SpForm {
                        entity_id: &entity_id,
                        require_signed_authn_request: false,
                        allow_idp_initiated: false,
                        default_relay_state: None,
                    };
                    save_sp(tx, app.id, &sp, t0())?;
                    let slo = SloForm {
                        enabled: true,
                        sp_url: Some("https://sp.example.com/slo"),
                        sp_binding: Some(SloBinding::Redirect),
                        sign_logout_request: true,
                        sign_logout_response: true,
                        require_signed_logout_request: true,
                        require_signed_logout_response: true,
                    };
                    if slug == "crm" {
                        save_slo(tx, app.id, &slo, t0())?;
                    }
                    let pem = sp_key().certificate.pem();
                    let trusted = ManualCertificate {
                        cert_use: CertificateUse::Signing,
                        pem: &pem,
                        note: None,
                        added_by: Some("owner"),
                    };
                    add_manual_sp_certificate(tx, app.id, &trusted, t0())?;
                    Ok(app.id)
                })
                .await
                .unwrap()
        }

        async fn fixture() -> Fixture {
            let t = testing::org().await;
            let (ada, bob) = t
                .org
                .write(|tx| {
                    let (ada, bob) = (testing::user(tx, "ada"), testing::user(tx, "bob"));
                    testing::join(tx, testing::group(tx, "Engineering"), ada);
                    Ok((ada, bob))
                })
                .await
                .unwrap();
            let crm = saml_app(&t, "crm").await;
            let idp = Idp {
                org: t.org.clone(),
                keys: t.tenancy.keys().clone(),
                base_url: BASE.into(),
                now: t0(),
            };
            Fixture {
                ada: session(&t.org, ada, Amr::Password).await,
                bob: session(&t.org, bob, Amr::Password).await,
                t,
                idp,
                crm,
            }
        }

        fn request_xml(id: &str, attributes: &str) -> String {
            authn_request_xml(attributes, "")
                .replace("_req1", id)
                .replace(NOW, &t0().to_java_string())
        }

        fn post(xml: &str) -> SsoRequest {
            SsoRequest {
                app_slug: "crm".into(),
                binding: Binding::Post,
                saml_request: Some(base64_of(xml)),
                relay_state: Some("relay".into()),
                raw_query: None,
                source_ip: Some("203.0.113.9".into()),
                chosen: None,
            }
        }

        impl Fixture {
            async fn sql<T: FromRow + Send + 'static>(&self, sql: &'static str) -> Vec<T> {
                self.t.org.read(move |db| all(db, sql, [])).await.unwrap()
            }

            async fn events(&self) -> Vec<(String, String)> {
                self.sql("SELECT result, detail FROM application_auth_events ORDER BY id")
                    .await
            }

            async fn run(&self, sql: &'static str) {
                self.t.org.write(move |tx| exec(tx, sql, [])).await.unwrap();
            }

            async fn idp_certificate(&self, app_id: i64) -> Certificate {
                let pem = self
                    .t
                    .org
                    .read(move |db| {
                        Ok(signing_keys(db, find_config(db, app_id)?.unwrap().id)?[0]
                            .pem_certificate
                            .clone())
                    })
                    .await
                    .unwrap();
                Certificate::from_pem(&pem).unwrap()
            }
        }

        /// The Response of a delivery, parsed, with the second-level status code if any.
        fn delivered(outcome: &SsoOutcome) -> (Element, Option<String>) {
            let SsoOutcome::Deliver {
                acs_url, saml_response, ..
            } = outcome
            else {
                panic!("not delivered: {outcome:?}");
            };
            assert_eq!(acs_url, ACS);
            let response = xml::parse(&String::from_utf8(STANDARD.decode(saml_response).unwrap()).unwrap()).unwrap();
            let nested = response
                .descendants(SAMLP_NS, "StatusCode")
                .get(1)
                .and_then(|c| c.attr("Value"))
                .map(str::to_string);
            (response, nested)
        }

        fn refusal(result: Result<impl std::fmt::Debug>) -> String {
            result.unwrap_err().downcast::<Refusal>().unwrap().detail
        }

        #[tokio::test]
        async fn should_issue_one_signed_response_per_authn_request() {
            // given
            let f = fixture().await;
            let request = post(&request_xml("_a1", &format!("Destination=\"{BASE}/saml/crm/sso\"")));
            // when
            let outcome = sso(&f.idp, request.clone(), Some(f.ada.clone())).await.unwrap();
            let replay = sso(&f.idp, request, Some(f.ada.clone())).await;
            // then
            let (response, nested) = delivered(&outcome);
            let assertion = assertion_of(&response);
            let certificate = f.idp_certificate(f.crm).await;
            assert_eq!(nested, None);
            assert!(validates(assertion, root_signatures(assertion)[0], &certificate));
            assert_eq!(response.attr("InResponseTo"), Some("_a1"));
            assert_eq!(assertion.descendants(SAML_NS, "NameID")[0].text(), "ada@example.com");
            assert_eq!(
                assertion.descendants(SAML_NS, "Issuer")[0].text(),
                format!("{BASE}/saml/crm")
            );
            assert_eq!(assertion.descendants(SAML_NS, "Audience")[0].text(), SP);
            assert_eq!(
                assertion.descendants(SAML_NS, "AuthnContextClassRef")[0].text(),
                PASSWORD_CLASS
            );
            assert_eq!(assertion.descendants(SAML_NS, "AttributeValue")[0].text(), "editor");
            assert_eq!(
                assertion.descendants(SAML_NS, "AuthnStatement")[0].attr("SessionIndex"),
                Some(session_index(f.ada.session_token_id).as_str())
            );
            assert!(matches!(&outcome, SsoOutcome::Deliver { relay_state: Some(r), .. } if r == "relay"));
            assert!(refusal(replay).starts_with("AuthnRequest ID already used: _a1."));
            assert_eq!(
                f.events().await,
                [
                    (
                        "OK".to_string(),
                        "Issued SAML Response for request _a1".to_string()
                    ),
                    (
                        "ERROR".to_string(),
                        "SAML sign-in rejected: AuthnRequest ID already used: _a1. Fix: usually the browser repeated an old request (back button or refresh) and a new sign-in from the SP works; if it keeps happening, the SP is reusing request IDs.".to_string()
                    ),
                ]
            );
            let sessions: Vec<(i64, String, Option<String>)> = f
                .sql("SELECT user_id, name_id, terminated_at FROM federated_sp_sessions")
                .await;
            assert_eq!(sessions, [(f.ada.user.id, "ada@example.com".to_string(), None)]);
        }

        #[tokio::test]
        async fn should_send_the_browser_to_sign_in_and_answer_passive_requests_over_saml() {
            // given
            let f = fixture().await;
            let passive = request_xml("_p1", "IsPassive=\"true\"");
            let forced = request_xml("_f1", "ForceAuthn=\"true\"").replace(
                &t0().to_java_string(),
                &t0().plus(Duration::from_secs(60)).to_java_string(),
            );
            // when
            let anonymous = sso(&f.idp, post(&request_xml("_l1", "")), None).await.unwrap();
            let anonymous_passive = sso(&f.idp, post(&passive), None).await.unwrap();
            let force_authn = sso(&f.idp, post(&forced), Some(f.ada.clone())).await.unwrap();
            let after_login = sso(&f.idp, post(&request_xml("_l1", "")), Some(f.ada.clone()))
                .await
                .unwrap();
            // then
            let SsoOutcome::LoginRequired {
                encoded_next,
                reauthenticate: false,
            } = anonymous
            else {
                panic!("{anonymous:?}");
            };
            assert!(
                encoded_next.starts_with("/saml/crm/sso?SAMLRequest%3D"),
                "{encoded_next}"
            );
            assert!(encoded_next.ends_with("%26RelayState%3Drelay"), "{encoded_next}");
            let query = url_decode(&encoded_next).unwrap();
            let again = raw_pairs(query.split_once('?').unwrap().1).unwrap();
            let decoded = decode_message(
                Binding::Redirect,
                Some(&url_decode(raw_value(&again, "SAMLRequest").unwrap()).unwrap()),
            );
            assert_eq!(decoded.unwrap(), request_xml("_l1", ""));
            assert_eq!(
                delivered(&anonymous_passive).1.as_deref(),
                Some("urn:oasis:names:tc:SAML:2.0:status:NoPassive")
            );
            assert!(matches!(
                force_authn,
                SsoOutcome::LoginRequired {
                    reauthenticate: true,
                    ..
                }
            ));
            assert_eq!(delivered(&after_login).1, None);
            assert_eq!(f.events().await.len(), 1, "nothing but the one sign-in is recorded");
        }

        #[tokio::test]
        async fn should_refuse_over_saml_without_burning_the_request_id() {
            // given
            let f = fixture().await;
            let request = post(&request_xml("_d1", ""));
            let unmet = authn_request_xml(
                "",
                &format!(
                    "<samlp:RequestedAuthnContext>{}</samlp:RequestedAuthnContext>",
                    class_ref("urn:x:smartcard")
                ),
            )
            .replace(NOW, &t0().to_java_string());
            // when: no group access, then a NameID source the account has no value for, then a disabled application
            let no_access = sso(&f.idp, request.clone(), Some(f.bob.clone())).await.unwrap();
            let no_context = sso(&f.idp, post(&unmet), Some(f.ada.clone())).await.unwrap();
            f.run("UPDATE saml_configs SET nameid_source = 'employeeNumber'").await;
            let no_subject = sso(&f.idp, request.clone(), Some(f.ada.clone())).await.unwrap();
            f.run("UPDATE saml_configs SET nameid_source = 'login'").await;
            f.run("UPDATE applications SET status = 'DISABLED'").await;
            let disabled = sso(&f.idp, request.clone(), Some(f.ada.clone())).await.unwrap();
            f.run("UPDATE applications SET status = 'ACTIVE'").await;
            let issued = sso(&f.idp, request, Some(f.ada.clone())).await.unwrap();
            // then
            let status = |outcome: &SsoOutcome| delivered(outcome).1.unwrap().rsplit(':').next().unwrap().to_string();
            assert_eq!(
                [
                    status(&no_access),
                    status(&no_context),
                    status(&no_subject),
                    status(&disabled)
                ],
                ["RequestDenied", "NoAuthnContext", "AuthnFailed", "RequestDenied"]
            );
            assert!(delivered(&no_access).0.descendants(SAML_NS, "Assertion").is_empty());
            assert_eq!(delivered(&issued).0.descendants(SAML_NS, "NameID")[0].text(), "ada");
            assert_eq!(
                f.events().await,
                [
                    ("DENIED", "No group access grants application: slug=crm"),
                    ("ERROR", "Requested authentication context cannot be met: none of the requested authentication contexts is one this IdP asserts: [urn:x:smartcard]"),
                    ("ERROR", "nameid_source 'employeeNumber' resolves to no value for user ada"),
                    ("DENIED", "Application is disabled: slug=crm"),
                    ("OK", "Issued SAML Response for request _d1"),
                ]
                .map(|(result, detail)| (result.to_string(), detail.to_string()))
            );
        }

        #[tokio::test]
        async fn should_ask_for_the_second_factor_the_application_demands() {
            // given
            let f = fixture().await;
            f.run("UPDATE applications SET require_two_step = 1").await;
            let with_factor = session(&f.t.org, f.ada.user.id, Amr::PasswordAndOtp).await;
            // when
            let password_only = sso(&f.idp, post(&request_xml("_s1", "")), Some(f.ada.clone()))
                .await
                .unwrap();
            let passive = sso(
                &f.idp,
                post(&request_xml("_s2", "IsPassive=\"true\"")),
                Some(f.ada.clone()),
            )
            .await
            .unwrap();
            let without_access = sso(&f.idp, post(&request_xml("_s3", "")), Some(f.bob.clone()))
                .await
                .unwrap();
            let proved = sso(&f.idp, post(&request_xml("_s1", "")), Some(with_factor))
                .await
                .unwrap();
            // then: someone the application refuses anyway hears about the access, not about a factor
            assert!(matches!(&password_only, SsoOutcome::SecondFactorRequired { app_slug, .. } if app_slug == "crm"));
            assert_eq!(
                delivered(&passive).1.as_deref(),
                Some("urn:oasis:names:tc:SAML:2.0:status:NoPassive")
            );
            assert_eq!(
                delivered(&without_access).1.as_deref(),
                Some("urn:oasis:names:tc:SAML:2.0:status:RequestDenied")
            );
            assert_eq!(
                delivered(&proved).0.descendants(SAML_NS, "AuthnContextClassRef")[0].text(),
                "https://refeds.org/profile/mfa"
            );
        }

        #[tokio::test]
        async fn should_require_the_signature_of_a_pinned_certificate_when_configured() {
            // given
            let f = fixture().await;
            f.run("UPDATE saml_configs SET require_signed_authn_request = 1").await;
            let xml = request_xml("_q1", &format!("Destination=\"{BASE}/saml/crm/sso\""));
            let redirect = |key: &SigningKey| {
                let raw_query =
                    redirect_query(MessageType::Request, &deflate_base64(&xml), Some("relay"), Some(key)).unwrap();
                SsoRequest {
                    binding: Binding::Redirect,
                    saml_request: Some(deflate_base64(&xml)),
                    raw_query: Some(raw_query),
                    ..post(&xml)
                }
            };
            let duplicated = SsoRequest {
                raw_query: Some("SAMLRequest=a&SAMLRequest=b".into()),
                ..redirect(sp_key())
            };
            // The review's attack: a decoding parser reads the forged message first, the signature check
            // sees only the pair spelled plainly.
            let forged = deflate_base64(&xml.replace("_q1", "_forged"));
            let encoded_name = SsoRequest {
                saml_request: Some(forged.clone()),
                raw_query: redirect(sp_key())
                    .raw_query
                    .map(|signed| format!("%53AMLRequest={}&{signed}", url_encode(&forged))),
                ..redirect(sp_key())
            };
            // A caller that hands over another message than the query's is not believed either.
            let mismatched = SsoRequest {
                saml_request: Some(forged),
                ..redirect(sp_key())
            };
            // when
            let unsigned = sso(&f.idp, post(&xml), Some(f.ada.clone())).await;
            let foreign = sso(&f.idp, redirect(other_key()), Some(f.ada.clone())).await;
            let smuggled = sso(&f.idp, duplicated, Some(f.ada.clone())).await;
            let renamed = sso(&f.idp, encoded_name, Some(f.ada.clone())).await;
            let anonymous = sso(&f.idp, redirect(sp_key()), None).await.unwrap();
            let signed_in = sso(&f.idp, redirect(sp_key()), Some(f.ada.clone())).await.unwrap();
            let consumed = sso(&f.idp, mismatched, Some(f.ada.clone())).await;
            let embedded = sso(
                &f.idp,
                post(&signed(&xml.replace("_q1", "_q2"), sp_key()).to_xml()),
                Some(f.ada.clone()),
            )
            .await
            .unwrap();
            // then: the signed query travels through the login untouched, signature included
            assert!(refusal(unsigned).contains("is unsigned, but the application requires signed AuthnRequests"));
            assert!(refusal(foreign).contains("matches none of the 1 SP signing certificate(s)"));
            assert_eq!(refusal(smuggled), "Duplicate query parameter: SAMLRequest");
            assert_eq!(
                refusal(renamed),
                "Query parameter name is not in its plain form: %53AMLRequest"
            );
            assert!(
                refusal(consumed).starts_with("AuthnRequest ID already used: _q1."),
                "the signed message, answered a moment ago, is the one read - not the forged one"
            );
            let SsoOutcome::LoginRequired { encoded_next, .. } = anonymous else {
                panic!()
            };
            assert!(
                encoded_next.contains("%26SigAlg%3D") && encoded_next.contains("%26Signature%3D"),
                "{encoded_next}"
            );
            assert_eq!(delivered(&signed_in).1, None);
            assert_eq!(delivered(&embedded).1, None);
            assert_eq!(
                f.events().await.iter().filter(|(result, _)| result == "ERROR").count(),
                5
            );
        }

        #[tokio::test]
        async fn should_collapse_repeated_refusals_and_leave_unknown_applications_to_the_log() {
            // given
            let f = fixture().await;
            let stale = post(&request_xml("_x1", "").replace(&t0().to_java_string(), "2026-11-14T01:54:59Z"));
            let unknown = SsoRequest {
                app_slug: "nope".into(),
                ..post(&request_xml("_x2", ""))
            };
            // when
            let first = sso(&f.idp, stale.clone(), None).await;
            let second = sso(&f.idp, stale, None).await;
            let garbage = sso(
                &f.idp,
                SsoRequest {
                    saml_request: Some("AAAAA".into()),
                    ..post("")
                },
                None,
            )
            .await;
            let nowhere = sso(&f.idp, unknown, None).await;
            // then
            assert!(
                refusal(first)
                    .starts_with("AuthnRequest IssueInstant 2026-11-14T01:54:59Z is more than 5 minutes away")
            );
            assert!(second.is_err());
            assert_eq!(refusal(garbage), "SAMLRequest is not valid base64");
            assert_eq!(refusal(nowhere), "Unknown application: slug=nope");
            let events = f.events().await;
            assert_eq!(events.len(), 2, "{events:?}");
            assert!(
                events[0]
                    .1
                    .starts_with("SAML sign-in rejected: AuthnRequest IssueInstant")
            );
            let subjects: Vec<(Option<i64>, String)> =
                f.sql("SELECT user_id, subject FROM application_auth_events").await;
            assert_eq!(subjects[0], (None, "anonymous".to_string()));
        }

        #[tokio::test]
        async fn should_launch_only_what_allows_idp_initiated_sign_in() {
            // given
            let f = fixture().await;
            let launch_as = |session: &Arc<Session>| {
                launch(
                    &f.idp,
                    LaunchRequest {
                        app_slug: "crm".into(),
                        source_ip: None,
                        chosen: None,
                    },
                    session.clone(),
                )
            };
            // when
            let not_allowed = launch_as(&f.ada).await.unwrap();
            f.run("UPDATE saml_configs SET allow_idp_initiated = 1, default_relay_state = 'start'")
                .await;
            let allowed = launch_as(&f.ada).await.unwrap();
            let no_access = launch_as(&f.bob).await.unwrap();
            f.run("DELETE FROM saml_acs_endpoints").await;
            let no_acs = launch_as(&f.ada).await;
            // then
            assert_eq!(
                not_allowed,
                SsoOutcome::Denied {
                    message: "This application does not allow IdP-initiated sign-in.".into()
                }
            );
            let (response, _) = delivered(&allowed);
            assert_eq!(response.attr("InResponseTo"), None);
            assert!(matches!(&allowed, SsoOutcome::Deliver { relay_state: Some(r), .. } if r == "start"));
            assert_eq!(
                no_access,
                SsoOutcome::Denied {
                    message: "You do not have access to this application.".into()
                }
            );
            assert!(refusal(no_acs).starts_with("No ACS URL configured for application: slug=crm."));
            let details: Vec<String> = f.events().await.into_iter().map(|(_, detail)| detail).collect();
            assert_eq!(details[0], "Issued IdP-initiated SAML Response");
            assert!(details[2].starts_with("IdP-initiated sign-in failed: No ACS URL configured"));
        }

        #[tokio::test]
        async fn should_encrypt_to_the_stored_encryption_certificate_or_refuse_before_consuming() {
            // given
            let f = fixture().await;
            f.run("UPDATE saml_configs SET encryption_enabled = 1, encryption_scope = 'ASSERTION'")
                .await;
            let request = post(&request_xml("_e1", ""));
            // when
            let without_certificate = sso(&f.idp, request.clone(), Some(f.ada.clone())).await;
            let (crm, pem) = (f.crm, rsa_key().certificate.pem());
            f.t.org
                .write(move |tx| {
                    let encrypting = ManualCertificate {
                        cert_use: CertificateUse::Encryption,
                        pem: &pem,
                        note: None,
                        added_by: None,
                    };
                    add_manual_sp_certificate(tx, crm, &encrypting, t0())
                })
                .await
                .unwrap();
            let encrypted = sso(&f.idp, request, Some(f.ada.clone())).await.unwrap();
            // then
            assert!(refusal(without_certificate).starts_with(&format!(
                "Assertion encryption is on for {SP} but no valid SP encryption certificate is configured."
            )));
            let (response, _) = delivered(&encrypted);
            let sealed = response.descendants(SAML_NS, "EncryptedAssertion")[0]
                .elements()
                .next()
                .unwrap();
            assert!(decrypt(sealed, rsa_key()).contains("ada@example.com"));
        }

        fn logout_xml(id: &str, session_index: &str) -> String {
            format!(
                "<samlp:LogoutRequest xmlns:samlp=\"{SAMLP_NS}\" xmlns:saml=\"{SAML_NS}\" ID=\"{id}\" Version=\"2.0\" IssueInstant=\"{}\" Destination=\"{BASE}/saml/crm/logout\"><saml:Issuer>{SP}</saml:Issuer><saml:NameID>ada@example.com</saml:NameID>{session_index}</samlp:LogoutRequest>",
                t0().to_java_string()
            )
        }

        fn slo_request(xml: &str, browser: Option<&Session>) -> SloRequest {
            let encoded = deflate_base64(xml);
            SloRequest {
                app_slug: "crm".into(),
                binding: Binding::Redirect,
                raw_query: Some(redirect_query(MessageType::Request, &encoded, Some("rs"), Some(sp_key())).unwrap()),
                saml_request: Some(encoded),
                relay_state: Some("rs".into()),
                source_ip: None,
                browser: browser.map(|s| (s.user.id, s.session_token_id)),
            }
        }

        #[tokio::test]
        async fn should_answer_a_logout_request_and_end_only_the_principals_session() {
            // given: ada is signed in at crm and at a second application
            let f = fixture().await;
            let notes = saml_app(&f.t, "notes").await;
            f.run("UPDATE saml_configs SET slo_enabled = 1, slo_sp_url = 'https://notes.example.com/slo' WHERE entity_id <> 'https://sp.example.com/metadata'").await;
            sso(&f.idp, post(&request_xml("_o1", "")), Some(f.ada.clone()))
                .await
                .unwrap();
            f.run("INSERT INTO federated_sp_sessions (user_id, application_id, name_id, name_id_format, session_index, created_at) SELECT user_id, 2, name_id, name_id_format, session_index, created_at FROM federated_sp_sessions").await;
            assert_eq!(notes, 2);
            let request = slo_request(&logout_xml("_lo1", ""), Some(&f.ada));
            // when
            let by_bob = logout_request_received(&f.idp, slo_request(&logout_xml("_lo0", ""), Some(&f.bob)))
                .await
                .unwrap();
            let open_again = "UPDATE federated_sp_sessions SET terminated_at = NULL";
            f.run(open_again).await;
            let answer = logout_request_received(&f.idp, request.clone()).await.unwrap();
            let replay = logout_request_received(&f.idp, request).await;
            let unsigned = logout_request_received(
                &f.idp,
                SloRequest {
                    raw_query: redirect_query(
                        MessageType::Request,
                        &deflate_base64(&logout_xml("_lo2", "")),
                        Some("rs"),
                        None,
                    )
                    .ok(),
                    ..slo_request(&logout_xml("_lo2", ""), None)
                },
            )
            .await;
            // then: an SP may not sign out whoever holds the browser
            assert!(!by_bob.ends_browser_session);
            assert!(answer.ends_browser_session);
            let SloDelivery::Redirect { location } = &answer.delivery else {
                panic!("{answer:?}")
            };
            let query = location.strip_prefix("https://sp.example.com/slo?").unwrap();
            assert_eq!(
                redirect_signature_verifies(MessageType::Response, query, &[f.idp_certificate(f.crm).await]),
                Ok(true)
            );
            let pairs = raw_pairs(query).unwrap();
            assert_eq!(raw_value(&pairs, "RelayState"), Some("rs"));
            let response = parse_logout_response(
                &decode_message(
                    Binding::Redirect,
                    Some(&url_decode(raw_value(&pairs, "SAMLResponse").unwrap()).unwrap()),
                )
                .unwrap(),
            )
            .unwrap();
            assert_eq!(response.in_response_to.as_deref(), Some("_lo1"));
            let codes: Vec<String> = response
                .root
                .descendants(SAMLP_NS, "StatusCode")
                .iter()
                .filter_map(|c| c.attr("Value"))
                .map(str::to_string)
                .collect();
            assert_eq!(
                codes,
                [STATUS_SUCCESS, STATUS_PARTIAL_LOGOUT],
                "the session at notes is still open"
            );
            let open: Vec<(i64,)> = f
                .sql("SELECT application_id FROM federated_sp_sessions WHERE terminated_at IS NULL")
                .await;
            assert_eq!(open, [(2,)]);
            assert!(refusal(replay).starts_with("LogoutRequest ID _lo1 was already used for application crm."));
            assert!(refusal(unsigned).contains("is unsigned, but the application requires signed LogoutRequests"));
            let events = f.events().await;
            assert!(events.contains(&("OK".to_string(), "Processed SP-initiated LogoutRequest".to_string())));
            assert!(events.iter().any(|(result, detail)| result == "ERROR"
                && detail.starts_with("SAML logout rejected: LogoutRequest ID _lo1")));
        }

        #[tokio::test]
        async fn should_let_an_unsigned_logout_request_close_only_what_the_browser_holds() {
            // given: crm takes unsigned LogoutRequests, which anyone can build; ada is signed in there
            let f = fixture().await;
            f.run("UPDATE saml_configs SET slo_require_signed_logout_request = 0")
                .await;
            sso(&f.idp, post(&request_xml("_o1", "")), Some(f.ada.clone()))
                .await
                .unwrap();
            let unsigned = |id: &str, browser: Option<&Session>| {
                let xml = logout_xml(id, "");
                SloRequest {
                    raw_query: redirect_query(MessageType::Request, &deflate_base64(&xml), Some("rs"), None).ok(),
                    ..slo_request(&xml, browser)
                }
            };
            let open = "SELECT count(*) FROM federated_sp_sessions WHERE terminated_at IS NULL";
            // when
            let cookieless = logout_request_received(&f.idp, unsigned("_u1", None)).await.unwrap();
            let by_bob = logout_request_received(&f.idp, unsigned("_u2", Some(&f.bob)))
                .await
                .unwrap();
            let after_strangers: Vec<(i64,)> = f.sql(open).await;
            let by_ada = logout_request_received(&f.idp, unsigned("_u3", Some(&f.ada)))
                .await
                .unwrap();
            let after_ada: Vec<(i64,)> = f.sql(open).await;
            // then: nobody's IdP session ends, and only ada's own browser closes her session at crm
            assert!(!cookieless.ends_browser_session && !by_bob.ends_browser_session);
            assert_eq!(after_strangers, [(1,)]);
            assert!(!by_ada.ends_browser_session);
            assert_eq!(after_ada, [(0,)]);
        }

        #[tokio::test]
        async fn should_refuse_logout_requests_for_an_application_without_single_logout() {
            // given
            let f = fixture().await;
            f.run("UPDATE saml_configs SET slo_enabled = 0").await;
            // when
            let disabled = logout_request_received(&f.idp, slo_request(&logout_xml("_n1", ""), None)).await;
            let unknown = logout_request_received(
                &f.idp,
                SloRequest {
                    app_slug: "nope".into(),
                    ..slo_request(&logout_xml("_n2", ""), None)
                },
            )
            .await;
            // then
            assert!(refusal(disabled).starts_with(
                "The SP sent a LogoutRequest, but Single Logout is not enabled for application: slug=crm."
            ));
            assert_eq!(refusal(unknown), "Unknown application: slug=nope");
        }

        fn logout_response_xml(in_response_to: &str, status: &str) -> String {
            format!(
                "<samlp:LogoutResponse xmlns:samlp=\"{SAMLP_NS}\" xmlns:saml=\"{SAML_NS}\" ID=\"_r\" Version=\"2.0\" InResponseTo=\"{in_response_to}\"><saml:Issuer>{SP}</saml:Issuer><samlp:Status><samlp:StatusCode Value=\"{status}\"/></samlp:Status></samlp:LogoutResponse>"
            )
        }

        /// The SP's signed answer on the redirect binding.
        fn slo_response(app_slug: &str, xml: &str, token: &str) -> SloResponse {
            let encoded = deflate_base64(xml);
            SloResponse {
                app_slug: app_slug.into(),
                binding: Binding::Redirect,
                raw_query: Some(redirect_query(MessageType::Response, &encoded, Some(token), Some(sp_key())).unwrap()),
                saml_response: Some(encoded),
                relay_state: Some(token.into()),
                source_ip: None,
            }
        }

        /// The LogoutRequest of a redirect leg and its RelayState token.
        fn sent_request(delivery: &SloDelivery, endpoint: &str) -> (LogoutRequest, String) {
            let SloDelivery::Redirect { location } = delivery else {
                panic!("{delivery:?}")
            };
            let query = location
                .strip_prefix(&format!("{endpoint}?"))
                .unwrap_or_else(|| panic!("{location}"));
            let pairs = raw_pairs(query).unwrap();
            let xml = decode_message(
                Binding::Redirect,
                Some(&url_decode(raw_value(&pairs, "SAMLRequest").unwrap()).unwrap()),
            )
            .unwrap();
            (
                parse_logout_request(&xml).unwrap(),
                url_decode(raw_value(&pairs, "RelayState").unwrap()).unwrap(),
            )
        }

        #[tokio::test]
        async fn should_walk_the_browser_through_every_application_on_sign_out() {
            // given: sessions at crm and notes, both reachable by a logout
            let f = fixture().await;
            saml_app(&f.t, "notes").await;
            f.run("UPDATE saml_configs SET entity_id = 'https://notes.example.com/metadata', slo_enabled = 1, slo_sp_url = 'https://notes.example.com/slo' WHERE application_id = 2").await;
            sso(&f.idp, post(&request_xml("_c1", "")), Some(f.ada.clone()))
                .await
                .unwrap();
            let notes_request = SsoRequest {
                app_slug: "notes".into(),
                ..post(&request_xml("_c2", "").replace(SP, "https://notes.example.com/metadata"))
            };
            sso(&f.idp, notes_request, Some(f.ada.clone())).await.unwrap();
            let leaving = Leaving::Session(f.ada.session_token_id);
            // when
            let nothing_for_bob = begin_logout(&f.idp, f.bob.user.id, leaving, None).await.unwrap();
            let first = begin_logout(&f.idp, f.ada.user.id, leaving, Some("/after".into()))
                .await
                .unwrap()
                .unwrap();
            let (to_crm, token) = sent_request(&first, "https://sp.example.com/slo");
            let certificate = f.idp_certificate(f.crm).await;
            let first_query = match &first {
                SloDelivery::Redirect { location } => location.split_once('?').unwrap().1.to_string(),
                other => panic!("{other:?}"),
            };
            let at_wrong_endpoint = logout_response_received(
                &f.idp,
                slo_response("notes", &logout_response_xml(&to_crm.id, STATUS_SUCCESS), &token),
            )
            .await;
            let stale_answer = logout_response_received(
                &f.idp,
                slo_response("crm", &logout_response_xml("_other", STATUS_SUCCESS), &token),
            )
            .await;
            let unsigned = SloResponse {
                raw_query: redirect_query(
                    MessageType::Response,
                    &deflate_base64(&logout_response_xml(&to_crm.id, STATUS_SUCCESS)),
                    Some(&token),
                    None,
                )
                .ok(),
                ..slo_response("crm", &logout_response_xml(&to_crm.id, STATUS_SUCCESS), &token)
            };
            let unsigned_answer = logout_response_received(&f.idp, unsigned).await;
            let second = logout_response_received(
                &f.idp,
                slo_response("crm", &logout_response_xml(&to_crm.id, STATUS_SUCCESS), &token),
            )
            .await
            .unwrap();
            let SloStep::Continue(second) = second else {
                panic!("{second:?}")
            };
            let (to_notes, same_token) = sent_request(&second, "https://notes.example.com/slo");
            let declined = "urn:oasis:names:tc:SAML:2.0:status:Responder";
            let notes_answer = slo_response(
                "notes",
                &logout_response_xml(&to_notes.id, declined).replace(SP, "https://notes.example.com/metadata"),
                &token,
            );
            let done = logout_response_received(&f.idp, notes_answer.clone()).await.unwrap();
            let after_the_end = logout_response_received(&f.idp, notes_answer).await.unwrap();
            // then
            assert_eq!(nothing_for_bob, None);
            assert_eq!(
                redirect_signature_verifies(MessageType::Request, &first_query, &[certificate]),
                Ok(true)
            );
            assert_eq!(
                (to_crm.name_id.as_str(), to_crm.session_index.as_deref()),
                ("ada@example.com", None)
            );
            assert_eq!(to_crm.destination.as_deref(), Some("https://sp.example.com/slo"));
            assert_eq!(to_crm.issuer, format!("{BASE}/saml/crm"));
            assert_eq!(
                refusal(at_wrong_endpoint),
                "LogoutResponse arrived at /saml/notes/logout but cascade 1 is waiting on application id=1"
            );
            assert!(refusal(stale_answer).starts_with(&format!(
                "LogoutResponse InResponseTo _other does not answer the pending LogoutRequest {} of cascade 1.",
                to_crm.id
            )));
            assert!(
                refusal(unsigned_answer).contains("is unsigned, but the application requires signed LogoutResponses")
            );
            assert_eq!(
                (to_notes.issuer.as_str(), same_token == token),
                (format!("{BASE}/saml/notes").as_str(), true)
            );
            assert_eq!(
                done,
                SloStep::Done {
                    final_redirect: Some("/after".into())
                }
            );
            assert_eq!(after_the_end, SloStep::Done { final_redirect: None });
            // crm confirmed and is closed; notes declined, stays open for a later attempt and is on record
            let open: Vec<(i64,)> = f
                .sql("SELECT application_id FROM federated_sp_sessions WHERE terminated_at IS NULL")
                .await;
            assert_eq!(open, [(2,)]);
            assert!(f.sql::<(i64,)>("SELECT id FROM slo_cascades").await.is_empty());
            let events = f.events().await;
            assert!(events.contains(&(
                "ERROR".to_string(),
                format!("SP did not confirm IdP-initiated logout: status={declined}")
            )));
            assert_eq!(
                events
                    .iter()
                    .filter(|(_, detail)| detail.starts_with("SAML logout response rejected: "))
                    .count(),
                3
            );
            let unnamed = f
                .sql::<(i64,)>(
                    "SELECT COUNT(*) FROM application_auth_events
                     WHERE detail LIKE 'SAML logout response rejected: %' AND subject IS NULL",
                )
                .await;
            assert_eq!(unnamed, [(3,)]);
        }

        #[tokio::test]
        async fn should_post_signed_logout_requests_and_scope_a_disconnect_to_one_application() {
            // given
            let f = fixture().await;
            f.run("UPDATE saml_configs SET slo_sp_binding = 'HTTP_POST'").await;
            sso(&f.idp, post(&request_xml("_b1", "")), Some(f.ada.clone()))
                .await
                .unwrap();
            // when
            let elsewhere = begin_logout(&f.idp, f.ada.user.id, Leaving::Application(99), None)
                .await
                .unwrap();
            let here = begin_logout(&f.idp, f.ada.user.id, Leaving::Application(f.crm), None)
                .await
                .unwrap()
                .unwrap();
            // then
            assert_eq!(elsewhere, None);
            let SloDelivery::Post {
                destination,
                message,
                relay_state,
            } = here
            else {
                panic!("{here:?}")
            };
            let request = parse_logout_request(&decode_message(Binding::Post, Some(&message)).unwrap()).unwrap();
            assert_eq!(destination, "https://sp.example.com/slo");
            assert_eq!(
                verify_root_signature(&request.root, &[f.idp_certificate(f.crm).await]),
                Ok(true)
            );
            let stored: Vec<(String, Option<String>, Option<i64>)> = f
                .sql("SELECT token_hash, current_request_id, only_application_id FROM slo_cascades")
                .await;
            assert_eq!(
                stored,
                [(token_hash_hex(&relay_state.unwrap()), Some(request.id), Some(f.crm))]
            );
        }

        fn metadata_xml(certificates: &[&SigningKey], acs: &str) -> String {
            let descriptors: String = certificates
                .iter()
                .map(|key| key_descriptor("use=\"signing\"", &key.certificate))
                .collect();
            sp_metadata(
                &format!(
                    "{descriptors}{acs}{}",
                    endpoint(
                        "SingleLogoutService",
                        "HTTP-POST",
                        "Location=\"https://sp.example.com/slo2\""
                    )
                ),
                "ID=\"_md\"",
            )
            .replace(SP, "https://sp.example.com/imported")
        }

        #[tokio::test]
        async fn should_reconcile_imported_sp_metadata() {
            // given: a manual ACS on index 0 and one on index 5, the SP's certificate added by hand
            let f = fixture().await;
            let crm = f.crm;
            f.t.org
                .write(move |tx| {
                    add_manual_acs(
                        tx,
                        crm,
                        &NewAcs {
                            index: 5,
                            binding: AcsBinding::Post,
                            location: "https://sp/manual",
                            is_default: false,
                        },
                        t0(),
                    )
                })
                .await
                .unwrap();
            let acs = endpoint(
                "AssertionConsumerService",
                "HTTP-POST",
                "Location=\"https://sp.example.com/acs-md\" index=\"0\"",
            );
            let import = |xml: String, source: fn(Vec<u8>) -> MetadataSource| {
                import_sp_metadata(
                    &f.idp,
                    MetadataImport {
                        application_id: crm,
                        source: source(xml.into_bytes()),
                        auto_refresh: false,
                    },
                )
            };
            // when
            let resigned = import(
                signed(&metadata_xml(&[other_key()], &acs), other_key()).to_xml(),
                MetadataSource::Xml,
            )
            .await;
            import(
                signed(&metadata_xml(&[sp_key(), other_key()], &acs), sp_key()).to_xml(),
                MetadataSource::File,
            )
            .await
            .unwrap();
            let setup_after_first = f.t.org.read(move |db| setup(db, crm)).await.unwrap();
            import(metadata_xml(&[sp_key()], ""), MetadataSource::Xml)
                .await
                .unwrap();
            let after_second = f.t.org.read(move |db| setup(db, crm)).await.unwrap();
            let anchors =
                f.t.org
                    .read(move |db| signing_anchors(db, find_config(db, crm)?.unwrap().id, t0()))
                    .await
                    .unwrap();
            // then: a signature must come from a pinned certificate, whatever KeyInfo says
            assert_eq!(
                resigned.unwrap_err().to_string(),
                "Could not import metadata: Metadata signature did not validate against any of the 1 pinned SP signing certificate(s)"
            );
            let config = &setup_after_first.config;
            assert_eq!(config.entity_id, "https://sp.example.com/imported");
            assert_eq!(
                (config.slo_sp_url.as_deref(), config.slo_sp_binding, config.slo_enabled),
                (Some("https://sp.example.com/slo2"), Some(SloBinding::Post), true)
            );
            assert_eq!(
                (
                    config.metadata_source_type,
                    config.metadata_last_refresh_status.as_deref()
                ),
                (Some(MetadataSourceType::File), Some("OK"))
            );
            let acs_rows = |s: &SamlSetup| {
                s.acs
                    .iter()
                    .map(|e| (e.acs_index, e.location.clone(), e.source, e.is_default))
                    .collect::<Vec<_>>()
            };
            assert_eq!(
                acs_rows(&setup_after_first),
                [
                    (
                        0,
                        "https://sp.example.com/acs-md".to_string(),
                        EndpointSource::Metadata,
                        true
                    ),
                    (5, "https://sp/manual".to_string(), EndpointSource::Manual, false),
                ]
            );
            let certificates = |s: &SamlSetup| {
                let mut rows: Vec<&SpCertificate> = s.sp_certificates.iter().collect();
                rows.sort_by_key(|c| c.id);
                rows.iter()
                    .map(|c| (c.source, c.dropped_from_metadata_at.is_some()))
                    .collect::<Vec<_>>()
            };
            assert_eq!(
                certificates(&setup_after_first),
                [
                    (CertificateSource::Manual, false),
                    (CertificateSource::MetadataFile, false)
                ]
            );
            // the second import publishes one certificate less and no ACS: the absent one is dropped and trusted no more
            assert_eq!(
                certificates(&after_second),
                [
                    (CertificateSource::Manual, false),
                    (CertificateSource::MetadataFile, true)
                ]
            );
            assert_eq!(
                acs_rows(&after_second),
                [(5, "https://sp/manual".to_string(), EndpointSource::Manual, false)]
            );
            assert_eq!(anchors, [sp_key().certificate.clone()]);
        }

        #[tokio::test]
        async fn should_leave_a_visible_failure_when_a_refresh_fails() {
            // given
            let f = fixture().await;
            let crm = f.crm;
            f.run("UPDATE saml_configs SET metadata_source_url = 'https://sp.example.com/md', metadata_auto_refresh = 1, metadata_last_refresh_status = 'OK'").await;
            let config = f.t.org.read(move |db| find_config(db, crm)).await.unwrap().unwrap();
            let url = config.metadata_source_url.clone().unwrap();
            // when
            let unreachable = refresh_with(
                &f.idp,
                config.clone(),
                url.clone(),
                admin_refuse("Metadata fetch from https://sp.example.com/md returned HTTP 503"),
            )
            .await;
            let failed = f.t.org.read(move |db| find_config(db, crm)).await.unwrap().unwrap();
            refresh_with(&f.idp, config, url, Ok(metadata_xml(&[sp_key()], "").into_bytes()))
                .await
                .unwrap();
            let refreshed = f.t.org.read(move |db| find_config(db, crm)).await.unwrap().unwrap();
            let without_url = refresh_sp_metadata(&f.idp, 99).await;
            let private = fetch_metadata("https://169.254.169.254/latest/meta-data").await;
            // then
            assert_eq!(
                unreachable.unwrap_err().to_string(),
                "Metadata fetch from https://sp.example.com/md returned HTTP 503"
            );
            assert_eq!(
                failed.metadata_last_refresh_status.as_deref(),
                Some("FAILED: Metadata fetch from https://sp.example.com/md returned HTTP 503")
            );
            assert_eq!(
                (failed.metadata_auto_refresh, failed.metadata_last_refreshed_at),
                (true, None)
            );
            assert_eq!(
                (
                    refreshed.metadata_last_refresh_status.as_deref(),
                    refreshed.metadata_last_refreshed_at
                ),
                (Some("OK"), Some(t0()))
            );
            assert_eq!(refreshed.entity_id, "https://sp.example.com/imported");
            assert_eq!(without_url.unwrap_err().to_string(), "No SAML config for appId=99");
            assert_eq!(
                private.unwrap_err().to_string(),
                "Metadata fetch failed for https://169.254.169.254/latest/meta-data: URL host resolves to a non-routable address (169.254.169.254): 169.254.169.254"
            );
        }

        #[tokio::test]
        async fn should_rotate_signing_keys_and_publish_them_in_metadata() {
            // given
            let f = fixture().await;
            let (crm, keys) = (f.crm, f.t.tenancy.keys().clone());
            let next = generate_key(SigningAlgorithm::EcdsaP384Sha384, "crm", t0()).unwrap();
            let next_pem = next.certificate.pem();
            // when
            let (first_id, next_id, only_key_refusal) =
                f.t.org
                    .write(move |tx| {
                        let config = find_config(tx, crm)?.unwrap();
                        let first_id = signing_keys(tx, config.id)?[0].id;
                        let refusal = deactivate_key(tx, crm, first_id).unwrap_err().to_string();
                        let next_id = store_signing_key(tx, &keys, (config.id, KeyStatus::Next), &next, t0())?;
                        Ok((first_id, next_id, refusal))
                    })
                    .await
                    .unwrap();
            let idp = f.idp.clone();
            let staged =
                f.t.org
                    .read(move |db| idp_metadata(db, &idp, "crm"))
                    .await
                    .unwrap()
                    .unwrap();
            let (wrong_promotion, statuses, pem) =
                f.t.org
                    .write(move |tx| {
                        let wrong = promote_key(tx, crm, first_id).unwrap_err().to_string();
                        promote_key(tx, crm, next_id)?;
                        let statuses: Vec<(i64, KeyStatus)> =
                            all(tx, "SELECT id, status FROM saml_signing_keys ORDER BY id", [])?;
                        Ok((wrong, statuses, certificate_pem(tx, crm, next_id)?))
                    })
                    .await
                    .unwrap();
            let issued = sso(&f.idp, post(&request_xml("_k1", "")), Some(f.ada.clone()))
                .await
                .unwrap();
            let idp = f.idp.clone();
            let unknown = f.t.org.read(move |db| idp_metadata(db, &idp, "nope")).await.unwrap();
            // then
            assert_eq!(
                only_key_refusal,
                "Cannot deactivate the only signing key: generate a next key first, then deactivate."
            );
            assert_eq!(
                xml::parse(&staged).unwrap().descendants(MD_NS, "KeyDescriptor").len(),
                2
            );
            assert!(staged.contains(&format!(
                "<md:SingleLogoutService Binding=\"{BINDING_REDIRECT}\" Location=\"{BASE}/saml/crm/logout\"/>"
            )));
            assert_eq!(wrong_promotion, format!("Not a promotable next key: id={first_id}"));
            assert_eq!(statuses, [(first_id, KeyStatus::Retired), (next_id, KeyStatus::Active)]);
            assert_eq!(pem, next_pem);
            let (response, _) = delivered(&issued);
            let assertion = assertion_of(&response);
            assert!(validates(
                assertion,
                root_signatures(assertion)[0],
                &Certificate::from_pem(&next_pem).unwrap()
            ));
            assert_eq!(
                assertion.descendants(DS_NS, "SignatureMethod")[0].attr("Algorithm"),
                Some(SigAlg::EcdsaSha384.uri())
            );
            assert_eq!(unknown, None);
        }

        #[tokio::test]
        async fn should_consume_a_request_id_once_until_it_expires() {
            // given
            let f = fixture().await;
            // when
            let uses =
                f.t.org
                    .write(|tx| {
                        let later = t0().plus(CONSUMED_ID_TTL).plus(Duration::from_secs(1));
                        Ok([
                            consume_request_id(tx, "acme|1|_a", t0())?,
                            consume_request_id(tx, "acme|1|_a", t0())?,
                            consume_request_id(tx, "acme|2|_a", t0())?,
                            consume_request_id(tx, "acme|1|_a", later)?,
                        ])
                    })
                    .await
                    .unwrap();
            // then
            assert_eq!(uses, [true, false, true, true]);
        }

        #[tokio::test]
        async fn should_record_what_a_diagnostic_run_found() {
            // given
            let f = fixture().await;
            let (crm, idp) = (f.crm, f.idp.clone());
            let actor = || DiagnosticActor {
                user: Some((1, "owner".into())),
                source_ip: None,
            };
            // when
            let (sign_in, logout, broken) =
                f.t.org
                    .write(move |tx| {
                        let sign_in = diagnose(tx, &idp, crm, (Diagnostic::SignIn, actor()))?;
                        let logout = diagnose(tx, &idp, crm, (Diagnostic::Logout, actor()))?;
                        exec(tx, "UPDATE saml_configs SET encryption_enabled = 1", [])?;
                        Ok((sign_in, logout, diagnose(tx, &idp, crm, (Diagnostic::SignIn, actor()))?))
                    })
                    .await
                    .unwrap();
            // then
            assert!(
                sign_in.ok
                    && sign_in
                        .detail
                        .starts_with("Built + signed sample Response (sign=ASSERTION) in ")
            );
            assert!(logout.ok && logout.detail.starts_with("Signed + verified sample in "));
            assert!(
                !broken.ok
                    && broken
                        .detail
                        .starts_with("SSO pipeline failed: Assertion encryption is on")
            );
            let results: Vec<String> = f.events().await.into_iter().map(|(result, _)| result).collect();
            assert_eq!(results, ["TEST", "TEST", "ERROR"]);
        }
    }
}

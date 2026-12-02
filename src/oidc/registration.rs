//! OpenID Connect Dynamic Client Registration 1.0 (the RFC 7591 and RFC 7592 subset this provider offers), and
//! the `initiate_login_uri` of OIDC Core §4. An organization's admin opens registration by generating an initial
//! access token. A registered client is an OIDC application that starts disabled and with no group: nothing is
//! sent to its addresses and nobody signs in through it until an admin enables it and grants access.

use anyhow::Result;
use rusqlite::{Connection, Transaction, params};
use serde::Deserialize;
use serde_json::{Map, Value, json};

use super::{
    Client, ClientSettings, ClientType, MAX_SHORT_PARAM, UriList, add_uri, client_by_client_id, client_of_application,
    generate_client_secret, redirect_uri_problem, registered_uris, save_client_settings, uri_parts,
};
use crate::crypto;
use crate::domain::Refusal;
use crate::domain::accounts::is_format;
use crate::domain::applications::{self, App, AppKind, NewApp};
use crate::rules;
use crate::tenancy::{Ts, exec, scalar, value};

pub const PATH: &str = "/oidc/register";

pub const MAX_REQUEST_BYTES: usize = 64 * 1024;
const MAX_REDIRECT_URIS: usize = 10;
const MAX_CLIENT_NAME_CHARS: usize = 100;
const MAX_DYNAMIC_CLIENTS: i64 = 200;
const DEFAULT_CLIENT_NAME: &str = "Dynamically registered client";
const CODE_GRANT: &str = "authorization_code";
const REFRESH_GRANT: &str = "refresh_token";
const SECRET_BASIC: &str = "client_secret_basic";
const NO_SECRET: &str = "none";
const AUTH_METHODS: [&str; 2] = [SECRET_BASIC, "client_secret_post"];

#[derive(Debug, PartialEq, thiserror::Error)]
pub enum Refused {
    #[error("dynamic client registration is closed for this organization")]
    Closed,
    /// No bearer token, a wrong one, or one for another client.
    #[error("registration call without a valid bearer token")]
    InvalidToken,
    #[error("{0}")]
    InvalidRedirectUri(String),
    #[error("{0}")]
    InvalidClientMetadata(String),
}

impl Refused {
    /// The `error` member of the JSON answer (RFC 7591 §3.2.2, RFC 6750 §3.1).
    pub fn code(&self) -> &'static str {
        match self {
            Refused::Closed => "not_found",
            Refused::InvalidToken => "invalid_token",
            Refused::InvalidRedirectUri(_) => "invalid_redirect_uri",
            Refused::InvalidClientMetadata(_) => "invalid_client_metadata",
        }
    }
}

/// The client metadata of a registration request that this provider reads. RFC 7591 §2: the rest is ignored.
#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(default)]
struct Metadata {
    redirect_uris: Vec<String>,
    client_name: Option<String>,
    response_types: Option<Vec<String>>,
    grant_types: Option<Vec<String>>,
    token_endpoint_auth_method: Option<String>,
    initiate_login_uri: Option<String>,
}

impl Metadata {
    fn parse(body: &[u8]) -> Result<Metadata, Refused> {
        let refused = |error: serde_json::Error| {
            Refused::InvalidClientMetadata(format!(
                "The registration request is not a JSON object of client metadata: {error}"
            ))
        };
        // A derived struct also reads a JSON array, field by position; RFC 7591 §2 asks for an object.
        let members: Map<String, Value> = serde_json::from_slice(body).map_err(refused)?;
        serde_json::from_value(Value::Object(members)).map_err(refused)
    }

    fn first_redirect_uri_problem(&self) -> Option<String> {
        self.redirect_uris
            .iter()
            .find_map(|uri| redirect_uri_problem(uri).err())
    }

    fn repeated_redirect_uri(&self) -> Option<&str> {
        let mut seen = std::collections::BTreeSet::new();
        self.redirect_uris
            .iter()
            .map(|uri| uri.trim())
            .find(|uri| !seen.insert(*uri))
    }

    fn has_short_redirect_uris(&self) -> bool {
        self.redirect_uris
            .iter()
            .all(|uri| uri.chars().count() <= MAX_SHORT_PARAM)
    }

    fn grants(&self) -> Vec<&str> {
        match &self.grant_types {
            Some(grants) => grants.iter().map(String::as_str).collect(),
            None => vec![CODE_GRANT],
        }
    }

    fn auth_method(&self) -> &str {
        self.token_endpoint_auth_method.as_deref().unwrap_or(SECRET_BASIC)
    }

    fn name(&self) -> &str {
        self.client_name.as_deref().unwrap_or(DEFAULT_CLIENT_NAME)
    }
}

rules! {
    /// What an `initiate_login_uri` must be: OIDC Core §4 and Registration §2 ask for an https URL.
    fn initiate_login_uri_rule(value: &str, uri: Option<&super::UriParts<'_>>) -> Result<(), String> {
        is_short:            value.chars().count() <= MAX_SHORT_PARAM
            => format!("Initiate login URI must have at most {MAX_SHORT_PARAM} characters, got {}", value.chars().count()),
        no_space_or_control: value.chars().all(|c| c > ' ' && !c.is_control() && !is_format(c))
            => "Initiate login URI must not contain spaces, control or invisible characters".into(),
        absolute_with_host:  uri.is_some_and(|uri| uri.host.is_some())
            => format!("Initiate login URI must be an absolute URL with a host: {value}"),
        is_https:            uri.is_some_and(|uri| uri.scheme.eq_ignore_ascii_case("https"))
            => format!("Initiate login URI must use https: {value}"),
        no_fragment:         !value.contains('#')
            => "Initiate login URI must not contain a fragment".into(),
        no_credentials:      uri.is_some_and(|uri| !uri.has_user_info)
            => "Initiate login URI must not embed credentials".into(),
    }
}

pub fn initiate_login_uri_problem(value: &str) -> Result<(), String> {
    initiate_login_uri_rule(value, uri_parts(value).as_ref())
}

rules! {
    /// What a registration request may ask for, in the order the answers are most useful to its author.
    fn metadata_rule(metadata: &Metadata) -> Result<(), Refused> {
        redirect_uris_counted: (1..=MAX_REDIRECT_URIS).contains(&metadata.redirect_uris.len())
            => Refused::InvalidRedirectUri(format!(
                "redirect_uris must list 1 to {MAX_REDIRECT_URIS} addresses, got {}", metadata.redirect_uris.len())),
        redirect_uris_short: metadata.has_short_redirect_uris()
            => Refused::InvalidRedirectUri(format!(
                "each of redirect_uris must have at most {MAX_SHORT_PARAM} characters")),
        redirect_uris_registrable: metadata.first_redirect_uri_problem().is_none()
            => Refused::InvalidRedirectUri(metadata.first_redirect_uri_problem().unwrap_or_default()),
        redirect_uris_distinct: metadata.repeated_redirect_uri().is_none()
            => Refused::InvalidRedirectUri(format!(
                "redirect_uris lists {} twice", metadata.repeated_redirect_uri().unwrap_or_default())),
        client_name_fits: !metadata.name().trim().is_empty() && metadata.name().chars().count() <= MAX_CLIENT_NAME_CHARS
            => Refused::InvalidClientMetadata(format!(
                "client_name must have 1 to {MAX_CLIENT_NAME_CHARS} characters, got {}", metadata.name().chars().count())),
        // The name is shown where a person decides: the consent screen and the admin's applications list.
        client_name_visible: !metadata.name().chars().any(|c| c.is_control() || is_format(c))
            => Refused::InvalidClientMetadata(
                "client_name must not contain control characters or invisible formatting characters".into()),
        response_type_is_code: metadata.response_types.as_deref().is_none_or(|types| types == ["code"])
            => Refused::InvalidClientMetadata(format!(
                "response_types {:?} is not supported; only [\"code\"] is",
                metadata.response_types.as_deref().unwrap_or_default())),
        grant_types_supported: metadata.grants().contains(&CODE_GRANT)
                && metadata.grants().iter().all(|grant| [CODE_GRANT, REFRESH_GRANT].contains(grant))
            => Refused::InvalidClientMetadata(format!(
                "grant_types {:?} is not supported; authorization_code is required and refresh_token is optional",
                metadata.grants())),
        auth_method_supported: AUTH_METHODS.contains(&metadata.auth_method())
            => Refused::InvalidClientMetadata(format!(
                "token_endpoint_auth_method {} is not supported; only {} are",
                metadata.auth_method(), AUTH_METHODS.join(" and "))),
        initiate_login_uri_usable: metadata.initiate_login_uri.as_deref().is_none_or(|uri| initiate_login_uri_problem(uri).is_ok())
            => Refused::InvalidClientMetadata(
                metadata.initiate_login_uri.as_deref().and_then(|uri| initiate_login_uri_problem(uri).err()).unwrap_or_default()),
    }
}

// ---- the organization's policy ----------------------------------------------------------------------------------

pub fn is_open(db: &Connection) -> Result<bool> {
    value(db, "SELECT EXISTS(SELECT 1 FROM oidc_registration_policy)", [])
}

/// Opens registration, or replaces the token of an open one. Returns the initial access token, the only moment
/// it is readable; the previous one stops working.
pub fn open(tx: &Transaction<'_>, now: Ts) -> Result<String> {
    let token = crypto::token();
    exec(
        tx,
        "INSERT INTO oidc_registration_policy (id, initial_access_token_hash, updated_at) VALUES (1, ?1, ?2)
         ON CONFLICT (id) DO UPDATE SET initial_access_token_hash = excluded.initial_access_token_hash,
            updated_at = excluded.updated_at",
        params![crypto::token_hash(&token).as_slice(), now],
    )?;
    Ok(token)
}

/// Clients registered so far stay, as applications an admin manages. False when it was closed already.
pub fn close(tx: &Transaction<'_>) -> Result<bool> {
    Ok(exec(tx, "DELETE FROM oidc_registration_policy", [])? > 0)
}

fn token_matches(stored_hash: &[u8], bearer: Option<&str>) -> bool {
    bearer.is_some_and(|token| crypto::ct_eq(stored_hash, &crypto::token_hash(token)))
}

fn require_open(db: &Connection) -> Result<Vec<u8>> {
    let hash: Option<Vec<u8>> = scalar(db, "SELECT initial_access_token_hash FROM oidc_registration_policy", [])?;
    Ok(hash.ok_or(Refused::Closed)?)
}

// ---- register, read, unregister ---------------------------------------------------------------------------------

fn no_saml(_: &Transaction<'_>, _: &App, _: Ts) -> Result<()> {
    Ok(())
}

fn registration_client_uri(issuer: &str, client_id: &str) -> String {
    format!("{issuer}{PATH}?client_id={client_id}")
}

fn client_metadata(db: &Connection, client: &Client, issuer: &str) -> Result<Map<String, Value>> {
    let name = applications::get(db, client.application_id)?.name;
    let redirect_uris: Vec<String> = registered_uris(db, UriList::Redirect, client.id)?
        .into_iter()
        .map(|registered| registered.uri)
        .collect();
    let grants: &[&str] = if client.allow_refresh_tokens {
        &[CODE_GRANT, REFRESH_GRANT]
    } else {
        &[CODE_GRANT]
    };
    let mut members = Map::new();
    members.insert("client_id".into(), json!(client.client_id));
    members.insert("client_id_issued_at".into(), json!(client.inserted_at.epoch_second()));
    members.insert("client_name".into(), json!(name));
    members.insert("redirect_uris".into(), json!(redirect_uris));
    members.insert("response_types".into(), json!(["code"]));
    members.insert("grant_types".into(), json!(grants));
    let auth_method = match client.client_type {
        ClientType::Public => NO_SECRET,
        ClientType::Confidential => SECRET_BASIC,
    };
    members.insert("token_endpoint_auth_method".into(), json!(auth_method));
    members.insert("scope".into(), json!(client.scopes));
    if let Some(uri) = &client.initiate_login_uri {
        members.insert("initiate_login_uri".into(), json!(uri));
    }
    members.insert(
        "registration_client_uri".into(),
        json!(registration_client_uri(issuer, &client.client_id)),
    );
    Ok(members)
}

fn require_room(db: &Connection) -> Result<()> {
    let holding_a_token: i64 = value(
        db,
        "SELECT count(*) FROM oidc_clients WHERE registration_token_hash IS NOT NULL",
        [],
    )?;
    if holding_a_token >= MAX_DYNAMIC_CLIENTS {
        return Err(Refused::InvalidClientMetadata(format!(
            "This organization already holds {MAX_DYNAMIC_CLIENTS} registered clients with a token of their own; remove some first"
        ))
        .into());
    }
    Ok(())
}

fn mark_registered(tx: &Transaction<'_>, application_id: i64, metadata: &Metadata, token: &str) -> Result<()> {
    exec(
        tx,
        "UPDATE oidc_clients SET initiate_login_uri = ?2, registration_token_hash = ?3 WHERE application_id = ?1",
        params![
            application_id,
            metadata.initiate_login_uri,
            crypto::token_hash(token).as_slice()
        ],
    )?;
    Ok(())
}

/// `POST /oidc/register`: creates the application and its client, and returns the Client Information Response
/// with the two secrets that are never readable again.
pub fn register(tx: &Transaction<'_>, bearer: Option<&str>, body: &[u8], issuer: &str, now: Ts) -> Result<Value> {
    if !token_matches(&require_open(tx)?, bearer) {
        return Err(Refused::InvalidToken.into());
    }
    let metadata = Metadata::parse(body)?;
    metadata_rule(&metadata)?;
    require_room(tx)?;
    let new_app = NewApp {
        kind: AppKind::Oidc,
        name: metadata.name().to_string(),
        slug: format!("dcr-{}", crypto::hex(&crypto::random_bytes::<8>())),
    };
    let app = applications::create(tx, &new_app, now, &no_saml)?;
    applications::start_disabled(tx, app.id, now)?;
    for uri in &metadata.redirect_uris {
        add_uri(tx, UriList::Redirect, app.id, uri, now)?;
    }
    let secret = generate_client_secret(tx, app.id, now)?;
    let settings = ClientSettings {
        scopes: ["openid", "profile", "email"].map(String::from).to_vec(),
        // The name on the consent screen is the client's own claim, so the person is always asked.
        require_consent: true,
        require_pkce: true,
        allow_refresh_tokens: metadata.grants().contains(&REFRESH_GRANT),
    };
    save_client_settings(tx, app.id, &settings, now)?;
    let registration_token = crypto::token();
    mark_registered(tx, app.id, &metadata, &registration_token)?;
    let client = client_of_application(tx, app.id)?
        .ok_or_else(|| anyhow::anyhow!("application {} just registered has no OIDC client", app.id))?;
    let mut members = client_metadata(tx, &client, issuer)?;
    members.insert("token_endpoint_auth_method".into(), json!(metadata.auth_method()));
    members.insert("client_secret".into(), json!(secret));
    members.insert("client_secret_expires_at".into(), json!(0));
    members.insert("registration_access_token".into(), json!(registration_token));
    Ok(Value::Object(members))
}

/// The dynamically registered client the bearer token is the registration access token of.
fn own_client(db: &Connection, bearer: Option<&str>, client_id: &str) -> Result<Client> {
    require_open(db)?;
    let client = client_by_client_id(db, client_id)?;
    let owned = client.filter(|client| {
        client
            .registration_token_hash
            .as_deref()
            .is_some_and(|hash| token_matches(hash, bearer))
    });
    Ok(owned.ok_or(Refused::InvalidToken)?)
}

/// `GET /oidc/register?client_id=`: the Client Read Response. Without the secret and the registration access
/// token: only their hashes are kept.
pub fn read(db: &Connection, bearer: Option<&str>, client_id: &str, issuer: &str) -> Result<Value> {
    let client = own_client(db, bearer, client_id)?;
    Ok(Value::Object(client_metadata(db, &client, issuer)?))
}

pub fn application_to_unregister(db: &Connection, bearer: Option<&str>, client_id: &str) -> Result<i64> {
    Ok(own_client(db, bearer, client_id)?.application_id)
}

// ---- initiate_login_uri -----------------------------------------------------------------------------------------

/// Sets the address from the admin pages; blank clears it.
pub fn save_initiate_login_uri(tx: &Transaction<'_>, application_id: i64, uri: &str, now: Ts) -> Result<()> {
    let uri = Some(uri.trim()).filter(|uri| !uri.is_empty());
    if let Some(uri) = uri {
        initiate_login_uri_problem(uri).map_err(Refusal::Rejected)?;
    }
    let client = super::client_for(tx, application_id, now)?;
    exec(
        tx,
        "UPDATE oidc_clients SET initiate_login_uri = ?2, updated_at = ?3 WHERE id = ?1",
        params![client.id, uri, now],
    )?;
    Ok(())
}

/// Ends the client's own management of its registration: its registration access token stops working, so
/// only an admin can remove the application. False when the application had no such token.
pub fn detach(tx: &Transaction<'_>, application_id: i64, now: Ts) -> Result<bool> {
    let detached = exec(
        tx,
        "UPDATE oidc_clients SET registration_token_hash = NULL, updated_at = ?2
         WHERE application_id = ?1 AND registration_token_hash IS NOT NULL",
        params![application_id, now],
    )?;
    Ok(detached > 0)
}

/// OIDC Core §4: the address our launcher opens so that the client starts a sign-in here.
fn third_party_login_url(initiate_login_uri: &str, issuer: &str) -> String {
    let separator = if initiate_login_uri.contains('?') { '&' } else { '?' };
    format!("{initiate_login_uri}{separator}iss={}", super::form_encode(issuer))
}

/// Where a launcher tile or an "Open" link sends the browser: the `initiate_login_uri` when the application
/// names one, otherwise its launcher URL.
pub fn launch_url(initiate_login_uri: Option<&str>, launcher_url: Option<String>, issuer: &str) -> Option<String> {
    initiate_login_uri
        .map(|uri| third_party_login_url(uri, issuer))
        .or(launcher_url)
}

pub fn initiate_login_uri_of(db: &Connection, application_id: i64) -> Result<Option<String>> {
    let uri: Option<Option<String>> = scalar(
        db,
        "SELECT oc.initiate_login_uri FROM oidc_clients oc JOIN applications app ON app.id = oc.application_id
         WHERE app.id = ?1 AND app.type = 'OIDC'",
        [application_id],
    )?;
    Ok(uri.flatten())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn metadata() -> Metadata {
        Metadata {
            redirect_uris: vec!["https://rp.example/cb".into()],
            ..Metadata::default()
        }
    }

    #[test]
    fn should_check_registration_metadata_in_order() {
        // given
        let with = |change: fn(&mut Metadata)| {
            let mut changed = metadata();
            change(&mut changed);
            changed
        };
        let cases: [(Metadata, Option<&str>); 16] = [
            (metadata(), None),
            (with(|m| m.redirect_uris.clear()), Some("invalid_redirect_uri")),
            (
                with(|m| m.redirect_uris = vec![format!("https://rp.example/{}", "a".repeat(MAX_SHORT_PARAM))]),
                Some("invalid_redirect_uri"),
            ),
            (
                with(|m| m.grant_types = Some(vec![CODE_GRANT.into(), "implicit".into()])),
                Some("invalid_client_metadata"),
            ),
            (
                with(|m| m.redirect_uris = vec!["https://rp.example/cb".into(); 11]),
                Some("invalid_redirect_uri"),
            ),
            (
                with(|m| m.redirect_uris = vec!["http://rp.example/cb".into()]),
                Some("invalid_redirect_uri"),
            ),
            (
                with(|m| m.redirect_uris.push("https://rp.example/cb".into())),
                Some("invalid_redirect_uri"),
            ),
            (
                with(|m| m.client_name = Some(" ".into())),
                Some("invalid_client_metadata"),
            ),
            (
                with(|m| m.client_name = Some("n".repeat(101))),
                Some("invalid_client_metadata"),
            ),
            (
                with(|m| m.client_name = Some("Wiki\u{202E}".into())),
                Some("invalid_client_metadata"),
            ),
            (
                with(|m| m.client_name = Some("Sl\u{200B}ack".into())),
                Some("invalid_client_metadata"),
            ),
            (
                with(|m| m.response_types = Some(vec!["id_token".into()])),
                Some("invalid_client_metadata"),
            ),
            (
                with(|m| m.grant_types = Some(vec!["implicit".into()])),
                Some("invalid_client_metadata"),
            ),
            (
                with(|m| m.grant_types = Some(vec![CODE_GRANT.into(), REFRESH_GRANT.into()])),
                None,
            ),
            (
                with(|m| m.token_endpoint_auth_method = Some("private_key_jwt".into())),
                Some("invalid_client_metadata"),
            ),
            (
                with(|m| m.initiate_login_uri = Some("http://rp.example/login".into())),
                Some("invalid_client_metadata"),
            ),
        ];
        // when
        let verdicts = cases
            .iter()
            .map(|(metadata, _)| metadata_rule(metadata).err().map(|refused| refused.code()));
        // then
        let expected = cases.iter().map(|(_, expected)| *expected);
        assert_eq!(verdicts.collect::<Vec<_>>(), expected.collect::<Vec<_>>());
        assert_eq!(
            metadata_rule::RULES,
            [
                "redirect_uris_counted",
                "redirect_uris_short",
                "redirect_uris_registrable",
                "redirect_uris_distinct",
                "client_name_fits",
                "client_name_visible",
                "response_type_is_code",
                "grant_types_supported",
                "auth_method_supported",
                "initiate_login_uri_usable",
            ]
        );
    }

    #[test]
    fn should_name_the_offending_value_in_a_refusal() {
        // given
        let (mut twice, mut implicit) = (metadata(), metadata());
        twice.redirect_uris.push("https://rp.example/cb".into());
        implicit.response_types = Some(vec!["id_token".into()]);
        // when
        let messages = [twice, implicit].map(|asked| metadata_rule(&asked).unwrap_err().to_string());
        // then
        assert_eq!(
            messages,
            [
                "redirect_uris lists https://rp.example/cb twice",
                "response_types [\"id_token\"] is not supported; only [\"code\"] is"
            ]
        );
    }

    #[test]
    fn should_accept_only_an_https_initiate_login_uri() {
        // given
        let cases = [
            ("https://rp.example/login", true),
            ("https://rp.example/login?tenant=a", true),
            ("http://rp.example/login", false),
            ("http://localhost/login", false),
            ("/login", false),
            ("https://user:pw@rp.example/login", false),
            ("https://rp.example/login#top", false),
            ("https://rp.example/log in", false),
            ("https://rp.example/login\u{007F}", false),
            ("https://rp.example/login\u{0085}", false),
        ];
        // when
        let verdicts = cases.map(|(uri, _)| initiate_login_uri_problem(uri).is_ok());
        let too_long = initiate_login_uri_problem(&format!("https://rp.example/{}", "a".repeat(MAX_SHORT_PARAM)));
        // then
        assert_eq!(verdicts, cases.map(|(_, usable)| usable));
        assert!(too_long.is_err_and(|problem| problem.contains("at most 2048 characters")));
    }

    #[test]
    fn should_add_the_issuer_to_the_initiate_login_uri() {
        // given
        let issuer = "https://acme.sovrain.net";
        // when
        let plain = third_party_login_url("https://rp.example/login", issuer);
        let with_query = third_party_login_url("https://rp.example/login?tenant=a", issuer);
        // then
        assert_eq!(plain, "https://rp.example/login?iss=https%3A%2F%2Facme.sovrain.net");
        assert_eq!(
            with_query,
            "https://rp.example/login?tenant=a&iss=https%3A%2F%2Facme.sovrain.net"
        );
    }
}

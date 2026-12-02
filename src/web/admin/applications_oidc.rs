//! The OpenID Connect side of an application: client registration and secret, redirect and post-logout URIs,
//! claim mappings, sign-out settings, the provider's endpoints, diagnostics (Java ApplicationsAdminController,
//! `/oidc/**` routes and `OidcApplicationDetailView`). Every rule is in `oidc.rs`.

use std::time::Instant;

use anyhow::Result;
use askama::Template;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, RawQuery, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::{get, post};
use rusqlite::Connection;
use serde::Deserialize;

use super::applications::{Diagnostic, EventRow, is_on, recent_activity, refused, saved, with_nav_apps};
use crate::domain::accounts::RequestMeta;
use crate::domain::applications::{self as apps, App, AuthEvent, AuthEventKind, AuthResult, GroupAccess};
use crate::domain::{attributes, groups};
use crate::oidc::registration;
use crate::oidc::{self, ClaimMapping, Client, ClientSettings, ClientType, RedirectUri, ScopeRelease, UriList};
use crate::tenancy::Ts;
use crate::web::oidc::provider;
use crate::web::page::{Page, filters, utf16_prefix};
use crate::web::{AppState, Error, Form, Htmx, OrgCtx, SignedIn, no_leak, parse_urlencoded, redirect, render};

/// The scopes a claim may be attached to: `openid` is always granted, so a claim on it would bypass consent.
pub const CONSENTABLE_SCOPES: [&str; 3] = ["profile", "email", "groups"];
const ALL_SCOPES: [&str; 4] = ["openid", "profile", "email", "groups"];

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/admin/applications/{id}/oidc/claims", post(add_claim))
        .route(
            "/admin/applications/{id}/oidc/claims/{mapping_id}/remove",
            post(remove_claim),
        )
        .route("/admin/applications/{id}/oidc/test-sign-in", post(test_sign_in))
        .route("/admin/applications/{id}/oidc/test-sign-out", post(test_sign_out))
        .route(
            "/admin/applications/{id}/oidc/disconnect-everyone",
            post(disconnect_everyone),
        )
        .route("/admin/applications/{id}/oidc/settings", post(save_settings))
        .route("/admin/applications/{id}/oidc/type", post(change_type))
        .route("/admin/applications/{id}/oidc/client", get(client_region))
        .route("/admin/applications/{id}/oidc/secret/confirm", get(confirm_secret))
        .route("/admin/applications/{id}/oidc/type/confirm", get(confirm_type))
        .route("/admin/applications/{id}/oidc/secret", post(generate_secret))
        .route("/admin/applications/{id}/oidc/redirects", post(add_redirect))
        .route(
            "/admin/applications/{id}/oidc/redirects/{uri_id}/remove",
            post(remove_redirect),
        )
        .route(
            "/admin/applications/{id}/oidc/logout-enabled",
            post(save_logout_enabled),
        )
        .route("/admin/applications/{id}/oidc/backchannel", post(save_backchannel))
        .route("/admin/applications/{id}/oidc/frontchannel", post(save_frontchannel))
        .route(
            "/admin/applications/{id}/oidc/initiate-login",
            post(save_initiate_login),
        )
        .route("/admin/applications/{id}/oidc/post-logout", post(add_post_logout))
        .route(
            "/admin/applications/{id}/oidc/post-logout/{uri_id}/remove",
            post(remove_post_logout),
        )
}

// ---- views ------------------------------------------------------------------------------------------------------

/// The addresses an administrator hands to the relying party, read out of the discovery document itself.
pub struct ProviderEndpoints {
    issuer: String,
    discovery_url: String,
    authorization_endpoint: String,
    token_endpoint: String,
    userinfo_endpoint: String,
    jwks_uri: String,
    end_session_endpoint: String,
}

impl ProviderEndpoints {
    fn of(discovery: &str) -> Result<ProviderEndpoints> {
        let document: serde_json::Value = serde_json::from_str(discovery)?;
        let text = |key: &str| {
            document[key]
                .as_str()
                .map(String::from)
                .ok_or_else(|| anyhow::anyhow!("Discovery document has no {key}"))
        };
        let issuer = text("issuer")?;
        Ok(ProviderEndpoints {
            discovery_url: format!("{issuer}/.well-known/openid-configuration"),
            authorization_endpoint: text("authorization_endpoint")?,
            token_endpoint: text("token_endpoint")?,
            userinfo_endpoint: text("userinfo_endpoint")?,
            jwks_uri: text("jwks_uri")?,
            end_session_endpoint: text("end_session_endpoint")?,
            issuer,
        })
    }
}

/// What an OIDC application page shows: identity, client registration, who may reach it, what happened.
pub struct OidcDetail {
    app: App,
    provider: ProviderEndpoints,
    client: Client,
    redirect_uris: Vec<RedirectUri>,
    post_logout_uris: Vec<RedirectUri>,
    group_access: Vec<GroupAccess>,
    assignable_groups: Vec<groups::Group>,
    claim_mappings: Vec<ClaimMapping>,
    scope_releases: Vec<ScopeRelease>,
    available_source_attributes: Vec<String>,
    recent_activity: Vec<EventRow>,
    consent_count: i64,
}

impl OidcDetail {
    fn monogram(&self) -> String {
        if self.app.name.is_empty() {
            return "?".into();
        }
        utf16_prefix(&self.app.name, 1).to_uppercase()
    }
}

#[derive(Template)]
#[template(path = "admin/application-detail-oidc.html")]
struct OidcDetailPage {
    page: Page,
    view: OidcDetail,
}

#[derive(Template)]
#[template(path = "admin/application-oidc-client.html")]
struct ClientRegion {
    client: Client,
    new_secret: Option<String>,
}

#[derive(Template)]
#[template(path = "admin/application-oidc-settings.html")]
struct SettingsRegion {
    client: Client,
    scope_releases: Vec<ScopeRelease>,
}

#[derive(Template)]
#[template(path = "admin/application-oidc-client-and-settings.html")]
struct ClientAndSettings {
    client: Client,
    scope_releases: Vec<ScopeRelease>,
    new_secret: Option<String>,
}

#[derive(Template)]
#[template(path = "admin/application-oidc-confirm.html")]
struct Confirm {
    application_id: i64,
    action: &'static str,
    pending_type: String,
}

#[derive(Template)]
#[template(path = "admin/application-oidc-redirects.html")]
struct RedirectsRegion {
    application_id: i64,
    redirect_uris: Vec<RedirectUri>,
}

#[derive(Template)]
#[template(path = "admin/application-oidc-signout.html")]
struct SignoutRegion {
    application_id: i64,
    client: Client,
    post_logout_uris: Vec<RedirectUri>,
}

#[derive(Template)]
#[template(path = "admin/application-oidc-claims.html")]
struct ClaimsRegion {
    application_id: i64,
    mappings: Vec<ClaimMapping>,
    available_source_attributes: Vec<String>,
}

#[derive(Template)]
#[template(path = "admin/application-oidc-activity.html")]
struct ActivityRegion {
    application_id: i64,
    events: Vec<EventRow>,
    consent_count: i64,
    result: Option<Diagnostic>,
}

/// What either protocol may map from: the built-ins, then whatever the organization defined.
pub(super) fn source_attributes(db: &Connection) -> Result<Vec<String>> {
    let defined = attributes::definitions(db)?.into_iter().map(|d| d.name);
    Ok(attributes::BUILT_IN
        .iter()
        .map(|(name, _)| name.to_string())
        .chain(defined)
        .collect())
}

pub(super) async fn detail(app: &AppState, org: &OrgCtx, page: Page, found: App) -> Result<Response, Error> {
    let now = app.now();
    let provider = provider(app, &org.0).await?;
    let endpoints = ProviderEndpoints::of(&provider.run(|p| p.discovery()).await?)?;
    let id = found.id;
    let view = org
        .write(move |tx| {
            let client = oidc::client_for(tx, id, now)?;
            Ok(OidcDetail {
                app: found,
                provider: endpoints,
                redirect_uris: oidc::registered_uris(tx, UriList::Redirect, client.id)?,
                post_logout_uris: oidc::registered_uris(tx, UriList::PostLogout, client.id)?,
                group_access: apps::group_access_of(tx, id)?,
                assignable_groups: apps::groups_without_access(tx, id)?,
                claim_mappings: oidc::claim_mappings(tx, client.id)?,
                scope_releases: oidc::describe_scopes(tx, client.id, &ALL_SCOPES)?,
                available_source_attributes: source_attributes(tx)?,
                recent_activity: recent_activity(tx, id)?,
                consent_count: oidc::count_consents(tx, client.id)?,
                client,
            })
        })
        .await?;
    let page = with_nav_apps(page, org).await?;
    render(&OidcDetailPage { page, view })
}

// ---- helpers ----------------------------------------------------------------------------------------------------

fn detail_redirect(id: i64) -> Response {
    redirect(&format!("/admin/applications/{id}"))
}

/// A parameter as Spring read it: the query string first, then the form body.
fn parameter(query: Option<&str>, body: &[u8], name: &str) -> Option<String> {
    let mut found = parse_urlencoded(query.unwrap_or_default().as_bytes());
    found.extend(parse_urlencoded(body));
    found.into_iter().find(|(key, _)| key == name).map(|(_, value)| value)
}

fn client_type_of(name: Option<String>) -> Result<ClientType, Error> {
    match name.as_deref() {
        Some("CONFIDENTIAL") => Ok(ClientType::Confidential),
        Some("PUBLIC") => Ok(ClientType::Public),
        _ => Err(Error::status(StatusCode::BAD_REQUEST)),
    }
}

fn type_name(client_type: ClientType) -> &'static str {
    match client_type {
        ClientType::Confidential => "CONFIDENTIAL",
        ClientType::Public => "PUBLIC",
    }
}

async fn client_and_releases(org: &OrgCtx, id: i64, now: Ts) -> Result<(Client, Vec<ScopeRelease>)> {
    org.write(move |tx| {
        let client = oidc::client_for(tx, id, now)?;
        let releases = oidc::describe_scopes(tx, client.id, &ALL_SCOPES)?;
        Ok((client, releases))
    })
    .await
}

// ---- client -----------------------------------------------------------------------------------------------------

async fn client_region(
    State(app): State<AppState>,
    org: OrgCtx,
    Htmx(htmx): Htmx,
    Path(id): Path<i64>,
) -> Result<Response, Error> {
    if !htmx {
        return Ok(detail_redirect(id));
    }
    let (client, _) = client_and_releases(&org, id, app.now()).await?;
    render(&ClientRegion {
        client,
        new_secret: None,
    })
}

async fn save_settings(
    State(app): State<AppState>,
    org: OrgCtx,
    Htmx(htmx): Htmx,
    Path(id): Path<i64>,
    body: Bytes,
) -> Result<Response, Error> {
    let fields = parse_urlencoded(&body);
    let flag = |name: &str| {
        let value = fields.iter().find(|(key, _)| key == name);
        is_on(value.map(|(_, value)| value.as_str()))
    };
    let settings = ClientSettings {
        scopes: fields
            .iter()
            .filter(|(key, _)| key == "scope")
            .map(|(_, value)| value.clone())
            .collect(),
        require_consent: flag("require_consent"),
        require_pkce: flag("require_pkce"),
        allow_refresh_tokens: flag("allow_refresh_tokens"),
    };
    let now = app.now();
    org.write(move |tx| oidc::save_client_settings(tx, id, &settings, now))
        .await
        .map_err(refused)?;
    if !htmx {
        return Ok(detail_redirect(id));
    }
    let (client, scope_releases) = client_and_releases(&org, id, now).await?;
    render(&SettingsRegion { client, scope_releases })
}

async fn change_type(
    State(app): State<AppState>,
    org: OrgCtx,
    Htmx(htmx): Htmx,
    Path(id): Path<i64>,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> Result<Response, Error> {
    let client_type = client_type_of(parameter(query.as_deref(), &body, "client_type"))?;
    let now = app.now();
    org.write(move |tx| oidc::change_client_type(tx, id, client_type, now))
        .await
        .map_err(refused)?;
    if !htmx {
        return Ok(detail_redirect(id));
    }
    let (client, scope_releases) = client_and_releases(&org, id, now).await?;
    render(&ClientAndSettings {
        client,
        scope_releases,
        new_secret: None,
    })
}

async fn confirm_secret(Path(id): Path<i64>) -> Result<Response, Error> {
    render(&Confirm {
        application_id: id,
        action: "secret",
        pending_type: String::new(),
    })
}

async fn confirm_type(Path(id): Path<i64>, RawQuery(query): RawQuery) -> Result<Response, Error> {
    let pending = client_type_of(parameter(query.as_deref(), &[], "client_type"))?;
    render(&Confirm {
        application_id: id,
        action: "type",
        pending_type: type_name(pending).into(),
    })
}

/// The response to this call carries the only readable copy of the secret; every later render of the region
/// shows that one is set and nothing more.
async fn generate_secret(
    State(app): State<AppState>,
    org: OrgCtx,
    Htmx(htmx): Htmx,
    Path(id): Path<i64>,
) -> Result<Response, Error> {
    let now = app.now();
    let secret = org
        .write(move |tx| oidc::generate_client_secret(tx, id, now))
        .await
        .map_err(refused)?;
    if !htmx {
        return Ok(no_leak(detail_redirect(id)));
    }
    let (client, _) = client_and_releases(&org, id, now).await?;
    let region = ClientRegion {
        client,
        new_secret: Some(secret),
    };
    Ok(no_leak(render(&region)?))
}

macro_rules! uri_handlers {
    ($($add:ident, $remove:ident, $list:ident, $region:ident);+ $(;)?) => {$(
        async fn $add(
            State(app): State<AppState>,
            org: OrgCtx,
            Htmx(htmx): Htmx,
            Path(id): Path<i64>,
            Form(form): Form<UriForm>,
        ) -> Result<Response, Error> {
            let now = app.now();
            org.write(move |tx| oidc::add_uri(tx, UriList::$list, id, &form.uri, now))
                .await
                .map_err(refused)?;
            $region(&org, htmx, id, now).await
        }

        async fn $remove(
            State(app): State<AppState>,
            org: OrgCtx,
            Htmx(htmx): Htmx,
            Path((id, uri_id)): Path<(i64, i64)>,
        ) -> Result<Response, Error> {
            let now = app.now();
            org.write(move |tx| oidc::remove_uri(tx, UriList::$list, id, uri_id, now))
                .await
                .map_err(refused)?;
            $region(&org, htmx, id, now).await
        }
    )+};
}

uri_handlers! {
    add_redirect, remove_redirect, Redirect, redirects_region;
    add_post_logout, remove_post_logout, PostLogout, signout_region;
}

// ---- redirect URIs ----------------------------------------------------------------------------------------------

#[derive(Deserialize)]
struct UriForm {
    uri: String,
}

async fn uri_list(org: &OrgCtx, id: i64, list: UriList, now: Ts) -> Result<Vec<RedirectUri>> {
    org.write(move |tx| {
        let client = oidc::client_for(tx, id, now)?;
        oidc::registered_uris(tx, list, client.id)
    })
    .await
}

async fn redirects_region(org: &OrgCtx, htmx: bool, id: i64, now: Ts) -> Result<Response, Error> {
    if !htmx {
        return Ok(detail_redirect(id));
    }
    let redirect_uris = uri_list(org, id, UriList::Redirect, now).await?;
    render(&RedirectsRegion {
        application_id: id,
        redirect_uris,
    })
}

// ---- sign-out ---------------------------------------------------------------------------------------------------

async fn signout_region(org: &OrgCtx, htmx: bool, id: i64, now: Ts) -> Result<Response, Error> {
    if !htmx {
        return Ok(detail_redirect(id));
    }
    let (client, _) = client_and_releases(org, id, now).await?;
    let post_logout_uris = uri_list(org, id, UriList::PostLogout, now).await?;
    render(&SignoutRegion {
        application_id: id,
        client,
        post_logout_uris,
    })
}

#[derive(Deserialize)]
struct LogoutEnabledForm {
    logout_enabled: Option<String>,
}

async fn save_logout_enabled(
    State(app): State<AppState>,
    org: OrgCtx,
    Htmx(htmx): Htmx,
    Path(id): Path<i64>,
    Form(form): Form<LogoutEnabledForm>,
) -> Result<Response, Error> {
    let (enabled, now) = (is_on(form.logout_enabled.as_deref()), app.now());
    org.write(move |tx| oidc::set_logout_enabled(tx, id, enabled, now))
        .await
        .map_err(refused)?;
    signout_region(&org, htmx, id, now).await
}

#[derive(Deserialize)]
struct BackchannelForm {
    backchannel_uri: String,
}

async fn save_backchannel(
    State(app): State<AppState>,
    org: OrgCtx,
    Htmx(htmx): Htmx,
    Path(id): Path<i64>,
    Form(form): Form<BackchannelForm>,
) -> Result<Response, Error> {
    let (now, dev, uri) = (app.now(), app.cfg.dev, form.backchannel_uri);
    // Resolves the host, so it runs before the transaction opens.
    let checked = uri.clone();
    let refusal = tokio::task::spawn_blocking(move || {
        let blank = checked.trim().is_empty();
        (!blank)
            .then(|| oidc::callable_address_refusal(&checked, dev))
            .flatten()
    })
    .await
    .map_err(anyhow::Error::from)?;
    org.write(move |tx| oidc::save_backchannel_logout_uri(tx, id, &uri, refusal, now))
        .await
        .map_err(refused)?;
    signout_region(&org, htmx, id, now).await
}

#[derive(Deserialize)]
struct FrontchannelForm {
    frontchannel_uri: String,
}

async fn save_frontchannel(
    State(app): State<AppState>,
    org: OrgCtx,
    Htmx(htmx): Htmx,
    Path(id): Path<i64>,
    Form(form): Form<FrontchannelForm>,
) -> Result<Response, Error> {
    let now = app.now();
    org.write(move |tx| oidc::save_frontchannel_logout_uri(tx, id, &form.frontchannel_uri, now))
        .await
        .map_err(refused)?;
    signout_region(&org, htmx, id, now).await
}

#[derive(Deserialize)]
struct InitiateLoginForm {
    initiate_login_uri: String,
}

async fn save_initiate_login(
    State(app): State<AppState>,
    org: OrgCtx,
    Htmx(htmx): Htmx,
    Path(id): Path<i64>,
    Form(form): Form<InitiateLoginForm>,
) -> Result<Response, Error> {
    let now = app.now();
    org.write(move |tx| registration::save_initiate_login_uri(tx, id, &form.initiate_login_uri, now))
        .await
        .map_err(refused)?;
    Ok(saved(htmx, id))
}

// ---- claims -----------------------------------------------------------------------------------------------------

#[derive(Deserialize)]
struct ClaimForm {
    source: String,
    claim_name: String,
    scope: String,
}

async fn claims_region(org: &OrgCtx, htmx: bool, id: i64, now: Ts) -> Result<Response, Error> {
    if !htmx {
        return Ok(detail_redirect(id));
    }
    let (mappings, available_source_attributes) = org
        .write(move |tx| {
            let client = oidc::client_for(tx, id, now)?;
            Ok((oidc::claim_mappings(tx, client.id)?, source_attributes(tx)?))
        })
        .await?;
    render(&ClaimsRegion {
        application_id: id,
        mappings,
        available_source_attributes,
    })
}

async fn add_claim(
    State(app): State<AppState>,
    org: OrgCtx,
    Htmx(htmx): Htmx,
    Path(id): Path<i64>,
    Form(form): Form<ClaimForm>,
) -> Result<Response, Error> {
    let now = app.now();
    org.write(move |tx| {
        let client = oidc::client_for(tx, id, now)?;
        oidc::add_claim_mapping(tx, client.id, &form.source, &form.claim_name, &form.scope, now)
    })
    .await
    .map_err(refused)?;
    claims_region(&org, htmx, id, now).await
}

async fn remove_claim(
    State(app): State<AppState>,
    org: OrgCtx,
    Htmx(htmx): Htmx,
    Path((id, mapping_id)): Path<(i64, i64)>,
) -> Result<Response, Error> {
    let now = app.now();
    org.write(move |tx| {
        let client = oidc::client_for(tx, id, now)?;
        oidc::remove_claim_mapping(tx, client.id, mapping_id)
    })
    .await
    .map_err(refused)?;
    claims_region(&org, htmx, id, now).await
}

// ---- diagnostics and consents -----------------------------------------------------------------------------------

async fn activity_region(
    org: &OrgCtx,
    htmx: bool,
    id: i64,
    now: Ts,
    result: Option<Diagnostic>,
) -> Result<Response, Error> {
    if !htmx {
        return Ok(detail_redirect(id));
    }
    let (events, consent_count) = org
        .write(move |tx| {
            let client = oidc::client_for(tx, id, now)?;
            Ok((recent_activity(tx, id)?, oidc::count_consents(tx, client.id)?))
        })
        .await?;
    render(&ActivityRegion {
        application_id: id,
        events,
        consent_count,
        result,
    })
}

/// Runs one check, records it in the application's activity as the signed-in admin's test and reports it.
async fn diagnose(
    app: &AppState,
    org: &OrgCtx,
    id: i64,
    who: (&SignedIn, &RequestMeta),
    kind: AuthEventKind,
) -> Result<Diagnostic> {
    let (now, started) = (app.now(), Instant::now());
    let client = client_and_releases(org, id, now).await?.0;
    let provider = provider(app, &org.0).await?;
    let outcome = match kind {
        AuthEventKind::SignIn => {
            let client_id = client.client_id.clone();
            provider.run(move |p| Ok(p.sign_in_check(&client_id, now))).await?
        }
        AuthEventKind::Logout => provider.sign_out_check(&client).await,
    };
    let (passed, message) = match outcome {
        Ok(message) => (true, message),
        Err(message) => (false, message),
    };
    let (user, ip) = (who.0.0.user.clone(), who.1.source_ip.clone());
    let detail = message.clone();
    org.write(move |tx| {
        let result = if passed { AuthResult::Test } else { AuthResult::Error };
        let event = AuthEvent {
            application_id: id,
            user_id: Some(user.id),
            subject: Some(&user.login),
            kind,
            result,
            source_ip: ip.as_deref(),
            detail: Some(&detail),
            acting_user_id: None,
        };
        apps::record_auth_event(tx, &event, now).map(drop)
    })
    .await?;
    Ok(Diagnostic {
        passed,
        elapsed_millis: started.elapsed().as_millis() as i64,
        message,
    })
}

async fn test_sign_in(
    State(app): State<AppState>,
    org: OrgCtx,
    who: SignedIn,
    meta: RequestMeta,
    Htmx(htmx): Htmx,
    Path(id): Path<i64>,
) -> Result<Response, Error> {
    let result = diagnose(&app, &org, id, (&who, &meta), AuthEventKind::SignIn).await?;
    activity_region(&org, htmx, id, app.now(), Some(result)).await
}

async fn test_sign_out(
    State(app): State<AppState>,
    org: OrgCtx,
    who: SignedIn,
    meta: RequestMeta,
    Htmx(htmx): Htmx,
    Path(id): Path<i64>,
) -> Result<Response, Error> {
    let result = diagnose(&app, &org, id, (&who, &meta), AuthEventKind::Logout).await?;
    activity_region(&org, htmx, id, app.now(), Some(result)).await
}

async fn disconnect_everyone(
    State(app): State<AppState>,
    org: OrgCtx,
    Htmx(htmx): Htmx,
    Path(id): Path<i64>,
) -> Result<Response, Error> {
    let now = app.now();
    let (client, _) = client_and_releases(&org, id, now).await?;
    let provider = provider(&app, &org.0).await?;
    provider
        .run(move |p| p.disconnect_everyone(client.id, now))
        .await
        .map_err(refused)?;
    activity_region(&org, htmx, id, now, None).await
}

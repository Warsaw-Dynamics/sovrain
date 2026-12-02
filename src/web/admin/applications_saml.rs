//! The SAML side of an application: the detail page and its regions (service provider metadata, ACS endpoints,
//! trusted certificates, signing keys, NameID, attribute mappings, sign-out, encryption), the test buttons
//! (Java ApplicationsAdminController, SAML routes, `ApplicationDetailView`). Every rule is in `saml.rs`.

use std::time::Instant;

use anyhow::{Result, anyhow};
use askama::Template;
use axum::Router;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use jiff::Unit;
use rusqlite::{Connection, Transaction};

use super::applications::{Diagnostic, EventRow, recent_activity, refused, saved, with_nav_apps};
use super::applications_oidc::source_attributes;
use super::scim::{Flash, ScimTab, load_tab, scim_tab};
use super::users::Params;
use crate::domain::accounts::RequestMeta;
use crate::domain::applications::{self as apps, App, AppKind, GroupAccess};
use crate::domain::{Refusal, groups};
use crate::saml::{
    self, AcsBinding, AcsEndpoint, AttributeMapping, CertificateUse, DataEncryption, DiagnosticActor, EncryptionForm,
    EncryptionScope, KeyTransport, ManualCertificate, MetadataImport, MetadataSource, MetadataSourceType,
    MfaContextClass, NewAcs, SamlConfig, SignScope, SigningAlgorithm, SigningKeyRow, SloBinding, SloForm,
    SpCertificate, SpForm,
};
use crate::tenancy::Ts;
use crate::web::page::{Page, filters, utf16_prefix};
use crate::web::saml::idp_of;
use crate::web::{AppState, Error, Htmx, OrgCtx, SignedIn, redirect, render};

pub fn routes() -> Router<AppState> {
    let base = "/admin/applications/{id}";
    let on = |path: &str| format!("{base}{path}");
    Router::new()
        .route(&on("/sp"), post(save_sp))
        .route(&on("/sign-scope"), post(save_sign_scope))
        .route(&on("/mfa-context-class"), post(save_mfa_context_class))
        .route(&on("/subject"), post(save_subject))
        .route(&on("/slo"), post(save_slo))
        .route(&on("/encryption"), post(save_encryption))
        .route(&on("/signing-keys"), post(generate_key))
        .route(&on("/signing-keys/{key_id}/promote"), post(promote_key))
        .route(&on("/signing-keys/{key_id}/discard"), post(discard_key))
        .route(&on("/signing-keys/{key_id}/deactivate"), post(deactivate_key))
        .route(&on("/signing-keys/{key_id}/certificate"), get(certificate))
        .route(&on("/acs"), post(add_acs))
        .route(&on("/acs/{acs_id}/remove"), post(remove_acs))
        .route(&on("/acs/{acs_id}/default"), post(set_default_acs))
        .route(&on("/certs"), post(add_cert))
        .route(&on("/certs/{cert_id}/remove"), post(remove_cert))
        .route(&on("/certs/{cert_id}/keep"), post(keep_cert))
        .route(&on("/metadata/refresh"), post(refresh_metadata))
        .route(&on("/metadata/import"), post(import_metadata))
        .route(&on("/mappings"), post(add_mapping))
        .route(&on("/mappings/{mapping_id}/remove"), post(remove_mapping))
        .route(&on("/test-sso"), post(test_sso))
        .route(&on("/test-slo"), post(test_slo))
}

// ---- views ------------------------------------------------------------------------------------------------------

/// A signing key as the table shows it.
pub struct KeyRow {
    row: SigningKeyRow,
    algorithm: String,
    valid_from: String,
    valid_to: String,
    inserted_at: String,
    months_left: i64,
}

impl KeyRow {
    fn of(row: SigningKeyRow, now: Ts) -> KeyRow {
        let named = SigningAlgorithm::ALL
            .iter()
            .find(|a| a.jca_signature_algorithm() == row.signature_algorithm);
        KeyRow {
            algorithm: named.map_or_else(
                || format!("{} · {}", row.signature_algorithm, row.digest_algorithm),
                |a| a.label().to_string(),
            ),
            valid_from: day(row.valid_from),
            valid_to: day(row.valid_to),
            inserted_at: row.inserted_at.to_java_string(),
            months_left: months_between(now, row.valid_to),
            row,
        }
    }

    fn is_active(&self) -> bool {
        self.row.status == saml::KeyStatus::Active
    }

    fn is_next(&self) -> bool {
        self.row.status == saml::KeyStatus::Next
    }

    /// The first 23 and last 10 characters of a long fingerprint.
    fn short_fingerprint(&self) -> String {
        let fingerprint = &self.row.fingerprint;
        if fingerprint.len() <= 34 {
            return fingerprint.clone();
        }
        format!("{}…{}", &fingerprint[..23], &fingerprint[fingerprint.len() - 10..])
    }
}

/// `dd MMM yyyy` in UTC, English.
fn day(at: Ts) -> String {
    at.timestamp().strftime("%d %b %Y").to_string()
}

/// Java `ChronoUnit.MONTHS.between` on the UTC dates of two instants.
fn months_between(from: Ts, to: Ts) -> i64 {
    let date = |at: Ts| at.timestamp().to_zoned(jiff::tz::TimeZone::UTC).date();
    date(from)
        .until((Unit::Month, date(to)))
        .map_or(0, |span| i64::from(span.get_months()))
}

/// A trusted SP certificate and what its row says about its removal.
pub struct CertRow {
    cert: SpCertificate,
    valid_to: Option<String>,
    removal_ends_at: Option<String>,
}

impl CertRow {
    fn of(cert: SpCertificate) -> CertRow {
        const GRACE: std::time::Duration = std::time::Duration::from_secs(7 * 86_400);
        CertRow {
            valid_to: cert.valid_to.map(Ts::to_java_string),
            removal_ends_at: cert
                .dropped_from_metadata_at
                .map(|dropped| dropped.plus(GRACE).to_java_string()),
            cert,
        }
    }

    fn is_pending_removal(&self) -> bool {
        self.cert.dropped_from_metadata_at.is_some()
    }
}

/// Everything the SAML sections of an application page read (Java `ApplicationDetailView`).
pub struct SamlView {
    app: App,
    config: SamlConfig,
    keys: Vec<KeyRow>,
    acs: Vec<AcsEndpoint>,
    certs: Vec<CertRow>,
    mappings: Vec<AttributeMapping>,
    group_access: Vec<GroupAccess>,
    assignable_groups: Vec<groups::Group>,
    source_attributes: Vec<String>,
    events: Vec<EventRow>,
}

impl SamlView {
    /// `None` for an application without SAML configuration (standalone SCIM).
    fn load(db: &Connection, app: &App, now: Ts) -> Result<Option<SamlView>> {
        let Some(config) = saml::find_config(db, app.id)? else {
            return Ok(None);
        };
        Ok(Some(SamlView {
            keys: saml::signing_keys(db, config.id)?
                .into_iter()
                .map(|row| KeyRow::of(row, now))
                .collect(),
            acs: saml::acs_endpoints(db, config.id)?,
            certs: saml::sp_certificates(db, config.id)?
                .into_iter()
                .map(CertRow::of)
                .collect(),
            mappings: saml::attribute_mappings(db, config.id)?,
            group_access: apps::group_access_of(db, app.id)?,
            assignable_groups: apps::groups_without_access(db, app.id)?,
            source_attributes: source_attributes(db)?,
            events: recent_activity(db, app.id)?,
            app: app.clone(),
            config,
        }))
    }

    fn has_metadata_source(&self) -> bool {
        self.config
            .metadata_source_type
            .is_some_and(|source| source != MetadataSourceType::Manual)
    }

    fn metadata_source_name(&self) -> String {
        self.config
            .metadata_source_type
            .map_or_else(String::new, |source| source.as_str().to_lowercase())
    }

    fn can_refresh_metadata(&self) -> bool {
        self.config.metadata_source_type == Some(MetadataSourceType::Url)
    }

    /// The source the import form opens on: the current one, URL when none was imported.
    fn import_source_name(&self) -> &'static str {
        match self.config.metadata_source_type {
            Some(source) if source != MetadataSourceType::Manual => source.as_str(),
            _ => MetadataSourceType::Url.as_str(),
        }
    }

    fn refreshed_at(&self) -> Option<String> {
        self.config.metadata_last_refreshed_at.map(Ts::to_java_string)
    }

    fn slo_binding_name(&self) -> Option<&'static str> {
        self.config.slo_sp_binding.map(SloBinding::as_str)
    }

    fn is_sign_scope(&self, scope: &SignScope) -> bool {
        self.config.sign_scope == *scope
    }

    fn sign_scope_title(&self, scope: &SignScope) -> String {
        let name = scope.as_str();
        format!("{}{}", &name[..1], name[1..].to_lowercase())
    }

    fn sign_scope_description(&self, scope: &SignScope) -> &'static str {
        match scope {
            SignScope::Assertion => "Signs the assertion inside the response. Accepted by most service providers.",
            SignScope::Response => "Signs the whole SAML response envelope. Some service providers require this.",
            SignScope::Both => "Signs the assertion and the response. Use it when your service provider expects both.",
        }
    }

    fn is_mfa_context_class(&self, class: &MfaContextClass) -> bool {
        self.config.mfa_context_class == *class
    }

    fn is_nameid_source(&self, source: &str) -> bool {
        self.config.nameid_source == source
    }

    fn is_nameid_format(&self, format: &str) -> bool {
        self.config.nameid_format == format
    }

    fn is_slo_binding(&self, binding: &SloBinding) -> bool {
        self.config.slo_sp_binding == Some(*binding)
    }

    fn is_encryption_scope(&self, scope: &EncryptionScope) -> bool {
        self.config.encryption_scope == Some(*scope)
    }

    fn is_key_transport(&self, transport: &KeyTransport) -> bool {
        KeyTransport::from_stored(self.config.encryption_key_transport.as_deref()) == *transport
    }

    fn is_data_algorithm(&self, algorithm: &DataEncryption) -> bool {
        DataEncryption::from_stored(self.config.encryption_data_algorithm.as_deref()) == *algorithm
    }
}

/// What the SAML application page shows.
pub struct Detail {
    app: App,
    saml: Option<SamlView>,
    scim: Option<ScimTab>,
    scim_panels: String,
    idp_metadata_url: String,
    idp_sso_url: String,
    idp_entity_id: String,
}

impl Detail {
    fn monogram(&self) -> String {
        if self.app.name.is_empty() {
            return "?".into();
        }
        utf16_prefix(&self.app.name, 1).to_uppercase()
    }

    fn is_saml(&self) -> bool {
        self.app.kind == AppKind::Saml
    }

    fn is_scim(&self) -> bool {
        self.app.kind == AppKind::Scim
    }

    fn scim_is_verified(&self) -> bool {
        self.scim.as_ref().is_some_and(|scim| scim.conn.verified)
    }

    /// The SSO / Provisioning switch needs both modes.
    fn has_both_modes(&self) -> bool {
        self.saml.is_some() && self.scim.is_some()
    }

    fn type_confirmation(&self) -> Option<&'static str> {
        self.is_saml().then_some("Switching to standalone SCIM permanently removes the SSO configuration — entity ID, signing keys, ACS URLs, SP trust and attribute mappings. Continue?")
    }

    fn provisioning_confirmation(&self) -> Option<&'static str> {
        self.scim.as_ref().map(|_| "Removing SCIM provisioning permanently deletes its configuration, attribute mappings, scope, identity map and job history. Accounts already provisioned in the SP are left as they are. Continue?")
    }
}

#[derive(Template)]
#[template(path = "admin/application-detail.html")]
struct DetailPage {
    page: Page,
    view: Detail,
}

macro_rules! view_regions {
    ($($name:ident => $path:literal),+ $(,)?) => {
        $(
            #[derive(Template)]
            #[template(path = $path)]
            struct $name {
                view: SamlView,
            }
        )+
    };
}

view_regions! {
    AcsRegion => "admin/application-acs.html",
    CertsRegion => "admin/application-sp-certs.html",
    MetadataRegion => "admin/sp-metadata-with-certs.html",
    KeysRegion => "admin/application-signing-keys.html",
    AttributesRegion => "admin/application-attributes.html",
}

#[derive(Template)]
#[template(path = "admin/application-activity.html")]
struct ActivityRegion {
    application_id: i64,
    events: Vec<EventRow>,
    result: Option<Diagnostic>,
}

pub(super) async fn detail(
    app: &AppState,
    org: &OrgCtx,
    (page, headers): (Page, &HeaderMap),
    found: App,
) -> Result<Response, Error> {
    let now = app.now();
    let (found, saml) = org
        .read(move |db| {
            let saml = SamlView::load(db, &found, now)?;
            Ok((found, saml))
        })
        .await?;
    let slug = found.slug.clone();
    let flash = Flash::read(headers);
    let flash_shown = flash.error.is_some() || flash.typed_url.is_some();
    let ensure = found.kind == AppKind::Scim;
    let scim = load_tab(app, org, found.id, &page.csrf_token, flash, ensure).await?;
    let view = Detail {
        idp_metadata_url: app
            .tenancy
            .org_url(org.slug(), &format!("/saml/{slug}/metadata"))
            .await?,
        idp_sso_url: app.tenancy.org_url(org.slug(), &format!("/saml/{slug}/sso")).await?,
        idp_entity_id: app.tenancy.org_url(org.slug(), &format!("/saml/{slug}")).await?,
        scim_panels: scim.as_ref().map(scim_tab).transpose()?.unwrap_or_default(),
        scim,
        app: found,
        saml,
    };
    let page = with_nav_apps(page, org).await?;
    let mut response = render(&DetailPage { page, view })?;
    if flash_shown {
        let cleared = Flash::cleared(app).parse().map_err(|e| anyhow!("{e}"))?;
        response.headers_mut().append(header::SET_COOKIE, cleared);
    }
    Ok(response)
}

// ---- requests ---------------------------------------------------------------------------------------------------

fn bad_request() -> Error {
    Error::status(StatusCode::BAD_REQUEST)
}

/// A required parameter, as Spring's `@RequestParam`: absent is a 400.
fn required<'a>(params: &'a Params, name: &str) -> Result<&'a str, Error> {
    params.get(name).ok_or_else(bad_request)
}

/// A parameter Spring could not convert is the admin's 422 with Spring's own message.
fn mismatch(name: &str, java_type: &str, found: &str, value: &str) -> Error {
    Error::Rejected(
        StatusCode::UNPROCESSABLE_ENTITY,
        format!(
            "Method parameter '{name}': Failed to convert value of type 'java.lang.String' to required type '{java_type}'; {found}{value}"
        ),
    )
}

/// An enum parameter as Spring converts it: trimmed, blank is missing (400), an unknown name is a 422.
fn choice<T>(params: &Params, (name, java_type): (&str, &str), parse: impl Fn(&str) -> Option<T>) -> Result<T, Error> {
    let value = params
        .get(name)
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .ok_or_else(bad_request)?;
    let java_type = format!("ovh.atlasinc.idp.org.applications.{java_type}");
    parse(value).ok_or_else(|| {
        let detail = format!(
            "Failed to convert from type [java.lang.String] to type [@org.springframework.web.bind.annotation.RequestParam {java_type}] for value ["
        );
        mismatch(name, &java_type, &detail, &format!("{value}]"))
    })
}

/// An `int` parameter: absent is a 400, a non-number a 422.
fn integer(params: &Params, name: &str) -> Result<i32, Error> {
    let value = params.get(name).filter(|v| !v.is_empty()).ok_or_else(bad_request)?;
    value
        .parse()
        .map_err(|_| mismatch(name, "int", "For input string: \"", &format!("{value}\"")))
}

fn key_transport_of(name: &str) -> Option<KeyTransport> {
    KeyTransport::ALL.iter().copied().find(|k| k.name() == name)
}

fn data_encryption_of(name: &str) -> Option<DataEncryption> {
    DataEncryption::ALL.iter().copied().find(|d| d.name() == name)
}

/// Runs a change and answers as Java `saved`: 204 for htmx, back to the page otherwise.
async fn save(
    org: &OrgCtx,
    htmx: bool,
    id: i64,
    change: impl FnOnce(&Transaction<'_>) -> Result<()> + Send + 'static,
) -> Result<Response, Error> {
    org.write(change).await.map_err(refused)?;
    Ok(saved(htmx, id))
}

/// The region after a change; without htmx the whole page again.
async fn region<T: Template>(
    (org, now): (&OrgCtx, Ts),
    (htmx, id): (bool, i64),
    make: impl FnOnce(SamlView) -> T,
) -> Result<Response, Error> {
    if !htmx {
        return Ok(redirect(&format!("/admin/applications/{id}")));
    }
    let view = org
        .read(move |db| {
            let app = apps::get(db, id)?;
            SamlView::load(db, &app, now)?.ok_or_else(|| anyhow!("Application {id} has no SAML configuration"))
        })
        .await
        .map_err(refused)?;
    render(&make(view))
}

macro_rules! region_actions {
    ($region:ident, ($tx:ident, $id:ident, $row:ident), { $($name:ident => $change:expr),+ $(,)? }) => {
        $(
            async fn $name(
                State(app): State<AppState>,
                org: OrgCtx,
                Htmx(htmx): Htmx,
                Path(($id, $row)): Path<(i64, i64)>,
            ) -> Result<Response, Error> {
                org.write(move |$tx| $change).await.map_err(refused)?;
                region((&org, app.now()), (htmx, $id), |view| $region { view }).await
            }
        )+
    };
}

// ---- service provider, subject, sign-out, encryption ------------------------------------------------------------

async fn save_sp(
    State(app): State<AppState>,
    org: OrgCtx,
    Htmx(htmx): Htmx,
    Path(id): Path<i64>,
    params: Params,
) -> Result<Response, Error> {
    let entity_id = required(&params, "entity_id")?.to_string();
    let now = app.now();
    save(&org, htmx, id, move |tx| {
        let form = SpForm {
            entity_id: &entity_id,
            require_signed_authn_request: params.flag("require_signed_authn"),
            allow_idp_initiated: params.flag("allow_idp_initiated"),
            default_relay_state: params.get("relay_state"),
        };
        saml::save_sp(tx, id, &form, now)
    })
    .await
}

async fn save_sign_scope(
    State(app): State<AppState>,
    org: OrgCtx,
    Htmx(htmx): Htmx,
    Path(id): Path<i64>,
    params: Params,
) -> Result<Response, Error> {
    let scope = choice(&params, ("sign_scope", "SamlSignScope"), SignScope::parse)?;
    let now = app.now();
    save(&org, htmx, id, move |tx| saml::save_sign_scope(tx, id, scope, now)).await
}

async fn save_mfa_context_class(
    State(app): State<AppState>,
    org: OrgCtx,
    Htmx(htmx): Htmx,
    Path(id): Path<i64>,
    params: Params,
) -> Result<Response, Error> {
    let class = choice(
        &params,
        ("mfa_context_class", "MfaContextClass"),
        MfaContextClass::parse,
    )?;
    let now = app.now();
    save(&org, htmx, id, move |tx| {
        saml::save_mfa_context_class(tx, id, class, now)
    })
    .await
}

async fn save_subject(
    State(app): State<AppState>,
    org: OrgCtx,
    Htmx(htmx): Htmx,
    Path(id): Path<i64>,
    params: Params,
) -> Result<Response, Error> {
    let (source, format) = (
        required(&params, "nameid_source")?.to_string(),
        required(&params, "nameid_format")?.to_string(),
    );
    let now = app.now();
    save(&org, htmx, id, move |tx| {
        saml::save_subject(tx, id, (&source, &format), now)
    })
    .await
}

async fn save_slo(
    State(app): State<AppState>,
    org: OrgCtx,
    Htmx(htmx): Htmx,
    Path(id): Path<i64>,
    params: Params,
) -> Result<Response, Error> {
    let binding = choice(&params, ("slo_sp_binding", "SloBinding"), SloBinding::parse)?;
    let now = app.now();
    save(&org, htmx, id, move |tx| {
        let form = SloForm {
            enabled: params.flag("slo_enabled"),
            sp_url: params.get("slo_sp_url"),
            sp_binding: Some(binding),
            sign_logout_request: params.flag("sign_logout_request"),
            sign_logout_response: params.flag("sign_logout_response"),
            require_signed_logout_request: params.flag("require_signed_logout_request"),
            require_signed_logout_response: params.flag("require_signed_logout_response"),
        };
        saml::save_slo(tx, id, &form, now)
    })
    .await
}

async fn save_encryption(
    State(app): State<AppState>,
    org: OrgCtx,
    Htmx(htmx): Htmx,
    Path(id): Path<i64>,
    params: Params,
) -> Result<Response, Error> {
    let scope = choice(&params, ("encryption_scope", "EncryptionScope"), EncryptionScope::parse)?;
    let transport = choice(&params, ("key_transport", "KeyTransportAlgorithm"), key_transport_of)?;
    let data = choice(
        &params,
        ("data_algorithm", "DataEncryptionAlgorithm"),
        data_encryption_of,
    )?;
    let now = app.now();
    save(&org, htmx, id, move |tx| {
        let form = EncryptionForm {
            enabled: params.flag("encryption_enabled"),
            scope: Some(scope),
            key_transport: Some(transport.name()),
            data_algorithm: Some(data.name()),
        };
        saml::save_encryption(tx, id, &form, now)
    })
    .await
}

// ---- signing keys -----------------------------------------------------------------------------------------------

async fn generate_key(
    State(app): State<AppState>,
    org: OrgCtx,
    Htmx(htmx): Htmx,
    Path(id): Path<i64>,
    params: Params,
) -> Result<Response, Error> {
    let algorithm = choice(&params, ("algo", "crypto.SigningAlgorithm"), SigningAlgorithm::parse)?;
    let idp = idp_of(&app, &org).await?;
    saml::generate_next_key(&idp, id, algorithm).await.map_err(refused)?;
    region((&org, app.now()), (htmx, id), |view| KeysRegion { view }).await
}

region_actions! { KeysRegion, (tx, id, key_id), {
    promote_key => saml::promote_key(tx, id, key_id),
    discard_key => saml::discard_key(tx, id, key_id),
    deactivate_key => saml::deactivate_key(tx, id, key_id),
}}

/// The certificate as text; `?download` makes it a file named after the application and key.
async fn certificate(org: OrgCtx, Path((id, key_id)): Path<(i64, i64)>, params: Params) -> Result<Response, Error> {
    let pem = org
        .read(move |db| saml::certificate_pem(db, id, key_id))
        .await
        .map_err(refused)?;
    let mut response = ([(header::CONTENT_TYPE, "text/plain")], pem).into_response();
    if params.get("download").is_some() {
        let app = org.read(move |db| apps::get(db, id)).await.map_err(refused)?;
        let disposition = format!("attachment; filename=\"{}-signing-key-{key_id}.pem\"", app.slug);
        let value = HeaderValue::from_str(&disposition).map_err(|e| anyhow!(e))?;
        response.headers_mut().insert(header::CONTENT_DISPOSITION, value);
    }
    Ok(response)
}

// ---- ACS endpoints, SP certificates, metadata, mappings ---------------------------------------------------------

async fn add_acs(
    State(app): State<AppState>,
    org: OrgCtx,
    Htmx(htmx): Htmx,
    Path(id): Path<i64>,
    params: Params,
) -> Result<Response, Error> {
    let index = integer(&params, "index")?;
    let binding = choice(&params, ("binding", "AcsBinding"), AcsBinding::parse)?;
    let location = required(&params, "location")?.to_string();
    let now = app.now();
    org.write(move |tx| {
        let acs = NewAcs {
            index,
            binding,
            location: &location,
            is_default: false,
        };
        saml::add_manual_acs(tx, id, &acs, now)
    })
    .await
    .map_err(refused)?;
    region((&org, now), (htmx, id), |view| AcsRegion { view }).await
}

region_actions! { AcsRegion, (tx, id, acs_id), {
    remove_acs => saml::remove_acs(tx, acs_id),
    set_default_acs => saml::set_default_acs(tx, id, acs_id),
}}

async fn add_cert(
    State(app): State<AppState>,
    org: OrgCtx,
    SignedIn(session): SignedIn,
    Htmx(htmx): Htmx,
    Path(id): Path<i64>,
    params: Params,
) -> Result<Response, Error> {
    let cert_use = choice(&params, ("use", "CertificateUse"), CertificateUse::parse)?;
    let pem = required(&params, "pem")?.to_string();
    let now = app.now();
    let note = params.get("note").map(String::from);
    org.write(move |tx| {
        let new = ManualCertificate {
            cert_use,
            pem: &pem,
            note: note.as_deref(),
            added_by: Some(&session.user.login),
        };
        saml::add_manual_sp_certificate(tx, id, &new, now)
    })
    .await
    .map_err(refused)?;
    region((&org, now), (htmx, id), |view| CertsRegion { view }).await
}

region_actions! { CertsRegion, (tx, id, cert_id), {
    remove_cert => saml::remove_sp_certificate(tx, cert_id),
    keep_cert => saml::keep_sp_certificate(tx, cert_id),
}}

async fn refresh_metadata(
    State(app): State<AppState>,
    org: OrgCtx,
    Htmx(htmx): Htmx,
    Path(id): Path<i64>,
) -> Result<Response, Error> {
    let idp = idp_of(&app, &org).await?;
    saml::refresh_sp_metadata(&idp, id).await.map_err(refused)?;
    region((&org, app.now()), (htmx, id), |view| MetadataRegion { view }).await
}

/// Where the metadata comes from, as the form names it (Java `buildImportSource`).
fn import_source(params: &Params) -> Result<MetadataSource, Error> {
    let source_type = choice(params, ("source_type", "MetadataSourceType"), MetadataSourceType::parse)?;
    let rejected = |message: &str| refused(Refusal::rejected(message).into());
    match source_type {
        MetadataSourceType::Url => Ok(MetadataSource::Url(params.text("url").to_string())),
        MetadataSourceType::Xml => params
            .get("xml")
            .map(|xml| MetadataSource::Xml(xml.as_bytes().to_vec()))
            .ok_or_else(|| rejected("source_type=XML requires xml parameter")),
        MetadataSourceType::File => params
            .file("file")
            .map(|upload| MetadataSource::File(upload.bytes.clone()))
            .ok_or_else(|| rejected("source_type=FILE requires a non-empty file upload")),
        MetadataSourceType::Manual => Err(rejected("source_type=MANUAL is not a valid import source")),
    }
}

async fn import_metadata(
    State(app): State<AppState>,
    org: OrgCtx,
    Htmx(htmx): Htmx,
    Path(id): Path<i64>,
    params: Params,
) -> Result<Response, Error> {
    let import = MetadataImport {
        application_id: id,
        source: import_source(&params)?,
        auto_refresh: params.flag("auto_refresh"),
    };
    let idp = idp_of(&app, &org).await?;
    saml::import_sp_metadata(&idp, import).await.map_err(refused)?;
    region((&org, app.now()), (htmx, id), |view| MetadataRegion { view }).await
}

async fn add_mapping(
    State(app): State<AppState>,
    org: OrgCtx,
    Htmx(htmx): Htmx,
    Path(id): Path<i64>,
    params: Params,
) -> Result<Response, Error> {
    let (source, name) = (
        required(&params, "source")?.to_string(),
        required(&params, "saml_name")?.to_string(),
    );
    let now = app.now();
    org.write(move |tx| saml::add_mapping(tx, id, (&source, &name), now))
        .await
        .map_err(refused)?;
    region((&org, now), (htmx, id), |view| AttributesRegion { view }).await
}

region_actions! { AttributesRegion, (tx, id, mapping_id), {
    remove_mapping => saml::remove_mapping(tx, mapping_id),
}}

// ---- diagnostics ------------------------------------------------------------------------------------------------

/// Runs one check as the signed-in admin (the core records it in the application's activity) and answers
/// with the activity region; without htmx the page again, the test having run either way.
async fn run_test(
    (app, org): (&AppState, &OrgCtx),
    (who, meta): (&SignedIn, &RequestMeta),
    (id, htmx): (i64, bool),
    kind: saml::Diagnostic,
) -> Result<Response, Error> {
    let idp = idp_of(app, org).await?;
    let actor = DiagnosticActor {
        user: Some((who.user.id, who.user.login.clone())),
        source_ip: meta.source_ip.clone(),
    };
    let started = Instant::now();
    let outcome = org
        .write(move |tx| saml::diagnose(tx, &idp, id, (kind, actor)))
        .await
        .map_err(refused)?;
    if !htmx {
        return Ok(redirect(&format!("/admin/applications/{id}")));
    }
    let result = Diagnostic {
        passed: outcome.ok,
        elapsed_millis: started.elapsed().as_millis() as i64,
        message: outcome.detail,
    };
    let events = org.read(move |db| recent_activity(db, id)).await?;
    render(&ActivityRegion {
        application_id: id,
        events,
        result: Some(result),
    })
}

async fn test_sso(
    State(app): State<AppState>,
    org: OrgCtx,
    who: SignedIn,
    meta: RequestMeta,
    Htmx(htmx): Htmx,
    Path(id): Path<i64>,
) -> Result<Response, Error> {
    let test = (&who, &meta);
    run_test((&app, &org), test, (id, htmx), saml::Diagnostic::SignIn).await
}

async fn test_slo(
    State(app): State<AppState>,
    org: OrgCtx,
    who: SignedIn,
    meta: RequestMeta,
    Htmx(htmx): Htmx,
    Path(id): Path<i64>,
) -> Result<Response, Error> {
    let test = (&who, &meta);
    run_test((&app, &org), test, (id, htmx), saml::Diagnostic::Logout).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(text: &str) -> Ts {
        Ts::parse(text).unwrap()
    }

    #[test]
    fn should_count_whole_months_between_two_utc_dates_as_java_does() {
        // given
        let today = at("2026-11-14T23:59:59Z");
        let ends = [
            "2026-12-13T00:00:00Z",
            "2026-12-14T00:00:00Z",
            "2028-11-13T00:00:00Z",
            "2026-11-01T00:00:00Z",
        ];
        // when
        let months: Vec<i64> = ends.iter().map(|end| months_between(today, at(end))).collect();
        // then
        assert_eq!(months, [0, 1, 23, 0]);
    }

    #[test]
    fn should_format_a_validity_day_in_english_utc() {
        // given
        let instant = at("2026-09-05T23:30:00Z");
        // when
        let formatted = day(instant);
        // then
        assert_eq!(formatted, "05 Sep 2026");
    }
}

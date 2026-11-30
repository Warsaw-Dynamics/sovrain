//! `/api/v1/apps/{slug}/saml`: an application's SAML setup. Every write answers the new setup.
//! Java: web/api/ApiSamlController, dto/SamlDto, SamlWrites.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::header;
use axum::response::{IntoResponse, Response};
use rusqlite::Transaction;
use serde::de::{Deserialize, Deserializer};
use serde::{self, Serialize};

use super::{ApiCaller, ApiError, ApiResult, Body, Routes, number};
use crate::domain::applications;
use crate::oidc::ApiScope::{AppsRead, AppsWrite};
use crate::saml::{
    self, AcsBinding, CertificateUse, DataEncryption, EncryptionScope, KeyTransport, MfaContextClass, SamlSetup,
    SignScope, SigningAlgorithm, SloBinding,
};
use crate::tenancy::Ts;
use crate::web::saml::idp_of;
use crate::web::{AppState, OrgCtx};

const BASE: &str = "/apps/{slug}/saml";

pub fn routes() -> Routes {
    let key = format!("{BASE}/signing-keys/{{keyId}}");
    let acs = format!("{BASE}/acs/{{acsId}}");
    let cert = format!("{BASE}/sp-certificates/{{certId}}");
    Routes::new()
        .get(BASE, AppsRead, show)
        .put(&format!("{BASE}/sp"), AppsWrite, save_sp)
        .put(&format!("{BASE}/sign-scope"), AppsWrite, save_sign_scope)
        .put(&format!("{BASE}/mfa-context-class"), AppsWrite, save_mfa)
        .put(&format!("{BASE}/subject"), AppsWrite, save_subject)
        .put(&format!("{BASE}/slo"), AppsWrite, save_slo)
        .put(&format!("{BASE}/encryption"), AppsWrite, save_encryption)
        .post(&format!("{BASE}/acs"), AppsWrite, add_acs)
        .delete(&acs, AppsWrite, remove_acs)
        .post(&format!("{acs}/default"), AppsWrite, set_default_acs)
        .post(&format!("{BASE}/metadata"), AppsWrite, import_metadata)
        .post(&format!("{BASE}/metadata/refresh"), AppsWrite, refresh)
        .post(&format!("{BASE}/mappings"), AppsWrite, add_mapping)
        .delete(&format!("{BASE}/mappings/{{mappingId}}"), AppsWrite, remove_mapping)
        .post(&format!("{BASE}/signing-keys"), AppsWrite, generate_key)
        .post(&format!("{key}/promote"), AppsWrite, promote_key)
        .post(&format!("{key}/deactivate"), AppsWrite, deactivate_key)
        .post(&format!("{key}/discard"), AppsWrite, discard_key)
        .get(&format!("{key}/certificate"), AppsRead, certificate)
        .post(&format!("{BASE}/sp-certificates"), AppsWrite, add_certificate)
        .delete(&cert, AppsWrite, remove_certificate)
        .post(&format!("{cert}/keep"), AppsWrite, keep_certificate)
}

// ---- answer -----------------------------------------------------------------------------------------------

#[derive(Serialize)]
struct SamlDto {
    entity_id: String,
    require_signed_authn_request: bool,
    allow_idp_initiated: bool,
    default_relay_state: Option<String>,
    nameid_source: String,
    nameid_format: String,
    sign_scope: &'static str,
    mfa_context_class: &'static str,
    encryption: EncryptionDto,
    slo: SloDto,
    metadata: MetadataDto,
    acs: Vec<AcsDto>,
    signing_keys: Vec<KeyDto>,
    sp_certificates: Vec<CertificateDto>,
    mappings: Vec<MappingDto>,
}

#[derive(Serialize)]
struct EncryptionDto {
    enabled: bool,
    scope: Option<&'static str>,
    key_transport: Option<String>,
    data_algorithm: Option<String>,
}

#[derive(Serialize)]
struct SloDto {
    enabled: bool,
    sp_url: Option<String>,
    sp_binding: Option<&'static str>,
    sign_logout_request: bool,
    sign_logout_response: bool,
    require_signed_logout_request: bool,
    require_signed_logout_response: bool,
}

#[derive(Serialize)]
struct MetadataDto {
    source_type: Option<String>,
    url: Option<String>,
    auto_refresh: bool,
    last_refreshed_at: Option<String>,
    last_refresh_status: Option<String>,
}

#[derive(Serialize)]
struct AcsDto {
    id: i64,
    index: i32,
    binding: &'static str,
    location: String,
    source: String,
    default: bool,
}

#[derive(Serialize)]
struct KeyDto {
    id: i64,
    status: String,
    algorithm: String,
    fingerprint: String,
    valid_from: String,
    valid_to: String,
}

#[derive(Serialize)]
struct CertificateDto {
    id: i64,
    #[serde(rename = "use")]
    usage: &'static str,
    fingerprint: String,
    algorithm: Option<String>,
    valid_from: Option<String>,
    valid_to: Option<String>,
    source: String,
    note: Option<String>,
    dropped_from_metadata_at: Option<String>,
}

#[derive(Serialize)]
struct MappingDto {
    id: i64,
    source: String,
    saml_name: String,
}

impl SamlDto {
    fn of(setup: SamlSetup) -> SamlDto {
        let c = setup.config;
        SamlDto {
            entity_id: c.entity_id,
            require_signed_authn_request: c.require_signed_authn_request,
            allow_idp_initiated: c.allow_idp_initiated,
            default_relay_state: c.default_relay_state,
            nameid_source: c.nameid_source,
            nameid_format: c.nameid_format,
            sign_scope: c.sign_scope.as_str(),
            mfa_context_class: c.mfa_context_class.as_str(),
            encryption: EncryptionDto {
                enabled: c.encryption_enabled,
                scope: c.encryption_scope.map(EncryptionScope::as_str),
                key_transport: c.encryption_key_transport,
                data_algorithm: c.encryption_data_algorithm,
            },
            slo: SloDto {
                enabled: c.slo_enabled,
                sp_url: c.slo_sp_url,
                sp_binding: c.slo_sp_binding.map(SloBinding::as_str),
                sign_logout_request: c.slo_sign_logout_request,
                sign_logout_response: c.slo_sign_logout_response,
                require_signed_logout_request: c.slo_require_signed_logout_request,
                require_signed_logout_response: c.slo_require_signed_logout_response,
            },
            metadata: MetadataDto {
                source_type: c.metadata_source_type.map(|t| t.as_str().to_lowercase()),
                url: c.metadata_source_url,
                auto_refresh: c.metadata_auto_refresh,
                last_refreshed_at: c.metadata_last_refreshed_at.map(Ts::to_java_string),
                last_refresh_status: c.metadata_last_refresh_status,
            },
            acs: setup
                .acs
                .into_iter()
                .map(|a| AcsDto {
                    id: a.id,
                    index: a.acs_index,
                    binding: a.binding.as_str(),
                    location: a.location,
                    source: a.source.as_str().to_lowercase(),
                    default: a.is_default,
                })
                .collect(),
            signing_keys: setup
                .signing_keys
                .into_iter()
                .map(|k| KeyDto {
                    id: k.id,
                    status: k.status.as_str().to_lowercase(),
                    algorithm: k.signature_algorithm,
                    fingerprint: k.fingerprint,
                    valid_from: k.valid_from.to_java_string(),
                    valid_to: k.valid_to.to_java_string(),
                })
                .collect(),
            sp_certificates: setup
                .sp_certificates
                .into_iter()
                .map(|x| CertificateDto {
                    id: x.id,
                    usage: x.cert_use.as_str(),
                    fingerprint: x.fingerprint,
                    algorithm: x.algorithm,
                    valid_from: x.valid_from.map(Ts::to_java_string),
                    valid_to: x.valid_to.map(Ts::to_java_string),
                    source: x.source.as_str().to_lowercase(),
                    note: x.note,
                    dropped_from_metadata_at: x.dropped_from_metadata_at.map(Ts::to_java_string),
                })
                .collect(),
            mappings: setup
                .mappings
                .into_iter()
                .map(|m| MappingDto {
                    id: m.id,
                    source: m.source_attribute,
                    saml_name: m.saml_attribute_name,
                })
                .collect(),
        }
    }
}

// ---- request bodies ---------------------------------------------------------------------------------------

/// An enum member Jackson reads by the constant's exact name.
struct Named<T>(T);

trait Constant: Sized {
    const KIND: &'static str;
    fn names() -> Vec<&'static str>;
    fn read(name: &str) -> Option<Self>;
}

macro_rules! constants {
    ($($type:ty { $kind:literal, $parse:expr, $name:expr })+) => {$(
        impl Constant for $type {
            const KIND: &'static str = $kind;
            fn names() -> Vec<&'static str> {
                <$type>::ALL.iter().map($name).collect()
            }
            fn read(name: &str) -> Option<Self> {
                $parse(name)
            }
        }
    )+};
}

constants! {
    SignScope { "SamlSignScope", SignScope::parse, |c| c.as_str() }
    MfaContextClass { "MfaContextClass", MfaContextClass::parse, |c| c.as_str() }
    SloBinding { "SloBinding", SloBinding::parse, |c| c.as_str() }
    EncryptionScope { "EncryptionScope", EncryptionScope::parse, |c| c.as_str() }
    AcsBinding { "AcsBinding", AcsBinding::parse, |c| c.as_str() }
    CertificateUse { "CertificateUse", CertificateUse::parse, |c| c.as_str() }
    SigningAlgorithm { "SigningAlgorithm", SigningAlgorithm::parse, |c| c.name() }
    KeyTransport { "KeyTransportAlgorithm", |n| KeyTransport::ALL.iter().copied().find(|c| c.name() == n), |c| c.name() }
    DataEncryption { "DataEncryptionAlgorithm", |n| DataEncryption::ALL.iter().copied().find(|c| c.name() == n), |c| c.name() }
}

impl<'de, T: Constant> Deserialize<'de> for Named<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Named<T>, D::Error> {
        let text = String::deserialize(deserializer)?;
        match T::read(&text) {
            Some(constant) => Ok(Named(constant)),
            None => Err(serde::de::Error::custom(format!(
                "Cannot deserialize value of type {} from String \"{text}\": not one of the values accepted for Enum class: [{}]",
                T::KIND,
                T::names().join(", ")
            ))),
        }
    }
}

fn required<T>(member: Option<T>, name: &str) -> ApiResult<T> {
    member.ok_or_else(|| ApiError::missing(name))
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct SpBody {
    entity_id: Option<String>,
    #[serde(default)]
    require_signed_authn_request: bool,
    #[serde(default)]
    allow_idp_initiated: bool,
    default_relay_state: Option<String>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct SignScopeBody {
    sign_scope: Option<Named<SignScope>>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct MfaBody {
    mfa_context_class: Option<Named<MfaContextClass>>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct SubjectBody {
    nameid_source: Option<String>,
    nameid_format: Option<String>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct SloBody {
    #[serde(default)]
    enabled: bool,
    sp_url: Option<String>,
    sp_binding: Option<Named<SloBinding>>,
    #[serde(default)]
    sign_logout_request: bool,
    #[serde(default)]
    sign_logout_response: bool,
    #[serde(default)]
    require_signed_logout_request: bool,
    #[serde(default)]
    require_signed_logout_response: bool,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct EncryptionBody {
    #[serde(default)]
    enabled: bool,
    scope: Option<Named<EncryptionScope>>,
    key_transport: Option<Named<KeyTransport>>,
    data_algorithm: Option<Named<DataEncryption>>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct AcsBody {
    #[serde(default)]
    index: i32,
    binding: Option<Named<AcsBinding>>,
    location: Option<String>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct MetadataBody {
    url: Option<String>,
    xml: Option<String>,
    #[serde(default)]
    auto_refresh: bool,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct MappingBody {
    source: Option<String>,
    saml_name: Option<String>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyBody {
    algorithm: Option<Named<SigningAlgorithm>>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct CertificateBody {
    #[serde(rename = "use")]
    usage: Option<Named<CertificateUse>>,
    pem: Option<String>,
    note: Option<String>,
}

// ---- handlers ---------------------------------------------------------------------------------------------

async fn application_id(org: &OrgCtx, slug: String) -> ApiResult<i64> {
    let id = org.read(move |db| Ok(applications::get_by_slug(db, &slug)?.id)).await?;
    Ok(id)
}

async fn describe(org: &OrgCtx, app_id: i64) -> ApiResult<Json<SamlDto>> {
    let setup = org.read(move |db| saml::setup(db, app_id)).await?;
    Ok(Json(SamlDto::of(setup)))
}

/// Looks the application up (404), applies `write` in one transaction and answers the new setup.
async fn change(
    app: &AppState,
    org: &OrgCtx,
    slug: String,
    write: impl FnOnce(&Transaction<'_>, i64, Ts) -> anyhow::Result<()> + Send + 'static,
) -> ApiResult<Json<SamlDto>> {
    let now = app.now();
    let setup = org
        .write(move |tx| {
            let id = applications::get_by_slug(tx, &slug)?.id;
            write(tx, id, now)?;
            saml::setup(tx, id)
        })
        .await?;
    Ok(Json(SamlDto::of(setup)))
}

async fn show(org: OrgCtx, Path(slug): Path<String>) -> ApiResult<Json<SamlDto>> {
    let id = application_id(&org, slug).await?;
    describe(&org, id).await
}

async fn save_sp(
    State(app): State<AppState>,
    org: OrgCtx,
    Path(slug): Path<String>,
    Body(body): Body<SpBody>,
) -> ApiResult<Json<SamlDto>> {
    let entity_id = required(body.entity_id, "entity_id")?;
    change(&app, &org, slug, move |tx, id, now| {
        let form = saml::SpForm {
            entity_id: &entity_id,
            require_signed_authn_request: body.require_signed_authn_request,
            allow_idp_initiated: body.allow_idp_initiated,
            default_relay_state: body.default_relay_state.as_deref(),
        };
        saml::save_sp(tx, id, &form, now)
    })
    .await
}

macro_rules! enum_setting {
    ($name:ident, $body:ty, $field:ident, $save:path) => {
        async fn $name(
            State(app): State<AppState>,
            org: OrgCtx,
            Path(slug): Path<String>,
            Body(body): Body<$body>,
        ) -> ApiResult<Json<SamlDto>> {
            let Named(value) = required(body.$field, stringify!($field))?;
            change(&app, &org, slug, move |tx, id, now| $save(tx, id, value, now)).await
        }
    };
}

enum_setting!(save_sign_scope, SignScopeBody, sign_scope, saml::save_sign_scope);
enum_setting!(save_mfa, MfaBody, mfa_context_class, saml::save_mfa_context_class);

async fn save_subject(
    State(app): State<AppState>,
    org: OrgCtx,
    Path(slug): Path<String>,
    Body(body): Body<SubjectBody>,
) -> ApiResult<Json<SamlDto>> {
    let source = required(body.nameid_source, "nameid_source")?;
    let format = required(body.nameid_format, "nameid_format")?;
    change(&app, &org, slug, move |tx, id, now| {
        saml::save_subject(tx, id, (&source, &format), now)
    })
    .await
}

async fn save_slo(
    State(app): State<AppState>,
    org: OrgCtx,
    Path(slug): Path<String>,
    Body(body): Body<SloBody>,
) -> ApiResult<Json<SamlDto>> {
    change(&app, &org, slug, move |tx, id, now| {
        let form = saml::SloForm {
            enabled: body.enabled,
            sp_url: body.sp_url.as_deref(),
            sp_binding: body.sp_binding.map(|b| b.0),
            sign_logout_request: body.sign_logout_request,
            sign_logout_response: body.sign_logout_response,
            require_signed_logout_request: body.require_signed_logout_request,
            require_signed_logout_response: body.require_signed_logout_response,
        };
        saml::save_slo(tx, id, &form, now)
    })
    .await
}

async fn save_encryption(
    State(app): State<AppState>,
    org: OrgCtx,
    Path(slug): Path<String>,
    Body(body): Body<EncryptionBody>,
) -> ApiResult<Json<SamlDto>> {
    let Named(transport) = required(body.key_transport, "key_transport")?;
    let Named(algorithm) = required(body.data_algorithm, "data_algorithm")?;
    change(&app, &org, slug, move |tx, id, now| {
        let form = saml::EncryptionForm {
            enabled: body.enabled,
            scope: body.scope.map(|s| s.0),
            key_transport: Some(transport.name()),
            data_algorithm: Some(algorithm.name()),
        };
        saml::save_encryption(tx, id, &form, now)
    })
    .await
}

async fn add_acs(
    State(app): State<AppState>,
    org: OrgCtx,
    Path(slug): Path<String>,
    Body(body): Body<AcsBody>,
) -> ApiResult<Json<SamlDto>> {
    let Named(binding) = required(body.binding, "binding")?;
    let location = required(body.location, "location")?;
    change(&app, &org, slug, move |tx, id, now| {
        let acs = saml::NewAcs {
            index: body.index,
            binding,
            location: &location,
            is_default: false,
        };
        saml::add_manual_acs(tx, id, &acs, now)
    })
    .await
}

/// A row action: parse the id before looking up the application and running its change transaction.
macro_rules! row_action {
    ($name:ident, |$tx:ident, $app_id:pat_param, $row:ident| $action:expr) => {
        async fn $name(
            State(app): State<AppState>,
            org: OrgCtx,
            Path((slug, row_id)): Path<(String, String)>,
        ) -> ApiResult<Json<SamlDto>> {
            let $row = number(&row_id)?;
            change(&app, &org, slug, move |$tx, $app_id, _| $action).await
        }
    };
}

row_action!(remove_acs, |tx, _, row| saml::remove_acs(tx, row));
row_action!(set_default_acs, |tx, id, row| saml::set_default_acs(tx, id, row));
row_action!(remove_mapping, |tx, _, row| saml::remove_mapping(tx, row));
row_action!(remove_certificate, |tx, _, row| saml::remove_sp_certificate(tx, row));
row_action!(keep_certificate, |tx, _, row| saml::keep_sp_certificate(tx, row));
row_action!(promote_key, |tx, id, row| saml::promote_key(tx, id, row));
row_action!(deactivate_key, |tx, id, row| saml::deactivate_key(tx, id, row));
row_action!(discard_key, |tx, id, row| saml::discard_key(tx, id, row));

async fn import_metadata(
    State(app): State<AppState>,
    org: OrgCtx,
    Path(slug): Path<String>,
    Body(body): Body<MetadataBody>,
) -> ApiResult<Json<SamlDto>> {
    let id = application_id(&org, slug).await?;
    let source = match (body.url, body.xml) {
        (Some(url), _) => saml::MetadataSource::Url(url),
        (None, Some(xml)) => saml::MetadataSource::Xml(xml.into_bytes()),
        (None, None) => {
            return Err(crate::domain::Refusal::rejected("Send either 'url' or 'xml' to import metadata").into());
        }
    };
    let import = saml::MetadataImport {
        application_id: id,
        source,
        auto_refresh: body.auto_refresh,
    };
    saml::import_sp_metadata(&idp_of(&app, &org).await?, import).await?;
    describe(&org, id).await
}

async fn refresh(State(app): State<AppState>, org: OrgCtx, Path(slug): Path<String>) -> ApiResult<Json<SamlDto>> {
    let id = application_id(&org, slug).await?;
    saml::refresh_sp_metadata(&idp_of(&app, &org).await?, id).await?;
    describe(&org, id).await
}

async fn add_mapping(
    State(app): State<AppState>,
    org: OrgCtx,
    Path(slug): Path<String>,
    Body(body): Body<MappingBody>,
) -> ApiResult<Json<SamlDto>> {
    let source = required(body.source, "source")?;
    let name = required(body.saml_name, "saml_name")?;
    change(&app, &org, slug, move |tx, id, now| {
        saml::add_mapping(tx, id, (&source, &name), now)
    })
    .await
}

async fn generate_key(
    State(app): State<AppState>,
    org: OrgCtx,
    Path(slug): Path<String>,
    Body(body): Body<KeyBody>,
) -> ApiResult<Json<SamlDto>> {
    let Named(algorithm) = required(body.algorithm, "algorithm")?;
    let id = application_id(&org, slug).await?;
    saml::generate_next_key(&idp_of(&app, &org).await?, id, algorithm).await?;
    describe(&org, id).await
}

async fn certificate(org: OrgCtx, Path((slug, key_id)): Path<(String, String)>) -> ApiResult<Response> {
    let key_id = number(&key_id)?;
    let pem = org
        .read(move |db| {
            let id = applications::get_by_slug(db, &slug)?.id;
            saml::certificate_pem(db, id, key_id)
        })
        .await?;
    Ok(([(header::CONTENT_TYPE, "application/x-pem-file")], pem).into_response())
}

async fn add_certificate(
    State(app): State<AppState>,
    org: OrgCtx,
    caller: ApiCaller,
    Path(slug): Path<String>,
    Body(body): Body<CertificateBody>,
) -> ApiResult<Json<SamlDto>> {
    let Named(usage) = required(body.usage, "use")?;
    let pem = body.pem.unwrap_or_default();
    let login = caller.principal.user.login;
    change(&app, &org, slug, move |tx, id, now| {
        let new = saml::ManualCertificate {
            cert_use: usage,
            pem: &pem,
            note: body.note.as_deref(),
            added_by: Some(&login),
        };
        saml::add_manual_sp_certificate(tx, id, &new, now)
    })
    .await
}

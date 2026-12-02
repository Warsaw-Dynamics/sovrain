//! Admin › Custom domain (`/admin/domain`): a wizard (domain, DNS records, verify), then the overview of a
//! primary domain. Java: web/admin/{CustomDomainAdminController, CustomDomainView}; the rules are
//! `domain::custom_domains`, the certificate is tls.rs's.

use askama::Template;
use axum::Router;
use axum::extract::{Query, State};
use axum::response::Response;
use axum::routing::{get, post};
use serde::Deserialize;

use super::with_admin_nav;
use crate::domain::custom_domains::{
    CertificateStatus, CheckKind, CustomDomains, DomainCheck, DomainState, DomainStatus, challenge_target,
};
use crate::domain::{Refusal, applications, refusal_of};
use crate::mfa;
use crate::tenancy::Ts;
use crate::tls;
use crate::web::page::{Page, filters};
use crate::web::second_factor::mfa_ctx;
use crate::web::{Admin, AppState, Error, Form, Htmx, OrgCtx, redirect, render};

const PATH: &str = "/admin/domain";
/// How many connected applications are named before "and N more".
const APP_CHIPS: usize = 5;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route(PATH, get(show).post(add))
        .route("/admin/domain/check", post(check_again))
        .route("/admin/domain/primary", post(promote))
        .route("/admin/domain/remove", post(remove))
        .route("/admin/domain/change", post(change))
}

// ---- the view -------------------------------------------------------------------------------------------------

/// The step a request names; `Any` lets the state pick.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Requested {
    #[default]
    Any,
    Records,
    Verify,
}

impl Requested {
    fn of(name: Option<&str>) -> Requested {
        match name {
            Some("records") => Requested::Records,
            Some("verify") => Requested::Verify,
            _ => Requested::Any,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Found {
    Right,
    WrongTarget,
    Missing,
}

/// One CNAME the org creates.
pub struct DnsRecord {
    pub name: String,
    pub relative_name: String,
    pub kind: &'static str,
    pub target: String,
    found: Found,
    seen: Option<(&'static str, String)>,
    purpose: &'static str,
    detail: String,
}

impl DnsRecord {
    /// What follows the relative name to make the full one: ".acme.com", " acme.com" after "@", "" outside the zone.
    pub fn zone_suffix(&self) -> String {
        if self.relative_name == "@" {
            return format!(" {}", self.name);
        }
        self.name[self.relative_name.len()..].to_string()
    }
}

/// One line of the verify checklist; `state` is ok, bad, busy or todo, `code` a DNS name or "".
pub struct CheckRow {
    pub state: &'static str,
    pub title: String,
    pub detail: String,
    pub code: String,
}

pub struct Step {
    state: &'static str,
    pub number: String,
    pub title: &'static str,
    pub detail: &'static str,
}

impl Step {
    pub fn css_class(&self) -> &'static str {
        match self.state {
            "done" => "step is-done",
            "now" => "step is-now",
            _ => "step",
        }
    }
}

pub struct HealthRow {
    pub label: &'static str,
    pub ok: bool,
    pub badge: &'static str,
    pub detail: String,
}

/// The `/admin/domain` region: one shape for every state, empty strings and lists where a state has nothing.
/// `platform_origin` is the platform URL without a path; `zone` is filled in only for the records step.
pub struct DomainView {
    state: Option<DomainState>,
    pub host: String,
    pub platform_host: String,
    pub platform_origin: String,
    challenge_target: String,
    checks: Vec<DomainCheck>,
    certificate: CertificateStatus,
    pub zone: String,
    pub app_names: Vec<String>,
    now: Ts,
    pub error: String,
    pub input: String,
    requested: Requested,
    pub key_holders: i64,
    keys_only: i64,
}

fn date(at: Ts) -> String {
    at.timestamp()
        .to_zoned(jiff::tz::TimeZone::UTC)
        .strftime("%-d %b %Y")
        .to_string()
}

fn plural(count: usize, one: &str, many: &str) -> String {
    if count == 1 { one.to_string() } else { many.to_string() }
}

impl DomainView {
    /// The step to show. A pending domain shows its records until one is found, then the checklist; a ready
    /// domain stays on the checklist, where it is activated.
    pub fn stage(&self) -> &'static str {
        match (self.state, self.requested) {
            (None, _) => "DOMAIN",
            (Some(DomainState::Primary), _) => "OVERVIEW",
            (Some(DomainState::Ready), Requested::Records) => "RECORDS",
            (Some(DomainState::Ready), _) => "VERIFY",
            (Some(DomainState::Pending), Requested::Records) => "RECORDS",
            (Some(DomainState::Pending), Requested::Verify) => "VERIFY",
            (Some(DomainState::Pending), Requested::Any) if self.dns_found() > 0 => "VERIFY",
            (Some(DomainState::Pending), Requested::Any) => "RECORDS",
        }
    }

    pub fn has_domain(&self) -> bool {
        self.state.is_some()
    }

    pub fn is_ready(&self) -> bool {
        self.state == Some(DomainState::Ready)
    }

    pub fn is_pending(&self) -> bool {
        self.state == Some(DomainState::Pending)
    }

    pub fn is_primary(&self) -> bool {
        self.state == Some(DomainState::Primary)
    }

    /// Activating a ready domain moves the org to it; removing the active one moves it back.
    fn moves_org(&self) -> bool {
        self.is_ready() || self.is_primary()
    }

    fn move_target(&self) -> &str {
        if self.is_ready() {
            &self.host
        } else {
            &self.platform_host
        }
    }

    /// A security key answers only on the address it was added on, so moving the org strands every key.
    pub fn keys_text(&self) -> String {
        let people = if self.key_holders == 1 {
            "1 person".to_string()
        } else {
            format!("{} people", self.key_holders)
        };
        format!("{people} will have to add theirs again.{}", self.keys_only_text())
    }

    fn keys_only_text(&self) -> String {
        if self.keys_only == 0 {
            return String::new();
        }
        let without_app = if self.keys_only < self.key_holders {
            let verb = if self.keys_only == 1 { "has" } else { "have" };
            format!("{} of them {verb} no authenticator app", self.keys_only)
        } else if self.key_holders == 1 {
            "They have no authenticator app".to_string()
        } else {
            "None of them has an authenticator app".to_string()
        };
        format!(" {without_app}, so they cannot sign in without a backup code.")
    }

    /// An add error belongs under the field; every other error is an alert above the page.
    pub fn has_host_error(&self) -> bool {
        self.state.is_none() && !self.error.is_empty()
    }

    pub fn has_alert(&self) -> bool {
        !self.error.is_empty() && !self.has_host_error()
    }

    /// Whether the records step offers "Use another domain", which deletes the domain without asking: only
    /// while no certificate is issued.
    pub fn can_change_host(&self) -> bool {
        self.is_pending() && !matches!(self.certificate, CertificateStatus::Valid { .. })
    }

    /// Only the checklist polls: on the records step the admin is still at the DNS provider.
    pub fn is_polling(&self) -> bool {
        self.is_pending() && self.stage() == "VERIFY"
    }

    fn is_issuing(&self) -> bool {
        self.is_pending() && self.dns_found() == 2 && self.certificate == CertificateStatus::Issuing
    }

    fn is_certificate_failing(&self) -> bool {
        self.is_pending() && self.dns_found() == 2 && !self.cert_error().is_empty()
    }

    pub fn state_label(&self) -> &'static str {
        match self.state {
            Some(DomainState::Pending) if self.is_issuing() => "Issuing certificate",
            Some(DomainState::Pending) if self.is_certificate_failing() => "Certificate failing",
            Some(DomainState::Pending) => "Pending DNS",
            Some(DomainState::Ready) => "Ready",
            Some(DomainState::Primary) => "Active",
            None => "",
        }
    }

    pub fn state_badge(&self) -> &'static str {
        match self.state {
            Some(DomainState::Pending) if self.is_issuing() => "text-bg-info",
            Some(DomainState::Pending) => "text-bg-warning",
            Some(DomainState::Ready) => "text-bg-info",
            Some(DomainState::Primary) => "text-bg-success",
            None => "",
        }
    }

    pub fn lede(&self) -> String {
        let platform = &self.platform_host;
        match self.state {
            Some(DomainState::Pending) if self.is_issuing() => {
                "Both records found. Issuing the HTTPS certificate, usually within a minute.".to_string()
            }
            Some(DomainState::Pending) if self.is_certificate_failing() => "Both records found, but the HTTPS certificate could not be issued yet. The next attempt runs on its own at the time below; Check now tries again at once.".to_string(),
            Some(DomainState::Pending) => format!("{} of 2 DNS records found. Checked automatically every 15 seconds; you can leave this page, setup continues on its own.", self.dns_found()),
            Some(DomainState::Ready) => format!("Both DNS records are in place and the certificate is issued. Activate it when you're ready; until then your users keep signing in at {platform}."),
            Some(DomainState::Primary) => "Your users sign in here.".to_string(),
            None => format!("Serve sign-in from a domain your organization owns. Today your users sign in at {platform}."),
        }
    }

    fn renewal_error(&self) -> &str {
        match &self.certificate {
            CertificateStatus::Valid { renewal_error, .. } => renewal_error,
            _ => "",
        }
    }

    fn check(&self, kind: CheckKind) -> Option<&DomainCheck> {
        self.checks.iter().find(|check| check.kind == kind)
    }

    fn dns_record(&self, name: String, target: &str, kind: CheckKind, purpose: &'static str) -> DnsRecord {
        let check = self.check(kind);
        let found = match check {
            Some(check) if check.passed => Found::Right,
            Some(check) if check.found.is_some() => Found::WrongTarget,
            _ => Found::Missing,
        };
        DnsRecord {
            relative_name: self.relative(&name),
            name,
            kind: "CNAME",
            target: target.to_string(),
            found,
            seen: check.and_then(|check| check.found.clone()),
            purpose,
            detail: check.map(|check| check.detail.clone()).unwrap_or_default(),
        }
    }

    /// The two CNAMEs the org creates in its own zone.
    pub fn records(&self) -> Vec<DnsRecord> {
        let challenge = format!("_acme-challenge.{}", self.host);
        vec![
            self.dns_record(
                self.host.clone(),
                &self.platform_host,
                CheckKind::Routing,
                "this record routes your domain to us.",
            ),
            self.dns_record(
                challenge,
                &self.challenge_target,
                CheckKind::Delegation,
                "this record lets us issue and renew the certificate.",
            ),
        ]
    }

    /// `name` inside the zone, `@` for the zone itself; the name unchanged when it is not inside it.
    fn relative(&self, name: &str) -> String {
        if name == self.zone {
            return "@".to_string();
        }
        name.strip_suffix(&format!(".{}", self.zone))
            .unwrap_or(name)
            .to_string()
    }

    fn dns_found(&self) -> usize {
        self.checks
            .iter()
            .filter(|check| check.kind != CheckKind::Certificate && check.passed)
            .count()
    }

    pub fn has_zone(&self) -> bool {
        !self.zone.is_empty()
    }

    /// The wizard stepper; empty on the overview.
    pub fn steps(&self) -> Vec<Step> {
        let at = match self.stage() {
            "DOMAIN" => 0,
            "RECORDS" => 1,
            "VERIFY" => 2,
            _ => return Vec::new(),
        };
        let titles = [
            ("Domain", "Where users sign in"),
            ("DNS records", "Two CNAME records"),
            ("Verify", "DNS and certificate"),
        ];
        titles
            .iter()
            .enumerate()
            .map(|(i, (title, detail))| Step {
                state: if i < at {
                    "done"
                } else if i == at {
                    "now"
                } else {
                    "todo"
                },
                number: if i < at { "✓".to_string() } else { (i + 1).to_string() },
                title,
                detail,
            })
            .collect()
    }

    /// What the verify step shows: each record, then the certificate.
    pub fn checklist(&self) -> Vec<CheckRow> {
        let records = self.records();
        vec![
            Self::record_row(&records[0], "Routing record"),
            Self::record_row(&records[1], "Challenge record"),
            self.certificate_row(records[1].found == Found::Right),
        ]
    }

    fn record_row(record: &DnsRecord, what: &str) -> CheckRow {
        let row = |state, title: String, detail: String, code: String| CheckRow {
            state,
            title,
            detail,
            code,
        };
        match record.found {
            Found::Right => row(
                "ok",
                format!("{what} found"),
                String::new(),
                format!("{} → {}", record.name, record.target),
            ),
            Found::WrongTarget => {
                let (kind, value) = record.seen.clone().unwrap_or_default();
                let detail = if value == record.target {
                    record.detail.clone()
                } else {
                    format!(
                        "Found {kind} {value}. Change it to {}; {}",
                        record.target, record.purpose
                    )
                };
                row("bad", format!("{what}: wrong target"), detail, String::new())
            }
            Found::Missing => row(
                "busy",
                format!("Looking for the {}", what.to_lowercase()),
                "No CNAME yet. New records usually show up within a few minutes.".to_string(),
                record.name.clone(),
            ),
        }
    }

    fn certificate_row(&self, delegated: bool) -> CheckRow {
        let row = |state, title: &str, detail: String| CheckRow {
            state,
            title: title.to_string(),
            detail,
            code: String::new(),
        };
        if let CertificateStatus::Valid { not_after, .. } = &self.certificate {
            return row(
                "ok",
                "Certificate issued",
                format!(
                    "HTTPS is ready. Valid until {}, renewed automatically.",
                    date(*not_after)
                ),
            );
        }
        if !self.cert_error().is_empty() {
            return row("bad", "Certificate not issued yet", self.cert_error().to_string());
        }
        if delegated {
            return row(
                "busy",
                "Issuing the certificate",
                "Checking the challenge record, usually under a minute.".to_string(),
            );
        }
        row(
            "todo",
            "Certificate",
            "Starts once the challenge record is found.".to_string(),
        )
    }

    /// Why issuing failed, empty while it is simply in progress.
    fn cert_error(&self) -> &str {
        match &self.certificate {
            CertificateStatus::Missing(reason) => reason,
            _ => "",
        }
    }

    pub fn app_chips(&self) -> &[String] {
        &self.app_names[..APP_CHIPS.min(self.app_names.len())]
    }

    pub fn more_apps(&self) -> usize {
        self.app_names.len().saturating_sub(APP_CHIPS)
    }

    pub fn apps_title(&self) -> String {
        match self.app_names.len() {
            1 => "Update 1 application".to_string(),
            count => format!("Update {count} applications"),
        }
    }

    pub fn apps_text(&self) -> String {
        plural(
            self.app_names.len(),
            "It stops working until it uses the new issuer and entity IDs.",
            "They stop working until they use the new issuer and entity IDs.",
        )
    }

    pub fn issuer(&self) -> String {
        format!("https://{}", self.host)
    }

    pub fn discovery_url(&self) -> String {
        format!("{}/.well-known/openid-configuration", self.issuer())
    }

    pub fn saml_entity_id(&self) -> String {
        format!("{}/saml/<application>", self.issuer())
    }

    /// Where an admin signs in when the custom domain is down: the platform host keeps serving it.
    pub fn recovery_url(&self) -> String {
        format!("{}/admin/domain", self.platform_origin)
    }

    fn missing_challenge(&self, delegation: &DomainCheck) -> String {
        let record = format!("_acme-challenge.{}", self.host);
        match &delegation.found {
            Some((kind, value)) => format!("Found {kind} {value} at {record}, expected {}", self.challenge_target),
            None => format!("No CNAME at {record}; add one pointing to {}", self.challenge_target),
        }
    }

    pub fn health(&self) -> Vec<HealthRow> {
        let mut rows = Vec::new();
        if let Some(check) = self.check(CheckKind::Routing) {
            rows.push(HealthRow {
                label: "Routing record",
                ok: check.passed,
                badge: if check.passed { "OK" } else { "Failing" },
                detail: if check.passed {
                    format!("{} → {}", self.host, self.platform_host)
                } else {
                    check.detail.clone()
                },
            });
        }
        if let Some(check) = self.check(CheckKind::Delegation) {
            rows.push(if check.passed {
                HealthRow {
                    label: "Challenge record",
                    ok: true,
                    badge: "OK",
                    detail: format!("_acme-challenge.{} → {}", self.host, self.challenge_target),
                }
            } else {
                let badge = if check.found.is_some() {
                    "Wrong target"
                } else {
                    "Missing"
                };
                HealthRow {
                    label: "Challenge record",
                    ok: false,
                    badge,
                    detail: self.missing_challenge(check),
                }
            });
        }
        if let Some(check) = self.check(CheckKind::Certificate) {
            rows.push(match &self.certificate {
                CertificateStatus::Valid {
                    not_after,
                    renewal_start,
                    ..
                } => HealthRow {
                    label: "Certificate",
                    ok: true,
                    badge: "Active",
                    detail: format!("Valid to {}, renews from {}", date(*not_after), date(*renewal_start)),
                },
                _ => HealthRow {
                    label: "Certificate",
                    ok: false,
                    badge: "Missing",
                    detail: check.detail.clone(),
                },
            });
        }
        rows
    }

    fn delegation_failing(&self) -> Option<&DomainCheck> {
        self.check(CheckKind::Delegation).filter(|check| !check.passed)
    }

    /// The warning banner: the challenge record is gone or renewal is failing.
    pub fn has_renewal_warning(&self) -> bool {
        self.is_primary() && (self.delegation_failing().is_some() || !self.renewal_error().is_empty())
    }

    /// The primary domain remains configured, but users cannot reach it until its routing CNAME is fixed.
    pub fn has_routing_warning(&self) -> bool {
        self.is_primary() && self.check(CheckKind::Routing).is_some_and(|check| !check.passed)
    }

    pub fn warning_title(&self) -> &'static str {
        match self.delegation_failing() {
            None => "Certificate renewal is failing",
            Some(check) if check.found.is_some() => {
                "The certificate cannot renew: the challenge record points to the wrong target"
            }
            Some(_) => "The certificate cannot renew: the challenge record is missing",
        }
    }

    pub fn warning_text(&self) -> String {
        let mut text = String::new();
        if let Some(delegation) = self.delegation_failing() {
            text.push_str(&format!("{}. ", self.missing_challenge(delegation)));
        }
        if !self.renewal_error().is_empty() {
            text.push_str(&format!("The last renewal failed: {}. ", self.renewal_error()));
        }
        if let CertificateStatus::Valid {
            not_after,
            renewal_start,
            ..
        } = &self.certificate
        {
            text.push_str(&self.expiry_text(*not_after, *renewal_start));
        }
        text.trim().to_string()
    }

    fn expiry_text(&self, not_after: Ts, renewal_start: Ts) -> String {
        let renewal = if self.now.is_before(renewal_start) {
            format!(
                "Renewal starts on {} ({}); ",
                date(renewal_start),
                self.in_days(renewal_start)
            )
        } else {
            "Renewal is due now; ".to_string()
        };
        if self.now.is_before(not_after) {
            return format!(
                "{renewal}the current certificate expires on {} ({}). Sign-in keeps working until then.",
                date(not_after),
                self.in_days(not_after)
            );
        }
        format!("{renewal}the certificate expired on {}.", date(not_after))
    }

    /// "in 60 days", or "today"; calendar days, so a date in the warning and its day count never disagree.
    fn in_days(&self, when: Ts) -> String {
        let day = |at: Ts| at.epoch_second().div_euclid(86_400);
        match day(when) - day(self.now) {
            days if days <= 0 => "today".to_string(),
            1 => "in 1 day".to_string(),
            days => format!("in {days} days"),
        }
    }

    /// The platform host without the org slug; addresses under it are refused as custom domains.
    pub fn landing_host(&self) -> &str {
        self.platform_host.split_once('.').map_or("", |(_, rest)| rest)
    }

    pub fn challenge_record_text(&self) -> String {
        format!("_acme-challenge.{} CNAME {}", self.host, self.challenge_target)
    }

    pub fn remove_needs_type(&self) -> bool {
        self.is_primary()
    }

    fn old_settings_text(&self) -> String {
        match self.app_names.len() {
            0 => String::new(),
            1 => "Your 1 application needs its old settings again. ".to_string(),
            count => format!("All {count} applications need their old settings again. "),
        }
    }

    pub fn remove_text(&self) -> String {
        match self.state {
            Some(DomainState::Primary) => format!(
                "Every URL goes back to {}, including the OIDC issuer and SAML entity IDs. {}Everyone signs in again.",
                self.platform_host,
                self.old_settings_text()
            ),
            Some(DomainState::Ready) => format!(
                "The certificate is deleted. Nothing changes for your users, sign-in stays on {}.",
                self.platform_host
            ),
            _ => "Setup stops. Nothing changes for your users. You can delete the DNS records afterwards.".to_string(),
        }
    }
}

// ---- building it ------------------------------------------------------------------------------------------------

#[derive(Template)]
#[template(path = "admin/domain.html")]
struct DomainPage {
    page: Page,
    view: DomainView,
}

#[derive(Template)]
#[template(path = "admin/domain-region.html")]
struct DomainRegion {
    view: DomainView,
}

/// What a request typed and which step it asked for.
#[derive(Default)]
struct Ask {
    error: String,
    typed: String,
    requested: Requested,
}

/// Not found on a self-hosted server: the operator's proxy holds its certificates, so it could never issue one.
fn domains<'a>(app: &'a AppState, org: &'a OrgCtx) -> Result<CustomDomains<'a>, Error> {
    if app.cfg.selfhost {
        return Err(Error::not_found());
    }
    let (tls, dns) = tls::domain_services(app.tls.as_ref())?;
    Ok(CustomDomains {
        tenancy: &app.tenancy,
        org,
        tls,
        dns,
        now: app.now(),
    })
}

fn view_of(
    status: Option<DomainStatus>,
    platform_host: String,
    platform_origin: String,
    challenge_target: String,
    app_names: Vec<String>,
    now: Ts,
    ask: Ask,
) -> DomainView {
    let (state, host, checks, certificate) = match status {
        Some(status) => (Some(status.state), status.host, status.checks, status.certificate),
        None => (None, String::new(), Vec::new(), CertificateStatus::Issuing),
    };
    DomainView {
        state,
        host,
        platform_host,
        platform_origin,
        challenge_target,
        checks,
        certificate,
        zone: String::new(),
        app_names,
        now,
        error: ask.error,
        input: ask.typed,
        requested: ask.requested,
        key_holders: 0,
        keys_only: 0,
    }
}

/// The zone costs a DNS walk, so it is looked up only for the records step, the one place it is shown. The
/// stranded keys are counted only where a confirmation shows them: the page refreshes every 15 s while it
/// waits on DNS.
async fn render_view(app: &AppState, org: &OrgCtx, ask: Ask) -> Result<DomainView, Error> {
    let status = domains(app, org)?.status().await?;
    let urls = app.tenancy.urls();
    let names = org
        .read(|db| {
            Ok(applications::find_all(db)?
                .into_iter()
                .map(|app| app.name)
                .collect::<Vec<_>>())
        })
        .await?;
    let target = challenge_target(org.slug(), urls.landing_host());
    let mut view = view_of(
        status,
        urls.org_host(org.slug()),
        urls.platform_url(org.slug(), ""),
        target,
        names,
        app.now(),
        ask,
    );
    if view.moves_org() {
        let rp_id = mfa_ctx(app, org).await?.rp_id().to_string();
        let target = view.move_target().to_string();
        (view.key_holders, view.keys_only) = org
            .read(move |db| {
                Ok((
                    mfa::count_users_stranded_by(db, &rp_id, &target)?,
                    mfa::count_users_stranded_without_app(db, &rp_id, &target)?,
                ))
            })
            .await?;
    }
    if view.stage() == "RECORDS" {
        let (_, dns) = tls::domain_services(app.tls.as_ref())?;
        let host = view.host.clone();
        let zone = tokio::task::spawn_blocking(move || dns.zone(&host).unwrap_or_default())
            .await
            .map_err(anyhow::Error::from)?;
        view.zone = zone;
    }
    Ok(view)
}

/// The message of a refused domain action, to show inside the region; any other failure is a 500.
fn message_of(error: anyhow::Error) -> Result<String, Error> {
    match refusal_of(&error) {
        Some(Refusal::Rejected(message)) => Ok(message.clone()),
        _ => Err(Error::Internal(error)),
    }
}

// ---- handlers ---------------------------------------------------------------------------------------------------

#[derive(Deserialize)]
struct Staged {
    stage: Option<String>,
}

#[derive(Deserialize)]
struct Host {
    #[serde(default)]
    host: String,
}

async fn show(
    State(app): State<AppState>,
    _admin: Admin,
    org: OrgCtx,
    Htmx(htmx): Htmx,
    page: Page,
    Query(staged): Query<Staged>,
) -> Result<Response, Error> {
    let requested = Requested::of(staged.stage.as_deref());
    let view = render_view(
        &app,
        &org,
        Ask {
            requested,
            ..Ask::default()
        },
    )
    .await?;
    if htmx {
        return render(&DomainRegion { view });
    }
    let page = with_admin_nav(page, &org, app.now()).await?;
    render(&DomainPage { page, view })
}

/// Runs an action and answers with the region again (htmx), or the page; a refusal shows inside the region.
async fn act(
    app: &AppState,
    org: &OrgCtx,
    htmx: bool,
    outcome: anyhow::Result<()>,
    ask: Ask,
) -> Result<Response, Error> {
    let error = outcome.err().map_or(Ok(String::new()), message_of)?;
    if htmx {
        let view = render_view(app, org, Ask { error, ..ask }).await?;
        return render(&DomainRegion { view });
    }
    Ok(redirect(PATH))
}

async fn add(
    State(app): State<AppState>,
    _admin: Admin,
    org: OrgCtx,
    Htmx(htmx): Htmx,
    Form(form): Form<Host>,
) -> Result<Response, Error> {
    let outcome = domains(&app, &org)?.add(&form.host).await;
    act(
        &app,
        &org,
        htmx,
        outcome,
        Ask {
            typed: form.host,
            ..Ask::default()
        },
    )
    .await
}

async fn check_again(
    State(app): State<AppState>,
    _admin: Admin,
    org: OrgCtx,
    Htmx(htmx): Htmx,
    Query(staged): Query<Staged>,
) -> Result<Response, Error> {
    let outcome = domains(&app, &org)?.check_again().await;
    let requested = Requested::of(staged.stage.as_deref());
    act(
        &app,
        &org,
        htmx,
        outcome,
        Ask {
            requested,
            ..Ask::default()
        },
    )
    .await
}

async fn promote(State(app): State<AppState>, _admin: Admin, org: OrgCtx, Htmx(htmx): Htmx) -> Result<Response, Error> {
    let outcome = domains(&app, &org)?.promote().await;
    act(&app, &org, htmx, outcome, Ask::default()).await
}

/// `host` is what the admin typed in the remove dialog; only a primary domain asks for it.
async fn remove(
    State(app): State<AppState>,
    _admin: Admin,
    org: OrgCtx,
    Htmx(htmx): Htmx,
    Form(form): Form<Host>,
) -> Result<Response, Error> {
    let outcome = domains(&app, &org)?.remove(&form.host).await;
    act(&app, &org, htmx, outcome, Ask::default()).await
}

/// "Use another domain": removes the pending domain and puts its host back into the add form.
async fn change(State(app): State<AppState>, _admin: Admin, org: OrgCtx, Htmx(htmx): Htmx) -> Result<Response, Error> {
    let removed = domains(&app, &org)?.remove_pending().await;
    let typed = removed.as_ref().map_or_else(|_| String::new(), Clone::clone);
    act(
        &app,
        &org,
        htmx,
        removed.map(drop),
        Ask {
            typed,
            ..Ask::default()
        },
    )
    .await
}

#[cfg(test)]
#[path = "domain_tests.rs"]
mod tests;

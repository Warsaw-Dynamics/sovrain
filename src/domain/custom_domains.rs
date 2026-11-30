//! An organization's custom domain: add, check, promote, remove (Java org/domain: CustomDomainService,
//! DomainChecks, CustomDomainsDao, shared/AcmeDelegation). The org's `custom_domains` row is the truth; the
//! node index (`tenancy::custom_domain_index`) follows it and is repaired from it whenever the two are found
//! out of step. Certificates are tls.rs's ([`DomainTls`]) and DNS answers a resolver's ([`DomainDns`]).

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use rusqlite::params;

use super::Refusal;
use crate::rules;
use crate::tenancy::{CustomDomain, Org, Tenancy, Ts, custom_domain_index as index, exec, one};

/// A claim nobody finished for this long stops blocking the domain's real owner.
pub const STALE_CLAIM: Duration = Duration::from_secs(7 * 86_400);
const MAX_HOST_LENGTH: usize = 253;
/// Room for a scheme, the host and a short pasted path.
const MAX_INPUT_LENGTH: usize = 2048;

/// What this node holds for a custom host.
#[derive(Clone, Debug, PartialEq)]
pub enum CertificateStatus {
    /// An unexpired certificate is stored; it is renewed from `renewal_start` on, and `renewal_error` is
    /// empty unless the last renewal failed.
    Valid {
        not_after: Ts,
        renewal_start: Ts,
        renewal_error: String,
    },
    /// No certificate yet and nothing has gone wrong: the first issuance is still running.
    Issuing,
    /// No usable certificate; the reason says why and when the next attempt is.
    Missing(String),
}

/// Certificate issuance and state for custom hosts on this node (tls.rs).
pub trait DomainTls: Send + Sync {
    /// Issues the host's certificate in the background, without waiting for a first handshake.
    fn request_issue(&self, host: &str);
    /// Drops any backoff and tries again now.
    fn retry_now(&self, host: &str);
    fn certificate(&self, host: &str) -> CertificateStatus;
    /// Stops serving the host and deletes its stored certificate.
    fn delete(&self, host: &str);
}

/// A node without TLS: domains can be managed, but none will ever get a certificate here.
pub struct DisabledTls;

impl DomainTls for DisabledTls {
    fn request_issue(&self, _host: &str) {}

    fn retry_now(&self, _host: &str) {}

    fn certificate(&self, _host: &str) -> CertificateStatus {
        CertificateStatus::Missing("TLS is not enabled on this node, so no certificate can be issued".to_string())
    }

    fn delete(&self, _host: &str) {}
}

/// Live DNS answers for readiness checks. Never fails: a failed lookup answers as "nothing there". May block.
pub trait DomainDns: Send + Sync {
    /// CNAME target of `name`, lowercase, without the trailing dot.
    fn cname(&self, name: &str) -> Option<String>;
    /// Every A/AAAA address `name` resolves to, following CNAMEs; empty when it does not resolve.
    fn addresses(&self, name: &str) -> BTreeSet<String>;
    /// The zone `host` is served from (nearest ancestor with an SOA, never a bare TLD), when it can be found.
    fn zone(&self, _host: &str) -> Option<String> {
        None
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckKind {
    Delegation,
    Routing,
    Certificate,
}

impl CheckKind {
    pub fn label(self) -> &'static str {
        match self {
            CheckKind::Delegation => "Challenge delegation",
            CheckKind::Routing => "Routing",
            CheckKind::Certificate => "Certificate",
        }
    }
}

/// One readiness check as the admin sees it. `found` (record type, value) and `expected` carry the DNS
/// values behind a failure, so a view never has to parse `detail`.
#[derive(Clone, Debug, PartialEq)]
pub struct DomainCheck {
    pub kind: CheckKind,
    pub passed: bool,
    pub detail: String,
    pub found: Option<(&'static str, String)>,
    pub expected: String,
}

impl DomainCheck {
    fn passed(kind: CheckKind, detail: String) -> DomainCheck {
        DomainCheck {
            kind,
            passed: true,
            detail,
            found: None,
            expected: String::new(),
        }
    }

    fn failed(kind: CheckKind, detail: String) -> DomainCheck {
        DomainCheck {
            passed: false,
            ..Self::passed(kind, detail)
        }
    }
}

/// Pending: added, not every check passes. Ready: every check passes. Primary: promoted. An organization
/// without a domain has no status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DomainState {
    Pending,
    Ready,
    Primary,
}

#[derive(Clone, Debug, PartialEq)]
pub struct DomainStatus {
    pub host: String,
    pub state: DomainState,
    pub checks: Vec<DomainCheck>,
    pub certificate: CertificateStatus,
}

fn refused(message: String) -> anyhow::Error {
    Refusal::Rejected(message).into()
}

fn is_dns_label(label: &str) -> bool {
    let inner = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit();
    (1..=63).contains(&label.len())
        && label.starts_with(inner)
        && label.ends_with(inner)
        && label.chars().all(|c| inner(c) || c == '-')
}

fn is_dns_name(host: &str) -> bool {
    host.len() <= MAX_HOST_LENGTH && host.split('.').count() >= 2 && host.split('.').all(is_dns_label)
}

fn last_label(host: &str) -> &str {
    host.rsplit('.').next().unwrap_or_default()
}

rules! {
    fn host_rules(typed: &str, host: &str, landing_host: &str) -> Result<(), Refusal> {
        is_a_dns_name: is_dns_name(host) => Refusal::Rejected(format!("'{typed}' is not a valid domain name")),
        not_an_ip_address: !last_label(host).chars().all(|c| c.is_ascii_digit())
            => Refusal::Rejected(format!("{host} is an IP address, not a domain name")),
        not_a_platform_host: host != landing_host && !host.ends_with(&format!(".{landing_host}"))
            => Refusal::Rejected(format!("{host} is a platform host; use a domain your organization owns")),
    }
}

/// The host trimmed and lowercased, without a leading `http(s)://`, a trailing path or a trailing dot; a
/// refusal saying what is wrong otherwise.
pub fn normalized(raw: &str, landing_host: &str) -> Result<String, Refusal> {
    let trimmed = raw.trim();
    let length = trimmed.encode_utf16().count();
    if length > MAX_INPUT_LENGTH {
        return Err(Refusal::Rejected(format!(
            "the domain name is too long: {length} characters, at most {MAX_HOST_LENGTH}"
        )));
    }
    let lowered = trimmed.to_lowercase();
    let without_scheme = lowered
        .strip_prefix("https://")
        .or_else(|| lowered.strip_prefix("http://"))
        .unwrap_or(&lowered);
    let host = without_scheme.split(['/', '?', '#']).next().unwrap_or_default();
    let host = host.strip_suffix('.').unwrap_or(host);
    host_rules(trimmed, host, &landing_host.to_lowercase())?;
    Ok(host.to_string())
}

/// Where `_acme-challenge.<custom host>` must CNAME to: `wd._acme-delegation.sovrain.net`. No region in it,
/// so an org can change region without its customer touching DNS; beside the org host, never under it.
pub fn challenge_target(slug: &str, landing_host: &str) -> String {
    format!("{slug}._acme-delegation.{landing_host}")
}

/// The names the checks compare DNS against.
#[derive(Clone, Debug, PartialEq)]
pub struct Platform {
    pub slug: String,
    /// `sovrain.net`
    pub landing_host: String,
    /// `eu.sovrain.net`: domains delegated before global slugs point below it and keep renewing.
    pub region_host: String,
}

impl Platform {
    pub fn of(tenancy: &Tenancy, slug: &str) -> Platform {
        Platform {
            slug: slug.to_string(),
            landing_host: tenancy.urls().landing_host().to_lowercase(),
            region_host: tenancy.urls().region_host().to_lowercase(),
        }
    }

    fn org_host(&self) -> String {
        format!("{}.{}", self.slug, self.landing_host)
    }
}

/// The three readiness checks, evaluated live and never stored: delegation, routing, certificate.
pub fn evaluate(
    platform: &Platform,
    host: &str,
    dns: &dyn DomainDns,
    certificate: &CertificateStatus,
) -> Vec<DomainCheck> {
    vec![
        delegation(platform, host, dns),
        routing(platform, host, dns),
        certificate_check(certificate),
    ]
}

fn delegation(platform: &Platform, host: &str, dns: &dyn DomainDns) -> DomainCheck {
    let name = format!("_acme-challenge.{host}");
    let expected = challenge_target(&platform.slug, &platform.landing_host);
    let regional = format!("{}._acme-delegation.{}", platform.slug, platform.region_host);
    let actual = dns.cname(&name);
    match actual {
        Some(found) if found == expected || found == regional => {
            DomainCheck::passed(CheckKind::Delegation, format!("{name} → {found}"))
        }
        Some(found) => DomainCheck {
            detail: format!("{name}: found CNAME {found}, expected {expected}"),
            found: Some(("CNAME", found)),
            expected,
            ..DomainCheck::failed(CheckKind::Delegation, String::new())
        },
        None => DomainCheck {
            detail: format!("{name}: no CNAME present, expected {expected}"),
            expected,
            ..DomainCheck::failed(CheckKind::Delegation, String::new())
        },
    }
}

fn routing(platform: &Platform, host: &str, dns: &dyn DomainDns) -> DomainCheck {
    let platform_host = platform.org_host();
    let sorted = |addresses: &BTreeSet<String>| addresses.iter().cloned().collect::<Vec<_>>().join(", ");
    let actual = dns.addresses(host);
    let cname = dns.cname(host);
    let failed = |detail: String, found: Option<(&'static str, String)>| DomainCheck {
        found,
        expected: platform_host.clone(),
        ..DomainCheck::failed(CheckKind::Routing, detail)
    };
    if actual.is_empty() {
        let detail = match &cname {
            Some(target) if *target == platform_host => {
                format!("{host} points to {target}, which does not resolve")
            }
            _ => format!("{host} does not resolve; expected a CNAME to {platform_host}"),
        };
        return failed(detail, cname.map(|target| ("CNAME", target)));
    }
    let expected = dns.addresses(&platform_host);
    if actual == expected {
        return DomainCheck::passed(CheckKind::Routing, format!("{host} reaches {platform_host}"));
    }
    // A CNAME to somewhere else is the clearer thing to tell the admin than the addresses it resolves to.
    let found = cname.map(|target| ("CNAME", target)).unwrap_or(("A", sorted(&actual)));
    failed(
        format!(
            "{host} resolves to {}, expected {} ({platform_host})",
            sorted(&actual),
            sorted(&expected)
        ),
        Some(found),
    )
}

fn certificate_check(status: &CertificateStatus) -> DomainCheck {
    match status {
        CertificateStatus::Valid { not_after, .. } => DomainCheck::passed(
            CheckKind::Certificate,
            format!("valid until {}", not_after.to_java_string()),
        ),
        CertificateStatus::Issuing => {
            DomainCheck::failed(CheckKind::Certificate, "certificate issuance in progress".to_string())
        }
        CertificateStatus::Missing(reason) => DomainCheck::failed(CheckKind::Certificate, reason.clone()),
    }
}

/// The org's own row: (host, created at, is primary).
type Row = (String, Ts, bool);

/// The service: one organization's domain against the node index, the certificate store and DNS.
pub struct CustomDomains<'a> {
    pub tenancy: &'a Tenancy,
    pub org: &'a Arc<Org>,
    pub tls: Arc<dyn DomainTls>,
    pub dns: Arc<dyn DomainDns>,
    pub now: Ts,
}

impl CustomDomains<'_> {
    fn slug(&self) -> String {
        self.org.slug().to_string()
    }

    async fn index_find(&self, host: &str) -> Result<Option<CustomDomain>> {
        let host = host.to_string();
        self.tenancy.node().read(move |db| index::find(db, &host)).await
    }

    async fn index_remove(&self, host: &str) -> Result<()> {
        let host = host.to_string();
        self.tenancy.node().write(move |tx| index::remove(tx, &host)).await
    }

    async fn index_add(&self, host: &str) -> Result<()> {
        let (host, slug, now) = (host.to_string(), self.slug(), self.now);
        self.tenancy
            .node()
            .write(move |tx| index::add(tx, &host, &slug, now))
            .await
    }

    async fn index_mark_primary(&self, host: &str) -> Result<()> {
        let host = host.to_string();
        self.tenancy
            .node()
            .write(move |tx| index::mark_primary(tx, &host))
            .await
    }

    async fn delete_row(&self) -> Result<()> {
        self.org
            .write(|tx| exec(tx, "DELETE FROM custom_domains", []).map(|_| ()))
            .await
    }

    /// The org row, with the node index brought in line with it.
    async fn reconciled(&self) -> Result<Option<Row>> {
        let row: Option<Row> = self
            .org
            .read(|db| {
                one(
                    db,
                    "SELECT host, created_at, primary_since IS NOT NULL FROM custom_domains",
                    [],
                )
            })
            .await?;
        let Some(row) = row else {
            let slug = self.slug();
            let orphan = self
                .tenancy
                .node()
                .read(move |db| index::find_by_slug(db, &slug))
                .await?;
            if let Some(orphan) = orphan {
                self.index_remove(&orphan.host).await?;
            }
            return Ok(None);
        };
        match self.index_find(&row.0).await? {
            None => self.index_add(&row.0).await?,
            // Released to another org as a stale claim: this org lost the host.
            Some(entry) if entry.slug != self.slug() => {
                self.delete_row().await?;
                return Ok(None);
            }
            Some(_) => {}
        }
        if row.2 {
            self.index_mark_primary(&row.0).await?;
        }
        Ok(Some(row))
    }

    async fn status_of(&self, row: &Row) -> Result<DomainStatus> {
        let (tls, dns, host) = (self.tls.clone(), self.dns.clone(), row.0.clone());
        let platform = Platform::of(self.tenancy, self.org.slug());
        let (certificate, checks) = tokio::task::spawn_blocking(move || {
            let certificate = tls.certificate(&host);
            let checks = evaluate(&platform, &host, dns.as_ref(), &certificate);
            (certificate, checks)
        })
        .await
        .context("custom domain checks panicked")?;
        let state = match (row.2, checks.iter().all(|check| check.passed)) {
            (true, _) => DomainState::Primary,
            (false, true) => DomainState::Ready,
            (false, false) => DomainState::Pending,
        };
        Ok(DomainStatus {
            host: row.0.clone(),
            state,
            checks,
            certificate,
        })
    }

    /// The domain and its live checks; `None` when the organization has none.
    pub async fn status(&self) -> Result<Option<DomainStatus>> {
        match self.reconciled().await? {
            Some(row) => self.status_of(&row).await.map(Some),
            None => Ok(None),
        }
    }

    /// Claims the host for the organization and starts its first certificate. Refused when the name is not a
    /// usable domain, the organization already has one, or another organization holds a live claim on it.
    pub async fn add(&self, raw_host: &str) -> Result<()> {
        let host = normalized(raw_host, self.tenancy.urls().landing_host())?;
        if self.reconciled().await?.is_some() {
            return Err(refused(
                "this organization already has a custom domain; remove it before adding another".to_string(),
            ));
        }
        self.release_claim(&host).await?;
        self.index_add(&host).await?;
        let (stored, now) = (host.clone(), self.now);
        let inserted = self
            .org
            .write(move |tx| {
                exec(
                    tx,
                    "INSERT INTO custom_domains (host, created_at) VALUES (?1, ?2)",
                    params![stored, now],
                )
            })
            .await;
        if let Err(error) = inserted {
            self.index_remove(&host).await?;
            return Err(error);
        }
        self.tls.request_issue(&host);
        Ok(())
    }

    /// Frees a host this org may take: its own orphaned index row, or another org's stale pending claim
    /// (not primary, older than a week, no certificate).
    async fn release_claim(&self, host: &str) -> Result<()> {
        let Some(entry) = self.index_find(host).await? else {
            return Ok(());
        };
        let certified = matches!(self.tls.certificate(&entry.host), CertificateStatus::Valid { .. });
        let stale = !entry.primary && entry.inserted_at.plus(STALE_CLAIM).is_before(self.now) && !certified;
        if entry.slug == self.slug() || stale {
            self.index_remove(host).await?;
            self.tls.delete(host);
            return Ok(());
        }
        Err(refused(format!("{host} is already registered to another organization")))
    }

    /// Retries the first certificate of a domain that is not active yet. An active domain is left alone: a
    /// retry clears its renewal error before the new attempt has run, and resets the renewal backoff.
    pub async fn check_again(&self) -> Result<()> {
        if let Some((host, _, false)) = self.reconciled().await? {
            self.tls.retry_now(&host);
        }
        Ok(())
    }

    /// Makes the domain the organization's address. Refused while a check fails, naming the first.
    pub async fn promote(&self) -> Result<()> {
        let Some(row) = self.reconciled().await? else {
            return Err(refused("this organization has no custom domain".to_string()));
        };
        let status = self.status_of(&row).await?;
        if status.state == DomainState::Primary {
            return Ok(());
        }
        if let Some(failing) = status.checks.iter().find(|check| !check.passed) {
            return Err(refused(format!(
                "{} is not ready: {} — {}",
                row.0,
                failing.kind.label(),
                failing.detail
            )));
        }
        let (host, now) = (row.0.clone(), self.now);
        self.org
            .write(move |tx| {
                exec(
                    tx,
                    "UPDATE custom_domains SET primary_since = ?2 WHERE host = ?1",
                    params![host, now],
                )
            })
            .await?;
        self.index_mark_primary(&row.0).await
    }

    async fn delete(&self, host: &str) -> Result<()> {
        self.delete_row().await?;
        self.index_remove(host).await?;
        self.tls.delete(host);
        Ok(())
    }

    /// Removes the domain; a primary one only when `typed_host` names it, as the remove dialog asks.
    pub async fn remove(&self, typed_host: &str) -> Result<()> {
        let Some((host, _, primary)) = self.reconciled().await? else {
            return Ok(());
        };
        if primary && host.to_lowercase() != typed_host.trim().to_lowercase() {
            return Err(refused(format!("type {host} to remove it")));
        }
        self.delete(&host).await
    }

    /// Removes a domain that has no certificate yet and returns its host, so the admin can correct it. A
    /// domain with a certificate goes through the remove dialog, which says the certificate is deleted.
    pub async fn remove_pending(&self) -> Result<String> {
        let Some((host, _, primary)) = self.reconciled().await? else {
            return Err(refused("this organization has no custom domain".to_string()));
        };
        if primary {
            return Err(refused(format!(
                "{host} is active; remove it in the Danger zone instead"
            )));
        }
        if matches!(self.tls.certificate(&host), CertificateStatus::Valid { .. }) {
            return Err(refused(format!(
                "{host} already has a certificate; use Remove to delete it"
            )));
        }
        self.delete(&host).await?;
        Ok(host)
    }

    /// The DNS zone `host` lives in, "" when it cannot be found.
    pub fn zone(&self, host: &str) -> String {
        self.dns.zone(host).unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Mutex;

    use super::*;
    use crate::domain::refusal_of;
    use crate::domain::testing::{self, TestOrg, now};

    const HOST: &str = "login.acme.com";
    const LANDING: &str = "idp.localhost";

    #[derive(Default)]
    struct FakeTls {
        certified: Mutex<Vec<String>>,
        calls: Mutex<Vec<String>>,
    }

    impl FakeTls {
        fn certify(&self, host: &str) {
            self.certified.lock().unwrap().push(host.to_string());
        }

        fn calls(&self) -> Vec<String> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl DomainTls for FakeTls {
        fn request_issue(&self, host: &str) {
            self.calls.lock().unwrap().push(format!("issue {host}"));
        }

        fn retry_now(&self, host: &str) {
            self.calls.lock().unwrap().push(format!("retry {host}"));
        }

        fn certificate(&self, host: &str) -> CertificateStatus {
            if self.certified.lock().unwrap().iter().any(|h| h == host) {
                return CertificateStatus::Valid {
                    not_after: now().plus(STALE_CLAIM),
                    renewal_start: now(),
                    renewal_error: String::new(),
                };
            }
            CertificateStatus::Issuing
        }

        fn delete(&self, host: &str) {
            self.certified.lock().unwrap().retain(|h| h != host);
            self.calls.lock().unwrap().push(format!("delete {host}"));
        }
    }

    #[derive(Default)]
    struct FakeDns {
        cnames: Mutex<HashMap<String, String>>,
        addresses: Mutex<HashMap<String, BTreeSet<String>>>,
    }

    impl FakeDns {
        fn cname_to(&self, name: &str, target: &str) {
            self.cnames.lock().unwrap().insert(name.to_string(), target.to_string());
        }

        fn resolves(&self, name: &str, addresses: &[&str]) {
            self.addresses
                .lock()
                .unwrap()
                .insert(name.to_string(), addresses.iter().map(|a| a.to_string()).collect());
        }

        fn ready(&self) {
            self.cname_to(
                &format!("_acme-challenge.{HOST}"),
                &format!("acme._acme-delegation.{LANDING}"),
            );
            self.resolves(HOST, &["10.0.0.1"]);
            self.resolves(&format!("acme.{LANDING}"), &["10.0.0.1"]);
        }
    }

    impl DomainDns for FakeDns {
        fn cname(&self, name: &str) -> Option<String> {
            self.cnames.lock().unwrap().get(name).cloned()
        }

        fn addresses(&self, name: &str) -> BTreeSet<String> {
            self.addresses.lock().unwrap().get(name).cloned().unwrap_or_default()
        }
    }

    fn service<'a>(t: &'a TestOrg, tls: &Arc<FakeTls>, dns: &Arc<FakeDns>, at: Ts) -> CustomDomains<'a> {
        CustomDomains {
            tenancy: &t.tenancy,
            org: &t.org,
            tls: tls.clone(),
            dns: dns.clone(),
            now: at,
        }
    }

    fn message(result: Result<impl std::fmt::Debug>) -> String {
        refusal_of(&result.unwrap_err())
            .expect("a refusal")
            .message()
            .to_string()
    }

    #[test]
    fn should_normalize_a_pasted_host_and_refuse_what_is_not_a_domain_of_the_customer() {
        // given
        let inputs = [
            " HTTPS://Login.Acme.com/sign-in?x=1 ",
            "login.acme.com.",
            "localhost",
            "-bad.example.com",
            "192.168.1.10",
            "idp.localhost",
            "acme.idp.localhost",
            "exa mple.com",
        ];
        // when
        let results = inputs.map(|input| normalized(input, LANDING).map_err(|refusal| refusal.message().to_string()));
        let long = normalized(&"a".repeat(2049), LANDING).unwrap_err();
        // then
        assert_eq!(results[0], Ok(HOST.to_string()));
        assert_eq!(results[1], Ok(HOST.to_string()));
        assert_eq!(results[2], Err("'localhost' is not a valid domain name".to_string()));
        assert_eq!(
            results[3],
            Err("'-bad.example.com' is not a valid domain name".to_string())
        );
        assert_eq!(
            results[4],
            Err("192.168.1.10 is an IP address, not a domain name".to_string())
        );
        assert_eq!(
            results[5],
            Err("idp.localhost is a platform host; use a domain your organization owns".to_string())
        );
        assert_eq!(
            results[6],
            Err("acme.idp.localhost is a platform host; use a domain your organization owns".to_string())
        );
        assert_eq!(results[7], Err("'exa mple.com' is not a valid domain name".to_string()));
        assert_eq!(
            long.message(),
            "the domain name is too long: 2049 characters, at most 253"
        );
        assert_eq!(
            host_rules::RULES,
            ["is_a_dns_name", "not_an_ip_address", "not_a_platform_host"]
        );
    }

    #[test]
    fn should_explain_each_failing_check_with_what_dns_answered() {
        // given
        let platform = Platform {
            slug: "acme".into(),
            landing_host: LANDING.into(),
            region_host: format!("eu.{LANDING}"),
        };
        let dns = FakeDns::default();
        let challenge = format!("_acme-challenge.{HOST}");
        // when
        let nothing = evaluate(&platform, HOST, &dns, &CertificateStatus::Issuing);
        dns.cname_to(&challenge, "elsewhere.example");
        dns.cname_to(HOST, "other.example");
        dns.resolves(HOST, &["10.9.9.9", "10.1.1.1"]);
        dns.resolves("acme.idp.localhost", &["10.0.0.1"]);
        let wrong = evaluate(
            &platform,
            HOST,
            &dns,
            &CertificateStatus::Missing("order failed; next attempt in 1h".into()),
        );
        dns.cname_to(&challenge, "acme._acme-delegation.eu.idp.localhost");
        dns.resolves(HOST, &["10.0.0.1"]);
        let valid = CertificateStatus::Valid {
            not_after: now(),
            renewal_start: now(),
            renewal_error: String::new(),
        };
        let ready = evaluate(&platform, HOST, &dns, &valid);
        // then
        assert_eq!(
            nothing[0].detail,
            "_acme-challenge.login.acme.com: no CNAME present, expected acme._acme-delegation.idp.localhost"
        );
        assert_eq!(
            nothing[1].detail,
            "login.acme.com does not resolve; expected a CNAME to acme.idp.localhost"
        );
        assert_eq!(
            (nothing[2].kind.label(), nothing[2].detail.as_str()),
            ("Certificate", "certificate issuance in progress")
        );
        assert_eq!(
            wrong[0].detail,
            "_acme-challenge.login.acme.com: found CNAME elsewhere.example, expected acme._acme-delegation.idp.localhost"
        );
        assert_eq!(wrong[0].found, Some(("CNAME", "elsewhere.example".to_string())));
        assert_eq!(
            wrong[1].detail,
            "login.acme.com resolves to 10.1.1.1, 10.9.9.9, expected 10.0.0.1 (acme.idp.localhost)"
        );
        assert_eq!(
            (wrong[1].found.clone(), wrong[1].expected.as_str()),
            (Some(("CNAME", "other.example".to_string())), "acme.idp.localhost")
        );
        assert_eq!(wrong[2].detail, "order failed; next attempt in 1h");
        assert!(ready.iter().all(|check| check.passed));
        assert_eq!(
            ready[0].detail,
            "_acme-challenge.login.acme.com → acme._acme-delegation.eu.idp.localhost"
        );
        assert_eq!(ready[2].detail, "valid until 2026-01-01T00:00:00Z");
    }

    #[tokio::test]
    async fn should_add_check_promote_and_remove_a_domain() {
        // given
        let t = testing::org().await;
        let (tls, dns) = (Arc::new(FakeTls::default()), Arc::new(FakeDns::default()));
        let domains = service(&t, &tls, &dns, now());
        // when
        let none = domains.status().await.unwrap();
        domains.add("https://Login.Acme.com/").await.unwrap();
        let second = domains.add("other.acme.com").await;
        let pending = domains.status().await.unwrap().unwrap();
        let not_ready = domains.promote().await;
        domains.check_again().await.unwrap();
        dns.ready();
        tls.certify(HOST);
        let ready = domains.status().await.unwrap().unwrap();
        let has_certificate = domains.remove_pending().await;
        domains.promote().await.unwrap();
        domains.promote().await.unwrap();
        domains.check_again().await.unwrap();
        let primary = domains.status().await.unwrap().unwrap();
        let indexed = t.tenancy.custom_domain_of("acme").await.unwrap();
        let active = domains.remove_pending().await;
        let mistyped = domains.remove("login.acme.co").await;
        domains.remove(" LOGIN.acme.com ").await.unwrap();
        let after = (
            domains.status().await.unwrap(),
            t.tenancy.custom_domain_of("acme").await.unwrap(),
        );
        // then
        assert!(none.is_none());
        assert_eq!(
            message(second),
            "this organization already has a custom domain; remove it before adding another"
        );
        assert_eq!((pending.host.as_str(), pending.state), (HOST, DomainState::Pending));
        assert!(message(not_ready).starts_with(
            "login.acme.com is not ready: Challenge delegation — _acme-challenge.login.acme.com: no CNAME present"
        ));
        assert_eq!(ready.state, DomainState::Ready);
        assert_eq!(
            message(has_certificate),
            "login.acme.com already has a certificate; use Remove to delete it"
        );
        assert_eq!(primary.state, DomainState::Primary);
        assert_eq!(
            indexed.map(|entry| (entry.host, entry.primary)),
            Some((HOST.to_string(), true))
        );
        assert_eq!(
            message(active),
            "login.acme.com is active; remove it in the Danger zone instead"
        );
        assert_eq!(message(mistyped), "type login.acme.com to remove it");
        assert_eq!(after, (None, None));
        assert_eq!(
            tls.calls(),
            ["issue login.acme.com", "retry login.acme.com", "delete login.acme.com"]
        );
        assert_eq!(
            message(domains.promote().await),
            "this organization has no custom domain"
        );
    }

    #[tokio::test]
    async fn should_respect_another_organizations_live_claim_and_take_over_a_stale_one() {
        // given
        let t = testing::org().await;
        let (tls, dns) = (Arc::new(FakeTls::default()), Arc::new(FakeDns::default()));
        let claim = |slug: &'static str, host: &'static str| {
            t.tenancy.node().write(move |tx| index::add(tx, host, slug, now()))
        };
        claim("rival", HOST).await.unwrap();
        claim("acme", "orphan.acme.com").await.unwrap();
        let week_later = now().plus(STALE_CLAIM).plus(Duration::from_secs(1));
        // when
        let live = service(&t, &tls, &dns, now()).add(HOST).await;
        let orphan = t.tenancy.custom_domain_of("acme").await.unwrap();
        tls.certify(HOST);
        let certified = service(&t, &tls, &dns, week_later).add(HOST).await;
        tls.delete(HOST);
        service(&t, &tls, &dns, week_later).add(HOST).await.unwrap();
        let owner = t
            .tenancy
            .custom_domain_of("acme")
            .await
            .unwrap()
            .map(|entry| entry.host);
        // the rival takes it back in the index: this org finds out and drops its row
        t.tenancy.node().write(|tx| index::remove(tx, HOST)).await.unwrap();
        claim("rival", HOST).await.unwrap();
        let lost = service(&t, &tls, &dns, week_later).status().await.unwrap();
        // then
        assert_eq!(
            message(live),
            "login.acme.com is already registered to another organization"
        );
        assert_eq!(orphan, None);
        assert_eq!(
            message(certified),
            "login.acme.com is already registered to another organization"
        );
        assert_eq!(owner.as_deref(), Some(HOST));
        assert_eq!(lost, None);
    }
}

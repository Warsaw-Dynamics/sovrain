//! In-process TLS: issues certificates from an ACME CA over DNS-01, keeps them in the node database wrapped
//! under the MEK, and serves them per SNI name on the second listener. Single-file core, as Java's
//! `tls/AcmeTlsFilter.java` (plus `CertificateStore`, `AcmeCustomDomainTls`, `JndiDomainDns`, `config/TlsConfig`).
//!
//! Sections, top to bottom: settings, the public surface, scheduling, issuance, the SNI path, the certificate
//! store, the listener, EC keys / JWS / DER, the ACME client, DNS lookups, the DNS providers.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::Duration;

use anyhow::{Context as _, Result, anyhow, bail};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _,
};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use rusqlite::{Connection, params};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use serde_json::{Value, json};
use tokio::sync::mpsc;

use crate::crypto::{self, Keys};
use crate::domain::custom_domains::{CertificateStatus, DisabledTls, DomainDns, DomainTls};
use crate::rules;
use crate::tenancy::{self, BaseUrls, Node, Ts, custom_domain_index};
use crate::{config, tenancy::exec};

const CHALLENGE_LABEL: &str = "_acme-challenge";
const DELEGATION_LABEL: &str = "_acme-delegation";
/// Alias of the node's own certificate: the landing host and everything one label under it.
pub const NODE: &str = "node";
/// A certificate is renewed once it has less than this left.
pub const RENEW_BEFORE_EXPIRY: Duration = Duration::from_secs(30 * 24 * 3600);
const MAINTENANCE_PERIOD: Duration = Duration::from_secs(6 * 3600);
const NEGATIVE_CACHE: Duration = Duration::from_secs(60);
/// Names outside the custom-domain index remembered as unknown at one time; past it, further ones are refused
/// without a lookup until an entry expires.
const MAX_UNKNOWN_NAMES: usize = 1024;
/// Bounds the propagation wait at two minutes, matching what reference ACME clients allow.
const DNS_POLL_TRIES: u32 = 24;
const FIRST_DELAY: Duration = Duration::from_secs(5 * 60);
const MAX_DELAY: Duration = Duration::from_secs(3600);
const HSTS: &str = "max-age=31536000; includeSubDomains";

pub type Clock = Arc<dyn Fn() -> Ts + Send + Sync>;

// ---- settings ---------------------------------------------------------------------------------------------------

/// `base_host` is this node's region host and `landing_host` the product host every org host hangs off;
/// `landing` says this node also serves the bare landing host.
#[derive(Clone, Debug)]
pub struct Settings {
    pub base_host: String,
    pub landing_host: String,
    pub landing: bool,
    /// Blank means the zone is the landing host itself.
    pub dns_zone: String,
    pub acme_directory: String,
    pub acme_contact: String,
    pub dns: DnsConfig,
    /// Pause between the records being visible and answering the challenge; zero disables it.
    pub dns_settle_delay: Duration,
    pub dns_poll_interval: Duration,
}

/// Which provider writes the records.
#[derive(Clone)]
pub enum DnsConfig {
    Ovh {
        endpoint: String,
        app_key: String,
        app_secret: String,
        consumer_key: String,
    },
    ClouDns {
        endpoint: String,
        auth: ClouDnsAuth,
        auth_id: String,
        password: String,
    },
}

/// Which ClouDNS request parameter carries the credential id.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum ClouDnsAuth {
    AuthId,
    SubAuthId,
}

impl ClouDnsAuth {
    fn parameter(self) -> &'static str {
        match self {
            ClouDnsAuth::AuthId => "auth-id",
            ClouDnsAuth::SubAuthId => "sub-auth-id",
        }
    }
}

/// Secrets stay out of logs.
impl fmt::Debug for DnsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DnsConfig::Ovh { endpoint, .. } => write!(f, "OvhConfig[{endpoint}]"),
            DnsConfig::ClouDns { endpoint, auth, .. } => {
                write!(f, "ClouDnsConfig[{endpoint}, {auth:?}]")
            }
        }
    }
}

impl DnsConfig {
    fn from_config(cfg: &config::Tls) -> Result<DnsConfig> {
        match cfg.dns_provider.to_lowercase().as_str() {
            "ovh" => Ok(DnsConfig::Ovh {
                endpoint: cfg.ovh.endpoint.clone(),
                app_key: cfg.ovh.app_key.clone(),
                app_secret: cfg.ovh.app_secret.clone(),
                consumer_key: cfg.ovh.consumer_key.clone(),
            }),
            "cloudns" => Ok(DnsConfig::ClouDns {
                endpoint: cfg.cloudns.endpoint.clone(),
                auth: match cfg.cloudns.auth_kind.as_str() {
                    "AUTH_ID" => ClouDnsAuth::AuthId,
                    "SUB_AUTH_ID" => ClouDnsAuth::SubAuthId,
                    other => {
                        bail!("clouDnsAuthKind must be AUTH_ID or SUB_AUTH_ID, got {other}")
                    }
                },
                auth_id: cfg.cloudns.auth_id.clone(),
                password: cfg.cloudns.password.clone(),
            }),
            other => bail!("a DNS provider must be configured: ovh or cloudns, got {other}"),
        }
    }

    /// Name of the first blank field of the selected provider; the other provider's block is not looked at.
    fn blank_field(&self) -> Option<&'static str> {
        let fields: Vec<(&'static str, &String)> = match self {
            DnsConfig::Ovh {
                endpoint,
                app_key,
                app_secret,
                consumer_key,
            } => vec![
                ("ovhEndpoint", endpoint),
                ("ovhAppKey", app_key),
                ("ovhAppSecret", app_secret),
                ("ovhConsumerKey", consumer_key),
            ],
            DnsConfig::ClouDns {
                endpoint,
                auth_id,
                password,
                ..
            } => vec![
                ("clouDnsEndpoint", endpoint),
                ("clouDnsAuthId", auth_id),
                ("clouDnsPassword", password),
            ],
        };
        fields
            .into_iter()
            .find(|(_, value)| value.trim().is_empty())
            .map(|(name, _)| name)
    }
}

/// `[a-z0-9]([a-z0-9-]*[a-z0-9])?` labels, at least two of them.
fn is_dns_name(host: &str) -> bool {
    let is_label = |label: &str| {
        let edge = |b: Option<&u8>| b.is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
        edge(label.as_bytes().first())
            && edge(label.as_bytes().last())
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    host.contains('.') && host.split('.').all(is_label)
}

fn is_inside(host: &str, zone: &str) -> bool {
    host == zone || host.ends_with(&format!(".{zone}"))
}

rules! {
    /// Java `Settings.Builder.build`, in its order. The zone has to hold the landing host's own challenge
    /// record, so it sits at or above it.
    fn settings_hold(s: &Settings) -> Result<(), String> {
        base_host_set:         !s.base_host.trim().is_empty()      => "baseHost must not be blank".into(),
        base_host_is_dns_name: is_dns_name(&s.base_host)           => format!("baseHost must be a lowercase DNS name, got {}", s.base_host),
        landing_host_set:      !s.landing_host.trim().is_empty()   => "landingHost must not be blank".into(),
        landing_is_dns_name:   is_dns_name(&s.landing_host)        => format!("landingHost must be a lowercase DNS name, got {}", s.landing_host),
        zone_is_dns_name:      is_dns_name(&s.dns_zone)            => format!("dnsZone must be a lowercase DNS name, got {}", s.dns_zone),
        landing_inside_zone:   is_inside(&s.landing_host, &s.dns_zone) => format!("landingHost {} is not inside dnsZone {}", s.landing_host, s.dns_zone),
        base_inside_zone:      is_inside(&s.base_host, &s.dns_zone) => format!("baseHost {} is not inside dnsZone {}", s.base_host, s.dns_zone),
        base_under_landing:    s.base_host.ends_with(&format!(".{}", s.landing_host)) => format!("baseHost {} is not a region host under landingHost {}", s.base_host, s.landing_host),
        acme_directory_set:    !s.acme_directory.trim().is_empty() => "acmeDirectory must not be blank".into(),
        acme_contact_set:      !s.acme_contact.trim().is_empty()   => "acmeContact must not be blank".into(),
        dns_credentials_set:   s.dns.blank_field().is_none()       => format!("{} must not be blank", s.dns.blank_field().unwrap_or_default()),
    }
}

impl Settings {
    pub fn from_config(cfg: &config::Tls, urls: &BaseUrls, landing: bool) -> Result<Settings> {
        Settings {
            base_host: urls.region_host().to_string(),
            landing_host: urls.landing_host().to_string(),
            landing,
            dns_zone: cfg.dns_zone.clone(),
            acme_directory: cfg.acme_directory.clone(),
            acme_contact: cfg.acme_contact.clone(),
            dns: DnsConfig::from_config(cfg)?,
            dns_settle_delay: cfg.dns_settle_delay,
            dns_poll_interval: Duration::from_secs(5),
        }
        .validated()
    }

    /// Fills the default zone and checks everything; a node with unusable TLS settings must not boot.
    pub fn validated(mut self) -> Result<Settings> {
        if self.dns_zone.trim().is_empty() {
            self.dns_zone = self.landing_host.clone();
        }
        settings_hold(&self).map_err(|refusal| anyhow!(refusal))?;
        Ok(self)
    }

    /// Names this node's certificate covers: the wildcard under the landing host, which already covers this
    /// node's region host and every org host, and the bare landing host on the landing node. The region host
    /// is not listed: the CA rejects a name a wildcard in the same order makes redundant.
    pub fn node_names(&self) -> Vec<String> {
        let wildcard = format!("*.{}", self.landing_host);
        if self.landing {
            return vec![self.landing_host.clone(), wildcard];
        }
        vec![wildcard]
    }

    /// `wd` for `wd.sovrain.net` in zone `sovrain.net`; the zone apex itself has no such name.
    pub fn zone_relative(&self, fqdn: &str) -> Result<String> {
        if fqdn == self.dns_zone {
            bail!("record name {fqdn} is the zone apex itself");
        }
        fqdn.strip_suffix(&format!(".{}", self.dns_zone))
            .map(String::from)
            .ok_or_else(|| anyhow!("record name {fqdn} is not inside dnsZone {}", self.dns_zone))
    }
}

/// Where a custom domain's `_acme-challenge` CNAME points: `wd._acme-delegation.sovrain.net`. No region in
/// it, like the org host itself, and beside the org host, never under it (RFC 4592).
pub fn delegation_target(slug: &str, landing_host: &str) -> String {
    format!("{slug}.{DELEGATION_LABEL}.{landing_host}")
}

/// Targets a found CNAME may name: [`delegation_target`] first, then the regional form that domains
/// delegated before global slugs point to, so they keep renewing.
pub fn accepted_delegations(slug: &str, landing_host: &str, region_host: &str) -> [String; 2] {
    [
        delegation_target(slug, landing_host),
        format!("{slug}.{DELEGATION_LABEL}.{region_host}"),
    ]
}

// ---- state ------------------------------------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
pub struct IssueState {
    pub attempts: u32,
    pub next_attempt_at: Ts,
    pub last_error: String,
}

impl IssueState {
    /// 5 minutes doubling to 1 hour.
    pub fn failed(previous: Option<&IssueState>, now: Ts, error: String) -> IssueState {
        let attempts = previous.map_or(0, |state| state.attempts);
        let delay = FIRST_DELAY.saturating_mul(1 << attempts.min(10)).min(MAX_DELAY);
        IssueState {
            attempts: attempts + 1,
            next_attempt_at: now.plus(delay),
            last_error: error,
        }
    }
}

/// Deploy gate input: ready while the first issuance is still trying, unhealthy once it has failed.
#[derive(Clone, Debug, PartialEq)]
pub struct Readiness {
    pub certificate_loaded: bool,
    pub issuing: bool,
    pub last_error: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct HostStatus {
    pub host: String,
    pub not_after: Option<Ts>,
    pub last_error: Option<String>,
    pub next_attempt_at: Option<Ts>,
}

/// One served certificate: what rustls hands out, and what renewal looks at.
pub struct CertEntry {
    certified: Arc<CertifiedKey>,
    pub not_after: Ts,
    pub sans: Vec<String>,
}

impl CertEntry {
    pub fn from_pem(pkcs8: &[u8], chain_pem: &str) -> Result<CertEntry> {
        let chain = pem_certificates(chain_pem)?;
        let Some(leaf) = chain.first() else {
            bail!("PEM chain contains no certificate");
        };
        let (not_after, sans) =
            der::leaf_facts(leaf).map_err(|e| anyhow!("Cannot parse PEM certificate chain: {e}"))?;
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8.to_vec()));
        let signer = rustls::crypto::aws_lc_rs::sign::any_ecdsa_type(&key)
            .map_err(|e| anyhow!("stored private key is not PKCS#8 EC: {e}"))?;
        let chain = chain.into_iter().map(CertificateDer::from).collect();
        Ok(CertEntry {
            certified: Arc::new(CertifiedKey::new(chain, signer)),
            not_after,
            sans,
        })
    }

    pub fn chain_length(&self) -> usize {
        self.certified.cert.len()
    }

    pub fn is_renewal_due(&self, now: Ts) -> bool {
        self.not_after.is_before(now.plus(RENEW_BEFORE_EXPIRY))
    }
}

fn pem_certificates(pem: &str) -> Result<Vec<Vec<u8>>> {
    let mut certificates = Vec::new();
    let mut current: Option<String> = None;
    for line in pem.lines().map(str::trim) {
        if line == "-----BEGIN CERTIFICATE-----" {
            current = Some(String::new());
        } else if line == "-----END CERTIFICATE-----" {
            let body = current.take().unwrap_or_default();
            certificates.push(
                STANDARD
                    .decode(body)
                    .map_err(|e| anyhow!("Cannot parse PEM certificate chain: {e}"))?,
            );
        } else if let Some(body) = current.as_mut() {
            body.push_str(line);
        }
    }
    Ok(certificates)
}

enum Job {
    LoadIndex,
    LoadNode,
    Maintenance,
    IssueCustom(String),
    Retry(String, u64),
}

/// What [`Tls::new`] needs besides the settings.
pub struct Deps {
    pub node: Arc<Node>,
    pub keys: Arc<Keys>,
    pub http: reqwest::Client,
    pub dns: Arc<ZoneDns>,
    pub clock: Clock,
}

pub struct Tls {
    settings: Settings,
    node: Arc<Node>,
    keys: Arc<Keys>,
    http: reqwest::Client,
    dns: Arc<ZoneDns>,
    writer: Arc<DnsWriter>,
    clock: Clock,
    /// Swapped wholesale, never mutated: a handshake reads one consistent snapshot.
    entries: RwLock<Arc<HashMap<String, Arc<CertEntry>>>>,
    /// The hosts of the custom-domain index as last read; a handshake consults this, never the database.
    known: Mutex<HashSet<String>>,
    /// Names outside the index → when they may be looked up again. At most `MAX_UNKNOWN_NAMES`.
    unknown: Mutex<HashMap<String, Ts>>,
    /// Hosts whose lookup is running on the blocking pool.
    loading: Mutex<HashSet<String>>,
    /// Where a handshake outside any runtime context sends its lookup.
    runtime: Option<tokio::runtime::Handle>,
    issue_states: Mutex<HashMap<String, IssueState>>,
    /// Host → token of its one live retry chain. A delayed task that finds a different token (the host was
    /// forgotten, or a newer failure replaced the chain) stops, so chains never stack.
    retrying: Mutex<HashMap<String, u64>>,
    retry_tokens: AtomicU64,
    acme: tokio::sync::Mutex<Option<Arc<Acme>>>,
    jobs: OnceLock<mpsc::UnboundedSender<Job>>,
}

fn locked<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Production HTTP client of the ACME and provider calls.
pub fn http_client() -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .build()
        .context("building the TLS HTTP client")
}

impl Tls {
    /// The node's TLS as configured (Java `TlsConfig`); unusable settings fail the boot.
    pub fn from_config(cfg: &config::Tls, settings: Settings, tenancy: &tenancy::Tenancy) -> Result<Arc<Tls>> {
        let dns = match cfg.dns_server {
            Some(server) => ZoneDns::fixed(&settings.dns_zone, server, &[server]),
            None => ZoneDns::system(&settings.dns_zone)?,
        };
        let deps = Deps {
            node: tenancy.node().clone(),
            keys: tenancy.keys().clone(),
            http: http_client()?,
            dns: Arc::new(dns),
            clock: Arc::new(Ts::now),
        };
        Ok(Tls::new(settings, deps))
    }

    pub fn new(settings: Settings, deps: Deps) -> Arc<Tls> {
        Arc::new(Tls {
            writer: Arc::new(DnsWriter::new(
                deps.http.clone(),
                settings.dns.clone(),
                &settings.dns_zone,
            )),
            settings,
            node: deps.node,
            keys: deps.keys,
            http: deps.http,
            dns: deps.dns,
            clock: deps.clock,
            entries: RwLock::new(Arc::new(HashMap::new())),
            known: Mutex::new(HashSet::new()),
            unknown: Mutex::new(HashMap::new()),
            loading: Mutex::new(HashSet::new()),
            runtime: tokio::runtime::Handle::try_current().ok(),
            issue_states: Mutex::new(HashMap::new()),
            retrying: Mutex::new(HashMap::new()),
            retry_tokens: AtomicU64::new(0),
            acme: tokio::sync::Mutex::new(None),
            jobs: OnceLock::new(),
        })
    }

    // -- public surface --

    pub fn settings(&self) -> &Settings {
        &self.settings
    }

    /// The provider client, shared with the org host records (node.rs).
    pub fn dns_writer(&self) -> &Arc<DnsWriter> {
        &self.writer
    }

    pub fn dns(&self) -> &Arc<ZoneDns> {
        &self.dns
    }

    pub fn readiness(&self) -> Readiness {
        let loaded = self.entry(NODE).is_some();
        let state = self.issue_state(NODE).filter(|state| state.attempts > 0);
        Readiness {
            certificate_loaded: loaded,
            issuing: !loaded && state.is_none(),
            last_error: state.map(|state| state.last_error).unwrap_or_default(),
        }
    }

    /// Every host with its expiry, last error and next attempt.
    pub fn status(&self) -> BTreeMap<String, HostStatus> {
        let entries = self.snapshot();
        let mut out: BTreeMap<String, HostStatus> = entries
            .iter()
            .map(|(alias, entry)| {
                let status = HostStatus {
                    host: alias.clone(),
                    not_after: Some(entry.not_after),
                    last_error: None,
                    next_attempt_at: None,
                };
                (alias.clone(), status)
            })
            .collect();
        for (alias, state) in locked(&self.issue_states).iter() {
            let status = HostStatus {
                host: alias.clone(),
                not_after: entries.get(alias).map(|entry| entry.not_after),
                last_error: Some(state.last_error.clone()),
                next_attempt_at: Some(state.next_attempt_at),
            };
            out.insert(alias.clone(), status);
        }
        out
    }

    /// Stops serving the host and drops its issuance state; the stored certificate stays.
    pub fn forget(&self, host: &str) {
        self.swap_entries(|entries| {
            entries.remove(host);
        });
        locked(&self.known).remove(host);
        locked(&self.issue_states).remove(host);
        locked(&self.retrying).remove(host);
        tracing::info!("Forgot certificate for {host}");
    }

    /// Issues the host's certificate in the background, without waiting for a first handshake.
    pub fn request_issue(&self, host: &str) {
        self.schedule(Job::IssueCustom(host.to_string()));
    }

    /// The host's certificate expiry (none when nothing is stored) and its last issuance failure, if any.
    pub fn host_status(&self, host: &str) -> Result<HostStatus> {
        let certificate = match self.entry(host) {
            Some(entry) => Some(entry),
            None => self.node.read_blocking(|db| self.load_from(db, host))?,
        };
        let state = self.issue_state(host);
        Ok(HostStatus {
            host: host.to_string(),
            not_after: certificate.map(|entry| entry.not_after),
            last_error: state.as_ref().map(|state| state.last_error.clone()),
            next_attempt_at: state.map(|state| state.next_attempt_at),
        })
    }

    pub fn pending_retries(&self) -> BTreeSet<String> {
        locked(&self.retrying).keys().cloned().collect()
    }

    pub fn pending_retry_token(&self, host: &str) -> u64 {
        locked(&self.retrying).get(host).copied().unwrap_or(0)
    }

    /// The certificate served under an alias (`node` or a custom host), if loaded.
    pub fn entry(&self, alias: &str) -> Option<Arc<CertEntry>> {
        self.snapshot().get(alias).cloned()
    }

    fn snapshot(&self) -> Arc<HashMap<String, Arc<CertEntry>>> {
        self.entries
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    fn swap_entries(&self, change: impl FnOnce(&mut HashMap<String, Arc<CertEntry>>)) {
        let mut current = self.entries.write().unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut next = HashMap::clone(&current);
        change(&mut next);
        *current = Arc::new(next);
    }

    /// Serves `entry` under `alias` from the next handshake on.
    pub fn put(&self, alias: &str, entry: Arc<CertEntry>) {
        self.swap_entries(|entries| {
            entries.insert(alias.to_string(), entry);
        });
    }

    fn issue_state(&self, alias: &str) -> Option<IssueState> {
        locked(&self.issue_states).get(alias).cloned()
    }

    fn set_issue_state(&self, alias: &str, state: IssueState) {
        locked(&self.issue_states).insert(alias.to_string(), state);
    }

    // -- scheduling --

    /// Starts the one serial worker, loads or issues the node certificate, and arms the six-hourly
    /// maintenance (plus up to six hours of jitter, so nodes do not renew in step).
    pub fn start(self: &Arc<Self>) {
        let (sender, mut jobs) = mpsc::unbounded_channel();
        if self.jobs.set(sender).is_err() {
            return;
        }
        let worker = self.clone();
        tokio::spawn(async move {
            while let Some(job) = jobs.recv().await {
                worker.run(job).await;
            }
        });
        self.schedule(Job::LoadIndex);
        self.schedule(Job::LoadNode);
        let timer = self.clone();
        tokio::spawn(async move {
            let jitter = u64::from_le_bytes(crypto::random_bytes::<8>()) % MAINTENANCE_PERIOD.as_secs();
            tokio::time::sleep(MAINTENANCE_PERIOD + Duration::from_secs(jitter)).await;
            loop {
                timer.schedule(Job::Maintenance);
                tokio::time::sleep(MAINTENANCE_PERIOD).await;
            }
        });
    }

    async fn run(self: &Arc<Self>, job: Job) {
        match job {
            Job::LoadIndex => {
                self.indexed_hosts().await;
            }
            Job::LoadNode => self.load_node_certificate().await,
            Job::Maintenance => self.maintenance().await,
            Job::IssueCustom(host) => {
                if let Err(e) = self.issue_custom_and_retry(&host).await {
                    tracing::warn!("Certificate issuance for {host} did not run: {e:#}");
                }
            }
            Job::Retry(host, token) => {
                if let Err(e) = self.retry_if_current(&host, token).await {
                    tracing::warn!("Certificate retry for {host} did not run: {e:#}");
                }
            }
        }
    }

    /// Nothing is queued before [`Tls::start`]: a caller then runs the steps itself (tests do).
    fn schedule(&self, job: Job) {
        if let Some(jobs) = self.jobs.get() {
            let _ = jobs.send(job);
        }
    }

    fn retry_later(&self, job: Job, delay: Duration) {
        let Some(jobs) = self.jobs.get().cloned() else {
            return;
        };
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(delay.as_secs())).await;
            let _ = jobs.send(job);
        });
    }

    fn until(&self, at: Ts) -> Duration {
        let seconds = at.epoch_second() - (self.clock)().epoch_second();
        Duration::from_secs(seconds.max(0) as u64)
    }

    pub async fn load_node_certificate(self: &Arc<Self>) {
        let now = (self.clock)();
        if let Err(e) = self.load_or_issue_node(now).await {
            tracing::warn!("Loading the node certificate failed: {e:#}");
            let state = IssueState {
                attempts: 0,
                next_attempt_at: now.plus(Duration::from_secs(60)),
                last_error: format!("loading the node certificate failed: {e:#}"),
            };
            self.set_issue_state(NODE, state);
            self.retry_later(Job::LoadNode, Duration::from_secs(60));
        }
    }

    async fn load_or_issue_node(self: &Arc<Self>, now: Ts) -> Result<()> {
        let stored = self.load(NODE).await?;
        let wanted: HashSet<String> = self.settings.node_names().into_iter().collect();
        let names_current = stored
            .as_ref()
            .is_some_and(|entry| entry.sans.iter().cloned().collect::<HashSet<_>>() == wanted);
        // A certificate for other names still beats no certificate while the reissue for the new names runs.
        if let Some(entry) = &stored
            && (names_current || now.is_before(entry.not_after))
        {
            self.put(NODE, entry.clone());
            locked(&self.issue_states).remove(NODE);
            tracing::info!(
                "Loaded node certificate, valid until {}",
                entry.not_after.to_java_string()
            );
        }
        if let Some(entry) = stored.as_ref().filter(|_| !names_current) {
            tracing::info!(
                "Stored node certificate covers {:?} but this node serves {:?}; reissuing",
                entry.sans,
                self.settings.node_names()
            );
        }
        let renewal_due = stored.as_ref().is_none_or(|e| e.is_renewal_due(now));
        if renewal_due || !names_current {
            self.issue_node_certificate().await;
            // `issue` records a failure instead of failing, so without this a failed first issuance would
            // wait for the six-hourly maintenance while /ready stayed unhealthy.
            if let Some(state) = self.issue_state(NODE) {
                self.retry_later(Job::LoadNode, self.until(state.next_attempt_at));
            }
        }
        Ok(())
    }

    /// Each host fails on its own, so one unreadable row never stops the renewals of the others.
    pub async fn maintenance(self: &Arc<Self>) {
        self.load_node_certificate().await;
        for host in self.indexed_hosts().await {
            if locked(&self.retrying).contains_key(&host) {
                continue;
            }
            if let Err(e) = self.issue_custom_and_retry(&host).await {
                self.record_failure(&host, format!("maintenance of {host} failed: {e:#}"));
            }
        }
    }

    /// The hosts of the custom-domain index, which also become what handshakes know; none when it cannot be
    /// read (and what handshakes know stays as it was).
    async fn indexed_hosts(&self) -> Vec<String> {
        match self.node.read(custom_domain_index::hosts).await {
            Ok(hosts) => {
                *locked(&self.known) = hosts.iter().cloned().collect();
                hosts
            }
            Err(e) => {
                tracing::warn!("Listing custom hosts failed: {e:#}");
                Vec::new()
            }
        }
    }

    pub async fn issue_node_certificate(self: &Arc<Self>) {
        let names = self.settings.node_names();
        self.issue(NODE, &names, |identifier| format!("{CHALLENGE_LABEL}.{identifier}"))
            .await;
    }

    pub async fn issue_custom(self: &Arc<Self>, host: &str) -> Result<()> {
        let Some(slug) = self.slug_of(host).await? else {
            self.forget(host);
            return Ok(());
        };
        let challenge_name = format!("{CHALLENGE_LABEL}.{host}");
        let actual = self.dns.cname(&challenge_name).await?;
        let accepted = accepted_delegations(&slug, &self.settings.landing_host, &self.settings.base_host);
        if let Some(target) = actual.as_ref().filter(|target| accepted.contains(target)) {
            // The CA validates the customer's name, but the customer delegated it into our zone.
            let target = target.clone();
            self.issue(host, &[host.to_string()], move |_| target.clone()).await;
            return Ok(());
        }
        let found = match actual {
            Some(target) => format!(" (found {target})"),
            None => " (no CNAME present)".to_string(),
        };
        self.record_failure(
            host,
            format!(
                "delegation record not found: {challenge_name} must CNAME to {}{found}",
                accepted[0]
            ),
        );
        Ok(())
    }

    /// Serves a current stored certificate, or issues one; on failure schedules the next attempt at its backoff.
    pub async fn issue_custom_and_retry(self: &Arc<Self>, host: &str) -> Result<()> {
        if self.has_current_certificate(host).await? {
            return Ok(());
        }
        self.issue_custom(host).await?;
        self.schedule_retry_on_failure(host);
        Ok(())
    }

    /// Puts a stored certificate that is valid and not yet due for renewal into the SNI map.
    async fn has_current_certificate(self: &Arc<Self>, host: &str) -> Result<bool> {
        let current = match self.entry(host) {
            Some(entry) => Some(entry),
            None => self.load(host).await?,
        };
        let Some(entry) = current.filter(|entry| !entry.is_renewal_due((self.clock)())) else {
            return Ok(false);
        };
        self.put(host, entry);
        Ok(true)
    }

    /// The latest failure owns the host's chain, so its backoff is the one the admin sees and the one that runs.
    fn schedule_retry_on_failure(&self, host: &str) {
        let Some(state) = self.issue_state(host) else {
            return;
        };
        let token = self.retry_tokens.fetch_add(1, Ordering::SeqCst) + 1;
        locked(&self.retrying).insert(host.to_string(), token);
        self.retry_later(Job::Retry(host.to_string(), token), self.until(state.next_attempt_at));
    }

    /// Runs a delayed retry only if its chain is still the host's live one; false when it was superseded.
    pub async fn retry_if_current(self: &Arc<Self>, host: &str, token: u64) -> Result<bool> {
        {
            let mut retrying = locked(&self.retrying);
            if retrying.get(host) != Some(&token) {
                return Ok(false);
            }
            retrying.remove(host);
        }
        self.issue_custom_and_retry(host).await?;
        Ok(true)
    }

    async fn slug_of(&self, host: &str) -> Result<Option<String>> {
        let name = host.to_string();
        let found = self.node.read(move |db| custom_domain_index::find(db, &name)).await?;
        if found.is_some() {
            locked(&self.known).insert(host.to_string());
        }
        Ok(found.map(|domain| domain.slug))
    }

    // -- issuance --

    /// One order from start to stored certificate. A failure is recorded, never returned; the TXT records
    /// are deleted either way, by id, because other nodes keep their values at the same name.
    async fn issue(&self, alias: &str, names: &[String], txt_name_for: impl Fn(&str) -> String) {
        let mut record_ids = Vec::new();
        match self.try_issue(alias, names, &txt_name_for, &mut record_ids).await {
            Ok(entry) => {
                tracing::info!(
                    "Issued certificate for {names:?}, valid until {}",
                    entry.not_after.to_java_string()
                );
                self.put(alias, entry);
                locked(&self.issue_states).remove(alias);
            }
            Err(e) => self.record_failure(alias, format!("{e:#}")),
        }
        for id in record_ids {
            if let Err(e) = self.writer.delete_record(id).await {
                tracing::warn!("Leaving DNS record {id} behind: {e:#}");
            }
        }
    }

    async fn try_issue(
        &self,
        alias: &str,
        names: &[String],
        txt_name_for: &impl Fn(&str) -> String,
        record_ids: &mut Vec<i64>,
    ) -> Result<Arc<CertEntry>> {
        let client = self.acme_client().await?;
        let order = client.new_order(names).await?;
        let mut authorizations = Vec::new();
        for url in &order.authorizations {
            authorizations.push(client.authorization(url).await?);
        }
        let mut expected: Vec<(String, Vec<String>)> = Vec::new();
        for authorization in &authorizations {
            let txt_name = txt_name_for(&authorization.identifier);
            let value = client.dns_txt_value(&authorization.dns01.token);
            let host = self.settings.zone_relative(&txt_name)?;
            record_ids.push(self.writer.add_txt(&host, &value).await?);
            match expected.iter_mut().find(|(name, _)| *name == txt_name) {
                Some((_, values)) => values.push(value),
                None => expected.push((txt_name, vec![value])),
            }
        }
        for (txt_name, values) in &expected {
            self.await_propagation(txt_name, values).await?;
        }
        // The zone's nameservers are anycast, so one vantage point seeing a value says little about the
        // perspectives the CA validates from, and no amount of polling from here closes that gap.
        tokio::time::sleep(self.settings.dns_settle_delay).await;
        for authorization in &authorizations {
            client.respond(&authorization.dns01).await?;
        }
        for url in &order.authorizations {
            client.await_authorization(url).await?;
        }
        let key = EcKey::generate()?;
        let finalized = client.finalize_order(&order, &key.csr(names)?).await?;
        let pem = client.certificate_pem(&finalized).await?;
        let entry = Arc::new(CertEntry::from_pem(key.pkcs8(), &pem)?);
        let record = CertificateRecord {
            alias: alias.to_string(),
            wrapped_key: self.keys.mek().wrap(key.pkcs8()),
            chain_pem: pem,
            not_after: entry.not_after,
            sans: entry.sans.clone(),
            directory: self.settings.acme_directory.clone(),
            issued_at: (self.clock)(),
        };
        self.node.write(move |tx| store::put(tx, &record)).await?;
        Ok(entry)
    }

    /// Polls until every authoritative nameserver shows all the values.
    async fn await_propagation(&self, txt_name: &str, expected: &[String]) -> Result<()> {
        let interval = self.settings.dns_poll_interval;
        for _ in 0..DNS_POLL_TRIES {
            let seen = self.dns.txt(txt_name).await;
            if expected.iter().all(|value| seen.contains(value)) {
                return Ok(());
            }
            tokio::time::sleep(interval).await;
        }
        bail!(
            "TXT {txt_name} did not show values {expected:?} within {:?}",
            interval * DNS_POLL_TRIES
        )
    }

    fn record_failure(&self, alias: &str, error: String) {
        let now = (self.clock)();
        tracing::warn!("Certificate issuance for {alias} failed: {error}");
        let mut states = locked(&self.issue_states);
        let next = IssueState::failed(states.get(alias), now, error);
        states.insert(alias.to_string(), next);
    }

    /// An account URL is the JWS kid, and it is only valid at the directory that issued it, so a stored
    /// account from another directory (staging against production) is replaced, not reused.
    async fn acme_client(&self) -> Result<Arc<Acme>> {
        let mut slot = self.acme.lock().await;
        if let Some(existing) = slot.as_ref() {
            return Ok(existing.clone());
        }
        let directory = self.settings.acme_directory.clone();
        let keys = self.keys.clone();
        let stored = self
            .node
            .read(move |db| store::find_account(db, &keys))
            .await?
            .filter(|account| account.directory == directory);
        let client = match stored {
            Some(account) => Acme::new(
                self.http.clone(),
                &self.settings.acme_directory,
                account.key,
                Some(account.account_url),
            ),
            None => self.register_account().await?,
        };
        let client = Arc::new(client);
        *slot = Some(client.clone());
        Ok(client)
    }

    async fn register_account(&self) -> Result<Acme> {
        let fresh = Acme::new(
            self.http.clone(),
            &self.settings.acme_directory,
            EcKey::generate()?,
            None,
        );
        let account_url = fresh.register(&self.settings.acme_contact).await?;
        let wrapped = self.keys.mek().wrap(fresh.key.pkcs8());
        let (spki, directory, now) = (fresh.key.spki(), self.settings.acme_directory.clone(), (self.clock)());
        self.node
            .write(move |tx| {
                exec(
                    tx,
                    store::PUT_ACCOUNT,
                    params![wrapped, spki, account_url, directory, now.to_java_string()],
                )?;
                Ok(())
            })
            .await?;
        Ok(fresh)
    }

    // -- storage --

    /// Stored entry, or none when this node has never issued the alias or issued it against another ACME
    /// directory. A staging certificate is valid for months, so without the directory check a switch back
    /// to production would keep serving it until its own renewal fell due.
    fn load_from(&self, db: &Connection, alias: &str) -> Result<Option<Arc<CertEntry>>> {
        let Some(stored) = store::find(db, alias)? else {
            return Ok(None);
        };
        if stored.directory != self.settings.acme_directory {
            return Ok(None);
        }
        let pkcs8 = self.keys.mek().unwrap(&stored.wrapped_key)?;
        Ok(Some(Arc::new(CertEntry::from_pem(&pkcs8, &stored.chain_pem)?)))
    }

    async fn load(self: &Arc<Self>, alias: &str) -> Result<Option<Arc<CertEntry>>> {
        let (me, alias) = (self.clone(), alias.to_string());
        self.node.read(move |db| me.load_from(db, &alias)).await
    }

    // -- SNI path (runs inside the handshake) --

    /// The alias whose certificate answers `host`: the host itself when it has one, `node` for the landing
    /// host and one label under it. Reads memory only: a custom domain whose certificate is not loaded yet
    /// fails this handshake and is loaded (or issued) in the background.
    pub fn resolve(self: &Arc<Self>, host: &str) -> Option<String> {
        let snapshot = self.snapshot();
        if snapshot.contains_key(host) {
            return Some(host.to_string());
        }
        if self.is_under_node(host) {
            return snapshot.contains_key(NODE).then(|| NODE.to_string());
        }
        if self.is_lookup_due(host) {
            self.load_in_background(host);
        }
        None
    }

    /// The landing host, and one label under it: a region host or an org host.
    fn is_under_node(&self, host: &str) -> bool {
        host == self.settings.landing_host
            || host
                .strip_suffix(&format!(".{}", self.settings.landing_host))
                .is_some_and(|label| !label.contains('.'))
    }

    /// Lookups running on the blocking pool for handshakes that found nothing in memory.
    pub fn loads_in_flight(&self) -> usize {
        locked(&self.loading).len()
    }

    /// Whether a handshake for `host` should start a lookup. A host of the index: unless its last attempt is
    /// younger than a minute. Any other name: once a minute, and only while the map of such names has room,
    /// so strangers can neither make the node read its database at will nor grow the map.
    fn is_lookup_due(&self, host: &str) -> bool {
        let now = (self.clock)();
        let is_waiting = |until: &Ts| now.is_before(*until);
        if self
            .issue_state(host)
            .is_some_and(|state| is_waiting(&state.next_attempt_at))
        {
            return false;
        }
        if locked(&self.known).contains(host) {
            return true;
        }
        let mut unknown = locked(&self.unknown);
        if unknown.get(host).is_some_and(is_waiting) {
            return false;
        }
        if unknown.len() >= MAX_UNKNOWN_NAMES {
            unknown.retain(|_, until| is_waiting(until));
        }
        if unknown.len() >= MAX_UNKNOWN_NAMES {
            return false;
        }
        unknown.insert(host.to_string(), now.plus(NEGATIVE_CACHE));
        true
    }

    /// Concurrent handshakes for one host share a single load: the first starts it on the blocking pool, the
    /// others find it running. All of them fail; the certificate serves from the handshake after the load.
    fn load_in_background(self: &Arc<Self>, host: &str) {
        let runtime = tokio::runtime::Handle::try_current()
            .ok()
            .or_else(|| self.runtime.clone());
        let Some(runtime) = runtime else {
            tracing::warn!("No runtime to load the certificate of {host} on");
            return;
        };
        if !locked(&self.loading).insert(host.to_string()) {
            return;
        }
        let (me, host) = (self.clone(), host.to_string());
        runtime.spawn_blocking(move || {
            match me.lazy_load(&host) {
                Ok(Some(entry)) => me.put(&host, entry),
                Ok(None) => {}
                Err(e) => me.note_failed_lookup(&host, &e),
            }
            locked(&me.loading).remove(&host);
        });
    }

    /// A host of the index waits a minute after a lookup that failed, as a stranger's name does anyway.
    fn note_failed_lookup(&self, host: &str, error: &anyhow::Error) {
        tracing::warn!("Looking up the certificate of {host} failed: {error:#}");
        if !locked(&self.known).contains(host) {
            return;
        }
        let state = IssueState {
            attempts: self.issue_state(host).map_or(0, |state| state.attempts),
            next_attempt_at: (self.clock)().plus(NEGATIVE_CACHE),
            last_error: format!("looking up {host} failed: {error:#}"),
        };
        self.set_issue_state(host, state);
    }

    /// A custom domain's stored, unexpired certificate; otherwise issuance is queued and the host is not
    /// looked at again for a minute. Runs on the blocking pool, never inside a handshake.
    fn lazy_load(&self, host: &str) -> Result<Option<Arc<CertEntry>>> {
        let indexed = self.node.read_blocking(|db| custom_domain_index::find(db, host))?;
        if indexed.is_none() {
            locked(&self.known).remove(host);
            return Ok(None);
        }
        locked(&self.known).insert(host.to_string());
        let now = (self.clock)();
        let state = self.issue_state(host);
        if state.as_ref().is_some_and(|state| now.is_before(state.next_attempt_at)) {
            return Ok(None);
        }
        let waiting = |last_error: String| IssueState {
            attempts: state.as_ref().map_or(0, |state| state.attempts),
            next_attempt_at: now.plus(NEGATIVE_CACHE),
            last_error,
        };
        match self.node.read_blocking(|db| self.load_from(db, host)) {
            Ok(Some(stored)) if now.is_before(stored.not_after) => return Ok(Some(stored)),
            Ok(stored) => {
                let reason = match stored {
                    None => "no certificate yet; issuance scheduled",
                    Some(_) => "stored certificate expired; reissue scheduled",
                };
                self.set_issue_state(host, waiting(reason.to_string()));
                self.request_issue(host);
            }
            Err(e) => self.set_issue_state(host, waiting(format!("loading certificate for {host} failed: {e:#}"))),
        }
        Ok(None)
    }
}

/// Java `AcmeCustomDomainTls`: what the custom-domain page asks of this node.
impl DomainTls for Tls {
    fn request_issue(&self, host: &str) {
        Tls::request_issue(self, host);
    }

    /// Drops the host's backoff and tries again now.
    fn retry_now(&self, host: &str) {
        locked(&self.issue_states).remove(host);
        Tls::request_issue(self, host);
    }

    fn certificate(&self, host: &str) -> CertificateStatus {
        let status = match self.host_status(host) {
            Ok(status) => status,
            Err(e) => {
                return CertificateStatus::Missing(format!("stored certificate of {host} is unreadable: {e:#}"));
            }
        };
        let error = status.last_error.unwrap_or_default();
        let now = (self.clock)();
        if let Some(not_after) = status.not_after.filter(|not_after| now.is_before(*not_after)) {
            return CertificateStatus::Valid {
                not_after,
                renewal_start: not_after.minus(RENEW_BEFORE_EXPIRY),
                renewal_error: error,
            };
        }
        match (error.is_empty(), status.next_attempt_at) {
            (true, _) => CertificateStatus::Issuing,
            (false, Some(at)) => CertificateStatus::Missing(format!("{error} (next attempt {})", at.to_java_string())),
            (false, None) => CertificateStatus::Missing(error),
        }
    }

    /// Stops serving the host and deletes its stored certificate.
    fn delete(&self, host: &str) {
        self.forget(host);
        let deleted = self
            .node
            .write_blocking(|tx| exec(tx, "DELETE FROM node_certificate WHERE alias = ?1", [host]));
        if let Err(e) = deleted {
            tracing::warn!("Stored certificate of {host} was not deleted: {e:#}");
        }
    }
}

/// What `domain::custom_domains` needs from this node: its TLS core, or the refusing stand-in where the
/// profile has none (local development), and live DNS answers through the system resolver.
pub fn domain_services(tls: Option<&Arc<Tls>>) -> Result<(Arc<dyn DomainTls>, Arc<dyn DomainDns>)> {
    Ok(match tls {
        Some(tls) => (tls.clone(), tls.dns.clone()),
        None => (Arc::new(DisabledTls), Arc::new(ZoneDns::system("")?)),
    })
}

struct Sni(Arc<Tls>);

impl fmt::Debug for Sni {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Sni")
    }
}

impl ResolvesServerCert for Sni {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let host = hello.server_name()?.to_lowercase();
        let alias = self.0.resolve(&host)?;
        Some(self.0.entry(&alias)?.certified.clone())
    }
}

// ---- certificate store (node database) ----------------------------------------------------------------------------

struct CertificateRecord {
    alias: String,
    wrapped_key: Vec<u8>,
    chain_pem: String,
    not_after: Ts,
    sans: Vec<String>,
    directory: String,
    issued_at: Ts,
}

pub struct StoredAccount {
    pub key: EcKey,
    pub account_url: String,
    pub directory: String,
}

/// This node's certificates and ACME account, private keys PKCS#8 wrapped under the MEK; rows are
/// interchangeable with Java's `CertificateStore`.
pub mod store {
    use super::*;

    pub struct StoredCertificate {
        pub wrapped_key: Vec<u8>,
        pub chain_pem: String,
        pub directory: String,
    }

    const PUT: &str =
        "INSERT INTO node_certificate (alias, wrapped_key, chain_pem, not_after, sans, directory, issued_at)
        VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
        ON CONFLICT(alias) DO UPDATE SET wrapped_key = excluded.wrapped_key,
            chain_pem = excluded.chain_pem, not_after = excluded.not_after,
            sans = excluded.sans, directory = excluded.directory, issued_at = excluded.issued_at";
    /// One node holds one account, for one ACME directory: whatever is stored is replaced.
    pub(super) const PUT_ACCOUNT: &str =
        "INSERT INTO node_acme_account (id, wrapped_key, public_key, account_url, directory, created_at)
        VALUES (1, ?1, ?2, ?3, ?4, ?5)
        ON CONFLICT(id) DO UPDATE SET wrapped_key = excluded.wrapped_key,
            public_key = excluded.public_key, account_url = excluded.account_url,
            directory = excluded.directory, created_at = excluded.created_at";

    pub fn find(db: &Connection, alias: &str) -> Result<Option<StoredCertificate>> {
        let row = tenancy::one::<(Vec<u8>, String, String)>(
            db,
            "SELECT wrapped_key, chain_pem, directory FROM node_certificate WHERE alias = ?1",
            [alias],
        )?;
        Ok(row.map(|(wrapped_key, chain_pem, directory)| StoredCertificate {
            wrapped_key,
            chain_pem,
            directory,
        }))
    }

    pub(super) fn put(db: &Connection, record: &CertificateRecord) -> Result<()> {
        exec(
            db,
            PUT,
            params![
                record.alias,
                record.wrapped_key,
                record.chain_pem,
                record.not_after.to_java_string(),
                record.sans.join(","),
                record.directory,
                record.issued_at.to_java_string()
            ],
        )?;
        Ok(())
    }

    pub fn find_account(db: &Connection, keys: &Keys) -> Result<Option<StoredAccount>> {
        let Some((wrapped, public_key, account_url, directory)) = tenancy::one::<(Vec<u8>, Vec<u8>, String, String)>(
            db,
            "SELECT wrapped_key, public_key, account_url, directory FROM node_acme_account WHERE id = 1",
            [],
        )?
        else {
            return Ok(None);
        };
        let key = EcKey::from_pkcs8(&keys.mek().unwrap(&wrapped)?)?;
        if key.spki() != public_key {
            bail!("stored ACME account public key is unreadable or does not belong to the stored private key");
        }
        Ok(Some(StoredAccount {
            key,
            account_url,
            directory,
        }))
    }
}

// ---- listener ---------------------------------------------------------------------------------------------------

/// TLS 1.2 and 1.3, ALPN h2 and http/1.1, no client certificates, the certificate picked by SNI.
pub fn server_config(tls: &Arc<Tls>) -> Result<Arc<rustls::ServerConfig>> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS12, &rustls::version::TLS13])
        .context("Cannot initialise TLS context")?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(Sni(tls.clone())));
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

/// Marks a request that arrived over the in-process TLS listener; redirects then stay on https.
#[derive(Clone)]
pub struct OverTls;

/// Serves `router` over TLS until `shutdown` resolves; every request is marked [`OverTls`] and every answer
/// carries HSTS.
pub async fn serve(
    tls: Arc<Tls>,
    router: axum::Router,
    listener: std::net::TcpListener,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<()> {
    let secured = router
        .layer(axum::Extension(OverTls))
        .layer(axum::middleware::map_response(
            |mut response: axum::response::Response| async move {
                response.headers_mut().insert(
                    axum::http::header::STRICT_TRANSPORT_SECURITY,
                    axum::http::HeaderValue::from_static(HSTS),
                );
                response
            },
        ));
    let handle = axum_server::Handle::new();
    let stopping = handle.clone();
    tokio::spawn(async move {
        shutdown.await;
        stopping.graceful_shutdown(Some(Duration::from_secs(30)));
    });
    listener
        .set_nonblocking(true)
        .context("TLS listener cannot be made non-blocking")?;
    let config = axum_server::tls_rustls::RustlsConfig::from_config(server_config(&tls)?);
    let mut server = axum_server::from_tcp_rustls(listener, config)
        .context("TLS listener cannot be adopted")?
        .map(crate::web::connections::Prompt);
    crate::web::connections::bound(server.http_builder());
    server
        .handle(handle)
        .serve(secured.into_make_service_with_connect_info::<std::net::SocketAddr>())
        .await
        .context("TLS server failed")
}

// ---- EC P-256 keys, JWS, CSR ------------------------------------------------------------------------------------

fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// An EC P-256 key pair kept as PKCS#8, the form the node database stores.
pub struct EcKey {
    pkcs8: Vec<u8>,
    pair: EcdsaKeyPair,
}

impl EcKey {
    pub fn generate() -> Result<EcKey> {
        let document = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new())
            .map_err(|_| anyhow!("EC P-256 key generation failed"))?;
        EcKey::from_pkcs8(document.as_ref())
    }

    pub fn from_pkcs8(pkcs8: &[u8]) -> Result<EcKey> {
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8)
            .map_err(|e| anyhow!("stored private key is not PKCS#8 EC: {e}"))?;
        Ok(EcKey {
            pkcs8: pkcs8.to_vec(),
            pair,
        })
    }

    pub fn pkcs8(&self) -> &[u8] {
        &self.pkcs8
    }

    /// X.509 SubjectPublicKeyInfo, what Java's `PublicKey.getEncoded()` gives.
    pub fn spki(&self) -> Vec<u8> {
        [der::P256_SPKI_PREFIX, self.pair.public_key().as_ref()].concat()
    }

    /// The JWK with only the required members in lexicographic order, which is also its RFC 7638 form.
    pub fn jwk(&self) -> String {
        let point = self.pair.public_key().as_ref();
        format!(
            r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#,
            b64(&point[1..33]),
            b64(&point[33..65])
        )
    }

    pub fn thumbprint(&self) -> String {
        b64(&crypto::sha256(self.jwk().as_bytes()))
    }

    /// ES256 flattened JWS as ACME wants it (RFC 8555 §6.2); an empty payload stays empty (POST-as-GET).
    pub fn sign_jws(&self, protected: &Value, payload: &str) -> Result<String> {
        let protected64 = b64(protected.to_string().as_bytes());
        let payload64 = b64(payload.as_bytes());
        let signature = self
            .pair
            .sign(&SystemRandom::new(), format!("{protected64}.{payload64}").as_bytes())
            .map_err(|_| anyhow!("JWS signing failed for url {}", protected["url"]))?;
        Ok(json!({"protected": protected64, "payload": payload64, "signature": b64(signature.as_ref())}).to_string())
    }

    /// PKCS#10 request: CN subject (the first name), this key, one subjectAltName extension, ECDSA signature.
    pub fn csr(&self, dns_names: &[String]) -> Result<Vec<u8>> {
        use der::*;
        let Some(first) = dns_names.first() else {
            bail!("a certificate request needs at least one name");
        };
        let subject = tlv(
            SEQUENCE,
            &[&tlv(
                SET,
                &[&tlv(
                    SEQUENCE,
                    &[OID_COMMON_NAME, &tlv(UTF8_STRING, &[first.as_bytes()])],
                )],
            )],
        );
        let general_names: Vec<u8> = dns_names
            .iter()
            .flat_map(|name| tlv(GENERAL_NAME_DNS, &[name.as_bytes()]))
            .collect();
        let san = tlv(
            SEQUENCE,
            &[
                OID_SUBJECT_ALT_NAME,
                &tlv(OCTET_STRING, &[&tlv(SEQUENCE, &[&general_names])]),
            ],
        );
        let extension_request = tlv(
            SEQUENCE,
            &[OID_EXTENSION_REQUEST, &tlv(SET, &[&tlv(SEQUENCE, &[&san])])],
        );
        let info = tlv(
            SEQUENCE,
            &[
                &tlv(INTEGER, &[&[0]]),
                &subject,
                &self.spki(),
                &tlv(CONTEXT_0, &[&extension_request]),
            ],
        );
        // DER Ecdsa-Sig-Value is what PKCS#10 carries, unlike the raw R||S of a JWS.
        let failed = || anyhow!("CSR signing failed for {dns_names:?}");
        let signature = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &self.pkcs8)
            .map_err(|_| failed())?
            .sign(&SystemRandom::new(), &info)
            .map_err(|_| failed())?;
        Ok(tlv(
            SEQUENCE,
            &[
                &info,
                &tlv(SEQUENCE, &[OID_ECDSA_WITH_SHA256]),
                &tlv(BIT_STRING, &[&[0], signature.as_ref()]),
            ],
        ))
    }
}

/// Just enough DER: a writer for the PKCS#10 request and a reader for a certificate's expiry and DNS names.
pub mod der {
    use super::*;

    pub const SEQUENCE: u8 = 0x30;
    pub const SET: u8 = 0x31;
    pub const INTEGER: u8 = 0x02;
    pub const BIT_STRING: u8 = 0x03;
    pub const OCTET_STRING: u8 = 0x04;
    pub const UTF8_STRING: u8 = 0x0C;
    pub const UTC_TIME: u8 = 0x17;
    pub const GENERALIZED_TIME: u8 = 0x18;
    pub const CONTEXT_0: u8 = 0xA0;
    pub const CONTEXT_3: u8 = 0xA3;
    pub const GENERAL_NAME_DNS: u8 = 0x82;
    /// 2.5.4.3
    pub const OID_COMMON_NAME: &[u8] = &[0x06, 0x03, 0x55, 0x04, 0x03];
    /// 1.2.840.113549.1.9.14
    pub const OID_EXTENSION_REQUEST: &[u8] = &[0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x0E];
    /// 2.5.29.17
    pub const OID_SUBJECT_ALT_NAME: &[u8] = &[0x06, 0x03, 0x55, 0x1D, 0x11];
    /// 1.2.840.10045.4.3.2
    pub const OID_ECDSA_WITH_SHA256: &[u8] = &[0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02];
    /// SubjectPublicKeyInfo of an uncompressed P-256 point, up to and excluding the 65 point bytes.
    pub const P256_SPKI_PREFIX: &[u8] = &[
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x08, 0x2A, 0x86, 0x48,
        0xCE, 0x3D, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
    ];

    pub fn tlv(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
        let length: usize = parts.iter().map(|part| part.len()).sum();
        let mut out = vec![tag];
        if length < 0x80 {
            out.push(length as u8);
        } else {
            let bytes = length.to_be_bytes();
            let significant = &bytes[bytes.iter().take_while(|b| **b == 0).count()..];
            out.push(0x80 | significant.len() as u8);
            out.extend_from_slice(significant);
        }
        parts.iter().for_each(|part| out.extend_from_slice(part));
        out
    }

    pub struct Tlv<'a> {
        pub tag: u8,
        pub content: &'a [u8],
        /// Header and content together.
        pub raw: &'a [u8],
    }

    /// Splits a concatenation of TLVs (the content of a SEQUENCE or SET, or a whole document).
    pub fn items(mut input: &[u8]) -> Result<Vec<Tlv<'_>>> {
        let mut out = Vec::new();
        while !input.is_empty() {
            let (header, length) = match input {
                [_, short, ..] if *short < 0x80 => (2, *short as usize),
                [_, long, rest @ ..] => {
                    let count = (*long & 0x7F) as usize;
                    if count == 0 || count > 4 || rest.len() < count {
                        bail!("DER length of {count} bytes is not supported");
                    }
                    let length = rest[..count].iter().fold(0usize, |sum, b| (sum << 8) | *b as usize);
                    (2 + count, length)
                }
                _ => bail!("DER value is cut short"),
            };
            if input.len() < header + length {
                bail!(
                    "DER value announces {length} bytes but {} are left",
                    input.len() - header
                );
            }
            out.push(Tlv {
                tag: input[0],
                content: &input[header..header + length],
                raw: &input[..header + length],
            });
            input = &input[header + length..];
        }
        Ok(out)
    }

    fn only<'a>(input: &'a [u8], what: &str) -> Result<Vec<Tlv<'a>>> {
        let outer = items(input)?;
        let first = outer.first().ok_or_else(|| anyhow!("{what} is empty"))?;
        items(first.content)
    }

    /// `notAfter` and the dNSName entries of the subjectAltName of an X.509 certificate.
    pub fn leaf_facts(certificate: &[u8]) -> Result<(Ts, Vec<String>)> {
        let parts = only(certificate, "certificate")?;
        let tbs = parts
            .first()
            .ok_or_else(|| anyhow!("certificate has no TBSCertificate"))?;
        let fields = items(tbs.content)?;
        // version [0] is optional; then serial, signature, issuer, validity.
        let offset = usize::from(fields.first().is_some_and(|f| f.tag == CONTEXT_0));
        let validity = fields
            .get(offset + 3)
            .ok_or_else(|| anyhow!("certificate has no validity"))?;
        let not_after = items(validity.content)?
            .get(1)
            .map(time)
            .ok_or_else(|| anyhow!("certificate has no notAfter"))??;
        let mut sans = Vec::new();
        for extensions in fields.iter().filter(|field| field.tag == CONTEXT_3) {
            for extension in only(extensions.content, "extensions")? {
                let members = items(extension.content)?;
                let is_san = members.first().is_some_and(|oid| oid.raw == OID_SUBJECT_ALT_NAME);
                let Some(value) = members.last().filter(|_| is_san) else {
                    continue;
                };
                for name in only(value.content, "subjectAltName")? {
                    if name.tag == GENERAL_NAME_DNS {
                        sans.push(String::from_utf8_lossy(name.content).into_owned());
                    }
                }
            }
        }
        Ok((not_after, sans))
    }

    fn time(value: &Tlv<'_>) -> Result<Ts> {
        let text = std::str::from_utf8(value.content).map_err(|_| anyhow!("certificate time is not text"))?;
        let full = match (value.tag, text.len()) {
            (UTC_TIME, 13) if &text[..2] < "50" => format!("20{text}"),
            (UTC_TIME, 13) => format!("19{text}"),
            (GENERALIZED_TIME, 15) => text.to_string(),
            _ => bail!("certificate time '{text}' has an unsupported form"),
        };
        if !full.is_char_boundary(14) || !full.ends_with('Z') {
            bail!("certificate time '{text}' has an unsupported form");
        }
        Ts::parse(&format!(
            "{}-{}-{}T{}:{}:{}Z",
            &full[..4],
            &full[4..6],
            &full[6..8],
            &full[8..10],
            &full[10..12],
            &full[12..14]
        ))
    }
}

// ---- ACME client (RFC 8555) -------------------------------------------------------------------------------------

const ACME_POLL_INTERVAL: Duration = Duration::from_secs(2);
const ACME_MAX_POLLS: u32 = 60;
/// RFC 8555 §6.1: every request carries one, and a CA refuses a request without (Java sent the JDK client's).
const ACME_USER_AGENT: &str = concat!("sovrain-idp/", env!("CARGO_PKG_VERSION"));

#[derive(Clone, Debug)]
pub struct Order {
    pub url: String,
    pub status: String,
    pub authorizations: Vec<String>,
    pub finalize_url: Option<String>,
    pub certificate: Option<String>,
}

#[derive(Clone, Debug)]
pub struct Challenge {
    pub url: String,
    pub token: String,
    pub status: String,
}

#[derive(Clone, Debug)]
pub struct Authorization {
    pub url: String,
    pub identifier: String,
    pub wildcard: bool,
    pub status: String,
    pub dns01: Challenge,
    pub error: Option<String>,
}

struct Reply {
    status: u16,
    location: Option<String>,
    retry_after: Duration,
    body: String,
}

fn text(value: &Value, key: &str) -> String {
    value[key].as_str().unwrap_or_default().to_string()
}

/// Account, order, dns-01 authorizations, finalize, certificate download.
pub struct Acme {
    http: reqwest::Client,
    directory_url: String,
    key: EcKey,
    account_url: Mutex<Option<String>>,
    directory: tokio::sync::OnceCell<Value>,
    nonce: Mutex<Option<String>>,
}

impl Acme {
    pub fn new(http: reqwest::Client, directory_url: &str, key: EcKey, account_url: Option<String>) -> Acme {
        Acme {
            http,
            directory_url: directory_url.to_string(),
            key,
            account_url: Mutex::new(account_url),
            directory: tokio::sync::OnceCell::new(),
            nonce: Mutex::new(None),
        }
    }

    pub fn account_url(&self) -> Option<String> {
        locked(&self.account_url).clone()
    }

    pub async fn register(&self, contact: &str) -> Result<String> {
        let payload = json!({"termsOfServiceAgreed": true, "contact": [contact]});
        let reply = self
            .post(&self.endpoint("newAccount").await?, &payload.to_string())
            .await?;
        let url = reply
            .location
            .ok_or_else(|| anyhow!("newAccount response has no Location header"))?;
        *locked(&self.account_url) = Some(url.clone());
        Ok(url)
    }

    pub async fn new_order(&self, identifiers: &[String]) -> Result<Order> {
        let ids: Vec<Value> = identifiers
            .iter()
            .map(|value| json!({"type": "dns", "value": value}))
            .collect();
        let reply = self
            .post(
                &self.endpoint("newOrder").await?,
                &json!({"identifiers": ids}).to_string(),
            )
            .await?;
        let url = reply
            .location
            .ok_or_else(|| anyhow!("newOrder response has no Location header"))?;
        order(&url, &reply.body)
    }

    pub async fn authorization(&self, url: &str) -> Result<Authorization> {
        authorization(url, &self.post(url, "").await?.body)
    }

    /// The TXT value of a dns-01 challenge: SHA-256 of `token.thumbprint`.
    pub fn dns_txt_value(&self, token: &str) -> String {
        let key_authorization = format!("{token}.{}", self.key.thumbprint());
        b64(&crypto::sha256(key_authorization.as_bytes()))
    }

    pub async fn respond(&self, challenge: &Challenge) -> Result<()> {
        self.post(&challenge.url, "{}").await.map(|_| ())
    }

    pub async fn await_authorization(&self, url: &str) -> Result<Authorization> {
        for _ in 0..ACME_MAX_POLLS {
            let reply = self.post(url, "").await?;
            let authz = authorization(url, &reply.body)?;
            match authz.status.as_str() {
                "valid" => return Ok(authz),
                "invalid" | "expired" | "revoked" | "deactivated" => bail!(
                    "ACME authorization for [{}] {}: {}",
                    authz.identifier,
                    authz.status,
                    authz.error.as_deref().unwrap_or("null")
                ),
                _ => tokio::time::sleep(reply.retry_after).await,
            }
        }
        bail!("ACME authorization {url} still pending after {ACME_MAX_POLLS} polls")
    }

    pub async fn finalize_order(&self, pending: &Order, csr_der: &[u8]) -> Result<Order> {
        let finalize_url = pending
            .finalize_url
            .as_ref()
            .ok_or_else(|| anyhow!("ACME order {} has no finalize URL", pending.url))?;
        self.post(finalize_url, &json!({"csr": b64(csr_der)}).to_string())
            .await?;
        for _ in 0..ACME_MAX_POLLS {
            let reply = self.post(&pending.url, "").await?;
            let current = order(&pending.url, &reply.body)?;
            match current.status.as_str() {
                "valid" => return Ok(current),
                "invalid" => bail!("ACME order {} invalid: {}", pending.url, reply.body),
                _ => tokio::time::sleep(reply.retry_after).await,
            }
        }
        bail!("ACME order {} not valid after {ACME_MAX_POLLS} polls", pending.url)
    }

    pub async fn certificate_pem(&self, finalized: &Order) -> Result<String> {
        let url = finalized
            .certificate
            .as_ref()
            .ok_or_else(|| anyhow!("ACME order {} has no certificate URL yet", finalized.url))?;
        Ok(self.post(url, "").await?.body)
    }

    // -- protocol plumbing --

    /// A stale nonce is retried once with a fresh one; any other non-2xx answer is the failure.
    async fn post(&self, url: &str, payload: &str) -> Result<Reply> {
        let mut reply = self.post_once(url, payload).await?;
        if reply.status == 400 && reply.body.contains("urn:ietf:params:acme:error:badNonce") {
            reply = self.post_once(url, payload).await?;
        }
        if reply.status / 100 == 2 {
            return Ok(reply);
        }
        match serde_json::from_str::<Value>(&reply.body) {
            Ok(Value::Object(problem)) => bail!(
                "ACME POST {url} returned {}: {} - {}",
                reply.status,
                problem.get("type").and_then(Value::as_str).unwrap_or("null"),
                problem.get("detail").and_then(Value::as_str).unwrap_or("null")
            ),
            _ => bail!("ACME POST {url} returned {}: {}", reply.status, reply.body),
        }
    }

    async fn post_once(&self, url: &str, payload: &str) -> Result<Reply> {
        let nonce = self.fresh_nonce().await?;
        // jwk until the account exists, kid afterwards.
        let protected = match self.account_url() {
            None => {
                let jwk: Value = serde_json::from_str(&self.key.jwk())?;
                json!({"alg": "ES256", "jwk": jwk, "nonce": nonce, "url": url})
            }
            Some(kid) => json!({"alg": "ES256", "kid": kid, "nonce": nonce, "url": url}),
        };
        let response = self
            .http
            .post(url)
            .timeout(Duration::from_secs(30))
            .header("Content-Type", "application/jose+json")
            .header("User-Agent", ACME_USER_AGENT)
            .header("Accept", "application/pem-certificate-chain, application/json")
            .body(self.key.sign_jws(&protected, payload)?)
            .send()
            .await
            .with_context(|| format!("ACME POST {url} failed"))?;
        let header = |name: &str| {
            response
                .headers()
                .get(name)
                .and_then(|value| value.to_str().ok())
                .map(String::from)
        };
        if let Some(next) = header("Replay-Nonce") {
            *locked(&self.nonce) = Some(next);
        }
        let retry_after = header("Retry-After")
            .and_then(|value| value.trim().parse().ok())
            .map_or(ACME_POLL_INTERVAL, Duration::from_secs);
        Ok(Reply {
            status: response.status().as_u16(),
            location: header("Location"),
            retry_after,
            body: response
                .text()
                .await
                .with_context(|| format!("ACME POST {url} failed"))?,
        })
    }

    async fn fresh_nonce(&self) -> Result<String> {
        if let Some(cached) = locked(&self.nonce).take() {
            return Ok(cached);
        }
        let response = self
            .http
            .head(self.endpoint("newNonce").await?)
            .header("User-Agent", ACME_USER_AGENT)
            .timeout(Duration::from_secs(15))
            .send()
            .await
            .context("ACME newNonce failed")?;
        response
            .headers()
            .get("Replay-Nonce")
            .and_then(|value| value.to_str().ok())
            .map(String::from)
            .ok_or_else(|| anyhow!("newNonce response has no Replay-Nonce header"))
    }

    async fn endpoint(&self, key: &str) -> Result<String> {
        let directory = self
            .directory
            .get_or_try_init(|| async {
                let unreachable = || format!("ACME directory {} unreachable", self.directory_url);
                let response = self
                    .http
                    .get(&self.directory_url)
                    .header("User-Agent", ACME_USER_AGENT)
                    .timeout(Duration::from_secs(15))
                    .send()
                    .await
                    .with_context(unreachable)?;
                response.json::<Value>().await.with_context(unreachable)
            })
            .await?;
        directory[key]
            .as_str()
            .map(String::from)
            .ok_or_else(|| anyhow!("ACME directory {} lacks {key}", self.directory_url))
    }
}

fn order(url: &str, body: &str) -> Result<Order> {
    let body: Value = serde_json::from_str(body).with_context(|| format!("ACME order {url} is not JSON"))?;
    let authorizations = body["authorizations"]
        .as_array()
        .map(|urls| urls.iter().filter_map(Value::as_str).map(String::from).collect())
        .unwrap_or_default();
    Ok(Order {
        url: url.to_string(),
        status: text(&body, "status"),
        authorizations,
        finalize_url: body["finalize"].as_str().map(String::from),
        certificate: body["certificate"].as_str().map(String::from),
    })
}

fn authorization(url: &str, body: &str) -> Result<Authorization> {
    let body: Value = serde_json::from_str(body).with_context(|| format!("ACME authorization {url} is not JSON"))?;
    let challenges = body["challenges"].as_array().cloned().unwrap_or_default();
    let dns01 = challenges
        .iter()
        .rfind(|challenge| challenge["type"] == "dns-01")
        .ok_or_else(|| anyhow!("ACME authorization {url} offers no dns-01 challenge"))?;
    let error = dns01["error"].as_object().map(|_| {
        format!(
            "{} - {}",
            text(&dns01["error"], "type"),
            text(&dns01["error"], "detail")
        )
    });
    Ok(Authorization {
        url: url.to_string(),
        identifier: text(&body["identifier"], "value"),
        wildcard: body["wildcard"] == true,
        status: text(&body, "status"),
        dns01: Challenge {
            url: text(dns01, "url"),
            token: text(dns01, "token"),
            status: text(dns01, "status"),
        },
        error,
    })
}

// ---- DNS lookups ------------------------------------------------------------------------------------------------

const TYPE_NS: u16 = 2;
const TYPE_CNAME: u16 = 5;
const TYPE_SOA: u16 = 6;
const TYPE_TXT: u16 = 16;
const RCODE_NAME_ERROR: u8 = 3;
const DNS_TIMEOUT: Duration = Duration::from_secs(3);

/// Resolver view used for the delegation pre-check and for waiting on propagation. Propagation asks the
/// zone's authoritative nameservers directly: that is the set the CA will query, and it sidesteps the system
/// resolver's negative cache, which can hide a record that already exists.
pub struct ZoneDns {
    zone: String,
    /// `host:port` of the recursive resolver.
    recursive: String,
    /// `host:port` per authoritative server; resolved once, the recursive resolver alone when unknown.
    authoritative: tokio::sync::OnceCell<Vec<String>>,
}

impl ZoneDns {
    /// The system resolver (first `nameserver` of /etc/resolv.conf) and the zone's own NS set.
    pub fn system(zone: &str) -> Result<ZoneDns> {
        let conf = std::fs::read_to_string("/etc/resolv.conf")
            .context("reading /etc/resolv.conf for the system DNS resolver")?;
        let server = conf
            .lines()
            .filter_map(|line| line.trim().strip_prefix("nameserver"))
            .map(str::trim)
            .next()
            .ok_or_else(|| anyhow!("/etc/resolv.conf names no nameserver"))?;
        let recursive = match server.parse::<std::net::IpAddr>() {
            Ok(ip) => std::net::SocketAddr::new(ip, 53).to_string(),
            Err(_) => bail!("/etc/resolv.conf nameserver '{server}' is not an IP address"),
        };
        Ok(ZoneDns {
            zone: zone.to_string(),
            recursive,
            authoritative: tokio::sync::OnceCell::new(),
        })
    }

    /// Fixed servers instead of discovery (tests, and a CA test bed without a real zone).
    pub fn fixed(zone: &str, recursive: std::net::SocketAddr, authoritative: &[std::net::SocketAddr]) -> ZoneDns {
        ZoneDns {
            zone: zone.to_string(),
            recursive: recursive.to_string(),
            authoritative: tokio::sync::OnceCell::new_with(Some(
                authoritative.iter().map(|addr| addr.to_string()).collect(),
            )),
        }
    }

    async fn servers(&self) -> &Vec<String> {
        self.authoritative
            .get_or_init(|| async {
                match lookup(&self.recursive, &self.zone, TYPE_NS, true).await {
                    Ok(names) if !names.is_empty() => names.iter().map(|name| format!("{name}:53")).collect(),
                    Ok(_) => vec![self.recursive.clone()],
                    Err(e) => {
                        tracing::warn!(
                            "NS lookup for {} failed, polling through the system resolver: {e:#}",
                            self.zone
                        );
                        vec![self.recursive.clone()]
                    }
                }
            })
            .await
    }

    /// TXT values every authoritative server returned. A server that errors counts as "has not caught up",
    /// so one flaky nameserver delays the poll rather than failing the issuance outright.
    pub async fn txt(&self, name: &str) -> Vec<String> {
        agreed(&self.authoritative_values(name, TYPE_TXT, "TXT").await)
    }

    /// Lowercase CNAME target without the trailing dot, or none. Recursive, because the delegation target
    /// is a name in the customer's zone, not in ours.
    pub async fn cname(&self, name: &str) -> Result<Option<String>> {
        Ok(lookup(&self.recursive, name, TYPE_CNAME, true)
            .await?
            .into_iter()
            .next())
    }

    /// Like [`ZoneDns::cname`] but asked of the zone's own nameservers, and some only when every one of
    /// them answers the same target: the name is then published, not merely present in the provider's API.
    pub async fn authoritative_cname(&self, name: &str) -> Option<String> {
        let per_server: Vec<Option<String>> = self
            .authoritative_values(name, TYPE_CNAME, "CNAME")
            .await
            .into_iter()
            .map(|values| values.into_iter().next())
            .collect();
        agreed_cname(&per_server)
    }

    async fn authoritative_values(&self, name: &str, qtype: u16, kind: &str) -> Vec<Vec<String>> {
        let mut per_server = Vec::new();
        for server in self.servers().await {
            let values = lookup(server, name, qtype, false).await.unwrap_or_else(|e| {
                tracing::warn!("{kind} lookup of {name} at {server} failed: {e:#}");
                Vec::new()
            });
            per_server.push(values);
        }
        per_server
    }
}

/// Runs a lookup to completion from synchronous code, wherever that runs (a blocking thread or a runtime
/// worker): on a thread and a runtime of its own.
fn wait<T: Send>(lookup: impl Future<Output = T> + Send) -> Option<T> {
    std::thread::scope(|scope| {
        let waiting = scope.spawn(|| {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .ok()?;
            Some(runtime.block_on(lookup))
        });
        waiting.join().ok().flatten()
    })
}

/// Java `JndiDomainDns`: readiness lookups through the system resolver, the same view of the customer's zone
/// a browser gets. A failed lookup answers as "nothing there".
impl DomainDns for ZoneDns {
    fn cname(&self, name: &str) -> Option<String> {
        wait(ZoneDns::cname(self, name))?.ok().flatten()
    }

    fn addresses(&self, name: &str) -> BTreeSet<String> {
        let found = wait(tokio::net::lookup_host((name, 0))).and_then(Result::ok);
        found
            .map(|addresses| addresses.map(|address| address.ip().to_string()).collect())
            .unwrap_or_default()
    }

    /// Walks up from `host` to the first name with an SOA record; at least two labels, a bare TLD is never
    /// the customer's zone.
    fn zone(&self, host: &str) -> Option<String> {
        wait(async {
            let mut name = host;
            while let Some((_, parent)) = name.split_once('.').filter(|(_, rest)| !rest.is_empty()) {
                match lookup(&self.recursive, name, TYPE_SOA, true).await {
                    Ok(found) if !found.is_empty() => return Some(name.to_string()),
                    Ok(_) => name = parent,
                    Err(_) => return None,
                }
            }
            None
        })?
    }
}

/// Values every server returned. The CA validates from several network perspectives, so a record one
/// nameserver already carries and another does not is not propagated yet.
pub fn agreed(per_server: &[Vec<String>]) -> Vec<String> {
    let Some((first, rest)) = per_server.split_first() else {
        return Vec::new();
    };
    first
        .iter()
        .filter(|value| rest.iter().all(|other| other.contains(value)))
        .cloned()
        .collect()
}

/// The target every server returned, or none when any server has none or they differ.
pub fn agreed_cname(per_server: &[Option<String>]) -> Option<String> {
    let first = per_server.first()?.clone()?;
    per_server
        .iter()
        .all(|other| other.as_ref() == Some(&first))
        .then_some(first)
}

fn dns_query(id: u16, name: &str, qtype: u16, recursive: bool) -> Result<Vec<u8>> {
    let mut message = Vec::with_capacity(name.len() + 18);
    message.extend_from_slice(&id.to_be_bytes());
    message.extend_from_slice(&[u8::from(recursive), 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            bail!("'{name}' is not a DNS name");
        }
        message.push(label.len() as u8);
        message.extend_from_slice(label.as_bytes());
    }
    message.push(0);
    message.extend_from_slice(&qtype.to_be_bytes());
    message.extend_from_slice(&[0, 1]);
    Ok(message)
}

fn dns_u16(message: &[u8], at: usize) -> Result<u16> {
    match message.get(at..at + 2) {
        Some(bytes) => Ok(u16::from_be_bytes([bytes[0], bytes[1]])),
        None => bail!("DNS message is cut short at byte {at}"),
    }
}

/// A possibly compressed name starting at `at`: lowercase without the trailing dot, and where reading goes on.
fn dns_name(message: &[u8], mut at: usize) -> Result<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let (mut resume, mut jumps) = (None, 0);
    loop {
        let length = *message
            .get(at)
            .ok_or_else(|| anyhow!("DNS name runs past the message"))? as usize;
        if length == 0 {
            return Ok((labels.join("."), resume.unwrap_or(at + 1)));
        }
        if length & 0xC0 == 0xC0 {
            jumps += 1;
            if jumps > 16 {
                bail!("DNS name compression loops");
            }
            resume.get_or_insert(at + 2);
            at = (dns_u16(message, at)? & 0x3FFF) as usize;
            continue;
        }
        let label = message
            .get(at + 1..at + 1 + length)
            .ok_or_else(|| anyhow!("DNS label runs past the message"))?;
        labels.push(String::from_utf8_lossy(label).to_lowercase());
        at += 1 + length;
    }
}

struct DnsAnswer {
    rcode: u8,
    truncated: bool,
    /// Presentation of every answer record of the asked type.
    values: Vec<String>,
}

fn dns_answer(message: &[u8], id: u16, qtype: u16) -> Result<DnsAnswer> {
    if dns_u16(message, 0)? != id {
        bail!("DNS answer carries another query's id");
    }
    let flags = dns_u16(message, 2)?;
    let (questions, answers) = (dns_u16(message, 4)?, dns_u16(message, 6)?);
    let mut at = 12;
    for _ in 0..questions {
        at = dns_name(message, at)?.1 + 4;
    }
    let mut values = Vec::new();
    for _ in 0..answers {
        at = dns_name(message, at)?.1;
        let rtype = dns_u16(message, at)?;
        let length = dns_u16(message, at + 8)? as usize;
        let data = message
            .get(at + 10..at + 10 + length)
            .ok_or_else(|| anyhow!("DNS record data runs past the message"))?;
        if rtype == qtype {
            values.push(match rtype {
                TYPE_CNAME | TYPE_NS => dns_name(message, at + 10)?.0,
                TYPE_TXT => dns_txt(data),
                _ => crypto::hex(data),
            });
        }
        at += 10 + length;
    }
    Ok(DnsAnswer {
        rcode: (flags & 0x000F) as u8,
        truncated: flags & 0x0200 != 0,
        values,
    })
}

/// The character-strings of one TXT record, joined: a long value arrives split in 255-byte pieces.
fn dns_txt(mut data: &[u8]) -> String {
    let mut text = Vec::new();
    while let Some((length, rest)) = data.split_first() {
        let length = (*length as usize).min(rest.len());
        text.extend_from_slice(&rest[..length]);
        data = &rest[length..];
    }
    String::from_utf8_lossy(&text).into_owned()
}

/// Values of `qtype` at `name` as `server` answers; a name that does not exist has none.
async fn lookup(server: &str, name: &str, qtype: u16, recursive: bool) -> Result<Vec<String>> {
    let what = || format!("DNS type {qtype} lookup of {name} at {server} failed");
    let address = tokio::net::lookup_host(server)
        .await
        .with_context(what)?
        .next()
        .ok_or_else(|| anyhow!("{}: the server has no address", what()))?;
    let id = u16::from_le_bytes(crypto::random_bytes::<2>());
    let query = dns_query(id, name, qtype, recursive)?;
    let mut answer = dns_answer(&over_udp(address, &query, id).await.with_context(what)?, id, qtype)?;
    if answer.truncated {
        answer = dns_answer(&over_tcp(address, &query).await.with_context(what)?, id, qtype)?;
    }
    match answer.rcode {
        0 | RCODE_NAME_ERROR => Ok(answer.values),
        rcode => bail!("{}: response code {rcode}", what()),
    }
}

async fn over_udp(server: std::net::SocketAddr, query: &[u8], id: u16) -> Result<Vec<u8>> {
    let local = if server.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    let socket = tokio::net::UdpSocket::bind(local).await?;
    socket.connect(server).await?;
    let mut buffer = vec![0u8; 4096];
    for _ in 0..2 {
        socket.send(query).await?;
        let received = tokio::time::timeout(DNS_TIMEOUT, async {
            loop {
                let length = socket.recv(&mut buffer).await?;
                // A late answer to an earlier query on a reused port is skipped, not taken.
                if length >= 2 && buffer[..2] == id.to_be_bytes() {
                    return std::io::Result::Ok(length);
                }
            }
        })
        .await;
        if let Ok(length) = received {
            return Ok(buffer[..length?].to_vec());
        }
    }
    bail!("no answer within {DNS_TIMEOUT:?}, twice")
}

async fn over_tcp(server: std::net::SocketAddr, query: &[u8]) -> Result<Vec<u8>> {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    tokio::time::timeout(DNS_TIMEOUT, async {
        let mut stream = tokio::net::TcpStream::connect(server).await?;
        stream.write_all(&(query.len() as u16).to_be_bytes()).await?;
        stream.write_all(query).await?;
        let mut length = [0u8; 2];
        stream.read_exact(&mut length).await?;
        let mut answer = vec![0u8; u16::from_be_bytes(length) as usize];
        stream.read_exact(&mut answer).await?;
        Ok(answer)
    })
    .await
    .map_err(|_| anyhow!("no answer over TCP within {DNS_TIMEOUT:?}"))?
}

// ---- DNS providers ----------------------------------------------------------------------------------------------

/// A record already in the zone: its provider id and its target as the provider stores it.
#[derive(Clone, Debug, PartialEq)]
pub struct DnsRecord {
    pub id: i64,
    pub target: String,
}

/// A non-2xx answer, so a caller can tell a missing record from a failing provider.
#[derive(Debug, thiserror::Error)]
#[error("{message}")]
struct StatusError {
    status: u16,
    message: String,
}

/// Java's `URLEncoder.encode(_, UTF_8)`: form encoding, space as `+`.
fn form_encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        match byte {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'.' | b'-' | b'*' | b'_' => out.push(byte as char),
            b' ' => out.push('+'),
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

/// `$1$` + SHA-1 of `secret+consumer+METHOD+url+body+timestamp` (OVH API v1).
pub fn ovh_signature(app_secret: &str, consumer_key: &str, request: (&str, &str, &str), timestamp: i64) -> String {
    let (method, url, body) = request;
    let input = format!("{app_secret}+{consumer_key}+{method}+{url}+{body}+{timestamp}");
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA1_FOR_LEGACY_USE_ONLY, input.as_bytes());
    format!("$1${}", crypto::hex(digest.as_ref()))
}

/// Records in the configured zone: TXT for issuance, CNAME for org hosts. Deletion is always by id.
/// Record names are relative to the zone, e.g. `_acme-challenge.sovrain.app`.
pub struct DnsWriter {
    http: reqwest::Client,
    config: DnsConfig,
    zone: String,
    ovh_clock_offset: tokio::sync::OnceCell<i64>,
}

impl DnsWriter {
    pub fn new(http: reqwest::Client, config: DnsConfig, zone: &str) -> DnsWriter {
        DnsWriter {
            http,
            config,
            zone: zone.to_string(),
            ovh_clock_offset: tokio::sync::OnceCell::new(),
        }
    }

    /// TTL 60, the shortest both providers take.
    pub async fn add_txt(&self, host: &str, value: &str) -> Result<i64> {
        self.add("TXT", host, value, 60).await
    }

    /// `target` is absolute, with the trailing dot, e.g. `eu.sovrain.net.`.
    pub async fn add_cname(&self, host: &str, target: &str, ttl_seconds: u64) -> Result<i64> {
        self.add("CNAME", host, target, ttl_seconds).await
    }

    async fn add(&self, record_type: &str, host: &str, value: &str, ttl: u64) -> Result<i64> {
        match &self.config {
            DnsConfig::Ovh { .. } => {
                let body = json!({"fieldType": record_type, "subDomain": host, "target": value, "ttl": ttl});
                let path = format!("/domain/zone/{}/record", self.zone);
                let created: Value = serde_json::from_str(&self.ovh("POST", &path, &body.to_string()).await?)?;
                self.ovh_refresh().await?;
                created["id"]
                    .as_i64()
                    .ok_or_else(|| anyhow!("OVH POST {path} answered without a record id: {created}"))
            }
            DnsConfig::ClouDns { .. } => {
                // ClouDNS targets are always absolute, so the trailing dot is dropped rather than sent.
                let record = match record_type {
                    "CNAME" => value.trim_end_matches('.'),
                    _ => value,
                };
                let what = format!("add {record_type} {host}");
                let params = [
                    ("domain-name", self.zone.as_str()),
                    ("record-type", record_type),
                    ("host", host),
                    ("record", record),
                    ("ttl", &ttl.to_string()),
                ];
                let response = self.cloudns_call("add-record", &params, &what).await?;
                response["data"]["id"].as_i64().ok_or_else(|| {
                    anyhow!(
                        "ClouDNS {what} in zone {} answered Success without a record id: {response}",
                        self.zone
                    )
                })
            }
        }
    }

    /// The first record of `record_type` at `host`, or none.
    pub async fn find_record(&self, host: &str, record_type: &str) -> Result<Option<DnsRecord>> {
        match &self.config {
            DnsConfig::Ovh { .. } => {
                let base = format!("/domain/zone/{}/record", self.zone);
                let query = format!(
                    "{base}?fieldType={}&subDomain={}",
                    form_encode(record_type),
                    form_encode(host)
                );
                let ids: Value = serde_json::from_str(&self.ovh("GET", &query, "").await?)?;
                let Some(id) = ids.get(0).and_then(Value::as_i64) else {
                    return Ok(None);
                };
                let record: Value = serde_json::from_str(&self.ovh("GET", &format!("{base}/{id}"), "").await?)?;
                Ok(Some(DnsRecord {
                    id,
                    target: text(&record, "target"),
                }))
            }
            DnsConfig::ClouDns { .. } => {
                let what = format!("list {record_type} {host}");
                let params = [
                    ("domain-name", self.zone.as_str()),
                    ("host", host),
                    ("type", record_type),
                ];
                // The listing is an object keyed by record id, or an empty array when nothing matches.
                let listing: Value = serde_json::from_str(&self.cloudns_send("records", &params, &what).await?)?;
                let Some(by_id) = listing.as_object() else {
                    return Ok(None);
                };
                if by_id.get("status").is_some_and(|status| status == "Failed") {
                    bail!(
                        "ClouDNS {what} in zone {} rejected: {}",
                        self.zone,
                        text(&listing, "statusDescription")
                    );
                }
                let row = by_id
                    .values()
                    .find(|row| row["host"] == host && row["type"] == record_type);
                row.map(|row| {
                    let id = match &row["id"] {
                        Value::String(id) => id.parse().ok(),
                        other => other.as_i64(),
                    };
                    Ok(DnsRecord {
                        id: id.ok_or_else(|| anyhow!("ClouDNS {what} listed a record without a numeric id: {row}"))?,
                        target: text(row, "record"),
                    })
                })
                .transpose()
            }
        }
    }

    /// A record that is already gone counts as deleted.
    pub async fn delete_record(&self, id: i64) -> Result<()> {
        match &self.config {
            DnsConfig::Ovh { .. } => {
                let path = format!("/domain/zone/{}/record/{id}", self.zone);
                match self.ovh("DELETE", &path, "").await {
                    Err(e) if e.downcast_ref::<StatusError>().is_some_and(|s| s.status == 404) => {
                        tracing::info!("OVH record {id} is already gone")
                    }
                    other => drop(other?),
                }
                // Without it the record is gone from the zone's config but still served, indefinitely.
                self.ovh_refresh().await
            }
            DnsConfig::ClouDns { .. } => {
                let id_text = id.to_string();
                let params = [("domain-name", self.zone.as_str()), ("record-id", &id_text)];
                let what = format!("delete record {id}");
                let Err(rejection) = self.cloudns_call("delete-record", &params, &what).await else {
                    return Ok(());
                };
                // ClouDNS words a missing record like any other rejection, so the zone listing decides.
                if self.cloudns_record_exists(&id_text).await {
                    return Err(rejection);
                }
                tracing::info!("ClouDNS record {id} is already gone");
                Ok(())
            }
        }
    }

    // -- OVH: signed requests (AK/AS/CK scheme) --

    /// OVH applies zone edits only after an explicit refresh; ClouDNS has no such step.
    async fn ovh_refresh(&self) -> Result<()> {
        self.ovh("POST", &format!("/domain/zone/{}/refresh", self.zone), "")
            .await
            .map(|_| ())
    }

    async fn ovh(&self, method: &str, path: &str, body: &str) -> Result<String> {
        let DnsConfig::Ovh {
            endpoint,
            app_key,
            app_secret,
            consumer_key,
        } = &self.config
        else {
            bail!("OVH {method} {path} asked of a provider that is not OVH");
        };
        let url = format!("{endpoint}{path}");
        let offset = *self
            .ovh_clock_offset
            .get_or_try_init(|| self.ovh_clock_offset(endpoint))
            .await?;
        let timestamp = Ts::now().epoch_second() + offset;
        let response = self
            .http
            .request(method.parse()?, &url)
            .timeout(Duration::from_secs(15))
            .header("Content-Type", "application/json")
            .header("X-Ovh-Application", app_key)
            .header("X-Ovh-Consumer", consumer_key)
            .header("X-Ovh-Timestamp", timestamp.to_string())
            .header(
                "X-Ovh-Signature",
                ovh_signature(app_secret, consumer_key, (method, &url, body), timestamp),
            )
            .body(body.to_string())
            .send()
            .await
            .with_context(|| format!("OVH {method} {path} failed"))?;
        let status = response.status().as_u16();
        let answer = response
            .text()
            .await
            .with_context(|| format!("OVH {method} {path} failed"))?;
        if status / 100 == 2 {
            return Ok(answer);
        }
        Err(StatusError {
            status,
            message: format!("OVH {method} {path} returned {status}: {answer}"),
        }
        .into())
    }

    /// OVH refuses a timestamp too far from its own clock, so requests carry the server's time.
    async fn ovh_clock_offset(&self, endpoint: &str) -> Result<i64> {
        let response = self
            .http
            .get(format!("{endpoint}/auth/time"))
            .timeout(Duration::from_secs(10))
            .send()
            .await
            .context("OVH /auth/time failed")?;
        let server: i64 = response
            .text()
            .await
            .context("OVH /auth/time failed")?
            .trim()
            .parse()
            .context("OVH /auth/time failed")?;
        Ok(server - Ts::now().epoch_second())
    }

    // -- ClouDNS: credentials travel in the form body, never the query string; a rejected call is HTTP 200
    //    with `status` other than "Success", so the body decides success --

    async fn cloudns_call(&self, action: &str, params: &[(&str, &str)], what: &str) -> Result<Value> {
        let body: Value = serde_json::from_str(&self.cloudns_send(action, params, what).await?)
            .with_context(|| format!("ClouDNS {what} in zone {} answered no JSON", self.zone))?;
        if body["status"] == "Success" {
            return Ok(body);
        }
        bail!(
            "ClouDNS {what} in zone {} rejected: {}",
            self.zone,
            text(&body, "statusDescription")
        )
    }

    async fn cloudns_send(&self, action: &str, params: &[(&str, &str)], what: &str) -> Result<String> {
        let DnsConfig::ClouDns {
            endpoint,
            auth,
            auth_id,
            password,
        } = &self.config
        else {
            bail!("ClouDNS {what} asked of a provider that is not ClouDNS");
        };
        let credentials = [
            (auth.parameter(), auth_id.as_str()),
            ("auth-password", password.as_str()),
        ];
        let form: Vec<String> = credentials
            .iter()
            .chain(params)
            .map(|(key, value)| format!("{}={}", form_encode(key), form_encode(value)))
            .collect();
        let failed = || format!("ClouDNS {what} in zone {} failed", self.zone);
        let response = self
            .http
            .post(format!("{endpoint}/dns/{action}.json"))
            .timeout(Duration::from_secs(15))
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(form.join("&"))
            .send()
            .await
            .with_context(failed)?;
        let status = response.status().as_u16();
        let answer = response.text().await.with_context(failed)?;
        if status / 100 == 2 {
            return Ok(answer);
        }
        bail!("ClouDNS {what} in zone {} returned {status}: {answer}", self.zone)
    }

    /// True unless the zone listing answers and does not hold `id`; a failing listing counts as present.
    async fn cloudns_record_exists(&self, id: &str) -> bool {
        let params = [("domain-name", self.zone.as_str())];
        let Ok(listing) = self.cloudns_send("records", &params, "list records").await else {
            return true;
        };
        match serde_json::from_str::<Value>(&listing) {
            Ok(Value::Object(by_id)) => {
                by_id.get("status").is_some_and(|status| status == "Failed") || by_id.contains_key(id)
            }
            Ok(_) => false,
            Err(_) => true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: &str = "2026-09-15T12:00:00Z";

    fn settings() -> Settings {
        Settings {
            base_host: "eu.example.com".into(),
            landing_host: "example.com".into(),
            landing: false,
            dns_zone: String::new(),
            acme_directory: "https://acme-staging-v02.api.letsencrypt.org/directory".into(),
            acme_contact: "mailto:ops@example.com".into(),
            dns: DnsConfig::Ovh {
                endpoint: "https://eu.api.ovh.com/1.0".into(),
                app_key: "ak".into(),
                app_secret: "as".into(),
                consumer_key: "ck".into(),
            },
            dns_settle_delay: Duration::from_secs(60),
            dns_poll_interval: Duration::from_secs(5),
        }
    }

    fn qa(base: &str, landing: &str, zone: &str) -> Settings {
        Settings {
            base_host: base.into(),
            landing_host: landing.into(),
            dns_zone: zone.into(),
            ..settings()
        }
    }

    fn refusal(settings: Settings) -> String {
        settings.validated().unwrap_err().to_string()
    }

    #[test]
    fn should_check_the_settings_in_javas_order() {
        // given
        let expected = [
            "base_host_set",
            "base_host_is_dns_name",
            "landing_host_set",
            "landing_is_dns_name",
            "zone_is_dns_name",
            "landing_inside_zone",
            "base_inside_zone",
            "base_under_landing",
            "acme_directory_set",
            "acme_contact_set",
            "dns_credentials_set",
        ];
        // when
        let rules = settings_hold::RULES;
        // then
        assert_eq!(rules, expected);
    }

    #[test]
    fn should_cover_the_wildcard_and_the_bare_host_on_the_landing_node() {
        // given
        let landing = Settings {
            landing: true,
            ..qa("eu.login.example.net", "login.example.net", "example.net")
        };
        // when
        let names = landing.validated().unwrap().node_names();
        // then
        assert_eq!(names, ["login.example.net", "*.login.example.net"]);
    }

    #[test]
    fn should_cover_only_the_wildcard_on_other_nodes_and_never_the_region_host() {
        // given: *.<landing> already covers us.<landing>, and the CA rejects a name made redundant by a wildcard
        let plain = qa("us.login.example.net", "login.example.net", "example.net");
        // when
        let names = plain.validated().unwrap().node_names();
        // then
        assert_eq!(names, ["*.login.example.net"]);
    }

    #[test]
    fn should_reject_hosts_outside_the_zone() {
        // given
        let outside = qa("eu.login.example.net", "login.example.net", "example.org");
        let below = qa("eu.login.example.net", "login.example.net", "eu.login.example.net");
        let lookalike = qa("eu.xexample.net", "xexample.net", "example.net");
        // when
        let errors = [refusal(outside), refusal(below), refusal(lookalike)];
        // then
        assert_eq!(
            errors[0],
            "landingHost login.example.net is not inside dnsZone example.org"
        );
        assert!(errors[1].contains("landingHost") && errors[1].contains("is not inside dnsZone"));
        assert!(errors[2].contains("is not inside dnsZone"), "{}", errors[2]);
    }

    #[test]
    fn should_reject_a_region_host_not_under_the_landing_host() {
        // given
        let stray = qa("eu.other.example.com", "login.example.com", "example.com");
        // when
        let error = refusal(stray);
        // then
        assert!(error.contains("baseHost") && error.contains("landingHost"), "{error}");
    }

    #[test]
    fn should_turn_names_into_zone_relative_record_names() {
        // given
        let prod = qa("eu.sovrain.net", "sovrain.net", "").validated().unwrap();
        let qa = qa("eu.sovrain.app.example.net", "sovrain.app.example.net", "example.net")
            .validated()
            .unwrap();
        // when
        let apex = prod.zone_relative("sovrain.net").unwrap_err().to_string();
        // then
        assert_eq!(prod.zone_relative("wd.sovrain.net").unwrap(), "wd");
        assert_eq!(
            qa.zone_relative("wd.sovrain.app.example.net").unwrap(),
            "wd.sovrain.app"
        );
        assert!(apex.contains("zone apex"), "{apex}");
        assert!(prod.zone_relative("wd.example.org").is_err());
    }

    #[test]
    fn should_default_the_zone_to_the_landing_host() {
        // given
        let unset = settings();
        // when
        let built = unset.validated().unwrap();
        // then
        assert_eq!(built.dns_zone, "example.com");
    }

    #[test]
    fn should_reject_an_uppercase_base_host() {
        // given
        let upper = Settings {
            base_host: "Example.com".into(),
            ..settings()
        };
        // when
        let error = refusal(upper);
        // then
        assert!(error.contains("baseHost") && error.contains("Example.com"), "{error}");
    }

    #[test]
    fn should_validate_only_the_selected_providers_credentials() {
        // given
        let cloudns = |password: &str| Settings {
            dns: DnsConfig::ClouDns {
                endpoint: "https://api.cloudns.net".into(),
                auth: ClouDnsAuth::SubAuthId,
                auth_id: "678".into(),
                password: password.into(),
            },
            ..settings()
        };
        let blank_secret = Settings {
            dns: DnsConfig::Ovh {
                endpoint: "https://eu.api.ovh.com/1.0".into(),
                app_key: "ak".into(),
                app_secret: " ".into(),
                consumer_key: "ck".into(),
            },
            ..settings()
        };
        // when
        let accepted = cloudns("secret").validated();
        // then
        assert!(accepted.is_ok());
        assert!(refusal(cloudns("")).contains("clouDnsPassword"));
        assert!(refusal(blank_secret).contains("ovhAppSecret"));
    }

    #[test]
    fn should_keep_secrets_out_of_the_providers_debug_form() {
        // given
        let cloudns = DnsConfig::ClouDns {
            endpoint: "https://api.cloudns.net".into(),
            auth: ClouDnsAuth::SubAuthId,
            auth_id: "678".into(),
            password: "secret".into(),
        };
        // when
        let shown = [format!("{:?}", settings().dns), format!("{cloudns:?}")];
        // then
        assert_eq!(shown[0], "OvhConfig[https://eu.api.ovh.com/1.0]");
        assert!(
            !shown[1].contains("secret") && !shown[1].contains("678"),
            "{}",
            shown[1]
        );
    }

    #[test]
    fn should_back_off_exponentially_and_cap() {
        // given
        let now = Ts::parse(NOW).unwrap();
        // when
        let first = IssueState::failed(None, now, "e1".into());
        let second = IssueState::failed(Some(&first), now, "e2".into());
        let third = IssueState::failed(Some(&second), now, "e3".into());
        let fourth = IssueState::failed(Some(&third), now, "e4".into());
        let fifth = IssueState::failed(Some(&fourth), now, "e5".into());
        // then
        assert_eq!(first.next_attempt_at, now.plus(Duration::from_secs(300)));
        assert_eq!(second.next_attempt_at, now.plus(Duration::from_secs(600)));
        assert_eq!(fifth.attempts, 5);
        assert_eq!(fifth.next_attempt_at, now.plus(Duration::from_secs(3600)));
        assert_eq!(fifth.last_error, "e5");
    }

    #[test]
    fn should_name_the_delegation_targets() {
        // given
        let (landing, region) = ("sovrain.net", "eu.sovrain.net");
        // when
        let accepted = accepted_delegations("wd", landing, region);
        // then
        assert_eq!(delegation_target("wd", landing), "wd._acme-delegation.sovrain.net");
        assert_eq!(
            accepted,
            ["wd._acme-delegation.sovrain.net", "wd._acme-delegation.eu.sovrain.net"]
        );
    }

    #[test]
    fn should_produce_a_verifiable_flattened_jws() {
        // given
        let key = EcKey::generate().unwrap();
        let protected = json!({"alg": "ES256", "nonce": "n", "url": "https://ca/x"});
        // when
        let jws: Value = serde_json::from_str(&key.sign_jws(&protected, r#"{"a":1}"#).unwrap()).unwrap();
        // then
        let signed = format!("{}.{}", text(&jws, "protected"), text(&jws, "payload"));
        let signature = URL_SAFE_NO_PAD.decode(text(&jws, "signature")).unwrap();
        let point = &key.spki()[der::P256_SPKI_PREFIX.len()..];
        let verifier =
            aws_lc_rs::signature::UnparsedPublicKey::new(&aws_lc_rs::signature::ECDSA_P256_SHA256_FIXED, point);
        assert_eq!(signature.len(), 64);
        assert!(verifier.verify(signed.as_bytes(), &signature).is_ok());
        assert_eq!(URL_SAFE_NO_PAD.decode(text(&jws, "payload")).unwrap(), br#"{"a":1}"#);
    }

    #[test]
    fn should_emit_an_empty_payload_for_post_as_get() {
        // given
        let key = EcKey::generate().unwrap();
        // when
        let jws: Value = serde_json::from_str(&key.sign_jws(&json!({"url": "u"}), "").unwrap()).unwrap();
        // then
        assert_eq!(jws["payload"], "");
    }

    #[test]
    fn should_build_the_canonical_jwk_and_a_stable_thumbprint() {
        // given
        let key = EcKey::generate().unwrap();
        // when
        let jwk = key.jwk();
        // then
        let parsed: Value = serde_json::from_str(&jwk).unwrap();
        assert!(jwk.starts_with(r#"{"crv":"P-256","kty":"EC","x":""#), "{jwk}");
        assert_eq!(URL_SAFE_NO_PAD.decode(text(&parsed, "x")).unwrap().len(), 32);
        assert_eq!(URL_SAFE_NO_PAD.decode(text(&parsed, "y")).unwrap().len(), 32);
        assert_eq!(key.thumbprint(), key.thumbprint());
        assert_eq!(key.thumbprint().len(), 43);
    }

    #[test]
    fn should_encode_long_form_lengths() {
        // given
        let content = [7u8; 200];
        // when
        let encoded = der::tlv(der::OCTET_STRING, &[&content]);
        // then
        assert_eq!(&encoded[..3], [0x04, 0x81, 200]);
        assert_eq!(encoded.len(), 203);
        assert_eq!(der::items(&encoded).unwrap()[0].content, content);
    }

    #[test]
    fn should_encode_a_request_whose_signature_and_names_check_out() {
        // given
        let key = EcKey::generate().unwrap();
        let names = ["example.com".to_string(), "*.example.com".to_string()];
        // when
        let csr = key.csr(&names).unwrap();
        // then
        let outer = der::items(&csr).unwrap();
        let parts = der::items(outer[0].content).unwrap();
        let info = der::items(parts[0].content).unwrap();
        let point = &key.spki()[der::P256_SPKI_PREFIX.len()..];
        let verifier =
            aws_lc_rs::signature::UnparsedPublicKey::new(&aws_lc_rs::signature::ECDSA_P256_SHA256_ASN1, point);
        assert!(verifier.verify(parts[0].raw, &parts[2].content[1..]).is_ok());
        assert_eq!(info[2].raw, key.spki());
        let subject = String::from_utf8_lossy(info[1].raw).into_owned();
        assert!(subject.ends_with("example.com") && !subject.contains('*'));
        let attributes = String::from_utf8_lossy(info[3].raw).into_owned();
        assert!(
            attributes.ends_with("example.com\u{fffd}\u{d}*.example.com"),
            "{attributes:?}"
        );
    }

    #[test]
    fn should_agree_only_on_values_every_server_returned() {
        // given: gns2 still carries a record from an earlier order that gns1 has already dropped
        let both = [
            vec!["token-new".to_string()],
            vec!["token-old".to_string(), "token-new".to_string()],
        ];
        let lagging = [vec!["token-new".to_string()], vec![]];
        // when
        let common = agreed(&both);
        // then
        assert_eq!(common, ["token-new"]);
        assert!(agreed(&lagging).is_empty());
        assert_eq!(agreed(&[vec!["token-new".to_string()]]), ["token-new"]);
        assert!(agreed(&[]).is_empty());
    }

    #[test]
    fn should_agree_on_a_cname_only_when_every_server_returns_the_same_target() {
        // given
        let (eu, us) = (Some("eu.sovrain.net".to_string()), Some("us.sovrain.net".to_string()));
        // when
        let same = agreed_cname(&[eu.clone(), eu.clone()]);
        // then
        assert_eq!(same, eu);
        assert_eq!(agreed_cname(&[eu.clone(), None]), None);
        assert_eq!(agreed_cname(&[eu, us]), None);
        assert_eq!(agreed_cname(&[None, None]), None);
    }

    #[test]
    fn should_read_a_compressed_dns_answer() {
        // given: the question for _acme-challenge.example.com TXT, answered with a two-string record and a CNAME
        let mut message = dns_query(7, "_acme-challenge.Example.com", TYPE_TXT, false).unwrap();
        message[2] = 0x84;
        message[7] = 2;
        message.extend_from_slice(&[
            0xC0, 12, 0, 16, 0, 1, 0, 0, 0, 60, 0, 8, 3, b'a', b'b', b'c', 3, b'd', b'e', b'f',
        ]);
        message.extend_from_slice(&[0xC0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 2, 0xC0, 12]);
        // when
        let txt = dns_answer(&message, 7, TYPE_TXT).unwrap();
        let cname = dns_answer(&message, 7, TYPE_CNAME).unwrap();
        // then
        assert_eq!(txt.values, ["abcdef"]);
        assert_eq!(cname.values, ["_acme-challenge.example.com"]);
        assert!(!txt.truncated && txt.rcode == 0);
        assert!(dns_answer(&message, 8, TYPE_TXT).is_err());
        assert!(dns_answer(&message[..message.len() - 3], 7, TYPE_TXT).is_err());
    }

    #[test]
    fn should_compute_the_ovh_signature() {
        // given
        let request = (
            "POST",
            "https://eu.api.ovh.com/1.0/domain/zone/example.com/record",
            "{}",
        );
        // when
        let signature = ovh_signature("as", "ck", request, 1_700_000_000);
        // then
        assert!(signature.starts_with("$1$") && signature.len() == 43, "{signature}");
        assert_eq!(signature, ovh_signature("as", "ck", request, 1_700_000_000));
        assert_ne!(signature, ovh_signature("as", "ck", request, 1_700_000_001));
    }

    #[test]
    fn should_form_encode_as_java_does() {
        // given
        let raw = "abc def_*.-/=é";
        // when
        let encoded = form_encode(raw);
        // then
        assert_eq!(encoded, "abc+def_*.-%2F%3D%C3%A9");
    }
}

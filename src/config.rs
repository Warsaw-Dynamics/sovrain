//! Environment → typed `Config`. Mirrors Java's application.yml and its `local`, `qa`, `prod` profiles
//! (`SPRING_PROFILES_ACTIVE`); a deployed profile has no defaults for secrets and fails the boot without them.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result, bail};

use crate::license::Variant;

/// "dev-insecure-master-key-00000000": lets a developer run with no setup; qa and prod drop it.
const DEV_MEK: &str = "ZGV2LWluc2VjdXJlLW1hc3Rlci1rZXktMDAwMDAwMDA=";
const QA_BASE_URL: &str = "https://sovrain.app.qa1.pl";
const LOCAL_BASE_URL: &str = "http://idp.localhost:8080";
const DEFAULT_LICENSE_CHECK_URL: &str = "https://releases.sovrain.app/api/sovrain/license/check";
const ENV_PREFIX_MAX: usize = 20;
const RAY_ID_MAX: usize = 64;

/// What `{:?}` prints in place of a secret.
const REDACTED: &str = "<redacted>";

/// `Debug` is written by hand here and for [`Smtp`], [`CloudNs`] and [`Ovh`]: a logged configuration must not
/// carry the MEK, the CSRF secret, the SMTP password or the DNS provider's credentials.
#[derive(Clone)]
pub struct Config {
    /// Plain listener: `/ready`, `/internal/*` on the mesh, and everything in local development.
    pub listen: std::net::SocketAddr,
    pub data_dir: PathBuf,
    /// `IDP_MEK`, base64 of 32 bytes.
    pub mek: String,
    /// `IDP_CSRF_SECRET`; `None` draws a random one per boot (never in qa/prod).
    pub csrf_secret: Option<String>,
    pub cookies_secure: bool,
    /// Tab-title prefix such as `[QA]` (`IDP_PREFIX`).
    pub env_prefix: String,
    /// The landing URL (`IDP_BASE_URL`); org hosts are `<slug>.<its host>`.
    pub base_url: String,
    pub mail_from: String,
    /// `None` writes mail to the log (local development).
    pub smtp: Option<Smtp>,
    /// Believe `X-Forwarded-For` for the client address (rate limits and access records alike). Off in every
    /// profile, because the TLS port is published straight to the app and the header would be the caller's to
    /// choose; `IDP_RATE_LIMIT_TRUST_PROXY=true` turns it on for a deployment behind a proxy that sets it.
    pub trust_proxy: bool,
    pub org_rate_limits: Vec<OrgRateLimit>,
    pub tls: Option<Tls>,
    pub node: Node,
    /// Opens dev sites, loopback redirect URIs and diagnostics (`local` profile only).
    pub dev: bool,
    pub selfhost: bool,
    pub licensed: bool,
    pub dev_variant: Option<Variant>,
    pub license_check_url: String,
    pub stats_token: String,
    pub stats_excluded_orgs: Vec<String>,
    pub license_keys: Vec<crate::license::PublicKey>,
    pub org_cache_max: usize,
    pub org_idle: Duration,
    pub bcrypt_cost: u32,
    pub backup_code_scrypt_cost: u8,
    pub ray_id: RayIdShape,
    pub pow: Pow,
    /// `IDP_ANALYTICS_URL`: base of a Plausible proxy (`<it>/s.js`, `<it>/e`) for the landing host's public
    /// pages; unset loads no analytics.
    pub analytics_url: Option<String>,
    /// `IDP_SIGNUP_ORIGIN`: the website that hosts the sign-up form, such as `https://www.sovrain.app`. Its pages
    /// may call the sign-up endpoints, and `/register` sends visitors there; unset keeps sign-up on this server.
    pub signup_origin: Option<String>,
    pub require_terms: bool,
    /// `IDP_TRAFLY_URL` and `IDP_TRAFLY_NEWSLETTER_KEY`: Trafly's newsletter, managed on `/profile/newsletter`; `None`
    /// hides that page.
    pub newsletter: Option<Trafly>,
}

#[derive(Clone)]
pub struct Trafly {
    pub url: String,
    pub token: String,
}

impl std::fmt::Debug for Trafly {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Trafly").field("url", &self.url).field("token", &REDACTED).finish()
    }
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("listen", &self.listen)
            .field("data_dir", &self.data_dir)
            .field("mek", &REDACTED)
            .field("csrf_secret", &self.csrf_secret.as_ref().map(|_| REDACTED))
            .field("cookies_secure", &self.cookies_secure)
            .field("env_prefix", &self.env_prefix)
            .field("base_url", &self.base_url)
            .field("mail_from", &self.mail_from)
            .field("smtp", &self.smtp)
            .field("trust_proxy", &self.trust_proxy)
            .field("org_rate_limits", &self.org_rate_limits)
            .field("tls", &self.tls)
            .field("node", &self.node)
            .field("dev", &self.dev)
            .field("selfhost", &self.selfhost)
            .field("licensed", &self.licensed)
            .field("dev_variant", &self.dev_variant)
            .field("license_check_url", &self.license_check_url)
            .field("stats_token", &if self.stats_token.is_empty() { "" } else { "<set>" })
            .field("stats_excluded_orgs", &self.stats_excluded_orgs)
            .field("license_keys", &self.license_keys.iter().map(|(kid, _)| kid.as_str()).collect::<Vec<_>>())
            .field("org_cache_max", &self.org_cache_max)
            .field("org_idle", &self.org_idle)
            .field("bcrypt_cost", &self.bcrypt_cost)
            .field("backup_code_scrypt_cost", &self.backup_code_scrypt_cost)
            .field("ray_id", &self.ray_id)
            .field("pow", &self.pow)
            .field("analytics_url", &self.analytics_url)
            .field("signup_origin", &self.signup_origin)
            .field("require_terms", &self.require_terms)
            .field("newsletter", &self.newsletter)
            .finish()
    }
}

/// Difficulty and lifetime of new registration challenges (`idp.registration.pow.*`); tokens already minted
/// keep their own.
#[derive(Clone, Debug)]
pub struct Pow {
    pub memory_mib: u32,
    pub zero_bits: u32,
    pub ttl: Duration,
}

impl Pow {
    pub const MEMORY_MIB: std::ops::RangeInclusive<u32> = 8..=4096;
    pub const ZERO_BITS: std::ops::RangeInclusive<u32> = 1..=32;
    // The page renews 60 s before expiry, so the lifetime must comfortably exceed that margin.
    const TTL_MINUTES: std::ops::RangeInclusive<u64> = 5..=20;

    fn from_vars(vars: &Vars) -> Result<Pow> {
        let pow = Pow {
            memory_mib: vars.parsed("IDP_REGISTRATION_POW_MEMORY_MIB", 32)?,
            zero_bits: vars.parsed("IDP_REGISTRATION_POW_ZERO_BITS", 10)?,
            ttl: Duration::from_secs(60 * pow_ttl_minutes(&vars.or("IDP_REGISTRATION_POW_TTL", "20m"))?),
        };
        if !Pow::MEMORY_MIB.contains(&pow.memory_mib) {
            bail!("proof-of-work memory must be 8-4096 MiB, was {}", pow.memory_mib);
        }
        if !Pow::ZERO_BITS.contains(&pow.zero_bits) {
            bail!("proof-of-work zero bits must be 1-32, was {}", pow.zero_bits);
        }
        if !Pow::TTL_MINUTES.contains(&(pow.ttl.as_secs() / 60)) {
            bail!(
                "IDP_REGISTRATION_POW_TTL must be 5m-20m, was {}m",
                pow.ttl.as_secs() / 60
            );
        }
        Ok(pow)
    }
}

#[derive(Clone)]
pub struct Smtp {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    /// Implicit TLS (port 465).
    pub ssl: bool,
}

impl std::fmt::Debug for Smtp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Smtp")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("password", &REDACTED)
            .field("ssl", &self.ssl)
            .finish()
    }
}

#[derive(Clone, Debug)]
pub struct Tls {
    pub port: u16,
    pub acme_directory: String,
    pub acme_contact: String,
    pub dns_provider: String,
    pub dns_zone: String,
    pub dns_settle_delay: Duration,
    /// `IDP_TLS_DNS_SERVER`, test beds only: ask this server instead of the system resolver and the zone's nameservers.
    pub dns_server: Option<std::net::SocketAddr>,
    pub cloudns: CloudNs,
    pub ovh: Ovh,
}

#[derive(Clone, Default)]
pub struct CloudNs {
    pub endpoint: String,
    pub auth_kind: String,
    pub auth_id: String,
    pub password: String,
}

impl std::fmt::Debug for CloudNs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CloudNs")
            .field("endpoint", &self.endpoint)
            .field("auth_kind", &self.auth_kind)
            .field("auth_id", &REDACTED)
            .field("password", &REDACTED)
            .finish()
    }
}

#[derive(Clone, Default)]
pub struct Ovh {
    pub endpoint: String,
    pub app_key: String,
    pub app_secret: String,
    pub consumer_key: String,
}

impl std::fmt::Debug for Ovh {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ovh")
            .field("endpoint", &self.endpoint)
            .field("app_key", &REDACTED)
            .field("app_secret", &REDACTED)
            .field("consumer_key", &REDACTED)
            .finish()
    }
}

/// Node identity inputs: paas fills `app` and `name`; `region` and `landing` are for local development only.
#[derive(Clone, Debug)]
pub struct Node {
    pub app: String,
    pub name: String,
    pub peers_file: PathBuf,
    pub region: String,
    pub landing: bool,
}

/// `<prefix><hash_length letters>-<random_length chars>`, the Caddy ray-id module's shape.
#[derive(Clone, Debug)]
pub struct RayIdShape {
    pub prefix: String,
    pub hash_length: usize,
    pub random_length: usize,
}

struct Vars<'a>(&'a HashMap<String, String>);

impl Vars<'_> {
    fn get(&self, name: &str) -> Option<&str> {
        self.0.get(name).map(|v| v.trim()).filter(|v| !v.is_empty())
    }

    fn or(&self, name: &str, fallback: &str) -> String {
        self.get(name).unwrap_or(fallback).to_string()
    }

    fn required(&self, name: &str, profile: &str) -> Result<String> {
        match self.get(name) {
            Some(value) => Ok(value.to_string()),
            None => bail!("{name} is not set; the {profile} profile has no default for it"),
        }
    }

    fn parsed<T: std::str::FromStr>(&self, name: &str, fallback: T) -> Result<T>
    where
        T::Err: std::fmt::Display,
    {
        match self.get(name) {
            Some(raw) => raw
                .parse()
                .map_err(|e| anyhow::anyhow!("{name} has an unusable value '{raw}': {e}")),
            None => Ok(fallback),
        }
    }
}

impl Config {
    pub fn variant(&self) -> Option<Variant> {
        if !self.licensed {
            return None;
        }
        if self.selfhost {
            return Some(Variant::SelfHosted);
        }
        Some(self.dev_variant.unwrap_or(Variant::Cloud))
    }

    /// Whether the profile is one that runs on the platform (qa, prod); known before the rest is read, for logging.
    pub fn is_deployed(vars: &HashMap<String, String>) -> bool {
        let profiles = Vars(vars).or("SPRING_PROFILES_ACTIVE", "");
        profiles
            .split(',')
            .map(str::trim)
            .any(|profile| profile == "qa" || profile == "prod" || profile == "selfhost")
    }

    pub fn from_vars(vars: &HashMap<String, String>) -> Result<Config> {
        let vars = Vars(vars);
        let profiles = vars.or("SPRING_PROFILES_ACTIVE", "");
        let active: Vec<&str> = profiles.split(',').map(str::trim).collect();
        let qa = active.contains(&"qa");
        let prod = active.contains(&"prod");
        let selfhost = active.contains(&"selfhost");
        let deployed = qa || prod || selfhost;
        let profile = if prod {
            "prod"
        } else if selfhost {
            "selfhost"
        } else {
            "qa"
        };
        let smtp = if deployed {
            Some(Smtp::from_vars(&vars, profile)?)
        } else {
            None
        };
        let dev_variant = dev_variant(&vars, deployed, profiles.as_str())?;
        let mail_from = match (&smtp, vars.get("IDP_MAIL_FROM")) {
            (_, Some(from)) => from.to_string(),
            // OVH rejects a From that is not the authenticated mailbox.
            (Some(smtp), None) => smtp.username.clone(),
            (None, None) => "noreply@sovrain.local".to_string(),
        };
        let cfg = Config {
            listen: listen(&vars)?,
            data_dir: data_dir(&vars, deployed)?,
            mek: if deployed {
                vars.required("IDP_MEK", profile)?
            } else {
                vars.or("IDP_MEK", DEV_MEK)
            },
            csrf_secret: if deployed {
                Some(vars.required("IDP_CSRF_SECRET", profile)?)
            } else {
                vars.get("IDP_CSRF_SECRET").map(String::from)
            },
            cookies_secure: deployed,
            env_prefix: env_prefix(&vars)?,
            base_url: base_url(&vars, qa, prod || selfhost, profile)?,
            mail_from,
            smtp,
            trust_proxy: vars.parsed("IDP_RATE_LIMIT_TRUST_PROXY", selfhost)?,
            org_rate_limits: org_rate_limits(&vars.or(ORG_RATE_LIMITS, ""))?,
            tls: if deployed && !selfhost {
                Some(Tls::from_vars(&vars, qa)?)
            } else {
                None
            },
            node: Node {
                app: vars.or("PAAS_APP", ""),
                name: vars.or("PAAS_NODE", ""),
                peers_file: PathBuf::from(vars.or("IDP_NODE_PEERS_FILE", "/etc/paas/peers")),
                region: vars.or("IDP_NODE_REGION", "local"),
                landing: vars.parsed("IDP_NODE_LANDING", true)?,
            },
            dev: active.contains(&"local"),
            selfhost,
            licensed: prod || selfhost || dev_variant.is_some(),
            dev_variant,
            license_check_url: vars.or("IDP_LICENSE_CHECK_URL", DEFAULT_LICENSE_CHECK_URL),
            stats_token: vars.or("IDP_STATS_TOKEN", ""),
            stats_excluded_orgs: slugs(&vars.or("IDP_STATS_EXCLUDED_ORGS", "")),
            license_keys: license_keys(&vars, selfhost, built_in_license_keys())?,
            org_cache_max: 256,
            org_idle: Duration::from_secs(30 * 60),
            bcrypt_cost: 12,
            backup_code_scrypt_cost: 14,
            ray_id: RayIdShape::from_vars(&vars)?,
            pow: Pow::from_vars(&vars)?,
            analytics_url: analytics_url(&vars)?,
            signup_origin: signup_origin(&vars)?,
            require_terms: require_terms(&vars)?,
            newsletter: if selfhost { None } else { newsletter(&vars)? },
        };
        Ok(cfg)
    }
}

fn dev_variant(vars: &Vars, deployed: bool, profiles: &str) -> Result<Option<Variant>> {
    let Some(raw) = vars.get("IDP_DEV_LICENSE_VARIANT").filter(|raw| !raw.is_empty()) else {
        return Ok(None);
    };
    if deployed {
        tracing::warn!("IDP_DEV_LICENSE_VARIANT='{raw}' is ignored under the deployed profiles '{profiles}'");
        return Ok(None);
    }
    match raw {
        "cloud" => Ok(Some(Variant::Cloud)),
        "selfhost" => Ok(Some(Variant::SelfHosted)),
        _ => bail!("IDP_DEV_LICENSE_VARIANT must be 'cloud' or 'selfhost', got '{raw}'"),
    }
}

const ORG_RATE_LIMITS: &str = "IDP_ORG_RATE_LIMITS";
pub const LANDING_HOST: &str = "@landing";
const ORG_RATE_MAX_REQUESTS: u32 = 100_000;
const ORG_RATE_MAX_WINDOW: Duration = Duration::from_secs(2 * 3600);

#[derive(Clone, Debug, PartialEq)]
pub struct OrgRateLimit {
    pub slug: String,
    pub spec: String,
    pub capacity: u32,
    pub period: Duration,
}

fn org_rate_limits(raw: &str) -> Result<Vec<OrgRateLimit>> {
    let entries = raw
        .split(';')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .map(org_entry)
        .collect::<Result<Vec<_>>>()?;
    if let Some(slug) = first_repeated(entries.iter().map(|(slug, _)| *slug)) {
        bail!("{ORG_RATE_LIMITS}: '{slug}' is listed twice, put all its limits in one entry");
    }
    let limits = entries
        .iter()
        .map(|(slug, listed)| org_limits(slug, listed))
        .collect::<Result<Vec<_>>>()?;
    Ok(limits.concat())
}

fn org_entry(entry: &str) -> Result<(&str, &str)> {
    let Some((slug, listed)) = entry.split_once(':') else {
        bail!("{ORG_RATE_LIMITS}: '{entry}' must read '<slug>: <limit>=<requests>/<window>, ...'");
    };
    let slug = slug.trim();
    if slug == LANDING_HOST || crate::tenancy::slugs::is_valid(slug) {
        return Ok((slug, listed));
    }
    bail!("{ORG_RATE_LIMITS}: '{slug}' is neither an organization slug nor {LANDING_HOST}");
}

fn org_limits(slug: &str, listed: &str) -> Result<Vec<OrgRateLimit>> {
    let limits = listed
        .split(',')
        .map(str::trim)
        .filter(|limit| !limit.is_empty())
        .map(|limit| org_limit(slug, limit))
        .collect::<Result<Vec<_>>>()?;
    if let Some(spec) = first_repeated(limits.iter().map(|limit| limit.spec.as_str())) {
        bail!("{ORG_RATE_LIMITS}: '{spec}' is set twice for '{slug}'");
    }
    Ok(limits)
}

fn org_limit(slug: &str, limit: &str) -> Result<OrgRateLimit> {
    let unreadable = || {
        anyhow::anyhow!(
            "{ORG_RATE_LIMITS}: '{limit}' for '{slug}' must read '<limit>=<requests>/<window>', such as 'login=300/15m'"
        )
    };
    let (spec, rate) = limit.split_once('=').ok_or_else(unreadable)?;
    let (requests, window) = rate.split_once('/').ok_or_else(unreadable)?;
    let capacity = requests
        .trim()
        .parse::<u32>()
        .ok()
        .filter(|requests| (1..=ORG_RATE_MAX_REQUESTS).contains(requests))
        .ok_or_else(|| {
            anyhow::anyhow!(
                "{ORG_RATE_LIMITS}: '{limit}' for '{slug}' must allow 1 to {ORG_RATE_MAX_REQUESTS} requests"
            )
        })?;
    let period = window_of(window.trim())
        .filter(|period| !period.is_zero() && *period <= ORG_RATE_MAX_WINDOW)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "{ORG_RATE_LIMITS}: '{limit}' for '{slug}' must have a window of 1s to 2h, such as 30s, 15m or 1h"
            )
        })?;
    Ok(OrgRateLimit {
        slug: slug.to_string(),
        spec: spec.trim().to_string(),
        capacity,
        period,
    })
}

fn window_of(written: &str) -> Option<Duration> {
    let seconds_per_unit = match written.chars().last()? {
        's' => 1,
        'm' => 60,
        'h' => 3600,
        _ => return None,
    };
    let count: u64 = written[..written.len() - 1].parse().ok()?;
    count.checked_mul(seconds_per_unit).map(Duration::from_secs)
}

fn first_repeated<'a>(names: impl Iterator<Item = &'a str>) -> Option<&'a str> {
    let names: Vec<&str> = names.collect();
    names
        .iter()
        .enumerate()
        .find(|(index, name)| names[..*index].contains(name))
        .map(|(_, name)| *name)
}

fn slugs(listed: &str) -> Vec<String> {
    listed.split(',').map(|slug| slug.trim().to_lowercase()).filter(|slug| !slug.is_empty()).collect()
}

fn analytics_url(vars: &Vars) -> Result<Option<String>> {
    let Some(url) = vars.get("IDP_ANALYTICS_URL").filter(|url| !url.is_empty()) else {
        return Ok(None);
    };
    if !url.starts_with("https://") || url.contains(['"', '<', '>', ' ']) {
        bail!("IDP_ANALYTICS_URL must be an https URL such as 'https://www.sovrain.app/p', got '{url}'");
    }
    Ok(Some(url.trim_end_matches('/').to_string()))
}

const TRAFLY_TOKEN_MAX: usize = 512;

fn newsletter(vars: &Vars) -> Result<Option<Trafly>> {
    match (vars.get("IDP_TRAFLY_URL"), vars.get("IDP_TRAFLY_NEWSLETTER_KEY")) {
        (None, None) => Ok(None),
        (Some(url), Some(key)) => Ok(Some(trafly_at(url, key)?)),
        (Some(_), None) => bail!("IDP_TRAFLY_URL needs IDP_TRAFLY_NEWSLETTER_KEY, the newsletter token made in Trafly"),
        (None, Some(_)) => bail!("IDP_TRAFLY_NEWSLETTER_KEY needs IDP_TRAFLY_URL, the Trafly it belongs to"),
    }
}

fn trafly_at(url: &str, key: &str) -> Result<Trafly> {
    let is_origin = reqwest::Url::parse(url).is_ok_and(|u| {
        let local = u.scheme() == "http" && u.host_str().is_some_and(is_loopback);
        (u.scheme() == "https" || local)
            && u.host_str().is_some()
            && u.username().is_empty()
            && u.path() == "/"
            && u.query().is_none()
            && u.fragment().is_none()
    });
    if !is_origin {
        bail!("IDP_TRAFLY_URL must be an https origin without a path (http only for localhost), such as 'https://trafly.app', got '{url}'");
    }
    if key.len() > TRAFLY_TOKEN_MAX || !key.bytes().all(|b| b.is_ascii_graphic()) {
        bail!("IDP_TRAFLY_NEWSLETTER_KEY must be at most {TRAFLY_TOKEN_MAX} printable characters without spaces");
    }
    Ok(Trafly { url: url.trim_end_matches('/').to_string(), token: key.to_string() })
}

fn is_loopback(host: &str) -> bool {
    host == "localhost" || host == "127.0.0.1"
}

fn signup_origin(vars: &Vars) -> Result<Option<String>> {
    let Some(origin) = vars.get("IDP_SIGNUP_ORIGIN").filter(|origin| !origin.is_empty()) else {
        return Ok(None);
    };
    // Compared as browsers send the Origin header: lower case, without the default port.
    let lowered = origin.to_ascii_lowercase();
    let (secure, authority) = match lowered.strip_prefix("https://") {
        Some(authority) => (true, authority),
        None => (false, lowered.strip_prefix("http://").unwrap_or_default()),
    };
    let (host, port) = match authority.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (authority, None),
    };
    let is_host = host
        .split('.')
        .all(|label| !label.is_empty() && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'));
    let default_port = if secure { "443" } else { "80" };
    let is_port = port.is_none_or(|port| port != default_port && port.parse::<u16>().is_ok_and(|port| port > 0));
    // Plain http only for a website on this machine: browsers count *.localhost as a secure context.
    let is_safe = secure || host == "localhost" || host.ends_with(".localhost");
    if is_host && is_port && is_safe {
        return Ok(Some(lowered));
    }
    bail!(
        "IDP_SIGNUP_ORIGIN must be an https origin (http only for localhost) without a path, a trailing dot or the default port, such as 'https://www.sovrain.app', got '{origin}'"
    )
}

fn require_terms(vars: &Vars) -> Result<bool> {
    let required = match vars.get("IDP_REQUIRE_TERMS") {
        None | Some("false") => false,
        Some("true") => true,
        Some(other) => bail!("IDP_REQUIRE_TERMS must be 'true' or 'false', got '{other}'"),
    };
    if required && vars.get("IDP_SIGNUP_ORIGIN").is_none() {
        bail!("IDP_REQUIRE_TERMS=true needs IDP_SIGNUP_ORIGIN: the current terms are read from that website");
    }
    Ok(required)
}

fn pow_ttl_minutes(raw: &str) -> Result<u64> {
    raw.strip_suffix('m')
        .and_then(|minutes| minutes.parse().ok())
        .with_context(|| format!("IDP_REGISTRATION_POW_TTL must be whole minutes such as '20m', got '{raw}'"))
}

fn built_in_license_keys() -> &'static str {
    if cfg!(debug_assertions) {
        return "";
    }
    crate::license::EMBEDDED_KEYS
}

fn license_keys(vars: &Vars, selfhost: bool, embedded: &str) -> Result<Vec<crate::license::PublicKey>> {
    let text = match vars.get("IDP_LICENSE_PUBLIC_KEYS") {
        Some(configured) if !selfhost || embedded.is_empty() => configured,
        _ => embedded,
    };
    let keys = crate::license::parse_keys(text)?;
    if selfhost && keys.is_empty() {
        bail!("the selfhost profile needs a license public key: this build has none built in, so set IDP_LICENSE_PUBLIC_KEYS");
    }
    Ok(keys)
}

fn listen(vars: &Vars) -> Result<SocketAddr> {
    let address: std::net::IpAddr = vars
        .or("SERVER_ADDRESS", "0.0.0.0")
        .parse()
        .context("SERVER_ADDRESS must be an IP address such as 127.0.0.1")?;
    Ok(SocketAddr::new(address, vars.parsed("SERVER_PORT", 8080u16)?))
}

fn data_dir(vars: &Vars, deployed: bool) -> Result<PathBuf> {
    if let Some(dir) = vars.get("IDP_DATABASE_DIRECTORY") {
        return Ok(PathBuf::from(dir));
    }
    if deployed {
        return Ok(PathBuf::from("/data"));
    }
    let home = vars.get("HOME").context(
        "HOME is not set, so the default data directory ~/.idp cannot be located; set IDP_DATABASE_DIRECTORY",
    )?;
    Ok(PathBuf::from(home).join(".idp"))
}

fn env_prefix(vars: &Vars) -> Result<String> {
    let prefix = vars.or("IDP_PREFIX", "");
    if prefix.chars().count() > ENV_PREFIX_MAX {
        bail!("IDP_PREFIX must be at most {ENV_PREFIX_MAX} characters, got '{prefix}'");
    }
    Ok(prefix)
}

fn base_url(vars: &Vars, qa: bool, required: bool, profile: &str) -> Result<String> {
    if required {
        return vars.required("IDP_BASE_URL", profile);
    }
    if qa {
        return Ok(QA_BASE_URL.to_string());
    }
    Ok(vars.or("IDP_BASE_URL", LOCAL_BASE_URL))
}

impl Smtp {
    fn from_vars(vars: &Vars, profile: &str) -> Result<Smtp> {
        Ok(Smtp {
            host: vars.required("IDP_SMTP_HOST", profile)?,
            port: vars.parsed("IDP_SMTP_PORT", 465)?,
            username: vars.required("IDP_SMTP_USERNAME", profile)?,
            password: vars.required("IDP_SMTP_PASSWORD", profile)?,
            ssl: vars.parsed("IDP_SMTP_SSL", true)?,
        })
    }
}

impl Tls {
    fn from_vars(vars: &Vars, qa: bool) -> Result<Tls> {
        let settle = vars.or("IDP_TLS_DNS_SETTLE_DELAY", "60s");
        let seconds: u64 = settle
            .trim_end_matches('s')
            .parse()
            .with_context(|| format!("IDP_TLS_DNS_SETTLE_DELAY must be whole seconds such as '60s', got '{settle}'"))?;
        Ok(Tls {
            port: 8443,
            acme_directory: vars.or(
                "IDP_TLS_ACME_DIRECTORY",
                "https://acme-v02.api.letsencrypt.org/directory",
            ),
            acme_contact: "mailto:contact@warsawdynamics.com".to_string(),
            dns_provider: if qa {
                "cloudns".to_string()
            } else {
                vars.or("IDP_TLS_DNS_PROVIDER", "cloudns")
            },
            dns_zone: vars.or("IDP_TLS_DNS_ZONE", if qa { "qa1.pl" } else { "" }),
            dns_settle_delay: Duration::from_secs(seconds),
            dns_server: match vars.get("IDP_TLS_DNS_SERVER") {
                Some(raw) => Some(
                    raw.parse()
                        .with_context(|| format!("IDP_TLS_DNS_SERVER must be '<ip>:<port>', got '{raw}'"))?,
                ),
                None => None,
            },
            cloudns: CloudNs {
                endpoint: vars.or("IDP_TLS_CLOUDNS_ENDPOINT", "https://api.cloudns.net"),
                auth_kind: vars.or("IDP_TLS_CLOUDNS_AUTH_KIND", "SUB_AUTH_ID"),
                auth_id: if qa {
                    vars.required("IDP_TLS_CLOUDNS_AUTH_ID", "qa")?
                } else {
                    vars.or("IDP_TLS_CLOUDNS_AUTH_ID", "")
                },
                password: if qa {
                    vars.required("IDP_TLS_CLOUDNS_PASSWORD", "qa")?
                } else {
                    vars.or("IDP_TLS_CLOUDNS_PASSWORD", "")
                },
            },
            ovh: Ovh {
                endpoint: vars.or("IDP_TLS_OVH_ENDPOINT", "https://eu.api.ovh.com/1.0"),
                app_key: vars.or("IDP_TLS_OVH_APP_KEY", ""),
                app_secret: vars.or("IDP_TLS_OVH_APP_SECRET", ""),
                consumer_key: vars.or("IDP_TLS_OVH_CONSUMER_KEY", ""),
            },
        })
    }
}

impl RayIdShape {
    fn from_vars(vars: &Vars) -> Result<RayIdShape> {
        let shape = RayIdShape {
            prefix: vars.or("IDP_ACCESS_RAY_ID_PREFIX", "rid-"),
            hash_length: ray_length(vars, "IDP_ACCESS_RAY_ID_HASH_LENGTH", 6)?,
            random_length: ray_length(vars, "IDP_ACCESS_RAY_ID_RANDOM_LENGTH", 10)?,
        };
        // The separator between the hash and the random part is the extra character.
        let minted = shape.prefix.len() + shape.hash_length + 1 + shape.random_length;
        if minted > RAY_ID_MAX {
            bail!(
                "the ray id settings would mint a {minted} character id, but an inbound ray id is only accepted up to {RAY_ID_MAX}: prefix=\"{}\" hash-length={} random-length={}",
                shape.prefix,
                shape.hash_length,
                shape.random_length
            );
        }
        Ok(shape)
    }
}

/// Zero means unset and takes the default, as in the Go original.
fn ray_length(vars: &Vars, name: &str, fallback: usize) -> Result<usize> {
    let value: i64 = vars.parsed(name, 0)?;
    if value == 0 {
        return Ok(fallback);
    }
    if !(1..=RAY_ID_MAX as i64).contains(&value) {
        bail!("{name} must be between 1 and {RAY_ID_MAX}, but was {value}");
    }
    Ok(value as usize)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vars(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    #[test]
    fn should_boot_locally_with_no_setup() {
        // given
        let env = vars(&[("HOME", "/home/dev")]);
        // when
        let cfg = Config::from_vars(&env).unwrap();
        // then
        assert_eq!(cfg.data_dir, PathBuf::from("/home/dev/.idp"));
        assert_eq!(cfg.mek, DEV_MEK);
        assert!(cfg.smtp.is_none() && cfg.tls.is_none() && cfg.csrf_secret.is_none());
        assert!(!cfg.cookies_secure && !cfg.trust_proxy && !cfg.dev);
        assert_eq!(cfg.base_url, LOCAL_BASE_URL);
        assert_eq!((cfg.node.region.as_str(), cfg.node.landing), ("local", true));
    }

    #[test]
    fn should_open_dev_surfaces_only_in_the_local_profile() {
        // given
        let env = vars(&[("HOME", "/h"), ("SPRING_PROFILES_ACTIVE", "local")]);
        // when
        let cfg = Config::from_vars(&env).unwrap();
        // then
        assert!(cfg.dev);
    }

    #[test]
    fn should_refuse_a_deployed_boot_without_the_mek() {
        // given
        let env = vars(&[("SPRING_PROFILES_ACTIVE", "prod,mek-env")]);
        // when
        let error = Config::from_vars(&env).unwrap_err().to_string();
        // then
        assert!(error.contains("IDP_SMTP_HOST") || error.contains("IDP_MEK"), "{error}");
    }

    #[test]
    fn should_read_the_qa_profile() {
        // given
        let env = vars(&[
            ("SPRING_PROFILES_ACTIVE", "qa"),
            ("IDP_MEK", "bWVr"),
            ("IDP_CSRF_SECRET", "s"),
            ("IDP_SMTP_HOST", "smtp.example"),
            ("IDP_SMTP_USERNAME", "idp@example"),
            ("IDP_SMTP_PASSWORD", "p"),
            ("IDP_TLS_CLOUDNS_AUTH_ID", "1"),
            ("IDP_TLS_CLOUDNS_PASSWORD", "x"),
            ("IDP_PREFIX", "[QA]"),
        ]);
        // when
        let cfg = Config::from_vars(&env).unwrap();
        // then
        assert_eq!(cfg.data_dir, PathBuf::from("/data"));
        assert_eq!(cfg.base_url, QA_BASE_URL);
        assert_eq!(cfg.mail_from, "idp@example");
        assert!(cfg.cookies_secure && !cfg.trust_proxy);
        let tls = cfg.tls.unwrap();
        assert_eq!(
            (tls.port, tls.dns_zone.as_str(), tls.dns_settle_delay),
            (8443, "qa1.pl", Duration::from_secs(60))
        );
        assert_eq!(cfg.smtp.unwrap().port, 465);
        assert_eq!(cfg.env_prefix, "[QA]");
    }

    #[test]
    fn should_read_the_organizations_left_out_of_statistics() {
        // given
        let listed = vars(&[("HOME", "/tmp"), ("IDP_STATS_EXCLUDED_ORGS", " sv, Acme-Test ,,demo ")]);
        // when
        let cfg = Config::from_vars(&listed).unwrap();
        // then
        assert_eq!(cfg.stats_excluded_orgs, ["sv", "acme-test", "demo"]);
        assert!(Config::from_vars(&vars(&[("HOME", "/tmp")])).unwrap().stats_excluded_orgs.is_empty());
    }

    #[test]
    fn should_read_the_newsletter_origin_and_key_together_or_not_at_all() {
        // given
        let with = |pairs: &[(&str, &str)]| {
            let mut all = vec![("HOME", "/tmp")];
            all.extend_from_slice(pairs);
            Config::from_vars(&vars(&all))
        };
        let key = ("IDP_TRAFLY_NEWSLETTER_KEY", "tft_news");
        // when
        let both = with(&[("IDP_TRAFLY_URL", "https://trafly.app/"), key]).unwrap();
        let local = with(&[("IDP_TRAFLY_URL", "http://127.0.0.1:4100"), key]).unwrap();
        let neither = with(&[]).unwrap();
        let refused = [
            with(&[("IDP_TRAFLY_URL", "https://trafly.app")]),
            with(&[key]),
            with(&[("IDP_TRAFLY_URL", "http://trafly.app"), key]),
            with(&[("IDP_TRAFLY_URL", "https://trafly.app/api"), key]),
            with(&[("IDP_TRAFLY_URL", "https://trafly.app:99999"), key]),
            with(&[("IDP_TRAFLY_URL", "https://trafly.app?x=1"), key]),
            with(&[("IDP_TRAFLY_URL", "https://trafly.app"), ("IDP_TRAFLY_NEWSLETTER_KEY", "a b")]),
        ];
        // then
        let newsletter = both.newsletter.unwrap();
        assert_eq!((newsletter.url.as_str(), newsletter.token.as_str()), ("https://trafly.app", "tft_news"));
        assert!(!format!("{newsletter:?}").contains("tft_news"));
        assert_eq!(local.newsletter.unwrap().url, "http://127.0.0.1:4100");
        assert!(neither.newsletter.is_none());
        assert!(refused.iter().all(|cfg| cfg.as_ref().is_err_and(|error| error.to_string().contains("IDP_TRAFLY"))));
    }

    #[test]
    fn should_read_the_analytics_proxy_and_refuse_a_plain_http_one() {
        // given
        let proxied = vars(&[("HOME", "/tmp"), ("IDP_ANALYTICS_URL", "https://www.sovrain.app/p/")]);
        let plain = vars(&[("HOME", "/tmp"), ("IDP_ANALYTICS_URL", "http://www.sovrain.app/p")]);
        // when
        let cfg = Config::from_vars(&proxied).unwrap();
        let refused = Config::from_vars(&plain);
        // then
        assert_eq!(cfg.analytics_url.as_deref(), Some("https://www.sovrain.app/p"));
        assert!(refused.unwrap_err().to_string().contains("IDP_ANALYTICS_URL"));
        assert_eq!(Config::from_vars(&vars(&[("HOME", "/tmp")])).unwrap().analytics_url, None);
    }

    #[test]
    fn should_read_the_signup_origin_as_browsers_send_it_and_refuse_what_they_never_send() {
        // given
        let signup_origin = |value: &str| Config::from_vars(&vars(&[("HOME", "/tmp"), ("IDP_SIGNUP_ORIGIN", value)]));
        let never_sent = [
            "https://www.sovrain.app/register/",
            "http://www.sovrain.app",
            "https://www.sovrain.app:443",
            "https://www.sovrain.app.",
            "https://a:b:c",
        ];
        // when
        let mixed_case = signup_origin("https://WWW.Sovrain.app").unwrap();
        let with_port = signup_origin("http://localhost:1414").unwrap();
        let refused: Vec<_> = never_sent.into_iter().map(signup_origin).collect();
        // then
        assert_eq!(mixed_case.signup_origin.as_deref(), Some("https://www.sovrain.app"));
        assert_eq!(with_port.signup_origin.as_deref(), Some("http://localhost:1414"));
        assert!(refused.iter().all(|cfg| cfg.as_ref().unwrap_err().to_string().contains("IDP_SIGNUP_ORIGIN")));
        assert_eq!(Config::from_vars(&vars(&[("HOME", "/tmp")])).unwrap().signup_origin, None);
    }

    #[test]
    fn should_refuse_required_terms_without_a_signup_origin() {
        // given
        let alone = vars(&[("HOME", "/tmp"), ("IDP_REQUIRE_TERMS", "true")]);
        let with_website = vars(&[
            ("HOME", "/tmp"),
            ("IDP_REQUIRE_TERMS", "true"),
            ("IDP_SIGNUP_ORIGIN", "https://www.sovrain.app"),
        ]);
        // when
        let refused = Config::from_vars(&alone).unwrap_err().to_string();
        let required = Config::from_vars(&with_website).unwrap();
        // then
        assert!(
            refused.contains("IDP_REQUIRE_TERMS") && refused.contains("IDP_SIGNUP_ORIGIN"),
            "{refused}"
        );
        assert!(required.require_terms);
    }

    #[test]
    fn should_refuse_an_unknown_require_terms_value() {
        // given
        let require_terms = |value: &str| Config::from_vars(&vars(&[("HOME", "/tmp"), ("IDP_REQUIRE_TERMS", value)]));
        // when
        let unset = Config::from_vars(&vars(&[("HOME", "/tmp")])).unwrap();
        let off = require_terms("false").unwrap();
        let refused = require_terms("yes").unwrap_err().to_string();
        // then
        assert!(!unset.require_terms && !off.require_terms);
        assert!(
            refused.contains("IDP_REQUIRE_TERMS") && refused.contains("'yes'"),
            "{refused}"
        );
    }

    #[test]
    fn should_trust_forwarded_addresses_only_when_the_deployment_says_it_is_behind_a_proxy() {
        // given
        let deployed = [
            ("SPRING_PROFILES_ACTIVE", "prod"),
            ("IDP_MEK", "bWVr"),
            ("IDP_CSRF_SECRET", "s"),
            ("IDP_BASE_URL", "https://sovrain.example"),
            ("IDP_SMTP_HOST", "smtp.example"),
            ("IDP_SMTP_USERNAME", "idp@example"),
            ("IDP_SMTP_PASSWORD", "p"),
        ];
        let behind_a_proxy = [deployed.as_slice(), &[("IDP_RATE_LIMIT_TRUST_PROXY", "true")]].concat();
        // when
        let direct = Config::from_vars(&vars(&deployed)).unwrap();
        let proxied = Config::from_vars(&vars(&behind_a_proxy)).unwrap();
        // then
        assert!(!direct.trust_proxy && proxied.trust_proxy);
    }

    const SELFHOST: [(&str, &str); 8] = [
        ("SPRING_PROFILES_ACTIVE", "selfhost"),
        ("IDP_LICENSE_PUBLIC_KEYS", "sv-dev:BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc="),
        ("IDP_MEK", "bWVr"),
        ("IDP_CSRF_SECRET", "s"),
        ("IDP_BASE_URL", "https://auth.example.com"),
        ("IDP_SMTP_HOST", "smtp.example"),
        ("IDP_SMTP_USERNAME", "idp@example"),
        ("IDP_SMTP_PASSWORD", "p"),
    ];

    #[test]
    fn should_license_organizations_in_prod_and_selfhost_only() {
        // given
        let prod = [&[("SPRING_PROFILES_ACTIVE", "prod")], &SELFHOST[1..]].concat();
        let local = [("SPRING_PROFILES_ACTIVE", "local"), ("IDP_DATABASE_DIRECTORY", "/tmp/idp")];
        // when
        let hosted = Config::from_vars(&vars(&prod)).unwrap();
        let selfhost = Config::from_vars(&vars(&SELFHOST)).unwrap();
        let development = Config::from_vars(&vars(&local)).unwrap();
        // then
        assert!(hosted.licensed && !hosted.selfhost);
        assert!(selfhost.licensed);
        assert!(!development.licensed);
    }

    #[test]
    fn should_run_as_cloud_in_dev_when_asked() {
        // given
        let cloud = vars(&[("HOME", "/h"), ("IDP_DEV_LICENSE_VARIANT", "cloud")]);
        let selfhost = vars(&[("HOME", "/h"), ("IDP_DEV_LICENSE_VARIANT", "selfhost")]);
        let unknown = vars(&[("HOME", "/h"), ("IDP_DEV_LICENSE_VARIANT", "onprem")]);
        // when
        let as_cloud = Config::from_vars(&cloud).unwrap();
        let as_selfhost = Config::from_vars(&selfhost).unwrap();
        let refused = Config::from_vars(&unknown).unwrap_err();
        let plain = Config::from_vars(&vars(&[("HOME", "/h")])).unwrap();
        // then
        assert!(as_cloud.licensed && !as_cloud.selfhost);
        assert_eq!(as_cloud.variant(), Some(Variant::Cloud));
        assert_eq!(as_selfhost.variant(), Some(Variant::SelfHosted));
        assert!(as_selfhost.licensed && !as_selfhost.selfhost && !as_selfhost.trust_proxy);
        assert!(refused.to_string().contains("IDP_DEV_LICENSE_VARIANT"), "{refused:#}");
        assert_eq!(plain.variant(), None);
    }

    #[test]
    fn should_ignore_the_dev_variant_under_a_deployed_profile() {
        // given
        let prod = vars(&[&[("SPRING_PROFILES_ACTIVE", "prod")], &SELFHOST[1..], &[("IDP_DEV_LICENSE_VARIANT", "selfhost")]].concat());
        let selfhost = vars(&[SELFHOST.as_slice(), &[("IDP_DEV_LICENSE_VARIANT", "cloud")]].concat());
        let qa = vars(&[
            ("SPRING_PROFILES_ACTIVE", "qa"),
            ("IDP_MEK", "bWVr"),
            ("IDP_CSRF_SECRET", "s"),
            ("IDP_SMTP_HOST", "smtp.example"),
            ("IDP_SMTP_USERNAME", "idp@example"),
            ("IDP_SMTP_PASSWORD", "p"),
            ("IDP_TLS_CLOUDNS_AUTH_ID", "1"),
            ("IDP_TLS_CLOUDNS_PASSWORD", "x"),
            ("IDP_DEV_LICENSE_VARIANT", "cloud"),
        ]);
        // when
        let hosted = Config::from_vars(&prod).unwrap();
        let own = Config::from_vars(&selfhost).unwrap();
        let tested = Config::from_vars(&qa).unwrap();
        // then
        assert_eq!(hosted.variant(), Some(Variant::Cloud));
        assert_eq!(own.variant(), Some(Variant::SelfHosted));
        assert!(!tested.licensed);
        assert_eq!(tested.variant(), None);
    }

    #[test]
    fn should_read_the_selfhost_profile_behind_a_reverse_proxy() {
        // given
        let env = vars(&SELFHOST);
        // when
        let cfg = Config::from_vars(&env).unwrap();
        // then
        assert!(cfg.selfhost && cfg.cookies_secure && cfg.trust_proxy && !cfg.dev);
        assert!(cfg.tls.is_none());
        assert_eq!(cfg.base_url, "https://auth.example.com");
        assert_eq!(cfg.data_dir, PathBuf::from("/data"));
        assert_eq!(cfg.license_check_url, DEFAULT_LICENSE_CHECK_URL);
        assert_eq!(cfg.listen.to_string(), "0.0.0.0:8080");
        assert!(Config::is_deployed(&env));
    }

    #[test]
    fn should_keep_the_built_in_license_keys_of_a_released_selfhost_build() {
        // given
        let embedded = "sv-2026:CAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg=";
        let env = vars(&SELFHOST);
        // when
        let released = license_keys(&Vars(&env), true, embedded).unwrap();
        let unreleased = license_keys(&Vars(&env), true, "").unwrap();
        let saas = license_keys(&Vars(&env), false, embedded).unwrap();
        // then
        assert_eq!(released.iter().map(|(kid, _)| kid.as_str()).collect::<Vec<_>>(), ["sv-2026"]);
        assert_eq!(unreleased.iter().map(|(kid, _)| kid.as_str()).collect::<Vec<_>>(), ["sv-dev"]);
        assert_eq!(saas.iter().map(|(kid, _)| kid.as_str()).collect::<Vec<_>>(), ["sv-dev"]);
    }

    #[test]
    fn should_refuse_selfhost_without_any_license_key() {
        // given
        let env = vars(&SELFHOST[..1].iter().chain(&SELFHOST[2..]).copied().collect::<Vec<_>>());
        // when
        let refused = Config::from_vars(&env).unwrap_err();
        // then
        assert!(refused.to_string().contains("needs a license public key"), "{refused:#}");
    }

    #[test]
    fn should_listen_on_the_configured_address() {
        // given
        let local = vars(&[SELFHOST.as_slice(), &[("SERVER_ADDRESS", "127.0.0.1"), ("SERVER_PORT", "9090")]].concat());
        let wrong = vars(&[SELFHOST.as_slice(), &[("SERVER_ADDRESS", "localhost")]].concat());
        // when
        let cfg = Config::from_vars(&local).unwrap();
        let refused = Config::from_vars(&wrong).unwrap_err();
        // then
        assert_eq!(cfg.listen.to_string(), "127.0.0.1:9090");
        assert!(refused.to_string().contains("SERVER_ADDRESS must be an IP address"), "{refused:#}");
    }

    #[test]
    fn should_require_secrets_and_base_url_in_selfhost() {
        // given
        let missing = |name: &str| vars(&SELFHOST.iter().copied().filter(|(key, _)| *key != name).collect::<Vec<_>>());
        // when
        let errors: Vec<String> = ["IDP_MEK", "IDP_CSRF_SECRET", "IDP_BASE_URL", "IDP_SMTP_HOST"]
            .iter()
            .map(|name| Config::from_vars(&missing(name)).unwrap_err().to_string())
            .collect();
        // then
        for (error, name) in errors.iter().zip(["IDP_MEK", "IDP_CSRF_SECRET", "IDP_BASE_URL", "IDP_SMTP_HOST"]) {
            assert!(error.contains(name), "{error}");
        }
    }

    #[test]
    fn should_keep_saas_profiles_unlicensed() {
        // given
        let env = vars(&[
            ("SPRING_PROFILES_ACTIVE", "prod"),
            ("IDP_MEK", "bWVr"),
            ("IDP_CSRF_SECRET", "s"),
            ("IDP_BASE_URL", "https://sovrain.example"),
            ("IDP_SMTP_HOST", "smtp.example"),
            ("IDP_SMTP_USERNAME", "idp@example"),
            ("IDP_SMTP_PASSWORD", "p"),
        ]);
        // when
        let cfg = Config::from_vars(&env).unwrap();
        // then
        assert!(!cfg.selfhost && cfg.tls.is_some());
    }

    #[test]
    fn should_keep_every_secret_out_of_the_debug_form() {
        // given
        let env = vars(&[
            ("SPRING_PROFILES_ACTIVE", "qa"),
            ("IDP_MEK", "bWVrLXNlY3JldA=="),
            ("IDP_CSRF_SECRET", "csrf-secret-value"),
            ("IDP_SMTP_HOST", "smtp.example"),
            ("IDP_SMTP_USERNAME", "idp@example"),
            ("IDP_SMTP_PASSWORD", "smtp-secret-value"),
            ("IDP_TLS_CLOUDNS_AUTH_ID", "cloudns-id-value"),
            ("IDP_TLS_CLOUDNS_PASSWORD", "cloudns-secret-value"),
            ("IDP_TLS_OVH_APP_KEY", "ovh-key-value"),
            ("IDP_TLS_OVH_APP_SECRET", "ovh-secret-value"),
            ("IDP_TLS_OVH_CONSUMER_KEY", "ovh-consumer-value"),
        ]);
        let cfg = Config::from_vars(&env).unwrap();
        // when
        let (plain, pretty) = (format!("{cfg:?}"), format!("{cfg:#?}"));
        // then
        for printed in [&plain, &pretty] {
            let leaked: Vec<&&str> = [
                "bWVrLXNlY3JldA==",
                "csrf-secret-value",
                "smtp-secret-value",
                "cloudns-id-value",
                "cloudns-secret-value",
                "ovh-key-value",
                "ovh-secret-value",
                "ovh-consumer-value",
            ]
            .iter()
            .filter(|secret| printed.contains(**secret))
            .collect();
            assert!(leaked.is_empty(), "{leaked:?} in {printed}");
        }
        assert!(
            plain.contains("mek: \"<redacted>\", csrf_secret: Some(\"<redacted>\")"),
            "{plain}"
        );
        assert!(plain.contains("smtp.example") && plain.contains("idp@example") && plain.contains("/data"));
        assert_eq!(plain.matches(REDACTED).count(), 8);
    }

    #[test]
    fn should_refuse_a_ray_id_longer_than_an_inbound_one_may_be() {
        // given
        let env = vars(&[("HOME", "/h"), ("IDP_ACCESS_RAY_ID_RANDOM_LENGTH", "60")]);
        // when
        let error = Config::from_vars(&env).unwrap_err().to_string();
        // then
        assert!(error.contains("would mint a 71 character id"), "{error}");
    }

    #[test]
    fn should_refuse_a_prefix_over_twenty_characters() {
        // given
        let env = vars(&[("HOME", "/h"), ("IDP_PREFIX", "[A VERY LONG ENVIRONMENT]")]);
        // when
        let error = Config::from_vars(&env).unwrap_err().to_string();
        // then
        assert!(error.contains("IDP_PREFIX must be at most 20 characters"), "{error}");
    }

    fn org_rate_limit(slug: &str, spec: &str, (capacity, seconds): (u32, u64)) -> OrgRateLimit {
        OrgRateLimit {
            slug: slug.into(),
            spec: spec.into(),
            capacity,
            period: Duration::from_secs(seconds),
        }
    }

    #[test]
    fn should_read_org_rate_limits() {
        // given
        let env = vars(&[
            ("HOME", "/tmp"),
            (
                "IDP_ORG_RATE_LIMITS",
                "sovrain-e2e: login=300/15m, mfa-verify=60/30s; acme: register=50/1h",
            ),
        ]);
        // when
        let cfg = Config::from_vars(&env).unwrap();
        // then
        assert_eq!(
            cfg.org_rate_limits,
            [
                org_rate_limit("sovrain-e2e", "login", (300, 900)),
                org_rate_limit("sovrain-e2e", "mfa-verify", (60, 30)),
                org_rate_limit("acme", "register", (50, 3600)),
            ]
        );
    }

    #[test]
    fn should_read_no_org_rate_limits_when_unset_or_blank() {
        // given
        let (unset, blank) = (
            vars(&[("HOME", "/tmp")]),
            vars(&[("HOME", "/tmp"), ("IDP_ORG_RATE_LIMITS", "  ")]),
        );
        // when
        let (unset, blank) = (Config::from_vars(&unset).unwrap(), Config::from_vars(&blank).unwrap());
        // then
        assert!(unset.org_rate_limits.is_empty() && blank.org_rate_limits.is_empty());
    }

    #[test]
    fn should_accept_an_org_rate_limit_for_a_slug_this_node_does_not_host() {
        // given
        let env = vars(&[("HOME", "/tmp"), ("IDP_ORG_RATE_LIMITS", "elsewhere: login=40/15m")]);
        // when
        let cfg = Config::from_vars(&env).unwrap();
        // then
        assert_eq!(cfg.org_rate_limits, [org_rate_limit("elsewhere", "login", (40, 900))]);
    }

    #[test]
    fn should_refuse_malformed_org_rate_limits() {
        // given
        let malformed = [
            ("sovrain-e2e login=3/15m", "sovrain-e2e login=3/15m"),
            ("Bad_Slug: login=3/15m", "Bad_Slug"),
            ("acme: login=0/15m", "login=0/15m"),
            ("acme: login=100001/15m", "login=100001/15m"),
            ("acme: login=3/0s", "login=3/0s"),
            ("acme: login=3/25h", "login=3/25h"),
            ("acme: login=3/3h", "login=3/3h"),
            ("acme: login=3/15d", "login=3/15d"),
            ("acme: login=3", "login=3"),
            ("acme: login=3/15m, login=4/15m", "login"),
            ("acme: login=3/15m; acme: register=1/1h", "acme"),
        ];
        for (raw, offending) in malformed {
            // when
            let env = vars(&[("HOME", "/tmp"), ("IDP_ORG_RATE_LIMITS", raw)]);
            let error = Config::from_vars(&env).unwrap_err().to_string();
            // then
            assert!(
                error.contains("IDP_ORG_RATE_LIMITS") && error.contains(offending),
                "{raw}: {error}"
            );
        }
    }

    #[test]
    fn should_read_rate_limits_for_the_landing_host() {
        // given
        let env = vars(&[
            ("HOME", "/tmp"),
            ("IDP_ORG_RATE_LIMITS", "@landing: register=50/1h; acme: login=40/15m"),
        ]);
        // when
        let cfg = Config::from_vars(&env).unwrap();
        // then
        assert_eq!(
            cfg.org_rate_limits,
            [
                org_rate_limit(LANDING_HOST, "register", (50, 3600)),
                org_rate_limit("acme", "login", (40, 900)),
            ]
        );
    }
}

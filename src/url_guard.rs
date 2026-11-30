//! Whether a URL supplied from outside is safe for THIS SERVER to connect to (SSRF guard), and how to
//! connect to exactly the addresses that were checked. Java: shared/UrlGuard, shared/NonRoutableAddresses.
//!
//! Users: SP metadata import (saml), SCIM base URL and client (scim), back-channel logout (oidc).
//! Every check resolves the host once; `Checked::pin` makes the HTTP client connect to those addresses and
//! to no others, which closes the resolve-twice (DNS rebinding) window the Java code documents as open.
//! The checks resolve names with the blocking system resolver: call them on the blocking pool.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};

use reqwest::{ClientBuilder, Url, redirect};

use crate::rules;

/// Why a URL was refused. `Display` is the Java message.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    #[error("Not a valid URL: {0}")]
    NotAUrl(String),
    #[error("URL must use https: {0}")]
    NotHttps(String),
    #[error("URL has no host: {0}")]
    NoHost(String),
    #[error("URL host cannot be resolved: {0}")]
    Unresolvable(String),
    #[error("URL host resolves to a non-routable address ({address}): {host}")]
    NonRoutable { address: IpAddr, host: String },
}

/// A URL that passed a check, with the addresses its host resolved to at that moment.
#[derive(Debug, Clone)]
pub struct Checked {
    url: Url,
    host: String,
    addresses: Vec<SocketAddr>,
}

impl Checked {
    /// The URL to request. Use this value, not the original string, so the client parses nothing anew.
    pub fn url(&self) -> &Url {
        &self.url
    }

    pub fn addresses(&self) -> &[SocketAddr] {
        &self.addresses
    }

    /// A client builder that connects only to the checked addresses (the host name still goes into SNI and
    /// the Host header), follows no redirect (a 302 must not walk around the check) and uses no proxy: a proxy
    /// named by `HTTPS_PROXY` would resolve the name itself and connect wherever that leads.
    pub fn pin(&self, builder: ClientBuilder) -> ClientBuilder {
        builder
            .redirect(redirect::Policy::none())
            .no_proxy()
            .resolve_to_addrs(&self.host, &self.addresses)
    }
}

/// Whether loopback is acceptable (Java NonRoutableAddresses.Loopback). A browser-made request may allow it;
/// a server-made one must not, because there loopback is precisely what the attack reaches for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Loopback {
    Reject,
    AllowForDevelopment,
}

/// Java UrlGuard.requireSafeUri: https, a host, and every address it resolves to publicly routable.
pub fn check(url: &str) -> Result<Checked, Refusal> {
    let target = resolve(url)?;
    strict(&target, url)?;
    Ok(target)
}

/// Java UrlGuard.requireSafeUriAllowingLoopback (SCIM), with Java's allowance left to development: there a
/// host resolving purely to loopback is allowed with any scheme, so an SP on the same machine works. Anywhere
/// else, and for every other host, the strict rules hold: on a server loopback is this node's own plain
/// listener and whatever else listens beside it.
pub fn check_for_scim(url: &str, loopback: Loopback) -> Result<Checked, Refusal> {
    let target = resolve(url)?;
    if loopback == Loopback::AllowForDevelopment && target.is_all_loopback() {
        return Ok(target);
    }
    strict(&target, url)?;
    Ok(target)
}

/// Java NonRoutableAddresses.rejectionReason (OIDC back-channel logout). Where the host points is reported
/// before how the URL is spelled; plain http is tolerated only for loopback under the development policy.
pub fn check_non_routable(url: &str, loopback: Loopback) -> Result<Checked, Refusal> {
    let target = resolve(url)?;
    let loopback_allowed = loopback == Loopback::AllowForDevelopment;
    let offending = target
        .ips()
        .find(|ip| !(loopback_allowed && ip.is_loopback()) && is_non_routable(*ip));
    let plain_loopback = loopback_allowed && target.is_all_loopback() && target.url.scheme() == "http";
    non_routable(&target, url, offending, plain_loopback)?;
    Ok(target)
}

rules! {
    fn strict(target: &Checked, url: &str) -> Result<(), Refusal> {
        https:    target.url.scheme() == "https"            => Refusal::NotHttps(url.to_string()),
        routable: target.ips().all(|ip| !is_restricted(ip)) => target.non_routable(is_restricted),
    }
}

rules! {
    fn non_routable(target: &Checked, url: &str, offending: Option<IpAddr>, plain_loopback: bool) -> Result<(), Refusal> {
        routable:          offending.is_none()                             => target.refuse(offending),
        https_or_loopback: target.url.scheme() == "https" || plain_loopback => Refusal::NotHttps(url.to_string()),
    }
}

impl Checked {
    fn ips(&self) -> impl Iterator<Item = IpAddr> + '_ {
        self.addresses.iter().map(|a| a.ip())
    }

    fn is_all_loopback(&self) -> bool {
        self.ips().all(|ip| ip.is_loopback())
    }

    fn non_routable(&self, is_refused: fn(IpAddr) -> bool) -> Refusal {
        self.refuse(self.ips().find(|ip| is_refused(*ip)))
    }

    fn refuse(&self, offending: Option<IpAddr>) -> Refusal {
        match offending {
            Some(address) => Refusal::NonRoutable {
                address,
                host: self.host.clone(),
            },
            None => Refusal::Unresolvable(self.host.clone()),
        }
    }
}

/// Parses as strictly as java.net.URI (the WHATWG parser would repair `https:///x` into host `x`, strip tabs
/// and turn `\` into `/`), then resolves the host once.
fn resolve(raw: &str) -> Result<Checked, Refusal> {
    let Some((scheme, rest)) = raw.split_once("://") else {
        return Err(match raw.contains(':') {
            true => Refusal::NoHost(raw.to_string()),
            false => Refusal::NotAUrl(raw.to_string()),
        });
    };
    let is_spelled_strictly = !scheme.is_empty()
        && scheme.bytes().all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b))
        && raw.bytes().all(|b| b.is_ascii_graphic() && b != b'\\');
    if !is_spelled_strictly {
        return Err(Refusal::NotAUrl(raw.to_string()));
    }
    if rest.is_empty() || rest.starts_with(['/', '?', '#']) {
        return Err(Refusal::NoHost(raw.to_string()));
    }
    let url = Url::parse(raw).map_err(|_| Refusal::NotAUrl(raw.to_string()))?;
    let host = match url.host_str() {
        Some(host) if !host.is_empty() => host.to_string(),
        _ => return Err(Refusal::NoHost(raw.to_string())),
    };
    let port = url.port_or_known_default().unwrap_or(443);
    let name = host.trim_start_matches('[').trim_end_matches(']');
    // An IPv4-mapped IPv6 address is judged, and connected to, as the IPv4 address it is.
    let addresses: Vec<SocketAddr> = (name, port)
        .to_socket_addrs()
        .map(|found| {
            found
                .map(|a| SocketAddr::new(a.ip().to_canonical(), a.port()))
                .collect()
        })
        .unwrap_or_default();
    if addresses.is_empty() {
        return Err(Refusal::Unresolvable(host));
    }
    Ok(Checked { url, host, addresses })
}

/// IANA special-purpose registries, as Java UrlGuard.RESTRICTED_RANGES.
/// https://www.iana.org/assignments/iana-ipv4-special-registry/
/// https://www.iana.org/assignments/iana-ipv6-special-registry/
const RESTRICTED_V4: &[(Ipv4Addr, u32)] = &[
    (Ipv4Addr::new(0, 0, 0, 0), 8),
    (Ipv4Addr::new(10, 0, 0, 0), 8),
    (Ipv4Addr::new(100, 64, 0, 0), 10),
    (Ipv4Addr::new(127, 0, 0, 0), 8),
    (Ipv4Addr::new(169, 254, 0, 0), 16),
    (Ipv4Addr::new(172, 16, 0, 0), 12),
    (Ipv4Addr::new(192, 0, 0, 0), 24),
    (Ipv4Addr::new(192, 0, 2, 0), 24),
    (Ipv4Addr::new(192, 31, 196, 0), 24),
    (Ipv4Addr::new(192, 52, 193, 0), 24),
    (Ipv4Addr::new(192, 88, 99, 0), 24),
    (Ipv4Addr::new(192, 168, 0, 0), 16),
    (Ipv4Addr::new(192, 175, 48, 0), 24),
    (Ipv4Addr::new(198, 18, 0, 0), 15),
    (Ipv4Addr::new(198, 51, 100, 0), 24),
    (Ipv4Addr::new(203, 0, 113, 0), 24),
    (Ipv4Addr::new(224, 0, 0, 0), 4),
    (Ipv4Addr::new(240, 0, 0, 0), 4),
];

const RESTRICTED_V6: &[(Ipv6Addr, u32)] = &[
    (Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0), 127),
    (Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, 0, 0), 96),
    (Ipv6Addr::new(0x64, 0xff9b, 1, 0, 0, 0, 0, 0), 48),
    (Ipv6Addr::new(0x100, 0, 0, 0, 0, 0, 0, 0), 64),
    (Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0), 23),
    (Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0), 16),
    (Ipv6Addr::new(0x2620, 0x4f, 0x8000, 0, 0, 0, 0, 0), 48),
    (Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7),
    (Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10),
    // Java InetAddress.isSiteLocalAddress for IPv6 (deprecated fec0::/10).
    (Ipv6Addr::new(0xfec0, 0, 0, 0, 0, 0, 0, 0), 10),
    (Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), 8),
];

/// Java UrlGuard.isRestricted. Expects a canonical address (IPv4-mapped IPv6 already unwrapped).
fn is_restricted(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => RESTRICTED_V4
            .iter()
            .any(|(net, bits)| in_range(v4.to_bits() as u128, net.to_bits() as u128, 32, *bits)),
        IpAddr::V6(v6) => RESTRICTED_V6
            .iter()
            .any(|(net, bits)| in_range(v6.to_bits(), net.to_bits(), 128, *bits)),
    }
}

/// Java NonRoutableAddresses.isNonRoutable: wildcard, loopback, link-local, site-local, multicast, CGNAT,
/// IPv6 unique-local. A shorter list than `is_restricted`, as in Java.
fn is_non_routable(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_unspecified()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_private()
                || v4.is_multicast()
                || in_range(v4.to_bits() as u128, 0x6440_0000, 32, 10)
        }
        IpAddr::V6(v6) => {
            let bits = v6.to_bits();
            v6.is_unspecified()
                || v6.is_loopback()
                || v6.is_multicast()
                || in_range(bits, 0xfe80 << 112, 128, 10)
                || in_range(bits, 0xfec0 << 112, 128, 10)
                || in_range(bits, 0xfc00 << 112, 128, 7)
        }
    }
}

fn in_range(address: u128, network: u128, width: u32, prefix_bits: u32) -> bool {
    (address ^ network) >> (width - prefix_bits) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn should_reject_urls_that_cannot_be_fetched_safely() {
        // given
        let urls = [
            "http://metadata.example.com/sp.xml", // plaintext
            "https://127.0.0.1/sp.xml",           // loopback
            "https://[::1]/sp.xml",               // loopback, IPv6
            "https://10.0.0.1/sp.xml",            // RFC 1918
            "https://192.168.1.1/sp.xml",
            "https://172.16.0.1/sp.xml",
            "https://169.254.169.254/sp.xml",   // cloud instance metadata
            "https://100.64.0.1/sp.xml",        // CGNAT
            "https://[fc00::1]/sp.xml",         // IPv6 unique-local
            "https://0.0.0.0/sp.xml",           // wildcard
            "https://192.0.2.1/sp.xml",         // documentation (TEST-NET-1)
            "https://198.18.0.1/sp.xml",        // benchmarking
            "https://240.0.0.1/sp.xml",         // reserved
            "https://[64:ff9b::1]/sp.xml",      // NAT64
            "https://[2002::1]/sp.xml",         // 6to4
            "https://[2001:0:1::1]/sp.xml",     // Teredo / IETF protocol block
            "https://[::ffff:10.0.0.1]/sp.xml", // IPv4-mapped private address
            "https://[fec0::1]/sp.xml",         // IPv6 site-local
            "https://0x7f.1/sp.xml",            // loopback in the spelling the WHATWG parser accepts
        ];
        // when
        let accepted: Vec<_> = urls.iter().filter(|u| check(u).is_ok()).collect();
        // then
        assert!(accepted.is_empty(), "accepted: {accepted:?}");
    }

    #[test]
    fn should_allow_routable_public_addresses() {
        // given
        let urls = [
            "https://8.8.8.8/sp.xml",
            "https://1.1.1.1/metadata",
            "https://[2606:4700:4700::1111]/metadata",
        ];
        // when
        let verdicts: Vec<_> = urls.iter().map(|u| check(u).map(|_| ())).collect();
        // then
        assert_eq!(verdicts, [Ok(()), Ok(()), Ok(())]);
    }

    #[test]
    fn should_reject_a_url_with_no_host() {
        // given
        let url = "https:///sp.xml";
        // when
        let refusal = check(url).unwrap_err();
        // then
        assert!(refusal.to_string().contains("no host"), "{refusal}");
        assert!(matches!(
            check_non_routable(url, Loopback::Reject),
            Err(Refusal::NoHost(_))
        ));
    }

    #[test]
    fn should_reject_what_java_uri_would_not_parse() {
        // given
        let urls = [
            "https://exa mple.com/",
            "https://example.com\\@10.0.0.1/",
            "https://exam\tple.com/",
            "example.com",
            "",
        ];
        // when
        let refusals: Vec<_> = urls.iter().map(|u| check(u).unwrap_err()).collect();
        // then
        assert!(
            refusals.iter().all(|r| matches!(r, Refusal::NotAUrl(_))),
            "{refusals:?}"
        );
    }

    #[test]
    fn should_reject_a_host_that_does_not_resolve() {
        // given
        let url = "https://no-such-host.invalid/sp.xml";
        // when
        let refusal = check(url).unwrap_err();
        // then
        assert_eq!(refusal.to_string(), "URL host cannot be resolved: no-such-host.invalid");
        assert_eq!(check_non_routable(url, Loopback::Reject).unwrap_err(), refusal);
    }

    #[test]
    fn should_allow_any_scheme_for_loopback_hosts_in_the_scim_variant_in_development_only() {
        // given
        let urls = [
            "http://localhost:8081/scim/v2",
            "http://127.0.0.1:8081/scim/v2",
            "https://localhost/scim/v2",
            "https://[::1]/internal/orgs",
        ];
        // when
        let verdicts_under = |loopback| -> Vec<bool> {
            let checked = urls.iter().map(|u| check_for_scim(u, loopback));
            checked.map(|verdict| verdict.is_ok()).collect()
        };
        // then
        assert_eq!(verdicts_under(Loopback::AllowForDevelopment), [true; 4]);
        assert_eq!(verdicts_under(Loopback::Reject), [false; 4]);
    }

    #[test]
    fn should_keep_strict_rules_for_non_loopback_hosts_in_the_scim_variant() {
        // given
        let urls = [
            "http://8.8.8.8/scim/v2",          // http stays loopback-only
            "https://10.0.0.1/scim/v2",        // private ranges stay blocked
            "https://169.254.169.254/scim/v2", // cloud instance metadata stays blocked
        ];
        // when
        let accepted: Vec<_> = urls
            .iter()
            .filter(|u| check_for_scim(u, Loopback::AllowForDevelopment).is_ok())
            .collect();
        // then
        assert!(accepted.is_empty(), "accepted: {accepted:?}");
    }

    #[test]
    fn should_name_the_address_and_the_host_in_the_refusal() {
        // given
        let url = "https://169.254.169.254/latest/meta-data/";
        // when
        let strict = check(url).unwrap_err();
        let lenient = check_non_routable(url, Loopback::Reject).unwrap_err();
        // then
        let expected = "URL host resolves to a non-routable address (169.254.169.254): 169.254.169.254";
        assert_eq!(
            (strict.to_string(), lenient.to_string()),
            (expected.into(), expected.into())
        );
        assert_eq!(
            check("http://8.8.8.8/x").unwrap_err().to_string(),
            "URL must use https: http://8.8.8.8/x"
        );
    }

    #[test]
    fn should_reject_every_private_range_and_loopback_under_the_strict_policy() {
        // given
        let urls = [
            "https://10.0.0.1/x",
            "https://172.16.0.1/x",
            "https://192.168.1.1/x",
            "https://100.64.0.1/x",
            "https://[fd00::1]/x",
            "https://127.0.0.1/x",
            "https://localhost/x",
        ];
        // when
        let accepted: Vec<_> = urls
            .iter()
            .filter(|u| check_non_routable(u, Loopback::Reject).is_ok())
            .collect();
        // then
        assert!(accepted.is_empty(), "accepted: {accepted:?}");
    }

    #[test]
    fn should_allow_loopback_only_under_the_development_policy() {
        // given
        let urls = ["http://localhost:8080/logout/backchannel", "http://127.0.0.1:8080/x"];
        // when
        let verdicts: Vec<_> = urls
            .iter()
            .map(|u| check_non_routable(u, Loopback::AllowForDevelopment).map(|_| ()))
            .collect();
        // then
        assert_eq!(verdicts, [Ok(()), Ok(())]);
    }

    #[test]
    fn should_still_reject_everything_else_under_the_development_policy() {
        // given: the development exception is for loopback, not for "http is fine now"
        let dev = Loopback::AllowForDevelopment;
        // when
        let metadata = check_non_routable("http://169.254.169.254/", dev);
        let private_host = check_non_routable("https://10.0.0.1/x", dev);
        let plain_remote = check_non_routable("http://8.8.8.8/x", dev);
        // then
        assert!(matches!(metadata, Err(Refusal::NonRoutable { .. })));
        assert!(matches!(private_host, Err(Refusal::NonRoutable { .. })));
        assert!(matches!(plain_remote, Err(Refusal::NotHttps(_))));
    }

    #[test]
    fn should_hand_out_the_checked_addresses_for_pinning() {
        // given
        let checked = check("https://8.8.8.8:8443/sp.xml").unwrap();
        // when
        let client = checked.pin(reqwest::Client::builder()).build();
        // then
        assert_eq!(checked.addresses(), ["8.8.8.8:8443".parse().unwrap()]);
        assert_eq!(checked.url().as_str(), "https://8.8.8.8:8443/sp.xml");
        assert!(client.is_ok());
    }
}

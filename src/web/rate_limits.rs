//! Token-bucket rate limits: the specs, which routes spend from them, and the in-memory buckets.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use anyhow::{Result, bail};

use crate::config::OrgRateLimit;
use crate::crypto;

/// (name, capacity, refill period in seconds): `capacity` tokens come back all at once every period.
#[rustfmt::skip]
pub(super) const RATE_SPECS: &[(&str, u32, u64)] = &[
    // Guards password verification: unlimited attempts would allow guessing and a bcrypt CPU-exhaustion DoS.
    ("login", 20, 900), ("login-identifier", 20, 900), ("login-ceiling", 300, 900),
    ("password-reset", 20, 900), ("password-reset-identifier", 5, 900),
    ("reset-password", 20, 900), ("register", 10, 3600), ("accept-invite", 60, 3600),
    ("slug-check", 120, 900), ("resume", 10, 3600), ("verify-code", 10, 3600),
    // Charged per invitation email, not per request.
    ("invite", 200, 3600),
    ("mfa-verify", 60, 900), ("mfa-enroll", 60, 3600), ("mfa-enroll-ceiling", 600, 3600),
    // Spent from the second-step handler, keyed by the pending sign-in rather than the address.
    ("mfa-pending", 5, 300),
    ("oidc-authorize", 300, 60), ("oidc-token", 300, 60), ("oidc-device", 20, 60), ("oidc-revoke", 30, 60),
    ("device-code", 10, 300), ("api", 600, 60), ("oidc-userinfo", 600, 60), ("oidc-logout", 120, 60),
    ("oidc-register", 60, 3600),
    ("saml", 300, 60), ("delegation-choose", 120, 60), ("delegation-verify", 60, 900),
    ("delegation-people", 120, 60), ("delegation-write", 30, 300), ("delegation-admin-write", 300, 300),
    // Each upload decodes an image of up to 40 megapixels.
    ("photo-upload", 10, 600),
];

/// Route → spec, bucketed per client address. Keys are `METHOD route-pattern`, as the router declares them.
#[rustfmt::skip]
pub(super) const ADDRESS_LIMITS: &[(&str, &str)] = &[
    ("POST /register", "register"), ("GET /register/challenge", "register"), ("GET /register/slug", "slug-check"),
    ("GET /register/json", "slug-check"), ("POST /register/json", "register"),
    ("POST /accept-invite", "accept-invite"), ("POST /restore-email", "resume"), ("POST /verify-email", "verify-code"),
    ("POST /login", "login"), ("POST /profile/password", "login"), ("POST /profile/delete", "login"),
    ("POST /login/verify", "mfa-verify"), ("POST /login/reset", "password-reset"),
    ("POST /login/reset/code", "mfa-verify"), ("POST /login/reset/password", "reset-password"),
    ("POST /login/verify/lost", "password-reset"), ("POST /login/recover/begin", "mfa-enroll"),
    ("POST /login/recover/confirm", "mfa-enroll"),
    ("GET /oidc/authorize", "oidc-authorize"), ("POST /oidc/authorize", "oidc-authorize"),
    ("POST /oidc/token", "oidc-token"),
    ("POST /oidc/device_authorization", "oidc-device"), ("POST /oidc/revoke", "oidc-revoke"),
    ("POST /device", "device-code"), ("GET /oidc/userinfo", "oidc-userinfo"), ("POST /oidc/userinfo", "oidc-userinfo"),
    ("GET /oidc/logout", "oidc-logout"), ("POST /oidc/logout", "oidc-logout"), ("POST /oidc/logout/confirm", "oidc-logout"),
    ("POST /oidc/register", "oidc-register"), ("GET /oidc/register", "oidc-register"),
    ("DELETE /oidc/register", "oidc-register"),
    ("GET /saml/{appSlug}/sso", "saml"), ("POST /saml/{appSlug}/sso", "saml"),
    ("GET /saml/{appSlug}/logout", "saml"), ("POST /saml/{appSlug}/logout", "saml"),
    ("GET /delegation/choose", "delegation-choose"), ("POST /delegation/choose", "delegation-choose"),
    ("POST /delegation/choose/verify", "delegation-verify"),
];

/// Route → spec, bucketed per signed-in person (per address when nobody is signed in).
#[rustfmt::skip]
pub(super) const PERSON_LIMITS: &[(&str, &str)] = &[
    ("GET /profile/delegations/people", "delegation-people"), ("GET /admin/delegations/people", "delegation-people"),
    ("POST /profile/delegations", "delegation-write"), ("POST /profile/delegations/{id}/revoke", "delegation-write"),
    ("POST /profile/delegations/{id}/stop", "delegation-write"), ("POST /admin/delegations", "delegation-admin-write"),
    ("POST /admin/delegations/{id}/approve", "delegation-admin-write"), ("POST /admin/delegations/{id}/reject", "delegation-admin-write"),
    ("POST /admin/delegations/{id}/revoke", "delegation-admin-write"), ("POST /admin/delegations/bulk", "delegation-admin-write"),
    ("POST /admin/delegations/revoke-all", "delegation-admin-write"),
    ("POST /profile/photo", "photo-upload"), ("POST /admin/users/{id}/photo", "photo-upload"),
    ("POST /profile/security/totp", "mfa-enroll"), ("POST /profile/security/totp/confirm", "mfa-enroll"),
    ("POST /profile/security/factors/remove", "mfa-enroll"), ("POST /profile/security/keys", "mfa-enroll"),
    ("POST /profile/security/keys/confirm", "mfa-enroll"), ("POST /profile/security/passkeys", "mfa-enroll"),
    ("POST /profile/security/backup-codes", "mfa-enroll"), ("POST /profile/security/backup-codes/confirm", "mfa-enroll"),
    ("POST /login/enrol/totp", "mfa-enroll"), ("POST /login/enrol/totp/confirm", "mfa-enroll"),
    ("POST /login/enrol/keys", "mfa-enroll"), ("POST /login/enrol/keys/confirm", "mfa-enroll"),
    ("POST /login/enrol/passkeys", "mfa-enroll"),
];

/// Routes that are also bucketed per identifier typed into the form, so one account cannot be ground from
/// many addresses.
#[rustfmt::skip]
pub(super) const IDENTIFIER_LIMITED: &[(&str, &str)] = &[
    ("POST /login", "login-identifier"), ("POST /login/reset", "password-reset-identifier"),
];
#[rustfmt::skip]
pub(super) const CEILING_LIMITS: &[(&str, &str)] = &[
    ("POST /login", "login-ceiling"),
    ("POST /profile/security/totp", "mfa-enroll-ceiling"), ("POST /profile/security/totp/confirm", "mfa-enroll-ceiling"),
    ("POST /profile/security/factors/remove", "mfa-enroll-ceiling"), ("POST /profile/security/keys", "mfa-enroll-ceiling"),
    ("POST /profile/security/keys/confirm", "mfa-enroll-ceiling"), ("POST /profile/security/passkeys", "mfa-enroll-ceiling"),
    ("POST /profile/security/backup-codes", "mfa-enroll-ceiling"),
    ("POST /profile/security/backup-codes/confirm", "mfa-enroll-ceiling"),
    ("POST /login/enrol/totp", "mfa-enroll-ceiling"), ("POST /login/enrol/totp/confirm", "mfa-enroll-ceiling"),
    ("POST /login/enrol/keys", "mfa-enroll-ceiling"), ("POST /login/enrol/keys/confirm", "mfa-enroll-ceiling"),
    ("POST /login/enrol/passkeys", "mfa-enroll-ceiling"),
];
const MAX_BUCKETS: usize = 10_000;
const BUCKET_IDLE: Duration = Duration::from_secs(2 * 3600);

struct Bucket {
    tokens: u32,
    refilled: Instant,
    used: Instant,
}

/// Token buckets by `<spec>:<client>`, or `<spec>@<slug>:<client>` for an organization with its own rate.
/// Handlers spend from named specs too (`mfa-pending`, `invite`).
#[derive(Default)]
pub struct RateLimits {
    buckets: Mutex<HashMap<String, Bucket>>,
    overrides: HashMap<(String, String), Rate>,
    listed: Vec<OrgRateLimit>,
}

struct Draw {
    key: String,
    rate: Rate,
}

#[derive(Clone, Copy, Debug, PartialEq)]
struct Rate {
    capacity: u32,
    period: Duration,
}

fn default_rate(spec: &str) -> Rate {
    let (_, capacity, period) = *RATE_SPECS
        .iter()
        .find(|(name, _, _)| *name == spec)
        .unwrap_or_else(|| panic!("unknown rate-limit spec: {spec}"));
    Rate {
        capacity,
        period: Duration::from_secs(period),
    }
}

fn settable_specs() -> impl Iterator<Item = &'static str> {
    ADDRESS_LIMITS
        .iter()
        .chain(IDENTIFIER_LIMITED)
        .chain(CEILING_LIMITS)
        .map(|(_, spec)| *spec)
}

impl RateLimits {
    pub fn new(overrides: &[OrgRateLimit]) -> Result<RateLimits> {
        if let Some(unsettable) = overrides
            .iter()
            .find(|limit| !settable_specs().any(|spec| spec == limit.spec))
        {
            let mut settable: Vec<&str> = settable_specs().collect();
            settable.sort_unstable();
            settable.dedup();
            bail!(
                "IDP_ORG_RATE_LIMITS: '{}' for '{}' cannot be set per organization, only: {}",
                unsettable.spec,
                unsettable.slug,
                settable.join(", ")
            );
        }
        let rates = overrides.iter().map(|limit| {
            let rate = Rate {
                capacity: limit.capacity,
                period: limit.period,
            };
            ((limit.slug.clone(), limit.spec.clone()), rate)
        });
        Ok(RateLimits {
            buckets: Mutex::default(),
            overrides: rates.collect(),
            listed: overrides.to_vec(),
        })
    }

    pub fn overrides(&self) -> &[OrgRateLimit] {
        &self.listed
    }

    /// Takes one token; false when the bucket is empty.
    pub fn try_consume(&self, spec: &str, client: &str) -> bool {
        self.take(&self.draw(spec, None, client), 1, Instant::now())
    }

    pub fn try_consume_in(&self, org: &str, spec: &str, client: &str) -> bool {
        self.take(&self.draw(spec, Some(org), client), 1, Instant::now())
    }

    /// Takes `cost` tokens, all or none (Java `Bucket.tryConsume(n)`); a cost of 0 always passes.
    pub fn try_consume_many(&self, spec: &str, client: &str, cost: u32) -> bool {
        cost == 0 || self.take(&self.draw(spec, None, client), cost, Instant::now())
    }

    /// Whether a token is left, without taking it (Java `getAvailableTokens() >= 1`).
    pub fn is_available(&self, spec: &str, client: &str) -> bool {
        let draw = self.draw(spec, None, client);
        let buckets = self.buckets.lock().expect("rate limit lock");
        buckets
            .get(&draw.key)
            .is_none_or(|bucket| bucket.tokens > 0 || bucket.refilled.elapsed() >= draw.rate.period)
    }

    #[cfg(test)]
    fn try_consume_at(&self, spec: &str, client: &str, now: Instant) -> bool {
        self.take(&self.draw(spec, None, client), 1, now)
    }

    fn draw(&self, spec: &str, org: Option<&str>, client: &str) -> Draw {
        let own = org.and_then(|slug| Some((slug, *self.overrides.get(&(slug.to_string(), spec.to_string()))?)));
        match own {
            Some((slug, rate)) => Draw {
                key: format!("{spec}@{slug}:{client}"),
                rate,
            },
            None => Draw {
                key: format!("{spec}:{client}"),
                rate: default_rate(spec),
            },
        }
    }

    pub fn give_back(&self, org: &str, spec: &str, client: &str) {
        self.restore(&self.draw(spec, Some(org), client));
    }

    fn restore(&self, draw: &Draw) {
        let mut buckets = self.buckets.lock().expect("rate limit lock");
        if let Some(bucket) = buckets.get_mut(&draw.key) {
            bucket.tokens = (bucket.tokens + 1).min(draw.rate.capacity);
        }
    }

    fn take(&self, draw: &Draw, cost: u32, now: Instant) -> bool {
        let (key, rate) = (draw.key.as_str(), draw.rate);
        let mut buckets = self.buckets.lock().expect("rate limit lock");
        // Room is made only for a new client: a known one keeps its bucket however full the map is.
        let is_full = buckets.len() >= MAX_BUCKETS && !buckets.contains_key(key);
        if is_full {
            buckets.retain(|_, bucket| now.duration_since(bucket.used) < BUCKET_IDLE);
        }
        if is_full && buckets.len() >= MAX_BUCKETS {
            evict_least_recently_used(&mut buckets);
        }
        let bucket = buckets.entry(key.to_string()).or_insert(Bucket {
            tokens: rate.capacity,
            refilled: now,
            used: now,
        });
        let period = rate.period.as_secs();
        let periods = (now.duration_since(bucket.refilled).as_secs() / period) as u32;
        if periods > 0 {
            bucket.tokens = rate.capacity;
            bucket.refilled += Duration::from_secs(period * periods as u64);
        }
        bucket.used = now;
        if bucket.tokens < cost {
            return false;
        }
        bucket.tokens -= cost;
        true
    }
}

/// Drops the tenth of the buckets used longest ago. Never the whole map: that would hand every client a full
/// bucket again, and whoever can fill the map could do it at will.
fn evict_least_recently_used(buckets: &mut HashMap<String, Bucket>) {
    let mut used: Vec<Instant> = buckets.values().map(|bucket| bucket.used).collect();
    let (_, newest_evicted, _) = used.select_nth_unstable(MAX_BUCKETS / 10);
    let cutoff = *newest_evicted;
    buckets.retain(|_, bucket| bucket.used > cutoff);
}

/// The bucket of an identifier typed into a form: a fixed-size digest, so the key's size is not the caller's.
pub fn identifier_bucket(slug: &str, identifier: &str) -> String {
    let digest = crypto::sha256(identifier.to_lowercase().as_bytes());
    format!("id:{slug}:{}", crypto::hex(&digest[..16]))
}

/// A HEAD request runs the GET handler, so it spends the GET route's limit.
pub(super) fn spec_for(table: &'static [(&str, &str)], route: &str) -> Option<&'static str> {
    let as_get = route.strip_prefix("HEAD ").map(|pattern| format!("GET {pattern}"));
    let route = as_get.as_deref().unwrap_or(route);
    table.iter().find(|(key, _)| *key == route).map(|(_, spec)| *spec)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::LANDING_HOST;

    #[test]
    fn should_refill_a_bucket_all_at_once_after_its_period() {
        // given: mfa-pending is 5 per 5 minutes
        let (limits, start) = (RateLimits::default(), Instant::now());
        // when
        let first_six: Vec<bool> = (0..6)
            .map(|_| limits.try_consume_at("mfa-pending", "p1", start))
            .collect();
        let just_before = limits.try_consume_at("mfa-pending", "p1", start + Duration::from_secs(299));
        let after = limits.try_consume_at("mfa-pending", "p1", start + Duration::from_secs(300));
        let other_client = limits.try_consume_at("mfa-pending", "p2", start);
        // then
        assert_eq!(first_six, [true, true, true, true, true, false]);
        assert_eq!((just_before, after, other_client), (false, true, true));
    }

    #[test]
    fn should_evict_the_least_recently_used_buckets_and_keep_an_exhausted_one() {
        // given: an emptied bucket, then enough other clients to fill the map, each a millisecond later
        let (limits, start) = (RateLimits::default(), Instant::now());
        let at = |millis: usize| start + Duration::from_millis(millis as u64);
        (0..5).for_each(|_| assert!(limits.try_consume_at("mfa-pending", "attacker", at(0))));
        for client in 1..MAX_BUCKETS {
            limits.try_consume_at("login", &format!("c{client}"), at(client));
        }
        assert!(!limits.try_consume_at("mfa-pending", "attacker", at(MAX_BUCKETS)));
        // when: one more client arrives at a full map
        limits.try_consume_at("login", "one-more", at(MAX_BUCKETS + 1));
        // then: the oldest tenth is gone, the rest - and the emptied bucket that was just used - stay
        let size = limits.buckets.lock().unwrap().len();
        assert_eq!(size, MAX_BUCKETS - MAX_BUCKETS / 10);
        assert!(!limits.try_consume_at("mfa-pending", "attacker", at(MAX_BUCKETS + 2)));
        let buckets = limits.buckets.lock().unwrap();
        assert!(!buckets.contains_key("login:c1") && buckets.contains_key("login:c9999"));
    }

    #[test]
    fn should_key_an_identifier_bucket_by_a_digest_of_fixed_size() {
        // given
        let huge = "A".repeat(60_000);
        // when
        let (long, mixed, lower, other_org) = (
            identifier_bucket("acme", &huge),
            identifier_bucket("acme", "Ada@X.io"),
            identifier_bucket("acme", "ada@x.io"),
            identifier_bucket("beta", "ada@x.io"),
        );
        // then
        assert_eq!(long.len(), "id:acme:".len() + 32);
        assert_eq!(mixed, lower);
        assert_ne!(lower, other_org);
    }

    #[test]
    fn should_know_every_spec_a_route_names() {
        // given
        let named = ADDRESS_LIMITS
            .iter()
            .chain(PERSON_LIMITS)
            .chain(CEILING_LIMITS)
            .map(|(_, spec)| *spec);
        // when
        let unknown: Vec<&str> = named
            .filter(|spec| !RATE_SPECS.iter().any(|(name, _, _)| name == spec))
            .collect();
        // then
        assert!(unknown.is_empty(), "{unknown:?}");
        assert!(
            IDENTIFIER_LIMITED
                .iter()
                .all(|(route, spec)| spec_for(ADDRESS_LIMITS, route).is_some()
                    && RATE_SPECS.iter().any(|(name, _, _)| name == spec))
        );
        assert_eq!(
            (
                spec_for(ADDRESS_LIMITS, "POST /saml/{appSlug}/sso"),
                spec_for(ADDRESS_LIMITS, "GET /login")
            ),
            (Some("saml"), None)
        );
        assert_eq!(
            (
                spec_for(ADDRESS_LIMITS, "HEAD /oidc/register"),
                spec_for(ADDRESS_LIMITS, "HEAD /login")
            ),
            (Some("oidc-register"), None)
        );
    }

    fn limits_with(listed: &[(&str, &str, (u32, u64))]) -> RateLimits {
        let overrides: Vec<OrgRateLimit> = listed
            .iter()
            .map(|(slug, spec, (capacity, seconds))| OrgRateLimit {
                slug: slug.to_string(),
                spec: spec.to_string(),
                capacity: *capacity,
                period: Duration::from_secs(*seconds),
            })
            .collect();
        RateLimits::new(&overrides).unwrap()
    }

    #[test]
    fn should_keep_the_shared_bucket_for_an_org_without_override() {
        // given
        let limits = limits_with(&[("e2e", "login", (30, 900))]);
        // when
        let acme: Vec<bool> = (0..20)
            .map(|_| limits.try_consume_in("acme", "login", "1.2.3.4"))
            .collect();
        let landing = limits.try_consume("login", "1.2.3.4");
        // then
        assert!(acme.iter().all(|taken| *taken));
        assert!(!landing, "acme spends the bucket every org without an override shares");
    }

    #[test]
    fn should_spend_an_overridden_org_from_its_own_bucket() {
        // given
        let limits = limits_with(&[("e2e", "login", (30, 900))]);
        // when
        let e2e: Vec<bool> = (0..31)
            .map(|_| limits.try_consume_in("e2e", "login", "1.2.3.4"))
            .collect();
        let acme = limits.try_consume_in("acme", "login", "1.2.3.4");
        // then
        assert!(e2e[..30].iter().all(|taken| *taken) && !e2e[30]);
        assert!(acme, "e2e spent nothing of the shared bucket");
    }

    #[test]
    fn should_refill_an_overridden_bucket_after_its_own_period() {
        // given
        let (limits, start) = (limits_with(&[("e2e", "login", (2, 60))]), Instant::now());
        let draw = limits.draw("login", Some("e2e"), "1.2.3.4");
        (0..2).for_each(|_| assert!(limits.take(&draw, 1, start)));
        // when
        let just_before = limits.take(&draw, 1, start + Duration::from_secs(59));
        let after = limits.take(&draw, 1, start + Duration::from_secs(60));
        // then
        assert_eq!((just_before, after), (false, true));
    }

    #[test]
    fn should_tighten_a_limit_below_the_default() {
        // given
        let limits = limits_with(&[("e2e", "login", (2, 900))]);
        // when
        let taken: Vec<bool> = (0..3)
            .map(|_| limits.try_consume_in("e2e", "login", "1.2.3.4"))
            .collect();
        // then
        assert_eq!(taken, [true, true, false]);
    }

    #[test]
    fn should_refuse_an_override_that_is_not_set_per_org() {
        // given
        let refused = ["mfa-pending", "invite", "nope"];
        for spec in refused {
            let overrides = [OrgRateLimit {
                slug: "e2e".into(),
                spec: spec.into(),
                capacity: 1,
                period: Duration::from_secs(60),
            }];
            // when
            let error = RateLimits::new(&overrides)
                .err()
                .map(|error| error.to_string())
                .unwrap_or_default();
            // then
            assert!(
                error.contains(spec) && error.contains("e2e") && error.contains("login-identifier"),
                "{error}"
            );
        }
    }

    #[test]
    fn should_give_back_a_spent_token_but_never_above_capacity() {
        // given
        let (limits, start) = (RateLimits::default(), Instant::now());
        let draw = limits.draw("login", None, "1.2.3.4");
        (0..20).for_each(|_| assert!(limits.take(&draw, 1, start)));
        // when
        limits.restore(&draw);
        let after_give_back = limits.take(&draw, 1, start);
        let refilled = limits.take(&draw, 1, start + Duration::from_secs(900));
        limits.restore(&draw);
        let full: Vec<bool> = (0..21)
            .map(|_| limits.take(&draw, 1, start + Duration::from_secs(900)))
            .collect();
        // then
        assert!(after_give_back && refilled);
        assert_eq!(full.iter().filter(|taken| **taken).count(), 20);
    }

    #[test]
    fn should_not_make_a_bucket_when_giving_back_to_one_that_is_gone() {
        // given
        let limits = RateLimits::default();
        // when
        limits.give_back(LANDING_HOST, "login", "1.2.3.4");
        // then
        assert!(limits.buckets.lock().unwrap().is_empty());
    }

    #[test]
    fn should_give_back_to_the_bucket_of_an_overridden_org() {
        // given
        let limits = limits_with(&[("e2e", "login", (2, 900))]);
        (0..2).for_each(|_| assert!(limits.try_consume_in("e2e", "login", "1.2.3.4")));
        // when
        limits.give_back("e2e", "login", "1.2.3.4");
        // then
        assert!(limits.try_consume_in("e2e", "login", "1.2.3.4"));
        assert!(!limits.try_consume_in("e2e", "login", "1.2.3.4"));
    }

    #[test]
    fn should_let_the_operator_set_the_sign_in_ceiling_per_org() {
        // given
        let overrides = [OrgRateLimit {
            slug: "e2e".into(),
            spec: "login-ceiling".into(),
            capacity: 1000,
            period: Duration::from_secs(900),
        }];
        // when
        let limits = RateLimits::new(&overrides);
        // then
        assert!(limits.is_ok());
    }

    #[test]
    fn should_not_let_one_office_address_wall_off_invitations_enrolment_or_resets() {
        // given
        let enrolment = [
            "POST /profile/security/totp",
            "POST /login/enrol/keys",
            "POST /profile/security/backup-codes",
        ];
        // when
        let (invitation, by_address, by_person) = (
            spec_for(ADDRESS_LIMITS, "POST /accept-invite"),
            enrolment.map(|route| spec_for(ADDRESS_LIMITS, route)),
            enrolment.map(|route| spec_for(PERSON_LIMITS, route)),
        );
        // then
        assert_eq!(invitation, Some("accept-invite"));
        assert_eq!(by_address, [None; 3]);
        assert_eq!(by_person, [Some("mfa-enroll"); 3]);
        assert_eq!(
            spec_for(ADDRESS_LIMITS, "POST /login/recover/begin"),
            Some("mfa-enroll")
        );
        assert_eq!(default_rate("password-reset").capacity, 20);
        assert_eq!(default_rate("password-reset-identifier").capacity, 5);
    }

    #[test]
    fn should_cap_second_factor_enrolment_per_address_whatever_the_person() {
        // given
        let enrolment = PERSON_LIMITS.iter().filter(|(_, spec)| *spec == "mfa-enroll");
        // when
        let uncapped: Vec<&str> = enrolment
            .map(|(route, _)| *route)
            .filter(|route| spec_for(CEILING_LIMITS, route) != Some("mfa-enroll-ceiling"))
            .collect();
        // then
        assert!(uncapped.is_empty(), "{uncapped:?}");
    }

    #[test]
    fn should_give_the_landing_host_its_own_bucket_without_touching_organizations() {
        // given
        let limits = limits_with(&[(LANDING_HOST, "register", (15, 3600))]);
        // when
        let landing: Vec<bool> = (0..15)
            .map(|_| limits.try_consume_in(LANDING_HOST, "register", "1.2.3.4"))
            .collect();
        let organization = limits.try_consume_in("acme", "register", "1.2.3.4");
        // then
        assert!(landing.iter().all(|taken| *taken));
        assert!(!limits.try_consume_in(LANDING_HOST, "register", "1.2.3.4"));
        assert!(organization, "acme still has the default 10");
    }
}

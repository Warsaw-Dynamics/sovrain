//! The node among its peers: which region it serves and whether it is the landing node (paas peers file,
//! re-read on every call), the landing node's slug pool with each org's CNAME record, registration in the
//! chosen region, the mesh calls between nodes, and the reconcile loop.
//!
//! Java: node/**, org/slugs/**, org/registration/** (the signup page itself is web/auth.rs),
//! tls/ZoneOrgHostRecords.

use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context as _, Result, anyhow, bail};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};

use crate::config;
use crate::rules;
use crate::tenancy::{self, Regions, Ts, exec};
use crate::tls::{DnsWriter, Settings, Tls, ZoneDns};
use crate::web::{App, AppState};

const REGION_TAG: &str = "region:";
const LANDING_TAG: &str = "landing";
const NO_TAGS: &str = "-";
const CNAME_TTL_SECONDS: u64 = 300;
/// A slow zone never fails a signup: it waits this long for the record, then carries on.
const PROPAGATION_WAIT: Duration = Duration::from_secs(90);
/// A reservation younger than this may belong to a signup still creating its org, so pruning skips it.
const PRUNE_MIN_AGE: Duration = Duration::from_secs(10 * 60);
/// More unlisted rows than this in one pass looks like a region answering with a wrong list (an empty data
/// volume, a listing bug), not like leftovers of failed signups: pruning then would take every one of its
/// orgs offline.
const PRUNE_MAX_PER_PASS: usize = 5;
const RECONCILE_FIRST_DELAY: Duration = Duration::from_secs(10);
const RECONCILE_INTERVAL: Duration = Duration::from_secs(6 * 3600);
const RECONCILE_BACKOFF_START: Duration = Duration::from_secs(30);
const RECONCILE_BACKOFF_MAX: Duration = Duration::from_secs(15 * 60);
pub const INTERNAL_ORGS: &str = "/internal/orgs";
pub const INTERNAL_STATS: &str = "/internal/stats";
const STATS_TIMEOUT: Duration = Duration::from_secs(5);
pub const INTERNAL_SLUGS: &str = "/internal/slugs";

// ---- identity ---------------------------------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
pub struct Peer {
    pub node: String,
    pub mesh_ip: String,
}

/// Which region this node serves, whether it hosts the landing page, and where every region's node is on
/// the mesh, in peers-file order (the signup form lists them so). `landing_region` is the region of the
/// landing node, or none when the peers file names none.
#[derive(Clone, Debug, PartialEq)]
pub struct Identity {
    pub node: String,
    pub region: String,
    pub landing: bool,
    pub landing_region: Option<String>,
    pub regions: Vec<(String, Peer)>,
}

struct Line<'a> {
    app: &'a str,
    node: &'a str,
    mesh_ip: &'a str,
    tags: Vec<&'a str>,
}

impl Line<'_> {
    fn is_landing(&self) -> bool {
        self.tags.contains(&LANDING_TAG)
    }

    fn region_tags(&self) -> Vec<&str> {
        self.tags
            .iter()
            .filter(|tag| tag.starts_with(REGION_TAG))
            .copied()
            .collect()
    }

    fn region(&self) -> Result<String> {
        let tags = self.region_tags();
        let region = tags.first().map_or("", |tag| &tag[REGION_TAG.len()..]);
        region_tag_holds(self.node, &tags, region).map_err(|refusal| anyhow!(refusal))?;
        Ok(region.to_string())
    }
}

/// `[a-z][a-z0-9]{0,15}`
fn is_region_name(region: &str) -> bool {
    region.len() <= 16
        && region.starts_with(|first: char| first.is_ascii_lowercase())
        && region.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

rules! {
    /// What a node's tags must say about its region.
    fn region_tag_holds(node: &str, region_tags: &[&str], region: &str) -> Result<(), String> {
        exactly_one_region_tag: region_tags.len() == 1 => format!("node {node} must carry exactly one {REGION_TAG}<name> tag, has {region_tags:?}"),
        region_name_shape:      is_region_name(region) => format!("region name on node {node} must match [a-z][a-z0-9]{{0,15}}, got {region}"),
    }
}

fn parse_line(line: &str) -> Result<Line<'_>> {
    let parts: Vec<&str> = line.split_whitespace().collect();
    let [app, node, mesh_ip, tags] = parts[..] else {
        bail!("peers line must be '<app> <node> <mesh-ip> <tags>', got: {line}");
    };
    let tags = match tags {
        NO_TAGS => Vec::new(),
        listed => listed.split(',').collect(),
    };
    Ok(Line {
        app,
        node,
        mesh_ip,
        tags,
    })
}

impl Identity {
    /// Parses the paas peers file (`<app> <node> <mesh-ip> <tags>`) as seen from `node`.
    pub fn from_peers(app: &str, node: &str, lines: &[&str]) -> Result<Identity> {
        let mut mine = Vec::new();
        for line in lines {
            let line = parse_line(line)?;
            if line.app == app {
                mine.push(line);
            }
        }
        let own = mine
            .iter()
            .find(|line| line.node == node)
            .ok_or_else(|| anyhow!("peers file has no line for app {app} on node {node}"))?;
        let landing_region = match mine.iter().find(|line| line.is_landing()) {
            Some(line) => Some(line.region()?),
            None => None,
        };
        let mut regions: Vec<(String, Peer)> = Vec::new();
        for line in &mine {
            let region = line.region()?;
            if let Some((_, previous)) = regions.iter().find(|(name, _)| *name == region) {
                bail!(
                    "region {region} is served by two nodes: {} and {}",
                    previous.node,
                    line.node
                );
            }
            let peer = Peer {
                node: line.node.to_string(),
                mesh_ip: line.mesh_ip.to_string(),
            };
            regions.push((region, peer));
        }
        let landing_nodes: Vec<&str> = mine
            .iter()
            .filter(|line| line.is_landing())
            .map(|line| line.node)
            .collect();
        if landing_nodes.len() > 1 {
            bail!("more than one node carries the landing tag: {landing_nodes:?}");
        }
        Ok(Identity {
            node: node.to_string(),
            region: own.region()?,
            landing: own.is_landing(),
            landing_region,
            regions,
        })
    }

    /// A single node with no paas: itself as the only region, reachable on loopback.
    pub fn local(region: &str, landing: bool) -> Result<Identity> {
        region_tag_holds("local", &[region], region).map_err(|refusal| anyhow!(refusal))?;
        let peer = Peer {
            node: "local".to_string(),
            mesh_ip: "127.0.0.1".to_string(),
        };
        Ok(Identity {
            node: "local".to_string(),
            region: region.to_string(),
            landing,
            landing_region: landing.then(|| region.to_string()),
            regions: vec![(region.to_string(), peer)],
        })
    }

    pub fn region_names(&self) -> Vec<String> {
        self.regions.iter().map(|(name, _)| name.clone()).collect()
    }

    pub fn peer(&self, region: &str) -> Result<&Peer, RegistrationError> {
        self.regions
            .iter()
            .find(|(name, _)| name == region)
            .map(|(_, peer)| peer)
            .ok_or_else(|| RegistrationError::UnknownRegion {
                region: region.to_string(),
                known: self.region_names(),
            })
    }

    /// The landing node's mesh address, which a region node calls to release a slug; none when no node is
    /// tagged landing.
    pub fn landing_peer(&self) -> Option<&Peer> {
        let landing = self.landing_region.as_ref()?;
        self.peer(landing).ok()
    }

    /// The mesh guard: the region whose node has this socket address, if any.
    pub fn region_of_address(&self, remote_addr: &str) -> Option<&str> {
        self.regions
            .iter()
            .find(|(_, peer)| peer.mesh_ip == remote_addr)
            .map(|(name, _)| name.as_str())
    }
}

/// Current node identity. With a paas peers file it is re-read on every call so a region added later shows
/// up without a restart; without one (local development) it is the configured single node.
pub fn current(node: &config::Node) -> Result<Identity> {
    if !node.peers_file.is_file() {
        return Identity::local(&node.region, node.landing);
    }
    let text = std::fs::read_to_string(&node.peers_file)
        .with_context(|| format!("reading peers file {} failed", node.peers_file.display()))?;
    let lines: Vec<&str> = text.lines().filter(|line| !line.trim().is_empty()).collect();
    Identity::from_peers(&node.app, &node.name, &lines)
}

/// The region names of the deployment, for host resolution: `<region>.<landing>` is never an org host.
/// A peers file that cannot be read mid-flight keeps the last list that could, so a region host never
/// starts resolving as an organization.
pub fn regions(node: &config::Node) -> Regions {
    let node = node.clone();
    let last_good = Mutex::new(vec![node.region.clone()]);
    Arc::new(move || {
        let mut names = last_good.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        match current(&node) {
            Ok(identity) => *names = identity.region_names(),
            Err(e) => tracing::error!("peers file unusable, keeping the last known regions: {e:#}"),
        }
        names.clone()
    })
}

// ---- org host records (Java ZoneOrgHostRecords) -------------------------------------------------------------------

/// An org host already is a CNAME to a target other than its region host, so the slug cannot be served from here.
#[derive(Debug, thiserror::Error)]
#[error("{org_host} is already a CNAME to {target}, not {region_host}")]
pub struct ForeignRecord {
    pub org_host: String,
    pub target: String,
    pub region_host: String,
}

/// The DNS record that makes an org's platform host resolve: `<slug>.<landing host>` as a CNAME to the host
/// of the region the org lives in, through the provider and zone the node certificate already uses. Only
/// the landing node writes these; a node without a DNS provider (local development) has none.
pub struct HostRecords {
    settings: Settings,
    writer: Arc<DnsWriter>,
    dns: Arc<ZoneDns>,
    poll_interval: Duration,
}

/// Providers hand a target back with or without the trailing dot, in any case.
fn is_same_name(found: &str, expected: &str) -> bool {
    found.trim_end_matches('.').eq_ignore_ascii_case(expected)
}

impl HostRecords {
    pub fn of(tls: &Tls) -> HostRecords {
        HostRecords {
            settings: tls.settings().clone(),
            writer: tls.dns_writer().clone(),
            dns: tls.dns().clone(),
            poll_interval: Duration::from_secs(3),
        }
    }

    fn org_host(&self, slug: &str) -> String {
        format!("{slug}.{}", self.settings.landing_host)
    }

    /// Makes sure `<slug>.<landing host>` is a CNAME to `region_host`; the id of the record that does it,
    /// created now or found already pointing there. One that points somewhere else is left alone and
    /// reported as [`ForeignRecord`].
    pub async fn ensure(&self, slug: &str, region_host: &str) -> Result<i64> {
        let host = self.settings.zone_relative(&self.org_host(slug))?;
        let Some(existing) = self.writer.find_record(&host, "CNAME").await? else {
            let target = format!("{region_host}.");
            return self.writer.add_cname(&host, &target, CNAME_TTL_SECONDS).await;
        };
        if is_same_name(&existing.target, region_host) {
            return Ok(existing.id);
        }
        Err(ForeignRecord {
            org_host: self.org_host(slug),
            target: existing.target,
            region_host: region_host.to_string(),
        }
        .into())
    }

    /// The id of the CNAME at `<slug>.<landing host>` when it points at `region_host`.
    pub async fn find(&self, slug: &str, region_host: &str) -> Result<Option<i64>> {
        let host = self.settings.zone_relative(&self.org_host(slug))?;
        let existing = self.writer.find_record(&host, "CNAME").await?;
        Ok(existing
            .filter(|record| is_same_name(&record.target, region_host))
            .map(|record| record.id))
    }

    /// Deletes the record; one that is already gone counts as deleted.
    pub async fn delete(&self, id: i64) -> Result<()> {
        self.writer.delete_record(id).await
    }

    /// Waits until the zone's authoritative nameservers all serve the record, or `timeout` passes.
    pub async fn await_visible(&self, slug: &str, region_host: &str, timeout: Duration) {
        let name = self.org_host(slug);
        let deadline = tokio::time::Instant::now() + timeout;
        while self.dns.authoritative_cname(&name).await.as_deref() != Some(region_host) {
            if tokio::time::Instant::now() >= deadline {
                tracing::warn!("{name} not yet served by every nameserver after {timeout:?}; continuing");
                return;
            }
            tokio::time::sleep(self.poll_interval).await;
        }
    }
}

// ---- what a node knows about the others -------------------------------------------------------------------------

/// The node layer's state in [`App`]: identity source, the DNS records of org hosts, the mesh client.
pub struct Nodes {
    cfg: config::Node,
    node_name: String,
    /// The mesh carries the calls, so a peer is reached on the plain port, never the TLS one.
    plain_port: u16,
    http: reqwest::Client,
    records: Option<HostRecords>,
    /// Serializes record writes: signups are rare, and a find-then-add pair must not interleave with another.
    dns_writes: tokio::sync::Mutex<()>,
}

impl Nodes {
    /// A broken peers file fails here, at boot, not at the first signup.
    pub fn new(cfg: &config::Node, plain_port: u16, records: Option<HostRecords>) -> Result<Nodes> {
        let node_name = current(cfg)?.node;
        let http = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(3))
            .timeout(Duration::from_secs(10))
            .build()
            .context("building the mesh HTTP client")?;
        Ok(Nodes {
            cfg: cfg.clone(),
            node_name,
            plain_port,
            http,
            records,
            dns_writes: tokio::sync::Mutex::new(()),
        })
    }

    pub fn current(&self) -> Result<Identity> {
        current(&self.cfg)
    }

    /// This node's name as the peers file had it at boot (`local` without paas).
    pub fn node_name(&self) -> &str {
        &self.node_name
    }

    fn url(&self, peer: &Peer, path: &str) -> String {
        format!("http://{}:{}{path}", peer.mesh_ip, self.plain_port)
    }
}

/// Builds the node layer at boot: the TLS core when the profile has it, and the org host records through
/// the same DNS provider. Unusable TLS settings or a broken peers file fail the boot.
pub fn boot(cfg: &config::Config, tenancy: &tenancy::Tenancy) -> Result<(Option<Arc<Tls>>, Nodes)> {
    let identity = current(&cfg.node)?;
    let tls = match &cfg.tls {
        Some(tls_cfg) => {
            let settings = Settings::from_config(tls_cfg, tenancy.urls(), identity.landing)?;
            Some(Tls::from_config(tls_cfg, settings, tenancy)?)
        }
        None => None,
    };
    let records = tls.as_deref().map(HostRecords::of);
    Ok((tls, Nodes::new(&cfg.node, cfg.listen.port(), records)?))
}

/// The regions a new organization can be created in, in peers-file order (the signup form).
pub fn region_names(app: &App) -> Result<Vec<String>> {
    Ok(app.nodes.current()?.region_names())
}

fn region_host(app: &App, region: &str) -> String {
    format!("{region}.{}", app.tenancy.urls().landing_host())
}

// ---- slug pool (landing node; table slug_pool) ------------------------------------------------------------------

/// One slug in use in some region, with the id of its DNS record once written.
#[derive(Clone, Debug, PartialEq)]
pub struct PoolEntry {
    pub slug: String,
    pub region: String,
    pub dns_record_id: Option<i64>,
}

impl tenancy::FromRow for PoolEntry {
    fn from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        Ok(PoolEntry {
            slug: row.get(0)?,
            region: row.get(1)?,
            dns_record_id: row.get(2)?,
        })
    }
}

mod pool {
    use super::*;

    /// True when the slug was free and is now held for `region`; false when any region has it.
    pub fn reserve(db: &Connection, slug: &str, region: &str, now: Ts) -> Result<bool> {
        let inserted = exec(
            db,
            "INSERT INTO slug_pool (slug, region, created_at) VALUES (?1, ?2, ?3) ON CONFLICT(slug) DO NOTHING",
            params![slug, region, now.to_java_string()],
        )?;
        Ok(inserted == 1)
    }

    pub fn find(db: &Connection, slug: &str) -> Result<Option<PoolEntry>> {
        tenancy::one(
            db,
            "SELECT slug, region, dns_record_id FROM slug_pool WHERE slug = ?1",
            [slug],
        )
    }

    pub fn set_dns_record_id(db: &Connection, slug: &str, id: i64) -> Result<()> {
        exec(
            db,
            "UPDATE slug_pool SET dns_record_id = ?1 WHERE slug = ?2",
            params![id, slug],
        )?;
        Ok(())
    }

    pub fn remove(db: &Connection, slug: &str) -> Result<()> {
        exec(db, "DELETE FROM slug_pool WHERE slug = ?1", [slug])?;
        Ok(())
    }

    /// Rows whose CNAME has not been written (or adopted) yet, oldest first.
    pub fn without_dns_record(db: &Connection) -> Result<Vec<PoolEntry>> {
        tenancy::all(
            db,
            "SELECT slug, region, dns_record_id FROM slug_pool WHERE dns_record_id IS NULL ORDER BY created_at, slug",
            [],
        )
    }

    /// Rows reserved at least `age` ago, so a signup still in progress is never among them.
    pub fn older_than(db: &Connection, age: Duration, now: Ts) -> Result<Vec<PoolEntry>> {
        let cutoff = now.minus(age);
        let rows = tenancy::all::<(String, String, Option<i64>, String)>(
            db,
            "SELECT slug, region, dns_record_id, created_at FROM slug_pool ORDER BY created_at, slug",
            [],
        )?;
        let mut old = Vec::new();
        for (slug, region, dns_record_id, created_at) in rows {
            if !cutoff.is_before(Ts::parse(&created_at)?) {
                old.push(PoolEntry {
                    slug,
                    region,
                    dns_record_id,
                });
            }
        }
        Ok(old)
    }
}

pub async fn pool_entry(app: &App, slug: &str) -> Result<Option<PoolEntry>> {
    let slug = slug.to_string();
    app.tenancy.node().read(move |db| pool::find(db, &slug)).await
}

async fn store_record_id(app: &App, slug: &str, id: i64) -> Result<()> {
    let slug = slug.to_string();
    app.tenancy
        .node()
        .write(move |tx| pool::set_dns_record_id(tx, &slug, id))
        .await
}

async fn reserve(app: &App, slug: &str, region: &str) -> Result<bool> {
    let (slug, region, now) = (slug.to_string(), region.to_string(), app.now());
    app.tenancy
        .node()
        .write(move |tx| pool::reserve(tx, &slug, &region, now))
        .await
}

// ---- global slugs (Java GlobalSlugs) ------------------------------------------------------------------------------

/// Holds `slug` for `region` before the org is created anywhere; [`RegistrationError::SlugTaken`] when any
/// region already has it.
pub async fn reserve_slug(app: &App, slug: &str, region: &str) -> Result<(), RegistrationError> {
    if reserve(app, slug, region).await? {
        return Ok(());
    }
    Err(RegistrationError::SlugTaken(slug.to_string()))
}

/// True when any region holds or is creating an org under the slug.
pub async fn is_slug_taken(app: &App, slug: &str) -> Result<bool> {
    Ok(pool_entry(app, slug).await?.is_some())
}

/// Writes the CNAME for a reserved slug and stores its id; a failed write fails. A name that already is a
/// CNAME to another target is [`RegistrationError::SlugTaken`]: the slug cannot be served, so registering
/// it must fail.
pub async fn publish_slug(app: &App, slug: &str) -> Result<(), RegistrationError> {
    let _writing = app.nodes.dns_writes.lock().await;
    let entry = pool_entry(app, slug)
        .await?
        .ok_or_else(|| anyhow!("slug {slug} is not reserved"))?;
    let Some(records) = app.nodes.records.as_ref().filter(|_| entry.dns_record_id.is_none()) else {
        return Ok(());
    };
    match records.ensure(slug, &region_host(app, &entry.region)).await {
        Ok(id) => Ok(store_record_id(app, slug, id).await?),
        Err(e) if e.is::<ForeignRecord>() => {
            tracing::warn!("slug {slug} cannot be published: {e:#}");
            Err(RegistrationError::SlugTaken(slug.to_string()))
        }
        Err(e) => Err(e.into()),
    }
}

/// Waits for the record to be served, up to a minute and a half; a slow zone never fails the caller.
async fn await_published(app: &App, slug: &str) {
    let entry = match pool_entry(app, slug).await {
        Ok(entry) => entry,
        Err(e) => {
            tracing::warn!("Waiting for the DNS record of {slug} failed: {e:#}");
            return;
        }
    };
    let (Some(entry), Some(records)) = (entry, app.nodes.records.as_ref()) else {
        return;
    };
    if entry.dns_record_id.is_some() {
        let host = region_host(app, &entry.region);
        records.await_visible(slug, &host, PROPAGATION_WAIT).await;
    }
}

/// Drops the record, then the row. A record that is already gone counts as dropped; one that fails to
/// delete keeps the row, so the slug stays taken rather than dangling.
pub async fn release_reserved_slug(app: &App, slug: &str) -> Result<()> {
    let _writing = app.nodes.dns_writes.lock().await;
    let Some(entry) = pool_entry(app, slug).await? else {
        return Ok(());
    };
    if let Some(records) = &app.nodes.records {
        // A write that succeeded before a later step failed leaves a record the pool never learned about.
        let id = match entry.dns_record_id {
            Some(id) => Some(id),
            None => records.find(slug, &region_host(app, &entry.region)).await?,
        };
        if let Some(id) = id {
            records.delete(id).await?;
        }
    }
    let slug = slug.to_string();
    app.tenancy.node().write(move |tx| pool::remove(tx, &slug)).await
}

/// [`release_reserved_slug`] on behalf of `region`: a slug another region owns is left alone.
pub async fn release_slug_for(app: &App, slug: &str, region: &str) -> Result<()> {
    let owned = pool_entry(app, slug).await?.is_some_and(|entry| entry.region == region);
    if owned {
        return release_reserved_slug(app, slug).await;
    }
    tracing::warn!("Region {region} asked to release slug {slug}, which it does not own; keeping it");
    Ok(())
}

/// Adopts a slug found living in `region`: false when another region already owns it.
async fn adopt(app: &App, slug: &str, region: &str) -> Result<bool> {
    if reserve(app, slug, region).await? {
        return Ok(true);
    }
    Ok(pool_entry(app, slug).await?.is_some_and(|entry| entry.region == region))
}

/// Releases every row older than [`PRUNE_MIN_AGE`] whose slug is not in `listed`, the slugs every region
/// reported; how many releases failed. Only called when every region answered.
async fn prune_unlisted(app: &App, listed: &HashSet<String>) -> Result<usize> {
    let now = app.now();
    let old = app
        .tenancy
        .node()
        .read(move |db| pool::older_than(db, PRUNE_MIN_AGE, now))
        .await?;
    let unlisted: Vec<PoolEntry> = old.into_iter().filter(|entry| !listed.contains(&entry.slug)).collect();
    if unlisted.len() > PRUNE_MAX_PER_PASS {
        let slugs: Vec<&str> = unlisted.iter().map(|entry| entry.slug.as_str()).collect();
        tracing::error!(
            "{} slugs are listed by no region, more than {PRUNE_MAX_PER_PASS} in one pass; releasing none, check the regions: {slugs:?}",
            unlisted.len()
        );
        return Ok(unlisted.len());
    }
    let mut failed = 0;
    for entry in unlisted {
        tracing::warn!(
            "Slug {} (region {}) is listed by no region; releasing it",
            entry.slug,
            entry.region
        );
        if let Err(e) = release_reserved_slug(app, &entry.slug).await {
            tracing::warn!("Releasing the unlisted slug {} failed: {e:#}", entry.slug);
            failed += 1;
        }
    }
    Ok(failed)
}

/// Creates the CNAME for every row without one; how many writes failed. A row whose name already points
/// elsewhere is logged as an error and left, not counted: retrying cannot fix it.
async fn publish_missing(app: &App) -> Result<usize> {
    let Some(records) = &app.nodes.records else {
        return Ok(0);
    };
    let candidates = app.tenancy.node().read(pool::without_dns_record).await?;
    let mut missing = 0;
    for candidate in candidates {
        let _writing = app.nodes.dns_writes.lock().await;
        // A signup may have written the record since the listing, so the row is read again under the lock.
        let Some(entry) = pool_entry(app, &candidate.slug)
            .await?
            .filter(|entry| entry.dns_record_id.is_none())
        else {
            continue;
        };
        match records.ensure(&entry.slug, &region_host(app, &entry.region)).await {
            Ok(id) => store_record_id(app, &entry.slug, id).await?,
            Err(e) if e.is::<ForeignRecord>() => {
                tracing::error!("Slug {} (region {}) gets no host: {e:#}", entry.slug, entry.region)
            }
            Err(e) => {
                tracing::warn!("Writing the DNS record of {} failed: {e:#}", entry.slug);
                missing += 1;
            }
        }
    }
    Ok(missing)
}

/// Gives a deleted org's slug back: directly on the landing node, over the mesh from any other. Best effort
/// by design, because the org database is already gone when it runs; a failure leaves the slug reserved,
/// which is safe.
pub async fn release_slug(app: &App, slug: &str) {
    if let Err(e) = try_release_slug(app, slug).await {
        tracing::warn!("Could not release slug {slug}, it stays reserved: {e:#}");
    }
}

async fn try_release_slug(app: &App, slug: &str) -> Result<()> {
    let identity = app.nodes.current()?;
    if identity.landing {
        return release_reserved_slug(app, slug).await;
    }
    match identity.landing_peer() {
        Some(landing) => ask_landing_to_release(app, landing, slug).await,
        None => {
            tracing::warn!("No landing node known, slug {slug} stays reserved");
            Ok(())
        }
    }
}

// ---- mesh calls (Java RemoteSlugs, RemoteRegistration) ------------------------------------------------------------

/// The slugs living on that region's node.
pub async fn slugs_of(app: &App, peer: &Peer) -> Result<Vec<String>> {
    let response = app
        .nodes
        .http
        .get(app.nodes.url(peer, INTERNAL_ORGS))
        .send()
        .await
        .map_err(|e| anyhow!("node {} is unreachable: {e}", peer.node))?;
    if response.status() != 200 {
        bail!(
            "node {} answered {} to the slug listing",
            peer.node,
            response.status().as_u16()
        );
    }
    response
        .json()
        .await
        .map_err(|e| anyhow!("node {} answered an unreadable slug listing: {e}", peer.node))
}

pub async fn stats_of(app: &App, peer: &Peer, from: jiff::civil::Date, to: jiff::civil::Date) -> Result<crate::stats::NodeStats> {
    let response = app
        .nodes
        .http
        .get(app.nodes.url(peer, &format!("{INTERNAL_STATS}?from={from}&to={to}")))
        .timeout(STATS_TIMEOUT)
        .send()
        .await
        .map_err(|e| anyhow!("node {} is unreachable: {e}", peer.node))?;
    if response.status() != 200 {
        bail!("node {} answered {} to the stats listing", peer.node, response.status().as_u16());
    }
    response.json().await.map_err(|e| anyhow!("node {} answered an unreadable stats listing: {e}", peer.node))
}

/// Asks the landing node to drop the slug and its DNS record; a slug it does not hold counts as released.
pub async fn ask_landing_to_release(app: &App, landing: &Peer, slug: &str) -> Result<()> {
    let url = app.nodes.url(landing, &format!("{INTERNAL_SLUGS}?slug={slug}"));
    let response = app
        .nodes
        .http
        .delete(url)
        .send()
        .await
        .map_err(|e| anyhow!("node {} is unreachable: {e}", landing.node))?;
    if response.status().is_success() {
        return Ok(());
    }
    bail!(
        "landing node {} answered {} to releasing {slug}",
        landing.node,
        response.status().as_u16()
    )
}

/// What the landing node collected; `email` is empty when the user gave none. The password is already hashed.
/// `avatar_style` is `None` for the default style and left out of the JSON then: a Java peer older than avatar
/// styles refuses unknown members, so a default sign-up must still reach it.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistrationRequest {
    pub organization_name: String,
    pub slug: String,
    pub login: String,
    #[serde(default)]
    pub email: Option<String>,
    pub hashed_password: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub agreements: Vec<crate::agreements::Agreement>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub avatar_style: Option<String>,
}

/// What the node that owns the new org reports back: where it lives and whether a verification mail went out.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistrationOutcome {
    pub slug: String,
    pub login: String,
    pub login_url: String,
    pub org_url: String,
    pub has_email: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum RegistrationError {
    #[error("slug taken: {0}")]
    SlugTaken(String),
    #[error("unknown region {region}, known regions: {known:?}")]
    UnknownRegion { region: String, known: Vec<String> },
    /// The request itself is unusable (Java IllegalArgumentException): a 400 between nodes.
    #[error("{0}")]
    Invalid(String),
    /// The peer node for the chosen region could not be reached or answered with a server error.
    #[error("{0}")]
    RegionUnavailable(String),
    /// The region did not answer, and a check afterwards showed it may well have created the org (or the
    /// check failed too). The slug stays reserved, so the user must not simply try the same one again.
    #[error("registration of {slug} did not complete and the region may have created it")]
    Unconfirmed { slug: String },
    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

/// Forwards a registration to another region's node over the mesh; the peer provisions and mails.
pub async fn register_at_peer(
    app: &App,
    peer: &Peer,
    request: &RegistrationRequest,
) -> Result<RegistrationOutcome, RegistrationError> {
    let unavailable = RegistrationError::RegionUnavailable;
    let not_accepted = |error| unavailable(format!("node {} did not accept the registration: {error}", peer.node));
    let response = app
        .nodes
        .http
        .post(app.nodes.url(peer, INTERNAL_ORGS))
        .json(request)
        .send()
        .await
        .map_err(not_accepted)?;
    let status = response.status().as_u16();
    let body = response.text().await.map_err(not_accepted)?;
    let unreadable = |_| anyhow!("peer answered unreadable JSON: {body}");
    match status {
        201 => Ok(serde_json::from_str(&body).map_err(unreadable)?),
        409 => Err(RegistrationError::SlugTaken(request.slug.clone())),
        400 => {
            let problem: serde_json::Value = serde_json::from_str(&body).map_err(unreadable)?;
            let message = problem["error"].as_str().unwrap_or_default().to_string();
            Err(RegistrationError::Invalid(message))
        }
        _ => Err(unavailable(format!("node {} answered {status}: {body}", peer.node))),
    }
}

// ---- registration (Java RegistrationService, LocalRegistration) ---------------------------------------------------

/// Creates the org on this node (its database, its owner, its verification mail), with the failures a
/// peer can act on told apart.
pub async fn register_locally(
    app: &App,
    request: RegistrationRequest,
) -> Result<RegistrationOutcome, RegistrationError> {
    // Java sends "" for a signup without an email.
    let email = request.email.filter(|email| !email.trim().is_empty());
    crate::web::journeys::register_locally(app, RegistrationRequest { email, ..request })
        .await
        .map_err(|e| match e.downcast::<tenancy::SlugTaken>() {
            Ok(taken) => RegistrationError::SlugTaken(taken.0),
            Err(e) if e.to_string().starts_with("Invalid slug: ") => RegistrationError::Invalid(e.to_string()),
            Err(e) => RegistrationError::Other(e),
        })
}

/// Registers in the requested region: this node's own region locally, any other through its peer. Runs on
/// the landing node only. The slug is reserved in the global pool first, its DNS record is written, and any
/// failure after the reservation gives both back, except a region that stopped answering while it may hold
/// the org.
pub async fn register_org_in_region(
    app: &App,
    region: &str,
    request: RegistrationRequest,
) -> Result<RegistrationOutcome, RegistrationError> {
    let identity = app.nodes.current()?;
    if !identity.landing {
        let refusal = anyhow!("registration must run on the landing node, this is {}", identity.node);
        return Err(refusal.into());
    }
    let peer = identity.peer(region)?.clone();
    let slug = request.slug.clone();
    // Region names are never slugs: `<region>.<landing>` is a node's host.
    if identity.regions.iter().any(|(name, _)| *name == slug) {
        return Err(RegistrationError::SlugTaken(slug));
    }
    reserve_slug(app, &slug, region).await?;
    let own_region = identity.region == region;
    let failure = match register_reserved(app, own_region, &peer, request).await {
        Ok(outcome) => return Ok(outcome),
        Err(failure) => failure,
    };
    // A timeout or a 5xx does not say whether the region created the org, so ask before giving the slug back.
    if matches!(failure, RegistrationError::RegionUnavailable(_)) && region_may_hold(app, &peer, &slug).await {
        tracing::warn!(
            "Region {region} did not answer the registration of {slug} but may hold it; keeping the slug and its record: {failure}"
        );
        return Err(RegistrationError::Unconfirmed { slug });
    }
    if let Err(e) = release_reserved_slug(app, &slug).await {
        tracing::warn!("Slug {slug} stays reserved after a failed registration: {e:#}");
    }
    Err(failure)
}

async fn register_reserved(
    app: &App,
    own_region: bool,
    peer: &Peer,
    request: RegistrationRequest,
) -> Result<RegistrationOutcome, RegistrationError> {
    let slug = request.slug.clone();
    publish_slug(app, &slug).await?;
    let outcome = if own_region {
        register_locally(app, request).await?
    } else {
        register_at_peer(app, peer, &request).await?
    };
    await_published(app, &slug).await;
    Ok(outcome)
}

/// True when the region lists the slug, or when it cannot be asked: keeping a reservation is the safe error.
async fn region_may_hold(app: &App, peer: &Peer, slug: &str) -> bool {
    match slugs_of(app, peer).await {
        Ok(slugs) => slugs.iter().any(|listed| listed == slug),
        Err(e) => {
            tracing::warn!("Could not ask {} whether it holds {slug}: {e:#}", peer.node);
            true
        }
    }
}

// ---- reconcile (Java SlugReconciler) ------------------------------------------------------------------------------

/// One pass on the landing node: every region's slugs are adopted (first owner wins, a duplicate is skipped
/// with a warning and gets no host), then a pool row no region lists is released once every region
/// answered, and every pool row without a DNS record gets one. True when every region answered and every
/// row has its record.
pub async fn reconcile(app: &App) -> Result<bool> {
    let identity = app.nodes.current()?;
    let mut complete = true;
    let mut listed = HashSet::new();
    for (region, peer) in &identity.regions {
        let found = if *region == identity.region {
            app.tenancy.list_slugs()
        } else {
            slugs_of(app, peer).await
        };
        let found = match found {
            Ok(found) => found,
            Err(e) => {
                tracing::warn!("Region {region} not listed, its slugs are not reconciled this time: {e:#}");
                complete = false;
                continue;
            }
        };
        for slug in found {
            if !adopt(app, &slug, region).await? {
                tracing::warn!("Slug {slug} lives in region {region} but another region owns it; it gets no host");
            }
            listed.insert(slug);
        }
    }
    let prune_failures = if complete {
        prune_unlisted(app, &listed).await?
    } else {
        0
    };
    Ok(publish_missing(app).await? == 0 && complete && prune_failures == 0)
}

/// After boot, then every 6 hours; a region that is down or a failed write retries with backoff (30 s
/// doubling to 15 min). Boot never waits for it, and a node that is not the landing node does nothing.
pub fn start_reconciler(app: AppState) {
    if !app.nodes.current().is_ok_and(|identity| identity.landing) {
        return;
    }
    tokio::spawn(async move {
        let mut backoff = RECONCILE_BACKOFF_START;
        tokio::time::sleep(RECONCILE_FIRST_DELAY).await;
        loop {
            let complete = reconcile(&app).await.unwrap_or_else(|e| {
                tracing::warn!("Slug reconcile failed: {e:#}");
                false
            });
            let next = if complete {
                backoff = RECONCILE_BACKOFF_START;
                RECONCILE_INTERVAL
            } else {
                let wait = backoff;
                backoff = (backoff * 2).min(RECONCILE_BACKOFF_MAX);
                wait
            };
            tokio::time::sleep(next).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    const PEERS: [&str; 3] = [
        "idp eu-1 10.8.0.11 idp,region:eu,landing",
        "idp us-1 10.8.0.12 idp,region:us",
        "db db-1 10.8.0.13 db",
    ];

    fn peer(node: &str, mesh_ip: &str) -> Peer {
        Peer {
            node: node.into(),
            mesh_ip: mesh_ip.into(),
        }
    }

    fn refusal(node: &str, lines: &[&str]) -> String {
        Identity::from_peers("idp", node, lines).unwrap_err().to_string()
    }

    fn registration(avatar_style: Option<&str>) -> RegistrationRequest {
        RegistrationRequest {
            organization_name: "Acme".into(),
            slug: "acme".into(),
            login: "owner".into(),
            email: None,
            hashed_password: "$2a$x".into(),
            agreements: Vec::new(),
            avatar_style: avatar_style.map(String::from),
        }
    }

    #[test]
    fn should_leave_the_default_avatar_style_out_of_a_registration_request() {
        // given
        let request = registration(None);

        // when
        let json = serde_json::to_string(&request).unwrap();

        // then
        assert!(!json.contains("avatarStyle"), "{json}");
    }

    #[test]
    fn should_send_a_chosen_avatar_style_in_a_registration_request() {
        // given
        let request = registration(Some("pixels"));

        // when
        let json = serde_json::to_string(&request).unwrap();

        // then
        assert!(json.contains("\"avatarStyle\":\"pixels\""), "{json}");
    }

    #[test]
    fn should_read_own_region_and_landing_from_own_line() {
        // given
        let lines = PEERS;
        // when
        let identity = Identity::from_peers("idp", "eu-1", &lines).unwrap();
        // then
        assert_eq!(
            (identity.node.as_str(), identity.region.as_str(), identity.landing),
            ("eu-1", "eu", true)
        );
    }

    #[test]
    fn should_list_regions_of_own_app_only_in_peers_file_order() {
        // given
        let lines = PEERS;
        // when
        let identity = Identity::from_peers("idp", "us-1", &lines).unwrap();
        // then
        assert!(!identity.landing);
        assert_eq!(identity.region_names(), ["eu", "us"]);
        assert_eq!(identity.peer("eu").unwrap(), &peer("eu-1", "10.8.0.11"));
        let unknown = identity.peer("asia").unwrap_err().to_string();
        assert!(
            unknown.contains("asia") && unknown.contains("eu") && unknown.contains("us"),
            "{unknown}"
        );
    }

    #[test]
    fn should_reject_a_missing_own_line() {
        // given
        let lines = PEERS;
        // when
        let error = refusal("ap-1", &lines);
        // then
        assert!(error.contains("ap-1"), "{error}");
    }

    #[test]
    fn should_reject_unusable_region_tags() {
        // given
        let none = ["idp eu-1 10.8.0.11 idp"];
        let two = ["idp eu-1 10.8.0.11 region:eu,region:us"];
        let malformed = ["idp eu-1 10.8.0.11 region:EU_West"];
        // when
        let errors = [
            refusal("eu-1", &none),
            refusal("eu-1", &two),
            refusal("eu-1", &malformed),
        ];
        // then
        assert!(
            errors[0].contains("eu-1") && errors[0].contains("region:"),
            "{}",
            errors[0]
        );
        assert!(
            errors[1].contains("region:eu") && errors[1].contains("region:us"),
            "{}",
            errors[1]
        );
        assert!(errors[2].contains("EU_West"), "{}", errors[2]);
        assert_eq!(region_tag_holds::RULES, ["exactly_one_region_tag", "region_name_shape"]);
    }

    #[test]
    fn should_reject_two_landing_nodes() {
        // given
        let lines = [
            "idp eu-1 10.8.0.11 region:eu,landing",
            "idp us-1 10.8.0.12 region:us,landing",
        ];
        // when
        let error = refusal("eu-1", &lines);
        // then
        assert!(
            error.contains("landing") && error.contains("eu-1") && error.contains("us-1"),
            "{error}"
        );
    }

    #[test]
    fn should_reject_two_nodes_in_one_region() {
        // given
        let lines = ["idp eu-1 10.8.0.11 region:eu", "idp eu-2 10.8.0.14 region:eu"];
        // when
        let error = refusal("eu-1", &lines);
        // then
        assert!(error.contains("region eu") && error.contains("eu-2"), "{error}");
    }

    #[test]
    fn should_reject_a_malformed_line() {
        // given
        let lines = ["idp eu-1"];
        // when
        let error = refusal("eu-1", &lines);
        // then
        assert!(error.contains("idp eu-1"), "{error}");
    }

    #[test]
    fn should_build_a_local_identity_with_itself_as_the_only_region() {
        // given
        let region = "local";
        // when
        let identity = Identity::local(region, true).unwrap();
        // then
        assert_eq!(identity.region, "local");
        assert_eq!(identity.region_names(), ["local"]);
        assert_eq!(identity.peer("local").unwrap().mesh_ip, "127.0.0.1");
        assert!(Identity::local("Not A Region", true).is_err());
    }

    #[test]
    fn should_know_where_the_landing_node_is() {
        // given
        let lines = PEERS;
        // when
        let identity = Identity::from_peers("idp", "us-1", &lines).unwrap();
        let alone = Identity::from_peers("idp", "us-1", &["idp us-1 10.8.0.12 region:us"]).unwrap();
        // then
        assert_eq!(identity.landing_region.as_deref(), Some("eu"));
        assert_eq!(identity.landing_peer(), Some(&peer("eu-1", "10.8.0.11")));
        assert_eq!(alone.landing_peer(), None);
        assert_eq!(Identity::local("local", false).unwrap().landing_peer(), None);
        assert!(Identity::local("local", true).unwrap().landing_peer().is_some());
    }

    #[test]
    fn should_judge_a_caller_by_its_mesh_address() {
        // given
        let identity = Identity::from_peers("idp", "eu-1", &PEERS).unwrap();
        // when
        let callers = ["10.8.0.12", "10.8.0.13", "203.0.113.9"].map(|addr| identity.region_of_address(addr));
        // then
        assert_eq!(callers, [Some("us"), None, None]);
    }

    fn node_config(dir: &std::path::Path) -> config::Node {
        config::Node {
            app: "idp".into(),
            name: "eu-1".into(),
            peers_file: dir.join("peers"),
            region: "local".into(),
            landing: true,
        }
    }

    #[test]
    fn should_read_the_peers_file_on_every_call() {
        // given
        let dir = tempfile::tempdir().unwrap();
        let cfg = node_config(dir.path());
        std::fs::write(&cfg.peers_file, "idp eu-1 10.8.0.11 region:eu,landing\n\n").unwrap();
        let names = regions(&cfg);
        // when
        let before = current(&cfg).unwrap().region_names();
        std::fs::write(
            &cfg.peers_file,
            "idp eu-1 10.8.0.11 region:eu,landing\nidp us-1 10.8.0.12 region:us\n",
        )
        .unwrap();
        let after = current(&cfg).unwrap().region_names();
        // then
        assert_eq!(before, ["eu"]);
        assert_eq!(after, ["eu", "us"]);
        assert_eq!(names(), ["eu", "us"]);
    }

    #[test]
    fn should_keep_the_last_known_regions_when_the_peers_file_breaks() {
        // given
        let dir = tempfile::tempdir().unwrap();
        let cfg = node_config(dir.path());
        std::fs::write(
            &cfg.peers_file,
            "idp eu-1 10.8.0.11 region:eu,landing\nidp us-1 10.8.0.12 region:us\n",
        )
        .unwrap();
        let names = regions(&cfg);
        let good = names();
        // when
        std::fs::write(&cfg.peers_file, "garbage\n").unwrap();
        // then
        assert!(current(&cfg).is_err());
        assert_eq!(names(), good);
    }

    #[test]
    fn should_fall_back_to_the_local_identity_without_a_peers_file() {
        // given
        let dir = tempfile::tempdir().unwrap();
        // when
        let identity = current(&node_config(dir.path())).unwrap();
        // then
        assert_eq!((identity.region.as_str(), identity.landing), ("local", true));
    }
}

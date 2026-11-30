//! Owns every database connection and the mapping from a request host to an organization: slug rules, URLs,
//! the node database with its custom-domain index, the per-org handles with their cache and swap lock, the
//! `read`/`write` API, the `Ts` timestamp type, row-mapping helpers and org provisioning. Nothing else opens a
//! database.

use std::collections::HashMap;
use std::fmt;
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use rusqlite::types::{FromSql, FromSqlError, FromSqlResult, ToSqlOutput, ValueRef};
use rusqlite::{Connection, OptionalExtension as _, Params, Row, ToSql, Transaction, TransactionBehavior, params};
use tokio::sync::{OwnedRwLockReadGuard, RwLock};
use unicode_normalization::UnicodeNormalization as _;

use crate::agreements::{self, Via};
use crate::crypto::{self, Keys};
use crate::domain::avatars::{self, AvatarStyle};
use crate::migrate;

/// How long a connection waits for another's lock; without it a writer fails at once while a reader is open.
const BUSY_TIMEOUT: Duration = Duration::from_millis(5000);
const ORG_CONNECTIONS: usize = 4;
const NODE_CONNECTIONS: usize = 4;

// ---- Ts: the one timestamp type ---------------------------------------------------------------------------------

/// An instant in UTC. Stored as TEXT `yyyy-MM-ddTHH:mm:ss.nnnnnnnnnZ`, always nine fraction digits, so text
/// order is time order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ts(jiff::Timestamp);

impl Ts {
    pub fn now() -> Ts {
        Ts(jiff::Timestamp::now())
    }

    /// Reads what Java's `Instant.parse` reads: ISO-8601 in UTC with any number of fraction digits.
    pub fn parse(text: &str) -> Result<Ts> {
        text.parse()
            .map(Ts)
            .map_err(|e| anyhow!("'{text}' is not an ISO-8601 instant: {e}"))
    }

    pub fn from_epoch_second(seconds: i64) -> Result<Ts> {
        jiff::Timestamp::from_second(seconds)
            .map(Ts)
            .map_err(|e| anyhow!("epoch second {seconds} is out of range: {e}"))
    }

    pub fn epoch_second(self) -> i64 {
        self.0.as_second()
    }

    pub fn epoch_milli(self) -> i64 {
        self.0.as_millisecond()
    }

    pub fn plus(self, d: Duration) -> Ts {
        Ts(self.0.checked_add(d).expect("timestamp arithmetic stays in range"))
    }

    pub fn minus(self, d: Duration) -> Ts {
        Ts(self.0.checked_sub(d).expect("timestamp arithmetic stays in range"))
    }

    pub fn plus_months(self, months: u32) -> Ts {
        Ts(self.0.to_zoned(jiff::tz::TimeZone::UTC)
            .checked_add(jiff::Span::new().months(i64::from(months)))
            .expect("timestamp arithmetic stays in range")
            .timestamp())
    }

    pub fn is_before(self, other: Ts) -> bool {
        self < other
    }

    /// Wall-clock hour (0-23) in an IANA zone; an unknown zone reads as UTC.
    pub fn hour_in(self, zone: &str) -> i8 {
        let tz = jiff::tz::TimeZone::get(zone).unwrap_or(jiff::tz::TimeZone::UTC);
        self.0.to_zoned(tz).hour()
    }

    pub fn timestamp(self) -> jiff::Timestamp {
        self.0
    }

    /// Java's `Instant.toString()`: no fraction, or 3, 6 or 9 digits. The node database and the access record
    /// use this spelling.
    pub fn to_java_string(self) -> String {
        let nanos = self.0.subsec_nanosecond();
        let seconds = self.0.strftime("%Y-%m-%dT%H:%M:%S");
        match nanos {
            0 => format!("{seconds}Z"),
            n if n % 1_000_000 == 0 => format!("{seconds}.{:03}Z", n / 1_000_000),
            n if n % 1_000 == 0 => format!("{seconds}.{:06}Z", n / 1_000),
            n => format!("{seconds}.{n:09}Z"),
        }
    }
}

impl fmt::Display for Ts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}.{:09}Z",
            self.0.strftime("%Y-%m-%dT%H:%M:%S"),
            self.0.subsec_nanosecond()
        )
    }
}

impl ToSql for Ts {
    fn to_sql(&self) -> rusqlite::Result<ToSqlOutput<'_>> {
        Ok(ToSqlOutput::from(self.to_string()))
    }
}

impl FromSql for Ts {
    fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
        Ts::parse(value.as_str()?).map_err(|e| FromSqlError::Other(e.into()))
    }
}

// ---- row-mapping helpers ----------------------------------------------------------------------------------------

/// A value built from one result row. Tuples of up to twelve columns implement it, so a small query needs no
/// struct: `one::<(i64, String)>(db, SQL, [id])`.
pub trait FromRow: Sized {
    fn from_row(row: &Row<'_>) -> rusqlite::Result<Self>;
}

macro_rules! tuple_from_row {
    ($($index:tt $name:ident),+) => {
        impl<$($name: FromSql),+> FromRow for ($($name,)+) {
            fn from_row(row: &Row<'_>) -> rusqlite::Result<Self> {
                Ok(($(row.get($index)?,)+))
            }
        }
    };
}
tuple_from_row!(0 A);
tuple_from_row!(0 A, 1 B);
tuple_from_row!(0 A, 1 B, 2 C);
tuple_from_row!(0 A, 1 B, 2 C, 3 D);
tuple_from_row!(0 A, 1 B, 2 C, 3 D, 4 E);
tuple_from_row!(0 A, 1 B, 2 C, 3 D, 4 E, 5 F);
tuple_from_row!(0 A, 1 B, 2 C, 3 D, 4 E, 5 F, 6 G);
tuple_from_row!(0 A, 1 B, 2 C, 3 D, 4 E, 5 F, 6 G, 7 H);
tuple_from_row!(0 A, 1 B, 2 C, 3 D, 4 E, 5 F, 6 G, 7 H, 8 I);
tuple_from_row!(0 A, 1 B, 2 C, 3 D, 4 E, 5 F, 6 G, 7 H, 8 I, 9 J);
tuple_from_row!(0 A, 1 B, 2 C, 3 D, 4 E, 5 F, 6 G, 7 H, 8 I, 9 J, 10 K);
tuple_from_row!(0 A, 1 B, 2 C, 3 D, 4 E, 5 F, 6 G, 7 H, 8 I, 9 J, 10 K, 11 L);

/// The first row, or `None`.
pub fn one<T: FromRow>(db: &Connection, sql: &str, params: impl Params) -> Result<Option<T>> {
    Ok(db
        .prepare_cached(sql)?
        .query_row(params, |row| T::from_row(row))
        .optional()?)
}

pub fn all<T: FromRow>(db: &Connection, sql: &str, params: impl Params) -> Result<Vec<T>> {
    let mut statement = db.prepare_cached(sql)?;
    let rows = statement.query_map(params, |row| T::from_row(row))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// The first column of the first row; `None` when there is no row.
pub fn scalar<T: FromSql>(db: &Connection, sql: &str, params: impl Params) -> Result<Option<T>> {
    Ok(db.prepare_cached(sql)?.query_row(params, |row| row.get(0)).optional()?)
}

/// `SELECT EXISTS(...)` and `count(*)` style queries that always return one row.
pub fn value<T: FromSql>(db: &Connection, sql: &str, params: impl Params) -> Result<T> {
    Ok(db.prepare_cached(sql)?.query_row(params, |row| row.get(0))?)
}

/// Runs an INSERT, UPDATE or DELETE and returns the number of rows changed.
pub fn exec(db: &Connection, sql: &str, params: impl Params) -> Result<usize> {
    Ok(db.prepare_cached(sql)?.execute(params)?)
}

/// Runs an INSERT and returns the generated key.
pub fn insert(db: &Connection, sql: &str, params: impl Params) -> Result<i64> {
    db.prepare_cached(sql)?.execute(params)?;
    Ok(db.last_insert_rowid())
}

// ---- slugs ------------------------------------------------------------------------------------------------------

pub mod slugs {
    use super::*;

    pub const MIN_LENGTH: usize = 2;
    pub const MAX_LENGTH: usize = 63;

    #[rustfmt::skip]
    const RESERVED: &[&str] = &[
        // DNS / mail infra
        "www", "mail", "email", "smtp", "imap", "pop", "pop3", "mx", "ns", "ns1", "ns2", "dns", "ftp", "webmail",
        "postmaster", "hostmaster", "abuse", "noreply", "no-reply", "donotreply",
        // HTTP / web
        "api", "app", "apps", "web", "cdn", "static", "assets", "media", "files", "images", "img", "js", "css",
        // Admin / ops
        "admin", "administrator", "root", "ops", "devops", "support", "help", "helpdesk", "status", "health",
        "monitor", "monitoring", "metrics",
        // Auth / identity
        "auth", "login", "logout", "signin", "signup", "register", "oauth", "sso", "saml", "idp", "identity",
        "sovrain", "account", "accounts", "profile", "user", "users", "me",
        // Product / control surfaces
        "dashboard", "home", "console", "panel", "control", "settings", "config", "manage", "search",
        "webhook", "webhooks", "hooks", "callback",
        // Commerce / legal
        "billing", "payment", "payments", "checkout", "shop", "store", "pay", "invoice", "invoices", "pricing",
        "legal", "privacy", "terms", "security",
        // Content / marketing
        "blog", "news", "press", "about", "careers", "jobs", "contact", "docs", "documentation", "wiki", "kb",
        "guide", "guides", "learn", "tutorial", "faq",
        // Environments
        "dev", "development", "staging", "stage", "qa", "test", "testing", "preview", "beta", "alpha", "demo",
        "sandbox", "prod", "production", "local", "localhost",
        // Region codes: <region>.<landing host> is a node's own host, so no org may take one
        "eu", "us", "ap", "asia", "au", "ca", "uk", "de", "fr", "sa", "af", "na", "apac", "emea", "latam",
        // API versioning
        "v1", "v2", "v3", "v4",
        // Special-use (RFC 2606 / 6761)
        "example", "invalid",
        // Brand
        "atlasinc", "atlassian", "ovh",
        // Legacy product-path collisions
        "verify",
    ];

    /// Lowercase letters, digits and inner hyphens. Accents are folded first, so "Żabka" gives `zabka` rather
    /// than `abka`; register-form.js folds the same way.
    pub fn normalize(raw: &str) -> String {
        let folded: String = raw
            .trim()
            .nfkd()
            .filter(|c| !('\u{0300}'..='\u{036f}').contains(c))
            .map(|c| if c == 'ł' || c == 'Ł' { 'l' } else { c })
            .flat_map(char::to_lowercase)
            .map(|c| {
                if c.is_ascii_lowercase() || c.is_ascii_digit() {
                    c
                } else {
                    '-'
                }
            })
            .collect();
        let mut out = String::with_capacity(folded.len());
        for c in folded.trim_matches('-').chars() {
            if c != '-' || !out.ends_with('-') {
                out.push(c);
            }
        }
        out
    }

    fn is_grammatical(slug: &str) -> bool {
        let inner = slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        inner && !slug.starts_with('-') && !slug.ends_with('-')
    }

    /// A human-readable reason the slug is unacceptable, or `None` when it is fine.
    pub fn validation_error(slug: &str) -> Option<String> {
        let length = slug.encode_utf16().count();
        if length == 0 {
            return Some("Slug must not be empty.".into());
        }
        if length < MIN_LENGTH {
            return Some(format!("Slug must be at least {MIN_LENGTH} characters."));
        }
        if length > MAX_LENGTH {
            return Some(format!("Slug must be at most {MAX_LENGTH} characters."));
        }
        if slug.starts_with('-') {
            return Some("Slug must start with a letter or digit.".into());
        }
        if !is_grammatical(slug) {
            let ends = slug.ends_with('-') && is_grammatical(slug.trim_end_matches('-'));
            return Some(
                if ends {
                    "Slug must end with a letter or digit."
                } else {
                    "Slug may only contain lowercase letters, digits, and hyphens."
                }
                .into(),
            );
        }
        if RESERVED.contains(&slug) {
            return Some("Slug is reserved.".into());
        }
        None
    }

    pub fn is_valid(slug: &str) -> bool {
        validation_error(slug).is_none()
    }
}

// ---- URLs -------------------------------------------------------------------------------------------------------

/// The deployment's addresses, all derived from the landing URL: `<slug>.<landing>` for an org,
/// `<region>.<landing>` for a node.
#[derive(Clone, Debug)]
pub struct BaseUrls {
    scheme: String,
    landing_host: String,
    region_host: String,
    port: String,
}

impl BaseUrls {
    pub fn new(base_url: &str, region: &str) -> Result<BaseUrls> {
        let (scheme, rest) = base_url
            .split_once("://")
            .ok_or_else(|| anyhow!("base URL must be absolute: {base_url}"))?;
        let authority = rest.split('/').next().unwrap_or_default();
        let (host, port) = match authority.rsplit_once(':') {
            Some((host, port)) if port.bytes().all(|b| b.is_ascii_digit()) && !port.is_empty() => {
                (host, format!(":{port}"))
            }
            _ => (authority, String::new()),
        };
        if scheme.is_empty() || host.is_empty() {
            bail!("base URL must be absolute: {base_url}");
        }
        if region.trim().is_empty() {
            bail!("region must not be blank for base URL {base_url}");
        }
        let landing_host = host.to_lowercase();
        Ok(BaseUrls {
            scheme: scheme.into(),
            region_host: format!("{region}.{landing_host}"),
            landing_host,
            port,
        })
    }

    pub fn landing_host(&self) -> &str {
        &self.landing_host
    }

    /// This node's own host, `<region>.<landing>`.
    pub fn region_host(&self) -> &str {
        &self.region_host
    }

    pub fn landing_url(&self, path: &str) -> String {
        format!("{}://{}{}{path}", self.scheme, self.landing_host, self.port)
    }

    pub fn org_host(&self, slug: &str) -> String {
        format!("{slug}.{}", self.landing_host)
    }

    /// The org on its platform host, whatever its custom domain.
    pub fn platform_url(&self, slug: &str, path: &str) -> String {
        format!("{}://{}{}{path}", self.scheme, self.org_host(slug), self.port)
    }
}

/// The request host without its port, lowercased.
pub fn host_only(host_header: &str) -> String {
    host_header.split(':').next().unwrap_or_default().to_lowercase()
}

// ---- connections ------------------------------------------------------------------------------------------------

fn open_connection(file: &Path) -> Result<Connection> {
    let db = Connection::open(file).with_context(|| format!("opening database {}", file.display()))?;
    db.busy_timeout(BUSY_TIMEOUT)?;
    // The journal mode stays SQLite's default (rollback journal): Java opens the same files.
    db.pragma_update(None, "foreign_keys", "ON")?;
    db.set_prepared_statement_cache_capacity(128);
    // Unicode lower case for searches; SQLite's own lower() and LIKE fold ASCII only.
    db.create_scalar_function(
        "fold",
        1,
        rusqlite::functions::FunctionFlags::SQLITE_UTF8 | rusqlite::functions::FunctionFlags::SQLITE_DETERMINISTIC,
        |ctx| Ok(ctx.get::<Option<String>>(0)?.map(|text| text.to_lowercase())),
    )?;
    Ok(db)
}

struct PoolState {
    idle: Vec<Connection>,
    open: usize,
}

/// A small fixed pool on one database file. A connection is opened on demand and returned on drop.
struct Pool {
    file: PathBuf,
    max: usize,
    state: Mutex<PoolState>,
    returned: Condvar,
}

struct Checkout<'a> {
    pool: &'a Pool,
    db: Option<Connection>,
}

impl Drop for Checkout<'_> {
    fn drop(&mut self) {
        let mut state = self.pool.state.lock().expect("pool lock");
        match self.db.take() {
            Some(db) => state.idle.push(db),
            None => state.open -= 1,
        }
        self.pool.returned.notify_one();
    }
}

impl Pool {
    fn new(file: PathBuf, max: usize) -> Pool {
        Pool {
            file,
            max,
            state: Mutex::new(PoolState {
                idle: Vec::new(),
                open: 0,
            }),
            returned: Condvar::new(),
        }
    }

    fn checkout(&self) -> Result<Checkout<'_>> {
        let mut state = self.state.lock().expect("pool lock");
        loop {
            if let Some(db) = state.idle.pop() {
                return Ok(Checkout {
                    pool: self,
                    db: Some(db),
                });
            }
            if state.open < self.max {
                state.open += 1;
                drop(state);
                let mut checkout = Checkout { pool: self, db: None };
                checkout.db = Some(open_connection(&self.file)?);
                return Ok(checkout);
            }
            state = self.returned.wait(state).expect("pool lock");
        }
    }

    fn read<T>(&self, work: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        let checkout = self.checkout()?;
        work(checkout.db.as_ref().expect("checked-out connection"))
    }

    /// IMMEDIATE: a deferred transaction that reads before it writes gets SQLITE_BUSY at once, without waiting
    /// out busy_timeout, while another connection writes.
    fn write<T>(&self, work: impl FnOnce(&Transaction<'_>) -> Result<T>) -> Result<T> {
        let mut checkout = self.checkout()?;
        let tx = checkout
            .db
            .as_mut()
            .expect("checked-out connection")
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let out = work(&tx)?;
        tx.commit()?;
        Ok(out)
    }

    fn migrate(&self, changelog: &str) -> Result<usize> {
        let mut checkout = self.checkout()?;
        migrate::migrate(checkout.db.as_mut().expect("checked-out connection"), changelog)
    }
}

tokio::task_local! {
    static RAY_ID: String;
}

thread_local! {
    static BLOCKING_RAY_ID: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
}

/// Runs `request` with its ray id, which [`current_ray_id`] answers on this task and on every blocking task it
/// starts through [`spawn_blocking`]: the equivalent of the Java access log filter's MDC entry.
pub async fn with_ray_id<F: Future>(ray_id: String, request: F) -> F::Output {
    RAY_ID.scope(ray_id, request).await
}

/// The ray id of the request being served; `None` in background work and outside a request.
pub fn current_ray_id() -> Option<String> {
    BLOCKING_RAY_ID
        .with_borrow(Clone::clone)
        .or_else(|| RAY_ID.try_with(Clone::clone).ok())
}

/// `tokio::task::spawn_blocking` that keeps the request's ray id visible to `work`.
pub async fn spawn_blocking<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, tokio::task::JoinError> {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            BLOCKING_RAY_ID.set(None);
        }
    }
    let ray_id = current_ray_id();
    tokio::task::spawn_blocking(move || {
        BLOCKING_RAY_ID.set(ray_id);
        let _reset = Reset;
        work()
    })
    .await
}

async fn on_blocking_pool<T: Send + 'static>(work: impl FnOnce() -> Result<T> + Send + 'static) -> Result<T> {
    spawn_blocking(work).await.context("database task panicked")?
}

macro_rules! database_api {
    ($owner:ident) => {
        impl $owner {
            /// Runs read-only work on the blocking pool.
            pub async fn read<T, F>(self: &Arc<Self>, work: F) -> Result<T>
            where
                T: Send + 'static,
                F: FnOnce(&Connection) -> Result<T> + Send + 'static,
            {
                let me = self.clone();
                on_blocking_pool(move || me.pool.read(work)).await
            }

            /// Runs work in one `BEGIN IMMEDIATE` transaction on the blocking pool: committed on `Ok`, rolled
            /// back on `Err`. Slow hashing belongs before this call, never inside.
            pub async fn write<T, F>(self: &Arc<Self>, work: F) -> Result<T>
            where
                T: Send + 'static,
                F: FnOnce(&Transaction<'_>) -> Result<T> + Send + 'static,
            {
                let me = self.clone();
                on_blocking_pool(move || me.pool.write(work)).await
            }

            /// `read` for code already on a blocking thread (background jobs, tests).
            pub fn read_blocking<T>(&self, work: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
                self.pool.read(work)
            }

            /// `write` for code already on a blocking thread.
            pub fn write_blocking<T>(&self, work: impl FnOnce(&Transaction<'_>) -> Result<T>) -> Result<T> {
                self.pool.write(work)
            }
        }
    };
}

// ---- node database ----------------------------------------------------------------------------------------------

/// The node's own database, `node.sqlite`: custom-domain index, certificates, slug pool.
pub struct Node {
    pool: Pool,
}
database_api!(Node);

/// One row of `custom_domain_index`: a customer's host and the org that owns it.
#[derive(Clone, Debug, PartialEq)]
pub struct CustomDomain {
    pub host: String,
    pub slug: String,
    pub inserted_at: Ts,
    pub primary: bool,
}

impl FromRow for CustomDomain {
    fn from_row(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(CustomDomain {
            host: row.get(0)?,
            slug: row.get(1)?,
            inserted_at: row.get(2)?,
            primary: row.get::<_, i64>(3)? == 1,
        })
    }
}

/// host → org slug for customer domains, and each org's primary host. Written together with the org's own
/// `custom_domains` row, which is the source of truth.
pub mod custom_domain_index {
    use super::*;

    const COLUMNS: &str = "SELECT host, slug, inserted_at, is_primary FROM custom_domain_index";

    pub fn find(db: &Connection, host: &str) -> Result<Option<CustomDomain>> {
        one(db, &format!("{COLUMNS} WHERE host = ?1"), [host.to_lowercase()])
    }

    pub fn find_by_slug(db: &Connection, slug: &str) -> Result<Option<CustomDomain>> {
        one(db, &format!("{COLUMNS} WHERE slug = ?1"), [slug])
    }

    pub fn primary_host(db: &Connection, slug: &str) -> Result<Option<String>> {
        Ok(find_by_slug(db, slug)?
            .filter(|entry| entry.primary)
            .map(|entry| entry.host))
    }

    pub fn hosts(db: &Connection) -> Result<Vec<String>> {
        Ok(
            all::<(String,)>(db, "SELECT host FROM custom_domain_index ORDER BY host", [])?
                .into_iter()
                .map(|r| r.0)
                .collect(),
        )
    }

    pub fn hosts_for(db: &Connection, slug: &str) -> Result<Vec<String>> {
        let rows = all::<(String,)>(
            db,
            "SELECT host FROM custom_domain_index WHERE slug = ?1 ORDER BY host",
            [slug],
        )?;
        Ok(rows.into_iter().map(|r| r.0).collect())
    }

    /// Claims a host for an org; the caller has already validated and lowercased it.
    pub fn add(db: &Connection, host: &str, slug: &str, now: Ts) -> Result<()> {
        if let Some(existing) = find(db, host)? {
            bail!("custom domain {host} already indexed for org {}", existing.slug);
        }
        exec(
            db,
            "INSERT INTO custom_domain_index (host, slug, inserted_at) VALUES (?1, ?2, ?3)",
            params![host, slug, now.to_java_string()],
        )?;
        Ok(())
    }

    pub fn mark_primary(db: &Connection, host: &str) -> Result<()> {
        exec(
            db,
            "UPDATE custom_domain_index SET is_primary = 1 WHERE host = ?1",
            [host],
        )?;
        Ok(())
    }

    /// Makes `claims` (host, primary) the complete set indexed for `slug`. Run it inside `Node::write`: a host
    /// another org owns violates the primary key and rolls everything back.
    pub fn replace_for_slug(tx: &Transaction<'_>, slug: &str, claims: &[(String, bool)], now: Ts) -> Result<()> {
        exec(tx, "DELETE FROM custom_domain_index WHERE slug = ?1", [slug])?;
        for (host, primary) in claims {
            exec(
                tx,
                "INSERT INTO custom_domain_index (host, slug, inserted_at, is_primary) VALUES (?1, ?2, ?3, ?4)",
                params![host.to_lowercase(), slug, now.to_java_string(), *primary as i64],
            )?;
        }
        Ok(())
    }

    pub fn remove(db: &Connection, host: &str) -> Result<()> {
        exec(
            db,
            "DELETE FROM custom_domain_index WHERE host = ?1",
            [host.to_lowercase()],
        )?;
        Ok(())
    }
}

// ---- org handles ------------------------------------------------------------------------------------------------

/// Another reader or writer kept an org's swap lock past the wait.
#[derive(Debug, thiserror::Error)]
#[error("Organization '{slug}' stayed busy for {wait_ms} ms; its write lock was not free")]
pub struct OrgBusy {
    pub slug: String,
    pub wait_ms: u128,
}

#[derive(Debug, thiserror::Error)]
#[error("Slug already taken: {0}")]
pub struct SlugTaken(pub String);

/// One organization's database. Shared (`Arc`) by every request of that org and by background work; the cache
/// drops it only when nobody else holds it.
pub struct Org {
    slug: String,
    pool: Pool,
    /// Requests hold it shared for their lifetime; an import swap takes it exclusively.
    swap: Arc<RwLock<()>>,
    swappers_waiting: AtomicUsize,
    last_used_ms: AtomicU64,
    /// Set by [`Tenancy::forget`] while someone still holds this handle: the file under it was replaced or
    /// deleted, so the next [`Tenancy::org`] looks at the file again before handing this same handle out.
    forgotten: AtomicBool,
}
database_api!(Org);

impl Org {
    pub fn slug(&self) -> &str {
        &self.slug
    }

    /// Whether an exclusive operation (an import swap) is queued; long background work checks this to step aside.
    pub fn is_swap_waiting(&self) -> bool {
        self.swappers_waiting.load(Ordering::Relaxed) > 0
    }

    /// Whether both handles are the same organization of the same deployment: the slug and the data
    /// directory, not the identity of the handle. Several applications can run in one process (tests do).
    pub fn is_same_org(&self, other: &Org) -> bool {
        self.pool.file == other.pool.file
    }
}

impl Org {
    /// Runs `work` while this org has no connection open: waits for the checked-out ones to come back, closes
    /// them all and holds new checkouts back until `work` returns. For replacing the file under the handle (an
    /// import swap): a connection that outlived the rename would write its rollback journal beside the new file.
    /// Blocking; call it on the blocking pool.
    pub fn with_connections_closed<T>(&self, work: impl FnOnce() -> Result<T>) -> Result<T> {
        let mut state = self.pool.state.lock().expect("pool lock");
        while state.idle.len() < state.open {
            // A wake-up meant for a waiting checkout may have reached this thread instead: pass it on.
            self.pool.returned.notify_one();
            let waited = self.pool.returned.wait_timeout(state, Duration::from_millis(20));
            state = waited.expect("pool lock").0;
        }
        state.idle.clear();
        state.open = 0;
        work()
    }
}

/// Builds an org database beside the live ones (an import's replacement): creates `file` (mode 0600), migrates
/// it, runs `fill` in one transaction and closes it, so no journal is left beside a file about to be renamed.
/// The caller removes the file when this fails.
pub fn build_org_file<T>(file: &Path, fill: impl FnOnce(&Transaction<'_>) -> Result<T>) -> Result<T> {
    let name = file.display().to_string();
    reserve_file(file, &name)?;
    let pool = Pool::new(file.to_path_buf(), 1);
    pool.migrate(migrate::ORG)
        .with_context(|| format!("migrating import database {name}"))?;
    pool.write(fill)
}

/// An org entered for one unit of work (a request, a background task): the handle plus the shared swap guard.
/// Take it once; it is not reentrant.
pub struct OrgHandle {
    org: Arc<Org>,
    guard: Mutex<Option<OwnedRwLockReadGuard<()>>>,
}

/// What handlers receive: `ctx.read(|db| ...)`, `ctx.write(|tx| ...)`, `ctx.slug()`.
pub type OrgCtx = Arc<OrgHandle>;

impl Deref for OrgHandle {
    type Target = Arc<Org>;

    fn deref(&self) -> &Arc<Org> {
        &self.org
    }
}

struct WaitingSwapper<'a>(&'a AtomicUsize);

impl<'a> WaitingSwapper<'a> {
    fn new(counter: &'a AtomicUsize) -> Self {
        counter.fetch_add(1, Ordering::Relaxed);
        WaitingSwapper(counter)
    }
}

impl Drop for WaitingSwapper<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

impl OrgHandle {
    /// Runs `work` with no other reader or writer on the org. This handle's shared hold is released first
    /// (it cannot be upgraded) and taken again afterwards.
    ///
    /// Fails with [`OrgBusy`] when the lock is not free within `wait`; nothing ran.
    pub async fn exclusively<T>(&self, wait: Duration, work: impl AsyncFnOnce() -> Result<T>) -> Result<T> {
        drop(self.guard.lock().expect("swap guard lock").take());
        let outcome = self.run_exclusive(wait, work).await;
        let shared = self.org.swap.clone().read_owned().await;
        *self.guard.lock().expect("swap guard lock") = Some(shared);
        outcome
    }

    async fn run_exclusive<T>(&self, wait: Duration, work: impl AsyncFnOnce() -> Result<T>) -> Result<T> {
        let exclusive = {
            let _waiting = WaitingSwapper::new(&self.org.swappers_waiting);
            tokio::time::timeout(wait, self.org.swap.write()).await
        };
        let Ok(_exclusive) = exclusive else {
            return Err(OrgBusy {
                slug: self.org.slug.clone(),
                wait_ms: wait.as_millis(),
            }
            .into());
        };
        work().await
    }
}

// ---- tenancy ----------------------------------------------------------------------------------------------------

struct Slot {
    org: tokio::sync::OnceCell<Arc<Org>>,
    /// One caller at a time looks again at the file of a forgotten handle.
    reviving: tokio::sync::Mutex<()>,
}

/// Names of the regions of this deployment; `<region>.<landing>` is a node's host, never an org's.
pub type Regions = Arc<dyn Fn() -> Vec<String> + Send + Sync>;

pub struct Settings {
    pub data_dir: PathBuf,
    pub urls: BaseUrls,
    pub regions: Regions,
    pub cache_max: usize,
    pub idle: Duration,
}

/// The entry point to all data: resolves hosts, hands out the node and org handles, provisions orgs.
pub struct Tenancy {
    orgs_dir: PathBuf,
    urls: BaseUrls,
    regions: Regions,
    node: Arc<Node>,
    keys: Arc<Keys>,
    slots: Mutex<HashMap<String, Arc<Slot>>>,
    cache_max: usize,
    idle: Duration,
    started: Instant,
}

/// What a new organization starts with.
pub struct Provisioning {
    pub organization_name: String,
    pub slug: String,
    pub login: String,
    /// The first user's unverified email as typed, or `None` to register without one.
    pub email: Option<String>,
    pub hashed_password: String,
    pub agreements: Vec<crate::agreements::Agreement>,
    pub avatar_style: Option<AvatarStyle>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Provisioned {
    pub slug: String,
    pub user_id: i64,
    pub login: String,
    /// Plaintext link token and typed code; `None` when provisioned without an email.
    pub verify_token: Option<String>,
    pub verify_code: Option<String>,
}

fn create_private_dir(dir: &Path) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt as _;
    if dir.exists() {
        return Ok(());
    }
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .with_context(|| format!("creating data directory {}", dir.display()))
}

impl Tenancy {
    /// Creates the data directories, opens `node.sqlite` and migrates it. A failure here fails the boot.
    pub fn open(settings: Settings, keys: Arc<Keys>) -> Result<Tenancy> {
        create_private_dir(&settings.data_dir)?;
        let orgs_dir = settings.data_dir.join("orgs");
        std::fs::create_dir_all(&orgs_dir)
            .with_context(|| format!("creating orgs directory {}", orgs_dir.display()))?;
        let node = Node {
            pool: Pool::new(settings.data_dir.join("node.sqlite"), NODE_CONNECTIONS),
        };
        node.pool
            .migrate(migrate::NODE)
            .context("node database migration failed")?;
        Ok(Tenancy {
            orgs_dir,
            urls: settings.urls,
            regions: settings.regions,
            node: Arc::new(node),
            keys,
            slots: Mutex::new(HashMap::new()),
            cache_max: settings.cache_max,
            idle: settings.idle,
            started: Instant::now(),
        })
    }

    pub fn node(&self) -> &Arc<Node> {
        &self.node
    }

    pub fn keys(&self) -> &Arc<Keys> {
        &self.keys
    }

    pub fn urls(&self) -> &BaseUrls {
        &self.urls
    }

    // -- hosts --

    /// Maps a request host to an org slug: `<slug>.<landing>` directly, anything else through the custom-domain
    /// index. The landing host and every region host belong to no org. The slug is not validated here.
    pub async fn slug_for_host(&self, host_header: &str) -> Result<Option<String>> {
        let host = host_only(host_header);
        if host.is_empty() || host == self.urls.landing_host {
            return Ok(None);
        }
        if let Some(label) = host.strip_suffix(&format!(".{}", self.urls.landing_host)) {
            // A slug is a single DNS label, and a region name is never a slug: that host is a node's own.
            let foreign = label.contains('.') || (self.regions)().iter().any(|region| region == label);
            return Ok(if foreign { None } else { Some(label.to_string()) });
        }
        self.node
            .read(move |db| Ok(custom_domain_index::find(db, &host)?.map(|entry| entry.slug)))
            .await
    }

    pub async fn custom_domain_of(&self, slug: &str) -> Result<Option<CustomDomain>> {
        let slug = slug.to_string();
        self.node
            .read(move |db| custom_domain_index::find_by_slug(db, &slug))
            .await
    }

    /// The org at its one canonical address: its primary custom domain when it has one, else the platform host.
    pub async fn org_url(&self, slug: &str, path: &str) -> Result<String> {
        match self.custom_domain_of(slug).await? {
            Some(domain) if domain.primary => Ok(format!("https://{}{path}", domain.host)),
            _ => Ok(self.urls.platform_url(slug, path)),
        }
    }

    // -- paths --

    /// `<orgs>/<slug>.db`; refuses anything that is not a valid slug, so no path can be built from a hostile name.
    pub fn org_file(&self, slug: &str) -> Result<PathBuf> {
        if !slugs::is_valid(slug) {
            bail!("Invalid slug: {slug}");
        }
        Ok(self.orgs_dir.join(format!("{slug}.db")))
    }

    fn sibling(&self, slug: &str, suffix: &str) -> Result<PathBuf> {
        Ok(self.org_file(slug)?.with_file_name(format!("{slug}.db{suffix}")))
    }

    /// A new, unused place for an import to build its replacement database; never ends in ".db".
    pub fn fresh_import_file(&self, slug: &str) -> Result<PathBuf> {
        self.sibling(slug, &format!(".import-{}", crypto::uuid4()))
    }

    /// The database the last import replaced, kept as a one-generation safety net.
    pub fn pre_import_file(&self, slug: &str) -> Result<PathBuf> {
        self.sibling(slug, ".pre-import")
    }

    /// The org's encrypted vault blobs.
    pub fn blobs_dir(&self, slug: &str) -> Result<PathBuf> {
        self.sibling(slug, ".blobs")
    }

    pub fn fresh_import_blobs_dir(&self, slug: &str) -> Result<PathBuf> {
        self.sibling(slug, &format!(".blobs.import-{}", crypto::uuid4()))
    }

    pub fn pre_import_blobs_dir(&self, slug: &str) -> Result<PathBuf> {
        self.sibling(slug, ".blobs.pre-import")
    }

    pub fn orgs_dir(&self) -> &Path {
        &self.orgs_dir
    }

    pub fn exists(&self, slug: &str) -> bool {
        self.org_file(slug).is_ok_and(|file| file.exists())
    }

    /// Slugs of all provisioned orgs (one `<slug>.db` file each), sorted.
    pub fn list_slugs(&self) -> Result<Vec<String>> {
        let entries = std::fs::read_dir(&self.orgs_dir)
            .with_context(|| format!("listing orgs directory {}", self.orgs_dir.display()))?;
        let mut found: Vec<String> = entries
            .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
            .filter_map(|name| name.strip_suffix(".db").map(String::from))
            .filter(|slug| slugs::is_valid(slug))
            .collect();
        found.sort();
        Ok(found)
    }

    // -- handles --

    fn now_ms(&self) -> u64 {
        self.started.elapsed().as_millis() as u64
    }

    /// The org's shared handle, opened and migrated on first use. `None` when no such org exists. There is
    /// never a second live handle for a slug: every holder shares one swap lock and one pool.
    pub async fn org(&self, slug: &str) -> Result<Option<Arc<Org>>> {
        let file = self.org_file(slug)?;
        let slot = self.slot(slug);
        let opened = slot.org.get_or_try_init(|| self.open_org(slug, file.clone())).await;
        let org = match opened {
            Ok(org) => org.clone(),
            Err(error) => {
                self.forget(slug);
                return match error.is::<OrgMissing>() {
                    true => Ok(None),
                    false => Err(error),
                };
            }
        };
        if org.forgotten.load(Ordering::Acquire) && !revive(&slot, &org, file).await? {
            return Ok(None);
        }
        org.last_used_ms.store(self.now_ms(), Ordering::Relaxed);
        Ok(Some(org))
    }

    fn slot(&self, slug: &str) -> Arc<Slot> {
        let mut slots = self.slots.lock().expect("org cache lock");
        let fresh = || {
            Arc::new(Slot {
                org: tokio::sync::OnceCell::new(),
                reviving: tokio::sync::Mutex::new(()),
            })
        };
        slots.entry(slug.to_string()).or_insert_with(fresh).clone()
    }

    async fn open_org(&self, slug: &str, file: PathBuf) -> Result<Arc<Org>> {
        let org = Org {
            slug: slug.to_string(),
            pool: Pool::new(file.clone(), ORG_CONNECTIONS),
            swap: Arc::new(RwLock::new(())),
            swappers_waiting: AtomicUsize::new(0),
            last_used_ms: AtomicU64::new(self.now_ms()),
            forgotten: AtomicBool::new(false),
        };
        on_blocking_pool(move || {
            if !file.exists() {
                return Err(OrgMissing.into());
            }
            org.pool
                .migrate(migrate::ORG)
                .with_context(|| format!("migrating org database {}", file.display()))?;
            Ok(Arc::new(org))
        })
        .await
    }

    /// Enters an org for one unit of work, holding its swap lock shared until the handle is dropped.
    pub async fn enter(&self, slug: &str) -> Result<Option<OrgCtx>> {
        let Some(org) = self.org(slug).await? else {
            return Ok(None);
        };
        let guard = org.swap.clone().read_owned().await;
        Ok(Some(Arc::new(OrgHandle {
            org,
            guard: Mutex::new(Some(guard)),
        })))
    }

    /// Says the org's file was replaced, renamed or deleted. A handle nobody holds is dropped. One still held
    /// stays the slug's only handle, marked: a second one would have a swap lock of its own, and an import
    /// could then run beside the requests it must exclude. [`Tenancy::org`] looks at the file again.
    pub fn forget(&self, slug: &str) {
        let mut slots = self.slots.lock().expect("org cache lock");
        let held = slots
            .get(slug)
            .and_then(|slot| slot.org.get())
            .filter(|org| Arc::strong_count(org) > 1);
        match held {
            Some(org) => org.forgotten.store(true, Ordering::Release),
            None => {
                slots.remove(slug);
            }
        }
    }

    /// Closes handles nobody holds that sat idle past the timeout, then the least recently used ones over the
    /// cache size. A handle in use is never closed: its connections live as long as the last `Arc`.
    pub fn sweep(&self) {
        let now = self.now_ms();
        let mut slots = self.slots.lock().expect("org cache lock");
        let mut unused: Vec<(u64, String)> = slots
            .iter()
            .filter_map(|(slug, slot)| {
                slot.org
                    .get()
                    .filter(|org| Arc::strong_count(org) == 1 && Arc::strong_count(slot) == 1)
                    .map(|org| (org.last_used_ms.load(Ordering::Relaxed), slug.clone()))
            })
            .collect();
        unused.sort();
        let over = slots.len().saturating_sub(self.cache_max);
        for (position, (last_used, slug)) in unused.into_iter().enumerate() {
            let is_forgotten = slots
                .get(&slug)
                .and_then(|slot| slot.org.get())
                .is_some_and(|org| org.forgotten.load(Ordering::Acquire));
            let is_idle = now.saturating_sub(last_used) >= self.idle.as_millis() as u64;
            if position < over || is_idle || is_forgotten {
                slots.remove(&slug);
            }
        }
    }

    pub fn cached_orgs(&self) -> usize {
        self.slots.lock().expect("org cache lock").len()
    }

    // -- provisioning --

    /// Creates an organization: reserves `<slug>.db` atomically (mode 0600), migrates it, and writes the CMK,
    /// the organization row, the first user and the built-in groups in one transaction. Fails with
    /// [`SlugTaken`] when the file exists; any later failure removes the file again.
    pub async fn provision(&self, request: Provisioning, now: Ts) -> Result<Provisioned> {
        if request.hashed_password.is_empty() {
            bail!("hashedPassword is required");
        }
        let file = self.org_file(&request.slug)?;
        reserve_file(&file, &request.slug)?;
        let slug = request.slug.clone();
        let outcome = self.fill_new_org(request, now).await;
        if outcome.is_err() {
            self.forget(&slug);
            let _ = std::fs::remove_file(&file);
            self.remove_live_agreements(slug).await;
        }
        outcome
    }

    async fn remove_live_agreements(&self, slug: String) {
        let removed = self.node.write(move |tx| agreements::remove_live(tx, &slug)).await;
        if let Err(error) = removed {
            tracing::error!("Agreements of an organization that failed to provision stay recorded: {error:#}");
        }
    }

    async fn fill_new_org(&self, request: Provisioning, now: Ts) -> Result<Provisioned> {
        let (slug, login) = (request.slug.clone(), request.login.clone());
        let agreements: Vec<_> = request
            .agreements
            .iter()
            .filter(|agreement| agreements::DOCUMENTS.contains(&agreement.document.as_str()))
            .cloned()
            .collect();
        self.node
            .write(move |tx| {
                exec(tx, "DELETE FROM organization_deletion WHERE slug = ?1", [&slug])?;
                agreements::remove_live(tx, &slug)?;
                agreements::record(tx, &slug, &agreements, &login, Via::Registration, now)
            })
            .await?;
        let org = self
            .org(&request.slug)
            .await?
            .ok_or_else(|| anyhow!("org file for {} vanished while provisioning", request.slug))?;
        let keys = self.keys.clone();
        org.write(move |tx| {
            keys.provision_cmk(tx, now)?;
            write_first_rows(tx, &request, now)
        })
        .await
    }
}

/// Brings a forgotten handle that is still held back into use: waits for its connections, closes them (they
/// belong to the file that was replaced), and migrates the file now at the path. False when there is no file
/// any more: the handle then stays forgotten, nobody new gets it, and its holders' connections are left alone
/// (reopening one would create an empty file at the path).
async fn revive(slot: &Slot, org: &Arc<Org>, file: PathBuf) -> Result<bool> {
    let _one_at_a_time = slot.reviving.lock().await;
    if !org.forgotten.load(Ordering::Acquire) {
        return Ok(true);
    }
    let org = org.clone();
    on_blocking_pool(move || {
        if !file.exists() {
            return Ok(false);
        }
        // Cleared first: a `forget` that lands while this runs must not be lost.
        org.forgotten.store(false, Ordering::Release);
        org.with_connections_closed(|| Ok(()))?;
        org.pool
            .migrate(migrate::ORG)
            .with_context(|| format!("migrating org database {}", file.display()))?;
        Ok(true)
    })
    .await
}

#[derive(Debug, thiserror::Error)]
#[error("no org database file")]
struct OrgMissing;

fn reserve_file(file: &Path, slug: &str) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt as _;
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(file)
    {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(SlugTaken(slug.to_string()).into()),
        Err(e) => Err(anyhow!("reserving org file {}: {e}", file.display())),
    }
}

const INSERT_ORGANIZATION: &str =
    "INSERT INTO organization (id, name, slug, plan, inserted_at, updated_at) VALUES (1, ?1, ?2, 'FREE', ?3, ?3)";
const INSERT_USER: &str = "INSERT INTO users (login, external_id, email_canonical, email_original, hashed_password,
    timezone, locale, inserted_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, 'UTC', 'en', ?6, ?6)";
const INSERT_TOKEN: &str =
    "INSERT INTO user_tokens (user_id, token, context, sent_to, inserted_at) VALUES (?1, ?2, ?3, ?4, ?5)";
const INSERT_GROUP: &str =
    "INSERT INTO groups (name, external_id, description, builtin_kind, \"system\", default_group,
    inserted_at, updated_at) VALUES (?1, ?2, ?3, ?4, 1, ?5, ?6, ?6)";
const PROTECT_GROUP: &str = "INSERT OR IGNORE INTO delegation_protected_groups (group_id, inserted_at) VALUES (?1, ?2)";
const INSERT_PROFILE: &str =
    "INSERT INTO user_profiles (user_id, display_name, first_name, last_name, inserted_at, updated_at)
    VALUES (?1, NULL, NULL, NULL, ?2, ?2)";
const INSERT_MEMBERSHIP: &str = "INSERT INTO group_memberships (group_id, user_id, inserted_at) VALUES (?1, ?2, ?3)";

fn write_first_rows(tx: &Transaction<'_>, request: &Provisioning, now: Ts) -> Result<Provisioned> {
    exec(
        tx,
        INSERT_ORGANIZATION,
        params![request.organization_name, request.slug, now],
    )?;
    let canonical = request.email.as_ref().map(|email| email.to_lowercase());
    let user_id = insert(
        tx,
        INSERT_USER,
        params![
            request.login,
            crypto::global_id(),
            canonical,
            request.email,
            request.hashed_password,
            now
        ],
    )?;
    let mut verification = (None, None);
    if let Some(email) = &request.email {
        let (token, code) = (crypto::token(), crypto::typed_code(crypto::TYPED_CODE_LENGTH));
        exec(
            tx,
            INSERT_TOKEN,
            params![user_id, crypto::token_hash(&token), "EMAIL_VERIFY", email, now],
        )?;
        exec(
            tx,
            INSERT_TOKEN,
            params![user_id, crypto::token_hash(&code), "EMAIL_VERIFY_CODE", email, now],
        )?;
        verification = (Some(token), Some(code));
    }
    let group = |name: &str, description: &str, kind: &str, default: i64| {
        insert(
            tx,
            INSERT_GROUP,
            params![name, crypto::global_id(), description, kind, default, now],
        )
    };
    let everyone = group("All", "Everyone in this organization", "ALL", 1)?;
    let admins = group("Admins", "Organization administrators", "ADMINS", 0)?;
    let owners = group("Owners", "Organization owners", "OWNERS", 0)?;
    exec(tx, PROTECT_GROUP, params![admins, now])?;
    exec(tx, PROTECT_GROUP, params![owners, now])?;
    exec(tx, INSERT_PROFILE, params![user_id, now])?;
    exec(tx, INSERT_MEMBERSHIP, params![everyone, user_id, now])?;
    exec(tx, INSERT_MEMBERSHIP, params![owners, user_id, now])?;
    if let Some(style) = request.avatar_style {
        avatars::save_style(tx, style, now)?;
    }
    Ok(Provisioned {
        slug: request.slug.clone(),
        user_id,
        login: request.login.clone(),
        verify_token: verification.0,
        verify_code: verification.1,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::Mek;

    const DEV_MEK: &str = "ZGV2LWluc2VjdXJlLW1hc3Rlci1rZXktMDAwMDAwMDA=";

    fn tenancy_with(dir: &Path, cache_max: usize, idle: Duration) -> Tenancy {
        let keys = Arc::new(Keys::new(Mek::load(DEV_MEK, &dir.join("mek-fingerprint")).unwrap()));
        let settings = Settings {
            data_dir: dir.to_path_buf(),
            urls: BaseUrls::new("http://idp.localhost:8080", "local").unwrap(),
            regions: Arc::new(|| vec!["local".to_string(), "eu".to_string()]),
            cache_max,
            idle,
        };
        Tenancy::open(settings, keys).unwrap()
    }

    fn tenancy(dir: &Path) -> Tenancy {
        tenancy_with(dir, 256, Duration::from_secs(1800))
    }

    fn request(slug: &str) -> Provisioning {
        Provisioning {
            organization_name: "Acme Inc".into(),
            slug: slug.into(),
            login: "ada".into(),
            email: Some("Ada@Example.com".into()),
            hashed_password: "$2a$04$x".into(),
            agreements: Vec::new(),
            avatar_style: None,
        }
    }

    #[test]
    fn should_write_nine_fraction_digits_and_read_any_iso_instant() {
        // given
        let whole = Ts::parse("2026-09-18T10:12:03Z").unwrap();
        let millis = Ts::parse("2026-09-18T10:12:03.41Z").unwrap();
        let nanos = Ts::parse("1970-01-01T00:00:01.000000005Z").unwrap();
        // when
        let stored = [whole.to_string(), millis.to_string(), nanos.to_string()];
        let java = [whole.to_java_string(), millis.to_java_string(), nanos.to_java_string()];
        // then
        assert_eq!(
            stored,
            [
                "2026-09-18T10:12:03.000000000Z",
                "2026-09-18T10:12:03.410000000Z",
                "1970-01-01T00:00:01.000000005Z"
            ]
        );
        assert_eq!(
            java,
            [
                "2026-09-18T10:12:03Z",
                "2026-09-18T10:12:03.410Z",
                "1970-01-01T00:00:01.000000005Z"
            ]
        );
        assert_eq!(Ts::parse(&stored[1]).unwrap(), millis);
        assert!(Ts::parse("yesterday").is_err());
    }

    #[test]
    fn should_order_and_shift_timestamps() {
        // given
        let t = Ts::parse("2026-03-29T00:59:59.5Z").unwrap();
        // when
        let later = t.plus(Duration::from_secs(1));
        // then
        assert!(t.is_before(later) && later.minus(Duration::from_secs(1)) == t);
        assert_eq!((t.epoch_second(), t.epoch_milli()), (1774745999, 1774745999500));
        assert_eq!(
            (
                t.hour_in("Europe/Warsaw"),
                later.hour_in("Europe/Warsaw"),
                t.hour_in("Nowhere/Land")
            ),
            (1, 3, 0)
        );
    }

    #[test]
    fn should_round_trip_ts_through_sqlite_as_text() {
        // given
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE t (at TEXT)").unwrap();
        let at = Ts::parse("2026-09-18T10:12:03.000000007Z").unwrap();
        // when
        exec(&db, "INSERT INTO t VALUES (?1)", [at]).unwrap();
        // then
        assert_eq!(
            scalar::<String>(&db, "SELECT at FROM t", []).unwrap().unwrap(),
            "2026-09-18T10:12:03.000000007Z"
        );
        assert_eq!(one::<(Ts,)>(&db, "SELECT at FROM t", []).unwrap(), Some((at,)));
        assert_eq!(scalar::<Option<Ts>>(&db, "SELECT NULL", []).unwrap(), Some(None));
    }

    #[test]
    fn should_normalize_slugs_as_java_does() {
        // given
        let cases = [
            ("  Żabka  ", "zabka"),
            ("Acme Inc.", "acme-inc"),
            ("--a__b--", "a-b"),
            ("Łódź Café", "lodz-cafe"),
            ("", ""),
            ("ＡＢＣ", "abc"),
        ];
        // when
        let normalized: Vec<String> = cases.iter().map(|(raw, _)| slugs::normalize(raw)).collect();
        // then
        assert_eq!(normalized, cases.map(|(_, expected)| expected));
    }

    #[test]
    fn should_explain_why_a_slug_is_refused() {
        // given
        let long = "a".repeat(64);
        let cases = [
            ("", Some("Slug must not be empty.")),
            ("a", Some("Slug must be at least 2 characters.")),
            (long.as_str(), Some("Slug must be at most 63 characters.")),
            ("-ab", Some("Slug must start with a letter or digit.")),
            ("ab-", Some("Slug must end with a letter or digit.")),
            (
                "a_b",
                Some("Slug may only contain lowercase letters, digits, and hyphens."),
            ),
            (
                "Acme",
                Some("Slug may only contain lowercase letters, digits, and hyphens."),
            ),
            (
                "../etc",
                Some("Slug may only contain lowercase letters, digits, and hyphens."),
            ),
            ("www", Some("Slug is reserved.")),
            ("eu", Some("Slug is reserved.")),
            ("verify", Some("Slug is reserved.")),
            ("acme", None),
            ("a-1", None),
        ];
        // when
        let verdicts: Vec<Option<String>> = cases.iter().map(|(slug, _)| slugs::validation_error(slug)).collect();
        // then
        assert_eq!(verdicts, cases.map(|(_, expected)| expected.map(String::from)));
    }

    #[test]
    fn should_derive_urls_from_the_landing_url() {
        // given
        let local = BaseUrls::new("http://idp.localhost:8080", "local").unwrap();
        let prod = BaseUrls::new("https://Sovrain.net", "eu").unwrap();
        // when / then
        assert_eq!(
            local.platform_url("acme", "/login"),
            "http://acme.idp.localhost:8080/login"
        );
        assert_eq!(
            (local.landing_host(), local.region_host()),
            ("idp.localhost", "local.idp.localhost")
        );
        assert_eq!(
            (prod.org_host("wd"), prod.landing_url("/x")),
            ("wd.sovrain.net".to_string(), "https://sovrain.net/x".to_string())
        );
        assert!(BaseUrls::new("sovrain.net", "eu").is_err() && BaseUrls::new("https://sovrain.net", " ").is_err());
    }

    #[tokio::test]
    async fn should_resolve_hosts_to_slugs() {
        // given
        let dir = tempfile::tempdir().unwrap();
        let t = tenancy(dir.path());
        t.node
            .write(|tx| custom_domain_index::add(tx, "login.acme.com", "acme", Ts::now()))
            .await
            .unwrap();
        let cases = [
            ("acme.idp.localhost:8080", Some("acme")),
            ("ACME.IDP.LOCALHOST", Some("acme")),
            ("idp.localhost:8080", None),
            ("eu.idp.localhost", None),
            ("local.idp.localhost", None),
            ("a.b.idp.localhost", None),
            ("login.acme.com", Some("acme")),
            ("Login.Acme.com:443", Some("acme")),
            ("other.example", None),
            ("", None),
            ("www.idp.localhost", Some("www")),
        ];
        // when
        let mut resolved = Vec::new();
        for (host, _) in cases {
            resolved.push(t.slug_for_host(host).await.unwrap());
        }
        // then
        assert_eq!(resolved, cases.map(|(_, slug)| slug.map(String::from)));
    }

    #[tokio::test]
    async fn should_keep_the_custom_domain_index() {
        // given
        let dir = tempfile::tempdir().unwrap();
        let t = tenancy(dir.path());
        let now = Ts::parse("2026-09-18T10:12:03.410Z").unwrap();
        // when
        t.node
            .write(move |tx| custom_domain_index::add(tx, "login.acme.com", "acme", now))
            .await
            .unwrap();
        let twice = t
            .node
            .write(move |tx| custom_domain_index::add(tx, "login.acme.com", "other", now))
            .await;
        let before = t.org_url("acme", "/login").await.unwrap();
        t.node
            .write(|tx| custom_domain_index::mark_primary(tx, "login.acme.com"))
            .await
            .unwrap();
        let after = t.org_url("acme", "/login").await.unwrap();
        // then
        assert!(twice.unwrap_err().to_string().contains("already indexed for org acme"));
        assert_eq!(
            (before.as_str(), after.as_str()),
            ("http://acme.idp.localhost:8080/login", "https://login.acme.com/login")
        );
        let stored = t
            .node
            .read(|db| scalar::<String>(db, "SELECT inserted_at FROM custom_domain_index", []))
            .await
            .unwrap();
        assert_eq!(stored.as_deref(), Some("2026-09-18T10:12:03.410Z"));
        // and when
        let claims = vec![("SSO.acme.com".to_string(), true)];
        t.node
            .write(move |tx| custom_domain_index::replace_for_slug(tx, "acme", &claims, now))
            .await
            .unwrap();
        // then
        assert_eq!(t.node.read(custom_domain_index::hosts).await.unwrap(), ["sso.acme.com"]);
        t.node
            .write(|tx| custom_domain_index::remove(tx, "SSO.ACME.COM"))
            .await
            .unwrap();
        assert_eq!(t.custom_domain_of("acme").await.unwrap(), None);
    }

    #[tokio::test]
    async fn should_provision_an_org_with_its_first_user_and_built_in_groups() {
        // given
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let t = tenancy(dir.path());
        let now = Ts::parse("2026-09-18T10:12:03Z").unwrap();
        // when
        let made = t.provision(request("acme"), now).await.unwrap();
        // then
        let file = t.org_file("acme").unwrap();
        assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(
            std::fs::metadata(dir.path().join("orgs")).unwrap().permissions().mode() & 0o700,
            0o700
        );
        assert_eq!((made.user_id, made.login.as_str()), (1, "ada"));
        assert_eq!(made.verify_token.as_ref().unwrap().len(), 44);
        assert_eq!(made.verify_code.as_ref().unwrap().len(), 8);
        let org = t.org("acme").await.unwrap().unwrap();
        let token = made.verify_token.unwrap();
        let facts = org
            .read(move |db| {
                Ok((
                    one::<(String, String, String, String)>(db, "SELECT name, slug, plan, inserted_at FROM organization WHERE id = 1", [])?,
                    one::<(String, String, String, String, String, i64)>(db, "SELECT login, email_canonical, email_original, timezone, locale, length(external_id) FROM users", [])?,
                    all::<(String, String, i64, i64)>(db, "SELECT name, builtin_kind, \"system\", default_group FROM groups ORDER BY id", [])?,
                    all::<(String,)>(db, "SELECT g.name FROM group_memberships m JOIN groups g ON g.id = m.group_id ORDER BY g.id", [])?,
                    all::<(String,)>(db, "SELECT g.name FROM delegation_protected_groups p JOIN groups g ON g.id = p.group_id ORDER BY g.id", [])?,
                    value::<i64>(db, "SELECT count(*) FROM user_tokens WHERE token = ?1 AND context = 'EMAIL_VERIFY' AND sent_to = 'Ada@Example.com'", [crypto::token_hash(&token).to_vec()])?,
                    all::<(String, Option<i64>)>(db, "SELECT name, kek_id FROM symmetric_cryptographic_key", [])?,
                    value::<i64>(db, "SELECT count(*) FROM user_profiles WHERE user_id = 1 AND display_name IS NULL", [])?,
                ))
            })
            .await
            .unwrap();
        assert_eq!(
            facts.0,
            Some((
                "Acme Inc".into(),
                "acme".into(),
                "FREE".into(),
                "2026-09-18T10:12:03.000000000Z".into()
            ))
        );
        assert_eq!(
            facts.1,
            Some((
                "ada".into(),
                "ada@example.com".into(),
                "Ada@Example.com".into(),
                "UTC".into(),
                "en".into(),
                22
            ))
        );
        assert_eq!(
            facts.2,
            [
                ("All".into(), "ALL".into(), 1, 1),
                ("Admins".into(), "ADMINS".into(), 1, 0),
                ("Owners".into(), "OWNERS".into(), 1, 0)
            ]
        );
        assert_eq!(facts.3, [("All".to_string(),), ("Owners".to_string(),)]);
        assert_eq!(facts.4, [("Admins".to_string(),), ("Owners".to_string(),)]);
        assert_eq!((facts.5, facts.7), (1, 1));
        assert_eq!(facts.6, [("CUSTOMER_MASTER_KEY".to_string(), None)]);
        assert_eq!(t.list_slugs().unwrap(), ["acme"]);
    }

    #[tokio::test]
    async fn should_refuse_a_taken_slug_and_leave_the_existing_org_alone() {
        // given
        let dir = tempfile::tempdir().unwrap();
        let t = tenancy(dir.path());
        t.provision(request("acme"), Ts::now()).await.unwrap();
        // when
        let again = t.provision(request("acme"), Ts::now()).await.unwrap_err();
        let reserved = t.provision(request("www"), Ts::now()).await.unwrap_err();
        let no_password = t
            .provision(
                Provisioning {
                    hashed_password: String::new(),
                    avatar_style: None,
                    ..request("beta-1")
                },
                Ts::now(),
            )
            .await
            .unwrap_err();
        // then
        assert!(again.is::<SlugTaken>(), "{again}");
        assert!(reserved.to_string().contains("Invalid slug: www"));
        assert!(no_password.to_string().contains("hashedPassword is required") && !t.exists("beta-1"));
        assert!(t.exists("acme") && t.org("acme").await.unwrap().is_some());
    }

    #[tokio::test]
    async fn should_answer_none_for_an_unknown_org_and_migrate_lazily_on_first_open() {
        // given
        let dir = tempfile::tempdir().unwrap();
        let t = tenancy(dir.path());
        std::fs::write(dir.path().join("orgs/empty.db"), b"").unwrap();
        // when
        let unknown = t.org("ghost").await.unwrap();
        let opened = t.org("empty").await.unwrap().unwrap();
        // then
        assert!(unknown.is_none() && t.cached_orgs() == 1);
        let ledger = opened
            .read(|db| value::<i64>(db, "SELECT count(*) FROM DATABASECHANGELOG", []))
            .await
            .unwrap();
        assert!(ledger >= 28, "{ledger}");
        assert!(t.org("../../etc/passwd").await.is_err());
    }

    #[tokio::test]
    async fn should_roll_back_a_failed_write_and_apply_pragmas() {
        // given
        let dir = tempfile::tempdir().unwrap();
        let t = tenancy(dir.path());
        t.provision(request("acme"), Ts::now()).await.unwrap();
        let org = t.org("acme").await.unwrap().unwrap();
        // when
        let failed: Result<()> = org
            .write(|tx| {
                exec(tx, "UPDATE organization SET name = 'changed'", [])?;
                bail!("refused after writing")
            })
            .await;
        let orphan = org
            .write(|tx| {
                exec(
                    tx,
                    "INSERT INTO group_memberships (group_id, user_id, inserted_at) VALUES (99, 99, 'x')",
                    [],
                )
            })
            .await;
        // then
        assert!(failed.is_err() && orphan.is_err());
        let facts = org
            .read(|db| {
                Ok((
                    value::<String>(db, "SELECT name FROM organization", [])?,
                    value::<i64>(db, "PRAGMA foreign_keys", [])?,
                    value::<i64>(db, "PRAGMA busy_timeout", [])?,
                    value::<String>(db, "PRAGMA journal_mode", [])?,
                    value::<String>(db, "SELECT fold('ŁUKASZ Ä')", [])?,
                ))
            })
            .await
            .unwrap();
        assert_eq!(facts, ("Acme Inc".into(), 1, 5000, "delete".into(), "łukasz ä".into()));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn should_let_readers_and_writers_work_concurrently_without_losing_updates() {
        // given
        let dir = tempfile::tempdir().unwrap();
        let t = Arc::new(tenancy(dir.path()));
        t.provision(request("acme"), Ts::now()).await.unwrap();
        let org = t.org("acme").await.unwrap().unwrap();
        org.write(|tx| Ok(tx.execute_batch("CREATE TABLE counter (n INTEGER); INSERT INTO counter VALUES (0)")?))
            .await
            .unwrap();
        // when: read-then-write in each transaction, which a deferred transaction would lose or fail
        let mut tasks = Vec::new();
        for worker in 0..16 {
            let org = org.clone();
            tasks.push(tokio::spawn(async move {
                if worker % 2 == 0 {
                    return org
                        .read(|db| value::<i64>(db, "SELECT n FROM counter", []))
                        .await
                        .map(|_| ());
                }
                for _ in 0..10 {
                    org.write(|tx| {
                        let n: i64 = value(tx, "SELECT n FROM counter", [])?;
                        exec(tx, "UPDATE counter SET n = ?1", [n + 1])
                    })
                    .await?;
                }
                Ok(())
            }));
        }
        for task in tasks {
            task.await.unwrap().unwrap();
        }
        // then
        assert_eq!(
            org.read(|db| value::<i64>(db, "SELECT n FROM counter", []))
                .await
                .unwrap(),
            80
        );
    }

    #[tokio::test]
    async fn should_exclude_requests_while_a_swap_runs_and_refuse_a_swap_that_cannot_start() {
        // given
        let dir = tempfile::tempdir().unwrap();
        let t = Arc::new(tenancy(dir.path()));
        t.provision(request("acme"), Ts::now()).await.unwrap();
        let importer = t.enter("acme").await.unwrap().unwrap();
        let other_request = t.enter("acme").await.unwrap().unwrap();
        // when: another request is still inside
        let busy = importer
            .exclusively(Duration::from_millis(50), async || Ok(()))
            .await
            .unwrap_err();
        // then
        assert!(busy.is::<OrgBusy>(), "{busy}");
        assert_eq!(
            busy.to_string(),
            "Organization 'acme' stayed busy for 50 ms; its write lock was not free"
        );
        assert!(!importer.is_swap_waiting());

        // when: it left, the swap runs and a newcomer waits for it
        drop(other_request);
        let entered_during_swap = Arc::new(AtomicUsize::new(0));
        let (flag, tenancy) = (entered_during_swap.clone(), t.clone());
        let swapped = importer
            .exclusively(Duration::from_secs(1), async move || {
                let newcomer = tokio::spawn(async move {
                    let _ctx = tenancy.enter("acme").await.unwrap().unwrap();
                    flag.fetch_add(1, Ordering::SeqCst);
                });
                tokio::time::sleep(Duration::from_millis(80)).await;
                let seen = entered_during_swap.load(Ordering::SeqCst);
                Ok((seen, newcomer))
            })
            .await
            .unwrap();
        // then
        assert_eq!(swapped.0, 0);
        swapped.1.await.unwrap();
        // and the importer holds the org shared again, so a second swap by someone else cannot start
        let second = t.enter("acme").await.unwrap().unwrap();
        assert!(
            second
                .exclusively(Duration::from_millis(30), async || Ok(()))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn should_evict_idle_handles_but_never_one_in_use() {
        // given
        let dir = tempfile::tempdir().unwrap();
        let t = tenancy_with(dir.path(), 256, Duration::ZERO);
        t.provision(request("acme"), Ts::now()).await.unwrap();
        t.provision(request("beta-1"), Ts::now()).await.unwrap();
        let held = t.org("acme").await.unwrap().unwrap();
        // when
        t.sweep();
        // then
        assert_eq!(t.cached_orgs(), 1);
        assert!(Arc::ptr_eq(&held, &t.org("acme").await.unwrap().unwrap()));
        assert_eq!(
            held.read(|db| value::<String>(db, "SELECT slug FROM organization", []))
                .await
                .unwrap(),
            "acme"
        );
        // and when
        drop(held);
        t.sweep();
        // then
        assert_eq!(t.cached_orgs(), 0);
    }

    #[tokio::test]
    async fn should_keep_one_handle_and_one_swap_lock_for_a_slug_across_forget() {
        // given: a request is inside the org when its handle is forgotten
        let dir = tempfile::tempdir().unwrap();
        let t = tenancy(dir.path());
        t.provision(request("acme"), Ts::now()).await.unwrap();
        let inside = t.enter("acme").await.unwrap().unwrap();
        // when
        t.forget("acme");
        let later = t.enter("acme").await.unwrap().unwrap();
        let swap_beside_the_request = later.exclusively(Duration::from_millis(20), async || Ok(())).await;
        // then: the newcomer got the same handle, so its swap waits for the request and gives up
        assert!(Arc::ptr_eq(&**inside, &**later));
        assert!(swap_beside_the_request.unwrap_err().is::<OrgBusy>());
        assert_eq!(
            later
                .read(|db| value::<String>(db, "SELECT slug FROM organization", []))
                .await
                .unwrap(),
            "acme"
        );
        // and when nobody holds it, forgetting drops it and the next caller opens a new one
        drop((inside, later));
        t.forget("acme");
        assert_eq!(t.cached_orgs(), 0);
        assert!(t.org("acme").await.unwrap().is_some());
    }

    #[tokio::test]
    async fn should_hand_nobody_a_forgotten_handle_whose_file_is_gone() {
        // given: the org is deleted while a request still holds it
        let dir = tempfile::tempdir().unwrap();
        let t = tenancy(dir.path());
        t.provision(request("acme"), Ts::now()).await.unwrap();
        let held = t.org("acme").await.unwrap().unwrap();
        // when
        t.forget("acme");
        std::fs::remove_file(t.org_file("acme").unwrap()).unwrap();
        let after_deletion = t.org("acme").await.unwrap();
        drop(held);
        t.sweep();
        // then
        assert!(after_deletion.is_none());
        assert_eq!(t.cached_orgs(), 0);
        assert!(t.org("acme").await.unwrap().is_none());
        assert!(!t.org_file("acme").unwrap().exists());
    }

    #[tokio::test]
    async fn should_tell_the_same_org_by_slug_and_deployment_not_by_handle() {
        // given: two deployments in one process, each with an org of the same slug
        let (one, other) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (a, b) = (tenancy(one.path()), tenancy(other.path()));
        a.provision(request("acme"), Ts::now()).await.unwrap();
        a.provision(request("beta-1"), Ts::now()).await.unwrap();
        b.provision(request("acme"), Ts::now()).await.unwrap();
        let first = a.org("acme").await.unwrap().unwrap();
        // when: dropped from the cache and opened again, it is another handle of the same org
        a.slots.lock().unwrap().clear();
        let reopened = a.org("acme").await.unwrap().unwrap();
        // then
        assert!(!Arc::ptr_eq(&first, &reopened) && first.is_same_org(&reopened));
        assert!(!first.is_same_org(&a.org("beta-1").await.unwrap().unwrap()));
        assert!(!first.is_same_org(&b.org("acme").await.unwrap().unwrap()));
    }

    #[tokio::test]
    async fn should_evict_the_least_recently_used_over_the_cache_size() {
        // given
        let dir = tempfile::tempdir().unwrap();
        let t = tenancy_with(dir.path(), 1, Duration::from_secs(3600));
        t.provision(request("acme"), Ts::now()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(5)).await;
        t.provision(request("beta-1"), Ts::now()).await.unwrap();
        // when
        t.sweep();
        // then
        assert_eq!(t.cached_orgs(), 1);
        assert!(t.slots.lock().unwrap().contains_key("beta-1"));
    }

    #[tokio::test]
    async fn should_build_sibling_paths_that_never_end_in_db() {
        // given
        let dir = tempfile::tempdir().unwrap();
        let t = tenancy(dir.path());
        // when
        let names: Vec<String> = [
            t.pre_import_file("acme"),
            t.blobs_dir("acme"),
            t.pre_import_blobs_dir("acme"),
            t.fresh_import_file("acme"),
            t.fresh_import_blobs_dir("acme"),
        ]
        .into_iter()
        .map(|p| p.unwrap().file_name().unwrap().to_string_lossy().into_owned())
        .collect();
        // then
        assert_eq!(
            &names[..3],
            ["acme.db.pre-import", "acme.db.blobs", "acme.db.blobs.pre-import"]
        );
        assert!(names[3].starts_with("acme.db.import-") && names[4].starts_with("acme.db.blobs.import-"));
        assert!(t.blobs_dir("..").is_err());
    }
}

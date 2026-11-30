//! SCIM 2.0 provisioning (RFC 7643, RFC 7644). The idp is a SCIM CLIENT only: it pushes users and groups to
//! service providers ("SP") and serves no SCIM endpoint. Everything SCIM lives in this file, including all SQL
//! of the `scim_*` tables and the `<slug>.scim` marker file. Java: `scim/**`, `org/scim/**`.
//!
//! Reading order:
//!  1. limits and tables          every bound, the run order, the backoff ladder, the terminal error codes
//!  2. context                    `Scim`: one org, its keys, the SP client, the clock; `Refused` for admin errors
//!  3. URL guard and DNS pinning  what may be called at all, and which address is then connected to
//!  4. SP client                  one request (`send`), its classification (`classify`), the SCIM operations
//!  5. records and SQL            connections, mappings, scope, identity map, SP groups, jobs (state machine)
//!  6. token crypto, markers      bearer token under the SCIM DEK; which orgs the tick visits
//!  7. payload and mappings       the User payload, its hash, mapping-path rules, retired paths
//!  8. diff                       desired state (loader) against the identity map (engine) = planned operations
//!  9. queue                      planned operations become job rows; repeat suppression
//! 10. runner                     due jobs against the SP; `verdict` maps each SP outcome to a job state
//! 11. reconcile                  the SP's listing repairs the identity map; it never deletes in the SP
//! 12. admin service              connection, tests, mapping, scope, impact previews, SP group names
//! 13. background entry points    tick, reconcile, retention per org (scheduled from jobs.rs)
//!
//! Everything here blocks (SQLite, and SP calls through `block_on`): call it from [`blocking`] or a blocking
//! thread, never directly from an async task.
//!
//! Security checks, each named where it is made: the URL guard at save and on every request; the connection
//! goes to the address that was checked (added over Java, which documents the DNS-rebinding gap as open); no
//! proxy (added: a proxy would resolve the name again); same origin as the base URL for every request and for
//! advertised endpoints; redirects never followed; 10 s timeouts; 4 MiB response cap; the token only ever in
//! the Authorization header and masked in `Debug`; 401/403 pause the connection; 429 honours Retry-After up to
//! 24 h; terminal `scimType` stops retrying.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use reqwest::{Method, Url};
use rusqlite::types::{FromSql, FromSqlError, FromSqlResult, ToSql, ToSqlOutput, Value, ValueRef};
use rusqlite::{Connection as Db, Row, params, params_from_iter};
use serde_json::{Value as Json, json};

use crate::crypto::{self, KeyName, Keys};
use crate::domain::accounts::UserStatus;
use crate::domain::attributes::is_built_in;
use crate::domain::{Refusal, Switch};
use crate::rules;
use crate::tenancy::{FromRow, Org, Tenancy, Ts, all, exec, insert, one, scalar, slugs, value};
use crate::url_guard::Loopback;

// ---- 1. limits and tables ---------------------------------------------------------------------------------------

const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
/// Bodies kept in results, transcripts and job rows are cut to this many characters.
const MAX_STORED_TEXT: usize = 2000;
const DEFAULT_RATE_LIMIT_WAIT: Duration = Duration::from_secs(60);
const MAX_RATE_LIMIT_WAIT: Duration = Duration::from_secs(24 * 3600);
const MAX_TOKEN_LENGTH: usize = 8192;

const SCIM_MEDIA_TYPE: &str = "application/scim+json";
/// Some SPs only ever serve application/json and answer 406 to a scim+json-only Accept.
const ACCEPTED_MEDIA_TYPES: &str = "application/scim+json, application/json";
const PATCH_OP_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
const USER_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
const GROUP_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";

/// RFC 7644 §3.12 codes that describe the request, not the moment: a byte-identical retry fails identically.
/// `uniqueness` is deliberately absent: a retried create looks the account up first and adopts it.
#[rustfmt::skip]
const TERMINAL_SCIM_TYPES: [&str; 8] = [
    "mutability", "invalidSyntax", "invalidPath", "noTarget", "invalidValue", "invalidVers",
    "invalidFilter", "sensitive",
];

/// Paths a mapping may never target: the connection's settings own them.
#[rustfmt::skip]
pub const RESERVED_PATHS: [&str; 8] = [
    "schemas", "id", "userName", "externalId", "active", "groups", "meta", "password",
];
/// RFC 7643 multi-valued User attributes: always sent as arrays of objects, never scalars.
#[rustfmt::skip]
const MULTI_VALUED: [&str; 8] = [
    "emails", "phoneNumbers", "addresses", "ims", "photos", "entitlements", "roles", "x509Certificates",
];
const CUSTOM_PREFIX: &str = "user_attributes.";

/// Order in which one run executes due jobs: accounts first, then groups, removals last.
#[rustfmt::skip]
pub const RUN_ORDER: [JobKind; 7] = [
    JobKind::UserCreate, JobKind::UserUpdate, JobKind::GroupUpdate, JobKind::GroupCreate,
    JobKind::GroupDelete, JobKind::UserDeactivate, JobKind::UserDelete,
];
/// Bounds one tick: an initial sync of thousands drains over several ticks instead of one.
pub const MAX_JOBS_PER_TICK: usize = 200;
/// Wall-clock bound on one connection's run, so one slow SP cannot hold up every other org's sync.
pub const MAX_RUN_DURATION: Duration = Duration::from_secs(45);
/// How long a claimed job may look alive before the next run assumes its process died.
pub const CLAIM_TIMEOUT: Duration = Duration::from_secs(15 * 60);
/// Retry ladder for failed jobs. Nothing is dropped: the last rung repeats until the retention sweep.
#[rustfmt::skip]
const BACKOFF: [Duration; 7] = [
    Duration::from_secs(30), Duration::from_secs(60), Duration::from_secs(5 * 60),
    Duration::from_secs(30 * 60), Duration::from_secs(3600), Duration::from_secs(5 * 3600),
    Duration::from_secs(24 * 3600),
];
/// The cancel window: a queued job waits this long before the runner may claim it.
pub const ENQUEUE_DELAY: Duration = Duration::from_secs(3 * 60);
/// How long a cancel keeps its subject out of the queue.
pub const CANCEL_COOLDOWN: Duration = Duration::from_secs(5 * 60);
/// Finished jobs are the Activity log for this long.
pub const RETENTION: Duration = Duration::from_secs(30 * 86_400);

const PAGE_SIZE: u32 = 200;
const MAX_PAGE_COUNT: u32 = 500;
const MAX_RESOURCES: usize = 50_000;
/// "Reconcile now" runs in the admin's request, and a full listing is hundreds of round trips.
const LISTING_BUDGET: Duration = Duration::from_secs(45);
const SEEN_REFRESH: Duration = Duration::from_secs(3600);
const RETIRED_HORIZON: Duration = Duration::from_secs(30 * 86_400);
const MAX_RETIRED_PATHS: usize = 50;
const MAX_SCOPE_ENTRIES: usize = 5_000;
const MAX_MAPPING_ENTRIES: usize = 200;
const MAX_SP_NAME_LENGTH: usize = 255;
const MAX_GROUP_QUERY_LENGTH: usize = 200;

/// Failed attempts are 1-based.
pub fn backoff_delay(failed_attempts: i64) -> Duration {
    let rung = failed_attempts.clamp(1, BACKOFF.len() as i64) as usize;
    BACKOFF[rung - 1]
}

/// An enum stored as its Java name in a TEXT column.
macro_rules! text_enum {
    ($(#[$meta:meta])* $name:ident { $($variant:ident = $text:literal),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub enum $name { $($variant),+ }

        impl $name {
            pub const ALL: &[$name] = &[$($name::$variant),+];

            pub fn as_str(self) -> &'static str {
                match self { $($name::$variant => $text),+ }
            }

            pub fn parse(text: &str) -> Option<$name> {
                match text { $($text => Some($name::$variant),)+ _ => None }
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl ToSql for $name {
            fn to_sql(&self) -> rusqlite::Result<ToSqlOutput<'_>> {
                Ok(ToSqlOutput::from(self.as_str()))
            }
        }

        impl FromSql for $name {
            fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
                $name::parse(value.as_str()?).ok_or(FromSqlError::InvalidType)
            }
        }
    };
}

text_enum! {
    /// Declaration order is the order of a plan (and of the Activity list inside one batch).
    JobKind {
        UserCreate = "USER_CREATE",
        UserUpdate = "USER_UPDATE",
        GroupCreate = "GROUP_CREATE",
        GroupUpdate = "GROUP_UPDATE",
        GroupDelete = "GROUP_DELETE",
        UserDeactivate = "USER_DEACTIVATE",
        UserDelete = "USER_DELETE",
    }
}
text_enum! {
    /// Job lifecycle; the transitions are the `MOVES` table. FAILED keeps retrying, REJECTED has stopped
    /// until the configuration changes.
    JobState {
        Queued = "QUEUED",
        Running = "RUNNING",
        Ok = "OK",
        Failed = "FAILED",
        Rejected = "REJECTED",
        Skipped = "SKIPPED",
        Canceled = "CANCELED",
        Superseded = "SUPERSEDED",
    }
}
text_enum! { Pagination { Index = "INDEX", Cursor = "CURSOR" } }
text_enum! { TestStatus { Ok = "OK", AuthFailed = "AUTH_FAILED", Timeout = "TIMEOUT", Error = "ERROR" } }
text_enum! {
    /// Which IdP field seeds SCIM `userName`.
    UsernameSource { Email = "EMAIL", Login = "LOGIN", Id = "ID", ExternalId = "EXTERNAL_ID" }
}
text_enum! {
    /// How "remove this account" is sent to the SP.
    Deprov { Deactivate = "DEACTIVATE", Delete = "DELETE" }
}
text_enum! {
    /// CREATED: a group this connection made and may rename or delete. LINKED: an SP group an admin picked.
    Origin { Created = "CREATED", Linked = "LINKED" }
}

// ---- 2. context -------------------------------------------------------------------------------------------------

pub type Clock = Arc<dyn Fn() -> Ts + Send + Sync>;

/// A request the admin can fix (Java ApplicationAdminException): the web layer shows the message.
fn refused<T>(message: impl Into<String>) -> Result<T> {
    Err(Refusal::rejected(message).into())
}

/// SCIM for one organization: its database, the keys that seal the bearer token, the SP client and the clock.
#[derive(Clone)]
pub struct Scim {
    org: Arc<Org>,
    keys: Arc<Keys>,
    orgs_dir: PathBuf,
    client: SpClient,
    clock: Clock,
}

impl Scim {
    pub fn new(tenancy: &Tenancy, org: &Arc<Org>, client: &SpClient, clock: Clock) -> Scim {
        Scim {
            org: org.clone(),
            keys: tenancy.keys().clone(),
            orgs_dir: tenancy.orgs_dir().to_path_buf(),
            client: client.clone(),
            clock,
        }
    }

    pub fn now(&self) -> Ts {
        (self.clock)()
    }

    pub fn slug(&self) -> &str {
        self.org.slug()
    }

    pub fn read<T>(&self, work: impl FnOnce(&Db) -> Result<T>) -> Result<T> {
        self.org.read_blocking(work)
    }

    /// One `BEGIN IMMEDIATE` transaction.
    pub fn write<T>(&self, work: impl FnOnce(&Db) -> Result<T>) -> Result<T> {
        self.org.write_blocking(|tx| work(tx))
    }
}

/// Runs SCIM work off the async executor; every public function of this file belongs inside.
pub async fn blocking<T: Send + 'static>(work: impl FnOnce() -> Result<T> + Send + 'static) -> Result<T> {
    tokio::task::spawn_blocking(work).await.context("SCIM task panicked")?
}

fn block_on<T>(future: impl Future<Output = T>) -> T {
    tokio::runtime::Handle::current().block_on(future)
}

/// At most `max` characters, with an ellipsis when cut.
fn trimmed(text: &str, max: usize) -> String {
    match text.char_indices().nth(max) {
        Some((cut, _)) => format!("{}…", &text[..cut]),
        None => text.to_string(),
    }
}

fn stored(text: &str) -> String {
    trimmed(text, MAX_STORED_TEXT)
}

/// `java.time.Duration.toString()`, which job errors and banners have always shown: `PT30S`, `PT1H5M`.
fn java_duration(d: Duration) -> String {
    let (hours, minutes, seconds) = (d.as_secs() / 3600, d.as_secs() % 3600 / 60, d.as_secs() % 60);
    let mut out = String::from("PT");
    if hours > 0 {
        out.push_str(&format!("{hours}H"));
    }
    if minutes > 0 {
        out.push_str(&format!("{minutes}M"));
    }
    let fraction = format!("{:09}", d.subsec_nanos());
    let fraction = fraction.trim_end_matches('0');
    if !fraction.is_empty() {
        out.push_str(&format!("{seconds}.{fraction}S"));
    } else if seconds > 0 || out.len() == 2 {
        out.push_str(&format!("{seconds}S"));
    }
    out
}

// JSON as Jackson reads it, so an SP's quirks are tolerated exactly as before: a numeric id is its text, a
// "true" string is a boolean, an object where an array was expected is iterated by value.

fn text(node: &Json) -> Option<String> {
    match node {
        Json::Null => None,
        Json::String(s) => Some(s.clone()),
        Json::Bool(b) => Some(b.to_string()),
        Json::Number(n) => Some(n.to_string()),
        Json::Array(_) | Json::Object(_) => Some(String::new()),
    }
}

fn flag(node: &Json, default: bool) -> bool {
    match node {
        Json::Bool(b) => *b,
        Json::Number(n) => n.as_f64().is_some_and(|n| n != 0.0),
        Json::String(s) if s.trim() == "true" => true,
        Json::String(s) if s.trim() == "false" => false,
        _ => default,
    }
}

fn elements(node: &Json) -> Vec<&Json> {
    match node {
        Json::Array(items) => items.iter().collect(),
        Json::Object(fields) => fields.values().collect(),
        _ => Vec::new(),
    }
}

/// The first JSON value of the text; like Jackson, whatever follows it is ignored.
fn parse_json(body: &str) -> Option<Json> {
    serde_json::Deserializer::from_str(body)
        .into_iter::<Json>()
        .next()?
        .ok()
}

// ---- 3. URL guard and DNS pinning -------------------------------------------------------------------------------

/// The addresses a URL may be connected to: resolved ONCE and every one of them checked by
/// `url_guard::check_for_scim`: https and routable addresses; in development a host that is purely loopback
/// may use any scheme (an SP next to the IdP). Java allows loopback everywhere.
///
/// Fails with the reason when the URL has no host, does not resolve, or any address is refused.
pub fn checked_addresses(url: &Url, loopback: Loopback) -> Result<Vec<SocketAddr>, String> {
    crate::url_guard::check_for_scim(url.as_str(), loopback)
        .map(|checked| checked.addresses().to_vec())
        .map_err(|refusal| refusal.to_string())
}

/// The only name resolution the SP client has: it answers with the addresses `checked_addresses` approved for
/// the request being sent, so the connection cannot go anywhere the guard did not look (DNS rebinding).
#[derive(Default)]
struct Pins(Mutex<HashMap<String, Vec<SocketAddr>>>);

impl reqwest::dns::Resolve for Pins {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let pinned = self.0.lock().expect("pins lock").get(name.as_str()).cloned();
        Box::pin(async move {
            match pinned {
                Some(addresses) => Ok(Box::new(addresses.into_iter()) as reqwest::dns::Addrs),
                None => Err("host was not checked by the URL guard".into()),
            }
        })
    }
}

/// Whether `url` sits on the scheme, host and port of the connection's base URL. The SP itself names its
/// resource endpoints, so without this a hostile `/ResourceTypes` could point our writes, bearer token
/// included, at any host it likes.
fn is_same_origin(base_url: &str, url: &Url) -> bool {
    Url::parse(base_url).is_ok_and(|base| {
        base.scheme() == url.scheme()
            && base.host_str().is_some()
            && base.host_str() == url.host_str()
            && base.port_or_known_default() == url.port_or_known_default()
    })
}

/// Query stripped: filters carry userNames. Bodies and the bearer token are never logged.
fn sanitize(url: &Url) -> String {
    let port = url.port().map(|p| format!(":{p}")).unwrap_or_default();
    format!(
        "{}://{}{port}{}",
        url.scheme(),
        url.host_str().unwrap_or(""),
        url.path()
    )
}

// ---- 4. SP client -----------------------------------------------------------------------------------------------

/// What discovery learned about the SP; `schemas_json` is `None` when it serves none.
#[derive(Clone, Debug, PartialEq)]
pub struct Capabilities {
    pub patch_supported: bool,
    pub filter_supported: bool,
    pub users_endpoint: String,
    pub groups_endpoint: String,
    pub pagination: Pagination,
    pub schemas_json: Option<String>,
}

impl Capabilities {
    /// Nothing discovered yet; filtering is assumed until an SP denies it, since create needs it.
    pub fn none() -> Capabilities {
        Capabilities {
            patch_supported: false,
            filter_supported: true,
            users_endpoint: "/Users".into(),
            groups_endpoint: "/Groups".into(),
            pagination: Pagination::Index,
            schemas_json: None,
        }
    }
}

/// One SP as a request sees it. `wire`, when set, receives one entry per exchange (sanitized URL, status,
/// bounded bodies, never the token): the connection test shows it as a transcript.
#[derive(Clone)]
pub struct Target {
    base_url: String,
    token: String,
    pub capabilities: Capabilities,
    wire: Option<Arc<Mutex<String>>>,
}

impl Target {
    pub fn new(base_url: &str, token: &str, capabilities: Capabilities) -> Result<Target> {
        if base_url.trim().is_empty() {
            bail!("SCIM target has no base URL");
        }
        Ok(Target {
            base_url: base_url.strip_suffix('/').unwrap_or(base_url).to_string(),
            token: token.to_string(),
            capabilities,
            wire: None,
        })
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub fn with_capabilities(mut self, discovered: Capabilities) -> Target {
        self.capabilities = discovered;
        self
    }

    pub fn with_wire_log(mut self, log: Arc<Mutex<String>>) -> Target {
        self.wire = Some(log);
        self
    }

    fn record(&self, entry: String) {
        if let Some(wire) = &self.wire {
            let mut log = wire.lock().expect("wire log lock");
            log.push_str(&entry);
            log.push('\n');
        }
    }

    fn absolute(&self, endpoint: &str) -> String {
        if endpoint.starts_with("http://") || endpoint.starts_with("https://") {
            return endpoint.to_string();
        }
        if endpoint.starts_with('/') {
            return format!("{}{endpoint}", self.base_url);
        }
        format!("{}/{endpoint}", self.base_url)
    }

    fn users_url(&self) -> String {
        self.absolute(&self.capabilities.users_endpoint)
    }

    fn groups_url(&self) -> String {
        self.absolute(&self.capabilities.groups_endpoint)
    }
}

/// Masks the token: one careless `{target:?}` must not put a live SP credential in the log.
impl fmt::Debug for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Target[base_url={}, capabilities={:?}, token=***]",
            self.base_url, self.capabilities
        )
    }
}

/// Why an SP call did not succeed. Each maps to a distinct worker behaviour (`verdict`).
#[derive(Clone, Debug, PartialEq)]
pub enum Failure {
    /// 401 or 403: the SP no longer accepts the bearer token.
    AuthFailed {
        detail: String,
    },
    RateLimited {
        retry_after: Duration,
    },
    /// Any other non-2xx answer, or an unparseable 2xx body. `scim_type` is the SP's own RFC 7644 §3.12 code.
    SpError {
        status: u16,
        body: String,
        scim_type: Option<String>,
    },
    /// The SP was not reached, or the request was blocked before sending.
    Network {
        detail: String,
        timed_out: bool,
    },
}

pub type Sp<T> = Result<T, Failure>;

impl Failure {
    fn sp_error(status: u16, body: impl Into<String>) -> Failure {
        Failure::SpError {
            status,
            body: body.into(),
            scim_type: None,
        }
    }

    fn network(detail: impl Into<String>) -> Failure {
        Failure::Network {
            detail: detail.into(),
            timed_out: false,
        }
    }

    /// True when a byte-identical retry is pointless.
    pub fn is_permanent(&self) -> bool {
        match self {
            Failure::SpError { status, scim_type, .. } => {
                *status == 501 || scim_type.as_deref().is_some_and(|t| TERMINAL_SCIM_TYPES.contains(&t))
            }
            _ => false,
        }
    }

    /// RFC 7644 §3.4.2.2 lets an SP refuse any filter, even one it advertises support for.
    pub fn is_filter_refusal(&self) -> bool {
        matches!(self, Failure::SpError { status: 400 | 501, .. })
    }

    pub fn is_not_found(&self) -> bool {
        matches!(self, Failure::SpError { status: 404, .. })
    }

    /// One headline for a banner or a log line; never a body.
    pub fn describe(&self) -> String {
        match self {
            Failure::AuthFailed { .. } => "the SP rejected the bearer token (401)".into(),
            Failure::RateLimited { retry_after } => {
                format!("429 rate-limited, retry after {}", java_duration(*retry_after))
            }
            Failure::SpError {
                status,
                scim_type: Some(scim_type),
                ..
            } => format!("HTTP {status} ({scim_type})"),
            Failure::SpError { status, .. } => format!("HTTP {status}"),
            Failure::Network {
                detail,
                timed_out: true,
            } => format!("no response from the SP: {detail}"),
            Failure::Network { detail, .. } => detail.clone(),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct RemoteUser {
    pub id: Option<String>,
    pub user_name: Option<String>,
    pub active: bool,
    pub raw: Json,
}

#[derive(Clone, Debug, PartialEq)]
pub struct RemoteGroup {
    pub id: Option<String>,
    pub display_name: Option<String>,
    pub external_id: Option<String>,
}

fn remote_user(node: &Json) -> RemoteUser {
    RemoteUser {
        id: text(&node["id"]),
        user_name: text(&node["userName"]),
        active: flag(&node["active"], true),
        raw: if node.is_object() { node.clone() } else { json!({}) },
    }
}

fn remote_group(node: &Json) -> RemoteGroup {
    RemoteGroup {
        id: text(&node["id"]),
        display_name: text(&node["displayName"]),
        external_id: text(&node["externalId"]),
    }
}

/// Index- or cursor-based page request; SCIM's `startIndex` is 1-based.
#[derive(Clone, Debug, PartialEq)]
pub struct PageRequest {
    start_index: usize,
    count: u32,
    cursor: Option<String>,
}

impl PageRequest {
    pub fn by_index(start_index: usize, count: u32) -> Result<PageRequest> {
        if start_index < 1 {
            bail!("SCIM startIndex is 1-based: {start_index}");
        }
        PageRequest::bounded(start_index, count, None)
    }

    /// The first page of a cursor-paginating SP still uses `by_index`.
    pub fn by_cursor(cursor: &str, count: u32) -> Result<PageRequest> {
        if cursor.trim().is_empty() {
            bail!("Cursor page request without a cursor");
        }
        PageRequest::bounded(1, count, Some(cursor.to_string()))
    }

    fn bounded(start_index: usize, count: u32, cursor: Option<String>) -> Result<PageRequest> {
        if !(1..=MAX_PAGE_COUNT).contains(&count) {
            bail!("Page count must be in 1..{MAX_PAGE_COUNT}: {count}");
        }
        Ok(PageRequest {
            start_index,
            count,
            cursor,
        })
    }

    /// The query string for this page, without a leading `?`.
    pub fn query(&self) -> String {
        match &self.cursor {
            Some(cursor) => format!("cursor={}&count={}", encode(cursor), self.count),
            None => format!("startIndex={}&count={}", self.start_index, self.count),
        }
    }
}

/// One page of a listing. `total` is `None` when the SP omitted it, so a caller paging to completion cannot
/// mistake a missing total for "that was everything".
#[derive(Clone, Debug, PartialEq)]
pub struct Page<T> {
    pub resources: Vec<T>,
    pub total: Option<usize>,
    pub next_cursor: Option<String>,
}

/// A mapped update. `cleared_paths` are mapped attributes the user no longer has a value for: a PATCH must
/// remove them explicitly, a merged PUT drops them.
pub struct Update<'a> {
    pub id: &'a str,
    pub payload: &'a Json,
    pub cleared_paths: &'a [String],
}

/// One encoding for query values and path segments: Java's URLEncoder with `%20` for spaces.
fn encode(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        match byte {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'.' | b'-' | b'*' | b'_' => out.push(byte as char),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

fn escape_filter_value(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

/// The attribute a path starts with: `name.givenName` and `emails[type eq "work"].value` → `name`, `emails`.
fn root_attribute(path: &str) -> &str {
    path.split(['.', '[']).next().unwrap_or(path)
}

/// readOnly per RFC 7643: strict SPs reject a PUT that echoes them back.
fn strip_read_only(resource: &mut serde_json::Map<String, Json>) {
    resource.remove("meta");
    resource.remove("groups");
}

/// Leaf paths of the payload. Nested objects become dotted paths; arrays stay whole and are replaced as a
/// set, which is what a mapping expresses anyway. `schemas` describes the resource and is no attribute.
fn collect_leaves(prefix: &str, node: &serde_json::Map<String, Json>, out: &mut Vec<(String, Json)>) {
    for (key, value) in node {
        let path = if prefix.is_empty() {
            key.clone()
        } else {
            format!("{prefix}.{key}")
        };
        if path == "schemas" {
            continue;
        }
        match value {
            Json::Object(child) if !child.is_empty() => collect_leaves(&path, child, out),
            leaf => out.push((path, leaf.clone())),
        }
    }
}

/// One `replace` per attribute with an explicit `path`, then one `remove` per cleared path: `replace` touches
/// only what it carries, so without the removes a cleared value would stay in the SP forever (RFC 7644
/// §3.5.2.2, §3.5.2.3).
///
/// Do not "simplify" this into one path-less `replace` of the whole resource. It is legal and was the first
/// attempt, but real SPs read each key of `value` as a path, so `name` comes back as `invalidPath`. Entra and
/// Okta name every path explicitly for the same reason.
fn patch_ops(payload: &Json, removed_paths: &[String]) -> Json {
    let mut leaves = Vec::new();
    if let Json::Object(fields) = payload {
        collect_leaves("", fields, &mut leaves);
    }
    let mut operations: Vec<Json> = leaves
        .into_iter()
        .map(|(path, value)| json!({"op": "replace", "path": path, "value": value}))
        .collect();
    operations.extend(removed_paths.iter().map(|path| json!({"op": "remove", "path": path})));
    json!({"schemas": [PATCH_OP_SCHEMA], "Operations": operations})
}

/// Runs of whitespace that hold a line break become one space, so a body is one transcript line.
fn one_line(body: &str) -> String {
    let mut out = String::new();
    let mut run = String::new();
    for c in body.chars().chain(std::iter::once('\0')) {
        if c.is_ascii_whitespace() || c == '\u{b}' {
            run.push(c);
            continue;
        }
        if run.contains(['\n', '\r', '\u{b}', '\u{c}']) {
            out.push(' ');
        } else {
            out.push_str(&run);
        }
        run.clear();
        if c != '\0' {
            out.push(c);
        }
    }
    out
}

/// RFC 7231 allows delta-seconds or an HTTP-date; both appear in the wild.
fn retry_after(header: &str) -> Duration {
    let header = header.trim();
    let wait = match header.parse::<i64>() {
        Ok(seconds) => seconds as f64,
        Err(_) => jiff::fmt::rfc2822::DateTimeParser::new()
            .parse_timestamp(header)
            .map(|until| until.duration_since(jiff::Timestamp::now()).as_secs_f64())
            .unwrap_or(0.0),
    };
    if wait <= 0.0 {
        return DEFAULT_RATE_LIMIT_WAIT;
    }
    Duration::from_secs_f64(wait.min(MAX_RATE_LIMIT_WAIT.as_secs_f64()))
}

/// What one HTTP answer means. The table, in order:
///
/// | status            | outcome                                                          |
/// |-------------------|------------------------------------------------------------------|
/// | 401, 403          | `AuthFailed` (plenty of SPs answer an under-scoped token with 403) |
/// | 429               | `RateLimited` with Retry-After (default 60 s, at most 24 h)       |
/// | 300 and above     | `SpError`; redirects are never followed, so a 3xx is never success |
/// | 2xx, blank body   | `Ok(null)`                                                        |
/// | 2xx, JSON body    | `Ok(body)`                                                        |
/// | 2xx, anything else| `SpError` "Unparseable JSON body"                                 |
fn classify(status: u16, retry_after_header: &str, body: &str) -> Sp<Json> {
    match status {
        401 | 403 => Err(Failure::AuthFailed { detail: stored(body) }),
        429 => Err(Failure::RateLimited {
            retry_after: retry_after(retry_after_header),
        }),
        300.. => Err(Failure::SpError {
            status,
            body: stored(body),
            scim_type: parse_json(body).and_then(|error| text(&error["scimType"])),
        }),
        _ if body.trim().is_empty() => Ok(Json::Null),
        _ => parse_json(body)
            .ok_or_else(|| Failure::sp_error(status, format!("Unparseable JSON body: {}", stored(body)))),
    }
}

struct Answer {
    status: u16,
    retry_after: String,
    body: String,
}

/// The HTTP side of SCIM. Redirects are disabled (the URL guard depends on it) and every request is guarded
/// again, so a DNS record that starts resolving to a private address becomes a `Network` failure, not a
/// request. Never fails for SP-side or network problems other than through [`Failure`].
#[derive(Clone)]
pub struct SpClient {
    http: reqwest::Client,
    pins: Arc<Pins>,
    loopback: Loopback,
}

impl SpClient {
    pub fn new() -> Result<SpClient> {
        SpClient::with_timeout(REQUEST_TIMEOUT)
    }

    pub fn with_timeout(timeout: Duration) -> Result<SpClient> {
        if timeout.is_zero() || timeout > MAX_TIMEOUT {
            bail!("SCIM request timeout out of range (0, 2m]: {timeout:?}");
        }
        let pins = Arc::new(Pins::default());
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .connect_timeout(timeout)
            .timeout(timeout)
            .dns_resolver(pins.clone())
            .build()
            .context("building the SCIM HTTP client")?;
        Ok(SpClient {
            http,
            pins,
            loopback: Loopback::Reject,
        })
    }

    /// The same client under another loopback policy; `AllowForDevelopment` only where `idp.dev.enabled`.
    pub fn with_loopback(self, loopback: Loopback) -> SpClient {
        SpClient { loopback, ..self }
    }

    /// The parsed URL once it may be called; its host is pinned to the addresses that were checked.
    fn guard(&self, target: &Target, url: &str) -> Result<Url, String> {
        let parsed = Url::parse(url).map_err(|e| format!("{e}: {url}"))?;
        if !is_same_origin(&target.base_url, &parsed) {
            return Err(format!(
                "SCIM endpoint {} is outside the configured base URL {}",
                sanitize(&parsed),
                target.base_url
            ));
        }
        let addresses = checked_addresses(&parsed, self.loopback)?;
        // An IP literal is connected to as written; only names are resolved, and only through the pins.
        if let Some(name) = parsed.host_str() {
            let mut pins = self.pins.0.lock().expect("pins lock");
            pins.insert(name.to_string(), addresses);
        }
        Ok(parsed)
    }

    fn send(&self, target: &Target, method: Method, url: &str, body: Option<&Json>) -> Sp<Json> {
        let started = Instant::now();
        let checked = match self.guard(target, url) {
            Ok(checked) => checked,
            Err(reason) => {
                tracing::warn!("SCIM {method} request blocked before sending: {reason}");
                target.record(format!("{method} {url} → blocked before sending: {reason}"));
                return Err(Failure::network(format!("Request blocked before sending: {reason}")));
            }
        };
        let sent = body.map(Json::to_string);
        let mut request = self
            .http
            .request(method.clone(), checked.clone())
            .header(reqwest::header::AUTHORIZATION, format!("Bearer {}", target.token))
            .header(reqwest::header::ACCEPT, ACCEPTED_MEDIA_TYPES);
        if let Some(sent) = &sent {
            request = request
                .header(reqwest::header::CONTENT_TYPE, SCIM_MEDIA_TYPE)
                .body(sent.clone());
        }
        let location = format!("{method} {}", sanitize(&checked));
        let answered = block_on(exchange(request));
        let elapsed = started.elapsed().as_millis();
        let (outcome, received) = match &answered {
            Ok(answer) => (format!("HTTP {}", answer.status), Some(answer.body.as_str())),
            Err(Failure::Network {
                detail,
                timed_out: true,
            }) => (format!("timed out: {detail}"), None),
            Err(failure) => (format!("no response: {}", failure.describe()), None),
        };
        let mut entry = format!("{location} → {outcome} ({elapsed} ms)");
        if let Some(sent) = &sent {
            entry.push_str(&format!("\n> {}", one_line(&stored(sent))));
        }
        if let Some(received) = received.filter(|body| !body.trim().is_empty()) {
            entry.push_str(&format!("\n< {}", one_line(&stored(received))));
        }
        target.record(entry);
        let result = answered.and_then(|answer| classify(answer.status, &answer.retry_after, &answer.body));
        log_result(&location, elapsed, &result);
        result
    }

    fn get(&self, target: &Target, url: &str) -> Sp<Json> {
        self.send(target, Method::GET, url, None)
    }

    /// Probes `/ServiceProviderConfig`, `/ResourceTypes` and `/Schemas`. RFC 7643 requires the first, but an
    /// SP without one is still usable on conservative defaults (PUT only, index paging).
    pub fn discover(&self, target: &Target) -> Sp<Capabilities> {
        let config = self.get(target, &format!("{}/ServiceProviderConfig", target.base_url));
        // An absent endpoint is the only failure worth carrying on from. Every other one means the SP was
        // never reached, and calling that "no config" would let an unreachable connection verify itself.
        let value = match &config {
            Ok(value) => value.clone(),
            Err(Failure::SpError { status: 404 | 405, .. }) => {
                tracing::info!("SCIM SP has no /ServiceProviderConfig; assuming PUT-only, index paging");
                Json::Null
            }
            Err(failure) => return Err(failure.clone()),
        };
        let (users, groups) = self.discover_endpoints(target);
        let cursor = flag(&value["pagination"]["cursor"], false);
        let capabilities = Capabilities {
            patch_supported: flag(&value["patch"]["supported"], false),
            // Absent means "not advertised", and RFC 7644 §3.4.2.2 makes filtering optional, but every SP
            // we have met supports it, so absence defaults to trying anyway.
            filter_supported: flag(&value["filter"]["supported"], value.get("filter").is_none()),
            users_endpoint: users.unwrap_or_else(|| "/Users".into()),
            groups_endpoint: groups.unwrap_or_else(|| "/Groups".into()),
            pagination: if cursor { Pagination::Cursor } else { Pagination::Index },
            schemas_json: self
                .get(target, &format!("{}/Schemas", target.base_url))
                .ok()
                .map(|schemas| schemas.to_string()),
        };
        if config.is_ok() {
            return Ok(capabilities);
        }
        self.require_users_collection(target.clone().with_capabilities(capabilities))
    }

    /// Without /ServiceProviderConfig the collection is the only proof the base URL is a SCIM root; a URL
    /// missing its SCIM path answers 404 everywhere and would otherwise pass. Any other refusal (an SP that
    /// will not list without a filter) still proves the collection exists.
    fn require_users_collection(&self, target: Target) -> Sp<Capabilities> {
        match self.get(&target, &format!("{}?count=1", target.users_url())) {
            Err(Failure::SpError { status: 404, .. }) => Err(Failure::sp_error(
                404,
                format!(
                    "{} has no /ServiceProviderConfig and answered HTTP 404 for {} — check that the base URL includes the SCIM path, e.g. /scim/v2",
                    target.base_url, target.capabilities.users_endpoint
                ),
            )),
            Err(failure @ (Failure::AuthFailed { .. } | Failure::Network { .. })) => Err(failure),
            _ => Ok(target.capabilities),
        }
    }

    fn discover_endpoints(&self, target: &Target) -> (Option<String>, Option<String>) {
        let Ok(listing) = self.get(target, &format!("{}/ResourceTypes", target.base_url)) else {
            return (None, None);
        };
        let (mut users, mut groups) = (None, None);
        for resource in elements(&listing["Resources"]) {
            let name = text(&resource["name"])
                .or_else(|| text(&resource["id"]))
                .unwrap_or_default();
            let endpoint = text(&resource["endpoint"]).and_then(|e| usable_endpoint(e, &target.base_url));
            match name.as_str() {
                "User" => users = endpoint,
                "Group" => groups = endpoint,
                _ => {}
            }
        }
        (users, groups)
    }

    /// Lookup by `filter=userName eq "…"`; an empty list means no match.
    pub fn find_user_by_user_name(&self, target: &Target, user_name: &str) -> Sp<Vec<RemoteUser>> {
        let filter = format!("userName eq \"{}\"", escape_filter_value(user_name));
        let url = format!("{}?filter={}&count=2", target.users_url(), encode(&filter));
        let found = self.get(target, &url)?;
        Ok(elements(&found["Resources"]).into_iter().map(remote_user).collect())
    }

    pub fn find_group_by_display_name(&self, target: &Target, name: &str) -> Sp<Vec<RemoteGroup>> {
        let filter = format!("displayName eq \"{}\"", escape_filter_value(name));
        self.groups_matching(target, Some(filter), 2)
    }

    /// Groups whose name contains `query`; a blank query lists the first `count`.
    pub fn search_groups(&self, target: &Target, query: &str, count: u32) -> Sp<Vec<RemoteGroup>> {
        let filter =
            (!query.trim().is_empty()).then(|| format!("displayName co \"{}\"", escape_filter_value(query.trim())));
        self.groups_matching(target, filter, count)
    }

    fn groups_matching(&self, target: &Target, filter: Option<String>, count: u32) -> Sp<Vec<RemoteGroup>> {
        let filter = filter.map(|f| format!("&filter={}", encode(&f))).unwrap_or_default();
        let url = format!(
            "{}?count={count}&attributes=id,displayName,externalId{filter}",
            target.groups_url()
        );
        let found = self.get(target, &url)?;
        Ok(elements(&found["Resources"]).into_iter().map(remote_group).collect())
    }

    pub fn get_user(&self, target: &Target, id: &str) -> Sp<RemoteUser> {
        let url = resource_url(&target.users_url(), id)?;
        self.get(target, &url).map(|user| remote_user(&user))
    }

    pub fn create_user(&self, target: &Target, payload: &Json) -> Sp<RemoteUser> {
        self.send(target, Method::POST, &target.users_url(), Some(payload))
            .map(|user| remote_user(&user))
    }

    pub fn update_user(&self, target: &Target, update: &Update<'_>) -> Sp<()> {
        self.update(target, &target.users_url(), update)
    }

    /// Without PATCH the flip needs the full resource: read it back, clear `active`, PUT it whole. There is
    /// no matching activate: a user coming back into scope is pushed as an ordinary update, and the payload
    /// always carries `active: true`.
    pub fn deactivate_user(&self, target: &Target, id: &str) -> Sp<()> {
        let url = resource_url(&target.users_url(), id)?;
        if target.capabilities.patch_supported {
            let body = patch_ops(&json!({"active": false}), &[]);
            return self.send(target, Method::PATCH, &url, Some(&body)).map(drop);
        }
        let Json::Object(mut user) = self.get(target, &url)? else {
            return Err(Failure::sp_error(200, "User resource is not a JSON object"));
        };
        user.insert("active".into(), Json::Bool(false));
        strip_read_only(&mut user);
        self.send(target, Method::PUT, &url, Some(&Json::Object(user)))
            .map(drop)
    }

    pub fn delete_user(&self, target: &Target, id: &str) -> Sp<()> {
        self.delete(target, &target.users_url(), id)
    }

    pub fn create_group(&self, target: &Target, payload: &Json) -> Sp<RemoteGroup> {
        self.send(target, Method::POST, &target.groups_url(), Some(payload))
            .map(|group| remote_group(&group))
    }

    pub fn update_group(&self, target: &Target, update: &Update<'_>) -> Sp<()> {
        self.update(target, &target.groups_url(), update)
    }

    pub fn delete_group(&self, target: &Target, id: &str) -> Sp<()> {
        self.delete(target, &target.groups_url(), id)
    }

    /// Only the attributes reconciliation reads: it lists tens of thousands of resources.
    pub fn list_users(&self, target: &Target, page: &PageRequest) -> Sp<Page<RemoteUser>> {
        let url = format!("{}?attributes=id,userName,active&{}", target.users_url(), page.query());
        self.get(target, &url).map(|listing| page_of(&listing, remote_user))
    }

    pub fn list_groups(&self, target: &Target, page: &PageRequest) -> Sp<Page<RemoteGroup>> {
        let url = format!(
            "{}?attributes=id,displayName,externalId&{}",
            target.groups_url(),
            page.query()
        );
        self.get(target, &url).map(|listing| page_of(&listing, remote_group))
    }

    /// PATCH when the SP takes it, otherwise a merged PUT. Both leave unmapped attributes as the SP holds
    /// them: the mapping UI states what this IdP owns, and a bare PUT would wipe the rest.
    fn update(&self, target: &Target, collection: &str, update: &Update<'_>) -> Sp<()> {
        let url = resource_url(collection, update.id)?;
        if target.capabilities.patch_supported {
            let body = patch_ops(update.payload, update.cleared_paths);
            return self.send(target, Method::PATCH, &url, Some(&body)).map(drop);
        }
        // RFC 7644 §3.5.1 wants the whole resource, so read it back and overlay what we own.
        let Json::Object(mut resource) = self.get(target, &url)? else {
            return Err(Failure::sp_error(200, "Resource is not a JSON object"));
        };
        let owned = update.payload.as_object().cloned().unwrap_or_default();
        for path in update.cleared_paths {
            // Only a root that vanished from the payload entirely is left standing in the SP's copy.
            let root = root_attribute(path);
            if !owned.contains_key(root) {
                resource.remove(root);
            }
        }
        resource.extend(owned);
        strip_read_only(&mut resource);
        self.send(target, Method::PUT, &url, Some(&Json::Object(resource)))
            .map(drop)
    }

    /// DELETE of a resource that is already gone counts as done, so retries stay idempotent.
    fn delete(&self, target: &Target, collection: &str, id: &str) -> Sp<()> {
        let url = resource_url(collection, id)?;
        match self.send(target, Method::DELETE, &url, None) {
            Err(failure) if failure.is_not_found() => Ok(()),
            other => other.map(drop),
        }
    }
}

fn resource_url(collection: &str, id: &str) -> Sp<String> {
    if id.trim().is_empty() {
        return Err(Failure::network(
            "Request blocked before sending: SCIM resource id must not be blank",
        ));
    }
    Ok(format!("{collection}/{}", encode(id)))
}

fn page_of<T>(listing: &Json, parse: fn(&Json) -> T) -> Page<T> {
    let total = match &listing["totalResults"] {
        Json::Number(n) => n.as_u64(),
        Json::String(s) => s.trim().parse().ok(),
        _ => None,
    };
    Page {
        resources: elements(&listing["Resources"]).into_iter().map(parse).collect(),
        total: total.map(|t| t as usize),
        next_cursor: text(&listing["nextCursor"]),
    }
}

/// RFC 7643 §6 defines `endpoint` as relative to the base URL. An absolute one that leaves the base URL's
/// origin is dropped rather than cached, so the connection falls back to `/Users` and `/Groups` instead of
/// being poisoned by one discovery answer.
fn usable_endpoint(endpoint: String, base_url: &str) -> Option<String> {
    if !endpoint.starts_with("http") {
        return Some(endpoint);
    }
    if Url::parse(&endpoint).is_ok_and(|url| is_same_origin(base_url, &url)) {
        return Some(endpoint);
    }
    tracing::warn!("SCIM /ResourceTypes advertised an endpoint outside the base URL; ignoring it");
    None
}

/// Sends and reads at most 4 MiB: a misbehaving SP cannot exhaust memory with an endless body.
async fn exchange(request: reqwest::RequestBuilder) -> Sp<Answer> {
    let mut response = request.send().await.map_err(network_failure)?;
    let retry_after = response
        .headers()
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .to_string();
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(network_failure)? {
        bytes.extend_from_slice(&chunk);
        if bytes.len() > MAX_RESPONSE_BYTES {
            return Err(Failure::network(format!(
                "Response body exceeds {MAX_RESPONSE_BYTES} bytes"
            )));
        }
    }
    Ok(Answer {
        status: response.status().as_u16(),
        retry_after,
        body: String::from_utf8_lossy(&bytes).into_owned(),
    })
}

fn network_failure(error: reqwest::Error) -> Failure {
    if error.is_timeout() {
        let detail = if error.is_connect() {
            "HTTP connect timed out"
        } else {
            "request timed out"
        };
        return Failure::Network {
            detail: detail.into(),
            timed_out: true,
        };
    }
    // The innermost cause says what happened ("Connection refused"); reqwest's own text repeats the URL.
    let mut cause: &dyn std::error::Error = &error;
    while let Some(inner) = cause.source() {
        cause = inner;
    }
    Failure::network(cause.to_string())
}

fn log_result(location: &str, elapsed: u128, result: &Sp<Json>) {
    match result {
        Ok(_) => tracing::debug!("SCIM {location} ok ({elapsed} ms)"),
        Err(failure) => tracing::warn!("SCIM {location} failed: {} ({elapsed} ms)", failure.describe()),
    }
}

/// One attribute from the SP's `/Schemas`; `mutability` is the RFC 7643 §2.2 value.
#[derive(Clone, Debug, PartialEq)]
pub struct SchemaAttribute {
    pub path: String,
    pub kind: String,
    pub mutability: String,
    pub multi_valued: bool,
    pub required: bool,
}

/// Flattens the SP's `/Schemas` answer into addressable attribute paths. Core User attributes keep their bare
/// names (`name.givenName`); everything else is prefixed with its schema URN (RFC 7644 §3.10), so an
/// extension attribute is never mistaken for a core User one. Unparseable input gives no attributes.
pub fn parse_schemas(raw: &str) -> Vec<SchemaAttribute> {
    let Some(root) = parse_json(raw) else {
        return Vec::new();
    };
    let schemas = match &root {
        Json::Object(fields) if fields.contains_key("Resources") => elements(&root["Resources"]),
        Json::Array(items) => items.iter().collect(),
        single => vec![single],
    };
    let mut out = Vec::new();
    for schema in schemas {
        let prefix = match text(&schema["id"]) {
            Some(id) if !id.trim().is_empty() && id != USER_SCHEMA => format!("{id}:"),
            _ => String::new(),
        };
        for attribute in elements(&schema["attributes"]) {
            collect_schema_attribute(attribute, &prefix, &mut out);
        }
    }
    out
}

fn collect_schema_attribute(attribute: &Json, prefix: &str, out: &mut Vec<SchemaAttribute>) {
    let Some(name) = text(&attribute["name"]) else {
        return;
    };
    let path = format!("{prefix}{name}");
    out.push(SchemaAttribute {
        path: path.clone(),
        kind: text(&attribute["type"]).unwrap_or_else(|| "string".into()),
        mutability: text(&attribute["mutability"]).unwrap_or_else(|| "readWrite".into()),
        multi_valued: flag(&attribute["multiValued"], false),
        required: flag(&attribute["required"], false),
    });
    for sub in elements(&attribute["subAttributes"]) {
        collect_schema_attribute(sub, &format!("{path}."), out);
    }
}

// ---- 5. records and SQL -----------------------------------------------------------------------------------------

/// A row type and its mapper, optionally with a `SELECT` constant. The trailing `1` closes the column list.
macro_rules! record {
    (@select [] [$($field:ident),+]) => {};
    (@select [$select:ident $table:literal] [$($field:ident),+]) => {
        const $select: &str = concat!("SELECT ", $(stringify!($field), ", ",)+ "1 FROM ", $table);
    };
    ($(#[$meta:meta])* $name:ident $(, $select:ident from $table:literal)? {
        $($(#[$note:meta])* $field:ident: $kind:ty),+ $(,)?
    }) => {
        $(#[$meta])*
        #[derive(Clone, Debug, PartialEq)]
        pub struct $name { $($(#[$note])* pub $field: $kind),+ }

        record!(@select [$($select $table)?] [$($field),+]);

        impl FromRow for $name {
            fn from_row(row: &Row<'_>) -> rusqlite::Result<Self> {
                let mut column = 0..;
                Ok($name { $($field: row.get(column.next().unwrap_or_default())?),+ })
            }
        }
    };
}

record! {
    /// Outbound provisioning config of one application. Discovery fields are cached from the last successful
    /// connection test; `verified_at` unlocks the provisioning tabs. `group_tag` is random per connection and
    /// marks the SP groups it creates as its own.
    Connection, CONNECTION from "scim_connections" {
        id: i64,
        application_id: i64,
        enabled: bool,
        base_url: Option<String>,
        token_dek_id: Option<i64>,
        token_ciphertext: Option<Vec<u8>>,
        users_endpoint: Option<String>,
        groups_endpoint: Option<String>,
        patch_supported: bool,
        filter_supported: bool,
        pagination_mode: Option<Pagination>,
        schemas_json: Option<String>,
        verified_at: Option<Ts>,
        last_test_status: Option<TestStatus>,
        last_test_detail: Option<String>,
        last_test_transcript: Option<String>,
        paused_since: Option<Ts>,
        pause_reason: Option<String>,
        username_source: UsernameSource,
        op_create: bool,
        op_update: bool,
        op_deactivate: bool,
        deprov_behavior: Deprov,
        scope_everyone: bool,
        last_reconcile_at: Option<Ts>,
        drift_summary: Option<String>,
        retired_paths: Option<String>,
        group_tag: Option<String>,
        inserted_at: Ts,
        updated_at: Ts,
    }
}

impl Connection {
    /// True when jobs may run: provisioning is on, a test passed, and the SP is not rejecting us.
    pub fn is_operational(&self) -> bool {
        self.enabled && self.verified_at.is_some() && self.paused_since.is_none()
    }

    /// A passed test unlocks the provisioning tabs; enable/disable only governs whether jobs run.
    pub fn is_verified(&self) -> bool {
        self.verified_at.is_some()
    }

    fn user_removal_kind(&self) -> JobKind {
        match self.deprov_behavior {
            Deprov::Delete => JobKind::UserDelete,
            Deprov::Deactivate => JobKind::UserDeactivate,
        }
    }

    /// The only place a [`Target`] is built from a connection row.
    fn target(&self, token: &str) -> Result<Target> {
        let none = Capabilities::none();
        let capabilities = Capabilities {
            patch_supported: self.patch_supported,
            filter_supported: self.filter_supported,
            users_endpoint: self.users_endpoint.clone().unwrap_or(none.users_endpoint),
            groups_endpoint: self.groups_endpoint.clone().unwrap_or(none.groups_endpoint),
            pagination: self.pagination_mode.unwrap_or(Pagination::Index),
            schemas_json: self.schemas_json.clone(),
        };
        Target::new(self.base_url.as_deref().unwrap_or(""), token, capabilities)
    }
}

pub fn connection_by_id(db: &Db, id: i64) -> Result<Option<Connection>> {
    one(db, &format!("{CONNECTION} WHERE id = ?1"), [id])
}

pub fn connection_of_application(db: &Db, application_id: i64) -> Result<Option<Connection>> {
    one(db, &format!("{CONNECTION} WHERE application_id = ?1"), [application_id])
}

/// Disabling the application stops its provisioning too: the tick works off this list.
pub fn enabled_connections(db: &Db) -> Result<Vec<Connection>> {
    let sql = format!(
        "{CONNECTION} WHERE enabled = 1
         AND application_id IN (SELECT id FROM applications WHERE status = 'ACTIVE') ORDER BY id"
    );
    all(db, &sql, [])
}

fn insert_connection(db: &Db, application_id: i64, now: Ts) -> Result<i64> {
    let sql = "INSERT INTO scim_connections (application_id, group_tag, inserted_at, updated_at)
               VALUES (?1, lower(hex(randomblob(8))), ?2, ?2)";
    insert(db, sql, params![application_id, now])
}

/// Changes one connection row; a connection that is gone is the admin's stale page, not a crash.
fn update_connection(db: &Db, id: i64, sql: &str, params: impl rusqlite::Params) -> Result<()> {
    if exec(db, sql, params)? == 0 {
        return refused(format!("Unknown SCIM connection: id={id}"));
    }
    Ok(())
}

/// A new URL points at a different SP: the last test AND the cached discovery are both stale, so everything
/// learned from the old SP is dropped and the tabs lock until a test passes.
const SET_BASE_URL: &str = "UPDATE scim_connections SET base_url = ?2, verified_at = NULL,
    last_test_status = NULL, last_test_detail = NULL, last_test_transcript = NULL,
    users_endpoint = NULL, groups_endpoint = NULL, patch_supported = 0,
    filter_supported = 1, pagination_mode = NULL, schemas_json = NULL, updated_at = ?3
    WHERE id = ?1";
/// A new token invalidates the last test, like a new URL.
const SET_TOKEN: &str = "UPDATE scim_connections SET token_ciphertext = ?2, token_dek_id = ?3,
    verified_at = NULL, last_test_status = NULL, last_test_detail = NULL,
    last_test_transcript = NULL, updated_at = ?4
    WHERE id = ?1";
const SET_DISCOVERY: &str = "UPDATE scim_connections SET users_endpoint = ?2, groups_endpoint = ?3,
    patch_supported = ?4, filter_supported = ?5, pagination_mode = ?6, schemas_json = ?7, updated_at = ?8
    WHERE id = ?1";
/// Records a test outcome; a passing test (`verified_at` given) also clears the 401 pause. A failing test
/// keeps an earlier verification: only a URL or token change revokes it.
const SET_TEST_RESULT: &str = "UPDATE scim_connections SET verified_at = COALESCE(?2, verified_at),
    last_test_status = ?3, last_test_detail = ?4, last_test_transcript = ?5,
    paused_since = CASE WHEN ?2 IS NULL THEN paused_since ELSE NULL END,
    pause_reason = CASE WHEN ?2 IS NULL THEN pause_reason ELSE NULL END,
    updated_at = ?6
    WHERE id = ?1";
/// Idempotent: an already-paused connection keeps its original paused_since. There is no matching clear:
/// only the passing connection test that proves the SP accepts the token again lifts the pause.
const PAUSE: &str = "UPDATE scim_connections SET paused_since = ?2, pause_reason = ?3, updated_at = ?2
    WHERE id = ?1 AND paused_since IS NULL";
const SET_RECONCILE_RESULT: &str = "UPDATE scim_connections
    SET last_reconcile_at = ?2, drift_summary = ?3, updated_at = ?4 WHERE id = ?1";

record! {
    /// Maps an IdP user attribute (built-in name or `user_attributes.<key>`) to a SCIM path.
    Mapping {
        idp_attribute: String,
        scim_path: String,
    }
}

pub fn mappings_of(db: &Db, connection_id: i64) -> Result<Vec<Mapping>> {
    let sql = "SELECT idp_attribute, scim_path FROM scim_mappings WHERE connection_id = ?1 ORDER BY position, id";
    all(db, sql, [connection_id])
}

/// The Mapping tab replaces the whole set in one transaction; a mapping is never edited in place.
fn replace_mappings(db: &Db, connection_id: i64, mappings: &[Mapping], now: Ts) -> Result<()> {
    exec(
        db,
        "DELETE FROM scim_mappings WHERE connection_id = ?1",
        [connection_id],
    )?;
    let sql = "INSERT INTO scim_mappings (connection_id, idp_attribute, scim_path, position, inserted_at)
               VALUES (?1, ?2, ?3, ?4, ?5)";
    for (index, mapping) in mappings.iter().enumerate() {
        let position = index as i64 + 1;
        exec(
            db,
            sql,
            params![connection_id, mapping.idp_attribute, mapping.scim_path, position, now],
        )?;
    }
    Ok(())
}

record! {
    /// A group whose members are in provisioning scope. `sync_group` additionally pushes the group itself as a
    /// SCIM /Groups object, into `sp_group_id` once that is known; `sp_name` is the name asked for it, `None`
    /// meaning the IdP group's own name.
    ScopeGroup {
        id: i64,
        group_id: i64,
        sync_group: bool,
        sp_name: Option<String>,
        sp_group_id: Option<i64>,
    }
}

pub fn scope_groups_of(db: &Db, connection_id: i64) -> Result<Vec<ScopeGroup>> {
    let sql = "SELECT id, group_id, sync_group, sp_name, sp_group_id FROM scim_scope_groups
               WHERE connection_id = ?1 ORDER BY id";
    all(db, sql, [connection_id])
}

pub fn scope_user_ids_of(db: &Db, connection_id: i64) -> Result<Vec<i64>> {
    let sql = "SELECT user_id FROM scim_scope_users WHERE connection_id = ?1 ORDER BY id";
    Ok(all::<(i64,)>(db, sql, [connection_id])?
        .into_iter()
        .map(|(id,)| id)
        .collect())
}

/// Sources that have no SP group yet start feeding `sp_group_id`.
fn point_at_sp_group(db: &Db, connection_id: i64, group_ids: &[i64], sp_group_id: i64) -> Result<()> {
    let sql = "UPDATE scim_scope_groups SET sp_group_id = ?3
               WHERE connection_id = ?1 AND group_id = ?2 AND sync_group = 1 AND sp_group_id IS NULL";
    for group_id in group_ids {
        exec(db, sql, params![connection_id, group_id, sp_group_id])?;
    }
    Ok(())
}

record! {
    /// Identity map entry: IdP user → the SP's id for that account.
    ///
    /// Mind the direction. `external_id` here is the SP's own id, external to us. The SCIM attribute of the same
    /// name that we send in the payload holds the opposite: our user id, external to the SP.
    ///
    /// `user_id` is `None` once the IdP user row is gone; the orphaned entry is what still allows deprovisioning.
    ExternalUser, EXTERNAL_USER from "scim_external_users" {
        id: i64,
        user_id: Option<i64>,
        external_id: String,
        user_name_sent: String,
        last_sent_hash: Option<String>,
        last_synced_at: Option<Ts>,
        deactivated_at: Option<Ts>,
    }
}

pub fn external_users_of(db: &Db, connection_id: i64) -> Result<Vec<ExternalUser>> {
    let sql = format!("{EXTERNAL_USER} WHERE connection_id = ?1 ORDER BY id");
    all(db, &sql, [connection_id])
}

pub fn external_user_of(db: &Db, connection_id: i64, user_id: i64) -> Result<Option<ExternalUser>> {
    let sql = format!("{EXTERNAL_USER} WHERE connection_id = ?1 AND user_id = ?2");
    one(db, &sql, [connection_id, user_id])
}

fn insert_external_user(db: &Db, connection_id: i64, user_id: i64, sp_id: &str, sent: (&str, Ts)) -> Result<i64> {
    let sql = "INSERT INTO scim_external_users (connection_id, user_id, external_id, user_name_sent, inserted_at)
               VALUES (?1, ?2, ?3, ?4, ?5)";
    insert(db, sql, params![connection_id, user_id, sp_id, sent.0, sent.1])
}

/// Records a successful push: what was sent and when. A push means the account is active again.
const EXTERNAL_USER_SENT: &str = "UPDATE scim_external_users
    SET last_sent_hash = ?2, user_name_sent = ?3, last_synced_at = ?4, deactivated_at = NULL WHERE id = ?1";
const EXTERNAL_USER_DEACTIVATED: &str =
    "UPDATE scim_external_users SET deactivated_at = ?2, last_synced_at = ?2 WHERE id = ?1";
/// Reconciliation repair: the account moved in the SP, so both what was last sent and whether it is
/// deactivated are unknown; clearing the stamp lets a pending deprovision fire again.
const EXTERNAL_USER_MOVED: &str = "UPDATE scim_external_users
    SET external_id = ?2, last_sent_hash = NULL, deactivated_at = NULL WHERE id = ?1";
/// Forgets what was last sent without touching the link, so the next diff pushes an aligning update.
const EXTERNAL_USER_FORGET_SENT: &str = "UPDATE scim_external_users SET last_sent_hash = NULL WHERE id = ?1";
const DELETE_EXTERNAL_USER: &str = "DELETE FROM scim_external_users WHERE id = ?1";

record! {
    /// A group in the SP that this connection feeds.
    SpGroup, SP_GROUP from "scim_sp_groups" {
        id: i64,
        connection_id: i64,
        /// The SP's id of the group.
        external_id: String,
        origin: Origin,
        name_sent: String,
        members_hash: Option<String>,
        missing_since: Option<Ts>,
        sp_name_seen: Option<String>,
        seen_at: Option<Ts>,
        renamed_since: Option<Ts>,
    }
}

impl SpGroup {
    pub fn is_missing(&self) -> bool {
        self.missing_since.is_some()
    }
}

pub fn sp_groups_of(db: &Db, connection_id: i64) -> Result<Vec<SpGroup>> {
    let sql = format!("{SP_GROUP} WHERE connection_id = ?1 ORDER BY id");
    all(db, &sql, [connection_id])
}

pub fn sp_group_by_id(db: &Db, id: i64) -> Result<Option<SpGroup>> {
    one(db, &format!("{SP_GROUP} WHERE id = ?1"), [id])
}

fn sp_group_by_external_id(db: &Db, connection_id: i64, external_id: &str) -> Result<Option<SpGroup>> {
    let sql = format!("{SP_GROUP} WHERE connection_id = ?1 AND external_id = ?2");
    one(db, &sql, params![connection_id, external_id])
}

fn insert_sp_group(db: &Db, connection_id: i64, external_id: &str, origin: Origin, named: (&str, Ts)) -> Result<i64> {
    let sql = "INSERT INTO scim_sp_groups (connection_id, external_id, origin, name_sent, inserted_at)
               VALUES (?1, ?2, ?3, ?4, ?5)";
    insert(db, sql, params![connection_id, external_id, origin, named.0, named.1])
}

/// What was pushed. A new name also becomes the name last seen, and ends the rename notice.
const SP_GROUP_SENT: &str = "UPDATE scim_sp_groups
    SET sp_name_seen = CASE WHEN name_sent = ?2 THEN sp_name_seen ELSE ?2 END,
        renamed_since = CASE WHEN name_sent = ?2 THEN renamed_since ELSE NULL END,
        name_sent = ?2, members_hash = ?3
    WHERE id = ?1";
/// The name the SP showed. A name other than ours starts the rename notice, once.
const SP_GROUP_SEEN: &str = "UPDATE scim_sp_groups
    SET sp_name_seen = ?2, seen_at = ?3,
        renamed_since = CASE WHEN ?2 = name_sent COLLATE NOCASE THEN NULL ELSE COALESCE(renamed_since, ?3) END
    WHERE id = ?1";
const SP_GROUP_ACCEPT_SEEN_NAME: &str = "UPDATE scim_sp_groups SET name_sent = sp_name_seen, renamed_since = NULL
    WHERE id = ?1 AND sp_name_seen IS NOT NULL";
const SP_GROUP_MISSING: &str = "UPDATE scim_sp_groups SET missing_since = ?2 WHERE id = ?1 AND missing_since IS NULL";
const SP_GROUP_FOUND: &str = "UPDATE scim_sp_groups SET missing_since = NULL WHERE id = ?1";
const DELETE_SP_GROUP: &str = "DELETE FROM scim_sp_groups WHERE id = ?1";
/// A linked group nobody syncs into any more is forgotten (it is left as is in the SP).
const DELETE_LINKED_ORPHANS: &str = "DELETE FROM scim_sp_groups
    WHERE connection_id = ?1 AND origin = 'LINKED'
      AND id NOT IN (SELECT sp_group_id FROM scim_scope_groups
                     WHERE connection_id = ?1 AND sp_group_id IS NOT NULL AND sync_group = 1)";

record! {
    /// One provisioning job; finished jobs double as the Activity log for 30 days. `subject_label` and
    /// `external_id` are enqueue-time snapshots that outlive the user or group row, so a deprovision can still
    /// name and address the SP account after deletion.
    Job, JOB from "scim_jobs" {
        id: i64,
        connection_id: i64,
        kind: JobKind,
        user_id: Option<i64>,
        group_id: Option<i64>,
        subject_label: String,
        external_id: Option<String>,
        state: JobState,
        run_after: Ts,
        attempt: i64,
        last_error: Option<String>,
        last_request: Option<String>,
        last_response: Option<String>,
        inserted_at: Ts,
        finished_at: Option<Ts>,
    }
}

/// The job state machine. A move is one conditional UPDATE: it happens only from the states listed here, so
/// a job is never executed by two runners and a cancel that won the race is never overwritten.
///
/// ```text
///            claim              finish (verdict)
///  QUEUED ─────────▶ RUNNING ─────────▶ OK | FAILED | REJECTED | SKIPPED | QUEUED (SP rejects the token)
///  FAILED ─────────▶ RUNNING
///  RUNNING (claimed over 15 min ago: its process died) ──release──▶ QUEUED
///  QUEUED | FAILED ──cancel──▶ CANCELED            QUEUED ──supersede──▶ SUPERSEDED
///  FAILED | REJECTED ──retry──▶ QUEUED
/// ```
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Move {
    Claim,
    Finish,
    Release,
    Cancel,
    Supersede,
    Retry,
}

/// (move, the states it may start from, where it ends; `None`: wherever `verdict` says).
#[rustfmt::skip]
pub const MOVES: [(Move, &[JobState], Option<JobState>); 6] = [
    (Move::Claim,     &[JobState::Queued, JobState::Failed],   Some(JobState::Running)),
    (Move::Finish,    &[JobState::Running],                    None),
    (Move::Release,   &[JobState::Running],                    Some(JobState::Queued)),
    (Move::Cancel,    &[JobState::Queued, JobState::Failed],   Some(JobState::Canceled)),
    (Move::Supersede, &[JobState::Queued],                     Some(JobState::Superseded)),
    (Move::Retry,     &[JobState::Failed, JobState::Rejected], Some(JobState::Queued)),
];
/// States that will still run (the pause banner's count), and the ones the Failing filter shows.
const WAITING: [JobState; 3] = [JobState::Queued, JobState::Running, JobState::Failed];
const FAILING: [JobState; 2] = [JobState::Failed, JobState::Rejected];
/// The retention sweep never removes these.
const LIVE: [JobState; 2] = [JobState::Queued, JobState::Running];

fn state_list(states: &[JobState]) -> String {
    let quoted: Vec<String> = states.iter().map(|s| format!("'{s}'")).collect();
    quoted.join(", ")
}

/// `UPDATE scim_jobs SET state = <to>, <set> WHERE <scope> AND state IN (<from>)` for one row of `MOVES`.
fn move_sql(step: Move, set: &str, scope: &str) -> String {
    let (_, from, to) = MOVES
        .iter()
        .find(|(candidate, ..)| *candidate == step)
        .expect("every move is in MOVES");
    let to = to.map_or("?2".to_string(), |state| format!("'{state}'"));
    format!(
        "UPDATE scim_jobs SET state = {to}, {set} WHERE {scope} AND state IN ({})",
        state_list(from)
    )
}

pub struct NewJob<'a> {
    pub kind: JobKind,
    pub user_id: Option<i64>,
    pub group_id: Option<i64>,
    pub subject_label: &'a str,
    pub external_id: Option<&'a str>,
    pub run_after: Ts,
}

pub fn insert_job(db: &Db, connection_id: i64, job: &NewJob<'_>, now: Ts) -> Result<i64> {
    let sql = "INSERT INTO scim_jobs (connection_id, kind, user_id, group_id, subject_label, external_id,
                                      run_after, inserted_at)
               VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)";
    insert(
        db,
        sql,
        params![
            connection_id,
            job.kind,
            job.user_id,
            job.group_id,
            job.subject_label,
            job.external_id,
            job.run_after,
            now
        ],
    )
}

pub fn job_by_id(db: &Db, id: i64) -> Result<Option<Job>> {
    one(db, &format!("{JOB} WHERE id = ?1"), [id])
}

/// In insertion order; the kind priority is the runner's job.
fn due_jobs(db: &Db, connection_id: i64, now: Ts) -> Result<Vec<Job>> {
    let sql = format!(
        "{JOB} WHERE connection_id = ?1 AND state IN ({}) AND run_after <= ?2 ORDER BY inserted_at, id",
        state_list(MOVES[0].1)
    );
    all(db, &sql, params![connection_id, now])
}

/// Takes the job for execution; false means it was cancelled or superseded since it was read.
fn claim_job(db: &Db, id: i64, now: Ts) -> Result<bool> {
    let sql = move_sql(Move::Claim, "claimed_at = ?2", "id = ?1");
    Ok(exec(db, &sql, params![id, now])? == 1)
}

/// Puts jobs stranded in RUNNING back in the queue. Only a process that died mid-job leaves one behind, and
/// nothing else would ever pick the row up again.
fn release_stale_jobs(db: &Db, connection_id: i64, cutoff: Ts) -> Result<usize> {
    let sql = move_sql(
        Move::Release,
        "last_error = NULL",
        "connection_id = ?1 AND (claimed_at IS NULL OR claimed_at < ?2)",
    );
    exec(db, &sql, params![connection_id, cutoff])
}

/// The outcome of a claimed job. `run_after: None` keeps the previous value (terminal states have no next run).
struct JobResult {
    state: JobState,
    run_after: Option<Ts>,
    attempt: i64,
    error: Option<String>,
    request: Option<String>,
    response: Option<String>,
    finished_at: Option<Ts>,
}

/// Records the outcome of a claimed job; false means a concurrent cancel won and the result was discarded.
fn finish_job(db: &Db, id: i64, result: &JobResult) -> Result<bool> {
    let sql = move_sql(
        Move::Finish,
        "run_after = COALESCE(?3, run_after), attempt = ?4, last_error = ?5, last_request = ?6,
         last_response = ?7, finished_at = ?8",
        "id = ?1",
    );
    let changed = exec(
        db,
        &sql,
        params![
            id,
            result.state,
            result.run_after,
            result.attempt,
            result.error,
            result.request,
            result.response,
            result.finished_at
        ],
    )?;
    Ok(changed == 1)
}

/// Which job of a connection: the newest of a kind for a user, a group, or (for orphans whose row is gone)
/// an SP id.
#[derive(Clone, Copy)]
enum Subject<'a> {
    User(i64),
    Group(i64),
    External(&'a str),
}

fn latest_job(db: &Db, connection_id: i64, kind: JobKind, subject: Subject<'_>) -> Result<Option<Job>> {
    let (column, key): (&str, Value) = match subject {
        Subject::User(id) => ("user_id", id.into()),
        Subject::Group(id) => ("group_id", id.into()),
        Subject::External(id) => ("external_id", id.to_string().into()),
    };
    let sql = format!("{JOB} WHERE connection_id = ?1 AND kind = ?2 AND {column} = ?3 ORDER BY id DESC LIMIT 1");
    one(db, &sql, params![connection_id, kind, key])
}

pub fn latest_job_of_user(db: &Db, connection_id: i64, user_id: i64) -> Result<Option<Job>> {
    let sql = format!("{JOB} WHERE connection_id = ?1 AND user_id = ?2 ORDER BY inserted_at DESC, id DESC LIMIT 1");
    one(db, &sql, [connection_id, user_id])
}

fn queued_group_jobs(db: &Db, connection_id: i64) -> Result<Vec<Job>> {
    let sql = format!(
        "{JOB} WHERE connection_id = ?1 AND state = 'QUEUED'
         AND kind IN ('GROUP_CREATE', 'GROUP_UPDATE', 'GROUP_DELETE') ORDER BY id"
    );
    all(db, &sql, [connection_id])
}

fn supersede_job(db: &Db, id: i64, now: Ts) -> Result<usize> {
    let sql = move_sql(Move::Supersede, "finished_at = ?2", "id = ?1");
    exec(db, &sql, params![id, now])
}

/// A removal replaces the waiting writes to the same account. FAILED and RUNNING rows keep their history.
fn supersede_queued_user_writes(db: &Db, connection_id: i64, user_id: i64, now: Ts) -> Result<usize> {
    let sql = move_sql(
        Move::Supersede,
        "finished_at = ?3",
        "connection_id = ?1 AND kind IN ('USER_CREATE', 'USER_UPDATE') AND user_id = ?2",
    );
    exec(db, &sql, params![connection_id, user_id, now])
}

/// Cancels a job that is still waiting. Scoped to the connection so a forged id cannot reach another
/// application's queue.
pub fn cancel_job(db: &Db, connection_id: i64, id: i64, now: Ts) -> Result<usize> {
    let sql = move_sql(Move::Cancel, "finished_at = ?3", "id = ?1 AND connection_id = ?2");
    exec(db, &sql, params![id, connection_id, now])
}

/// Every job one action queued (they share `inserted_at`).
pub fn cancel_batch(db: &Db, connection_id: i64, inserted_at: Ts, now: Ts) -> Result<usize> {
    let sql = move_sql(
        Move::Cancel,
        "finished_at = ?3",
        "connection_id = ?1 AND inserted_at = ?2",
    );
    exec(db, &sql, params![connection_id, inserted_at, now])
}

/// Skips the remaining backoff. REJECTED jobs are included: this is how an admin says the configuration
/// behind the rejection has changed. `last_error` is cleared with it; the bodies stay as evidence.
const RETRY_SET: &str = "run_after = ?2, last_error = NULL";

pub fn retry_job(db: &Db, connection_id: i64, id: i64, now: Ts) -> Result<usize> {
    let sql = move_sql(Move::Retry, RETRY_SET, "id = ?3 AND connection_id = ?1");
    exec(db, &sql, params![connection_id, now, id])
}

pub fn retry_batch(db: &Db, connection_id: i64, inserted_at: Ts, now: Ts) -> Result<usize> {
    let sql = move_sql(Move::Retry, RETRY_SET, "connection_id = ?1 AND inserted_at = ?3");
    exec(db, &sql, params![connection_id, now, inserted_at])
}

pub fn retry_failing_jobs(db: &Db, connection_id: i64, now: Ts) -> Result<usize> {
    let sql = move_sql(Move::Retry, RETRY_SET, "connection_id = ?1");
    exec(db, &sql, params![connection_id, now])
}

fn count_jobs(db: &Db, connection_id: i64, states: &[JobState]) -> Result<i64> {
    let sql = format!(
        "SELECT count(*) FROM scim_jobs WHERE connection_id = ?1 AND state IN ({})",
        state_list(states)
    );
    value(db, &sql, [connection_id])
}

pub fn count_waiting_jobs(db: &Db, connection_id: i64) -> Result<i64> {
    count_jobs(db, connection_id, &WAITING)
}

pub fn count_failing_jobs(db: &Db, connection_id: i64) -> Result<i64> {
    count_jobs(db, connection_id, &FAILING)
}

/// 30-day retention sweep; live rows are exempt, only history expires.
pub(crate) fn delete_jobs_older_than(db: &Db, cutoff: Ts) -> Result<usize> {
    let sql = format!(
        "DELETE FROM scim_jobs WHERE inserted_at < ?1 AND state NOT IN ({})",
        state_list(&LIVE)
    );
    exec(db, &sql, [cutoff])
}

/// The Activity tab's filter: which states, and an optional piece of the subject label.
pub struct JobFilter<'a> {
    pub connection_id: i64,
    pub states: &'a [JobState],
    pub subject_contains: Option<&'a str>,
}

#[derive(Clone, Copy)]
pub struct Paging {
    pub limit: i64,
    pub offset: i64,
}

impl JobFilter<'_> {
    fn condition(&self) -> String {
        format!(
            "connection_id = ?1 AND state IN ({}) AND (?2 IS NULL OR subject_label LIKE '%' || ?2 || '%' ESCAPE '\\')",
            state_list(self.states)
        )
    }

    /// LIKE metacharacters in the search are literal.
    fn needle(&self) -> Option<String> {
        self.subject_contains
            .map(|q| q.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_"))
    }
}

pub fn list_jobs(db: &Db, filter: &JobFilter<'_>, page: Paging) -> Result<Vec<Job>> {
    let sql = format!(
        "{JOB} WHERE {} ORDER BY inserted_at DESC, id DESC LIMIT ?3 OFFSET ?4",
        filter.condition()
    );
    all(
        db,
        &sql,
        params![filter.connection_id, filter.needle(), page.limit, page.offset],
    )
}

pub fn count_listed_jobs(db: &Db, filter: &JobFilter<'_>) -> Result<i64> {
    let sql = format!("SELECT count(*) FROM scim_jobs WHERE {}", filter.condition());
    value(db, &sql, params![filter.connection_id, filter.needle()])
}

/// The jobs one action produced, summarized. Every enqueue site stamps its whole plan with a single
/// timestamp, so `inserted_at` is the action's identity. Counts respect the filter they were queried under.
#[derive(Clone, Debug, PartialEq)]
pub struct JobBatch {
    pub inserted_at: Ts,
    pub total: i64,
    pub ok: i64,
    pub failing: i64,
    pub waiting: i64,
    pub skipped: i64,
    /// Operation kinds in this batch, spelled for display (`user create`), sorted.
    pub operations: Vec<String>,
}

pub fn list_job_batches(db: &Db, filter: &JobFilter<'_>, page: Paging) -> Result<Vec<JobBatch>> {
    let sql = format!(
        "SELECT inserted_at, count(*),
                sum(CASE WHEN state = 'OK' THEN 1 ELSE 0 END),
                sum(CASE WHEN state IN ('FAILED', 'REJECTED') THEN 1 ELSE 0 END),
                sum(CASE WHEN state IN ('QUEUED', 'RUNNING') THEN 1 ELSE 0 END),
                sum(CASE WHEN state = 'SKIPPED' THEN 1 ELSE 0 END),
                group_concat(DISTINCT kind)
         FROM scim_jobs WHERE {} GROUP BY inserted_at ORDER BY inserted_at DESC LIMIT ?3 OFFSET ?4",
        filter.condition()
    );
    let rows = all::<(Ts, i64, i64, i64, i64, i64, Option<String>)>(
        db,
        &sql,
        params![filter.connection_id, filter.needle(), page.limit, page.offset],
    )?;
    Ok(rows
        .into_iter()
        .map(|(inserted_at, total, ok, failing, waiting, skipped, kinds)| {
            let mut operations: Vec<String> = kinds
                .unwrap_or_default()
                .split(',')
                .filter(|kind| !kind.is_empty())
                .map(|kind| kind.to_lowercase().replace('_', " "))
                .collect();
            operations.sort();
            JobBatch {
                inserted_at,
                total,
                ok,
                failing,
                waiting,
                skipped,
                operations,
            }
        })
        .collect())
}

pub fn count_job_batches(db: &Db, filter: &JobFilter<'_>) -> Result<i64> {
    let sql = format!(
        "SELECT count(*) FROM (SELECT 1 FROM scim_jobs WHERE {} GROUP BY inserted_at)",
        filter.condition()
    );
    value(db, &sql, params![filter.connection_id, filter.needle()])
}

/// The jobs of the given batches, newest batch first.
pub fn list_jobs_in_batches(db: &Db, filter: &JobFilter<'_>, batches: &[Ts], page: Paging) -> Result<Vec<Job>> {
    let marks: Vec<String> = (0..batches.len()).map(|i| format!("?{}", i + 5)).collect();
    let marks = marks.join(", ");
    let sql = format!(
        "{JOB} WHERE {} AND inserted_at IN ({marks}) ORDER BY inserted_at DESC, kind, id LIMIT ?3 OFFSET ?4",
        filter.condition()
    );
    let mut bound: Vec<Value> = vec![
        filter.connection_id.into(),
        filter.needle().map_or(Value::Null, Value::from),
        page.limit.into(),
        page.offset.into(),
    ];
    bound.extend(batches.iter().map(|at| Value::from(at.to_string())));
    all(db, &sql, params_from_iter(bound))
}

// ---- 6. token crypto, markers -----------------------------------------------------------------------------------

rules! {
    fn storable_token(token: &str) -> Result<(), Refusal> {
        has_text: !token.trim().is_empty()
            => Refusal::Rejected("SCIM bearer token must not be blank".into()),
        reasonable_length: token.encode_utf16().count() <= MAX_TOKEN_LENGTH
            => Refusal::Rejected(format!(
                "SCIM bearer token is unreasonably long: {} chars, max {MAX_TOKEN_LENGTH}",
                token.encode_utf16().count()
            )),
    }
}

/// Seals the token under the org key hierarchy (MEK → CMK → SCIM DEK) and stores it on the connection row.
/// The plaintext exists only in memory, on its way to or from the SP; it is never logged.
fn store_token(db: &Db, keys: &Keys, connection_id: i64, token: &str, now: Ts) -> Result<()> {
    storable_token(token)?;
    let sealed = keys.encrypt_under(db, KeyName::ScimTokenEncryptionKey, token.as_bytes(), now)?;
    let dek_id = crypto::id_for_kid(db, &sealed.kid)?;
    update_connection(
        db,
        connection_id,
        SET_TOKEN,
        params![connection_id, sealed.ciphertext, dek_id, now],
    )
}

fn decrypt_token(db: &Db, keys: &Keys, connection: &Connection) -> Result<String> {
    let (Some(ciphertext), Some(dek_id)) = (&connection.token_ciphertext, connection.token_dek_id) else {
        bail!("SCIM connection {} has no bearer token stored", connection.id);
    };
    let kid = crypto::kid_for_id(db, dek_id)?;
    let plaintext = keys.decrypt_with(db, &kid, ciphertext)?;
    String::from_utf8(plaintext)
        .map_err(|_| anyhow!("SCIM connection {} holds a token that is not UTF-8", connection.id))
}

/// `<slug>.scim` next to the org databases tells the tick which orgs have SCIM enabled, so it never has to
/// open every org database just to find out.
fn marker_file(orgs_dir: &Path, slug: &str) -> Result<PathBuf> {
    if !slugs::is_valid(slug) {
        bail!("Invalid slug: {slug}");
    }
    Ok(orgs_dir.join(format!("{slug}.scim")))
}

fn mark_org(orgs_dir: &Path, slug: &str) -> Result<()> {
    std::fs::write(marker_file(orgs_dir, slug)?, b"")
        .with_context(|| format!("Failed to write the SCIM marker for org {slug}"))
}

pub(crate) fn unmark_org(orgs_dir: &Path, slug: &str) -> Result<()> {
    match std::fs::remove_file(marker_file(orgs_dir, slug)?) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
            Err(error).with_context(|| format!("Failed to remove the SCIM marker for org {slug}"))
        }
        _ => Ok(()),
    }
}

/// Flagged slugs whose org database actually exists (a stale marker is ignored), sorted.
pub fn flagged_slugs(tenancy: &Tenancy) -> Result<Vec<String>> {
    let dir = tenancy.orgs_dir();
    let entries =
        std::fs::read_dir(dir).with_context(|| format!("Failed to list the orgs directory: {}", dir.display()))?;
    let mut slugs: Vec<String> = entries
        .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
        .filter_map(|name| name.strip_suffix(".scim").map(String::from))
        .filter(|slug| slugs::is_valid(slug) && tenancy.exists(slug))
        .collect();
    slugs.sort();
    Ok(slugs)
}

// ---- 7. payload and mappings ------------------------------------------------------------------------------------

/// One user as the diff sees them, with attribute values keyed by mapping source name (`email`, `firstName`,
/// or a bank key as `user_attributes.<key>`).
///
/// Loader contract: `email` is the VERIFIED canonical address or `None`. An address the user merely claimed
/// must never reach an SP as their identity.
#[derive(Clone, Debug, PartialEq)]
pub struct UserSnapshot {
    pub user_id: i64,
    pub external_id: String,
    pub login: String,
    pub email: Option<String>,
    pub status: UserStatus,
    pub attributes: HashMap<String, String>,
}

impl UserSnapshot {
    fn label(&self) -> &str {
        match &self.email {
            Some(email) if !email.trim().is_empty() => email,
            _ => &self.login,
        }
    }

    fn value_of(&self, mapping: &Mapping) -> Option<&str> {
        self.attributes
            .get(&mapping.idp_attribute)
            .map(String::as_str)
            .filter(|value| !value.trim().is_empty() && !is_reserved_path(&mapping.scim_path))
    }
}

/// Whether a mapping path collides with something the connection's settings drive. Matched case
/// insensitively (RFC 7643 §2.1), or `Active` would slip past and sit beside the field it is meant to
/// protect; the root segment counts too, so `Meta.location` is reserved.
pub fn is_reserved_path(path: &str) -> bool {
    let lower = path.to_lowercase();
    RESERVED_PATHS.iter().any(|reserved| {
        let reserved = reserved.to_lowercase();
        reserved == lower || reserved == root_attribute(&lower)
    })
}

fn is_attribute_name(name: &str) -> bool {
    !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

/// `emails[type eq "work"].value` → (`emails`, `type`, `work`, `value`): one filtered element of a
/// multi-valued attribute. The only filter form a mapping may use.
fn filtered_path(path: &str) -> Option<(&str, &str, &str, &str)> {
    let (array, rest) = path.split_once('[')?;
    let (filter_field, rest) = rest.split_once(" eq \"")?;
    let (filter_value, value_field) = rest.split_once("\"].")?;
    let well_formed = is_attribute_name(array)
        && is_attribute_name(filter_field)
        && !filter_value.contains('"')
        && is_attribute_name(value_field);
    well_formed.then_some((array, filter_field, filter_value, value_field))
}

fn has_supported_depth(path: &str) -> bool {
    let mut segments = path.split('.');
    let root = segments.next().unwrap_or("");
    !MULTI_VALUED.contains(&root) || segments.count() <= 1
}

rules! {
    /// What a mapping path must satisfy, at save and again at send: a path the builder cannot represent must
    /// fail loudly, never become a garbage JSON key.
    pub fn mappable_path(path: &str) -> Result<(), Refusal> {
        has_text: !path.trim().is_empty()
            => Refusal::Rejected("SCIM mapping path must not be blank".into()),
        not_reserved: !is_reserved_path(path)
            => Refusal::Rejected(format!(
                "SCIM path '{path}' is reserved — it is driven by the connection's settings, not mappings"
            )),
        known_filter_form: filtered_path(path).is_some() || !path.contains(['[', ']'])
            => Refusal::Rejected(format!(
                "Unsupported SCIM mapping path (only `attr[sub eq \"v\"].field` filters are supported): {path}"
            )),
        no_extension_schema: filtered_path(path).is_some() || !path.contains(':')
            => Refusal::Rejected(format!("Extension schema paths are not supported by the MVP mapping: {path}")),
        multi_valued_depth: filtered_path(path).is_some() || has_supported_depth(path)
            => Refusal::Rejected(format!(
                "Multi-valued SCIM attribute '{0}' supports only '{0}', '{0}.<field>' or an `[type eq \"…\"]` filter, not: {path}",
                root_attribute(path)
            )),
    }
}

/// The `/Schemas` path a mapping ultimately writes to: `emails[type eq "work"].value` is `emails.value`.
pub fn target_attribute(path: &str) -> String {
    match filtered_path(path) {
        Some((array, _, _, value_field)) => format!("{array}.{value_field}"),
        None => path.to_string(),
    }
}

fn object_at<'a>(parent: &'a mut Json, name: &str) -> &'a mut serde_json::Map<String, Json> {
    let slot = &mut parent[name];
    if !slot.is_object() {
        *slot = json!({});
    }
    slot.as_object_mut().expect("just made an object")
}

fn array_at<'a>(parent: &'a mut Json, name: &str) -> &'a mut Vec<Json> {
    let slot = &mut parent[name];
    if !slot.is_array() {
        *slot = json!([]);
    }
    slot.as_array_mut().expect("just made an array")
}

fn set_path(payload: &mut Json, path: &str, value: &str) {
    if let Some((array, filter_field, filter_value, value_field)) = filtered_path(path) {
        let elements = array_at(payload, array);
        let matching = elements
            .iter()
            .position(|e| e.is_object() && text(&e[filter_field]).as_deref() == Some(filter_value));
        let index = matching.unwrap_or_else(|| {
            elements.push(json!({ filter_field: filter_value }));
            elements.len() - 1
        });
        elements[index][value_field] = json!(value);
        return;
    }
    let segments: Vec<&str> = path.split('.').collect();
    if MULTI_VALUED.contains(&segments[0]) {
        // A bare `emails` or `emails.value` still has to produce `[{"value": v}]`: SPs reject a scalar
        // there. Sub-fields of the same attribute merge into the first element.
        let elements = array_at(payload, segments[0]);
        if !elements.first().is_some_and(Json::is_object) {
            elements.push(json!({}));
        }
        let last = elements.len() - 1;
        let element = if elements[0].is_object() { 0 } else { last };
        elements[element][*segments.get(1).unwrap_or(&"value")] = json!(value);
        return;
    }
    let (leaf, parents) = segments.split_last().expect("split yields a segment");
    let mut node = payload;
    for parent in parents {
        object_at(node, parent);
        node = &mut node[*parent];
    }
    node[*leaf] = json!(value);
}

/// The userName this user would carry in the SP, or `None` when unresolvable.
pub fn resolved_user_name(user: &UserSnapshot, source: UsernameSource) -> Option<String> {
    let value = match source {
        UsernameSource::Email => user.email.clone(),
        UsernameSource::Login => Some(user.login.clone()),
        UsernameSource::Id => Some(user.user_id.to_string()),
        UsernameSource::ExternalId => Some(user.external_id.clone()),
    };
    value.filter(|v| !v.trim().is_empty())
}

/// Why this user's userName cannot be resolved, or `None` when it can.
fn user_name_issue(user: &UserSnapshot, source: UsernameSource) -> Option<String> {
    resolved_user_name(user, source)
        .is_none()
        .then(|| format!("User {} has no {source} to use as the SCIM userName", user.user_id))
}

/// The SCIM User payload. `active` is always true (deactivation is a separate operation) and `externalId`
/// carries our user id as the reconciliation anchor.
///
/// Fails when the userName cannot be resolved or a stored mapping path is not mappable.
pub fn user_payload(user: &UserSnapshot, mappings: &[Mapping], source: UsernameSource) -> Result<Json> {
    let Some(user_name) = resolved_user_name(user, source) else {
        bail!(user_name_issue(user, source).unwrap_or_default());
    };
    let mut payload = json!({
        "schemas": [USER_SCHEMA],
        "userName": user_name,
        "externalId": user.user_id.to_string(),
        "active": true,
    });
    for mapping in mappings {
        if let Some(value) = user.value_of(mapping) {
            mappable_path(&mapping.scim_path)?;
            set_path(&mut payload, &mapping.scim_path, value);
        }
    }
    Ok(payload)
}

/// Mapped paths this user has no value for. A PATCH touches only what it carries: without these the old
/// value would stand in the SP forever while the map recorded the push as done.
pub fn cleared_paths(user: &UserSnapshot, mappings: &[Mapping]) -> Vec<String> {
    mappings
        .iter()
        .filter(|m| user.value_of(m).is_none() && !is_reserved_path(&m.scim_path))
        .map(|m| m.scim_path.clone())
        .collect()
}

/// JSON with object keys sorted, spelled byte for byte as Java's Jackson writes it (control characters as
/// `\u00XX` in upper case), so a hash stored by Java still matches.
fn write_canonical(node: &Json, out: &mut String) {
    match node {
        Json::Object(fields) => {
            let sorted: BTreeMap<&String, &Json> = fields.iter().collect();
            out.push('{');
            for (index, (key, value)) in sorted.into_iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_canonical(&Json::String(key.clone()), out);
                out.push(':');
                write_canonical(value, out);
            }
            out.push('}');
        }
        Json::Array(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_canonical(item, out);
            }
            out.push(']');
        }
        Json::String(s) => {
            out.push('"');
            for c in s.chars() {
                match c {
                    '"' => out.push_str("\\\""),
                    '\\' => out.push_str("\\\\"),
                    '\u{8}' => out.push_str("\\b"),
                    '\t' => out.push_str("\\t"),
                    '\n' => out.push_str("\\n"),
                    '\u{c}' => out.push_str("\\f"),
                    '\r' => out.push_str("\\r"),
                    c if c < ' ' => out.push_str(&format!("\\u{:04X}", c as u32)),
                    c => out.push(c),
                }
            }
            out.push('"');
        }
        other => out.push_str(&other.to_string()),
    }
}

/// Change detection: equal payloads hash equal whatever their key order. Array element order follows mapping
/// order, so reordering mappings re-syncs everyone, by design.
pub fn payload_hash(payload: &Json) -> String {
    let mut canonical = String::new();
    write_canonical(payload, &mut canonical);
    crypto::fingerprint(canonical.as_bytes())
}

/// Group state hash over the members actually sendable. The runner must send exactly the set from
/// `sendable_members` and store this hash over it, or the diff never settles. The name is compared
/// separately against `name_sent`, so an SP-side rename changes nothing.
pub fn group_hash(member_user_ids: &[i64]) -> String {
    let mut sorted = member_user_ids.to_vec();
    sorted.sort_unstable();
    let members: Vec<String> = sorted.iter().map(i64::to_string).collect();
    crypto::fingerprint(format!("scim-group|{}", members.join(",")).as_bytes())
}

/// A SCIM path a mapping used to own, and the moment it stopped. The value the IdP wrote there is still in
/// the SP, so accounts last pushed before `retired_at` need an explicit remove. An entry expires on its own
/// once every account has been pushed again; `retire_paths` prunes them the next time mappings change.
#[derive(Clone, Debug, PartialEq)]
pub struct RetiredPath {
    pub path: String,
    pub retired_at: Ts,
}

impl RetiredPath {
    /// Only accounts written before the mapping was dropped: one first synced afterwards never received the
    /// old value, so asking to remove it invites a `noTarget` refusal.
    fn applies_to(&self, last_synced_at: Option<Ts>) -> bool {
        last_synced_at.is_some_and(|synced| synced.is_before(self.retired_at))
    }
}

/// Empty for no or unparseable JSON: a broken column must not stall provisioning.
pub fn parse_retired_paths(json: Option<&str>) -> Vec<RetiredPath> {
    let Some(Json::Array(entries)) = json.and_then(parse_json) else {
        return Vec::new();
    };
    let parsed: Option<Vec<RetiredPath>> = entries
        .iter()
        .filter(|entry| text(&entry["path"]).is_some_and(|p| !p.trim().is_empty()))
        .filter(|entry| !entry["retiredAt"].is_null())
        .map(|entry| {
            Some(RetiredPath {
                path: text(&entry["path"])?,
                retired_at: Ts::parse(&text(&entry["retiredAt"])?).ok()?,
            })
        })
        .collect();
    parsed.unwrap_or_default()
}

/// `None` for an empty list, so "nothing retired" is a NULL column rather than an empty array.
fn retired_paths_json(paths: &[RetiredPath]) -> Option<String> {
    if paths.is_empty() {
        return None;
    }
    let entries: Vec<Json> = paths
        .iter()
        .map(|r| json!({"path": r.path, "retiredAt": r.retired_at.to_java_string()}))
        .collect();
    Some(Json::Array(entries).to_string())
}

/// The list to store after a mapping change. A path mapped again drops out: it is owned once more, so its
/// value in the SP is about to be overwritten rather than removed. Newest first and bounded, so a long
/// history of edits cannot grow the column forever.
fn retire_paths(
    pending: Vec<RetiredPath>,
    just_retired: &BTreeSet<String>,
    still_mapped: &BTreeSet<String>,
    now: Ts,
) -> Vec<RetiredPath> {
    let fresh = just_retired.iter().map(|path| RetiredPath {
        path: path.clone(),
        retired_at: now,
    });
    let mut seen = HashSet::new();
    let cutoff = now.minus(RETIRED_HORIZON);
    fresh
        .chain(pending)
        .filter(|retired| seen.insert(retired.path.clone()))
        .filter(|retired| !still_mapped.contains(&retired.path))
        .filter(|retired| cutoff.is_before(retired.retired_at))
        .take(MAX_RETIRED_PATHS)
        .collect()
}

// ---- 8. diff: desired state against the identity map ------------------------------------------------------------

struct UserRow {
    id: i64,
    external_id: String,
    login: String,
    /// Only a verified address may become an identity: anyone can claim an arbitrary address on their
    /// profile, and an unverified one would let a member assert another person's email towards SPs.
    verified_email: Option<String>,
    status: UserStatus,
}

/// Raw per-org identity data, loaded ONCE per tick and shared by every connection: connections differ only
/// in scope and mappings. Soft-deleted users are excluded at the source; their map entries then deprovision
/// as orphans.
pub struct OrgData {
    users: Vec<UserRow>,
    profile_names: HashMap<i64, (Option<String>, Option<String>)>,
    custom_attributes: HashMap<i64, HashMap<String, String>>,
    memberships_by_group: HashMap<i64, Vec<i64>>,
    group_names: HashMap<i64, String>,
}

/// Which accounts to load: the whole org, or one account for views that answer about a single user. For one
/// user no group names are loaded, so no group snapshot is built: unfit for the job runner.
#[derive(Clone, Copy)]
enum Whose {
    Everyone,
    Only(i64),
}

fn load_data(db: &Db, whose: Whose) -> Result<OrgData> {
    let (users_filter, by_user, id) = match whose {
        Whose::Everyone => ("", "", Vec::new()),
        Whose::Only(id) => (" AND id = ?1", " WHERE user_id = ?1", vec![id]),
    };
    let bound = || params_from_iter(id.clone());
    let sql = format!(
        "SELECT id, external_id, login, email_canonical, email_verified_at IS NOT NULL,
                hashed_password IS NOT NULL, suspended_at
         FROM users WHERE deleted_at IS NULL{users_filter}"
    );
    type Columns = (i64, String, String, Option<String>, bool, bool, Option<Ts>);
    let user = |(id, external_id, login, email, verified, has_password, suspended_at): Columns| UserRow {
        id,
        external_id,
        login,
        verified_email: email.filter(|_| verified),
        status: UserStatus::of(has_password, suspended_at),
    };
    let users = all::<Columns>(db, &sql, bound())?.into_iter().map(user).collect();
    let mut data = OrgData {
        users,
        profile_names: HashMap::new(),
        custom_attributes: HashMap::new(),
        memberships_by_group: HashMap::new(),
        group_names: HashMap::new(),
    };
    let profiles = format!("SELECT user_id, first_name, last_name FROM user_profiles{by_user}");
    for (user_id, first, last) in all::<(i64, Option<String>, Option<String>)>(db, &profiles, bound())? {
        data.profile_names.insert(user_id, (first, last));
    }
    let attributes = format!("SELECT user_id, key, value FROM user_attributes{by_user}");
    for (user_id, key, value) in all::<(i64, String, Option<String>)>(db, &attributes, bound())? {
        // The admin form can store a row with a NULL value; that means "attribute absent".
        if let Some(value) = value {
            data.custom_attributes.entry(user_id).or_default().insert(key, value);
        }
    }
    let memberships = format!("SELECT group_id, user_id FROM group_memberships{by_user}");
    for (group_id, user_id) in all::<(i64, i64)>(db, &memberships, bound())? {
        data.memberships_by_group.entry(group_id).or_default().push(user_id);
    }
    if matches!(whose, Whose::Everyone) {
        data.group_names = group_names(db)?;
    }
    Ok(data)
}

pub fn load_org_data(db: &Db) -> Result<OrgData> {
    load_data(db, Whose::Everyone)
}

fn group_names(db: &Db) -> Result<HashMap<i64, String>> {
    Ok(all::<(i64, String)>(db, "SELECT id, name FROM groups", [])?
        .into_iter()
        .collect())
}

impl OrgData {
    /// One user's value for an attribute source name; SCIM exposes exactly what SAML would.
    fn value_for(&self, user: &UserRow, key: &str) -> Option<String> {
        let names = self.profile_names.get(&user.id);
        match key {
            "id" => Some(user.id.to_string()),
            "externalId" => Some(user.external_id.clone()),
            "login" => Some(user.login.clone()),
            "email" => user.verified_email.clone(),
            "firstName" => names.and_then(|(first, _)| first.clone()),
            "lastName" => names.and_then(|(_, last)| last.clone()),
            custom => self.custom_attributes.get(&user.id)?.get(custom).cloned(),
        }
    }

    fn snapshot(&self, user: &UserRow, mappings: &[Mapping]) -> UserSnapshot {
        let attributes = mappings
            .iter()
            .filter_map(|mapping| {
                let source = &mapping.idp_attribute;
                let key = source.strip_prefix(CUSTOM_PREFIX).unwrap_or(source);
                Some((source.clone(), self.value_for(user, key)?))
            })
            .collect();
        UserSnapshot {
            user_id: user.id,
            external_id: user.external_id.clone(),
            login: user.login.clone(),
            email: user.verified_email.clone(),
            status: user.status,
            attributes,
        }
    }
}

/// One scope group that is pushed as a group, with its members.
#[derive(Clone, Debug, PartialEq)]
pub struct GroupSnapshot {
    pub group_id: i64,
    pub name: String,
    /// The name wanted in the SP: the one asked for, else the IdP group's own.
    pub sp_name: String,
    pub sp_group_id: Option<i64>,
    pub member_user_ids: Vec<i64>,
}

/// A provisioning scope, stored or proposed: the Scope tab previews its unsaved edits through the same
/// loader and engine that the tick uses.
struct ScopeSelection {
    everyone: bool,
    groups: Vec<ScopeGroup>,
    user_ids: HashSet<i64>,
}

fn stored_scope(db: &Db, connection: &Connection) -> Result<ScopeSelection> {
    Ok(ScopeSelection {
        everyone: connection.scope_everyone,
        groups: scope_groups_of(db, connection.id)?,
        user_ids: scope_user_ids_of(db, connection.id)?.into_iter().collect(),
    })
}

/// Everything the diff engine compares.
#[derive(Clone, Debug)]
pub struct DiffInput {
    pub connection: Connection,
    pub mappings: Vec<Mapping>,
    pub users_in_scope: Vec<UserSnapshot>,
    pub sync_groups: Vec<GroupSnapshot>,
    pub external_users: Vec<ExternalUser>,
    pub sp_groups: Vec<SpGroup>,
}

impl DiffInput {
    fn sp_groups_by_id(&self) -> HashMap<i64, SpGroup> {
        self.sp_groups.iter().map(|g| (g.id, g.clone())).collect()
    }

    fn active_user_ids(&self) -> HashSet<i64> {
        self.users_in_scope
            .iter()
            .filter(|user| user.status == UserStatus::Active)
            .map(|user| user.user_id)
            .collect()
    }
}

fn assemble_input(
    db: &Db,
    connection: &Connection,
    data: &OrgData,
    proposal: (ScopeSelection, Vec<Mapping>),
) -> Result<DiffInput> {
    let (scope, mappings) = proposal;
    let mut in_scope: HashSet<i64> = scope.user_ids.clone();
    for group in &scope.groups {
        let members = data.memberships_by_group.get(&group.group_id);
        in_scope.extend(members.into_iter().flatten());
    }
    let users_in_scope = data
        .users
        .iter()
        .filter(|user| scope.everyone || in_scope.contains(&user.id))
        .map(|user| data.snapshot(user, &mappings))
        .collect();
    let sync_groups = scope
        .groups
        .iter()
        .filter(|group| group.sync_group)
        .filter_map(|group| {
            let name = data.group_names.get(&group.group_id)?;
            let asked = group.sp_name.as_deref().map(str::trim).filter(|n| !n.is_empty());
            Some(GroupSnapshot {
                group_id: group.group_id,
                name: name.clone(),
                sp_name: asked.unwrap_or(name).to_string(),
                sp_group_id: group.sp_group_id,
                member_user_ids: data
                    .memberships_by_group
                    .get(&group.group_id)
                    .cloned()
                    .unwrap_or_default(),
            })
        })
        .collect();
    Ok(DiffInput {
        connection: connection.clone(),
        mappings,
        users_in_scope,
        sync_groups,
        external_users: external_users_of(db, connection.id)?,
        sp_groups: sp_groups_of(db, connection.id)?,
    })
}

/// What the tick diffs: everything exactly as stored.
pub fn diff_input(db: &Db, connection: &Connection, data: &OrgData) -> Result<DiffInput> {
    let stored = (stored_scope(db, connection)?, mappings_of(db, connection.id)?);
    assemble_input(db, connection, data, stored)
}

pub fn load_diff_input(db: &Db, connection: &Connection) -> Result<DiffInput> {
    diff_input(db, connection, &load_org_data(db)?)
}

/// One account, the stored scope deciding whether it is in scope (Java `ScimDiffInputLoader.loadForUser`):
/// for views that answer about a single user. Group snapshots are empty, so it is unfit for the runner.
pub fn load_diff_input_for_user(db: &Db, connection: &Connection, user_id: i64) -> Result<DiffInput> {
    let scope = stored_scope(db, connection)?;
    let data = load_data(db, Whose::Only(user_id))?;
    assemble_input(db, connection, &data, (scope, mappings_of(db, connection.id)?))
}

/// What the next push of this user would hash to (Java `ScimUserPayloadBuilder.hashOf`).
pub fn hash_of(user: &UserSnapshot, mappings: &[Mapping], source: UsernameSource) -> Result<String> {
    Ok(payload_hash(&user_payload(user, mappings, source)?))
}

/// One account, in scope or not: what the SP lookup asks about. "Does the SP hold anything for this person"
/// is most useful precisely for someone the scope stopped covering, so the scope must not decide whether a
/// userName can be resolved to search by.
fn diff_input_for_user(db: &Db, connection: &Connection, user_id: i64) -> Result<DiffInput> {
    let mut scope = stored_scope(db, connection)?;
    scope.user_ids.insert(user_id);
    let data = load_data(db, Whose::Only(user_id))?;
    assemble_input(db, connection, &data, (scope, mappings_of(db, connection.id)?))
}

/// One operation the next sync would run; `skip_note` says why it is recorded but not sent.
#[derive(Clone, Debug, PartialEq)]
pub struct PlannedOp {
    pub kind: JobKind,
    pub user_id: Option<i64>,
    pub group_id: Option<i64>,
    pub subject_label: String,
    pub external_id: Option<String>,
    pub skip_note: Option<String>,
}

impl PlannedOp {
    pub fn is_skipped(&self) -> bool {
        self.skip_note.is_some()
    }

    fn subject(&self) -> Subject<'_> {
        match (self.user_id, self.group_id) {
            (Some(user_id), _) => Subject::User(user_id),
            (None, Some(group_id)) => Subject::Group(group_id),
            (None, None) => Subject::External(self.external_id.as_deref().unwrap_or("")),
        }
    }
}

const CREATE_OFF_NOTE: &str = "\"Create users\" was off in Options";
const UPDATE_OFF_NOTE: &str = "\"Update user attributes\" was off in Options";
const DEACTIVATE_OFF_NOTE: &str = "\"Deactivate users\" was off in Options";

fn note_unless(allowed: bool, note: &str) -> Option<String> {
    (!allowed).then(|| note.to_string())
}

/// One group wanted in the SP, fed by one or more scope groups ("sources") that name the same SP group.
#[derive(Clone, Debug, PartialEq)]
pub struct DesiredSpGroup {
    pub sp_group_id: Option<i64>,
    pub sp_name: String,
    /// IdP group ids, ascending; the first is the "lead" that jobs are keyed on.
    pub sources: Vec<i64>,
    pub idp_names: Vec<String>,
    pub member_user_ids: Vec<i64>,
    pub rename: bool,
}

impl DesiredSpGroup {
    pub fn lead_group_id(&self) -> i64 {
        self.sources[0]
    }

    fn with_target(&self, sp_group_id: i64, name: &str) -> DesiredSpGroup {
        DesiredSpGroup {
            sp_group_id: Some(sp_group_id),
            sp_name: name.to_string(),
            rename: false,
            ..self.clone()
        }
    }

    fn subject_label(&self) -> String {
        if self.sources.len() == 1 && self.idp_names[0] == self.sp_name {
            return self.sp_name.clone();
        }
        format!("{} → {}", self.idp_names.join(", "), self.sp_name)
    }

    /// The single definition of a group member the SP can hold: ACTIVE and already in the identity map.
    fn sendable_members(&self, sendable_user_ids: &HashSet<i64>) -> Vec<i64> {
        self.member_user_ids
            .iter()
            .copied()
            .filter(|id| sendable_user_ids.contains(id))
            .collect()
    }
}

/// Scope groups folded into SP groups: rows that feed the same tracked SP group, or ask for the same new
/// name (case-insensitively), become one.
pub fn desired_sp_groups(sync_groups: &[GroupSnapshot], sp_groups: &HashMap<i64, SpGroup>) -> Vec<DesiredSpGroup> {
    let mut keys: Vec<String> = Vec::new();
    let mut by_key: HashMap<String, Vec<&GroupSnapshot>> = HashMap::new();
    for group in sync_groups {
        let key = match group.sp_group_id.filter(|id| sp_groups.contains_key(id)) {
            Some(id) => format!("sp:{id}"),
            None => format!("name:{}", group.sp_name.to_lowercase()),
        };
        if !by_key.contains_key(&key) {
            keys.push(key.clone());
        }
        by_key.entry(key).or_default().push(group);
    }
    keys.iter()
        .map(|key| desired_of(by_key.remove(key).unwrap_or_default(), sp_groups))
        .collect()
}

fn desired_of(mut sources: Vec<&GroupSnapshot>, sp_groups: &HashMap<i64, SpGroup>) -> DesiredSpGroup {
    sources.sort_by_key(|source| source.group_id);
    let mut members = Vec::new();
    let mut seen = HashSet::new();
    for id in sources.iter().flat_map(|source| &source.member_user_ids) {
        if seen.insert(*id) {
            members.push(*id);
        }
    }
    let first = sources[0];
    let mut desired = DesiredSpGroup {
        sp_group_id: None,
        sp_name: first.sp_name.clone(),
        sources: sources.iter().map(|s| s.group_id).collect(),
        idp_names: sources.iter().map(|s| s.name.clone()).collect(),
        member_user_ids: members,
        rename: false,
    };
    let Some(sp_group) = first.sp_group_id.and_then(|id| sp_groups.get(&id)) else {
        return desired;
    };
    let asked: HashSet<&str> = sources.iter().map(|s| s.sp_name.as_str()).collect();
    let folded: HashSet<String> = asked.iter().map(|name| name.to_lowercase()).collect();
    // Only a group we created is renamed, and only when every source agrees on the name.
    let renamable = folded.len() == 1 && sp_group.origin == Origin::Created;
    let differs = if asked.len() == 1 {
        first.sp_name != sp_group.name_sent
    } else {
        first.sp_name.to_lowercase() != sp_group.name_sent.to_lowercase()
    };
    desired.rename = renamable && differs;
    desired.sp_group_id = Some(sp_group.id);
    if !desired.rename {
        desired.sp_name = sp_group.name_sent.clone();
    }
    desired
}

/// The operations that would bring the SP in line, sorted by kind and subject. Pure: nothing is read or
/// written, so the previews run the very same function.
pub fn plan(input: &DiffInput) -> Vec<PlannedOp> {
    let mut ops = Vec::new();
    let entry_by_user: HashMap<i64, &ExternalUser> = input
        .external_users
        .iter()
        .filter_map(|entry| Some((entry.user_id?, entry)))
        .collect();
    let provisionable = plan_scoped_users(&mut ops, input, &entry_by_user);
    plan_orphaned_users(&mut ops, input);
    let sendable = provisionable
        .into_iter()
        .filter(|id| entry_by_user.contains_key(id))
        .collect();
    plan_groups(&mut ops, input, &sendable);
    ops.sort_by(|a, b| (a.kind, &a.subject_label).cmp(&(b.kind, &b.subject_label)));
    ops
}

fn plan_scoped_users(
    ops: &mut Vec<PlannedOp>,
    input: &DiffInput,
    entry_by_user: &HashMap<i64, &ExternalUser>,
) -> HashSet<i64> {
    let mut provisionable = HashSet::new();
    let mut planned = HashSet::new();
    for user in &input.users_in_scope {
        if user.status == UserStatus::Invited || !planned.insert(user.user_id) {
            continue;
        }
        let entry = entry_by_user.get(&user.user_id).copied();
        if user.status == UserStatus::Active {
            provisionable.insert(user.user_id);
            ops.extend(plan_upsert(input, user, entry));
        } else if let Some(entry) = entry {
            ops.extend(plan_deprovision(&input.connection, entry, user.label()));
        }
    }
    provisionable
}

fn plan_upsert(input: &DiffInput, user: &UserSnapshot, entry: Option<&ExternalUser>) -> Option<PlannedOp> {
    let connection = &input.connection;
    let op = |kind, skip_note| PlannedOp {
        kind,
        user_id: Some(user.user_id),
        group_id: None,
        subject_label: user.label().to_string(),
        external_id: entry.map(|e| e.external_id.clone()),
        skip_note,
    };
    let existing_kind = match entry {
        Some(_) => JobKind::UserUpdate,
        None => JobKind::UserCreate,
    };
    if let Some(issue) = user_name_issue(user, connection.username_source) {
        return Some(op(existing_kind, Some(issue)));
    }
    let Some(entry) = entry else {
        return Some(op(
            JobKind::UserCreate,
            note_unless(connection.op_create, CREATE_OFF_NOTE),
        ));
    };
    // A payload that cannot be built hashes as "changed": the update job then reports why.
    let hash = user_payload(user, &input.mappings, connection.username_source)
        .ok()
        .map(|payload| payload_hash(&payload));
    // A still-deactivated account needs an update even when the hash matches: the pushed payload carries
    // active:true, and the successful push clears deactivated_at.
    if hash.is_some() && hash == entry.last_sent_hash && entry.deactivated_at.is_none() {
        return None;
    }
    Some(op(
        JobKind::UserUpdate,
        note_unless(connection.op_update, UPDATE_OFF_NOTE),
    ))
}

/// Map entries whose user left the scope or no longer exists still hold the SP account.
fn plan_orphaned_users(ops: &mut Vec<PlannedOp>, input: &DiffInput) {
    let in_scope: HashSet<i64> = input.users_in_scope.iter().map(|u| u.user_id).collect();
    for entry in &input.external_users {
        if entry.user_id.is_none_or(|id| !in_scope.contains(&id)) {
            ops.extend(plan_deprovision(&input.connection, entry, &entry.user_name_sent));
        }
    }
}

fn plan_deprovision(connection: &Connection, entry: &ExternalUser, label: &str) -> Option<PlannedOp> {
    if connection.deprov_behavior == Deprov::Deactivate && entry.deactivated_at.is_some() {
        return None;
    }
    // The "Deactivate users" toggle gates deprovisioning as a whole, DELETE included; the note names the
    // literal checkbox to flip.
    Some(PlannedOp {
        kind: connection.user_removal_kind(),
        user_id: entry.user_id,
        group_id: None,
        subject_label: label.to_string(),
        external_id: Some(entry.external_id.clone()),
        skip_note: note_unless(connection.op_deactivate, DEACTIVATE_OFF_NOTE),
    })
}

fn plan_groups(ops: &mut Vec<PlannedOp>, input: &DiffInput, sendable: &HashSet<i64>) {
    let sp_groups = input.sp_groups_by_id();
    let mut fed = HashSet::new();
    let group_op = |kind, desired: &DesiredSpGroup, external_id: Option<String>| PlannedOp {
        kind,
        user_id: None,
        group_id: Some(desired.lead_group_id()),
        subject_label: desired.subject_label(),
        external_id,
        skip_note: None,
    };
    for desired in desired_sp_groups(&input.sync_groups, &sp_groups) {
        let Some(sp_group) = desired.sp_group_id.and_then(|id| sp_groups.get(&id)) else {
            ops.push(group_op(JobKind::GroupCreate, &desired, None));
            continue;
        };
        fed.insert(sp_group.id);
        if sp_group.is_missing() {
            continue;
        }
        let hash = group_hash(&desired.sendable_members(sendable));
        if desired.rename || Some(hash) != sp_group.members_hash {
            let external_id = Some(sp_group.external_id.clone());
            ops.push(group_op(JobKind::GroupUpdate, &desired, external_id));
        }
    }
    for sp_group in &input.sp_groups {
        if !fed.contains(&sp_group.id) && sp_group.origin == Origin::Created {
            ops.push(PlannedOp {
                kind: JobKind::GroupDelete,
                user_id: None,
                group_id: None,
                subject_label: sp_group.name_sent.clone(),
                external_id: Some(sp_group.external_id.clone()),
                skip_note: None,
            });
        }
    }
}

// ---- 9. queue: planned operations become job rows ---------------------------------------------------------------
// The plan is derived from state and emitted again every tick, so this layer owns repeat suppression: a live
// job for the same kind and subject is left alone rather than reset, and a skipped operation is recorded once
// per reason instead of once per tick.

/// States that already stand for an operation. REJECTED counts: it stopped on purpose, and planning it again
/// every minute would bury Activity in copies of the one rejection the admin must act on.
const STANDING: [JobState; 4] = [
    JobState::Queued,
    JobState::Running,
    JobState::Failed,
    JobState::Rejected,
];

/// Whether the queue already holds this operation, or a recent cancel still keeps its subject out.
fn is_recorded(db: &Db, connection: &Connection, op: &PlannedOp, now: Ts) -> Result<bool> {
    let Some(latest) = latest_job(db, connection.id, op.kind, op.subject())? else {
        return Ok(false);
    };
    if op.is_skipped() {
        return Ok(latest.state == JobState::Skipped && latest.last_error == op.skip_note);
    }
    let same_subject = latest.subject_label == op.subject_label && latest.external_id == op.external_id;
    let any_subject = op.group_id.is_none() || latest.state == JobState::Failed;
    let stands = STANDING.contains(&latest.state) && (any_subject || same_subject);
    Ok(stands || is_cooling(&latest, connection, now))
}

/// Whether a recent cancel still holds this subject. An `updated_at` past the cancel means the admin already
/// changed something, which is what the pause was for, so it ends early.
fn is_cooling(latest: &Job, connection: &Connection, now: Ts) -> bool {
    let (JobState::Canceled, Some(canceled_at)) = (latest.state, latest.finished_at) else {
        return false;
    };
    canceled_at >= connection.updated_at && now.is_before(canceled_at.plus(CANCEL_COOLDOWN))
}

/// Queues one planned operation; true when a job that will run was added.
fn enqueue(db: &Db, connection: &Connection, op: &PlannedOp, now: Ts) -> Result<bool> {
    if is_recorded(db, connection, op, now)? {
        return Ok(false);
    }
    let mut job = NewJob {
        kind: op.kind,
        user_id: op.user_id,
        group_id: op.group_id,
        subject_label: &op.subject_label,
        external_id: op.external_id.as_deref(),
        run_after: now,
    };
    if let Some(note) = &op.skip_note {
        // insert + claim + result in the caller's transaction, so the row is never claimable QUEUED.
        let id = insert_job(db, connection.id, &job, now)?;
        claim_job(db, id, now)?;
        finish_job(db, id, &JobResult::skipped(0, note, now))?;
        return Ok(false);
    }
    // A removal makes waiting writes for the same subject pointless: they must not run after it.
    if let (JobKind::UserDeactivate | JobKind::UserDelete, Some(user_id)) = (op.kind, op.user_id) {
        supersede_queued_user_writes(db, connection.id, user_id, now)?;
    }
    if let Some(group_id) = op.group_id
        && let Some(replaced) = latest_job(db, connection.id, op.kind, Subject::Group(group_id))?
    {
        supersede_job(db, replaced.id, now)?;
    }
    job.run_after = now.plus(ENQUEUE_DELAY);
    insert_job(db, connection.id, &job, now)?;
    Ok(true)
}

/// Queued group jobs the current plan no longer asks for.
fn unplanned_group_jobs(db: &Db, input: &DiffInput, ops: &[PlannedOp]) -> Result<Vec<Job>> {
    // A delete is identified by the SP id, a create or update by the lead group.
    fn key(kind: JobKind, group_id: Option<i64>, external_id: Option<&str>) -> (JobKind, Option<i64>, Option<&str>) {
        match kind {
            JobKind::GroupDelete => (kind, None, external_id),
            _ => (kind, group_id, None),
        }
    }
    let planned: HashSet<_> = ops
        .iter()
        .map(|op| key(op.kind, op.group_id, op.external_id.as_deref()))
        .collect();
    let tracked: HashSet<&str> = input.sp_groups.iter().map(|g| g.external_id.as_str()).collect();
    let mut jobs = queued_group_jobs(db, input.connection.id)?;
    jobs.retain(|job| {
        let external_id = job.external_id.as_deref();
        let addressable = job.kind != JobKind::GroupDelete || external_id.is_some_and(|id| tracked.contains(id));
        addressable && !planned.contains(&key(job.kind, job.group_id, external_id))
    });
    Ok(jobs)
}

fn supersede_unplanned_group_jobs(db: &Db, input: &DiffInput, ops: &[PlannedOp], now: Ts) -> Result<usize> {
    let mut superseded = 0;
    for job in unplanned_group_jobs(db, input, ops)? {
        superseded += supersede_job(db, job.id, now)?;
    }
    Ok(superseded)
}

/// What a save put into the queue and what it dropped from it.
#[derive(Clone, Copy, Debug, PartialEq, Default)]
pub struct EnqueueOutcome {
    pub queued: usize,
    pub canceled: usize,
}

/// Plans against `input` and queues the result, all stamped `now` (one action = one batch in Activity).
fn enqueue_plan(db: &Db, input: &DiffInput, now: Ts) -> Result<EnqueueOutcome> {
    let ops = plan(input);
    let mut queued = 0;
    for op in &ops {
        queued += usize::from(enqueue(db, &input.connection, op, now)?);
    }
    Ok(EnqueueOutcome {
        queued,
        canceled: supersede_unplanned_group_jobs(db, input, &ops, now)?,
    })
}

// ---- 10. runner: due jobs against the SP ------------------------------------------------------------------------
// Network calls run outside any DB transaction; the result and the identity-map update land together in one
// short transaction, so a job is OK only when its map entry reflects what was sent. The map is also held in
// memory, so a create that lands mid-run makes its user a sendable group member for the rest of that run.

impl JobResult {
    fn new(state: JobState, attempt: i64, error: &str) -> JobResult {
        JobResult {
            state,
            attempt,
            error: Some(error.to_string()),
            run_after: None,
            request: None,
            response: None,
            finished_at: None,
        }
    }

    /// Terminal without a try: the attempt count stays.
    fn skipped(attempt: i64, note: &str, now: Ts) -> JobResult {
        JobResult::new(JobState::Skipped, attempt, note).finished(now)
    }

    /// Retried at `run_after`.
    fn failed(job: &Job, error: String, run_after: Ts) -> JobResult {
        let mut failed = JobResult::new(JobState::Failed, job.attempt + 1, &error);
        failed.run_after = Some(run_after);
        failed
    }

    /// Terminal: no next run, so the job carries a finish time and stops consuming ticks.
    fn rejected(job: &Job, error: String, now: Ts) -> JobResult {
        JobResult::new(JobState::Rejected, job.attempt + 1, &error).finished(now)
    }

    fn finished(mut self, at: Ts) -> JobResult {
        self.finished_at = Some(at);
        self
    }
}

/// What an SP failure does to the job that met it, and to the rest of the run.
struct Verdict {
    result: JobResult,
    /// 401/403: the connection pauses until a connection test passes again.
    pauses_connection: bool,
    /// Every further call in this run would fail the same way.
    stops_run: bool,
}

/// The job outcome table.
///
/// | SP outcome             | job state | attempt | next run          | connection | run       |
/// |------------------------|-----------|---------|-------------------|------------|-----------|
/// | success                | OK        | +1      | none              |            | continues |
/// | 401 / 403              | QUEUED    | same    | unchanged         | paused     | stops     |
/// | 429                    | FAILED    | +1      | now + Retry-After |            | stops     |
/// | terminal scimType, 501 | REJECTED  | +1      | none              |            | continues |
/// | any other SP answer    | FAILED    | +1      | backoff ladder    |            | continues |
/// | SP not reached         | FAILED    | +1      | backoff ladder    |            | continues |
fn verdict(failure: &Failure, job: &Job, now: Ts) -> Verdict {
    let backoff = now.plus(backoff_delay(job.attempt + 1));
    let (result, pauses_connection, stops_run) = match failure {
        Failure::AuthFailed { detail } => {
            let requeued = JobResult {
                state: JobState::Queued,
                run_after: None,
                attempt: job.attempt,
                error: Some("Paused: the SP rejected the bearer token (401)".into()),
                request: None,
                response: Some(stored(detail)),
                finished_at: None,
            };
            (requeued, true, true)
        }
        Failure::RateLimited { retry_after } => {
            let error = format!("429 rate-limited, honoring Retry-After {}", java_duration(*retry_after));
            (JobResult::failed(job, error, now.plus(*retry_after)), false, true)
        }
        // A scimType that describes the request will describe it the same way in 24 hours; retrying it to
        // the retention sweep only buries the jobs that could still work.
        Failure::SpError { body, .. } if failure.is_permanent() => {
            let error = format!(
                "{} — the SP will not accept this request as built; fix the mapping or options, then Retry now",
                failure.describe()
            );
            let mut rejected = JobResult::rejected(job, error, now);
            rejected.response = Some(stored(body));
            (rejected, false, false)
        }
        Failure::SpError { status, body, .. } => {
            let mut failed = JobResult::failed(job, format!("HTTP {status}"), backoff);
            failed.response = Some(stored(body));
            (failed, false, false)
        }
        Failure::Network { detail, .. } => (JobResult::failed(job, detail.clone(), backoff), false, false),
    };
    Verdict {
        result,
        pauses_connection,
        stops_run,
    }
}

/// Whether the run goes on to the next job.
#[derive(Clone, Copy, PartialEq)]
enum Flow {
    Continue,
    Stop,
}

/// What `Run::finish` did with an SP result.
enum Finished {
    Succeeded,
    Failed(Flow),
}

impl Finished {
    fn flow(&self) -> Flow {
        match self {
            Finished::Succeeded => Flow::Continue,
            Finished::Failed(flow) => *flow,
        }
    }
}

struct Run<'a> {
    scim: &'a Scim,
    connection: &'a Connection,
    input: &'a DiffInput,
    target: Target,
    users_by_id: HashMap<i64, &'a UserSnapshot>,
    retired_paths: Vec<RetiredPath>,
    desired_by_lead: HashMap<i64, DesiredSpGroup>,
    entries_by_user: HashMap<i64, ExternalUser>,
    sp_groups_by_id: HashMap<i64, SpGroup>,
}

impl Scim {
    /// Runs the connection's due jobs: at most 200 and 45 s per call, in `RUN_ORDER`. Stops between jobs once
    /// `step_aside` says an exclusive operation waits for the org; unreached jobs stay QUEUED.
    pub fn run_due(&self, connection: &Connection, input: &DiffInput, step_aside: &dyn Fn() -> bool) -> Result<()> {
        let now = self.now();
        let released = self.write(|db| release_stale_jobs(db, connection.id, now.minus(CLAIM_TIMEOUT)))?;
        if released > 0 {
            tracing::warn!(
                "SCIM connection {} in org {}: re-queued {released} job(s) left RUNNING by an interrupted run",
                connection.id,
                self.slug()
            );
        }
        let mut due = self.read(|db| due_jobs(db, connection.id, now))?;
        if due.is_empty() {
            return Ok(());
        }
        let priority = |kind| RUN_ORDER.iter().position(|k| *k == kind);
        due.sort_by_key(|job| (priority(job.kind), job.inserted_at, job.id));
        if due.len() > MAX_JOBS_PER_TICK {
            tracing::info!(
                "SCIM connection {} in org {} has {} due jobs; running {MAX_JOBS_PER_TICK} this tick, the rest follow",
                connection.id,
                self.slug(),
                due.len()
            );
            due.truncate(MAX_JOBS_PER_TICK);
        }
        let token = self.read(|db| decrypt_token(db, &self.keys, connection))?;
        let mut run = Run::new(self, connection, input, connection.target(&token)?);
        run.execute(&due, step_aside)
    }
}

impl<'a> Run<'a> {
    fn new(scim: &'a Scim, connection: &'a Connection, input: &'a DiffInput, target: Target) -> Run<'a> {
        let sp_groups_by_id = input.sp_groups_by_id();
        Run {
            scim,
            connection,
            input,
            target,
            users_by_id: input.users_in_scope.iter().map(|u| (u.user_id, u)).collect(),
            retired_paths: parse_retired_paths(connection.retired_paths.as_deref()),
            desired_by_lead: desired_sp_groups(&input.sync_groups, &sp_groups_by_id)
                .into_iter()
                .map(|desired| (desired.lead_group_id(), desired))
                .collect(),
            entries_by_user: input
                .external_users
                .iter()
                .filter_map(|entry| Some((entry.user_id?, entry.clone())))
                .collect(),
            sp_groups_by_id,
        }
    }

    fn execute(&mut self, jobs: &[Job], step_aside: &dyn Fn() -> bool) -> Result<()> {
        let (id, slug) = (self.connection.id, self.scim.slug().to_string());
        let deadline = self.scim.now().plus(MAX_RUN_DURATION);
        for job in jobs {
            if step_aside() {
                tracing::info!(
                    "SCIM connection {id} in org {slug} steps aside for an exclusive operation; the remaining jobs stay queued for the next tick"
                );
                return Ok(());
            }
            if deadline.is_before(self.scim.now()) {
                tracing::info!(
                    "SCIM connection {id} in org {slug} hit the 45 s run budget; the remaining jobs stay queued for the next tick"
                );
                return Ok(());
            }
            let now = self.scim.now();
            if !self.scim.write(|db| claim_job(db, job.id, now))? {
                continue;
            }
            // Whatever goes wrong inside one job is that job's failure, never the run's.
            let flow = match self.run_claimed(job) {
                Ok(flow) => flow,
                Err(error) => self.fail(job, error.to_string())?,
            };
            if flow == Flow::Stop {
                return Ok(());
            }
        }
        Ok(())
    }

    fn run_claimed(&mut self, job: &Job) -> Result<Flow> {
        match job.kind {
            JobKind::UserCreate => self.run_user_create(job),
            JobKind::UserUpdate => self.run_user_update(job),
            JobKind::UserDeactivate => self.run_user_deactivate(job),
            JobKind::UserDelete => self.run_user_delete(job),
            JobKind::GroupCreate => self.run_group_create(job),
            JobKind::GroupUpdate => self.run_group_update(job),
            JobKind::GroupDelete => self.run_group_delete(job),
        }
    }

    // -- job results --

    fn record(&self, job: &Job, result: JobResult) -> Result<Flow> {
        self.scim.write(|db| finish_job(db, job.id, &result))?;
        Ok(Flow::Continue)
    }

    fn fail(&self, job: &Job, error: String) -> Result<Flow> {
        let retry_at = self.scim.now().plus(backoff_delay(job.attempt + 1));
        self.record(job, JobResult::failed(job, error, retry_at))
    }

    fn reject(&self, job: &Job, error: String) -> Result<Flow> {
        tracing::warn!(
            "SCIM connection {} in org {} rejected a {} job: {error}",
            self.connection.id,
            self.scim.slug(),
            job.kind
        );
        self.record(job, JobResult::rejected(job, error, self.scim.now()))
    }

    fn skip(&self, job: &Job, note: &str) -> Result<Flow> {
        self.record(job, JobResult::skipped(job.attempt, note, self.scim.now()))
    }

    fn finish_failure(&self, job: &Job, failure: Failure, request: &str) -> Result<Flow> {
        Ok(self.finish::<()>(job, Err(failure), request, |_, _| Ok(()))?.flow())
    }

    /// Records what the SP answered. On success `on_success` runs in the same transaction as the job result.
    fn finish<T>(
        &self,
        job: &Job,
        result: Sp<T>,
        request: &str,
        on_success: impl FnOnce(&Db, Ts) -> Result<()>,
    ) -> Result<Finished> {
        let now = self.scim.now();
        let request = Some(stored(request));
        let failure = match result {
            Ok(_) => {
                let done = JobResult {
                    state: JobState::Ok,
                    run_after: None,
                    attempt: job.attempt + 1,
                    error: None,
                    request,
                    response: None,
                    finished_at: Some(now),
                };
                self.scim.write(|db| {
                    on_success(db, now)?;
                    finish_job(db, job.id, &done)
                })?;
                return Ok(Finished::Succeeded);
            }
            Err(failure) => failure,
        };
        let mut verdict = verdict(&failure, job, now);
        verdict.result.request = request;
        let (id, slug) = (self.connection.id, self.scim.slug());
        self.scim.write(|db| {
            if verdict.pauses_connection {
                exec(db, PAUSE, params![id, now, "401 Unauthorized"])?;
            }
            finish_job(db, job.id, &verdict.result)
        })?;
        match &failure {
            Failure::AuthFailed { .. } => {
                tracing::warn!("SCIM connection {id} in org {slug} paused: the SP rejects the bearer token")
            }
            Failure::RateLimited { retry_after } => tracing::info!(
                "SCIM connection {id} in org {slug} is rate-limited; pausing the run for {}",
                java_duration(*retry_after)
            ),
            _ if verdict.result.state == JobState::Rejected => tracing::warn!(
                "SCIM connection {id} in org {slug} rejected a {} job: {}",
                job.kind,
                verdict.result.error.as_deref().unwrap_or("")
            ),
            _ => {}
        }
        let flow = if verdict.stops_run { Flow::Stop } else { Flow::Continue };
        Ok(Finished::Failed(flow))
    }

    // -- users --

    fn active_user(&self, job: &Job) -> Option<&'a UserSnapshot> {
        let user = self.users_by_id.get(&job.user_id?).copied()?;
        (user.status == UserStatus::Active).then_some(user)
    }

    fn payload_of(&self, user: &UserSnapshot) -> Result<Json> {
        user_payload(user, &self.input.mappings, self.connection.username_source)
    }

    fn run_user_create(&mut self, job: &Job) -> Result<Flow> {
        let Some(user) = self.active_user(job) else {
            return self.skip(job, "User left the provisioning scope before the job ran");
        };
        if self.entries_by_user.contains_key(&user.user_id) {
            return self.push_update(job, user);
        }
        let payload = self.payload_of(user)?;
        let user_name = text(&payload["userName"]).unwrap_or_default();
        let client = &self.scim.client;
        // Safe create: look the userName up first, so a lost POST answer or a pre-existing account is
        // adopted instead of duplicated.
        let matches = match client.find_user_by_user_name(&self.target, &user_name) {
            Ok(matches) => matches,
            Err(failure) => {
                let lookup = format!("lookup {user_name}");
                return self.finish_failure(job, failure, &lookup);
            }
        };
        if matches.len() > 1 {
            return self.fail(
                job,
                format!(
                    "Ambiguous userName in the SP: {} accounts match {user_name}",
                    matches.len()
                ),
            );
        }
        if let Some(existing) = matches.first() {
            return self.adopt(job, user, existing.id.as_deref(), &payload);
        }
        match client.create_user(&self.target, &payload) {
            Ok(created) => match created.id {
                Some(sp_id) => self.capture_identity(job, user, Ok(()), (&sp_id, &payload)),
                // The account exists now, the SP just did not say where. A retry would look it up anyway,
                // a backoff window later, with the account unaddressable until then.
                None => self.adopt_by_user_name(job, user, &user_name, &payload),
            },
            Err(failure) => self.capture_identity(job, user, Err(failure), ("", &payload)),
        }
    }

    fn adopt_by_user_name(&mut self, job: &Job, user: &UserSnapshot, user_name: &str, payload: &Json) -> Result<Flow> {
        let found = self.scim.client.find_user_by_user_name(&self.target, user_name);
        if let Ok(matches) = &found
            && let [only] = matches.as_slice()
        {
            return self.adopt(job, user, only.id.as_deref(), payload);
        }
        let error =
            format!("The SP created {user_name} but returned no id, and it could not be found by userName either");
        let mut failed = JobResult::failed(job, error, self.scim.now().plus(backoff_delay(job.attempt + 1)));
        failed.request = Some(stored(&payload.to_string()));
        self.record(job, failed)
    }

    /// Links an account the SP already holds and aligns it with an update.
    fn adopt(&mut self, job: &Job, user: &UserSnapshot, sp_id: Option<&str>, payload: &Json) -> Result<Flow> {
        let Some(sp_id) = sp_id else {
            return self.fail(job, "The SP returned a matching user without an id".into());
        };
        // Carries the cleared paths too, so a PATCH removes what the IdP no longer holds.
        let update = Update {
            id: sp_id,
            payload,
            cleared_paths: &cleared_paths(user, &self.input.mappings),
        };
        let updated = self.scim.client.update_user(&self.target, &update);
        self.capture_identity(job, user, updated, (sp_id, payload))
    }

    /// Finishes a create or adoption; on success the SP id lands in the identity map with what was sent.
    fn capture_identity(
        &mut self,
        job: &Job,
        user: &UserSnapshot,
        result: Sp<()>,
        sent: (&str, &Json),
    ) -> Result<Flow> {
        let (sp_id, payload) = sent;
        let user_name = text(&payload["userName"]).unwrap_or_default();
        let hash = payload_hash(payload);
        let connection_id = self.connection.id;
        let mut entry_id = 0;
        let finished = self.finish(job, result, &payload.to_string(), |db, now| {
            entry_id = insert_external_user(db, connection_id, user.user_id, sp_id, (&user_name, now))?;
            exec(db, EXTERNAL_USER_SENT, params![entry_id, hash, user_name, now])?;
            Ok(())
        })?;
        if let Finished::Succeeded = finished {
            let entry = ExternalUser {
                id: entry_id,
                user_id: Some(user.user_id),
                external_id: sp_id.to_string(),
                user_name_sent: user_name,
                last_sent_hash: None,
                last_synced_at: Some(self.scim.now()),
                deactivated_at: None,
            };
            self.entries_by_user.insert(user.user_id, entry);
        }
        Ok(finished.flow())
    }

    fn run_user_update(&mut self, job: &Job) -> Result<Flow> {
        let Some(user) = self.active_user(job) else {
            return self.skip(job, "User left the provisioning scope before the job ran");
        };
        if self.entries_by_user.contains_key(&user.user_id) {
            return self.push_update(job, user);
        }
        match &job.external_id {
            Some(sp_id) => self.adopt(job, user, Some(sp_id), &self.payload_of(user)?),
            None => self.fail(job, format!("No identity mapping for user {}", user.user_id)),
        }
    }

    fn push_update(&mut self, job: &Job, user: &UserSnapshot) -> Result<Flow> {
        let entry = self.entries_by_user[&user.user_id].clone();
        let payload = self.payload_of(user)?;
        let mut cleared = cleared_paths(user, &self.input.mappings);
        let retired = self.retired_paths.iter().filter(|r| r.applies_to(entry.last_synced_at));
        cleared.extend(retired.map(|r| r.path.clone()));
        let update = Update {
            id: &entry.external_id,
            payload: &payload,
            cleared_paths: &cleared,
        };
        let result = self.scim.client.update_user(&self.target, &update);
        let sent = payload.to_string();
        if let Err(Failure::SpError { status: 404, body, .. }) = &result {
            return self.relink(job, &entry, (&sent, body));
        }
        let (hash, user_name) = (payload_hash(&payload), text(&payload["userName"]).unwrap_or_default());
        let finished = self.finish(job, result, &sent, |db, now| {
            exec(db, EXTERNAL_USER_SENT, params![entry.id, hash, user_name, now])?;
            Ok(())
        })?;
        Ok(finished.flow())
    }

    /// The mapped account is gone from the SP. Retrying an id that will never come back only burns the
    /// backoff ladder, so the link is dropped and the next tick plans a fresh create: the repair
    /// reconciliation would make anyway, six hours sooner.
    fn relink(&mut self, job: &Job, entry: &ExternalUser, exchange: (&str, &str)) -> Result<Flow> {
        let note =
            "The SP no longer has this account; the link was dropped and it will be created again on the next tick";
        let mut skipped = JobResult::skipped(job.attempt, note, self.scim.now());
        skipped.request = Some(stored(exchange.0));
        skipped.response = Some(stored(exchange.1));
        self.scim.write(|db| {
            exec(db, DELETE_EXTERNAL_USER, [entry.id])?;
            finish_job(db, job.id, &skipped)
        })?;
        self.entries_by_user.retain(|_, held| held.id != entry.id);
        Ok(Flow::Continue)
    }

    /// The SP id a removal addresses: the mapped one, else the snapshot taken when the job was queued.
    fn removal_target(&self, job: &Job) -> Option<String> {
        let mapped = job.user_id.and_then(|id| self.entries_by_user.get(&id));
        mapped
            .map(|entry| entry.external_id.clone())
            .or(job.external_id.clone())
    }

    fn entry_by_external_id(&self, external_id: &str) -> Option<&'a ExternalUser> {
        self.input.external_users.iter().find(|e| e.external_id == external_id)
    }

    fn run_user_deactivate(&mut self, job: &Job) -> Result<Flow> {
        let Some(sp_id) = self.removal_target(job) else {
            return self.skip(job, "No SP account is mapped for this user — nothing to deactivate");
        };
        let result = self.scim.client.deactivate_user(&self.target, &sp_id);
        let entry = self.entry_by_external_id(&sp_id);
        let finished = self.finish(job, result, &format!("deactivate {sp_id}"), |db, now| {
            if let Some(entry) = entry {
                exec(db, EXTERNAL_USER_DEACTIVATED, params![entry.id, now])?;
            }
            Ok(())
        })?;
        Ok(finished.flow())
    }

    fn run_user_delete(&mut self, job: &Job) -> Result<Flow> {
        let Some(sp_id) = self.removal_target(job) else {
            return self.skip(job, "No SP account is mapped for this user — nothing to delete");
        };
        let result = self.scim.client.delete_user(&self.target, &sp_id);
        let entry = self.entry_by_external_id(&sp_id);
        let finished = self.finish(job, result, &format!("delete {sp_id}"), |db, _| {
            if let Some(entry) = entry {
                exec(db, DELETE_EXTERNAL_USER, [entry.id])?;
            }
            Ok(())
        })?;
        if let (Finished::Succeeded, Some(user_id)) = (&finished, entry.and_then(|e| e.user_id)) {
            self.entries_by_user.remove(&user_id);
        }
        Ok(finished.flow())
    }

    // -- groups --

    /// Our marker on SP groups this connection created: `idp-<group tag>-<lead group id>`.
    fn our_external_id_prefix(&self) -> String {
        format!("idp-{}-", self.connection.group_tag.as_deref().unwrap_or("null"))
    }

    fn member_ids(&self, group: &DesiredSpGroup) -> Vec<i64> {
        let sendable = self
            .users_by_id
            .values()
            .filter(|user| user.status == UserStatus::Active)
            .map(|user| user.user_id)
            .filter(|id| self.entries_by_user.contains_key(id))
            .collect();
        group.sendable_members(&sendable)
    }

    /// The whole member set in one replace (`[]` clears it, RFC 7644 §3.5.2.3).
    fn group_payload(&self, display_name: Option<&str>, external_id: Option<&str>, member_ids: &[i64]) -> Json {
        let members: Vec<Json> = member_ids
            .iter()
            .map(|id| json!({"value": self.entries_by_user[id].external_id}))
            .collect();
        let mut payload = json!({"schemas": [GROUP_SCHEMA], "members": members});
        if let Some(display_name) = display_name {
            payload["displayName"] = json!(display_name);
        }
        if let Some(external_id) = external_id {
            payload["externalId"] = json!(external_id);
        }
        payload
    }

    fn sp_group_by_external_id(&self, external_id: &str) -> Option<&SpGroup> {
        self.sp_groups_by_id.values().find(|g| g.external_id == external_id)
    }

    /// SP groups carrying this name (case-insensitively). An SP without (working) filtering is listed in full.
    fn find_namesakes(&self, sp_name: &str) -> Sp<Vec<RemoteGroup>> {
        let is_namesake = |g: &RemoteGroup| {
            g.display_name
                .as_ref()
                .is_some_and(|n| n.to_lowercase() == sp_name.to_lowercase())
        };
        let client = &self.scim.client;
        let filtered = match self.target.capabilities.filter_supported {
            true => Some(client.find_group_by_display_name(&self.target, sp_name)),
            false => None,
        };
        let found = match filtered {
            // An SP that ignores the filter answers with groups of other names.
            Some(Ok(groups)) if groups.iter().all(is_namesake) => groups,
            Some(Err(failure)) if !failure.is_filter_refusal() => return Err(failure),
            _ => list_all(self.scim, |page| client.list_groups(&self.target, page))
                .ok_or_else(|| Failure::network("The SP's /Groups listing failed or ran over budget"))?,
        };
        Ok(found.into_iter().filter(|g| g.id.is_some() && is_namesake(g)).collect())
    }

    fn run_group_create(&mut self, job: &Job) -> Result<Flow> {
        let Some(desired) = job.group_id.and_then(|id| self.desired_by_lead.get(&id)).cloned() else {
            return self.skip(job, "Group left the sync scope before the job ran");
        };
        if desired.sp_group_id.is_some() {
            return self.skip(job, "The group already has its SP group; an update sends the members");
        }
        let namesakes = match self.find_namesakes(&desired.sp_name) {
            Ok(namesakes) => namesakes,
            Err(failure) => {
                let lookup = format!("look up group {}", desired.sp_name);
                return self.finish_failure(job, failure, &lookup);
            }
        };
        if namesakes.len() > 1 {
            return self.reject(
                job,
                format!(
                    "The SP has more than one group named \"{}\" — pick the right one from the list",
                    desired.sp_name
                ),
            );
        }
        if let Some(namesake) = namesakes.first() {
            return self.claim_namesake(job, &desired, namesake);
        }
        let member_ids = self.member_ids(&desired);
        let our_id = format!("{}{}", self.our_external_id_prefix(), desired.lead_group_id());
        let payload = self.group_payload(Some(&desired.sp_name), Some(&our_id), &member_ids);
        match self.scim.client.create_group(&self.target, &payload) {
            Ok(RemoteGroup { id: None, .. }) => self.fail(job, "The SP returned a created group without an id".into()),
            Ok(RemoteGroup { id: Some(sp_id), .. }) => {
                let written = (sp_id.as_str(), desired.sp_name.as_str());
                self.record_sp_group(job, &desired, Ok(()), (written, &payload, &member_ids))
            }
            Err(failure) => self.finish_failure(job, failure, &payload.to_string()),
        }
    }

    /// The SP already has a group of the wanted name: ours comes back, a tracked one is joined, a foreign
    /// one is never taken over silently.
    fn claim_namesake(&mut self, job: &Job, desired: &DesiredSpGroup, namesake: &RemoteGroup) -> Result<Flow> {
        let sp_id = namesake.id.as_deref().unwrap_or_default();
        if let Some(tracked) = self.sp_group_by_external_id(sp_id).cloned() {
            if self.is_renamed_away(namesake)? {
                return self.wait_for_rename(job, desired);
            }
            return self.join_tracked_group(job, desired, &tracked);
        }
        let ours = namesake
            .external_id
            .as_ref()
            .is_some_and(|id| id.starts_with(&self.our_external_id_prefix()));
        if !ours {
            return self.reject(
                job,
                format!(
                    "The SP already has a group named \"{}\" — pick it from the list to provision into it, or type another name",
                    desired.sp_name
                ),
            );
        }
        // Our own group, whose create answer was lost: take it back as CREATED.
        let member_ids = self.member_ids(desired);
        let payload = self.group_payload(None, None, &member_ids);
        let update = Update {
            id: sp_id,
            payload: &payload,
            cleared_paths: &[],
        };
        let result = self.scim.client.update_group(&self.target, &update);
        let name = namesake.display_name.as_deref().unwrap_or(&desired.sp_name);
        self.record_sp_group(job, desired, result, ((sp_id, name), &payload, &member_ids))
    }

    fn join_tracked_group(&mut self, job: &Job, desired: &DesiredSpGroup, tracked: &SpGroup) -> Result<Flow> {
        let note = format!(
            "nothing sent: joined {} ({}), which other rows feed; the next sync sends the combined members",
            tracked.name_sent, tracked.external_id
        );
        let connection_id = self.connection.id;
        self.finish(job, Ok(()), &note, |db, _| {
            point_at_sp_group(db, connection_id, &desired.sources, tracked.id)
        })?;
        let joined = desired.with_target(tracked.id, &tracked.name_sent);
        self.desired_by_lead.insert(desired.lead_group_id(), joined);
        Ok(Flow::Continue)
    }

    /// Finishes a group create or take-back; on success the SP group is tracked and its sources point at it.
    fn record_sp_group(
        &mut self,
        job: &Job,
        desired: &DesiredSpGroup,
        result: Sp<()>,
        written: ((&str, &str), &Json, &[i64]),
    ) -> Result<Flow> {
        let ((sp_id, name), payload, member_ids) = written;
        let connection_id = self.connection.id;
        let mut tracked = None;
        let finished = self.finish(job, result, &payload.to_string(), |db, now| {
            let id = match sp_group_by_external_id(db, connection_id, sp_id)? {
                Some(existing) => existing.id,
                None => insert_sp_group(db, connection_id, sp_id, Origin::Created, (name, now))?,
            };
            exec(db, SP_GROUP_SENT, params![id, name, group_hash(member_ids)])?;
            point_at_sp_group(db, connection_id, &desired.sources, id)?;
            tracked = sp_group_by_id(db, id)?;
            Ok(())
        })?;
        if let Some(tracked) = tracked {
            let now_fed = desired.with_target(tracked.id, name);
            self.desired_by_lead.insert(desired.lead_group_id(), now_fed);
            self.sp_groups_by_id.insert(tracked.id, tracked);
        }
        Ok(finished.flow())
    }

    fn run_group_update(&mut self, job: &Job) -> Result<Flow> {
        let Some(desired) = job.group_id.and_then(|id| self.desired_by_lead.get(&id)).cloned() else {
            return self.skip(job, "Group left the sync scope before the job ran");
        };
        let Some(sp_group) = desired
            .sp_group_id
            .and_then(|id| self.sp_groups_by_id.get(&id))
            .cloned()
        else {
            return self.skip(job, "The group has no SP group any more; a create provisions it");
        };
        if desired.rename {
            let namesakes = match self.find_namesakes(&desired.sp_name) {
                Ok(namesakes) => namesakes,
                Err(failure) => {
                    let lookup = format!("look up group {}", desired.sp_name);
                    return self.finish_failure(job, failure, &lookup);
                }
            };
            let holders: Vec<RemoteGroup> = namesakes
                .into_iter()
                .filter(|g| g.id.as_deref() != Some(&sp_group.external_id))
                .collect();
            if !holders.is_empty() {
                return self.block_rename(job, &desired, &sp_group, &holders);
            }
        }
        let member_ids = self.member_ids(&desired);
        let new_name = desired.rename.then_some(desired.sp_name.as_str());
        let payload = self.group_payload(new_name, None, &member_ids);
        let update = Update {
            id: &sp_group.external_id,
            payload: &payload,
            cleared_paths: &[],
        };
        let result = self.scim.client.update_group(&self.target, &update);
        let finished = self.finish(job, result, &payload.to_string(), |db, _| {
            exec(
                db,
                SP_GROUP_SENT,
                params![sp_group.id, desired.sp_name, group_hash(&member_ids)],
            )?;
            Ok(())
        })?;
        Ok(finished.flow())
    }

    fn block_rename(
        &self,
        job: &Job,
        desired: &DesiredSpGroup,
        renaming: &SpGroup,
        holders: &[RemoteGroup],
    ) -> Result<Flow> {
        if holders.iter().any(|holder| self.closes_cycle(holder, renaming)) {
            return self.reject(
                job,
                format!(
                    "Renaming {} to \"{}\" would swap names with another group of ours — rename one of them to a temporary name first",
                    renaming.name_sent, desired.sp_name
                ),
            );
        }
        let mut all_moving = true;
        for holder in holders {
            all_moving &= self.is_renamed_away(holder)?;
        }
        if all_moving {
            return self.wait_for_rename(job, desired);
        }
        self.reject(
            job,
            format!(
                "The SP already has a group named \"{}\" — pick it from the list instead of renaming",
                desired.sp_name
            ),
        )
    }

    fn wait_for_rename(&self, job: &Job, desired: &DesiredSpGroup) -> Result<Flow> {
        self.fail(
            job,
            format!(
                "Waits for the group now named \"{}\" to be renamed first",
                desired.sp_name
            ),
        )
    }

    /// The desired group that is renaming the tracked SP group with this SP id, if any.
    fn mover_of(&self, external_id: &str) -> Option<&DesiredSpGroup> {
        let tracked = self.sp_group_by_external_id(external_id)?;
        self.desired_by_lead
            .values()
            .find(|other| other.rename && other.sp_group_id == Some(tracked.id))
    }

    /// Whether the holder of a wanted name is one of our groups that is itself about to be renamed, and its
    /// rename has not been rejected.
    fn is_renamed_away(&self, holder: &RemoteGroup) -> Result<bool> {
        let Some(mover) = self.mover_of(holder.id.as_deref().unwrap_or_default()) else {
            return Ok(false);
        };
        let subject = Subject::Group(mover.lead_group_id());
        let latest = self
            .scim
            .read(|db| latest_job(db, self.connection.id, JobKind::GroupUpdate, subject))?;
        Ok(latest.is_none_or(|job| job.state != JobState::Rejected))
    }

    // IdP renames reach the plan without a Scope save, so the scope writer never saw this swap.
    fn closes_cycle(&self, holder: &RemoteGroup, renaming: &SpGroup) -> bool {
        let mut mover = self.mover_of(holder.id.as_deref().unwrap_or_default());
        for _ in 0..self.desired_by_lead.len() {
            let Some(current) = mover else {
                return false;
            };
            if current.sp_name.to_lowercase() == renaming.name_sent.to_lowercase() {
                return true;
            }
            mover = self
                .sp_groups_by_id
                .values()
                .filter(|group| group.name_sent.to_lowercase() == current.sp_name.to_lowercase())
                .find_map(|group| self.mover_of(&group.external_id));
        }
        false
    }

    fn run_group_delete(&mut self, job: &Job) -> Result<Flow> {
        let Some(sp_id) = job.external_id.as_deref() else {
            return self.skip(job, "No SP group is mapped — nothing to delete");
        };
        let tracked = self.sp_group_by_external_id(sp_id).map(|g| g.id);
        let fed_again = self
            .desired_by_lead
            .values()
            .any(|d| d.sp_group_id.is_some() && d.sp_group_id == tracked);
        if fed_again {
            return self.skip(job, "A group in the sync scope feeds this SP group again — not deleted");
        }
        let result = self.scim.client.delete_group(&self.target, sp_id);
        let finished = self.finish(job, result, &format!("delete group {sp_id}"), |db, _| {
            if let Some(id) = tracked {
                exec(db, DELETE_SP_GROUP, [id])?;
            }
            Ok(())
        })?;
        if let (Finished::Succeeded, Some(id)) = (&finished, tracked) {
            self.sp_groups_by_id.remove(&id);
        }
        Ok(finished.flow())
    }
}

/// Full listing or nothing: every way of ending early gives `None` rather than a short list, because
/// repairing from a partial page set could wipe half the map. An SP that omits `totalResults` is paged until
/// it runs dry. Cursor paging is taken whenever the SP offers it; index paging asks for no sort order.
fn list_all<T>(scim: &Scim, fetch: impl Fn(&PageRequest) -> Sp<Page<T>>) -> Option<Vec<T>> {
    let deadline = scim.now().plus(LISTING_BUDGET);
    let mut resources = Vec::new();
    let mut request = PageRequest::by_index(1, PAGE_SIZE).ok()?;
    loop {
        let page = fetch(&request).ok()?;
        let ran_dry = page.resources.is_empty();
        resources.extend(page.resources);
        if resources.len() > MAX_RESOURCES || deadline.is_before(scim.now()) {
            tracing::warn!(
                "SCIM listing abandoned after {} resources — over the {MAX_RESOURCES} / 45 s budget",
                resources.len()
            );
            return None;
        }
        let complete = page.total.is_some_and(|total| resources.len() >= total);
        request = match page.next_cursor {
            Some(cursor) => PageRequest::by_cursor(&cursor, PAGE_SIZE).ok()?,
            None if ran_dry => return (page.total.is_none() || complete).then_some(resources),
            None if complete => return Some(resources),
            None => PageRequest::by_index(resources.len() + 1, PAGE_SIZE).ok()?,
        };
    }
}

// ---- 11. reconcile: the SP's listing repairs the identity map ---------------------------------------------------
// The safety net. It never removes anything from the SP (that only happens through `force_sync`, an explicit
// admin action) and it repairs nothing unless the full listing succeeded.

/// Why a reconciliation run did or did not touch anything.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum ReconcileOutcome {
    NotOperational,
    SpUnreadable,
    Done,
}

impl ReconcileOutcome {
    pub fn message(self) -> &'static str {
        match self {
            ReconcileOutcome::NotOperational => {
                "Reconciliation skipped — provisioning is not active for this application."
            }
            ReconcileOutcome::SpUnreadable => {
                "Reconciliation stopped — the SP's listing did not come back in full, so nothing was changed. Check the connection and try again."
            }
            ReconcileOutcome::Done => "Reconciliation finished — anything out of sync is listed below.",
        }
    }
}

/// `userName` is `caseExact: false` in RFC 7643, so matching verbatim would fail to re-link an account the
/// SP stored in another case, and the entry would be dropped as gone.
fn first_by_key<T>(items: &[T], key: impl Fn(&T) -> Option<String>) -> HashMap<String, &T> {
    let mut index = HashMap::new();
    for item in items {
        if let Some(key) = key(item) {
            index.entry(key).or_insert(item);
        }
    }
    index
}

/// Repairs the identity map from the SP's user listing; returns the SP ids the map now claims.
fn repair_users(db: &Db, input: &DiffInput, sp_users: &[RemoteUser], now: Ts) -> Result<HashSet<String>> {
    let by_id = first_by_key(sp_users, |user| user.id.clone());
    let by_user_name = first_by_key(sp_users, |user| user.user_name.as_ref().map(|n| n.to_lowercase()));
    let active_in_scope = input.active_user_ids();
    let mut claimed: HashSet<String> = input.external_users.iter().map(|e| e.external_id.clone()).collect();
    for entry in &input.external_users {
        if let Some(sp_user) = by_id.get(&entry.external_id) {
            // An account someone disabled directly in the SP. The payload hash cannot see that, so without
            // forgetting it the user would stay locked out; cleared, the next tick pushes active:true again.
            let disabled_in_sp = !sp_user.active && entry.deactivated_at.is_none();
            if disabled_in_sp && entry.user_id.is_some_and(|id| active_in_scope.contains(&id)) {
                exec(db, EXTERNAL_USER_FORGET_SENT, [entry.id])?;
            }
            continue;
        }
        claimed.remove(&entry.external_id);
        let moved_to = by_user_name
            .get(&entry.user_name_sent.to_lowercase())
            .and_then(|sp_user| sp_user.id.as_ref())
            .filter(|id| !claimed.contains(*id));
        match moved_to {
            Some(new_id) if *new_id != entry.external_id => {
                exec(db, EXTERNAL_USER_MOVED, params![entry.id, new_id])?;
                claimed.insert(new_id.clone());
            }
            _ => {
                exec(db, DELETE_EXTERNAL_USER, [entry.id])?;
            }
        }
    }
    // Adopts an existing SP account by userName; the missing hash makes the next tick align it.
    let mapped: HashSet<Option<i64>> = input.external_users.iter().map(|e| e.user_id).collect();
    for user in &input.users_in_scope {
        if user.status != UserStatus::Active || mapped.contains(&Some(user.user_id)) {
            continue;
        }
        let Some(user_name) = resolved_user_name(user, input.connection.username_source) else {
            continue;
        };
        let unclaimed = by_user_name
            .get(&user_name.to_lowercase())
            .and_then(|sp_user| sp_user.id.as_ref())
            .filter(|id| !claimed.contains(*id));
        if let Some(sp_id) = unclaimed {
            insert_external_user(db, input.connection.id, user.user_id, sp_id, (&user_name, now))?;
            claimed.insert(sp_id.clone());
        }
    }
    Ok(claimed)
}

/// Marks tracked groups the listing did not show; returns the SP ids of the ones it did. A group we created
/// that is missing twice in a row is forgotten, so the next tick creates it again.
fn mark_missing_groups(db: &Db, input: &DiffInput, sp_groups: &[RemoteGroup], now: Ts) -> Result<HashSet<String>> {
    let listed = first_by_key(sp_groups, |group| group.id.clone());
    let mut claimed = HashSet::new();
    for tracked in &input.sp_groups {
        let Some(seen) = listed.get(&tracked.external_id) else {
            if tracked.origin == Origin::Created && tracked.is_missing() {
                exec(db, DELETE_SP_GROUP, [tracked.id])?;
            } else {
                exec(db, SP_GROUP_MISSING, params![tracked.id, now])?;
            }
            continue;
        };
        claimed.insert(tracked.external_id.clone());
        if let Some(name) = &seen.display_name {
            exec(db, SP_GROUP_SEEN, params![tracked.id, name, now])?;
        }
        if tracked.is_missing() {
            exec(db, SP_GROUP_FOUND, [tracked.id])?;
        }
    }
    Ok(claimed)
}

/// What the SP holds that the map does not claim. Only ACTIVE unknown accounts count; a deactivated unknown
/// is already neutralized. Every entry is recorded, not a capped sample: Force sync acts on exactly this
/// list, so a cap would turn the count on the confirm dialog into a promise it cannot keep.
fn drift_summary(sp: (&[RemoteUser], &[RemoteGroup]), claimed: (&HashSet<String>, &HashSet<String>)) -> Option<String> {
    let users: Vec<Json> =
        sp.0.iter()
            .filter(|user| user.active)
            .filter_map(|user| Some((user.id.as_ref().filter(|id| !claimed.0.contains(*id))?, user)))
            .map(|(id, user)| json!({"externalId": id, "userName": user.user_name}))
            .collect();
    let groups: Vec<Json> =
        sp.1.iter()
            .filter_map(|group| Some((group.id.as_ref().filter(|id| !claimed.1.contains(*id))?, group)))
            .map(|(id, group)| json!({"externalId": id, "displayName": group.display_name}))
            .collect();
    drift_json(users, groups)
}

/// `None` once nothing is left. Counts are derived, never decremented.
fn drift_json(users: Vec<Json>, groups: Vec<Json>) -> Option<String> {
    if users.is_empty() && groups.is_empty() {
        return None;
    }
    let summary = json!({
        "userCount": users.len(),
        "groupCount": groups.len(),
        "users": users,
        "groups": groups,
    });
    Some(summary.to_string())
}

/// One removal for a drift entry, or `None` when it carries no SP id to act on.
fn removal_op(kind: JobKind, entry: &Json, label_field: &str) -> Option<PlannedOp> {
    let external_id = text(&entry["externalId"]).filter(|id| !id.trim().is_empty())?;
    Some(PlannedOp {
        kind,
        user_id: None,
        group_id: None,
        subject_label: text(&entry[label_field]).unwrap_or_else(|| external_id.clone()),
        external_id: Some(external_id),
        skip_note: None,
    })
}

fn parse_drift(connection: &Connection) -> Result<Option<Json>> {
    let Some(summary) = &connection.drift_summary else {
        return Ok(None);
    };
    let parsed =
        parse_json(summary).ok_or_else(|| anyhow!("Unparseable drift summary on SCIM connection {}", connection.id))?;
    Ok(Some(parsed))
}

impl Scim {
    /// Loads what the connection should look like right now and reconciles against it.
    pub fn reconcile_now(&self, connection: &Connection) -> Result<ReconcileOutcome> {
        let input = self.read(|db| load_diff_input(db, connection))?;
        self.reconcile(connection, &input)
    }

    /// Reports back, because a run against a disabled or unreachable SP looks like nothing at all.
    pub fn reconcile(&self, connection: &Connection, input: &DiffInput) -> Result<ReconcileOutcome> {
        if !connection.is_operational() {
            return Ok(ReconcileOutcome::NotOperational);
        }
        let token = self.read(|db| decrypt_token(db, &self.keys, connection))?;
        let target = connection.target(&token)?;
        let unreadable = |what: &str| {
            tracing::warn!(
                "SCIM reconciliation skipped for connection {} in org {}: the {what} listing failed",
                connection.id,
                self.slug()
            );
            Ok(ReconcileOutcome::SpUnreadable)
        };
        let Some(sp_users) = list_all(self, |page| self.client.list_users(&target, page)) else {
            return unreadable("/Users");
        };
        // Groups are only listed when this connection syncs (or ever synced) any: one probe less.
        let syncs_groups = !input.sync_groups.is_empty() || !input.sp_groups.is_empty();
        let sp_groups = match syncs_groups {
            true => list_all(self, |page| self.client.list_groups(&target, page)),
            false => Some(Vec::new()),
        };
        let Some(sp_groups) = sp_groups else {
            return unreadable("/Groups");
        };
        let now = self.now();
        self.write(|db| {
            let users = repair_users(db, input, &sp_users, now)?;
            let groups = mark_missing_groups(db, input, &sp_groups, now)?;
            let drift = drift_summary((&sp_users, &sp_groups), (&users, &groups));
            exec(db, SET_RECONCILE_RESULT, params![connection.id, now, drift, now])
        })?;
        Ok(ReconcileOutcome::Done)
    }

    /// Turns the whole recorded drift into removal jobs and clears the summary. An explicit admin action, so
    /// the Options toggles do not gate it. Returns how many removals were queued.
    pub fn force_sync(&self, connection: &Connection) -> Result<usize> {
        let Some(drift) = parse_drift(connection)? else {
            return Ok(0);
        };
        let users = elements(&drift["users"]).into_iter();
        let groups = elements(&drift["groups"]).into_iter();
        let ops: Vec<PlannedOp> = users
            .filter_map(|entry| removal_op(connection.user_removal_kind(), entry, "userName"))
            .chain(groups.filter_map(|entry| removal_op(JobKind::GroupDelete, entry, "displayName")))
            .collect();
        let now = self.now();
        self.write(|db| {
            for op in &ops {
                enqueue(db, connection, op, now)?;
            }
            let cleared = params![connection.id, connection.last_reconcile_at, None::<String>, now];
            exec(db, SET_RECONCILE_RESULT, cleared)
        })?;
        Ok(ops.len())
    }

    /// Force sync for one drift entry. Drops it from the summary too, so the list shrinks as the admin works
    /// through it. False means a stale click on a summary that has since been rewritten.
    pub fn remove_drift_entry(&self, connection: &Connection, external_id: &str) -> Result<bool> {
        let Some(drift) = parse_drift(connection)? else {
            return Ok(false);
        };
        let is_entry = |entry: &&Json| text(&entry["externalId"]).as_deref() == Some(external_id);
        let user = elements(&drift["users"]).into_iter().find(is_entry);
        let group = elements(&drift["groups"]).into_iter().find(is_entry);
        let op = match (user, group) {
            _ if external_id.trim().is_empty() => None,
            (Some(user), _) => removal_op(connection.user_removal_kind(), user, "userName"),
            (None, Some(group)) => removal_op(JobKind::GroupDelete, group, "displayName"),
            (None, None) => None,
        };
        let Some(op) = op else {
            return Ok(false);
        };
        let others = |list: &Json| elements(list).into_iter().filter(|e| !is_entry(e)).cloned().collect();
        let remaining = drift_json(others(&drift["users"]), others(&drift["groups"]));
        let now = self.now();
        self.write(|db| {
            enqueue(db, connection, &op, now)?;
            let shrunk = params![connection.id, connection.last_reconcile_at, remaining, now];
            exec(db, SET_RECONCILE_RESULT, shrunk)
        })?;
        Ok(true)
    }

    /// The Activity tab's read-only tool: what the SP currently holds for this user, by mapped id, else by
    /// the expected userName. Answers for any account, scope or no scope. Every 404 it returns carries a
    /// message for the admin in its body, never the SP's.
    pub fn lookup(&self, connection: &Connection, user_id: i64) -> Result<Sp<RemoteUser>> {
        const NO_ACCOUNT: &str = "This user has no account in the app yet.";
        if connection.base_url.is_none() || connection.token_ciphertext.is_none() {
            return Ok(Err(Failure::network(
                "The connection has no base URL or bearer token stored — run a connection test first",
            )));
        }
        let (input, token) = self.read(|db| {
            let input = diff_input_for_user(db, connection, user_id)?;
            Ok((input, decrypt_token(db, &self.keys, connection)?))
        })?;
        let target = connection.target(&token)?;
        if let Some(entry) = input.external_users.iter().find(|e| e.user_id == Some(user_id)) {
            let linked = self.client.get_user(&target, &entry.external_id);
            return Ok(linked.map_err(|failure| match failure.is_not_found() {
                true => Failure::sp_error(
                    404,
                    format!(
                        "The app no longer has the account linked to this user (id {}).",
                        entry.external_id
                    ),
                ),
                false => failure,
            }));
        }
        let user = input.users_in_scope.iter().find(|u| u.user_id == user_id);
        let Some(user_name) = user.and_then(|u| resolved_user_name(u, connection.username_source)) else {
            return Ok(Err(Failure::sp_error(404, NO_ACCOUNT)));
        };
        Ok(match self.client.find_user_by_user_name(&target, &user_name) {
            Err(failure) if failure.is_not_found() => Err(Failure::sp_error(
                404,
                "The app answered HTTP 404 to the user search — check the SCIM base URL on the Connection tab.",
            )),
            Err(failure) => Err(failure),
            Ok(matches) => matches
                .into_iter()
                .next()
                .ok_or_else(|| Failure::sp_error(404, NO_ACCOUNT)),
        })
    }
}

// ---- 12. admin service ------------------------------------------------------------------------------------------
// Owns the connection's configuration. Every admin-typed value is validated here: the base URL against the
// URL guard, mapping paths against the exact rules the payload builder enforces at send time.

/// Connection fields as typed but maybe not saved yet; blank means "leave as stored".
#[derive(Clone, Debug, Default)]
pub struct ConnectionEdits {
    pub base_url: Option<String>,
    pub token: Option<String>,
}

/// The Options tab in one piece: which operations run, and how removal is expressed.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Options {
    pub create_users: bool,
    pub update_users: bool,
    pub deactivate_users: bool,
    pub deprov_behavior: Deprov,
}

/// The Mapping tab's batched form in one piece. A mapping change re-hashes every user in scope and so queues
/// an update for each of them, which is why it is applied behind an impact preview.
#[derive(Clone, Debug)]
pub struct MappingUpdate {
    pub username_source: UsernameSource,
    pub mappings: Vec<Mapping>,
}

/// An existing SP group picked from the list.
#[derive(Clone, Debug, PartialEq)]
pub struct SpLink {
    external_id: String,
    name: String,
}

fn normalized_name(value: Option<&str>, what: &str) -> Result<Option<String>, Refusal> {
    let Some(trimmed) = value.map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok(None);
    };
    let length = trimmed.chars().count();
    if length > MAX_SP_NAME_LENGTH {
        return Err(Refusal::Rejected(format!(
            "{what} too long: {length} chars (max {MAX_SP_NAME_LENGTH})"
        )));
    }
    Ok(Some(trimmed.to_string()))
}

impl SpLink {
    pub fn new(external_id: &str, name: Option<&str>) -> Result<SpLink, Refusal> {
        let Some(external_id) = normalized_name(Some(external_id), "SP group id")? else {
            return Err(Refusal::Rejected("SP group link without an id".into()));
        };
        let label = name.map(str::trim).filter(|n| !n.is_empty()).unwrap_or(&external_id);
        Ok(SpLink {
            name: label.chars().take(MAX_SP_NAME_LENGTH).collect(),
            external_id,
        })
    }
}

/// One scope group as the form states it. Where a synced group goes in the SP: `link` = an existing SP group
/// picked from the list, `sp_name` = a group to create under that name, neither = the IdP name.
#[derive(Clone, Debug, PartialEq)]
pub struct ScopeEntry {
    group_id: i64,
    sync: bool,
    sp_name: Option<String>,
    link: Option<SpLink>,
}

impl ScopeEntry {
    /// In scope for accounts only; the group itself is not pushed.
    pub fn members_only(group_id: i64) -> ScopeEntry {
        ScopeEntry {
            group_id,
            sync: false,
            sp_name: None,
            link: None,
        }
    }

    /// Pushed as a group, under `sp_name` (blank: the IdP name) or into `link`.
    pub fn synced(group_id: i64, sp_name: Option<&str>, link: Option<SpLink>) -> Result<ScopeEntry, Refusal> {
        let sp_name = normalized_name(sp_name, "SP group name")?;
        if sp_name.is_some() && link.is_some() {
            return Err(Refusal::Rejected(format!(
                "Group {group_id} both links an SP group and names a new one"
            )));
        }
        Ok(ScopeEntry {
            group_id,
            sync: true,
            sp_name,
            link,
        })
    }

    fn link(&self) -> Option<&SpLink> {
        self.link.as_ref().filter(|_| self.sync)
    }
}

/// The Scope tab's batched form in one piece; applied atomically, previewed via the diff engine.
#[derive(Clone, Debug, Default)]
pub struct ScopeUpdate {
    pub everyone: bool,
    pub groups: Vec<ScopeEntry>,
    pub user_ids: Vec<i64>,
    /// SP groups whose name as seen in the SP the admin accepted as the name we send.
    pub accepted_sp_group_ids: Vec<i64>,
}

/// What the next sync run would send: the Scope and Mapping tabs' impact modal.
#[derive(Clone, Debug, PartialEq, Default)]
pub struct ImpactPreview {
    pub counts: BTreeMap<JobKind, usize>,
    pub skip_reasons: Vec<String>,
}

impl ImpactPreview {
    fn of(ops: &[PlannedOp]) -> ImpactPreview {
        let mut preview = ImpactPreview::default();
        let mut skipped: Vec<(&str, usize)> = Vec::new();
        for op in ops {
            let Some(note) = op.skip_note.as_deref() else {
                *preview.counts.entry(op.kind).or_default() += 1;
                continue;
            };
            match skipped.iter_mut().find(|(reason, _)| *reason == note) {
                Some((_, count)) => *count += 1,
                None => skipped.push((note, 1)),
            }
        }
        preview.skip_reasons = skipped
            .into_iter()
            .map(|(reason, count)| {
                let unit = if count == 1 { "operation" } else { "operations" };
                format!("{reason} ({count} {unit})")
            })
            .collect();
        preview
    }

    pub fn count(&self, kind: JobKind) -> usize {
        self.counts.get(&kind).copied().unwrap_or(0)
    }

    pub fn queued(&self) -> usize {
        self.counts.values().sum()
    }

    pub fn is_config_only(&self) -> bool {
        self.queued() == 0 && self.skip_reasons.is_empty()
    }
}

/// What saving the Mapping tab would do. `retiring` names the paths that stop being mapped: their values are
/// removed from the SP, and nothing else in the product would clear them.
#[derive(Clone, Debug, PartialEq)]
pub struct MappingImpact {
    pub ops: ImpactPreview,
    pub retiring: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Level {
    Danger,
    Warn,
    Info,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Notice {
    pub level: Level,
    pub text: String,
}

fn notice(level: Level, text: String) -> Notice {
    Notice { level, text }
}

#[derive(Clone, Debug, PartialEq)]
pub struct ScopeImpact {
    pub preview: ImpactPreview,
    pub notices: Vec<Notice>,
}

/// The SP's groups for the name picker; `listed` is false when the SP could not be asked.
#[derive(Clone, Debug, PartialEq, Default)]
pub struct SpGroupListing {
    pub listed: bool,
    /// (the SP's own id, name), sorted by name.
    pub groups: Vec<(String, String)>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct SpGroupDetails {
    pub group: SpGroup,
    pub sources: Vec<String>,
    pub member_count: i64,
}

/// Group membership edits to preview: every one of `user_ids` leaves each `leaving` group and joins each
/// `joining` one.
#[derive(Clone, Debug, Default)]
pub struct MembershipChange {
    pub leaving: HashSet<i64>,
    pub joining: HashSet<i64>,
    pub user_ids: HashSet<i64>,
}

/// SP accounts one connection would deactivate or delete, per its `behavior`, after a membership change.
#[derive(Clone, Debug, PartialEq)]
pub struct AccountLoss {
    pub application: String,
    pub accounts: usize,
    pub behavior: Deprov,
}

struct TestOutcome {
    status: TestStatus,
    detail: String,
}

impl TestOutcome {
    fn of(failure: &Failure) -> TestOutcome {
        let status = match failure {
            Failure::AuthFailed { .. } => TestStatus::AuthFailed,
            Failure::Network { timed_out: true, .. } => TestStatus::Timeout,
            _ => TestStatus::Error,
        };
        TestOutcome {
            status,
            detail: failure.describe(),
        }
    }

    fn prefixed(failure: &Failure, prefix: &str) -> TestOutcome {
        let outcome = TestOutcome::of(failure);
        TestOutcome {
            status: outcome.status,
            detail: format!("{prefix}{}", outcome.detail),
        }
    }

    /// A discovery 404 is the client's own diagnosis of a wrong base URL; the bare status would hide it.
    fn of_discovery(failure: &Failure) -> TestOutcome {
        match failure {
            Failure::SpError { status: 404, body, .. } => TestOutcome {
                status: TestStatus::Error,
                detail: body.clone(),
            },
            other => TestOutcome::of(other),
        }
    }
}

fn supported(yes: bool) -> &'static str {
    if yes { "supported" } else { "not supported" }
}

rules! {
    fn testable(connection: &Connection) -> Result<(), Refusal> {
        has_base_url: connection.base_url.is_some()
            => Refusal::Rejected("Set the SCIM base URL before testing the connection".into()),
        has_token: connection.token_ciphertext.is_some()
            => Refusal::Rejected("Store the bearer token before testing the connection".into()),
    }
}

/// The URL guard at save. The same check runs again before every request.
fn safe_base_url(base_url: &str, loopback: Loopback) -> Result<String> {
    let normalized = base_url.trim();
    if normalized.is_empty() {
        return refused("SCIM base URL must not be blank");
    }
    let checked = Url::parse(normalized)
        .map_err(|e| format!("{e}: {normalized}"))
        .and_then(|url| checked_addresses(&url, loopback));
    match checked {
        Ok(_) => Ok(normalized.to_string()),
        Err(reason) => refused(format!("SCIM base URL rejected: {reason}")),
    }
}

fn require_connection(db: &Db, connection_id: i64) -> Result<Connection> {
    match connection_by_id(db, connection_id)? {
        Some(connection) => Ok(connection),
        None => refused(format!("Unknown SCIM connection: id={connection_id}")),
    }
}

/// The connection of an application, created with the default mappings when absent; for callers that are
/// already inside a write transaction (the API's application create).
pub fn ensure_connection(db: &Db, application_id: i64, now: Ts) -> Result<Connection> {
    if let Some(existing) = connection_of_application(db, application_id)? {
        return Ok(existing);
    }
    let known: Option<i64> = scalar(db, "SELECT id FROM applications WHERE id = ?1", [application_id])?;
    if known.is_none() {
        return refused(format!("Unknown application: id={application_id}"));
    }
    let id = insert_connection(db, application_id, now)?;
    // The core attributes every SP understands; editable like any hand-added mapping.
    let defaults = [
        ("email", "emails[type eq \"work\"].value"),
        ("firstName", "name.givenName"),
        ("lastName", "name.familyName"),
    ];
    let defaults = defaults.map(|(idp_attribute, scim_path)| Mapping {
        idp_attribute: idp_attribute.into(),
        scim_path: scim_path.into(),
    });
    replace_mappings(db, id, &defaults, now)?;
    require_connection(db, id)
}

/// Turns what would be an SP rejection on every push into a message on the form that caused it. Silent when
/// the SP serves no `/Schemas` or does not describe the path: an unknown path is the admin's call.
fn validate_mapping(db: &Db, connection: &Connection, mapping: &Mapping) -> Result<()> {
    mappable_path(&mapping.scim_path)?;
    let target = target_attribute(&mapping.scim_path).to_lowercase();
    let schema = parse_schemas(connection.schemas_json.as_deref().unwrap_or(""));
    let read_only = schema
        .iter()
        .find(|a| a.path.to_lowercase() == target && a.mutability == "readOnly");
    if let Some(attribute) = read_only {
        return refused(format!(
            "The SP declares '{}' as {}, so it will reject every write to it",
            attribute.path, attribute.mutability
        ));
    }
    let attribute = &mapping.idp_attribute;
    if attribute.trim().is_empty() {
        return refused("User attribute must not be blank");
    }
    let built_in = is_built_in(attribute);
    let in_bank = match attribute.strip_prefix(CUSTOM_PREFIX) {
        Some(key) => scalar::<i64>(db, "SELECT id FROM attribute_definitions WHERE name = ?1", [key])?.is_some(),
        None => false,
    };
    if built_in || in_bank {
        return Ok(());
    }
    refused(format!(
        "Unknown user attribute '{attribute}' — use a built-in name or user_attributes.<key> from the attribute bank"
    ))
}

fn validate_mappings(db: &Db, connection: &Connection, update: &MappingUpdate) -> Result<()> {
    if update.mappings.len() > MAX_MAPPING_ENTRIES {
        return refused(format!(
            "Mapping update too large: {} entries (max {MAX_MAPPING_ENTRIES})",
            update.mappings.len()
        ));
    }
    let mut seen = HashSet::new();
    for mapping in &update.mappings {
        validate_mapping(db, connection, mapping)?;
        if !seen.insert(mapping.scim_path.to_lowercase()) {
            return refused(format!("SCIM path '{}' is mapped twice", mapping.scim_path));
        }
    }
    Ok(())
}

fn paths_of(mappings: &[Mapping]) -> BTreeSet<String> {
    mappings.iter().map(|m| m.scim_path.clone()).collect()
}

fn unrecorded(db: &Db, connection: &Connection, ops: Vec<PlannedOp>, now: Ts) -> Result<Vec<PlannedOp>> {
    let mut fresh = Vec::new();
    for op in ops {
        if !is_recorded(db, connection, &op, now)? {
            fresh.push(op);
        }
    }
    Ok(fresh)
}

impl Scim {
    pub fn find_connection(&self, application_id: i64) -> Result<Option<Connection>> {
        self.read(|db| connection_of_application(db, application_id))
    }

    /// The connection row appears the first time provisioning is opened for an application.
    pub fn ensure_connection(&self, application_id: i64) -> Result<Connection> {
        let now = self.now();
        self.write(|db| ensure_connection(db, application_id, now))
    }

    /// Removes provisioning from an application, cascading to everything under the connection. Accounts
    /// already provisioned in the SP are left exactly as they are.
    pub fn remove_connection(&self, application_id: i64) -> Result<()> {
        let any_enabled = self.write(|db| {
            exec(
                db,
                "DELETE FROM scim_connections WHERE application_id = ?1",
                [application_id],
            )?;
            Ok(!enabled_connections(db)?.is_empty())
        })?;
        if any_enabled {
            return Ok(());
        }
        unmark_org(&self.orgs_dir, self.slug())
    }

    /// Provisioning on keeps or creates the connection; off removes it with everything queued.
    pub fn set_provisioning(&self, application_id: i64, provisioning: Switch) -> Result<()> {
        match provisioning {
            Switch::On => self.ensure_connection(application_id).map(drop),
            Switch::Off => self.remove_connection(application_id),
        }
    }

    /// Whether jobs run. Also maintains the org's tick marker: it stays while any connection is enabled.
    pub fn set_enabled(&self, application_id: i64, enabled: Switch) -> Result<()> {
        let now = self.now();
        let on = enabled == Switch::On;
        let any_enabled = self.write(|db| {
            let id = ensure_connection(db, application_id, now)?.id;
            let sql = "UPDATE scim_connections SET enabled = ?2, updated_at = ?3 WHERE id = ?1";
            update_connection(db, id, sql, params![id, on, now])?;
            Ok(!enabled_connections(db)?.is_empty())
        })?;
        if on {
            return mark_org(&self.orgs_dir, self.slug());
        }
        if any_enabled {
            return Ok(());
        }
        unmark_org(&self.orgs_dir, self.slug())
    }

    pub fn save_base_url(&self, application_id: i64, base_url: &str) -> Result<()> {
        let normalized = safe_base_url(base_url, self.client.loopback)?;
        let now = self.now();
        self.write(|db| {
            let id = ensure_connection(db, application_id, now)?.id;
            update_connection(db, id, SET_BASE_URL, params![id, normalized, now])
        })
    }

    /// The token is write-only: a blank one means "keep what is stored", never "wipe it".
    pub fn save_token(&self, application_id: i64, token: &str) -> Result<()> {
        if token.trim().is_empty() {
            return Ok(());
        }
        let now = self.now();
        self.write(|db| {
            let id = ensure_connection(db, application_id, now)?.id;
            store_token(db, &self.keys, id, token, now)
        })
    }

    pub fn update_options(&self, connection_id: i64, options: Options) -> Result<()> {
        let now = self.now();
        let sql = "UPDATE scim_connections SET op_create = ?2, op_update = ?3, op_deactivate = ?4,
                   deprov_behavior = ?5, updated_at = ?6 WHERE id = ?1";
        let bound = params![
            connection_id,
            options.create_users,
            options.update_users,
            options.deactivate_users,
            options.deprov_behavior,
            now
        ];
        self.write(|db| update_connection(db, connection_id, sql, bound))
    }

    pub fn retry_all_failing(&self, application_id: i64) -> Result<usize> {
        let now = self.now();
        self.write(|db| {
            let id = ensure_connection(db, application_id, now)?.id;
            retry_failing_jobs(db, id, now)
        })
    }

    /// Saves edits still sitting in the form, so a test never runs against stale settings.
    fn save_edits(&self, application_id: i64, edits: &ConnectionEdits) -> Result<Connection> {
        let connection = self.ensure_connection(application_id)?;
        self.save_token(application_id, edits.token.as_deref().unwrap_or(""))?;
        let typed = edits.base_url.as_deref().map(str::trim).filter(|url| !url.is_empty());
        if let Some(base_url) = typed.filter(|url| Some(*url) != connection.base_url.as_deref()) {
            self.save_base_url(application_id, base_url)?;
        }
        let connection = self.read(|db| require_connection(db, connection.id))?;
        testable(&connection)?;
        Ok(connection)
    }

    fn record_test(
        &self,
        connection: &Connection,
        passed: Option<&Capabilities>,
        outcome: &TestOutcome,
        wire: &Mutex<String>,
    ) -> Result<TestStatus> {
        // The transcript is what went over the wire; the summary stands in when nothing did.
        let wire = wire.lock().expect("wire log lock").trim().to_string();
        let transcript = if wire.is_empty() { outcome.detail.clone() } else { wire };
        let now = self.now();
        let id = connection.id;
        self.write(|db| {
            if let Some(found) = passed {
                let discovery = params![
                    id,
                    found.users_endpoint,
                    found.groups_endpoint,
                    found.patch_supported,
                    found.filter_supported,
                    found.pagination,
                    found.schemas_json,
                    now
                ];
                exec(db, SET_DISCOVERY, discovery)?;
            }
            let verified_at = passed.map(|_| now);
            let result = params![id, verified_at, outcome.status, outcome.detail, transcript, now];
            exec(db, SET_TEST_RESULT, result)
        })?;
        Ok(outcome.status)
    }

    /// Probes the SP and records the outcome; a passing test unlocks the provisioning tabs and lifts a pause.
    pub fn test_connection(&self, application_id: i64, edits: &ConnectionEdits) -> Result<TestStatus> {
        let connection = self.save_edits(application_id, edits)?;
        let wire = Arc::new(Mutex::new(String::new()));
        let token = self.read(|db| decrypt_token(db, &self.keys, &connection))?;
        let target = connection.target(&token)?.with_wire_log(wire.clone());
        match self.client.discover(&target) {
            Ok(found) => {
                // Banner text only; the requests behind it are in the transcript.
                let filtering = match found.filter_supported {
                    true => "supported",
                    false => "NOT supported — a create cannot check for an existing account first",
                };
                let schemas = match found.schemas_json {
                    Some(_) => "/Schemas cached",
                    None => "/Schemas not served",
                };
                let detail = format!(
                    "PATCH {}, filtering {filtering}, pagination {}, {schemas}",
                    supported(found.patch_supported),
                    found.pagination
                );
                let passed = TestOutcome {
                    status: TestStatus::Ok,
                    detail,
                };
                self.record_test(&connection, Some(&found), &passed, &wire)
            }
            Err(failure) => self.record_test(&connection, None, &TestOutcome::of_discovery(&failure), &wire),
        }
    }

    /// Creates, reads back, looks up and deletes a temporary user: a connection test proves far less.
    pub fn test_with_user(&self, application_id: i64, edits: &ConnectionEdits) -> Result<TestStatus> {
        let connection = self.save_edits(application_id, edits)?;
        let wire = Arc::new(Mutex::new(String::new()));
        let token = self.read(|db| decrypt_token(db, &self.keys, &connection))?;
        let target = connection.target(&token)?.with_wire_log(wire.clone());
        let found = match self.client.discover(&target) {
            Ok(found) => found,
            Err(failure) => {
                return self.record_test(&connection, None, &TestOutcome::of_discovery(&failure), &wire);
            }
        };
        let probe = target.with_capabilities(found.clone());
        let user_name = format!("scim-test-{}@{}.invalid", &crypto::uuid4()[..8], self.slug());
        let outcome = self.probe_user_lifecycle(&probe, &user_name);
        let passed = (outcome.status == TestStatus::Ok).then_some(&found);
        self.record_test(&connection, passed, &outcome, &wire)
    }

    /// The lookup step is the point of this probe: every create depends on `filter=userName eq "…"` to
    /// avoid a duplicate account, and an SP that cannot filter looks healthy right up to the first push.
    fn probe_user_lifecycle(&self, target: &Target, user_name: &str) -> TestOutcome {
        let error = |detail: String| TestOutcome {
            status: TestStatus::Error,
            detail,
        };
        let payload = json!({
            "schemas": [USER_SCHEMA],
            "userName": user_name,
            "active": true,
            "emails": [{"type": "work", "value": user_name}],
        });
        let created = match self.client.create_user(target, &payload) {
            Ok(created) => created,
            Err(failure) => {
                return TestOutcome::prefixed(&failure, "Creating the test user failed: ");
            }
        };
        let Some(sp_id) = created.id else {
            return error(format!(
                "The SP created the test user {user_name} but returned no id — updates would be impossible"
            ));
        };
        // All three run before any verdict, so the test user is deleted whatever the read-back said.
        let read = self.client.get_user(target, &sp_id);
        let found = self.client.find_user_by_user_name(target, user_name);
        let deleted = self.client.delete_user(target, &sp_id);
        if let Err(failure) = read {
            return TestOutcome::prefixed(&failure, "Reading the test user back failed: ");
        }
        let matches = match found {
            Ok(matches) => matches,
            Err(failure) => {
                let prefix = "Looking the test user up by userName failed — the SP cannot filter, so provisioning could not tell an existing account from a missing one: ";
                return TestOutcome::prefixed(&failure, prefix);
            }
        };
        // A filter that answers nothing (or everything) breaks duplicate prevention, not just this test.
        if !matches.iter().any(|m| m.id.as_deref() == Some(&sp_id)) {
            return error(format!(
                "The SP accepted filter=userName eq \"…\" but did not return the account it had just created ({} match(es)). Every create would risk a duplicate.",
                matches.len()
            ));
        }
        if let Err(failure) = deleted {
            return TestOutcome::prefixed(&failure, "Deleting the test user failed: ");
        }
        TestOutcome {
            status: TestStatus::Ok,
            detail: "test user created, read back and deleted; the external ID and mappings round-trip".into(),
        }
    }

    /// Queues what the diff engine plans right now; a no-op unless the connection is operational. In one
    /// transaction: one save must produce the whole job set or none of it.
    fn enqueue_planned(&self, connection_id: i64) -> Result<EnqueueOutcome> {
        let now = self.now();
        self.write(|db| match connection_by_id(db, connection_id)? {
            Some(connection) if connection.is_operational() => {
                enqueue_plan(db, &load_diff_input(db, &connection)?, now)
            }
            _ => Ok(EnqueueOutcome::default()),
        })
    }

    /// Replaces the whole mapping set atomically and records which SCIM paths stopped being mapped, so the
    /// update wave this triggers can clear their old values from the SP. Returns how many jobs were queued.
    pub fn update_mapping(&self, connection_id: i64, update: &MappingUpdate) -> Result<usize> {
        let now = self.now();
        self.write(|db| {
            let connection = require_connection(db, connection_id)?;
            validate_mappings(db, &connection, update)?;
            let before = paths_of(&mappings_of(db, connection_id)?);
            let after = paths_of(&update.mappings);
            replace_mappings(db, connection_id, &update.mappings, now)?;
            let just_retired = before.difference(&after).cloned().collect();
            let pending = parse_retired_paths(connection.retired_paths.as_deref());
            let retired = retired_paths_json(&retire_paths(pending, &just_retired, &after, now));
            let sql = "UPDATE scim_connections SET retired_paths = ?2, username_source = ?3, updated_at = ?4
                       WHERE id = ?1";
            exec(db, sql, params![connection_id, retired, update.username_source, now])
        })?;
        Ok(self.enqueue_planned(connection_id)?.queued)
    }

    /// Dry-runs the real diff engine against the unsaved mappings; nothing is persisted.
    pub fn preview_mapping(&self, connection_id: i64, update: &MappingUpdate) -> Result<MappingImpact> {
        let now = self.now();
        self.read(|db| {
            let stored = require_connection(db, connection_id)?;
            validate_mappings(db, &stored, update)?;
            // The userName source is part of the payload, so the preview diffs against the proposed one;
            // otherwise changing it would look like it costs nothing.
            let proposed = Connection {
                username_source: update.username_source,
                ..stored
            };
            let proposal = (stored_scope(db, &proposed)?, update.mappings.clone());
            let input = assemble_input(db, &proposed, &load_org_data(db)?, proposal)?;
            let before = paths_of(&mappings_of(db, connection_id)?);
            Ok(MappingImpact {
                ops: ImpactPreview::of(&unrecorded(db, &proposed, plan(&input), now)?),
                retiring: before.difference(&paths_of(&update.mappings)).cloned().collect(),
            })
        })
    }

    /// Replaces the whole scope atomically, then queues the resulting jobs immediately rather than waiting
    /// for the next tick. The 3-minute cancel window still applies.
    pub fn update_scope(&self, connection_id: i64, update: &ScopeUpdate) -> Result<EnqueueOutcome> {
        let now = self.now();
        self.write(|db| write_scope(db, connection_id, update, now))?;
        self.enqueue_planned(connection_id)
    }

    /// What saving this scope would do. The scope is written for real and rolled back, so the diff sees
    /// exactly the rows the save would leave.
    pub fn preview_scope(&self, connection_id: i64, update: &ScopeUpdate) -> Result<ScopeImpact> {
        let now = self.now();
        self.write(|db| {
            let stored = require_connection(db, connection_id)?;
            let data = load_org_data(db)?;
            let saved = diff_input(db, &stored, &data)?;
            db.execute_batch("SAVEPOINT scim_scope_draft")?;
            let drafted = write_scope(db, connection_id, update, now).and_then(|new_link_ids| {
                let connection = require_connection(db, connection_id)?;
                Ok((diff_input(db, &connection, &data)?, new_link_ids))
            });
            db.execute_batch("ROLLBACK TO scim_scope_draft; RELEASE scim_scope_draft")?;
            let (draft, new_link_ids) = drafted?;
            scope_impact(db, &saved, &draft, &new_link_ids, now)
        })
    }

    /// The SP's groups whose name contains `query`, for the name picker. Reads one page.
    pub fn list_sp_groups(&self, connection_id: i64, query: &str) -> Result<SpGroupListing> {
        let length = query.encode_utf16().count();
        if length > MAX_GROUP_QUERY_LENGTH {
            return refused(format!(
                "SP group search too long: {length} chars (max {MAX_GROUP_QUERY_LENGTH})"
            ));
        }
        let Some(connection) = self
            .read(|db| connection_by_id(db, connection_id))?
            .filter(Connection::is_verified)
        else {
            return Ok(SpGroupListing::default());
        };
        let token = self.read(|db| decrypt_token(db, &self.keys, &connection))?;
        let target = connection.target(&token)?;
        let wanted = query.trim().to_lowercase();
        let first_page_matching = || -> Sp<Vec<RemoteGroup>> {
            let page = self.client.search_groups(&target, "", PAGE_SIZE)?;
            let matches = |g: &RemoteGroup| {
                g.display_name
                    .as_ref()
                    .is_some_and(|n| n.to_lowercase().contains(&wanted))
            };
            Ok(page.into_iter().filter(matches).collect())
        };
        let found: Sp<Vec<RemoteGroup>> = match (wanted.is_empty(), target.capabilities.filter_supported) {
            (true, _) => self.client.search_groups(&target, "", PAGE_SIZE),
            (false, false) => first_page_matching(),
            (false, true) => match self.client.search_groups(&target, query, PAGE_SIZE) {
                Err(failure) if failure.is_filter_refusal() => first_page_matching(),
                answered => answered,
            },
        };
        let Ok(found) = found else {
            return Ok(SpGroupListing::default());
        };
        let named: Vec<(String, Option<String>)> = found
            .into_iter()
            .filter_map(|g| Some((g.id?, g.display_name)))
            .collect();
        self.record_seen(connection_id, &named)?;
        let mut groups: Vec<(String, String)> = named
            .into_iter()
            .map(|(id, name)| (id.clone(), name.unwrap_or(id)))
            .collect();
        groups.sort_by_key(|(_, name)| name.to_lowercase());
        Ok(SpGroupListing { listed: true, groups })
    }

    /// Remembers the names the SP just showed for groups we track, at most hourly per unchanged name.
    fn record_seen(&self, connection_id: i64, shown: &[(String, Option<String>)]) -> Result<()> {
        let names: HashMap<&str, &str> = shown
            .iter()
            .filter_map(|(id, name)| Some((id.as_str(), name.as_deref()?)))
            .collect();
        let now = self.now();
        let stale: Vec<(i64, &str)> = self
            .read(|db| sp_groups_of(db, connection_id))?
            .into_iter()
            .filter_map(|tracked| {
                let shown = *names.get(tracked.external_id.as_str())?;
                let fresh = tracked.sp_name_seen.as_deref() == Some(shown)
                    && tracked.seen_at.is_some_and(|at| !at.plus(SEEN_REFRESH).is_before(now));
                (!fresh).then_some((tracked.id, shown))
            })
            .collect();
        if stale.is_empty() {
            return Ok(());
        }
        self.write(|db| {
            for (id, name) in &stale {
                exec(db, SP_GROUP_SEEN, params![id, name, now])?;
            }
            Ok(())
        })
    }

    pub fn sp_group_details(&self, connection_id: i64, sp_group_id: i64) -> Result<Option<SpGroupDetails>> {
        self.read(|db| {
            let Some(group) = sp_group_by_id(db, sp_group_id)?.filter(|g| g.connection_id == connection_id) else {
                return Ok(None);
            };
            let sources = "SELECT g.name FROM scim_scope_groups sg JOIN groups g ON g.id = sg.group_id
                           WHERE sg.connection_id = ?1 AND sg.sp_group_id = ?2 AND sg.sync_group = 1
                           ORDER BY g.name";
            // Only active users are sent as members.
            let members = "SELECT count(DISTINCT gm.user_id) FROM group_memberships gm
                           JOIN scim_scope_groups sg ON sg.group_id = gm.group_id
                           JOIN users u ON u.id = gm.user_id
                           WHERE sg.connection_id = ?1 AND sg.sp_group_id = ?2 AND sg.sync_group = 1
                             AND u.deleted_at IS NULL AND u.hashed_password IS NOT NULL AND u.suspended_at IS NULL";
            let key = [connection_id, sp_group_id];
            Ok(Some(SpGroupDetails {
                group,
                sources: all::<(String,)>(db, sources, key)?
                    .into_iter()
                    .map(|(name,)| name)
                    .collect(),
                member_count: value(db, members, key)?,
            }))
        })
    }

    /// What a membership change costs at the SPs: taking people out of a scope group drops them out
    /// of provisioning, and the next sync deactivates or deletes their SP accounts. Dry-runs the real diff
    /// engine with the change applied in memory; nothing is written. Connections that lose no account are
    /// left out.
    pub fn removal_impact(&self, change: &MembershipChange) -> Result<Vec<AccountLoss>> {
        self.read(|db| {
            // Leaving a group only matters where the group puts people in scope; with "everyone" in scope
            // it changes group pushes at most, never which accounts exist.
            let mut scoped = Vec::new();
            for connection in enabled_connections(db)?.into_iter().filter(|c| !c.scope_everyone) {
                let groups = scope_groups_of(db, connection.id)?;
                if groups.iter().any(|g| change.leaving.contains(&g.group_id)) {
                    scoped.push(connection);
                }
            }
            if scoped.is_empty() {
                return Ok(Vec::new());
            }
            // Only the people in the change can change state, so the plan runs over them alone. Everyone
            // else's SP accounts then plan as deprovisioned in both runs and cancel out.
            let mut data = load_org_data(db)?;
            data.users.retain(|user| change.user_ids.contains(&user.id));
            let due_before = scoped
                .iter()
                .map(|connection| deprovisioned(db, connection, &data))
                .collect::<Result<Vec<_>>>()?;
            for (group_id, members) in data.memberships_by_group.iter_mut() {
                if change.leaving.contains(group_id) {
                    members.retain(|id| !change.user_ids.contains(id));
                }
            }
            for group_id in &change.joining {
                let members = data.memberships_by_group.entry(*group_id).or_default();
                let joining: Vec<i64> = change
                    .user_ids
                    .iter()
                    .copied()
                    .filter(|id| !members.contains(id))
                    .collect();
                members.extend(joining);
            }
            let mut losses = Vec::new();
            for (connection, due) in scoped.iter().zip(due_before) {
                // Deprovisioning already due without the change is not its cost, so only new targets count.
                let accounts = deprovisioned(db, connection, &data)?.difference(&due).count();
                if accounts == 0 {
                    continue;
                }
                let name: Option<String> = scalar(
                    db,
                    "SELECT name FROM applications WHERE id = ?1",
                    [connection.application_id],
                )?;
                losses.push(AccountLoss {
                    application: name.unwrap_or_else(|| format!("application {}", connection.application_id)),
                    accounts,
                    behavior: connection.deprov_behavior,
                });
            }
            Ok(losses)
        })
    }
}

/// SP ids of the accounts the next sync would deactivate or delete; ones the Options hold back are left out.
fn deprovisioned(db: &Db, connection: &Connection, data: &OrgData) -> Result<HashSet<String>> {
    let removals = plan(&diff_input(db, connection, data)?)
        .into_iter()
        .filter(|op| matches!(op.kind, JobKind::UserDeactivate | JobKind::UserDelete) && !op.is_skipped());
    Ok(removals.filter_map(|op| op.external_id).collect())
}

// -- scope writer: where each synced row goes in the SP --

/// A scope row ready to store.
struct ScopeRow {
    group_id: i64,
    sync: bool,
    sp_name: Option<String>,
    sp_group_id: Option<i64>,
}

/// What the scope save decides against: the scope as stored and the SP groups tracked (new links included).
struct ScopeWriter {
    group_names: HashMap<i64, String>,
    previous: HashMap<i64, ScopeGroup>,
    sp_groups: HashMap<i64, SpGroup>,
}

/// Stores the scope; returns the ids of SP groups newly linked by it.
fn write_scope(db: &Db, connection_id: i64, update: &ScopeUpdate, now: Ts) -> Result<Vec<i64>> {
    if update.groups.len() > MAX_SCOPE_ENTRIES || update.user_ids.len() > MAX_SCOPE_ENTRIES {
        return refused(format!(
            "Scope update too large: {} groups and {} users (max {MAX_SCOPE_ENTRIES} each)",
            update.groups.len(),
            update.user_ids.len()
        ));
    }
    let stored = store_scope(db, connection_id, update, now);
    let foreign_key = stored
        .as_ref()
        .err()
        .and_then(|e| e.downcast_ref::<rusqlite::Error>())
        .filter(|e| {
            e.sqlite_error()
                .is_some_and(|code| code.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_FOREIGNKEY)
        });
    if let Some(violation) = foreign_key {
        return refused(format!(
            "Scope update rejected — it refers to an unknown group or user: {violation}"
        ));
    }
    stored
}

fn store_scope(db: &Db, connection_id: i64, update: &ScopeUpdate, now: Ts) -> Result<Vec<i64>> {
    for id in &update.accepted_sp_group_ids {
        let Some(group) = sp_group_by_id(db, *id)?.filter(|g| g.connection_id == connection_id) else {
            return refused(format!("Unknown SP group: id={id}"));
        };
        if group.sp_name_seen.is_none() {
            return refused(format!(
                "The SP has not shown a name for group {} yet",
                group.external_id
            ));
        }
        exec(db, SP_GROUP_ACCEPT_SEEN_NAME, [id])?;
    }
    let mut new_link_ids = Vec::new();
    for link in update.groups.iter().filter_map(ScopeEntry::link) {
        if sp_group_by_external_id(db, connection_id, &link.external_id)?.is_none() {
            let named = (link.name.as_str(), now);
            new_link_ids.push(insert_sp_group(
                db,
                connection_id,
                &link.external_id,
                Origin::Linked,
                named,
            )?);
        }
    }
    let writer = ScopeWriter {
        group_names: group_names(db)?,
        previous: scope_groups_of(db, connection_id)?
            .into_iter()
            .map(|g| (g.group_id, g))
            .collect(),
        sp_groups: sp_groups_of(db, connection_id)?
            .into_iter()
            .map(|g| (g.id, g))
            .collect(),
    };
    let targets = writer.targets_by_name(update)?;
    let rows: Vec<ScopeRow> = update
        .groups
        .iter()
        .map(|entry| writer.resolve(entry, &targets, update))
        .collect();
    exec(
        db,
        "DELETE FROM scim_scope_groups WHERE connection_id = ?1",
        [connection_id],
    )?;
    exec(
        db,
        "DELETE FROM scim_scope_users WHERE connection_id = ?1",
        [connection_id],
    )?;
    let group_sql =
        "INSERT INTO scim_scope_groups (connection_id, group_id, sync_group, sp_name, sp_group_id, inserted_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)";
    for row in &rows {
        exec(
            db,
            group_sql,
            params![connection_id, row.group_id, row.sync, row.sp_name, row.sp_group_id, now],
        )?;
    }
    let user_sql = "INSERT INTO scim_scope_users (connection_id, user_id, inserted_at) VALUES (?1, ?2, ?3)";
    for user_id in &update.user_ids {
        exec(db, user_sql, params![connection_id, user_id, now])?;
    }
    let sql = "UPDATE scim_connections SET scope_everyone = ?2, updated_at = ?3 WHERE id = ?1";
    update_connection(db, connection_id, sql, params![connection_id, update.everyone, now])?;
    Ok(new_link_ids)
}

impl ScopeWriter {
    fn idp_name(&self, group_id: i64) -> String {
        self.group_names
            .get(&group_id)
            .cloned()
            .unwrap_or_else(|| format!("#{group_id}"))
    }

    fn desired_name(&self, entry: &ScopeEntry) -> String {
        entry.sp_name.clone().unwrap_or_else(|| self.idp_name(entry.group_id))
    }

    /// The SP group the row fed before this save.
    fn current_target(&self, group_id: i64) -> Option<&SpGroup> {
        self.sp_groups.get(&self.previous.get(&group_id)?.sp_group_id?)
    }

    fn name_key(&self, sp_group_id: i64) -> String {
        self.sp_groups[&sp_group_id].name_sent.to_lowercase()
    }

    /// Renames that actually change a name: SP group ids whose new name differs from the one they carry.
    fn movers(&self, renames: &HashMap<String, i64>) -> HashSet<i64> {
        renames
            .iter()
            .filter(|(name, id)| self.name_key(**id) != **name)
            .map(|(_, id)| *id)
            .collect()
    }

    /// Names held by exactly one tracked, present SP group that is not about to leave the name.
    fn sole_holders(&self, leaving: &HashSet<i64>) -> HashMap<String, i64> {
        let mut by_name: HashMap<String, Vec<i64>> = HashMap::new();
        for group in self
            .sp_groups
            .values()
            .filter(|g| !g.is_missing() && !leaving.contains(&g.id))
        {
            by_name
                .entry(group.name_sent.to_lowercase())
                .or_default()
                .push(group.id);
        }
        by_name
            .into_iter()
            .filter(|(_, ids)| ids.len() == 1)
            .map(|(name, ids)| (name, ids[0]))
            .collect()
    }

    /// Lower-cased SP name → the SP group a typed row of that name goes into: a group being renamed to it,
    /// else the one tracked group that holds it.
    ///
    /// Fails when two of our groups would swap names in one save.
    fn targets_by_name(&self, update: &ScopeUpdate) -> Result<HashMap<String, i64>> {
        // Names asked of groups we created, by the rows that feed them and type a name.
        let mut asked: HashMap<i64, HashSet<String>> = HashMap::new();
        for entry in update.groups.iter().filter(|e| e.sync && e.link.is_none()) {
            if let Some(target) = self
                .current_target(entry.group_id)
                .filter(|t| t.origin == Origin::Created)
            {
                asked
                    .entry(target.id)
                    .or_default()
                    .insert(self.desired_name(entry).to_lowercase());
            }
        }
        let linked: HashSet<&str> = update
            .groups
            .iter()
            .filter_map(ScopeEntry::link)
            .map(|l| l.external_id.as_str())
            .collect();
        // A group is renamed when all its rows agree on one name and no row links it.
        let mut candidates: HashMap<String, Vec<i64>> = HashMap::new();
        for (sp_group_id, names) in &asked {
            let unlinked = !linked.contains(self.sp_groups[sp_group_id].external_id.as_str());
            if let (Some(name), 1, true) = (names.iter().next(), names.len(), unlinked) {
                candidates.entry(name.clone()).or_default().push(*sp_group_id);
            }
        }
        let mut renames: HashMap<String, i64> = HashMap::new();
        for (name, ids) in candidates {
            // Several groups asked for one name: only the one that already carries it keeps it.
            let holders: Vec<i64> = ids.iter().copied().filter(|id| self.name_key(*id) == name).collect();
            let winners = if ids.len() == 1 { ids } else { holders };
            if let [winner] = winners.as_slice() {
                renames.insert(name, *winner);
            }
        }
        // A rename onto a name another group still holds is dropped, until none is left blocked.
        let mut holders = self.sole_holders(&self.movers(&renames));
        loop {
            let blocked: Vec<String> = renames
                .iter()
                .filter(|(name, id)| holders.get(*name).is_some_and(|holder| holder != *id))
                .map(|(name, _)| name.clone())
                .collect();
            if blocked.is_empty() {
                break;
            }
            for name in blocked {
                renames.remove(&name);
            }
            holders = self.sole_holders(&self.movers(&renames));
        }
        self.refuse_cycles(&renames)?;
        holders.extend(renames);
        Ok(holders)
    }

    fn refuse_cycles(&self, renames: &HashMap<String, i64>) -> Result<()> {
        let movers = self.movers(renames);
        let mut mover_by_current_name: HashMap<String, i64> = HashMap::new();
        let mut sorted: Vec<i64> = movers.iter().copied().collect();
        sorted.sort_unstable();
        for id in &sorted {
            mover_by_current_name.entry(self.name_key(*id)).or_insert(*id);
        }
        let new_name_of: HashMap<i64, &String> = renames.iter().map(|(name, id)| (*id, name)).collect();
        let next_of = |id: &i64| {
            new_name_of
                .get(id)
                .and_then(|name| mover_by_current_name.get(*name))
                .copied()
        };
        for start in &sorted {
            let mut next = next_of(start);
            for _ in 0..movers.len() {
                match next {
                    Some(id) if id != *start => next = next_of(&id),
                    _ => break,
                }
            }
            if let (Some(_), Some(holder)) = (next.filter(|id| id == start), next_of(start)) {
                return refused(format!(
                    "SP groups {} and {} cannot swap names in one save — rename one of them to a temporary name first",
                    self.sp_groups[start].name_sent, self.sp_groups[&holder].name_sent
                ));
            }
        }
        Ok(())
    }

    /// The name stored on a row for a group it does not name itself: none for a linked group or when the
    /// IdP name already matches.
    fn own_name(&self, sp_group_id: i64, group_id: i64) -> Option<String> {
        let target = &self.sp_groups[&sp_group_id];
        let implied = target.origin == Origin::Linked || target.name_sent == self.idp_name(group_id);
        (!implied).then(|| target.name_sent.clone())
    }

    fn resolve(&self, entry: &ScopeEntry, targets: &HashMap<String, i64>, update: &ScopeUpdate) -> ScopeRow {
        let mut row = ScopeRow {
            group_id: entry.group_id,
            sync: entry.sync,
            sp_name: None,
            sp_group_id: None,
        };
        if !entry.sync {
            return row;
        }
        if let Some(link) = &entry.link {
            let linked = self.sp_groups.values().find(|g| g.external_id == link.external_id);
            row.sp_group_id = linked.map(|g| g.id);
            row.sp_name = linked.and_then(|g| self.own_name(g.id, entry.group_id));
        } else {
            let idp_name = self.idp_name(entry.group_id);
            let desired = self.desired_name(entry);
            let previous = self.previous.get(&entry.group_id);
            let unchanged =
                previous.is_some_and(|p| p.sync_group && p.sp_name.as_ref().unwrap_or(&idp_name) == &desired);
            // A row that types another name leaves the group it fed, unless that group is renamed with it.
            let kept = self
                .current_target(entry.group_id)
                .filter(|t| t.origin == Origin::Created && unchanged);
            row.sp_group_id = targets.get(&desired.to_lowercase()).copied().or(kept.map(|t| t.id));
            row.sp_name = (desired != idp_name).then_some(desired);
        }
        // An accepted SP-side rename becomes the row's name too, unless the admin retyped it in this save.
        let untouched = self
            .previous
            .get(&row.group_id)
            .is_some_and(|p| p.sp_name == row.sp_name);
        if let Some(accepted) = row
            .sp_group_id
            .filter(|id| untouched && update.accepted_sp_group_ids.contains(id))
        {
            row.sp_name = self.own_name(accepted, row.group_id);
        }
        row
    }
}

// -- scope impact: the notices of the preview modal --

struct PlanChange {
    desired: Vec<DesiredSpGroup>,
    before: Vec<DesiredSpGroup>,
    sp_groups: HashMap<i64, SpGroup>,
    tracked_before: HashSet<i64>,
    active_user_ids: HashSet<i64>,
}

impl PlanChange {
    fn active_members(&self, group: &DesiredSpGroup) -> usize {
        group
            .member_user_ids
            .iter()
            .filter(|id| self.active_user_ids.contains(id))
            .count()
    }

    fn combined(&self, group: &DesiredSpGroup) -> String {
        match group.sources.len() {
            0 | 1 => String::new(),
            _ => format!(" ({} combined members)", self.active_members(group)),
        }
    }

    /// Sources that fed this group's SP group before the change.
    fn earlier_sources(&self, group: &DesiredSpGroup) -> HashSet<i64> {
        let fed_same = |saved: &&DesiredSpGroup| group.sp_group_id.is_some() && saved.sp_group_id == group.sp_group_id;
        self.before
            .iter()
            .filter(fed_same)
            .flat_map(|saved| saved.sources.clone())
            .collect()
    }

    fn name_of(&self, sp_group_id: Option<i64>) -> &str {
        sp_group_id
            .and_then(|id| self.sp_groups.get(&id))
            .map_or("", |g| g.name_sent.as_str())
    }
}

fn scope_impact(db: &Db, saved: &DiffInput, draft: &DiffInput, new_link_ids: &[i64], now: Ts) -> Result<ScopeImpact> {
    let sp_groups = draft.sp_groups_by_id();
    let change = PlanChange {
        desired: desired_sp_groups(&draft.sync_groups, &sp_groups),
        before: desired_sp_groups(&saved.sync_groups, &saved.sp_groups_by_id()),
        sp_groups,
        tracked_before: saved.sp_groups.iter().map(|g| g.id).collect(),
        active_user_ids: draft.active_user_ids(),
    };
    let ops = plan(draft);
    let mut notices = leave_notices(&change, &ops);
    for id in new_link_ids {
        let members = change
            .desired
            .iter()
            .find(|d| d.sp_group_id == Some(*id))
            .map_or(0, |d| change.active_members(d));
        notices.push(notice(
            Level::Danger,
            format!(
                "{} (SP): everyone currently in it who is not one of these {members} members is removed; the group becomes managed by the IdP",
                change.name_of(Some(*id))
            ),
        ));
    }
    for desired in &change.desired {
        let Some(target) = desired
            .sp_group_id
            .and_then(|id| change.sp_groups.get(&id))
            .filter(|g| g.is_missing())
        else {
            continue;
        };
        let fate = match target.origin {
            Origin::Created => {
                " was missing from the SP's last listing; if the next one misses it too, it is created again"
            }
            Origin::Linked => " no longer exists in the SP; pick another group or remove the row",
        };
        notices.push(notice(
            Level::Warn,
            format!("{}: not sent — {}{fate}", desired.idp_names.join(", "), desired.sp_name),
        ));
    }
    let shape = |g: &DesiredSpGroup| (g.sp_group_id, g.sp_name.clone(), g.sources.clone(), g.rename);
    let saved_shapes: HashSet<_> = change.before.iter().map(shape).collect();
    let changed = change.desired.iter().filter(|g| !saved_shapes.contains(&shape(g)));
    notices.extend(changed.filter_map(|group| plan_notice(group, &change)));
    for job in unplanned_group_jobs(db, draft, &ops)? {
        let operation = job.kind.as_str().to_lowercase().replace('_', " ");
        notices.push(notice(
            Level::Info,
            format!(
                "{}: the waiting {operation} is canceled — this change no longer needs it",
                job.subject_label
            ),
        ));
    }
    Ok(ScopeImpact {
        preview: ImpactPreview::of(&unrecorded(db, &draft.connection, ops, now)?),
        notices,
    })
}

/// One notice per source that stops feeding an SP group it fed before.
fn leave_notices(change: &PlanChange, ops: &[PlannedOp]) -> Vec<Notice> {
    let deleted: HashSet<&str> = ops
        .iter()
        .filter(|op| op.kind == JobKind::GroupDelete)
        .filter_map(|op| op.external_id.as_deref())
        .collect();
    let mut notices = Vec::new();
    for earlier in change.before.iter().filter(|g| g.sp_group_id.is_some()) {
        let staying: HashSet<i64> = change
            .desired
            .iter()
            .filter(|group| group.sp_group_id == earlier.sp_group_id)
            .flat_map(|group| group.sources.clone())
            .collect();
        let Some(target) = earlier.sp_group_id.and_then(|id| change.sp_groups.get(&id)) else {
            continue;
        };
        for (source, idp_name) in earlier.sources.iter().zip(&earlier.idp_names) {
            if staying.contains(source) {
                continue;
            }
            let (level, fate) = match target.origin {
                Origin::Linked => (Level::Warn, "it is left as is in the SP"),
                Origin::Created if deleted.contains(target.external_id.as_str()) => {
                    (Level::Danger, "that group will be deleted in the SP")
                }
                Origin::Created => (Level::Warn, "it keeps its other sources"),
            };
            notices.push(notice(
                level,
                format!(
                    "{idp_name}: no longer provisioned into {} (SP) — {fate}",
                    target.name_sent
                ),
            ));
        }
    }
    notices
}

/// What happens to one SP group whose shape (target, name, sources) this save changes.
fn plan_notice(group: &DesiredSpGroup, change: &PlanChange) -> Option<Notice> {
    let sources = group.idp_names.join(", ");
    let earlier = change.earlier_sources(group);
    let covered = group.sources.iter().all(|source| earlier.contains(source));
    // Pooling sources that did not feed this group before deserves a warning.
    let level = if group.sources.len() >= 2 && !covered {
        Level::Warn
    } else {
        Level::Info
    };
    let members = change.active_members(group);
    let Some(sp_group_id) = group.sp_group_id else {
        let holder = change
            .desired
            .iter()
            .find(|other| other.sp_group_id.is_some() && other.sp_name.to_lowercase() == group.sp_name.to_lowercase());
        return Some(match holder {
            Some(holder) => notice(
                Level::Warn,
                format!(
                    "{sources} → {} — joins the SP group that {} already feed; the members are combined",
                    holder.sp_name,
                    holder.idp_names.join(", ")
                ),
            ),
            None => notice(
                level,
                format!(
                    "{sources} → {} — created in the SP{}. If the SP already has a group with this name, nothing is sent: pick that group from the list instead",
                    group.sp_name,
                    change.combined(group)
                ),
            ),
        });
    };
    if group.rename {
        let text = format!(
            "{} → {} — renamed in the SP{}",
            change.name_of(Some(sp_group_id)),
            group.sp_name,
            change.combined(group)
        );
        return Some(notice(level, text));
    }
    if group.sources.len() > 1 {
        let text = format!(
            "{sources} → {} — one SP group with {members} combined members",
            group.sp_name
        );
        return Some(notice(level, text));
    }
    if covered || !change.tracked_before.contains(&sp_group_id) {
        return None;
    }
    let how = match earlier.is_empty() {
        true => "goes into that SP group, which the IdP already tracks",
        false => "takes that SP group over from the rows that fed it",
    };
    Some(notice(
        Level::Warn,
        format!(
            "{sources} → {} — {how}; its members are replaced by {members}",
            group.sp_name
        ),
    ))
}

// ---- 13. background entry points (scheduled from jobs.rs) -------------------------------------------------------

impl Scim {
    /// The minute tick for this org: for every enabled connection, diff the desired state, queue what
    /// changed and run the due jobs. A connection's failure is logged and skipped, so one bad application
    /// never stalls the rest. `step_aside` says an exclusive operation (an import) waits for the org.
    pub fn tick(&self, step_aside: &dyn Fn() -> bool) -> Result<()> {
        let connections = self.read(enabled_connections)?;
        if connections.is_empty() {
            return Ok(());
        }
        // Org-wide identity data is shared: connections differ in scope and mappings only.
        let data = self.read(load_org_data)?;
        for connection in connections.iter().filter(|c| c.is_operational()) {
            if let Err(error) = self.tick_connection(connection, &data, step_aside) {
                tracing::warn!(
                    "SCIM tick failed for org {} connection {}: {error:#}",
                    self.slug(),
                    connection.id
                );
            }
        }
        Ok(())
    }

    fn tick_connection(&self, connection: &Connection, data: &OrgData, step_aside: &dyn Fn() -> bool) -> Result<()> {
        let now = self.now();
        // Loaded in the enqueue's transaction: a plan older than an admin's save would supersede the jobs
        // that save just queued.
        let input = self.write(|db| {
            exec(db, DELETE_LINKED_ORPHANS, [connection.id])?;
            let input = diff_input(db, connection, data)?;
            enqueue_plan(db, &input, now)?;
            Ok(input)
        })?;
        self.run_due(connection, &input, step_aside)
    }

    /// The six-hourly reconciliation of every enabled connection of this org.
    pub fn reconcile_all(&self) -> Result<()> {
        let connections = self.read(enabled_connections)?;
        if connections.is_empty() {
            return Ok(());
        }
        let data = self.read(load_org_data)?;
        for connection in &connections {
            let reconciled = self
                .read(|db| diff_input(db, connection, &data))
                .and_then(|input| self.reconcile(connection, &input));
            if let Err(error) = reconciled {
                tracing::warn!(
                    "SCIM reconciliation failed for org {} connection {}: {error:#}",
                    self.slug(),
                    connection.id
                );
            }
        }
        Ok(())
    }

    /// The daily retention sweep: finished jobs older than 30 days go; returns how many.
    pub fn sweep_retention(&self) -> Result<usize> {
        let cutoff = self.now().minus(RETENTION);
        let deleted = self.write(|db| delete_jobs_older_than(db, cutoff))?;
        if deleted > 0 {
            tracing::info!("SCIM retention removed {deleted} finished jobs in org {}", self.slug());
        }
        Ok(deleted)
    }
}

// ---- backup: this area's sections of an organization bundle (Java backup/ScimTables) and the org marker ----------

/// One SCIM connection per application with its mappings and scope; sync state stays behind, and `group_tag`
/// is minted afresh, so groups created before the backup no longer count as ours. In insert order.
pub const BACKUP_TABLES: [crate::backup::Table; 4] = [
    crate::backup::Table::new(
        "scimConnections",
        "ScimConnection",
        "application enabled:bool baseUrl token:sealed_text usersEndpoint groupsEndpoint patchSupported:bool
         filterSupported:bool paginationMode schemasJson usernameSource opCreate:bool opUpdate:bool
         opDeactivate:bool deprovBehavior scopeEveryone:bool retiredPaths insertedAt updatedAt",
        "SELECT a.slug, s.enabled, s.base_url, s.token_dek_id, s.token_ciphertext, s.users_endpoint,
                s.groups_endpoint, s.patch_supported, s.filter_supported, s.pagination_mode, s.schemas_json,
                s.username_source, s.op_create, s.op_update, s.op_deactivate, s.deprov_behavior, s.scope_everyone,
                s.retired_paths, s.inserted_at, s.updated_at
         FROM scim_connections s JOIN applications a ON a.id = s.application_id ORDER BY s.id",
        "INSERT INTO scim_connections (application_id, enabled, base_url, token_dek_id, token_ciphertext,
                users_endpoint, groups_endpoint, patch_supported, filter_supported, pagination_mode, schemas_json,
                username_source, op_create, op_update, op_deactivate, deprov_behavior, scope_everyone, retired_paths,
                group_tag, inserted_at, updated_at)
         VALUES ((SELECT id FROM applications WHERE slug = :application), :enabled, :baseUrl, :tokenDekId,
                :tokenCiphertext, :usersEndpoint, :groupsEndpoint, :patchSupported, :filterSupported, :paginationMode,
                :schemasJson, :usernameSource, :opCreate, :opUpdate, :opDeactivate, :deprovBehavior, :scopeEveryone,
                :retiredPaths, lower(hex(randomblob(8))), :insertedAt, :updatedAt)",
    )
    .sealed(KeyName::ScimTokenEncryptionKey, ":tokenDekId", ":tokenCiphertext"),
    crate::backup::Table::new(
        "scimMappings",
        "ScimMapping",
        "application idpAttribute scimPath position:int insertedAt",
        "SELECT a.slug, r.idp_attribute, r.scim_path, r.position, r.inserted_at FROM scim_mappings r JOIN
         scim_connections s ON s.id = r.connection_id JOIN applications a ON a.id = s.application_id ORDER BY
         r.id",
        "INSERT INTO scim_mappings (connection_id, idp_attribute, scim_path, position, inserted_at) VALUES
         ((SELECT s.id FROM scim_connections s JOIN applications a ON a.id = s.application_id WHERE a.slug =
         :application), :idpAttribute, :scimPath, :position, :insertedAt)",
    ),
    crate::backup::Table::new(
        "scimScopeGroups",
        "ScimScopeGroup",
        "application group syncGroup:bool insertedAt",
        "SELECT a.slug, g.name, r.sync_group, r.inserted_at FROM scim_scope_groups r JOIN scim_connections s
         ON s.id = r.connection_id JOIN applications a ON a.id = s.application_id JOIN groups g ON g.id =
         r.group_id ORDER BY r.id",
        "INSERT INTO scim_scope_groups (connection_id, group_id, sync_group, inserted_at) VALUES ((SELECT
         s.id FROM scim_connections s JOIN applications a ON a.id = s.application_id WHERE a.slug =
         :application), (SELECT id FROM groups WHERE name = :group), :syncGroup, :insertedAt)",
    ),
    crate::backup::Table::new(
        "scimScopeUsers",
        "ScimScopeUser",
        "application user insertedAt",
        "SELECT a.slug, u.external_id, r.inserted_at FROM scim_scope_users r JOIN scim_connections s ON s.id
         = r.connection_id JOIN applications a ON a.id = s.application_id JOIN users u ON u.id = r.user_id
         ORDER BY r.id",
        "INSERT INTO scim_scope_users (connection_id, user_id, inserted_at) VALUES ((SELECT s.id FROM
         scim_connections s JOIN applications a ON a.id = s.application_id WHERE a.slug = :application),
         (SELECT id FROM users WHERE external_id = :user), :insertedAt)",
    ),
];

/// After an import replaced the org: the marker follows whether the new database has an enabled connection.
pub fn follow_import(tenancy: &Tenancy, slug: &str, enabled: Enabled) -> Result<()> {
    match enabled {
        Enabled::Yes => mark_org(tenancy.orgs_dir(), slug),
        Enabled::No => unmark_org(tenancy.orgs_dir(), slug),
    }
}

/// Whether an imported org has an enabled SCIM connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Enabled {
    Yes,
    No,
}

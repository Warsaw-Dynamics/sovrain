use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use rusqlite::{Connection, Transaction, params};
use serde::{Deserialize, Serialize};

use crate::tenancy::{Ts, all, exec};

pub const RETENTION: Duration = Duration::from_secs(3 * 365 * 24 * 60 * 60);
pub const DOCUMENTS: [&str; 2] = ["terms", "dpa"];
const CACHED_FOR: Duration = Duration::from_secs(60);
const FAILURE_CACHED_FOR: Duration = Duration::from_secs(15);
pub const FRESH_AT_MOST_EVERY: Duration = Duration::from_secs(2);
const CURRENT_PATH: &str = "/legal/current.json";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Agreement {
    pub document: String,
    pub page_id: String,
    pub version: u32,
    pub sha256: String,
    pub draft: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Via {
    Registration,
    Owner,
}

impl Via {
    pub fn as_str(self) -> &'static str {
        match self {
            Via::Registration => "registration",
            Via::Owner => "owner",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recorded {
    pub document: String,
    pub page_id: String,
    pub version: u32,
    pub sha256: String,
    pub draft: bool,
    pub accepted_at: Ts,
    pub accepted_by: Option<String>,
    pub via: String,
}

#[derive(Deserialize)]
struct Published {
    page: String,
    version: u32,
    sha256: String,
    draft: bool,
}

struct Memo {
    at: Instant,
    outcome: Result<Vec<Agreement>, String>,
}

pub struct Current {
    url: String,
    http: reqwest::Client,
    cached: Mutex<Option<Memo>>,
    last_rechecked: Mutex<Option<Instant>>,
}

impl Current {
    pub fn new(origin: &str) -> Result<Current> {
        let http = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(3))
            .timeout(Duration::from_secs(5))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .context("building the HTTP client for the current legal versions")?;
        Ok(Current {
            url: format!("{}{CURRENT_PATH}", origin.trim_end_matches('/')),
            http,
            cached: Mutex::new(None),
            last_rechecked: Mutex::new(None),
        })
    }

    pub async fn fetch(&self) -> Result<Vec<Agreement>> {
        if let Some(remembered) = self.remembered() {
            return remembered;
        }
        self.fetch_fresh().await
    }

    pub async fn fetch_fresh(&self) -> Result<Vec<Agreement>> {
        let outcome = self.download().await.map_err(|error| format!("{error:#}"));
        *self.cached.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Memo {
            at: Instant::now(),
            outcome: outcome.clone(),
        });
        outcome.map_err(anyhow::Error::msg)
    }

    pub async fn fetch_matching(&self, posted: impl Fn(&Agreement) -> bool) -> Result<Option<Vec<Agreement>>> {
        let cached = self.fetch().await?;
        if cached.iter().all(&posted) {
            return Ok(Some(cached));
        }
        if self.is_recheck_too_soon() {
            return Ok(None);
        }
        let fresh = self.fetch_fresh().await?;
        Ok(fresh.iter().all(&posted).then_some(fresh))
    }

    fn is_recheck_too_soon(&self) -> bool {
        let mut last = self.last_rechecked.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if last.is_some_and(|at| at.elapsed() < FRESH_AT_MOST_EVERY) {
            return true;
        }
        *last = Some(Instant::now());
        false
    }

    fn remembered(&self) -> Option<Result<Vec<Agreement>>> {
        let cached = self.cached.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let memo = cached.as_ref()?;
        let kept_for = if memo.outcome.is_ok() {
            CACHED_FOR
        } else {
            FAILURE_CACHED_FOR
        };
        (memo.at.elapsed() < kept_for).then(|| memo.outcome.clone().map_err(anyhow::Error::msg))
    }

    pub async fn asks_owner(&self, rows: &[Recorded]) -> bool {
        if awaits_acceptance(rows, &[]) {
            return true;
        }
        if awaits_final_versions(rows) {
            return match self.fetch().await {
                Ok(published) => awaits_acceptance(rows, &published),
                Err(error) => {
                    tracing::debug!(
                        "Asking owners only for missing agreements, the current terms are unknown: {error:#}"
                    );
                    false
                }
            };
        }
        false
    }

    async fn download(&self) -> Result<Vec<Agreement>> {
        let failed = |error: reqwest::Error| anyhow::anyhow!("fetching {} failed: {error}", self.url);
        let published: HashMap<String, Published> = self
            .http
            .get(&self.url)
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(failed)?
            .json()
            .await
            .map_err(failed)?;
        DOCUMENTS
            .iter()
            .map(|document| agreement(&self.url, document, published.get(*document)))
            .collect()
    }
}

fn agreement(url: &str, document: &str, published: Option<&Published>) -> Result<Agreement> {
    let Some(published) = published else {
        bail!("{url} has no current version of {document}");
    };
    let is_page = !published.page.is_empty() && published.page.bytes().all(|b| b.is_ascii_digit());
    let is_digest = published.sha256.len() == 64 && published.sha256.bytes().all(|b| b.is_ascii_hexdigit());
    if is_page && is_digest && published.version > 0 {
        return Ok(Agreement {
            document: document.to_string(),
            page_id: published.page.clone(),
            version: published.version,
            sha256: published.sha256.to_ascii_lowercase(),
            draft: published.draft,
        });
    }
    bail!(
        "{url} names an unusable {document} version: page '{}', version {}, sha256 '{}'",
        published.page,
        published.version,
        published.sha256
    )
}

const INSERT: &str = "INSERT INTO organization_agreement
    (slug, document, page_id, version, sha256, draft, accepted_at, accepted_by, via)
    VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)";
const LIVE: &str = "SELECT document, page_id, version, sha256, draft, accepted_at, accepted_by, via
    FROM organization_agreement WHERE slug = ?1 AND organization_deleted_at IS NULL ORDER BY seq";

pub fn record(
    tx: &Transaction<'_>,
    slug: &str,
    agreements: &[Agreement],
    accepted_by: &str,
    via: Via,
    now: Ts,
) -> Result<()> {
    for agreement in agreements {
        exec(
            tx,
            INSERT,
            params![
                slug,
                agreement.document,
                agreement.page_id,
                agreement.version,
                agreement.sha256,
                agreement.draft,
                now,
                accepted_by,
                via.as_str()
            ],
        )?;
    }
    Ok(())
}

pub fn remove_live(tx: &Transaction<'_>, slug: &str) -> Result<usize> {
    exec(
        tx,
        "DELETE FROM organization_agreement WHERE slug = ?1 AND organization_deleted_at IS NULL",
        [slug],
    )
}

pub fn live(db: &Connection, slug: &str) -> Result<Vec<Recorded>> {
    type Row = (String, String, u32, String, bool, Ts, Option<String>, String);
    let rows: Vec<Row> = all(db, LIVE, [slug])?;
    Ok(rows
        .into_iter()
        .map(
            |(document, page_id, version, sha256, draft, accepted_at, accepted_by, via)| Recorded {
                document,
                page_id,
                version,
                sha256,
                draft,
                accepted_at,
                accepted_by,
                via,
            },
        )
        .collect())
}

pub fn awaits_final_versions(rows: &[Recorded]) -> bool {
    DOCUMENTS
        .iter()
        .any(|document| rows.iter().all(|row| row.document != *document || row.draft))
}

pub fn awaits_acceptance(rows: &[Recorded], published: &[Agreement]) -> bool {
    DOCUMENTS.iter().any(|document| {
        let recorded: Vec<&Recorded> = rows.iter().filter(|row| row.document == *document).collect();
        let is_final = published
            .iter()
            .any(|agreement| agreement.document == *document && !agreement.draft);
        recorded.is_empty() || (is_final && recorded.iter().all(|row| row.draft))
    })
}

pub fn latest<'a>(rows: &'a [Recorded], document: &str) -> Option<&'a Recorded> {
    rows.iter().rev().find(|row| row.document == document)
}

pub fn version_url(origin: &str, document: &str, version: u32) -> String {
    let path = match document {
        "terms" => "/terms/",
        "dpa" => "/dpa/",
        _ => "/",
    };
    format!("{}{path}v/{version}/", origin.trim_end_matches('/'))
}

pub fn day(at: Ts) -> String {
    jiff::fmt::strtime::format("%-d %B %Y", at.timestamp()).unwrap_or_else(|_| at.to_string()[..10].to_owned())
}

pub fn forget_login(tx: &Transaction<'_>, slug: &str, login: &str) -> Result<usize> {
    exec(
        tx,
        "UPDATE organization_agreement SET accepted_by = NULL
         WHERE slug = ?1 AND accepted_by = ?2 AND organization_deleted_at IS NULL",
        [slug, login],
    )
}

pub fn forget_logins_except(tx: &Transaction<'_>, slug: &str, logins: &[String]) -> Result<usize> {
    let recorded: Vec<(String,)> = all(
        tx,
        "SELECT DISTINCT accepted_by FROM organization_agreement
         WHERE slug = ?1 AND accepted_by IS NOT NULL AND organization_deleted_at IS NULL",
        [slug],
    )?;
    recorded
        .into_iter()
        .filter(|(login,)| !logins.contains(login))
        .map(|(login,)| forget_login(tx, slug, &login))
        .sum()
}

pub fn close(tx: &Transaction<'_>, slug: &str, now: Ts) -> Result<usize> {
    exec(
        tx,
        "UPDATE organization_agreement SET accepted_by = NULL, organization_deleted_at = ?2
         WHERE slug = ?1 AND organization_deleted_at IS NULL",
        params![slug, now],
    )
}

pub fn delete_expired(tx: &Transaction<'_>, now: Ts) -> Result<usize> {
    exec(
        tx,
        "DELETE FROM organization_agreement WHERE organization_deleted_at < ?1",
        [now.minus(RETENTION)],
    )
}

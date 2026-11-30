//! All background loops: one table, `LOOPS`, of (name, schedule, job); `spawn_all` starts a `tokio::spawn`
//! loop per row. A job that visits organizations goes through [`for_each_org`]: one org at a time, under the
//! org's shared swap guard, so an import never swaps the file under it.
//!
//! Java: the `@Scheduled` methods across the module. Ported so far: the SCIM tick, reconciliation and
//! retention (ScimSyncTicker), the sweep of spent recovery challenges, the SP metadata refresh, the delegation
//! expiry sweep, the auth event retention and the vault blob sweep. The org cache sweep still runs from
//! `web::serve`.

use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use tokio::task::JoinHandle;

use crate::scim::{self, Scim, SpClient};
use crate::tenancy::OrgCtx;
use crate::web::AppState;

/// When a loop runs: after a fixed delay (also before the first run), or on the UTC wall clock at `minute`
/// past every `hours`-th hour counted from hour `from`.
#[derive(Clone, Copy)]
enum When {
    Every(Duration),
    At { minute: u64, hours: u64, from: u64 },
}

type Job = fn(Background) -> Pin<Box<dyn Future<Output = ()> + Send>>;

/// The registration list: add a row to add a loop. Cron expressions are Java's.
#[rustfmt::skip]
const LOOPS: &[(&str, When, Job)] = &[
    ("SCIM tick",              When::Every(Duration::from_secs(60)),      |b| Box::pin(scim_tick(b))),
    // 0 15 */6 * * *
    ("SCIM reconciliation",    When::At { minute: 15, hours: 6, from: 0 },  |b| Box::pin(scim_reconcile(b))),
    // 0 30 3 * * *
    ("SCIM retention sweep",   When::At { minute: 30, hours: 24, from: 3 }, |b| Box::pin(scim_retention(b))),
    // 0 7 * * * *
    ("spent challenges sweep", When::At { minute: 7, hours: 1, from: 0 },   |b| Box::pin(sweep_challenges(b))),
    // 0 0 4 * * *
    ("SP metadata refresh",    When::At { minute: 0, hours: 24, from: 4 },  |b| Box::pin(refresh_sp_metadata(b))),
    // initialDelay 120 s, fixedDelay 60 s: the sweep skips its first tick.
    ("delegation expiry sweep", When::Every(Duration::from_secs(60)),     |b| Box::pin(delegation_sweep(b))),
    // 0 41 * * * *
    // 0 45 3 * * *
    ("privacy retention",      When::At { minute: 45, hours: 24, from: 3 }, |b| Box::pin(async move { crate::privacy::retention::sweep(&b.app).await })),
    ("vault blob sweep",       When::At { minute: 41, hours: 1, from: 0 },  |b| Box::pin(async move { crate::vault::sweep_blobs(&b.app.tenancy).await })),
    ("license check",          When::At { minute: 23, hours: 24, from: 2 }, |b| Box::pin(license_check(b))),
    ("license clock",          When::Every(Duration::from_secs(3600)),      |b| Box::pin(license_clock(b))),
    ("billing measure",        When::At { minute: 47, hours: 1, from: 0 },  |b| Box::pin(billing_measure(b))),
    ("stats snapshot",         When::At { minute: 5, hours: 1, from: 0 },   |b| Box::pin(stats_snapshot(b))),
];

/// What every job gets: the app, the SP client shared by all SCIM work, and its own name for the log.
#[derive(Clone)]
pub struct Background {
    pub app: AppState,
    pub sp: SpClient,
    name: &'static str,
}

impl Background {
    pub(crate) fn new(app: &AppState, name: &'static str) -> Background {
        Background {
            app: app.clone(),
            sp: app.sp_client.clone(),
            name,
        }
    }
}

impl When {
    fn wait_from(self, epoch_second: u64) -> Duration {
        let When::At { minute, hours, from } = self else {
            let When::Every(period) = self else { unreachable!() };
            return period;
        };
        let period = hours * 3600;
        let offset = (from * 3600 + minute * 60) % period;
        Duration::from_secs(period - (epoch_second + period - offset) % period)
    }
}

/// Starts every loop of `LOOPS`; abort the handles to stop them.
pub fn spawn_all(app: &AppState) -> Result<Vec<JoinHandle<()>>> {
    let sp = app.sp_client.clone();
    let spawn = |(name, when, job): (&'static str, When, Job)| {
        let background = Background {
            app: app.clone(),
            sp: sp.clone(),
            name,
        };
        tokio::spawn(async move {
            loop {
                let now = background.app.now().epoch_second().max(0) as u64;
                tokio::time::sleep(when.wait_from(now)).await;
                job(background.clone()).await;
            }
        })
    };
    let mut handles: Vec<JoinHandle<()>> = LOOPS.iter().copied().map(spawn).collect();
    let at_start = Background { app: app.clone(), sp, name: "billing measure at start" };
    handles.push(tokio::spawn(billing_measure(at_start)));
    Ok(handles)
}

/// Visits the given orgs one after another, each under its shared swap guard and on a blocking thread
/// (`work` may block). A failing org is logged and skipped; it never stops the others.
pub async fn for_each_org<W>(job: &Background, slugs: Vec<String>, work: W)
where
    W: Fn(OrgCtx) -> Result<()> + Clone + Send + 'static,
{
    for slug in slugs {
        let visited = match job.app.tenancy.enter(&slug).await {
            Ok(Some(org)) => {
                let work = work.clone();
                scim::blocking(move || work(org)).await
            }
            Ok(None) => Ok(()),
            Err(error) => Err(error),
        };
        if let Err(error) = visited {
            tracing::warn!("{} failed for org {slug}: {error:#}", job.name);
        }
    }
}

/// Java MetadataRefreshJob: re-fetches auto-refresh SP metadata and purges expired dropped certificates in
/// every org. Each org is visited under its shared swap guard only, which never blocks requests; one failing
/// org never stops the sweep.
async fn refresh_sp_metadata(job: Background) {
    for slug in job.app.tenancy.list_slugs().unwrap_or_default() {
        let Ok(Some(org)) = job.app.tenancy.enter(&slug).await else {
            continue;
        };
        let refreshed = match crate::web::saml::idp_of(&job.app, &org).await {
            Ok(idp) => crate::saml::refresh_all_metadata(&idp).await,
            Err(_) => Err(anyhow::anyhow!("the organization's address is unknown")),
        };
        if let Err(error) = refreshed {
            tracing::warn!("{} failed for org {slug}: {error:#}", job.name);
        }
    }
}

async fn for_each_scim_org(job: Background, work: fn(&Scim, &OrgCtx) -> Result<()>) {
    let slugs = scim::flagged_slugs(&job.app.tenancy).unwrap_or_else(|error| {
        tracing::warn!("{}: {error:#}", job.name);
        Vec::new()
    });
    let (app, sp) = (job.app.clone(), job.sp.clone());
    for_each_org(&job, slugs, move |org| {
        let clock = app.clone();
        let scim = Scim::new(&app.tenancy, &org, &sp, Arc::new(move || clock.now()));
        work(&scim, &org)
    })
    .await;
}

/// The minute tick; yields to an import that waits for the org.
pub async fn scim_tick(job: Background) {
    for_each_scim_org(job, |scim, org| scim.tick(&|| org.is_swap_waiting())).await;
}

async fn scim_reconcile(job: Background) {
    for_each_scim_org(job, |scim, _| scim.reconcile_all()).await;
}

async fn scim_retention(job: Background) {
    for_each_scim_org(job, |scim, _| scim.sweep_retention().map(drop)).await;
}

async fn sweep_challenges(job: Background) {
    if let Err(error) = crate::web::journeys::sweep_spent_challenges(&job.app).await {
        tracing::warn!("{} failed: {error:#}", job.name);
    }
}

async fn license_check(job: Background) {
    tokio::time::sleep(crate::license::check_delay(&job.app.cfg.base_url)).await;
    if let Err(error) = crate::license::check_online(&job.app).await {
        tracing::warn!("{} failed, the license stays as it was: {error:#}", job.name);
    }
}

async fn stats_snapshot(job: Background) {
    if let Err(error) = crate::stats::snapshot::take_missing(&job.app, job.app.now()).await {
        tracing::warn!("{} failed, the missing days wait for the next hour: {error:#}", job.name);
    }
}

async fn license_clock(job: Background) {
    if let Err(error) = crate::license::touch(&job.app).await {
        tracing::warn!("{} failed: {error:#}", job.name);
    }
}

async fn billing_measure(job: Background) {
    if let Err(error) = crate::billing::measure::measure_all(&job.app).await {
        tracing::warn!("{} failed: {error:#}", job.name);
    }
}

/// Ends the delegations whose time ran out and retries their cleanup, in the orgs marked for it.
async fn delegation_sweep(job: Background) {
    crate::delegation::sweep_tick(&job.app).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn should_wait_until_the_next_slot_of_a_wall_clock_schedule() {
        // given: the reconciliation and retention schedules, at 05:00:00, 06:15:00 and 03:29:00 UTC
        let (reconcile, retention) = (LOOPS[1].1, LOOPS[2].1);
        let at = |hour: u64, minute: u64| hour * 3600 + minute * 60;
        // when
        let waits = [
            reconcile.wait_from(at(5, 0)),
            reconcile.wait_from(at(6, 15)),
            retention.wait_from(at(5, 0)),
            retention.wait_from(at(3, 29)),
            LOOPS[0].1.wait_from(at(5, 0)),
        ];
        // then: 06:15, the slot after the one just reached, tomorrow 03:30, in one minute, the fixed delay
        let minutes = waits.map(|wait| wait.as_secs() / 60);
        assert_eq!(minutes, [75, 360, 22 * 60 + 30, 1, 1]);
    }

    #[test]
    fn should_check_the_license_daily_at_02_23_and_keep_its_clock_hourly() {
        // given
        let when = |name: &str| LOOPS.iter().find(|(loop_name, _, _)| *loop_name == name).map(|(_, when, _)| *when);
        let (check, clock) = (when("license check").unwrap(), when("license clock").unwrap());
        let at = |hour: u64, minute: u64| hour * 3600 + minute * 60;
        // when
        let waits = [check.wait_from(at(2, 0)), check.wait_from(at(2, 23)), clock.wait_from(at(9, 41))];
        // then
        assert_eq!(waits.map(|wait| wait.as_secs() / 60), [23, 24 * 60, 60]);
    }

    #[test]
    fn should_run_privacy_retention_daily_at_03_45() {
        // given
        let names: Vec<&str> = LOOPS.iter().map(|(name, _, _)| *name).collect();
        // when
        let retention = LOOPS.iter().find(|(name, _, _)| *name == "privacy retention").map(|(_, when, _)| *when);
        // then
        assert!(matches!(retention, Some(When::At { minute: 45, hours: 24, from: 3 })));
        assert!(!names.contains(&"auth event retention"));
    }

    #[test]
    fn should_measure_the_billing_seats_every_hour() {
        // given
        let (_, measure, _) = LOOPS.iter().find(|(name, _, _)| *name == "billing measure").unwrap();
        let at = |hour: u64, minute: u64| hour * 3600 + minute * 60;
        // when
        let waits = [measure.wait_from(at(9, 0)), measure.wait_from(at(9, 47)), measure.wait_from(at(23, 50))];
        // then
        assert_eq!(waits.map(|wait| wait.as_secs() / 60), [47, 60, 57]);
    }
}

use std::collections::{HashMap, HashSet};
use std::time::Duration;

use anyhow::Result;
use jiff::civil::Date;
use rusqlite::OptionalExtension;
use serde::{Deserialize, Serialize};

use super::{DayVersions, WarsawDay, snapshot};
use crate::license::State;
use crate::tenancy::Ts;
use crate::web::App;

const ACTIVE_WINDOW: Duration = Duration::from_secs(30 * 86_400);
const FREE_USERS: u64 = 10;
const SIGN_INS: &str = "('PASSWORD_SIGN_IN', 'MFA_SUCCESS', 'BACKUP_CODE_USED')";

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct NodeDay {
    pub organizations: Organizations,
    pub plans: Plans,
    pub transitions: Transitions,
    pub users: Users,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Organizations {
    pub total: Option<u64>,
    #[serde(rename = "new")]
    pub fresh: Option<u64>,
    pub active_30d: Option<u64>,
    pub deleted: Option<u64>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Plans {
    pub trial: Option<u64>,
    pub free: Option<u64>,
    pub paid: Option<u64>,
    pub grace: Option<u64>,
    pub locked: Option<u64>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Transitions {
    pub upgrades: Option<u64>,
    pub downgrades: Option<u64>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Users {
    pub active: Option<u64>,
    pub paid_seats: Option<u64>,
}

impl NodeDay {
    pub fn sum<'a>(days: impl IntoIterator<Item = &'a NodeDay>) -> NodeDay {
        days.into_iter().fold(NodeDay::zero(), |total, day| total.plus(day))
    }

    fn zero() -> NodeDay {
        let zero = Some(0);
        NodeDay {
            organizations: Organizations { total: zero, fresh: zero, active_30d: zero, deleted: zero },
            plans: Plans { trial: zero, free: zero, paid: zero, grace: zero, locked: zero },
            transitions: Transitions { upgrades: zero, downgrades: zero },
            users: Users { active: zero, paid_seats: zero },
        }
    }

    fn plus(self, other: &NodeDay) -> NodeDay {
        let (a, b) = (self, other);
        NodeDay {
            organizations: Organizations {
                total: add(a.organizations.total, b.organizations.total),
                fresh: add(a.organizations.fresh, b.organizations.fresh),
                active_30d: add(a.organizations.active_30d, b.organizations.active_30d),
                deleted: add(a.organizations.deleted, b.organizations.deleted),
            },
            plans: Plans {
                trial: add(a.plans.trial, b.plans.trial),
                free: add(a.plans.free, b.plans.free),
                paid: add(a.plans.paid, b.plans.paid),
                grace: add(a.plans.grace, b.plans.grace),
                locked: add(a.plans.locked, b.plans.locked),
            },
            transitions: Transitions {
                upgrades: add(a.transitions.upgrades, b.transitions.upgrades),
                downgrades: add(a.transitions.downgrades, b.transitions.downgrades),
            },
            users: Users { active: add(a.users.active, b.users.active), paid_seats: add(a.users.paid_seats, b.users.paid_seats) },
        }
    }
}

fn add(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    Some(a? + b?)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Plan {
    Trial,
    Free,
    Paid,
    Grace,
    Locked,
}

impl Plan {
    pub fn as_str(self) -> &'static str {
        match self {
            Plan::Trial => "trial",
            Plan::Free => "free",
            Plan::Paid => "paid",
            Plan::Grace => "grace",
            Plan::Locked => "locked",
        }
    }
}

pub fn plan_of(state: &State, users: u64) -> Plan {
    match state {
        State::Trial { .. } => Plan::Trial,
        State::Active { .. } if users <= FREE_USERS => Plan::Free,
        State::Active { .. } => Plan::Paid,
        State::Grace { .. } => Plan::Grace,
        State::Locked { .. } => Plan::Locked,
    }
}

#[derive(Clone)]
struct OrgFacts {
    slug: String,
    inserted_at: Option<Ts>,
    users: u64,
    signed_in: bool,
    plan: Option<Plan>,
}

pub struct Measured {
    pub versions: DayVersions,
    pub plans: Vec<(String, String)>,
}

pub async fn node_day(app: &App, day: Date, taken_at: Ts) -> Result<NodeDay> {
    Ok(measure(app, day, taken_at).await?.versions.all)
}

pub async fn measure(app: &App, day: Date, taken_at: Ts) -> Result<Measured> {
    let window = WarsawDay::of(day)?;
    let mut orgs = Vec::new();
    for slug in app.tenancy.list_slugs()? {
        if let Some(facts) = facts(app, &slug, window).await? {
            orgs.push(facts);
        }
    }
    let late = window.is_late(taken_at);
    let previous = match (&app.license, late) {
        (Some(_), false) => previous_plans(app, day).await?,
        _ => None,
    };
    let excluded = &app.cfg.stats_excluded_orgs;
    let external: Vec<OrgFacts> = orgs.iter().filter(|org| !excluded.contains(&org.slug)).cloned().collect();
    let previous_external = previous.clone().map(|mut before| {
        before.retain(|slug, _| !excluded.contains(slug));
        before
    });
    let versions = DayVersions {
        all: version(&orgs, previous.as_ref(), window, late),
        without_internal: Some(version(&external, previous_external.as_ref(), window, late)),
    };
    Ok(Measured { versions, plans: plans_of(&orgs) })
}

fn version(orgs: &[OrgFacts], previous: Option<&HashMap<String, String>>, window: WarsawDay, late: bool) -> NodeDay {
    let fresh = count(orgs, |org| org.inserted_at.is_some_and(|at| window.holds(at)));
    if late {
        let organizations = Organizations { fresh: Some(fresh), ..Organizations::default() };
        return NodeDay { organizations, ..NodeDay::default() };
    }
    on_time(orgs, &plans_of(orgs), previous, fresh)
}

fn plans_of(orgs: &[OrgFacts]) -> Vec<(String, String)> {
    orgs.iter().filter_map(|org| org.plan.map(|plan| (org.slug.clone(), plan.as_str().to_string()))).collect()
}

fn on_time(orgs: &[OrgFacts], plans: &[(String, String)], previous: Option<&HashMap<String, String>>, fresh: u64) -> NodeDay {
    let today: HashMap<&str, &str> = plans.iter().map(|(slug, plan)| (slug.as_str(), plan.as_str())).collect();
    let slugs: HashSet<&str> = orgs.iter().map(|org| org.slug.as_str()).collect();
    let deleted = previous.map(|before| before.keys().filter(|slug| !slugs.contains(slug.as_str())).count() as u64);
    let transitions = previous.map(|before| changes(before, &today)).unwrap_or_default();
    let paid = |org: &OrgFacts| org.plan == Some(Plan::Paid);
    NodeDay {
        organizations: Organizations {
            total: Some(orgs.len() as u64),
            fresh: Some(fresh),
            active_30d: Some(count(orgs, |org| org.signed_in)),
            deleted,
        },
        plans: plan_counts(orgs),
        transitions,
        users: Users {
            active: Some(orgs.iter().map(|org| org.users).sum()),
            paid_seats: Some(orgs.iter().filter(|org| paid(org)).map(|org| org.users).sum()),
        },
    }
}

fn plan_counts(orgs: &[OrgFacts]) -> Plans {
    let known = orgs.iter().all(|org| org.plan.is_some());
    let of = |plan: Plan| known.then(|| count(orgs, |org| org.plan == Some(plan)));
    Plans { trial: of(Plan::Trial), free: of(Plan::Free), paid: of(Plan::Paid), grace: of(Plan::Grace), locked: of(Plan::Locked) }
}

fn changes(before: &HashMap<String, String>, today: &HashMap<&str, &str>) -> Transitions {
    let moved = |from: &[&str], to: &str| {
        today.iter().filter(|(slug, plan)| **plan == to && before.get(**slug).is_some_and(|was| from.contains(&was.as_str()))).count() as u64
    };
    Transitions { upgrades: Some(moved(&["trial", "free", "grace", "locked"], "paid")), downgrades: Some(moved(&["paid"], "free")) }
}

async fn previous_plans(app: &App, day: Date) -> Result<Option<HashMap<String, String>>> {
    let previous = WarsawDay::of(day.yesterday()?)?;
    let on_time = snapshot::taken_at(app, previous.day).await?.is_some_and(|at| !previous.is_late(at));
    if !on_time {
        return Ok(None);
    }
    Ok(Some(snapshot::plans(app, previous.day).await?))
}

async fn facts(app: &App, slug: &str, window: WarsawDay) -> Result<Option<OrgFacts>> {
    let Some(org) = app.tenancy.org(slug).await? else {
        return Ok(None);
    };
    let (from, to) = (window.end.minus(ACTIVE_WINDOW), window.end);
    let (inserted_at, users, signed_in) = org
        .read(move |db| {
            let inserted: Option<String> = db.query_row("SELECT inserted_at FROM organization LIMIT 1", [], |row| row.get(0)).optional()?;
            let users: i64 = db.query_row("SELECT count(*) FROM users WHERE deleted_at IS NULL", [], |row| row.get(0))?;
            let signed_in: bool = db.query_row(
                &format!("SELECT EXISTS (SELECT 1 FROM security_events WHERE event_type IN {SIGN_INS} AND occurred_at >= ?1 AND occurred_at < ?2)"),
                [from, to],
                |row| row.get(0),
            )?;
            Ok((inserted, users, signed_in))
        })
        .await?;
    let users = u64::try_from(users).unwrap_or(0);
    Ok(Some(OrgFacts {
        slug: slug.to_string(),
        inserted_at: inserted_at.and_then(|text| Ts::parse(&text).ok()),
        users,
        signed_in,
        plan: plan(app, slug, window.end, users).await?,
    }))
}

async fn plan(app: &App, slug: &str, at: Ts, users: u64) -> Result<Option<Plan>> {
    let Some(gate) = app.license.clone() else {
        return Ok(None);
    };
    let row = gate.row(app, slug).await?;
    let billing = gate.billing(app, slug).await?;
    let state = crate::license::state(gate.variant(), &row, &billing, at, gate.keys());
    Ok(Some(plan_of(&state, users)))
}

fn count<T>(items: &[T], test: impl Fn(&T) -> bool) -> u64 {
    items.iter().filter(|item| test(item)).count() as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::license::LockReason;

    fn ts(text: &str) -> Ts {
        Ts::parse(text).unwrap()
    }

    #[test]
    fn should_map_states_to_plans() {
        // given
        let at = ts("2027-03-01T00:00:00Z");
        // when
        let plans = [
            plan_of(&State::Trial { ends: at, ready: false, seats: None }, 3),
            plan_of(&State::Active { until: at, seats: None }, 10),
            plan_of(&State::Active { until: at, seats: None }, 11),
            plan_of(&State::Grace { expired: at, locks: at, seats: None }, 3),
            plan_of(&State::Locked { reason: LockReason::Revoked }, 3),
        ];
        // then
        assert_eq!(plans, [Plan::Trial, Plan::Free, Plan::Paid, Plan::Grace, Plan::Locked]);
    }
}

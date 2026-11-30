use std::collections::HashMap;

use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use jiff::ToSpan;
use jiff::civil::Date;
use serde_json::{Value, json};

use super::{AppState, Error};
use crate::node::{self, Identity};
use crate::stats::day::NodeDay;
use crate::stats::{NodeStats, Scope, WarsawDay};
use crate::tenancy::Ts;

pub const DAILY_PATH: &str = "/api/stats/daily";
const SCHEMA: u64 = 1;
const MAX_DAYS: i64 = 400;
const BEARER: &str = "Bearer ";

pub fn routes() -> Router<AppState> {
    Router::new().route(DAILY_PATH, get(daily))
}

async fn daily(State(app): State<AppState>, headers: HeaderMap, Query(query): Query<HashMap<String, String>>) -> Result<Response, Error> {
    let identity = app.nodes.current()?;
    if app.cfg.selfhost || app.cfg.stats_token.is_empty() || !identity.landing {
        return Err(Error::not_found());
    }
    authorize(&app.cfg.stats_token, &headers)?;
    let (from, to) = range(&query, app.now())?;
    let scope = scope(&query)?;
    let nodes = gather(&app, &identity, from, to).await;
    let body = json!({
        "schema": SCHEMA,
        "source": "cloud",
        "exclude": scope.excluded(),
        "generated_at": warsaw_time(app.now()),
        "days": combine(from, to, &nodes, scope),
    });
    Ok(Json(body).into_response())
}

fn scope(query: &HashMap<String, String>) -> Result<Scope, Error> {
    match query.get("exclude").map(String::as_str) {
        None => Ok(Scope::All),
        Some("internal") => Ok(Scope::WithoutInternal),
        Some(_) => Err(Error::status(StatusCode::BAD_REQUEST)),
    }
}

fn authorize(token: &str, headers: &HeaderMap) -> Result<(), Error> {
    let given = headers.get("authorization").and_then(|value| value.to_str().ok()).and_then(|value| value.strip_prefix(BEARER)).unwrap_or("");
    match crate::crypto::ct_eq(given.as_bytes(), token.as_bytes()) {
        true => Ok(()),
        false => Err(Error::status(StatusCode::UNAUTHORIZED)),
    }
}

fn range(query: &HashMap<String, String>, now: Ts) -> Result<(Date, Date), Error> {
    let bad = || Error::status(StatusCode::BAD_REQUEST);
    let from: Date = query.get("from").and_then(|text| text.parse().ok()).ok_or_else(bad)?;
    let to: Date = match query.get("to") {
        Some(text) => text.parse().map_err(|_| bad())?,
        None => WarsawDay::yesterday(now).map_err(|_| bad())?,
    };
    let days = to.since(from).map_err(|_| bad())?.get_days();
    if days < 0 || i64::from(days) + 1 > MAX_DAYS {
        return Err(bad());
    }
    Ok((from, to))
}

async fn gather(app: &AppState, identity: &Identity, from: Date, to: Date) -> Vec<(String, Option<NodeStats>)> {
    let mut nodes = Vec::new();
    for (region, peer) in &identity.regions {
        let read = match region == &identity.region {
            true => crate::stats::node_stats(app, from, to).await,
            false => node::stats_of(app, peer, from, to).await,
        };
        if let Err(error) = &read {
            tracing::warn!("statistics of region {region} are missing: {error:#}");
        }
        nodes.push((region.clone(), read.ok()));
    }
    nodes
}

fn warsaw_time(now: Ts) -> String {
    jiff::Timestamp::from_second(now.epoch_second())
        .ok()
        .zip(jiff::tz::TimeZone::get("Europe/Warsaw").ok())
        .map(|(at, zone)| at.to_zoned(zone).strftime("%Y-%m-%dT%H:%M:%S%:z").to_string())
        .unwrap_or_default()
}

enum Part<'a> {
    Row(&'a NodeDay),
    Unknown,
    Zero,
    Missing,
}

pub fn combine(from: Date, to: Date, nodes: &[(String, Option<NodeStats>)], scope: Scope) -> Vec<Value> {
    from.series(1.day()).take_while(|day| *day <= to).filter_map(|day| combine_day(&day.to_string(), nodes, scope)).collect()
}

fn part<'a>(key: &str, stats: &'a Option<NodeStats>, scope: Scope) -> Part<'a> {
    let Some(stats) = stats else {
        return Part::Missing;
    };
    match &stats.first_day {
        Some(first) if key >= first.as_str() => match stats.days.iter().find(|day| day.day == key) {
            Some(day) => day.stats.of(scope).map_or(Part::Unknown, Part::Row),
            None => Part::Missing,
        },
        _ => Part::Zero,
    }
}

fn combine_day(key: &str, nodes: &[(String, Option<NodeStats>)], scope: Scope) -> Option<Value> {
    let parts: Vec<(&str, Part)> = nodes.iter().map(|(region, stats)| (region.as_str(), part(key, stats, scope))).collect();
    let rows: Vec<&NodeDay> = parts.iter().filter_map(|(_, part)| if let Part::Row(day) = part { Some(*day) } else { None }).collect();
    if rows.is_empty() && !parts.iter().any(|(_, part)| matches!(part, Part::Unknown)) {
        return None;
    }
    let complete = parts.iter().all(|(_, part)| matches!(part, Part::Row(_) | Part::Zero));
    let sum = if complete { NodeDay::sum(rows) } else { NodeDay::default() };
    let regions: serde_json::Map<String, Value> = parts
        .iter()
        .filter_map(|(region, part)| match part {
            Part::Row(day) => Some((region.to_string(), json!(day.organizations.total))),
            Part::Zero => Some((region.to_string(), json!(0))),
            Part::Unknown | Part::Missing => None,
        })
        .collect();
    let mut value = serde_json::to_value(sum).ok()?;
    value["day"] = json!(key);
    value["money"] = json!({"paying": null, "mrr_cents": null, "revenue_cents": null, "refunds_cents": null});
    value["regions"] = Value::Object(regions);
    Some(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stats::day::{NodeDay, Organizations, Plans, Users};
    use crate::stats::{DayVersions, NodeStats, NodeStatsDay, Scope};

    fn day(total: u64, paid: u64) -> NodeDay {
        NodeDay {
            organizations: Organizations { total: Some(total), fresh: Some(1), active_30d: Some(total), deleted: Some(0) },
            plans: Plans { trial: Some(0), free: Some(total - paid), paid: Some(paid), grace: Some(0), locked: Some(0) },
            users: Users { active: Some(total * 3), paid_seats: Some(paid * 11) },
            ..NodeDay::default()
        }
    }

    fn node(first: &str, days: &[(&str, NodeDay)]) -> Option<NodeStats> {
        let versions = |stats: &NodeDay| DayVersions { all: stats.clone(), without_internal: Some(stats.clone()) };
        let days = days.iter().map(|(day, stats)| NodeStatsDay { day: day.to_string(), stats: versions(stats) }).collect();
        Some(NodeStats { first_day: Some(first.to_string()), days })
    }

    fn split(first: &str, key: &str, all: NodeDay, without_internal: Option<NodeDay>) -> Option<NodeStats> {
        let days = vec![NodeStatsDay { day: key.to_string(), stats: DayVersions { all, without_internal } }];
        Some(NodeStats { first_day: Some(first.to_string()), days })
    }

    #[test]
    fn should_sum_the_version_without_internal_organizations() {
        // given
        let (from, to) = range("2027-03-01", "2027-03-01");
        let nodes = vec![("eu".to_string(), split("2027-02-01", "2027-03-01", day(5, 2), Some(day(3, 1))))];
        // when
        let all = combine(from, to, &nodes, Scope::All);
        let external = combine(from, to, &nodes, Scope::WithoutInternal);
        // then
        assert_eq!(all[0]["organizations"]["total"], 5);
        assert_eq!(external[0]["organizations"]["total"], 3);
        assert_eq!(external[0]["regions"], serde_json::json!({"eu": 3}));
    }

    #[test]
    fn should_null_a_day_saved_before_the_split_without_dropping_it() {
        // given
        let (from, to) = range("2027-03-01", "2027-03-01");
        let nodes = vec![("eu".to_string(), split("2027-02-01", "2027-03-01", day(5, 2), None))];
        // when
        let days = combine(from, to, &nodes, Scope::WithoutInternal);
        // then
        assert_eq!(days.len(), 1);
        assert_eq!(days[0]["organizations"]["total"], serde_json::Value::Null);
        assert_eq!(days[0]["regions"], serde_json::json!({}));
    }

    fn range(from: &str, to: &str) -> (jiff::civil::Date, jiff::civil::Date) {
        (from.parse().unwrap(), to.parse().unwrap())
    }

    #[test]
    fn should_sum_nodes_and_split_regions() {
        // given
        let (from, to) = range("2027-03-01", "2027-03-01");
        let nodes = vec![("eu".to_string(), node("2027-02-01", &[("2027-03-01", day(5, 2))])), ("us".to_string(), node("2027-02-01", &[("2027-03-01", day(3, 1))]))];
        // when
        let days = combine(from, to, &nodes, Scope::All);
        // then
        assert_eq!(days.len(), 1);
        assert_eq!(days[0]["day"], "2027-03-01");
        assert_eq!(days[0]["organizations"]["total"], 8);
        assert_eq!(days[0]["organizations"]["new"], 2);
        assert_eq!(days[0]["plans"]["paid"], 3);
        assert_eq!(days[0]["users"]["paid_seats"], 33);
        assert_eq!(days[0]["regions"], serde_json::json!({"eu": 5, "us": 3}));
        assert_eq!(days[0]["money"], serde_json::json!({"paying": null, "mrr_cents": null, "revenue_cents": null, "refunds_cents": null}));
    }

    #[test]
    fn should_count_zero_before_a_nodes_first_day() {
        // given
        let (from, to) = range("2027-03-01", "2027-03-01");
        let nodes = vec![("eu".to_string(), node("2027-02-01", &[("2027-03-01", day(5, 2))])), ("us".to_string(), node("2027-04-01", &[]))];
        // when
        let days = combine(from, to, &nodes, Scope::All);
        // then
        assert_eq!(days[0]["organizations"]["total"], 5);
        assert_eq!(days[0]["regions"], serde_json::json!({"eu": 5, "us": 0}));
    }

    #[test]
    fn should_null_sums_when_a_node_is_unreachable() {
        // given
        let (from, to) = range("2027-03-01", "2027-03-01");
        let nodes = vec![("eu".to_string(), node("2027-02-01", &[("2027-03-01", day(5, 2))])), ("us".to_string(), None)];
        // when
        let days = combine(from, to, &nodes, Scope::All);
        // then
        assert_eq!(days[0]["organizations"]["total"], serde_json::Value::Null);
        assert_eq!(days[0]["plans"]["paid"], serde_json::Value::Null);
        assert_eq!(days[0]["regions"], serde_json::json!({"eu": 5}));
    }

    #[test]
    fn should_null_sums_when_a_node_misses_a_day() {
        // given
        let (from, to) = range("2027-03-01", "2027-03-01");
        let nodes = vec![("eu".to_string(), node("2027-02-01", &[("2027-03-01", day(5, 2))])), ("us".to_string(), node("2027-02-01", &[]))];
        // when
        let days = combine(from, to, &nodes, Scope::All);
        // then
        assert_eq!(days[0]["users"]["active"], serde_json::Value::Null);
        assert_eq!(days[0]["regions"], serde_json::json!({"eu": 5}));
    }

    #[test]
    fn should_skip_a_day_no_node_has() {
        // given
        let (from, to) = range("2027-03-01", "2027-03-02");
        let nodes = vec![("eu".to_string(), node("2027-02-01", &[("2027-03-02", day(5, 2))]))];
        // when
        let days = combine(from, to, &nodes, Scope::All);
        // then
        assert_eq!(days.iter().map(|day| day["day"].as_str().unwrap()).collect::<Vec<_>>(), ["2027-03-02"]);
    }
}

use std::collections::{HashMap, HashSet};

use anyhow::Result;
use jiff::ToSpan;
use jiff::civil::Date;
use rusqlite::OptionalExtension;

use super::day::measure;
use super::{DayVersions, WarsawDay};
use crate::tenancy::Ts;
use crate::web::App;

const CATCH_UP_DAYS: i64 = 2;
const KEPT_PLAN_DAYS: i64 = 2;

pub async fn take_missing(app: &App, now: Ts) -> Result<()> {
    if app.cfg.selfhost {
        return Ok(());
    }
    let last = WarsawDay::yesterday(now)?;
    if first_day(app).await?.is_none() {
        return match WarsawDay::of(last)?.is_late(now) {
            true => Ok(()),
            false => take(app, last, now).await,
        };
    }
    let first = last.checked_sub(CATCH_UP_DAYS.days())?;
    let taken = taken_days(app, first).await?;
    for day in first.series(1.day()).take_while(|day| *day <= last) {
        if !taken.contains(&day.to_string()) {
            take(app, day, now).await?;
        }
    }
    Ok(())
}

async fn take(app: &App, day: Date, now: Ts) -> Result<()> {
    let measured = measure(app, day, now).await?;
    remember_plans(app, day, &measured.plans).await?;
    save(app, day, &serde_json::to_string(&measured.versions)?, now).await
}

pub async fn save(app: &App, day: Date, body: &str, taken_at: Ts) -> Result<()> {
    let (day, body) = (day.to_string(), body.to_string());
    app.tenancy
        .node()
        .write(move |tx| {
            tx.execute("INSERT OR IGNORE INTO stats_day (day, body, taken_at) VALUES (?1, ?2, ?3)", rusqlite::params![day, body, taken_at])?;
            Ok(())
        })
        .await
}

pub async fn remember_plans(app: &App, day: Date, plans: &[(String, String)]) -> Result<()> {
    let oldest = day.checked_sub(KEPT_PLAN_DAYS.days())?.to_string();
    let (day, plans) = (day.to_string(), plans.to_vec());
    app.tenancy
        .node()
        .write(move |tx| {
            tx.execute("DELETE FROM stats_org_day WHERE day = ?1 OR day < ?2", [&day, &oldest])?;
            for (slug, plan) in &plans {
                tx.execute("INSERT INTO stats_org_day (day, slug, plan) VALUES (?1, ?2, ?3)", [&day, slug, plan])?;
            }
            Ok(())
        })
        .await
}

pub async fn plans(app: &App, day: Date) -> Result<HashMap<String, String>> {
    let day = day.to_string();
    app.tenancy
        .node()
        .read(move |db| {
            let mut statement = db.prepare("SELECT slug, plan FROM stats_org_day WHERE day = ?1")?;
            let rows = statement.query_map([&day], |row| Ok((row.get(0)?, row.get(1)?)))?;
            Ok(rows.collect::<rusqlite::Result<HashMap<String, String>>>()?)
        })
        .await
}

pub async fn taken_at(app: &App, day: Date) -> Result<Option<Ts>> {
    let day = day.to_string();
    app.tenancy
        .node()
        .read(move |db| Ok(db.query_row("SELECT taken_at FROM stats_day WHERE day = ?1", [&day], |row| row.get(0)).optional()?))
        .await
}

async fn first_day(app: &App) -> Result<Option<String>> {
    app.tenancy.node().read(|db| Ok(db.query_row("SELECT MIN(day) FROM stats_day", [], |row| row.get(0))?)).await
}

async fn taken_days(app: &App, from: Date) -> Result<HashSet<String>> {
    let from = from.to_string();
    app.tenancy
        .node()
        .read(move |db| {
            let mut statement = db.prepare("SELECT day FROM stats_day WHERE day >= ?1")?;
            let rows = statement.query_map([&from], |row| row.get(0))?;
            Ok(rows.collect::<rusqlite::Result<HashSet<String>>>()?)
        })
        .await
}

pub async fn rows(app: &App, from: Date, to: Date) -> Result<(Option<Date>, Vec<(Date, DayVersions)>)> {
    let (from, to) = (from.to_string(), to.to_string());
    let (first, stored): (Option<String>, Vec<(String, String)>) = app
        .tenancy
        .node()
        .read(move |db| {
            let first = db.query_row("SELECT MIN(day) FROM stats_day", [], |row| row.get(0))?;
            let mut statement = db.prepare("SELECT day, body FROM stats_day WHERE day >= ?1 AND day <= ?2 ORDER BY day")?;
            let rows = statement.query_map([&from, &to], |row| Ok((row.get(0)?, row.get(1)?)))?;
            Ok((first, rows.collect::<rusqlite::Result<Vec<(String, String)>>>()?))
        })
        .await?;
    let first = first.map(|day| day.parse()).transpose()?;
    let days = stored.into_iter().map(|(day, body)| Ok((day.parse()?, serde_json::from_str(&body)?))).collect::<Result<Vec<_>>>()?;
    Ok((first, days))
}

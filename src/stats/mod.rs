pub mod day;
pub mod snapshot;

use anyhow::Result;
use jiff::civil::Date;
use jiff::tz::TimeZone;
use serde::{Deserialize, Serialize};

use crate::tenancy::Ts;

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct NodeStats {
    pub first_day: Option<String>,
    pub days: Vec<NodeStatsDay>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct NodeStatsDay {
    pub day: String,
    pub stats: DayVersions,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct DayVersions {
    #[serde(flatten)]
    pub all: day::NodeDay,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub without_internal: Option<day::NodeDay>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    All,
    WithoutInternal,
}

impl Scope {
    pub fn excluded(self) -> Option<&'static str> {
        match self {
            Scope::All => None,
            Scope::WithoutInternal => Some("internal"),
        }
    }
}

impl DayVersions {
    pub fn of(&self, scope: Scope) -> Option<&day::NodeDay> {
        match scope {
            Scope::All => Some(&self.all),
            Scope::WithoutInternal => self.without_internal.as_ref(),
        }
    }
}

pub async fn node_stats(app: &crate::web::App, from: Date, to: Date) -> Result<NodeStats> {
    let (first, rows) = snapshot::rows(app, from, to).await?;
    let days = rows.into_iter().map(|(day, stats)| NodeStatsDay { day: day.to_string(), stats }).collect();
    Ok(NodeStats { first_day: first.map(|day| day.to_string()), days })
}

const ZONE: &str = "Europe/Warsaw";
const LATE_HOUR: i8 = 6;

#[derive(Clone, Copy, Debug)]
pub struct WarsawDay {
    pub day: Date,
    pub start: Ts,
    pub end: Ts,
    late_after: Ts,
}

impl WarsawDay {
    pub fn of(day: Date) -> Result<WarsawDay> {
        let zone = TimeZone::get(ZONE)?;
        let next = day.tomorrow()?;
        Ok(WarsawDay {
            day,
            start: ts(day.to_zoned(zone.clone())?.timestamp())?,
            end: ts(next.to_zoned(zone.clone())?.timestamp())?,
            late_after: ts(next.at(LATE_HOUR, 0, 0, 0).to_zoned(zone)?.timestamp())?,
        })
    }

    pub fn yesterday(now: Ts) -> Result<Date> {
        let zoned = jiff::Timestamp::from_second(now.epoch_second())?.to_zoned(TimeZone::get(ZONE)?);
        Ok(zoned.date().yesterday()?)
    }

    pub fn holds(&self, at: Ts) -> bool {
        !at.is_before(self.start) && at.is_before(self.end)
    }

    pub fn is_late(&self, taken_at: Ts) -> bool {
        self.late_after.is_before(taken_at)
    }
}

fn ts(timestamp: jiff::Timestamp) -> Result<Ts> {
    Ts::from_epoch_second(timestamp.as_second())
}

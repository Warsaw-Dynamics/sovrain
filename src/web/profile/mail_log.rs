//! The mail log (Java MailLogController, MailLogFilter, MailLogRowView).

use anyhow::Result;
use askama::Template;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use rusqlite::{Connection, params};
use serde::Deserialize;

use super::super::page::{Page, Sort, SortDir, TablePage, filters, utf16_prefix};
use super::super::{AppState, Error, Htmx, OrgCtx, SignedIn, render};
use super::{TIME_MEDIUM, TIME_SHORT, trim_to_none, with_nav, zoned};
pub use crate::domain::users::MailStatus;
use crate::mail::MailType;
use crate::tenancy::{Ts, all, value};

// ---- /profile/mail-log ------------------------------------------------------------------------------------------

impl MailStatus {
    pub const ALL: [MailStatus; 3] = [MailStatus::Sent, MailStatus::Failed, MailStatus::Suppressed];

    pub fn display_number(self) -> usize {
        self as usize + 1
    }

    pub fn badge_class(self) -> &'static str {
        ["text-bg-success", "text-bg-danger", "text-bg-warning"][self as usize]
    }

    pub fn label(self) -> &'static str {
        ["Sent", "Failed", "Suppressed"][self as usize]
    }
}

/// Java `MailLogFilter`: the recipient scope and what the toolbar narrows it by; what does not parse is no filter.
#[derive(Clone)]
pub struct MailLogFilter {
    to_address: String,
    q: Option<String>,
    pub status: Option<MailStatus>,
    pub mail_type: Option<MailType>,
    from: Option<Ts>,
    to: Option<Ts>,
}

#[derive(Deserialize, Default)]
pub(super) struct MailLogQuery {
    q: Option<String>,
    status: Option<String>,
    #[serde(rename = "type")]
    mail_type: Option<String>,
    #[serde(rename = "dateFrom")]
    date_from: Option<String>,
    #[serde(rename = "dateTo")]
    date_to: Option<String>,
    page: Option<String>,
}

/// A day as `yyyy-MM-dd`, at its first or last nanosecond in UTC.
fn day_bound(raw: &Option<String>, last: bool) -> Option<Ts> {
    let text = trim_to_none(raw)?;
    let shaped = text.len() == 10
        && text
            .bytes()
            .enumerate()
            .all(|(i, b)| matches!(i, 4 | 7) == (b == b'-') && (b == b'-' || b.is_ascii_digit()));
    let date: jiff::civil::Date = text.parse().ok().filter(|_| shaped)?;
    let start = Ts::from_epoch_second(
        date.at(0, 0, 0, 0)
            .to_zoned(jiff::tz::TimeZone::UTC)
            .ok()?
            .timestamp()
            .as_second(),
    )
    .ok()?;
    if last {
        return Some(
            start
                .plus(std::time::Duration::from_secs(86_400 - 1))
                .plus(std::time::Duration::from_nanos(999_999_999)),
        );
    }
    Some(start)
}

impl MailLogFilter {
    fn parse(to_address: String, query: &MailLogQuery) -> MailLogFilter {
        let number = |raw: &Option<String>| trim_to_none(raw).and_then(|text| text.parse::<usize>().ok());
        MailLogFilter {
            to_address,
            q: trim_to_none(&query.q).map(str::to_owned),
            status: number(&query.status).and_then(|n| MailStatus::ALL.into_iter().find(|s| s.display_number() == n)),
            mail_type: number(&query.mail_type).and_then(MailType::by_display_number),
            from: day_bound(&query.date_from, false),
            to: day_bound(&query.date_to, true),
        }
    }

    pub fn q(&self) -> &str {
        self.q.as_deref().unwrap_or_default()
    }

    pub fn is_status(&self, status: &MailStatus) -> bool {
        self.status == Some(*status)
    }

    pub fn first_day(&self) -> String {
        self.from.map_or(String::new(), |at| at.to_string()[..10].to_owned())
    }

    pub fn last_day(&self) -> String {
        self.to.map_or(String::new(), |at| at.to_string()[..10].to_owned())
    }
}

const MAIL_LOG_WHERE: &str = "FROM mail_log WHERE to_address = ?1
    AND (?2 IS NULL OR subject LIKE '%' || ?2 || '%') AND (?3 IS NULL OR mail_type = ?3)
    AND (?4 IS NULL OR sent_at >= ?4) AND (?5 IS NULL OR sent_at <= ?5)
    AND (?6 IS NULL OR (?6 = 'sent' AND result IS NULL AND suppressed_reason IS NULL)
        OR (?6 = 'failed' AND result IS NOT NULL AND suppressed_reason IS NULL)
        OR (?6 = 'suppressed' AND suppressed_reason IS NOT NULL))";
const PAGE_SIZE: i32 = 25;

type MailRow = (String, String, Ts, Option<String>, Option<String>, Option<String>);

fn mail_log_page(db: &Connection, filter: &MailLogFilter, page: i32) -> Result<(TablePage, Vec<MailRow>)> {
    let status = filter.status.map(MailStatus::query_token);
    let kind = filter.mail_type.map(MailType::name);
    let scope = params![filter.to_address, filter.q, kind, filter.from, filter.to, status];
    let total: i64 = value(db, &format!("SELECT count(*) {MAIL_LOG_WHERE}"), scope)?;
    let paging = TablePage::of(page, PAGE_SIZE, total);
    let select = format!(
        "SELECT mail_type, subject, sent_at, body, result, suppressed_reason {MAIL_LOG_WHERE}
         ORDER BY sent_at DESC, id DESC LIMIT {} OFFSET {}",
        paging.size(),
        paging.offset()
    );
    Ok((paging, all(db, &select, scope)?))
}

pub struct MailLogRow {
    subject: String,
    snippet: String,
    type_number: usize,
    type_tooltip: String,
    status_number: usize,
    status_label: &'static str,
    status_badge_class: &'static str,
    sent_at_iso: String,
    sent_at_short: String,
    sent_at_tooltip: String,
}

const SNIPPET_MAX: usize = 120;

fn snippet_of(body: &str) -> String {
    let words: Vec<&str> = body
        .split([' ', '\t', '\n', '\u{b}', '\u{c}', '\r'])
        .filter(|word| !word.is_empty())
        .collect();
    let collapsed = words.join(" ");
    if collapsed.encode_utf16().count() <= SNIPPET_MAX {
        return collapsed;
    }
    utf16_prefix(&collapsed, SNIPPET_MAX) + "…"
}

/// Time of day today, day and month this month, otherwise the short date; in the user's zone.
fn short_date(sent_at: Ts, now: Ts, zone: &str) -> String {
    let (sent, today) = (zoned(sent_at, zone), zoned(now, zone));
    if sent.date() == today.date() {
        return sent.strftime(TIME_SHORT).to_string();
    }
    if (sent.year(), sent.month()) == (today.year(), today.month()) {
        return sent.strftime("%d %b").to_string();
    }
    sent.strftime("%-m/%-d/%y").to_string()
}

impl MailLogRow {
    fn of(row: MailRow, now: Ts, zone: &str) -> Result<MailLogRow> {
        let (kind, subject, sent_at, body, result, suppressed_reason) = row;
        let kind = MailType::by_name(&kind).ok_or_else(|| anyhow::anyhow!("mail_log row of unknown type '{kind}'"))?;
        let status = MailStatus::of(result.as_deref(), suppressed_reason.as_deref());
        let full = zoned(sent_at, zone)
            .strftime(&format!("%b %-d, %Y, {TIME_MEDIUM}"))
            .to_string();
        Ok(MailLogRow {
            subject,
            snippet: snippet_of(&body.unwrap_or_default()),
            type_number: kind.display_number(),
            type_tooltip: kind.name().to_owned(),
            status_number: status.display_number(),
            status_label: status.label(),
            status_badge_class: status.badge_class(),
            sent_at_iso: sent_at.to_java_string(),
            sent_at_short: short_date(sent_at, now, zone),
            sent_at_tooltip: format!("{full} {zone}"),
        })
    }
}

#[derive(Template)]
#[template(path = "profile/mail-log.html")]
struct MailLogPage {
    page: Page,
    filter: MailLogFilter,
    sort: Sort,
    paging: TablePage,
    rows: Vec<MailLogRow>,
}

#[derive(Template)]
#[template(path = "profile/mail-log-region.html")]
struct MailLogRegion {
    sort: Sort,
    paging: TablePage,
    rows: Vec<MailLogRow>,
}

pub(super) async fn mail_log(
    State(app): State<AppState>,
    org: OrgCtx,
    SignedIn(session): SignedIn,
    htmx: Htmx,
    page: Page,
    Query(query): Query<MailLogQuery>,
) -> Result<Response, Error> {
    // Verified only: the address is self-declared, and a log scoped by an unverified one would hand a member
    // every mail sent to somebody else's address, verification codes included.
    let verified = session
        .user
        .email
        .as_ref()
        .filter(|_| session.user.email_verified_at.is_some());
    let to_address = verified.map(|(canonical, _)| canonical.clone());
    let requested = trim_to_none(&query.page)
        .map_or(Ok(1), str::parse)
        .map_err(|_| Error::status(StatusCode::BAD_REQUEST))?;
    let filter = MailLogFilter::parse(to_address.clone().unwrap_or_default(), &query);
    let (zone, now) = (session.user.timezone.clone(), app.now());
    let (paging, found) = match to_address {
        Some(_) => {
            let scoped = filter.clone();
            org.read(move |db| mail_log_page(db, &scoped, requested)).await?
        }
        None => (TablePage::of(requested, PAGE_SIZE, 0), Vec::new()),
    };
    let rows = found
        .into_iter()
        .map(|row| MailLogRow::of(row, now, &zone))
        .collect::<Result<Vec<_>>>()?;
    let sort = Sort::new("sentAt", SortDir::Desc);
    if htmx.0 {
        return render(&MailLogRegion { sort, paging, rows });
    }
    render(&MailLogPage {
        page: with_nav(&org, page, htmx).await?,
        filter,
        sort,
        paging,
        rows,
    })
}

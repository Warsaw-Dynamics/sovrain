//! View models of the SCIM provisioning tabs and the loaders that fill them from `crate::scim` (Java
//! `ScimAdminViews`, `Scim*RegionView`, `ScimSubjectState`, `ScimGroupPeek`, `ScimTranscript`). Shared by the
//! application detail page (`scim_tab`) and the htmx regions of `scim.rs`.

use std::collections::{HashMap, HashSet};
use std::time::Duration;

use anyhow::Result;
use rusqlite::Connection as Db;
use serde_json::Value as Json;

use crate::domain::accounts::UserStatus;
use crate::domain::groups::{self, Group};
use crate::domain::{attributes, users};
use crate::scim::{
    self, Connection, ImpactPreview, JobBatch, JobFilter, JobKind, JobState, Level, Mapping, MappingImpact, Notice,
    Paging, ScopeImpact, SpGroup, SpGroupDetails, TestStatus,
};
use crate::tenancy::Ts;
use crate::web::page::{Sort, SortDir, TablePage, is_blank, utf16_prefix};

pub const RENAME_NOTICE_DAYS: u64 = 7;
pub const USERNAME_SOURCES: [(&str, &str); 4] = [
    ("EMAIL", "email"),
    ("LOGIN", "login"),
    ("ID", "id"),
    ("EXTERNAL_ID", "externalId"),
];
pub const ACTIVITY_PAGE_SIZE: i32 = 20;
/// No silent truncation: the expansion says so when a batch has more subjects than this.
pub const MAX_EXPANDED_JOBS: usize = 200;
const MAX_SEARCH_LENGTH: usize = 320;
const PEEK_MEMBERS: usize = 15;
const CUSTOM_PREFIX: &str = "user_attributes.";

/// `USER_CREATE` as the Activity table spells it: `user create`.
fn spelled(name: &str) -> String {
    name.to_lowercase().replace('_', " ")
}

// ---- the connection --------------------------------------------------------------------------------------------

pub struct TestView {
    status: TestStatus,
    pub detail: String,
}

impl TestView {
    pub fn is_ok(&self) -> bool {
        self.status == TestStatus::Ok
    }

    pub fn is_timeout(&self) -> bool {
        self.status == TestStatus::Timeout
    }
}

/// The connection as the tabs print it: timestamps as `Instant.toString()`, enums as the template compares them.
pub struct ConnView {
    pub enabled: bool,
    pub base_url: Option<String>,
    pub has_token: bool,
    pub verified: bool,
    pub paused_since: Option<String>,
    pub pause_reason: String,
    pub test: Option<TestView>,
    pub transcript: Option<String>,
    pub last_reconcile_at: Option<String>,
    pub username_source: String,
    pub op_create: bool,
    pub op_update: bool,
    pub op_deactivate: bool,
    pub deprov_delete: bool,
}

impl ConnView {
    pub fn of(c: &Connection) -> ConnView {
        ConnView {
            enabled: c.enabled,
            base_url: c.base_url.clone(),
            has_token: c.token_dek_id.is_some(),
            verified: c.is_verified(),
            paused_since: c.paused_since.map(Ts::to_java_string),
            pause_reason: c.pause_reason.clone().unwrap_or_default(),
            test: c.last_test_status.map(|status| TestView {
                status,
                detail: c.last_test_detail.clone().unwrap_or_default(),
            }),
            transcript: c.last_test_transcript.clone(),
            last_reconcile_at: c.last_reconcile_at.map(Ts::to_java_string),
            username_source: c.username_source.as_str().to_string(),
            op_create: c.op_create,
            op_update: c.op_update,
            op_deactivate: c.op_deactivate,
            deprov_delete: c.deprov_behavior == scim::Deprov::Delete,
        }
    }

    pub fn removal_word(&self) -> &'static str {
        if self.deprov_delete { "deleted" } else { "deactivated" }
    }
}

// ---- the transcript of a connection test -----------------------------------------------------------------------

/// One step of a test; everything but `call` is `None` for a free-text line that never went over the wire.
pub struct Exchange {
    pub call: String,
    pub outcome: Option<String>,
    pub elapsed: Option<String>,
    pub request: Option<String>,
    pub response: Option<String>,
}

impl Exchange {
    /// Anything that is not a 2xx, so a timeout or a blocked request counts too.
    pub fn failed(&self) -> bool {
        let Some(outcome) = &self.outcome else {
            return false;
        };
        let Some(status) = outcome.strip_prefix("HTTP ") else {
            return true;
        };
        !(200..300).contains(&status.trim().parse::<i32>().unwrap_or(0))
    }
}

/// One summary line per exchange (`METHOD url → HTTP 201 (210 ms)`), `> ` and `< ` body lines under it.
pub fn parse_transcript(transcript: &str) -> Vec<Exchange> {
    let mut exchanges: Vec<Exchange> = Vec::new();
    for line in transcript.lines().filter(|line| !is_blank(line)) {
        if exchanges.len() >= 200 {
            break;
        }
        match (line.strip_prefix("> "), line.strip_prefix("< "), exchanges.last_mut()) {
            (Some(body), _, Some(last)) => last.request = Some(pretty(body)),
            (_, Some(body), Some(last)) => last.response = Some(pretty(body)),
            _ => exchanges.push(summarize(line)),
        }
    }
    exchanges
}

fn summarize(line: &str) -> Exchange {
    let plain = |call: &str, outcome: Option<&str>, elapsed: Option<&str>| Exchange {
        call: call.to_string(),
        outcome: outcome.map(str::to_string),
        elapsed: elapsed.map(str::to_string),
        request: None,
        response: None,
    };
    let Some((call, tail)) = line.split_once(" → ") else {
        return plain(line, None, None);
    };
    match tail.rfind(" (").filter(|_| tail.ends_with(')')) {
        Some(at) => plain(call, Some(&tail[..at]), Some(&tail[at + 2..tail.len() - 1])),
        None => plain(call, Some(tail), None),
    }
}

/// Bodies are stored compact; the panel shows them pretty-printed, as Jackson's `toPrettyString`, when they
/// are JSON.
pub fn pretty(body: &str) -> String {
    match serde_json::from_str::<Json>(body) {
        Ok(json) if !is_blank(body) => {
            let mut out = String::new();
            jackson(&json, 0, &mut out);
            out
        }
        _ => body.to_string(),
    }
}

/// Jackson's default pretty printer: `"key" : value`, two spaces per object level, arrays on one line.
fn jackson(value: &Json, level: usize, out: &mut String) {
    let indent = |out: &mut String, level: usize| out.push_str(&"  ".repeat(level));
    match value {
        Json::Object(fields) if fields.is_empty() => out.push_str("{ }"),
        Json::Object(fields) => {
            out.push('{');
            for (i, (key, value)) in fields.iter().enumerate() {
                out.push_str(if i == 0 { "\n" } else { ",\n" });
                indent(out, level + 1);
                out.push_str(&format!("{} : ", Json::String(key.clone())));
                jackson(value, level + 1, out);
            }
            out.push('\n');
            indent(out, level);
            out.push('}');
        }
        Json::Array(items) if items.is_empty() => out.push_str("[ ]"),
        Json::Array(items) => {
            out.push_str("[ ");
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                // an array is printed inline and does not deepen the indentation
                jackson(item, level, out);
            }
            out.push_str(" ]");
        }
        other => out.push_str(&other.to_string()),
    }
}

// ---- mapping ---------------------------------------------------------------------------------------------------

pub struct MappingView {
    pub base: String,
    pub locked: bool,
    pub username_source: String,
    pub mappings: Vec<Mapping>,
    pub idp_attributes: Vec<String>,
    pub scim_paths: Vec<String>,
    pub missing_required: Vec<String>,
}

pub fn mapping_view(db: &Db, base: &str, connection: &Connection) -> Result<MappingView> {
    let mut idp_attributes: Vec<String> = attributes::BUILT_IN.iter().map(|(name, _)| name.to_string()).collect();
    for definition in attributes::definitions(db)? {
        idp_attributes.push(format!("{CUSTOM_PREFIX}{}", definition.name));
    }
    // Only what a mapping can target: schema-URN paths are never accepted by `mappable_path`.
    let schema: Vec<_> = scim::parse_schemas(connection.schemas_json.as_deref().unwrap_or(""))
        .into_iter()
        .filter(|attribute| !attribute.path.contains(':') && !scim::is_reserved_path(&attribute.path))
        .collect();
    let mut scim_paths: Vec<String> = Vec::new();
    for attribute in schema.iter().filter(|a| a.mutability != "readOnly") {
        if !scim_paths.contains(&attribute.path) {
            scim_paths.push(attribute.path.clone());
        }
    }
    let mappings = scim::mappings_of(db, connection.id)?;
    let mapped: Vec<String> = mappings
        .iter()
        .map(|m| scim::target_attribute(&m.scim_path).to_lowercase())
        .collect();
    let mut missing_required: Vec<String> = Vec::new();
    for attribute in schema
        .iter()
        .filter(|a| a.required && !mapped.contains(&a.path.to_lowercase()))
    {
        if !missing_required.contains(&attribute.path) {
            missing_required.push(attribute.path.clone());
        }
    }
    Ok(MappingView {
        base: base.to_string(),
        locked: !connection.is_verified(),
        username_source: connection.username_source.as_str().to_string(),
        mappings,
        idp_attributes,
        scim_paths,
        missing_required,
    })
}

// ---- scope -----------------------------------------------------------------------------------------------------

#[derive(Default)]
pub struct GroupRow {
    pub group_id: i64,
    pub name: String,
    pub member_count: i64,
    pub sync: bool,
    pub sp_name: Option<String>,
    pub target: Option<SpGroup>,
    pub renamed_in_sp: bool,
    pub target_sources: i64,
}

impl GroupRow {
    fn candidate(group_id: i64, name: &str, member_count: i64) -> GroupRow {
        GroupRow {
            group_id,
            name: name.to_string(),
            member_count,
            ..GroupRow::default()
        }
    }

    pub fn linked(&self) -> bool {
        self.target.as_ref().is_some_and(|t| t.origin == scim::Origin::Linked)
    }

    pub fn sp_group_missing(&self) -> bool {
        self.target.as_ref().is_some_and(SpGroup::is_missing)
    }

    pub fn pending(&self) -> bool {
        self.sync && self.target.as_ref().is_none_or(|t| t.members_hash.is_none())
    }

    pub fn target_label(&self) -> &str {
        match &self.target {
            Some(t) if self.renamed_in_sp => t.sp_name_seen.as_deref().unwrap_or_default(),
            Some(t) => &t.name_sent,
            None => "",
        }
    }

    pub fn target_external_id(&self) -> &str {
        self.target.as_ref().map_or("", |t| &t.external_id)
    }

    pub fn target_name_sent(&self) -> &str {
        self.target.as_ref().map_or("", |t| &t.name_sent)
    }

    pub fn target_origin(&self) -> &'static str {
        match &self.target {
            Some(t) if t.origin == scim::Origin::Linked => "LINKED",
            Some(_) => "CREATED",
            None => "",
        }
    }

    pub fn desired_name(&self) -> &str {
        self.sp_name.as_deref().unwrap_or(&self.name)
    }

    pub fn seen_name(&self) -> &str {
        self.target
            .as_ref()
            .and_then(|t| t.sp_name_seen.as_deref())
            .unwrap_or_default()
    }
}

pub struct UserRow {
    pub id: i64,
    pub label: String,
}

pub struct ScopeView {
    pub base: String,
    pub locked: bool,
    pub everyone: bool,
    pub groups: Vec<GroupRow>,
    pub users: Vec<UserRow>,
    pub candidate_groups: Vec<GroupRow>,
    pub candidate_users: Vec<UserRow>,
    pub active_user_count: usize,
}

impl ScopeView {
    pub fn sp_groups_url(&self) -> String {
        if self.locked {
            String::new()
        } else {
            format!("{}/sp-groups", self.base)
        }
    }

    /// The row a new "Add group" line starts as: the first group not in scope, else the first members-only one.
    pub fn add_seed(&self) -> Option<GroupRow> {
        let seed = self
            .candidate_groups
            .first()
            .or_else(|| self.groups.iter().find(|g| !g.sync))?;
        Some(GroupRow::candidate(seed.group_id, &seed.name, seed.member_count))
    }
}

fn user_label(user: &users::OrgUserRow) -> String {
    user.email_original.clone().unwrap_or_else(|| user.login.clone())
}

fn user_option(user: &users::OrgUserRow) -> UserRow {
    UserRow {
        id: user.id,
        label: user_label(user),
    }
}

fn is_renamed_in_sp(group: &SpGroup, now: Ts) -> bool {
    let renamed = group
        .sp_name_seen
        .as_deref()
        .is_some_and(|seen| !seen.eq_ignore_ascii_case(&group.name_sent));
    let notice = Duration::from_secs(RENAME_NOTICE_DAYS * 86_400);
    renamed
        && group
            .renamed_since
            .is_some_and(|since| now.is_before(since.plus(notice)))
}

pub fn scope_view(db: &Db, base: &str, connection: &Connection, now: Ts) -> Result<ScopeView> {
    let counts: HashMap<i64, i64> = crate::tenancy::all::<(i64, i64)>(
        db,
        "SELECT group_id, count(*) FROM group_memberships GROUP BY group_id",
        [],
    )?
    .into_iter()
    .collect();
    let count_of = |group_id: i64| counts.get(&group_id).copied().unwrap_or(0);
    let all_groups = groups::find_all(db)?;
    let names: HashMap<i64, &str> = all_groups.iter().map(|g| (g.id, g.name.as_str())).collect();
    let scope_groups = scim::scope_groups_of(db, connection.id)?;
    let sp_groups: HashMap<i64, SpGroup> = scim::sp_groups_of(db, connection.id)?
        .into_iter()
        .map(|g| (g.id, g))
        .collect();
    let mut sources: HashMap<i64, i64> = HashMap::new();
    for target in scope_groups
        .iter()
        .filter(|row| row.sync_group)
        .filter_map(|row| row.sp_group_id)
    {
        *sources.entry(target).or_default() += 1;
    }
    let rows = scope_groups.iter().map(|row| {
        let target = row.sp_group_id.and_then(|id| sp_groups.get(&id));
        GroupRow {
            group_id: row.group_id,
            name: names
                .get(&row.group_id)
                .map_or_else(|| format!("#{}", row.group_id), |n| n.to_string()),
            member_count: count_of(row.group_id),
            sync: row.sync_group,
            sp_name: row.sp_name.clone(),
            target: target.cloned(),
            renamed_in_sp: target.is_some_and(|t| is_renamed_in_sp(t, now)),
            target_sources: row.sp_group_id.map_or(0, |id| sources.get(&id).copied().unwrap_or(0)),
        }
    });
    let in_scope: HashSet<i64> = scope_groups.iter().map(|row| row.group_id).collect();
    let candidate_groups = all_groups
        .iter()
        .filter(|group| !in_scope.contains(&group.id))
        .map(|group| GroupRow::candidate(group.id, &group.name, count_of(group.id)))
        .collect();
    let all_users = users::list_all(db, &users::UserListFilter::default())?;
    let scope_user_ids = scim::scope_user_ids_of(db, connection.id)?;
    let assigned: HashSet<i64> = scope_user_ids.iter().copied().collect();
    let labels: HashMap<i64, String> = all_users.iter().map(|u| (u.id, user_label(u))).collect();
    Ok(ScopeView {
        base: base.to_string(),
        locked: !connection.is_verified(),
        everyone: connection.scope_everyone,
        groups: rows.collect(),
        users: scope_user_ids
            .iter()
            .map(|id| UserRow {
                id: *id,
                label: labels.get(id).cloned().unwrap_or_else(|| format!("#{id}")),
            })
            .collect(),
        candidate_groups,
        candidate_users: all_users
            .iter()
            .filter(|u| !assigned.contains(&u.id))
            .map(user_option)
            .collect(),
        active_user_count: all_users.iter().filter(|u| u.status() == UserStatus::Active).count(),
    })
}

/// Candidates for "Look up a user": the whole directory, scope or no scope.
pub fn tool_users(db: &Db) -> Result<Vec<UserRow>> {
    Ok(users::list_all(db, &users::UserListFilter::default())?
        .iter()
        .map(user_option)
        .collect())
}

// ---- activity --------------------------------------------------------------------------------------------------

pub struct JobView {
    pub id: i64,
    pub kind: String,
    pub user_id: Option<i64>,
    pub subject_label: String,
    pub state: String,
    pub last_error: Option<String>,
    pub run_after: String,
    pub attempt: i64,
    pub inserted_at: String,
    pub last_request: Option<String>,
    pub last_response: Option<String>,
    state_code: JobState,
}

impl JobView {
    pub fn of(job: &scim::Job) -> JobView {
        JobView {
            id: job.id,
            kind: spelled(job.kind.as_str()),
            user_id: job.user_id,
            subject_label: job.subject_label.clone(),
            state: job.state.as_str().to_lowercase(),
            last_error: job.last_error.clone(),
            run_after: job.run_after.to_java_string(),
            attempt: job.attempt,
            inserted_at: job.inserted_at.to_java_string(),
            last_request: job.last_request.as_deref().map(pretty),
            last_response: job.last_response.as_deref().map(pretty),
            state_code: job.state,
        }
    }

    pub fn is_failed(&self) -> bool {
        self.state_code == JobState::Failed
    }

    pub fn is_rejected(&self) -> bool {
        self.state_code == JobState::Rejected
    }

    pub fn is_queued(&self) -> bool {
        self.state_code == JobState::Queued
    }

    pub fn badge_class(&self) -> &'static str {
        match self.state_code {
            JobState::Ok => "text-bg-success",
            JobState::Failed | JobState::Rejected => "text-bg-danger",
            JobState::Skipped => "text-bg-warning",
            _ => "",
        }
    }

    pub fn state_title(&self) -> &'static str {
        match self.state_code {
            JobState::Queued => {
                "Not sent. Waits out the 3-minute cancel window, then the next sync (every 60 s) sends it."
            }
            JobState::Running => "Being sent to the SP right now.",
            JobState::Ok => "Sent and accepted by the SP.",
            JobState::Failed => "The SP or the network refused it; retried with a growing backoff.",
            JobState::Rejected => {
                "The SP refuses this request as built. It will not be retried until you change the configuration and press Retry now."
            }
            JobState::Skipped => "Planned but not sent — disabled in Options, or its subject changed before it ran.",
            JobState::Canceled => "Cancelled before it was sent.",
            JobState::Superseded => "Replaced by a newer job for the same subject.",
        }
    }

    pub fn retry_title(&self) -> &'static str {
        if self.is_rejected() {
            "The SP refused this request as built. Fix the mapping or options first, then re-queue it."
        } else {
            "Retry immediately instead of waiting for the next backoff window."
        }
    }

    pub fn cancel_confirm(&self) -> String {
        let effect = if self.is_failed() {
            "It stops retrying"
        } else {
            "Nothing is sent"
        };
        format!(
            "Cancel {} for {}? {effect}, and provisioning leaves this subject alone for 5 minutes — time to change the scope, mapping or Options behind it. Any change to this connection lifts the pause at once; otherwise the job comes back when the 5 minutes are up.",
            self.kind, self.subject_label
        )
    }
}

pub struct BatchView {
    pub inserted_at: String,
    pub total: i64,
    pub ok: i64,
    pub failing: i64,
    pub waiting: i64,
    pub skipped: i64,
    pub operations: Vec<String>,
}

pub struct RowView {
    pub batch: BatchView,
    pub job: Option<JobView>,
}

pub struct DriftEntry {
    pub external_id: String,
    pub label: String,
}

pub struct Drift {
    pub user_count: i64,
    pub group_count: i64,
    pub users: Vec<DriftEntry>,
    pub groups: Vec<DriftEntry>,
}

pub struct ActivityView {
    pub base: String,
    pub locked: bool,
    pub conn: ConnView,
    pub rows: Vec<RowView>,
    pub paging: TablePage,
    pub sort: Sort,
    pub filter: String,
    pub q: Option<String>,
    pub failing_count: i64,
    pub waiting_count: i64,
    pub scope_user_count: i64,
    pub synced_group_count: i64,
    pub drift: Option<Drift>,
}

impl ActivityView {
    pub fn activity_url(&self) -> String {
        format!("{}/activity", self.base)
    }

    pub fn failing_label(&self) -> String {
        if self.failing_count > 0 {
            format!("Failing ({})", self.failing_count)
        } else {
            "Failing".into()
        }
    }
}

/// The Activity tab's request: which states, an optional piece of the subject label, which page.
pub struct ActivityQuery {
    pub filter: String,
    pub q: Option<String>,
    pub page: i32,
}

impl ActivityQuery {
    pub fn first(filter: &str) -> ActivityQuery {
        ActivityQuery {
            filter: filter.to_string(),
            q: None,
            page: 1,
        }
    }

    fn states(&self) -> &'static [JobState] {
        match self.filter.as_str() {
            // Both need the admin: one is still trying, the other gave up until they change something.
            "failing" => &[JobState::Failed, JobState::Rejected],
            "skipped" => &[JobState::Skipped],
            "ok" => &[JobState::Ok],
            _ => JobState::ALL,
        }
    }

    /// Subject labels are logins and addresses: a longer search cannot match one and only costs a scan.
    fn needle(&self) -> Option<String> {
        let q = self.q.as_deref().map(str::trim).filter(|q| !is_blank(q))?;
        Some(utf16_prefix(q, MAX_SEARCH_LENGTH))
    }
}

fn filter_of<'a>(connection_id: i64, query: &'a ActivityQuery, needle: &'a Option<String>) -> JobFilter<'a> {
    JobFilter {
        connection_id,
        states: query.states(),
        subject_contains: needle.as_deref(),
    }
}

fn batch_view(batch: &JobBatch) -> BatchView {
    BatchView {
        inserted_at: batch.inserted_at.to_java_string(),
        total: batch.total,
        ok: batch.ok,
        failing: batch.failing,
        waiting: batch.waiting,
        skipped: batch.skipped,
        operations: batch.operations.clone(),
    }
}

/// Pages over actions, not subjects: a batch of thousands stays one line until the reader opens it.
pub fn activity_view(db: &Db, base: &str, connection: &Connection, query: &ActivityQuery) -> Result<ActivityView> {
    let needle = query.needle();
    let filter = filter_of(connection.id, query, &needle);
    let paging = TablePage::of(query.page, ACTIVITY_PAGE_SIZE, scim::count_job_batches(db, &filter)?);
    let page = Paging {
        limit: i64::from(ACTIVITY_PAGE_SIZE),
        offset: paging.offset(),
    };
    let batches = scim::list_job_batches(db, &filter, page)?;
    let singles: Vec<Ts> = batches.iter().filter(|b| b.total == 1).map(|b| b.inserted_at).collect();
    let mut by_instant: HashMap<Ts, scim::Job> = HashMap::new();
    if !singles.is_empty() {
        let page = Paging {
            limit: singles.len() as i64,
            offset: 0,
        };
        for job in scim::list_jobs_in_batches(db, &filter, &singles, page)? {
            by_instant.insert(job.inserted_at, job);
        }
    }
    let rows = batches
        .iter()
        .map(|batch| RowView {
            batch: batch_view(batch),
            job: by_instant.get(&batch.inserted_at).map(JobView::of),
        })
        .collect();
    Ok(ActivityView {
        base: base.to_string(),
        locked: !connection.is_verified(),
        conn: ConnView::of(connection),
        rows,
        paging,
        sort: Sort::new("when", SortDir::Desc),
        filter: query.filter.clone(),
        q: query.q.clone(),
        failing_count: scim::count_failing_jobs(db, connection.id)?,
        waiting_count: scim::count_waiting_jobs(db, connection.id)?,
        scope_user_count: scope_user_count(db, connection)?,
        synced_group_count: crate::tenancy::value(
            db,
            "SELECT count(*) FROM scim_scope_groups WHERE connection_id = ?1 AND sync_group = 1",
            [connection.id],
        )?,
        drift: drift(connection),
    })
}

/// Same population the diff engine would resolve, counted in SQL instead of materialized.
fn scope_user_count(db: &Db, connection: &Connection) -> Result<i64> {
    if connection.scope_everyone {
        return crate::tenancy::value(db, "SELECT count(*) FROM users WHERE deleted_at IS NULL", []);
    }
    crate::tenancy::value(
        db,
        "SELECT count(*) FROM users u WHERE u.deleted_at IS NULL AND (
            u.id IN (SELECT user_id FROM scim_scope_users WHERE connection_id = ?1)
            OR u.id IN (SELECT gm.user_id FROM group_memberships gm
                        JOIN scim_scope_groups sg ON sg.group_id = gm.group_id
                        WHERE sg.connection_id = ?1))",
        [connection.id],
    )
}

/// An entry with no externalId cannot be acted on, so it is not worth listing either.
fn drift_entries(nodes: &Json, label_field: &str) -> Vec<DriftEntry> {
    nodes
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|node| {
            let external_id = node["externalId"].as_str().filter(|id| !is_blank(id))?;
            let label = node[label_field].as_str().unwrap_or(external_id);
            Some(DriftEntry {
                external_id: external_id.to_string(),
                label: label.to_string(),
            })
        })
        .collect()
}

fn drift(connection: &Connection) -> Option<Drift> {
    let root: Json = serde_json::from_str(connection.drift_summary.as_deref()?).ok()?;
    Some(Drift {
        user_count: root["userCount"].as_i64().unwrap_or(0),
        group_count: root["groupCount"].as_i64().unwrap_or(0),
        users: drift_entries(&root["users"], "userName"),
        groups: drift_entries(&root["groups"], "displayName"),
    })
}

/// The jobs behind one batch, filtered exactly as the page that showed it.
pub fn batch_jobs(db: &Db, connection: &Connection, inserted_at: Ts, query: &ActivityQuery) -> Result<Vec<JobView>> {
    let needle = query.needle();
    let filter = filter_of(connection.id, query, &needle);
    let page = Paging {
        limit: MAX_EXPANDED_JOBS as i64,
        offset: 0,
    };
    Ok(scim::list_jobs_in_batches(db, &filter, &[inserted_at], page)?
        .iter()
        .map(JobView::of)
        .collect())
}

// ---- the peek behind an Activity subject -----------------------------------------------------------------------

pub enum SubjectStatus {
    InSync,
    Pending,
    Deactivated,
    OutOfScope,
    NotProvisioned,
}

impl SubjectStatus {
    pub fn label(&self) -> &'static str {
        match self {
            SubjectStatus::InSync => "in sync",
            SubjectStatus::Pending => "pending",
            SubjectStatus::Deactivated => "deactivated",
            SubjectStatus::OutOfScope => "out of scope",
            SubjectStatus::NotProvisioned => "not provisioned",
        }
    }

    pub fn badge_class(&self) -> &'static str {
        match self {
            SubjectStatus::InSync => "text-bg-success",
            SubjectStatus::Pending => "",
            _ => "text-bg-warning",
        }
    }
}

pub struct SubjectAttribute {
    pub path: String,
    value: Option<String>,
    pub source: Option<String>,
}

impl SubjectAttribute {
    pub fn is_empty(&self) -> bool {
        self.value.as_deref().is_none_or(is_blank)
    }

    pub fn value(&self) -> &str {
        self.value.as_deref().unwrap_or_default()
    }
}

pub struct LastOperation {
    pub operation: String,
    pub at: String,
    pub state: String,
}

pub struct SubjectState {
    pub subject: String,
    pub status: SubjectStatus,
    pub external_id: Option<String>,
    pub matched_by: String,
    pub in_scope_via: String,
    pub last_operation: Option<LastOperation>,
    pub attributes: Vec<SubjectAttribute>,
}

/// The peek behind an Activity subject, from our own records only: the attribute list is exactly what the next
/// push would carry.
pub fn subject_state(db: &Db, connection: &Connection, user_id: i64, subject: &str) -> Result<SubjectState> {
    let input = scim::load_diff_input_for_user(db, connection, user_id)?;
    let snapshot = input.users_in_scope.iter().find(|user| user.user_id == user_id);
    let entry = scim::external_user_of(db, connection.id, user_id)?;
    let status = match (&entry, snapshot) {
        (None, None) => SubjectStatus::OutOfScope,
        (None, Some(_)) => SubjectStatus::NotProvisioned,
        (Some(entry), _) if entry.deactivated_at.is_some() => SubjectStatus::Deactivated,
        // Still linked to an SP account but no longer in scope: a deprovision is due.
        (Some(_), None) => SubjectStatus::OutOfScope,
        (Some(entry), Some(snapshot)) => {
            let current = scim::hash_of(snapshot, &input.mappings, connection.username_source)?;
            if entry.last_sent_hash.as_deref() == Some(current.as_str()) {
                SubjectStatus::InSync
            } else {
                SubjectStatus::Pending
            }
        }
    };
    let matched_by = match &entry {
        Some(entry) if !entry.external_id.is_empty() => format!(
            "userName ({}) on first sync · addressed by external ID ever since",
            connection.username_source.as_str().to_lowercase()
        ),
        _ => "Not matched yet — the first push looks the account up by userName".to_string(),
    };
    let mut attributes = vec![SubjectAttribute {
        path: "userName".into(),
        value: snapshot.and_then(|user| scim::resolved_user_name(user, connection.username_source)),
        source: None,
    }];
    for mapping in &input.mappings {
        attributes.push(SubjectAttribute {
            path: mapping.scim_path.clone(),
            value: snapshot.and_then(|user| user.attributes.get(&mapping.idp_attribute).cloned()),
            source: Some(mapping.idp_attribute.clone()),
        });
    }
    attributes.push(SubjectAttribute {
        path: "active".into(),
        value: Some("true".into()),
        source: None,
    });
    Ok(SubjectState {
        subject: subject.to_string(),
        status,
        external_id: entry.map(|entry| entry.external_id),
        matched_by,
        in_scope_via: in_scope_via(db, connection, user_id)?,
        last_operation: scim::latest_job_of_user(db, connection.id, user_id)?.map(|job| LastOperation {
            operation: spelled(job.kind.as_str()),
            at: job.inserted_at.to_java_string(),
            state: job.state.as_str().to_lowercase(),
        }),
        attributes,
    })
}

/// Named the way the Scope tab names it, so the two agree on why someone is provisioned.
fn in_scope_via(db: &Db, connection: &Connection, user_id: i64) -> Result<String> {
    if connection.scope_everyone {
        return Ok("Everyone in this organization".into());
    }
    if scim::scope_user_ids_of(db, connection.id)?.contains(&user_id) {
        return Ok("Assigned directly".into());
    }
    let names = crate::tenancy::all::<(String,)>(
        db,
        "SELECT g.name FROM groups g
         JOIN scim_scope_groups sg ON sg.group_id = g.id
         JOIN group_memberships gm ON gm.group_id = g.id
         WHERE sg.connection_id = ?1 AND gm.user_id = ?2
         ORDER BY g.name",
        [connection.id, user_id],
    )?;
    if names.is_empty() {
        return Ok("Not in scope".into());
    }
    let names: Vec<String> = names.into_iter().map(|(name,)| name).collect();
    Ok(format!("Group {}", names.join(", ")))
}

// ---- group peek, SP group details, impact ----------------------------------------------------------------------

pub struct GroupPeek {
    pub group: Group,
    pub members: Vec<String>,
    pub member_count: usize,
    pub provisioning: String,
}

impl GroupPeek {
    pub fn description(&self) -> Option<&str> {
        self.group.description.as_deref().filter(|d| !is_blank(d))
    }

    pub fn hidden_members(&self) -> usize {
        self.member_count - self.members.len()
    }
}

pub fn group_peek(db: &Db, connection: &Connection, group_id: i64) -> Result<GroupPeek> {
    let group = groups::find_by_id(db, group_id)?
        .ok_or_else(|| crate::domain::Refusal::NotFound(format!("Unknown group: id={group_id}")))?;
    let members = groups::members_of(db, group_id)?;
    let row = scim::scope_groups_of(db, connection.id)?
        .into_iter()
        .find(|row| row.group_id == group_id);
    let provisioning = match row {
        None => "Not in scope".to_string(),
        Some(row) if !row.sync_group => {
            "Members only — the users are provisioned, no group is created in the SP".into()
        }
        Some(row) => {
            let target = row
                .sp_group_id
                .map(|id| scim::sp_group_by_id(db, id))
                .transpose()?
                .flatten();
            match target {
                None => format!(
                    "Group + members → {} (SP group not created yet)",
                    row.sp_name.as_deref().unwrap_or(&group.name)
                ),
                Some(target) => {
                    let origin = if target.origin == scim::Origin::Linked {
                        "linked"
                    } else {
                        "created by the IdP"
                    };
                    format!("Group + members → {} (SP group {origin})", target.name_sent)
                }
            }
        }
    };
    Ok(GroupPeek {
        member_count: members.len(),
        members: members
            .iter()
            .take(PEEK_MEMBERS)
            .map(|m| m.email_original.clone().unwrap_or_else(|| m.login.clone()))
            .collect(),
        group,
        provisioning,
    })
}

pub struct SpGroupView {
    pub id: i64,
    pub external_id: String,
    pub name_sent: String,
    pub sp_name_seen: Option<String>,
    pub seen_at: String,
    pub renamed_since: Option<String>,
    pub missing_since: Option<String>,
    pub linked: bool,
    pub renamed: bool,
    pub awaits_first_push: bool,
    pub notice_days: u64,
    pub sources: Vec<String>,
    pub member_count: i64,
}

impl SpGroupView {
    pub fn of(details: &SpGroupDetails) -> SpGroupView {
        let group = &details.group;
        SpGroupView {
            id: group.id,
            external_id: group.external_id.clone(),
            name_sent: group.name_sent.clone(),
            sp_name_seen: group.sp_name_seen.clone(),
            seen_at: group.seen_at.map(Ts::to_java_string).unwrap_or_default(),
            renamed_since: group.renamed_since.map(Ts::to_java_string),
            missing_since: group.missing_since.map(Ts::to_java_string),
            linked: group.origin == scim::Origin::Linked,
            renamed: group
                .sp_name_seen
                .as_deref()
                .is_some_and(|seen| !seen.eq_ignore_ascii_case(&group.name_sent)),
            awaits_first_push: group.members_hash.is_none(),
            notice_days: RENAME_NOTICE_DAYS,
            sources: details.sources.clone(),
            member_count: details.member_count,
        }
    }

    pub fn seen_name(&self) -> &str {
        self.sp_name_seen.as_deref().unwrap_or_default()
    }
}

pub struct Impact {
    pub user_creates: usize,
    pub user_updates: usize,
    pub user_deactivates: usize,
    pub user_deletes: usize,
    pub group_creates: usize,
    pub group_updates: usize,
    pub group_deletes: usize,
    pub queued: usize,
    pub skip_reasons: Vec<String>,
    pub is_config_only: bool,
}

impl Impact {
    pub fn of(preview: &ImpactPreview) -> Impact {
        Impact {
            user_creates: preview.count(JobKind::UserCreate),
            user_updates: preview.count(JobKind::UserUpdate),
            user_deactivates: preview.count(JobKind::UserDeactivate),
            user_deletes: preview.count(JobKind::UserDelete),
            group_creates: preview.count(JobKind::GroupCreate),
            group_updates: preview.count(JobKind::GroupUpdate),
            group_deletes: preview.count(JobKind::GroupDelete),
            queued: preview.queued(),
            skip_reasons: preview.skip_reasons.clone(),
            is_config_only: preview.is_config_only(),
        }
    }
}

pub struct MappingImpactView {
    pub ops: Impact,
    pub retiring: Vec<String>,
}

impl MappingImpactView {
    pub fn of(impact: &MappingImpact) -> MappingImpactView {
        MappingImpactView {
            ops: Impact::of(&impact.ops),
            retiring: impact.retiring.clone(),
        }
    }

    pub fn is_no_op(&self) -> bool {
        self.ops.is_config_only && self.retiring.is_empty()
    }
}

pub struct NoticeView {
    pub text: String,
    level: Level,
}

impl NoticeView {
    pub fn is_danger(&self) -> bool {
        self.level == Level::Danger
    }

    pub fn is_warn(&self) -> bool {
        self.level == Level::Warn
    }
}

pub struct ScopeImpactView {
    pub preview: Impact,
    pub notices: Vec<NoticeView>,
}

impl ScopeImpactView {
    pub fn of(impact: &ScopeImpact) -> ScopeImpactView {
        let notice = |n: &Notice| NoticeView {
            text: n.text.clone(),
            level: n.level,
        };
        ScopeImpactView {
            preview: Impact::of(&impact.preview),
            notices: impact.notices.iter().map(notice).collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn should_split_every_exchange_and_mark_only_the_failing_step() {
        // given
        let transcript = "GET https://sp.example.com/scim/v2/ServiceProviderConfig → HTTP 200 (184 ms)\n\
            < {\"patch\":{\"supported\":true}}\n\
            POST https://sp.example.com/scim/v2/Users → HTTP 201 (210 ms)\n\
            > {\"userName\":\"scim-test-7f3a@acme.invalid\"}\n\
            < {\"id\":\"9f1b2c\"}\n\
            GET https://sp.example.com/scim/v2/Users/9f1b2c → HTTP 404 (12 ms)\n\
            < {\"status\":404}";
        // when
        let exchanges = parse_transcript(transcript);
        // then
        assert_eq!(exchanges.len(), 3);
        assert_eq!(
            exchanges[0].call,
            "GET https://sp.example.com/scim/v2/ServiceProviderConfig"
        );
        assert_eq!(exchanges[0].outcome.as_deref(), Some("HTTP 200"));
        assert_eq!(exchanges[0].elapsed.as_deref(), Some("184 ms"));
        assert_eq!(exchanges[0].request, None);
        assert!(
            exchanges[0]
                .response
                .as_deref()
                .unwrap()
                .contains("\"supported\" : true")
        );
        assert!(
            exchanges[1]
                .request
                .as_deref()
                .unwrap()
                .contains("scim-test-7f3a@acme.invalid")
        );
        assert!(exchanges[2].response.as_deref().unwrap().contains("\"status\" : 404"));
        assert_eq!(
            exchanges.iter().map(Exchange::failed).collect::<Vec<_>>(),
            [false, false, true]
        );
    }

    #[test]
    fn should_mark_a_timeout_and_a_blocked_request_as_failed() {
        // given
        let transcript = "GET https://sp.example.com/scim/v2/Users → timed out: request timed out after 10 s (10004 ms)\n\
            POST http://169.254.169.254/scim/v2/Users → blocked before sending: link-local address";
        // when
        let exchanges = parse_transcript(transcript);
        // then
        assert_eq!(exchanges.iter().map(Exchange::failed).collect::<Vec<_>>(), [true, true]);
        assert_eq!(
            exchanges[0].outcome.as_deref(),
            Some("timed out: request timed out after 10 s")
        );
        assert_eq!(
            exchanges[1].outcome.as_deref(),
            Some("blocked before sending: link-local address")
        );
        assert_eq!(exchanges[1].elapsed, None);
    }

    #[test]
    fn should_keep_a_free_text_fallback_visible_without_marking_it_failed() {
        // given
        let transcript = "GET https://sp.example.com/scim/v2/ServiceProviderConfig → OK\nPATCH supported";
        // when
        let exchanges = parse_transcript(transcript);
        // then
        assert_eq!(exchanges.len(), 2);
        assert_eq!(exchanges[1].call, "PATCH supported");
        assert_eq!(exchanges[1].outcome, None);
        assert!(!exchanges[1].failed());
    }

    #[test]
    fn should_leave_a_non_json_body_untouched_and_return_nothing_for_a_blank_transcript() {
        // given
        let transcript = "GET https://sp.example.com/scim/v2/Users → HTTP 502 (5 ms)\n< <html>bad gateway</html>";
        // when
        let exchanges = parse_transcript(transcript);
        // then
        assert_eq!(exchanges[0].response.as_deref(), Some("<html>bad gateway</html>"));
        assert!(exchanges[0].failed());
        assert!(parse_transcript("  ").is_empty());
    }

    #[test]
    fn should_print_json_as_jackson_does() {
        // given
        let body = r#"{"a":[1,2],"b":{},"c":[],"d":{"e":[{"f":null}]}}"#;
        // when
        let printed = pretty(body);
        // then
        let java = "{\n  \"a\" : [ 1, 2 ],\n  \"b\" : { },\n  \"c\" : [ ],\n  \"d\" : {\n    \"e\" : [ {\n      \"f\" : null\n    } ]\n  }\n}";
        assert_eq!(printed, java);
    }
}

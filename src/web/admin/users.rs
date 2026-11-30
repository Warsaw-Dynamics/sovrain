//! The users pages: list, CSV export, bulk invite, one user (profile, attributes, group memberships, reset and
//! invite links, suspend / restore / remove) and the user search of the group pickers. Java:
//! web/admin/{UsersAdminController, UserGroupsAdminController, InviteBodyLimitFilter, Invite*, UserDetailView,
//! UsersCsv, ResendNotice}.
//!
//! Also here, for the other admin files: [`Params`] (a urlencoded or multipart form read the way the servlet
//! API did) and [`refused`] (a domain refusal as an HTTP error).

use anyhow::Context;
use askama::Template;
use axum::Router;
use axum::extract::{DefaultBodyLimit, FromRequest, Multipart, Path, Query, Request, State};
use axum::http::{HeaderMap, StatusCode, Version, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};

use super::{refused, with_admin_nav};
use crate::crypto;
use crate::domain::accounts::{self, RequestMeta, User, UserStatus};
use crate::domain::attributes::{self, AttributeDefinition, Profile, ProfileUpdate};
use crate::domain::groups::{self, BuiltinKind, Group};
use crate::domain::invites::{
    self, EntryKind, EntryStatus, InviteBatchOutcome, InviteEntries, InviteEntry, InviteOutcome,
};
use crate::domain::users::{
    self, AdminResetRequest, AdminResetScope, InviteMail, MailStatus, OrgUserRow, ResetDelivery, UserListFilter,
    UserSort, UserStatusCounts,
};
use crate::domain::{PICKER_LIMIT, Refusal, refusal_of, require_search_text};
use crate::mail::{self, MailResult, MailType};
use crate::web::page::{Page, Sort, SortDir, TablePage, filters};
use crate::web::{
    Admin, AppState, Edge, Error, Fresh, Htmx, OrgCtx, no_leak, parse_urlencoded, redirect, render, toast,
};

const PAGE_SIZE: i32 = 25;
const SORT_KEYS: [&str; 3] = ["email", "name", "created"];
const TEXT_TOO_LARGE: &str = "The pasted text was not read: it is over 1 MB or has a line longer than 64 KB.";
const NAMES_IN_TOAST: usize = 5;

pub fn routes() -> Router<AppState> {
    let uploads = DefaultBodyLimit::disable();
    Router::new()
        .route("/admin/users", get(list))
        .route("/admin/users.csv", get(export_csv))
        .route("/admin/users/search", get(search))
        .route("/admin/users/resend-invites", post(resend_pending_invites))
        .route("/admin/users/invite", get(invite_form).post(invite).layer(uploads))
        .route("/admin/users/invite/start", post(invite_start))
        .route("/admin/users/invite/entries", post(invite_entries).layer(uploads))
        .route("/admin/users/{id}", get(detail))
        .route("/admin/users/{id}/resend-invite", post(resend_invite))
        .route("/admin/users/{id}/invite-link", post(new_invite_link))
        .route("/admin/users/{id}/reset-link", post(new_reset_link))
        .route("/admin/users/{id}/reset-link/send", post(send_reset_link))
        .route("/admin/users/{id}/profile", post(save_profile))
        .route(
            "/admin/users/{id}/attributes",
            get(attributes_fragment).post(save_attributes),
        )
        .route("/admin/users/{id}/suspend", post(suspend))
        .route("/admin/users/{id}/restore", post(restore))
        .route("/admin/users/{id}/remove", post(remove))
        .route("/admin/users/{id}/groups/add", post(add_to_groups))
        .route("/admin/users/{id}/groups/{group_id}/remove", post(remove_from_group))
}

// ---- shared with the other admin files ---------------------------------------------------------------------------

/// An uploaded file part.
pub struct Upload {
    pub field: String,
    pub filename: String,
    pub bytes: Vec<u8>,
}

/// The parameters of a request: query string first, then a urlencoded or multipart body, as the servlet API
/// merged them.
pub struct Params {
    fields: Vec<(String, String)>,
    pub files: Vec<Upload>,
}

impl Params {
    pub fn get(&self, name: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }

    pub fn text(&self, name: &str) -> &str {
        self.get(name).unwrap_or_default()
    }

    pub fn all(&self, name: &str) -> Vec<String> {
        self.fields
            .iter()
            .filter(|(key, _)| key == name)
            .map(|(_, value)| value.clone())
            .collect()
    }

    /// Spring's boolean binding: `true`, `on`, `yes` and `1` are true; absent or anything else is false.
    pub fn flag(&self, name: &str) -> bool {
        self.get(name)
            .is_some_and(|value| ["true", "on", "yes", "1"].contains(&value.to_lowercase().as_str()))
    }

    /// `None` when absent or empty; a value that is not a number is a 400, as in Spring.
    pub fn number<T: std::str::FromStr>(&self, name: &str) -> Result<Option<T>, Error> {
        self.get(name)
            .filter(|value| !value.is_empty())
            .map(str::parse)
            .transpose()
            .map_err(|_| Error::status(StatusCode::BAD_REQUEST))
    }

    pub fn file(&self, field: &str) -> Option<&Upload> {
        self.files
            .iter()
            .find(|upload| upload.field == field && !upload.bytes.is_empty())
    }
}

impl FromRequest<AppState> for Params {
    type Rejection = Error;

    async fn from_request(request: Request, _app: &AppState) -> Result<Params, Error> {
        let bad_request = |_| Error::status(StatusCode::BAD_REQUEST);
        let mut fields = parse_urlencoded(request.uri().query().unwrap_or_default().as_bytes());
        let kind = request
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_lowercase();
        let mut files = Vec::new();
        if kind.starts_with("multipart/form-data") {
            let mut parts = Multipart::from_request(request, &())
                .await
                .map_err(|error| bad_request(error.to_string()))?;
            while let Some(part) = parts
                .next_field()
                .await
                .map_err(|error| bad_request(error.to_string()))?
            {
                let (name, filename) = (
                    part.name().unwrap_or_default().to_string(),
                    part.file_name().map(str::to_string),
                );
                match filename {
                    Some(filename) => {
                        let bytes = part
                            .bytes()
                            .await
                            .map_err(|error| bad_request(error.to_string()))?
                            .to_vec();
                        files.push(Upload {
                            field: name,
                            filename,
                            bytes,
                        });
                    }
                    None => fields.push((name, part.text().await.map_err(|error| bad_request(error.to_string()))?)),
                }
            }
        } else if kind.starts_with("application/x-www-form-urlencoded") {
            // The chain buffered the body under the route's limit (`LARGE_FORMS`) before any handler ran.
            let body = axum::body::to_bytes(request.into_body(), usize::MAX)
                .await
                .map_err(|error| bad_request(error.to_string()))?;
            fields.extend(parse_urlencoded(&body));
        }
        Ok(Params { fields, files })
    }
}

pub(super) fn with_status(status: StatusCode, response: Result<Response, Error>) -> Result<Response, Error> {
    let mut response = response?;
    *response.status_mut() = status;
    Ok(response)
}

fn toasted(trigger: String, response: Result<Response, Error>) -> Result<Response, Error> {
    let mut response = response?;
    response
        .headers_mut()
        .insert("hx-trigger", trigger.parse().context("a toast header")?);
    Ok(response)
}

fn int_or(raw: Option<&String>, default: i32) -> i32 {
    raw.and_then(|text| text.trim().parse().ok()).unwrap_or(default)
}

// ---- the list ----------------------------------------------------------------------------------------------------

/// One row of the users table; the newest invitation mail is what the status cell notes.
pub struct UserRow {
    pub id: i64,
    pub avatar_path: String,
    pub email: String,
    pub role_label: &'static str,
    pub display_name: Option<String>,
    pub status: UserStatus,
    pub created: String,
    has_email: bool,
    invite: Option<InviteMail>,
}

impl UserRow {
    fn of(row: &OrgUserRow, invite: Option<InviteMail>) -> UserRow {
        UserRow {
            id: row.id,
            avatar_path: row.avatar_path.clone(),
            email: row.email().to_string(),
            role_label: row.role_label(),
            display_name: row.display_name.clone(),
            status: row.status(),
            created: row.inserted_at.to_java_string()[..10].to_string(),
            has_email: row.email_original.is_some(),
            invite,
        }
    }

    fn pending_invite(&self) -> Option<&InviteMail> {
        (self.status == UserStatus::Invited)
            .then_some(self.invite.as_ref())
            .flatten()
    }

    pub fn is_link_only(&self) -> bool {
        self.status == UserStatus::Invited && !self.has_email
    }

    pub fn invite_was_sent(&self) -> bool {
        self.pending_invite().is_some_and(InviteMail::is_sent)
    }

    pub fn invite_failed(&self) -> bool {
        self.pending_invite().is_some_and(InviteMail::is_failed)
    }

    pub fn invite_held_back(&self) -> bool {
        self.pending_invite().is_some()
    }

    pub fn invite_sent_at(&self) -> String {
        self.pending_invite().map(InviteMail::sent_at_short).unwrap_or_default()
    }

    pub fn invite_reason(&self) -> &str {
        self.pending_invite().map_or("", |invite| invite.reason.as_str())
    }

    pub fn can_resend(&self) -> bool {
        self.status == UserStatus::Invited && self.has_email
    }
}

/// The badge of a status, as the user and group-member tables print it.
pub fn status_badge(status: &UserStatus) -> &'static str {
    match status {
        UserStatus::Active => r#"<span class="badge text-bg-success">active</span>"#,
        UserStatus::Suspended => r#"<span class="badge text-bg-danger">suspended</span>"#,
        UserStatus::Invited => r#"<span class="badge">invited</span>"#,
    }
}

/// The banner after "Resend pending invites", rebuilt from the redirect's query.
pub struct ResendNotice {
    pub text: String,
    pub alert_class: &'static str,
}

impl ResendNotice {
    fn of(resent: Option<i32>, not_sent: Option<i32>, limit: bool) -> Option<ResendNotice> {
        if limit {
            return Some(ResendNotice {
                text: users::INVITE_MAIL_LIMIT_REACHED.to_string(),
                alert_class: "alert-danger",
            });
        }
        let (resent, missed) = (resent?, not_sent.unwrap_or(0));
        let text = format!(
            "Resent {resent} invites: {} handed to the relay, {missed} not sent.",
            resent - missed
        );
        Some(match missed {
            0 => ResendNotice {
                text,
                alert_class: "alert-success",
            },
            _ => ResendNotice {
                text: text + " Their rows are marked below.",
                alert_class: "alert-warning",
            },
        })
    }
}

#[derive(Template)]
#[template(path = "admin/users.html")]
struct UsersPage {
    page: Page,
    counts: UserStatusCounts,
    filter_q: String,
    filter_status: String,
    sort: Sort,
    paging: TablePage,
    rows: Vec<UserRow>,
    pending_email_invites: i64,
    notice: Option<ResendNotice>,
}

#[derive(Template)]
#[template(path = "admin/users-region.html")]
struct UsersRegion {
    rows: Vec<UserRow>,
    sort: Sort,
    paging: TablePage,
}

#[derive(Deserialize, Default)]
struct ListQuery {
    q: Option<String>,
    status: Option<String>,
    sort: Option<String>,
    dir: Option<String>,
    page: Option<String>,
    resent: Option<String>,
    #[serde(rename = "notSent")]
    not_sent: Option<String>,
    limit: Option<String>,
}

fn order_of(sort: &Sort) -> (UserSort, users::Direction) {
    let key = UserSort::parse(sort.key()).unwrap_or(UserSort::Email);
    (
        key,
        if sort.dir() == SortDir::Asc {
            users::Direction::Ascending
        } else {
            users::Direction::Descending
        },
    )
}

async fn list(
    org: OrgCtx,
    State(app): State<AppState>,
    _admin: Admin,
    Htmx(htmx): Htmx,
    page: Page,
    Query(query): Query<ListQuery>,
) -> Result<Response, Error> {
    let filter = UserListFilter::parse(query.q.as_deref(), query.status.as_deref());
    let sort = Sort::of(
        query.sort.as_deref(),
        query.dir.as_deref(),
        &SORT_KEYS,
        Sort::new("email", SortDir::Asc),
    );
    let requested = int_or(query.page.as_ref(), 1);
    let (shown, order) = (filter.clone(), order_of(&sort));
    let (counts, paging, rows, pending) = org
        .read(move |db| {
            let counts = users::status_counts(db)?;
            let paging = TablePage::of(requested, PAGE_SIZE, users::count(db, &filter)?);
            let slice = users::Slice {
                limit: i64::from(PAGE_SIZE),
                offset: paging.offset(),
            };
            let rows = users::list(db, &filter, order, slice)?;
            let mails = users::last_invite_mails_of(db, &rows)?;
            let rows = rows
                .iter()
                .map(|row| UserRow::of(row, mails.get(&row.id).cloned()))
                .collect();
            Ok((counts, paging, rows, users::pending_email_invites(db)?.len() as i64))
        })
        .await?;
    if htmx {
        return render(&UsersRegion { rows, sort, paging });
    }
    render(&UsersPage {
        page: with_admin_nav(page, &org, app.now()).await?,
        counts,
        filter_q: shown.q.unwrap_or_default(),
        filter_status: shown.status.unwrap_or_default().to_string(),
        sort,
        paging,
        rows,
        pending_email_invites: pending,
        notice: ResendNotice::of(
            query.resent.as_ref().and_then(|text| text.trim().parse().ok()),
            query.not_sent.as_ref().and_then(|text| text.trim().parse().ok()),
            query.limit.is_some(),
        ),
    })
}

// ---- CSV ---------------------------------------------------------------------------------------------------------

/// A spreadsheet runs a cell starting with = + - @ as a formula; a leading apostrophe makes it text.
fn csv_cell(value: &str) -> String {
    let neutral = if value.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        format!("'{value}")
    } else {
        value.to_string()
    };
    format!("\"{}\"", neutral.replace('"', "\"\""))
}

fn csv(rows: &[OrgUserRow]) -> String {
    let mut out = String::from("Email,Name,Role,Status,Invited\r\n");
    for row in rows {
        let invited = row.invited_at.map(|at| at.to_java_string()).unwrap_or_default();
        let cells = [
            row.email(),
            row.display_name.as_deref().unwrap_or_default(),
            row.role_label(),
            row.status().name(),
            &invited,
        ];
        out += &cells.map(csv_cell).join(",");
        out += "\r\n";
    }
    out
}

#[derive(Deserialize)]
struct FilterQuery {
    q: Option<String>,
    status: Option<String>,
}

async fn export_csv(org: OrgCtx, _admin: Admin, Query(query): Query<FilterQuery>) -> Result<Response, Error> {
    let filter = UserListFilter::parse(query.q.as_deref(), query.status.as_deref());
    let rows = org.read(move |db| users::list_all(db, &filter)).await?;
    let headers = [
        (header::CONTENT_TYPE, "text/csv; charset=UTF-8"),
        (header::CONTENT_DISPOSITION, "attachment; filename=\"users.csv\""),
    ];
    Ok((headers, csv(&rows)).into_response())
}

// ---- the invite pages ----------------------------------------------------------------------------------------------

pub struct InviteRow {
    pub index: usize,
    pub key: String,
    pub value: String,
    pub name: String,
    pub kind: &'static str,
    pub status_label: &'static str,
    pub badge_class: &'static str,
    pub reason: String,
}

impl InviteRow {
    pub fn has_reason(&self) -> bool {
        !self.reason.is_empty()
    }
}

/// The bulk-invite list as the form renders it.
pub struct InviteFormView {
    pub rows: Vec<InviteRow>,
    pub ready_count: usize,
    pub email_count: usize,
    pub login_count: usize,
    pub not_added: usize,
    pub notice: String,
}

fn kind_name(kind: EntryKind) -> &'static str {
    match kind {
        EntryKind::Email => "email",
        EntryKind::Login => "login",
    }
}

impl InviteFormView {
    pub fn empty() -> InviteFormView {
        InviteFormView::of(&InviteEntries::default())
    }

    fn of(entries: &InviteEntries) -> InviteFormView {
        let ready = entries.entries.iter().filter(|entry| entry.is_ready()).count();
        let emails = entries.email_count();
        InviteFormView {
            rows: entries
                .entries
                .iter()
                .enumerate()
                .map(|(index, entry)| InviteFormView::row(index, entry))
                .collect(),
            ready_count: ready,
            email_count: emails,
            login_count: ready - emails,
            not_added: entries.not_added,
            notice: String::new(),
        }
    }

    fn row(index: usize, entry: &InviteEntry) -> InviteRow {
        let (status_label, badge_class) = match entry.status {
            EntryStatus::Ready => ("ready", "text-bg-success"),
            EntryStatus::Exists => ("exists", "text-bg-warning"),
            EntryStatus::Invalid => ("invalid", "text-bg-danger"),
        };
        InviteRow {
            index,
            // Names the row's fields by its address, so focus stays on them when rows above move.
            key: crypto::hex(&crypto::sha256(entry.canonical().as_bytes())[..8]),
            value: entry.value.clone(),
            name: entry.name.clone(),
            kind: kind_name(entry.kind),
            status_label,
            badge_class,
            reason: entry.reason.clone(),
        }
    }

    fn with_notice(self, notice: &str) -> InviteFormView {
        InviteFormView {
            notice: notice.to_string(),
            ..self
        }
    }

    pub fn has_notice(&self) -> bool {
        !self.notice.is_empty()
    }

    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    pub fn has_nothing_ready(&self) -> bool {
        self.ready_count == 0
    }

    pub fn has_problems(&self) -> bool {
        self.ready_count < self.rows.len()
    }
}

pub struct ResultRow {
    pub value: String,
    pub name: String,
    pub kind: &'static str,
    pub label: &'static str,
    pub badge_class: &'static str,
    pub reason: String,
    pub user_href: String,
    pub link: String,
}

impl ResultRow {
    pub fn has_reason(&self) -> bool {
        !self.reason.is_empty()
    }

    pub fn has_link(&self) -> bool {
        !self.link.is_empty()
    }

    pub fn has_user(&self) -> bool {
        !self.user_href.is_empty()
    }
}

/// One row per bulk-invite entry, plus the text behind "Copy all links".
pub struct InviteResultsView {
    pub rows: Vec<ResultRow>,
    pub emailed: usize,
    pub created: usize,
    pub failed: usize,
    pub skipped: usize,
    pub all_links: String,
}

impl InviteResultsView {
    pub fn has_links(&self) -> bool {
        self.created > 0
    }
}

/// How many invited people joined the group of a group page's invite; `problem` says why nobody could.
pub struct Joined {
    pub group: Group,
    pub count: usize,
    pub problem: String,
}

#[derive(Template)]
#[template(path = "admin/invite-form.html")]
struct InviteFormFragment {
    csrf_token: String,
    form: InviteFormView,
    group: Option<Group>,
}

#[derive(Template)]
#[template(path = "admin/invite-results.html")]
struct InviteResultsFragment {
    results: InviteResultsView,
    joined: Option<Joined>,
}

/// Refuses an oversized bulk-invite post before its body is read: the multipart limit of the chain is sized for
/// backups. htmx keeps the panel and shows a toast.
pub fn oversized_invite(request: &Request) -> Option<Response> {
    const MAX_BYTES: u64 = 1024 * 1024 + 4 * 1024 * 1024 + 1024 * 1024;
    if !request.uri().path().starts_with("/admin/users/invite") {
        return None;
    }
    let headers = request.headers();
    let length = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|text| text.parse::<u64>().ok());
    let multipart = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|kind| kind.to_lowercase().starts_with("multipart/"));
    let streamed = headers.contains_key(header::TRANSFER_ENCODING) || request.version() == Version::HTTP_2;
    match length {
        Some(length) if length > MAX_BYTES => Some(upload_refused(
            headers,
            StatusCode::PAYLOAD_TOO_LARGE,
            "The upload is larger than 6 MB.",
        )),
        None if multipart && streamed => Some(upload_refused(
            headers,
            StatusCode::LENGTH_REQUIRED,
            "The upload has no Content-Length.",
        )),
        _ => None,
    }
}

fn upload_refused(headers: &HeaderMap, status: StatusCode, message: &str) -> Response {
    if headers.contains_key("hx-request") {
        return (
            status,
            [
                ("hx-reswap", "none".to_string()),
                ("hx-trigger", toast::error("Upload refused", message)),
            ],
        )
            .into_response();
    }
    (
        status,
        [(header::CONTENT_TYPE, "text/plain;charset=UTF-8")],
        message.to_string(),
    )
        .into_response()
}

const CP1250: &str = "€\u{fffd}‚\u{fffd}„…†‡\u{fffd}‰Š‹ŚŤŽŹ\u{fffd}‘’“”•–—\u{fffd}™š›śťžź\u{a0}ˇ˘Ł¤Ą¦§¨©Ş«¬\u{ad}®Ż°±˛ł´µ¶·¸ąş»Ľ˝ľżŔÁÂĂÄĹĆÇČÉĘËĚÍÎĎĐŃŇÓÔŐÖ×ŘŮÚŰÜÝŢßŕáâăäĺćçčéęëěíîďđńňóôőö÷řůúűüýţ˙";

/// UTF-16 when the bytes start with its byte order mark, UTF-8 when they are valid UTF-8, else windows-1250
/// (Excel with a Polish locale saves "CSV" in the ANSI code page).
fn decode(bytes: &[u8]) -> String {
    let utf16 = |units: &[u8], big: bool| {
        let units: Vec<u16> = units
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| {
                if big {
                    u16::from_be_bytes([pair[0], pair[1]])
                } else {
                    u16::from_le_bytes([pair[0], pair[1]])
                }
            })
            .collect();
        String::from_utf16_lossy(&units)
    };
    match bytes {
        [0xFF, 0xFE, rest @ ..] => utf16(rest, false),
        [0xFE, 0xFF, rest @ ..] => utf16(rest, true),
        _ => String::from_utf8(bytes.to_vec()).unwrap_or_else(|_| {
            let table: Vec<char> = CP1250.chars().collect();
            bytes
                .iter()
                .map(|byte| {
                    if *byte < 0x80 {
                        char::from(*byte)
                    } else {
                        table[usize::from(*byte) - 0x80]
                    }
                })
                .collect()
        }),
    }
}

/// The contact file picked on the invite form: its text, or why it was not read.
struct InviteUpload {
    content: String,
    notice: String,
}

impl InviteUpload {
    fn read(file: Option<&Upload>) -> InviteUpload {
        const EXTENSIONS: [&str; 4] = [".csv", ".tsv", ".txt", ".vcf"];
        let refused = |notice: &str| InviteUpload {
            content: String::new(),
            notice: notice.to_string(),
        };
        let Some(file) = file else { return refused("") };
        let lower = file.filename.to_lowercase();
        if !EXTENSIONS.iter().any(|extension| lower.ends_with(extension)) {
            return refused("Only .csv, .tsv, .txt and .vcf files can be uploaded.");
        }
        if file.bytes.len() > invites::MAX_TEXT_LENGTH {
            return refused("The file is larger than 1 MB.");
        }
        let content = decode(&file.bytes);
        if invites::is_too_large(&content) {
            return refused("The file was not read: it has a line longer than 64 KB.");
        }
        InviteUpload {
            content,
            notice: String::new(),
        }
    }

    fn has_content(&self) -> bool {
        !crate::web::page::is_blank(&self.content)
    }

    /// The pasted text and the file are parsed on their own, so a header row in one does not hide the other.
    fn added_texts(&self, text: &str) -> Vec<String> {
        let mut texts = vec![text.to_string()];
        if !self.content.is_empty() {
            texts.push(self.content.clone());
        }
        texts
    }
}

/// Why the pasted text or the picked file was not read; empty when both were.
fn notice_of(text: &str, upload: &InviteUpload) -> String {
    if invites::is_too_large(text) {
        TEXT_TOO_LARGE.to_string()
    } else {
        upload.notice.clone()
    }
}

/// Rows are posted in the order they are shown, so the clicked row's index points into the posted values.
fn without_index(mut values: Vec<String>, index: Option<usize>) -> Vec<String> {
    if let Some(index) = index.filter(|index| *index < values.len()) {
        values.remove(index);
    }
    values
}

async fn find_group(org: &OrgCtx, id: Option<i64>) -> Result<Option<Group>, Error> {
    let Some(id) = id else { return Ok(None) };
    org.read(move |db| groups::editable(db, id))
        .await
        .map(Some)
        .map_err(refused)
}

async fn invite_form(
    org: OrgCtx,
    State(app): State<AppState>,
    _admin: Admin,
    Htmx(htmx): Htmx,
    page: Page,
    params: Params,
) -> Result<Response, Error> {
    let group = find_group(&org, params.number("group")?).await?;
    if htmx {
        return render(&InviteFormFragment {
            csrf_token: page.csrf_token,
            form: InviteFormView::empty(),
            group,
        });
    }
    let page = with_admin_nav(page, &org, app.now()).await?;
    render(&UserDetailPage::invite(page, InviteFormView::empty(), group))
}

async fn invite_start(
    org: OrgCtx,
    State(app): State<AppState>,
    _admin: Admin,
    page: Page,
    params: Params,
) -> Result<Response, Error> {
    let group = find_group(&org, params.number("group")?).await?;
    let entries = InviteEntries::merge(&[], &[], &[params.text("text").to_string()]);
    let marked = org.read(move |db| invites::mark_existing(db, entries)).await?;
    let page = with_admin_nav(page, &org, app.now()).await?;
    render(&UserDetailPage::invite(page, InviteFormView::of(&marked), group))
}

/// Merges typed text and an uploaded file into the list. At most one edit applies: `remove` drops a posted row
/// before the merge, `prune` drops the rows with problems after it.
async fn invite_entries(org: OrgCtx, _admin: Admin, page: Page, params: Params) -> Result<Response, Error> {
    let group = find_group(&org, params.number("group")?).await?;
    let (text, upload) = (params.text("text").to_string(), InviteUpload::read(params.file("file")));
    let remove = params.number::<usize>("remove")?;
    let merged = InviteEntries::merge(
        &without_index(params.all("entry"), remove),
        &without_index(params.all("name"), remove),
        &upload.added_texts(&text),
    );
    let marked = org.read(move |db| invites::mark_existing(db, merged)).await?;
    let shown = if params.text("prune") == "problems" {
        marked.without_problems()
    } else {
        marked
    };
    let form = InviteFormView::of(&shown).with_notice(&notice_of(&text, &upload));
    render(&InviteFormFragment {
        csrf_token: page.csrf_token,
        form,
        group,
    })
}

async fn invite(
    org: OrgCtx,
    State(app): State<AppState>,
    _admin: Admin,
    edge: Edge,
    page: Page,
    params: Params,
) -> Result<Response, Error> {
    let group = find_group(&org, params.number("group")?).await?;
    let (text, upload) = (params.text("text").to_string(), InviteUpload::read(params.file("file")));
    let merged = InviteEntries::merge(&params.all("entry"), &params.all("name"), &upload.added_texts(&text));
    let entries = org.read(move |db| invites::mark_existing(db, merged)).await?;
    let notice = notice_of(&text, &upload);
    let form = InviteFormView::of(&entries).with_notice(&notice);
    let csrf_token = page.csrf_token;
    let fragment = |form: InviteFormView, group: Option<Group>| InviteFormFragment {
        csrf_token: csrf_token.clone(),
        form,
        group,
    };
    // Pasted or picked but never added, or refused: show it rather than invite without it.
    if upload.has_content() || form.has_notice() || !crate::web::page::is_blank(&text) {
        let review = if notice.is_empty() {
            form.with_notice("Review the added entries, then invite.")
        } else {
            form
        };
        return render(&fragment(review, group));
    }
    let adding = entries.entries.iter().filter(|entry| entry.is_ready()).count();
    let seats = crate::web::seats::hold(&app).await;
    if let Some(room) = crate::web::seats::room(&app, org.slug()).await?
        && !room.fits(adding)
    {
        let over = form.with_notice(&room.message());
        return with_status(StatusCode::UNPROCESSABLE_ENTITY, render(&fragment(over, group)));
    }
    let limits = app.clone();
    let reserve = move |emails: usize| limits.limits.try_consume_many("invite", &edge.client_ip, emails as u32);
    let batch = invites::invite_batch(&org, entries, reserve, app.now()).await?;
    drop(seats);
    match batch {
        InviteBatchOutcome::Invited(outcomes) => {
            let results = invited_results(&app, &org, group, outcomes).await?;
            Ok(no_leak(render(&results)?))
        }
        InviteBatchOutcome::Invalid(_) => with_status(StatusCode::UNPROCESSABLE_ENTITY, render(&fragment(form, group))),
        InviteBatchOutcome::LimitReached => {
            let limited = form.with_notice(users::INVITE_MAIL_LIMIT_REACHED);
            with_status(StatusCode::TOO_MANY_REQUESTS, render(&fragment(limited, group)))
        }
    }
}

/// Mails the invitations, puts the invited people into the group of the page that started the invite, and
/// builds what the admin sees; login-only entries come back with a live invite link.
async fn invited_results(
    app: &AppState,
    org: &OrgCtx,
    group: Option<Group>,
    outcomes: Vec<InviteOutcome>,
) -> Result<InviteResultsFragment, Error> {
    let base = app.tenancy.org_url(org.slug(), "").await?;
    let mut rows = Vec::new();
    let mut invited_ids = Vec::new();
    let counts = |count: &dyn Fn(&InviteOutcome) -> bool| outcomes.iter().filter(|outcome| count(outcome)).count();
    let (emailed, created) = (
        counts(&|o| matches!(o, InviteOutcome::Emailed { .. })),
        counts(&|o| matches!(o, InviteOutcome::Created { .. })),
    );
    let (failed, skipped) = (
        counts(&|o| matches!(o, InviteOutcome::Failed { .. })),
        counts(&|o| matches!(o, InviteOutcome::Skipped(_))),
    );
    for outcome in outcomes {
        rows.push(match outcome {
            InviteOutcome::Emailed { entry, invited } => {
                let params = [("baseUrl", base.as_str()), ("token", invited.invite_token.as_str())];
                mail::send(app, org, MailType::OrgInvite, &entry.value, &params).await?;
                invited_ids.push(invited.user_id);
                result_row(
                    &entry,
                    "emailed",
                    "text-bg-success",
                    "",
                    Some(invited.user_id),
                    String::new(),
                )
            }
            InviteOutcome::Created { entry, invited } => {
                invited_ids.push(invited.user_id);
                let link = app
                    .tenancy
                    .org_url(org.slug(), &format!("/accept-invite?token={}", invited.invite_token))
                    .await?;
                result_row(&entry, "created", "text-bg-success", "", Some(invited.user_id), link)
            }
            InviteOutcome::Failed { entry, reason } => {
                result_row(&entry, "failed", "text-bg-danger", &reason, None, String::new())
            }
            InviteOutcome::Skipped(entry) => {
                let reason = format!("Not sent: {}", entry.reason);
                result_row(&entry, "skipped", "text-bg-warning", &reason, None, String::new())
            }
        });
    }
    let all_links = rows
        .iter()
        .filter(|row| row.has_link())
        .map(|row| format!("{}\t{}", row.value, row.link))
        .collect::<Vec<_>>()
        .join("\n");
    let joined = match group {
        Some(group) => Some(join_group(app, org, group, invited_ids).await?),
        None => None,
    };
    Ok(InviteResultsFragment {
        results: InviteResultsView {
            rows,
            emailed,
            created,
            failed,
            skipped,
            all_links,
        },
        joined,
    })
}

fn result_row(
    entry: &InviteEntry,
    label: &'static str,
    badge_class: &'static str,
    reason: &str,
    user: Option<i64>,
    link: String,
) -> ResultRow {
    ResultRow {
        value: entry.value.clone(),
        name: entry.name.clone(),
        kind: kind_name(entry.kind),
        label,
        badge_class,
        reason: reason.to_string(),
        user_href: user.map(|id| format!("/admin/users/{id}")).unwrap_or_default(),
        link,
    }
}

/// The invitations are out by now; a refusal to add them to the group becomes a note, the results still show.
async fn join_group(app: &AppState, org: &OrgCtx, group: Group, ids: Vec<i64>) -> Result<Joined, Error> {
    if ids.is_empty() {
        return Ok(Joined {
            group,
            count: 0,
            problem: String::new(),
        });
    }
    match groups::add(org, group.id, ids, app.now()).await {
        Ok(added) => Ok(Joined {
            group,
            count: added.len(),
            problem: String::new(),
        }),
        Err(error) => match refusal_of(&error) {
            Some(refusal) => Ok(Joined {
                group,
                count: 0,
                problem: refusal.message().to_string(),
            }),
            None => Err(error.into()),
        },
    }
}

// ---- one user ------------------------------------------------------------------------------------------------------

pub struct AttrRow {
    pub key: String,
    pub value: Option<String>,
}

impl AttrRow {
    pub fn shown(&self) -> &str {
        self.value
            .as_deref()
            .filter(|value| !crate::web::page::is_blank(value))
            .unwrap_or("—")
    }
}

/// A group in the memberships card: `own_role` when the viewer looks at themselves and the group is a role.
pub struct GroupChip {
    pub id: i64,
    pub name: String,
    pub system: bool,
    pub is_all: bool,
    pub is_own_role: bool,
    description: Option<String>,
    role: bool,
}

impl GroupChip {
    pub fn title(&self) -> &str {
        self.description.as_deref().unwrap_or(&self.name)
    }

    pub fn confirm(&self) -> Option<String> {
        self.role
            .then(|| format!("Remove this user from {}? They lose that role at once.", self.name))
    }
}

pub struct UserDetailView {
    pub user: User,
    pub status: UserStatus,
    profile: Option<Profile>,
    pub attributes: Vec<AttrRow>,
    pub member_groups: Vec<GroupChip>,
    pub own_role: bool,
}

impl UserDetailView {
    fn load(db: &Connection, id: i64, viewer_id: i64) -> anyhow::Result<UserDetailView> {
        let detail = users::get(db, id)?;
        let is_self = viewer_id == id;
        let mut shown: Vec<&Group> = detail
            .all_groups
            .iter()
            .filter(|g| g.builtin_kind == Some(BuiltinKind::All) || detail.member_of.contains(&g.id))
            .collect();
        shown.sort_by_key(|g| (!g.system, g.name.to_lowercase()));
        let member_groups: Vec<GroupChip> = shown
            .into_iter()
            .map(|g| {
                let role = matches!(g.builtin_kind, Some(BuiltinKind::Admins | BuiltinKind::Owners));
                GroupChip {
                    id: g.id,
                    name: g.name.clone(),
                    system: g.system,
                    is_all: g.builtin_kind == Some(BuiltinKind::All),
                    is_own_role: is_self && role,
                    description: g.description.clone(),
                    role,
                }
            })
            .collect();
        Ok(UserDetailView {
            status: detail.status,
            own_role: member_groups.iter().any(|chip| chip.is_own_role),
            attributes: detail
                .attributes
                .into_iter()
                .map(|(key, value)| AttrRow { key, value })
                .collect(),
            profile: detail.profile,
            member_groups,
            user: detail.user,
        })
    }

    pub fn email(&self) -> Option<&str> {
        self.user.email.as_ref().map(|(_, original)| original.as_str())
    }

    pub fn badge_class(&self) -> &'static str {
        match self.status {
            UserStatus::Active => "text-bg-success",
            UserStatus::Suspended => "text-bg-danger",
            UserStatus::Invited => "",
        }
    }

    pub fn is_suspended(&self) -> bool {
        self.status == UserStatus::Suspended
    }

    pub fn display_name(&self) -> Option<&str> {
        self.profile.as_ref()?.display_name.as_deref()
    }

    pub fn first_name(&self) -> Option<&str> {
        self.profile.as_ref()?.first_name.as_deref()
    }

    pub fn last_name(&self) -> Option<&str> {
        self.profile.as_ref()?.last_name.as_deref()
    }
}

/// The "Invitation" card of an invited user.
pub struct InvitationCard {
    pub user_id: i64,
    pub email: Option<String>,
    pub invited_at: String,
    pub invite: Option<InviteMail>,
}

/// The "Password reset" card of an active user; `unavailable` is why this viewer may not issue a link.
pub struct ResetLinkCard {
    pub user_id: i64,
    pub offers_two_step: bool,
    pub masked_email: Option<String>,
    pub unavailable: Option<String>,
}

/// `Jane.Doe@Acme.com` becomes `J•••@Acme.com`.
fn mask_email(address: &str) -> String {
    let first: String = address.chars().take(1).collect();
    format!("{first}•••{}", address.rfind('@').map_or("", |at| &address[at..]))
}

/// What the detail page shows besides the user.
#[derive(Default)]
pub(super) struct Extras {
    error: Option<String>,
    resent: Option<MailStatus>,
    invite_link: Option<String>,
    reset_link: Option<String>,
    reset_mail: Option<MailStatus>,
    two_step_scope: bool,
}

#[derive(Template)]
#[template(path = "admin/user-detail.html")]
struct UserDetailPage {
    page: Page,
    view: Option<UserDetailView>,
    bank_attributes: Vec<String>,
    invitation: Option<InvitationCard>,
    reset_card: Option<ResetLinkCard>,
    two_step_card: Option<String>,
    invite_form: InviteFormView,
    group: Option<Group>,
    error: Option<String>,
    resent: Option<MailStatus>,
    invite_link: Option<String>,
    reset_link: Option<String>,
    reset_mail: Option<MailStatus>,
    two_step_scope: bool,
}

impl UserDetailPage {
    fn invite(page: Page, invite_form: InviteFormView, group: Option<Group>) -> UserDetailPage {
        UserDetailPage {
            page,
            view: None,
            bank_attributes: Vec::new(),
            invitation: None,
            reset_card: None,
            two_step_card: None,
            invite_form,
            group,
            error: None,
            resent: None,
            invite_link: None,
            reset_link: None,
            reset_mail: None,
            two_step_scope: false,
        }
    }

    fn title(&self) -> String {
        match &self.view {
            Some(view) => format!("{} · Users", view.user.login),
            None => "Invite user".to_string(),
        }
    }
}

type DetailParts = (
    UserDetailView,
    Vec<String>,
    Option<InvitationCard>,
    Option<ResetLinkCard>,
);

/// Everything the detail page reads: the user, the cards that depend on who looks, the bank for the editor.
fn read_detail(db: &Connection, id: i64, viewer_id: i64) -> anyhow::Result<DetailParts> {
    let view = UserDetailView::load(db, id, viewer_id)?;
    let bank = attributes::definitions(db)?
        .into_iter()
        .map(|definition: AttributeDefinition| definition.name)
        .collect();
    let canonical = view.user.email.as_ref().map(|(canonical, _)| canonical.clone());
    let invite = match canonical {
        Some(canonical) => users::last_invite_mails(db, std::slice::from_ref(&canonical))?.remove(&canonical),
        None => None,
    };
    let invitation = (view.status == UserStatus::Invited).then(|| InvitationCard {
        user_id: id,
        email: view.email().map(str::to_string),
        invited_at: view
            .user
            .invited_at
            .map_or("—".to_string(), |at| at.to_java_string()[..16].replace('T', " ")),
        invite,
    });
    let reset_card = match view.status {
        UserStatus::Active => Some(ResetLinkCard {
            user_id: id,
            offers_two_step: crate::mfa::requires_second_factor(db, id)?,
            masked_email: view.user.email_verified_at.and(view.email()).map(mask_email),
            unavailable: users::reset_refusal(db, viewer_id, id)?.map(str::to_string),
        }),
        _ => None,
    };
    Ok((view, bank, invitation, reset_card))
}

impl Extras {
    pub(super) fn error(message: String) -> Extras {
        Extras {
            error: Some(message),
            ..Extras::default()
        }
    }
}

pub(super) async fn detail_page(
    app: &AppState,
    org: &OrgCtx,
    page: Page,
    viewer_id: i64,
    id: i64,
    extras: Extras,
) -> Result<Response, Error> {
    let (view, bank_attributes, invitation, reset_card) = org
        .read(move |db| read_detail(db, id, viewer_id))
        .await
        .map_err(refused)?;
    let two_step_card = match (&page.current_user, view.status == UserStatus::Active) {
        (Some(viewer), true) => super::security::two_step_card(app, org, viewer, id).await?,
        _ => None,
    };
    let page = with_admin_nav(page, org, app.now()).await?;
    render(&UserDetailPage {
        page,
        view: Some(view),
        bank_attributes,
        invitation,
        reset_card,
        two_step_card,
        invite_form: InviteFormView::empty(),
        group: None,
        error: extras.error,
        resent: extras.resent,
        invite_link: extras.invite_link,
        reset_link: extras.reset_link,
        reset_mail: extras.reset_mail,
        two_step_scope: extras.two_step_scope,
    })
}

#[derive(Deserialize)]
struct DetailQuery {
    resent: Option<String>,
    reset: Option<String>,
    scope: Option<String>,
}

fn scope_of(raw: Option<&str>) -> AdminResetScope {
    match raw {
        Some("PASSWORD_AND_TWO_STEP") => AdminResetScope::PasswordAndTwoStep,
        _ => AdminResetScope::Password,
    }
}

async fn detail(
    org: OrgCtx,
    State(app): State<AppState>,
    Admin(session): Admin,
    page: Page,
    Path(id): Path<i64>,
    Query(query): Query<DetailQuery>,
) -> Result<Response, Error> {
    let extras = Extras {
        resent: query.resent.as_deref().and_then(MailStatus::by_query_token),
        reset_mail: query.reset.as_deref().and_then(MailStatus::by_query_token),
        two_step_scope: scope_of(query.scope.as_deref()) == AdminResetScope::PasswordAndTwoStep,
        ..Extras::default()
    };
    detail_page(&app, &org, page, session.user.id, id, extras).await
}

/// A refusal to act on a user: a toast for htmx, else the detail page with the message.
async fn not_allowed(
    app: &AppState,
    org: &OrgCtx,
    page: Page,
    htmx: bool,
    viewer_id: i64,
    id: i64,
    message: String,
) -> Result<Response, Error> {
    if htmx {
        return Err(Error::Rejected(StatusCode::UNPROCESSABLE_ENTITY, message));
    }
    with_status(
        StatusCode::UNPROCESSABLE_ENTITY,
        detail_page(
            app,
            org,
            page,
            viewer_id,
            id,
            Extras {
                error: Some(message),
                ..Extras::default()
            },
        )
        .await,
    )
}

// ---- invitations of one user ---------------------------------------------------------------------------------------

/// Issues a new link and mails it; once the relay accepts the mail the earlier links stop working.
async fn resend(
    app: &AppState,
    org: &OrgCtx,
    client_ip: &str,
    id: i64,
    reserve_mail: bool,
) -> anyhow::Result<MailStatus> {
    let (limits, ip, now) = (app.clone(), client_ip.to_string(), app.now());
    let reissued = org
        .write(move |tx| {
            users::resend_invite(
                tx,
                id,
                &mut |emails| !reserve_mail || limits.limits.try_consume_many("invite", &ip, emails as u32),
                now,
            )
        })
        .await?;
    let base = app.tenancy.org_url(org.slug(), "").await?;
    let params = [("baseUrl", base.as_str()), ("token", reissued.invite_token.as_str())];
    let status = mail_status(mail::send(app, org, MailType::OrgInvite, &reissued.email, &params).await?);
    if status.is_sent() {
        let token = reissued.invite_token;
        org.read(move |db| users::keep_only_invite(db, id, &token)).await?;
    }
    Ok(status)
}

fn mail_status(result: MailResult) -> MailStatus {
    match result {
        MailResult::Sent => MailStatus::Sent,
        MailResult::Failed(_) => MailStatus::Failed,
        MailResult::Suppressed(_) => MailStatus::Suppressed,
    }
}

fn is_limit(error: &anyhow::Error) -> bool {
    refusal_of(error).is_some_and(|refusal| refusal.message() == users::INVITE_MAIL_LIMIT_REACHED)
}

#[derive(Template)]
#[template(path = "admin/user-row.html")]
struct UserRowFragment {
    row: UserRow,
    note: Option<String>,
}

#[derive(Template)]
#[template(path = "admin/user-row-removed.html")]
struct UserRowRemoved;

/// One users-table row after a resend; refusals become a note on the row instead of a page.
async fn row_after_resend(app: &AppState, org: &OrgCtx, edge: &Edge, id: i64) -> Result<Response, Error> {
    let (status, note) = match resend(app, org, &edge.client_ip, id, true).await {
        Ok(_) => (StatusCode::OK, None),
        Err(error) if is_limit(&error) => (
            StatusCode::TOO_MANY_REQUESTS,
            Some(users::INVITE_MAIL_LIMIT_REACHED.to_string()),
        ),
        Err(error) => match refusal_of(&error) {
            Some(Refusal::NotAllowed(message)) => (StatusCode::UNPROCESSABLE_ENTITY, Some(message.clone())),
            Some(Refusal::NotFound(_)) => {
                return with_status(StatusCode::OK, render(&UserRowRemoved));
            }
            _ => return Err(error.into()),
        },
    };
    let found = org
        .read(move |db| {
            let row = users::find_list_row(db, id)?;
            let mails = users::last_invite_mails_of(db, row.as_slice())?;
            Ok(row.map(|row| UserRow::of(&row, mails.get(&id).cloned())))
        })
        .await?;
    match found {
        Some(row) => with_status(status, render(&UserRowFragment { row, note })),
        None => with_status(status, render(&UserRowRemoved)),
    }
}

async fn resend_invite(
    org: OrgCtx,
    State(app): State<AppState>,
    Admin(session): Admin,
    edge: Edge,
    Htmx(htmx): Htmx,
    page: Page,
    Path(id): Path<i64>,
) -> Result<Response, Error> {
    if htmx {
        return row_after_resend(&app, &org, &edge, id).await;
    }
    match resend(&app, &org, &edge.client_ip, id, true).await {
        Ok(status) => Ok(redirect(&format!("/admin/users/{id}?resent={}", status.query_token()))),
        Err(error) if is_limit(&error) => {
            let extras = Extras {
                error: Some(users::INVITE_MAIL_LIMIT_REACHED.to_string()),
                ..Extras::default()
            };
            with_status(
                StatusCode::TOO_MANY_REQUESTS,
                detail_page(&app, &org, page, session.user.id, id, extras).await,
            )
        }
        Err(error) => not_allowed_or(&app, &org, page, session.user.id, id, error).await,
    }
}

async fn resend_pending_invites(
    org: OrgCtx,
    State(app): State<AppState>,
    _admin: Admin,
    edge: Edge,
) -> Result<Response, Error> {
    let pending = org.read(users::pending_email_invites).await?;
    if !app
        .limits
        .try_consume_many("invite", &edge.client_ip, pending.len() as u32)
    {
        return Ok(redirect("/admin/users?status=invited&limit=1"));
    }
    let (mut resent, mut not_sent) = (0, 0);
    for (id, _) in pending {
        match resend(&app, &org, &edge.client_ip, id, false).await {
            Ok(status) => (resent, not_sent) = (resent + 1, not_sent + usize::from(!status.is_sent())),
            // Someone may accept or be removed between the listing and their turn; they are simply left out.
            Err(error) if matches!(refusal_of(&error), Some(Refusal::NotAllowed(_) | Refusal::NotFound(_))) => {}
            Err(error) => {
                tracing::warn!("Invite resend failed: user={id}: {error:#}");
                (resent, not_sent) = (resent + 1, not_sent + 1);
            }
        }
    }
    Ok(redirect(&format!(
        "/admin/users?status=invited&resent={resent}&notSent={not_sent}"
    )))
}

/// Renders rather than redirects: the new link must never travel in a URL.
async fn new_invite_link(
    org: OrgCtx,
    State(app): State<AppState>,
    Admin(session): Admin,
    page: Page,
    Path(id): Path<i64>,
) -> Result<Response, Error> {
    let now = app.now();
    let token = match org.write(move |tx| users::reissue_invite_link(tx, id, now)).await {
        Ok(token) => token,
        Err(error) => return not_allowed_or(&app, &org, page, session.user.id, id, error).await,
    };
    let link = app
        .tenancy
        .org_url(org.slug(), &format!("/accept-invite?token={token}"))
        .await?;
    Ok(no_leak(
        detail_page(
            &app,
            &org,
            page,
            session.user.id,
            id,
            Extras {
                invite_link: Some(link),
                ..Extras::default()
            },
        )
        .await?,
    ))
}

/// `NotAllowed` of a UsersAdminController action answers on the user's page; the rest as everywhere.
async fn not_allowed_or(
    app: &AppState,
    org: &OrgCtx,
    page: Page,
    viewer_id: i64,
    id: i64,
    error: anyhow::Error,
) -> Result<Response, Error> {
    match refusal_of(&error) {
        Some(Refusal::NotAllowed(message)) => not_allowed(app, org, page, false, viewer_id, id, message.clone()).await,
        _ => Err(refused(error)),
    }
}

// ---- reset links ------------------------------------------------------------------------------------------------------

async fn issue_reset(
    app: &AppState,
    org: &OrgCtx,
    session: &accounts::Session,
    meta: RequestMeta,
    id: i64,
    scope: AdminResetScope,
    delivery: ResetDelivery,
) -> anyhow::Result<(User, String)> {
    let (admin_id, admin_login, now) = (session.user.id, session.user.login.clone(), app.now());
    org.write(move |tx| {
        let request = AdminResetRequest {
            user_id: id,
            scope,
            admin_id,
            admin_login: &admin_login,
            meta: &meta,
        };
        users::issue_reset_link(tx, &request, delivery, now)
    })
    .await
}

/// Renders rather than redirects: the link must never travel in a URL. Sudo mode: the link signs whoever holds
/// it in as this user.
async fn new_reset_link(
    org: OrgCtx,
    State(app): State<AppState>,
    Fresh(session): Fresh,
    meta: RequestMeta,
    page: Page,
    Path(id): Path<i64>,
    params: Params,
) -> Result<Response, Error> {
    let scope = scope_of(params.get("scope"));
    let (_, token) = match issue_reset(&app, &org, &session, meta, id, scope, ResetDelivery::HandedOver).await {
        Ok(issued) => issued,
        Err(error) => return not_allowed_or(&app, &org, page, session.user.id, id, error).await,
    };
    let link = app
        .tenancy
        .org_url(org.slug(), &format!("/login/reset/confirm?token={token}"))
        .await?;
    let extras = Extras {
        reset_link: Some(link),
        two_step_scope: scope == AdminResetScope::PasswordAndTwoStep,
        ..Extras::default()
    };
    Ok(no_leak(
        detail_page(&app, &org, page, session.user.id, id, extras).await?,
    ))
}

fn recovery_scope(scope: AdminResetScope) -> crate::recovery::AdminResetScope {
    match scope {
        AdminResetScope::Password => crate::recovery::AdminResetScope::Password,
        AdminResetScope::PasswordAndTwoStep => crate::recovery::AdminResetScope::PasswordAndTwoStep,
    }
}

async fn send_reset_link(
    org: OrgCtx,
    State(app): State<AppState>,
    Fresh(session): Fresh,
    meta: RequestMeta,
    page: Page,
    Path(id): Path<i64>,
    params: Params,
) -> Result<Response, Error> {
    let scope = scope_of(params.get("scope"));
    let (user, token) = match issue_reset(&app, &org, &session, meta, id, scope, ResetDelivery::Mailed).await {
        Ok(issued) => issued,
        Err(error) => {
            return not_allowed_or(&app, &org, page, session.user.id, id, error).await;
        }
    };
    let sent = crate::recovery::send_admin_reset_link(&app, &org, &user, (&token, recovery_scope(scope))).await?;
    let status = mail_status(sent);
    let target = format!("/admin/users/{id}?reset={}", status.query_token());
    Ok(redirect(&if scope == AdminResetScope::PasswordAndTwoStep {
        target + "&scope=PASSWORD_AND_TWO_STEP"
    } else {
        target
    }))
}

// ---- profile, attributes, state ---------------------------------------------------------------------------------------

fn saved(htmx: bool, id: i64) -> Response {
    if htmx {
        StatusCode::NO_CONTENT.into_response()
    } else {
        redirect(&format!("/admin/users/{id}"))
    }
}

async fn save_profile(
    org: OrgCtx,
    State(app): State<AppState>,
    _admin: Admin,
    Htmx(htmx): Htmx,
    Path(id): Path<i64>,
    params: Params,
) -> Result<Response, Error> {
    let now = app.now();
    org.write(move |tx| {
        let update = ProfileUpdate {
            display_name: params.get("display_name"),
            first_name: params.get("first_name"),
            last_name: params.get("last_name"),
        };
        attributes::update_profile(tx, id, &update, now)
    })
    .await?;
    Ok(saved(htmx, id))
}

#[derive(Template)]
#[template(path = "admin/user-attributes.html")]
struct UserAttributes {
    user_id: i64,
    attributes: Vec<AttrRow>,
    editing: bool,
    bank_attributes: Vec<String>,
    error: Option<String>,
}

async fn attributes_view(org: &OrgCtx, id: i64, editing: bool, error: Option<String>) -> Result<Response, Error> {
    let (values, bank) = org
        .read(move |db| Ok((attributes::custom_values_of(db, id)?, attributes::definitions(db)?)))
        .await?;
    render(&UserAttributes {
        user_id: id,
        attributes: values.into_iter().map(|(key, value)| AttrRow { key, value }).collect(),
        editing,
        bank_attributes: bank.into_iter().map(|definition| definition.name).collect(),
        error,
    })
}

#[derive(Deserialize)]
struct EditQuery {
    edit: Option<String>,
}

async fn attributes_fragment(
    org: OrgCtx,
    _admin: Admin,
    Path(id): Path<i64>,
    Query(query): Query<EditQuery>,
) -> Result<Response, Error> {
    attributes_view(&org, id, query.edit.as_deref() == Some("true"), None).await
}

/// Key and value fields are posted side by side; a repeated key keeps its first place and its last value.
fn zip(keys: Vec<String>, values: Vec<String>) -> Vec<(String, Option<String>)> {
    let mut pairs: Vec<(String, Option<String>)> = Vec::new();
    for (index, key) in keys.into_iter().enumerate() {
        let value = values.get(index).cloned();
        match pairs.iter_mut().find(|(known, _)| *known == key) {
            Some(pair) => pair.1 = value,
            None => pairs.push((key, value)),
        }
    }
    pairs
}

async fn save_attributes(
    org: OrgCtx,
    State(app): State<AppState>,
    _admin: Admin,
    Htmx(htmx): Htmx,
    Path(id): Path<i64>,
    params: Params,
) -> Result<Response, Error> {
    let (pairs, now) = (zip(params.all("attr_key"), params.all("attr_value")), app.now());
    match org
        .write(move |tx| attributes::replace_custom_values(tx, id, &pairs, now))
        .await
    {
        Ok(()) if htmx => attributes_view(&org, id, false, None).await,
        Ok(()) => Ok(redirect(&format!("/admin/users/{id}"))),
        Err(error) => match refusal_of(&error) {
            Some(Refusal::Rejected(message)) => attributes_view(&org, id, true, Some(message.clone())).await,
            _ => Err(refused(error)),
        },
    }
}

async fn suspend(
    org: OrgCtx,
    State(app): State<AppState>,
    Admin(session): Admin,
    page: Page,
    Path(id): Path<i64>,
) -> Result<Response, Error> {
    match users::suspend(&org, id, app.now()).await {
        Ok(()) => Ok(redirect(&format!("/admin/users/{id}"))),
        Err(error) => not_allowed_or(&app, &org, page, session.user.id, id, error).await,
    }
}

async fn restore(
    org: OrgCtx,
    State(app): State<AppState>,
    _admin: Admin,
    Path(id): Path<i64>,
) -> Result<Response, Error> {
    let now = app.now();
    org.write(move |tx| users::restore(tx, id, now)).await?;
    Ok(redirect(&format!("/admin/users/{id}")))
}

async fn remove(
    org: OrgCtx,
    State(app): State<AppState>,
    Admin(session): Admin,
    page: Page,
    Path(id): Path<i64>,
) -> Result<Response, Error> {
    let removal = users::Removal {
        user_id: id,
        log: &app.cfg.data_dir.join(users::DELETION_LOG),
    };
    match users::remove(&app.tenancy, &org, removal, app.now()).await {
        Ok(()) => Ok(redirect("/admin/users")),
        Err(error) => not_allowed_or(&app, &org, page, session.user.id, id, error).await,
    }
}

// ---- group memberships of one user and the user search -----------------------------------------------------------------

#[derive(Template)]
#[template(path = "admin/user-groups.html")]
struct UserGroups {
    user_id: i64,
    groups: Vec<GroupChip>,
    own_role: bool,
}

async fn require_user(org: &OrgCtx, id: i64) -> Result<(), Error> {
    let found = org.read(move |db| users::find_list_row(db, id)).await?;
    found
        .map(|_| ())
        .ok_or_else(|| Error::Rejected(StatusCode::NOT_FOUND, format!("Unknown user: id={id}")))
}

async fn memberships_region(org: &OrgCtx, viewer_id: i64, id: i64) -> Result<Response, Error> {
    let view = org
        .read(move |db| UserDetailView::load(db, id, viewer_id))
        .await
        .map_err(refused)?;
    render(&UserGroups {
        user_id: id,
        own_role: view.own_role,
        groups: view.member_groups,
    })
}

fn added_text(added: &[Group]) -> String {
    match added.len() {
        0 => "Already a member of the picked groups.".to_string(),
        count if count > NAMES_IN_TOAST => format!("Added to {count} groups."),
        _ => format!(
            "Added to {}.",
            added
                .iter()
                .map(|group| group.name.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

async fn add_to_groups(
    org: OrgCtx,
    State(app): State<AppState>,
    Admin(session): Admin,
    Htmx(htmx): Htmx,
    Path(id): Path<i64>,
    params: Params,
) -> Result<Response, Error> {
    require_user(&org, id).await?;
    let ids = params
        .all("group")
        .iter()
        .map(|raw| {
            raw.trim()
                .parse::<i64>()
                .map_err(|_| Error::status(StatusCode::BAD_REQUEST))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let added = groups::add_to_groups(&org, id, ids, app.now()).await.map_err(refused)?;
    if !htmx {
        return Ok(redirect(&format!("/admin/users/{id}")));
    }
    toasted(
        toast::info("Group memberships", &added_text(&added)),
        memberships_region(&org, session.user.id, id).await,
    )
}

async fn remove_from_group(
    org: OrgCtx,
    State(app): State<AppState>,
    Admin(session): Admin,
    Htmx(htmx): Htmx,
    Path((id, group_id)): Path<(i64, i64)>,
) -> Result<Response, Error> {
    require_user(&org, id).await?;
    let (actor, now) = (session.user.id, app.now());
    org.write(move |tx| groups::remove_member(tx, actor, group_id, id, now))
        .await
        .map_err(refused)?;
    if !htmx {
        return Ok(redirect(&format!("/admin/users/{id}")));
    }
    memberships_region(&org, actor, id).await
}

#[derive(Serialize)]
struct UserOption {
    id: i64,
    login: String,
    email: String,
    name: Option<String>,
    #[serde(rename = "firstLast")]
    first_last: Option<String>,
    status: &'static str,
}

/// Up to 30 users whose login, email or name contains `q`, for the group pickers.
async fn search(
    org: OrgCtx,
    _admin: Admin,
    Query(query): Query<FilterQuery>,
) -> Result<axum::Json<Vec<UserOption>>, Error> {
    let q = query.q.unwrap_or_default();
    require_search_text(&q).map_err(|refusal| refused(refusal.into()))?;
    let filter = UserListFilter::parse(Some(&q), None);
    let rows = org
        .read(move |db| {
            users::list(
                db,
                &filter,
                (UserSort::Email, users::Direction::Ascending),
                users::Slice {
                    limit: PICKER_LIMIT,
                    offset: 0,
                },
            )
        })
        .await?;
    Ok(axum::Json(
        rows.into_iter()
            .map(|row| UserOption {
                id: row.id,
                login: row.login.clone(),
                email: row.email().to_string(),
                name: row.display_name.clone(),
                first_last: row.first_last.clone(),
                status: row.status().name(),
            })
            .collect(),
    ))
}

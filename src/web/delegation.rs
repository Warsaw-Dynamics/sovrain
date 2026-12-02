//! Delegation pages (Java web/delegation/**, web/profile/Delegation*, web/admin/Delegation*): the account
//! chooser at `/delegation/choose`, the member's `/profile/delegations/**`, the admin's `/admin/delegations/**`,
//! and what the home page shows for shared accounts. HTTP only: every decision is `crate::delegation`'s.
//!
//! Nothing here changes who the IdP thinks is signed in: the session stays the delegate's, and the code form
//! for a second factor does not upgrade it. The chooser issues only a signed marker for one answer; the SSO
//! and authorize endpoints it sends the browser back to decide whether that answer is still good.

use std::collections::{HashMap, HashSet};

use anyhow::Result;
use askama::Template;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, RawQuery, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use rusqlite::Connection;

use super::admin::refused;
use super::home::{AccountHints, AppTile, SharedAccess, TileApp};
use super::page::{
    Page, Sort, SortDir, TablePage, filters, is_blank, is_java_whitespace, url_encode_form, utf16_prefix,
};
use super::second_factor::{self, MethodLinks, MethodRequest, SecondFactorScreen};
use super::{
    Admin, AppState, Error, FRESH_FORM_STAMP, Htmx, OrgCtx, SignedIn, encode_query_param, no_leak, parse_urlencoded,
    redirect, render, sanitize_next, toast,
};
use crate::delegation::{
    self as core, ActivityRow, Actor, AdminList, AdminOrder, AdminRow, AdminSearch, CHOOSER_PATH, Choice, Creation,
    DelegationApp, Delegations, Direction, EventType, GroupRow, Lifecycle, Mode, NewRequest, Origin, Policy,
    PolicyForm, PolicyRefusal, Search, SharingAbility, Slice, State as Standing, Usable,
};
use crate::domain::accounts::{RequestMeta, SecurityEventType, Session, User};
use crate::domain::applications::{self, App, AppKind};
use crate::domain::{events, sessions};
use crate::mfa::{self, Attempt, Binding, Outcome, Proof};
use crate::oidc::registration;
use crate::tenancy::{Ts, value};

const PROFILE: &str = "/profile/delegations";
const ADMIN: &str = "/admin/delegations";
/// Raised after any change: every list on the page reloads.
const CHANGED: &str = "delegations-changed";
/// Raised after a share was created: the dialog closes.
const CREATED: &str = "delegations-created";
const CHANGED_ONLY: &str = "{\"delegations-changed\":true}";
/// Every people and group lookup box starts searching at this many characters and lists at most `LOOKUP_MAX`.
const LOOKUP_MIN_CHARS: usize = 2;
const LOOKUP_MAX: i64 = 20;
const PAGE_SIZE: i32 = 10;
const DEFAULT_DAYS: i32 = 7;
const EVENT_COUNT: i64 = 10;
/// Most requests one "Approve selected" or "Reject selected" may name; ticks carry over between pages.
const BULK_MAX: usize = 500;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route(CHOOSER_PATH, get(choose).post(pick))
        .route("/delegation/choose/verify", post(verify))
        .route(PROFILE, get(profile_page).post(share))
        .route("/profile/delegations/{id}/revoke", post(profile_revoke))
        .route("/profile/delegations/{id}/stop", post(profile_stop))
        .route("/profile/delegations/share", get(share_form))
        .route("/profile/delegations/people", get(profile_people))
        .route(ADMIN, get(admin_page).post(admin_create))
        .route("/admin/delegations/policy", post(save_policy))
        .route("/admin/delegations/protected", post(protect_group))
        .route("/admin/delegations/protected/{groupId}/remove", post(unprotect_group))
        .route("/admin/delegations/groups", get(admin_groups))
        .route("/admin/delegations/apps/{id}", post(allow_application))
        .route("/admin/delegations/{id}/approve", post(approve))
        .route("/admin/delegations/{id}/reject", post(reject))
        .route("/admin/delegations/bulk", post(bulk))
        .route("/admin/delegations/{id}/revoke", post(admin_revoke))
        .route("/admin/delegations/revoke-all", post(revoke_all))
        .route("/admin/delegations/new", get(new_form))
        .route("/admin/delegations/owner-check", get(owner_check))
        .route("/admin/delegations/people", get(admin_people))
}

// ---- request plumbing -------------------------------------------------------------------------------------------

/// Request parameters as sent: repeated names (`apps`, `ids`) keep every value, an absent body is empty.
struct Fields(Vec<(String, String)>);

impl Fields {
    fn of_query(RawQuery(query): RawQuery) -> Fields {
        Fields(parse_urlencoded(query.unwrap_or_default().as_bytes()))
    }

    fn of_body(body: &Bytes) -> Fields {
        Fields(parse_urlencoded(body))
    }

    fn get(&self, name: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }

    fn text(&self, name: &str) -> String {
        self.get(name).unwrap_or_default().to_string()
    }

    fn page(&self) -> i32 {
        self.get("page").and_then(|raw| raw.trim().parse().ok()).unwrap_or(1)
    }

    /// The values of a repeated parameter that are ids; the rest is dropped, and the service then says what
    /// is missing.
    fn ids(&self, name: &str) -> Vec<i64> {
        let named = self.0.iter().filter(|(key, _)| key == name);
        named.filter_map(|(_, value)| parse_id(value)).collect()
    }
}

fn parse_id(raw: &str) -> Option<i64> {
    raw.trim().parse().ok()
}

fn origin(meta: &RequestMeta) -> Origin {
    Origin::from_ip(meta.source_ip.as_deref())
}

fn with_status(status: StatusCode, mut response: Response) -> Response {
    *response.status_mut() = status;
    response
}

/// 204 with an `HX-Trigger`: nothing to swap, the lists refresh on the events.
fn triggered(trigger: String) -> Response {
    no_leak((StatusCode::NO_CONTENT, [("hx-trigger", trigger)]).into_response())
}

fn changed(toast: String) -> String {
    toast::with_events(toast, &[CHANGED])
}

// ---- dates, names ----------------------------------------------------------------------------------------------

fn zoned(when: Ts, zone: &str) -> jiff::Zoned {
    when.timestamp().to_zoned(core::zone_of(zone))
}

/// "19 Oct, 10:00" with a no-break space, so a narrow table cell breaks only after the comma. The year is
/// left out for the current one, so a date from another year is not mistaken for a recent one.
pub fn when(instant: Ts, zone: &str, now: Ts) -> String {
    let local = zoned(instant, zone);
    let format = match local.year() == zoned(now, zone).year() {
        true => "%-d\u{a0}%b, %H:%M",
        false => "%-d\u{a0}%b %Y, %H:%M",
    };
    local.strftime(format).to_string()
}

/// A date field's value (`yyyy-MM-ddTHH:mm`) in the person's own zone.
fn local_input(when: &jiff::Zoned) -> String {
    when.strftime("%Y-%m-%dT%H:%M").to_string()
}

/// A date field is read in the person's own zone; anything else is "no date".
fn parse_local(value: &str, zone: &str) -> Option<Ts> {
    let value = value.trim();
    let local: jiff::civil::DateTime = value.parse().ok().filter(|_| value.contains('T'))?;
    let instant = local.to_zoned(core::zone_of(zone)).ok()?.timestamp();
    Ts::parse(&instant.to_string()).ok()
}

/// The end the dialog offers: 7 local days after now, or `max_days` when the policy allows less.
fn default_until(now: Ts, zone: &str, max_days: i32) -> String {
    let days = if max_days > 0 {
        DEFAULT_DAYS.min(max_days)
    } else {
        DEFAULT_DAYS
    };
    let start = zoned(now, zone);
    local_input(
        &start
            .checked_add(jiff::Span::new().days(i64::from(days)))
            .unwrap_or(start),
    )
}

/// The "I'm out of office" prefill: next Monday 08:00 to that Friday 18:00, cut back to `max_days` local days
/// after the start when the policy allows less than the working week.
fn out_of_office(now: Ts, zone: &str, max_days: i32) -> (String, String) {
    let tz = core::zone_of(zone);
    let today = zoned(now, zone).date();
    let monday = today.nth_weekday(1, jiff::civil::Weekday::Monday).unwrap_or(today);
    let friday = monday.checked_add(jiff::Span::new().days(4)).unwrap_or(monday);
    let at = |date: jiff::civil::Date, hour: i8| date.at(hour, 0, 0, 0).to_zoned(tz.clone());
    let (Ok(start), Ok(mut end)) = (at(monday, 8), at(friday, 18)) else {
        return (String::new(), String::new());
    };
    let latest = start.checked_add(jiff::Span::new().days(i64::from(max_days)));
    if let (true, Ok(latest)) = (max_days > 0, latest) {
        end = end.min(latest);
    }
    (local_input(&start), local_input(&end))
}

/// The first word of a name, for buttons and toasts that say "Anna".
pub fn first_name(name: &str) -> String {
    let trimmed = name.trim_matches(is_java_whitespace);
    match trimmed.split(' ').next() {
        Some(first) if !trimmed.is_empty() => first.to_string(),
        _ => "them".to_string(),
    }
}

/// People, not apps: one word gives one letter, where `AppTile::monogram` gives an app's name two.
pub fn initials(name: &str) -> String {
    if is_blank(name) {
        return "?".to_string();
    }
    let mut words = name
        .trim_matches(is_java_whitespace)
        .split([' ', '\t', '\n', '\u{b}', '\u{c}', '\r'])
        .filter(|word| !word.is_empty());
    let first = words.next().map(|word| utf16_prefix(word, 1)).unwrap_or_default();
    let second = words.next().map(|word| utf16_prefix(word, 1)).unwrap_or_default();
    format!("{first}{second}").to_uppercase()
}

fn state_label(state: Standing) -> &'static str {
    match state {
        Standing::Scheduled => "Scheduled",
        Standing::Active => "Active",
        Standing::Pending => "Pending approval",
        Standing::Expired => "Expired",
        Standing::Revoked => "Revoked",
        Standing::Rejected => "Rejected",
    }
}

fn badge_class(state: Standing) -> &'static str {
    match state {
        Standing::Scheduled => "text-bg-info",
        Standing::Active => "text-bg-success",
        Standing::Pending => "text-bg-warning",
        Standing::Expired => "",
        Standing::Revoked | Standing::Rejected => "text-bg-danger",
    }
}

fn reason_of(stored: Option<&str>) -> String {
    stored.unwrap_or_default().trim_matches(is_java_whitespace).to_string()
}

// ---- the chooser ------------------------------------------------------------------------------------------------

const PICK_AN_ACCOUNT: &str = "Pick an account to continue.";
const SET_UP_TWO_FACTOR: &str = "Set up two-factor sign-in to use this account";
const ENTER_CODE: &str = "Enter the 6-digit code.";
const CODE_BLOCKED: &str = "Too many attempts. Wait a while before trying again.";
/// The filter box appears once the list is longer than this.
const FILTER_AFTER: usize = 6;

/// One line on the chooser. `value` is what the form posts: `self` or a delegation id. `owner_first_name` is
/// `None` for the person's own row. `filter_key` is the lowercase text the filter box matches against.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChooserRow {
    pub value: String,
    pub name: String,
    pub sub: String,
    pub warn: Option<String>,
    pub initials: String,
    pub disabled: bool,
    pub owner_first_name: Option<String>,
    pub filter_key: String,
}

/// What the chooser shows: the person's own row first, then each account shared with them. `actor_claim`
/// says whether the application is also told who signs in for the owner.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChooserPage {
    pub application_name: String,
    pub application_slug: String,
    pub signed_in_as: String,
    pub rows: Vec<ChooserRow>,
    pub notify_owner: bool,
    pub actor_claim: bool,
}

impl ChooserPage {
    pub fn own(&self) -> &ChooserRow {
        &self.rows[0]
    }

    pub fn shared(&self) -> &[ChooserRow] {
        &self.rows[1..]
    }

    pub fn shows_filter(&self) -> bool {
        self.rows.len() > FILTER_AFTER
    }

    /// False when every row is disabled: there is nothing to continue with.
    pub fn can_continue(&self) -> bool {
        !self.first_selectable().is_empty()
    }

    /// True when a row is disabled because the person has no second factor, which the account page fixes.
    pub fn needs_two_factor_setup(&self) -> bool {
        self.rows
            .iter()
            .any(|row| row.warn.as_deref() == Some(SET_UP_TWO_FACTOR))
    }

    /// The row to pre-select: the one the link asked for if it is on this page and usable, else the first
    /// one the person can use. The hint is only a hint: it names a row already listed, and picks nothing.
    pub fn preselected(&self, hint: Option<&str>) -> String {
        let hinted = self
            .rows
            .iter()
            .find(|row| !row.disabled && Some(row.value.as_str()) == hint);
        hinted.map_or_else(|| self.first_selectable(), |row| row.value.clone())
    }

    pub fn first_selectable(&self) -> String {
        let usable = self.rows.iter().find(|row| !row.disabled);
        usable.map(|row| row.value.clone()).unwrap_or_default()
    }
}

/// What the chooser decided about a pick or a code.
#[derive(Clone, Debug, PartialEq, Eq)]
enum ChooserDecision {
    /// The answer is accepted: send the browser on carrying this `_as` value.
    Go(String),
    /// The pick needs a fresh code first: show the "One more step" form for this owner.
    AskCode { owner_name: String },
    /// The code or the key was refused, or too many were tried: show the form again with this message.
    ProofRefused {
        owner_name: String,
        message: String,
        by_key: bool,
    },
    /// Not a usable pick (nothing chosen, gone, not allowed): show the list again with this message.
    Refused(String),
}

/// Only the three places that ask for a choice, and only for this application: a chooser that sent the
/// browser anywhere else would be an open redirect carrying a signed marker.
fn safe_next(app: Option<&str>, next: Option<&str>) -> Option<(String, String)> {
    let safe = sanitize_next(next)?;
    let app = app.filter(|app| !is_blank(app))?;
    // No fragment: the marker is appended to the query, and after a '#' it would never reach the server.
    if safe.contains('#') {
        return None;
    }
    let path = safe.split('?').next().unwrap_or_default();
    let ours = path == format!("/saml/{app}/sso") || path == "/oidc/authorize" || path == core::launch_path(app);
    ours.then(|| (app.to_string(), safe))
}

/// `next` without any marker it already carried, plus the new one. `_as` is recognised however its name is
/// percent-encoded: the server decodes names before it reads them.
fn with_marker(next: &str, marker: &str) -> String {
    let Some((base, query)) = next.split_once('?') else {
        return format!("{next}?{}={marker}", core::MARKER_PARAM);
    };
    let is_marker = |pair: &&str| {
        let raw_name = pair.split('=').next().unwrap_or_default();
        parse_urlencoded(raw_name.as_bytes())
            .first()
            .is_none_or(|(name, _)| name == core::MARKER_PARAM)
    };
    let kept: Vec<&str> = query
        .split('&')
        .filter(|pair| !pair.is_empty() && !is_marker(pair))
        .collect();
    let kept = if kept.is_empty() {
        String::new()
    } else {
        format!("{}&", kept.join("&"))
    };
    format!("{base}?{kept}{}={marker}", core::MARKER_PARAM)
}

fn has_own_access(db: &Connection, session: &Session, app: &App) -> Result<bool> {
    Ok(app.is_active() && applications::user_has_access(db, app.id, session.user.id)?)
}

/// True when the policy wants a fresh code and this session was not signed in with one.
fn needs_code(db: &Connection, session: &Session, usable: &Usable) -> Result<bool> {
    Ok(usable.require_mfa && !sessions::is_multi_factor(&sessions::methods_of(db, session.session_token_id)?))
}

fn application(db: &Connection, slug: &str) -> Result<Option<App>> {
    if is_blank(slug) {
        return Ok(None);
    }
    applications::find_by_slug(db, slug)
}

fn name_or_unknown(db: &Connection, user_id: i64) -> Result<String> {
    Ok(core::display_name(db, user_id)?.unwrap_or_else(|| "Unknown".to_string()))
}

fn email_of(user: &User) -> &str {
    user.email.as_ref().map_or("", |(_, original)| original.as_str())
}

/// `None` when the application does not exist, or the person has neither an account shared with them for it
/// nor access of their own, so there is nothing to choose. With no share left the page still lists the
/// person's own row: the chooser never sends the browser on by itself.
fn chooser_page(db: &Connection, session: &Session, app_slug: &str, now: Ts) -> Result<Option<ChooserPage>> {
    let Some(app) = application(db, app_slug)? else {
        return Ok(None);
    };
    let user = &session.user;
    let entries = core::chooser_entries(db, user.id, app.id, now)?;
    let own_access = has_own_access(db, session, &app)?;
    if entries.is_empty() && !own_access {
        return Ok(None);
    }
    let my_name = name_or_unknown(db, user.id)?;
    let my_email = email_of(user);
    let mut rows = vec![ChooserRow {
        value: Choice::SELF.to_string(),
        name: "You".to_string(),
        sub: if my_email.is_empty() {
            my_name.clone()
        } else {
            format!("{my_name} · {my_email}")
        },
        warn: (!own_access).then(|| format!("no access to {}", app.name)),
        initials: initials(&my_name),
        disabled: !own_access,
        owner_first_name: None,
        filter_key: format!("{my_name} {my_email}").to_lowercase(),
    }];
    // Whether a row asks for a code, and whether the person has no way to give one. Same for every row.
    let asks_for_code = match entries.first() {
        Some(first) => needs_code(db, session, &first.usable)?,
        None => false,
    };
    let factor_missing = asks_for_code && !mfa::requires_second_factor(db, user.id)?;
    for entry in &entries {
        let owner = &entry.usable.owner;
        let name = name_or_unknown(db, owner.id)?;
        let first = first_name(&name);
        let warn = match (entry.owner_has_access, factor_missing) {
            (false, _) => Some(format!("{first} no longer has access to {}", app.name)),
            (true, true) => Some(SET_UP_TWO_FACTOR.to_string()),
            (true, false) => None,
        };
        let asks = if warn.is_none() && asks_for_code {
            " · asks for a code"
        } else {
            ""
        };
        rows.push(ChooserRow {
            value: entry.usable.id.to_string(),
            sub: format!(
                "shared by {first} until {}{asks}",
                when(entry.usable.ends_at, &user.timezone, now)
            ),
            initials: initials(&name),
            disabled: warn.is_some(),
            warn,
            owner_first_name: Some(first),
            filter_key: format!("{name} {}", email_of(owner)).to_lowercase(),
            name,
        });
    }
    Ok(Some(ChooserPage {
        application_name: app.name,
        application_slug: app.slug,
        signed_in_as: my_name,
        rows,
        notify_owner: entries.first().is_some_and(|entry| entry.usable.notify_owner),
        actor_claim: entries.first().is_some_and(|entry| entry.usable.actor_claim),
    }))
}

/// What a pick of an owner is worth before any code is typed. Every decision re-reads the delegation: the
/// page that was rendered a minute ago proves nothing about whether the share is still usable now.
enum OwnerPick {
    /// No code is to be typed: straight on.
    Go,
    /// The policy wants a code and the person has no factor to give one with.
    FactorMissing,
    NeedsCode {
        owner_name: String,
    },
    /// The share ended after the page was shown, or the id is not the person's to pick.
    Gone(String),
}

fn owner_pick(db: &Connection, session: &Session, app: &App, delegation_id: i64, now: Ts) -> Result<OwnerPick> {
    let user_id = session.user.id;
    let usable = core::find_usable(db, delegation_id, app.id, now)?.filter(|u| u.delegate_user_id == user_id);
    let Some(usable) = usable else {
        // Names the owner only when the share was the person's own: an id that is someone else's gets the
        // plain refusal, so ids cannot be probed.
        let own = core::find_involving(db, user_id, delegation_id)?
            .filter(|d| d.delegate_user_id == user_id && d.application_id == app.id);
        return Ok(OwnerPick::Gone(match own {
            Some(d) => format!(
                "{} no longer shares {} with you.",
                name_or_unknown(db, d.owner_user_id)?,
                app.name
            ),
            None => PICK_AN_ACCOUNT.to_string(),
        }));
    };
    if !needs_code(db, session, &usable)? {
        return Ok(OwnerPick::Go);
    }
    if !mfa::requires_second_factor(db, user_id)? {
        return Ok(OwnerPick::FactorMissing);
    }
    Ok(OwnerPick::NeedsCode {
        owner_name: name_or_unknown(db, usable.owner.id)?,
    })
}

/// One trip through the chooser: the application, the endpoint to go back to, the row picked so far.
struct Journey {
    app: String,
    next: String,
    choice: Option<String>,
    method: Option<String>,
}

impl Journey {
    fn of(fields: &Fields) -> Option<Journey> {
        let (app, next) = safe_next(fields.get("app"), fields.get("next"))?;
        Some(Journey {
            app,
            next,
            choice: fields.get("choice").map(String::from),
            method: fields.get(MethodRequest::PARAM).map(String::from),
        })
    }
}

struct Chooser {
    app: AppState,
    org: OrgCtx,
    session: std::sync::Arc<Session>,
    page: Page,
}

impl Chooser {
    fn go(&self, choice: Choice) -> ChooserDecision {
        let session = (self.org.slug(), self.session.session_token_id);
        ChooserDecision::Go(core::stamp_choice(&self.app.marker, session, choice, self.app.now()))
    }

    async fn read_page(&self, app_slug: &str) -> Result<Option<ChooserPage>> {
        let (session, slug, now) = (self.session.clone(), app_slug.to_string(), self.app.now());
        self.org.read(move |db| chooser_page(db, &session, &slug, now)).await
    }

    /// What the pick is worth, from one read of the org.
    async fn read_pick(&self, journey: &Journey) -> Result<Option<(Choice, Option<OwnerPick>)>> {
        let Some(choice) = Choice::parse(journey.choice.as_deref()) else {
            return Ok(None);
        };
        let (session, slug, now) = (self.session.clone(), journey.app.clone(), self.app.now());
        self.org
            .read(move |db| {
                let Some(app) = application(db, &slug)? else {
                    return Ok(None);
                };
                Ok(Some(match choice {
                    Choice::Own => (choice, has_own_access(db, &session, &app)?.then_some(OwnerPick::Go)),
                    Choice::AsOwner(id) => (choice, Some(owner_pick(db, &session, &app, id, now)?)),
                }))
            })
            .await
    }

    /// A pick from the first form.
    async fn pick(&self, journey: &Journey) -> Result<ChooserDecision> {
        Ok(match self.read_pick(journey).await? {
            None | Some((_, None)) => ChooserDecision::Refused(PICK_AN_ACCOUNT.to_string()),
            Some((choice, Some(OwnerPick::Go))) => self.go(choice),
            Some((_, Some(OwnerPick::FactorMissing))) => ChooserDecision::Refused(SET_UP_TWO_FACTOR.to_string()),
            Some((_, Some(OwnerPick::NeedsCode { owner_name }))) => ChooserDecision::AskCode { owner_name },
            Some((_, Some(OwnerPick::Gone(message)))) => ChooserDecision::Refused(message),
        })
    }

    /// The code or key answer from the "One more step" form. `budget_left` says whether the attempt budget,
    /// spent before the code is read, still had room.
    async fn verify(
        &self,
        journey: &Journey,
        proof: Proof,
        meta: RequestMeta,
        budget_left: bool,
    ) -> Result<ChooserDecision, Error> {
        if !budget_left {
            let name = self.owner_name(journey).await?;
            return Ok(match name.is_empty() {
                true => ChooserDecision::Refused(PICK_AN_ACCOUNT.to_string()),
                false => Chooser::refusal(name, CODE_BLOCKED, &proof),
            });
        }
        let (choice, owner_name) = match self.read_pick(journey).await? {
            Some((Choice::AsOwner(id), Some(OwnerPick::NeedsCode { owner_name }))) => (Choice::AsOwner(id), owner_name),
            Some((Choice::AsOwner(id), Some(OwnerPick::Go))) => {
                return Ok(self.go(Choice::AsOwner(id)));
            }
            Some((Choice::AsOwner(_), Some(OwnerPick::FactorMissing))) => {
                return Ok(ChooserDecision::Refused(SET_UP_TWO_FACTOR.to_string()));
            }
            Some((Choice::AsOwner(_), Some(OwnerPick::Gone(message)))) => {
                return Ok(ChooserDecision::Refused(message));
            }
            _ => return Ok(ChooserDecision::Refused(PICK_AN_ACCOUNT.to_string())),
        };
        if matches!(&proof, Proof::Code(code) if is_blank(code)) {
            return Ok(Chooser::refusal(owner_name, ENTER_CODE, &proof));
        }
        let ctx = second_factor::mfa_ctx(&self.app, &self.org).await?;
        let attempt = Attempt {
            user_id: self.session.user.id,
            subject: self.session.user.login.clone(),
            proof: proof.clone(),
            meta,
        };
        // It records DELEGATION_CODE_ACCEPTED or DELEGATION_BACKUP_CODE_USED, not a sign-in, and a correct
        // code does not upgrade the session: it only allows issuing this one marker.
        match mfa::verify_for_delegated_sign_in(&ctx, &attempt).await? {
            Outcome::Accepted => Ok(self.go(choice)),
            outcome => Ok(Chooser::refusal(
                owner_name,
                second_factor::message_for(outcome, &proof),
                &proof,
            )),
        }
    }

    /// The name the "One more step" form shows, for a re-render that has no decision of its own.
    async fn owner_name(&self, journey: &Journey) -> Result<String> {
        let (session, slug, now) = (self.session.clone(), journey.app.clone(), self.app.now());
        let choice = Choice::parse(journey.choice.as_deref());
        self.org
            .read(move |db| {
                let (Some(app), Some(Choice::AsOwner(id))) = (application(db, &slug)?, choice) else {
                    return Ok(String::new());
                };
                let usable = core::find_usable(db, id, app.id, now)?.filter(|u| u.delegate_user_id == session.user.id);
                usable.map_or(Ok(String::new()), |u| name_or_unknown(db, u.owner.id))
            })
            .await
    }

    /// A refused key is told by the key button, a refused code under the code field.
    fn refusal(owner_name: String, message: &str, proof: &Proof) -> ChooserDecision {
        ChooserDecision::ProofRefused {
            owner_name,
            message: message.to_string(),
            by_key: proof.is_key_answer(),
        }
    }

    async fn list(self, journey: &Journey, error: Option<String>, hint: Option<&str>) -> Result<Response, Error> {
        let Some(chooser) = self.read_page(&journey.app).await? else {
            return Ok(no_leak(redirect("/home")));
        };
        let picked = chooser.preselected(hint.filter(|hint| !is_blank(hint)));
        let view = ChooseView {
            page: self.page,
            app_slug: chooser.application_slug.clone(),
            next: journey.next.clone(),
            picked,
            chooser: Some(chooser),
            error,
            step: None,
        };
        render(&view).map(no_leak)
    }

    async fn code_form(
        self,
        journey: &Journey,
        owner_name: String,
        errors: (Option<String>, Option<String>),
    ) -> Result<Response, Error> {
        let ctx = second_factor::mfa_ctx(&self.app, &self.org).await?;
        let binding = Binding::delegated_sign_in(self.session.session_token_id);
        let request = MethodRequest::parse(journey.method.as_deref());
        let screen = second_factor::screen_for(&ctx, self.session.user.id, &binding, request).await?;
        let picked = journey.choice.clone().unwrap_or_default();
        let fields = vec![
            ("csrf".to_string(), self.page.csrf_token.clone()),
            ("app".to_string(), journey.app.clone()),
            ("next".to_string(), journey.next.clone()),
            ("choice".to_string(), picked.clone()),
        ];
        let view = ChooseView {
            app_slug: journey.app.clone(),
            next: journey.next.clone(),
            picked,
            chooser: None,
            error: None,
            step: Some(CodeStep {
                owner_name,
                instruction: screen.instruction(),
                screen,
                links: MethodLinks::Post {
                    action: CHOOSER_PATH.to_string(),
                    fields,
                },
                code_error: errors.0,
                key_error: errors.1,
                chooser_url: core::chooser_path_for(&journey.app, &encode_query_param(&journey.next)),
            }),
            page: self.page,
        };
        render(&view).map(no_leak)
    }

    async fn respond(self, decision: ChooserDecision, journey: &Journey) -> Result<Response, Error> {
        match decision {
            // The home page tile POSTs to launch, so the answer has to go back as a POST too.
            ChooserDecision::Go(marker) if journey.next.starts_with("/apps/") && journey.next.ends_with("/launch") => {
                let view = LaunchView {
                    page: self.page,
                    launch_path: journey.next.clone(),
                    marker,
                };
                render(&view).map(no_leak)
            }
            ChooserDecision::Go(marker) => Ok(no_leak(redirect(&with_marker(&journey.next, &marker)))),
            ChooserDecision::AskCode { owner_name } => self.code_form(journey, owner_name, (None, None)).await,
            ChooserDecision::ProofRefused {
                owner_name,
                message,
                by_key,
            } => {
                let errors = if by_key {
                    (None, Some(message))
                } else {
                    (Some(message), None)
                };
                self.code_form(journey, owner_name, errors).await
            }
            ChooserDecision::Refused(message) => {
                let hint = journey.choice.clone();
                self.list(journey, Some(message), hint.as_deref()).await
            }
        }
    }
}

async fn choose(
    State(app): State<AppState>,
    org: OrgCtx,
    SignedIn(session): SignedIn,
    page: Page,
    query: RawQuery,
) -> Result<Response, Error> {
    let fields = Fields::of_query(query);
    let Some(journey) = Journey::of(&fields) else {
        return Ok(no_leak(redirect("/home")));
    };
    let chooser = Chooser {
        app,
        org,
        session,
        page,
    };
    chooser.list(&journey, None, fields.get(core::HINT_PARAM)).await
}

async fn pick(
    State(app): State<AppState>,
    org: OrgCtx,
    SignedIn(session): SignedIn,
    page: Page,
    body: Bytes,
) -> Result<Response, Error> {
    let Some(journey) = Journey::of(&Fields::of_body(&body)) else {
        return Ok(no_leak(redirect("/home")));
    };
    let chooser = Chooser {
        app,
        org,
        session,
        page,
    };
    let decision = chooser.pick(&journey).await?;
    chooser.respond(decision, &journey).await
}

async fn verify(
    State(app): State<AppState>,
    org: OrgCtx,
    SignedIn(session): SignedIn,
    page: Page,
    meta: RequestMeta,
    body: Bytes,
) -> Result<Response, Error> {
    let fields = Fields::of_body(&body);
    let Some(journey) = Journey::of(&fields) else {
        return Ok(no_leak(redirect("/home")));
    };
    // Same per-attempt budget as /login/verify, keyed by this browser session rather than a pending sign-in.
    // Spent before the code is read, so a client that skips the form still pays. Session ids are numbered per
    // org and the buckets are per node, so the org is part of the key.
    let binding = Binding::delegated_sign_in(session.session_token_id);
    let proof = Proof::of(fields.get("code"), fields.get("credential"), binding);
    let key = format!("delegation:{}:{}", org.slug(), session.session_token_id);
    let budget_left = app.limits.try_consume("mfa-pending", &key);
    let chooser = Chooser {
        app,
        org,
        session,
        page,
    };
    let decision = chooser.verify(&journey, proof, meta, budget_left).await?;
    chooser.respond(decision, &journey).await
}

/// The "One more step" form for one owner.
pub struct CodeStep {
    pub owner_name: String,
    pub instruction: String,
    pub screen: SecondFactorScreen,
    pub links: MethodLinks,
    pub code_error: Option<String>,
    pub key_error: Option<String>,
    pub chooser_url: String,
}

#[derive(Template)]
#[template(path = "auth/delegation-choose.html")]
pub struct ChooseView {
    pub page: Page,
    pub app_slug: String,
    pub next: String,
    pub picked: String,
    pub chooser: Option<ChooserPage>,
    pub error: Option<String>,
    pub step: Option<CodeStep>,
}

impl ChooseView {
    pub fn title(&self) -> &'static str {
        if self.step.is_some() {
            "One more step"
        } else {
            "Choose account"
        }
    }
}

#[derive(Template)]
#[template(path = "auth/delegation-launch.html")]
pub struct LaunchView {
    pub page: Page,
    pub launch_path: String,
    pub marker: String,
}

// ---- lists shared by the profile and admin pages ----------------------------------------------------------------

/// One tab's list: a page of rows and what it took to get them. `show_search` is false while the whole list
/// fits on one page and nothing is typed, so a short list carries no controls.
#[derive(Clone, Debug, PartialEq)]
pub struct Panel<T> {
    pub tab: &'static str,
    /// The fixed order of the list, for the pager's links.
    pub sort: Sort,
    pub rows: Vec<T>,
    pub paging: TablePage,
    pub q: String,
    pub show_search: bool,
}

impl<T> Panel<T> {
    fn of(tab: &'static str, rows: Vec<T>, paging: TablePage, q: Option<&str>) -> Panel<T> {
        Panel {
            tab,
            sort: match tab {
                "apps" => Sort::new("name", SortDir::Asc),
                "pending" => Sort::new("when", SortDir::Asc),
                _ => Sort::new("when", SortDir::Desc),
            },
            rows,
            show_search: q.is_some() || paging.total() > i64::from(PAGE_SIZE),
            q: q.unwrap_or_default().to_string(),
            paging,
        }
    }

    pub fn is_filtered(&self) -> bool {
        !self.q.is_empty()
    }

    /// This tab and its search as the start of a pager link's query, so a link opened in a new tab lands here.
    pub fn link_query(&self) -> String {
        match self.is_filtered() {
            true => format!("tab={}&q={}&", self.tab, url_encode_form(&self.q)),
            false => format!("tab={}&", self.tab),
        }
    }
}

fn slice_of(paging: &TablePage) -> Slice {
    Slice {
        limit: i64::from(paging.size()),
        offset: paging.offset(),
    }
}

/// A piece of an activity sentence; the template bolds the `strong` ones, which are people's names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TextPart {
    pub text: String,
    pub strong: bool,
}

fn plain(text: impl Into<String>) -> TextPart {
    TextPart {
        text: text.into(),
        strong: false,
    }
}

fn name(text: impl Into<String>) -> TextPart {
    TextPart {
        text: text.into(),
        strong: true,
    }
}

/// One line of "Activity" or of the admin's recent events. `application` is empty once the application is gone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActivityRowView {
    pub text: Vec<TextPart>,
    pub application: String,
    pub when_iso: String,
    pub when_text: String,
    pub ip: String,
}

fn activity_view(row: &ActivityRow, text: Vec<TextPart>, zone: &str, now: Ts) -> ActivityRowView {
    ActivityRowView {
        text,
        application: row.application_name.clone().unwrap_or_default(),
        when_iso: row.occurred_at.to_java_string(),
        when_text: when(row.occurred_at, zone, now),
        ip: row.source_ip.clone().unwrap_or_default(),
    }
}

/// Says one delegation event from the viewer's side: the owner reads "Bartek signed in to Jira as you", the
/// delegate reads "You signed in to Jira as Anna" (Java DelegationActivityText).
pub fn activity_text(row: &ActivityRow, viewer_id: i64) -> Vec<TextPart> {
    let is_owner = row.owner_user_id == Some(viewer_id);
    let by_viewer = row.actor_user_id == Some(viewer_id);
    let app = row.application_name.as_deref().unwrap_or("an application");
    let owner = name(row.owner_name.as_deref().unwrap_or("someone"));
    let delegate = name(row.delegate_name.as_deref().unwrap_or("someone"));
    let waiting = row.detail.as_deref() == Some("PENDING");
    match row.event_type {
        EventType::SignedInAs if is_owner => {
            vec![delegate, plain(format!(" signed in to {app} as you"))]
        }
        EventType::SignedInAs => vec![plain(format!("You signed in to {app} as ")), owner],
        EventType::Created if is_owner && by_viewer && waiting => {
            vec![
                plain(format!("You asked to share {app} with ")),
                delegate,
                plain(", waiting for approval"),
            ]
        }
        EventType::Created if is_owner && by_viewer => {
            vec![plain(format!("You shared {app} with ")), delegate]
        }
        EventType::Created if is_owner => vec![
            name(row.actor_name.as_deref().unwrap_or("An administrator")),
            plain(format!(" shared {app} with ")),
            delegate,
            plain(" for you"),
        ],
        EventType::Created if waiting => {
            vec![
                owner,
                plain(format!(" asked to share {app} with you, waiting for approval")),
            ]
        }
        EventType::Created | EventType::Approved if !is_owner => {
            vec![owner, plain(format!(" shared {app} with you"))]
        }
        EventType::Created | EventType::Approved => {
            vec![
                plain(format!("Your request to share {app} with ")),
                delegate,
                plain(" was approved"),
            ]
        }
        EventType::Rejected if is_owner => {
            vec![
                plain(format!("Your request to share {app} with ")),
                delegate,
                plain(" was rejected"),
            ]
        }
        EventType::Rejected => vec![owner, plain(format!("’s request to share {app} with you was rejected"))],
        EventType::Expired if is_owner => {
            vec![
                plain("Your delegation to "),
                delegate,
                plain(format!(" for {app} expired")),
            ]
        }
        EventType::Expired => vec![owner, plain(format!("’s {app} account expired"))],
        EventType::Revoked => revoked_text(row, (is_owner, by_viewer), app, (owner, delegate)),
    }
}

fn revoked_text(
    row: &ActivityRow,
    (is_owner, by_viewer): (bool, bool),
    app: &str,
    (owner, delegate): (TextPart, TextPart),
) -> Vec<TextPart> {
    let by_a_party = row.actor_user_id.is_some()
        && (row.actor_user_id == row.delegate_user_id || row.actor_user_id == row.owner_user_id);
    let ending = match (by_viewer, row.actor_user_id.is_none(), by_a_party) {
        (true, _, _) if is_owner => return vec![plain("You revoked the delegation to "), delegate],
        (true, _, _) => {
            return vec![plain("You stopped using "), owner, plain(format!("’s {app} account"))];
        }
        (_, true, _) => " ended: an account or application changed",
        (_, _, true) if is_owner => {
            return vec![delegate, plain(format!(" stopped using your {app} account"))];
        }
        (_, _, true) => {
            return vec![owner, plain(format!(" revoked the delegation to you for {app}"))];
        }
        _ => " was revoked by an administrator",
    };
    match is_owner {
        true => vec![
            plain("Your delegation to "),
            delegate,
            plain(format!(" for {app}{ending}")),
        ],
        false => vec![owner, plain(format!("’s {app} account{ending}"))],
    }
}

/// Says one delegation event from the admin's side (Java AdminEventText): "Bartek signed in to Jira as Anna".
pub fn admin_event_text(row: &ActivityRow) -> Vec<TextPart> {
    let app = row.application_name.as_deref().unwrap_or("an application");
    let owner = row.owner_name.as_deref().unwrap_or("someone");
    let delegate = row.delegate_name.as_deref().unwrap_or("someone");
    let actor = name(row.actor_name.as_deref().unwrap_or("The system"));
    let pair = format!("from {owner} to {delegate} for {app}");
    let waiting = if row.detail.as_deref() == Some("PENDING") {
        ", waiting for approval"
    } else {
        ""
    };
    match row.event_type {
        EventType::SignedInAs => vec![name(delegate), plain(format!(" signed in to {app} as ")), name(owner)],
        EventType::Created => vec![actor, plain(format!(" created a delegation {pair}{waiting}"))],
        EventType::Approved => vec![actor, plain(format!(" approved the delegation {pair}"))],
        EventType::Rejected => vec![actor, plain(format!(" rejected the delegation {pair}"))],
        EventType::Revoked => vec![actor, plain(format!(" revoked a delegation {pair}"))],
        EventType::Expired => vec![
            name(owner),
            plain(format!("’s delegation to {delegate} for {app} expired")),
        ],
    }
}

// ---- /profile/delegations ---------------------------------------------------------------------------------------

/// One line of "Shared by me". `revocable` covers waiting, scheduled and running shares.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MineRowView {
    pub id: i64,
    pub name: String,
    pub email: String,
    pub initials: String,
    pub application: String,
    pub from_iso: String,
    pub from_text: String,
    pub until_iso: String,
    pub until_text: String,
    pub status_label: &'static str,
    pub status_class: &'static str,
    pub revocable: bool,
    pub reason: String,
}

/// One card of "Shared with me". `open_href` is `None` when the application has no entry point to send the
/// person to; `started` is false for a share that begins later, which cannot be opened yet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WithCardView {
    pub id: i64,
    pub owner_name: String,
    pub initials: String,
    pub window_label: String,
    pub open_href: Option<String>,
    pub open_label: String,
    pub started: bool,
    pub reason: String,
}

async fn issuer_of(app: &AppState, org: &OrgCtx) -> Result<String, Error> {
    Ok(app.tenancy.org_url(org.slug(), "").await?)
}

/// Builds the three lists of the profile page, one page of each, for one user.
struct ProfileLists<'a> {
    db: &'a Connection,
    user: &'a User,
    issuer: &'a str,
    now: Ts,
}

impl ProfileLists<'_> {
    fn search(&self, q: Option<&str>) -> Search {
        Search::of(self.user.id, q, self.now)
    }

    fn mine(&self, q: Option<&str>, page: i32) -> Result<Panel<MineRowView>> {
        let search = self.search(q);
        let paging = TablePage::of(page, PAGE_SIZE, core::count_shared_by_me(self.db, &search)?);
        let zone = &self.user.timezone;
        let rows = core::shared_by_me(self.db, &search, slice_of(&paging))?
            .into_iter()
            .map(|row| {
                let state = Standing::of(row.status, row.starts_at, row.ends_at, self.now);
                MineRowView {
                    id: row.id,
                    initials: initials(&row.delegate_name),
                    name: row.delegate_name,
                    email: row.delegate_email.unwrap_or_default(),
                    application: row.application_name,
                    from_iso: row.starts_at.to_java_string(),
                    from_text: when(row.starts_at, zone, self.now),
                    until_iso: row.ends_at.to_java_string(),
                    until_text: when(row.ends_at, zone, self.now),
                    status_label: state_label(state),
                    status_class: badge_class(state),
                    revocable: state.is_revocable(),
                    reason: reason_of(row.reason.as_deref()),
                }
            });
        Ok(Panel::of("mine", rows.collect(), paging, search.q.as_deref()))
    }

    fn with(&self, q: Option<&str>, page: i32) -> Result<Panel<WithCardView>> {
        let search = self.search(q);
        let paging = TablePage::of(page, PAGE_SIZE, core::count_shared_with_me(self.db, &search)?);
        let zone = &self.user.timezone;
        let rows = core::shared_with_me(self.db, &search, slice_of(&paging))?
            .into_iter()
            .map(|row| {
                let started = !self.now.is_before(row.starts_at);
                let until = when(row.ends_at, zone, self.now);
                let app = &row.application_name;
                // A SAML application that allows IdP-initiated sign-in goes through the chooser, which hands the
                // answer back to the launch endpoint, with this owner preselected. Anything else goes to its own
                // entry point: it cannot carry the choice, but the chooser appears when the application sends
                // the browser to sign in.
                let through_chooser = row.application_kind == AppKind::Saml && row.allow_idp_initiated;
                WithCardView {
                    id: row.id,
                    initials: initials(&row.owner_name),
                    window_label: match started {
                        true => format!("{app} · until {until}"),
                        false => format!("{app} · from {} until {until}", when(row.starts_at, zone, self.now)),
                    },
                    open_href: match through_chooser {
                        true => Some(core::chooser_path_for_launch(&row.application_slug, Some(row.id))),
                        false => {
                            let initiate_login_uri = row.initiate_login_uri.as_deref();
                            registration::launch_url(initiate_login_uri, row.launcher_url.clone(), self.issuer)
                                .filter(|url| !is_blank(url))
                        }
                    },
                    open_label: match through_chooser {
                        true => format!("Open {app} as {}", first_name(&row.owner_name)),
                        false => format!("Open {app}"),
                    },
                    started,
                    reason: reason_of(row.reason.as_deref()),
                    owner_name: row.owner_name,
                }
            });
        Ok(Panel::of("with", rows.collect(), paging, search.q.as_deref()))
    }

    fn activity(&self, q: Option<&str>, page: i32) -> Result<Panel<ActivityRowView>> {
        let search = self.search(q);
        let paging = TablePage::of(page, PAGE_SIZE, core::count_activity(self.db, &search)?);
        let rows = core::activity(self.db, &search, slice_of(&paging))?;
        let views = rows
            .iter()
            .map(|row| activity_view(row, activity_text(row, self.user.id), &self.user.timezone, self.now));
        Ok(Panel::of("activity", views.collect(), paging, search.q.as_deref()))
    }

    /// The tab badge counts the whole list: a search narrows the rows, not how many shares there are.
    fn with_count(&self, with: &Panel<WithCardView>) -> Result<i64> {
        match with.is_filtered() {
            true => core::count_shared_with_me(self.db, &self.search(None)),
            false => Ok(with.paging.total()),
        }
    }
}

fn normalise_tab(raw: Option<&str>) -> &'static str {
    match raw {
        Some("with") => "with",
        Some("activity") => "activity",
        _ => "mine",
    }
}

/// The three panels; `None` while sharing is disabled for the org.
pub struct ProfilePanels {
    pub mine: Panel<MineRowView>,
    pub with: Panel<WithCardView>,
    pub activity: Panel<ActivityRowView>,
    pub with_count: i64,
}

#[derive(Template)]
#[template(path = "profile/delegations.html")]
pub struct ProfileView {
    pub page: Page,
    pub org_name: String,
    pub ability: SharingAbility,
    pub tab: &'static str,
    pub panels: Option<ProfilePanels>,
    pub actor_claim: bool,
}

impl ProfileView {
    pub fn can_share(&self) -> bool {
        matches!(self.ability, SharingAbility::Allowed { .. })
    }

    pub fn application_sees(&self) -> &'static str {
        match self.actor_claim {
            true => "The application sees you, and is told who signed in for you.",
            false => "The application sees only you.",
        }
    }

    pub fn activity_note(&self) -> &'static str {
        match self.actor_claim {
            true => "Newest first. The application is also told who signed in as you.",
            false => {
                "Newest first. Sign-ins as you are recorded by the identity provider; the application cannot tell."
            }
        }
    }

    /// What happens to a new share, said under the tabs; empty when the person cannot share.
    pub fn mode_note(&self) -> &'static str {
        match self.ability {
            SharingAbility::Allowed {
                needs_approval: true, ..
            } => "New shares wait for an admin to approve them.",
            SharingAbility::Allowed { .. } => "New shares start right away (or at the start date).",
            _ => "",
        }
    }

    /// Why the person cannot share, beside the tabs; `None` when they can or sharing is off.
    pub fn cannot_share_note(&self) -> Option<String> {
        match &self.ability {
            SharingAbility::AdminsOnly => Some(format!(
                "Only admins can share accounts in {}. Ask an admin.",
                self.org_name
            )),
            SharingAbility::Barred(group) => Some(format!(
                "You’re in {group}. {} doesn’t allow sharing accounts of this group.",
                self.org_name
            )),
            _ => None,
        }
    }

    pub fn selected(&self, tab: &str) -> &'static str {
        if self.tab == tab { "true" } else { "false" }
    }

    pub fn tabindex(&self, tab: &str) -> &'static str {
        if self.tab == tab { "0" } else { "-1" }
    }
}

#[derive(Template)]
#[template(path = "profile/delegations-mine-region.html")]
struct MineRegion {
    panel: Panel<MineRowView>,
}

#[derive(Template)]
#[template(path = "profile/delegations-with-refresh.html")]
struct WithRefresh {
    panel: Panel<WithCardView>,
    with_count: i64,
}

#[derive(Template)]
#[template(path = "profile/delegations-activity-region.html")]
struct ActivityRegion {
    panel: Panel<ActivityRowView>,
}

async fn profile_page(
    State(app): State<AppState>,
    org: OrgCtx,
    SignedIn(session): SignedIn,
    htmx: Htmx,
    page: Page,
    query: RawQuery,
) -> Result<Response, Error> {
    let fields = Fields::of_query(query);
    let (tab, now, is_htmx) = (normalise_tab(fields.get("tab")), app.now(), htmx.0);
    let (q, number) = (fields.get("q").map(String::from), fields.page());
    let (user, issuer) = (session.user.clone(), issuer_of(&app, &org).await?);
    // One tab's list on its own, for the search box, the pager and the refresh after a change.
    if is_htmx {
        let region = org
            .read(move |db| {
                let lists = ProfileLists {
                    db,
                    user: &user,
                    issuer: &issuer,
                    now,
                };
                profile_region(&lists, tab, q.as_deref(), number)
            })
            .await?;
        return Ok(no_leak(region?));
    }
    let page = super::profile::with_nav(&org, page, htmx).await?;
    let view = org
        .read(move |db| {
            let lists = ProfileLists {
                db,
                user: &user,
                issuer: &issuer,
                now,
            };
            let ability = core::sharing_for(db, user.id)?;
            // Every tab; the search and page number apply to `tab` only, the others show their first page.
            let of = |name: &str| {
                if tab == name { (q.as_deref(), number) } else { (None, 1) }
            };
            let panels = match ability {
                SharingAbility::Disabled => None,
                _ => {
                    let with = lists.with(of("with").0, of("with").1)?;
                    Some(ProfilePanels {
                        mine: lists.mine(of("mine").0, of("mine").1)?,
                        activity: lists.activity(of("activity").0, of("activity").1)?,
                        with_count: lists.with_count(&with)?,
                        with,
                    })
                }
            };
            Ok(ProfileView {
                page,
                org_name: value(db, "SELECT name FROM organization WHERE id = 1", [])?,
                actor_claim: core::load_policy(db)?.actor_claim,
                ability,
                tab,
                panels,
            })
        })
        .await?;
    render(&view).map(no_leak)
}

fn profile_region(lists: &ProfileLists<'_>, tab: &str, q: Option<&str>, page: i32) -> Result<Result<Response, Error>> {
    Ok(match tab {
        "with" => {
            let panel = lists.with(q, page)?;
            let with_count = lists.with_count(&panel)?;
            render(&WithRefresh { panel, with_count })
        }
        "activity" => render(&ActivityRegion {
            panel: lists.activity(q, page)?,
        }),
        _ => render(&MineRegion {
            panel: lists.mine(q, page)?,
        }),
    })
}

/// A share removed since the page loaded, with its application or its owner: the fresh list drops the row.
fn gone_toast() -> String {
    changed(toast::error("Shared accounts", "That share is no longer there."))
}

/// What happens to a session already open in the application: only OIDC has a back-channel.
fn open_session_note(app: Option<&App>, name: &str) -> String {
    match app.map(|app| app.kind) {
        Some(AppKind::Saml) => {
            format!("{name} is not told, so a session already open there runs until {name} ends it.")
        }
        _ => format!(
            "{name} is asked to sign them out where it supports that, and their tokens stop working within 5 minutes."
        ),
    }
}

/// The owner ends a share they made, or withdraws a request; the delegate gives up a share they were given.
async fn end_own(
    app: &AppState,
    org: &OrgCtx,
    session: &Session,
    id: i64,
    meta: &RequestMeta,
    as_owner: bool,
) -> Result<String, Error> {
    let (user_id, now) = (session.user.id, app.now());
    let found = org
        .read(move |db| {
            let found = core::find_involving(db, user_id, id)?;
            let mine = found.filter(|d| {
                if as_owner {
                    d.owner_user_id == user_id
                } else {
                    d.delegate_user_id == user_id
                }
            });
            let Some(d) = mine else {
                return Ok(None);
            };
            let other = if as_owner { d.delegate_user_id } else { d.owner_user_id };
            let other_name = core::display_name(db, other)?.unwrap_or_else(|| "They".to_string());
            Ok(Some((
                d.state(now),
                applications::find_by_id(db, d.application_id)?,
                first_name(&other_name),
            )))
        })
        .await?;
    let Some((state, application, first)) = found else {
        return Ok(gone_toast());
    };
    let outcome = Delegations::of(app, org).revoke(user_id, id, origin(meta)).await?;
    let app_name = application.as_ref().map_or("the application", |a| a.name.as_str());
    Ok(changed(match (outcome, as_owner) {
        (Err(reason), true) => toast::error("Could not revoke", reason),
        (Err(reason), false) => toast::error("Could not save", reason),
        (Ok(_), false) => toast::info(
            "Shared accounts",
            &format!("You can no longer sign in to {app_name} as {first}."),
        ),
        (Ok(_), true) => {
            let ended = format!("Revoked. {first} can no longer sign in to {app_name} as you.");
            let text = match state {
                Standing::Pending => "Request withdrawn.".to_string(),
                Standing::Scheduled => ended,
                _ => format!("{ended} {}", open_session_note(application.as_ref(), app_name)),
            };
            toast::info("Shared accounts", &text)
        }
    }))
}

async fn profile_revoke(
    State(app): State<AppState>,
    org: OrgCtx,
    SignedIn(session): SignedIn,
    meta: RequestMeta,
    Path(id): Path<i64>,
    body: Bytes,
) -> Result<Response, Error> {
    let fields = Fields::of_body(&body);
    let trigger = end_own(&app, &org, &session, id, &meta, true).await?;
    let (user, now, q, number) = (
        session.user.clone(),
        app.now(),
        fields.get("q").map(String::from),
        fields.page(),
    );
    let issuer = issuer_of(&app, &org).await?;
    let panel = org
        .read(move |db| {
            let lists = ProfileLists {
                db,
                user: &user,
                issuer: &issuer,
                now,
            };
            lists.mine(q.as_deref(), number)
        })
        .await?;
    let region = render(&MineRegion { panel })?;
    Ok(no_leak(([("hx-trigger", trigger)], region).into_response()))
}

async fn profile_stop(
    State(app): State<AppState>,
    org: OrgCtx,
    SignedIn(session): SignedIn,
    meta: RequestMeta,
    Path(id): Path<i64>,
    body: Bytes,
) -> Result<Response, Error> {
    let fields = Fields::of_body(&body);
    let trigger = end_own(&app, &org, &session, id, &meta, false).await?;
    let (user, now, q, number) = (
        session.user.clone(),
        app.now(),
        fields.get("q").map(String::from),
        fields.page(),
    );
    let issuer = issuer_of(&app, &org).await?;
    let region = org
        .read(move |db| {
            let lists = ProfileLists {
                db,
                user: &user,
                issuer: &issuer,
                now,
            };
            profile_region(&lists, "with", q.as_deref(), number)
        })
        .await??;
    Ok(no_leak(([("hx-trigger", trigger)], region).into_response()))
}

/// The share dialog's fields as the person typed them, so a rejected save shows them back with what was
/// wrong. The labels name the picked people for the pickers; `banner` is a problem with the whole request.
/// The profile dialog has no owner field: a message about the owner is about the person themselves there.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ShareForm {
    pub owner_id: String,
    pub owner_label: String,
    pub delegate_id: String,
    pub delegate_label: String,
    pub app_ids: Vec<i64>,
    pub from: String,
    pub until: String,
    pub reason: String,
    pub errors: Vec<(&'static str, String)>,
    pub banner: Option<String>,
}

impl ShareForm {
    fn sent(fields: &Fields) -> ShareForm {
        ShareForm {
            owner_id: fields.text("owner"),
            delegate_id: fields.text("delegate"),
            app_ids: fields.ids("apps"),
            from: fields.text("from"),
            until: fields.text("until"),
            reason: fields.text("reason"),
            ..ShareForm::default()
        }
    }

    fn request(&self, owner_user_id: i64, zone: &str) -> NewRequest {
        NewRequest {
            owner_user_id,
            // 0 is no user, so the service answers "pick someone from the suggestions".
            delegate_user_id: parse_id(&self.delegate_id).unwrap_or(0),
            app_ids: self.app_ids.clone(),
            from: parse_local(&self.from, zone),
            until: parse_local(&self.until, zone),
            reason: self.reason.trim_matches(is_java_whitespace).to_string(),
            zone: zone.to_string(),
        }
    }

    pub fn has_app(&self, id: &i64) -> bool {
        self.app_ids.contains(id)
    }

    pub fn error(&self, field: &str) -> Option<&str> {
        let found = self.errors.iter().find(|(name, _)| *name == field);
        found.map(|(_, message)| message.as_str())
    }

    /// The one message under the dates: a problem with the start comes before one with the end.
    pub fn when_error(&self) -> Option<&str> {
        self.error("from").or(self.error("until"))
    }

    pub fn profile_banner(&self) -> Option<&str> {
        self.banner.as_deref().or(self.error("owner"))
    }
}

/// Everything a share dialog prints. `out_from` and `out_until` are the "I'm out of office" prefill, worked
/// out on the server in the person's own time zone, named in `zone`. `listed` of `all_apps` applications
/// allow delegation. When `allowed` is false the profile dialog shows only the reason, with no fields.
#[derive(Template)]
#[template(path = "profile/delegation-share.html")]
pub struct ShareView {
    pub csrf_token: String,
    pub fresh: String,
    pub form: ShareForm,
    pub apps: Vec<DelegationApp>,
    pub all_apps: i64,
    pub max_days: i32,
    pub out_from: String,
    pub out_until: String,
    pub zone: String,
    pub allowed: bool,
}

#[derive(Template)]
#[template(path = "admin/delegations-new.html")]
pub struct AdminShareView {
    pub share: ShareView,
}

/// What a dialog needs besides the form: who opened it, with which stamp, and the moment.
struct Dialog<'a> {
    session: &'a Session,
    csrf_token: String,
    fresh: String,
    now: Ts,
}

impl Dialog<'_> {
    fn view(&self, form: ShareForm, apps: Vec<DelegationApp>, all_apps: i64, max_days: Option<i32>) -> ShareView {
        let zone = &self.session.user.timezone;
        let (out_from, out_until) = out_of_office(self.now, zone, max_days.unwrap_or(0));
        ShareView {
            csrf_token: self.csrf_token.clone(),
            fresh: self.fresh.clone(),
            form,
            apps,
            all_apps,
            max_days: max_days.unwrap_or(0),
            out_from,
            out_until,
            zone: zone.clone(),
            allowed: max_days.is_some(),
        }
    }

    /// The profile dialog: the applications the owner can access that allow delegation ("N of M").
    fn profile(&self, db: &Connection, ability: &SharingAbility, mut form: ShareForm) -> Result<ShareView> {
        let accessible = core::accessible_apps(db, self.session.user.id)?;
        let all = accessible.len() as i64;
        let offered = accessible.into_iter().filter(|app| app.allows_delegation).collect();
        let max_days = match ability {
            SharingAbility::Allowed { policy, .. } => Some(policy.max_days),
            _ => None,
        };
        // The picked person's name, for the picker to show them again. Only for somebody who may share:
        // anyone else could otherwise read names by posting ids.
        if let (Some(_), Some(id)) = (max_days, parse_id(&form.delegate_id)) {
            form.delegate_label = core::find_person(db, id)?.map(|p| p.name).unwrap_or_default();
        }
        Ok(self.view(form, offered, all, max_days))
    }

    fn admin(&self, db: &Connection, mut form: ShareForm) -> Result<AdminShareView> {
        let label = |raw: &str| -> Result<String> {
            let person = match parse_id(raw) {
                Some(id) => core::find_person(db, id)?,
                None => None,
            };
            Ok(person.map(|p| p.name).unwrap_or_default())
        };
        form.owner_label = label(&form.owner_id)?;
        form.delegate_label = label(&form.delegate_id)?;
        let max_days = core::load_policy(db)?.max_days;
        Ok(AdminShareView {
            share: self.view(form, core::offered_apps(db)?, core::app_counts(db)?.1, Some(max_days)),
        })
    }
}

/// The dialog's form, fresh: the start is now, and the application list is as it is now. Asks for a recent
/// sign-in before the form is filled in, and stamps the form so [`share`] takes it for a while after.
async fn share_form(
    State(app): State<AppState>,
    org: OrgCtx,
    SignedIn(session): SignedIn,
    page: Page,
) -> Result<Response, Error> {
    app.require_fresh(&session, PROFILE)?;
    let dialog_session = session.clone();
    let (fresh, now) = (app.form_stamp(&org, &session, None)?, app.now());
    let (allowed, view) = org
        .read(move |db| {
            let dialog = Dialog {
                session: &dialog_session,
                csrf_token: page.csrf_token,
                fresh,
                now,
            };
            let ability = core::sharing_for(db, dialog_session.user.id)?;
            let zone = &dialog_session.user.timezone;
            let form = match &ability {
                SharingAbility::Allowed { policy, .. } => ShareForm {
                    from: local_input(&zoned(now, zone)),
                    until: default_until(now, zone, policy.max_days),
                    ..ShareForm::default()
                },
                _ => ShareForm {
                    banner: Some("You can’t share your account right now.".to_string()),
                    ..ShareForm::default()
                },
            };
            Ok((
                matches!(ability, SharingAbility::Allowed { .. }),
                dialog.profile(db, &ability, form)?,
            ))
        })
        .await?;
    let status = if allowed { StatusCode::OK } else { StatusCode::FORBIDDEN };
    Ok(no_leak(with_status(status, render(&view)?)))
}

fn created_toast(count: usize, waiting: bool) -> String {
    let noun = if count == 1 { "delegation" } else { "delegations" };
    let ending = if waiting { "sent for approval." } else { "created." };
    toast::with_events(
        toast::info("Shared accounts", &format!("{count} {noun} {ending}")),
        &[CREATED, CHANGED],
    )
}

/// Creates the shares. The owner is always the signed-in user and the role is always the owner's, whatever
/// the request says: nothing in the form names either. A share lets someone sign in as this account and
/// outlives a password change, so a stolen session must not be enough to make one: the form was opened under
/// a fresh sign-in, which its stamp proves.
async fn share(
    State(app): State<AppState>,
    org: OrgCtx,
    SignedIn(session): SignedIn,
    page: Page,
    meta: RequestMeta,
    body: Bytes,
) -> Result<Response, Error> {
    let fields = Fields::of_body(&body);
    let posted = fields.get(FRESH_FORM_STAMP);
    app.require_fresh_or_stamp(&org, &session, PROFILE, posted)?;
    let fresh = app.form_stamp(&org, &session, posted)?;
    let user = &session.user;
    let form = ShareForm::sent(&fields);
    let request = form.request(user.id, &user.timezone);
    let outcome = Delegations::of(&app, &org)
        .create(Actor::OwnerSelf(user.id), request, origin(&meta))
        .await?;
    let (dialog_session, now, user_id) = (session.clone(), app.now(), user.id);
    let (status, form) = match outcome {
        Creation::Created(created) => {
            let ability = org.read(move |db| core::sharing_for(db, user_id)).await?;
            let waiting = matches!(
                ability,
                SharingAbility::Allowed {
                    needs_approval: true,
                    ..
                }
            );
            return Ok(triggered(created_toast(created.len(), waiting)));
        }
        Creation::Invalid(errors) => (StatusCode::UNPROCESSABLE_ENTITY, ShareForm { errors, ..form }),
        Creation::Forbidden(reason) => (
            StatusCode::FORBIDDEN,
            ShareForm {
                banner: Some(reason.to_string()),
                ..form
            },
        ),
    };
    let view = org
        .read(move |db| {
            let dialog = Dialog {
                session: &dialog_session,
                csrf_token: page.csrf_token,
                fresh,
                now,
            };
            dialog.profile(db, &core::sharing_for(db, user_id)?, form)
        })
        .await?;
    Ok(no_leak(with_status(status, render(&view)?)))
}

fn typed_text(fields: &Fields) -> Option<String> {
    let typed = fields.get("q").unwrap_or_default().trim_matches(is_java_whitespace);
    (typed.encode_utf16().count() >= LOOKUP_MIN_CHARS).then(|| typed.to_string())
}

/// People whose name, login or email contains the typed text, for the picker; the asker is left out.
async fn profile_people(org: OrgCtx, SignedIn(session): SignedIn, query: RawQuery) -> Result<Response, Error> {
    let (typed, user_id) = (typed_text(&Fields::of_query(query)), session.user.id);
    let found = org
        .read(move |db| {
            if !matches!(core::sharing_for(db, user_id)?, SharingAbility::Allowed { .. }) {
                return Ok(None);
            }
            Ok(Some(match typed {
                Some(typed) => core::people(db, user_id, &typed, LOOKUP_MAX)?,
                None => Vec::new(),
            }))
        })
        .await?;
    match found {
        Some(people) => Ok(no_leak(axum::Json(people).into_response())),
        None => Err(Error::status(StatusCode::FORBIDDEN)),
    }
}

// ---- /admin/delegations -----------------------------------------------------------------------------------------

const SORT_KEYS: [&str; 6] = ["owner", "delegate", "app", "from", "until", "status"];

/// One line of the admin delegation lists, printed as is. `created_by` names the owner or the admin who
/// created it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminRowView {
    pub id: i64,
    pub owner_name: String,
    pub owner_email: String,
    pub owner_initials: String,
    pub delegate_name: String,
    pub delegate_email: String,
    pub delegate_initials: String,
    pub application: String,
    pub from_iso: String,
    pub from_text: String,
    pub until_iso: String,
    pub until_text: String,
    pub state_label: &'static str,
    pub badge_class: &'static str,
    pub revocable: bool,
    pub created_by: String,
    pub reason: String,
}

/// What the "All delegations" list was asked for: the filters, the sort and the page. The page prints it
/// back (filter fields, sort arrows, the refresh values) so a reload or a refresh shows the same view.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListQuery {
    pub q: String,
    pub application_id: Option<i64>,
    pub state: Option<Standing>,
    pub sort: Sort,
    pub page: i32,
}

impl ListQuery {
    fn default_sort() -> Sort {
        Sort::new("from", SortDir::Desc)
    }

    fn of(fields: &Fields) -> ListQuery {
        ListQuery {
            q: fields.text("q"),
            application_id: fields.get("app").and_then(parse_id),
            state: fields.get("state").and_then(|raw| Standing::parse(raw.trim())),
            sort: Sort::of(
                fields.get("sort"),
                fields.get("dir"),
                &SORT_KEYS,
                ListQuery::default_sort(),
            ),
            page: fields.page(),
        }
    }

    fn fresh() -> ListQuery {
        ListQuery {
            q: String::new(),
            application_id: None,
            state: None,
            sort: ListQuery::default_sort(),
            page: 1,
        }
    }

    /// An app or state filter is a filter just like typed text: an empty list then means "nothing matches".
    pub fn is_filtered(&self) -> bool {
        !is_blank(&self.q) || self.application_id.is_some() || self.state.is_some()
    }

    pub fn state_name(&self) -> &'static str {
        self.state.map_or("", Standing::name)
    }

    pub fn has_app(&self, id: &i64) -> bool {
        self.application_id == Some(*id)
    }
}

/// Builds the lists of the admin delegations page, one page of each, in the admin's time zone.
struct AdminLists<'a> {
    db: &'a Connection,
    zone: &'a str,
    now: Ts,
}

impl AdminLists<'_> {
    fn view(&self, row: AdminRow) -> AdminRowView {
        let state = Standing::of(row.status, row.starts_at, row.ends_at, self.now);
        // "Created by": the owner for a share they made themselves, else the admin's name with "(admin)".
        let by_owner = row.created_by_user_id == Some(row.owner_user_id);
        AdminRowView {
            id: row.id,
            owner_initials: initials(&row.owner_name),
            owner_name: row.owner_name,
            owner_email: row.owner_email.unwrap_or_default(),
            delegate_initials: initials(&row.delegate_name),
            delegate_name: row.delegate_name,
            delegate_email: row.delegate_email.unwrap_or_default(),
            application: row.application_name,
            from_iso: row.starts_at.to_java_string(),
            from_text: when(row.starts_at, self.zone, self.now),
            until_iso: row.ends_at.to_java_string(),
            until_text: when(row.ends_at, self.zone, self.now),
            state_label: state_label(state),
            badge_class: badge_class(state),
            revocable: state.is_revocable(),
            created_by: match row.created_by_name {
                Some(name) if by_owner => name,
                Some(name) => format!("{name} (admin)"),
                None => String::new(),
            },
            reason: reason_of(row.reason.as_deref()),
        }
    }

    fn panel(
        &self,
        tab: &'static str,
        list: AdminList,
        search: &AdminSearch,
        page: i32,
    ) -> Result<Panel<AdminRowView>> {
        let paging = TablePage::of(page, PAGE_SIZE, core::count_admin_rows(self.db, list, search)?);
        let rows = core::admin_rows(self.db, list, search, slice_of(&paging))?;
        let views = rows.into_iter().map(|row| self.view(row)).collect();
        Ok(Panel::of(tab, views, paging, search.q.as_deref()))
    }

    fn list(&self, query: &ListQuery) -> Result<Panel<AdminRowView>> {
        let search = AdminSearch {
            q: core::search_text(Some(&query.q)),
            application_id: query.application_id,
            state: query.state,
            now: self.now,
        };
        let order = AdminOrder::parse(query.sort.key()).unwrap_or(AdminOrder::From);
        let direction = match query.sort.dir() {
            SortDir::Asc => Direction::Ascending,
            SortDir::Desc => Direction::Descending,
        };
        self.panel("list", AdminList::All(order, direction), &search, query.page)
    }

    fn pending(&self, q: Option<&str>, page: i32) -> Result<Panel<AdminRowView>> {
        let search = AdminSearch {
            q: core::search_text(q),
            application_id: None,
            state: None,
            now: self.now,
        };
        self.panel("pending", AdminList::Pending, &search, page)
    }

    /// `allowed` is "allowed" or "off" to narrow the list, anything else shows every application.
    fn apps(&self, q: Option<&str>, allowed: Option<&str>, page: i32) -> Result<Panel<DelegationApp>> {
        let q = core::search_text(q);
        let flag = match allowed {
            Some("allowed") => Some(true),
            Some("off") => Some(false),
            _ => None,
        };
        let paging = TablePage::of(page, PAGE_SIZE, core::count_apps(self.db, q.as_deref(), flag)?);
        let rows = core::apps(self.db, q.as_deref(), flag, slice_of(&paging))?;
        Ok(Panel::of("apps", rows, paging, q.as_deref()))
    }

    fn events(&self) -> Result<Vec<ActivityRowView>> {
        let rows = core::recent_events(self.db, EVENT_COUNT)?;
        Ok(rows
            .iter()
            .map(|row| activity_view(row, admin_event_text(row), self.zone, self.now))
            .collect())
    }

    fn apps_count(&self) -> Result<String> {
        let (allowed, total) = core::app_counts(self.db)?;
        Ok(format!("{allowed} of {total} allowed"))
    }
}

/// One button of the policy's mode switch, with the sentence shown under the switch while it is chosen.
pub struct ModeOption {
    pub mode: Mode,
    pub label: &'static str,
    pub hint: &'static str,
}

pub const MODES: [ModeOption; 4] = [
    ModeOption {
        mode: Mode::Off,
        label: "Off",
        hint: "Nobody can share accounts. Existing delegations stop working.",
    },
    ModeOption {
        mode: Mode::AdminOnly,
        label: "Admins only",
        hint: "Only admins create delegations, for any pair of users.",
    },
    ModeOption {
        mode: Mode::UserWithApproval,
        label: "Users with approval",
        hint: "Users share their own account, an admin approves each request.",
    },
    ModeOption {
        mode: Mode::UserFree,
        label: "Users freely",
        hint: "Users share their own account on their own, within the limits below.",
    },
];

#[derive(Template)]
#[template(path = "admin/delegations.html")]
pub struct AdminView {
    pub page: Page,
    pub policy: Policy,
    pub unsaved: bool,
    pub list: ListRegion,
    pub pending: PendingRegion,
    pub apps: Panel<DelegationApp>,
    pub app_count: String,
    pub protected_groups: Vec<GroupRow>,
    pub events: Vec<ActivityRowView>,
    pub revocable: i64,
    pub all_apps: Vec<App>,
}

impl AdminView {
    pub fn off(&self) -> bool {
        self.policy.is_off()
    }

    pub fn mode_hint(&self) -> &'static str {
        MODES
            .iter()
            .find(|option| option.mode == self.policy.mode)
            .map_or("", |option| option.hint)
    }

    /// The pending card shows while requests are the way in, or while some are still waiting.
    pub fn shows_pending(&self) -> bool {
        self.policy.mode == Mode::UserWithApproval || self.pending.pending_total > 0
    }

    pub fn pressed(&self, mode: &Mode) -> &'static str {
        if *mode == self.policy.mode { "true" } else { "false" }
    }
}

#[derive(Template)]
#[template(path = "admin/delegations-list-region.html")]
pub struct ListRegion {
    pub panel: Panel<AdminRowView>,
    pub query: ListQuery,
}

/// The pending card's list. `selected` are the ticked rows of this page; `kept` the ticked requests of other
/// pages that are still waiting, which ride along as hidden fields so paging does not lose a selection.
#[derive(Template)]
#[template(path = "admin/delegations-pending-region.html")]
pub struct PendingRegion {
    pub panel: Panel<AdminRowView>,
    pub pending_total: i64,
    pub oob: bool,
    pub selected: HashSet<i64>,
    pub kept: Vec<i64>,
}

#[derive(Template)]
#[template(path = "admin/delegations-apps-region.html")]
struct AppsRegion {
    panel: Panel<DelegationApp>,
}

#[derive(Template)]
#[template(path = "admin/delegations-events-region.html")]
struct EventsRegion {
    events: Vec<ActivityRowView>,
}

#[derive(Template)]
#[template(path = "admin/delegations-nav-region.html")]
struct NavRegion {
    delegation_count: i64,
}

#[derive(Template)]
#[template(path = "admin/delegations-revoke-all-region.html")]
struct RevokeAllRegion {
    revocable: i64,
    off: bool,
}

#[derive(Template)]
#[template(path = "admin/delegations-max-error.html")]
struct MaxError {
    message: String,
}

#[derive(Template)]
#[template(path = "admin/delegations-apps-count.html")]
struct AppsCount {
    count: String,
}

#[derive(Template)]
#[template(path = "admin/delegations-owner-error.html")]
struct OwnerError {
    message: Option<String>,
}

#[derive(Template)]
#[template(path = "admin/delegations-protected-region.html")]
struct ProtectedRegion {
    protected_groups: Vec<GroupRow>,
}

fn pending_region(lists: &AdminLists<'_>, q: Option<&str>, page: i32, ticked: &[i64]) -> Result<PendingRegion> {
    let panel = lists.pending(q, page)?;
    let on_page: HashSet<i64> = panel.rows.iter().map(|row| row.id).collect();
    let mut seen = HashSet::new();
    let candidates: Vec<i64> = ticked
        .iter()
        .copied()
        .filter(|id| !on_page.contains(id) && seen.insert(*id))
        .take(BULK_MAX)
        .collect();
    let still_pending: HashSet<i64> = core::pending_among(lists.db, &candidates)?.into_iter().collect();
    Ok(PendingRegion {
        panel,
        // The badge counts every waiting request, not the ones the search box lets through.
        pending_total: lists.pending(None, 1)?.paging.total(),
        oob: true,
        selected: ticked.iter().copied().collect(),
        kept: candidates.into_iter().filter(|id| still_pending.contains(id)).collect(),
    })
}

/// A mode that is absent is the stored one; one that is not a mode is `None`, which the service refuses.
fn policy_form(fields: &Fields, stored: &Policy, max_days_default: Option<String>) -> PolicyForm {
    PolicyForm {
        mode: match fields.get("mode") {
            Some(raw) => Mode::parse(raw.trim()),
            None => Some(stored.mode),
        },
        max_days: fields.get("maxDays").map(String::from).or(max_days_default),
        require_mfa: fields.get("requireMfa").is_some(),
        notify_owner: fields.get("notifyOwner").is_some(),
        actor_claim: fields.get("actorClaim").is_some(),
    }
}

/// The page, or with `HX-Request` one list of it on its own: the search, pager and refreshes.
async fn admin_page(
    State(app): State<AppState>,
    org: OrgCtx,
    Admin(session): Admin,
    Htmx(htmx): Htmx,
    page: Page,
    query: RawQuery,
) -> Result<Response, Error> {
    let fields = Fields::of_query(query);
    let (now, zone) = (app.now(), session.user.timezone.clone());
    let region = fields.get("region").map(String::from);
    if htmx {
        let rendered = org
            .read(move |db| {
                let lists = AdminLists { db, zone: &zone, now };
                let q = fields.get("q");
                Ok(match region.as_deref().unwrap_or("list") {
                    "pending" => render(&pending_region(&lists, q, fields.page(), &fields.ids("ids"))?),
                    "apps" => render(&AppsRegion {
                        panel: lists.apps(q, fields.get("allowed"), fields.page())?,
                    }),
                    "events" => render(&EventsRegion {
                        events: lists.events()?,
                    }),
                    "nav" => render(&NavRegion {
                        delegation_count: core::count_open(db, now)?,
                    }),
                    "revoke-all" => render(&RevokeAllRegion {
                        revocable: core::count_revocable(db)?,
                        off: core::load_policy(db)?.is_off(),
                    }),
                    _ => {
                        let query = ListQuery::of(&fields);
                        render(&ListRegion {
                            panel: lists.list(&query)?,
                            query,
                        })
                    }
                })
            })
            .await?;
        return Ok(no_leak(rendered?));
    }
    let page = super::admin::with_admin_nav(page, &org, now).await?;
    let view = org
        .read(move |db| {
            let lists = AdminLists { db, zone: &zone, now };
            let stored = core::load_policy(db)?;
            // A reload gets the address the list pushed; another region's parameters are not the list's.
            let query = match region.as_deref() {
                None | Some("list") => ListQuery::of(&fields),
                _ => ListQuery::fresh(),
            };
            let unsaved = fields.get("unsaved").is_some();
            Ok(AdminView {
                page,
                // Back from the sign-in a looser policy asked for: what was not saved, shown over the stored policy.
                policy: if unsaved {
                    policy_form(&fields, &stored, None).shown_over(&stored)
                } else {
                    stored
                },
                unsaved,
                list: ListRegion {
                    panel: lists.list(&query)?,
                    query,
                },
                pending: PendingRegion {
                    oob: false,
                    ..pending_region(&lists, None, 1, &[])?
                },
                apps: lists.apps(None, None, 1)?,
                app_count: lists.apps_count()?,
                protected_groups: core::protected_groups(db)?,
                events: lists.events()?,
                revocable: core::count_revocable(db)?,
                all_apps: applications::find_all(db)?,
            })
        })
        .await?;
    render(&view).map(no_leak)
}

async fn record_policy_change(
    app: &AppState,
    org: &OrgCtx,
    session: &Session,
    meta: &RequestMeta,
    detail: String,
) -> Result<()> {
    let (user_id, meta, now) = (session.user.id, meta.clone(), app.now());
    org.write(move |tx| {
        events::record(
            tx,
            user_id,
            SecurityEventType::DelegationPolicyChanged,
            Some(&detail),
            &meta,
            now,
        )
    })
    .await
}

fn unsaved_page(form: &PolicyForm) -> String {
    let mut url = format!("{ADMIN}?unsaved=1");
    if let Some(mode) = form.mode {
        url.push_str(&format!("&mode={}", mode.name()));
    }
    url.push_str(&format!(
        "&maxDays={}",
        encode_query_param(form.max_days.as_deref().unwrap_or_default())
    ));
    for (name, on) in [
        ("requireMfa", form.require_mfa),
        ("notifyOwner", form.notify_owner),
        ("actorClaim", form.actor_claim),
    ] {
        if on {
            url.push_str(&format!("&{name}=1"));
        }
    }
    url
}

/// Saves the policy. Mode and day count are optional and keep their stored value when absent; the switches
/// are checkboxes, so an absent one is off. Turning delegation off does not end anything; "Revoke all" does.
/// It signs out whoever is signed in as someone else, though.
async fn save_policy(
    State(app): State<AppState>,
    org: OrgCtx,
    Admin(session): Admin,
    Htmx(htmx): Htmx,
    meta: RequestMeta,
    body: Bytes,
) -> Result<Response, Error> {
    let fields = Fields::of_body(&body);
    let stored = org.read(core::load_policy).await?;
    let form = policy_form(&fields, &stored, Some(stored.max_days.to_string()));
    // Letting more people sign in as someone else needs a recent sign-in, like the recovery policy; after it the
    // change is offered again, or the page shows it unsaved. Taking access away (Off, a tighter rule)
    // never waits for one, so it works at once in an incident.
    if form.loosens(&stored) {
        app.require_fresh(&session, &unsaved_page(&form))?;
    }
    let answer = match form.validated() {
        Ok(policy) => {
            let now = app.now();
            org.write(move |tx| core::save_policy(tx, &policy, now)).await?;
            if policy != stored {
                record_policy_change(&app, &org, &session, &meta, policy.describe()).await?;
            }
            if policy.is_off() && !stored.is_off() {
                Delegations::of(&app, &org).sign_out_all().await?;
            }
            let region = render(&MaxError { message: String::new() })?;
            // Only the mode shows in the lists: the "Revoke all" card appears while it is off.
            match policy.mode != stored.mode {
                true => ([("hx-trigger", CHANGED_ONLY)], region).into_response(),
                false => region,
            }
        }
        Err(PolicyRefusal::MaxDays(message)) => with_status(
            StatusCode::UNPROCESSABLE_ENTITY,
            render(&MaxError {
                message: message.to_string(),
            })?,
        ),
        Err(PolicyRefusal::Mode(message)) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            [
                ("hx-reswap", "none".to_string()),
                ("hx-trigger", toast::error("Could not save", message)),
            ],
        )
            .into_response(),
    };
    // The unsaved-policy banner is a plain form: its answer is the page again.
    Ok(no_leak(if htmx { answer } else { redirect(ADMIN) }))
}

async fn protected_region(org: &OrgCtx) -> Result<Response, Error> {
    let protected_groups = org.read(core::protected_groups).await?;
    render(&ProtectedRegion { protected_groups })
}

/// Protects the group and ends what its members, now barred as owners, had shared.
async fn protect_group(
    State(app): State<AppState>,
    org: OrgCtx,
    Admin(session): Admin,
    meta: RequestMeta,
    body: Bytes,
) -> Result<Response, Error> {
    let Some(group_id) = Fields::of_body(&body).get("group").and_then(parse_id) else {
        return Err(Error::status(StatusCode::BAD_REQUEST));
    };
    if org.read(move |db| core::group_name(db, group_id)).await?.is_none() {
        return Err(Error::Rejected(
            StatusCode::NOT_FOUND,
            format!("Unknown group: id={group_id}"),
        ));
    }
    Delegations::of(&app, &org)
        .protect_group(group_id, session.user.id, &origin(&meta))
        .await?;
    let region = protected_region(&org).await?;
    Ok(no_leak(([("hx-trigger", CHANGED_ONLY)], region).into_response()))
}

/// Lets the accounts of the group's members be shared again, so it needs a recent sign-in too.
async fn unprotect_group(
    State(app): State<AppState>,
    org: OrgCtx,
    Admin(session): Admin,
    meta: RequestMeta,
    Path(group_id): Path<i64>,
) -> Result<Response, Error> {
    app.require_fresh(&session, ADMIN)?;
    let name = org
        .write(move |tx| {
            let name = core::group_name(tx, group_id)?;
            core::unprotect(tx, group_id)?;
            Ok(name)
        })
        .await?;
    if let Some(group) = name {
        record_policy_change(&app, &org, &session, &meta, format!("no longer protected: {group}")).await?;
    }
    protected_region(&org).await.map(no_leak)
}

/// Groups not yet protected, for the picker.
async fn admin_groups(org: OrgCtx, Admin(_): Admin, query: RawQuery) -> Result<Response, Error> {
    let typed = typed_text(&Fields::of_query(query));
    let groups = org
        .read(move |db| match typed {
            Some(typed) => core::unprotected_groups(db, &typed, LOOKUP_MAX),
            None => Ok(Vec::new()),
        })
        .await?;
    Ok(no_leak(axum::Json(groups).into_response()))
}

/// One application's switch. Present `allow` is on; an unchecked box sends nothing. Switching off closes the
/// application to delegation and ends nothing; it only takes access away, so it must work at once, also in
/// an incident. Switching on needs a recent sign-in.
async fn allow_application(
    State(app): State<AppState>,
    org: OrgCtx,
    Admin(session): Admin,
    meta: RequestMeta,
    Path(id): Path<i64>,
    body: Bytes,
) -> Result<Response, Error> {
    let allow = Fields::of_body(&body).get("allow").is_some();
    let now = app.now();
    if allow {
        app.require_fresh(&session, ADMIN)?;
        org.write(move |tx| applications::allow_delegation(tx, id, now))
            .await
            .map_err(refused)?;
    } else {
        applications::disallow_delegation(&org, id, now)
            .await
            .map_err(refused)?;
    }
    let zone = session.user.timezone.clone();
    let (name, count) = org
        .read(move |db| {
            let name = applications::get(db, id)?.name;
            Ok((name, AdminLists { db, zone: &zone, now }.apps_count()?))
        })
        .await
        .map_err(refused)?;
    let verb = if allow { "allowed" } else { "closed" };
    record_policy_change(&app, &org, &session, &meta, format!("{verb}: {name}")).await?;
    let region = render(&AppsCount { count })?;
    Ok(no_leak(([("hx-trigger", CHANGED_ONLY)], region).into_response()))
}

fn answer(outcome: &Lifecycle, done: &str, fail_title: &str) -> Response {
    triggered(changed(match outcome {
        Err(reason) => toast::error(fail_title, reason),
        Ok(_) => toast::info("Delegations", done),
    }))
}

/// Approving lets someone sign in as the owner, like creating a share does: it needs a recent sign-in.
async fn approve(
    State(app): State<AppState>,
    org: OrgCtx,
    Admin(session): Admin,
    meta: RequestMeta,
    Path(id): Path<i64>,
) -> Result<Response, Error> {
    app.require_fresh(&session, ADMIN)?;
    let outcome = Delegations::of(&app, &org)
        .approve(session.user.id, id, origin(&meta))
        .await?;
    Ok(answer(&outcome, "Approved.", "Could not approve"))
}

async fn reject(
    State(app): State<AppState>,
    org: OrgCtx,
    Admin(session): Admin,
    meta: RequestMeta,
    Path(id): Path<i64>,
) -> Result<Response, Error> {
    let outcome = Delegations::of(&app, &org)
        .reject(session.user.id, id, origin(&meta))
        .await?;
    Ok(answer(&outcome, "Rejected.", "Could not reject"))
}

/// Approves or rejects every ticked request; the ones already decided are skipped and counted out.
async fn bulk(
    State(app): State<AppState>,
    org: OrgCtx,
    Admin(session): Admin,
    meta: RequestMeta,
    body: Bytes,
) -> Result<Response, Error> {
    let fields = Fields::of_body(&body);
    let approving = match fields.get("action") {
        Some("approve") => true,
        Some("reject") => false,
        Some(_) => {
            return Err(Error::Rejected(
                StatusCode::UNPROCESSABLE_ENTITY,
                "Unknown action.".to_string(),
            ));
        }
        None => return Err(Error::status(StatusCode::BAD_REQUEST)),
    };
    if approving {
        app.require_fresh(&session, ADMIN)?;
    }
    let picked = fields.ids("ids");
    if picked.len() > BULK_MAX {
        let toast = toast::error(
            "Could not save",
            &format!("Select at most {BULK_MAX} requests at a time."),
        );
        let headers = [("hx-reswap", "none".to_string()), ("hx-trigger", toast)];
        return Ok(no_leak((StatusCode::UNPROCESSABLE_ENTITY, headers).into_response()));
    }
    let service = Delegations::of(&app, &org);
    let (mut done, mut first_refusal) = (0, None);
    for id in picked {
        let outcome = match approving {
            true => service.approve(session.user.id, id, origin(&meta)).await?,
            false => service.reject(session.user.id, id, origin(&meta)).await?,
        };
        match outcome {
            Ok(_) => done += 1,
            Err(reason) => first_refusal = first_refusal.or(Some(reason)),
        }
    }
    let word = if approving { "Approved" } else { "Rejected" };
    let noun = if done == 1 { "request" } else { "requests" };
    Ok(triggered(changed(match first_refusal {
        None => toast::info("Delegations", &format!("{word} {done} {noun}.")),
        Some(reason) => toast::error(
            if approving {
                "Could not approve all"
            } else {
                "Could not reject all"
            },
            &format!("{word} {done} {noun}. {reason}"),
        ),
    })))
}

async fn admin_revoke(
    State(app): State<AppState>,
    org: OrgCtx,
    Admin(session): Admin,
    meta: RequestMeta,
    Path(id): Path<i64>,
) -> Result<Response, Error> {
    let now = app.now();
    let found = org
        .read(move |db| {
            let Some(d) = core::find(db, id)? else {
                return Ok(None);
            };
            Ok(Some((d.state(now), applications::find_by_id(db, d.application_id)?)))
        })
        .await?;
    // A row gone since the page loaded (its application was removed) answers like the service does.
    let Some((state, application)) = found else {
        return Ok(answer(&Err(core::NOT_FOUND), "", "Could not revoke"));
    };
    let outcome = Delegations::of(&app, &org)
        .revoke(session.user.id, id, origin(&meta))
        .await?;
    // Only OIDC has a back-channel; a SAML application is not told and keeps its own session until it ends.
    let done = match (state, application) {
        (Standing::Active, Some(a)) if a.kind == AppKind::Saml => format!(
            "Revoked. The IdP sessions are ended; {0} is not told and its own session runs until {0} ends it.",
            a.name
        ),
        (Standing::Active, Some(a)) => format!(
            "Revoked. Refresh tokens are invalidated and {} is asked to sign the session out where it supports back-channel logout.",
            a.name
        ),
        _ => "Revoked.".to_string(),
    };
    Ok(answer(&outcome, &done, "Could not revoke"))
}

/// For when the mode is off and what was shared is still stored: ends every pending and running row.
async fn revoke_all(
    State(app): State<AppState>,
    org: OrgCtx,
    Admin(session): Admin,
    meta: RequestMeta,
) -> Result<Response, Error> {
    if !org.read(core::load_policy).await?.is_off() {
        return Ok(answer(
            &Err("Delegation is on. Switch it off first."),
            "",
            "Could not revoke",
        ));
    }
    let ended = Delegations::of(&app, &org)
        .revoke_all(session.user.id, &origin(&meta))
        .await?;
    let noun = if ended.len() == 1 { "delegation" } else { "delegations" };
    Ok(triggered(changed(toast::info(
        "Delegations",
        &format!("Revoked {} {noun}.", ended.len()),
    ))))
}

/// The admin dialog's form, fresh. Asks for a recent sign-in before the form is filled in, and stamps the
/// form so [`admin_create`] takes it for a while after.
async fn new_form(
    State(app): State<AppState>,
    org: OrgCtx,
    Admin(session): Admin,
    page: Page,
) -> Result<Response, Error> {
    app.require_fresh(&session, ADMIN)?;
    let (fresh, now) = (app.form_stamp(&org, &session, None)?, app.now());
    let (off, view) = org
        .read(move |db| {
            let policy = core::load_policy(db)?;
            let zone = &session.user.timezone;
            let form = ShareForm {
                from: local_input(&zoned(now, zone)),
                until: default_until(now, zone, policy.max_days),
                banner: policy.is_off().then(|| core::DELEGATION_OFF_FOR_ADMIN.to_string()),
                ..ShareForm::default()
            };
            let dialog = Dialog {
                session: &session,
                csrf_token: page.csrf_token,
                fresh,
                now,
            };
            Ok((policy.is_off(), dialog.admin(db, form)?))
        })
        .await?;
    let status = if off { StatusCode::FORBIDDEN } else { StatusCode::OK };
    Ok(no_leak(with_status(status, render(&view)?)))
}

/// Creates the delegations for the owner the admin picked. The role is always the admin's; nothing in the
/// form names it. A share lets someone sign in as the owner, so an admin needs a recent sign-in to make one.
async fn admin_create(
    State(app): State<AppState>,
    org: OrgCtx,
    Admin(session): Admin,
    page: Page,
    meta: RequestMeta,
    body: Bytes,
) -> Result<Response, Error> {
    let fields = Fields::of_body(&body);
    let posted = fields.get(FRESH_FORM_STAMP);
    app.require_fresh_or_stamp(&org, &session, ADMIN, posted)?;
    let fresh = app.form_stamp(&org, &session, posted)?;
    let form = ShareForm::sent(&fields);
    let request = form.request(parse_id(&form.owner_id).unwrap_or(0), &session.user.timezone);
    let outcome = Delegations::of(&app, &org)
        .create(Actor::Admin(session.user.id), request, origin(&meta))
        .await?;
    let (status, form) = match outcome {
        Creation::Created(created) => {
            let noun = if created.len() == 1 {
                "delegation"
            } else {
                "delegations"
            };
            let toast = toast::info("Delegations", &format!("{} {noun} created.", created.len()));
            return Ok(triggered(toast::with_events(toast, &[CREATED, CHANGED])));
        }
        Creation::Invalid(errors) => (StatusCode::UNPROCESSABLE_ENTITY, ShareForm { errors, ..form }),
        Creation::Forbidden(reason) => (
            StatusCode::FORBIDDEN,
            ShareForm {
                banner: Some(reason.to_string()),
                ..form
            },
        ),
    };
    let now = app.now();
    let view = org
        .read(move |db| {
            Dialog {
                session: &session,
                csrf_token: page.csrf_token,
                fresh,
                now,
            }
            .admin(db, form)
        })
        .await?;
    Ok(no_leak(with_status(status, render(&view)?)))
}

/// The warning for an owner nobody may share, answered as soon as the owner is picked instead of on Create.
/// The words are the ones the create check gives.
async fn owner_check(org: OrgCtx, Admin(_): Admin, query: RawQuery) -> Result<Response, Error> {
    let owner = Fields::of_query(query).get("owner").and_then(parse_id);
    let message = org
        .read(move |db| {
            let Some(user_id) = owner.filter(|id| *id != 0) else {
                return Ok(None);
            };
            let Some(group) = core::protected_group_name_of(db, user_id)? else {
                return Ok(None);
            };
            let name = core::display_name(db, user_id)?.unwrap_or_else(|| "This person".to_string());
            Ok(Some(core::protected_owner_message(&name, &group)))
        })
        .await?;
    render(&OwnerError { message }).map(no_leak)
}

/// Any active user, for the owner and delegate pickers; the service decides whether the pair is allowed.
async fn admin_people(org: OrgCtx, Admin(_): Admin, query: RawQuery) -> Result<Response, Error> {
    let typed = typed_text(&Fields::of_query(query));
    let people = org
        .read(move |db| match typed {
            Some(typed) => core::people(db, 0, &typed, LOOKUP_MAX),
            None => Ok(Vec::new()),
        })
        .await?;
    Ok(no_leak(axum::Json(people).into_response()))
}

// ---- the home page ----------------------------------------------------------------------------------------------

/// "Anna K.": first name and the initial of the last, or the login when there is no name.
fn short_name(db: &Connection, user_id: i64) -> Result<String> {
    let name = core::display_name(db, user_id)?.unwrap_or_else(|| "someone".to_string());
    let name = name.trim_matches(is_java_whitespace);
    let words: Vec<&str> = name.split_ascii_whitespace().collect();
    Ok(match words.as_slice() {
        [first, .., last] => format!("{first} {}.", utf16_prefix(last, 1)),
        _ => name.to_string(),
    })
}

/// What the home page adds for shared accounts (Java HomePageService with delegation on): a small link under
/// the tile of an application somebody shared an account for, tiles for the applications the user reaches
/// only through a share, and the "Shared accounts" hint. `None` hint while delegation is off for the org:
/// no shortcut and no shared tiles, though shares may still be stored.
pub fn share_tiles(
    db: &Connection,
    user_id: i64,
    issuer: &str,
    now: Ts,
    own: Vec<AppTile>,
) -> Result<(Vec<AppTile>, Option<String>)> {
    let policy = core::load_policy(db)?;
    if policy.is_off() {
        return Ok((own, None));
    }
    // The same count as the "Shared with me" badge, so a share nobody can use is not offered here either.
    let with_me = core::count_shared_with_me(db, &Search::of(user_id, None, now))?;
    let hint = Some(AccountHints::shared_hint(with_me, core::count_owned(db, user_id, now)?));
    let mut by_app: Vec<(i64, Vec<Usable>)> = Vec::new();
    for usable in core::usable_across_apps(db, &policy, user_id, now)? {
        match by_app.iter_mut().find(|(app, _)| *app == usable.application_id) {
            Some((_, offered)) => offered.push(usable),
            None => by_app.push((usable.application_id, vec![usable])),
        }
    }
    let mut names: HashMap<i64, String> = HashMap::new();
    let mut shared: HashMap<String, SharedAccess> = HashMap::new();
    let mut tiles = own;
    for (app_id, offered) in by_app {
        let Some(app) = applications::find_by_id(db, app_id)?.filter(App::is_active) else {
            continue;
        };
        let idp_initiated = app.kind == AppKind::Saml
            && value(
                db,
                "SELECT COALESCE((SELECT allow_idp_initiated FROM saml_configs WHERE application_id = ?1), 0)",
                [app_id],
            )?;
        for usable in &offered {
            if let std::collections::hash_map::Entry::Vacant(e) = names.entry(usable.owner.id) {
                e.insert(short_name(db, usable.owner.id)?);
            }
        }
        let owners: Vec<&str> = offered.iter().map(|usable| names[&usable.owner.id].as_str()).collect();
        // With one owner the link names that share, so the chooser starts on it instead of on "You".
        let only_share = if offered.len() == 1 { Some(offered[0].id) } else { None };
        let access = SharedAccess {
            label: SharedAccess::label_for(&owners),
            chooser_href: idp_initiated.then(|| core::chooser_path_for_launch(&app.slug, only_share)),
            only: !tiles.iter().any(|tile| tile.app.slug == app.slug),
        };
        // A tile for an app the user has no access to but can open as somebody; none when it has no way in.
        if access.only {
            let initiate_login_uri = match app.kind {
                AppKind::Oidc => registration::initiate_login_uri_of(db, app_id)?,
                _ => None,
            };
            let launcher_url = registration::launch_url(initiate_login_uri.as_deref(), app.launcher_url, issuer);
            if idp_initiated || launcher_url.as_deref().is_some_and(|url| !is_blank(url)) {
                let tile_app = TileApp {
                    name: app.name,
                    slug: app.slug.clone(),
                    description: app.description,
                    launcher_url,
                };
                tiles.push(AppTile::of(tile_app, None));
            }
        }
        shared.insert(app.slug, access);
    }
    for tile in &mut tiles {
        tile.shared = shared.remove(&tile.app.slug);
    }
    // Recently opened first, never opened after, by name within each: the new tiles were never opened.
    let never_opened = tiles
        .iter()
        .position(|tile| tile.last_opened_at.is_none())
        .unwrap_or(tiles.len());
    tiles[never_opened..].sort_by_key(|tile| tile.app.name.to_lowercase());
    Ok((tiles, hint))
}

#[cfg(test)]
#[path = "delegation_tests.rs"]
mod tests;

//! The landing page of the global host and the signed-in home page (Java web/HomeController, web/home/**).

use std::collections::HashMap;
use std::time::Duration;

use anyhow::Result;
use askama::Template;
use axum::Router;
use axum::extract::State;
use axum::response::Response;
use axum::routing::get;
use rusqlite::Connection;

use super::page::{Page, account_avatar, filters, is_blank, is_java_whitespace, utf16_prefix};
use super::{AppState, Error, OrgCtx, SignedIn, redirect, render};
use crate::domain::accounts::{self, Session};
use crate::domain::sessions::label_user_agent;
use crate::oidc::registration;
use crate::tenancy::{Ts, all, one, scalar, value};

pub fn routes() -> Router<AppState> {
    Router::new().route("/", get(landing)).route("/home", get(home))
}

async fn landing(
    State(app): State<AppState>,
    org: Option<OrgCtx>,
    session: Option<SignedIn>,
    page: Page,
) -> Result<Response, Error> {
    if org.is_some() {
        return Ok(redirect(if session.is_some() { "/home" } else { "/login" }));
    }
    let mut sites = Vec::new();
    // The list of provisioned orgs is a developer convenience; a deployment never shows it.
    for slug in if app.cfg.dev {
        app.tenancy.list_slugs()?
    } else {
        Vec::new()
    } {
        sites.push(SiteLink {
            url: app.tenancy.org_url(&slug, "/").await?,
            slug,
        });
    }
    render(&Home { page, sites })
}

async fn home(
    State(app): State<AppState>,
    org: Option<OrgCtx>,
    session: Option<SignedIn>,
    page: Page,
) -> Result<Response, Error> {
    let Some(org) = org else {
        return Ok(redirect("/"));
    };
    let Some(SignedIn(session)) = session else {
        return Ok(redirect("/login"));
    };
    let (now, issuer) = (app.now(), app.tenancy.org_url(org.slug(), "").await?);
    let home = org.read(move |db| load(db, &session, &issuer, now)).await?;
    render(&HomeAuthed { page, home })
}

const LOW_WATERMARK: i32 = 3;
const SIGN_INS_SCANNED: i64 = 5;
/// A sign-in this close to the session's own start is the session itself, not a previous one.
const OWN_SESSION_WINDOW: Duration = Duration::from_secs(120);

const LAUNCHABLE: &str = "SELECT DISTINCT app.id, app.name, app.slug, app.description, app.launcher_url,
        CASE WHEN app.type = 'OIDC' THEN oc.initiate_login_uri END
    FROM applications app
    LEFT JOIN saml_configs c ON c.application_id = app.id
    LEFT JOIN oidc_clients oc ON oc.application_id = app.id
    JOIN application_group_access aga ON aga.application_id = app.id
    JOIN group_memberships m ON m.group_id = aga.group_id
    WHERE app.status = 'ACTIVE' AND m.user_id = ?1
      AND ((app.launcher_url IS NOT NULL AND app.launcher_url <> '') OR (app.type = 'SAML' AND c.allow_idp_initiated = 1)
        OR (app.type = 'OIDC' AND oc.initiate_login_uri IS NOT NULL))
    ORDER BY app.name";
const LAST_OPENED: &str = "SELECT application_id, max(occurred_at) FROM application_auth_events
    WHERE user_id = ?1 AND delegated = 0 AND event_type = 'SIGN_IN' AND result = 'OK' GROUP BY application_id";
const RECENT_SIGN_INS: &str = "SELECT occurred_at, user_agent, source_ip FROM security_events WHERE user_id = ?1
    AND event_type IN ('PASSWORD_SIGN_IN', 'MFA_SUCCESS', 'BACKUP_CODE_USED') ORDER BY occurred_at DESC, id DESC LIMIT ?2";
const BACKUP_CODES: &str =
    "SELECT (SELECT count(*) FROM mfa_backup_codes c WHERE c.set_id = s.id AND c.used_at IS NULL),
    s.confirmed_at IS NOT NULL FROM mfa_backup_code_sets s WHERE s.user_id = ?1";
const USER_COUNTS: &str =
    "SELECT count(*), COALESCE(SUM(CASE WHEN suspended_at IS NULL AND hashed_password IS NULL THEN 1 ELSE 0 END), 0)
    FROM users WHERE deleted_at IS NULL";

/// Tiles and the hint for accounts shared with this user come from `delegation::share_tiles`; with the policy
/// OFF (the default) there are none.
fn load(db: &Connection, session: &Session, issuer: &str, now: Ts) -> Result<HomePage> {
    let user = &session.user;
    let codes = one::<(i32, bool)>(db, BACKUP_CODES, [user.id])?;
    let nudge = nudge_for(crate::mfa::requires_second_factor(db, user.id)?, codes);
    let (apps, shared) = super::delegation::share_tiles(db, user.id, issuer, now, tiles(db, user.id, issuer)?)?;
    let hints = AccountHints {
        security: AccountHints::security_hint(nudge, codes.map_or(0, |(remaining, _)| remaining)),
        security_warn: nudge.is_raised(),
        sessions: value(
            db,
            "SELECT count(*) FROM user_tokens WHERE user_id = ?1 AND context = 'SESSION'",
            [user.id],
        )?,
        api_grants: value(
            db,
            "SELECT count(*) FROM api_grants WHERE user_id = ?1 AND revoked_at IS NULL AND expires_at > ?2",
            rusqlite::params![user.id, now],
        )?,
        shared,
    };
    Ok(HomePage {
        org_name: value(db, "SELECT name FROM organization WHERE id = 1", [])?,
        greeting: greeting_at(now.hour_in(&user.timezone) as u32).to_string(),
        name: display_name(db, user)?,
        previous_sign_in: previous_sign_in(db, session)?,
        nudge,
        apps,
        hints,
        admin: admin_stats(db, user.id, now)?,
    })
}

fn nudge_for(has_factor: bool, codes: Option<(i32, bool)>) -> SecurityNudge {
    match codes {
        _ if !has_factor => SecurityNudge::TwoFactorOff,
        None | Some((_, false)) => SecurityNudge::NoBackupCodes,
        Some((remaining, true)) if remaining <= LOW_WATERMARK => SecurityNudge::BackupCodesLow,
        Some(_) => SecurityNudge::None,
    }
}

/// First name, else display name, else the login up to its `@`.
fn display_name(db: &Connection, user: &accounts::User) -> Result<String> {
    let profile = one::<(Option<String>, Option<String>)>(
        db,
        "SELECT first_name, display_name FROM user_profiles WHERE user_id = ?1",
        [user.id],
    )?;
    let (first, display) = profile.unwrap_or_default();
    let named = first
        .filter(|name| !is_blank(name))
        .or(display.filter(|name| !is_blank(name)));
    Ok(named.unwrap_or_else(|| match user.login.find('@') {
        Some(at) if at > 0 => user.login[..at].to_string(),
        _ => user.login.clone(),
    }))
}

/// The newest sign-in that is not this session's own.
fn previous_sign_in(db: &Connection, session: &Session) -> Result<Option<PreviousSignIn>> {
    let recent = all::<(Ts, Option<String>, Option<String>)>(
        db,
        RECENT_SIGN_INS,
        rusqlite::params![session.user.id, SIGN_INS_SCANNED],
    )?;
    let own = |at: &Ts| {
        at.minus(OWN_SESSION_WINDOW) <= session.authenticated_at
            && session.authenticated_at <= at.plus(OWN_SESSION_WINDOW)
    };
    let previous = recent.into_iter().find(|(at, _, _)| !own(at));
    Ok(previous.map(|(at, user_agent, ip)| PreviousSignIn {
        at: at.to_java_string(),
        user_agent: label_user_agent(user_agent.as_deref().unwrap_or_default()),
        ip,
    }))
}

/// The user's applications, most recently opened first, then by name ignoring case.
fn tiles(db: &Connection, user_id: i64, issuer: &str) -> Result<Vec<AppTile>> {
    type Launchable = (i64, String, String, Option<String>, Option<String>, Option<String>);
    let opened: HashMap<i64, Ts> = all::<(i64, Ts)>(db, LAST_OPENED, [user_id])?.into_iter().collect();
    let apps = all::<Launchable>(db, LAUNCHABLE, [user_id])?;
    let mut tiles: Vec<(Option<Ts>, AppTile)> = apps
        .into_iter()
        .map(|(id, name, slug, description, launcher_url, initiate_login_uri)| {
            let at = opened.get(&id).copied();
            let launcher_url = registration::launch_url(initiate_login_uri.as_deref(), launcher_url, issuer);
            (
                at,
                AppTile::of(
                    TileApp {
                        name,
                        slug,
                        description,
                        launcher_url,
                    },
                    at.map(Ts::to_java_string),
                ),
            )
        })
        .collect();
    tiles.sort_by(|a, b| {
        b.0.is_some()
            .cmp(&a.0.is_some())
            .then(b.0.cmp(&a.0))
            .then_with(|| a.1.app.name.to_lowercase().cmp(&b.1.app.name.to_lowercase()))
    });
    Ok(tiles.into_iter().map(|(_, tile)| tile).collect())
}

fn admin_stats(db: &Connection, user_id: i64, now: Ts) -> Result<Option<AdminStats>> {
    if !accounts::has_admin_access(db, user_id)? {
        return Ok(None);
    }
    let (users, pending_invites): (i32, i32) = one(db, USER_COUNTS, [])?.unwrap_or_default();
    let last_export: Option<Ts> = scalar::<Option<Ts>>(
        db,
        "SELECT max(occurred_at) FROM backup_events WHERE kind = 'EXPORT'",
        [],
    )?
    .flatten();
    let days = last_export.map(|at| (now.epoch_second() - at.epoch_second()).div_euclid(86_400));
    let (backup_age, backup_overdue) = AdminStats::backup_age(days);
    Ok(Some(AdminStats {
        users,
        pending_invites,
        apps: value(db, "SELECT count(*) FROM applications", [])?,
        backup_age,
        backup_overdue,
    }))
}

// ---- views ----------------------------------------------------------------------------------------------------

/// A provisioned org on the landing page's dev-only list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SiteLink {
    pub slug: String,
    pub url: String,
}

/// The landing page of a signed-out visitor; `sites` is empty outside dev.
#[derive(Template)]
#[template(path = "home.html")]
pub struct Home {
    pub page: Page,
    pub sites: Vec<SiteLink>,
}

/// The sign-in shown under the greeting; `at` is an ISO-8601 instant, `user_agent` a label.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreviousSignIn {
    pub at: String,
    pub user_agent: String,
    pub ip: Option<String>,
}

/// The one account problem the home page raises, most urgent first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecurityNudge {
    None,
    TwoFactorOff,
    NoBackupCodes,
    BackupCodesLow,
}

impl SecurityNudge {
    pub fn is_raised(&self) -> bool {
        *self != SecurityNudge::None
    }

    pub fn title(&self) -> &'static str {
        match self {
            SecurityNudge::None => "",
            SecurityNudge::TwoFactorOff => "Two-factor is off.",
            SecurityNudge::NoBackupCodes => "You haven't saved backup codes.",
            SecurityNudge::BackupCodesLow => "Backup codes are running out.",
        }
    }

    pub fn text(&self) -> &'static str {
        match self {
            SecurityNudge::None => "",
            SecurityNudge::TwoFactorOff => "Protect your account in 2 minutes.",
            SecurityNudge::NoBackupCodes => "Without them, losing your phone or key locks you out.",
            SecurityNudge::BackupCodesLow => "Generate a new set before the last one is used.",
        }
    }

    pub fn action(&self) -> &'static str {
        match self {
            SecurityNudge::None => "",
            SecurityNudge::TwoFactorOff => "Set up 2FA",
            SecurityNudge::NoBackupCodes => "Get backup codes",
            SecurityNudge::BackupCodesLow => "Generate new codes",
        }
    }
}

/// What a tile offers because somebody shared an account for its application. `label` is the
/// small link under the tile ("or as Anna K."); `chooser_href` is None when the application
/// cannot be reached through the chooser from here; `only` is true when the person has no
/// access of their own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SharedAccess {
    pub label: String,
    pub chooser_href: Option<String>,
    pub only: bool,
}

impl SharedAccess {
    /// One owner by name, several as a count: a helpdesk person may have dozens for one app.
    pub fn label_for(owner_names: &[&str]) -> String {
        match owner_names {
            [only] => format!("or as {only}"),
            _ => format!("or as one of {} shared accounts", owner_names.len()),
        }
    }

    pub fn has_link(&self) -> bool {
        self.chooser_href.is_some()
    }
}

pub struct SharedLink<'a> {
    pub href: &'a str,
    pub label: &'a str,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TileApp {
    pub name: String,
    pub slug: String,
    pub description: Option<String>,
    pub launcher_url: Option<String>,
}

/// `last_opened_at` (an ISO-8601 instant) is None for an app this user has never launched.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppTile {
    pub app: TileApp,
    pub monogram: String,
    pub colour_hex: String,
    pub last_opened_at: Option<String>,
    pub shared: Option<SharedAccess>,
}

impl AppTile {
    /// A tile for an application nobody shared, with its monogram and colour worked out.
    pub fn of(app: TileApp, last_opened_at: Option<String>) -> AppTile {
        AppTile {
            monogram: AppTile::monogram(&app.name),
            colour_hex: account_avatar::palette_hex(&app.slug).to_owned(),
            app,
            last_opened_at,
            shared: None,
        }
    }

    /// First letters of the first two words, otherwise the first two characters:
    /// "Zoho CRM" → "ZC".
    pub fn monogram(name: &str) -> String {
        // Java's `strip()` takes more kinds of space off the ends than `\s+` then splits on.
        let stripped = name.trim_matches(is_java_whitespace);
        let mut words = stripped
            .split([' ', '\t', '\n', '\u{b}', '\u{c}', '\r'])
            .filter(|w| !w.is_empty());
        let letters = match (words.next(), words.next()) {
            (Some(first), Some(second)) => utf16_prefix(first, 1) + &utf16_prefix(second, 1),
            (Some(only), None) => utf16_prefix(only, 2),
            _ => String::new(),
        };
        letters.to_uppercase()
    }

    /// The application's own entry point, when the tile links there rather than starting a
    /// sign-in here.
    pub fn launcher_url(&self) -> Option<&str> {
        self.app.launcher_url.as_deref().filter(|url| !is_blank(url))
    }

    pub fn opens_launcher_url(&self) -> bool {
        self.launcher_url().is_some()
    }

    /// True for an app the user reaches only through a shared account.
    pub fn is_shared_only(&self) -> bool {
        self.shared.as_ref().is_some_and(|shared| shared.only)
    }

    pub fn has_shared_link(&self) -> bool {
        self.shared_link().is_some()
    }

    pub fn shared_link(&self) -> Option<SharedLink<'_>> {
        let shared = self.shared.as_ref()?;
        let href = shared.chooser_href.as_deref()?;
        Some(SharedLink {
            href,
            label: &shared.label,
        })
    }

    pub fn description(&self) -> Option<&str> {
        self.app.description.as_deref().filter(|text| !is_blank(text))
    }

    /// What the filter box matches against: lower-case name and description.
    pub fn filter_name(&self) -> String {
        let description = self.app.description.as_deref().unwrap_or("");
        format!("{} {}", self.app.name.to_lowercase(), description.to_lowercase())
    }
}

/// The status line under each account shortcut. `shared` is None when sharing accounts is off
/// for the org, which also hides its shortcut.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountHints {
    pub security: String,
    pub security_warn: bool,
    pub sessions: i32,
    pub api_grants: i32,
    pub shared: Option<String>,
}

impl AccountHints {
    /// "2 with me, 1 by me", leaving out a side with nothing on it.
    pub fn shared_hint(with_me: i64, by_me: i64) -> String {
        match (with_me, by_me) {
            (0, 0) => "nothing shared yet".to_owned(),
            (_, 0) => format!("{with_me} with me"),
            (0, _) => format!("{by_me} by me"),
            _ => format!("{with_me} with me, {by_me} by me"),
        }
    }

    /// `codes_remaining` only matters while backup codes exist.
    pub fn security_hint(nudge: SecurityNudge, codes_remaining: i32) -> String {
        match nudge {
            SecurityNudge::TwoFactorOff => "2FA off".to_owned(),
            SecurityNudge::NoBackupCodes => "2FA on · no codes".to_owned(),
            _ => format!("2FA on · {codes_remaining} codes"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminStats {
    pub users: i32,
    pub pending_invites: i32,
    pub apps: i32,
    pub backup_age: String,
    pub backup_overdue: bool,
}

impl AdminStats {
    const OVERDUE_AFTER_DAYS: i64 = 7;

    /// `("never", overdue)` for an org never exported, else its age in whole days.
    pub fn backup_age(days_since_export: Option<i64>) -> (String, bool) {
        match days_since_export {
            None => ("never".to_owned(), true),
            Some(0) => ("today".to_owned(), false),
            Some(days) => (format!("{days} d"), days > Self::OVERDUE_AFTER_DAYS),
        }
    }
}

/// "Good morning" and friends, by the hour (0..=23) in the user's own zone.
pub fn greeting_at(hour: u32) -> &'static str {
    match hour {
        5..=11 => "Good morning",
        12..=17 => "Good afternoon",
        _ => "Good evening",
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HomePage {
    pub org_name: String,
    pub greeting: String,
    pub name: String,
    pub previous_sign_in: Option<PreviousSignIn>,
    pub nudge: SecurityNudge,
    pub apps: Vec<AppTile>,
    pub hints: AccountHints,
    pub admin: Option<AdminStats>,
}

impl HomePage {
    /// Above this many apps the page offers a filter box.
    pub const FILTER_THRESHOLD: usize = 8;

    pub fn is_filter_shown(&self) -> bool {
        self.apps.len() > Self::FILTER_THRESHOLD
    }
}

/// `/home` of a signed-in user; renders an empty shell unless `page.current_user` is set.
#[derive(Template)]
#[template(path = "home-authed.html")]
pub struct HomeAuthed {
    pub page: Page,
    pub home: HomePage,
}

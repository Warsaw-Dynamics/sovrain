//! Account page: password, email and preferences (Java ProfileController).

use std::sync::OnceLock;

use anyhow::Result;
use askama::Template;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use serde::Deserialize;

use super::super::page::{Page, filters, is_blank};
use super::super::admin::users::Params;
use super::super::avatars::save_upload;
use super::super::{AppState, Error, Form, Htmx, OrgCtx, SignedIn, render};
use super::{TIME_MEDIUM, with_nav, with_status, zoned};
use crate::domain::{accounts, avatars, sessions};
use crate::tenancy::Ts;

// ---- preferences: zones, locales and the preview ----------------------------------------------------------------

/// `Locale.getAvailableLocales()` of the reference JVM with their English display names, by name.
pub struct Locale {
    pub tag: &'static str,
    pub name: &'static str,
}

fn locales() -> &'static [Locale] {
    static LOCALES: OnceLock<Vec<Locale>> = OnceLock::new();
    LOCALES.get_or_init(|| {
        include_str!("../profile-locales.tsv")
            .lines()
            .filter_map(|line| line.split_once('\t'))
            .map(|(tag, name)| Locale { tag, name })
            .collect()
    })
}

/// `ZoneId.getAvailableZoneIds()` of the reference JVM, sorted (jiff's database has other legacy names).
fn timezones() -> &'static [&'static str] {
    static ZONES: OnceLock<Vec<&'static str>> = OnceLock::new();
    ZONES.get_or_init(|| include_str!("../profile-timezones.txt").lines().collect())
}

fn is_zone(candidate: &str) -> bool {
    timezones().binary_search(&candidate).is_ok()
}

/// Java `UserPreferences.parseLocale`: a supported tag in any case, else its language alone.
fn parse_locale(submitted: &str) -> Option<&'static Locale> {
    let well_formed = !is_blank(submitted)
        && submitted
            .split('-')
            .all(|part| (1..=8).contains(&part.len()) && part.chars().all(|c| c.is_ascii_alphanumeric()));
    if !well_formed {
        return None;
    }
    let find = |tag: &str| locales().iter().find(|locale| locale.tag.eq_ignore_ascii_case(tag));
    find(submitted).or_else(|| find(submitted.split('-').next().unwrap_or_default()))
}

/// What a date looks like in a zone and locale; every locale is formatted as `en` (see the Dropped table).
pub struct Preview {
    pub zone_id: String,
    pub locale_tag: String,
    pub date: String,
    pub time: String,
    pub date_time: String,
}

impl Preview {
    fn of(now: Ts, zone: &str, locale: &str) -> Preview {
        let moment = zoned(now, zone);
        Preview {
            zone_id: zone.to_owned(),
            locale_tag: locale.to_owned(),
            date: moment.strftime("%B %-d, %Y").to_string(),
            time: moment.strftime(TIME_MEDIUM).to_string(),
            date_time: moment.strftime(&format!("%b %-d, %Y, {TIME_MEDIUM}")).to_string(),
        }
    }
}

#[derive(Template)]
#[template(path = "profile/preferences-preview.html")]
struct PreferencesPreview {
    preview: Preview,
}

pub(super) async fn preview_preferences(
    State(app): State<AppState>,
    Query(query): Query<PreviewQuery>,
) -> Result<Response, Error> {
    let zone = query
        .timezone
        .filter(|zone| is_zone(zone))
        .unwrap_or_else(|| "UTC".into());
    let locale = parse_locale(&query.locale.unwrap_or_default()).map_or("en", |locale| locale.tag);
    render(&PreferencesPreview {
        preview: Preview::of(app.now(), &zone, locale),
    })
}

#[derive(Deserialize)]
pub(super) struct PreviewQuery {
    timezone: Option<String>,
    locale: Option<String>,
}

// ---- /profile ---------------------------------------------------------------------------------------------------

#[derive(Template)]
#[template(path = "profile.html")]
struct ProfilePage {
    page: Page,
    notice: Option<String>,
    error: Option<String>,
    timezones: &'static [&'static str],
    locales: &'static [Locale],
    current_preview: Option<Preview>,
    preview: Option<Preview>,
}

impl ProfilePage {
    /// The page for a user whose zone and locale are `(zone, locale)`; both examples show them.
    fn new(page: Page, now: Ts, (zone, locale): (&str, &str)) -> ProfilePage {
        ProfilePage {
            page,
            notice: None,
            error: None,
            timezones: timezones(),
            locales: locales(),
            current_preview: Some(Preview::of(now, zone, locale)),
            preview: Some(Preview::of(now, zone, locale)),
        }
    }

    fn noticed(self, notice: &str) -> ProfilePage {
        ProfilePage {
            notice: Some(notice.to_owned()),
            ..self
        }
    }

    fn current_zone_id(&self) -> &str {
        self.page
            .current_user
            .as_ref()
            .map_or("UTC", |user| user.timezone.as_str())
    }

    fn current_locale_tag(&self) -> &str {
        self.page
            .current_user
            .as_ref()
            .map_or("en", |user| user.locale.as_str())
    }
}

/// The page again with a 400 and what was wrong.
fn refused(view: ProfilePage, error: &str) -> Result<Response, Error> {
    let view = ProfilePage {
        error: Some(error.to_owned()),
        ..view
    };
    Ok(with_status(StatusCode::BAD_REQUEST, render(&view)?))
}

fn own_page(app: &AppState, page: Page, session: &accounts::Session) -> ProfilePage {
    ProfilePage::new(page, app.now(), (&session.user.timezone, &session.user.locale))
}

pub(super) async fn profile(
    State(app): State<AppState>,
    org: OrgCtx,
    SignedIn(session): SignedIn,
    htmx: Htmx,
    page: Page,
) -> Result<Response, Error> {
    let page = with_nav(&org, page, htmx).await?;
    render(&own_page(&app, page, &session))
}

#[derive(Deserialize, Default)]
pub(super) struct PasswordForm {
    current_password: Option<String>,
    new_password: Option<String>,
    confirm_password: Option<String>,
}

pub(super) async fn change_password(
    State(app): State<AppState>,
    org: OrgCtx,
    SignedIn(session): SignedIn,
    htmx: Htmx,
    page: Page,
    Form(form): Form<PasswordForm>,
) -> Result<Response, Error> {
    let view = own_page(&app, with_nav(&org, page, htmx).await?, &session);
    let current = form.current_password.unwrap_or_default();
    let (new, confirmation) = (
        form.new_password.unwrap_or_default(),
        form.confirm_password.unwrap_or_default(),
    );
    if current.is_empty() {
        return refused(view, "Enter your current password.");
    }
    if let Err(problem) = accounts::new_password(&new, &confirmation) {
        return refused(view, problem);
    }
    let passwords = (current.as_str(), new.as_str());
    if !accounts::change_password(&org, session.user.id, passwords, app.cfg.bcrypt_cost, app.now()).await? {
        return refused(view, "Current password did not match.");
    }
    sessions::terminate_others(&org, session.user.id, session.session_token_id).await?;
    render(&view.noticed("Password updated. Any other sessions were signed out."))
}

#[derive(Deserialize, Default)]
pub(super) struct EmailForm {
    email: Option<String>,
}

pub(super) async fn change_email(
    State(app): State<AppState>,
    org: OrgCtx,
    SignedIn(session): SignedIn,
    htmx: Htmx,
    page: Page,
    Form(form): Form<EmailForm>,
) -> Result<Response, Error> {
    let view = own_page(&app, with_nav(&org, page, htmx).await?, &session);
    let email = form.email.unwrap_or_default().trim().to_string();
    if is_blank(&email) {
        return refused(view, "Enter an email address.");
    }
    if let Some(problem) = accounts::email_validation_error(&email) {
        return refused(view, problem);
    }
    // Every reset link is mailed to this address, so a session alone must not be able to move it.
    app.require_fresh(&session, "/profile")?;
    let (id, now) = (session.user.id, app.now());
    let verification = org
        .write(move |tx| accounts::add_or_replace_email(tx, id, &email, now))
        .await?;
    send_verification(&app, &org, &verification).await?;
    render(&view.noticed("Verification email sent — verify it to activate this address."))
}

pub(super) async fn resend_email(
    State(app): State<AppState>,
    org: OrgCtx,
    SignedIn(session): SignedIn,
    htmx: Htmx,
    page: Page,
) -> Result<Response, Error> {
    let view = own_page(&app, with_nav(&org, page, htmx).await?, &session);
    let (id, now) = (session.user.id, app.now());
    if let Some(verification) = org.write(move |tx| accounts::resend_verification(tx, id, now)).await? {
        send_verification(&app, &org, &verification).await?;
    }
    render(&view.noticed("Verification email re-sent."))
}

async fn send_verification(app: &AppState, org: &OrgCtx, verification: &accounts::Verification) -> Result<()> {
    crate::web::journeys::send_verification_mail(
        app,
        org,
        &verification.email,
        (&verification.link_token, &verification.code),
    )
    .await
}

#[derive(Deserialize, Default)]
pub(super) struct PreferencesForm {
    timezone: Option<String>,
    locale: Option<String>,
}

pub(super) async fn update_preferences(
    State(app): State<AppState>,
    org: OrgCtx,
    SignedIn(session): SignedIn,
    htmx: Htmx,
    page: Page,
    Form(form): Form<PreferencesForm>,
) -> Result<Response, Error> {
    let mut page = with_nav(&org, page, htmx).await?;
    let Some(zone) = form.timezone.filter(|zone| is_zone(zone)) else {
        return refused(own_page(&app, page, &session), "Choose a valid time zone.");
    };
    let Some(locale) = parse_locale(&form.locale.unwrap_or_default()) else {
        return refused(own_page(&app, page, &session), "Choose a supported locale.");
    };
    let (id, now, tag, stored_zone) = (session.user.id, app.now(), locale.tag, zone.clone());
    org.write(move |tx| accounts::update_preferences(tx, id, &stored_zone, tag, now))
        .await?;
    if let Some(user) = page.current_user.as_mut() {
        user.timezone = zone.clone();
        user.locale = tag.to_owned();
    }
    render(&ProfilePage::new(page, now, (&zone, tag)).noticed("Preferences updated."))
}

// ---- photo --------------------------------------------------------------------------------------------------------

pub(super) async fn upload_photo(
    State(app): State<AppState>,
    org: OrgCtx,
    SignedIn(session): SignedIn,
    htmx: Htmx,
    page: Page,
    params: Params,
) -> Result<Response, Error> {
    let view = own_page(&app, with_nav(&org, page, htmx).await?, &session);
    match save_upload(&app, &org, session.user.id, &params).await? {
        Ok(()) => render(&view.noticed("Photo saved.")),
        Err(problem) => refused(view, &problem),
    }
}

pub(super) async fn remove_photo(
    State(app): State<AppState>,
    org: OrgCtx,
    SignedIn(session): SignedIn,
    htmx: Htmx,
    page: Page,
) -> Result<Response, Error> {
    let view = own_page(&app, with_nav(&org, page, htmx).await?, &session);
    let id = session.user.id;
    org.write(move |tx| avatars::remove_photo(tx, id)).await?;
    render(&view.noticed("Photo removed."))
}

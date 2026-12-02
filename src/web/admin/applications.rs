//! Applications: list, create, identity, status, group access, two-step (Java ApplicationsAdminController,
//! the protocol-neutral half). The OIDC detail is `applications_oidc`; the SAML and SCIM detail is not ported.

use std::sync::Arc;

use anyhow::Result;
use askama::Template;
use axum::Router;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use rusqlite::{Connection, Transaction};
use serde::Deserialize;

use super::oidc_registration::RegistrationCard;
use super::{applications_oidc, applications_saml};
use crate::domain::accounts::{RequestMeta, SecurityEventType};
use crate::domain::applications::{
    self as apps, App, AppKind, AppSummary, GroupAccess, Identity, NewApp, RecordedAuthEvent,
};
use crate::domain::hooks::EndedBy;
use crate::domain::{Switch, events, groups};
use crate::saml;
use crate::scim::Scim;
use crate::tenancy::{OrgHandle, Ts, all};
use crate::web::page::{NavApp, Page, filters};
use crate::web::{AppState, Error, Form, Htmx, OrgCtx, SignedIn, redirect, relative_redirect, render};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/admin/applications", get(list).post(create))
        .route("/admin/applications/new", get(new_form))
        .route("/admin/applications/{id}", get(detail).post(save_identity))
        .route("/admin/applications/{id}/type", post(save_type))
        .route("/admin/applications/{id}/launcher", post(save_launcher))
        .route("/admin/applications/{id}/two-step", post(save_two_step))
        .route("/admin/applications/{id}/disable", post(disable))
        .route("/admin/applications/{id}/enable", post(enable))
        .route("/admin/applications/{id}/delete", post(delete))
        .route("/admin/applications/{id}/groups", post(grant_group))
        .route("/admin/applications/{id}/groups/{access_id}/role", post(update_role))
        .route("/admin/applications/{id}/groups/{access_id}/remove", post(revoke_group))
        .merge(applications_oidc::routes())
}

/// What an admin action answers when a rule said no: 422, or 404 for a missing row (Java AdminErrorAdvice).
pub(super) use super::refused;

/// A checkbox as Spring reads it: absent is off.
pub(super) fn is_on(value: Option<&str>) -> bool {
    value.is_some_and(|v| ["true", "on", "yes", "1"].iter().any(|on| v.eq_ignore_ascii_case(on)))
}

fn detail_path(id: i64) -> String {
    format!("/admin/applications/{id}")
}

/// Java `saved`: htmx gets 204, a plain post goes back to the page.
pub(super) fn saved(htmx: bool, id: i64) -> Response {
    if htmx {
        return StatusCode::NO_CONTENT.into_response();
    }
    relative_redirect(&detail_path(id))
}

/// Java `refreshed`: the change alters which tabs exist, so htmx reloads the page.
fn refreshed(htmx: bool, id: i64) -> Response {
    if htmx {
        return (StatusCode::NO_CONTENT, [("hx-refresh", "true")]).into_response();
    }
    relative_redirect(&detail_path(id))
}

/// The first signing key of a SAML application, made before the transaction because RSA is slow; `None`
/// for any other type, whose setup never runs.
async fn first_signing_key(kind: AppKind, slug: &str, now: Ts) -> Result<Option<saml::GeneratedKey>> {
    if kind != AppKind::Saml {
        return Ok(None);
    }
    let slug = slug.to_string();
    let key =
        tokio::task::spawn_blocking(move || saml::generate_key(saml::SigningAlgorithm::Rsa2048Sha256, &slug, now))
            .await??;
    Ok(Some(key))
}

/// Java `provisionSamlConfig`: the SAML config row and first key, inside the caller's transaction.
fn saml_setup<'a>(
    app: &'a AppState,
    key: &'a Option<saml::GeneratedKey>,
) -> impl Fn(&Transaction<'_>, &App, Ts) -> Result<()> + 'a {
    move |tx, created, now| match key {
        Some(key) => saml::provision(app.tenancy.keys(), key)(tx, created, now),
        None => anyhow::bail!("no signing key was generated for application {}", created.slug),
    }
}

/// The sidebar of the applications and OIDC key pages: Java's AdminNavAdvice does not cover these two
/// controllers, so there is no org name and no counts, only the application list.
pub(super) async fn with_nav_apps(mut page: Page, org: &OrgHandle) -> Result<Page> {
    page.nav.apps = org
        .read(|db| all::<(i64, String, String)>(db, "SELECT id, name, type FROM applications ORDER BY name", []))
        .await?
        .into_iter()
        .map(|(id, name, protocol)| NavApp { id, name, protocol })
        .collect();
    Ok(page)
}

// ---- the list ---------------------------------------------------------------------------------------------------

pub struct AppCard {
    app: App,
    kind: &'static str,
    active: bool,
    entity: String,
    group_count: i64,
    last_sign_in: String,
}

impl AppCard {
    fn of(summary: AppSummary, now: Ts) -> AppCard {
        AppCard {
            kind: summary.app.kind.name(),
            active: summary.app.is_active(),
            entity: summary.entity_id.unwrap_or_default(),
            group_count: summary.group_count,
            last_sign_in: summary
                .last_sign_in_at
                .map_or_else(String::new, |at| elapsed_label(now.epoch_second() - at.epoch_second())),
            app: summary.app,
        }
    }

    fn matches(&self, status: &str, needle: &str) -> bool {
        let by_status = match status {
            "active" => self.active,
            "disabled" => !self.active,
            _ => true,
        };
        by_status
            && (needle.is_empty()
                || [self.app.name.as_str(), self.entity.as_str()]
                    .iter()
                    .any(|text| text.to_lowercase().contains(needle)))
    }
}

/// Coarse elapsed time since the last sign-in: "<1m", "5m", "2h", "3d".
fn elapsed_label(seconds: i64) -> String {
    match seconds {
        ..60 => "<1m".into(),
        60..3600 => format!("{}m", seconds / 60),
        3600..86400 => format!("{}h", seconds / 3600),
        _ => format!("{}d", seconds / 86400),
    }
}

/// Java String.trim: cuts code points up to U+0020 only.
pub(super) fn java_trim(text: &str) -> &str {
    text.trim_matches(|c: char| c <= ' ')
}

pub struct ListView {
    cards: Vec<AppCard>,
    q: String,
    status: String,
}

impl ListView {
    fn of(summaries: Vec<AppSummary>, q: Option<&str>, status: Option<&str>, now: Ts) -> ListView {
        let q = java_trim(q.unwrap_or_default());
        let needle = q.to_lowercase();
        let status = status
            .map(str::to_lowercase)
            .filter(|s| s == "active" || s == "disabled")
            .unwrap_or_else(|| "all".into());
        let cards = summaries
            .into_iter()
            .map(|summary| AppCard::of(summary, now))
            .filter(|card| card.matches(&status, &needle))
            .collect();
        ListView {
            cards,
            q: q.to_string(),
            status,
        }
    }
}

#[derive(Template)]
#[template(path = "admin/applications.html")]
struct ApplicationsPage {
    page: Page,
    view: ListView,
    card: RegistrationCard,
}

#[derive(Template)]
#[template(path = "admin/applications-region.html")]
struct ApplicationsRegion {
    view: ListView,
}

#[derive(Template)]
#[template(path = "admin/application-new.html")]
struct NewApplicationPage {
    page: Page,
}

#[derive(Deserialize)]
struct ListQuery {
    q: Option<String>,
    status: Option<String>,
}

async fn list(
    State(app): State<AppState>,
    org: OrgCtx,
    Htmx(htmx): Htmx,
    page: Page,
    Query(query): Query<ListQuery>,
) -> Result<Response, Error> {
    let now = app.now();
    let summaries = org.read(apps::list).await?;
    let view = ListView::of(summaries, query.q.as_deref(), query.status.as_deref(), now);
    if htmx {
        return render(&ApplicationsRegion { view });
    }
    let page = with_nav_apps(page, &org).await?;
    let card = RegistrationCard::load(&app, &org).await?;
    render(&ApplicationsPage { page, view, card })
}

async fn new_form(org: OrgCtx, page: Page) -> Result<Response, Error> {
    let page = with_nav_apps(page, &org).await?;
    render(&NewApplicationPage { page })
}

// ---- create, identity, status -----------------------------------------------------------------------------------

#[derive(Deserialize)]
struct NewForm {
    name: String,
    slug: String,
    #[serde(rename = "type")]
    kind: Option<String>,
    provisioning: Option<String>,
}

/// An application type as the form names it; absent means SAML, an unknown name is a bad request.
fn parse_kind(name: Option<&str>) -> Result<AppKind, Error> {
    match name.filter(|name| !name.is_empty()) {
        None => Ok(AppKind::Saml),
        Some(name) => AppKind::parse(name).ok_or_else(|| Error::status(StatusCode::BAD_REQUEST)),
    }
}

async fn create(State(app): State<AppState>, org: OrgCtx, Form(form): Form<NewForm>) -> Result<Response, Error> {
    let kind = parse_kind(form.kind.as_deref())?;
    let wanted = NewApp {
        kind,
        name: form.name,
        slug: form.slug,
    };
    let now = app.now();
    let key = first_signing_key(kind, &wanted.slug, now).await?;
    let state = app.clone();
    let created = org
        .write(move |tx| apps::create(tx, &wanted, now, &saml_setup(&state, &key)))
        .await
        .map_err(refused)?;
    // A standalone SCIM application always provisions; a SAML one only when asked; OIDC has none.
    if kind == AppKind::Scim || (kind == AppKind::Saml && form.provisioning.is_some()) {
        let scim = Scim::new(&app.tenancy, &org, &app.sp_client, Arc::new(move || now));
        crate::scim::blocking(move || scim.ensure_connection(created.id).map(drop)).await?;
    }
    Ok(redirect(&detail_path(created.id)))
}

async fn detail(
    State(app): State<AppState>,
    org: OrgCtx,
    Path(id): Path<i64>,
    headers: HeaderMap,
    page: Page,
) -> Result<Response, Error> {
    let found = org.read(move |db| apps::get(db, id)).await.map_err(refused)?;
    match found.kind {
        AppKind::Oidc => applications_oidc::detail(&app, &org, page, found).await,
        _ => applications_saml::detail(&app, &org, (page, &headers), found).await,
    }
}

#[derive(Deserialize)]
struct IdentityForm {
    name: String,
    slug: String,
    description: Option<String>,
}

async fn save_identity(
    State(app): State<AppState>,
    org: OrgCtx,
    Htmx(htmx): Htmx,
    Path(id): Path<i64>,
    Form(form): Form<IdentityForm>,
) -> Result<Response, Error> {
    let now = app.now();
    org.write(move |tx| {
        let identity = Identity {
            name: &form.name,
            slug: &form.slug,
            description: form.description.as_deref(),
        };
        apps::rename(tx, id, &identity, now)
    })
    .await
    .map_err(refused)?;
    Ok(saved(htmx, id))
}

#[derive(Deserialize)]
struct TypeForm {
    #[serde(rename = "type")]
    kind: String,
}

async fn save_type(
    State(app): State<AppState>,
    org: OrgCtx,
    Htmx(htmx): Htmx,
    Path(id): Path<i64>,
    Form(form): Form<TypeForm>,
) -> Result<Response, Error> {
    let (kind, now) = (parse_kind(Some(&form.kind))?, app.now());
    let current = org.read(move |db| apps::get(db, id)).await.map_err(refused)?;
    let key = first_signing_key(kind, &current.slug, now).await?;
    let state = app.clone();
    org.write(move |tx| apps::change_type(tx, id, kind, now, &saml_setup(&state, &key)))
        .await
        .map_err(refused)?;
    Ok(refreshed(htmx, id))
}

#[derive(Deserialize)]
struct LauncherForm {
    launcher_url: Option<String>,
}

async fn save_launcher(
    State(app): State<AppState>,
    org: OrgCtx,
    Htmx(htmx): Htmx,
    Path(id): Path<i64>,
    Form(form): Form<LauncherForm>,
) -> Result<Response, Error> {
    let now = app.now();
    org.write(move |tx| apps::update_launcher_url(tx, id, form.launcher_url.as_deref(), now))
        .await
        .map_err(refused)?;
    Ok(saved(htmx, id))
}

#[derive(Deserialize)]
struct TwoStepForm {
    require_two_step: Option<String>,
}

/// "Require two-step sign-in", SAML or OIDC. An admin without a second factor may turn it on: signing in to the
/// application then sends them to set one up, which locks nobody out.
async fn save_two_step(
    State(app): State<AppState>,
    org: OrgCtx,
    SignedIn(session): SignedIn,
    meta: RequestMeta,
    Htmx(htmx): Htmx,
    Path(id): Path<i64>,
    Form(form): Form<TwoStepForm>,
) -> Result<Response, Error> {
    let required = is_on(form.require_two_step.as_deref());
    let (now, user_id) = (app.now(), session.user.id);
    org.write(move |tx| {
        let switch = if required { Switch::On } else { Switch::Off };
        let Some(changed) = apps::set_require_two_step(tx, id, switch, now)? else {
            return Ok(());
        };
        let outcome = if required {
            "requires it"
        } else {
            "no longer requires it"
        };
        let detail = format!("application {} {outcome}", changed.name);
        events::record(
            tx,
            user_id,
            SecurityEventType::TwoStepPolicyChanged,
            Some(&detail),
            &meta,
            now,
        )
    })
    .await
    .map_err(refused)?;
    Ok(saved(htmx, id))
}

async fn disable(State(app): State<AppState>, org: OrgCtx, Path(id): Path<i64>) -> Result<Response, Error> {
    apps::disable(&org, id, app.now()).await.map_err(refused)?;
    Ok(redirect(&detail_path(id)))
}

async fn enable(State(app): State<AppState>, org: OrgCtx, Path(id): Path<i64>) -> Result<Response, Error> {
    let now = app.now();
    org.write(move |tx| apps::enable(tx, id, now)).await.map_err(refused)?;
    Ok(redirect(&detail_path(id)))
}

async fn delete(
    org: OrgCtx,
    SignedIn(session): SignedIn,
    meta: RequestMeta,
    Path(id): Path<i64>,
) -> Result<Response, Error> {
    let ended_by = EndedBy::Person {
        user_id: session.user.id,
        source_ip: meta.source_ip,
    };
    apps::delete(&org, id, ended_by).await.map_err(refused)?;
    Ok(redirect("/admin/applications"))
}

// ---- group access (protocol-neutral) ----------------------------------------------------------------------------

#[derive(Template)]
#[template(path = "admin/application-group-access.html")]
struct GroupAccessRegion {
    application_id: i64,
    rows: Vec<GroupAccess>,
    assignable_groups: Vec<groups::Group>,
}

/// The region after a change; without htmx the whole page again.
pub(super) async fn group_access_region(org: &OrgCtx, htmx: bool, id: i64) -> Result<Response, Error> {
    if !htmx {
        return Ok(redirect(&detail_path(id)));
    }
    let (rows, assignable_groups) = org
        .read(move |db| Ok((apps::group_access_of(db, id)?, apps::groups_without_access(db, id)?)))
        .await?;
    render(&GroupAccessRegion {
        application_id: id,
        rows,
        assignable_groups,
    })
}

#[derive(Deserialize)]
struct GrantForm {
    group_id: i64,
    role: Option<String>,
}

async fn grant_group(
    State(app): State<AppState>,
    org: OrgCtx,
    Htmx(htmx): Htmx,
    Path(id): Path<i64>,
    Form(form): Form<GrantForm>,
) -> Result<Response, Error> {
    let now = app.now();
    org.write(move |tx| apps::grant(tx, id, form.group_id, form.role.as_deref(), now))
        .await
        .map_err(refused)?;
    group_access_region(&org, htmx, id).await
}

#[derive(Deserialize)]
struct RoleForm {
    role: String,
}

async fn update_role(
    org: OrgCtx,
    Htmx(htmx): Htmx,
    Path((id, access_id)): Path<(i64, i64)>,
    Form(form): Form<RoleForm>,
) -> Result<Response, Error> {
    org.write(move |tx| apps::update_role(tx, access_id, &form.role))
        .await
        .map_err(refused)?;
    Ok(saved(htmx, id))
}

async fn revoke_group(
    org: OrgCtx,
    Htmx(htmx): Htmx,
    Path((id, access_id)): Path<(i64, i64)>,
) -> Result<Response, Error> {
    org.write(move |tx| apps::revoke(tx, access_id))
        .await
        .map_err(refused)?;
    group_access_region(&org, htmx, id).await
}

// ---- what several application pages show ------------------------------------------------------------------------

pub struct Diagnostic {
    pub passed: bool,
    pub elapsed_millis: i64,
    pub message: String,
}

pub struct EventRow {
    pub(super) occurred_at: String,
    pub(super) event_type: String,
    pub(super) subject: String,
    pub(super) delegated: bool,
    pub(super) user_name: String,
    pub(super) acting_name: String,
    pub(super) result: String,
    pub(super) source_ip: String,
    pub(super) problem: String,
    pub(super) fix: String,
    pub(super) fixable: bool,
    pub(super) result_ok: bool,
    pub(super) result_bad: bool,
}

impl EventRow {
    fn of(event: &RecordedAuthEvent) -> EventRow {
        use apps::AuthResult;
        let deleted = || "a deleted user".to_string();
        EventRow {
            occurred_at: event.occurred_at.to_java_string(),
            event_type: event.kind.name().to_lowercase(),
            subject: event.subject.clone().unwrap_or_default(),
            delegated: event.delegated,
            user_name: event.user_name.clone().unwrap_or_else(deleted),
            acting_name: event.acting_name.clone().unwrap_or_else(deleted),
            result: event.result.name().to_lowercase(),
            source_ip: event.source_ip.clone().unwrap_or_default(),
            problem: event.problem().to_string(),
            fix: event.fix().to_string(),
            fixable: event.has_fix(),
            result_ok: matches!(event.result, AuthResult::Ok | AuthResult::Test),
            result_bad: matches!(event.result, AuthResult::Denied | AuthResult::Error),
        }
    }

    pub(super) fn badge(&self) -> &'static str {
        match (self.result_ok, self.result_bad) {
            (true, _) => "text-bg-success",
            (_, true) => "text-bg-danger",
            _ => "",
        }
    }

    pub(super) fn has_fix(&self) -> bool {
        self.fixable
    }
}

/// The 20 newest events of the application, as the activity tables list them.
pub(super) fn recent_activity(db: &Connection, id: i64) -> Result<Vec<EventRow>> {
    Ok(apps::recent_events(db, id, 20)?.iter().map(EventRow::of).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn should_label_the_time_since_the_last_sign_in_coarsely() {
        // given
        let seconds = [0, 59, 60, 3599, 3600, 86_399, 86_400, 3 * 86_400 + 5];
        // when
        let labels: Vec<String> = seconds.map(elapsed_label).into();
        // then
        assert_eq!(labels, ["<1m", "<1m", "1m", "59m", "1h", "23h", "1d", "3d"]);
    }

    #[test]
    fn should_read_a_checkbox_the_way_spring_does() {
        // given
        let values = [
            None,
            Some("on"),
            Some("TRUE"),
            Some("yes"),
            Some("1"),
            Some("off"),
            Some(""),
        ];
        // when
        let flags: Vec<bool> = values.map(is_on).into();
        // then
        assert_eq!(flags, [false, true, true, true, true, false, false]);
    }

    #[test]
    fn should_trim_only_up_to_the_space_as_java_does() {
        // given
        let padded = "\t x \u{a0}";
        // when
        let trimmed = java_trim(padded);
        // then
        assert_eq!(trimmed, "x \u{a0}");
    }

    #[test]
    fn should_default_the_type_to_saml_and_refuse_an_unknown_one() {
        // given
        let names = [None, Some(""), Some("OIDC"), Some("SCIM"), Some("oidc")];
        // when
        let kinds: Vec<Option<AppKind>> = names.map(|name| parse_kind(name).ok()).into();
        // then
        let (saml, oidc, scim) = (AppKind::Saml, AppKind::Oidc, AppKind::Scim);
        assert_eq!(kinds, [Some(saml), Some(saml), Some(oidc), Some(scim), None]);
    }
}

#[cfg(test)]
mod region_tests {
    use super::*;

    #[derive(Template)]
    #[template(path = "admin/application-activity.html")]
    struct Activity {
        application_id: i64,
        events: Vec<EventRow>,
        result: Option<Diagnostic>,
    }

    #[test]
    fn should_render_the_saml_activity_region_with_its_test_buttons_and_result() {
        // given
        let view = Activity {
            application_id: 7,
            events: Vec::new(),
            result: Some(Diagnostic {
                passed: false,
                elapsed_millis: 3,
                message: "<bad>".into(),
            }),
        };
        // when
        let html = view.render().unwrap();
        // then
        assert!(html.contains(r#"hx-post="/admin/applications/7/test-sso""#));
        assert!(html.contains("Test failed &mdash; &#60;bad&#62;"));
        assert!(html.contains("Nothing yet."));
    }
}

#[cfg(test)]
mod wire_pane_tests {
    use super::*;

    #[derive(Template)]
    #[template(path = "admin/wire-pane.html")]
    struct WirePane {
        label: &'static str,
        body: &'static str,
    }

    #[test]
    fn should_render_the_wire_pane_with_an_escaped_body_and_a_lower_case_copy_title() {
        // given
        let pane = WirePane {
            label: "Response",
            body: "<ok>",
        };
        // when
        let html = pane.render().unwrap();
        // then
        assert!(html.contains(r#"title="Copy the response body""#));
        assert!(html.contains("&#60;ok&#62;</pre>"));
    }
}

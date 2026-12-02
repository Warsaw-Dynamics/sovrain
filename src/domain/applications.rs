//! Applications: the `applications` table, which groups may use an application and with which role
//! (`application_group_access`), and the activity feed (`application_auth_events`). Java org/applications:
//! ApplicationsDao, ApplicationGroupAccessDao, ApplicationAccessService, ApplicationsAdminService,
//! ApplicationAuthEventsDao, RejectionRecorder, AuthEventRetentionJob.sweepOrg.
//!
//! The SAML configuration, signing keys, SP metadata and OIDC clients are not here: saml.rs and oidc.rs own
//! them. Creating a SAML application takes the SAML set-up as a function ([`SamlSetup`]).

use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use rusqlite::{Connection, Row, Transaction, params};

use super::hooks::{self, EndedBy};
use super::{Refusal, Switch};
use crate::rules;
use crate::tenancy::{FromRow, Org, Ts, all, exec, insert, one, scalar, slugs, value};

/// Events older than this are deleted by the daily sweep (Java AuthEventRetentionJob.RETENTION).
pub const EVENT_RETENTION: Duration = Duration::from_secs(90 * 86_400);
/// One row per distinct rejection per window (Java RejectionRecorder.COLLAPSE_WINDOW).
pub const REJECTION_COLLAPSE_WINDOW: Duration = Duration::from_secs(10 * 60);
pub const MAX_DETAIL_LENGTH: usize = 1000;
/// Separates what went wrong from what to change in a rejection's detail.
pub const FIX_MARKER: &str = " Fix: ";

text_enum! {
    /// Which protocol an application speaks. SCIM is provisioning only: nobody signs in to it.
    AppKind { Saml => "SAML", Oidc => "OIDC", Scim => "SCIM" }
}
text_enum! { AppStatus { Active => "ACTIVE", Disabled => "DISABLED" } }
text_enum! { AuthEventKind { SignIn => "SIGN_IN", Logout => "LOGOUT" } }
text_enum! {
    /// `Test` is an admin's Test-button run: never counted as a sign-in.
    AuthResult { Ok => "OK", Denied => "DENIED", Test => "TEST", Error => "ERROR" }
}

#[derive(Clone, Debug, PartialEq)]
pub struct App {
    pub id: i64,
    pub kind: AppKind,
    pub name: String,
    pub slug: String,
    pub description: Option<String>,
    pub status: AppStatus,
    pub launcher_url: Option<String>,
    pub inserted_at: Ts,
    pub updated_at: Ts,
    pub require_two_step: bool,
    pub allow_delegation: bool,
}

impl App {
    pub fn is_active(&self) -> bool {
        self.status == AppStatus::Active
    }
}

const COLUMNS: &str = "id, type, name, slug, description, status, launcher_url, inserted_at, updated_at,
    require_two_step, allow_delegation";

impl FromRow for App {
    fn from_row(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(App {
            id: row.get(0)?,
            kind: row.get(1)?,
            name: row.get(2)?,
            slug: row.get(3)?,
            description: row.get(4)?,
            status: row.get(5)?,
            launcher_url: row.get(6)?,
            inserted_at: row.get(7)?,
            updated_at: row.get(8)?,
            require_two_step: row.get(9)?,
            allow_delegation: row.get(10)?,
        })
    }
}

pub fn find_by_id(db: &Connection, id: i64) -> Result<Option<App>> {
    one(db, &format!("SELECT {COLUMNS} FROM applications WHERE id = ?1"), [id])
}

pub fn find_by_slug(db: &Connection, slug: &str) -> Result<Option<App>> {
    one(
        db,
        &format!("SELECT {COLUMNS} FROM applications WHERE slug = ?1"),
        [slug],
    )
}

/// The application, or `Refusal::NotFound("Unknown application: id=7")`.
pub fn get(db: &Connection, id: i64) -> Result<App> {
    find_by_id(db, id)?.ok_or_else(|| Refusal::NotFound(format!("Unknown application: id={id}")).into())
}

pub fn get_by_slug(db: &Connection, slug: &str) -> Result<App> {
    find_by_slug(db, slug)?.ok_or_else(|| Refusal::NotFound(format!("Unknown application: slug '{slug}'")).into())
}

pub fn find_all(db: &Connection) -> Result<Vec<App>> {
    all(db, &format!("SELECT {COLUMNS} FROM applications ORDER BY name"), [])
}

pub fn count_all(db: &Connection) -> Result<i64> {
    value(db, "SELECT count(*) FROM applications", [])
}

/// What appears on a user's app launcher. An application with a launcher URL gets a tile linking there, and
/// starts the sign-in itself. Without one, only a SAML application allowing IdP-initiated sign-in has a tile;
/// anything else would be a dead tile.
pub fn launchable_for(db: &Connection, user_id: i64) -> Result<Vec<App>> {
    const SQL: &str = "SELECT DISTINCT app.id, app.type, app.name, app.slug, app.description,
               app.status, app.launcher_url, app.inserted_at, app.updated_at, app.require_two_step,
               app.allow_delegation
        FROM applications app
        LEFT JOIN saml_configs c ON c.application_id = app.id
        JOIN application_group_access aga ON aga.application_id = app.id
        JOIN group_memberships m ON m.group_id = aga.group_id
        WHERE app.status = 'ACTIVE'
          AND m.user_id = ?1
          AND ((app.launcher_url IS NOT NULL AND app.launcher_url <> '')
            OR (app.type = 'SAML' AND c.allow_idp_initiated = 1))
        ORDER BY app.name";
    all(db, SQL, [user_id])
}

// ---- group access -----------------------------------------------------------------------------------------------

/// Whether a group the user belongs to may use the application. Says nothing about the application's or the
/// account's status: the protocol gates check those.
pub fn user_has_access(db: &Connection, app_id: i64, user_id: i64) -> Result<bool> {
    const SQL: &str = "SELECT EXISTS(
            SELECT 1 FROM application_group_access a
            JOIN group_memberships m ON m.group_id = a.group_id
            WHERE a.application_id = ?1 AND m.user_id = ?2)";
    value(db, SQL, [app_id, user_id])
}

/// Distinct non-blank role values of every access group the user belongs to for this application, sorted.
pub fn roles_of(db: &Connection, app_id: i64, user_id: i64) -> Result<Vec<String>> {
    const SQL: &str = "SELECT DISTINCT a.role
        FROM application_group_access a
        JOIN group_memberships m ON m.group_id = a.group_id
        WHERE a.application_id = ?1 AND m.user_id = ?2
          AND a.role IS NOT NULL AND a.role <> ''
        ORDER BY a.role";
    Ok(all::<(String,)>(db, SQL, [app_id, user_id])?
        .into_iter()
        .map(|(role,)| role)
        .collect())
}

/// Names of the groups that grant this user access to this application, sorted: the OIDC `groups` claim.
/// Narrowed to the application on purpose: it learns which groups let its own users in, not the
/// organization's whole group structure.
pub fn groups_of_user_for_app(db: &Connection, app_id: i64, user_id: i64) -> Result<Vec<String>> {
    const SQL: &str = "SELECT DISTINCT g.name
        FROM application_group_access a
        JOIN groups g ON g.id = a.group_id
        JOIN group_memberships m ON m.group_id = a.group_id
        WHERE a.application_id = ?1 AND m.user_id = ?2
        ORDER BY g.name";
    Ok(all::<(String,)>(db, SQL, [app_id, user_id])?
        .into_iter()
        .map(|(name,)| name)
        .collect())
}

/// An access grant with its group's name and current member count.
#[derive(Clone, Debug, PartialEq)]
pub struct GroupAccess {
    pub id: i64,
    pub group_id: i64,
    pub group_name: String,
    pub member_count: i64,
    pub role: Option<String>,
}

impl FromRow for GroupAccess {
    fn from_row(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            id: row.get(0)?,
            group_id: row.get(1)?,
            group_name: row.get(2)?,
            member_count: row.get(3)?,
            role: row.get(4)?,
        })
    }
}

pub fn group_access_of(db: &Connection, app_id: i64) -> Result<Vec<GroupAccess>> {
    const SQL: &str = "SELECT a.id, a.group_id, g.name,
               (SELECT count(*) FROM group_memberships m WHERE m.group_id = g.id), a.role
        FROM application_group_access a
        JOIN groups g ON g.id = a.group_id
        WHERE a.application_id = ?1
        ORDER BY g.name";
    all(db, SQL, [app_id])
}

/// The groups "Add group" offers: every group that has no access to the application yet.
pub fn groups_without_access(db: &Connection, app_id: i64) -> Result<Vec<super::groups::Group>> {
    let sql = format!(
        "SELECT {} FROM groups WHERE id NOT IN (SELECT group_id FROM application_group_access WHERE application_id = ?1) ORDER BY id",
        super::groups::COLUMNS
    );
    all(db, &sql, [app_id])
}

fn find_access_id(db: &Connection, app_id: i64, group_id: i64) -> Result<Option<i64>> {
    scalar(
        db,
        "SELECT id FROM application_group_access WHERE application_id = ?1 AND group_id = ?2",
        [app_id, group_id],
    )
}

/// Idempotent: nothing changes when the group already has access. No role is stored as an empty one.
pub fn grant(tx: &Transaction<'_>, app_id: i64, group_id: i64, role: Option<&str>, now: Ts) -> Result<()> {
    if find_access_id(tx, app_id, group_id)?.is_some() {
        return Ok(());
    }
    insert(
        tx,
        "INSERT INTO application_group_access (application_id, group_id, role, inserted_at) VALUES (?1, ?2, ?3, ?4)",
        params![app_id, group_id, role.unwrap_or_default(), now],
    )?;
    Ok(())
}

/// Gives the group access with this role, or changes the role it already has.
pub fn set_group_role(tx: &Transaction<'_>, app_id: i64, group_id: i64, role: Option<&str>, now: Ts) -> Result<()> {
    match find_access_id(tx, app_id, group_id)? {
        Some(access_id) => update_role(tx, access_id, role.unwrap_or_default()),
        None => grant(tx, app_id, group_id, role, now),
    }
}

/// Refused when the group has no access to the application.
pub fn revoke_group(tx: &Transaction<'_>, app_id: i64, group_id: i64) -> Result<()> {
    let Some(access_id) = find_access_id(tx, app_id, group_id)? else {
        return Err(Refusal::Rejected(format!("Group {group_id} has no access to application {app_id}")).into());
    };
    revoke(tx, access_id)
}

pub fn update_role(tx: &Transaction<'_>, access_id: i64, role: &str) -> Result<()> {
    let changed = exec(
        tx,
        "UPDATE application_group_access SET role = ?2 WHERE id = ?1",
        params![access_id, role],
    )?;
    require_grant(changed, access_id)
}

pub fn revoke(tx: &Transaction<'_>, access_id: i64) -> Result<()> {
    let changed = exec(tx, "DELETE FROM application_group_access WHERE id = ?1", [access_id])?;
    require_grant(changed, access_id)
}

fn require_grant(changed: usize, access_id: i64) -> Result<()> {
    if changed == 0 {
        return Err(Refusal::Rejected(format!("Unknown group-access grant: id={access_id}")).into());
    }
    Ok(())
}

// ---- administration ---------------------------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
pub struct NewApp {
    pub kind: AppKind,
    pub name: String,
    pub slug: String,
}

/// Java ApplicationsAdminService.provisionSamlConfig: writes the `saml_configs` row (entity id
/// `urn:idp:app:<slug>`, NameID from the email) and the first active signing key of a new SAML application,
/// in the caller's transaction. saml.rs provides it.
pub type SamlSetup<'a> = &'a dyn Fn(&Transaction<'_>, &App, Ts) -> Result<()>;

rules! {
    /// What a name and slug must satisfy; `slug_owner` is the application that has the slug now, `own_id`
    /// the one being renamed.
    fn identity(name: &str, slug: &str, slug_owner: Option<i64>, own_id: Option<i64>) -> Result<(), Refusal> {
        name_has_text: !name.trim().is_empty() => Refusal::rejected("Application name must not be blank"),
        slug_is_valid: slugs::validation_error(slug).is_none() => Refusal::Rejected(format!(
            "Invalid slug '{slug}': {}", slugs::validation_error(slug).unwrap_or_default())),
        slug_is_free:  slug_owner.is_none() || slug_owner == own_id
            => Refusal::Rejected(format!("Slug already in use: {slug}")),
    }
}

rules! {
    /// SCIM and SAML change into each other; OIDC is fixed at creation: its client, keys and consents have
    /// no SAML or SCIM counterpart.
    fn type_change(id: i64, from: AppKind, to: AppKind) -> Result<(), Refusal> {
        oidc_keeps_its_protocol: from != AppKind::Oidc && to != AppKind::Oidc => Refusal::Rejected(format!(
            "Cannot change application id={id} from {} to {}: an OIDC application keeps its protocol",
            from.name(), to.name())),
    }
}

fn unknown(id: i64) -> anyhow::Error {
    Refusal::Rejected(format!("Unknown application: id={id}")).into()
}

fn require_changed(changed: usize, id: i64) -> Result<()> {
    if changed == 0 {
        return Err(unknown(id));
    }
    Ok(())
}

/// Java String.trim: cuts code points up to U+0020 only.
fn java_trim(text: &str) -> &str {
    text.trim_matches(|c: char| c <= ' ')
}

fn slug_owner(db: &Connection, slug: &str) -> Result<Option<i64>> {
    scalar(db, "SELECT id FROM applications WHERE slug = ?1", [slug])
}

/// Creates an active application; a SAML one gets its config and first signing key from `saml_setup`.
pub fn create(tx: &Transaction<'_>, form: &NewApp, now: Ts, saml_setup: SamlSetup<'_>) -> Result<App> {
    identity(&form.name, &form.slug, slug_owner(tx, &form.slug)?, None)?;
    let id = insert(
        tx,
        "INSERT INTO applications (type, name, slug, description, status, launcher_url, inserted_at, updated_at)
         VALUES (?1, ?2, ?3, NULL, 'ACTIVE', NULL, ?4, ?4)",
        params![form.kind, java_trim(&form.name), form.slug, now],
    )?;
    let app = get(tx, id)?;
    if form.kind == AppKind::Saml {
        saml_setup(tx, &app, now)?;
    }
    Ok(app)
}

fn has_saml_config(db: &Connection, app_id: i64) -> Result<bool> {
    value(
        db,
        "SELECT EXISTS(SELECT 1 FROM saml_configs WHERE application_id = ?1)",
        [app_id],
    )
}

/// SCIM → SAML backfills the SSO config and first signing key. SAML → SCIM permanently drops the SSO config
/// with everything under it (keys, ACS, trust, mappings), and stops requiring two-step sign-in: nobody signs
/// in to a SCIM application.
pub fn change_type(tx: &Transaction<'_>, id: i64, kind: AppKind, now: Ts, saml_setup: SamlSetup<'_>) -> Result<App> {
    let app = find_by_id(tx, id)?.ok_or_else(|| unknown(id))?;
    if app.kind == kind {
        return Ok(app);
    }
    type_change(id, app.kind, kind)?;
    if kind == AppKind::Scim {
        exec(tx, "DELETE FROM saml_configs WHERE application_id = ?1", [id])?;
        exec(
            tx,
            "UPDATE applications SET require_two_step = 0, updated_at = ?2 WHERE id = ?1",
            params![id, now],
        )?;
    }
    if kind == AppKind::Saml && !has_saml_config(tx, id)? {
        saml_setup(tx, &app, now)?;
    }
    exec(
        tx,
        "UPDATE applications SET type = ?2, updated_at = ?3 WHERE id = ?1",
        params![id, kind, now],
    )?;
    get(tx, id)
}

pub struct Identity<'a> {
    pub name: &'a str,
    pub slug: &'a str,
    pub description: Option<&'a str>,
}

pub fn rename(tx: &Transaction<'_>, id: i64, to: &Identity<'_>, now: Ts) -> Result<()> {
    identity(to.name, to.slug, slug_owner(tx, to.slug)?, Some(id))?;
    let changed = exec(
        tx,
        "UPDATE applications SET name = ?2, slug = ?3, description = ?4, updated_at = ?5 WHERE id = ?1",
        params![id, java_trim(to.name), to.slug, to.description, now],
    )?;
    require_changed(changed, id)
}

pub fn update_launcher_url(tx: &Transaction<'_>, id: i64, launcher_url: Option<&str>, now: Ts) -> Result<()> {
    let changed = exec(
        tx,
        "UPDATE applications SET launcher_url = ?2, updated_at = ?3 WHERE id = ?1",
        params![id, launcher_url, now],
    )?;
    require_changed(changed, id)
}

fn set_status(db: &Connection, id: i64, status: AppStatus, now: Ts) -> Result<()> {
    let changed = exec(
        db,
        "UPDATE applications SET status = ?2, updated_at = ?3 WHERE id = ?1",
        params![id, status, now],
    )?;
    require_changed(changed, id)
}

pub fn enable(tx: &Transaction<'_>, id: i64, now: Ts) -> Result<()> {
    set_status(tx, id, AppStatus::Active, now)
}

/// For an application created in the same transaction: nobody is signed in to it yet, so `disable` has nothing
/// to end.
pub fn start_disabled(tx: &Transaction<'_>, id: i64, now: Ts) -> Result<()> {
    set_status(tx, id, AppStatus::Disabled, now)
}

/// Ends nothing that was shared for the application: the sign-in gates refuse a disabled one, and the shares
/// work again once it is enabled. Whoever is signed in to it as someone else is signed out.
pub async fn disable(org: &Arc<Org>, id: i64, now: Ts) -> Result<()> {
    org.write(move |tx| set_status(tx, id, AppStatus::Disabled, now))
        .await?;
    hooks::delegation_sign_out_for_application(org, id).await
}

fn set_allow_delegation(db: &Connection, id: i64, allowed: Switch, now: Ts) -> Result<()> {
    let changed = exec(
        db,
        "UPDATE applications SET allow_delegation = ?2, updated_at = ?3 WHERE id = ?1",
        params![id, allowed.is_on(), now],
    )?;
    require_changed(changed, id)
}

/// Refused for a SCIM-only application: it has no sign-in to share.
pub fn allow_delegation(tx: &Transaction<'_>, id: i64, now: Ts) -> Result<()> {
    if find_by_id(tx, id)?.is_some_and(|app| app.kind == AppKind::Scim) {
        return Err(Refusal::Rejected(format!("Application {id} is SCIM-only and has no sign-in to share")).into());
    }
    set_allow_delegation(tx, id, Switch::On, now)
}

/// Closes the application to delegation and ends nothing: no gate honours a share of it while closed.
/// Whoever is signed in to it as someone else is signed out.
pub async fn disallow_delegation(org: &Arc<Org>, id: i64, now: Ts) -> Result<()> {
    org.write(move |tx| set_allow_delegation(tx, id, Switch::Off, now))
        .await?;
    hooks::delegation_sign_out_for_application(org, id).await
}

/// The application as saved, or `None` when it already was so. Refused for an unknown or SCIM-only
/// application: the latter has no sign-in.
pub fn set_require_two_step(tx: &Transaction<'_>, id: i64, required: Switch, now: Ts) -> Result<Option<App>> {
    let before = find_by_id(tx, id)?.filter(|app| app.kind != AppKind::Scim);
    let Some(before) = before else {
        return Err(Refusal::Rejected(format!(
            "Cannot require two-step sign-in for an unknown or SCIM-only application: id={id}"
        ))
        .into());
    };
    if before.require_two_step == required.is_on() {
        return Ok(None);
    }
    exec(
        tx,
        "UPDATE applications SET require_two_step = ?2, updated_at = ?3 WHERE id = ?1",
        params![id, required.is_on(), now],
    )?;
    find_by_id(tx, id)
}

/// Ends what was shared for the application first: its delegations would otherwise vanish with the row,
/// unannounced.
pub async fn delete(org: &Arc<Org>, id: i64, ended_by: EndedBy) -> Result<()> {
    hooks::delegation_revoke_for_application(org, id, ended_by).await?;
    org.write(move |tx| {
        let deleted = exec(tx, "DELETE FROM applications WHERE id = ?1", [id])?;
        require_changed(deleted, id)
    })
    .await
}

#[derive(Clone, Debug, PartialEq)]
pub struct AppSummary {
    pub app: App,
    /// The SAML entity id; `None` for an application without a SAML config.
    pub entity_id: Option<String>,
    pub group_count: i64,
    pub last_sign_in_at: Option<Ts>,
}

pub fn list(db: &Connection) -> Result<Vec<AppSummary>> {
    find_all(db)?
        .into_iter()
        .map(|app| {
            Ok(AppSummary {
                entity_id: scalar(
                    db,
                    "SELECT entity_id FROM saml_configs WHERE application_id = ?1",
                    [app.id],
                )?,
                group_count: value(
                    db,
                    "SELECT count(*) FROM application_group_access WHERE application_id = ?1",
                    [app.id],
                )?,
                last_sign_in_at: last_sign_in_at(db, app.id)?,
                app,
            })
        })
        .collect()
}

// ---- activity ---------------------------------------------------------------------------------------------------

/// A sign-in or logout to record. With `acting_user_id`, someone else signed in as `user_id` through a
/// delegation: `user_id` and `subject` stay the person the application was told about, and the row is
/// flagged as delegated for good (`acting_user_id` is cleared when that account is deleted).
#[derive(Clone, Debug, PartialEq)]
pub struct AuthEvent<'a> {
    pub application_id: i64,
    /// `None` when the message names no known account.
    pub user_id: Option<i64>,
    pub subject: Option<&'a str>,
    pub kind: AuthEventKind,
    pub result: AuthResult,
    pub source_ip: Option<&'a str>,
    pub detail: Option<&'a str>,
    pub acting_user_id: Option<i64>,
}

/// Writes the event and returns its id.
pub fn record_auth_event(db: &Connection, event: &AuthEvent<'_>, now: Ts) -> Result<i64> {
    const SQL: &str = "INSERT INTO application_auth_events
            (application_id, user_id, subject, event_type, result, source_ip, detail, acting_user_id, delegated,
             occurred_at)
        VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)";
    insert(
        db,
        SQL,
        params![
            event.application_id,
            event.user_id,
            event.subject,
            event.kind,
            event.result,
            event.source_ip,
            event.detail,
            event.acting_user_id,
            event.acting_user_id.is_some(),
            now
        ],
    )
}

/// An incoming protocol message an application's SP or client sent and we refused, worth showing its admin.
/// `acting_user_id` is the delegate when the message was part of a delegated sign-in as `user_id`.
#[derive(Clone, Debug, PartialEq)]
pub struct Rejection<'a> {
    pub application_id: i64,
    pub kind: AuthEventKind,
    pub user_id: Option<i64>,
    /// NULL when the message names nobody (Java stored NULL for a token request or a refused LogoutResponse).
    pub subject: Option<&'a str>,
    pub source_ip: Option<&'a str>,
    pub detail: &'a str,
    pub acting_user_id: Option<i64>,
}

impl<'a> Rejection<'a> {
    /// A refused message that names no known account.
    pub fn anonymous(application_id: i64, kind: AuthEventKind, source_ip: Option<&'a str>, detail: &'a str) -> Self {
        Rejection {
            application_id,
            kind,
            user_id: None,
            subject: Some("anonymous"),
            source_ip,
            detail,
            acting_user_id: None,
        }
    }
}

/// Records the rejection as an `ERROR` event unless an identical one, by the same delegate or by none, was
/// recorded within [`REJECTION_COLLAPSE_WINDOW`]: anyone can send these, and an SP stuck on a bad
/// configuration retries in a loop. A failed write is logged, never returned: the caller is already
/// answering with the rejection.
pub fn record_rejection(db: &Connection, rejection: &Rejection<'_>, now: Ts) {
    if let Err(error) = insert_unless_recent(db, rejection, now) {
        tracing::warn!(
            "Could not record rejection for application id={}: {error:#}",
            rejection.application_id
        );
    }
}

fn insert_unless_recent(db: &Connection, r: &Rejection<'_>, now: Ts) -> Result<()> {
    const RECENT: &str = "SELECT EXISTS (
            SELECT 1 FROM application_auth_events
            WHERE application_id = ?1 AND event_type = ?2 AND result = 'ERROR'
              AND detail = ?3 AND acting_user_id IS ?4 AND occurred_at >= ?5)";
    let detail = bounded(r.detail);
    let acting_user_id = r.acting_user_id.filter(|_| r.user_id.is_some());
    let since = now.minus(REJECTION_COLLAPSE_WINDOW);
    let recent: bool = value(
        db,
        RECENT,
        params![r.application_id, r.kind, detail, acting_user_id, since],
    )?;
    if recent {
        return Ok(());
    }
    let event = AuthEvent {
        application_id: r.application_id,
        user_id: r.user_id,
        subject: r.subject,
        kind: r.kind,
        result: AuthResult::Error,
        source_ip: r.source_ip,
        detail: Some(&detail),
        acting_user_id,
    };
    record_auth_event(db, &event, now).map(|_| ())
}

/// At most [`MAX_DETAIL_LENGTH`] UTF-16 units (Java's String.length), the last one an ellipsis when cut.
fn bounded(detail: &str) -> String {
    if detail.encode_utf16().count() <= MAX_DETAIL_LENGTH {
        return detail.to_string();
    }
    let mut kept = String::new();
    let mut units = 0;
    for c in detail.chars() {
        units += c.len_utf16();
        if units > MAX_DETAIL_LENGTH - 1 {
            break;
        }
        kept.push(c);
    }
    kept + "…"
}

/// A row of an application's activity feed. The two names are for saying who in words, and are `None` when
/// the person is gone; `delegated` outlives the delegate's account.
#[derive(Clone, Debug, PartialEq)]
pub struct RecordedAuthEvent {
    pub id: i64,
    pub application_id: i64,
    pub user_id: Option<i64>,
    pub subject: Option<String>,
    pub kind: AuthEventKind,
    pub result: AuthResult,
    pub source_ip: Option<String>,
    pub detail: Option<String>,
    pub occurred_at: Ts,
    pub acting_user_id: Option<i64>,
    pub delegated: bool,
    pub user_name: Option<String>,
    pub acting_name: Option<String>,
}

impl RecordedAuthEvent {
    /// The detail up to its suggested fix, e.g. "Unregistered ACS URL: https://sp.example/acs."
    pub fn problem(&self) -> &str {
        let detail = self.detail.as_deref().unwrap_or_default();
        detail.split_once(FIX_MARKER).map_or(detail, |(problem, _)| problem)
    }

    pub fn has_fix(&self) -> bool {
        self.detail.as_deref().is_some_and(|detail| detail.contains(FIX_MARKER))
    }

    /// The suggested fix, or empty when the detail carries none.
    pub fn fix(&self) -> &str {
        let detail = self.detail.as_deref().unwrap_or_default();
        detail.split_once(FIX_MARKER).map_or("", |(_, fix)| fix)
    }
}

impl FromRow for RecordedAuthEvent {
    fn from_row(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(RecordedAuthEvent {
            id: row.get(0)?,
            application_id: row.get(1)?,
            user_id: row.get(2)?,
            subject: row.get(3)?,
            kind: row.get(4)?,
            result: row.get(5)?,
            source_ip: row.get(6)?,
            detail: row.get(7)?,
            occurred_at: row.get(8)?,
            acting_user_id: row.get(9)?,
            delegated: row.get(10)?,
            user_name: row.get(11)?,
            acting_name: row.get(12)?,
        })
    }
}

/// The newest `limit` events of the application.
pub fn recent_events(db: &Connection, app_id: i64, limit: i64) -> Result<Vec<RecordedAuthEvent>> {
    const SQL: &str = "SELECT e.id, e.application_id, e.user_id, e.subject, e.event_type, e.result, e.source_ip,
               e.detail, e.occurred_at, e.acting_user_id, e.delegated,
               COALESCE(po.full_name, uo.login) AS user_name,
               COALESCE(pa.full_name, ua.login) AS acting_name
        FROM application_auth_events e
        LEFT JOIN users uo ON uo.id = e.user_id
        LEFT JOIN user_profiles po ON po.user_id = uo.id
        LEFT JOIN users ua ON ua.id = e.acting_user_id
        LEFT JOIN user_profiles pa ON pa.user_id = ua.id
        WHERE e.application_id = ?1
        ORDER BY e.occurred_at DESC
        LIMIT ?2";
    all(db, SQL, [app_id, limit])
}

pub fn last_sign_in_at(db: &Connection, app_id: i64) -> Result<Option<Ts>> {
    const SQL: &str = "SELECT max(occurred_at) FROM application_auth_events
        WHERE application_id = ?1 AND event_type = 'SIGN_IN' AND result = 'OK'";
    Ok(scalar::<Option<Ts>>(db, SQL, [app_id])?.flatten())
}

/// (application id, when the user last opened it). Test-button runs are `TEST`, not `OK`, so they never
/// count; a sign-in someone else made as this user is not the user's own open.
pub fn last_opened_by_user(db: &Connection, user_id: i64) -> Result<Vec<(i64, Ts)>> {
    const SQL: &str = "SELECT application_id, max(occurred_at) FROM application_auth_events
        WHERE user_id = ?1 AND delegated = 0 AND event_type = 'SIGN_IN' AND result = 'OK'
        GROUP BY application_id";
    all(db, SQL, [user_id])
}

/// The retention sweep of one organization (Java AuthEventRetentionJob.sweepOrg): delegation events that
/// old lose their source address and ray id but stay as an audit trail; application events that old go.
/// Returns how many events were deleted.
pub fn sweep_events(tx: &Transaction<'_>, cutoff: Ts) -> Result<usize> {
    exec(
        tx,
        "UPDATE delegation_events SET source_ip = NULL, ray_id = NULL
         WHERE occurred_at < ?1 AND (source_ip IS NOT NULL OR ray_id IS NOT NULL)",
        [cutoff],
    )?;
    exec(
        tx,
        "DELETE FROM application_auth_events WHERE occurred_at < ?1",
        [cutoff],
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::refusal_of;
    use crate::domain::testing::{self, TestOrg, now};

    fn no_saml(_: &Transaction<'_>, _: &App, _: Ts) -> Result<()> {
        Ok(())
    }

    fn new_app(kind: AppKind, slug: &str) -> NewApp {
        NewApp {
            kind,
            name: format!(" {slug} app "),
            slug: slug.to_string(),
        }
    }

    fn event(app_id: i64, user_id: i64) -> AuthEvent<'static> {
        AuthEvent {
            application_id: app_id,
            user_id: Some(user_id),
            subject: Some("ada"),
            kind: AuthEventKind::SignIn,
            result: AuthResult::Ok,
            source_ip: Some("10.0.0.1"),
            detail: None,
            acting_user_id: None,
        }
    }

    fn message(result: Result<impl std::fmt::Debug>) -> String {
        let error = result.unwrap_err();
        refusal_of(&error).expect("a refusal").message().to_string()
    }

    /// Two users, a group holding the first, and an OIDC application the group may use as `editor`.
    async fn fixture() -> (TestOrg, i64, i64, i64, i64) {
        let t = testing::org().await;
        let ids = t
            .org
            .write(|tx| {
                let (ada, bob) = (testing::user(tx, "ada"), testing::user(tx, "bob"));
                let group = testing::group(tx, "Engineering");
                testing::join(tx, group, ada);
                let app = create(tx, &new_app(AppKind::Oidc, "notes"), now(), &no_saml)?;
                grant(tx, app.id, group, Some("editor"), now())?;
                Ok((app.id, group, ada, bob))
            })
            .await
            .unwrap();
        (t, ids.0, ids.1, ids.2, ids.3)
    }

    #[tokio::test]
    async fn should_create_an_active_application_and_run_the_saml_setup_for_saml_only() {
        // given
        let t = testing::org().await;
        // when
        let (saml, oidc, configured) = t
            .org
            .write(|tx| {
                let calls = std::cell::Cell::new(0);
                let setup = |_: &Transaction<'_>, _: &App, _: Ts| {
                    calls.set(calls.get() + 1);
                    Ok(())
                };
                let saml = create(tx, &new_app(AppKind::Saml, "crm"), now(), &setup)?;
                let oidc = create(tx, &new_app(AppKind::Oidc, "notes"), now(), &setup)?;
                Ok((saml, oidc, calls.get()))
            })
            .await
            .unwrap();
        // then
        assert_eq!((saml.name.as_str(), saml.status), ("crm app", AppStatus::Active));
        assert_eq!(
            (oidc.kind, oidc.require_two_step, oidc.allow_delegation),
            (AppKind::Oidc, false, false)
        );
        assert_eq!(configured, 1);
    }

    #[tokio::test]
    async fn should_reject_a_blank_name_an_invalid_slug_and_a_duplicate_slug_in_that_order() {
        // given
        let (t, ..) = fixture().await;
        // when
        let refusals = t
            .org
            .write(|tx| {
                let try_create = |name: &str, slug: &str| {
                    let form = NewApp {
                        kind: AppKind::Oidc,
                        name: name.into(),
                        slug: slug.into(),
                    };
                    message(create(tx, &form, now(), &no_saml))
                };
                Ok([
                    try_create(" ", "Bad Slug"),
                    try_create("X", "notes"),
                    try_create("X", "Bad Slug"),
                ])
            })
            .await
            .unwrap();
        // then
        assert_eq!(refusals[0], "Application name must not be blank");
        assert_eq!(refusals[1], "Slug already in use: notes");
        assert!(refusals[2].starts_with("Invalid slug 'Bad Slug': "), "{}", refusals[2]);
        assert_eq!(identity::RULES, ["name_has_text", "slug_is_valid", "slug_is_free"]);
    }

    #[tokio::test]
    async fn should_reject_rename_to_a_duplicate_slug_and_allow_keeping_the_own_slug() {
        // given
        let (t, app, ..) = fixture().await;
        // when
        let (taken, kept) = t
            .org
            .write(move |tx| {
                let other = create(tx, &new_app(AppKind::Oidc, "crm"), now(), &no_saml)?;
                let to = |slug| Identity {
                    name: "Renamed",
                    slug,
                    description: Some("d"),
                };
                let taken = message(rename(tx, other.id, &to("notes"), now()));
                rename(tx, app, &to("notes"), now())?;
                Ok((taken, get(tx, app)?))
            })
            .await
            .unwrap();
        // then
        assert_eq!(taken, "Slug already in use: notes");
        assert_eq!(
            (kept.name.as_str(), kept.description.as_deref()),
            ("Renamed", Some("d"))
        );
    }

    #[tokio::test]
    async fn should_disable_and_enable() {
        // given
        let (t, app, ..) = fixture().await;
        // when
        disable(&t.org, app, now()).await.unwrap();
        let disabled = t.org.read(move |db| get(db, app)).await.unwrap();
        t.org.write(move |tx| enable(tx, app, now())).await.unwrap();
        let enabled = t.org.read(move |db| get(db, app)).await.unwrap();
        // then
        assert_eq!(
            (disabled.status, enabled.status),
            (AppStatus::Disabled, AppStatus::Active)
        );
        assert_eq!(
            message(disable(&t.org, 999, now()).await),
            "Unknown application: id=999"
        );
    }

    #[tokio::test]
    async fn should_stop_requiring_two_step_when_an_application_becomes_scim_only() {
        // given
        let t = testing::org().await;
        // when
        let (required, unchanged, scim, refused, oidc) = t
            .org
            .write(|tx| {
                let app = create(tx, &new_app(AppKind::Saml, "crm"), now(), &no_saml)?;
                let required = set_require_two_step(tx, app.id, Switch::On, now())?;
                let unchanged = set_require_two_step(tx, app.id, Switch::On, now())?;
                let scim = change_type(tx, app.id, AppKind::Scim, now(), &no_saml)?;
                let refused = message(set_require_two_step(tx, app.id, Switch::On, now()));
                let oidc = message(change_type(tx, app.id, AppKind::Oidc, now(), &no_saml));
                Ok((required, unchanged, scim, refused, oidc))
            })
            .await
            .unwrap();
        // then
        assert!(required.is_some_and(|app| app.require_two_step) && unchanged.is_none());
        assert_eq!((scim.kind, scim.require_two_step), (AppKind::Scim, false));
        assert_eq!(
            refused,
            format!(
                "Cannot require two-step sign-in for an unknown or SCIM-only application: id={}",
                scim.id
            )
        );
        assert_eq!(
            oidc,
            format!(
                "Cannot change application id={} from SCIM to OIDC: an OIDC application keeps its protocol",
                scim.id
            )
        );
    }

    #[tokio::test]
    async fn should_refuse_to_allow_delegation_for_a_scim_only_app() {
        // given
        let (t, wiki, ..) = fixture().await;
        // when
        let (refused, allowed) = t
            .org
            .write(move |tx| {
                let scim = create(tx, &new_app(AppKind::Scim, "hr"), now(), &no_saml)?;
                let refused = message(allow_delegation(tx, scim.id, now()));
                allow_delegation(tx, wiki, now())?;
                Ok((refused, get(tx, wiki)?.allow_delegation))
            })
            .await
            .unwrap();
        disallow_delegation(&t.org, wiki, now()).await.unwrap();
        let closed = t.org.read(move |db| get(db, wiki)).await.unwrap();
        // then
        assert!(refused.ends_with("is SCIM-only and has no sign-in to share"));
        assert!(allowed && !closed.allow_delegation);
    }

    #[tokio::test]
    async fn should_delete_an_application_and_say_an_unknown_one_is_unknown() {
        // given
        let (t, app, ..) = fixture().await;
        // when
        delete(&t.org, app, EndedBy::System).await.unwrap();
        let again = delete(&t.org, app, EndedBy::System).await;
        let (found, by_slug) = t
            .org
            .read(move |db| Ok((find_by_id(db, app)?, get_by_slug(db, "notes"))))
            .await
            .unwrap();
        // then
        assert_eq!(found, None);
        assert_eq!(message(again), format!("Unknown application: id={app}"));
        assert_eq!(
            refusal_of(&by_slug.unwrap_err()),
            Some(&Refusal::NotFound("Unknown application: slug 'notes'".into()))
        );
    }

    #[tokio::test]
    async fn should_list_with_zero_derived_counts_before_access_or_events() {
        // given
        let t = testing::org().await;
        // when
        let summaries = t
            .org
            .write(|tx| {
                create(tx, &new_app(AppKind::Oidc, "notes"), now(), &no_saml)?;
                list(tx)
            })
            .await
            .unwrap();
        // then
        assert_eq!(summaries.len(), 1);
        assert_eq!(
            (
                summaries[0].entity_id.clone(),
                summaries[0].group_count,
                summaries[0].last_sign_in_at
            ),
            (None, 0, None)
        );
    }

    #[tokio::test]
    async fn should_find_user_access_roles_and_group_names_through_group_membership() {
        // given
        let (t, app, group, ada, bob) = fixture().await;
        // when
        let facts = t
            .org
            .write(move |tx| {
                let (viewers, blank) = (testing::group(tx, "Analysts"), testing::group(tx, "Zeta"));
                testing::join(tx, viewers, ada);
                testing::join(tx, blank, ada);
                grant(tx, app, viewers, Some("admin"), now())?;
                grant(tx, app, blank, None, now())?;
                grant(tx, app, group, Some("ignored: already granted"), now())?;
                Ok((
                    user_has_access(tx, app, ada)?,
                    user_has_access(tx, app, bob)?,
                    roles_of(tx, app, ada)?,
                    roles_of(tx, app, bob)?,
                    groups_of_user_for_app(tx, app, ada)?,
                    group_access_of(tx, app)?,
                ))
            })
            .await
            .unwrap();
        // then
        assert_eq!((facts.0, facts.1), (true, false));
        assert_eq!(facts.2, ["admin", "editor"]);
        assert!(facts.3.is_empty());
        assert_eq!(facts.4, ["Analysts", "Engineering", "Zeta"]);
        let rows: Vec<_> = facts
            .5
            .iter()
            .map(|r| (r.group_name.as_str(), r.member_count, r.role.as_deref()))
            .collect();
        assert_eq!(
            rows,
            [
                ("Analysts", 1, Some("admin")),
                ("Engineering", 1, Some("editor")),
                ("Zeta", 1, Some(""))
            ]
        );
    }

    #[tokio::test]
    async fn should_offer_only_groups_without_access_to_the_application() {
        // given Engineering has access to the application
        let (t, app, group, _, _) = fixture().await;
        // when
        let offered = t.org.read(move |db| groups_without_access(db, app)).await.unwrap();
        // then
        let ids: Vec<i64> = offered.iter().map(|g| g.id).collect();
        assert!(!ids.contains(&group), "{ids:?}");
        assert!(offered.iter().any(|g| g.name == "All"), "{ids:?}");
    }

    #[tokio::test]
    async fn should_grant_or_update_a_role_by_group_and_revoke_by_group() {
        // given
        let (t, app, group, ada, _) = fixture().await;
        // when
        let (updated, after_revoke, again, unknown_role, unknown_revoke) = t
            .org
            .write(move |tx| {
                set_group_role(tx, app, group, Some("owner"), now())?;
                let updated = roles_of(tx, app, ada)?;
                revoke_group(tx, app, group)?;
                Ok((
                    updated,
                    user_has_access(tx, app, ada)?,
                    message(revoke_group(tx, app, group)),
                    message(update_role(tx, 999, "x")),
                    message(revoke(tx, 999)),
                ))
            })
            .await
            .unwrap();
        // then
        assert_eq!(updated, ["owner"]);
        assert!(!after_revoke);
        assert_eq!(again, format!("Group {group} has no access to application {app}"));
        assert_eq!(unknown_role, "Unknown group-access grant: id=999");
        assert_eq!(unknown_revoke, "Unknown group-access grant: id=999");
    }

    #[tokio::test]
    async fn should_launch_apps_with_a_launcher_url_or_idp_initiated_sign_in() {
        // given
        let (t, wiki, group, ada, bob) = fixture().await;
        // when
        let (before, after, for_bob, when_disabled) = t
            .org
            .write(move |tx| {
                let before = launchable_for(tx, ada)?;
                update_launcher_url(tx, wiki, Some("https://wiki.example"), now())?;
                let saml = create(tx, &new_app(AppKind::Saml, "crm"), now(), &no_saml)?;
                grant(tx, saml.id, group, None, now())?;
                exec(
                    tx,
                    "INSERT INTO saml_configs (application_id, entity_id, allow_idp_initiated, nameid_source,
                     nameid_format, inserted_at, updated_at) VALUES (?1, 'urn:x', 1, 'email', 'f', ?2, ?2)",
                    params![saml.id, now()],
                )?;
                let after = launchable_for(tx, ada)?;
                let for_bob = launchable_for(tx, bob)?;
                set_status(tx, wiki, AppStatus::Disabled, now())?;
                Ok((before, after, for_bob, launchable_for(tx, ada)?))
            })
            .await
            .unwrap();
        // then
        let slugs = |apps: &[App]| apps.iter().map(|app| app.slug.clone()).collect::<Vec<_>>();
        assert!(before.is_empty() && for_bob.is_empty());
        assert_eq!(slugs(&after), ["crm", "notes"]);
        assert_eq!(slugs(&when_disabled), ["crm"]);
    }

    #[tokio::test]
    async fn should_record_and_surface_sign_in_events_and_name_both_people_of_a_delegated_one() {
        // given
        let (t, app, _, ada, bob) = fixture().await;
        // when
        let (events, last, opened_ada, after_delete) = t
            .org
            .write(move |tx| {
                record_auth_event(tx, &event(app, ada), now())?;
                let acting = AuthEvent {
                    acting_user_id: Some(bob),
                    ..event(app, ada)
                };
                record_auth_event(tx, &acting, now().plus(Duration::from_secs(60)))?;
                let test = AuthEvent {
                    result: AuthResult::Test,
                    ..event(app, ada)
                };
                record_auth_event(tx, &test, now().plus(Duration::from_secs(120)))?;
                let events = recent_events(tx, app, 10)?;
                let (last, opened) = (last_sign_in_at(tx, app)?, last_opened_by_user(tx, ada)?);
                exec(tx, "DELETE FROM users WHERE id = ?1", [bob])?;
                Ok((events, last, opened, recent_events(tx, app, 10)?))
            })
            .await
            .unwrap();
        // then
        let delegated = &events[1];
        assert_eq!(
            events.iter().map(|e| e.result).collect::<Vec<_>>(),
            [AuthResult::Test, AuthResult::Ok, AuthResult::Ok]
        );
        assert_eq!(
            (
                delegated.delegated,
                delegated.user_name.as_deref(),
                delegated.acting_name.as_deref()
            ),
            (true, Some("ada"), Some("bob"))
        );
        assert_eq!(last, Some(now().plus(Duration::from_secs(60))));
        assert_eq!(opened_ada, [(app, now())]);
        assert_eq!(
            (
                after_delete[1].delegated,
                after_delete[1].acting_user_id,
                after_delete[1].acting_name.clone()
            ),
            (true, None, None)
        );
    }

    #[tokio::test]
    async fn should_collapse_the_same_rejection_within_the_window_and_keep_different_ones_apart() {
        // given
        let (t, app, _, ada, bob) = fixture().await;
        let long = "x".repeat(MAX_DETAIL_LENGTH + 50);
        // when
        let events = t
            .org
            .write(move |tx| {
                let unknown_acs = Rejection::anonymous(
                    app,
                    AuthEventKind::SignIn,
                    Some("10.0.0.9"),
                    "Unregistered ACS URL: https://sp/acs. Fix: register it.",
                );
                record_rejection(tx, &unknown_acs, now());
                record_rejection(tx, &unknown_acs, now().plus(Duration::from_secs(599)));
                record_rejection(tx, &unknown_acs, now().plus(Duration::from_secs(601)));
                let delegated = Rejection {
                    user_id: Some(ada),
                    acting_user_id: Some(bob),
                    subject: Some("ada"),
                    ..unknown_acs.clone()
                };
                record_rejection(tx, &delegated, now().plus(Duration::from_secs(602)));
                let other = Rejection::anonymous(app, AuthEventKind::Logout, None, &long);
                record_rejection(tx, &other, now().plus(Duration::from_secs(603)));
                recent_events(tx, app, 10)
            })
            .await
            .unwrap();
        // then
        assert_eq!(events.len(), 4);
        assert!(events.iter().all(|e| e.result == AuthResult::Error));
        let capped = events[0].detail.as_deref().unwrap();
        assert_eq!(
            (capped.chars().count(), capped.ends_with('…')),
            (MAX_DETAIL_LENGTH, true)
        );
        assert_eq!((events[1].delegated, events[1].acting_user_id), (true, Some(bob)));
        let first = &events[3];
        assert_eq!(
            (first.subject.as_deref(), first.problem(), first.has_fix(), first.fix()),
            (
                Some("anonymous"),
                "Unregistered ACS URL: https://sp/acs.",
                true,
                "register it."
            )
        );
    }

    #[tokio::test]
    async fn should_delete_only_events_older_than_the_cutoff_and_clear_old_delegation_addresses() {
        // given
        let (t, app, _, ada, _) = fixture().await;
        let cutoff = now().plus(Duration::from_secs(100));
        // when
        let (deleted, left, addresses) = t
            .org
            .write(move |tx| {
                record_auth_event(tx, &event(app, ada), now())?;
                record_auth_event(tx, &event(app, ada), cutoff)?;
                for at in [now(), cutoff] {
                    exec(
                        tx,
                        "INSERT INTO delegation_events (event_type, source_ip, ray_id, occurred_at) VALUES ('CREATED', '10.0.0.1', 'ray', ?1)",
                        [at],
                    )?;
                }
                let deleted = sweep_events(tx, cutoff)?;
                let addresses = all::<(Option<String>, Option<String>)>(tx, "SELECT source_ip, ray_id FROM delegation_events ORDER BY id", [])?;
                Ok((deleted, recent_events(tx, app, 10)?.len(), addresses))
            })
            .await
            .unwrap();
        // then
        assert_eq!((deleted, left), (1, 1));
        assert_eq!(addresses, [(None, None), (Some("10.0.0.1".into()), Some("ray".into()))]);
    }
}

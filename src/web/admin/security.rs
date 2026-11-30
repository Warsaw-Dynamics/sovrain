//! Admin › Security › Two-step sign-in (`/admin/security`) and the administrator's two-step card on the user
//! page. Java: web/admin/{SecurityAdminController, TwoStepPolicyView, TwoStepNotice, UserTwoStepCard}.

use askama::Template;
use axum::Router;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde::Deserialize;

use crate::domain::accounts::{NewSecurityEvent, RequestMeta, SecurityEventType, record_security_event};
use crate::domain::groups::{self, Group};
use crate::domain::{Refusal, Switch, events, users};
use crate::mfa::{self, Requirement, TwoStepPolicy};
use crate::recovery::{self, AdminActor, AdminFactor};
use crate::web::page::{CurrentUser, Page, filters};
use crate::web::second_factor::{date_time_of, day_of, mfa_ctx};
use crate::web::{Admin, AppState, Error, Form, Htmx, OrgCtx, redirect, render, toast};

use super::{refused, with_admin_nav};

const PATH: &str = "/admin/security";
/// Refusal of a change that would newly require a second factor of the administrator making it, who has none.
pub const SET_UP_YOURS_FIRST: &str = "Set up two-step sign-in for your own account first, under Profile › Security.";

pub fn routes() -> Router<AppState> {
    Router::new()
        .route(PATH, get(show).post(save))
        .route(
            "/admin/users/{id}/two-step/authenticators/{deviceId}/remove",
            post(remove_authenticator),
        )
        .route(
            "/admin/users/{id}/two-step/security-keys/{keyId}/remove",
            post(remove_key),
        )
        .route("/admin/users/{id}/two-step/reset", post(reset))
}

/// A value the policy constructors refuse: 422 with their message.
pub fn unprocessable(error: anyhow::Error) -> Error {
    Error::Rejected(StatusCode::UNPROCESSABLE_ENTITY, error.to_string())
}

// ---- the policy page ----------------------------------------------------------------------------------------------

pub struct TwoStepPolicyView {
    policy: TwoStepPolicy,
    pub groups: Vec<Group>,
}

impl TwoStepPolicyView {
    pub fn groups_apply(&self) -> bool {
        self.policy.requirement.uses_groups()
    }

    pub fn requirement_is(&self, requirement: &Requirement) -> bool {
        self.policy.requirement == *requirement
    }

    pub fn grace_is(&self, days: &u32) -> bool {
        self.policy.grace_days() == *days
    }

    pub fn label(&self, requirement: &Requirement) -> &'static str {
        match requirement {
            Requirement::Off => "Nobody",
            Requirement::Optional => "Groups only",
            Requirement::Admins => "Admins + groups",
            Requirement::Everyone => "Everyone",
        }
    }

    /// What the chosen requirement means.
    pub fn description(&self) -> &'static str {
        match self.policy.requirement {
            Requirement::Off => "Nobody must add it unless an application requires it; anyone may.",
            Requirement::Optional => {
                "Groups only: members of the groups below must add it; everyone else may, unless an application requires it."
            }
            Requirement::Admins => {
                "Admins + groups: owners, administrators and members of the groups below must add it; everyone else may, unless an application requires it."
            }
            Requirement::Everyone => "Everyone must add it.",
        }
    }

    pub fn grace_label(&self, days: &u32) -> String {
        match days {
            0 => "None".to_string(),
            days => format!("{days} days"),
        }
    }
}

#[derive(Template)]
#[template(path = "admin/two-step.html")]
struct TwoStepPage {
    page: Page,
    view: TwoStepPolicyView,
    unsaved: bool,
}

#[derive(Template)]
#[template(path = "admin/two-step-region.html")]
struct TwoStepRegion {
    view: TwoStepPolicyView,
    csrf_token: String,
    oob: bool,
    unsaved: bool,
}

async fn view_of(org: &OrgCtx, policy: Option<TwoStepPolicy>) -> Result<TwoStepPolicyView, Error> {
    let (stored, groups) = org
        .read(|db| Ok((mfa::load_policy(db)?, groups::find_requiring_two_step(db)?)))
        .await?;
    Ok(TwoStepPolicyView {
        policy: policy.unwrap_or(stored),
        groups,
    })
}

#[derive(Deserialize)]
struct Shown {
    unsaved: Option<String>,
    requirement: Option<String>,
    grace_days: Option<i64>,
}

fn requirement_of(name: &str) -> Result<Requirement, Error> {
    Requirement::from_name(name).ok_or_else(|| Error::status(StatusCode::BAD_REQUEST))
}

/// With `unsaved`, shows what a stale autosave sent rather than the stored policy, to save after sign-in.
async fn show(
    State(app): State<AppState>,
    _admin: Admin,
    org: OrgCtx,
    page: Page,
    Query(shown): Query<Shown>,
) -> Result<Response, Error> {
    let sent = match (&shown.unsaved, &shown.requirement, shown.grace_days) {
        (Some(_), Some(requirement), Some(days)) => {
            Some(TwoStepPolicy::new(requirement_of(requirement)?, days).map_err(unprocessable)?)
        }
        _ => None,
    };
    let page = with_admin_nav(page, &org, app.now()).await?;
    let view = view_of(&org, sent).await?;
    render(&TwoStepPage {
        page,
        view,
        unsaved: sent.is_some(),
    })
}

#[derive(Deserialize)]
struct Saved {
    requirement: String,
    grace_days: i64,
}

/// Autosave: the whole form arrives on every change. Days other than 0, 3, 7, 14 or 30 are refused with 422, as
/// is the lockout guard.
async fn save(
    State(app): State<AppState>,
    Admin(session): Admin,
    org: OrgCtx,
    Htmx(htmx): Htmx,
    page: Page,
    meta: RequestMeta,
    Form(form): Form<Saved>,
) -> Result<Response, Error> {
    let policy = TwoStepPolicy::new(requirement_of(&form.requirement)?, form.grace_days).map_err(unprocessable)?;
    let (admin_id, now) = (session.user.id, app.now());
    let before = org.read(move |db| {
        if mfa::would_newly_bind(db, admin_id, &policy)? {
            return Err(Refusal::rejected(SET_UP_YOURS_FIRST).into());
        }
        mfa::load_policy(db)
    });
    // Before the sign-in check: the refusal does not depend on how recent the sign-in is.
    let before = before.await.map_err(refused)?;
    // It decides who may sign in on a password alone, so every change needs a recent sign-in.
    app.require_fresh(&session, &unsaved_page(&policy))?;
    let login = session.user.login.clone();
    org.write(move |tx| {
        mfa::save_policy(tx, &policy, now)?;
        if before == policy {
            return Ok(());
        }
        let detail = policy.describe();
        let event = NewSecurityEvent {
            user_id: admin_id,
            subject: &login,
            event_type: SecurityEventType::TwoStepPolicyChanged,
            detail: Some(&detail),
            meta: &meta,
        };
        record_security_event(tx, &event, now)
    })
    .await?;
    if htmx {
        let view = view_of(&org, Some(policy)).await?;
        return render(&TwoStepRegion {
            view,
            csrf_token: page.csrf_token,
            oob: true,
            unsaved: false,
        });
    }
    Ok(redirect(PATH))
}

fn unsaved_page(policy: &TwoStepPolicy) -> String {
    format!(
        "{PATH}?unsaved=1&requirement={}&grace_days={}",
        policy.requirement.name(),
        policy.grace_days()
    )
}

// ---- the administrator's card on the user page ------------------------------------------------------------------

pub struct CardFactor {
    pub kind: &'static str,
    pub name: String,
    pub added_on: String,
    pub last_used_on: String,
    pub elsewhere: String,
    pub remove_path: String,
}

pub struct CardEvent {
    pub occurred_on: String,
    pub what: String,
    pub detail: String,
    pub source_ip: String,
}

/// The "Two-step sign-in" card of an active user. `unavailable` is why this viewer may not remove anything.
#[derive(Template)]
#[template(path = "admin/user-two-step.html")]
pub struct UserTwoStepCard {
    pub user_id: i64,
    pub unavailable: Option<String>,
    pub factors: Vec<CardFactor>,
    pub backup_codes: Option<String>,
    pub events: Vec<CardEvent>,
}

impl UserTwoStepCard {
    pub fn has_factors(&self) -> bool {
        !self.factors.is_empty()
    }
}

fn backup_codes_text(codes: mfa::BackupCodesSummary) -> String {
    let left = format!("{} of {} left", codes.remaining, mfa::BACKUP_CODE_COUNT);
    if codes.confirmed {
        return left;
    }
    format!("{left}, not confirmed by the user yet")
}

/// The card for an active user, `None` for any other status (an invited user has nothing to remove yet).
pub async fn user_two_step_card(
    app: &AppState,
    org: &OrgCtx,
    viewer: &CurrentUser,
    user_id: i64,
) -> Result<Option<UserTwoStepCard>, Error> {
    let rp_id = mfa_ctx(app, org).await?.rp_id().to_string();
    let viewer_id = viewer.id;
    let (user, factors, refusal, trail) = org
        .read(move |db| {
            let user = crate::domain::accounts::find_user(db, user_id)?;
            Ok((
                user,
                mfa::factors_of(db, user_id)?,
                users::two_step_refusal(db, viewer_id, user_id)?,
                events::recent(db, user_id, 20)?,
            ))
        })
        .await?;
    if user
        .as_ref()
        .is_none_or(|user| !crate::domain::accounts::is_active(user))
    {
        return Ok(None);
    }
    let zone = viewer.timezone.as_str();
    let base = format!("/admin/users/{user_id}/two-step/");
    let authenticators = factors.authenticators.iter().map(|device| CardFactor {
        kind: "Authenticator app",
        name: device.name.clone(),
        added_on: day_of(Some(device.created_at), zone),
        last_used_on: day_of(device.last_used_at, zone),
        elsewhere: String::new(),
        remove_path: format!("{base}authenticators/{}/remove", device.id),
    });
    let keys = factors.keys.iter().map(|key| CardFactor {
        kind: if key.kind == mfa::KeyKind::Passkey {
            "Passkey"
        } else {
            "Security key"
        },
        name: key.name.clone(),
        added_on: day_of(Some(key.created_at), zone),
        last_used_on: day_of(key.last_used_at, zone),
        elsewhere: if key.rp_id == rp_id {
            String::new()
        } else {
            key.rp_id.clone()
        },
        remove_path: format!("{base}security-keys/{}/remove", key.id),
    });
    Ok(Some(UserTwoStepCard {
        user_id,
        unavailable: refusal.map(String::from),
        factors: authenticators.chain(keys).collect(),
        backup_codes: factors.backup_codes.map(backup_codes_text),
        events: trail
            .iter()
            .map(|event| CardEvent {
                occurred_on: date_time_of(event.occurred_at, zone),
                what: event
                    .kind()
                    .map_or(event.event_type.as_str(), |kind| kind.label())
                    .to_string(),
                detail: event.detail.clone().unwrap_or_default(),
                source_ip: event.source_ip.clone().unwrap_or_else(|| "—".to_string()),
            })
            .collect(),
    }))
}

/// Hook for the user page: the card as HTML, `None` for a user who is not active.
pub async fn two_step_card(
    app: &AppState,
    org: &OrgCtx,
    viewer: &CurrentUser,
    user_id: i64,
) -> Result<Option<String>, Error> {
    let card = user_two_step_card(app, org, viewer, user_id).await?;
    Ok(card
        .map(|card| card.render())
        .transpose()
        .map_err(anyhow::Error::from)?)
}

const REMOVED: &str = "Removed. The user was signed out here and earlier reset links no longer work.";
const GONE: &str = "That second factor was already gone.";
const RESET: &str = "Two-step sign-in reset. The user was signed out here and earlier reset links no longer work.";

/// The card again, with the toast the action earned.
async fn card_answer(
    app: &AppState,
    org: &OrgCtx,
    admin: &CurrentUser,
    user_id: i64,
    notice: &str,
) -> Result<Response, Error> {
    let card = user_two_step_card(app, org, admin, user_id)
        .await?
        .ok_or_else(Error::not_found)?;
    let trigger = HeaderValue::from_str(&toast::info("Two-step sign-in", notice)).map_err(anyhow::Error::from)?;
    let mut response = render(&card)?;
    response.headers_mut().insert("hx-trigger", trigger);
    Ok(response)
}

async fn act_on_factor(
    app: AppState,
    org: OrgCtx,
    session: std::sync::Arc<crate::domain::accounts::Session>,
    meta: RequestMeta,
    user_id: i64,
    factor: AdminFactor,
) -> Result<Response, Error> {
    // Sudo mode, as for a reset link: this takes away what proves the account.
    app.require_fresh(&session, &format!("/admin/users/{user_id}"))?;
    let actor = AdminActor {
        id: session.user.id,
        login: &session.user.login,
        meta: &meta,
    };
    let removed = recovery::admin_remove_factor(&app, &org, user_id, factor, &actor)
        .await
        .map_err(refused)?;
    let viewer = crate::web::current_user(&session.user);
    card_answer(&app, &org, &viewer, user_id, if removed { REMOVED } else { GONE }).await
}

async fn remove_authenticator(
    State(app): State<AppState>,
    Admin(session): Admin,
    org: OrgCtx,
    meta: RequestMeta,
    Path((user_id, device_id)): Path<(i64, i64)>,
) -> Result<Response, Error> {
    act_on_factor(app, org, session, meta, user_id, AdminFactor::Authenticator(device_id)).await
}

async fn remove_key(
    State(app): State<AppState>,
    Admin(session): Admin,
    org: OrgCtx,
    meta: RequestMeta,
    Path((user_id, key_id)): Path<(i64, i64)>,
) -> Result<Response, Error> {
    act_on_factor(app, org, session, meta, user_id, AdminFactor::Key(key_id)).await
}

async fn reset(
    State(app): State<AppState>,
    Admin(session): Admin,
    org: OrgCtx,
    meta: RequestMeta,
    Path(user_id): Path<i64>,
) -> Result<Response, Error> {
    app.require_fresh(&session, &format!("/admin/users/{user_id}"))?;
    let actor = AdminActor {
        id: session.user.id,
        login: &session.user.login,
        meta: &meta,
    };
    recovery::admin_reset_two_step(&app, &org, user_id, &actor)
        .await
        .map_err(refused)?;
    let viewer = crate::web::current_user(&session.user);
    card_answer(&app, &org, &viewer, user_id, RESET).await
}

// ---- the group's "Require two-step sign-in" switch --------------------------------------------------------------

#[derive(Deserialize)]
pub struct GroupSwitch {
    require_two_step: Option<String>,
}

impl GroupSwitch {
    /// Spring's boolean conversion: absent or empty is off; anything but its spellings is a 400.
    fn is_on(&self) -> Result<bool, Error> {
        match self
            .require_two_step
            .as_deref()
            .unwrap_or_default()
            .to_lowercase()
            .as_str()
        {
            "true" | "on" | "yes" | "1" => Ok(true),
            "" | "false" | "off" | "no" | "0" => Ok(false),
            _ => Err(Error::status(StatusCode::BAD_REQUEST)),
        }
    }
}

/// `POST /admin/groups/{id}/two-step`, for the groups page to route to. Its own route, not part of the details
/// autosave, so the lockout guard can refuse it alone: an administrator without a second factor cannot require one
/// of a group they are in. Turning it off loosens sign-in, so it needs a recent sign-in, as the policy page does.
pub async fn group_two_step_switch(
    State(app): State<AppState>,
    Admin(session): Admin,
    org: OrgCtx,
    Htmx(htmx): Htmx,
    meta: RequestMeta,
    Path(group_id): Path<i64>,
    Form(form): Form<GroupSwitch>,
) -> Result<Response, Error> {
    let require = form.is_on()?;
    let (admin_id, now) = (session.user.id, app.now());
    if require {
        let bound = org
            .read(move |db| mfa::would_newly_bind_in_group(db, admin_id, group_id))
            .await?;
        if bound {
            return Err(refused(Refusal::rejected(SET_UP_YOURS_FIRST).into()));
        }
    } else {
        app.require_fresh(&session, &format!("/admin/groups/{group_id}?two_step_off_unsaved=1"))?;
    }
    let login = session.user.login.clone();
    org.write(move |tx| {
        let switch = if require { Switch::On } else { Switch::Off };
        let Some(group) = groups::set_require_two_step(tx, group_id, switch, now)? else {
            return Ok(());
        };
        mfa::release_uncovered(tx, mfa::load_policy(tx)?.requirement)?;
        let detail = format!(
            "group {} {}",
            group.name,
            if require {
                "requires it"
            } else {
                "no longer requires it"
            }
        );
        let event = NewSecurityEvent {
            user_id: admin_id,
            subject: &login,
            event_type: SecurityEventType::TwoStepPolicyChanged,
            detail: Some(&detail),
            meta: &meta,
        };
        record_security_event(tx, &event, now)
    })
    .await
    .map_err(refused)?;
    if htmx {
        return Ok(StatusCode::NO_CONTENT.into_response());
    }
    Ok((
        StatusCode::SEE_OTHER,
        [(header::LOCATION, format!("/admin/groups/{group_id}"))],
    )
        .into_response())
}

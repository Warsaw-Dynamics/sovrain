//! Admin › Security › Account recovery (`/admin/account-recovery`). Java: web/admin/{RecoveryAdminController,
//! RecoveryMatrix}.

use askama::Template;
use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{StatusCode, Uri};
use axum::response::Response;
use axum::routing::get;

use super::security::unprocessable;
use super::with_admin_nav;
use crate::domain::accounts::{NewSecurityEvent, RequestMeta, SecurityEventType, record_security_event};
use crate::recovery::{self, Policy, reset_link_minutes_problem};
use crate::web::page::{Page, filters};
use crate::web::{Admin, AppState, Error, Htmx, OrgCtx, parse_urlencoded, redirect, render};

const PATH: &str = "/admin/account-recovery";
const SWITCHES: [&str; 6] = [
    "PASSWORD_RESET",
    "RESET_REQUIRES_SECOND_FACTOR",
    "EMAIL_TWO_STEP_RESET",
    "NOTIFY_ADMINS",
    "END_OTHER_SESSIONS",
    "NOTIFY_USER",
];

pub fn routes() -> Router<AppState> {
    Router::new().route(PATH, get(show).post(save))
}

// ---- the policy and the matrix ---------------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    SelfService,
    Weak,
    Admin,
    NotApplicable,
}

pub struct Cell {
    kind: Kind,
    pub text: &'static str,
}

impl Cell {
    pub fn css_class(&self) -> &'static str {
        match self.kind {
            Kind::SelfService => "badge text-bg-success",
            Kind::Weak => "badge text-bg-danger",
            Kind::Admin => "badge text-bg-warning",
            Kind::NotApplicable => "text-body-tertiary",
        }
    }
}

const fn cell(kind: Kind, text: &'static str) -> Cell {
    Cell { kind, text }
}

/// How each kind of account gets back in under the policy.
pub struct Row {
    pub account_has: &'static str,
    forgot_password: Cell,
    lost_two_step: Cell,
    lost_both: Cell,
}

impl Row {
    pub fn cells(&self) -> [&Cell; 3] {
        [&self.forgot_password, &self.lost_two_step, &self.lost_both]
    }
}

fn matrix_row(policy: &Policy, label: &'static str, has_email: bool, has_two_step: bool) -> Row {
    let administrator = || cell(Kind::Admin, "Administrator");
    let forgot_password = match (policy.password_reset && has_email, has_two_step) {
        (false, _) => administrator(),
        (true, false) => cell(Kind::SelfService, "Email link"),
        (true, true) if policy.reset_requires_second_factor => cell(Kind::SelfService, "Email link + code"),
        (true, true) => cell(Kind::Weak, "Email link only"),
    };
    let lost_two_step = match (has_two_step, has_email && policy.email_two_step_reset) {
        (true, true) => cell(Kind::SelfService, "Password + email link"),
        (true, false) => administrator(),
        (false, _) => cell(Kind::NotApplicable, "n/a"),
    };
    // A password reset that skipped two-step leaves a TWO_STEP_UNPROVEN marker, which refuses the email route.
    let lost_both = if has_two_step {
        administrator()
    } else {
        cell(Kind::NotApplicable, "n/a")
    };
    Row {
        account_has: label,
        forgot_password,
        lost_two_step,
        lost_both,
    }
}

/// What the templates read: the policy and the matrix drawn from it.
pub struct PolicyView {
    policy: Policy,
    pub matrix: Vec<Row>,
}

impl PolicyView {
    fn of(policy: Policy) -> PolicyView {
        let accounts = [
            ("Email and two-step", true, true),
            ("Email only", true, false),
            ("Two-step only", false, true),
            ("Neither", false, false),
        ];
        let matrix = accounts.map(|(label, email, two_step)| matrix_row(&policy, label, email, two_step));
        PolicyView {
            policy,
            matrix: matrix.into(),
        }
    }

    pub fn is_on(&self, key: &str) -> bool {
        let policy = &self.policy;
        match key {
            "PASSWORD_RESET" => policy.password_reset,
            "RESET_REQUIRES_SECOND_FACTOR" => policy.reset_requires_second_factor,
            "EMAIL_TWO_STEP_RESET" => policy.email_two_step_reset,
            "NOTIFY_ADMINS" => policy.notify_admins,
            "END_OTHER_SESSIONS" => policy.end_other_sessions,
            _ => policy.notify_user,
        }
    }

    pub fn ttl_is(&self, minutes: &u32) -> bool {
        self.policy.reset_link_minutes == *minutes
    }
}

/// The trail's text: `on: PASSWORD_RESET, NOTIFY_USER; links expire after 30 minutes`.
fn describe(view: &PolicyView) -> String {
    let on: Vec<&str> = SWITCHES.into_iter().filter(|key| view.is_on(key)).collect();
    let names = if on.is_empty() {
        "none".to_string()
    } else {
        on.join(", ")
    };
    format!(
        "on: {names}; links expire after {} minutes",
        view.policy.reset_link_minutes
    )
}

// ---- the page --------------------------------------------------------------------------------------------------

#[derive(Template)]
#[template(path = "admin/account-recovery.html")]
struct RecoveryPage {
    page: Page,
    policy: PolicyView,
    unsaved: bool,
}

#[derive(Template)]
#[template(path = "admin/account-recovery-region.html")]
struct RecoveryRegion {
    policy: PolicyView,
    csrf_token: String,
    oob: bool,
    unsaved: bool,
}

/// The switches and expiry a form or query string carries; a switch left out is off.
fn policy_of(pairs: &[(String, String)], minutes_missing: Option<i64>) -> Result<Policy, Error> {
    let value = |name: &str| {
        pairs
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    };
    let bad_request = || Error::status(StatusCode::BAD_REQUEST);
    let on: Vec<&str> = pairs
        .iter()
        .filter(|(key, _)| key == "switch")
        .map(|(_, value)| value.as_str())
        .collect();
    if on.iter().any(|name| !SWITCHES.contains(name)) {
        return Err(bad_request());
    }
    let minutes = match value("reset_link_minutes") {
        Some(text) => text.trim().parse::<i64>().map_err(|_| bad_request())?,
        None => minutes_missing.ok_or_else(bad_request)?,
    };
    if let Some(problem) = reset_link_minutes_problem(minutes) {
        return Err(unprocessable(anyhow::anyhow!(problem)));
    }
    Ok(Policy {
        password_reset: on.contains(&"PASSWORD_RESET"),
        reset_requires_second_factor: on.contains(&"RESET_REQUIRES_SECOND_FACTOR"),
        reset_link_minutes: minutes as u32,
        email_two_step_reset: on.contains(&"EMAIL_TWO_STEP_RESET"),
        notify_admins: on.contains(&"NOTIFY_ADMINS"),
        end_other_sessions: on.contains(&"END_OTHER_SESSIONS"),
        notify_user: on.contains(&"NOTIFY_USER"),
    })
}

/// With `unsaved`, shows the switches a stale autosave sent instead of the stored policy.
async fn show(
    State(app): State<AppState>,
    _admin: Admin,
    org: OrgCtx,
    page: Page,
    uri: Uri,
) -> Result<Response, Error> {
    let pairs = parse_urlencoded(uri.query().unwrap_or_default().as_bytes());
    let unsaved = pairs.iter().any(|(key, _)| key == "unsaved");
    let policy = if unsaved {
        policy_of(&pairs, Some(0))?
    } else {
        org.read(recovery::load_policy).await?
    };
    let page = with_admin_nav(page, &org, app.now()).await?;
    render(&RecoveryPage {
        page,
        policy: PolicyView::of(policy),
        unsaved,
    })
}

/// Autosave: the whole form arrives on every change. An expiry other than 15, 30 or 60 is refused with 422.
async fn save(
    State(app): State<AppState>,
    Admin(session): Admin,
    org: OrgCtx,
    Htmx(htmx): Htmx,
    page: Page,
    meta: RequestMeta,
    body: Bytes,
) -> Result<Response, Error> {
    let policy = policy_of(&parse_urlencoded(&body), None)?;
    let view = PolicyView::of(policy);
    // The policy decides who can take over an account, so it needs a recent sign-in like the reset links do.
    // After the sign-in the change is offered again (`web::resume`); when it cannot be kept, the sign-in comes back
    // to the page with the change still on it, so the admin does not lose it.
    app.require_fresh(&session, &unsaved_page(&view))?;
    let (admin_id, login, detail, now) = (session.user.id, session.user.login.clone(), describe(&view), app.now());
    org.write(move |tx| {
        let before = recovery::load_policy(tx)?;
        recovery::save_policy(tx, &policy, now)?;
        // The form autosaves every change, including ones that change nothing.
        if before == policy {
            return Ok(());
        }
        let event = NewSecurityEvent {
            user_id: admin_id,
            subject: &login,
            event_type: SecurityEventType::RecoveryPolicyChanged,
            detail: Some(&detail),
            meta: &meta,
        };
        record_security_event(tx, &event, now)
    })
    .await?;
    if htmx {
        return render(&RecoveryRegion {
            policy: view,
            csrf_token: page.csrf_token,
            oob: true,
            unsaved: false,
        });
    }
    Ok(redirect(PATH))
}

fn unsaved_page(view: &PolicyView) -> String {
    let mut url = format!("{PATH}?unsaved=1");
    for key in SWITCHES.into_iter().filter(|key| view.is_on(key)) {
        url.push_str(&format!("&switch={key}"));
    }
    format!("{url}&reset_link_minutes={}", view.policy.reset_link_minutes)
}

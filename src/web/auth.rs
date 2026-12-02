//! Sign-in and sign-out: `GET/POST /login`, `POST /logout` (Java web/auth/LoginController). The second step,
//! enrolment, password reset, registration and invitations are in `second_factor` and `journeys`.

use askama::Template;
use axum::Router;
use axum::extract::{Query, State};
use axum::http::header::HeaderMap;
use axum::response::Response;
use axum::routing::{get, post};
use serde::Deserialize;

use super::journeys::with_cookies;
use super::page::{Page, filters};
use super::{
    AppState, Error, Form, OrgCtx, PENDING_FACTOR_COOKIE, PENDING_FACTOR_MAX_AGE, SESSION_COOKIE, SignedIn,
    hx_redirect, redirect, render, sanitize_next, with_next,
};
use crate::domain::accounts::{self, NewSecurityEvent, RequestMeta, SecurityEventType, SignIn};
use crate::tenancy::slugs;

pub const REAUTH_PARAM: &str = "reauth";
const MAX_PREFILLED_IDENTIFIER: usize = 254;
const SECOND_FACTOR_PATH: &str = "/login/verify";

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/login", get(form).post(submit))
        .route("/logout", post(logout))
}

#[derive(Deserialize, Default)]
struct LoginParams {
    #[serde(default)]
    identifier: String,
    #[serde(default)]
    password: String,
    next: Option<String>,
    reauth: Option<String>,
    reason: Option<String>,
    slug: Option<String>,
}

async fn form(
    State(app): State<AppState>,
    org: Option<OrgCtx>,
    session: Option<SignedIn>,
    page: Page,
    Query(query): Query<LoginParams>,
) -> Result<Response, Error> {
    let next = sanitize_next(query.next.as_deref());
    if org.is_none() {
        return find_org(&app, page, query.slug.as_deref(), next).await;
    }
    if session.is_some() && query.reauth.is_none() {
        return Ok(redirect(next.as_deref().unwrap_or("/home")));
    }
    let notice = query.reason.as_deref().and_then(SignInNotice::find);
    // The website's sign-up ends here with the new owner's login, so the password is typed, and saved by the
    // browser, on the organization's own address.
    let identifier = query.identifier.trim();
    let form = LoginForm {
        identifier: identifier.chars().take(MAX_PREFILLED_IDENTIFIER).collect(),
        password: String::new(),
    };
    render(&LoginPage {
        page,
        form,
        errors: LoginErrors::default(),
        next,
        notice,
        reauth: query.reauth.is_some(),
    })
}

async fn locked_out(
    org: &OrgCtx,
    outcome: &SignIn,
    locked: Option<&super::license_lock::LockedOrganization>,
) -> Result<Option<String>, Error> {
    let (Some(locked), Some(user_id)) = (locked, signed_in_user(outcome)) else {
        return Ok(None);
    };
    if org.read(move |db| accounts::has_admin_access(db, user_id)).await? {
        return Ok(None);
    }
    match outcome {
        SignIn::Session { session_token, .. } => accounts::logout(org, session_token).await?,
        SignIn::SecondFactorRequired { pending_token, .. } => {
            let pending = pending_token.clone();
            org.write(move |tx| accounts::discard_pending_second_factor(tx, &pending)).await?;
        }
        SignIn::InvalidCredentials => {}
    }
    Ok(Some(super::license_lock::members_locked_out(locked)))
}

fn signed_in_user(outcome: &SignIn) -> Option<i64> {
    match outcome {
        SignIn::Session { user, .. } | SignIn::SecondFactorRequired { user, .. } => Some(user.id),
        SignIn::InvalidCredentials => None,
    }
}

/// The servlet API merged query and form parameters, query first; `next` and `reauth` arrive either way.
fn merged(query: LoginParams, posted: LoginParams) -> LoginParams {
    LoginParams {
        next: query.next.or(posted.next),
        reauth: query.reauth.or(posted.reauth),
        slug: query.slug.or(posted.slug),
        reason: None,
        ..posted
    }
}

async fn submit(
    State(app): State<AppState>,
    org: Option<OrgCtx>,
    page: Page,
    meta: RequestMeta,
    headers: HeaderMap,
    Query(query): Query<LoginParams>,
    locked: Option<axum::Extension<super::license_lock::LockedOrganization>>,
    Form(posted): Form<LoginParams>,
) -> Result<Response, Error> {
    let params = merged(query, posted);
    let next = sanitize_next(params.next.as_deref());
    let Some(org) = org else {
        return find_org(&app, page, Some(params.slug.as_deref().unwrap_or_default()), next).await;
    };
    let htmx = headers.get("hx-request").is_some_and(|value| value == "true");
    let refused = |errors: LoginErrors| {
        let form = LoginForm {
            identifier: params.identifier.clone(),
            password: String::new(),
        };
        let reauth = params.reauth.is_some();
        if htmx {
            return render(&LoginFormFragment {
                csrf_token: page.csrf_token.clone(),
                form,
                errors,
                next: next.clone(),
                reauth,
            });
        }
        render(&LoginPage {
            page: page.clone(),
            form,
            errors,
            next: next.clone(),
            notice: None,
            reauth,
        })
    };
    if params.identifier.trim().is_empty() || params.password.trim().is_empty() {
        return refused(LoginErrors {
            global: None,
            has_field_errors: true,
        });
    }
    let now = app.now();
    let outcome = accounts::authenticate(&org, &params.identifier, &params.password, now).await?;
    if matches!(outcome, SignIn::InvalidCredentials) {
        return refused(LoginErrors::invalid_credentials());
    }
    if let Some(message) = locked_out(&org, &outcome, locked.as_deref()).await? {
        return refused(LoginErrors {
            global: Some(message),
            has_field_errors: false,
        });
    }
    // The old session never coexists with the new sign-in: leaving it alive would let the second step render
    // one person's name while another answers it.
    if let Some(existing) = SESSION_COOKIE.read_single(&headers) {
        accounts::logout(&org, &existing).await?;
    }
    let (target, cookies) = match outcome {
        SignIn::InvalidCredentials => unreachable!("handled above"),
        SignIn::SecondFactorRequired { pending_token, .. } => {
            let cookies = vec![
                SESSION_COOKIE.cleared(&app),
                PENDING_FACTOR_COOKIE.set(&pending_token, PENDING_FACTOR_MAX_AGE, &app),
            ];
            (with_next(SECOND_FACTOR_PATH, next.as_deref()), cookies)
        }
        SignIn::Session { user, session_token } => {
            let pending = PENDING_FACTOR_COOKIE.read_single(&headers);
            let discard = pending.clone();
            let recorded = org
                .write(move |tx| {
                    if let Some(pending) = &discard {
                        accounts::discard_pending_second_factor(tx, pending)?;
                    }
                    let event = NewSecurityEvent {
                        user_id: user.id,
                        subject: &user.login,
                        event_type: SecurityEventType::PasswordSignIn,
                        detail: None,
                        meta: &meta,
                    };
                    accounts::record_security_event(tx, &event, now)
                })
                .await;
            if let Err(error) = recorded {
                tracing::warn!("could not record password sign-in in org {}: {error:#}", org.slug());
            }
            let mut cookies: Vec<String> = pending.iter().map(|_| PENDING_FACTOR_COOKIE.cleared(&app)).collect();
            cookies.push(SESSION_COOKIE.set(&session_token, accounts::SESSION_TTL.as_secs(), &app));
            (next.unwrap_or_else(|| "/home".to_string()), cookies)
        }
    };
    let response = if htmx { hx_redirect(&target) } else { redirect(&target) };
    let mut response = with_cookies(response, &cookies)?;
    response.extensions_mut().insert(super::AttemptSucceeded);
    Ok(response)
}

/// The global host has no accounts: it only finds the organization and sends the browser to its sign-in page.
/// With a website on `IDP_SIGNUP_ORIGIN`, the website asks for the address, so the browser goes back there.
async fn find_org(app: &AppState, page: Page, typed: Option<&str>, next: Option<String>) -> Result<Response, Error> {
    let slug = slugs::normalize(typed.unwrap_or_default());
    let exists = slugs::is_valid(&slug) && app.tenancy.exists(&slug);
    if exists {
        let url = app.tenancy.org_url(&slug, &with_next("/login", next.as_deref())).await?;
        let mut found = redirect(&url);
        found.extensions_mut().insert(super::AttemptSucceeded);
        return Ok(found);
    }
    if let Some(website) = &app.cfg.signup_origin {
        return Ok(redirect(&website_sign_in(website, typed, next.as_deref())));
    }
    render(&LoginSlugPrompt {
        page,
        slug,
        next,
        slug_error: typed.map(|_| "No organization found at that address.".to_string()),
    })
}

/// E.g. `https://www.sovrain.app/login/?slug=acme&unknown=1&next=/profile`.
fn website_sign_in(website: &str, typed: Option<&str>, next: Option<&str>) -> String {
    let unknown = typed.map(|slug| format!("slug={}&unknown=1", super::encode_query_param(slug)));
    let next = next.map(|next| format!("next={}", super::encode_query_param(next)));
    let query: Vec<String> = unknown.into_iter().chain(next).collect();
    if query.is_empty() {
        return format!("{website}/login/");
    }
    format!("{website}/login/?{}", query.join("&"))
}

/// Ends the session, clears its cookie and walks the browser through the OIDC front-channel frames of the
/// applications it signed in to (Java SignOutJourney).
///
/// The SAML logout cascade starts here too: its first leg is where the browser goes next.
async fn logout(
    State(app): State<AppState>,
    org: Option<OrgCtx>,
    session: Option<SignedIn>,
    page: Page,
    headers: HeaderMap,
) -> Result<Response, Error> {
    // Read what the sign-out will still need before ending the session that makes it readable.
    let frames = match &org {
        Some(org) => {
            let provider = super::oidc::provider(&app, &org.0).await?;
            super::oidc::sign_out_frames(&provider, session.as_deref()).await?
        }
        None => Vec::new(),
    };
    if let (Some(org), Some(cookie)) = (&org, SESSION_COOKIE.read_single(&headers)) {
        accounts::logout(org, &cookie).await?;
    }
    let cascade = match &org {
        Some(org) => super::saml::cascade_leg(&app, org, session.as_deref(), None).await,
        None => None,
    };
    let response = super::oidc::sign_out_response(page, frames, "/".into(), cascade)?;
    let mut cleared = vec![SESSION_COOKIE.cleared(&app)];
    cleared.extend(super::resume::forget_all(&app, &headers));
    with_cookies(response, &cleared)
}

// ---- views ----------------------------------------------------------------------------------------------------

/// What the sign-in form posts; only `identifier` is ever printed back.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct LoginForm {
    pub identifier: String,
    pub password: String,
}

/// The outcome of validating a sign-in: a message of its own (wrong credentials), or fields
/// that failed validation. No errors is the default.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LoginErrors {
    pub global: Option<String>,
    pub has_field_errors: bool,
}

impl LoginErrors {
    pub const INVALID: &'static str = "Invalid login or password.";

    pub fn invalid_credentials() -> LoginErrors {
        LoginErrors {
            global: Some(Self::INVALID.to_owned()),
            has_field_errors: false,
        }
    }

    /// The one line the form shows: field errors never say which field was wrong.
    pub fn display(&self) -> Option<&str> {
        self.global
            .as_deref()
            .or_else(|| self.has_field_errors.then_some(Self::INVALID))
    }
}

/// Why the browser was sent back to the sign-in page (`/login?reason=…`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignInNotice {
    Timeout,
    Locked,
    PasswordReset,
    TwoStepReset,
    SignedOut,
}

impl SignInNotice {
    pub const ALL: [SignInNotice; 5] = [
        SignInNotice::Timeout,
        SignInNotice::Locked,
        SignInNotice::PasswordReset,
        SignInNotice::TwoStepReset,
        SignInNotice::SignedOut,
    ];

    /// None for an unknown reason, which the sign-in page then leaves out.
    pub fn find(value: &str) -> Option<SignInNotice> {
        SignInNotice::ALL.into_iter().find(|notice| notice.value() == value)
    }

    pub fn value(&self) -> &'static str {
        match self {
            SignInNotice::Timeout => "timeout",
            SignInNotice::Locked => "locked",
            SignInNotice::PasswordReset => "password-reset",
            SignInNotice::TwoStepReset => "two-step-reset",
            SignInNotice::SignedOut => "signed-out",
        }
    }

    pub fn message(&self) -> &'static str {
        match self {
            SignInNotice::Timeout => "That sign-in took too long. Please start again.",
            SignInNotice::Locked => "Too many codes were wrong. Please start again.",
            SignInNotice::PasswordReset => "Password changed. Sign in with the new one.",
            SignInNotice::TwoStepReset => {
                "Two-step sign-in is set up again. Sign in with your password and your new authenticator."
            }
            SignInNotice::SignedOut => "You are signed out.",
        }
    }

    pub fn alert_class(&self) -> &'static str {
        match self {
            SignInNotice::Timeout | SignInNotice::Locked => "alert-danger",
            SignInNotice::PasswordReset | SignInNotice::TwoStepReset | SignInNotice::SignedOut => "alert-success",
        }
    }
}

/// `GET /login`, and `POST /login` without htmx when the sign-in failed.
#[derive(Template)]
#[template(path = "auth/login.html")]
pub struct LoginPage {
    pub page: Page,
    pub form: LoginForm,
    pub errors: LoginErrors,
    /// Where to go after signing in; already checked to be a same-origin path.
    pub next: Option<String>,
    pub notice: Option<SignInNotice>,
    /// Asked to sign in again although already signed in.
    pub reauth: bool,
}

/// The form alone: the answer to an htmx `POST /login` that failed.
#[derive(Template)]
#[template(path = "auth/fragments/login-form.html")]
pub struct LoginFormFragment {
    pub csrf_token: String,
    pub form: LoginForm,
    pub errors: LoginErrors,
    pub next: Option<String>,
    pub reauth: bool,
}

#[derive(Template)]
#[template(path = "auth/login-required.html")]
pub struct LoginRequired {
    pub page: Page,
    pub next: String,
}

/// The sign-in page of the global host, which first asks which org to sign in to.
#[derive(Template)]
#[template(path = "auth/login-slug-prompt.html")]
pub struct LoginSlugPrompt {
    pub page: Page,
    pub slug: String,
    pub next: Option<String>,
    pub slug_error: Option<String>,
}

/// The empty body sent with an `HX-Redirect` header.
#[derive(Template)]
#[template(path = "auth/htmx-noop.html")]
pub struct HtmxNoop;

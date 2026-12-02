//! The screens of two-step sign-in: the second step of signing in (`/login/verify`), the forced set-up page
//! (`/login/enrol/**`) and the self-service security page (`/profile/security/**`). Handlers only parse the
//! request, ask `crate::mfa` and render; every decision about a factor is made there.
//! Java: web/auth/SecondFactor*, EnrolmentController, KeyPromptView, Method*; web/profile/SecurityController and
//! its views. The view types are public: the password-reset code step and the delegation chooser draw the same
//! card (`templates/auth/fragments/second-factor-card.html`).

use askama::Template;
use axum::Router;
use std::sync::Arc;

use axum::extract::{FromRequest, FromRequestParts, OptionalFromRequestParts, Query, Request};
use axum::http::header::{HeaderMap, USER_AGENT};
use axum::http::{Method, StatusCode};
use axum::response::Response;
use axum::routing::{get, post};
use rusqlite::Connection;
use serde::Deserialize;

use super::journeys::with_cookies;
use super::page::{Page, filters};
use super::{
    AppState, Error, Form, Htmx, OrgCtx, PENDING_FACTOR_COOKIE, SESSION_COOKIE, SignedIn, encode_query_param, no_leak,
    redirect, render, sanitize_next, with_next,
};
use crate::crypto;
use crate::domain::accounts::{self, Amr, RequestMeta, SecurityEventType, Session};
use crate::domain::events;
use crate::domain::sessions;
use crate::mfa::{
    self, Binding, EnrolmentDecision, FactorRef, Factors, KeyAdding, KeyGroup, KeyKind, KeyPrompt, KeyRegistration,
    KeyRequest, Outcome, Proof, SecurityKeySummary, TotpConfirmation,
};
use crate::tenancy::{Ts, scalar};

pub const VERIFY_PATH: &str = "/login/verify";
pub const ENROL_PATH: &str = "/login/enrol";
const SECURITY_PATH: &str = "/profile/security";
/// Where sudo mode sends the user back to when the post cannot be offered again: the marker lets the page say why.
const SECURITY_RESUMED: &str = "/profile/security?resumed=1";
/// Where an administrator's two-step reset lands the user, so the page can say what happened.
pub const ADMIN_RESET_PATH: &str = "/profile/security?notice=admin-reset";
const BACKUP_CODES_CONFIRM_PATH: &str = "/profile/security/backup-codes/confirm";
/// Spent from the handler, not the chain, which keys on the address and a parameter, never a cookie.
const PENDING_SPEC: &str = "mfa-pending";
pub const KEY_EXPIRED: &str = "That took too long. Try again.";
const WRONG_CODE: &str = "That code is not right.";
const TOO_MANY: &str = "Too many attempts. Wait a while before trying again.";
const KEY_NOT_ADDED: &str = "That key was not added. Add it again.";
const RECENT_EVENTS: i64 = 20;
const QR_QUIET_ZONE: i32 = 4;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route(VERIFY_PATH, get(verify_form).post(verify))
        .route(ENROL_PATH, get(enrol))
        .route("/login/enrol/totp", post(enrol_authenticator))
        .route("/login/enrol/totp/confirm", post(enrol_authenticator_confirm))
        .route("/login/enrol/keys", post(enrol_security_key))
        .route("/login/enrol/passkeys", post(enrol_passkey))
        .route("/login/enrol/keys/confirm", post(enrol_key_confirm))
        .route("/login/enrol/skip", post(enrol_skip))
        .route(SECURITY_PATH, get(security))
        .route("/profile/security/totp", post(add_authenticator))
        .route("/profile/security/totp/confirm", post(add_authenticator_confirm))
        .route("/profile/security/keys", post(add_security_key))
        .route("/profile/security/passkeys", post(add_passkey))
        .route("/profile/security/keys/confirm", post(add_key_confirm))
        .route("/profile/security/backup-codes", post(regenerate_backup_codes))
        .route(
            BACKUP_CODES_CONFIRM_PATH,
            get(confirm_backup_codes_form).post(confirm_backup_codes),
        )
        .route("/profile/security/factors/remove", post(remove_factor))
}

/// What the screens need of `crate::mfa` for this request's organization.
pub async fn mfa_ctx(app: &AppState, org: &OrgCtx) -> Result<mfa::Ctx, Error> {
    Ok(mfa::Ctx::new(&app.tenancy, org, app.cfg.backup_code_scrypt_cost, app.now()).await?)
}

// ---- methods of a code screen -----------------------------------------------------------------------------------

/// A way to answer the second step. The order is the default one: the strongest method an account has comes
/// first, and backup codes, kept for emergencies, last. A new method is a new variant, a condition in
/// `screen_for` for when an account has it, and its view in the code screens.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum SecondFactorMethod {
    Key,
    Authenticator,
    BackupCode,
}

impl SecondFactorMethod {
    pub const ALL: [SecondFactorMethod; 3] = [
        SecondFactorMethod::Key,
        SecondFactorMethod::Authenticator,
        SecondFactorMethod::BackupCode,
    ];

    /// The value of the `method` request parameter that asks for this method.
    pub fn param(&self) -> &'static str {
        match self {
            SecondFactorMethod::Key => "key",
            SecondFactorMethod::Authenticator => "app",
            SecondFactorMethod::BackupCode => "backup",
        }
    }

    pub fn title(&self) -> &'static str {
        match self {
            SecondFactorMethod::Key => "Passkey or security key",
            SecondFactorMethod::Authenticator => "Authenticator app",
            SecondFactorMethod::BackupCode => "Backup code",
        }
    }

    pub fn instruction(&self) -> &'static str {
        match self {
            SecondFactorMethod::Key => "Use your passkey or security key.",
            SecondFactorMethod::Authenticator => "Enter the 6-digit code from your authenticator app.",
            SecondFactorMethod::BackupCode => "Enter one of your backup codes.",
        }
    }

    pub fn is_key(&self) -> bool {
        *self == SecondFactorMethod::Key
    }

    pub fn is_authenticator(&self) -> bool {
        *self == SecondFactorMethod::Authenticator
    }

    pub fn is_backup_code(&self) -> bool {
        *self == SecondFactorMethod::BackupCode
    }
}

/// What the `method` parameter of a code screen asks for: one method, the list of them, or neither.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MethodRequest {
    One(SecondFactorMethod),
    List,
    NoPreference,
}

impl MethodRequest {
    pub const PARAM: &'static str = "method";
    pub const LIST_PARAM: &'static str = "choose";

    /// An absent or unknown value asks for nothing in particular.
    pub fn parse(param: Option<&str>) -> MethodRequest {
        if param == Some(Self::LIST_PARAM) {
            return MethodRequest::List;
        }
        SecondFactorMethod::ALL
            .into_iter()
            .find(|method| Some(method.param()) == param)
            .map_or(MethodRequest::NoPreference, MethodRequest::One)
    }
}

/// How a code screen moves between its methods: a link on sign-in and on a reset link, a POST back to the
/// chooser on "One more step", where a link from another site could pick an account on someone's behalf.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MethodLinks {
    /// The link to a method is `prefix` followed by the method's parameter value.
    Get { prefix: String },
    Post {
        action: String,
        fields: Vec<(String, String)>,
    },
}

impl MethodLinks {
    /// The links of the sign-in's second step.
    pub fn sign_in(safe_next: Option<&str>) -> MethodLinks {
        MethodLinks::Get {
            prefix: method_url(safe_next, ""),
        }
    }

    pub fn href(&self, method: impl std::fmt::Display) -> Option<String> {
        match self {
            MethodLinks::Get { prefix } => Some(format!("{prefix}{}", encode_query_param(&method.to_string()))),
            MethodLinks::Post { .. } => None,
        }
    }

    pub fn post_action(&self) -> Option<&str> {
        match self {
            MethodLinks::Post { action, .. } => Some(action),
            MethodLinks::Get { .. } => None,
        }
    }

    pub fn post_fields(&self) -> &[(String, String)] {
        match self {
            MethodLinks::Post { fields, .. } => fields,
            MethodLinks::Get { .. } => &[],
        }
    }
}

/// The second step showing `method`, a `MethodRequest::PARAM` value.
pub fn method_url(safe_next: Option<&str>, method: &str) -> String {
    let separator = if safe_next.is_some() { "&" } else { "?" };
    format!(
        "{}{separator}{}={}",
        with_next(VERIFY_PATH, safe_next),
        MethodRequest::PARAM,
        encode_query_param(method)
    )
}

/// The set-up page for `app`, coming back to `safe_next`; either may be absent.
pub fn enrol_path_for(app: Option<&str>, safe_next: Option<&str>) -> String {
    let path = with_next(ENROL_PATH, safe_next);
    let Some(app) = app else {
        return path;
    };
    let separator = if safe_next.is_some() { "&" } else { "?" };
    format!("{path}{separator}app={}", encode_query_param(app))
}

/// One kind's keys, each kind with its own button: `options_json` lists only this kind's keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyPromptGroup {
    pub kind: KeyKind,
    pub key_names: Vec<String>,
    pub options_json: String,
}

impl KeyPromptGroup {
    pub fn heading(&self) -> &'static str {
        if self.key_names.len() > 1 {
            self.kind.plural()
        } else {
            self.kind.default_name()
        }
    }

    pub fn button_label(&self) -> &'static str {
        match self.kind {
            KeyKind::SecurityKey => "Use security key",
            KeyKind::Passkey => "Use passkey",
        }
    }
}

/// `mfa::KeyPrompt` flattened for a template. The time left is relative, not an instant: the browser adds it to
/// its own clock, so a skewed clock cannot end a live challenge early.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeyPromptView {
    pub groups: Vec<KeyPromptGroup>,
    pub expires_in_millis: u64,
    pub account: String,
    pub elsewhere_hosts: Vec<String>,
}

impl KeyPromptView {
    pub fn of(prompt: KeyPrompt) -> KeyPromptView {
        match prompt {
            KeyPrompt::Ready {
                offers,
                time_left,
                account,
            } => KeyPromptView {
                groups: offers
                    .into_iter()
                    .map(|offer| KeyPromptGroup {
                        kind: offer.group.kind,
                        key_names: offer.group.key_names,
                        options_json: offer.options_json,
                    })
                    .collect(),
                expires_in_millis: time_left.as_millis() as u64,
                account,
                elsewhere_hosts: Vec::new(),
            },
            KeyPrompt::OnlyElsewhere(hosts) => KeyPromptView {
                elsewhere_hosts: hosts,
                ..KeyPromptView::default()
            },
            KeyPrompt::Usable(_) | KeyPrompt::None => KeyPromptView::default(),
        }
    }

    /// The same prompt for a page anyone holding its link can open: which kinds the account has, as the buttons
    /// show anyway, but no key names, account or addresses.
    pub fn anonymous(self) -> KeyPromptView {
        KeyPromptView {
            groups: self
                .groups
                .into_iter()
                .map(|group| KeyPromptGroup {
                    key_names: Vec::new(),
                    ..group
                })
                .collect(),
            expires_in_millis: self.expires_in_millis,
            account: String::new(),
            elsewhere_hosts: Vec::new(),
        }
    }

    /// The screen's subtitle, naming only the kinds the account has: "Use your security key."
    pub fn subtitle(&self) -> String {
        let kinds: Vec<KeyKind> = self.groups.iter().map(|group| group.kind).collect();
        format!("Use your {}.", KeyKind::noun_of(&kinds))
    }

    pub fn named(&self) -> bool {
        !self.account.is_empty()
    }

    pub fn only_elsewhere(&self) -> bool {
        !self.elsewhere_hosts.is_empty()
    }

    pub fn hosts(&self) -> String {
        self.elsewhere_hosts.join(", ")
    }
}

/// A method the account has, with the line the list shows under its title.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MethodOption {
    pub method: SecondFactorMethod,
    pub description: String,
}

/// What a code screen shows: one method's view, or the list of the methods the account has, in the order of
/// `SecondFactorMethod`. The list is shown only when asked for and there is more than one method; otherwise
/// the asked-for method when the account has it, else the first it has. An account with none left (keys only
/// on an earlier address, no app, no codes) gets the backup code field, the last way in short of recovery.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecondFactorScreen {
    pub key_prompt: KeyPromptView,
    pub options: Vec<MethodOption>,
    pub method: SecondFactorMethod,
    list: bool,
}

impl SecondFactorScreen {
    /// An account with no method to offer: the code field alone.
    pub fn none() -> SecondFactorScreen {
        SecondFactorScreen::of(KeyPromptView::default(), Vec::new(), MethodRequest::NoPreference)
    }

    pub fn of(key_prompt: KeyPromptView, mut options: Vec<MethodOption>, request: MethodRequest) -> SecondFactorScreen {
        options.sort_by_key(|option| option.method);
        let has = |method: SecondFactorMethod| options.iter().any(|option| option.method == method);
        let fallback = options
            .first()
            .map_or(SecondFactorMethod::BackupCode, |option| option.method);
        let method = match request {
            MethodRequest::One(asked) if has(asked) => asked,
            _ => fallback,
        };
        SecondFactorScreen {
            list: request == MethodRequest::List && options.len() > 1,
            key_prompt,
            options,
            method,
        }
    }

    pub fn shows_list(&self) -> bool {
        self.list
    }

    pub fn shows(&self, candidate: SecondFactorMethod) -> bool {
        !self.list && self.method == candidate
    }

    pub fn shows_key(&self) -> bool {
        self.shows(SecondFactorMethod::Key)
    }

    /// The list is left by picking a method on it, so only a method's view links to it.
    pub fn offers_other_methods(&self) -> bool {
        !self.list && self.options.len() > 1
    }

    /// What the key's view tells a browser without WebAuthn to do instead; empty with no other method.
    pub fn other_way(&self) -> &'static str {
        if self.offers_other_methods() {
            "Use another method."
        } else {
            ""
        }
    }

    pub fn instruction(&self) -> String {
        if self.list {
            return "Choose how to confirm it is you.".to_string();
        }
        if self.method == SecondFactorMethod::Key {
            return self.key_prompt.subtitle();
        }
        self.method.instruction().to_string()
    }
}

pub fn codes_left(remaining: i64) -> String {
    if remaining == 1 {
        "1 code left".to_string()
    } else {
        format!("{remaining} codes left")
    }
}

/// "Use YubiKey or Windows Hello", up to three names; past that, two names and the count of the rest. Keys left
/// with their kind's default name say nothing a list line could tell apart, so the line leaves them out and,
/// with no other names, says which kinds the account has.
pub fn keys_line(groups: &[KeyGroup]) -> String {
    const NAMED_KEYS: usize = 2;
    let mut named: Vec<&str> = Vec::new();
    for group in groups {
        for name in &group.key_names {
            if name != group.kind.default_name() && !named.contains(&name.as_str()) {
                named.push(name);
            }
        }
    }
    match named.as_slice() {
        [] => {
            let kinds: Vec<KeyKind> = groups.iter().map(|group| group.kind).collect();
            format!("Use your {}", KeyKind::noun_of(&kinds))
        }
        [only] => format!("Use {only}"),
        [first @ .., last] if named.len() <= NAMED_KEYS + 1 => {
            format!("Use {} or {last}", first.join(", "))
        }
        _ => format!(
            "Use {} or {} more keys",
            named[..NAMED_KEYS].join(", "),
            named.len() - NAMED_KEYS
        ),
    }
}

/// The code screen of one account: the methods it can answer with here, and which one to show. A key challenge
/// is issued only for the key's view. A reset link's step is open to whoever holds the mail, so it names
/// neither the keys, the account, the codes left nor the addresses keys were added on. Which methods the
/// account has still shows: the key's view hands the browser the ids of the account's keys anyway.
pub async fn screen_for(
    ctx: &mfa::Ctx,
    user_id: i64,
    binding: &Binding,
    request: MethodRequest,
) -> Result<SecondFactorScreen, Error> {
    let anonymous = binding.is_password_reset();
    let described = mfa::describe_keys(ctx, user_id).await?;
    let (has_app, codes) = ctx
        .org
        .read(move |db| {
            Ok((
                mfa::count_confirmed_authenticators(db, user_id)? > 0,
                mfa::summarise_backup_codes(db, user_id)?,
            ))
        })
        .await?;
    let mut options = Vec::new();
    if let KeyPrompt::Usable(groups) = &described {
        let unnamed: Vec<KeyGroup> = groups
            .iter()
            .map(|group| KeyGroup {
                kind: group.kind,
                key_names: Vec::new(),
            })
            .collect();
        options.push(MethodOption {
            method: SecondFactorMethod::Key,
            description: keys_line(if anonymous { &unnamed } else { groups }),
        });
    }
    if has_app {
        options.push(MethodOption {
            method: SecondFactorMethod::Authenticator,
            description: "6-digit code from your app".to_string(),
        });
    }
    if let Some(codes) = codes.filter(|codes| codes.remaining > 0) {
        options.push(MethodOption {
            method: SecondFactorMethod::BackupCode,
            description: if anonymous {
                "One of your saved codes".to_string()
            } else {
                codes_left(codes.remaining)
            },
        });
    }
    let mut screen = SecondFactorScreen::of(KeyPromptView::of(described), options, request);
    if screen.shows_key() {
        screen.key_prompt = KeyPromptView::of(mfa::key_prompt(ctx, user_id, binding).await?);
    }
    if anonymous {
        screen.key_prompt = screen.key_prompt.anonymous();
    }
    Ok(screen)
}

/// What a code screen says of a refused proof. A refused key is not a wrong code, and is told by the key
/// button, not the field: show it as the key error when `proof.is_key_answer()`.
pub fn message_for(outcome: Outcome, proof: &Proof) -> &'static str {
    match outcome {
        Outcome::Expired => KEY_EXPIRED,
        Outcome::Rejected if proof.is_key_answer() => "That passkey or security key was not accepted.",
        Outcome::Blocked => TOO_MANY,
        _ => WRONG_CODE,
    }
}

// ---- one request ------------------------------------------------------------------------------------------------

/// Every parameter these routes read.
#[derive(Deserialize, Default)]
struct Params {
    next: Option<String>,
    method: Option<String>,
    app: Option<String>,
    code: Option<String>,
    credential: Option<String>,
    name: Option<String>,
    device_id: Option<String>,
    kind: Option<String>,
    factor: Option<String>,
    resumed: Option<String>,
    notice: Option<String>,
}

impl Params {
    /// The servlet API merged query and form parameters, query first.
    fn or(self, posted: Params) -> Params {
        Params {
            next: self.next.or(posted.next),
            method: self.method.or(posted.method),
            app: self.app.or(posted.app),
            code: self.code.or(posted.code),
            credential: self.credential.or(posted.credential),
            name: self.name.or(posted.name),
            device_id: self.device_id.or(posted.device_id),
            kind: self.kind.or(posted.kind),
            factor: self.factor.or(posted.factor),
            resumed: self.resumed.or(posted.resumed),
            notice: self.notice.or(posted.notice),
        }
    }

    fn safe_next(&self) -> Option<String> {
        sanitize_next(self.next.as_deref())
    }

    /// `device_id` is required and a number, else 400.
    fn device_id(&self) -> Result<i64, Error> {
        let id = self.device_id.as_deref().and_then(|id| id.parse().ok());
        id.ok_or(Error::status(StatusCode::BAD_REQUEST))
    }

    /// The button the user pressed, when the form says; an unknown value is a 400, as Spring's enum binding.
    fn asked_kind(&self) -> Result<Option<KeyKind>, Error> {
        match self.kind.as_deref().filter(|kind| !kind.is_empty()) {
            None => Ok(None),
            Some(name) => KeyKind::from_name(name)
                .map(Some)
                .ok_or(Error::status(StatusCode::BAD_REQUEST)),
        }
    }
}

/// One request to these screens: the organization, who is signed in, the page context and the parameters.
struct Call {
    app: AppState,
    org: OrgCtx,
    ctx: mfa::Ctx,
    session: Option<Arc<Session>>,
    page: Page,
    meta: RequestMeta,
    headers: HeaderMap,
    params: Params,
}

impl FromRequest<AppState> for Call {
    type Rejection = Error;

    async fn from_request(request: Request, app: &AppState) -> Result<Self, Error> {
        let (mut parts, body) = request.into_parts();
        let org = <OrgCtx as FromRequestParts<AppState>>::from_request_parts(&mut parts, app).await?;
        let session = <SignedIn as OptionalFromRequestParts<AppState>>::from_request_parts(&mut parts, app).await?;
        let htmx = Htmx(parts.headers.contains_key("hx-request"));
        let page = super::profile::with_nav(&org, Page::from_request_parts(&mut parts, app).await?, htmx).await?;
        let meta = RequestMeta::from_request_parts(&mut parts, app).await?;
        let query = Query::<Params>::from_request_parts(&mut parts, app).await;
        let Query(query) = query.map_err(|_| Error::status(StatusCode::BAD_REQUEST))?;
        let headers = parts.headers.clone();
        let params = if parts.method == Method::POST {
            let Form(posted) = Form::<Params>::from_request(Request::from_parts(parts, body), app).await?;
            query.or(posted)
        } else {
            query
        };
        Ok(Call {
            ctx: mfa_ctx(app, &org).await?,
            app: app.clone(),
            org,
            session: session.map(|SignedIn(session)| session),
            page,
            meta,
            headers,
            params,
        })
    }
}

impl Call {
    /// The session; the chain lets nobody without one reach a route that asks.
    fn session(&self) -> Result<Arc<Session>, Error> {
        self.session.clone().ok_or(Error::status(StatusCode::UNAUTHORIZED))
    }

    fn platform(&self) -> mfa::ClientPlatform {
        let text = |name: &str| self.headers.get(name).and_then(|value| value.to_str().ok());
        mfa::ClientPlatform::of(text("sec-ch-ua-platform"), text(USER_AGENT.as_str()))
    }
}

fn bad_request(view: &impl Template) -> Result<Response, Error> {
    let mut response = render(view)?;
    *response.status_mut() = StatusCode::BAD_REQUEST;
    Ok(no_leak(response))
}

fn go_on(safe_next: Option<&str>) -> Response {
    no_leak(redirect(safe_next.unwrap_or("/home")))
}

// ---- /login/verify: the second step of signing in ---------------------------------------------------------------
//
// Nothing here reads the current user: the subject is the pending row.

#[derive(Template)]
#[template(path = "auth/second-factor.html")]
pub struct SecondFactorPage {
    pub page: Page,
    pub screen: SecondFactorScreen,
    pub links: MethodLinks,
    pub next: Option<String>,
    pub code_error: Option<String>,
    pub key_error: Option<String>,
}

impl SecondFactorPage {
    fn back_href(&self) -> String {
        with_next("/login", self.next.as_deref())
    }

    fn lost_href(&self) -> String {
        with_next("/login/verify/lost", self.next.as_deref())
    }
}

/// The pending sign-in is gone: back to the sign-in page, saying so when there was one.
fn abandon(app: &AppState, pending: Option<&str>) -> Result<Response, Error> {
    let target = match pending {
        None => "/login",
        Some(_) => "/login?reason=timeout",
    };
    with_cookies(no_leak(redirect(target)), &[PENDING_FACTOR_COOKIE.cleared(app)])
}

impl Call {
    /// The pending sign-in of the `idp_mfa` cookie and its account, when it is still live.
    async fn pending(&self) -> Result<Result<(String, accounts::User), Option<String>>, Error> {
        let Some(pending) = PENDING_FACTOR_COOKIE.read_single(&self.headers) else {
            return Ok(Err(None));
        };
        let (token, now) = (pending.clone(), self.ctx.now);
        let user = self
            .org
            .read(move |db| accounts::resolve_pending_second_factor(db, &token, now))
            .await?;
        Ok(user.map(|user| (pending.clone(), user)).ok_or(Some(pending)))
    }

    async fn code_screen(
        self,
        pending: &str,
        user_id: i64,
        refusal: Option<(Outcome, &Proof)>,
    ) -> Result<Response, Error> {
        let next = self.params.safe_next();
        let request = MethodRequest::parse(self.params.method.as_deref());
        let message = |key: bool| {
            let said = refusal.filter(|(_, proof)| proof.is_key_answer() == key);
            said.map(|(outcome, proof)| message_for(outcome, proof).to_string())
        };
        let view = SecondFactorPage {
            screen: screen_for(&self.ctx, user_id, &Binding::sign_in(pending), request).await?,
            links: MethodLinks::sign_in(next.as_deref()),
            next,
            code_error: message(false),
            key_error: message(true),
            page: self.page,
        };
        Ok(no_leak(render(&view)?))
    }
}

async fn verify_form(call: Call) -> Result<Response, Error> {
    match call.pending().await? {
        Ok((pending, user)) => call.code_screen(&pending, user.id, None).await,
        Err(cookie) => abandon(&call.app, cookie.as_deref()),
    }
}

async fn verify(call: Call) -> Result<Response, Error> {
    let (pending, user) = match call.pending().await? {
        Ok(found) => found,
        Err(cookie) => return abandon(&call.app, cookie.as_deref()),
    };
    let (app, org) = (call.app.clone(), call.org.clone());
    let cleared = PENDING_FACTOR_COOKIE.cleared(&app);
    let pending_key = format!("mfa:{}", crypto::hex(&crypto::token_hash(&pending)));
    if !app.limits.try_consume(PENDING_SPEC, &pending_key) {
        let discarded = pending.clone();
        org.write(move |tx| accounts::discard_pending_second_factor(tx, &discarded))
            .await?;
        return with_cookies(no_leak(redirect("/login?reason=locked")), &[cleared]);
    }
    let params = &call.params;
    let proof = Proof::of(
        params.code.as_deref(),
        params.credential.as_deref(),
        Binding::sign_in(&pending),
    );
    let attempt = mfa::Attempt {
        user_id: user.id,
        subject: user.login.clone(),
        proof: proof.clone(),
        meta: call.meta.clone(),
    };
    let verdict = mfa::verify(&call.ctx, &attempt).await?;
    let (Outcome::Accepted, Some(amr)) = (verdict.outcome, verdict.amr) else {
        return call
            .code_screen(&pending, user.id, Some((verdict.outcome, &proof)))
            .await;
    };
    let (token, now) = (pending.clone(), call.ctx.now);
    let session = org
        .write(move |tx| accounts::complete_second_factor(tx, &token, amr, now))
        .await?;
    let Some(session_token) = session else {
        return abandon(&app, Some(&pending));
    };
    let session_cookie = SESSION_COOKIE.set(&session_token, accounts::SESSION_TTL.as_secs(), &app);
    let mut response = with_cookies(go_on(params.safe_next().as_deref()), &[cleared, session_cookie])?;
    response.extensions_mut().insert(super::AttemptSucceeded);
    Ok(response)
}

// ---- /login/enrol: where a session that owes a second factor is sent before it may go anywhere else -------------
//
// The same steps as the security page, without the rest of the profile around them, and back to `next` once a
// factor is added or skipped. A session owes one when the org's policy says so, or when it has none and an
// application asked for one; only such a session gets past the first lines of each route, anyone else goes on.

#[derive(Template)]
#[template(path = "auth/enrol.html")]
pub struct EnrolPage {
    pub page: Page,
    pub reason: String,
    pub skip_until: Option<String>,
    pub next: Option<String>,
    pub app: Option<String>,
    pub error: Option<String>,
}

#[derive(Template)]
#[template(path = "auth/enrol-authenticator.html")]
pub struct EnrolAuthenticatorPage {
    pub page: Page,
    pub device_id: i64,
    pub qr_svg: String,
    pub grouped_secret: String,
    pub next: Option<String>,
    pub app: Option<String>,
}

impl EnrolAuthenticatorPage {
    fn back_href(&self) -> String {
        enrol_path_for(self.app.as_deref(), self.next.as_deref())
    }
}

#[derive(Template)]
#[template(path = "auth/enrol-key.html")]
pub struct EnrolKeyPage {
    pub page: Page,
    pub kind: KeyKind,
    pub options: String,
    pub expires_in_millis: u64,
    pub next: Option<String>,
    pub app: Option<String>,
}

impl EnrolKeyPage {
    fn back_href(&self) -> String {
        enrol_path_for(self.app.as_deref(), self.next.as_deref())
    }
}

/// One visit to the set-up page by a session that owes a factor: where it goes afterwards, what is owed and the
/// sentence that says why.
struct Enrolment {
    call: Call,
    session: Arc<Session>,
    next: Option<String>,
    owed: EnrolmentDecision,
    reason: String,
}

/// `Err` with the way on when nothing is owed any more: a factor was added in another tab, or the policy
/// changed. An application that asked for a second factor comes first: a session without one owes it with
/// nothing to skip, whatever the policy, as skipping would only bring it back here from the application.
async fn enrolment(call: Call) -> Result<Result<Enrolment, Response>, Error> {
    let session = call.session()?;
    let next = call.params.safe_next();
    let (user_id, slug, now) = (session.user.id, call.params.app.clone(), call.ctx.now);
    let asking = call
        .org
        .read(move |db| asking_application(db, user_id, slug.as_deref(), now))
        .await?;
    let (owed, reason) = match asking {
        Some(name) => {
            let owed = EnrolmentDecision::Owed {
                deadline: now,
                skipped: false,
            };
            (owed, format!("{name} asks for a second step before you continue."))
        }
        None => match mfa::decide(&call.org, &session, now).await? {
            EnrolmentDecision::Settled => return Ok(Err(go_on(next.as_deref()))),
            owed => {
                let name = call.org.read(organization_name).await?;
                let name = name.unwrap_or_else(|| "Your organization".to_string());
                (owed, format!("{name} requires a second step for your account."))
            }
        },
    };
    Ok(Ok(Enrolment {
        call,
        session,
        next,
        owed,
        reason,
    }))
}

/// The org's name, `None` when it has none worth showing.
fn organization_name(db: &Connection) -> anyhow::Result<Option<String>> {
    Ok(scalar::<String>(db, "SELECT name FROM organization", [])?.filter(|name| !name.trim().is_empty()))
}

/// Why the set-up page is shown, when an application sent a session without a factor here. Only an application
/// the person may enter counts, as only such an application sends anyone here: a slug in an address must not
/// tell a stranger which applications exist.
///
/// The name is for someone the application's groups let in; a delegate, who reaches it only through a usable
/// share, reads a plain "An application".
fn asking_application(db: &Connection, user_id: i64, slug: Option<&str>, now: Ts) -> anyhow::Result<Option<String>> {
    let Some(slug) = slug else {
        return Ok(None);
    };
    if mfa::requires_second_factor(db, user_id)? {
        return Ok(None);
    }
    let Some(app) = crate::domain::applications::find_by_slug(db, slug)? else {
        return Ok(None);
    };
    if crate::domain::applications::user_has_access(db, app.id, user_id)? {
        return Ok(Some(app.name));
    }
    let shared = crate::delegation::usable_for_sign_in(db, user_id, app.id, now)?;
    Ok((!shared.is_empty()).then(|| "An application".to_string()))
}

impl Enrolment {
    fn here(&self) -> String {
        enrol_path_for(self.call.params.app.as_deref(), self.next.as_deref())
    }

    /// The chooser, with why what was asked did not happen when it did not.
    fn chooser(self, error: Option<&str>) -> Result<Response, Error> {
        let now = self.call.ctx.now;
        let skip_until = match self.owed {
            EnrolmentDecision::Owed { deadline, .. } if self.owed.can_skip_at(now) => {
                Some(day_of(Some(deadline), &self.session.user.timezone))
            }
            _ => None,
        };
        let view = EnrolPage {
            page: self.call.page,
            reason: self.reason,
            skip_until,
            next: self.next,
            app: self.call.params.app,
            error: error.map(String::from),
        };
        match error {
            Some(_) => bad_request(&view),
            None => Ok(no_leak(render(&view)?)),
        }
    }

    /// The backup codes, then the confirmation of one of them, then `next`: the security page's own steps.
    async fn welcomed(self, amr: Amr) -> Result<Response, Error> {
        let codes = mfa::welcome_first_factor(&self.call.ctx, &self.session, amr, &self.call.meta).await?;
        backup_codes_page(self.call.page, &codes, self.next)
    }
}

macro_rules! enrolment_or_redirect {
    ($call:expr) => {
        match enrolment($call).await? {
            Ok(visit) => visit,
            Err(go_on) => return Ok(go_on),
        }
    };
}

async fn enrol(call: Call) -> Result<Response, Error> {
    match enrolment(call).await? {
        Ok(visit) => visit.chooser(None),
        Err(go_on) => Ok(go_on),
    }
}

/// Behind a recent sign-in, as on the security page: the first factor ends the account's other sessions.
async fn enrol_authenticator(call: Call) -> Result<Response, Error> {
    let visit = enrolment_or_redirect!(call);
    visit.call.app.require_fresh(&visit.session, &visit.here())?;
    let setup = authenticator_setup(&visit.call.ctx, &visit.session).await?;
    let view = EnrolAuthenticatorPage {
        page: visit.call.page,
        device_id: setup.device_id,
        qr_svg: setup.qr_svg,
        grouped_secret: setup.grouped_secret,
        next: visit.next,
        app: visit.call.params.app,
    };
    Ok(no_leak(render(&view)?))
}

/// As on the security page, a wrong code starts over rather than showing the same secret again.
async fn enrol_authenticator_confirm(call: Call) -> Result<Response, Error> {
    let device_id = call.params.device_id()?;
    let mut visit = enrolment_or_redirect!(call);
    if !visit.call.confirm_authenticator(&visit.session, device_id).await? {
        return visit.chooser(Some("That code is not right. Add an authenticator again."));
    }
    visit.welcomed(Amr::PasswordAndOtp).await
}

async fn enrol_security_key(call: Call) -> Result<Response, Error> {
    enrol_key(call, KeyKind::SecurityKey).await
}

/// As `enrol_security_key`; both end in `enrol_key_confirm`, which files the key by what it says it is.
async fn enrol_passkey(call: Call) -> Result<Response, Error> {
    enrol_key(call, KeyKind::Passkey).await
}

async fn enrol_key(call: Call, kind: KeyKind) -> Result<Response, Error> {
    let visit = enrolment_or_redirect!(call);
    visit.call.app.require_fresh(&visit.session, &visit.here())?;
    let Some(prompt) = begin_key(&visit.call, &visit.session, kind).await? else {
        return visit.chooser(Some("That key cannot be added. Try again."));
    };
    let view = EnrolKeyPage {
        page: visit.call.page,
        kind,
        options: prompt.options_json,
        expires_in_millis: prompt.time_left.as_millis() as u64,
        next: visit.next,
        app: visit.call.params.app,
    };
    Ok(no_leak(render(&view)?))
}

async fn enrol_key_confirm(call: Call) -> Result<Response, Error> {
    let mut visit = enrolment_or_redirect!(call);
    match add_key(&mut visit.call, &visit.session).await? {
        KeyAdding::Added { amr, .. } => visit.welcomed(amr).await,
        _ => visit.chooser(Some(KEY_NOT_ADDED)),
    }
}

/// Only before the deadline; after it the button is gone and a hand-made post just shows the page again.
async fn enrol_skip(call: Call) -> Result<Response, Error> {
    let visit = enrolment_or_redirect!(call);
    let (ctx, user) = (&visit.call.ctx, &visit.session.user);
    if !visit.owed.can_skip_at(ctx.now) {
        return Ok(redirect(&visit.here()));
    }
    let (user_id, now) = (user.id, ctx.now);
    visit.call.org.write(move |tx| mfa::skip(tx, user_id, now)).await?;
    mfa::record(ctx, user, SecurityEventType::TwoStepSkipped, None, &visit.call.meta).await?;
    Ok(redirect(visit.next.as_deref().unwrap_or("/home")))
}

// ---- shared steps of adding a factor ----------------------------------------------------------------------------

/// The card every code screen draws (`auth/fragments/second-factor-card`), for the pages of other journeys: the
/// reset link's code step posts `hidden` (its csrf and token) to `action`.
#[derive(Template)]
#[template(
    ext = "html",
    source = r##"{% import "auth/fragments/second-factor-card.html" as second_factor_card %}{% let fields %}{% for field in hidden %}<input type="hidden" name="{{ field.0 }}" value="{{ field.1 }}" />{% endfor %}{% endlet %}{{ second_factor_card::second_factor_card(screen = screen, links = links, action = action, fields = fields, code_error = code_error.as_deref(), key_error = key_error.as_deref()) }}"##
)]
pub struct SecondFactorCard {
    pub screen: SecondFactorScreen,
    pub links: MethodLinks,
    pub action: String,
    pub hidden: Vec<(String, String)>,
    pub code_error: Option<String>,
    pub key_error: Option<String>,
}

/// The QR code an authenticator scans to enrol `login` with `base32_secret`. What the app lists the account
/// under is the org's name, else its slug.
pub async fn authenticator_qr_svg(ctx: &mfa::Ctx, login: &str, base32_secret: &str) -> Result<String, Error> {
    let issuer = ctx.org.read(organization_name).await?;
    let issuer = issuer.unwrap_or_else(|| ctx.org.slug().to_string());
    Ok(mfa::qr_svg(
        &mfa::otpauth_uri(&issuer, login, base32_secret)?,
        QR_QUIET_ZONE,
    )?)
}

/// What an authenticator enrolment shows: the code to scan, the key to type instead, and the row to confirm.
struct AuthenticatorSetup {
    device_id: i64,
    grouped_secret: String,
    qr_svg: String,
}

async fn authenticator_setup(ctx: &mfa::Ctx, session: &Session) -> Result<AuthenticatorSetup, Error> {
    let enrolment = mfa::begin_authenticator(ctx, session.user.id).await?;
    Ok(AuthenticatorSetup {
        device_id: enrolment.device_id,
        grouped_secret: enrolment.grouped(),
        qr_svg: authenticator_qr_svg(ctx, &session.user.login, &enrolment.base32_secret).await?,
    })
}

impl Call {
    async fn confirm_authenticator(&mut self, session: &Session, device_id: i64) -> Result<bool, Error> {
        let confirmation = TotpConfirmation {
            user_id: session.user.id,
            device_id,
            name: self.params.name.take(),
            code: self.params.code.take().unwrap_or_default(),
        };
        let confirmed = mfa::confirm_authenticator(&self.ctx, confirmation).await?;
        if confirmed {
            mfa::record(
                &self.ctx,
                &session.user,
                SecurityEventType::FactorAdded,
                None,
                &self.meta,
            )
            .await?;
        }
        Ok(confirmed)
    }
}

/// The options for adding a key of the kind whose button was pressed; `None` when the account is full.
async fn begin_key(call: &Call, session: &Session, kind: KeyKind) -> Result<Option<mfa::RegistrationPrompt>, Error> {
    let request = KeyRequest {
        kind,
        platform: call.platform(),
    };
    let binding = Binding::registration(session.session_token_id);
    Ok(mfa::begin_key_registration(&call.ctx, session.user.id, request, &binding).await?)
}

/// Takes the browser's answer for a new key and records the key on the trail when it was added.
async fn add_key(call: &mut Call, session: &Session) -> Result<KeyAdding, Error> {
    let registration = KeyRegistration {
        user_id: session.user.id,
        binding: Binding::registration(session.session_token_id),
        name: call.params.name.take(),
        credential_json: call.params.credential.take().unwrap_or_default(),
    };
    let adding = mfa::confirm_key_registration(&call.ctx, registration).await?;
    if let KeyAdding::Added { name, kind, .. } = &adding {
        mfa::record(
            &call.ctx,
            &session.user,
            kind.added_event(),
            Some(name.clone()),
            &call.meta,
        )
        .await?;
    }
    Ok(adding)
}

// ---- /profile/security: self-service second factors -------------------------------------------------------------
//
// The factor id travels in the form rather than the path so every route here is a literal one, which is the only
// shape the rate limits can match. Anything that changes what proves the account needs a recent sign-in first.
// Confirmations deliberately do not: they close a step that already passed the gate, and gating them would let
// the window expire while the user is still copying a code off a phone.

/// The day a second factor was added or last used, in the reader's zone; a dash for never. Java formats with the
/// user's locale (`FormatStyle.MEDIUM`); only the English form is ported ("Nov 14, 2026"), whatever the locale.
pub fn day_of(when: Option<Ts>, zone: &str) -> String {
    match when {
        None => "—".to_string(),
        Some(when) => zoned(when, zone).strftime("%b %-d, %Y").to_string(),
    }
}

/// As `day_of`, with the time: "Nov 14, 2026, 1:05:00 AM" (a narrow no-break space before AM, as the JDK prints).
pub fn date_time_of(when: Ts, zone: &str) -> String {
    zoned(when, zone)
        .strftime("%b %-d, %Y, %-I:%M:%S\u{202f}%p")
        .to_string()
}

fn zoned(when: Ts, zone: &str) -> jiff::Zoned {
    let zone = jiff::tz::TimeZone::get(zone).unwrap_or(jiff::tz::TimeZone::UTC);
    when.timestamp().to_zoned(zone)
}

pub struct TotpDeviceRow {
    pub name: String,
    pub added_on: String,
    pub last_used_on: String,
}

/// `usage` is the line under the key's name: "Added Nov 5, 2026 · Last used Nov 6, 2026" or "… · Never used".
/// `elsewhere` is the earlier address of the org a key was added on; empty for a key that works here.
#[derive(Debug, PartialEq, Eq)]
pub struct SecurityKeyRow {
    pub name: String,
    pub usage: String,
    pub elsewhere: String,
}

impl SecurityKeyRow {
    pub fn from(key: &SecurityKeySummary, current_rp_id: &str, zone: &str) -> SecurityKeyRow {
        let used = match key.last_used_at {
            None => "Never used".to_string(),
            Some(when) => format!("Last used {}", day_of(Some(when), zone)),
        };
        SecurityKeyRow {
            name: key.name.clone(),
            usage: format!("Added {} · {used}", day_of(Some(key.created_at), zone)),
            elsewhere: if key.rp_id == current_rp_id {
                String::new()
            } else {
                key.rp_id.clone()
            },
        }
    }
}

pub struct SecurityEventRow {
    pub occurred_on: String,
    pub what: String,
    pub source_ip: String,
}

#[derive(Debug, PartialEq, Eq)]
pub struct FactorOption {
    pub value: String,
    pub label: String,
}

#[derive(Debug, PartialEq, Eq)]
pub struct FactorGroup {
    pub label: String,
    pub options: Vec<FactorOption>,
}

/// A factor with no set — enrolled before backup codes existed, or every code spent — gets a card showing
/// zero, which is its only way to ask for one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BackupCodesCard {
    pub remaining: i64,
    pub confirmed: bool,
}

impl BackupCodesCard {
    pub fn none(&self) -> bool {
        self.remaining == 0
    }

    pub fn low(&self) -> bool {
        self.remaining <= mfa::LOW_WATERMARK
    }
}

/// The factors the remove form offers, grouped by kind. The closed list shows only the chosen label, so a name
/// two kinds share says which one it is, and a key that no longer works says so, or it reads like the one added
/// again under its name.
pub fn removable_factors(factors: &Factors, rp_id: &str) -> Vec<FactorGroup> {
    const AUTHENTICATORS: &str = "Authenticator apps";
    let mut named: Vec<(&str, &str)> = factors
        .authenticators
        .iter()
        .map(|device| (device.name.as_str(), AUTHENTICATORS))
        .collect();
    named.extend(factors.keys.iter().map(|key| (key.name.as_str(), key.kind.plural())));
    let shared = |name: &str| {
        let mut groups = named.iter().filter(|(n, _)| *n == name).map(|(_, group)| *group);
        let first = groups.next();
        groups.any(|group| Some(group) != first)
    };
    let mut groups: Vec<FactorGroup> = Vec::new();
    let mut add = |label: &str, option: FactorOption| match groups.iter_mut().find(|group| group.label == label) {
        Some(group) => group.options.push(option),
        None => groups.push(FactorGroup {
            label: label.to_string(),
            options: vec![option],
        }),
    };
    for device in &factors.authenticators {
        let label = if shared(&device.name) {
            format!("{} (authenticator app)", device.name)
        } else {
            device.name.clone()
        };
        add(
            AUTHENTICATORS,
            FactorOption {
                value: FactorRef::Authenticator(device.id).value(),
                label,
            },
        );
    }
    let mut keys: Vec<&SecurityKeySummary> = factors.keys.iter().collect();
    keys.sort_by_key(|key| key.kind);
    for key in keys {
        let name = if shared(&key.name) {
            format!("{} ({})", key.name, key.kind.noun())
        } else {
            key.name.clone()
        };
        let label = if key.rp_id == rp_id {
            name
        } else {
            format!("{name} (added on {}, no longer works)", key.rp_id)
        };
        add(
            key.kind.plural(),
            FactorOption {
                value: FactorRef::Key(key.id).value(),
                label,
            },
        );
    }
    groups
}

/// A `data:` link rather than a route, because a route would be a second way to reach the codes. Takes the codes
/// already grouped, so the file and the screen cannot drift apart.
pub fn backup_codes_data_uri(grouped_codes: &[String]) -> String {
    let body = format!("{}\n", grouped_codes.join("\n"));
    let encoded: String = body
        .bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => (b as char).to_string(),
            other => format!("%{other:02X}"),
        })
        .collect();
    format!("data:text/plain;charset=utf-8,{encoded}")
}

#[derive(Template)]
#[template(path = "profile/security.html")]
pub struct SecurityPage {
    pub page: Page,
    pub devices: Vec<TotpDeviceRow>,
    pub security_keys: Vec<SecurityKeyRow>,
    pub passkeys: Vec<SecurityKeyRow>,
    pub removable: Vec<FactorGroup>,
    pub events: Vec<SecurityEventRow>,
    /// `None` only when there is no factor to back up.
    pub backup_codes: Option<BackupCodesCard>,
    pub can_add: bool,
    pub can_add_key: bool,
    pub resumed: bool,
    pub admin_reset: bool,
    /// The kind a key was filed under when it was not the one its button asked for.
    pub added_under: Option<KeyKind>,
    pub required: bool,
    pub keeps_the_last: bool,
    pub error: Option<String>,
}

impl SecurityPage {
    fn add_key_action<'a>(&self, path: &'a str) -> Option<&'a str> {
        self.can_add_key.then_some(path)
    }
}

#[derive(Template)]
#[template(path = "profile/security-enrolment.html")]
pub struct SecurityEnrolmentPage {
    pub page: Page,
    pub device_id: i64,
    pub qr_svg: String,
    pub grouped_secret: String,
}

#[derive(Template)]
#[template(path = "profile/security-key-enrolment.html")]
pub struct SecurityKeyEnrolmentPage {
    pub page: Page,
    pub kind: KeyKind,
    pub options: String,
    pub expires_in_millis: u64,
}

#[derive(Template)]
#[template(path = "profile/backup-codes.html")]
pub struct BackupCodesPage {
    pub page: Page,
    pub codes: Vec<String>,
    pub download: String,
    pub next: Option<String>,
}

impl BackupCodesPage {
    fn confirm_href(&self) -> String {
        with_next(BACKUP_CODES_CONFIRM_PATH, self.next.as_deref())
    }
}

#[derive(Template)]
#[template(path = "profile/backup-codes-confirm.html")]
pub struct BackupCodesConfirmPage {
    pub page: Page,
    pub error: Option<String>,
    pub next: Option<String>,
}

/// The page that shows a fresh set once; `next` is where its confirmation leads.
pub fn backup_codes_page(page: Page, codes: &[String], next: Option<String>) -> Result<Response, Error> {
    let grouped: Vec<String> = codes.iter().map(|code| mfa::grouped_backup_code(code)).collect();
    let view = BackupCodesPage {
        page,
        download: backup_codes_data_uri(&grouped),
        codes: grouped,
        next,
    };
    Ok(no_leak(render(&view)?))
}

async fn overview(ctx: &mfa::Ctx, session: &Session, page: Page) -> Result<SecurityPage, Error> {
    let user_id = session.user.id;
    let (factors, required, events) = ctx
        .org
        .read(move |db| {
            Ok((
                mfa::factors_of(db, user_id)?,
                mfa::requires(db, user_id)?,
                events::recent(db, user_id, RECENT_EVENTS)?,
            ))
        })
        .await?;
    let (zone, rp_id) = (session.user.timezone.as_str(), ctx.rp_id());
    let keys_of = |kind: KeyKind| {
        factors
            .keys
            .iter()
            .filter(|key| key.kind == kind)
            .map(|key| SecurityKeyRow::from(key, rp_id, zone))
            .collect()
    };
    let keeps_the_last = required && factors.count() == 1;
    Ok(SecurityPage {
        page,
        devices: factors
            .authenticators
            .iter()
            .map(|device| TotpDeviceRow {
                name: device.name.clone(),
                added_on: day_of(Some(device.created_at), zone),
                last_used_on: day_of(device.last_used_at, zone),
            })
            .collect(),
        security_keys: keys_of(KeyKind::SecurityKey),
        passkeys: keys_of(KeyKind::Passkey),
        removable: if keeps_the_last {
            Vec::new()
        } else {
            removable_factors(&factors, rp_id)
        },
        events: events
            .iter()
            .map(|event| SecurityEventRow {
                occurred_on: date_time_of(event.occurred_at, zone),
                what: event
                    .kind()
                    .map_or(event.event_type.as_str(), |kind| kind.label())
                    .to_string(),
                source_ip: event.source_ip.clone().unwrap_or_else(|| "—".to_string()),
            })
            .collect(),
        backup_codes: (factors.count() > 0).then(|| {
            let summary = factors.backup_codes;
            BackupCodesCard {
                remaining: summary.map_or(0, |codes| codes.remaining),
                confirmed: summary.is_some_and(|codes| codes.confirmed),
            }
        }),
        can_add: factors.authenticators.len() < mfa::MAX_TOTP_DEVICES,
        can_add_key: factors.keys.len() < mfa::MAX_KEYS,
        resumed: false,
        admin_reset: false,
        added_under: None,
        required,
        keeps_the_last,
        error: None,
    })
}

/// The overview again, with why what was asked did not happen.
async fn failed(call: Call, session: &Session, message: &str) -> Result<Response, Error> {
    let view = SecurityPage {
        error: Some(message.to_string()),
        ..overview(&call.ctx, session, call.page).await?
    };
    bad_request(&view)
}

async fn factor_count(ctx: &mfa::Ctx, user_id: i64) -> Result<i64, Error> {
    Ok(ctx.org.read(move |db| mfa::count_enrolled(db, user_id)).await?)
}

fn added_notice(kind: KeyKind) -> String {
    format!("added-{}", kind.param())
}

async fn security(call: Call) -> Result<Response, Error> {
    let notice = call.params.notice.as_deref();
    let session = call.session()?;
    let mut view = overview(&call.ctx, &session, call.page).await?;
    view.resumed = call.params.resumed.is_some();
    // Not once a factor is back, as after the forced set-up page.
    view.admin_reset = notice == Some("admin-reset") && view.backup_codes.is_none();
    view.added_under = KeyKind::ALL
        .into_iter()
        .find(|kind| Some(added_notice(*kind).as_str()) == notice);
    Ok(no_leak(render(&view)?))
}

/// Turning the first factor on ends the account's other sessions, so this must not be reachable on a session
/// alone: otherwise a stolen one could lock the owner out of their own account.
async fn add_authenticator(call: Call) -> Result<Response, Error> {
    let session = call.session()?;
    call.app.require_fresh(&session, SECURITY_RESUMED)?;
    let user_id = session.user.id;
    let confirmed = call
        .org
        .read(move |db| mfa::count_confirmed_authenticators(db, user_id))
        .await?;
    if confirmed as usize >= mfa::MAX_TOTP_DEVICES {
        return failed(call, &session, "You already have as many authenticators as we allow.").await;
    }
    let setup = authenticator_setup(&call.ctx, &session).await?;
    let view = SecurityEnrolmentPage {
        page: call.page,
        device_id: setup.device_id,
        qr_svg: setup.qr_svg,
        grouped_secret: setup.grouped_secret,
    };
    Ok(no_leak(render(&view)?))
}

/// A wrong code sends the user back to start again rather than redrawing the enrolment: showing the same secret
/// twice would hand it to anyone holding the session.
async fn add_authenticator_confirm(mut call: Call) -> Result<Response, Error> {
    let session = call.session()?;
    let device_id = call.params.device_id()?;
    let was_first = factor_count(&call.ctx, session.user.id).await? == 0;
    if !call.confirm_authenticator(&session, device_id).await? {
        let message = format!("{WRONG_CODE} Add an authenticator again to retry.");
        return failed(call, &session, &message).await;
    }
    if !was_first {
        return Ok(no_leak(redirect(SECURITY_PATH)));
    }
    let codes = mfa::welcome_first_factor(&call.ctx, &session, Amr::PasswordAndOtp, &call.meta).await?;
    backup_codes_page(call.page, &codes, None)
}

/// Gated like an authenticator, for the same reason: the first factor ends the account's other sessions.
async fn add_security_key(call: Call) -> Result<Response, Error> {
    add_key_of(call, KeyKind::SecurityKey).await
}

/// Gated as `add_security_key` is; both end in `add_key_confirm`.
async fn add_passkey(call: Call) -> Result<Response, Error> {
    add_key_of(call, KeyKind::Passkey).await
}

async fn add_key_of(call: Call, kind: KeyKind) -> Result<Response, Error> {
    let session = call.session()?;
    call.app.require_fresh(&session, SECURITY_RESUMED)?;
    let Some(prompt) = begin_key(&call, &session, kind).await? else {
        return failed(
            call,
            &session,
            "You already have as many passkeys and security keys as we allow.",
        )
        .await;
    };
    let view = SecurityKeyEnrolmentPage {
        page: call.page,
        kind,
        options: prompt.options_json,
        expires_in_millis: prompt.time_left.as_millis() as u64,
    };
    Ok(no_leak(render(&view)?))
}

/// Not gated, as the authenticator confirmation is not: the challenge it answers was issued behind the gate and
/// only to this session. A refused answer leaves the keys as they were. The key is filed by what it says of
/// itself; `kind`, the button the user pressed, only decides whether the page says where it went.
async fn add_key_confirm(mut call: Call) -> Result<Response, Error> {
    let session = call.session()?;
    let asked = call.params.asked_kind()?;
    let was_first = factor_count(&call.ctx, session.user.id).await? == 0;
    let KeyAdding::Added { kind, amr, .. } = add_key(&mut call, &session).await? else {
        // Refused, ran out or replaced by another tab: the user starts over either way.
        return failed(call, &session, KEY_NOT_ADDED).await;
    };
    let overview = if asked.is_none_or(|asked| asked == kind) {
        SECURITY_PATH.to_string()
    } else {
        format!("{SECURITY_PATH}?notice={}", added_notice(kind))
    };
    if !was_first {
        return Ok(no_leak(redirect(&overview)));
    }
    // The backup codes come first; their confirmation lands on next, so the notice waits there.
    let codes = mfa::welcome_first_factor(&call.ctx, &session, amr, &call.meta).await?;
    backup_codes_page(call.page, &codes, Some(overview))
}

/// The old set dies here, so the other sessions go with it: whoever regenerated is the only one who saw the
/// replacement.
async fn regenerate_backup_codes(call: Call) -> Result<Response, Error> {
    let session = call.session()?;
    call.app.require_fresh(&session, SECURITY_RESUMED)?;
    let codes = mfa::issue_backup_codes(&call.ctx, &session.user, &call.meta).await?;
    sessions::terminate_others(&call.org, session.user.id, session.session_token_id).await?;
    backup_codes_page(call.page, &codes, None)
}

/// Back where the forced set-up page came from, else the security page.
fn after_backup_codes(safe_next: Option<&str>) -> Response {
    no_leak(redirect(safe_next.unwrap_or(SECURITY_PATH)))
}

/// Asking on the page that still lists the codes would prove only that the user can read. A set that is already
/// confirmed has nothing to prove, so it goes straight back rather than spending a code.
async fn confirm_backup_codes_form(call: Call) -> Result<Response, Error> {
    let next = call.params.safe_next();
    let user_id = call.session()?.user.id;
    let summary = call
        .org
        .read(move |db| mfa::summarise_backup_codes(db, user_id))
        .await?;
    if summary.is_none_or(|codes| codes.confirmed) {
        return Ok(after_backup_codes(next.as_deref()));
    }
    let view = BackupCodesConfirmPage {
        page: call.page,
        error: None,
        next,
    };
    Ok(no_leak(render(&view)?))
}

/// Through the same service as a sign-in, because a guess here is a guess at a real credential: the same lockout
/// budget, the same trail. The code itself survives being read back.
async fn confirm_backup_codes(mut call: Call) -> Result<Response, Error> {
    let (next, session) = (call.params.safe_next(), call.session()?);
    let attempt = mfa::Attempt {
        user_id: session.user.id,
        subject: session.user.login.clone(),
        proof: Proof::Code(call.params.code.take().unwrap_or_default()),
        meta: call.meta,
    };
    let error = match mfa::confirm_backup_codes(&call.ctx, &attempt).await? {
        Outcome::Accepted => return Ok(after_backup_codes(next.as_deref())),
        Outcome::Blocked => TOO_MANY,
        _ => WRONG_CODE,
    };
    bad_request(&BackupCodesConfirmPage {
        page: call.page,
        error: Some(error.to_string()),
        next,
    })
}

/// A factor is not taken away on a session alone: it is the credential the factor exists to back up. Losing
/// every factor therefore locks the account out, until an administrator removes the factors or issues a link
/// that also resets two-step sign-in. The last factor of someone the organization requires one of stays.
async fn remove_factor(call: Call) -> Result<Response, Error> {
    let session = call.session()?;
    let user_id = session.user.id;
    if call.org.read(move |db| mfa::is_last_required(db, user_id)).await? {
        let message = "Your organization requires two-step sign-in. Add another method before you remove this one.";
        return failed(call, &session, message).await;
    }
    call.app.require_fresh(&session, SECURITY_RESUMED)?;
    let removed = match call.params.factor.as_deref().and_then(FactorRef::parse) {
        Some(factor) => mfa::remove_own_factor(&call.ctx, &session, factor, &call.meta).await?,
        None => false,
    };
    if !removed {
        return failed(call, &session, "That second factor is already gone.").await;
    }
    Ok(no_leak(redirect(SECURITY_PATH)))
}

#[cfg(test)]
#[path = "second_factor_tests.rs"]
mod tests;

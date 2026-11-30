use super::price::Price;
use std::sync::Arc;

use askama::Template;
use axum::Router;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::Response;
use axum::routing::{get, post};
use serde::Deserialize;

use super::with_admin_nav;
use crate::billing::countries::COUNTRIES;
use crate::billing::details::{self, FieldError};
use crate::billing::period::{days_left, period_at};
use crate::billing::store;
use crate::license::{Gate, LockReason, Start, State as LicenseState, Variant, service_start};
use crate::web::page::{Page, filters};
use crate::web::{Admin, AppState, Error, Form, OrgCtx, redirect, render, sanitize_next};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/admin/license", get(show).post(save))
        .route("/admin/license/billing", post(save_billing))
        .route("/admin/license/trial-notice/close", post(close_trial_notice))
}

#[derive(Template)]
#[template(path = "admin/license.html")]
struct LicensePage {
    page: Page,
    view: View,
    cloud: Option<CloudView>,
    error: String,
    saved: bool,
}

struct CloudView {
    headline: String,
    status: String,
    detail: String,
    facts: Vec<(String, String)>,
    form: details::Form,
    errors: FormErrors,
    countries: Vec<CountryOption>,
    measurements: Vec<MeasurementRow>,
    price: Price,
}

struct CountryOption {
    code: &'static str,
    name: &'static str,
    selected: bool,
}

struct MeasurementRow {
    starts: String,
    ends: String,
    seats: u32,
}

#[derive(Default)]
struct FormErrors {
    payment_method: Option<String>,
    legal_name: Option<String>,
    tax_id: Option<String>,
    address: Option<String>,
    country: Option<String>,
    billing_email: Option<String>,
    purchase_order: Option<String>,
}

impl FormErrors {
    fn of(errors: Vec<FieldError>) -> FormErrors {
        let mut shown = FormErrors::default();
        for FieldError { field, message } in errors {
            let slot = match field {
                "paymentMethod" => &mut shown.payment_method,
                "legalName" => &mut shown.legal_name,
                "taxId" => &mut shown.tax_id,
                "address" => &mut shown.address,
                "country" => &mut shown.country,
                "billingEmail" => &mut shown.billing_email,
                _ => &mut shown.purchase_order,
            };
            slot.get_or_insert(message);
        }
        shown
    }
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct PostedDetails {
    payment_method: String,
    legal_name: String,
    tax_id: String,
    address: String,
    country: String,
    billing_email: String,
    purchase_order: String,
}

impl PostedDetails {
    fn into_form(self) -> details::Form {
        details::Form {
            payment_method: self.payment_method,
            legal_name: self.legal_name,
            tax_id: self.tax_id,
            address: self.address,
            country: self.country,
            billing_email: self.billing_email,
            purchase_order: self.purchase_order,
        }
    }
}

#[derive(Default)]
struct View {
    headline: String,
    status: String,
    detail: String,
    licensed: bool,
    in_trial: bool,
    first_started: String,
    trial_ends: String,
    users: String,
    version: String,
    valid_from: String,
    valid_until: String,
    year_starts: String,
    instance: String,
    licensed_users: String,
    last_check: String,
    next_license: String,
    offers_start: bool,
    seats_note: String,
    price: Price,
    installation: String,
    get_license_url: String,
    offline: bool,
}

#[derive(Deserialize)]
struct Pasted {
    token: String,
    start: Option<StartChoice>,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum StartChoice {
    WhenCurrentEnds,
    Now,
}

impl Pasted {
    fn start(&self) -> Start {
        match self.start {
            Some(StartChoice::Now) => Start::Now,
            Some(StartChoice::WhenCurrentEnds) | None => Start::WhenCurrentEnds,
        }
    }
}

#[derive(Deserialize)]
struct Shown {
    saved: Option<String>,
}

async fn show(org: OrgCtx, State(app): State<AppState>, Admin(_): Admin, page: Page, Query(shown): Query<Shown>) -> Result<Response, Error> {
    let saved = shown.saved.is_some();
    match gate_of(&app)?.variant() {
        Variant::Cloud => cloud_page(&app, &org, page, None, saved).await,
        Variant::SelfHosted => page_with(&app, &org, page, String::new(), saved).await,
    }
}

fn gate_of(app: &AppState) -> Result<Arc<Gate>, Error> {
    app.license.clone().ok_or_else(Error::not_found)
}

fn selfhost_gate(app: &AppState) -> Result<Arc<Gate>, Error> {
    gate_of(app).and_then(|gate| if gate.variant() == Variant::SelfHosted { Ok(gate) } else { Err(Error::not_found()) })
}

fn cloud_gate(app: &AppState) -> Result<Arc<Gate>, Error> {
    gate_of(app).and_then(|gate| if gate.variant() == Variant::Cloud { Ok(gate) } else { Err(Error::not_found()) })
}

async fn save(org: OrgCtx, State(app): State<AppState>, Admin(_): Admin, page: Page, Form(pasted): Form<Pasted>) -> Result<Response, Error> {
    let gate = selfhost_gate(&app)?;
    match gate.save(&app, org.slug(), &pasted.token, pasted.start()).await? {
        Ok(_) => Ok(redirect("/admin/license?saved")),
        Err(error) => page_with(&app, &org, page, error.to_string(), false).await,
    }
}

async fn save_billing(org: OrgCtx, State(app): State<AppState>, Admin(session): Admin, page: Page, Form(posted): Form<PostedDetails>) -> Result<Response, Error> {
    cloud_gate(&app)?;
    let form = posted.into_form();
    match details::parse(&form) {
        Ok(parsed) => {
            let by = session.user.email.as_ref().map(|(_, original)| original.clone()).unwrap_or_else(|| session.user.login.clone());
            store::save(&app, org.slug(), &parsed, &by).await?;
            Ok(redirect("/admin/license?saved=1"))
        }
        Err(errors) => {
            let mut response = cloud_page(&app, &org, page, Some((form, FormErrors::of(errors))), false).await?;
            *response.status_mut() = StatusCode::UNPROCESSABLE_ENTITY;
            Ok(response)
        }
    }
}

async fn close_trial_notice(org: OrgCtx, State(app): State<AppState>, Admin(_): Admin, headers: HeaderMap) -> Result<Response, Error> {
    let gate = app.license.clone().ok_or_else(Error::not_found)?;
    gate.close_trial_notice(&app, org.slug()).await?;
    Ok(redirect(&previous_page(&headers)))
}

fn previous_page(headers: &HeaderMap) -> String {
    let referer = headers.get(header::REFERER).and_then(|value| value.to_str().ok());
    let path = referer.and_then(|url| url.split_once("://")).and_then(|(_, rest)| rest.find('/').map(|at| &rest[at..]));
    sanitize_next(path).unwrap_or_else(|| "/".to_owned())
}

async fn page_with(app: &AppState, org: &OrgCtx, page: Page, error: String, saved: bool) -> Result<Response, Error> {
    let gate = gate_of(app)?;
    let row = gate.row(app, org.slug()).await?;
    let state = gate.state(app, org.slug()).await?;
    let users = crate::web::seats::active_users(app, org.slug()).await?;
    let page = with_admin_nav(page, org, app.now()).await?;
    let mut view = View {
        first_started: date(&row.first_started_at.to_string()),
        trial_ends: date(&row.first_started_at.plus(crate::license::TRIAL).to_string()),
        users: users.to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        last_check: row.last_check_at.map(|at| date_time(&at.to_string())).unwrap_or_else(|| "not yet".into()),
        price: Price::rate_only(Variant::SelfHosted),
        ..View::default()
    };
    view.installation = crate::installation::id(app).await?;
    view.get_license_url = get_license_url(&app.cfg.license_check_url, &view.installation, &app.tenancy.urls().org_host(org.slug()));
    let claims = crate::license::verified(&row, gate.keys());
    view.offline = claims.as_ref().is_some_and(|claims| claims.offline);
    view.offers_start = matches!(state, LicenseState::Active { .. });
    view.next_license = crate::license::verified_pending(&row, gate.keys())
        .zip(row.pending.as_ref())
        .map(|(next, pending)| format!("Next license: {} users from {}", next.users, date(&pending.valid_from.to_string())))
        .unwrap_or_default();
    if crate::web::seats::room(app, org.slug()).await?.is_some_and(|room| room.is_full()) {
        view.seats_note = crate::web::seats::MORE_USERS.to_owned();
    }
    match state {
        LicenseState::Trial { ends, .. } => {
            view.in_trial = true;
            let days = (ends.epoch_second() - app.now().epoch_second() + 86_399) / 86_400;
            view.headline = "Trial".into();
            view.status = format!("{days} days left");
            view.detail = format!("ends {} · add a license to keep Sovrain running", date(&ends.to_string()));
            if let Some(claims) = claims {
                describe_license(&mut view, claims, row.valid_from, row.valid_until, users);
                view.year_starts = date(&ends.to_string());
                view.headline = "Trial".into();
                view.status = format!("{days} days left");
                view.detail = format!(
                    "ends {} · then {} users licensed until {} · {users} of {} users in use",
                    view.year_starts, view.licensed_users, view.valid_until, view.licensed_users
                );
            }
        }
        LicenseState::Active { until, .. } => {
            view.headline = "Active".into();
            view.status = format!("Active until {}", date(&until.to_string()));
            if let Some(claims) = claims {
                describe_license(&mut view, claims, row.valid_from, Some(until), users);
            }
        }
        LicenseState::Grace { expired, locks, .. } => {
            let (status, detail) = expired_lines(Variant::SelfHosted, expired, locks, app.now());
            view.headline = "Expired".into();
            view.status = status;
            view.detail = detail;
            if let Some(claims) = claims {
                describe_expired_license(&mut view, claims, row.valid_from, expired);
            }
        }
        LicenseState::Locked { reason } => {
            view.headline = "Locked".into();
            view.status = locked_status(&reason);
            view.detail = "activate a license to unlock".into();
        }
    }
    render(&LicensePage { page, view, cloud: None, error, saved })
}

fn describe_license(view: &mut View, claims: crate::license::Claims, from: Option<crate::tenancy::Ts>, until: Option<crate::tenancy::Ts>, users: u64) {
    view.valid_from = date(&from.unwrap_or(claims.iat).to_string());
    let until = date(&until.unwrap_or(claims.exp).to_string());
    view.licensed = true;
    view.headline = format!("{} users", claims.users);
    view.status = format!("Licensed until {until}");
    view.detail = match claims.offline {
        true => format!("{users} of {} users · Offline license, not checked online", claims.users),
        false => format!("{users} of {} users · last checked with releases.sovrain.app {}", claims.users, view.last_check),
    };
    view.valid_until = until;
    view.price = Price::license(u64::from(claims.users), claims.term_months);
    view.instance = claims.inst;
    view.licensed_users = claims.users.to_string();
}

fn get_license_url(check_url: &str, installation: &str, instance: &str) -> String {
    format!("{}/licenses?installation={}&instance={}", releases_origin(check_url), query_value(installation), query_value(instance))
}

fn query_value(text: &str) -> String {
    text.bytes()
        .map(|byte| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => (byte as char).to_string(),
            _ => format!("%{byte:02X}"),
        })
        .collect()
}

fn releases_origin(check_url: &str) -> String {
    let origin = check_url
        .split_once("://")
        .and_then(|(scheme, rest)| rest.split('/').next().filter(|host| !host.is_empty()).map(|host| format!("{scheme}://{host}")));
    origin.filter(|origin| origin.starts_with("http")).unwrap_or_else(|| "https://releases.sovrain.app".to_string())
}

fn describe_expired_license(view: &mut View, claims: crate::license::Claims, from: Option<crate::tenancy::Ts>, expired: crate::tenancy::Ts) {
    view.valid_from = date(&from.unwrap_or(claims.iat).to_string());
    view.valid_until = date(&expired.to_string());
    view.licensed = true;
    view.price = Price::license(u64::from(claims.users), claims.term_months);
    view.instance = claims.inst;
    view.licensed_users = claims.users.to_string();
}

fn expired_lines(variant: Variant, expired: crate::tenancy::Ts, locks: crate::tenancy::Ts, now: crate::tenancy::Ts) -> (String, String) {
    let days = days_left(locks, now);
    let detail = match variant {
        Variant::Cloud => format!("{days} days left to pay"),
        Variant::SelfHosted => format!("{days} days left to renew the license"),
    };
    (format!("Expired on {}", date(&expired.to_string())), detail)
}

fn date(text: &str) -> String {
    text.get(..10).unwrap_or(text).to_string()
}

fn date_time(text: &str) -> String {
    text.get(..16).unwrap_or(text).replace('T', " ")
}

async fn cloud_page(app: &AppState, org: &OrgCtx, page: Page, posted: Option<(details::Form, FormErrors)>, saved: bool) -> Result<Response, Error> {
    let gate = gate_of(app)?;
    let row = gate.row(app, org.slug()).await?;
    let billing = gate.billing(app, org.slug()).await?;
    let state = gate.state(app, org.slug()).await?;
    let stored = store::load(app, org.slug()).await?;
    let measured = store::periods(app, org.slug(), MEASUREMENTS_SHOWN).await?;
    let users = crate::web::seats::active_users(app, org.slug()).await?;
    let page = with_admin_nav(page, org, app.now()).await?;
    let (form, errors) = match posted {
        Some(posted) => posted,
        None => (stored.as_ref().map(|stored| details::Form::of(&stored.details)).unwrap_or_else(details::Form::blank), FormErrors::default()),
    };
    let mut facts = vec![("Plan".to_owned(), "Monthly subscription".to_owned()), ("Users".to_owned(), users.to_string())];
    let (headline, status, detail) = match state {
        LicenseState::Trial { ends, ready, .. } => {
            let days = (ends.epoch_second() - app.now().epoch_second() + 86_399) / 86_400;
            facts.push(("Trial ends".into(), date(&ends.to_string())));
            facts.push(("First period starts".into(), date(&ends.to_string())));
            facts.push(("First payment".into(), date(&ends.to_string())));
            let detail = if ready { "the subscription starts when the trial ends" } else { "add the billing details below before the trial ends" };
            ("Trial", format!("{days} days left"), detail.to_owned())
        }
        LicenseState::Active { until, .. } | LicenseState::Grace { locks: until, .. } => {
            if let Some(start) = service_start(&row, &billing) {
                let period = period_at(start, app.now());
                facts.push(("Current period".into(), format!("{} to {}", date(&period.starts_at.to_string()), date(&period.ends_at.to_string()))));
                facts.push(("Next payment".into(), date(&period.ends_at.to_string())));
            }
            match state {
                LicenseState::Grace { expired, .. } => {
                    let (status, detail) = expired_lines(Variant::Cloud, expired, until, app.now());
                    ("Expired", status, detail)
                }
                _ => ("Active", format!("Active until {}", date(&until.to_string())), "the subscription is running".to_owned()),
            }
        }
        LicenseState::Locked { reason } => ("Locked", locked_status(&reason), "add the billing details below to unlock the service".to_owned()),
    };
    let mut sorted = COUNTRIES.to_vec();
    sorted.sort_by_key(|&(_, name)| name.replace('Å', "A"));
    let countries = sorted.into_iter().map(|(code, name)| CountryOption { code, name, selected: code == form.country }).collect();
    let measurements = measured
        .iter()
        .map(|period| MeasurementRow { starts: date(&period.starts_at.to_string()), ends: date(&period.ends_at.to_string()), seats: period.seats })
        .collect();
    let cloud = CloudView { headline: headline.into(), status, detail, facts, form, errors, countries, measurements, price: Price::cloud(users) };
    render(&LicensePage { page, view: View::default(), cloud: Some(cloud), error: String::new(), saved })
}

fn locked_status(reason: &LockReason) -> String {
    match reason {
        LockReason::TrialEnded(at) => format!("Trial ended {}", date(&at.to_string())),
        LockReason::LicenseExpired(at) => format!("License expired {}", date(&at.to_string())),
        LockReason::Unpaid(at) => format!("Payment due {} not received", date(&at.to_string())),
        LockReason::Revoked => "License revoked".into(),
        LockReason::ClockMovedBack => "The server clock moved back".into(),
    }
}

const MEASUREMENTS_SHOWN: usize = 12;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tenancy::Ts;

    #[test]
    fn should_say_expired_with_days_left_to_pay_in_cloud_grace() {
        // given
        let expired = Ts::parse("2027-02-19T10:00:00Z").unwrap();
        let locks = Ts::parse("2027-03-05T10:00:00Z").unwrap();
        let now = Ts::parse("2027-02-21T10:00:00Z").unwrap();
        // when
        let (status, detail) = expired_lines(Variant::Cloud, expired, locks, now);
        // then
        assert_eq!(status, "Expired on 2027-02-19");
        assert_eq!(detail, "12 days left to pay");
    }

    #[test]
    fn should_encode_the_query_of_the_get_a_license_link() {
        // given
        let instance = "auth acme&x=1.example";
        // when
        let url = get_license_url("https://releases.sovrain.app/api/sovrain/license/check", "ins_0123456789abcdefghijKL", instance);
        // then
        assert_eq!(url, "https://releases.sovrain.app/licenses?installation=ins_0123456789abcdefghijKL&instance=auth%20acme%26x%3D1.example");
    }
}

use askama::Template;
use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::{get, post};
use serde::Deserialize;

use super::with_admin_nav;
use crate::agreements::{self, Agreement, Current, Recorded, Via};
use crate::domain::groups;
use crate::privacy::org_deletion::{self, Cancellation};
use crate::tenancy::Ts;
use crate::web::banner::TERMS_TO_ACCEPT;
use crate::web::journeys::BUSY;
use crate::web::page::{Page, filters};
use crate::web::{Admin, App, AppState, Error, Form, OrgCtx, redirect, render};

const PAGE: &str = "/admin/organization";
const TERMS_CHANGED: &str = "The Terms of Service changed while you were reading them. Read them again and confirm.";

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/admin/organization", get(show))
        .route("/admin/organization/delete", post(schedule))
        .route("/admin/organization/cancel", post(cancel))
        .route("/admin/organization/accept-terms", post(accept_terms))
}

#[derive(Template)]
#[template(path = "admin/organization.html")]
struct OrganizationPage {
    page: Page,
    slug: String,
    delete_after: Option<String>,
    error: Option<String>,
    terms: Terms,
}

#[derive(Default)]
struct Problems {
    deletion: Option<String>,
    terms: Option<String>,
}

struct Version {
    number: u32,
    href: String,
}

struct Accepted {
    terms: Version,
    dpa: Version,
    on: String,
}

struct Offer {
    terms: Version,
    dpa: Version,
}

struct Terms {
    accepted: Option<Accepted>,
    asked: bool,
    offer: Option<Offer>,
    error: Option<String>,
}

impl Terms {
    fn is_shown(&self) -> bool {
        self.accepted.is_some() || self.asked || self.error.is_some()
    }
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Confirmation {
    confirm: String,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Acceptance {
    accept_terms: String,
    terms_version: String,
    dpa_version: String,
}

impl Acceptance {
    fn is_for(&self, agreement: &Agreement) -> bool {
        let posted = match agreement.document.as_str() {
            "terms" => &self.terms_version,
            "dpa" => &self.dpa_version,
            _ => "",
        };
        posted.trim() == agreement.version.to_string()
    }
}

async fn show(org: OrgCtx, State(app): State<AppState>, Admin(session): Admin, page: Page) -> Result<Response, Error> {
    require_owner(&org, session.user.id).await?;
    page_with(&app, &org, page, Problems::default()).await
}

async fn schedule(
    org: OrgCtx,
    State(app): State<AppState>,
    Admin(session): Admin,
    page: Page,
    Form(form): Form<Confirmation>,
) -> Result<Response, Error> {
    require_owner(&org, session.user.id).await?;
    if form.confirm != org.slug() {
        let error = format!("Type {} exactly to confirm the deletion.", org.slug());
        return refused(&app, &org, page, deletion_problem(error)).await;
    }
    org_deletion::schedule(&app, &org, session.user.id, app.now()).await?;
    Ok(redirect(PAGE))
}

async fn cancel(
    org: OrgCtx,
    State(app): State<AppState>,
    Admin(session): Admin,
    page: Page,
) -> Result<Response, Error> {
    require_owner(&org, session.user.id).await?;
    match org_deletion::cancel(&app, org.slug(), app.now()).await? {
        Cancellation::UnderWay => {
            let error = format!(
                "The deletion of {} is already under way and can no longer be cancelled.",
                org.slug()
            );
            refused(&app, &org, page, deletion_problem(error)).await
        }
        Cancellation::Cancelled | Cancellation::NothingPending => Ok(redirect(PAGE)),
    }
}

async fn accept_terms(
    org: OrgCtx,
    State(app): State<AppState>,
    Admin(session): Admin,
    page: Page,
    Form(form): Form<Acceptance>,
) -> Result<Response, Error> {
    require_owner(&org, session.user.id).await?;
    let Some(current) = &app.agreements else {
        return Err(Error::not_found());
    };
    let accepted = match accepted_versions(current, &form, org.slug()).await {
        Ok(accepted) => accepted,
        Err(problem) => return refused(&app, &org, page, terms_problem(problem)).await,
    };
    let (slug, login, now) = (org.slug().to_string(), session.user.login.clone(), app.now());
    app.tenancy
        .node()
        .write(move |tx| agreements::record(tx, &slug, &accepted, &login, Via::Owner, now))
        .await?;
    Ok(redirect(PAGE))
}

async fn accepted_versions(current: &Current, form: &Acceptance, slug: &str) -> Result<Vec<Agreement>, &'static str> {
    if form.accept_terms != "on" {
        return Err(TERMS_TO_ACCEPT);
    }
    let matching = current
        .fetch_matching(|agreement| form.is_for(agreement))
        .await
        .map_err(|error| {
            tracing::warn!(
                "Accepting the terms in organization {slug} deferred, the current terms are unknown: {error:#}"
            );
            BUSY
        })?;
    matching.ok_or(TERMS_CHANGED)
}

fn deletion_problem(error: String) -> Problems {
    Problems {
        deletion: Some(error),
        ..Problems::default()
    }
}

fn terms_problem(error: &str) -> Problems {
    Problems {
        terms: Some(error.to_string()),
        ..Problems::default()
    }
}

async fn refused(app: &AppState, org: &OrgCtx, page: Page, problems: Problems) -> Result<Response, Error> {
    let mut response = page_with(app, org, page, problems).await?;
    *response.status_mut() = StatusCode::UNPROCESSABLE_ENTITY;
    Ok(response)
}

async fn require_owner(org: &OrgCtx, user_id: i64) -> Result<(), Error> {
    if org.read(move |db| groups::is_owner(db, user_id)).await? {
        return Ok(());
    }
    Err(Error::not_found())
}

async fn page_with(app: &AppState, org: &OrgCtx, page: Page, problems: Problems) -> Result<Response, Error> {
    let delete_after = org_deletion::pending(app, org.slug()).await?;
    let terms = terms_of(app, org.slug(), delete_after, problems.terms).await?;
    let page = with_admin_nav(page, org, app.now()).await?;
    render(&OrganizationPage {
        page,
        slug: org.slug().to_string(),
        delete_after: delete_after.map(crate::recovery::when),
        error: problems.deletion,
        terms,
    })
}

async fn terms_of(app: &App, slug: &str, delete_after: Option<Ts>, error: Option<String>) -> anyhow::Result<Terms> {
    let key = slug.to_string();
    let rows = app.tenancy.node().read(move |db| agreements::live(db, &key)).await?;
    let origin = app.cfg.signup_origin.as_deref();
    let asked = match &app.agreements {
        Some(current) if delete_after.is_none() => current.asks_owner(&rows).await,
        _ => false,
    };
    let offer = match (origin, &app.agreements) {
        (Some(origin), Some(current)) if asked => offer_of(origin, current, slug).await,
        _ => None,
    };
    Ok(Terms {
        accepted: origin.and_then(|origin| accepted_of(origin, &rows)),
        asked,
        offer,
        error,
    })
}

async fn offer_of(origin: &str, current: &Current, slug: &str) -> Option<Offer> {
    let fetched = match current.fetch().await {
        Ok(fetched) => fetched,
        Err(error) => {
            tracing::warn!("The terms form of organization {slug} cannot show the current terms: {error:#}");
            return None;
        }
    };
    let version = |document: &str| {
        let number = fetched.iter().find(|agreement| agreement.document == document)?.version;
        Some(Version {
            number,
            href: agreements::version_url(origin, document, number),
        })
    };
    Some(Offer {
        terms: version("terms")?,
        dpa: version("dpa")?,
    })
}

fn accepted_of(origin: &str, rows: &[Recorded]) -> Option<Accepted> {
    let (terms, dpa) = (agreements::latest(rows, "terms")?, agreements::latest(rows, "dpa")?);
    let version = |row: &Recorded| Version {
        number: row.version,
        href: agreements::version_url(origin, &row.document, row.version),
    };
    Some(Accepted {
        terms: version(terms),
        dpa: version(dpa),
        on: agreements::day(terms.accepted_at.max(dpa.accepted_at)),
    })
}

//! The "Dynamic client registration" card on the applications list: an admin opens registration by generating
//! the initial access token, replaces that token, or closes registration. On an application's page, an admin
//! takes a registered client's own token away. Every rule is in `oidc::registration`.

use askama::Template;
use axum::Router;
use axum::extract::{Path, State};
use axum::response::Response;
use axum::routing::post;

use crate::domain::accounts::{RequestMeta, SecurityEventType};
use crate::domain::{applications as apps, events};
use crate::oidc::registration;
use crate::web::{Admin, AppState, Error, Htmx, OrgCtx, hx_redirect, no_leak, redirect, render};

const LIST_PATH: &str = "/admin/applications";
const CHANGED: SecurityEventType = SecurityEventType::ClientRegistrationChanged;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/admin/client-registration/token", post(generate_token))
        .route("/admin/client-registration/close", post(close))
        .route("/admin/applications/{id}/oidc/detach-registration", post(detach))
}

/// `new_token` is set only in the answer to the call that generated it.
pub struct RegistrationCard {
    pub(super) open: bool,
    pub(super) endpoint: String,
    pub(super) new_token: Option<String>,
}

impl RegistrationCard {
    pub async fn load(app: &AppState, org: &OrgCtx) -> Result<RegistrationCard, Error> {
        Ok(RegistrationCard {
            open: org.read(registration::is_open).await?,
            endpoint: app.tenancy.org_url(org.slug(), registration::PATH).await?,
            new_token: None,
        })
    }
}

#[derive(Template)]
#[template(path = "admin/client-registration-region.html")]
struct RegistrationRegion {
    card: RegistrationCard,
}

/// The token lets its holder add applications to the organization, so it needs a recent sign-in. The answer
/// carries the only readable copy of it.
async fn generate_token(
    State(app): State<AppState>,
    Admin(session): Admin,
    org: OrgCtx,
    Htmx(htmx): Htmx,
    meta: RequestMeta,
) -> Result<Response, Error> {
    app.require_fresh(&session, LIST_PATH)?;
    let (admin_id, now) = (session.user.id, app.now());
    let token = org
        .write(move |tx| {
            let token = registration::open(tx, now)?;
            let (changed, detail) = (CHANGED, Some("registration token generated"));
            events::record(tx, admin_id, changed, detail, &meta, now)?;
            Ok(token)
        })
        .await?;
    if !htmx {
        return Ok(no_leak(redirect(LIST_PATH)));
    }
    let card = RegistrationCard {
        new_token: Some(token),
        ..RegistrationCard::load(&app, &org).await?
    };
    Ok(no_leak(render(&RegistrationRegion { card })?))
}

async fn close(
    State(app): State<AppState>,
    Admin(session): Admin,
    org: OrgCtx,
    Htmx(htmx): Htmx,
    meta: RequestMeta,
) -> Result<Response, Error> {
    let (admin_id, now) = (session.user.id, app.now());
    org.write(move |tx| {
        if !registration::close(tx)? {
            return Ok(());
        }
        events::record(tx, admin_id, CHANGED, Some("registration turned off"), &meta, now)
    })
    .await?;
    if !htmx {
        return Ok(redirect(LIST_PATH));
    }
    let card = RegistrationCard::load(&app, &org).await?;
    render(&RegistrationRegion { card })
}

async fn detach(
    State(app): State<AppState>,
    Admin(session): Admin,
    org: OrgCtx,
    Htmx(htmx): Htmx,
    meta: RequestMeta,
    Path(id): Path<i64>,
) -> Result<Response, Error> {
    let (admin_id, now) = (session.user.id, app.now());
    org.write(move |tx| {
        if !registration::detach(tx, id, now)? {
            return Ok(());
        }
        let name = apps::get(tx, id)?.name;
        let detail = format!("application {name}: its own token removed");
        events::record(tx, admin_id, CHANGED, Some(&detail), &meta, now)
    })
    .await?;
    let page = format!("{LIST_PATH}/{id}");
    Ok(if htmx { hx_redirect(&page) } else { redirect(&page) })
}

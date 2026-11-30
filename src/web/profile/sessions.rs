//! Sessions list and ending (Java SessionController).

use anyhow::Result;
use askama::Template;
use axum::extract::{Path, State};
use axum::response::Response;

use super::super::page::{Page, filters};
use super::super::{AppState, Error, Htmx, OrgCtx, SESSION_COOKIE, SignedIn, redirect, render};
use super::{with_cookie, with_nav};
use crate::domain::sessions;

// ---- /profile/session -------------------------------------------------------------------------------------------

#[derive(Template)]
#[template(path = "profile/session.html")]
struct SessionsPage {
    page: Page,
    sessions: Vec<sessions::SessionView>,
}

pub(super) async fn list_sessions(
    State(app): State<AppState>,
    org: OrgCtx,
    SignedIn(session): SignedIn,
    htmx: Htmx,
    page: Page,
) -> Result<Response, Error> {
    let (user_id, current, now) = (session.user.id, session.session_token_id, app.now());
    let sessions = org
        .read(move |db| sessions::list_sessions(db, user_id, current, now))
        .await?;
    render(&SessionsPage {
        page: with_nav(&org, page, htmx).await?,
        sessions,
    })
}

pub(super) async fn terminate_session(
    State(app): State<AppState>,
    org: OrgCtx,
    SignedIn(session): SignedIn,
    Path(id): Path<i64>,
) -> Result<Response, Error> {
    sessions::terminate(&org, session.user.id, id).await?;
    if id == session.session_token_id {
        return Ok(with_cookie(redirect("/login"), &SESSION_COOKIE.cleared(&app))?);
    }
    Ok(redirect("/profile/session"))
}

pub(super) async fn terminate_others(org: OrgCtx, SignedIn(session): SignedIn) -> Result<Response, Error> {
    sessions::terminate_others(&org, session.user.id, session.session_token_id).await?;
    Ok(redirect("/profile/session"))
}

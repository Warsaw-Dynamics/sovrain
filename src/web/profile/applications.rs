//! Connected applications (Java ConnectedApplicationsController).

use anyhow::Result;
use askama::Template;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use rusqlite::{Connection, params};

use super::super::page::{Page, filters};
use super::super::saml::{deliver_logout_request, idp_of, refused};
use super::super::{AppState, Error, Htmx, OrgCtx, SignedIn, oidc as web_oidc, redirect, render};
use super::with_nav;
use crate::domain::accounts::Session;
use crate::domain::applications::{self, AppKind};
use crate::oidc;
use crate::saml::{self, Leaving};
use crate::tenancy::{Ts, all, exec};

// ---- /profile/applications --------------------------------------------------------------------------------------

const LANDING: &str = "/profile/applications";

/// One application the person is connected to, whichever protocol it speaks.
struct Connection_ {
    application_id: i64,
    application_name: String,
    released: Option<String>,
    granted_at: Option<String>,
    open_sessions: i64,
}

impl Connection_ {
    fn released_list(&self) -> Vec<&str> {
        let lines = self.released.as_deref().unwrap_or_default().split('\n');
        lines.map(str::trim).filter(|value| !value.is_empty()).collect()
    }

    fn is_signed_in(&self) -> bool {
        self.open_sessions > 0
    }
}

/// OIDC by consent or an open session; sessions held as someone else (delegated rows) are not the person's.
const OIDC_CONNECTIONS: &str =
    "SELECT a.id, a.name, replace(COALESCE(c.scopes, o.scopes), ' ', char(10)), c.granted_at,
    (SELECT COUNT(*) FROM oidc_sessions s WHERE s.oidc_client_id = o.id AND s.user_id = ?1
       AND s.delegation_id IS NULL AND s.terminated_at IS NULL)
    FROM oidc_clients o JOIN applications a ON a.id = o.application_id
    LEFT JOIN oidc_consents c ON c.oidc_client_id = o.id AND c.user_id = ?1 AND c.acting_for_user_id IS NULL
    WHERE c.id IS NOT NULL OR EXISTS (SELECT 1 FROM oidc_sessions s WHERE s.oidc_client_id = o.id AND s.user_id = ?1
        AND s.delegation_id IS NULL AND s.terminated_at IS NULL)
    ORDER BY a.name";
const SAML_CONNECTIONS: &str = "SELECT a.id, a.name,
    (SELECT GROUP_CONCAT(m.saml_attribute_name, char(10)) FROM saml_attribute_mappings m
       JOIN saml_configs sc ON sc.id = m.saml_config_id WHERE sc.application_id = a.id),
    NULL, COUNT(*)
    FROM federated_sp_sessions f JOIN applications a ON a.id = f.application_id
    WHERE f.user_id = ?1 AND f.terminated_at IS NULL AND f.delegation_id IS NULL
    GROUP BY a.id, a.name ORDER BY a.name";

type ConnectionRow = (i64, String, Option<String>, Option<Ts>, i64);

/// Both protocols, merged and named alphabetically: the person has one list, not two.
fn connections_of(db: &Connection, user_id: i64) -> Result<Vec<Connection_>> {
    let mut rows = all::<ConnectionRow>(db, OIDC_CONNECTIONS, [user_id])?;
    rows.extend(all::<ConnectionRow>(db, SAML_CONNECTIONS, [user_id])?);
    rows.sort_by_key(|row| row.1.to_lowercase());
    Ok(rows
        .into_iter()
        .map(
            |(application_id, application_name, released, granted_at, open_sessions)| Connection_ {
                application_id,
                application_name,
                released,
                granted_at: granted_at.map(Ts::to_java_string),
                open_sessions,
            },
        )
        .collect())
}

#[derive(Template)]
#[template(path = "profile/applications.html")]
struct ApplicationsPage {
    page: Page,
    connections: Vec<Connection_>,
}

pub(super) async fn list_applications(
    org: OrgCtx,
    SignedIn(session): SignedIn,
    htmx: Htmx,
    page: Page,
) -> Result<Response, Error> {
    let user_id = session.user.id;
    let connections = org.read(move |db| connections_of(db, user_id)).await?;
    render(&ApplicationsPage {
        page: with_nav(&org, page, htmx).await?,
        connections,
    })
}

pub(super) async fn disconnect(
    State(app): State<AppState>,
    org: OrgCtx,
    SignedIn(session): SignedIn,
    page: Page,
    Path(application_id): Path<i64>,
) -> Result<Response, Error> {
    let found = org.read(move |db| applications::find_by_id(db, application_id)).await?;
    let Some(application) = found else {
        let message = format!("Unknown application: id={application_id}");
        return Err(Error::Status(StatusCode::NOT_FOUND, Some(message)));
    };
    match application.kind {
        AppKind::Oidc => disconnect_oidc(&app, &org, &session, (page, application_id)).await,
        _ => disconnect_saml(&app, &org, &session, (page, application_id)).await,
    }
}

/// Takes back the consent and every token and session of the person's own at this client, tells the
/// application by back-channel logout, and answers with the front-channel frames of THIS browser session
/// alone (they carry the application's own cookie: no page can speak for another machine's browser).
async fn disconnect_oidc(
    app: &AppState,
    org: &OrgCtx,
    session: &Session,
    (page, application_id): (Page, i64),
) -> Result<Response, Error> {
    let (user_id, now) = (session.user.id, app.now());
    let client_row_id = org
        .write(move |tx| Ok(oidc::client_for(tx, application_id, now)?.id))
        .await?;
    let provider = web_oidc::provider(app, &org.0).await?;
    // Read before disconnecting: afterwards the registry rows are closed and this returns nothing.
    let frames = web_oidc::frame_urls(&provider, session.session_token_id, Some(client_row_id)).await?;
    provider.run(move |p| p.disconnect(client_row_id, user_id, now)).await?;
    if frames.is_empty() {
        return Ok(redirect(LANDING));
    }
    web_oidc::disconnect_frames_response(page, frames, LANDING)
}

/// SAML has no consent to take back, so this is the sign-out and nothing else: single logout scoped to this
/// one application (unscoped it would sign the person out of every other one). One the IdP cannot reach still
/// gets its rows closed: no later logout would close them.
async fn disconnect_saml(
    app: &AppState,
    org: &OrgCtx,
    session: &Session,
    (page, application_id): (Page, i64),
) -> Result<Response, Error> {
    let (user_id, now) = (session.user.id, app.now());
    let idp = idp_of(app, org).await?;
    let leaving = Leaving::Application(application_id);
    match saml::begin_logout(&idp, user_id, leaving, Some(LANDING.into())).await {
        Ok(Some(delivery)) => return deliver_logout_request(page, delivery),
        Ok(None) => {}
        Err(error) => return refused(page, "Sign-in failed", error),
    }
    org.write(move |tx| close_saml_sessions(tx, application_id, user_id, now))
        .await?;
    Ok(redirect(LANDING))
}

fn close_saml_sessions(tx: &rusqlite::Transaction<'_>, application_id: i64, user_id: i64, now: Ts) -> Result<()> {
    exec(
        tx,
        "UPDATE federated_sp_sessions SET terminated_at = ?3
         WHERE user_id = ?1 AND application_id = ?2 AND terminated_at IS NULL AND delegation_id IS NULL",
        params![user_id, application_id, now],
    )?;
    Ok(())
}

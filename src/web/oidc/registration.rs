//! `/oidc/register`: OpenID Connect Dynamic Client Registration. Handlers read the bearer token and the body,
//! call `crate::oidc::registration` and answer in JSON; every decision is there.

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Query, State};
use axum::http::StatusCode;
use axum::http::header::{self, HeaderMap};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;

use super::super::{AppState, Error, OrgCtx, no_leak};
use crate::domain::hooks::EndedBy;
use crate::domain::{applications, refusal_of};
use crate::oidc::bearer_token;
use crate::oidc::registration::{self, Refused};

pub fn routes() -> Router<AppState> {
    let calls = post(register).get(read).delete(unregister);
    Router::new().route(
        registration::PATH,
        calls.layer(DefaultBodyLimit::max(registration::MAX_REQUEST_BYTES)),
    )
}

/// One path for all three calls, the client named in the query: the CSRF exemption is by exact path.
#[derive(Deserialize)]
struct ClientQuery {
    #[serde(default)]
    client_id: String,
}

fn bearer(headers: &HeaderMap) -> Option<String> {
    let authorization = headers.get(header::AUTHORIZATION).and_then(|value| value.to_str().ok());
    bearer_token(authorization).map(String::from)
}

fn refusal(refused: &Refused) -> Response {
    let body = Json(json!({"error": refused.code(), "error_description": refused.to_string()}));
    match refused {
        Refused::Closed => (StatusCode::NOT_FOUND, body).into_response(),
        Refused::InvalidToken => (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Bearer error=\"invalid_token\"")],
            body,
        )
            .into_response(),
        Refused::InvalidRedirectUri(_) | Refused::InvalidClientMetadata(_) => {
            (StatusCode::BAD_REQUEST, body).into_response()
        }
    }
}

/// `no_leak` on refusals too: the request that drew one carried a token.
fn answer(outcome: anyhow::Result<Response>) -> Result<Response, Error> {
    match outcome {
        Ok(response) => Ok(no_leak(response)),
        Err(error) => match error.downcast::<Refused>() {
            Ok(refused) => Ok(no_leak(refusal(&refused))),
            Err(failure) => Err(failure.into()),
        },
    }
}

async fn register(
    State(app): State<AppState>,
    org: Option<OrgCtx>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, Error> {
    let Some(org) = org else {
        return Ok(StatusCode::NOT_FOUND.into_response());
    };
    let issuer = app.tenancy.org_url(org.slug(), "").await?;
    let (bearer, now) = (bearer(&headers), app.now());
    let registered = org
        .write(move |tx| registration::register(tx, bearer.as_deref(), &body, &issuer, now))
        .await;
    if let Ok(client) = &registered {
        let client_id = client["client_id"].as_str().unwrap_or_default();
        tracing::info!("OIDC client registered: org={} client_id={client_id}", org.slug());
    }
    answer(registered.map(|client| (StatusCode::CREATED, Json(client)).into_response()))
}

async fn read(
    State(app): State<AppState>,
    org: Option<OrgCtx>,
    headers: HeaderMap,
    Query(query): Query<ClientQuery>,
) -> Result<Response, Error> {
    let Some(org) = org else {
        return Ok(StatusCode::NOT_FOUND.into_response());
    };
    let (issuer, bearer) = (app.tenancy.org_url(org.slug(), "").await?, bearer(&headers));
    let found = org
        .read(move |db| registration::read(db, bearer.as_deref(), &query.client_id, &issuer))
        .await;
    answer(found.map(|client| Json(client).into_response()))
}

async fn unregister(
    org: Option<OrgCtx>,
    headers: HeaderMap,
    Query(query): Query<ClientQuery>,
) -> Result<Response, Error> {
    let Some(org) = org else {
        return Ok(StatusCode::NOT_FOUND.into_response());
    };
    let (bearer, client_id) = (bearer(&headers), query.client_id.clone());
    let application = org
        .read(move |db| registration::application_to_unregister(db, bearer.as_deref(), &query.client_id))
        .await;
    let removed = match application {
        // Gone between the check and the removal: a second call with the same token won the race.
        Ok(id) => applications::delete(&org, id, EndedBy::System)
            .await
            .map_err(|error| match refusal_of(&error) {
                Some(_) => Refused::InvalidToken.into(),
                None => error,
            }),
        Err(refused) => Err(refused),
    };
    if removed.is_ok() {
        tracing::info!("OIDC client unregistered: org={} client_id={client_id}", org.slug());
    }
    answer(removed.map(|()| StatusCode::NO_CONTENT.into_response()))
}

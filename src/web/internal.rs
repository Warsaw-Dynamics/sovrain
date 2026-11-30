//! Mesh-only endpoints between nodes: org creation on behalf of the landing node and the list of slugs living
//! here (`/internal/orgs`), and a region telling the landing node that an org is gone (`/internal/slugs`).
//! paas publishes the plain port on the node's WireGuard address only; these handlers additionally answer 404
//! to any source address that is not a known peer, judged by the socket address alone, never a forwarded header.
//!
//! Java: web/internal/**.

use std::collections::HashMap;

use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get};
use axum::{Json, Router};
use serde_json::json;

use super::{AppState, Edge, Error};
use crate::node::{self, INTERNAL_ORGS, INTERNAL_SLUGS, INTERNAL_STATS, RegistrationError, RegistrationRequest};
use crate::rules;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route(INTERNAL_ORGS, get(list).post(create))
        .route(INTERNAL_SLUGS, delete(release))
        .route(INTERNAL_STATS, get(stats))
}

/// Who is calling, as far as the mesh guard cares.
struct Caller<'a> {
    region: Option<&'a str>,
    landing_node: bool,
}

fn mesh_caller<'a>(app: &AppState, identity: &'a node::Identity, edge: &Edge) -> Caller<'a> {
    Caller {
        region: if app.cfg.selfhost { None } else { identity.region_of_address(&edge.remote_addr) },
        landing_node: identity.landing,
    }
}

rules! {
    /// `/internal/orgs`: only a node of this deployment.
    fn from_a_peer(caller: &Caller<'_>) -> Result<(), Error> {
        socket_address_is_a_peer: caller.region.is_some() => Error::not_found(),
    }
}

rules! {
    /// `/internal/slugs`: only a node of this deployment, and only the landing node answers.
    fn peer_asking_the_landing_node(caller: &Caller<'_>) -> Result<(), Error> {
        socket_address_is_a_peer: caller.region.is_some() => Error::not_found(),
        this_is_the_landing_node: caller.landing_node     => Error::not_found(),
    }
}

async fn list(State(app): State<AppState>, edge: Edge) -> Result<Response, Error> {
    let identity = app.nodes.current()?;
    from_a_peer(&mesh_caller(&app, &identity, &edge))?;
    Ok(Json(app.tenancy.list_slugs()?).into_response())
}

async fn create(State(app): State<AppState>, edge: Edge, body: String) -> Result<Response, Error> {
    let identity = app.nodes.current()?;
    from_a_peer(&mesh_caller(&app, &identity, &edge))?;
    let request: RegistrationRequest =
        serde_json::from_str(&body).map_err(|_| Error::status(StatusCode::BAD_REQUEST))?;
    let slug = request.slug.clone();
    let refusal = |status: StatusCode, error: String| (status, Json(json!({ "error": error })));
    Ok(match node::register_locally(&app, request).await {
        Ok(outcome) => (StatusCode::CREATED, Json(outcome)).into_response(),
        Err(RegistrationError::SlugTaken(_)) => {
            refusal(StatusCode::CONFLICT, format!("slug taken: {slug}")).into_response()
        }
        Err(RegistrationError::Invalid(message)) => refusal(StatusCode::BAD_REQUEST, message).into_response(),
        Err(other) => return Err(Error::Internal(other.into())),
    })
}

async fn release(
    State(app): State<AppState>,
    edge: Edge,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Response, Error> {
    let slug = query.get("slug").ok_or(Error::status(StatusCode::BAD_REQUEST))?;
    let identity = app.nodes.current()?;
    let caller = mesh_caller(&app, &identity, &edge);
    peer_asking_the_landing_node(&caller)?;
    node::release_slug_for(&app, slug, caller.region.unwrap_or_default()).await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

async fn stats(State(app): State<AppState>, edge: Edge, Query(query): Query<HashMap<String, String>>) -> Result<Response, Error> {
    let identity = app.nodes.current()?;
    from_a_peer(&mesh_caller(&app, &identity, &edge))?;
    let day = |name: &str| query.get(name).and_then(|text| text.parse::<jiff::civil::Date>().ok()).ok_or(Error::status(StatusCode::BAD_REQUEST));
    let (from, to) = (day("from")?, day("to")?);
    Ok(Json(crate::stats::node_stats(&app, from, to).await?).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn should_take_no_loopback_caller_for_a_peer_where_a_peers_file_names_the_nodes() {
        // given: this node calling its own plain listener, as a server-side request forgery would
        let lines = [
            "idp eu-1 10.8.0.11 idp,region:eu,landing",
            "idp us-1 10.8.0.12 idp,region:us",
        ];
        let identity = node::Identity::from_peers("idp", "eu-1", &lines).unwrap();
        let callers = ["127.0.0.1", "::1", "::ffff:127.0.0.1", "10.8.0.12"];
        // when
        let admitted = callers.map(|address| {
            let caller = Caller {
                region: identity.region_of_address(address),
                landing_node: identity.landing,
            };
            from_a_peer(&caller).is_ok() || peer_asking_the_landing_node(&caller).is_ok()
        });
        // then
        assert_eq!(admitted, [false, false, false, true]);
    }

    #[test]
    fn should_check_the_mesh_guard_in_javas_order() {
        // given
        let stranger_on_a_region_node = Caller {
            region: None,
            landing_node: false,
        };
        // when
        let refused = peer_asking_the_landing_node(&stranger_on_a_region_node);
        // then
        assert!(refused.is_err());
        assert_eq!(from_a_peer::RULES, ["socket_address_is_a_peer"]);
        assert_eq!(
            peer_asking_the_landing_node::RULES,
            ["socket_address_is_a_peer", "this_is_the_landing_node"]
        );
    }
}

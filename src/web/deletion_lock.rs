use askama::Template;
use axum::extract::{MatchedPath, Request, State};
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

use super::license_lock::{end_session, organization_of, wants_html, with_cleared_session};
use crate::privacy::org_deletion;
use crate::tenancy::Ts;
use crate::web::AppState;

const ORGANIZATION_PAGE: &str = "/admin/organization";
const OWNER_ROUTES: [&str; 5] = [
    ORGANIZATION_PAGE,
    "/admin/organization/delete",
    "/admin/organization/cancel",
    "/admin/backup",
    "/admin/backup/export",
];

#[derive(Template)]
#[template(path = "organization-deleting.html")]
struct Deleting {
    slug: String,
    delete_after: String,
}

pub async fn lock(State(app): State<AppState>, request: Request, next: Next) -> Response {
    let host = super::request_host(&request);
    let Some(slug) = organization_of(&app, &host).await else {
        return next.run(request).await;
    };
    let delete_after = match org_deletion::pending(&app, &slug).await {
        Ok(Some(delete_after)) => delete_after,
        Ok(None) => return next.run(request).await,
        Err(error) => {
            tracing::error!("reading the pending deletion of organization {slug} failed: {error:#}");
            return next.run(request).await;
        }
    };
    let method = request.method().clone();
    if (method == Method::GET || method == Method::HEAD)
        && let Some(asset) = super::assets::respond(request.uri().path(), request.headers(), method == Method::HEAD)
    {
        return asset;
    }
    let owner = is_owner(&app, &slug, request.headers()).await;
    let ended = if owner {
        None
    } else {
        end_session(&app, &slug, request.headers()).await
    };
    let response = if is_open(&request, owner) {
        next.run(request).await
    } else if wants_html(&request) && method == Method::GET && owner {
        super::redirect(ORGANIZATION_PAGE)
    } else if wants_html(&request) {
        page(slug, delete_after)
    } else {
        let refusal = serde_json::json!({ "error": "organization_deletion_pending" });
        (StatusCode::SERVICE_UNAVAILABLE, axum::Json(refusal)).into_response()
    };
    with_cleared_session(response, ended)
}

fn is_open(request: &Request, owner: bool) -> bool {
    let Some(route) = request.extensions().get::<MatchedPath>().map(MatchedPath::as_str) else {
        return false;
    };
    let signing_in = route == "/ready" || super::is_under(route, "/login") || super::is_under(route, "/logout");
    signing_in || (owner && OWNER_ROUTES.contains(&route))
}

async fn is_owner(app: &AppState, slug: &str, headers: &HeaderMap) -> bool {
    match super::signed_in_owner(app, slug, headers).await {
        Ok(owner) => owner,
        Err(error) => {
            tracing::error!("checking the session of organization {slug} pending deletion failed: {error:#}");
            false
        }
    }
}

fn page(slug: String, delete_after: Ts) -> Response {
    let page = Deleting {
        slug,
        delete_after: crate::recovery::when(delete_after),
    };
    let status = StatusCode::SERVICE_UNAVAILABLE;
    match page.render() {
        Ok(html) => (
            status,
            [
                (header::CONTENT_TYPE, "text/html; charset=utf-8"),
                (header::CACHE_CONTROL, "no-store"),
            ],
            html,
        )
            .into_response(),
        Err(_) => status.into_response(),
    }
}

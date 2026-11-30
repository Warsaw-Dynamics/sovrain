//! An admin uploading or removing another user's photo on the user's page (Java web/account/PhotoController).

use axum::Router;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::post;

use super::users::{Extras, Params, detail_page, with_status};
use crate::domain::avatars;
use crate::web::avatars::save_upload;
use crate::web::page::Page;
use crate::web::{Admin, AppState, Error, OrgCtx, redirect};

pub fn routes() -> Router<AppState> {
    Router::new()
        // The chain caps the body at `LARGE_FORMS`; axum's own 2 MB cap would cut a photo of exactly 2 MB.
        .route("/admin/users/{id}/photo", post(upload).layer(DefaultBodyLimit::disable()))
        .route("/admin/users/{id}/photo/remove", post(remove))
}

async fn upload(
    org: OrgCtx,
    State(app): State<AppState>,
    Admin(session): Admin,
    page: Page,
    Path(id): Path<i64>,
    params: Params,
) -> Result<Response, Error> {
    existing(&org, id).await?;
    match save_upload(&app, &org, id, &params).await? {
        Ok(()) => Ok(redirect(&format!("/admin/users/{id}"))),
        Err(problem) => with_status(
            StatusCode::BAD_REQUEST,
            detail_page(&app, &org, page, session.user.id, id, Extras::error(problem)).await,
        ),
    }
}

async fn remove(org: OrgCtx, _admin: Admin, Path(id): Path<i64>) -> Result<Response, Error> {
    existing(&org, id).await?;
    org.write(move |tx| avatars::remove_photo(tx, id)).await?;
    Ok(redirect(&format!("/admin/users/{id}")))
}

async fn existing(org: &OrgCtx, id: i64) -> Result<(), Error> {
    match org.read(move |db| avatars::path(db, id)).await? {
        Some(_) => Ok(()),
        None => Err(Error::not_found()),
    }
}

//! Avatars (Java web/account/AvatarController and the GETs of PhotoController). Public, like a profile picture
//! anywhere: apps fetch `picture` without a session.

use std::sync::LazyLock;

use axum::Router;
use axum::extract::Path;
use axum::http::header;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use tokio::sync::Semaphore;

use super::admin::users::Params;
use super::{Admin, AppState, Error, OrgCtx, SignedIn, redirect};
use crate::domain::accounts;
use crate::domain::avatars::{self, AvatarStyle, photo};

// An SVG opened directly would otherwise run its scripts on the org's own origin.
const SANDBOX: &str = "sandbox; default-src 'none'; style-src 'unsafe-inline'";
const FOREVER: &str = "public, max-age=31536000, immutable";
const A_DAY: &str = "public, max-age=86400";

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/avatars/me", get(mine))
        .route("/avatars/{file}", get(avatar))
        .route("/admin/users/{id}/avatar", get(users_avatar))
}

async fn avatar(org: OrgCtx, Path(file): Path<String>) -> Result<Response, Error> {
    if let Some(photo_id) = file.strip_suffix(".jpg").filter(|id| avatars::is_photo_id(id)) {
        let photo_id = photo_id.to_string();
        let jpeg = org.read(move |db| avatars::photo(db, &photo_id)).await?;
        return found(jpeg, "image/jpeg");
    }
    if let Some(name) = file.strip_suffix(".svg") {
        let Some((seed, style)) = name
            .rsplit_once('-')
            .filter(|(seed, _)| is_seed(seed))
            .and_then(|(seed, slug)| Some((seed.to_string(), AvatarStyle::from_slug(slug)?)))
        else {
            return Err(Error::not_found());
        };
        let svg = avatars::svg(&seed, style);
        let svg = match org.read(move |db| avatars::initials(db, &seed)).await? {
            Some(initials) if !initials.is_empty() => avatars::with_initials(&svg, &initials),
            _ => svg,
        };
        let mut response = found(Some(svg.into_bytes()), "image/svg+xml")?;
        // The initials follow the user's name under the same URL.
        response.headers_mut().insert(header::CACHE_CONTROL, header::HeaderValue::from_static(A_DAY));
        return Ok(response);
    }
    // `/avatars/<sub>`: the picture a user has now, for apps that keep a copy of it (Rust only).
    if !is_seed(&file) {
        return Err(Error::not_found());
    }
    let user = org.read(move |db| accounts::find_by_external_id(db, &file)).await?;
    redirect_to_avatar(&org, user.ok_or_else(Error::not_found)?.id).await
}

/// Java's `[A-Za-z0-9_.@:-]{1,128}`: any external id, and nothing a URL or the SVG would need to escape.
fn is_seed(seed: &str) -> bool {
    (1..=128).contains(&seed.len())
        && seed.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.@:-".contains(&b))
}

fn found(body: Option<Vec<u8>>, content_type: &'static str) -> Result<Response, Error> {
    let bytes = body.ok_or_else(Error::not_found)?;
    let headers = [
        (header::CONTENT_TYPE, content_type),
        (header::CONTENT_SECURITY_POLICY, SANDBOX),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::CACHE_CONTROL, FOREVER),
    ];
    Ok((headers, bytes).into_response())
}

// The header links this, so it needs no avatar data of its own; the target is cached for a year, so the hop
// must not be. Under the public /avatars/ prefix, so there may be no one signed in.
async fn mine(org: OrgCtx, session: Option<SignedIn>) -> Result<Response, Error> {
    let session = session.ok_or_else(Error::not_found)?;
    redirect_to_avatar(&org, session.user.id).await
}

async fn users_avatar(org: OrgCtx, _admin: Admin, Path(id): Path<i64>) -> Result<Response, Error> {
    redirect_to_avatar(&org, id).await
}

static DECODES: LazyLock<Semaphore> = LazyLock::new(|| Semaphore::new(2));

pub(super) async fn save_upload(
    app: &AppState,
    org: &OrgCtx,
    user_id: i64,
    params: &Params,
) -> Result<Result<(), String>, Error> {
    let upload = params.file("photo").map(|file| file.bytes.clone()).unwrap_or_default();
    let _permit = DECODES.acquire().await.map_err(|e| anyhow::anyhow!("photo decoding is closed: {e}"))?;
    let decoded = tokio::task::spawn_blocking(move || photo::to_avatar(&upload))
        .await
        .map_err(|e| anyhow::anyhow!("decoding the photo of user {user_id} failed: {e}"))?;
    let jpeg = match decoded {
        Ok(jpeg) => jpeg,
        Err(problem) => return Ok(Err(problem)),
    };
    let now = app.now();
    org.write(move |tx| avatars::save_photo(tx, user_id, &jpeg, now)).await?;
    Ok(Ok(()))
}

async fn redirect_to_avatar(org: &OrgCtx, user_id: i64) -> Result<Response, Error> {
    let path = org.read(move |db| avatars::path(db, user_id)).await?;
    let mut response = redirect(&path.ok_or_else(Error::not_found)?);
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, header::HeaderValue::from_static("private, no-cache"));
    Ok(response)
}

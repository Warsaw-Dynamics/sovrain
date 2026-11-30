//! Password manager pages and `/vault/api/*` (Java web/vault/**): thin adapters over `crate::vault`. CBOR in
//! and out for the page's own scripts, a session cookie and the CSRF header like every other authenticated
//! page (the chain checked both). Ids travel in bodies and query strings, so every route is a literal path.
//! Refusals are `{"message": ...}` JSON, which the page shows; the status says what kind.

use std::collections::HashMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use askama::Template;
use axum::Router;
use axum::body::{Body, Bytes, HttpBody};
use axum::extract::{DefaultBodyLimit, Query, State};
use axum::http::header::{self, HeaderMap};
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};

use super::page::{Page, filters};
use super::{AppState, Error, OrgCtx, SignedIn, no_leak, render};
use crate::domain::accounts::RequestMeta;
use crate::mail::{self, MailType};
use crate::vault::{self, BlobSha256, BlobStore, Fetch, Refusal, Wire};

const CBOR: &str = "application/cbor";
const OCTET_STREAM: &str = "application/octet-stream";
/// Java had no bound on a command; these follow from what the vault's own checks let each one carry.
/// A reference, a wrap, a pin, a set-up: a few signed values of some 3.5 kB each.
const COMMAND_LIMIT: usize = 64 * 1024;
/// The sealed layout may be 256 KiB.
const LAYOUT_LIMIT: usize = 512 * 1024;
/// A version (272 KiB) with up to 2000 shares (8 kB each) and 2000 signed grants (3.5 kB each).
const ROWS_LIMIT: usize = 32 * 1024 * 1024;
/// A rotation: every list above at once, and the layout.
const ROTATE_LIMIT: usize = 64 * 1024 * 1024;
const BLOB_CHUNK: usize = 64 * 1024;
/// How long an upload may send nothing before it is given up, in milliseconds (Tomcat's connection timeout).
/// A static so that a test can shorten it.
pub static UPLOAD_IDLE_MILLIS: AtomicU64 = AtomicU64::new(20_000);
/// Uploads one organization may have under way: each holds a blocking thread and the org's shared swap guard.
pub const UPLOADS_PER_ORG: usize = 8;

pub fn routes() -> Router<AppState> {
    let api = Router::new()
        .route("/me", get(me))
        .route("/setup", post(setup))
        .route("/wraps/fetch", post(fetch_wrap))
        .route("/wraps/failed", post(unlock_failed))
        .route("/wraps/add", post(add_wrap))
        .route("/wraps/remove", post(remove_wrap))
        .route("/directory", get(directory))
        .route("/pins", get(pins))
        .route("/pins/add", post(add_pin))
        .route("/pins/remove", post(remove_pin))
        .route("/folders", get(folders))
        .route(
            "/folders/save",
            post(save_folders).layer(DefaultBodyLimit::max(LAYOUT_LIMIT)),
        )
        .route("/entries", get(entries))
        .route("/entry", get(entry))
        .route("/entry/body", get(body))
        .route("/entries/save", post(save).layer(DefaultBodyLimit::max(ROWS_LIMIT)))
        .route(
            "/entries/access",
            post(change_access).layer(DefaultBodyLimit::max(ROWS_LIMIT)),
        )
        .route("/shares/add", post(add_shares).layer(DefaultBodyLimit::max(ROWS_LIMIT)))
        .route("/shares/consume", post(consume))
        .route("/rotation", get(rotation))
        .route("/rotate", post(rotate).layer(DefaultBodyLimit::max(ROTATE_LIMIT)))
        .route("/blobs/upload", post(upload_blob))
        .route("/blobs/download", get(download_blob))
        .layer(DefaultBodyLimit::max(COMMAND_LIMIT));
    Router::new()
        .route("/vault", get(page))
        .route("/vault/notices", get(notices))
        .nest("/vault/api", api)
}

#[derive(Template)]
#[template(path = "vault/app.html")]
struct VaultApp {
    page: Page,
}

#[derive(Template)]
#[template(path = "vault/notices.html")]
struct VaultNotices {
    page: Page,
}

/// The password manager's single page; its scripts do everything else through the API.
async fn page(_: SignedIn, page: Page) -> Result<Response, Error> {
    render(&VaultApp { page }).map(no_leak)
}

/// Credits and licences of the third-party code, artwork and data the password manager uses.
async fn notices(_: SignedIn, page: Page) -> Result<Response, Error> {
    render(&VaultNotices { page })
}

// ---- answers ----------------------------------------------------------------------------------------------------

fn refused(refusal: &Refusal) -> Response {
    let status = match refusal {
        Refusal::Malformed(_) => StatusCode::BAD_REQUEST,
        Refusal::Conflict(_) => StatusCode::CONFLICT,
        Refusal::Forbidden(_) => StatusCode::FORBIDDEN,
        Refusal::NotFound(_) => StatusCode::NOT_FOUND,
    };
    let body = serde_json::json!({ "message": refusal.to_string() }).to_string();
    (status, [(header::CONTENT_TYPE, "application/json")], body).into_response()
}

/// A refusal is an answer; anything else is the chain's 500.
fn answer(result: anyhow::Result<Response>) -> Result<Response, Error> {
    result.or_else(|error| match error.downcast_ref::<Refusal>() {
        Some(refusal) => Ok(refused(refusal)),
        None => Err(error.into()),
    })
}

fn cbor<T: Wire>(view: T) -> Response {
    ([(header::CONTENT_TYPE, CBOR)], vault::encode(&view)).into_response()
}

/// A command stores and answers nothing: 200 with an empty body, which the page reads as null.
fn done(result: anyhow::Result<()>) -> Result<Response, Error> {
    answer(result.map(|()| StatusCode::OK.into_response()))
}

fn has_content_type(headers: &HeaderMap, wanted: &str) -> bool {
    let sent = headers.get(header::CONTENT_TYPE).and_then(|value| value.to_str().ok());
    sent.is_some_and(|sent| sent.to_ascii_lowercase().starts_with(wanted))
}

/// The command a body carries, decoded on the blocking pool: megabytes of CBOR are not an async worker's work.
async fn command<T: Wire + Send + 'static>(headers: &HeaderMap, body: Bytes) -> Result<T, Box<Response>> {
    if !has_content_type(headers, CBOR) {
        return Err(Box::new(StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response()));
    }
    match tokio::task::spawn_blocking(move || vault::decode(&body)).await {
        Ok(decoded) => decoded.map_err(|refusal| Box::new(refused(&refusal))),
        Err(error) => Err(Box::new(Error::from(anyhow::Error::from(error)).into_response())),
    }
}

fn parameter<'a>(query: &'a HashMap<String, String>, name: &str) -> Result<&'a str, Error> {
    let found = query.get(name).map(String::as_str);
    found.ok_or(Error::Status(StatusCode::BAD_REQUEST, None))
}

// ---- reads ------------------------------------------------------------------------------------------------------

async fn me(State(app): State<AppState>, org: OrgCtx, SignedIn(session): SignedIn) -> Result<Response, Error> {
    let (user_id, now) = (session.user.id, app.now());
    answer(org.read(move |db| vault::me(db, user_id, now)).await.map(cbor)).map(no_leak)
}

async fn directory(org: OrgCtx, _: SignedIn) -> Result<Response, Error> {
    answer(org.read(vault::directory).await.map(cbor))
}

async fn pins(org: OrgCtx, SignedIn(session): SignedIn) -> Result<Response, Error> {
    let user_id = session.user.id;
    answer(org.read(move |db| vault::pins(db, user_id)).await.map(cbor))
}

async fn folders(org: OrgCtx, SignedIn(session): SignedIn) -> Result<Response, Error> {
    let user_id = session.user.id;
    let layout = org.read(move |db| vault::folder_layout(db, user_id)).await;
    answer(layout.map(|layout| layout.map_or(StatusCode::OK.into_response(), cbor))).map(no_leak)
}

async fn entries(org: OrgCtx, SignedIn(session): SignedIn) -> Result<Response, Error> {
    let user_id = session.user.id;
    answer(org.read(move |db| vault::list(db, user_id)).await.map(cbor)).map(no_leak)
}

async fn entry(
    org: OrgCtx,
    SignedIn(session): SignedIn,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Response, Error> {
    let (user_id, entry_id) = (session.user.id, parameter(&query, "id")?.to_string());
    answer(
        org.read(move |db| vault::detail(db, user_id, &entry_id))
            .await
            .map(cbor),
    )
    .map(no_leak)
}

async fn body(
    org: OrgCtx,
    SignedIn(session): SignedIn,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Response, Error> {
    let (user_id, entry_id) = (session.user.id, parameter(&query, "id")?.to_string());
    let version: i64 = parameter(&query, "version")?
        .parse()
        .map_err(|_| Error::status(StatusCode::BAD_REQUEST))?;
    answer(
        org.read(move |db| vault::body(db, user_id, &entry_id, version))
            .await
            .map(cbor),
    )
    .map(no_leak)
}

async fn rotation(org: OrgCtx, SignedIn(session): SignedIn) -> Result<Response, Error> {
    let user_id = session.user.id;
    answer(
        org.read(move |db| vault::rotation_material(db, user_id))
            .await
            .map(cbor),
    )
    .map(no_leak)
}

// ---- commands ---------------------------------------------------------------------------------------------------

/// A command handler: decode the CBOR body, run the vault function in one write transaction, answer empty.
macro_rules! command_handler {
    ($name:ident, $command:ty, $work:expr) => {
        async fn $name(
            State(app): State<AppState>,
            org: OrgCtx,
            SignedIn(session): SignedIn,
            headers: HeaderMap,
            body: Bytes,
        ) -> Result<Response, Error> {
            let command: $command = match command(&headers, body).await {
                Ok(command) => command,
                Err(response) => return Ok(*response),
            };
            let (user_id, now) = (session.user.id, app.now());
            done(org.write(move |tx| ($work)(tx, user_id, &command, now)).await)
        }
    };
}

command_handler!(setup, vault::Setup, vault::setup);
command_handler!(add_wrap, vault::AddWrap, vault::add_wrap);
command_handler!(remove_wrap, vault::WrapRef, |tx, user_id, wrap, _| {
    vault::remove_wrap(tx, user_id, wrap)
});
command_handler!(add_pin, vault::Pin, vault::add_pin);
command_handler!(remove_pin, vault::PeerRef, |tx, user_id, peer, _| {
    vault::remove_pin(tx, user_id, peer)
});
command_handler!(save_folders, vault::SaveFolderLayout, vault::save_folder_layout);
command_handler!(change_access, vault::ChangeAccess, vault::change_access);
command_handler!(add_shares, vault::AddShares, vault::add_shares);
command_handler!(consume, vault::Consume, vault::consume);
command_handler!(rotate, vault::Rotate, vault::rotate);

async fn save(
    State(app): State<AppState>,
    org: OrgCtx,
    SignedIn(session): SignedIn,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, Error> {
    let save: vault::Save = match command(&headers, body).await {
        Ok(save) => save,
        Err(response) => return Ok(*response),
    };
    let (user_id, now) = (session.user.id, app.now());
    let blobs = app.tenancy.blobs_dir(org.slug())?;
    done(org.write(move |tx| vault::save(tx, &blobs, user_id, &save, now)).await)
}

async fn fetch_wrap(
    State(app): State<AppState>,
    org: OrgCtx,
    SignedIn(session): SignedIn,
    meta: RequestMeta,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, Error> {
    let wrap: vault::WrapRef = match command(&headers, body).await {
        Ok(wrap) => wrap,
        Err(response) => return Ok(*response),
    };
    let (user_id, now, asked) = (session.user.id, app.now(), meta.clone());
    let fetched = org
        .write(move |tx| {
            vault::fetch_wrap(
                tx,
                &Fetch {
                    user_id,
                    wrap_id: &wrap.wrap_id,
                    meta: &asked,
                },
                now,
            )
        })
        .await;
    if let Ok(wrap) = &fetched
        && vault::is_recovery(wrap)
    {
        notify_recovery_fetch(&app, &org, &session.user, &meta).await;
    }
    answer(fetched.map(cbor)).map(no_leak)
}

/// Tells the owner by mail, at their verified address only; a mail that cannot go never fails the fetch.
async fn notify_recovery_fetch(app: &AppState, org: &OrgCtx, user: &crate::domain::accounts::User, meta: &RequestMeta) {
    let (Some((_, address)), Some(_)) = (&user.email, user.email_verified_at) else {
        return;
    };
    let (title, message) = vault::recovery_fetch_notice(&user.login, meta);
    let params = [("title", title), ("message", message.as_str())];
    if let Err(error) = mail::send(app, org, MailType::Notification, address, &params).await {
        tracing::warn!("recovery fetch notice to {} could not be sent: {error:#}", user.login);
    }
}

async fn unlock_failed(
    State(app): State<AppState>,
    org: OrgCtx,
    SignedIn(session): SignedIn,
    meta: RequestMeta,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, Error> {
    let wrap: vault::WrapRef = match command(&headers, body).await {
        Ok(wrap) => wrap,
        Err(response) => return Ok(*response),
    };
    let (user_id, now) = (session.user.id, app.now());
    let recorded = org.write(move |tx| {
        vault::record_unlock_failure(
            tx,
            &Fetch {
                user_id,
                wrap_id: &wrap.wrap_id,
                meta: &meta,
            },
            now,
        )
    });
    done(recorded.await)
}

// ---- blobs ------------------------------------------------------------------------------------------------------

/// The request body as the blocking reader the store hashes and writes from.
struct BodyReader {
    chunks: mpsc::Receiver<std::io::Result<Bytes>>,
    current: Bytes,
}

impl Read for BodyReader {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        while self.current.is_empty() {
            match self.chunks.blocking_recv() {
                Some(chunk) => self.current = chunk?,
                None => return Ok(0),
            }
        }
        let taken = self.current.split_to(buffer.len().min(self.current.len()));
        buffer[..taken.len()].copy_from_slice(&taken);
        Ok(taken.len())
    }
}

/// Feeds the body to the reader chunk by chunk; stops when the store stopped reading. False when the client
/// sent nothing for `idle`: the reader is then told, so the store gives up and removes its temporary file.
async fn pump(mut body: Body, chunks: mpsc::Sender<std::io::Result<Bytes>>, idle: Duration) -> bool {
    loop {
        let next = std::future::poll_fn(|cx| Pin::new(&mut body).poll_frame(cx));
        let chunk = match tokio::time::timeout(idle, next).await {
            Ok(None) => return true,
            Ok(Some(Ok(frame))) => match frame.into_data() {
                Ok(data) => Ok(data),
                Err(_trailers) => continue,
            },
            Ok(Some(Err(error))) => Err(std::io::Error::other(error)),
            Err(_idle) => {
                let stalled = std::io::Error::from(std::io::ErrorKind::TimedOut);
                let _ = chunks.send(Err(stalled)).await;
                return false;
            }
        };
        if chunks.send(chunk).await.is_err() {
            return true;
        }
    }
}

/// A place among the org's uploads under way, or none when it has `UPLOADS_PER_ORG` already. An org is named
/// by its blob directory, so two deployments in one process (tests) do not meet.
fn upload_slot(blobs: &Path) -> Option<OwnedSemaphorePermit> {
    static SLOTS: LazyLock<Mutex<HashMap<PathBuf, Arc<Semaphore>>>> = LazyLock::new(Mutex::default);
    let mut slots = SLOTS.lock().expect("upload slots lock");
    let slot = slots
        .entry(blobs.to_path_buf())
        .or_insert_with(|| Arc::new(Semaphore::new(UPLOADS_PER_ORG)));
    slot.clone().try_acquire_owned().ok()
}

/// An encrypted blob, named by the SHA-256 of these bytes, for the version the caller saves next.
async fn upload_blob(
    State(app): State<AppState>,
    org: OrgCtx,
    SignedIn(session): SignedIn,
    Query(query): Query<HashMap<String, String>>,
    headers: HeaderMap,
    body: Body,
) -> Result<Response, Error> {
    if !has_content_type(&headers, OCTET_STREAM) {
        return Err(Error::status(StatusCode::UNSUPPORTED_MEDIA_TYPE));
    }
    let sha256 = match BlobSha256::of_hex(Some(parameter(&query, "sha256")?)) {
        Ok(sha256) => sha256,
        Err(refusal) => return Ok(refused(&refusal)),
    };
    let user_id = session.user.id;
    if let Err(error) = org.read(move |db| vault::require_vault(db, user_id)).await {
        return answer(Err(error));
    }
    let declared = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok()?.parse().ok());
    let blobs = app.tenancy.blobs_dir(org.slug())?;
    let Some(_slot) = upload_slot(&blobs) else {
        return Err(Error::status(StatusCode::TOO_MANY_REQUESTS));
    };
    let store = BlobStore::new(blobs, vault::configured_limits()?);
    let (sender, chunks) = mpsc::channel(4);
    let reader = BodyReader {
        chunks,
        current: Bytes::new(),
    };
    let storing = tokio::task::spawn_blocking(move || store.upload(&sha256, declared.unwrap_or(-1), reader));
    let idle = Duration::from_millis(UPLOAD_IDLE_MILLIS.load(Ordering::Relaxed));
    let arrived = pump(body, sender, idle).await;
    let stored = storing.await.map_err(anyhow::Error::from);
    if !arrived {
        return Err(Error::status(StatusCode::REQUEST_TIMEOUT));
    }
    done(stored.and_then(|stored| stored))
}

/// A stored blob as a response body, read on a blocking thread.
struct FileBody(mpsc::Receiver<std::io::Result<Bytes>>);

impl HttpBody for FileBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, std::io::Error>>> {
        let chunk = self.0.poll_recv(cx);
        chunk.map(|chunk| chunk.map(|chunk| chunk.map(http_body::Frame::data)))
    }
}

fn send_file(mut file: std::fs::File, chunks: mpsc::Sender<std::io::Result<Bytes>>) {
    let mut buffer = vec![0u8; BLOB_CHUNK];
    loop {
        let chunk = match file.read(&mut buffer) {
            Ok(0) => return,
            Ok(read) => Ok(Bytes::copy_from_slice(&buffer[..read])),
            Err(error) => Err(error),
        };
        let failed = chunk.is_err();
        if chunks.blocking_send(chunk).is_err() || failed {
            return;
        }
    }
}

/// The ciphertext of a blob some entry the caller may read references; the client checks its hash.
async fn download_blob(
    State(app): State<AppState>,
    org: OrgCtx,
    SignedIn(session): SignedIn,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Response, Error> {
    let sha256 = match BlobSha256::of_hex(Some(parameter(&query, "sha256")?)) {
        Ok(sha256) => sha256,
        Err(refusal) => return Ok(refused(&refusal)),
    };
    let user_id = session.user.id;
    let readable = org.read(move |db| vault::may_read_blob(db, &sha256, user_id)).await?;
    let store = BlobStore::new(app.tenancy.blobs_dir(org.slug())?, vault::configured_limits()?);
    let (size, file) = match store.download(&sha256, readable) {
        Ok(found) => found,
        Err(error) => return answer(Err(error)),
    };
    let (sender, chunks) = mpsc::channel(4);
    tokio::task::spawn_blocking(move || send_file(file, sender));
    let headers = [
        (header::CONTENT_TYPE, HeaderValue::from_static(OCTET_STREAM)),
        (header::CONTENT_LENGTH, HeaderValue::from(size)),
        (header::CACHE_CONTROL, HeaderValue::from_static("private, no-store")),
        (header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff")),
    ];
    Ok((headers, Body::new(FileBody(chunks))).into_response())
}

//! The Backup page (Java web/admin/{BackupAdminController, ExportForm, ImportForm}): export the organization,
//! or replace it with a backup. Admins export; only owners import. The decisions are in `crate::backup`.

use askama::Template;
use axum::Router;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};

use super::users::Params;
use super::with_admin_nav;
use crate::backup::{self, Asker, Encryption, Imported, Rejected, Upload, age};
use crate::domain::accounts::Session;
use crate::domain::groups;
use crate::web::page::{Page, filters};
use crate::web::{Admin, AppState, Error, OrgCtx, SESSION_COOKIE, redirect, render};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/admin/backup", get(show))
        .route("/admin/backup/export", post(export))
        .route("/admin/backup/import-key", post(rotate_import_key))
        .route("/admin/backup/import", post(import).layer(DefaultBodyLimit::disable()))
}

struct EventView {
    occurred_at: String,
    action: &'static str,
    actor: String,
    encrypted: bool,
    recipient: String,
    bundle_version: i64,
}

#[derive(Default)]
struct Problems {
    export: Vec<String>,
    import: Vec<String>,
    /// The recipient typed into the export form, echoed back.
    recipient: String,
}

#[derive(Template)]
#[template(path = "admin/backup.html")]
struct BackupPage {
    page: Page,
    slug: String,
    /// (age recipient, expiry); present for owners only.
    import_key: Option<(String, String)>,
    events: Vec<EventView>,
    problems: Problems,
}

#[derive(Template)]
#[template(path = "admin/backup-imported.html")]
struct ImportedPage {
    page: Page,
    imported: Imported,
}

async fn is_owner(org: &OrgCtx, session: &Session) -> Result<bool, Error> {
    let user_id = session.user.id;
    Ok(org.read(move |db| groups::is_owner(db, user_id)).await?)
}

async fn page_with(
    app: &AppState,
    org: &OrgCtx,
    session: &Session,
    (page, problems): (Page, Problems),
) -> Result<Response, Error> {
    let (keys, now) = (app.tenancy.keys().clone(), app.now());
    let import_key = if is_owner(org, session).await? {
        let key = org.write(move |tx| backup::current_import_key(tx, &keys, now)).await?;
        Some((key.recipient, key.expires_at.to_java_string()))
    } else {
        None
    };
    let events = org.read(backup::recent_events).await?;
    let view = |event: backup::Event| EventView {
        occurred_at: event.occurred_at.to_java_string(),
        action: if event.kind == "EXPORT" { "Export" } else { "Import" },
        actor: event.actor,
        encrypted: event.encrypted,
        recipient: event.recipient.unwrap_or_else(|| "import key".to_string()),
        bundle_version: event.bundle_version,
    };
    render(&BackupPage {
        page: with_admin_nav(page, org, now).await?,
        slug: org.slug().to_string(),
        import_key,
        events: events.into_iter().map(view).collect(),
        problems,
    })
}

async fn show(org: OrgCtx, State(app): State<AppState>, Admin(session): Admin, page: Page) -> Result<Response, Error> {
    page_with(&app, &org, &session, (page, Problems::default())).await
}

/// What the user has to fix, or the failure that is ours.
fn problems_of(error: anyhow::Error) -> Result<Vec<String>, Error> {
    error
        .downcast::<Rejected>()
        .map(|rejected| rejected.0)
        .map_err(Error::Internal)
}

fn asker(session: &Session, params: &Params) -> Asker {
    Asker {
        user_id: session.user.id,
        login: session.user.login.clone(),
        password: params.get("password").map(str::to_string),
    }
}

/// `encryption` is AGE or NONE; a ticked checkbox posts a value.
fn encryption_of(params: &Params) -> Result<Encryption, Rejected> {
    if params.get("encryption") == Some("NONE") {
        return Ok(Encryption::Plaintext {
            acknowledged: params.get("acknowledgePlaintext").is_some(),
        });
    }
    age::Recipient::parse(params.text("recipient")).map(Encryption::ToRecipient)
}

/// The download on success; the page with the problems otherwise.
async fn export(
    org: OrgCtx,
    State(app): State<AppState>,
    Admin(session): Admin,
    page: Page,
    params: Params,
) -> Result<Response, Error> {
    let exported = match encryption_of(&params) {
        Ok(encryption) => {
            let asker = asker(&session, &params);
            backup::export(&app.tenancy, &org, asker, encryption, app.now()).await
        }
        Err(rejected) => Err(rejected.into()),
    };
    match exported {
        Ok(file) => Ok((
            [
                (header::CONTENT_TYPE, "application/octet-stream".to_string()),
                (
                    header::CONTENT_DISPOSITION,
                    format!("attachment; filename=\"{}\"", file.file_name),
                ),
                (header::CACHE_CONTROL, "no-store".to_string()),
            ],
            file.content,
        )
            .into_response()),
        Err(error) => {
            let problems = Problems {
                export: problems_of(error)?,
                recipient: params.text("recipient").to_string(),
                ..Problems::default()
            };
            page_with(&app, &org, &session, (page, problems)).await
        }
    }
}

async fn rotate_import_key(org: OrgCtx, State(app): State<AppState>, Admin(session): Admin) -> Result<Response, Error> {
    if is_owner(&org, &session).await? {
        let (keys, now) = (app.tenancy.keys().clone(), app.now());
        org.write(move |tx| backup::rotate_import_key(tx, &keys, now)).await?;
    }
    Ok(redirect("/admin/backup"))
}

async fn import(
    org: OrgCtx,
    State(app): State<AppState>,
    Admin(session): Admin,
    mut page: Page,
    mut params: Params,
) -> Result<Response, Error> {
    let part = params.files.iter().position(|file| file.field == "bundle");
    let Some(bundle) = part.map(|at| params.files.swap_remove(at)) else {
        return Err(Error::status(StatusCode::BAD_REQUEST));
    };
    let upload = Upload {
        confirm_slug: params.get("confirmSlug").map(str::to_string),
        file: bundle.bytes,
        seats: crate::web::seats::for_import(&app, org.slug()),
    };
    let asker = asker(&session, &params);
    match backup::import_into(&app.tenancy, &org, asker, upload, app.now()).await {
        Ok(imported) => {
            page.org_name = Some(org.slug().to_string());
            // Everyone's session belonged to the replaced database; this one is cleared right away.
            let cleared = [(header::SET_COOKIE, SESSION_COOKIE.cleared(&app))];
            Ok((cleared, render(&ImportedPage { page, imported })?).into_response())
        }
        Err(error) => {
            let problems = Problems {
                import: problems_of(error)?,
                ..Problems::default()
            };
            page_with(&app, &org, &session, (page, problems)).await
        }
    }
}

//! The SCIM administration UI: the connection routes of the application form and the Options, Attribute
//! mapping, Scope and Activity tabs, with their htmx regions and pickers. All decisions are in `crate::scim`;
//! this file reads the request, calls it on the blocking pool and renders `scim_views`.
//! Java: web/admin/ScimAdminController, and the SCIM routes of ApplicationsAdminController.
//!
//! The application detail page embeds the tab with [`load_tab`] and [`scim_tab`], and reads the message of a
//! rejected test with [`Flash::read`].

use std::collections::HashMap;
use std::sync::Arc;

use anyhow::anyhow;
use askama::Template;
use axum::Router;
use axum::extract::{FromRequest, FromRequestParts, Path, Request};
use axum::http::StatusCode;
use axum::http::header::{HeaderMap, HeaderValue, SET_COOKIE};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use super::scim_views::{self as views, ActivityQuery, ActivityView, MappingView, ScopeView, UserRow};
use crate::domain::{Refusal, Switch, refusal_of};
use crate::scim::{
    self, Connection, ConnectionEdits, Deprov, Mapping, MappingUpdate, Options, ReconcileOutcome, Scim, ScopeEntry,
    ScopeUpdate, SpLink, UsernameSource,
};
use crate::tenancy::{OrgHandle, Ts};
use crate::web::page::filters;
use crate::web::{Admin, AppState, CookieSpec, Error, Htmx, OrgCtx, parse_urlencoded, redirect, render, toast};

pub fn routes() -> Router<AppState> {
    let on = |path: &str| format!("/admin/applications/{{id}}/scim{path}");
    Router::new()
        .route(&on("/provisioning"), post(save_provisioning))
        .route(&on("/enabled"), post(save_enabled))
        .route(&on("/url"), post(save_url))
        .route(&on("/token"), post(save_token))
        .route(&on("/test"), post(test_connection))
        .route(&on("/test-user"), post(test_with_user))
        .route(&on("/options"), post(save_options))
        .route(&on("/mapping/preview"), post(preview_mapping))
        .route(&on("/mapping/apply"), post(apply_mapping))
        .route(&on("/scope"), get(scope))
        .route(&on("/scope/preview"), post(preview_scope))
        .route(&on("/scope/apply"), post(apply_scope))
        .route(&on("/activity"), get(activity))
        .route(&on("/activity/batch"), get(batch_jobs))
        .route(&on("/activity/batch/retry"), post(retry_batch))
        .route(&on("/activity/batch/cancel"), post(cancel_batch))
        .route(&on("/jobs/{jobId}/retry"), post(retry_job))
        .route(&on("/jobs/{jobId}/cancel"), post(cancel_job))
        .route(&on("/jobs/retry-all"), post(retry_all))
        .route(&on("/reconcile"), post(reconcile))
        .route(&on("/force-sync"), post(force_sync))
        .route(&on("/drift/remove"), post(remove_drift_entry))
        .route(&on("/subject-state"), post(subject_state))
        .route(&on("/lookup"), post(lookup))
        .route(&on("/sp-groups"), get(sp_groups))
        .route(&on("/groups/{groupId}"), get(group_peek))
        .route(&on("/sp-groups/{spGroupId}"), get(sp_group_details))
}

// ---- the request -----------------------------------------------------------------------------------------------

/// Form and query parameters in one list, query first, as a servlet container merges them.
struct Params(Vec<(String, String)>);

impl Params {
    fn text(&self, name: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }

    fn list(&self, name: &str) -> Vec<&str> {
        self.0
            .iter()
            .filter(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
            .collect()
    }

    /// A parameter that must read as `T` when present (Spring answers 400 otherwise).
    fn parsed<T: std::str::FromStr>(&self, name: &str) -> Result<Option<T>, Error> {
        self.text(name)
            .map(|raw| raw.trim().parse().map_err(|_| Error::status(StatusCode::BAD_REQUEST)))
            .transpose()
    }

    fn instant(&self, name: &str) -> Result<Ts, Error> {
        let raw = self.text(name).ok_or_else(|| Error::status(StatusCode::BAD_REQUEST))?;
        Ts::parse(raw).map_err(|_| Error::status(StatusCode::BAD_REQUEST))
    }

    fn activity_query(&self, page: Option<i32>) -> Result<ActivityQuery, Error> {
        Ok(ActivityQuery {
            filter: self.text("filter").unwrap_or("all").to_string(),
            q: self.text("q").map(str::to_string),
            page: page.or(self.parsed("page")?).unwrap_or(1),
        })
    }
}

/// Everything a SCIM admin route starts from: an admin of this org, the application id, the parameters.
struct Call {
    app: AppState,
    org: OrgCtx,
    hx: bool,
    id: i64,
    path: HashMap<String, String>,
    params: Params,
}

impl FromRequest<AppState> for Call {
    type Rejection = Error;

    async fn from_request(request: Request, app: &AppState) -> Result<Call, Error> {
        let bad = || Error::status(StatusCode::BAD_REQUEST);
        let (mut parts, body) = request.into_parts();
        Admin::from_request_parts(&mut parts, app).await?;
        let org = OrgCtx::from_request_parts(&mut parts, app).await?;
        let Htmx(hx) = Htmx::from_request_parts(&mut parts, app).await?;
        let Path(path) = Path::<HashMap<String, String>>::from_request_parts(&mut parts, app)
            .await
            .map_err(|_| bad())?;
        let id = path.get("id").and_then(|id| id.parse().ok()).ok_or_else(bad)?;
        let body = axum::body::to_bytes(body, 8 << 20).await.map_err(|_| bad())?;
        let mut pairs = parse_urlencoded(parts.uri.query().unwrap_or("").as_bytes());
        pairs.extend(parse_urlencoded(&body));
        Ok(Call {
            app: app.clone(),
            org,
            hx,
            id,
            path,
            params: Params(pairs),
        })
    }
}

/// A rejected request is a toast for htmx and the error page otherwise (422; 404 for a missing row).
fn refused(error: anyhow::Error) -> Error {
    match refusal_of(&error) {
        Some(Refusal::NotFound(message)) => Error::Rejected(StatusCode::NOT_FOUND, message.clone()),
        Some(refusal) => Error::Rejected(StatusCode::UNPROCESSABLE_ENTITY, refusal.message().to_string()),
        None => Error::Internal(error),
    }
}

fn rejected<T>(message: impl Into<String>) -> Result<T, Error> {
    Err(Error::Rejected(StatusCode::UNPROCESSABLE_ENTITY, message.into()))
}

/// SCIM for this request's org: the shared SP client and the app's clock.
pub fn scim_for(app: &AppState, org: &OrgHandle) -> Scim {
    let clock = app.clone();
    Scim::new(&app.tenancy, org, &app.sp_client, Arc::new(move || clock.now()))
}

impl Call {
    fn scim(&self) -> Scim {
        scim_for(&self.app, &self.org)
    }

    /// Runs `work` on the blocking pool, where `crate::scim` may wait for SQLite and the SP.
    async fn run<T: Send + 'static>(
        &self,
        work: impl FnOnce(&Scim) -> anyhow::Result<T> + Send + 'static,
    ) -> Result<T, Error> {
        let scim = self.scim();
        scim::blocking(move || work(&scim)).await.map_err(refused)
    }

    /// The connection, created on first use (Java `ensureConnection`).
    async fn connection(&self) -> Result<Connection, Error> {
        let id = self.id;
        self.run(move |scim| scim.ensure_connection(id)).await
    }

    fn base(&self) -> String {
        format!("/admin/applications/{}/scim", self.id)
    }

    fn path_id(&self, name: &str) -> Result<i64, Error> {
        self.path
            .get(name)
            .and_then(|id| id.parse().ok())
            .ok_or_else(|| Error::status(StatusCode::BAD_REQUEST))
    }

    fn user_picked(&self) -> Result<i64, Error> {
        match self.params.parsed::<i64>("user")? {
            Some(id) => Ok(id),
            None => rejected("Pick a user first"),
        }
    }

    /// Autosaved fields answer 204; a plain form post goes back to the page.
    fn saved(&self) -> Response {
        if self.hx {
            return StatusCode::NO_CONTENT.into_response();
        }
        redirect(&format!("/admin/applications/{}", self.id))
    }

    /// Changes the shape of the page, so htmx reloads it whole.
    fn refreshed(&self) -> Response {
        if self.hx {
            return ([("hx-refresh", "true")], StatusCode::NO_CONTENT).into_response();
        }
        self.saved()
    }

    fn tab_redirect(&self, tab: &str) -> Response {
        redirect(&format!("/admin/applications/{}#{tab}", self.id))
    }

    /// The Activity region, re-read after the action: Reconcile, Force sync and a run that hits a 401 all
    /// write to the connection, and the caller's copy would show the state they were meant to change.
    async fn activity_region(&self, query: ActivityQuery, trigger: String) -> Result<Response, Error> {
        if !self.hx {
            return Ok(triggered(self.tab_redirect("prov-activity"), trigger));
        }
        let (base, connection) = (self.base(), self.connection().await?);
        let view = self
            .run(move |scim| scim.read(|db| views::activity_view(db, &base, &connection, &query)))
            .await?;
        Ok(triggered(render(&ActivityRegion { view })?, trigger))
    }
}

fn triggered(mut response: Response, toast: String) -> Response {
    if let Ok(value) = HeaderValue::from_str(&toast)
        && !toast.is_empty()
    {
        response.headers_mut().insert("hx-trigger", value);
    }
    response
}

fn queued_text(queued: usize) -> String {
    match queued {
        0 => "Saved — no operations to send".into(),
        n => format!("{n} operation(s) queued — they run after the 3-minute cancel window"),
    }
}

fn plural_job(count: usize, some: &str, none: &str) -> String {
    if count > 0 {
        format!("{count} {some}")
    } else {
        none.to_string()
    }
}

// ---- connection: the application form -------------------------------------------------------------------------

fn switch(call: &Call, field: &str) -> Switch {
    Switch::from(call.params.text(field).is_some())
}

async fn save_provisioning(call: Call) -> Result<Response, Error> {
    let (id, switch) = (call.id, switch(&call, "provisioning"));
    call.run(move |scim| scim.set_provisioning(id, switch)).await?;
    Ok(call.refreshed())
}

async fn save_enabled(call: Call) -> Result<Response, Error> {
    let (id, switch) = (call.id, switch(&call, "scim_enabled"));
    call.run(move |scim| scim.set_enabled(id, switch)).await?;
    Ok(call.saved())
}

async fn save_url(call: Call) -> Result<Response, Error> {
    let Some(url) = call.params.text("base_url").map(str::to_string) else {
        return Err(Error::status(StatusCode::BAD_REQUEST));
    };
    let id = call.id;
    call.run(move |scim| scim.save_base_url(id, &url)).await?;
    Ok(call.saved())
}

async fn save_token(call: Call) -> Result<Response, Error> {
    let (id, token) = (call.id, call.params.text("token").unwrap_or_default().to_string());
    call.run(move |scim| scim.save_token(id, &token)).await?;
    Ok(call.saved())
}

fn edits(call: &Call) -> ConnectionEdits {
    let field = |name: &str| call.params.text(name).map(str::to_string);
    ConnectionEdits {
        base_url: field("base_url"),
        token: field("token"),
    }
}

async fn test_connection(call: Call) -> Result<Response, Error> {
    let (id, edits) = (call.id, edits(&call));
    let typed_url = edits.base_url.clone();
    let outcome = call.run(move |scim| scim.test_connection(id, &edits)).await.map(drop);
    after_test(&call, outcome, typed_url)
}

async fn test_with_user(call: Call) -> Result<Response, Error> {
    let (id, edits) = (call.id, edits(&call));
    let typed_url = edits.base_url.clone();
    let outcome = call.run(move |scim| scim.test_with_user(id, &edits)).await.map(drop);
    after_test(&call, outcome, typed_url)
}

/// A rejected test reports on the Connection tab and keeps the typed URL; the error page would lose it.
fn after_test(call: &Call, outcome: Result<(), Error>, typed_url: Option<String>) -> Result<Response, Error> {
    let mut response = call.tab_redirect("prov-conn");
    match outcome {
        Ok(()) => {}
        Err(Error::Rejected(StatusCode::UNPROCESSABLE_ENTITY, message)) => {
            let cookie = Flash {
                error: Some(message),
                typed_url,
            }
            .cookie(&call.app);
            response
                .headers_mut()
                .append(SET_COOKIE, HeaderValue::from_str(&cookie).map_err(|e| anyhow!("{e}"))?);
        }
        Err(other) => return Err(other),
    }
    Ok(response)
}

/// What a rejected test leaves for the next page view (Spring's flash attributes `scimTestError`,
/// `scimTypedUrl`), carried by a short-lived cookie.
#[derive(Default)]
pub struct Flash {
    pub error: Option<String>,
    pub typed_url: Option<String>,
}

const FLASH_COOKIE: CookieSpec = CookieSpec {
    name: "idp_scim_flash",
    path: "/admin/applications",
    same_site: "Strict",
};
const FLASH_MAX_URL: usize = 1500;

impl Flash {
    fn cookie(&self, app: &AppState) -> String {
        let url = self
            .typed_url
            .as_deref()
            .map(|url| url.chars().take(FLASH_MAX_URL).collect::<String>());
        let packed = serde_json::json!({ "e": self.error, "u": url }).to_string();
        FLASH_COOKIE.set(&URL_SAFE_NO_PAD.encode(packed), 60, app)
    }

    /// The flash the request carries, if any. The page answers with [`Flash::cleared`] so it shows once.
    pub fn read(headers: &HeaderMap) -> Flash {
        let packed = FLASH_COOKIE
            .read_single(headers)
            .and_then(|v| URL_SAFE_NO_PAD.decode(v).ok());
        let json: serde_json::Value = packed
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default();
        let text = |key: &str| json[key].as_str().map(str::to_string);
        Flash {
            error: text("e"),
            typed_url: text("u"),
        }
    }

    pub fn cleared(app: &AppState) -> String {
        FLASH_COOKIE.cleared(app)
    }
}

// ---- options, mapping ------------------------------------------------------------------------------------------

async fn save_options(call: Call) -> Result<Response, Error> {
    let deprov = call.params.text("deprov").unwrap_or("DEACTIVATE");
    let deprov = Deprov::parse(deprov).ok_or_else(|| Error::status(StatusCode::BAD_REQUEST))?;
    let options = Options {
        create_users: call.params.text("scim_op_create").is_some(),
        update_users: call.params.text("scim_op_update").is_some(),
        deactivate_users: call.params.text("scim_op_deactivate").is_some(),
        deprov_behavior: deprov,
    };
    let connection = call.connection().await?;
    call.run(move |scim| scim.update_options(connection.id, options))
        .await?;
    Ok(call.saved())
}

/// The two row inputs arrive as parallel lists; a browser that drops one of a pair would silently pair the
/// wrong values, so the whole submit is rejected instead of guessing.
fn mapping_update(params: &Params) -> Result<MappingUpdate, Error> {
    let source = params.text("username_source").unwrap_or("EMAIL");
    let source = UsernameSource::parse(source).ok_or_else(|| Error::status(StatusCode::BAD_REQUEST))?;
    let (attributes, paths) = (params.list("mapping_source"), params.list("scim_path"));
    if attributes.len() != paths.len() {
        return rejected(format!(
            "Mapping form is inconsistent: {} attribute(s) against {} path(s)",
            attributes.len(),
            paths.len()
        ));
    }
    let mappings = attributes
        .iter()
        .zip(&paths)
        // A row left blank on both sides is an untouched template clone, not an error.
        .filter(|(attribute, path)| !(crate::web::page::is_blank(attribute) && crate::web::page::is_blank(path)))
        .map(|(attribute, path)| Mapping {
            idp_attribute: attribute.trim().into(),
            scim_path: path.trim().into(),
        })
        .collect();
    Ok(MappingUpdate {
        username_source: source,
        mappings,
    })
}

async fn preview_mapping(call: Call) -> Result<Response, Error> {
    let update = mapping_update(&call.params)?;
    let connection = call.connection().await?;
    let (id, enabled) = (connection.id, connection.enabled);
    let impact = call.run(move |scim| scim.preview_mapping(id, &update)).await?;
    render(&MappingImpactPage {
        impact: views::MappingImpactView::of(&impact),
        application_id: call.id,
        enabled,
    })
}

async fn apply_mapping(call: Call) -> Result<Response, Error> {
    let update = mapping_update(&call.params)?;
    let connection = call.connection().await?;
    let queued = call
        .run(move |scim| scim.update_mapping(connection.id, &update))
        .await?;
    let trigger = toast::info("Mapping saved", &queued_text(queued));
    if !call.hx {
        return Ok(triggered(call.tab_redirect("prov-mapping"), trigger));
    }
    let (base, connection) = (call.base(), call.connection().await?);
    let view = call
        .run(move |scim| scim.read(|db| views::mapping_view(db, &base, &connection)))
        .await?;
    Ok(triggered(render(&MappingRegion { view })?, trigger))
}

// ---- scope -----------------------------------------------------------------------------------------------------

fn parse_ids(values: Vec<&str>) -> Result<Vec<i64>, Error> {
    let mut ids: Vec<i64> = Vec::new();
    for value in values.into_iter().map(str::trim).filter(|value| !value.is_empty()) {
        let Ok(id) = value.parse() else {
            return rejected(format!("Not an id: {value}"));
        };
        if !ids.contains(&id) {
            ids.push(id);
        }
    }
    Ok(ids)
}

fn scope_update(params: &Params) -> Result<ScopeUpdate, Error> {
    let mut groups = Vec::new();
    for group_id in parse_ids(params.list("group_ids"))? {
        let sync = params.text(&format!("sync_{group_id}")) == Some("group");
        let target = params.text(&format!("sp_target_{group_id}"));
        let link = target
            .and_then(|t| t.strip_prefix("sp:"))
            .map(|external_id| {
                SpLink::new(external_id, params.text(&format!("sp_label_{group_id}"))).map_err(|r| refused(r.into()))
            })
            .transpose()?;
        let name = if link.is_some() { None } else { typed_name(target)? };
        let entry = if sync {
            ScopeEntry::synced(group_id, name.as_deref(), link)
        } else {
            Ok(ScopeEntry::members_only(group_id))
        };
        groups.push(entry.map_err(|r| refused(r.into()))?);
    }
    Ok(ScopeUpdate {
        everyone: params.text("scope") == Some("everyone"),
        groups,
        user_ids: parse_ids(params.list("user_ids"))?,
        accepted_sp_group_ids: parse_ids(params.list("accept_sp_name"))?,
    })
}

fn typed_name(target: Option<&str>) -> Result<Option<String>, Error> {
    match target {
        None => Ok(None),
        Some(target) if crate::web::page::is_blank(target) => Ok(None),
        Some(target) => match target.strip_prefix("name:") {
            Some(name) => Ok(Some(name.to_string())),
            None => rejected(format!("Unreadable SP group choice: {target}")),
        },
    }
}

async fn scope_region(call: &Call) -> Result<Response, Error> {
    if !call.hx {
        return Ok(call.tab_redirect("prov-scope"));
    }
    let (id, base) = (call.id, call.base());
    let view = call
        .run(move |scim| existing_view(scim, id, |db, c, now| views::scope_view(db, &base, c, now)))
        .await?;
    render(&ScopeRegion { view })
}

/// The view of an existing connection (Java `existingConnection`: a missing one is a 404).
fn existing_view<T>(
    scim: &Scim,
    application_id: i64,
    build: impl FnOnce(&rusqlite::Connection, &Connection, Ts) -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    let connection = existing(scim, application_id)?;
    let now = scim.now();
    scim.read(|db| build(db, &connection, now))
}

fn existing(scim: &Scim, application_id: i64) -> anyhow::Result<Connection> {
    scim.find_connection(application_id)?
        .ok_or_else(|| Refusal::NotFound(format!("No SCIM connection for application: id={application_id}")).into())
}

async fn scope(call: Call) -> Result<Response, Error> {
    scope_region(&call).await
}

async fn preview_scope(call: Call) -> Result<Response, Error> {
    let update = scope_update(&call.params)?;
    let connection = call.connection().await?;
    let (id, enabled) = (connection.id, connection.enabled);
    let impact = call.run(move |scim| scim.preview_scope(id, &update)).await?;
    render(&ScopeImpactPage {
        impact: views::ScopeImpactView::of(&impact),
        application_id: call.id,
        enabled,
    })
}

async fn apply_scope(call: Call) -> Result<Response, Error> {
    let update = scope_update(&call.params)?;
    let connection = call.connection().await?;
    let outcome = call.run(move |scim| scim.update_scope(connection.id, &update)).await?;
    let mut body = queued_text(outcome.queued);
    if outcome.canceled > 0 {
        body = format!(
            "{body}; {} waiting operation(s) no longer needed were canceled",
            outcome.canceled
        );
    }
    Ok(triggered(
        scope_region(&call).await?,
        toast::info("Scope applied", &body),
    ))
}

async fn sp_groups(call: Call) -> Result<Response, Error> {
    let (id, query) = (call.id, call.params.text("q").unwrap_or_default().to_string());
    let listing = call
        .run(move |scim| {
            let connection = existing(scim, id)?;
            scim.list_sp_groups(connection.id, &query)
        })
        .await?;
    // Jackson's field order: listed, then groups.
    let groups: Vec<String> = listing
        .groups
        .iter()
        .map(|(id, name)| serde_json::json!({ "id": id, "name": name }).to_string())
        .collect();
    let body = format!("{{\"listed\":{},\"groups\":[{}]}}", listing.listed, groups.join(","));
    Ok(([("content-type", "application/json")], body).into_response())
}

async fn group_peek(call: Call) -> Result<Response, Error> {
    let (id, group_id) = (call.id, call.path_id("groupId")?);
    let peek = call
        .run(move |scim| {
            existing_view(scim, id, |db, connection, _| {
                views::group_peek(db, connection, group_id)
            })
        })
        .await?;
    render(&GroupPeekPage { peek })
}

async fn sp_group_details(call: Call) -> Result<Response, Error> {
    let (id, sp_group_id) = (call.id, call.path_id("spGroupId")?);
    let details = call
        .run(move |scim| {
            let connection = existing(scim, id)?;
            scim.sp_group_details(connection.id, sp_group_id)?
                .map(|details| views::SpGroupView::of(&details))
                .ok_or_else(|| Refusal::NotFound(format!("Unknown SP group: id={sp_group_id}")).into())
        })
        .await?;
    render(&SpGroupDetailsPage { details })
}

// ---- activity --------------------------------------------------------------------------------------------------

async fn activity(call: Call) -> Result<Response, Error> {
    let query = call.params.activity_query(None)?;
    call.activity_region(query, String::new()).await
}

async fn batch_jobs(call: Call) -> Result<Response, Error> {
    let (at, query) = (call.params.instant("at")?, call.params.activity_query(None)?);
    let page_num = query.page;
    let (base, connection) = (call.base(), call.connection().await?);
    let jobs = call
        .run(move |scim| scim.read(|db| views::batch_jobs(db, &connection, at, &query)))
        .await?;
    let truncated = jobs.len() >= views::MAX_EXPANDED_JOBS;
    render(&BatchJobs {
        jobs,
        base,
        page_num,
        truncated,
    })
}

async fn retry_batch(call: Call) -> Result<Response, Error> {
    let (at, query) = (call.params.instant("at")?, call.params.activity_query(None)?);
    let connection = call.connection().await?;
    let retried = call
        .run(move |scim| scim.write(|db| scim::retry_batch(db, connection.id, at, scim.now())))
        .await?;
    let text = plural_job(
        retried,
        "job(s) from this action re-queued",
        "Nothing in this action was failing",
    );
    call.activity_region(query, toast::info("Retry all", &text)).await
}

async fn cancel_batch(call: Call) -> Result<Response, Error> {
    let (at, query) = (call.params.instant("at")?, call.params.activity_query(None)?);
    let connection = call.connection().await?;
    let canceled = call
        .run(move |scim| scim.write(|db| scim::cancel_batch(db, connection.id, at, scim.now())))
        .await?;
    let text = plural_job(
        canceled,
        "job(s) from this action cancelled",
        "Too late — nothing from this action was still waiting",
    );
    call.activity_region(query, toast::info("Cancel all", &text)).await
}

/// Acts on one row, so it re-renders the page that row is on: page 1 would lose the reader.
async fn retry_job(call: Call) -> Result<Response, Error> {
    let (job_id, query) = (call.path_id("jobId")?, call.params.activity_query(None)?);
    let connection = call.connection().await?;
    let retried = call
        .run(move |scim| scim.write(|db| scim::retry_job(db, connection.id, job_id, scim.now())))
        .await?;
    let text = if retried == 1 {
        "Job re-queued — it runs on the next tick"
    } else {
        "Job is no longer failing — nothing to retry"
    };
    call.activity_region(query, toast::info("Retry", text)).await
}

async fn cancel_job(call: Call) -> Result<Response, Error> {
    let (job_id, query) = (call.path_id("jobId")?, call.params.activity_query(None)?);
    let connection = call.connection().await?;
    let canceled = call
        .run(move |scim| scim.write(|db| scim::cancel_job(db, connection.id, job_id, scim.now())))
        .await?;
    let text = if canceled == 1 {
        "Job cancelled"
    } else {
        "Too late — the job already ran or is running"
    };
    call.activity_region(query, toast::info("Cancel", text)).await
}

async fn retry_all(call: Call) -> Result<Response, Error> {
    let (id, query) = (call.id, call.params.activity_query(Some(1))?);
    let retried = call.run(move |scim| scim.retry_all_failing(id)).await?;
    let text = plural_job(retried, "failing job(s) re-queued", "No failing jobs to retry");
    call.activity_region(query, toast::info("Retry all", &text)).await
}

async fn reconcile(call: Call) -> Result<Response, Error> {
    let connection = call.connection().await?;
    let outcome = call.run(move |scim| scim.reconcile_now(&connection)).await?;
    // A run that repairs nothing changes nothing on screen; the toast is the only feedback.
    let trigger = match outcome {
        ReconcileOutcome::Done => toast::info("Reconcile", outcome.message()),
        _ => toast::error("Reconcile", outcome.message()),
    };
    call.activity_region(ActivityQuery::first("all"), trigger).await
}

async fn force_sync(call: Call) -> Result<Response, Error> {
    let connection = call.connection().await?;
    let queued = call.run(move |scim| scim.force_sync(&connection)).await?;
    let text = match queued {
        0 => "Nothing to remove — the drift list is already empty".to_string(),
        n => format!("{n} removal(s) queued — they run after the 3-minute cancel window"),
    };
    call.activity_region(ActivityQuery::first("all"), toast::info("Force sync", &text))
        .await
}

/// One entry of the drift list: the removal Force sync would queue, for one account.
async fn remove_drift_entry(call: Call) -> Result<Response, Error> {
    let Some(external_id) = call.params.text("externalId").map(str::to_string) else {
        return Err(Error::status(StatusCode::BAD_REQUEST));
    };
    let connection = call.connection().await?;
    let removed = call
        .run(move |scim| scim.remove_drift_entry(&connection, &external_id))
        .await?;
    let text = if removed {
        "Queued — it runs after the 3-minute cancel window"
    } else {
        "That entry is no longer listed; reconciliation has moved on"
    };
    call.activity_region(ActivityQuery::first("all"), toast::info("Remove", text))
        .await
}

// ---- tools -----------------------------------------------------------------------------------------------------

/// The peek behind an Activity subject, from our own records: no SP round trip.
async fn subject_state(call: Call) -> Result<Response, Error> {
    let subject = call.params.text("subject").unwrap_or("This user").to_string();
    let connection = call.connection().await?;
    let user_id = call.user_picked()?;
    let state = call
        .run(move |scim| scim.read(|db| views::subject_state(db, &connection, user_id, &subject)))
        .await?;
    render(&SubjectStatePage { state })
}

async fn lookup(call: Call) -> Result<Response, Error> {
    let connection = call.connection().await?;
    let user_id = call.user_picked()?;
    let found = call.run(move |scim| scim.lookup(&connection, user_id)).await?;
    let (pretty_json, error) = match found {
        Ok(user) => (Some(views::pretty(&user.raw.to_string())), None),
        Err(scim::Failure::SpError { status: 404, body, .. }) => (None, Some(body)),
        Err(failure) => (None, Some(failure.describe())),
    };
    render(&LookupResult { pretty_json, error })
}

// ---- the tab on the application page ---------------------------------------------------------------------------

/// Everything the five provisioning panels of the application page print.
pub struct ScimTab {
    /// `/admin/applications/{id}`
    pub base: String,
    pub csrf_token: String,
    pub conn: views::ConnView,
    pub test_error: Option<String>,
    pub typed_url: Option<String>,
    pub mapping: MappingView,
    pub scope: ScopeView,
    pub activity: ActivityView,
    pub tool_users: Vec<UserRow>,
    /// Something in Activity needs attention: the connection is paused or a job is failing.
    pub attention: bool,
}

impl ScimTab {
    pub fn locked(&self) -> bool {
        !self.conn.verified
    }

    fn scim_url(&self, path: &str) -> String {
        format!("{}/scim{path}", self.base)
    }

    fn shown_url(&self) -> Option<&str> {
        self.typed_url.as_deref().or(self.conn.base_url.as_deref())
    }
}

/// The tab of one application, or `None` when it has no SCIM connection and `ensure` is off. A standalone
/// SCIM application always has one (`ensure`); a SAML one only after "Add SCIM provisioning".
pub async fn load_tab(
    app: &AppState,
    org: &OrgHandle,
    application_id: i64,
    csrf_token: &str,
    flash: Flash,
    ensure: bool,
) -> anyhow::Result<Option<ScimTab>> {
    let scim = scim_for(app, org);
    let (base, csrf_token) = (format!("/admin/applications/{application_id}"), csrf_token.to_string());
    scim::blocking(move || {
        let connection = match ensure {
            true => Some(scim.ensure_connection(application_id)?),
            false => scim.find_connection(application_id)?,
        };
        let Some(connection) = connection else {
            return Ok(None);
        };
        let (now, scim_base) = (scim.now(), format!("{base}/scim"));
        scim.read(|db| {
            let activity = views::activity_view(db, &scim_base, &connection, &ActivityQuery::first("all"))?;
            Ok(Some(ScimTab {
                attention: connection.paused_since.is_some() || activity.failing_count > 0,
                conn: views::ConnView::of(&connection),
                test_error: flash.error,
                typed_url: flash.typed_url,
                mapping: views::mapping_view(db, &scim_base, &connection)?,
                scope: views::scope_view(db, &scim_base, &connection, now)?,
                tool_users: views::tool_users(db)?,
                activity,
                base,
                csrf_token,
            }))
        })
    })
    .await
}

/// The panels (`<section data-tab-panel="prov-conn">` ... `prov-activity`) to put between the SSO panels and
/// the danger zone. The page also loads `/scim-scope.js` after the danger zone.
pub fn scim_tab(tab: &ScimTab) -> anyhow::Result<String> {
    Ok(Panels { tab }.render()?)
}

// ---- templates -------------------------------------------------------------------------------------------------

#[derive(Template)]
#[template(
    ext = "html",
    source = r##"{% import "admin/scim/panels.html" as p %}{{ p::panels(tab = tab) }}"##
)]
struct Panels<'a> {
    tab: &'a ScimTab,
}

macro_rules! templates {
    ($($name:ident($path:literal) { $($field:ident: $kind:ty),* $(,)? })*) => {
        $(
            #[derive(Template)]
            #[template(path = $path)]
            struct $name { $($field: $kind),* }
        )*
    };
}

templates! {
    MappingRegion("admin/scim/mapping.html") {
        view: MappingView,
    }

    ScopeRegion("admin/scim/scope.html") {
        view: ScopeView,
    }

    ActivityRegion("admin/scim/activity-region.html") {
        view: ActivityView,
    }

    MappingImpactPage("admin/scim/mapping-impact.html") {
        impact: views::MappingImpactView,
        application_id: i64,
        enabled: bool,
    }

    ScopeImpactPage("admin/scim/scope-impact.html") {
        impact: views::ScopeImpactView,
        application_id: i64,
        enabled: bool,
    }

    BatchJobs("admin/scim/batch-jobs.html") {
        jobs: Vec<views::JobView>,
        base: String,
        page_num: i32,
        truncated: bool,
    }

    SubjectStatePage("admin/scim/subject-state.html") {
        state: views::SubjectState,
    }

    LookupResult("admin/scim/lookup-result.html") {
        pretty_json: Option<String>,
        error: Option<String>,
    }

    GroupPeekPage("admin/scim/group-peek.html") {
        peek: views::GroupPeek,
    }

    SpGroupDetailsPage("admin/scim/sp-group-details.html") {
        details: views::SpGroupView,
    }
}

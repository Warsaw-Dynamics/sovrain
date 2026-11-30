//! The attribute bank page (Java web/admin/AttributesAdminController, AttributeBankView).

use askama::Template;
use axum::Router;
use axum::extract::{Path, State};
use axum::response::Response;
use axum::routing::{get, post};

use super::refused;
use super::users::Params;
use super::with_admin_nav;
use crate::domain::attributes::{self, AttributeDefinition, AttributeUsage};
use crate::web::page::{Page, filters};
use crate::web::{Admin, AppState, Error, Htmx, OrgCtx, redirect, render};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/admin/attributes", get(list).post(create))
        .route("/admin/attributes/{id}/description", post(update_description))
        .route("/admin/attributes/{id}/delete", get(confirm_delete).post(delete))
}

pub struct BuiltIn {
    pub name: &'static str,
    pub description: &'static str,
}

/// The built-ins and the custom attributes of the org, and what went wrong with the last change.
pub struct AttributeBankView {
    pub built_ins: Vec<BuiltIn>,
    pub custom: Vec<AttributeDefinition>,
    pub error: Option<String>,
}

#[derive(Template)]
#[template(path = "admin/attributes.html")]
struct AttributesPage {
    page: Page,
    view: AttributeBankView,
}

#[derive(Template)]
#[template(path = "admin/attributes-region.html")]
struct AttributesRegion {
    view: AttributeBankView,
}

pub struct UserRef {
    pub id: i64,
    pub login: String,
    pub shown: String,
}

pub struct AppRef {
    pub id: i64,
    pub name: String,
}

pub struct UsageView {
    pub users: Vec<UserRef>,
    pub apps: Vec<AppRef>,
}

impl UsageView {
    pub fn is_used(&self) -> bool {
        !self.users.is_empty() || !self.apps.is_empty()
    }
}

#[derive(Template)]
#[template(path = "admin/attribute-delete-confirm.html")]
struct DeleteConfirm {
    definition: AttributeDefinition,
    usage: UsageView,
}

async fn bank_view(org: &OrgCtx, error: Option<String>) -> Result<AttributeBankView, Error> {
    let custom = org.read(attributes::definitions).await?;
    let built_ins = attributes::BUILT_IN
        .iter()
        .map(|(name, description)| BuiltIn { name, description })
        .collect();
    Ok(AttributeBankView {
        built_ins,
        custom,
        error,
    })
}

async fn list(
    org: OrgCtx,
    State(app): State<AppState>,
    _admin: Admin,
    Htmx(htmx): Htmx,
    page: Page,
) -> Result<Response, Error> {
    let view = bank_view(&org, None).await?;
    if htmx {
        return render(&AttributesRegion { view });
    }
    render(&AttributesPage {
        page: with_admin_nav(page, &org, app.now()).await?,
        view,
    })
}

async fn create(
    org: OrgCtx,
    State(app): State<AppState>,
    _admin: Admin,
    Htmx(htmx): Htmx,
    params: Params,
) -> Result<Response, Error> {
    let (name, description, now) = (
        params.text("name").to_string(),
        params.get("description").map(str::to_string),
        app.now(),
    );
    let created = org
        .write(move |tx| attributes::create_definition(tx, &name, description.as_deref(), now))
        .await;
    let error = match created {
        Ok(_) => None,
        Err(error) => match crate::domain::refusal_of(&error) {
            Some(crate::domain::Refusal::Rejected(message)) => Some(message.clone()),
            _ => return Err(refused(error)),
        },
    };
    if htmx {
        return render(&AttributesRegion {
            view: bank_view(&org, error).await?,
        });
    }
    Ok(redirect("/admin/attributes"))
}

async fn region_or_redirect(org: &OrgCtx, htmx: bool) -> Result<Response, Error> {
    if htmx {
        return render(&AttributesRegion {
            view: bank_view(org, None).await?,
        });
    }
    Ok(redirect("/admin/attributes"))
}

async fn update_description(
    org: OrgCtx,
    _admin: Admin,
    Htmx(htmx): Htmx,
    Path(id): Path<i64>,
    params: Params,
) -> Result<Response, Error> {
    let description = params.get("description").map(str::to_string);
    org.write(move |tx| attributes::update_description(tx, id, description.as_deref()))
        .await
        .map_err(refused)?;
    region_or_redirect(&org, htmx).await
}

async fn confirm_delete(org: OrgCtx, _admin: Admin, Path(id): Path<i64>) -> Result<Response, Error> {
    let (definition, usage): (AttributeDefinition, AttributeUsage) = org
        .read(move |db| {
            let usage = attributes::usage(db, id)?;
            Ok((
                attributes::find_definition(db, id)?.ok_or_else(|| anyhow::anyhow!("Unknown attribute: id={id}"))?,
                usage,
            ))
        })
        .await
        .map_err(refused)?;
    let users = usage
        .users
        .into_iter()
        .map(|(id, login, display_name)| UserRef {
            id,
            shown: if crate::web::page::is_blank(&display_name) {
                login.clone()
            } else {
                display_name
            },
            login,
        })
        .collect();
    let apps = usage.apps.into_iter().map(|(id, name)| AppRef { id, name }).collect();
    render(&DeleteConfirm {
        definition,
        usage: UsageView { users, apps },
    })
}

async fn delete(org: OrgCtx, _admin: Admin, Htmx(htmx): Htmx, Path(id): Path<i64>) -> Result<Response, Error> {
    org.write(move |tx| attributes::delete_definition(tx, id))
        .await
        .map_err(refused)?;
    region_or_redirect(&org, htmx).await
}

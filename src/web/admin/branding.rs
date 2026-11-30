//! The branding page and the icon route (Java web/admin/{BrandingAdminController, BrandingSubmission,
//! BrandingView}, web/branding/BrandingIconController).

use askama::Template;
use axum::Router;
use axum::extract::{Path, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};

use super::refused;
use super::users::Params;
use super::with_admin_nav;
use crate::domain::avatars::{self, AvatarStyle};
use crate::domain::branding::{self, BrandingForm, IconChange, MAX_ICON_BYTES};
use crate::web::page::{Branding, Page, Theme, compose_title, filters};
use crate::web::{Admin, AppState, Error, Htmx, OrgCtx, redirect, render};

// An SVG opened directly would otherwise run its scripts on the org's own origin.
const SANDBOX: &str = "sandbox; default-src 'none'; style-src 'unsafe-inline'";
const DARK_BG: &str = "#0a0a0a,#1e293b,#172554,#0c4a6e,#14532d,#4c1d95,#701a75,#292524";
const DARK_FG: &str = "#fafafa,#ffffff,#94a3b8,#6c8aff,#fbbf24";
const LIGHT_BG: &str = "#ffffff,#f8fafc,#f0f9ff,#faf5ff,#f0fdf4,#fefce8,#fff7ed,#fef2f2";
const LIGHT_FG: &str = "#171717,#374151,#1e3a5f,#4a6aef,#6b7085";

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/admin/branding", get(show).post(save))
        .route("/admin/branding/reset", post(reset))
        .route("/admin/branding/avatar-style", post(save_avatar_style))
        .route("/branding/icon/{theme}", get(icon))
}

/// The form's values (echoed back after an invalid save), the saved branding, and per-field errors.
pub struct BrandingView {
    pub form: BrandingForm,
    pub saved: Branding,
    errors: Vec<(String, String)>,
}

impl BrandingView {
    fn of(saved: Branding) -> BrandingView {
        let hex = |colour: &crate::web::page::HexColor| colour.value().to_string();
        let form = BrandingForm {
            app_name: saved.app_name.clone(),
            title_prefix: saved.title_prefix.clone(),
            dark_header_bg: hex(&saved.dark.header_bg),
            dark_header_fg: hex(&saved.dark.header_fg),
            light_header_bg: hex(&saved.light.header_bg),
            light_header_fg: hex(&saved.light.header_fg),
            ..BrandingForm::default()
        };
        BrandingView {
            form,
            saved,
            errors: Vec::new(),
        }
    }

    pub fn error(&self, field: impl AsRef<str>) -> &str {
        self.errors
            .iter()
            .find(|(name, _)| name == field.as_ref())
            .map_or("", |(_, message)| message.as_str())
    }

    pub fn has_error(&self, field: &str) -> bool {
        self.errors.iter().any(|(name, _)| name == field)
    }

    pub fn icon_url(&self, theme: &Theme) -> String {
        if self.saved.theme(theme).has_icon {
            return format!("/branding/icon/{}?v={}", theme.slug(), self.saved.version);
        }
        String::new()
    }

    pub fn initials(&self) -> String {
        self.saved.initials()
    }

    /// What the browser tab of the Users page would read with the typed prefix.
    pub fn tab_title(&self) -> String {
        compose_title("", self.form.title_prefix.trim_matches(|c: char| c <= ' '), "Users")
    }

    pub fn mode_name(&self, theme: &Theme) -> &'static str {
        if *theme == Theme::Dark { "Dark" } else { "Light" }
    }

    /// The form field of a theme: `darkHeaderBg`, `lightIcon`.
    pub fn field(&self, theme: &Theme, suffix: &str) -> String {
        format!("{}{suffix}", theme.slug())
    }

    pub fn colour_label(&self, theme: &Theme, what: &str) -> String {
        format!("{} mode {what}", self.mode_name(theme))
    }

    pub fn mode_title(&self, theme: &Theme) -> String {
        format!("{} mode", self.mode_name(theme))
    }

    pub fn header_bg(&self, theme: &Theme) -> &str {
        if *theme == Theme::Dark {
            &self.form.dark_header_bg
        } else {
            &self.form.light_header_bg
        }
    }

    pub fn header_fg(&self, theme: &Theme) -> &str {
        if *theme == Theme::Dark {
            &self.form.dark_header_fg
        } else {
            &self.form.light_header_fg
        }
    }

    pub fn bg_presets(&self, theme: &Theme) -> &'static str {
        if *theme == Theme::Dark { DARK_BG } else { LIGHT_BG }
    }

    pub fn fg_presets(&self, theme: &Theme) -> &'static str {
        if *theme == Theme::Dark { DARK_FG } else { LIGHT_FG }
    }
}

#[derive(Template)]
#[template(path = "admin/branding.html")]
struct BrandingPage {
    page: Page,
    view: BrandingView,
    avatar_style: AvatarStyle,
}

#[derive(Template)]
#[template(path = "admin/branding-region.html")]
struct BrandingRegion {
    view: BrandingView,
    csrf_token: String,
}

async fn show(org: OrgCtx, State(app): State<AppState>, _admin: Admin, page: Page) -> Result<Response, Error> {
    let view = BrandingView::of(page.chrome.branding.clone());
    render(&BrandingPage {
        page: with_admin_nav(page, &org, app.now()).await?,
        view,
        avatar_style: org.read(avatars::style).await?,
    })
}

fn icon_change(params: &Params, theme: &str) -> IconChange {
    if let Some(file) = params.file(&format!("{theme}Icon")) {
        // Checked before the bytes are used: an oversize upload is refused without reading it further.
        if file.bytes.len() > MAX_ICON_BYTES {
            return IconChange::Rejected(format!(
                "Icon must be at most 128 KB, got {} KB.",
                file.bytes.len() / 1024
            ));
        }
        return IconChange::Replace(file.bytes.clone());
    }
    if params.get(&format!("{theme}IconRemove")) == Some("true") {
        IconChange::Remove
    } else {
        IconChange::Keep
    }
}

/// The navbar and tab title are outside the region, so the whole page reloads to show the new branding.
fn refreshed(htmx: bool) -> Response {
    if htmx {
        return ([("hx-refresh", "true")], axum::response::Html(String::new())).into_response();
    }
    redirect("/admin/branding")
}

async fn save(
    org: OrgCtx,
    State(app): State<AppState>,
    _admin: Admin,
    Htmx(htmx): Htmx,
    page: Page,
    params: Params,
) -> Result<Response, Error> {
    let text = |name: &str| params.text(name).to_string();
    let form = BrandingForm {
        app_name: text("appName"),
        title_prefix: text("titlePrefix"),
        dark_header_bg: text("darkHeaderBg"),
        dark_header_fg: text("darkHeaderFg"),
        light_header_bg: text("lightHeaderBg"),
        light_header_fg: text("lightHeaderFg"),
        dark_icon: icon_change(&params, "dark"),
        light_icon: icon_change(&params, "light"),
    };
    let (saving, now) = (form.clone(), app.now());
    match org
        .write(move |tx| branding::save(tx, &saving, now))
        .await
        .map_err(refused)?
    {
        Ok(()) => Ok(refreshed(htmx)),
        Err(errors) => {
            let view = BrandingView {
                form,
                saved: page.chrome.branding.clone(),
                errors,
            };
            let mut response = if htmx {
                render(&BrandingRegion {
                    view,
                    csrf_token: page.csrf_token,
                })?
            } else {
                render(&BrandingPage {
                    page: with_admin_nav(page, &org, app.now()).await?,
                    view,
                    avatar_style: org.read(avatars::style).await?,
                })?
            };
            *response.status_mut() = StatusCode::UNPROCESSABLE_ENTITY;
            Ok(response)
        }
    }
}

async fn reset(org: OrgCtx, _admin: Admin, Htmx(htmx): Htmx) -> Result<Response, Error> {
    org.read(branding::reset).await?;
    Ok(refreshed(htmx))
}

async fn save_avatar_style(
    org: OrgCtx,
    State(app): State<AppState>,
    _admin: Admin,
    params: Params,
) -> Result<Response, Error> {
    let style = AvatarStyle::from_slug(params.text("avatarStyle")).ok_or(Error::status(StatusCode::BAD_REQUEST))?;
    let now = app.now();
    org.write(move |tx| avatars::save_style(tx, style, now)).await?;
    Ok(redirect("/admin/branding"))
}

async fn icon(org: OrgCtx, Path(theme): Path<String>) -> Result<Response, Error> {
    let found = match Theme::from_slug(&theme) {
        Some(theme) => org.read(move |db| branding::icon(db, theme)).await?,
        None => None,
    };
    let Some(icon) = found else {
        return Err(Error::not_found());
    };
    let headers = [
        (header::CONTENT_TYPE, icon.content_type),
        (header::CONTENT_SECURITY_POLICY, SANDBOX.to_string()),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_string()),
        // The URL carries ?v=<version>, so a new icon is a new URL.
        (header::CACHE_CONTROL, "public, max-age=31536000, immutable".to_string()),
    ];
    Ok((headers, icon.bytes).into_response())
}

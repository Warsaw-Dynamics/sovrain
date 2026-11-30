//! Account deletion (Java web/account/DeleteAccountController).

use anyhow::Result;
use askama::Template;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Response;
use serde::Deserialize;

use super::super::page::{Page, filters};
use super::super::{AppState, Error, Form, Htmx, OrgCtx, SESSION_COOKIE, SignedIn, redirect, render};
use super::{trim_to_none, with_cookie, with_nav, with_status};
use crate::domain::accounts;
use crate::domain::users::{self, AccountDeletion, Bucket, Classification, Deleted};

// ---- /profile/delete --------------------------------------------------------------------------------------------

#[derive(Template)]
#[template(path = "profile/delete.html")]
struct DeletePage {
    page: Page,
    classification: Classification,
    notice: Option<String>,
}

impl Classification {
    fn is_delete_org(&self) -> bool {
        self.bucket == Bucket::DeleteOrg
    }

    fn is_leave(&self) -> bool {
        self.bucket == Bucket::Leave
    }

    fn is_promote_admin(&self) -> bool {
        self.bucket == Bucket::PromoteAdmin
    }
}

pub(super) async fn delete_form(
    org: OrgCtx,
    SignedIn(session): SignedIn,
    htmx: Htmx,
    page: Page,
) -> Result<Response, Error> {
    let page = with_nav(&org, page, htmx).await?;
    let user_id = session.user.id;
    let classification = org.read(move |db| users::classify_deletion(db, user_id)).await?;
    render(&DeletePage {
        page,
        classification,
        notice: None,
    })
}

#[derive(Deserialize, Default)]
pub(super) struct DeleteForm {
    password: Option<String>,
    confirm: Option<String>,
    successor: Option<String>,
}

/// The sole admin needs a successor from the offered candidates; anybody else must not send one.
fn is_drifted(classification: &Classification, successor: Option<i64>) -> bool {
    if classification.bucket != Bucket::PromoteAdmin {
        return successor.is_some();
    }
    successor.is_none_or(|id| {
        classification
            .candidates
            .iter()
            .all(|(candidate, _, _)| *candidate != id)
    })
}

/// The page again with a 400; `notice` is None when the page itself says why (nobody can take over).
async fn rerender_delete(org: &OrgCtx, page: &Page, user_id: i64, notice: Option<&str>) -> Result<Response, Error> {
    let classification = org.read(move |db| users::classify_deletion(db, user_id)).await?;
    let view = DeletePage {
        page: page.clone(),
        classification,
        notice: notice.map(str::to_owned),
    };
    Ok(with_status(StatusCode::BAD_REQUEST, render(&view)?))
}

pub(super) async fn delete_account(
    State(app): State<AppState>,
    org: OrgCtx,
    SignedIn(session): SignedIn,
    htmx: Htmx,
    page: Page,
    Form(form): Form<DeleteForm>,
) -> Result<Response, Error> {
    let page = with_nav(&org, page, htmx).await?;
    let user_id = session.user.id;
    let successor = trim_to_none(&form.successor)
        .map(str::parse::<i64>)
        .transpose()
        .map_err(|_| Error::status(StatusCode::BAD_REQUEST))?;
    let rerender = |notice| rerender_delete(&org, &page, user_id, notice);
    if form.confirm.as_deref() != Some("DELETE") {
        return rerender(Some("Please type DELETE to confirm.")).await;
    }
    let password = form.password.unwrap_or_default();
    if password.is_empty() || !accounts::verify_password(&org, user_id, &password).await? {
        return rerender(Some("Password did not match.")).await;
    }
    let classification = org.read(move |db| users::classify_deletion(db, user_id)).await?;
    if classification.is_blocked() {
        // The page shows why; nothing changed.
        return rerender(None).await;
    }
    if is_drifted(&classification, successor) {
        return rerender(Some(
            "Your organization changed since you opened this page. Please review the updated outcome.",
        ))
        .await;
    }
    let log = app.cfg.data_dir.join(users::DELETION_LOG);
    let deletion = AccountDeletion {
        user_id,
        bucket: classification.bucket,
        successor_user_id: successor,
        log: &log,
    };
    let deleted = users::delete_account(&app.tenancy, &org, deletion, app.now()).await?;
    if deleted == Deleted::Organization {
        crate::privacy::org_deletion::finish(&app, org.slug()).await?;
    }
    // Only a deleted organization takes its subdomain with it; otherwise /deleted is served where it still resolves.
    let landing = match classification.bucket {
        Bucket::DeleteOrg => app.tenancy.urls().landing_url("/deleted"),
        _ => app.tenancy.org_url(org.slug(), "/deleted").await?,
    };
    Ok(with_cookie(redirect(&landing), &SESSION_COOKIE.cleared(&app))?)
}

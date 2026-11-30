use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use rusqlite::params;

use crate::agreements;
use crate::backup::LOCK_WAIT;
use crate::domain::users::{self, OrgFiles};
use crate::mail::{self, MailType};
use crate::tenancy::{Org, OrgCtx, Ts, all, custom_domain_index, exec, scalar, value};
use crate::web::App;

pub const GRACE: Duration = Duration::from_secs(30 * 86_400);

const OWNER_MAILBOXES: &str = "SELECT DISTINCT u.email_original FROM group_memberships gm
    JOIN groups g ON g.id = gm.group_id
    JOIN users u ON u.id = gm.user_id
    WHERE g.builtin_kind = 'OWNERS' AND u.email_original IS NOT NULL
      AND u.email_verified_at IS NOT NULL AND u.deleted_at IS NULL
    ORDER BY u.email_original";

pub async fn schedule(app: &App, org: &Arc<Org>, requested_by: i64, now: Ts) -> Result<Ts> {
    let slug = org.slug().to_string();
    let wanted = now.plus(GRACE);
    let (inserted, delete_after) = app
        .tenancy
        .node()
        .write(move |tx| {
            let inserted = exec(
                tx,
                "INSERT INTO organization_deletion (slug, requested_at, requested_by, delete_after)
                 VALUES (?1, ?2, ?3, ?4) ON CONFLICT(slug) DO NOTHING",
                params![slug, now, requested_by, wanted],
            )?;
            let delete_after: Ts = value(
                tx,
                "SELECT delete_after FROM organization_deletion WHERE slug = ?1",
                [&slug],
            )?;
            Ok((inserted == 1, delete_after))
        })
        .await?;
    if inserted {
        tracing::info!(
            "Organization {} is scheduled for deletion on {delete_after} by user {requested_by}",
            org.slug()
        );
        mail_owners(app, org, delete_after).await;
    }
    Ok(delete_after)
}

async fn mail_owners(app: &App, org: &Arc<Org>, delete_after: Ts) {
    let slug = org.slug().to_string();
    let addressed = async {
        let mailboxes: Vec<(String,)> = org.read(|db| all(db, OWNER_MAILBOXES, [])).await?;
        let cancel_url = app.tenancy.org_url(&slug, "/admin/organization").await?;
        anyhow::Ok((mailboxes, cancel_url))
    };
    let (mailboxes, cancel_url) = match addressed.await {
        Ok(addressed) => addressed,
        Err(error) => {
            tracing::error!("Mailing the owners of {slug} about its scheduled deletion failed: {error:#}");
            return;
        }
    };
    let date = crate::recovery::when(delete_after);
    let params = [
        ("slug", slug.as_str()),
        ("deleteAfter", date.as_str()),
        ("cancelUrl", cancel_url.as_str()),
    ];
    for (mailbox,) in mailboxes {
        if let Err(error) = mail::send(app, org, MailType::OrgDeletionScheduled, &mailbox, &params).await {
            tracing::error!("Mailing an owner of {slug} about its scheduled deletion failed: {error:#}");
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cancellation {
    Cancelled,
    NothingPending,
    UnderWay,
}

pub async fn cancel(app: &App, slug: &str, now: Ts) -> Result<Cancellation> {
    let key = slug.to_string();
    let cancellation = app
        .tenancy
        .node()
        .write(move |tx| {
            let removed = exec(
                tx,
                "DELETE FROM organization_deletion WHERE slug = ?1 AND delete_after > ?2",
                params![key, now],
            )?;
            if removed > 0 {
                return Ok(Cancellation::Cancelled);
            }
            let due: Option<Ts> = scalar(
                tx,
                "SELECT delete_after FROM organization_deletion WHERE slug = ?1",
                [&key],
            )?;
            Ok(due.map_or(Cancellation::NothingPending, |_| Cancellation::UnderWay))
        })
        .await?;
    if cancellation == Cancellation::Cancelled {
        tracing::info!("The deletion of organization {slug} was cancelled");
    }
    Ok(cancellation)
}

pub async fn pending(app: &App, slug: &str) -> Result<Option<Ts>> {
    let key = slug.to_string();
    app.tenancy
        .node()
        .read(move |db| {
            scalar(
                db,
                "SELECT delete_after FROM organization_deletion WHERE slug = ?1",
                [key],
            )
        })
        .await
}

pub async fn delete_due(app: &App, now: Ts) -> Result<usize> {
    let due: Vec<(String,)> = app
        .tenancy
        .node()
        .read(move |db| {
            all(
                db,
                "SELECT slug FROM organization_deletion WHERE delete_after <= ?1 ORDER BY slug",
                [now],
            )
        })
        .await?;
    let mut deleted = 0;
    for (slug,) in due {
        match delete_organization(app, &slug).await {
            Ok(true) => deleted += 1,
            Ok(false) => tracing::info!("Organization {slug} was not deleted: its deletion was cancelled"),
            Err(error) => tracing::error!("Deleting organization {slug} after its grace period failed: {error:#}"),
        }
    }
    Ok(deleted)
}

pub async fn delete_organization(app: &App, slug: &str) -> Result<bool> {
    let claimed = match app.tenancy.enter(slug).await? {
        Some(org) => {
            org.exclusively(LOCK_WAIT, async || delete_files_if_pending(app, &org).await)
                .await?
        }
        None => remove_leftover_files_if_pending(app, slug).await?,
    };
    if claimed {
        finish(app, slug).await?;
        tracing::info!("Organization {slug} was deleted");
    }
    Ok(claimed)
}

async fn remove_leftover_files_if_pending(app: &App, slug: &str) -> Result<bool> {
    if pending(app, slug).await?.is_none() {
        return Ok(false);
    }
    let files = OrgFiles::of(&app.tenancy, slug)?;
    crate::tenancy::spawn_blocking(move || files.remove())
        .await
        .with_context(|| format!("deleting the leftover files of organization {slug} panicked"))??;
    Ok(true)
}

async fn delete_files_if_pending(app: &App, org: &OrgCtx) -> Result<bool> {
    if pending(app, org.slug()).await?.is_none() {
        return Ok(false);
    }
    let files = OrgFiles::of(&app.tenancy, org.slug())?;
    let target = Arc::<Org>::clone(org);
    crate::tenancy::spawn_blocking(move || target.with_connections_closed(|| files.remove()))
        .await
        .with_context(|| format!("deleting the files of organization {} panicked", org.slug()))??;
    app.tenancy.forget(org.slug());
    Ok(true)
}

pub async fn finish(app: &App, slug: &str) -> Result<()> {
    forget_domains(app, slug).await?;
    crate::scim::unmark_org(app.tenancy.orgs_dir(), slug)?;
    crate::license::forget(app, slug).await?;
    let (key, now) = (slug.to_string(), app.now());
    app.tenancy
        .node()
        .write(move |tx| {
            exec(tx, "DELETE FROM organization_deletion WHERE slug = ?1", [&key])?;
            agreements::close(tx, &key, now)
        })
        .await?;
    crate::node::release_slug(app, slug).await;
    let line = format!(
        "{{\"ts\":{},\"orgs_deleted\":{}}}\n",
        serde_json::json!(users::deletion_log_stamp(app.now())),
        serde_json::json!([slug])
    );
    users::append_deletion_log(&app.cfg.data_dir.join(users::DELETION_LOG), &line)
}

async fn forget_domains(app: &App, slug: &str) -> Result<()> {
    let key = slug.to_string();
    let hosts = app
        .tenancy
        .node()
        .write(move |tx| {
            let hosts = custom_domain_index::hosts_for(tx, &key)?;
            for host in &hosts {
                exec(tx, "DELETE FROM node_certificate WHERE alias = ?1", [host])?;
            }
            exec(tx, "DELETE FROM custom_domain_index WHERE slug = ?1", [&key])?;
            Ok(hosts)
        })
        .await?;
    if let Some(tls) = &app.tls {
        hosts.iter().for_each(|host| tls.forget(host));
    }
    Ok(())
}

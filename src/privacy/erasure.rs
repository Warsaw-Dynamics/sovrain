use anyhow::Result;
use rusqlite::{Transaction, params};

use crate::agreements;
use crate::domain::hooks;
use crate::tenancy::{Tenancy, Ts, exec, scalar};

pub const DELETED_ACCOUNT: &str = "deleted account";

pub fn erase_user(tx: &Transaction<'_>, user_id: i64, email_canonical: Option<&str>, now: Ts) -> Result<()> {
    let login: Option<String> = scalar(tx, "SELECT login FROM users WHERE id = ?1", [user_id])?;
    exec(
        tx,
        "UPDATE application_auth_events SET subject = NULL, source_ip = NULL WHERE user_id = ?1",
        [user_id],
    )?;
    exec(
        tx,
        "UPDATE application_auth_events SET source_ip = NULL WHERE acting_user_id = ?1",
        [user_id],
    )?;
    exec(
        tx,
        "UPDATE delegation_events SET source_ip = NULL WHERE actor_user_id = ?1",
        [user_id],
    )?;
    exec(tx, "DELETE FROM security_events WHERE user_id = ?1", [user_id])?;
    if let Some(login) = login {
        forget_login(tx, &login)?;
    }
    if let Some(email) = email_canonical {
        exec(tx, "DELETE FROM mail_log WHERE fold(to_address) = fold(?1)", [email])?;
    }
    crate::mfa::delete_all_in(tx, user_id)?;
    for table in ["user_tokens", "user_profiles", "user_attributes"] {
        exec(tx, &format!("DELETE FROM {table} WHERE user_id = ?1"), [user_id])?;
    }
    hooks::vault_before_account_deleted(tx, user_id, now)?;
    exec(tx, "DELETE FROM group_memberships WHERE user_id = ?1", [user_id])?;
    exec(
        tx,
        "DELETE FROM mail_throttle_override WHERE to_address = ?1",
        [email_canonical],
    )?;
    exec(tx, "DELETE FROM users WHERE id = ?1", [user_id])?;
    Ok(())
}

fn forget_login(tx: &Transaction<'_>, login: &str) -> Result<()> {
    exec(
        tx,
        "UPDATE backup_events SET actor = ?2 WHERE actor = ?1",
        params![login, DELETED_ACCOUNT],
    )?;
    exec(
        tx,
        "UPDATE saml_sp_certificates SET added_by = NULL WHERE added_by = ?1",
        [login],
    )?;
    exec(
        tx,
        "UPDATE security_events SET detail = substr(detail, 1, length(detail) - length(?1)) || ?2
         WHERE substr(detail, -length(?1)) = ?1",
        params![format!(", by {login}"), format!(", by a {DELETED_ACCOUNT}")],
    )?;
    Ok(())
}

pub async fn forget_login_in_node(tenancy: &Tenancy, slug: &str, login: &str) {
    let (key, forgotten) = (slug.to_string(), login.to_string());
    let cleared = tenancy
        .node()
        .write(move |tx| forget_in_node(tx, &key, &forgotten))
        .await;
    report(slug, cleared);
}

pub fn forget_login_in_node_blocking(tenancy: &Tenancy, slug: &str, login: &str) {
    let cleared = tenancy.node().write_blocking(|tx| forget_in_node(tx, slug, login));
    report(slug, cleared);
}

fn forget_in_node(tx: &Transaction<'_>, slug: &str, login: &str) -> Result<()> {
    exec(
        tx,
        "UPDATE organization_billing SET updated_by = ?3 WHERE slug = ?1 AND updated_by = ?2",
        params![slug, login, DELETED_ACCOUNT],
    )?;
    agreements::forget_login(tx, slug, login)?;
    Ok(())
}

fn report(slug: &str, cleared: Result<()>) {
    if let Err(error) = cleared {
        tracing::error!(
            "Removing a deleted login from the billing details and agreements of organization {slug} failed: {error:#}"
        );
    }
}

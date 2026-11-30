use anyhow::Result;
use rusqlite::OptionalExtension;

use crate::web::App;

pub const PREFIX: &str = "ins_";
const LENGTH: usize = 22;

pub async fn id(app: &App) -> Result<String> {
    app.tenancy
        .node()
        .write(|tx| {
            let existing: Option<String> = tx.query_row("SELECT id FROM installation LIMIT 1", [], |row| row.get(0)).optional()?;
            if let Some(id) = existing {
                return Ok(id);
            }
            let id = format!("{PREFIX}{}", crate::crypto::base62(LENGTH));
            tx.execute("INSERT INTO installation (id) VALUES (?1)", [&id])?;
            Ok(id)
        })
        .await
}

pub fn is_valid(id: &str) -> bool {
    id.strip_prefix(PREFIX).is_some_and(|rest| rest.len() == LENGTH && rest.bytes().all(|byte| byte.is_ascii_alphanumeric()))
}

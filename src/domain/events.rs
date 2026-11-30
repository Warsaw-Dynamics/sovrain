//! Security events: the per-account audit trail in `security_events` (Java SecurityEventsDao,
//! SecurityEventsService). The failure rows are also the second-factor lockout counter.
//! The type list and the insert live in accounts.rs, which the sign-in slice already uses.

use anyhow::Result;
use rusqlite::{Connection, Row, params};

use super::accounts::record_security_event;
pub use super::accounts::{NewSecurityEvent, RequestMeta, SecurityEventType};
use crate::tenancy::{FromRow, Ts, all, scalar, value};

/// `user_id` is `None` once the account it named is gone; `subject` still says who. `event_type` is the stored
/// name: a row written by a newer version may carry a type this one does not know.
#[derive(Clone, Debug, PartialEq)]
pub struct SecurityEvent {
    pub id: i64,
    pub user_id: Option<i64>,
    pub subject: Option<String>,
    pub event_type: String,
    pub detail: Option<String>,
    pub source_ip: Option<String>,
    pub user_agent: Option<String>,
    pub occurred_at: Ts,
}

impl SecurityEvent {
    pub fn kind(&self) -> Option<SecurityEventType> {
        SecurityEventType::parse(&self.event_type)
    }
}

impl FromRow for SecurityEvent {
    fn from_row(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(SecurityEvent {
            id: row.get(0)?,
            user_id: row.get(1)?,
            subject: row.get(2)?,
            event_type: row.get(3)?,
            detail: row.get(4)?,
            source_ip: row.get(5)?,
            user_agent: row.get(6)?,
            occurred_at: row.get(7)?,
        })
    }
}

const COLUMNS: &str = "id, user_id, subject, event_type, detail, source_ip, user_agent, occurred_at";

/// Records an event of the account under its current login. Call it in the transaction of what it describes:
/// a budget read must not miss a failure the same transaction writes.
pub fn record(
    db: &Connection,
    user_id: i64,
    event_type: SecurityEventType,
    detail: Option<&str>,
    meta: &RequestMeta,
    now: Ts,
) -> Result<()> {
    let login: Option<String> = scalar(db, "SELECT login FROM users WHERE id = ?1", [user_id])?;
    let event = NewSecurityEvent {
        user_id,
        subject: login.as_deref().unwrap_or_default(),
        event_type,
        detail,
        meta,
    };
    record_security_event(db, &event, now)
}

pub fn recent(db: &Connection, user_id: i64, limit: i64) -> Result<Vec<SecurityEvent>> {
    let sql =
        format!("SELECT {COLUMNS} FROM security_events WHERE user_id = ?1 ORDER BY occurred_at DESC, id DESC LIMIT ?2");
    all(db, &sql, [user_id, limit])
}

pub fn recent_sign_ins(db: &Connection, user_id: i64, limit: i64) -> Result<Vec<SecurityEvent>> {
    let sql = format!(
        "SELECT {COLUMNS} FROM security_events WHERE user_id = ?1
         AND event_type IN ('PASSWORD_SIGN_IN', 'MFA_SUCCESS', 'BACKUP_CODE_USED')
         ORDER BY occurred_at DESC, id DESC LIMIT ?2"
    );
    all(db, &sql, [user_id, limit])
}

/// Failed second-factor attempts since `since`. A refused key whose counter did not go up is a failed attempt
/// like any other, under its own name.
pub fn count_failures_since(db: &Connection, user_id: i64, since: Ts) -> Result<i64> {
    const SQL: &str = "SELECT count(*) FROM security_events WHERE user_id = ?1
        AND event_type IN ('MFA_FAILURE', 'SECURITY_KEY_COUNTER_WARNING') AND occurred_at >= ?2";
    value(db, SQL, params![user_id, since])
}

/// What to look for in [`exists_since`].
pub struct EventMatch<'a> {
    pub user_id: i64,
    pub event_type: SecurityEventType,
    pub detail: &'a str,
    /// Compared with `IS`: an event without a source address matches another without one.
    pub source_ip: Option<&'a str>,
}

pub fn exists_since(db: &Connection, wanted: &EventMatch<'_>, since: Ts) -> Result<bool> {
    const SQL: &str = "SELECT EXISTS (SELECT 1 FROM security_events WHERE user_id = ?1 AND event_type = ?2
        AND detail = ?3 AND source_ip IS ?4 AND occurred_at >= ?5)";
    value(
        db,
        SQL,
        params![
            wanted.user_id,
            wanted.event_type.name(),
            wanted.detail,
            wanted.source_ip,
            since
        ],
    )
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::domain::testing::{self, now};

    #[tokio::test]
    async fn should_record_under_the_login_list_newest_first_and_count_failures_in_the_window() {
        // given
        let t = testing::org().await;
        let owner = t.owner_id;
        let meta = RequestMeta {
            source_ip: Some("10.0.0.1".into()),
            user_agent: Some("curl/8".into()),
        };
        let at = |seconds| now().plus(Duration::from_secs(seconds));
        // when
        let facts = t
            .org
            .write(move |tx| {
                record(tx, owner, SecurityEventType::PasswordSignIn, None, &meta, at(0))?;
                record(tx, owner, SecurityEventType::MfaFailure, Some("totp"), &meta, at(10))?;
                record(
                    tx,
                    owner,
                    SecurityEventType::SecurityKeyCounterWarning,
                    None,
                    &RequestMeta::default(),
                    at(20),
                )?;
                record(tx, owner, SecurityEventType::MfaSuccess, None, &meta, at(30))?;
                let wanted = |source_ip| EventMatch {
                    user_id: owner,
                    event_type: SecurityEventType::MfaFailure,
                    detail: "totp",
                    source_ip,
                };
                Ok((
                    recent(tx, owner, 3)?,
                    recent_sign_ins(tx, owner, 10)?.len(),
                    [
                        count_failures_since(tx, owner, at(0))?,
                        count_failures_since(tx, owner, at(11))?,
                    ],
                    [
                        exists_since(tx, &wanted(Some("10.0.0.1")), at(10))?,
                        exists_since(tx, &wanted(None), at(0))?,
                        exists_since(tx, &wanted(Some("10.0.0.1")), at(11))?,
                    ],
                ))
            })
            .await
            .unwrap();
        // then
        let kinds: Vec<_> = facts.0.iter().map(|e| e.kind()).collect();
        assert_eq!(
            kinds,
            [
                Some(SecurityEventType::MfaSuccess),
                Some(SecurityEventType::SecurityKeyCounterWarning),
                Some(SecurityEventType::MfaFailure)
            ]
        );
        assert_eq!(
            (
                facts.0[2].subject.as_deref(),
                facts.0[2].detail.as_deref(),
                facts.0[1].source_ip.as_deref()
            ),
            (Some("owner"), Some("totp"), None)
        );
        assert_eq!((facts.1, facts.2, facts.3), (2, [2, 1], [true, false, false]));
    }
}

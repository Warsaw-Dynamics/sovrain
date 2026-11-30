//! Domain modules: SQL (copied from the Java DAOs), records and service rules of one area each. No HTTP here.
//! One file per area (accounts, groups, applications, branding, ...); add yours to this list.
//!
//! Shared here: [`Refusal`] (what a service rule answers instead of a Java exception), the `hooks` other
//! cores fill in, and `id_list`, the bind value of an `IN (SELECT value FROM json_each(?))` clause.

/// A TEXT column holding one of a fixed set of names.
macro_rules! text_enum {
    ($(#[$meta:meta])* $name:ident { $($variant:ident => $text:literal),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum $name { $($variant),+ }

        impl $name {
            pub fn name(self) -> &'static str {
                match self { $($name::$variant => $text),+ }
            }

            pub fn parse(text: &str) -> Option<$name> {
                match text { $($text => Some($name::$variant),)+ _ => None }
            }
        }

        impl rusqlite::types::ToSql for $name {
            fn to_sql(&self) -> rusqlite::Result<rusqlite::types::ToSqlOutput<'_>> {
                Ok(rusqlite::types::ToSqlOutput::from(self.name()))
            }
        }

        impl rusqlite::types::FromSql for $name {
            fn column_result(value: rusqlite::types::ValueRef<'_>) -> rusqlite::types::FromSqlResult<Self> {
                let text = value.as_str()?;
                $name::parse(text).ok_or_else(|| {
                    rusqlite::types::FromSqlError::Other(
                        format!("unknown {} '{text}'", stringify!($name)).into(),
                    )
                })
            }
        }
    };
}

pub mod accounts;
pub mod applications;
pub mod attributes;
pub mod avatars;
pub mod branding;
pub mod custom_domains;
pub mod events;
pub mod groups;
pub mod invites;
pub mod sessions;
pub mod users;

/// A service rule said no. The message is the Java exception's, shown to the admin as it is.
/// Travels inside `anyhow::Error`; the web layer finds it with [`refusal_of`].
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// Java `*AdminException` and `IllegalArgumentException`: 422.
    #[error("{0}")]
    Rejected(String),
    /// Java `*NotFoundException`: 404.
    #[error("{0}")]
    NotFound(String),
    /// Java `UserActionNotAllowedException`: the actor may not do this to that account.
    #[error("{0}")]
    NotAllowed(String),
    /// Java `LoginAlreadyExistsException` / `UserAlreadyExistsException`.
    #[error("{0}")]
    Conflict(String),
}

impl Refusal {
    pub fn rejected(message: impl Into<String>) -> Refusal {
        Refusal::Rejected(message.into())
    }

    pub fn message(&self) -> &str {
        match self {
            Refusal::Rejected(m) | Refusal::NotFound(m) | Refusal::NotAllowed(m) | Refusal::Conflict(m) => m,
        }
    }
}

/// The refusal an error carries, when a rule and not a fault produced it.
pub fn refusal_of(error: &anyhow::Error) -> Option<&Refusal> {
    error.downcast_ref::<Refusal>()
}

/// Bounds of the admin pickers' searches (Java SearchText).
pub const SEARCH_MAX_LENGTH: usize = 200;
pub const PICKER_LIMIT: i64 = 30;

/// Java SearchText.require: a search text is at most 200 characters.
pub fn require_search_text(q: &str) -> Result<(), Refusal> {
    let length = q.encode_utf16().count();
    if length > SEARCH_MAX_LENGTH {
        return Err(Refusal::Rejected(format!(
            "Search text is longer than {SEARCH_MAX_LENGTH} characters, got {length}."
        )));
    }
    Ok(())
}

/// Java BulkMembership.requireCount: `count` is 1 to `max`.
pub fn require_count(what: &str, count: usize, max: usize) -> Result<(), Refusal> {
    if count < 1 || count > max {
        return Err(Refusal::Rejected(format!("Pick 1 to {max} {what}, got {count}.")));
    }
    Ok(())
}

/// A JSON array for `IN (SELECT value FROM json_each(?))`: one cached statement for any number of ids.
pub(crate) fn id_list<T: serde::Serialize>(ids: impl IntoIterator<Item = T>) -> String {
    serde_json::Value::Array(
        ids.into_iter()
            .map(|id| serde_json::to_value(id).unwrap_or_default())
            .collect(),
    )
    .to_string()
}

/// An on/off setting, where Java passes a boolean.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Switch {
    On,
    Off,
}

impl Switch {
    pub fn is_on(self) -> bool {
        self == Switch::On
    }
}

impl From<bool> for Switch {
    fn from(on: bool) -> Switch {
        if on { Switch::On } else { Switch::Off }
    }
}

pub(crate) fn escape_like(text: &str) -> String {
    text.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_")
}

/// Calls the domain services make into cores that live elsewhere (delegation, vault), at Java's points.
pub mod hooks {
    use std::sync::Arc;

    use crate::delegation;
    use crate::tenancy::Org;
    use anyhow::Result;

    /// Java EndedBy: who ended a batch of delegations.
    #[derive(Clone, Debug, PartialEq)]
    pub enum EndedBy {
        Person {
            user_id: i64,
            source_ip: Option<String>,
        },
        /// An application was removed through the API, or the owner joined a protected group.
        System,
        /// An administrator suspended or removed the account.
        AccountGone(i64),
        AccountDeletedByItsPerson(i64),
    }

    /// Java DelegationRevoker.revokeForUser / revokeForSelfDeletedUser: `ended_by` is one of the two account
    /// variants. Every delegation where the account is owner or delegate ends.
    pub async fn delegation_revoke_for_user(org: &Arc<Org>, ended_by: EndedBy) -> Result<()> {
        if !delegation::has_open(org).await? {
            return Ok(());
        }
        let service = delegation::service_for_hook(org).await?;
        service.revoke_for_user(ended_by).await
    }

    /// Java DelegationRevoker.revokeForApplication, called before the application row is deleted.
    pub async fn delegation_revoke_for_application(
        org: &Arc<Org>,
        application_id: i64,
        ended_by: EndedBy,
    ) -> Result<()> {
        if !delegation::has_open(org).await? {
            return Ok(());
        }
        let service = delegation::service_for_hook(org).await?;
        service.revoke_for_application(application_id, ended_by).await
    }

    /// Java DelegationRevoker.signOutForApplication: the application was disabled or closed to delegation.
    pub async fn delegation_sign_out_for_application(org: &Arc<Org>, application_id: i64) -> Result<()> {
        if !delegation::has_open(org).await? {
            return Ok(());
        }
        let service = delegation::service_for_hook(org).await?;
        service.sign_out_for_application(application_id).await
    }

    /// Java DelegationRevoker.revokeForGroupJoins: every user joined every group.
    pub async fn delegation_revoke_for_group_joins(org: &Arc<Org>, group_ids: &[i64], user_ids: &[i64]) -> Result<()> {
        if !delegation::has_open(org).await? {
            return Ok(());
        }
        let service = delegation::service_for_hook(org).await?;
        service.revoke_for_group_joins(group_ids, user_ids).await
    }

    /// Java VaultAccessLoss.afterMemberRemoved, in the caller's transaction after the membership went.
    pub use crate::vault::after_member_removed as vault_after_member_removed;

    /// Java VaultAccessLoss.beforeGroupDeleted, in the caller's transaction before the group row goes.
    pub use crate::vault::before_group_deleted as vault_before_group_deleted;

    /// Java VaultAccessLoss.beforeAccountDeleted, before the account's memberships go.
    pub use crate::vault::before_account_deleted as vault_before_account_deleted;
}

#[cfg(test)]
pub(crate) mod testing {
    //! A provisioned organization in a temp dir for the unit tests of this layer.

    use std::sync::Arc;
    use std::time::Duration;

    use rusqlite::params;

    use crate::crypto::{self, Keys, Mek};
    use crate::tenancy::{BaseUrls, Org, Provisioning, Settings, Tenancy, Ts, exec, insert, value};

    pub struct TestOrg {
        pub org: Arc<Org>,
        pub owner_id: i64,
        pub tenancy: Tenancy,
        _dir: tempfile::TempDir,
    }

    pub fn now() -> Ts {
        Ts::parse("2026-01-01T00:00:00Z").unwrap()
    }

    /// Org `acme` with the owner `owner` (verified email owner@example.com) and the three built-in groups.
    pub async fn org() -> TestOrg {
        let dir = tempfile::tempdir().unwrap();
        let mek = Mek::load(
            "ZGV2LWluc2VjdXJlLW1hc3Rlci1rZXktMDAwMDAwMDA=",
            &dir.path().join("mek-fingerprint"),
        )
        .unwrap();
        let settings = Settings {
            data_dir: dir.path().to_path_buf(),
            urls: BaseUrls::new("http://idp.localhost:8080", "local").unwrap(),
            regions: Arc::new(|| vec!["local".to_string()]),
            cache_max: 16,
            idle: Duration::from_secs(1800),
        };
        let tenancy = Tenancy::open(settings, Arc::new(Keys::new(mek))).unwrap();
        let request = Provisioning {
            organization_name: "Acme".into(),
            slug: "acme".into(),
            login: "owner".into(),
            email: Some("owner@example.com".into()),
            hashed_password: "$2a$04$x".into(),
            agreements: Vec::new(),
            avatar_style: None,
        };
        let provisioned = tenancy.provision(request, now()).await.unwrap();
        let org = tenancy.org("acme").await.unwrap().unwrap();
        let owner_id = provisioned.user_id;
        org.write(move |tx| {
            exec(
                tx,
                "UPDATE users SET email_verified_at = ?1 WHERE id = ?2",
                params![now(), owner_id],
            )
        })
        .await
        .unwrap();
        TestOrg {
            org,
            owner_id,
            tenancy,
            _dir: dir,
        }
    }

    /// An active user with a password, a profile row and membership of All.
    pub fn user(db: &rusqlite::Connection, login: &str) -> i64 {
        let email = format!("{login}@example.com");
        let id = insert(
            db,
            "INSERT INTO users (login, external_id, email_canonical, email_original, hashed_password,
             email_verified_at, inserted_at, updated_at) VALUES (?1, ?2, ?3, ?3, '$2a$04$x', ?4, ?4, ?4)",
            params![login, crypto::global_id(), email, now()],
        )
        .unwrap();
        exec(
            db,
            "INSERT INTO user_profiles (user_id, inserted_at, updated_at) VALUES (?1, ?2, ?2)",
            params![id, now()],
        )
        .unwrap();
        join(db, builtin(db, "ALL"), id);
        id
    }

    pub fn builtin(db: &rusqlite::Connection, kind: &str) -> i64 {
        value(db, "SELECT id FROM groups WHERE builtin_kind = ?1", [kind]).unwrap()
    }

    pub fn group(db: &rusqlite::Connection, name: &str) -> i64 {
        insert(
            db,
            "INSERT INTO groups (name, external_id, inserted_at, updated_at) VALUES (?1, ?2, ?3, ?3)",
            params![name, crypto::global_id(), now()],
        )
        .unwrap()
    }

    /// A live API grant of the user.
    pub fn api_grant(db: &rusqlite::Connection, user_id: i64) {
        exec(
            db,
            "INSERT INTO api_grants (external_id, user_id, client_id, scopes, request_ip, request_user_agent,
             approved_at, expires_at, hard_expires_at) VALUES (?1, ?2, 'cli', 'x', 'ip', 'ua', ?3, ?3, ?3)",
            params![crypto::global_id(), user_id, now()],
        )
        .unwrap();
    }

    pub fn join(db: &rusqlite::Connection, group_id: i64, user_id: i64) {
        exec(
            db,
            "INSERT INTO group_memberships (group_id, user_id, inserted_at) VALUES (?1, ?2, ?3)",
            params![group_id, user_id, now()],
        )
        .unwrap();
    }
}

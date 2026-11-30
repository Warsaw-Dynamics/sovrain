//! Attributes of a person: the profile row (`user_profiles`), custom values (`user_attributes`), the
//! organization's attribute bank (`attribute_definitions`) and the one answer to "what is `email` for this
//! user" that SAML, OIDC and SCIM share. Java org/profiles, org/accounts: AttributeDefinitionsDao,
//! AttributesAdminService, AttributeUsageDao, UserAttributesDao, BuiltInAttributes, AttributeSubject,
//! UserAttributeValues.

use std::collections::BTreeMap;

use anyhow::Result;
use rusqlite::{Connection, Row, Transaction, params};

use super::Refusal;
use super::accounts::{self, User};
use crate::rules;
use crate::tenancy::{FromRow, Ts, all, exec, insert, one, scalar};

/// (name, description) of the fixed attributes every user has: always present, never removable, not stored
/// in `attribute_definitions`.
pub const BUILT_IN: [(&str, &str); 6] = [
    ("id", "Internal numeric user id"),
    ("externalId", "Stable user id (the OIDC sub claim)"),
    ("login", "Login name used to sign in"),
    ("email", "Canonical email address"),
    ("firstName", "Given name from the user profile"),
    ("lastName", "Family name from the user profile"),
];
const NAME_MAX_LENGTH: usize = 64;
const DESCRIPTION_MAX_LENGTH: usize = 256;

pub fn is_built_in(name: &str) -> bool {
    BUILT_IN.iter().any(|(built_in, _)| built_in.eq_ignore_ascii_case(name))
}

// ---- profiles ---------------------------------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
pub struct Profile {
    pub id: i64,
    pub user_id: i64,
    pub display_name: Option<String>,
    pub first_name: Option<String>,
    pub last_name: Option<String>,
    pub inserted_at: Ts,
    pub updated_at: Ts,
}

impl FromRow for Profile {
    fn from_row(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Profile {
            id: row.get(0)?,
            user_id: row.get(1)?,
            display_name: row.get(2)?,
            first_name: row.get(3)?,
            last_name: row.get(4)?,
            inserted_at: row.get(5)?,
            updated_at: row.get(6)?,
        })
    }
}

pub fn profile_of(db: &Connection, user_id: i64) -> Result<Option<Profile>> {
    const SQL: &str = "SELECT id, user_id, display_name, first_name, last_name, inserted_at, updated_at
        FROM user_profiles WHERE user_id = ?1";
    one(db, SQL, [user_id])
}

/// Editable profile fields; a blank one is stored as NULL.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ProfileUpdate<'a> {
    pub display_name: Option<&'a str>,
    pub first_name: Option<&'a str>,
    pub last_name: Option<&'a str>,
}

pub(crate) fn blank_to_none(value: Option<&str>) -> Option<&str> {
    value.filter(|text| !text.trim().is_empty())
}

/// Creates or replaces the user's profile row.
pub fn update_profile(db: &Connection, user_id: i64, update: &ProfileUpdate<'_>, now: Ts) -> Result<()> {
    const SQL: &str =
        "INSERT INTO user_profiles (user_id, display_name, first_name, last_name, inserted_at, updated_at)
        VALUES (?1, ?2, ?3, ?4, ?5, ?5)
        ON CONFLICT(user_id) DO UPDATE SET
            display_name = excluded.display_name,
            first_name = excluded.first_name,
            last_name = excluded.last_name,
            updated_at = excluded.updated_at";
    exec(
        db,
        SQL,
        params![
            user_id,
            blank_to_none(update.display_name),
            blank_to_none(update.first_name),
            blank_to_none(update.last_name),
            now
        ],
    )?;
    Ok(())
}

// ---- custom values ----------------------------------------------------------------------------------------------

/// The user's custom attributes as stored, by key. A NULL value means "attribute absent".
pub fn custom_values_of(db: &Connection, user_id: i64) -> Result<Vec<(String, Option<String>)>> {
    all(
        db,
        "SELECT \"key\", value FROM user_attributes WHERE user_id = ?1 ORDER BY \"key\"",
        [user_id],
    )
}

/// Replaces the user's custom attributes. Refused when a key is not in the organization's attribute bank;
/// blank keys are skipped.
pub fn replace_custom_values(
    tx: &Transaction<'_>,
    user_id: i64,
    values: &[(String, Option<String>)],
    now: Ts,
) -> Result<()> {
    require_known_keys(tx, values.iter().map(|(key, _)| key.as_str()))?;
    exec(tx, "DELETE FROM user_attributes WHERE user_id = ?1", [user_id])?;
    for (key, value) in values.iter().filter(|(key, _)| !key.trim().is_empty()) {
        exec(
            tx,
            "INSERT INTO user_attributes (user_id, \"key\", value, inserted_at) VALUES (?1, ?2, ?3, ?4)",
            params![user_id, key, value, now],
        )?;
    }
    Ok(())
}

/// One person's values, addressed by attribute name: built-ins and custom bank keys. SAML attribute
/// mappings, OIDC claim mappings and SCIM payloads all read through [`AttributeValues::value_for`]; a second
/// copy would drift and send one protocol a different value than the other.
#[derive(Clone, Debug, PartialEq)]
pub struct AttributeValues {
    pub user_id: i64,
    /// The stable identifier relying parties key accounts on; OIDC sends it as `sub`.
    pub external_id: String,
    pub login: String,
    /// The canonical address, only when it is verified.
    pub verified_email: Option<String>,
    pub first_name: Option<String>,
    pub last_name: Option<String>,
    /// Custom attributes that have a value.
    pub custom: BTreeMap<String, String>,
}

impl AttributeValues {
    /// The value, or `None` when this user has nothing under that name. `email` answers only a verified
    /// address: anyone can claim an arbitrary address on /profile/email, and the unique index covers
    /// verified addresses only, so an unverified one would let a member assert another person's email.
    pub fn value_for(&self, key: &str) -> Option<String> {
        match key {
            "id" => Some(self.user_id.to_string()),
            "externalId" => Some(self.external_id.clone()),
            "login" => Some(self.login.clone()),
            "email" => self.verified_email.clone(),
            "firstName" => self.first_name.clone(),
            "lastName" => self.last_name.clone(),
            custom => self.custom.get(custom).cloned(),
        }
    }
}

/// The values of a user row already in hand.
pub fn values_for(db: &Connection, user: &User) -> Result<AttributeValues> {
    let profile = profile_of(db, user.id)?;
    let custom = custom_values_of(db, user.id)?
        .into_iter()
        .filter_map(|(key, value)| value.map(|value| (key, value)))
        .collect();
    Ok(AttributeValues {
        user_id: user.id,
        external_id: accounts::external_id_of(db, user.id)?.unwrap_or_default(),
        login: user.login.clone(),
        verified_email: user
            .email
            .as_ref()
            .filter(|_| user.email_verified_at.is_some())
            .map(|(canonical, _)| canonical.clone()),
        first_name: profile.as_ref().and_then(|p| p.first_name.clone()),
        last_name: profile.and_then(|p| p.last_name),
        custom,
    })
}

/// The user's attribute values; `None` for an unknown id.
pub fn values_of(db: &Connection, user_id: i64) -> Result<Option<AttributeValues>> {
    accounts::find_user(db, user_id)?
        .map(|user| values_for(db, &user))
        .transpose()
}

// ---- the attribute bank -----------------------------------------------------------------------------------------

/// An admin-defined attribute in the organization's attribute bank.
#[derive(Clone, Debug, PartialEq)]
pub struct AttributeDefinition {
    pub id: i64,
    pub name: String,
    pub description: Option<String>,
    pub inserted_at: Ts,
}

impl FromRow for AttributeDefinition {
    fn from_row(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(AttributeDefinition {
            id: row.get(0)?,
            name: row.get(1)?,
            description: row.get(2)?,
            inserted_at: row.get(3)?,
        })
    }
}

/// The bank, by name.
pub fn definitions(db: &Connection) -> Result<Vec<AttributeDefinition>> {
    all(
        db,
        "SELECT id, name, description, inserted_at FROM attribute_definitions ORDER BY name",
        [],
    )
}

pub fn find_definition(db: &Connection, id: i64) -> Result<Option<AttributeDefinition>> {
    one(
        db,
        "SELECT id, name, description, inserted_at FROM attribute_definitions WHERE id = ?1",
        [id],
    )
}

fn is_name_shaped(name: &str) -> bool {
    let mut chars = name.chars();
    chars.next().is_some_and(|first| first.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

rules! {
    fn definition_name(name: &str, taken: bool) -> Result<(), Refusal> {
        is_well_formed: name.len() <= NAME_MAX_LENGTH && is_name_shaped(name) => Refusal::Rejected(format!(
            "Invalid attribute name '{name}': must match [a-zA-Z][a-zA-Z0-9_]* and be at most {NAME_MAX_LENGTH} chars")),
        is_not_built_in: !is_built_in(name)
            => Refusal::Rejected(format!("Attribute name '{name}' collides with a built-in attribute")),
        is_new: !taken => Refusal::Rejected(format!("Attribute already exists: {name}")),
    }
}

fn check_description(description: Option<&str>) -> Result<(), Refusal> {
    let length = description.map_or(0, |text| text.encode_utf16().count());
    if length > DESCRIPTION_MAX_LENGTH {
        return Err(Refusal::Rejected(format!(
            "Description too long: {length} chars (max {DESCRIPTION_MAX_LENGTH})"
        )));
    }
    Ok(())
}

fn unknown(id: i64) -> anyhow::Error {
    Refusal::Rejected(format!("Unknown attribute: id={id}")).into()
}

/// Adds an attribute to the bank. Names are unique ignoring case and never a built-in's.
pub fn create_definition(
    tx: &Transaction<'_>,
    name: &str,
    description: Option<&str>,
    now: Ts,
) -> Result<AttributeDefinition> {
    let name = name.trim();
    let taken: Option<i64> = scalar(
        tx,
        "SELECT id FROM attribute_definitions WHERE name = ?1 COLLATE NOCASE",
        [name],
    )?;
    // Java checks the shape and the description before it looks for a duplicate.
    definition_name(name, false)?;
    check_description(description)?;
    definition_name(name, taken.is_some())?;
    let id = insert(
        tx,
        "INSERT INTO attribute_definitions (name, description, inserted_at) VALUES (?1, ?2, ?3)",
        params![name, blank_to_none(description).map(str::trim), now],
    )?;
    find_definition(tx, id)?.ok_or_else(|| unknown(id))
}

pub fn update_description(tx: &Transaction<'_>, id: i64, description: Option<&str>) -> Result<()> {
    check_description(description)?;
    let changed = exec(
        tx,
        "UPDATE attribute_definitions SET description = ?2 WHERE id = ?1",
        params![id, blank_to_none(description).map(str::trim)],
    )?;
    if changed == 0 {
        return Err(unknown(id));
    }
    Ok(())
}

/// Where a bank attribute is referenced: (user id, login, display name) of users holding a value, and
/// (application id, name) of applications mapping it, of either protocol.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct AttributeUsage {
    pub users: Vec<(i64, String, String)>,
    pub apps: Vec<(i64, String)>,
}

impl AttributeUsage {
    pub fn is_used(&self) -> bool {
        !self.users.is_empty() || !self.apps.is_empty()
    }
}

pub fn usage(db: &Connection, id: i64) -> Result<AttributeUsage> {
    const USERS: &str = "SELECT u.id, u.login, COALESCE(p.full_name, '')
        FROM user_attributes ua
        JOIN users u ON u.id = ua.user_id
        LEFT JOIN user_profiles p ON p.user_id = u.id
        WHERE ua.\"key\" = ?1
        ORDER BY u.login";
    // Both protocols, because both map attributes: listing only the SAML ones would tell an administrator
    // an attribute is used by nothing while an OIDC application depends on it.
    const APPS: &str = "SELECT DISTINCT a.id, a.name
        FROM saml_attribute_mappings m
        JOIN saml_configs c ON c.id = m.saml_config_id
        JOIN applications a ON a.id = c.application_id
        WHERE m.source_attribute = ?1
        UNION
        SELECT DISTINCT a.id, a.name
        FROM oidc_claim_mappings m
        JOIN oidc_clients c ON c.id = m.oidc_client_id
        JOIN applications a ON a.id = c.application_id
        WHERE m.source_attribute = ?1
        ORDER BY name";
    let definition = find_definition(db, id)?.ok_or_else(|| unknown(id))?;
    Ok(AttributeUsage {
        users: all(db, USERS, [&definition.name])?,
        apps: all(db, APPS, [&definition.name])?,
    })
}

/// Removes the attribute with every user's value and every mapping of it: a mapping left behind would point
/// at a name that no longer exists and quietly release nothing.
pub fn delete_definition(tx: &Transaction<'_>, id: i64) -> Result<()> {
    let definition = find_definition(tx, id)?.ok_or_else(|| unknown(id))?;
    for sql in [
        "DELETE FROM user_attributes WHERE \"key\" = ?1",
        "DELETE FROM saml_attribute_mappings WHERE source_attribute = ?1",
        "DELETE FROM oidc_claim_mappings WHERE source_attribute = ?1",
    ] {
        exec(tx, sql, [&definition.name])?;
    }
    exec(tx, "DELETE FROM attribute_definitions WHERE id = ?1", [id])?;
    Ok(())
}

/// Refused when a non-blank key is not in the bank (ignoring case); the message lists them.
pub fn require_known_keys<'a>(db: &Connection, keys: impl IntoIterator<Item = &'a str>) -> Result<()> {
    let known: Vec<String> = definitions(db)?.into_iter().map(|d| d.name.to_lowercase()).collect();
    let unknown: Vec<&str> = keys
        .into_iter()
        .filter(|key| !key.trim().is_empty() && !known.contains(&key.to_lowercase()))
        .collect();
    if unknown.is_empty() {
        return Ok(());
    }
    Err(Refusal::Rejected(format!("Keys not in the attribute bank: {}", unknown.join(", "))).into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::refusal_of;
    use crate::domain::testing::{self, now};

    fn message(result: Result<impl std::fmt::Debug>) -> String {
        refusal_of(&result.unwrap_err())
            .expect("a refusal")
            .message()
            .to_string()
    }

    #[test]
    fn should_know_built_in_names_in_any_case() {
        // given
        let names = ["email", "EMAIL", "externalid", "department", ""];
        // when
        let built_in = names.map(is_built_in);
        // then
        assert_eq!(built_in, [true, true, true, false, false]);
    }

    #[tokio::test]
    async fn should_create_definitions_and_refuse_bad_built_in_and_duplicate_names() {
        // given
        let t = testing::org().await;
        let long = "d".repeat(257);
        // when
        let (created, refusals, listed) = t
            .org
            .write(move |tx| {
                let created = create_definition(tx, " department ", Some("  "), now())?;
                create_definition(tx, "Badge", Some(" Door badge "), now())?;
                let refusals = [
                    message(create_definition(tx, "1st", None, now())),
                    message(create_definition(tx, "", None, now())),
                    message(create_definition(tx, &"a".repeat(65), None, now())),
                    message(create_definition(tx, "Email", None, now())),
                    message(create_definition(tx, "DEPARTMENT", None, now())),
                    message(create_definition(tx, "team", Some(&long), now())),
                    message(update_description(tx, 999, None)),
                ];
                Ok((created, refusals, definitions(tx)?))
            })
            .await
            .unwrap();
        // then
        assert_eq!((created.name.as_str(), created.description), ("department", None));
        assert!(refusals[0].starts_with("Invalid attribute name '1st': must match"));
        assert!(refusals[1].starts_with("Invalid attribute name ''") && refusals[2].contains("at most 64 chars"));
        assert_eq!(refusals[3], "Attribute name 'Email' collides with a built-in attribute");
        assert_eq!(refusals[4], "Attribute already exists: DEPARTMENT");
        assert_eq!(refusals[5], "Description too long: 257 chars (max 256)");
        assert_eq!(refusals[6], "Unknown attribute: id=999");
        let listed: Vec<_> = listed
            .iter()
            .map(|d| (d.name.as_str(), d.description.as_deref()))
            .collect();
        assert_eq!(listed, [("Badge", Some("Door badge")), ("department", None)]);
        assert_eq!(definition_name::RULES, ["is_well_formed", "is_not_built_in", "is_new"]);
    }

    #[tokio::test]
    async fn should_answer_built_ins_and_custom_values_and_only_a_verified_email() {
        // given
        let t = testing::org().await;
        // when
        let (verified, unverified, missing, refused, stored) = t
            .org
            .write(|tx| {
                let ada = testing::user(tx, "ada");
                let bob = testing::user(tx, "bob");
                exec(tx, "UPDATE users SET email_verified_at = NULL WHERE id = ?1", [bob])?;
                create_definition(tx, "department", None, now())?;
                create_definition(tx, "badge", None, now())?;
                update_profile(
                    tx,
                    ada,
                    &ProfileUpdate {
                        display_name: Some(" "),
                        first_name: Some("Ada"),
                        last_name: Some("Lovelace"),
                    },
                    now(),
                )?;
                let values = vec![
                    ("Department".to_string(), Some("R&D".to_string())),
                    ("badge".to_string(), None),
                    (" ".to_string(), Some("x".to_string())),
                ];
                replace_custom_values(tx, ada, &values, now())?;
                let refused = message(replace_custom_values(
                    tx,
                    ada,
                    &[("shoe".to_string(), None), ("hat".to_string(), None)],
                    now(),
                ));
                Ok((
                    values_of(tx, ada)?.unwrap(),
                    values_of(tx, bob)?.unwrap(),
                    values_of(tx, 999)?,
                    refused,
                    custom_values_of(tx, ada)?,
                ))
            })
            .await
            .unwrap();
        // then
        let keys = [
            "id",
            "externalId",
            "login",
            "email",
            "firstName",
            "lastName",
            "Department",
            "badge",
            "nope",
        ];
        let values = keys.map(|key| verified.value_for(key));
        assert_eq!(values[0], Some(verified.user_id.to_string()));
        assert_eq!(values[1].as_ref().map(String::len), Some(22));
        assert_eq!(
            &values[2..],
            [
                Some("ada".into()),
                Some("ada@example.com".into()),
                Some("Ada".into()),
                Some("Lovelace".into()),
                Some("R&D".into()),
                None,
                None
            ]
        );
        assert_eq!(
            (unverified.value_for("email"), unverified.value_for("firstName")),
            (None, None)
        );
        assert!(missing.is_none());
        assert_eq!(refused, "Keys not in the attribute bank: shoe, hat");
        assert_eq!(
            stored,
            [
                ("Department".to_string(), Some("R&D".to_string())),
                ("badge".to_string(), None)
            ]
        );
    }

    #[tokio::test]
    async fn should_report_usage_and_delete_a_definition_with_its_values() {
        // given
        let t = testing::org().await;
        // when
        let (used, unused, left, again) = t
            .org
            .write(|tx| {
                let ada = testing::user(tx, "ada");
                let department = create_definition(tx, "department", None, now())?;
                let badge = create_definition(tx, "badge", None, now())?;
                replace_custom_values(tx, ada, &[("department".to_string(), Some("R&D".to_string()))], now())?;
                let (used, unused) = (usage(tx, department.id)?, usage(tx, badge.id)?);
                delete_definition(tx, department.id)?;
                Ok((
                    used,
                    unused,
                    custom_values_of(tx, ada)?,
                    message(delete_definition(tx, department.id)),
                ))
            })
            .await
            .unwrap();
        // then
        assert!(used.is_used() && !unused.is_used());
        assert_eq!(used.users.iter().map(|u| u.1.as_str()).collect::<Vec<_>>(), ["ada"]);
        assert!(left.is_empty());
        assert!(again.starts_with("Unknown attribute: id="));
    }
}

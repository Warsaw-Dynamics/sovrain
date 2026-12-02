//! Organization backup (Java backup/**): the bundle, a JSON file of format `idp-org-export` holding one list per
//! exported table; its strict reader and the upgraders from every released version; the validator; optional
//! age encryption; the import, which builds a complete replacement database beside the live one under a
//! fresh customer master key; and the swap that puts it in place.
//!
//! Rows refer to each other by natural keys (user external id, group name, application slug), never by
//! database ids. Timestamps are the stored text, blobs base64. Secrets travel in the clear inside the bundle
//! (signing keys, SCIM tokens, password hashes), which is why an export is encrypted or acknowledged.
//!
//! Left behind on purpose (Java `BundleTables.EXCLUDED_*`; the test `should_cover_every_column_of_the_org_schema`
//! holds the list): sessions, tokens, consents, sign-in history, second factors and each user's progress
//! towards one, delegations and their events, SCIM sync state, API grants, keys of the old key hierarchy.
//!
//! The SQL of the SAML, OIDC, SCIM, vault and two-step tables lives in their own files as `BACKUP_TABLES`;
//! this file holds the tables of the identity core and the logic for all of them.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use anyhow::{Context as _, Result, anyhow};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use rusqlite::types::{ToSqlOutput, ValueRef};
use rusqlite::{Connection, ToSql, Transaction};
use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};

use crate::crypto::{self, KeyName, Keys};
use crate::domain::avatars::{self, AvatarStyle};
use crate::domain::{accounts, branding, custom_domains, groups};
use crate::rules;
use crate::tenancy::{self, Node, Org, OrgBusy, OrgHandle, Tenancy, Ts, all, custom_domain_index, exec, one, value};
use crate::web::page::is_java_whitespace;
use crate::{delegation, mfa, oidc, recovery, saml, scim, vault};

pub const FORMAT: &str = "idp-org-export";
pub const CURRENT_VERSION: i64 = UPGRADERS.len() as i64 + 1;
pub const MAX_IMPORT_BYTES: usize = 50 * 1024 * 1024;
const MEGABYTE: usize = 1024 * 1024;
const RECENT_EVENTS: i64 = 10;
const IMPORT_KEY_VALIDITY: Duration = Duration::from_secs(24 * 3600);

/// A backup the user has to fix or retry; every problem is shown to them as written.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
#[error("{}", .0.join("; "))]
pub struct Rejected(pub Vec<String>);

impl Rejected {
    fn one(problem: impl Into<String>) -> Rejected {
        Rejected(vec![problem.into()])
    }
}

// ---- JSON: a tree that keeps member order, a reader that refuses duplicate keys, Jackson's layout -----------------

#[derive(Clone, Debug, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Int(i64),
    Text(String),
    List(Vec<Json>),
    Object(Vec<(String, Json)>),
}

struct JsonVisitor;

impl<'de> Visitor<'de> for JsonVisitor {
    type Value = Json;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_unit<E>(self) -> Result<Json, E> {
        Ok(Json::Null)
    }

    fn visit_bool<E>(self, value: bool) -> Result<Json, E> {
        Ok(Json::Bool(value))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Json, E> {
        Ok(Json::Int(value))
    }

    fn visit_u64<E: de::Error>(self, value: u64) -> Result<Json, E> {
        i64::try_from(value)
            .map(Json::Int)
            .map_err(|_| E::custom(format!("the number {value} is out of range")))
    }

    fn visit_f64<E: de::Error>(self, value: f64) -> Result<Json, E> {
        Err(E::custom(format!("a backup holds whole numbers only, got {value}")))
    }

    fn visit_str<E>(self, value: &str) -> Result<Json, E> {
        Ok(Json::Text(value.to_string()))
    }

    fn visit_string<E>(self, value: String) -> Result<Json, E> {
        Ok(Json::Text(value))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut items: A) -> Result<Json, A::Error> {
        let mut list = Vec::new();
        while let Some(item) = items.next_element()? {
            list.push(item);
        }
        Ok(Json::List(list))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut entries: A) -> Result<Json, A::Error> {
        let mut members: Vec<(String, Json)> = Vec::new();
        let mut seen = HashSet::new();
        while let Some(key) = entries.next_key::<String>()? {
            // serde_json keeps the last of a repeated key; a backup with one is refused, as Java does.
            if !seen.insert(key.clone()) {
                return Err(de::Error::custom(format!("Duplicate field '{key}'")));
            }
            members.push((key, entries.next_value()?));
        }
        Ok(Json::Object(members))
    }
}

impl<'de> Deserialize<'de> for Json {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Json, D::Error> {
        deserializer.deserialize_any(JsonVisitor)
    }
}

impl Json {
    fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Object(members) => members.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    /// The member's text, or "" when it is absent or not text.
    fn text(&self, key: &str) -> &str {
        match self.get(key) {
            Some(Json::Text(text)) => text,
            _ => "",
        }
    }

    /// Replaces the member where it stands, or appends it.
    fn put(&mut self, key: &str, new: Json) {
        let Json::Object(members) = self else { return };
        match members.iter_mut().find(|(k, _)| k == key) {
            Some((_, old)) => *old = new,
            None => members.push((key.to_string(), new)),
        }
    }

    fn rows(&self, key: &str) -> &[Json] {
        match self.get(key) {
            Some(Json::List(rows)) => rows,
            _ => &[],
        }
    }

    /// Sets a field on every row of the list at `key`; nothing happens when there is no such list.
    fn put_in_each(&mut self, key: &str, field: &str, new: impl Fn() -> Json) -> Result<(), String> {
        let Json::Object(members) = self else {
            return Ok(());
        };
        let Some((_, Json::List(rows))) = members.iter_mut().find(|(k, _)| k == key) else {
            return Ok(());
        };
        for row in rows {
            if !matches!(row, Json::Object(_)) {
                return Err(format!("{key} holds a row that is not an object"));
            }
            row.put(field, new());
        }
        Ok(())
    }

    /// Jackson's `DefaultPrettyPrinter`, so a Rust export reads like a Java one: two spaces per object level,
    /// `"key" : value`, lists on one line with their objects opened in place.
    fn print(&self, depth: usize, out: &mut String) {
        match self {
            Json::Null => out.push_str("null"),
            Json::Bool(value) => _ = write!(out, "{value}"),
            Json::Int(value) => _ = write!(out, "{value}"),
            Json::Text(text) => out.push_str(&serde_json::to_string(text).expect("a string is always JSON")),
            Json::List(items) if items.is_empty() => out.push_str("[ ]"),
            Json::List(items) => {
                for (position, item) in items.iter().enumerate() {
                    out.push_str(if position == 0 { "[ " } else { ", " });
                    item.print(depth, out);
                }
                out.push_str(" ]");
            }
            Json::Object(members) if members.is_empty() => out.push_str("{ }"),
            Json::Object(members) => {
                for (position, (key, member)) in members.iter().enumerate() {
                    out.push_str(if position == 0 { "{\n" } else { ",\n" });
                    _ = write!(out, "{}\"{key}\" : ", "  ".repeat(depth + 1));
                    member.print(depth + 1, out);
                }
                _ = write!(out, "\n{}}}", "  ".repeat(depth));
            }
        }
    }
}

// ---- tables: how one table's rows leave a database for the bundle and come back into another -------------------

/// A bundle value. `Bytes` is base64 in the file.
#[derive(Clone, Debug, PartialEq)]
pub enum Val {
    Null,
    Text(String),
    Bool(bool),
    Int(i64),
    Bytes(Vec<u8>),
}

impl ToSql for Val {
    fn to_sql(&self) -> rusqlite::Result<ToSqlOutput<'_>> {
        Ok(match self {
            Val::Null => ToSqlOutput::Borrowed(ValueRef::Null),
            Val::Text(text) => ToSqlOutput::Borrowed(ValueRef::Text(text.as_bytes())),
            Val::Bool(flag) => ToSqlOutput::Borrowed(ValueRef::Integer(*flag as i64)),
            Val::Int(number) => ToSqlOutput::Borrowed(ValueRef::Integer(*number)),
            Val::Bytes(bytes) => ToSqlOutput::Borrowed(ValueRef::Blob(bytes)),
        })
    }
}

/// What a field holds, written after its name in [`Table::fields`]: nothing (text or null), `bool`, `int`
/// (32 bits), `long`, `long?` (or null), `bytes` (or null), and `sealed` / `sealed_text` for a secret that is
/// in the clear in the bundle and two columns, key id and ciphertext, in the database.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Kind {
    Text,
    Bool,
    Int,
    Long,
    OptionalLong,
    Bytes,
    Sealed,
    SealedText,
}

impl Kind {
    fn describe(self) -> &'static str {
        match self {
            Kind::Text | Kind::SealedText => "text or null",
            Kind::Bool => "true or false",
            Kind::Int => "a 32-bit whole number",
            Kind::Long => "a whole number",
            Kind::OptionalLong => "a whole number or null",
            Kind::Bytes | Kind::Sealed => "base64 text or null",
        }
    }
}

/// One section of the bundle. `fields` are the bundle's property names in file order; the SELECT returns one
/// column per field in that order (two for a sealed one), the INSERT binds `:<field>` (foreign keys are
/// resolved from natural keys by subselects).
pub struct Table {
    pub section: &'static str,
    /// The Java record's name, which the value checks print.
    pub row: &'static str,
    fields: &'static str,
    select: &'static str,
    insert: &'static str,
    /// The key the sealed field is encrypted under, and the INSERT's parameters for key id and ciphertext.
    secret: Option<(KeyName, &'static str, &'static str)>,
}

impl Table {
    pub const fn new(
        section: &'static str,
        row: &'static str,
        fields: &'static str,
        select: &'static str,
        insert: &'static str,
    ) -> Table {
        Table {
            section,
            row,
            fields,
            select,
            insert,
            secret: None,
        }
    }

    pub const fn sealed(self, key: KeyName, dek: &'static str, ciphertext: &'static str) -> Table {
        Table {
            secret: Some((key, dek, ciphertext)),
            ..self
        }
    }

    fn fields(&self) -> Vec<(&'static str, Kind)> {
        let kind_of = |kind: &str| match kind {
            "" => Kind::Text,
            "bool" => Kind::Bool,
            "int" => Kind::Int,
            "long" => Kind::Long,
            "long?" => Kind::OptionalLong,
            "bytes" => Kind::Bytes,
            "sealed" => Kind::Sealed,
            "sealed_text" => Kind::SealedText,
            other => panic!("unknown field kind '{other}' in section {}", self.section),
        };
        self.fields
            .split_whitespace()
            .map(|spec| spec.split_once(':').unwrap_or((spec, "")))
            .map(|(name, kind)| (name, kind_of(kind)))
            .collect()
    }

    fn index(&self, field: &str) -> usize {
        self.fields()
            .iter()
            .position(|(name, _)| *name == field)
            .unwrap_or_else(|| panic!("section {} has no field {field}", self.section))
    }
}

const ORGANIZATION: Table = Table::new(
    "organization",
    "Organization",
    "name insertedAt updatedAt",
    "SELECT name, inserted_at, updated_at FROM organization WHERE id = 1",
    // id 1: the organization row is read by that id. Slug and plan are the importing org's own.
    "INSERT INTO organization (id, name, slug, plan, inserted_at, updated_at)
     VALUES (1, :name, :slug, :plan, :insertedAt, :updatedAt)",
);

/// Users, groups, attributes, applications, custom domain, branding and recovery policy: tables without secrets.
const IDENTITY_TABLES: [Table; 11] = [
    Table::new(
        "attributeDefinitions",
        "AttributeDefinition",
        "name description insertedAt",
        "SELECT name, description, inserted_at FROM attribute_definitions ORDER BY id",
        "INSERT INTO attribute_definitions (name, description, inserted_at) VALUES (:name, :description, :insertedAt)",
    ),
    Table::new(
        "users",
        "User",
        "externalId login emailCanonical emailOriginal hashedPassword emailVerifiedAt invitedAt suspendedAt deletedAt
         timezone locale insertedAt updatedAt",
        "SELECT external_id, login, email_canonical, email_original, hashed_password, email_verified_at, invited_at,
                suspended_at, deleted_at, timezone, locale, inserted_at, updated_at FROM users ORDER BY id",
        "INSERT INTO users (external_id, login, email_canonical, email_original, hashed_password, email_verified_at,
                invited_at, suspended_at, deleted_at, timezone, locale, inserted_at, updated_at)
         VALUES (:externalId, :login, :emailCanonical, :emailOriginal, :hashedPassword, :emailVerifiedAt, :invitedAt,
                :suspendedAt, :deletedAt, :timezone, :locale, :insertedAt, :updatedAt)",
    ),
    Table::new(
        "userProfiles",
        "UserProfile",
        "user displayName firstName lastName insertedAt updatedAt",
        "SELECT u.external_id, p.display_name, p.first_name, p.last_name, p.inserted_at, p.updated_at
         FROM user_profiles p JOIN users u ON u.id = p.user_id ORDER BY p.id",
        "INSERT INTO user_profiles (user_id, display_name, first_name, last_name, inserted_at, updated_at)
         VALUES ((SELECT id FROM users WHERE external_id = :user), :displayName, :firstName, :lastName, :insertedAt,
                :updatedAt)",
    ),
    Table::new(
        "userAttributes",
        "UserAttribute",
        "user key value insertedAt",
        "SELECT u.external_id, a.\"key\", a.\"value\", a.inserted_at
         FROM user_attributes a JOIN users u ON u.id = a.user_id ORDER BY a.id",
        "INSERT INTO user_attributes (user_id, \"key\", \"value\", inserted_at)
         VALUES ((SELECT id FROM users WHERE external_id = :user), :key, :value, :insertedAt)",
    ),
    Table::new(
        "groups",
        "Group",
        "name description builtinKind system:bool defaultGroup:bool insertedAt updatedAt externalId
         requireTwoStep:bool",
        "SELECT name, description, builtin_kind, \"system\", default_group, inserted_at, updated_at, external_id,
                require_two_step FROM groups ORDER BY id",
        "INSERT INTO groups (name, description, builtin_kind, \"system\", default_group, inserted_at, updated_at,
                external_id, require_two_step)
         VALUES (:name, :description, :builtinKind, :system, :defaultGroup, :insertedAt, :updatedAt, :externalId,
                :requireTwoStep)",
    ),
    Table::new(
        "groupMemberships",
        "GroupMembership",
        "group user insertedAt",
        "SELECT g.name, u.external_id, m.inserted_at
         FROM group_memberships m JOIN groups g ON g.id = m.group_id JOIN users u ON u.id = m.user_id ORDER BY m.id",
        "INSERT INTO group_memberships (group_id, user_id, inserted_at)
         VALUES ((SELECT id FROM groups WHERE name = :group), (SELECT id FROM users WHERE external_id = :user),
                :insertedAt)",
    ),
    Table::new(
        "applications",
        "Application",
        "slug type name description status launcherUrl allowDelegation:bool insertedAt updatedAt requireTwoStep:bool",
        "SELECT slug, type, name, description, status, launcher_url, allow_delegation, inserted_at, updated_at,
                require_two_step FROM applications ORDER BY id",
        "INSERT INTO applications (slug, type, name, description, status, launcher_url, allow_delegation, inserted_at,
                updated_at, require_two_step)
         VALUES (:slug, :type, :name, :description, :status, :launcherUrl, :allowDelegation, :insertedAt, :updatedAt,
                :requireTwoStep)",
    ),
    Table::new(
        "applicationGroupAccess",
        "ApplicationGroupAccess",
        "application group role insertedAt",
        "SELECT a.slug, g.name, x.role, x.inserted_at FROM application_group_access x
         JOIN applications a ON a.id = x.application_id JOIN groups g ON g.id = x.group_id ORDER BY x.id",
        "INSERT INTO application_group_access (application_id, group_id, role, inserted_at)
         VALUES ((SELECT id FROM applications WHERE slug = :application), (SELECT id FROM groups WHERE name = :group),
                :role, :insertedAt)",
    ),
    // `primarySince`: when the org's identity URLs moved to this host; null while it is not primary.
    Table::new(
        "customDomains",
        "CustomDomain",
        "host createdAt primarySince",
        "SELECT host, created_at, primary_since FROM custom_domains ORDER BY host",
        "INSERT INTO custom_domains (host, created_at, primary_since) VALUES (:host, :createdAt, :primarySince)",
    ),
    Table::new(
        "orgBranding",
        "OrgBranding",
        "appName titlePrefix darkHeaderBg darkHeaderFg lightHeaderBg lightHeaderFg darkIcon:bytes darkIconType
         lightIcon:bytes lightIconType updatedAt",
        "SELECT app_name, title_prefix, dark_header_bg, dark_header_fg, light_header_bg, light_header_fg, dark_icon,
                dark_icon_type, light_icon, light_icon_type, updated_at FROM org_branding",
        "INSERT INTO org_branding (id, app_name, title_prefix, dark_header_bg, dark_header_fg, light_header_bg,
                light_header_fg, dark_icon, dark_icon_type, light_icon, light_icon_type, updated_at)
         VALUES (1, :appName, :titlePrefix, :darkHeaderBg, :darkHeaderFg, :lightHeaderBg, :lightHeaderFg, :darkIcon,
                :darkIconType, :lightIcon, :lightIconType, :updatedAt)",
    ),
    Table::new(
        "orgAccountRecovery",
        "OrgAccountRecovery",
        "passwordReset:bool resetRequiresSecondFactor:bool resetLinkMinutes:int emailTwoStepReset:bool
         notifyAdmins:bool endOtherSessions:bool notifyUser:bool updatedAt",
        "SELECT password_reset, reset_requires_second_factor, reset_link_minutes, email_two_step_reset, notify_admins,
                end_other_sessions, notify_user, updated_at FROM org_account_recovery",
        "INSERT INTO org_account_recovery (id, password_reset, reset_requires_second_factor, reset_link_minutes,
                email_two_step_reset, notify_admins, end_other_sessions, notify_user, updated_at)
         VALUES (1, :passwordReset, :resetRequiresSecondFactor, :resetLinkMinutes, :emailTwoStepReset, :notifyAdmins,
                :endOtherSessions, :notifyUser, :updatedAt)",
    ),
];

/// Users' photos and the org's generated-avatar style; last in the bundle, as Java appended them in version 11.
const AVATAR_TABLES: [Table; 2] = [
    Table::new(
        "userPhotos",
        "UserPhoto",
        "user id jpeg:bytes createdAt",
        "SELECT u.external_id, p.id, p.jpeg, p.created_at FROM user_photos p JOIN users u ON u.id = p.user_id
         ORDER BY p.user_id",
        "INSERT INTO user_photos (user_id, id, jpeg, created_at)
         VALUES ((SELECT id FROM users WHERE external_id = :user), :id, :jpeg, :createdAt)",
    ),
    Table::new(
        "avatarSettings",
        "AvatarSetting",
        "style updatedAt",
        "SELECT style, updated_at FROM avatar_settings",
        "INSERT INTO avatar_settings (id, style, updated_at) VALUES (1, :style, :updatedAt)",
    ),
];

/// The encrypted vault blob files the rows reference, named by their SHA-256; files, not a table.
const BLOB_FILES: Table = Table::new(
    "blobFiles",
    "VaultBlobFile",
    "blobSha256:bytes ciphertext:bytes",
    "",
    "",
);

/// The sections of the bundle's `vault` object, in file order.
const VAULT_SECTIONS: [&str; 16] = [
    "meks",
    "signingPublicKeys",
    "signingKeySeeds",
    "encryptionPublicKeys",
    "encryptionKeySeeds",
    "mekWraps",
    "trustedPeers",
    "entries",
    "entryVersions",
    "entryVersionKeys",
    "entryAccess",
    "entryVersionShares",
    "shareEnvelopes",
    "entryVersionBlobs",
    "blobFiles",
    "folderLayouts",
];

/// Every table section in insert order, parents before children: inserts resolve natural keys through rows
/// already written. It is also the order of the bundle's properties, the vault's tables being one object.
fn tables() -> Vec<&'static Table> {
    let (identity, org) = IDENTITY_TABLES.split_at(8);
    identity
        .iter()
        .chain(&saml::BACKUP_TABLES)
        .chain(&oidc::BACKUP_TABLES)
        .chain(&scim::BACKUP_TABLES)
        .chain(org)
        .chain(&DELEGATION_TABLES)
        .chain(&vault::BACKUP_TABLES)
        .chain([&mfa::BACKUP_TABLE])
        .chain(&AVATAR_TABLES)
        .collect()
}

fn is_of_vault(table: &Table) -> bool {
    VAULT_SECTIONS.contains(&table.section)
}

// ---- delegation's part ------------------------------------------------------------------------------------------

/// The delegation policy and the protected groups, as the stored rows: `delegation::load_policy` and
/// `save_policy` deal in the policy without its `updated_at`, which a bundle carries unchanged. At most one
/// policy row (none means delegation off); the delegations themselves and their events stay behind.
const DELEGATION_TABLES: [Table; 2] = [
    Table::new(
        "delegationPolicy",
        "DelegationPolicy",
        "mode maxDays:int requireMfa:bool notifyOwner:bool actorClaim:bool updatedAt",
        "SELECT mode, max_days, require_mfa, notify_owner, actor_claim, updated_at FROM delegation_policy",
        "INSERT INTO delegation_policy (id, mode, max_days, require_mfa, notify_owner, actor_claim, updated_at)
         VALUES (1, :mode, :maxDays, :requireMfa, :notifyOwner, :actorClaim, :updatedAt)",
    ),
    Table::new(
        "delegationProtectedGroups",
        "DelegationProtectedGroup",
        "group insertedAt",
        "SELECT g.name, p.inserted_at FROM delegation_protected_groups p JOIN groups g ON g.id = p.group_id
         ORDER BY g.name",
        "INSERT INTO delegation_protected_groups (group_id, inserted_at)
         VALUES ((SELECT id FROM groups WHERE name = :group), :insertedAt)",
    ),
];

/// Whether the org's new database has work for the delegation expiry sweep. Asked after the swap is in place, so
/// it never fails the import: when the database cannot be asked the answer is yes, and the sweep looks for itself.
/// Blocking.
fn has_delegation_work(org: &Org, now: Ts) -> bool {
    org.read_blocking(|db| delegation::has_work(db, now))
        .unwrap_or_else(|error| {
            tracing::warn!(
                slug = org.slug(),
                "could not ask the org whether it has delegation work, assuming it has: {error:#}"
            );
            true
        })
}

/// Keeps the org's mark for the delegation expiry sweep in step with its new database (Java DelegationSweep;
/// `delegation::follow_mark` without the web state).
fn follow_delegation_sweep(tenancy: &Tenancy, org: &Org, has_work: bool) {
    if let Err(error) = delegation::set_mark(tenancy, org.slug(), has_work) {
        tracing::warn!(
            slug = org.slug(),
            "could not update the delegation mark; the next restart looks at it again: {error:#}"
        );
    }
}

// ---- the bundle ------------------------------------------------------------------------------------------------

pub struct Section {
    table: &'static Table,
    rows: Vec<Vec<Val>>,
}

/// One row of a section, read by field name.
#[derive(Clone, Copy)]
struct Row<'a> {
    table: &'static Table,
    values: &'a [Val],
}

impl<'a> Row<'a> {
    fn text(&self, field: &str) -> Option<&'a str> {
        match &self.values[self.table.index(field)] {
            Val::Text(text) => Some(text),
            _ => None,
        }
    }

    fn flag(&self, field: &str) -> bool {
        self.values[self.table.index(field)] == Val::Bool(true)
    }

    fn int(&self, field: &str) -> i64 {
        match self.values[self.table.index(field)] {
            Val::Int(number) => number,
            _ => 0,
        }
    }

    fn bytes(&self, field: &str) -> Option<&'a [u8]> {
        match &self.values[self.table.index(field)] {
            Val::Bytes(bytes) => Some(bytes),
            _ => None,
        }
    }
}

impl Section {
    fn rows(&self) -> impl Iterator<Item = Row<'_>> {
        self.rows.iter().map(|values| Row {
            table: self.table,
            values,
        })
    }

    /// One field of every row; a null is `None`.
    fn column(&self, field: &str) -> Vec<Option<&str>> {
        self.rows().map(|row| row.text(field)).collect()
    }

    fn to_json(&self) -> Json {
        let fields = self.table.fields();
        let row = |values: &Vec<Val>| {
            let members = fields.iter().zip(values).map(|((name, _), value)| {
                let json = match value {
                    Val::Null => Json::Null,
                    Val::Text(text) => Json::Text(text.clone()),
                    Val::Bool(flag) => Json::Bool(*flag),
                    Val::Int(number) => Json::Int(*number),
                    Val::Bytes(bytes) => Json::Text(STANDARD.encode(bytes)),
                };
                (name.to_string(), json)
            });
            Json::Object(members.collect())
        };
        Json::List(self.rows.iter().map(row).collect())
    }
}

/// The version-current organization export: the organization row and one section per exported table.
pub struct Bundle {
    pub exported_by: Option<String>,
    pub exported_at: Option<String>,
    organization: Section,
    /// In the order of [`tables`], then the vault's blob files.
    sections: Vec<Section>,
}

impl Bundle {
    fn section(&self, name: &str) -> &Section {
        self.sections
            .iter()
            .find(|section| section.table.section == name)
            .unwrap_or_else(|| panic!("the bundle has no section {name}"))
    }

    /// How many rows the section holds, e.g. `count("users")`.
    pub fn count(&self, section: &str) -> usize {
        self.section(section).rows.len()
    }

    /// The bundle as the file Java writes: indented JSON, nulls written out.
    pub fn write(&self) -> Vec<u8> {
        let text = |value: &Option<String>| value.clone().map_or(Json::Null, Json::Text);
        let organization = match self.organization.to_json() {
            Json::List(mut rows) if rows.len() == 1 => rows.remove(0),
            _ => Json::Null,
        };
        let mut top = vec![
            ("format".to_string(), Json::Text(FORMAT.into())),
            ("version".to_string(), Json::Int(CURRENT_VERSION)),
            ("exportedBy".to_string(), text(&self.exported_by)),
            ("exportedAt".to_string(), text(&self.exported_at)),
            ("organization".to_string(), organization),
        ];
        let of_vault = |name: &&str| (name.to_string(), self.section(name).to_json());
        let vault = Json::Object(VAULT_SECTIONS.iter().map(of_vault).collect());
        for section in &self.sections {
            let name = section.table.section;
            if !is_of_vault(section.table) {
                top.push((name.to_string(), section.to_json()));
            } else if name == VAULT_SECTIONS[0] {
                top.push(("vault".to_string(), vault.clone()));
            }
        }
        compact(&Json::Object(top)).into_bytes()
    }

    /// Reads a bundle file of any released version: strict JSON (no duplicate keys, nothing after the value),
    /// upgraded to the current version, then every property present, known and of its type.
    pub fn read(file: &[u8]) -> Result<Bundle, Rejected> {
        let json = file.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(file);
        let not_json = |why: String| Rejected::one(format!("The file is not a JSON organization export: {why}"));
        let mut tree: Json = serde_json::from_slice(json).map_err(|e| not_json(e.to_string()))?;
        is_an_export(&tree)?;
        let version = match tree.get("version") {
            Some(Json::Int(version)) => *version,
            _ => 0,
        };
        importable_version(version, tree.get("version"))?;
        for from in version..CURRENT_VERSION {
            UPGRADERS[from as usize - 1](&mut tree)
                .map_err(|why| Rejected::one(format!("The backup does not match bundle version {from}: {why}")))?;
            tree.put("version", Json::Int(from + 1));
        }
        Bundle::typed(tree).map_err(|why| {
            Rejected::one(format!(
                "The backup does not match bundle version {CURRENT_VERSION}: {why}"
            ))
        })
    }

    fn typed(tree: Json) -> Result<Bundle, String> {
        let mut top = Members::of(tree, "the bundle")?;
        let text = |value: Json, name: &str| typed(value, Kind::Text, name).map(text_of);
        let (_format, _version) = (top.take("format")?, top.take("version")?);
        let exported_by = text(top.take("exportedBy")?, "exportedBy")?;
        let exported_at = text(top.take("exportedAt")?, "exportedAt")?;
        let organization = Section {
            table: &ORGANIZATION,
            rows: vec![row_of(&ORGANIZATION, top.take("organization")?, "organization")?],
        };
        let mut vault = Members::of(top.take("vault")?, "vault")?;
        let mut sections = Vec::new();
        for table in tables().into_iter().chain([&BLOB_FILES]) {
            let source = if is_of_vault(table) { &mut vault } else { &mut top };
            sections.push(Section {
                table,
                rows: rows_of(table, source.take(table.section)?)?,
            });
        }
        vault.finish()?;
        top.finish()?;
        Ok(Bundle {
            exported_by,
            exported_at,
            organization,
            sections,
        })
    }
}

fn text_of(value: Val) -> Option<String> {
    match value {
        Val::Text(text) => Some(text),
        _ => None,
    }
}

rules! {
    fn is_an_export(tree: &Json) -> Result<(), Rejected> {
        is_an_object: matches!(tree, Json::Object(_))
            => Rejected::one("The file is not a JSON organization export: expected a JSON object."),
        names_our_format: tree.text("format") == FORMAT
            => Rejected::one(format!("Not a Sovrain organization export (format '{}').", tree.text("format"))),
    }
}

rules! {
    fn importable_version(version: i64, written: Option<&Json>) -> Result<(), Rejected> {
        has_a_valid_version: version >= 1 => Rejected::one(format!(
            "The backup has no valid version: '{}'.", written.map(compact).unwrap_or_default())),
        is_not_from_a_newer_idp: version <= CURRENT_VERSION => Rejected::one(format!(
            "This backup was made by a newer Sovrain (bundle version {version}); this node imports versions 1–{CURRENT_VERSION}.")),
    }
}

fn compact(value: &Json) -> String {
    let mut out = String::new();
    value.print(0, &mut out);
    out
}

/// The members of one object, each taken exactly once: what is missing and what is left over are both refused.
struct Members {
    what: String,
    members: Vec<(String, Json)>,
}

impl Members {
    fn of(value: Json, what: &str) -> Result<Members, String> {
        match value {
            Json::Object(members) => Ok(Members {
                what: what.to_string(),
                members,
            }),
            _ => Err(format!("{what} must be an object")),
        }
    }

    fn take(&mut self, name: &str) -> Result<Json, String> {
        match self.members.iter().position(|(key, _)| key == name) {
            Some(position) => Ok(self.members.remove(position).1),
            None => Err(format!("Missing property '{name}' in {}", self.what)),
        }
    }

    fn finish(self) -> Result<(), String> {
        match self.members.first() {
            Some((name, _)) => Err(format!("Unrecognized field \"{name}\" in {}", self.what)),
            None => Ok(()),
        }
    }
}

fn rows_of(table: &Table, value: Json) -> Result<Vec<Vec<Val>>, String> {
    let Json::List(rows) = value else {
        return Err(format!("{} must be a list", table.section));
    };
    rows.into_iter()
        .enumerate()
        .map(|(position, row)| row_of(table, row, &format!("{}[{position}]", table.section)))
        .collect()
}

fn row_of(table: &Table, value: Json, what: &str) -> Result<Vec<Val>, String> {
    let mut members = Members::of(value, what)?;
    let mut values = Vec::new();
    for (name, kind) in table.fields() {
        values.push(typed(members.take(name)?, kind, &format!("{what}.{name}"))?);
    }
    members.finish()?;
    Ok(values)
}

/// No coercion: a number is not text, text is not a number, and only what may be null in Java may be null.
fn typed(value: Json, kind: Kind, at: &str) -> Result<Val, String> {
    Ok(match (kind, value) {
        (Kind::Text | Kind::SealedText | Kind::Bytes | Kind::Sealed | Kind::OptionalLong, Json::Null) => Val::Null,
        (Kind::Text | Kind::SealedText, Json::Text(text)) => Val::Text(text),
        (Kind::Bytes | Kind::Sealed, Json::Text(text)) => Val::Bytes(
            STANDARD
                .decode(&text)
                .map_err(|error| format!("{at} is not base64: {error}"))?,
        ),
        (Kind::Bool, Json::Bool(flag)) => Val::Bool(flag),
        (Kind::Int, Json::Int(number)) if i32::try_from(number).is_ok() => Val::Int(number),
        (Kind::Long | Kind::OptionalLong, Json::Int(number)) => Val::Int(number),
        (kind, _) => return Err(format!("{at} must be {}", kind.describe())),
    })
}

// ---- upgraders: one per released version before the current one -------------------------------------------------

type Upgrader = fn(&mut Json) -> Result<(), String>;

/// Each rewrites a bundle tree of its version into the shape of the next (add a field with its default, rename,
/// move); the first upgrades version 1. Never edited once released: files of that version live on customers'
/// disks.
const UPGRADERS: [Upgrader; 11] = [
    // Version 2 adds `customDomains[].primarySince`; a version 1 domain was never primary.
    |tree| {
        if tree.get("customDomains").is_none() {
            tree.put("customDomains", Json::List(Vec::new()));
        }
        tree.put_in_each("customDomains", "primarySince", || Json::Null)
    },
    // Version 3 adds `groups[].externalId`, the id the API names a group by. Groups from older bundles get a
    // fresh one: no script can have stored an id the version 2 server never showed.
    |tree| {
        if tree.get("groups").is_none() {
            tree.put("groups", Json::List(Vec::new()));
        }
        tree.put_in_each("groups", "externalId", || Json::Text(crypto::global_id()))
    },
    // Version 4 adds `orgBranding`; older bundles had none, so the org keeps the Sovrain defaults.
    |tree| {
        tree.put("orgBranding", Json::List(Vec::new()));
        Ok(())
    },
    // Version 5 adds `orgAccountRecovery`; older bundles had none, so the org keeps the default policy.
    |tree| {
        tree.put("orgAccountRecovery", Json::List(Vec::new()));
        Ok(())
    },
    // Version 6 adds account delegation. Older bundles had none: every application stays closed to it, there is
    // no policy row (delegation off), and the built-in Owners and Admins groups are protected, as in a new org.
    |tree| {
        tree.put_in_each("applications", "allowDelegation", || Json::Bool(false))?;
        tree.put("delegationPolicy", Json::List(Vec::new()));
        let exported_at = tree.text("exportedAt").to_string();
        let protect = |group: &Json| {
            Json::Object(vec![
                ("group".to_string(), Json::Text(group.text("name").to_string())),
                ("insertedAt".to_string(), Json::Text(exported_at.clone())),
            ])
        };
        let protected = tree
            .rows("groups")
            .iter()
            .filter(|group| ["OWNERS", "ADMINS"].contains(&group.text("builtinKind")))
            .map(protect)
            .collect();
        tree.put("delegationProtectedGroups", Json::List(protected));
        Ok(())
    },
    // Version 7 adds the SAML class sent after a second factor. Older bundles get REFEDS MFA, as every existing
    // application did when the column arrived.
    |tree| tree.put_in_each("samlConfigs", "mfaContextClass", || Json::Text("REFEDS_MFA".into())),
    // Version 8 adds the `vault` section; older bundles predate the password manager, so it is empty.
    |tree| {
        let empty = |name: &&str| (name.to_string(), Json::List(Vec::new()));
        tree.put("vault", Json::Object(VAULT_SECTIONS.iter().map(empty).collect()));
        Ok(())
    },
    // Version 9 adds the two-step sign-in policy. Older bundles had none: no policy row (two-step sign-in
    // optional), and no group requires it.
    |tree| {
        tree.put_in_each("groups", "requireTwoStep", || Json::Bool(false))?;
        tree.put("twoStepPolicy", Json::List(Vec::new()));
        Ok(())
    },
    // Version 10 lets an application require two-step sign-in. No application of an older bundle did.
    |tree| tree.put_in_each("applications", "requireTwoStep", || Json::Bool(false)),
    // Version 11 adds users' photos and the avatar style. Older bundles had neither: generated avatars, paper.
    |tree| {
        tree.put("userPhotos", Json::List(Vec::new()));
        tree.put("avatarSettings", Json::List(Vec::new()));
        Ok(())
    },
    // Version 12 adds dynamic client registration. Older bundles had none: registration is closed, and no client
    // came from it or names an address for sign-in started at the launcher.
    |tree| {
        tree.put_in_each("oidcClients", "initiateLoginUri", || Json::Null)?;
        tree.put_in_each("oidcClients", "registrationTokenHash", || Json::Null)?;
        tree.put("oidcRegistrationPolicy", Json::List(Vec::new()));
        Ok(())
    },
];

// ---- export: a whole organization, secrets decrypted, from one consistent snapshot -----------------------------

/// A stored column as its bundle value; what Java's JDBC getters make of a column of another type.
fn stored(column: ValueRef<'_>, kind: Kind) -> Val {
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
    match (kind, column) {
        (Kind::Bool, ValueRef::Integer(number)) => Val::Bool(number != 0),
        (Kind::Bool, _) => Val::Bool(false),
        (Kind::Int | Kind::Long, ValueRef::Integer(number)) => Val::Int(number),
        (Kind::Int | Kind::Long, _) => Val::Int(0),
        (_, ValueRef::Null) => Val::Null,
        (Kind::OptionalLong, ValueRef::Integer(number)) => Val::Int(number),
        (Kind::Bytes, ValueRef::Blob(bytes) | ValueRef::Text(bytes)) => Val::Bytes(bytes.to_vec()),
        (_, ValueRef::Text(bytes) | ValueRef::Blob(bytes)) => Val::Text(text(bytes)),
        (_, ValueRef::Integer(number)) => Val::Text(number.to_string()),
        (_, ValueRef::Real(number)) => Val::Text(number.to_string()),
    }
}

/// Opens a sealed column pair; a connection that never got a token has neither and exports null.
fn reveal(db: &Connection, keys: &Keys, row: &rusqlite::Row<'_>, column: usize, kind: Kind) -> Result<Val> {
    let sealed: (Option<i64>, Option<Vec<u8>>) = (row.get(column)?, row.get(column + 1)?);
    let (Some(dek_id), Some(ciphertext)) = sealed else {
        return Ok(Val::Null);
    };
    let plain = keys.decrypt_with(db, &crypto::kid_for_id(db, dek_id)?, &ciphertext)?;
    Ok(match kind {
        Kind::SealedText => Val::Text(String::from_utf8(plain).context("a sealed text is not UTF-8")?),
        _ => Val::Bytes(plain),
    })
}

fn read_section(db: &Connection, keys: &Keys, table: &'static Table) -> Result<Section> {
    let fields = table.fields();
    let mut statement = db.prepare(table.select)?;
    let mut found = statement.query([])?;
    let mut rows = Vec::new();
    while let Some(row) = found.next()? {
        let (mut values, mut column) = (Vec::with_capacity(fields.len()), 0);
        for (_, kind) in &fields {
            if matches!(kind, Kind::Sealed | Kind::SealedText) {
                values.push(reveal(db, keys, row, column, *kind)?);
                column += 2;
            } else {
                values.push(stored(row.get_ref(column)?, *kind));
                column += 1;
            }
        }
        rows.push(values);
    }
    Ok(Section { table, rows })
}

/// Reads the organization into a bundle. One transaction: the snapshot is consistent and holds SQLite's shared
/// lock only as long as the reads; the blob files are read inside it so rows and files agree.
pub fn export_bundle(db: &Connection, keys: &Keys, blobs: &Path, now: Ts) -> Result<Bundle> {
    let snapshot = db.unchecked_transaction()?;
    let organization = read_section(&snapshot, keys, &ORGANIZATION)?;
    let mut sections = Vec::new();
    for table in tables() {
        sections.push(read_section(&snapshot, keys, table)?);
    }
    let mut bundle = Bundle {
        exported_by: Some(concat!("idp ", env!("CARGO_PKG_VERSION")).to_string()),
        exported_at: Some(now.to_java_string()),
        organization,
        sections,
    };
    let mut files: Vec<Vec<Val>> = Vec::new();
    let mut carried = HashSet::new();
    for reference in bundle.section("entryVersionBlobs").rows() {
        let sha256 = reference.bytes("blobSha256").unwrap_or_default();
        if carried.insert(sha256) {
            let ciphertext = vault::read_blob(blobs, sha256)?;
            files.push(vec![Val::Bytes(sha256.to_vec()), Val::Bytes(ciphertext)]);
        }
    }
    bundle.sections.push(Section {
        table: &BLOB_FILES,
        rows: files,
    });
    Ok(bundle)
}

// ---- validation: everything that would make a bundle import wrongly or fail halfway, found before any write ----

/// Text columns the app reads back as enums; there are no CHECK constraints on them, so a hand-edited bundle
/// would otherwise import cleanly and then fail on every read of the row. `Row.field: names as Java lists them`.
const ENUM_COLUMNS: [&str; 19] = [
    "Group.builtinKind: ALL, OWNERS, ADMINS",
    "Application.type: SAML, OIDC, SCIM",
    "Application.status: ACTIVE, DISABLED",
    "SamlConfig.signScope: ASSERTION, RESPONSE, BOTH",
    "SamlConfig.mfaContextClass: REFEDS_MFA, MICROSOFT_MULTIPLE_AUTHN, PASSWORD_PROTECTED_TRANSPORT",
    "SamlConfig.encryptionScope: ASSERTION, NAMEID, ATTRIBUTES",
    "SamlConfig.sloSpBinding: HTTP_REDIRECT, HTTP_POST",
    "SamlConfig.metadataSourceType: URL, FILE, XML, MANUAL",
    "SamlAcsEndpoint.binding: HTTP_POST, HTTP_ARTIFACT",
    "SamlAcsEndpoint.source: METADATA, MANUAL",
    "SamlSpCertificate.certUse: SIGNING, ENCRYPTION, SIGNING_ENCRYPTION",
    "SamlSpCertificate.source: METADATA_URL, METADATA_FILE, MANUAL",
    "SamlSigningKey.status: ACTIVE, NEXT, RETIRED",
    "OidcSigningKey.status: ACTIVE, NEXT, RETIRED",
    "OidcClient.clientType: CONFIDENTIAL, PUBLIC",
    "ScimConnection.paginationMode: INDEX, CURSOR",
    "ScimConnection.usernameSource: EMAIL, LOGIN, ID, EXTERNAL_ID",
    "ScimConnection.deprovBehavior: DEACTIVATE, DELETE",
    "TwoStepPolicy.requirement: OFF, OPTIONAL, ADMINS, EVERYONE",
];

fn shown(value: Option<&str>) -> &str {
    value.unwrap_or("null")
}

/// Whether Java's `Instant.parse` reads it: `[-]yyyy-MM-ddTHH:mm:ss[.fraction]` and `Z` or an offset.
fn is_instant(value: &str) -> bool {
    let shape = |text: &str, pattern: &str| {
        text.len() == pattern.len()
            && text.bytes().zip(pattern.bytes()).all(|(c, p)| match p {
                b'0' => c.is_ascii_digit(),
                b'T' => c.eq_ignore_ascii_case(&b'T'),
                _ => c == p,
            })
    };
    let Some(zone) = value
        .rfind(['Z', 'z', '+'])
        .or_else(|| value.rfind('-').filter(|at| *at > 10))
    else {
        return false;
    };
    let (local, offset) = value.split_at(zone);
    let (seconds, fraction) = local.split_once('.').unwrap_or((local, "0"));
    shape(seconds.trim_start_matches('-'), "0000-00-00T00:00:00")
        && (1..=9).contains(&fraction.len())
        && fraction.bytes().all(|c| c.is_ascii_digit())
        && (offset.eq_ignore_ascii_case("Z") || shape(&offset[1..], "00:00") || shape(&offset[1..], "00:00:00"))
        && Ts::parse(value).is_ok()
}

/// Values of every table section but the vault's, the organization row first.
fn value_problems(bundle: &Bundle) -> Vec<String> {
    let mut problems = Vec::new();
    let sections = bundle.sections.iter().filter(|section| !is_of_vault(section.table));
    for section in [&bundle.organization].into_iter().chain(sections) {
        let (table, fields) = (section.table, section.table.fields());
        for (values, (name, _)) in section.rows.iter().flat_map(|row| row.iter().zip(&fields)) {
            let Val::Text(value) = values else { continue };
            let label = format!("{}.{name} '{value}'", table.row);
            if (name.ends_with("At") || ["validFrom", "validTo", "primarySince"].contains(name)) && !is_instant(value) {
                problems.push(format!("{label} is not an ISO-8601 instant"));
                continue;
            }
            let column = format!("{}.{name}: ", table.row);
            let names = ENUM_COLUMNS.iter().find_map(|listed| listed.strip_prefix(&column));
            if let Some(names) = names.filter(|names| !names.split(", ").any(|n| n == value)) {
                problems.push(format!("{label} is not one of {names}"));
            }
        }
    }
    problems
}

/// The kinds of thing rows refer to: (name in messages, section, key field).
const TARGETS: [(&str, &str, &str); 6] = [
    ("user", "users", "externalId"),
    ("group", "groups", "name"),
    ("application", "applications", "slug"),
    ("SAML application", "samlConfigs", "application"),
    ("OIDC application", "oidcClients", "application"),
    ("SCIM application", "scimConnections", "application"),
];

/// `what|section|field|target`: every field that names a row of a target, in the order Java checks them.
const REFERENCES: [&str; 22] = [
    "user profile|userProfiles|user|user",
    "user attribute|userAttributes|user|user",
    "user photo|userPhotos|user|user",
    "group membership|groupMemberships|group|group",
    "application group access|applicationGroupAccess|application|application",
    "application group access|applicationGroupAccess|group|group",
    "SAML config|samlConfigs|application|application",
    "SAML ACS endpoint|samlAcsEndpoints|application|SAML application",
    "SAML SP certificate|samlSpCertificates|application|SAML application",
    "SAML signing key|samlSigningKeys|application|SAML application",
    "SAML attribute mapping|samlAttributeMappings|application|SAML application",
    "OIDC client|oidcClients|application|application",
    "OIDC redirect URI|oidcRedirectUris|application|OIDC application",
    "OIDC post-logout redirect URI|oidcPostLogoutRedirectUris|application|OIDC application",
    "OIDC claim mapping|oidcClaimMappings|application|OIDC application",
    "SCIM connection|scimConnections|application|application",
    "SCIM mapping|scimMappings|application|SCIM application",
    "SCIM scope group|scimScopeGroups|application|SCIM application",
    "SCIM scope group|scimScopeGroups|group|group",
    "SCIM scope user|scimScopeUsers|application|SCIM application",
    "SCIM scope user|scimScopeUsers|user|user",
    "delegation protected group|delegationProtectedGroups|group|group",
];

/// Rows that refer to a user, group or application the bundle does not have.
fn reference_problems(b: &Bundle) -> Vec<String> {
    let known = |kind: &str| -> HashSet<Option<&str>> {
        let target = TARGETS.iter().find(|target| target.0 == kind);
        let (_, section, key) = target.expect("a reference names a listed target");
        b.section(section).column(key).into_iter().collect()
    };
    let unresolved = |what: &str, value: Option<&str>, kind: &str| {
        let value = shown(value);
        format!("{what} refers to {kind} '{value}', which is not in this backup")
    };
    let mut problems = Vec::new();
    for reference in REFERENCES {
        let parts: Vec<&str> = reference.split('|').collect();
        let (what, section, field, kind) = (parts[0], parts[1], parts[2], parts[3]);
        if (section, field) == ("groupMemberships", "group") {
            // Before the memberships' groups: each membership's user, named with its group.
            let users = known("user");
            let orphans = b.section(section).rows().filter(|m| !users.contains(&m.text("user")));
            problems.extend(orphans.map(|m| {
                let what = format!("group membership of '{}'", shown(m.text("group")));
                unresolved(&what, m.text("user"), "user")
            }));
        }
        let keys = known(kind);
        let values = b.section(section).column(field);
        let missing = values.into_iter().filter(|value| !keys.contains(value));
        problems.extend(missing.map(|value| unresolved(what, value, kind)));
    }
    problems
}

fn duplicates<'a>(what: &str, values: impl IntoIterator<Item = Option<&'a str>>) -> Vec<String> {
    let (mut seen, mut twice) = (HashSet::new(), Vec::new());
    for value in values {
        if !seen.insert(value) && !twice.contains(&value) {
            twice.push(value);
        }
    }
    let problem = |value: Option<&str>| format!("{what} '{}' appears more than once", shown(value));
    twice.into_iter().map(problem).collect()
}

/// Keys the database, or the app, wants unique. A deleted user keeps a login a live user may have reused.
fn uniqueness_problems(b: &Bundle) -> Vec<String> {
    let column = |section: &str, field: &str| b.section(section).column(field);
    let live: Vec<Row<'_>> = b
        .section("users")
        .rows()
        .filter(|u| u.text("deletedAt").is_none())
        .collect();
    let verified = live.iter().filter(|u| u.text("emailVerifiedAt").is_some());
    let mut problems = duplicates("user externalId", column("users", "externalId"));
    problems.extend(duplicates("user photo", column("userPhotos", "user")));
    problems.extend(duplicates("photo id", column("userPhotos", "id")));
    problems.extend(duplicates("login", live.iter().map(|u| u.text("login"))));
    problems.extend(duplicates("verified email", verified.map(|u| u.text("emailCanonical"))));
    for (what, section, field) in [
        ("attribute name", "attributeDefinitions", "name"),
        ("group name", "groups", "name"),
        ("built-in group", "groups", "builtinKind"),
        ("application slug", "applications", "slug"),
        ("SAML config of application", "samlConfigs", "application"),
        ("SAML entity ID", "samlConfigs", "entityId"),
        ("OIDC client of application", "oidcClients", "application"),
        ("OIDC client_id", "oidcClients", "clientId"),
        ("SCIM connection of application", "scimConnections", "application"),
        ("OIDC kid", "oidcSigningKeys", "kid"),
        ("custom domain", "customDomains", "host"),
        ("delegation protected group", "delegationProtectedGroups", "group"),
    ] {
        let values = column(section, field)
            .into_iter()
            .filter(|value| field != "builtinKind" || value.is_some());
        problems.extend(duplicates(what, values));
    }
    problems
}

/// Someone must be able to sign in to the imported org as an owner.
fn owner_problem(b: &Bundle) -> Option<String> {
    let groups = b.section("groups");
    let Some(owners) = groups.rows().find(|g| g.text("builtinKind") == Some("OWNERS")) else {
        return Some("the backup has no Owners group".to_string());
    };
    let can_sign_in: HashSet<Option<&str>> = b
        .section("users")
        .rows()
        .filter(|u| u.text("deletedAt").is_none() && u.text("hashedPassword").is_some())
        .map(|u| u.text("externalId"))
        .collect();
    let signable = |m: Row<'_>| m.text("group") == owners.text("name") && can_sign_in.contains(&m.text("user"));
    if b.section("groupMemberships").rows().any(signable) {
        return None;
    }
    Some("no owner in this backup can sign in: the Owners group needs a member with a password".to_string())
}

/// At most one row of an org-wide setting.
fn single_row_problem(b: &Bundle, section: &str, what: &str) -> Option<String> {
    let rows = b.count(section);
    (rows > 1).then(|| format!("the backup has {rows} {what}; an organization has at most one"))
}

/// The admin form's rules, applied to an imported bundle: its colours end up in inline CSS.
fn branding_problems(b: &Bundle) -> Vec<String> {
    // The form trims before it stores; an import stores the bundle's text as is, so it must already be trimmed.
    let text = |field: &str, raw: Option<&str>, rule: fn(&str) -> Option<String>| match raw {
        None => Some(format!("{field} is missing.")),
        Some(raw) if raw != raw.trim_matches(is_java_whitespace) => {
            Some(format!("{field} must not start or end with spaces, got '{raw}'."))
        }
        Some(raw) => rule(raw),
    };
    let icon = |bytes: Option<&[u8]>, kind: Option<&str>| match bytes {
        None => kind.map(|kind| format!("icon type '{kind}' without an icon")),
        Some(bytes) => branding::icon_problem(bytes).or_else(|| {
            (branding::icon_content_type(bytes) != kind)
                .then(|| format!("icon type '{}' does not match its bytes", shown(kind)))
        }),
    };
    let colour = |value: Option<&str>| branding::stored_colour_problem(value.unwrap_or_default());
    let of_row = |row: Row<'_>| {
        [
            text("Application name", row.text("appName"), branding::app_name_problem),
            text("Title prefix", row.text("titlePrefix"), branding::title_prefix_problem),
            colour(row.text("darkHeaderBg")),
            colour(row.text("darkHeaderFg")),
            colour(row.text("lightHeaderBg")),
            colour(row.text("lightHeaderFg")),
            icon(row.bytes("darkIcon"), row.text("darkIconType")),
            icon(row.bytes("lightIcon"), row.text("lightIconType")),
        ]
    };
    let rows = b.section("orgBranding").rows().flat_map(of_row).flatten();
    single_row_problem(b, "orgBranding", "branding rows")
        .into_iter()
        .chain(rows.map(|problem| format!("branding: {problem}")))
        .collect()
}

/// The admin pages' rules for the recovery policy, the two-step policy and the groups that require a second
/// step. A system group is covered by the policy instead, and its switch could not be turned off again.
fn policy_problems(b: &Bundle) -> Vec<String> {
    let recovery = b.section("orgAccountRecovery").rows().filter_map(|row| {
        recovery::reset_link_minutes_problem(row.int("resetLinkMinutes")).map(|p| format!("account recovery: {p}"))
    });
    let grace = b
        .section("twoStepPolicy")
        .rows()
        .filter_map(|row| mfa::grace_problem(row.int("graceDays")).map(|p| format!("two-step policy: {p}")));
    let system_groups = b
        .section("groups")
        .rows()
        .filter(|group| group.flag("system") && group.flag("requireTwoStep"))
        .map(|group| {
            let name = shown(group.text("name"));
            format!("group '{name}' is a system group and cannot require two-step sign-in")
        });
    single_row_problem(b, "orgAccountRecovery", "account recovery rows")
        .into_iter()
        .chain(recovery)
        .chain(single_row_problem(b, "twoStepPolicy", "two-step policy rows"))
        .chain(grace)
        .chain(system_groups)
        .collect()
}

fn count_of(rows: &[Row<'_>], status: &str) -> usize {
    rows.iter().filter(|row| row.text("status") == Some(status)).count()
}

fn oidc_key_problem(key: Row<'_>) -> Option<String> {
    let label = format!("OIDC signing key '{}'", shown(key.text("kid")));
    let public = key.bytes("publicKeyDer").unwrap_or_default();
    let unreadable = |why: String| Some(format!("{label}: key material is not readable ({why})"));
    match oidc::key_thumbprint(public) {
        Err(error) => return unreadable(error.to_string()),
        Ok(thumbprint) if Some(thumbprint.as_str()) != key.text("kid") => {
            return Some(format!("{label}: kid is not the RFC 7638 thumbprint of its public key"));
        }
        Ok(_) => {}
    }
    let private = key.bytes("privateKeyPkcs8").unwrap_or_default();
    match saml::key_pair_matches(private, public, key.text("signatureAlgorithm").unwrap_or_default()) {
        Err(why) => unreadable(why),
        Ok(false) => Some(format!("{label}: private key does not match its public key")),
        Ok(true) => None,
    }
}

fn saml_key_problem(key: Row<'_>) -> Option<String> {
    let label = format!("application '{}': SAML signing key", shown(key.text("application")));
    let unreadable = |why: String| Some(format!("{label} is not readable ({why})"));
    let certificate = match saml::Certificate::from_pem(key.text("pemCertificate").unwrap_or_default()) {
        Ok(certificate) => certificate,
        Err(why) => return unreadable(why),
    };
    if Some(certificate.fingerprint().as_str()) != key.text("fingerprint") {
        return Some(format!("{label} fingerprint is not its certificate's"));
    }
    let private = key.bytes("privateKeyPkcs8").unwrap_or_default();
    let algorithm = key.text("signatureAlgorithm").unwrap_or_default();
    match saml::key_pair_matches(private, &certificate.spki, algorithm) {
        Err(why) => unreadable(why),
        Ok(false) => Some(format!("{label} certificate does not match its private key")),
        Ok(true) => None,
    }
}

fn sp_certificate_problem(certificate: Row<'_>) -> Option<String> {
    let label = format!(
        "application '{}': SP certificate",
        shown(certificate.text("application"))
    );
    let fingerprint = certificate.text("fingerprint");
    match saml::Certificate::from_pem(certificate.text("pem").unwrap_or_default()) {
        Err(why) => Some(format!("{label} is not readable ({why})")),
        Ok(parsed) if Some(parsed.fingerprint().as_str()) == fingerprint => None,
        Ok(_) => Some(format!(
            "{label} fingerprint '{}' is not its certificate's",
            shown(fingerprint)
        )),
    }
}

/// Key material in a bundle is what it claims to be: parsable, matching, and in a valid status mix.
fn key_problems(b: &Bundle) -> Vec<String> {
    let mut problems = Vec::new();
    let oidc_keys: Vec<Row<'_>> = b.section("oidcSigningKeys").rows().collect();
    // An org that never signed has no keys: they are created on first use.
    let (active, next) = (count_of(&oidc_keys, "ACTIVE"), count_of(&oidc_keys, "NEXT"));
    if !oidc_keys.is_empty() && active != 1 {
        problems.push(format!("OIDC signing keys: exactly one must be ACTIVE, found {active}"));
    }
    if next > 1 {
        problems.push(format!("OIDC signing keys: at most one may be NEXT, found {next}"));
    }
    problems.extend(oidc_keys.into_iter().filter_map(oidc_key_problem));
    let saml_keys: Vec<Row<'_>> = b.section("samlSigningKeys").rows().collect();
    let mut applications: Vec<Option<&str>> = saml_keys.iter().map(|key| key.text("application")).collect();
    applications.dedup();
    for application in applications {
        let of_app: Vec<Row<'_>> = saml_keys
            .iter()
            .filter(|key| key.text("application") == application)
            .copied()
            .collect();
        if count_of(&of_app, "ACTIVE") > 1 || count_of(&of_app, "NEXT") > 1 {
            let application = shown(application);
            problems.push(format!(
                "application '{application}': at most one SAML signing key may be ACTIVE and one NEXT"
            ));
        }
    }
    problems.extend(saml_keys.into_iter().filter_map(saml_key_problem));
    problems.extend(
        b.section("samlSpCertificates")
            .rows()
            .filter_map(sp_certificate_problem),
    );
    problems
}

/// Why `host` cannot come along into `slug`, in words shown to the user: the host rules the Custom domain
/// page applies, and no other org on this node holding it.
pub fn host_problem(node: &Connection, landing_host: &str, host: &str, slug: &str) -> Result<Option<String>> {
    let normalized = match custom_domains::normalized(host, landing_host) {
        Ok(normalized) => normalized,
        Err(refusal) => return Ok(Some(format!("custom domain: {refusal}"))),
    };
    Ok(custom_domain_index::find(node, &normalized)?
        .filter(|entry| entry.slug != slug)
        .map(|_| format!("custom domain '{host}' belongs to another organization on this node")))
}

/// Every problem of the bundle, in the words shown to the user; empty when it is sound. `host_problem` says
/// why a custom domain cannot be registered for the importing org.
pub fn problems(b: &Bundle, host_problem: impl Fn(&str) -> Option<String>) -> Vec<String> {
    let present = b.section("groups").column("builtinKind");
    let builtin = ["ALL", "OWNERS", "ADMINS"]
        .into_iter()
        .filter(|kind| !present.contains(&Some(kind)));
    let hosts = b.section("customDomains").column("host");
    reference_problems(b)
        .into_iter()
        .chain(uniqueness_problems(b))
        .chain(owner_problem(b))
        .chain(builtin.map(|kind| format!("the backup has no built-in {kind} group")))
        .chain(single_row_problem(b, "customDomains", "custom domains"))
        .chain(single_row_problem(b, "delegationPolicy", "delegation policy rows"))
        .chain(single_row_problem(
            b,
            "oidcRegistrationPolicy",
            "client registration policy rows",
        ))
        .chain(value_problems(b))
        .chain(branding_problems(b))
        .chain(policy_problems(b))
        .chain(avatar_problems(b))
        .chain(key_problems(b))
        .chain(hosts.into_iter().filter_map(|host| host_problem(shown(host))))
        .collect()
}

/// Photos are served as JPEG under their id, so a bundle may carry only what an upload would have stored.
fn avatar_problems(b: &Bundle) -> Vec<String> {
    let mut problems = Vec::new();
    for photo in b.section("userPhotos").rows() {
        let (user, id) = (shown(photo.text("user")), photo.text("id"));
        if !id.is_some_and(avatars::is_photo_id) {
            problems.push(format!("photo of {user} has an invalid id '{}'", shown(id)));
        }
        if let Some(problem) = avatars::photo::problem(photo.bytes("jpeg").unwrap_or_default()) {
            problems.push(format!("photo of {user}: {problem}"));
        }
    }
    problems.extend(single_row_problem(b, "avatarSettings", "avatar settings rows"));
    let styles = b.section("avatarSettings").column("style");
    let unknown = styles.into_iter().filter(|style| style.and_then(AvatarStyle::from_slug).is_none());
    problems.extend(unknown.map(|style| format!("unknown avatar style '{}'", shown(style))));
    problems
}

// ---- age: binary age v1 files with one X25519 recipient, https://age-encryption.org/v1 --------------------------

pub mod age {
    use aws_lc_rs::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
    use aws_lc_rs::{agreement, hkdf, hmac};
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD_NO_PAD;

    use super::Rejected;
    use crate::crypto::random_bytes;
    use crate::rules;

    pub const DIFFERENT_KEY: &str = "This file is encrypted to a different key. Decrypt it with your own key (age -d -i backup.key file.json.age > file.json) and upload the .json.";
    const VERSION_LINE: &str = "age-encryption.org/v1";
    const ARMOR: &[u8] = b"-----BEGIN AGE ENCRYPTED FILE-----";
    const X25519_INFO: &[u8] = b"age-encryption.org/v1/X25519";
    const CHUNK: usize = 64 * 1024;
    const TAG: usize = 16;
    const STANZA_COLUMNS: usize = 64;
    const RECIPIENT_HRP: &str = "age";
    const IDENTITY_HRP: &str = "age-secret-key-";
    const MAX_RECIPIENT_LENGTH: usize = 100;
    const SHOWN_LENGTH: usize = 24;

    /// Whether the file is age, binary or armored; anything else is expected to be the plain JSON.
    pub fn is_encrypted(file: &[u8]) -> bool {
        file.starts_with(format!("{VERSION_LINE}\n").as_bytes()) || file.starts_with(ARMOR)
    }

    // -- bech32 (BIP 173), the spelling of age keys --

    const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

    fn checksum(hrp: &str, data: &[u8]) -> u32 {
        const GENERATORS: [u32; 5] = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
        let expanded = hrp
            .bytes()
            .map(|c| c >> 5)
            .chain([0])
            .chain(hrp.bytes().map(|c| c & 31));
        expanded.chain(data.iter().copied()).fold(1, |sum, value| {
            let top = sum >> 25;
            let shifted = (sum & 0x1ff_ffff) << 5 ^ u32::from(value);
            let mixed = (0..5).filter(|bit| top >> bit & 1 == 1).map(|bit| GENERATORS[bit]);
            mixed.fold(shifted, |sum, generator| sum ^ generator)
        })
    }

    /// Regroups bits; `None` when the padding of a 5→8 regrouping is not zero bits shorter than a group.
    fn regroup(data: &[u8], from: u32, to: u32) -> Option<Vec<u8>> {
        let (mut buffer, mut bits, mut out) = (0u32, 0, Vec::new());
        for &value in data {
            buffer = buffer << from | u32::from(value);
            bits += from;
            while bits >= to {
                bits -= to;
                out.push((buffer >> bits) as u8 & ((1 << to) - 1) as u8);
            }
            buffer &= (1 << bits) - 1;
        }
        if from > to && bits > 0 {
            out.push((buffer << (to - bits)) as u8 & ((1 << to) - 1) as u8);
        }
        (from > to || (bits < from && buffer == 0)).then_some(out)
    }

    fn bech32(hrp: &str, key: &[u8; 32]) -> String {
        let mut data = regroup(key, 8, 5).expect("regrouping to fewer bits always pads");
        let sum = checksum(hrp, &[&data[..], &[0; 6]].concat()) ^ 1;
        data.extend((0..6).rev().map(|group| (sum >> (5 * group) & 31) as u8));
        let spelled: String = data.iter().map(|&value| CHARSET[value as usize] as char).collect();
        format!("{hrp}1{spelled}")
    }

    fn key_of(hrp: &str, text: &str) -> Option<[u8; 32]> {
        let mixed = text.bytes().any(|c| c.is_ascii_uppercase()) && text.bytes().any(|c| c.is_ascii_lowercase());
        let lower = text.to_ascii_lowercase();
        let spelled = lower.strip_prefix(hrp).filter(|_| !mixed)?.strip_prefix('1')?;
        let value_of = |c: u8| CHARSET.iter().position(|&known| known == c).map(|at| at as u8);
        let data: Vec<u8> = spelled.bytes().map(value_of).collect::<Option<_>>()?;
        if data.len() < 6 || checksum(hrp, &data) != 1 {
            return None;
        }
        regroup(&data[..data.len() - 6], 5, 8)?.try_into().ok()
    }

    // -- keys --

    /// An age X25519 public key, `age1…`; having one proves it parses.
    #[derive(Clone, Debug, PartialEq)]
    pub struct Recipient {
        value: String,
        key: [u8; 32],
    }

    fn not_a_recipient(value: &str) -> Rejected {
        let shown: String = match value.chars().count() > SHOWN_LENGTH {
            true => value.chars().take(SHOWN_LENGTH).chain(['…']).collect(),
            false => value.to_string(),
        };
        Rejected::one(format!("Not an age X25519 public key: '{shown}'"))
    }

    rules! {
        pub(super) fn recipient_shape(value: &str) -> Result<(), Rejected> {
            is_short_enough: value.chars().count() <= MAX_RECIPIENT_LENGTH => not_a_recipient(value),
            starts_with_age1: value.starts_with("age1")                     => not_a_recipient(value),
            is_an_x25519_key: key_of(RECIPIENT_HRP, value).is_some()         => not_a_recipient(value),
        }
    }

    impl Recipient {
        /// A recipient as pasted into a form: surrounding whitespace is not part of it.
        pub fn parse(raw: &str) -> Result<Recipient, Rejected> {
            let value = raw.trim_matches(super::is_java_whitespace);
            recipient_shape(value)?;
            let key = key_of(RECIPIENT_HRP, value).ok_or_else(|| not_a_recipient(value))?;
            Ok(Recipient {
                value: value.to_string(),
                key,
            })
        }

        pub fn value(&self) -> &str {
            &self.value
        }
    }

    /// A fresh age X25519 key pair; `identity` is the `AGE-SECRET-KEY-1…` private key. It has no `Debug`: the
    /// private key must never reach a log.
    pub struct KeyPair {
        pub recipient: Recipient,
        pub identity: String,
    }

    fn private_key(secret: &[u8; 32]) -> agreement::PrivateKey {
        agreement::PrivateKey::from_private_key(&agreement::X25519, secret)
            .expect("any 32 bytes are an X25519 private key")
    }

    fn public_of(secret: &[u8; 32]) -> [u8; 32] {
        let public = private_key(secret)
            .compute_public_key()
            .expect("an X25519 key has a public key");
        public.as_ref().try_into().expect("an X25519 public key is 32 bytes")
    }

    impl KeyPair {
        pub fn generate() -> KeyPair {
            let secret: [u8; 32] = random_bytes();
            let key = public_of(&secret);
            KeyPair {
                recipient: Recipient {
                    value: bech32(RECIPIENT_HRP, &key),
                    key,
                },
                identity: bech32(IDENTITY_HRP, &secret).to_ascii_uppercase(),
            }
        }
    }

    // -- primitives, all from aws-lc-rs --

    /// The shared secret; `None` for a point of low order, whose secret is all zero.
    fn x25519(secret: &[u8; 32], peer: &[u8; 32]) -> Option<[u8; 32]> {
        let peer = agreement::UnparsedPublicKey::new(&agreement::X25519, peer);
        let shared: [u8; 32] = agreement::agree(&private_key(secret), peer, (), |shared| {
            shared.try_into().map_err(|_| ())
        })
        .ok()?;
        (shared != [0; 32]).then_some(shared)
    }

    fn hkdf_sha256(salt: &[u8], secret: &[u8], info: &[u8]) -> [u8; 32] {
        let mut key = [0; 32];
        hkdf::Salt::new(hkdf::HKDF_SHA256, salt)
            .extract(secret)
            .expand(&[info], hkdf::HKDF_SHA256)
            .and_then(|material| material.fill(&mut key))
            .expect("HKDF-SHA256 yields 32 bytes");
        key
    }

    fn chacha(key: &[u8; 32]) -> LessSafeKey {
        LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, key).expect("ChaCha20-Poly1305 takes 32-byte keys"))
    }

    fn seal(key: &LessSafeKey, nonce: [u8; 12], plaintext: &[u8]) -> Vec<u8> {
        let mut data = plaintext.to_vec();
        key.seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::empty(), &mut data)
            .expect("sealing a chunk under 64 KiB");
        data
    }

    fn open(key: &LessSafeKey, nonce: [u8; 12], ciphertext: &[u8]) -> Option<Vec<u8>> {
        let mut data = ciphertext.to_vec();
        let plain = key
            .open_in_place(Nonce::assume_unique_for_key(nonce), Aad::empty(), &mut data)
            .ok()?
            .len();
        data.truncate(plain);
        Some(data)
    }

    /// STREAM: an 11-byte big-endian chunk counter, then 1 for the last chunk.
    fn chunk_nonce(counter: usize, last: bool) -> [u8; 12] {
        let mut nonce = [0; 12];
        nonce[3..11].copy_from_slice(&(counter as u64).to_be_bytes());
        nonce[11] = u8::from(last);
        nonce
    }

    fn wrap_key(share: &[u8; 32], recipient: &[u8; 32], shared: &[u8; 32]) -> LessSafeKey {
        chacha(&hkdf_sha256(&[&share[..], recipient].concat(), shared, X25519_INFO))
    }

    fn header_mac_key(file_key: &[u8]) -> hmac::Key {
        hmac::Key::new(hmac::HMAC_SHA256, &hkdf_sha256(&[], file_key, b"header"))
    }

    // -- the file --

    pub fn encrypt(plaintext: &[u8], recipient: &Recipient) -> anyhow::Result<Vec<u8>> {
        let (file_key, ephemeral): ([u8; 16], [u8; 32]) = (random_bytes(), random_bytes());
        let share = public_of(&ephemeral);
        let shared = x25519(&ephemeral, &recipient.key).ok_or_else(|| {
            anyhow::anyhow!(
                "age encryption to {} failed: the key is a low-order point",
                recipient.value
            )
        })?;
        let wrapped = seal(&wrap_key(&share, &recipient.key, &shared), [0; 12], &file_key);
        let encode = |bytes: &[u8]| STANDARD_NO_PAD.encode(bytes);
        let header = format!(
            "{VERSION_LINE}\n-> X25519 {}\n{}\n---",
            encode(&share),
            encode(&wrapped)
        );
        let mac = hmac::sign(&header_mac_key(&file_key), header.as_bytes());
        let nonce: [u8; 16] = random_bytes();
        let payload_key = chacha(&hkdf_sha256(&nonce, &file_key, b"payload"));
        let mut file = format!("{header} {}\n", encode(mac.as_ref())).into_bytes();
        file.extend(nonce);
        // An empty file is one empty, final chunk.
        let chunks = plaintext.chunks(CHUNK).count().max(1);
        for counter in 0..chunks {
            let chunk = plaintext.chunks(CHUNK).nth(counter).unwrap_or_default();
            file.extend(seal(&payload_key, chunk_nonce(counter, counter + 1 == chunks), chunk));
        }
        Ok(file)
    }

    struct Stanza<'a> {
        arguments: Vec<&'a str>,
        body: Vec<u8>,
    }

    struct Header<'a> {
        stanzas: Vec<Stanza<'a>>,
        /// Everything the MAC covers: up to and including the `---` of the last line.
        authenticated: &'a [u8],
        mac: Vec<u8>,
        payload: &'a [u8],
    }

    fn line<'a>(file: &'a [u8], at: &mut usize) -> Result<&'a str, String> {
        let rest = &file[*at..];
        let end = rest.iter().position(|&c| c == b'\n').ok_or("the header is cut off")?;
        *at += end + 1;
        std::str::from_utf8(&rest[..end]).map_err(|_| "the header is not text".to_string())
    }

    fn decode(text: &str) -> Result<Vec<u8>, String> {
        STANDARD_NO_PAD
            .decode(text)
            .map_err(|_| "the header holds invalid base64".to_string())
    }

    fn header(file: &[u8]) -> Result<Header<'_>, String> {
        let mut at = 0;
        if line(file, &mut at)? != VERSION_LINE {
            return Err("not an age v1 file".to_string());
        }
        let mut stanzas = Vec::new();
        loop {
            let start = at;
            let first = line(file, &mut at)?;
            if let Some(mac) = first.strip_prefix("--- ") {
                return Ok(Header {
                    stanzas,
                    authenticated: &file[..start + 3],
                    mac: decode(mac)?,
                    payload: &file[at..],
                });
            }
            let arguments: Vec<&str> = first
                .strip_prefix("-> ")
                .ok_or("unexpected header line")?
                .split(' ')
                .collect();
            if arguments.iter().any(|argument| argument.is_empty()) {
                return Err("a recipient stanza has an empty argument".to_string());
            }
            let mut body = String::new();
            loop {
                let wrapped = line(file, &mut at)?;
                if wrapped.len() > STANZA_COLUMNS {
                    return Err("a recipient stanza line is too long".to_string());
                }
                body.push_str(wrapped);
                if wrapped.len() < STANZA_COLUMNS {
                    break;
                }
            }
            stanzas.push(Stanza {
                arguments,
                body: decode(&body)?,
            });
        }
    }

    /// The file key when the stanza was written to this identity; `Ok(None)` when it is someone else's.
    fn file_key(stanza: &Stanza<'_>, secret: &[u8; 32]) -> Result<Option<Vec<u8>>, String> {
        let malformed = || "malformed X25519 recipient stanza".to_string();
        let [_, share] = stanza.arguments[..] else {
            return Err(malformed());
        };
        let share: [u8; 32] = decode(share)?.try_into().map_err(|_| malformed())?;
        if stanza.body.len() != 16 + TAG {
            return Err(malformed());
        }
        let shared = x25519(secret, &share).ok_or_else(malformed)?;
        Ok(open(
            &wrap_key(&share, &public_of(secret), &shared),
            [0; 12],
            &stanza.body,
        ))
    }

    fn payload(file_key: &[u8], payload: &[u8]) -> Result<Vec<u8>, String> {
        let cut_off = || "the payload is cut off".to_string();
        let (nonce, chunks) = payload.split_at_checked(16).ok_or_else(cut_off)?;
        let key = chacha(&hkdf_sha256(nonce, file_key, b"payload"));
        let count = chunks.chunks(CHUNK + TAG).count();
        let mut plaintext = Vec::with_capacity(chunks.len());
        for (counter, chunk) in chunks.chunks(CHUNK + TAG).enumerate() {
            let opened = open(&key, chunk_nonce(counter, counter + 1 == count), chunk)
                .ok_or("a chunk of the payload does not authenticate")?;
            // Only a file that is empty altogether ends in an empty chunk.
            if opened.is_empty() && count > 1 {
                return Err("the payload ends in an empty chunk".to_string());
            }
            plaintext.extend(opened);
        }
        if count == 0 { Err(cut_off()) } else { Ok(plaintext) }
    }

    /// Rejects an armored file, a file for another recipient, or a damaged one.
    pub fn decrypt(file: &[u8], identity: &str) -> Result<Vec<u8>, Rejected> {
        if file.starts_with(ARMOR) {
            return Err(Rejected::one(
                "Armored age files are not supported: encrypt without -a, or decrypt it yourself and upload the .json.",
            ));
        }
        let damaged = |why: String| {
            Rejected::one(format!(
                "The encrypted backup is damaged and cannot be decrypted: {why}"
            ))
        };
        let secret =
            key_of(IDENTITY_HRP, identity).ok_or_else(|| damaged("the import key is not an age identity".into()))?;
        let header = header(file).map_err(damaged)?;
        let mut ours = None;
        for stanza in header.stanzas.iter().filter(|stanza| stanza.arguments[0] == "X25519") {
            ours = ours.or(file_key(stanza, &secret).map_err(damaged)?);
        }
        let file_key = ours.ok_or_else(|| Rejected::one(DIFFERENT_KEY))?;
        hmac::verify(&header_mac_key(&file_key), header.authenticated, &header.mac)
            .map_err(|_| damaged("the header does not authenticate".into()))?;
        payload(&file_key, header.payload).map_err(damaged)
    }
}

// ---- the org's import key and the trail of exports and imports --------------------------------------------------

/// The public half of an org's import key, as shown on the Backup page.
#[derive(Clone, Debug, PartialEq)]
pub struct ImportKey {
    pub recipient: String,
    pub expires_at: Ts,
}

const LATEST_IMPORT_KEY: &str =
    "SELECT public_key, dek_id, identity_ciphertext, expires_at FROM import_keys ORDER BY id DESC LIMIT 1";

/// (recipient, key id, sealed identity, expiry)
type StoredImportKey = (String, i64, Vec<u8>, Ts);

fn latest_import_key(db: &Connection, now: Ts) -> Result<Option<StoredImportKey>> {
    let latest: Option<StoredImportKey> = one(db, LATEST_IMPORT_KEY, [])?;
    Ok(latest.filter(|(_, _, _, expires_at)| now.is_before(*expires_at)))
}

/// The one age key the org accepts encrypted uploads for, minting one when there is none or it expired.
pub fn current_import_key(tx: &Transaction<'_>, keys: &Keys, now: Ts) -> Result<ImportKey> {
    match latest_import_key(tx, now)? {
        Some((recipient, _, _, expires_at)) => Ok(ImportKey { recipient, expires_at }),
        None => rotate_import_key(tx, keys, now),
    }
}

/// Replaces the key; files encrypted to the old one no longer import.
pub fn rotate_import_key(tx: &Transaction<'_>, keys: &Keys, now: Ts) -> Result<ImportKey> {
    let pair = age::KeyPair::generate();
    let sealed = keys.encrypt_under(tx, KeyName::ImportKeyEncryptionKey, pair.identity.as_bytes(), now)?;
    let key = ImportKey {
        recipient: pair.recipient.value().to_string(),
        expires_at: now.plus(IMPORT_KEY_VALIDITY),
    };
    exec(tx, "DELETE FROM import_keys", [])?;
    exec(
        tx,
        "INSERT INTO import_keys (public_key, dek_id, identity_ciphertext, created_at, expires_at)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        rusqlite::params![
            key.recipient,
            crypto::id_for_kid(tx, &sealed.kid)?,
            sealed.ciphertext,
            now,
            key.expires_at
        ],
    )?;
    Ok(key)
}

/// The private half, for decrypting an upload.
fn import_identity(db: &Connection, keys: &Keys, now: Ts) -> Result<String> {
    let Some((_, dek_id, ciphertext, _)) = latest_import_key(db, now)? else {
        let expired = "The import key expired. Copy the new key from this page, export again and upload that file.";
        return Err(Rejected::one(expired).into());
    };
    let plain = keys.decrypt_with(db, &crypto::kid_for_id(db, dek_id)?, &ciphertext)?;
    String::from_utf8(plain).context("the stored import identity is not UTF-8")
}

/// One export or import of the organization. `actor` is a login kept as text: after an import the importing
/// user may not exist any more. `recipient` is the age key an export was encrypted to.
#[derive(Clone, Debug, PartialEq)]
pub struct Event {
    /// `EXPORT` or `IMPORT`.
    pub kind: String,
    pub occurred_at: Ts,
    pub actor: String,
    pub encrypted: bool,
    pub recipient: Option<String>,
    pub bundle_version: i64,
}

fn record_event(db: &Connection, event: &Event) -> Result<()> {
    exec(
        db,
        "INSERT INTO backup_events (kind, occurred_at, actor, encrypted, recipient, bundle_version)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        rusqlite::params![
            event.kind,
            event.occurred_at,
            event.actor,
            event.encrypted,
            event.recipient,
            event.bundle_version
        ],
    )?;
    Ok(())
}

pub fn recent_events(db: &Connection) -> Result<Vec<Event>> {
    let rows: Vec<(String, Ts, String, bool, Option<String>, i64)> = all(
        db,
        "SELECT kind, occurred_at, actor, encrypted, recipient, bundle_version
         FROM backup_events ORDER BY occurred_at DESC, id DESC LIMIT ?1",
        [RECENT_EVENTS],
    )?;
    let event = |(kind, occurred_at, actor, encrypted, recipient, bundle_version)| Event {
        kind,
        occurred_at,
        actor,
        encrypted,
        recipient,
        bundle_version,
    };
    Ok(rows.into_iter().map(event).collect())
}

// ---- export and import as a person asks for them ----------------------------------------------------------------

/// At most one pass per org per interval; in memory, since a restart forgetting it costs nothing. An org is
/// named by its database file, so two deployments in one process (tests) do not meet.
struct Throttle {
    interval: Duration,
    last_pass: Mutex<HashMap<PathBuf, Ts>>,
}

impl Throttle {
    fn every(interval: Duration) -> Throttle {
        Throttle {
            interval,
            last_pass: Mutex::new(HashMap::new()),
        }
    }

    fn is_open(&self, org: &Path, now: Ts) -> bool {
        let last_pass = self.last_pass.lock().expect("throttle lock");
        last_pass
            .get(org)
            .is_none_or(|previous| !now.is_before(previous.plus(self.interval)))
    }

    /// Starts the interval; for work that only counts once it succeeded.
    fn record(&self, org: &Path, now: Ts) {
        self.last_pass
            .lock()
            .expect("throttle lock")
            .insert(org.to_path_buf(), now);
    }

    /// Passes and starts the interval in one step, or refuses.
    fn pass(&self, org: &Path, now: Ts) -> bool {
        let mut last_pass = self.last_pass.lock().expect("throttle lock");
        let open = last_pass
            .get(org)
            .is_none_or(|previous| !now.is_before(previous.plus(self.interval)));
        if open {
            last_pass.insert(org.to_path_buf(), now);
        }
        open
    }
}

static EXPORTS: LazyLock<Throttle> = LazyLock::new(|| Throttle::every(Duration::from_secs(60)));
static IMPORTS: LazyLock<Throttle> = LazyLock::new(|| Throttle::every(Duration::from_secs(300)));

/// Who asks, as the session knows them, and the password they typed again.
pub struct Asker {
    pub user_id: i64,
    pub login: String,
    pub password: Option<String>,
}

/// How an export leaves the server: encrypted to an age key, or in the clear once acknowledged.
pub enum Encryption {
    ToRecipient(age::Recipient),
    /// `acknowledged`: the admin ticked "this file contains the private signing keys".
    Plaintext {
        acknowledged: bool,
    },
}

/// A finished export, ready to send as a download.
pub struct Exported {
    pub file_name: String,
    pub content: Vec<u8>,
}

/// What an import brought in, for the result page.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Imported {
    pub users: usize,
    pub groups: usize,
    pub applications: usize,
    pub signing_keys: usize,
}

/// Wrong passwords one account may type into the re-check within the window; in memory, as the throttles.
/// Java has no such budget: a hijacked admin session could guess the password at bcrypt speed.
struct Guesses {
    allowed: u32,
    window: Duration,
    /// (org file, user) → (attempts charged, when the first was).
    charged: Mutex<HashMap<(PathBuf, i64), (u32, Ts)>>,
}

impl Guesses {
    /// Takes one attempt, before the password is looked at, so that attempts made at once cannot share one.
    fn charge(&self, account: &(PathBuf, i64), now: Ts) -> bool {
        let mut charged = self.charged.lock().expect("guesses lock");
        charged.retain(|_, (_, since)| now.is_before(since.plus(self.window)));
        let (attempts, _) = charged.entry(account.clone()).or_insert((0, now));
        if *attempts >= self.allowed {
            return false;
        }
        *attempts += 1;
        true
    }

    /// The right password gives every attempt back.
    fn forget(&self, account: &(PathBuf, i64)) {
        self.charged.lock().expect("guesses lock").remove(account);
    }
}

static GUESSES: LazyLock<Guesses> = LazyLock::new(|| Guesses {
    allowed: 5,
    window: Duration::from_secs(900),
    charged: Mutex::new(HashMap::new()),
});

/// What the password re-check found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Password {
    Correct,
    Wrong,
    /// Not looked at: the account has used up its wrong attempts for now.
    OutOfAttempts,
}

/// Whether the typed password is the asker's. Slow (bcrypt): never inside a transaction.
async fn password_matches(org: &OrgHandle, asker: &Asker) -> Result<bool> {
    let user_id = asker.user_id;
    let stored = org.read(move |db| accounts::find_user(db, user_id)).await?;
    let (Some(password), Some(hash)) = (asker.password.clone(), stored.and_then(|user| user.hashed_password)) else {
        return Ok(false);
    };
    Ok(tokio::task::spawn_blocking(move || crypto::verify_password(&password, &hash)).await?)
}

/// The password re-check of an export or import, charged to the account's budget of wrong attempts.
async fn check_password(org: &OrgHandle, file: &Path, asker: &Asker, now: Ts) -> Result<Password> {
    let account = (file.to_path_buf(), asker.user_id);
    if !GUESSES.charge(&account, now) {
        return Ok(Password::OutOfAttempts);
    }
    if password_matches(org, asker).await? {
        GUESSES.forget(&account);
        return Ok(Password::Correct);
    }
    Ok(Password::Wrong)
}

const OUT_OF_ATTEMPTS: &str = "Too many wrong passwords. Wait 15 minutes and try again.";

rules! {
    /// Java `BackupService.export`, in its order, and the budget of wrong passwords before the password. The last rule starts the throttle's interval as it passes.
    fn may_export(password: Password, encryption: &Encryption, org: &Path, now: Ts) -> Result<(), Rejected> {
        password_attempts_are_left: password != Password::OutOfAttempts => Rejected::one(OUT_OF_ATTEMPTS),
        password_is_correct: password == Password::Correct => Rejected::one("Your password is not correct."),
        plaintext_is_acknowledged: !matches!(encryption, Encryption::Plaintext { acknowledged: false })
            => Rejected::one("Tick the box confirming you understand the file is not encrypted."),
        not_exported_a_minute_ago: EXPORTS.pass(org, now)
            => Rejected::one("An export was made less than a minute ago; wait a moment and try again."),
    }
}

/// Exports the organization; refused for a wrong password, a missing acknowledgement or a throttled export.
pub async fn export(
    tenancy: &Tenancy,
    org: &OrgHandle,
    asker: Asker,
    encryption: Encryption,
    now: Ts,
) -> Result<Exported> {
    let file = tenancy.org_file(org.slug())?;
    may_export(check_password(org, &file, &asker, now).await?, &encryption, &file, now)?;
    let (keys, blobs) = (tenancy.keys().clone(), tenancy.blobs_dir(org.slug())?);
    let json = org
        .read(move |db| Ok(export_bundle(db, &keys, &blobs, now)?.write()))
        .await?;
    let stamp: String = now
        .to_java_string()
        .chars()
        .take(16)
        .filter(char::is_ascii_digit)
        .collect();
    let name = format!("org-{}-{}-{}.json", org.slug(), &stamp[..8], &stamp[8..]);
    let (file_name, content, recipient) = match &encryption {
        Encryption::ToRecipient(to) => (
            format!("{name}.age"),
            age::encrypt(&json, to)?,
            Some(to.value().to_string()),
        ),
        Encryption::Plaintext { .. } => (name, json, None),
    };
    let event = Event {
        kind: "EXPORT".to_string(),
        occurred_at: now,
        actor: asker.login,
        encrypted: recipient.is_some(),
        recipient,
        bundle_version: CURRENT_VERSION,
    };
    org.write(move |tx| record_event(tx, &event)).await?;
    Ok(Exported { file_name, content })
}

/// What an import was sent: the confirmation typed by the owner and the uploaded file.
pub struct Upload {
    pub confirm_slug: Option<String>,
    pub file: Vec<u8>,
    pub seats: Option<Seats>,
}

pub type SeatHold = Box<dyn Send>;

pub type Seats = Arc<dyn Fn() -> Pin<Box<dyn Future<Output = Result<(SeatHold, Option<usize>)>> + Send>> + Send + Sync>;

#[derive(Clone)]
pub struct SeatCount {
    pub seats: Seats,
    pub users: usize,
}

impl SeatCount {
    async fn hold(&self, wait: Duration) -> Result<SeatHold> {
        let Ok(counted) = tokio::time::timeout(wait, (self.seats)()).await else {
            return Err(Rejected::one(BUSY).into());
        };
        let (hold, free) = counted?;
        within_room(self.users, free)?;
        Ok(hold)
    }
}

const BUSY: &str = "The organization is busy; try the import again in a minute.";

fn within_room(users: usize, free: Option<usize>) -> Result<(), Rejected> {
    match free {
        Some(max) if users > max => Err(Rejected::one(format!(
            "The backup has {users} users, but the license of this server leaves room for {max}. {}",
            crate::web::seats::MORE_USERS
        ))),
        _ => Ok(()),
    }
}

rules! {
    /// Java `BackupService.importInto` up to reading the file, in its order, and the budget of wrong passwords
    /// before the password. Only a completed import starts the
    /// throttle's interval: a rejected file must not lock the owner out.
    fn may_import(is_owner: bool, password: Password, upload: &Upload, org: (&str, &Path), now: Ts) -> Result<(), Rejected> {
        asker_is_an_owner: is_owner => Rejected::one("Only an owner of this organization can import a backup."),
        password_attempts_are_left: password != Password::OutOfAttempts => Rejected::one(OUT_OF_ATTEMPTS),
        password_is_correct: password == Password::Correct => Rejected::one("Your password is not correct."),
        slug_is_confirmed: upload.confirm_slug.as_deref().map(|typed| typed.trim_matches(is_java_whitespace)) == Some(org.0)
            => Rejected::one(format!("Type the organization name '{}' exactly to confirm the import.", org.0)),
        a_file_is_chosen: !upload.file.is_empty() => Rejected::one("Choose a backup file to import."),
        file_is_within_the_limit: upload.file.len() <= MAX_IMPORT_BYTES => Rejected::one(format!(
            "The backup is {} MB; the limit is 50 MB.", upload.file.len().div_ceil(MEGABYTE))),
        not_imported_five_minutes_ago: IMPORTS.is_open(org.1, now)
            => Rejected::one("An import was started less than 5 minutes ago; wait a few minutes and try again."),
    }
}

/// Where an upload is checked: the node that knows every custom domain, and the org it is for.
struct Checking {
    node: Arc<Node>,
    landing: String,
    slug: String,
}

/// The uploaded file as a bundle that may be imported; rejected with everything that is wrong with it.
/// Blocking and slow.
fn checked_bundle(file: &[u8], identity: Option<&str>, checking: &Checking) -> Result<Bundle> {
    let bundle = match identity {
        Some(identity) => Bundle::read(&age::decrypt(file, identity)?)?,
        None => Bundle::read(file)?,
    };
    // Custom domains are checked here, not only when the swap registers them: the validator names the problem,
    // the swap can only roll back.
    let hosts = bundle.section("customDomains").column("host");
    let host_problems: HashMap<&str, Option<String>> = checking.node.read_blocking(|db| {
        let asked = hosts.iter().map(|host| shown(*host));
        asked
            .map(|host| {
                let problem = host_problem(db, &checking.landing, host, &checking.slug)?;
                Ok((host, problem))
            })
            .collect()
    })?;
    let found = problems(&bundle, |host| host_problems.get(host).cloned().flatten());
    if found.is_empty() {
        return Ok(bundle);
    }
    Err(Rejected(found).into())
}

/// Replaces all content of the org with the backup's; its slug and plan stay. Rejected with every reason the
/// backup cannot be imported; nothing changed then.
pub async fn import_into(
    tenancy: &Tenancy,
    org: &OrgHandle,
    asker: Asker,
    upload: Upload,
    now: Ts,
) -> Result<Imported> {
    let (slug, user_id) = (org.slug().to_string(), asker.user_id);
    let live = tenancy.org_file(&slug)?;
    let is_owner = org.read(move |db| groups::is_owner(db, user_id)).await?;
    may_import(
        is_owner,
        check_password(org, &live, &asker, now).await?,
        &upload,
        (&slug, &live),
        now,
    )?;
    let encrypted = age::is_encrypted(&upload.file);
    let keys = tenancy.keys().clone();
    let (identity, plan) = org
        .write(move |tx| {
            let identity = encrypted.then(|| import_identity(tx, &keys, now)).transpose()?;
            Ok((
                identity,
                value::<String>(tx, "SELECT plan FROM organization WHERE id = 1", [])?,
            ))
        })
        .await?;
    let checking = Checking {
        node: tenancy.node().clone(),
        landing: tenancy.urls().landing_host().to_string(),
        slug: slug.clone(),
    };
    let (file, seats) = (upload.file, upload.seats);
    // Megabytes to decrypt, parse and probe: the blocking pool's work, not an async worker's.
    let bundle = tokio::task::spawn_blocking(move || checked_bundle(&file, identity.as_deref(), &checking)).await??;
    let users = bundle.section("users").rows().filter(|user| user.text("deletedAt").is_none()).count();
    let seats = seats.map(|seats| SeatCount { seats, users });
    if let Some(count) = &seats {
        drop(count.hold(LOCK_WAIT).await?);
    }
    let event = Event {
        kind: "IMPORT".to_string(),
        occurred_at: now,
        actor: asker.login,
        encrypted,
        recipient: None,
        bundle_version: CURRENT_VERSION,
    };
    let imported = Imported {
        users: bundle.count("users"),
        groups: bundle.count("groups"),
        applications: bundle.count("applications"),
        signing_keys: bundle.count("oidcSigningKeys") + bundle.count("samlSigningKeys"),
    };
    let swap = Swap {
        side: tenancy.fresh_import_file(&slug)?,
        blobs_side: tenancy.fresh_import_blobs_dir(&slug)?,
        custom_domains: bundle
            .section("customDomains")
            .rows()
            .map(|d| (shown(d.text("host")).to_string(), d.text("primarySince").is_some()))
            .collect(),
        scim_enabled: bundle
            .section("scimConnections")
            .rows()
            .any(|connection| connection.flag("enabled")),
        lock_wait: LOCK_WAIT,
        seats,
    };
    let (keys, building) = (tenancy.keys().clone(), swap.clone());
    tokio::task::spawn_blocking(move || {
        let replacement = Replacement {
            slug: &slug,
            plan: &plan,
            bundle: &bundle,
            event: &event,
        };
        build(&building.side, &replacement, &keys, now)?;
        write_blobs(&building.blobs_side, &bundle).inspect_err(|_| remove_database(&building.side))
    })
    .await??;
    swap_in(tenancy, org, swap, now).await?;
    IMPORTS.record(&live, now);
    Ok(imported)
}

// ---- import: a complete replacement database beside the live one, with fresh keys -------------------------------

/// What an import builds: the bundle's content under the live org's own slug and plan, plus its event.
pub struct Replacement<'a> {
    pub slug: &'a str,
    pub plan: &'a str,
    pub bundle: &'a Bundle,
    pub event: &'a Event,
}

/// Seals a secret under the new org's keys: the INSERT's key id and ciphertext, both null for no secret.
fn seal(tx: &Transaction<'_>, keys: &Keys, name: KeyName, secret: &Val, now: Ts) -> Result<(Val, Val)> {
    let plain = match secret {
        Val::Bytes(bytes) => bytes.as_slice(),
        Val::Text(text) => text.as_bytes(),
        _ => return Ok((Val::Null, Val::Null)),
    };
    let sealed = keys.encrypt_under(tx, name, plain, now)?;
    Ok((
        Val::Int(crypto::id_for_kid(tx, &sealed.kid)?),
        Val::Bytes(sealed.ciphertext),
    ))
}

fn bind(statement: &mut rusqlite::Statement<'_>, parameter: &str, value: &Val) -> Result<()> {
    let index = statement
        .parameter_index(parameter)?
        .ok_or_else(|| anyhow!("the INSERT of a backup section has no parameter {parameter}"))?;
    Ok(statement.raw_bind_parameter(index, value)?)
}

fn write_section(tx: &Transaction<'_>, keys: &Keys, section: &Section, extra: &[(&str, Val)], now: Ts) -> Result<()> {
    let (table, fields) = (section.table, section.table.fields());
    let mut statement = tx.prepare(table.insert)?;
    for row in &section.rows {
        for ((name, kind), value) in fields.iter().zip(row) {
            match (kind, table.secret) {
                (Kind::Sealed | Kind::SealedText, Some((key, dek, ciphertext))) => {
                    let (dek_id, sealed) = seal(tx, keys, key, value, now)?;
                    bind(&mut statement, dek, &dek_id)?;
                    bind(&mut statement, ciphertext, &sealed)?;
                }
                _ => bind(&mut statement, &format!(":{name}"), value)?,
            }
        }
        for (parameter, value) in extra {
            bind(&mut statement, parameter, value)?;
        }
        statement.raw_execute()?;
    }
    Ok(())
}

fn remove_if_present(file: &Path) -> std::io::Result<()> {
    match std::fs::remove_file(file) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

/// A side file that never became an org; a leftover would be harmless, its name is unique.
fn remove_database(side: &Path) {
    let _ = remove_if_present(side);
    let _ = remove_if_present(&PathBuf::from(format!("{}-journal", side.display())));
}

/// Builds the side file, closed and complete, with a fresh customer master key under which every secret of the
/// bundle is sealed again. The live org is never touched. Rejected when the bundle breaks a database
/// constraint; no file is left behind then.
pub fn build(side: &Path, replacement: &Replacement<'_>, keys: &Keys, now: Ts) -> Result<()> {
    let bundle = replacement.bundle;
    let own = [
        (":slug", Val::Text(replacement.slug.into())),
        (":plan", Val::Text(replacement.plan.into())),
    ];
    let filled = tenancy::build_org_file(side, |tx| {
        keys.provision_cmk(tx, now)?;
        write_section(tx, keys, &bundle.organization, &own, now)?;
        for section in bundle
            .sections
            .iter()
            .filter(|section| !section.table.insert.is_empty())
        {
            write_section(tx, keys, section, &[], now)?;
        }
        record_event(tx, replacement.event)
    });
    filled.map_err(|error| {
        remove_database(side);
        match error.downcast_ref::<rusqlite::Error>() {
            Some(sql) => Rejected::one(format!("The backup could not be loaded: {sql}")).into(),
            None => error,
        }
    })
}

/// The first blob a version references that the backup does not carry.
fn missing_blob(bundle: &Bundle) -> Option<Option<&[u8]>> {
    let files = bundle.section("blobFiles");
    let present: HashSet<Option<&[u8]>> = files.rows().map(|file| file.bytes("blobSha256")).collect();
    let references = bundle.section("entryVersionBlobs");
    references
        .rows()
        .map(|row| row.bytes("blobSha256"))
        .find(|sha256| !present.contains(sha256))
}

/// The backup's vault blobs in a fresh directory beside the live one; every referenced blob must be there.
fn write_blobs(directory: &Path, bundle: &Bundle) -> Result<()> {
    let files = bundle.section("blobFiles");
    let written = files.rows().try_for_each(|file| {
        let (sha256, ciphertext) = (
            file.bytes("blobSha256").unwrap_or_default(),
            file.bytes("ciphertext").unwrap_or_default(),
        );
        vault::write_blob(directory, sha256, ciphertext)
    });
    let refusal = match (written, missing_blob(bundle)) {
        (Err(error), _) => match error.downcast_ref::<vault::Refusal>() {
            Some(refusal) => format!("The backup is damaged: {refusal}"),
            None => return Err(error),
        },
        (Ok(()), Some(sha256)) => {
            format!(
                "The backup is missing the vault blob {}.",
                crypto::hex(sha256.unwrap_or_default())
            )
        }
        (Ok(()), None) => return Ok(()),
    };
    let _ = std::fs::remove_dir_all(directory);
    Err(Rejected::one(refusal).into())
}

// ---- swap: the built replacement takes the place of the live database -------------------------------------------

/// The lock is fair: while the swap waits, new requests to this org queue behind it.
pub const LOCK_WAIT: Duration = Duration::from_secs(10);

/// A built replacement (database and vault blobs directory), and the node state that has to follow it.
#[derive(Clone)]
pub struct Swap {
    pub side: PathBuf,
    pub blobs_side: PathBuf,
    /// (host, primary)
    pub custom_domains: Vec<(String, bool)>,
    pub scim_enabled: bool,
    pub lock_wait: Duration,
    pub seats: Option<SeatCount>,
}

/// Moves a directory over another; nothing happens when `from` is absent.
fn move_directory(from: &Path, to: &Path) -> Result<()> {
    if !from.exists() {
        return Ok(());
    }
    std::fs::rename(from, to).with_context(|| format!("Cannot move {} to {}", from.display(), to.display()))
}

fn delete_tree(directory: &Path) -> Result<()> {
    if !directory.exists() {
        return Ok(());
    }
    std::fs::remove_dir_all(directory).with_context(|| format!("Cannot delete {}", directory.display()))
}

fn move_file(from: &Path, to: &Path) -> Result<()> {
    std::fs::rename(from, to).with_context(|| format!("Cannot move {} over {}", from.display(), to.display()))
}

struct Places {
    live: PathBuf,
    previous: PathBuf,
    live_blobs: PathBuf,
    previous_blobs: PathBuf,
}

/// The moves that put the replacement in place; any of them may fail and leave the earlier ones done.
fn move_in(places: &Places, swap: &Swap) -> Result<()> {
    move_directory(&places.live_blobs, &places.previous_blobs)?;
    move_directory(&swap.blobs_side, &places.live_blobs)?;
    move_file(&swap.side, &places.live)
}

/// Undoes `move_in` wherever it got to: the previous database and the previous blobs are live again.
fn put_back(places: &Places, had_blobs: bool) -> Result<()> {
    // Where the new database never arrived the link and the live file are one file still, and stay so.
    move_file(&places.previous, &places.live)?;
    remove_if_present(&places.previous).with_context(|| format!("Cannot delete {}", places.previous.display()))?;
    // Live blobs that could not be moved away are the previous ones: nothing to put back, nothing to delete.
    if had_blobs && !places.previous_blobs.exists() {
        return Ok(());
    }
    delete_tree(&places.live_blobs)?;
    move_directory(&places.previous_blobs, &places.live_blobs)
}

/// `<slug>.db` never goes missing: the previous file is kept by a hard link (one generation, `.pre-import`),
/// then one atomic rename replaces it. Everything is put back when a move fails or the node cannot index the
/// custom domains (Java puts back only for the latter).
/// The caller holds the org exclusively and no connection to the file is open.
fn replace(node: &Node, slug: &str, places: &Places, swap: &Swap, now: Ts) -> Result<()> {
    let Places { live, previous, .. } = places;
    remove_if_present(previous)
        .and_then(|()| std::fs::hard_link(live, previous))
        .with_context(|| {
            format!(
                "Cannot keep the previous database {} as {}",
                live.display(),
                previous.display()
            )
        })?;
    delete_tree(&places.previous_blobs)?;
    let had_blobs = places.live_blobs.exists();
    let failure = match move_in(places, swap) {
        Err(error) => error.context("The backup could not be put in place, so nothing was imported"),
        Ok(()) => {
            date_copies_to(places, now);
            let indexed =
                node.write_blocking(|tx| custom_domain_index::replace_for_slug(tx, slug, &swap.custom_domains, now));
            let Err(error) = indexed else {
                return Ok(());
            };
            let rolled_back = format!("The custom domains could not be registered, so nothing was imported: {error:#}");
            Rejected::one(rolled_back).into()
        }
    };
    put_back(places, had_blobs).with_context(|| format!("Cannot put the organization back after: {failure:#}"))?;
    Err(failure)
}

fn date_copies_to(places: &Places, now: Ts) {
    for copy in [&places.previous, &places.previous_blobs] {
        if let Err(error) = date_to(copy, now) {
            tracing::warn!(
                "Cannot date {} to the import, so the retention sweep may remove it early: {error}",
                copy.display()
            );
        }
    }
}

fn date_to(path: &Path, now: Ts) -> std::io::Result<()> {
    match std::fs::File::open(path) {
        Ok(file) => file.set_modified(now.timestamp().into()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

/// Puts a built replacement in place of the org's live database. Rejected when the org stays busy or the
/// custom domains clash; the live org is as before then. The side file and directory are gone either way.
///
/// Java closes the org's connection pool after the rename. Here the handle stays and its pool is emptied for
/// the whole exchange: a connection opened on the old file would otherwise write its rollback journal beside
/// the new one. The next read opens the new file.
pub async fn swap_in(tenancy: &Tenancy, org: &OrgHandle, swap: Swap, now: Ts) -> Result<()> {
    let slug = org.slug().to_string();
    let places = Places {
        live: tenancy.org_file(&slug)?,
        previous: tenancy.pre_import_file(&slug)?,
        live_blobs: tenancy.blobs_dir(&slug)?,
        previous_blobs: tenancy.pre_import_blobs_dir(&slug)?,
    };
    let (target, node, replacing) = (Arc::clone(org), tenancy.node().clone(), swap.clone());
    let exchange = async || {
        let _seats = match &swap.seats {
            Some(count) => Some(count.hold(swap.lock_wait).await?),
            None => None,
        };
        let replaced = tokio::task::spawn_blocking(move || {
            target.with_connections_closed(|| replace(&node, &slug, &places, &replacing, now))?;
            let has_delegation_work = has_delegation_work(&target, now);
            Ok::<_, anyhow::Error>((target, has_delegation_work))
        });
        let (target, has_delegation_work) = replaced.await??;
        let enabled = if swap.scim_enabled {
            scim::Enabled::Yes
        } else {
            scim::Enabled::No
        };
        scim::follow_import(tenancy, target.slug(), enabled)?;
        follow_delegation_sweep(tenancy, &target, has_delegation_work);
        Ok(())
    };
    let outcome = org.exclusively(swap.lock_wait, exchange).await;
    remove_database(&swap.side);
    let _ = std::fs::remove_dir_all(&swap.blobs_side);
    outcome.map_err(|error| match error.downcast_ref::<OrgBusy>() {
        Some(_) => Rejected::one(BUSY).into(),
        None => error,
    })
}

#[cfg(test)]
#[path = "backup_tests.rs"]
mod tests;

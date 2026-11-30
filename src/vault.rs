//! The password manager ("vault"), whole: what travels (CBOR), what is stored (the 15 `vault_*` tables and the
//! blob files), and every rule the server enforces. Java: org/vault/**. HTTP adapters: web/vault.rs.
//!
//! The browser does all encryption and signing; the server is zero-knowledge. It stores ciphertext and checks
//! only what it can see without a key: blob shapes and sizes, ownership, grants, the version chain, client
//! timestamps and hybrid signatures. Whether a signer deserves trust is each reader's decision against the
//! keys they pinned, never the server's.
//!
//! Reading order: refusals, CBOR, the wire and row models, blob formats and input bounds, bound data and
//! signatures, a person's own material (set-up, unlock methods, directory, pins, folders), entries, key
//! rotation, access lost outside the vault, the blob store.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{Read, Write as _};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context as _, Result};
use aws_lc_rs::digest;
use aws_lc_rs::signature::{ED25519, ML_DSA_65, UnparsedPublicKey};
use rusqlite::types::{FromSql, FromSqlResult, ToSql, ToSqlOutput, ValueRef};
use rusqlite::{Connection, Row, Transaction, params};

use crate::crypto;
use crate::domain::accounts::{RequestMeta, SecurityEventType};
use crate::domain::events::{self, EventMatch};
use crate::rules;
use crate::tenancy::{FromRow, Tenancy, Ts, all, exec, one, scalar, value};

// ---- refusals ---------------------------------------------------------------------------------------------------

/// A vault request the server refuses; the variant decides the HTTP status, the text is shown by the page.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum Refusal {
    /// 400: a blob, signature or field the server can tell is wrong without any key.
    #[error("{0}")]
    Malformed(String),
    /// 409: the request contradicts the current state: stale version, already set up, a row that exists.
    #[error("{0}")]
    Conflict(String),
    /// 403: the caller lacks the grant the request needs.
    #[error("{0}")]
    Forbidden(String),
    /// 404: nothing of that id is visible to the caller.
    #[error("{0}")]
    NotFound(String),
}

fn not_set_up() -> Refusal {
    Refusal::Conflict("the vault is not set up for this account".into())
}

// ---- CBOR -------------------------------------------------------------------------------------------------------

/// The CBOR (RFC 8949) the vault speaks: request and response bodies, and the arrays signatures are over.
#[derive(Debug, Clone, PartialEq)]
pub enum Cbor {
    Int(i64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Cbor>),
    Map(Vec<(String, Cbor)>),
    Bool(bool),
    Null,
}

const MAX_DEPTH: usize = 8;
/// The widest message has nine fields; the rest of the room is for fields a newer client may add.
const MAX_MAP_ENTRIES: usize = 64;
/// Above MAX_LIST, so that a list one too long still gets the answer that names it.
const MAX_ARRAY_ITEMS: usize = 4096;
/// A rotation at its limits (three lists of 2000 rows) has some 70,000 items.
const MAX_ITEMS: usize = 200_000;

impl Cbor {
    /// Core deterministic encoding (§4.2.1): shortest heads, definite lengths. Maps keep their given order;
    /// bound data, the only place where bytes must be reproducible, has no maps.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.write(&mut out);
        out
    }

    fn write(&self, out: &mut Vec<u8>) {
        match self {
            Cbor::Int(n) if *n >= 0 => write_head(out, 0, *n as u64),
            // -1 - n, which for a negative two's complement n is its bitwise complement.
            Cbor::Int(n) => write_head(out, 1, !*n as u64),
            Cbor::Bytes(bytes) => write_string(out, 2, bytes),
            Cbor::Text(text) => write_string(out, 3, text.as_bytes()),
            Cbor::Array(items) => {
                write_head(out, 4, items.len() as u64);
                items.iter().for_each(|item| item.write(out));
            }
            Cbor::Map(entries) => {
                write_head(out, 5, entries.len() as u64);
                for (key, item) in entries {
                    write_string(out, 3, key.as_bytes());
                    item.write(out);
                }
            }
            Cbor::Bool(flag) => out.push(0xf4 + u8::from(*flag)),
            Cbor::Null => out.push(0xf6),
        }
    }

    /// Reads one item that must fill `bytes`. (The WebAuthn reader in mfa.rs refuses null and 8-byte heads,
    /// which every vault request carries: absent values and epoch milliseconds.) Strict: no tags, floats, chunked strings, non-text or repeated
    /// map keys, integers outside i64, nesting deeper than MAX_DEPTH, more than MAX_MAP_ENTRIES per map,
    /// MAX_ARRAY_ITEMS per array or MAX_ITEMS in all, or trailing bytes. Indefinite-length
    /// arrays and maps are read, because Jackson writes them; `undefined` reads as null.
    pub fn read(bytes: &[u8]) -> Option<Cbor> {
        let mut reader = Reader {
            bytes,
            at: 0,
            budget: MAX_ITEMS,
        };
        let item = reader.item(MAX_DEPTH)?;
        (reader.at == bytes.len()).then_some(item)
    }
}

fn write_head(out: &mut Vec<u8>, major: u8, argument: u64) {
    let major = major << 5;
    match argument {
        0..=23 => out.push(major | argument as u8),
        24..=0xff => out.extend([major | 24, argument as u8]),
        0x100..=0xffff => {
            out.push(major | 25);
            out.extend((argument as u16).to_be_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            out.push(major | 26);
            out.extend((argument as u32).to_be_bytes());
        }
        _ => {
            out.push(major | 27);
            out.extend(argument.to_be_bytes());
        }
    }
}

fn write_string(out: &mut Vec<u8>, major: u8, bytes: &[u8]) {
    write_head(out, major, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
    /// Items the message may still hold.
    budget: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, length: u64) -> Option<&'a [u8]> {
        let end = self.at.checked_add(usize::try_from(length).ok()?)?;
        let taken = self.bytes.get(self.at..end)?;
        self.at = end;
        Some(taken)
    }

    fn item(&mut self, depth: usize) -> Option<Cbor> {
        self.budget = self.budget.checked_sub(1)?;
        let first = self.take(1)?[0];
        let (major, info) = (first >> 5, first & 31);
        if major == 7 {
            return match info {
                20 | 21 => Some(Cbor::Bool(info == 21)),
                22 | 23 => Some(Cbor::Null),
                _ => None,
            };
        }
        let indefinite = info == 31 && (major == 4 || major == 5);
        let argument = if indefinite { 0 } else { self.argument(info)? };
        match major {
            0 => i64::try_from(argument).ok().map(Cbor::Int),
            1 => i64::try_from(argument).ok().map(|n| Cbor::Int(-1 - n)),
            2 => Some(Cbor::Bytes(self.take(argument)?.to_vec())),
            3 => String::from_utf8(self.take(argument)?.to_vec()).ok().map(Cbor::Text),
            4 if depth > 0 => self.array(argument, indefinite, depth - 1),
            5 if depth > 0 => self.map(argument, indefinite, depth - 1),
            _ => None,
        }
    }

    fn argument(&mut self, info: u8) -> Option<u64> {
        let width = match info {
            0..=23 => return Some(u64::from(info)),
            24..=27 => 1usize << (info - 24),
            _ => return None,
        };
        let mut wide = [0u8; 8];
        wide[8 - width..].copy_from_slice(self.take(width as u64)?);
        Some(u64::from_be_bytes(wide))
    }

    /// Whether another element follows: counted down for a definite length, up to the break byte otherwise.
    fn has_more(&mut self, remaining: &mut u64, indefinite: bool) -> Option<bool> {
        if indefinite {
            let at_break = *self.bytes.get(self.at)? == 0xff;
            self.at += usize::from(at_break);
            return Some(!at_break);
        }
        let more = *remaining > 0;
        *remaining = remaining.saturating_sub(1);
        Some(more)
    }

    // Nothing is allocated from a declared length: a five-byte body cannot ask for gigabytes.
    fn array(&mut self, mut remaining: u64, indefinite: bool, depth: usize) -> Option<Cbor> {
        let mut items = Vec::new();
        while self.has_more(&mut remaining, indefinite)? {
            if items.len() == MAX_ARRAY_ITEMS {
                return None;
            }
            items.push(self.item(depth)?);
        }
        Some(Cbor::Array(items))
    }

    fn map(&mut self, mut remaining: u64, indefinite: bool, depth: usize) -> Option<Cbor> {
        let mut entries: Vec<(String, Cbor)> = Vec::new();
        let mut seen = HashSet::new();
        while self.has_more(&mut remaining, indefinite)? {
            let Cbor::Text(key) = self.item(0)? else {
                return None;
            };
            if entries.len() == MAX_MAP_ENTRIES || !seen.insert(key.clone()) {
                return None;
            }
            entries.push((key, self.item(depth)?));
        }
        Some(Cbor::Map(entries))
    }
}

/// A value of the transport contract with `static/vault/api.js`. Reading follows Jackson where the browser
/// relies on it: an absent field is null, an absent number 0, an absent list empty, unknown fields are skipped.
pub trait Wire: Sized {
    fn to_cbor(&self) -> Cbor;
    fn from_cbor(item: Cbor) -> Option<Self>;
}

macro_rules! scalar_wire {
    ($ty:ty, $variant:ident $(, null = $default:expr)?) => {
        impl Wire for $ty {
            fn to_cbor(&self) -> Cbor {
                Cbor::$variant(self.to_owned())
            }
            fn from_cbor(item: Cbor) -> Option<Self> {
                match item {
                    Cbor::$variant(value) => Some(value),
                    $(Cbor::Null => Some($default),)?
                    _ => None,
                }
            }
        }
    };
}

scalar_wire!(i64, Int, null = 0);
scalar_wire!(bool, Bool, null = false);
scalar_wire!(String, Text);
scalar_wire!(Vec<u8>, Bytes);

impl<T: Wire> Wire for Option<T> {
    fn to_cbor(&self) -> Cbor {
        self.as_ref().map_or(Cbor::Null, T::to_cbor)
    }
    fn from_cbor(item: Cbor) -> Option<Option<T>> {
        match item {
            Cbor::Null => Some(None),
            item => T::from_cbor(item).map(Some),
        }
    }
}

impl<T: Wire> Wire for Vec<T> {
    fn to_cbor(&self) -> Cbor {
        Cbor::Array(self.iter().map(T::to_cbor).collect())
    }
    fn from_cbor(item: Cbor) -> Option<Vec<T>> {
        match item {
            Cbor::Array(items) => items.into_iter().map(T::from_cbor).collect(),
            Cbor::Null => Some(Vec::new()),
            _ => None,
        }
    }
}

/// A request body as the command it carries.
pub fn decode<T: Wire>(body: &[u8]) -> Result<T, Refusal> {
    Cbor::read(body)
        .and_then(T::from_cbor)
        .ok_or_else(|| Refusal::Malformed("the request body is not the CBOR this endpoint expects".into()))
}

pub fn encode<T: Wire>(view: &T) -> Vec<u8> {
    view.to_cbor().encode()
}

/// A time as the client signed it: epoch milliseconds on the wire and in bound data, the org database's text
/// timestamp when stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct Millis(pub i64);

impl Millis {
    fn ts(self) -> Option<Ts> {
        let whole = Ts::from_epoch_second(self.0.div_euclid(1000)).ok()?;
        Some(whole.plus(Duration::from_millis(self.0.rem_euclid(1000) as u64)))
    }

    fn distance_from(self, now: Ts) -> Duration {
        let nanos = now.timestamp().as_nanosecond() - i128::from(self.0) * 1_000_000;
        Duration::from_nanos(u64::try_from(nanos.unsigned_abs()).unwrap_or(u64::MAX))
    }
}

impl std::fmt::Display for Millis {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.ts() {
            Some(ts) => f.write_str(&ts.to_java_string()),
            None => write!(f, "{} ms", self.0),
        }
    }
}

impl Wire for Millis {
    fn to_cbor(&self) -> Cbor {
        Cbor::Int(self.0)
    }
    fn from_cbor(item: Cbor) -> Option<Millis> {
        i64::from_cbor(item).map(Millis)
    }
}

impl ToSql for Millis {
    fn to_sql(&self) -> rusqlite::Result<ToSqlOutput<'_>> {
        let ts = self.ts().ok_or_else(|| {
            rusqlite::Error::ToSqlConversionFailure(format!("{} ms is outside the calendar", self.0).into())
        })?;
        Ok(ToSqlOutput::from(ts.to_string()))
    }
}

impl FromSql for Millis {
    fn column_result(value: ValueRef<'_>) -> FromSqlResult<Millis> {
        Ts::column_result(value).map(|ts| Millis(ts.epoch_milli()))
    }
}

// ---- models -----------------------------------------------------------------------------------------------------

/// Declares a record of the transport contract: the struct, its CBOR map (`field = "wireName"`, in this
/// order) and, for `row` records, its reading from a result row whose columns are named like the fields.
macro_rules! wire {
    ($(#[$doc:meta])* $kind:ident $name:ident { $($field:ident : $ty:ty = $key:literal),+ $(,)? }) => {
        $(#[$doc])*
        #[derive(Debug, Clone, PartialEq, Default)]
        pub struct $name {
            $(pub $field: $ty),+
        }

        impl Wire for $name {
            fn to_cbor(&self) -> Cbor {
                Cbor::Map(vec![$(($key.to_string(), self.$field.to_cbor())),+])
            }
            fn from_cbor(item: Cbor) -> Option<$name> {
                let Cbor::Map(mut entries) = item else {
                    return None;
                };
                Some($name { $($field: <$ty>::from_cbor(take_entry(&mut entries, $key))?),+ })
            }
        }
        wire!(@$kind $name $($field)+);
    };
    (@row $name:ident $($field:ident)+) => {
        impl FromRow for $name {
            fn from_row(row: &Row<'_>) -> rusqlite::Result<$name> {
                Ok($name { $($field: row.get(stringify!($field))?),+ })
            }
        }
    };
    (@message $name:ident $($field:ident)+) => {};
}

fn take_entry(entries: &mut Vec<(String, Cbor)>, key: &str) -> Cbor {
    entries
        .iter()
        .position(|(name, _)| name == key)
        .map_or(Cbor::Null, |index| entries.swap_remove(index).1)
}

/// A row read together with the entry it belongs to, for records whose wire form does not repeat the id.
struct OfEntry<T>(String, T);

impl<T: FromRow> FromRow for OfEntry<T> {
    fn from_row(row: &Row<'_>) -> rusqlite::Result<OfEntry<T>> {
        Ok(OfEntry(row.get("entry_id")?, T::from_row(row)?))
    }
}

fn by_entry<T>(rows: Vec<OfEntry<T>>) -> HashMap<String, Vec<T>> {
    let mut grouped: HashMap<String, Vec<T>> = HashMap::new();
    for OfEntry(entry_id, row) in rows {
        grouped.entry(entry_id).or_default().push(row);
    }
    grouped
}

// What clients send. Blobs are byte strings, client timestamps epoch milliseconds (the value the client
// signed), ids client-made global ids.

wire! { row MekView { id: String = "id", inserted_at: Millis = "insertedAt" } }
wire! { message MekInput { id: Option<String> = "id", inserted_at: Millis = "insertedAt" } }
wire! {
    /// `wrapping_kdf_params` is JSON for password and passkey wraps, null otherwise.
    message WrapInput {
        id: Option<String> = "id", inserted_at: Millis = "insertedAt",
        wrapping_type: Option<String> = "wrappingType", wrapping_kdf_params: Option<String> = "wrappingKdfParams",
        wrapper_ref: Option<String> = "wrapperRef", wrapper_name: Option<String> = "wrapperName",
        wrapped_key: Option<Vec<u8>> = "wrappedKey",
    }
}
wire! {
    message SigningKeyInput {
        key_id: Option<String> = "keyId", inserted_at: Millis = "insertedAt",
        public_key: Option<Vec<u8>> = "publicKey", wrapped_seed: Option<Vec<u8>> = "wrappedSeed",
    }
}
wire! {
    message EncryptionKeyInput {
        key_id: Option<String> = "keyId", inserted_at: Millis = "insertedAt",
        public_key: Option<Vec<u8>> = "publicKey", owner_signature: Option<Vec<u8>> = "ownerSignature",
        wrapped_seed: Option<Vec<u8>> = "wrappedSeed",
    }
}
wire! {
    message Setup {
        mek: Option<MekInput> = "mek", wraps: Vec<WrapInput> = "wraps",
        signing_key: Option<SigningKeyInput> = "signingKey", encryption_key: Option<EncryptionKeyInput> = "encryptionKey",
    }
}
wire! { message WrapRef { wrap_id: Option<String> = "wrapId" } }
wire! {
    /// Adds an unlock method; `replaces_wrap_id` names the one it replaces, e.g. the old password wrap.
    message AddWrap { replaces_wrap_id: Option<String> = "replacesWrapId", wrap: Option<WrapInput> = "wrap" }
}
wire! {
    /// A pin, sent and served alike: the owner's signature over a peer's signing key.
    row Pin {
        peer_signing_key_id: Option<String> = "peerSigningKeyId", inserted_at: Millis = "insertedAt",
        owner_signature: Option<Vec<u8>> = "ownerSignature",
    }
}
wire! { message PeerRef { peer_signing_key_id: Option<String> = "peerSigningKeyId" } }
wire! {
    /// `encrypted_body` is null when the version archives the entry; its signature is still required.
    message VersionInput {
        version_number: i64 = "versionNumber", inserted_at: Millis = "insertedAt",
        commitment: Option<Vec<u8>> = "commitment", encrypted_index: Option<Vec<u8>> = "encryptedIndex",
        index_signature: Option<Vec<u8>> = "indexSignature", encrypted_body: Option<Vec<u8>> = "encryptedBody",
        body_signature: Option<Vec<u8>> = "bodySignature",
    }
}
wire! {
    /// A version key wrapped under its holder's current user MEK, sent and served alike.
    row VersionKey {
        version_number: i64 = "versionNumber", inserted_at: Millis = "insertedAt", wrap: Option<Vec<u8>> = "wrap",
    }
}
wire! {
    message ShareInput {
        id: Option<String> = "id", recipient_encryption_key_id: Option<String> = "recipientEncryptionKeyId",
        inserted_at: Millis = "insertedAt", sharer_signature: Option<Vec<u8>> = "sharerSignature",
        wrapped_entry_version_key: Option<Vec<u8>> = "wrappedEntryVersionKey",
    }
}
wire! {
    message AccessInput {
        id: Option<String> = "id", grantee_type: Option<String> = "granteeType",
        grantee_external_id: Option<String> = "granteeExternalId", access_level: Option<String> = "accessLevel",
        inserted_at: Millis = "insertedAt", author_signature: Option<Vec<u8>> = "authorSignature",
    }
}
wire! {
    /// A new entry carries `access`, its first grants; a new version of an existing entry carries none.
    /// `blobs`: the SHA-256 of every blob the version references, uploaded first.
    message Save {
        entry_id: Option<String> = "entryId", version: Option<VersionInput> = "version",
        my_key: Option<VersionKey> = "myKey", shares: Vec<ShareInput> = "shares",
        access: Vec<AccessInput> = "access", blobs: Vec<Vec<u8>> = "blobs",
    }
}
wire! {
    /// Each row replaces its grantee's current row; `shares` hand the current version to new readers.
    message ChangeAccess {
        entry_id: Option<String> = "entryId", rows: Vec<AccessInput> = "rows", shares: Vec<ShareInput> = "shares",
    }
}
wire! {
    message AddShares {
        entry_id: Option<String> = "entryId", version_number: i64 = "versionNumber", shares: Vec<ShareInput> = "shares",
    }
}
wire! { message Consume { share_id: Option<String> = "shareId", key: Option<VersionKey> = "key" } }
wire! {
    /// A new folder layout, written only if the stored one is still at `expected_revision_number` (0: none).
    message SaveFolderLayout {
        expected_revision_number: i64 = "expectedRevisionNumber", encrypted_layout: Option<Vec<u8>> = "encryptedLayout",
    }
}
wire! {
    message RewrappedVersionKey {
        entry_id: Option<String> = "entryId", version_number: i64 = "versionNumber",
        inserted_at: Millis = "insertedAt", wrap: Option<Vec<u8>> = "wrap",
    }
}
wire! { message ResignedAccess { entry_id: Option<String> = "entryId", row: Option<AccessInput> = "row" } }
wire! {
    /// `pins`: the old key's pins the person keeps, signed again by the new key. `access`: every current grant
    /// the old key signed, at its level or revoked as "none". `folder_layout`: sealed again under the new MEK.
    message Rotate {
        old_mek_id: Option<String> = "oldMekId", mek: Option<MekInput> = "mek", wraps: Vec<WrapInput> = "wraps",
        signing_key: Option<SigningKeyInput> = "signingKey", encryption_key: Option<EncryptionKeyInput> = "encryptionKey",
        rewrapped_version_keys: Vec<RewrappedVersionKey> = "rewrappedVersionKeys", pins: Vec<Pin> = "pins",
        access: Vec<ResignedAccess> = "access", folder_layout: Option<SaveFolderLayout> = "folderLayout",
    }
}

// What the API answers. Nothing here is trusted by the client because the server sent it: every signed value
// comes with what it needs to be checked against the client's own pins.

wire! {
    /// An unlock method without its wrapped key, which only `/wraps/fetch` hands out.
    row WrapView {
        id: String = "id", inserted_at: Millis = "insertedAt", last_used_at: Option<Millis> = "lastUsedAt",
        wrapping_type: String = "wrappingType", wrapping_kdf_params: Option<String> = "wrappingKdfParams",
        wrapper_ref: Option<String> = "wrapperRef", wrapper_name: Option<String> = "wrapperName",
    }
}
wire! {
    row WrapSecret {
        id: String = "id", inserted_at: Millis = "insertedAt", wrapping_type: String = "wrappingType",
        wrapping_kdf_params: Option<String> = "wrappingKdfParams", wrapper_ref: Option<String> = "wrapperRef",
        wrapped_key: Vec<u8> = "wrappedKey",
    }
}
wire! {
    row OwnSigningKey {
        key_id: String = "keyId", inserted_at: Millis = "insertedAt", public_key: Vec<u8> = "publicKey",
        wrapped_seed: Vec<u8> = "wrappedSeed",
    }
}
wire! {
    row OwnEncryptionKey {
        key_id: String = "keyId", inserted_at: Millis = "insertedAt", public_key: Vec<u8> = "publicKey",
        owner_signature: Vec<u8> = "ownerSignature",
    }
}
wire! {
    /// Every encryption seed under the current MEK, retired keys' included: old envelopes still need them.
    row SeedView { key_id: String = "keyId", wrapped_seed: Vec<u8> = "wrappedSeed" }
}
wire! {
    message Me {
        external_id: String = "externalId", login: String = "login", display_name: Option<String> = "displayName",
        server_time: i64 = "serverTime", mek: Option<MekView> = "mek", wraps: Vec<WrapView> = "wraps",
        signing_key: Option<OwnSigningKey> = "signingKey", encryption_key: Option<OwnEncryptionKey> = "encryptionKey",
        encryption_seeds: Vec<SeedView> = "encryptionSeeds",
    }
}
wire! {
    /// The owner may since have been deleted, and the key with them retired.
    row SigningKey {
        key_id: String = "keyId", owner_external_id: String = "ownerExternalId", inserted_at: Millis = "insertedAt",
        retired_at: Option<Millis> = "retiredAt", public_key: Vec<u8> = "publicKey",
    }
}
wire! {
    row EncryptionKey {
        key_id: String = "keyId", owner_external_id: String = "ownerExternalId", inserted_at: Millis = "insertedAt",
        retired_at: Option<Millis> = "retiredAt", owner_signing_key_id: String = "ownerSigningKeyId",
        owner_signature: Vec<u8> = "ownerSignature", public_key: Vec<u8> = "publicKey",
    }
}
wire! {
    /// Someone the vault can address: their current keys, either of which may still be absent.
    message Person {
        external_id: String = "externalId", login: String = "login", display_name: Option<String> = "displayName",
        signing_key: Option<SigningKey> = "signingKey", encryption_key: Option<EncryptionKey> = "encryptionKey",
    }
}
wire! {
    /// Membership is the server's claim, not signed by anyone.
    message Group {
        external_id: Option<String> = "externalId", name: String = "name",
        member_external_ids: Vec<String> = "memberExternalIds",
    }
}
wire! { message Directory { people: Vec<Person> = "people", groups: Vec<Group> = "groups" } }
wire! {
    /// A pin held by a key the caller pinned: how that person vouches for someone the caller has not verified.
    row Introduction {
        introducer_signing_key_id: String = "introducerSigningKeyId", peer_signing_key_id: String = "peerSigningKeyId",
        inserted_at: Millis = "insertedAt", owner_signature: Vec<u8> = "ownerSignature",
    }
}
wire! {
    /// The pins of the caller's current signing key, the pins those pinned keys hold in turn, and every key
    /// either names, retired ones included.
    message Pins {
        owner_signing_key_id: String = "ownerSigningKeyId", pins: Vec<Pin> = "pins",
        introductions: Vec<Introduction> = "introductions", signing_keys: Vec<SigningKey> = "signingKeys",
    }
}
wire! {
    row Version {
        entry_id: String = "entryId", version_number: i64 = "versionNumber",
        creator_signing_key_id: String = "creatorSigningKeyId", inserted_at: Millis = "insertedAt",
        previous_version_number: Option<i64> = "previousVersionNumber",
        rotation_required_since: Option<Millis> = "rotationRequiredSince", commitment: Vec<u8> = "commitment",
        encrypted_index: Vec<u8> = "encryptedIndex", index_signature: Vec<u8> = "indexSignature",
        has_body: bool = "hasBody", body_signature: Vec<u8> = "bodySignature",
    }
}
wire! {
    /// `wrapped_entry_version_key` only goes to its recipient; everyone who can read the entry may see who
    /// has a copy.
    row Share {
        id: String = "id", version_number: i64 = "versionNumber",
        recipient_encryption_key_id: String = "recipientEncryptionKeyId",
        recipient_external_id: String = "recipientExternalId", sharer_signing_key_id: String = "sharerSigningKeyId",
        inserted_at: Millis = "insertedAt", consumed_at: Option<Millis> = "consumedAt",
        sharer_signature: Vec<u8> = "sharerSignature",
        wrapped_entry_version_key: Option<Vec<u8>> = "wrappedEntryVersionKey",
    }
}
wire! {
    /// `author_signature` is null on a retired row.
    row Access {
        id: String = "id", grantee_type: String = "granteeType", grantee_external_id: String = "granteeExternalId",
        access_level: String = "accessLevel", inserted_at: Millis = "insertedAt",
        retired_at: Option<Millis> = "retiredAt", author_signing_key_id: String = "authorSigningKeyId",
        author_signature: Option<Vec<u8>> = "authorSignature",
    }
}
wire! {
    /// The latest version, with the key or pending share that opens it for the caller.
    message EntrySummary {
        entry_id: String = "entryId", access_level: Option<String> = "accessLevel", latest: Version = "latest",
        keys: Vec<VersionKey> = "keys", pending_shares: Vec<Share> = "pendingShares",
    }
}
wire! { message Entries { entries: Vec<EntrySummary> = "entries", signing_keys: Vec<SigningKey> = "signingKeys" } }
wire! {
    message EntryDetail {
        entry_id: String = "entryId", access_level: String = "accessLevel", versions: Vec<Version> = "versions",
        keys: Vec<VersionKey> = "keys", shares: Vec<Share> = "shares", access: Vec<Access> = "access",
        signing_keys: Vec<SigningKey> = "signingKeys", encryption_keys: Vec<EncryptionKey> = "encryptionKeys",
    }
}
wire! { message Body { encrypted_body: Option<Vec<u8>> = "encryptedBody" } }
wire! {
    /// The person's folder layout as stored, sealed under their current MEK.
    row FolderLayout { revision_number: i64 = "revisionNumber", encrypted_layout: Vec<u8> = "encryptedLayout" }
}
wire! {
    row SignedVersion { entry_id: String = "entryId", version_number: i64 = "versionNumber", inserted_at: Millis = "insertedAt" }
}
wire! {
    row SignedShare {
        entry_id: String = "entryId", version_number: i64 = "versionNumber",
        recipient_external_id: String = "recipientExternalId", inserted_at: Millis = "insertedAt",
    }
}
wire! {
    row RotationVersionKey { entry_id: String = "entryId", version_number: i64 = "versionNumber", wrap: Vec<u8> = "wrap" }
}
wire! { message AccessGrant { entry_id: String = "entryId", row: Access = "row" } }
wire! {
    /// What a rotation re-wraps and re-signs, and what the old signing key signed, for the person to review.
    message RotationMaterial {
        mek_id: String = "mekId", version_keys: Vec<RotationVersionKey> = "versionKeys",
        access: Vec<AccessGrant> = "access", versions: Vec<SignedVersion> = "versions",
        shares: Vec<SignedShare> = "shares", folder_layout: Option<FolderLayout> = "folderLayout",
    }
}

/// What a grantee may do with an entry, in increasing order; `None` is a signed revocation. The names are the
/// spelling in `vault_entry_access.access_level` and in the signed message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    None,
    Read,
    Write,
    Manage,
}

impl Level {
    pub fn name(self) -> &'static str {
        match self {
            Level::None => "none",
            Level::Read => "read",
            Level::Write => "write",
            Level::Manage => "manage",
        }
    }

    fn parse(name: &str) -> Result<Level, Refusal> {
        [Level::None, Level::Read, Level::Write, Level::Manage]
            .into_iter()
            .find(|level| level.name() == name)
            .ok_or_else(|| Refusal::Malformed(format!("unknown vault access level: {name}")))
    }
}

const GROUP: &str = "group";
const USER: &str = "user";

// ---- blob formats and input bounds ------------------------------------------------------------------------------

/// The 4-byte tag every vault blob starts with, naming its algorithm and byte layout; the twin of `FORMAT`
/// in `static/vault/crypto.js`. The server checks shapes only: it never holds a key that could open a blob,
/// so it cannot check AEAD tags or key commitments. Uploaded files (`AB01`, AES-GCM in 1 MiB chunks) are not
/// inspected at all: the store only holds them to their SHA-256.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Format {
    /// tag ‖ 12-byte nonce ‖ ciphertext ‖ 16-byte GCM tag.
    AesGcm,
    /// tag ‖ 1120-byte X-Wing ciphertext ‖ 12-byte nonce ‖ ciphertext ‖ 16-byte GCM tag.
    XwingEnvelope,
    /// tag ‖ 64-byte Ed25519 ‖ 3309-byte ML-DSA-65 signature.
    HybridSignature,
    /// tag ‖ 32-byte Ed25519 ‖ 1952-byte ML-DSA-65 public key.
    SigningPublicKey,
    /// tag ‖ 1216-byte X-Wing public key.
    EncryptionPublicKey,
    /// tag ‖ HMAC-SHA-256.
    KeyCommitment,
}

const TAG_LENGTH: usize = 4;
const ED25519_KEY: usize = 32;
const ED25519_SIGNATURE: usize = 64;

struct Layout {
    tag: &'static [u8; TAG_LENGTH],
    name: &'static str,
    shortest: usize,
    longest: usize,
}

impl Format {
    const fn layout(self) -> Layout {
        let (tag, name, shortest, longest) = match self {
            Format::AesGcm => (b"AG01", "AES_GCM", 4 + 12 + 16, usize::MAX),
            Format::XwingEnvelope => (b"XW01", "XWING_ENVELOPE", 4 + 1120 + 12 + 16, usize::MAX),
            Format::HybridSignature => (b"SG01", "HYBRID_SIGNATURE", 4 + 64 + 3309, 4 + 64 + 3309),
            Format::SigningPublicKey => (b"SK01", "SIGNING_PUBLIC_KEY", 4 + 32 + 1952, 4 + 32 + 1952),
            Format::EncryptionPublicKey => (b"EK01", "ENCRYPTION_PUBLIC_KEY", 4 + 1216, 4 + 1216),
            Format::KeyCommitment => (b"M001", "KEY_COMMITMENT", 4 + 32, 4 + 32),
        };
        Layout {
            tag,
            name,
            shortest,
            longest,
        }
    }

    fn is_shape_of(self, blob: &[u8]) -> bool {
        shape(blob, &self.layout()).is_ok()
    }
}

rules! {
    fn shape(blob: &[u8], layout: &Layout) -> Result<(), ()> {
        long_enough:  blob.len() >= layout.shortest          => (),
        short_enough: blob.len() <= layout.longest           => (),
        carries_tag:  blob[..TAG_LENGTH] == layout.tag[..]   => (),
    }
}

const MAX_INDEX: usize = 16 * 1024;
const MAX_BODY: usize = 256 * 1024;
/// At most 256 KiB of CBOR and the seal's 32 bytes.
const MAX_FOLDER_LAYOUT: usize = 256 * 1024 + TAG_LENGTH + 12 + 16;
const MAX_ENVELOPE: usize = 4096;
const MAX_WRAPPED_KEY: usize = 256;
const MAX_LIST: usize = 2000;
const MAX_KDF_PARAMS: usize = 1024;
const MAX_WRAPPER_REF: usize = 1024;
const MAX_WRAPPER_NAME: usize = 100;
const UNBOUNDED: usize = usize::MAX;
/// How far a client's own timestamp may be from the server clock; the client signs it, the server checks it.
const CLOCK_TOLERANCE: Duration = Duration::from_secs(5 * 60);

rules! {
    /// A stored blob: present, of its format's shape, and no longer than its column allows.
    fn blob(value: Option<&[u8]>, format: Format, longest: usize, field: &str) -> Result<(), Refusal> {
        is_present:   value.is_some()                                => misshapen(value, format, field),
        has_shape:    value.is_some_and(|v| format.is_shape_of(v))   => misshapen(value, format, field),
        within_limit: value.is_some_and(|v| v.len() <= longest)      => Refusal::Malformed(format!(
            "{field} is {} bytes, over {longest}", value.map_or(0, <[u8]>::len))),
    }
}

fn misshapen(value: Option<&[u8]>, format: Format, field: &str) -> Refusal {
    let found = value.map_or("missing".to_string(), |v| format!("{} bytes", v.len()));
    Refusal::Malformed(format!(
        "{field} is not a well-formed {} blob ({found})",
        format.layout().name
    ))
}

fn is_global_id(value: &str) -> bool {
    let in_alphabet =
        |b: u8| matches!(b, b'2'..=b'9' | b'A'..=b'H' | b'J'..=b'N' | b'P'..=b'Z' | b'a'..=b'k' | b'm'..=b'z');
    value.len() == 22 && value.bytes().all(in_alphabet)
}

fn is_external_id(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

rules! {
    /// Ids are made by the client: 22 characters of the 57-symbol alphabet.
    fn global_id(value: Option<&str>, field: &str) -> Result<(), Refusal> {
        is_global_id: value.is_some_and(is_global_id) => Refusal::Malformed(format!(
            "{field} is not a global id: {}", abbreviated(value))),
    }
}

rules! {
    fn external_id(value: Option<&str>, field: &str) -> Result<(), Refusal> {
        is_external_id: value.is_some_and(is_external_id) => Refusal::Malformed(format!(
            "{field} is not an external id: {}", abbreviated(value))),
    }
}

rules! {
    /// A timestamp the client signed or bound must be its real present.
    fn client_time(time: Millis, now: Ts, field: &str) -> Result<(), Refusal> {
        within_clock_tolerance: time.distance_from(now) <= CLOCK_TOLERANCE => Refusal::Malformed(format!(
            "{field} is {time}, more than 5 minutes from the server clock {}", now.to_java_string())),
    }
}

rules! {
    fn text_fits(value: Option<&str>, longest: usize, field: &str) -> Result<(), Refusal> {
        within_limit: value.is_none_or(|v| utf16_length(v) <= longest) => Refusal::Malformed(format!(
            "{field} is {} characters, over {longest}", value.map_or(0, utf16_length))),
    }
}

rules! {
    fn list_fits(length: usize, field: &str) -> Result<(), Refusal> {
        within_limit: length <= MAX_LIST => Refusal::Malformed(format!("{field} has {length} items, over {MAX_LIST}")),
    }
}

/// The id itself once it passed `global_id`.
fn id<'a>(value: &'a Option<String>, field: &str) -> Result<&'a str, Refusal> {
    global_id(value.as_deref(), field)?;
    Ok(value.as_deref().unwrap_or_default())
}

fn present<'a, T>(value: &'a Option<T>, field: &str) -> Result<&'a T, Refusal> {
    value
        .as_ref()
        .ok_or_else(|| Refusal::Malformed(format!("{field} is missing")))
}

fn wrapped_key(value: &Option<Vec<u8>>, field: &str) -> Result<(), Refusal> {
    blob(value.as_deref(), Format::AesGcm, MAX_WRAPPED_KEY, field)
}

// Lengths are Java's: UTF-16 code units.
fn utf16_length(text: &str) -> usize {
    text.encode_utf16().count()
}

fn utf16_prefix(text: &str, longest: usize) -> &str {
    let mut units = 0;
    let end = text.char_indices().find(|(_, c)| {
        units += c.len_utf16();
        units > longest
    });
    end.map_or(text, |(index, _)| &text[..index])
}

fn abbreviated(value: Option<&str>) -> String {
    match value {
        None => "missing".into(),
        Some(v) if utf16_length(v) > 40 => format!("'{}…'", utf16_prefix(v, 40)),
        Some(v) => format!("'{v}'"),
    }
}

/// A device or passkey label: trimmed, runs of white space collapsed, cut at 100; blank is none.
fn wrapper_name(value: Option<&str>) -> Option<String> {
    // Character.isWhitespace: Unicode separators except the no-break spaces, and the ASCII controls below.
    let is_java_whitespace = |c: char| {
        matches!(c, '\t'..='\r' | '\u{1c}'..='\u{1f}')
            || (c.is_whitespace() && !matches!(c, '\u{85}' | '\u{a0}' | '\u{2007}' | '\u{202f}'))
    };
    let stripped = value?.trim_matches(is_java_whitespace);
    let words: Vec<&str> = stripped
        .split(['\t', '\n', '\u{b}', '\u{c}', '\r', ' '])
        .filter(|word| !word.is_empty())
        .collect();
    let collapsed = if stripped.contains(['\t', '\n', '\u{b}', '\u{c}', '\r']) || stripped.contains("  ") {
        words.join(" ")
    } else {
        stripped.to_string()
    };
    (!collapsed.is_empty()).then(|| utf16_prefix(&collapsed, MAX_WRAPPER_NAME).to_string())
}

// ---- bound data and hybrid signatures ---------------------------------------------------------------------------

// Bound data: the exact bytes a signature is over, `[tag, items...]` as a deterministic CBOR array, the same
// bytes `static/vault/bound.js` produces (src/test/resources/vault/vectors.json holds both to it). Tags are
// frozen: a new layout gets a new tag.

fn text(value: &str) -> Cbor {
    Cbor::Text(value.to_string())
}

fn bytes(value: &[u8]) -> Cbor {
    Cbor::Bytes(value.to_vec())
}

fn bound(tag: &str, mut items: Vec<Cbor>) -> Vec<u8> {
    items.insert(0, text(tag));
    Cbor::Array(items).encode()
}

/// `vault_user_encryption_public_key.owner_signature`: the owner vouching for their encryption key.
pub fn encryption_key_message(
    owner_external_id: &str,
    key_id: &str,
    public_key: &[u8],
    inserted_at: Millis,
) -> Vec<u8> {
    let items = vec![
        text(owner_external_id),
        text(key_id),
        bytes(public_key),
        inserted_at.to_cbor(),
    ];
    bound("vault_user_encryption_public_key.owner_signature.message", items)
}

/// `vault_user_trusted_peer.owner_signature`: a pin, the owner vouching for a peer's signing key as stored.
pub fn trusted_peer_message(owner_external_id: &str, peer: &SigningKey, inserted_at: Millis) -> Vec<u8> {
    let items = vec![
        text(owner_external_id),
        text(&peer.owner_external_id),
        text(&peer.key_id),
        bytes(&peer.public_key),
        inserted_at.to_cbor(),
    ];
    bound("vault_user_trusted_peer.owner_signature.message", items)
}

/// What both version signatures are over, apart from the document itself.
pub struct VersionHead<'a> {
    pub entry_id: &'a str,
    pub version_number: i64,
    pub inserted_at: Millis,
    pub commitment: &'a [u8],
}

impl VersionHead<'_> {
    fn items(&self) -> Vec<Cbor> {
        vec![
            text(self.entry_id),
            Cbor::Int(self.version_number),
            self.inserted_at.to_cbor(),
            bytes(self.commitment),
        ]
    }
}

/// `vault_entry_version.encrypted_index_creator_signature`.
pub fn index_message(head: &VersionHead<'_>, encrypted_index: &[u8]) -> Vec<u8> {
    let mut items = head.items();
    items.push(bytes(encrypted_index));
    bound("vault_entry_version.encrypted_index_creator_signature.message", items)
}

/// `vault_entry_version.encrypted_body_creator_signature`; the body is null for an archived version, which is
/// still signed so the archiving cannot be forged.
pub fn body_message(head: &VersionHead<'_>, encrypted_body: Option<&[u8]>) -> Vec<u8> {
    let mut items = head.items();
    items.push(encrypted_body.map_or(Cbor::Null, bytes));
    bound("vault_entry_version.encrypted_body_creator_signature.message", items)
}

/// One grantee's standing on one entry, as signed.
pub struct Grant<'a> {
    pub entry_id: &'a str,
    pub grantee_type: &'a str,
    pub grantee_external_id: &'a str,
    pub level: Level,
}

/// `vault_entry_access.author_signature`: a grant or, at `Level::None`, a revocation.
pub fn access_message(grant: &Grant<'_>, inserted_at: Millis) -> Vec<u8> {
    let items = vec![
        text(grant.entry_id),
        text(grant.grantee_type),
        text(grant.grantee_external_id),
        text(grant.level.name()),
        inserted_at.to_cbor(),
    ];
    bound("vault_entry_access.author_signature.message", items)
}

/// A version key handed to one encryption key of one person.
pub struct Handover<'a> {
    pub share_id: &'a str,
    pub entry_id: &'a str,
    pub version_number: i64,
    pub recipient_external_id: &'a str,
    pub recipient_encryption_key_id: &'a str,
}

/// `vault_entry_version_share.sharer_signature`; deliberately not over the envelope's ciphertext.
pub fn share_message(share: &Handover<'_>, inserted_at: Millis) -> Vec<u8> {
    let items = vec![
        text(share.share_id),
        text(share.entry_id),
        Cbor::Int(share.version_number),
        text(share.recipient_external_id),
        text(share.recipient_encryption_key_id),
        inserted_at.to_cbor(),
    ];
    bound("vault_entry_version_share.sharer_signature.message", items)
}

/// SubjectPublicKeyInfo header that turns a raw ML-DSA-65 key into the encoding the verifier takes.
const ML_DSA_65_SPKI: [u8; 22] = [
    0x30, 0x82, 0x07, 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12, 0x03, 0x82,
    0x07, 0xa1, 0x00,
];

/// Both halves of an SG01 signature against an SK01 key, whose shapes the caller has checked.
fn verifies_both(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let (ed_key, dsa_key) = public_key[TAG_LENGTH..].split_at(ED25519_KEY);
    let (ed_signature, dsa_signature) = signature[TAG_LENGTH..].split_at(ED25519_SIGNATURE);
    let dsa_spki = [ML_DSA_65_SPKI.as_slice(), dsa_key].concat();
    let ed_ok = UnparsedPublicKey::new(&ED25519, ed_key)
        .verify(message, ed_signature)
        .is_ok();
    let dsa_ok = UnparsedPublicKey::new(&ML_DSA_65, dsa_spki)
        .verify(message, dsa_signature)
        .is_ok();
    // Both always run, so the time taken does not say which half failed.
    ed_ok & dsa_ok
}

rules! {
    /// Ed25519 AND ML-DSA-65 over the bound data, the same checks `verify` in `static/vault/crypto.js` makes.
    /// The server verifies to keep bad rows out; trust is each client's decision against the keys it pinned.
    pub fn hybrid_signature(public_key: &[u8], message: &[u8], signature: Option<&[u8]>, field: &str) -> Result<(), Refusal> {
        key_is_sk01:         Format::SigningPublicKey.is_shape_of(public_key)                         => unverified(field),
        signature_is_sg01:   signature.is_some_and(|s| Format::HybridSignature.is_shape_of(s))        => unverified(field),
        both_halves_verify:  signature.is_some_and(|s| verifies_both(public_key, message, s))         => unverified(field),
    }
}

fn unverified(field: &str) -> Refusal {
    Refusal::Malformed(format!("{field} does not verify under the signing key it names"))
}

// ---- a person's own material ------------------------------------------------------------------------------------

macro_rules! sql_fragment {
    ($name:ident, $sql:literal) => {
        macro_rules! $name {
            () => {
                $sql
            };
        }
    };
}

sql_fragment!(
    signing_key_sql,
    "SELECT k.key_id, k.owner_external_id, k.inserted_at, k.retired_at, k.public_key
         FROM vault_user_signing_public_key k"
);
sql_fragment!(
    encryption_key_sql,
    "SELECT k.key_id, k.owner_external_id, k.inserted_at, k.retired_at, k.owner_signing_key_id,
                k.owner_signature, k.public_key
         FROM vault_user_encryption_public_key k"
);
// Keys name their owner by external id, so lookups by a user's row id go through it.
sql_fragment!(owner_sql, "(SELECT external_id FROM users WHERE id = ?1)");

const WRAPPING_TYPES: [&str; 4] = ["password", "passkey", "device", "recovery"];
const WITH_REF: [&str; 2] = ["passkey", "device"];
const WITH_KDF: [&str; 2] = ["password", "passkey"];
/// Each MEK always has these, so removing one is a replacement, never a deletion.
const REQUIRED: [&str; 2] = ["password", "recovery"];
/// A remembered browser fetches its wrap on every page load; one recorded fetch per address within this span.
const DEVICE_FETCH_RECORD_SPAN: Duration = Duration::from_secs(3600);

fn find_current_mek(db: &Connection, user_id: i64) -> Result<Option<MekView>> {
    const SQL: &str = "SELECT id, inserted_at FROM vault_user_mek WHERE owner_id = ?1 AND retired_at IS NULL";
    one(db, SQL, [user_id])
}

fn current_mek(db: &Connection, user_id: i64) -> Result<MekView> {
    Ok(find_current_mek(db, user_id)?.ok_or_else(not_set_up)?)
}

fn current_signing_key(db: &Connection, user_id: i64) -> Result<SigningKey> {
    const SQL: &str = concat!(
        signing_key_sql!(),
        " WHERE k.owner_external_id = ",
        owner_sql!(),
        " AND k.retired_at IS NULL"
    );
    Ok(one(db, SQL, [user_id])?.ok_or_else(not_set_up)?)
}

fn signing_keys<'a>(db: &Connection, key_ids: impl Iterator<Item = &'a str>) -> Result<Vec<SigningKey>> {
    const SQL: &str = concat!(
        signing_key_sql!(),
        " WHERE k.key_id IN (SELECT value FROM json_each(?1))"
    );
    let distinct: HashSet<&str> = key_ids.collect();
    all(db, SQL, [serde_json::to_string(&distinct)?])
}

fn find_encryption_key(db: &Connection, key_id: &str) -> Result<Option<EncryptionKey>> {
    one(db, concat!(encryption_key_sql!(), " WHERE k.key_id = ?1"), [key_id])
}

fn external_id_of(db: &Connection, user_id: i64) -> Result<String> {
    scalar(db, "SELECT external_id FROM users WHERE id = ?1", [user_id])?
        .with_context(|| format!("user {user_id} of this session has no row"))
}

/// The account's vault as the page needs it to unlock; without a vault, only who is asking.
pub fn me(db: &Connection, user_id: i64, now: Ts) -> Result<Me> {
    const PERSON: &str = "SELECT u.external_id, u.login, p.full_name FROM users u
        LEFT JOIN user_profiles p ON p.user_id = u.id WHERE u.id = ?1";
    const WRAPS: &str = "SELECT id, inserted_at, last_used_at, wrapping_type, wrapping_kdf_params, wrapper_ref,
        wrapper_name FROM vault_user_mek_wrap WHERE owner_mek_id = ?1 ORDER BY inserted_at, id";
    const SIGNING: &str = concat!(
        "SELECT k.key_id, k.inserted_at, k.public_key, s.wrapped_key_seed AS wrapped_seed
         FROM vault_user_signing_public_key k
         JOIN vault_user_signing_key_seed s ON s.key_id = k.key_id AND s.owner_mek_id = ?2
         WHERE k.owner_external_id = ",
        owner_sql!(),
        " AND k.retired_at IS NULL"
    );
    const ENCRYPTION: &str = concat!(
        "SELECT k.key_id, k.inserted_at, k.public_key, k.owner_signature FROM vault_user_encryption_public_key k
         WHERE k.owner_external_id = ",
        owner_sql!(),
        " AND k.retired_at IS NULL"
    );
    const SEEDS: &str = "SELECT key_id, wrapped_key_seed AS wrapped_seed FROM vault_user_encryption_key_seed
        WHERE owner_mek_id = ?1 ORDER BY key_id";
    let (external_id, login, display_name): (String, String, Option<String>) =
        one(db, PERSON, [user_id])?.with_context(|| format!("user {user_id} of this session has no row"))?;
    let mut me = Me {
        external_id,
        login,
        display_name,
        server_time: now.epoch_milli(),
        ..Me::default()
    };
    let Some(mek) = find_current_mek(db, user_id)? else {
        return Ok(me);
    };
    me.wraps = all(db, WRAPS, [&mek.id])?;
    me.signing_key = Some(
        one(db, SIGNING, params![user_id, mek.id])?
            .with_context(|| format!("vault key {} has no signing key and seed", mek.id))?,
    );
    me.encryption_key =
        Some(one(db, ENCRYPTION, [user_id])?.with_context(|| format!("vault key {} has no encryption key", mek.id))?);
    me.encryption_seeds = all(db, SEEDS, [&mek.id])?;
    me.mek = Some(mek);
    Ok(me)
}

/// The first user MEK, key pairs and unlock methods, all in one transaction.
pub fn setup(tx: &Transaction<'_>, user_id: i64, setup: &Setup, now: Ts) -> Result<()> {
    if find_current_mek(tx, user_id)?.is_some() {
        return Err(Refusal::Conflict("the vault is already set up for this account".into()).into());
    }
    let external_id = external_id_of(tx, user_id)?;
    let mek_id = insert_mek(tx, user_id, present(&setup.mek, "mek")?, now)?;
    let owner = KeyOwner {
        external_id: &external_id,
        mek_id: &mek_id,
    };
    let signing = insert_signing_key(tx, &owner, &setup.signing_key, now)?;
    insert_encryption_key(tx, &owner, &signing, &setup.encryption_key, now)?;
    insert_wraps(tx, &mek_id, &setup.wraps, now)
}

/// The owner whose new keys are being stored, and the MEK their seeds are wrapped under.
struct KeyOwner<'a> {
    external_id: &'a str,
    mek_id: &'a str,
}

fn insert_mek(tx: &Transaction<'_>, user_id: i64, mek: &MekInput, now: Ts) -> Result<String> {
    let mek_id = id(&mek.id, "mek.id")?;
    client_time(mek.inserted_at, now, "mek.insertedAt")?;
    exec(
        tx,
        "INSERT INTO vault_user_mek (id, owner_id, inserted_at) VALUES (?1, ?2, ?3)",
        params![mek_id, user_id, mek.inserted_at],
    )?;
    Ok(mek_id.to_string())
}

fn insert_signing_key(
    tx: &Transaction<'_>,
    owner: &KeyOwner<'_>,
    input: &Option<SigningKeyInput>,
    now: Ts,
) -> Result<SigningKey> {
    const KEY: &str = "INSERT INTO vault_user_signing_public_key (key_id, owner_external_id, inserted_at, public_key)
        VALUES (?1, ?2, ?3, ?4)";
    const SEED: &str =
        "INSERT INTO vault_user_signing_key_seed (key_id, owner_mek_id, wrapped_key_seed) VALUES (?1, ?2, ?3)";
    let key = present(input, "signingKey")?;
    let key_id = id(&key.key_id, "signingKey.keyId")?;
    blob(
        key.public_key.as_deref(),
        Format::SigningPublicKey,
        UNBOUNDED,
        "signingKey.publicKey",
    )?;
    client_time(key.inserted_at, now, "signingKey.insertedAt")?;
    exec(
        tx,
        KEY,
        params![key_id, owner.external_id, key.inserted_at, key.public_key],
    )?;
    wrapped_key(&key.wrapped_seed, "signingKey.wrappedSeed")?;
    exec(tx, SEED, params![key_id, owner.mek_id, key.wrapped_seed])?;
    Ok(SigningKey {
        key_id: key_id.to_string(),
        owner_external_id: owner.external_id.to_string(),
        inserted_at: key.inserted_at,
        retired_at: None,
        public_key: key.public_key.clone().unwrap_or_default(),
    })
}

/// The owner's signature over the new key is checked with the signing key stored just before it.
fn insert_encryption_key(
    tx: &Transaction<'_>,
    owner: &KeyOwner<'_>,
    signing: &SigningKey,
    input: &Option<EncryptionKeyInput>,
    now: Ts,
) -> Result<()> {
    const KEY: &str = "INSERT INTO vault_user_encryption_public_key (key_id, owner_external_id, inserted_at,
        owner_signing_key_id, owner_signature, public_key) VALUES (?1, ?2, ?3, ?4, ?5, ?6)";
    const SEED: &str =
        "INSERT INTO vault_user_encryption_key_seed (key_id, owner_mek_id, wrapped_key_seed) VALUES (?1, ?2, ?3)";
    let key = present(input, "encryptionKey")?;
    let key_id = id(&key.key_id, "encryptionKey.keyId")?;
    blob(
        key.public_key.as_deref(),
        Format::EncryptionPublicKey,
        UNBOUNDED,
        "encryptionKey.publicKey",
    )?;
    client_time(key.inserted_at, now, "encryptionKey.insertedAt")?;
    let public_key = key.public_key.as_deref().unwrap_or_default();
    let message = encryption_key_message(owner.external_id, key_id, public_key, key.inserted_at);
    hybrid_signature(
        &signing.public_key,
        &message,
        key.owner_signature.as_deref(),
        "encryptionKey.ownerSignature",
    )?;
    exec(
        tx,
        KEY,
        params![
            key_id,
            owner.external_id,
            key.inserted_at,
            signing.key_id,
            key.owner_signature,
            public_key
        ],
    )?;
    wrapped_key(&key.wrapped_seed, "encryptionKey.wrappedSeed")?;
    exec(tx, SEED, params![key_id, owner.mek_id, key.wrapped_seed])?;
    Ok(())
}

rules! {
    /// Which unlock method carries what: a credential id for passkeys and remembered devices, KDF parameters
    /// where the key-encryption key is derived (password, passkey PRF).
    fn wrap_kind(wrapping_type: &str, wrap: &WrapInput) -> Result<(), Refusal> {
        type_is_known: WRAPPING_TYPES.contains(&wrapping_type) => Refusal::Malformed(format!(
            "wrappingType must be one of [password, passkey, device, recovery], got {wrapping_type}")),
        ref_only_for_passkey_and_device: wrap.wrapper_ref.is_some() == WITH_REF.contains(&wrapping_type)
            => mismatched_wrap(wrapping_type),
        kdf_params_only_for_password_and_passkey: wrap.wrapping_kdf_params.is_some() == WITH_KDF.contains(&wrapping_type)
            => mismatched_wrap(wrapping_type),
    }
}

fn mismatched_wrap(wrapping_type: &str) -> Refusal {
    Refusal::Malformed(format!(
        "a {wrapping_type} wrap has the wrong wrapperRef or wrappingKdfParams"
    ))
}

rules! {
    fn required_wraps(stored: &[String]) -> Result<(), Refusal> {
        has_password_and_recovery: REQUIRED.iter().all(|kind| stored.iter().any(|s| s == kind)) => Refusal::Malformed(format!(
            "a vault key needs a password and a recovery unlock method, has [{}]", stored.join(", "))),
    }
}

/// Wraps for a fresh MEK must include a password and a recovery wrap; added ones are checked one by one.
fn insert_wraps(tx: &Transaction<'_>, mek_id: &str, wraps: &[WrapInput], now: Ts) -> Result<()> {
    const INSERT: &str = "INSERT INTO vault_user_mek_wrap (id, owner_mek_id, inserted_at, wrapping_type,
        wrapping_kdf_params, wrapper_ref, wrapper_name, wrapped_key) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)";
    const STORED: &str = "SELECT DISTINCT wrapping_type FROM vault_user_mek_wrap WHERE owner_mek_id = ?1 ORDER BY 1";
    list_fits(wraps.len(), "wraps")?;
    for wrap in wraps {
        let wrapping_type = wrap.wrapping_type.as_deref().unwrap_or("null");
        wrap_kind(wrapping_type, wrap)?;
        let wrap_id = id(&wrap.id, "wrap.id")?;
        client_time(wrap.inserted_at, now, "wrap.insertedAt")?;
        text_fits(wrap.wrapping_kdf_params.as_deref(), MAX_KDF_PARAMS, "wrappingKdfParams")?;
        text_fits(wrap.wrapper_ref.as_deref(), MAX_WRAPPER_REF, "wrapperRef")?;
        wrapped_key(&wrap.wrapped_key, "wrappedKey")?;
        let name = wrapper_name(wrap.wrapper_name.as_deref());
        let row = params![
            wrap_id,
            mek_id,
            wrap.inserted_at,
            wrapping_type,
            wrap.wrapping_kdf_params,
            wrap.wrapper_ref,
            name,
            wrap.wrapped_key
        ];
        exec(tx, INSERT, row)?;
    }
    let stored: Vec<(String,)> = all(tx, STORED, [mek_id])?;
    let stored: Vec<String> = stored.into_iter().map(|(kind,)| kind).collect();
    Ok(required_wraps(&stored)?)
}

fn find_wrap(db: &Connection, wrap_id: &str, mek_id: &str) -> Result<Option<WrapSecret>> {
    const SQL: &str = "SELECT id, inserted_at, wrapping_type, wrapping_kdf_params, wrapper_ref, wrapped_key
        FROM vault_user_mek_wrap WHERE id = ?1 AND owner_mek_id = ?2";
    one(db, SQL, [wrap_id, mek_id])
}

fn event_detail(wrap: &WrapSecret) -> String {
    match &wrap.wrapper_ref {
        Some(wrapper_ref) => format!("{}:{wrapper_ref}", wrap.wrapping_type),
        None => wrap.wrapping_type.clone(),
    }
}

/// Who asked for a wrapped MEK or reported a failed unlock, and from where.
pub struct Fetch<'a> {
    pub user_id: i64,
    pub wrap_id: &'a Option<String>,
    pub meta: &'a RequestMeta,
}

/// A wrapped MEK: logged (a device at most once per address within DEVICE_FETCH_RECORD_SPAN); the caller mails
/// the owner `recovery_fetch_notice` when it is the recovery wrap. Not throttled: one fetch is enough for an
/// offline guess, so a limit here would slow nobody but the owner.
pub fn fetch_wrap(tx: &Transaction<'_>, fetch: &Fetch<'_>, now: Ts) -> Result<WrapSecret> {
    let mek = current_mek(tx, fetch.user_id)?;
    let wrap_id = id(fetch.wrap_id, "wrapId")?;
    let wrap = find_wrap(tx, wrap_id, &mek.id)?
        .ok_or_else(|| Refusal::NotFound(format!("no unlock method {wrap_id} under the current vault key")))?;
    let detail = event_detail(&wrap);
    let seen = EventMatch {
        user_id: fetch.user_id,
        event_type: SecurityEventType::VaultUserMekWrapFetched,
        detail: &detail,
        source_ip: fetch.meta.source_ip.as_deref(),
    };
    // Two tabs at once may both record: the span only cuts noise, it protects nothing.
    let recorded_lately =
        wrap.wrapping_type == "device" && events::exists_since(tx, &seen, now.minus(DEVICE_FETCH_RECORD_SPAN))?;
    if !recorded_lately {
        events::record(tx, fetch.user_id, seen.event_type, Some(&detail), fetch.meta, now)?;
    }
    exec(
        tx,
        "UPDATE vault_user_mek_wrap SET last_used_at = ?2 WHERE id = ?1",
        params![wrap.id, now],
    )?;
    Ok(wrap)
}

pub fn is_recovery(wrap: &WrapSecret) -> bool {
    wrap.wrapping_type == "recovery"
}

/// Title and message of the notification mailed to the owner after a recovery fetch.
pub fn recovery_fetch_notice(login: &str, meta: &RequestMeta) -> (&'static str, String) {
    let source = meta.source_ip.as_deref().unwrap_or("null");
    let message = format!(
        "Someone signed in as {login} asked for the password manager's recovery unlock, from {source}.\n\n\
         If that was you, there is nothing to do. If it was not, change your password and rotate your password \
         manager keys from its settings page.\n"
    );
    ("Your password manager recovery key was used", message)
}

/// The client says it could not open a wrap; recorded for the owner's security events page.
pub fn record_unlock_failure(tx: &Transaction<'_>, failed: &Fetch<'_>, now: Ts) -> Result<()> {
    let mek = current_mek(tx, failed.user_id)?;
    let wrap = find_wrap(tx, id(failed.wrap_id, "wrapId")?, &mek.id)?;
    let detail = wrap.as_ref().map_or("unknown".to_string(), event_detail);
    events::record(
        tx,
        failed.user_id,
        SecurityEventType::VaultUnlockFailed,
        Some(&detail),
        failed.meta,
        now,
    )
}

fn delete_wrap(tx: &Transaction<'_>, wrap_id: &str, mek_id: &str) -> Result<usize> {
    exec(
        tx,
        "DELETE FROM vault_user_mek_wrap WHERE id = ?1 AND owner_mek_id = ?2",
        [wrap_id, mek_id],
    )
}

/// Adds an unlock method, replacing `replaces_wrap_id` in the same transaction when given.
pub fn add_wrap(tx: &Transaction<'_>, user_id: i64, add: &AddWrap, now: Ts) -> Result<()> {
    let mek = current_mek(tx, user_id)?;
    if add.replaces_wrap_id.is_some() {
        let replaced = id(&add.replaces_wrap_id, "replacesWrapId")?;
        if delete_wrap(tx, replaced, &mek.id)? != 1 {
            return Err(Refusal::NotFound(format!("no unlock method {replaced} to replace")).into());
        }
    }
    insert_wraps(tx, &mek.id, std::slice::from_ref(present(&add.wrap, "wrap")?), now)
}

rules! {
    fn removable_wrap(wrap: Option<&WrapSecret>, wrap_id: &str) -> Result<(), Refusal> {
        exists_under_current_mek: wrap.is_some() => Refusal::NotFound(format!("no unlock method {wrap_id}")),
        is_not_required: wrap.is_some_and(|w| !REQUIRED.contains(&w.wrapping_type.as_str())) => Refusal::Conflict(format!(
            "the {} unlock method can be replaced, not removed", wrap.map_or("", |w| w.wrapping_type.as_str()))),
    }
}

pub fn remove_wrap(tx: &Transaction<'_>, user_id: i64, wrap: &WrapRef) -> Result<()> {
    let mek = current_mek(tx, user_id)?;
    let wrap_id = id(&wrap.wrap_id, "wrapId")?;
    removable_wrap(find_wrap(tx, wrap_id, &mek.id)?.as_ref(), wrap_id)?;
    delete_wrap(tx, wrap_id, &mek.id)?;
    Ok(())
}

/// Everyone who could be granted an entry, with their current keys, and the groups as the server sees them.
pub fn directory(db: &Connection) -> Result<Directory> {
    const PEOPLE: &str = "SELECT u.external_id, u.login, p.full_name FROM users u
        LEFT JOIN user_profiles p ON p.user_id = u.id WHERE u.deleted_at IS NULL ORDER BY u.login";
    const MEMBERS: &str = "SELECT g.external_id, g.name, u.external_id
        FROM groups g LEFT JOIN group_memberships m ON m.group_id = g.id
        LEFT JOIN users u ON u.id = m.user_id AND u.deleted_at IS NULL
        ORDER BY g.name, u.external_id";
    let signing: Vec<SigningKey> = all(db, concat!(signing_key_sql!(), " WHERE k.retired_at IS NULL"), ())?;
    let encryption: Vec<EncryptionKey> = all(db, concat!(encryption_key_sql!(), " WHERE k.retired_at IS NULL"), ())?;
    let mut signing: HashMap<String, SigningKey> =
        signing.into_iter().map(|k| (k.owner_external_id.clone(), k)).collect();
    let mut encryption: HashMap<String, EncryptionKey> = encryption
        .into_iter()
        .map(|k| (k.owner_external_id.clone(), k))
        .collect();
    let people: Vec<(String, String, Option<String>)> = all(db, PEOPLE, ())?;
    let people = people.into_iter().map(|(external_id, login, display_name)| Person {
        signing_key: signing.remove(&external_id),
        encryption_key: encryption.remove(&external_id),
        external_id,
        login,
        display_name,
    });
    let mut groups: Vec<Group> = Vec::new();
    let members: Vec<(Option<String>, String, Option<String>)> = all(db, MEMBERS, ())?;
    for (external_id, name, member) in members {
        match groups.last_mut() {
            // Names are unique, so the rows of a group are adjacent.
            Some(group) if group.name == name => group.member_external_ids.extend(member),
            _ => groups.push(Group {
                external_id,
                name,
                member_external_ids: member.into_iter().collect(),
            }),
        }
    }
    Ok(Directory {
        people: people.collect(),
        groups,
    })
}

/// One hop only: the pins of the keys the caller pinned, never the pins of the keys those name.
pub fn pins(db: &Connection, user_id: i64) -> Result<Pins> {
    const MINE: &str = "SELECT peer_signing_key_id, inserted_at, owner_signature FROM vault_user_trusted_peer
        WHERE owner_signing_key_id = ?1 ORDER BY inserted_at";
    const HELD_BY: &str = "SELECT owner_signing_key_id AS introducer_signing_key_id, peer_signing_key_id, inserted_at,
        owner_signature FROM vault_user_trusted_peer
        WHERE owner_signing_key_id IN (SELECT value FROM json_each(?1)) ORDER BY owner_signing_key_id, inserted_at";
    let mine = current_signing_key(db, user_id)?;
    let pins: Vec<Pin> = all(db, MINE, [&mine.key_id])?;
    let pinned: Vec<&str> = pins
        .iter()
        .filter_map(|pin| pin.peer_signing_key_id.as_deref())
        .collect();
    let introductions: Vec<Introduction> = all(db, HELD_BY, [serde_json::to_string(&pinned)?])?;
    let named = pinned
        .iter()
        .copied()
        .chain(introductions.iter().map(|i| i.peer_signing_key_id.as_str()));
    let signing_keys = signing_keys(db, named)?;
    Ok(Pins {
        owner_signing_key_id: mine.key_id,
        pins,
        introductions,
        signing_keys,
    })
}

rules! {
    fn pinnable(mine: &SigningKey, peer: Option<&SigningKey>, peer_key_id: &str) -> Result<(), Refusal> {
        peer_key_exists:     peer.is_some()                                 => Refusal::NotFound(format!("no signing key {peer_key_id}")),
        peer_key_is_current: peer.is_some_and(|p| p.retired_at.is_none())   => Refusal::Conflict(format!(
            "signing key {peer_key_id} is retired and cannot be pinned")),
        is_not_own_key:      peer.is_some_and(|p| p.key_id != mine.key_id)  => Refusal::Malformed(
            "a signing key cannot pin itself".into()),
    }
}

const INSERT_PIN: &str = "INSERT INTO vault_user_trusted_peer (owner_signing_key_id, peer_signing_key_id, inserted_at,
    owner_signature) VALUES (?1, ?2, ?3, ?4)";

/// A pin signed by the caller's current signing key over the peer's key as it is stored. It replaces every pin
/// the caller held of that person, so a person is only ever pinned at the key last verified.
pub fn add_pin(tx: &Transaction<'_>, user_id: i64, pin: &Pin, now: Ts) -> Result<()> {
    // Every pin the owner key holds of one person, whichever of their keys it names.
    const DELETE_OF_PERSON: &str = "DELETE FROM vault_user_trusted_peer WHERE owner_signing_key_id = ?1
        AND peer_signing_key_id IN (SELECT key_id FROM vault_user_signing_public_key WHERE owner_external_id = ?2)";
    let mine = current_signing_key(tx, user_id)?;
    let peer_key_id = id(&pin.peer_signing_key_id, "peerSigningKeyId")?;
    let peer = signing_keys(tx, std::iter::once(peer_key_id))?.pop();
    pinnable(&mine, peer.as_ref(), peer_key_id)?;
    let peer = peer.context("a pinnable peer key exists")?;
    client_time(pin.inserted_at, now, "insertedAt")?;
    let message = trusted_peer_message(&mine.owner_external_id, &peer, pin.inserted_at);
    hybrid_signature(
        &mine.public_key,
        &message,
        pin.owner_signature.as_deref(),
        "ownerSignature",
    )?;
    exec(tx, DELETE_OF_PERSON, [&mine.key_id, &peer.owner_external_id])?;
    exec(
        tx,
        INSERT_PIN,
        params![mine.key_id, peer.key_id, pin.inserted_at, pin.owner_signature],
    )?;
    Ok(())
}

pub fn remove_pin(tx: &Transaction<'_>, user_id: i64, peer: &PeerRef) -> Result<()> {
    const SQL: &str =
        "DELETE FROM vault_user_trusted_peer WHERE owner_signing_key_id = ?1 AND peer_signing_key_id = ?2";
    let mine = current_signing_key(tx, user_id)?;
    exec(
        tx,
        SQL,
        [mine.key_id.as_str(), id(&peer.peer_signing_key_id, "peerSigningKeyId")?],
    )?;
    Ok(())
}

/// The newest revision; a write leaves only one, but a reader never assumes it.
fn find_folder_layout(db: &Connection, mek_id: &str) -> Result<Option<FolderLayout>> {
    const SQL: &str = "SELECT revision_number, encrypted_layout FROM vault_user_folder_layout
        WHERE owner_mek_id = ?1 ORDER BY revision_number DESC LIMIT 1";
    one(db, SQL, [mek_id])
}

const INSERT_FOLDER_LAYOUT: &str = "INSERT INTO vault_user_folder_layout (owner_mek_id, revision_number, inserted_at,
    encrypted_layout) VALUES (?1, ?2, ?3, ?4)";

/// The caller's folder layout, sealed under their current MEK; none before their first write.
pub fn folder_layout(db: &Connection, user_id: i64) -> Result<Option<FolderLayout>> {
    find_folder_layout(db, &current_mek(db, user_id)?.id)
}

/// The shape of a layout to store, checked before the transaction starts.
pub fn sealed_folder_layout(save: &SaveFolderLayout, field: &str) -> Result<(), Refusal> {
    present(&save.encrypted_layout, field)?;
    blob(
        save.encrypted_layout.as_deref(),
        Format::AesGcm,
        MAX_FOLDER_LAYOUT,
        field,
    )
}

/// The next revision of the caller's folder layout, written only over the revision the client read: a write
/// from a device that missed another's answers a conflict, and that device merges and writes again.
pub fn save_folder_layout(tx: &Transaction<'_>, user_id: i64, save: &SaveFolderLayout, now: Ts) -> Result<()> {
    const DELETE_OLDER: &str = "DELETE FROM vault_user_folder_layout WHERE owner_mek_id = ?1 AND revision_number < ?2";
    sealed_folder_layout(save, "encryptedLayout")?;
    let mek = current_mek(tx, user_id)?;
    let revision = find_folder_layout(tx, &mek.id)?.map_or(0, |layout| layout.revision_number);
    if save.expected_revision_number != revision {
        return Err(Refusal::Conflict(format!(
            "the folders changed in another browser: they are at revision {revision}, this one read {}",
            save.expected_revision_number
        ))
        .into());
    }
    exec(
        tx,
        INSERT_FOLDER_LAYOUT,
        params![mek.id, revision + 1, now, save.encrypted_layout],
    )?;
    exec(tx, DELETE_OLDER, params![mek.id, revision + 1])?;
    Ok(())
}

// ---- entries ----------------------------------------------------------------------------------------------------
//
// What the server can see it enforces: grants, the version chain, signers and signatures.

sql_fragment!(
    version_sql,
    "SELECT entry_id, version_number, creator_signing_key_id, inserted_at, previous_version_number,
                rotation_required_since, entry_version_key_commitment AS commitment, encrypted_index,
                encrypted_index_creator_signature AS index_signature, encrypted_body IS NOT NULL AS has_body,
                encrypted_body_creator_signature AS body_signature
         FROM vault_entry_version"
);
sql_fragment!(
    version_key_sql,
    "SELECT entry_id, entry_version_number AS version_number, inserted_at, entry_version_key_wrap AS wrap
         FROM vault_entry_version_key"
);
sql_fragment!(
    access_sql,
    "SELECT a.id, a.entry_id, a.grantee_type, a.grantee_external_id, a.access_level, a.inserted_at,
                a.retired_at, a.author_signing_key_id, a.author_signature
         FROM vault_entry_access a"
);
// A share with its recipient's owner and, while it waits to be consumed, its envelope.
sql_fragment!(
    share_sql,
    "SELECT s.id, s.entry_id, s.entry_version_number AS version_number, s.recipient_encryption_key_id,
                k.owner_external_id AS recipient_external_id, s.sharer_signing_key_id, s.inserted_at, s.consumed_at,
                s.sharer_signature, e.wrapped_entry_version_key
         FROM vault_entry_version_share s
         JOIN vault_user_encryption_public_key k ON k.key_id = s.recipient_encryption_key_id
         LEFT JOIN vault_entry_version_share_envelope e ON e.share_id = s.id"
);
// The highest current grant a user (?1) holds on each entry, directly or through a group; 'none' grants
// nothing.
sql_fragment!(
    levels_sql,
    "SELECT a.entry_id,
                CASE max(CASE a.access_level WHEN 'manage' THEN 3 WHEN 'write' THEN 2 WHEN 'read' THEN 1 ELSE 0 END)
                    WHEN 3 THEN 'manage' WHEN 2 THEN 'write' WHEN 1 THEN 'read' ELSE 'none' END AS access_level
         FROM vault_entry_access a
         WHERE a.retired_at IS NULL
           AND ((a.grantee_type = 'user' AND a.grantee_external_id = (SELECT external_id FROM users WHERE id = ?1))
                OR (a.grantee_type = 'group' AND a.grantee_external_id IN (SELECT g.external_id FROM groups g
                    JOIN group_memberships m ON m.group_id = g.id WHERE m.user_id = ?1)))"
);

const ALL_VERSION_KEYS: &str = concat!(
    version_key_sql!(),
    " WHERE owner_mek_id = ?1 ORDER BY entry_id, entry_version_number"
);
const VERSIONS: &str = concat!(version_sql!(), " WHERE entry_id = ?1 ORDER BY version_number");
const CURRENT_ACCESS_SIGNED_BY: &str = concat!(
    access_sql!(),
    " WHERE a.retired_at IS NULL AND a.author_signing_key_id = ?1 ORDER BY a.entry_id"
);

/// The caller's effective level on one entry; `Level::None` when no current grant names them.
fn level_of(db: &Connection, entry_id: &str, user_id: i64) -> Result<Level> {
    const SQL: &str = concat!(levels_sql!(), " AND a.entry_id = ?2 GROUP BY a.entry_id");
    let found: Option<(String, String)> = one(db, SQL, params![user_id, entry_id])?;
    Ok(found.map_or(Ok(Level::None), |(_, level)| Level::parse(&level))?)
}

rules! {
    /// An entry the caller holds no grant on does not exist for them.
    fn entry_access(held: Level, needed: Level, entry_id: &str) -> Result<(), Refusal> {
        holds_a_grant: held != Level::None => Refusal::NotFound(format!("no entry {entry_id} for this account")),
        grant_suffices: held >= needed     => Refusal::Forbidden(format!(
            "entry {entry_id} needs {} access, this account has {}", needed.name(), held.name())),
    }
}

fn require_level(db: &Connection, entry_id: &str, user_id: i64, needed: Level) -> Result<Level> {
    let held = level_of(db, entry_id, user_id)?;
    entry_access(held, needed, entry_id)?;
    Ok(held)
}

fn latest_version_number(db: &Connection, entry_id: &str) -> Result<i64> {
    scalar(
        db,
        "SELECT max(version_number) FROM vault_entry_version WHERE entry_id = ?1",
        [entry_id],
    )?
    .flatten()
    .with_context(|| format!("vault entry {entry_id} has no version"))
}

fn count_managers(db: &Connection, entry_id: &str) -> Result<i64> {
    const SQL: &str = "SELECT count(*) FROM vault_entry_access WHERE entry_id = ?1 AND retired_at IS NULL
        AND access_level = 'manage'";
    value(db, SQL, [entry_id])
}

/// The server cannot re-key an entry, so it marks the latest version as due for rotation, for the next
/// manager to see.
fn mark_rotation_required(tx: &Transaction<'_>, entry_id: &str, now: Ts) -> Result<()> {
    const SQL: &str = "UPDATE vault_entry_version SET rotation_required_since = ?2 WHERE entry_id = ?1
        AND version_number = (SELECT max(version_number) FROM vault_entry_version WHERE entry_id = ?1)
        AND rotation_required_since IS NULL";
    exec(tx, SQL, params![entry_id, now])?;
    Ok(())
}

/// The caller as a signer: their current user MEK and signing key, which every write is checked against.
struct Writer {
    mek_id: String,
    signing: SigningKey,
}

impl Writer {
    fn of(db: &Connection, user_id: i64) -> Result<Writer> {
        let mek_id = current_mek(db, user_id)?.id;
        Ok(Writer {
            mek_id,
            signing: current_signing_key(db, user_id)?,
        })
    }

    fn external_id(&self) -> &str {
        &self.signing.owner_external_id
    }
}

rules! {
    fn first_version(version_number: i64) -> Result<(), Refusal> {
        starts_at_one: version_number == 1 => Refusal::Malformed(format!(
            "a new entry starts at version 1, got {version_number}")),
    }
}

rules! {
    fn next_version(held: Level, latest: i64, version_number: i64, entry_id: &str) -> Result<(), Refusal> {
        may_write: held >= Level::Write => Refusal::Forbidden(format!(
            "entry {entry_id} needs write access to save a version")),
        continues_the_chain: version_number == latest + 1 => Refusal::Conflict(format!(
            "entry {entry_id} is at version {latest}, so the next is {}, not {version_number}", latest + 1)),
    }
}

rules! {
    fn key_for_version(key: &VersionKey, version_number: i64) -> Result<(), Refusal> {
        names_the_version: key.version_number == version_number => Refusal::Malformed(format!(
            "the key is for version {}, not {version_number}", key.version_number)),
    }
}

rules! {
    /// The creator must grant themselves manage, or nobody could ever change who sees the entry.
    fn first_grants(creator_level: Level) -> Result<(), Refusal> {
        creator_manages: creator_level == Level::Manage => Refusal::Malformed(
            "a new entry must grant its creator manage access".into()),
    }
}

rules! {
    fn version_without_grants(access: &[AccessInput]) -> Result<(), Refusal> {
        carries_no_access: access.is_empty() => Refusal::Malformed(
            "access changes go through /vault/api/entries/access".into()),
    }
}

/// A new entry (version 1 with its first grants) or the next version of one the caller may write. `blobs` is
/// where the org's uploaded blobs are: every blob the version references must be there already.
pub fn save(tx: &Transaction<'_>, blobs: &Path, user_id: i64, save: &Save, now: Ts) -> Result<()> {
    let writer = Writer::of(tx, user_id)?;
    let entry_id = id(&save.entry_id, "entryId")?;
    let version = present(&save.version, "version")?;
    let is_new = !value::<bool>(tx, "SELECT EXISTS(SELECT 1 FROM vault_entry WHERE id = ?1)", [entry_id])?;
    if is_new {
        first_version(version.version_number)?;
        exec(tx, "INSERT INTO vault_entry (id) VALUES (?1)", [entry_id])?;
    } else {
        let held = level_of(tx, entry_id, user_id)?;
        let latest = if held >= Level::Write {
            latest_version_number(tx, entry_id)?
        } else {
            0
        };
        next_version(held, latest, version.version_number, entry_id)?;
    }
    insert_version(tx, &writer, entry_id, version, now)?;
    link_blobs(tx, blobs, entry_id, version.version_number, &save.blobs)?;
    let own = OwnKey {
        entry_id,
        version_number: version.version_number,
        key: present(&save.my_key, "myKey")?,
    };
    insert_own_key(tx, &writer, &own, now)?;
    list_fits(save.access.len(), "access")?;
    if is_new {
        for row in &save.access {
            replace_grant(tx, &writer, entry_id, row, now)?;
        }
        first_grants(level_of(tx, entry_id, user_id)?)?;
    } else {
        version_without_grants(&save.access)?;
    }
    insert_shares(
        tx,
        &writer,
        &Target {
            entry_id,
            version_number: version.version_number,
        },
        &save.shares,
        now,
    )
}

fn insert_version(tx: &Transaction<'_>, writer: &Writer, entry_id: &str, v: &VersionInput, now: Ts) -> Result<()> {
    const SQL: &str = "INSERT INTO vault_entry_version (entry_id, version_number, creator_signing_key_id, inserted_at,
        previous_version_number, entry_version_key_commitment, encrypted_index, encrypted_index_creator_signature,
        encrypted_body, encrypted_body_creator_signature) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)";
    client_time(v.inserted_at, now, "version.insertedAt")?;
    blob(
        v.commitment.as_deref(),
        Format::KeyCommitment,
        UNBOUNDED,
        "version.commitment",
    )?;
    blob(
        v.encrypted_index.as_deref(),
        Format::AesGcm,
        MAX_INDEX,
        "version.encryptedIndex",
    )?;
    if v.encrypted_body.is_some() {
        blob(
            v.encrypted_body.as_deref(),
            Format::AesGcm,
            MAX_BODY,
            "version.encryptedBody",
        )?;
    }
    let head = VersionHead {
        entry_id,
        version_number: v.version_number,
        inserted_at: v.inserted_at,
        commitment: v.commitment.as_deref().unwrap_or_default(),
    };
    let key = &writer.signing.public_key;
    let index = index_message(&head, v.encrypted_index.as_deref().unwrap_or_default());
    hybrid_signature(key, &index, v.index_signature.as_deref(), "version.indexSignature")?;
    let body = body_message(&head, v.encrypted_body.as_deref());
    hybrid_signature(key, &body, v.body_signature.as_deref(), "version.bodySignature")?;
    let previous = (v.version_number != 1).then_some(v.version_number - 1);
    let row = params![
        entry_id,
        v.version_number,
        writer.signing.key_id,
        v.inserted_at,
        previous,
        v.commitment,
        v.encrypted_index,
        v.index_signature,
        v.encrypted_body,
        v.body_signature
    ];
    exec(tx, SQL, row)?;
    Ok(())
}

/// A version key the caller wraps for themselves.
struct OwnKey<'a> {
    entry_id: &'a str,
    version_number: i64,
    key: &'a VersionKey,
}

const INSERT_VERSION_KEY: &str = "INSERT INTO vault_entry_version_key (entry_id, entry_version_number, owner_mek_id,
    inserted_at, entry_version_key_wrap) VALUES (?1, ?2, ?3, ?4, ?5)";

fn insert_own_key(tx: &Transaction<'_>, writer: &Writer, own: &OwnKey<'_>, now: Ts) -> Result<()> {
    key_for_version(own.key, own.version_number)?;
    client_time(own.key.inserted_at, now, "key.insertedAt")?;
    wrapped_key(&own.key.wrap, "key.wrap")?;
    let row = params![
        own.entry_id,
        own.version_number,
        writer.mek_id,
        own.key.inserted_at,
        own.key.wrap
    ];
    exec(tx, INSERT_VERSION_KEY, row)?;
    Ok(())
}

fn grantee_type(value: &str) -> Result<&'static str, Refusal> {
    [GROUP, USER]
        .into_iter()
        .find(|kind| *kind == value)
        .ok_or_else(|| Refusal::Malformed(format!("unknown vault grantee type: {value}")))
}

fn find_user_id(db: &Connection, external_id: &str) -> Result<Option<i64>> {
    scalar(
        db,
        "SELECT id FROM users WHERE external_id = ?1 AND deleted_at IS NULL",
        [external_id],
    )
}

fn grantee_exists(db: &Connection, grant: &Grant<'_>) -> Result<bool> {
    if grant.grantee_type == USER {
        return Ok(find_user_id(db, grant.grantee_external_id)?.is_some());
    }
    value(
        db,
        "SELECT EXISTS(SELECT 1 FROM groups WHERE external_id = ?1)",
        [grant.grantee_external_id],
    )
}

/// The signed row, checked: stamped now and signed by `signer` over exactly this grant.
fn signed_grant(signer: &SigningKey, grant: &Grant<'_>, row: &AccessInput, now: Ts) -> Result<(), Refusal> {
    client_time(row.inserted_at, now, "access.insertedAt")?;
    let message = access_message(grant, row.inserted_at);
    hybrid_signature(
        &signer.public_key,
        &message,
        row.author_signature.as_deref(),
        "access.authorSignature",
    )
}

/// Retires the grantee's current row and stores the new one. Retiring deletes the signature, so no later
/// server can present the old grant as current again.
fn store_grant(tx: &Transaction<'_>, signer: &SigningKey, grant: &Grant<'_>, row: &AccessInput, now: Ts) -> Result<()> {
    const RETIRE: &str = "UPDATE vault_entry_access SET retired_at = ?4, author_signature = NULL WHERE entry_id = ?1
        AND retired_at IS NULL AND grantee_type = ?2 AND grantee_external_id = ?3";
    const INSERT: &str =
        "INSERT INTO vault_entry_access (id, entry_id, grantee_type, grantee_external_id, access_level,
        inserted_at, author_signing_key_id, author_signature) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)";
    exec(
        tx,
        RETIRE,
        params![grant.entry_id, grant.grantee_type, grant.grantee_external_id, now],
    )?;
    let row = params![
        id(&row.id, "access.id")?,
        grant.entry_id,
        grant.grantee_type,
        grant.grantee_external_id,
        grant.level.name(),
        row.inserted_at,
        signer.key_id,
        row.author_signature
    ];
    exec(tx, INSERT, row)?;
    Ok(())
}

/// Replaces a grantee's current row with a newly signed one. True when the grantee could read before and
/// cannot now, which makes the entry due for rotation.
fn replace_grant(tx: &Transaction<'_>, writer: &Writer, entry_id: &str, row: &AccessInput, now: Ts) -> Result<bool> {
    const CURRENT_LEVEL: &str = "SELECT access_level FROM vault_entry_access WHERE entry_id = ?1 AND retired_at IS NULL
        AND grantee_type = ?2 AND grantee_external_id = ?3";
    let grantee_type = grantee_type(present(&row.grantee_type, "granteeType")?)?;
    let level = Level::parse(present(&row.access_level, "accessLevel")?)?;
    external_id(row.grantee_external_id.as_deref(), "granteeExternalId")?;
    let grantee_external_id = row.grantee_external_id.as_deref().unwrap_or_default();
    let grant = Grant {
        entry_id,
        grantee_type,
        grantee_external_id,
        level,
    };
    signed_grant(&writer.signing, &grant, row, now)?;
    if !grantee_exists(tx, &grant)? {
        return Err(Refusal::NotFound(format!("no {grantee_type} {grantee_external_id}")).into());
    }
    let before: Option<String> = scalar(tx, CURRENT_LEVEL, [entry_id, grantee_type, grantee_external_id])?;
    store_grant(tx, &writer.signing, &grant, row, now)?;
    let could_read = before.map_or(Ok(false), |before| Level::parse(&before).map(|l| l >= Level::Read))?;
    Ok(could_read && level == Level::None)
}

/// The version of an entry that shares hand over.
struct Target<'a> {
    entry_id: &'a str,
    version_number: i64,
}

/// What the server knows about the key a share names.
struct Recipient<'a> {
    key: Option<&'a EncryptionKey>,
    named_once: bool,
    owner_level: Level,
}

rules! {
    /// Each recipient's key must be current, named once per request, and its owner able to read the entry.
    fn share_recipient(recipient: &Recipient<'_>, share_id: &str, entry_id: &str) -> Result<(), Refusal> {
        key_exists:     recipient.key.is_some()                                   => undeliverable(share_id),
        key_is_current: recipient.key.is_some_and(|k| k.retired_at.is_none())     => undeliverable(share_id),
        key_named_once: recipient.named_once                                      => undeliverable(share_id),
        owner_may_read: recipient.owner_level >= Level::Read                      => Refusal::Forbidden(format!(
            "share {share_id} is to {}, who may not read entry {entry_id}",
            recipient.key.map_or("", |k| k.owner_external_id.as_str()))),
    }
}

fn undeliverable(share_id: &str) -> Refusal {
    Refusal::Malformed(format!("share {share_id} is not to a current, distinct encryption key"))
}

fn insert_shares(
    tx: &Transaction<'_>,
    writer: &Writer,
    target: &Target<'_>,
    shares: &[ShareInput],
    now: Ts,
) -> Result<()> {
    const SHARE: &str = "INSERT INTO vault_entry_version_share (id, entry_id, entry_version_number,
        recipient_encryption_key_id, sharer_signing_key_id, inserted_at, sharer_signature)
        VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)";
    const ENVELOPE: &str = "INSERT INTO vault_entry_version_share_envelope (share_id, recipient_encryption_key_id,
        wrapped_entry_version_key) VALUES (?1, ?2, ?3)";
    list_fits(shares.len(), "shares")?;
    let mut named = HashSet::new();
    for share in shares {
        let share_id = id(&share.id, "share.id")?;
        let key_id = id(&share.recipient_encryption_key_id, "share.recipientEncryptionKeyId")?;
        let key = find_encryption_key(tx, key_id)?;
        let owner = key
            .as_ref()
            .map(|k| find_user_id(tx, &k.owner_external_id))
            .transpose()?
            .flatten();
        let owner_level = owner.map_or(Ok(Level::None), |owner| level_of(tx, target.entry_id, owner))?;
        let recipient = Recipient {
            key: key.as_ref(),
            named_once: named.insert(key_id),
            owner_level,
        };
        share_recipient(&recipient, share_id, target.entry_id)?;
        let key = key.as_ref().context("a share recipient key exists")?;
        client_time(share.inserted_at, now, "share.insertedAt")?;
        let handover = Handover {
            share_id,
            entry_id: target.entry_id,
            version_number: target.version_number,
            recipient_external_id: &key.owner_external_id,
            recipient_encryption_key_id: key_id,
        };
        let message = share_message(&handover, share.inserted_at);
        hybrid_signature(
            &writer.signing.public_key,
            &message,
            share.sharer_signature.as_deref(),
            "share.sharerSignature",
        )?;
        let envelope = share.wrapped_entry_version_key.as_deref();
        blob(
            envelope,
            Format::XwingEnvelope,
            MAX_ENVELOPE,
            "share.wrappedEntryVersionKey",
        )?;
        let row = params![
            share_id,
            target.entry_id,
            target.version_number,
            key_id,
            writer.signing.key_id,
            share.inserted_at,
            share.sharer_signature
        ];
        exec(tx, SHARE, row)?;
        exec(tx, ENVELOPE, params![share_id, key_id, envelope])?;
    }
    Ok(())
}

rules! {
    fn keeps_a_manager(managers: i64, entry_id: &str) -> Result<(), Refusal> {
        has_a_manager: managers > 0 => Refusal::Conflict(format!("entry {entry_id} would be left without a manager")),
    }
}

/// Replaces grantees' current rows with newly signed ones; a manager is required, and one must remain.
pub fn change_access(tx: &Transaction<'_>, user_id: i64, change: &ChangeAccess, now: Ts) -> Result<()> {
    let writer = Writer::of(tx, user_id)?;
    let entry_id = id(&change.entry_id, "entryId")?;
    require_level(tx, entry_id, user_id, Level::Manage)?;
    list_fits(change.rows.len(), "rows")?;
    let mut lost_reader = false;
    for row in &change.rows {
        lost_reader |= replace_grant(tx, &writer, entry_id, row, now)?;
    }
    keeps_a_manager(count_managers(tx, entry_id)?, entry_id)?;
    if lost_reader {
        mark_rotation_required(tx, entry_id, now)?;
    }
    let latest = Target {
        entry_id,
        version_number: latest_version_number(tx, entry_id)?,
    };
    insert_shares(tx, &writer, &latest, &change.shares, now)
}

/// Hands an existing version's key to people who may read the entry but cannot open it yet.
pub fn add_shares(tx: &Transaction<'_>, user_id: i64, add: &AddShares, now: Ts) -> Result<()> {
    const EXISTS: &str = "SELECT EXISTS(SELECT 1 FROM vault_entry_version WHERE entry_id = ?1 AND version_number = ?2)";
    let writer = Writer::of(tx, user_id)?;
    let entry_id = id(&add.entry_id, "entryId")?;
    require_level(tx, entry_id, user_id, Level::Read)?;
    if !value::<bool>(tx, EXISTS, params![entry_id, add.version_number])? {
        return Err(Refusal::NotFound(format!("entry {entry_id} has no version {}", add.version_number)).into());
    }
    insert_shares(
        tx,
        &writer,
        &Target {
            entry_id,
            version_number: add.version_number,
        },
        &add.shares,
        now,
    )
}

rules! {
    fn consumable(share: Option<&OfEntry<Share>>, caller_external_id: &str, share_id: &str) -> Result<(), Refusal> {
        is_to_the_caller: share.is_some_and(|s| s.1.recipient_external_id == caller_external_id)
            => Refusal::NotFound(format!("no share {share_id} for this account")),
        envelope_is_waiting: share.is_some_and(|s| s.1.wrapped_entry_version_key.is_some())
            => Refusal::Conflict(format!("share {share_id} was already consumed")),
    }
}

/// The recipient re-wraps a shared version key under their own user MEK; the envelope then goes.
pub fn consume(tx: &Transaction<'_>, user_id: i64, consume: &Consume, now: Ts) -> Result<()> {
    const MARK: &str = "UPDATE vault_entry_version_share SET consumed_at = ?2 WHERE id = ?1 AND consumed_at IS NULL";
    let writer = Writer::of(tx, user_id)?;
    let share_id = id(&consume.share_id, "shareId")?;
    let share: Option<OfEntry<Share>> = one(tx, concat!(share_sql!(), " WHERE s.id = ?1"), [share_id])?;
    consumable(share.as_ref(), writer.external_id(), share_id)?;
    let OfEntry(entry_id, share) = share.context("a consumable share exists")?;
    let own = OwnKey {
        entry_id: &entry_id,
        version_number: share.version_number,
        key: present(&consume.key, "key")?,
    };
    insert_own_key(tx, &writer, &own, now)?;
    exec(tx, MARK, params![share_id, now])?;
    exec(
        tx,
        "DELETE FROM vault_entry_version_share_envelope WHERE share_id = ?1",
        [share_id],
    )?;
    Ok(())
}

/// The latest version of every entry the caller may read, with what opens it for them.
pub fn list(db: &Connection, user_id: i64) -> Result<Entries> {
    const LEVELS: &str = concat!(levels_sql!(), " GROUP BY a.entry_id");
    // Shares still waiting for this person: their envelope has not been re-wrapped yet.
    const PENDING: &str = concat!(
        share_sql!(),
        " WHERE k.owner_external_id = ",
        owner_sql!(),
        " AND e.share_id IS NOT NULL ORDER BY s.entry_id, s.entry_version_number"
    );
    const LATEST_VISIBLE: &str = concat!(
        version_sql!(),
        " v WHERE version_number = (SELECT max(version_number)
        FROM vault_entry_version l WHERE l.entry_id = v.entry_id) AND entry_id IN (SELECT entry_id FROM (",
        levels_sql!(),
        " GROUP BY a.entry_id) WHERE access_level != 'none') ORDER BY entry_id"
    );
    let mek = current_mek(db, user_id)?;
    let levels: HashMap<String, String> = all::<(String, String)>(db, LEVELS, [user_id])?.into_iter().collect();
    let mut keys = by_entry(all::<OfEntry<VersionKey>>(db, ALL_VERSION_KEYS, [&mek.id])?);
    let pending: Vec<OfEntry<Share>> = all(db, PENDING, [user_id])?;
    let latest: Vec<Version> = all(db, LATEST_VISIBLE, [user_id])?;
    let signers = latest
        .iter()
        .map(|v| &v.creator_signing_key_id)
        .chain(pending.iter().map(|s| &s.1.sharer_signing_key_id));
    let signing_keys = signing_keys(db, signers.map(String::as_str))?;
    let mut pending = by_entry(pending);
    let of_version = |version: &Version| version.version_number;
    let entries = latest.into_iter().map(|latest| EntrySummary {
        access_level: levels.get(&latest.entry_id).cloned(),
        keys: keys
            .remove(&latest.entry_id)
            .unwrap_or_default()
            .into_iter()
            .filter(|key| key.version_number == of_version(&latest))
            .collect(),
        pending_shares: pending
            .remove(&latest.entry_id)
            .unwrap_or_default()
            .into_iter()
            .filter(|share| share.version_number == of_version(&latest))
            .collect(),
        entry_id: latest.entry_id.clone(),
        latest,
    });
    Ok(Entries {
        entries: entries.collect(),
        signing_keys,
    })
}

/// Every version, grant and share of one entry, and the public keys their signatures need.
pub fn detail(db: &Connection, user_id: i64, entry_id: &str) -> Result<EntryDetail> {
    const ACCESS: &str = concat!(access_sql!(), " WHERE a.entry_id = ?1 ORDER BY a.inserted_at, a.id");
    const SHARES: &str = concat!(
        share_sql!(),
        " WHERE s.entry_id = ?1 ORDER BY s.entry_version_number, s.inserted_at"
    );
    const KEYS: &str = concat!(
        version_key_sql!(),
        " WHERE owner_mek_id = ?2 AND entry_id = ?1 ORDER BY entry_version_number"
    );
    global_id(Some(entry_id), "entryId")?;
    let level = require_level(db, entry_id, user_id, Level::Read)?;
    let mek = current_mek(db, user_id)?;
    let me = external_id_of(db, user_id)?;
    let versions: Vec<Version> = all(db, VERSIONS, [entry_id])?;
    let access: Vec<Access> = all(db, ACCESS, [entry_id])?;
    let mut shares: Vec<Share> = all(db, SHARES, [entry_id])?;
    let signers = versions
        .iter()
        .map(|v| &v.creator_signing_key_id)
        .chain(access.iter().map(|a| &a.author_signing_key_id))
        .chain(shares.iter().map(|s| &s.sharer_signing_key_id));
    let signing_keys = signing_keys(db, signers.map(String::as_str))?;
    let mut encryption_keys: Vec<EncryptionKey> = Vec::new();
    for share in &mut shares {
        if share.recipient_external_id != me {
            share.wrapped_entry_version_key = None;
        }
        if encryption_keys
            .iter()
            .all(|key| key.key_id != share.recipient_encryption_key_id)
        {
            encryption_keys.extend(find_encryption_key(db, &share.recipient_encryption_key_id)?);
        }
    }
    Ok(EntryDetail {
        entry_id: entry_id.to_string(),
        access_level: level.name().to_string(),
        versions,
        keys: all(db, KEYS, [entry_id, mek.id.as_str()])?,
        shares,
        access,
        signing_keys,
        encryption_keys,
    })
}

pub fn body(db: &Connection, user_id: i64, entry_id: &str, version_number: i64) -> Result<Body> {
    const SQL: &str = "SELECT encrypted_body FROM vault_entry_version WHERE entry_id = ?1 AND version_number = ?2";
    global_id(Some(entry_id), "entryId")?;
    require_level(db, entry_id, user_id, Level::Read)?;
    let encrypted_body: Option<Option<Vec<u8>>> = scalar(db, SQL, params![entry_id, version_number])?;
    Ok(Body {
        encrypted_body: encrypted_body.flatten(),
    })
}

// ---- key rotation -----------------------------------------------------------------------------------------------
//
// Replacing a person's user MEK and both key pairs at once, the response to a suspected leak. One transaction:
// the upload must cover exactly what the old MEK wraps and every grant the old signing key vouches for, or
// nothing changes. The old private keys are deleted, so nothing can sign or open with them again; the old MEK
// row and public keys are retired, never deleted, because others' copies of history refer to them.

pub fn rotation_material(db: &Connection, user_id: i64) -> Result<RotationMaterial> {
    const KEYS: &str = "SELECT entry_id, entry_version_number AS version_number, entry_version_key_wrap AS wrap
        FROM vault_entry_version_key WHERE owner_mek_id = ?1 ORDER BY entry_id, entry_version_number";
    const VERSIONS: &str = "SELECT entry_id, version_number, inserted_at FROM vault_entry_version
        WHERE creator_signing_key_id = ?1 ORDER BY inserted_at, entry_id";
    const SHARES: &str = "SELECT s.entry_id, s.entry_version_number AS version_number,
        k.owner_external_id AS recipient_external_id, s.inserted_at FROM vault_entry_version_share s
        JOIN vault_user_encryption_public_key k ON k.key_id = s.recipient_encryption_key_id
        WHERE s.sharer_signing_key_id = ?1 ORDER BY s.inserted_at, s.id";
    let mek = current_mek(db, user_id)?;
    let signing = current_signing_key(db, user_id)?;
    let access: Vec<OfEntry<Access>> = all(db, CURRENT_ACCESS_SIGNED_BY, [&signing.key_id])?;
    Ok(RotationMaterial {
        version_keys: all(db, KEYS, [&mek.id])?,
        access: access
            .into_iter()
            .map(|OfEntry(entry_id, row)| AccessGrant { entry_id, row })
            .collect(),
        versions: all(db, VERSIONS, [&signing.key_id])?,
        shares: all(db, SHARES, [&signing.key_id])?,
        folder_layout: find_folder_layout(db, &mek.id)?,
        mek_id: mek.id,
    })
}

rules! {
    fn rotation_start(rotate: &Rotate, current_mek_id: &str) -> Result<(), Refusal> {
        started_from_current_mek: rotate.old_mek_id.as_deref() == Some(current_mek_id) => Refusal::Conflict(
            "the vault key changed since this rotation started; start it again".into()),
    }
}

rules! {
    /// Exactly the version keys under the old MEK: one missing would be lost for good.
    fn rotation_covers(held: &HashSet<(String, i64)>, sent: &HashSet<(String, i64)>) -> Result<(), Refusal> {
        rewraps_every_version_key: held == sent => Refusal::Conflict(format!(
            "the rotation must re-wrap exactly the {} version keys under the current vault key; it carries {}",
            held.len(), sent.len())),
    }
}

pub fn rotate(tx: &Transaction<'_>, user_id: i64, rotate: &Rotate, now: Ts) -> Result<()> {
    const RETIRE_MEK: &str = "UPDATE vault_user_mek SET retired_at = ?2 WHERE id = ?1 AND retired_at IS NULL";
    const RETIRE_SIGNING: &str =
        "UPDATE vault_user_signing_public_key SET retired_at = ?2 WHERE key_id = ?1 AND retired_at IS NULL";
    const RETIRE_ENCRYPTION: &str = "UPDATE vault_user_encryption_public_key SET retired_at = ?2
        WHERE owner_external_id = ?1 AND retired_at IS NULL";
    // Envelopes nobody can open any more: to encryption keys whose seeds are wrapped under this MEK.
    const DELETE_ENVELOPES: &str = "DELETE FROM vault_entry_version_share_envelope WHERE recipient_encryption_key_id IN
        (SELECT key_id FROM vault_user_encryption_key_seed WHERE owner_mek_id = ?1)";
    let old_mek = current_mek(tx, user_id)?;
    rotation_start(rotate, &old_mek.id)?;
    let old_signing = current_signing_key(tx, user_id)?;
    list_fits(rotate.rewrapped_version_keys.len(), "rewrappedVersionKeys")?;
    let held: Vec<OfEntry<VersionKey>> = all(tx, ALL_VERSION_KEYS, [&old_mek.id])?;
    let held = held
        .into_iter()
        .map(|OfEntry(entry_id, key)| (entry_id, key.version_number))
        .collect();
    let sent = rotate
        .rewrapped_version_keys
        .iter()
        .map(|k| (k.entry_id.clone().unwrap_or_default(), k.version_number));
    rotation_covers(&held, &sent.collect())?;
    let external_id = external_id_of(tx, user_id)?;
    exec(tx, RETIRE_MEK, params![old_mek.id, now])?;
    let mek_id = insert_mek(tx, user_id, present(&rotate.mek, "mek")?, now)?;
    exec(tx, RETIRE_SIGNING, params![old_signing.key_id, now])?;
    exec(tx, RETIRE_ENCRYPTION, params![external_id, now])?;
    let owner = KeyOwner {
        external_id: &external_id,
        mek_id: &mek_id,
    };
    let new_signing = insert_signing_key(tx, &owner, &rotate.signing_key, now)?;
    insert_encryption_key(tx, &owner, &new_signing, &rotate.encryption_key, now)?;
    // The client consumed what it could; envelopes left to the old keys die with their seeds.
    exec(tx, DELETE_ENVELOPES, [&old_mek.id])?;
    exec(
        tx,
        "DELETE FROM vault_user_encryption_key_seed WHERE owner_mek_id = ?1",
        [&old_mek.id],
    )?;
    exec(
        tx,
        "DELETE FROM vault_user_signing_key_seed WHERE owner_mek_id = ?1",
        [&old_mek.id],
    )?;
    exec(
        tx,
        "DELETE FROM vault_entry_version_key WHERE owner_mek_id = ?1",
        [&old_mek.id],
    )?;
    for key in &rotate.rewrapped_version_keys {
        client_time(key.inserted_at, now, "rewrappedVersionKeys.insertedAt")?;
        wrapped_key(&key.wrap, "rewrappedVersionKeys.wrap")?;
        exec(
            tx,
            INSERT_VERSION_KEY,
            params![key.entry_id, key.version_number, mek_id, key.inserted_at, key.wrap],
        )?;
    }
    move_folder_layout(tx, &old_mek.id, &mek_id, rotate.folder_layout.as_ref(), now)?;
    exec(
        tx,
        "DELETE FROM vault_user_mek_wrap WHERE owner_mek_id = ?1",
        [&old_mek.id],
    )?;
    insert_wraps(tx, &mek_id, &rotate.wraps, now)?;
    let keys = Resigning {
        old: &old_signing,
        new: &new_signing,
    };
    resign_pins(tx, &keys, &rotate.pins, now)?;
    resign_access(tx, &keys, &rotate.access, now)
}

rules! {
    /// A layout written since the rotation started would be lost, so it is a conflict.
    fn layout_carried_over(stored: Option<&FolderLayout>, sent: Option<&SaveFolderLayout>) -> Result<(), Refusal> {
        nothing_sent_without_a_layout: stored.is_some() || sent.is_none() => Refusal::Conflict(
            "the rotation carries a folder layout, but there is none to replace".into()),
        sent_at_the_stored_revision: stored.is_none_or(|s| sent.is_some_and(|l| l.expected_revision_number == s.revision_number))
            => Refusal::Conflict(format!("the rotation must carry the folder layout over at revision {}; start it again",
                stored.map_or(0, |s| s.revision_number))),
    }
}

/// The folder layout, sealed again under the new MEK, becomes the next revision there; the old one goes.
fn move_folder_layout(
    tx: &Transaction<'_>,
    old_mek_id: &str,
    mek_id: &str,
    sent: Option<&SaveFolderLayout>,
    now: Ts,
) -> Result<()> {
    let stored = find_folder_layout(tx, old_mek_id)?;
    layout_carried_over(stored.as_ref(), sent)?;
    let (Some(stored), Some(sent)) = (stored, sent) else {
        return Ok(());
    };
    sealed_folder_layout(sent, "folderLayout.encryptedLayout")?;
    exec(
        tx,
        INSERT_FOLDER_LAYOUT,
        params![mek_id, stored.revision_number + 1, now, sent.encrypted_layout],
    )?;
    exec(
        tx,
        "DELETE FROM vault_user_folder_layout WHERE owner_mek_id = ?1",
        [old_mek_id],
    )?;
    Ok(())
}

/// The signing key a rotation retires and the one that takes over.
struct Resigning<'a> {
    old: &'a SigningKey,
    new: &'a SigningKey,
}

rules! {
    /// A rotation cannot add a pin, and the old key's pins it leaves out go.
    fn kept_pins(held: &HashSet<String>, sent: &HashSet<&str>, sent_rows: usize) -> Result<(), Refusal> {
        only_pins_the_old_key_holds: sent.iter().all(|peer| held.contains(*peer)) => unkept_pins(),
        each_once: sent.len() == sent_rows => unkept_pins(),
    }
}

fn unkept_pins() -> Refusal {
    Refusal::Malformed("a rotation may only keep pins the old signing key holds, once each".into())
}

/// The old key's pins the person keeps, each signed again by the new key. Retired peer keys may be kept:
/// their pins only ever verify history.
fn resign_pins(tx: &Transaction<'_>, keys: &Resigning<'_>, pins: &[Pin], now: Ts) -> Result<()> {
    const HELD: &str = "SELECT peer_signing_key_id FROM vault_user_trusted_peer WHERE owner_signing_key_id = ?1";
    list_fits(pins.len(), "pins")?;
    let held: Vec<(String,)> = all(tx, HELD, [&keys.old.key_id])?;
    let held: HashSet<String> = held.into_iter().map(|(peer,)| peer).collect();
    let sent: HashSet<&str> = pins
        .iter()
        .map(|pin| pin.peer_signing_key_id.as_deref().unwrap_or_default())
        .collect();
    kept_pins(&held, &sent, pins.len())?;
    let peers = signing_keys(tx, sent.iter().copied())?;
    exec(
        tx,
        "DELETE FROM vault_user_trusted_peer WHERE owner_signing_key_id = ?1",
        [&keys.old.key_id],
    )?;
    for pin in pins {
        let peer_key_id = id(&pin.peer_signing_key_id, "pins.peerSigningKeyId")?;
        let peer = peers
            .iter()
            .find(|peer| peer.key_id == peer_key_id)
            .context("a held pin names a stored key")?;
        client_time(pin.inserted_at, now, "pins.insertedAt")?;
        let message = trusted_peer_message(&keys.new.owner_external_id, peer, pin.inserted_at);
        hybrid_signature(
            &keys.new.public_key,
            &message,
            pin.owner_signature.as_deref(),
            "pins.ownerSignature",
        )?;
        exec(
            tx,
            INSERT_PIN,
            params![keys.new.key_id, peer.key_id, pin.inserted_at, pin.owner_signature],
        )?;
    }
    Ok(())
}

type GranteeKey = (String, String, String);

rules! {
    fn resigned_grants(current: &HashMap<GranteeKey, Access>, sent: &HashSet<GranteeKey>, sent_rows: usize) -> Result<(), Refusal> {
        exactly_the_current_grants: current.len() == sent.len() && sent.iter().all(|key| current.contains_key(key))
            => unresigned(current.len()),
        each_once: sent.len() == sent_rows => unresigned(current.len()),
    }
}

fn unresigned(current: usize) -> Refusal {
    Refusal::Malformed(format!(
        "the rotation must re-sign or revoke exactly the {current} current grants of the old signing key"
    ))
}

rules! {
    fn resigned_level(level: Level, old: &Access) -> Result<(), Refusal> {
        kept_or_revoked: level == Level::None || level.name() == old.access_level => Refusal::Malformed(format!(
            "a rotation keeps grant {} at {} or revokes it, not {}", old.id, old.access_level, level.name())),
    }
}

rules! {
    fn rotation_keeps_a_manager(managers: i64, entry_id: &str) -> Result<(), Refusal> {
        has_a_manager: managers > 0 => Refusal::Conflict(format!(
            "the rotation would leave entry {entry_id} without a manager")),
    }
}

fn grantee_key(resigned: &ResignedAccess) -> GranteeKey {
    let row = resigned.row.as_ref();
    let field = |value: Option<&Option<String>>| value.and_then(Option::as_deref).unwrap_or_default().to_string();
    (
        field(Some(&resigned.entry_id)),
        field(row.map(|r| &r.grantee_type)),
        field(row.map(|r| &r.grantee_external_id)),
    )
}

/// Every current grant the old key signed comes back signed by the new key, at its level or revoked as
/// "none"; a revoked reader makes the entry due for rotation, as any revocation does.
fn resign_access(tx: &Transaction<'_>, keys: &Resigning<'_>, resigned: &[ResignedAccess], now: Ts) -> Result<()> {
    list_fits(resigned.len(), "access")?;
    let current: Vec<OfEntry<Access>> = all(tx, CURRENT_ACCESS_SIGNED_BY, [&keys.old.key_id])?;
    let current: HashMap<GranteeKey, Access> = current
        .into_iter()
        .map(|OfEntry(entry_id, a)| ((entry_id, a.grantee_type.clone(), a.grantee_external_id.clone()), a))
        .collect();
    let sent: HashSet<GranteeKey> = resigned.iter().map(grantee_key).collect();
    resigned_grants(&current, &sent, resigned.len())?;
    for (resigned, key) in resigned.iter().zip(resigned.iter().map(grantee_key)) {
        let old = current.get(&key).context("a re-signed grant is a current one")?;
        let row = present(&resigned.row, "row")?;
        let level = Level::parse(row.access_level.as_deref().unwrap_or("null"))?;
        resigned_level(level, old)?;
        let grant = Grant {
            entry_id: &key.0,
            grantee_type: &old.grantee_type,
            grantee_external_id: &old.grantee_external_id,
            level,
        };
        signed_grant(keys.new, &grant, row, now)?;
        store_grant(tx, keys.new, &grant, row, now)?;
        if level == Level::None && Level::parse(&old.access_level)? >= Level::Read {
            mark_rotation_required(tx, &key.0, now)?;
        }
    }
    let entries: HashSet<&str> = sent.iter().map(|key| key.0.as_str()).collect();
    for entry_id in entries {
        rotation_keeps_a_manager(count_managers(tx, entry_id)?, entry_id)?;
    }
    Ok(())
}

// ---- access lost outside the vault ------------------------------------------------------------------------------
//
// Group and account changes that take read access away. Grants to a deleted group or account are retired, not
// deleted, so the record of who could read survives them.

fn group_external_id(db: &Connection, group_id: i64) -> Result<Option<String>> {
    Ok(scalar::<Option<String>>(db, "SELECT external_id FROM groups WHERE id = ?1", [group_id])?.flatten())
}

fn entries_readable_by(db: &Connection, grantee_type: &str, grantee_external_id: &str) -> Result<Vec<String>> {
    const SQL: &str = "SELECT DISTINCT entry_id FROM vault_entry_access WHERE retired_at IS NULL AND grantee_type = ?1
        AND grantee_external_id = ?2 AND access_level IN ('read', 'write', 'manage') ORDER BY entry_id";
    let rows: Vec<(String,)> = all(db, SQL, [grantee_type, grantee_external_id])?;
    Ok(rows.into_iter().map(|(entry_id,)| entry_id).collect())
}

/// Every current grant to one grantee, on any entry: the grantee is gone, so their grants are history.
fn retire_access_of(tx: &Transaction<'_>, grantee_type: &str, grantee_external_id: &str, now: Ts) -> Result<()> {
    const SQL: &str = "UPDATE vault_entry_access SET retired_at = ?3, author_signature = NULL WHERE retired_at IS NULL
        AND grantee_type = ?1 AND grantee_external_id = ?2";
    exec(tx, SQL, params![grantee_type, grantee_external_id, now])?;
    Ok(())
}

fn mark_when_unreadable(tx: &Transaction<'_>, entry_id: &str, user_id: i64, now: Ts) -> Result<()> {
    if level_of(tx, entry_id, user_id)? >= Level::Read {
        return Ok(());
    }
    mark_rotation_required(tx, entry_id, now)
}

/// In the caller's transaction, after the membership row is deleted.
pub fn after_member_removed(tx: &Transaction<'_>, group_id: i64, user_id: i64, now: Ts) -> Result<()> {
    let Some(group) = group_external_id(tx, group_id)? else {
        return Ok(());
    };
    if find_current_mek(tx, user_id)?.is_none() {
        return Ok(());
    }
    for entry_id in entries_readable_by(tx, GROUP, &group)? {
        mark_when_unreadable(tx, &entry_id, user_id, now)?;
    }
    Ok(())
}

/// In the caller's transaction, before the group row is deleted.
pub fn before_group_deleted(tx: &Transaction<'_>, group_id: i64, now: Ts) -> Result<()> {
    // Members who set up a vault: only they could ever have read anything granted to the group.
    const READERS: &str = "SELECT m.user_id FROM group_memberships m WHERE m.group_id = ?1
        AND EXISTS (SELECT 1 FROM vault_user_mek k WHERE k.owner_id = m.user_id AND k.retired_at IS NULL)
        ORDER BY m.user_id";
    let Some(group) = group_external_id(tx, group_id)? else {
        return Ok(());
    };
    let entry_ids = entries_readable_by(tx, GROUP, &group)?;
    retire_access_of(tx, GROUP, &group, now)?;
    let readers: Vec<(i64,)> = all(tx, READERS, [group_id])?;
    for entry_id in &entry_ids {
        for (user_id,) in &readers {
            mark_when_unreadable(tx, entry_id, *user_id, now)?;
        }
    }
    Ok(())
}

/// What deleting an account does to the vault, in the caller's transaction before the account's group
/// memberships and user row go: entries they could read are marked for rotation and their grants retired;
/// everything only the person could open goes, leaves first because every key reference is RESTRICT. Their
/// public keys stay, retired, still naming them, because versions, grants and pins other people hold are
/// signed by them.
pub fn before_account_deleted(tx: &Transaction<'_>, user_id: i64, now: Ts) -> Result<()> {
    const MY_MEKS: &str = "(SELECT id FROM vault_user_mek WHERE owner_id = ?1)";
    const LEVELS: &str = concat!(levels_sql!(), " GROUP BY a.entry_id");
    let external_id = external_id_of(tx, user_id)?;
    if find_current_mek(tx, user_id)?.is_some() {
        for (entry_id, level) in all::<(String, String)>(tx, LEVELS, [user_id])? {
            if Level::parse(&level)? >= Level::Read {
                mark_rotation_required(tx, &entry_id, now)?;
            }
        }
    }
    retire_access_of(tx, USER, &external_id, now)?;
    let deletes = [
        format!(
            "DELETE FROM vault_entry_version_share_envelope WHERE recipient_encryption_key_id IN
            (SELECT key_id FROM vault_user_encryption_public_key WHERE owner_external_id = {})",
            owner_sql!()
        ),
        format!("DELETE FROM vault_entry_version_key WHERE owner_mek_id IN {MY_MEKS}"),
        format!("DELETE FROM vault_user_signing_key_seed WHERE owner_mek_id IN {MY_MEKS}"),
        format!("DELETE FROM vault_user_encryption_key_seed WHERE owner_mek_id IN {MY_MEKS}"),
        format!("DELETE FROM vault_user_mek_wrap WHERE owner_mek_id IN {MY_MEKS}"),
        format!("DELETE FROM vault_user_folder_layout WHERE owner_mek_id IN {MY_MEKS}"),
        format!(
            "DELETE FROM vault_user_trusted_peer WHERE owner_signing_key_id IN
            (SELECT key_id FROM vault_user_signing_public_key WHERE owner_external_id = {})",
            owner_sql!()
        ),
        "DELETE FROM vault_user_mek WHERE owner_id = ?1".to_string(),
    ];
    for delete in &deletes {
        exec(tx, delete, [user_id])?;
    }
    for table in ["vault_user_signing_public_key", "vault_user_encryption_public_key"] {
        let retire = format!("UPDATE {table} SET retired_at = ?2 WHERE owner_external_id = ?1 AND retired_at IS NULL");
        exec(tx, &retire, params![external_id, now])?;
    }
    Ok(())
}

// ---- blob store -------------------------------------------------------------------------------------------------
//
// Encrypted attachments, icons and long notes of one org, as files named by the SHA-256 of their ciphertext:
// `<orgs-directory>/<slug>.db.blobs/<first 2 hex>/<remaining 62 hex>`. 256 buckets keep a directory small at a
// million blobs, and lowercase hex is safe on case-insensitive filesystems. Knowing a hash grants nothing: a
// download needs read access to an entry with a version that references the blob, so the server never becomes
// anonymous file hosting. Per-kind limits (icon, long note) are the reading client's to enforce.

/// `idp.vault.blobs.*`: a blob is at most `blob_limit` bytes of ciphertext (the largest kind, an attachment),
/// an org stores at most `org_quota` in all, and an upload no version references yet is swept after
/// `unreferenced_grace`, which leaves time to upload before saving.
#[derive(Debug, Clone, PartialEq)]
pub struct BlobLimits {
    pub blob_limit: u64,
    pub org_quota: u64,
    pub unreferenced_grace: Duration,
}

const MIB: u64 = 1024 * 1024;
const DAY: Duration = Duration::from_secs(24 * 3600);

impl Default for BlobLimits {
    fn default() -> BlobLimits {
        // An 8 MiB attachment plus its ciphertext overhead: the tag and eight chunks' nonces and GCM tags.
        BlobLimits {
            blob_limit: 8 * MIB + 4 + 8 * 28,
            org_quota: 1024 * MIB,
            unreferenced_grace: DAY,
        }
    }
}

rules! {
    fn blob_limits(limits: &BlobLimits) -> Result<(), String> {
        blob_limit_in_range: (1024..=256 * MIB).contains(&limits.blob_limit) => format!(
            "idp.vault.blobs.blob-limit must be 1 KB to 256 MB, got {}B", limits.blob_limit),
        quota_holds_a_blob: limits.org_quota >= limits.blob_limit => format!(
            "idp.vault.blobs.org-quota must hold at least one blob, got {}B", limits.org_quota),
        grace_in_range: limits.unreferenced_grace <= 30 * DAY => format!(
            "idp.vault.blobs.unreferenced-grace must be 0 to 30 days, got {:?}", limits.unreferenced_grace),
    }
}

impl BlobLimits {
    /// From `IDP_VAULT_BLOBS_BLOB_LIMIT`, `IDP_VAULT_BLOBS_ORG_QUOTA` (bytes, or with B, KB, MB, GB) and
    /// `IDP_VAULT_BLOBS_UNREFERENCED_GRACE` (`P1D`, `PT12H`, or a number with ms, s, m, h, d); the defaults
    /// where a variable is not set.
    pub fn from_vars(var: impl Fn(&str) -> Option<String>) -> Result<BlobLimits> {
        let mut limits = BlobLimits::default();
        let read = |name: &str, parse: fn(&str) -> Option<u64>| match var(name) {
            Some(raw) => parse(raw.trim())
                .map(Some)
                .with_context(|| format!("{name} has an unusable value '{raw}'")),
            None => Ok(None),
        };
        if let Some(bytes) = read("IDP_VAULT_BLOBS_BLOB_LIMIT", data_size)? {
            limits.blob_limit = bytes;
        }
        if let Some(bytes) = read("IDP_VAULT_BLOBS_ORG_QUOTA", data_size)? {
            limits.org_quota = bytes;
        }
        if let Some(seconds) = read("IDP_VAULT_BLOBS_UNREFERENCED_GRACE", duration_seconds)? {
            limits.unreferenced_grace = Duration::from_secs(seconds);
        }
        blob_limits(&limits).map_err(anyhow::Error::msg)?;
        Ok(limits)
    }
}

fn split_unit(raw: &str) -> Option<(u64, &str)> {
    let digits = raw.bytes().take_while(u8::is_ascii_digit).count();
    Some((raw[..digits].parse().ok()?, &raw[digits..]))
}

fn data_size(raw: &str) -> Option<u64> {
    let (number, unit) = split_unit(raw)?;
    let scale = match unit {
        "" | "B" => 1,
        "KB" => 1024,
        "MB" => MIB,
        "GB" => 1024 * MIB,
        _ => return None,
    };
    number.checked_mul(scale)
}

fn duration_seconds(raw: &str) -> Option<u64> {
    let upper = raw.to_ascii_uppercase();
    if let Some(iso) = upper.strip_prefix('P') {
        let (days, time) = iso.split_once('T').unwrap_or((iso, ""));
        let part = |text: &str, unit: char, scale: u64| match text.split_once(unit) {
            Some((number, rest)) => Some((number.parse::<u64>().ok()?.checked_mul(scale)?, rest.len())),
            None => Some((0, text.len())),
        };
        let (from_days, days_left) = part(days, 'D', 86_400)?;
        let (from_hours, hours_left) = part(time, 'H', 3600)?;
        return (days_left == 0 && hours_left == 0 && !iso.is_empty()).then_some(from_days + from_hours);
    }
    let (number, unit) = split_unit(&upper)?;
    match unit {
        "" | "MS" => Some(number / 1000),
        "S" => Some(number),
        "M" => number.checked_mul(60),
        "H" => number.checked_mul(3600),
        "D" => number.checked_mul(86_400),
        _ => None,
    }
}

/// The SHA-256 of a blob's ciphertext: 32 raw bytes in the database and the documents, 64 lowercase hex in
/// URLs and file names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BlobSha256([u8; 32]);

fn is_lower_hex(text: &str, length: usize) -> bool {
    text.len() == length && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

rules! {
    fn blob_name(hex: Option<&str>) -> Result<(), Refusal> {
        is_64_lowercase_hex: hex.is_some_and(|h| is_lower_hex(h, 64)) => Refusal::Malformed(format!(
            "a blob hash must be 64 lowercase hex characters, got {}", hex.unwrap_or("null"))),
    }
}

impl BlobSha256 {
    pub fn of_hex(hex: Option<&str>) -> Result<BlobSha256, Refusal> {
        blob_name(hex)?;
        let digits = hex.unwrap_or_default().as_bytes().chunks(2);
        let bytes: Vec<u8> = digits
            .filter_map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok())
            .collect();
        BlobSha256::of_bytes(&bytes)
    }

    fn of_bytes(bytes: &[u8]) -> Result<BlobSha256, Refusal> {
        let refused = || Refusal::Malformed(format!("a blob hash must be 32 bytes, got {}", bytes.len()));
        bytes.try_into().map(BlobSha256).map_err(|_| refused())
    }

    pub fn hex(&self) -> String {
        crypto::hex(&self.0)
    }
}

/// One org's blobs directory with the limits that apply to it.
pub struct BlobStore {
    directory: PathBuf,
    limits: BlobLimits,
}

const TEMP_PREFIX: &str = "upload-";
const COPY_BUFFER: usize = 64 * 1024;

rules! {
    /// Checked against the length the request declares (-1: none), before any byte is read.
    fn upload_fits(declared: i64, limits: &BlobLimits, stored: u64) -> Result<(), Refusal> {
        within_blob_limit: declared <= limits.blob_limit as i64 => Refusal::Malformed(format!(
            "the blob is {declared} bytes, over the limit of {}", limits.blob_limit)),
        within_org_quota: limits.org_quota as i64 - stored as i64 >= declared.max(1) => Refusal::Conflict(format!(
            "the organization's vault storage is full ({} MB)", limits.org_quota / MIB)),
    }
}

rules! {
    fn downloadable(readable: bool, stored: bool, sha256: &BlobSha256) -> Result<(), Refusal> {
        referenced_by_a_readable_entry: readable => Refusal::NotFound(format!("no blob {} for this account", sha256.hex())),
        is_stored: stored                         => Refusal::NotFound(format!("no blob {} for this account", sha256.hex())),
    }
}

impl BlobStore {
    pub fn new(directory: PathBuf, limits: BlobLimits) -> BlobStore {
        BlobStore { directory, limits }
    }

    fn file_of(&self, sha256: &BlobSha256) -> PathBuf {
        blob_file_in(&self.directory, sha256)
    }

    fn exists(&self, sha256: &BlobSha256) -> bool {
        self.file_of(sha256).is_file()
    }

    /// A blob to be referenced by a version its uploader saves next; the caller has checked they have a vault
    /// (`require_vault`). A retry of a stored blob reads nothing.
    pub fn upload(&self, sha256: &BlobSha256, declared_length: i64, bytes: impl Read) -> Result<()> {
        if self.exists(sha256) {
            return Ok(());
        }
        let stored = self.total_bytes()?;
        upload_fits(declared_length, &self.limits, stored)?;
        self.put(
            sha256,
            bytes,
            self.limits.blob_limit.min(self.limits.org_quota - stored),
        )
    }

    /// Stores the stream under its hash, at most `limit` bytes: to a temporary file, hashed while written,
    /// fsynced and renamed, so a name always holds its whole, checked bytes.
    fn put(&self, sha256: &BlobSha256, bytes: impl Read, limit: u64) -> Result<()> {
        let target = self.file_of(sha256);
        let temp = self.directory.join(format!("{TEMP_PREFIX}{}", crypto::uuid4()));
        let stored = fs::create_dir_all(target.parent().unwrap_or(&self.directory))
            .map_err(anyhow::Error::from)
            .and_then(|()| write_hashed(bytes, &temp, limit))
            .and_then(|digest| {
                if !crypto::ct_eq(&digest, &sha256.0) {
                    let refusal = format!("the uploaded bytes do not hash to {}", sha256.hex());
                    return Err(Refusal::Malformed(refusal).into());
                }
                // Another upload of the same blob may have won the race; both hold the same bytes.
                Ok(fs::rename(&temp, &target)?)
            });
        // A leftover temporary file has a unique name and is never taken for a blob.
        let _ = fs::remove_file(&temp);
        stored.map_err(|error| match error.downcast_ref::<Refusal>() {
            Some(_) => error,
            None => error.context(format!(
                "storing vault blob {} in {}",
                sha256.hex(),
                self.directory.display()
            )),
        })
    }

    /// The blob's size and bytes, for someone who may read an entry referencing it (`may_read_blob`).
    pub fn download(&self, sha256: &BlobSha256, readable: bool) -> Result<(u64, fs::File)> {
        downloadable(readable, self.exists(sha256), sha256)?;
        let file = fs::File::open(self.file_of(sha256))
            .with_context(|| format!("reading vault blob {} in {}", sha256.hex(), self.directory.display()))?;
        Ok((file.metadata()?.len(), file))
    }

    /// Every stored blob: hex name, size, last modification.
    fn list(&self) -> Result<Vec<(String, u64, std::time::SystemTime)>> {
        let mut blobs = Vec::new();
        if !self.directory.is_dir() {
            return Ok(blobs);
        }
        let name_of = |entry: &fs::DirEntry| entry.file_name().into_string().unwrap_or_default();
        for bucket in fs::read_dir(&self.directory)? {
            let bucket = bucket?;
            if !is_lower_hex(&name_of(&bucket), 2) {
                continue;
            }
            for file in fs::read_dir(bucket.path())? {
                let file = file?;
                if is_lower_hex(&name_of(&file), 62) {
                    let meta = file.metadata()?;
                    blobs.push((name_of(&bucket) + &name_of(&file), meta.len(), meta.modified()?));
                }
            }
        }
        Ok(blobs)
    }

    fn total_bytes(&self) -> Result<u64> {
        Ok(self.list()?.iter().map(|(_, size, _)| size).sum())
    }

    /// Deletes a blob only when no version row references it and it is older than the grace, so an upload
    /// waiting for its save survives; deleting a version deletes its rows, never the file. Rows whose file is
    /// missing are reported. Returns how many blobs went.
    pub fn sweep(&self, db: &Connection, now: std::time::SystemTime) -> Result<usize> {
        const REFERENCED: &str = "SELECT DISTINCT lower(hex(blob_sha256)) FROM vault_entry_version_blob";
        let stored = self.list()?;
        if stored.is_empty() {
            return Ok(0);
        }
        let referenced: Vec<(String,)> = all(db, REFERENCED, ())?;
        let mut referenced: HashSet<String> = referenced.into_iter().map(|(hex,)| hex).collect();
        let mut deleted = 0;
        for (hex, _, modified) in stored {
            let is_old = now
                .duration_since(modified)
                .is_ok_and(|age| age > self.limits.unreferenced_grace);
            if !referenced.remove(&hex) && is_old {
                let _ = fs::remove_file(self.directory.join(&hex[..2]).join(&hex[2..]));
                deleted += 1;
            }
        }
        if let Some(example) = referenced.iter().next() {
            let directory = self.directory.display();
            tracing::warn!(
                "{directory} misses {} referenced vault blobs, e.g. {example}",
                referenced.len()
            );
        }
        Ok(deleted)
    }
}

fn write_hashed(mut bytes: impl Read, temp: &Path, limit: u64) -> Result<[u8; 32]> {
    let mut out = fs::OpenOptions::new().write(true).create_new(true).open(temp)?;
    let mut hash = digest::Context::new(&digest::SHA256);
    let mut buffer = vec![0u8; COPY_BUFFER];
    let mut total = 0u64;
    loop {
        let read = bytes.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        total += read as u64;
        if total > limit {
            return Err(Refusal::Malformed(format!("the blob is over the limit of {limit} bytes")).into());
        }
        hash.update(&buffer[..read]);
        out.write_all(&buffer[..read])?;
    }
    out.sync_all()?;
    Ok(hash.finish().as_ref().try_into()?)
}

/// Uploading needs a vault: the store is for what its people encrypt, not for anyone with a session.
pub fn require_vault(db: &Connection, user_id: i64) -> Result<()> {
    current_mek(db, user_id).map(|_| ())
}

/// Whether the user holds a current grant of at least read on an entry with a version referencing the blob.
pub fn may_read_blob(db: &Connection, sha256: &BlobSha256, user_id: i64) -> Result<bool> {
    const SQL: &str = concat!(
        "SELECT EXISTS(SELECT 1 FROM vault_entry_version_blob b JOIN (",
        levels_sql!(),
        " GROUP BY a.entry_id) l
         ON l.entry_id = b.entry_id WHERE b.blob_sha256 = ?2 AND l.access_level != 'none')"
    );
    value(db, SQL, params![user_id, sha256.0])
}

rules! {
    fn linkable(first_mention: bool, uploaded: bool, sha256: &BlobSha256) -> Result<(), Refusal> {
        listed_once: first_mention => Refusal::Malformed(format!("blob {} is listed twice", sha256.hex())),
        is_uploaded: uploaded      => Refusal::Conflict(format!("blob {} is not uploaded yet", sha256.hex())),
    }
}

/// In the save's transaction: every blob the new version references must be uploaded already.
fn link_blobs(
    tx: &Transaction<'_>,
    directory: &Path,
    entry_id: &str,
    version_number: i64,
    blobs: &[Vec<u8>],
) -> Result<()> {
    const SQL: &str =
        "INSERT INTO vault_entry_version_blob (entry_id, entry_version_number, blob_sha256) VALUES (?1, ?2, ?3)";
    list_fits(blobs.len(), "blobs")?;
    let store = BlobStore::new(directory.to_path_buf(), BlobLimits::default());
    let mut seen = HashSet::new();
    for raw in blobs {
        let sha256 = BlobSha256::of_bytes(raw)?;
        linkable(seen.insert(sha256), store.exists(&sha256), &sha256)?;
        exec(tx, SQL, params![entry_id, version_number, sha256.0])?;
    }
    Ok(())
}

/// The limits of this process, read from the environment once; an unusable value refuses every blob request
/// and sweep with the reason.
pub fn configured_limits() -> Result<BlobLimits> {
    static LIMITS: std::sync::OnceLock<Result<BlobLimits, String>> = std::sync::OnceLock::new();
    let read = || BlobLimits::from_vars(|name| std::env::var(name).ok()).map_err(|error| format!("{error:#}"));
    LIMITS.get_or_init(read).clone().map_err(anyhow::Error::msg)
}

/// The hourly pass over every org (Java VaultBlobSweep, cron `0 41 * * * *`; registered in jobs.rs), each
/// under its shared swap lock. One org's failure is logged and does not stop the others.
pub async fn sweep_blobs(tenancy: &Tenancy) {
    let swept = async {
        let limits = configured_limits()?;
        for slug in tenancy.list_slugs()? {
            let store = BlobStore::new(tenancy.blobs_dir(&slug)?, limits.clone());
            let Some(org) = tenancy.enter(&slug).await? else {
                continue;
            };
            let swept = org.read(move |db| store.sweep(db, std::time::SystemTime::now())).await;
            if let Err(error) = swept {
                tracing::warn!("Vault blob sweep of org {slug} failed: {error:#}");
            }
        }
        anyhow::Ok(())
    };
    if let Err(error) = swept.await {
        tracing::warn!("Vault blob sweep failed: {error:#}");
    }
}

// ---- backup: the vault's sections of an organization bundle (Java backup/VaultTables, VaultBlobDirectories) -------

/// The password manager's tables, all of it ciphertext, signatures and public keys: a backup carries what the
/// server holds and can open nothing more than the server can. A MEK's owner goes by external id; the rows keep
/// their client-made global ids, because other rows refer to them and signatures bind them. In insert order.
pub const BACKUP_TABLES: [crate::backup::Table; 15] = [
    crate::backup::Table::new(
        "meks",
        "VaultUserMek",
        "id owner insertedAt retiredAt",
        "SELECT m.id, u.external_id, m.inserted_at, m.retired_at
         FROM vault_user_mek m JOIN users u ON u.id = m.owner_id ORDER BY m.inserted_at, m.id",
        "INSERT INTO vault_user_mek (id, owner_id, inserted_at, retired_at)
         VALUES (:id, (SELECT id FROM users WHERE external_id = :owner), :insertedAt, :retiredAt)",
    ),
    crate::backup::Table::new(
        "signingPublicKeys",
        "VaultSigningPublicKey",
        "keyId owner insertedAt retiredAt publicKey:bytes",
        "SELECT key_id, owner_external_id, inserted_at, retired_at, public_key
         FROM vault_user_signing_public_key ORDER BY inserted_at, key_id",
        "INSERT INTO vault_user_signing_public_key (key_id, owner_external_id, inserted_at, retired_at, public_key)
         VALUES (:keyId, :owner, :insertedAt, :retiredAt, :publicKey)",
    ),
    crate::backup::Table::new(
        "signingKeySeeds",
        "VaultSigningKeySeed",
        "keyId ownerMekId wrappedKeySeed:bytes",
        "SELECT key_id, owner_mek_id, wrapped_key_seed FROM vault_user_signing_key_seed ORDER BY key_id",
        "INSERT INTO vault_user_signing_key_seed (key_id, owner_mek_id, wrapped_key_seed)
         VALUES (:keyId, :ownerMekId, :wrappedKeySeed)",
    ),
    crate::backup::Table::new(
        "encryptionPublicKeys",
        "VaultEncryptionPublicKey",
        "keyId owner insertedAt retiredAt ownerSigningKeyId ownerSignature:bytes publicKey:bytes",
        "SELECT key_id, owner_external_id, inserted_at, retired_at, owner_signing_key_id, owner_signature, public_key
         FROM vault_user_encryption_public_key ORDER BY inserted_at, key_id",
        "INSERT INTO vault_user_encryption_public_key (key_id, owner_external_id, inserted_at, retired_at,
                owner_signing_key_id, owner_signature, public_key)
         VALUES (:keyId, :owner, :insertedAt, :retiredAt, :ownerSigningKeyId, :ownerSignature, :publicKey)",
    ),
    crate::backup::Table::new(
        "encryptionKeySeeds",
        "VaultEncryptionKeySeed",
        "keyId ownerMekId wrappedKeySeed:bytes",
        "SELECT key_id, owner_mek_id, wrapped_key_seed FROM vault_user_encryption_key_seed ORDER BY key_id",
        "INSERT INTO vault_user_encryption_key_seed (key_id, owner_mek_id, wrapped_key_seed)
         VALUES (:keyId, :ownerMekId, :wrappedKeySeed)",
    ),
    crate::backup::Table::new(
        "mekWraps",
        "VaultUserMekWrap",
        "id ownerMekId insertedAt lastUsedAt wrappingType wrappingKdfParams wrapperRef wrapperName wrappedKey:bytes",
        "SELECT id, owner_mek_id, inserted_at, last_used_at, wrapping_type, wrapping_kdf_params, wrapper_ref,
                wrapper_name, wrapped_key FROM vault_user_mek_wrap ORDER BY inserted_at, id",
        "INSERT INTO vault_user_mek_wrap (id, owner_mek_id, inserted_at, last_used_at, wrapping_type,
                wrapping_kdf_params, wrapper_ref, wrapper_name, wrapped_key)
         VALUES (:id, :ownerMekId, :insertedAt, :lastUsedAt, :wrappingType, :wrappingKdfParams, :wrapperRef,
                :wrapperName, :wrappedKey)",
    ),
    crate::backup::Table::new(
        "folderLayouts",
        "VaultUserFolderLayout",
        "ownerMekId revisionNumber:long insertedAt encryptedLayout:bytes",
        "SELECT owner_mek_id, revision_number, inserted_at, encrypted_layout
         FROM vault_user_folder_layout ORDER BY owner_mek_id, revision_number",
        "INSERT INTO vault_user_folder_layout (owner_mek_id, revision_number, inserted_at, encrypted_layout)
         VALUES (:ownerMekId, :revisionNumber, :insertedAt, :encryptedLayout)",
    ),
    crate::backup::Table::new(
        "trustedPeers",
        "VaultTrustedPeer",
        "ownerSigningKeyId peerSigningKeyId insertedAt ownerSignature:bytes",
        "SELECT owner_signing_key_id, peer_signing_key_id, inserted_at, owner_signature
         FROM vault_user_trusted_peer ORDER BY owner_signing_key_id, peer_signing_key_id",
        "INSERT INTO vault_user_trusted_peer (owner_signing_key_id, peer_signing_key_id, inserted_at, owner_signature)
         VALUES (:ownerSigningKeyId, :peerSigningKeyId, :insertedAt, :ownerSignature)",
    ),
    crate::backup::Table::new(
        "entries",
        "VaultEntry",
        "id",
        "SELECT id FROM vault_entry ORDER BY id",
        "INSERT INTO vault_entry (id) VALUES (:id)",
    ),
    // Ordered by version so each row's previous version is already written when its foreign key is checked.
    crate::backup::Table::new(
        "entryVersions",
        "VaultEntryVersion",
        "entryId versionNumber:long creatorSigningKeyId insertedAt previousVersionNumber:long? rotationRequiredSince
         entryVersionKeyCommitment:bytes encryptedIndex:bytes encryptedIndexCreatorSignature:bytes
         encryptedBody:bytes encryptedBodyCreatorSignature:bytes",
        "SELECT entry_id, version_number, creator_signing_key_id, inserted_at, previous_version_number,
                rotation_required_since, entry_version_key_commitment, encrypted_index,
                encrypted_index_creator_signature, encrypted_body, encrypted_body_creator_signature
         FROM vault_entry_version ORDER BY entry_id, version_number",
        "INSERT INTO vault_entry_version (entry_id, version_number, creator_signing_key_id, inserted_at,
                previous_version_number, rotation_required_since, entry_version_key_commitment, encrypted_index,
                encrypted_index_creator_signature, encrypted_body, encrypted_body_creator_signature)
         VALUES (:entryId, :versionNumber, :creatorSigningKeyId, :insertedAt, :previousVersionNumber,
                :rotationRequiredSince, :entryVersionKeyCommitment, :encryptedIndex,
                :encryptedIndexCreatorSignature, :encryptedBody, :encryptedBodyCreatorSignature)",
    ),
    crate::backup::Table::new(
        "entryVersionBlobs",
        "VaultEntryVersionBlob",
        "entryId entryVersionNumber:long blobSha256:bytes",
        "SELECT entry_id, entry_version_number, blob_sha256 FROM vault_entry_version_blob
         ORDER BY entry_id, entry_version_number, blob_sha256",
        "INSERT INTO vault_entry_version_blob (entry_id, entry_version_number, blob_sha256)
         VALUES (:entryId, :entryVersionNumber, :blobSha256)",
    ),
    crate::backup::Table::new(
        "entryVersionKeys",
        "VaultEntryVersionKey",
        "entryId entryVersionNumber:long ownerMekId insertedAt entryVersionKeyWrap:bytes",
        "SELECT entry_id, entry_version_number, owner_mek_id, inserted_at, entry_version_key_wrap
         FROM vault_entry_version_key ORDER BY entry_id, entry_version_number, owner_mek_id",
        "INSERT INTO vault_entry_version_key (entry_id, entry_version_number, owner_mek_id, inserted_at,
                entry_version_key_wrap)
         VALUES (:entryId, :entryVersionNumber, :ownerMekId, :insertedAt, :entryVersionKeyWrap)",
    ),
    crate::backup::Table::new(
        "entryAccess",
        "VaultEntryAccess",
        "id entryId granteeType granteeExternalId accessLevel insertedAt retiredAt authorSigningKeyId
         authorSignature:bytes",
        "SELECT id, entry_id, grantee_type, grantee_external_id, access_level, inserted_at, retired_at,
                author_signing_key_id, author_signature FROM vault_entry_access ORDER BY inserted_at, id",
        "INSERT INTO vault_entry_access (id, entry_id, grantee_type, grantee_external_id, access_level, inserted_at,
                retired_at, author_signing_key_id, author_signature)
         VALUES (:id, :entryId, :granteeType, :granteeExternalId, :accessLevel, :insertedAt, :retiredAt,
                :authorSigningKeyId, :authorSignature)",
    ),
    crate::backup::Table::new(
        "entryVersionShares",
        "VaultEntryVersionShare",
        "id entryId entryVersionNumber:long recipientEncryptionKeyId sharerSigningKeyId insertedAt consumedAt
         sharerSignature:bytes",
        "SELECT id, entry_id, entry_version_number, recipient_encryption_key_id, sharer_signing_key_id, inserted_at,
                consumed_at, sharer_signature FROM vault_entry_version_share ORDER BY inserted_at, id",
        "INSERT INTO vault_entry_version_share (id, entry_id, entry_version_number, recipient_encryption_key_id,
                sharer_signing_key_id, inserted_at, consumed_at, sharer_signature)
         VALUES (:id, :entryId, :entryVersionNumber, :recipientEncryptionKeyId, :sharerSigningKeyId, :insertedAt,
                :consumedAt, :sharerSignature)",
    ),
    crate::backup::Table::new(
        "shareEnvelopes",
        "VaultShareEnvelope",
        "shareId recipientEncryptionKeyId wrappedEntryVersionKey:bytes",
        "SELECT share_id, recipient_encryption_key_id, wrapped_entry_version_key
         FROM vault_entry_version_share_envelope ORDER BY share_id",
        "INSERT INTO vault_entry_version_share_envelope (share_id, recipient_encryption_key_id,
                wrapped_entry_version_key)
         VALUES (:shareId, :recipientEncryptionKeyId, :wrappedEntryVersionKey)",
    ),
];

/// The file a blob takes inside a blobs directory.
fn blob_file_in(directory: &Path, sha256: &BlobSha256) -> PathBuf {
    let hex = sha256.hex();
    directory.join(&hex[..2]).join(&hex[2..])
}

/// A stored blob, whole, for the backup that carries it.
pub fn read_blob(directory: &Path, sha256: &[u8]) -> Result<Vec<u8>> {
    let sha256 = BlobSha256::of_bytes(sha256)?;
    fs::read(blob_file_in(directory, &sha256))
        .with_context(|| format!("reading vault blob {} in {}", sha256.hex(), directory.display()))
}

/// Writes ciphertext under its name into the directory an import builds beside the live one, refusing
/// (`Refusal::Malformed`) a name that is not a hash and bytes that do not hash to the name.
pub fn write_blob(directory: &Path, sha256: &[u8], ciphertext: &[u8]) -> Result<()> {
    let sha256 = BlobSha256::of_bytes(sha256)?;
    if !crypto::ct_eq(&crypto::sha256(ciphertext), &sha256.0) {
        let mismatch = format!("the vault blob {} does not match its hash", sha256.hex());
        return Err(Refusal::Malformed(mismatch).into());
    }
    let file = blob_file_in(directory, &sha256);
    fs::create_dir_all(file.parent().unwrap_or(directory))
        .and_then(|()| fs::write(&file, ciphertext))
        .with_context(|| format!("writing vault blob {}", file.display()))
}

#[cfg(test)]
mod tests {
    use serde_json::Value;

    use super::*;

    const VECTORS: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../communication/idp/src/test/resources/vault/vectors.json"
    ));

    fn unhex(hex: &str) -> Vec<u8> {
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }

    /// {hex} or {counting: n}, the byte forms vectors.mjs writes.
    fn input(value: &Value) -> Cbor {
        match value {
            Value::Null => Cbor::Null,
            Value::Bool(flag) => Cbor::Bool(*flag),
            Value::Number(n) => Cbor::Int(n.as_i64().unwrap()),
            Value::String(s) => Cbor::Text(s.clone()),
            Value::Object(o) if o.contains_key("hex") => Cbor::Bytes(unhex(o["hex"].as_str().unwrap())),
            Value::Object(o) => Cbor::Bytes((0..o["counting"].as_u64().unwrap()).map(|i| i as u8).collect()),
            Value::Array(_) => panic!("no vector input is an array"),
        }
    }

    fn text_of(inputs: &Value, name: &str) -> String {
        inputs[name].as_str().unwrap().to_string()
    }

    fn bytes_of(inputs: &Value, name: &str) -> Option<Vec<u8>> {
        match input(&inputs[name]) {
            Cbor::Bytes(bytes) => Some(bytes),
            _ => None,
        }
    }

    fn millis_of(inputs: &Value) -> Millis {
        Millis(inputs["insertedAt"].as_i64().unwrap())
    }

    /// The server's own builder for a `.message` box; `None` for the boxes only the browser builds.
    fn message(name: &str, i: &Value) -> Option<Vec<u8>> {
        let commitment = bytes_of(i, "commitment").unwrap_or_default();
        let head = || VersionHead {
            entry_id: i["entryId"].as_str().unwrap(),
            version_number: i["versionNumber"].as_i64().unwrap(),
            inserted_at: millis_of(i),
            commitment: &commitment,
        };
        Some(match name {
            "encryptionKeyMessage" => encryption_key_message(
                &text_of(i, "ownerExternalId"),
                &text_of(i, "keyId"),
                &bytes_of(i, "publicKey").unwrap(),
                millis_of(i),
            ),
            "trustedPeerMessage" => {
                let peer = SigningKey {
                    key_id: text_of(i, "peerSigningKeyId"),
                    owner_external_id: text_of(i, "peerExternalId"),
                    public_key: bytes_of(i, "peerPublicKey").unwrap(),
                    ..SigningKey::default()
                };
                trusted_peer_message(&text_of(i, "ownerExternalId"), &peer, millis_of(i))
            }
            "indexMessage" => index_message(&head(), &bytes_of(i, "encryptedIndex").unwrap()),
            "bodyMessage" => body_message(&head(), bytes_of(i, "encryptedBody").as_deref()),
            "accessMessage" => {
                let grant = Grant {
                    entry_id: i["entryId"].as_str().unwrap(),
                    grantee_type: i["granteeType"].as_str().unwrap(),
                    grantee_external_id: i["granteeExternalId"].as_str().unwrap(),
                    level: Level::parse(i["accessLevel"].as_str().unwrap()).unwrap(),
                };
                access_message(&grant, millis_of(i))
            }
            "shareMessage" => {
                let share = Handover {
                    share_id: i["shareId"].as_str().unwrap(),
                    entry_id: i["entryId"].as_str().unwrap(),
                    version_number: i["entryVersionNumber"].as_i64().unwrap(),
                    recipient_external_id: i["recipientExternalId"].as_str().unwrap(),
                    recipient_encryption_key_id: i["recipientEncryptionKeyId"].as_str().unwrap(),
                };
                share_message(&share, millis_of(i))
            }
            _ => return None,
        })
    }

    /// Tag and item order of the boxes only the browser builds (AEAD associated data, plaintexts).
    fn browser_box(name: &str, inputs: &Value) -> Vec<u8> {
        let (tag, fields): (&str, &[&str]) = match name {
            "mekWrapAad" => (
                "vault_user_mek_wrap.wrapped_key.aad",
                &[
                    "ownerExternalId",
                    "ownerMekId",
                    "wrappingType",
                    "wrapperRef",
                    "insertedAt",
                ],
            ),
            "signingSeedAad" => (
                "vault_user_signing_key_seed.wrapped_key_seed.aad",
                &["ownerExternalId", "keyId"],
            ),
            "encryptionSeedAad" => (
                "vault_user_encryption_key_seed.wrapped_key_seed.aad",
                &["ownerExternalId", "keyId"],
            ),
            "signingKeyFingerprintData" => (
                "vault_user_signing_public_key.fingerprint",
                &["ownerExternalId", "publicKey"],
            ),
            "versionKeyWrapAad" => (
                "vault_entry_version_key.entry_version_key_wrap.aad",
                &["ownerExternalId", "entryId", "entryVersionNumber"],
            ),
            "versionKeyWrapPlaintext" => (
                "",
                &[
                    "versionKey",
                    "creatorSigningKeyId",
                    "creatorExternalId",
                    "creatorVerified",
                ],
            ),
            "commitmentMessage" => ("vault_entry_version.entry_version_key_commitment.message", &[]),
            "indexAad" => ("vault_entry_version.encrypted_index.aad", &["entryId", "versionNumber"]),
            "bodyAad" => ("vault_entry_version.encrypted_body.aad", &["entryId", "versionNumber"]),
            "envelopeAad" => (
                "vault_entry_version_share_envelope.wrapped_entry_version_key.aad",
                &["entryId", "versionNumber", "recipientExternalId"],
            ),
            other => panic!("vectors.json has a box this test does not know: {other}"),
        };
        let items: Vec<Cbor> = fields.iter().map(|field| input(&inputs[*field])).collect();
        if tag.is_empty() {
            Cbor::Array(items).encode()
        } else {
            bound(tag, items)
        }
    }

    fn vectors() -> (Vec<u8>, Vec<Value>) {
        let all: Value = serde_json::from_str(VECTORS).unwrap();
        (
            unhex(all["signingPublicKey"].as_str().unwrap()),
            all["cases"].as_array().unwrap().clone(),
        )
    }

    #[test]
    fn should_encode_every_vector_like_the_browser() {
        // given
        let (_, cases) = vectors();
        // when
        let mismatches: Vec<String> = cases
            .iter()
            .filter(|case| {
                let name = case["box"].as_str().unwrap();
                let encoded = message(name, &case["inputs"]).unwrap_or_else(|| browser_box(name, &case["inputs"]));
                match case.get("cbor") {
                    Some(cbor) => crypto::hex(&encoded) != cbor.as_str().unwrap(),
                    None => crypto::hex(&crypto::sha256(&encoded)) != case["cborSha256"].as_str().unwrap(),
                }
            })
            .map(|case| case.to_string().chars().take(120).collect())
            .collect();
        // then
        assert_eq!(cases.len(), 46);
        assert_eq!(mismatches, Vec::<String>::new());
    }

    #[test]
    fn should_verify_every_browser_signature_and_refuse_one_over_other_bytes() {
        // given
        let (public_key, cases) = vectors();
        let signed: Vec<&Value> = cases.iter().filter(|case| case.get("signature").is_some()).collect();
        let verdict = |case: &Value, flip: usize| {
            let mut signature = unhex(case["signature"].as_str().unwrap());
            signature[flip] ^= u8::from(flip > 0);
            let bytes = message(case["box"].as_str().unwrap(), &case["inputs"]).unwrap();
            hybrid_signature(&public_key, &bytes, Some(&signature), "sig").is_ok()
        };
        // when
        let verified = signed.iter().filter(|case| verdict(case, 0)).count();
        let with_flipped_ml_dsa_half = verdict(signed[0], 4 + 64 + 100);
        let with_flipped_ed25519_half = verdict(signed[0], 4 + 10);
        // then: one signature per .message box
        assert_eq!((signed.len(), verified), (6, 6));
        assert_eq!((with_flipped_ml_dsa_half, with_flipped_ed25519_half), (false, false));
    }

    #[test]
    fn should_refuse_a_signature_or_key_of_the_wrong_shape() {
        // given
        let (public_key, cases) = vectors();
        let case = cases.iter().find(|case| case.get("signature").is_some()).unwrap();
        let signature = unhex(case["signature"].as_str().unwrap());
        let bytes = message(case["box"].as_str().unwrap(), &case["inputs"]).unwrap();
        // when
        let verdicts = [
            hybrid_signature(&public_key[..100], &bytes, Some(&signature), "sig"),
            hybrid_signature(&public_key, &bytes, Some(&signature[..3000]), "sig"),
            hybrid_signature(&public_key, &bytes, None, "sig"),
            hybrid_signature(&signature, &bytes, Some(&public_key), "sig"),
        ];
        // then
        let refusal = Refusal::Malformed("sig does not verify under the signing key it names".into());
        assert_eq!(verdicts, [(); 4].map(|()| Err(refusal.clone())));
        assert_eq!(
            hybrid_signature::RULES,
            ["key_is_sk01", "signature_is_sg01", "both_halves_verify"]
        );
    }

    #[test]
    fn should_read_what_it_writes_and_what_jackson_writes() {
        // given: a command as the browser sends it, and the same with Jackson's indefinite-length map
        let pin = Pin {
            peer_signing_key_id: Some("peer".into()),
            inserted_at: Millis(1_761_562_800_123),
            owner_signature: Some(vec![1, 2, 255]),
        };
        let definite = encode(&pin);
        let mut indefinite = vec![0xbf];
        indefinite.extend_from_slice(&definite[1..]);
        indefinite.push(0xff);
        // when
        let read: [Result<Pin, Refusal>; 2] = [decode(&definite), decode(&indefinite)];
        // then
        assert_eq!(definite[0], 0xa3);
        assert_eq!(read, [Ok(pin.clone()), Ok(pin)]);
    }

    #[test]
    fn should_default_absent_fields_and_skip_unknown_ones() {
        // given: {"unknown": 1, "wrap": null}
        let body = Cbor::Map(vec![("unknown".into(), Cbor::Int(1)), ("wrap".into(), Cbor::Null)]).encode();
        // when
        let add: AddWrap = decode(&body).unwrap();
        let key: VersionKey = decode(&Cbor::Map(vec![]).encode()).unwrap();
        // then
        assert_eq!(add, AddWrap::default());
        assert_eq!(
            key,
            VersionKey {
                version_number: 0,
                inserted_at: Millis(0),
                wrap: None
            }
        );
    }

    /// A definite-length map of `count` distinct text keys, each with the value 0.
    fn map_of_distinct_keys(count: u32) -> Vec<u8> {
        let mut body = vec![0xba];
        body.extend(count.to_be_bytes());
        for key in 0..count {
            body.extend([0x68]);
            body.extend(format!("{key:08}").bytes());
            body.push(0x00);
        }
        body
    }

    #[test]
    fn should_refuse_a_map_of_200_000_keys_without_comparing_them_all() {
        // given
        let body = map_of_distinct_keys(200_000);
        let started = std::time::Instant::now();
        // when
        let read = Cbor::read(&body);
        // then
        assert_eq!(read, None);
        assert!(
            started.elapsed() < Duration::from_millis(100),
            "took {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn should_bound_the_entries_of_a_map_the_items_of_an_array_and_of_a_message() {
        // given
        let array_of = |count: u16, item: &[u8]| {
            let head = [vec![0x99], count.to_be_bytes().to_vec()].concat();
            [head, item.repeat(usize::from(count))].concat()
        };
        let row = array_of(100, &[0x00]);
        // when
        let maps = [MAX_MAP_ENTRIES, MAX_MAP_ENTRIES + 1]
            .map(|count| Cbor::read(&map_of_distinct_keys(count as u32)).is_some());
        let arrays =
            [MAX_ARRAY_ITEMS, MAX_ARRAY_ITEMS + 1].map(|count| Cbor::read(&array_of(count as u16, &[0x00])).is_some());
        let messages =
            [MAX_ITEMS / 101, MAX_ITEMS / 101 + 1].map(|rows| Cbor::read(&array_of(rows as u16, &row)).is_some());
        // then
        assert_eq!((maps, arrays, messages), ([true, false], [true, false], [true, false]));
    }

    #[test]
    fn should_refuse_cbor_outside_the_contract() {
        // given
        let nested = [vec![0x81; 9], vec![0x00]].concat();
        let bodies: [&[u8]; 10] = [
            b"",
            &[0xa1, 0x61, b'a'],                                     // cut short
            &[0xa0, 0x00],                                           // trailing byte
            &[0xa2, 0x61, b'a', 0x00, 0x61, b'a', 0x01],             // repeated key
            &[0xa1, 0x01, 0x00],                                     // integer key
            &[0xc1, 0x00],                                           // tag
            &[0xfb, 0, 0, 0, 0, 0, 0, 0, 0],                         // float
            &[0x5f, 0x41, 0x00, 0xff],                               // chunked byte string
            &[0x1b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff], // above i64
            &nested,
        ];
        // when
        let read = bodies.map(Cbor::read);
        let mistyped: Result<WrapRef, Refusal> = decode(&Cbor::Map(vec![("wrapId".into(), Cbor::Int(7))]).encode());
        // then
        assert_eq!(read, [(); 10].map(|()| None));
        assert_eq!(
            mistyped,
            Err(Refusal::Malformed(
                "the request body is not the CBOR this endpoint expects".into()
            ))
        );
        assert_eq!(
            Cbor::read(&[0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xf0]),
            None
        );
    }

    #[test]
    fn should_know_each_blob_by_its_tag_and_exact_length() {
        // given
        let of = |tag: &str, length: usize| [tag.as_bytes(), &vec![7u8; length]].concat();
        let cases = [
            (Format::AesGcm, of("AG01", 28), true),
            (Format::AesGcm, of("AG01", 27), false),
            (Format::AesGcm, of("XW01", 28), false),
            (Format::XwingEnvelope, of("XW01", 1120 + 28), true),
            (Format::XwingEnvelope, of("XW01", 1120 + 27), false),
            (Format::HybridSignature, of("SG01", 64 + 3309), true),
            (Format::HybridSignature, of("SG01", 64 + 3310), false),
            (Format::SigningPublicKey, of("SK01", 32 + 1952), true),
            (Format::SigningPublicKey, of("SK01", 32 + 1951), false),
            (Format::EncryptionPublicKey, of("EK01", 1216), true),
            (Format::EncryptionPublicKey, of("EK01", 1217), false),
            (Format::KeyCommitment, of("M001", 32), true),
            (Format::KeyCommitment, of("M001", 31), false),
            (Format::KeyCommitment, b"M0".to_vec(), false),
        ];
        // when
        let wrong: Vec<_> = cases
            .iter()
            .filter(|(format, blob, ok)| format.is_shape_of(blob) != *ok)
            .collect();
        // then
        assert!(wrong.is_empty(), "{wrong:?}");
        assert_eq!(shape::RULES, ["long_enough", "short_enough", "carries_tag"]);
    }

    #[test]
    fn should_name_the_field_the_format_and_the_size_of_a_refused_blob() {
        // given
        let sealed = [b"AG01".as_slice(), &[7u8; 300]].concat();
        // when
        let refusals = [
            blob(None, Format::KeyCommitment, UNBOUNDED, "version.commitment"),
            blob(Some(b"M001"), Format::KeyCommitment, UNBOUNDED, "version.commitment"),
            wrapped_key(&Some(sealed), "key.wrap"),
        ];
        // then
        let texts = refusals.map(|refusal| refusal.unwrap_err().to_string());
        assert_eq!(
            texts,
            [
                "version.commitment is not a well-formed KEY_COMMITMENT blob (missing)",
                "version.commitment is not a well-formed KEY_COMMITMENT blob (4 bytes)",
                "key.wrap is 304 bytes, over 256",
            ]
        );
    }

    #[test]
    fn should_bound_ids_times_and_names() {
        // given
        let now = Ts::parse("2026-10-27T10:00:00.000000000Z").unwrap();
        let at = |seconds: i64| Millis(now.epoch_milli() + seconds * 1000);
        let long = "x".repeat(50);
        // when / then
        assert!(global_id(Some("Nf4Gh6Jk8Lm2Np3Qr5St7V"), "id").is_ok());
        assert_eq!(
            global_id(Some("Nf4Gh6Jk8Lm2Np3Qr5St7l"), "id").unwrap_err().to_string(),
            "id is not a global id: 'Nf4Gh6Jk8Lm2Np3Qr5St7l'"
        );
        assert_eq!(
            global_id(None, "mek.id").unwrap_err().to_string(),
            "mek.id is not a global id: missing"
        );
        assert_eq!(
            global_id(Some(&long), "id").unwrap_err().to_string(),
            format!("id is not a global id: '{}…'", "x".repeat(40))
        );
        assert!(
            external_id(Some("9F2C_4a-7"), "g").is_ok()
                && external_id(Some(""), "g").is_err()
                && external_id(Some("a b"), "g").is_err()
        );
        assert!(client_time(at(300), now, "t").is_ok() && client_time(at(-300), now, "t").is_ok());
        assert_eq!(
            client_time(at(-301), now, "mek.insertedAt").unwrap_err().to_string(),
            "mek.insertedAt is 2026-10-27T09:54:59Z, more than 5 minutes from the server clock 2026-10-27T10:00:00Z"
        );
        assert!(client_time(Millis(i64::MAX), now, "t").is_err());
        assert_eq!(wrapper_name(Some("  My \t\n laptop  ")), Some("My laptop".into()));
        assert_eq!(wrapper_name(Some(" \u{2003} ")), None);
        assert_eq!(
            wrapper_name(Some(&"é".repeat(150))).map(|name| name.chars().count()),
            Some(100)
        );
        assert!(text_fits(Some(&"k".repeat(1025)), MAX_KDF_PARAMS, "wrappingKdfParams").is_err());
    }

    #[test]
    fn should_state_which_unlock_method_carries_what() {
        // given
        let wrap = |wrapper_ref: Option<&str>, kdf: Option<&str>| WrapInput {
            wrapper_ref: wrapper_ref.map(String::from),
            wrapping_kdf_params: kdf.map(String::from),
            ..WrapInput::default()
        };
        // when
        let verdicts = [
            wrap_kind("password", &wrap(None, Some("{}"))).is_ok(),
            wrap_kind("recovery", &wrap(None, None)).is_ok(),
            wrap_kind("passkey", &wrap(Some("cred"), Some("{}"))).is_ok(),
            wrap_kind("device", &wrap(Some("cred"), None)).is_ok(),
            wrap_kind("device", &wrap(None, None)).is_ok(),
            wrap_kind("recovery", &wrap(None, Some("{}"))).is_ok(),
            wrap_kind("totp", &wrap(None, None)).is_ok(),
        ];
        // then
        assert_eq!(verdicts, [true, true, true, true, false, false, false]);
        assert_eq!(
            wrap_kind::RULES,
            [
                "type_is_known",
                "ref_only_for_passkey_and_device",
                "kdf_params_only_for_password_and_passkey"
            ]
        );
    }

    fn store(limits: BlobLimits) -> (tempfile::TempDir, BlobStore) {
        let dir = tempfile::tempdir().unwrap();
        let store = BlobStore::new(dir.path().join("acme.db.blobs"), limits);
        (dir, store)
    }

    fn name_of(bytes: &[u8]) -> BlobSha256 {
        BlobSha256(crypto::sha256(bytes))
    }

    #[test]
    fn should_store_an_upload_under_its_hash_in_a_two_hex_bucket() {
        // given
        let (dir, store) = store(BlobLimits::default());
        let bytes = vec![9u8; 200_000];
        let sha256 = name_of(&bytes);
        // when
        store.upload(&sha256, bytes.len() as i64, bytes.as_slice()).unwrap();
        store.upload(&sha256, bytes.len() as i64, std::io::empty()).unwrap();
        // then
        let hex = sha256.hex();
        let file = dir.path().join("acme.db.blobs").join(&hex[..2]).join(&hex[2..]);
        assert_eq!(fs::read(file).unwrap(), bytes);
        assert_eq!(store.list().unwrap().len(), 1);
        let (size, _) = store.download(&sha256, true).unwrap();
        assert_eq!(size, 200_000);
        assert_eq!(fs::read_dir(dir.path().join("acme.db.blobs")).unwrap().count(), 1);
    }

    #[test]
    fn should_refuse_bytes_that_do_not_match_their_hash_and_leave_nothing_behind() {
        // given
        let (dir, store) = store(BlobLimits::default());
        let sha256 = name_of(b"other bytes");
        // when
        let refused = store.upload(&sha256, 5, b"bytes".as_slice()).unwrap_err();
        // then
        assert_eq!(
            refused.downcast_ref(),
            Some(&Refusal::Malformed(format!(
                "the uploaded bytes do not hash to {}",
                sha256.hex()
            )))
        );
        let left: Vec<_> = fs::read_dir(dir.path().join("acme.db.blobs"))
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        assert!(
            left.iter()
                .all(|path| path.is_dir() && fs::read_dir(path).unwrap().count() == 0),
            "{left:?}"
        );
        assert!(store.download(&sha256, true).is_err());
    }

    #[test]
    fn should_refuse_a_blob_over_the_limit_declared_or_not() {
        // given
        let (_dir, store) = store(BlobLimits {
            blob_limit: 1024,
            org_quota: 4096,
            unreferenced_grace: DAY,
        });
        let bytes = vec![1u8; 1025];
        // when
        let declared = store.upload(&name_of(&bytes), 1025, bytes.as_slice()).unwrap_err();
        let undeclared = store.upload(&name_of(&bytes), -1, bytes.as_slice()).unwrap_err();
        // then
        assert_eq!(declared.to_string(), "the blob is 1025 bytes, over the limit of 1024");
        assert_eq!(undeclared.to_string(), "the blob is over the limit of 1024 bytes");
        assert_eq!(store.total_bytes().unwrap(), 0);
    }

    #[test]
    fn should_refuse_an_upload_that_would_pass_the_org_quota() {
        // given
        let (_dir, store) = store(BlobLimits {
            blob_limit: 1024,
            org_quota: 2 * MIB,
            unreferenced_grace: DAY,
        });
        let store = BlobStore {
            limits: BlobLimits {
                org_quota: 1500,
                ..store.limits.clone()
            },
            ..store
        };
        let (first, second) = (vec![1u8; 1000], vec![2u8; 1000]);
        store.upload(&name_of(&first), 1000, first.as_slice()).unwrap();
        // when
        let refused = store.upload(&name_of(&second), 1000, second.as_slice()).unwrap_err();
        let lied = store.upload(&name_of(&second), 100, second.as_slice()).unwrap_err();
        // then
        assert_eq!(
            refused.downcast_ref(),
            Some(&Refusal::Conflict(
                "the organization's vault storage is full (0 MB)".into()
            ))
        );
        assert_eq!(lied.to_string(), "the blob is over the limit of 500 bytes");
        assert_eq!(upload_fits::RULES, ["within_blob_limit", "within_org_quota"]);
    }

    #[test]
    fn should_hand_a_blob_only_to_a_reader_of_an_entry_that_references_it() {
        // given
        let (_dir, store) = store(BlobLimits::default());
        let sha256 = name_of(b"blob");
        store.upload(&sha256, 4, b"blob".as_slice()).unwrap();
        // when
        let refusals = [
            store.download(&sha256, false).unwrap_err(),
            store.download(&name_of(b"absent"), true).unwrap_err(),
        ];
        // then
        let kinds = refusals.map(|refusal| matches!(refusal.downcast_ref(), Some(Refusal::NotFound(_))));
        assert_eq!(kinds, [true, true]);
        assert_eq!(
            BlobSha256::of_hex(Some(&"A".repeat(64))).unwrap_err().to_string(),
            format!(
                "a blob hash must be 64 lowercase hex characters, got {}",
                "A".repeat(64)
            )
        );
        assert_eq!(BlobSha256::of_hex(Some(&sha256.hex())), Ok(sha256));
    }

    #[test]
    fn should_sweep_only_unreferenced_blobs_older_than_the_grace() {
        // given: a referenced blob, an old unreferenced one and a fresh upload still waiting for its save
        let (_dir, store) = store(BlobLimits::default());
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE vault_entry_version_blob (blob_sha256 BLOB)")
            .unwrap();
        let (kept, old, missing) = (name_of(b"kept"), name_of(b"old"), name_of(b"missing"));
        store.upload(&kept, 4, b"kept".as_slice()).unwrap();
        store.upload(&old, 3, b"old".as_slice()).unwrap();
        db.execute(
            "INSERT INTO vault_entry_version_blob VALUES (?1), (?2)",
            params![kept.0, missing.0],
        )
        .unwrap();
        let now = std::time::SystemTime::now();
        // when
        let within_grace = store.sweep(&db, now + DAY / 2).unwrap();
        let after_grace = store.sweep(&db, now + DAY + DAY / 2).unwrap();
        // then
        assert_eq!((within_grace, after_grace), (0, 1));
        assert_eq!((store.exists(&kept), store.exists(&old)), (true, false));
    }

    #[test]
    fn should_read_blob_limits_like_the_java_properties_and_refuse_unreasonable_ones() {
        // given
        let vars = |pairs: &'static [(&'static str, &'static str)]| {
            move |name: &str| {
                pairs
                    .iter()
                    .find(|(key, _)| *key == name)
                    .map(|(_, value)| value.to_string())
            }
        };
        // when
        let defaults = BlobLimits::from_vars(vars(&[])).unwrap();
        let set = BlobLimits::from_vars(vars(&[
            ("IDP_VAULT_BLOBS_BLOB_LIMIT", "2MB"),
            ("IDP_VAULT_BLOBS_ORG_QUOTA", "5GB"),
            ("IDP_VAULT_BLOBS_UNREFERENCED_GRACE", "PT12H"),
        ]))
        .unwrap();
        let refused = [
            BlobLimits::from_vars(vars(&[("IDP_VAULT_BLOBS_BLOB_LIMIT", "512")])),
            BlobLimits::from_vars(vars(&[("IDP_VAULT_BLOBS_BLOB_LIMIT", "257MB")])),
            BlobLimits::from_vars(vars(&[("IDP_VAULT_BLOBS_ORG_QUOTA", "1MB")])),
            BlobLimits::from_vars(vars(&[("IDP_VAULT_BLOBS_UNREFERENCED_GRACE", "31d")])),
            BlobLimits::from_vars(vars(&[("IDP_VAULT_BLOBS_UNREFERENCED_GRACE", "soon")])),
        ];
        // then
        assert_eq!(
            defaults,
            BlobLimits {
                blob_limit: 8_388_836,
                org_quota: 1 << 30,
                unreferenced_grace: DAY
            }
        );
        assert_eq!(
            set,
            BlobLimits {
                blob_limit: 2 * MIB,
                org_quota: 5 << 30,
                unreferenced_grace: DAY / 2
            }
        );
        assert!(refused.iter().all(Result::is_err), "{refused:?}");
        assert_eq!(
            [
                duration_seconds("P1D"),
                duration_seconds("P1DT2H"),
                duration_seconds("90m"),
                duration_seconds("P")
            ],
            [Some(86_400), Some(93_600), Some(5400), None]
        );
    }
}

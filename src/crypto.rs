//! Owns every secret-handling format: the MEK and its fingerprint pin, the AES-256-GCM wrap blob, the per-org key
//! hierarchy (`symmetric_cryptographic_key`), password and backup-code hashes, random tokens and identifiers,
//! token hashing, the CSRF token and HMAC markers. Primitives come from aws-lc-rs, bcrypt and scrypt only.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Mutex;

use anyhow::{Context, Result, anyhow, bail};
use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::{constant_time, digest, hmac};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use rusqlite::{Connection, OptionalExtension as _, params};

use crate::tenancy::Ts;

pub type Key = [u8; 32];

const SUITE_AES_256_GCM: u8 = 0x01;
const IV_BYTES: usize = 12;
const TAG_BYTES: usize = 16;
/// bcrypt reads at most 72 bytes; Java refuses longer passwords instead of truncating them.
pub const PASSWORD_MAX_BYTES: usize = 72;
/// Verified when the account does not exist, so a miss costs the same bcrypt work as a wrong password.
pub const DUMMY_PASSWORD_HASH: &str = "$2a$12$Xj16aF8iEx2eBHRWdA0UWunl7FF1DJclRw8HK0MYFQWIygREnJY1O";
/// 2^16 is 64 MiB and a fifth of a second; past that a sign-in starts to look like an outage.
const SCRYPT_MAX_COST: u8 = 16;

/// 57 symbols without the confusable `0 O 1 I l`; log2(57) = 5.83 bits per symbol.
const TOKEN_ALPHABET: &[u8] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const TOKEN_LENGTH: usize = 44; // 256.65 bit
const GLOBAL_ID_LENGTH: usize = 22; // 128.32 bit
/// Crockford: digits and letters without I, L, O and U, so `normalize_typed_code` can fold what people mistype.
const TYPED_ALPHABET: &[u8] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
pub const TYPED_CODE_LENGTH: usize = 8;
/// go-nanoid v2's default alphabet, the random half of a ray id.
const NANO_ALPHABET: &[u8] = b"_-0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";

/// Domain prefixes of HMAC markers: one key signs them all, the prefix keeps one kind from passing as another.
pub const DOMAIN_REAUTH: &str = "ra|";
pub const DOMAIN_FRESH_FORM: &str = "fa|";
pub const DOMAIN_DELEGATION: &str = "dlg|";
pub const DOMAIN_RESUME: &str = "rs|";
pub const DOMAIN_RESUME_BROWSER: &str = "rb|";

// ---- random ---------------------------------------------------------------------------------------------------

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    aws_lc_rs::rand::fill(&mut out).expect("the system random source is available");
    out
}

/// Uniform draws: a byte past the last full multiple of the alphabet is thrown away, never folded in.
fn draw(alphabet: &[u8], length: usize) -> String {
    let limit = 256 - 256 % alphabet.len();
    let mut out = String::with_capacity(length);
    while out.len() < length {
        for byte in random_bytes::<64>() {
            if (byte as usize) < limit && out.len() < length {
                out.push(alphabet[byte as usize % alphabet.len()] as char);
            }
        }
    }
    out
}

/// A secret of over 256 bits: session, link and API tokens, authorization codes, client secrets.
const BASE62_ALPHABET: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

pub fn base62(length: usize) -> String {
    draw(BASE62_ALPHABET, length)
}

pub fn token() -> String {
    draw(TOKEN_ALPHABET, TOKEN_LENGTH)
}

/// An identifier of over 128 bits, unique across all systems without coordination (`external_id`).
pub fn global_id() -> String {
    draw(TOKEN_ALPHABET, GLOBAL_ID_LENGTH)
}

/// A code a person reads or types: mailed verification and resume codes, backup codes.
pub fn typed_code(length: usize) -> String {
    assert!(length > 0, "typed code length must be positive, got {length}");
    draw(TYPED_ALPHABET, length)
}

/// Folds what people mistype into the Crockford alphabet: spaces and hyphens go, `I L` read as 1, `O` as 0.
pub fn normalize_typed_code(input: &str) -> String {
    input
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .flat_map(char::to_uppercase)
        .map(|c| match c {
            'I' | 'L' => '1',
            'O' => '0',
            other => other,
        })
        .collect()
}

pub fn nano_id(length: usize) -> String {
    draw(NANO_ALPHABET, length)
}

/// A random (version 4) UUID in lowercase text, as Java's `UUID.randomUUID().toString()`.
pub fn uuid4() -> String {
    let mut b = random_bytes::<16>();
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = hex(&b);
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

// ---- hashes ---------------------------------------------------------------------------------------------------

pub fn sha256(data: &[u8]) -> [u8; 32] {
    digest::digest(&digest::SHA256, data)
        .as_ref()
        .try_into()
        .expect("SHA-256 is 32 bytes")
}

/// What is stored for a token: the SHA-256 of its text. The plaintext exists only in the cookie, link or header.
pub fn token_hash(plaintext: &str) -> [u8; 32] {
    sha256(plaintext.as_bytes())
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Colon-separated SHA-256 of key or certificate material: identifies it without revealing it.
pub fn fingerprint(material: &[u8]) -> String {
    sha256(material)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// Equality that does not give away how much of a secret was right.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    constant_time::verify_slices_are_equal(a, b).is_ok()
}

pub fn fits_bcrypt(password: &str) -> bool {
    password.len() <= PASSWORD_MAX_BYTES
}

/// bcrypt `$2a$`. Slow by design: call it before `Org::write`, never inside.
pub fn hash_password(password: &str, cost: u32) -> Result<String> {
    if !fits_bcrypt(password) {
        bail!(
            "password is {} bytes, bcrypt takes at most {PASSWORD_MAX_BYTES}",
            password.len()
        );
    }
    let parts =
        bcrypt::hash_with_result(password, cost).map_err(|e| anyhow!("bcrypt hashing at cost {cost} failed: {e}"))?;
    Ok(parts.format_for_version(bcrypt::Version::TwoA))
}

/// False past 72 bytes: no stored hash can come from such a password, so false is exact.
pub fn verify_password(password: &str, hash: &str) -> bool {
    fits_bcrypt(password) && bcrypt::verify(password, hash).unwrap_or(false)
}

/// scrypt fingerprint of a normalized backup code under its set's salt (N = 2^cost, r = 8, p = 1, 32 bytes).
pub fn backup_code_fingerprint(salt: &[u8], normalized_code: &str, cost: u8) -> Result<[u8; 32]> {
    if !(1..=SCRYPT_MAX_COST).contains(&cost) {
        bail!("scrypt cost must be between 1 and {SCRYPT_MAX_COST}, got {cost}");
    }
    let params = scrypt::Params::new(cost, 8, 1).map_err(|e| anyhow!("scrypt parameters for cost {cost}: {e}"))?;
    let mut out = [0u8; 32];
    scrypt::scrypt(normalized_code.as_bytes(), salt, &params, &mut out)
        .map_err(|e| anyhow!("scrypt output length: {e}"))?;
    Ok(out)
}

// ---- AES-256-GCM wrap blob: 0x01 ‖ iv(12) ‖ ciphertext ‖ tag(16), no AAD ---------------------------------------

fn aead(key: &Key) -> LessSafeKey {
    LessSafeKey::new(UnboundKey::new(&AES_256_GCM, key).expect("AES-256-GCM takes a 32-byte key"))
}

pub fn seal(key: &Key, plaintext: &[u8]) -> Vec<u8> {
    seal_with_iv(key, random_bytes(), plaintext)
}

fn seal_with_iv(key: &Key, iv: [u8; IV_BYTES], plaintext: &[u8]) -> Vec<u8> {
    let mut sealed = plaintext.to_vec();
    aead(key)
        .seal_in_place_append_tag(Nonce::assume_unique_for_key(iv), Aad::empty(), &mut sealed)
        .expect("AES-256-GCM encryption does not fail for an in-memory buffer");
    let mut blob = Vec::with_capacity(1 + IV_BYTES + sealed.len());
    blob.push(SUITE_AES_256_GCM);
    blob.extend_from_slice(&iv);
    blob.extend_from_slice(&sealed);
    blob
}

pub fn open(key: &Key, blob: &[u8]) -> Result<Vec<u8>> {
    if blob.len() < 1 + IV_BYTES + TAG_BYTES || blob[0] != SUITE_AES_256_GCM {
        bail!(
            "unrecognized ciphertext: {} bytes, suite byte {:?}",
            blob.len(),
            blob.first()
        );
    }
    let iv: [u8; IV_BYTES] = blob[1..1 + IV_BYTES].try_into().expect("slice is 12 bytes");
    let mut sealed = blob[1 + IV_BYTES..].to_vec();
    let plaintext = aead(key)
        .open_in_place(Nonce::assume_unique_for_key(iv), Aad::empty(), &mut sealed)
        .map_err(|_| anyhow!("AES-256-GCM decryption failed: wrong key or damaged ciphertext"))?;
    Ok(plaintext.to_vec())
}

fn key_from(material: Vec<u8>, what: &str) -> Result<Key> {
    let length = material.len();
    material
        .try_into()
        .map_err(|_| anyhow!("{what} must be 32 bytes, got {length}"))
}

// ---- MEK ------------------------------------------------------------------------------------------------------

/// The master encryption key: wraps each org's customer master key and the node's TLS keys. Lives only in
/// memory; the data directory holds nothing of it but a fingerprint.
pub struct Mek {
    key: Key,
    fingerprint: String,
}

impl Mek {
    /// Decodes `IDP_MEK` and pins it to the data directory: the first boot records the fingerprint, a later
    /// boot with another key fails here rather than at the first unwrap.
    pub fn load(base64_mek: &str, fingerprint_file: &Path) -> Result<Mek> {
        let mek = Mek::decode(base64_mek)?;
        mek.pin(fingerprint_file)?;
        Ok(mek)
    }

    fn decode(base64_mek: &str) -> Result<Mek> {
        if base64_mek.trim().is_empty() {
            bail!("IDP_MEK is not set; it must be a base64-encoded 32-byte MEK");
        }
        let bytes = STANDARD
            .decode(base64_mek.trim())
            .map_err(|e| anyhow!("IDP_MEK is not valid base64: {e}"))?;
        let key = key_from(bytes, "IDP_MEK, once decoded,")?;
        Ok(Mek {
            fingerprint: fingerprint(&key),
            key,
        })
    }

    fn pin(&self, file: &Path) -> Result<()> {
        if !file.is_file() {
            if let Some(dir) = file.parent() {
                std::fs::create_dir_all(dir)
                    .with_context(|| format!("cannot create {} for the MEK fingerprint file", dir.display()))?;
            }
            return std::fs::write(file, &self.fingerprint)
                .with_context(|| format!("cannot write MEK fingerprint file {}", file.display()));
        }
        let pinned = std::fs::read_to_string(file)
            .with_context(|| format!("cannot read MEK fingerprint file {}", file.display()))?;
        if pinned.trim() == self.fingerprint {
            return Ok(());
        }
        bail!(
            "IDP_MEK is not the MEK this data was encrypted with: {} is pinned in {}, configured key is {}",
            pinned.trim(),
            file.display(),
            self.fingerprint
        );
    }

    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    /// Whether an escrowed copy (base64) is this key; answers only match or mismatch.
    pub fn is_same_key(&self, base64_mek: &str) -> bool {
        Mek::decode(base64_mek).is_ok_and(|other| ct_eq(other.fingerprint.as_bytes(), self.fingerprint.as_bytes()))
    }

    pub fn wrap(&self, plaintext: &[u8]) -> Vec<u8> {
        seal(&self.key, plaintext)
    }

    pub fn unwrap(&self, blob: &[u8]) -> Result<Vec<u8>> {
        open(&self.key, blob)
    }
}

// ---- per-org key hierarchy: MEK → CUSTOMER_MASTER_KEY → named DEKs ---------------------------------------------

/// The per-org key catalog. `CustomerMasterKey` is the MEK-wrapped root; every other key is wrapped by it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyName {
    CustomerMasterKey,
    SamlSigningKeyEncryptionKey,
    OidcSigningKeyEncryptionKey,
    ScimTokenEncryptionKey,
    ImportKeyEncryptionKey,
    MfaSecretEncryptionKey,
}

impl KeyName {
    pub fn as_str(self) -> &'static str {
        match self {
            KeyName::CustomerMasterKey => "CUSTOMER_MASTER_KEY",
            KeyName::SamlSigningKeyEncryptionKey => "SAML_SIGNING_KEY_ENCRYPTION_KEY",
            KeyName::OidcSigningKeyEncryptionKey => "OIDC_SIGNING_KEY_ENCRYPTION_KEY",
            KeyName::ScimTokenEncryptionKey => "SCIM_TOKEN_ENCRYPTION_KEY",
            KeyName::ImportKeyEncryptionKey => "IMPORT_KEY_ENCRYPTION_KEY",
            KeyName::MfaSecretEncryptionKey => "MFA_SECRET_ENCRYPTION_KEY",
        }
    }

    fn is_root(self) -> bool {
        self == KeyName::CustomerMasterKey
    }
}

/// Ciphertext plus the kid of the key that produced it, so the caller can persist which key was used.
#[derive(Debug, Clone, PartialEq)]
pub struct Sealed {
    pub kid: String,
    pub ciphertext: Vec<u8>,
}

struct WrappedKey {
    kid: String,
    material_ciphertext: Vec<u8>,
    parent_kid: Option<String>,
}

const INSERT_KEY: &str = "INSERT INTO symmetric_cryptographic_key (kid, name, kek_id, material_ciphertext, inserted_at)
    VALUES (?1, ?2, ?3, ?4, ?5)";
const WRAPPED_COLUMNS: &str = "SELECT k.kid, k.material_ciphertext, p.kid AS parent_kid
    FROM symmetric_cryptographic_key k
    LEFT JOIN symmetric_cryptographic_key p ON p.id = k.kek_id";

/// Envelope operations rooted in the MEK, with unwrapped keys cached by kid. A kid is a random UUID, so one
/// cache serves every org.
pub struct Keys {
    mek: Mek,
    by_kid: Mutex<HashMap<String, Key>>,
}

impl Keys {
    pub fn new(mek: Mek) -> Keys {
        Keys {
            mek,
            by_kid: Mutex::new(HashMap::new()),
        }
    }

    pub fn mek(&self) -> &Mek {
        &self.mek
    }

    /// Gives a new org its customer master key; a no-op when it has one.
    pub fn provision_cmk(&self, db: &Connection, now: Ts) -> Result<()> {
        if current(db, KeyName::CustomerMasterKey)?.is_some() {
            return Ok(());
        }
        self.rotate_cmk(db, random_bytes(), now)
    }

    pub fn rotate_cmk(&self, db: &Connection, cmk: Key, now: Ts) -> Result<()> {
        let kid = uuid4();
        db.execute(
            INSERT_KEY,
            params![
                kid,
                KeyName::CustomerMasterKey.as_str(),
                None::<i64>,
                self.mek.wrap(&cmk),
                now
            ],
        )?;
        self.remember(kid, cmk);
        Ok(())
    }

    /// Encrypts under the newest key of that name, creating the key (wrapped by the CMK) on first use.
    pub fn encrypt_under(&self, db: &Connection, name: KeyName, plaintext: &[u8], now: Ts) -> Result<Sealed> {
        let (kid, key) = self.resolve_current(db, name, now)?;
        Ok(Sealed {
            ciphertext: seal(&key, plaintext),
            kid,
        })
    }

    pub fn decrypt_with(&self, db: &Connection, kid: &str, ciphertext: &[u8]) -> Result<Vec<u8>> {
        open(&self.key_for(db, kid)?, ciphertext)
    }

    pub fn cmk_fingerprint(&self, db: &Connection, now: Ts) -> Result<String> {
        Ok(fingerprint(
            &self.resolve_current(db, KeyName::CustomerMasterKey, now)?.1,
        ))
    }

    fn resolve_current(&self, db: &Connection, name: KeyName, now: Ts) -> Result<(String, Key)> {
        if let Some(wrapped) = current(db, name)? {
            let key = self.key_for(db, &wrapped.kid)?;
            return Ok((wrapped.kid, key));
        }
        if name.is_root() {
            bail!("customer master key is not provisioned for this org");
        }
        let (parent_kid, parent) = self.resolve_current(db, KeyName::CustomerMasterKey, now)?;
        let (kid, fresh): (String, Key) = (uuid4(), random_bytes());
        db.execute(
            INSERT_KEY,
            params![
                kid,
                name.as_str(),
                id_for_kid(db, &parent_kid)?,
                seal(&parent, &fresh),
                now
            ],
        )?;
        self.remember(kid.clone(), fresh);
        Ok((kid, fresh))
    }

    fn key_for(&self, db: &Connection, kid: &str) -> Result<Key> {
        if let Some(key) = self.by_kid.lock().expect("key cache lock").get(kid) {
            return Ok(*key);
        }
        let wrapped = by_kid(db, kid)?.ok_or_else(|| {
            anyhow!("no symmetric key row for kid {kid}; ciphertext references a key this org does not have")
        })?;
        let material = match &wrapped.parent_kid {
            None => self.mek.unwrap(&wrapped.material_ciphertext)?,
            Some(parent) => open(&self.key_for(db, parent)?, &wrapped.material_ciphertext)?,
        };
        let key = key_from(material, &format!("symmetric key {kid}"))?;
        self.remember(wrapped.kid, key);
        Ok(key)
    }

    fn remember(&self, kid: String, key: Key) {
        self.by_kid.lock().expect("key cache lock").entry(kid).or_insert(key);
    }
}

fn wrapped_row(row: &rusqlite::Row) -> rusqlite::Result<WrappedKey> {
    Ok(WrappedKey {
        kid: row.get(0)?,
        material_ciphertext: row.get(1)?,
        parent_kid: row.get(2)?,
    })
}

fn current(db: &Connection, name: KeyName) -> Result<Option<WrappedKey>> {
    let sql = format!("{WRAPPED_COLUMNS} WHERE k.name = ?1 ORDER BY k.inserted_at DESC, k.id DESC LIMIT 1");
    Ok(db.query_row(&sql, [name.as_str()], wrapped_row).optional()?)
}

fn by_kid(db: &Connection, kid: &str) -> Result<Option<WrappedKey>> {
    Ok(db
        .query_row(&format!("{WRAPPED_COLUMNS} WHERE k.kid = ?1"), [kid], wrapped_row)
        .optional()?)
}

/// The integer primary key behind a kid, for tables that reference the key row.
pub fn id_for_kid(db: &Connection, kid: &str) -> Result<i64> {
    db.query_row(
        "SELECT id FROM symmetric_cryptographic_key WHERE kid = ?1",
        [kid],
        |r| r.get(0),
    )
    .optional()?
    .ok_or_else(|| anyhow!("no symmetric key row for kid={kid}"))
}

pub fn kid_for_id(db: &Connection, id: i64) -> Result<String> {
    db.query_row("SELECT kid FROM symmetric_cryptographic_key WHERE id = ?1", [id], |r| {
        r.get(0)
    })
    .optional()?
    .ok_or_else(|| anyhow!("no symmetric key row for id={id}"))
}

// ---- HMAC: CSRF token and markers -----------------------------------------------------------------------------

fn hmac_b64(key: &hmac::Key, data: &str) -> String {
    URL_SAFE_NO_PAD.encode(hmac::sign(key, data.as_bytes()))
}

/// The double-submit CSRF token `<uuid>.<base64url HMAC-SHA256 of the uuid>`, keyed by the node secret.
pub struct Csrf {
    key: hmac::Key,
}

impl Csrf {
    pub fn new(secret: &str) -> Csrf {
        Csrf {
            key: hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes()),
        }
    }

    pub fn mint(&self) -> String {
        let id = uuid4();
        format!("{id}.{}", hmac_b64(&self.key, &id))
    }

    pub fn is_valid(&self, token: &str) -> bool {
        match token.split_once('.') {
            Some((data, signature)) if !data.is_empty() && !signature.is_empty() => {
                ct_eq(hmac_b64(&self.key, data).as_bytes(), signature.as_bytes())
            }
            _ => false,
        }
    }

    /// The cookie and the submitted value are the same valid token.
    pub fn matches(&self, cookie: Option<&str>, submitted: Option<&str>) -> bool {
        match (cookie, submitted) {
            (Some(cookie), Some(submitted)) => cookie == submitted && self.is_valid(cookie),
            _ => false,
        }
    }
}

/// Signs short-lived markers (reauthentication stamp, form stamp, delegation choice) with a key drawn at boot:
/// a restart voids them, which only sends the browser through the step again.
pub struct Marker {
    key: hmac::Key,
}

impl Marker {
    pub fn random() -> Marker {
        Marker::with_key(&random_bytes::<32>())
    }

    pub fn with_key(key: &[u8]) -> Marker {
        Marker {
            key: hmac::Key::new(hmac::HMAC_SHA256, key),
        }
    }

    /// base64url HMAC-SHA256 of `domain ‖ data`.
    pub fn sign(&self, domain: &str, data: &str) -> String {
        hmac_b64(&self.key, &format!("{domain}{data}"))
    }

    pub fn is_signature_of(&self, domain: &str, data: &str, presented: &str) -> bool {
        ct_eq(self.sign(domain, data).as_bytes(), presented.as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEV_MEK: &str = "ZGV2LWluc2VjdXJlLW1hc3Rlci1rZXktMDAwMDAwMDA=";
    const DEV_KEY: &Key = b"dev-insecure-master-key-00000000";

    fn unhex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    fn key_db() -> Connection {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE TABLE symmetric_cryptographic_key (id INTEGER PRIMARY KEY AUTOINCREMENT, kid TEXT NOT NULL UNIQUE,
             name TEXT NOT NULL, kek_id INTEGER, material_ciphertext BLOB NOT NULL, inserted_at TEXT NOT NULL)",
        )
        .unwrap();
        db
    }

    #[test]
    fn should_open_a_blob_sealed_by_java() {
        // given: Aes256GcmCipher.encrypt with the dev key and iv 00..0b
        let blob = unhex(
            "01000102030405060708090a0bb5c3f875edaf63e75dcadf17578fe3ed62b332c435151f3c01386b692371c0ff1795f5f468174a750f0c2923b5b0843d",
        );
        // when
        let plaintext = open(DEV_KEY, &blob).unwrap();
        // then
        assert_eq!(plaintext, b"customer master key material 32b");
    }

    #[test]
    fn should_seal_the_blob_java_produces_for_the_same_iv() {
        // given
        let iv: [u8; 12] = unhex("000102030405060708090a0b").try_into().unwrap();
        // when
        let blob = seal_with_iv(DEV_KEY, iv, b"customer master key material 32b");
        // then
        assert_eq!(
            hex(&blob),
            "01000102030405060708090a0bb5c3f875edaf63e75dcadf17578fe3ed62b332c435151f3c01386b692371c0ff1795f5f468174a750f0c2923b5b0843d"
        );
    }

    #[test]
    fn should_refuse_a_tampered_or_foreign_blob() {
        // given
        let mut tampered = seal(DEV_KEY, b"secret");
        *tampered.last_mut().unwrap() ^= 1;
        let mut wrong_suite = seal(DEV_KEY, b"secret");
        wrong_suite[0] = 0x02;
        // when
        let verdicts = [
            open(DEV_KEY, &tampered).is_err(),
            open(DEV_KEY, &wrong_suite).is_err(),
            open(DEV_KEY, &[1, 2, 3]).is_err(),
            open(&[7u8; 32], &seal(DEV_KEY, b"secret")).is_err(),
        ];
        // then
        assert_eq!(verdicts, [true; 4]);
    }

    #[test]
    fn should_pin_the_fingerprint_on_first_boot_and_refuse_another_key_later() {
        // given
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("data/mek-fingerprint");
        let other = STANDARD.encode([9u8; 32]);
        // when
        let first = Mek::load(DEV_MEK, &file).unwrap();
        let again = Mek::load(DEV_MEK, &file);
        let replaced = Mek::load(&other, &file).err().unwrap().to_string();
        // then
        let java = "65:6e:aa:46:3c:c9:bf:47:d5:2a:3e:fe:2a:a5:be:0b:2b:cf:4a:2c:53:c5:6b:92:2f:27:cd:e5:60:33:50:ed";
        assert_eq!(first.fingerprint(), java);
        assert_eq!(std::fs::read_to_string(&file).unwrap(), java);
        assert!(again.is_ok());
        assert!(
            replaced.contains("is not the MEK this data was encrypted with") && replaced.contains(java),
            "{replaced}"
        );
    }

    #[test]
    fn should_refuse_a_missing_malformed_or_short_mek() {
        // given
        let file = tempfile::tempdir().unwrap().path().join("fp");
        // when
        let errors = ["", "not base64!", "c2hvcnQ="].map(|mek| Mek::load(mek, &file).err().unwrap().to_string());
        // then
        assert!(errors[0].contains("is not set"), "{}", errors[0]);
        assert!(errors[1].contains("not valid base64"), "{}", errors[1]);
        assert!(errors[2].contains("must be 32 bytes, got 5"), "{}", errors[2]);
        assert!(!file.exists());
    }

    #[test]
    fn should_compare_an_escrowed_copy_by_fingerprint() {
        // given
        let mek = Mek::decode(DEV_MEK).unwrap();
        // when
        let verdicts = (
            mek.is_same_key(DEV_MEK),
            mek.is_same_key(&STANDARD.encode([9u8; 32])),
            mek.is_same_key("junk"),
        );
        // then
        assert_eq!(verdicts, (true, false, false));
    }

    #[test]
    fn should_wrap_the_cmk_under_the_mek_and_data_keys_under_the_cmk() {
        // given
        let (db, keys, now) = (key_db(), Keys::new(Mek::decode(DEV_MEK).unwrap()), Ts::now());
        keys.provision_cmk(&db, now).unwrap();
        keys.provision_cmk(&db, now).unwrap();
        // when
        let sealed = keys
            .encrypt_under(&db, KeyName::MfaSecretEncryptionKey, b"totp secret", now)
            .unwrap();
        let again = keys
            .encrypt_under(&db, KeyName::MfaSecretEncryptionKey, b"another", now)
            .unwrap();
        // then
        let rows: Vec<(String, Option<i64>)> = db
            .prepare("SELECT name, kek_id FROM symmetric_cryptographic_key ORDER BY id")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(
            rows,
            [
                ("CUSTOMER_MASTER_KEY".to_string(), None),
                ("MFA_SECRET_ENCRYPTION_KEY".to_string(), Some(1))
            ]
        );
        assert_eq!(sealed.kid, again.kid);
        assert_eq!(
            kid_for_id(&db, id_for_kid(&db, &sealed.kid).unwrap()).unwrap(),
            sealed.kid
        );
    }

    #[test]
    fn should_decrypt_after_a_restart_by_walking_the_chain_from_the_database() {
        // given
        let (db, now) = (key_db(), Ts::now());
        let before = Keys::new(Mek::decode(DEV_MEK).unwrap());
        before.provision_cmk(&db, now).unwrap();
        let sealed = before
            .encrypt_under(&db, KeyName::ScimTokenEncryptionKey, b"bearer", now)
            .unwrap();
        // when
        let after = Keys::new(Mek::decode(DEV_MEK).unwrap());
        let plaintext = after.decrypt_with(&db, &sealed.kid, &sealed.ciphertext).unwrap();
        let foreign = Keys::new(Mek::decode(&STANDARD.encode([9u8; 32])).unwrap()).decrypt_with(
            &db,
            &sealed.kid,
            &sealed.ciphertext,
        );
        // then
        assert_eq!(plaintext, b"bearer");
        assert!(foreign.is_err());
        assert_eq!(
            after.cmk_fingerprint(&db, now).unwrap(),
            before.cmk_fingerprint(&db, now).unwrap()
        );
    }

    #[test]
    fn should_keep_old_ciphertext_readable_after_rotating_the_cmk() {
        // given
        let (db, keys) = (key_db(), Keys::new(Mek::decode(DEV_MEK).unwrap()));
        keys.provision_cmk(&db, Ts::parse("2026-01-01T00:00:00Z").unwrap())
            .unwrap();
        let old = keys
            .encrypt_under(&db, KeyName::CustomerMasterKey, b"old", Ts::now())
            .unwrap();
        // when
        keys.rotate_cmk(&db, [5u8; 32], Ts::parse("2026-02-01T00:00:00Z").unwrap())
            .unwrap();
        let new = keys
            .encrypt_under(&db, KeyName::CustomerMasterKey, b"new", Ts::now())
            .unwrap();
        // then
        assert_ne!(old.kid, new.kid);
        assert_eq!(keys.decrypt_with(&db, &old.kid, &old.ciphertext).unwrap(), b"old");
        assert_eq!(open(&[5u8; 32], &new.ciphertext).unwrap(), b"new");
    }

    #[test]
    fn should_refuse_a_data_key_without_a_cmk_and_an_unknown_kid() {
        // given
        let (db, keys) = (key_db(), Keys::new(Mek::decode(DEV_MEK).unwrap()));
        // when
        let no_root = keys
            .encrypt_under(&db, KeyName::OidcSigningKeyEncryptionKey, b"x", Ts::now())
            .err()
            .unwrap()
            .to_string();
        let unknown = keys.decrypt_with(&db, "nope", &[1]).err().unwrap().to_string();
        // then
        assert!(no_root.contains("not provisioned"), "{no_root}");
        assert!(unknown.contains("no symmetric key row for kid nope"), "{unknown}");
    }

    #[test]
    fn should_verify_bcrypt_hashes_written_by_java() {
        // given: BCrypt.withDefaults().hashToString(4, ...)
        let ascii = "$2a$04$IEIq/sqKF7Gx7KwlEXz7JeeaaV9ZZJtimaCp6yVdUC8ZWwAP8Yw3a";
        let utf8 = "$2a$04$p6cwco7vJtdipqaDFgMJ5upgGIagvgcwJ2uVL6wSp9kkvzd397cMm";
        // when
        let verdicts = [
            verify_password("correct horse", ascii),
            verify_password("correct horsf", ascii),
            verify_password("zażółć gęślą jaźń", utf8),
            verify_password("", DUMMY_PASSWORD_HASH),
            verify_password("x", "not a hash"),
        ];
        // then
        assert_eq!(verdicts, [true, false, true, false, false]);
    }

    #[test]
    fn should_hash_as_2a_and_reject_passwords_over_72_bytes() {
        // given
        let long = "a".repeat(73);
        let accented = "ż".repeat(37);
        // when
        let hash = hash_password("correct horse", 4).unwrap();
        // then
        assert!(hash.starts_with("$2a$04$") && hash.len() == 60, "{hash}");
        assert!(verify_password("correct horse", &hash));
        assert!(hash_password(&long, 4).is_err() && hash_password(&accented, 4).is_err());
        assert!(!verify_password(&long, &hash));
        assert!(hash_password(&"a".repeat(72), 4).is_ok());
    }

    #[test]
    fn should_fingerprint_a_backup_code_as_java_scrypt_does() {
        // given: SCrypt.generate("0123ABCD", salt, 1 << 4, 8, 1, 32)
        let salt = unhex("00112233445566778899aabbccddeeff");
        // when
        let fp = backup_code_fingerprint(&salt, "0123ABCD", 4).unwrap();
        // then
        assert_eq!(
            hex(&fp),
            "84ae51d38f345802624fe1df8223c335ab09fefc8542d98e8c6f6c9c8428aec3"
        );
        assert!(
            backup_code_fingerprint(&salt, "0123ABCD", 0).is_err()
                && backup_code_fingerprint(&salt, "0123ABCD", 17).is_err()
        );
    }

    #[test]
    fn should_draw_tokens_and_ids_over_the_java_alphabets() {
        // given
        let in_alphabet = |text: &str, alphabet: &[u8]| text.bytes().all(|b| alphabet.contains(&b));
        // when
        let (token, id, code, nano) = (token(), global_id(), typed_code(TYPED_CODE_LENGTH), nano_id(10));
        // then
        assert!(token.len() == 44 && in_alphabet(&token, TOKEN_ALPHABET), "{token}");
        assert!(id.len() == 22 && in_alphabet(&id, TOKEN_ALPHABET), "{id}");
        assert!(code.len() == 8 && in_alphabet(&code, TYPED_ALPHABET), "{code}");
        assert!(nano.len() == 10 && in_alphabet(&nano, NANO_ALPHABET), "{nano}");
        assert_eq!(
            (TOKEN_ALPHABET.len(), TYPED_ALPHABET.len(), NANO_ALPHABET.len()),
            (57, 32, 64)
        );
        assert_ne!(token, super::token());
    }

    #[test]
    fn should_use_every_symbol_of_the_alphabet() {
        // given
        let mut seen = std::collections::HashSet::new();
        // when
        for _ in 0..200 {
            seen.extend(token().bytes());
        }
        // then
        assert_eq!(seen.len(), 57);
    }

    #[test]
    fn should_fold_mistyped_codes() {
        // given
        let typed = " il0o-ab cd\t";
        // when
        let normalized = normalize_typed_code(typed);
        // then
        assert_eq!(normalized, "1100ABCD");
    }

    #[test]
    fn should_mint_version_4_uuids() {
        // given
        let id = uuid4();
        // when
        let parts: Vec<&str> = id.split('-').collect();
        // then
        assert_eq!(parts.iter().map(|p| p.len()).collect::<Vec<_>>(), [8, 4, 4, 4, 12]);
        assert!(parts[2].starts_with('4') && "89ab".contains(&parts[3][..1]), "{id}");
        assert_eq!(id, id.to_lowercase());
    }

    #[test]
    fn should_hash_tokens_with_sha256() {
        // given
        let token = "23456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkm";
        // when
        let hash = token_hash(token);
        // then
        assert_eq!(
            hex(&hash),
            "6e996252cf23d8fa878c4594301c2cd7a721f69e98be43d9fae85ac254085895"
        );
    }

    #[test]
    fn should_accept_a_csrf_token_minted_by_java_with_the_same_secret() {
        // given: Csrf("csrf-secret").mint() for a fixed uuid
        let csrf = Csrf::new("csrf-secret");
        let java = "123e4567-e89b-42d3-a456-426614174000.kPMNz7n5uQ0s_XJMk6-N-vT9eTo3Ld1QKOM2QsYsHVo";
        // when
        let minted = csrf.mint();
        // then
        assert!(csrf.is_valid(java) && csrf.is_valid(&minted));
        assert!(csrf.matches(Some(java), Some(java)));
        assert!(!Csrf::new("other").is_valid(java));
        for bad in ["", ".", "abc", "abc.", ".abc", &java[..java.len() - 1]] {
            assert!(!csrf.is_valid(bad), "{bad}");
        }
        assert!(
            !csrf.matches(Some(java), Some(&minted))
                && !csrf.matches(None, Some(java))
                && !csrf.matches(Some(java), None)
        );
    }

    #[test]
    fn should_sign_markers_as_java_does_and_keep_domains_apart() {
        // given: ReauthMarker.sign("ra|1700000000") with a zero key
        let marker = Marker::with_key(&[0u8; 32]);
        // when
        let signature = marker.sign(DOMAIN_REAUTH, "1700000000");
        // then
        assert_eq!(signature, "Ps02E7JWMp2wWieq5SabkvJfElr65gVbkAe3YzB8ERE");
        assert!(marker.is_signature_of(DOMAIN_REAUTH, "1700000000", &signature));
        assert!(!marker.is_signature_of(DOMAIN_FRESH_FORM, "1700000000", &signature));
        assert!(!Marker::random().is_signature_of(DOMAIN_REAUTH, "1700000000", &signature));
    }

    #[test]
    fn should_compare_in_constant_time_semantics() {
        // given
        let (a, b, shorter) = (b"same-value".as_slice(), b"same-valuf".as_slice(), b"same".as_slice());
        // when
        let verdicts = (ct_eq(a, a), ct_eq(a, b), ct_eq(a, shorter));
        // then
        assert_eq!(verdicts, (true, false, false));
    }
}

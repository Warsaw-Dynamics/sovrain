// The vault's cryptography. Every blob starts with a 4-byte ASCII format tag naming its algorithm and byte
// layout; readers refuse a tag they do not know. Secrets only ever pass through HMAC, HKDF, AES-GCM or the
// KEM: a bare hash is used for public data alone (fingerprints), so SHA-256 length extension never applies.

import { ed25519, hkdf, hmac, ml_dsa65, sha256, xwing } from './vendor.js';
import { commitmentMessage, signingKeyFingerprintData } from './bound.js';

const encoder = new TextEncoder();

export const FORMAT = Object.freeze({
    /** AES-256-GCM: tag ‖ 12-byte nonce ‖ ciphertext ‖ 16-byte GCM tag. */
    AES_GCM: 'AG01',
    /** X-Wing (X25519 + ML-KEM-768) to AES-256-GCM: tag ‖ 1120-byte KEM ciphertext ‖ nonce ‖ ciphertext ‖ GCM tag. */
    XWING_ENVELOPE: 'XW01',
    /** Ed25519 then ML-DSA-65 over the same message: tag ‖ 64 ‖ 3309 bytes. Both must verify. */
    HYBRID_SIGNATURE: 'SG01',
    /** tag ‖ 32-byte Ed25519 key ‖ 1952-byte ML-DSA-65 key. */
    SIGNING_PUBLIC_KEY: 'SK01',
    /** tag ‖ 1216-byte X-Wing key. */
    ENCRYPTION_PUBLIC_KEY: 'EK01',
    /** HMAC-SHA-256 keyed with an entry version key: tag ‖ 32 bytes. */
    KEY_COMMITMENT: 'M001',
    /** AES-256-GCM in 1 MiB chunks for blobs: tag ‖ per chunk (12-byte nonce ‖ ciphertext ‖ 16-byte GCM tag). */
    CHUNKED_AES_GCM: 'AB01',
});

const TAG_LENGTH = 4;
const NONCE_LENGTH = 12;
const KEY_LENGTH = 32;
const ED25519_SIGNATURE = 64;
const ML_DSA_65_SIGNATURE = 3309;
const ED25519_PUBLIC_KEY = 32;
const ML_DSA_65_PUBLIC_KEY = 1952;
const XWING_CIPHERTEXT = 1120;
const XWING_PUBLIC_KEY = 1216;

// HKDF info labels: each derived key has its own, so no two derivations can ever produce the same key.
const INFO = Object.freeze({
    ED25519: encoder.encode('idp.vault.v1.signing_seed.ed25519'),
    ML_DSA_65: encoder.encode('idp.vault.v1.signing_seed.ml_dsa_65'),
    PASSWORD: encoder.encode('idp.vault.v1.password_kek'),
    RECOVERY: encoder.encode('idp.vault.v1.recovery_kek'),
    PASSKEY: encoder.encode('idp.vault.v1.passkey_kek'),
});

export const PASSWORD_KDF = Object.freeze({ algorithm: 'argon2id', memoryKiB: 65536, iterations: 3, parallelism: 1 });

// ---------------------------------------------------------------------------------------------------- bytes

export function randomBytes(length) {
    return crypto.getRandomValues(new Uint8Array(length));
}

export function concat(...parts) {
    const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
    let offset = 0;
    for (const part of parts) {
        out.set(part, offset);
        offset += part.length;
    }
    return out;
}

export function equalBytes(a, b) {
    if (a.length !== b.length) {
        return false;
    }
    let diff = 0;
    for (let i = 0; i < a.length; i++) {
        diff |= a[i] ^ b[i];
    }
    return diff === 0;
}

export function toHex(bytes) {
    return Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
}

export function fromHex(text) {
    if (!/^([0-9a-f]{2})*$/.test(text)) {
        throw new TypeError(`not lowercase hex of whole bytes: ${text.slice(0, 16)}`);
    }
    return Uint8Array.from(text.match(/../g) ?? [], h => parseInt(h, 16));
}

export function toBase64Url(bytes) {
    return btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function fromBase64Url(text) {
    const binary = atob(text.replace(/-/g, '+').replace(/_/g, '/'));
    return Uint8Array.from(binary, c => c.charCodeAt(0));
}

function tagBytes(format) {
    return encoder.encode(format);
}

/** The format tag of a blob, or throws if the blob is too short to have one. */
export function formatOf(blob) {
    if (!(blob instanceof Uint8Array) || blob.length < TAG_LENGTH) {
        throw new TypeError('blob has no format tag');
    }
    return String.fromCharCode(...blob.subarray(0, TAG_LENGTH));
}

function expectFormat(blob, format) {
    const actual = formatOf(blob);
    if (actual !== format) {
        throw new Error(`expected a ${format} blob, got ${actual}`);
    }
    return blob.subarray(TAG_LENGTH);
}

// ---------------------------------------------------------------------------------------------- identifiers

const GLOBAL_ID_ALPHABET = '23456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const GLOBAL_ID_LENGTH = 22;

/** RandomFormats.createGlobalId in the browser: 22 uniform symbols of 57, over 128 bits. */
export function createGlobalId() {
    const limit = 256 - (256 % GLOBAL_ID_ALPHABET.length);
    let id = '';
    while (id.length < GLOBAL_ID_LENGTH) {
        for (const b of randomBytes(GLOBAL_ID_LENGTH)) {
            if (b < limit && id.length < GLOBAL_ID_LENGTH) {
                id += GLOBAL_ID_ALPHABET[b % GLOBAL_ID_ALPHABET.length];
            }
        }
    }
    return id;
}

// ------------------------------------------------------------------------------------------------- AES-GCM

async function aesKey(key) {
    if (key instanceof Uint8Array) {
        if (key.length !== KEY_LENGTH) {
            throw new TypeError(`AES-256 key must be ${KEY_LENGTH} bytes, got ${key.length}`);
        }
        return crypto.subtle.importKey('raw', key, 'AES-GCM', false, ['encrypt', 'decrypt']);
    }
    return key;
}

/** Encrypts under a 32-byte key or a non-extractable WebCrypto AES-GCM key; aad is bound data bytes. */
export async function seal(key, aad, plaintext) {
    const nonce = randomBytes(NONCE_LENGTH);
    const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce, additionalData: aad },
        await aesKey(key), plaintext);
    return concat(tagBytes(FORMAT.AES_GCM), nonce, new Uint8Array(ciphertext));
}

/** Decrypts a seal() blob; throws when the key, the aad or the blob is wrong. */
export async function open(key, aad, blob) {
    const body = expectFormat(blob, FORMAT.AES_GCM);
    const plaintext = await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: body.subarray(0, NONCE_LENGTH), additionalData: aad },
        await aesKey(key), body.subarray(NONCE_LENGTH));
    return new Uint8Array(plaintext);
}

// ----------------------------------------------------------------------------------------- signing (hybrid)

function signingKeysFromSeed(seed) {
    const ed = hkdf(sha256, seed, undefined, INFO.ED25519, KEY_LENGTH);
    const dsa = ml_dsa65.keygen(hkdf(sha256, seed, undefined, INFO.ML_DSA_65, KEY_LENGTH));
    return { ed, dsaSecret: dsa.secretKey, dsaPublic: dsa.publicKey };
}

/** The SK01 public key a 32-byte signing seed stands for. */
export function signingPublicKey(seed) {
    const keys = signingKeysFromSeed(seed);
    return concat(tagBytes(FORMAT.SIGNING_PUBLIC_KEY), ed25519.getPublicKey(keys.ed), keys.dsaPublic);
}

/** Signs bound data bytes with both halves of the seed's key. */
export function sign(seed, message) {
    const keys = signingKeysFromSeed(seed);
    return concat(tagBytes(FORMAT.HYBRID_SIGNATURE), ed25519.sign(message, keys.ed),
        ml_dsa65.sign(message, keys.dsaSecret));
}

/** True only when both the Ed25519 and the ML-DSA-65 signature verify under the SK01 public key. */
export function verify(publicKey, message, signature) {
    const key = expectFormat(publicKey, FORMAT.SIGNING_PUBLIC_KEY);
    const sig = expectFormat(signature, FORMAT.HYBRID_SIGNATURE);
    if (key.length !== ED25519_PUBLIC_KEY + ML_DSA_65_PUBLIC_KEY
            || sig.length !== ED25519_SIGNATURE + ML_DSA_65_SIGNATURE) {
        return false;
    }
    const edOk = ed25519.verify(sig.subarray(0, ED25519_SIGNATURE), message, key.subarray(0, ED25519_PUBLIC_KEY));
    const dsaOk = ml_dsa65.verify(sig.subarray(ED25519_SIGNATURE), message, key.subarray(ED25519_PUBLIC_KEY));
    return edOk && dsaOk;
}

/** 64 hex of SHA-256 over the fingerprint array; compared in full, never stored. */
export function fingerprint(ownerExternalId, publicKey) {
    return toHex(sha256(signingKeyFingerprintData({ ownerExternalId, publicKey })));
}

/** Lowercase hex with spaces, dashes and case ignored, for comparing a pasted fingerprint. */
export function normalizeFingerprint(text) {
    return text.replace(/[\s-]+/g, '').toLowerCase();
}

// -------------------------------------------------------------------------------------- encryption (X-Wing)

/** The EK01 public key a 32-byte encryption seed stands for; the seed is the X-Wing secret key itself. */
export function encryptionPublicKey(seed) {
    return concat(tagBytes(FORMAT.ENCRYPTION_PUBLIC_KEY), xwing.getPublicKey(seed));
}

/** Encrypts plaintext to an EK01 key; aad is bound data bytes. */
export async function envelope(publicKey, aad, plaintext) {
    const key = expectFormat(publicKey, FORMAT.ENCRYPTION_PUBLIC_KEY);
    if (key.length !== XWING_PUBLIC_KEY) {
        throw new Error(`X-Wing public key must be ${XWING_PUBLIC_KEY} bytes, got ${key.length}`);
    }
    const { cipherText, sharedSecret } = xwing.encapsulate(key);
    const sealed = expectFormat(await seal(sharedSecret, aad, plaintext), FORMAT.AES_GCM);
    return concat(tagBytes(FORMAT.XWING_ENVELOPE), cipherText, sealed);
}

/** Opens an envelope() blob with the recipient's encryption seed. */
export async function openEnvelope(seed, aad, blob) {
    const body = expectFormat(blob, FORMAT.XWING_ENVELOPE);
    const sharedSecret = xwing.decapsulate(body.subarray(0, XWING_CIPHERTEXT), seed);
    return open(sharedSecret, aad, concat(tagBytes(FORMAT.AES_GCM), body.subarray(XWING_CIPHERTEXT)));
}

// ------------------------------------------------------------------------------------------ key commitment

/** M001: commits a version key, so a ciphertext cannot be opened under two keys to two plaintexts. */
export function commitment(versionKey) {
    return concat(tagBytes(FORMAT.KEY_COMMITMENT), hmac(sha256, versionKey, commitmentMessage()));
}

export function isCommittedTo(versionKey, blob) {
    return formatOf(blob) === FORMAT.KEY_COMMITMENT && equalBytes(commitment(versionKey), blob);
}

// -------------------------------------------------------------------------------- key encryption keys (KEKs)

export function newKey() {
    return randomBytes(KEY_LENGTH);
}

/** The JSON stored in wrapping_kdf_params for a new password wrap. */
export function newPasswordKdfParams() {
    return { ...PASSWORD_KDF, salt: toBase64Url(randomBytes(16)) };
}

/** Argon2id from hash-wasm, loaded as a classic script by the page (globalThis.hashwasm). */
export async function passwordKek(password, params, argon2id = globalThis.hashwasm.argon2id) {
    if (params.algorithm !== PASSWORD_KDF.algorithm) {
        throw new Error(`unknown password KDF ${params.algorithm}`);
    }
    const stretched = await argon2id({
        password: encoder.encode(password.normalize('NFC')),
        salt: fromBase64Url(params.salt),
        parallelism: params.parallelism,
        iterations: params.iterations,
        memorySize: params.memoryKiB,
        hashLength: KEY_LENGTH,
        outputType: 'binary',
    });
    return hkdf(sha256, stretched, undefined, INFO.PASSWORD, KEY_LENGTH);
}

export function recoveryKek(recoveryKey) {
    return hkdf(sha256, recoveryKey, undefined, INFO.RECOVERY, KEY_LENGTH);
}

// ---------------------------------------------------------------------------------------- vault password check

// A port of keel's StructuralPatternAnalysis.looksRandom80BitToken. It refuses gross patterns (constant, sequential
// or short repeating text), not weak choices: a password that passes is not thereby strong.
export const MIN_VAULT_PASSWORD = 14;
const MIN_DISTINCT_80_BIT_TOKEN = 7;
const DERIVATIVE_LEVELS = 3;

/**
 * Whether text of at least 14 characters is free of gross structural patterns: its UTF-8 bytes and their first
 * two circular differences each hold at least 7 distinct values. Throws RangeError for shorter text.
 */
export function looksRandom80BitToken(text) {
    if (text.length < MIN_VAULT_PASSWORD) {
        throw new RangeError(`the check needs at least ${MIN_VAULT_PASSWORD} characters, got ${text.length}`);
    }
    let level = new TextEncoder().encode(text);
    for (let d = 0; d < DERIVATIVE_LEVELS; d++) {
        if (new Set(level).size < MIN_DISTINCT_80_BIT_TOKEN) {
            return false;
        }
        const previous = level;
        level = previous.map((b, i) => previous[(i + 1) % previous.length] - b);
    }
    return true;
}

export function passkeyKek(prfOutput) {
    return hkdf(sha256, prfOutput, undefined, INFO.PASSKEY, KEY_LENGTH);
}

// -------------------------------------------------------------------------------------------- recovery key

const RECOVERY_ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';

/** 32 bytes as 52 Crockford base32 symbols in groups of four, for writing down. */
export function formatRecoveryKey(bytes) {
    let bits = 0;
    let value = 0;
    let out = '';
    for (const b of bytes) {
        value = (value << 8) | b;
        bits += 8;
        while (bits >= 5) {
            out += RECOVERY_ALPHABET[(value >>> (bits - 5)) & 31];
            bits -= 5;
        }
    }
    if (bits > 0) {
        out += RECOVERY_ALPHABET[(value << (5 - bits)) & 31];
    }
    return out.match(/.{1,4}/g).join('-');
}

/** Reads a typed recovery key back, forgiving case, spaces, dashes and the confusable I, L and O. */
export function parseRecoveryKey(text) {
    const symbols = text.replace(/[\s-]+/g, '').toUpperCase().replace(/[IL]/g, '1').replace(/O/g, '0');
    if (symbols.length !== 52 || [...symbols].some(c => !RECOVERY_ALPHABET.includes(c))) {
        throw new Error('A recovery key has 52 letters and digits.');
    }
    const out = new Uint8Array(KEY_LENGTH);
    let bits = 0;
    let value = 0;
    let index = 0;
    for (const c of symbols) {
        value = (value << 5) | RECOVERY_ALPHABET.indexOf(c);
        bits += 5;
        if (bits >= 8 && index < KEY_LENGTH) {
            out[index++] = (value >>> (bits - 8)) & 255;
            bits -= 8;
        }
    }
    return out;
}

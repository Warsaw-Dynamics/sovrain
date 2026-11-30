// Bound data: the deterministic CBOR arrays that AEAD associated data, signatures, MACs and fingerprints
// are computed over, one builder per signed or bound message. The server's vault module rebuilds the
// .message arrays and both sides must produce identical bytes, which shared test vectors pin down.
//
// Only RFC 8949 §4.2.1 core deterministic encoding of tstr, bstr, uint, bool and null in definite-length arrays.
// Tags are frozen constants: a new layout gets a new tag, a renamed column keeps the old one. A .plaintext box
// carries no tag: only the AAD it is sealed under can open it, and that AAD already names the layout.

import { cborDecode, cborEncode } from './vendor.js';

export const TAG = Object.freeze({
    MEK_WRAP_AAD: 'vault_user_mek_wrap.wrapped_key.aad',
    SIGNING_SEED_AAD: 'vault_user_signing_key_seed.wrapped_key_seed.aad',
    ENCRYPTION_SEED_AAD: 'vault_user_encryption_key_seed.wrapped_key_seed.aad',
    SIGNING_KEY_FINGERPRINT: 'vault_user_signing_public_key.fingerprint',
    ENCRYPTION_KEY_MESSAGE: 'vault_user_encryption_public_key.owner_signature.message',
    TRUSTED_PEER_MESSAGE: 'vault_user_trusted_peer.owner_signature.message',
    VERSION_KEY_WRAP_AAD: 'vault_entry_version_key.entry_version_key_wrap.aad',
    COMMITMENT_MESSAGE: 'vault_entry_version.entry_version_key_commitment.message',
    INDEX_AAD: 'vault_entry_version.encrypted_index.aad',
    INDEX_MESSAGE: 'vault_entry_version.encrypted_index_creator_signature.message',
    BODY_AAD: 'vault_entry_version.encrypted_body.aad',
    BODY_MESSAGE: 'vault_entry_version.encrypted_body_creator_signature.message',
    ACCESS_MESSAGE: 'vault_entry_access.author_signature.message',
    SHARE_MESSAGE: 'vault_entry_version_share.sharer_signature.message',
    ENVELOPE_AAD: 'vault_entry_version_share_envelope.wrapped_entry_version_key.aad',
    BLOB_CHUNK_AAD: 'vault_blob.chunk.aad',
    FOLDER_LAYOUT_AAD: 'vault_user_folder_layout.encrypted_layout.aad',
});

export const WRAPPING_TYPES = Object.freeze(['password', 'passkey', 'device', 'recovery']);
export const ACCESS_LEVELS = Object.freeze(['none', 'read', 'write', 'manage']);
export const GRANTEE_TYPES = Object.freeze(['group', 'user']);

function tstr(value, name) {
    if (typeof value !== 'string') {
        throw new TypeError(`${name} must be a string, got ${typeof value}`);
    }
    return value;
}

function bstr(value, name) {
    if (!(value instanceof Uint8Array)) {
        throw new TypeError(`${name} must be a Uint8Array, got ${value?.constructor?.name ?? typeof value}`);
    }
    return value;
}

// Epoch milliseconds take the 8-byte head; a float would encode as a CBOR float and break every signature.
function uint(value, name) {
    if (!Number.isSafeInteger(value) || value < 0) {
        throw new TypeError(`${name} must be a non-negative safe integer, got ${value}`);
    }
    return value;
}

function bool(value, name) {
    if (typeof value !== 'boolean') {
        throw new TypeError(`${name} must be a boolean, got ${typeof value}`);
    }
    return value;
}

function choice(value, allowed, name) {
    if (!allowed.includes(value)) {
        throw new TypeError(`${name} must be one of ${allowed.join(', ')}, got ${value}`);
    }
    return value;
}

function encode(items) {
    return cborEncode(items, { cde: true });
}

export function mekWrapAad({ ownerExternalId, ownerMekId, wrappingType, wrapperRef, insertedAt }) {
    return encode([TAG.MEK_WRAP_AAD, tstr(ownerExternalId, 'ownerExternalId'), tstr(ownerMekId, 'ownerMekId'),
        choice(wrappingType, WRAPPING_TYPES, 'wrappingType'),
        wrapperRef === null ? null : tstr(wrapperRef, 'wrapperRef'), uint(insertedAt, 'insertedAt')]);
}

export function signingSeedAad({ ownerExternalId, keyId }) {
    return encode([TAG.SIGNING_SEED_AAD, tstr(ownerExternalId, 'ownerExternalId'), tstr(keyId, 'keyId')]);
}

export function encryptionSeedAad({ ownerExternalId, keyId }) {
    return encode([TAG.ENCRYPTION_SEED_AAD, tstr(ownerExternalId, 'ownerExternalId'), tstr(keyId, 'keyId')]);
}

export function signingKeyFingerprintData({ ownerExternalId, publicKey }) {
    return encode([TAG.SIGNING_KEY_FINGERPRINT, tstr(ownerExternalId, 'ownerExternalId'),
        bstr(publicKey, 'publicKey')]);
}

export function encryptionKeyMessage({ ownerExternalId, keyId, publicKey, insertedAt }) {
    return encode([TAG.ENCRYPTION_KEY_MESSAGE, tstr(ownerExternalId, 'ownerExternalId'), tstr(keyId, 'keyId'),
        bstr(publicKey, 'publicKey'), uint(insertedAt, 'insertedAt')]);
}

export function trustedPeerMessage({ ownerExternalId, peerExternalId, peerSigningKeyId, peerPublicKey, insertedAt }) {
    return encode([TAG.TRUSTED_PEER_MESSAGE, tstr(ownerExternalId, 'ownerExternalId'),
        tstr(peerExternalId, 'peerExternalId'), tstr(peerSigningKeyId, 'peerSigningKeyId'),
        bstr(peerPublicKey, 'peerPublicKey'), uint(insertedAt, 'insertedAt')]);
}

export function versionKeyWrapAad({ ownerExternalId, entryId, entryVersionNumber }) {
    return encode([TAG.VERSION_KEY_WRAP_AAD, tstr(ownerExternalId, 'ownerExternalId'), tstr(entryId, 'entryId'),
        uint(entryVersionNumber, 'entryVersionNumber')]);
}

/** What a version key wrap seals: the key, its creator, and whether this account trusted them when storing it. */
export function versionKeyWrapPlaintext({ versionKey, creatorSigningKeyId, creatorExternalId, creatorVerified }) {
    return encode([bstr(versionKey, 'versionKey'), tstr(creatorSigningKeyId, 'creatorSigningKeyId'),
        tstr(creatorExternalId, 'creatorExternalId'), bool(creatorVerified, 'creatorVerified')]);
}

/** The inverse of versionKeyWrapPlaintext; any other shape or a non-deterministic encoding is refused. */
export function readVersionKeyWrapPlaintext(bytes) {
    const items = cborDecode(bytes);
    if (!Array.isArray(items) || items.length !== 4) {
        throw new TypeError('a version key wrap must hold a 4-item array');
    }
    const [versionKey, creatorSigningKeyId, creatorExternalId, creatorVerified] = items;
    const fields = { versionKey, creatorSigningKeyId, creatorExternalId, creatorVerified };
    const again = versionKeyWrapPlaintext(fields);
    if (again.length !== bytes.length || again.some((b, i) => b !== bytes[i])) {
        throw new TypeError('a version key wrap must be deterministically encoded');
    }
    return fields;
}

export function commitmentMessage() {
    return encode([TAG.COMMITMENT_MESSAGE]);
}

export function indexAad({ entryId, versionNumber }) {
    return encode([TAG.INDEX_AAD, tstr(entryId, 'entryId'), uint(versionNumber, 'versionNumber')]);
}

export function indexMessage({ entryId, versionNumber, insertedAt, commitment, encryptedIndex }) {
    return encode([TAG.INDEX_MESSAGE, tstr(entryId, 'entryId'), uint(versionNumber, 'versionNumber'),
        uint(insertedAt, 'insertedAt'), bstr(commitment, 'commitment'),
        bstr(encryptedIndex, 'encryptedIndex')]);
}

export function bodyAad({ entryId, versionNumber }) {
    return encode([TAG.BODY_AAD, tstr(entryId, 'entryId'), uint(versionNumber, 'versionNumber')]);
}

/** encryptedBody is null for an archived version. */
export function bodyMessage({ entryId, versionNumber, insertedAt, commitment, encryptedBody }) {
    return encode([TAG.BODY_MESSAGE, tstr(entryId, 'entryId'), uint(versionNumber, 'versionNumber'),
        uint(insertedAt, 'insertedAt'), bstr(commitment, 'commitment'),
        encryptedBody === null ? null : bstr(encryptedBody, 'encryptedBody')]);
}

export function accessMessage({ entryId, granteeType, granteeExternalId, accessLevel, insertedAt }) {
    return encode([TAG.ACCESS_MESSAGE, tstr(entryId, 'entryId'), choice(granteeType, GRANTEE_TYPES, 'granteeType'),
        tstr(granteeExternalId, 'granteeExternalId'), choice(accessLevel, ACCESS_LEVELS, 'accessLevel'),
        uint(insertedAt, 'insertedAt')]);
}

export function shareMessage({ shareId, entryId, entryVersionNumber, recipientExternalId,
                                 recipientEncryptionKeyId, insertedAt }) {
    return encode([TAG.SHARE_MESSAGE, tstr(shareId, 'shareId'), tstr(entryId, 'entryId'),
        uint(entryVersionNumber, 'entryVersionNumber'), tstr(recipientExternalId, 'recipientExternalId'),
        tstr(recipientEncryptionKeyId, 'recipientEncryptionKeyId'), uint(insertedAt, 'insertedAt')]);
}

export function envelopeAad({ entryId, versionNumber, recipientExternalId }) {
    return encode([TAG.ENVELOPE_AAD, tstr(entryId, 'entryId'), uint(versionNumber, 'versionNumber'),
        tstr(recipientExternalId, 'recipientExternalId')]);
}

/** A blob chunk's AAD: its position and whether it is the last, so chunks cannot be reordered or the blob cut short. */
export function folderLayoutAad({ ownerExternalId, ownerMekId, revisionNumber }) {
    return encode([TAG.FOLDER_LAYOUT_AAD, tstr(ownerExternalId, 'ownerExternalId'), tstr(ownerMekId, 'ownerMekId'),
        uint(revisionNumber, 'revisionNumber')]);
}

export function blobChunkAad({ index, final }) {
    return encode([TAG.BLOB_CHUNK_AAD, uint(index, 'index'), bool(final, 'final')]);
}

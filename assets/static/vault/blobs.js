// Blob encryption (C13): each attachment, icon and long note has its own random key and is sealed in 1 MiB chunks,
// each with its own nonce and its position and a final flag in the AAD. The blob is named by the SHA-256 of the
// whole ciphertext, which the signed body (or the index, for the icon) records; a reader checks it on download.

import * as api from './api.js';
import { blobChunkAad } from './bound.js';
import { concat, equalBytes, FORMAT, randomBytes, toHex } from './crypto.js';
import { sha256 } from './vendor.js';

export const CHUNK = 1024 * 1024;
const TAG = new TextEncoder().encode(FORMAT.CHUNKED_AES_GCM);
const NONCE = 12;
const GCM_TAG = 16;

/** Plaintext limits by kind; the reader fetches at most the limit plus the ciphertext overhead. */
export const LIMITS = Object.freeze({ attachment: 8 * 1024 * 1024, longText: 256 * 1024, icon: 16 * 1024 });

export function ciphertextLimit(plaintextLimit) {
    return TAG.length + Math.max(1, Math.ceil(plaintextLimit / CHUNK)) * (NONCE + GCM_TAG) + plaintextLimit;
}

async function aesKey(key, usage) {
    return crypto.subtle.importKey('raw', key, 'AES-GCM', false, [usage]);
}

/** {ciphertext, blobSha256, key, size}: plaintext sealed under a fresh key. */
export async function sealBlob(plaintext) {
    const key = randomBytes(32);
    const cryptoKey = await aesKey(key, 'encrypt');
    const count = Math.max(1, Math.ceil(plaintext.length / CHUNK));
    const parts = [TAG];
    for (let index = 0; index < count; index++) {
        const chunk = plaintext.subarray(index * CHUNK, (index + 1) * CHUNK);
        const nonce = randomBytes(NONCE);
        const sealed = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce,
            additionalData: blobChunkAad({ index, final: index === count - 1 }) }, cryptoKey, chunk);
        parts.push(nonce, new Uint8Array(sealed));
    }
    const ciphertext = concat(...parts);
    return { ciphertext, blobSha256: sha256(ciphertext), key, size: plaintext.length };
}

/** The plaintext of a blob whose bytes must hash to blobSha256; throws on any mismatch or a cut or reordered blob. */
export async function openBlob(ciphertext, { blobSha256, key }) {
    if (!equalBytes(sha256(ciphertext), blobSha256)) {
        throw new Error('The file does not match the hash its entry records.');
    }
    if (ciphertext.length < TAG.length || !equalBytes(ciphertext.subarray(0, TAG.length), TAG)) {
        throw new Error('The file is not in a format this client reads.');
    }
    const cryptoKey = await aesKey(key, 'decrypt');
    const parts = [];
    let offset = TAG.length;
    for (let index = 0; offset < ciphertext.length || index === 0; index++) {
        const length = Math.min(CHUNK + NONCE + GCM_TAG, ciphertext.length - offset);
        if (length < NONCE + GCM_TAG) {
            throw new Error('The file is cut short.');
        }
        const final = offset + length === ciphertext.length;
        const nonce = ciphertext.subarray(offset, offset + NONCE);
        const body = ciphertext.subarray(offset + NONCE, offset + length);
        try {
            parts.push(new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: nonce,
                additionalData: blobChunkAad({ index, final }) }, cryptoKey, body)));
        } catch {
            throw new Error('The file does not decrypt: it was changed, cut short or reordered.');
        }
        offset += length;
    }
    return concat(...parts);
}

/** Uploads a sealed blob; a blob already stored is not sent again by the server's own check. */
export async function upload(sealed) {
    await api.uploadBlob(toHex(sealed.blobSha256), sealed.ciphertext);
}

/** Downloads and opens a referenced blob of a kind, fetching no more than that kind allows. */
export async function fetchBlob(reference, kind) {
    const ciphertext = await api.downloadBlob(toHex(reference.blobSha256), ciphertextLimit(LIMITS[kind]));
    return openBlob(ciphertext, reference);
}

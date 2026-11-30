// The vault API: CBOR both ways, the session cookie and the CSRF header like every other page. Errors come back
// as JSON {message} with a status that says what kind (see VaultApiExceptionAdvice).

import { cborDecode, cborEncode } from './vendor.js';

const BASE = '/vault/api';
const CBOR = 'application/cbor';

export class VaultApiError extends Error {
    constructor(status, message) {
        super(message);
        this.status = status;
    }
}

function csrfToken() {
    const cookie = document.cookie.split('; ').find(c => c.startsWith('idp_csrf='));
    return cookie ? decodeURIComponent(cookie.slice('idp_csrf='.length)) : '';
}

async function failure(response) {
    let message = `${response.status} ${response.statusText}`;
    try {
        message = (await response.json()).message ?? message;
    } catch {
        // not JSON: an error page from somewhere in front of the vault
    }
    return new VaultApiError(response.status, message);
}

async function decode(response) {
    if (!response.ok) {
        throw await failure(response);
    }
    const bytes = new Uint8Array(await response.arrayBuffer());
    return bytes.length === 0 ? null : cborDecode(bytes);
}

export async function get(path, params = {}) {
    const query = new URLSearchParams(params).toString();
    const response = await fetch(`${BASE}${path}${query ? '?' + query : ''}`, {
        headers: { Accept: CBOR },
        credentials: 'same-origin',
    });
    return decode(response);
}

export async function post(path, body) {
    const response = await fetch(`${BASE}${path}`, {
        method: 'POST',
        headers: { 'Content-Type': CBOR, Accept: CBOR, 'X-CSRF-Token': csrfToken() },
        credentials: 'same-origin',
        body: cborEncode(body),
    });
    return decode(response);
}

/** Uploads an encrypted blob under its hash; the server refuses bytes that do not hash to it. */
export async function uploadBlob(sha256Hex, bytes) {
    const response = await fetch(`${BASE}/blobs/upload?sha256=${sha256Hex}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/octet-stream', 'X-CSRF-Token': csrfToken() },
        credentials: 'same-origin',
        body: bytes,
    });
    if (!response.ok) {
        throw await failure(response);
    }
}

/**
 * The bytes of a blob, at most cap of them: the download is aborted as soon as more arrive or the length the
 * server states is over it, so a writer who stored an oversized blob costs a reader no more than the cap.
 */
export async function downloadBlob(sha256Hex, cap) {
    const controller = new AbortController();
    const response = await fetch(`${BASE}/blobs/download?sha256=${sha256Hex}`, { credentials: 'same-origin',
        signal: controller.signal });
    if (!response.ok) {
        throw await failure(response);
    }
    if (Number(response.headers.get('Content-Length') ?? 0) > cap) {
        controller.abort();
        throw new VaultApiError(413, `The file is larger than its kind allows (${cap} bytes).`);
    }
    const reader = response.body.getReader();
    const parts = [];
    let total = 0;
    for (;;) {
        const { done, value } = await reader.read();
        if (done) {
            break;
        }
        total += value.length;
        if (total > cap) {
            controller.abort();
            throw new VaultApiError(413, `The file is larger than its kind allows (${cap} bytes).`);
        }
        parts.push(value);
    }
    const out = new Uint8Array(total);
    let offset = 0;
    for (const part of parts) {
        out.set(part, offset);
        offset += part.length;
    }
    return out;
}

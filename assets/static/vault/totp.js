// The `totp` display type: the stored `otpauth://totp/?secret=…` URI without a label, the current code (RFC 6238,
// through WebCrypto HMAC), and the full URI with the label from the linked fields, for a QR code or copying.

import { parseMailbox } from './masking.js';

const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const ALGORITHMS = { SHA1: 'SHA-1', SHA256: 'SHA-256', SHA512: 'SHA-512' };
const DEFAULTS = { digits: 6, period: 30, algorithm: 'SHA1' };
export const QR_CAPACITY = 2331;
export const QR_DENSE = 500;

// Separators and padding that people and some services put in a seed ("JBSW-Y3DP ...="); strict Base32 readers refuse them.
function bareBase32(text) {
    return text.toUpperCase().replace(/[\s=-]/g, '');
}

function decodeBase32(text) {
    const symbols = bareBase32(text);
    let bits = 0;
    let value = 0;
    const out = [];
    for (const c of symbols) {
        const index = BASE32.indexOf(c);
        if (index < 0) {
            throw new Error('The seed has a character that is not base32 (A to Z and 2 to 7).');
        }
        value = (value << 5) | index;
        bits += 5;
        if (bits >= 8) {
            out.push((value >>> (bits - 8)) & 255);
            bits -= 8;
        }
    }
    return Uint8Array.from(out);
}

/**
 * What a person typed or scanned: a base32 seed or an otpauth URI. Returns {stored, issuer, account}: the URI
 * to store (no label, default parameters left out) and the label parts the URI carried, for linking fields.
 */
export function readTotpInput(text) {
    const trimmed = text.trim();
    if (!/^otpauth:/i.test(trimmed)) {
        return { stored: storedUri(bareBase32(trimmed), DEFAULTS), issuer: null, account: null };
    }
    let url;
    try {
        url = new URL(trimmed);
    } catch {
        throw new Error('That otpauth link does not parse.');
    }
    if (url.host.toLowerCase() !== 'totp') {
        throw new Error('Only time-based codes (otpauth://totp) are supported.');
    }
    const label = decodeURIComponent(url.pathname.slice(1));
    const colon = label.indexOf(':');
    const params = url.searchParams;
    const settings = {
        digits: Number(params.get('digits') ?? DEFAULTS.digits),
        period: Number(params.get('period') ?? DEFAULTS.period),
        algorithm: (params.get('algorithm') ?? DEFAULTS.algorithm).toUpperCase(),
    };
    return {
        stored: storedUri(bareBase32(params.get('secret') ?? ''), settings),
        issuer: params.get('issuer') ?? (colon >= 0 ? label.slice(0, colon) : null),
        account: colon >= 0 ? label.slice(colon + 1).trim() : label || null,
    };
}

function storedUri(secret, settings) {
    if (secret.length === 0) {
        throw new Error('The one-time code needs its seed.');
    }
    decodeBase32(secret);
    if (![6, 7, 8].includes(settings.digits) || !(settings.period >= 1 && settings.period <= 300)
            || !ALGORITHMS[settings.algorithm]) {
        throw new Error('The code parameters are not supported (6 to 8 digits, SHA1, SHA256 or SHA512).');
    }
    const extra = [['digits', settings.digits], ['period', settings.period], ['algorithm', settings.algorithm]]
        .filter(([name, value]) => value !== DEFAULTS[name]).map(([name, value]) => `&${name}=${value}`).join('');
    const stored = `otpauth://totp/?secret=${secret}${extra}`;
    if (new TextEncoder().encode(stored).length > 255) {
        throw new Error('The seed is too long for a one-time code field.');
    }
    return stored;
}

/** {secret, digits, period, algorithm} of a stored URI; the secret as bare Base32, also for values stored with separators. */
export function settingsOf(stored) {
    const params = new URL(stored).searchParams;
    return { secret: bareBase32(params.get('secret') ?? ''), digits: Number(params.get('digits') ?? DEFAULTS.digits),
        period: Number(params.get('period') ?? DEFAULTS.period),
        algorithm: (params.get('algorithm') ?? DEFAULTS.algorithm).toUpperCase() };
}

export function nonDefault(stored) {
    const s = settingsOf(stored);
    const parts = [];
    s.digits !== DEFAULTS.digits && parts.push(`${s.digits} digits`);
    s.period !== DEFAULTS.period && parts.push(`a ${s.period}-second period`);
    s.algorithm !== DEFAULTS.algorithm && parts.push(s.algorithm);
    return parts;
}

/** {code, remaining}: the code now and the seconds it stays valid. */
export async function currentCode(stored, now = Date.now()) {
    const s = settingsOf(stored);
    const counter = Math.floor(now / 1000 / s.period);
    const message = new Uint8Array(8);
    new DataView(message.buffer).setBigUint64(0, BigInt(counter));
    const key = await crypto.subtle.importKey('raw', decodeBase32(s.secret), { name: 'HMAC',
        hash: ALGORITHMS[s.algorithm] }, false, ['sign']);
    const mac = new Uint8Array(await crypto.subtle.sign('HMAC', key, message));
    const offset = mac[mac.length - 1] & 15;
    const binary = ((mac[offset] & 127) << 24) | (mac[offset + 1] << 16) | (mac[offset + 2] << 8) | mac[offset + 3];
    const code = String(binary % 10 ** s.digits).padStart(s.digits, '0');
    return { code, remaining: s.period - (Math.floor(now / 1000) % s.period) };
}

/** The URI an authenticator app enrols from: `Issuer:account` label and issuer=, or the issuer alone. */
export function enrolmentUri(stored, issuer, account) {
    const params = new URL(stored).searchParams;
    params.set('secret', bareBase32(params.get('secret') ?? ''));
    params.set('issuer', issuer);
    const label = account ? `${encodeURIComponent(issuer)}:${encodeURIComponent(account)}` : encodeURIComponent(issuer);
    return `otpauth://totp/${label}?${params.toString().replace(/\+/g, '%20')}`;
}

/**
 * What another authenticator enrols from, as the QR code and the copy buttons give it: {uri, secret}. The label comes
 * from the field's linked issuer and account fields, the issuer falling back to the entry's title.
 */
export function setupOf(entry, field) {
    const issuer = linkedText(entry, field.issuerField) ?? entry.title;
    const account = linkedText(entry, field.accountField);
    return { uri: enrolmentUri(field.value, issuer, account), secret: settingsOf(field.value).secret };
}

function linkedText(entry, id) {
    if (id === null || id === undefined) {
        return null;
    }
    const target = entry.fields.find(f => f.id === id);
    if (!target || typeof target.value !== 'string') {
        return null;
    }
    return target.type === 'email-address' ? parseMailbox(target.value).address : target.value;
}

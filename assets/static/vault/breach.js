// Breach checks in the browser (C11). The server takes no part and learns nothing: the breach catalogue and the
// public suffix list are fetched at most once a day straight from their publishers, and a password is checked by
// the first 5 hex of its SHA-1 against Pwned Passwords with padding, matched here. HIBP and Cloudflare see this
// browser's IP address and the 5-character prefixes.

import { parseDay } from './time-values.js';
import { hostOf, isWebUrl } from './urls.js';

const BREACHES_URL = 'https://haveibeenpwned.com/api/v3/breaches';
const SUFFIXES_URL = 'https://publicsuffix.org/list/public_suffix_list.dat';
const RANGE_URL = 'https://api.pwnedpasswords.com/range/';
const DAY_MS = 86400000;
const CACHE_PREFIX = 'idp-vault-breach/';

export class BreachCheckUnavailable extends Error {
}

function cached(name) {
    try {
        const stored = JSON.parse(localStorage.getItem(CACHE_PREFIX + name) ?? 'null');
        return stored && Date.now() - stored.at < DAY_MS ? stored.value : null;
    } catch {
        return null;
    }
}

function remember(name, value) {
    try {
        localStorage.setItem(CACHE_PREFIX + name, JSON.stringify({ at: Date.now(), value }));
    } catch {
        // Storage full or blocked: the list is fetched again next time, which is only slower.
    }
}

async function fetchText(url, headers = {}) {
    let response;
    try {
        response = await fetch(url, { headers, credentials: 'omit', referrerPolicy: 'no-referrer' });
    } catch {
        throw new BreachCheckUnavailable(`Breach check unavailable: ${new URL(url).host} cannot be reached.`);
    }
    if (!response.ok) {
        throw new BreachCheckUnavailable(`Breach check unavailable: ${new URL(url).host} answered ${response.status}.`);
    }
    return response.text();
}

// ------------------------------------------------------------------------------------------- suffix list

/** The public suffix list's rules, ICANN and private sections alike, with hosts in ASCII. */
export function parseSuffixList(text) {
    const rules = new Set();
    const wildcards = new Set();
    const exceptions = new Set();
    for (const raw of text.split('\n')) {
        const line = raw.trim().split(/\s/)[0];
        if (!line || line.startsWith('//')) {
            continue;
        }
        if (line.startsWith('!')) {
            exceptions.add(ascii(line.slice(1)));
        } else if (line.startsWith('*.')) {
            wildcards.add(ascii(line.slice(2)));
        } else {
            rules.add(ascii(line));
        }
    }
    return { rules, wildcards, exceptions };
}

function ascii(host) {
    try {
        return new URL(`http://${host}`).hostname;
    } catch {
        return host.toLowerCase();
    }
}

/** The registrable domain (eTLD+1) of an ASCII host, or null for an IP address or a bare public suffix. */
export function registrableDomain(host, list) {
    const labels = host.toLowerCase().replace(/\.$/, '').split('.');
    if (/^\[|^\d+(\.\d+){3}$/.test(host)) {
        return null;
    }
    let suffixLength = 1;
    for (let i = 0; i < labels.length; i++) {
        const candidate = labels.slice(i).join('.');
        if (list.exceptions.has(candidate)) {
            suffixLength = labels.length - i - 1;
            break;
        }
        if (list.rules.has(candidate)) {
            suffixLength = Math.max(suffixLength, labels.length - i);
        }
        if (i > 0 && list.wildcards.has(candidate)) {
            suffixLength = Math.max(suffixLength, labels.length - i + 1);
        }
    }
    return labels.length > suffixLength ? labels.slice(-suffixLength - 1).join('.') : null;
}

// ----------------------------------------------------------------------------------------------- sources

let suffixList = null;
let breachesByDomain = null;

async function suffixes() {
    if (!suffixList) {
        const text = cached('suffixes') ?? await fetchText(SUFFIXES_URL).then(t => (remember('suffixes', t), t));
        suffixList = parseSuffixList(text);
    }
    return suffixList;
}

/** Breached domains to their newest breach date; fabricated, spam-list and retired breaches are left out. */
async function breaches() {
    if (!breachesByDomain) {
        let list = cached('breaches');
        if (!list) {
            const all = JSON.parse(await fetchText(BREACHES_URL));
            list = all.filter(b => b.Domain && !b.IsFabricated && !b.IsSpamList && !b.IsRetired)
                .map(b => ({ domain: b.Domain.toLowerCase(), date: b.BreachDate, name: b.Title }));
            remember('breaches', list);
        }
        breachesByDomain = new Map();
        for (const b of list) {
            const known = breachesByDomain.get(b.domain);
            if (!known || known.date < b.date) {
                breachesByDomain.set(b.domain, b);
            }
        }
    }
    return breachesByDomain;
}

// ---------------------------------------------------------------------------------------------- the checks

/**
 * Whether a password set on setAt (a day count, null when unknown) may have been taken in a breach on breachDate
 * ('YYYY-MM-DD'). The breach date has no zone and the set day is the viewer's, and their order within a day is
 * unknown, so a password set up to the day after the breach counts as taken.
 */
export function isStale(setAt, breachDate) {
    const breachDay = parseDay(breachDate);
    return setAt === null || breachDay === null || setAt <= breachDay + 1;
}

/**
 * For each entry, from its index alone: the site breach that one of its passwords may predate, as
 * {name, date, setAt}, keyed by entry id. A password whose set date is unknown counts as older than every breach.
 * Entries without an indexed web URL or without a password are not checked.
 */
export async function siteBreaches(entries) {
    const [list, byDomain] = await Promise.all([suffixes(), breaches()]);
    const flagged = new Map();
    for (const entry of entries) {
        const index = entry.index;
        const passwords = index?.fields.filter(f => f.type === 'password') ?? [];
        if (passwords.length === 0) {
            continue;
        }
        for (const f of index.fields.filter(f => f.type === 'url' && f.indexed)) {
            const shown = f.displayValue !== undefined ? f.displayValue : f.value;
            const host = typeof shown === 'string' && isWebUrl(shown) ? hostOf(shown) : null;
            const domain = host ? registrableDomain(host, list) : null;
            const breach = domain ? byDomain.get(domain) : undefined;
            if (!breach) {
                continue;
            }
            const stale = passwords.find(p => isStale(p.setAt, breach.date));
            if (stale) {
                flagged.set(entry.entryId, { name: breach.name, date: breach.date, setAt: stale.setAt });
                break;
            }
        }
    }
    return flagged;
}

const rangeResults = new Map();

/** How often a password appears in known breaches (0 when not found), cached for the session by its hash. */
export async function passwordCount(password) {
    const digest = new Uint8Array(await crypto.subtle.digest('SHA-1', new TextEncoder().encode(password)));
    const hex = Array.from(digest, b => b.toString(16).padStart(2, '0')).join('').toUpperCase();
    if (rangeResults.has(hex)) {
        return rangeResults.get(hex);
    }
    const body = await fetchText(RANGE_URL + hex.slice(0, 5), { 'Add-Padding': 'true' });
    let count = 0;
    for (const line of body.split('\n')) {
        const [suffix, times] = line.trim().split(':');
        if (suffix === hex.slice(5)) {
            // Padding rows carry a count of 0 and never match a real suffix by chance that matters.
            count = Number(times) || 0;
            break;
        }
    }
    rangeResults.set(hex, count);
    return count;
}

const CHECK_ALL_KEY = 'check-all';

/** Whether "Check all passwords" ran in the last day in this browser. */
export function checkedAllRecently() {
    return cached(CHECK_ALL_KEY) !== null;
}

export function markCheckedAll() {
    remember(CHECK_ALL_KEY, true);
}

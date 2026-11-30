// Search over the index alone: terms combine with AND; plain
// terms match consecutive lexemes, the last as a prefix; `"…"` is a phrase inside one value; YYYY, YYYY-MM and
// YYYY-MM-DD match dates; `*` and `?` match a whole displayed form; `has:` and `name:term` look at one field.
// Both sides are case-folded and stripped of diacritics; terms under 3 letters or digits are ignored.

import { formatDay, formatMonth, formatTimestamp, dayOf, browserZone } from './time-values.js';

const FOLDS = { 'ł': 'l', 'đ': 'd', 'ø': 'o', 'ħ': 'h', 'ı': 'i', 'æ': 'ae', 'œ': 'oe', 'ß': 'ss', 'þ': 'th' };
const DATE_TERM = /^\d{4}(-\d{2}(-\d{2})?)?$/;

export function fold(text) {
    return text.normalize('NFD').replace(/\p{M}/gu, '').toLowerCase()
        .replace(/[łđøħıæœßþ]/g, c => FOLDS[c]).normalize('NFC');
}

export function lexemes(text) {
    return fold(text).split(/[^\p{L}\p{N}]+/u).filter(Boolean);
}

function countsAsTerm(text) {
    return (text.match(/[\p{L}\p{N}]/gu) ?? []).length >= 3;
}

/** The query as terms: {kind, text, field?}; ignored lists the short terms left out, for the notice. */
export function parseQuery(query) {
    const tokens = tokenize(query);
    const terms = [];
    const ignored = [];
    for (let i = 0; i < tokens.length; i++) {
        let token = tokens[i];
        if (token.colon && token.rest === '' && i + 1 < tokens.length) {
            // `audited: true`: whitespace after the colon still binds the next token.
            token = { ...token, rest: tokens[++i].raw, restQuoted: tokens[i].quoted };
        }
        const term = termOf(token);
        if (term === null) {
            continue;
        }
        if (!['has', 'date'].includes(term.kind) && !countsAsTerm(term.text)) {
            ignored.push(token.raw);
            continue;
        }
        terms.push(term);
    }
    return { terms, ignored };
}

// Splits on whitespace outside quotes; a token `name:rest` or `"field name":rest` carries its field.
function tokenize(query) {
    const tokens = [];
    const pattern = /"([^"]*)"(:("([^"]*)"|\S*))?|([^\s":]+):"([^"]*)"|(\S+)/g;
    for (const match of query.matchAll(pattern)) {
        if (match[1] !== undefined) {
            tokens.push(match[2] !== undefined
                ? { raw: match[0], field: match[1], colon: true, rest: match[4] ?? match[3], restQuoted: match[4] !== undefined }
                : { raw: match[0], quoted: true, text: match[1] });
            continue;
        }
        if (match[5] !== undefined) {
            tokens.push({ raw: match[0], field: match[5], colon: true, rest: match[6], restQuoted: true });
            continue;
        }
        const word = match[7];
        const colon = word.indexOf(':');
        if (colon > 0) {
            const rest = word.slice(colon + 1);
            const quoted = /^"[^"]*"$/.test(rest);
            tokens.push({ raw: word, field: word.slice(0, colon), colon: true, rest: quoted ? rest.slice(1, -1) : rest,
                restQuoted: quoted });
        } else {
            tokens.push({ raw: word, text: word });
        }
    }
    return tokens;
}

function termOf(token) {
    if (token.colon) {
        if (token.field.toLowerCase() === 'has') {
            return token.rest === '' ? null : { kind: 'has', text: token.rest };
        }
        if (token.rest === '') {
            return null;
        }
        return { ...valueTerm(token.rest, token.restQuoted), field: fold(token.field) };
    }
    return valueTerm(token.text, token.quoted);
}

function valueTerm(text, quoted) {
    if (quoted) {
        return { kind: 'phrase', text };
    }
    if (DATE_TERM.test(text)) {
        return { kind: 'date', text };
    }
    return /[*?]/.test(text) ? { kind: 'pattern', text } : { kind: 'plain', text };
}

/**
 * What search sees of an entry: its title and, per indexed field, the displayed form; dates also as calendar
 * text. linkTitle(id) resolves an entry-link to the target's title, or null.
 */
export function searchableOf(entry, linkTitle = () => null, zone = browserZone()) {
    const values = [{ field: null, shown: entry.title, kind: 'text' }];
    const names = new Set();
    for (const f of entry.fields) {
        names.add(fold(f.name));
        const value = f.displayValue !== undefined ? f.displayValue : f.indexed ? f.value : undefined;
        if (value === undefined) {
            continue;
        }
        values.push({ field: f, name: fold(f.name), ...shownForSearch(f, value, linkTitle, zone) });
    }
    return { values, names };
}

function shownForSearch(field, value, linkTitle, zone) {
    if (value === null) {
        return { shown: field.type === 'boolean' ? '–' : '', kind: 'unset' };
    }
    if (field.displayValue !== undefined) {
        return { shown: value, kind: 'text' };
    }
    switch (field.type) {
        case 'boolean':
            return { shown: String(value), kind: 'boolean' };
        case 'date':
        case 'expiry-date':
            return { shown: formatDay(value[0]), kind: 'calendar', calendar: formatDay(value[0]) };
        case 'month':
        case 'expiry-month':
            return { shown: formatMonth(value[0]), kind: 'calendar', calendar: formatMonth(value[0]) };
        case 'timestamp':
        case 'expiry-timestamp':
            return { shown: formatTimestamp(value, zone), kind: 'calendar', calendar: formatDay(dayOf(value, zone)) };
        case 'entry-link':
            return { shown: linkTitle(value) ?? '', kind: 'text' };
        default:
            return { shown: String(value), kind: 'text' };
    }
}

function plainMatches(termLexemes, shown) {
    const values = lexemes(shown);
    const k = termLexemes.length;
    for (let i = 0; i + k <= values.length; i++) {
        const whole = termLexemes.slice(0, -1).every((lexeme, j) => values[i + j] === lexeme);
        if (whole && values[i + k - 1].startsWith(termLexemes[k - 1])) {
            return true;
        }
    }
    return false;
}

function phraseMatches(phrase, shown) {
    const needle = fold(phrase);
    // Within a masked form a phrase cannot span `••••`.
    return shown.split('••••').some(piece => fold(piece).includes(needle));
}

function patternMatches(pattern, shown) {
    const source = [...fold(pattern)].map(c => c === '*' ? '.*' : c === '?' ? '.' : c.replace(/[.+^${}()|[\]\\]/g, '\\$&'))
        .join('');
    return new RegExp(`^${source}$`, 'su').test(fold(shown));
}

function valueMatches(term, value) {
    if (value.kind === 'unset') {
        return false;
    }
    switch (term.kind) {
        case 'date':
            return (value.kind === 'calendar' && value.calendar.startsWith(term.text))
                || (value.kind !== 'boolean' && plainMatches(lexemes(term.text), value.shown));
        case 'phrase':
            return phraseMatches(term.text, value.shown);
        case 'pattern':
            return patternMatches(term.text, value.shown);
        default:
            // A boolean is found only through its name (`audited:true`), never by a bare true or false.
            return (value.kind !== 'boolean' || term.field !== undefined) && plainMatches(lexemes(term.text), value.shown);
    }
}

/**
 * Whether the searchable entry matches every term; returns null when it does not, else the fields that matched
 * (for the row's "matched" line).
 */
export function matchEntry(searchable, terms) {
    const matched = new Set();
    for (const term of terms) {
        if (term.kind === 'has') {
            if (!searchable.names.has(fold(term.text))) {
                return null;
            }
            continue;
        }
        const candidates = term.field !== undefined ? searchable.values.filter(v => v.name === term.field)
            : searchable.values;
        const hit = candidates.find(v => valueMatches(term, v));
        if (!hit) {
            return null;
        }
        if (hit.field) {
            matched.add(hit.field);
        }
    }
    return [...matched];
}

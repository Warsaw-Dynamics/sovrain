// Views and editors of entry fields, one per display type (field-types.js).
// An entry opens in view; Edit switches the whole entry to edit, where each field gets an editor whose read()
// returns the field model or throws an Error saying what to fix. Decrypted text goes in through ui.h only.

import { DISPLAY_LABELS, FILL_TAGS, TYPES, canIndex, newField, typeOf } from './field-types.js';
import { BINARY_LIMIT, LONG_TEXT_LIMIT, SHORT_TEXT_LIMIT, TEXT_LIMIT } from './entry-format.js';
import { maskedForm, parseMailbox } from './masking.js';
import * as t from './time-values.js';
import { currentCode, nonDefault, QR_CAPACITY, QR_DENSE, readTotpInput, setupOf } from './totp.js';
import { BreachCheckUnavailable, passwordCount } from './breach.js';
import { bitsOfRandomPassword, generatorTitle, KEY_CHOICES, PASSWORD_CHOICES, randomKey, randomPassword, strengthBadge }
    from './generator.js';
import { dnsLimitProblem, isWebUrl, normalizeUrl, shownUrl } from './urls.js';
import { qrcode } from './vendor.js';
import { badge, busy, button, copy, h, replace } from './ui.js';

const MASK = '••••';
const encoder = new TextEncoder();

function bytesOf(text) {
    return encoder.encode(text).length;
}

let idCounter = 0;

function nextDomId() {
    idCounter += 1;
    return `vault-field-${idCounter}`;
}

// ---------------------------------------------------------------------------------------------- shown forms

/** The value as the view shows it once visible or revealed, as text; also what copy and the list use. */
export function textOf(field, value, ctx = {}) {
    if (value === null || value === undefined) {
        return '';
    }
    switch (field.type) {
        case 'boolean':
            return String(value);
        case 'timestamp':
        case 'expiry-timestamp':
            return t.formatTimestamp(value);
        case 'date':
        case 'expiry-date':
            return withZone(t.formatDay(value[0]), value[1]);
        case 'month':
        case 'expiry-month':
            return withZone(t.formatMonth(value[0]), value[1]);
        case 'binary':
            return toHex(value);
        case 'entry-link':
            return ctx.titleOf?.(value) ?? 'No access';
        case 'url':
            return shownUrl(value);
        default:
            return typeof value === 'string' ? value : '';
    }
}

function withZone(text, zone) {
    return zone === t.browserZone() ? text : `${text} (${zone})`;
}

/** The end of an expiry field's validity, as an instant; null when not set. */
export function expiryEnd(field, value) {
    if (value === null || value === undefined) {
        return null;
    }
    switch (field.type) {
        case 'expiry-timestamp':
            return value;
        case 'expiry-date':
            return t.endOfDay(value[0], value[1]);
        case 'expiry-month':
            return t.endOfMonth(value[0], value[1]);
        default:
            return null;
    }
}

/** A badge for an expiry within 30 days or past, or null. */
export function expiryBadge(field, value, now = Date.now()) {
    const end = expiryEnd(field, value);
    if (end === null) {
        return null;
    }
    const zone = field.type === 'expiry-timestamp' ? t.browserZone() : value[1];
    if (end <= now) {
        return badge('danger', 'expired');
    }
    const days = t.daysUntil(end, zone, now);
    if (days > 30) {
        return null;
    }
    return badge('warn', days <= 0 ? 'expires today' : `expires in ${days} day${days === 1 ? '' : 's'}`);
}

// ----------------------------------------------------------------------------------------------------- view

/**
 * One field in view. ctx: {entry, titleOf(id), openEntry(id), changedLine(field), mismatch, signer, now}.
 * Concealed and masked values have reveal and copy; a mismatching masked form is shown beside the value.
 */
export function fieldView(field, ctx) {
    const label = h('span', { class: 'small text-muted vault-field__name' }, field.name);
    const content = h('div', { class: 'vault-field__value' });
    const row = h('div', { class: 'vault-field' }, label, content,
        ctx.changedLine ? h('span', { class: 'text-xs text-body-tertiary vault-field__changed' }, ctx.changedLine(field)) : null);
    if (field.raw) {
        replace(content, h('span', { class: 'text-muted' }, `A field type from a newer version (${field.type}); `
            + 'it is kept as it is when you save.'));
        return row;
    }
    if (field.value === undefined) {
        // Not opened (an archived version): the index form, or nothing for a value that was only in the body.
        replace(content, h('span', { class: 'text-muted' }, field.displayValue ?? 'Not kept in this version'));
        return row;
    }
    const shown = () => field.value === null ? h('span', { class: 'text-muted' }, notSetText(field)) : visibleView(field, ctx);
    if (field.display === 'visible' || (field.value === null && field.display !== 'concealed')) {
        replace(content, shown());
    } else {
        // A concealed field shows a fixed •••• whether or not it holds anything, until revealed.
        const hidden = field.display === 'concealed' ? MASK : maskedForm(field.display, field.value);
        let revealed = false;
        const holder = h('span', {}, hidden);
        const toggle = iconButton('eye', 'Show', () => {
            revealed = !revealed;
            replace(holder, revealed ? shown() : hidden);
            setIcon(toggle, revealed ? 'eyeOff' : 'eye', revealed ? 'Hide' : 'Show');
        });
        replace(content, holder, toggle, field.value === null ? null : copyButton(field, ctx));
    }
    if (field.type === 'password' && typeof field.value === 'string') {
        // The set date and the breach check show whether or not the password is revealed.
        content.append(...[field.setAt !== null ? h('span', { class: 'text-xs text-muted' },
            `Set ${t.formatDay(field.setAt)}`) : null, ctx.breachBadge?.(field)].filter(Boolean));
    }
    if (ctx.mismatch) {
        content.append(h('div', { class: 'alert alert-warning', role: 'status' },
            `The list shows ${ctx.mismatch.displayValue}, but the value is ${textOf(field, field.value, ctx)}. `
            + `Written by ${ctx.signer}.`));
    }
    return row;
}

function notSetText(field) {
    if (field.type === 'boolean') {
        return '–';
    }
    return typeOf(field.type)?.expiry ? 'No expiry date' : 'Not set';
}

function copyButton(field, ctx) {
    if (field.type === 'totp') {
        return button('Copy code', async () => copy((await currentCode(field.value)).code), 'ghost');
    }
    return button('Copy', () => copy(field.type === 'url' ? field.value : textOf(field, field.value, ctx)), 'ghost');
}

function visibleView(field, ctx) {
    const value = field.value;
    switch (field.type) {
        case 'boolean':
            return h('span', { class: 'vault-mono' }, String(value));
        case 'timestamp':
        case 'expiry-timestamp':
            return h('span', {}, h('time', { title: new Date(value).toISOString() }, t.formatTimestamp(value)),
                ' ', expiryBadge(field, value, ctx.now));
        case 'date':
        case 'month':
        case 'expiry-date':
        case 'expiry-month':
            return h('span', {}, textOf(field, value), ' ', expiryBadge(field, value, ctx.now),
                field.type.startsWith('expiry') ? h('span', { class: 'text-xs text-muted' },
                    ` (end of ${field.type === 'expiry-date' ? 'day' : 'month'}, ${value[1]})`) : null);
        case 'password':
            return h('span', {}, h('code', { class: 'vault-mono' }, value), ' ', button('Copy', () => copy(value), 'ghost'));
        case 'multi-line-text':
            return longTextView(field, ctx);
        case 'url':
            return isWebUrl(value)
                ? h('span', {}, h('a', { href: value, target: '_blank', rel: 'noopener noreferrer' }, shownUrl(value)), ' ',
                    button('Copy', () => copy(value), 'ghost'))
                : h('span', {}, h('code', { class: 'vault-mono' }, shownUrl(value)), ' ', button('Copy', () => copy(value), 'ghost'));
        case 'email-address': {
            const { name, address } = parseMailbox(value);
            return h('span', {}, name ? `${name} ` : '', h('a', { href: `mailto:${address}` }, address), ' ',
                button('Copy', () => copy(value), 'ghost'));
        }
        case 'totp':
            return totpView(field, ctx);
        case 'payment-card-number':
            return h('span', {}, h('code', { class: 'vault-mono' }, value), ' ', button('Copy', () => copy(value.replace(/\s/g, '')), 'ghost'));
        case 'binary':
            return binaryView(field, value);
        case 'entry-link': {
            const title = ctx.titleOf?.(value);
            return title === null || title === undefined ? h('span', { class: 'text-muted' }, 'No access')
                : h('a', { href: '#', onclick: e => (e.preventDefault(), ctx.openEntry?.(value)) }, `→ ${title}`);
        }
        default:
            return h('span', {}, value, ' ', button('Copy', () => copy(value), 'ghost'));
    }
}

function longTextView(field, ctx) {
    const value = field.value;
    if (typeof value === 'string') {
        return h('div', { class: 'vstack gap-3' }, h('pre', { class: 'small' }, value),
            h('div', { class: 'cluster' }, button('Copy', () => copy(value), 'ghost')));
    }
    const holder = h('div', { class: 'small text-muted' }, `Loading ${Math.ceil(value.size / 1024)} KiB…`);
    Promise.resolve(ctx.loadLongText?.(value)).then(text => {
        replace(holder, text === undefined ? 'Long notes are not available here.' : h('div', { class: 'vstack gap-3' },
            h('pre', { class: 'small' }, text), h('div', { class: 'cluster' }, button('Copy', () => copy(text), 'ghost'))));
    }, error => replace(holder, h('span', { class: 'text-danger' }, error.message)));
    return holder;
}

const tickers = new Set();
setInterval(() => {
    for (const tick of tickers) {
        tick();
    }
}, 1000);

function totpView(field, ctx) {
    const code = h('code', { class: 'vault-mono vault-totp' }, '······');
    const remaining = h('span', { class: 'text-xs text-muted' });
    const secret = h('div');
    const view = h('span', { class: 'cluster' }, code, remaining, button('Copy', async () => copy((await currentCode(field.value)).code), 'ghost'),
        revealSecretButton(secret, () => setupOf(ctx.entry, field)));
    const warning = nonDefault(field.value);
    let last = null;
    const tick = async () => {
        if (!view.isConnected && last !== null) {
            tickers.delete(tick);
            return;
        }
        try {
            const now = await currentCode(field.value);
            last = now.code;
            code.textContent = now.code;
            remaining.textContent = `${now.remaining}s`;
        } catch (error) {
            code.textContent = 'invalid seed';
            tickers.delete(tick);
        }
    };
    tickers.add(tick);
    tick();
    return h('span', { class: 'vstack gap-3' }, view, secret, warning.length ? h('span', { class: 'text-xs text-muted' },
        `This code uses ${warning.join(', ')}; check that your authenticator supports it. `
        + 'If you copy the secret only, set these in your authenticator as well.') : null);
}

function revealSecretButton(holder, setup) {
    const reveal = button('Reveal secret', () => {
        if (holder.childElementCount > 0) {
            replace(holder);
            reveal.textContent = 'Reveal secret';
            return;
        }
        replace(holder, secretPanel(setup()));
        reveal.textContent = 'Hide secret';
    }, 'ghost');
    return reveal;
}

// the URI and the secret copy even when they are too long for a QR code
function secretPanel({ uri, secret }) {
    return h('div', { class: 'vstack gap-3' },
        h('p', { class: 'small text-danger' }, 'Anyone who sees this can generate login codes.'),
        qrFor(uri),
        h('div', { class: 'cluster' }, h('code', { class: 'vault-mono vault-totp-uri' }, uri),
            button('Copy URI', () => copy(uri), 'ghost'), button('Copy secret only', () => copy(secret), 'ghost')));
}

function qrFor(uri) {
    if (uri.length > QR_CAPACITY) {
        return h('p', { class: 'small text-muted' }, 'The issuer and account are too long for a QR code; copy the URI instead, '
            + 'or link shorter fields.');
    }
    const qr = qrcode(0, 'M');
    qr.addData(uri, 'Byte');
    qr.make();
    const count = qr.getModuleCount();
    const quiet = 4;
    const size = count + quiet * 2;
    let path = '';
    for (let row = 0; row < count; row++) {
        for (let col = 0; col < count; col++) {
            if (qr.isDark(row, col)) {
                path += `M${col + quiet} ${row + quiet}h1v1h-1z`;
            }
        }
    }
    const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
    svg.setAttribute('viewBox', `0 0 ${size} ${size}`);
    svg.setAttribute('class', uri.length > QR_DENSE ? 'vault-qr vault-qr--large' : 'vault-qr');
    svg.setAttribute('role', 'img');
    svg.setAttribute('aria-label', 'QR code for an authenticator app');
    const background = document.createElementNS('http://www.w3.org/2000/svg', 'rect');
    background.setAttribute('width', String(size));
    background.setAttribute('height', String(size));
    background.setAttribute('fill', '#ffffff');
    const modules = document.createElementNS('http://www.w3.org/2000/svg', 'path');
    modules.setAttribute('d', path);
    modules.setAttribute('fill', '#000000');
    svg.append(background, modules);
    return h('div', { class: 'vstack gap-3' }, svg,
        uri.length > QR_DENSE ? h('p', { class: 'text-xs text-muted' },
            'This code is dense and may be hard to scan; a shorter issuer or account helps.') : null);
}

// -------------------------------------------------------------------------------------------- binary text

export function toHex(bytes) {
    return Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
}

const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function toBase32(bytes) {
    let bits = 0;
    let value = 0;
    let out = '';
    for (const b of bytes) {
        value = (value << 8) | b;
        bits += 8;
        while (bits >= 5) {
            out += BASE32[(value >>> (bits - 5)) & 31];
            bits -= 5;
        }
    }
    return bits > 0 ? out + BASE32[(value << (5 - bits)) & 31] : out;
}

function toBase64(bytes, url) {
    const text = btoa(String.fromCharCode(...bytes));
    return url ? text.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '') : text;
}

const BINARY_ENCODINGS = {
    hex: { label: 'hex', to: toHex, from: text => {
        const clean = text.replace(/\s/g, '');
        if (!/^([0-9a-f]{2})*$/i.test(clean)) {
            throw new Error('Hex needs pairs of 0-9 and a-f.');
        }
        return Uint8Array.from(clean.match(/../g) ?? [], p => parseInt(p, 16));
    } },
    base32: { label: 'base32', to: toBase32, from: text => {
        const clean = text.toUpperCase().replace(/[\s=]/g, '');
        let bits = 0;
        let value = 0;
        const out = [];
        for (const c of clean) {
            const i = BASE32.indexOf(c);
            if (i < 0) {
                throw new Error('Base32 uses A to Z and 2 to 7.');
            }
            value = (value << 5) | i;
            bits += 5;
            if (bits >= 8) {
                out.push((value >>> (bits - 8)) & 255);
                bits -= 8;
            }
        }
        return Uint8Array.from(out);
    } },
    base64: { label: 'base64', to: b => toBase64(b, false), from: text => fromBase64(text) },
    base64url: { label: 'base64url', to: b => toBase64(b, true), from: text => fromBase64(text.replace(/-/g, '+').replace(/_/g, '/')) },
};

function fromBase64(text) {
    try {
        const clean = text.replace(/\s/g, '');
        return Uint8Array.from(atob(clean + '='.repeat((4 - clean.length % 4) % 4)), c => c.charCodeAt(0));
    } catch {
        throw new Error('That is not base64.');
    }
}

const SHORT_BINARY = 64;

/** Up to 64 bytes in full; longer as its size and both ends, with Show all, Copy and Save as file. */
function binaryView(field, value) {
    let encoding = 'hex';
    const text = () => BINARY_ENCODINGS[encoding].to(value);
    const shown = h('code', { class: 'vault-mono vault-break' });
    const all = h('pre', { class: 'vault-mono vault-break vault-blob', hidden: true });
    const long = value.length > SHORT_BINARY;
    const draw = () => {
        const full = text();
        shown.textContent = long ? `${value.length.toLocaleString()} bytes · ${full.slice(0, 12)}…${full.slice(-12)}` : full;
        all.textContent = all.hidden ? '' : full;
    };
    const picker = h('select', { class: 'form-select form-select-sm', 'aria-label': 'Encoding', onchange: e => {
        encoding = e.target.value;
        draw();
    } }, Object.entries(BINARY_ENCODINGS).map(([key, e]) => h('option', { value: key }, e.label)));
    const showAll = long ? button('Show all', () => {
        all.hidden = !all.hidden;
        showAll.textContent = all.hidden ? 'Show all' : 'Show less';
        draw();
    }, 'ghost') : null;
    draw();
    return h('div', { class: 'vstack gap-3' },
        h('span', { class: 'cluster' }, shown, picker, showAll, button('Copy', () => copy(text()), 'ghost'),
            button('Save as file', () => saveBytes(value, field.name), 'ghost')),
        all);
}

function saveBytes(bytes, name) {
    const url = URL.createObjectURL(new Blob([bytes], { type: 'application/octet-stream' }));
    const link = h('a', { href: url, download: `${name.replace(/[\\/:*?"<>|]/g, '_') || 'binary'}.bin` });
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 60000);
}

// -------------------------------------------------------------------------------------------------- editing

const SVG = 'http://www.w3.org/2000/svg';
const ICONS = {
    eye: ['M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12z', 'M12 9a3 3 0 1 0 0 6a3 3 0 1 0 0-6z'],
    eyeOff: ['M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12z', 'M12 9a3 3 0 1 0 0 6a3 3 0 1 0 0-6z', 'M4 4l16 16'],
    copy: ['M9 9h11v11H9z', 'M5 15H4V4h11v1'],
};

function icon(name) {
    const svg = document.createElementNS(SVG, 'svg');
    for (const [attribute, value] of Object.entries({ viewBox: '0 0 24 24', width: '16', height: '16', fill: 'none',
        stroke: 'currentColor', 'stroke-width': '2', 'stroke-linecap': 'round', 'stroke-linejoin': 'round', 'aria-hidden': 'true' })) {
        svg.setAttribute(attribute, value);
    }
    for (const d of ICONS[name]) {
        const path = document.createElementNS(SVG, 'path');
        path.setAttribute('d', d);
        svg.append(path);
    }
    return svg;
}

function iconButton(name, label, onclick) {
    return h('button', { class: 'vault-icon-button', type: 'button', 'aria-label': label, title: label, onclick }, icon(name));
}

function setIcon(target, name, label) {
    replace(target, icon(name));
    target.setAttribute('aria-label', label);
    target.title = label;
}

const MASKABLE_INPUTS = new Set(['text', 'url', 'email', 'search', 'tel']);

/**
 * A control with an eye and, given copyText, a copy button inside its right edge. While concealed, a text input
 * becomes a password input and any other control is blurred, until the eye reveals it; the eye shows only then.
 */
function secretControl(control, copyText) {
    const textType = control.tagName === 'INPUT' && MASKABLE_INPUTS.has(control.type) ? control.type : null;
    let concealed = false;
    let revealed = false;
    const eye = iconButton('eye', 'Show', () => {
        revealed = !revealed;
        apply();
    });
    function apply() {
        const hide = concealed && !revealed;
        if (textType) {
            control.type = hide ? 'password' : textType;
        } else {
            control.classList.toggle('vault-secret--blurred', hide);
        }
        eye.hidden = !concealed;
        setIcon(eye, hide ? 'eye' : 'eyeOff', hide ? 'Show' : 'Hide');
    }
    const copyIt = copyText ? iconButton('copy', 'Copy', () => copy(copyText())) : null;
    apply();
    return {
        el: h('span', { class: `vault-secret${control.tagName === 'TEXTAREA' ? ' vault-secret--area' : ''}` }, control,
            h('span', { class: 'vault-secret__actions' }, eye, copyIt)),
        conceal(isConcealed) {
            concealed = isConcealed;
            revealed = false;
            apply();
        },
    };
}

function labelled(text, control, hint = null) {
    const target = ['INPUT', 'TEXTAREA', 'SELECT'].includes(control.tagName) ? control
        : control.querySelector('input, textarea, select') ?? control;
    const id = target.id || nextDomId();
    target.id = id;
    return h('div', { class: 'field' }, h('label', { class: 'form-label', for: id }, text), control,
        hint ? h('p', { class: 'form-text' }, hint) : null);
}

function input(attrs = {}) {
    return h('input', { class: 'form-control', autocomplete: 'off', spellcheck: 'false', ...attrs });
}

function requireShortText(text, what) {
    const value = text.normalize('NFC');
    if (bytesOf(value) > SHORT_TEXT_LIMIT) {
        throw new Error(`${what} is too long: shorten it by about ${excess(value, SHORT_TEXT_LIMIT)} characters.`);
    }
    return value;
}

// N: the excess bytes over the text's average bytes per character.
function excess(text, limit) {
    const bytes = bytesOf(text);
    return Math.max(1, Math.ceil((bytes - limit) / (bytes / [...text].length)));
}

/**
 * The editor of one field. ctx: {entry (the model being edited), entries ([{entryId, title}]), fieldsNow()
 * (the editors' current fields, for the TOTP pickers)}. Returns {row, read(), field}.
 */
export function fieldEditor(original, ctx, actions) {
    const field = { ...original, autofill: [...original.autofill] };
    const nameInput = input({ value: field.name, 'aria-label': 'Field name' });
    const type = typeOf(field.type);
    const head = h('div', { class: 'vault-editor__head' }, nameInput,
        h('span', { class: 'text-xs text-muted' }, type?.label ?? field.type),
        button('↑', actions.up, 'ghost', { 'aria-label': 'Move up' }),
        button('↓', actions.down, 'ghost', { 'aria-label': 'Move down' }),
        button('×', actions.remove, 'ghost', { 'aria-label': `Remove ${field.name}` }));
    if (field.raw) {
        return { field, row: h('div', { class: 'vault-editor' }, head,
            h('p', { class: 'small text-muted' }, `A field type from a newer version (${field.type}); kept as it is.`)),
            read: () => ({ ...field, name: nameInput.value.trim() || field.name }) };
    }
    // Controls wrapped by secret() hide their value while "Show as" is not visible; always: true hides it whatever
    // the field shows (a TOTP seed).
    const secrets = [];
    const secret = (control, copyText = null, { always = false } = {}) => {
        const wrapped = secretControl(control, copyText);
        if (always) {
            wrapped.conceal(true);
        } else {
            secrets.push(wrapped);
        }
        return wrapped.el;
    };
    const valueEditor = VALUE_EDITORS[field.type](field, { ...ctx, secret });
    const settings = settingsEditor(field, valueEditor, secrets);
    // The name input above already names the value, so the value's own label is dropped and its control is named
    // for screen readers instead; that name and the editor's messages follow the name as it is typed.
    const named = [...valueEditor.row.querySelectorAll('.form-label')].filter(l => l.textContent === field.name)
        .map(label => {
            const control = valueEditor.row.querySelector(`#${label.htmlFor}`);
            label.remove();
            return control;
        }).filter(Boolean);
    const nameControls = () => named.forEach(control => control.setAttribute('aria-label', field.name));
    nameControls();
    nameInput.addEventListener('input', () => {
        field.name = nameInput.value.trim() || original.name;
        nameControls();
    });
    const fills = fillEditor(field);
    const row = h('div', { class: 'vault-editor' }, head, valueEditor.row, settings.row, fills.row);
    return {
        field,
        row,
        read() {
            const name = requireShortText(nameInput.value.trim(), 'The field name');
            if (name === '') {
                throw new Error('Every field needs a name.');
            }
            const read = valueEditor.read();
            return { ...field, name, ...settings.read(), autofill: fills.read(), ...read };
        },
    };
}

function settingsEditor(field, valueEditor, secrets) {
    const type = typeOf(field.type);
    const show = h('select', { class: 'form-select form-select-sm' },
        type.displays.map(d => h('option', { value: d, selected: d === field.display }, DISPLAY_LABELS[d])));
    const indexed = h('input', { type: 'checkbox', checked: field.indexed });
    const indexedId = nextDomId();
    indexed.id = indexedId;
    const indexedRow = type.indexable === 'optional' ? h('label', { class: 'checkbox-row small', for: indexedId,
        title: 'Indexed: this value is part of the vault\'s index, decrypted at unlock: search finds the entry by it, '
            + 'and the list can show it, without opening the entry.' }, indexed, ' Indexed') : null;
    // A concealed value is never indexed: the box shows that, and gets the person's own choice back afterwards.
    let wanted = indexed.checked;
    indexed.addEventListener('change', () => {
        wanted = indexed.checked;
    });
    const sync = () => {
        indexed.disabled = show.value === 'concealed';
        indexed.checked = !indexed.disabled && wanted;
        secrets.forEach(wrapped => wrapped.conceal(show.value !== 'visible'));
        valueEditor.onDisplay?.(show.value);
    };
    show.addEventListener('change', sync);
    sync();
    return {
        row: h('div', { class: 'cluster vault-editor__settings' },
            labelled('Show as', h('span', { class: 'cluster' }, show, indexedRow))),
        read() {
            const display = show.value;
            const changed = display !== field.display;
            return {
                display,
                // An explicit change replaces a display name a newer client set; otherwise it is kept.
                storedDisplay: changed ? undefined : field.storedDisplay,
                indexed: type.indexable === 'always' ? display === 'visible'
                    : type.indexable === 'optional' && indexed.checked && canIndex(field.type, display),
            };
        },
    };
}

function fillEditor(field) {
    const chosen = new Set(field.autofill);
    const list = h('div', { class: 'cluster' });
    const draw = () => replace(list, [...chosen].map(tag => h('span', { class: 'badge text-bg-secondary badge-sm' },
        FILL_TAGS.find(([token]) => token === tag)?.[1] ?? tag,
        button('×', () => (chosen.delete(tag), draw()), 'ghost', { 'aria-label': `Stop filling ${tag}` }))));
    const add = h('select', { class: 'form-select form-select-sm', 'aria-label': 'Add a fill tag', onchange: e => {
        const value = e.target.value;
        e.target.value = '';
        if (value === 'custom') {
            const tag = window.prompt('A custom fill tag: an autocomplete token or name:inputName');
            if (tag && /^[\x21-\x7e]{1,64}$/.test(tag)) {
                chosen.add(tag);
            }
        } else if (value) {
            chosen.add(value);
        }
        draw();
    } }, h('option', { value: '' }, 'Fills…'), FILL_TAGS.map(([token, name]) => h('option', { value: token }, name)),
        h('option', { value: 'custom' }, 'Custom tag…'));
    draw();
    return { row: h('div', { class: 'cluster small' }, h('span', { class: 'text-muted' }, 'Fills'), list, add),
        read: () => [...chosen] };
}

function clearable(control, onClear) {
    return h('span', { class: 'cluster' }, control, button('Clear', onClear, 'ghost'));
}

function textEditor(field, ctx) {
    const box = input({ value: typeof field.value === 'string' ? field.value : '' });
    return {
        row: labelled(field.name, ctx.secret(box, () => box.value)),
        read() {
            const text = box.value.trim();
            return { value: text === '' ? null : requireShortText(text, field.name) };
        },
    };
}

let zonePickers = 0;

/**
 * A searchable zone list (ARIA combobox): focus shows every zone with the current one active, typing narrows it by
 * any words of the name or offset, and only a listed zone can be picked; Escape or leaving puts the picked one back.
 * `value` reads and sets the picked zone, and picking one fires `input` on `el`.
 */
function zonePicker(initial) {
    const listId = `vault-zones-${++zonePickers}`;
    let picked = initial;
    let choices = [];
    let shown = [];
    let active = -1;
    const box = input({ value: initial, class: 'form-control form-control-sm', role: 'combobox', 'aria-label': 'Time zone',
        'aria-autocomplete': 'list', 'aria-expanded': 'false', 'aria-controls': listId, autocomplete: 'off',
        spellcheck: 'false' });
    const list = h('ul', { id: listId, class: 'vault-zones', role: 'listbox', 'aria-label': 'Time zones', hidden: true });
    const el = h('span', { class: 'vault-zone-picker' }, box, list);
    const setActive = index => {
        list.children[active]?.setAttribute('aria-selected', 'false');
        active = index;
        const option = list.children[active];
        option?.setAttribute('aria-selected', 'true');
        option?.scrollIntoView({ block: 'nearest' });
        box.setAttribute('aria-activedescendant', option ? option.id : '');
    };
    const draw = query => {
        shown = query ? choices.filter(c => t.matchesZone(c, query)) : choices;
        replace(list, shown.length === 0 ? h('li', { class: 'vault-zones__empty' }, 'No time zone matches.')
            : shown.map((c, i) => h('li', { id: `${listId}-${i}`, role: 'option', 'aria-selected': 'false',
                class: c.zone === picked ? 'vault-zones__option vault-zones__option--picked' : 'vault-zones__option',
                onmousedown: event => event.preventDefault(), onclick: () => pick(c.zone) }, c.label)));
        active = -1;
        setActive(query ? (shown.length > 0 ? 0 : -1) : shown.findIndex(c => c.zone === picked));
    };
    const open = () => {
        if (list.hidden) {
            choices = t.zoneChoices(picked);
            list.hidden = false;
            box.setAttribute('aria-expanded', 'true');
            box.value = '';
            box.placeholder = picked;
            draw('');
        }
    };
    const close = () => {
        list.hidden = true;
        box.setAttribute('aria-expanded', 'false');
        box.removeAttribute('aria-activedescendant');
        box.value = picked;
    };
    const pick = zone => {
        const changed = zone !== picked;
        picked = zone;
        close();
        if (changed) {
            el.dispatchEvent(new Event('input', { bubbles: true }));
        }
    };
    box.addEventListener('focus', open);
    box.addEventListener('click', open);
    box.addEventListener('blur', close);
    box.addEventListener('input', event => {
        event.stopPropagation();
        open();
        draw(box.value);
    });
    box.addEventListener('keydown', event => {
        const moves = { ArrowDown: 1, ArrowUp: -1, PageDown: 10, PageUp: -10 };
        if (event.key in moves) {
            event.preventDefault();
            open();
            setActive(Math.min(Math.max(active + moves[event.key], 0), shown.length - 1));
        } else if (event.key === 'Enter' && !list.hidden) {
            event.preventDefault();
            if (shown[active]) {
                pick(shown[active].zone);
            }
        } else if (event.key === 'Escape' && !list.hidden) {
            event.preventDefault();
            event.stopPropagation();
            close();
        }
    });
    return {
        el,
        get value() {
            return picked;
        },
        set value(zone) {
            picked = zone;
            close();
        },
        addEventListener: (type, listener) => el.addEventListener(type, listener),
    };
}

function zonedEditor(field, ctx, kind) {
    const isDate = kind === 'date';
    const stored = field.value;
    const box = input({ type: isDate ? 'date' : 'month', value: stored ? (isDate ? t.formatDay(stored[0]) : t.formatMonth(stored[0])) : '',
        min: isDate ? '0001-01-01' : '0001-01', max: isDate ? '9999-12-31' : '9999-12', placeholder: isDate ? 'YYYY-MM-DD' : 'YYYY-MM' });
    const zone = zonePicker(stored ? stored[1] : t.browserZone());
    const effect = h('span', { class: 'text-xs text-muted' });
    const showEffect = () => {
        const parsed = isDate ? t.parseDay(box.value) : t.parseMonth(box.value);
        if (!typeOf(field.type).expiry || parsed === null || !t.isKnownZone(zone.value) || zone.value === t.browserZone()) {
            effect.textContent = '';
            return;
        }
        const end = isDate ? t.endOfDay(parsed, zone.value) : t.endOfMonth(parsed, zone.value);
        effect.textContent = `ends 23:59 ${zone.value} (${t.formatTimestamp(end - 60000).slice(11, 16)} your time)`;
    };
    box.addEventListener('input', showEffect);
    zone.addEventListener('input', showEffect);
    showEffect();
    return {
        row: labelled(field.name, h('span', { class: 'cluster' }, clearable(ctx.secret(box), () => {
            box.value = '';
            zone.value = t.browserZone();
            showEffect();
        }), zone.el, effect)),
        read() {
            if (box.value.trim() === '') {
                return { value: null };
            }
            const count = isDate ? t.parseDay(box.value) : t.parseMonth(box.value);
            if (count === null) {
                throw new Error(`${field.name}: enter a ${isDate ? 'date as YYYY-MM-DD' : 'month as YYYY-MM'} from year 0001 to 9999.`);
            }
            return { value: [count, zone.value] };
        },
    };
}

function timestampEditor(field, ctx) {
    const zone = t.browserZone();
    const initial = field.value !== null ? t.toLocalInput(field.value, zone) : '';
    const box = input({ type: 'datetime-local', value: initial, min: '0001-01-01T00:00', max: '9999-12-31T23:59' });
    const offsetNote = h('span', { class: 'text-xs text-muted' });
    const choice = h('select', { class: 'form-select form-select-sm', hidden: true, 'aria-label': 'Which of the two times' });
    const refresh = () => {
        const instants = t.instantsOfLocal(box.value, zone) ?? [];
        choice.hidden = instants.length !== 2;
        replace(choice, instants.map(i => h('option', { value: String(i) }, t.formatTimestamp(i, zone))));
        offsetNote.textContent = instants.length === 1 ? t.formatTimestamp(instants[0], zone).slice(17) + ` ${zone}` : '';
    };
    box.addEventListener('input', refresh);
    refresh();
    return {
        row: labelled(field.name, h('span', { class: 'cluster' }, clearable(ctx.secret(box), () => {
            box.value = '';
            refresh();
        }), offsetNote, choice)),
        read() {
            if (box.value === '') {
                return { value: null };
            }
            if (box.value === initial) {
                // The input shows minutes only: an untouched value keeps its seconds and milliseconds.
                return { value: field.value };
            }
            const instants = t.instantsOfLocal(box.value, zone);
            if (instants === null) {
                throw new Error(`${field.name}: enter a date and time.`);
            }
            if (instants.length === 0) {
                throw new Error(`${field.name}: this time doesn't exist in ${zone} (the clocks jump over it).`);
            }
            return { value: instants.length === 1 ? instants[0] : Number(choice.value) };
        },
    };
}

function booleanEditor(field, ctx) {
    const box = h('select', { class: 'form-select form-select-sm' },
        [['', '–'], ['true', 'true'], ['false', 'false']].map(([value, label]) =>
            h('option', { value, selected: String(field.value ?? '') === value }, label)));
    return { row: labelled(field.name, ctx.secret(box)), read: () => ({ value: box.value === '' ? null : box.value === 'true' }) };
}

function passwordEditor(field, ctx) {
    const box = input({ value: field.value ?? '', autocomplete: 'new-password' });
    const strength = h('span', { class: 'text-xs' });
    const breached = h('span', { class: 'text-xs' });
    const setAt = input({ type: 'date', value: field.setAt !== null ? t.formatDay(field.setAt) : '' });
    const unknown = h('input', { type: 'checkbox', checked: field.setAt === null && field.value !== null });
    unknown.id = nextDomId();
    let touched = false;
    const rate = () => {
        replace(breached);
        replace(strength, box.value === '' ? null : strengthBadgeOf(box.value));
    };
    box.addEventListener('input', () => {
        touched = true;
        rate();
    });
    box.addEventListener('change', () => checkBreaches(box, breached));
    const generators = PASSWORD_CHOICES.map(choice => {
        const generate = button(choice.label, () => {
            box.value = randomPassword(choice.characters);
            touched = true;
            rate();
            checkBreaches(box, breached);
        }, 'ghost');
        generate.title = generatorTitle(bitsOfRandomPassword(choice.characters));
        return generate;
    });
    rate();
    return {
        row: h('div', { class: 'vstack gap-3' },
            labelled(field.name, h('div', { class: 'vstack gap-3 vault-password' }, ctx.secret(box, () => box.value),
                h('span', { class: 'cluster vault-password__badges' }, strength, breached))),
            h('div', { class: 'cluster small' }, h('span', { class: 'text-muted' }, 'Generate'), ...generators),
            h('div', { class: 'small' }, labelled('Set on', h('span', { class: 'cluster' }, setAt,
                h('label', { class: 'checkbox-row', for: unknown.id }, unknown, ' Set date unknown')),
            'When it came into use at the service.'))),
        read() {
            const text = box.value;
            if (text === '') {
                return { value: null, setAt: null };
            }
            const value = requireShortText(text, 'The password');
            return { value, setAt: setDateOf(field, value, { touched, typed: setAt.value, unknown: unknown.checked }) };
        },
    };
}

/** The set date a password's editor saves: the typed day, or today when the password changed at the service. */
function setDateOf(field, value, { touched, typed, unknown }) {
    if (unknown) {
        return null;
    }
    const day = typed ? t.parseDay(typed) : null;
    if (typed && day === null) {
        throw new Error(`${field.name}: the set date ${typed} is not a date from year 0001 to 9999.`);
    }
    const untouchedDate = typed === '' || typed === (field.setAt !== null ? t.formatDay(field.setAt) : '');
    if (!touched || value === field.value || !untouchedDate) {
        return day;
    }
    const changedAtService = field.value === null || field.value === undefined
        || window.confirm('Did the password change at the service? OK sets today as its set date; '
            + 'Cancel keeps the old date (a typo fix).');
    return changedAtService ? t.dayOf(Date.now(), t.browserZone()) : day;
}

/** The strength badge of a password, its level's line as the tooltip. */
function strengthBadgeOf(password) {
    const { text, kind, title } = strengthBadge(password);
    const shown = badge(kind, text);
    shown.title = title;
    return shown;
}

/** The Pwned Passwords check of a password, typed or generated, shown in holder. */
function checkBreaches(box, holder) {
    const password = box.value;
    replace(holder);
    if (password === '') {
        return;
    }
    const current = () => box.value === password;
    passwordCount(password).then(count => current() && replace(holder, count > 0
        ? badge('danger', `Appears in known breaches ${count.toLocaleString()} times`)
        : badge('soft', 'Not found in known breaches')),
    error => current() && replace(holder, badge('warn', error instanceof BreachCheckUnavailable ? error.message
        : 'The breach check did not run.')));
}

function multiLineEditor(field, ctx) {
    const area = h('textarea', { class: 'form-control', rows: 5, spellcheck: 'false' });
    const size = h('span', { class: 'text-xs text-muted' });
    const isLong = field.value !== null && typeof field.value === 'object';
    area.value = typeof field.value === 'string' ? field.value : '';
    let loaded = null;
    if (isLong) {
        area.placeholder = 'Loading…';
        area.disabled = true;
        Promise.resolve(field.longText).then(text => {
            loaded = text ?? '';
            area.value = loaded;
            area.disabled = false;
            area.placeholder = '';
            showSize();
        }, error => {
            area.placeholder = `The long note could not be loaded: ${error.message}`;
        });
    }
    const showSize = () => {
        const bytes = bytesOf(area.value);
        size.textContent = bytes > TEXT_LIMIT * 0.8 ? `${Math.ceil(bytes / 1024)} KiB of 256 KiB` : '';
    };
    area.addEventListener('input', showSize);
    return {
        row: labelled(field.name, h('div', { class: 'vstack gap-3' }, ctx.secret(area, () => area.value), size)),
        read() {
            if (isLong && (loaded === null || area.value === loaded)) {
                // Unchanged (or not loaded): the version keeps pointing at the same blob, nothing is uploaded again.
                return { value: field.value };
            }
            const text = area.value.normalize('NFC');
            if (text.trim() === '') {
                return { value: null };
            }
            if (bytesOf(text) > LONG_TEXT_LIMIT) {
                throw new Error(`${field.name} is too long: shorten it by about ${excess(text, LONG_TEXT_LIMIT)} characters.`);
            }
            // Long notes become a blob on save (C13); the model carries the text until it is uploaded.
            return bytesOf(text) > TEXT_LIMIT ? { value: { pendingText: text }, longText: text } : { value: text };
        },
    };
}

function urlEditor(field, ctx) {
    const box = input({ value: field.value ?? '', placeholder: 'https://', type: 'url', inputmode: 'url' });
    const note = h('p', { class: 'form-text' });
    let display = field.display;
    const check = () => {
        try {
            const { value, added } = box.value.trim() ? normalizeUrl(box.value) : { value: '', added: '' };
            note.textContent = [added ? `Saved as ${value}` : '', dnsLimitProblem(value) ?? ''].filter(Boolean).join(' ');
        } catch (error) {
            note.textContent = error.message;
        }
    };
    box.addEventListener('input', check);
    check();
    return {
        row: h('div', {}, labelled(field.name, ctx.secret(box, () => box.value)), note),
        onDisplay: d => {
            display = d;
        },
        read() {
            if (box.value.trim() === '') {
                return { value: null, confirmations: [] };
            }
            const { value, added } = normalizeUrl(box.value);
            const confirmations = added ? [`${field.name} is saved as ${value}.`] : [];
            if (display === 'visible' && /^[a-z][a-z0-9+.-]*:\/\/[^/?#]*@/i.test(value)) {
                confirmations.push(`${field.name} contains a password. If indexed, it will be shown in the entry list and `
                    + 'decrypted at every unlock. Choose "Origin only" to hide it.');
            }
            return { value, confirmations };
        },
    };
}

function emailEditor(field, ctx) {
    const parsed = field.value ? parseMailbox(field.value) : { name: '', address: '' };
    const name = input({ value: parsed.name, placeholder: 'Name (optional)' });
    const address = input({ value: parsed.address, type: 'email', placeholder: 'address@example.com' });
    return {
        row: labelled(field.name, h('span', { class: 'cluster' }, ctx.secret(name), ctx.secret(address, () => address.value))),
        read() {
            const who = name.value.trim();
            const where = address.value.trim();
            if (where === '') {
                return { value: null };
            }
            if (/[<>"\r\n]/.test(who)) {
                throw new Error(`${field.name}: the name cannot contain <, >, " or line breaks.`);
            }
            if (!/^[^@\s]+@[^@\s]+$/.test(where)) {
                throw new Error(`${field.name}: ${where} is not an email address.`);
            }
            return { value: requireShortText(who ? `${who} <${where}>` : where, field.name) };
        },
    };
}

function totpEditor(field, ctx) {
    const box = input({ value: field.value ?? '', placeholder: 'Base32 seed or otpauth:// link' });
    const issuer = h('select', { class: 'form-select form-select-sm' });
    const account = h('select', { class: 'form-select form-select-sm' });
    const fillPickers = () => {
        const candidates = ctx.fieldsNow().filter(f => f.id !== field.id && ['single-line-text', 'email-address'].includes(f.type));
        replace(issuer, h('option', { value: '' }, 'the title'),
            candidates.map(f => h('option', { value: f.id, selected: f.id === field.issuerField }, f.name)));
        replace(account, h('option', { value: '' }, 'no account'),
            candidates.map(f => h('option', { value: f.id, selected: f.id === field.accountField }, f.name)));
    };
    issuer.addEventListener('focus', fillPickers);
    account.addEventListener('focus', fillPickers);
    fillPickers();
    return {
        row: h('div', { class: 'vstack gap-3' }, labelled(field.name, ctx.secret(box, () => box.value, { always: true })),
            h('div', { class: 'cluster small' }, labelled('Issuer from', issuer), labelled('Account from', account))),
        read() {
            const text = box.value.trim();
            const links = { issuerField: issuer.value ? Number(issuer.value) : null,
                accountField: account.value ? Number(account.value) : null };
            if (text === '') {
                return { value: null, ...links };
            }
            if (text === field.value) {
                return { value: text, ...links };
            }
            const read = readTotpInput(text);
            return { value: read.stored, ...links, imported: { issuer: read.issuer, account: read.account } };
        },
    };
}

function cardEditor(field, ctx) {
    const box = input({ value: field.value ?? '', inputmode: 'numeric', autocomplete: 'off' });
    return {
        row: labelled(field.name, ctx.secret(box, () => box.value.replace(/\s/g, ''))),
        read() {
            const text = box.value.trim().replace(/\s+/g, ' ');
            if (text === '') {
                return { value: null };
            }
            const digits = text.replace(/[\s-]/g, '');
            if (!/^\d{12,19}$/.test(digits)) {
                throw new Error(`${field.name}: a card number has 12 to 19 digits.`);
            }
            if (!luhn(digits)) {
                throw new Error(`${field.name}: that card number fails its check digit; check for a typo.`);
            }
            return { value: text };
        },
    };
}

function luhn(digits) {
    let sum = 0;
    for (let i = 0; i < digits.length; i++) {
        let d = Number(digits[digits.length - 1 - i]);
        if (i % 2 === 1) {
            d *= 2;
            d -= d > 9 ? 9 : 0;
        }
        sum += d;
    }
    return sum % 10 === 0;
}

const TOO_LARGE = 'too large for a field. Add it to the entry as an attachment instead.';

/** ctx.attach(file), when given, adds a file to the entry's attachments: the way out for a file over 8 KiB. */
function binaryEditor(field, ctx) {
    let encoding = 'hex';
    const box = h('textarea', { class: 'form-control vault-mono vault-blob-input', rows: 3, spellcheck: 'false',
        autocomplete: 'off' });
    box.value = field.value ? toHex(field.value) : '';
    const size = h('span', { class: 'text-xs' });
    const offer = h('span', { class: 'cluster small' });
    const bytesNow = () => box.value.trim() ? BINARY_ENCODINGS[encoding].from(box.value) : new Uint8Array(0);
    const showSize = () => {
        replace(offer);
        try {
            const count = bytesNow().length;
            const over = count > BINARY_LIMIT;
            size.className = `text-xs ${over ? 'text-danger' : 'text-muted'}`;
            size.textContent = count === 0 ? ''
                : `${count.toLocaleString()} of ${BINARY_LIMIT.toLocaleString()} bytes${over ? `: ${TOO_LARGE}` : ''}`;
        } catch (failure) {
            size.className = 'text-xs text-warning';
            size.textContent = failure.message;
        }
    };
    const setBytes = bytes => {
        box.value = BINARY_ENCODINGS[encoding].to(bytes);
        showSize();
    };
    box.addEventListener('input', showSize);
    const picker = h('select', { class: 'form-select form-select-sm', 'aria-label': 'Encoding', onchange: e => {
        try {
            const bytes = bytesNow();
            encoding = e.target.value;
            box.value = bytes.length > 0 ? BINARY_ENCODINGS[encoding].to(bytes) : '';
            showSize();
        } catch {
            e.target.value = encoding;
        }
    } }, Object.entries(BINARY_ENCODINGS).map(([key, e]) => h('option', { value: key }, e.label)));
    const chooser = h('input', { type: 'file', hidden: true, onchange: async e => {
        const file = e.target.files[0];
        e.target.value = '';
        if (file) {
            await loadFile(file);
        }
    } });
    const loadFile = async file => {
        if (file.size <= BINARY_LIMIT) {
            setBytes(new Uint8Array(await file.arrayBuffer()));
            return;
        }
        size.className = 'text-xs text-danger';
        size.textContent = `${file.name} is ${file.size.toLocaleString()} bytes: ${TOO_LARGE}`;
        if (ctx.attach) {
            const status = h('span');
            const attach = button('Attach instead', () => busy(attach, status, async () => {
                await ctx.attach(file);
                size.className = 'text-xs text-muted';
                size.textContent = `${file.name} is attached to the entry; it is uploaded when you save.`;
                replace(offer);
            }), 'ghost');
            replace(offer, attach, status);
        }
    };
    // Random bytes in the chosen encoding; no badge and no breach check, which mean nothing for random bytes.
    const generators = KEY_CHOICES.map(choice => {
        const generate = button(choice.label, () => setBytes(randomKey(choice.bytes)), 'ghost');
        generate.title = `${choice.bytes} random bytes`;
        return generate;
    });
    showSize();
    return {
        row: h('div', { class: 'vstack gap-3' },
            labelled(field.name, h('div', { class: 'vstack gap-3' },
                h('span', { class: 'cluster vault-blob-row' }, ctx.secret(box, () => box.value), picker), size, offer)),
            h('div', { class: 'cluster small' }, h('span', { class: 'text-muted' }, 'Generate'), ...generators,
                h('span', { class: 'text-muted' }, 'File'), button('Load from file', () => chooser.click(), 'ghost'),
                chooser)),
        read() {
            const bytes = bytesNow();
            if (bytes.length === 0) {
                return { value: null };
            }
            if (bytes.length > BINARY_LIMIT) {
                throw new Error(`${field.name} is ${bytes.length.toLocaleString()} bytes, over the `
                    + `${BINARY_LIMIT.toLocaleString()} a field may hold: ${TOO_LARGE}`);
            }
            return { value: bytes };
        },
    };
}

function linkEditor(field, ctx) {
    const targets = ctx.entries.filter(e => e.entryId !== ctx.entryId);
    // A link to an entry this person cannot see is kept as it is, never dropped by saving.
    const hidden = field.value && !targets.some(e => e.entryId === field.value)
        ? h('option', { value: field.value, selected: true }, 'An entry you cannot see (kept)') : null;
    const box = h('select', { class: 'form-select' }, h('option', { value: '' }, '–'), hidden,
        targets.map(e => h('option', { value: e.entryId, selected: e.entryId === field.value }, e.title)));
    return { row: labelled(field.name, ctx.secret(box)), read: () => ({ value: box.value || null }) };
}

const VALUE_EDITORS = {
    'boolean': booleanEditor,
    'timestamp': timestampEditor,
    'expiry-timestamp': timestampEditor,
    'date': (field, ctx) => zonedEditor(field, ctx, 'date'),
    'expiry-date': (field, ctx) => zonedEditor(field, ctx, 'date'),
    'month': (field, ctx) => zonedEditor(field, ctx, 'month'),
    'expiry-month': (field, ctx) => zonedEditor(field, ctx, 'month'),
    'single-line-text': textEditor,
    'password': passwordEditor,
    'multi-line-text': multiLineEditor,
    'url': urlEditor,
    'email-address': emailEditor,
    'totp': totpEditor,
    'payment-card-number': cardEditor,
    'binary': binaryEditor,
    'entry-link': linkEditor,
};

/** The picker of a new field's display type. */
export function typePicker(onPick) {
    const box = h('select', { class: 'form-select form-select-sm', 'aria-label': 'Add a field', onchange: e => {
        if (e.target.value) {
            onPick(e.target.value);
        }
        e.target.value = '';
    } }, h('option', { value: '' }, 'Add a field…'),
        Object.entries(TYPES).map(([name, type]) => h('option', { value: name }, type.label)));
    return box;
}

export { newField };

// Masking types: the writer derives a masked form by the current rules;
// a reader never derives it again, it only checks that the form shows real parts of the value, in order.

import { cutUrl, MASK, originOnly } from './urls.js';

export const NOTABLE_EMAIL_DOMAINS = new Set([
    'gmail.com', 'yahoo.com', 'hotmail.com', 'aol.com', 'hotmail.co.uk', 'hotmail.fr', 'msn.com',
    'yahoo.fr', 'wanadoo.fr', 'orange.fr', 'comcast.net', 'yahoo.co.uk', 'yahoo.com.br',
    'yahoo.co.in', 'live.com', 'rediffmail.com', 'free.fr', 'gmx.de', 'web.de', 'yandex.ru',
    'ymail.com', 'libero.it', 'outlook.com', 'uol.com.br', 'bol.com.br', 'mail.ru', 'cox.net',
    'hotmail.it', 'sbcglobal.net', 'sfr.fr', 'live.fr', 'verizon.net', 'live.co.uk',
    'googlemail.com', 'yahoo.es', 'ig.com.br', 'live.nl', 'bigpond.com', 'terra.com.br',
    'yahoo.it', 'neuf.fr', 'yahoo.de', 'alice.it', 'rocketmail.com', 'att.net', 'laposte.net',
    'facebook.com', 'bellsouth.net', 'yahoo.in', 'hotmail.es', 'charter.net', 'yahoo.ca',
    'yahoo.com.au', 'rambler.ru', 'hotmail.de', 'tiscali.it', 'shaw.ca', 'yahoo.co.jp', 'sky.com',
    'netease.com', 'qq.com', 'hey.com', 'hushmail.com', 'icloud.com', 'kolabnow.com', 'mail.com',
    'lycos.com', 'mailfence.com', 'posteo.net', 'protonmail.com', 'runbox.com', 'tutanota.com',
]);

// Leading digits (IIN ranges) to brand, longest prefixes first where ranges overlap.
const CARD_BRANDS = [
    ['American Express', [[34, 34], [37, 37]]],
    ['Diners Club', [[300, 305], [36, 36], [38, 39]]],
    ['Discover', [[6011, 6011], [644, 649], [65, 65]]],
    ['JCB', [[3528, 3589]]],
    ['UnionPay', [[62, 62]]],
    ['Mastercard', [[51, 55], [2221, 2720]]],
    ['Maestro', [[50, 50], [56, 58], [6304, 6304], [6759, 6759], [676770, 676774]]],
    ['Visa', [[4, 4]]],
];
export const CARD_BRAND_NAMES = new Set(CARD_BRANDS.map(([name]) => name));

const segmenter = new Intl.Segmenter(undefined, { granularity: 'grapheme' });

function graphemes(text) {
    return [...segmenter.segment(text)].map(s => s.segment);
}

function isLetterOrDigit(character) {
    return /^[\p{L}\p{N}]/u.test(character);
}

/** The value with separators (anything not a letter or digit) removed. */
export function withoutSeparators(text) {
    return graphemes(text).filter(isLetterOrDigit).join('');
}

/** The count rule: r = min(shown, n - hidden) characters revealed, split start/end as the type says. */
function countRule(characters, shown, hidden, startShare) {
    const n = characters.length;
    const r = Math.min(shown, n - hidden);
    if (r < 1) {
        return MASK;
    }
    const start = startShare ? Math.floor(r / 2) : 0;
    const end = r - start;
    return characters.slice(0, start).join('') + MASK + characters.slice(n - end).join('');
}

export function firstTwoLastTwo(text) {
    return countRule(graphemes(text), 4, 8, true);
}

function lastN(text, shown) {
    return countRule(graphemes(text).filter(isLetterOrDigit), shown, 6, false);
}

/** Splits an RFC 5322 mailbox `Name <address>` or a bare address: {name, local, domain}. */
export function parseMailbox(value) {
    const named = /^(.*?)\s*<([^<>]*)>$/s.exec(value);
    const name = named ? named[1] : '';
    const address = named ? named[2] : value;
    const at = address.lastIndexOf('@');
    return { name, address, local: at < 0 ? address : address.slice(0, at), domain: at < 0 ? '' : address.slice(at + 1) };
}

export function emailMask(value) {
    const { name, local, domain } = parseMailbox(value);
    const lower = domain.toLowerCase();
    const dot = domain.lastIndexOf('.');
    const shownDomain = NOTABLE_EMAIL_DOMAINS.has(lower) ? domain
        : dot < 0 ? firstTwoLastTwo(domain) : firstTwoLastTwo(domain.slice(0, dot)) + domain.slice(dot);
    const address = `${firstTwoLastTwo(local)}@${shownDomain}`;
    return name ? `${firstTwoLastTwo(name)} <${address}>` : address;
}

export function cardBrand(number) {
    const digits = number.replace(/\D/g, '');
    for (const [name, ranges] of CARD_BRANDS) {
        for (const [low, high] of ranges) {
            const width = String(low).length;
            const prefix = Number(digits.slice(0, width));
            if (digits.length >= width && prefix >= low && prefix <= high) {
                return name;
            }
        }
    }
    return null;
}

export function paymentCardSuffix(number) {
    const brand = cardBrand(number);
    const masked = lastN(number, 4);
    return brand ? `${brand} ${masked}` : masked;
}

/** The masked form of value under a masking type the writer knows; throws for a name it does not know. */
export function maskedForm(maskingType, value) {
    switch (maskingType) {
        case 'first-two-last-two':
            return firstTwoLastTwo(value);
        case 'last-four':
            return lastN(value, 4);
        case 'last-three':
            return lastN(value, 3);
        case 'email-mask':
            return emailMask(value);
        case 'origin-only':
            return originOnly(value);
        case 'payment-card-suffix':
            return paymentCardSuffix(value);
        default:
            throw new TypeError(`unknown masking type ${maskingType}`);
    }
}

/** The index form of a visible URL: itself when it fits 255 B, else its cut form. */
export function indexedUrl(value) {
    return cutUrl(value);
}

/** Whether every piece between `••••`s is a real part of value: a prefix, a suffix, the middle ones in order. */
function piecesFit(form, value) {
    const pieces = form.split(MASK);
    if (pieces.length < 2) {
        return false;
    }
    const first = pieces[0];
    const last = pieces.at(-1);
    if (!value.startsWith(first)) {
        return false;
    }
    let position = first.length;
    for (const piece of pieces.slice(1, -1)) {
        const found = value.indexOf(piece, position);
        if (found < 0) {
            return false;
        }
        position = found + piece.length;
    }
    return value.endsWith(last) && value.length - last.length >= position;
}

function piecesFitWithoutSeparators(form, value) {
    const pieces = form.split(MASK).map(withoutSeparators);
    return piecesFit(pieces.join(MASK), withoutSeparators(value));
}

/**
 * The reader's check that a masked or cut form shows only real parts of the value, in order. display is the
 * body's `display` as stored; a visible field with a displayValue is a cut URL. A masking type this reader
 * does not know is checked generically, separators removed.
 */
export function maskedFormFits(display, form, value) {
    switch (display) {
        case 'visible':
        case 'first-two-last-two':
        case 'email-mask':
        case 'origin-only':
            return piecesFit(form, value);
        case 'last-four':
        case 'last-three':
            return piecesFitWithoutSeparators(form, value);
        case 'payment-card-suffix': {
            // The brand is a label, not part of the value: it must be a known name or absent.
            if (form.startsWith(MASK)) {
                return piecesFitWithoutSeparators(form, value);
            }
            const at = form.indexOf(` ${MASK}`);
            return at > 0 && CARD_BRAND_NAMES.has(form.slice(0, at))
                && piecesFitWithoutSeparators(form.slice(at + 1), value);
        }
        default:
            return piecesFitWithoutSeparators(form, value);
    }
}

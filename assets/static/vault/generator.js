// Generated passwords, passphrases and keys from the browser's CSPRNG with rejection sampling, the strength estimate
// of any password, and the rules a typed vault password must meet.

import { looksRandom80BitToken, MIN_VAULT_PASSWORD } from './crypto.js';
import { WORDS } from './wordlist.js';

const LOWER = 'abcdefghijkmnopqrstuvwxyz';
const UPPER = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
const DIGITS = '23456789';
const CHARACTERS = LOWER + UPPER + DIGITS;

/** The generate buttons of a password field: characters from the 57, true entropy in the tooltip. */
export const PASSWORD_CHOICES = Object.freeze([
    { label: 'Good password', characters: 12 },
    { label: 'Strong password', characters: 16 },
    { label: '128 bit key', characters: 22 },
    { label: '256 bit key', characters: 44 },
]);

/** The generate buttons of a binary field: random bytes. */
export const KEY_CHOICES = Object.freeze([
    { label: '128 bit key', bytes: 16 },
    { label: '256 bit key', bytes: 32 },
]);

/** The vault password's two generators, about equally strong: the choice is only which is easier to learn. */
export const VAULT_PASSWORD = Object.freeze({ words: 9, characters: 16 });

function uniform(limit) {
    const bound = Math.floor(2 ** 32 / limit) * limit;
    const word = new Uint32Array(1);
    do {
        crypto.getRandomValues(word);
    } while (word[0] >= bound);
    return word[0] % limit;
}

function pick(alphabet) {
    return alphabet[uniform(alphabet.length)];
}

function hasEveryKind(password) {
    return [LOWER, UPPER, DIGITS].every(kind => [...password].some(c => kind.includes(c)));
}

/** length characters without lookalikes, drawn again until it holds a lowercase letter, an uppercase letter and a digit. */
export function randomPassword(length) {
    let password;
    do {
        password = Array.from({ length }, () => pick(CHARACTERS)).join('');
    } while (!hasEveryKind(password));
    return password;
}

export function passphrase(words) {
    return Array.from({ length: words }, () => pick(WORDS)).join('-');
}

export function randomKey(bytes) {
    return crypto.getRandomValues(new Uint8Array(bytes));
}

/** The true entropy of randomPassword(length), to one decimal; the class rule is left out. */
export function bitsOfRandomPassword(length) {
    return Math.round(length * Math.log2(CHARACTERS.length) * 10) / 10;
}

export function bitsOfPassphrase(words) {
    return Math.round(words * Math.log2(WORDS.length) * 10) / 10;
}

// ------------------------------------------------------------------------------------------------ estimate

function classOf(c) {
    if (c >= '0' && c <= '9') {
        return 'digit';
    }
    if (/\p{Lu}/u.test(c)) {
        return 'upper';
    }
    return /\p{L}/u.test(c) ? 'lower' : 'other';
}

function poolOf(name, characters) {
    switch (name) {
        case 'lower':
        case 'upper':
            // 33: a typical one-case alphabet of a European language; see the design note.
            return characters.some(c => c > '\x7f') ? 33 : 26;
        case 'digit':
            return 10;
        default:
            return new Set(characters).size;
    }
}

/** Each class present: its characters, the number of separate places they stand in, and its pool. */
function classesOf(characters) {
    const classes = new Map();
    let previous = null;
    for (const c of characters) {
        const name = classOf(c);
        const found = classes.get(name) ?? { name, characters: [], places: 0 };
        found.characters.push(c);
        found.places += name === previous ? 0 : 1;
        classes.set(name, found);
        previous = name;
    }
    return [...classes.values()].map(found => ({ ...found, pool: poolOf(found.name, found.characters) }));
}

function counts(found, main) {
    return found === main || found.name === 'other'
        || (new Set(found.characters).size >= 2 && found.places >= 2);
}

/**
 * The strength in bits the password would have if its characters had been chosen at random: its length, capped at
 * twice its distinct characters, times log2 of the pools of the classes that count.
 */
export function estimatedBits(password) {
    const characters = [...password];
    const classes = classesOf(characters);
    const main = [...classes].sort((a, b) => b.characters.length - a.characters.length || b.pool - a.pool)[0];
    const pool = classes.filter(found => counts(found, main)).reduce((sum, found) => sum + found.pool, 0);
    const length = Math.min(characters.length, 2 * new Set(characters).size);
    return pool < 2 ? 0 : Math.floor(length * Math.log2(pool));
}

const LEVELS = [
    { below: 32, text: 'very weak', kind: 'danger',
        withstands: 'Withstands only a service that locks after a few wrong tries, like a card\'s PIN.' },
    { below: 48, text: 'weak', kind: 'danger',
        withstands: 'Withstands online guessing at a site that limits attempts, but not a leaked password database.' },
    { below: 64, text: 'fair', kind: 'warn',
        withstands: 'Withstands a leaked password database only if it was hashed slowly.' },
    { below: 80, text: 'good', kind: 'success',
        withstands: 'Withstands a leaked password database, except a fast-hashed one attacked for this password alone.' },
    { below: 96, text: 'strong', kind: 'success',
        withstands: 'Withstands any offline attack today, even on a fast hash.' },
    { below: Infinity, text: 'very strong', kind: 'success',
        withstands: 'Withstands offline attacks for decades, as guessing gets cheaper.' },
];

/** The level of an estimate: {text, kind, withstands}, kind being the badge kind and withstands its tooltip. */
export function strengthLevel(bits) {
    const { text, kind, withstands } = LEVELS.find(level => bits < level.below);
    return { text, kind, withstands };
}

/** The badge of a password: `Roughly 83 bits for randomly chosen characters: strong`, with its tooltip and kind. */
export function strengthBadge(password) {
    const bits = estimatedBits(password);
    const level = strengthLevel(bits);
    return { text: `Roughly ${bits} bits for randomly chosen characters: ${level.text}`, kind: level.kind,
        title: level.withstands };
}

/** The tooltip of a generate button: the level and the true entropy of what it makes. */
export function generatorTitle(bits) {
    const { text } = strengthLevel(bits);
    return `${text[0].toUpperCase()}${text.slice(1)}: ${bits.toFixed(1)} bits`;
}

// ------------------------------------------------------------------------------------------- vault password

const VAULT_PASSWORD_SHAPE = `${VAULT_PASSWORD.words} random words or ${VAULT_PASSWORD.characters} random characters`;
const USE_GENERATORS = `Use ${VAULT_PASSWORD_SHAPE}; the Generate buttons make either.`;

export const VAULT_PASSWORD_HINT = `At least ${MIN_VAULT_PASSWORD} characters, and not your sign-in password: `
    + `${VAULT_PASSWORD_SHAPE}, whichever you find easier to learn.`;

/** What is wrong with a typed vault password by the rules that need no network, or null; the breach check is apart. */
export function vaultPasswordProblem(password) {
    if ([...password].length < MIN_VAULT_PASSWORD) {
        return `The vault password needs at least ${MIN_VAULT_PASSWORD} characters. ${USE_GENERATORS}`;
    }
    if (!looksRandom80BitToken(password)) {
        return 'That vault password is too regular: too few different characters, or steps that repeat, as in abcabc '
            + `or 13579. ${USE_GENERATORS}`;
    }
    if (/^[0-9]+$/.test(password)) {
        return `A vault password of digits only is too easy to guess; add letters. ${USE_GENERATORS}`;
    }
    return null;
}

export function breachedVaultPasswordProblem(count) {
    return `That vault password appears in known breaches ${count.toLocaleString()} times; choose another. ${USE_GENERATORS}`;
}

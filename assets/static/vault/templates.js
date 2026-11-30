// The built-in entry templates: the fields a new entry starts with. They
// live in the page code on purpose: a template decides what is visible and indexed, so one the server could change
// could put a password into the index. The entry does not record its template.

import { canIndex } from './field-types.js';

/** One template field; for a TOTP, `account` names the field that gives the account. */
function field(name, type, display, indexed, autofill = [], extra = {}) {
    return { name, type, display, indexed, autofill, ...extra };
}

const VISIBLE = 'visible';
const CONCEALED = 'concealed';
const TEXT = 'single-line-text';

const DOCUMENT_HEAD = [
    field('holder', TEXT, VISIBLE, true),
    field('number', TEXT, 'last-three', true),
    field('issuing country', TEXT, VISIBLE, true),
];

export const TEMPLATES = Object.freeze([
    { key: 'login', label: 'Login', fields: [
        field('username', TEXT, VISIBLE, true, ['username']),
        field('password', 'password', CONCEALED, false, ['current-password']),
        field('website', 'url', VISIBLE, true),
        field('one-time code', 'totp', VISIBLE, false, ['one-time-code'], { account: 'username' }),
    ] },
    { key: 'payment-card', symbol: 'card', label: 'Payment card', fields: [
        field('cardholder name', TEXT, VISIBLE, false, ['cc-name']),
        field('card number', 'payment-card-number', 'payment-card-suffix', true, ['cc-number']),
        field('expiry', 'expiry-month', VISIBLE, true, ['cc-exp']),
        field('security code', TEXT, CONCEALED, false, ['cc-csc']),
        field('PIN', TEXT, CONCEALED, false),
    ] },
    { key: 'bank-account', symbol: 'bank', label: 'Bank account', fields: [
        field('bank', TEXT, VISIBLE, true),
        field('account holder', TEXT, VISIBLE, false),
        field('IBAN', TEXT, 'last-four', true),
        field('BIC / SWIFT', TEXT, VISIBLE, false),
        field('online banking', 'entry-link', VISIBLE, false),
    ] },
    { key: 'secure-note', symbol: 'note', label: 'Secure note', fields: [
        field('notes', 'multi-line-text', CONCEALED, false),
    ] },
    { key: 'passport', symbol: 'passport', label: 'Passport', fields: [
        ...DOCUMENT_HEAD,
        field('nationality', TEXT, VISIBLE, false),
        field('date of birth', 'date', VISIBLE, false, ['bday']),
        field('sex', TEXT, VISIBLE, false),
        field('place of birth', TEXT, VISIBLE, false),
        field('personal number', TEXT, CONCEALED, false),
        field('issuing authority', TEXT, VISIBLE, false),
        field('date of issue', 'date', VISIBLE, false),
        field('expiry', 'expiry-date', VISIBLE, true),
    ] },
    { key: 'identity-card', symbol: 'id-card', label: 'Identity card', fields: [
        ...DOCUMENT_HEAD,
        field('nationality', TEXT, VISIBLE, false),
        field('date of birth', 'date', VISIBLE, false, ['bday']),
        field('sex', TEXT, VISIBLE, false),
        field('place of birth', TEXT, VISIBLE, false),
        field('parents\' given names', TEXT, VISIBLE, false),
        field('family name at birth', TEXT, VISIBLE, false),
        field('personal number', TEXT, CONCEALED, false),
        field('issuing authority', TEXT, VISIBLE, false),
        field('date of issue', 'date', VISIBLE, false),
        field('expiry', 'expiry-date', VISIBLE, true),
        field('card access number', TEXT, CONCEALED, false),
    ] },
    { key: 'driving-licence', symbol: 'car', label: 'Driving licence', fields: [
        ...DOCUMENT_HEAD,
        field('categories', TEXT, VISIBLE, true),
        field('date of birth', 'date', VISIBLE, false, ['bday']),
        field('place of birth', TEXT, VISIBLE, false),
        field('personal number', TEXT, CONCEALED, false),
        field('issuing authority', TEXT, VISIBLE, false),
        field('date of issue', 'date', VISIBLE, false),
        field('expiry', 'expiry-date', VISIBLE, true),
        field('restrictions', TEXT, VISIBLE, false),
        field('category dates', 'multi-line-text', VISIBLE, false),
    ] },
    { key: 'wi-fi', symbol: 'wifi', label: 'Wi-Fi', fields: [
        field('network name', TEXT, VISIBLE, true),
        field('password', 'password', CONCEALED, false),
        field('security', TEXT, VISIBLE, false),
    ] },
    { key: 'server', symbol: 'server', label: 'Server / SSH', fields: [
        field('host', 'url', VISIBLE, true),
        field('username', TEXT, VISIBLE, true, ['username']),
        field('password', 'password', CONCEALED, false, ['current-password']),
        field('private key', 'multi-line-text', CONCEALED, false),
        field('host key fingerprint', TEXT, VISIBLE, false),
    ] },
    { key: 'api-key', label: 'API key', fields: [
        field('service', 'url', VISIBLE, true),
        field('key ID', TEXT, VISIBLE, true),
        field('secret', TEXT, 'last-four', true),
        field('expiry', 'expiry-date', VISIBLE, true),
    ] },
    { key: 'software-licence', symbol: 'license', label: 'Software licence', fields: [
        field('product', TEXT, VISIBLE, true),
        field('licence key', TEXT, CONCEALED, false),
        field('licensed to', 'email-address', VISIBLE, false),
        field('purchase date', 'date', VISIBLE, false),
        field('expiry', 'expiry-date', VISIBLE, true),
    ] },
]);

/** The symbol a new entry from the template starts with, or null for the title letter. */
export function templateSymbol(key) {
    return TEMPLATES.find(t => t.key === key)?.symbol ?? null;
}

/** The fields a new entry from the template starts with: ids 1 to n in order, every value not set. */
export function templateFields(key) {
    const template = TEMPLATES.find(t => t.key === key);
    if (!template) {
        throw new Error(`No entry template ${key}.`);
    }
    const ids = new Map(template.fields.map((f, i) => [f.name, i + 1]));
    return template.fields.map(({ account, ...f }, i) => ({
        ...f,
        id: i + 1,
        autofill: [...f.autofill],
        indexed: f.indexed && canIndex(f.type, f.display),
        value: null,
        setAt: null,
        issuerField: null,
        accountField: account ? ids.get(account) : null,
    }));
}

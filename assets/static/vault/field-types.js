// The display types of entry fields: storage, what "Show as" offers, whether the value may be
// indexed, and the defaults a new field starts with (display, indexed, fill tags).

const VISIBLE_CONCEALED = ['visible', 'concealed'];

/**
 * indexable: 'always' (when visible, no option), 'optional' or 'never'. displays lists visible, the masking
 * types, then concealed, in the order "Show as" offers them.
 */
export const TYPES = Object.freeze({
    'boolean': { label: 'Yes / no', storage: 'boolean', displays: VISIBLE_CONCEALED, display: 'visible',
        indexable: 'always', indexed: true },
    'timestamp': { label: 'Date and time', storage: 'timestamp', displays: VISIBLE_CONCEALED, display: 'visible',
        indexable: 'optional', indexed: false },
    'date': { label: 'Date', storage: 'date', displays: VISIBLE_CONCEALED, display: 'visible',
        indexable: 'optional', indexed: true },
    'month': { label: 'Month', storage: 'month', displays: VISIBLE_CONCEALED, display: 'visible',
        indexable: 'optional', indexed: true },
    'expiry-timestamp': { label: 'Expiry date and time', storage: 'timestamp', displays: VISIBLE_CONCEALED,
        display: 'visible', indexable: 'optional', indexed: true, expiry: true },
    'expiry-date': { label: 'Expiry date', storage: 'date', displays: VISIBLE_CONCEALED, display: 'visible',
        indexable: 'optional', indexed: true, expiry: true },
    'expiry-month': { label: 'Expiry month', storage: 'month', displays: VISIBLE_CONCEALED, display: 'visible',
        indexable: 'optional', indexed: true, expiry: true, autofill: ['cc-exp'] },
    'single-line-text': { label: 'Single-line text', storage: 'short-text',
        displays: ['visible', 'first-two-last-two', 'last-four', 'last-three', 'concealed'], display: 'visible',
        indexable: 'optional', indexed: true },
    'password': { label: 'Password', storage: 'short-text', displays: VISIBLE_CONCEALED, display: 'concealed',
        indexable: 'never', indexed: false, autofill: ['current-password'] },
    'multi-line-text': { label: 'Multi-line text', storage: 'text', displays: VISIBLE_CONCEALED, display: 'visible',
        indexable: 'never', indexed: false },
    'url': { label: 'Web address', storage: 'url', displays: ['visible', 'origin-only', 'concealed'],
        display: 'visible', indexable: 'optional', indexed: true },
    'email-address': { label: 'Email address', storage: 'short-text', displays: ['visible', 'email-mask', 'concealed'],
        display: 'visible', indexable: 'optional', indexed: true, autofill: ['email'] },
    'totp': { label: 'One-time code', storage: 'short-text', displays: VISIBLE_CONCEALED, display: 'visible',
        indexable: 'never', indexed: false, autofill: ['one-time-code'] },
    'payment-card-number': { label: 'Card number', storage: 'short-text',
        displays: ['visible', 'payment-card-suffix', 'concealed'], display: 'payment-card-suffix',
        indexable: 'optional', indexed: true, autofill: ['cc-number'] },
    'binary': { label: 'Binary', storage: 'binary', displays: VISIBLE_CONCEALED, display: 'concealed',
        indexable: 'never', indexed: false },
    'entry-link': { label: 'Link to an entry', storage: 'short-text', displays: VISIBLE_CONCEALED, display: 'visible',
        indexable: 'optional', indexed: true },
});

export const DISPLAY_LABELS = Object.freeze({
    'visible': 'Visible',
    'concealed': 'Concealed',
    'first-two-last-two': 'First two and last two',
    'last-four': 'Last four',
    'last-three': 'Last three',
    'email-mask': 'Masked address',
    'origin-only': 'Origin only',
    'payment-card-suffix': 'Brand and last four',
});

/** The fill tags the editor offers by name; any other printable ASCII tag is a custom one. */
export const FILL_TAGS = Object.freeze([
    ['username', 'Username'], ['current-password', 'Password'], ['new-password', 'New password'],
    ['one-time-code', 'One-time code'], ['email', 'Email'], ['tel', 'Phone'], ['cc-number', 'Card number'],
    ['cc-exp', 'Card expiry'], ['cc-csc', 'Security code'], ['cc-name', 'Name on card'], ['bday', 'Date of birth'],
]);

export function typeOf(name) {
    return Object.hasOwn(TYPES, name) ? TYPES[name] : null;
}

/** Whether the display type's settings may put display in the index. */
export function canIndex(type, display) {
    const t = typeOf(type);
    return t !== null && t.indexable !== 'never' && display !== 'concealed' && t.displays.includes(display);
}

/** Whether a setting is less private than another, which asks for confirmation on save. */
export function lessPrivate(before, after) {
    const rank = setting => setting.display === 'concealed' ? 0 : setting.display === 'visible' ? 2 : 1;
    return rank(after) > rank(before) || (after.indexed && !before.indexed);
}

/** A field added in edit: the display type's defaults. */
export function newField(id, type, name) {
    const t = TYPES[type];
    return { id, name, type, display: t.display, indexed: t.indexed && t.indexable !== 'never',
        autofill: [...(t.autofill ?? [])], value: null, setAt: null, issuerField: null, accountField: null };
}

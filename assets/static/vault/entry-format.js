// The index and body documents of an entry version: map keys, storage
// types, `null`, `changedIn`, the `display` fallback, the masked form check and what a reader refuses. The
// reader turns the two documents into one entry model the views use; the writer turns the model back.
//
// The model, as the views see it:
//   { title, titleChangedIn, nextId, icon: {blobSha256, key, changedIn} | {symbol, colour, changedIn} | null,
//     fields: [{ id, name, type, changedIn, display, storedDisplay, indexed, value, displayValue, autofill,
//                setAt, issuerField, accountField, raw }],
//     attachments: [{ id, name, changedIn, size, blobSha256, key }], bodyLoaded, mismatches: [...] }
// `value` is undefined while the body is not opened and the value is not in the index. A field of a display type
// this client does not know keeps its maps in `raw` and is written back unchanged.

import { decode, encode, MalformedError } from './cbor.js';
import { canIndex, typeOf } from './field-types.js';
import { indexedUrl, maskedForm, maskedFormFits } from './masking.js';
import { DAY_MAX, DAY_MIN, isKnownZone, MONTH_MAX, MONTH_MIN, TIMESTAMP_MAX, TIMESTAMP_MIN } from './time-values.js';
import { partsOf, URL_LIMIT } from './urls.js';

export { MalformedError };

export const FORMAT_VERSION = 1;
export const INDEX_CAP = 16 * 1024;
export const BODY_CAP = 256 * 1024;
export const SHORT_TEXT_LIMIT = 255;
export const TEXT_LIMIT = 8 * 1024;
export const LONG_TEXT_LIMIT = 256 * 1024;
export const BINARY_LIMIT = 8 * 1024;

export const KEY = Object.freeze({
    formatVersion: 1, nextId: 2, icon: 3, fields: 4, attachments: 5, id: 6, name: 7, type: 8, changedIn: 9,
    value: 10, display: 11, blobSha256: 12, key: 13, size: 14, displayValue: 15, issuerField: 16, accountField: 17,
    title: 18, autofill: 19, setAt: 20, items: 21, colour: 22, symbol: 23,
});

/** A symbol or colour name: lower-case ASCII letters and hyphens, as the icon module names them. */
const ICON_NAME = /^[a-z][a-z-]{0,31}$/;

const encoder = new TextEncoder();

function bytesOf(text) {
    return encoder.encode(text).length;
}

function fail(path, problem) {
    throw new MalformedError(`${path}: ${problem}`);
}

// --------------------------------------------------------------------------------------------- storage types

function requireMap(value, path) {
    if (!(value instanceof Map)) {
        fail(path, 'must be a map');
    }
    return value;
}

function requireArray(value, path) {
    if (!Array.isArray(value)) {
        fail(path, 'must be an array');
    }
    return value;
}

function requireCount(value, path, min = 0) {
    if (!Number.isSafeInteger(value) || value < min) {
        fail(path, `must be an integer of at least ${min}`);
    }
    return value;
}

function requireText(value, path, limit) {
    if (typeof value !== 'string') {
        fail(path, 'must be a text string');
    }
    if (value === '') {
        fail(path, 'must not be empty');
    }
    if (value.normalize('NFC') !== value) {
        fail(path, 'must be in NFC');
    }
    if (bytesOf(value) > limit) {
        fail(path, `is over ${limit} bytes`);
    }
    return value;
}

function requireBytes(value, path, length = null) {
    if (!(value instanceof Uint8Array)) {
        fail(path, 'must be a byte string');
    }
    if (length !== null && value.length !== length) {
        fail(path, `must be ${length} bytes`);
    }
    return value;
}

function requireRange(value, path, min, max) {
    if (!Number.isSafeInteger(value) || value < min || value > max) {
        fail(path, `must be an integer from ${min} to ${max}`);
    }
    return value;
}

function requireZoned(value, path, min, max) {
    if (!Array.isArray(value) || value.length !== 2) {
        fail(path, 'must be a 2-item array');
    }
    requireRange(value[0], `${path}[0]`, min, max);
    if (typeof value[1] !== 'string' || !isKnownZone(value[1])) {
        fail(`${path}[1]`, 'must be a known IANA time zone');
    }
    return [value[0], value[1]];
}

function readBlobReference(value, path, limit) {
    const map = requireMap(value, path);
    return {
        blobSha256: requireBytes(map.get(KEY.blobSha256), `${path}.blobSha256`, 32),
        key: requireBytes(map.get(KEY.key), `${path}.key`, 32),
        size: requireRange(map.get(KEY.size), `${path}.size`, 0, limit),
    };
}

/** A value of the storage type, or null; throws MalformedError for anything else. */
function readStored(storage, value, path) {
    if (value === null) {
        return null;
    }
    switch (storage) {
        case 'boolean':
            if (typeof value !== 'boolean') {
                fail(path, 'must be a boolean');
            }
            return value;
        case 'timestamp':
            return requireRange(value, path, TIMESTAMP_MIN, TIMESTAMP_MAX);
        case 'date':
            return requireZoned(value, path, DAY_MIN, DAY_MAX);
        case 'month':
            return requireZoned(value, path, MONTH_MIN, MONTH_MAX);
        case 'short-text':
            return requireText(value, path, SHORT_TEXT_LIMIT);
        case 'text':
            return value instanceof Map ? readBlobReference(value, path, LONG_TEXT_LIMIT)
                : requireText(value, path, TEXT_LIMIT);
        case 'url':
            requireText(value, path, URL_LIMIT);
            if (!partsOf(value)) {
                fail(path, 'is not a URL with a host');
            }
            return value;
        case 'binary':
            requireBytes(value, path);
            if (value.length > BINARY_LIMIT) {
                fail(path, `is over ${BINARY_LIMIT} bytes`);
            }
            return value;
        default:
            throw new TypeError(`unknown storage ${storage}`);
    }
}

function writeStored(value) {
    if (value !== null && typeof value === 'object' && !(value instanceof Uint8Array) && !Array.isArray(value)) {
        return new Map([[KEY.blobSha256, value.blobSha256], [KEY.key, value.key], [KEY.size, value.size]]);
    }
    return value;
}

// ------------------------------------------------------------------------------------------------- reading

function decodeCapped(bytes, cap, name) {
    if (bytes.length > cap) {
        throw new MalformedError(`the ${name} is ${bytes.length} bytes, over its cap of ${cap}`);
    }
    return requireMap(decode(bytes), name);
}

function readChangedIn(map, path, versionNumber) {
    return requireRange(map.get(KEY.changedIn), `${path}.changedIn`, 1, versionNumber);
}

/** The title of an index this client otherwise refuses, when that much of it reads; null when not. */
export function salvageTitle(bytes) {
    try {
        const title = decodeCapped(bytes, INDEX_CAP, 'index').get(KEY.title);
        const value = title instanceof Map ? title.get(KEY.value) : null;
        return typeof value === 'string' && value.trim() !== '' && encoder.encode(value).length <= SHORT_TEXT_LIMIT
            ? value : null;
    } catch (error) {
        if (error instanceof MalformedError) {
            return null;
        }
        throw error;
    }
}

/** The index of one version as an entry model without body values. Throws MalformedError. */
export function readIndex(bytes, versionNumber) {
    const doc = decodeCapped(bytes, INDEX_CAP, 'index');
    const formatVersion = requireCount(doc.get(KEY.formatVersion), 'index.formatVersion', 1);
    if (formatVersion > FORMAT_VERSION) {
        throw new MalformedError(`the index is format version ${formatVersion}, newer than this client reads`);
    }
    const title = requireMap(doc.get(KEY.title), 'index.title');
    const entry = {
        title: requireText(title.get(KEY.value), 'index.title.value', SHORT_TEXT_LIMIT),
        titleChangedIn: readChangedIn(title, 'index.title', versionNumber),
        nextId: requireCount(doc.get(KEY.nextId), 'index.nextId', 1),
        icon: doc.has(KEY.icon) ? readIcon(doc.get(KEY.icon), versionNumber) : null,
        fields: requireArray(doc.get(KEY.fields) ?? [], 'index.fields')
            .map((f, i) => readIndexField(f, `index.fields[${i}]`, versionNumber)),
        attachments: requireArray(doc.get(KEY.attachments) ?? [], 'index.attachments')
            .map((a, i) => readIndexAttachment(a, `index.attachments[${i}]`, versionNumber)),
        bodyLoaded: false,
        mismatches: [],
    };
    const ids = [...entry.fields, ...entry.attachments].map(item => item.id);
    if (new Set(ids).size !== ids.length) {
        throw new MalformedError('index: two fields or attachments share an id');
    }
    if (ids.some(id => id >= entry.nextId)) {
        throw new MalformedError(`index.nextId: ${entry.nextId} is not above every id`);
    }
    return entry;
}

function readIcon(value, versionNumber) {
    const map = requireMap(value, 'index.icon');
    const changedIn = readChangedIn(map, 'index.icon', versionNumber);
    if (map.has(KEY.blobSha256) || map.has(KEY.key)) {
        if (map.has(KEY.symbol) || map.has(KEY.colour)) {
            fail('index.icon', 'holds both an image and a symbol');
        }
        return { blobSha256: requireBytes(map.get(KEY.blobSha256), 'index.icon.blobSha256', 32),
            key: requireBytes(map.get(KEY.key), 'index.icon.key', 32), changedIn };
    }
    return { ...readSymbolIcon(map, 'index.icon'), changedIn };
}

/**
 * The symbol form of an icon, {symbol, colour}, either possibly null but not both. Names are only checked for
 * shape: one this client does not draw shows as the default, so names can be added without a new format version.
 */
export function readSymbolIcon(map, path) {
    if (map.has(KEY.blobSha256) || map.has(KEY.key)) {
        fail(path, 'must be a symbol, not an image');
    }
    const icon = { symbol: readIconName(map, KEY.symbol, `${path}.symbol`),
        colour: readIconName(map, KEY.colour, `${path}.colour`) };
    if (icon.symbol === null && icon.colour === null) {
        fail(path, 'must hold a symbol, a colour or an image');
    }
    return icon;
}

function readIconName(map, key, path) {
    if (!map.has(key)) {
        return null;
    }
    const name = map.get(key);
    if (typeof name !== 'string' || !ICON_NAME.test(name)) {
        fail(path, 'must be 1 to 32 of a-z and -');
    }
    return name;
}

/** The icon's map without changedIn: the image keys, or whichever of symbol and colour are set. */
export function iconMap(icon) {
    if (icon.blobSha256) {
        return new Map([[KEY.blobSha256, icon.blobSha256], [KEY.key, icon.key]]);
    }
    const map = new Map();
    icon.symbol && map.set(KEY.symbol, icon.symbol);
    icon.colour && map.set(KEY.colour, icon.colour);
    return map;
}

/** Whether two icons show the same, so a save keeps the earlier changedIn. */
export function sameIcon(a, b) {
    if (!a || !b) {
        return !a && !b;
    }
    return Array.from(encode(iconMap(a))).join(',') === Array.from(encode(iconMap(b))).join(',');
}

function readIndexAttachment(value, path, versionNumber) {
    const map = requireMap(value, path);
    return { id: requireCount(map.get(KEY.id), `${path}.id`, 1),
        name: requireText(map.get(KEY.name), `${path}.name`, SHORT_TEXT_LIMIT),
        changedIn: readChangedIn(map, path, versionNumber),
        size: requireCount(map.get(KEY.size), `${path}.size`) };
}

function readIndexField(value, path, versionNumber) {
    const map = requireMap(value, path);
    const typeName = map.get(KEY.type);
    if (typeof typeName !== 'string' || typeName === '') {
        fail(`${path}.type`, 'must be a non-empty text string');
    }
    const field = {
        id: requireCount(map.get(KEY.id), `${path}.id`, 1),
        name: requireText(map.get(KEY.name), `${path}.name`, SHORT_TEXT_LIMIT),
        type: typeName,
        changedIn: readChangedIn(map, path, versionNumber),
        display: undefined, storedDisplay: undefined, indexed: false, value: undefined, displayValue: undefined,
        autofill: [], setAt: null, issuerField: null, accountField: null, raw: null,
    };
    const type = typeOf(typeName);
    if (type === null) {
        // A newer display type: shown read-only and written back as it came.
        field.raw = { index: map, body: null };
        field.indexed = map.has(KEY.value) || map.has(KEY.displayValue);
        return field;
    }
    if (map.has(KEY.value) && map.has(KEY.displayValue)) {
        fail(path, 'holds both value and displayValue');
    }
    if (map.has(KEY.value)) {
        if (type.indexable === 'never') {
            fail(`${path}.value`, `a ${typeName} is never indexed`);
        }
        field.value = readIndexedValue(type, typeName, map.get(KEY.value), `${path}.value`);
        field.indexed = true;
        field.display = 'visible';
        field.storedDisplay = 'visible';
    } else if (map.has(KEY.displayValue)) {
        if (!type.displays.some(d => d !== 'visible' && d !== 'concealed') && typeName !== 'url') {
            fail(`${path}.displayValue`, `a ${typeName} has no masked form`);
        }
        const shown = map.get(KEY.displayValue);
        field.displayValue = shown === null ? null : requireText(shown, `${path}.displayValue`, SHORT_TEXT_LIMIT);
        field.indexed = true;
    }
    readIndexExtras(field, map, path, typeName);
    return field;
}

function readIndexedValue(type, typeName, value, path) {
    const stored = readStored(type.storage, value, path);
    if (typeName === 'url' && stored !== null && bytesOf(stored) > SHORT_TEXT_LIMIT) {
        fail(path, 'an indexed URL over 255 B goes in the index as its cut form');
    }
    return stored;
}

function readIndexExtras(field, map, path, typeName) {
    if (map.has(KEY.setAt)) {
        if (typeName !== 'password') {
            fail(`${path}.setAt`, 'only a password has a set date');
        }
        field.setAt = requireRange(map.get(KEY.setAt), `${path}.setAt`, DAY_MIN, DAY_MAX);
    }
    for (const link of ['issuerField', 'accountField']) {
        if (map.has(KEY[link])) {
            if (typeName !== 'totp') {
                fail(`${path}.${link}`, 'only a one-time code links fields');
            }
            field[link] = requireCount(map.get(KEY[link]), `${path}.${link}`, 1);
        }
    }
}

/** The body of one version, structurally: {fields: Map(id → instance), attachments: Map(id → reference)}. */
export function readBody(bytes) {
    const doc = decodeCapped(bytes, BODY_CAP, 'body');
    const fields = new Map();
    const tags = new Set();
    requireArray(doc.get(KEY.fields) ?? [], 'body.fields').forEach((value, i) => {
        const path = `body.fields[${i}]`;
        const map = requireMap(value, path);
        const id = requireCount(map.get(KEY.id), `${path}.id`, 1);
        if (fields.has(id)) {
            fail(path, `a second instance of field ${id}`);
        }
        const autofill = map.has(KEY.autofill) ? readTags(map.get(KEY.autofill), `${path}.autofill`, tags) : [];
        const display = map.get(KEY.display);
        fields.set(id, { map, autofill, hasValue: map.has(KEY.value), value: map.get(KEY.value),
            display: typeof display === 'string' ? display : undefined });
    });
    const attachments = new Map();
    requireArray(doc.get(KEY.attachments) ?? [], 'body.attachments').forEach((value, i) => {
        const path = `body.attachments[${i}]`;
        const map = requireMap(value, path);
        const id = requireCount(map.get(KEY.id), `${path}.id`, 1);
        if (attachments.has(id)) {
            fail(path, `a second instance of attachment ${id}`);
        }
        attachments.set(id, { blobSha256: requireBytes(map.get(KEY.blobSha256), `${path}.blobSha256`, 32),
            key: requireBytes(map.get(KEY.key), `${path}.key`, 32) });
    });
    return { fields, attachments };
}

function readTags(value, path, seen) {
    const tags = requireArray(value, path);
    if (tags.length === 0) {
        fail(path, 'must hold at least one tag');
    }
    for (const tag of tags) {
        if (typeof tag !== 'string' || !/^[\x21-\x7e]{1,64}$/.test(tag)) {
            fail(path, 'a tag must be 1 to 64 printable ASCII characters');
        }
        if (seen.has(tag)) {
            fail(path, `the tag ${tag} fills two fields or appears twice`);
        }
        seen.add(tag);
    }
    return [...tags];
}

/**
 * The entry model with the body's values: index and body must agree (the same field and attachment ids, values
 * where the settings put them). A masked form that is not a real part of its value is not refused: it is listed
 * in mismatches, for the view to show both forms with a warning naming the signer.
 */
export function withBody(indexEntry, body) {
    const entry = { ...indexEntry, bodyLoaded: true, mismatches: [] };
    const known = new Set(indexEntry.fields.map(f => f.id));
    for (const id of body.fields.keys()) {
        if (!known.has(id)) {
            throw new MalformedError(`body: field ${id} is not in the index`);
        }
    }
    entry.fields = indexEntry.fields.map(field => fieldWithBody(field, body.fields.get(field.id), entry.mismatches));
    const indexIds = indexEntry.attachments.map(a => a.id);
    if (indexIds.length !== body.attachments.size || indexIds.some(id => !body.attachments.has(id))) {
        throw new MalformedError('body: the attachments differ from the index');
    }
    entry.attachments = indexEntry.attachments.map(a => ({ ...a, ...body.attachments.get(a.id) }));
    return entry;
}

function fieldWithBody(field, instance, mismatches) {
    const path = `body field ${field.id}`;
    if (field.raw) {
        return { ...field, raw: { index: field.raw.index, body: instance?.map ?? null } };
    }
    const type = typeOf(field.type);
    const result = { ...field, autofill: instance?.autofill ?? [] };
    if (field.value !== undefined && field.displayValue === undefined && field.indexed) {
        if (instance?.hasValue) {
            fail(path, 'a visible, indexed value is in the index and the body');
        }
        return result;
    }
    if (!instance?.hasValue) {
        fail(path, 'a masked or non-indexed field needs its value in the body');
    }
    const value = readStored(type.storage, instance.value, `${path}.value`);
    result.value = value;
    result.storedDisplay = instance.display;
    result.display = type.displays.includes(instance.display) ? instance.display : 'concealed';
    if (field.setAt !== null && value === null) {
        fail(path, 'a password that is not set has a set date');
    }
    if (field.displayValue !== undefined) {
        checkMaskedForm(field, value, instance.display, mismatches, path);
    }
    return result;
}

function checkMaskedForm(field, value, storedDisplay, mismatches, path) {
    if ((field.displayValue === null) !== (value === null)) {
        fail(path, 'the masked form and the value disagree on whether the field is set');
    }
    if (value === null) {
        return;
    }
    if (field.displayValue === value) {
        fail(path, 'a displayValue equal to the value');
    }
    if (!maskedFormFits(storedDisplay ?? 'unknown', field.displayValue, value)) {
        mismatches.push({ fieldId: field.id, displayValue: field.displayValue, value });
    }
}

// ------------------------------------------------------------------------------------------------- writing

/**
 * The index and body bytes of an entry model for version versionNumber; the body is null when archived. Every
 * field must hold its value (the body was opened). Throws Error naming what to shorten or fix.
 */
export function writeDocuments(entry, versionNumber, { archived = false } = {}) {
    const indexFields = [];
    const bodyFields = [];
    const tags = new Set();
    for (const field of entry.fields) {
        const { index, body } = field.raw ? rawField(field) : writeField(field, tags);
        indexFields.push(index);
        if (body) {
            bodyFields.push(body);
        }
    }
    const index = new Map([[KEY.formatVersion, FORMAT_VERSION], [KEY.nextId, entry.nextId],
        [KEY.title, new Map([[KEY.value, requireTitle(entry.title)], [KEY.changedIn, entry.titleChangedIn]])],
        [KEY.fields, indexFields]]);
    if (entry.icon) {
        index.set(KEY.icon, iconMap(entry.icon).set(KEY.changedIn, entry.icon.changedIn));
    }
    if (entry.attachments.length > 0) {
        index.set(KEY.attachments, entry.attachments.map(a => new Map([[KEY.id, a.id], [KEY.name, a.name],
            [KEY.changedIn, a.changedIn], [KEY.size, a.size]])));
    }
    const body = new Map([[KEY.fields, bodyFields.sort((a, b) => a.get(KEY.id) - b.get(KEY.id))]]);
    if (entry.attachments.length > 0) {
        body.set(KEY.attachments, entry.attachments.map(a => new Map([[KEY.id, a.id], [KEY.blobSha256, a.blobSha256],
            [KEY.key, a.key]])).sort((a, b) => a.get(KEY.id) - b.get(KEY.id)));
    }
    const indexBytes = encode(index);
    const bodyBytes = archived ? null : encode(body);
    requireCaps(indexBytes, bodyBytes);
    // The writer's output must read back: a document this client would refuse is never signed.
    const check = readIndex(indexBytes, versionNumber);
    if (bodyBytes) {
        withBody(check, readBody(bodyBytes));
    }
    return { index: indexBytes, body: bodyBytes };
}

function requireTitle(title) {
    const text = (title ?? '').normalize('NFC').trim();
    if (text === '') {
        throw new Error('Give the entry a title.');
    }
    if (bytesOf(text) > SHORT_TEXT_LIMIT) {
        throw new Error('The title is too long.');
    }
    return text;
}

function requireCaps(indexBytes, bodyBytes) {
    if (indexBytes.length > INDEX_CAP) {
        throw new Error(`The indexed part of this entry is ${Math.ceil(indexBytes.length / 1024)} KiB, over 16 KiB: `
            + 'shorten names, make some fields not indexed, or remove attachments.');
    }
    if (bodyBytes && bodyBytes.length > BODY_CAP) {
        throw new Error(`This entry is ${Math.ceil(bodyBytes.length / 1024)} KiB, over 256 KiB: shorten its notes.`);
    }
}

function rawField(field) {
    const index = new Map(field.raw.index);
    index.set(KEY.changedIn, field.changedIn);
    return { index, body: field.raw.body };
}

function writeField(field, tags) {
    const type = typeOf(field.type);
    if (field.value === undefined) {
        throw new TypeError(`field ${field.id} has no value loaded`);
    }
    for (const tag of field.autofill) {
        if (tags.has(tag)) {
            throw new Error(`The fill tag ${tag} is on two fields; keep it on one.`);
        }
        tags.add(tag);
    }
    const index = new Map([[KEY.id, field.id], [KEY.name, field.name], [KEY.type, field.type],
        [KEY.changedIn, field.changedIn]]);
    if (field.type === 'password' && field.setAt !== null && field.value !== null) {
        index.set(KEY.setAt, field.setAt);
    }
    if (field.type === 'totp') {
        field.issuerField !== null && index.set(KEY.issuerField, field.issuerField);
        field.accountField !== null && index.set(KEY.accountField, field.accountField);
    }
    const display = field.display;
    const indexed = (type.indexable === 'always' && display === 'visible') || (field.indexed && canIndex(field.type, display));
    const body = new Map([[KEY.id, field.id]]);
    if (field.autofill.length > 0) {
        body.set(KEY.autofill, [...field.autofill]);
    }
    const value = writeStored(field.value);
    if (indexed && display === 'visible' && !(field.type === 'url' && field.value !== null
            && bytesOf(field.value) > SHORT_TEXT_LIMIT)) {
        index.set(KEY.value, value);
        return { index, body: body.size > 1 ? body : null };
    }
    if (indexed) {
        index.set(KEY.displayValue, field.value === null ? null
            : display === 'visible' ? indexedUrl(field.value) : maskedForm(display, field.value));
    }
    // A display a newer client set is kept as it was stored, unless this edit changed the setting.
    body.set(KEY.display, field.storedDisplay !== undefined && field.display === 'concealed'
        && !typeOf(field.type).displays.includes(field.storedDisplay) ? field.storedDisplay : display);
    body.set(KEY.value, value);
    return { index, body };
}

/** Whether two field models differ in anything a version records, so the writer sets changedIn on it. */
export function fieldChanged(before, after) {
    if (!before) {
        return true;
    }
    const keys = ['name', 'type', 'display', 'indexed', 'setAt', 'issuerField', 'accountField'];
    return keys.some(k => before[k] !== after[k]) || !sameValue(before.value, after.value)
        || before.autofill.join('\n') !== after.autofill.join('\n');
}

export function sameValue(a, b) {
    return encodeForCompare(a) === encodeForCompare(b);
}

function encodeForCompare(value) {
    return value === undefined ? 'undefined' : Array.from(encode(writeStored(value))).join(',');
}

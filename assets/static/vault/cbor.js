// A strict CBOR codec for the entry documents (entry-format.js). It reads only what the
// format uses: unsigned and negative safe integers, byte and text strings, arrays, maps with unsigned integer
// keys, false, true and null. Anything else is refused as malformed, so two clients can never read one signed
// document in two ways: indefinite lengths, tags, floats, undefined, other simple values, a text or duplicate
// map key, invalid UTF-8 and trailing bytes. The writer encodes deterministically (shortest heads, map keys in
// ascending order); the reader does not check it.

export class MalformedError extends Error {
}

const MAX_DEPTH = 16;
const utf8Decoder = new TextDecoder('utf-8', { fatal: true });
const utf8Encoder = new TextEncoder();

/** The decoded value; maps become Map objects keyed by number. Throws MalformedError. maxDepth: deepest nesting. */
export function decode(bytes, { maxDepth = MAX_DEPTH } = {}) {
    const reader = { bytes, pos: 0, maxDepth };
    const value = readItem(reader, 0);
    if (reader.pos !== bytes.length) {
        throw new MalformedError(`${bytes.length - reader.pos} bytes follow the document`);
    }
    return value;
}

function need(reader, n) {
    if (reader.pos + n > reader.bytes.length) {
        throw new MalformedError(`the document ends inside an item at byte ${reader.pos}`);
    }
}

function readArgument(reader, info) {
    if (info < 24) {
        return info;
    }
    const width = { 24: 1, 25: 2, 26: 4, 27: 8 }[info];
    if (width === undefined) {
        throw new MalformedError(info === 31 ? 'indefinite lengths are not allowed'
            : `reserved additional information ${info} at byte ${reader.pos - 1}`);
    }
    need(reader, width);
    let value = 0n;
    for (let i = 0; i < width; i++) {
        value = (value << 8n) | BigInt(reader.bytes[reader.pos++]);
    }
    if (value > BigInt(Number.MAX_SAFE_INTEGER)) {
        throw new MalformedError(`the number ${value} is beyond the safe integer range`);
    }
    return Number(value);
}

function readItem(reader, depth) {
    if (depth > reader.maxDepth) {
        throw new MalformedError(`items nest deeper than ${reader.maxDepth}`);
    }
    need(reader, 1);
    const initial = reader.bytes[reader.pos++];
    const major = initial >> 5;
    const info = initial & 31;
    if (major === 7) {
        return readSimple(info);
    }
    if (major === 6) {
        throw new MalformedError('tags are not allowed');
    }
    const argument = readArgument(reader, info);
    switch (major) {
        case 0:
            return argument;
        case 1:
            return -1 - argument;
        case 2:
            need(reader, argument);
            return reader.bytes.slice(reader.pos, (reader.pos += argument));
        case 3:
            return readText(reader, argument);
        case 4:
            return readArray(reader, argument, depth);
        default:
            return readMap(reader, argument, depth);
    }
}

function readSimple(info) {
    switch (info) {
        case 20:
            return false;
        case 21:
            return true;
        case 22:
            return null;
        default:
            throw new MalformedError(info >= 25 && info <= 27 ? 'floats are not allowed'
                : `the simple value ${info} is not allowed`);
    }
}

function readText(reader, length) {
    need(reader, length);
    const slice = reader.bytes.subarray(reader.pos, (reader.pos += length));
    try {
        return utf8Decoder.decode(slice);
    } catch {
        throw new MalformedError('a text string is not valid UTF-8');
    }
}

function readArray(reader, length, depth) {
    // Every item takes at least one byte, so a count beyond the remaining bytes is a lie, refused before looping.
    need(reader, length);
    const items = [];
    for (let i = 0; i < length; i++) {
        items.push(readItem(reader, depth + 1));
    }
    return items;
}

function readMap(reader, length, depth) {
    need(reader, length * 2);
    const map = new Map();
    for (let i = 0; i < length; i++) {
        const keyByte = reader.bytes[reader.pos];
        if (keyByte >> 5 !== 0) {
            throw new MalformedError('a map key is not an unsigned integer');
        }
        const key = readItem(reader, depth + 1);
        if (map.has(key)) {
            throw new MalformedError(`the map key ${key} appears twice`);
        }
        map.set(key, readItem(reader, depth + 1));
    }
    return map;
}

/** Deterministic bytes for a value of the shapes decode returns; a Map must have unsigned integer keys. */
export function encode(value) {
    const parts = [];
    writeItem(parts, value);
    const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
    let offset = 0;
    for (const part of parts) {
        out.set(part, offset);
        offset += part.length;
    }
    return out;
}

function head(major, argument) {
    if (argument < 24) {
        return Uint8Array.of((major << 5) | argument);
    }
    const width = argument < 0x100 ? 1 : argument < 0x10000 ? 2 : argument < 0x100000000 ? 4 : 8;
    const out = new Uint8Array(1 + width);
    out[0] = (major << 5) | { 1: 24, 2: 25, 4: 26, 8: 27 }[width];
    let rest = BigInt(argument);
    for (let i = width; i >= 1; i--) {
        out[i] = Number(rest & 0xffn);
        rest >>= 8n;
    }
    return out;
}

function writeItem(parts, value) {
    if (value === null) {
        parts.push(Uint8Array.of(0xf6));
    } else if (typeof value === 'boolean') {
        parts.push(Uint8Array.of(value ? 0xf5 : 0xf4));
    } else if (typeof value === 'number') {
        writeInteger(parts, value);
    } else if (typeof value === 'string') {
        const bytes = utf8Encoder.encode(value);
        parts.push(head(3, bytes.length), bytes);
    } else if (value instanceof Uint8Array) {
        parts.push(head(2, value.length), value);
    } else if (Array.isArray(value)) {
        parts.push(head(4, value.length));
        value.forEach(item => writeItem(parts, item));
    } else if (value instanceof Map) {
        writeMap(parts, value);
    } else {
        throw new TypeError(`cannot encode ${value?.constructor?.name ?? typeof value}`);
    }
}

function writeInteger(parts, value) {
    if (!Number.isSafeInteger(value)) {
        throw new TypeError(`only safe integers are encoded, got ${value}`);
    }
    parts.push(value >= 0 ? head(0, value) : head(1, -1 - value));
}

function writeMap(parts, map) {
    const keys = [...map.keys()];
    if (keys.some(key => !Number.isSafeInteger(key) || key < 0)) {
        throw new TypeError('map keys must be unsigned integers');
    }
    keys.sort((a, b) => a - b);
    parts.push(head(5, keys.length));
    for (const key of keys) {
        writeInteger(parts, key);
        writeItem(parts, map.get(key));
    }
}

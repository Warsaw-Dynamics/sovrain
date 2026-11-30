// A person's folder layout: the strict reader and the writer of its
// CBOR document, and the operations the views apply to it. Every operation returns a new layout and leaves the
// one it was given alone, so a write refused as stale can be replayed on the layout another browser wrote.
//
// The model:
//   { nextId, items: [entryId | folder] }, folder = { id, name, icon: {symbol, colour} | null, items: [...] }

import { decode, encode, MalformedError } from './cbor.js';
import { KEY, readSymbolIcon, iconMap } from './entry-format.js';

export const FORMAT_VERSION = 1;
export const LAYOUT_CAP = 256 * 1024;
export const MAX_DEPTH = 8;
export const MAX_FOLDERS = 1000;

const NAME_LIMIT = 255;
const ENTRY_ID = /^[2-9A-HJ-NP-Za-km-z]{22}$/;
const encoder = new TextEncoder();

export function emptyLayout() {
    return { nextId: 1, items: [] };
}

function fail(path, problem) {
    throw new MalformedError(`${path}: ${problem}`);
}

// ------------------------------------------------------------------------------------------------- reading

/** The layout in bytes, checked as the format says; throws MalformedError for anything it refuses. */
export function readLayout(bytes) {
    if (bytes.length > LAYOUT_CAP) {
        throw new MalformedError(`the folder layout is ${bytes.length} bytes, over its cap of ${LAYOUT_CAP}`);
    }
    // Each folder level is a map and its items array, below the document's own two levels.
    const doc = decode(bytes, { maxDepth: 2 * MAX_DEPTH + 4 });
    if (!(doc instanceof Map)) {
        fail('layout', 'must be a map');
    }
    const formatVersion = doc.get(KEY.formatVersion);
    if (!Number.isSafeInteger(formatVersion) || formatVersion < 1) {
        fail('layout.formatVersion', 'must be an integer of at least 1');
    }
    if (formatVersion > FORMAT_VERSION) {
        throw new MalformedError(`the folder layout is format version ${formatVersion}, newer than this client reads`);
    }
    const nextId = doc.get(KEY.nextId);
    if (!Number.isSafeInteger(nextId) || nextId < 1) {
        fail('layout.nextId', 'must be an integer of at least 1');
    }
    const seen = { folders: new Set(), entries: new Set() };
    const items = readItems(doc, 'layout', 0, seen);
    if ([...seen.folders].some(id => id >= nextId)) {
        fail('layout.nextId', `${nextId} is not above every folder id`);
    }
    if (seen.folders.size > MAX_FOLDERS) {
        fail('layout', `has ${seen.folders.size} folders, over ${MAX_FOLDERS}`);
    }
    return { nextId, items };
}

function readItems(map, path, depth, seen) {
    if (!map.has(KEY.items)) {
        return [];
    }
    const items = map.get(KEY.items);
    if (!Array.isArray(items) || items.length === 0) {
        fail(`${path}.items`, 'must be a non-empty array, or absent');
    }
    return items.map((item, i) => readItem(item, `${path}.items[${i}]`, depth, seen));
}

function readItem(item, path, depth, seen) {
    if (typeof item === 'string') {
        if (!ENTRY_ID.test(item)) {
            fail(path, 'is not an entry id');
        }
        if (seen.entries.has(item)) {
            fail(path, `entry ${item} is in the layout twice`);
        }
        seen.entries.add(item);
        return item;
    }
    if (!(item instanceof Map)) {
        fail(path, 'must be an entry id or a folder');
    }
    if (depth + 1 > MAX_DEPTH) {
        fail(path, `folders nest deeper than ${MAX_DEPTH}`);
    }
    const id = item.get(KEY.id);
    if (!Number.isSafeInteger(id) || id < 1) {
        fail(`${path}.id`, 'must be an integer of at least 1');
    }
    if (seen.folders.has(id)) {
        fail(`${path}.id`, `folder ${id} is in the layout twice`);
    }
    seen.folders.add(id);
    return {
        id,
        name: readName(item.get(KEY.name), `${path}.name`),
        icon: item.has(KEY.icon) ? readFolderIcon(item.get(KEY.icon), `${path}.icon`) : null,
        items: readItems(item, path, depth + 1, seen),
    };
}

function readName(name, path) {
    if (typeof name !== 'string' || name === '') {
        fail(path, 'must be a non-empty text string');
    }
    if (name.normalize('NFC') !== name) {
        fail(path, 'must be in NFC');
    }
    if (encoder.encode(name).length > NAME_LIMIT) {
        fail(path, `is over ${NAME_LIMIT} bytes`);
    }
    return name;
}

function readFolderIcon(value, path) {
    if (!(value instanceof Map)) {
        fail(path, 'must be a map');
    }
    return readSymbolIcon(value, path);
}

// ------------------------------------------------------------------------------------------------- writing

/** The bytes of a layout, refused (Error) when over its limits; the output always reads back. */
export function writeLayout(layout) {
    const doc = new Map([[KEY.formatVersion, FORMAT_VERSION], [KEY.nextId, layout.nextId]]);
    if (layout.items.length > 0) {
        doc.set(KEY.items, layout.items.map(writeItem));
    }
    const bytes = encode(doc);
    if (bytes.length > LAYOUT_CAP) {
        throw new Error(`Your folders take ${Math.ceil(bytes.length / 1024)} KiB, over 256 KiB: remove some folders.`);
    }
    readLayout(bytes);
    return bytes;
}

function writeItem(item) {
    if (typeof item === 'string') {
        return item;
    }
    const map = new Map([[KEY.id, item.id], [KEY.name, item.name]]);
    if (item.icon) {
        map.set(KEY.icon, iconMap(item.icon));
    }
    if (item.items.length > 0) {
        map.set(KEY.items, item.items.map(writeItem));
    }
    return map;
}

// ---------------------------------------------------------------------------------------------- reading it

/** Every folder with its path from the root, its depth and its parent's id (0 for the root), in tree order. */
export function folderList(layout) {
    const out = [];
    const walk = (items, path, depth, parentId) => {
        for (const item of items) {
            if (typeof item !== 'string') {
                const names = [...path, item.name];
                out.push({ folder: item, path: names.join(' / '), names, depth, parentId });
                walk(item.items, names, depth + 1, item.id);
            }
        }
    };
    walk(layout.items, [], 1, 0);
    return out;
}

export function findFolder(layout, folderId) {
    return folderList(layout).find(f => f.folder.id === folderId)?.folder ?? null;
}

/** The items of a folder, or of the root for 0; null when there is no such folder. */
export function itemsOf(layout, folderId) {
    return folderId === 0 ? layout.items : findFolder(layout, folderId)?.items ?? null;
}

/** Every entry id in the layout. */
export function placedEntries(layout) {
    const out = new Set();
    const walk = items => items.forEach(item => typeof item === 'string' ? out.add(item) : walk(item.items));
    walk(layout.items);
    return out;
}

/** The entry ids in a folder and in every folder under it. */
export function entriesUnder(folder) {
    return placedEntries({ items: folder.items });
}

/** The id of the folder holding an entry: 0 at the root, null when it is not in the layout. */
export function placementOf(layout, entryId) {
    if (layout.items.includes(entryId)) {
        return 0;
    }
    return folderList(layout).find(f => f.folder.items.includes(entryId))?.folder.id ?? null;
}

// ---------------------------------------------------------------------------------------------- changing it

function copy(layout) {
    return structuredClone(layout);
}

function requireName(name) {
    const text = (name ?? '').normalize('NFC').trim();
    if (text === '') {
        throw new Error('Give the folder a name.');
    }
    if (encoder.encode(text).length > NAME_LIMIT) {
        throw new Error('The folder name is too long.');
    }
    return text;
}

function removeEntry(items, entryId) {
    const at = items.indexOf(entryId);
    if (at >= 0) {
        items.splice(at, 1);
        return true;
    }
    return items.some(item => typeof item !== 'string' && removeEntry(item.items, entryId));
}

/**
 * The layout with an entry moved into a folder (0 for the root), before the entry beforeId when given and there,
 * else at the end. A folder that no longer exists leaves the layout as it was.
 */
export function moveEntry(layout, entryId, folderId, beforeId = null) {
    const next = copy(layout);
    const target = itemsOf(next, folderId);
    if (target === null || beforeId === entryId) {
        return layout;
    }
    removeEntry(next.items, entryId);
    const at = beforeId === null ? -1 : target.indexOf(beforeId);
    target.splice(at < 0 ? target.length : at, 0, entryId);
    return next;
}

/** {layout, id}: a new folder at the end of a parent (0 for the root). */
export function addFolder(layout, parentId, name) {
    const next = copy(layout);
    const parent = parentId === 0 ? null : folderList(next).find(f => f.folder.id === parentId);
    if (parentId !== 0 && !parent) {
        throw new Error('That folder no longer exists.');
    }
    if ((parent?.depth ?? 0) + 1 > MAX_DEPTH) {
        throw new Error(`Folders go at most ${MAX_DEPTH} deep.`);
    }
    if (folderList(next).length >= MAX_FOLDERS) {
        throw new Error(`You have ${MAX_FOLDERS} folders, the most there can be.`);
    }
    const id = next.nextId++;
    (parent ? parent.folder.items : next.items).push({ id, name: requireName(name), icon: null, items: [] });
    return { layout: next, id };
}

export function renameFolder(layout, folderId, name) {
    const next = copy(layout);
    const folder = findFolder(next, folderId);
    if (folder) {
        folder.name = requireName(name);
    }
    return next;
}

/** icon: {symbol, colour}, either null, or null for the plain gray folder. */
export function setFolderIcon(layout, folderId, icon) {
    const next = copy(layout);
    const folder = findFolder(next, folderId);
    if (folder) {
        folder.icon = icon && (icon.symbol || icon.colour) ? { symbol: icon.symbol ?? null, colour: icon.colour ?? null }
            : null;
    }
    return next;
}

/** The layout without the folder; its entries and subfolders take its place in its parent. */
export function deleteFolder(layout, folderId) {
    const next = copy(layout);
    const lift = items => {
        const at = items.findIndex(item => typeof item !== 'string' && item.id === folderId);
        if (at >= 0) {
            items.splice(at, 1, ...items[at].items);
            return true;
        }
        return items.some(item => typeof item !== 'string' && lift(item.items));
    };
    lift(next.items);
    return next;
}

/** The layout with a folder moved into another (0 for the root), at the end; never into itself or below it. */
export function moveFolder(layout, folderId, parentId) {
    const next = copy(layout);
    const all = folderList(next);
    const moving = all.find(f => f.folder.id === folderId);
    const parent = parentId === 0 ? null : all.find(f => f.folder.id === parentId);
    if (!moving || (parentId !== 0 && !parent) || moving.parentId === parentId) {
        return layout;
    }
    if (parent && (parentId === folderId || folderIdsUnder(moving.folder).has(parentId))) {
        throw new Error('A folder cannot go inside itself.');
    }
    if ((parent?.depth ?? 0) + heightOf(moving.folder) > MAX_DEPTH) {
        throw new Error(`Folders go at most ${MAX_DEPTH} deep.`);
    }
    const detach = items => {
        const at = items.indexOf(moving.folder);
        if (at >= 0) {
            items.splice(at, 1);
            return true;
        }
        return items.some(item => typeof item !== 'string' && detach(item.items));
    };
    detach(next.items);
    (parent ? parent.folder.items : next.items).push(moving.folder);
    return next;
}

function folderIdsUnder(folder) {
    const out = new Set();
    const walk = items => items.forEach(item => {
        if (typeof item !== 'string') {
            out.add(item.id);
            walk(item.items);
        }
    });
    walk(folder.items);
    return out;
}

/** Levels a folder takes with everything below it: 1 for a folder without subfolders. */
function heightOf(folder) {
    const below = folder.items.filter(item => typeof item !== 'string').map(heightOf);
    return 1 + (below.length ? Math.max(...below) : 0);
}

/** The layout without entry ids that are no longer readable, as every write leaves it. */
export function prune(layout, readable) {
    const next = copy(layout);
    const clean = items => {
        for (let i = items.length - 1; i >= 0; i--) {
            if (typeof items[i] === 'string') {
                if (!readable.has(items[i])) {
                    items.splice(i, 1);
                }
            } else {
                clean(items[i].items);
            }
        }
    };
    clean(next.items);
    return next;
}

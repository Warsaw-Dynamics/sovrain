// What this browser keeps for the vault, in IndexedDB, per account:
// - the device key: a non-extractable AES-GCM CryptoKey, so script can use it but never read it out;
// - marks: the newest signed timestamp or version seen per entry, per (entry, grantee), per peer key and for the
//   own MEK, so a server that serves something older than what this browser already saw is caught.
// Marks only protect what this browser has seen; another device starts empty.

const DB_NAME = 'idp-vault';
const VERSION = 1;
const DEVICES = 'devices';
const MARKS = 'marks';

function open() {
    return new Promise((resolve, reject) => {
        const request = indexedDB.open(DB_NAME, VERSION);
        request.onupgradeneeded = () => {
            request.result.createObjectStore(DEVICES);
            request.result.createObjectStore(MARKS);
        };
        request.onsuccess = () => resolve(request.result);
        request.onerror = () => reject(request.error);
    });
}

async function run(storeName, mode, action) {
    const db = await open();
    try {
        return await new Promise((resolve, reject) => {
            const tx = db.transaction(storeName, mode);
            const request = action(tx.objectStore(storeName));
            tx.oncomplete = () => resolve(request?.result);
            tx.onerror = () => reject(tx.error);
            tx.onabort = () => reject(tx.error);
        });
    } finally {
        db.close();
    }
}

function accountKey(account) {
    return `${location.host}/${account}`;
}

/** The {ref, key} this browser unlocks with, or undefined; ref is the device wrap's wrapper_ref. */
export function findDevice(account) {
    return run(DEVICES, 'readonly', store => store.get(accountKey(account)));
}

export function saveDevice(account, device) {
    return run(DEVICES, 'readwrite', store => store.put(device, accountKey(account)));
}

export function forgetDevice(account) {
    return run(DEVICES, 'readwrite', store => store.delete(accountKey(account)));
}

/** A new device key; the browser can wrap and unwrap with it, nothing can export it. */
export function newDeviceKey() {
    return crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

function markKey(account, kind, id) {
    return `${accountKey(account)}/${kind}/${id}`;
}

export function readMark(account, kind, id) {
    return run(MARKS, 'readonly', store => store.get(markKey(account, kind, id)));
}

/**
 * Records value as seen and answers whether it is at least the newest seen before; a lower value is what a
 * rollback looks like, and the mark is not lowered.
 */
export async function advanceMark(account, kind, id, value) {
    const key = markKey(account, kind, id);
    const seen = await run(MARKS, 'readonly', store => store.get(key));
    if (seen !== undefined && value < seen) {
        return false;
    }
    if (seen !== value) {
        await run(MARKS, 'readwrite', store => store.put(value, key));
    }
    return true;
}

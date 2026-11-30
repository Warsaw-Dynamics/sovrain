// The unlocked vault in this tab: what the server said, what this client verified, and the operations the views
// call. Nothing here survives a reload; locking drops the MEK and seeds with the tab's memory.

import * as api from './api.js';
import * as bound from './bound.js';
import * as c from './crypto.js';
import * as format from './entry-format.js';
import * as folders from './folders.js';
import * as k from './keys.js';
import * as store from './store.js';

export const LEVELS = ['none', 'read', 'write', 'manage'];

export function includes(level, needed) {
    return LEVELS.indexOf(level) >= LEVELS.indexOf(needed);
}

export class Session {

    constructor(me, unlocked) {
        this.me = me;
        this.u = unlocked;
        this.versionKeys = new Map();
        this.creators = new Map();
        this.changedKeys = new Set();
        this.warnings = [];
    }

    get account() {
        return this.u.ownerExternalId;
    }

    now() {
        return Date.now();
    }

    /** Pins, the directory and the trusted key set; called after anything that changes them. */
    async refreshPeople() {
        const [pins, directory] = await Promise.all([api.get('/pins'), api.get('/directory')]);
        this.pins = pins;
        this.directory = directory;
        this.people = new Map(directory.people.map(p => [p.externalId, p]));
        this.groups = new Map(directory.groups.map(g => [g.externalId, g]));
        // Pinned keys come with the pins, retired ones included: a pin of a retired key still verifies history.
        const keys = [...directory.people.map(p => p.signingKey).filter(Boolean), ...pins.signingKeys];
        const direct = k.suspendChangedPins(this.u, k.trustedKeys(this.u, pins, keys), directory.people);
        // An introduction of a key its person has since replaced counts for nothing, and is no reason to warn.
        const introduced = k.suspendChangedPins(this.u, k.introducedKeys(this.u, direct.trusted, pins.introductions,
            pins.signingKeys), directory.people).trusted;
        await this.checkIntroductions(pins, introduced);
        this.trusted = new Map([...direct.trusted, ...introduced]);
        // Someone pinned at an old key whose new key an introducer already verified is followed without a warning.
        this.changedKeys = new Set(direct.changed.filter(id => !this.isPinned(this.people.get(id))));
        for (const externalId of this.changedKeys) {
            this.warn(`${nameOf(this.people.get(externalId))} has a new signing key since you verified them. Until `
                + 'you verify them again on the People tab, nothing they sign or share is trusted.');
        }
        for (const person of directory.people) {
            if (person.encryptionKey && !(await store.advanceMark(this.account, 'peer-encryption', person.externalId,
                    person.encryptionKey.insertedAt))) {
                this.warn(`The server shows an older encryption key for ${nameOf(person)} than this browser saw.`);
            }
        }
    }

    /** An introduction older than one this browser already saw from the same introducer is dropped. */
    async checkIntroductions(pins, introduced) {
        const keysById = new Map(pins.signingKeys.map(key => [key.keyId, key]));
        for (const introduction of pins.introductions) {
            const key = keysById.get(introduction.peerSigningKeyId);
            const introducer = keysById.get(introduction.introducerSigningKeyId);
            if (!introduced.has(key?.keyId) || await store.advanceMark(this.account, 'introduction',
                    `${introducer.ownerExternalId}/${key.ownerExternalId}`, introduction.insertedAt)) {
                continue;
            }
            introduced.delete(key.keyId);
            this.warn(`The server showed an older introduction of ${this.personName(key.ownerExternalId)} than this `
                + 'browser saw before.');
        }
    }

    /** Who vouches for a person this account did not verify itself; null for a direct pin or nobody. */
    introducersOf(person) {
        const entry = person.signingKey ? this.trusted.get(person.signingKey.keyId) : null;
        return entry?.introducedBy ?? null;
    }

    warn(message) {
        if (!this.warnings.includes(message)) {
            this.warnings.push(message);
        }
    }

    personName(externalId) {
        if (externalId === this.account) {
            return 'you';
        }
        const person = this.people?.get(externalId);
        return person ? nameOf(person) : 'a former member';
    }

    granteeName(type, externalId) {
        return type === 'group' ? `group ${this.groups?.get(externalId)?.name ?? externalId}` : this.personName(externalId);
    }

    isPinned(person) {
        return person.signingKey && this.trusted.has(person.signingKey.keyId);
    }

    // -------------------------------------------------------------------------------------------- entries

    /** Every readable entry, decrypted where a key is at hand; pending shares from trusted people are consumed. */
    async loadEntries() {
        let listing = await api.get('/entries');
        if (await this.consumeShares(listing, keysById(listing))) {
            listing = await api.get('/entries');
        }
        const signingKeys = keysById(listing);
        const entries = [];
        for (const summary of listing.entries) {
            entries.push(await this.describe(summary, signingKeys));
        }
        this.entries = entries;
        return entries;
    }

    /** The current title of an entry this account can read, for entry links; null when it cannot. */
    titleOf(entryId) {
        return this.entries?.find(e => e.entryId === entryId)?.index?.title ?? null;
    }

    /**
     * Opens shares from trusted sharers; only the sharer must be trusted. Whether the creator was trusted too is
     * sealed with the stored key, so the version keeps that label when the server later shows other keys.
     */
    async consumeShares(listing, signingKeys) {
        let consumed = false;
        for (const summary of listing.entries) {
            if (summary.keys.length > 0) {
                continue;
            }
            for (const share of summary.pendingShares) {
                if (!this.trusted.has(share.sharerSigningKeyId)) {
                    continue;
                }
                const trust = k.versionTrust(this.u, this.trusted, signingKeys, summary.entryId, summary.latest);
                if (trust.state === 'invalid') {
                    continue;
                }
                const versionKey = await k.openShare(this.u, this.trusted, summary.entryId, summary.latest, share);
                const key = await k.wrapVersionKey(this.u, { entryId: summary.entryId,
                    versionNumber: share.versionNumber, versionKey, now: this.now(),
                    creator: { signingKeyId: summary.latest.creatorSigningKeyId, externalId: trust.ownerExternalId,
                        verified: trust.state !== 'unverified' } });
                await api.post('/shares/consume', { shareId: share.id, key });
                consumed = true;
            }
        }
        return consumed;
    }

    async describe(summary, signingKeys) {
        const { entryId, latest } = summary;
        const key = summary.keys.find(item => item.versionNumber === latest.versionNumber);
        const versionKey = key ? await this.openKey(entryId, latest, key) : null;
        const trust = this.versionTrust(signingKeys, entryId, latest);
        if (!(await store.advanceMark(this.account, 'entry', entryId, latest.versionNumber))) {
            trust.rolledBack = true;
            this.warn('The server showed an older version of an entry than this browser saw before.');
        }
        if (!versionKey || trust.state === 'invalid') {
            return { entryId, level: summary.accessLevel, latest, trust, locked: true, pending: summary.pendingShares };
        }
        const described = { entryId, level: summary.accessLevel, latest, trust, locked: false, archived: !latest.hasBody };
        try {
            described.index = await this.index(versionKey, entryId, latest);
        } catch (error) {
            if (!(error instanceof format.MalformedError)) {
                throw error;
            }
            described.malformed = error.message;
        }
        return described;
    }

    /** The entry model of one version's index; throws MalformedError for a document this client refuses. */
    async index(versionKey, entryId, version) {
        return format.readIndex(await k.openIndex(versionKey, entryId, version), version.versionNumber);
    }

    /** Trust in a version, using the creator stored with this account's key when the key was opened. */
    versionTrust(signingKeys, entryId, version) {
        return k.versionTrust(this.u, this.trusted, signingKeys, entryId, version,
            this.creators.get(`${entryId}:${version.versionNumber}`) ?? null);
    }

    async openKey(entryId, version, key) {
        const { versionKey, creator } = await k.openVersionKey(this.u, entryId, version, key);
        this.versionKeys.set(`${entryId}:${version.versionNumber}`, versionKey);
        this.creators.set(`${entryId}:${version.versionNumber}`, creator);
        return versionKey;
    }

    async detail(entryId) {
        const detail = await api.get('/entry', { id: entryId });
        detail.keysById = new Map(detail.signingKeys.map(key => [key.keyId, key]));
        for (const row of detail.access.filter(a => a.retiredAt === null)) {
            if (!(await store.advanceMark(this.account, 'grant', `${entryId}/${row.granteeType}/${row.granteeExternalId}`,
                    row.insertedAt))) {
                this.warn('The server showed an older grant on this entry than this browser saw before.');
            }
        }
        await this.openHistory(detail);
        return detail;
    }

    /**
     * Opens every version key this account holds, so each version is judged by the creator stored with it. A key
     * that does not open as stored marks only its version invalid; opening the latest again shows the error.
     */
    async openHistory(detail) {
        for (const key of detail.keys) {
            const version = detail.versions.find(v => v.versionNumber === key.versionNumber);
            try {
                await this.openKey(detail.entryId, version, key);
            } catch (error) {
                if (!(error instanceof k.TamperError)) {
                    throw error;
                }
                this.creators.set(`${detail.entryId}:${key.versionNumber}`, { externalId: null, verified: false });
            }
        }
    }

    async versionKey(detail, version) {
        const cacheKey = `${detail.entryId}:${version.versionNumber}`;
        if (this.versionKeys.has(cacheKey)) {
            return this.versionKeys.get(cacheKey);
        }
        const key = detail.keys.find(item => item.versionNumber === version.versionNumber);
        if (!key) {
            return null;
        }
        return this.openKey(detail.entryId, version, key);
    }

    /**
     * The entry model of one version with its body opened: index and body checked to agree. An archived version
     * comes back from its index alone, with archived set.
     */
    async entry(detail, version) {
        const versionKey = await this.versionKey(detail, version);
        if (!versionKey) {
            throw new Error(`This browser has no key for version ${version.versionNumber}.`);
        }
        const index = await this.index(versionKey, detail.entryId, version);
        const { encryptedBody } = await api.get('/entry/body', { id: detail.entryId, version: version.versionNumber });
        const creator = detail.keysById.get(version.creatorSigningKeyId);
        const body = await k.openBody(versionKey, creator.publicKey, detail.entryId, version, encryptedBody);
        return body === null ? { ...index, archived: true } : format.withBody(index, format.readBody(body));
    }

    // ------------------------------------------------------------------------------------------- folders

    /**
     * The person's folder layout, opened under the current MEK: {revision, layout}. A layout this client refuses
     * is shown as none and never written over: readOnly is then set with the reason.
     */
    async loadFolders() {
        const stored = await api.get('/folders');
        if (!stored) {
            this.folders = { revision: 0, layout: folders.emptyLayout(), readOnly: null };
            return this.folders;
        }
        if (!(await store.advanceMark(this.account, 'folders', 'layout', stored.revisionNumber))) {
            this.warn('The server showed older folders than this browser saw before.');
        }
        const bytes = await c.open(this.u.mek, this.folderAad(stored.revisionNumber), stored.encryptedLayout);
        try {
            this.folders = { revision: stored.revisionNumber, layout: folders.readLayout(bytes), readOnly: null };
        } catch (error) {
            if (!(error instanceof format.MalformedError)) {
                throw error;
            }
            this.folders = { revision: stored.revisionNumber, layout: folders.emptyLayout(),
                readOnly: `Your folders cannot be read here (${error.message}); they are kept as they are.` };
        }
        return this.folders;
    }

    folderAad(revisionNumber) {
        return bound.folderLayoutAad({ ownerExternalId: this.account, ownerMekId: this.u.mekId, revisionNumber });
    }

    /**
     * Applies change(layout) and writes the result as the next revision. When another browser wrote first, the
     * change is applied again to what it wrote, so neither loses anything. Entries no longer readable are dropped;
     * alsoReadable names entries saved since the list was loaded.
     */
    async changeFolders(change, alsoReadable = []) {
        for (let attempt = 0; attempt < 3; attempt++) {
            const current = this.folders ?? await this.loadFolders();
            if (current.readOnly) {
                throw new Error(current.readOnly);
            }
            // Ids are dropped only against a loaded list: before it, every id would look unreadable.
            const changed = change(current.layout);
            const layout = this.entries ? folders.prune(changed,
                new Set([...this.entries.map(e => e.entryId), ...alsoReadable])) : changed;
            const revision = current.revision + 1;
            const encryptedLayout = await c.seal(this.u.mek, this.folderAad(revision), folders.writeLayout(layout));
            try {
                await api.post('/folders/save', { expectedRevisionNumber: current.revision, encryptedLayout });
            } catch (error) {
                if (error instanceof api.VaultApiError && error.status === 409) {
                    await this.loadFolders();
                    continue;
                }
                throw error;
            }
            await store.advanceMark(this.account, 'folders', 'layout', revision);
            this.folders = { revision, layout, readOnly: null };
            return layout;
        }
        throw new Error('Your folders keep changing in another browser; try again.');
    }

    // ------------------------------------------------------------------------------------ recipients, shares

    /**
     * Who a version must be shared with: everyone a trusted current grant lets read, as the server lists the
     * groups now, except this account. Returns {ready: [{person, encryptionKey}], unverified: [person]}.
     */
    recipients(detail) {
        const readers = new Map();
        for (const row of detail.access.filter(a => a.retiredAt === null && includes(a.accessLevel, 'read'))) {
            if (k.grantTrust(this.trusted, detail.entryId, row) !== 'trusted') {
                continue;
            }
            const members = row.granteeType === 'group' ? this.groups.get(row.granteeExternalId)?.memberExternalIds ?? []
                : [row.granteeExternalId];
            for (const externalId of members) {
                readers.set(externalId, this.people.get(externalId));
            }
        }
        readers.delete(this.account);
        const ready = [];
        const unverified = [];
        for (const person of readers.values()) {
            if (!person?.encryptionKey) {
                continue;
            }
            if (this.isPinned(person) && k.trustsEncryptionKey(this.trusted, person.encryptionKey)) {
                ready.push({ person, encryptionKey: person.encryptionKey });
            } else {
                unverified.push(person);
            }
        }
        return { ready, unverified };
    }

    /** Shares of versionKey to every ready recipient who has no copy of that version yet. */
    async sharesFor(detail, versionNumber, versionKey, ready) {
        const holders = new Set(detail.shares.filter(s => s.versionNumber === versionNumber)
            .map(s => s.recipientExternalId));
        const shares = [];
        for (const { person, encryptionKey } of ready) {
            if (holders.has(person.externalId)) {
                continue;
            }
            shares.push(await k.buildShare(this.u, { entryId: detail.entryId, versionNumber, versionKey,
                recipientExternalId: person.externalId, encryptionKey, now: this.now() }));
        }
        return shares;
    }
}

function keysById(listing) {
    return new Map(listing.signingKeys.map(key => [key.keyId, key]));
}

export function nameOf(person) {
    return person.displayName ? `${person.displayName} (${person.login})` : person.login;
}

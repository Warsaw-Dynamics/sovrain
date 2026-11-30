// The vault client's key handling, without DOM or network so it runs in Node tests too. Everything that decides
// trust is here: a signature counts only from a key this account pinned (or its own), and every key the server
// serves for the account itself is re-derived from its seed and compared.

import * as bound from './bound.js';
import * as c from './crypto.js';

const encoder = new TextEncoder();
const decoder = new TextDecoder();

/** Thrown when what the server served does not match what this client can prove. */
export class TamperError extends Error {
}

// ------------------------------------------------------------------------------------------------- set-up

/**
 * A new vault: MEK, signing and encryption seeds, a password wrap and a recovery wrap. Returns the set-up
 * command, the recovery key to show once, and the unlocked state.
 */
export async function createVault({ ownerExternalId, password, now, argon2id }) {
    const mekId = c.createGlobalId();
    const mek = c.newKey();
    const signingSeed = c.newKey();
    const encryptionSeed = c.newKey();
    const signingKeyId = c.createGlobalId();
    const encryptionKeyId = c.createGlobalId();
    const unlocked = makeUnlocked({ ownerExternalId, mekId, mek, signingKeyId, signingSeed, encryptionKeyId,
        encryptionSeeds: new Map([[encryptionKeyId, encryptionSeed]]) });
    const recoveryKey = c.newKey();
    const wraps = [
        await passwordWrap(unlocked, password, now, argon2id),
        await wrapMek(unlocked, { wrappingType: 'recovery', kek: c.recoveryKek(recoveryKey), now }),
    ];
    return {
        setup: {
            mek: { id: mekId, insertedAt: now },
            wraps,
            signingKey: await signingKeyInput(unlocked, now),
            encryptionKey: await encryptionKeyInput(unlocked, now),
        },
        recoveryKey: c.formatRecoveryKey(recoveryKey),
        unlocked,
    };
}

function makeUnlocked({ ownerExternalId, mekId, mek, signingKeyId, signingSeed, encryptionKeyId, encryptionSeeds }) {
    return Object.freeze({
        ownerExternalId, mekId, mek, signingKeyId, signingSeed,
        signingPublicKey: c.signingPublicKey(signingSeed),
        encryptionKeyId, encryptionSeeds,
        encryptionPublicKey: c.encryptionPublicKey(encryptionSeeds.get(encryptionKeyId)),
    });
}

async function signingKeyInput(u, now) {
    return {
        keyId: u.signingKeyId, insertedAt: now, publicKey: u.signingPublicKey,
        wrappedSeed: await c.seal(u.mek, bound.signingSeedAad({ ownerExternalId: u.ownerExternalId, keyId: u.signingKeyId }),
            u.signingSeed),
    };
}

async function encryptionKeyInput(u, now) {
    const message = bound.encryptionKeyMessage({ ownerExternalId: u.ownerExternalId, keyId: u.encryptionKeyId,
        publicKey: u.encryptionPublicKey, insertedAt: now });
    return {
        keyId: u.encryptionKeyId, insertedAt: now, publicKey: u.encryptionPublicKey,
        ownerSignature: c.sign(u.signingSeed, message),
        wrappedSeed: await c.seal(u.mek, encryptionSeedAad(u, u.encryptionKeyId), u.encryptionSeeds.get(u.encryptionKeyId)),
    };
}

function encryptionSeedAad(u, keyId) {
    return bound.encryptionSeedAad({ ownerExternalId: u.ownerExternalId, keyId });
}

// ------------------------------------------------------------------------------------------- unlock methods

/** A WrapInput for the unlocked MEK under kek (32 bytes or a WebCrypto key). */
export async function wrapMek(u, { wrappingType, kek, kdfParams = null, wrapperRef = null, wrapperName = null, now }) {
    const id = c.createGlobalId();
    const aad = bound.mekWrapAad({ ownerExternalId: u.ownerExternalId, ownerMekId: u.mekId, wrappingType,
        wrapperRef, insertedAt: now });
    return {
        id, insertedAt: now, wrappingType,
        wrappingKdfParams: kdfParams === null ? null : JSON.stringify(kdfParams),
        wrapperRef, wrapperName, wrappedKey: await c.seal(kek, aad, u.mek),
    };
}

export async function passwordWrap(u, password, now, argon2id) {
    const kdfParams = c.newPasswordKdfParams();
    return wrapMek(u, { wrappingType: 'password', kek: await c.passwordKek(password, kdfParams, argon2id), kdfParams,
        now });
}

/** The KEK a fetched wrap needs: password, recovery key text, passkey PRF output or the device CryptoKey. */
export async function kekFor(wrap, secret, argon2id) {
    switch (wrap.wrappingType) {
        case 'password':
            return c.passwordKek(secret, JSON.parse(wrap.wrappingKdfParams), argon2id);
        case 'recovery':
            return c.recoveryKek(c.parseRecoveryKey(secret));
        case 'passkey':
            return c.passkeyKek(secret);
        case 'device':
            return secret;
        default:
            throw new Error(`unknown unlock method ${wrap.wrappingType}`);
    }
}

/** Opens a fetched wrap; throws when the secret is wrong or the wrap is not this account's current MEK. */
export async function openMek(me, wrap, kek) {
    const aad = bound.mekWrapAad({ ownerExternalId: me.externalId, ownerMekId: me.mek.id,
        wrappingType: wrap.wrappingType, wrapperRef: wrap.wrapperRef ?? null, insertedAt: wrap.insertedAt });
    return c.open(kek, aad, wrap.wrappedKey);
}

/**
 * The unlocked state from /me and the MEK. The served public keys must be the ones the seeds derive, and the
 * encryption key must carry this account's own signature: otherwise the server swapped something.
 */
export async function unlock(me, mek) {
    const ownerExternalId = me.externalId;
    const signingSeed = await c.open(mek, bound.signingSeedAad({ ownerExternalId, keyId: me.signingKey.keyId }),
        me.signingKey.wrappedSeed);
    const encryptionSeeds = new Map();
    for (const seed of me.encryptionSeeds) {
        encryptionSeeds.set(seed.keyId, await c.open(mek, bound.encryptionSeedAad({ ownerExternalId, keyId: seed.keyId }),
            seed.wrappedSeed));
    }
    const u = makeUnlocked({ ownerExternalId, mekId: me.mek.id, mek, signingKeyId: me.signingKey.keyId, signingSeed,
        encryptionKeyId: me.encryptionKey.keyId, encryptionSeeds });
    if (!c.equalBytes(u.signingPublicKey, me.signingKey.publicKey)
            || !c.equalBytes(u.encryptionPublicKey, me.encryptionKey.publicKey)) {
        throw new TamperError('The server shows public keys that are not this vault\'s own.');
    }
    const message = bound.encryptionKeyMessage({ ownerExternalId, keyId: me.encryptionKey.keyId,
        publicKey: me.encryptionKey.publicKey, insertedAt: me.encryptionKey.insertedAt });
    if (!c.verify(u.signingPublicKey, message, me.encryptionKey.ownerSignature)) {
        throw new TamperError('The encryption key the server shows is not signed by this vault.');
    }
    return u;
}

// -------------------------------------------------------------------------------------------------- trust

/**
 * The signing keys this account trusts, by key id: its own, and each pinned peer whose pin signature verifies
 * over the key the server serves now. Returns Map keyId -> {ownerExternalId, publicKey}.
 */
export function trustedKeys(u, pins, signingKeys) {
    const byId = new Map(signingKeys.map(k => [k.keyId, k]));
    const trusted = new Map([[u.signingKeyId, { ownerExternalId: u.ownerExternalId, publicKey: u.signingPublicKey }]]);
    if (pins.ownerSigningKeyId !== u.signingKeyId) {
        throw new TamperError('The pins the server shows belong to another signing key.');
    }
    for (const pin of pins.pins) {
        const key = byId.get(pin.peerSigningKeyId);
        if (!key || !key.ownerExternalId) {
            continue;
        }
        const message = bound.trustedPeerMessage({ ownerExternalId: u.ownerExternalId, peerExternalId: key.ownerExternalId,
            peerSigningKeyId: key.keyId, peerPublicKey: key.publicKey, insertedAt: pin.insertedAt });
        if (c.verify(u.signingPublicKey, message, pin.ownerSignature)) {
            trusted.set(key.keyId, { ownerExternalId: key.ownerExternalId, publicKey: key.publicKey });
        }
    }
    return trusted;
}

/**
 * Keys vouched for, one hop away, by people this account pinned directly: each introduction must verify under its
 * introducer's trusted key. A key trusted directly is never replaced, and introductions made by this account's own
 * keys or of its own keys are ignored. Returns a Map keyId -> {ownerExternalId, publicKey, introducedBy: [ids]}.
 */
export function introducedKeys(u, trusted, introductions, signingKeys) {
    const byId = new Map(signingKeys.map(key => [key.keyId, key]));
    const introduced = new Map();
    for (const introduction of introductions) {
        const found = verifiedIntroduction(u, trusted, byId, introduction);
        if (!found) {
            continue;
        }
        const { introducer, key } = found;
        const entry = introduced.get(key.keyId)
            ?? { ownerExternalId: key.ownerExternalId, publicKey: key.publicKey, introducedBy: [] };
        entry.introducedBy.push(introducer.ownerExternalId);
        introduced.set(key.keyId, entry);
    }
    return introduced;
}

function verifiedIntroduction(u, trusted, byId, introduction) {
    const introducer = trusted.get(introduction.introducerSigningKeyId);
    const key = byId.get(introduction.peerSigningKeyId);
    if (!introducer || !key || trusted.has(key.keyId) || introducer.ownerExternalId === u.ownerExternalId
            || key.ownerExternalId === u.ownerExternalId) {
        return null;
    }
    const message = bound.trustedPeerMessage({ ownerExternalId: introducer.ownerExternalId,
        peerExternalId: key.ownerExternalId, peerSigningKeyId: key.keyId, peerPublicKey: key.publicKey,
        insertedAt: introduction.insertedAt });
    return c.verify(introducer.publicKey, message, introduction.ownerSignature) ? { introducer, key } : null;
}

/**
 * Pins of people whose current signing key is not the pinned one stop counting until they are verified again:
 * whatever the new key signs needs a new fingerprint check, and the old key no longer vouches for anything. A
 * person with no current key (a deleted account) keeps the pin, so their history still verifies.
 * Returns {trusted, changed: [externalId]}.
 */
export function suspendChangedPins(u, trusted, people) {
    const current = new Map(people.filter(p => p.signingKey).map(p => [p.externalId, p.signingKey.keyId]));
    const kept = new Map();
    const changed = new Set();
    for (const [keyId, key] of trusted) {
        const currentKeyId = current.get(key.ownerExternalId);
        if (key.ownerExternalId !== u.ownerExternalId && currentKeyId !== undefined && currentKeyId !== keyId) {
            changed.add(key.ownerExternalId);
        } else {
            kept.set(keyId, key);
        }
    }
    return { trusted: kept, changed: [...changed] };
}

/** A pin of a peer's current signing key, after the person compared its fingerprint outside idp. */
export function buildPin(u, peer, now) {
    const message = bound.trustedPeerMessage({ ownerExternalId: u.ownerExternalId, peerExternalId: peer.externalId,
        peerSigningKeyId: peer.signingKey.keyId, peerPublicKey: peer.signingKey.publicKey, insertedAt: now });
    return { peerSigningKeyId: peer.signingKey.keyId, insertedAt: now, ownerSignature: c.sign(u.signingSeed, message) };
}

/** Whether a peer's encryption key carries their own signature by a signing key this account trusts. */
export function trustsEncryptionKey(trusted, encryptionKey) {
    const signer = trusted.get(encryptionKey.ownerSigningKeyId);
    if (!signer || signer.ownerExternalId !== encryptionKey.ownerExternalId) {
        return false;
    }
    const message = bound.encryptionKeyMessage({ ownerExternalId: encryptionKey.ownerExternalId,
        keyId: encryptionKey.keyId, publicKey: encryptionKey.publicKey, insertedAt: encryptionKey.insertedAt });
    return c.verify(signer.publicKey, message, encryptionKey.ownerSignature);
}

// ------------------------------------------------------------------------------------------------ versions

/**
 * A new version under a fresh version key: the encoded index and body (entry-format.js) encrypted and signed,
 * the commitment, and the key wrapped for this account. body === null archives the entry.
 */
export async function buildVersion(u, { entryId, versionNumber, index, body, now }) {
    const versionKey = c.newKey();
    const commitment = c.commitment(versionKey);
    const encryptedIndex = await c.seal(versionKey, bound.indexAad({ entryId, versionNumber }),
        index);
    const encryptedBody = body === null ? null
        : await c.seal(versionKey, bound.bodyAad({ entryId, versionNumber }), body);
    return {
        versionKey,
        version: {
            versionNumber, insertedAt: now, commitment, encryptedIndex,
            indexSignature: c.sign(u.signingSeed, bound.indexMessage({ entryId, versionNumber,
                insertedAt: now, commitment, encryptedIndex })),
            encryptedBody,
            bodySignature: c.sign(u.signingSeed, bound.bodyMessage({ entryId, versionNumber, insertedAt: now,
                commitment, encryptedBody })),
        },
        myKey: await wrapVersionKey(u, { entryId, versionNumber, versionKey, now,
            creator: { signingKeyId: u.signingKeyId, externalId: u.ownerExternalId, verified: true } }),
    };
}

/**
 * This account's wrap of a version key, sealing with it who created the version and whether this account
 * trusted them then, so the server cannot later swap the creator of a version this account accepted.
 */
export async function wrapVersionKey(u, { entryId, versionNumber, versionKey, creator, now }) {
    const plaintext = bound.versionKeyWrapPlaintext({ versionKey, creatorSigningKeyId: creator.signingKeyId,
        creatorExternalId: creator.externalId, creatorVerified: creator.verified });
    return {
        versionNumber, insertedAt: now,
        wrap: await c.seal(u.mek, bound.versionKeyWrapAad({ ownerExternalId: u.ownerExternalId, entryId,
            entryVersionNumber: versionNumber }), plaintext),
    };
}

/**
 * The version key from this account's own wrap, with the creator stored beside it: {versionKey, creator}. The
 * key must be the one the version commits to, and the version row must name the stored creator.
 */
export async function openVersionKey(u, entryId, version, key) {
    const stored = bound.readVersionKeyWrapPlaintext(await c.open(u.mek, bound.versionKeyWrapAad({
        ownerExternalId: u.ownerExternalId, entryId, entryVersionNumber: version.versionNumber }), key.wrap));
    requireCommitted(stored.versionKey, version);
    if (stored.creatorSigningKeyId !== version.creatorSigningKeyId) {
        throw new TamperError(`The server shows another creator for version ${version.versionNumber} than this `
            + 'vault stored.');
    }
    return { versionKey: stored.versionKey, creator: { signingKeyId: stored.creatorSigningKeyId,
        externalId: stored.creatorExternalId, verified: stored.creatorVerified } };
}

function requireCommitted(versionKey, version) {
    if (!c.isCommittedTo(versionKey, version.commitment)) {
        throw new TamperError(`Version ${version.versionNumber} is not committed to the key that opens it.`);
    }
}

/**
 * Who stands behind a version: 'self', 'trusted' (a pinned peer, or one this account trusted when it stored the
 * key, then marked remembered) or 'unverified'. 'invalid': the index signature does not verify under the
 * creator's served key, or that key's owner is not the creator stored with this account's wrap.
 */
export function versionTrust(u, trusted, signingKeysById, entryId, version, stored = null) {
    const creator = signingKeysById.get(version.creatorSigningKeyId);
    if (!creator || (stored && stored.externalId !== creator.ownerExternalId)) {
        return { state: 'invalid' };
    }
    const message = bound.indexMessage({ entryId, versionNumber: version.versionNumber,
        insertedAt: version.insertedAt, commitment: version.commitment,
        encryptedIndex: version.encryptedIndex });
    if (!c.verify(creator.publicKey, message, version.indexSignature)) {
        return { state: 'invalid' };
    }
    const pinned = trusted.get(creator.keyId);
    if (pinned && c.equalBytes(pinned.publicKey, creator.publicKey)) {
        return { state: pinned.ownerExternalId === u.ownerExternalId ? 'self' : 'trusted',
            ownerExternalId: creator.ownerExternalId, introducedBy: pinned.introducedBy };
    }
    if (stored?.verified) {
        return { state: stored.externalId === u.ownerExternalId ? 'self' : 'trusted',
            ownerExternalId: creator.ownerExternalId, remembered: true };
    }
    return { state: 'unverified', ownerExternalId: creator.ownerExternalId };
}

/** The index bytes of one version; its signature is checked by versionTrust. */
export async function openIndex(versionKey, entryId, version) {
    return (await c.open(versionKey, bound.indexAad({ entryId, versionNumber: version.versionNumber }),
        version.encryptedIndex));
}

/** The body bytes of one version, null when it archived the entry; the body signature must verify too. */
export async function openBody(versionKey, creatorPublicKey, entryId, version, encryptedBody) {
    const message = bound.bodyMessage({ entryId, versionNumber: version.versionNumber, insertedAt: version.insertedAt,
        commitment: version.commitment, encryptedBody: encryptedBody ?? null });
    if (!c.verify(creatorPublicKey, message, version.bodySignature)) {
        throw new TamperError(`The contents of version ${version.versionNumber} are not what its creator signed.`);
    }
    if (encryptedBody === null || encryptedBody === undefined) {
        return null;
    }
    return (await c.open(versionKey, bound.bodyAad({ entryId, versionNumber: version.versionNumber }),
        encryptedBody));
}

// ------------------------------------------------------------------------------------------- access, shares

export function buildGrant(u, { entryId, granteeType, granteeExternalId, accessLevel, now }) {
    const message = bound.accessMessage({ entryId, granteeType, granteeExternalId, accessLevel, insertedAt: now });
    return { id: c.createGlobalId(), granteeType, granteeExternalId, accessLevel, insertedAt: now,
        authorSignature: c.sign(u.signingSeed, message) };
}

/** Whether a current grant is signed by a trusted key; retired rows have no signature left to check. */
export function grantTrust(trusted, entryId, access) {
    if (access.authorSignature === null || access.authorSignature === undefined) {
        return 'retired';
    }
    const author = trusted.get(access.authorSigningKeyId);
    if (!author) {
        return 'unverified';
    }
    const message = bound.accessMessage({ entryId, granteeType: access.granteeType,
        granteeExternalId: access.granteeExternalId, accessLevel: access.accessLevel, insertedAt: access.insertedAt });
    return c.verify(author.publicKey, message, access.authorSignature) ? 'trusted' : 'invalid';
}

/** A signed share of versionKey to a recipient whose encryption key this account already checked. */
export async function buildShare(u, { entryId, versionNumber, versionKey, recipientExternalId, encryptionKey, now }) {
    const id = c.createGlobalId();
    const message = bound.shareMessage({ shareId: id, entryId, entryVersionNumber: versionNumber, recipientExternalId,
        recipientEncryptionKeyId: encryptionKey.keyId, insertedAt: now });
    return {
        id, recipientEncryptionKeyId: encryptionKey.keyId, insertedAt: now,
        sharerSignature: c.sign(u.signingSeed, message),
        wrappedEntryVersionKey: await c.envelope(encryptionKey.publicKey,
            bound.envelopeAad({ entryId, versionNumber, recipientExternalId }), versionKey),
    };
}

/** Opens a share sent to this account: the sharer must be trusted and the key committed by the version. */
export async function openShare(u, trusted, entryId, version, share) {
    const sharer = trusted.get(share.sharerSigningKeyId);
    if (!sharer) {
        throw new TamperError('This was shared by someone you have not verified.');
    }
    const message = bound.shareMessage({ shareId: share.id, entryId, entryVersionNumber: share.versionNumber,
        recipientExternalId: u.ownerExternalId, recipientEncryptionKeyId: share.recipientEncryptionKeyId,
        insertedAt: share.insertedAt });
    if (!c.verify(sharer.publicKey, message, share.sharerSignature)) {
        throw new TamperError('The share is not signed by the person it names.');
    }
    const seed = u.encryptionSeeds.get(share.recipientEncryptionKeyId);
    if (!seed) {
        throw new TamperError('The share is to an encryption key this vault does not hold.');
    }
    const versionKey = await c.openEnvelope(seed, bound.envelopeAad({ entryId, versionNumber: share.versionNumber,
        recipientExternalId: u.ownerExternalId }), share.wrappedEntryVersionKey);
    requireCommitted(versionKey, version);
    return versionKey;
}

export function utf8(text) {
    return encoder.encode(text);
}

export function fromUtf8(bytes) {
    return decoder.decode(bytes);
}

// ------------------------------------------------------------------------------------------------- rotation

/** How a rotation names a grant: one grantee on one entry. */
export function grantKeyOf(entryId, row) {
    return `${entryId}/${row.granteeType}/${row.granteeExternalId}`;
}

/**
 * What the old signing key signed from `since` (epoch ms) on, for the person to review before rotating: pins,
 * current grants other than their own, versions and shares. since = 0 means "I don't know": everything it ever
 * signed. Pins and grants the server shows that this vault did not sign stop the rotation here.
 */
export function rotationReview(u, { material, pins, since }) {
    return {
        pins: verifiedPins(u, pins).filter(p => p.pin.insertedAt >= since),
        grants: verifiedGrants(u, material.access)
            .filter(g => g.row.insertedAt >= since && !isOwnGrant(u, g.row)),
        versions: material.versions.filter(v => v.insertedAt >= since),
        shares: material.shares.filter(s => s.insertedAt >= since),
    };
}

/**
 * A rotation after a suspected leak: new MEK, signing and encryption keys, every version key re-wrapped, and the
 * old encryption and signing seeds left behind for the server to delete. Pins and grants signed before `since`,
 * and those listed in `keep` ({pins: Set of peer key ids, grants: Set of grantKeyOf}), are signed again by the
 * new key; other pins are dropped and other grants revoked as "none". The old key is not pinned by the new one:
 * this account's earlier versions stay its own through the creator stored with each version key.
 * passkeys: [{ref, name, salt, output}] re-enrolled with a fresh PRF salt; any left out are gone after.
 */
export async function buildRotation(u, { material, pins, password, now, argon2id, since, keep, device = null,
                                         passkeys = [] }) {
    if (material.mekId !== u.mekId) {
        throw new TamperError('The rotation material is for another vault key.');
    }
    const encryptionKeyId = c.createGlobalId();
    const next = makeUnlocked({
        ownerExternalId: u.ownerExternalId, mekId: c.createGlobalId(), mek: c.newKey(),
        signingKeyId: c.createGlobalId(), signingSeed: c.newKey(), encryptionKeyId,
        encryptionSeeds: new Map([[encryptionKeyId, c.newKey()]]),
    });
    const recoveryKey = c.newKey();
    return {
        rotate: {
            oldMekId: u.mekId,
            mek: { id: next.mekId, insertedAt: now },
            wraps: await rotationWraps(next, { password, recoveryKey, device, passkeys, now, argon2id }),
            signingKey: await signingKeyInput(next, now),
            encryptionKey: await encryptionKeyInput(next, now),
            rewrappedVersionKeys: await rewrapVersionKeys(u, next, material.versionKeys, now),
            pins: verifiedPins(u, pins).filter(p => p.pin.insertedAt < since || keep.pins.has(p.pin.peerSigningKeyId))
                .map(p => buildPin(next, { externalId: p.peer.ownerExternalId,
                    signingKey: { keyId: p.pin.peerSigningKeyId, publicKey: p.peer.publicKey } }, now)),
            access: verifiedGrants(u, material.access).map(({ entryId, row }) => ({ entryId,
                row: buildGrant(next, { entryId, granteeType: row.granteeType, granteeExternalId: row.granteeExternalId,
                    accessLevel: row.insertedAt < since || isOwnGrant(u, row) || keep.grants.has(grantKeyOf(entryId, row))
                        ? row.accessLevel : 'none', now }) })),
            folderLayout: await resealFolderLayout(u, next, material.folderLayout),
        },
        recoveryKey: c.formatRecoveryKey(recoveryKey),
        unlocked: next,
    };
}

/** The folder layout sealed again under the new MEK as the next revision, the way the server stores it; or null. */
async function resealFolderLayout(u, next, stored) {
    if (!stored) {
        return null;
    }
    const plaintext = await c.open(u.mek, bound.folderLayoutAad({ ownerExternalId: u.ownerExternalId,
        ownerMekId: u.mekId, revisionNumber: stored.revisionNumber }), stored.encryptedLayout);
    const aad = bound.folderLayoutAad({ ownerExternalId: next.ownerExternalId, ownerMekId: next.mekId,
        revisionNumber: stored.revisionNumber + 1 });
    return { expectedRevisionNumber: stored.revisionNumber, encryptedLayout: await c.seal(next.mek, aad, plaintext) };
}

async function rotationWraps(next, { password, recoveryKey, device, passkeys, now, argon2id }) {
    const wraps = [
        await passwordWrap(next, password, now, argon2id),
        await wrapMek(next, { wrappingType: 'recovery', kek: c.recoveryKek(recoveryKey), now }),
    ];
    if (device) {
        wraps.push(await wrapMek(next, { wrappingType: 'device', kek: device.key, wrapperRef: device.ref,
            wrapperName: device.name, now }));
    }
    for (const passkey of passkeys) {
        wraps.push(await wrapMek(next, { wrappingType: 'passkey', kek: c.passkeyKek(passkey.output),
            kdfParams: { prfSalt: c.toBase64Url(passkey.salt) }, wrapperRef: passkey.ref, wrapperName: passkey.name,
            now }));
    }
    return wraps;
}

function isOwnGrant(u, row) {
    return row.granteeType === 'user' && row.granteeExternalId === u.ownerExternalId;
}

async function rewrapVersionKeys(u, next, versionKeys, now) {
    const out = [];
    for (const key of versionKeys) {
        const aad = bound.versionKeyWrapAad({ ownerExternalId: u.ownerExternalId, entryId: key.entryId,
            entryVersionNumber: key.versionNumber });
        // The plaintext moves unchanged: the creator and the trust recorded when it was stored stay as they were.
        const plaintext = await c.open(u.mek, aad, key.wrap);
        out.push({ entryId: key.entryId, versionNumber: key.versionNumber, insertedAt: now,
            wrap: await c.seal(next.mek, aad, plaintext) });
    }
    return out;
}

/** The old key's pins as {pin, peer}, each checked against the old key; one it did not sign stops the rotation. */
function verifiedPins(u, pins) {
    const trusted = trustedKeys(u, pins, pins.signingKeys);
    return pins.pins.map(pin => {
        const peer = trusted.get(pin.peerSigningKeyId);
        if (!peer) {
            throw new TamperError('A pin the server shows was not signed by this vault; rotation stopped.');
        }
        return { pin, peer };
    });
}

function verifiedGrants(u, grants) {
    const self = new Map([[u.signingKeyId, { ownerExternalId: u.ownerExternalId, publicKey: u.signingPublicKey }]]);
    for (const { entryId, row } of grants) {
        if (grantTrust(self, entryId, row) !== 'trusted') {
            throw new TamperError('A grant the server shows was not signed by this vault; rotation stopped.');
        }
    }
    return grants;
}

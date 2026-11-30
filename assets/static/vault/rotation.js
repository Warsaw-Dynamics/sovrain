// Settings part: rotating the vault key and both key pairs after a suspected leak. The person says since when the
// keys might have been exposed and reviews what the old key signed from then on; everything is re-wrapped and
// re-signed in this browser and sent in one request, which the server applies in one transaction or not at all.

import * as api from './api.js';
import * as c from './crypto.js';
import * as k from './keys.js';
import { forgetPasskey, passkeyOutput } from './passkeys.js';
import { extend } from './registry.js';
import * as store from './store.js';
import { alert, busy, button, card, copy, field, h, replace, when } from './ui.js';

extend('settings', (app, me) => {
    const password = field('New vault password', { type: 'password', autocomplete: 'new-password' }, app.PASSWORD_HINT);
    const repeat = field('Repeat it', { type: 'password', autocomplete: 'new-password' });
    const since = field('Since when might your keys have been exposed?', { type: 'date' },
        'Everything your old key signed from that day on is listed for you to check before it is carried over.');
    const unknown = h('input', { type: 'checkbox', id: 'vault-rotation-unknown', checked: true });
    const status = h('div');
    const body = h('div', { class: 'vstack gap-3' });
    const start = button('Review what the old key signed', () => busy(start, status, async () => {
        await app.checkVaultPassword(password.input.value, repeat.input.value);
        if (!unknown.checked && !since.input.value) {
            throw new Error('Pick the day, or tick "I don\'t know".');
        }
        const session = app.session();
        // Shares still waiting for the old encryption keys are opened now: after the rotation nothing can.
        const entries = await session.loadEntries();
        const [material, pins] = await Promise.all([api.get('/rotation'), api.get('/pins')]);
        const sinceMs = unknown.checked ? 0 : new Date(`${since.input.value}T00:00`).getTime();
        renderReview(app, me, body, { material, pins, since: sinceMs, password: password.input.value,
            titles: new Map(entries.map(e => [e.entryId, e.index?.title || '(untitled)'])),
            review: k.rotationReview(session.u, { material, pins, since: sinceMs }) });
    }), 'danger');
    replace(body,
        h('p', { class: 'small' }, 'Do this if you think your vault password, recovery key or a device was exposed. '
            + 'You get a new vault password and recovery key, and the people who verified you must verify your new '
            + 'fingerprint. Passkeys are kept if you touch them once more.'),
        password.row, app.vaultPasswordAids(password, repeat), repeat.row, since.row,
        h('label', { class: 'checkbox-row', for: 'vault-rotation-unknown' }, unknown,
            ' I don\'t know: review everything the old key ever signed'),
        h('div', { class: 'cluster' }, start), status);
    return card('Rotate keys', body);
});

/** Pins and grants from the exposure day on are kept only when ticked; versions and shares are reported. */
function renderReview(app, me, body, ctx) {
    const session = app.session();
    const { review, titles } = ctx;
    const pinBoxes = review.pins.map(({ pin, peer }) => keepBox(`pin-${pin.peerSigningKeyId}`,
        `Keep trusting ${session.personName(peer.ownerExternalId)} (verified ${when(pin.insertedAt)})`));
    const grantBoxes = review.grants.map(({ entryId, row }) => keepBox(`grant-${k.grantKeyOf(entryId, row)}`,
        `Keep ${session.granteeName(row.granteeType, row.granteeExternalId)} at ${row.accessLevel} on `
            + `"${titles.get(entryId) ?? entryId}" (granted ${when(row.insertedAt)})`));
    const passkeys = me.wraps.filter(w => w.wrappingType === 'passkey').map(w => passkeyRow(w));
    const status = h('div');
    const next = button('Continue', () => busy(next, status, async () => {
        // The remembered browser stays the same device, under a fresh key: the old one may be what leaked.
        const remembered = await store.findDevice(me.externalId);
        const current = me.wraps.find(w => w.wrappingType === 'device' && w.wrapperRef === remembered?.ref);
        const device = current ? { key: await store.newDeviceKey(), ref: current.wrapperRef,
            name: current.wrapperName ?? 'This browser' } : null;
        const keep = {
            pins: new Set(review.pins.filter((_, i) => pinBoxes[i].input.checked).map(p => p.pin.peerSigningKeyId)),
            grants: new Set(review.grants.filter((_, i) => grantBoxes[i].input.checked)
                .map(g => k.grantKeyOf(g.entryId, g.row))),
        };
        const kept = passkeys.filter(p => p.enrolled()).map(p => p.enrolled());
        const built = await k.buildRotation(session.u, { material: ctx.material, pins: ctx.pins,
            password: ctx.password, now: Date.now(), argon2id: app.argon2id, since: ctx.since, keep, device,
            passkeys: kept });
        const dropped = passkeys.filter(p => !p.enrolled()).map(p => p.ref);
        confirmRecovery(app, me, body, { built, device, dropped });
    }), 'danger');
    replace(body,
        h('p', { class: 'small' }, ctx.since ? `What your old key signed since ${when(ctx.since)}:`
            : 'Everything your old key ever signed:'),
        section('People you verified', 'Unticked people are no longer trusted until you verify them again.',
            pinBoxes.map(b => b.row)),
        section('Access you granted', 'Unticked access is revoked.', grantBoxes.map(b => b.row)),
        section('Versions you saved', 'If you did not save one of these, open the entry after rotating and restore '
            + 'an earlier version from its history.', review.versions.map(v =>
            h('li', {}, `"${titles.get(v.entryId) ?? v.entryId}" version ${v.versionNumber}, ${when(v.insertedAt)}`))),
        section('What you shared', 'If you did not share one of these, that person may have read it: change that '
            + 'password.', review.shares.map(s => h('li', {}, `"${titles.get(s.entryId) ?? s.entryId}" version `
            + `${s.versionNumber} with ${session.personName(s.recipientExternalId)}, ${when(s.insertedAt)}`))),
        section('Passkeys', 'Touch each passkey to keep it; the others stop unlocking the vault.',
            passkeys.map(p => p.row)),
        h('div', { class: 'cluster' }, next), status);
}

function keepBox(id, label) {
    const input = h('input', { type: 'checkbox', id: `vault-keep-${id}` });
    return { input, row: h('label', { class: 'checkbox-row', for: `vault-keep-${id}` }, input, ` ${label}`) };
}

function section(title, hint, items) {
    if (items.length === 0) {
        return null;
    }
    return h('div', { class: 'vstack gap-3' }, h('h3', { class: 'small' }, title), h('p', { class: 'small text-muted' }, hint),
        h('ul', { class: 'vstack gap-3' }, ...items));
}

/** A passkey row: one touch derives its key for a fresh salt; until then it is left out of the new vault key. */
function passkeyRow(wrap) {
    let enrolled = null;
    const status = h('div');
    const keep = button(`Keep ${wrap.wrapperName ?? 'passkey'}`, () => busy(keep, status, async () => {
        const salt = c.randomBytes(32);
        enrolled = { ref: wrap.wrapperRef, name: wrap.wrapperName, salt, output: await passkeyOutput(wrap.wrapperRef,
            salt) };
        replace(status, alert('success', 'Kept.'));
    }));
    return { ref: wrap.wrapperRef, enrolled: () => enrolled, row: h('li', { class: 'cluster' }, keep, status) };
}

/** The new recovery key is shown before anything is sent: once the rotation commits, the old one is useless. */
function confirmRecovery(app, me, body, { built, device, dropped }) {
    const saved = h('input', { type: 'checkbox', id: 'vault-rotation-saved' });
    const status = h('div');
    const commit = button('Rotate now', () => busy(commit, status, async () => {
        if (!saved.checked) {
            throw new Error('Tick the box once the new recovery key is somewhere safe.');
        }
        await api.post('/rotate', built.rotate);
        dropped.forEach(forgetPasskey);
        const fresh = await api.get('/me');
        if (device) {
            await store.saveDevice(me.externalId, { ref: device.ref, key: device.key });
        } else {
            await store.forgetDevice(me.externalId);
        }
        await app.enter(fresh, await k.unlock(fresh, built.unlocked.mek));
    }), 'danger');
    replace(body,
        alert('warn', 'Your new recovery key. The old one stops working when you rotate.'),
        h('p', { class: 'vault__code' }, built.recoveryKey),
        h('div', { class: 'cluster' }, button('Copy', () => copy(built.recoveryKey))),
        h('label', { class: 'checkbox-row', for: 'vault-rotation-saved' }, saved, ' I have saved the new recovery key'),
        h('div', { class: 'cluster' }, commit), status);
}

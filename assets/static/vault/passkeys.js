// Passkeys as an unlock method, through the WebAuthn PRF extension: the authenticator turns a stored salt into
// the same 32 secret bytes every time, and those become the key that wraps the MEK. The passkey proves nothing to
// the server and signs nobody in, so its challenge is random and never checked; only the PRF output matters.

import * as api from './api.js';
import * as c from './crypto.js';
import * as k from './keys.js';
import { extend } from './registry.js';
import { alert, busy, button, card, field, h, replace } from './ui.js';

const supported = typeof PublicKeyCredential !== 'undefined';

function publicKey(extra) {
    return { challenge: c.randomBytes(32), userVerification: 'required', timeout: 120000, ...extra };
}

function prfOutput(credential) {
    const first = credential.getClientExtensionResults().prf?.results?.first;
    return first ? new Uint8Array(first) : null;
}

/** Creates a passkey and reads its PRF output, asking the authenticator a second time if it gave none at creation. */
async function createPasskey(me, salt) {
    const created = await navigator.credentials.create({ publicKey: publicKey({
        rp: { name: 'Passwords', id: location.hostname },
        user: { id: k.utf8(me.externalId), name: me.login, displayName: me.displayName ?? me.login },
        pubKeyCredParams: [{ type: 'public-key', alg: -8 }, { type: 'public-key', alg: -7 },
            { type: 'public-key', alg: -257 }],
        authenticatorSelection: { residentKey: 'preferred', userVerification: 'required' },
        extensions: { prf: { eval: { first: salt } } },
    }) });
    if (!created.getClientExtensionResults().prf?.enabled) {
        throw new Error('This passkey cannot derive keys (no PRF support), so it cannot unlock the vault.');
    }
    const output = prfOutput(created) ?? prfOutput(await navigator.credentials.get({ publicKey: publicKey({
        allowCredentials: [{ type: 'public-key', id: created.rawId }],
        extensions: { prf: { eval: { first: salt } } },
    }) }));
    if (!output) {
        throw new Error('The passkey gave no key material; try another authenticator.');
    }
    return { ref: c.toBase64Url(new Uint8Array(created.rawId)), output };
}

/** The PRF output of one passkey already enrolled, for a new salt: the person touches it once. */
export async function passkeyOutput(ref, salt) {
    const assertion = await navigator.credentials.get({ publicKey: publicKey({
        allowCredentials: [{ type: 'public-key', id: c.fromBase64Url(ref) }],
        extensions: { prf: { eval: { first: salt } } },
    }) });
    const output = prfOutput(assertion);
    if (!output) {
        throw new Error('The passkey gave no key material; try again or skip it.');
    }
    return output;
}

/** Tells the authenticator, where the browser can, that a passkey no longer unlocks anything here. */
export function forgetPasskey(ref) {
    if (supported && typeof PublicKeyCredential.signalUnknownCredential === 'function') {
        PublicKeyCredential.signalUnknownCredential({ rpId: location.hostname, credentialId: ref }).catch(() => {});
    }
}

extend('settings', (app, me) => {
    if (!supported) {
        return null;
    }
    const name = field('Name', { value: 'Passkey', autocomplete: 'off' }, 'So you can tell it apart later.');
    const status = h('div');
    const add = button('Add a passkey', () => busy(add, status, async () => {
        const salt = c.randomBytes(32);
        const { ref, output } = await createPasskey(me, salt);
        const wrap = await k.wrapMek(app.session().u, { wrappingType: 'passkey', kek: c.passkeyKek(output),
            kdfParams: { prfSalt: c.toBase64Url(salt) }, wrapperRef: ref, wrapperName: name.input.value,
            now: Date.now() });
        await api.post('/wraps/add', { replacesWrapId: null, wrap });
        await app.renderMain();
    }));
    return card('Passkeys', h('p', { class: 'small' }, 'A passkey on this device or a security key can open the '
        + 'vault instead of the vault password. It must support the PRF extension.'),
        name.row, h('div', { class: 'cluster' }, add), status);
});

extend('unlock', (app, me, status) => {
    const passkeys = me.wraps.filter(w => w.wrappingType === 'passkey');
    if (!supported || passkeys.length === 0) {
        return null;
    }
    const unlock = button('Unlock with a passkey', () => busy(unlock, status, async () => {
        const evalByCredential = Object.fromEntries(passkeys.map(w => [w.wrapperRef,
            { first: c.fromBase64Url(JSON.parse(w.wrappingKdfParams).prfSalt) }]));
        const assertion = await navigator.credentials.get({ publicKey: publicKey({
            allowCredentials: passkeys.map(w => ({ type: 'public-key', id: c.fromBase64Url(w.wrapperRef) })),
            extensions: { prf: { evalByCredential } },
        }) });
        const ref = c.toBase64Url(new Uint8Array(assertion.rawId));
        const wrap = passkeys.find(w => w.wrapperRef === ref);
        const output = prfOutput(assertion);
        if (!wrap || !output) {
            replace(status, alert('error', 'That passkey is not one of this vault\'s unlock methods.'));
            return;
        }
        await app.openWith(me, wrap.id, output);
    }));
    return h('div', { class: 'cluster' }, unlock);
});

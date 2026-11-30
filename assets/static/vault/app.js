// The password manager page: set-up, unlock, entries, people and settings. Views are plain functions that render
// into the root; all decrypted text goes in through ui.h, never as HTML.

import * as api from './api.js';
import * as c from './crypto.js';
import * as format from './entry-format.js';
import { DISPLAY_LABELS, lessPrivate, TYPES } from './field-types.js';
import { TEMPLATES, templateFields, templateSymbol } from './templates.js';
import { expiryBadge, fieldEditor, fieldView, newField, textOf, typePicker } from './fields-ui.js';
import * as k from './keys.js';
import { matchEntry, parseQuery, searchableOf } from './search.js';
import { formatTimestamp } from './time-values.js';
import { shownHost } from './urls.js';
import * as breach from './breach.js';
import { bitsOfPassphrase, bitsOfRandomPassword, breachedVaultPasswordProblem, generatorTitle, passphrase, randomPassword,
    strengthBadge, VAULT_PASSWORD, VAULT_PASSWORD_HINT, vaultPasswordProblem } from './generator.js';
import { attachmentsEditor, attachmentsView, entryIconOf, letterTile, loadLongText, prepareBlobs } from './blobs-ui.js';
import * as folders from './folders.js';
import { iconPicker, symbolSvg, symbolTile } from './icons.js';
import * as store from './store.js';
import { includes, nameOf, Session } from './session.js';
import { partsOf } from './registry.js';
import './passkeys.js';
import './rotation.js';
import { alert, badge, busy, button, card, copy, field, groupedFingerprint, h, replace, select, when } from './ui.js';

const root = document.querySelector('[data-vault-root]');
const PASSWORD_HINT = VAULT_PASSWORD_HINT;

/**
 * Checked here only: the server never sees the vault password, so this guards against mistakes, not against a
 * changed page. Each rule names what is wrong; when Pwned Passwords cannot be reached, the password is let through.
 */
async function checkVaultPassword(password, repeat) {
    const problem = vaultPasswordProblem(password);
    if (problem) {
        throw new Error(problem);
    }
    if (password !== repeat) {
        throw new Error('The two passwords differ.');
    }
    const count = await breach.passwordCount(password).catch(error => {
        if (error instanceof breach.BreachCheckUnavailable) {
            return 0;
        }
        throw error;
    });
    if (count > 0) {
        throw new Error(breachedVaultPasswordProblem(count));
    }
}

/**
 * The strength badge, the breach check and the generators of a new vault password. A generated one is shown, unlike
 * in entries: it must be learned, and repeat must be typed.
 */
function vaultPasswordAids(password, repeat) {
    const strength = h('span', { class: 'text-xs' });
    const breached = h('span', { class: 'text-xs' });
    const note = h('span', { class: 'text-xs text-muted' });
    const rate = () => {
        replace(breached);
        replace(note);
        if (password.input.value === '') {
            replace(strength);
            return;
        }
        const { text, kind, title } = strengthBadge(password.input.value);
        const shown = badge(kind, text);
        shown.title = title;
        replace(strength, shown);
    };
    const checkBreaches = () => {
        const typed = password.input.value;
        if (typed === '') {
            return;
        }
        breach.passwordCount(typed).then(count => password.input.value === typed && replace(breached, count > 0
            ? badge('danger', `Appears in known breaches ${count.toLocaleString()} times`)
            : badge('soft', 'Not found in known breaches')),
        error => password.input.value === typed && replace(breached, badge('warn',
            error instanceof breach.BreachCheckUnavailable ? error.message : 'The breach check did not run.')));
    };
    password.input.addEventListener('input', () => {
        password.input.type = 'password';
        rate();
    });
    password.input.addEventListener('change', checkBreaches);
    const generator = (label, bits, make) => {
        const generate = button(label, () => {
            password.input.value = make();
            password.input.type = 'text';
            repeat.input.value = '';
            rate();
            note.textContent = 'Write it down or learn it, then type it again below.';
            checkBreaches();
        }, 'ghost');
        generate.title = generatorTitle(bits);
        return generate;
    };
    return h('div', { class: 'cluster small' },
        generator(`Generate ${VAULT_PASSWORD.words} words`, bitsOfPassphrase(VAULT_PASSWORD.words),
            () => passphrase(VAULT_PASSWORD.words)),
        generator(`Generate ${VAULT_PASSWORD.characters} characters`, bitsOfRandomPassword(VAULT_PASSWORD.characters),
            () => randomPassword(VAULT_PASSWORD.characters)),
        strength, breached, note);
}
let session = null;

/** What registered parts may call back into. */
const app = Object.freeze({
    session: () => session, enter, openWith, renderMain, start, argon2id, rememberThisBrowser, checkVaultPassword, vaultPasswordAids, PASSWORD_HINT,
});

function argon2id(options) {
    return globalThis.hashwasm.argon2id(options);
}

const CAVEAT = 'This page comes from idp, so it protects your passwords from stolen databases and backups, '
    + 'not from an idp that has been changed to work against you.';

// ------------------------------------------------------------------------------------------------- start

async function start() {
    try {
        const me = await api.get('/me');
        if (me.mek === null) {
            renderSetup(me);
        } else {
            await renderUnlock(me);
        }
    } catch (failure) {
        replace(root, alert('error', `The password manager could not start: ${failure.message}`));
    }
}

async function enter(me, unlocked) {
    session = new Session(me, unlocked);
    view.tab = 'entries';
    view.entryId = null;
    if (!(await store.advanceMark(session.account, 'mek', 'current', me.mek.insertedAt))) {
        session.warn('The server shows an older vault key than this browser used before.');
    }
    await session.refreshPeople();
    await renderMain();
}

function lock() {
    session = null;
    start();
}

// ------------------------------------------------------------------------------------------------ set-up

function renderSetup(me) {
    const password = field('Vault password', { type: 'password', autocomplete: 'new-password',
        minlength: c.MIN_VAULT_PASSWORD }, `${PASSWORD_HINT} idp sees your sign-in password every time you sign in.`);
    const repeat = field('Repeat it', { type: 'password', autocomplete: 'new-password' });
    const remember = h('input', { type: 'checkbox', id: 'vault-remember', checked: true });
    const status = h('div');
    const create = button('Create my vault', () => busy(create, status, async () => {
        await checkVaultPassword(password.input.value, repeat.input.value);
        const created = await k.createVault({ ownerExternalId: me.externalId, password: password.input.value,
            now: Date.now(), argon2id });
        renderRecoveryKey(me, created, remember.checked);
    }), 'primary');
    replace(root, card('Set up your vault',
        h('p', { class: 'small' }, 'Your passwords are encrypted in this browser before they reach the server. '
            + 'Only you, and the people you share an entry with, can open them.'),
        alert('info', CAVEAT),
        password.row, vaultPasswordAids(password, repeat), repeat.row,
        h('label', { class: 'checkbox-row', for: 'vault-remember' }, remember, ' Remember this browser, so it opens the vault without the password'),
        status, h('div', { class: 'cluster' }, create)));
}

/** The recovery key is shown once and the vault is created only after its owner says it is saved. */
function renderRecoveryKey(me, created, rememberDevice) {
    const saved = h('input', { type: 'checkbox', id: 'vault-saved' });
    const status = h('div');
    const finish = button('Create the vault', () => busy(finish, status, async () => {
        if (!saved.checked) {
            throw new Error('Tick the box once the recovery key is somewhere safe.');
        }
        await api.post('/setup', created.setup);
        const fresh = await api.get('/me');
        if (rememberDevice) {
            await rememberThisBrowser(created.unlocked, fresh);
        }
        await enter(await api.get('/me'), created.unlocked);
    }), 'primary');
    replace(root, card('Save your recovery key',
        h('p', { class: 'small' }, 'If you forget the vault password, this key is the only way back in. '
            + 'Write it down or keep it in another password manager. It is not shown again.'),
        h('p', { class: 'vault__code' }, created.recoveryKey),
        h('div', { class: 'cluster' }, button('Copy', () => copy(created.recoveryKey))),
        h('label', { class: 'checkbox-row', for: 'vault-saved' }, saved, ' I have saved the recovery key'),
        status, h('div', { class: 'cluster' }, finish)));
}

async function rememberThisBrowser(unlocked, me) {
    const key = await store.newDeviceKey();
    const wrapperRef = c.createGlobalId();
    const wrap = await k.wrapMek(unlocked, { wrappingType: 'device', kek: key, wrapperRef,
        wrapperName: browserName(), now: Date.now() });
    await api.post('/wraps/add', { replacesWrapId: null, wrap });
    await store.saveDevice(me.externalId, { ref: wrapperRef, key });
}

/** This browser's wrap under the current MEK: the device is known by its ref, which outlives any one wrap row. */
function deviceWrapOf(me, device) {
    return device?.ref ? me.wraps.find(w => w.wrappingType === 'device' && w.wrapperRef === device.ref) : undefined;
}

function browserName() {
    const ua = navigator.userAgent;
    const browser = /Firefox\//.test(ua) ? 'Firefox' : /Edg\//.test(ua) ? 'Edge' : /Chrome\//.test(ua) ? 'Chrome'
        : /Safari\//.test(ua) ? 'Safari' : 'Browser';
    const os = /Windows/.test(ua) ? 'Windows' : /Mac OS/.test(ua) ? 'macOS' : /Android/.test(ua) ? 'Android'
        : /iPhone|iPad/.test(ua) ? 'iOS' : /Linux/.test(ua) ? 'Linux' : 'unknown system';
    return `${browser} on ${os}`;
}

// ------------------------------------------------------------------------------------------------ unlock

async function renderUnlock(me) {
    const device = await store.findDevice(me.externalId);
    const deviceWrap = deviceWrapOf(me, device);
    if (deviceWrap) {
        try {
            await openWith(me, deviceWrap.id, device.key);
            return;
        } catch {
            await store.forgetDevice(me.externalId);
        }
    } else if (device) {
        await store.forgetDevice(me.externalId);
    }
    const status = h('div');
    const password = field('Vault password', { type: 'password', autocomplete: 'current-password' });
    const passwordWrap = me.wraps.find(w => w.wrappingType === 'password');
    const unlockButton = button('Unlock', () => busy(unlockButton, status,
        () => openWith(me, passwordWrap.id, password.input.value)), 'primary');
    password.input.addEventListener('keydown', e => e.key === 'Enter' && unlockButton.click());
    const recovery = field('Recovery key', { autocomplete: 'off', spellcheck: 'false' });
    const recoveryWrap = me.wraps.find(w => w.wrappingType === 'recovery');
    const recoverButton = button('Unlock with the recovery key', () => busy(recoverButton, status,
        () => openWith(me, recoveryWrap.id, recovery.input.value)));
    const extra = partsOf('unlock').map(render => render(app, me, status));
    replace(root, card('Unlock your vault', password.row, h('div', { class: 'cluster' }, unlockButton), ...extra,
        h('details', {}, h('summary', { class: 'small' }, 'Forgot the vault password?'),
            h('div', { class: 'vstack gap-3' }, h('p', { class: 'small text-muted' },
                'Using the recovery key emails you, so you would notice if someone else did.'),
                recovery.row, h('div', { class: 'cluster' }, recoverButton))),
        status));
    password.input.focus();
}

/** Fetches one wrap, opens it with the secret for its kind, and enters; a wrong secret is reported. */
async function openWith(me, wrapId, secret) {
    const wrap = await api.post('/wraps/fetch', { wrapId });
    let mek;
    try {
        mek = await k.openMek(me, wrap, await k.kekFor(wrap, secret, argon2id));
    } catch (failure) {
        if (failure instanceof k.TamperError) {
            throw failure;
        }
        await api.post('/wraps/failed', { wrapId });
        throw new Error('That did not open the vault.');
    }
    await enter(me, await k.unlock(me, mek));
}

// -------------------------------------------------------------------------------------------------- main

// folder: 'shared', or a folder id (0: the top level of your folders, where unfiled entries of your own follow).
const view = { tab: 'entries', entryId: null, filter: '', showArchived: false, onlyFlagged: false, folder: 0 };

async function renderMain() {
    // A remembered browser reopens the vault without the password, so Lock would only reload it.
    const remembered = await store.findDevice(session.me.externalId);
    const tabs = h('div', { class: 'cluster' },
        tabButton('entries', 'Entries'), tabButton('people', 'People'), tabButton('settings', 'Settings'),
        remembered ? null : button('Lock', lock, 'ghost'));
    const content = h('div', { class: 'vstack gap-3' });
    replace(root, h('div', { class: 'vstack gap-3' }, tabs,
        ...session.warnings.map(w => alert('warn', w)), content));
    try {
        if (view.tab === 'people') {
            await renderPeople(content);
        } else if (view.tab === 'settings') {
            await renderSettings(content);
        } else if (view.entryId) {
            await renderEntry(content, view.entryId);
        } else {
            await renderEntries(content);
        }
    } catch (failure) {
        replace(content, alert('error', failure.message));
    }
}

function tabButton(tab, label) {
    return button(label, () => {
        view.tab = tab;
        view.entryId = null;
        renderMain();
    }, view.tab === tab ? 'primary' : 'ghost');
}

function trustSource(trust) {
    if (trust.introducedBy) {
        return `, introduced by ${trust.introducedBy.map(id => session.personName(id)).join(', ')}`;
    }
    return trust.remembered ? ', verified when you received it' : '';
}

function trustBadge(trust) {
    if (trust.rolledBack) {
        return badge('danger', 'older than seen before');
    }
    switch (trust.state) {
        case 'self':
            return null;
        case 'trusted':
            return badge('success', `by ${session.personName(trust.ownerExternalId)}${trustSource(trust)}`);
        case 'invalid':
            return badge('danger', 'signature does not verify');
        default:
            return badge('warn', `changed by ${session.personName(trust.ownerExternalId)}, whom you have not verified`);
    }
}

// ---------------------------------------------------------------------------------------------- entries

async function renderEntries(content) {
    const entries = await session.loadEntries();
    await openFolders();
    const layout = session.folders.layout;
    if (typeof view.folder === 'number' && view.folder !== 0 && !folders.findFolder(layout, view.folder)) {
        view.folder = 0;
    }
    const scope = folderScope(entries, layout);
    const search = h('input', { class: 'form-control', type: 'search', 'aria-label': 'Search entries', value: view.filter,
        placeholder: 'Search: words, "a phrase", 2027-03, has:iban, iban:2874, *@gmail.com' });
    const notice = h('p', { class: 'text-xs text-muted' });
    const archivedToggle = h('input', { type: 'checkbox', id: 'vault-archived', checked: view.showArchived });
    const flaggedToggle = h('input', { type: 'checkbox', id: 'vault-flagged', checked: view.onlyFlagged });
    const breachStatus = h('p', { class: 'text-xs text-muted' });
    const folderStatus = h('div');
    const list = h('div', { class: 'vault-list' });
    const mismatched = await mismatchMarks(entries);
    const refile = change => session.changeFolders(change).then(() => renderMain(),
        error => replace(folderStatus, alert('error', error.message)));
    const shows = entry => !((entry.archived && !view.showArchived) || (view.onlyFlagged && !isFlagged(entry.entryId)));
    const draw = () => {
        view.filter = search.value;
        view.showArchived = archivedToggle.checked;
        view.onlyFlagged = flaggedToggle.checked;
        const { terms, ignored } = parseQuery(view.filter);
        notice.textContent = ignored.length ? `Terms under 3 characters are ignored: ${ignored.join(' ')}` : '';
        // A search or the breached filter looks through the folder and its subfolders as one flat list.
        const flat = terms.length > 0 || view.onlyFlagged;
        const rows = [];
        if (!flat) {
            for (const item of scope.listing(view.folder)) {
                if (item.folder) {
                    rows.push(folderRow(item.folder, scope, refile));
                } else if (shows(item.entry)) {
                    rows.push(entryRow(item.entry, [], mismatched, { refile, folderId: item.inFolder }));
                }
            }
        }
        for (const entry of flat ? scope.searched(view.folder) : []) {
            if (!shows(entry) || !entry.index) {
                continue;
            }
            const matched = matchEntry(searchableOf(entry.index, id => session.titleOf(id)), terms);
            if (matched) {
                rows.push(entryRow(entry, matched, mismatched, { refile }));
            }
        }
        const up = !flat && typeof view.folder === 'number' && view.folder !== 0 ? upRow(scope, refile) : null;
        replace(list, up, rows.length === 0 ? h('p', { class: 'small text-muted' }, emptyText(terms.length > 0))
            : rows);
    };
    search.addEventListener('input', draw);
    archivedToggle.addEventListener('change', draw);
    flaggedToggle.addEventListener('change', draw);
    draw();
    const checkAll = button(breach.checkedAllRecently() ? 'Passwords checked today' : 'Check all passwords',
        () => busy(checkAll, breachStatus, async () => {
            await checkAllPasswords(entries, breachStatus);
            draw();
        }), 'ghost', { disabled: breach.checkedAllRecently() });
    replace(content,
        h('div', { class: 'vault-browser' },
            folderTree(scope, refile),
            h('div', { class: 'vstack gap-3 vault-browser__main' },
                h('div', { class: 'cluster' }, search, newEntryMenu(content)),
                notice,
                h('div', { class: 'cluster' },
                    h('label', { class: 'checkbox-row', for: 'vault-archived' }, archivedToggle, ' Show archived'),
                    h('label', { class: 'checkbox-row', for: 'vault-flagged' }, flaggedToggle, ' Only breached'),
                    checkAll),
                breachStatus,
                session.folders.readOnly ? alert('warn', session.folders.readOnly) : null,
                typeof view.folder === 'number' ? folderToolbar(scope, refile, folderStatus) : null,
                folderStatus,
                list)));
    breach.siteBreaches(entries).then(flags => {
        session.siteBreaches = flags;
        draw();
    }, error => {
        breachStatus.textContent = error instanceof breach.BreachCheckUnavailable ? error.message
            : `Breach check unavailable: ${error.message}`;
    });
}

function emptyText(searching) {
    if (searching) {
        return 'No entry matches.';
    }
    if (view.onlyFlagged) {
        return typeof view.folder === 'number' && view.folder !== 0 ? 'No breached entries in this folder.'
            : 'No breached entries.';
    }
    if (view.folder === 'shared') {
        return 'Nothing new has been shared with you.';
    }
    return view.folder === 0 ? 'Nothing here yet.'
        : 'This folder is empty. Drag entries here, or use Folder on an entry.';
}

/** The layout, opened once per unlock; one that cannot be opened is shown as none and never written over. */
async function openFolders() {
    if (session.folders) {
        return;
    }
    try {
        await session.loadFolders();
    } catch (error) {
        session.folders = { revision: 0, layout: folders.emptyLayout(),
            readOnly: `Your folders could not be opened: ${error.message}` };
    }
}

// ---------------------------------------------------------------------------------------------- folders

function isOwn(entry) {
    return entry.trust?.ownerExternalId === session.account;
}

/**
 * What the entries view can show from the layout: the listing of a folder (0 the top level, 'shared' the entries
 * shared with you and not filed yet), and what a search looks through.
 */
function folderScope(entries, layout) {
    const byId = new Map(entries.map(e => [e.entryId, e]));
    const placed = folders.placedEntries(layout);
    const unplaced = sortedEntries(entries.filter(e => !placed.has(e.entryId)));
    const shared = unplaced.filter(e => !isOwn(e));
    const entryItems = (items, folderId) => items.filter(item => typeof item === 'string' && byId.has(item))
        .map(id => ({ entry: byId.get(id), inFolder: folderId }));
    return {
        layout,
        shared,
        listing(key) {
            if (key === 'shared') {
                return shared.map(entry => ({ entry }));
            }
            const items = folders.itemsOf(layout, key) ?? [];
            const own = key === 0 ? unplaced.filter(isOwn).map(entry => ({ entry })) : [];
            return [...items.flatMap(item => typeof item === 'string' ? entryItems([item], key) : [{ folder: item }]),
                ...own];
        },
        searched(key) {
            if (key === 'shared') {
                return shared;
            }
            if (typeof key === 'number' && key !== 0) {
                const under = folders.entriesUnder(folders.findFolder(layout, key));
                return entries.filter(e => under.has(e.entryId));
            }
            return sortedEntries(entries);
        },
        countUnder(folder) {
            return [...folders.entriesUnder(folder)].filter(id => byId.has(id)).length;
        },
    };
}

const ENTRY_DRAG = 'application/x-vault-entry';
const FOLDER_DRAG = 'application/x-vault-folder';

/** Makes el a drop target for entries and folders; onEntry(entryId) and onFolder(folderId) do the move. */
function dropTarget(el, { onEntry, onFolder = null }) {
    el.addEventListener('dragover', e => {
        if (e.dataTransfer.types.includes(ENTRY_DRAG) || (onFolder && e.dataTransfer.types.includes(FOLDER_DRAG))) {
            e.preventDefault();
            el.classList.add('vault-drop');
        }
    });
    el.addEventListener('dragleave', () => el.classList.remove('vault-drop'));
    el.addEventListener('drop', e => {
        el.classList.remove('vault-drop');
        const entryId = e.dataTransfer.getData(ENTRY_DRAG);
        const folderId = e.dataTransfer.getData(FOLDER_DRAG);
        if (entryId) {
            e.preventDefault();
            onEntry(entryId);
        } else if (folderId && onFolder) {
            e.preventDefault();
            onFolder(Number(folderId));
        }
    });
    return el;
}

function folderTileOf(folder) {
    return symbolTile(folder.icon?.symbol ?? 'folder', folder.icon?.colour);
}

/** The tree beside the list: the root with your folders under it, then the entries shared with you. */
function folderTree(scope, refile) {
    const node = (key, label, tile, { depth = 0, count = null, folderId = null } = {}) => {
        const link = h('button', { type: 'button', class: 'vault-tree__node', 'aria-current': String(view.folder === key),
            style: `--depth: ${depth}`, onclick: () => {
                view.folder = key;
                view.entryId = null;
                renderMain();
            } }, tile, h('span', { class: 'vault-tree__label' }, label),
            count === null ? null : h('span', { class: 'vault-tree__count' }, String(count)));
        if (folderId !== null) {
            dropTarget(link, { onEntry: id => refile(l => folders.moveEntry(l, id, folderId)),
                onFolder: id => refile(l => folders.moveFolder(l, id, folderId)) });
        }
        if (typeof key === 'number' && key !== 0) {
            link.draggable = true;
            link.addEventListener('dragstart', e => e.dataTransfer.setData(FOLDER_DRAG, String(key)));
        }
        return h('li', {}, link);
    };
    const small = name => h('span', { class: 'vault-tree__glyph' }, symbolSvg(name, 16));
    return h('nav', { class: 'vault-tree', 'aria-label': 'Folders' }, h('ul', {},
        node(0, ROOT_NAME, small('folder'), { folderId: 0 }),
        ...folders.folderList(scope.layout).map(f => node(f.folder.id, f.folder.name,
            h('span', { class: 'vault-tree__glyph', 'data-colour': f.folder.icon?.colour ?? 'gray' },
                symbolSvg(f.folder.icon?.symbol ?? 'folder', 16)),
            { depth: f.depth, count: scope.countUnder(f.folder), folderId: f.folder.id })),
        scope.shared.length || view.folder === 'shared'
            ? node('shared', 'Shared with me', small('inbox'), { count: scope.shared.length }) : null));
}

const ROOT_NAME = 'My vault';

/** The `..` row of a folder: opens its parent, and an entry or folder dropped on it moves up one level. */
function upRow(scope, refile) {
    const parentId = folders.folderList(scope.layout).find(f => f.folder.id === view.folder).parentId;
    const open = () => {
        view.folder = parentId;
        renderMain();
    };
    const row = h('div', { class: 'vault-row vault-row--folder' }, symbolTile('folder'),
        h('div', { class: 'vault-row__main' },
            h('a', { href: '#', class: 'vault-row__title', 'aria-label': `Up to ${folderName(scope, parentId)}`,
                onclick: e => (e.preventDefault(), open()) }, '..')),
        h('div', { class: 'vault-row__badges' }));
    return dropTarget(row, { onEntry: id => refile(l => folders.moveEntry(l, id, parentId)),
        onFolder: id => refile(l => folders.moveFolder(l, id, parentId)) });
}

/** A view's name: the root, Shared with me, or a folder's own name (names need not be unique). */
function folderName(scope, key) {
    if (key === 'shared') {
        return 'Shared with me';
    }
    return key === 0 ? ROOT_NAME : folders.findFolder(scope.layout, key)?.name ?? ROOT_NAME;
}

function folderRow(folder, scope, refile) {
    const open = () => {
        view.folder = folder.id;
        renderMain();
    };
    const count = scope.countUnder(folder);
    const row = h('div', { class: 'vault-row vault-row--folder', draggable: 'true' }, folderTileOf(folder),
        h('div', { class: 'vault-row__main' },
            h('a', { href: '#', class: 'vault-row__title', onclick: e => (e.preventDefault(), open()) }, folder.name),
            h('span', { class: 'vault-row__subtitle' }, `${count} ${count === 1 ? 'entry' : 'entries'}`)),
        h('div', { class: 'vault-row__badges' }));
    row.addEventListener('dragstart', e => e.dataTransfer.setData(FOLDER_DRAG, String(folder.id)));
    return dropTarget(row, { onEntry: id => refile(l => folders.moveEntry(l, id, folder.id)),
        onFolder: id => refile(l => folders.moveFolder(l, id, folder.id)) });
}

/** Actions on the folder being viewed; at the top level only New folder. */
function folderToolbar(scope, refile, status) {
    const folderId = view.folder;
    const folder = folderId === 0 ? null : folders.findFolder(scope.layout, folderId);
    const panel = h('div', { class: 'vstack gap-3' });
    const show = (...children) => replace(panel, h('div', { class: 'vault-panel vstack gap-3' }, ...children));
    const named = (label, value, action) => {
        const name = field(label, { value, autocomplete: 'off' });
        const save = button(label === 'New folder' ? 'Create' : 'Rename', () => busy(save, status,
            () => action(name.input.value)), 'primary');
        show(name.row, h('div', { class: 'cluster' }, save, button('Cancel', () => replace(panel), 'ghost')));
        name.input.focus();
    };
    const actions = [button('New folder', () => named('New folder', '', name => refile(l => {
        const added = folders.addFolder(l, folderId, name);
        return added.layout;
    })), 'ghost')];
    if (folder) {
        const targets = folders.folderList(scope.layout).filter(f => f.folder.id !== folderId
            && !folders.folderList({ items: folder.items }).some(below => below.folder.id === f.folder.id));
        const moveTo = h('select', { class: 'form-select form-select-sm', 'aria-label': 'Move this folder into', onchange: e => {
            if (e.target.value !== '') {
                refile(l => folders.moveFolder(l, folderId, Number(e.target.value)));
            }
        } }, h('option', { value: '' }, 'Move into…'), h('option', { value: '0' }, 'Top level'),
            targets.map(f => h('option', { value: String(f.folder.id) }, f.path)));
        actions.push(
            button('Rename', () => named('Folder name', folder.name, name => refile(l => folders.renameFolder(l,
                folderId, name))), 'ghost'),
            button('Icon…', () => show(iconPicker(folder.icon, icon => refile(l => folders.setFolderIcon(l, folderId,
                icon)), { noneLabel: 'Folder' })), 'ghost'),
            button('Share folder…', () => show(...shareFolderForm(folder, status)), 'ghost'),
            moveTo,
            button('Delete', () => show(h('p', { class: 'small' }, `Delete "${folder.name}"? Its entries and folders `
                + 'move up a level; no entry is deleted.'), h('div', { class: 'cluster' },
                button('Delete folder', () => {
                    view.folder = 0;
                    refile(l => folders.deleteFolder(l, folderId));
                }, 'danger'), button('Cancel', () => replace(panel), 'ghost'))), 'ghost'));
    }
    return h('div', { class: 'vstack gap-3' },
        h('div', { class: 'cluster' }, folder ? folderTileOf(folder) : null,
            h('strong', {}, folder ? folders.folderList(scope.layout).find(f => f.folder.id === folderId).path
                : ROOT_NAME), ...actions),
        panel);
}

/** Share folder: one grant per entry you may share, as if each were shared by hand; history is never shared. */
function shareFolderForm(folder, status) {
    const options = granteeOptions();
    if (options.length === 0) {
        return [h('p', { class: 'small text-muted' }, 'There is nobody else with a vault to share with yet.')];
    }
    const grantee = select('Person or group', options);
    const level = select('Access', LEVEL_OPTIONS, 'read');
    const progress = h('p', { class: 'small' });
    const go = button('Share every entry in it', () => busy(go, status, async () => {
        const [type, externalId] = grantee.input.value.split(/:(.*)/s);
        const label = options.find(o => o.value === grantee.input.value).label;
        const result = await shareFolder(folder, type, externalId, level.input.value, progress);
        progress.textContent = `Shared ${result.shared} ${result.shared === 1 ? 'entry' : 'entries'} with ${label}`
            + ` (${LEVEL_OPTIONS.find(o => o.value === level.input.value).label.toLowerCase()}).`
            + (result.cannot ? ` Skipped ${result.cannot} you cannot share.` : '')
            + (result.already ? ` ${result.already} already had that access or more.` : '');
    }), 'primary');
    return [h('p', { class: 'small text-muted' }, 'Gives access to the entries in this folder and its subfolders '
        + 'now, each as if shared by hand: only their latest versions, never their history. Entries added later are '
        + 'not shared, and moving one out takes nothing away.'),
    h('div', { class: 'cluster' }, grantee.row, level.row, go), progress];
}

async function shareFolder(folder, granteeType, granteeExternalId, accessLevel, progress) {
    const ids = [...folders.entriesUnder(folder)];
    const result = { shared: 0, cannot: 0, already: 0 };
    for (const [i, entryId] of ids.entries()) {
        progress.textContent = `Sharing ${i + 1} of ${ids.length}…`;
        const summary = session.entries.find(e => e.entryId === entryId);
        if (!summary || summary.locked || !includes(summary.level, 'manage')) {
            result.cannot++;
            continue;
        }
        const detail = await session.detail(entryId);
        const current = detail.access.find(a => a.retiredAt === null && a.granteeType === granteeType
            && a.granteeExternalId === granteeExternalId);
        if (current && includes(current.accessLevel, accessLevel)) {
            result.already++;
            continue;
        }
        await grantAccess(detail, detail.versions.at(-1), granteeType, granteeExternalId, accessLevel);
        result.shared++;
    }
    return result;
}

/** The Folder control of an opened entry: where it is filed, and moving it anywhere else. */
function folderPicker(entryId, status) {
    const layout = session.folders.layout;
    const at = folders.placementOf(layout, entryId);
    const choose = h('select', { class: 'form-select form-select-sm', 'aria-label': 'Folder', onchange: e => {
        busy(choose, status, async () => {
            await session.changeFolders(l => folders.moveEntry(l, entryId, Number(e.target.value)));
            await renderMain();
        });
    } },
        at === null ? h('option', { value: '', selected: true, disabled: true }, 'Not filed') : null,
        h('option', { value: '0', selected: at === 0 }, 'Top level'),
        folders.folderList(layout).map(f => h('option', { value: String(f.folder.id), selected: at === f.folder.id },
            f.path)));
    return h('label', { class: 'cluster small' }, h('span', { class: 'text-muted' }, 'Folder'), choose);
}

function isFlagged(entryId) {
    return session.siteBreaches?.has(entryId) || session.breachedPasswords?.has(entryId);
}

function breachBadges(entryId) {
    const site = session.siteBreaches?.get(entryId);
    return [
        site ? badge('danger', 'Site breached, change password') : null,
        session.breachedPasswords?.has(entryId) ? badge('danger', 'password in known breaches') : null,
    ];
}

/** Opens the bodies one by one and checks every password by its hash prefix; offered at most once a day. */
async function checkAllPasswords(entries, status) {
    session.breachedPasswords ??= new Set();
    const candidates = entries.filter(e => e.index?.fields.some(f => f.type === 'password') && !e.archived);
    let done = 0;
    for (const summary of candidates) {
        status.textContent = `Checking passwords: ${done} of ${candidates.length} entries`;
        const detail = await session.detail(summary.entryId);
        const entry = await session.entry(detail, detail.versions.at(-1));
        for (const field of entry.fields.filter(f => f.type === 'password' && f.value)) {
            if (await breach.passwordCount(field.value) > 0) {
                session.breachedPasswords.add(summary.entryId);
            }
        }
        done++;
    }
    breach.markCheckedAll();
    const found = session.breachedPasswords.size;
    status.textContent = `Checked the passwords of ${done} entries: ${found === 0 ? 'none appear'
        : found === 1 ? '1 appears' : `${found} appear`} in known breaches.`;
}

function sortedEntries(entries) {
    return entries.slice().sort((a, b) => (a.index?.title ?? '').localeCompare(b.index?.title ?? ''));
}

/** The entries whose latest version failed the masked form check when this browser opened it. */
async function mismatchMarks(entries) {
    const marked = new Set();
    for (const entry of entries) {
        if (await store.readMark(session.account, 'mismatch', `${entry.entryId}/${entry.latest.versionNumber}`)) {
            marked.add(entry.entryId);
        }
    }
    return marked;
}

/** One part of the list subtitle: what the field displays, with its name before booleans and time values. */
function subtitlePart(field) {
    const value = field.displayValue !== undefined ? field.displayValue : field.value;
    const named = ['boolean', 'timestamp', 'date', 'month', 'expiry-timestamp', 'expiry-date', 'expiry-month']
        .includes(field.type);
    if (value === null) {
        return `${field.name}: –`;
    }
    if (field.type === 'url') {
        return shownHost(value);
    }
    if (field.type === 'entry-link') {
        return `→ ${session.titleOf(value) ?? 'No access'}`;
    }
    const shown = field.displayValue !== undefined ? value : textOf(field, value);
    return named ? `${field.name}: ${shown}` : shown;
}

function subtitleOf(index) {
    return index.fields.filter(f => f.displayValue !== undefined || (f.indexed && f.value !== undefined)).slice(0, 2);
}

/** A list row; draggable onto folders, and, listed in folderId, a place to drop another entry before. */
function entryRow(entry, matched, mismatched, { refile = null, folderId = undefined } = {}) {
    const row = entryRowContent(entry, matched, mismatched);
    if (refile) {
        row.draggable = true;
        row.addEventListener('dragstart', e => e.dataTransfer.setData(ENTRY_DRAG, entry.entryId));
    }
    if (refile && folderId !== undefined) {
        dropTarget(row, { onEntry: id => refile(l => folders.moveEntry(l, id, folderId, entry.entryId)) });
    }
    return row;
}

function entryRowContent(entry, matched, mismatched) {
    const open = () => {
        view.entryId = entry.entryId;
        renderMain();
    };
    if (!entry.index) {
        return h('div', { class: 'vault-row' }, letterTile('?'), h('div', { class: 'vault-row__main' },
            h('a', { href: '#', onclick: e => (e.preventDefault(), open()) },
                entry.locked ? 'Shared with you, not opened yet' : 'An entry this browser cannot read'),
            entry.malformed ? h('span', { class: 'text-xs text-muted' }, entry.malformed) : null),
            h('div', { class: 'vault-row__badges' }, trustBadge(entry.trust),
                entry.locked && entry.pending?.length ? badge('warn', 'shared by someone you have not verified') : null));
    }
    const index = entry.index;
    const shown = subtitleOf(index);
    const extra = matched.filter(f => !shown.includes(f));
    const expiries = index.fields.map(f => f.indexed && f.displayValue === undefined ? expiryBadge(f, f.value) : null)
        .filter(Boolean);
    const files = index.attachments.length;
    return h('div', { class: 'vault-row' }, entryIconOf(index.icon, index.title),
        h('div', { class: 'vault-row__main' },
            h('a', { href: '#', class: 'vault-row__title', onclick: e => (e.preventDefault(), open()) }, index.title),
            shown.length ? h('span', { class: 'vault-row__subtitle' }, shown.map(subtitlePart).join(' · ')) : null,
            extra.map(f => h('span', { class: 'text-xs text-muted' }, `${f.name}: ${subtitlePart(f).replace(`${f.name}: `, '')}`))),
        h('div', { class: 'vault-row__badges' }, expiries[0] ?? null,
            files ? badge('soft', `${files} file${files === 1 ? '' : 's'}`) : null,
            entry.archived ? badge('soft', 'archived') : null,
            mismatched.has(entry.entryId) ? badge('danger', 'list shows something else') : null,
            ...breachBadges(entry.entryId),
            trustBadge(entry.trust),
            h('span', { class: 'text-xs text-body-tertiary' }, when(entry.latest.insertedAt))));
}

async function renderEntry(content, entryId) {
    await openFolders();
    const detail = await session.detail(entryId);
    const latest = detail.versions.at(-1);
    const versionKey = await session.versionKey(detail, latest);
    const back = button(`← ${folderName({ layout: session.folders.layout }, view.folder)}`, () => {
        view.entryId = null;
        renderMain();
    }, 'ghost');
    if (!versionKey) {
        replace(content, back, alert('warn', 'This entry was shared with you by someone you have not verified. '
            + 'Verify them on the People tab, then open it again.'));
        return;
    }
    const trust = session.versionTrust(detail.keysById, entryId, latest);
    let entry;
    try {
        entry = await session.entry(detail, latest);
    } catch (error) {
        if (!(error instanceof format.MalformedError)) {
            throw error;
        }
        const status = h('div');
        const archiveIt = includes(detail.accessLevel, 'write') && latest.hasBody
            ? button('Archive', () => busy(archiveIt, status, () => archiveUnreadable(detail, latest, versionKey))) : null;
        replace(content, back, alert('error', `This version cannot be read: ${error.message}. Written by `
            + `${session.personName(trust.ownerExternalId)} in version ${latest.versionNumber}.`),
            archiveIt ? h('div', { class: 'cluster' }, archiveIt) : null, status, historyCard(detail));
        return;
    }
    const signer = `${session.personName(trust.ownerExternalId)} in version ${latest.versionNumber}`;
    if (entry.mismatches.length > 0) {
        await store.advanceMark(session.account, 'mismatch', `${entryId}/${latest.versionNumber}`, 1);
    }
    const status = h('div');
    const canWrite = includes(detail.accessLevel, 'write');
    const archived = !latest.hasBody;
    const archiveButton = button(archived ? 'Restore' : 'Archive', () => busy(archiveButton, status,
        () => archived ? restore(detail, latest, entry) : archive(detail, latest, entry)));
    const ctx = { entry, now: Date.now(), titleOf: id => session.titleOf(id), signer,
        openEntry: id => {
            view.entryId = id;
            renderMain();
        },
        changedLine: f => changedLine(detail, f.changedIn),
        breachBadge: f => passwordBreachBadge(entryId, f),
        loadLongText: reference => loadLongText(detail, latest, reference) };
    const backlinks = (session.entries ?? []).filter(e => e.index?.fields.some(f => f.type === 'entry-link'
        && f.indexed && f.value === entryId)).map(e => e.index.title);
    replace(content, back, card(h('span', { class: 'cluster' }, entryIconOf(entry.icon, entry.title), entry.title),
        session.folders.readOnly ? null : folderPicker(entryId, status),
        h('div', { class: 'cluster' }, archived ? badge('soft', 'archived') : null, trustBadge(trust),
            latest.rotationRequiredSince ? badge('warn', 'someone lost access: change this password') : null),
        archived ? alert('info', 'Archived: this version keeps no details. Values that were not indexed are not shown.') : null,
        siteBreachAlert(entryId),
        h('div', { class: 'vault-fields' }, entry.fields.map(f => fieldView(f, { ...ctx,
            mismatch: entry.mismatches.find(m => m.fieldId === f.id) }))),
        attachmentsView(detail, latest, entry),
        backlinks.length ? h('p', { class: 'small text-muted' }, `Linked from: ${backlinks.join(', ')}`) : null,
        status,
        canWrite ? h('div', { class: 'cluster' },
            archived ? null : button('Edit', () => renderEditor(content, { detail, latest, entry }), 'primary'),
            archiveButton) : null),
        historyCard(detail),
        includes(detail.accessLevel, 'manage') ? accessCard(detail, latest) : readersCard(detail));
}

function siteBreachAlert(entryId) {
    const site = session.siteBreaches?.get(entryId);
    if (!site) {
        return null;
    }
    return alert('warn', site.setAt === null
        ? `Site breached on ${site.date} (${site.name}); when this password was set is unknown. Change it.`
        : `Site breached on ${site.date} (${site.name}), after this password was set. Change it.`);
}

/** Checked when the entry is opened, as its body is open anyway; the result is cached for the session. */
function passwordBreachBadge(entryId, field) {
    const holder = h('span');
    breach.passwordCount(field.value).then(count => {
        if (count > 0) {
            (session.breachedPasswords ??= new Set()).add(entryId);
            replace(holder, ' ', badge('danger', `This password appears in known breaches (${count.toLocaleString()} times)`));
        } else {
            replace(holder, ' ', badge('soft', 'Not found in known breaches'));
        }
    }, error => replace(holder, ' ', badge('warn', error instanceof breach.BreachCheckUnavailable
        ? 'Breach check unavailable' : `Breach check failed: ${error.message}`)));
    return holder;
}

/** "changed by Anna Kowalczyk, 2026-11-02 09:15" from the signed row of the version that last changed an item. */
function changedLine(detail, versionNumber) {
    const version = detail.versions.find(v => v.versionNumber === versionNumber);
    if (!version) {
        return `changed in version ${versionNumber}`;
    }
    const trust = session.versionTrust(detail.keysById, detail.entryId, version);
    return `changed by ${session.personName(trust.ownerExternalId)}, ${formatTimestamp(version.insertedAt).slice(0, 16)}`;
}

function historyCard(detail) {
    const latest = detail.versions.at(-1);
    const canWrite = includes(detail.accessLevel, 'write');
    return card('History', h('table', { class: 'table' }, h('tbody', {}, detail.versions.slice().reverse().map(v => {
        const trust = session.versionTrust(detail.keysById, detail.entryId, v);
        const older = v.versionNumber !== latest.versionNumber
            && session.versionKeys.has(`${detail.entryId}:${v.versionNumber}`);
        return h('tr', {}, h('td', {}, `Version ${v.versionNumber}`), h('td', {}, when(v.insertedAt)),
            h('td', {}, session.personName(trust.ownerExternalId)), h('td', {}, v.hasBody ? null
                : badge('soft', 'archived'), ' ', trustBadge(trust)),
            h('td', {}, canWrite && older && trust.state !== 'invalid' && v.hasBody ? restoreButton(detail, latest, v) : null));
    }))));
}

/** Saves an older version's content as the newest version, for undoing a change someone else made. */
function restoreButton(detail, latest, version) {
    const status = h('div');
    const restoreIt = button('Restore this version', () => busy(restoreIt, status, async () => {
        const older = await session.entry(detail, version);
        await saveModel(detail, latest, older, { base: await session.index(await session.versionKey(detail, latest),
            detail.entryId, latest) });
        await renderMain();
    }), 'ghost');
    return h('div', {}, restoreIt, status);
}

// ----------------------------------------------------------------------------------------------- editing

/** "New entry" with a menu of the built-in templates, Login first. */
function newEntryMenu(content) {
    const menu = h('details', { class: 'vault-menu' });
    menu.append(h('summary', { class: 'btn btn-primary btn-sm' }, 'New entry'),
        h('div', { class: 'vault-menu__list', role: 'menu' }, TEMPLATES.map(template => h('button', {
            class: 'vault-menu__item', type: 'button', role: 'menuitem', onclick: () => {
                menu.open = false;
                renderEditor(content, null, template.key);
            } }, template.label))));
    menu.addEventListener('focusout', e => {
        if (!menu.contains(e.relatedTarget)) {
            menu.open = false;
        }
    });
    menu.addEventListener('keydown', e => {
        if (e.key === 'Escape') {
            menu.open = false;
        }
    });
    return menu;
}

/** existing: null for a new entry from the template, else {detail, latest, entry} with the body opened. */
function renderEditor(content, existing, template = 'login') {
    const fields = existing ? null : templateFields(template);
    const symbol = existing ? null : templateSymbol(template);
    const original = existing?.entry ?? { title: '', titleChangedIn: 1, nextId: fields.length + 1,
        icon: symbol && { symbol, colour: null, changedIn: 1 },
        attachments: [], fields: fields.map(f => ({ ...f, changedIn: 1, storedDisplay: undefined,
            displayValue: undefined, raw: null })),
        bodyLoaded: true, mismatches: [] };
    const model = { ...original, fields: original.fields.map(f => ({ ...f,
        longText: f.value && typeof f.value === 'object' && f.value.blobSha256 && f.type === 'multi-line-text'
            ? loadLongText(existing.detail, existing.latest, f.value) : undefined })),
        attachments: original.attachments.map(a => ({ ...a })) };
    const title = field('Title', { value: model.title, autocomplete: 'off' });
    const list = h('div', { class: 'vstack gap-3' });
    const editors = [];
    const attachments = attachmentsEditor(model);
    const ctx = { entry: model, entryId: existing?.detail.entryId ?? null, attach: attachments.attach,
        entries: (session.entries ?? []).filter(e => e.index).map(e => ({ entryId: e.entryId, title: e.index.title })),
        fieldsNow: () => editors.map(e => ({ ...e.field, value: e.field.value })) };
    const draw = () => replace(list, editors.map(e => e.row));
    const add = f => {
        const editor = fieldEditor(f, ctx, {
            up: () => move(editor, -1), down: () => move(editor, 1),
            remove: () => {
                editors.splice(editors.indexOf(editor), 1);
                draw();
            },
        });
        editors.push(editor);
        return editor;
    };
    const move = (editor, by) => {
        const at = editors.indexOf(editor);
        const to = at + by;
        if (to < 0 || to >= editors.length) {
            return;
        }
        editors.splice(at, 1);
        editors.splice(to, 0, editor);
        draw();
    };
    model.fields.forEach(add);
    draw();
    const picker = typePicker(type => {
        add(newField(model.nextId++, type, TYPES[type].label.toLowerCase()));
        draw();
    });
    const status = h('div');
    const save = button('Save', () => busy(save, status, async () => {
        const edited = { ...model, title: title.input.value, fields: readEditors(editors, model, title.input.value) };
        confirmLessPrivate(original, edited);
        view.entryId = existing ? await saveModel(existing.detail, existing.latest, edited, { base: original })
            : await createEntry(edited);
        if (!existing) {
            await fileNewEntry(view.entryId);
        }
        await renderMain();
    }), 'primary');
    const warning = existing ? previousCreatorWarning(existing.detail, existing.latest) : null;
    replace(content, card(existing ? 'Edit entry' : 'New entry', warning, title.row, list,
        h('div', { class: 'cluster' }, picker), attachments.el, status,
        h('div', { class: 'cluster' }, save, button('Cancel', () => renderMain(), 'ghost'))));
}

/** Every editor's field, with a one-time code import's issuer and account linked or added as fields. */
function readEditors(editors, model, title) {
    const fields = [];
    const confirmations = [];
    for (const editor of editors) {
        const { imported, confirmations: asked = [], ...read } = editor.read();
        confirmations.push(...asked);
        fields.push(read);
        if (imported) {
            fields.push(...linkImport(read, imported, fields, model, title.trim()));
        }
    }
    if (confirmations.length > 0 && !window.confirm(confirmations.join('\n\n'))) {
        throw new Error('Not saved.');
    }
    return fields;
}

function linkImport(totp, imported, fields, model, title) {
    const added = [];
    totp.issuerField = null;
    if (imported.issuer && imported.issuer !== title) {
        const issuer = { ...newField(model.nextId++, 'single-line-text', 'TOTP issuer'), indexed: false,
            value: imported.issuer.normalize('NFC') };
        added.push(issuer);
        totp.issuerField = issuer.id;
    }
    if (imported.account) {
        const holder = fields.find(f => ['single-line-text', 'email-address'].includes(f.type) && typeof f.value === 'string'
            && (f.value === imported.account || (f.type === 'email-address' && f.value.endsWith(`<${imported.account}>`))));
        if (holder) {
            totp.accountField = holder.id;
        } else {
            const account = { ...newField(model.nextId++, 'single-line-text', 'TOTP account'), indexed: false,
                value: imported.account.normalize('NFC') };
            added.push(account);
            totp.accountField = account.id;
        }
    }
    return added;
}

/** Making a field less private than it was (or than its type's default, for a new field) asks first. */
function confirmLessPrivate(original, edited) {
    const messages = [];
    for (const f of edited.fields) {
        if (f.raw) {
            continue;
        }
        const before = original.fields.find(o => o.id === f.id) ?? { display: TYPES[f.type].display,
            indexed: TYPES[f.type].indexed };
        if (!lessPrivate(before, f)) {
            continue;
        }
        if (f.indexed && !before.indexed) {
            messages.push(`${f.display === 'visible' ? `The full ${f.name}` : `${f.name}, as ${DISPLAY_LABELS[f.display].toLowerCase()},`} `
                + 'will be shown in the entry list and decrypted at every unlock.');
        } else {
            messages.push(`${f.name} will be shown ${f.display === 'visible' ? 'in full' : 'partly'} when the entry is opened.`);
        }
    }
    if (messages.length > 0 && !window.confirm(messages.join('\n\n'))) {
        throw new Error('Not saved.');
    }
}

/** The next version builds on the last; an unverified last creator is said out loud before saving over it. */
function previousCreatorWarning(detail, latest) {
    const trust = session.versionTrust(detail.keysById, detail.entryId, latest);
    if (trust.state === 'self' || trust.state === 'trusted') {
        return null;
    }
    return alert('warn', `The current version is by ${session.personName(trust.ownerExternalId)}, whom you have `
        + 'not verified. Check the values before saving over them.');
}

/**
 * The model with changedIn set to versionNumber on everything that differs from base (the version it builds
 * on; nothing for a new entry), the rest copied.
 */
function stamped(model, base, versionNumber) {
    const before = new Map((base?.fields ?? []).map(f => [f.id, f]));
    const nextId = Math.max(model.nextId, ...model.fields.map(f => f.id + 1), ...model.attachments.map(a => a.id + 1));
    return {
        ...model,
        nextId,
        title: model.title.trim(),
        titleChangedIn: !base || base.title !== model.title.trim() ? versionNumber : base.titleChangedIn,
        fields: model.fields.map(f => ({ ...f, changedIn: f.raw ? f.changedIn
            : format.fieldChanged(before.get(f.id), f) ? versionNumber : before.get(f.id).changedIn })),
        attachments: model.attachments.map(a => {
            const was = base?.attachments.find(b => b.id === a.id);
            return { ...a, changedIn: was && was.name === a.name && c.equalBytes(was.blobSha256, a.blobSha256)
                ? was.changedIn : versionNumber };
        }),
        icon: model.icon && base?.icon && format.sameIcon(model.icon, base.icon) ? base.icon
            : model.icon && { ...model.icon, changedIn: versionNumber },
    };
}

/** A new entry goes into the folder being viewed, else at the end of the top level; a failure only warns. */
async function fileNewEntry(entryId) {
    try {
        await openFolders();
        if (!session.folders.readOnly) {
            const folderId = typeof view.folder === 'number' ? view.folder : 0;
            await session.changeFolders(l => folders.moveEntry(l, entryId, folderId), [entryId]);
        }
    } catch (error) {
        session.warn(`The new entry was saved but not filed: ${error.message}`);
    }
}

async function createEntry(model) {
    const entryId = c.createGlobalId();
    const now = Date.now();
    const ready = await prepareBlobs(entryId, 1, model);
    const docs = format.writeDocuments(stamped(ready.model, null, 1), 1);
    const built = await k.buildVersion(session.u, { entryId, versionNumber: 1, index: docs.index, body: docs.body, now });
    const grant = k.buildGrant(session.u, { entryId, granteeType: 'user', granteeExternalId: session.account,
        accessLevel: 'manage', now });
    await api.post('/entries/save', { entryId, version: built.version, myKey: built.myKey, shares: [], access: [grant],
        blobs: ready.blobs });
    return entryId;
}

/** A new version, shared at once with every reader this account can verify; the others are reported. */
async function saveModel(detail, latest, model, { base, archived = false }) {
    const versionNumber = latest.versionNumber + 1;
    const ready = await prepareBlobs(detail.entryId, versionNumber, model);
    const docs = format.writeDocuments(stamped(ready.model, base, versionNumber), versionNumber, { archived });
    const built = await k.buildVersion(session.u, { entryId: detail.entryId, versionNumber, index: docs.index,
        body: docs.body, now: Date.now() });
    const { ready: recipients, unverified } = session.recipients(detail);
    const shares = await session.sharesFor({ ...detail, shares: [] }, versionNumber, built.versionKey, recipients);
    await api.post('/entries/save', { entryId: detail.entryId, version: built.version, myKey: built.myKey, shares,
        access: [], blobs: ready.blobs });
    if (unverified.length > 0) {
        session.warn(`Not shared with ${unverified.map(nameOf).join(', ')}: verify them on the People tab, then use `
            + '"Share with everyone who can read" on the entry.');
    }
    return detail.entryId;
}

async function archive(detail, latest, entry) {
    await saveModel(detail, latest, entry, { base: entry, archived: true });
    await renderMain();
}

/**
 * Archiving a version this client cannot read: the new version keeps only the title, when that much of the index
 * reads, and no fields; the unreadable version stays in the history.
 */
async function archiveUnreadable(detail, latest, versionKey) {
    const title = format.salvageTitle(await k.openIndex(versionKey, detail.entryId, latest)) ?? 'Unreadable entry';
    const model = { title, titleChangedIn: latest.versionNumber + 1, nextId: 1, icon: null, attachments: [], fields: [] };
    await saveModel(detail, latest, model, { base: null, archived: true });
    await renderMain();
}

/** Restoring an archived entry saves its last version that kept a body as the newest. */
async function restore(detail, latest, entry) {
    const previous = detail.versions.slice().reverse().find(v => v.hasBody);
    if (!previous) {
        throw new Error('No earlier version of this entry kept its details.');
    }
    await saveModel(detail, latest, await session.entry(detail, previous), { base: entry });
    await renderMain();
}

// ------------------------------------------------------------------------------------------------ access

function accessCard(detail, latest) {
    const current = detail.access.filter(a => a.retiredAt === null && a.accessLevel !== 'none');
    const status = h('div');
    const options = granteeOptions();
    const grantee = select('Person or group', options);
    const level = select('Access', LEVEL_OPTIONS, 'read');
    const add = button('Give access', () => busy(add, status, async () => {
        const [granteeType, granteeExternalId] = grantee.input.value.split(/:(.*)/s);
        await changeAccess(detail, latest, granteeType, granteeExternalId, level.input.value);
    }), 'primary');
    const shareAll = button('Share with everyone who can read', () => busy(shareAll, status,
        () => shareCurrent(detail, latest)));
    const { unverified } = session.recipients(detail);
    return card('Who can see this',
        h('table', { class: 'table' }, h('tbody', {}, current.map(row => h('tr', {},
            h('td', {}, session.granteeName(row.granteeType, row.granteeExternalId)),
            h('td', {}, { read: 'can view', write: 'can edit', manage: 'can edit and share' }[row.accessLevel]),
            h('td', {}, grantBadge(detail, row)),
            h('td', {}, row.granteeExternalId === session.account && row.granteeType === 'user' ? null
                : button('Remove', e => busy(e.target, status,
                    () => changeAccess(detail, latest, row.granteeType, row.granteeExternalId, 'none')), 'ghost')))))),
        unverified.length ? alert('warn', `No copy for ${unverified.map(nameOf).join(', ')} until you verify them.`) : null,
        options.length ? h('div', { class: 'cluster' }, grantee.row, level.row, add) : null,
        h('div', { class: 'cluster' }, shareAll), status);
}

const LEVEL_OPTIONS = [{ value: 'read', label: 'Can view' }, { value: 'write', label: 'Can edit' },
    { value: 'manage', label: 'Can edit and share' }];

/** Everyone else with a vault, then every group, as `type:externalId` values. */
function granteeOptions() {
    return [
        ...session.directory.people.filter(p => p.externalId !== session.account && p.signingKey)
            .map(p => ({ value: `user:${p.externalId}`, label: nameOf(p) })),
        ...session.directory.groups.map(g => ({ value: `group:${g.externalId}`, label: `Group ${g.name}` })),
    ];
}

function readersCard(detail) {
    const current = detail.access.filter(a => a.retiredAt === null && a.accessLevel !== 'none');
    return card('Who can see this', h('ul', {}, current.map(row => h('li', {},
        `${session.granteeName(row.granteeType, row.granteeExternalId)} `, grantBadge(detail, row)))));
}

function grantBadge(detail, row) {
    const trust = k.grantTrust(session.trusted, detail.entryId, row);
    return trust === 'trusted' ? null : badge(trust === 'invalid' ? 'danger' : 'warn',
        trust === 'invalid' ? 'signature does not verify' : 'granted by someone you have not verified');
}

/** One signed grant (or revocation) and, for new readers this account can verify, a copy of the current key. */
async function changeAccess(detail, latest, granteeType, granteeExternalId, accessLevel) {
    await grantAccess(detail, latest, granteeType, granteeExternalId, accessLevel);
    await renderMain();
}

async function grantAccess(detail, latest, granteeType, granteeExternalId, accessLevel) {
    const row = k.buildGrant(session.u, { entryId: detail.entryId, granteeType, granteeExternalId, accessLevel,
        now: Date.now() });
    const after = { ...detail, access: [...detail.access.filter(a => !(a.retiredAt === null
        && a.granteeType === granteeType && a.granteeExternalId === granteeExternalId)),
        { ...row, retiredAt: null, authorSigningKeyId: session.u.signingKeyId }] };
    const versionKey = await session.versionKey(detail, latest);
    const shares = await session.sharesFor(detail, latest.versionNumber, versionKey, session.recipients(after).ready);
    await api.post('/entries/access', { entryId: detail.entryId, rows: [row], shares });
}

async function shareCurrent(detail, latest) {
    const versionKey = await session.versionKey(detail, latest);
    const shares = await session.sharesFor(detail, latest.versionNumber, versionKey, session.recipients(detail).ready);
    if (shares.length > 0) {
        await api.post('/shares/add', { entryId: detail.entryId, versionNumber: latest.versionNumber, shares });
    }
    await renderMain();
}

// ------------------------------------------------------------------------------------------------ people

async function renderPeople(content) {
    await session.refreshPeople();
    const mine = c.fingerprint(session.account, session.u.signingPublicKey);
    const others = session.directory.people.filter(p => p.externalId !== session.account);
    replace(content,
        card('Your fingerprint',
            h('p', { class: 'small' }, 'Computed in this browser from your key. Send it to the people you share '
                + 'with over another channel, such as a chat app or in person. They paste it here to verify you.'),
            h('p', { class: 'small text-muted' }, 'Everyone who verifies you can see whom you have verified: that is '
                + 'how they are introduced to those people without checking each fingerprint themselves.'),
            h('p', { class: 'vault__code' }, ...groupedFingerprint(mine).map(line => h('span', { class: 'vault__line' }, line))),
            h('div', { class: 'cluster' }, button('Copy', () => copy(mine)))),
        card('People', h('table', { class: 'table' }, h('tbody', {}, others.map(personRow)))));
}

function personRow(person) {
    const status = h('div');
    if (!person.signingKey) {
        return h('tr', {}, h('td', {}, nameOf(person)), h('td', { class: 'text-muted small' }, 'no vault yet'), h('td'));
    }
    const introducers = session.introducersOf(person);
    if (session.isPinned(person) && !introducers) {
        const unpin = button('Stop trusting', () => busy(unpin, status, async () => {
            await api.post('/pins/remove', { peerSigningKeyId: person.signingKey.keyId });
            await renderMain();
        }), 'ghost');
        return h('tr', {}, h('td', {}, nameOf(person)), h('td', {}, badge('success', 'verified')), h('td', {}, unpin, status));
    }
    const pasted = field('Their fingerprint', { autocomplete: 'off', spellcheck: 'false',
        placeholder: '64 characters they sent you' },
        'Paste what they sent you outside idp. A fingerprint copied from any idp page proves nothing.');
    const verify = button('Verify', () => busy(verify, status, async () => {
        const expected = c.fingerprint(person.externalId, person.signingKey.publicKey);
        if (c.normalizeFingerprint(pasted.input.value) !== expected) {
            throw new Error('That is not their fingerprint. Ask them to send it again, and check the channel.');
        }
        await api.post('/pins/add', k.buildPin(session.u, person, Date.now()));
        await renderMain();
    }), 'primary');
    const state = introducers ? badge('success', `introduced by ${introducers.map(id => session.personName(id))
        .join(', ')}`) : session.changedKeys.has(person.externalId) ? badge('danger', 'new key: verify again')
        : badge('warn', 'not verified');
    return h('tr', {}, h('td', {}, nameOf(person)), h('td', {}, state),
        h('td', {}, h('div', { class: 'vstack gap-3' }, pasted.row, h('div', { class: 'cluster' }, verify), status)));
}

// ---------------------------------------------------------------------------------------------- settings

async function renderSettings(content) {
    const me = await api.get('/me');
    session.me = me;
    const status = h('div');
    const device = await store.findDevice(me.externalId);
    const rows = me.wraps.map(w => h('tr', {},
        h('td', {}, { password: 'Vault password', recovery: 'Recovery key', device: 'Remembered browser',
            passkey: 'Passkey' }[w.wrappingType]),
        h('td', {}, w.wrapperName ?? ''), h('td', {}, `added ${when(w.insertedAt)}`),
        h('td', {}, w.wrappingType === 'device' || w.wrappingType === 'passkey'
            ? button('Remove', e => busy(e.target, status, async () => {
                await api.post('/wraps/remove', { wrapId: w.id });
                if (deviceWrapOf(me, device)?.id === w.id) {
                    await store.forgetDevice(me.externalId);
                }
                await renderMain();
            }), 'ghost') : null)));
    const remember = deviceWrapOf(me, device) ? null : button('Remember this browser', e => busy(e.target, status, async () => {
        await rememberThisBrowser(session.u, me);
        await renderMain();
    }));
    replace(content, card('Ways to unlock', h('table', { class: 'table' }, h('tbody', {}, rows)),
        h('div', { class: 'cluster' }, remember), status),
        changePasswordCard(me), ...partsOf('settings').map(render => render(app, me)), card('About', alert('info', CAVEAT)));
}

function changePasswordCard(me) {
    const password = field('New vault password', { type: 'password', autocomplete: 'new-password' }, PASSWORD_HINT);
    const repeat = field('Repeat it', { type: 'password', autocomplete: 'new-password' });
    const status = h('div');
    const change = button('Change the vault password', () => busy(change, status, async () => {
        await checkVaultPassword(password.input.value, repeat.input.value);
        const old = me.wraps.find(w => w.wrappingType === 'password');
        const wrap = await k.passwordWrap(session.u, password.input.value, Date.now(), argon2id);
        await api.post('/wraps/add', { replacesWrapId: old.id, wrap });
        replace(status, alert('success', 'The vault password is changed.'));
        password.input.value = '';
        repeat.input.value = '';
        password.input.dispatchEvent(new Event('input'));
    }));
    return card('Vault password', password.row, vaultPasswordAids(password, repeat), repeat.row,
        h('div', { class: 'cluster' }, change), status);
}

start();

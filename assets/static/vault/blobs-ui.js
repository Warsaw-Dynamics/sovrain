// Attachments, icons and long notes in the entry view and editor (C13): sealed in the browser, uploaded before the
// version that references them is saved, fetched and checked when shown.

import { fetchBlob, LIMITS, sealBlob, upload } from './blobs.js';
import { toHex } from './crypto.js';
import { SHORT_TEXT_LIMIT } from './entry-format.js';
import { colourOf, iconPicker as symbolPicker, symbolTile } from './icons.js';
import { busy, button, h, replace } from './ui.js';

const ICON_SIZE = 128;
const icons = new Map();
const encoder = new TextEncoder();

function kib(bytes) {
    return bytes < 1024 ? `${bytes} B` : `${Math.ceil(bytes / 1024)} KiB`;
}

/** The attachments of an opened entry, each downloadable. */
export function attachmentsView(detail, version, entry) {
    if (entry.attachments.length === 0) {
        return null;
    }
    return h('div', { class: 'vstack gap-3' }, h('span', { class: 'small text-muted' }, 'Attachments'),
        h('ul', { class: 'vstack gap-3 small' }, entry.attachments.map(a => {
            const status = h('span');
            const save = button('Download', () => busy(save, status, async () => downloadAttachment(a)), 'ghost');
            return h('li', { class: 'cluster' }, a.name, h('span', { class: 'text-muted' }, kib(a.size)),
                a.key ? save : h('span', { class: 'text-muted' }, 'not kept in this version'), status);
        })));
}

async function downloadAttachment(attachment) {
    const plaintext = await fetchBlob(attachment, 'attachment');
    const url = URL.createObjectURL(new Blob([plaintext], { type: 'application/octet-stream' }));
    const link = h('a', { href: url, download: attachment.name });
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 60000);
}

/**
 * The editor's icon and attachments: added files are sealed at once and uploaded with the save. Returns the element
 * and attach(file), which adds a file from elsewhere in the editor.
 */
export function attachmentsEditor(model) {
    const list = h('ul', { class: 'vstack gap-3 small' });
    const status = h('div');
    const draw = () => replace(list, model.attachments.map(a => {
        const name = h('input', { class: 'form-control form-control-sm', value: a.name, 'aria-label': 'File name', onchange: e => {
            a.name = e.target.value.trim().normalize('NFC') || a.name;
        } });
        return h('li', { class: 'cluster' }, name, h('span', { class: 'text-muted' }, kib(a.size)),
            button('×', () => {
                model.attachments.splice(model.attachments.indexOf(a), 1);
                draw();
            }, 'ghost', { 'aria-label': `Remove ${a.name}` }));
    }));
    const picker = h('input', { type: 'file', multiple: true, class: 'form-control form-control-sm', 'aria-label': 'Attach files',
        onchange: e => busy(e.target, status, async () => {
            for (const file of e.target.files) {
                model.attachments.push(await sealedAttachment(model, file));
            }
            e.target.value = '';
            draw();
        }) });
    const iconStatus = h('div');
    const iconPreview = h('span');
    const showIcon = () => replace(iconPreview, entryIconOf(model.icon, model.title));
    const symbolPanel = h('div', { hidden: true });
    const symbolButton = button('Symbol…', () => {
        symbolPanel.hidden = !symbolPanel.hidden;
        if (!symbolPanel.hidden) {
            replace(symbolPanel, symbolPicker(model.icon?.blobSha256 ? null : model.icon, icon => {
                model.icon = icon && { ...icon, changedIn: 0 };
                showIcon();
            }, { noneLabel: 'Letter' }));
        }
    }, 'ghost');
    const iconPicker = h('input', { type: 'file', accept: 'image/*', class: 'form-control form-control-sm', 'aria-label': 'Entry icon',
        onchange: e => busy(e.target, iconStatus, async () => {
            const file = e.target.files[0];
            e.target.value = '';
            if (file) {
                model.icon = await sealedIcon(file);
                showIcon();
            }
        }) });
    draw();
    showIcon();
    const attach = async file => {
        model.attachments.push(await sealedAttachment(model, file));
        draw();
    };
    const el = h('div', { class: 'vstack gap-3' },
        h('div', { class: 'cluster small' }, h('span', { class: 'text-muted' }, 'Icon'), iconPreview, iconPicker,
            symbolButton, button('Remove icon', () => {
                model.icon = null;
                symbolPanel.hidden = true;
                showIcon();
            }, 'ghost'), iconStatus),
        symbolPanel,
        h('div', { class: 'vstack gap-3' }, h('span', { class: 'small text-muted' }, 'Attachments'), list,
            h('div', { class: 'cluster' }, picker), status));
    return { el, attach };
}

async function sealedAttachment(model, file) {
    if (file.size > LIMITS.attachment) {
        throw new Error(`${file.name} is ${kib(file.size)}, over the 8 MiB an attachment may have.`);
    }
    const name = file.name.normalize('NFC');
    if (encoder.encode(name).length > SHORT_TEXT_LIMIT) {
        throw new Error(`The name of ${name.slice(0, 40)}… is too long; rename the file first.`);
    }
    const sealed = await sealBlob(new Uint8Array(await file.arrayBuffer()));
    return { id: model.nextId++, name, changedIn: 0, size: sealed.size, blobSha256: sealed.blobSha256, key: sealed.key,
        pending: sealed };
}

/** Any image the browser decodes, re-encoded as a 128×128 WebP: the uploaded file itself is never stored. */
async function sealedIcon(file) {
    const bitmap = await createImageBitmap(file);
    const canvas = h('canvas', { width: ICON_SIZE, height: ICON_SIZE });
    const scale = Math.min(ICON_SIZE / bitmap.width, ICON_SIZE / bitmap.height);
    const width = bitmap.width * scale;
    const height = bitmap.height * scale;
    canvas.getContext('2d').drawImage(bitmap, (ICON_SIZE - width) / 2, (ICON_SIZE - height) / 2, width, height);
    const webp = await new Promise(resolve => canvas.toBlob(resolve, 'image/webp', 0.85));
    if (!webp || webp.type !== 'image/webp') {
        throw new Error('This browser cannot make WebP icons.');
    }
    const bytes = new Uint8Array(await webp.arrayBuffer());
    if (bytes.length > LIMITS.icon) {
        throw new Error('That picture is too detailed for an icon (over 16 KiB as 128×128 WebP); try a simpler one.');
    }
    const sealed = await sealBlob(bytes);
    icons.set(toHex(sealed.blobSha256), URL.createObjectURL(webp));
    return { blobSha256: sealed.blobSha256, key: sealed.key, changedIn: 0, pending: sealed };
}

/** The title letter on a tile: in the icon's colour when given, else in a hue from the title. */
export function letterTile(title, colour = null) {
    const letter = [...(title || '?')][0].toUpperCase();
    if (colour) {
        return h('span', { class: 'vault-icon vault-icon--symbol vault-icon--letter', 'data-colour': colourOf(colour),
            'aria-hidden': 'true' }, letter);
    }
    let hash = 0;
    for (const c of title || '?') {
        hash = (hash * 31 + c.codePointAt(0)) % 360;
    }
    return h('span', { class: 'vault-icon', style: `--vault-icon-hue: ${hash}`, 'aria-hidden': 'true' }, letter);
}

/** An entry's icon: its image, its symbol in its colour, or its title letter. */
export function entryIconOf(icon, title) {
    if (!icon) {
        return letterTile(title);
    }
    if (icon.blobSha256) {
        return iconImage(icon, title, letterTile(title));
    }
    return icon.symbol ? symbolTile(icon.symbol, icon.colour) : letterTile(title, icon.colour);
}

/**
 * The entry icon as an image, loaded lazily and cached for the session; the letter shows until it arrives, and
 * stays when the icon is oversized, does not decode, or is not 128×128.
 */
export function iconImage(icon, title, fallback = null) {
    const holder = h('span', { class: 'vault-icon-holder' }, fallback);
    const hex = toHex(icon.blobSha256);
    const show = url => replace(holder, h('img', { class: 'vault-icon vault-icon--image', src: url, alt: '',
        width: 32, height: 32 }));
    if (icons.has(hex)) {
        show(icons.get(hex));
        return holder;
    }
    fetchBlob(icon, 'icon').then(async bytes => {
        const blob = new Blob([bytes], { type: 'image/webp' });
        const bitmap = await createImageBitmap(blob);
        if (bitmap.width !== ICON_SIZE || bitmap.height !== ICON_SIZE) {
            throw new Error('not a 128×128 icon');
        }
        const url = URL.createObjectURL(blob);
        icons.set(hex, url);
        show(url);
    }).catch(() => {
        holder.title = `The icon of ${title} could not be shown.`;
    });
    return holder;
}

/**
 * The model ready to write: long notes over 8 KiB sealed, and every pending blob uploaded. Returns {model, blobs}:
 * blobs lists every blob the version references, uploaded now or before.
 */
export async function prepareBlobs(entryId, versionNumber, model) {
    const fields = [];
    for (const field of model.fields) {
        if (field.value && typeof field.value === 'object' && field.value.pendingText !== undefined) {
            const sealed = await sealBlob(encoder.encode(field.value.pendingText));
            await upload(sealed);
            fields.push({ ...field, value: { blobSha256: sealed.blobSha256, key: sealed.key, size: sealed.size } });
        } else {
            fields.push(field);
        }
    }
    for (const attachment of model.attachments.filter(a => a.pending)) {
        await upload(attachment.pending);
    }
    if (model.icon?.pending) {
        await upload(model.icon.pending);
    }
    const references = [
        ...fields.filter(f => f.value && typeof f.value === 'object' && f.value.blobSha256).map(f => f.value.blobSha256),
        ...model.attachments.filter(a => a.blobSha256).map(a => a.blobSha256),
        ...(model.icon?.blobSha256 ? [model.icon.blobSha256] : []),
    ];
    const unique = new Map(references.map(sha => [toHex(sha), sha]));
    return {
        model: { ...model, fields,
            attachments: model.attachments.map(({ pending, ...a }) => a),
            icon: model.icon && (({ pending, ...icon }) => icon)(model.icon) },
        blobs: [...unique.values()],
    };
}

/** The text of a long note, fetched no further than 256 KiB and checked against its hash. */
export async function loadLongText(detail, version, reference) {
    const bytes = await fetchBlob(reference, 'longText');
    let text;
    try {
        text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    } catch {
        throw new Error('The long note is not valid text.');
    }
    if (text.normalize('NFC') !== text) {
        throw new Error('The long note is not in NFC.');
    }
    return text;
}


// DOM building for the vault page. Text always goes in through textContent, never as HTML: titles, usernames
// and notes are written by other people, so markup in them must stay text.

/** h('div', {class: 'x', onclick: fn}, 'text', child, ...): an element; null and false children are skipped. */
export function h(tag, attrs = {}, ...children) {
    const el = document.createElement(tag);
    for (const [name, value] of Object.entries(attrs)) {
        if (value === null || value === undefined || value === false) {
            continue;
        }
        if (name.startsWith('on')) {
            el.addEventListener(name.slice(2), value);
        } else if (name === 'class') {
            el.className = value;
        } else if (value === true) {
            el.setAttribute(name, '');
        } else {
            el.setAttribute(name, String(value));
        }
    }
    append(el, children);
    return el;
}

function append(el, children) {
    for (const child of children.flat(Infinity)) {
        if (child === null || child === undefined || child === false) {
            continue;
        }
        el.append(child instanceof Node ? child : document.createTextNode(String(child)));
    }
}

export function replace(target, ...children) {
    target.replaceChildren();
    append(target, children);
}

export function card(title, ...children) {
    return h('section', { class: 'card' },
        h('div', { class: 'card-body' }, title ? h('h3', { class: 'card-title' }, title) : null, ...children));
}

// The vault's kinds, as the idp theme's Bootstrap classes name them.
const ALERT_CLASSES = { error: 'alert-danger', warn: 'alert-warning', info: 'alert-info', success: 'alert-success' };
const BADGE_CLASSES = { danger: 'text-bg-danger', warn: 'text-bg-warning', info: 'text-bg-info',
    success: 'text-bg-success', soft: 'text-bg-secondary' };

export function alert(kind, ...children) {
    return h('div', { class: `alert ${ALERT_CLASSES[kind]}`, role: kind === 'error' ? 'alert' : 'status' },
        ...children);
}

export function badge(kind, text) {
    return h('span', { class: `badge ${BADGE_CLASSES[kind]} badge-sm` }, text);
}

/** kind: primary, secondary, ghost or danger. */
export function button(label, onclick, kind = 'secondary', extra = {}) {
    return h('button', { class: `btn btn-${kind} btn-sm`, type: 'button', onclick, ...extra }, label);
}

/** A labelled input; returns {row, input}. */
export function field(label, attrs = {}, hint = null) {
    const id = `vault-${Math.random().toString(36).slice(2)}`;
    const input = h(attrs.multiline ? 'textarea' : 'input', { class: 'form-control', id, ...attrs, multiline: null });
    const row = h('div', { class: 'field' }, h('label', { class: 'form-label', for: id }, label), input,
        hint ? h('p', { class: 'form-text' }, hint) : null);
    return { row, input };
}

export function select(label, options, value = null) {
    const id = `vault-${Math.random().toString(36).slice(2)}`;
    const input = h('select', { class: 'form-select', id },
        options.map(o => h('option', { value: o.value, selected: o.value === value }, o.label)));
    return { row: h('div', { class: 'field' }, h('label', { class: 'form-label', for: id }, label), input), input };
}

/** Runs action with the button disabled, showing any failure in place of the status line. */
export async function busy(buttonEl, status, action) {
    buttonEl.disabled = true;
    buttonEl.setAttribute('aria-busy', 'true');
    try {
        await action();
    } catch (failure) {
        if (status) {
            replace(status, alert('error', failure.message ?? String(failure)));
        } else {
            throw failure;
        }
    } finally {
        buttonEl.disabled = false;
        buttonEl.removeAttribute('aria-busy');
    }
}

export async function copy(text) {
    await navigator.clipboard.writeText(text);
}

export function when(epochMillis) {
    return epochMillis ? new Date(epochMillis).toLocaleString() : '—';
}

/** 64 hex as two lines of eight groups of four, for reading and comparing. */
export function groupedFingerprint(hex) {
    const groups = hex.match(/.{4}/g);
    return [groups.slice(0, 8).join(' '), groups.slice(8).join(' ')];
}

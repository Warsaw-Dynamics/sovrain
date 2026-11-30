// URL rules of the `url` display type: what a writer accepts and stores, the cut form that fits the index, the
// `origin-only` form, and the host people see. Stored URLs are ASCII (WHATWG serialization); hosts are shown in
// their Unicode form.

export const MASK = '••••';
const INDEX_LIMIT = 255;
export const URL_LIMIT = 8 * 1024;
const REFUSED_SCHEMES = new Set(['javascript', 'data', 'blob', 'vbscript', 'about', 'file']);
const WEB_SCHEMES = new Set(['http', 'https']);
const encoder = new TextEncoder();

function byteLength(text) {
    return encoder.encode(text).length;
}

/**
 * The stored form of what a person typed: {value, added} where added is the 'https://' prefix put before a bare
 * host, or a thrown Error saying why the URL is refused.
 */
export function normalizeUrl(typed) {
    const text = typed.trim();
    const hasScheme = /^[a-z][a-z0-9+.-]*:/i.test(text);
    const added = hasScheme ? '' : 'https://';
    let url;
    try {
        url = new URL(added + text);
    } catch {
        throw new Error('That is not a URL.');
    }
    const scheme = url.protocol.slice(0, -1);
    if (REFUSED_SCHEMES.has(scheme)) {
        throw new Error(`${scheme}: addresses are not stored: they are not a place to go back to.`);
    }
    if (!(added + text).slice(url.protocol.length).startsWith('//') || url.hostname === '') {
        throw new Error(`A ${scheme}: address without a host cannot be stored here; use a single-line text field.`);
    }
    if (!WEB_SCHEMES.has(scheme)) {
        // The parser leaves a non-web host opaque; normalize it as a web host so every scheme compares alike.
        let host;
        try {
            host = new URL(`https://${url.hostname}`).hostname;
        } catch {
            throw new Error(`The host ${url.hostname} is not a valid host name.`);
        }
        url.hostname = host;
    }
    if (byteLength(url.href) > URL_LIMIT) {
        throw new Error('That URL is longer than 8 KiB.');
    }
    return { value: url.href, added };
}

/** Whether a stored URL is a web URL (https or http): linked, matched for autofill, checked for breaches. */
export function isWebUrl(text) {
    return /^https?:\/\//i.test(text ?? '');
}

/** A host label that is over the DNS limits, for the editor's warning; null when the host is fine. */
export function dnsLimitProblem(value) {
    const host = partsOf(value)?.host ?? '';
    if (host.startsWith('[') || /^[\d.]+$/.test(host)) {
        return null;
    }
    if (host.split('.').some(label => label.length > 63)) {
        return "This host isn't a valid domain name (a part is longer than 63 characters); it can't be resolved by DNS.";
    }
    return host.length > 253 ? "This host isn't a valid domain name (it is longer than 253 characters); it can't be "
        + 'resolved by DNS.' : null;
}

/**
 * The parts of a stored URL or of its masked or cut form, read by pattern rather than by the URL parser, which
 * would treat a `••••` in the host as a name to convert: {scheme, userinfo, host, port, path, query, fragment}.
 */
export function partsOf(text) {
    const match = /^([a-z][a-z0-9+.-]*):\/\/(?:([^@/?#]*)@)?(\[[^\]]*\]|[^/?#:]*)(?::(\d*))?([^?#]*)(?:\?([^#]*))?(?:#(.*))?$/is
        .exec(text ?? '');
    if (!match) {
        return null;
    }
    const [, scheme, userinfo, host, port, path, query, fragment] = match;
    return { scheme: scheme.toLowerCase(), userinfo: userinfo ?? null, host, port: port || null, path,
        query: query ?? null, fragment: fragment ?? null };
}

function join(p) {
    return `${p.scheme}://${p.userinfo !== null ? p.userinfo + '@' : ''}${p.host}${p.port ? ':' + p.port : ''}`
        + `${p.path}${p.query !== null ? '?' + p.query : ''}${p.fragment !== null ? '#' + p.fragment : ''}`;
}

/** The origin part: scheme, host and a non-default port, never userinfo. */
function originOf(p) {
    return `${p.scheme}://${p.host}${p.port ? ':' + p.port : ''}`;
}

/** The `origin-only` masked form: the origin then always `/••••`, labels cut from the left past 255 B. */
export function originOnly(value) {
    const p = partsOf(value);
    return fitHost(p, host => `${p.scheme}://${host}${p.port ? ':' + p.port : ''}/${MASK}`);
}

/**
 * The URL with parts replaced by `••••`, one step at a time while it is over 255 B: userinfo, the fragment,
 * query parameters from the right, path segments from the right, DNS labels from the left, then the last label
 * by characters from the left. Returns the value itself when it fits.
 */
export function cutUrl(value) {
    if (byteLength(value) <= INDEX_LIMIT) {
        return value;
    }
    const p = { ...partsOf(value) };
    const fits = () => byteLength(join(p)) <= INDEX_LIMIT;
    if (p.userinfo !== null) {
        p.userinfo = MASK;
    }
    if (!fits() && p.fragment !== null) {
        p.fragment = MASK;
    }
    if (!fits() && p.query !== null) {
        const params = p.query.split('&');
        for (let keep = params.length - 1; keep >= 0 && !fits(); keep--) {
            p.query = [...params.slice(0, keep), MASK].join('&');
        }
    }
    const segments = p.path.split('/').slice(1);
    if (!fits() && segments.some(segment => segment !== '')) {
        for (let keep = segments.length - 1; keep >= 0 && !fits(); keep--) {
            p.path = '/' + [...segments.slice(0, keep), MASK].join('/');
        }
    }
    return fits() ? join(p) : fitHost(p, host => join({ ...p, host }));
}

/** render(host) with the host cut from the left (labels, then characters of the last one) until it fits 255 B. */
function fitHost(p, render) {
    if (byteLength(render(p.host)) <= INDEX_LIMIT || p.host.startsWith('[')) {
        return render(p.host);
    }
    const labels = p.host.split('.');
    for (let drop = 1; drop < labels.length; drop++) {
        const candidate = render(`${MASK}.${labels.slice(drop).join('.')}`);
        if (byteLength(candidate) <= INDEX_LIMIT) {
            return candidate;
        }
    }
    const last = labels.at(-1);
    for (let drop = 1; drop < last.length; drop++) {
        const candidate = render(`${MASK}${last.slice(drop)}`);
        if (byteLength(candidate) <= INDEX_LIMIT) {
            return candidate;
        }
    }
    return render(MASK);
}

/**
 * What the list subtitle shows for a stored URL or its masked or cut form: a web URL's host with a non-default
 * port, any other scheme's origin form; never userinfo; hosts in Unicode.
 */
export function shownHost(text) {
    const p = partsOf(text);
    if (!p) {
        return text;
    }
    const host = unicodeHost(p.host);
    const port = p.port ? ':' + p.port : '';
    return WEB_SCHEMES.has(p.scheme) ? `${host}${port}` : `${p.scheme}://${host}${port}`;
}

/** The host of a stored URL in Unicode, `••••` labels left as they are. */
export function unicodeHost(host) {
    return host.split('.').map(label => /^xn--/i.test(label) ? decodePunycode(label.slice(4)) ?? label : label).join('.');
}

/** The full URL with its host in Unicode, for showing. */
export function shownUrl(text) {
    const p = partsOf(text);
    return p ? join({ ...p, host: unicodeHost(p.host) }) : text;
}

/** The ASCII host of a stored URL or masked form, lowercased; null when there is none. */
export function hostOf(text) {
    return partsOf(text)?.host.toLowerCase() ?? null;
}

// RFC 3492 decoding, for showing internationalized hosts; null for a label that does not decode.
function decodePunycode(input) {
    const base = 36;
    const tMin = 1;
    const tMax = 26;
    const out = [];
    let n = 128;
    let bias = 72;
    let i = 0;
    const basic = input.lastIndexOf('-');
    for (let j = 0; j < Math.max(basic, 0); j++) {
        out.push(input.charCodeAt(j));
    }
    for (let index = basic > 0 ? basic + 1 : 0; index < input.length;) {
        const oldi = i;
        for (let w = 1, k = base; ; k += base) {
            if (index >= input.length) {
                return null;
            }
            const c = input.charCodeAt(index++);
            const digit = c - 48 < 10 ? c - 22 : c - 65 < 26 ? c - 65 : c - 97 < 26 ? c - 97 : base;
            if (digit >= base) {
                return null;
            }
            i += digit * w;
            const t = k <= bias ? tMin : k >= bias + tMax ? tMax : k - bias;
            if (digit < t) {
                break;
            }
            w *= base - t;
        }
        bias = adapt(i - oldi, out.length + 1, oldi === 0);
        n += Math.floor(i / (out.length + 1));
        i %= out.length + 1;
        out.splice(i++, 0, n);
    }
    return String.fromCodePoint(...out);
}

function adapt(delta, points, first) {
    let k = 0;
    delta = first ? Math.floor(delta / 700) : delta >> 1;
    delta += Math.floor(delta / points);
    for (; delta > 455; k += 36) {
        delta = Math.floor(delta / 35);
    }
    return Math.floor(k + (36 * delta) / (delta + 38));
}

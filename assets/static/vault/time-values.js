// The one place that touches Date for field values. Calendar days and months are counts since the Unix epoch,
// converted with UTC methods only, so a date never shifts by a day west of UTC; time zones apply only where the
// format says (a timestamp shown in the viewer's zone, an expiry ending in the field's zone).

export const TIMESTAMP_MIN = -62135596800000;
export const TIMESTAMP_MAX = 253402300799999;
export const DAY_MIN = -719162;
export const DAY_MAX = 2932896;
export const MONTH_MIN = -23628;
export const MONTH_MAX = 96359;

const DAY_MS = 86400000;

export function browserZone() {
    return Intl.DateTimeFormat().resolvedOptions().timeZone;
}

/** Whether the browser knows zone as an IANA id or alias. */
export function isKnownZone(zone) {
    if (typeof zone !== 'string' || zone.length === 0) {
        return false;
    }
    try {
        new Intl.DateTimeFormat('en-US', { timeZone: zone });
        return true;
    } catch {
        return false;
    }
}

export function zones() {
    return typeof Intl.supportedValuesOf === 'function' ? Intl.supportedValuesOf('timeZone') : [browserZone()];
}

/**
 * The zones a picker offers, each with its offset now: the browser's zone first, then the rest by name; a current
 * zone the list lacks (an alias such as Europe/Kiev) is kept second, so a stored value always shows.
 */
export function zoneChoices(current, now = Date.now()) {
    const own = browserZone();
    const names = [own, ...(current && current !== own && isKnownZone(current) ? [current] : []), ...zones()];
    return [...new Set(names)].map(zone => {
        const label = `${zone} (UTC${offsetAt(now, zone) === 0 ? '' : formatOffset(offsetAt(now, zone))})`;
        return { zone, label, key: foldZone(label) };
    });
}

/** Whether every word of the query is somewhere in the choice: `york`, `sao paulo`, `+05:30`. */
export function matchesZone(choice, query) {
    return foldZone(query).split(' ').filter(Boolean).every(word => choice.key.includes(word));
}

function foldZone(text) {
    return text.normalize('NFD').replace(/\p{M}/gu, '').toLowerCase().replace(/[_/()]/g, ' ');
}

function pad(n, width = 2) {
    return String(n).padStart(width, '0');
}

/** 'YYYY-MM-DD' for a day count. */
export function formatDay(day) {
    const d = new Date(day * DAY_MS);
    return `${pad(d.getUTCFullYear(), 4)}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())}`;
}

/** The day count of 'YYYY-MM-DD', or null when it is not a real date in 0001-9999. */
export function parseDay(text) {
    const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(text ?? '');
    if (!match) {
        return null;
    }
    const [year, month, date] = match.slice(1).map(Number);
    const d = new Date(0);
    d.setUTCFullYear(year, month - 1, date);
    if (d.getUTCFullYear() !== year || d.getUTCMonth() !== month - 1 || d.getUTCDate() !== date) {
        return null;
    }
    const day = Math.round(d.getTime() / DAY_MS);
    return day >= DAY_MIN && day <= DAY_MAX ? day : null;
}

/** 'YYYY-MM' for a month count. */
export function formatMonth(month) {
    const year = Math.floor(month / 12) + 1970;
    return `${pad(year, 4)}-${pad(((month % 12) + 12) % 12 + 1)}`;
}

export function parseMonth(text) {
    const match = /^(\d{4})-(\d{2})$/.exec(text ?? '');
    if (!match) {
        return null;
    }
    const [year, month] = match.slice(1).map(Number);
    if (year < 1 || month < 1 || month > 12) {
        return null;
    }
    return (year - 1970) * 12 + (month - 1);
}

/** The calendar parts of an instant in a zone: {year, month, day, hour, minute, second}. */
export function partsIn(instant, zone) {
    const parts = new Intl.DateTimeFormat('en-US', { timeZone: zone, hourCycle: 'h23', year: 'numeric',
        month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit', era: 'short' })
        .formatToParts(new Date(instant));
    const get = type => Number(parts.find(p => p.type === type).value);
    const era = parts.find(p => p.type === 'era')?.value;
    const year = era && /^B/.test(era) ? 1 - get('year') : get('year');
    return { year, month: get('month'), day: get('day'), hour: get('hour'), minute: get('minute'),
        second: get('second') };
}

/** The zone's offset from UTC at an instant, in minutes. */
export function offsetAt(instant, zone) {
    const p = partsIn(instant, zone);
    const asUtc = Date.UTC(0, p.month - 1, p.day, p.hour, p.minute, p.second);
    const shifted = new Date(asUtc);
    shifted.setUTCFullYear(p.year);
    return Math.round((shifted.getTime() - Math.floor(instant / 1000) * 1000) / 60000);
}

export function formatOffset(minutes) {
    const sign = minutes < 0 ? '-' : '+';
    const abs = Math.abs(minutes);
    return `${sign}${pad(Math.floor(abs / 60))}:${pad(abs % 60)}`;
}

/** `2026-10-31 08:37 +01:00`: local time in zone with its offset at that instant. */
export function formatTimestamp(instant, zone = browserZone()) {
    const p = partsIn(instant, zone);
    return `${pad(p.year, 4)}-${pad(p.month)}-${pad(p.day)} ${pad(p.hour)}:${pad(p.minute)} `
        + formatOffset(offsetAt(instant, zone));
}

/** The day count an instant falls on in a zone. */
export function dayOf(instant, zone) {
    const p = partsIn(instant, zone);
    return parseDay(`${pad(p.year, 4)}-${pad(p.month)}-${pad(p.day)}`);
}

/** 'YYYY-MM-DDTHH:mm' in a zone, for a datetime-local input. */
export function toLocalInput(instant, zone = browserZone()) {
    const p = partsIn(instant, zone);
    return `${pad(p.year, 4)}-${pad(p.month)}-${pad(p.day)}T${pad(p.hour)}:${pad(p.minute)}`;
}

/**
 * The instants a local 'YYYY-MM-DDTHH:mm' names in a zone: none when clocks jump over it, two when they go back
 * over it, else one. Null for text that is not a local date-time.
 */
export function instantsOfLocal(text, zone = browserZone()) {
    const match = /^(\d{4}-\d{2}-\d{2})T(\d{2}):(\d{2})$/.exec(text ?? '');
    const day = match ? parseDay(match[1]) : null;
    if (day === null || Number(match[2]) > 23 || Number(match[3]) > 59) {
        return null;
    }
    const wall = day * DAY_MS + (Number(match[2]) * 60 + Number(match[3])) * 60000;
    const offsets = new Set([offsetAt(wall - DAY_MS / 2, zone), offsetAt(wall, zone), offsetAt(wall + DAY_MS / 2, zone)]);
    const candidates = [...offsets].map(offset => wall - offset * 60000)
        .filter(instant => toLocalInput(instant, zone) === text);
    return [...new Set(candidates)].sort((a, b) => a - b);
}

/** The first instant after the field's last day, in its zone: when an expiry-date has run out. */
export function endOfDay(day, zone) {
    const next = formatDay(day + 1);
    const instants = instantsOfLocal(`${next}T00:00`, zone);
    if (instants && instants.length > 0) {
        return instants[0];
    }
    // Midnight skipped by a DST jump (some zones change at 00:00): the day ends at the first hour that exists.
    return instantsOfLocal(`${next}T01:00`, zone)?.[0] ?? (day + 1) * DAY_MS;
}

/** The first instant after the field's month, in its zone. */
export function endOfMonth(month, zone) {
    const year = Math.floor((month + 1) / 12) + 1970;
    const first = parseDay(`${pad(year, 4)}-${pad(((month + 1) % 12 + 12) % 12 + 1)}-01`);
    return endOfDay(first - 1, zone);
}

/** Whole days from today (in zone) until the instant an expiry runs out; negative once expired. */
export function daysUntil(end, zone, now = Date.now()) {
    const today = dayOf(now, zone);
    const lastDay = dayOf(end - 1, zone);
    return lastDay - today;
}

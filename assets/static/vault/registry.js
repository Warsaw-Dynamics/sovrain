// Parts of the vault page that live in their own modules (rotation, passkeys) register here; app.js renders them
// with a handle on its own functions, so the modules never import app.js back.

const parts = { settings: [], unlock: [] };

/** render(app, me, status) for 'unlock', render(app, me) for 'settings'; returns a node or null. */
export function extend(place, render) {
    parts[place].push(render);
}

export function partsOf(place) {
    return parts[place];
}

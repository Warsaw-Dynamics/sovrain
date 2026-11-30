// Searches for the registration proof-of-work answer off the page's thread: Argon2id (one pass, one
// lane, the challenge's memory) over a random 32-byte answer, salted with the challenge, until the
// hash ends in the required zero bits. The server verifies with the same parameters. Started with
// {challenge (base64url), memoryMiB, zeroBits}; replies {type: 'progress', tries} every few tries, then
// {type: 'solved', answerHex} or {type: 'failed', reason}. The page terminates the worker to stop it.
importScripts('/hash-wasm-argon2-4.12.0.min.js');

self.onmessage = function (event) {
    solve(event.data).then(
        function (answerHex) {
            self.postMessage({type: 'solved', answerHex: answerHex});
        },
        function (failure) {
            self.postMessage({type: 'failed', reason: String(failure && failure.message || failure)});
        });
};

function fromBase64Url(text) {
    const binary = atob(text.replace(/-/g, '+').replace(/_/g, '/'));
    return Uint8Array.from(binary, function (c) { return c.charCodeAt(0); });
}

function toHex(bytes) {
    return Array.from(bytes, function (b) { return b.toString(16).padStart(2, '0'); }).join('');
}

function endsInZeroBits(hash, bits) {
    let index = hash.length - 1;
    let remaining = bits;
    while (remaining >= 8) {
        if (hash[index] !== 0) {
            return false;
        }
        index--;
        remaining -= 8;
    }
    return remaining === 0 || (hash[index] & ((1 << remaining) - 1)) === 0;
}

async function solve(task) {
    const challenge = fromBase64Url(task.challenge);
    const answer = new Uint8Array(32);
    for (let tries = 1; ; tries++) {
        if (tries % 8 === 0) {
            self.postMessage({type: 'progress', tries: tries});
        }
        crypto.getRandomValues(answer);
        const hash = await hashwasm.argon2id({
            password: answer,
            salt: challenge,
            parallelism: 1,
            iterations: 1,
            memorySize: task.memoryMiB * 1024,
            hashLength: 32,
            outputType: 'binary'
        });
        if (endsInZeroBits(hash, task.zeroBits)) {
            return toHex(answer);
        }
    }
}

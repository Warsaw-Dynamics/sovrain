// Solves the registration proof of work in a Web Worker while the form is filled in, renews the
// challenge before it expires, and holds an early submit behind the "please wait" dialog until the
// answer is ready. Nothing is shown unless the user submits first.
(function () {
    const RENEW_MARGIN_MILLIS = 60 * 1000;
    const CHECK_EVERY_MILLIS = 15 * 1000;

    const form = document.getElementById('register-form');
    const waitDialog = document.getElementById('register-wait');
    const failureNote = document.getElementById('register-wait-failure');
    const tokenField = form.elements.namedItem('powToken');
    const answerField = form.elements.namedItem('powAnswer');

    // A local deadline: the server sends the lifetime left, so a skewed client clock does not matter.
    let expiresAt = Date.now() + Number(form.dataset.powExpiresIn);
    let worker = null;
    let renewing = null;
    let submitPending = false;
    let failed = false;

    function isFresh() {
        return Date.now() < expiresAt - RENEW_MARGIN_MILLIS;
    }

    function isSolved() {
        return answerField.value !== '' && isFresh();
    }

    function solve(challenge, memoryMiB, zeroBits) {
        if (worker) {
            worker.terminate();
        }
        answerField.value = '';
        worker = new Worker('/register-pow-worker.js');
        worker.onmessage = onWorkerMessage;
        worker.onerror = fail;
        worker.postMessage({challenge: challenge, memoryMiB: memoryMiB, zeroBits: zeroBits});
    }

    function onWorkerMessage(event) {
        if (event.data.type === 'progress') {
            return;
        }
        worker.terminate();
        worker = null;
        if (event.data.type !== 'solved') {
            fail();
            return;
        }
        answerField.value = event.data.answerHex;
        if (submitPending) {
            submitWhenReady();
        }
    }

    function renew() {
        if (renewing) {
            return;
        }
        renewing = fetch('/register/challenge', {headers: {Accept: 'application/json'}, cache: 'no-store'})
            .then(function (response) {
                if (!response.ok) {
                    throw new Error('challenge request failed with ' + response.status);
                }
                return response.json();
            })
            .then(function (next) {
                tokenField.value = next.token;
                expiresAt = Date.now() + next.expiresInMillis;
                solve(next.challenge, next.memoryMiB, next.zeroBits);
            })
            .catch(fail)
            .finally(function () {
                renewing = null;
            });
    }

    function renewIfStale() {
        if (!isFresh()) {
            renew();
        }
    }

    // form.submit() skips the submit event, so this does not loop back into the handler below.
    function submitWhenReady() {
        if (isSolved()) {
            form.submit();
            return;
        }
        renewIfStale();
    }

    function fail() {
        failed = true;
        if (submitPending) {
            failureNote.hidden = false;
        }
    }

    form.addEventListener('submit', function (event) {
        if (isSolved()) {
            return;
        }
        event.preventDefault();
        submitPending = true;
        waitDialog.showModal();
        if (failed) {
            failureNote.hidden = false;
            return;
        }
        submitWhenReady();
    });

    // A form re-rendered after a field error may arrive with its answer already in place.
    function startUnlessSolved() {
        if (isSolved()) {
            return;
        }
        if (isFresh()) {
            solve(form.dataset.powChallenge, Number(form.dataset.powMemory), Number(form.dataset.powBits));
            return;
        }
        renew();
    }

    startUnlessSolved();
    setInterval(renewIfStale, CHECK_EVERY_MILLIS);
})();

// Runs the WebAuthn ceremony whose options the server rendered on the clicked button, then posts the browser's
// answer through the surrounding form in the hidden `credential` field, the way a typed code goes. Each kind of
// key has its own button and options, so security keys and passkeys never share one browser call.
(() => {
  const decode = (text) => {
    const base64 = text.replace(/-/g, '+').replace(/_/g, '/');
    return Uint8Array.from(atob(base64.padEnd(Math.ceil(base64.length / 4) * 4, '=')), (c) => c.charCodeAt(0));
  };
  const encode = (buffer) => btoa(String.fromCharCode(...new Uint8Array(buffer)))
    .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  const descriptors = (list) => (list || []).map((item) => ({ ...item, id: decode(item.id) }));

  // The parse*FromJSON and toJSON helpers are WebAuthn Level 3; older Safari lacks them.
  const requestOptions = (json) => PublicKeyCredential.parseRequestOptionsFromJSON
    ? PublicKeyCredential.parseRequestOptionsFromJSON(json)
    : { ...json, challenge: decode(json.challenge), allowCredentials: descriptors(json.allowCredentials) };
  const creationOptions = (json) => PublicKeyCredential.parseCreationOptionsFromJSON
    ? PublicKeyCredential.parseCreationOptionsFromJSON(json)
    : {
      ...json,
      challenge: decode(json.challenge),
      user: { ...json.user, id: decode(json.user.id) },
      excludeCredentials: descriptors(json.excludeCredentials),
    };

  const toJSON = (credential) => {
    if (typeof credential.toJSON === 'function') {
      return credential.toJSON();
    }
    const r = credential.response;
    const response = r.attestationObject
      ? { clientDataJSON: encode(r.clientDataJSON), attestationObject: encode(r.attestationObject),
        transports: r.getTransports ? r.getTransports() : [] }
      : { clientDataJSON: encode(r.clientDataJSON), authenticatorData: encode(r.authenticatorData),
        signature: encode(r.signature), userHandle: r.userHandle ? encode(r.userHandle) : undefined };
    return {
      id: credential.id,
      rawId: encode(credential.rawId),
      type: credential.type,
      response,
      authenticatorAttachment: credential.authenticatorAttachment || undefined,
      clientExtensionResults: credential.getClientExtensionResults(),
    };
  };

  const UNSUPPORTED = 'This browser cannot use passkeys or security keys here.';

  const WORDS = {
    'security-key': {
      waiting: 'Touch your security key.',
      NotAllowedError: 'The security key was not used. Try again.',
      InvalidStateError: 'This key is already added.',
    },
    passkey: {
      waiting: 'Confirm on this device, your phone or your password manager.',
      NotAllowedError: 'The passkey was not used. Try again.',
      InvalidStateError: 'This passkey is already added.',
    },
  };

  const SECURITY_ERROR = 'Passkeys and security keys do not work on this address.';

  const messageFor = (button, error) => {
    if (error.name === 'SecurityError') {
      return SECURITY_ERROR;
    }
    return WORDS[button.dataset.webauthnKind]?.[error.name];
  };

  // A local deadline a few seconds short of the server's, so an answer given at the last moment still finds its
  // challenge. The server sends the time left rather than an instant, so a skewed client clock does not matter.
  const MARGIN_MS = 5000;
  const deadlines = new WeakMap();
  const timeLeft = (box) => deadlines.get(box) - Date.now();

  const ceremony = (box, button, signal) => {
    if (typeof PublicKeyCredential === 'undefined') {
      throw new DOMException('', 'NotSupportedError');
    }
    const options = { ...JSON.parse(button.dataset.webauthnOptions).publicKey, timeout: timeLeft(box) };
    if (box.dataset.webauthnBox === 'create') {
      return navigator.credentials.create({ publicKey: creationOptions(options), signal });
    }
    return navigator.credentials.get({ publicKey: requestOptions(options), signal });
  };

  const parts = (box) => ({
    status: box.querySelector('[data-webauthn-status]'),
    buttons: [...box.querySelectorAll('[data-webauthn-start]')],
    form: box.closest('form'),
  });

  const lock = ({ status, buttons, form }, text) => {
    status.textContent = text;
    form.setAttribute('aria-busy', 'true');
    buttons.forEach((button) => { button.disabled = true; });
    status.focus();
  };

  // Bootstrap's text-body-secondary is !important, so it has to go for the error colour to show.
  const markError = (status) => {
    status.classList.remove('text-body-secondary');
    status.classList.add('invalid-feedback', 'd-block');
  };

  const clearError = (status) => {
    status.classList.remove('invalid-feedback', 'd-block');
    status.classList.add('text-body-secondary');
  };

  const BOXES = '[data-webauthn-box]';

  const unsupported = (box) => [UNSUPPORTED, box.dataset.webauthnOtherWay].filter(Boolean).join(' ');

  const showSupport = (box) => {
    if (typeof PublicKeyCredential === 'undefined') {
      parts(box).status.textContent = unsupported(box);
      markError(parts(box).status);
    }
  };

  const hiddenFields = (form) => {
    const fields = new URLSearchParams();
    form.querySelectorAll('input[type="hidden"]').forEach((input) => fields.append(input.name, input.value));
    return fields;
  };

  const postAway = (box) => {
    const away = document.createElement('form');
    away.method = 'post';
    away.action = box.dataset.webauthnRestartPost;
    away.hidden = true;
    hiddenFields(parts(box).form).forEach((value, name) => {
      const input = document.createElement('input');
      input.type = 'hidden';
      input.name = name;
      input.value = value;
      away.append(input);
    });
    document.body.append(away);
    away.submit();
  };

  // "One more step" opens again only by posting its form back to the chooser, never by a link. The fresh key
  // view is swapped in rather than navigated to, so Back does not land on a form post the browser cannot show.
  const restartByPost = async (box, kind) => {
    const { form } = parts(box);
    try {
      const response = await fetch(box.dataset.webauthnRestartPost, { method: 'POST', body: hiddenFields(form) });
      const fresh = new DOMParser().parseFromString(await response.text(), 'text/html').querySelector(BOXES);
      if (response.ok && fresh) {
        box.replaceWith(fresh);
        form.removeAttribute('aria-busy');
        setUp(fresh);
        const { buttons } = parts(fresh);
        (buttons.find((button) => button.dataset.webauthnKind === kind) ?? buttons[0])?.focus();
        return;
      }
    } catch (error) {
      // Offline or refused: the page the post leads to says what happened.
    }
    postAway(box);
  };

  // The challenge ran out: a screen that can open again fetches a fresh one, the others say to start over.
  const expire = (box, kind) => {
    const { status, buttons } = parts(box);
    if (box.dataset.webauthnRestartPost) {
      clearError(status);
      lock(parts(box), 'Starting again…');
      restartByPost(box, kind);
      return;
    }
    if (box.dataset.webauthnRestart) {
      clearError(status);
      lock(parts(box), 'Starting again…');
      window.location.replace(box.dataset.webauthnRestart);
      return;
    }
    status.textContent = 'That took too long. Go back and add it again.';
    markError(status);
    buttons.forEach((button) => { button.disabled = true; });
    status.focus();
  };

  // A password manager extension may hold a refused request open until its timeout, so a click never waits for
  // the previous ceremony: it cancels it and starts a new one. Browsers clamp the timeout they are given, so the
  // deadline is kept here too.
  const running = new WeakMap();

  const start = async (box, button) => {
    running.get(box)?.abort();
    if (timeLeft(box) <= 0) {
      expire(box, button.dataset.webauthnKind);
      return;
    }
    const controller = new AbortController();
    running.set(box, controller);
    const timer = setTimeout(() => {
      controller.abort();
      expire(box, button.dataset.webauthnKind);
    }, timeLeft(box));
    const { status, form } = parts(box);
    clearError(status);
    status.setAttribute('role', 'status');
    status.textContent = WORDS[button.dataset.webauthnKind]?.waiting ?? '';
    try {
      const credential = await ceremony(box, button, controller.signal);
      if (controller.signal.aborted) {
        return;
      }
      box.querySelector('[data-webauthn-credential]').value = JSON.stringify(toJSON(credential));
      lock(parts(box), 'Checking…');
      // requestSubmit is missing before Safari 16, which can still run the ceremony itself.
      if (form.requestSubmit) {
        form.requestSubmit();
      } else {
        form.submit();
      }
    } catch (error) {
      if (controller.signal.aborted) {
        return;
      }
      status.textContent = messageFor(button, error) || unsupported(box);
      markError(status);
      status.focus();
    } finally {
      clearTimeout(timer);
    }
  };

  // Only from a click, never as the page opens: password manager extensions take over WebAuthn a moment after
  // the page loads, and a ceremony started before that skips them. Safari wants a user gesture anyway.
  const setUp = (box) => {
    deadlines.set(box, Date.now() + Number(box.dataset.webauthnExpiresIn) - MARGIN_MS);
    parts(box).status.setAttribute('tabindex', '-1');
    parts(box).buttons.forEach((button) => button.addEventListener('click', () => start(box, button)));
    showSupport(box);
  };

  // Enter in a field of the form, the key's name, would send it without an answer: it starts the key instead.
  // Only the page adding a key has a field to press it in, and one button.
  const answerFirst = (event) => {
    const box = event.target.querySelector(BOXES);
    if (box && box.querySelector('[data-webauthn-credential]').value === '') {
      event.preventDefault();
      start(box, parts(box).buttons[0]);
    }
  };

  document.querySelectorAll(BOXES).forEach((box) => {
    setUp(box);
    parts(box).form.addEventListener('submit', answerFirst);
  });

  // Back from the next page, the browser may show this one as it was left: locked, holding a spent answer.
  window.addEventListener('pageshow', (event) => {
    if (event.persisted === false) {
      return;
    }
    document.querySelectorAll(BOXES).forEach((box) => {
      const { status, buttons, form } = parts(box);
      box.querySelector('[data-webauthn-credential]').value = '';
      form.removeAttribute('aria-busy');
      status.textContent = '';
      clearError(status);
      showSupport(box);
      const restarts = box.dataset.webauthnRestart !== undefined || box.dataset.webauthnRestartPost !== undefined;
      buttons.forEach((button) => { button.disabled = timeLeft(box) <= 0 && !restarts; });
    });
  });
})();

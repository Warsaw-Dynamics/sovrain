// Drives the auto-save pills rendered by save-indicator.jte. Any htmx request
// fired from inside a [data-save-scope] element updates that scope's pill.
(function () {
  // The pill would otherwise flash past unread on a fast local save.
  var MIN_MS = 450;

  function boxFor(evt) {
    var src = (evt.detail.ctx && evt.detail.ctx.sourceElement) || evt.target;
    var scope = src && src.closest ? src.closest('[data-save-scope]') : null;
    return scope ? scope.querySelector('.save-state') : null;
  }

  function label(box) {
    return box.querySelector('.save-state-label');
  }

  document.addEventListener('htmx:before:request', function (evt) {
    var box = boxFor(evt);
    if (!box) return;
    evt.detail.ctx._saveBox = box;
    clearTimeout(box._resetTimer);
    box._startedAt = performance.now();
    box.dataset.state = 'saving';
    label(box).textContent = 'Saving…';
  });

  // A switch marked data-revert-on-error goes back to the saved state when the server refuses it or never
  // answers (these switches have no hx-confirm to cancel them); defaultChecked holds that state.
  // data-shows names an element visible only while it is on; data-hides one that a save makes stale.
  function settle(evt, ok) {
    var src = evt.detail.ctx && evt.detail.ctx.sourceElement;
    if (!src || !src.matches || !src.matches('input[data-revert-on-error]')) return;
    var inputs = src.type === 'radio' && src.form
      ? src.form.querySelectorAll('input[type="radio"][name="' + src.name + '"]')
      : [src];
    inputs.forEach(function (input) {
      if (ok) input.defaultChecked = input.checked;
      else input.checked = input.defaultChecked;
    });
    var shown = src.dataset.shows && document.getElementById(src.dataset.shows);
    if (shown) shown.hidden = !src.checked;
    var stale = ok && src.dataset.hides && document.getElementById(src.dataset.hides);
    if (stale) stale.hidden = true;
  }

  document.addEventListener('htmx:finally:request', function (evt) {
    var res = evt.detail.ctx && evt.detail.ctx.response;
    var ok = !!res && res.status >= 200 && res.status < 400;
    settle(evt, ok);
    // Reuse the box resolved in before:request — an outerHTML swap may have detached
    // the source element by now, so re-resolving via closest() would fail.
    var box = (evt.detail.ctx && evt.detail.ctx._saveBox) || boxFor(evt);
    if (!box) return;
    // No response means the request never went out (a cancelled hx-confirm): not a failure.
    if (!res) {
      box.dataset.state = 'idle';
      return;
    }
    var wait = Math.max(0, MIN_MS - (performance.now() - (box._startedAt || 0)));
    setTimeout(function () {
      box.dataset.state = ok ? 'saved' : 'error';
      label(box).textContent = ok ? 'Saved' : 'Save failed';
      box._resetTimer = setTimeout(function () { box.dataset.state = 'idle'; }, 1600);
    }, wait);
  });
})();

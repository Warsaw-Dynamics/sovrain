// data-copy-url carries the text itself; data-copy-pane copies the <pre> body next to it.
// Delegated on document, so htmx swaps need no re-init.
(function () {
  function textFor(btn) {
    if (btn.hasAttribute('data-copy-url')) {
      return btn.getAttribute('data-copy-url');
    }
    // An editable field copies what it holds now, not what the page was rendered with.
    if (btn.hasAttribute('data-copy-from')) {
      var field = document.querySelector(btn.getAttribute('data-copy-from'));
      return field ? field.value : null;
    }
    var pane = btn.closest('.wire-log-pane');
    var pre = pane ? pane.querySelector('pre') : null;
    return pre ? pre.textContent : null;
  }

  // An icon-only button has no room for a word, so it gets a checkmark via CSS instead.
  function confirmCopy(btn) {
    clearTimeout(btn._copiedTimer);
    if (btn.querySelector('svg')) {
      btn.classList.add('is-copied');
      btn._copiedTimer = setTimeout(function () { btn.classList.remove('is-copied'); }, 1200);
      return;
    }
    if (!btn.dataset.label) {
      btn.dataset.label = btn.textContent;
    }
    btn.textContent = 'Copied';
    btn._copiedTimer = setTimeout(function () { btn.textContent = btn.dataset.label; }, 1200);
  }

  document.addEventListener('click', function (e) {
    var btn = e.target.closest ? e.target.closest('[data-copy-url], [data-copy-from], [data-copy-pane]') : null;
    if (!btn) {
      return;
    }
    var text = textFor(btn);
    if (!text) {
      return;
    }
    // Absent outside a secure context, and writeText can be refused outright.
    if (!navigator.clipboard) {
      reportFailure(btn);
      return;
    }
    navigator.clipboard.writeText(text)
        .then(function () { confirmCopy(btn); })
        .catch(function () { reportFailure(btn); });
  });

  function reportFailure(btn) {
    btn.title = 'Copying is not available here — select the text and copy it by hand.';
    btn.classList.add('is-copy-failed');
  }
})();

// Custom domain page: dialogs, the type-the-host gate on the remove button and the "Checked N s ago"
// ticker. Delegated on document, so the region swaps need no re-init.
(function () {
  function dialogOf(el) {
    return el.closest('dialog');
  }

  // The confirm button unlocks once the host is typed.
  function refresh(dialog) {
    var ok = dialog.querySelector('[data-confirm-ok]');
    if (!ok) {
      return;
    }
    var host = dialog.getAttribute('data-confirm-host');
    var typed = dialog.querySelector('[data-confirm-typed]');
    ok.disabled = !(!host || (typed && typed.value.trim().toLowerCase() === host));
  }

  function reset(dialog) {
    var typed = dialog.querySelector('[data-confirm-typed]');
    if (typed) {
      typed.value = '';
    }
    refresh(dialog);
  }

  document.addEventListener('click', function (e) {
    var open = e.target.closest ? e.target.closest('[data-modal-open]') : null;
    if (open) {
      var dialog = document.getElementById(open.getAttribute('data-modal-open'));
      if (dialog) {
        reset(dialog);
        dialog.showModal();
      }
      return;
    }
    var close = e.target.closest ? e.target.closest('[data-modal-close]') : null;
    if (close) {
      dialogOf(close).close();
    }
  });

  document.addEventListener('input', function (e) {
    var dialog = e.target.closest ? e.target.closest('dialog[data-confirm-host]') : null;
    if (dialog) {
      refresh(dialog);
    }
  });

  document.addEventListener('change', function (e) {
    var dialog = e.target.closest ? e.target.closest('dialog[data-confirm-host]') : null;
    if (dialog) {
      refresh(dialog);
    }
  });

  // Counts from the moment the region was rendered, so a stale tab does not claim a fresh check.
  setInterval(function () {
    var el = document.querySelector('[data-checked-ago]');
    if (!el) {
      return;
    }
    if (!el._since) {
      el._since = Date.now();
    }
    var secs = Math.floor((Date.now() - el._since) / 1000);
    var text = 'Checked ' + (secs < 60 ? secs + ' s' : Math.floor(secs / 60) + ' min') + ' ago';
    var next = parseInt(el.getAttribute('data-next-in'), 10);
    if (next) {
      text += ' · next in ' + Math.max(0, next - secs) + ' s';
    }
    el.textContent = text;
  }, 1000);
})();

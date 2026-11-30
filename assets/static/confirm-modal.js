// Routes every hx-confirm through the app's own modal. htmx expects issueRequest() or
// dropRequest() to settle the pending request — leaving it unsettled blocks the element's
// request queue, so every path out of the modal has to answer.
// The buttons are wired directly because some embedded browsers never fire the dialog
// 'close' event, which is left as an Esc fallback.
(function () {
  function restore(control) {
    if (!control || !control.matches) {
      return;
    }
    if (control.matches('input[type="checkbox"], input[type="radio"]')) {
      control.checked = control.defaultChecked;
    }
    if (control.matches('select')) {
      Array.prototype.forEach.call(control.options, function (option) {
        option.selected = option.defaultSelected;
      });
      // A TomSelect widget shows its own copy of the value; silent, so no change event re-fires.
      if (control.tomselect) {
        control.tomselect.setValue(control.value, true);
      }
    }
  }

  document.addEventListener('htmx:confirm', function (event) {
    var question = event.detail.ctx && event.detail.ctx.confirm;
    var modal = document.getElementById('confirm-modal');
    if (!question || !modal) {
      return;
    }
    event.preventDefault();
    modal.querySelector('[data-confirm-message]').textContent = question;

    var ok = modal.querySelector('[data-confirm-ok]');
    var cancel = modal.querySelector('[data-confirm-cancel]');
    var settled = false;

    function settle(confirmed) {
      if (settled) {
        return;
      }
      settled = true;
      ok.removeEventListener('click', onOk);
      cancel.removeEventListener('click', onCancel);
      modal.removeEventListener('close', onCancel);
      modal.close();
      if (confirmed) {
        event.detail.issueRequest();
        return;
      }
      event.detail.dropRequest();
      restore(event.target);
    }

    function onOk() { settle(true); }
    function onCancel() { settle(false); }

    ok.addEventListener('click', onOk);
    cancel.addEventListener('click', onCancel);
    modal.addEventListener('close', onCancel);
    modal.showModal();
  });
})();

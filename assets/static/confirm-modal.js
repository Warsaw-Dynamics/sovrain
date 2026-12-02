// Routes every hx-confirm, and every plain form with data-confirm, through the app's own modal. htmx expects
// issueRequest() or dropRequest() to settle the pending request — leaving it unsettled blocks the element's
// request queue, so every path out of the modal has to answer. In a form's question, {choice} stands for the
// option picked in its first select.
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

  function ask(question, answer) {
    var modal = document.getElementById('confirm-modal');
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
      answer(confirmed);
    }

    function onOk() { settle(true); }
    function onCancel() { settle(false); }

    ok.addEventListener('click', onOk);
    cancel.addEventListener('click', onCancel);
    modal.addEventListener('close', onCancel);
    modal.showModal();
  }

  document.addEventListener('htmx:confirm', function (event) {
    var question = event.detail.ctx && event.detail.ctx.confirm;
    if (!question || !document.getElementById('confirm-modal')) {
      return;
    }
    event.preventDefault();
    ask(question, function (confirmed) {
      if (confirmed) {
        event.detail.issueRequest();
        return;
      }
      event.detail.dropRequest();
      restore(event.target);
    });
  });

  function questionOf(form) {
    var select = form.querySelector('select');
    var picked = select && select.selectedOptions[0];
    return form.getAttribute('data-confirm').split('{choice}').join(picked ? picked.textContent.trim() : '');
  }

  // form.submit() skips this listener, so the confirmed form goes out once.
  document.addEventListener('submit', function (event) {
    var form = event.target;
    if (!form.matches || !form.matches('form[data-confirm]') || !document.getElementById('confirm-modal')) {
      return;
    }
    event.preventDefault();
    ask(questionOf(form), function (confirmed) {
      if (confirmed) {
        form.submit();
      }
    });
  });
})();

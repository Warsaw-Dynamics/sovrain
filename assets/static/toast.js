// Renders transient toasts. The server fires them via an HX-Trigger response header,
// e.g. HX-Trigger: {"showToast":{"level":"error","title":"...","body":"..."}}.
// htmx 4 dispatches HX-Trigger events on every status, errors included, so nothing extra is needed
// here; error responses pair the header with HX-Reswap: none to leave the current region alone.
// An "action" ({"label","post","target","values"}) adds a button, e.g. Undo, that posts the values
// and swaps the answer into the target.
(function () {
  var LIFETIME = 6000;
  var ACTION_LIFETIME = 10000;

  function actionButton(action, toast) {
    var button = document.createElement('button');
    button.type = 'button';
    button.className = 'btn btn-secondary btn-sm';
    button.textContent = action.label;
    button.addEventListener('click', function () {
      button.disabled = true;
      Promise.resolve(htmx.ajax('POST', action.post, {
        source: action.target, target: action.target, swap: 'outerHTML', values: action.values || {}
      })).finally(function () { toast.remove(); });
    });
    return button;
  }

  function render(detail) {
    var wrap = document.getElementById('toasts');
    if (!wrap) {
      return;
    }
    var toast = document.createElement('div');
    toast.className = 'toast show' + (detail.level === 'error' ? ' toast-danger' : '');
    toast.setAttribute('role', 'status');

    var box = document.createElement('div');
    var title = document.createElement('p');
    title.className = 'toast-title';
    title.textContent = detail.title || 'Notice';
    box.appendChild(title);
    if (detail.body || !detail.action) {
      var body = document.createElement('p');
      body.className = 'toast-body';
      body.textContent = detail.body || '';
      box.appendChild(body);
    }
    toast.appendChild(box);
    if (detail.action) {
      toast.classList.add('toast-actionable');
      box.className = 'toast-text';
      toast.appendChild(actionButton(detail.action, toast));
    }

    wrap.appendChild(toast);
    expireUnlessHeld(toast, detail.action ? ACTION_LIFETIME : LIFETIME);
  }

  // The clock stops while the pointer or the keyboard focus is on the toast, so an Undo stays reachable.
  function expireUnlessHeld(toast, lifetime) {
    var timer = null;
    function arm() {
      clearTimeout(timer);
      timer = setTimeout(function () { toast.remove(); }, lifetime);
    }
    function hold() {
      clearTimeout(timer);
    }
    toast.addEventListener('mouseenter', hold);
    toast.addEventListener('mouseleave', arm);
    toast.addEventListener('focusin', hold);
    toast.addEventListener('focusout', arm);
    arm();
  }

  document.addEventListener('click', function (event) {
    var button = event.target.closest && event.target.closest('[data-banner-close]');
    if (!button) {
      return;
    }
    var banner = button.closest('.trial-bar');
    if (banner) {
      banner.remove();
    }
  });

  document.body.addEventListener('showToast', function (event) {
    render(event.detail || {});
  });

})();

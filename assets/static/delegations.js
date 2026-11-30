// Shared by the profile "Shared accounts" page and the admin "Delegations" page: tabs, inline confirms, the
// share dialog and its pickers. Lists, searches, pagers and every change go through htmx; this only drives
// what htmx does not.
(function () {
  var dialog = document.getElementById('dlg-share');
  var body = document.getElementById('dlg-share-body');

  function select(selector, root) {
    return (root || document).querySelector(selector);
  }

  // The address follows the tab, so a reload or a shared link opens the same one.
  function showTab(tab) {
    document.querySelectorAll('[data-tab]').forEach(function (b) {
      b.setAttribute('aria-selected', String(b === tab));
      b.tabIndex = b === tab ? 0 : -1;
    });
    document.querySelectorAll('[data-panel]').forEach(function (p) {
      p.hidden = p.dataset.panel !== tab.dataset.tab;
    });
    try {
      history.replaceState(null, '', '?tab=' + encodeURIComponent(tab.dataset.tab));
    } catch (err) { /* the address is a convenience */ }
  }
  document.addEventListener('click', function (e) {
    var tab = e.target.closest('[data-tab]');
    if (tab) showTab(tab);
  });
  // Only the selected tab is in the Tab order; the arrow keys, Home and End move between the tabs.
  document.addEventListener('keydown', function (e) {
    var current = e.target.closest && e.target.closest('[data-tab]');
    if (!current) return;
    var tabs = Array.prototype.slice.call(document.querySelectorAll('[data-tab]'));
    var at = tabs.indexOf(current);
    var next = { ArrowRight: at + 1, ArrowLeft: at - 1, Home: 0, End: tabs.length - 1 }[e.key];
    if (next === undefined) return;
    e.preventDefault();
    var target = tabs[(next + tabs.length) % tabs.length];
    showTab(target);
    target.focus();
  });

  function confirmBox(el) {
    var scope = el.closest('td, .dlg-card-actions');
    return scope ? scope.querySelector('[data-confirm]') : null;
  }
  function askButton(el) {
    var scope = el.closest('td, .dlg-card-actions');
    return scope ? scope.querySelector('[data-ask]') : null;
  }
  // On a card the confirm replaces the whole row of actions, the "Open" link included.
  function setOpenLink(el, hidden) {
    var scope = el.closest('.dlg-card-actions');
    var link = scope && scope.querySelector('[data-open]');
    if (link) link.hidden = hidden;
  }
  document.addEventListener('click', function (e) {
    var ask = e.target.closest('[data-ask]');
    if (ask) {
      var box = confirmBox(ask);
      if (box) { ask.hidden = true; box.hidden = false; setOpenLink(ask, true); }
      return;
    }
    var cancel = e.target.closest('[data-cancel]');
    if (cancel) {
      var open = confirmBox(cancel);
      var button = askButton(cancel);
      if (open) open.hidden = true;
      if (button) button.hidden = false;
      setOpenLink(cancel, false);
      clearError(cancel.closest('[data-confirm]'));
    }
  });

  // The search box appears once a list passes one page. A change can make it long without a page load,
  // so every swapped list says whether it needs the box and its form then shows it. It stays once shown.
  document.addEventListener('htmx:after:swap', function () {
    document.querySelectorAll('[data-show-search]').forEach(function (region) {
      var toolbar = region.closest('form') && region.closest('form').querySelector('[data-search-toolbar]');
      if (toolbar && region.dataset.showSearch === 'true') toolbar.hidden = false;
    });
  });

  // A failed revoke, stop, approve or reject says so next to the button; a confirm stays open to try again.
  // The message goes where the button says: its confirm box, or the nearest data-error-scope.
  var ERROR_SCOPE = '[data-confirm], [data-error-scope]';
  function clearError(scope) {
    var old = scope && scope.querySelector('.dlg-inline-error');
    if (old) old.remove();
  }
  document.addEventListener('htmx:before:request', function (evt) {
    var src = evt.detail && evt.detail.ctx && evt.detail.ctx.sourceElement;
    if (src && src.closest) clearError(src.closest(ERROR_SCOPE));
  });
  document.addEventListener('htmx:finally:request', function (evt) {
    var ctx = evt.detail && evt.detail.ctx;
    var src = ctx && ctx.sourceElement;
    if (!src || !src.getAttribute || !src.getAttribute('data-error')) return;
    var res = ctx.response;
    if (res && res.status < 400) return;
    // A 422 of a dialog swaps in the form with its field errors, so the button is gone.
    if (!src.isConnected) return;
    var scope = src.closest(ERROR_SCOPE);
    if (!scope) return;
    clearError(scope);
    var note = document.createElement('span');
    note.className = 'invalid-feedback d-block dlg-inline-error';
    note.setAttribute('role', 'alert');
    note.textContent = src.getAttribute('data-error');
    scope.appendChild(note);
  });

  // The share dialog: its form is fetched when "Share access" is pressed, so the start time and the
  // application list are current. It opens once the form has arrived.
  // A request answered after the dialog was closed (a slow 422 for a form the person gave up on) must not
  // bring it back: each request notes how often the dialog had closed when it started.
  var closes = 0;
  // Requests sent from the form still running. Esc and "Cancel" still close the dialog while "Sharing…"
  // runs, but the share is made anyway: the form stays in place until the answer is in, so the toast and
  // list refresh it triggers on its button are not fired on a detached element and lost.
  var sending = 0;
  function emptyWhenIdle() {
    setTimeout(function () {
      if (dialog.open === false && sending === 0) body.innerHTML = '';
    }, 0);
  }
  document.addEventListener('htmx:before:request', function (evt) {
    var ctx = evt.detail && evt.detail.ctx;
    if (!ctx) return;
    ctx.dialogCloses = closes;
    ctx.fromDialog = Boolean(body && ctx.sourceElement && body.contains(ctx.sourceElement));
    if (ctx.fromDialog) sending++;
  });
  document.addEventListener('htmx:finally:request', function (evt) {
    var ctx = evt.detail && evt.detail.ctx;
    if (!ctx || !ctx.fromDialog) return;
    sending--;
    emptyWhenIdle();
  });
  function openDialog(evt) {
    if (isNoContent(evt)) return;
    if (!dialog || !body || dialog.open || body.childElementCount === 0) return;
    var ctx = evt.detail && evt.detail.ctx;
    if (!ctx || ctx.target !== body) return;
    if (ctx.dialogCloses !== closes) {
      body.innerHTML = '';
      return;
    }
    // This listener runs before the pickers' own, so build them now or there is nothing to focus.
    if (window.initSearchableSelects) window.initSearchableSelects();
    dialog.showModal();
    // The admin dialog starts with the owner, the profile dialog with the delegate.
    var first = select('#dlg-owner', body) || select('#dlg-person', body);
    if (first && first.tomselect) first.tomselect.focus();
  }
  // A successful create answers 204 and closes the dialog from its HX-Trigger. The browser fires 'close'
  // late (after the lists that the same answer refreshes have been swapped), so until then the form is
  // still in the body and any after-swap would open the dialog again. The form is emptied on the next
  // task instead of at once: the answer's remaining HX-Trigger events (list refresh, toast) are fired
  // on it and would be lost from a detached element.
  function isNoContent(evt) {
    var ctx = evt && evt.detail && evt.detail.ctx;
    return Boolean(ctx && ctx.response && ctx.response.status === 204);
  }
  function closeDialog() {
    if (dialog && dialog.open) dialog.close();
  }
  function closeAfterCreate() {
    closeDialog();
    emptyWhenIdle();
  }
  document.addEventListener('htmx:after:swap', openDialog);
  // A refused save brings the form back with its errors: the cursor goes to the first field at fault. The
  // pickers are built by their own listener, so this waits one task.
  document.addEventListener('htmx:after:swap', function (evt) {
    var ctx = evt.detail && evt.detail.ctx;
    if (!dialog || !body || !ctx || ctx.target !== body) return;
    setTimeout(function () {
      var bad = dialog.open ? select('[aria-invalid="true"]', body) : null;
      if (!bad) return;
      if (bad.tomselect) bad.tomselect.focus(); else bad.focus();
    }, 0);
  });
  if (dialog) {
    // Emptied on close so the next open starts from a fresh form and fresh pickers.
    dialog.addEventListener('close', function () {
      closes++;
      if (sending === 0) body.innerHTML = '';
    });
    // Esc closes an open picker list first. Tom Select closes the list on keydown, before the browser
    // raises 'cancel', so what was open is noted in the capture phase and the cancel is swallowed.
    var escClosedList = false;
    dialog.addEventListener('keydown', function (e) {
      escClosedList = e.key === 'Escape' && dialog.querySelector('.ts-wrapper.dropdown-active') !== null;
    }, true);
    dialog.addEventListener('cancel', function (e) {
      if (!escClosedList) return;
      e.preventDefault();
      escClosedList = false;
    });
    // The dialog's own padding is part of the dialog, so a click there has the dialog as its target just
    // like a click on the backdrop. Only a click (pressed and released) outside the box closes it.
    function outside(e) {
      var box = dialog.getBoundingClientRect();
      return e.clientX < box.left || e.clientX > box.right || e.clientY < box.top || e.clientY > box.bottom;
    }
    var pressedOutside = false;
    dialog.addEventListener('mousedown', function (e) {
      pressedOutside = e.target === dialog && outside(e);
    });
    dialog.addEventListener('click', function (e) {
      if (e.target.closest('[data-close]')) {
        closeDialog();
      } else if (e.target === dialog && pressedOutside && outside(e)) {
        closeDialog();
      }
      pressedOutside = false;
    });
  }
  if (dialog) document.body.addEventListener('delegations-created', closeAfterCreate);

  // Enter in a field of the dialog sends the form, like the button does. A picker keeps Enter for choosing,
  // a text area for a new line, a button for pressing itself.
  if (dialog) {
    dialog.addEventListener('keydown', function (e) {
      if (e.key !== 'Enter' || e.isComposing || e.defaultPrevented) return;
      var field = e.target;
      if (!field.matches || !field.matches('input') || field.closest('.ts-wrapper')) return;
      var send = select('.modal-footer [hx-post]', dialog);
      if (!send || send.disabled) return;
      e.preventDefault();
      send.click();
    });
  }

  // The lists search as you type, so Enter in a search box has nothing left to do. Left alone it would send
  // the form the browser's way and load the bare page.
  document.addEventListener('submit', function (e) {
    if (e.target.closest && e.target.closest('.dlg-list')) e.preventDefault();
  });

  // The "I'm out of office" dates come from the server, in the person's own time zone.
  document.addEventListener('click', function (e) {
    if (!e.target.closest('[data-ooo]')) return;
    var form = select('#dlg-share-form');
    if (!form) return;
    select('#dlg-from', form).value = form.getAttribute('data-out-from');
    select('#dlg-until', form).value = form.getAttribute('data-out-until');
    var apps = select('#dlg-apps', form);
    if (apps && apps.tomselect) {
      apps.tomselect.setValue(Array.prototype.map.call(apps.options, function (o) { return o.value; }));
    }
    var reason = select('#dlg-reason', form);
    if (reason && !reason.value) reason.value = 'Out of office';
  });

  document.addEventListener('searchable-select:load', function (e) {
    var picker = e.target;
    var url = picker.getAttribute && picker.getAttribute('data-people-url');
    if (!url) return;
    var done = e.detail.callback;
    fetch(url + '?q=' + encodeURIComponent(e.detail.query), {
      headers: { Accept: 'application/json' },
      credentials: 'same-origin'
    }).then(function (res) {
      return res.ok ? res.json() : [];
    }).then(function (people) {
      done(people.map(function (p) {
        // The picker filters on this text, so everything a person may be typed by is in it.
        // email may be absent (registration leaves it optional) and login often repeats name or email.
        var parts = [p.name];
        [p.firstLast, p.email, p.login].forEach(function (part) {
          if (part && parts.indexOf(part) < 0) parts.push(part);
        });
        return { value: String(p.id), text: parts.join(' · '), name: p.name };
      }));
    }).catch(function () { done(); });
  });
})();

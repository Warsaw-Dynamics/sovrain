// The admin "Delegations" page. Lists, searches, pagers and every change go through htmx; this only
// drives what htmx does not: the mode switch answering at once, the "Allow delegation" labels, the
// selection of pending requests and the protected-group picker.
(function () {
  var policy = document.getElementById('dlg-policy');
  if (!policy) return;
  // The mode the page showed before the click that is being saved, to go back to when the save fails.
  var previousMode = null;
  var saving = false;

  function modeButtons() {
    return policy.querySelectorAll('[data-mode]');
  }
  function currentMode() {
    var on = policy.querySelector('[data-mode][aria-pressed="true"]');
    return on ? on.getAttribute('data-mode') : null;
  }

  // The pending card shows while requests are the way in, or while some are still waiting. It stays while
  // something is typed in its search box, so the text can be cleared when nothing matches.
  function syncPending() {
    var card = document.getElementById('dlg-pending-card');
    var count = document.getElementById('dlg-pending-count');
    var search = document.getElementById('dlg-pending-q');
    if (!card) return;
    var waiting = count ? parseInt(count.textContent, 10) > 0 : false;
    var searching = search ? search.value.trim() !== '' : false;
    card.hidden = !(currentMode() === 'USER_WITH_APPROVAL' || waiting || searching);
  }

  function dim(element, on) {
    if (element) element.classList.toggle('dlg-dim', on);
  }

  // What the mode changes on the page, applied before the server answers and undone if it refuses.
  function applyMode(mode) {
    var hint = '';
    modeButtons().forEach(function (b) {
      var on = b.getAttribute('data-mode') === mode;
      b.setAttribute('aria-pressed', String(on));
      if (on) hint = b.getAttribute('data-hint');
    });
    var off = mode === 'OFF';
    var hintBox = policy.querySelector('[data-mode-hint]');
    if (hintBox) hintBox.textContent = hint;
    var alert = document.querySelector('[data-off-alert]');
    if (alert) alert.hidden = !off;
    dim(document.getElementById('dlg-apps-card'), off);
    policy.querySelectorAll('.dlg-policy-opts').forEach(function (opts) { dim(opts, off); });
    var create = document.querySelector('[data-new]');
    if (create) create.disabled = off;
    syncPending();
  }

  // The pressed mode is already the mode, and a save in flight must not be overtaken: neither click may
  // reach htmx, so this runs on the way down, before htmx's own listener on the button.
  document.addEventListener('click', function (e) {
    var button = e.target.closest && e.target.closest('[data-mode]');
    if (button && (saving || button.getAttribute('aria-pressed') === 'true')) {
      e.stopPropagation();
      e.preventDefault();
    }
  }, true);

  // Applied when the request really goes out: htmx skips a click with Ctrl, Cmd or Shift, and then no
  // htmx:finally:request would ever clear the saving flag or put the page back.
  document.addEventListener('htmx:before:request', function (evt) {
    var src = evt.detail && evt.detail.ctx && evt.detail.ctx.sourceElement;
    var button = src && src.closest && src.closest('[data-mode]');
    if (!button) return;
    previousMode = currentMode();
    saving = true;
    applyMode(button.getAttribute('data-mode'));
  });

  document.addEventListener('click', function (e) {
    if (e.target.closest('[data-add-group]')) {
      var draft = document.querySelector('[data-draft]');
      if (!draft) return;
      draft.hidden = false;
      e.target.closest('[data-add-group]').disabled = true;
      var picker = draft.querySelector('select');
      if (picker && picker.tomselect) picker.tomselect.focus();
      return;
    }
    if (e.target.closest('[data-rm-draft]')) {
      var row = document.querySelector('[data-draft]');
      var picker2 = row && row.querySelector('select');
      if (picker2 && picker2.tomselect) picker2.tomselect.clear(true);
      if (row) row.hidden = true;
      var add = document.querySelector('[data-add-group]');
      if (add) add.disabled = false;
    }
  });

  // A save refused for the max duration leaves its message under that field: bring the field into view
  // when the click that was refused is somewhere else, so the snap back is not a silent one.
  function showMaxError() {
    var message = document.querySelector('#dlg-max-error');
    var field = document.getElementById('dlg-max');
    if (!message || !field || message.hidden) return;
    field.scrollIntoView({ block: 'center' });
    field.focus();
  }

  // A refused save puts the page back as it was. No answer at all counts as refused.
  document.addEventListener('htmx:finally:request', function (evt) {
    var ctx = evt.detail && evt.detail.ctx;
    var src = ctx && ctx.sourceElement;
    if (!src || !src.closest) return;
    var res = ctx.response;
    var failed = !res || res.status >= 400;
    var modeButton = src.closest('[data-mode]');
    if (modeButton) {
      var back = failed ? previousMode : null;
      previousMode = null;
      saving = false;
      if (back) applyMode(back);
      if (failed) showMaxError();
      return;
    }
    var policySwitch = src.matches && src.matches('#dlg-policy-form input[type="checkbox"]') ? src : null;
    if (policySwitch && failed) {
      policySwitch.checked = !policySwitch.checked;
      showMaxError();
      return;
    }
    var toggle = src.matches && src.matches('[data-app-toggle]') ? src : src.querySelector('[data-app-toggle]');
    if (toggle && failed) {
      toggle.checked = !toggle.checked;
      setState(toggle);
    }
  });

  function setState(toggle) {
    var label = toggle.closest('label');
    var state = label && label.querySelector('[data-app-state]');
    if (state) state.textContent = toggle.checked ? 'On' : 'Off';
  }
  document.addEventListener('change', function (e) {
    var toggle = e.target.closest && e.target.closest('[data-app-toggle]');
    if (toggle) setState(toggle);
  });

  function ticked() {
    return document.querySelectorAll('#dlg-pending-region [data-sel]:checked');
  }
  // Ticks of rows on other pages are kept as hidden fields by the server; they count too.
  function kept() {
    return document.querySelectorAll('#dlg-pending-region [data-sel-kept]');
  }
  function renderSelection() {
    var n = ticked().length + kept().length;
    var count = document.querySelector('[data-sel-count]');
    if (count) count.textContent = n + ' selected';
    document.querySelectorAll('[data-bulk]').forEach(function (b) { b.disabled = n === 0; });
    var all = document.querySelector('[data-sel-all]');
    var boxes = document.querySelectorAll('#dlg-pending-region [data-sel]');
    // The header box speaks for this page only; the counter and the bulk buttons count every page.
    if (all) all.checked = boxes.length > 0 && ticked().length === boxes.length;
  }
  document.addEventListener('change', function (e) {
    if (e.target.matches && e.target.matches('[data-sel-all]')) {
      document.querySelectorAll('#dlg-pending-region [data-sel]').forEach(function (b) { b.checked = e.target.checked; });
      renderSelection();
    } else if (e.target.matches && e.target.matches('[data-sel]')) {
      renderSelection();
    }
  });
  document.addEventListener('htmx:after:swap', function () {
    renderSelection();
    syncPending();
  });

  document.addEventListener('searchable-select:load', function (e) {
    var picker = e.target;
    var url = picker.getAttribute && picker.getAttribute('data-groups-url');
    if (!url) return;
    var done = e.detail.callback;
    fetch(url + '?q=' + encodeURIComponent(e.detail.query), {
      headers: { Accept: 'application/json' },
      credentials: 'same-origin'
    }).then(function (res) {
      return res.ok ? res.json() : [];
    }).then(function (groups) {
      done(groups.map(function (g) {
        return { value: String(g.id), text: g.name + ' · ' + g.memberCount + ' members', name: g.name,
                 liveShares: g.liveShareCount };
      }));
    }).catch(function () { done(); });
  });

  // Protecting a group ends what its members shared. The question is set on the way down, before htmx's
  // listener on the form reads hx-confirm; with nothing to end it saves at once.
  document.addEventListener('change', function (e) {
    var picker = e.target;
    if (!picker.matches || !picker.matches('#dlg-protected-region select[name="group"]')) return;
    var form = picker.closest('form');
    var picked = picker.tomselect && picker.tomselect.options[picker.value];
    var shares = picked ? picked.liveShares : 0;
    if (shares > 0) {
      form.setAttribute('hx-confirm', 'Protect ' + picked.name + '? ' + shares
        + (shares === 1 ? ' share' : ' shares') + ' of its members end now, and both sides get an email.');
    } else {
      form.removeAttribute('hx-confirm');
    }
  }, true);

  applyMode(currentMode());
  renderSelection();
})();

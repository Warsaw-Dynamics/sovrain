// Bulk invite form (admin/invite-form.jte). Every list refresh swaps the whole panel with the values that were
// posted, so while one is in flight the form is inert: nothing typed meanwhile is lost in the swap, and Invite
// cannot be clicked into a race with the refresh. Focus then goes back to the field it was in, found by id.
(function () {
  function panelOf(evt) {
    var src = (evt.detail.ctx && evt.detail.ctx.sourceElement) || evt.target;
    return src && src.closest ? src.closest('#invite-panel') : null;
  }

  function lock(panel) {
    // Runs a task later: the Tab that fired "change" has moved focus by now, so that is the field to return to.
    if (!panel.isConnected || !panel._pending) return;
    var active = document.activeElement;
    if (active && active.id && panel.contains(active)) {
      panel._focus = { id: active.id, name: active.name, position: position(panel, active), rows: rowCount(panel) };
    }
    var form = panel.querySelector('form');
    if (form) form.inert = true;
  }

  function rowCount(panel) {
    return panel.querySelectorAll('input[name="entry"]').length;
  }

  function position(panel, field) {
    return field.name ? Array.prototype.indexOf.call(panel.querySelectorAll('[name="' + field.name + '"]'), field) : -1;
  }

  // By id first. An edited address changes its row's id, so with as many rows as before the same position is
  // the same row; when rows were removed or merged it may not be, and focus is left alone.
  function restoreFocus(focus) {
    if (!focus) return;
    var field = document.getElementById(focus.id);
    var panel = document.getElementById('invite-panel');
    if (!field && panel && focus.position >= 0 && rowCount(panel) === focus.rows) {
      field = panel.querySelectorAll('[name="' + focus.name + '"]')[focus.position];
    }
    if (!field) return;
    field.focus();
    if (typeof field.value === 'string' && field.setSelectionRange) {
      try { field.setSelectionRange(field.value.length, field.value.length); } catch (e) {}
    }
  }

  document.addEventListener('htmx:before:request', function (evt) {
    var panel = panelOf(evt);
    if (!panel) return;
    evt.detail.ctx._invitePanel = panel;
    panel._pending = (panel._pending || 0) + 1;
    panel.setAttribute('data-busy', '');
    setTimeout(function () { lock(panel); }, 0);
  });

  document.addEventListener('htmx:finally:request', function (evt) {
    // The source may be detached by the swap, so use the panel resolved in before:request.
    var panel = evt.detail.ctx && evt.detail.ctx._invitePanel;
    if (!panel) return;
    panel._pending = Math.max(0, (panel._pending || 1) - 1);
    if (panel._pending) return;
    var form = panel.querySelector('form');
    if (form) form.inert = false;
    panel.removeAttribute('data-busy');
    var focus = panel._focus;
    panel._focus = null;
    restoreFocus(focus);
  });
})();

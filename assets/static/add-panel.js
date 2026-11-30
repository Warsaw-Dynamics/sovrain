// Collapsed add-panel behavior: toggle open/closed, and show a saving
// overlay while the panel's Add request is in flight. Works with the
// add-panel.jte component; delegated so htmx swaps need no re-init.
(function () {
  function panelOf(el) {
    return el && el.closest ? el.closest('[data-add-panel]') : null;
  }

  // The bar button keeps its "+ Add …" label while open: relabelling it to Cancel put a second
  // Cancel on screen next to the form's own one.
  function setOpen(panel, open) {
    var body = panel.querySelector('.add-panel-body');
    body.hidden = !open;
    panel.classList.toggle('is-open', open);
    if (open) {
      var first = body.querySelector('input, select, textarea');
      if (first) first.focus();
    } else {
      var form = body.querySelector('form');
      if (form) form.reset();
    }
  }

  document.addEventListener('click', function (e) {
    var t = e.target.closest ? e.target.closest('[data-add-toggle]') : null;
    if (!t) return;
    var panel = panelOf(t);
    if (panel) setOpen(panel, !panel.classList.contains('is-open'));
  });

  document.addEventListener('htmx:before:request', function (evt) {
    var src = (evt.detail.ctx && evt.detail.ctx.sourceElement) || evt.target;
    var panel = panelOf(src);
    if (panel && src.closest('.add-panel-actions')) panel.classList.add('is-loading');
  });

  document.addEventListener('htmx:finally:request', function (evt) {
    var src = (evt.detail.ctx && evt.detail.ctx.sourceElement) || evt.target;
    var panel = panelOf(src);
    if (panel) panel.classList.remove('is-loading');
  });
})();

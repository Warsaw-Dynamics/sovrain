// Account chooser: filters a long list, names the owner in the footer note and shows that Continue was pressed.
(function () {
  var root = document.querySelector('[data-dlg-choose]');
  if (!root) return;

  // The own row carries no owner name and sends no email, so the sentence only shows for a shared row.
  var note = root.querySelector('[data-dlg-owner-note]');
  var line = root.querySelector('[data-dlg-owner-line]');
  function updateNote() {
    if (!note) return;
    var picked = root.querySelector('input[name="choice"]:checked');
    var first = picked ? picked.getAttribute('data-dlg-first') : null;
    line.hidden = !first;
    if (first) note.textContent = first;
  }
  root.addEventListener('change', updateNote);
  updateNote();

  // A long list scrolls inside its box: bring a preselected row (the link's "or as <name>") into view.
  var preselected = root.querySelector('input[name="choice"]:checked');
  var box = preselected && preselected.closest('.dlg-choices-scroll');
  if (box) {
    var row = preselected.closest('li');
    box.scrollTop += row.getBoundingClientRect().top - box.getBoundingClientRect().top
        - (box.clientHeight - row.offsetHeight) / 2;
  }

  // Continue answers with a redirect, which can take a moment: show it and take a second press.
  var form = root.querySelector('form');
  var submit = form && form.querySelector('button[type="submit"]');
  var sending = false;
  function idle() {
    sending = false;
    if (!submit) return;
    submit.classList.remove('htmx-request');
    submit.removeAttribute('aria-busy');
  }
  if (form && submit) {
    form.addEventListener('submit', function (e) {
      if (sending) {
        e.preventDefault();
        return;
      }
      sending = true;
      submit.classList.add('htmx-request');
      submit.setAttribute('aria-busy', 'true');
    });
    // The back button restores this page from memory, still showing the busy button.
    window.addEventListener('pageshow', function (e) {
      if (e.persisted) idle();
    });
  }

  // Letters are compared without case, accents and the stroke of l with a stroke, so "lukasz" finds "Łukasz".
  function fold(text) {
    return String(text).toLowerCase().replace(/\u0142/g, 'l').normalize('NFD').replace(/[\u0300-\u036f]/g, '');
  }

  var filter = root.querySelector('[data-dlg-filter]');
  if (!filter) return;
  var noMatch = root.querySelector('[data-dlg-no-match]');
  filter.addEventListener('input', function () {
    var terms = fold(filter.value.trim()).split(/\s+/).filter(Boolean);
    var shown = 0;
    root.querySelectorAll('[data-dlg-choices] > li').forEach(function (li) {
      var key = fold(li.getAttribute('data-dlg-q') || '');
      var hit = terms.every(function (t) { return key.indexOf(t) >= 0; });
      li.hidden = !hit;
      if (hit) shown++;
    });
    noMatch.hidden = shown > 0;
    keepPickVisible();
  });

  // A hidden row is never posted: its check goes away, and Continue then needs an explicit pick (the
  // server answers a missing choice with its own message, as when nothing was picked at all).
  function keepPickVisible() {
    var picked = root.querySelector('input[name="choice"]:checked');
    var li = picked && picked.closest('li');
    if (!li || !li.hidden) return;
    picked.checked = false;
    updateNote();
  }

  // Enter in the filter narrows nothing and must not sign in.
  filter.addEventListener('keydown', function (e) {
    if (e.key === 'Enter') e.preventDefault();
  });
})();

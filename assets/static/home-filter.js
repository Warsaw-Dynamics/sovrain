// Home page app filter: "/" focuses it, Enter opens the first visible tile, Esc clears.
(function () {
  var input = document.querySelector('[data-filter]');
  var list = document.querySelector('[data-apps]');
  if (!input || !list) {
    return;
  }
  var noMatch = document.querySelector('[data-nomatch]');
  var noMatchQuery = document.querySelector('[data-nomatch-q]');

  function apply() {
    var q = input.value.trim().toLowerCase();
    var shown = 0;
    list.querySelectorAll('li').forEach(function (li) {
      var hit = li.dataset.name.indexOf(q) >= 0;
      li.hidden = !hit;
      shown += hit ? 1 : 0;
    });
    noMatch.hidden = q === '' || shown > 0;
    noMatchQuery.textContent = q;
  }

  input.addEventListener('input', apply);
  input.addEventListener('keydown', function (e) {
    if (e.key === 'Escape') {
      input.value = '';
      apply();
      input.blur();
    }
    if (e.key === 'Enter') {
      var first = list.querySelector('li:not([hidden]) .home-tile');
      if (first) {
        first.click();
      }
    }
  });
  document.addEventListener('keydown', function (e) {
    var typing = /INPUT|TEXTAREA|SELECT/.test(document.activeElement.tagName);
    if (e.key === '/' && !typing) {
      e.preventDefault();
      input.focus();
    }
  });
})();

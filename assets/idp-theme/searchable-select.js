// Turns every <select class="js-searchable"> into a searchable TomSelect widget, and every other
// single <select class="form-select"> into a plain pick list in the same
// panel, so all dropdowns open alike; data-native keeps the browser's own list. A page that does
// not load TomSelect keeps plain selects. Selects added later (htmx swaps, rows cloned from a
// <template>) are picked up by a DOM observer; code that needs the widget at once, e.g. to focus
// it, calls window.initSearchableSelects() itself. Attributes of searchable selects:
//   data-create          anything typed may be picked, not only the listed options
//   data-create-prefix   a typed value is submitted as prefix + text, told apart from listed values
//   data-create-label    the "create" row's text, {0} standing for what was typed
//   data-empty-option    the option with value "" is a real choice, not a placeholder
//   data-remote="N"      from N typed characters on, searches are asked of the page through a
//                        bubbling searchable-select:load event, detail {query, callback}
//   data-no-results      what an empty result says; read each time, so the page may change it
(function () {
  // TomSelect always drops downwards, so a picker low on the page opens its list off-screen.
  var DROPDOWN_HEIGHT = 200;

  function flipWhenBelowTheFold(picker) {
    var wrapper = picker.wrapper;
    var box = wrapper.querySelector('.ts-control').getBoundingClientRect();
    var below = window.innerHeight - box.bottom;
    wrapper.classList.toggle('ts-drop-up', below < DROPDOWN_HEIGHT && box.top > below);
  }

  // An option may be labelled with more than its name (two SP groups can share one), so the name
  // it carries decides what counts as already offered.
  function exactMatch(picker, input) {
    var wanted = input.trim().toLowerCase();
    return Object.values(picker.options).find(function (o) {
      return o.value !== '' && String(o.name === undefined ? o.text : o.name).trim().toLowerCase() === wanted;
    });
  }

  function renderers(select) {
    var render = {};
    var createLabel = select.getAttribute('data-create-label');
    if (createLabel) {
      render.option_create = function (data, escape) {
        return '<div class="create">' + escape(createLabel).split('{0}').join('"' + escape(data.input) + '"') + '</div>';
      };
    }
    if (select.hasAttribute('data-no-results') || select.hasAttribute('data-remote')) {
      render.no_results = function (data, escape) {
        return '<div class="no-results">' + escape(select.getAttribute('data-no-results') || 'No results found') + '</div>';
      };
    }
    return render;
  }

  function remoteSettings(select) {
    if (!select.hasAttribute('data-remote')) {
      return {};
    }
    var minLength = Number(select.getAttribute('data-remote')) || 1;
    return {
      shouldLoad: function (query) { return query.length >= minLength; },
      load: function (query, callback) {
        select.dispatchEvent(new CustomEvent('searchable-select:load', {
          bubbles: true, detail: { query: query, callback: callback }
        }));
      }
    };
  }

  var PLAIN = 'select.form-select:not(.js-searchable):not([multiple]):not([data-native])';

  // No search box: the control itself takes focus and reads as a select. An empty value is a
  // real option here (e.g. "None"), not a placeholder.
  function initPlain(select) {
    var picker = new TomSelect(select, {
      controlInput: null,
      wrapperClass: 'ts-wrapper no-search',
      allowEmptyOption: true,
      maxOptions: null
    });
    picker.on('dropdown_open', function () { flipWhenBelowTheFold(picker); });
    return picker;
  }

  function initSearchable(select) {
    var createPrefix = select.getAttribute('data-create-prefix');
    var picker = new TomSelect(select, Object.assign({
      maxOptions: 1000,
      placeholder: select.getAttribute('data-placeholder') || 'Search…',
      create: createPrefix
        ? function (input, callback) { callback({ value: createPrefix + input, text: input }); }
        : select.hasAttribute('data-create'),
      // While a search is in flight the options say nothing about the typed text, so offering
      // "create" could duplicate something the search is about to return.
      createFilter: function (input) { return !this.loading && exactMatch(this, input) === undefined; },
      allowEmptyOption: select.hasAttribute('data-empty-option'),
      render: renderers(select)
    }, remoteSettings(select)));
    picker.on('dropdown_open', function () { flipWhenBelowTheFold(picker); });
    return picker;
  }

  // The widget mirrors the select at creation only; scripts that later toggle select.disabled
  // (directly, not through the widget) are followed here. A disabled <fieldset> does not set
  // select.disabled, so it locks the widget instead: lock() leaves the select's own flag alone,
  // and the fieldset coming back on unlocks it.
  function followDisabled(select, picker) {
    function sync() {
      // disable()/enable() write select.disabled themselves; act on real changes only, or loop.
      if (select.disabled !== picker.isDisabled) {
        if (select.disabled) picker.disable(); else picker.enable();
      }
      var fieldsetOff = !select.disabled && select.matches(':disabled');
      if (fieldsetOff !== picker.isLocked) {
        if (fieldsetOff) picker.lock(); else picker.unlock();
      }
    }
    var observer = new MutationObserver(sync);
    observer.observe(select, { attributes: true, attributeFilter: ['disabled'] });
    var fieldset = select.closest('fieldset');
    if (fieldset) observer.observe(fieldset, { attributes: true, attributeFilter: ['disabled'] });
    sync();
  }

  // TomSelect opens the list on focus, and a click on an open list closes it: a list opened by a
  // script's focus shut on the user's first click. focus() runs its onFocus on a zero timeout, so
  // the setting comes back on a timeout queued after that one.
  function focusClosed(picker) {
    var openOnFocus = picker.settings.openOnFocus;
    picker.settings.openOnFocus = false;
    picker.focus();
    setTimeout(function () { picker.settings.openOnFocus = openOnFocus; });
  }

  // A scrolling box (theme.css: .table-responsive, .card-body-flush) cuts an open pick list or row
  // menu off at its edge. Where CSS anchor positioning works, theme.css lays such a popup out
  // against the window. Elsewhere this does the same by hand, so the box keeps its horizontal
  // scroll: the popup is fixed under (or above) its trigger, follows it every frame while open (a
  // scroll, a resize, or content shown above it by a late response all move the trigger), and hides
  // while the trigger is scrolled out of its box.
  var SCROLLER = '.table-responsive, .card-body-flush';
  var ANCHORED = window.CSS && CSS.supports('anchor-name: --a') && CSS.supports('anchor-scope: all');
  var FLOAT_PROPS = ['position', 'top', 'bottom', 'left', 'right', 'width', 'min-width', 'visibility'];
  var floating = new Map();
  var following = false;
  // theme.css drops its own fallback (the box letting go of its scroll) on pages marked so.
  if (!ANCHORED) document.documentElement.setAttribute('data-floating-popups', '');

  function place(popup, trigger) {
    var box = trigger.getBoundingClientRect();
    var scroller = trigger.closest(SCROLLER).getBoundingClientRect();
    var up = popup.classList.contains('ts-dropdown') && popup.parentElement.classList.contains('ts-drop-up');
    var end = popup.classList.contains('dropdown-menu-end');
    var s = popup.style;
    s.position = 'fixed';
    s.top = up ? 'auto' : box.bottom + 'px';
    s.bottom = up ? (document.documentElement.clientHeight - box.top) + 'px' : 'auto';
    s.left = end ? 'auto' : box.left + 'px';
    s.right = end ? (document.documentElement.clientWidth - box.right) + 'px' : 'auto';
    // A plain pick list grows to its longest option; its 100% floor would be the window's width once fixed.
    if (popup.matches('.no-search > .ts-dropdown')) s.minWidth = box.width + 'px';
    else if (popup.classList.contains('ts-dropdown')) s.width = box.width + 'px';
    var outside = box.right <= scroller.left || box.left >= scroller.right || box.bottom <= scroller.top || box.top >= scroller.bottom;
    s.visibility = outside ? 'hidden' : '';
  }

  function float(popup, trigger) {
    if (ANCHORED || !trigger.closest(SCROLLER)) return;
    floating.set(popup, trigger);
    place(popup, trigger);
    if (!following) { following = true; requestAnimationFrame(followFloating); }
  }

  function land(popup) {
    if (!floating.delete(popup)) return;
    FLOAT_PROPS.forEach(function (p) { popup.style.removeProperty(p); });
  }

  function followFloating() {
    floating.forEach(function (trigger, popup) {
      // A hidden tab keeps the trigger in the page but with no box; following it would never stop.
      if (trigger.isConnected && trigger.getClientRects().length > 0 && trigger.closest(SCROLLER)) place(popup, trigger); else land(popup);
    });
    following = floating.size > 0;
    if (following) requestAnimationFrame(followFloating);
  }

  function floatWhenClipped(picker) {
    picker.on('dropdown_open', function () { float(picker.dropdown, picker.control); });
    picker.on('dropdown_close', function () { land(picker.dropdown); });
  }

  // <details class="dropdown"> row menus; toggle does not bubble, hence the capture.
  document.addEventListener('toggle', function (e) {
    var details = e.target;
    var menu = details.matches && details.matches('details.dropdown') && details.querySelector(':scope > .dropdown-menu');
    if (!menu) return;
    if (details.open) float(menu, details.querySelector(':scope > summary')); else land(menu);
  }, true);

  function enhance(select, create) {
    if (select.tomselect) {
      return;
    }
    // TomSelect moves the picked <option> to the end of the select, so form.reset() without a
    // default would land on whichever option is first by then: a different one after every reset.
    if (select.type === 'select-one' && select.selectedIndex >= 0) {
      select.options[select.selectedIndex].defaultSelected = true;
    }
    var picker = create(select);
    // Inline sizing on the select (width: auto, flex) belongs to the visible widget now.
    if (select.getAttribute('style')) {
      picker.wrapper.style.cssText += ';' + select.getAttribute('style');
    }
    followDisabled(select, picker);
    floatWhenClipped(picker);
    // Scripts focus the select itself (e.g. an add panel opening on its first field).
    select.addEventListener('focus', function () { focusClosed(picker); });
  }

  function init() {
    if (typeof TomSelect === 'undefined') {
      return;
    }
    document.querySelectorAll('select.js-searchable').forEach(function (select) { enhance(select, initSearchable); });
    document.querySelectorAll(PLAIN).forEach(function (select) { enhance(select, initPlain); });
  }

  window.initSearchableSelects = init;

  // form.reset() puts the select back on its default option but the widget keeps showing the
  // old pick, so a later submit would send a value nobody sees. The reset event fires before the
  // reset itself, hence the deferred re-read; silent, so no change event (and no save) fires.
  document.addEventListener('reset', function (e) {
    var form = e.target;
    setTimeout(function () {
      form.querySelectorAll('select').forEach(function (select) {
        if (select.tomselect) select.tomselect.setValue(select.value, true);
      });
    });
  });

  // Rows cloned from templates and other script-built markup never fire an htmx event.
  var pending = false;
  new MutationObserver(function (records) {
    if (pending) return;
    var added = records.some(function (r) {
      return Array.prototype.some.call(r.addedNodes, function (n) {
        return n.nodeType === 1 && (n.matches('select') || n.querySelector('select'));
      });
    });
    if (!added) return;
    pending = true;
    requestAnimationFrame(function () { pending = false; init(); });
  }).observe(document.documentElement, { childList: true, subtree: true });

  if (document.readyState === 'loading') {
    // TomSelect is a deferred script, and DOMContentLoaded fires after those.
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
  document.addEventListener('htmx:after:swap', init);
})();

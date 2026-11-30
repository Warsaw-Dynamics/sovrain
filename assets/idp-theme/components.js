/* The behaviour behind Bootstrap's data attributes, for pages that wear theme.css without Bootstrap's own
   script: dropdowns, tabs (tab, pill and list), collapses, modals and dismiss buttons. The markup is
   Bootstrap's (data-bs-toggle, data-bs-target, data-bs-dismiss), the events carry Bootstrap's names
   (show.bs.tab, shown.bs.tab, hidden.bs.modal...), and window.bootstrap offers getOrCreateInstance(el)
   with show(), hide() and toggle() for Tab, Collapse, Modal and Dropdown. Dropdown menus open straight
   below their trigger; there is no Popper. Tooltips and popovers are not covered: use a title. */
(function () {
  function fire(el, name, related) {
    var event = new CustomEvent(name, { bubbles: true, cancelable: true });
    if (related) event.relatedTarget = related;
    el.dispatchEvent(event);
    return !event.defaultPrevented;
  }

  function targetOf(trigger) {
    var selector = trigger.getAttribute('data-bs-target') || trigger.getAttribute('href');
    if (!selector || selector.charAt(0) !== '#' || selector.length < 2) return null;
    try { return document.querySelector(selector); } catch (e) { return null; }
  }

  /* --- Dropdown --- */
  function dropdownMenu(toggle) {
    var parent = toggle.closest('.dropdown, .dropup, .dropstart, .dropend, .btn-group') || toggle.parentElement;
    return parent.querySelector(':scope > .dropdown-menu');
  }

  function setDropdown(toggle, open) {
    var menu = dropdownMenu(toggle);
    if (!menu || menu.classList.contains('show') === open) return;
    if (!fire(toggle, open ? 'show.bs.dropdown' : 'hide.bs.dropdown')) return;
    menu.classList.toggle('show', open);
    toggle.classList.toggle('show', open);
    toggle.parentElement.classList.toggle('show', open);
    toggle.setAttribute('aria-expanded', String(open));
    fire(toggle, open ? 'shown.bs.dropdown' : 'hidden.bs.dropdown');
  }

  function closeDropdowns(except) {
    document.querySelectorAll('[data-bs-toggle="dropdown"].show').forEach(function (toggle) {
      if (toggle !== except) setDropdown(toggle, false);
    });
    document.querySelectorAll('details.dropdown[open], details.account-menu[open]').forEach(function (details) {
      if (!details.contains(except)) details.removeAttribute('open');
    });
  }

  /* --- Tab --- */
  function showTab(trigger) {
    if (trigger.classList.contains('active') || trigger.classList.contains('disabled')) return;
    var list = trigger.closest('.nav, .list-group, [role="tablist"]');
    var previous = list && list.querySelector('[data-bs-toggle="tab"].active, [data-bs-toggle="pill"].active, [data-bs-toggle="list"].active');
    if (!fire(trigger, 'show.bs.tab', previous)) return;
    if (previous) {
      previous.classList.remove('active');
      previous.setAttribute('aria-selected', 'false');
      var previousPane = targetOf(previous);
      if (previousPane) previousPane.classList.remove('active', 'show');
      fire(previous, 'hidden.bs.tab', trigger);
    }
    trigger.classList.add('active');
    trigger.setAttribute('aria-selected', 'true');
    var pane = targetOf(trigger);
    if (pane) pane.classList.add('active', 'show');
    fire(trigger, 'shown.bs.tab', previous);
  }

  /* --- Collapse --- */
  function setCollapse(target, open) {
    if (target.classList.contains('show') === open) return;
    if (!fire(target, open ? 'show.bs.collapse' : 'hide.bs.collapse')) return;
    target.classList.toggle('show', open);
    document.querySelectorAll('[data-bs-toggle="collapse"]').forEach(function (trigger) {
      if (targetOf(trigger) !== target) return;
      trigger.classList.toggle('collapsed', !open);
      trigger.setAttribute('aria-expanded', String(open));
    });
    fire(target, open ? 'shown.bs.collapse' : 'hidden.bs.collapse');
  }

  /* --- Modal --- */
  var backdrop = null;

  function setModal(modal, open) {
    if (modal.tagName === 'DIALOG') {
      if (open && !modal.open) modal.showModal();
      if (!open && modal.open) modal.close();
      return;
    }
    if (modal.classList.contains('show') === open) return;
    if (!fire(modal, open ? 'show.bs.modal' : 'hide.bs.modal')) return;
    modal.style.display = open ? 'block' : 'none';
    modal.classList.toggle('show', open);
    modal.setAttribute('aria-modal', String(open));
    modal.toggleAttribute('aria-hidden', !open);
    document.body.classList.toggle('modal-open', open);
    if (open) {
      backdrop = document.createElement('div');
      backdrop.className = 'modal-backdrop fade show';
      document.body.appendChild(backdrop);
      var focus = modal.querySelector('[autofocus]') || modal;
      focus.focus();
    } else if (backdrop) {
      backdrop.remove();
      backdrop = null;
    }
    fire(modal, open ? 'shown.bs.modal' : 'hidden.bs.modal');
  }

  /* --- Clicks and keys --- */
  document.addEventListener('click', function (e) {
    var trigger = e.target.closest('[data-bs-toggle]');
    var kind = trigger && trigger.getAttribute('data-bs-toggle');
    if (kind === 'dropdown') {
      e.preventDefault();
      closeDropdowns(trigger);
      setDropdown(trigger, !dropdownMenu(trigger).classList.contains('show'));
      return;
    }
    if (kind === 'tab' || kind === 'pill' || kind === 'list') {
      e.preventDefault();
      showTab(trigger);
      return;
    }
    if (kind === 'collapse') {
      e.preventDefault();
      var target = targetOf(trigger);
      if (target) setCollapse(target, !target.classList.contains('show'));
      return;
    }
    if (kind === 'modal') {
      e.preventDefault();
      var modal = targetOf(trigger);
      if (modal) setModal(modal, true);
      return;
    }
    var dismiss = e.target.closest('[data-bs-dismiss]');
    if (dismiss) {
      var what = dismiss.getAttribute('data-bs-dismiss');
      var owner = dismiss.closest('.' + what);
      if (what === 'modal' && owner) setModal(owner, false);
      if (what === 'alert' && owner && fire(owner, 'close.bs.alert')) owner.remove();
      if (what === 'toast' && owner) owner.classList.remove('show');
      return;
    }
    if (e.target.classList && e.target.classList.contains('modal') && e.target.classList.contains('show')
        && e.target.getAttribute('data-bs-backdrop') !== 'static') {
      setModal(e.target, false);
      return;
    }
    if (!e.target.closest('.dropdown-menu')) closeDropdowns(null);
  });

  document.addEventListener('keydown', function (e) {
    if (e.key !== 'Escape') return;
    closeDropdowns(null);
    var open = document.querySelector('.modal.show:not([data-bs-keyboard="false"])');
    if (open) setModal(open, false);
  });

  /* --- The script API --- */
  function api(apply) {
    return {
      getOrCreateInstance: function (el) {
        return {
          show: function () { apply(el, true); },
          hide: function () { apply(el, false); },
          toggle: function () { apply(el, null); }
        };
      }
    };
  }

  window.bootstrap = window.bootstrap || {
    Tab: api(function (el) { showTab(el); }),
    Collapse: api(function (el, open) { setCollapse(el, open === null ? !el.classList.contains('show') : open); }),
    Modal: api(function (el, open) { setModal(el, open === null ? !el.classList.contains('show') : open); }),
    Dropdown: api(function (el, open) { setDropdown(el, open === null ? !dropdownMenu(el).classList.contains('show') : open); })
  };
})();

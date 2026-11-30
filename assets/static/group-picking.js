// Group picking for large orgs; every list is searched on the server, never loaded whole.
// User page ([data-user-groups]): a group search (/admin/groups/search) feeding the Add button,
// and a chip list that collapses past 12 groups and filters as you type.
// Groups list ([data-groups-region]): row checkboxes kept across pages and sorts, "select all
// matching", and a dialog that adds users to, or takes them out of, every selected group.
// Group page ([data-group-members]): Members/Details tabs, the members table with the same selection
// model, Remove selected / Add to another group, and the "Add members" side panel.
// Removing and moving show the SP accounts SCIM would deactivate or delete ([data-scim-impact]).
(function () {
  var COLLAPSED = 12;
  var NAMES_SHOWN = 6;

  // HX-Request makes the server answer errors with the toast header, which errorText reads.
  var JSON_HEADERS = { Accept: 'application/json', 'HX-Request': 'true' };

  function fetchJson(url) {
    return fetch(url, { headers: JSON_HEADERS, credentials: 'same-origin' }).then(jsonOrError);
  }

  // The CSRF header htmx sends with every request, for the JSON posts made here.
  function csrfHeaders() {
    try {
      return JSON.parse(document.body.getAttribute('hx-headers:inherited') || '{}');
    } catch (e) {
      return {};
    }
  }

  function postJson(url, data) {
    return fetch(url, {
      method: 'POST', credentials: 'same-origin', body: new URLSearchParams(data),
      headers: Object.assign({}, JSON_HEADERS, csrfHeaders())
    }).then(jsonOrError);
  }

  function jsonOrError(res) {
    if (!res.ok) throw new Error(errorText(res) || 'The server answered ' + res.status + '.');
    return res.json();
  }

  function errorText(res) {
    try {
      var trigger = res.headers && res.headers.get('HX-Trigger');
      return trigger ? JSON.parse(trigger).showToast.body : null;
    } catch (e) {
      return null;
    }
  }

  function fmt(n) { return Number(n).toLocaleString('en-US'); }

  function plural(n, one, many) { return fmt(n) + ' ' + (n === 1 ? one : many); }

  function members(n) { return plural(n, 'member', 'members'); }

  function esc(text) {
    return String(text == null ? '' : text).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }

  // The SCIM dry run's answer ([{application, accounts, behavior}]): one line per SP that loses accounts.
  function showScimLosses(box, losses) {
    box.replaceChildren();
    losses.forEach(function (loss) {
      var line = document.createElement('div');
      line.textContent = 'In the SCIM scope of ' + loss.application + ': ' + plural(loss.accounts, 'account', 'accounts') +
        ' will be ' + (loss.behavior === 'DELETE' ? 'deleted' : 'deactivated') + '.';
      box.append(line);
    });
    if (losses.some(function (loss) { return loss.behavior === 'DELETE'; })) {
      var note = document.createElement('div');
      note.textContent = 'Deleted accounts lose their data in the app; adding the people back creates new ones.';
      box.append(note);
    }
    box.hidden = losses.length === 0;
  }

  function scimCheckFailed(box, err) {
    box.textContent = 'Could not check SCIM provisioning: ' + err.message;
    box.hidden = false;
  }

  function initials(name) {
    var words = String(name || '?').trim().split(/\s+/);
    return (words.length > 1 ? words[0].charAt(0) + words[1].charAt(0) : words[0].slice(0, 2)).toUpperCase();
  }

  function option(name, desc, meta, escape) {
    return '<div><div class="opt"><span class="opt-main"><span class="opt-name">' + escape(name) + '</span>' +
      (desc ? '<span class="opt-desc">' + escape(desc) + '</span>' : '') + '</span>' +
      '<span class="opt-meta">' + escape(meta) + '</span></div></div>';
  }

  function picker(select, settings) {
    var render = Object.assign({ loading: function () { return '<div class="spinner-border spinner-border-sm"></div>'; } }, settings.render);
    return new TomSelect(select, Object.assign({ maxOptions: 30, plugins: ['remove_button'], loadThrottle: 200 },
      settings, { render: render }));
  }

  // Tom Select over /admin/groups/search; opts.exclude leaves one group out, opts.userId marks the
  // groups that user is in already.
  function groupPicker(select, settings, opts) {
    var query = opts.userId ? '&user=' + encodeURIComponent(opts.userId) : '';
    return picker(select, Object.assign({
      valueField: 'id', labelField: 'name', searchField: ['name'], sortField: [{ field: 'name' }], preload: 'focus',
      load: function (q, callback) {
        fetchJson('/admin/groups/search?q=' + encodeURIComponent(q) + query)
          .then(function (groups) {
            callback(groups
              .filter(function (g) { return String(g.id) !== String(opts.exclude); })
              .map(function (g) { return Object.assign({ disabled: g.member }, g); }));
          })
          .catch(function () { callback(); });
      },
      render: {
        option: function (g, escape) {
          return option(g.name, g.description, g.member ? 'already a member' : plural(g.memberCount, 'member', 'members'), escape);
        },
        item: function (g, escape) { return '<div>' + escape(g.name) + '</div>'; },
        no_results: function () { return '<div class="no-results">No group with that name.</div>'; }
      }
    }, settings));
  }

  // Esc first closes an open picker list; only the next Esc closes the dialog. The list is already
  // shut by the time 'cancel' fires, so it is looked at on the way down.
  function keepOpenWhileListOpen(dialog) {
    var escClosesList = false;
    dialog.addEventListener('keydown', function (e) {
      escClosesList = e.key === 'Escape' && Boolean(dialog.querySelector('.ts-wrapper.dropdown-active'));
    }, true);
    dialog.addEventListener('cancel', function (e) {
      if (escClosesList) e.preventDefault();
      escClosesList = false;
    });
  }

  function linkish(text, onClick) {
    var b = document.createElement('button');
    b.type = 'button';
    b.className = 'linkish';
    b.textContent = text;
    b.addEventListener('click', onClick);
    return b;
  }

  // History restore swaps the body without running page scripts; a reload brings these pages back whole.
  document.addEventListener('htmx:before:history:restore', function (e) {
    if (!document.querySelector('[data-group-members], [data-groups-region]')) return;
    e.preventDefault();
    location.reload();
  });

  // ================= user page =================
  function bindChips(root) {
    var chips = Array.prototype.slice.call(root.querySelectorAll('[data-group-name]'));
    var filter = root.querySelector('[data-group-filter]');
    var more = root.querySelector('[data-group-more]');
    var none = root.querySelector('[data-group-none]');
    var expanded = false;
    function render() {
      var needle = filter.value.trim().toLowerCase();
      var matched = 0;
      chips.forEach(function (chip) {
        var hit = !needle || chip.getAttribute('data-group-name').indexOf(needle) !== -1;
        if (hit) matched++;
        chip.hidden = !hit || (!needle && !expanded && matched > COLLAPSED);
      });
      none.hidden = !needle || matched > 0;
      more.hidden = Boolean(needle) || chips.length <= COLLAPSED;
      more.textContent = expanded ? 'Show fewer' : 'Show all ' + chips.length + ' groups';
    }
    filter.addEventListener('input', render);
    more.addEventListener('click', function () { expanded = !expanded; render(); });
    render();
  }

  function initUserGroups(root) {
    if (root.hasAttribute('data-bound')) return;
    root.setAttribute('data-bound', '');
    var add = root.querySelector('[data-group-add]');
    var label = root.querySelector('[data-group-add-label]');
    var ts = groupPicker(root.querySelector('[data-group-picker]'), {
      onChange: function () {
        var n = ts.items.length;
        add.disabled = n === 0;
        label.textContent = n > 1 ? 'Add to ' + n + ' groups' : 'Add';
      }
    }, { userId: root.getAttribute('data-user-id') });
    bindChips(root);
  }

  // ================= bulk selection =================
  // Row checkboxes kept across pages, "select all N matching" up to the bar's data-max-all, and the
  // bar that counts them; shared by the groups list and the group page. Ids map to the row's data-name.
  function bulkSelection(form, opts) {
    var bar = form.querySelector('[data-bulk-bar]');
    var countEl = form.querySelector('[data-bulk-count]');
    var note = form.querySelector('[data-bulk-note]');
    var maxAll = Number(bar.getAttribute('data-max-all')) || Infinity;
    var selected = new Map();
    var all = false; // every matching row, including pages never shown
    var filterKey = null;

    function region() { return form.querySelector(opts.region); }
    function boxes() { return Array.prototype.slice.call(region().querySelectorAll('[data-bulk-check]')); }
    function matchingTotal() { return Number(region().getAttribute(opts.totalAttr)) || 0; }
    function count() { return all ? matchingTotal() : selected.size; }
    function remember(box) { selected.set(box.value, box.getAttribute('data-name') || ''); }

    function renderNote(pageAll, onPage) {
      var total = matchingTotal();
      note.replaceChildren();
      note.hidden = !all && !(pageAll && total > onPage);
      if (all) {
        note.append('All matching ' + opts.many + ' are selected.');
      } else if (total > maxAll) {
        note.append(fmt(total) + ' match; narrow the search to ' + fmt(maxAll) + ' or fewer to select them all.');
      } else {
        note.append(linkish('Select all ' + fmt(total) + ' matching ' + opts.many, function () { all = true; sync(); }));
      }
    }

    function sync() {
      var r = region();
      if (!r) return;
      if (filterKey !== null && r.getAttribute('data-filter') !== filterKey) {
        selected.clear();
        all = false;
      }
      filterKey = r.getAttribute('data-filter');
      var list = boxes();
      list.forEach(function (b) {
        b.checked = all || selected.has(b.value);
        b.closest('tr').classList.toggle('is-selected', b.checked);
      });
      var checked = list.filter(function (b) { return b.checked; }).length;
      var pageBox = r.querySelector('[data-bulk-page]');
      pageBox.disabled = list.length === 0;
      pageBox.checked = list.length > 0 && checked === list.length;
      pageBox.indeterminate = checked > 0 && checked < list.length;
      var n = count();
      bar.parentElement.classList.toggle('is-bulk', n > 0);
      countEl.textContent = opts.label(n) + ' selected';
      renderNote(pageBox.checked, list.length);
    }

    // Leaving "all matching" by unticking one row keeps the rest of this page, as mail clients do.
    function leaveAll() {
      if (!all) return;
      all = false;
      boxes().forEach(remember);
    }

    function toggle(target) {
      var rows = target.matches('[data-bulk-page]') ? boxes() : [target];
      if (!target.checked) leaveAll();
      rows.forEach(function (b) {
        if (target.checked) remember(b);
        else selected.delete(b.value);
      });
      sync();
    }

    function clear() {
      selected.clear();
      all = false;
      sync();
    }

    // The checkboxes sit inside the filter form, whose htmx trigger listens for change and input;
    // stopped here, a tick never reloads the list.
    ['change', 'input'].forEach(function (type) {
      form.addEventListener(type, function (e) {
        if (!e.target.matches('[data-bulk-check], [data-bulk-page]')) return;
        e.stopPropagation();
        if (type === 'change') toggle(e.target);
      }, true);
    });
    form.querySelector('[data-bulk-clear]').addEventListener('click', clear);
    document.addEventListener('htmx:after:swap', function () { if (region()) sync(); });
    sync();

    return {
      selected: selected,
      count: count,
      clear: clear,
      matchingTotal: matchingTotal,
      isAll: function () { return all; },
      forget: function (id) { selected.delete(String(id)); sync(); }
    };
  }

  // ================= groups list =================
  function userPicker(select, onChange) {
    return picker(select, {
      valueField: 'id', labelField: 'email', searchField: ['email', 'name', 'firstLast', 'login'], sortField: [{ field: 'email' }],
      shouldLoad: function (query) { return query.length >= 2; },
      load: function (query, callback) {
        fetchJson('/admin/users/search?q=' + encodeURIComponent(query))
          .then(function (users) { callback(users); })
          .catch(function () { callback(); });
      },
      render: {
        option: function (u, escape) { return option(u.email, u.name, u.status, escape); },
        item: function (u, escape) { return '<div>' + escape(u.email) + '</div>'; },
        no_results: function () { return '<div class="no-results">No user matches. Invite them first from Users.</div>'; },
        not_loading: function (data) {
          return data.input.length < 2 ? '<div class="no-results">Type at least 2 characters.</div>' : '';
        }
      },
      onChange: onChange
    });
  }

  function initGroupsList(form) {
    var selection = bulkSelection(form, {
      region: '[data-groups-region]', totalAttr: 'data-selectable', many: 'groups',
      label: function (n) { return plural(n, 'group', 'groups'); }
    });
    var dialog = document.querySelector('[data-bulk-dialog]');
    var submit = dialog.querySelector('[data-bulk-submit]');
    var preview = dialog.querySelector('[data-bulk-preview]');
    var scim = dialog.querySelector('[data-scim-impact]');
    var users = null;
    var action = 'add';
    var previewSeq = 0;

    function chip(text, extra) {
      var c = document.createElement('span');
      c.className = 'chip' + (extra || '');
      c.textContent = text;
      return c;
    }

    function fillTarget() {
      var ids = dialog.querySelector('[data-bulk-ids]');
      ids.replaceChildren();
      if (!selection.isAll()) {
        selection.selected.forEach(function (name, id) {
          var input = document.createElement('input');
          input.type = 'hidden';
          input.name = 'group';
          input.value = id;
          ids.appendChild(input);
        });
      }
      var params = new URLSearchParams(location.search);
      dialog.querySelector('[data-bulk-action]').value = action;
      dialog.querySelector('[data-bulk-all]').value = selection.isAll() ? 'true' : 'false';
      dialog.querySelector('[data-bulk-sort]').value = params.get('sort') || '';
      dialog.querySelector('[data-bulk-dir]').value = params.get('dir') || '';
      dialog.querySelector('[data-bulk-page-num]').value = params.get('page') || '1';
    }

    function fillGroups() {
      var box = dialog.querySelector('[data-bulk-groups]');
      box.replaceChildren();
      if (selection.isAll()) {
        box.append(chip('All ' + fmt(selection.matchingTotal()) + ' matching groups'));
        return;
      }
      var names = Array.from(selection.selected.values());
      names.slice(0, NAMES_SHOWN).forEach(function (name) { box.append(chip(name), ' '); });
      if (names.length > NAMES_SHOWN) box.append(chip('+' + (names.length - NAMES_SHOWN) + ' more', ' chip-more'));
    }

    function previewParams() {
      var params = new URLSearchParams(new FormData(dialog.querySelector('#group-bulk-form')));
      new FormData(form).forEach(function (value, key) { if (key === 'q' || key === 'kind') params.append(key, value); });
      return params;
    }

    function updatePreview() {
      var picked = users.items.length;
      submit.disabled = true;
      showScimLosses(scim, []);
      if (picked === 0) {
        previewSeq++;
        preview.textContent = 'Pick users to see what changes.';
        return;
      }
      var seq = ++previewSeq;
      preview.textContent = 'Checking…';
      postJson('/admin/groups/members/preview', previewParams())
        .then(function (counts) {
          if (seq !== previewSeq) return;
          var adding = action === 'add';
          submit.disabled = false;
          showScimLosses(scim, counts.scim || []);
          preview.replaceChildren();
          var strong = document.createElement('strong');
          strong.textContent = fmt(counts.change);
          preview.append(strong, ' ' + (counts.change === 1 ? 'membership' : 'memberships') + ' will be ' +
            (adding ? 'added' : 'removed') +
            (counts.same ? ', ' + fmt(counts.same) + (adding ? (counts.same === 1 ? ' already exists.' : ' already exist.')
              : (counts.same === 1 ? ' does not exist.' : ' do not exist.')) : '.'));
        })
        .catch(function (err) {
          if (seq !== previewSeq) return;
          submit.disabled = false;
          preview.textContent = 'Could not check what changes: ' + err.message;
        });
    }

    function openDialog(chosen) {
      action = chosen;
      var adding = action === 'add';
      dialog.querySelector('[data-bulk-title]').textContent =
        (adding ? 'Add users to ' : 'Remove users from ') + plural(selection.count(), 'group', 'groups');
      dialog.querySelector('[data-bulk-submit-label]').textContent = adding ? 'Add' : 'Remove';
      submit.classList.toggle('btn-primary', adding);
      submit.classList.toggle('btn-danger', !adding);
      fillGroups();
      fillTarget();
      if (users) users.destroy();
      var select = dialog.querySelector('[data-bulk-users]');
      select.replaceChildren();
      users = userPicker(select, function () { fillTarget(); updatePreview(); });
      updatePreview();
      dialog.showModal();
      users.focus();
    }

    function close() {
      if (dialog.open) dialog.close();
    }

    form.querySelectorAll('[data-bulk-open]').forEach(function (b) {
      b.addEventListener('click', function () { openDialog(b.getAttribute('data-bulk-open')); });
    });
    dialog.querySelectorAll('[data-bulk-close]').forEach(function (b) { b.addEventListener('click', close); });
    keepOpenWhileListOpen(dialog);
    submit.addEventListener('htmx:finally:request', function (e) {
      var res = e.detail.ctx && e.detail.ctx.response;
      if (!res) return;
      if (res.status >= 200 && res.status < 400) {
        close();
        selection.clear();
        return;
      }
      // The error toast sits under the modal; say it here as well.
      preview.textContent = errorText(res) || 'The change was not saved.';
    });
  }

  // ================= group page =================
  // Posts to the members region through htmx (toasts, oob counts); answers {ok, message}.
  function changeMembers(url, values) {
    return new Promise(function (resolve) {
      function done(e) {
        var ctx = e.detail && e.detail.ctx;
        if (!ctx || !ctx.request || String(ctx.request.action).indexOf(url) === -1) return;
        document.removeEventListener('htmx:finally:request', done);
        var res = ctx.response;
        var ok = Boolean(res) && res.status >= 200 && res.status < 400;
        resolve({ ok: ok, message: ok ? '' : (res && errorText(res)) || 'The change was not saved.' });
      }
      document.addEventListener('htmx:finally:request', done);
      htmx.ajax('POST', url, { source: '#members-region', target: '#members-region', swap: 'outerHTML', values: values });
    });
  }

  function busy(button, on) {
    button.classList.toggle('htmx-request', on);
    button.disabled = on;
  }

  function initGroupTabs() {
    var tabs = Array.prototype.slice.call(document.querySelectorAll('[data-group-tab]'));
    function show(name) {
      tabs.forEach(function (t) {
        var on = t.getAttribute('data-group-tab') === name;
        t.setAttribute('aria-selected', String(on));
        t.tabIndex = on ? 0 : -1;
      });
      document.querySelectorAll('[data-group-panel]').forEach(function (p) { p.hidden = p.getAttribute('data-group-panel') !== name; });
    }
    tabs.forEach(function (t, i) {
      t.addEventListener('click', function () {
        var name = t.getAttribute('data-group-tab');
        show(name);
        history.replaceState(history.state, '', name === 'details' ? '#details' : location.pathname + location.search);
      });
      t.addEventListener('keydown', function (e) {
        if (e.key !== 'ArrowLeft' && e.key !== 'ArrowRight') return;
        e.preventDefault();
        var next = tabs[(i + (e.key === 'ArrowRight' ? 1 : tabs.length - 1)) % tabs.length];
        next.click();
        next.focus();
      });
    });
    show(location.hash === '#details' ? 'details' : 'members');
  }

  // A saved rename shows at once in the header, the breadcrumb and the dialogs.
  function followRename(form) {
    var input = document.getElementById('g-name');
    if (!input) return;
    input.addEventListener('htmx:finally:request', function (e) {
      var res = e.detail.ctx && e.detail.ctx.response;
      var name = input.value.trim();
      if (!res || res.status >= 400 || !name) return;
      form.setAttribute('data-group-name', name);
      document.querySelectorAll('[data-group-name-text]').forEach(function (el) { el.textContent = name; });
      var avatar = document.querySelector('[data-group-initials]');
      if (avatar) avatar.textContent = initials(name);
    });
  }

  function initGroupMembers(form) {
    if (!form.querySelector('[data-bulk-bar]')) return null;
    var groupId = form.getAttribute('data-group-id');
    var base = '/admin/groups/' + groupId + '/members/';
    var selection = bulkSelection(form, {
      region: '[data-members-region]', totalAttr: 'data-matching', many: 'members', label: members
    });
    function groupName() { return form.getAttribute('data-group-name'); }
    function currentPage() { return new URLSearchParams(location.search).get('page') || '1'; }
    function picked() {
      if (selection.isAll()) return { all: 'true', page: currentPage() };
      return { users: Array.from(selection.selected.keys()).join(','), page: currentPage() };
    }

    // A member removed from their row is no longer there to act on.
    form.addEventListener('click', function (e) {
      var one = e.target.closest('[data-remove-one]');
      if (one) selection.forget(one.getAttribute('data-remove-one'));
    });

    // ---------- Remove selected / Add to another group ----------
    var dialog = document.querySelector('[data-members-dialog]');
    var ok = dialog.querySelector('[data-members-dialog-ok]');
    var copyBox = dialog.querySelector('[data-members-dialog-copy]');
    var moveBox = dialog.querySelector('[data-members-dialog-move]');
    var scim = dialog.querySelector('[data-scim-impact]');
    var target = null;
    var onOk = null;
    var needsTarget = false;
    var scimSeq = 0;

    function canConfirm() { return !needsTarget || Boolean(target && target.getValue()); }

    // Removing or moving: OK waits for the SCIM dry run, so nobody confirms before its warning shows.
    function checkScim(values) {
      var seq = ++scimSeq;
      showScimLosses(scim, []);
      ok.disabled = Boolean(values) || !canConfirm();
      if (!values) return;
      postJson(base + 'scim-impact', values)
        .then(function (losses) { if (seq === scimSeq) showScimLosses(scim, losses); })
        .catch(function (err) { if (seq === scimSeq) scimCheckFailed(scim, err); })
        .then(function () { if (seq === scimSeq) ok.disabled = !canConfirm(); });
    }

    function moveValues() {
      var to = target && target.getValue();
      return moveBox.checked && to ? Object.assign(picked(), { target: to }) : null;
    }

    moveBox.addEventListener('change', function () { checkScim(moveValues()); });
    keepOpenWhileListOpen(dialog);
    dialog.querySelectorAll('[data-members-dialog-close]').forEach(function (b) {
      b.addEventListener('click', function () { dialog.close(); });
    });

    // spec: {title, text, label, danger, copy, scim, run}; scim = the picked values to dry-run a removal for
    function openDialog(spec) {
      dialog.querySelector('[data-members-dialog-title]').textContent = spec.title;
      dialog.querySelector('[data-members-dialog-text]').textContent = spec.text;
      dialog.querySelector('[data-members-dialog-ok-label]').textContent = spec.label;
      ok.classList.toggle('btn-danger', Boolean(spec.danger));
      ok.classList.toggle('btn-primary', !spec.danger);
      busy(ok, false);
      copyBox.hidden = !spec.copy;
      needsTarget = Boolean(spec.copy);
      checkScim(spec.scim);
      onOk = spec.run;
      dialog.showModal();
    }

    ok.addEventListener('click', function () {
      if (!onOk) return;
      busy(ok, true);
      onOk().then(function (result) {
        busy(ok, false);
        if (result.ok) selection.clear();
      });
    });

    form.querySelector('[data-bulk-remove]').addEventListener('click', function () {
      var n = selection.count();
      openDialog({
        title: 'Remove ' + members(n) + '?',
        text: 'They lose access granted through ' + groupName() + '. Their accounts stay.',
        label: 'Remove ' + fmt(n), danger: true, scim: picked(),
        run: function () {
          var values = picked();
          dialog.close();
          return changeMembers(base + 'remove', values);
        }
      });
    });

    form.querySelector('[data-bulk-copy]').addEventListener('click', function () {
      var n = selection.count();
      if (target) target.destroy();
      var select = dialog.querySelector('[data-members-dialog-target]');
      select.replaceChildren();
      moveBox.checked = false;
      target = groupPicker(select, {
        maxItems: 1, plugins: ['clear_button'], onChange: function () { checkScim(moveValues()); }
      }, { exclude: groupId });
      openDialog({
        title: 'Add ' + members(n) + ' to another group',
        text: 'Pick the group they should join.',
        label: 'Add ' + fmt(n), copy: true,
        run: function () {
          var to = target.getValue();
          if (!to) return Promise.resolve({ ok: false });
          var values = Object.assign(picked(), { target: to, move: moveBox.checked ? 'true' : 'false' });
          dialog.close();
          return changeMembers(base + 'copy', values);
        }
      });
    });

    return selection;
  }

  // ---------- "Add members" side panel ----------
  // One field searches as you type and reads a pasted list as a list. "Import from a group" ticks every
  // member of that group who is not in this one yet. Everything ticked is added in one go.

  // Counts entries the way the server reads them (PastedList), to tell a pasted list from a search.
  // Lines are cut into tokens before the email shape is tried, as on the server.
  var HIDDEN = /(?!\s)[\p{Cf}\p{Cc}]/gu;
  var ODD_SPACES = /(?! )\p{Z}/gu;
  var TOKEN_BREAKS = /[\s<>,;:"()\[\]]+/;
  var EDGE_QUOTES = /^'+|'+$/g;
  var EMAIL_SHAPE = /^[^@\s\p{Z}\p{C}]+@[^@\s\p{Z}\p{C}.]+(\.[^@\s\p{Z}\p{C}.]+)+$/u;

  function pastedEntries(text, maxPiece) {
    var seen = {};
    var count = 0;
    function push(key) {
      if (seen[key]) return;
      seen[key] = true;
      count++;
    }
    text.replace(HIDDEN, '').replace(ODD_SPACES, ' ').split(/\r?\n/).forEach(function (line) {
      var emails = line.split(TOKEN_BREAKS).map(function (t) { return t.replace(EDGE_QUOTES, ''); })
        .filter(function (t) { return t.length >= 3 && t.length <= maxPiece && EMAIL_SHAPE.test(t); });
      if (emails.length) {
        emails.forEach(function (e) { push('email:' + e.toLowerCase()); });
        return;
      }
      line.split(/[,;\t]+/).forEach(function (piece) {
        var raw = piece.trim().replace(/^["']|["']$/g, '').trim();
        if (raw && raw.length <= maxPiece) push((/\s/.test(raw) ? 'name:' : 'login:') + raw.toLowerCase().replace(/\s+/g, ' '));
      });
    });
    return count;
  }

  function statusBadge(status) {
    if (status === 'active') return '<span class="badge text-bg-success">active</span>';
    if (status === 'suspended') return '<span class="badge text-bg-danger">suspended</span>';
    return '<span class="badge">invited</span>';
  }

  function initPanel(form, table) {
    var panel = document.querySelector('[data-panel]');
    var open = form.querySelector('[data-panel-open]');
    if (!panel || !open) return;
    var groupId = form.getAttribute('data-group-id');
    var base = '/admin/groups/' + groupId;
    var pageSize = Number(panel.getAttribute('data-page-size'));
    var maxEntries = Number(panel.getAttribute('data-max-entries'));
    var maxPiece = Number(panel.getAttribute('data-max-piece'));
    var maxPeople = Number(panel.getAttribute('data-max-people'));
    var q = panel.querySelector('[data-panel-q]');
    var add = panel.querySelector('[data-panel-add]');
    var body = panel.querySelector('[data-panel-body]');
    var state = null;
    var timer = null;
    keepOpenWhileListOpen(panel);
    function groupName() { return form.getAttribute('data-group-name'); }

    var groups = groupPicker(panel.querySelector('[data-panel-group]'), {
      maxItems: 1, plugins: ['clear_button'],
      onChange: function (v) {
        var g = v ? groups.options[v] : null;
        importGroup(g ? { id: g.id, name: g.name } : null);
      }
    }, { exclude: groupId });

    function reset() {
      state = { q: '', group: null, hide: true, onlySelected: false, selected: new Set(), pasted: null,
        view: null, seq: 0, loading: false, tickNew: false, error: '', refocus: null };
      q.value = '';
      groups.clear(true);
    }

    open.addEventListener('click', function () {
      reset();
      panel.showModal();
      refresh();
      q.focus();
    });
    panel.querySelectorAll('[data-panel-close]').forEach(function (b) {
      b.addEventListener('click', function () { panel.close(); });
    });

    // A paste with two or more entries is a list; one email or name stays a plain search.
    q.addEventListener('paste', function (e) {
      var text = (e.clipboardData || window.clipboardData).getData('text');
      if (pastedEntries(text, maxPiece) < 2) return;
      e.preventDefault();
      takeList(text);
    });
    // Enter takes a typed list, or ticks one exact email, login or name.
    q.addEventListener('keydown', function (e) {
      if (e.key !== 'Enter') return;
      e.preventDefault();
      if (pastedEntries(q.value, maxPiece) > 0) takeList(q.value, true);
    });
    q.addEventListener('input', function () {
      clearTimeout(timer);
      timer = setTimeout(function () {
        state.q = q.value.trim();
        state.onlySelected = false;
        refresh();
      }, 250);
    });

    function showError(err) {
      state.loading = false;
      state.error = err.message;
      drawHead();
      drawFoot();
    }

    function takeList(text, single) {
      postJson(base + '/pick/resolve', { text: text }).then(function (r) {
        if (single && r.entries === 1 && r.found.length + r.already.length === 0) return;
        var p = state.pasted || { entries: 0, notRead: 0, found: [], already: [], missing: [], ambiguous: [] };
        function merge(list, rows) {
          rows.forEach(function (u) { if (!list.some(function (x) { return x.id === u.id; })) list.push(u); });
        }
        p.entries += r.entries;
        p.notRead += r.notRead;
        merge(p.found, r.found);
        merge(p.already, r.already);
        p.missing = p.missing.concat(r.missing);
        p.ambiguous = p.ambiguous.concat(r.ambiguous);
        r.found.forEach(function (u) { state.selected.add(u.id); });
        state.pasted = p;
        q.value = '';
        state.q = '';
        state.onlySelected = false;
        refresh();
      }).catch(showError);
    }

    function importGroup(g) {
      state.group = g;
      state.hide = true;
      state.onlySelected = false;
      state.tickNew = Boolean(g);
      refresh();
    }

    function pinnedIds() {
      if (!state.pasted || state.group) return new Set();
      return new Set(state.pasted.found.concat(state.pasted.already).map(function (u) { return u.id; }));
    }

    function load(offset) {
      if (state.onlySelected) {
        return postJson(base + '/pick/rows', { users: Array.from(state.selected).join(','), offset: offset })
          .then(function (rows) { return { rows: rows, total: state.selected.size, inside: 0, newCount: 0, newIds: [] }; });
      }
      var params = new URLSearchParams({ q: state.q, offset: String(offset) });
      if (state.group) {
        params.set('from', state.group.id);
        params.set('hide', String(state.hide));
      }
      return fetchJson(base + '/pick?' + params.toString());
    }

    function refresh() {
      var seq = ++state.seq;
      state.loading = true;
      drawHead();
      load(0).then(function (page) {
        if (seq !== state.seq) return;
        page.only = state.onlySelected;
        if (state.tickNew) {
          page.newIds.forEach(function (id) { state.selected.add(id); });
          state.tickNew = false;
        }
        state.view = page;
        state.loading = false;
        paint();
      }).catch(function (err) {
        if (seq === state.seq) showError(err);
      });
    }

    // Further pages are appended; the newIds of the first page cover every page.
    function more() {
      var seq = state.seq;
      load(state.view.rows.length).then(function (page) {
        if (seq !== state.seq) return;
        state.view.rows = state.view.rows.concat(page.rows);
        var list = body.querySelector('[data-panel-list]');
        var moreRow = list.querySelector('[data-panel-more-row]');
        if (moreRow) moreRow.remove();
        list.insertAdjacentHTML('beforeend', listRows(page.rows).map(personRow).join('') + moreRowHtml());
      }).catch(showError);
    }

    function listRows(rows) {
      if (state.view.only) return rows;
      var pin = pinnedIds();
      return rows.filter(function (u) { return !pin.has(u.id); });
    }

    function moreRowHtml() {
      var rest = state.view.total - state.view.rows.length;
      if (rest <= 0) return '';
      return '<tr data-panel-more-row><td colspan="3" class="side-panel-more"><button class="btn btn-ghost btn-sm" type="button" data-panel-more>Show ' +
        fmt(Math.min(pageSize, rest)) + ' more (' + fmt(rest) + ' left)</button></td></tr>';
    }

    function paint() {
      body.querySelector('[data-panel-paste]').innerHTML = state.pasted && !state.view.only ? pasteHtml(state.pasted) : '';
      var pinned = state.pasted && !state.group && !state.view.only ? state.pasted.found.concat(state.pasted.already) : [];
      body.querySelector('[data-panel-pinned]').innerHTML = pinned.length
        ? '<div class="side-panel-section"><span class="form-label">From your list</span><span class="text-muted font-monospace">' + fmt(pinned.length) + '</span></div>' +
          '<div class="table-responsive table-card"><table class="table"><tbody>' + pinned.map(personRow).join('') + '</tbody></table></div>'
        : '';
      var rows = listRows(state.view.rows);
      body.querySelector('[data-panel-list]').innerHTML = rows.map(personRow).join('') + moreRowHtml() +
        (rows.length ? '' : '<tr><td colspan="3" class="table-empty">' + emptyText(pinned.length) + '</td></tr>');
      drawHead();
      drawAll();
      drawFoot();
      refocus();
    }

    // Repainting replaces the buttons and switches; focus goes back to the one that was used.
    function refocus() {
      if (!state.refocus) return;
      var el = panel.querySelector(state.refocus + ':not([disabled])');
      state.refocus = null;
      (el || q).focus();
    }

    function emptyText(pinned) {
      if (state.view.only) return 'Nobody selected. Go back to pick people.';
      if (state.q) return 'Nobody matches &ldquo;' + esc(state.q) + '&rdquo;. To add several people, paste their emails here.';
      return pinned ? 'Everyone else is already listed above.' : 'Nobody here.';
    }

    // A row of the panel list: checkbox, the user cell, then "member" or the status badge.
    function personRow(u) {
      var on = u.member || state.selected.has(u.id);
      var id = 'panel-u' + u.id;
      var tag = u.member ? '<span class="chip">member</span>' : u.status === 'active' ? '' : statusBadge(u.status);
      var name = u.name || u.email;
      return '<tr class="' + (on && !u.member ? 'is-selected' : '') + (u.member ? ' is-off' : '') + '">' +
        '<td class="table-check"><input type="checkbox" id="' + id + '" data-panel-id="' + u.id + '"' + (on ? ' checked' : '') + (u.member ? ' disabled' : '') + ' /></td>' +
        '<td><label class="user-cell" for="' + id + '"><span class="avatar">' + esc(initials(name)) + '</span><span class="user-cell-meta">' +
        '<span class="table-row-link">' + esc(name) + '</span><span class="user-cell-name">' + esc(u.email) + '</span></span></label></td>' +
        '<td class="text-end text-nowrap">' + tag + '</td></tr>';
    }

    // The review view switches with the list it shows, so the tools, the alerts and the rows change in one go.
    function drawHead() {
      var only = Boolean(state.view && state.view.only);
      var title;
      var meta = state.view ? fmt(state.view.total + (state.group && state.hide && !only ? state.view.inside : 0)) : '';
      if (only) title = 'Selected users';
      else if (state.group) title = 'Members of ' + esc(state.group.name) + (state.q ? ' matching &ldquo;' + esc(state.q) + '&rdquo;' : '');
      else if (state.q) title = 'Matches for &ldquo;' + esc(state.q) + '&rdquo;';
      else title = 'People in your organization';
      panel.querySelector('#panel-title').textContent = only ? title : 'Add members to ' + groupName();
      panel.querySelector('[data-panel-hint]').hidden = only;
      panel.querySelector('[data-panel-tools]').hidden = only;
      body.querySelector('[data-panel-back]').hidden = !only;
      body.querySelector('[data-panel-title]').innerHTML = only ? '' : title;
      body.querySelector('[data-panel-meta]').innerHTML = state.loading ? '<span class="spinner-border spinner-border-sm" aria-label="Loading"></span>' : meta;
    }

    // Imported group: the tick count, Select all / Select none over every new person in it (loaded or
    // not, up to maxPeople), and a switch for listing the ones already in this group.
    function drawAll() {
      var box = body.querySelector('[data-panel-all]');
      if (!state.group || state.view.only) {
        box.innerHTML = '';
        return;
      }
      var free = state.view.newIds;
      var newCount = state.view.newCount;
      var ticked = free.filter(function (id) { return state.selected.has(id); }).length;
      var inside = state.view.inside;
      var scope = state.q ? ' matching' : '';
      var capped = free.length < newCount
        ? '<span class="text-muted">Up to ' + fmt(maxPeople) + ' join at once.</span>' : '';
      var bar = newCount === 0
        ? '<div class="alert alert-info side-panel-groupbar">Everyone' + scope + ' in ' + esc(state.group.name) + ' is already in ' + esc(groupName()) + '.</div>'
        : '<div class="bulkbar side-panel-groupbar"><span><span class="bulkbar-count">' + fmt(ticked) + ' of ' + fmt(newCount) + '</span> ticked</span>' + capped +
          '<span class="bulkbar-spacer"></span>' +
          '<button class="btn btn-secondary btn-sm" type="button" data-panel-gsel="all"' + (ticked === free.length ? ' disabled' : '') + '>Select ' + (capped ? 'first ' : 'all ') + fmt(free.length) + scope + '</button>' +
          '<button class="btn btn-secondary btn-sm" type="button" data-panel-gsel="none"' + (ticked === 0 ? ' disabled' : '') + '>Select none</button></div>';
      var hide = inside
        ? '<label class="checkbox-row side-panel-hide"><input type="checkbox" data-panel-hide' + (state.hide ? ' checked' : '') + ' />' +
          '<span>Hide ' + fmt(inside) + (inside === 1 ? ' person' : ' people') + ' already in ' + esc(groupName()) + '</span></label>'
        : '';
      box.innerHTML = bar + hide;
    }

    function pasteHtml(p) {
      var inviteable = p.missing.filter(function (e) { return e.kind === 'email'; });
      var unknown = p.missing.filter(function (e) { return e.kind !== 'email'; });
      function few(list) {
        return list.slice(0, 5).map(function (x) { return '<code>' + esc(x.raw) + '</code>'; }).join(', ') +
          (list.length > 5 ? ' and ' + fmt(list.length - 5) + ' more' : '');
      }
      var lines = ['<li><strong>' + fmt(p.found.length) + '</strong> found and ticked</li>'];
      if (p.already.length) lines.push('<li><strong>' + fmt(p.already.length) + '</strong> already in ' + esc(groupName()) + '</li>');
      if (inviteable.length) {
        lines.push('<li><strong>' + fmt(inviteable.length) + '</strong> not in your organization: ' + few(inviteable) +
          '. <button class="linkish" type="button" data-panel-invite-go>Invite them to ' + esc(groupName()) + '</button></li>');
      }
      if (unknown.length) {
        lines.push('<li><strong>' + fmt(unknown.length) + '</strong> ' + (unknown.length === 1 ? 'login or name matches' : 'logins or names match') +
          ' nobody: ' + few(unknown) + '</li>');
      }
      p.ambiguous.forEach(function (a) {
        lines.push('<li><code>' + esc(a.raw) + '</code> matches ' + fmt(a.count) + ' people. Paste their email instead.</li>');
      });
      if (p.notRead) {
        lines.push('<li><strong>' + fmt(p.notRead) + '</strong> not read: a list holds at most ' + fmt(maxEntries) +
          ' entries of up to ' + fmt(maxPiece) + ' characters each.</li>');
      }
      var warn = inviteable.length + unknown.length + p.ambiguous.length + p.notRead > 0;
      return '<div class="alert ' + (warn ? 'alert-warning' : 'alert-success') + ' side-panel-paste" role="status"><div>' +
        '<strong>Pasted list, ' + fmt(p.entries) + (p.entries === 1 ? ' entry' : ' entries') + '</strong> ' +
        '<button class="linkish" type="button" data-panel-paste-clear>Clear</button>' +
        '<ul class="modal-list">' + lines.join('') + '</ul></div></div>';
    }

    function drawFoot() {
      var n = state.selected.size;
      add.disabled = n === 0;
      panel.querySelector('[data-panel-add-label]').textContent = n ? 'Add ' + members(n) : 'Add members';
      var only = Boolean(state.view && state.view.only);
      var box = panel.querySelector('[data-panel-count]');
      box.innerHTML = n
        ? '<strong>' + fmt(n) + '</strong> selected &middot; <button class="linkish" type="button" data-panel-only>' + (only ? 'Back' : 'Show') + '</button>' +
          ' &middot; <button class="linkish" type="button" data-panel-clear>Clear</button>'
        : 'Select people to add.';
      if (state.error) {
        box.innerHTML += ' <span class="side-panel-error" role="alert">' + esc(state.error) + '</span>';
        state.error = '';
      }
    }

    body.addEventListener('change', function (e) {
      var c = e.target;
      if (c.hasAttribute('data-panel-id')) {
        var id = Number(c.getAttribute('data-panel-id'));
        if (c.checked) state.selected.add(id);
        else state.selected.delete(id);
        c.closest('tr').classList.toggle('is-selected', c.checked);
        drawAll();
        drawFoot();
      } else if (c.hasAttribute('data-panel-hide')) {
        state.hide = c.checked;
        state.refocus = '[data-panel-hide]';
        refresh();
      }
    });
    body.addEventListener('click', function (e) {
      var t = e.target.closest('[data-panel-more], [data-panel-paste-clear], [data-panel-gsel], [data-panel-back], [data-panel-invite-go]');
      if (!t) return;
      if (t.hasAttribute('data-panel-back')) {
        state.onlySelected = false;
        refresh();
      } else if (t.hasAttribute('data-panel-more')) {
        t.disabled = true;
        more();
      } else if (t.hasAttribute('data-panel-gsel')) {
        var which = t.getAttribute('data-panel-gsel');
        state.view.newIds.forEach(function (id) { if (which === 'all') state.selected.add(id); else state.selected.delete(id); });
        state.refocus = '[data-panel-gsel="' + (which === 'all' ? 'none' : 'all') + '"]';
        paint();
      } else if (t.hasAttribute('data-panel-invite-go')) {
        var invite = document.querySelector('[data-panel-invite]');
        invite.querySelector('[data-panel-invite-text]').value = state.pasted.missing
          .filter(function (m) { return m.kind === 'email'; }).map(function (m) { return m.raw; }).join('\n');
        invite.submit();
      } else {
        state.pasted.found.forEach(function (u) { state.selected.delete(u.id); });
        state.pasted = null;
        paint();
      }
    });
    panel.querySelector('[data-panel-count]').addEventListener('click', function (e) {
      var t = e.target.closest('button');
      if (!t) return;
      if (t.hasAttribute('data-panel-only')) {
        state.onlySelected = !state.onlySelected;
        refresh();
      } else if (t.hasAttribute('data-panel-clear')) {
        state.selected.clear();
        state.onlySelected = false;
        refresh();
      }
    });
    add.addEventListener('click', function () {
      if (state.selected.size === 0) return;
      busy(add, true);
      changeMembers(base + '/members/add', { users: Array.from(state.selected).join(',') }).then(function (result) {
        busy(add, false);
        if (result.ok) {
          panel.close();
          if (table) table.clear();
          return;
        }
        // The error toast sits under the panel; say it here as well.
        state.error = result.message;
        drawFoot();
      });
    });
  }

  function initGroupPage(form) {
    initGroupTabs();
    followRename(form);
    initPanel(form, initGroupMembers(form));
  }

  function init() {
    document.querySelectorAll('[data-user-groups]').forEach(initUserGroups);
  }

  document.addEventListener('DOMContentLoaded', function () {
    init();
    var groupsForm = document.getElementById('groups-form');
    if (groupsForm && groupsForm.querySelector('[data-groups-region]')) initGroupsList(groupsForm);
    var membersForm = document.querySelector('[data-group-members]');
    if (membersForm) initGroupPage(membersForm);
  });
  document.addEventListener('htmx:after:swap', init);
})();

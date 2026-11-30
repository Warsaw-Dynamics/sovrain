(function () {
  var SP_GROUP = 'Groups in the SP';
  var SAME_AS_IDP = 'Same as IdP name';
  var LINK = 'sp:';
  var TYPED = 'name:';

  function initScimScope(region) {
    var groupsUrl = region.getAttribute('data-sp-groups-url');
    var form = document.getElementById('scim-scope-form');
    function isEveryone() {
      var everyoneRadio = region.querySelector('[name="scope"][value="everyone"]');
      return Boolean(everyoneRadio && everyoneRadio.checked);
    }
    // With everyone in scope a group row only decides the /Groups object, so a members-only row
    // has no meaning there: it is hidden (still submitted, so it is back in "Selected" and sends
    // nothing) and its group is offered by "+ Add group"; picking it there replaces the hidden row.
    function applyScopeMode() {
      var everyone = isEveryone();
      region.querySelectorAll('[data-scope-selected-only]').forEach(function (el) { el.hidden = everyone; });
      region.querySelectorAll('[data-scope-everyone-only]').forEach(function (el) { el.hidden = !everyone; });
      var note = region.querySelector('[data-scope-everyone-note]');
      if (note) note.hidden = !everyone;
      region.querySelectorAll('[data-scope-sync-col]').forEach(function (cell) { cell.hidden = everyone; });
      groupRows().forEach(function (row) {
        var replaced = row.hasAttribute('data-replaced');
        row.hidden = replaced || (everyone && isMembersOnly(row));
        offerInPicker(row, row.hidden && !replaced);
        showSyncState(row);
      });
      describeAll();
    }
    function isMembersOnly(row) {
      var members = row.querySelector('[data-scope-sync][value="members"]');
      return Boolean(members && members.checked);
    }
    function groupIdOf(row) {
      return row.querySelector('[name="group_ids"]').value;
    }
    function groupRows() {
      return Array.prototype.slice.call(region.querySelectorAll('[data-scope-body="group"] tr'));
    }
    function offerInPicker(row, offer) {
      var tpl = region.querySelector('[data-scope-tpl="group"]');
      var groupSelect = tpl ? tpl.content.querySelector('[data-scope-group-select]') : null;
      if (!groupSelect) return;
      var offered = groupSelect.querySelector('option[data-released][value="' + groupIdOf(row) + '"]');
      if (offer && !offered) {
        var option = document.createElement('option');
        option.value = groupIdOf(row);
        option.textContent = row.querySelector('[data-sp-picker]').getAttribute('data-idp-name');
        option.setAttribute('data-members', row.querySelector('[data-scope-members]').textContent);
        option.setAttribute('data-released', '');
        groupSelect.appendChild(option);
      }
      if (!offer && offered) offered.remove();
    }
    function adoptNewRow(row) {
      restoreReplaced(row);
      groupRows().forEach(function (other) {
        if (other !== row && other.hidden && groupIdOf(other) === groupIdOf(row)) replace(other, row);
      });
      if (isEveryone()) row.querySelector('[data-scope-sync][value="group"]').checked = true;
    }
    // The hidden row is kept, disabled so it is not submitted, until the row that took over is
    // re-pointed or removed; dropping it would take its group out of the scope with no trace.
    function replace(hiddenRow, by) {
      hiddenRow.setAttribute('data-replaced', '');
      hiddenRow.querySelectorAll('input, select').forEach(function (field) { field.disabled = true; });
      by.replacedRow = hiddenRow;
    }
    function restoreReplaced(row) {
      var hiddenRow = row.replacedRow;
      if (!hiddenRow) return;
      row.replacedRow = null;
      hiddenRow.removeAttribute('data-replaced');
      hiddenRow.querySelectorAll('input, select').forEach(function (field) { field.disabled = false; });
      // Its radio lost its check to the row that took over, which shared the radio name.
      hiddenRow.querySelector('[data-scope-sync][value="members"]').checked = true;
    }
    region.querySelectorAll('[name="scope"]').forEach(function (radio) {
      radio.addEventListener('change', applyScopeMode);
    });

    var spGroups = [];
    var spNameById = {};
    var spReachable = true;
    function remember(groups) {
      groups.forEach(function (g) { spNameById[g.id] = g.name; });
    }
    function twin(group) {
      return Object.keys(spNameById).some(function (id) {
        return id !== group.id && spNameById[id] === group.name;
      });
    }
    function optionText(group) {
      return twin(group) ? group.name + ' · ' + group.id : group.name;
    }
    function optgroupId(picker, label) {
      var match = Object.values(picker.optgroups).find(function (g) { return g.label === label; });
      return match ? match.value : label;
    }
    function spOption(picker, group) {
      return { value: LINK + group.id, text: optionText(group), name: group.name, optgroup: optgroupId(picker, SP_GROUP) };
    }
    function relabelTwins(picker) {
      Object.keys(picker.options).forEach(function (value) {
        var id = linkedId(value);
        if (id === null || spNameById[id] === undefined) return;
        picker.updateOption(value, spOption(picker, { id: id, name: spNameById[id] }));
      });
    }
    function showReachability() {
      var unlisted = region.querySelector('[data-sp-unlisted]');
      if (unlisted) unlisted.hidden = spReachable;
      var noResults = spReachable
        ? 'No group in the SP matches.'
        : 'Could not reach the SP — a group with this name may already exist there.';
      region.querySelectorAll('[data-sp-picker]').forEach(function (select) {
        select.setAttribute('data-no-results', noResults);
      });
    }
    function fetchGroups(query) {
      if (!groupsUrl) return Promise.resolve({ listed: false, groups: [] });
      var url = groupsUrl + (query ? '?q=' + encodeURIComponent(query) : '');
      return fetch(url, { headers: { 'Accept': 'application/json' } })
        .then(function (response) { return response.ok ? response.json() : { listed: false, groups: [] }; })
        .catch(function () { return { listed: false, groups: [] }; })
        .then(function (listing) {
          spReachable = listing.listed !== false;
          showReachability();
          remember(listing.groups || []);
          return listing;
        });
    }
    function offerSpGroups(select) {
      var optgroup = select.querySelector('[data-sp-optgroup]');
      spGroups.forEach(function (group) {
        if (select.tomselect) {
          select.tomselect.addOption(spOption(select.tomselect, group));
          return;
        }
        var value = LINK + group.id;
        if (Array.prototype.some.call(select.options, function (o) { return o.value === value; })) return;
        var option = document.createElement('option');
        option.value = value;
        option.textContent = optionText(group);
        (optgroup || select).appendChild(option);
      });
    }
    // searchable-select.js gives the pickers (data-remote) a load at construction, so TomSelect
    // throttles and de-duplicates the searches itself; this answers them.
    region.addEventListener('searchable-select:load', function (e) {
      if (!e.target.matches('[data-sp-picker]')) return;
      var picker = e.target.tomselect;
      fetchGroups(e.detail.query).then(function (listing) {
        e.detail.callback((listing.groups || []).map(function (g) { return spOption(picker, g); }));
        relabelTwins(picker);
      });
    });
    // The region also renders inside a closed tab; the SP is asked once it is actually shown.
    if (groupsUrl) {
      var shown = new IntersectionObserver(function (entries) {
        if (!entries.some(function (entry) { return entry.isIntersecting; })) return;
        shown.disconnect();
        fetchGroups('').then(function (listing) {
          spGroups = listing.groups || [];
          region.querySelectorAll('[data-sp-picker]').forEach(offerSpGroups);
        });
      });
      shown.observe(region);
    }

    function linkedId(value) {
      return value.indexOf(LINK) === 0 ? value.slice(LINK.length) : null;
    }
    function desiredOf(row) {
      var select = row.querySelector('[data-sp-picker]');
      var value = select.value || '';
      if (linkedId(value) !== null) return null;
      return value.indexOf(TYPED) === 0 ? value.slice(TYPED.length) : select.getAttribute('data-idp-name');
    }
    function sameName(a, b) {
      return a !== null && b !== null && a.toLowerCase() === b.toLowerCase();
    }
    function isGroupRow(row) {
      var radio = row.querySelector('[data-scope-sync][value="group"]');
      return Boolean(radio && radio.checked);
    }
    function otherRowsWanting(row, name) {
      return groupRows()
        .filter(function (other) { return other !== row && isGroupRow(other) && sameName(desiredOf(other), name); })
        .map(function (other) { return other.querySelector('[data-sp-picker]').getAttribute('data-idp-name'); });
    }
    // skipHolders ends the recursion through holderOf when two groups ask for each other's names.
    function renamesOwnGroup(select, desired, skipHolders) {
      var savedId = select.getAttribute('data-sp-external-id');
      var saved = select.getAttribute('data-sp-saved');
      if (!savedId || select.getAttribute('data-sp-origin') !== 'CREATED' || desired === saved) return false;
      if (!skipHolders && holderOf(select, desired)) return false;
      var caseOnly = sameName(desired, saved);
      return groupRows().filter(isGroupRow).every(function (other) {
        var picker = other.querySelector('[data-sp-picker]');
        if (picker.value === LINK + savedId) return false;
        var wanted = desiredOf(other);
        var target = picker.getAttribute('data-sp-external-id');
        if (target === savedId && wanted !== null) return caseOnly ? wanted === desired : sameName(wanted, desired);
        return !(target && picker.getAttribute('data-sp-origin') === 'CREATED' && sameName(wanted, desired)
          && rowsAgreeOn(target, desired));
      });
    }
    function rowsAgreeOn(targetId, name) {
      return groupRows().filter(isGroupRow).every(function (other) {
        var picker = other.querySelector('[data-sp-picker]');
        if (picker.value === LINK + targetId) return false;
        return picker.getAttribute('data-sp-external-id') !== targetId || desiredOf(other) === null
          || sameName(desiredOf(other), name);
      });
    }
    function holderOf(select, desired) {
      var own = select.getAttribute('data-sp-external-id');
      return groupRows().map(function (other) { return other.querySelector('[data-sp-picker]'); })
        .find(function (picker) {
          var id = picker.getAttribute('data-sp-external-id');
          if (!id || id === own || picker.getAttribute('data-sp-missing') === 'true') return false;
          if (!sameName(picker.getAttribute('data-sp-saved'), desired)) return false;
          var row = picker.closest('tr');
          var wanted = isGroupRow(row) ? desiredOf(row) : null;
          return wanted === null || !renamesOwnGroup(picker, wanted, true);
        }) || null;
    }
    function keptTargetLine(select) {
      if (select.getAttribute('data-sp-missing') !== 'true') return '';
      if (select.getAttribute('data-sp-origin') === 'CREATED') {
        return select.getAttribute('data-sp-saved')
          + ' was missing from the SP\'s last listing — if the next one misses it too, it is created again.';
      }
      return select.getAttribute('data-sp-saved')
        + ' is gone from the SP — nothing is sent for this row until you pick another group.';
    }
    function otherRowsFeeding(row, id) {
      return groupRows().filter(function (other) {
        if (other === row || !isGroupRow(other)) return false;
        var picker = other.querySelector('[data-sp-picker]');
        if (picker.value === LINK + id) return true;
        var wanted = desiredOf(other);
        return picker.getAttribute('data-sp-external-id') === id && wanted !== null
          && (sameName(wanted, picker.getAttribute('data-sp-desired')) || renamesOwnGroup(picker, wanted));
      }).map(function (other) { return other.querySelector('[data-sp-picker]').getAttribute('data-idp-name'); });
    }
    function effect(text, pools) {
      return { text: text, pools: Boolean(pools) };
    }
    function linkEffect(row, select, id) {
      var savedId = select.getAttribute('data-sp-external-id');
      if (id === savedId) return effect(keptTargetLine(select));
      var feeding = otherRowsFeeding(row, id);
      return effect((savedId ? 'Will switch to ' : 'Will provision into ') + (spNameById[id] || 'that group') + ' (SP)'
        + (feeding.length ? ', pooled with ' + feeding.join(', ') + ' — their members are combined' : '') + '.',
        feeding.length);
    }
    function effectOf(row) {
      var select = row.querySelector('[data-sp-picker]');
      if (!isGroupRow(row)) return effect('No SP group for this row.');
      var id = linkedId(select.value || '');
      if (id !== null) return linkEffect(row, select, id);
      var savedId = select.getAttribute('data-sp-external-id');
      var saved = select.getAttribute('data-sp-saved');
      var desired = desiredOf(row);
      var holder = holderOf(select, desired);
      if (holder) {
        var holderId = holder.getAttribute('data-sp-external-id');
        var feeders = otherRowsFeeding(row, holderId);
        var holderName = holder.getAttribute('data-sp-saved');
        return effect(feeders.length
          ? 'Will join ' + holderName + ' (SP), fed by ' + feeders.join(', ') + ' — the members are combined.'
          : 'Will take over ' + holderName + ' (SP) — its current members are replaced.', true);
      }
      var pooled = otherRowsWanting(row, desired);
      if (renamesOwnGroup(select, desired)) {
        return effect('Will rename ' + saved + ' to ' + desired + ' in the SP'
          + (pooled.length ? ', together with ' + pooled.join(', ') : '') + '.', pooled.length);
      }
      if (savedId && select.getAttribute('data-sp-origin') === 'CREATED' && desired === select.getAttribute('data-sp-desired')) {
        return effect(keptTargetLine(select));
      }
      if (pooled.length) return effect('Will pool with ' + pooled.join(', ') + ' into ' + desired + '.', true);
      if (!savedId) {
        return effect('Will create ' + desired + ' in the SP. If the SP already has a group with this name, pick it from the list instead.');
      }
      return effect('Will leave ' + saved + ' (SP) and create ' + desired + '.');
    }
    function describeEffect(row) {
      var out = row.querySelector('[data-sp-effect]');
      if (!row.querySelector('[data-sp-picker]') || !out) return;
      var described = effectOf(row);
      out.textContent = described.text;
      out.classList.toggle('text-warning', described.pools);
      out.classList.toggle('text-muted', !described.pools);
    }
    function describeAll() {
      groupRows().forEach(describeEffect);
    }

    function resetPicker(select, idpName) {
      var picker = select.tomselect;
      if (!picker) return;
      picker.clear(true);
      picker.clearOptions();
      picker.addOption({ value: '', text: SAME_AS_IDP + ' (' + idpName + ')', optgroup: optgroupId(picker, SAME_AS_IDP) });
      offerSpGroups(select);
      picker.setValue('', true);
    }
    function pickUnusedGroup(row, body) {
      var groupSelect = row.querySelector('[data-scope-group-select]');
      if (!groupSelect || !groupSelect.tomselect) return true;
      if (!groupSelect.value) {
        row.remove();
        return false;
      }
      var used = {};
      body.querySelectorAll('tr').forEach(function (other) {
        var input = other.querySelector('[name="group_ids"]');
        if (other !== row && input && !other.hidden) used[input.value] = true;
      });
      if (!used[groupSelect.value]) return true;
      var free = Array.prototype.find.call(groupSelect.options, function (o) { return !used[o.value]; });
      if (!free) {
        row.remove();
        return false;
      }
      groupSelect.tomselect.setValue(free.value);
      return true;
    }
    function keyRowFields(row) {
      var id = groupIdOf(row);
      row.setAttribute('data-group-id', id);
      row.querySelectorAll('[data-scope-sync]').forEach(function (radio) { radio.name = 'sync_' + id; });
      var picker = row.querySelector('[data-sp-picker]');
      if (picker) picker.name = 'sp_target_' + id;
      var label = row.querySelector('[data-sp-label]');
      if (label) label.name = 'sp_label_' + id;
    }
    function heldByAnotherRow(row, id) {
      return groupRows().some(function (other) {
        return other !== row && !other.hidden && groupIdOf(other) === id;
      });
    }
    function badges(row) {
      return row.querySelector('[data-sp-badges]');
    }
    function showSyncState(row) {
      var groupRadio = row.querySelector('[data-scope-sync][value="group"]');
      var sync = !groupRadio || groupRadio.checked;
      var picker = row.querySelector('[data-sp-picker]');
      if (picker) {
        picker.disabled = !sync;
        if (picker.tomselect) {
          if (sync) picker.tomselect.enable(); else picker.tomselect.disable();
        }
      }
      var choice = row.querySelector('[data-sp-choice]');
      if (choice) choice.hidden = !sync;
      if (badges(row)) badges(row).hidden = !sync;
    }
    function rowsOfSpGroup(externalId) {
      var selects = region.querySelectorAll('[data-sp-picker][data-sp-external-id="' + CSS.escape(externalId) + '"]');
      return Array.prototype.map.call(selects, function (select) { return select.closest('tr'); });
    }
    function askForName(select, name) {
      var picker = select.tomselect;
      var value = name === select.getAttribute('data-idp-name') ? '' : TYPED + name;
      if (picker) {
        if (value) picker.addOption({ value: value, text: name });
        picker.setValue(value, true);
      } else {
        select.value = value;
      }
      select.setAttribute('data-sp-saved', name);
      select.setAttribute('data-sp-desired', name);
    }
    function addRow(kind) {
      var tpl = region.querySelector('[data-scope-tpl="' + kind + '"]');
      var body = region.querySelector('[data-scope-body="' + kind + '"]');
      if (!tpl || !body) return;
      var fragment = tpl.content.cloneNode(true);
      // Renamed before insertion: a checked radio joining another row's sync_<id> would uncheck that row.
      fragment.querySelectorAll('[data-scope-sync]').forEach(function (radio) { radio.name = 'sync_pending'; });
      body.appendChild(fragment);
      window.initSearchableSelects();
      var row = body.lastElementChild;
      row.querySelectorAll('[data-sp-picker]').forEach(offerSpGroups);
      showReachability();
      if (pickUnusedGroup(row, body) && kind === 'group') {
        onGroupPicked(row, row.querySelector('[data-scope-group-select]'));
        return;
      }
      applyScopeMode();
    }
    region.addEventListener('click', function (e) {
      var add = e.target.closest('[data-scope-add]');
      if (add) addRow(add.getAttribute('data-scope-add'));
      var remove = e.target.closest('[data-scope-remove]');
      if (remove) {
        var removed = remove.closest('tr');
        removed.remove();
        restoreReplaced(removed);
        applyScopeMode();
      }
    });
    function acceptSpName(accept) {
      var rows = rowsOfSpGroup(accept.getAttribute('data-sp-external-id'));
      if (!rows.length || !form) return;
      var name = accept.getAttribute('data-sp-seen');
      var field = document.createElement('input');
      field.type = 'hidden';
      field.name = 'accept_sp_name';
      field.value = accept.getAttribute('data-sp-accept');
      form.appendChild(field);
      rows.forEach(function (row) {
        var picker = row.querySelector('[data-sp-picker]');
        if (picker.getAttribute('data-sp-origin') === 'CREATED' && picker.getAttribute('data-sp-sources') === '1') {
          askForName(picker, name);
        }
        var renamedBadge = badges(row) ? badges(row).querySelector('.text-bg-warning') : null;
        if (renamedBadge) renamedBadge.hidden = true;
      });
      describeAll();
    }
    function detachSpGroup(detach) {
      rowsOfSpGroup(detach.getAttribute('data-sp-external-id')).forEach(function (row) {
        var select = row.querySelector('[data-sp-picker]');
        select.setAttribute('data-sp-external-id', '');
        select.setAttribute('data-sp-saved', '');
        select.setAttribute('data-sp-origin', '');
        select.setAttribute('data-sp-missing', 'false');
        resetPicker(select, select.getAttribute('data-idp-name'));
        if (badges(row)) badges(row).hidden = true;
      });
      describeAll();
    }
    // The details dialog lives outside the region. One listener per page: each render replaces
    // the previous region's, which would otherwise pile up with every Apply and Discard.
    if (window.scimScopeDialogClick) document.removeEventListener('click', window.scimScopeDialogClick);
    window.scimScopeDialogClick = function (e) {
      var accept = e.target.closest ? e.target.closest('[data-sp-accept]') : null;
      if (accept) {
        acceptSpName(accept);
        accept.closest('dialog').close();
      }
      var detach = e.target.closest ? e.target.closest('[data-sp-detach]') : null;
      if (detach) {
        detachSpGroup(detach);
        detach.closest('dialog').close();
      }
    };
    document.addEventListener('click', window.scimScopeDialogClick);
    function onGroupPicked(row, select) {
      if (heldByAnotherRow(row, select.value)) {
        if (select.tomselect) select.tomselect.setValue(row.getAttribute('data-group-id'), true);
        return;
      }
      var option = select.selectedOptions[0];
      keyRowFields(row);
      var picker = row.querySelector('[data-sp-picker]');
      var label = row.querySelector('[data-sp-label]');
      if (picker && option) {
        picker.setAttribute('data-idp-name', option.textContent);
        resetPicker(picker, option.textContent);
      }
      if (label) label.value = '';
      var members = row.querySelector('[data-scope-members]');
      if (members && option) members.textContent = option.getAttribute('data-members');
      adoptNewRow(row);
      applyScopeMode();
    }
    function onSpTargetPicked(row, select) {
      var chosen = select.value || '';
      // Typing the IdP name is the default option, and the default keeps following IdP renames.
      if (chosen === TYPED + select.getAttribute('data-idp-name')) {
        if (select.tomselect) {
          select.tomselect.removeOption(chosen);
          select.tomselect.setValue('', true);
        } else {
          select.value = '';
        }
        chosen = '';
      }
      var labelInput = row.querySelector('[data-sp-label]');
      var id = linkedId(chosen);
      if (labelInput) labelInput.value = id === null ? '' : (spNameById[id] || '');
    }
    region.addEventListener('change', function (e) {
      var row = e.target.closest('tr');
      if (!row) return;
      if (e.target.matches('[data-scope-group-select]')) {
        onGroupPicked(row, e.target);
        return;
      }
      if (e.target.matches('[data-sp-picker]')) onSpTargetPicked(row, e.target);
      if (e.target.matches('[data-scope-sync]')) showSyncState(row);
      describeAll();
    });
    showReachability();
    applyScopeMode();
  }

  window.initScimScope = initScimScope;
})();

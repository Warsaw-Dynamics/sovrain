// Live preview for the Branding admin page: mirrors inputs into the two preview bars,
// keeps each colour picker, hex field and preset row in sync, and previews a chosen icon
// before it is uploaded. Re-binds after htmx swaps the region (an invalid save).
(function () {
  function initials(name) {
    // Array.from splits by code point, so an emoji stays whole (matches Branding.initials()).
    var words = name.trim().split(/\s+/).filter(Boolean).map(function (w) { return Array.from(w); });
    if (words.length >= 2) return (words[0][0] + words[1][0]).toUpperCase();
    return (words[0] || []).slice(0, 2).join('').toUpperCase();
  }

  // Object URLs pin the picked file in memory until revoked.
  function release(src) {
    if (src && src.indexOf('blob:') === 0) URL.revokeObjectURL(src);
  }

  function paintIcon(el, src, text) {
    el.textContent = '';
    el.style.backgroundImage = src ? 'url("' + src + '")' : '';
    if (!src) el.textContent = text;
  }

  function bind(form) {
    if (!form || form.dataset.bound) return;
    form.dataset.bound = '1';
    var status = form.querySelector('[data-branding-status]');
    var name = form.querySelector('[data-branding-name]');
    var prefix = form.querySelector('[data-branding-prefix]');
    var tab = form.querySelector('[data-branding-tab]');
    var iconSrc = {};

    function dirty() { status.textContent = 'Unsaved changes'; }

    function render() {
      var text = initials(name.value || 'Sovrain');
      form.querySelectorAll('[data-branding-preview-name]').forEach(function (el) { el.textContent = name.value; });
      tab.textContent = prefix.value.trim() ? prefix.value.trim() + ' · Users' : 'Users';
      ['dark', 'light'].forEach(function (mode) {
        var bar = form.querySelector('[data-branding-preview="' + mode + '"]');
        bar.style.background = form.querySelector('[name="' + mode + 'HeaderBg"]').value;
        bar.style.color = form.querySelector('[name="' + mode + 'HeaderFg"]').value;
        paintIcon(form.querySelector('[data-branding-preview-icon="' + mode + '"]'), iconSrc[mode], text);
        paintIcon(form.querySelector('[data-branding-icon-preview="' + mode + '"]'), iconSrc[mode], text);
      });
    }

    form.querySelectorAll('[data-branding-icon-preview]').forEach(function (el) {
      iconSrc[el.dataset.brandingIconPreview] = el.dataset.src;
    });

    form.querySelectorAll('[data-branding-colour]').forEach(function (box) {
      var picker = box.querySelector('[data-branding-picker]');
      var hex = box.querySelector('[data-branding-hex]');
      var swatch = box.querySelector('[data-branding-swatch]');
      var presets = box.querySelectorAll('[data-branding-preset]');
      // The swatch shows the colour and the matching preset is marked, whichever control set it.
      function sync() {
        swatch.style.background = picker.value;
        presets.forEach(function (preset) {
          preset.setAttribute('aria-pressed', String(preset.dataset.brandingPreset === picker.value));
        });
      }
      picker.addEventListener('input', function () { hex.value = picker.value; sync(); dirty(); render(); });
      hex.addEventListener('input', function () {
        if (/^#[0-9a-fA-F]{6}$/.test(hex.value)) picker.value = hex.value.toLowerCase();
        sync(); dirty(); render();
      });
      presets.forEach(function (preset) {
        preset.addEventListener('click', function () {
          hex.value = picker.value = preset.dataset.brandingPreset; sync(); dirty(); render();
        });
      });
      sync();
    });

    form.querySelectorAll('[data-branding-icon-input]').forEach(function (input) {
      var mode = input.dataset.brandingIconInput;
      var error = form.querySelector('[data-branding-icon-error="' + mode + '"]');
      input.addEventListener('change', function () {
        var file = input.files[0];
        if (!file) return;
        // Checked here because a file over the server's multipart limit never reaches the form handler.
        if (file.size > Number(input.dataset.maxBytes)) {
          error.textContent = 'Icon must be at most 128 KB, got ' + Math.round(file.size / 1024) + ' KB.';
          input.value = '';
          return;
        }
        error.textContent = '';
        release(iconSrc[mode]);
        iconSrc[mode] = URL.createObjectURL(file);
        form.querySelector('[data-branding-icon-remove-flag="' + mode + '"]').value = '';
        dirty(); render();
      });
    });

    form.querySelectorAll('[data-branding-icon-remove]').forEach(function (button) {
      var mode = button.dataset.brandingIconRemove;
      button.addEventListener('click', function () {
        release(iconSrc[mode]);
        iconSrc[mode] = '';
        form.querySelector('[data-branding-icon-input="' + mode + '"]').value = '';
        form.querySelector('[data-branding-icon-remove-flag="' + mode + '"]').value = 'true';
        dirty(); render();
      });
    });

    [name, prefix].forEach(function (el) { el.addEventListener('input', function () { dirty(); render(); }); });
    render();
  }

  function bindAll() { bind(document.querySelector('[data-branding]')); }
  document.addEventListener('DOMContentLoaded', bindAll);
  document.addEventListener('htmx:after:swap', bindAll);
})();

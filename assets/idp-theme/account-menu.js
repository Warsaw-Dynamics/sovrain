(function () {
  function applyTheme(theme) {
    if (theme === 'light' || theme === 'dark') {
      document.documentElement.setAttribute('data-bs-theme', theme);
    } else {
      document.documentElement.removeAttribute('data-bs-theme');
    }
    try { localStorage.setItem('idp.theme', theme); } catch (e) {}
    document.cookie = 'idp_theme_marker=' + theme + '; Path=/; Max-Age=31536000; SameSite=Lax';
    document.querySelectorAll('[data-theme-set]').forEach(function (btn) {
      btn.setAttribute('aria-pressed', String(btn.getAttribute('data-theme-set') === theme));
    });
  }

  document.addEventListener('click', function (e) {
    var setter = e.target.closest && e.target.closest('[data-theme-set]');
    if (setter) {
      applyTheme(setter.getAttribute('data-theme-set'));
      return;
    }
    document.querySelectorAll('details.account-menu[open]').forEach(function (d) {
      if (!d.contains(e.target)) d.removeAttribute('open');
    });
  });

  document.addEventListener('keydown', function (e) {
    if (e.key !== 'Escape') return;
    document.querySelectorAll('details.account-menu[open]').forEach(function (d) {
      d.removeAttribute('open');
    });
  });
})();

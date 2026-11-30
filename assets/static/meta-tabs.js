// Tabs inside a card that shows one value at a time — the SAML metadata panel and the OIDC provider
// panel. Delegated from the document so it keeps working after an htmx region swap replaces the tabs.
(function () {
  document.addEventListener('click', function (event) {
    var tab = event.target.closest ? event.target.closest('[data-meta-tab]') : null;
    if (!tab) {
      return;
    }
    var root = tab.closest('[data-meta-tabs]');
    if (!root) {
      return;
    }
    var name = tab.dataset.metaTab;
    root.querySelectorAll('[data-meta-tab]').forEach(function (other) {
      other.setAttribute('aria-selected', String(other.dataset.metaTab === name));
    });
    // The panels are hidden with [hidden]; CSS must not fight it (a .field display rule once did).
    root.querySelectorAll('[data-meta-panel]').forEach(function (panel) {
      panel.hidden = panel.dataset.metaPanel !== name;
    });
  });
})();

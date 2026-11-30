(function () {
  'use strict';

  var url = new URL(window.location.href);
  if (!url.searchParams.has('saved')) {
    return;
  }
  url.searchParams.delete('saved');
  window.history.replaceState(window.history.state, '', url.pathname + url.search + url.hash);
})();

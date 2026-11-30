// Restates the raw ISO instants the server renders (readable without JS) in the viewer's own
// zone; data-time="rel" asks for "5 minutes ago" instead and data-time="date" for the day alone,
// the full value kept in the tooltip either way.
// The zone follows the browser, the language does not — the browser locale would splice another
// language mid-sentence ("runs za 50 sekund").
// data-time="profile" marks text the server already wrote in the person's profile time zone: left alone.
(function () {
  var absolute = new Intl.DateTimeFormat('en-GB', { dateStyle: 'medium', timeStyle: 'medium' });
  var day = new Intl.DateTimeFormat('en-GB', { dateStyle: 'medium' });
  var relative = new Intl.RelativeTimeFormat('en', { numeric: 'auto' });
  var UNITS = [['day', 86400], ['hour', 3600], ['minute', 60], ['second', 1]];

  function ago(seconds) {
    for (var i = 0; i < UNITS.length; i++) {
      var unit = UNITS[i][0];
      var size = UNITS[i][1];
      if (Math.abs(seconds) >= size || unit === 'second') {
        return relative.format(Math.round(seconds / size), unit);
      }
    }
  }

  function format() {
    document.querySelectorAll('time[datetime]:not([data-time="profile"])').forEach(function (el) {
      var date = new Date(el.getAttribute('datetime'));
      if (isNaN(date.getTime())) {
        return;
      }
      el.title = absolute.format(date);
      el.textContent = el.dataset.time === 'rel' ? ago((date.getTime() - Date.now()) / 1000)
        : el.dataset.time === 'date' ? day.format(date)
        : absolute.format(date);
    });
  }

  // after:swap, not after:settle: a morph restores the raw ISO text from the server, and the
  // settle delay would leave it on screen for a frame.
  format();
  document.addEventListener('htmx:after:swap', format);
})();

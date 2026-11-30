(function () {
  'use strict';

  document.addEventListener('input', function (event) {
    var field = event.target;
    if (!field.matches || !field.matches('[data-license-token]')) {
      return;
    }
    var choice = field.form && field.form.querySelector('[data-license-start]');
    if (choice) {
      choice.hidden = field.value.trim() === '';
    }
  });
})();

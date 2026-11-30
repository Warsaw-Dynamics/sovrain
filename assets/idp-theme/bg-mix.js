(function () {
  var palette = {
    accent: [5, 150, 105],
    info:   [29, 78, 216],
    warn:   [180, 83, 9],
    danger: [190, 18, 57],
    ink:    [23, 23, 23],
  };
  var KEYS = Object.keys(palette);
  var rgba = function (k, a) { return 'rgba(' + palette[k].join(',') + ',' + a + ')'; };
  var rand = function (min, max) { return Math.random() * (max - min) + min; };
  var randInt = function (min, max) { return Math.floor(rand(min, max + 1)); };
  var pick = function (a) { return a[Math.floor(Math.random() * a.length)]; };
  var pickN = function (a, n) {
    var c = a.slice(), out = [];
    while (out.length < n && c.length) {
      out.push(c.splice(Math.floor(Math.random() * c.length), 1)[0]);
    }
    return out;
  };

  var BLOB_NAMES = ['bg-blob-a', 'bg-blob-b', 'bg-blob-c', 'bg-blob-d'];

  function randomizeMix(el) {
    var cs = pickN(KEYS, 3);
    var names = [pick(BLOB_NAMES), pick(BLOB_NAMES), pick(BLOB_NAMES)];
    var blur = randInt(36, 56);
    var d1 = randInt(20, 32), d2 = randInt(24, 36), d3 = randInt(28, 40);
    el.style.setProperty('--a-blur', blur + 'px');
    el.style.setProperty('--a-x1', randInt(15, 45) + '%');
    el.style.setProperty('--a-y1', randInt(15, 50) + '%');
    el.style.setProperty('--a-c1', rgba(cs[0], 0.50));
    el.style.setProperty('--a-d1', d1 + 's');
    el.style.setProperty('--a-delay1', -randInt(0, 20) + 's');
    el.style.setProperty('--a-name1', names[0]);
    el.style.setProperty('--a-x2', randInt(55, 85) + '%');
    el.style.setProperty('--a-y2', randInt(25, 60) + '%');
    el.style.setProperty('--a-c2', rgba(cs[1], 0.42));
    el.style.setProperty('--a-d2', d2 + 's');
    el.style.setProperty('--a-delay2', -randInt(0, 20) + 's');
    el.style.setProperty('--a-name2', names[1]);
    el.style.setProperty('--a-x3', randInt(25, 75) + '%');
    el.style.setProperty('--a-y3', randInt(55, 90) + '%');
    el.style.setProperty('--a-c3', rgba(cs[2], 0.36));
    el.style.setProperty('--a-d3', d3 + 's');
    el.style.setProperty('--a-delay3', -randInt(0, 20) + 's');
    el.style.setProperty('--a-name3', names[2]);

    var dx, dy;
    do { dx = pick([-1, 0, 1]); dy = pick([-1, 0, 1]); } while (dx === 0 && dy === 0);
    var dotTone = pick(['ink', 'ink', 'ink', cs[0]]);
    var gap = randInt(24, 42);
    var speedNear = randInt(22, 38);
    el.style.setProperty('--l-color1', rgba(dotTone, 0.18));
    el.style.setProperty('--l-size1', '0.5px');
    el.style.setProperty('--l-gap1', (gap / 2).toFixed(1) + 'px');
    el.style.setProperty('--l-speed1', (speedNear * 2.2).toFixed(0) + 's');
    el.style.setProperty('--l-color2', rgba(dotTone, 0.42));
    el.style.setProperty('--l-size2', '1.2px');
    el.style.setProperty('--l-gap2', gap + 'px');
    el.style.setProperty('--l-speed2', speedNear + 's');
    el.style.setProperty('--l-dx', dx);
    el.style.setProperty('--l-dy', dy);
  }

  document.querySelectorAll('[data-bg="mix"]').forEach(randomizeMix);
})();

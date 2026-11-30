// Photo card: after a photo is picked, a round frame shows the avatar it will make; dragging moves the photo and
// the slider zooms it. Upload sends only the framed square, so without this script the server crops the centre.
(function () {
  var OUTPUT = 512;

  function clamp(value, limit) {
    return Math.max(-limit, Math.min(limit, value));
  }

  function editorFor(form) {
    var editor = form._photoCrop;
    if (editor) {
      return editor;
    }
    var frame = document.createElement('div');
    frame.className = 'photo-crop-frame';
    var image = document.createElement('img');
    image.alt = '';
    frame.appendChild(image);
    var zoom = document.createElement('input');
    zoom.type = 'range';
    zoom.min = '1';
    zoom.max = '4';
    zoom.step = '0.01';
    zoom.value = '1';
    zoom.setAttribute('aria-label', 'Zoom');
    var root = document.createElement('div');
    root.className = 'photo-crop';
    root.append(frame, zoom);
    form.after(root);
    editor = form._photoCrop = { root: root, frame: frame, image: image, zoom: zoom, dx: 0, dy: 0 };
    zoom.addEventListener('input', function () { place(editor); });
    dragging(editor);
    return editor;
  }

  function geometry(editor) {
    var size = editor.frame.clientWidth;
    var width = editor.image.naturalWidth;
    var height = editor.image.naturalHeight;
    var scale = size / Math.min(width, height) * Number(editor.zoom.value);
    editor.dx = clamp(editor.dx, (width * scale - size) / 2);
    editor.dy = clamp(editor.dy, (height * scale - size) / 2);
    return {
      size: size,
      scale: scale,
      left: (size - width * scale) / 2 + editor.dx,
      top: (size - height * scale) / 2 + editor.dy
    };
  }

  function place(editor) {
    var at = geometry(editor);
    editor.image.style.transform = 'translate(' + at.left + 'px, ' + at.top + 'px) scale(' + at.scale + ')';
  }

  function dragging(editor) {
    var last = null;
    editor.frame.addEventListener('pointerdown', function (event) {
      last = { x: event.clientX, y: event.clientY };
      editor.frame.setPointerCapture(event.pointerId);
    });
    editor.frame.addEventListener('pointermove', function (event) {
      if (!last) {
        return;
      }
      editor.dx += event.clientX - last.x;
      editor.dy += event.clientY - last.y;
      last = { x: event.clientX, y: event.clientY };
      place(editor);
    });
    editor.frame.addEventListener('pointerup', function () { last = null; });
    editor.frame.addEventListener('pointercancel', function () { last = null; });
  }

  function framed(editor, done) {
    var at = geometry(editor);
    var canvas = document.createElement('canvas');
    canvas.width = canvas.height = OUTPUT;
    var context = canvas.getContext('2d');
    context.fillStyle = '#fff';
    context.fillRect(0, 0, OUTPUT, OUTPUT);
    context.drawImage(editor.image, -at.left / at.scale, -at.top / at.scale, at.size / at.scale, at.size / at.scale,
      0, 0, OUTPUT, OUTPUT);
    canvas.toBlob(done, 'image/jpeg', 0.92);
  }

  document.addEventListener('change', function (event) {
    var input = event.target;
    var form = input.closest && input.closest('.photo-card-form');
    if (!form || input.name !== 'photo' || !input.files.length || form._photoCropSending) {
      return;
    }
    var editor = editorFor(form);
    URL.revokeObjectURL(editor.image.src);
    editor.ready = false;
    editor.dx = editor.dy = 0;
    editor.zoom.value = '1';
    editor.image.onload = function () {
      editor.ready = true;
      place(editor);
    };
    editor.image.src = URL.createObjectURL(input.files[0]);
  });

  document.addEventListener('submit', function (event) {
    var form = event.target;
    var editor = form._photoCrop;
    if (!editor || !editor.ready || form._photoCropSending) {
      return;
    }
    event.preventDefault();
    framed(editor, function (blob) {
      var files = new DataTransfer();
      files.items.add(new File([blob], 'photo.jpg', { type: 'image/jpeg' }));
      form._photoCropSending = true;
      form.querySelector('input[name="photo"]').files = files.files;
      form.submit();
    });
  });
})();

// Sign-up form: fills the URL from the organization name until the user edits the URL, and asks the server
// whether that URL is free after each pause in typing. The server renders the status line (auth/slug-status.jte).
// Typed URL text is cleaned as it goes ("Café Bar" shows as "cafe-bar"), so the box shows the slug that is checked.
(function () {
    const CHECK_DELAY_MILLIS = 350;

    const form = document.getElementById('register-form');
    const name = document.getElementById('organizationName');
    const slug = document.getElementById('slug');
    const slugBox = document.getElementById('slug-box');
    let slugEdited = slug.value !== '' && slug.value !== slugify(name.value);
    let timer = null;
    let latest = 0;

    // Lowercase letters, digits and hyphens, accents folded ("Żabka" gives "zabka"); edge hyphens stay, so typing
    // "acme " can go on to "acme-labs".
    function clean(text) {
        return text.normalize('NFKD').replace(/[\u0300-\u036f]/g, '').replace(/ł/g, 'l').replace(/Ł/g, 'L')
            .toLowerCase().replace(/[^a-z0-9]+/g, '-');
    }

    // Mirrors Slugs.normalize.
    function slugify(text) {
        return clean(text).slice(0, 63).replace(/^-+|-+$/g, '');
    }

    // Copies the answer into the existing line rather than swapping the element: a screen reader only
    // announces changes inside a live region that was already on the page.
    function showStatus(html) {
        const status = document.getElementById('slug-status');
        const holder = document.createElement('div');
        holder.innerHTML = html.trim();
        const next = holder.firstElementChild;
        if (!next) {
            return;
        }
        status.className = next.className;
        status.title = next.title;
        status.innerHTML = next.innerHTML;
        slugBox.classList.toggle('is-invalid', next.classList.contains('slug-status-bad'));
    }

    function clearStatus() {
        const status = document.getElementById('slug-status');
        status.className = 'slug-status slug-status-muted';
        status.title = '';
        status.textContent = '';
        slugBox.classList.remove('is-invalid');
    }

    function check() {
        const asked = latest;
        fetch(form.dataset.slugCheck + '?slug=' + encodeURIComponent(slug.value), {cache: 'no-store'})
            .then(function (response) {
                if (!response.ok) {
                    throw new Error('slug check failed with ' + response.status);
                }
                return response.text();
            })
            .then(function (html) {
                // An older answer that arrives late must not overwrite a newer one.
                if (asked === latest) {
                    showStatus(html);
                }
            })
            .catch(function () {
                // The check is a convenience: submitting still validates the URL on the server. The old
                // answer is about another slug, so it goes rather than stays.
                if (asked === latest) {
                    clearStatus();
                }
            });
    }

    function scheduleCheck() {
        // Any answer still on its way is for an older value now.
        latest++;
        // The error from the last submit is about the old URL; the live answer takes over from here.
        const submitError = document.getElementById('slug-error');
        if (submitError) {
            submitError.remove();
            slug.setAttribute('aria-describedby', 'slug-status');
            slugBox.classList.remove('is-invalid');
        }
        clearTimeout(timer);
        timer = setTimeout(check, CHECK_DELAY_MILLIS);
    }

    name.addEventListener('input', function () {
        if (slugEdited) {
            return;
        }
        const next = slugify(name.value);
        if (next === slug.value) {
            return;
        }
        slug.value = next;
        scheduleCheck();
    });

    slug.addEventListener('input', function () {
        const cleaned = clean(slug.value);
        if (cleaned !== slug.value) {
            // The caret stays after the same typed text, now cleaned.
            const caret = clean(slug.value.slice(0, slug.selectionStart)).length;
            slug.value = cleaned;
            slug.setSelectionRange(caret, caret);
        }
        slugEdited = slug.value !== '';
        scheduleCheck();
    });

    // Leaving the box drops edge hyphens, the same as the server does; a too long URL stays, to show "Too long".
    slug.addEventListener('change', function () {
        const trimmed = clean(slug.value).replace(/^-+|-+$/g, '');
        if (trimmed !== slug.value) {
            slug.value = trimmed;
            slugEdited = slug.value !== '';
            scheduleCheck();
        }
    });

    if (slug.value !== '' && !slugBox.classList.contains('is-invalid')) {
        latest++;
        check();
    }
})();

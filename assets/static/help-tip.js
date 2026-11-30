// The (?) bubbles after field labels (partials/help-tip.jte) show on hover and focus in CSS; a tap toggles
// one here, for touch screens. A tap anywhere else, Escape, or focus moving away closes it. Escape also hides a
// bubble shown by hover or focus, until the pointer or focus leaves that (?).
(function () {
    function closeAll(except) {
        document.querySelectorAll('.help-tip.is-open').forEach(function (tip) {
            if (tip !== except) {
                tip.classList.remove('is-open');
            }
        });
    }

    document.addEventListener('click', function (event) {
        if (event.target.closest('.help-tip-bubble')) {
            return;
        }
        const button = event.target.closest('.help-tip-btn');
        if (!button) {
            closeAll(null);
            return;
        }
        event.preventDefault();
        const tip = button.parentElement;
        closeAll(tip);
        tip.classList.remove('is-dismissed');
        tip.classList.toggle('is-open');
    });

    document.addEventListener('keydown', function (event) {
        if (event.key !== 'Escape') {
            return;
        }
        document.querySelectorAll('.help-tip').forEach(function (tip) {
            tip.classList.remove('is-open');
            if (tip.matches(':hover') || tip.contains(document.activeElement)) {
                tip.classList.add('is-dismissed');
            }
        });
    });

    document.addEventListener('focusout', function (event) {
        const tip = event.target.closest && event.target.closest('.help-tip');
        if (tip && !tip.contains(event.relatedTarget)) {
            tip.classList.remove('is-open', 'is-dismissed');
        }
    });

    document.addEventListener('mouseout', function (event) {
        const tip = event.target.closest && event.target.closest('.help-tip');
        if (tip && !tip.contains(event.relatedTarget) && !tip.querySelector(':focus-visible')) {
            tip.classList.remove('is-dismissed');
        }
    });
})();

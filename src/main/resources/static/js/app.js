// Asks for confirmation before submitting any form marked with data-confirm.
// Lives in a file (not an inline handler) because the Content-Security-Policy blocks inline scripts.
document.addEventListener('submit', function (event) {
    var message = event.target.getAttribute && event.target.getAttribute('data-confirm');
    if (message && !window.confirm(message)) {
        event.preventDefault();
    }
});

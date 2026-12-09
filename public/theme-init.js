// Applies the saved theme before first paint (external file so the CSP needs no inline scripts).
// Light is the default; a saved choice from the Theme button wins.
(function () {
  try {
    var saved = localStorage.getItem('theme');
    document.documentElement.setAttribute('data-theme', saved === 'dark' ? 'dark' : 'light');
  } catch (e) {
    document.documentElement.setAttribute('data-theme', 'light');
  }
})();

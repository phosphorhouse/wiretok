/* Pre-paint boot: apply stored theme, density and sidebar state before first render
 * so the console never flashes the wrong theme. Classic script, no module syntax. */
(function () {
  var root = document.documentElement;
  var prefs = {};
  try {
    prefs = JSON.parse(localStorage.getItem('wiretok.prefs.v3') || '{}') || {};
  } catch (err) {
    prefs = {};
  }
  var theme = prefs.theme === 'light' || prefs.theme === 'dark' ? prefs.theme : null;
  if (!theme) {
    theme = window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
  }
  root.setAttribute('data-theme', theme);
  var w = window.innerWidth;
  var density = prefs.density === 'compact' || prefs.density === 'normal' ? prefs.density : w >= 1680 && w < 2400 ? 'compact' : 'normal';
  root.setAttribute('data-density', density);
  root.setAttribute('data-sidebar', prefs.sidebar === 'collapsed' ? 'collapsed' : 'expanded');
  root.setAttribute('data-privacy', prefs.privacy === false ? 'off' : 'on');
  if (prefs.lang) root.setAttribute('lang', prefs.lang);
})();

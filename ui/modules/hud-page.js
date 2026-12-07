/* Entry point for /hud.html. */
import { applyDocumentPrefs, subscribe } from './store.js';
import { mountHud } from './hud.js';

applyDocumentPrefs();
const isTauri = Boolean(window.__TAURI__);
if (!isTauri) document.documentElement.classList.add('browser-popup');
mountHud(document.getElementById('hud-stage'), { embedded: false });
subscribe((keys) => {
  if (keys.some((k) => k === 'prefs.theme' || k === 'prefs.lang' || k === 'prefs.privacy')) applyDocumentPrefs();
});

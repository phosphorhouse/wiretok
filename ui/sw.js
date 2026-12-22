/* Wiretok service worker: caches the static shell only. /api/* is always network-only. */
'use strict';

const CACHE_NAME = 'wiretok-shell-v0.4.0-warnings';
const SHELL_ASSETS = [
  '/',
  '/index.html',
  '/hud.html',
  '/styles.css',
  '/hud.css',
  '/app.js',
  '/icons.js',
  '/i18n.js',
  '/sample-sse.js',
  '/site.webmanifest',
  '/modules/boot.js',
  '/modules/dom.js',
  '/modules/motion.js',
  '/modules/store.js',
  '/modules/api.js',
  '/modules/format.js',
  '/modules/ui.js',
  '/modules/charts.js',
  '/modules/context.js',
  '/modules/toasts.js',
  '/modules/palette.js',
  '/modules/hud.js',
  '/modules/hud-page.js',
  '/modules/views/overview.js',
  '/modules/views/check-in.js',
  '/modules/views/identity.js',
  '/modules/warnings.js',
  '/modules/views/accounts.js',
  '/modules/views/requests.js',
  '/modules/views/forensics.js',
  '/modules/views/forensics-compare.js',
  '/modules/views/forensics-profiles.js',
  '/modules/views/forensics-wire.js',
  '/modules/views/forensics-live.js',
  '/modules/views/models.js',
  '/modules/views/settings.js',
  '/modules/views/compact-card.js',
  '/assets/favicon.svg',
  '/assets/favicon-32x32.png',
  '/assets/apple-touch-icon.png',
  '/assets/icon-192.png',
  '/assets/emblem.webp',
  '/assets/empty-telemetry.webp',
];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches
      .open(CACHE_NAME)
      .then((cache) => Promise.all(SHELL_ASSETS.map((url) => cache.add(url).catch(() => undefined))))
      .then(() => self.skipWaiting())
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) => Promise.all(keys.filter((key) => key.startsWith('wiretok-shell-') && key !== CACHE_NAME).map((key) => caches.delete(key))))
      .then(() => self.clients.claim())
  );
});

/* Network first so a fresh local build always wins; the cache is only an offline fallback. */
self.addEventListener('fetch', (event) => {
  const req = event.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;
  if (url.pathname.startsWith('/api/')) return;

  event.respondWith(
    fetch(req, { signal: typeof AbortSignal !== 'undefined' && AbortSignal.timeout ? AbortSignal.timeout(15000) : undefined })
      .then((res) => {
        if (res && res.ok && res.type === 'basic') {
          const copy = res.clone();
          caches.open(CACHE_NAME).then((cache) => cache.put(req, copy)).catch(() => undefined);
        }
        return res;
      })
      .catch(() => caches.match(req).then((hit) => hit || caches.match('/index.html')))
  );
});

/* App state, persisted preferences, i18n lookup and cross-window sync.
 * Preferences live in localStorage and are mirrored to other windows (HUD, popups)
 * through BroadcastChannel('wiretok'). */
import { safeJson } from './dom.js';

const PREFS_KEY = 'wiretok.prefs.v3';
const LANGS = ['en', 'tr', 'zh-CN'];

const DEFAULT_PREFS = {
  theme: 'system',
  lang: 'en',
  density: 'auto',
  currency: 'USD',
  privacy: true,
  era: 'all',
  sidebar: 'expanded',
  pinnedSession: null,
  checkInOpen: false,
  checkInRange: '6',
  checkInAt: null,
  checkInCursor: null,
  recentLimit: 6,
  hudMode: 'micro',
  hudOpacity: 0.94,
  hudDock: false,
  showRawHops: false,
  showProbes: false,
};

function loadPrefs() {
  let stored = null;
  try {
    stored = safeJson(localStorage.getItem(PREFS_KEY), null);
  } catch {
    stored = null;
  }
  const prefs = { ...DEFAULT_PREFS, ...(stored && typeof stored === 'object' ? stored : {}) };
  if (!LANGS.includes(prefs.lang)) prefs.lang = 'en';
  return prefs;
}

export const state = {
  prefs: loadPrefs(),
  data: {},
  online: true,
  syncing: false,
  paused: false,
  lastSyncAt: null,
};

const listeners = new Set();
const channel = typeof BroadcastChannel !== 'undefined' ? new BroadcastChannel('wiretok') : null;

export function subscribe(fn) {
  listeners.add(fn);
  return () => listeners.delete(fn);
}

function emit(keys) {
  for (const fn of Array.from(listeners)) {
    try {
      fn(keys);
    } catch (err) {
      // intentional: isolate subscriber failure so remaining listeners stay in sync
      console.error('[wiretok] listener failed', err);
      continue;
    }
  }
}

function persist() {
  try {
    localStorage.setItem(PREFS_KEY, JSON.stringify(state.prefs));
    return true;
  } catch {
    // intentional: storage can be blocked in private contexts; prefs remain in memory
    return false;
  }
}

export function setPrefs(patch, { broadcast = true } = {}) {
  const changed = [];
  for (const [key, value] of Object.entries(patch)) {
    if (key === '__proto__' || key === 'constructor' || key === 'prototype') continue;
    if (!Object.prototype.hasOwnProperty.call(DEFAULT_PREFS, key)) continue;
    if (state.prefs[key] === value) continue;
    state.prefs[key] = value;
    changed.push('prefs.' + key);
  }
  if (!changed.length) return;
  const saved = persist();
  applyDocumentPrefs();
  if (broadcast && channel) channel.postMessage({ type: 'prefs', patch });
  emit(changed);
  return saved;
}

/** Publish new data. The same object again means that nothing changed. */
export function setData(key, value) {
  if (state.data[key] === value) return;
  state.data[key] = value;
  emit(['data.' + key]);
}

export function setStatus(patch) {
  const changed = Object.keys(patch).filter((k) => state[k] !== patch[k]);
  Object.assign(state, patch);
  if (changed.length) emit(changed.map((k) => 'status.' + k));
}

export function broadcast(message) {
  if (channel) channel.postMessage(message);
}

export function onBroadcast(fn) {
  if (!channel) return () => {};
  const handler = (event) => fn(event.data || {});
  channel.addEventListener('message', handler);
  return () => channel.removeEventListener('message', handler);
}

onBroadcast((msg) => {
  if (msg.type === 'prefs' && msg.patch && typeof msg.patch === 'object') setPrefs(msg.patch, { broadcast: false });
});
window.addEventListener('storage', (event) => {
  if (event.key !== PREFS_KEY) return;
  const next = safeJson(event.newValue, null);
  if (next && typeof next === 'object') setPrefs(next, { broadcast: false });
});

/* ------------------------------------------------------------ i18n */
export function t(key, vars) {
  const dict = window.WT_I18N || {};
  const lang = state.prefs.lang;
  let text = (dict[lang] && dict[lang][key]) ?? (dict.en && dict.en[key]) ?? key;
  if (vars) {
    text = text.replace(/\{(\w+)\}/g, (match, name) => (vars[name] !== undefined && vars[name] !== null ? String(vars[name]) : match));
  }
  return text;
}

export function locale() {
  const lang = state.prefs.lang;
  return lang === 'tr' ? 'tr-TR' : lang === 'zh-CN' ? 'zh-CN' : 'en-US';
}

/* ------------------------------------------------- document level prefs */
const darkQuery = window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : null;

export function resolvedTheme() {
  const pref = state.prefs.theme;
  if (pref === 'dark' || pref === 'light') return pref;
  return darkQuery && !darkQuery.matches ? 'light' : 'dark';
}

export function resolvedDensity() {
  const pref = state.prefs.density;
  if (pref === 'compact' || pref === 'normal') return pref;
  const w = window.innerWidth;
  return w >= 1680 && w < 2400 ? 'compact' : 'normal';
}

export function applyDocumentPrefs() {
  const root = document.documentElement;
  root.dataset.theme = resolvedTheme();
  root.dataset.density = resolvedDensity();
  root.dataset.privacy = state.prefs.privacy ? 'on' : 'off';
  root.dataset.sidebar = state.prefs.sidebar === 'collapsed' ? 'collapsed' : 'expanded';
  root.lang = state.prefs.lang;
  const meta = document.querySelector('meta[name="theme-color"]');
  if (meta) meta.setAttribute('content', root.dataset.theme === 'light' ? '#f4f2ee' : '#0f1418');
}

if (darkQuery) {
  darkQuery.addEventListener('change', () => {
    if (state.prefs.theme === 'system') {
      applyDocumentPrefs();
      emit(['prefs.theme']);
    }
  });
}
let resizeTimer = 0;
window.addEventListener('resize', () => {
  clearTimeout(resizeTimer);
  resizeTimer = setTimeout(() => {
    if (state.prefs.density === 'auto') applyDocumentPrefs();
    emit(['resize']);
  }, 120);
});

/** Map the header timeframe pill to API filter params. */
export function eraParams() {
  const era = state.prefs.era;
  const days = era === 'live' ? 1 : era === '7d' ? 7 : era === '30d' ? 30 : 0;
  if (!days) return {};
  // Whole minutes, so that asking again soon is the same question.
  return { from: new Date(Math.floor(Date.now() / 60000) * 60000 - days * 86400000).toISOString() };
}

export function filterParams(extra = {}) {
  return {
    ...eraParams(),
    privacyMask: state.prefs.privacy ? 1 : 0,
    includeRawHops: state.prefs.showRawHops ? 1 : 0,
    includeProbes: state.prefs.showProbes ? 1 : 0,
    ...extra,
  };
}

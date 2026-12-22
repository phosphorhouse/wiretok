/* Wiretok console bootstrap: shell, router, live data loop, shortcuts. */
import { el, $, clear, setText, isTyping, debounce } from './modules/dom.js';
import { icon } from './icons.js';
import { get, getFirst, post, openStream } from './modules/api.js';
import { state, setPrefs, setData, setStatus, subscribe, t, applyDocumentPrefs, resolvedTheme, filterParams, broadcast, onBroadcast } from './modules/store.js';
import { slideIndicator, staggerReveal, themeTransition } from './modules/motion.js';
import { segmented, relayoutSegments } from './modules/ui.js';
import { toast, hasOpenLayer } from './modules/toasts.js';
import { openPalette, openShortcuts } from './modules/palette.js';
import { mountHud } from './modules/hud.js';
import { fmtRelative, harnessName } from './modules/format.js';
import { normalizeSession } from './modules/context.js';
import { loadWarnings, markWarnings } from './modules/warnings.js';

const VIEWS = [
  { id: 'overview', icon: 'layout-dashboard', key: '1', load: () => import('./modules/views/overview.js') },
  { id: 'accounts', icon: 'users', key: '2', load: () => import('./modules/views/accounts.js') },
  { id: 'requests', icon: 'list', key: '3', load: () => import('./modules/views/requests.js') },
  { id: 'forensics', icon: 'flask-conical', key: '4', load: () => import('./modules/views/forensics.js') },
  { id: 'models', icon: 'box', key: '5', load: () => import('./modules/views/models.js') },
  { id: 'settings', icon: 'settings', key: '6', load: () => import('./modules/views/settings.js') },
];

const viewRoot = $('#view');
const navRoot = $('#nav');
const navIndicator = $('#nav-indicator');
let current = { id: null, instance: null, params: {} };
let navToken = 0;

/* ------------------------------------------------------------------ shell */
function fillIcons(root = document) {
  for (const slot of root.querySelectorAll('[data-icon]')) {
    if (slot.firstChild) continue;
    slot.replaceWith(icon(slot.dataset.icon, { size: 15 }));
  }
}

const navItems = VIEWS.map((v) => {
  const label = el('span', { class: 'nav-label' });
  const a = el('a', { class: 'nav-item', href: `#/${v.id}`, dataset: { view: v.id }, 'data-testid': `nav-${v.id}` }, icon(v.icon, { size: 18 }), label, el('kbd', { class: 'nav-key', 'aria-hidden': 'true' }, v.key));
  a.shortLabel = el('span', { class: 'nav-short', 'aria-hidden': 'true' });
  a.appendChild(a.shortLabel);
  a.labelNode = label;
  navRoot.appendChild(a);
  return a;
});

const eraSeg = segmented({
  id: 'seg-era',
  label: t('header.timeframe'),
  value: state.prefs.era,
  options: [
    { value: 'live', label: t('era.live') },
    { value: '7d', label: t('era.7d') },
    { value: '30d', label: t('era.30d') },
    { value: 'all', label: t('era.all') },
  ],
  onChange: (v) => setPrefs({ era: v }),
});
$('#slot-era').appendChild(eraSeg);

const themeSeg = segmented({
  id: 'seg-theme',
  label: t('header.theme'),
  iconOnly: true,
  value: state.prefs.theme,
  options: [
    { value: 'dark', label: t('theme.dark'), icon: 'moon' },
    { value: 'light', label: t('theme.light'), icon: 'sun' },
    { value: 'system', label: t('theme.system'), icon: 'monitor' },
  ],
  onChange: (v, btn) => setTheme(v, btn),
});
$('#slot-theme').appendChild(themeSeg);

const langSeg = segmented({
  id: 'seg-lang',
  label: t('header.language'),
  value: state.prefs.lang,
  options: [
    { value: 'en', label: 'EN' },
    { value: 'tr', label: 'TR' },
    { value: 'zh-CN', label: '中文' },
  ],
  onChange: (v) => setPrefs({ lang: v }),
});
$('#slot-lang').appendChild(langSeg);

function setTheme(value, originEl) {
  themeTransition(originEl || $('#btn-theme-cycle'), () => {
    setPrefs({ theme: value });
  });
}
function toggleTheme(originEl) {
  setTheme(resolvedTheme() === 'dark' ? 'light' : 'dark', originEl);
}

const btnPrivacy = $('#btn-privacy');
const btnHud = $('#btn-hud');
const btnTheme = $('#btn-theme-cycle');
const btnCollapse = $('#btn-collapse');
btnPrivacy.addEventListener('click', () => setPrefs({ privacy: !state.prefs.privacy }));
btnHud.addEventListener('click', () => launchHud());
btnTheme.addEventListener('click', () => toggleTheme(btnTheme));
btnCollapse.addEventListener('click', () => setPrefs({ sidebar: state.prefs.sidebar === 'collapsed' ? 'expanded' : 'collapsed' }));
$('#btn-palette').addEventListener('click', () => openPalette(commands));
$('#btn-palette-m').addEventListener('click', () => openPalette(commands));
$('#btn-sync').addEventListener('click', () => syncNow());
$('#btn-sync').addEventListener('contextmenu', (e) => {
  e.preventDefault();
  togglePause();
});
if (/Mac|iPhone|iPad/.test(navigator.platform || '')) setText($('#palette-kbd'), '⌘K');

function renderChrome() {
  const p = state.prefs;
  $('#sidebar').setAttribute('aria-label', t('nav.primary'));
  $('#nav').setAttribute('aria-label', t('nav.sections'));
  eraSeg.setAttribute('aria-label', t('header.timeframe'));
  themeSeg.setAttribute('aria-label', t('header.theme'));
  langSeg.setAttribute('aria-label', t('header.language'));
  for (const a of navItems) {
    const label = t('nav.' + a.dataset.view);
    setText(a.labelNode, label);
    setText(a.shortLabel, t('nav.short.' + a.dataset.view));
    a.setAttribute('aria-label', label);
    a.title = label;
  }
  markWarnings(navItems[0], current.id);
  eraSeg.setLabels([t('era.live'), t('era.7d'), t('era.30d'), t('era.all')]);
  themeSeg.setLabels([t('theme.dark'), t('theme.light'), t('theme.system')]);
  eraSeg.set(p.era);
  themeSeg.set(p.theme);
  langSeg.set(p.lang);
  for (const node of document.querySelectorAll('[data-i18n]')) setText(node, t(node.dataset.i18n));

  const privacyLabel = p.privacy ? t('header.privacyOn') : t('header.privacyOff');
  btnPrivacy.setAttribute('aria-pressed', p.privacy ? 'true' : 'false');
  btnPrivacy.setAttribute('aria-label', privacyLabel);
  btnPrivacy.title = privacyLabel;
  btnPrivacy.replaceChildren(icon(p.privacy ? 'eye-off' : 'eye', { size: 16 }));

  btnHud.setAttribute('aria-label', t('header.hud'));
  btnHud.title = t('header.hud');
  btnHud.replaceChildren(icon('picture-in-picture-2', { size: 16 }));

  const themeLabel = t('header.theme');
  btnTheme.setAttribute('aria-label', themeLabel);
  btnTheme.title = themeLabel;
  btnTheme.replaceChildren(icon(resolvedTheme() === 'dark' ? 'moon' : 'sun', { size: 16 }));
  btnTheme.classList.toggle('show-narrow-only', true);

  const collapsed = p.sidebar === 'collapsed';
  const collapseLabel = collapsed ? t('header.expandSidebar') : t('header.collapseSidebar');
  btnCollapse.setAttribute('aria-label', collapseLabel);
  btnCollapse.title = collapseLabel;
  btnCollapse.replaceChildren(icon(collapsed ? 'panel-left-open' : 'panel-left-close', { size: 16 }));

  $('#btn-palette').title = t('palette.title');
  $('#btn-palette-m').setAttribute('aria-label', t('palette.title'));
  setText($('#page-title'), current.id ? t('nav.' + current.id) : '');
  document.title = current.id ? `${t('nav.' + current.id)} · Wiretok` : 'Wiretok';
  renderSync();
  requestAnimationFrame(() => placeNavIndicator());
}

function placeNavIndicator() {
  const active = navItems.find((a) => a.getAttribute('aria-current') === 'page');
  if (active) slideIndicator(navIndicator, active, 'y');
}

function renderSync() {
  const dot = $('#sync-dot');
  let cls = 'dot ok';
  let label = t('sync.live');
  if (!state.online) {
    cls = 'dot crit';
    label = t('sync.offline');
  } else if (state.paused) {
    cls = 'dot idle';
    label = t('sync.paused');
  } else if (state.syncing) {
    cls = 'dot warn live';
    label = t('sync.syncing');
  } else if (state.streamLive) {
    cls = 'dot ok live';
  }
  dot.className = cls;
  setText($('#sync-label'), label);
  const when = !state.online
    ? t('sync.offline')
    : state.paused
      ? t('sync.paused')
      : state.lastSyncAt
        ? t('sync.last', { t: fmtRelative(state.lastSyncAt) })
        : t('sync.ready');
  setText($('#sync-card-text'), when);
  const hostEl = $('#sync-card-host');
  if (hostEl) setText(hostEl, window.location.hostname || 'local');
  const btn = $('#btn-sync');
  const tip = `${label}. ${t('sync.clickHint')}`;
  btn.removeAttribute('aria-label');
  btn.title = tip;
}

/* ----------------------------------------------------------------- router */
function parseHash() {
  const raw = (location.hash || '').replace(/^#\/?/, '');
  const [path, query = ''] = raw.split('?');
  const id = VIEWS.some((v) => v.id === path) ? path : 'overview';
  return { id, params: Object.fromEntries(new URLSearchParams(query)) };
}

export function navigate(id, params = {}) {
  const qs = new URLSearchParams(params).toString();
  const next = `#/${id}${qs ? '?' + qs : ''}`;
  if (location.hash === next) route();
  else location.hash = next;
}

async function route() {
  const { id, params } = parseHash();
  const token = ++navToken;
  const def = VIEWS.find((v) => v.id === id);
  for (const a of navItems) {
    if (a.dataset.view === id) a.setAttribute('aria-current', 'page');
    else a.removeAttribute('aria-current');
  }
  placeNavIndicator();
  if (current.id === id && current.instance && current.instance.setParams) {
    current.params = params;
    current.instance.setParams(params);
    return;
  }
  let mod;
  try {
    mod = await def.load();
  } catch (err) {
    console.error('[wiretok] view load failed', err);
    toast(t('error.viewLoad'), 'err');
    return;
  }
  if (token !== navToken) return;
  if (current.instance && current.instance.destroy) current.instance.destroy();
  clear(viewRoot);
  window.scrollTo(0, 0);
  current = { id, instance: null, params };
  markWarnings(navItems[0], id);
  setText($('#page-title'), t('nav.' + id));
  document.title = `${t('nav.' + id)} · Wiretok`;
  const container = el('div', { class: 'view-inner', 'data-view': id });
  viewRoot.appendChild(container);
  current.instance = mod.default.mount(container, ctx, params) || {};
  staggerReveal(container.querySelectorAll(':scope > *, :scope > .grid > *'), { max: 10 });
  if (document.activeElement && document.activeElement.closest('.nav')) viewRoot.focus({ preventScroll: true });
}
window.addEventListener('hashchange', route);

/* ------------------------------------------------------------ data loop */
const ctx = {
  navigate,
  refresh: () => refreshAll(),
  refreshLive: () => loadLive(),
  syncNow: () => syncNow(),
  togglePause: () => togglePause(),
  launchHud: () => launchHud(),
  openPalette: () => openPalette(commands),
};

async function loadHealth() {
  try {
    const h = await get('/api/health');
    setData('health', h);
    const paused = Boolean(h.collectionPaused ?? h.syncPaused);
    setStatus({ online: true, paused, syncing: Boolean(h.syncInProgress) });
    if (h.version) setText($('#brand-ver'), `v${String(h.version).split('.').slice(0, 2).join('.')}`);
  } catch {
    setStatus({ online: false });
  }
}

async function loadSettings() {
  try {
    const s = await get('/api/settings');
    setData('settings', s);
    return s;
  } catch {
    // intentional: settings view fetches and renders its own error banner
    return null;
  }
}

async function loadLive() {
  try {
    const live = await getFirst(['/api/live-context', '/api/context-live'], { recentLimit: state.prefs.recentLimit, privacyMask: state.prefs.privacy ? 1 : 0 });
    if (state.data.liveError) setData('liveError', false);
    setData('live', live);
    if (typeof live.collectionPaused === 'boolean' && live.collectionPaused !== state.paused) setStatus({ paused: live.collectionPaused });
    if (dockHud) dockHud.feed({ live });
    checkAlerts(live);
    return live;
  } catch {
    setData('liveError', true);
    return null;
  }
}

async function loadOverview() {
  try {
    const ov = await get('/api/overview', { ...filterParams(), view: 'dashboard', timeZone: Intl.DateTimeFormat().resolvedOptions().timeZone });
    if (state.data.overviewError) setData('overviewError', null);
    setData('overview', ov);
    if (state.prefs.era === 'all') setHeat(ov.timeseries || []);
  } catch (err) {
    setData('overviewError', err.message);
  }
}

/** The calendar has a year of cells, so it is only drawn again when a day really changed. */
let heatSeen = '';
function setHeat(days) {
  const seen = JSON.stringify(days);
  if (seen === heatSeen && state.data.heat) return;
  heatSeen = seen;
  setData('heat', days);
}

let heatLoadedAt = 0;
async function loadHeat(force = false) {
  if (state.prefs.era === 'all') return;
  if (!force && Date.now() - heatLoadedAt < 300000 && state.data.heat) return;
  try {
    const ov = await get('/api/overview', { view: 'dashboard', timeZone: Intl.DateTimeFormat().resolvedOptions().timeZone, privacyMask: state.prefs.privacy ? 1 : 0 });
    heatLoadedAt = Date.now();
    setHeat(ov.timeseries || []);
    return ov;
  } catch {
    // intentional: preserve previous heatmap until next background poll succeeds
    return null;
  }
}

async function loadAccounts() {
  try {
    const res = await getFirst(['/api/accounts/compare', '/api/accounts'], filterParams());
    setData('accounts', res);
    if (dockHud) dockHud.feed({ accounts: res.accounts || [] });
    return res;
  } catch {
    // intentional: accounts view fetches and displays its own retry state
    return null;
  }
}

async function refreshAll() {
  await Promise.all([loadHealth(), loadLive(), loadOverview(), loadAccounts(), loadWarnings()]);
  loadHeat();
}

/* While agents work, a sync ends every few seconds. Contexts follow at once, the sums
 * behind them at most every REST_MS. A page nobody sees asks nothing until it is shown. */
const REST_MS = 6000;
let refreshedAt = 0;
let refreshTimer = 0;
function refreshSoon() {
  if (document.hidden || refreshTimer) return;
  refreshTimer = setTimeout(() => {
    refreshTimer = 0;
    if (document.hidden) return;
    refreshedAt = Date.now();
    loadOverview();
    loadWarnings();
    if (current.id === 'accounts' || dockHud) loadAccounts();
    if (current.instance && current.instance.onSync) current.instance.onSync();
  }, Math.max(1200, refreshedAt + REST_MS - Date.now()));
}
const liveSoon = debounce(() => {
  if (!document.hidden) loadLive();
}, 300);

async function syncNow() {
  if (state.syncing) return;
  setStatus({ syncing: true });
  try {
    const res = await post('/api/sync/trigger', {}, { timeoutMs: 120000 });
    setStatus({ syncing: false, lastSyncAt: res.syncedAt || new Date().toISOString() });
    toast(t('sync.done', { n: res.totalInserted ?? 0 }), 'ok');
    refreshSoon();
  } catch (err) {
    setStatus({ syncing: false });
    toast(t('sync.failed', { e: err.message }), 'err');
  }
}

async function togglePause() {
  const paused = state.paused;
  try {
    await post(paused ? '/api/sync/resume' : '/api/sync/pause');
    setStatus({ paused: !paused });
    broadcast({ type: 'status', paused: !paused });
    toast(paused ? t('sync.resumed') : t('sync.pausedToast'), paused ? 'ok' : 'warn');
  } catch (err) {
    toast(t('error.generic', { e: err.message }), 'err');
  }
}

let initialReadings = true;
const alerted = new Set();
function checkAlerts(live) {
  for (const raw of live.activeSessions || []) {
    const s = normalizeSession(raw);
    if (!s || !s.window) continue;
    const level = s.pct >= s.crit ? 'crit' : s.pct >= s.warn ? 'warn' : null;
    if (!level) continue;
    const key = `${s.id}:${level}`;
    if (alerted.has(key)) continue;
    alerted.add(key);
    if (!initialReadings) toast(t(level === 'crit' ? 'alert.ctxCrit' : 'alert.ctxWarn', { title: s.title.slice(0, 40), p: Math.round(s.pct) }), level === 'crit' ? 'err' : 'warn', { timeout: 8000 });
  }
  initialReadings = false;
}

function startStream() {
  openStream({
    onState: (connected) => {
      const returned = connected && state.streamLive === false;
      setStatus({ streamLive: connected });
      if (returned && !document.hidden) catchUp();
    },
    onEvent: (type, payload) => {
      if (type === 'connected' && typeof payload.collectionPaused === 'boolean') setStatus({ paused: payload.collectionPaused });
      if (type === 'sync') {
        setStatus({ lastSyncAt: payload.syncedAt || payload.ts || new Date().toISOString(), syncing: false });
        refreshSoon();
        liveSoon();
      }
      if (type === 'status') {
        setStatus({
          paused: Boolean(payload.collectionPaused ?? payload.syncPaused ?? state.paused),
          syncing: Boolean(payload.syncInProgress),
        });
      }
      if (type === 'alert' && payload.message) toast(payload.message, payload.level === 'critical' ? 'err' : 'warn', { timeout: 8000 });
      if (type === 'settings') {
        loadSettings();
        loadWarnings();
      }
      if (type === 'ingest') {
        refreshSoon();
        liveSoon();
      }
      if (current.instance && current.instance.onEvent) current.instance.onEvent(type, payload);
    },
  });
}

/* -------------------------------------------------------------------- HUD */
let dockHud = null;
function renderDock() {
  const dock = $('#hud-dock');
  if (state.prefs.hudDock && !dockHud) {
    dock.hidden = false;
    dockHud = mountHud(dock, { embedded: true, onOpenDashboard: () => navigate('overview') });
    dockHud.feed({ live: state.data.live, accounts: state.data.accounts?.accounts || [] });
  } else if (!state.prefs.hudDock && dockHud) {
    dockHud.destroy();
    dockHud = null;
    dock.hidden = true;
  }
}

async function launchHud() {
  const core = window.__TAURI__ && window.__TAURI__.core;
  if (core && typeof core.invoke === 'function') {
    try {
      await core.invoke('toggle_hud');
      return true;
    } catch (err) {
      // intentional: fall through to browser popup / docked HUD when desktop IPC is unavailable
      console.warn('[wiretok] desktop HUD unavailable', err);
    }
  }
  const popup = window.open('/hud.html', 'wiretok-hud', 'popup=yes,width=380,height=440,resizable=yes');
  if (popup) {
    popup.focus();
    toast(t('hud.popupOpened'), 'info', { timeout: 3000 });
  } else {
    setPrefs({ hudDock: true });
    toast(t('hud.docked'), 'info');
  }
}

/* ------------------------------------------------------------- commands */
function commands() {
  const nav = VIEWS.map((v) => ({ id: 'go-' + v.id, group: t('palette.group.nav'), label: t('nav.' + v.id), icon: v.icon, hint: v.key, run: () => navigate(v.id) }));
  const p = state.prefs;
  const actions = [
    { id: 'sync', group: t('palette.group.actions'), label: t('action.syncNow'), icon: 'refresh-cw', hint: 'S', run: syncNow },
    { id: 'pause', group: t('palette.group.actions'), label: state.paused ? t('action.resumeCollection') : t('action.pauseCollection'), icon: state.paused ? 'play' : 'pause', run: togglePause },
    { id: 'hud', group: t('palette.group.actions'), label: t('header.hud'), icon: 'picture-in-picture-2', hint: 'H', run: launchHud },
    { id: 'dock', group: t('palette.group.actions'), label: p.hudDock ? t('hud.undock') : t('hud.dock'), icon: 'pin', run: () => setPrefs({ hudDock: !p.hudDock }) },
    { id: 'privacy', group: t('palette.group.actions'), label: p.privacy ? t('header.privacyOff') : t('header.privacyOn'), icon: p.privacy ? 'eye' : 'eye-off', hint: 'P', run: () => setPrefs({ privacy: !p.privacy }) },
    { id: 'shortcuts', group: t('palette.group.actions'), label: t('shortcut.title'), icon: 'keyboard', hint: '?', run: openShortcuts },
  ];
  const prefsCmds = [
    { id: 'theme-dark', label: `${t('header.theme')}: ${t('theme.dark')}`, icon: 'moon', run: () => setTheme('dark') },
    { id: 'theme-light', label: `${t('header.theme')}: ${t('theme.light')}`, icon: 'sun', run: () => setTheme('light') },
    { id: 'theme-system', label: `${t('header.theme')}: ${t('theme.system')}`, icon: 'monitor', run: () => setTheme('system') },
    { id: 'lang-en', label: `${t('header.language')}: English`, icon: 'languages', run: () => setPrefs({ lang: 'en' }) },
    { id: 'lang-tr', label: `${t('header.language')}: Türkçe`, icon: 'languages', run: () => setPrefs({ lang: 'tr' }) },
    { id: 'lang-zh', label: `${t('header.language')}: 中文`, icon: 'languages', run: () => setPrefs({ lang: 'zh-CN' }) },
    { id: 'density-auto', label: `${t('settings.density')}: ${t('density.auto')}`, icon: 'sliders-horizontal', run: () => setPrefs({ density: 'auto' }) },
    { id: 'density-compact', label: `${t('settings.density')}: ${t('density.compact')}`, icon: 'sliders-horizontal', run: () => setPrefs({ density: 'compact' }) },
    { id: 'density-normal', label: `${t('settings.density')}: ${t('density.normal')}`, icon: 'sliders-horizontal', run: () => setPrefs({ density: 'normal' }) },
    { id: 'cur-usd', label: `${t('settings.currency')}: USD`, icon: 'coins', run: () => setPrefs({ currency: 'USD' }) },
    { id: 'cur-try', label: `${t('settings.currency')}: TRY`, icon: 'coins', run: () => setPrefs({ currency: 'TRY' }) },
  ].map((c) => ({ ...c, group: t('palette.group.prefs') }));
  const live = state.data.live || {};
  const sessions = [...(live.activeSessions || []), ...(live.recentSessions || [])].slice(0, 12).map((raw) => {
    const s = normalizeSession(raw);
    return {
      id: 'sess-' + s.id,
      group: t('palette.group.sessions'),
      label: `${s.title} · ${harnessName(s.source)}`,
      icon: 'pin',
      keywords: s.id,
      run: () => {
        setPrefs({ pinnedSession: s.id });
        navigate('overview');
      },
    };
  });
  return [...nav, ...actions, ...sessions, ...prefsCmds];
}

/* ------------------------------------------------------------- shortcuts */
document.addEventListener('keydown', (e) => {
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
    e.preventDefault();
    openPalette(commands);
    return;
  }
  if (e.ctrlKey || e.metaKey || e.altKey || isTyping(e) || hasOpenLayer()) return;
  const view = VIEWS.find((v) => v.key === e.key);
  if (view) {
    e.preventDefault();
    navigate(view.id);
    return;
  }
  switch (e.key) {
    case 't':
    case 'T':
      toggleTheme(btnTheme.offsetParent ? btnTheme : $('#seg-theme'));
      break;
    case 'p':
    case 'P':
      setPrefs({ privacy: !state.prefs.privacy });
      break;
    case 's':
    case 'S':
      syncNow();
      break;
    case 'h':
    case 'H':
      launchHud();
      break;
    case '[':
      setPrefs({ sidebar: state.prefs.sidebar === 'collapsed' ? 'expanded' : 'collapsed' });
      break;
    case '?':
      openShortcuts();
      break;
    default:
      return;
  }
  e.preventDefault();
});

/* ------------------------------------------------------------- wiring */
subscribe((keys) => {
  const prefKeys = keys.filter((k) => k.startsWith('prefs.'));
  if (prefKeys.length || keys.some((k) => k.startsWith('status.'))) renderChrome();
  if (keys.includes('prefs.sidebar')) setTimeout(() => {
    placeNavIndicator();
    relayoutSegments();
  }, 30);
  if (keys.includes('prefs.hudDock')) renderDock();
  if (keys.some((k) => k === 'prefs.era' || k === 'prefs.privacy' || k === 'prefs.showRawHops' || k === 'prefs.showProbes')) {
    loadOverview();
    loadAccounts();
    loadHeat(true);
    if (keys.includes('prefs.privacy')) {
      loadLive();
      loadWarnings();
    }
  }
  if (keys.includes('prefs.recentLimit')) loadLive();
  if (keys.includes('prefs.lang') && current.instance) {
    const { id, params } = current;
    current.id = null;
    navigate(id, params);
  }
  if (keys.includes('data.warnings')) markWarnings(navItems[0], current.id);
  if (current.instance && current.instance.update) current.instance.update(keys);
});
onBroadcast((msg) => {
  if (msg.type === 'status' && typeof msg.paused === 'boolean') setStatus({ paused: msg.paused });
});

applyDocumentPrefs();
fillIcons();
renderChrome();
renderDock();
route();
refreshAll().then(loadSettings);
startStream();
// The stream announces every change. These timers only move clocks along and catch a lost stream.
setInterval(() => !document.hidden && !state.streamLive && loadLive(), 8000);
setInterval(() => {
  if (document.hidden) return;
  loadLive();
  loadOverview();
  loadWarnings();
  loadHealth();
  loadAccounts();
  if (!state.streamLive && current.instance && current.instance.onSync) current.instance.onSync();
}, 60000);
setInterval(() => !document.hidden && renderSync(), 30000);
/** Whatever was announced meanwhile is lost, so the open view asks again as well. */
function catchUp() {
  refreshAll();
  if (current.instance && current.instance.onSync) current.instance.onSync();
}
document.addEventListener('visibilitychange', () => {
  if (!document.hidden) catchUp();
});

if ('serviceWorker' in navigator && location.protocol.startsWith('http') && !window.__TAURI__) {
  navigator.serviceWorker.register('/sw.js').catch(() => false); // intentional: offline cache is optional
}

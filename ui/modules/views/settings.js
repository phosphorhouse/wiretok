/* Settings & Maintenance view: collection, context windows & alerts, appearance & HUD, database maintenance. */
import { el, clear, setText } from '../dom.js';
import { icon } from '../../icons.js';
import { get, post, patch, downloadUrl } from '../api.js';
import { state, setPrefs, setData, t } from '../store.js';
import {
  segmented, toggleSwitch, badge, button, iconButton, card, emptyState, skeletonLines, kvList,
} from '../ui.js';
import { toast, confirmDialog } from '../toasts.js';
import {
  fmtBytes, fmtRelative, fmtDateTime, fmtInt, harnessName, HARNESS_IDS, fmtWindow,
} from '../format.js';
import { createCompactBudgetsCard } from './compact-card.js';

const TABS = ['collection', 'context', 'appearance', 'maintenance'];
const POLL_PRESETS_MS = [2000, 4000, 6000, 10000, 15000, 30000, 60000, 120000, 300000];
const BINARY_K_WINDOWS = new Set([16, 32, 64, 128, 256, 512, 1024, 2048]);
const BINARY_M_WINDOWS = new Set([1, 2, 4, 8, 16]);
const MIN_WINDOW = 1024;
const MAX_WINDOW = 100_000_000;

function isSafeKey(k) {
  return k !== '__proto__' && k !== 'constructor' && k !== 'prototype';
}

function safePlainMap(raw) {
  const out = Object.create(null);
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return out;
  for (const [k, v] of Object.entries(raw)) {
    if (k === '__proto__' || k === 'constructor' || k === 'prototype') continue;
    out[k] = v;
  }
  return out;
}

/** Parse window strings like "200K", "512K", "1M", "524288" into an integer token count. */
function parseWindowTokens(raw) {
  const cleaned = String(raw ?? '').trim().replace(/[,\s_]+/g, '');
  if (!cleaned) return null;
  const match = /^(\d+(?:\.\d+)?)([kKmM])?$/.exec(cleaned);
  if (!match) return null;
  const num = Number(match[1]);
  if (!Number.isFinite(num) || num <= 0) return null;
  const suffix = match[2] ? match[2].toLowerCase() : '';
  let tokens;
  if (suffix === 'k') {
    tokens = BINARY_K_WINDOWS.has(num) ? num * 1024 : Math.round(num * 1000);
  } else if (suffix === 'm') {
    tokens = BINARY_M_WINDOWS.has(num) ? num * 1048576 : Math.round(num * 1000000);
  } else {
    tokens = Math.round(num);
  }
  if (!Number.isFinite(tokens) || tokens < MIN_WINDOW || tokens > MAX_WINDOW) return null;
  return tokens;
}

function formatPollOption(ms) {
  if (ms >= 60000 && ms % 60000 === 0) return t('settings.collection.pollMin', { n: ms / 60000 });
  return t('settings.collection.pollSec', { n: Math.round(ms / 1000) });
}

function noticeBox(message, { info = false, action } = {}) {
  return el(
    'div',
    { class: info ? 'notice info' : 'notice' },
    icon(info ? 'info' : 'triangle-alert', { size: 16 }),
    el('div', null, message),
    action || null
  );
}

function mount(root, ctx, params = {}) {
  let destroyed = false;
  let activeTab = TABS.includes(params?.tab) ? params.tab : 'collection';

  let settingsLoading = !state.data.settings;
  let settingsError = null;
  let syncStatus = null;
  let syncSeq = 0;
  let syncLoading = true;
  let syncError = null;
  let maintStats = null;
  let maintLoading = false;
  let maintError = null;
  const rescanning = new Set();
  const pathDrafts = new Map();
  let harnessRenderPending = false;

  function currentSettings() {
    return state.data.settings || {};
  }

  /* -------------------------------------------------------------- API ops */
  async function loadSettingsData() {
    settingsLoading = true;
    settingsError = null;
    renderSettingsErrorBanner();
    try {
      const data = await get('/api/settings');
      if (destroyed) return;
      settingsLoading = false;
      setData('settings', data);
    } catch (err) {
      if (destroyed) return;
      settingsLoading = false;
      settingsError = err.message || 'failed';
      renderSettingsErrorBanner();
    }
  }

  async function saveSettings(body, { message } = {}) {
    try {
      const updated = await patch('/api/settings', body);
      if (destroyed) return null;
      setData('settings', updated);
      toast(message || t('settings.saved'), 'ok', { timeout: 2600 });
      return updated;
    } catch (err) {
      if (!destroyed) {
        toast(t('error.generic', { e: err.message }), 'err');
        syncControlsFromSettings();
      }
      return null;
    }
  }

  async function loadSyncStatus() {
    const seq = ++syncSeq;
    syncLoading = !syncStatus;
    syncError = null;
    renderHarnesses();
    try {
      const data = await get('/api/sync/status');
      if (destroyed || seq !== syncSeq) return;
      syncStatus = data;
      syncLoading = false;
      syncError = null;
      renderWatcher();
      renderHarnesses();
    } catch (err) {
      if (destroyed || seq !== syncSeq) return;
      syncLoading = false;
      syncError = err.message || 'failed';
      renderHarnesses();
    }
  }

  async function loadMaintenanceStats() {
    maintLoading = !maintStats;
    maintError = null;
    renderMaintenance();
    try {
      const data = await get('/api/maintenance/stats');
      if (destroyed) return;
      maintStats = data;
      maintLoading = false;
      maintError = null;
      renderMaintenance();
    } catch (err) {
      if (destroyed) return;
      maintLoading = false;
      maintError = err.message || 'failed';
      renderMaintenance();
    }
  }

  /* ------------------------------------------------------------ top tabs */
  const tabSeg = segmented({
    id: 'seg-settings-tab',
    label: t('settings.tabs'),
    value: activeTab,
    options: [
      { value: 'collection', label: t('settings.tab.collection'), icon: 'radio' },
      { value: 'context', label: t('settings.tab.context'), icon: 'gauge' },
      { value: 'appearance', label: t('settings.tab.appearance'), icon: 'sliders-horizontal' },
      { value: 'maintenance', label: t('settings.tab.maintenance'), icon: 'hard-drive' },
    ],
    onChange: (next) => {
      switchTab(next, { pushRoute: true });
    },
  });
  const navBar = el('div', { class: 'settings-nav' }, tabSeg);
  const errorSlot = el('div');

  function renderSettingsErrorBanner() {
    clear(errorSlot);
    if (settingsError) {
      errorSlot.appendChild(
        noticeBox(t('settings.loadFailed', { e: settingsError }), {
          action: button(t('action.retry'), { size: 'sm', onClick: () => loadSettingsData() }),
        })
      );
    }
  }

  /* =================================================== TAB 1: COLLECTION */
  const globalStatusSlot = el('span');
  const globalDescNode = el('p', null, t('settings.collection.globalDesc'));
  const globalSwitch = toggleSwitch({
    id: 'sw-collection-global',
    lg: true,
    checked: !state.paused,
    label: t('settings.collection.globalLabel'),
    onChange: async () => {
      globalSwitch.disabled = true;
      try {
        if (ctx && typeof ctx.togglePause === 'function') {
          await ctx.togglePause();
        }
      } finally {
        if (!destroyed) {
          globalSwitch.disabled = false;
          renderGlobalPause();
          loadSyncStatus();
        }
      }
    },
  });

  function renderGlobalPause() {
    const running = !state.paused;
    globalSwitch.set(running);
    setText(globalDescNode, running ? t('settings.collection.globalDesc') : t('settings.collection.globalDescPaused'));
    globalStatusSlot.replaceChildren(
      badge(running ? t('sync.live') : t('sync.paused'), running ? 'accent' : 'amber')
    );
  }

  const pollSelect = el('select', {
    id: 'sel-poll-interval',
    class: 'select',
    'aria-label': t('settings.collection.pollLabel'),
    onchange: async () => {
      const ms = Number(pollSelect.value);
      if (!Number.isFinite(ms)) return;
      pollSelect.disabled = true;
      await saveSettings({ poll_interval_ms: ms });
      if (!destroyed) pollSelect.disabled = false;
    },
  });

  function populatePollSelect(currentMs) {
    const values = POLL_PRESETS_MS.slice();
    const num = Number(currentMs);
    if (Number.isFinite(num) && num >= 2000 && !values.includes(num)) {
      values.push(num);
      values.sort((a, b) => a - b);
    }
    clear(pollSelect);
    for (const ms of values) {
      pollSelect.appendChild(el('option', { value: String(ms) }, formatPollOption(ms)));
    }
    pollSelect.value = String(Number.isFinite(num) && num >= 2000 ? num : 6000);
  }

  const rustSwitch = toggleSwitch({
    id: 'sw-rust-scanner',
    checked: Boolean(currentSettings().use_rust_scanner),
    label: t('settings.collection.rustLabel'),
    onChange: async (next) => {
      rustSwitch.disabled = true;
      await saveSettings({ use_rust_scanner: next });
      if (!destroyed) rustSwitch.disabled = false;
    },
  });

  const collectionCard = card({
    title: t('settings.collection.title'),
    sub: t('settings.collection.sub'),
    testId: 'settings-collection-card',
    body: [
      el(
        'div',
        { class: 'set-row' },
        el(
          'div',
          null,
          el('div', { class: 'row' }, el('h4', null, el('label', { for: 'sw-collection-global' }, t('settings.collection.globalLabel'))), globalStatusSlot),
          globalDescNode
        ),
        globalSwitch
      ),
      el(
        'div',
        { class: 'set-row' },
        el(
          'div',
          null,
          el('h4', null, el('label', { for: 'sel-poll-interval' }, t('settings.collection.pollLabel'))),
          el('p', null, t('settings.collection.pollDesc'))
        ),
        pollSelect
      ),
      el(
        'div',
        { class: 'set-row' },
        el(
          'div',
          null,
          el('h4', null, el('label', { for: 'sw-rust-scanner' }, t('settings.collection.rustLabel'))),
          el('p', null, t('settings.collection.rustDesc'))
        ),
        rustSwitch
      ),
    ],
  });

  const harnessesBody = el('div');
  const harnessesCard = card({
    title: t('settings.harnesses.title'),
    sub: t('settings.harnesses.sub'),
    testId: 'settings-harnesses-card',
    actions: [
      button(t('settings.harnesses.refresh'), {
        size: 'sm',
        variant: 'ghost',
        iconName: 'refresh-cw',
        onClick: () => loadSyncStatus(),
      }),
      button(t('action.syncNow'), {
        size: 'sm',
        iconName: 'play',
        onClick: () => ctx && typeof ctx.syncNow === 'function' && ctx.syncNow(),
      }),
    ],
    body: harnessesBody,
  });

  function renderHarnesses({ force = false } = {}) {
    if (!force && document.activeElement && harnessesBody.contains(document.activeElement) && document.activeElement.tagName === 'INPUT') {
      harnessRenderPending = true;
      return;
    }
    harnessRenderPending = false;
    clear(harnessesBody);
    if (syncLoading && !syncStatus) {
      harnessesBody.appendChild(skeletonLines(4));
      return;
    }
    if (syncError && !syncStatus) {
      harnessesBody.appendChild(
        noticeBox(t('settings.harnesses.loadFailed', { e: syncError }), {
          action: button(t('action.retry'), { size: 'sm', onClick: () => loadSyncStatus() }),
        })
      );
      return;
    }
    const statusMap = new Map((syncStatus?.sources || []).map((s) => [s.id, s]));
    const settings = currentSettings();
    const disabledSet = new Set(settings.disabled_sources || []);
    const customPaths = safePlainMap(settings.custom_paths);

    const grid = el('div', { class: 'harness-grid' });
    for (const id of HARNESS_IDS) {
      const info = statusMap.get(id) || {};
      const enabled = info.enabled !== undefined ? Boolean(info.enabled) : !disabledSet.has(id);
      const detected = Boolean(info.detected);
      const name = harnessName(id);
      const dotCls = info.error ? 'dot crit' : enabled && !state.paused && detected ? 'dot ok' : 'dot idle';

      const sw = toggleSwitch({
        id: `sw-harness-${id}`,
        checked: enabled,
        label: t('settings.harness.enableAria', { n: name }),
        onChange: async (next) => {
          sw.disabled = true;
          try {
            await post('/api/sync/source', { source: id, enabled: next });
            if (destroyed) return;
            toast(next ? t('harness.resumed', { n: name }) : t('harness.paused', { n: name }), 'ok');
            await loadSyncStatus();
          } catch (err) {
            if (!destroyed) {
              sw.set(!next);
              toast(t('error.generic', { e: err.message }), 'err');
            }
          } finally {
            if (!destroyed) sw.disabled = false;
          }
        },
      });

      const rawPath = customPaths[id];
      const savedPath = Array.isArray(rawPath) ? rawPath.join('; ') : typeof rawPath === 'string' ? rawPath : '';
      const initialPath = pathDrafts.has(id) ? pathDrafts.get(id) : savedPath;
      const pathInputId = `inp-path-${id}`;
      const pathInput = el('input', {
        id: pathInputId,
        type: 'text',
        class: 'input mono pii',
        value: initialPath,
        placeholder: t('settings.harness.pathPlaceholder'),
        'aria-label': `${name}: ${t('settings.harness.pathLabel')}`,
      });
      pathInput.addEventListener('input', () => {
        if (pathInput.value === savedPath) pathDrafts.delete(id);
        else pathDrafts.set(id, pathInput.value);
      });
      pathInput.addEventListener('blur', () => {
        if (harnessRenderPending && !destroyed) {
          queueMicrotask(() => {
            if (!destroyed && harnessRenderPending) renderHarnesses();
          });
        }
      });

      const savePath = async () => {
        const nextVal = pathInput.value.trim();
        const nextPaths = safePlainMap(currentSettings().custom_paths);
        if (nextVal) nextPaths[id] = nextVal;
        else delete nextPaths[id];
        savePathBtn.disabled = true;
        const saved = await saveSettings(
          { custom_paths: nextPaths },
          { message: nextVal ? t('settings.harness.pathSaved', { n: name }) : t('settings.harness.pathCleared', { n: name }) }
        );
        if (!destroyed) {
          savePathBtn.disabled = false;
          if (saved) pathDrafts.delete(id);
        }
      };

      const savePathBtn = button(t('action.save'), {
        size: 'sm',
        iconName: 'save',
        onClick: savePath,
      });

      pathInput.addEventListener('keydown', (e) => {
        if (e.key === 'Enter') {
          e.preventDefault();
          savePath();
        }
      });

      const isScanning = rescanning.has(id);
      const rescanBtn = button(isScanning ? t('settings.harness.rescanning') : t('settings.harness.rescan'), {
        size: 'sm',
        variant: 'ghost',
        iconName: 'rotate-ccw',
        disabled: isScanning,
        onClick: async () => {
          rescanning.add(id);
          renderHarnesses({ force: true });
          try {
            const res = await post('/api/sync/trigger', { source: id, full: true }, { timeoutMs: 120000 });
            if (destroyed) return;
            toast(t('settings.harness.rescanDone', { n: name, c: fmtInt(res.totalInserted ?? 0) }), 'ok');
            await loadSyncStatus();
            if (ctx && typeof ctx.refresh === 'function') ctx.refresh();
          } catch (err) {
            if (!destroyed) toast(t('error.generic', { e: err.message }), 'err');
          } finally {
            rescanning.delete(id);
            if (!destroyed) renderHarnesses();
          }
        },
      });

      const cardEl = el(
        'article',
        { class: 'harness-card', 'data-testid': `harness-card-${id}` },
        el(
          'div',
          { class: 'harness-card-top' },
          el('span', { class: dotCls, 'aria-hidden': 'true' }),
          el('strong', null, name),
          badge(detected ? t('settings.harness.detected') : t('settings.harness.notDetected'), detected ? 'accent' : ''),
          sw
        ),
        el(
          'div',
          { class: 'meta' },
          el('span', null, t('settings.harness.rows', { n: fmtInt(info.row_count ?? 0) })),
          el(
            'span',
            null,
            info.last_sync_at ? t('settings.harness.lastSync', { t: fmtRelative(info.last_sync_at) }) : t('settings.harness.neverSynced')
          )
        ),
        info.error ? noticeBox(String(info.error)) : null,
        el(
          'label',
          { class: 'field', for: pathInputId },
          el('span', null, t('settings.harness.pathLabel')),
          pathInput
        ),
        el('div', { class: 'row' }, savePathBtn, el('span', { class: 'grow' }), rescanBtn)
      );
      grid.appendChild(cardEl);
    }
    harnessesBody.appendChild(grid);
  }

  const watchMode = segmented({
    id: 'seg-watch-mode', label: t('timing4.watcher'), value: currentSettings().watch_mode || 'auto',
    options: [
      { value: 'auto', label: t('timing4.auto') },
      { value: 'poll', label: t('timing4.poll') },
    ],
    onChange: async (value) => {
      const options = watchMode.querySelectorAll('button');
      options.forEach((option) => { option.disabled = true; });
      try {
        if (await saveSettings({ watch_mode: value })) await loadSyncStatus();
      } finally {
        options.forEach((option) => { option.disabled = false; });
      }
    },
  });
  const watcherStats = el('div');
  const watcherCard = card({
    title: t('timing4.watcher'), sub: t('timing4.watcherDesc'), actions: watchMode,
    body: watcherStats, testId: 'settings-watcher-card',
  });
  function renderWatcher() {
    const watcher = syncStatus?.watcher ?? state.data.health?.watcher ?? {};
    const mode = ['watch', 'poll', 'paused'].includes(watcher.mode) ? t('timing4.mode.' + watcher.mode) : '--';
    watcherStats.replaceChildren(kvList([
      [t('timing4.activeMode'), mode],
      [t('timing4.interval'), watcher.activeTierMs != null ? t('settings.collection.pollSec', { n: watcher.activeTierMs / 1000 }) : '--'],
      [t('timing4.targets'), fmtInt(watcher.watchedCount)],
      [t('timing4.events'), fmtInt(watcher.watchEventsTotal)],
      [t('timing4.lastHarness'), harnessName(watcher.lastWatchSource, { knownOnly: true })],
    ]));
  }
  const panelCollection = el('div', { class: 'stack', 'data-panel': 'collection' }, collectionCard, watcherCard, harnessesCard);

  /* ====================================================== TAB 2: CONTEXT */
  const overrideKeyInput = el('input', {
    id: 'inp-override-key',
    type: 'text',
    class: 'input mono',
    placeholder: t('settings.ctx.keyPlaceholder'),
  });
  const overrideSizeInput = el('input', {
    id: 'inp-override-size',
    type: 'text',
    class: 'input mono',
    placeholder: t('settings.ctx.sizePlaceholder'),
  });

  async function addOverride() {
    const key = overrideKeyInput.value.trim();
    if (!key || !isSafeKey(key) || key.length > 120) {
      toast(t('settings.ctx.invalidKey'), 'warn');
      overrideKeyInput.focus();
      return;
    }
    const tokens = parseWindowTokens(overrideSizeInput.value);
    if (!tokens) {
      toast(t('settings.ctx.invalidSize'), 'warn');
      overrideSizeInput.focus();
      return;
    }
    const next = safePlainMap(currentSettings().context_window_overrides);
    next[key] = tokens;
    addOverrideBtn.disabled = true;
    const saved = await saveSettings(
      { context_window_overrides: next },
      { message: t('settings.ctx.overrideAdded', { k: key }) }
    );
    if (!destroyed) {
      addOverrideBtn.disabled = false;
      if (saved) {
        overrideKeyInput.value = '';
        overrideSizeInput.value = '';
        if (ctx && typeof ctx.refresh === 'function') ctx.refresh();
      }
    }
  }

  const addOverrideBtn = button(t('settings.ctx.add'), {
    variant: 'primary',
    iconName: 'plus',
    onClick: addOverride,
  });

  const onOverrideKeyDown = (e) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      addOverride();
    }
  };
  overrideKeyInput.addEventListener('keydown', onOverrideKeyDown);
  overrideSizeInput.addEventListener('keydown', onOverrideKeyDown);

  const overridesTableSlot = el('div', { class: 'mt-14' });

  function renderOverridesTable() {
    clear(overridesTableSlot);
    if (settingsLoading && !state.data.settings) {
      overridesTableSlot.appendChild(skeletonLines(3));
      return;
    }
    const overrides = safePlainMap(currentSettings().context_window_overrides);
    const entries = Object.entries(overrides).sort(([a], [b]) => a.localeCompare(b));
    if (!entries.length) {
      overridesTableSlot.appendChild(emptyState(t('settings.ctx.empty')));
      return;
    }
    const tbody = el('tbody');
    for (const [key, val] of entries) {
      const editInput = el('input', {
        type: 'text',
        class: 'input mono',
        value: fmtWindow(val),
        'aria-label': `${t('settings.ctx.colTokens')}: ${key}`,
      });
      const saveRow = async () => {
        const parsed = parseWindowTokens(editInput.value);
        if (!parsed) {
          toast(t('settings.ctx.invalidSize'), 'warn');
          editInput.focus();
          return;
        }
        const next = safePlainMap(currentSettings().context_window_overrides);
        next[key] = parsed;
        const saved = await saveSettings(
          { context_window_overrides: next },
          { message: t('settings.ctx.overrideAdded', { k: key }) }
        );
        if (saved && ctx && typeof ctx.refresh === 'function') ctx.refresh();
      };
      editInput.addEventListener('keydown', (e) => {
        if (e.key === 'Enter') {
          e.preventDefault();
          saveRow();
        }
      });

      const saveBtn = iconButton('check', t('settings.ctx.saveAria', { k: key }), {
        size: 14,
        onClick: saveRow,
      });
      const delBtn = iconButton('trash-2', t('settings.ctx.removeAria', { k: key }), {
        size: 14,
        onClick: async () => {
          const next = safePlainMap(currentSettings().context_window_overrides);
          delete next[key];
          const saved = await saveSettings(
            { context_window_overrides: next },
            { message: t('settings.ctx.overrideRemoved', { k: key }) }
          );
          if (saved && ctx && typeof ctx.refresh === 'function') ctx.refresh();
        },
      });

      tbody.appendChild(
        el(
          'tr',
          null,
          el('td', { class: 'mono' }, key),
          el('td', { class: 'mono' }, editInput),
          el('td', { class: 'num' }, fmtInt(val)),
          el('td', { class: 'num' }, el('span', { class: 'row', style: { justifyContent: 'flex-end' } }, saveBtn, delBtn))
        )
      );
    }

    overridesTableSlot.appendChild(
      el(
        'div',
        { class: 'table-wrap' },
        el(
          'table',
          { class: 'tbl override-tbl' },
          el(
            'thead',
            null,
            el(
              'tr',
              null,
              el('th', null, t('settings.ctx.colKey')),
              el('th', null, t('settings.ctx.colWindow')),
              el('th', { class: 'num' }, t('settings.ctx.colTokens')),
              el('th', { class: 'num' }, t('settings.ctx.colActions'))
            )
          ),
          tbody
        )
      )
    );
  }

  const overridesCard = card({
    title: t('settings.ctx.title'),
    sub: t('settings.ctx.sub'),
    testId: 'settings-overrides-card',
    body: [
      noticeBox(t('settings.ctx.precedenceNote'), { info: true }),
      el(
        'div',
        { class: 'row mt-14', style: { alignItems: 'flex-end' } },
        el('label', { class: 'field grow', for: 'inp-override-key' }, el('span', null, t('settings.ctx.keyLabel')), overrideKeyInput),
        el('label', { class: 'field', for: 'inp-override-size' }, el('span', null, t('settings.ctx.sizeLabel')), overrideSizeInput),
        addOverrideBtn
      ),
      overridesTableSlot,
    ],
  });

  /* ---- Compaction sliders & Alerts */
  const warnSlider = el('input', {
    id: 'rng-warn-pct',
    type: 'range',
    min: '10',
    max: '95',
    step: '1',
    value: '65',
  });
  const warnOut = el('output', { for: 'rng-warn-pct' }, '65%');
  const critSlider = el('input', {
    id: 'rng-crit-pct',
    type: 'range',
    min: '15',
    max: '99',
    step: '1',
    value: '80',
  });
  const critOut = el('output', { for: 'rng-crit-pct' }, '80%');

  function enforceSliderBounds(source) {
    let w = Math.min(95, Math.max(10, Math.round(Number(warnSlider.value) || 65)));
    let c = Math.min(99, Math.max(15, Math.round(Number(critSlider.value) || 80)));
    if (source === 'warn' && c <= w) {
      c = Math.min(99, w + 1);
    } else if (source === 'crit' && c <= w) {
      c = Math.min(99, w + 1);
    }
    warnSlider.value = String(w);
    critSlider.value = String(c);
    setText(warnOut, `${w}%`);
    setText(critOut, `${c}%`);
    return { w, c };
  }

  warnSlider.addEventListener('input', () => enforceSliderBounds('warn'));
  critSlider.addEventListener('input', () => enforceSliderBounds('crit'));
  warnSlider.addEventListener('change', () => {
    const { w, c } = enforceSliderBounds('warn');
    saveSettings({ compaction_warn_pct: w, compaction_crit_pct: c });
  });
  critSlider.addEventListener('change', () => {
    const { w, c } = enforceSliderBounds('crit');
    saveSettings({ compaction_warn_pct: w, compaction_crit_pct: c });
  });

  function currentAlerts() {
    const a = currentSettings().alerts || {};
    return {
      enabled: a.enabled !== undefined ? Boolean(a.enabled) : true,
      compaction_warn: a.compaction_warn !== undefined ? Boolean(a.compaction_warn) : true,
      compaction_crit: a.compaction_crit !== undefined ? Boolean(a.compaction_crit) : true,
      daily_budget_usd: Number(a.daily_budget_usd ?? 0) || 0,
      quota_low_pct: Number(a.quota_low_pct ?? 15) || 15,
    };
  }

  async function saveAlertPatch(delta) {
    const next = { ...currentAlerts(), ...delta };
    await saveSettings({ alerts: next });
  }

  const alertsEnabledSw = toggleSwitch({
    id: 'sw-alerts-enabled',
    checked: true,
    label: t('settings.alerts.enabledLabel'),
    onChange: (v) => {
      alertWarnSw.disabled = !v;
      alertCritSw.disabled = !v;
      saveAlertPatch({ enabled: v });
    },
  });
  const alertWarnSw = toggleSwitch({
    id: 'sw-alerts-warn',
    checked: true,
    label: t('settings.alerts.compactionWarnLabel'),
    onChange: (v) => saveAlertPatch({ compaction_warn: v }),
  });
  const alertCritSw = toggleSwitch({
    id: 'sw-alerts-crit',
    checked: true,
    label: t('settings.alerts.compactionCritLabel'),
    onChange: (v) => saveAlertPatch({ compaction_crit: v }),
  });

  const dailyBudgetInput = el('input', {
    id: 'inp-daily-budget',
    type: 'number',
    class: 'input mono',
    min: '0',
    step: '0.5',
    value: '0',
  });
  const saveBudget = () => {
    const n = Number(dailyBudgetInput.value);
    if (!Number.isFinite(n) || n < 0) {
      toast(t('settings.invalidNumber'), 'warn');
      return;
    }
    saveAlertPatch({ daily_budget_usd: Math.round(n * 100) / 100 });
  };
  dailyBudgetInput.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      saveBudget();
    }
  });

  const quotaLowInput = el('input', {
    id: 'inp-quota-low',
    type: 'number',
    class: 'input mono',
    min: '1',
    max: '100',
    step: '1',
    value: '15',
  });
  const saveQuotaLow = () => {
    const n = Math.round(Number(quotaLowInput.value));
    if (!Number.isFinite(n) || n < 1 || n > 100) {
      toast(t('settings.invalidNumber'), 'warn');
      return;
    }
    quotaLowInput.value = String(n);
    saveAlertPatch({ quota_low_pct: n });
  };
  quotaLowInput.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      saveQuotaLow();
    }
  });

  const alertsCard = card({
    title: t('settings.alerts.title'),
    sub: t('settings.alerts.sub'),
    testId: 'settings-alerts-card',
    body: [
      el(
        'div',
        { class: 'set-row' },
        el('div', null, el('h4', null, el('label', { for: 'rng-warn-pct' }, t('settings.alerts.warnLabel'))), el('p', null, t('settings.alerts.warnDesc'))),
        el('div', { class: 'range-row' }, warnSlider, warnOut)
      ),
      el(
        'div',
        { class: 'set-row' },
        el('div', null, el('h4', null, el('label', { for: 'rng-crit-pct' }, t('settings.alerts.critLabel'))), el('p', null, t('settings.alerts.critDesc'))),
        el('div', { class: 'range-row' }, critSlider, critOut)
      ),
      el(
        'div',
        { class: 'set-row' },
        el('div', null, el('h4', null, el('label', { for: 'sw-alerts-enabled' }, t('settings.alerts.enabledLabel'))), el('p', null, t('settings.alerts.enabledDesc'))),
        alertsEnabledSw
      ),
      el(
        'div',
        { class: 'set-row' },
        el('div', null, el('h4', null, el('label', { for: 'sw-alerts-warn' }, t('settings.alerts.compactionWarnLabel'))), el('p', null, t('settings.alerts.compactionWarnDesc'))),
        alertWarnSw
      ),
      el(
        'div',
        { class: 'set-row' },
        el('div', null, el('h4', null, el('label', { for: 'sw-alerts-crit' }, t('settings.alerts.compactionCritLabel'))), el('p', null, t('settings.alerts.compactionCritDesc'))),
        alertCritSw
      ),
      el(
        'div',
        { class: 'set-row' },
        el('div', null, el('h4', null, el('label', { for: 'inp-daily-budget' }, t('settings.alerts.dailyBudgetLabel'))), el('p', null, t('settings.alerts.dailyBudgetDesc'))),
        el('div', { class: 'row' }, dailyBudgetInput, button(t('action.save'), { size: 'sm', onClick: saveBudget }))
      ),
      el(
        'div',
        { class: 'set-row' },
        el('div', null, el('h4', null, el('label', { for: 'inp-quota-low' }, t('settings.alerts.quotaLowLabel'))), el('p', null, t('settings.alerts.quotaLowDesc'))),
        el('div', { class: 'row' }, quotaLowInput, button(t('action.save'), { size: 'sm', onClick: saveQuotaLow }))
      ),
    ],
  });

  const hideProbesSw = toggleSwitch({
    id: 'sw-hide-probes',
    checked: true,
    label: t('settings.hygiene.hideProbesLabel'),
    onChange: async (next) => {
      hideProbesSw.disabled = true;
      const saved = await saveSettings({ hide_probes: next });
      if (!destroyed) {
        hideProbesSw.disabled = false;
        if (saved) {
          setPrefs({ showProbes: !next });
          if (ctx && typeof ctx.refresh === 'function') ctx.refresh();
        }
      }
    },
  });

  const mergeHopsSw = toggleSwitch({
    id: 'sw-merge-hops',
    checked: true,
    label: t('settings.hygiene.mergeHopsLabel'),
    onChange: async (next) => {
      mergeHopsSw.disabled = true;
      const saved = await saveSettings({ merge_proxy_hops: next });
      if (!destroyed) {
        mergeHopsSw.disabled = false;
        if (saved) {
          setPrefs({ showRawHops: !next });
          if (ctx && typeof ctx.refresh === 'function') ctx.refresh();
        }
      }
    },
  });

  const hygieneCard = card({
    title: t('settings.hygiene.title'),
    sub: t('settings.hygiene.sub'),
    testId: 'settings-hygiene-card',
    body: [
      el(
        'div',
        { class: 'set-row' },
        el('div', null, el('h4', null, el('label', { for: 'sw-hide-probes' }, t('settings.hygiene.hideProbesLabel'))), el('p', null, t('settings.hygiene.hideProbesDesc'))),
        hideProbesSw
      ),
      el(
        'div',
        { class: 'set-row' },
        el('div', null, el('h4', null, el('label', { for: 'sw-merge-hops' }, t('settings.hygiene.mergeHopsLabel'))), el('p', null, t('settings.hygiene.mergeHopsDesc'))),
        mergeHopsSw
      ),
    ],
  });

  const compactBudgets = createCompactBudgetsCard({
    currentSettings,
    saveSettings,
    parseWindowTokens,
    onAfterChange: () => {
      if (ctx && typeof ctx.refresh === 'function') ctx.refresh();
    },
    isDestroyed: () => destroyed,
  });

  const panelContext = el('div', { class: 'stack', 'data-panel': 'context' }, overridesCard, compactBudgets.node, alertsCard, hygieneCard);

  /* =================================================== TAB 3: APPEARANCE */
  const themeSeg = segmented({
    id: 'seg-set-theme',
    label: t('settings.appearance.themeLabel'),
    value: state.prefs.theme,
    options: [
      { value: 'system', label: t('theme.system'), icon: 'monitor' },
      { value: 'dark', label: t('theme.dark'), icon: 'moon' },
      { value: 'light', label: t('theme.light'), icon: 'sun' },
    ],
    onChange: (v) => setPrefs({ theme: v }),
  });

  const langSeg = segmented({
    id: 'seg-set-lang',
    label: t('settings.appearance.langLabel'),
    value: state.prefs.lang,
    options: [
      { value: 'en', label: 'EN' },
      { value: 'tr', label: 'TR' },
      { value: 'zh-CN', label: '中文' },
    ],
    onChange: (v) => setPrefs({ lang: v }),
  });

  const densitySeg = segmented({
    id: 'seg-set-density',
    label: t('settings.density'),
    value: state.prefs.density,
    options: [
      { value: 'auto', label: t('density.auto') },
      { value: 'compact', label: t('density.compact') },
      { value: 'normal', label: t('density.normal') },
    ],
    onChange: (v) => setPrefs({ density: v }),
  });

  const currencySeg = segmented({
    id: 'seg-set-currency',
    label: t('settings.currency'),
    value: state.prefs.currency,
    options: [
      { value: 'USD', label: 'USD' },
      { value: 'TRY', label: 'TRY' },
    ],
    onChange: (v) => {
      setPrefs({ currency: v });
      saveSettings({ currency: v });
    },
  });

  const fxInput = el('input', {
    id: 'inp-fx-rate',
    type: 'number',
    class: 'input mono',
    min: '0.01',
    step: '0.01',
    value: String(currentSettings().fx_usd_try ?? ''),
  });
  const fxUpdatedNote = el('span', { class: 'fs-xs t-3' });

  const saveFx = async () => {
    const rate = Number(fxInput.value);
    if (!Number.isFinite(rate) || rate <= 0) {
      toast(t('settings.invalidNumber'), 'warn');
      return;
    }
    const saved = await saveSettings({ fx_usd_try: rate });
    if (saved && ctx && typeof ctx.refresh === 'function') ctx.refresh();
  };
  fxInput.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      saveFx();
    }
  });

  const privacySw = toggleSwitch({
    id: 'sw-privacy-default',
    checked: Boolean(state.prefs.privacy),
    label: t('settings.appearance.privacyLabel'),
    onChange: async (next) => {
      setPrefs({ privacy: next });
      await saveSettings({ privacy_mask: next });
    },
  });

  const recentSeg = segmented({
    id: 'seg-set-recent',
    label: t('settings.appearance.recentLabel'),
    value: String(state.prefs.recentLimit || 6),
    options: ['3', '6', '12', '24'].map((n) => ({ value: n, label: n })),
    onChange: (v) => {
      const limit = Number(v);
      setPrefs({ recentLimit: limit });
      saveSettings({ recent_limit: limit });
    },
  });

  const appearanceCard = card({
    title: t('settings.appearance.title'),
    sub: t('settings.appearance.sub'),
    testId: 'settings-appearance-card',
    body: [
      el(
        'div',
        { class: 'set-row' },
        el('div', null, el('h4', null, t('settings.appearance.themeLabel')), el('p', null, t('settings.appearance.themeDesc'))),
        themeSeg
      ),
      el(
        'div',
        { class: 'set-row' },
        el('div', null, el('h4', null, t('settings.appearance.langLabel')), el('p', null, t('settings.appearance.langDesc'))),
        langSeg
      ),
      el(
        'div',
        { class: 'set-row' },
        el('div', null, el('h4', null, t('settings.density')), el('p', null, t('settings.appearance.densityDesc'))),
        densitySeg
      ),
      el(
        'div',
        { class: 'set-row' },
        el('div', null, el('h4', null, t('settings.currency')), el('p', null, t('settings.appearance.currencyDesc'))),
        currencySeg
      ),
      el(
        'div',
        { class: 'set-row' },
        el(
          'div',
          null,
          el('h4', null, el('label', { for: 'inp-fx-rate' }, t('settings.appearance.fxLabel'))),
          el('p', null, t('settings.appearance.fxDesc'), ' ', fxUpdatedNote)
        ),
        el('div', { class: 'row' }, fxInput, button(t('action.save'), { size: 'sm', onClick: saveFx }))
      ),
      el(
        'div',
        { class: 'set-row' },
        el('div', null, el('h4', null, el('label', { for: 'sw-privacy-default' }, t('settings.appearance.privacyLabel'))), el('p', null, t('settings.appearance.privacyDesc'))),
        privacySw
      ),
      el(
        'div',
        { class: 'set-row' },
        el('div', null, el('h4', null, t('settings.appearance.recentLabel')), el('p', null, t('settings.appearance.recentDesc'))),
        recentSeg
      ),
    ],
  });

  const hudModeSeg = segmented({
    id: 'seg-hud-mode',
    label: t('settings.hud.modeLabel'),
    value: state.prefs.hudMode || 'micro',
    options: [
      { value: 'micro', label: t('settings.hud.modeMicro') },
      { value: 'strip', label: t('settings.hud.modeStrip') },
      { value: 'card', label: t('settings.hud.modeCard') },
    ],
    onChange: (v) => setPrefs({ hudMode: v }),
  });

  const initOpacity = Math.min(1, Math.max(0.6, Number(state.prefs.hudOpacity ?? 0.94) || 0.94));
  const hudOpacitySlider = el('input', {
    id: 'rng-hud-opacity',
    type: 'range',
    min: '0.6',
    max: '1',
    step: '0.02',
    value: initOpacity.toFixed(2),
  });
  const hudOpacityOut = el('output', { for: 'rng-hud-opacity' }, `${Math.round(initOpacity * 100)}%`);

  hudOpacitySlider.addEventListener('input', () => {
    const val = Math.min(1, Math.max(0.6, Number(hudOpacitySlider.value) || 0.94));
    setText(hudOpacityOut, `${Math.round(val * 100)}%`);
    setPrefs({ hudOpacity: Number(val.toFixed(2)) });
  });
  hudOpacitySlider.addEventListener('change', () => {
    const val = Math.min(1, Math.max(0.6, Number(hudOpacitySlider.value) || 0.94));
    const hudPrefs = safePlainMap(currentSettings().hud_prefs);
    saveSettings({ hud_prefs: { ...hudPrefs, opacity: Number(val.toFixed(2)) } });
  });

  const hudDockSw = toggleSwitch({
    id: 'sw-hud-dock',
    checked: Boolean(state.prefs.hudDock),
    label: t('hud.dock'),
    onChange: (v) => setPrefs({ hudDock: v }),
  });

  const hudCard = card({
    title: t('settings.hud.title'),
    sub: t('settings.hud.sub'),
    testId: 'settings-hud-card',
    actions: button(t('settings.hud.launch'), {
      variant: 'primary',
      size: 'sm',
      iconName: 'picture-in-picture-2',
      onClick: () => ctx && typeof ctx.launchHud === 'function' && ctx.launchHud(),
    }),
    body: [
      el(
        'div',
        { class: 'set-row' },
        el('div', null, el('h4', null, t('settings.hud.modeLabel')), el('p', null, t('settings.hud.modeDesc'))),
        hudModeSeg
      ),
      el(
        'div',
        { class: 'set-row' },
        el('div', null, el('h4', null, el('label', { for: 'rng-hud-opacity' }, t('settings.hud.opacityLabel'))), el('p', null, t('settings.hud.opacityDesc'))),
        el('div', { class: 'range-row' }, hudOpacitySlider, hudOpacityOut)
      ),
      el(
        'div',
        { class: 'set-row' },
        el('div', null, el('h4', null, el('label', { for: 'sw-hud-dock' }, t('hud.dock'))), el('p', null, t('settings.hud.dockDesc'))),
        hudDockSw
      ),
    ],
  });

  const panelAppearance = el('div', { class: 'stack', 'data-panel': 'appearance' }, appearanceCard, hudCard);

  /* ================================================== TAB 4: MAINTENANCE */
  const statsSlot = el('div');
  const dedupSlot = el('div', { class: 'mt-14' });
  const backupsSlot = el('div');

  const statsCard = card({
    title: t('maint.statsTitle'),
    sub: t('maint.statsSub'),
    testId: 'maint-stats-card',
    actions: button(t('maint.refresh'), {
      size: 'sm',
      variant: 'ghost',
      iconName: 'refresh-cw',
      onClick: () => loadMaintenanceStats(),
    }),
    body: [statsSlot, dedupSlot],
  });

  /* ---- Maintenance action rows */
  async function runConfirmedPurge({ title, message, confirmLabel, payload }) {
    const ok = await confirmDialog({
      title,
      message,
      confirmLabel,
      danger: true,
      note: t('maint.backupNote'),
    });
    if (!ok || destroyed) return;
    try {
      const res = await post('/api/maintenance/purge', { ...payload, confirm: true }, { timeoutMs: 120000 });
      if (destroyed) return;
      toast(
        t('maint.purgeDone', {
          req: fmtInt(res.deleted_requests ?? 0),
          ses: fmtInt(res.deleted_sessions ?? 0),
          cur: fmtInt(res.deleted_cursors ?? 0),
          logs: fmtInt(res.truncated_logs ?? 0),
        }),
        'ok'
      );
      await loadMaintenanceStats();
      if (ctx && typeof ctx.refresh === 'function') ctx.refresh();
    } catch (err) {
      if (!destroyed) toast(t('error.generic', { e: err.message }), 'err');
    }
  }

  const olderDaysSelect = el(
    'select',
    { id: 'sel-purge-days', class: 'select', 'aria-label': t('maint.purgeOlderDaysAria') },
    el('option', { value: '30' }, t('maint.daysOption', { n: 30 })),
    el('option', { value: '90' }, t('maint.daysOption', { n: 90 }))
  );

  const purgeSourceSelect = el(
    'select',
    { id: 'sel-purge-source', class: 'select', 'aria-label': t('maint.purgeSourceAria') },
    HARNESS_IDS.map((id) => el('option', { value: id }, harnessName(id)))
  );

  const exportJsonLink = el(
    'a',
    { class: 'btn btn-sm', download: 'wiretok-export.json' },
    icon('download', { size: 14 }),
    el('span', null, t('maint.exportJson'))
  );
  const exportCsvLink = el(
    'a',
    { class: 'btn btn-sm', download: 'wiretok-export.csv' },
    icon('download', { size: 14 }),
    el('span', null, t('maint.exportCsv'))
  );

  function updateExportLinks() {
    const pm = state.prefs.privacy ? 1 : 0;
    exportJsonLink.href = downloadUrl('/api/export', { format: 'json', privacyMask: pm });
    exportCsvLink.href = downloadUrl('/api/export', { format: 'csv', privacyMask: pm });
  }
  updateExportLinks();

  function maintActionRow(title, desc, ...controls) {
    return el(
      'div',
      { class: 'maint-action' },
      el('div', null, el('b', null, title), el('span', null, desc)),
      el('div', { class: 'row' }, ...controls)
    );
  }

  const backfillStatus = el('output', { class: 'fs-xs t-2', 'aria-live': 'polite' });
  const previewTiming = button(t('timing4.preview'), {
    size: 'sm', iconName: 'eye', onClick: () => runBackfill(true),
  });
  const applyTiming = button(t('timing4.backfill'), {
    size: 'sm', iconName: 'clock', onClick: () => runBackfill(false),
  });
  async function runBackfill(dryRun) {
    if (applyTiming.disabled) return;
    previewTiming.disabled = applyTiming.disabled = true;
    try {
      if (!dryRun) {
        const confirmed = await confirmDialog({
          title: t('timing4.backfillTitle'), message: t('timing4.confirmBackfill'),
          confirmLabel: t('timing4.backfill'), note: t('maint.backupNote'),
        });
        if (!confirmed || destroyed) return;
      }
      setText(backfillStatus, t('timing4.scanning'));
      const result = await post('/api/maintenance/backfill-timing', { dryRun }, { timeoutMs: 180000 });
      if (destroyed) return;
      setText(backfillStatus, t(dryRun ? 'timing4.previewResult' : 'timing4.backfillResult', {
        scanned: fmtInt(result.scanned), updated: fmtInt(result.updated), ids: fmtInt(result.newResponseIds),
      }));
      if (!dryRun) {
        await loadMaintenanceStats();
        if (!destroyed) ctx?.refresh?.();
      }
    } catch (err) {
      if (!destroyed) setText(backfillStatus, t('error.generic', { e: err.message }));
    } finally {
      previewTiming.disabled = applyTiming.disabled = false;
    }
  }
  const backfillAction = maintActionRow(t('timing4.backfillTitle'), t('timing4.backfillDesc'), previewTiming, applyTiming);
  backfillAction.appendChild(backfillStatus);
  const actionsGrid = el(
    'div',
    { class: 'maint-actions' },
    maintActionRow(
      t('maint.purgeProbesTitle'),
      t('maint.purgeProbesDesc'),
      button(t('maint.purgeProbesBtn'), {
        size: 'sm',
        variant: 'danger',
        iconName: 'filter',
        onClick: () =>
          runConfirmedPurge({
            title: t('maint.purgeProbesTitle'),
            message: t('maint.purgeProbesConfirm'),
            confirmLabel: t('maint.purgeProbesBtn'),
            payload: { scope: 'probes' },
          }),
      })
    ),
    maintActionRow(
      t('maint.purgeOlderTitle'),
      t('maint.purgeOlderDesc'),
      olderDaysSelect,
      button(t('maint.purgeOlderBtn'), {
        size: 'sm',
        variant: 'danger',
        iconName: 'clock',
        onClick: () => {
          const days = Number(olderDaysSelect.value) || 30;
          runConfirmedPurge({
            title: t('maint.purgeOlderTitle'),
            message: t('maint.purgeOlderConfirm', { days }),
            confirmLabel: t('maint.purgeOlderBtn'),
            payload: { scope: 'older_than', days },
          });
        },
      })
    ),
    maintActionRow(
      t('maint.purgeSourceTitle'),
      t('maint.purgeSourceDesc'),
      purgeSourceSelect,
      button(t('maint.purgeSourceBtn'), {
        size: 'sm',
        variant: 'danger',
        iconName: 'trash-2',
        onClick: () => {
          const sourceTool = purgeSourceSelect.value;
          runConfirmedPurge({
            title: t('maint.purgeSourceTitle'),
            message: t('maint.purgeSourceConfirm', { name: harnessName(sourceTool) }),
            confirmLabel: t('maint.purgeSourceBtn'),
            payload: { scope: 'source', source_tool: sourceTool },
          });
        },
      })
    ),
    maintActionRow(
      t('maint.truncateLogsTitle'),
      t('maint.truncateLogsDesc'),
      button(t('maint.truncateLogsBtn'), {
        size: 'sm',
        variant: 'danger',
        iconName: 'file-text',
        onClick: () =>
          runConfirmedPurge({
            title: t('maint.truncateLogsTitle'),
            message: t('maint.truncateLogsConfirm'),
            confirmLabel: t('maint.truncateLogsBtn'),
            payload: { scope: 'logs' },
          }),
      })
    ),
    maintActionRow(
      t('maint.resetCursorsTitle'),
      t('maint.resetCursorsDesc'),
      button(t('maint.resetCursorsBtn'), {
        size: 'sm',
        variant: 'danger',
        iconName: 'rotate-ccw',
        onClick: () =>
          runConfirmedPurge({
            title: t('maint.resetCursorsTitle'),
            message: t('maint.resetCursorsConfirm'),
            confirmLabel: t('maint.resetCursorsBtn'),
            payload: { scope: 'cursors' },
          }),
      })
    ),
    maintActionRow(
      t('maint.backupNowTitle'),
      t('maint.backupNowDesc'),
      button(t('maint.backupNowBtn'), {
        size: 'sm',
        iconName: 'archive',
        onClick: async () => {
          const ok = await confirmDialog({
            title: t('maint.backupNowTitle'),
            message: t('maint.backupConfirmMsg'),
            confirmLabel: t('maint.backupNowBtn'),
          });
          if (!ok || destroyed) return;
          try {
            const res = await post('/api/maintenance/backup', {}, { timeoutMs: 120000 });
            if (destroyed) return;
            const bk = res.backup || {};
            toast(t('maint.backupDone', { name: bk.name || 'backup', size: fmtBytes(bk.bytes) }), 'ok');
            await loadMaintenanceStats();
          } catch (err) {
            if (!destroyed) toast(t('error.generic', { e: err.message }), 'err');
          }
        },
      })
    ),
    maintActionRow(
      t('maint.vacuumTitle'),
      t('maint.vacuumDesc'),
      button(t('maint.vacuumBtn'), {
        size: 'sm',
        iconName: 'database',
        onClick: async () => {
          const ok = await confirmDialog({
            title: t('maint.vacuumTitle'),
            message: t('maint.vacuumConfirmMsg'),
            confirmLabel: t('maint.vacuumBtn'),
            note: t('maint.backupNote'),
          });
          if (!ok || destroyed) return;
          try {
            const res = await post('/api/maintenance/vacuum', {}, { timeoutMs: 120000 });
            if (destroyed) return;
            toast(
              t('maint.vacuumDone', {
                freed: fmtBytes(Math.max(0, Number(res.freed_bytes) || 0)),
                before: fmtBytes(res.before_bytes),
                after: fmtBytes(res.after_bytes),
              }),
              'ok'
            );
            await loadMaintenanceStats();
          } catch (err) {
            if (!destroyed) toast(t('error.generic', { e: err.message }), 'err');
          }
        },
      })
    ),
    backfillAction,
    maintActionRow(t('maint.exportTitle'), t('maint.exportDesc'), exportJsonLink, exportCsvLink)
  );

  const actionsCard = card({
    title: t('maint.actionsTitle'),
    sub: t('maint.actionsSub'),
    testId: 'maint-actions-card',
    body: actionsGrid,
  });

  const backupsCard = card({
    title: t('maint.backupsTitle'),
    sub: t('maint.backupsSub'),
    testId: 'maint-backups-card',
    body: backupsSlot,
  });

  function renderMaintenance() {
    clear(statsSlot);
    clear(dedupSlot);
    clear(backupsSlot);

    if (maintLoading && !maintStats) {
      statsSlot.appendChild(skeletonLines(3));
      backupsSlot.appendChild(skeletonLines(2));
      return;
    }
    if (maintError && !maintStats) {
      statsSlot.appendChild(
        noticeBox(t('maint.loadFailed', { e: maintError }), {
          action: button(t('action.retry'), { size: 'sm', onClick: () => loadMaintenanceStats() }),
        })
      );
      backupsSlot.appendChild(emptyState(t('maint.noBackups')));
      return;
    }
    if (!maintStats) {
      statsSlot.appendChild(emptyState(t('empty.noData')));
      backupsSlot.appendChild(emptyState(t('maint.noBackups')));
      return;
    }

    const backups = Array.isArray(maintStats.backups) ? maintStats.backups : [];
    const dbMetrics = [
      [t('maint.dbSize'), fmtBytes(maintStats.db_bytes)],
      [t('maint.walSize'), fmtBytes(maintStats.wal_bytes)],
      [t('maint.totalRows'), fmtInt(maintStats.total_rows)],
      [t('maint.visibleRows'), fmtInt(maintStats.visible_rows)],
      [t('maint.mergedRows'), fmtInt(maintStats.merged_rows)],
      [t('maint.backupsCount'), fmtInt(backups.length)],
    ];

    const logs = safePlainMap(maintStats.logs);
    const logMetrics = Object.entries(logs).map(([fileName, info]) => {
      const exists = Boolean(info && info.exists);
      return [fileName, exists ? fmtBytes(info.bytes ?? 0) : t('maint.logMissing')];
    });

    const tile = ([label, val]) =>
      el('div', { class: 'metric' }, el('div', { class: 'm-label', title: label }, label), el('div', { class: 'm-value' }, val));

    statsSlot.appendChild(el('div', { class: 'stat-strip stat-strip-6' }, dbMetrics.map(tile)));
    if (logMetrics.length) {
      statsSlot.appendChild(el('div', { class: 'stat-strip stat-strip-3 mt-8' }, logMetrics.map(tile)));
    }

    const dry = maintStats.dry_run_counts || {};
    const sameDupes = (Number(dry.omniroute_dupes) || 0) + (Number(dry.opencode_dupes) || 0);
    const crossDupes = Number(dry.cross_source_dupes) || 0;
    const probeRows = Number(dry.probe_rows) || 0;
    const wildSpeeds = Number(dry.wild_speed_rows) || 0;
    const totalCleanable = sameDupes + crossDupes + probeRows + wildSpeeds;

    const runDedupBtn = button(t('maint.runDedup'), {
      size: 'sm',
      variant: totalCleanable > 0 ? 'primary' : '',
      iconName: 'git-merge',
      onClick: async () => {
        const ok = await confirmDialog({
          title: t('maint.dedupConfirmTitle'),
          message: t('maint.dedupConfirmMsg'),
          confirmLabel: t('maint.runDedup'),
          note: t('maint.backupNote'),
        });
        if (!ok || destroyed) return;
        runDedupBtn.disabled = true;
        try {
          const res = await post('/api/maintenance/dedup', { dryRun: false }, { timeoutMs: 120000 });
          if (destroyed) return;
          const merged =
            res.total_merged ??
            (Number(res.omniroute_dupes) || 0) + (Number(res.opencode_dupes) || 0) + (Number(res.cross_source_dupes) || 0);
          toast(
            t('maint.dedupDone', {
              n: fmtInt(merged),
              s: fmtInt(res.wild_speed_rows ?? 0),
            }),
            'ok'
          );
          await loadMaintenanceStats();
          if (ctx && typeof ctx.refresh === 'function') ctx.refresh();
        } catch (err) {
          if (!destroyed) toast(t('error.generic', { e: err.message }), 'err');
        } finally {
          if (!destroyed) runDedupBtn.disabled = false;
        }
      },
    });

    if (totalCleanable > 0) {
      dedupSlot.appendChild(
        noticeBox(
          el(
            'div',
            null,
            el('strong', null, t('maint.dedupBannerTitle'), ': '),
            t('maint.dedupBannerSummary', {
              total: fmtInt(totalCleanable),
              same: fmtInt(sameDupes),
              cross: fmtInt(crossDupes),
              probes: fmtInt(probeRows),
              speed: fmtInt(wildSpeeds),
            })
          ),
          { action: runDedupBtn }
        )
      );
    } else {
      dedupSlot.appendChild(noticeBox(t('maint.dedupClean'), { info: true, action: runDedupBtn }));
    }

    if (!backups.length) {
      backupsSlot.appendChild(emptyState(t('maint.noBackups')));
      return;
    }

    backupsSlot.appendChild(
      el(
        'div',
        { class: 'table-wrap' },
        el(
          'table',
          { class: 'tbl' },
          el(
            'thead',
            null,
            el(
              'tr',
              null,
              el('th', null, t('maint.colBackupName')),
              el('th', { class: 'num' }, t('maint.colBackupSize')),
              el('th', { class: 'num' }, t('maint.colBackupCreated'))
            )
          ),
          el(
            'tbody',
            null,
            backups.map((bk) =>
              el(
                'tr',
                null,
                el('td', { class: 'mono pii' }, bk.name || '--'),
                el('td', { class: 'num' }, fmtBytes(bk.bytes)),
                el('td', { class: 'num', title: fmtDateTime(bk.created_at) }, fmtRelative(bk.created_at))
              )
            )
          )
        )
      )
    );
  }

  const panelMaintenance = el('div', { class: 'stack', 'data-panel': 'maintenance' }, statsCard, actionsCard, backupsCard);

  /* --------------------------------------------------- sync & tab routing */
  const panels = {
    collection: panelCollection,
    context: panelContext,
    appearance: panelAppearance,
    maintenance: panelMaintenance,
  };

  function switchTab(next, { pushRoute = false } = {}) {
    const target = TABS.includes(next) ? next : 'collection';
    activeTab = target;
    tabSeg.set(target);
    for (const [id, node] of Object.entries(panels)) {
      node.hidden = id !== target;
    }
    if (target === 'collection' && !syncStatus && !syncLoading) loadSyncStatus();
    if (target === 'context') compactBudgets.activate();
    if (target === 'maintenance' && !maintStats && !maintLoading) loadMaintenanceStats();
    if (pushRoute && ctx && typeof ctx.navigate === 'function') {
      ctx.navigate('settings', { tab: target });
    }
  }

  function syncControlsFromSettings() {
    const s = currentSettings();
    watchMode.set(s.watch_mode === 'poll' ? 'poll' : 'auto');
    renderWatcher();
    populatePollSelect(s.poll_interval_ms);
    rustSwitch.set(Boolean(s.use_rust_scanner));

    const warn = Math.min(95, Math.max(10, Math.round(Number(s.compaction_warn_pct ?? 65) || 65)));
    const crit = Math.min(99, Math.max(warn + 1, Math.round(Number(s.compaction_crit_pct ?? 80) || 80)));
    warnSlider.value = String(warn);
    critSlider.value = String(crit);
    setText(warnOut, `${warn}%`);
    setText(critOut, `${crit}%`);

    const a = currentAlerts();
    alertsEnabledSw.set(a.enabled);
    alertWarnSw.set(a.compaction_warn);
    alertCritSw.set(a.compaction_crit);
    alertWarnSw.disabled = !a.enabled;
    alertCritSw.disabled = !a.enabled;
    if (document.activeElement !== dailyBudgetInput) dailyBudgetInput.value = String(a.daily_budget_usd);
    if (document.activeElement !== quotaLowInput) quotaLowInput.value = String(a.quota_low_pct);

    hideProbesSw.set(s.hide_probes !== undefined ? Boolean(s.hide_probes) : true);
    mergeHopsSw.set(s.merge_proxy_hops !== undefined ? Boolean(s.merge_proxy_hops) : true);

    if (document.activeElement !== fxInput && s.fx_usd_try !== undefined && s.fx_usd_try !== null) {
      fxInput.value = String(s.fx_usd_try);
    }
    setText(fxUpdatedNote, s.fx_updated_at ? t('settings.appearance.fxUpdated', { t: fmtRelative(s.fx_updated_at) }) : '');

    renderOverridesTable();
    compactBudgets.sync();
    renderHarnesses();
  }

  function syncControlsFromPrefs() {
    themeSeg.set(state.prefs.theme);
    langSeg.set(state.prefs.lang);
    densitySeg.set(state.prefs.density);
    currencySeg.set(state.prefs.currency);
    privacySw.set(Boolean(state.prefs.privacy));
    recentSeg.set(String(state.prefs.recentLimit || 6));
    hudModeSeg.set(state.prefs.hudMode || 'micro');
    const op = Math.min(1, Math.max(0.6, Number(state.prefs.hudOpacity ?? 0.94) || 0.94));
    hudOpacitySlider.value = op.toFixed(2);
    setText(hudOpacityOut, `${Math.round(op * 100)}%`);
    hudDockSw.set(Boolean(state.prefs.hudDock));
    updateExportLinks();
  }

  /* --------------------------------------------------------------- mount */
  root.append(navBar, errorSlot, panelCollection, panelContext, panelAppearance, panelMaintenance);

  renderGlobalPause();
  syncControlsFromSettings();
  syncControlsFromPrefs();
  switchTab(activeTab);

  if (!state.data.settings) loadSettingsData();
  loadSyncStatus();
  if (activeTab === 'context') compactBudgets.activate();
  if (activeTab === 'maintenance') loadMaintenanceStats();

  return {
    update(keys) {
      if (destroyed) return;
      if (keys.includes('status.paused')) {
        renderGlobalPause();
        renderHarnesses();
      }
      if (keys.includes('data.settings')) {
        settingsLoading = false;
        settingsError = null;
        renderSettingsErrorBanner();
        syncControlsFromSettings();
      }
      if (keys.some((k) => k.startsWith('prefs.'))) {
        syncControlsFromPrefs();
      }
    },
    setParams(nextParams) {
      if (destroyed) return;
      if (nextParams && nextParams.tab && nextParams.tab !== activeTab) {
        switchTab(nextParams.tab, { pushRoute: false });
      }
    },
    onEvent(type) {
      if (destroyed) return;
      if (type === 'status' || type === 'sync') {
        renderGlobalPause();
        loadSyncStatus();
        if (activeTab === 'context') compactBudgets.activate();
  if (activeTab === 'maintenance') loadMaintenanceStats();
      } else if (type === 'settings') {
        syncControlsFromSettings();
      }
    },
    destroy() {
      destroyed = true;
    },
  };
}

export default { id: 'settings', mount };

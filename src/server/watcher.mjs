/**
 * Wiretok — Event-Driven File Watcher & Adaptive Idle Sync Scheduler (`src/server/watcher.mjs`)
 *
 * Uses non-recursive `fs.watch(..., { persistent: false })` on parent directories of active
 * local telemetry sources, filtering strictly by registered basenames (avoiding noisy unrelated
 * files and preventing self-trigger loops on `wiretok.sqlite*`).
 * Falls back cleanly to polling when `watch_mode === 'poll'` or `fs.watch` fails (`EMFILE`/`ENOSPC`).
 */
import fs from 'node:fs';
import path from 'node:path';

const IS_WIN = process.platform === 'win32';
const DEFAULT_DEBOUNCE_MS = 500;
const DEFAULT_MAX_WAIT_MS = 2000;
const DEFAULT_POLL_MS = 6000;
const MIN_POLL_MS = 2000;
const MAX_POLL_MS = 300_000;

export const ADAPTIVE_TIERS = Object.freeze({
  activeMs: 3_000,
  activeWindowMs: 30_000,
  warmMs: 15_000,
  warmWindowMs: 300_000,
  idleMs: 60_000,
  noClientMs: 120_000,
});

function normBase(name) {
  const s = String(name || '');
  return IS_WIN ? s.toLowerCase() : s;
}

function isSelfDbOrTempFile(baseLower) {
  if (!baseLower) return true;
  if (
    baseLower === 'wiretok.sqlite' ||
    baseLower === 'wiretok.sqlite-wal' ||
    baseLower === 'wiretok.sqlite-shm' ||
    baseLower === 'wiretok.sqlite-journal'
  ) {
    return true;
  }
  if (baseLower.includes('.tmp-') || baseLower.endsWith('.bak-wiretok')) {
    return true;
  }
  return false;
}

function clampPollMs(raw) {
  const n = Math.round(Number(raw) || DEFAULT_POLL_MS);
  return Math.min(MAX_POLL_MS, Math.max(MIN_POLL_MS, n));
}

function buildRuleMatcher(target) {
  const filePath = target?.filePath ? path.resolve(String(target.filePath)) : null;
  const source = String(target?.source || '').trim();
  if (!filePath || !source) return null;
  const base = normBase(path.basename(filePath));
  if (!base || isSelfDbOrTempFile(base.toLowerCase())) return null;

  const isSqlite = base.endsWith('.sqlite') || base.endsWith('.db');
  const exactSet = new Set([base]);
  if (isSqlite) {
    exactSet.add(`${base}-wal`);
    exactSet.add(`${base}-journal`);
  }
  return {
    source,
    dir: path.dirname(filePath),
    matches(changedBase) {
      if (!changedBase) return false;
      const lower = changedBase.toLowerCase();
      if (isSelfDbOrTempFile(lower)) return false;
      const key = IS_WIN ? lower : changedBase;
      return exactSet.has(key);
    },
  };
}

function canonicalDirIfExists(dirPath) {
  try {
    const st = fs.statSync(dirPath);
    if (!st.isDirectory()) return null;
    return fs.realpathSync(dirPath);
  } catch {
    return null;
  }
}

/**
 * Create a leak-free event-driven sync scheduler with adaptive idle backoff.
 * @param {{
 *   getWatchTargets: (settings: object) => Array<{ source: string, filePath: string }>,
 *   getSseClientCount: () => number,
 *   getSettings: () => object,
 *   onTrigger: (info: { reason: 'watch'|'poll', sources: string[]|null }) => Promise<any>|any,
 *   log?: (context: string, err: unknown) => void,
 *   overridePollMs?: number|null,
 *   debounceMs?: number,
 *   maxWaitMs?: number,
 * }} opts
 */
export function createSyncScheduler(opts) {
  const getWatchTargets = opts.getWatchTargets;
  const getSseClientCount = opts.getSseClientCount;
  const getSettings = opts.getSettings;
  const onTrigger = opts.onTrigger;
  const log = typeof opts.log === 'function' ? opts.log : null;
  const overridePollMs =
    opts.overridePollMs !== undefined && opts.overridePollMs !== null && Number(opts.overridePollMs) > 0
      ? clampPollMs(opts.overridePollMs)
      : null;
  const debounceMs = Math.max(20, Math.round(Number(opts.debounceMs) || DEFAULT_DEBOUNCE_MS));
  const maxWaitMs = Math.max(debounceMs, Math.round(Number(opts.maxWaitMs) || DEFAULT_MAX_WAIT_MS));

  const watchers = new Map(); // canonicalDir -> { watcher: fs.FSWatcher, rules: Array<{ source, matches }> }
  const pendingSources = new Set();
  let debounceTimer = null;
  let maxWaitTimer = null;
  let pollTimer = null;
  let started = false;
  let closed = false;
  let paused = false;
  let mode = 'poll';
  let activeTierMs = null;
  let lastEventMs = 0;
  let lastWatchEventAt = null;
  let lastWatchSource = null;
  let watchEventsTotal = 0;

  function safeLog(context, err) {
    if (log) log(`watcher:${context}`, err);
  }

  function clearDebounceTimers() {
    if (debounceTimer) {
      clearTimeout(debounceTimer);
      debounceTimer = null;
    }
    if (maxWaitTimer) {
      clearTimeout(maxWaitTimer);
      maxWaitTimer = null;
    }
  }

  function clearPollTimer() {
    if (pollTimer) {
      clearTimeout(pollTimer);
      pollTimer = null;
    }
  }

  function closeAllWatchers() {
    for (const entry of watchers.values()) {
      try {
        entry.watcher.close();
      } catch (err) {
        safeLog('close', err);
      }
    }
    watchers.clear();
  }

  function readSafeClientCount() {
    try {
      return Math.max(0, Math.round(Number(getSseClientCount()) || 0));
    } catch (err) {
      safeLog('getSseClientCount', err);
      return 0;
    }
  }

  function computeAdaptiveTierMs(nowMs = Date.now()) {
    const clients = readSafeClientCount();
    if (clients === 0) return ADAPTIVE_TIERS.noClientMs;
    if (lastEventMs > 0) {
      const age = nowMs - lastEventMs;
      if (age <= ADAPTIVE_TIERS.activeWindowMs) return ADAPTIVE_TIERS.activeMs;
      if (age <= ADAPTIVE_TIERS.warmWindowMs) return ADAPTIVE_TIERS.warmMs;
    }
    return ADAPTIVE_TIERS.idleMs;
  }

  function flushWatchBurst() {
    clearDebounceTimers();
    if (closed || !started || paused) {
      pendingSources.clear();
      return;
    }
    const sources = [...pendingSources];
    pendingSources.clear();
    if (sources.length === 0) return;

    Promise.resolve()
      .then(() => onTrigger({ reason: 'watch', sources }))
      .catch((err) => safeLog('onTrigger.watch', err));

    scheduleNextPoll();
  }

  function handleDirEvent(dirKey, filename) {
    if (closed || !started || paused || !filename) return;
    const entry = watchers.get(dirKey);
    if (!entry) return;
    const base = path.basename(String(filename));
    if (!base) return;

    const matchedSources = [];
    for (const rule of entry.rules) {
      if (rule.matches(base)) {
        matchedSources.push(rule.source);
      }
    }
    if (matchedSources.length === 0) return;

    const nowMs = Date.now();
    lastEventMs = nowMs;
    lastWatchEventAt = new Date(nowMs).toISOString();
    lastWatchSource = matchedSources[0];
    watchEventsTotal += 1;

    for (const src of matchedSources) pendingSources.add(src);

    if (debounceTimer) clearTimeout(debounceTimer);
    debounceTimer = setTimeout(flushWatchBurst, debounceMs);
    if (typeof debounceTimer.unref === 'function') debounceTimer.unref();

    if (!maxWaitTimer) {
      maxWaitTimer = setTimeout(flushWatchBurst, maxWaitMs);
      if (typeof maxWaitTimer.unref === 'function') maxWaitTimer.unref();
    }
  }

  function syncWatchers(settings) {
    const watchSetting = String(settings?.watch_mode || 'auto').trim().toLowerCase();
    if (paused || watchSetting === 'poll') {
      closeAllWatchers();
      return;
    }

    let rawTargets = [];
    try {
      rawTargets = getWatchTargets(settings) || [];
    } catch (err) {
      safeLog('getWatchTargets', err);
      closeAllWatchers();
      return;
    }

    const desiredByDir = new Map();
    for (const t of rawTargets) {
      const rule = buildRuleMatcher(t);
      if (!rule) continue;
      const realDir = canonicalDirIfExists(rule.dir);
      if (!realDir) continue;
      const dirKey = IS_WIN ? realDir.toLowerCase() : realDir;
      let bucket = desiredByDir.get(dirKey);
      if (!bucket) {
        bucket = { realDir, rules: [] };
        desiredByDir.set(dirKey, bucket);
      }
      bucket.rules.push(rule);
    }

    for (const [dirKey, entry] of watchers.entries()) {
      if (!desiredByDir.has(dirKey)) {
        try {
          entry.watcher.close();
        } catch (err) {
          safeLog('closeStale', err);
        }
        watchers.delete(dirKey);
      }
    }

    for (const [dirKey, bucket] of desiredByDir.entries()) {
      const existing = watchers.get(dirKey);
      if (existing) {
        existing.rules = bucket.rules;
        continue;
      }
      try {
        const watcher = fs.watch(bucket.realDir, { persistent: false }, (_eventType, filename) => {
          handleDirEvent(dirKey, filename);
        });
        watcher.on('error', (err) => {
          safeLog('fsWatchError', err);
          const cur = watchers.get(dirKey);
          if (cur && cur.watcher === watcher) {
            watchers.delete(dirKey);
          }
          try {
            watcher.close();
          } catch (closeErr) {
            safeLog('fsWatchErrorClose', closeErr);
          }
          if (!closed && started) {
            scheduleNextPoll();
          }
        });
        watchers.set(dirKey, { watcher, rules: bucket.rules });
      } catch (err) {
        safeLog('attach', err);
      }
    }
  }

  function scheduleNextPoll(cachedSettings = null) {
    clearPollTimer();
    if (closed || !started) {
      activeTierMs = null;
      return;
    }
    const settings = cachedSettings || getSettings() || {};
    paused = Boolean(settings.collection_paused);
    if (paused) {
      mode = 'paused';
      activeTierMs = null;
      clearDebounceTimers();
      pendingSources.clear();
      return;
    }

    const watchSetting = String(settings.watch_mode || 'auto').trim().toLowerCase();
    const isWatching = watchSetting === 'auto' && watchers.size > 0;
    mode = isWatching ? 'watch' : 'poll';
    activeTierMs = isWatching
      ? computeAdaptiveTierMs()
      : overridePollMs ?? clampPollMs(settings.poll_interval_ms);

    pollTimer = setTimeout(() => {
      pollTimer = null;
      if (closed || !started) return;
      const latest = getSettings() || {};
      if (Boolean(latest.collection_paused)) {
        reschedule();
        return;
      }
      Promise.resolve()
        .then(() => onTrigger({ reason: 'poll', sources: null }))
        .catch((err) => safeLog('onTrigger.poll', err))
        .finally(() => {
          if (!closed && started) {
            scheduleNextPoll();
          }
        });
    }, activeTierMs);
    if (typeof pollTimer.unref === 'function') pollTimer.unref();
  }

  function reschedule() {
    if (closed) return;
    const settings = getSettings() || {};
    paused = Boolean(settings.collection_paused);
    if (!started) {
      mode = paused ? 'paused' : 'poll';
      activeTierMs = null;
      return;
    }
    syncWatchers(settings);
    scheduleNextPoll(settings);
  }

  function start() {
    if (closed || started) return;
    started = true;
    reschedule();
  }

  function notifyActivity(source = null) {
    if (closed) return;
    const nowMs = Date.now();
    lastEventMs = nowMs;
    if (source && typeof source === 'string') {
      lastWatchSource = source;
    }
    if (started && !paused && mode === 'watch') {
      const nextTier = computeAdaptiveTierMs(nowMs);
      if (activeTierMs === null || nextTier < activeTierMs) {
        scheduleNextPoll();
      }
    }
  }

  function notifyClientsChanged() {
    if (closed || !started || paused) return;
    if (mode === 'watch') {
      const nextTier = computeAdaptiveTierMs();
      if (nextTier !== activeTierMs) {
        scheduleNextPoll();
      }
    }
  }

  function getStatus() {
    const sseClients = readSafeClientCount();
    const curMode = paused ? 'paused' : started && watchers.size > 0 ? 'watch' : 'poll';
    return {
      mode: curMode,
      watchedCount: watchers.size,
      activeTierMs: started && !paused ? activeTierMs : null,
      lastWatchEventAt,
      lastWatchSource,
      watchEventsTotal,
      sseClients,
    };
  }

  function close() {
    if (closed) return;
    closed = true;
    started = false;
    clearDebounceTimers();
    clearPollTimer();
    pendingSources.clear();
    closeAllWatchers();
    activeTierMs = null;
  }

  return {
    start,
    reschedule,
    notifyActivity,
    notifyClientsChanged,
    getStatus,
    close,
  };
}

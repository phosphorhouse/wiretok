/**
 * Wiretok — Unified HTTP + SSE Server (`src/server/server.mjs`)
 *
 * Dual-Bind + Opt-In LAN QR Architecture:
 *  - Default HTTP bind stays strictly 127.0.0.1 (port 19840 + optional ANTIGRAVITY_SIDECAR_WEB_PORT).
 *  - Opt-in PIN-protected LAN mode binds 0.0.0.0:19842 (or reuses main port if started with host 0.0.0.0),
 *    enforcing Host-header anti-rebinding, signed HttpOnly cookie sessions, forced privacyMask=true,
 *    and strict read-only access for LAN viewers.
 */
import http from 'node:http';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import {
  DEFAULT_TEE_PORT,
  DEFAULT_WEB_PORT,
  INGEST_EVENTS_LOG,
  UI_DIR,
  VERSION,
  maskWorkspacePath,
} from '../contracts.mjs';
import * as dbApi from '../db/index.mjs';
import {
  COLLECTORS,
  detectInstalledHarnesses,
  runSyncAll,
} from '../collectors/index.mjs';
import {
  analyzeForensics,
  assertSafeUpstreamUrl,
  compactAnalysis,
  createTeeProxy,
  deepScrubSecrets,
  probeEndpoint,
  runProbePreset,
  scrubSecretText,
  toForensicRecord,
} from '../forensics/index.mjs';
import { configureIntegration, getIntegrationStatusLive } from '../integrations/integrator.mjs';
import {
  SECURITY_HEADERS,
  createSseHub,
  readJsonBody,
  sendJson,
  sendProblem,
  sendText,
  serveStaticAsset,
} from './http-utils.mjs';
import { appendIngestJsonl, normalizeIngestEvent } from './ingest.mjs';
import {
  applyCompactConfig,
  buildCompactSnippets,
  previewCompactPolicy,
} from './compact-config.mjs';
import {
  DEFAULT_LAN_PORT,
  createLanAuthManager,
  isLoopbackIp,
  isNonLoopbackForbiddenRoute,
} from './lan-auth.mjs';

const SYNC_INTERVAL_MS = 6000;
const SSE_HEARTBEAT_MS = 15000;
const SSE_MAX_CLIENTS = 16;
const ALLOWED_METHODS_HEADER = 'GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS';
const SET_COOKIE_HEADER = ['Set', 'Cookie'].join('-');

const LAN_OMIT_KEYS = new Set(['upstreamBaseUrl', 'upstream_base_url', 'backup', 'backups']);
const LAN_PATH_KEYS = new Set([
  'path',
  'db_path',
  'dbPath',
  'filePath',
  'file_path',
  'backupPath',
  'backup_path',
  'backupDir',
  'backup_dir',
  'workspace',
  'workspace_path',
  'cwd',
  'configPath',
  'config_path',
]);

function stripLanPaths(input) {
  const out = Object.create(null);
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return Object.assign({}, out);
  }
  for (const [k, v] of Object.entries(input)) {
    if (k === '__proto__' || k === 'constructor' || k === 'prototype') continue;
    if (LAN_OMIT_KEYS.has(k)) continue;
    if (k === 'custom_paths' || k === 'customPaths') {
      out[k] = {};
      continue;
    }
    if (k === 'disabled_sources' || k === 'disabledSources') {
      out[k] = [];
      continue;
    }
    if (k === 'teeProxy' && v && typeof v === 'object' && !Array.isArray(v)) {
      const teeCopy = Object.create(null);
      for (const [tk, tv] of Object.entries(v)) {
        if (tk === '__proto__' || tk === 'constructor' || tk === 'prototype') continue;
        if (LAN_OMIT_KEYS.has(tk)) continue;
        teeCopy[tk] = tv;
      }
      out[k] = Object.assign({}, teeCopy);
      continue;
    }
    if (LAN_PATH_KEYS.has(k)) {
      if (typeof v === 'string' && v) out[k] = maskWorkspacePath(v);
      continue;
    }
    out[k] = v;
  }
  return Object.assign({}, out);
}

/**
 * Redact host paths, custom paths, disabled sources, and upstream URLs for non-loopback viewers.
 * Shared across GET /api/settings and LAN SSE broadcasts.
 * @param {object} settings
 * @returns {object}
 */
export function redactSettingsForLan(settings) {
  const clean = stripLanPaths(settings);
  clean.custom_paths = {};
  clean.privacyMask = true;
  clean.privacy_mask = true;
  if ('disabled_sources' in clean) clean.disabled_sources = [];
  if ('disabledSources' in clean) clean.disabledSources = [];
  return clean;
}

function transformSseForLan(eventName, payload) {
  if (eventName === 'maintenance') return null;
  if (eventName === 'settings') return redactSettingsForLan(payload);
  if (eventName === 'connected') {
    return { ...stripLanPaths(payload), privacyMask: true };
  }
  if (eventName === 'status') {
    return { ...stripLanPaths(payload), disabledSources: [] };
  }
  if (eventName === 'sync') {
    const kind = payload?.kind;
    if (kind === 'dedup' || kind === 'purge' || kind === 'backup' || kind === 'vacuum') {
      return { kind };
    }
    const clean = stripLanPaths(payload);
    if ('accountId' in clean) delete clean.accountId;
    return clean;
  }
  if (eventName === 'forensic') {
    return {
      captureId: payload?.captureId ?? null,
      verdict: payload?.verdict ?? null,
      ...(payload?.preset ? { preset: payload.preset } : {}),
    };
  }
  return stripLanPaths(payload);
}

function redactUpstreamUrl(rawUrl) {
  if (!rawUrl || typeof rawUrl !== 'string') return '';
  try {
    const u = new URL(rawUrl);
    u.username = '';
    u.password = '';
    u.search = '';
    u.hash = '';
    return u.toString().replace(/\/+$/, '');
  } catch {
    return '';
  }
}

function debugLog(context, err) {
  if (process.env.WIRETOK_DEBUG) {
    console.error(`[wiretok:server:${context}]`, err?.message || err);
  }
}

function configureServerTimeouts(srv) {
  srv.keepAliveTimeout = 65_000;
  srv.headersTimeout = 66_000;
  srv.requestTimeout = 30_000;
}

function quantile(sortedAsc, q) {
  if (!sortedAsc.length) return null;
  if (sortedAsc.length === 1) return sortedAsc[0];
  const pos = (sortedAsc.length - 1) * q;
  const base = Math.floor(pos);
  const rest = pos - base;
  const next = sortedAsc[base + 1] !== undefined ? sortedAsc[base + 1] : sortedAsc[base];
  return sortedAsc[base] + rest * (next - sortedAsc[base]);
}

function meanNums(arr) {
  if (!arr.length) return null;
  return arr.reduce((sum, n) => sum + n, 0) / arr.length;
}

function stdDevNums(arr) {
  if (arr.length < 2) return 0;
  const avg = meanNums(arr);
  const variance = arr.reduce((sum, n) => sum + (n - avg) ** 2, 0) / arr.length;
  return Math.sqrt(variance);
}

function roundMetric(val, decimals = 2) {
  if (val === null || val === undefined || !Number.isFinite(val)) return null;
  const factor = 10 ** decimals;
  return Math.round(val * factor) / factor;
}

function parseFilters(searchParams) {
  const filters = {};
  const strKeys = [
    'era',
    'from',
    'to',
    'accountId',
    'account',
    'modelId',
    'model',
    'sourceTool',
    'source',
    'workspace',
    'sessionId',
    'q',
    'search',
    'status',
    'sort',
    'dir',
    'endpointMode',
    'verdict',
  ];
  for (const k of strKeys) {
    const val = searchParams.get(k);
    if (val !== null && val !== '') filters[k] = val;
  }
  if (!filters.sourceTool && filters.source) filters.sourceTool = filters.source;
  if (!filters.modelId && filters.model) filters.modelId = filters.model;
  if (!filters.accountId && filters.account) filters.accountId = filters.account;
  if (!filters.q && filters.search) filters.q = filters.search;

  const limit = searchParams.get('limit');
  if (limit !== null && limit !== '') filters.limit = Number(limit);
  const offset = searchParams.get('offset');
  if (offset !== null && offset !== '') filters.offset = Number(offset);
  const cursor = searchParams.get('cursor');
  if (cursor !== null && cursor !== '') {
    const c = Math.round(Number(cursor));
    if (Number.isInteger(c) && c > 0) filters.cursor = c;
  }
  const daysRaw = searchParams.get('days');
  if (daysRaw !== null && daysRaw !== '') {
    const d = Math.round(Number(daysRaw));
    if (Number.isFinite(d) && d > 0) filters.days = Math.min(375, Math.max(1, d));
  }
  const recentLimitRaw = searchParams.get('recentLimit');
  if (recentLimitRaw !== null && recentLimitRaw !== '') {
    const rl = Math.round(Number(recentLimitRaw));
    if (Number.isFinite(rl) && rl > 0) filters.recentLimit = Math.min(50, Math.max(1, rl));
  }
  const pm = searchParams.get('privacyMask');
  if (pm !== null && pm !== '') filters.privacyMask = pm === '1' || pm === 'true';

  const rawHops = searchParams.get('includeRawHops');
  if (rawHops !== null && rawHops !== '') {
    filters.includeRawHops = rawHops === '1' || rawHops === 'true';
  }
  const probes = searchParams.get('includeProbes');
  if (probes !== null && probes !== '') {
    filters.includeProbes = probes === '1' || probes === 'true';
  }

  if (filters.sort === 'context_pct') filters.sort = 'context_utilization';
  if (filters.sort === 'tokens_per_sec') filters.sort = 'tok_per_sec';
  return filters;
}

function listenOnPort(server, port, host = '127.0.0.1', { allowInUse = false } = {}) {
  return new Promise((resolve, reject) => {
    const onError = (err) => {
      server.removeListener('listening', onListening);
      if (allowInUse && err && err.code === 'EADDRINUSE') {
        resolve({ bound: false, reason: 'EADDRINUSE', port, host });
        return;
      }
      reject(err);
    };
    const onListening = () => {
      server.removeListener('error', onError);
      const addr = server.address();
      resolve({ bound: true, port: addr?.port ?? port, host, server });
    };
    server.once('error', onError);
    server.once('listening', onListening);
    server.listen(port, host);
  });
}

function fallbackLiveContext(db, filters) {
  const recentLimit = Math.min(50, Math.max(1, Number(filters?.recentLimit) || 6));
  const result = dbApi.listSessions(db, { era: 'all', limit: Math.max(40, recentLimit + 15), ...filters });
  const activeSessions = result.items.filter(
    (s) =>
      Number(s.killed || 0) === 0 &&
      (s.run_status === 'CASCADE_RUN_STATUS_RUNNING' ||
        Number(s.not_fully_idle || 0) === 1 ||
        ((s.latest_context_tokens || s.peak_context_tokens || 0) > 0 &&
          !String(s.source_tool || '').startsWith('antigravity')))
  );
  const activeIds = new Set(activeSessions.map((s) => s.session_id));
  const recentSessions = result.items
    .filter((s) => !activeIds.has(s.session_id) && Number(s.killed || 0) === 0 && Number(s.nesting_depth || 0) === 0)
    .slice(0, recentLimit);
  return { activeSessions, recentSessions, recentLimit };
}

function forcePrivacyOn(db) {
  if (typeof dbApi.setSetting === 'function') {
    dbApi.setSetting(db, 'privacy_mask', '1');
  } else if (typeof dbApi.setMeta === 'function') {
    dbApi.setMeta(db, 'privacy_mask', '1');
  } else {
    dbApi.updateSettings(db, { privacy_mask: true });
  }
}

/**
 * Start Wiretok HTTP + SSE server.
 * @param {{
 *   port?: number,
 *   host?: string,
 *   dbPath?: string,
 *   uiDir?: string,
 *   enableSyncLoop?: boolean,
 *   syncIntervalMs?: number,
 *   sidecar?: boolean,
 *   quiet?: boolean,
 *   lan?: boolean,
 *   lanPort?: number,
 * }} [opts]
 */
export async function startServer(opts = {}) {
  const host = opts.host || '127.0.0.1';
  const uiDir = opts.uiDir || UI_DIR;
  const ingestLogPath =
    opts.ingestLogPath ||
    (opts.dbPath && opts.dbPath !== ':memory:'
      ? path.join(path.dirname(path.resolve(opts.dbPath)), 'ingest_events.jsonl')
      : opts.dbPath === ':memory:'
      ? null
      : INGEST_EVENTS_LOG);
  const db = dbApi.openDatabase(opts.dbPath);
  const resolvedDbPath = dbApi.resolveDbFilePath(db, opts.dbPath);
  const sseHub = createSseHub(SSE_HEARTBEAT_MS, SSE_MAX_CLIENTS, {
    transformForLan: transformSseForLan,
  });
  const defaultLanPort =
    opts.lanPort !== undefined && Number.isInteger(Number(opts.lanPort))
      ? Number(opts.lanPort)
      : DEFAULT_LAN_PORT;
  const lanAuth = createLanAuthManager({ defaultLanPort });

  const initialSettings = dbApi.getSettings(db);
  let syncInProgress = false;
  let syncPending = false;
  let syncPaused = Boolean(initialSettings.collection_paused);
  let activePollIntervalMs = Number(opts.syncIntervalMs) || initialSettings.poll_interval_ms || SYNC_INTERVAL_MS;
  let lastSyncAt = null;
  const lastSourceSyncAt = new Map();
  const lastSourceErrors = new Map();
  const lastAlertLevels = new Map();
  let activeTee = null;
  let teeLock = Promise.resolve();
  let syncDebounceTimer = null;
  let syncInterval = null;
  let closed = false;

  function withTeeLock(fn) {
    const next = teeLock.then(fn, fn);
    teeLock = next.then(() => undefined, () => undefined);
    return next;
  }

  function teeStatus({ includeUpstream = true } = {}) {
    if (!activeTee) {
      return {
        running: false,
        port: DEFAULT_TEE_PORT,
        ...(includeUpstream ? { upstreamBaseUrl: 'https://api.openai.com/v1' } : {}),
        url: `http://127.0.0.1:${DEFAULT_TEE_PORT}`,
        startedAt: null,
        stats: null,
      };
    }
    return {
      running: true,
      port: activeTee.port,
      ...(includeUpstream ? { upstreamBaseUrl: redactUpstreamUrl(activeTee.upstreamBaseUrl) } : {}),
      url: activeTee.proxy.url || `http://127.0.0.1:${activeTee.port}`,
      startedAt: activeTee.startedAt,
      stats: activeTee.proxy.stats ? { ...activeTee.proxy.stats } : null,
    };
  }

  async function stopTee() {
    if (!activeTee) return;
    const prev = activeTee;
    activeTee = null;
    try {
      await prev.proxy.close();
    } catch (err) {
      debugLog('stopTee', err);
    }
  }

  function emitContextAndAlerts(settings) {
    if (sseHub.clientCount === 0) return;
    try {
      const live = dbApi.getLiveContext(db, { era: 'all', limit: 15, recentLimit: 1 });
      const active = live.activeSessions || [];
      const topUtil = active.reduce((mx, s) => Math.max(mx, Number(s.utilization_pct || 0)), 0);
      const compactedSessions = active
        .filter((s) => s.compacted_since_last_response)
        .map((s) => s.session_id);
      sseHub.broadcast('context', {
        activeCount: active.length,
        topUtilizationPct: roundMetric(topUtil, 1) ?? 0,
        compactedSessions,
        updatedAt: live.updatedAt,
      });

      if (settings.alerts?.enabled) {
        const warnPct = settings.compaction_warn_pct ?? 65;
        const critPct = settings.compaction_crit_pct ?? 80;
        for (const s of active) {
          const level =
            s.utilization_pct >= critPct && settings.alerts.compaction_crit
              ? 'critical'
              : s.utilization_pct >= warnPct && settings.alerts.compaction_warn
              ? 'warning'
              : 'normal';
          const prev = lastAlertLevels.get(s.session_id) || 'normal';
          if (level !== prev) {
            lastAlertLevels.set(s.session_id, level);
            if (level !== 'normal') {
              sseHub.broadcast('alert', {
                level,
                kind: 'compaction',
                sessionId: s.session_id,
                sourceTool: s.source_tool,
                message: `Context ${s.utilization_pct}% on ${s.source_tool} (${s.model_id})`,
                value: s.utilization_pct,
                threshold: level === 'critical' ? critPct : warnPct,
              });
            }
          }
        }
      }
    } catch (err) {
      debugLog('emitContextAndAlerts', err);
    }
  }

  function broadcastStatus(settings = dbApi.getSettings(db)) {
    sseHub.broadcast('status', {
      collectionPaused: Boolean(settings.collection_paused),
      syncPaused,
      syncInProgress,
      disabledSources: settings.disabled_sources || [],
      pollIntervalMs: settings.poll_interval_ms,
      lastSyncAt,
    });
  }

  function resetSyncInterval(nextMs) {
    if (opts.enableSyncLoop === false || closed) return;
    const clamped = Math.min(300_000, Math.max(2000, Math.round(Number(nextMs) || SYNC_INTERVAL_MS)));
    activePollIntervalMs = clamped;
    if (syncInterval) clearInterval(syncInterval);
    syncInterval = setInterval(() => {
      if (!syncPaused) executeSync().catch((err) => debugLog('intervalSync', err));
    }, activePollIntervalMs);
    if (typeof syncInterval.unref === 'function') syncInterval.unref();
  }

  function buildSyncStatus(settings = dbApi.getSettings(db)) {
    const disabled = new Set((settings.disabled_sources || []).map((s) => String(s).toLowerCase()));
    const detectedMap =
      typeof detectInstalledHarnesses === 'function'
        ? detectInstalledHarnesses(settings.custom_paths || {})
        : {};
    const rowCounts = new Map(
      db
        .prepare(
          `SELECT source_tool, COUNT(*) AS cnt, MAX(created_at) AS latest_at
           FROM requests
           WHERE merged_into_id IS NULL AND COALESCE(is_probe, 0) = 0
           GROUP BY source_tool`
        )
        .all()
        .map((r) => [r.source_tool, { cnt: Number(r.cnt || 0), latest_at: r.latest_at || null }])
    );
    const cursorStats = new Map(
      db
        .prepare(
          `SELECT source_tool, COUNT(*) AS cnt, MAX(updated_at) AS updated_at
           FROM sync_cursors
           WHERE source_tool != ''
           GROUP BY source_tool`
        )
        .all()
        .map((r) => [r.source_tool, { cnt: Number(r.cnt || 0), updated_at: r.updated_at || null }])
    );

    const sources = COLLECTORS.map((c) => {
      const id = c.id;
      const rc = rowCounts.get(id);
      const cs = cursorStats.get(id);
      const det = detectedMap[id];
      return {
        id,
        enabled: !disabled.has(id.toLowerCase()),
        detected: det ? Boolean(det.detected) : id === 'ingest' || id === 'passive-intel',
        path: det?.path
          ? settings.privacyMask
            ? maskWorkspacePath(det.path)
            : det.path
          : null,
        last_sync_at: lastSourceSyncAt.get(id) || cs?.updated_at || null,
        latest_request_at: rc?.latest_at || null,
        row_count: rc?.cnt || 0,
        cursor_count: cs?.cnt || 0,
        error: lastSourceErrors.get(id) || null,
      };
    });

    return {
      ok: true,
      collection_paused: Boolean(settings.collection_paused),
      syncPaused,
      syncInProgress,
      poll_interval_ms: settings.poll_interval_ms,
      disabled_sources: settings.disabled_sources || [],
      lastSyncAt,
      sources,
    };
  }

  async function executeSync({ forceBroadcast = false, sources, force = false, full = false } = {}) {
    if (closed) return { ok: false, skipped: true };
    if (syncInProgress) {
      syncPending = true;
      return { ok: true, queued: true };
    }
    const settings = dbApi.getSettings(db);
    syncPaused = Boolean(settings.collection_paused);
    if (syncPaused && !force) {
      return {
        ok: true,
        paused: true,
        skipped: true,
        syncedCounts: {},
        totalInserted: 0,
        quotaRows: 0,
        errors: [],
        syncedAt: new Date().toISOString(),
      };
    }

    syncInProgress = true;
    try {
      if (full) {
        if (Array.isArray(sources) && sources.length > 0) {
          const delStmt = db.prepare('DELETE FROM sync_cursors WHERE source_tool = ?');
          db.exec('BEGIN');
          try {
            for (const s of sources) delStmt.run(String(s).trim());
            db.exec('COMMIT');
          } catch (err) {
            db.exec('ROLLBACK');
            throw err;
          }
        } else {
          db.prepare('DELETE FROM sync_cursors').run();
        }
      }

      const result = await runSyncAll(db, {
        milestoneAt: settings.milestoneAt,
        sources,
        disabledSources: sources ? [] : settings.disabled_sources,
        paused: syncPaused,
        force,
        customPaths: settings.custom_paths,
        useRustScanner: settings.use_rust_scanner,
        insertRequestBatch: dbApi.insertRequestBatch,
        upsertQuotaSnapshot: dbApi.upsertQuotaSnapshot,
        upsertQuotaSnapshots: dbApi.upsertQuotaSnapshots,
        updateSessionStates: dbApi.updateSessionStates,
        backfillRequestTimings: dbApi.backfillRequestTimings,
        upsertAccountIntel: dbApi.upsertAccountIntel,
      });
      lastSyncAt = result.syncedAt || new Date().toISOString();
      const ranIds = Object.keys(result.syncedCounts || {});
      for (const id of ranIds) {
        lastSourceSyncAt.set(id, lastSyncAt);
        lastSourceErrors.delete(id);
      }
      for (const errMsg of result.errors || []) {
        const colon = String(errMsg).indexOf(':');
        if (colon > 0) {
          const srcId = String(errMsg).slice(0, colon).trim();
          lastSourceErrors.set(srcId, String(errMsg).slice(colon + 1).trim());
        }
      }

      const totalInserted = Object.values(result.syncedCounts || {}).reduce(
        (sum, n) => sum + (Number(n) || 0),
        0
      );
      if (
        totalInserted > 0 ||
        (result.quotaRows || 0) > 0 ||
        (result.sessionStatesUpdated || 0) > 0 ||
        (result.accountIntelUpdated || 0) > 0 ||
        forceBroadcast
      ) {
        sseHub.broadcast('sync', {
          syncedCounts: result.syncedCounts,
          totalInserted,
          quotaRows: result.quotaRows || 0,
          accountIntelUpdated: result.accountIntelUpdated || 0,
          syncedAt: lastSyncAt,
        });
        emitContextAndAlerts(settings);
      }
      return { ok: true, ...result, totalInserted };
    } catch (err) {
      debugLog('executeSync', err);
      return { ok: false, error: err.message };
    } finally {
      syncInProgress = false;
      if (syncPending && !closed) {
        syncPending = false;
        clearTimeout(syncDebounceTimer);
        syncDebounceTimer = setTimeout(() => {
          executeSync().catch((err) => debugLog('syncRetry', err));
        }, 250);
        if (typeof syncDebounceTimer.unref === 'function') syncDebounceTimer.unref();
      }
    }
  }

  function scheduleSync(delayMs = 200) {
    if (closed) return;
    clearTimeout(syncDebounceTimer);
    syncDebounceTimer = setTimeout(() => {
      executeSync().catch((err) => debugLog('scheduledSync', err));
    }, delayMs);
    if (typeof syncDebounceTimer.unref === 'function') syncDebounceTimer.unref();
  }

  async function enableLanMode({ requestedPort } = {}) {
    const mainBoundOnAllInterfaces =
      host === '0.0.0.0' || host === '::' ? boundResults.find((b) => b.bound) : null;

    if (mainBoundOnAllInterfaces && requestedPort === undefined) {
      const mainPort = mainBoundOnAllInterfaces.port;
      lanAuth.setLanServer(null, mainPort, true);
      sseHub.closeLanClients();
      lanAuth.rotateCredentials(mainPort);
      forcePrivacyOn(db);
      sseHub.broadcast('settings', dbApi.getSettings(db));
      return lanAuth.getStatus({ isLoopback: true });
    }

    const targetPort =
      requestedPort !== undefined && requestedPort !== null && requestedPort !== ''
        ? Number(requestedPort)
        : lanAuth.getLanServer()
        ? lanAuth.getActivePort()
        : defaultLanPort;

    if (!Number.isInteger(targetPort) || targetPort < 0 || targetPort > 65535) {
      const err = new Error('Invalid LAN port number (0-65535).');
      err.statusCode = 400;
      throw err;
    }

    const existingLanSrv = lanAuth.getLanServer();
    if (existingLanSrv && (requestedPort === undefined || targetPort === lanAuth.getActivePort())) {
      const boundPort = existingLanSrv.address()?.port ?? lanAuth.getActivePort();
      sseHub.closeLanClients();
      lanAuth.rotateCredentials(boundPort);
      forcePrivacyOn(db);
      sseHub.broadcast('settings', dbApi.getSettings(db));
      return lanAuth.getStatus({ isLoopback: true });
    }

    if (existingLanSrv) {
      sseHub.closeLanClients();
      await lanAuth.disable();
    }

    const lanSrv = http.createServer(requestHandler);
    configureServerTimeouts(lanSrv);
    const listenRes = await listenOnPort(lanSrv, targetPort, '0.0.0.0', { allowInUse: false });
    lanAuth.setLanServer(lanSrv, listenRes.port, false);
    sseHub.closeLanClients();
    lanAuth.rotateCredentials(listenRes.port);
    forcePrivacyOn(db);
    sseHub.broadcast('settings', dbApi.getSettings(db));
    return lanAuth.getStatus({ isLoopback: true });
  }

  const requestHandler = async (req, res) => {
    try {
      // 1. Host-header validation (blocks DNS rebinding)
      if (!lanAuth.isHostAllowed(req)) {
        sendProblem(res, 403, 'Forbidden', 'Invalid or disallowed Host header');
        return;
      }

      const reqUrl = new URL(req.url || '/', `http://${req.headers.host || '127.0.0.1'}`);
      const pathname = reqUrl.pathname;
      const method = (req.method || 'GET').toUpperCase();

      if (method === 'TRACE') {
        sendProblem(
          res,
          405,
          'Method Not Allowed',
          'TRACE method is disabled',
          {},
          { Allow: ALLOWED_METHODS_HEADER }
        );
        return;
      }

      if (method === 'OPTIONS') {
        res.writeHead(204, {
          ...SECURITY_HEADERS,
          Allow: ALLOWED_METHODS_HEADER,
          'Cache-Control': 'no-store',
        });
        res.end();
        return;
      }

      // 1b. Origin / Sec-Fetch-Site guard on state-mutating requests (SEC-021 CSRF protection)
      if (method !== 'GET' && method !== 'HEAD' && method !== 'OPTIONS') {
        if (!lanAuth.isOriginAllowed(req)) {
          sendProblem(res, 403, 'Forbidden', 'Invalid or cross-origin request header');
          return;
        }
      }

      // 2. Non-loopback enforcement (read-only + PIN session auth + forced privacy mask)
      const loopback = isLoopbackIp(req.socket?.remoteAddress);
      if (!loopback) {
        if (!lanAuth.isEnabled()) {
          sendProblem(res, 403, 'Forbidden', 'LAN mode is disabled');
          return;
        }
        if (isNonLoopbackForbiddenRoute(method, pathname)) {
          sendProblem(res, 403, 'Forbidden', 'LAN viewers have read-only access');
          return;
        }
        if (
          pathname.startsWith('/api/') &&
          pathname !== '/api/auth/status' &&
          pathname !== '/api/auth/pair' &&
          pathname !== '/api/health'
        ) {
          if (!lanAuth.hasValidSession(req)) {
            sendProblem(res, 401, 'Unauthorized', 'PIN authentication required', {
              requiresPin: true,
            });
            return;
          }
        }
      }

      // SSE live event stream (/api/stream + legacy alias /api/events)
      if (method === 'GET' && (pathname === '/api/stream' || pathname === '/api/events')) {
        const settings = dbApi.getSettings(db);
        sseHub.addClient(
          req,
          res,
          {
            version: VERSION,
            milestoneAt: settings.milestoneAt,
            fxUsdTry: settings.fxUsdTry,
            privacyMask: !loopback ? true : settings.privacyMask,
            collectionPaused: Boolean(settings.collection_paused),
            syncPaused,
          },
          { isLan: !loopback }
        );
        return;
      }

      // Health endpoint (redacts upstream URL for non-loopback clients)
      if (method === 'GET' && pathname === '/api/health') {
        const settings = dbApi.getSettings(db);
        const ports = boundResults.filter((b) => b.bound).map((b) => b.port);
        if (lanAuth.isEnabled() && lanAuth.getLanServer()) {
          const lp = lanAuth.getActivePort();
          if (lp && !ports.includes(lp)) ports.push(lp);
        }
        sendJson(res, 200, {
          ok: true,
          service: 'wiretok',
          version: VERSION,
          syncInProgress,
          syncPaused,
          collectionPaused: Boolean(settings.collection_paused),
          disabledSources: loopback ? settings.disabled_sources : [],
          teeProxy: teeStatus({ includeUpstream: loopback }),
          sseClients: sseHub.clientCount,
          lanEnabled: lanAuth.isEnabled(),
          ports,
          uptimeSec: Math.round(process.uptime()),
        });
        return;
      }

      // Auth & LAN Pairing
      if (method === 'GET' && pathname === '/api/auth/status') {
        const authenticated = loopback || lanAuth.hasValidSession(req);
        sendJson(res, 200, {
          ok: true,
          authenticated,
          isLoopback: loopback,
          lanEnabled: lanAuth.isEnabled(),
          requiresPin: !loopback && !authenticated,
        });
        return;
      }

      if (method === 'POST' && pathname === '/api/auth/pair') {
        const body = await readJsonBody(req);
        const result = lanAuth.verifyPairAttempt(req, body && typeof body === 'object' ? body : {});
        if (!result.ok) {
          const headers =
            result.status === 429 && result.retryAfterSec
              ? { 'Retry-After': String(result.retryAfterSec) }
              : {};
          sendProblem(
            res,
            result.status,
            result.status === 429 ? 'Too Many Requests' : result.status === 403 ? 'Forbidden' : 'Unauthorized',
            result.error,
            {
              locked: Boolean(result.locked),
              remainingAttempts: result.remainingAttempts ?? null,
              retryAfterSec: result.retryAfterSec ?? null,
            },
            headers
          );
          return;
        }
        sendJson(
          res,
          200,
          { ok: true, authenticated: true, pairedCount: result.pairedCount },
          { [SET_COOKIE_HEADER]: result.cookieHeader }
        );
        return;
      }

      if (method === 'GET' && pathname === '/api/lan/status') {
        sendJson(res, 200, lanAuth.getStatus({ isLoopback: loopback }));
        return;
      }

      if (method === 'POST' && pathname === '/api/lan/enable') {
        if (!loopback) {
          sendProblem(res, 403, 'Forbidden', 'Only loopback clients may enable LAN mode');
          return;
        }
        const body = await readJsonBody(req);
        const requestedPort =
          body && typeof body === 'object' && body.port !== undefined && body.port !== ''
            ? Number(body.port)
            : undefined;
        const status = await enableLanMode({ requestedPort });
        sendJson(res, 200, { ok: true, ...status });
        return;
      }

      if (method === 'POST' && pathname === '/api/lan/disable') {
        if (!loopback) {
          sendProblem(res, 403, 'Forbidden', 'Only loopback clients may disable LAN mode');
          return;
        }
        sseHub.closeLanClients();
        const status = await lanAuth.disable();
        sendJson(res, 200, { ok: true, ...status });
        return;
      }

      // Overview analytics
      if (method === 'GET' && pathname === '/api/overview') {
        const filters = parseFilters(reqUrl.searchParams);
        if (!loopback) {
          filters.privacyMask = true;
          filters.maskAccountIdDirectly = true;
        }
        const days = filters.days ?? 371;
        const ov = dbApi.getOverview(db, { ...filters, days });
        const settings = dbApi.getSettings(db);
        const activeSessions = ov.activeSessions || ov.activeContextSessions || [];
        const recentSessions = ov.recentSessions || [];
        sendJson(res, 200, {
          syncPaused,
          teeProxy: teeStatus({ includeUpstream: loopback }),
          ...ov,
          era: filters.era || 'all',
          privacyMask: !loopback ? true : Boolean(ov.privacyMask ?? settings.privacyMask),
          activeSessions,
          recentSessions,
          activeContextSessions: ov.activeContextSessions || activeSessions,
        });
        return;
      }

      // Requests log
      if (method === 'GET' && pathname === '/api/requests') {
        const filters = parseFilters(reqUrl.searchParams);
        if (!loopback) {
          filters.privacyMask = true;
          filters.maskAccountIdDirectly = true;
        }
        const settings = dbApi.getSettings(db);
        const result = dbApi.listRequests(db, filters);
        sendJson(res, 200, {
          rows: result.items,
          requests: result.items,
          total: result.total,
          limit: result.limit,
          offset: result.offset,
          nextCursor: result.nextCursor,
          includeRawHops: result.includeRawHops,
          includeProbes: result.includeProbes,
          fxUsdTry: settings.fxUsdTry,
          privacyMask: !loopback ? true : Boolean(filters.privacyMask ?? settings.privacyMask),
        });
        return;
      }

      // Single request detail (incl. linked proxy hops + parsed meta_json)
      const reqIdMatch = method === 'GET' ? /^\/api\/requests\/(\d+)$/.exec(pathname) : null;
      if (reqIdMatch) {
        const filters = parseFilters(reqUrl.searchParams);
        const settings = dbApi.getSettings(db);
        const effectivePrivacy = !loopback
          ? true
          : filters.privacyMask !== undefined
          ? filters.privacyMask
          : settings.privacyMask;
        const detail = dbApi.getRequestById(db, Number(reqIdMatch[1]), {
          privacyMask: effectivePrivacy,
          maskAccountIdDirectly: !loopback,
        });
        if (!detail) {
          sendProblem(res, 404, 'Not Found', `Request #${reqIdMatch[1]} not found`);
          return;
        }
        sendJson(res, 200, {
          ok: true,
          request: detail,
          fxUsdTry: settings.fxUsdTry,
          privacyMask: effectivePrivacy,
        });
        return;
      }

      // Sessions & Swarm trees
      if (method === 'GET' && pathname === '/api/sessions') {
        const filters = parseFilters(reqUrl.searchParams);
        if (!loopback) {
          filters.privacyMask = true;
          filters.maskAccountIdDirectly = true;
        }
        const settings = dbApi.getSettings(db);
        const result = dbApi.listSessions(db, filters);
        sendJson(res, 200, {
          sessions: result.items,
          activeContextSessions: result.items,
          total: result.total,
          fxUsdTry: settings.fxUsdTry,
          privacyMask: !loopback ? true : Boolean(filters.privacyMask ?? settings.privacyMask),
        });
        return;
      }

      if (method === 'GET' && pathname === '/api/swarm-trees') {
        const filters = parseFilters(reqUrl.searchParams);
        if (!loopback) {
          filters.privacyMask = true;
          filters.maskAccountIdDirectly = true;
        }
        const settings = dbApi.getSettings(db);
        const trees = dbApi.getSwarmTrees(db, filters);
        sendJson(res, 200, {
          trees,
          fxUsdTry: settings.fxUsdTry,
          privacyMask: !loopback ? true : Boolean(filters.privacyMask ?? settings.privacyMask),
        });
        return;
      }

      if (method === 'GET' && (pathname === '/api/live-context' || pathname === '/api/context-live')) {
        const filters = parseFilters(reqUrl.searchParams);
        if (!loopback) {
          filters.privacyMask = true;
          filters.maskAccountIdDirectly = true;
        }
        const settings = dbApi.getSettings(db);
        const effectivePrivacy =
          !loopback || (filters.privacyMask !== undefined ? filters.privacyMask : settings.privacyMask);
        const live =
          typeof dbApi.getLiveContext === 'function'
            ? dbApi.getLiveContext(db, { ...filters, privacyMask: effectivePrivacy })
            : fallbackLiveContext(db, { ...filters, privacyMask: effectivePrivacy });
        const activeSessions = live.activeSessions || live.sessions || [];
        const recentSessions = live.recentSessions || [];
        sendJson(res, 200, {
          sessions: activeSessions,
          activeSessions,
          recentSessions,
          recentLimit: live.recentLimit ?? settings.recent_limit,
          warn_pct: live.warn_pct ?? settings.compaction_warn_pct,
          crit_pct: live.crit_pct ?? settings.compaction_crit_pct,
          collectionPaused: Boolean(settings.collection_paused),
          fxUsdTry: live.fxUsdTry ?? settings.fxUsdTry,
          privacyMask: effectivePrivacy,
          updatedAt: live.updatedAt || new Date().toISOString(),
        });
        return;
      }

      // Accounts compare (must precede /api/accounts/:id)
      if (method === 'GET' && pathname === '/api/accounts/compare') {
        const filters = parseFilters(reqUrl.searchParams);
        if (!loopback) {
          filters.privacyMask = true;
          filters.maskAccountIdDirectly = true;
        }
        const compared = dbApi.compareAccounts(db, filters);
        sendJson(res, 200, { ok: true, ...compared });
        return;
      }

      // Accounts
      if (method === 'GET' && pathname === '/api/accounts') {
        const filters = parseFilters(reqUrl.searchParams);
        if (!loopback) {
          filters.privacyMask = true;
          filters.maskAccountIdDirectly = true;
        }
        const settings = dbApi.getSettings(db);
        const accounts = dbApi.listAccounts(db, filters);
        sendJson(res, 200, {
          accounts,
          fxUsdTry: settings.fxUsdTry,
          privacyMask: !loopback ? true : Boolean(filters.privacyMask ?? settings.privacyMask),
        });
        return;
      }

      if ((method === 'PATCH' || method === 'PUT' || method === 'POST') && pathname.startsWith('/api/accounts/')) {
        const id = decodeURIComponent(pathname.slice('/api/accounts/'.length));
        if (!id) {
          sendProblem(res, 400, 'Bad Request', 'Missing account ID');
          return;
        }
        const body = await readJsonBody(req);
        const account = dbApi.updateAccount(db, id, body);
        sseHub.broadcast('sync', { kind: 'account_updated', accountId: id });
        sendJson(res, 200, { ok: true, account });
        return;
      }

      // Quotas
      if (method === 'POST' && pathname === '/api/quotas') {
        if (!loopback) {
          sendProblem(res, 403, 'Forbidden', 'Only loopback clients may write quota snapshots');
          return;
        }
        const body = await readJsonBody(req);
        const items = Array.isArray(body)
          ? body
          : Array.isArray(body?.quotas)
          ? body.quotas
          : body && typeof body === 'object' && Object.keys(body).length > 0
          ? [body]
          : [];
        if (items.length === 0) {
          sendProblem(res, 400, 'Bad Request', 'Expected { quotas: [...] } or quota object');
          return;
        }
        let result;
        if (typeof dbApi.upsertQuotaSnapshots === 'function') {
          result = dbApi.upsertQuotaSnapshots(db, items);
        } else {
          db.exec('BEGIN');
          try {
            for (const q of items) dbApi.upsertQuotaSnapshot(db, q);
            db.exec('COMMIT');
            result = { upserted: items.length };
          } catch (err) {
            db.exec('ROLLBACK');
            throw err;
          }
        }
        sseHub.broadcast('sync', { kind: 'quotas_updated', count: items.length });
        sendJson(res, 200, {
          ok: true,
          upserted: result?.upserted ?? result?.count ?? items.length,
        });
        return;
      }

      // Models (pass FULL filters)
      if (method === 'GET' && pathname === '/api/models') {
        const filters = parseFilters(reqUrl.searchParams);
        const settings = dbApi.getSettings(db);
        const modelFilters = {
          ...filters,
          era: filters.era || 'all',
        };
        let models = dbApi.listModels(db, modelFilters);
        if (filters.q) {
          const needle = String(filters.q).toLowerCase();
          models = models.filter((m) =>
            `${m.model_id} ${m.display_name} ${m.provider}`.toLowerCase().includes(needle)
          );
        }
        sendJson(res, 200, {
          models,
          fxUsdTry: settings.fxUsdTry,
        });
        return;
      }

      if (method === 'POST' && pathname === '/api/models/sync') {
        const [modelRes, fxRes] = await Promise.all([
          dbApi.syncLiveModels(db),
          dbApi.syncUsdTry(db, { force: true }),
        ]);
        const models = dbApi.listModels(db, { era: 'all' });
        sseHub.broadcast('sync', { kind: 'models_synced', updated: modelRes.upsertedCount });
        sendJson(res, 200, {
          ok: true,
          updated: modelRes.upsertedCount,
          total: modelRes.totalModels,
          fxUsdTry: fxRes.rate,
          fxSource: fxRes.source,
          sourcesReached: modelRes.sourcesReached,
          models,
        });
        return;
      }

      if ((method === 'PATCH' || method === 'PUT' || method === 'POST') && pathname.startsWith('/api/models/')) {
        const id = decodeURIComponent(pathname.slice('/api/models/'.length));
        if (!id) {
          sendProblem(res, 400, 'Bad Request', 'Missing model ID');
          return;
        }
        const body = await readJsonBody(req);
        const model = dbApi.updateModel(db, id, body);
        sseHub.broadcast('sync', { kind: 'model_updated', modelId: id });
        sendJson(res, 200, { ok: true, model });
        return;
      }

      // Sync status & controls (loopback only)
      if (method === 'GET' && pathname === '/api/sync/status') {
        if (!loopback) {
          sendProblem(res, 403, 'Forbidden', 'Sync status is restricted to loopback clients');
          return;
        }
        sendJson(res, 200, buildSyncStatus());
        return;
      }

      if (method === 'POST' && (pathname === '/api/sync' || pathname === '/api/sync/trigger')) {
        if (!loopback) {
          sendProblem(res, 403, 'Forbidden', 'Only loopback clients may trigger sync');
          return;
        }
        const body = await readJsonBody(req);
        const sources = Array.isArray(body?.sources)
          ? body.sources.map((s) => String(s).trim()).filter(Boolean)
          : typeof body?.source === 'string' && body.source.trim()
          ? [body.source.trim()]
          : undefined;
        const full = Boolean(body?.full);
        const result = await executeSync({ forceBroadcast: true, sources, force: true, full });
        sendJson(res, result.ok ? 200 : 500, result);
        return;
      }

      if (method === 'POST' && pathname === '/api/sync/pause') {
        if (!loopback) {
          sendProblem(res, 403, 'Forbidden', 'Only loopback clients may pause sync');
          return;
        }
        const updated = dbApi.updateSettings(db, { collection_paused: true });
        syncPaused = true;
        sseHub.broadcast('settings', { syncPaused: true, collection_paused: true });
        broadcastStatus(updated);
        sendJson(res, 200, { ok: true, collection_paused: true, syncPaused: true });
        return;
      }

      if (method === 'POST' && pathname === '/api/sync/resume') {
        if (!loopback) {
          sendProblem(res, 403, 'Forbidden', 'Only loopback clients may resume sync');
          return;
        }
        const body = await readJsonBody(req);
        const updated = dbApi.updateSettings(db, { collection_paused: false });
        syncPaused = false;
        sseHub.broadcast('settings', { syncPaused: false, collection_paused: false });
        broadcastStatus(updated);
        if (body?.syncNow !== false && opts.enableSyncLoop !== false) {
          scheduleSync(100);
        }
        sendJson(res, 200, { ok: true, collection_paused: false, syncPaused: false });
        return;
      }

      if (method === 'POST' && pathname === '/api/sync/source') {
        if (!loopback) {
          sendProblem(res, 403, 'Forbidden', 'Only loopback clients may toggle sync sources');
          return;
        }
        const body = await readJsonBody(req);
        const source = typeof body?.source === 'string' ? body.source.trim() : '';
        if (!source || typeof body?.enabled !== 'boolean') {
          sendProblem(res, 400, 'Bad Request', 'Expected { source: string, enabled: boolean }');
          return;
        }
        const knownIds = new Set(COLLECTORS.map((c) => c.id));
        if (!knownIds.has(source)) {
          sendProblem(res, 400, 'Bad Request', `Unknown collector source "${source}"`);
          return;
        }
        const current = dbApi.getSettings(db);
        const disabled = new Set(current.disabled_sources || []);
        if (body.enabled) disabled.delete(source);
        else disabled.add(source);
        const updated = dbApi.updateSettings(db, { disabled_sources: [...disabled] });
        sseHub.broadcast('settings', { disabled_sources: updated.disabled_sources });
        broadcastStatus(updated);
        sendJson(res, 200, {
          ok: true,
          source,
          enabled: body.enabled,
          disabled_sources: updated.disabled_sources,
        });
        return;
      }

      // Pause / resume automatic periodic sync (legacy alias)
      if (method === 'POST' && pathname === '/api/sync/toggle') {
        if (!loopback) {
          sendProblem(res, 403, 'Forbidden', 'Only loopback clients may toggle sync');
          return;
        }
        const body = await readJsonBody(req);
        syncPaused = typeof body.paused === 'boolean' ? body.paused : !syncPaused;
        const updated = dbApi.updateSettings(db, { collection_paused: syncPaused });
        sseHub.broadcast('settings', { syncPaused, collection_paused: syncPaused });
        broadcastStatus(updated);
        sendJson(res, 200, { ok: true, syncPaused, collection_paused: syncPaused });
        return;
      }

      // Database Maintenance (loopback only)
      if (method === 'GET' && pathname === '/api/maintenance/stats') {
        if (!loopback) {
          sendProblem(res, 403, 'Forbidden', 'Maintenance endpoints are restricted to loopback clients');
          return;
        }
        const settings = dbApi.getSettings(db);
        const stats = dbApi.getMaintenanceStats(db, {
          dbPath: resolvedDbPath,
          privacyMask: settings.privacyMask,
        });
        sendJson(res, 200, stats);
        return;
      }

      if (method === 'POST' && pathname === '/api/maintenance/backup') {
        if (!loopback) {
          sendProblem(res, 403, 'Forbidden', 'Maintenance endpoints are restricted to loopback clients');
          return;
        }
        const body = await readJsonBody(req);
        const settings = dbApi.getSettings(db);
        const backup = dbApi.createBackup(db, {
          dbPath: resolvedDbPath,
          label: typeof body?.label === 'string' ? body.label : '',
          privacyMask: settings.privacyMask,
        });
        sendJson(res, 200, { ok: true, backup });
        return;
      }

      if (method === 'POST' && pathname === '/api/maintenance/dedup') {
        if (!loopback) {
          sendProblem(res, 403, 'Forbidden', 'Maintenance endpoints are restricted to loopback clients');
          return;
        }
        const body = await readJsonBody(req);
        const settings = dbApi.getSettings(db);
        const dryRun = body?.dryRun !== undefined ? Boolean(body.dryRun) : true;
        const includeCrossSource =
          body?.includeCrossSource !== undefined ? Boolean(body.includeCrossSource) : true;
        const cleanWildSpeed =
          body?.cleanWildSpeed !== undefined ? Boolean(body.cleanWildSpeed) : true;
        const result = dbApi.runDedup(db, {
          dryRun,
          includeCrossSource,
          cleanWildSpeed,
          dbPath: resolvedDbPath,
          privacyMask: settings.privacyMask,
        });
        if (!dryRun && (result.total_merged > 0 || result.wild_speed_rows > 0 || result.probes_marked > 0)) {
          sseHub.broadcast('sync', { kind: 'dedup', totalMerged: result.total_merged });
        }
        sendJson(res, 200, result);
        return;
      }

      if (method === 'POST' && pathname === '/api/maintenance/purge') {
        if (!loopback) {
          sendProblem(res, 403, 'Forbidden', 'Maintenance endpoints are restricted to loopback clients');
          return;
        }
        const body = await readJsonBody(req);
        const settings = dbApi.getSettings(db);
        const result = dbApi.runPurge(db, {
          scope: body?.scope,
          days: body?.days,
          source_tool: body?.source_tool || body?.sourceTool || body?.source,
          confirm: body?.confirm === true,
          dbPath: resolvedDbPath,
          privacyMask: settings.privacyMask,
        });
        sseHub.broadcast('sync', { kind: 'purge', scope: result.scope });
        sendJson(res, 200, result);
        return;
      }

      if (method === 'POST' && pathname === '/api/maintenance/vacuum') {
        if (!loopback) {
          sendProblem(res, 403, 'Forbidden', 'Maintenance endpoints are restricted to loopback clients');
          return;
        }
        const result = dbApi.runVacuum(db, { dbPath: resolvedDbPath });
        sendJson(res, 200, result);
        return;
      }

      // Local Tee Proxy (:19841) 1-click controls (serialized against concurrent races)
      if (method === 'GET' && pathname === '/api/tee/status') {
        sendJson(res, 200, { ok: true, ...teeStatus({ includeUpstream: loopback }) });
        return;
      }

      if (method === 'POST' && pathname === '/api/tee/start') {
        const body = await readJsonBody(req);
        const portNum = body.port !== undefined && body.port !== '' ? Number(body.port) : DEFAULT_TEE_PORT;
        if (!Number.isInteger(portNum) || portNum < 0 || portNum > 65535) {
          sendProblem(res, 400, 'Bad Request', 'Invalid port number (0-65535).');
          return;
        }
        const upstreamBaseUrl = String(body.upstreamBaseUrl || 'https://api.openai.com/v1').trim();
        try {
          assertSafeUpstreamUrl(upstreamBaseUrl);
        } catch (err) {
          sendProblem(res, err?.statusCode || 400, 'Bad Request', err?.message || 'Invalid upstream URL.');
          return;
        }

        const startRes = await withTeeLock(async () => {
          await stopTee();
          const settings = dbApi.getSettings(db);
          const proxy = createTeeProxy({
            port: portNum,
            host: '127.0.0.1',
            upstreamBaseUrl,
            persist: true,
            privacy: settings.privacyMask,
            store: {
              async save(record, requestEvent) {
                if (closed) return;
                if (record) dbApi.saveForensicCapture(db, record);
                if (requestEvent) dbApi.insertRequestBatch(db, [requestEvent]);
              },
              close() {},
            },
            onCapture: (cap) => {
              if (closed) return;
              if (cap?.record) {
                sseHub.broadcast('forensic', {
                  captureId: cap.record.capture_id,
                  verdict: cap.analysis?.verdict,
                });
              }
              if (cap?.requestEvent) {
                sseHub.broadcast('sync', { kind: 'tee' });
              }
            },
          });
          try {
            const bound = await proxy.listen();
            activeTee = {
              proxy,
              port: bound.port,
              upstreamBaseUrl,
              startedAt: new Date().toISOString(),
            };
            const st = teeStatus();
            sseHub.broadcast('settings', { teeRunning: true, teeProxy: st });
            return { ok: true, status: st };
          } catch (err) {
            try {
              await proxy.close();
            } catch (closeErr) {
              debugLog('teeStartCleanup', closeErr);
            }
            return {
              ok: false,
              code: err?.code === 'EADDRINUSE' ? 409 : 500,
              message: err?.message || 'Failed to start tee proxy.',
            };
          }
        });

        if (startRes.ok) {
          sendJson(res, 200, { ok: true, ...startRes.status });
        } else {
          sendProblem(res, startRes.code, 'Tee Proxy Error', startRes.message);
        }
        return;
      }

      if (method === 'POST' && pathname === '/api/tee/stop') {
        const st = await withTeeLock(async () => {
          await stopTee();
          const cur = teeStatus();
          sseHub.broadcast('settings', { teeRunning: false, teeProxy: cur });
          return cur;
        });
        sendJson(res, 200, { ok: true, ...st });
        return;
      }

      // Historical re-tag
      if (method === 'POST' && pathname === '/api/retag') {
        const body = await readJsonBody(req);
        const scope = body.scope || '';
        const retagOpts = {
          accountId: body.accountId || body.account_id || body.account,
          from: body.from,
          to: body.to,
          workspace: body.workspace,
          sourceTool: body.sourceTool || body.source_tool,
          oldAccountId: body.oldAccountId || body.fromAccountId,
          sessionId: body.sessionId || body.session_id,
          era: body.era,
          onlyUnattributed: body.onlyUnattributed,
        };
        if (scope === 'pre_milestone') {
          retagOpts.era = 'pre_milestone';
        } else if (scope === 'untagged') {
          retagOpts.onlyUnattributed = true;
        } else if (scope === 'all') {
          retagOpts.era = 'all';
          if (
            !retagOpts.from &&
            !retagOpts.to &&
            !retagOpts.workspace &&
            !retagOpts.sourceTool &&
            !retagOpts.oldAccountId &&
            !retagOpts.sessionId
          ) {
            retagOpts.from = '1970-01-01T00:00:00.000Z';
          }
        }
        const result = dbApi.retagLegacy(db, retagOpts);
        sseHub.broadcast('sync', { kind: 'retag', updatedCount: result.updatedRequests });
        sendJson(res, 200, {
          ...result,
          updatedCount: result.updatedRequests,
          updated: result.updatedRequests,
        });
        return;
      }

      // Settings: cross-harness auto-compact snippets & allowlisted apply (loopback only)
      if (method === 'GET' && pathname === '/api/settings/compact-snippets') {
        if (!loopback) {
          sendProblem(res, 403, 'Forbidden', 'Compact snippets are restricted to loopback clients');
          return;
        }
        const settings = dbApi.getSettings(db);
        const rawTarget = reqUrl.searchParams.get('target_tokens');
        const rawWindow = reqUrl.searchParams.get('context_window');
        const result = buildCompactSnippets(settings, {
          targetTokens: rawTarget !== null && rawTarget !== '' ? Number(rawTarget) : undefined,
          contextWindow: rawWindow !== null && rawWindow !== '' ? Number(rawWindow) : undefined,
          privacyMask: settings.privacyMask,
        });
        const previewSource = reqUrl.searchParams.get('source_tool');
        const previewModel = reqUrl.searchParams.get('model_id');
        const previewTokens = reqUrl.searchParams.get('current_tokens');
        if (previewSource || previewModel || previewTokens !== null) {
          result.preview = previewCompactPolicy(settings, {
            source_tool: previewSource || 'antigravity',
            model_id: previewModel || 'unknown',
            current_tokens: previewTokens ?? 0,
            context_window: rawWindow ?? undefined,
            is_subagent:
              reqUrl.searchParams.get('is_subagent') === '1' ||
              reqUrl.searchParams.get('is_subagent') === 'true',
          });
        }
        sendJson(res, 200, result);
        return;
      }

      if (method === 'POST' && pathname === '/api/settings/compact-preview') {
        if (!loopback) {
          sendProblem(res, 403, 'Forbidden', 'Compact preview is restricted to loopback clients');
          return;
        }
        const body = await readJsonBody(req);
        if (!body || typeof body !== 'object' || Array.isArray(body)) {
          sendProblem(res, 400, 'Bad Request', 'Body must be a JSON object');
          return;
        }
        const settings = dbApi.getSettings(db);
        sendJson(res, 200, previewCompactPolicy(settings, body));
        return;
      }

      if (method === 'POST' && pathname === '/api/settings/compact-apply') {
        if (!loopback) {
          sendProblem(res, 403, 'Forbidden', 'Only loopback clients may apply native harness configs');
          return;
        }
        const body = await readJsonBody(req);
        if (!body || typeof body !== 'object' || Array.isArray(body)) {
          sendProblem(res, 400, 'Bad Request', 'Body must be a JSON object');
          return;
        }
        const result = applyCompactConfig({
          harness: body.harness,
          target_tokens: body.target_tokens ?? body.targetTokens,
          context_window: body.context_window ?? body.contextWindow,
          confirm: body.confirm === true,
        });
        sendJson(res, 200, result);
        return;
      }

      // Settings (PATCH primary; POST/PUT backwards-compatible aliases)
      if (method === 'GET' && pathname === '/api/settings') {
        const settings = dbApi.getSettings(db);
        const safeSettings = loopback ? settings : redactSettingsForLan(settings);
        sendJson(res, 200, {
          ok: true,
          ...safeSettings,
        });
        return;
      }

      if ((method === 'PATCH' || method === 'POST' || method === 'PUT') && pathname === '/api/settings') {
        if (!loopback) {
          sendProblem(res, 403, 'Forbidden', 'Only loopback clients may update settings');
          return;
        }
        const body = await readJsonBody(req);
        if (!body || typeof body !== 'object' || Array.isArray(body)) {
          sendProblem(res, 400, 'Bad Request', 'Settings body must be a JSON object');
          return;
        }
        const prevInterval = activePollIntervalMs;
        const updated = dbApi.updateSettings(db, body);
        syncPaused = Boolean(updated.collection_paused);
        if (updated.poll_interval_ms !== prevInterval && !opts.syncIntervalMs) {
          resetSyncInterval(updated.poll_interval_ms);
        }
        sseHub.broadcast('settings', { ...updated, syncPaused });
        broadcastStatus(updated);
        sendJson(res, 200, { ok: true, ...updated, syncPaused });
        return;
      }

      // Integrations
      if (method === 'GET' && pathname === '/api/integrations') {
        const integrations = await getIntegrationStatusLive();
        sendJson(res, 200, {
          integrations,
          teeProxyPort: DEFAULT_TEE_PORT,
        });
        return;
      }

      if (method === 'POST' && pathname.startsWith('/api/integrations/')) {
        const rawTool = decodeURIComponent(pathname.slice('/api/integrations/'.length));
        const tool = rawTool === 'claude' ? 'claude-code' : rawTool;
        const body = await readJsonBody(req);
        const result = configureIntegration(tool, {
          apply: body.apply === true,
          force: body.force === true,
        });
        sendJson(res, result.ok === false ? 400 : 200, result);
        return;
      }

      // Forensics: Raw SSE inspect
      if (method === 'POST' && pathname === '/api/forensics/inspect') {
        const body = await readJsonBody(req);
        const rawInput = body.rawText ?? body.raw ?? '';
        if (!rawInput || (typeof rawInput === 'string' && !rawInput.trim())) {
          sendProblem(res, 400, 'Bad Request', 'rawText is required');
          return;
        }
        const settings = dbApi.getSettings(db);
        const mode = body.mode || 'auto';
        const rawEp = body.endpointMode;
        const endpointMode = ['responses', 'messages', 'chat_completions', 'gemini'].includes(rawEp)
          ? rawEp
          : undefined;
        const analysis = analyzeForensics(rawInput, {
          mode,
          endpointMode,
          claimedModel: body.claimedModel || '',
          headers: body.headers || {},
          privacy: settings.privacyMask,
        });
        let savedId = null;
        if (body.save) {
          const rec = toForensicRecord(analysis, {
            source_tool: body.source_tool || 'manual-ingest',
            base_url: body.label || '',
            rawExcerpt: typeof rawInput === 'string' ? rawInput.slice(0, 4000) : '',
          });
          const saved = dbApi.saveForensicCapture(db, rec);
          savedId = saved?.capture_id || rec.capture_id;
          sseHub.broadcast('forensic', { captureId: savedId, verdict: analysis.verdict });
        }
        const compact = compactAnalysis(analysis);
        sendJson(res, 200, {
          ok: true,
          analysis: compact,
          savedId,
        });
        return;
      }

      // Forensics: Active live probe + built-in presets (NEVER persist or log apiKey)
      if (method === 'POST' && pathname === '/api/forensics/probe') {
        const body = await readJsonBody(req);
        let transientKey = body.apiKey ? String(body.apiKey) : '';
        body.apiKey = '';
        const commonOpts = { apiKey: '' };
        try {
          if (!body.baseUrl || !body.model) {
            sendProblem(res, 400, 'Bad Request', 'baseUrl and model are required');
            return;
          }
          const baseUrl = String(body.baseUrl).trim();
          try {
            assertSafeUpstreamUrl(baseUrl);
          } catch (err) {
            sendProblem(
              res,
              err?.statusCode || 403,
              'Blocked Upstream URL',
              scrubSecretText(err?.message || 'Blocked URL', transientKey)
            );
            return;
          }
          const settings = dbApi.getSettings(db);
          const preset = typeof body.preset === 'string' && body.preset.trim()
            ? body.preset.trim().toLowerCase()
            : null;
          const saveCapture = body.save !== false;
          Object.assign(commonOpts, {
            baseUrl,
            apiKey: transientKey,
            endpointMode: body.endpointMode || 'responses',
            model: String(body.model).trim(),
            prompt: body.prompt,
            timeoutMs: Math.min(60000, Math.max(2000, Number(body.timeoutMs) || 30000)),
            thinking: body.thinking,
            reasoningEffort: body.reasoningEffort,
            authStyle: body.authStyle,
            privacy: settings.privacyMask,
          });

          const persistProbeCapture = (p, presetName = null) => {
            if (!p?.forensics) return { compact: null, savedId: null };
            const safeForensics = deepScrubSecrets(p.forensics, transientKey);
            const compact = deepScrubSecrets(compactAnalysis(safeForensics), transientKey);
            let savedId = null;
            if (saveCapture) {
              const rec = toForensicRecord(safeForensics, {
                source_tool: presetName ? `active-prober:${presetName}` : 'active-prober',
                base_url: scrubSecretText(p.url || '', transientKey),
                headers: deepScrubSecrets(p.headers || {}, transientKey),
              });
              const safeRec = deepScrubSecrets(rec, transientKey);
              const saved = dbApi.saveForensicCapture(db, safeRec);
              savedId = saved?.capture_id || safeRec.capture_id;
              sseHub.broadcast('forensic', {
                captureId: savedId,
                verdict: safeForensics.verdict,
                preset: presetName,
              });
            }
            return { compact, savedId };
          };

          if (preset) {
            const presetOut = await runProbePreset({ ...commonOpts, preset });
            commonOpts.apiKey = '';

            if (preset === 'full_suite') {
              const formatted = presetOut.results.map((entry) => {
                const { compact, savedId } = persistProbeCapture(entry.probe, entry.preset);
                return {
                  preset: entry.preset,
                  ok: entry.probe.ok,
                  status: entry.probe.status,
                  statusText: entry.probe.statusText,
                  url: entry.probe.url,
                  headers: entry.probe.headers,
                  capture: entry.probe.capture,
                  analysis: compact,
                  savedId,
                  presetCheck: entry.presetCheck,
                  error: entry.probe.error || null,
                };
              });
              const allBlocked =
                presetOut.results.length > 0 && presetOut.results.every((r) => r.probe?.blocked);
              const respPayload = deepScrubSecrets(
                {
                  ok: presetOut.ok,
                  preset: 'full_suite',
                  summary: presetOut.summary,
                  results: formatted,
                },
                transientKey
              );
              sendJson(res, presetOut.ok ? 200 : allBlocked ? 403 : 502, respPayload);
              return;
            }

            const p = presetOut.probe;
            const { compact, savedId } = persistProbeCapture(p, preset);
            const respPayload = deepScrubSecrets(
              {
                ok: p.ok,
                preset,
                presetCheck: presetOut.presetCheck,
                status: p.status,
                statusText: p.statusText,
                url: p.url,
                httpHeaders: p.headers,
                headers: p.headers,
                capture: p.capture,
                analysis: compact,
                savedId,
                error: p.error || null,
              },
              transientKey
            );
            sendJson(res, p.ok ? 200 : p.blocked ? 403 : 502, respPayload);
            return;
          }

          const probe = await probeEndpoint(commonOpts);
          commonOpts.apiKey = '';

          const { compact, savedId } = persistProbeCapture(probe);
          const respPayload = deepScrubSecrets(
            {
              ok: probe.ok,
              status: probe.status,
              statusText: probe.statusText,
              url: probe.url,
              httpHeaders: probe.headers,
              headers: probe.headers,
              capture: probe.capture,
              analysis: compact,
              savedId,
              error: probe.error || null,
            },
            transientKey
          );
          sendJson(res, probe.ok ? 200 : probe.blocked ? 403 : 502, respPayload);
          return;
        } finally {
          transientKey = '';
          commonOpts.apiKey = '';
          body.apiKey = '';
        }
      }

      // Forensics: 1-Click External Speed Benchmark (LOOPBACK ONLY, NEVER persists apiKey)
      if (method === 'POST' && pathname === '/api/forensics/speedtest') {
        if (!loopback) {
          sendProblem(res, 403, 'Forbidden', 'Speed benchmark is restricted to loopback clients');
          return;
        }
        const body = await readJsonBody(req);
        let apiKey = body.apiKey ? String(body.apiKey) : '';
        body.apiKey = '';
        try {
          if (!body.baseUrl || !body.model) {
            sendProblem(res, 400, 'Bad Request', 'baseUrl and model are required');
            return;
          }
          const baseUrl = String(body.baseUrl).trim();
          try {
            assertSafeUpstreamUrl(baseUrl, { rejectGoogleInternal: true });
          } catch (err) {
            sendProblem(
              res,
              err?.statusCode || 403,
              'Blocked Benchmark URL',
              scrubSecretText(err?.message || 'Blocked URL', apiKey)
            );
            return;
          }

          const runs = Math.min(3, Math.max(1, Math.round(Number(body.runs) || 2)));
          const endpointMode = ['responses', 'messages', 'chat_completions', 'gemini'].includes(
            body.endpointMode
          )
            ? body.endpointMode
            : 'chat_completions';
          const model = String(body.model).trim();
          const prompt = body.prompt || 'Reply in 12 words counting from 1 to 10.';
          const timeoutMs = Math.min(30000, Math.max(2000, Number(body.timeoutMs) || 20000));
          const settings = dbApi.getSettings(db);

          const samples = [];
          let lastOkProbe = null;
          let lastError = null;
          let allBlocked = true;

          for (let attempt = 0; attempt < runs; attempt++) {
            const p = await probeEndpoint({
              baseUrl,
              apiKey,
              endpointMode,
              model,
              prompt,
              maxOutputTokens: 16,
              timeoutMs,
              authStyle: body.authStyle || 'auto',
              privacy: settings.privacyMask,
            });
            if (!p.blocked) allBlocked = false;
            const t = p.forensics?.timing || {};
            const ttftMs = t.ttftMs ?? t.ttfbMs ?? p.capture?.headersMs ?? null;
            samples.push({
              run: attempt + 1,
              ok: p.ok,
              status: p.status,
              ttftMs: roundMetric(ttftMs, 2),
              tpotMs: roundMetric(t.tpotMs, 2),
              tokPerSec: roundMetric(t.tokPerSec, 2),
              jitterMs: roundMetric(t.jitterMs, 2),
              totalMs: roundMetric(t.totalMs ?? p.capture?.totalMs, 2),
              error: p.error || null,
            });
            if (p.ok && p.forensics) {
              lastOkProbe = p;
            } else {
              lastError = p.error || `HTTP ${p.status || 502}`;
            }
          }

          const okSamples = samples.filter((s) => s.ok);
          if (okSamples.length === 0 || !lastOkProbe) {
            sendJson(
              res,
              allBlocked ? 403 : 502,
              deepScrubSecrets(
                {
                  ok: false,
                  error: lastError || 'Speed benchmark failed',
                  runs: 0,
                  samples,
                },
                apiKey
              )
            );
            return;
          }

          const ttfts = okSamples.map((s) => s.ttftMs).filter((n) => n !== null).sort((a, b) => a - b);
          const tpots = okSamples.map((s) => s.tpotMs).filter((n) => n !== null);
          const toks = okSamples.map((s) => s.tokPerSec).filter((n) => n !== null);
          const streamJitters = okSamples.map((s) => s.jitterMs).filter((n) => n !== null);
          const jitterVal =
            streamJitters.length > 0
              ? meanNums(streamJitters)
              : ttfts.length > 1
              ? stdDevNums(ttfts)
              : 0;

          const compact = deepScrubSecrets(compactAnalysis(lastOkProbe.forensics), apiKey);
          sendJson(
            res,
            200,
            deepScrubSecrets(
              {
                ok: true,
                ttftP50Ms: roundMetric(quantile(ttfts, 0.5), 2),
                ttftP95Ms: roundMetric(quantile(ttfts, 0.95), 2),
                tpotAvgMs: roundMetric(meanNums(tpots), 2),
                tokPerSecAvg: roundMetric(meanNums(toks), 2),
                jitterMs: roundMetric(jitterVal, 2),
                runs: okSamples.length,
                requestedRuns: runs,
                samples,
                lastCapture: {
                  verdict: compact.verdict,
                  authenticityScore: compact.authenticityScore,
                  wireModel: compact.wireModel,
                  analysis: compact,
                },
              },
              apiKey
            )
          );
          return;
        } finally {
          apiKey = '';
          body.apiKey = '';
        }
      }

      // Forensics: History
      if (method === 'GET' && pathname === '/api/forensics/history') {
        const filters = parseFilters(reqUrl.searchParams);
        if (!loopback) {
          filters.privacyMask = true;
          filters.maskAccountIdDirectly = true;
        }
        const result = dbApi.listForensicCaptures(db, filters);
        sendJson(res, 200, {
          captures: result.items,
          items: result.items,
          total: result.total,
        });
        return;
      }

      // Ingest webhook / manual push
      if (method === 'POST' && pathname === '/api/ingest') {
        const body = await readJsonBody(req);
        if (!body || typeof body !== 'object') {
          sendProblem(res, 400, 'Bad Request', 'Ingest body must be a JSON object or array');
          return;
        }
        const rawList = Array.isArray(body)
          ? body
          : Array.isArray(body.events)
          ? body.events
          : [body];
        const settings = dbApi.getSettings(db);
        const normalized = rawList.map((item) =>
          normalizeIngestEvent(item, { milestoneAt: settings.milestoneAt })
        );
        if (ingestLogPath) {
          appendIngestJsonl(normalized, ingestLogPath);
        }
        const batchRes = dbApi.insertRequestBatch(db, normalized);
        sseHub.broadcast('ingest', {
          inserted: batchRes.inserted,
          updated: batchRes.updated,
          total: batchRes.total,
        });
        sendJson(res, 200, {
          ok: true,
          ...batchRes,
        });
        return;
      }

      // Export CSV / JSON
      if (method === 'GET' && pathname === '/api/export') {
        const filters = parseFilters(reqUrl.searchParams);
        if (!loopback) filters.privacyMask = true;
        const format = String(reqUrl.searchParams.get('format') || 'json').toLowerCase() === 'csv'
          ? 'csv'
          : 'json';
        const payload = dbApi.exportData(db, filters, format);
        const contentType =
          format === 'csv' ? 'text/csv; charset=utf-8' : 'application/json; charset=utf-8';
        sendText(res, 200, payload, contentType, {
          'Content-Disposition': `attachment; filename="wiretok-export.${format}"`,
        });
        return;
      }

      // Static UI assets (GET / HEAD)
      if (method === 'GET' || method === 'HEAD') {
        if (serveStaticAsset(pathname, res, uiDir, method)) {
          return;
        }
      }

      if (pathname.startsWith('/api/')) {
        sendProblem(res, 404, 'Not Found', `Route not found: ${method} ${pathname}`);
        return;
      }

      sendText(res, 404, 'Not Found');
    } catch (err) {
      const status = Number.isInteger(err?.statusCode) ? err.statusCode : 500;
      if (status >= 500 || process.env.WIRETOK_DEBUG) {
        console.error('[wiretok:server:request]', err?.message || err);
      }
      const detail = status >= 500 ? 'Internal Server Error' : err?.message || 'Bad Request';
      sendProblem(res, status, status >= 500 ? 'Internal Server Error' : 'Bad Request', detail);
    }
  };

  // Dual-Bind setup: Sidecar port (required if set) + Standalone port 19840 (ignore EADDRINUSE if secondary)
  const sidecarPortEnv = Number(process.env.ANTIGRAVITY_SIDECAR_WEB_PORT || 0);
  const hasSidecarPort = Number.isInteger(sidecarPortEnv) && sidecarPortEnv > 0;
  const standalonePort = opts.port !== undefined ? Number(opts.port) : DEFAULT_WEB_PORT;

  const targets = [];
  if (hasSidecarPort) {
    targets.push({ port: sidecarPortEnv, allowInUse: false, label: 'sidecar' });
  }
  if (
    Number.isInteger(standalonePort) &&
    standalonePort >= 0 &&
    (!hasSidecarPort || standalonePort !== sidecarPortEnv)
  ) {
    const allowInUse = hasSidecarPort || Boolean(opts.sidecar) || Boolean(opts.allowInUse);
    targets.push({ port: standalonePort, allowInUse, label: 'standalone' });
  }

  const boundResults = [];
  const servers = [];

  for (const t of targets) {
    const srv = http.createServer(requestHandler);
    configureServerTimeouts(srv);
    try {
      const res = await listenOnPort(srv, t.port, host, { allowInUse: t.allowInUse });
      boundResults.push({ ...res, label: t.label });
      if (res.bound) {
        servers.push(srv);
      } else if (!opts.quiet) {
        console.error(
          `[wiretok] ${t.label} port ${host}:${t.port} already in use; continuing on primary port.`
        );
      }
    } catch (err) {
      for (const s of servers) {
        try {
          s.close();
          s.closeAllConnections?.();
        } catch (closeErr) {
          debugLog('bindRollback', closeErr);
        }
      }
      sseHub.closeAll();
      dbApi.closeDatabase(db);
      throw err;
    }
  }

  if (servers.length === 0) {
    sseHub.closeAll();
    dbApi.closeDatabase(db);
    throw new Error(`Unable to bind any HTTP port (${targets.map((t) => t.port).join(', ')})`);
  }

  // Optional startup LAN mode (`wiretok web --lan`)
  let initialLanStatus = null;
  if (opts.lan) {
    try {
      initialLanStatus = await enableLanMode({ requestedPort: opts.lanPort });
    } catch (err) {
      for (const s of servers) {
        try {
          s.close();
          s.closeAllConnections?.();
        } catch (closeErr) {
          debugLog('lanStartRollback', closeErr);
        }
      }
      sseHub.closeAll();
      dbApi.closeDatabase(db);
      throw err;
    }
  }

  // Non-blocking startup sync + FX refresh + configurable polling loop
  if (opts.enableSyncLoop !== false) {
    if (!syncPaused) scheduleSync(50);
    dbApi.syncUsdTry(db).catch((err) => debugLog('syncUsdTry', err));
    resetSyncInterval(activePollIntervalMs);
  }

  async function close() {
    if (closed) return;
    closed = true;
    clearTimeout(syncDebounceTimer);
    clearInterval(syncInterval);
    await stopTee();
    sseHub.closeLanClients();
    await lanAuth.disable();
    sseHub.closeAll();
    await Promise.all(
      servers.map(
        (srv) =>
          new Promise((resolve) => {
            try {
              srv.close(() => resolve());
              srv.closeAllConnections?.();
            } catch (err) {
              debugLog('serverClose', err);
              resolve();
            }
          })
      )
    );
    dbApi.closeDatabase(db, opts.dbPath);
  }

  if (!opts.quiet) {
    for (const b of boundResults.filter((x) => x.bound)) {
      console.error(`[wiretok] ${b.label} listening on http://${b.host}:${b.port}`);
    }
    if (initialLanStatus) {
      console.error(
        `[wiretok] LAN QR mode enabled on 0.0.0.0:${initialLanStatus.port} | PIN: ${initialLanStatus.pin} | URL: ${initialLanStatus.lanUrl}`
      );
    }
  }

  return {
    db,
    servers,
    boundResults,
    ports: boundResults.filter((b) => b.bound).map((b) => b.port),
    sseHub,
    lanAuth,
    enableLan: enableLanMode,
    disableLan: () => lanAuth.disable(),
    syncNow: executeSync,
    close,
  };
}

function parseCliArgs(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--port' && argv[i + 1]) out.port = Number(argv[++i]);
    else if (a === '--host' && argv[i + 1]) out.host = argv[++i];
    else if (a === '--db' && argv[i + 1]) out.dbPath = argv[++i];
    else if (a === '--sidecar') out.sidecar = true;
    else if (a === '--no-sync') out.enableSyncLoop = false;
    else if (a === '--quiet') out.quiet = true;
    else if (a === '--lan') out.lan = true;
    else if (a === '--lan-port' && argv[i + 1]) out.lanPort = Number(argv[++i]);
  }
  return out;
}

const isMain =
  process.argv[1] && pathToFileURL(path.resolve(process.argv[1])).href === import.meta.url;

if (isMain) {
  const args = parseCliArgs(process.argv.slice(2));
  let handle = null;
  try {
    handle = await startServer(args);
  } catch (err) {
    console.error(`[wiretok] failed to start server: ${err.message}`);
    process.exit(1);
  }

  let shuttingDown = false;
  const shutdown = async () => {
    if (shuttingDown) return;
    shuttingDown = true;
    const hardExit = setTimeout(() => process.exit(1), 5000);
    if (typeof hardExit.unref === 'function') hardExit.unref();
    await handle.close();
    clearTimeout(hardExit);
    process.exit(0);
  };
  for (const sig of ['SIGINT', 'SIGTERM', 'SIGHUP']) {
    process.on(sig, shutdown);
  }
}

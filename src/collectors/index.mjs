/**
 * Collector orchestrator.
 *
 *   const { syncedCounts, errors, durationMs, syncedAt } = await runSyncAll(db, opts)
 *
 * Every collector runs inside its own try/catch: a missing/locked tool never fails the sync.
 * Cursors are committed only AFTER the collector's events, session states, quotas, intel,
 * and timing backfills were persisted, so a crash re-reads (and dedups) rather than loses data.
 */
import { execFileSync } from 'node:child_process';
import path from 'node:path';
import { ROOT_DIR } from '../contracts.mjs';
import { collectAntigravity, scanAntigravityTimingBackfill } from './antigravity.mjs';
import { collectOmniroute, fetchOmnirouteLiveUsage } from './omniroute.mjs';
import { collectClaudeCode, collectCodex, collectOpencode, collect9Router, collectIngest, findOpencodeDb } from './external.mjs';
import {
  collectCherryStudio,
  collectCursor,
  collectCopilotCli,
  collectSillyTavern,
  collectHermes,
  findCherryStudioDb,
  findCursorStateDb,
  findCopilotSessionDir,
  findSillyTavernRoots,
  findHermesRoots,
} from './extra-harnesses.mjs';
import { collectPassiveIntel, enrichPassiveIntelLive } from './passive-intel.mjs';
import {
  debugLog,
  exists,
  insertAdaptive,
  num,
  numOrNull,
  parseJsonSafe,
  resolveLocalPaths,
  sanitizeTtftMs,
  setCursor,
  sha1,
  tableColumns,
} from './util.mjs';

export {
  collectAntigravity,
  scanAntigravityTimingBackfill,
  collectOmniroute,
  fetchOmnirouteLiveUsage,
  collectClaudeCode,
  collectCodex,
  collectOpencode,
  collect9Router,
  collectIngest,
  collectCherryStudio,
  collectCursor,
  collectCopilotCli,
  collectSillyTavern,
  collectHermes,
  collectPassiveIntel,
  enrichPassiveIntelLive,
};

export const COLLECTORS = /** @type {const} */ ([
  { id: 'antigravity', run: collectAntigravity },
  { id: 'omniroute', run: collectOmniroute },
  { id: 'claude-code', run: collectClaudeCode },
  { id: 'codex', run: collectCodex },
  { id: 'opencode', run: collectOpencode },
  { id: '9router', run: collect9Router },
  { id: 'cherry-studio', run: collectCherryStudio },
  { id: 'cursor', run: collectCursor },
  { id: 'copilot-cli', run: collectCopilotCli },
  { id: 'sillytavern', run: collectSillyTavern },
  { id: 'hermes', run: collectHermes },
  { id: 'ingest', run: collectIngest },
  { id: 'passive-intel', run: collectPassiveIntel },
]);

/**
 * Detect which local harnesses exist on disk (strictly read-only access checks).
 * @param {object} [customPaths]
 * @returns {Record<string, { detected: boolean, path: string | null }>}
 */
export function detectInstalledHarnesses(customPaths = {}) {
  const paths = resolveLocalPaths(customPaths);
  const ocDb = findOpencodeDb(paths.opencodeDirs);
  const r9Dir = (paths.router9Dirs || []).find(exists) || null;
  const cherryDb = findCherryStudioDb(paths.cherryStudioDirs);
  const cursorDb = findCursorStateDb(paths.cursorDirs);
  const copilotDir = findCopilotSessionDir(paths.copilotCliDirs);
  const stRoots = findSillyTavernRoots(paths.sillytavernDirs);
  const hermesRoots = findHermesRoots(paths.hermesDirs);

  return {
    antigravity: { detected: exists(paths.antigravityDir), path: exists(paths.antigravityDir) ? paths.antigravityDir : null },
    'antigravity-ide': { detected: exists(paths.antigravityIdeDir), path: exists(paths.antigravityIdeDir) ? paths.antigravityIdeDir : null },
    'antigravity-cli': { detected: exists(paths.antigravityCliDir), path: exists(paths.antigravityCliDir) ? paths.antigravityCliDir : null },
    omniroute: { detected: exists(paths.omnirouteDb), path: exists(paths.omnirouteDb) ? paths.omnirouteDb : null },
    'claude-code': { detected: exists(paths.claudeProjectsDir), path: exists(paths.claudeProjectsDir) ? paths.claudeProjectsDir : null },
    codex: { detected: exists(paths.codexSessionsDir), path: exists(paths.codexSessionsDir) ? paths.codexSessionsDir : null },
    opencode: { detected: !!ocDb, path: ocDb },
    '9router': { detected: !!r9Dir, path: r9Dir },
    'cherry-studio': { detected: !!cherryDb, path: cherryDb },
    cursor: { detected: !!cursorDb, path: cursorDb },
    'copilot-cli': { detected: !!copilotDir, path: copilotDir },
    sillytavern: { detected: stRoots.length > 0, path: stRoots[0] || null },
    hermes: { detected: hermesRoots.length > 0, path: hermesRoots[0] || null },
  };
}

/**
 * Locate optional Rust fast JSONL pre-scanner binary (`bin/wiretok-scan.exe` or `bin/wiretok-scan`).
 */
export function resolveRustScannerBin() {
  const name = process.platform === 'win32' ? 'wiretok-scan.exe' : 'wiretok-scan';
  const candidate = path.join(ROOT_DIR, 'bin', name);
  return exists(candidate) ? candidate : null;
}

/**
 * Optional fast-path pre-scan via `bin/wiretok-scan` (strictly `shell: false`, timeout-bounded).
 * Returns parsed summary array or null to fall back transparently to pure Node.js.
 */
export function runRustPreScan(mode, rootDir, sinceMtimeMs = 0) {
  const bin = resolveRustScannerBin();
  if (!bin || !rootDir || !exists(rootDir)) return null;
  const allowedModes = new Set(['antigravity', 'codex', 'jsonl']);
  if (!allowedModes.has(mode)) return null;
  try {
    const args = ['--mode', mode, '--root', path.resolve(rootDir), '--json'];
    if (Number.isFinite(sinceMtimeMs) && sinceMtimeMs > 0) {
      args.push('--since-mtime', String(Math.floor(sinceMtimeMs)));
    }
    const stdout = execFileSync(bin, args, {
      shell: false,
      timeout: 15000,
      maxBuffer: 16 * 1024 * 1024,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    });
    const out = [];
    for (const ln of String(stdout || '').split(/\r?\n/)) {
      if (!ln.trim()) continue;
      const obj = parseJsonSafe(ln);
      if (obj && typeof obj === 'object') out.push(obj);
    }
    return out;
  } catch (err) {
    debugLog(err, 'runRustPreScan');
    return null;
  }
}

/** Fill NOT NULL text columns without overwriting explicit caller values. */
export function sanitizeEvent(e) {
  const out = { ...e };
  if (out.account_email === undefined || out.account_email === null) {
    out.account_email = String(out.account_id || '').includes('@') ? out.account_id : '';
  }
  out.model_id = out.model_id || 'unknown';
  out.raw_model = out.raw_model || out.model_id;
  out.model_raw = out.model_raw || out.raw_model;
  out.provider = out.provider || 'unknown';
  out.endpoint_mode = out.endpoint_mode || 'unknown';
  out.endpoint = out.endpoint ?? '';
  out.combo_name = out.combo_name ?? '';
  out.title = out.title ?? '';
  out.workspace = out.workspace ?? '';
  out.status = out.status || 'ok';
  out.created_at = out.created_at || new Date().toISOString();
  out.is_probe = out.is_probe ? 1 : 0;
  if (out.latency_ms !== undefined && out.latency_ms !== null) {
    const lat = numOrNull(out.latency_ms);
    out.latency_ms = lat !== null && lat >= 0 ? Math.round(lat) : null;
  }
  if (out.ttft_ms !== undefined && out.ttft_ms !== null) {
    out.ttft_ms = sanitizeTtftMs(out.ttft_ms, out.latency_ms);
  }
  if (out.ttfr_ms !== undefined && out.ttfr_ms !== null) {
    out.ttfr_ms = sanitizeTtftMs(out.ttfr_ms, out.latency_ms);
  }
  if (out.ttfa_ms !== undefined && out.ttfa_ms !== null) {
    out.ttfa_ms = sanitizeTtftMs(out.ttfa_ms, out.latency_ms);
  }
  for (const tk of ['queue_wait_ms', 'added_wait_ms', 'reasoning_duration_ms', 'tool_duration_ms']) {
    if (out[tk] !== undefined) {
      const v = numOrNull(out[tk]);
      out[tk] = v !== null && v >= 0 ? Math.round(v) : null;
    }
  }
  if (out.response_id !== undefined) {
    out.response_id = typeof out.response_id === 'string' && out.response_id.trim() ? out.response_id.trim() : null;
  }
  if (!out.speed_confidence) {
    out.speed_confidence = out.tok_per_sec !== null && out.tok_per_sec !== undefined ? 'estimated' : 'unavailable';
  }
  for (const k of ['input_tokens', 'output_tokens', 'cache_read_tokens', 'cache_write_tokens', 'reasoning_tokens']) {
    out[k] = Number(out[k]) || 0;
  }
  if (out.instructions_tokens !== undefined && out.instructions_tokens !== null) {
    out.instructions_tokens = Math.max(0, Math.round(Number(out.instructions_tokens) || 0));
  }
  if (out.uncached_input_tokens === undefined || out.uncached_input_tokens === null) {
    out.uncached_input_tokens = out.input_includes_cache
      ? Math.max(0, out.input_tokens - out.cache_read_tokens - out.cache_write_tokens)
      : out.input_tokens;
  }
  out.compressed_tokens = Number(out.compressed_tokens) || 0;
  out.context_tokens = Number(out.context_tokens ?? out.uncached_input_tokens + out.cache_read_tokens + out.cache_write_tokens) || 0;
  if (out.context_utilization === undefined && out.context_window) {
    out.context_utilization = out.context_tokens / out.context_window;
  }
  return out;
}

function countRequests(db) {
  try {
    return db ? db.prepare('SELECT COUNT(*) AS c FROM requests').get().c : 0;
  } catch (err) {
    debugLog(err, 'countRequests');
    return 0;
  }
}

function writeQuotas(db, quotas, upsertBatch, upsertSingle) {
  if (!db || !Array.isArray(quotas) || !quotas.length) return { count: 0, ok: true };
  if (typeof upsertBatch === 'function') {
    try {
      const r = upsertBatch(db, quotas);
      const c = typeof r === 'number' ? r : Number(r?.upserted ?? r?.inserted ?? r?.updated ?? quotas.length);
      return { count: c, ok: true };
    } catch (err) {
      debugLog(err, 'writeQuotas:batch');
    }
  }
  let n = 0;
  let allOk = true;
  const now = new Date().toISOString();
  for (const q of quotas) {
    if (typeof upsertSingle === 'function') {
      try {
        upsertSingle(db, q);
        n++;
        continue;
      } catch (err) {
        debugLog(err, 'writeQuotas:upsert');
        allOk = false;
      }
    }
    const ok = insertAdaptive(
      db,
      'quota_snapshots',
      {
        ...q,
        account_id: q.account_id || 'unknown',
        provider: q.provider || '',
        model_id: q.model_id || '',
        quota_id: sha1(`${q.source_tool}|${q.account_id}|${q.model_id}|${q.window_key}|${q.captured_at}|${q.remaining_pct}|${q.tokens_used}`),
        updated_at: now,
      },
      { orIgnore: true },
    );
    if (ok) n++;
    else allOk = false;
  }
  return { count: n, ok: allOk };
}

function applySessionStates(db, states, dbHelper) {
  if (!db || !Array.isArray(states) || !states.length) return { count: 0, ok: true };
  if (typeof dbHelper === 'function') {
    try {
      const res = dbHelper(db, states);
      const c = typeof res === 'number' ? res : Number(res?.updated ?? states.length) || 0;
      return { count: c, ok: true };
    } catch (err) {
      debugLog(err, 'applySessionStates:helper');
    }
  }
  const cols = new Set(tableColumns(db, 'sessions'));
  const required = ['run_status', 'not_fully_idle', 'killed', 'nesting_depth'];
  if (!required.every((c) => cols.has(c))) return { count: 0, ok: true };

  const hasCompaction =
    cols.has('compaction_count') &&
    cols.has('last_compaction_at') &&
    cols.has('compacted_since_last_response') &&
    cols.has('instructions_tokens');

  const stmtBase = db.prepare(
    'UPDATE sessions SET run_status = ?, not_fully_idle = ?, killed = ?, nesting_depth = ? WHERE session_id = ?',
  );
  const stmtExt = hasCompaction
    ? db.prepare(
        `UPDATE sessions
            SET run_status = ?,
                not_fully_idle = ?,
                killed = ?,
                nesting_depth = ?,
                instructions_tokens = COALESCE(?, instructions_tokens),
                compaction_count = COALESCE(?, compaction_count),
                last_compaction_at = COALESCE(?, last_compaction_at),
                compacted_since_last_response = COALESCE(?, compacted_since_last_response)
          WHERE session_id = ?`,
      )
    : null;

  let updated = 0;
  db.exec('BEGIN');
  try {
    for (const s of states) {
      if (!s?.session_id) continue;
      const r = stmtExt
        ? stmtExt.run(
            String(s.run_status || ''),
            s.not_fully_idle ? 1 : 0,
            s.killed ? 1 : 0,
            num(s.nesting_depth, 0),
            s.instructions_tokens !== undefined ? num(s.instructions_tokens) : null,
            s.compaction_count !== undefined ? num(s.compaction_count) : null,
            s.last_compaction_at ?? null,
            s.compacted_since_last_response !== undefined ? (s.compacted_since_last_response ? 1 : 0) : null,
            String(s.session_id),
          )
        : stmtBase.run(
            String(s.run_status || ''),
            s.not_fully_idle ? 1 : 0,
            s.killed ? 1 : 0,
            num(s.nesting_depth, 0),
            String(s.session_id),
          );
      updated += Number(r?.changes) || 0;
    }
    db.exec('COMMIT');
    return { count: updated, ok: true };
  } catch (err) {
    try {
      db.exec('ROLLBACK');
    } catch (rbErr) {
      debugLog(rbErr, 'applySessionStates:rollback');
    }
    debugLog(err, 'applySessionStates:fallback');
    return { count: updated, ok: false };
  }
}

function applyAccountIntel(db, items, dbHelper) {
  if (!db || !Array.isArray(items) || !items.length) return { count: 0, ok: true };
  if (typeof dbHelper === 'function') {
    try {
      const res = dbHelper(db, items);
      // Zero stays zero: nothing new, so no open page has to be woken.
      const c = typeof res === 'number' ? res : Number(res?.updated ?? res?.upserted ?? items.length);
      return { count: c, ok: true };
    } catch (err) {
      debugLog(err, 'applyAccountIntel:helper');
      return { count: 0, ok: false };
    }
  }
  return { count: 0, ok: true };
}

function applyCostUpdates(db, updates) {
  if (!db || !Array.isArray(updates) || !updates.length) return { count: 0, ok: true };
  const cols = new Set(tableColumns(db, 'requests'));
  if (!cols.has('provider_cost_usd') || !cols.has('billed_cost_usd')) return { count: 0, ok: true };

  const selectStmt = db.prepare(
    `SELECT id, session_id, plan_type, pricing_status, provider_cost_usd, billed_cost_usd,
            explicit_billed_cost_usd, service_tier, is_probe, merged_into_id
     FROM requests WHERE id IN (SELECT id FROM requests WHERE dedup_key = :key
       UNION SELECT merged_into_id FROM requests WHERE dedup_key = :key)`,
  );
  const updateReqStmt = db.prepare(
    `UPDATE requests
        SET provider_cost_usd = ?,
            billed_cost_usd = ?,
            explicit_billed_cost_usd = ?,
            service_tier = ?,
            pricing_status = ?
      WHERE id = ?`,
  );
  const updateSessStmt = db.prepare(
    'UPDATE sessions SET total_billed_cost_usd = MAX(0, total_billed_cost_usd + ?) WHERE session_id = ?',
  );

  let updated = 0;
  db.exec('BEGIN');
  try {
    for (const u of updates) {
      if (!u?.dedup_key) continue;
      // A late usage row can arrive after its proxy hop has already been merged.
      for (const row of selectStmt.all({ key: String(u.dedup_key) })) {
        const provider = row.provider_cost_usd ?? u.provider_cost_usd ?? null;
        const bill = row.explicit_billed_cost_usd ?? u.billed_cost_usd ?? null;
        const charge = bill ?? provider;
        const billed = row.plan_type === 'api' ? charge ?? row.billed_cost_usd : row.billed_cost_usd;
        const status = row.pricing_status === 'unknown' && charge != null ? 'reported' : row.pricing_status;
        const tier = row.service_tier || u.service_tier || null;
        if (provider === row.provider_cost_usd && bill === row.explicit_billed_cost_usd &&
            billed === row.billed_cost_usd &&
            tier === row.service_tier && status === row.pricing_status) continue;
        updateReqStmt.run(provider, billed, bill, tier, status, row.id);
        updated++;
        const delta = Math.round((billed - row.billed_cost_usd) * 1e8) / 1e8;
        if (row.session_id && !row.is_probe && row.merged_into_id == null && delta !== 0) {
          updateSessStmt.run(delta, row.session_id);
        }
      }
    }
    db.exec('COMMIT');
    return { count: updated, ok: true };
  } catch (err) {
    try {
      db.exec('ROLLBACK');
    } catch (rbErr) {
      debugLog(rbErr, 'applyCostUpdates:rollback');
    }
    debugLog(err, 'applyCostUpdates');
    return { count: updated, ok: false };
  }
}

function applyTimingBackfills(db, updates, dbHelper) {
  if (!db || !Array.isArray(updates) || !updates.length) return { count: 0, ok: true };
  if (typeof dbHelper === 'function') {
    try {
      const res = dbHelper(db, updates);
      const c = typeof res === 'number' ? res : Number(res?.updated ?? updates.length) || 0;
      return { count: c, ok: true };
    } catch (err) {
      debugLog(err, 'applyTimingBackfills:helper');
    }
  }
  const cols = new Set(tableColumns(db, 'requests'));
  const sets = [
    'ttft_ms = COALESCE(ttft_ms, ?)',
    'ttfr_ms = COALESCE(ttfr_ms, ?)',
    'ttfa_ms = COALESCE(ttfa_ms, ?)',
    'tpot_ms = COALESCE(tpot_ms, ?)',
    'tok_per_sec = COALESCE(tok_per_sec, ?)',
    'latency_ms = COALESCE(latency_ms, ?)',
  ];
  const extras = ['queue_wait_ms', 'added_wait_ms', 'reasoning_duration_ms', 'tool_duration_ms'].filter((c) => cols.has(c));
  for (const c of extras) sets.push(`${c} = COALESCE(${c}, ?)`);
  const hasConf = cols.has('speed_confidence');
  if (hasConf) {
    sets.push(
      "speed_confidence = CASE WHEN ? IN ('measured','estimated') AND speed_confidence IN ('unknown','unavailable') THEN ? ELSE speed_confidence END",
    );
  }
  const stmt = db.prepare(`UPDATE requests SET ${sets.join(', ')} WHERE dedup_key = ?`);
  let updated = 0;
  db.exec('BEGIN');
  try {
    for (const u of updates) {
      if (!u?.dedup_key) continue;
      const lat = numOrNull(u.latency_ms);
      const args = [
        sanitizeTtftMs(u.ttft_ms, lat),
        sanitizeTtftMs(u.ttfr_ms, lat),
        sanitizeTtftMs(u.ttfa_ms, lat),
        u.tpot_ms ?? null,
        u.tok_per_sec ?? null,
        lat,
      ];
      for (const c of extras) args.push(numOrNull(u[c]));
      if (hasConf) {
        const sc = typeof u.speed_confidence === 'string' ? u.speed_confidence : 'unavailable';
        args.push(sc, sc);
      }
      args.push(String(u.dedup_key));
      const r = stmt.run(...args);
      updated += Number(r?.changes) || 0;
    }
    db.exec('COMMIT');
    return { count: updated, ok: true };
  } catch (err) {
    try {
      db.exec('ROLLBACK');
    } catch (rbErr) {
      debugLog(rbErr, 'applyTimingBackfills:rollback');
    }
    debugLog(err, 'applyTimingBackfills:fallback');
    return { count: updated, ok: false };
  }
}

function toDisabledSet(disabledSources) {
  if (!disabledSources) return new Set();
  if (disabledSources instanceof Set) return new Set([...disabledSources].map((s) => String(s).toLowerCase()));
  if (Array.isArray(disabledSources)) return new Set(disabledSources.map((s) => String(s).toLowerCase()));
  return new Set();
}

/**
 * @param {import('node:sqlite').DatabaseSync|null} db  open wiretok database (schema initialised)
 * @param {{sources?:string[], disabledSources?:Set<string>|string[], paused?:boolean, force?:boolean, milestoneAt?:string, chunkSize?:number, dryRun?:boolean, customPaths?:object, useRustScanner?:boolean, fetchLiveUsage?:boolean, insertRequestBatch?:Function, upsertQuotaSnapshot?:Function, upsertQuotaSnapshots?:Function, updateSessionStates?:Function, backfillRequestTimings?:Function, upsertAccountIntel?:Function}} [opts]
 * @returns {Promise<{paused:boolean, syncedCounts:Record<string,number>, errors:string[], durationMs:number, syncedAt:string, notes:string[], quotaRows:number, sessionStatesUpdated:number, timingBackfilled:number, accountIntelUpdated:number, rustScannerUsed:boolean}>}
 */
export async function runSyncAll(db, opts = {}) {
  const t0 = Date.now();
  const syncedAt = new Date().toISOString();
  if (opts.paused === true && !opts.force) {
    return {
      paused: true,
      syncedCounts: {},
      errors: [],
      durationMs: Date.now() - t0,
      syncedAt,
      notes: ['sync paused'],
      quotaRows: 0,
      sessionStatesUpdated: 0,
      timingBackfilled: 0,
      accountIntelUpdated: 0,
      rustScannerUsed: false,
    };
  }

  const errors = [];
  const notes = [];
  const syncedCounts = {};
  let quotaRows = 0;
  let sessionStatesUpdated = 0;
  let timingBackfilled = 0;
  let costUpdatesApplied = 0;
  let accountIntelUpdated = 0;
  const chunkSize = opts.chunkSize || 2000;
  const disabled = toDisabledSet(opts.disabledSources);
  const rustScannerUsed = opts.useRustScanner !== false && !!resolveRustScannerBin();
  const collectReturnedEvents = opts.dryRun === true || opts.returnEvents === true;
  const returnedEvents = collectReturnedEvents ? [] : null;
  const returnedTimingBackfills = collectReturnedEvents ? [] : null;

  let insertRequestBatch = opts.insertRequestBatch;
  let upsertQuota = opts.upsertQuotaSnapshot;
  let upsertQuotasBatch = opts.upsertQuotaSnapshots;
  let updateSessionStates = opts.updateSessionStates;
  let backfillRequestTimings = opts.backfillRequestTimings;
  let upsertAccountIntel = opts.upsertAccountIntel;
  if ((!insertRequestBatch || !updateSessionStates || !backfillRequestTimings || !upsertAccountIntel) && !opts.dryRun) {
    try {
      const mod = await import('../db/index.mjs');
      insertRequestBatch = insertRequestBatch || mod.insertRequestBatch;
      upsertQuota = upsertQuota || mod.upsertQuotaSnapshot;
      upsertQuotasBatch = upsertQuotasBatch || mod.upsertQuotaSnapshots;
      updateSessionStates = updateSessionStates || mod.updateSessionStates;
      backfillRequestTimings = backfillRequestTimings || mod.backfillRequestTimings;
      upsertAccountIntel = upsertAccountIntel || mod.upsertAccountIntel;
    } catch (e) {
      errors.push(`db: cannot load ../db/index.mjs (${e.message})`);
    }
  }

  const selected = COLLECTORS.filter((c) => {
    if (opts.sources && !opts.sources.includes(c.id)) return false;
    if (disabled.has(c.id)) return false;
    return true;
  });

  for (const c of selected) {
    try {
      let cOpts = opts;
      if (c.id === 'antigravity' && (disabled.has('antigravity-ide') || disabled.has('antigravity-cli'))) {
        const allowedRoots = ['antigravity', 'antigravity-ide', 'antigravity-cli'].filter((rt) => !disabled.has(rt));
        cOpts = { ...opts, roots: opts.roots ? opts.roots.filter((rt) => allowedRoots.includes(rt)) : allowedRoots };
      }

      let r = c.run(db, cOpts);
      if (c.id === 'passive-intel' && opts.fetchLiveUsage !== false && !opts.dryRun) {
        r = await enrichPassiveIntelLive(r, opts);
      }

      for (const e of r.errors || []) errors.push(e);
      for (const n of r.notes || []) notes.push(n);
      const events = (r.events || []).map(sanitizeEvent);
      const before = countRequests(db);
      if (opts.dryRun) {
        syncedCounts[c.id] = c.id === 'passive-intel' ? (r.accountIntel?.length || 0) : events.length;
        if (returnedEvents && events.length) {
          for (const ev of events) returnedEvents.push(ev);
        }
        if (returnedTimingBackfills && r.timingBackfills?.length) {
          for (const tb of r.timingBackfills) returnedTimingBackfills.push(tb);
        }
        continue;
      }
      if (returnedEvents && events.length) {
        for (const ev of events) returnedEvents.push(ev);
      }
      if (returnedTimingBackfills && r.timingBackfills?.length) {
        for (const tb of r.timingBackfills) returnedTimingBackfills.push(tb);
      }

      let auxOk = true;
      if (events.length) {
        if (!insertRequestBatch) {
          syncedCounts[c.id] = 0;
          continue;
        }
        let reported = 0;
        for (let i = 0; i < events.length; i += chunkSize) {
          const br = insertRequestBatch(db, events.slice(i, i + chunkSize));
          reported += typeof br === 'number' ? br : Number(br?.inserted) || 0;
        }
        const inserted = Math.max(countRequests(db) - before, reported);
        syncedCounts[c.id] = inserted;
        if (inserted < events.length) notes.push(`${c.id}: ${events.length - inserted} duplicate/ignored of ${events.length}`);
      } else {
        syncedCounts[c.id] = c.id === 'passive-intel' ? (r.accountIntel?.length || 0) : 0;
      }

      if (r.quotas?.length) {
        const qr = writeQuotas(db, r.quotas, upsertQuotasBatch, upsertQuota);
        quotaRows += qr.count;
        if (!qr.ok) auxOk = false;
      }
      if (r.sessionStates?.length) {
        const sr = applySessionStates(db, r.sessionStates, updateSessionStates);
        sessionStatesUpdated += sr.count;
        if (!sr.ok) auxOk = false;
      }
      if (r.accountIntel?.length) {
        const ir = applyAccountIntel(db, r.accountIntel, upsertAccountIntel);
        accountIntelUpdated += ir.count;
        if (!ir.ok) auxOk = false;
      }
      if (r.timingBackfills?.length) {
        const tr = applyTimingBackfills(db, r.timingBackfills, backfillRequestTimings);
        timingBackfilled += tr.count;
        if (!tr.ok) auxOk = false;
      }
      if (r.costUpdates?.length) {
        const cr = applyCostUpdates(db, r.costUpdates);
        costUpdatesApplied += cr.count;
        if (!cr.ok) auxOk = false;
      }
      if (auxOk) {
        for (const cu of r.cursorUpdates || []) {
          const { key, ...rest } = cu;
          setCursor(db, key, { ...rest, source_tool: c.id });
        }
      }
    } catch (e) {
      syncedCounts[c.id] = syncedCounts[c.id] ?? 0;
      errors.push(`${c.id}: ${e.message}`);
    }
  }
  const out = {
    paused: false,
    syncedCounts,
    errors,
    durationMs: Date.now() - t0,
    syncedAt: new Date().toISOString(),
    notes,
    quotaRows,
    sessionStatesUpdated,
    timingBackfilled,
    costUpdatesApplied,
    accountIntelUpdated,
    rustScannerUsed,
  };
  if (collectReturnedEvents) {
    out.events = returnedEvents;
    out.timingBackfills = returnedTimingBackfills;
  }
  return out;
}

export const collectAll = runSyncAll;
export default runSyncAll;

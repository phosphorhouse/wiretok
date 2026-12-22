/**
 * Extra local harness collectors — strictly read-only, incremental, zero-secret.
 *
 *   1) Cherry Studio   (%APPDATA%/CherryStudio/Data/cherrystudio.sqlite -> ai_usage_record)
 *   2) Cursor          (%APPDATA%/Cursor/User/globalStorage/state.vscdb -> cursorDiskKV bubbleId/composerData)
 *   3) Copilot CLI     (~/.copilot/session-state/* /events.jsonl + workspace.yaml)
 *   4) SillyTavern     (data/* /chats/** /*.jsonl -> extra.token_count/api/model/gen_started/gen_finished ONLY)
 *   5) Hermes Agent    (~/.hermes/state.db session_model_usage/sessions + sessions/*.jsonl)
 *
 * Every collector gracefully no-ops (0 errors) when its target directory/file is absent.
 * Never reads API keys, auth tokens, cookies, .env, secrets.json, or chat prose.
 */
import fs from 'node:fs';
import path from 'node:path';
import { SEED_MODELS } from '../contracts.mjs';
import {
  computeSpeedMetrics,
  debugLog,
  emptyResult,
  exists,
  getCursor,
  getMeta,
  hasTable,
  isBlockedPath,
  knownModelSet,
  makeDedupSig,
  num,
  numOrNull,
  openReadOnly,
  parseJsonSafe,
  readJsonlIncremental,
  resolveLocalPaths,
  resolveModel,
  safeReadText,
  sanitizeTtftMs,
  sha1,
  statSafe,
  tableColumns,
  toIso,
  walkFiles,
} from './util.mjs';

function ctxMap(db) {
  const m = new Map(SEED_MODELS.map((x) => [x.model_id, x.context_window]));
  try {
    if (db) {
      for (const r of db.prepare('SELECT model_id, context_window FROM models LIMIT 50000').all()) {
        if (r.context_window) m.set(r.model_id, r.context_window);
      }
    }
  } catch (err) {
    debugLog(err, 'extra:ctxMap');
  }
  return m;
}

function milestoneOf(db, opts) {
  const iso = opts.milestoneAt || getMeta(db, 'milestone_at') || null;
  return iso ? Date.parse(iso) : null;
}

function mkEra(createdIso, milestoneMs) {
  const t = createdIso ? Date.parse(createdIso) : 0;
  return milestoneMs === null || t >= milestoneMs ? 'live' : 'pre_milestone';
}

/* ================================================================== */
/* 1. Cherry Studio                                                    */
/* ================================================================== */
export function findCherryStudioDb(dirs) {
  for (const d of dirs || []) {
    if (!d) continue;
    if (d.endsWith('.sqlite') || d.endsWith('.db')) {
      if (exists(d)) return d;
      continue;
    }
    const candidates = [
      path.join(d, 'Data', 'cherrystudio.sqlite'),
      path.join(d, 'cherrystudio.sqlite'),
    ];
    for (const c of candidates) {
      if (exists(c)) return c;
    }
  }
  return null;
}

export function collectCherryStudio(db, opts = {}) {
  const res = emptyResult('cherry-studio');
  const paths = resolveLocalPaths(opts.customPaths);
  const file = opts.cherryDb || findCherryStudioDb(paths.cherryStudioDirs);
  if (!file) {
    res.notes.push('cherry-studio: cherrystudio.sqlite not found');
    return res;
  }
  const src = openReadOnly(file);
  if (!src) {
    res.notes.push('cherry-studio: could not open cherrystudio.sqlite read-only');
    return res;
  }
  try {
    if (!hasTable(src, 'ai_usage_record')) {
      res.notes.push('cherry-studio: ai_usage_record table not found');
      return res;
    }
    const known = knownModelSet(db);
    const ctx = ctxMap(db);
    const milestoneMs = milestoneOf(db, opts);
    const maxRows = opts.maxRows ?? 200000;
    const cols = tableColumns(src, 'ai_usage_record');
    // Explicit safe column allowlist (never select api_key_* or touch user_provider)
    const want = [
      'id', 'request_id', 'record_kind', 'message_kind', 'message_id',
      'provider_id', 'provider_name', 'model_id', 'model_name',
      'source_type', 'source_id', 'source_name', 'modality',
      'input_tokens', 'output_tokens', 'total_tokens', 'reasoning_tokens',
      'no_cache_tokens', 'cache_read_tokens', 'cache_write_tokens',
      'cost', 'cost_currency', 'time_first_token_ms', 'time_completion_ms',
      'time_thinking_ms', 'created_at',
    ];
    const sel = want.filter((c) => cols.includes(c)).join(', ');
    if (!sel.includes('id')) return res;

    // Optional session title lookup from agent_session & topic (non-secret id + name only)
    const titles = new Map();
    for (const tbl of ['agent_session', 'topic']) {
      if (!hasTable(src, tbl)) continue;
      const tc = tableColumns(src, tbl);
      if (tc.includes('id') && tc.includes('name')) {
        try {
          for (const row of src.prepare(`SELECT id, name FROM ${tbl} LIMIT 10000`).all()) {
            if (row.id && row.name) titles.set(row.id, String(row.name));
          }
        } catch (err) {
          debugLog(err, `cherry:${tbl}`);
        }
      }
    }

    const ckey = 'cherry:ai_usage_record';
    const cur = getCursor(db, ckey);
    const lastTs = num(cur.last_id, 0);
    const lastRowId = typeof cur.extra?.lastRowId === 'string' ? cur.extra.lastRowId : '';
    const hasCreated = cols.includes('created_at');

    const rows = hasCreated
      ? lastTs > 0 && lastRowId
        ? src
            .prepare(
              `SELECT ${sel} FROM ai_usage_record
                WHERE (created_at > ?) OR (created_at = ? AND id > ?)
                ORDER BY created_at ASC, id ASC LIMIT ?`,
            )
            .all(lastTs, lastTs, lastRowId, maxRows)
        : src
            .prepare(
              `SELECT ${sel} FROM ai_usage_record WHERE created_at > ? ORDER BY created_at ASC, id ASC LIMIT ?`,
            )
            .all(lastTs, maxRows)
      : src.prepare(`SELECT ${sel} FROM ai_usage_record ORDER BY id ASC LIMIT ?`).all(maxRows);

    let maxTs = lastTs;
    let maxId = lastRowId;
    for (const r of rows) {
      const ca = num(r.created_at);
      if (ca > maxTs || (ca === maxTs && String(r.id || '') > maxId)) {
        maxTs = ca;
        maxId = String(r.id || '');
      }
      const cacheRead = num(r.cache_read_tokens);
      const cacheWrite = num(r.cache_write_tokens);
      const inTok =
        r.no_cache_tokens !== null && r.no_cache_tokens !== undefined
          ? num(r.no_cache_tokens)
          : Math.max(0, num(r.input_tokens) - cacheRead);
      const reasoning = num(r.reasoning_tokens);
      const rawOut = num(r.output_tokens);
      const outTok = reasoning > 0 && rawOut >= reasoning ? rawOut - reasoning : rawOut;
      if (inTok + outTok + cacheRead + cacheWrite + reasoning <= 0) continue;

      const rawModel = r.model_id || r.model_name || 'unknown';
      const { model_id, effort } = resolveModel(rawModel, known);
      const created = toIso(r.created_at);
      const latency_ms = numOrNull(r.time_completion_ms);
      const ttft_ms = sanitizeTtftMs(r.time_first_token_ms, latency_ms);
      const thinkingRaw = numOrNull(r.time_thinking_ms);
      const reasoning_duration_ms = thinkingRaw !== null && thinkingRaw > 0 ? Math.round(thinkingRaw) : null;

      let ttfr_ms = null;
      let ttfa_ms = null;
      if (reasoning_duration_ms !== null && reasoning_duration_ms > 0 && ttft_ms !== null && ttft_ms > 0) {
        if (ttft_ms >= reasoning_duration_ms) {
          ttfr_ms = Math.max(10, Math.round(ttft_ms - reasoning_duration_ms));
          ttfa_ms = ttft_ms;
        } else {
          ttfr_ms = ttft_ms;
          const rawTtfa = ttft_ms + reasoning_duration_ms;
          ttfa_ms = latency_ms !== null && latency_ms > 0 ? Math.min(Math.round(latency_ms), rawTtfa) : rawTtfa;
        }
      }

      const decodeStart = ttfr_ms !== null ? ttfr_ms : ttft_ms;
      const decodeMs =
        latency_ms !== null && latency_ms >= 250
          ? decodeStart !== null && latency_ms > decodeStart
            ? latency_ms - decodeStart
            : latency_ms
          : 0;
      const speed = computeSpeedMetrics(outTok + reasoning, latency_ms ?? 0, {
        decodeMs,
        minMs: 250,
        minTokens: 8,
        maxTps: 800,
        measured: true,
      });
      const providerLabel = r.provider_name || r.provider_id || 'cherry-studio';
      const sessionId = r.source_id ? `cherry:${r.source_id}` : null;
      const title = (r.source_id && titles.get(r.source_id)) || r.source_name || null;
      const costUsd = !r.cost_currency || String(r.cost_currency).toUpperCase() === 'USD' ? numOrNull(r.cost) : null;

      res.events.push({
        dedup_key: `cherry:${r.id}`,
        dedup_sig: makeDedupSig('cherry-studio', created, model_id, inTok, outTok, cacheRead),
        source_tool: 'cherry-studio',
        created_at: created,
        completed_at: created && latency_ms ? new Date(Date.parse(created) + latency_ms).toISOString() : null,
        session_id: sessionId,
        account_id: `cherry-studio:${String(providerLabel).toLowerCase().replace(/[^a-z0-9._-]+/g, '-')}`,
        account_label: `Cherry Studio (${providerLabel})`,
        model_id,
        raw_model: rawModel,
        provider: String(providerLabel).toLowerCase(),
        endpoint_mode: 'unknown',
        endpoint: null,
        input_tokens: inTok,
        output_tokens: outTok,
        cache_read_tokens: cacheRead,
        cache_write_tokens: cacheWrite,
        reasoning_tokens: reasoning,
        context_tokens: inTok + cacheRead + cacheWrite,
        context_window: ctx.get(model_id) ?? null,
        window_source: 'model_seed',
        ttft_ms,
        ttfr_ms,
        ttfa_ms,
        reasoning_duration_ms,
        tpot_ms: speed.tpot_ms,
        tok_per_sec: speed.tok_per_sec,
        speed_confidence: speed.speed_confidence,
        latency_ms,
        is_probe: 0,
        reported_cost_usd: costUsd,
        status: 'ok',
        era: mkEra(created, milestoneMs),
        workspace: null,
        title,
        effort: effort || null,
        meta_json: JSON.stringify({
          record_kind: r.record_kind || undefined,
          modality: r.modality || undefined,
          source_type: r.source_type || undefined,
          time_thinking_ms: reasoning_duration_ms ?? undefined,
          speed_confidence: speed.speed_confidence,
        }),
      });
    }

    if (rows.length) {
      res.cursorUpdates.push({
        key: ckey,
        last_id: String(maxTs),
        line_no: rows.length,
        extra: { lastRowId: maxId },
      });
    }
    res.counts['cherry-studio'] = res.events.length;
    res.notes.push(`cherry-studio: +${res.events.length} usage records`);
  } catch (err) {
    res.errors.push(`cherry-studio: ${err.message}`);
  } finally {
    try {
      src.close();
    } catch (err) {
      debugLog(err, 'cherry-studio:close');
    }
  }
  return res;
}

/* ================================================================== */
/* 2. Cursor (globalStorage/state.vscdb — non-secret metadata only)    */
/* ================================================================== */
export function findCursorStateDb(dirs) {
  for (const d of dirs || []) {
    if (!d) continue;
    if (d.endsWith('.vscdb') || d.endsWith('.sqlite')) {
      if (exists(d)) return d;
      continue;
    }
    const candidates = [
      path.join(d, 'User', 'globalStorage', 'state.vscdb'),
      path.join(d, 'globalStorage', 'state.vscdb'),
      path.join(d, 'state.vscdb'),
    ];
    for (const c of candidates) {
      if (exists(c)) return c;
    }
  }
  return null;
}

function decodeSqliteValue(val) {
  if (typeof val === 'string') return val;
  if (val instanceof Uint8Array) return Buffer.from(val).toString('utf8');
  return '';
}

export function collectCursor(db, opts = {}) {
  const res = emptyResult('cursor');
  const paths = resolveLocalPaths(opts.customPaths);
  const file = opts.cursorDb || findCursorStateDb(paths.cursorDirs);
  if (!file) {
    res.notes.push('cursor: state.vscdb not found');
    return res;
  }
  const src = openReadOnly(file);
  if (!src) {
    res.notes.push('cursor: could not open state.vscdb read-only');
    return res;
  }
  try {
    if (!hasTable(src, 'cursorDiskKV')) {
      res.notes.push('cursor: cursorDiskKV table not found');
      return res;
    }
    const known = knownModelSet(db);
    const ctx = ctxMap(db);
    const milestoneMs = milestoneOf(db, opts);
    const ckey = 'cursor:disk_kv';
    const cur = getCursor(db, ckey);
    const seenKeys = new Set(Array.isArray(cur.extra?.seenKeys) ? cur.extra.seenKeys : []);

    // Read composer metadata ONLY (never auth/token keys)
    const composerMeta = new Map();
    const composerRows = src
      .prepare("SELECT key, value FROM cursorDiskKV WHERE key LIKE 'composerData:%' LIMIT 5000")
      .all();

    for (const r of composerRows) {
      const obj = parseJsonSafe(decodeSqliteValue(r.value));
      if (!obj || typeof obj !== 'object') continue;
      const cid = obj.composerId || String(r.key).slice('composerData:'.length);
      composerMeta.set(cid, {
        createdAt: obj.createdAt,
        modelName: obj.modelConfig?.modelName || null,
        unifiedMode: obj.unifiedMode || null,
      });

      // Extract composer-level usageData map when populated (e.g. usageData: { [model]: { costInCents, amount } })
      if (obj.usageData && typeof obj.usageData === 'object') {
        for (const [modelKey, uVal] of Object.entries(obj.usageData)) {
          if (!uVal || typeof uVal !== 'object') continue;
          const inTok = num(uVal.inputTokens ?? uVal.promptTokens);
          const outTok = num(uVal.outputTokens ?? uVal.completionTokens);
          const cr = num(uVal.cacheReadTokens ?? uVal.cachedTokens);
          if (inTok + outTok + cr <= 0) continue;
          const dk = `cursor:usage:${cid}:${modelKey}:${inTok}:${outTok}`;
          if (seenKeys.has(dk)) continue;
          seenKeys.add(dk);
          const { model_id, effort } = resolveModel(modelKey, known);
          const created = toIso(obj.lastUpdatedAt ?? obj.createdAt) || new Date().toISOString();
          res.events.push({
            dedup_key: dk,
            dedup_sig: makeDedupSig('cursor', created, model_id, inTok, outTok, cr),
            source_tool: 'cursor',
            created_at: created,
            session_id: `cursor:${cid}`,
            account_id: 'cursor-default',
            account_label: 'Cursor',
            model_id,
            raw_model: modelKey,
            provider: model_id.startsWith('claude') ? 'anthropic' : model_id.startsWith('gpt') ? 'openai' : 'cursor',
            endpoint_mode: 'unknown',
            input_tokens: inTok,
            output_tokens: outTok,
            cache_read_tokens: cr,
            cache_write_tokens: num(uVal.cacheWriteTokens),
            reasoning_tokens: num(uVal.reasoningTokens),
            context_tokens: inTok + cr + num(uVal.cacheWriteTokens),
            context_window: ctx.get(model_id) ?? null,
            window_source: 'model_seed',
            ttft_ms: null,
            tpot_ms: null,
            tok_per_sec: null,
            speed_confidence: 'unavailable',
            latency_ms: null,
            is_probe: 0,
            reported_cost_usd: numOrNull(uVal.costInCents) !== null ? num(uVal.costInCents) / 100 : null,
            status: 'ok',
            era: mkEra(created, milestoneMs),
            effort: effort || null,
            meta_json: JSON.stringify({ unified_mode: obj.unifiedMode || undefined }),
          });
        }
      }
    }

    // Read bubbleId:* tokenCount/timingInfo rows (strictly numeric telemetry, NEVER text/codeBlocks)
    const bubbleRows = src
      .prepare("SELECT key, value FROM cursorDiskKV WHERE key LIKE 'bubbleId:%' LIMIT 50000")
      .all();

    for (const r of bubbleRows) {
      if (seenKeys.has(r.key)) continue;
      const raw = decodeSqliteValue(r.value);
      if (!raw.includes('tokenCount') && !raw.includes('inputTokens')) continue;
      const obj = parseJsonSafe(raw);
      if (!obj || typeof obj !== 'object') continue;
      const tc = obj.tokenCount || obj.usage || null;
      if (!tc || typeof tc !== 'object') continue;
      const inTok = num(tc.inputTokens ?? tc.promptTokens);
      const outTok = num(tc.outputTokens ?? tc.completionTokens);
      const cr = num(tc.cacheReadTokens ?? tc.cachedTokens);
      const cw = num(tc.cacheWriteTokens);
      if (inTok + outTok + cr + cw <= 0) continue;

      seenKeys.add(r.key);
      const parts = String(r.key).split(':');
      const cid = parts[1] || 'unknown';
      const bid = parts[2] || sha1(r.key);
      const cm = composerMeta.get(cid) || {};
      const rawModel = obj.modelInfo?.modelName || cm.modelName || 'unknown';
      const { model_id, effort } = resolveModel(rawModel, known);
      const created = toIso(obj.createdAt ?? obj.timingInfo?.clientStartTime ?? cm.createdAt) || new Date().toISOString();
      const startMs = numOrNull(obj.timingInfo?.clientStartTime);
      const endMs = numOrNull(obj.timingInfo?.clientEndTime);
      const latency_ms = startMs !== null && endMs !== null && endMs > startMs ? Math.round(endMs - startMs) : null;
      const speed = computeSpeedMetrics(outTok, latency_ms ?? 0, {
        minMs: 250,
        minTokens: 8,
        maxTps: 800,
        measured: false,
      });

      res.events.push({
        dedup_key: `cursor:bubble:${cid}:${bid}`,
        dedup_sig: makeDedupSig('cursor', created, model_id, inTok, outTok, cr),
        source_tool: 'cursor',
        created_at: created,
        completed_at: endMs ? toIso(endMs) : null,
        session_id: `cursor:${cid}`,
        account_id: 'cursor-default',
        account_label: 'Cursor',
        model_id,
        raw_model: rawModel,
        provider: model_id.startsWith('claude') ? 'anthropic' : model_id.startsWith('gpt') ? 'openai' : 'cursor',
        endpoint_mode: 'unknown',
        input_tokens: inTok,
        output_tokens: outTok,
        cache_read_tokens: cr,
        cache_write_tokens: cw,
        reasoning_tokens: num(tc.reasoningTokens),
        context_tokens: inTok + cr + cw,
        context_window: ctx.get(model_id) ?? null,
        window_source: 'model_seed',
        ttft_ms: null,
        tpot_ms: speed.tpot_ms,
        tok_per_sec: speed.tok_per_sec,
        speed_confidence: speed.speed_confidence,
        latency_ms,
        is_probe: 0,
        status: 'ok',
        era: mkEra(created, milestoneMs),
        effort: effort || null,
        meta_json: JSON.stringify({ unified_mode: cm.unifiedMode || undefined }),
      });
    }

    if (res.events.length) {
      res.cursorUpdates.push({
        key: ckey,
        last_id: String(seenKeys.size),
        line_no: res.events.length,
        extra: { seenKeys: [...seenKeys].slice(-50000) },
      });
    }
    res.counts.cursor = res.events.length;
    res.notes.push(`cursor: ${composerRows.length} composers, ${bubbleRows.length} bubbles, +${res.events.length} usage records`);
  } catch (err) {
    res.errors.push(`cursor: ${err.message}`);
  } finally {
    try {
      src.close();
    } catch (err) {
      debugLog(err, 'cursor:close');
    }
  }
  return res;
}

/* ================================================================== */
/* 3. GitHub Copilot CLI                                               */
/* ================================================================== */
export function findCopilotSessionDir(dirs) {
  for (const d of dirs || []) {
    if (!d) continue;
    const ss = path.basename(d).toLowerCase() === 'session-state' ? d : path.join(d, 'session-state');
    if (exists(ss)) return ss;
  }
  return null;
}

function parseSimpleYamlMeta(text) {
  const out = {};
  if (typeof text !== 'string' || !text) return out;
  for (const raw of text.split(/\r?\n/)) {
    const m = /^(id|cwd|summary|created_at|updated_at)\s*:\s*(.+)$/.exec(raw.trim());
    if (m) out[m[1]] = m[2].trim().replace(/^["']|["']$/g, '');
  }
  return out;
}

export function collectCopilotCli(db, opts = {}) {
  const res = emptyResult('copilot-cli');
  const paths = resolveLocalPaths(opts.customPaths);
  const root = opts.copilotSessionDir || findCopilotSessionDir(paths.copilotCliDirs);
  if (!root) {
    res.notes.push('copilot-cli: ~/.copilot/session-state not found');
    return res;
  }
  const known = knownModelSet(db);
  const ctx = ctxMap(db);
  const milestoneMs = milestoneOf(db, opts);
  // 0.4.0 used the resolved catalog ID in shutdown keys. Match those rows by
  // source identity, even if a new catalog now resolves the same raw name differently.
  const priorShutdown = db && hasTable(db, 'requests') ? db.prepare(`
    SELECT dedup_key FROM requests WHERE session_id = ? AND source_tool = 'copilot-cli'
      AND instr(dedup_key, ?) = 1 AND model_raw = ? LIMIT 1
  `) : null;
  let files = 0;
  let changed = 0;

  for (const file of walkFiles(root, (p, n) => n === 'events.jsonl', 3)) {
    try {
      files++;
      const sessDir = path.dirname(file);
      const sessFolderId = path.basename(sessDir);
      const key = `copilot:${sessFolderId}`;
      const cur = getCursor(db, key);
      const r = readJsonlIncremental(file, cur);
      if (!r || (!r.lines.length && !r.reset)) continue;
      changed++;

      const wsMeta = parseSimpleYamlMeta(safeReadText(path.join(sessDir, 'workspace.yaml'), 32768));
      const st = r.reset ? {} : { ...(cur.extra || {}) };
      if (!st.session_id) st.session_id = wsMeta.id || sessFolderId;
      if (!st.cwd && wsMeta.cwd) st.cwd = wsMeta.cwd;
      if (!st.title && wsMeta.summary) st.title = wsMeta.summary;

      for (const ln of r.lines) {
        if (!ln.text || !ln.text.trim()) continue;
        const o = parseJsonSafe(ln.text);
        if (!o || typeof o !== 'object') continue;
        const d = o.data && typeof o.data === 'object' ? o.data : {};
        const tsIso = toIso(o.timestamp || d.startTime);
        const tsMs = tsIso ? Date.parse(tsIso) : null;

        if (o.type === 'session.start') {
          st.session_id = d.sessionId || st.session_id;
          st.model = d.selectedModel || st.model || null;
          continue;
        }
        if (o.type === 'session.model_change') {
          st.model = d.newModel || st.model || null;
          continue;
        }
        if (o.type === 'assistant.turn_start') {
          if (tsMs) st.turnStartMs = tsMs;
          st.turnId = d.turnId || null;
          continue;
        }
        if (o.type === 'tool.execution_complete' && d.model) {
          st.model = d.model;
          continue;
        }

        // Explicit per-turn usage event (`assistant.usage` or any event carrying token fields)
        if (
          o.type === 'assistant.usage' ||
          d.usage ||
          d.inputTokens !== undefined ||
          d.outputTokens !== undefined
        ) {
          const u = d.usage && typeof d.usage === 'object' ? d.usage : d;
          const inTok = num(u.inputTokens ?? u.input_tokens ?? u.prompt_tokens);
          const outTok = num(u.outputTokens ?? u.output_tokens ?? u.completion_tokens);
          const cr = num(u.cacheReadTokens ?? u.cache_read_tokens);
          const cw = num(u.cacheWriteTokens ?? u.cache_write_tokens);
          const reasoning = num(u.reasoningTokens ?? u.reasoning_tokens);
          if (inTok + outTok + cr + cw + reasoning > 0) {
            const rawModel = d.model || st.model || 'unknown';
            const { model_id, effort } = resolveModel(rawModel, known);
            const latency_ms =
              numOrNull(d.duration ?? u.durationMs) ??
              (st.turnStartMs && tsMs && tsMs > st.turnStartMs && tsMs - st.turnStartMs <= 600000
                ? Math.round(tsMs - st.turnStartMs)
                : null);
            const speed = computeSpeedMetrics(outTok + reasoning, latency_ms ?? 0, {
              minMs: 250,
              minTokens: 8,
              maxTps: 800,
              measured: false,
            });
            res.events.push({
              dedup_key: `copilot:${st.session_id}:${o.id || ln.lineNo}`,
              dedup_sig: makeDedupSig('copilot-cli', tsIso, model_id, inTok, outTok, cr),
              source_tool: 'copilot-cli',
              created_at: tsIso,
              session_id: `copilot:${st.session_id}`,
              account_id: 'copilot-cli-default',
              account_label: 'GitHub Copilot CLI',
              model_id,
              raw_model: rawModel,
              provider: 'github-copilot',
              endpoint_mode: 'unknown',
              input_tokens: inTok,
              output_tokens: outTok,
              cache_read_tokens: cr,
              cache_write_tokens: cw,
              reasoning_tokens: reasoning,
              context_tokens: inTok + cr + cw,
              context_window: ctx.get(model_id) ?? null,
              window_source: 'model_seed',
              ttft_ms: null,
              tpot_ms: speed.tpot_ms,
              tok_per_sec: speed.tok_per_sec,
              speed_confidence: speed.speed_confidence,
              latency_ms,
              is_probe: 0,
              reported_cost_usd: numOrNull(d.cost ?? u.cost),
              status: 'ok',
              era: mkEra(tsIso, milestoneMs),
              workspace: st.cwd || null,
              title: st.title || null,
              effort: effort || null,
              meta_json: JSON.stringify({ event_type: o.type, turn_id: st.turnId || undefined }),
            });
          }
          continue;
        }

        // Session shutdown aggregate modelMetrics fallback (emits delta if per-turn usage wasn't present)
        if (o.type === 'session.shutdown' && d.modelMetrics && typeof d.modelMetrics === 'object') {
          for (const [rawModel, mObj] of Object.entries(d.modelMetrics)) {
            const u = mObj?.usage;
            if (!u || typeof u !== 'object') continue;
            const inTok = num(u.inputTokens ?? u.input_tokens);
            const outTok = num(u.outputTokens ?? u.output_tokens);
            const cr = num(u.cacheReadTokens ?? u.cache_read_tokens);
            const cw = num(u.cacheWriteTokens ?? u.cache_write_tokens);
            if (inTok + outTok + cr + cw <= 0) continue;
            const { model_id, effort } = resolveModel(rawModel, known);
            const sessionId = `copilot:${st.session_id}`;
            const prefix = `${sessionId}:shutdown:${ln.lineNo}:`;
            const prior = priorShutdown?.get(sessionId, prefix, rawModel.trim());
            res.events.push({
              dedup_key: prior?.dedup_key ?? `${prefix}raw:${rawModel}`,
              dedup_sig: makeDedupSig('copilot-cli', tsIso, model_id, inTok, outTok, cr),
              source_tool: 'copilot-cli',
              created_at: tsIso,
              session_id: `copilot:${st.session_id}`,
              account_id: 'copilot-cli-default',
              account_label: 'GitHub Copilot CLI',
              model_id,
              raw_model: rawModel,
              provider: 'github-copilot',
              endpoint_mode: 'unknown',
              input_tokens: inTok,
              output_tokens: outTok,
              cache_read_tokens: cr,
              cache_write_tokens: cw,
              reasoning_tokens: 0,
              context_tokens: inTok + cr + cw,
              context_window: ctx.get(model_id) ?? null,
              window_source: 'model_seed',
              ttft_ms: null,
              tpot_ms: null,
              tok_per_sec: null,
              speed_confidence: 'unavailable',
              latency_ms: numOrNull(mObj?.requests?.durationMs ?? d.totalApiDurationMs),
              is_probe: 0,
              reported_cost_usd: numOrNull(mObj?.requests?.cost),
              status: 'ok',
              era: mkEra(tsIso, milestoneMs),
              workspace: st.cwd || null,
              title: st.title || null,
              effort: effort || null,
              meta_json: JSON.stringify({ event_type: 'session.shutdown' }),
            });
          }
        }
      }

      res.cursorUpdates.push({
        key,
        byte_offset: r.newOffset,
        line_no: r.newLineNo,
        mtime_ms: Math.round(r.mtimeMs),
        size: r.size,
        extra: st,
      });
    } catch (err) {
      res.errors.push(`copilot-cli[${path.basename(path.dirname(file))}]: ${err.message}`);
    }
  }
  res.counts['copilot-cli'] = res.events.length;
  res.notes.push(`copilot-cli: ${files} session files, ${changed} changed, +${res.events.length} usage events`);
  return res;
}

/* ================================================================== */
/* 4. SillyTavern (strictly numeric/model metadata; ZERO chat prose!)  */
/* ================================================================== */
export function findSillyTavernRoots(dirs) {
  const roots = [];
  for (const d of dirs || []) {
    if (!d || !exists(d)) continue;
    const dataSub = path.join(d, 'data');
    if (exists(dataSub)) roots.push(dataSub);
    else roots.push(d);
  }
  return [...new Set(roots)];
}

export function collectSillyTavern(db, opts = {}) {
  const res = emptyResult('sillytavern');
  const paths = resolveLocalPaths(opts.customPaths);
  const roots = opts.sillytavernDir
    ? findSillyTavernRoots([opts.sillytavernDir])
    : findSillyTavernRoots(paths.sillytavernDirs);
  if (!roots.length) {
    res.notes.push('sillytavern: data dir not found');
    return res;
  }
  const known = knownModelSet(db);
  const ctx = ctxMap(db);
  const milestoneMs = milestoneOf(db, opts);
  let files = 0;
  let changed = 0;
  let dupesSkipped = 0;
  const seenSigs = new Set();

  // Seed cross-run branch/checkpoint dedup signatures from DB when available
  if (db) {
    try {
      const reqCols = tableColumns(db, 'requests');
      if (reqCols.includes('dedup_sig')) {
        const existing = db
          .prepare(
            "SELECT dedup_sig, created_at, model_id, input_tokens, output_tokens, cache_read_tokens, latency_ms FROM requests WHERE source_tool = 'sillytavern' AND merged_into_id IS NULL LIMIT 250000",
          )
          .all();
        for (const er of existing) {
          if (er.dedup_sig) seenSigs.add(er.dedup_sig);
          const normSig = makeDedupSig(
            'sillytavern',
            er.created_at,
            er.model_id,
            num(er.input_tokens),
            num(er.output_tokens),
            num(er.cache_read_tokens),
            er.latency_ms !== null && er.latency_ms !== undefined ? Math.round(num(er.latency_ms)) : 0,
          );
          seenSigs.add(normSig);
        }
      }
    } catch (err) {
      debugLog(err, 'collectSillyTavern:seedDedupSig');
    }
  }

  for (const root of roots) {
    // Only walk chats/**/*.jsonl; never touch secrets.json or settings
    // Sort earliest mtime first so original chat branches take precedence over later checkpoints
    const jsonlFiles = walkFiles(
      root,
      (fullPath, name) => name.endsWith('.jsonl') && /[\\/]chats[\\/]/i.test(fullPath),
      5,
    )
      .map((file) => ({ file, mtimeMs: statSafe(file)?.mtimeMs || 0 }))
      .sort((a, b) => a.mtimeMs - b.mtimeMs || a.file.localeCompare(b.file))
      .map((x) => x.file);

    for (const file of jsonlFiles) {
      if (isBlockedPath(file)) continue;
      try {
        files++;
        const rel = path.relative(root, file);
        const fileHash = sha1(rel).slice(0, 12);
        const key = `st:${fileHash}`;
        const cur = getCursor(db, key);
        const r = readJsonlIncremental(file, cur);
        if (!r || (!r.lines.length && !r.reset)) continue;
        changed++;
        const st = r.reset ? {} : { ...(cur.extra || {}) };

        for (const ln of r.lines) {
          if (!ln.text || !ln.text.trim()) continue;
          const o = parseJsonSafe(ln.text);
          if (!o || typeof o !== 'object') continue;
          // Line 1 chat metadata header
          if (o.chat_metadata && !o.extra && o.is_user === undefined) {
            st.character_name = typeof o.character_name === 'string' ? o.character_name : st.character_name;
            continue;
          }
          // Skip user/system rows; NEVER read or store o.mes prose!
          if (o.is_user === true || o.is_system === true) continue;
          const ex = o.extra && typeof o.extra === 'object' ? o.extra : {};
          const outTok = num(ex.completion_tokens ?? ex.token_count);
          const inTok = num(ex.prompt_tokens);
          const cr = num(ex.cache_read_tokens);
          if (inTok + outTok + cr <= 0) continue;

          const rawModel = ex.model || o.model || 'unknown';
          const apiName = typeof ex.api === 'string' && ex.api.trim() ? ex.api.trim().toLowerCase() : 'sillytavern';
          const { model_id, effort } = resolveModel(rawModel, known);
          const genStart = toIso(o.gen_started ?? ex.gen_started);
          const genEnd = toIso(o.gen_finished ?? ex.gen_finished);
          const created = genStart || toIso(o.send_date) || genEnd || new Date().toISOString();
          const startMs = genStart ? Date.parse(genStart) : null;
          const endMs = genEnd ? Date.parse(genEnd) : null;
          const latency_ms =
            startMs !== null && endMs !== null && endMs > startMs && endMs - startMs <= 600000
              ? Math.round(endMs - startMs)
              : null;

          const dedup_sig = makeDedupSig('sillytavern', created, model_id, inTok, outTok, cr, latency_ms ?? 0);
          if (seenSigs.has(dedup_sig)) {
            dupesSkipped++;
            continue;
          }
          seenSigs.add(dedup_sig);

          const speed = computeSpeedMetrics(outTok, latency_ms ?? 0, {
            minMs: 250,
            minTokens: 8,
            maxTps: 800,
            measured: false,
          });
          const charLabel = typeof o.name === 'string' && o.name.trim() ? o.name.trim() : st.character_name || null;

          res.events.push({
            dedup_key: `st:${fileHash}:${ln.lineNo}`,
            dedup_sig,
            source_tool: 'sillytavern',
            created_at: created,
            completed_at: genEnd,
            session_id: `st:${fileHash}`,
            account_id: `sillytavern:${apiName}`,
            account_label: `SillyTavern (${apiName})`,
            model_id,
            raw_model: rawModel,
            provider: apiName,
            endpoint_mode: 'chat_completions',
            input_tokens: inTok,
            output_tokens: outTok,
            cache_read_tokens: cr,
            cache_write_tokens: 0,
            reasoning_tokens: 0,
            context_tokens: inTok + cr,
            context_window: ctx.get(model_id) ?? null,
            window_source: 'model_seed',
            ttft_ms: null,
            tpot_ms: speed.tpot_ms,
            tok_per_sec: speed.tok_per_sec,
            speed_confidence: speed.speed_confidence,
            latency_ms,
            is_probe: 0,
            status: 'ok',
            era: mkEra(created, milestoneMs),
            title: charLabel,
            effort: effort || null,
            meta_json: JSON.stringify({
              api: apiName,
              speed_confidence: speed.speed_confidence,
            }),
          });
        }

        res.cursorUpdates.push({
          key,
          byte_offset: r.newOffset,
          line_no: r.newLineNo,
          mtime_ms: Math.round(r.mtimeMs),
          size: r.size,
          extra: st,
        });
      } catch (err) {
        res.errors.push(`sillytavern[${path.basename(file)}]: ${err.message}`);
      }
    }
  }
  res.counts.sillytavern = res.events.length;
  res.counts.sillytavern_dupes_skipped = dupesSkipped;
  res.notes.push(
    `sillytavern: ${files} chat files, ${changed} changed, +${res.events.length} telemetry events, ${dupesSkipped} branch/checkpoint dupes skipped`,
  );
  return res;
}

/* ================================================================== */
/* 5. Hermes Agent (state.db session_model_usage + sessions/*.jsonl)   */
/* ================================================================== */
export function findHermesRoots(dirs) {
  return [...new Set((dirs || []).filter((d) => d && exists(d)))];
}

export function collectHermes(db, opts = {}) {
  const res = emptyResult('hermes');
  const paths = resolveLocalPaths(opts.customPaths);
  const roots = opts.hermesDir ? findHermesRoots([opts.hermesDir]) : findHermesRoots(paths.hermesDirs);
  if (!roots.length) {
    res.notes.push('hermes: data dir not found');
    return res;
  }
  const known = knownModelSet(db);
  const ctx = ctxMap(db);
  const milestoneMs = milestoneOf(db, opts);

  for (const root of roots) {
    // 5a. Locate state.db (root + profiles/*/state.db)
    const dbFiles = [];
    const rootDb = path.join(root, 'state.db');
    if (exists(rootDb)) dbFiles.push(rootDb);
    const profilesDir = path.join(root, 'profiles');
    if (exists(profilesDir)) {
      try {
        for (const e of fs.readdirSync(profilesDir, { withFileTypes: true })) {
          if (!e.isDirectory()) continue;
          const pDb = path.join(profilesDir, e.name, 'state.db');
          if (exists(pDb)) dbFiles.push(pDb);
        }
      } catch (err) {
        debugLog(err, 'hermes:profiles');
      }
    }

    for (const dbFile of dbFiles) {
      const src = openReadOnly(dbFile);
      if (!src) continue;
      try {
        const dbTag = sha1(dbFile).slice(0, 10);
        // Prefer session_model_usage cumulative bucket table (delta-tracked via cursor)
        if (hasTable(src, 'session_model_usage')) {
          const cols = tableColumns(src, 'session_model_usage');
          const want = [
            'session_id', 'model', 'billing_provider', 'billing_mode', 'task',
            'api_call_count', 'input_tokens', 'output_tokens', 'cache_read_tokens',
            'cache_write_tokens', 'reasoning_tokens', 'estimated_cost_usd',
            'actual_cost_usd', 'first_seen', 'last_seen',
          ];
          const sel = want.filter((c) => cols.includes(c)).join(', ');
          if (sel) {
            const ckey = `hermes:smu:${dbTag}`;
            const cur = getCursor(db, ckey);
            const prevBuckets = cur.extra?.buckets && typeof cur.extra.buckets === 'object' ? { ...cur.extra.buckets } : {};
            const rows = src.prepare(`SELECT ${sel} FROM session_model_usage LIMIT 100000`).all();
            let bucketsChanged = false;
            for (const r of rows) {
              const bKey = `${r.session_id || ''}|${r.model || ''}|${r.billing_provider || ''}|${r.task || ''}`;
              const prev = prevBuckets[bKey] || { in: 0, out: 0, cr: 0, cw: 0, reas: 0, calls: 0, cost: 0 };
              const totIn = num(r.input_tokens);
              const totReas = num(r.reasoning_tokens);
              const rawTotOut = num(r.output_tokens);
              const totOut = totReas > 0 && rawTotOut >= totReas ? rawTotOut - totReas : rawTotOut;
              const totCr = num(r.cache_read_tokens);
              const totCw = num(r.cache_write_tokens);
              const totCalls = num(r.api_call_count, 1);
              const totCost = numOrNull(r.actual_cost_usd ?? r.estimated_cost_usd);

              const dIn = Math.max(0, totIn - num(prev.in));
              const dOut = Math.max(0, totOut - num(prev.out));
              const dCr = Math.max(0, totCr - num(prev.cr));
              const dCw = Math.max(0, totCw - num(prev.cw));
              const dReas = Math.max(0, totReas - num(prev.reas));
              const dCost = totCost !== null ? Math.max(0, Math.round((totCost - num(prev.cost)) * 1e6) / 1e6) : null;
              if (dIn + dOut + dCr + dCw + dReas <= 0) continue;

              bucketsChanged = true;
              prevBuckets[bKey] = {
                in: totIn,
                out: totOut,
                cr: totCr,
                cw: totCw,
                reas: totReas,
                calls: totCalls,
                cost: totCost !== null ? totCost : num(prev.cost),
              };
              const rawModel = r.model || 'unknown';
              const { model_id, effort } = resolveModel(rawModel, known);
              const created = toIso(r.last_seen ?? r.first_seen) || new Date().toISOString();
              const provider = r.billing_provider || 'hermes';
              res.events.push({
                dedup_key: `hermes:${dbTag}:${sha1(bKey).slice(0, 12)}:${totCalls}:${totIn + totOut}`,
                dedup_sig: makeDedupSig('hermes', created, model_id, dIn, dOut, dCr),
                source_tool: 'hermes',
                created_at: created,
                session_id: r.session_id ? `hermes:${r.session_id}` : null,
                account_id: `hermes:${provider}`,
                account_label: `Hermes (${provider})`,
                model_id,
                raw_model: rawModel,
                provider,
                endpoint_mode: 'unknown',
                input_tokens: dIn,
                output_tokens: dOut,
                cache_read_tokens: dCr,
                cache_write_tokens: dCw,
                reasoning_tokens: dReas,
                context_tokens: dIn + dCr + dCw,
                context_window: ctx.get(model_id) ?? null,
                window_source: 'model_seed',
                ttft_ms: null,
                tpot_ms: null,
                tok_per_sec: null,
                speed_confidence: 'unavailable',
                latency_ms: null,
                is_probe: 0,
                reported_cost_usd: dCost,
                status: 'ok',
                era: mkEra(created, milestoneMs),
                effort: effort || null,
                meta_json: JSON.stringify({
                  task: r.task || undefined,
                  billing_mode: r.billing_mode || undefined,
                  api_call_count: totCalls,
                }),
              });
            }
            if (bucketsChanged) {
              res.cursorUpdates.push({
                key: ckey,
                last_id: String(Object.keys(prevBuckets).length),
                line_no: rows.length,
                extra: { buckets: prevBuckets },
              });
            }
          }
        }
      } catch (err) {
        res.errors.push(`hermes[${path.basename(dbFile)}]: ${err.message}`);
      } finally {
        try {
          src.close();
        } catch (err) {
          debugLog(err, 'hermes:close');
        }
      }
    }

    // 5b. Fallback/legacy JSONL transcripts in <root>/sessions/*.jsonl (token metadata only)
    const sessDir = path.join(root, 'sessions');
    if (exists(sessDir)) {
      for (const file of walkFiles(sessDir, (p, n) => n.endsWith('.jsonl'), 3)) {
        if (isBlockedPath(file)) continue;
        try {
          const rel = path.relative(sessDir, file);
          const fHash = sha1(rel).slice(0, 12);
          const key = `hermes:jsonl:${fHash}`;
          const cur = getCursor(db, key);
          const r = readJsonlIncremental(file, cur);
          if (!r || (!r.lines.length && !r.reset)) continue;
          for (const ln of r.lines) {
            if (!ln.text || !ln.text.includes('token')) continue;
            const o = parseJsonSafe(ln.text);
            if (!o || typeof o !== 'object') continue;
            const u = o.usage && typeof o.usage === 'object' ? o.usage : o;
            const rawIn = num(u.input_tokens ?? u.prompt_tokens);
            const cr = num(u.cache_read_tokens ?? u.cached_tokens);
            const cw = num(u.cache_write_tokens);
            const reas = num(u.reasoning_tokens);
            const rawOut = num(u.output_tokens ?? u.completion_tokens);
            const inTok = u.prompt_tokens !== undefined && cr > 0 && rawIn >= cr ? rawIn - cr : rawIn;
            const outTok = reas > 0 && rawOut >= reas ? rawOut - reas : rawOut;
            if (inTok + outTok + cr + cw + reas <= 0) continue;
            const rawModel = o.model || 'unknown';
            const { model_id, effort } = resolveModel(rawModel, known);
            const created = toIso(o.timestamp ?? o.created_at) || new Date().toISOString();
            res.events.push({
              dedup_key: `hermes:jl:${fHash}:${ln.lineNo}`,
              dedup_sig: makeDedupSig('hermes', created, model_id, inTok, outTok, cr),
              source_tool: 'hermes',
              created_at: created,
              session_id: `hermes:${path.basename(file, '.jsonl')}`,
              account_id: 'hermes-default',
              account_label: 'Hermes Agent',
              model_id,
              raw_model: rawModel,
              provider: o.provider || 'hermes',
              endpoint_mode: 'unknown',
              input_tokens: inTok,
              output_tokens: outTok,
              cache_read_tokens: cr,
              cache_write_tokens: cw,
              reasoning_tokens: reas,
              context_tokens: inTok + cr + cw,
              context_window: ctx.get(model_id) ?? null,
              window_source: 'model_seed',
              ttft_ms: null,
              tpot_ms: null,
              tok_per_sec: null,
              speed_confidence: 'unavailable',
              latency_ms: numOrNull(o.latency_ms ?? o.duration_ms),
              is_probe: 0,
              status: 'ok',
              era: mkEra(created, milestoneMs),
              effort: effort || null,
              meta_json: JSON.stringify({ schema: 'jsonl' }),
            });
          }
          res.cursorUpdates.push({
            key,
            byte_offset: r.newOffset,
            line_no: r.newLineNo,
            mtime_ms: Math.round(r.mtimeMs),
            size: r.size,
          });
        } catch (err) {
          res.errors.push(`hermes[${path.basename(file)}]: ${err.message}`);
        }
      }
    }
  }
  res.counts.hermes = res.events.length;
  res.notes.push(`hermes: +${res.events.length} usage events`);
  return res;
}

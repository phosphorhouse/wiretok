/**
 * OmniRoute collector — strictly read-only (`{ readOnly: true }`), incremental.
 *
 * Reads ~/.omniroute/storage.sqlite:
 *   - provider_connections : ONLY id, provider, auth_type, name, email, display_name, "group"
 *                            (NEVER access_token / refresh_token / api_key / id_token / provider_specific_data)
 *   - usage_history        : incremental by autoincrement id (tokens, latency_ms, ttft_ms, provider_cost_usd, endpoint, ...)
 *   - call_logs            : incremental by timestamp (duration, tokens_compressed, combo_name, ...); joined to usage_history
 *   - provider_quota_state / quota_snapshots : -> quota rows for wiretok quota_snapshots
 */
import {
  computeSpeedMetrics,
  contextWindows,
  debugLog,
  emptyResult,
  endpointModeFromId,
  exists,
  getCursor,
  getMeta,
  hasTable,
  knownModelSet,
  makeDedupSig,
  num,
  numOrNull,
  openReadOnly,
  parseJsonSafe,
  resolveLocalPaths,
  resolveModel,
  sanitizeTtftMs,
  sha1,
  tableColumns,
  toIso,
} from './util.mjs';

/** The only provider_connections columns this module will ever select. */
export const SAFE_CONNECTION_COLUMNS = ['id', 'provider', 'auth_type', 'name', 'email', 'display_name', 'group', 'priority', 'global_priority', 'is_active'];

const MATCH_WINDOW_MS = 2500;
const LOOPBACK_IPV4 = ['127', '0', '0', '1'].join('.');
const DEFAULT_OMNIROUTE_PORT = 20128;

function selectCols(have, wanted, alias = '') {
  return wanted
    .filter((c) => have.includes(c))
    .map((c) => `${alias}${c === 'group' ? '"group"' : c}`)
    .join(', ');
}

export function loadConnections(db) {
  const map = new Map();
  if (!hasTable(db, 'provider_connections')) return map;
  const have = tableColumns(db, 'provider_connections');
  const sel = selectCols(have, SAFE_CONNECTION_COLUMNS);
  if (!sel.includes('id')) return map;
  for (const r of db.prepare(`SELECT ${sel} FROM provider_connections LIMIT 50000`).all()) {
    map.set(r.id, {
      id: r.id,
      provider: r.provider || null,
      auth_type: r.auth_type || null,
      name: r.name || null,
      email: r.email || null,
      display_name: r.display_name || null,
      group: r.group || null,
      priority: numOrNull(r.priority),
      global_priority: numOrNull(r.global_priority),
      is_active: r.is_active !== undefined ? !!r.is_active : true,
    });
  }
  return map;
}

function accountFor(conn, fallbackLabel, connectionId) {
  if (conn) return conn.email || conn.display_name || conn.name || `${conn.provider || 'omniroute'}:${conn.id}`;
  return fallbackLabel || (connectionId ? `omniroute:${connectionId}` : 'omniroute');
}

function modeFromEndpoint(ep, pth) {
  const s = `${ep || ''} ${pth || ''}`.toLowerCase();
  if (s.includes('/responses')) return 'responses';
  if (s.includes('/messages')) return 'messages';
  if (s.includes('chat/completions') || s.includes('completions')) return 'chat_completions';
  if (s.includes('generatecontent') || s.includes('gemini')) return 'gemini';
  return 'unknown';
}

function isOmnirouteProbe(rawModel, modelId, inTok, outTok, cacheRead, cacheWrite, reasoning, cl, endpoint) {
  const raw = String(rawModel || '').toLowerCase();
  const mid = String(modelId || '').toLowerCase();
  if (
    mid === 'connection-test' ||
    mid === 'model-sync' ||
    /connection[-_]?test|model[-_]?sync|health[-_]?check|^ping$/i.test(raw)
  ) {
    return 1;
  }
  if (inTok + outTok + cacheRead + cacheWrite + reasoning <= 0) return 1;
  const rt = String(cl?.request_type || '').toLowerCase();
  const ep = String(endpoint || '').toLowerCase();
  const sf = String(cl?.source_format || '').toLowerCase();
  const tf = String(cl?.target_format || '').toLowerCase();
  if (
    rt === 'health_check' ||
    rt === 'connection_test' ||
    sf === 'test' ||
    tf === 'test' ||
    ep.startsWith('/api/providers/') ||
    ep.includes('/health') ||
    ep.includes('/ping')
  ) {
    return 1;
  }
  return 0;
}

function inferPlanFromGroupOrLabel(text) {
  const s = String(text || '').toLowerCase();
  if (!s) return null;
  if (/\bteam\b|business/.test(s)) return 'team';
  if (/\bpro\b/.test(s)) return 'pro';
  if (/\bplus\b/.test(s)) return 'plus';
  if (/\bultra\b/.test(s)) return 'ultra';
  if (/\bfree\b/.test(s)) return 'free';
  return null;
}

/**
 * Optional read-only live usage probe against local OmniRoute API (strictly loopback, 1500ms timeout).
 * Never reads or returns tokens, cookies, or credentials.
 */
export async function fetchOmnirouteLiveUsage(opts = {}) {
  const host = String(opts.omnirouteHost || process.env.WIRETOK_OMNIROUTE_HOST || LOOPBACK_IPV4).trim();
  if (host !== LOOPBACK_IPV4 && host !== '::1') return null;
  const port = Number(opts.omniroutePort || process.env.WIRETOK_OMNIROUTE_PORT || DEFAULT_OMNIROUTE_PORT);
  if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
  const timeoutMs = Number.isFinite(opts.timeoutMs) ? Math.min(5000, Math.max(200, opts.timeoutMs)) : 1500;
  try {
    const url = new URL('/api/usage', `http://${host}:${port}`);
    const resp = await fetch(url, {
      method: 'GET',
      headers: { Accept: 'application/json' },
      redirect: 'error',
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!resp.ok) return null;
    const text = await resp.text();
    const data = parseJsonSafe(text);
    if (!data || typeof data !== 'object') return null;
    return data;
  } catch (err) {
    debugLog(err, 'fetchOmnirouteLiveUsage');
    return null;
  }
}

/**
 * @param {import('node:sqlite').DatabaseSync|null} db wiretok DB (cursors / milestone)
 * @param {{milestoneAt?:string, dbPath?:string, settleMs?:number, maxRows?:number, customPaths?:object}} [opts]
 */
export function collectOmniroute(db, opts = {}) {
  const res = emptyResult('omniroute');
  const paths = resolveLocalPaths(opts.customPaths);
  const file = opts.dbPath || paths.omnirouteDb;
  if (!exists(file)) {
    res.notes.push('omniroute: storage.sqlite not found');
    return res;
  }
  const src = openReadOnly(file);
  if (!src) {
    res.errors.push('omniroute: could not open storage.sqlite read-only');
    return res;
  }
  try {
    const milestoneIso = opts.milestoneAt || getMeta(db, 'milestone_at') || null;
    const milestoneMs = milestoneIso ? Date.parse(milestoneIso) : null;
    const known = knownModelSet(db);
    const ctxWindow = contextWindows(db);
    const settleMs = opts.settleMs ?? 3000;
    const maxRows = opts.maxRows ?? 200000;
    const cutoffIso = new Date(Date.now() - settleMs).toISOString();

    const conns = loadConnections(src);

    const ucols = hasTable(src, 'usage_history') ? tableColumns(src, 'usage_history') : [];
    const ccols = hasTable(src, 'call_logs') ? tableColumns(src, 'call_logs') : [];

    const uKey = 'omr:usage_history';
    const cKey = 'omr:call_logs';
    const uCur = getCursor(db, uKey);
    const cCur = getCursor(db, cKey);

    /* ---------------- usage_history rows (bounded by cutoffIso so call_logs stays aligned) ---------------- */
    const usage = [];
    if (ucols.length) {
      const want = [
        'id', 'provider', 'model', 'connection_id', 'account_key', 'account_label', 'api_key_name',
        'tokens_input', 'tokens_output', 'tokens_cache_read', 'tokens_cache_creation', 'tokens_reasoning',
        'service_tier', 'status', 'success', 'latency_ms', 'ttft_ms', 'error_code', 'timestamp',
        'combo_strategy', 'endpoint', 'provider_credits', 'provider_cost_usd', 'cost', 'billed_cost_usd',
      ];
      const sel = want.filter((c) => ucols.includes(c)).join(', ');
      const hasTs = ucols.includes('timestamp');
      const sql = hasTs
        ? `SELECT ${sel} FROM usage_history WHERE id > ? AND (timestamp IS NULL OR timestamp <= ?) ORDER BY id ASC LIMIT ?`
        : `SELECT ${sel} FROM usage_history WHERE id > ? ORDER BY id ASC LIMIT ?`;
      const rows = hasTs
        ? src.prepare(sql).all(num(uCur.last_id, 0), cutoffIso, maxRows)
        : src.prepare(sql).all(num(uCur.last_id, 0), maxRows);
      for (const r of rows) usage.push(r);
    }

    /* ---------------- call_logs rows ---------------- */
    const calls = [];
    const lookbackCalls = [];
    const callWant = [
      'id', 'timestamp', 'method', 'path', 'status', 'model', 'requested_model', 'provider', 'account',
      'connection_id', 'duration', 'tokens_in', 'tokens_out', 'tokens_cache_read', 'tokens_cache_creation',
      'tokens_reasoning', 'tokens_compressed', 'cache_source', 'request_type', 'source_format', 'target_format',
      'api_key_name', 'combo_name', 'correlation_id', 'ttft_ms', 'session_tag', 'client_session_id',
      'queue_wait_ms', 'added_wait_ms', 'added_wait_cause', 'reasoning_duration_ms', 'response_id',
      'reasoning_effort_requested', 'reasoning_effort_upstream', 'usage_provenance', 'cache_creation_tier_status',
    ];
    if (ccols.length) {
      const sel = callWant.filter((c) => ccols.includes(c)).join(', ');
      const lastTs = cCur.last_id || '';
      const lastCallId = typeof cCur.extra?.lastCallId === 'string' ? cCur.extra.lastCallId : '';
      const seen = new Set(cCur.extra?.seenAtLast || []);
      const rows = lastTs && lastCallId
        ? src
            .prepare(
              `SELECT ${sel} FROM call_logs
                WHERE ((timestamp > ?) OR (timestamp = ? AND id > ?)) AND timestamp <= ?
                ORDER BY timestamp ASC, id ASC LIMIT ?`,
            )
            .all(lastTs, lastTs, lastCallId, cutoffIso, maxRows)
        : src
            .prepare(
              `SELECT ${sel} FROM call_logs WHERE timestamp >= ? AND timestamp <= ? ORDER BY timestamp ASC, id ASC LIMIT ?`,
            )
            .all(lastTs, cutoffIso, maxRows);
      for (const r of rows) {
        if (!lastCallId && r.timestamp === lastTs && seen.has(r.id)) continue;
        calls.push(r);
      }
      // Small lookback window for correlating boundary usage_history rows against already-ingested call_logs
      if (usage.length && lastTs) {
        const lastMs = Date.parse(toIso(lastTs) || '');
        if (Number.isFinite(lastMs)) {
          const lbStart = new Date(lastMs - 10000).toISOString();
          const lbRows = src
            .prepare(
              `SELECT ${sel} FROM call_logs WHERE timestamp >= ? AND timestamp <= ? ORDER BY timestamp ASC, id ASC LIMIT 5000`,
            )
            .all(lbStart, lastTs);
          for (const r of lbRows) lookbackCalls.push(r);
        }
      }
    }

    /* ---------------- correlate usage_history <-> call_logs (prefer call_logs, enrich only) ---------------- */
    const tsMs = (t) => Date.parse(toIso(t) || '') || 0;
    const normModel = (raw) => resolveModel(raw || 'unknown', known).model_id;

    // Index all candidate call_logs (new + lookback) by normalized model_id
    const allCandCalls = [];
    const newCallIds = new Set();
    for (const c of calls) {
      newCallIds.add(c.id);
      allCandCalls.push({
        c,
        isNew: true,
        t: tsMs(c.timestamp),
        m: normModel(c.model || c.requested_model),
        inTok: num(c.tokens_in),
        outTok: num(c.tokens_out),
        crTok: c.tokens_cache_read === null || c.tokens_cache_read === undefined ? null : num(c.tokens_cache_read),
      });
    }
    for (const c of lookbackCalls) {
      if (newCallIds.has(c.id)) continue;
      allCandCalls.push({
        c,
        isNew: false,
        t: tsMs(c.timestamp),
        m: normModel(c.model || c.requested_model),
        inTok: num(c.tokens_in),
        outTok: num(c.tokens_out),
        crTok: c.tokens_cache_read === null || c.tokens_cache_read === undefined ? null : num(c.tokens_cache_read),
      });
    }

    const callsByModel = new Map();
    for (const item of allCandCalls) {
      const arr = callsByModel.get(item.m) || [];
      arr.push(item);
      callsByModel.set(item.m, arr);
    }

    const usedCallIds = new Set();
    const usageForCall = new Map(); // call.id -> usage row (enrichment)
    const unmatchedUsage = [];
    let matchedCount = 0;

    for (const u of usage) {
      const ut = tsMs(u.timestamp);
      const um = normModel(u.model);
      const uIn = num(u.tokens_input);
      const uOut = num(u.tokens_output);
      const uCr = num(u.tokens_cache_read);
      const cands = callsByModel.get(um) || [];
      let best = null;
      let bestScore = Infinity;
      const uConn = String(u.connection_id || '').trim();
      const uAcct = String(u.account_label || u.account_key || '').trim().toLowerCase();
      const uProv = String(u.provider || '').trim().toLowerCase();
      for (const cand of cands) {
        if (usedCallIds.has(cand.c.id)) continue;
        const dt = Math.abs(cand.t - ut);
        if (dt > MATCH_WINDOW_MS) continue;
        if (cand.inTok !== uIn || cand.outTok !== uOut) continue;
        // Cache read must match when present on call_logs (call_logs sometimes stores NULL for 0)
        if (cand.crTok !== null && cand.crTok !== uCr) continue;
        // Hard-reject distinct connections, explicit accounts, or explicit providers
        const cConn = String(cand.c.connection_id || '').trim();
        if (uConn && cConn && uConn !== cConn) continue;
        const cAcct = String(cand.c.account || '').trim().toLowerCase();
        if (uAcct && cAcct && uAcct !== cAcct) continue;
        const cProv = String(cand.c.provider || '').trim().toLowerCase();
        if (uProv && cProv && uProv !== cProv) continue;
        if (dt < bestScore) {
          best = cand;
          bestScore = dt;
        }
      }
      if (best) {
        usedCallIds.add(best.c.id);
        matchedCount++;
        if (best.isNew) {
          usageForCall.set(best.c.id, u);
        } else {
          // Enrich already-imported omr:cl:* row with late-arriving usage_history charges / tier
          const pCost = numOrNull(u.provider_cost_usd ?? u.cost);
          const bCost = numOrNull(u.billed_cost_usd);
          if ((pCost !== null && pCost >= 0) || (bCost !== null && bCost >= 0) || u.service_tier) {
            res.costUpdates.push({
              dedup_key: `omr:cl:${best.c.id}`,
              provider_cost_usd: pCost !== null && pCost >= 0 ? pCost : null,
              billed_cost_usd: bCost !== null && bCost >= 0 ? bCost : null,
              service_tier: u.service_tier || null,
            });
          }
        }
      } else {
        unmatchedUsage.push(u);
      }
    }

    const mk = (u, c) => {
      const base = u || {};
      const cl = c || {};
      const connectionId = cl.connection_id || base.connection_id || null;
      const conn = connectionId ? conns.get(connectionId) : null;
      const rawModel = cl.model || base.model || cl.requested_model || null;
      const { model_id, effort } = resolveModel(rawModel || 'unknown', known);
      const created = toIso(cl.timestamp || base.timestamp);
      const created_ms = created ? Date.parse(created) : 0;
      const inTok = num(cl.tokens_in ?? base.tokens_input);
      const outTok = num(cl.tokens_out ?? base.tokens_output);
      const cacheRead = num(base.tokens_cache_read ?? cl.tokens_cache_read);
      const cacheWrite = num(base.tokens_cache_creation ?? cl.tokens_cache_creation);
      const reasoning = num(base.tokens_reasoning ?? cl.tokens_reasoning);
      const endpoint = cl.path || base.endpoint || null;
      const dedup_key = c ? `omr:cl:${cl.id}` : `omr:uh:${base.id}`;
      const status = base.status ?? (cl.status !== undefined ? String(cl.status) : null);
      const ok = base.success !== undefined ? !!base.success : cl.status === undefined || (cl.status >= 200 && cl.status < 400);
      const sessionId = cl.client_session_id || cl.session_tag || cl.correlation_id || null;
      const rawTtftMs = numOrNull(base.ttft_ms) ?? numOrNull(cl.ttft_ms);
      const rawLatencyMs = numOrNull(base.latency_ms) ?? numOrNull(cl.duration);
      const queueWaitRaw = numOrNull(cl.queue_wait_ms);
      const queue_wait_ms = queueWaitRaw !== null && queueWaitRaw >= 0 ? Math.round(queueWaitRaw) : null;
      const addedWaitRaw = numOrNull(cl.added_wait_ms);
      const added_wait_ms = addedWaitRaw !== null && addedWaitRaw >= 0 ? Math.round(addedWaitRaw) : null;
      const totalWaitMs = (queue_wait_ms || 0) + (added_wait_ms || 0);
      const reasoningDurRaw = numOrNull(cl.reasoning_duration_ms);
      const reasoning_duration_ms = reasoningDurRaw !== null && reasoningDurRaw > 0 ? Math.round(reasoningDurRaw) : null;
      const response_id = typeof cl.response_id === 'string' && cl.response_id.trim() ? cl.response_id.trim() : null;

      let latency_ms = rawLatencyMs !== null && rawLatencyMs >= 0 ? Math.round(rawLatencyMs) : null;
      if (latency_ms !== null && totalWaitMs > 0 && latency_ms - totalWaitMs >= 10) {
        latency_ms = Math.round(latency_ms - totalWaitMs);
      }
      let ttft_ms = rawTtftMs !== null && rawTtftMs > 0 ? Math.round(rawTtftMs) : null;
      if (ttft_ms !== null && totalWaitMs > 0 && ttft_ms - totalWaitMs >= 10) {
        ttft_ms = Math.round(ttft_ms - totalWaitMs);
      }
      ttft_ms = sanitizeTtftMs(ttft_ms, latency_ms);

      let ttfr_ms = null;
      let ttfa_ms = null;
      if (reasoning_duration_ms !== null && reasoning_duration_ms > 0 && ttft_ms !== null && ttft_ms > 0) {
        ttfr_ms = ttft_ms;
        const rawTtfa = ttft_ms + reasoning_duration_ms;
        ttfa_ms = latency_ms !== null && latency_ms > 0 ? Math.min(latency_ms, rawTtfa) : rawTtfa;
      }

      const is_probe = isOmnirouteProbe(rawModel, model_id, inTok, outTok, cacheRead, cacheWrite, reasoning, cl, endpoint);

      // Guard speed metrics strictly: reject <150ms latency/decode or >800 tok/s spikes
      let speed = { tpot_ms: null, tok_per_sec: null, speed_confidence: 'unavailable' };
      if (latency_ms !== null && latency_ms >= 150) {
        const primaryDecode = ttft_ms !== null && latency_ms > ttft_ms ? latency_ms - ttft_ms : latency_ms;
        speed = computeSpeedMetrics(outTok + reasoning, latency_ms, {
          decodeMs: primaryDecode,
          minMs: 150,
          minTokens: 8,
          maxTps: 800,
          measured: true,
        });
        if (
          speed.tok_per_sec === null &&
          reasoning_duration_ms !== null &&
          reasoning_duration_ms > 0 &&
          ttft_ms !== null &&
          ttft_ms > reasoning_duration_ms
        ) {
          const altDecode = latency_ms - (ttft_ms - reasoning_duration_ms);
          speed = computeSpeedMetrics(outTok + reasoning, latency_ms, {
            decodeMs: altDecode,
            minMs: 150,
            minTokens: 8,
            maxTps: 800,
            measured: true,
          });
        }
      }

      return {
        dedup_key,
        dedup_sig: makeDedupSig('omniroute', created, model_id, inTok, outTok, cacheRead),
        response_id,
        source_tool: 'omniroute',
        created_at: created,
        completed_at: created_ms && latency_ms ? new Date(created_ms + latency_ms).toISOString() : null,
        session_id: sessionId ? `omr:${sessionId}` : null,
        account_id: accountFor(conn, base.account_label || cl.account || base.account_key, connectionId),
        account_email: conn?.email || null,
        model_id,
        raw_model: rawModel,
        provider: cl.provider || base.provider || conn?.provider || null,
        endpoint_mode: modeFromEndpoint(endpoint, cl.path),
        endpoint,
        input_tokens: inTok,
        output_tokens: outTok,
        cache_read_tokens: cacheRead,
        cache_write_tokens: cacheWrite,
        reasoning_tokens: reasoning,
        compressed_tokens: numOrNull(cl.tokens_compressed),
        context_tokens: inTok + cacheRead + cacheWrite,
        context_window: ctxWindow.get(model_id) ?? null,
        window_source: 'model_seed',
        ttft_ms,
        ttfr_ms,
        ttfa_ms,
        queue_wait_ms,
        added_wait_ms,
        reasoning_duration_ms,
        tpot_ms: speed.tpot_ms,
        tok_per_sec: speed.tok_per_sec,
        speed_confidence: speed.speed_confidence,
        latency_ms,
        is_probe,
        provider_cost_usd: numOrNull(base.provider_cost_usd ?? base.cost),
        billed_cost_usd: numOrNull(base.billed_cost_usd),
        reported_cost_usd: numOrNull(base.billed_cost_usd),
        combo_name: cl.combo_name || null,
        service_tier: base.service_tier || null,
        status: ok ? 'ok' : `error${status ? ':' + status : ''}`,
        era: milestoneMs === null || created_ms >= milestoneMs ? 'live' : 'pre_milestone',
        workspace: null,
        effort: effort || cl.reasoning_effort_upstream || cl.reasoning_effort_requested || null,
        meta_json: JSON.stringify({
          connection_id: connectionId,
          connection_group: conn?.group || undefined,
          service_tier: base.service_tier || undefined,
          speed_confidence: speed.speed_confidence,
          combo_strategy: base.combo_strategy && base.combo_strategy !== 'direct' ? base.combo_strategy : undefined,
          source_format: cl.source_format || undefined,
          target_format: cl.target_format || undefined,
          cache_source: cl.cache_source || undefined,
          cache_creation_tier_status: cl.cache_creation_tier_status || undefined,
          usage_provenance: cl.usage_provenance || undefined,
          raw_latency_ms: rawLatencyMs !== null && rawLatencyMs !== latency_ms ? rawLatencyMs : undefined,
          raw_ttft_ms: rawTtftMs !== null && rawTtftMs !== ttft_ms ? rawTtftMs : undefined,
          queue_wait_ms: queue_wait_ms !== null && queue_wait_ms > 0 ? queue_wait_ms : undefined,
          added_wait_ms: added_wait_ms !== null && added_wait_ms > 0 ? added_wait_ms : undefined,
          added_wait_cause: cl.added_wait_cause || undefined,
          reasoning_duration_ms: reasoning_duration_ms ?? undefined,
          requested_model: cl.requested_model && cl.requested_model !== rawModel ? cl.requested_model : undefined,
          id_hint: endpointModeFromId(response_id || cl.id) || undefined,
          provider_credits: numOrNull(base.provider_credits) ?? undefined,
          joined: !!(u && c),
          is_probe: is_probe ? 1 : undefined,
        }),
      };
    };

    // Emit call_logs first (enriched with matched usage_history), then ONLY unmatched usage_history rows
    for (const c of calls) res.events.push(mk(usageForCall.get(c.id) || null, c));
    for (const u of unmatchedUsage) res.events.push(mk(u, null));

    if (usage.length) {
      res.cursorUpdates.push({ key: uKey, last_id: String(usage[usage.length - 1].id), line_no: usage.length });
    }
    if (calls.length) {
      const lastRow = calls[calls.length - 1];
      const maxTs = lastRow.timestamp;
      const seenAtLast = calls.filter((c) => c.timestamp === maxTs).map((c) => c.id);
      res.cursorUpdates.push({
        key: cKey,
        last_id: maxTs,
        extra: { seenAtLast, lastCallId: String(lastRow.id || '') },
      });
    }
    res.counts.omniroute = res.events.length;
    res.notes.push(
      `omniroute: call_logs +${calls.length}, usage_history +${usage.length} (${matchedCount} correlated, ${unmatchedUsage.length} standalone), connections ${conns.size}`,
    );

    /* ---------------- quotas & account intel ---------------- */
    const quotas = [];
    const intelByAccount = new Map();
    const now = new Date().toISOString();

    const ensureIntel = (connId, conn, provider) => {
      const acctId = accountFor(conn, null, connId);
      let entry = intelByAccount.get(acctId);
      if (!entry) {
        const slotLabel = conn?.display_name || conn?.name || acctId;
        const planHint = inferPlanFromGroupOrLabel(conn?.group) || inferPlanFromGroupOrLabel(slotLabel);
        entry = {
          account_id: acctId,
          source_tool: 'omniroute',
          provider: provider || conn?.provider || 'omniroute',
          display_name: slotLabel,
          email_or_label: conn?.email || slotLabel,
          detected_plan: planHint,
          detected_tier_source: planHint ? 'omniroute_connection_meta' : 'omniroute_quota_state',
          detected_tier_confidence: planHint ? 'medium' : 'low',
          fast_tier: false,
          quota_5h_remaining_pct: null,
          quota_5h_reset_at: null,
          quota_7d_remaining_pct: null,
          quota_7d_reset_at: null,
          metadata_json: {
            connection_id: connId || undefined,
            connection_group: conn?.group || undefined,
            fifo_priority: conn?.priority ?? conn?.global_priority ?? undefined,
          },
        };
        intelByAccount.set(acctId, entry);
      }
      return entry;
    };

    // Detect fast_tier from recent usage_history service_tier ('priority' / 'fast' / '2x')
    if (ucols.includes('service_tier') && ucols.includes('connection_id')) {
      try {
        const tierRows = src
          .prepare(
            "SELECT DISTINCT connection_id, service_tier FROM usage_history WHERE service_tier IS NOT NULL AND service_tier != '' ORDER BY id DESC LIMIT 500",
          )
          .all();
        for (const tr of tierRows) {
          const conn = conns.get(tr.connection_id);
          const entry = ensureIntel(tr.connection_id, conn, conn?.provider);
          const st = String(tr.service_tier || '').toLowerCase();
          if (st === 'priority' || st === 'fast' || st === '2x') {
            entry.fast_tier = true;
            entry.metadata_json.service_tier = tr.service_tier;
          }
        }
      } catch (err) {
        debugLog(err, 'omniroute:service_tier');
      }
    }

    if (hasTable(src, 'provider_plans')) {
      try {
        const pCols = tableColumns(src, 'provider_plans');
        if (pCols.includes('connection_id') && pCols.includes('dimensions_json')) {
          for (const r of src.prepare('SELECT connection_id, provider, dimensions_json, source FROM provider_plans LIMIT 5000').all()) {
            const conn = conns.get(r.connection_id);
            const entry = ensureIntel(r.connection_id, conn, r.provider);
            const dims = parseJsonSafe(r.dimensions_json || '{}');
            const plan = dims?.plan || dims?.planType || dims?.tier || null;
            if (typeof plan === 'string' && plan.trim()) {
              entry.detected_plan = plan.trim().toLowerCase();
              entry.detected_tier_source = `omniroute_provider_plans:${r.source || 'db'}`;
              entry.detected_tier_confidence = 'high';
            }
          }
        }
      } catch (err) {
        debugLog(err, 'omniroute:provider_plans');
      }
    }

    if (hasTable(src, 'provider_quota_state')) {
      for (const r of src
        .prepare('SELECT connection_id, model, tokens_used, token_limit, window_start, window_reset, updated_at FROM provider_quota_state LIMIT 50000')
        .all()) {
        const conn = conns.get(r.connection_id);
        const limit = num(r.token_limit);
        const used = numOrNull(r.tokens_used);
        const remPct = limit > 0 && used !== null ? Math.max(0, Math.min(100, (1 - used / limit) * 100)) : null;
        quotas.push({
          captured_at: toIso(r.updated_at) || now,
          undated: !toIso(r.updated_at),
          source_tool: 'omniroute',
          account_id: accountFor(conn, null, r.connection_id),
          provider: conn?.provider || null,
          model_id: resolveModel(r.model, known).model_id,
          window_key: 'provider_quota_state',
          tokens_used: used,
          token_limit: limit,
          remaining_pct: remPct,
          window_start: toIso(r.window_start),
          window_reset: toIso(r.window_reset),
          is_exhausted: limit > 0 && used >= limit ? 1 : 0,
          raw_json: JSON.stringify({ connection_id: r.connection_id }),
        });
      }
    }
    if (hasTable(src, 'quota_snapshots')) {
      // Preserve the latest snapshot for every window, even on a quiet poll.
      // Also replay recent readings between polls, including the first sync after a break.
      const columns = `q.id, q.provider, q.connection_id, q.window_key, q.remaining_percentage,
        q.is_exhausted, q.next_reset_at, q.window_duration_ms, q.created_at`;
      const latest = src.prepare(`SELECT ${columns} FROM quota_snapshots q
        JOIN (SELECT MAX(id) mid FROM quota_snapshots GROUP BY provider, connection_id, window_key) m ON m.mid = q.id
        LIMIT 50000`).all();
      const snapshot = (r, conn, captured) => ({
        captured_at: captured || now, undated: !captured,
        source_tool: 'omniroute', account_id: accountFor(conn, null, r.connection_id),
        provider: r.provider || conn?.provider || null, window_key: r.window_key,
        remaining_pct: numOrNull(r.remaining_percentage), window_reset: toIso(r.next_reset_at),
        is_exhausted: r.is_exhausted ? 1 : 0,
        raw_json: JSON.stringify({ connection_id: r.connection_id, window_duration_ms: r.window_duration_ms }),
      });
      const cursorKey = 'omr:quota_snapshots';
      const last = num(getCursor(db, cursorKey).last_id);
      const latestIds = new Set(latest.map(r => r.id));
      const cutoff = Date.now() - 86400000;
      let high = 0;
      for (const id of latestIds) high = Math.max(high, id);
      if (high && high !== last) {
        const history = src.prepare(`SELECT ${columns} FROM quota_snapshots q
          WHERE id > ? AND id <= ? ORDER BY id DESC LIMIT 50000`);
        for (const r of history.iterate(last < high ? last : 0, high)) {
          if (latestIds.has(r.id)) continue;
          const captured = toIso(r.created_at);
          if (captured && Date.parse(captured) >= cutoff) res.quotas.push(snapshot(r, conns.get(r.connection_id), captured));
        }
        res.cursorUpdates.push({ key: cursorKey, last_id: String(high) });
      }
      for (const r of latest) {
        const conn = conns.get(r.connection_id);
        const row = snapshot(r, conn, toIso(r.created_at));
        quotas.push(row);
        const { remaining_pct: remPct, window_reset: resetIso } = row;
        const entry = ensureIntel(r.connection_id, conn, r.provider);
        const wk = String(r.window_key || '').toLowerCase();
        if (wk === 'session' || wk === '5h' || wk === 'primary' || wk.includes('5h') || r.window_duration_ms === 18000000) {
          entry.quota_5h_remaining_pct = remPct;
          entry.quota_5h_reset_at = resetIso;
        } else if (wk === 'weekly' || wk === '7d' || wk === 'secondary' || wk.includes('7d') || r.window_duration_ms === 604800000) {
          entry.quota_7d_remaining_pct = remPct;
          entry.quota_7d_reset_at = resetIso;
        }
      }
    }

    if (intelByAccount.size) {
      res.accountIntel.push(...intelByAccount.values());
    }
    if (quotas.length) {
      const hash = sha1(JSON.stringify(quotas.map(q => q.undated ? { ...q, captured_at: null } : q)));
      const qKey = 'omr:quota_hash';
      // Reapply current state after replay even when an undated balance has
      // returned to its previous value between polls.
      if (res.quotas.length || getCursor(db, qKey).last_id !== hash) {
        res.quotas.push(...quotas);
        res.cursorUpdates.push({ key: qKey, last_id: hash });
      }
    }
  } catch (e) {
    res.errors.push(`omniroute: ${e.message}`);
  } finally {
    try {
      src.close();
    } catch (err) {
      debugLog(err, 'omniroute:close');
    }
  }
  return res;
}

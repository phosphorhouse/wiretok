/**
 * External tool collectors — read-only & incremental.
 *   1) Claude Code   ~/.claude/projects/**\/*.jsonl            (assistant `message.usage` + user/turn_duration timing)
 *   2) Codex         ~/.codex/sessions/**\/*.jsonl             (event_msg token_count + user/reasoning/message timing)
 *   3) OpenCode      ~/.local/share/opencode/opencode.db      (message+part AND session_message+session_v2; readOnly)
 *   4) 9Router       ~/.9router (JSONL / SQLite, best-effort) + <DATA_DIR>/ingest_events.jsonl
 *
 * Token semantics emitted (all sources): input_tokens = UNCACHED input, cache_read_tokens/cache_write_tokens separate,
 * output_tokens EXCLUDES reasoning_tokens, context_tokens = input + cache_read + cache_write.
 *
 * NEVER touches: ~/.claude/.credentials.json, ~/.codex/auth.json, opencode auth.json / `credential` / `account` /
 * `control_account` tables.
 */
import path from 'node:path';
import { INGEST_EVENTS_LOG, SOURCE_TOOLS, ENDPOINT_MODES } from '../contracts.mjs';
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
  isBlockedPath,
  knownModelSet,
  makeDedupSig,
  mergeIntervalsMs,
  num,
  numOrNull,
  openReadOnly,
  parseJsonSafe,
  readJsonlIncremental,
  resolveLocalPaths,
  resolveModel,
  sanitizeTtftMs,
  sha1,
  tableColumns,
  toIso,
  walkFiles,
} from './util.mjs';

const OPENCODE_PART_CHUNK = 400;

function mkEra(createdIso, milestoneMs) {
  const t = createdIso ? Date.parse(createdIso) : 0;
  return milestoneMs === null || t >= milestoneMs ? 'live' : 'pre_milestone';
}

function milestoneOf(db, opts) {
  const iso = opts.milestoneAt || getMeta(db, 'milestone_at') || null;
  return iso ? Date.parse(iso) : null;
}

function parseMs(val) {
  const iso = toIso(val);
  if (!iso) return null;
  const ms = Date.parse(iso);
  return Number.isFinite(ms) ? ms : null;
}

/* ================================================================== */
/* Claude Code                                                         */
/* ================================================================== */
export function collectClaudeCode(db, opts = {}) {
  const res = emptyResult('claude-code');
  const paths = resolveLocalPaths(opts.customPaths);
  const root = opts.claudeProjectsDir || paths.claudeProjectsDir;
  if (!exists(root)) {
    res.notes.push('claude-code: ~/.claude/projects not found');
    return res;
  }
  const known = knownModelSet(db);
  const ctx = contextWindows(db);
  const milestoneMs = milestoneOf(db, opts);
  let files = 0;
  let changed = 0;
  for (const file of walkFiles(root, (p, n) => n.endsWith('.jsonl'), 6)) {
    try {
      files++;
      const key = `cc:${path.relative(root, file)}`;
      const cur = getCursor(db, key);
      const r = readJsonlIncremental(file, cur);
      if (!r || (!r.lines.length && !r.reset)) continue;
      changed++;
      const st = r.reset ? {} : { ...(cur.extra || {}) };
      const byMsg = new Map(); // streaming duplicates: keep the last (final) usage per message id
      const timingByMsg = new Map(); // track first reasoning/text chunk timestamps per message id
      let lastMsgKey = null;

      for (const ln of r.lines) {
        const txt = ln.text;
        if (!txt) continue;
        const mightMatter =
          txt.includes('"usage"') ||
          txt.includes('"user"') ||
          txt.includes('"turn_duration"') ||
          txt.includes('"tool_result"');
        if (!mightMatter) continue;
        const o = parseJsonSafe(txt);
        if (!o || typeof o !== 'object') continue;

        if (o.type === 'user') {
          const tsMs = parseMs(o.timestamp);
          if (tsMs) st.lastUserMs = tsMs;
          lastMsgKey = null;
          continue;
        }

        if (o.type === 'system' && o.subtype === 'turn_duration') {
          const durMs = numOrNull(o.durationMs ?? o.duration_ms);
          if (durMs && durMs > 0 && durMs <= 3600000 && lastMsgKey && byMsg.has(lastMsgKey)) {
            const ev = byMsg.get(lastMsgKey);
            ev.latency_ms = Math.round(durMs);
            if (ev.speed_confidence !== 'measured') {
              const genTokens = ev.output_tokens + ev.reasoning_tokens;
              const speed = computeSpeedMetrics(genTokens, ev.latency_ms, {
                minMs: 250,
                minTokens: 8,
                maxTps: 800,
                measured: false,
              });
              ev.tpot_ms = speed.tpot_ms;
              ev.tok_per_sec = speed.tok_per_sec;
              ev.speed_confidence = speed.speed_confidence;
            }
          }
          continue;
        }

        const msg = o?.message;
        const u = msg?.usage;
        if (!u || o.type !== 'assistant') continue;
        if (!msg.model || msg.model === '<synthetic>') continue;
        const sessionId = o.sessionId || path.basename(file, '.jsonl');
        const mid = msg.id || o.uuid || `${sessionId}:${ln.lineNo}`;
        const msgKey = `${sessionId}:${mid}`;
        const { model_id, effort } = resolveModel(msg.model, known);
        const cc = u.cache_creation || {};
        const w5 = num(u.claude_cache_creation_5_m_tokens ?? cc.ephemeral_5m_input_tokens ?? u.ephemeral_5m_input_tokens);
        const w1 = num(u.claude_cache_creation_1_h_tokens ?? cc.ephemeral_1h_input_tokens ?? u.ephemeral_1h_input_tokens);
        const cacheWrite = w5 + w1 > 0 ? Math.max(num(u.cache_creation_input_tokens), w5 + w1) : num(u.cache_creation_input_tokens);
        const inTok = num(u.input_tokens);
        const outTok = num(u.output_tokens);
        const cacheRead = num(u.cache_read_input_tokens);
        const created = toIso(o.timestamp);
        const tsMs = created ? Date.parse(created) : null;

        let tInfo = timingByMsg.get(msgKey);
        if (!tInfo) {
          tInfo = {
            reqStart: Number.isFinite(st.lastUserMs) ? st.lastUserMs : null,
            firstReasonMs: null,
            firstTextMs: null,
          };
          timingByMsg.set(msgKey, tInfo);
        }
        if (Array.isArray(msg.content)) {
          for (const block of msg.content) {
            if (!block || typeof block !== 'object') continue;
            // Only whether it is there. The signature itself is not kept.
            if (block.type === 'redacted_thinking') tInfo.thinking ??= 'signed';
            if (block.type === 'thinking') {
              const signed = typeof block.signature === 'string' && block.signature.length >= 64;
              tInfo.thinking = signed && tInfo.thinking !== 'unsigned' ? 'signed' : 'unsigned';
            }
            if (!tsMs) continue;
            if ((block.type === 'thinking' || block.type === 'redacted_thinking') && !tInfo.firstReasonMs) {
              tInfo.firstReasonMs = tsMs;
            } else if (block.type === 'text' && !tInfo.firstTextMs) {
              tInfo.firstTextMs = tsMs;
            }
          }
        }

        const reqStart =
          tInfo.reqStart && tsMs && tsMs > tInfo.reqStart && tsMs - tInfo.reqStart <= 600000
            ? tInfo.reqStart
            : null;
        const latency_ms = reqStart && tsMs ? Math.round(tsMs - reqStart) : null;
        const rawTtfr =
          reqStart && tInfo.firstReasonMs && tInfo.firstReasonMs >= reqStart
            ? Math.max(1, Math.round(tInfo.firstReasonMs - reqStart))
            : null;
        const rawTtfa =
          reqStart && tInfo.firstTextMs && tInfo.firstTextMs >= reqStart
            ? Math.max(1, Math.round(tInfo.firstTextMs - reqStart))
            : null;
        const ttfr_ms = sanitizeTtftMs(rawTtfr, latency_ms);
        const ttfa_ms = sanitizeTtftMs(rawTtfa, latency_ms);
        const firstStreamMs =
          tInfo.firstReasonMs && tInfo.firstTextMs
            ? Math.min(tInfo.firstReasonMs, tInfo.firstTextMs)
            : tInfo.firstReasonMs || tInfo.firstTextMs;
        const ttft_ms =
          reqStart && firstStreamMs && firstStreamMs >= reqStart
            ? sanitizeTtftMs(firstStreamMs - reqStart, latency_ms)
            : null;
        const streamDecodeMs =
          firstStreamMs && tsMs && tsMs > firstStreamMs && tsMs - firstStreamMs >= 250
            ? Math.round(tsMs - firstStreamMs)
            : null;
        const speed = streamDecodeMs
          ? computeSpeedMetrics(outTok, latency_ms ?? streamDecodeMs, {
              decodeMs: streamDecodeMs,
              minMs: 250,
              minTokens: 8,
              maxTps: 800,
              measured: true,
            })
          : computeSpeedMetrics(outTok, latency_ms ?? 0, {
              minMs: 250,
              minTokens: 8,
              maxTps: 800,
              measured: false,
            });

        byMsg.set(msgKey, {
          dedup_key: `cc:${sessionId}:${mid}`,
          dedup_sig: makeDedupSig('claude-code', created, model_id, inTok, outTok, cacheRead),
          source_tool: 'claude-code',
          created_at: created,
          completed_at: latency_ms && tsMs ? created : null,
          session_id: sessionId,
          account_id: null,
          model_id,
          raw_model: msg.model,
          provider: 'anthropic',
          endpoint_mode: endpointModeFromId(msg.id) || 'messages',
          endpoint: null,
          input_tokens: inTok,
          output_tokens: outTok,
          cache_read_tokens: cacheRead,
          cache_write_tokens: cacheWrite,
          cache_write_5m_tokens: w5,
          cache_write_1h_tokens: w1,
          reasoning_tokens: 0,
          context_tokens: inTok + cacheRead + cacheWrite,
          context_window: ctx.get(model_id) ?? null,
          window_source: 'model_seed',
          ttft_ms,
          ttfr_ms,
          ttfa_ms,
          tpot_ms: speed.tpot_ms,
          tok_per_sec: speed.tok_per_sec,
          speed_confidence: speed.speed_confidence,
          latency_ms,
          is_probe: 0,
          status: 'ok',
          era: mkEra(created, milestoneMs),
          workspace: o.cwd || null,
          parent_session_id: null,
          effort: effort || null,
          meta_json: JSON.stringify({
            message_id: msg.id || undefined,
            request_id: o.requestId || undefined,
            thinking: tInfo.thinking,
            service_tier: u.service_tier || undefined,
            speed_confidence: speed.speed_confidence,
            cache_write_5m_tokens: w5 || undefined,
            cache_write_1h_tokens: w1 || undefined,
            is_sidechain: o.isSidechain || undefined,
            web_search_requests: u.server_tool_use?.web_search_requests || undefined,
          }),
        });
        lastMsgKey = msgKey;
      }
      const evs = [...byMsg.values()].filter(
        (e) => e.input_tokens + e.output_tokens + e.cache_read_tokens + e.cache_write_tokens > 0,
      );
      res.events.push(...evs);
      res.cursorUpdates.push({
        key,
        byte_offset: r.newOffset,
        line_no: r.newLineNo,
        mtime_ms: Math.round(r.mtimeMs),
        size: r.size,
        extra: st,
      });
    } catch (e) {
      res.errors.push(`claude-code[${path.basename(file)}]: ${e.message}`);
    }
  }
  res.counts['claude-code'] = res.events.length;
  res.notes.push(`claude-code: ${files} files, ${changed} changed, +${res.events.length} requests`);
  return res;
}

/* ================================================================== */
/* Codex                                                               */
/* ================================================================== */
export function collectCodex(db, opts = {}) {
  const res = emptyResult('codex');
  const paths = resolveLocalPaths(opts.customPaths);
  const root = opts.codexSessionsDir || paths.codexSessionsDir;
  if (!exists(root)) {
    res.notes.push('codex: ~/.codex/sessions not found');
    return res;
  }
  const known = knownModelSet(db);
  const ctx = contextWindows(db);
  const milestoneMs = milestoneOf(db, opts);
  let files = 0;
  let changed = 0;
  let latestRateLimit = null;
  let latestRateTs = 0;
  const historyStart = Date.now() - 86400000;

  for (const file of walkFiles(root, (p, n) => n.endsWith('.jsonl'), 6)) {
    try {
      files++;
      const key = `codex:${path.relative(root, file)}`;
      const cur = getCursor(db, key);
      const r = readJsonlIncremental(file, cur);
      if (!r || (!r.lines.length && !r.reset)) continue;
      changed++;
      const st = r.reset ? {} : { ...(cur.extra || {}) };
      for (const ln of r.lines) {
        const t = ln.text;
        if (!t) continue;
        const mightMatter =
          t.includes('"session_meta"') ||
          t.includes('"turn_context"') ||
          t.includes('"token_count"') ||
          t.includes('"token_usage_record"') ||
          t.includes('"user_message"') ||
          t.includes('"task_started"') ||
          t.includes('"task_complete"') ||
          t.includes('"agent_reasoning"') ||
          t.includes('"agent_message"') ||
          t.includes('"function_call') ||
          t.includes('"custom_tool_call') ||
          t.includes('"response_item"');
        if (!mightMatter) continue;
        const o = parseJsonSafe(t);
        if (!o) continue;
        const p = o.payload || {};
        const tsMs = parseMs(o.timestamp);

        if (o.type === 'session_meta') {
          st.session_id = p.id || st.session_id;
          st.cwd = p.cwd || st.cwd;
          st.originator = p.originator || st.originator;
          st.model_provider = p.model_provider || st.model_provider;
          st.parent = p.forked_from_id || p.parent_thread_id || st.parent || null;
          continue;
        }
        if (o.type === 'turn_context') {
          st.model = p.model || st.model;
          st.effort = p.effort || p.reasoning_effort || p.collaboration_mode?.settings?.reasoning_effort || st.effort || null;
          st.cwd = p.cwd || st.cwd;
          if (tsMs && !st.currentTurnStartMs) {
            st.currentTurnStartMs = tsMs;
          }
          continue;
        }
        if (o.type === 'token_usage_record') {
          if (typeof p.response_id === 'string' && p.response_id.trim()) {
            st.pendingResponseId = p.response_id.trim();
          }
          if (tsMs && st.currentTurnStartMs && tsMs >= st.currentTurnStartMs && !st.lastGenEndMs) {
            st.lastGenEndMs = tsMs;
          }
          continue;
        }
        if (o.type === 'event_msg' && (p.type === 'user_message' || p.type === 'task_started')) {
          if (tsMs) {
            st.currentTurnStartMs = tsMs;
            st.nextTurnStartMs = null;
            st.lastGenEndMs = null;
            st.firstReasonMs = null;
            st.firstMsgMs = null;
            st.pendingResponseId = null;
          }
          continue;
        }
        if (o.type === 'response_item') {
          if (typeof p.response_id === 'string' && p.response_id.trim()) {
            st.pendingResponseId = p.response_id.trim();
          }
          if (p.type === 'message' && p.role === 'user') {
            if (tsMs) {
              st.currentTurnStartMs = tsMs;
              st.nextTurnStartMs = null;
              st.lastGenEndMs = null;
              st.firstReasonMs = null;
              st.firstMsgMs = null;
              st.pendingResponseId = null;
            }
          } else if (p.type === 'function_call' || p.type === 'custom_tool_call' || (p.type === 'message' && p.role === 'assistant')) {
            // LLM generation finished here (before tool execution and before token_count flush)
            if (tsMs && st.currentTurnStartMs && tsMs >= st.currentTurnStartMs) {
              st.lastGenEndMs = tsMs;
            }
          } else if (p.type === 'function_call_output' || p.type === 'custom_tool_call_output') {
            // Tool execution finished; marks the start of the NEXT LLM call, NOT the just-finished one!
            if (tsMs) st.nextTurnStartMs = tsMs;
          }
          continue;
        }
        if (o.type === 'event_msg' && p.type === 'agent_reasoning') {
          if (tsMs && st.currentTurnStartMs && tsMs >= st.currentTurnStartMs) {
            if (!st.firstReasonMs) st.firstReasonMs = tsMs;
            st.lastGenEndMs = tsMs;
          }
          continue;
        }
        if (o.type === 'event_msg' && p.type === 'agent_message') {
          if (tsMs && st.currentTurnStartMs && tsMs >= st.currentTurnStartMs) {
            if (!st.firstMsgMs) st.firstMsgMs = tsMs;
            st.lastGenEndMs = tsMs;
          }
          continue;
        }
        if (o.type === 'event_msg' && p.type === 'token_count') {
          // Only actual rate-limit frames are observations. Re-reading account settings
          // or polling an idle session must not manufacture a new sample.
          if (p.rate_limits && tsMs >= historyStart) {
            for (const key of ['primary', 'secondary']) {
              const limit = p.rate_limits[key];
              const used = numOrNull(limit?.used_percent);
              if (used == null || used < 0 || used > 100) continue;
              const seconds = numOrNull(limit.resets_in_seconds);
              const relativeReset = seconds > 0 && seconds <= 365 * 86400 ? toIso(tsMs + seconds * 1000) : null;
              res.quotas.push({ source_tool: 'codex', account_id: 'codex-default',
                provider: st.model_provider || 'openai', window_key: key,
                tier_or_model: p.rate_limits.limit_id || '', captured_at: toIso(o.timestamp),
                remaining_pct: 100 - used, reset_at: toIso(limit.resets_at) || relativeReset });
            }
          }
          // Capture non-secret rate_limits metadata whenever present
          if (p.rate_limits && typeof p.rate_limits === 'object' && tsMs && tsMs >= latestRateTs) {
            latestRateTs = tsMs;
            latestRateLimit = {
              rl: p.rate_limits,
              originator: st.originator || null,
              provider: st.model_provider || 'openai',
            };
          }
          if (!p.info) continue;
          const last = p.info.last_token_usage;
          const total = p.info.total_token_usage;
          if (!last) continue;
          const totalTokens = num(total?.total_tokens, -1);
          if (totalTokens >= 0 && totalTokens === st.last_total) continue; // Codex repeats identical token_count frames
          if (totalTokens >= 0) st.last_total = totalTokens;
          const cached = num(last.cached_input_tokens);
          const rawIn = num(last.input_tokens);
          const reasoning = num(last.reasoning_output_tokens);
          const rawOut = num(last.output_tokens);
          const inTok = Math.max(0, rawIn - cached - num(last.cache_write_input_tokens));
          const outTok = Math.max(0, rawOut - reasoning);
          const { model_id, effort } = resolveModel(st.model || 'unknown', known);
          const created = toIso(o.timestamp);
          const sid = st.session_id || path.basename(file, '.jsonl');

          const reqStart =
            st.currentTurnStartMs && tsMs && tsMs > st.currentTurnStartMs && tsMs - st.currentTurnStartMs <= 600000
              ? st.currentTurnStartMs
              : null;
          // Prefer real LLM generation end (custom_tool_call/function_call/agent_message) over tool-output-delayed token_count
          const genEnd =
            reqStart && st.lastGenEndMs && st.lastGenEndMs > reqStart && st.lastGenEndMs <= tsMs
              ? st.lastGenEndMs
              : tsMs;
          const latency_ms = reqStart && genEnd && genEnd > reqStart ? Math.round(genEnd - reqStart) : null;
          const rawTtfr =
            reqStart && st.firstReasonMs && st.firstReasonMs >= reqStart
              ? Math.max(1, Math.round(st.firstReasonMs - reqStart))
              : null;
          const rawTtfa =
            reqStart && st.firstMsgMs && st.firstMsgMs >= reqStart
              ? Math.max(1, Math.round(st.firstMsgMs - reqStart))
              : null;
          const ttfr_ms = sanitizeTtftMs(rawTtfr, latency_ms);
          const ttfa_ms = sanitizeTtftMs(rawTtfa, latency_ms);
          const ttft_ms = sanitizeTtftMs(p.ttft_ms ?? p.info?.ttft_ms, latency_ms);
          const response_id =
            (typeof p.response_id === 'string' && p.response_id.trim()) ||
            (typeof p.info?.response_id === 'string' && p.info.response_id.trim()) ||
            st.pendingResponseId ||
            null;
          const speed = computeSpeedMetrics(outTok + reasoning, latency_ms ?? 0, {
            minMs: 250,
            minTokens: 8,
            maxTps: 800,
            measured: false,
          });

          res.events.push({
            dedup_key: `codex:${sid}:${ln.lineNo}`,
            dedup_sig: makeDedupSig('codex', created, model_id, inTok, outTok, cached),
            response_id,
            source_tool: 'codex',
            created_at: created,
            completed_at: latency_ms && genEnd ? new Date(genEnd).toISOString() : null,
            session_id: sid,
            account_id: null,
            model_id,
            raw_model: st.model || null,
            provider: st.model_provider || 'openai',
            endpoint_mode: 'responses',
            endpoint: null,
            input_tokens: inTok,
            output_tokens: outTok,
            cache_read_tokens: cached,
            cache_write_tokens: num(last.cache_write_input_tokens),
            reasoning_tokens: reasoning,
            context_tokens: rawIn,
            context_window: numOrNull(p.info.model_context_window) ?? ctx.get(model_id) ?? null,
            window_source: numOrNull(p.info.model_context_window) > 0 ? 'reported' : 'model_seed',
            ttft_ms,
            ttfr_ms,
            ttfa_ms,
            tpot_ms: speed.tpot_ms,
            tok_per_sec: speed.tok_per_sec,
            speed_confidence: speed.speed_confidence,
            latency_ms,
            is_probe: 0,
            status: 'ok',
            era: mkEra(created, milestoneMs),
            workspace: st.cwd || null,
            parent_session_id: st.parent || null,
            effort: effort || st.effort || null,
            meta_json: JSON.stringify({
              originator: st.originator || undefined,
              speed_confidence: speed.speed_confidence,
              total_tokens_so_far: totalTokens >= 0 ? totalTokens : undefined,
            }),
          });
          // Advance turn start to the tool output completion (for the next turn) or this timestamp
          st.currentTurnStartMs = st.nextTurnStartMs || tsMs || st.currentTurnStartMs;
          st.nextTurnStartMs = null;
          st.lastGenEndMs = null;
          st.firstReasonMs = null;
          st.firstMsgMs = null;
          st.pendingResponseId = null;
        }
      }
      res.cursorUpdates.push({ key, byte_offset: r.newOffset, line_no: r.newLineNo, mtime_ms: Math.round(r.mtimeMs), size: r.size, extra: st });
    } catch (e) {
      res.errors.push(`codex[${path.basename(file)}]: ${e.message}`);
    }
  }
  if (latestRateLimit?.rl) {
    const rl = latestRateLimit.rl;
    const pUsed = numOrNull(rl.primary?.used_percent);
    const sUsed = numOrNull(rl.secondary?.used_percent);
    res.accountIntel.push({
      account_id: 'codex-default',
      source_tool: 'codex',
      provider: latestRateLimit.provider || 'openai',
      display_name: latestRateLimit.originator ? `Codex (${latestRateLimit.originator})` : 'Codex',
      detected_plan: typeof rl.plan_type === 'string' && rl.plan_type.trim() ? rl.plan_type.trim().toLowerCase() : null,
      detected_tier_source: 'codex_stream_rate_limits',
      detected_tier_confidence: rl.plan_type ? 'high' : 'medium',
      fast_tier: false,
      quota_5h_remaining_pct: pUsed !== null ? Math.max(0, Math.min(100, 100 - pUsed)) : null,
      quota_5h_reset_at: toIso(rl.primary?.resets_at),
      quota_7d_remaining_pct: sUsed !== null ? Math.max(0, Math.min(100, 100 - sUsed)) : null,
      quota_7d_reset_at: toIso(rl.secondary?.resets_at),
      metadata_json: {
        originator: latestRateLimit.originator || undefined,
        limit_id: rl.limit_id || undefined,
      },
    });
  }
  res.counts.codex = res.events.length;
  res.notes.push(`codex: ${files} files, ${changed} changed, +${res.events.length} requests`);
  return res;
}

/* ================================================================== */
/* OpenCode (Dual-Schema: message+part AND session_message+session_v2) */
/* ================================================================== */
export function findOpencodeDb(dirs) {
  for (const d of dirs) {
    const f = path.join(d, 'opencode.db');
    if (exists(f)) return f;
  }
  return null;
}

function loadOpencodePartTimings(src, messageIds) {
  const byMsg = new Map();
  if (!hasTable(src, 'part') || !messageIds.length) return byMsg;
  for (let i = 0; i < messageIds.length; i += OPENCODE_PART_CHUNK) {
    const chunk = messageIds.slice(i, i + OPENCODE_PART_CHUNK);
    const placeholders = chunk.map(() => '?').join(',');
    const partRows = src
      .prepare(
        `SELECT message_id, json_extract(data, '$.type') AS ptype, json_extract(data, '$.time.start') AS t_start, json_extract(data, '$.time.end') AS t_end FROM part WHERE message_id IN (${placeholders}) AND json_extract(data, '$.type') IN ('reasoning', 'text') LIMIT 50000`,
      )
      .all(...chunk);
    for (const pr of partRows) {
      let bucket = byMsg.get(pr.message_id);
      if (!bucket) {
        bucket = { reasoning: [], text: [] };
        byMsg.set(pr.message_id, bucket);
      }
      const entry = { start: numOrNull(pr.t_start), end: numOrNull(pr.t_end) };
      if (pr.ptype === 'reasoning') bucket.reasoning.push(entry);
      else if (pr.ptype === 'text') bucket.text.push(entry);
    }
  }
  return byMsg;
}

function computeOpencodeLegacyTiming(reqStart, completedMs, outTok, reasoning, parts, finish = null) {
  let firstReason = null;
  let firstText = null;
  const intervals = [];
  const reasoningIntervals = [];

  if (parts) {
    for (const p of parts.reasoning) {
      if (p.start !== null && reqStart > 0 && p.start >= reqStart) {
        if (firstReason === null || p.start < firstReason) firstReason = p.start;
      }
      if (p.start !== null && p.end !== null && p.end > p.start) {
        intervals.push([p.start, p.end]);
        reasoningIntervals.push([p.start, p.end]);
      }
    }
    for (const p of parts.text) {
      if (p.start !== null && reqStart > 0 && p.start >= reqStart) {
        if (firstText === null || p.start < firstText) firstText = p.start;
      }
      if (p.start !== null && p.end !== null && p.end > p.start) {
        intervals.push([p.start, p.end]);
      }
    }
  }

  let firstTok = null;
  if (firstReason !== null && firstText !== null) firstTok = Math.min(firstReason, firstText);
  else firstTok = firstReason ?? firstText;

  const latency_ms =
    completedMs !== null && reqStart > 0 && completedMs >= reqStart
      ? Math.max(0, Math.round(completedMs - reqStart))
      : null;

  const rawTtfr = firstReason !== null && reqStart > 0 ? Math.max(1, Math.round(firstReason - reqStart)) : null;
  const rawTtfa = firstText !== null && reqStart > 0 ? Math.max(1, Math.round(firstText - reqStart)) : null;
  const rawTtft = firstTok !== null && reqStart > 0 ? Math.max(1, Math.round(firstTok - reqStart)) : null;

  const ttfr_ms = sanitizeTtftMs(rawTtfr, latency_ms);
  const ttfa_ms = sanitizeTtftMs(rawTtfa, latency_ms);
  const ttft_ms = sanitizeTtftMs(rawTtft, latency_ms);

  const genTokens = outTok + reasoning;
  const partMs = mergeIntervalsMs(intervals);
  const reasoningPartMs = mergeIntervalsMs(reasoningIntervals);
  const reasoning_duration_ms = reasoningPartMs > 0 ? Math.round(reasoningPartMs) : null;

  let speed = { tpot_ms: null, tok_per_sec: null, speed_confidence: 'unavailable' };
  // For tool-calls turns, reasoning+text parts exclude tool argument streaming tokens; prefer completed-firstTok span
  if (finish !== 'tool-calls' && partMs >= 250) {
    speed = computeSpeedMetrics(genTokens, partMs, {
      decodeMs: partMs,
      minMs: 250,
      minTokens: 8,
      maxTps: 800,
      measured: true,
    });
  }
  if (
    speed.tok_per_sec === null &&
    completedMs !== null &&
    firstTok !== null &&
    ttft_ms !== null &&
    completedMs - firstTok >= 250
  ) {
    speed = computeSpeedMetrics(genTokens, completedMs - firstTok, {
      decodeMs: completedMs - firstTok,
      minMs: 250,
      minTokens: 8,
      maxTps: 800,
      measured: finish !== 'tool-calls',
    });
  }

  return {
    ttft_ms,
    ttfr_ms,
    ttfa_ms,
    reasoning_duration_ms,
    tpot_ms: speed.tpot_ms,
    tok_per_sec: speed.tok_per_sec,
    speed_confidence: speed.speed_confidence,
    latency_ms,
  };
}

function computeOpencodeV2Timing(d, rowTimeCreated, outTok, reasoning) {
  const reqStart = num(d.time?.created) || num(rowTimeCreated);
  const streamEnd = numOrNull(d.time?.streamed ?? d.time?.completed);
  let firstReason = null;
  let firstText = null;

  if (Array.isArray(d.content)) {
    for (const item of d.content) {
      if (!item || typeof item !== 'object') continue;
      const itemCreated = numOrNull(item.time?.created);
      if (itemCreated === null || (reqStart > 0 && itemCreated < reqStart)) continue;
      if (item.type === 'reasoning') {
        if (firstReason === null || itemCreated < firstReason) firstReason = itemCreated;
      } else if (item.type === 'text') {
        if (firstText === null || itemCreated < firstText) firstText = itemCreated;
      }
    }
  }

  let firstTok = null;
  if (firstReason !== null && firstText !== null) firstTok = Math.min(firstReason, firstText);
  else firstTok = firstReason ?? firstText;

  const latency_ms =
    streamEnd !== null && reqStart > 0 && streamEnd >= reqStart
      ? Math.max(0, Math.round(streamEnd - reqStart))
      : null;

  const rawTtfr = firstReason !== null && reqStart > 0 ? Math.max(1, Math.round(firstReason - reqStart)) : null;
  const rawTtfa = firstText !== null && reqStart > 0 ? Math.max(1, Math.round(firstText - reqStart)) : null;
  const rawTtft = firstTok !== null && reqStart > 0 ? Math.max(1, Math.round(firstTok - reqStart)) : null;

  const ttfr_ms = sanitizeTtftMs(rawTtfr, latency_ms);
  const ttfa_ms = sanitizeTtftMs(rawTtfa, latency_ms);
  const ttft_ms = sanitizeTtftMs(rawTtft, latency_ms);

  let decodeMs = 0;
  let measured = false;
  if (streamEnd !== null) {
    if (firstTok !== null && ttft_ms !== null && streamEnd > firstTok) {
      decodeMs = streamEnd - firstTok;
      measured = true;
    } else if (reqStart > 0 && streamEnd > reqStart) {
      decodeMs = streamEnd - reqStart;
      measured = false;
    }
  }
  const speed = computeSpeedMetrics(outTok + reasoning, latency_ms ?? 0, {
    decodeMs,
    minMs: 250,
    minTokens: 8,
    maxTps: 800,
    measured,
  });

  return {
    ttft_ms,
    ttfr_ms,
    ttfa_ms,
    reasoning_duration_ms: null,
    tpot_ms: speed.tpot_ms,
    tok_per_sec: speed.tok_per_sec,
    speed_confidence: speed.speed_confidence,
    latency_ms,
    streamEnd,
  };
}

export function collectOpencode(db, opts = {}) {
  const res = emptyResult('opencode');
  const paths = resolveLocalPaths(opts.customPaths);
  const file = opts.opencodeDb || findOpencodeDb(paths.opencodeDirs);
  if (!file) {
    res.notes.push('opencode: opencode.db not found');
    return res;
  }
  const src = openReadOnly(file);
  if (!src) {
    res.errors.push('opencode: could not open opencode.db read-only');
    return res;
  }
  try {
    const known = knownModelSet(db);
    const ctx = contextWindows(db);
    const milestoneMs = milestoneOf(db, opts);
    const dirTag = path.basename(path.dirname(file));
    const maxRows = opts.maxRows ?? 500000;
    const emittedDedupKeys = new Set();
    // Cross-session clone/fork dedup map: dedup_sig -> first session_id seen
    const seenSigSession = new Map();
    let clonedSkipped = 0;
    let legacyChanged = 0;
    let v2Changed = 0;

    // Seed cross-run dedup_sig awareness from DB when dedup_sig column is available
    if (db) {
      try {
        const reqCols = tableColumns(db, 'requests');
        if (reqCols.includes('dedup_sig')) {
          const existing = db
            .prepare("SELECT dedup_sig, session_id FROM requests WHERE source_tool = 'opencode' AND dedup_sig IS NOT NULL LIMIT 250000")
            .all();
          for (const er of existing) {
            if (er.dedup_sig && !seenSigSession.has(er.dedup_sig)) {
              seenSigSession.set(er.dedup_sig, er.session_id || '');
            }
          }
        }
      } catch (err) {
        debugLog(err, 'collectOpencode:seedDedupSig');
      }
    }

    /* ---- Pass 1: Legacy `message` + `part` schema ---- */
    if (hasTable(src, 'message')) {
      const key = `opencode:${dirTag}`;
      const cur = getCursor(db, key);
      const last = num(cur.last_id, 0);
      const lastMsgId = typeof cur.extra?.lastMsgId === 'string' ? cur.extra.lastMsgId : '';
      const msgCols = tableColumns(src, 'message');
      const timeCol = msgCols.includes('time_updated') ? 'time_updated' : 'time_created';
      const rows = last > 0 && lastMsgId
        ? src
            .prepare(
              `SELECT id, session_id, time_created, ${timeCol} AS time_updated, data FROM message
                WHERE (${timeCol} > ?) OR (${timeCol} = ? AND id > ?)
                ORDER BY ${timeCol} ASC, id ASC LIMIT ?`,
            )
            .all(last, last, lastMsgId, maxRows)
        : src
            .prepare(
              `SELECT id, session_id, time_created, ${timeCol} AS time_updated, data FROM message WHERE ${timeCol} > ? ORDER BY ${timeCol} ASC, id ASC LIMIT ?`,
            )
            .all(last, maxRows);
      legacyChanged = rows.length;

      // session metadata: ONLY these columns (never the credential/account tables)
      const sessions = new Map();
      if (hasTable(src, 'session')) {
        const sessCols = tableColumns(src, 'session');
        const sel = ['id', 'parent_id', 'directory', 'title'].filter((c) => sessCols.includes(c)).join(', ');
        if (sel) {
          for (const s of src.prepare(`SELECT ${sel} FROM session LIMIT 50000`).all()) sessions.set(s.id, s);
        }
      }

      const parsedRows = [];
      const assistantIds = [];
      let maxUpdated = last;
      let maxUpdatedId = lastMsgId;
      for (const m of rows) {
        const tu = num(m.time_updated);
        if (tu > maxUpdated || (tu === maxUpdated && String(m.id || '') > maxUpdatedId)) {
          maxUpdated = tu;
          maxUpdatedId = String(m.id || '');
        }
        const d = parseJsonSafe(m.data);
        if (!d || d.role !== 'assistant') continue;
        parsedRows.push({ m, d });
        assistantIds.push(m.id);
      }

      const partTimings = loadOpencodePartTimings(src, assistantIds);

      for (const { m, d } of parsedRows) {
        const tk = d.tokens || {};
        const inTok = num(tk.input);
        const outTok = num(tk.output);
        const reasoning = num(tk.reasoning);
        const cr = num(tk.cache?.read);
        const cw = num(tk.cache?.write);
        if (inTok + outTok + reasoning + cr + cw <= 0) continue;
        const completed = d.time?.completed;
        if (!completed && !(inTok + outTok > 0)) continue;
        const rawModel = d.modelID || d.model?.modelID || d.model?.id || null;
        const { model_id, effort } = resolveModel(rawModel || 'unknown', known);
        const reqStart = num(d.time?.created) || num(m.time_created);
        const created = toIso(reqStart || m.time_created);
        const completedIso = toIso(completed);
        const dedup_sig = makeDedupSig('opencode', created, model_id, inTok, outTok, cr);
        const prevSess = seenSigSession.get(dedup_sig);
        if (prevSess !== undefined && prevSess !== (m.session_id || '')) {
          clonedSkipped++;
          continue;
        }
        if (prevSess === undefined) seenSigSession.set(dedup_sig, m.session_id || '');

        const sess = sessions.get(m.session_id) || {};
        const timing = computeOpencodeLegacyTiming(
          reqStart,
          numOrNull(completed),
          outTok,
          reasoning,
          partTimings.get(m.id),
          d.finish || null,
        );
        const dedup_key = `opencode:${m.id}`;
        emittedDedupKeys.add(dedup_key);

        res.events.push({
          dedup_key,
          dedup_sig,
          source_tool: 'opencode',
          created_at: created,
          completed_at: completedIso,
          session_id: m.session_id,
          account_id: d.providerID ? `opencode:${d.providerID}` : null,
          model_id,
          raw_model: rawModel,
          provider: d.providerID || null,
          endpoint_mode: 'unknown',
          endpoint: null,
          input_tokens: inTok,
          output_tokens: outTok,
          cache_read_tokens: cr,
          cache_write_tokens: cw,
          reasoning_tokens: reasoning,
          context_tokens: inTok + cr + cw,
          context_window: ctx.get(model_id) ?? null,
          window_source: 'model_seed',
          ttft_ms: timing.ttft_ms,
          ttfr_ms: timing.ttfr_ms,
          ttfa_ms: timing.ttfa_ms,
          reasoning_duration_ms: timing.reasoning_duration_ms,
          tpot_ms: timing.tpot_ms,
          tok_per_sec: timing.tok_per_sec,
          speed_confidence: timing.speed_confidence,
          latency_ms: timing.latency_ms,
          is_probe: 0,
          reported_cost_usd: numOrNull(d.cost),
          status: d.error ? 'error' : 'ok',
          era: mkEra(created, milestoneMs),
          workspace: d.path?.cwd || sess.directory || null,
          title: sess.title || null,
          parent_session_id: sess.parent_id || null,
          agent_name: d.agent || d.mode || null,
          effort: d.variant || effort || null,
          meta_json: JSON.stringify({
            finish: d.finish || undefined,
            error: d.error?.name || undefined,
            speed_confidence: timing.speed_confidence,
            schema: 'v1',
          }),
        });
      }
      if (rows.length) {
        res.cursorUpdates.push({
          key,
          last_id: String(maxUpdated),
          line_no: rows.length,
          extra: { lastMsgId: maxUpdatedId },
        });
      }
    }

    /* ---- Pass 2: OpenCode v2 `session_message` + `session_v2` schema ---- */
    if (hasTable(src, 'session_message')) {
      const keyV2 = `opencode_v2:${dirTag}`;
      const curV2 = getCursor(db, keyV2);
      const lastV2 = num(curV2.last_id, 0);
      const lastMsgIdV2 = typeof curV2.extra?.lastMsgId === 'string' ? curV2.extra.lastMsgId : '';
      const smCols = tableColumns(src, 'session_message');
      const timeColV2 = smCols.includes('time_updated') ? 'time_updated' : 'time_created';
      const hasSessV2 = hasTable(src, 'session_v2');
      const svCols = hasSessV2 ? tableColumns(src, 'session_v2') : [];

      const selectParts = [
        'sm.id',
        'sm.session_id',
        'sm.type',
        'sm.time_created',
        `sm.${timeColV2} AS time_updated`,
        'sm.data',
      ];
      if (hasSessV2) {
        if (svCols.includes('title')) selectParts.push('sv.title AS sess_title');
        if (svCols.includes('directory')) selectParts.push('sv.directory AS sess_directory');
        if (svCols.includes('parent_id')) selectParts.push('sv.parent_id AS sess_parent_id');
        if (svCols.includes('fork_session_id')) selectParts.push('sv.fork_session_id AS sess_fork_id');
      }
      const joinSql = hasSessV2 ? 'LEFT JOIN session_v2 sv ON sv.id = sm.session_id ' : '';
      const v2Rows = lastV2 > 0 && lastMsgIdV2
        ? src
            .prepare(
              `SELECT ${selectParts.join(', ')} FROM session_message sm ${joinSql}
                WHERE sm.type IN ('assistant', 'compaction')
                  AND ((sm.${timeColV2} > ?) OR (sm.${timeColV2} = ? AND sm.id > ?))
                ORDER BY sm.${timeColV2} ASC, sm.id ASC LIMIT ?`,
            )
            .all(lastV2, lastV2, lastMsgIdV2, maxRows)
        : src
            .prepare(
              `SELECT ${selectParts.join(', ')} FROM session_message sm ${joinSql}WHERE sm.type IN ('assistant', 'compaction') AND sm.${timeColV2} > ? ORDER BY sm.${timeColV2} ASC, sm.id ASC LIMIT ?`,
            )
            .all(lastV2, maxRows);
      v2Changed = v2Rows.length;

      let maxUpdatedV2 = lastV2;
      let maxUpdatedIdV2 = lastMsgIdV2;
      for (const sm of v2Rows) {
        const tu = num(sm.time_updated);
        if (tu > maxUpdatedV2 || (tu === maxUpdatedV2 && String(sm.id || '') > maxUpdatedIdV2)) {
          maxUpdatedV2 = tu;
          maxUpdatedIdV2 = String(sm.id || '');
        }
        const dedup_key = `opencode:${sm.id}`;
        if (emittedDedupKeys.has(dedup_key)) continue;
        const d = parseJsonSafe(sm.data);
        if (!d || typeof d !== 'object') continue;
        const tk = d.tokens || {};
        const inTok = num(tk.input);
        const outTok = num(tk.output);
        const reasoning = num(tk.reasoning);
        const cr = num(tk.cache?.read);
        const cw = num(tk.cache?.write);
        if (inTok + outTok + reasoning + cr + cw <= 0) continue;

        const rawModel = d.model?.id || d.modelID || d.model?.modelID || null;
        const provider = d.model?.providerID || d.providerID || null;
        const variant = d.model?.variant || d.variant || null;
        const { model_id, effort } = resolveModel(rawModel || 'unknown', known);
        const timing = computeOpencodeV2Timing(d, sm.time_created, outTok, reasoning);
        const created = toIso(d.time?.created ?? sm.time_created);
        const completedIso = toIso(timing.streamEnd);
        const dedup_sig = makeDedupSig('opencode', created, model_id, inTok, outTok, cr);
        const prevSess = seenSigSession.get(dedup_sig);
        if (prevSess !== undefined && prevSess !== (sm.session_id || '')) {
          clonedSkipped++;
          continue;
        }
        if (prevSess === undefined) seenSigSession.set(dedup_sig, sm.session_id || '');
        emittedDedupKeys.add(dedup_key);

        res.events.push({
          dedup_key,
          dedup_sig,
          source_tool: 'opencode',
          created_at: created,
          completed_at: completedIso,
          session_id: sm.session_id,
          account_id: provider ? `opencode:${provider}` : null,
          model_id,
          raw_model: rawModel,
          provider,
          endpoint_mode: 'unknown',
          endpoint: null,
          input_tokens: inTok,
          output_tokens: outTok,
          cache_read_tokens: cr,
          cache_write_tokens: cw,
          reasoning_tokens: reasoning,
          context_tokens: inTok + cr + cw,
          context_window: ctx.get(model_id) ?? null,
          window_source: 'model_seed',
          ttft_ms: timing.ttft_ms,
          ttfr_ms: timing.ttfr_ms,
          ttfa_ms: timing.ttfa_ms,
          reasoning_duration_ms: timing.reasoning_duration_ms,
          tpot_ms: timing.tpot_ms,
          tok_per_sec: timing.tok_per_sec,
          speed_confidence: timing.speed_confidence,
          latency_ms: timing.latency_ms,
          is_probe: 0,
          reported_cost_usd: numOrNull(d.cost),
          status: d.error ? 'error' : 'ok',
          era: mkEra(created, milestoneMs),
          workspace: d.path?.cwd || sm.sess_directory || null,
          title: sm.sess_title || null,
          parent_session_id: sm.sess_parent_id || sm.sess_fork_id || null,
          agent_name: d.agent || d.mode || (sm.type === 'compaction' ? 'compaction' : null),
          effort: variant || effort || null,
          meta_json: JSON.stringify({
            finish: d.finish || undefined,
            error: d.error?.name || undefined,
            msg_type: sm.type || undefined,
            speed_confidence: timing.speed_confidence,
            schema: 'v2',
          }),
        });
      }
      if (v2Rows.length) {
        res.cursorUpdates.push({
          key: keyV2,
          last_id: String(maxUpdatedV2),
          line_no: v2Rows.length,
          extra: { lastMsgId: maxUpdatedIdV2 },
        });
      }
    }

    /* ---- Pass 3: One-time historical timing backfill for pre-v0.2 OpenCode rows ---- */
    const bfKey = `opencode_timing_v02b:${dirTag}`;
    if (db && getCursor(db, bfKey).last_id !== 'done') {
      try {
        const missingRows = db
          .prepare(
            "SELECT dedup_key FROM requests WHERE source_tool = 'opencode' AND ttft_ms IS NULL LIMIT 50000",
          )
          .all();
        const missingIds = [];
        for (const r of missingRows) {
          if (typeof r.dedup_key !== 'string' || !r.dedup_key.startsWith('opencode:')) continue;
          if (emittedDedupKeys.has(r.dedup_key)) continue;
          missingIds.push(r.dedup_key.slice('opencode:'.length));
        }

        const matchedIds = new Set();
        if (missingIds.length && hasTable(src, 'message')) {
          const legacyCandidates = [];
          for (let i = 0; i < missingIds.length; i += OPENCODE_PART_CHUNK) {
            const chunk = missingIds.slice(i, i + OPENCODE_PART_CHUNK);
            const placeholders = chunk.map(() => '?').join(',');
            const found = src
              .prepare(`SELECT id, time_created, data FROM message WHERE id IN (${placeholders}) LIMIT 50000`)
              .all(...chunk);
            for (const f of found) legacyCandidates.push(f);
          }
          const partMap = loadOpencodePartTimings(src, legacyCandidates.map((r) => r.id));
          for (const m of legacyCandidates) {
            const d = parseJsonSafe(m.data);
            if (!d || d.role !== 'assistant') continue;
            matchedIds.add(m.id);
            const tk = d.tokens || {};
            const reqStart = num(d.time?.created) || num(m.time_created);
            const timing = computeOpencodeLegacyTiming(
              reqStart,
              numOrNull(d.time?.completed),
              num(tk.output),
              num(tk.reasoning),
              partMap.get(m.id),
              d.finish || null,
            );
            if (
              timing.ttft_ms !== null ||
              timing.ttfr_ms !== null ||
              timing.ttfa_ms !== null ||
              timing.tpot_ms !== null ||
              timing.tok_per_sec !== null ||
              timing.latency_ms !== null
            ) {
              res.timingBackfills.push({
                dedup_key: `opencode:${m.id}`,
                ...timing,
              });
            }
          }
        }

        const remainingIds = missingIds.filter((id) => !matchedIds.has(id));
        if (remainingIds.length && hasTable(src, 'session_message')) {
          for (let i = 0; i < remainingIds.length; i += OPENCODE_PART_CHUNK) {
            const chunk = remainingIds.slice(i, i + OPENCODE_PART_CHUNK);
            const placeholders = chunk.map(() => '?').join(',');
            const found = src
              .prepare(`SELECT id, type, time_created, data FROM session_message WHERE id IN (${placeholders}) LIMIT 50000`)
              .all(...chunk);
            for (const sm of found) {
              if (sm.type !== 'assistant' && sm.type !== 'compaction') continue;
              const d = parseJsonSafe(sm.data);
              if (!d || typeof d !== 'object') continue;
              const tk = d.tokens || {};
              const timing = computeOpencodeV2Timing(d, sm.time_created, num(tk.output), num(tk.reasoning));
              if (
                timing.ttft_ms !== null ||
                timing.ttfr_ms !== null ||
                timing.ttfa_ms !== null ||
                timing.tpot_ms !== null ||
                timing.tok_per_sec !== null ||
                timing.latency_ms !== null
              ) {
                res.timingBackfills.push({
                  dedup_key: `opencode:${sm.id}`,
                  ttft_ms: timing.ttft_ms,
                  ttfr_ms: timing.ttfr_ms,
                  ttfa_ms: timing.ttfa_ms,
                  tpot_ms: timing.tpot_ms,
                  tok_per_sec: timing.tok_per_sec,
                  latency_ms: timing.latency_ms,
                });
              }
            }
          }
        }

        if (missingRows.length < 50000) {
          res.cursorUpdates.push({ key: bfKey, last_id: 'done', line_no: res.timingBackfills.length });
        }
      } catch (err) {
        debugLog(err, 'collectOpencode:timingBackfill');
      }
    }

    res.counts.opencode = res.events.length;
    res.notes.push(
      `opencode: v1=${legacyChanged}, v2=${v2Changed} changed messages, +${res.events.length} requests, ${clonedSkipped} cloned/forked dupes skipped, ${res.timingBackfills.length} timing backfills`,
    );
  } catch (e) {
    res.errors.push(`opencode: ${e.message}`);
  } finally {
    try {
      src.close();
    } catch (err) {
      debugLog(err, 'collectOpencode:close');
    }
  }
  return res;
}

/* ================================================================== */
/* Generic records (9Router JSONL / ingest_events.jsonl)               */
/* ================================================================== */

/** Normalize a loosely-shaped usage record (wiretok event shape, OpenAI, Anthropic or router style). */
export function normalizeGenericRecord(o, { defaultTool, known, ctx, milestoneMs, seed }) {
  if (!o || typeof o !== 'object') return null;
  const u = o.usage || {};
  const input = o.input_tokens ?? o.inputTokens ?? o.prompt_tokens ?? o.tokens_in ?? o.tokens_input ?? u.input_tokens ?? u.prompt_tokens;
  const output = o.output_tokens ?? o.outputTokens ?? o.completion_tokens ?? o.tokens_out ?? o.tokens_output ?? u.output_tokens ?? u.completion_tokens;
  const cacheRead =
    o.cache_read_tokens ?? o.cacheReadTokens ?? o.cached_tokens ?? o.tokens_cache_read ?? u.cache_read_input_tokens ??
    u.prompt_tokens_details?.cached_tokens ?? u.input_tokens_details?.cached_tokens ?? 0;
  const cacheWrite = o.cache_write_tokens ?? o.cacheWriteTokens ?? o.tokens_cache_creation ?? u.cache_creation_input_tokens ?? 0;
  const reasoning =
    o.reasoning_tokens ?? o.tokens_reasoning ?? u.output_tokens_details?.reasoning_tokens ?? u.completion_tokens_details?.reasoning_tokens ?? 0;
  if (input === undefined && output === undefined) return null;
  const rawModel = o.raw_model || o.model_id || o.model || null;
  const { model_id, effort } = resolveModel(rawModel || 'unknown', known);
  const created = toIso(o.created_at ?? o.timestamp ?? o.ts ?? o.time ?? o.createdAt);
  const tool = SOURCE_TOOLS.includes(o.source_tool) ? o.source_tool : defaultTool;
  const isInclusiveInput =
    o.input_includes_cache ??
    (o.prompt_tokens !== undefined || u.prompt_tokens !== undefined || u.input_tokens_details?.cached_tokens !== undefined);
  const isInclusiveOutput =
    o.reasoning_included_in_output ?? (o.completion_tokens !== undefined ||
    u.completion_tokens !== undefined ||
    u.output_tokens_details?.reasoning_tokens !== undefined ||
    u.completion_tokens_details?.reasoning_tokens !== undefined);
  const rawIn = num(input);
  const rawOut = num(output);
  const cr = num(cacheRead);
  const reas = num(reasoning);
  const inTok = numOrNull(o.uncached_input_tokens) ?? (isInclusiveInput ? Math.max(0, rawIn - cr - num(cacheWrite)) : rawIn);
  const outTok = isInclusiveOutput && reas > 0 && rawOut >= reas ? rawOut - reas : rawOut;
  const mode = ENDPOINT_MODES.includes(o.endpoint_mode) ? o.endpoint_mode : endpointModeFromId(o.id || o.response_id || o.request_id) || 'unknown';
  const rawTps = numOrNull(o.tok_per_sec ?? o.tokPerSec);
  const latMs = numOrNull(o.latency_ms ?? o.duration_ms ?? o.duration ?? o.latencyMs);
  const ttftMs = sanitizeTtftMs(o.ttft_ms ?? o.ttftMs, latMs);
  const ttfrMs = sanitizeTtftMs(o.ttfr_ms ?? o.ttfrMs, latMs);
  const ttfaMs = sanitizeTtftMs(o.ttfa_ms ?? o.ttfaMs, latMs);
  const queueWaitMs = numOrNull(o.queue_wait_ms ?? o.queueWaitMs);
  const addedWaitMs = numOrNull(o.added_wait_ms ?? o.addedWaitMs);
  const reasoningDurMs = numOrNull(o.reasoning_duration_ms ?? o.reasoningDurationMs);
  const toolDurMs = numOrNull(o.tool_duration_ms ?? o.toolDurationMs);
  const explicitConf =
    typeof o.speed_confidence === 'string' && ['measured', 'estimated', 'unavailable'].includes(o.speed_confidence.trim().toLowerCase())
      ? o.speed_confidence.trim().toLowerCase()
      : null;
  const isMeasured = explicitConf ? explicitConf === 'measured' : ttftMs !== null || tool === 'tee-proxy';
  const guardedSpeed =
    rawTps !== null && rawTps > 0 && rawTps <= 800
      ? {
          tpot_ms: numOrNull(o.tpot_ms ?? o.tpotMs),
          tok_per_sec: rawTps,
          speed_confidence: explicitConf || (isMeasured ? 'measured' : 'estimated'),
        }
      : computeSpeedMetrics(outTok + reas, latMs ?? 0, {
          ttftMs,
          queueWaitMs,
          addedWaitMs,
          toolDurationMs: toolDurMs,
          reasoningDurationMs: reasoningDurMs,
          minMs: 250,
          minTokens: 8,
          maxTps: 800,
          measured: isMeasured,
        });
  const response_id =
    typeof o.response_id === 'string' && o.response_id.trim()
      ? o.response_id.trim()
      : typeof o.responseId === 'string' && o.responseId.trim()
        ? o.responseId.trim()
        : null;
  return {
    dedup_key: o.dedup_key || `${tool}:${o.id || o.request_id || o.response_id || sha1(seed)}`,
    dedup_sig: o.dedup_sig || makeDedupSig(tool, created, model_id, inTok, outTok, cr),
    response_id,
    source_tool: tool,
    created_at: created,
    completed_at: toIso(o.completed_at),
    session_id: o.session_id ?? o.sessionId ?? o.conversation_id ?? null,
    account_id: o.account_id ?? o.account ?? o.email ?? null,
    account_email: o.account_email ?? o.email ?? null,
    model_id,
    raw_model: rawModel,
    provider: o.provider ?? null,
    endpoint_mode: mode,
    endpoint: o.endpoint ?? o.path ?? null,
    input_tokens: inTok,
    output_tokens: outTok,
    cache_read_tokens: cr,
    cache_write_tokens: num(cacheWrite),
    cache_write_5m_tokens: numOrNull(o.cache_write_5m_tokens) ?? undefined,
    cache_write_1h_tokens: numOrNull(o.cache_write_1h_tokens) ?? undefined,
    reasoning_tokens: reas,
    compressed_tokens: numOrNull(o.compressed_tokens ?? o.tokens_compressed),
    context_tokens: o.context_tokens !== undefined ? num(o.context_tokens) : inTok + cr + num(cacheWrite),
    context_window: numOrNull(o.context_window) ?? ctx.get(model_id) ?? null,
    window_source: numOrNull(o.context_window) > 0 ? 'reported' : 'model_seed',
    ttft_ms: ttftMs,
    ttfr_ms: ttfrMs,
    ttfa_ms: ttfaMs,
    queue_wait_ms: queueWaitMs,
    added_wait_ms: addedWaitMs,
    reasoning_duration_ms: reasoningDurMs,
    tool_duration_ms: toolDurMs,
    tpot_ms: guardedSpeed.tpot_ms,
    tok_per_sec: guardedSpeed.tok_per_sec,
    speed_confidence: guardedSpeed.speed_confidence,
    latency_ms: latMs,
    is_probe: inTok + outTok + cr + num(cacheWrite) + reas <= 0 ? 1 : 0,
    billed_cost_usd: numOrNull(o.billed_cost_usd),
    provider_cost_usd: numOrNull(o.provider_cost_usd),
    reported_cost_usd: numOrNull(o.reported_cost_usd ?? o.cost_usd ?? o.cost),
    combo_name: o.combo_name ?? null,
    status: o.status && typeof o.status === 'string' ? o.status : 'ok',
    era: o.era || mkEra(created, milestoneMs),
    workspace: o.workspace ?? o.cwd ?? null,
    title: o.title ?? null,
    parent_session_id: o.parent_session_id ?? null,
    agent_name: o.agent_name ?? null,
    effort: o.effort || effort || null,
    meta_json: typeof o.meta_json === 'string' ? o.meta_json : JSON.stringify({ imported: true }),
  };
}

function collectJsonlFile(db, res, file, key, ctxOpts) {
  const cur = getCursor(db, key);
  const r = readJsonlIncremental(file, cur);
  if (!r || (!r.lines.length && !r.reset)) return 0;
  let n = 0;
  for (const ln of r.lines) {
    if (!ln.text.trim()) continue;
    const o = parseJsonSafe(ln.text);
    const ev = normalizeGenericRecord(o, { ...ctxOpts, seed: `${key}:${ln.text}` });
    if (ev) {
      res.events.push(ev);
      n++;
    }
  }
  res.cursorUpdates.push({ key, byte_offset: r.newOffset, line_no: r.newLineNo, mtime_ms: Math.round(r.mtimeMs), size: r.size });
  return n;
}

/** <DATA_DIR>/ingest_events.jsonl (tee-proxy / manual ingest / hooks). */
export function collectIngest(db, opts = {}) {
  const res = emptyResult('manual-ingest');
  const file = opts.ingestFile || INGEST_EVENTS_LOG;
  if (!exists(file)) return res;
  try {
    const n = collectJsonlFile(db, res, file, 'ingest:events', {
      defaultTool: 'manual-ingest',
      known: knownModelSet(db),
      ctx: contextWindows(db),
      milestoneMs: milestoneOf(db, opts),
    });
    res.counts.ingest = n;
    res.notes.push(`ingest_events.jsonl: +${n}`);
  } catch (e) {
    res.errors.push(`ingest: ${e.message}`);
  }
  return res;
}

/** 9Router: any *.jsonl usage logs and SQLite files with a usage-like table (best-effort, read-only). */
export function collect9Router(db, opts = {}) {
  const res = emptyResult('9router');
  const paths = resolveLocalPaths(opts.customPaths);
  const dirs = (opts.router9Dirs || paths.router9Dirs).filter(exists);
  if (!dirs.length) {
    res.notes.push('9router: no data dir found');
    return res;
  }
  const ctxOpts = { defaultTool: '9router', known: knownModelSet(db), ctx: contextWindows(db), milestoneMs: milestoneOf(db, opts) };
  let n = 0;
  for (const dir of dirs) {
    for (const file of walkFiles(dir, (p, nme) => /(usage|request|call|log|history).*\.jsonl$/i.test(nme) || /\.jsonl$/i.test(nme), 4)) {
      if (isBlockedPath(file)) continue;
      try {
        n += collectJsonlFile(db, res, file, `9r:${file}`, ctxOpts);
      } catch (e) {
        res.errors.push(`9router[${path.basename(file)}]: ${e.message}`);
      }
    }
    for (const file of walkFiles(dir, (p, nme) => /\.(sqlite|sqlite3|db)$/i.test(nme) && !/auth|cred|cookie|secret/i.test(nme), 3)) {
      const s = openReadOnly(file);
      if (!s) continue;
      try {
        const tables = s
          .prepare("SELECT name FROM sqlite_master WHERE type='table' LIMIT 1000")
          .all()
          .map((t) => t.name)
          .filter((t) => /usage|request|call_log|history/i.test(t));
        for (const t of tables) {
          const cols = tableColumns(s, t);
          const hasTok = cols.some((c) => /tokens?_?(in|input|out|output)|prompt_tokens|completion_tokens|input_tokens|output_tokens/i.test(c));
          if (!hasTok) continue;
          const safeCols = cols.filter((c) => !/api_?key|access_?token|refresh_?token|id_?token|secret|password|cookie|credential|authorization/i.test(c));
          const ckey = `9r:${file}:${t}`;
          const cur = getCursor(db, ckey);
          const orderCol = cols.includes('id') ? 'id' : 'rowid';
          const rows = s
            .prepare(
              `SELECT ${orderCol === 'rowid' ? 'rowid AS _rid,' : ''} ${safeCols.map((c) => `"${c}"`).join(',')} FROM "${t}" WHERE ${orderCol === 'rowid' ? 'rowid' : '"id"'} > ? ORDER BY ${orderCol === 'rowid' ? 'rowid' : '"id"'} ASC LIMIT 200000`,
            )
            .all(num(cur.last_id, 0));
          for (const r of rows) {
            const rid = r.id ?? r._rid;
            const ev = normalizeGenericRecord(r, { ...ctxOpts, seed: `${ckey}:${rid}` });
            if (ev) {
              ev.dedup_key = `9r:${sha1(ckey)}:${rid}`;
              res.events.push(ev);
              n++;
            }
          }
          if (rows.length) {
            const lastRid = rows[rows.length - 1].id ?? rows[rows.length - 1]._rid;
            res.cursorUpdates.push({ key: ckey, last_id: String(lastRid), line_no: rows.length });
          }
        }
      } catch (e) {
        res.errors.push(`9router[${path.basename(file)}]: ${e.message}`);
      } finally {
        try {
          s.close();
        } catch (err) {
          debugLog(err, 'collect9Router:close');
        }
      }
    }
  }
  res.counts['9router'] = n;
  res.notes.push(`9router: +${n}`);
  return res;
}

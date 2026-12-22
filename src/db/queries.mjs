/**
 * Wiretok — Parameterized SQLite Queries, Batch Ingest, Overview Analytics & Export
 * Strictly uses parameterized prepared statements (`?`) across all operations.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { checkInStart } from './check-in.mjs';
import { pickStreamTelemetry } from '../forensics/fingerprint-engine.mjs';
import { deepScrubSecrets } from '../forensics/redaction.mjs';
import { maskPrivateText } from '../server/privacy.mjs';
import {
  DATA_DIR,
  DB_PATH,
  DEFAULT_FX_USD_TRY,
  HARNESS_DEFAULT_CONTEXT_WINDOWS,
  MAX_SANE_TOK_PER_SEC,
  MAX_SANE_TTFT_MS,
  SEED_MODELS,
  SPEED_CONFIDENCES,
  WATCH_MODES,
  isSafeObjectKey,
  isWildSpeed,
  isWildTtft,
  maskEmail,
  maskIdentifier,
  maskWorkspacePath,
  normalizeModelId,
  stripUtf8Bom,
} from '../contracts.mjs';
import {
  computeAccountValueStats,
  computeRequestCost,
  resolveModelPricing,
} from '../pricing/cost-engine.mjs';
import { LEGACY_PLACEHOLDER, CATALOG_WINDOW, catalogWindows } from './catalog.mjs';
import { prepareQuotaHistory } from './quota-outlook.mjs';
import { hasAnswer, judgeRequest } from '../forensics/passive-judge.mjs';
import { dayFormatter, HAS_TIMING_SQL, mostExpensiveFirst, readUsage } from './usage-index.mjs';
import { getUsdTry } from '../pricing/fx.mjs';

const SYNC_CURSOR_COLS = `
  source_key, cursor_key, source_tool, byte_offset, line_no, line_offset,
  last_id, last_rowid, last_timestamp, mtime_ms, size, extra_json, meta_json, updated_at
`;

const ACCOUNT_COLS = `
  account_id, source_tool, provider, email_or_label, display_name, auth_type,
  plan_type, monthly_fee_usd, daily_budget_usd, monthly_budget_usd, group_name,
  is_active, is_user_configured, detected_plan, detected_tier_source,
  detected_tier_confidence, fast_tier, quota_5h_remaining_pct, quota_5h_reset_at,
  quota_7d_remaining_pct, quota_7d_reset_at, metadata_json, created_at, updated_at
`;

// The v0.4 catalog uses NOT NULL rates. Reserve -1 for absent quotes, never for a free model.
const MODEL_COLS = `
  model_id, provider, display_name, ${CATALOG_WINDOW},
  ${['input', 'output', 'cache_read', 'cache_write', 'reasoning'].map(key =>
    `CASE WHEN NOT (${LEGACY_PLACEHOLDER}) THEN NULLIF(${key}_per_1m, -1) END AS ${key}_per_1m`
  ).join(', ')}, request_fee_usd,
  credit_multiplier, aa_intelligence, aa_coding, speed_tok_s, release_date,
  source, is_custom, updated_at
`;

const SESSION_COLS = `
  session_id, source_tool, account_id, title, workspace, parent_session_id,
  agent_name, group_id, primary_model_id, context_window, reported_context_window, latest_context_tokens,
  peak_context_tokens, instructions_tokens, compaction_count, last_compaction_at,
  last_compaction_step, last_compaction_summary_tokens, compacted_since_last_response,
  observed_compaction_peak, effort, detected_plan, metadata_json,
  total_requests, total_input_tokens, total_output_tokens,
  total_cache_read_tokens, total_cache_write_tokens, total_reasoning_tokens,
  total_api_list_cost_usd, total_billed_cost_usd, total_cache_savings_usd,
  era, started_at, last_event_at, run_status, not_fully_idle, killed, nesting_depth
`;

const REQUEST_COLS = `
  id, dedup_key, dedup_sig, merged_into_id, is_probe, speed_confidence,
  created_at, completed_at, era, source_tool, account_id,
  account_email, session_id, step_index, parent_session_id, agent_name, group_id,
  title, workspace, endpoint_mode, endpoint, combo_name, model_raw, raw_model,
  model_id, provider, effort, plan_type, input_tokens, uncached_input_tokens,
  output_tokens, cache_read_tokens, cache_write_tokens, cache_write_5m_tokens,
  cache_write_1h_tokens, cache_ttl_30m_tokens, cache_ttl_12h_tokens,
  reasoning_tokens, compressed_tokens, instructions_tokens, context_tokens,
  context_window, context_utilization, ttft_ms, ttfr_ms, ttfa_ms, tpot_ms,
  latency_ms, tok_per_sec, queue_wait_ms, added_wait_ms, reasoning_duration_ms,
  tool_duration_ms, pricing_status,
  CASE WHEN pricing_status NOT IN ('unknown','reported') THEN token_cost_usd END AS token_cost_usd,
  request_fee_usd, tool_surcharge_usd,
  CASE WHEN pricing_status NOT IN ('unknown','reported') THEN api_list_cost_usd END AS api_list_cost_usd,
  CASE WHEN pricing_status != 'unknown' THEN billed_cost_usd END AS billed_cost_usd,
  provider_cost_usd, reported_cost_usd,
  cache_savings_usd, compression_savings_usd, credit_multiplier, service_tier,
  prompt_cache_retention, safety_identifier, response_id, system_fingerprint,
  has_signature, authenticity_score, verdict, status, status_code, meta_json
`;

const SPEED_CONFIDENCE_SET = new Set(SPEED_CONFIDENCES);
const WATCH_MODE_SET = new Set(WATCH_MODES);
const PROBE_MODELS_SET = new Set(['connection-test', 'model-sync', 'health-check', 'healthcheck']);
const WARNING_SWITCHES = ['warn_quota', 'warn_model', 'warn_cost', 'warn_failing'];
const DEFAULT_ALERTS = Object.freeze({
  enabled: true,
  compaction_warn: true,
  compaction_crit: true,
  daily_budget_usd: 0,
  quota_low_pct: 15,
});
const DEFAULT_HUD_PREFS = Object.freeze({
  always_on_top: true,
  opacity: 0.94,
  compact: false,
  show_speed: true,
  show_eta: true,
});
const DEFAULT_AGY_COMPACT_HOOK = Object.freeze({
  mode: 'off',
  cooldown_minutes: 10,
  skip_subagents: true,
});
const AGY_COMPACT_HOOK_MODES = new Set(['off', 'notify', 'gate', 'auto_inject']);
const COMPACT_PATTERN_RE = /^[a-z0-9._:*/-]+$/i;
const ROLLING_WINDOW_HOURS = 5;
const ROLLING_WINDOW_MS = ROLLING_WINDOW_HOURS * 60 * 60 * 1000;
const ROLLING_WINDOW_MINUTES = ROLLING_WINDOW_HOURS * 60;

const FORENSIC_COLS = `
  id, capture_id, created_at, source_tool, endpoint_mode, base_url,
  requested_model, wire_model, self_reported_model, response_id,
  system_fingerprint, service_tier, prompt_cache_key, prompt_cache_retention,
  safety_identifier, has_signature, signature_length, input_tokens, output_tokens,
  cache_read_tokens, cache_write_tokens, cache_ttl_30m_tokens, cache_ttl_12h_tokens,
  reasoning_tokens, instructions_tokens, ttft_ms, ttfr_ms, ttfa_ms, tpot_ms,
  total_ms, tok_per_sec, chunk_count, jitter_ms, authenticity_score, verdict,
  attribution_json, headers_json, analysis_json, raw_excerpt
`;

const QUOTA_COLS = `
  id, quota_id, captured_at, source_tool, account_id, provider, model_id,
  tier_or_model, window_key, tokens_used, token_limit, limit_requests,
  remaining_requests, limit_tokens, remaining_tokens, remaining_pct,
  used_percent, window_start, window_reset, reset_at, is_exhausted,
  status, raw_json, meta_json, updated_at
`;

function debugLog(context, err) {
  if (process.env.WIRETOK_DEBUG) {
    process.stderr.write(`[wiretok] ${context}: ${err?.message || err}\n`);
  }
}

function parseBoolFlag(value, fallback = false) {
  if (value === undefined || value === null) return fallback;
  if (typeof value === 'boolean') return value;
  if (typeof value === 'number') return value !== 0;
  const s = String(value).trim().toLowerCase();
  if (['1', 'true', 'yes', 'on'].includes(s)) return true;
  if (['0', 'false', 'no', 'off', ''].includes(s)) return false;
  return fallback;
}

const average = (sum, count) => (count ? sum / count : null);

function toNullableNum(val) {
  if (val === null || val === undefined || val === '') return null;
  const n = Number(val);
  return Number.isFinite(n) ? n : null;
}

function roundNum(val, decimals = 6) {
  const n = Number(val);
  if (!Number.isFinite(n)) return 0;
  const f = 10 ** decimals;
  return Math.round(n * f) / f;
}

function quantile(sortedAsc, q) {
  if (!sortedAsc.length) return 0;
  if (sortedAsc.length === 1) return sortedAsc[0];
  const pos = (sortedAsc.length - 1) * q;
  const base = Math.floor(pos);
  const rest = pos - base;
  const next = sortedAsc[base + 1] !== undefined ? sortedAsc[base + 1] : sortedAsc[base];
  return sortedAsc[base] + rest * (next - sortedAsc[base]);
}

function inferDefaultPlanType(_sourceTool, authType, explicitPlan) {
  if (explicitPlan && ['api', 'subscription', 'free'].includes(explicitPlan)) {
    return explicitPlan;
  }
  const at = String(authType || '').toLowerCase();
  if (at === 'free') return 'free';
  return 'api';
}

/**
 * Get a value from the `meta` table.
 * @param {import('node:sqlite').DatabaseSync} db
 * @param {string} key
 * @param {string|null} [fallback=null]
 */
export function getMeta(db, key, fallback = null) {
  const row = db.prepare(`SELECT value FROM meta WHERE key = ? LIMIT 1`).get(String(key));
  return row && row.value !== undefined ? row.value : fallback;
}

/**
 * Set a value in the `meta` table.
 * @param {import('node:sqlite').DatabaseSync} db
 * @param {string} key
 * @param {string|number|boolean} value
 */
export function setMeta(db, key, value) {
  const now = new Date().toISOString();
  db.prepare(`
    INSERT INTO meta (key, value, updated_at)
    VALUES (?, ?, ?)
    ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
  `).run(String(key), String(value), now);
  return { key: String(key), value: String(value), updated_at: now };
}

export const setSetting = setMeta;

const FORENSICS_META_FIELDS = {
  forensics_profiles: ['id', 'name', 'baseUrl', 'protocol', 'model'],
  forensics_custom_tests: ['id', 'name', 'category', 'model_pattern', 'prompt', 'expected', 'match_mode', 'max_tokens'],
};

function cleanForensicsMetaItem(key, item) {
  if (!item || typeof item.id !== 'string' || !/^[\w-]{1,80}$/.test(item.id)) return null;
  const fields = FORENSICS_META_FIELDS[key];
  const extras = key === 'forensics_custom_tests' ? ['description'] : [];
  const forbidden = /^(apikey|token|secret|authorization|headers|password)$/i;
  const knownSecrets = Object.entries(item).filter(([name]) => forbidden.test(name.replace(/[-_]/g, '')))
    .map(([, value]) => value).filter((value) => typeof value === 'string');
  const allowed = {};
  for (const field of [...fields, ...extras]) {
    if (typeof item[field] === 'string' || (field === 'max_tokens' && Number.isInteger(item[field]))) {
      allowed[field] = item[field];
    }
  }
  const clean = deepScrubSecrets(allowed, knownSecrets);
  if (key === 'forensics_profiles') {
    try {
      const url = new URL(allowed.baseUrl);
      if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password || url.search || url.hash
        || clean.baseUrl !== allowed.baseUrl) return null;
      clean.baseUrl = url.toString().replace(/\/$/, '');
    } catch {
      return null;
    }
  } else clean.builtin = false;
  return clean;
}

export function listForensicsMeta(db, key) {
  if (!Object.hasOwn(FORENSICS_META_FIELDS, key)) throw new TypeError('Unknown forensics collection');
  const items = safeJsonParse(getMeta(db, key), []);
  if (!Array.isArray(items)) return [];
  return items.slice(0, 100).map((item) => cleanForensicsMetaItem(key, item)).filter(Boolean);
}

export function upsertForensicsMeta(db, key, item) {
  const items = listForensicsMeta(db, key);
  const safe = cleanForensicsMetaItem(key, item);
  if (!safe) return null;
  const index = items.findIndex(({ id }) => safe.id === id);
  if (index < 0 && items.length >= 100) return null;
  if (index >= 0) items[index] = safe;
  else items.push(safe);
  setMeta(db, key, JSON.stringify(items));
  return { item: safe, items };
}

export function deleteForensicsMeta(db, key, id) {
  const items = listForensicsMeta(db, key).filter((item) => item.id !== id);
  setMeta(db, key, JSON.stringify(items));
  return items;
}

function safeJsonParse(raw, fallback) {
  if (!raw || typeof raw !== 'string') return fallback;
  try {
    return JSON.parse(stripUtf8Bom(raw));
  } catch (err) {
    debugLog('safeJsonParse', err);
    return fallback;
  }
}

function toNullableNonNeg(val) {
  const n = toNullableNum(val);
  return n !== null && n >= 0 ? n : null;
}

function sanitizePlainObject(obj) {
  const out = Object.create(null);
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return out;
  for (const [k, v] of Object.entries(obj)) {
    if (!isSafeObjectKey(k) || k === '__proto__' || k === 'constructor' || k === 'prototype') continue;
    out[k] = v;
  }
  return out;
}

function sanitizeWindowOverrides(raw) {
  const clean = Object.create(null);
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return clean;
  for (const [k, v] of Object.entries(raw)) {
    if (!isSafeObjectKey(k) || k === '__proto__' || k === 'constructor' || k === 'prototype') continue;
    const key = String(k).trim();
    const num = Math.round(Number(v));
    if (key && Number.isFinite(num) && num >= 1024 && num <= 100_000_000) {
      clean[key] = num;
    }
  }
  return clean;
}

function sanitizeCustomPaths(raw) {
  const clean = Object.create(null);
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return clean;
  for (const [k, v] of Object.entries(raw)) {
    if (!isSafeObjectKey(k) || k === '__proto__' || k === 'constructor' || k === 'prototype') continue;
    const key = String(k).trim();
    if (!key) continue;
    if (typeof v === 'string' && v.trim()) {
      clean[key] = v.trim();
    } else if (Array.isArray(v)) {
      const arr = v.filter((x) => typeof x === 'string' && x.trim()).map((x) => x.trim());
      if (arr.length) clean[key] = arr;
    }
  }
  return clean;
}

function sanitizeCompactTargets(raw) {
  const clean = Object.create(null);
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return clean;
  for (const [k, v] of Object.entries(raw)) {
    if (!isSafeObjectKey(k) || k === '__proto__' || k === 'constructor' || k === 'prototype') continue;
    const key = String(k).trim().toLowerCase();
    if (!key || key.length > 120 || !COMPACT_PATTERN_RE.test(key)) continue;
    const num = Math.round(Number(v));
    if (Number.isFinite(num) && num >= 1024 && num <= 100_000_000) {
      clean[key] = num;
    }
  }
  return clean;
}

function sanitizeAgyCompactHook(raw, fallback = DEFAULT_AGY_COMPACT_HOOK) {
  const base = fallback || DEFAULT_AGY_COMPACT_HOOK;
  const baseSkip = base.skip_subagents !== undefined ? Boolean(base.skip_subagents) : true;
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { mode: base.mode, cooldown_minutes: base.cooldown_minutes, skip_subagents: baseSkip };
  }
  const clean = sanitizePlainObject(raw);
  const rawMode = clean.mode !== undefined ? String(clean.mode).trim().toLowerCase() : base.mode;
  const mode = AGY_COMPACT_HOOK_MODES.has(rawMode) ? rawMode : base.mode;
  const rawCooldown =
    clean.cooldown_minutes !== undefined ? Math.round(Number(clean.cooldown_minutes)) : base.cooldown_minutes;
  const cooldownMinutes = Number.isFinite(rawCooldown)
    ? Math.min(1440, Math.max(1, rawCooldown))
    : DEFAULT_AGY_COMPACT_HOOK.cooldown_minutes;
  const skipSubagents =
    clean.skip_subagents !== undefined ? Boolean(clean.skip_subagents) : baseSkip;
  return { mode, cooldown_minutes: cooldownMinutes, skip_subagents: skipSubagents };
}

function writeCompactPolicyFile(db, compactTargets, agyCompactHook, explicitDir) {
  let targetDir = explicitDir ? path.resolve(explicitDir) : null;
  if (!targetDir) {
    try {
      const list = db.prepare('PRAGMA database_list').all();
      const mainFile = list.find((r) => r.name === 'main')?.file || '';
      if (!mainFile) return false; // skip disk write for :memory: databases
      const resolvedMain = path.resolve(mainFile);
      targetDir = resolvedMain === path.resolve(DB_PATH) ? DATA_DIR : path.dirname(resolvedMain);
    } catch (err) {
      debugLog('writeCompactPolicyFile.pragma', err);
      return false;
    }
  }
  try {
    fs.mkdirSync(targetDir, { recursive: true });
    const realDir = fs.realpathSync(targetDir);
    const outPath = path.resolve(realDir, 'compact-policy.json');
    if (!outPath.startsWith(realDir + path.sep)) return false;
    const tmpPath = `${outPath}.tmp-${process.pid}-${Date.now()}`;
    const payload = JSON.stringify(
      {
        version: 1,
        updated_at: new Date().toISOString(),
        compact_targets: { ...compactTargets },
        agy_compact_hook: { ...agyCompactHook },
      },
      null,
      2
    );
    fs.writeFileSync(tmpPath, `${payload}\n`, 'utf8');
    const retryWait = new Int32Array(new SharedArrayBuffer(4));
    let written = false;
    let renamed = false;
    try {
      for (let attempt = 0; attempt < 3; attempt += 1) {
        try {
          fs.renameSync(tmpPath, outPath);
          renamed = true;
          written = true;
          break;
        } catch (renameErr) {
          const code = renameErr?.code;
          const isWinLock = code === 'EPERM' || code === 'EBUSY' || code === 'EACCES';
          if (isWinLock && attempt < 2) {
            Atomics.wait(retryWait, 0, 0, 15 * (attempt + 1));
            continue;
          }
          if (isWinLock) {
            fs.copyFileSync(tmpPath, outPath);
            written = true;
            break;
          }
          throw renameErr;
        }
      }
    } finally {
      if (!renamed) {
        try {
          if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
        } catch (unlinkErr) {
          debugLog('writeCompactPolicyFile.cleanup', unlinkErr);
        }
      }
    }
    return written;
  } catch (err) {
    debugLog('writeCompactPolicyFile', err);
    return false;
  }
}

/**
 * Resolve auto-compact token target using deterministic precedence:
 *   1. Exact `source:model`
 *   2. Longest wildcard prefix `source:<prefix>*`
 *   3. Source wildcard `source:*`
 *   (For `antigravity-ide`/`antigravity-cli`, also falls back to `antigravity:` rules)
 *   4. Exact `model`
 *   5. Longest model wildcard `<prefix>*`
 *   6. Global `*`
 * @param {string} sourceTool
 * @param {string} modelId
 * @param {Record<string, number>} compactTargets
 * @returns {{ tokens: number | null, rule: string | null }}
 */
export function resolveCompactTarget(sourceTool, modelId, compactTargets) {
  if (!compactTargets || typeof compactTargets !== 'object') {
    return { tokens: null, rule: null };
  }
  const entries = Object.entries(compactTargets).filter(
    ([k, v]) => isSafeObjectKey(k) && typeof v === 'number' && Number.isFinite(v) && v > 0
  );
  if (entries.length === 0) return { tokens: null, rule: null };

  const map = new Map(entries.map(([k, v]) => [k.toLowerCase(), Math.round(v)]));
  const src = String(sourceTool || '').trim().toLowerCase();
  const rawModel = String(modelId || '').trim().toLowerCase();
  const normModel = rawModel === '*' ? '*' : normalizeModelId(rawModel || 'unknown');
  const sourcesToTry =
    src && src !== 'antigravity' && src.startsWith('antigravity-') ? [src, 'antigravity'] : src ? [src] : [];

  for (const s of sourcesToTry) {
    if (normModel && normModel !== 'unknown' && normModel !== '*') {
      const exactKey = `${s}:${normModel}`;
      if (map.has(exactKey)) return { tokens: map.get(exactKey), rule: exactKey };

      let bestRule = null;
      let bestLen = -1;
      const srcPfx = `${s}:`;
      for (const [pattern] of map) {
        if (!pattern.startsWith(srcPfx) || !pattern.endsWith('*') || pattern === `${s}:*`) continue;
        const modelPrefix = pattern.slice(srcPfx.length, -1);
        if (modelPrefix && normModel.startsWith(modelPrefix)) {
          if (modelPrefix.length > bestLen || (modelPrefix.length === bestLen && pattern < bestRule)) {
            bestRule = pattern;
            bestLen = modelPrefix.length;
          }
        }
      }
      if (bestRule) return { tokens: map.get(bestRule), rule: bestRule };
    }

    const wildSrc = `${s}:*`;
    if (map.has(wildSrc)) return { tokens: map.get(wildSrc), rule: wildSrc };
  }

  if (normModel && normModel !== 'unknown' && normModel !== '*') {
    if (map.has(normModel)) return { tokens: map.get(normModel), rule: normModel };
    let bestModelRule = null;
    let bestModelLen = -1;
    for (const [pattern] of map) {
      if (pattern.includes(':') || !pattern.endsWith('*') || pattern === '*') continue;
      const prefix = pattern.slice(0, -1);
      if (prefix && normModel.startsWith(prefix)) {
        if (prefix.length > bestModelLen || (prefix.length === bestModelLen && pattern < bestModelRule)) {
          bestModelRule = pattern;
          bestModelLen = prefix.length;
        }
      }
    }
    if (bestModelRule) return { tokens: map.get(bestModelRule), rule: bestModelRule };
  }

  if (map.has('*')) return { tokens: map.get('*'), rule: '*' };
  return { tokens: null, rule: null };
}

function sanitizeStringArray(raw) {
  if (!Array.isArray(raw)) return [];
  return [...new Set(raw.filter((s) => typeof s === 'string' && s.trim()).map((s) => s.trim()))];
}

function normalizeSpeedConfidence(raw, fallback = 'unknown') {
  if (!raw || typeof raw !== 'string') return fallback;
  const s = raw.trim().toLowerCase();
  return SPEED_CONFIDENCE_SET.has(s) ? s : fallback;
}

function detectEventIsProbe(ev, normModelId, rawModel, totalTokens) {
  if (ev.is_probe !== undefined && ev.is_probe !== null) {
    return parseBoolFlag(ev.is_probe, false) ? 1 : 0;
  }
  const src = String(ev.source_tool || '');
  if (src === 'active-prober' || src === 'cli-probe') return 1;
  const ep = String(ev.endpoint || '').toLowerCase();
  if (ep.includes('/api/providers/') || ep.includes('count_tokens') || ep.endsWith('/health')) {
    return 1;
  }
  if (PROBE_MODELS_SET.has(String(normModelId || '').toLowerCase()) || PROBE_MODELS_SET.has(String(rawModel || '').toLowerCase())) {
    return 1;
  }
  if (src === 'omniroute' && totalTokens === 0) return 1;
  return 0;
}

/**
 * Get global settings from `meta`.
 * @param {import('node:sqlite').DatabaseSync} db
 */
export function getSettings(db) {
  const milestoneAt = getMeta(db, 'milestone_at', new Date().toISOString());
  const fxUsdTry = getUsdTry(db);
  const privacyMask = parseBoolFlag(getMeta(db, 'privacy_mask', '1'), true);
  const collectionPaused = parseBoolFlag(getMeta(db, 'collection_paused', '0'), false);
  const disabledSources = sanitizeStringArray(safeJsonParse(getMeta(db, 'disabled_sources', '[]'), []));
  const pollRaw = Math.round(Number(getMeta(db, 'poll_interval_ms', '6000')) || 6000);
  const pollIntervalMs = Math.min(300_000, Math.max(2000, pollRaw));
  const contextWindowOverrides = sanitizeWindowOverrides(
    safeJsonParse(getMeta(db, 'context_window_overrides', '{}'), {})
  );
  const compactTargets = sanitizeCompactTargets(
    safeJsonParse(getMeta(db, 'compact_targets', '{}'), {})
  );
  const agyCompactHook = sanitizeAgyCompactHook(
    safeJsonParse(getMeta(db, 'agy_compact_hook', '{}'), {}),
    DEFAULT_AGY_COMPACT_HOOK
  );
  const warnRaw = Math.round(Number(getMeta(db, 'compaction_warn_pct', '65')) || 65);
  const compactionWarnPct = Math.min(95, Math.max(10, warnRaw));
  const critRaw = Math.round(Number(getMeta(db, 'compaction_crit_pct', '80')) || 80);
  const compactionCritPct = Math.min(99, Math.max(compactionWarnPct + 1, critRaw));
  const hideProbes = parseBoolFlag(getMeta(db, 'hide_probes', '1'), true);
  const mergeProxyHops = parseBoolFlag(getMeta(db, 'merge_proxy_hops', '1'), true);
  const rawCurrency = String(getMeta(db, 'currency', 'USD') || 'USD').toUpperCase();
  const currency = ['USD', 'TRY', 'BOTH'].includes(rawCurrency) ? rawCurrency : 'USD';
  const parsedAlerts = sanitizePlainObject(safeJsonParse(getMeta(db, 'alerts', '{}'), {}));
  const alerts = {
    enabled: parsedAlerts.enabled !== undefined ? Boolean(parsedAlerts.enabled) : DEFAULT_ALERTS.enabled,
    compaction_warn:
      parsedAlerts.compaction_warn !== undefined
        ? Boolean(parsedAlerts.compaction_warn)
        : DEFAULT_ALERTS.compaction_warn,
    compaction_crit:
      parsedAlerts.compaction_crit !== undefined
        ? Boolean(parsedAlerts.compaction_crit)
        : DEFAULT_ALERTS.compaction_crit,
    ...Object.fromEntries(WARNING_SWITCHES.map((key) => [key, parsedAlerts[key] !== undefined ? Boolean(parsedAlerts[key]) : true])),
    daily_budget_usd: Math.max(0, Number(parsedAlerts.daily_budget_usd ?? DEFAULT_ALERTS.daily_budget_usd) || 0),
    quota_low_pct: Math.min(
      100,
      Math.max(1, Number(parsedAlerts.quota_low_pct ?? DEFAULT_ALERTS.quota_low_pct) || 15)
    ),
  };
  const parsedHud = sanitizePlainObject(safeJsonParse(getMeta(db, 'hud_prefs', '{}'), {}));
  const hudOpacity = Number(parsedHud.opacity ?? DEFAULT_HUD_PREFS.opacity);
  const hudPrefs = {
    always_on_top:
      parsedHud.always_on_top !== undefined ? Boolean(parsedHud.always_on_top) : DEFAULT_HUD_PREFS.always_on_top,
    opacity: Number.isFinite(hudOpacity) ? Math.min(1, Math.max(0.3, roundNum(hudOpacity, 2))) : 0.94,
    compact: parsedHud.compact !== undefined ? Boolean(parsedHud.compact) : DEFAULT_HUD_PREFS.compact,
    show_speed: parsedHud.show_speed !== undefined ? Boolean(parsedHud.show_speed) : DEFAULT_HUD_PREFS.show_speed,
    show_eta: parsedHud.show_eta !== undefined ? Boolean(parsedHud.show_eta) : DEFAULT_HUD_PREFS.show_eta,
  };
  const customPaths = sanitizeCustomPaths(safeJsonParse(getMeta(db, 'custom_paths', '{}'), {}));
  const recentRaw = Math.round(Number(getMeta(db, 'recent_limit', '6')) || 6);
  const recentLimit = Math.min(50, Math.max(1, recentRaw));
  const useRustScanner = parseBoolFlag(getMeta(db, 'use_rust_scanner', '0'), false);
  const rawWatchMode = String(getMeta(db, 'watch_mode', 'auto') || 'auto').trim().toLowerCase();
  const watchMode = WATCH_MODE_SET.has(rawWatchMode) ? rawWatchMode : 'auto';
  const modelsSyncedAt = getMeta(db, 'models_synced_at', null);
  const fxUpdatedAt = getMeta(db, 'fx_updated_at', null);

  return {
    milestone_at: milestoneAt,
    milestoneAt,
    collection_paused: collectionPaused,
    disabled_sources: disabledSources,
    poll_interval_ms: pollIntervalMs,
    watch_mode: watchMode,
    context_window_overrides: contextWindowOverrides,
    compact_targets: compactTargets,
    agy_compact_hook: agyCompactHook,
    compaction_warn_pct: compactionWarnPct,
    compaction_crit_pct: compactionCritPct,
    hide_probes: hideProbes,
    merge_proxy_hops: mergeProxyHops,
    privacy_mask: privacyMask,
    privacyMask,
    currency,
    fx_usd_try: fxUsdTry,
    fxUsdTry,
    alerts,
    hud_prefs: hudPrefs,
    custom_paths: customPaths,
    recent_limit: recentLimit,
    use_rust_scanner: useRustScanner,
    models_synced_at: modelsSyncedAt,
    fx_updated_at: fxUpdatedAt,
  };
}

/**
 * Update persistent global settings in `meta`.
 * When `milestone_at` is updated, recalculates `era` across `requests` and `sessions`.
 * @param {import('node:sqlite').DatabaseSync} db
 * @param {object} patch
 */
export function updateSettings(db, patch = {}) {
  if (!patch || typeof patch !== 'object' || Array.isArray(patch)) {
    return getSettings(db);
  }
  const current = getSettings(db);

  if (patch.fx_usd_try !== undefined || patch.fxUsdTry !== undefined) {
    const fx = Number(patch.fx_usd_try ?? patch.fxUsdTry);
    if (Number.isFinite(fx) && fx > 0) {
      setMeta(db, 'fx_usd_try', String(roundNum(fx, 4)));
      setMeta(db, 'fx_updated_at', new Date().toISOString());
    }
  }

  if (patch.privacy_mask !== undefined || patch.privacyMask !== undefined) {
    const pm = parseBoolFlag(patch.privacy_mask ?? patch.privacyMask, true);
    setMeta(db, 'privacy_mask', pm ? '1' : '0');
    setMeta(db, 'v02_privacy_default', '1');
  }

  if (patch.collection_paused !== undefined || patch.collectionPaused !== undefined) {
    const paused = parseBoolFlag(patch.collection_paused ?? patch.collectionPaused, false);
    setMeta(db, 'collection_paused', paused ? '1' : '0');
  }

  if (patch.disabled_sources !== undefined || patch.disabledSources !== undefined) {
    const list = sanitizeStringArray(patch.disabled_sources ?? patch.disabledSources);
    setMeta(db, 'disabled_sources', JSON.stringify(list));
  }

  if (patch.poll_interval_ms !== undefined || patch.pollIntervalMs !== undefined) {
    const ms = Math.round(Number(patch.poll_interval_ms ?? patch.pollIntervalMs));
    if (Number.isFinite(ms)) {
      setMeta(db, 'poll_interval_ms', String(Math.min(300_000, Math.max(2000, ms))));
    }
  }

  if (patch.context_window_overrides !== undefined || patch.contextWindowOverrides !== undefined) {
    const clean = sanitizeWindowOverrides(patch.context_window_overrides ?? patch.contextWindowOverrides);
    setMeta(db, 'context_window_overrides', JSON.stringify(clean));
  }

  let compactPolicyChanged = false;
  if (patch.compact_targets !== undefined || patch.compactTargets !== undefined) {
    const clean = sanitizeCompactTargets(patch.compact_targets ?? patch.compactTargets);
    setMeta(db, 'compact_targets', JSON.stringify(clean));
    compactPolicyChanged = true;
  }

  if (patch.agy_compact_hook !== undefined || patch.agyCompactHook !== undefined) {
    const clean = sanitizeAgyCompactHook(
      patch.agy_compact_hook ?? patch.agyCompactHook,
      current.agy_compact_hook
    );
    setMeta(db, 'agy_compact_hook', JSON.stringify(clean));
    compactPolicyChanged = true;
  }

  let nextWarn = current.compaction_warn_pct;
  if (patch.compaction_warn_pct !== undefined || patch.compactionWarnPct !== undefined) {
    const w = Math.round(Number(patch.compaction_warn_pct ?? patch.compactionWarnPct));
    if (Number.isFinite(w)) {
      nextWarn = Math.min(95, Math.max(10, w));
      setMeta(db, 'compaction_warn_pct', String(nextWarn));
    }
  }

  if (patch.compaction_crit_pct !== undefined || patch.compactionCritPct !== undefined) {
    const c = Math.round(Number(patch.compaction_crit_pct ?? patch.compactionCritPct));
    if (Number.isFinite(c)) {
      const nextCrit = Math.min(99, Math.max(nextWarn + 1, c));
      setMeta(db, 'compaction_crit_pct', String(nextCrit));
    }
  } else if (current.compaction_crit_pct <= nextWarn) {
    setMeta(db, 'compaction_crit_pct', String(Math.min(99, nextWarn + 1)));
  }

  if (patch.hide_probes !== undefined || patch.hideProbes !== undefined) {
    const hp = parseBoolFlag(patch.hide_probes ?? patch.hideProbes, true);
    setMeta(db, 'hide_probes', hp ? '1' : '0');
  }

  if (patch.merge_proxy_hops !== undefined || patch.mergeProxyHops !== undefined) {
    const mph = parseBoolFlag(patch.merge_proxy_hops ?? patch.mergeProxyHops, true);
    setMeta(db, 'merge_proxy_hops', mph ? '1' : '0');
  }

  if (patch.currency !== undefined) {
    const cur = String(patch.currency || '').trim().toUpperCase();
    if (['USD', 'TRY', 'BOTH'].includes(cur)) {
      setMeta(db, 'currency', cur);
    }
  }

  if (patch.alerts !== undefined && patch.alerts && typeof patch.alerts === 'object') {
    const clean = sanitizePlainObject(patch.alerts);
    const merged = {
      ...current.alerts,
      ...(clean.enabled !== undefined ? { enabled: Boolean(clean.enabled) } : {}),
      ...(clean.compaction_warn !== undefined ? { compaction_warn: Boolean(clean.compaction_warn) } : {}),
      ...(clean.compaction_crit !== undefined ? { compaction_crit: Boolean(clean.compaction_crit) } : {}),
      ...Object.fromEntries(WARNING_SWITCHES.filter((key) => clean[key] !== undefined).map((key) => [key, Boolean(clean[key])])),
      ...(clean.daily_budget_usd !== undefined
        ? { daily_budget_usd: Math.max(0, Number(clean.daily_budget_usd) || 0) }
        : {}),
      ...(clean.quota_low_pct !== undefined
        ? { quota_low_pct: Math.min(100, Math.max(1, Number(clean.quota_low_pct) || 15)) }
        : {}),
    };
    setMeta(db, 'alerts', JSON.stringify(merged));
  }

  if (patch.hud_prefs !== undefined || patch.hudPrefs !== undefined) {
    const rawHud = patch.hud_prefs ?? patch.hudPrefs;
    if (rawHud && typeof rawHud === 'object') {
      const clean = sanitizePlainObject(rawHud);
      const op = clean.opacity !== undefined ? Number(clean.opacity) : current.hud_prefs.opacity;
      const merged = {
        ...current.hud_prefs,
        ...(clean.always_on_top !== undefined ? { always_on_top: Boolean(clean.always_on_top) } : {}),
        ...(Number.isFinite(op) ? { opacity: Math.min(1, Math.max(0.3, roundNum(op, 2))) } : {}),
        ...(clean.compact !== undefined ? { compact: Boolean(clean.compact) } : {}),
        ...(clean.show_speed !== undefined ? { show_speed: Boolean(clean.show_speed) } : {}),
        ...(clean.show_eta !== undefined ? { show_eta: Boolean(clean.show_eta) } : {}),
      };
      setMeta(db, 'hud_prefs', JSON.stringify(merged));
    }
  }

  if (patch.custom_paths !== undefined || patch.customPaths !== undefined) {
    const clean = sanitizeCustomPaths(patch.custom_paths ?? patch.customPaths);
    setMeta(db, 'custom_paths', JSON.stringify(clean));
  }

  if (patch.recent_limit !== undefined || patch.recentLimit !== undefined) {
    const rl = Math.round(Number(patch.recent_limit ?? patch.recentLimit));
    if (Number.isFinite(rl)) {
      setMeta(db, 'recent_limit', String(Math.min(50, Math.max(1, rl))));
    }
  }

  if (patch.use_rust_scanner !== undefined || patch.useRustScanner !== undefined) {
    const ur = parseBoolFlag(patch.use_rust_scanner ?? patch.useRustScanner, false);
    setMeta(db, 'use_rust_scanner', ur ? '1' : '0');
  }

  if (patch.watch_mode !== undefined || patch.watchMode !== undefined) {
    const wm = String(patch.watch_mode ?? patch.watchMode ?? '').trim().toLowerCase();
    if (WATCH_MODE_SET.has(wm)) {
      setMeta(db, 'watch_mode', wm);
    }
  }

  if (patch.milestone_at !== undefined || patch.milestoneAt !== undefined) {
    const rawMs = patch.milestone_at ?? patch.milestoneAt;
    const msIso = rawMs === 'now' || !rawMs ? new Date().toISOString() : String(rawMs).trim();
    db.exec('BEGIN');
    try {
      setMeta(db, 'milestone_at', msIso);
      db.prepare(`
        UPDATE requests
        SET era = CASE WHEN created_at >= ? THEN 'live' ELSE 'pre_milestone' END
      `).run(msIso);
      db.prepare(`
        UPDATE sessions
        SET era = CASE WHEN last_event_at >= ? THEN 'live' ELSE 'pre_milestone' END
      `).run(msIso);
      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
  }

  const updated = getSettings(db);
  if (compactPolicyChanged) {
    writeCompactPolicyFile(db, updated.compact_targets, updated.agy_compact_hook);
  }
  return updated;
}

/**
 * Read an incremental sync cursor by key.
 * @param {import('node:sqlite').DatabaseSync} db
 * @param {string} sourceKey
 */
export function getSyncCursor(db, sourceKey) {
  const key = String(sourceKey);
  return (
    db
      .prepare(`SELECT ${SYNC_CURSOR_COLS} FROM sync_cursors WHERE source_key = ? OR cursor_key = ? LIMIT 1`)
      .get(key, key) || null
  );
}

/**
 * Upsert an incremental sync cursor.
 * @param {import('node:sqlite').DatabaseSync} db
 * @param {string} sourceKey
 * @param {object} data
 */
export function setSyncCursor(db, sourceKey, data = {}) {
  const key = String(sourceKey);
  const now = new Date().toISOString();
  const lineVal = Number(data.line_no ?? data.line_offset ?? 0) || 0;
  const byteVal = Number(data.byte_offset ?? 0) || 0;
  const lastRowid = Number(data.last_rowid ?? 0) || 0;
  const mtimeMs = Number(data.mtime_ms ?? 0) || 0;
  const sizeVal = Number(data.size ?? 0) || 0;
  const extraJson =
    typeof data.extra_json === 'string'
      ? data.extra_json
      : data.extra_json
      ? JSON.stringify(data.extra_json)
      : null;
  const metaJson =
    typeof data.meta_json === 'string'
      ? data.meta_json
      : data.meta_json
      ? JSON.stringify(data.meta_json)
      : extraJson;

  db.prepare(`
    INSERT INTO sync_cursors (
      source_key,
      cursor_key,
      source_tool,
      byte_offset,
      line_no,
      line_offset,
      last_id,
      last_rowid,
      last_timestamp,
      mtime_ms,
      size,
      extra_json,
      meta_json,
      updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(source_key) DO UPDATE SET
      cursor_key = excluded.cursor_key,
      source_tool = CASE WHEN excluded.source_tool != '' THEN excluded.source_tool ELSE sync_cursors.source_tool END,
      byte_offset = excluded.byte_offset,
      line_no = excluded.line_no,
      line_offset = excluded.line_offset,
      last_id = COALESCE(excluded.last_id, sync_cursors.last_id),
      last_rowid = excluded.last_rowid,
      last_timestamp = COALESCE(excluded.last_timestamp, sync_cursors.last_timestamp),
      mtime_ms = excluded.mtime_ms,
      size = excluded.size,
      extra_json = COALESCE(excluded.extra_json, sync_cursors.extra_json),
      meta_json = COALESCE(excluded.meta_json, sync_cursors.meta_json),
      updated_at = excluded.updated_at
  `).run(
    key,
    key,
    String(data.source_tool || ''),
    byteVal,
    lineVal,
    lineVal,
    data.last_id !== undefined ? String(data.last_id) : null,
    lastRowid,
    data.last_timestamp || null,
    mtimeMs,
    sizeVal,
    extraJson,
    metaJson,
    now
  );
}

/**
 * Upsert an account record (never stores tokens, cookies, or secrets).
 * @param {import('node:sqlite').DatabaseSync} db
 * @param {object} account
 */
export function upsertAccount(db, account = {}) {
  const accountId = String(account.account_id || account.id || account.email || 'unknown').trim();
  if (!accountId) return null;
  const now = new Date().toISOString();
  const sourceTool = String(account.source_tool || 'antigravity').trim();
  const provider = String(account.provider || 'google').trim();
  const defaultLabel = accountId === 'antigravity-main' ? 'Antigravity 2.0' : accountId;
  const emailOrLabel = String(
    account.email_or_label || account.email || account.name || defaultLabel
  ).trim();
  const displayName = String(
    account.display_name || account.name || emailOrLabel || defaultLabel
  ).trim();
  const authType = String(account.auth_type || 'oauth').trim();
  const planType = inferDefaultPlanType(sourceTool, authType, account.plan_type);
  const monthlyFee =
    account.monthly_fee_usd !== undefined ? Number(account.monthly_fee_usd) : 0.0;

  const metadataJson =
    typeof account.metadata_json === 'string'
      ? account.metadata_json
      : account.metadata_json && typeof account.metadata_json === 'object'
      ? JSON.stringify(sanitizePlainObject(account.metadata_json))
      : null;

  db.prepare(`
    INSERT INTO accounts (
      account_id,
      source_tool,
      provider,
      email_or_label,
      display_name,
      auth_type,
      plan_type,
      monthly_fee_usd,
      daily_budget_usd,
      monthly_budget_usd,
      group_name,
      is_active,
      detected_plan,
      detected_tier_source,
      detected_tier_confidence,
      fast_tier,
      quota_5h_remaining_pct,
      quota_5h_reset_at,
      quota_7d_remaining_pct,
      quota_7d_reset_at,
      metadata_json,
      created_at,
      updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(account_id) DO UPDATE SET
      source_tool = CASE WHEN accounts.source_tool = '' THEN excluded.source_tool ELSE accounts.source_tool END,
      provider = CASE WHEN accounts.provider = '' OR accounts.provider = 'unknown' THEN excluded.provider ELSE accounts.provider END,
      email_or_label = CASE WHEN accounts.email_or_label = '' THEN excluded.email_or_label ELSE accounts.email_or_label END,
      display_name = CASE WHEN accounts.display_name = '' THEN excluded.display_name ELSE accounts.display_name END,
      detected_plan = CASE WHEN excluded.detected_plan != '' THEN excluded.detected_plan ELSE accounts.detected_plan END,
      detected_tier_source = CASE WHEN excluded.detected_tier_source != '' THEN excluded.detected_tier_source ELSE accounts.detected_tier_source END,
      detected_tier_confidence = CASE WHEN excluded.detected_tier_confidence != '' THEN excluded.detected_tier_confidence ELSE accounts.detected_tier_confidence END,
      fast_tier = CASE WHEN excluded.fast_tier != 0 THEN excluded.fast_tier ELSE accounts.fast_tier END,
      quota_5h_remaining_pct = COALESCE(excluded.quota_5h_remaining_pct, accounts.quota_5h_remaining_pct),
      quota_5h_reset_at = COALESCE(excluded.quota_5h_reset_at, accounts.quota_5h_reset_at),
      quota_7d_remaining_pct = COALESCE(excluded.quota_7d_remaining_pct, accounts.quota_7d_remaining_pct),
      quota_7d_reset_at = COALESCE(excluded.quota_7d_reset_at, accounts.quota_7d_reset_at),
      metadata_json = COALESCE(excluded.metadata_json, accounts.metadata_json),
      updated_at = excluded.updated_at
  `).run(
    accountId,
    sourceTool,
    provider,
    emailOrLabel,
    displayName,
    authType,
    planType,
    monthlyFee,
    Number(account.daily_budget_usd ?? 0),
    Number(account.monthly_budget_usd ?? 0),
    String(account.group_name || account.group || ''),
    account.is_active !== undefined ? (account.is_active ? 1 : 0) : 1,
    String(account.detected_plan || '').trim(),
    String(account.detected_tier_source || '').trim(),
    String(account.detected_tier_confidence || '').trim(),
    account.fast_tier ? 1 : 0,
    toNullableNum(account.quota_5h_remaining_pct),
    account.quota_5h_reset_at ? String(account.quota_5h_reset_at) : null,
    toNullableNum(account.quota_7d_remaining_pct),
    account.quota_7d_reset_at ? String(account.quota_7d_reset_at) : null,
    metadataJson,
    now,
    now
  );

  return db
    .prepare(`SELECT ${ACCOUNT_COLS} FROM accounts WHERE account_id = ? LIMIT 1`)
    .get(accountId);
}

/**
 * Batch-upsert passive account plan/tier/quota intelligence inside a transaction.
 * Never overwrites user-configured `plan_type` or `monthly_fee_usd` (`is_user_configured = 1`).
 * @param {import('node:sqlite').DatabaseSync} db
 * @param {Array<object>|object} items
 */
export function upsertAccountIntel(db, items = []) {
  const list = Array.isArray(items) ? items : items && typeof items === 'object' ? [items] : [];
  if (list.length === 0) return { updated: 0, total: 0 };

  const now = new Date().toISOString();
  const stmt = db.prepare(`
    INSERT INTO accounts (
      account_id, source_tool, provider, email_or_label, display_name,
      auth_type, plan_type, monthly_fee_usd,
      detected_plan, detected_tier_source, detected_tier_confidence, fast_tier,
      quota_5h_remaining_pct, quota_5h_reset_at, quota_7d_remaining_pct, quota_7d_reset_at,
      metadata_json, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(account_id) DO UPDATE SET
      source_tool = CASE WHEN accounts.source_tool = '' THEN excluded.source_tool ELSE accounts.source_tool END,
      provider = CASE WHEN accounts.provider = '' OR accounts.provider = 'unknown' THEN excluded.provider ELSE accounts.provider END,
      display_name = CASE WHEN accounts.is_user_configured = 0 AND accounts.display_name = '' AND excluded.display_name != '' THEN excluded.display_name ELSE accounts.display_name END,
      detected_plan = CASE WHEN excluded.detected_plan != '' THEN excluded.detected_plan ELSE accounts.detected_plan END,
      detected_tier_source = CASE WHEN excluded.detected_tier_source != '' THEN excluded.detected_tier_source ELSE accounts.detected_tier_source END,
      detected_tier_confidence = CASE WHEN excluded.detected_tier_confidence != '' THEN excluded.detected_tier_confidence ELSE accounts.detected_tier_confidence END,
      fast_tier = CASE WHEN ? IS NOT NULL THEN ? ELSE accounts.fast_tier END,
      quota_5h_remaining_pct = COALESCE(excluded.quota_5h_remaining_pct, accounts.quota_5h_remaining_pct),
      quota_5h_reset_at = COALESCE(excluded.quota_5h_reset_at, accounts.quota_5h_reset_at),
      quota_7d_remaining_pct = COALESCE(excluded.quota_7d_remaining_pct, accounts.quota_7d_remaining_pct),
      quota_7d_reset_at = COALESCE(excluded.quota_7d_reset_at, accounts.quota_7d_reset_at),
      metadata_json = COALESCE(excluded.metadata_json, accounts.metadata_json),
      updated_at = excluded.updated_at
    -- The same facts again are no news. Writing them would wake every open page.
    WHERE (accounts.source_tool = '' AND excluded.source_tool != '')
      OR (accounts.provider IN ('', 'unknown') AND excluded.provider IS NOT accounts.provider)
      OR (accounts.is_user_configured = 0 AND accounts.display_name = '' AND excluded.display_name != '')
      OR (excluded.detected_plan != '' AND excluded.detected_plan IS NOT accounts.detected_plan)
      OR (excluded.detected_tier_source != '' AND excluded.detected_tier_source IS NOT accounts.detected_tier_source)
      OR (excluded.detected_tier_confidence != '' AND excluded.detected_tier_confidence IS NOT accounts.detected_tier_confidence)
      OR (? IS NOT NULL AND ? IS NOT accounts.fast_tier)
      OR COALESCE(excluded.quota_5h_remaining_pct, accounts.quota_5h_remaining_pct) IS NOT accounts.quota_5h_remaining_pct
      OR COALESCE(excluded.quota_5h_reset_at, accounts.quota_5h_reset_at) IS NOT accounts.quota_5h_reset_at
      OR COALESCE(excluded.quota_7d_remaining_pct, accounts.quota_7d_remaining_pct) IS NOT accounts.quota_7d_remaining_pct
      OR COALESCE(excluded.quota_7d_reset_at, accounts.quota_7d_reset_at) IS NOT accounts.quota_7d_reset_at
      OR COALESCE(excluded.metadata_json, accounts.metadata_json) IS NOT accounts.metadata_json
  `);

  let updated = 0;
  db.exec('BEGIN');
  try {
    for (const item of list) {
      if (!item || typeof item !== 'object') continue;
      const accountId = String(item.account_id || item.id || '').trim();
      if (!accountId) continue;
      const sourceTool = String(item.source_tool || 'antigravity').trim();
      const provider = String(item.provider || 'unknown').trim();
      const emailOrLabel = String(item.email_or_label || item.email || accountId).trim();
      const displayName = String(item.display_name || item.name || emailOrLabel).trim();
      const authType = String(item.auth_type || 'oauth').trim();
      const planType = inferDefaultPlanType(sourceTool, authType, item.plan_type);
      const monthlyFee = item.monthly_fee_usd !== undefined ? Number(item.monthly_fee_usd) || 0 : 0;
      const hasFastTier = item.fast_tier !== undefined && item.fast_tier !== null;
      const fastTierVal = hasFastTier ? (item.fast_tier ? 1 : 0) : null;
      const metaJson =
        typeof item.metadata_json === 'string'
          ? item.metadata_json
          : item.metadata_json && typeof item.metadata_json === 'object'
          ? JSON.stringify(sanitizePlainObject(item.metadata_json))
          : null;
      const res = stmt.run(
        accountId,
        sourceTool,
        provider,
        emailOrLabel,
        displayName,
        authType,
        planType,
        monthlyFee,
        String(item.detected_plan || '').trim(),
        String(item.detected_tier_source || '').trim(),
        String(item.detected_tier_confidence || '').trim(),
        fastTierVal ?? 0,
        toNullableNum(item.quota_5h_remaining_pct),
        item.quota_5h_reset_at ? String(item.quota_5h_reset_at) : null,
        toNullableNum(item.quota_7d_remaining_pct),
        item.quota_7d_reset_at ? String(item.quota_7d_reset_at) : null,
        metaJson,
        now,
        now,
        fastTierVal,
        fastTierVal,
        fastTierVal,
        fastTierVal
      );
      if (res.changes > 0) updated += 1;
    }
    db.exec('COMMIT');
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }

  return { updated, total: list.length };
}

const UPSERT_QUOTA_SQL = `
  INSERT INTO quota_snapshots (
    quota_id,
    captured_at,
    source_tool,
    account_id,
    provider,
    model_id,
    tier_or_model,
    window_key,
    tokens_used,
    token_limit,
    limit_requests,
    remaining_requests,
    limit_tokens,
    remaining_tokens,
    remaining_pct,
    used_percent,
    window_start,
    window_reset,
    reset_at,
    is_exhausted,
    status,
    raw_json,
    meta_json,
    updated_at
  ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  ON CONFLICT(quota_id) DO UPDATE SET
    captured_at = excluded.captured_at,
    tokens_used = excluded.tokens_used,
    token_limit = excluded.token_limit,
    limit_requests = excluded.limit_requests,
    remaining_requests = excluded.remaining_requests,
    limit_tokens = excluded.limit_tokens,
    remaining_tokens = excluded.remaining_tokens,
    remaining_pct = excluded.remaining_pct,
    used_percent = excluded.used_percent,
    window_start = excluded.window_start,
    window_reset = excluded.window_reset,
    reset_at = excluded.reset_at,
    is_exhausted = excluded.is_exhausted,
    status = excluded.status,
    raw_json = excluded.raw_json,
    meta_json = excluded.meta_json,
    updated_at = excluded.updated_at
  -- Only a current source snapshot can be undated. Replayed history always has a timestamp.
  WHERE excluded.captured_at = ''
    OR julianday(excluded.captured_at) >= COALESCE(julianday(quota_snapshots.captured_at), -1)
    OR julianday(quota_snapshots.captured_at) > julianday(excluded.updated_at)
`;

function quotaNumber(value) {
  if (typeof value === 'string') return toNullableNum(value.trim());
  return Number.isFinite(value) ? value : null;
}

function buildQuotaParams(q, now, record) {
  const accountId = String(q.account_id || 'unknown');
  const sourceTool = String(q.source_tool || 'omniroute');
  const provider = String(q.provider || '');
  const modelId = String(q.model_id || q.tier_or_model || '');
  const tierOrModel = String(q.tier_or_model || modelId);
  const windowKey = String(q.window_key || 'default');
  const quotaId = String(
    q.quota_id || `${sourceTool}:${accountId}:${provider}:${modelId}:${windowKey}`
  );

  const tokensUsed = quotaNumber(q.tokens_used);
  const tokenLimit = quotaNumber(q.token_limit ?? q.limit_tokens);
  const remainingTokens = quotaNumber(q.remaining_tokens) ?? (
    tokenLimit !== null && tokensUsed !== null ? Math.max(0, tokenLimit - tokensUsed) : null);
  const remainingPct = quotaNumber(q.remaining_pct) ?? (
    tokenLimit > 0 && remainingTokens !== null ? roundNum((remainingTokens / tokenLimit) * 100, 2) : null);
  const usedPercent = quotaNumber(q.used_percent) ?? (
    remainingPct !== null ? roundNum(Math.max(0, 100 - remainingPct), 2) : null);
  const resetAt = q.reset_at || q.window_reset || null;
  const rawJson =
    typeof q.raw_json === 'string'
      ? q.raw_json
      : q.raw_json
      ? JSON.stringify(q.raw_json)
      : typeof q.meta_json === 'string'
      ? q.meta_json
      : q.meta_json
      ? JSON.stringify(q.meta_json)
      : null;

  const captured = q.undated ? '' : q.captured_at || now;
  record({
    source: sourceTool, account: accountId, provider, model: modelId, window: windowKey,
    captured, reset: resetAt,
    remaining: q.is_exhausted ? 0 : remainingPct ?? (usedPercent == null ? null : 100 - usedPercent),
  });
  return [
    quotaId,
    captured,
    sourceTool,
    accountId,
    provider,
    modelId,
    tierOrModel,
    windowKey,
    tokensUsed,
    tokenLimit,
    q.limit_requests !== undefined && q.limit_requests !== null ? Number(q.limit_requests) : null,
    q.remaining_requests !== undefined && q.remaining_requests !== null
      ? Number(q.remaining_requests)
      : null,
    tokenLimit,
    remainingTokens,
    remainingPct,
    usedPercent,
    q.window_start || null,
    resetAt,
    resetAt,
    q.is_exhausted ? 1 : 0,
    q.status || (q.is_exhausted ? 'exhausted' : 'ok'),
    rawJson,
    rawJson,
    now,
  ];
}

/**
 * Upsert a single quota snapshot row.
 * @param {import('node:sqlite').DatabaseSync} db
 * @param {object} q
 */
export function upsertQuotaSnapshot(db, q = {}) {
  upsertQuotaSnapshots(db, [q]);
}

/**
 * Batch upsert quota snapshot rows inside a transaction.
 * @param {import('node:sqlite').DatabaseSync} db
 * @param {Array<object>|object} items
 */
export function upsertQuotaSnapshots(db, items = []) {
  const list = Array.isArray(items)
    ? items
    : items && typeof items === 'object'
    ? [items]
    : [];
  if (list.length === 0) {
    return { upserted: 0, total: 0 };
  }

  const now = new Date().toISOString();
  const stmt = db.prepare(UPSERT_QUOTA_SQL);
  let upserted = 0;
  let rejectedFuture = 0;

  db.exec('SAVEPOINT save_quota');
  try {
    const nowMs = Date.parse(now);
    const record = prepareQuotaHistory(db, nowMs);
    for (const item of list) {
      if (!item || typeof item !== 'object') continue;
      if (Date.parse(item.captured_at) > nowMs) {
        rejectedFuture++;
        continue;
      }
      const res = stmt.run(...buildQuotaParams(item, now, record));
      if (res.changes > 0) upserted += 1;
    }
    db.exec('RELEASE save_quota');
  } catch (err) {
    db.exec('ROLLBACK TO save_quota; RELEASE save_quota');
    throw err;
  }

  return { upserted, total: list.length, rejectedFuture };
}

/**
 * Read latest quota snapshot per (source_tool, account_id, model_id, tier_or_model), bounded up to LIMIT 100.
 * @param {import('node:sqlite').DatabaseSync} db
 * @param {number} [limit=100]
 */
function queryLatestQuotaSnapshots(db, limit = 100) {
  const safeLimit = Math.min(100, Math.max(1, Number(limit) || 100));
  return db
    .prepare(
      `SELECT ${QUOTA_COLS}
       FROM (
         SELECT
           ${QUOTA_COLS},
           ROW_NUMBER() OVER (
             PARTITION BY source_tool, account_id, model_id, tier_or_model
             ORDER BY updated_at DESC, captured_at DESC, id DESC
           ) AS rn
         FROM quota_snapshots
       ) latest
       WHERE rn = 1
       ORDER BY updated_at DESC, captured_at DESC, id DESC
       LIMIT ?`
    )
    .all(safeLimit);
}

/** Times are compared as text, so every stored time needs the same shape. */
function canonicalTime(value) {
  if (!value) return '';
  const ms = Date.parse(value);
  return Number.isFinite(ms) ? new Date(ms).toISOString() : String(value);
}

function pricingStatus(listCost, billed) {
  if (listCost !== null) return 'priced';
  return billed !== null ? 'reported' : 'unknown';
}

/**
 * Atomic batch insert of normalized telemetry request events.
 * Automatically computes per-request costs, upserts accounts, and updates session context watermarks.
 * @param {import('node:sqlite').DatabaseSync} db
 * @param {Array<object>} events
 */
export function insertRequestBatch(db, events = []) {
  if (!Array.isArray(events) || events.length === 0) {
    return { inserted: 0, updated: 0, skipped: 0, total: 0 };
  }

  const now = new Date().toISOString();
  const milestoneAt = getMeta(db, 'milestone_at', now);

  const modelRows = db.prepare(`SELECT ${MODEL_COLS} FROM models LIMIT 5000`).all();
  const modelsMap = new Map(modelRows.map((m) => [m.model_id, m]));
  for (const s of SEED_MODELS) {
    if (!modelsMap.has(s.model_id)) modelsMap.set(s.model_id, s);
  }

  const accountRows = db.prepare(`SELECT ${ACCOUNT_COLS} FROM accounts LIMIT 2000`).all();
  const accountsMap = new Map(accountRows.map((a) => [a.account_id, a]));

  const insertAccountStmt = db.prepare(`
    INSERT INTO accounts (
      account_id,
      source_tool,
      provider,
      email_or_label,
      display_name,
      auth_type,
      plan_type,
      monthly_fee_usd,
      created_at,
      updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(account_id) DO UPDATE SET
      email_or_label = CASE WHEN accounts.email_or_label = '' AND excluded.email_or_label != '' THEN excluded.email_or_label ELSE accounts.email_or_label END,
      updated_at = excluded.updated_at
  `);

  const insertReqStmt = db.prepare(`
    INSERT OR IGNORE INTO requests (
      dedup_key,
      dedup_sig,
      merged_into_id,
      is_probe,
      speed_confidence,
      created_at,
      completed_at,
      era,
      source_tool,
      account_id,
      account_email,
      session_id,
      step_index,
      parent_session_id,
      agent_name,
      group_id,
      title,
      workspace,
      endpoint_mode,
      endpoint,
      combo_name,
      model_raw,
      raw_model,
      model_id,
      provider,
      effort,
      plan_type,
      input_tokens,
      uncached_input_tokens,
      output_tokens,
      cache_read_tokens,
      cache_write_tokens,
      cache_write_5m_tokens,
      cache_write_1h_tokens,
      cache_ttl_30m_tokens,
      cache_ttl_12h_tokens,
      reasoning_tokens,
      compressed_tokens,
      instructions_tokens,
      context_tokens,
      context_window,
      context_utilization,
      ttft_ms,
      ttfr_ms,
      ttfa_ms,
      tpot_ms,
      latency_ms,
      tok_per_sec,
      queue_wait_ms,
      added_wait_ms,
      reasoning_duration_ms,
      tool_duration_ms,
      pricing_status,
      token_cost_usd,
      request_fee_usd,
      tool_surcharge_usd,
      api_list_cost_usd,
      billed_cost_usd,
      explicit_billed_cost_usd,
      provider_cost_usd,
      reported_cost_usd,
      cache_savings_usd,
      compression_savings_usd,
      credit_multiplier,
      service_tier,
      prompt_cache_retention,
      safety_identifier,
      response_id,
      system_fingerprint,
      has_signature,
      authenticity_score,
      verdict,
      status,
      status_code,
      meta_json
    ) VALUES (
      ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
      ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
      ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
      ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
      ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
      ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
      ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
      ?, ?, ?, ?, ?
    )
  `);

  const selectExistingReqStmt = db.prepare(`
    SELECT id, session_id, merged_into_id, is_probe,
           input_tokens, output_tokens, cache_read_tokens, cache_write_tokens,
           reasoning_tokens, api_list_cost_usd, billed_cost_usd, cache_savings_usd,
           plan_type, explicit_billed_cost_usd, provider_cost_usd
    FROM requests
    WHERE dedup_key = ?
    LIMIT 1
  `);

  const updateFinalizedUsageStmt = db.prepare(`
    UPDATE requests
    SET input_tokens = ?,
        uncached_input_tokens = ?,
        output_tokens = ?,
        cache_read_tokens = ?,
        cache_write_tokens = ?,
        reasoning_tokens = ?,
        instructions_tokens = MAX(instructions_tokens, ?),
        context_tokens = MAX(context_tokens, ?),
        context_utilization = MAX(context_utilization, ?),
        pricing_status = ?,
        token_cost_usd = ?,
        api_list_cost_usd = ?,
        billed_cost_usd = ?,
        explicit_billed_cost_usd = ?,
        provider_cost_usd = ?,
        cache_savings_usd = ?,
        ttft_ms = COALESCE(?, ttft_ms),
        ttfr_ms = COALESCE(?, ttfr_ms),
        ttfa_ms = COALESCE(?, ttfa_ms),
        tpot_ms = COALESCE(?, tpot_ms),
        latency_ms = COALESCE(?, latency_ms),
        tok_per_sec = COALESCE(?, tok_per_sec),
        queue_wait_ms = COALESCE(?, queue_wait_ms),
        added_wait_ms = COALESCE(?, added_wait_ms),
        reasoning_duration_ms = COALESCE(?, reasoning_duration_ms),
        tool_duration_ms = COALESCE(?, tool_duration_ms),
        speed_confidence = CASE
          WHEN speed_confidence = 'measured' THEN 'measured'
          WHEN ? != 'unknown' THEN ?
          ELSE speed_confidence
        END,
        completed_at = COALESCE(?, completed_at),
        response_id = COALESCE(response_id, ?),
        dedup_sig = COALESCE(dedup_sig, ?)
    WHERE dedup_key = ?
  `);

  const adjustSessionDeltaStmt = db.prepare(`
    UPDATE sessions
    SET total_input_tokens = MAX(0, total_input_tokens + ?),
        total_output_tokens = MAX(0, total_output_tokens + ?),
        total_cache_read_tokens = MAX(0, total_cache_read_tokens + ?),
        total_cache_write_tokens = MAX(0, total_cache_write_tokens + ?),
        total_reasoning_tokens = MAX(0, total_reasoning_tokens + ?),
        total_api_list_cost_usd = ROUND(MAX(0, total_api_list_cost_usd + ?), 8),
        total_billed_cost_usd = ROUND(MAX(0, total_billed_cost_usd + ?), 8),
        total_cache_savings_usd = ROUND(MAX(0, total_cache_savings_usd + ?), 8),
        latest_context_tokens = CASE WHEN ? > latest_context_tokens THEN ? ELSE latest_context_tokens END,
        peak_context_tokens = MAX(peak_context_tokens, ?),
        instructions_tokens = CASE WHEN ? > 0 THEN ? ELSE instructions_tokens END
    WHERE session_id = ?
  `);

  const enrichReqStmt = db.prepare(`
    UPDATE requests
    SET account_id = CASE WHEN requests.account_id IN ('unknown', 'legacy_unattributed', '') AND ? NOT IN ('unknown', 'legacy_unattributed', '') THEN ? ELSE requests.account_id END,
        account_email = CASE WHEN requests.account_email = '' AND ? != '' THEN ? ELSE requests.account_email END,
        title = CASE WHEN requests.title = '' AND ? != '' THEN ? ELSE requests.title END,
        workspace = CASE WHEN requests.workspace = '' AND ? != '' THEN ? ELSE requests.workspace END,
        parent_session_id = COALESCE(requests.parent_session_id, ?),
        agent_name = COALESCE(requests.agent_name, ?),
        group_id = COALESCE(requests.group_id, ?),
        response_id = COALESCE(requests.response_id, ?),
        dedup_sig = COALESCE(requests.dedup_sig, ?)
    WHERE dedup_key = ?
  `);

  const upsertSessionStmt = db.prepare(`
    INSERT INTO sessions (
      session_id,
      source_tool,
      account_id,
      title,
      workspace,
      parent_session_id,
      agent_name,
      group_id,
      primary_model_id,
      reported_context_window,
      context_window,
      latest_context_tokens,
      peak_context_tokens,
      instructions_tokens,
      compaction_count,
      last_compaction_at,
      last_compaction_step,
      last_compaction_summary_tokens,
      compacted_since_last_response,
      observed_compaction_peak,
      effort,
      detected_plan,
      total_requests,
      total_input_tokens,
      total_output_tokens,
      total_cache_read_tokens,
      total_cache_write_tokens,
      total_reasoning_tokens,
      total_api_list_cost_usd,
      total_billed_cost_usd,
      total_cache_savings_usd,
      era,
      started_at,
      last_event_at,
      run_status,
      not_fully_idle,
      killed,
      nesting_depth
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(session_id) DO UPDATE SET
      account_id = CASE WHEN sessions.account_id IN ('unknown', 'legacy_unattributed', '') AND excluded.account_id NOT IN ('unknown', 'legacy_unattributed', '') THEN excluded.account_id ELSE sessions.account_id END,
      title = CASE WHEN excluded.title != '' THEN excluded.title ELSE sessions.title END,
      workspace = CASE WHEN excluded.workspace != '' THEN excluded.workspace ELSE sessions.workspace END,
      parent_session_id = COALESCE(excluded.parent_session_id, sessions.parent_session_id),
      agent_name = COALESCE(excluded.agent_name, sessions.agent_name),
      group_id = COALESCE(excluded.group_id, sessions.group_id),
      primary_model_id = CASE WHEN excluded.last_event_at >= sessions.last_event_at AND excluded.primary_model_id != 'unknown' THEN excluded.primary_model_id ELSE sessions.primary_model_id END,
      context_window = CASE WHEN excluded.last_event_at >= sessions.last_event_at THEN excluded.context_window ELSE sessions.context_window END,
      reported_context_window = CASE
        WHEN excluded.last_event_at < sessions.last_event_at THEN sessions.reported_context_window
        WHEN excluded.primary_model_id != sessions.primary_model_id THEN excluded.reported_context_window
        ELSE COALESCE(excluded.reported_context_window, sessions.reported_context_window) END,
      latest_context_tokens = CASE WHEN excluded.last_event_at >= sessions.last_event_at AND excluded.latest_context_tokens > 0 THEN excluded.latest_context_tokens ELSE sessions.latest_context_tokens END,
      peak_context_tokens = MAX(sessions.peak_context_tokens, excluded.peak_context_tokens),
      instructions_tokens = CASE WHEN excluded.last_event_at >= sessions.last_event_at AND excluded.instructions_tokens > 0 THEN excluded.instructions_tokens ELSE sessions.instructions_tokens END,
      compaction_count = MAX(sessions.compaction_count, excluded.compaction_count),
      last_compaction_at = COALESCE(excluded.last_compaction_at, sessions.last_compaction_at),
      last_compaction_step = COALESCE(excluded.last_compaction_step, sessions.last_compaction_step),
      last_compaction_summary_tokens = CASE WHEN excluded.last_compaction_summary_tokens > 0 THEN excluded.last_compaction_summary_tokens ELSE sessions.last_compaction_summary_tokens END,
      compacted_since_last_response = CASE WHEN excluded.compacted_since_last_response != 0 THEN 1 ELSE sessions.compacted_since_last_response END,
      observed_compaction_peak = MAX(sessions.observed_compaction_peak, excluded.observed_compaction_peak),
      effort = COALESCE(excluded.effort, sessions.effort),
      detected_plan = CASE WHEN excluded.detected_plan != '' THEN excluded.detected_plan ELSE sessions.detected_plan END,
      total_requests = sessions.total_requests + excluded.total_requests,
      total_input_tokens = sessions.total_input_tokens + excluded.total_input_tokens,
      total_output_tokens = sessions.total_output_tokens + excluded.total_output_tokens,
      total_cache_read_tokens = sessions.total_cache_read_tokens + excluded.total_cache_read_tokens,
      total_cache_write_tokens = sessions.total_cache_write_tokens + excluded.total_cache_write_tokens,
      total_reasoning_tokens = sessions.total_reasoning_tokens + excluded.total_reasoning_tokens,
      total_api_list_cost_usd = ROUND(sessions.total_api_list_cost_usd + excluded.total_api_list_cost_usd, 8),
      total_billed_cost_usd = ROUND(sessions.total_billed_cost_usd + excluded.total_billed_cost_usd, 8),
      total_cache_savings_usd = ROUND(sessions.total_cache_savings_usd + excluded.total_cache_savings_usd, 8),
      era = CASE WHEN excluded.last_event_at >= ? THEN 'live' ELSE sessions.era END,
      started_at = MIN(sessions.started_at, excluded.started_at),
      last_event_at = MAX(sessions.last_event_at, excluded.last_event_at),
      run_status = CASE WHEN excluded.run_status != '' THEN excluded.run_status ELSE sessions.run_status END,
      not_fully_idle = CASE WHEN excluded.not_fully_idle != 0 THEN excluded.not_fully_idle ELSE sessions.not_fully_idle END,
      killed = CASE WHEN excluded.killed != 0 THEN excluded.killed ELSE sessions.killed END,
      nesting_depth = CASE WHEN excluded.nesting_depth > 0 THEN excluded.nesting_depth ELSE sessions.nesting_depth END
  `);

  let inserted = 0;
  let updated = 0;
  let skipped = 0;

  db.exec('BEGIN');
  try {
    for (const ev of events) {
      if (!ev || typeof ev !== 'object') {
        skipped += 1;
        continue;
      }

      const dedupKey = String(
        ev.dedup_key ||
          `${ev.source_tool || 'manual'}:${ev.session_id || 'nosess'}:${ev.step_index ?? ''}:${ev.created_at || now}:${crypto.randomUUID()}`
      ).trim();

      const createdAt = canonicalTime(ev.created_at) || now;
      const completedAt = ev.completed_at ? String(ev.completed_at) : null;
      const era =
        ev.era === 'live' || ev.era === 'pre_milestone'
          ? ev.era
          : createdAt >= milestoneAt
          ? 'live'
          : 'pre_milestone';

      const sourceTool = String(ev.source_tool || 'antigravity').trim();
      const rawModel = String(
        ev.raw_model || ev.model_raw || ev.model || ev.model_id || 'unknown'
      ).trim();
      const normModelId = normalizeModelId(ev.model_id || rawModel);
      const modelRow = resolveModelPricing(normModelId, modelsMap);
      const provider = String(ev.provider || modelRow?.provider || 'unknown').trim();

      const accountId = String(
        ev.account_id || ev.account_email || `${sourceTool}-default`
      ).trim();
      const accountEmail = String(
        ev.account_email || (accountId.includes('@') ? accountId : '')
      ).trim();

      let accountRow = accountsMap.get(accountId);
      if (!accountRow) {
        const planType = inferDefaultPlanType(sourceTool, ev.auth_type, ev.plan_type);
        const monthlyFee = ev.monthly_fee_usd !== undefined ? Number(ev.monthly_fee_usd) : 0.0;
        const label =
          accountEmail ||
          ev.account_label ||
          (accountId === 'antigravity-main' ? 'Antigravity 2.0' : accountId);
        insertAccountStmt.run(
          accountId,
          sourceTool,
          provider,
          label,
          label,
          ev.auth_type || 'api',
          planType,
          monthlyFee,
          now,
          now
        );
        accountRow = {
          account_id: accountId,
          source_tool: sourceTool,
          provider,
          email_or_label: label,
          display_name: label,
          plan_type: planType,
          monthly_fee_usd: monthlyFee,
        };
        accountsMap.set(accountId, accountRow);
      }

      const cost = computeRequestCost(
        {
          ...ev,
          model_id: normModelId,
          provider,
          plan_type: ev.plan_type || accountRow.plan_type,
          provider_cost_usd: ev.provider_cost_usd ?? ev.reported_cost_usd ?? null,
        },
        modelRow,
        accountRow
      );

      const explicitBill = ev.billed_cost_usd == null ? null : cost.billed_cost_usd;
      const latencyMs =
        ev.latency_ms != null
          ? toNullableNum(ev.latency_ms)
          : ev.duration_ms != null
          ? toNullableNum(ev.duration_ms)
          : null;
      const rawTtftMs = toNullableNum(ev.ttft_ms);
      const ttftMs = rawTtftMs !== null && !isWildTtft(rawTtftMs, latencyMs) ? rawTtftMs : null;
      const ttfrMs = toNullableNonNeg(ev.ttfr_ms);
      const ttfaMs = toNullableNonNeg(ev.ttfa_ms);
      const queueWaitMs = toNullableNonNeg(ev.queue_wait_ms);
      const addedWaitMs = toNullableNonNeg(ev.added_wait_ms);
      const reasoningDurationMs = toNullableNonNeg(ev.reasoning_duration_ms);
      const toolDurationMs = toNullableNonNeg(ev.tool_duration_ms);

      // Respect explicit null from collector (intentional speed rejection); never recompute sub-50ms spikes.
      const callerRejectedSpeed = Object.prototype.hasOwnProperty.call(ev, 'tok_per_sec') && ev.tok_per_sec === null;
      let tpotMs = toNullableNum(ev.tpot_ms);
      let tokPerSec = toNullableNum(ev.tok_per_sec);
      let speedConfidence = normalizeSpeedConfidence(ev.speed_confidence, 'unknown');
      const generatedTokens = cost.output_tokens + cost.reasoning_tokens;
      const genMs =
        latencyMs !== null && latencyMs > 0
          ? ttftMs !== null && ttftMs >= 0 && latencyMs > ttftMs
            ? latencyMs - ttftMs
            : latencyMs
          : null;

      if (!callerRejectedSpeed && tokPerSec === null && genMs !== null && genMs >= 50 && generatedTokens > 0) {
        const candidateTps = roundNum((generatedTokens / genMs) * 1000, 2);
        if (!isWildSpeed(candidateTps, genMs, generatedTokens)) {
          tokPerSec = candidateTps;
          if (tpotMs === null) tpotMs = roundNum(genMs / generatedTokens, 2);
          if (speedConfidence === 'unknown') {
            speedConfidence = ttftMs !== null ? 'medium' : 'estimated';
          }
        }
      }

      if (tokPerSec !== null && isWildSpeed(tokPerSec, genMs ?? latencyMs, generatedTokens)) {
        tokPerSec = null;
        tpotMs = null;
        speedConfidence = 'unknown';
      } else if (tokPerSec !== null && speedConfidence === 'unknown') {
        speedConfidence = ttftMs !== null ? 'high' : 'medium';
      }

      const eventTotalTokens =
        cost.input_tokens +
        cost.output_tokens +
        cost.cache_read_tokens +
        cost.cache_write_tokens +
        cost.reasoning_tokens;
      const isProbe = detectEventIsProbe(ev, cost.model_id, rawModel, eventTotalTokens);
      const dedupSig = ev.dedup_sig ? String(ev.dedup_sig).trim() : null;
      const mergedIntoId =
        ev.merged_into_id !== undefined && ev.merged_into_id !== null && Number.isInteger(Number(ev.merged_into_id))
          ? Number(ev.merged_into_id)
          : null;
      const instructionsTokens = Math.max(0, Math.round(Number(ev.instructions_tokens ?? 0) || 0));

      const title = String(ev.title || '').trim();
      const workspace = String(ev.workspace || '').trim();
      const sessionId = ev.session_id ? String(ev.session_id).trim() : null;
      const parentSessionId = ev.parent_session_id ? String(ev.parent_session_id).trim() : null;
      const agentName = ev.agent_name ? String(ev.agent_name).trim() : null;
      const groupId = ev.group_id ? String(ev.group_id).trim() : null;
      const rawMeta = ev.meta_json ?? ev.metadata_json;
      const metaJson =
        typeof rawMeta === 'string'
          ? rawMeta
          : rawMeta
          ? JSON.stringify(rawMeta)
          : null;

      const statusStr = String(ev.status || 'ok');
      const statusCode =
        ev.status_code != null
          ? Number(ev.status_code)
          : typeof ev.status === 'number'
          ? ev.status
          : 200;

      const res = insertReqStmt.run(
        dedupKey,
        dedupSig,
        mergedIntoId,
        isProbe,
        speedConfidence,
        createdAt,
        completedAt,
        era,
        sourceTool,
        accountId,
        accountEmail,
        sessionId,
        ev.step_index != null ? Number(ev.step_index) : null,
        parentSessionId,
        agentName,
        groupId,
        title,
        workspace,
        String(ev.endpoint_mode || 'unknown'),
        String(ev.endpoint || ''),
        String(ev.combo_name || ''),
        rawModel,
        rawModel,
        cost.model_id,
        cost.provider,
        ev.effort ? String(ev.effort) : null,
        cost.plan_type,
        cost.input_tokens,
        cost.uncached_input_tokens,
        cost.output_tokens,
        cost.cache_read_tokens,
        cost.cache_write_tokens,
        Math.max(0, Number(ev.cache_write_5m_tokens ?? 0) || 0),
        Math.max(0, Number(ev.cache_write_1h_tokens ?? 0) || 0),
        Math.max(0, Number(ev.cache_ttl_30m_tokens ?? 0) || 0),
        Math.max(0, Number(ev.cache_ttl_12h_tokens ?? 0) || 0),
        cost.reasoning_tokens,
        cost.compressed_tokens,
        instructionsTokens,
        cost.context_tokens,
        cost.context_window,
        cost.context_utilization,
        ttftMs,
        ttfrMs,
        ttfaMs,
        tpotMs,
        latencyMs,
        tokPerSec,
        queueWaitMs,
        addedWaitMs,
        reasoningDurationMs,
        toolDurationMs,
        pricingStatus(cost.api_list_cost_usd, cost.billed_cost_usd),
        cost.token_cost_usd ?? 0,
        cost.request_fee_usd,
        cost.tool_surcharge_usd,
        cost.api_list_cost_usd ?? 0,
        cost.billed_cost_usd ?? 0,
        explicitBill,
        cost.provider_cost_usd,
        ev.reported_cost_usd != null ? Number(ev.reported_cost_usd) : null,
        cost.cache_savings_usd,
        cost.compression_savings_usd,
        cost.credit_multiplier,
        ev.service_tier || null,
        ev.prompt_cache_retention || null,
        ev.safety_identifier || null,
        ev.response_id || null,
        ev.system_fingerprint || null,
        ev.has_signature ? 1 : 0,
        ev.authenticity_score != null ? Number(ev.authenticity_score) : null,
        ev.verdict || null,
        statusStr,
        statusCode,
        metaJson
      );

      if (res.changes > 0) {
        inserted += 1;
        if (sessionId) {
          const countInSession = mergedIntoId === null && isProbe === 0 ? 1 : 0;
          upsertSessionStmt.run(
            sessionId,
            sourceTool,
            accountId,
            title,
            workspace,
            parentSessionId,
            agentName,
            groupId,
            cost.model_id,
            Number(ev.context_window) > 0 && ev.window_source !== 'model_seed' ? cost.context_window : null,
            cost.context_window,
            cost.context_tokens,
            cost.context_tokens,
            instructionsTokens,
            Math.max(0, Math.round(Number(ev.compaction_count ?? 0) || 0)),
            ev.last_compaction_at ? String(ev.last_compaction_at) : null,
            ev.last_compaction_step != null ? Math.round(Number(ev.last_compaction_step)) : null,
            Math.max(0, Math.round(Number(ev.last_compaction_summary_tokens ?? 0) || 0)),
            ev.compacted_since_last_response ? 1 : 0,
            Math.max(0, Math.round(Number(ev.observed_compaction_peak ?? 0) || 0)),
            ev.effort ? String(ev.effort) : null,
            String(ev.detected_plan || '').trim(),
            countInSession,
            countInSession ? cost.input_tokens : 0,
            countInSession ? cost.output_tokens : 0,
            countInSession ? cost.cache_read_tokens : 0,
            countInSession ? cost.cache_write_tokens : 0,
            countInSession ? cost.reasoning_tokens : 0,
            countInSession ? cost.api_list_cost_usd ?? 0 : 0,
            countInSession ? cost.billed_cost_usd ?? 0 : 0,
            countInSession ? cost.cache_savings_usd : 0,
            era,
            createdAt,
            completedAt || createdAt,
            String(ev.run_status || '').trim(),
            ev.not_fully_idle ? 1 : 0,
            ev.killed ? 1 : 0,
            Math.max(0, Math.round(Number(ev.nesting_depth ?? 0) || 0)),
            milestoneAt
          );
        }
      } else {
        skipped += 1;
        // Apply finalized streaming usage deltas when an existing row had partial tokens (P1-5)
        const existing = eventTotalTokens > 0 ? selectExistingReqStmt.get(dedupKey) : null;
        const existingTotal = existing
          ? Number(existing.input_tokens || 0) +
            Number(existing.output_tokens || 0) +
            Number(existing.cache_read_tokens || 0) +
            Number(existing.cache_write_tokens || 0) +
            Number(existing.reasoning_tokens || 0)
          : 0;
        if (existing && eventTotalTokens > existingTotal) {
          // A final streaming usage event may omit the earlier charge.
          const bill = explicitBill ?? existing.explicit_billed_cost_usd;
          const providerCost = cost.provider_cost_usd ?? existing.provider_cost_usd;
          const billed = existing.plan_type === 'api' ? bill ?? providerCost ?? cost.api_list_cost_usd : 0;
          const updRes = updateFinalizedUsageStmt.run(
            cost.input_tokens,
            cost.uncached_input_tokens,
            cost.output_tokens,
            cost.cache_read_tokens,
            cost.cache_write_tokens,
            cost.reasoning_tokens,
            instructionsTokens,
            cost.context_tokens,
            cost.context_utilization,
            pricingStatus(cost.api_list_cost_usd, billed),
            cost.token_cost_usd ?? 0,
            cost.api_list_cost_usd ?? 0,
            billed ?? 0,
            bill,
            providerCost,
            cost.cache_savings_usd,
            ttftMs,
            ttfrMs,
            ttfaMs,
            tpotMs,
            latencyMs,
            tokPerSec,
            queueWaitMs,
            addedWaitMs,
            reasoningDurationMs,
            toolDurationMs,
            speedConfidence,
            speedConfidence,
            completedAt,
            ev.response_id || null,
            dedupSig,
            dedupKey
          );
          if (updRes.changes > 0) {
            updated += 1;
            const targetSession = existing.session_id || sessionId;
            if (targetSession && existing.merged_into_id === null && Number(existing.is_probe || 0) === 0) {
              adjustSessionDeltaStmt.run(
                cost.input_tokens - Number(existing.input_tokens || 0),
                cost.output_tokens - Number(existing.output_tokens || 0),
                cost.cache_read_tokens - Number(existing.cache_read_tokens || 0),
                cost.cache_write_tokens - Number(existing.cache_write_tokens || 0),
                cost.reasoning_tokens - Number(existing.reasoning_tokens || 0),
                (cost.api_list_cost_usd ?? 0) - Number(existing.api_list_cost_usd || 0),
                (billed ?? 0) - Number(existing.billed_cost_usd || 0),
                cost.cache_savings_usd - Number(existing.cache_savings_usd || 0),
                cost.context_tokens,
                cost.context_tokens,
                cost.context_tokens,
                instructionsTokens,
                instructionsTokens,
                targetSession
              );
            }
          }
        } else if (title || workspace || parentSessionId || agentName || accountEmail || dedupSig || ev.response_id) {
          const enrichRes = enrichReqStmt.run(
            accountId,
            accountId,
            accountEmail,
            accountEmail,
            title,
            title,
            workspace,
            workspace,
            parentSessionId,
            agentName,
            groupId,
            ev.response_id || null,
            dedupSig,
            dedupKey
          );
          if (enrichRes.changes > 0) updated += 1;
        }
      }
    }

    db.exec('COMMIT');
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }

  return {
    inserted,
    updated,
    skipped,
    total: events.length,
  };
}

/**
 * Batch-update live session state flags (`run_status`, `not_fully_idle`, `killed`, `nesting_depth`)
 * inside chunked transactions. Handles empty arrays cleanly.
 * @param {import('node:sqlite').DatabaseSync} db
 * @param {Array<object>} [states=[]]
 */
export function updateSessionStates(db, states = []) {
  if (!Array.isArray(states) || states.length === 0) {
    return { updated: 0, total: 0 };
  }

  const stmt = db.prepare(`
    UPDATE sessions
    SET run_status = CASE WHEN ? IS NOT NULL THEN ? ELSE run_status END,
        not_fully_idle = CASE WHEN ? IS NOT NULL THEN ? ELSE not_fully_idle END,
        killed = CASE WHEN ? IS NOT NULL THEN ? ELSE killed END,
        nesting_depth = CASE WHEN ? IS NOT NULL THEN ? ELSE nesting_depth END,
        instructions_tokens = CASE WHEN ? IS NOT NULL THEN ? ELSE instructions_tokens END,
        latest_context_tokens = CASE WHEN ? IS NOT NULL THEN ? ELSE latest_context_tokens END,
        peak_context_tokens = CASE WHEN ? IS NOT NULL THEN MAX(peak_context_tokens, ?) ELSE peak_context_tokens END,
        compaction_count = CASE WHEN ? IS NOT NULL THEN ? ELSE compaction_count END,
        last_compaction_at = CASE WHEN ? IS NOT NULL THEN ? ELSE last_compaction_at END,
        last_compaction_step = CASE WHEN ? IS NOT NULL THEN ? ELSE last_compaction_step END,
        last_compaction_summary_tokens = CASE WHEN ? IS NOT NULL THEN ? ELSE last_compaction_summary_tokens END,
        compacted_since_last_response = CASE WHEN ? IS NOT NULL THEN ? ELSE compacted_since_last_response END,
        observed_compaction_peak = CASE WHEN ? IS NOT NULL THEN MAX(observed_compaction_peak, ?) ELSE observed_compaction_peak END,
        effort = CASE WHEN ? IS NOT NULL THEN ? ELSE effort END,
        detected_plan = CASE WHEN ? IS NOT NULL THEN ? ELSE detected_plan END,
        primary_model_id = CASE WHEN ? IS NOT NULL THEN ? ELSE primary_model_id END,
        metadata_json = CASE WHEN ? IS NOT NULL THEN ? ELSE metadata_json END
    WHERE session_id = ?
  `);

  const CHUNK_SIZE = 500;
  let updated = 0;

  for (let i = 0; i < states.length; i += CHUNK_SIZE) {
    const chunk = states.slice(i, i + CHUNK_SIZE);
    db.exec('BEGIN');
    try {
      for (const s of chunk) {
        if (!s || typeof s !== 'object') continue;
        const sessionId = String(
          s.session_id || s.sessionId || s.conversation_id || s.id || ''
        ).trim();
        if (!sessionId) continue;
        const runStatus =
          s.run_status !== undefined || s.status !== undefined
            ? String(s.run_status ?? s.status ?? '').trim()
            : null;
        const notFullyIdle =
          s.not_fully_idle !== undefined || s.notFullyIdle !== undefined
            ? s.not_fully_idle ?? s.notFullyIdle
              ? 1
              : 0
            : null;
        const killed = s.killed !== undefined ? (s.killed ? 1 : 0) : null;
        const nestingDepth =
          s.nesting_depth !== undefined || s.nestingDepth !== undefined
            ? Math.max(0, Math.round(Number(s.nesting_depth ?? s.nestingDepth ?? 0) || 0))
            : null;
        const instrTok =
          s.instructions_tokens !== undefined && s.instructions_tokens !== null
            ? Math.max(0, Math.round(Number(s.instructions_tokens) || 0))
            : null;
        const latestCtx =
          s.latest_context_tokens !== undefined && s.latest_context_tokens !== null
            ? Math.max(0, Math.round(Number(s.latest_context_tokens) || 0))
            : null;
        const compCount =
          s.compaction_count !== undefined && s.compaction_count !== null
            ? Math.max(0, Math.round(Number(s.compaction_count) || 0))
            : null;
        const lastCompAt =
          s.last_compaction_at !== undefined && s.last_compaction_at !== null
            ? String(s.last_compaction_at)
            : null;
        const lastCompStep =
          s.last_compaction_step !== undefined && s.last_compaction_step !== null
            ? Math.round(Number(s.last_compaction_step) || 0)
            : null;
        const lastCompSummary =
          s.last_compaction_summary_tokens !== undefined && s.last_compaction_summary_tokens !== null
            ? Math.max(0, Math.round(Number(s.last_compaction_summary_tokens) || 0))
            : null;
        const compactedSince =
          s.compacted_since_last_response !== undefined && s.compacted_since_last_response !== null
            ? s.compacted_since_last_response
              ? 1
              : 0
            : null;
        const obsPeak =
          s.observed_compaction_peak !== undefined && s.observed_compaction_peak !== null
            ? Math.max(0, Math.round(Number(s.observed_compaction_peak) || 0))
            : null;
        const effort = s.effort !== undefined && s.effort !== null ? String(s.effort).trim() : null;
        const detectedPlan =
          s.detected_plan !== undefined && s.detected_plan !== null
            ? String(s.detected_plan).trim()
            : null;
        const rawPrimaryModel = s.primary_model_id ?? s.model_id;
        const primaryModel =
          rawPrimaryModel !== undefined && rawPrimaryModel !== null && String(rawPrimaryModel).trim() !== ''
            ? normalizeModelId(String(rawPrimaryModel))
            : null;
        const metaJson =
          typeof s.metadata_json === 'string'
            ? s.metadata_json
            : s.metadata_json && typeof s.metadata_json === 'object'
            ? JSON.stringify(sanitizePlainObject(s.metadata_json))
            : null;

        const res = stmt.run(
          runStatus, runStatus,
          notFullyIdle, notFullyIdle,
          killed, killed,
          nestingDepth, nestingDepth,
          instrTok, instrTok,
          latestCtx, latestCtx,
          latestCtx, latestCtx,
          compCount, compCount,
          lastCompAt, lastCompAt,
          lastCompStep, lastCompStep,
          lastCompSummary, lastCompSummary,
          compactedSince, compactedSince,
          obsPeak, obsPeak,
          effort, effort,
          detectedPlan, detectedPlan,
          primaryModel, primaryModel,
          metaJson, metaJson,
          sessionId
        );
        if (res.changes > 0) updated += 1;
      }
      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
  }

  return { updated, total: states.length };
}

/**
 * Batch-backfill timing metrics (`ttft_ms`, `ttfr_ms`, `ttfa_ms`, `tpot_ms`, `tok_per_sec`, `latency_ms`, `speed_confidence`)
 * onto existing `requests` rows by `dedup_key` inside chunked transactions.
 * Rejects physically implausible speeds via `isWildSpeed`.
 * @param {import('node:sqlite').DatabaseSync} db
 * @param {Array<object>} [updates=[]]
 */
export function backfillRequestTimings(db, updates = []) {
  if (!Array.isArray(updates) || updates.length === 0) {
    return { updated: 0, total: 0 };
  }

  const stmt = db.prepare(`
    UPDATE requests
    SET ttft_ms = COALESCE(?, ttft_ms),
        ttfr_ms = COALESCE(?, ttfr_ms),
        ttfa_ms = COALESCE(?, ttfa_ms),
        tpot_ms = COALESCE(?, tpot_ms),
        tok_per_sec = COALESCE(?, tok_per_sec),
        latency_ms = COALESCE(?, latency_ms),
        queue_wait_ms = COALESCE(?, queue_wait_ms),
        added_wait_ms = COALESCE(?, added_wait_ms),
        reasoning_duration_ms = COALESCE(?, reasoning_duration_ms),
        tool_duration_ms = COALESCE(?, tool_duration_ms),
        speed_confidence = CASE
          WHEN speed_confidence = 'measured' THEN 'measured'
          WHEN ? != 'unknown' THEN ?
          ELSE speed_confidence
        END
    WHERE dedup_key = ?
  `);

  const CHUNK_SIZE = 500;
  let updated = 0;

  for (let i = 0; i < updates.length; i += CHUNK_SIZE) {
    const chunk = updates.slice(i, i + CHUNK_SIZE);
    db.exec('BEGIN');
    try {
      for (const u of chunk) {
        if (!u || typeof u !== 'object') continue;
        const dedupKey = String(u.dedup_key || u.dedupKey || '').trim();
        if (!dedupKey) continue;
        const latencyMs = toNullableNum(u.latency_ms);
        const rawTtftMs = toNullableNum(u.ttft_ms);
        const ttftMs = rawTtftMs !== null && !isWildTtft(rawTtftMs, latencyMs) ? rawTtftMs : null;
        const ttfrMs = toNullableNonNeg(u.ttfr_ms);
        const ttfaMs = toNullableNonNeg(u.ttfa_ms);
        const queueWaitMs = toNullableNonNeg(u.queue_wait_ms);
        const addedWaitMs = toNullableNonNeg(u.added_wait_ms);
        const reasoningDurationMs = toNullableNonNeg(u.reasoning_duration_ms);
        const toolDurationMs = toNullableNonNeg(u.tool_duration_ms);
        let tpotMs = toNullableNum(u.tpot_ms);
        let tokPerSec = toNullableNum(u.tok_per_sec);
        let speedConfidence = normalizeSpeedConfidence(u.speed_confidence, 'unknown');
        if (tokPerSec !== null && isWildSpeed(tokPerSec, latencyMs, 0)) {
          tokPerSec = null;
          tpotMs = null;
          speedConfidence = 'unknown';
        }
        if (
          ttftMs === null &&
          ttfrMs === null &&
          ttfaMs === null &&
          tpotMs === null &&
          tokPerSec === null &&
          latencyMs === null &&
          queueWaitMs === null &&
          addedWaitMs === null &&
          reasoningDurationMs === null &&
          toolDurationMs === null &&
          speedConfidence === 'unknown'
        ) {
          continue;
        }
        const res = stmt.run(
          ttftMs,
          ttfrMs,
          ttfaMs,
          tpotMs,
          tokPerSec,
          latencyMs,
          queueWaitMs,
          addedWaitMs,
          reasoningDurationMs,
          toolDurationMs,
          speedConfidence,
          speedConfidence,
          dedupKey
        );
        if (res.changes > 0) updated += 1;
      }
      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
  }

  return { updated, total: updates.length };
}

function resolveVisibilityFlags(filters, settings) {
  const includeRawHops =
    filters.includeRawHops !== undefined
      ? parseBoolFlag(filters.includeRawHops, false)
      : filters.include_raw_hops !== undefined
      ? parseBoolFlag(filters.include_raw_hops, false)
      : !(settings?.merge_proxy_hops ?? true);
  const includeProbes =
    filters.includeProbes !== undefined
      ? parseBoolFlag(filters.includeProbes, false)
      : filters.include_probes !== undefined
      ? parseBoolFlag(filters.include_probes, false)
      : !(settings?.hide_probes ?? true);
  return { includeRawHops, includeProbes };
}

/**
 * Build parameterized SQL WHERE clause and parameter bindings from standard filter object.
 * Hides merged proxy hops and probe rows by default unless `includeRawHops` / `includeProbes` is true.
 * @param {object} [filters]
 * @param {string} [tableAlias='']
 */
export function buildFilterClause(filters = {}, tableAlias = '') {
  const pfx = tableAlias ? `${tableAlias}.` : '';
  const clauses = [];
  const params = [];

  const includeRawHops = parseBoolFlag(filters.includeRawHops ?? filters.include_raw_hops, false);
  const includeProbes = parseBoolFlag(filters.includeProbes ?? filters.include_probes, false);
  if (!includeRawHops) {
    clauses.push(`${pfx}merged_into_id IS NULL`);
  }
  if (!includeProbes) {
    clauses.push(`COALESCE(${pfx}is_probe, 0) = 0`);
  }

  const era = filters.era;
  if (era && era !== 'all') {
    clauses.push(`${pfx}era = ?`);
    params.push(String(era));
  }

  if (filters.checkInRow && filters.from) {
    const lower = checkInStart(filters.from, filters.to, filters.sinceRow, pfx);
    clauses.push(lower.clause);
    params.push(...lower.params);
    if (/^\d+$/.test(filters.throughRow)) {
      clauses.push(`${pfx}id <= ?`);
      params.push(Number(filters.throughRow));
    }
  } else if (filters.from) {
    clauses.push(`${pfx}created_at >= ?`);
    params.push(String(filters.from).trim());
  }

  if (filters.to) {
    let toIso = String(filters.to).trim();
    if (/^\d{4}-\d{2}-\d{2}$/.test(toIso)) {
      toIso = `${toIso}T23:59:59.999Z`;
    }
    clauses.push(`${pfx}created_at <= ?`);
    params.push(toIso);
  }

  const accountId = filters.accountId || filters.account_id || filters.account;
  if (accountId && accountId !== 'all') {
    clauses.push(`${pfx}account_id = ?`);
    params.push(String(accountId));
  }

  const modelId = filters.modelId || filters.model_id || filters.model;
  if (modelId && modelId !== 'all') {
    clauses.push(`(${pfx}model_id = ? OR ${pfx}model_raw = ?)`);
    const norm = normalizeModelId(String(modelId));
    params.push(norm, String(modelId));
  }

  const sourceTool = filters.sourceTool || filters.source_tool || filters.source;
  if (sourceTool && sourceTool !== 'all') {
    clauses.push(`${pfx}source_tool = ?`);
    params.push(String(sourceTool));
  }

  if (filters.workspace && filters.workspace !== 'all') {
    clauses.push(`${pfx}workspace LIKE ?`);
    params.push(`%${String(filters.workspace).trim()}%`);
  }

  const sessionId = filters.sessionId || filters.session_id;
  if (sessionId) {
    clauses.push(`${pfx}session_id = ?`);
    params.push(String(sessionId));
  }

  if (filters.checkInRow) {
    // SQLite row-value IS also matches the unassigned (NULL session) group.
    clauses.push(`(${pfx}account_id, ${pfx}source_tool, ${pfx}session_id, ${pfx}model_id) IS
      (SELECT account_id, source_tool, session_id, model_id FROM requests WHERE id = ?)`);
    params.push(Number(filters.checkInRow));
  }

  const statusFilter = filters.status ? String(filters.status).trim().toLowerCase() : '';
  if (statusFilter && statusFilter !== 'all') {
    if (statusFilter === 'ok' || statusFilter === 'success') {
      clauses.push(`(${pfx}status = 'ok' AND ${pfx}status_code < 400)`);
    } else if (statusFilter === 'error' || statusFilter === 'err') {
      clauses.push(`(${pfx}status != 'ok' OR ${pfx}status_code >= 400)`);
    } else if (statusFilter === '4xx') {
      clauses.push(`(${pfx}status_code >= 400 AND ${pfx}status_code < 500)`);
    } else if (statusFilter === '5xx') {
      clauses.push(`${pfx}status_code >= 500`);
    } else {
      clauses.push(`${pfx}status = ?`);
      params.push(statusFilter);
    }
  }

  const searchTerm = filters.q || filters.search;
  if (searchTerm) {
    const qLike = `%${String(searchTerm).trim()}%`;
    clauses.push(
      `(${pfx}model_id LIKE ? OR ${pfx}model_raw LIKE ? OR ${pfx}account_id LIKE ? OR ${pfx}title LIKE ? OR ${pfx}workspace LIKE ? OR ${pfx}session_id LIKE ? OR ${pfx}endpoint LIKE ?)`
    );
    params.push(qLike, qLike, qLike, qLike, qLike, qLike, qLike);
  }

  const whereSql = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
  return { whereSql, clauses, params };
}

function maybeMaskAccountFields(obj, privacyMask, maskAccountIdDirectly = false) {
  if (!privacyMask || !obj) return obj;
  const out = { ...obj };
  if (out.email_or_label && out.email_or_label.includes('@')) {
    out.email_or_label = maskEmail(out.email_or_label);
  }
  if (out.display_name && out.display_name.includes('@')) {
    out.display_name = maskEmail(out.display_name);
  }
  if (out.account_email) {
    out.account_email = maskEmail(out.account_email);
  }
  if (out.account_id && typeof out.account_id === 'string' && out.account_id.includes('@')) {
    const masked = maskEmail(out.account_id);
    out.account_id_masked = masked;
    if (maskAccountIdDirectly) {
      out.account_id = masked;
    }
  }
  if (out.safety_identifier) {
    out.safety_identifier = maskIdentifier(out.safety_identifier);
  }
  for (const field of ['endpoint', 'base_url']) {
    if (out[field]) out[field] = String(out[field]).replace(/[?#].*$/s, '').replace(/\/\/[^/@]*@/, '//');
  }
  return Object.fromEntries(Object.entries(out).map(([field, value]) => [field, maskField(field, value)]));
}

/** Paths lose the user name in every field, stored details also lose keys and logins. */
function maskField(field, value) {
  if (typeof value === 'string') return field.endsWith('_json') ? maskDetails(value) : maskWorkspacePath(value);
  return value && DETAILS.has(field) ? safeJsonParse(maskDetails(JSON.stringify(value)), null) : value;
}

const DETAILS = new Set(['meta', 'headers', 'analysis', 'attribution']);
const SECRET_NAME = /secret|passw|credential|authorization|cookie|(?:api|private|access)[-_]?key|token$/i;

/** Stored details as JSON text, without keys and without the user name in a path. */
function maskDetails(text) {
  const open = (field, value) => (typeof value === 'string' && SECRET_NAME.test(field) ? undefined : value);
  return JSON.stringify(deepScrubSecrets(safeJsonParse(text, text)), open)
    .replace(/(https?:\/\/)[^/\s"@]*@/gi, '$1')
    .replace(/(https?:\/\/[^\s"?#]*)[?#][^\s"\\]*/gi, '$1')
    .replace(/((?:[A-Z]:|[\\/])[\\/]*(?:Users|home)[\\/]+)[^\\/"]+/gi, '$1<user>');
}

function queryRolling5hRows(db, sinceIso, { includeRawHops, includeProbes }) {
  const clauses = ['created_at >= ?'];
  if (!includeRawHops) clauses.push('merged_into_id IS NULL');
  if (!includeProbes) clauses.push('COALESCE(is_probe, 0) = 0');
  return db
    .prepare(
      `SELECT
         account_id,
         COUNT(*) AS requests,
         COUNT(*) FILTER (WHERE pricing_status IN ('unknown','reported')) AS unpriced_requests,
         COALESCE(SUM(input_tokens + output_tokens + cache_read_tokens + cache_write_tokens + reasoning_tokens), 0) AS tokens,
         COALESCE(SUM(api_list_cost_usd), 0) AS api_list_cost_usd,
         COALESCE(SUM(billed_cost_usd), 0) AS billed_cost_usd
       FROM requests
       WHERE ${clauses.join(' AND ')}
       GROUP BY account_id`
    )
    .all(sinceIso);
}

function queryRolling5hStats(db, { includeRawHops = false, includeProbes = false } = {}) {
  const sinceIso = new Date(Date.now() - ROLLING_WINDOW_MS).toISOString();
  const usage = readUsage(db, { from: sinceIso, includeRawHops, includeProbes });
  const rows = usage
    ? usage.by((cell) => cell.account_id).map((cell) => ({
        ...cell,
        tokens: cell.input_tokens + cell.output_tokens + cell.cache_read_tokens + cell.cache_write_tokens + cell.reasoning_tokens,
      }))
    : queryRolling5hRows(db, sinceIso, { includeRawHops, includeProbes });

  const byAccount = new Map();
  let totalRequests = 0;
  let totalTokens = 0;
  let totalApiListUsd = 0;
  let totalBilledUsd = 0;
  for (const r of rows) {
    const reqs = Number(r.requests || 0);
    const toks = Number(r.tokens || 0);
    const listCost = roundNum(r.api_list_cost_usd || 0, 6);
    const billedCost = roundNum(r.billed_cost_usd || 0, 6);
    byAccount.set(r.account_id, {
      requests: reqs,
      tokens: toks,
      api_list_cost_usd: listCost,
      billed_cost_usd: billedCost,
      burn_rate_tok_min: roundNum(toks / ROLLING_WINDOW_MINUTES, 1),
    });
    totalRequests += reqs;
    totalTokens += toks;
    totalApiListUsd += listCost;
    totalBilledUsd += billedCost;
  }

  return {
    byAccount,
    global: {
      window_hours: ROLLING_WINDOW_HOURS,
      unpriced_requests: rows.reduce((sum, r) => sum + r.unpriced_requests, 0),
      since: sinceIso,
      requests: totalRequests,
      tokens: totalTokens,
      api_list_cost_usd: roundNum(totalApiListUsd, 6),
      billed_cost_usd: roundNum(totalBilledUsd, 6),
      burn_rate_tok_min: roundNum(totalTokens / ROLLING_WINDOW_MINUTES, 1),
    },
  };
}

/**
 * List accounts with aggregated token/cost usage, value multipliers, and quota snapshots.
 * @param {import('node:sqlite').DatabaseSync} db
 * @param {object} [filters]
 */
export function listAccounts(db, filters = {}) {
  const settings = getSettings(db);
  const privacyMask =
    filters.privacyMask !== undefined ? Boolean(filters.privacyMask) : settings.privacyMask;
  const maskIdDirectly = Boolean(filters.maskAccountIdDirectly);
  const fxUsdTry = settings.fxUsdTry || DEFAULT_FX_USD_TRY;
  const vis = resolveVisibilityFlags(filters, settings);

  const { whereSql, params } = buildFilterClause({ ...filters, ...vis });
  const usage = readUsage(db, { ...filters, ...vis }, filters.timeZone);
  const usageRows = usage
    ? usage.by((cell) => cell.account_id).map((cell) => ({ ...cell, source_tool: cell.source_max }))
    : db
    .prepare(
      `SELECT
         account_id,
         MAX(source_tool) AS source_tool,
         MAX(provider) AS provider,
         MAX(account_email) AS account_email,
         COUNT(*) FILTER (WHERE pricing_status IN ('unknown','reported')) AS unpriced_requests,
         COUNT(*) FILTER (WHERE pricing_status = 'unknown') AS unbilled_requests,
         COUNT(*) AS requests,
         COALESCE(SUM(input_tokens), 0) AS input_tokens,
         COALESCE(SUM(uncached_input_tokens), 0) AS uncached_input_tokens,
         COALESCE(SUM(output_tokens), 0) AS output_tokens,
         COALESCE(SUM(cache_read_tokens), 0) AS cache_read_tokens,
         COALESCE(SUM(cache_write_tokens), 0) AS cache_write_tokens,
         COALESCE(SUM(reasoning_tokens), 0) AS reasoning_tokens,
         COALESCE(SUM(compressed_tokens), 0) AS compressed_tokens,
         COALESCE(SUM(api_list_cost_usd), 0) AS api_list_cost_usd,
         COALESCE(SUM(billed_cost_usd), 0) AS billed_cost_usd,
         COALESCE(SUM(cache_savings_usd), 0) AS cache_savings_usd,
         COALESCE(SUM(compression_savings_usd), 0) AS compression_savings_usd,
         MIN(created_at) AS first_seen_at,
         MAX(created_at) AS last_seen_at
       FROM requests
       ${whereSql}
       GROUP BY account_id`
    )
    .all(...params);

  const rolling5h = queryRolling5hStats(db, vis);

  const usageMap = new Map(usageRows.map((u) => [u.account_id, u]));
  let dbAccounts = db
    .prepare(`SELECT ${ACCOUNT_COLS} FROM accounts ORDER BY is_active DESC, account_id ASC LIMIT 2000`)
    .all();
  const seenIds = new Set(dbAccounts.map((a) => a.account_id));

  for (const u of usageRows) {
    if (!seenIds.has(u.account_id)) {
      const planType = inferDefaultPlanType(u.source_tool, null, null);
      const defaultLabel = u.account_id === 'antigravity-main' ? 'Antigravity 2.0' : u.account_id;
      dbAccounts.push({
        account_id: u.account_id,
        source_tool: u.source_tool || 'antigravity',
        provider: u.provider || 'unknown',
        email_or_label: u.account_email || defaultLabel,
        display_name: u.account_email || defaultLabel,
        auth_type: 'api',
        plan_type: planType,
        monthly_fee_usd: 0.0,
        daily_budget_usd: 0,
        monthly_budget_usd: 0,
        group_name: '',
        is_active: 1,
        is_user_configured: 0,
        detected_plan: '',
        detected_tier_source: '',
        detected_tier_confidence: '',
        fast_tier: 0,
        quota_5h_remaining_pct: null,
        quota_5h_reset_at: null,
        quota_7d_remaining_pct: null,
        quota_7d_reset_at: null,
        metadata_json: null,
      });
    }
  }

  const filterAccountId = filters.accountId || filters.account_id || filters.account;
  if (filterAccountId && filterAccountId !== 'all') {
    dbAccounts = dbAccounts.filter((a) => a.account_id === String(filterAccountId));
  }
  const filterSourceTool = filters.sourceTool || filters.source_tool || filters.source;
  if (filterSourceTool && filterSourceTool !== 'all') {
    dbAccounts = dbAccounts.filter(
      (a) => a.source_tool === String(filterSourceTool) || usageMap.has(a.account_id)
    );
  }

  const quotaRows = queryLatestQuotaSnapshots(db, 100);
  const quotasByAccount = new Map();
  for (const q of quotaRows) {
    if (!quotasByAccount.has(q.account_id)) quotasByAccount.set(q.account_id, []);
    quotasByAccount.get(q.account_id).push(maybeMaskAccountFields(q, privacyMask, maskIdDirectly));
  }

  const results = dbAccounts.map((acc) => {
    const u = usageMap.get(acc.account_id) || {};
    const r5 = rolling5h.byAccount.get(acc.account_id) || {
      tokens: 0,
      requests: 0,
      api_list_cost_usd: 0,
      burn_rate_tok_min: 0,
    };
    const requests = Number(u.requests || 0);
    const inputTokens = Number(u.input_tokens || 0);
    const uncachedInputTokens = Number(u.uncached_input_tokens || 0);
    const outputTokens = Number(u.output_tokens || 0);
    const cacheReadTokens = Number(u.cache_read_tokens || 0);
    const cacheWriteTokens = Number(u.cache_write_tokens || 0);
    const reasoningTokens = Number(u.reasoning_tokens || 0);
    const compressedTokens = Number(u.compressed_tokens || 0);
    const totalTokens =
      inputTokens + outputTokens + cacheReadTokens + cacheWriteTokens + reasoningTokens;

    const cacheDenom = uncachedInputTokens + cacheReadTokens + cacheWriteTokens;
    const cacheHitPct = cacheDenom > 0 ? roundNum((cacheReadTokens / cacheDenom) * 100, 1) : 0;

    const apiListUsd = roundNum(u.api_list_cost_usd || 0, 6);
    const billedUsd = roundNum(u.billed_cost_usd || 0, 6);
    const cacheSavingsUsd = roundNum(u.cache_savings_usd || 0, 6);
    const compressionSavingsUsd = roundNum(u.compression_savings_usd || 0, 6);
    const priced = requests - (u.unpriced_requests || 0);
    const avgCostPerRequestUsd = priced > 0 ? roundNum(apiListUsd / priced, 6) : 0;

    const valueStats = computeAccountValueStats(apiListUsd, {
      ...acc,
      billed_cost_usd: billedUsd,
    });

    const row = {
      ...acc,
      fast_tier: Boolean(acc.fast_tier),
      is_user_configured: Boolean(acc.is_user_configured),
      detected_plan: acc.detected_plan || '',
      detected_tier_source: acc.detected_tier_source || '',
      detected_tier_confidence: acc.detected_tier_confidence || '',
      quota_5h_remaining_pct: toNullableNum(acc.quota_5h_remaining_pct),
      quota_5h_reset_at: acc.quota_5h_reset_at || null,
      quota_7d_remaining_pct: toNullableNum(acc.quota_7d_remaining_pct),
      quota_7d_reset_at: acc.quota_7d_reset_at || null,
      requests,
      total_requests: requests,
      unpriced_requests: u.unpriced_requests ?? 0,
      unbilled_requests: u.unbilled_requests ?? 0,
      input_tokens: inputTokens,
      uncached_input_tokens: uncachedInputTokens,
      output_tokens: outputTokens,
      cache_read_tokens: cacheReadTokens,
      cache_write_tokens: cacheWriteTokens,
      reasoning_tokens: reasoningTokens,
      compressed_tokens: compressedTokens,
      total_tokens: totalTokens,
      rolling_5h_tokens: r5.tokens,
      rolling_5h_requests: r5.requests,
      rolling_5h_cost_usd: r5.api_list_cost_usd,
      burn_rate_tok_min: r5.burn_rate_tok_min,
      cache_hit_pct: cacheHitPct,
      api_list_cost_usd: apiListUsd,
      api_list_cost_try: roundNum(apiListUsd * fxUsdTry, 2),
      billed_cost_usd: billedUsd,
      billed_cost_try: roundNum(billedUsd * fxUsdTry, 2),
      subscription_fee_usd: valueStats.subscription_fee_usd,
      subscription_fee_try: roundNum(valueStats.subscription_fee_usd * fxUsdTry, 2),
      effective_paid_usd: valueStats.effective_paid_usd,
      effective_paid_try: roundNum(valueStats.effective_paid_usd * fxUsdTry, 2),
      list_value_multiplier: u.unpriced_requests ? null : valueStats.list_value_multiplier,
      cache_savings_usd: cacheSavingsUsd,
      compression_savings_usd: compressionSavingsUsd,
      total_savings_usd: roundNum(cacheSavingsUsd + compressionSavingsUsd, 6),
      avg_cost_per_request_usd: avgCostPerRequestUsd,
      first_seen_at: u.first_seen_at || acc.created_at || null,
      last_seen_at: u.last_seen_at || acc.updated_at || null,
      quotas: quotasByAccount.get(acc.account_id) || [],
    };

    return maybeMaskAccountFields(row, privacyMask, maskIdDirectly);
  });

  results.sort((a, b) => b.api_list_cost_usd - a.api_list_cost_usd || b.total_tokens - a.total_tokens);
  return results;
}

/** Visible requests and the newest one per tool. */
export function sourceCounts(db) {
  const usage = readUsage(db);
  return usage
    ? usage.by((cell) => cell.source_tool)
    : db.prepare(`SELECT source_tool, COUNT(*) AS requests, MAX(created_at) AS last_seen_at FROM requests
        WHERE merged_into_id IS NULL AND COALESCE(is_probe, 0) = 0 GROUP BY source_tool`).all();
}

/**
 * Side-by-side comparison cards for accounts/slots with rolling 5h burn rate and top models.
 * @param {import('node:sqlite').DatabaseSync} db
 * @param {object} [filters]
 */
export function compareAccounts(db, filters = {}) {
  const settings = getSettings(db);
  const privacyMask =
    filters.privacyMask !== undefined ? Boolean(filters.privacyMask) : settings.privacyMask;
  const maskIdDirectly = Boolean(filters.maskAccountIdDirectly);
  const fxUsdTry = settings.fxUsdTry || DEFAULT_FX_USD_TRY;
  const vis = resolveVisibilityFlags(filters, settings);

  // Compute raw unmasked IDs first so top_models joins cleanly, then mask each card.
  const baseAccounts = listAccounts(db, {
    ...filters,
    ...vis,
    privacyMask: false,
    maskAccountIdDirectly: false,
  });

  const { whereSql, params } = buildFilterClause({ ...filters, ...vis });
  const usage = readUsage(db, { ...filters, ...vis }, filters.timeZone);
  const topModelRows = usage
    ? usage
        .by((cell) => `${cell.account_id}\u0000${cell.model_id}`)
        .sort(mostExpensiveFirst)
        .map((cell) => ({
          ...cell,
          total_tokens: cell.input_tokens + cell.output_tokens + cell.cache_read_tokens + cell.cache_write_tokens + cell.reasoning_tokens,
        }))
    : db
    .prepare(
      `SELECT
         account_id,
         model_id,
         COUNT(*) AS requests,
         COUNT(*) FILTER (WHERE pricing_status IN ('unknown','reported')) AS unpriced_requests,
         COALESCE(SUM(input_tokens + output_tokens + cache_read_tokens + cache_write_tokens + reasoning_tokens), 0) AS total_tokens,
         COALESCE(SUM(api_list_cost_usd), 0) AS api_list_cost_usd
       FROM requests
       ${whereSql}
       GROUP BY account_id, model_id
       ORDER BY account_id ASC, api_list_cost_usd DESC, requests DESC`
    )
    .all(...params);

  const modelsByAcc = new Map();
  for (const r of topModelRows) {
    let arr = modelsByAcc.get(r.account_id);
    if (!arr) {
      arr = [];
      modelsByAcc.set(r.account_id, arr);
    }
    if (arr.length < 5) {
      arr.push({
        model_id: r.model_id,
        requests: Number(r.requests || 0),
        unpriced_requests: r.unpriced_requests,
        total_tokens: Number(r.total_tokens || 0),
        api_list_cost_usd: roundNum(r.api_list_cost_usd || 0, 6),
      });
    }
  }

  let totalApiList = 0;
  let totalBilled = 0;
  let totalEffectivePaid = 0;
  let totalR5Tok = 0;
  let totalR5Reqs = 0;
  let totalR5Cost = 0;

  const cards = baseAccounts.map((acc) => {
    totalApiList += Number(acc.api_list_cost_usd || 0);
    totalBilled += Number(acc.billed_cost_usd || 0);
    if (acc.total_requests > 0) {
      totalEffectivePaid += Number(acc.effective_paid_usd || 0);
    }
    totalR5Tok += Number(acc.rolling_5h_tokens || 0);
    totalR5Reqs += Number(acc.rolling_5h_requests || 0);
    totalR5Cost += Number(acc.rolling_5h_cost_usd || 0);

    const card = {
      account_id: acc.account_id,
      display_name: acc.display_name || acc.email_or_label || acc.account_id,
      email_or_label: acc.email_or_label || acc.account_id,
      source_tool: acc.source_tool,
      provider: acc.provider,
      plan_type: acc.plan_type,
      monthly_fee_usd: Number(acc.monthly_fee_usd || 0),
      detected_plan: acc.detected_plan || '',
      detected_tier_source: acc.detected_tier_source || '',
      detected_tier_confidence: acc.detected_tier_confidence || '',
      fast_tier: Boolean(acc.fast_tier),
      quota_5h_remaining_pct: acc.quota_5h_remaining_pct,
      quota_5h_reset_at: acc.quota_5h_reset_at,
      quota_7d_remaining_pct: acc.quota_7d_remaining_pct,
      quota_7d_reset_at: acc.quota_7d_reset_at,
      api_list_cost_usd: acc.api_list_cost_usd,
      api_list_cost_try: acc.api_list_cost_try,
      billed_cost_usd: acc.billed_cost_usd,
      billed_cost_try: acc.billed_cost_try,
      effective_paid_usd: acc.effective_paid_usd,
      list_value_multiplier: acc.list_value_multiplier,
      cache_hit_pct: acc.cache_hit_pct,
      cache_savings_usd: acc.cache_savings_usd,
      total_requests: acc.total_requests,
      unpriced_requests: acc.unpriced_requests,
      unbilled_requests: acc.unbilled_requests,
      total_tokens: acc.total_tokens,
      rolling_5h_tokens: acc.rolling_5h_tokens,
      rolling_5h_requests: acc.rolling_5h_requests,
      rolling_5h_cost_usd: acc.rolling_5h_cost_usd,
      burn_rate_tok_min: acc.burn_rate_tok_min,
      top_models: modelsByAcc.get(acc.account_id) || [],
      is_user_configured: Boolean(acc.is_user_configured),
      quotas: (acc.quotas || []).map((q) => maybeMaskAccountFields(q, privacyMask, maskIdDirectly)),
    };
    return maybeMaskAccountFields(card, privacyMask, maskIdDirectly);
  });

  const roundedList = roundNum(totalApiList, 6);
  const roundedPaid = roundNum(totalEffectivePaid, 4);
  return {
    accounts: cards,
    totals: {
      account_count: cards.length,
      api_list_cost_usd: roundedList,
      billed_cost_usd: roundNum(totalBilled, 6),
      effective_paid_usd: roundedPaid,
      list_value_multiplier:
        roundedPaid > 0 ? roundNum(roundedList / roundedPaid, 2) : roundedList > 0 ? null : 0,
      rolling_5h_tokens: totalR5Tok,
      rolling_5h_requests: totalR5Reqs,
      rolling_5h_cost_usd: roundNum(totalR5Cost, 6),
      burn_rate_tok_min: roundNum(totalR5Tok / ROLLING_WINDOW_MINUTES, 1),
    },
    fxUsdTry,
    privacyMask,
    updatedAt: new Date().toISOString(),
  };
}

/**
 * Update account plan, fee, budget, or label.
 * @param {import('node:sqlite').DatabaseSync} db
 * @param {string} accountId
 * @param {object} patch
 */
export function updateAccount(db, accountId, patch = {}) {
  const id = String(accountId || '').trim();
  if (!id) throw new Error('updateAccount requires accountId');

  const existing = db
    .prepare(`SELECT ${ACCOUNT_COLS} FROM accounts WHERE account_id = ? LIMIT 1`)
    .get(id);
  const now = new Date().toISOString();
  if (!existing) {
    upsertAccount(db, { account_id: id, ...patch });
  }

  const current = db
    .prepare(`SELECT ${ACCOUNT_COLS} FROM accounts WHERE account_id = ? LIMIT 1`)
    .get(id);
  const planType =
    patch.plan_type && ['api', 'subscription', 'free'].includes(patch.plan_type)
      ? patch.plan_type
      : current.plan_type;
  const planChanged = planType !== current.plan_type;
  const hasExplicitFee =
    patch.monthly_fee_usd !== undefined || patch.subscription_fee_usd !== undefined;
  const monthlyFee = hasExplicitFee
    ? Number(patch.monthly_fee_usd ?? patch.subscription_fee_usd)
    : planChanged && planType !== 'subscription'
    ? 0.0
    : current.monthly_fee_usd;
  const dailyBudget =
    patch.daily_budget_usd !== undefined
      ? Number(patch.daily_budget_usd)
      : current.daily_budget_usd;
  const monthlyBudget =
    patch.monthly_budget_usd !== undefined
      ? Number(patch.monthly_budget_usd)
      : current.monthly_budget_usd;
  const emailOrLabel =
    patch.email_or_label !== undefined
      ? String(patch.email_or_label).trim()
      : current.email_or_label;
  const displayName =
    patch.display_name !== undefined
      ? String(patch.display_name).trim()
      : patch.email_or_label !== undefined
      ? String(patch.email_or_label).trim()
      : current.display_name;
  const groupName =
    patch.group_name !== undefined ? String(patch.group_name).trim() : current.group_name;
  const isActive =
    patch.is_active !== undefined ? (patch.is_active ? 1 : 0) : current.is_active;

  db.exec('BEGIN');
  try {
    db.prepare(`
      UPDATE accounts
      SET plan_type = ?,
          monthly_fee_usd = ?,
          daily_budget_usd = ?,
          monthly_budget_usd = ?,
          email_or_label = ?,
          display_name = ?,
          group_name = ?,
          is_active = ?,
          is_user_configured = 1,
          updated_at = ?
      WHERE account_id = ?
    `).run(
      planType,
      monthlyFee,
      dailyBudget,
      monthlyBudget,
      emailOrLabel,
      displayName,
      groupName,
      isActive,
      now,
      id
    );

    if (planChanged) {
      if (planType === 'subscription' || planType === 'free') {
        db.prepare(`
          UPDATE requests
          SET plan_type = ?, billed_cost_usd = 0,
              pricing_status = CASE WHEN pricing_status = 'unknown' THEN 'reported' ELSE pricing_status END
          WHERE account_id = ?
        `).run(planType, id);
        db.prepare(`
          UPDATE sessions
          SET total_billed_cost_usd = 0
          WHERE account_id = ?
        `).run(id);
      } else {
        db.prepare(`
          UPDATE requests
          SET plan_type = 'api',
              pricing_status = CASE
                WHEN pricing_status = 'reported' AND explicit_billed_cost_usd IS NULL
                  AND COALESCE(provider_cost_usd, -1) < 0 THEN 'unknown'
                ELSE pricing_status END,
              billed_cost_usd = CASE
                WHEN explicit_billed_cost_usd IS NOT NULL THEN explicit_billed_cost_usd
                WHEN provider_cost_usd IS NOT NULL AND provider_cost_usd >= 0 THEN provider_cost_usd
                ELSE api_list_cost_usd
              END
          WHERE account_id = ?
        `).run(id);
        db.prepare(`
          UPDATE sessions
          SET total_billed_cost_usd = (
            SELECT ROUND(COALESCE(SUM(billed_cost_usd), 0), 8) FROM requests
            WHERE requests.session_id = sessions.session_id AND merged_into_id IS NULL AND is_probe = 0
          )
          WHERE account_id = ?
        `).run(id);
      }
    }

    db.exec('COMMIT');
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }

  return db
    .prepare(`SELECT ${ACCOUNT_COLS} FROM accounts WHERE account_id = ? LIMIT 1`)
    .get(id);
}

/**
 * List all models in the catalog with aggregated usage statistics.
 * Honors `era`, `from`, `to`, `sourceTool`, `accountId`, `modelId`, and `q` filters.
 * @param {import('node:sqlite').DatabaseSync} db
 * @param {object} [filters]
 */
export function listModels(db, filters = {}) {
  const settings = getSettings(db);
  const vis = resolveVisibilityFlags(filters, settings);
  const { whereSql, params } = buildFilterClause({ ...filters, ...vis });
  const usage = readUsage(db, { ...filters, ...vis });
  const usageRows = usage
    ? usage.by((cell) => cell.model_id).map((cell) => ({
        ...cell,
        avg_ttft_ms: average(cell.ttft_all_sum, cell.ttft_all_n),
        avg_tok_per_sec: average(cell.tps_all_sum, cell.tps_all_n),
      }))
    : db
    .prepare(
      `SELECT
         model_id,
         COUNT(*) AS requests,
         COUNT(*) FILTER (WHERE pricing_status IN ('unknown','reported')) AS unpriced_requests,
         COALESCE(SUM(input_tokens), 0) AS input_tokens,
         COALESCE(SUM(output_tokens), 0) AS output_tokens,
         COALESCE(SUM(cache_read_tokens), 0) AS cache_read_tokens,
         COALESCE(SUM(cache_write_tokens), 0) AS cache_write_tokens,
         COALESCE(SUM(reasoning_tokens), 0) AS reasoning_tokens,
         COALESCE(SUM(api_list_cost_usd), 0) AS api_list_cost_usd,
         COALESCE(SUM(billed_cost_usd), 0) AS billed_cost_usd,
         COALESCE(SUM(cache_savings_usd), 0) AS cache_savings_usd,
         AVG(ttft_ms) AS avg_ttft_ms,
         AVG(tok_per_sec) AS avg_tok_per_sec
       FROM requests
       ${whereSql}
       GROUP BY model_id`
    )
    .all(...params);

  const usageMap = new Map(usageRows.map((u) => [u.model_id, u]));
  let models = db
    .prepare(`SELECT ${MODEL_COLS} FROM models ORDER BY is_custom DESC, provider ASC, model_id ASC LIMIT 5000`)
    .all();

  // Observed models still need an override control before a catalog lists them.
  const catalogIds = new Set(models.map(m => m.model_id));
  for (const model_id of usageMap.keys()) {
    if (!catalogIds.has(model_id) && model_id !== 'unknown') {
      models.push({ model_id, display_name: model_id, context_window: 0, source: 'observed' });
    }
  }
  const filterModelId = filters.modelId || filters.model_id;
  if (filterModelId && filterModelId !== 'all') {
    const rawTarget = String(filterModelId).trim();
    const normTarget = normalizeModelId(rawTarget);
    models = models.filter(
      (m) => m.model_id === normTarget || m.model_id === rawTarget
    );
  }

  if (filters.q) {
    const needle = String(filters.q).trim().toLowerCase();
    if (needle) {
      models = models.filter((m) =>
        `${m.model_id} ${m.display_name} ${m.provider}`.toLowerCase().includes(needle)
      );
    }
  }

  return models.map((m) => {
    const u = usageMap.get(m.model_id) || {};
    const requests = Number(u.requests || 0);
    const priced = requests - (u.unpriced_requests || 0);
    const totalTokens =
      Number(u.input_tokens || 0) +
      Number(u.output_tokens || 0) +
      Number(u.cache_read_tokens || 0) +
      Number(u.cache_write_tokens || 0) +
      Number(u.reasoning_tokens || 0);
    const apiListUsd = roundNum(u.api_list_cost_usd || 0, 6);

    return {
      ...m,
      is_custom: Boolean(m.is_custom),
      unpriced_requests: u.unpriced_requests ?? 0,
      requests,
      total_tokens: totalTokens,
      input_tokens: Number(u.input_tokens || 0),
      output_tokens: Number(u.output_tokens || 0),
      cache_read_tokens: Number(u.cache_read_tokens || 0),
      cache_write_tokens: Number(u.cache_write_tokens || 0),
      reasoning_tokens: Number(u.reasoning_tokens || 0),
      api_list_cost_usd: apiListUsd,
      billed_cost_usd: roundNum(u.billed_cost_usd || 0, 6),
      cache_savings_usd: roundNum(u.cache_savings_usd || 0, 6),
      avg_cost_per_request_usd: priced > 0 ? roundNum(apiListUsd / priced, 6) : null,
      avg_ttft_ms: u.avg_ttft_ms != null ? roundNum(u.avg_ttft_ms, 1) : null,
      avg_tok_per_sec: u.avg_tok_per_sec != null ? roundNum(u.avg_tok_per_sec, 1) : null,
    };
  });
}

/**
 * Create or update a model pricing entry (marks `is_custom = 1` so live sync preserves user overrides).
 * @param {import('node:sqlite').DatabaseSync} db
 * @param {string} modelId
 * @param {object} patch
 */
export function updateModel(db, modelId, patch = {}) {
  const id = normalizeModelId(modelId || patch.model_id);
  if (!id || id === 'unknown') throw new Error('updateModel requires a valid modelId');

  const now = new Date().toISOString();
  const existing = db
    .prepare(`SELECT ${MODEL_COLS} FROM models WHERE model_id = ? LIMIT 1`)
    .get(id);

  const provider = String(patch.provider ?? existing?.provider ?? 'custom').trim();
  const displayName = String(patch.display_name ?? existing?.display_name ?? id).trim();
  const contextWindow = Number(patch.context_window ?? existing?.context_window ?? 0);
  const inputPer1M = Number(patch.input_per_1m ?? existing?.input_per_1m ?? -1);
  const outputPer1M = Number(patch.output_per_1m ?? existing?.output_per_1m ?? -1);
  const cacheReadPer1M = Number(
    patch.cache_read_per_1m ?? existing?.cache_read_per_1m ?? -1
  );
  const cacheWritePer1M = Number(
    patch.cache_write_per_1m ?? existing?.cache_write_per_1m ?? -1
  );
  const reasoningPer1M = Number(
    patch.reasoning_per_1m ?? existing?.reasoning_per_1m ?? outputPer1M
  );
  const requestFeeUsd = Number(patch.request_fee_usd ?? existing?.request_fee_usd ?? 0);
  const creditMultiplier = Number(
    patch.credit_multiplier ?? existing?.credit_multiplier ?? 1.0
  );
  const isCustom = patch.is_custom !== undefined ? (patch.is_custom ? 1 : 0) : 1;

  db.prepare(`
    INSERT INTO models (
      model_id,
      provider,
      display_name,
      context_window,
      input_per_1m,
      output_per_1m,
      cache_read_per_1m,
      cache_write_per_1m,
      reasoning_per_1m,
      request_fee_usd,
      credit_multiplier,
      source,
      is_custom,
      updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'custom', ?, ?)
    ON CONFLICT(model_id) DO UPDATE SET
      provider = excluded.provider,
      display_name = excluded.display_name,
      context_window = excluded.context_window,
      input_per_1m = excluded.input_per_1m,
      output_per_1m = excluded.output_per_1m,
      cache_read_per_1m = excluded.cache_read_per_1m,
      cache_write_per_1m = excluded.cache_write_per_1m,
      reasoning_per_1m = excluded.reasoning_per_1m,
      request_fee_usd = excluded.request_fee_usd,
      credit_multiplier = excluded.credit_multiplier,
      is_custom = excluded.is_custom,
      updated_at = excluded.updated_at
  `).run(
    id,
    provider,
    displayName,
    contextWindow,
    inputPer1M,
    outputPer1M,
    cacheReadPer1M,
    cacheWritePer1M,
    reasoningPer1M,
    requestFeeUsd,
    creditMultiplier,
    isCustom,
    now
  );

  return db
    .prepare(`SELECT ${MODEL_COLS} FROM models WHERE model_id = ? LIMIT 1`)
    .get(id);
}

const REQUEST_SORT_COLUMNS = {
  created_at: 'created_at',
  cost: 'api_list_cost_usd',
  api_list_cost_usd: 'api_list_cost_usd',
  billed_cost_usd: 'billed_cost_usd',
  context_tokens: 'context_tokens',
  context_utilization: 'context_utilization',
  context_pct: 'context_utilization',
  input_tokens: 'input_tokens',
  output_tokens: 'output_tokens',
  cache_read_tokens: 'cache_read_tokens',
  latency_ms: 'latency_ms',
  ttft_ms: 'ttft_ms',
  tok_per_sec: 'tok_per_sec',
  tokens_per_sec: 'tok_per_sec',
};

function fetchMergedHopSummaries(db, parentIds, privacyMask, maskIdDirectly = false) {
  const map = new Map();
  if (!Array.isArray(parentIds) || parentIds.length === 0) return map;

  const CHUNK_SIZE = 400;
  for (let i = 0; i < parentIds.length; i += CHUNK_SIZE) {
    const chunk = parentIds.slice(i, i + CHUNK_SIZE);
    const placeholders = chunk.map(() => '?').join(', ');
    const rows = db
      .prepare(
        `SELECT id, merged_into_id, source_tool, account_id, provider, combo_name,
                ttft_ms, tok_per_sec, latency_ms, provider_cost_usd
         FROM requests
         WHERE merged_into_id IN (${placeholders})
         ORDER BY id ASC
         LIMIT 5000`
      )
      .all(...chunk);
    for (const r of rows) {
      let arr = map.get(r.merged_into_id);
      if (!arr) {
        arr = [];
        map.set(r.merged_into_id, arr);
      }
      arr.push(maybeMaskAccountFields(r, privacyMask, maskIdDirectly));
    }
  }

  const summaries = new Map();
  for (const [parentId, hops] of map.entries()) {
    const primary =
      hops.find((h) => h.source_tool === 'omniroute' || h.source_tool === '9router' || h.source_tool === 'tee-proxy') ||
      hops[0];
    summaries.set(parentId, {
      count: hops.length,
      hop_ids: hops.map((h) => h.id),
      source_tool: primary.source_tool,
      account_id: primary.account_id,
      ...(primary.account_id_masked ? { account_id_masked: primary.account_id_masked } : {}),
      provider: primary.provider || 'unknown',
      combo_name: primary.combo_name || '',
      ttft_ms: primary.ttft_ms != null ? roundNum(primary.ttft_ms, 1) : null,
      tok_per_sec: primary.tok_per_sec != null ? roundNum(primary.tok_per_sec, 1) : null,
      provider_cost_usd: primary.provider_cost_usd ?? null,
    });
  }
  return summaries;
}

/**
 * List individual requests with filtering, search, pagination (offset or keyset cursor), sorting,
 * probe/proxy-hop filtering, and linked `merged_hop` summaries.
 * @param {import('node:sqlite').DatabaseSync} db
 * @param {object} [filters]
 */
export function listRequests(db, filters = {}) {
  const settings = getSettings(db);
  const privacyMask =
    filters.privacyMask !== undefined ? Boolean(filters.privacyMask) : settings.privacyMask;
  const maskIdDirectly = Boolean(filters.maskAccountIdDirectly);
  const fxUsdTry = settings.fxUsdTry || DEFAULT_FX_USD_TRY;
  const vis = resolveVisibilityFlags(filters, settings);

  const { clauses, params, whereSql } = buildFilterClause({ ...filters, ...vis });
  const sortKey = REQUEST_SORT_COLUMNS[filters.sort] || 'created_at';
  const sortDir = String(filters.dir || 'DESC').toUpperCase() === 'ASC' ? 'ASC' : 'DESC';
  const maxLimit = filters._allowLargeExport ? 50000 : 1000;
  const limit = Math.min(maxLimit, Math.max(1, Number(filters.limit) || 100));
  const offset = Math.max(0, Number(filters.offset) || 0);
  const rawCursor = filters.cursor !== undefined && filters.cursor !== null && filters.cursor !== ''
    ? Number(filters.cursor)
    : null;
  const useCursor = rawCursor !== null && Number.isInteger(rawCursor) && rawCursor > 0;

  const total =
    readUsage(db, { ...filters, ...vis })?.requests ??
    Number(db.prepare(`SELECT COUNT(*) AS cnt FROM requests ${whereSql}`).get(...params)?.cnt || 0);

  let pageWhere = whereSql;
  let pageParams = [...params];
  let orderSql = `ORDER BY ${sortKey} ${sortDir}, id DESC`;
  let offsetClause = 'OFFSET ?';
  if (useCursor && sortKey === 'created_at') {
    const cmp = sortDir === 'ASC' ? '>' : '<';
    const cursorClauses = [...clauses, `id ${cmp} ?`];
    pageWhere = `WHERE ${cursorClauses.join(' AND ')}`;
    pageParams.push(rawCursor);
    orderSql = `ORDER BY id ${sortDir}`;
    offsetClause = '';
  }

  const rows = useCursor && sortKey === 'created_at'
    ? db
        .prepare(
          `SELECT ${REQUEST_COLS}
           FROM requests
           ${pageWhere}
           ${orderSql}
           LIMIT ?`
        )
        .all(...pageParams, limit + 1)
    : db
        .prepare(
          `SELECT ${REQUEST_COLS}
           FROM requests
           ${pageWhere}
           ${orderSql}
           LIMIT ? ${offsetClause}`
        )
        .all(...pageParams, limit, offset);

  const hasMoreCursor = useCursor && sortKey === 'created_at' && rows.length > limit;
  const pageRows = hasMoreCursor ? rows.slice(0, limit) : rows;
  const items = presentRequestRows(db, pageRows, { fxUsdTry, privacyMask, maskIdDirectly });

  const nextCursor =
    pageRows.length > 0 && (hasMoreCursor || offset + pageRows.length < total)
      ? pageRows[pageRows.length - 1].id
      : null;

  return {
    rows: items,
    items,
    requests: items,
    total,
    limit,
    offset,
    nextCursor,
    includeRawHops: vis.includeRawHops,
    includeProbes: vis.includeProbes,
    fxUsdTry,
    privacyMask,
  };
}

/** Stored request rows in the order of the given ids. */
function requestRowsById(db, ids) {
  const row = db.prepare(`SELECT ${REQUEST_COLS} FROM requests WHERE id = ?`);
  return ids.map((id) => row.get(id)).filter(Boolean);
}

/** Add context share, lira amounts and the merged proxy hop to stored request rows. */
function presentRequestRows(db, rows, { fxUsdTry, privacyMask, maskIdDirectly }) {
  const hopSummaries = fetchMergedHopSummaries(
    db,
    rows.map((r) => r.id),
    privacyMask,
    maskIdDirectly
  );
  return rows.map((r) => {
    const contextPct =
      r.context_window > 0 ? roundNum((r.context_tokens / r.context_window) * 100, 1) : null;
    const item = {
      ...r,
      context_pct: contextPct,
      tokens_per_sec: r.tok_per_sec,
      api_list_cost_try: r.api_list_cost_usd == null ? null : roundNum(r.api_list_cost_usd * fxUsdTry, 4),
      billed_cost_try: r.billed_cost_usd == null ? null : roundNum(r.billed_cost_usd * fxUsdTry, 4),
      merged_hop: hopSummaries.get(r.id) || null,
    };
    return maybeMaskAccountFields(item, privacyMask, maskIdDirectly);
  });
}

/**
 * Fetch full detail for a single request ID including linked proxy hops and parsed `meta_json`.
 * @param {import('node:sqlite').DatabaseSync} db
 * @param {number|string} requestId
 * @param {{ privacyMask?: boolean, maskAccountIdDirectly?: boolean }} [opts]
 */
export function getRequestById(db, requestId, opts = {}) {
  const id = Number(requestId);
  if (!Number.isInteger(id) || id <= 0) return null;
  const settings = getSettings(db);
  const privacyMask = opts.privacyMask !== undefined ? Boolean(opts.privacyMask) : settings.privacyMask;
  const maskIdDirectly = Boolean(opts.maskAccountIdDirectly);
  const fxUsdTry = settings.fxUsdTry || DEFAULT_FX_USD_TRY;

  const row = db
    .prepare(`SELECT ${REQUEST_COLS} FROM requests WHERE id = ? LIMIT 1`)
    .get(id);
  if (!row) return null;

  const hops = db
    .prepare(
      `SELECT ${REQUEST_COLS}
       FROM requests
       WHERE merged_into_id = ?
       ORDER BY created_at ASC, id ASC
       LIMIT 100`
    )
    .all(id)
    .map((h) => {
      const parsedMeta = safeJsonParse(h.meta_json, null);
      return maybeMaskAccountFields(
        {
          ...h,
          meta: parsedMeta,
          tokens_per_sec: h.tok_per_sec,
          api_list_cost_try: h.api_list_cost_usd == null ? null : roundNum(h.api_list_cost_usd * fxUsdTry, 4),
          billed_cost_try: h.billed_cost_usd == null ? null : roundNum(h.billed_cost_usd * fxUsdTry, 4),
        },
        privacyMask,
        maskIdDirectly
      );
    });

  let parentRequest = null;
  if (row.merged_into_id != null) {
    const parent = db
      .prepare(
        `SELECT id, dedup_key, created_at, source_tool, account_id, session_id, model_id,
                input_tokens, output_tokens, api_list_cost_usd
         FROM requests
         WHERE id = ?
         LIMIT 1`
      )
      .get(row.merged_into_id);
    if (parent) {
      parentRequest = maybeMaskAccountFields(parent, privacyMask, maskIdDirectly);
    }
  }

  const contextPct =
    row.context_window > 0 ? roundNum((row.context_tokens / row.context_window) * 100, 1) : null;

  return maybeMaskAccountFields(
    {
      ...row,
      context_pct: contextPct,
      tokens_per_sec: row.tok_per_sec,
      api_list_cost_try: row.api_list_cost_usd == null ? null : roundNum(row.api_list_cost_usd * fxUsdTry, 4),
      billed_cost_try: row.billed_cost_usd == null ? null : roundNum(row.billed_cost_usd * fxUsdTry, 4),
      meta: safeJsonParse(row.meta_json, null),
      // A tool may log no ID while the router's own record of the same request has one.
      identity: [row, ...hops].filter(hasAnswer).map(judgeRequest).find((seen) => seen.verdict !== 'none') ??
        (hasAnswer(row) ? judgeRequest(row) : null),
      merged_hops: hops,
      parent_request: parentRequest,
    },
    privacyMask,
    maskIdDirectly
  );
}

function buildSessionFilterClause(filters = {}) {
  const clauses = [];
  const params = [];
  if (filters.era && filters.era !== 'all') {
    clauses.push('era = ?');
    params.push(String(filters.era));
  }
  const sourceTool = filters.sourceTool || filters.source_tool || filters.source;
  if (sourceTool && sourceTool !== 'all') {
    clauses.push('source_tool = ?');
    params.push(String(sourceTool));
  }
  const accountId = filters.accountId || filters.account_id || filters.account;
  if (accountId && accountId !== 'all') {
    clauses.push('account_id = ?');
    params.push(String(accountId));
  }
  if (filters.workspace && filters.workspace !== 'all') {
    clauses.push('workspace LIKE ?');
    params.push(`%${String(filters.workspace).trim()}%`);
  }
  if (filters.from) {
    clauses.push('last_event_at >= ?');
    params.push(String(filters.from).trim());
  }
  if (filters.to) {
    let toIso = String(filters.to).trim();
    if (/^\d{4}-\d{2}-\d{2}$/.test(toIso)) {
      toIso = `${toIso}T23:59:59.999Z`;
    }
    clauses.push('started_at <= ?');
    params.push(toIso);
  }
  const modelId = filters.modelId || filters.model_id || filters.model;
  if (modelId && modelId !== 'all') {
    const rawModel = String(modelId).trim();
    const normModel = normalizeModelId(rawModel);
    clauses.push(
      `(primary_model_id = ? OR primary_model_id = ? OR EXISTS (SELECT 1 FROM requests r WHERE r.session_id = sessions.session_id AND (r.model_id = ? OR r.model_raw = ?)))`
    );
    params.push(normModel, rawModel, normModel, rawModel);
  }
  const searchTerm = filters.q || filters.search;
  if (searchTerm) {
    const qLike = `%${String(searchTerm).trim()}%`;
    clauses.push(
      `(session_id LIKE ? OR title LIKE ? OR workspace LIKE ? OR account_id LIKE ? OR primary_model_id LIKE ? OR COALESCE(agent_name, '') LIKE ?)`
    );
    params.push(qLike, qLike, qLike, qLike, qLike, qLike);
  }
  return { clauses, params };
}

const SHOWN_IN_SESSION = 'session_id = ? AND merged_into_id IS NULL AND COALESCE(is_probe, 0) = 0';

/** Newest request per session, preferring one with a measured time. */
function fetchLatestSessionTimings(db, sessionIds) {
  const map = new Map();
  if (!Array.isArray(sessionIds) || sessionIds.length === 0) return map;
  // Three short index walks per session instead of reading all its requests.
  const newest = (extra) => `(SELECT id FROM requests INDEXED BY idx_requests_session_shown
    WHERE ${SHOWN_IN_SESSION.replace('?', '?1')}${extra} ORDER BY created_at DESC, id DESC LIMIT 1)`;
  const latest = db.prepare(`SELECT session_id, ttft_ms, tpot_ms, tok_per_sec, speed_confidence,
      instructions_tokens, model_id, effort
    FROM requests WHERE id = COALESCE(${newest(` AND (${HAS_TIMING_SQL})`)}, ${newest('')})`);
  const missing = db.prepare(`SELECT
      COALESCE(SUM(pricing_status IN ('unknown', 'reported')), 0) AS unpriced_requests,
      COALESCE(SUM(pricing_status = 'unknown'), 0) AS unbilled_requests
    FROM requests INDEXED BY idx_requests_session_shown WHERE ${SHOWN_IN_SESSION}`);
  for (const id of sessionIds) {
    const row = latest.get(id);
    if (row) map.set(id, { ...row, ...missing.get(id) });
  }
  return map;
}

function fetchCalibratedWindows(db) {
  const rows = db
    .prepare(
      `SELECT source_tool, primary_model_id, observed_compaction_peak
       FROM sessions
       WHERE COALESCE(observed_compaction_peak, 0) > 0
       ORDER BY last_event_at DESC
       LIMIT 2000`
    )
    .all();

  const byPair = new Map();
  const bySource = new Map();
  for (const r of rows) {
    const peak = Number(r.observed_compaction_peak || 0);
    if (peak <= 0) continue;
    const src = String(r.source_tool || '');
    const mod = normalizeModelId(r.primary_model_id || 'unknown');
    if (mod && mod !== 'unknown') {
      const pk = `${src}:${mod}`;
      let list = byPair.get(pk);
      if (!list) {
        list = [];
        byPair.set(pk, list);
      }
      list.push(peak);
    }
    let sList = bySource.get(src);
    if (!sList) {
      sList = [];
      bySource.set(src, sList);
    }
    sList.push(peak);
  }

  const medians = new Map();
  const medianSnap = (vals, sourceTool) => {
    if (!vals || vals.length === 0) return null;
    if (!medians.has(vals)) medians.set(vals, Math.round(quantile([...vals].sort((a, b) => a - b), 0.5)));
    const med = medians.get(vals);
    if (String(sourceTool).startsWith('antigravity') && med >= 480_000 && med <= 560_000) {
      return 524288;
    }
    return med;
  };

  return { byPair, bySource, medianSnap };
}

/**
 * Resolve the effective context window in priority order:
 * 1. User override (`source:model` > `model` > `source:*`)
 * 2. Tool-reported session limit (Antigravity emits its own calibration instead)
 * 3. Calibrated checkpoint median (`observed_compaction_peak`)
 * 4. `HARNESS_DEFAULT_CONTEXT_WINDOWS[source_tool]` (524288 for antigravity*)
 * 5. Model catalog / seed `context_window`, otherwise unknown
 */
function resolveEffectiveContextWindow(session, modelId, modelWindowMap, overrides, calibrated) {
  const src = String(session.source_tool || '');
  const normModel = normalizeModelId(modelId || session.primary_model_id || 'unknown');
  const nominal = Number(modelWindowMap.get(normModel)) || 0;

  if (overrides && typeof overrides === 'object') {
    const pairKey = `${src}:${normModel}`;
    const wildKey = `${src}:*`;
    if (overrides[pairKey] > 0) {
      return { effective: overrides[pairKey], nominal, source: 'override' };
    }
    if (normModel !== 'unknown' && overrides[normModel] > 0) {
      return { effective: overrides[normModel], nominal, source: 'override' };
    }
    if (overrides[wildKey] > 0) {
      return { effective: overrides[wildKey], nominal, source: 'override' };
    }
  }

  if (session.reported_context_window > 0 && !HARNESS_DEFAULT_CONTEXT_WINDOWS[src]) {
    return { effective: session.reported_context_window, nominal, source: 'reported' };
  }

  if (calibrated) {
    const pairVals = normModel !== 'unknown' ? calibrated.byPair.get(`${src}:${normModel}`) : null;
    const pairMed = calibrated.medianSnap(pairVals, src);
    if (pairMed && pairMed > 0) {
      return { effective: pairMed, nominal, source: 'calibrated' };
    }
    const srcVals = calibrated.bySource.get(src);
    const srcMed = calibrated.medianSnap(srcVals, src);
    if (srcMed && srcMed > 0) {
      return { effective: srcMed, nominal, source: 'calibrated' };
    }
  }

  if (HARNESS_DEFAULT_CONTEXT_WINDOWS[src] > 0) {
    return {
      effective: HARNESS_DEFAULT_CONTEXT_WINDOWS[src],
      nominal,
      source: 'harness_default',
    };
  }

  return { effective: nominal, nominal, source: nominal ? 'model_seed' : 'unknown' };
}

function fetchSessionGrowthRates(db, sessions) {
  const map = new Map();
  if (!Array.isArray(sessions) || sessions.length === 0) return map;

  const recent = db.prepare(`SELECT created_at, context_tokens
    FROM requests INDEXED BY idx_requests_session_shown
    WHERE ${SHOWN_IN_SESSION} AND context_tokens > 0
    ORDER BY created_at DESC, id DESC LIMIT 12`);
  for (const session of sessions) {
    const since = session.last_compaction_at || '';
    const pts = recent
      .all(session.session_id)
      .filter((r) => !since || String(r.created_at) >= since)
      .map((r) => Number(r.context_tokens || 0))
      .reverse();
    const growths = pts.slice(1).map((n, i) => n - pts[i]).filter((d) => d > 0);
    // Linear recency weights (1, 2, ..., k) emphasize recent turn context expansion
    const weights = (growths.length * (growths.length + 1)) / 2;
    const average = Math.round(growths.reduce((sum, d, i) => sum + d * (i + 1), 0) / weights);
    if (average > 0) map.set(session.session_id, average);
  }
  return map;
}

function enrichSessionRows(db, rows, fxUsdTry, privacyMask, opts = {}) {
  if (!Array.isArray(rows) || rows.length === 0) return [];
  const settings = opts.settings || getSettings(db);
  const maskIdDirectly = Boolean(opts.maskAccountIdDirectly);
  const warnPct = settings.compaction_warn_pct ?? 65;
  const critPct = settings.compaction_crit_pct ?? 80;

  const sessionIds = rows.map((s) => s.session_id);
  const timingsMap = fetchLatestSessionTimings(db, sessionIds);
  const growthMap = fetchSessionGrowthRates(db, rows);
  const calibrated = fetchCalibratedWindows(db);
  const modelWindowMap = new Map(catalogWindows(db).map(m => [m.model_id, m.context_window]));
  const accPlanMap = new Map(
    db
      .prepare('SELECT account_id, detected_plan FROM accounts LIMIT 2000')
      .all()
      .map((a) => [a.account_id, a.detected_plan || ''])
  );

  return rows.map((s) => {
    const timing = timingsMap.get(s.session_id);
    const modelId = s.primary_model_id && s.primary_model_id !== 'unknown'
      ? s.primary_model_id
      : timing?.model_id || 'unknown';
    const win = resolveEffectiveContextWindow(
      s,
      modelId,
      modelWindowMap,
      settings.context_window_overrides,
      calibrated
    );
    const effectiveWindow = win.effective;
    const nominalWindow = win.nominal;
    const latestCtx = Number(s.latest_context_tokens || 0);
    const activeCtx = Number(s.latest_context_tokens || s.peak_context_tokens || 0);
    const peakCtx = Number(s.peak_context_tokens || activeCtx);

    const rawInstr = Math.max(0, Number(s.instructions_tokens || timing?.instructions_tokens || 0));
    const instructionsTokens = Math.min(activeCtx, rawInstr);
    const conversationTokens = Math.max(0, activeCtx - instructionsTokens);
    const freeTokens = Math.max(0, effectiveWindow - activeCtx);

    const utilizationPct = effectiveWindow > 0 ? roundNum((activeCtx / effectiveWindow) * 100, 1) : 0;
    const peakUtilizationPct = effectiveWindow > 0 ? roundNum((peakCtx / effectiveWindow) * 100, 1) : 0;
    const instructionsPct =
      effectiveWindow > 0 ? roundNum((instructionsTokens / effectiveWindow) * 100, 1) : 0;
    const conversationPct =
      effectiveWindow > 0 ? roundNum((conversationTokens / effectiveWindow) * 100, 1) : 0;
    const freePct = effectiveWindow > 0 ? roundNum((freeTokens / effectiveWindow) * 100, 1) : 0;

    const tokensTo65Pct = Math.max(0, Math.round(effectiveWindow * (warnPct / 100) - latestCtx));
    const tokensTo80Pct = Math.max(0, Math.round(effectiveWindow * (critPct / 100) - latestCtx));

    const avgTurnGrowth = growthMap.get(s.session_id) ?? null;
    const turnsUntilEta =
      effectiveWindow && avgTurnGrowth && avgTurnGrowth > 0 ? Math.floor(freeTokens / avgTurnGrowth) : null;

    const compactMatch = resolveCompactTarget(s.source_tool, modelId, settings.compact_targets);
    const compactTargetTokens = compactMatch.tokens;
    const compactTargetRule = compactMatch.rule;
    const compactTargetPct =
      compactTargetTokens !== null && effectiveWindow > 0
        ? Math.round((compactTargetTokens / effectiveWindow) * 1000) / 10
        : null;
    const overCompactTarget = compactTargetTokens !== null ? activeCtx >= compactTargetTokens : false;
    const turnsUntilCompactTarget =
      compactTargetTokens !== null && avgTurnGrowth && avgTurnGrowth > 0
        ? Math.max(0, Math.floor((compactTargetTokens - activeCtx) / avgTurnGrowth))
        : null;

    const cacheDenom = Number(s.total_input_tokens || 0) + Number(s.total_cache_read_tokens || 0) + Number(s.total_cache_write_tokens || 0);
    const cacheHitPct =
      cacheDenom > 0 ? roundNum((Number(s.total_cache_read_tokens || 0) / cacheDenom) * 100, 1) : 0;

    let warningLevel = effectiveWindow ? 'normal' : 'unknown';
    if (utilizationPct >= critPct) warningLevel = 'critical';
    else if (utilizationPct >= warnPct) warningLevel = 'warning';

    const speedTokS = timing?.tok_per_sec != null ? roundNum(timing.tok_per_sec, 1) : null;
    const item = {
      ...s,
      unpriced_requests: timing?.unpriced_requests ?? 0,
      unbilled_requests: timing?.unbilled_requests ?? 0,
      model_id: modelId,
      primary_model_id: modelId,
      effort: s.effort || timing?.effort || null,
      detected_plan: s.detected_plan || accPlanMap.get(s.account_id) || '',
      context_window: effectiveWindow,
      effective_context_window: effectiveWindow,
      nominal_context_window: nominalWindow,
      window_source: win.source,
      instructions_tokens: instructionsTokens,
      conversation_tokens: conversationTokens,
      free_tokens: effectiveWindow ? freeTokens : null,
      utilization_pct: effectiveWindow ? utilizationPct : null,
      peak_utilization_pct: effectiveWindow ? peakUtilizationPct : null,
      instructions_pct: instructionsPct,
      conversation_pct: conversationPct,
      free_pct: freePct,
      warn_pct: warnPct,
      crit_pct: critPct,
      tokens_to_65_pct: tokensTo65Pct,
      tokens_to_80_pct: tokensTo80Pct,
      compacted_since_last_response: Boolean(s.compacted_since_last_response),
      compaction_count: Number(s.compaction_count || 0),
      last_compaction_at: s.last_compaction_at || null,
      last_compaction_step: s.last_compaction_step != null ? Number(s.last_compaction_step) : null,
      last_compaction_summary_tokens: Number(s.last_compaction_summary_tokens || 0),
      observed_compaction_peak: Number(s.observed_compaction_peak || 0),
      avg_turn_growth_tokens: avgTurnGrowth,
      turns_until_compaction_eta: turnsUntilEta,
      compact_target_tokens: compactTargetTokens,
      compact_target_rule: compactTargetRule,
      compact_target_pct: compactTargetPct,
      over_compact_target: overCompactTarget,
      turns_until_compact_target: turnsUntilCompactTarget,
      latest_ttft_ms: timing?.ttft_ms != null ? roundNum(timing.ttft_ms, 1) : null,
      latest_tpot_ms: timing?.tpot_ms != null ? roundNum(timing.tpot_ms, 2) : null,
      latest_tok_per_sec: speedTokS,
      speed_tok_s: speedTokS,
      speed_confidence: timing?.speed_confidence || 'unknown',
      cache_hit_pct: cacheHitPct,
      warning_level: warningLevel,
      recommend_compact: utilizationPct >= warnPct,
      total_api_list_cost_try: roundNum((s.total_api_list_cost_usd || 0) * fxUsdTry, 2),
    };
    return maybeMaskAccountFields(item, privacyMask, maskIdDirectly);
  });
}

/**
 * List sessions with live context pressure / utilization metrics, latest timings, and `/compact` headroom.
 * Honors `era`, `sourceTool`, `accountId`, `workspace`, `from`, `to`, `modelId`, and `q` filters.
 * @param {import('node:sqlite').DatabaseSync} db
 * @param {object} [filters]
 */
export function listSessions(db, filters = {}) {
  const settings = getSettings(db);
  const privacyMask =
    filters.privacyMask !== undefined ? Boolean(filters.privacyMask) : settings.privacyMask;
  const fxUsdTry = settings.fxUsdTry || DEFAULT_FX_USD_TRY;

  const { clauses, params } = buildSessionFilterClause(filters);
  const whereSql = clauses.length ? `WHERE ${clauses.join(' AND ')}` : '';
  const limit = Math.min(500, Math.max(1, Number(filters.limit) || 50));

  const rows = db
    .prepare(
      `SELECT ${SESSION_COLS}
       FROM sessions
       ${whereSql}
       ORDER BY last_event_at DESC
       LIMIT ?`
    )
    .all(...params, limit);

  const items = enrichSessionRows(db, rows, fxUsdTry, privacyMask, {
    settings,
    maskAccountIdDirectly: Boolean(filters.maskAccountIdDirectly),
  });

  return {
    items,
    sessions: items,
    activeContextSessions: items,
    total: items.length,
    fxUsdTry,
    privacyMask,
  };
}

/**
 * Classify live-only `activeSessions` vs top-6 non-killed idle main `recentSessions`.
 * `activeSessions` strictly excludes killed sessions and idle workers.
 * @param {import('node:sqlite').DatabaseSync} db
 * @param {object} [filters]
 */
export function getLiveContext(db, filters = {}) {
  const settings = getSettings(db);
  const privacyMask =
    filters.privacyMask !== undefined ? Boolean(filters.privacyMask) : settings.privacyMask;
  const fxUsdTry = settings.fxUsdTry || DEFAULT_FX_USD_TRY;
  const limit = Math.min(50, Math.max(1, Number(filters.limit) || 15));
  const recentLimit = Math.min(50, Math.max(1, Number(filters.recentLimit) || settings.recent_limit || 6));
  const cutoffIso = new Date(Date.now() - 15 * 60 * 1000).toISOString();

  const { clauses: baseClauses, params: baseParams } = buildSessionFilterClause(filters);

  const activeCondition = `(
    run_status = 'CASCADE_RUN_STATUS_RUNNING'
    OR COALESCE(not_fully_idle, 0) = 1
    OR (
      source_tool NOT LIKE 'antigravity%'
      AND last_event_at >= ?
      AND (latest_context_tokens > 0 OR peak_context_tokens > 0)
    )
  )`;

  const activeClauses = [...baseClauses, 'COALESCE(killed, 0) = 0', activeCondition];
  const activeWhereSql = `WHERE ${activeClauses.join(' AND ')}`;
  const activeRows = db
    .prepare(
      `SELECT ${SESSION_COLS}
       FROM sessions
       ${activeWhereSql}
       ORDER BY last_event_at DESC
       LIMIT ?`
    )
    .all(...baseParams, cutoffIso, limit);

  const recentClauses = [
    ...baseClauses,
    'COALESCE(killed, 0) = 0',
    "(COALESCE(nesting_depth, 0) = 0 OR source_tool NOT LIKE 'antigravity%')",
    '(total_requests > 0 OR latest_context_tokens > 0 OR peak_context_tokens > 0)',
    `NOT ${activeCondition}`,
  ];
  const recentWhereSql = `WHERE ${recentClauses.join(' AND ')}`;
  const recentRows = db
    .prepare(
      `SELECT ${SESSION_COLS}
       FROM sessions
       ${recentWhereSql}
       ORDER BY last_event_at DESC
       LIMIT ?`
    )
    .all(...baseParams, cutoffIso, recentLimit);

  const enrichOpts = {
    settings,
    maskAccountIdDirectly: Boolean(filters.maskAccountIdDirectly),
  };
  const activeSessions = enrichSessionRows(db, activeRows, fxUsdTry, privacyMask, enrichOpts);
  const recentSessions = enrichSessionRows(db, recentRows, fxUsdTry, privacyMask, enrichOpts);

  return {
    sessions: activeSessions,
    activeSessions,
    recentSessions,
    recentLimit,
    warn_pct: settings.compaction_warn_pct,
    crit_pct: settings.compaction_crit_pct,
    collectionPaused: settings.collection_paused,
    activeContextSessions: activeSessions,
    fxUsdTry,
    privacyMask,
    updatedAt: new Date().toISOString(),
  };
}

/**
 * Build parent/child Swarm & Subagent cost roll-up trees from sessions.
 * @param {import('node:sqlite').DatabaseSync} db
 * @param {object} [filters]
 */
export function getSwarmTrees(db, filters = {}) {
  const { items: allSessions } = listSessions(db, { ...filters, limit: 500 });
  const byId = new Map(allSessions.map((s) => [s.session_id, { ...s, children: [] }]));
  const roots = [];

  for (const node of byId.values()) {
    if (node.parent_session_id && byId.has(node.parent_session_id)) {
      byId.get(node.parent_session_id).children.push(node);
    } else {
      roots.push(node);
    }
  }

  // Compute rolled-up swarm tree totals (root + all descendants)
  function rollupNode(n) {
    let treeRequests = Number(n.total_requests || 0);
    let treeTokens =
      Number(n.total_input_tokens || 0) +
      Number(n.total_output_tokens || 0) +
      Number(n.total_cache_read_tokens || 0) +
      Number(n.total_cache_write_tokens || 0) +
      Number(n.total_reasoning_tokens || 0);
    let treeApiListCostUsd = Number(n.total_api_list_cost_usd || 0);
    let treeCacheSavingsUsd = Number(n.total_cache_savings_usd || 0);

    for (const child of n.children) {
      const c = rollupNode(child);
      treeRequests += c.tree_requests;
      treeTokens += c.tree_tokens;
      treeApiListCostUsd += c.tree_api_list_cost_usd;
      treeCacheSavingsUsd += c.tree_cache_savings_usd;
    }

    n.tree_requests = treeRequests;
    n.tree_tokens = treeTokens;
    n.tree_api_list_cost_usd = roundNum(treeApiListCostUsd, 6);
    n.tree_cache_savings_usd = roundNum(treeCacheSavingsUsd, 6);
    n.worker_count = n.children.length;
    return n;
  }

  const rolledRoots = roots.map(rollupNode);
  // Prioritize multi-agent / swarm trees or active high-cost sessions
  rolledRoots.sort(
    (a, b) =>
      b.worker_count - a.worker_count ||
      b.tree_api_list_cost_usd - a.tree_api_list_cost_usd ||
      String(b.last_event_at).localeCompare(String(a.last_event_at))
  );

  return rolledRoots.slice(0, 30);
}

/** The totals row of the overview, from the usage index instead of a table scan. */
function usageKpis(cell, usage) {
  return {
    ...cell,
    total_requests: cell.requests,
    min_cost_usd: cell.min_cost,
    max_cost_usd: cell.max_cost,
    avg_ttft_ms: average(cell.ttft_sum, cell.ttft_n),
    sane_ttft_count: cell.ttft_n,
    avg_latency_ms: average(cell.latency_sum, cell.latency_n),
    sane_latency_count: usage.sampleCount('latency'),
    avg_tok_per_sec: average(cell.tps_sum, cell.tps_n),
    sane_tps_count: cell.tps_n,
    measured_speed_count: cell.measured_n,
    avg_queue_wait_ms: average(cell.queue_sum, cell.queue_n),
    sane_reasoning_count: usage.sampleCount('reasoning'),
  };
}

/**
 * Get comprehensive dashboard overview: KPIs, per-request quantiles, byAccount, byModel, bySource,
 * topExpensiveRequests, timeseries, activeContextSessions, swarmTrees, quotas, FX, milestone, privacy.
 * @param {import('node:sqlite').DatabaseSync} db
 * `view: 'dashboard'` leaves out what the page does not show.
 * @param {object} [filters]
 */
export function getOverview(db, filters = {}) {
  const settings = getSettings(db);
  const privacyMask =
    filters.privacyMask !== undefined ? Boolean(filters.privacyMask) : settings.privacyMask;
  const maskIdDirectly = Boolean(filters.maskAccountIdDirectly);
  const fxUsdTry = settings.fxUsdTry || DEFAULT_FX_USD_TRY;
  const milestoneAt = settings.milestoneAt;
  const vis = resolveVisibilityFlags(filters, settings);
  const effectiveFilters = { ...filters, ...vis };

  const { whereSql, params } = buildFilterClause(effectiveFilters);
  const usage = readUsage(db, effectiveFilters, filters.timeZone || 'UTC');

  const kpiRow = usage ? usageKpis(usage.total(), usage) :
    db
      .prepare(
        `SELECT
           COUNT(*) AS total_requests,
           COUNT(*) FILTER (WHERE pricing_status IN ('unknown', 'reported')) AS unpriced_requests,
           COUNT(*) FILTER (WHERE pricing_status = 'unknown') AS unbilled_requests,
           COALESCE(SUM(input_tokens), 0) AS input_tokens,
           COALESCE(SUM(uncached_input_tokens), 0) AS uncached_input_tokens,
           COALESCE(SUM(output_tokens), 0) AS output_tokens,
           COALESCE(SUM(cache_read_tokens), 0) AS cache_read_tokens,
           COALESCE(SUM(cache_write_tokens), 0) AS cache_write_tokens,
           COALESCE(SUM(reasoning_tokens), 0) AS reasoning_tokens,
           COALESCE(SUM(compressed_tokens), 0) AS compressed_tokens,
           COALESCE(SUM(api_list_cost_usd), 0) AS api_list_cost_usd,
           COALESCE(SUM(billed_cost_usd), 0) AS billed_cost_usd,
           COALESCE(SUM(cache_savings_usd), 0) AS cache_savings_usd,
           COALESCE(SUM(compression_savings_usd), 0) AS compression_savings_usd,
           MIN(api_list_cost_usd) FILTER (WHERE pricing_status NOT IN ('unknown', 'reported')) AS min_cost_usd,
           MAX(api_list_cost_usd) AS max_cost_usd,
           AVG(CASE WHEN ttft_ms >= 0 AND ttft_ms <= ? AND (latency_ms IS NULL OR latency_ms <= 0 OR ttft_ms <= latency_ms * 1.05) THEN ttft_ms END) AS avg_ttft_ms,
           SUM(CASE WHEN ttft_ms IS NOT NULL AND ttft_ms >= 0 AND ttft_ms <= ? AND (latency_ms IS NULL OR latency_ms <= 0 OR ttft_ms <= latency_ms * 1.05) THEN 1 ELSE 0 END) AS sane_ttft_count,
           AVG(latency_ms) AS avg_latency_ms,
           SUM(CASE WHEN latency_ms IS NOT NULL AND latency_ms > 0 THEN 1 ELSE 0 END) AS sane_latency_count,
           AVG(CASE WHEN tok_per_sec > 0 AND tok_per_sec <= ? THEN tok_per_sec END) AS avg_tok_per_sec,
           SUM(CASE WHEN tok_per_sec IS NOT NULL AND tok_per_sec > 0 AND tok_per_sec <= ? THEN 1 ELSE 0 END) AS sane_tps_count,
           SUM(CASE WHEN tok_per_sec IS NOT NULL AND tok_per_sec > 0 AND tok_per_sec <= ? AND speed_confidence = 'measured' THEN 1 ELSE 0 END) AS measured_speed_count,
           AVG(CASE WHEN queue_wait_ms IS NOT NULL AND queue_wait_ms >= 0 THEN queue_wait_ms END) AS avg_queue_wait_ms,
           SUM(CASE WHEN reasoning_duration_ms IS NOT NULL AND reasoning_duration_ms > 0 THEN 1 ELSE 0 END) AS sane_reasoning_count
         FROM requests
         ${whereSql}`
      )
      .get(
        MAX_SANE_TTFT_MS,
        MAX_SANE_TTFT_MS,
        MAX_SANE_TOK_PER_SEC,
        MAX_SANE_TOK_PER_SEC,
        MAX_SANE_TOK_PER_SEC,
        ...params
      ) || {};

  const totalRequests = Number(kpiRow.total_requests || 0);
  const apiListCostUsd = roundNum(kpiRow.api_list_cost_usd || 0, 6);
  const billedCostUsd = roundNum(kpiRow.billed_cost_usd || 0, 6);
  const cacheSavingsUsd = roundNum(kpiRow.cache_savings_usd || 0, 6);
  const compressionSavingsUsd = roundNum(kpiRow.compression_savings_usd || 0, 6);
  const totalSavingsUsd = roundNum(cacheSavingsUsd + compressionSavingsUsd, 6);

  // Constant-memory SQL quantile lookups (avoids copying 500k rows into V8 heap)
  const andWhere = (extra) => (whereSql ? `${whereSql} AND (${extra})` : `WHERE ${extra}`);
  const pricedRequests = totalRequests - kpiRow.unpriced_requests;
  let p50CostUsd = 0;
  let p95CostUsd = 0;
  if (usage) {
    p50CostUsd = roundNum(usage.quantile('cost', 0.5) || 0, 6);
    p95CostUsd = roundNum(usage.quantile('cost', 0.95) || 0, 6);
  } else if (pricedRequests > 0) {
    const pricedWhere = andWhere("pricing_status NOT IN ('unknown', 'reported')");
    const qStmt = db.prepare(
      `SELECT api_list_cost_usd FROM requests ${pricedWhere} ORDER BY api_list_cost_usd ASC LIMIT 1 OFFSET ?`
    );
    const p50Off = Math.floor((pricedRequests - 1) * 0.5);
    const p95Off = Math.floor((pricedRequests - 1) * 0.95);
    p50CostUsd = roundNum(qStmt.get(...params, p50Off)?.api_list_cost_usd || 0, 6);
    p95CostUsd = roundNum(qStmt.get(...params, p95Off)?.api_list_cost_usd || 0, 6);
  }

  let p50TtftMs = null;
  let p95TtftMs = null;
  const saneTtftCount = Number(kpiRow.sane_ttft_count || 0);
  if (usage && saneTtftCount > 0) {
    p50TtftMs = roundNum(usage.quantile('ttft', 0.5), 1);
    p95TtftMs = roundNum(usage.quantile('ttft', 0.95), 1);
  } else if (saneTtftCount > 0) {
    const ttftWhere = andWhere(
      'ttft_ms IS NOT NULL AND ttft_ms >= 0 AND ttft_ms <= ? AND (latency_ms IS NULL OR latency_ms <= 0 OR ttft_ms <= latency_ms * 1.05)'
    );
    const ttftQStmt = db.prepare(
      `SELECT ttft_ms FROM requests ${ttftWhere} ORDER BY ttft_ms ASC LIMIT 1 OFFSET ?`
    );
    const r50 = ttftQStmt.get(...params, MAX_SANE_TTFT_MS, Math.floor((saneTtftCount - 1) * 0.5));
    const r95 = ttftQStmt.get(...params, MAX_SANE_TTFT_MS, Math.floor((saneTtftCount - 1) * 0.95));
    if (r50?.ttft_ms != null) p50TtftMs = roundNum(r50.ttft_ms, 1);
    if (r95?.ttft_ms != null) p95TtftMs = roundNum(r95.ttft_ms, 1);
  }

  let p50Tps = null;
  let p95Tps = null;
  const saneTpsCount = Number(kpiRow.sane_tps_count || 0);
  if (usage && saneTpsCount > 0) {
    p50Tps = roundNum(usage.quantile('tps', 0.5), 1);
    p95Tps = roundNum(usage.quantile('tps', 0.95), 1);
  } else if (saneTpsCount > 0) {
    const tpsWhere = andWhere('tok_per_sec IS NOT NULL AND tok_per_sec > 0 AND tok_per_sec <= ?');
    const tpsQStmt = db.prepare(
      `SELECT tok_per_sec FROM requests ${tpsWhere} ORDER BY tok_per_sec ASC LIMIT 1 OFFSET ?`
    );
    const r50 = tpsQStmt.get(...params, MAX_SANE_TOK_PER_SEC, Math.floor((saneTpsCount - 1) * 0.5));
    const r95 = tpsQStmt.get(...params, MAX_SANE_TOK_PER_SEC, Math.floor((saneTpsCount - 1) * 0.95));
    if (r50?.tok_per_sec != null) p50Tps = roundNum(r50.tok_per_sec, 1);
    if (r95?.tok_per_sec != null) p95Tps = roundNum(r95.tok_per_sec, 1);
  }

  let p50LatencyMs = null;
  const saneLatencyCount = Number(kpiRow.sane_latency_count || 0);
  if (usage && saneLatencyCount > 0) {
    p50LatencyMs = roundNum(usage.quantile('latency', 0.5), 1);
  } else if (saneLatencyCount > 0) {
    const latWhere = andWhere('latency_ms IS NOT NULL AND latency_ms > 0');
    const r50 = db
      .prepare(`SELECT latency_ms FROM requests ${latWhere} ORDER BY latency_ms ASC LIMIT 1 OFFSET ?`)
      .get(...params, Math.floor((saneLatencyCount - 1) * 0.5));
    if (r50?.latency_ms != null) p50LatencyMs = roundNum(r50.latency_ms, 1);
  }

  let p50ReasoningMs = null;
  const saneReasoningCount = Number(kpiRow.sane_reasoning_count || 0);
  if (usage && saneReasoningCount > 0) {
    p50ReasoningMs = roundNum(usage.quantile('reasoning', 0.5), 1);
  } else if (saneReasoningCount > 0) {
    const reasonWhere = andWhere('reasoning_duration_ms IS NOT NULL AND reasoning_duration_ms > 0');
    const r50 = db
      .prepare(
        `SELECT reasoning_duration_ms FROM requests ${reasonWhere} ORDER BY reasoning_duration_ms ASC LIMIT 1 OFFSET ?`
      )
      .get(...params, Math.floor((saneReasoningCount - 1) * 0.5));
    if (r50?.reasoning_duration_ms != null) p50ReasoningMs = roundNum(r50.reasoning_duration_ms, 1);
  }

  const measuredSpeedCount = Number(kpiRow.measured_speed_count || 0);
  const measuredSpeedPct =
    saneTpsCount > 0 ? roundNum((measuredSpeedCount / saneTpsCount) * 100, 1) : 0;
  const avgQueueWaitMs =
    kpiRow.avg_queue_wait_ms != null ? roundNum(kpiRow.avg_queue_wait_ms, 1) : null;
  const avgCostUsd = pricedRequests > 0 ? roundNum(apiListCostUsd / pricedRequests, 6) : 0;
  const maxCostUsd = totalRequests > 0 ? roundNum(kpiRow.max_cost_usd || 0, 6) : 0;
  const minCostUsd = totalRequests > 0 ? roundNum(kpiRow.min_cost_usd || 0, 6) : 0;
  const rolling5h = queryRolling5hStats(db, vis).global;

  const perRequestStats = {
    count: pricedRequests,
    avg: avgCostUsd,
    p50: p50CostUsd,
    p95: p95CostUsd,
    max: maxCostUsd,
    min: minCostUsd,
    avg_usd: avgCostUsd,
    p50_usd: p50CostUsd,
    p95_usd: p95CostUsd,
    max_usd: maxCostUsd,
    avg_try: roundNum(avgCostUsd * fxUsdTry, 4),
    p50_try: roundNum(p50CostUsd * fxUsdTry, 4),
    p95_try: roundNum(p95CostUsd * fxUsdTry, 4),
    max_try: roundNum(maxCostUsd * fxUsdTry, 4),
  };

  const byAccount = listAccounts(db, { ...effectiveFilters, privacyMask, maskAccountIdDirectly: maskIdDirectly });

  // Roll up subscription fees & effective paid ONLY across accounts with requests in current filter
  let subscriptionFeesUsd = 0;
  let effectivePaidUsd = 0;
  for (const acc of byAccount) {
    if (acc.requests > 0) {
      if (acc.plan_type === 'subscription') {
        const fee = Number(acc.monthly_fee_usd ?? acc.subscription_fee_usd ?? 0);
        subscriptionFeesUsd += fee;
        effectivePaidUsd += fee;
      } else if (acc.plan_type === 'api') {
        effectivePaidUsd += Number(acc.billed_cost_usd || 0);
      }
    }
  }
  subscriptionFeesUsd = roundNum(subscriptionFeesUsd, 2);
  effectivePaidUsd = roundNum(effectivePaidUsd, 4);
  const listValueMultiplier = kpiRow.unpriced_requests ? null :
    effectivePaidUsd > 0
      ? roundNum(apiListCostUsd / effectivePaidUsd, 2)
      : apiListCostUsd > 0
      ? null
      : 0;

  const inputTokens = Number(kpiRow.input_tokens || 0);
  const uncachedInputTokens = Number(kpiRow.uncached_input_tokens || 0);
  const outputTokens = Number(kpiRow.output_tokens || 0);
  const cacheReadTokens = Number(kpiRow.cache_read_tokens || 0);
  const cacheWriteTokens = Number(kpiRow.cache_write_tokens || 0);
  const reasoningTokens = Number(kpiRow.reasoning_tokens || 0);
  const compressedTokens = Number(kpiRow.compressed_tokens || 0);
  const totalTokens =
    inputTokens + outputTokens + cacheReadTokens + cacheWriteTokens + reasoningTokens;
  const cacheDenom = uncachedInputTokens + cacheReadTokens + cacheWriteTokens;
  const cacheHitPct = cacheDenom > 0 ? roundNum((cacheReadTokens / cacheDenom) * 100, 1) : 0;

  const kpis = {
    unpriced_requests: kpiRow.unpriced_requests,
    unbilled_requests: kpiRow.unbilled_requests,
    requests: totalRequests,
    totalRequests,
    total_requests: totalRequests,
    inputTokens,
    input_tokens: inputTokens,
    uncachedInputTokens,
    uncached_input_tokens: uncachedInputTokens,
    outputTokens,
    output_tokens: outputTokens,
    cacheReadTokens,
    cache_read_tokens: cacheReadTokens,
    cacheWriteTokens,
    cache_write_tokens: cacheWriteTokens,
    reasoningTokens,
    reasoning_tokens: reasoningTokens,
    compressedTokens,
    compressed_tokens: compressedTokens,
    totalTokens,
    total_tokens: totalTokens,
    cacheHitPct,
    cache_hit_pct: cacheHitPct,
    apiListCostUsd,
    api_list_cost_usd: apiListCostUsd,
    apiListCostTry: roundNum(apiListCostUsd * fxUsdTry, 2),
    api_list_cost_try: roundNum(apiListCostUsd * fxUsdTry, 2),
    billedCostUsd,
    billed_cost_usd: billedCostUsd,
    billedCostTry: roundNum(billedCostUsd * fxUsdTry, 2),
    billed_cost_try: roundNum(billedCostUsd * fxUsdTry, 2),
    subscriptionFeesUsd,
    subscription_fees_usd: subscriptionFeesUsd,
    effectivePaidUsd,
    effective_paid_usd: effectivePaidUsd,
    effectivePaidTry: roundNum(effectivePaidUsd * fxUsdTry, 2),
    effective_paid_try: roundNum(effectivePaidUsd * fxUsdTry, 2),
    listValueMultiplier,
    list_value_multiplier: listValueMultiplier,
    cacheSavingsUsd,
    cache_savings_usd: cacheSavingsUsd,
    compressionSavingsUsd,
    compression_savings_usd: compressionSavingsUsd,
    rtkSavingsUsd: compressionSavingsUsd,
    rtk_savings_usd: compressionSavingsUsd,
    totalSavingsUsd,
    total_savings_usd: totalSavingsUsd,
    totalSavingsTry: roundNum(totalSavingsUsd * fxUsdTry, 2),
    total_savings_try: roundNum(totalSavingsUsd * fxUsdTry, 2),
    avgCostPerReq: avgCostUsd,
    avgCostPerRequestUsd: avgCostUsd,
    avg_cost_per_request_usd: avgCostUsd,
    p50CostPerReq: p50CostUsd,
    p95CostPerReq: p95CostUsd,
    maxCostPerReq: maxCostUsd,
    avgTtftMs: kpiRow.avg_ttft_ms != null ? roundNum(kpiRow.avg_ttft_ms, 1) : null,
    avg_ttft_ms: kpiRow.avg_ttft_ms != null ? roundNum(kpiRow.avg_ttft_ms, 1) : null,
    p50TtftMs,
    p50_ttft_ms: p50TtftMs,
    p95TtftMs,
    p95_ttft_ms: p95TtftMs,
    avgLatencyMs: kpiRow.avg_latency_ms != null ? roundNum(kpiRow.avg_latency_ms, 1) : null,
    avg_latency_ms: kpiRow.avg_latency_ms != null ? roundNum(kpiRow.avg_latency_ms, 1) : null,
    p50LatencyMs,
    p50_latency_ms: p50LatencyMs,
    avgTokPerSec: kpiRow.avg_tok_per_sec != null ? roundNum(kpiRow.avg_tok_per_sec, 1) : null,
    avg_tok_per_sec: kpiRow.avg_tok_per_sec != null ? roundNum(kpiRow.avg_tok_per_sec, 1) : null,
    p50Tps,
    p50_tps: p50Tps,
    p95Tps,
    p95_tps: p95Tps,
    measuredSpeedPct,
    measured_speed_pct: measuredSpeedPct,
    avgQueueWaitMs,
    avg_queue_wait_ms: avgQueueWaitMs,
    p50ReasoningMs,
    p50_reasoning_ms: p50ReasoningMs,
  };

  // By Model breakdown
  const modelCatalog = new Map(
    db
      .prepare(`SELECT model_id, display_name, provider FROM models LIMIT 5000`)
      .all()
      .map((m) => [m.model_id, m])
  );
  const byModelRows = usage
    ? usage
        .by((cell) => cell.model_id)
        .sort(mostExpensiveFirst)
        .map((cell) => ({
          ...cell,
          avg_ttft_ms: average(cell.ttft_sum, cell.ttft_n),
          avg_tok_per_sec: average(cell.tps_sum, cell.tps_n),
        }))
    : db
    .prepare(
      `SELECT
         model_id,
         MAX(provider) AS provider,
         COUNT(*) FILTER (WHERE pricing_status IN ('unknown', 'reported')) AS unpriced_requests,
         COUNT(*) AS requests,
         COALESCE(SUM(input_tokens), 0) AS input_tokens,
         COALESCE(SUM(output_tokens), 0) AS output_tokens,
         COALESCE(SUM(cache_read_tokens), 0) AS cache_read_tokens,
         COALESCE(SUM(cache_write_tokens), 0) AS cache_write_tokens,
         COALESCE(SUM(reasoning_tokens), 0) AS reasoning_tokens,
         COALESCE(SUM(api_list_cost_usd), 0) AS api_list_cost_usd,
         COALESCE(SUM(billed_cost_usd), 0) AS billed_cost_usd,
         COALESCE(SUM(cache_savings_usd), 0) AS cache_savings_usd,
         AVG(CASE WHEN ttft_ms >= 0 AND ttft_ms <= ? AND (latency_ms IS NULL OR latency_ms <= 0 OR ttft_ms <= latency_ms * 1.05) THEN ttft_ms END) AS avg_ttft_ms,
         AVG(CASE WHEN tok_per_sec > 0 AND tok_per_sec <= ? THEN tok_per_sec END) AS avg_tok_per_sec
       FROM requests
       ${whereSql}
       GROUP BY model_id
       ORDER BY api_list_cost_usd DESC, requests DESC`
    )
    .all(MAX_SANE_TTFT_MS, MAX_SANE_TOK_PER_SEC, ...params);

  const byModel = byModelRows.map((m) => {
    const cat = modelCatalog.get(m.model_id);
    const reqs = Number(m.requests || 0);
    const listCost = roundNum(m.api_list_cost_usd || 0, 6);
    const totTok =
      Number(m.input_tokens || 0) +
      Number(m.output_tokens || 0) +
      Number(m.cache_read_tokens || 0) +
      Number(m.cache_write_tokens || 0) +
      Number(m.reasoning_tokens || 0);
    return {
      model_id: m.model_id,
      display_name: cat?.display_name || m.model_id,
      provider: cat?.provider || m.provider || 'unknown',
      unpriced_requests: m.unpriced_requests,
      requests: reqs,
      input_tokens: Number(m.input_tokens || 0),
      output_tokens: Number(m.output_tokens || 0),
      cache_read_tokens: Number(m.cache_read_tokens || 0),
      cache_write_tokens: Number(m.cache_write_tokens || 0),
      reasoning_tokens: Number(m.reasoning_tokens || 0),
      total_tokens: totTok,
      api_list_cost_usd: listCost,
      api_list_cost_try: roundNum(listCost * fxUsdTry, 2),
      billed_cost_usd: roundNum(m.billed_cost_usd || 0, 6),
      cache_savings_usd: roundNum(m.cache_savings_usd || 0, 6),
      avg_cost_per_request_usd: reqs > m.unpriced_requests ? roundNum(listCost / (reqs - m.unpriced_requests), 6) : null,
      avg_ttft_ms: m.avg_ttft_ms != null ? roundNum(m.avg_ttft_ms, 1) : null,
      avg_tok_per_sec: m.avg_tok_per_sec != null ? roundNum(m.avg_tok_per_sec, 1) : null,
    };
  });

  // By Source Tool breakdown
  const bySourceRows = usage
    ? usage.by((cell) => cell.source_tool).sort(mostExpensiveFirst)
    : db
    .prepare(
      `SELECT
         source_tool,
         COUNT(*) AS requests,
         COALESCE(SUM(input_tokens), 0) AS input_tokens,
         COALESCE(SUM(uncached_input_tokens), 0) AS uncached_input_tokens,
         COALESCE(SUM(output_tokens), 0) AS output_tokens,
         COALESCE(SUM(cache_read_tokens), 0) AS cache_read_tokens,
         COALESCE(SUM(cache_write_tokens), 0) AS cache_write_tokens,
         COALESCE(SUM(reasoning_tokens), 0) AS reasoning_tokens,
         COALESCE(SUM(compressed_tokens), 0) AS compressed_tokens,
         COALESCE(SUM(api_list_cost_usd), 0) AS api_list_cost_usd,
         COALESCE(SUM(billed_cost_usd), 0) AS billed_cost_usd,
         COALESCE(SUM(cache_savings_usd), 0) AS cache_savings_usd,
         COALESCE(SUM(compression_savings_usd), 0) AS compression_savings_usd
       FROM requests
       ${whereSql}
       GROUP BY source_tool
       ORDER BY api_list_cost_usd DESC, requests DESC`
    )
    .all(...params);

  const bySource = bySourceRows.map((s) => {
    const inTok = Number(s.input_tokens || 0);
    const uncachedIn = Number(s.uncached_input_tokens || 0);
    const cacheRead = Number(s.cache_read_tokens || 0);
    const totTok =
      inTok +
      Number(s.output_tokens || 0) +
      cacheRead +
      Number(s.cache_write_tokens || 0) +
      Number(s.reasoning_tokens || 0);
    const denom = uncachedIn + cacheRead + Number(s.cache_write_tokens || 0);
    const listCost = roundNum(s.api_list_cost_usd || 0, 6);
    return {
      source_tool: s.source_tool,
      requests: Number(s.requests || 0),
      input_tokens: inTok,
      output_tokens: Number(s.output_tokens || 0),
      cache_read_tokens: cacheRead,
      cache_write_tokens: Number(s.cache_write_tokens || 0),
      reasoning_tokens: Number(s.reasoning_tokens || 0),
      compressed_tokens: Number(s.compressed_tokens || 0),
      total_tokens: totTok,
      cache_hit_pct: denom > 0 ? roundNum((cacheRead / denom) * 100, 1) : 0,
      api_list_cost_usd: listCost,
      api_list_cost_try: roundNum(listCost * fxUsdTry, 2),
      billed_cost_usd: roundNum(s.billed_cost_usd || 0, 6),
      cache_savings_usd: roundNum(s.cache_savings_usd || 0, 6),
      compression_savings_usd: roundNum(s.compression_savings_usd || 0, 6),
    };
  });

  // Top Expensive Requests
  // The page itself shows none of these; they stay in the default answer for scripts.
  const slim = filters.view === 'dashboard';
  const topExpensiveRequests = slim ? undefined : usage
    ? presentRequestRows(db, requestRowsById(db, usage.topRequestIds(15)), { fxUsdTry, privacyMask, maskIdDirectly })
    : listRequests(db, {
    ...effectiveFilters,
    privacyMask,
    maskAccountIdDirectly: maskIdDirectly,
    sort: 'api_list_cost_usd',
    dir: 'DESC',
    limit: 15,
    offset: 0,
  }).items;

  // Daily Timeseries & Heatmap (newest `daysLimit` dates, ordered ASC)
  const rawDays = Number(filters.days);
  const daysLimit =
    Number.isFinite(rawDays) && rawDays > 0
      ? Math.min(375, Math.max(1, Math.round(rawDays)))
      : 371;

  // The heatmap uses the viewing browser's calendar, not UTC or today's
  // fixed offset. Format each interval once even on dense usage histories.
  let dayExpression = 'date(created_at)';
  if (!usage && filters.timeZone && filters.timeZone !== 'UTC' && typeof db.function === 'function') {
    try {
      db.function('wiretok_day', dayFormatter(filters.timeZone));
      dayExpression = 'wiretok_day(created_at)';
    } catch (error) {
      if (!(error instanceof RangeError)) throw error; // unknown time zone name
    }
  }
  const tsRows = usage
    ? usage.byDay().slice(-daysLimit)
    : db
    .prepare(
      `SELECT
         date,
         requests,
         unpriced_requests,
         input_tokens,
         uncached_input_tokens,
         cache_read_tokens,
         cache_write_tokens,
         output_tokens,
         reasoning_tokens,
         api_list_cost_usd,
         billed_cost_usd,
         cache_savings_usd
       FROM (
         SELECT
           ${dayExpression} AS date,
           COUNT(*) AS requests,
           COUNT(*) FILTER (WHERE pricing_status IN ('unknown','reported')) AS unpriced_requests,
           COALESCE(SUM(input_tokens), 0) AS input_tokens,
           COALESCE(SUM(uncached_input_tokens), 0) AS uncached_input_tokens,
           COALESCE(SUM(cache_read_tokens), 0) AS cache_read_tokens,
           COALESCE(SUM(cache_write_tokens), 0) AS cache_write_tokens,
           COALESCE(SUM(output_tokens), 0) AS output_tokens,
           COALESCE(SUM(reasoning_tokens), 0) AS reasoning_tokens,
           COALESCE(SUM(api_list_cost_usd), 0) AS api_list_cost_usd,
           COALESCE(SUM(billed_cost_usd), 0) AS billed_cost_usd,
           COALESCE(SUM(cache_savings_usd), 0) AS cache_savings_usd
         FROM requests
         ${whereSql}
         GROUP BY date
         ORDER BY date DESC
         LIMIT ?
       ) sub
       ORDER BY date ASC`
    )
    .all(...params, daysLimit);

  const timeseries = tsRows.map((d) => {
    const reqs = Number(d.requests || 0);
    const inTok = Number(d.input_tokens || 0);
    const uncachedIn = Number(d.uncached_input_tokens || 0);
    const cacheRead = Number(d.cache_read_tokens || 0);
    const cacheWrite = Number(d.cache_write_tokens || 0);
    const outTok = Number(d.output_tokens || 0);
    const reasonTok = Number(d.reasoning_tokens || 0);
    const totalTok = inTok + cacheRead + cacheWrite + outTok + reasonTok;
    const cacheDenom = uncachedIn + cacheRead + cacheWrite;
    const cacheHit = cacheDenom > 0 ? roundNum((cacheRead / cacheDenom) * 100, 1) : 0;
    const apiList = roundNum(d.api_list_cost_usd || 0, 6);
    const billed = roundNum(d.billed_cost_usd || 0, 6);
    return {
      date: d.date,
      count: reqs,
      requests: reqs,
      unpriced_requests: d.unpriced_requests,
      input_tokens: inTok,
      uncached_input_tokens: uncachedIn,
      cache_read_tokens: cacheRead,
      cache_write_tokens: cacheWrite,
      output_tokens: outTok,
      reasoning_tokens: reasonTok,
      total_tokens: totalTok,
      tokens: totalTok,
      cache_hit_pct: cacheHit,
      api_list_cost_usd: apiList,
      billed_cost_usd: billed,
      cache_savings_usd: roundNum(d.cache_savings_usd || 0, 6),
    };
  });

  const liveCtx = slim ? {} : getLiveContext(db, {
    ...filters,
    privacyMask,
    maskAccountIdDirectly: maskIdDirectly,
    limit: 15,
  });

  const swarmTrees = slim ? undefined : getSwarmTrees(db, { ...filters, privacyMask, maskAccountIdDirectly: maskIdDirectly });

  const quotas = slim ? undefined : queryLatestQuotaSnapshots(db, 100).map((q) =>
    maybeMaskAccountFields(q, privacyMask, maskIdDirectly)
  );

  const heatmap = slim ? undefined : timeseries.map((d) => ({
    date: d.date,
    count: d.requests,
    requests: d.requests,
    unpriced_requests: d.unpriced_requests,
    tokens: d.tokens,
    api_list_cost_usd: d.api_list_cost_usd,
    billed_cost_usd: d.billed_cost_usd,
    cache_read_tokens: d.cache_read_tokens,
    uncached_input_tokens: d.uncached_input_tokens,
    cache_hit_pct: d.cache_hit_pct,
  }));

  return {
    era: filters.era || 'all',
    kpis,
    rolling5h,
    perRequestStats,
    byAccount: slim ? undefined : byAccount,
    byModel,
    bySource,
    topExpensiveRequests,
    timeseries,
    heatmap,
    activeSessions: liveCtx.activeSessions,
    recentSessions: liveCtx.recentSessions,
    activeContextSessions: liveCtx.activeSessions,
    swarmTrees,
    quotas,
    collectionPaused: settings.collection_paused,
    hideProbes: !vis.includeProbes,
    mergeProxyHops: !vis.includeRawHops,
    includeRawHops: vis.includeRawHops,
    includeProbes: vis.includeProbes,
    fxUsdTry,
    fx_usd_try: fxUsdTry,
    milestoneAt,
    milestone_at: milestoneAt,
    privacyMask,
    privacy_mask: privacyMask,
  };
}

/**
 * Sanitize headers object to ensure zero secrets (`authorization`, `x-api-key`, `cookie`) are ever saved.
 * Uses a null-prototype map and rejects `__proto__`, `constructor`, `prototype`.
 * @param {object} headers
 */
function sanitizeHeaders(headers) {
  if (!headers || typeof headers !== 'object') return Object.create(null);
  const clean = Object.create(null);
  for (const [k, v] of Object.entries(headers)) {
    if (!isSafeObjectKey(k) || k === '__proto__' || k === 'constructor' || k === 'prototype') {
      continue;
    }
    const low = k.toLowerCase();
    if (
      low.includes('authorization') ||
      low.includes('api-key') ||
      low.includes('apikey') ||
      low.includes('token') ||
      low.includes('cookie') ||
      low.includes('secret')
    ) {
      continue;
    }
    clean[k] = v;
  }
  return clean;
}

/**
 * Save an SSE forensic capture into `sse_forensics`.
 * Strips any auth headers and masks `safety_identifier` if requested.
 * @param {import('node:sqlite').DatabaseSync} db
 * @param {object} capture
 */
export function saveForensicCapture(db, capture = {}) {
  const now = new Date().toISOString();
  const captureId = String(capture.capture_id || capture.id || `cap_${crypto.randomUUID()}`);
  const createdAt = String(capture.created_at || now);
  const sourceTool = String(capture.source_tool || 'forensics');
  const endpointMode = String(capture.endpoint_mode || capture.endpointMode || 'unknown');
  const baseUrl = String(capture.base_url || capture.baseUrl || '');
  const requestedModel = String(capture.requested_model || capture.requestedModel || '');
  const wireModel = String(capture.wire_model || capture.wireModel || capture.model || '');
  const selfReportedModel =
    capture.self_reported_model || capture.selfReportedModel || null;

  const headersObj =
    typeof capture.headers === 'object' && capture.headers !== null
      ? sanitizeHeaders(capture.headers)
      : {};
  const headersJson =
    typeof capture.headers_json === 'string'
      ? capture.headers_json
      : JSON.stringify(headersObj);

  const attributionJson =
    typeof capture.attribution_json === 'string'
      ? capture.attribution_json
      : capture.attribution || capture.usage?.attribution
      ? JSON.stringify(capture.attribution || capture.usage?.attribution)
      : null;

  const analysisJson =
    typeof capture.analysis_json === 'string'
      ? capture.analysis_json
      : capture.analysis
      ? JSON.stringify(capture.analysis)
      : null;

  const rawSafety = capture.safety_identifier || capture.safetyIdentifier || null;
  const safetyIdentifier = rawSafety ? maskIdentifier(String(rawSafety)) : null;

  const rawExcerpt = capture.raw_excerpt || capture.rawExcerpt || null;
  const safeExcerpt =
    typeof rawExcerpt === 'string' ? rawExcerpt.slice(0, 16000) : null;

  db.prepare(`
    INSERT INTO sse_forensics (
      capture_id,
      created_at,
      source_tool,
      endpoint_mode,
      base_url,
      requested_model,
      wire_model,
      self_reported_model,
      response_id,
      system_fingerprint,
      service_tier,
      prompt_cache_key,
      prompt_cache_retention,
      safety_identifier,
      has_signature,
      signature_length,
      input_tokens,
      output_tokens,
      cache_read_tokens,
      cache_write_tokens,
      cache_ttl_30m_tokens,
      cache_ttl_12h_tokens,
      reasoning_tokens,
      instructions_tokens,
      ttft_ms,
      ttfr_ms,
      ttfa_ms,
      tpot_ms,
      total_ms,
      tok_per_sec,
      chunk_count,
      jitter_ms,
      authenticity_score,
      verdict,
      attribution_json,
      headers_json,
      analysis_json,
      raw_excerpt
    ) VALUES (
      ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
      ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
      ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
      ?, ?, ?, ?, ?, ?, ?, ?
    )
    ON CONFLICT(capture_id) DO UPDATE SET
      wire_model = excluded.wire_model,
      self_reported_model = excluded.self_reported_model,
      authenticity_score = excluded.authenticity_score,
      verdict = excluded.verdict,
      attribution_json = excluded.attribution_json,
      analysis_json = excluded.analysis_json
  `).run(
    captureId,
    createdAt,
    sourceTool,
    endpointMode,
    baseUrl,
    requestedModel,
    wireModel,
    selfReportedModel,
    capture.response_id || capture.responseId || null,
    capture.system_fingerprint || capture.systemFingerprint || null,
    capture.service_tier || capture.serviceTier || null,
    capture.prompt_cache_key || capture.promptCacheKey || null,
    capture.prompt_cache_retention || capture.promptCacheRetention || null,
    safetyIdentifier,
    capture.has_signature || capture.hasSignature ? 1 : 0,
    Number(capture.signature_length ?? capture.signatureLength ?? 0) || 0,
    Number(capture.input_tokens ?? capture.inputTokens ?? 0) || 0,
    Number(capture.output_tokens ?? capture.outputTokens ?? 0) || 0,
    Number(capture.cache_read_tokens ?? capture.cacheReadTokens ?? 0) || 0,
    Number(capture.cache_write_tokens ?? capture.cacheWriteTokens ?? 0) || 0,
    Number(capture.cache_ttl_30m_tokens ?? capture.cacheTtl30mTokens ?? 0) || 0,
    Number(capture.cache_ttl_12h_tokens ?? capture.cacheTtl12hTokens ?? 0) || 0,
    Number(capture.reasoning_tokens ?? capture.reasoningTokens ?? 0) || 0,
    Number(capture.instructions_tokens ?? capture.instructionsTokens ?? 0) || 0,
    capture.ttft_ms ?? capture.ttftMs ?? null,
    capture.ttfr_ms ?? capture.ttfrMs ?? null,
    capture.ttfa_ms ?? capture.ttfaMs ?? null,
    capture.tpot_ms ?? capture.tpotMs ?? null,
    capture.total_ms ?? capture.totalMs ?? null,
    capture.tok_per_sec ?? capture.tokPerSec ?? null,
    Number(capture.chunk_count ?? capture.chunkCount ?? 0) || 0,
    capture.jitter_ms ?? capture.jitterMs ?? null,
    Number(capture.authenticity_score ?? capture.authenticityScore ?? 0) || 0,
    String(capture.verdict || 'UNVERIFIED'),
    attributionJson,
    headersJson,
    analysisJson,
    safeExcerpt
  );

  return db
    .prepare(`SELECT ${FORENSIC_COLS} FROM sse_forensics WHERE capture_id = ? LIMIT 1`)
    .get(captureId);
}

/**
 * List saved SSE forensic captures.
 * @param {import('node:sqlite').DatabaseSync} db
 * @param {object} [filters]
 */
export function listForensicCaptures(db, filters = {}) {
  const settings = getSettings(db);
  const privacyMask =
    filters.privacyMask !== undefined ? Boolean(filters.privacyMask) : settings.privacyMask;
  const limit = Math.min(200, Math.max(1, Number(filters.limit) || 50));
  const offset = Math.max(0, Number(filters.offset) || 0);

  const clauses = [];
  const params = [];
  if (filters.endpointMode && filters.endpointMode !== 'all') {
    clauses.push('endpoint_mode = ?');
    params.push(String(filters.endpointMode));
  }
  if (filters.verdict && filters.verdict !== 'all') {
    clauses.push('verdict = ?');
    params.push(String(filters.verdict));
  }
  const whereSql = clauses.length ? `WHERE ${clauses.join(' AND ')}` : '';

  const rows = db
    .prepare(
      `SELECT ${FORENSIC_COLS}
       FROM sse_forensics
       ${whereSql}
       ORDER BY created_at DESC, id DESC
       LIMIT ? OFFSET ?`
    )
    .all(...params, limit, offset);

  const items = rows.map((row) => formatForensicCapture(row, privacyMask, filters.maskAccountIdDirectly));

  return {
    items,
    captures: items,
    total: items.length,
  };
}

function formatForensicCapture(row, privacyMask, maskAccountIdDirectly) {
  const attribution = safeJsonParse(row.attribution_json, null);
  const headers = safeJsonParse(row.headers_json, null);
  let analysis = safeJsonParse(row.analysis_json, null);
  const telemetry = pickStreamTelemetry(analysis);
  if (privacyMask) {
    telemetry.timeline = Array.isArray(telemetry.timeline)
      ? telemetry.timeline.filter(Boolean).map((frame) => ({ ...frame, preview: '' })) : [];
    if (analysis && typeof analysis === 'object') {
      analysis = { ...analysis, ...telemetry };
      if (analysis.parsed?.output_text) analysis.parsed = { ...analysis.parsed, output_text: '[redacted]' };
      if (analysis.output_text) analysis.output_text = '[redacted]';
    }
  }
  return maybeMaskAccountFields({
    ...row, ...telemetry,
    raw_excerpt: privacyMask ? null : row.raw_excerpt,
    analysis_json: analysis ? JSON.stringify(analysis) : null,
    has_signature: Boolean(row.has_signature), attribution, headers, analysis,
  }, privacyMask, Boolean(maskAccountIdDirectly));
}

export function getForensicCaptureById(db, id, filters = {}) {
  const row = db.prepare(`SELECT ${FORENSIC_COLS} FROM sse_forensics WHERE capture_id = ? LIMIT 1`).get(id);
  if (!row) return null;
  return formatForensicCapture(row, filters.privacyMask ?? getSettings(db).privacyMask, filters.maskAccountIdDirectly);
}

function escapeCsvCell(val) {
  if (val === null || val === undefined) return '';
  let s = String(val);
  // Guard spreadsheets against CSV formula injection on non-numeric strings
  if (/^[=+\-@\t\r]/.test(s) && !/^-?\d+(?:\.\d+)?$/.test(s)) {
    s = `'${s}`;
  }
  if (/[",\r\n]/.test(s)) {
    return `"${s.replace(/"/g, '""')}"`;
  }
  return s;
}

/**
 * Export filtered requests and overview summary as sanitized CSV or JSON string.
 * Masks personal email account IDs directly whenever `privacyMask` is active.
 * @param {import('node:sqlite').DatabaseSync} db
 * @param {object} [filters]
 * @param {'csv'|'json'} [format='json']
 */
export function exportData(db, filters = {}, format = 'json') {
  const text = buildExport(db, filters, format);
  return (filters.privacyMask ?? getSettings(db).privacyMask) ? maskPrivateText(text) : text;
}

function buildExport(db, filters, format) {
  const fmt = String(format || filters.format || 'json').toLowerCase();
  const settings = getSettings(db);
  const privacyMask =
    filters.privacyMask !== undefined ? Boolean(filters.privacyMask) : settings.privacyMask;
  const exportLimit = Math.min(50000, Math.max(1, Number(filters.limit) || 10000));
  const safeFilters = {
    ...filters,
    privacyMask,
    maskAccountIdDirectly: privacyMask,
  };
  const { items, total } = listRequests(db, {
    ...safeFilters,
    limit: exportLimit,
    offset: 0,
    _allowLargeExport: true,
  });

  if (fmt === 'csv') {
    const columns = [
      'id',
      'created_at',
      'era',
      'source_tool',
      'account_id',
      'session_id',
      'model_id',
      'provider',
      'plan_type',
      'input_tokens',
      'uncached_input_tokens',
      'cache_read_tokens',
      'cache_write_tokens',
      'output_tokens',
      'reasoning_tokens',
      'instructions_tokens',
      'compressed_tokens',
      'context_tokens',
      'context_window',
      'context_pct',
      'ttft_ms',
      'ttfr_ms',
      'ttfa_ms',
      'tpot_ms',
      'latency_ms',
      'tok_per_sec',
      'queue_wait_ms',
      'added_wait_ms',
      'reasoning_duration_ms',
      'tool_duration_ms',
      'speed_confidence',
      'api_list_cost_usd',
      'billed_cost_usd',
      'cache_savings_usd',
      'compression_savings_usd',
      'is_probe',
      'merged_into_id',
      'workspace',
      'title',
    ];
    const headerLine = columns.join(',');
    const lines = items.map((row) => columns.map((c) => escapeCsvCell(row[c])).join(','));
    return [headerLine, ...lines].join('\n');
  }

  const overview = getOverview(db, safeFilters);
  return JSON.stringify(
    {
      exported_at: new Date().toISOString(),
      privacyMask,
      total_matching_requests: total,
      exported_requests: items.length,
      filters: {
        era: filters.era || 'all',
        from: filters.from || null,
        to: filters.to || null,
        sourceTool: filters.sourceTool || filters.source || null,
        modelId: filters.modelId || filters.model || null,
        includeRawHops: overview.includeRawHops,
        includeProbes: overview.includeProbes,
      },
      kpis: overview.kpis,
      rolling5h: overview.rolling5h,
      perRequestStats: overview.perRequestStats,
      byAccount: overview.byAccount,
      byModel: overview.byModel,
      bySource: overview.bySource,
      requests: items,
    },
    null,
    2
  );
}

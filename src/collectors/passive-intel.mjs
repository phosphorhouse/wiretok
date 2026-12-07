/**
 * Passive local metadata intelligence collector (strictly read-only, zero credentials).
 *
 * Extracts ONLY non-secret operational metadata (plan/tier hints, quota windows,
 * context-window config, local proxy passthrough detection) from local config files
 * and telemetry streams. Never reads credential, token, cookie, or .env files.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fetchOmnirouteLiveUsage, loadConnections } from './omniroute.mjs';
import {
  ANTIGRAVITY_DEFAULT_CONTEXT_WINDOW,
  debugLog,
  emptyResult,
  exists,
  hasTable,
  isBlockedPath,
  num,
  numOrNull,
  openReadOnly,
  parseJsonSafe,
  resolveLocalPaths,
  safeReadText,
  statSafe,
  stripBom,
  toIso,
  walkFiles,
} from './util.mjs';

const PREMIUM_MODEL_SIGNALS = new Set([
  'gemini-4-carbon',
  'claude-opus-5-5',
  'claude-fable-5-1',
  'gpt-6-astra',
  'gpt-6.2-astra',
]);

function readLastLines(filePath, maxBytes = 65536) {
  if (!filePath || isBlockedPath(filePath)) return [];
  const st = statSafe(filePath);
  if (!st || !st.isFile() || st.size === 0) return [];
  try {
    const len = Math.min(st.size, maxBytes);
    const buf = Buffer.allocUnsafe(len);
    const fd = fs.openSync(filePath, 'r');
    let bytesRead = 0;
    try {
      bytesRead = fs.readSync(fd, buf, 0, len, Math.max(0, st.size - len));
    } finally {
      fs.closeSync(fd);
    }
    if (bytesRead <= 0) return [];
    let text = buf.subarray(0, bytesRead).toString('utf8');
    if (st.size > len) {
      const firstNl = text.indexOf('\n');
      if (firstNl >= 0) text = text.slice(firstNl + 1);
    } else {
      text = stripBom(text);
    }
    return text.split(/\r?\n/).filter((l) => l.trim().length > 0);
  } catch (err) {
    debugLog(err, 'passiveIntel:readLastLines');
    return [];
  }
}

/* ------------------------------------------------------------------ */
/* 1. Antigravity non-secret passive signals                           */
/* ------------------------------------------------------------------ */
function inspectAntigravityIntel(db, paths) {
  const agDir = paths.antigravityDir;
  if (!exists(agDir)) return null;

  let lastSelectedModel = null;
  const stateFile = path.join(agDir, 'antigravity_state.pbtxt');
  if (exists(stateFile) && !isBlockedPath(stateFile)) {
    const raw = safeReadText(stateFile, 256 * 1024);
    const m = /last_selected_agent_model\s*:\s*"?([A-Za-z0-9._:/-]+)"?/i.exec(raw);
    if (m) lastSelectedModel = m[1].trim();
  }

  let hasPremiumModel = false;
  let maxNestingDepth = 0;
  let calibratedPeak = 0;
  const observedModels = new Set();

  if (db) {
    try {
      const mRows = db
        .prepare("SELECT DISTINCT model_id FROM requests WHERE source_tool LIKE 'antigravity%' LIMIT 200")
        .all();
      for (const r of mRows) {
        if (!r.model_id) continue;
        observedModels.add(r.model_id);
        if (PREMIUM_MODEL_SIGNALS.has(String(r.model_id).toLowerCase())) hasPremiumModel = true;
      }
      const sRow = db
        .prepare("SELECT MAX(nesting_depth) AS md FROM sessions WHERE source_tool LIKE 'antigravity%' LIMIT 1")
        .get();
      if (sRow && Number.isFinite(Number(sRow.md))) maxNestingDepth = Number(sRow.md);
    } catch (err) {
      debugLog(err, 'passiveIntel:antigravityDb');
    }
  }

  // Also check conversation_summaries.db read-only if DB didn't show nesting depth yet
  const sumDbPath = path.join(agDir, 'conversation_summaries.db');
  if (maxNestingDepth === 0 && exists(sumDbPath)) {
    const sdb = openReadOnly(sumDbPath);
    if (sdb) {
      try {
        if (hasTable(sdb, 'conversation_summaries')) {
          const r = sdb.prepare('SELECT MAX(nesting_depth) AS md FROM conversation_summaries LIMIT 1').get();
          if (r && Number.isFinite(Number(r.md))) maxNestingDepth = Number(r.md);
        }
      } catch (err) {
        debugLog(err, 'passiveIntel:agSummary');
      } finally {
        try {
          sdb.close();
        } catch (err) {
          debugLog(err, 'passiveIntel:agSummaryClose');
        }
      }
    }
  }

  let detectedPlan = null;
  let basis = 'default_local_install';
  if (hasPremiumModel && maxNestingDepth >= 1) {
    detectedPlan = 'ultra';
    basis = 'observed_high_tier_models_and_nested_swarm_sessions';
  } else if (hasPremiumModel) {
    detectedPlan = 'pro';
    basis = 'observed_high_tier_models';
  }

  return {
    account_id: 'antigravity-main',
    source_tool: 'antigravity',
    provider: 'google',
    display_name: 'Antigravity 2.0',
    email_or_label: 'Antigravity 2.0',
    detected_plan: detectedPlan,
    detected_tier_source: 'antigravity_passive_signals',
    detected_tier_confidence: detectedPlan ? 'inferred' : 'low',
    fast_tier: false,
    quota_5h_remaining_pct: null,
    quota_5h_reset_at: null,
    quota_7d_remaining_pct: null,
    quota_7d_reset_at: null,
    config_context_window: calibratedPeak > 560000 ? 1048576 : ANTIGRAVITY_DEFAULT_CONTEXT_WINDOW,
    config_compact_limit: ANTIGRAVITY_DEFAULT_CONTEXT_WINDOW,
    metadata_json: {
      last_selected_agent_model: lastSelectedModel || undefined,
      max_nesting_depth: maxNestingDepth,
      observed_model_count: observedModels.size,
      inference_basis: basis,
    },
  };
}

/* ------------------------------------------------------------------ */
/* 2. Codex CLI non-secret config.toml + stream rate_limits            */
/* ------------------------------------------------------------------ */
export function parseCodexConfigSafe(tomlText) {
  const out = {
    model_context_window: null,
    model_auto_compact_token_limit: null,
    service_tier: null,
    model: null,
    model_reasoning_effort: null,
  };
  if (typeof tomlText !== 'string' || !tomlText) return out;
  for (const rawLine of tomlText.split(/\r?\n/)) {
    const line = rawLine.replace(/#.*$/, '').trim();
    if (!line || line.startsWith('[')) continue;
    const eq = line.indexOf('=');
    if (eq < 1) continue;
    const key = line.slice(0, eq).trim();
    const val = line.slice(eq + 1).trim();
    if (key === 'model_context_window') {
      const n = Number(val.replace(/_/g, ''));
      if (Number.isFinite(n) && n > 0) out.model_context_window = Math.round(n);
    } else if (key === 'model_auto_compact_token_limit') {
      const n = Number(val.replace(/_/g, ''));
      if (Number.isFinite(n) && n > 0) out.model_auto_compact_token_limit = Math.round(n);
    } else if (key === 'service_tier' || key === 'model' || key === 'model_reasoning_effort') {
      const m = /^["']([^"']{1,80})["']$/.exec(val);
      if (m) out[key] = m[1].trim();
    }
  }
  return out;
}

function inspectCodexIntel(paths) {
  const codexRoot = path.dirname(paths.codexSessionsDir);
  const cfgPath = path.join(codexRoot, 'config.toml');
  const hasCfg = exists(cfgPath);
  const hasSessions = exists(paths.codexSessionsDir);
  if (!hasCfg && !hasSessions) return null;

  const cfg = hasCfg ? parseCodexConfigSafe(safeReadText(cfgPath, 256 * 1024)) : parseCodexConfigSafe('');
  let latestRl = null;
  let originator = null;
  let modelProvider = 'openai';

  if (hasSessions) {
    const files = walkFiles(paths.codexSessionsDir, (p, n) => n.endsWith('.jsonl'), 6)
      .map((p) => ({ p, mtime: statSafe(p)?.mtimeMs || 0 }))
      .sort((a, b) => b.mtime - a.mtime)
      .slice(0, 15);

    for (const f of files) {
      // Check first few lines for originator
      if (!originator) {
        const head = safeReadText(f.p, 4096).split(/\r?\n/);
        for (const h of head.slice(0, 5)) {
          const ho = parseJsonSafe(h);
          if (ho?.type === 'session_meta' && ho.payload) {
            originator = ho.payload.originator || originator;
            modelProvider = ho.payload.model_provider || modelProvider;
          }
        }
      }
      // Scan tail lines in reverse for newest non-null rate_limits event with plan or windows
      const tail = readLastLines(f.p, 196 * 1024);
      for (let i = tail.length - 1; i >= 0; i--) {
        if (!tail[i].includes('"rate_limits"')) continue;
        const o = parseJsonSafe(tail[i]);
        const rl = o?.type === 'event_msg' ? o.payload?.rate_limits : null;
        if (rl && typeof rl === 'object' && (rl.plan_type || rl.primary || rl.secondary)) {
          latestRl = rl;
          break;
        }
      }
      if (latestRl) break;
    }
  }

  const pUsed = numOrNull(latestRl?.primary?.used_percent);
  const sUsed = numOrNull(latestRl?.secondary?.used_percent);
  const plan = typeof latestRl?.plan_type === 'string' && latestRl.plan_type.trim()
    ? latestRl.plan_type.trim().toLowerCase()
    : null;
  const stLower = String(cfg.service_tier || '').toLowerCase();
  const fastTier = stLower === 'priority' || stLower === 'fast' || stLower === '2x';

  return {
    account_id: 'codex-default',
    source_tool: 'codex',
    provider: modelProvider,
    display_name: originator ? `Codex (${originator})` : 'Codex',
    email_or_label: originator ? `Codex (${originator})` : 'Codex',
    detected_plan: plan,
    detected_tier_source: plan ? 'codex_stream_rate_limits' : 'codex_config_toml',
    detected_tier_confidence: plan ? 'high' : 'medium',
    fast_tier: fastTier,
    quota_5h_remaining_pct: pUsed !== null ? Math.max(0, Math.min(100, 100 - pUsed)) : null,
    quota_5h_reset_at: toIso(latestRl?.primary?.resets_at),
    quota_7d_remaining_pct: sUsed !== null ? Math.max(0, Math.min(100, 100 - sUsed)) : null,
    quota_7d_reset_at: toIso(latestRl?.secondary?.resets_at),
    config_context_window: cfg.model_context_window,
    config_compact_limit: cfg.model_auto_compact_token_limit,
    metadata_json: {
      originator: originator || undefined,
      service_tier: cfg.service_tier || undefined,
      default_model: cfg.model || undefined,
      reasoning_effort: cfg.model_reasoning_effort || undefined,
    },
  };
}

/* ------------------------------------------------------------------ */
/* 3. Claude Code non-secret local settings / metadata                 */
/* ------------------------------------------------------------------ */
function inspectClaudeIntel(paths) {
  const home = paths.home;
  const claudeJsonPath = path.join(home, '.claude.json');
  const claudeSettingsPath = path.join(home, '.claude', 'settings.json');
  const hasJson = exists(claudeJsonPath);
  const hasSettings = exists(claudeSettingsPath);
  if (!hasJson && !hasSettings && !exists(paths.claudeProjectsDir)) return null;

  let billingType = null;
  let hasAvailableSubscription = null;
  let extraUsageEnabled = null;
  let seatTier = null;
  let configuredModel = null;

  if (hasJson && !isBlockedPath(claudeJsonPath)) {
    const j = parseJsonSafe(safeReadText(claudeJsonPath, 2 * 1024 * 1024));
    if (j && typeof j === 'object') {
      if (typeof j.hasAvailableSubscription === 'boolean') hasAvailableSubscription = j.hasAvailableSubscription;
      const oa = j.oauthAccount;
      if (oa && typeof oa === 'object') {
        if (typeof oa.billingType === 'string') billingType = oa.billingType;
        if (typeof oa.hasExtraUsageEnabled === 'boolean') extraUsageEnabled = oa.hasExtraUsageEnabled;
        if (typeof oa.seatTier === 'string') seatTier = oa.seatTier;
      }
    }
  }
  if (hasSettings && !isBlockedPath(claudeSettingsPath)) {
    const s = parseJsonSafe(safeReadText(claudeSettingsPath, 256 * 1024));
    if (s && typeof s === 'object' && typeof s.model === 'string') {
      configuredModel = s.model.trim();
    }
  }

  let detectedPlan = null;
  if (seatTier) detectedPlan = seatTier.toLowerCase();
  else if (billingType && billingType !== 'none') detectedPlan = billingType.toLowerCase();
  else if (hasAvailableSubscription === true) detectedPlan = 'subscription';
  else if (billingType === 'none' && hasAvailableSubscription === false) detectedPlan = 'api';

  return {
    account_id: 'claude-code-default',
    source_tool: 'claude-code',
    provider: 'anthropic',
    display_name: 'Claude Code',
    email_or_label: 'Claude Code',
    detected_plan: detectedPlan,
    detected_tier_source: 'claude_local_settings',
    detected_tier_confidence: detectedPlan ? 'medium' : 'low',
    fast_tier: false,
    quota_5h_remaining_pct: null,
    quota_5h_reset_at: null,
    quota_7d_remaining_pct: null,
    quota_7d_reset_at: null,
    config_context_window: null,
    config_compact_limit: null,
    metadata_json: {
      billingType: billingType ?? undefined,
      hasAvailableSubscription: hasAvailableSubscription ?? undefined,
      extraUsageEnabled: extraUsageEnabled ?? undefined,
      configured_model: configuredModel || undefined,
    },
  };
}

/* ------------------------------------------------------------------ */
/* 4. OpenCode non-secret provider host classification                 */
/* ------------------------------------------------------------------ */
function inspectOpencodeIntel(paths) {
  const candidates = [
    path.join(paths.home, '.config', 'opencode', 'opencode.json'),
    ...(process.env.APPDATA ? [path.join(process.env.APPDATA, 'opencode', 'opencode.json')] : []),
  ];
  let cfgPath = null;
  for (const c of candidates) {
    if (exists(c) && !isBlockedPath(c)) {
      cfgPath = c;
      break;
    }
  }
  if (!cfgPath) return null;

  const j = parseJsonSafe(safeReadText(cfgPath, 512 * 1024));
  if (!j || typeof j !== 'object') return null;

  const provObj = j.provider && typeof j.provider === 'object' ? j.provider : {};
  const providers = [];
  let isOmniroutePassthrough = false;
  for (const [name, conf] of Object.entries(provObj)) {
    if (!conf || typeof conf !== 'object') continue;
    const rawUrl = conf.options?.baseURL || conf.baseURL || null;
    let hostSummary = null;
    let passthrough = false;
    if (typeof rawUrl === 'string' && rawUrl.trim()) {
      try {
        const u = new URL(rawUrl.trim());
        hostSummary = u.port ? `${u.hostname}:${u.port}` : u.hostname;
        const h = u.hostname.toLowerCase();
        const isLoop = h === '127.0.0.1' || h === 'localhost' || h === '::1';
        if ((isLoop && (u.port === '20128' || /omniroute/i.test(name))) || /omniroute/i.test(h)) {
          passthrough = true;
          isOmniroutePassthrough = true;
        }
      } catch (err) {
        debugLog(err, 'passiveIntel:opencodeUrl');
      }
    }
    providers.push({ name, host: hostSummary, isOmniroutePassthrough: passthrough });
  }

  return {
    account_id: 'opencode-default',
    source_tool: 'opencode',
    provider: 'opencode',
    display_name: 'OpenCode',
    email_or_label: 'OpenCode',
    detected_plan: isOmniroutePassthrough ? 'proxy' : null,
    detected_tier_source: 'opencode_config_hosts',
    detected_tier_confidence: providers.length ? 'medium' : 'low',
    fast_tier: false,
    quota_5h_remaining_pct: null,
    quota_5h_reset_at: null,
    quota_7d_remaining_pct: null,
    quota_7d_reset_at: null,
    config_context_window: null,
    config_compact_limit: null,
    metadata_json: {
      provider_count: providers.length,
      providers,
      isOmniroutePassthrough,
    },
  };
}

/* ------------------------------------------------------------------ */
/* 5. OmniRoute local summary (SQLite read-only + optional live fetch) */
/* ------------------------------------------------------------------ */
function inspectOmnirouteSummary(paths) {
  if (!exists(paths.omnirouteDb)) return [];
  const src = openReadOnly(paths.omnirouteDb);
  if (!src) return [];
  try {
    const conns = loadConnections(src);
    const items = [];
    const quotaByConn = new Map();
    if (hasTable(src, 'quota_snapshots')) {
      const rows = src
        .prepare(
          `SELECT q.provider, q.connection_id, q.window_key, q.remaining_percentage, q.next_reset_at, q.window_duration_ms
             FROM quota_snapshots q
             JOIN (SELECT connection_id, window_key, MAX(id) mid FROM quota_snapshots GROUP BY connection_id, window_key) m ON m.mid = q.id
             LIMIT 10000`,
        )
        .all();
      for (const r of rows) {
        const cur = quotaByConn.get(r.connection_id) || {};
        const wk = String(r.window_key || '').toLowerCase();
        if (wk === 'session' || wk === '5h' || wk === 'primary' || r.window_duration_ms === 18000000) {
          cur.q5 = numOrNull(r.remaining_percentage);
          cur.r5 = toIso(r.next_reset_at);
        } else if (wk === 'weekly' || wk === '7d' || wk === 'secondary' || r.window_duration_ms === 604800000) {
          cur.q7 = numOrNull(r.remaining_percentage);
          cur.r7 = toIso(r.next_reset_at);
        }
        quotaByConn.set(r.connection_id, cur);
      }
    }
    for (const [id, c] of conns.entries()) {
      const q = quotaByConn.get(id) || {};
      const acctId = c.email || c.display_name || c.name || `${c.provider || 'omniroute'}:${id}`;
      items.push({
        account_id: acctId,
        source_tool: 'omniroute',
        provider: c.provider || 'omniroute',
        display_name: c.display_name || c.name || acctId,
        email_or_label: c.email || c.display_name || c.name || acctId,
        detected_plan: null,
        detected_tier_source: 'omniroute_local_db',
        detected_tier_confidence: q.q5 !== undefined || q.q7 !== undefined ? 'high' : 'low',
        fast_tier: false,
        quota_5h_remaining_pct: q.q5 ?? null,
        quota_5h_reset_at: q.r5 ?? null,
        quota_7d_remaining_pct: q.q7 ?? null,
        quota_7d_reset_at: q.r7 ?? null,
        config_context_window: null,
        config_compact_limit: null,
        metadata_json: {
          connection_id: id,
          connection_group: c.group || undefined,
          slot_count: conns.size,
          is_active: c.is_active,
        },
      });
    }
    return items;
  } catch (err) {
    debugLog(err, 'passiveIntel:omniroute');
    return [];
  } finally {
    try {
      src.close();
    } catch (err) {
      debugLog(err, 'passiveIntel:omnirouteClose');
    }
  }
}

/**
 * Synchronous passive intelligence collector (strictly read-only, zero credentials).
 */
export function collectPassiveIntel(db, opts = {}) {
  const res = emptyResult('passive-intel');
  const paths = resolveLocalPaths(opts.customPaths);
  try {
    const ag = inspectAntigravityIntel(db, paths);
    if (ag) res.accountIntel.push(ag);
  } catch (err) {
    res.errors.push(`passive-intel[antigravity]: ${err.message}`);
  }
  try {
    const cx = inspectCodexIntel(paths);
    if (cx) res.accountIntel.push(cx);
  } catch (err) {
    res.errors.push(`passive-intel[codex]: ${err.message}`);
  }
  try {
    const cc = inspectClaudeIntel(paths);
    if (cc) res.accountIntel.push(cc);
  } catch (err) {
    res.errors.push(`passive-intel[claude-code]: ${err.message}`);
  }
  try {
    const oc = inspectOpencodeIntel(paths);
    if (oc) res.accountIntel.push(oc);
  } catch (err) {
    res.errors.push(`passive-intel[opencode]: ${err.message}`);
  }
  try {
    const omr = inspectOmnirouteSummary(paths);
    if (omr.length) res.accountIntel.push(...omr);
  } catch (err) {
    res.errors.push(`passive-intel[omniroute]: ${err.message}`);
  }
  res.counts['passive-intel'] = res.accountIntel.length;
  res.notes.push(`passive-intel: ${res.accountIntel.length} account metadata records`);
  return res;
}

/**
 * Optional async enrichment against local OmniRoute /api/usage (1500ms timeout, silent offline fallback).
 */
export async function enrichPassiveIntelLive(res, opts = {}) {
  if (!res || opts.fetchLiveUsage === false) return res;
  const live = await fetchOmnirouteLiveUsage(opts);
  if (!live || typeof live !== 'object') return res;

  const list = Array.isArray(live.accounts)
    ? live.accounts
    : Array.isArray(live.connections)
      ? live.connections
      : Array.isArray(live.slots)
        ? live.slots
        : [];
  const byId = new Map((res.accountIntel || []).map((x) => [x.account_id, x]));

  for (const slot of list) {
    if (!slot || typeof slot !== 'object') continue;
    const acctId = slot.email || slot.displayName || slot.name || slot.id;
    if (!acctId || typeof acctId !== 'string') continue;
    const plan = typeof slot.plan === 'string' ? slot.plan.toLowerCase() : typeof slot.tier === 'string' ? slot.tier.toLowerCase() : null;
    const fastTier = !!(slot.fastTier || slot.fast_tier || String(slot.serviceTier || '').toLowerCase() === 'priority');
    const q5 = numOrNull(slot.sessionRemainingPct ?? slot.quota5hRemainingPct ?? slot.fiveHourRemainingPct);
    const r5 = toIso(slot.sessionResetAt ?? slot.quota5hResetAt ?? slot.fiveHourResetAt);
    const q7 = numOrNull(slot.weeklyRemainingPct ?? slot.quota7dRemainingPct ?? slot.sevenDayRemainingPct);
    const r7 = toIso(slot.weeklyResetAt ?? slot.quota7dResetAt ?? slot.sevenDayResetAt);

    const existing = byId.get(acctId);
    if (existing) {
      if (plan) {
        existing.detected_plan = plan;
        existing.detected_tier_source = 'omniroute_live_usage';
        existing.detected_tier_confidence = 'high';
      }
      if (fastTier) existing.fast_tier = true;
      if (q5 !== null) existing.quota_5h_remaining_pct = q5;
      if (r5) existing.quota_5h_reset_at = r5;
      if (q7 !== null) existing.quota_7d_remaining_pct = q7;
      if (r7) existing.quota_7d_reset_at = r7;
    } else {
      const item = {
        account_id: acctId,
        source_tool: 'omniroute',
        provider: typeof slot.provider === 'string' ? slot.provider : 'omniroute',
        display_name: typeof slot.displayName === 'string' ? slot.displayName : acctId,
        email_or_label: acctId,
        detected_plan: plan,
        detected_tier_source: 'omniroute_live_usage',
        detected_tier_confidence: plan ? 'high' : 'medium',
        fast_tier: fastTier,
        quota_5h_remaining_pct: q5,
        quota_5h_reset_at: r5,
        quota_7d_remaining_pct: q7,
        quota_7d_reset_at: r7,
        config_context_window: null,
        config_compact_limit: null,
        metadata_json: {
          live_enriched: true,
        },
      };
      res.accountIntel.push(item);
      byId.set(acctId, item);
    }
  }
  return res;
}

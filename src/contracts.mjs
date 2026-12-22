/**
 * Wiretok — Shared System Contracts & Constants
 * All modules (DB, Pricing, Collectors, Forensics, Server, CLI, Hooks, UI) MUST import from this file.
 */
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { maskStoredName } from './server/privacy.mjs';

const __contractsDir = path.dirname(fileURLToPath(import.meta.url));
export const VERSION = '0.5.0';
export const ROOT_DIR = path.resolve(__contractsDir, '..');
export const DATA_DIR = process.env.WIRETOK_DATA_DIR
  ? path.resolve(process.env.WIRETOK_DATA_DIR)
  : path.join(os.homedir(), '.wiretok');
export const BACKUPS_DIR = path.join(DATA_DIR, 'backups');
export const DB_PATH = process.env.WIRETOK_DB_PATH
  ? path.resolve(process.env.WIRETOK_DB_PATH)
  : path.join(DATA_DIR, 'wiretok.sqlite');
export const HOOK_EVENTS_LOG = path.join(DATA_DIR, 'hook_events.jsonl');
export const INGEST_EVENTS_LOG = path.join(DATA_DIR, 'ingest_events.jsonl');
export const FORENSICS_LOG = path.join(DATA_DIR, 'forensics_captures.jsonl');
export const UI_DIR = path.join(ROOT_DIR, 'ui');
export const PLUGIN_DIR = path.join(ROOT_DIR, 'plugins', 'wiretok');

export const DEFAULT_WEB_PORT = 19840;
export const DEFAULT_TEE_PORT = 19841;
export const DEFAULT_FX_USD_TRY = 34.5;

export const ENDPOINT_MODES = /** @type {const} */ ([
  'responses',
  'messages',
  'chat_completions',
  'gemini',
  'unknown',
]);

export const SOURCE_TOOLS = /** @type {const} */ ([
  'antigravity',
  'antigravity-ide',
  'antigravity-cli',
  'omniroute',
  '9router',
  'claude-code',
  'codex',
  'opencode',
  'cherry-studio',
  'cursor',
  'copilot-cli',
  'sillytavern',
  'hermes',
  'tee-proxy',
  'manual-ingest',
]);

export const PROXY_SOURCE_TOOLS = Object.freeze(['omniroute', '9router', 'tee-proxy']);

export const HARNESS_DEFAULT_CONTEXT_WINDOWS = Object.freeze({
  antigravity: 524288,
  'antigravity-ide': 524288,
  'antigravity-cli': 524288,
});

export const MAX_SANE_TOK_PER_SEC = 1000;
export const MAX_SANE_TTFT_MS = 180000;

export const WATCH_MODES = /** @type {const} */ (['auto', 'poll']);

export const SPEED_CONFIDENCES = /** @type {const} */ ([
  'measured',
  'estimated',
  'unavailable',
  'high',
  'medium',
  'low',
  'unknown',
]);

/**
 * Strip a leading UTF-8 BOM (`\uFEFF`) if present.
 * @param {string} text
 * @returns {string}
 */
export function stripUtf8Bom(text) {
  if (typeof text !== 'string') return '';
  return text.replace(/^\uFEFF/, '');
}

/**
 * Detect implausible TTFT outliers caused by sleep/wake pauses or broken turn deltas.
 * @param {number|null|undefined} ttftMs
 * @param {number|null|undefined} [latencyMs]
 * @returns {boolean}
 */
export function isWildTtft(ttftMs, latencyMs = null) {
  if (ttftMs === null || ttftMs === undefined) return false;
  const t = Number(ttftMs);
  if (!Number.isFinite(t) || t < 0 || t > MAX_SANE_TTFT_MS) return true;
  if (latencyMs !== null && latencyMs !== undefined) {
    const lat = Number(latencyMs);
    if (Number.isFinite(lat) && lat > 0 && t > lat * 1.05) return true;
  }
  return false;
}

/**
 * Detect physically implausible generation speeds caused by clock rounding or sub-50ms deltas.
 * @param {number|null|undefined} tokPerSec
 * @param {number|null|undefined} [latencyMs]
 * @param {number|null|undefined} [generatedTokens]
 * @returns {boolean}
 */
export function isWildSpeed(tokPerSec, latencyMs = null, generatedTokens = 0) {
  if (tokPerSec === null || tokPerSec === undefined) return false;
  const tps = Number(tokPerSec);
  if (!Number.isFinite(tps) || tps <= 0 || tps > MAX_SANE_TOK_PER_SEC) return true;
  if (latencyMs !== null && latencyMs !== undefined) {
    const lat = Number(latencyMs);
    const gen = Number(generatedTokens) || 0;
    if (Number.isFinite(lat) && lat >= 0 && lat < 50 && gen > 20) return true;
  }
  return false;
}

export const ERAS = /** @type {const} */ (['live', 'pre_milestone']);
export const PLAN_TYPES = /** @type {const} */ (['api', 'subscription', 'free']);
export const VERDICTS = /** @type {const} */ ([
  'VERIFIED_NATIVE',
  'LIKELY_NATIVE',
  'TRANSLATED_PROXY',
  'SUSPECTED_SPOOF',
  'UNVERIFIED',
]);

function parseEnvDirList(raw) {
  if (!raw || typeof raw !== 'string') return [];
  return raw
    .split(path.delimiter)
    .map((s) => s.trim())
    .filter(Boolean)
    .map((s) => path.resolve(s));
}

function mergeDirCandidates(envVarName, customVal, defaults) {
  const fromEnv = parseEnvDirList(process.env[envVarName] || '');
  const fromCustom = Array.isArray(customVal)
    ? customVal.filter((s) => typeof s === 'string' && s.trim()).map((s) => path.resolve(s.trim()))
    : typeof customVal === 'string' && customVal.trim()
    ? parseEnvDirList(customVal)
    : [];
  return [...new Set([...fromEnv, ...fromCustom, ...defaults])];
}

/**
 * External read-only local data locations on Windows/Unix.
 * NEVER read oauth_creds.json, cookies, or secret tokens from these roots.
 * @param {Record<string, string|string[]>} [customPaths]
 */
export function getLocalSourcePaths(customPaths = {}) {
  const cp = customPaths && typeof customPaths === 'object' ? customPaths : {};
  const home = os.homedir();
  const isMac = process.platform === 'darwin';
  const localAppData =
    process.env.LOCALAPPDATA ||
    (isMac ? path.join(home, 'Library', 'Application Support') : process.env.XDG_DATA_HOME || path.join(home, '.local', 'share'));
  const appData =
    process.env.APPDATA ||
    (isMac ? path.join(home, 'Library', 'Application Support') : process.env.XDG_CONFIG_HOME || path.join(home, '.config'));
  const opencodeDirs = mergeDirCandidates('WIRETOK_OPENCODE_DIRS', cp.opencode || cp.opencodeDirs, [
    path.join(home, '.local', 'share', 'opencode'),
    path.join(localAppData, 'opencode'),
    path.join(appData, 'opencode'),
  ]);
  const cherryStudioDirs = mergeDirCandidates('WIRETOK_CHERRY_DIR', cp['cherry-studio'] || cp.cherryStudioDir, [
    path.join(appData, 'CherryStudio'),
    path.join(localAppData, 'CherryStudio'),
    path.join(home, '.config', 'CherryStudio'),
  ]);
  const cursorDirs = mergeDirCandidates('WIRETOK_CURSOR_DIR', cp.cursor || cp.cursorDir, [
    path.join(appData, 'Cursor'),
    path.join(home, '.cursor'),
    path.join(home, '.config', 'Cursor'),
  ]);
  const copilotCliDirs = mergeDirCandidates('WIRETOK_COPILOT_DIR', cp['copilot-cli'] || cp.copilotCliDir, [
    path.join(home, '.copilot'),
    path.join(appData, 'github-copilot'),
    path.join(home, '.config', 'github-copilot'),
  ]);
  const sillytavernDirs = mergeDirCandidates('WIRETOK_SILLYTAVERN_DIR', cp.sillytavern || cp.sillytavernDir, [
    path.join(home, 'SillyTavern', 'data'),
    path.join(appData, 'SillyTavern'),
    path.join(home, '.local', 'share', 'SillyTavern'),
  ]);
  const hermesDirs = mergeDirCandidates('WIRETOK_HERMES_DIR', cp.hermes || cp.hermesDir, [
    path.join(home, '.hermes'),
    path.join(localAppData, 'hermes'),
    path.join(appData, 'hermes'),
    path.join(home, 'hermes-agent'),
  ]);
  return {
    home,
    geminiDir: path.join(home, '.gemini'),
    googleAccountsJson: path.join(home, '.gemini', 'google_accounts.json'),
    antigravityDir:
      typeof cp.antigravity === 'string' && cp.antigravity.trim()
        ? path.resolve(cp.antigravity.trim())
        : path.join(home, '.gemini', 'antigravity'),
    antigravityIdeDir:
      typeof cp['antigravity-ide'] === 'string' && cp['antigravity-ide'].trim()
        ? path.resolve(cp['antigravity-ide'].trim())
        : path.join(home, '.gemini', 'antigravity-ide'),
    antigravityCliDir:
      typeof cp['antigravity-cli'] === 'string' && cp['antigravity-cli'].trim()
        ? path.resolve(cp['antigravity-cli'].trim())
        : path.join(home, '.gemini', 'antigravity-cli'),
    omnirouteDb:
      typeof cp.omniroute === 'string' && cp.omniroute.trim()
        ? path.resolve(cp.omniroute.trim())
        : path.join(home, '.omniroute', 'storage.sqlite'),
    router9Dirs: mergeDirCandidates('WIRETOK_9ROUTER_DIR', cp['9router'] || cp.router9Dirs, [
      path.join(home, '.9router'),
      path.join(appData, '9router'),
      path.join(localAppData, '9router'),
    ]),
    claudeProjectsDir:
      typeof cp['claude-code'] === 'string' && cp['claude-code'].trim()
        ? path.resolve(cp['claude-code'].trim())
        : path.join(home, '.claude', 'projects'),
    codexSessionsDir:
      typeof cp.codex === 'string' && cp.codex.trim()
        ? path.resolve(cp.codex.trim())
        : path.join(home, '.codex', 'sessions'),
    opencodeDirs,
    cherryStudioDir: cherryStudioDirs[0],
    cherryStudioDirs,
    cursorDir: cursorDirs[0],
    cursorDirs,
    copilotCliDir: copilotCliDirs[0],
    copilotCliDirs,
    sillytavernDir: sillytavernDirs[0],
    sillytavernDirs,
    hermesDir: hermesDirs[0],
    hermesDirs,
  };
}

/**
 * Mask email or user safety identifier for Privacy Mode (e.g. "a***e@example.com", "user-wcir...tchy").
 */
export function maskIdentifier(value) {
  if (!value || typeof value !== 'string') return '***';
  const s = value.trim();
  if (s.includes('@')) {
    const [local, domain] = s.split('@');
    if (local.length <= 2) return `${local[0] || '*'}*@${domain}`;
    return `${local[0]}***${local[local.length - 1]}@${domain}`;
  }
  if (s.length <= 8) return `${s.slice(0, 2)}***`;
  return `${s.slice(0, 6)}...${s.slice(-4)}`;
}

/**
 * Mask the user name in every spelling of a home folder: with either slash, "~name/", and the
 * folder names that coding tools build from a path ("C--Users-name-project").
 */
export function maskWorkspacePath(value) {
  if (!value || typeof value !== 'string') return value;
  return value
    .replace(/(?<![\w-])((?:Users|Documents and Settings|home)[\\/]+)[^\\/\r\n"<>|]+/gi, '$1<user>')
    .replace(/(?<![\w-])((?:[a-z]--?Users|-(?:Users|home))-)[^\\/\s"<>|]+/gi, '$1<user>')
    .replace(/(?<![\w~])~[a-z_][\w.-]*(?=[\\/])/gi, '~<user>');
}

/** Is masking on? Whatever is not clearly "off" keeps it on. Nothing at all means `fallback`. */
export function readMaskFlag(value, fallback = true) {
  if (value === undefined || value === null || value === '') return fallback;
  return !['0', 'false', 'off', 'no'].includes(String(value).trim().toLowerCase());
}

/** Reject dangerous prototype-pollution property keys on untrusted JSON merges. */
export function isSafeObjectKey(key) {
  return key !== '__proto__' && key !== 'constructor' && key !== 'prototype';
}

/**
 * Normalize model slugs for consistent pricing lookup across Antigravity, OmniRoute, OpenRouter, Claude, Codex, OpenCode.
 */
export function normalizeModelId(rawModel) {
  if (!rawModel || typeof rawModel !== 'string') return 'unknown';
  // The punctuation goes later, and a user name or a key could no longer be recognised in the rest.
  return unmaskedModelId(maskStoredName(rawModel).replaceAll('\\', '/'));
}

/** The rule before 0.5. A path or a web address stays in the ID, so only the repair of old rows may use it. */
export function unmaskedModelId(rawModel) {
  let m = rawModel.trim().toLowerCase();
  if (!m || m === 'auto' || m === 'unknown') return m || 'unknown';
  // Strip common provider prefixes like "google/", "anthropic/", "openai/", "vertex/", "kr/", etc.
  m = m.split('/').at(-1);
  // Map Antigravity internal variants & reasoning effort suffixes to canonical pricing IDs
  const aliases = {
    'gemini-pro-orchestrator': 'gemini-4-carbon',
    'gemini-pro-orchestrator-neon': 'gemini-4-neon',
    'gemini-pro-orchestrator-g1-pro': 'gemini-4-argon',
    'gemini-pro-orchestrator-argon': 'gemini-4-argon',
    'orchestrator (carbon)': 'gemini-4-carbon',
    'orchestrator (neon)': 'gemini-4-neon',
    'orchestrator (argon)': 'gemini-4-argon',
  };
  if (aliases[m]) return aliases[m];

  if (/^claude\s/.test(m)) m = m.replace(/\./g, '-');
  // Normalize spaces/parentheses from display names e.g. "Gemini 4 Neon (High)" -> "gemini-4-neon"
  m = m
    .replace(/\((xhigh|high|medium|low|carbon|neon|argon)\)/gi, '$1')
    .replace(/\s+/g, '-')
    .replace(/[^a-z0-9._-]/g, '')
    .replace(/-+/g, '-')
    .replace(/-$/, '')
    .replace(/-\d{8}$/, '')
    .replace(/-(xhigh|high|medium|low)$/i, '');

  if (m === 'orchestrator-carbon') return 'gemini-4-carbon';
  if (m === 'orchestrator-neon') return 'gemini-4-neon';
  if (m === 'orchestrator-argon') return 'gemini-4-argon';
  return m || 'unknown';
}

const VARIANT_SUFFIX = /-(xhigh|high|medium|low|minimal|max|thinking|standard|x-c|request|antigravity)$/i;

/** Split a trailing reasoning-effort token off a raw model slug. */
export function splitEffort(raw) {
  const m = /-(xhigh|high|medium|low|minimal|max)$/i.exec(String(raw || ''));
  return m ? m[1].toLowerCase() : null;
}

/**
 * Resolve a raw model slug / display name to a canonical model_id.
 * Handles "Gemini 4 Argon (Medium)", "gemini-4-hydrogen-xhigh", "gpt-6-astra-max", "kr/claude-...".
 * Returns { model_id, effort }.
 */
export function resolveModel(raw, known) {
  if (!raw || typeof raw !== 'string') return { model_id: 'unknown', effort: null };
  let s = raw.trim();
  let effort = null;
  // Display name with trailing "(Effort)"
  const disp = /^(.*?)\s*\((xhigh|high|medium|low|minimal|max)\)\s*$/i.exec(s);
  if (disp) {
    effort = disp[2].toLowerCase();
    s = disp[1];
  }
  const id = normalizeModelId(s);
  if (known?.has(id)) return { model_id: id, effort: effort || realEffort(s, id) };
  // Strip known effort and harness suffixes only when the base model exists;
  // otherwise preserve the full slug so new variants do not inherit a sibling price.
  let cur = id;
  let eff = effort;
  for (let i = 0; i < 4; i++) {
    const m = VARIANT_SUFFIX.exec(cur);
    if (!m || cur.length - m[0].length < 3) break;
    if (['xhigh', 'high', 'medium', 'low', 'minimal', 'max'].includes(m[1].toLowerCase())) eff = eff || m[1].toLowerCase();
    cur = cur.slice(0, -m[0].length);
    if (known?.has(cur)) return { model_id: cur, effort: eff };
  }
  return { model_id: id, effort: effort || realEffort(s, id) };
}

/** Effort token present on the raw slug but NOT part of the canonical id (so `qwen3.8-max` is a model, not effort=max). */
function realEffort(raw, id) {
  const sp = splitEffort(raw);
  return sp && !id.endsWith(`-${sp}`) ? sp : null;
}

/**
 * Built-in November 2026 baseline model catalog (USD per 1M tokens + context + optional request fee).
 * Live sync (`sync-models`) augments/updates this from OpenRouter, LMSpeed, and TokenPricing.
 */
export const SEED_MODELS = [
  {
    model_id: 'gemini-4-carbon',
    provider: 'google',
    display_name: 'Gemini 4 Carbon',
    context_window: 1048576,
    input_per_1m: 2.0,
    output_per_1m: 10.0,
    cache_read_per_1m: 0.2,
    cache_write_per_1m: 2.5,
    reasoning_per_1m: 10.0,
    request_fee_usd: 0,
    credit_multiplier: 1.0,
  },
  {
    model_id: 'gemini-4-neon',
    provider: 'google',
    display_name: 'Gemini 4 Neon',
    context_window: 1048576,
    input_per_1m: 3.0,
    output_per_1m: 15.0,
    cache_read_per_1m: 0.15,
    cache_write_per_1m: 0.0833,
    reasoning_per_1m: 15.0,
    request_fee_usd: 0,
    credit_multiplier: 0.75,
  },
  {
    model_id: 'gemini-4-argon',
    provider: 'google',
    display_name: 'Gemini 4 Argon',
    context_window: 1000000,
    input_per_1m: 2.0,
    output_per_1m: 10.0,
    cache_read_per_1m: 0.2,
    cache_write_per_1m: 2.5,
    reasoning_per_1m: 10.0,
    request_fee_usd: 0,
    credit_multiplier: 1.0,
  },
  {
    model_id: 'gemini-4-hydrogen',
    provider: 'google',
    display_name: 'Gemini 4 Hydrogen',
    context_window: 1000000,
    input_per_1m: 1.5,
    output_per_1m: 7.5,
    cache_read_per_1m: 0.15,
    cache_write_per_1m: 1.875,
    reasoning_per_1m: 7.5,
    request_fee_usd: 0,
    credit_multiplier: 0.33,
  },
  {
    model_id: 'gemini-3.8-flash',
    provider: 'google',
    display_name: 'Gemini 3.8 Flash',
    context_window: 1000000,
    input_per_1m: 0.3,
    output_per_1m: 1.2,
    cache_read_per_1m: 0.03,
    cache_write_per_1m: 0.375,
    reasoning_per_1m: 1.2,
    request_fee_usd: 0,
    credit_multiplier: 0.1,
  },
  {
    model_id: 'claude-opus-5-5',
    provider: 'anthropic',
    display_name: 'Claude Opus 5.5',
    context_window: 1000000,
    input_per_1m: 4.0,
    output_per_1m: 20.0,
    cache_read_per_1m: 0.4,
    cache_write_per_1m: 5.0,
    reasoning_per_1m: 20.0,
    request_fee_usd: 0,
    credit_multiplier: 3.0,
  },
  {
    model_id: 'claude-sonnet-5-5',
    provider: 'anthropic',
    display_name: 'Claude Sonnet 5.5',
    context_window: 1000000,
    input_per_1m: 2.0,
    output_per_1m: 10.0,
    cache_read_per_1m: 0.2,
    cache_write_per_1m: 2.5,
    reasoning_per_1m: 10.0,
    request_fee_usd: 0,
    credit_multiplier: 1.0,
  },
  {
    model_id: 'claude-fable-5-1',
    provider: 'anthropic',
    display_name: 'Claude Fable 5.1',
    context_window: 1000000,
    input_per_1m: 10.0,
    output_per_1m: 50.0,
    cache_read_per_1m: 1.0,
    cache_write_per_1m: 12.5,
    reasoning_per_1m: 50.0,
    request_fee_usd: 0,
    credit_multiplier: 5.0,
  },
  {
    model_id: 'claude-haiku-5-5',
    provider: 'anthropic',
    display_name: 'Claude Haiku 5.5',
    context_window: 1000000,
    input_per_1m: 0.1,
    output_per_1m: 0.5,
    cache_read_per_1m: 0.01,
    cache_write_per_1m: 0.125,
    reasoning_per_1m: 0.5,
    request_fee_usd: 0,
    credit_multiplier: 0.1,
  },
  {
    model_id: 'gpt-6.1-sol',
    provider: 'openai',
    display_name: 'GPT-6.1 Sol',
    context_window: 1100000,
    input_per_1m: 2.0,
    output_per_1m: 10.0,
    cache_read_per_1m: 0.2,
    cache_write_per_1m: 2.0,
    reasoning_per_1m: 10.0,
    request_fee_usd: 0,
    credit_multiplier: 1.0,
  },
  {
    model_id: 'gpt-6-astra',
    provider: 'openai',
    display_name: 'GPT-6 Astra',
    context_window: 1100000,
    input_per_1m: 10.0,
    output_per_1m: 50.0,
    cache_read_per_1m: 1.0,
    cache_write_per_1m: 10.0,
    reasoning_per_1m: 50.0,
    request_fee_usd: 0,
    credit_multiplier: 3.0,
  },
  {
    model_id: 'gpt-6-sol',
    provider: 'openai',
    display_name: 'GPT-6 Sol',
    context_window: 1000000,
    input_per_1m: 2.0,
    output_per_1m: 10.0,
    cache_read_per_1m: 0.2,
    cache_write_per_1m: 2.0,
    reasoning_per_1m: 10.0,
    request_fee_usd: 0,
    credit_multiplier: 1.0,
  },
  {
    model_id: 'gpt-5.6-sol',
    provider: 'openai',
    display_name: 'GPT-5.6 Sol',
    context_window: 400000,
    input_per_1m: 1.25,
    output_per_1m: 5.0,
    cache_read_per_1m: 0.125,
    cache_write_per_1m: 1.25,
    reasoning_per_1m: 5.0,
    request_fee_usd: 0,
    credit_multiplier: 0.5,
  },
  {
    model_id: 'kimi-k3.1-pro',
    provider: 'moonshot',
    display_name: 'Kimi K3.1 Pro',
    context_window: 1000000,
    input_per_1m: 2.0,
    output_per_1m: 10.0,
    cache_read_per_1m: 0.2,
    cache_write_per_1m: 2.0,
    reasoning_per_1m: 10.0,
    request_fee_usd: 0,
    credit_multiplier: 1.0,
  },
  {
    model_id: 'glm-5.3',
    provider: 'zai',
    display_name: 'GLM 5.3',
    context_window: 1000000,
    input_per_1m: 1.4,
    output_per_1m: 4.4,
    cache_read_per_1m: 0.14,
    cache_write_per_1m: 1.4,
    reasoning_per_1m: 4.4,
    request_fee_usd: 0,
    credit_multiplier: 0.5,
  },
  {
    model_id: 'deepseek-v4-pro',
    provider: 'deepseek',
    display_name: 'DeepSeek V4 Pro',
    context_window: 1000000,
    input_per_1m: 1.32,
    output_per_1m: 3.96,
    cache_read_per_1m: 0.132,
    cache_write_per_1m: 1.32,
    reasoning_per_1m: 3.96,
    request_fee_usd: 0,
    credit_multiplier: 0.5,
  },
  {
    model_id: 'deepseek-v4.1-flash',
    provider: 'deepseek',
    display_name: 'DeepSeek V4.1 Flash',
    context_window: 1000000,
    input_per_1m: 0.3,
    output_per_1m: 1.2,
    cache_read_per_1m: 0.03,
    cache_write_per_1m: 0.3,
    reasoning_per_1m: 1.2,
    request_fee_usd: 0,
    credit_multiplier: 0.1,
  },
  {
    model_id: 'qwen3.8-max',
    provider: 'alibaba',
    display_name: 'Qwen3.8 Max',
    context_window: 1000000,
    input_per_1m: 2.0,
    output_per_1m: 6.0,
    cache_read_per_1m: 0.2,
    cache_write_per_1m: 2.0,
    reasoning_per_1m: 6.0,
    request_fee_usd: 0,
    credit_multiplier: 1.0,
  },
  {
    model_id: 'grok-4.7',
    provider: 'xai',
    display_name: 'Grok 4.7',
    context_window: 500000,
    input_per_1m: 2.0,
    output_per_1m: 6.0,
    cache_read_per_1m: 0.2,
    cache_write_per_1m: 2.0,
    reasoning_per_1m: 6.0,
    request_fee_usd: 0,
    credit_multiplier: 1.0,
  },
  {
    model_id: 'gpt-oss-120b',
    provider: 'openai',
    display_name: 'GPT-OSS 120B',
    context_window: 128000,
    input_per_1m: 0.15,
    output_per_1m: 0.6,
    cache_read_per_1m: 0.015,
    cache_write_per_1m: 0.15,
    reasoning_per_1m: 0.6,
    request_fee_usd: 0,
    credit_multiplier: 0.1,
  },
];

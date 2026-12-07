/**
 * Wiretok — Cross-Harness Auto-Compact Config Snippets & Safe Allowlisted Apply
 * Strictly allowlists 3 user config files under os.homedir():
 *   - codex:       ~/.codex/config.toml
 *   - claude-code: ~/.claude/settings.json
 *   - opencode:    ~/.config/opencode/opencode.json
 * Never touches credential files or application binaries. Never echoes existing config secrets.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  HARNESS_DEFAULT_CONTEXT_WINDOWS,
  isSafeObjectKey,
  maskWorkspacePath,
  normalizeModelId,
  stripUtf8Bom,
} from '../contracts.mjs';
import { resolveCompactTarget } from '../db/queries.mjs';

const DEFAULT_HARNESS_SPECS = Object.freeze({
  codex: Object.freeze({
    harness: 'codex',
    label: 'Codex CLI',
    defaultTarget: 320000,
    defaultWindow: 400000,
    displayPath: '~/.codex/config.toml',
    relSegments: Object.freeze(['.codex', 'config.toml']),
    format: 'toml',
    applySupported: true,
  }),
  'claude-code': Object.freeze({
    harness: 'claude-code',
    label: 'Claude Code',
    defaultTarget: 750000,
    defaultWindow: 1000000,
    displayPath: '~/.claude/settings.json',
    relSegments: Object.freeze(['.claude', 'settings.json']),
    format: 'json',
    applySupported: true,
  }),
  opencode: Object.freeze({
    harness: 'opencode',
    label: 'OpenCode',
    defaultTarget: 750000,
    defaultWindow: 1000000,
    displayPath: '~/.config/opencode/opencode.json',
    relSegments: Object.freeze(['.config', 'opencode', 'opencode.json']),
    format: 'json',
    applySupported: true,
  }),
  'antigravity-sdk': Object.freeze({
    harness: 'antigravity-sdk',
    label: 'Antigravity SDK',
    defaultTarget: 400000,
    defaultWindow: 524288,
    displayPath: 'SDK (copy-only)',
    relSegments: null,
    format: 'python',
    applySupported: false,
  }),
});

const APPLY_ALLOWLIST = new Set(['codex', 'claude-code', 'opencode']);

function makeHttpError(statusCode, message) {
  const err = new Error(message);
  err.statusCode = statusCode;
  return err;
}

function isPlainObject(v) {
  return Boolean(v && typeof v === 'object' && !Array.isArray(v));
}

function computeCompactPct(targetTokens, contextWindow) {
  const pct = Math.round((targetTokens / contextWindow) * 100);
  return Math.min(99, Math.max(5, pct));
}

function computeReservedTokens(targetTokens, contextWindow) {
  return Math.max(4096, Math.round(contextWindow - targetTokens));
}

function formatSnippet(harness, targetTokens, contextWindow) {
  if (harness === 'codex') {
    return `model_auto_compact_token_limit = ${targetTokens}`;
  }
  if (harness === 'claude-code') {
    const pct = computeCompactPct(targetTokens, contextWindow);
    return JSON.stringify({ env: { CLAUDE_AUTOCOMPACT_PCT_OVERRIDE: String(pct) } }, null, 2);
  }
  if (harness === 'opencode') {
    const reserved = computeReservedTokens(targetTokens, contextWindow);
    return JSON.stringify({ compaction: { auto: true, reserved } }, null, 2);
  }
  return `CompactionConfig(token_threshold=${targetTokens})`;
}

const ROOT_COMPACT_KEY_RE =
  /^\s*(?:model_auto_compact_token_limit|"model_auto_compact_token_limit"|'model_auto_compact_token_limit')\s*=/;

function parseTomlKeySegments(rawKey) {
  const s = rawKey.trim();
  if (!s) return null;
  const segments = [];
  let i = 0;
  while (i < s.length) {
    while (i < s.length && (s[i] === ' ' || s[i] === '\t')) i += 1;
    if (i >= s.length) return null;
    if (s[i] === '"') {
      i += 1;
      let val = '';
      let closed = false;
      while (i < s.length) {
        if (s[i] === '\\') {
          if (i + 1 >= s.length) return null;
          val += s[i + 1];
          i += 2;
        } else if (s[i] === '"') {
          closed = true;
          i += 1;
          break;
        } else {
          val += s[i];
          i += 1;
        }
      }
      if (!closed) return null;
      segments.push(val);
    } else if (s[i] === "'") {
      const end = s.indexOf("'", i + 1);
      if (end === -1) return null;
      segments.push(s.slice(i + 1, end));
      i = end + 1;
    } else {
      const start = i;
      while (i < s.length && /[A-Za-z0-9_-]/.test(s[i])) i += 1;
      if (i === start) return null;
      segments.push(s.slice(start, i));
    }
    while (i < s.length && (s[i] === ' ' || s[i] === '\t')) i += 1;
    if (i < s.length) {
      if (s[i] !== '.') return null;
      i += 1;
      if (i >= s.length) return null;
    }
  }
  return segments.length ? segments : null;
}

function findTopLevelEquals(line) {
  let quote = null;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (quote === '"') {
      if (ch === '\\') i += 1;
      else if (ch === '"') quote = null;
    } else if (quote === "'") {
      if (ch === "'") quote = null;
    } else if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (ch === '#') {
      return -1;
    } else if (ch === '=') {
      return i;
    }
  }
  return -1;
}

function scanTomlValueChunk(chunk, state) {
  for (let i = 0; i < chunk.length; i += 1) {
    const ch = chunk[i];
    if (state.multiline === '"""') {
      if (ch === '\\') {
        i += 1;
      } else if (chunk.startsWith('"""', i)) {
        state.multiline = null;
        i += 2;
      }
      continue;
    }
    if (state.multiline === "'''") {
      if (chunk.startsWith("'''", i)) {
        state.multiline = null;
        i += 2;
      }
      continue;
    }
    if (ch === '#') break;
    if (chunk.startsWith('"""', i)) {
      state.multiline = '"""';
      i += 2;
      continue;
    }
    if (chunk.startsWith("'''", i)) {
      state.multiline = "'''";
      i += 2;
      continue;
    }
    if (ch === '"') {
      i += 1;
      let closed = false;
      while (i < chunk.length) {
        if (chunk[i] === '\\') i += 2;
        else if (chunk[i] === '"') {
          closed = true;
          break;
        } else {
          i += 1;
        }
      }
      if (!closed) return 'Unbalanced double quote';
      continue;
    }
    if (ch === "'") {
      const end = chunk.indexOf("'", i + 1);
      if (end === -1) return 'Unbalanced single quote';
      i = end;
      continue;
    }
    if (ch === '[') state.bracketDepth += 1;
    else if (ch === ']') {
      state.bracketDepth -= 1;
      if (state.bracketDepth < 0) return 'Unmatched closing bracket "]"';
    } else if (ch === '{') state.braceDepth += 1;
    else if (ch === '}') {
      state.braceDepth -= 1;
      if (state.braceDepth < 0) return 'Unmatched closing brace "}"';
    }
  }
  return null;
}

/**
 * Strict lightweight TOML validator rejecting duplicate keys within a section,
 * unbalanced quotes/brackets/braces, and invalid table or assignment syntax.
 * Throws HTTP 409 on any violation so existing user configs are never corrupted.
 * @param {string} rawText
 * @param {string} [displayPath='config.toml']
 */
export function validateToml(rawText, displayPath = 'config.toml') {
  if (!rawText || !rawText.trim()) return true;
  const lines = rawText.replace(/^\uFEFF/, '').split(/\r?\n/);
  const sectionKeys = new Map();
  const explicitTables = new Set();
  let currentSection = '';
  let arrayCounter = 0;
  sectionKeys.set(currentSection, new Set());
  const state = { multiline: null, bracketDepth: 0, braceDepth: 0 };

  const fail = (lineNo, reason) => {
    throw makeHttpError(409, `Invalid TOML in ${displayPath} (line ${lineNo}): ${reason}`);
  };

  for (let i = 0; i < lines.length; i += 1) {
    const lineNo = i + 1;
    const rawLine = lines[i];

    if (state.multiline || state.bracketDepth > 0 || state.braceDepth > 0) {
      const err = scanTomlValueChunk(rawLine, state);
      if (err) fail(lineNo, err);
      continue;
    }

    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;

    if (trimmed.startsWith('[')) {
      const isArrayTable = trimmed.startsWith('[[');
      const closeToken = isArrayTable ? ']]' : ']';
      let quote = null;
      let closeIdx = -1;
      for (let j = isArrayTable ? 2 : 1; j < trimmed.length; j += 1) {
        const ch = trimmed[j];
        if (quote === '"') {
          if (ch === '\\') j += 1;
          else if (ch === '"') quote = null;
        } else if (quote === "'") {
          if (ch === "'") quote = null;
        } else if (ch === '"' || ch === "'") {
          quote = ch;
        } else if (ch === '#') {
          break;
        } else if (isArrayTable && trimmed.startsWith(']]', j)) {
          closeIdx = j;
          break;
        } else if (!isArrayTable && ch === ']') {
          closeIdx = j;
          break;
        }
      }
      if (quote !== null || closeIdx === -1) fail(lineNo, 'Unclosed table header');
      const trailing = trimmed.slice(closeIdx + closeToken.length).trim();
      if (trailing && !trailing.startsWith('#')) fail(lineNo, 'Unexpected trailing text after table header');
      const inner = trimmed.slice(isArrayTable ? 2 : 1, closeIdx);
      const segs = parseTomlKeySegments(inner);
      if (!segs) fail(lineNo, 'Invalid table header key');
      const basePath = segs.map((s) => JSON.stringify(s)).join('.');
      if (isArrayTable) {
        arrayCounter += 1;
        currentSection = `${basePath}#${arrayCounter}`;
        sectionKeys.set(currentSection, new Set());
      } else {
        if (explicitTables.has(basePath)) fail(lineNo, `Duplicate table header [${inner.trim()}]`);
        explicitTables.add(basePath);
        currentSection = basePath;
        if (!sectionKeys.has(currentSection)) sectionKeys.set(currentSection, new Set());
      }
      continue;
    }

    const eqIdx = findTopLevelEquals(rawLine);
    if (eqIdx <= 0) fail(lineNo, 'Invalid assignment syntax (missing "=")');
    const keySegs = parseTomlKeySegments(rawLine.slice(0, eqIdx));
    if (!keySegs) fail(lineNo, 'Invalid assignment key');
    const canonicalKey = keySegs.map((s) => JSON.stringify(s)).join('.');
    const seen = sectionKeys.get(currentSection);
    if (seen.has(canonicalKey)) {
      fail(lineNo, `Duplicate key "${keySegs.join('.')}" in section`);
    }
    seen.add(canonicalKey);

    const valPart = rawLine.slice(eqIdx + 1).trim();
    if (!valPart || valPart.startsWith('#')) fail(lineNo, `Missing value for key "${keySegs.join('.')}"`);
    const err = scanTomlValueChunk(valPart, state);
    if (err) fail(lineNo, err);
  }

  if (state.multiline) fail(lines.length, `Unclosed multiline string (${state.multiline})`);
  if (state.bracketDepth !== 0) fail(lines.length, 'Unbalanced square brackets "["');
  if (state.braceDepth !== 0) fail(lines.length, 'Unbalanced curly braces "{"');
  return true;
}

/**
 * Update or insert top-level `model_auto_compact_token_limit = <target>` in TOML content,
 * matching bare or quoted root keys, preserving comments, line endings, and `[table]` sections.
 * Validates both existing and resulting TOML strictly (throws HTTP 409 on syntax/duplicate errors).
 * @param {string} rawText
 * @param {number} targetTokens
 * @param {string} [displayPath='~/.codex/config.toml']
 * @returns {string}
 */
export function patchCodexToml(rawText, targetTokens, displayPath = '~/.codex/config.toml') {
  const cleanRaw = stripUtf8Bom(rawText);
  const eol = cleanRaw.includes('\r\n') ? '\r\n' : '\n';
  const assignment = `model_auto_compact_token_limit = ${targetTokens}`;
  if (!cleanRaw || !cleanRaw.trim()) {
    return `${assignment}${eol}`;
  }

  validateToml(cleanRaw, displayPath);

  const lines = cleanRaw.split(/\r?\n/);
  let firstTableIdx = -1;
  let existingIdx = -1;

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (/^\s*\[/.test(line)) {
      firstTableIdx = i;
      break;
    }
    if (ROOT_COMPACT_KEY_RE.test(line)) {
      existingIdx = i;
      break;
    }
  }

  let output;
  if (existingIdx !== -1) {
    const commentMatch = lines[existingIdx].match(/(\s+#.*)$/);
    const trailingComment = commentMatch ? commentMatch[1] : '';
    lines[existingIdx] = `${assignment}${trailingComment}`;
    output = lines.join(eol);
  } else if (firstTableIdx !== -1) {
    const insertAt = firstTableIdx;
    const needsBlankAfter = insertAt > 0 && lines[insertAt - 1].trim() !== '';
    if (needsBlankAfter) {
      lines.splice(insertAt, 0, assignment, '');
    } else {
      lines.splice(insertAt, 0, assignment);
    }
    output = lines.join(eol);
  } else {
    while (lines.length > 0 && lines[lines.length - 1] === '') {
      lines.pop();
    }
    lines.push(assignment);
    output = `${lines.join(eol)}${eol}`;
  }

  validateToml(output, displayPath);
  return output;
}

function resolveAllowlistedConfigPath(harness, homeDir = os.homedir()) {
  if (!APPLY_ALLOWLIST.has(harness)) {
    throw makeHttpError(400, `Unsupported harness "${harness}". Allowed: codex, claude-code, opencode`);
  }
  const spec = DEFAULT_HARNESS_SPECS[harness];
  const resolvedHome = path.resolve(homeDir);
  const realHome = fs.realpathSync(resolvedHome);
  const targetDir = path.resolve(realHome, ...spec.relSegments.slice(0, -1));
  if (!targetDir.startsWith(realHome + path.sep)) {
    throw makeHttpError(403, 'Config parent directory escaped home boundary');
  }
  fs.mkdirSync(targetDir, { recursive: true });
  const realDir = fs.realpathSync(targetDir);
  if (!realDir.startsWith(realHome + path.sep)) {
    throw makeHttpError(403, 'Resolved config directory escaped home boundary');
  }
  const fileName = spec.relSegments[spec.relSegments.length - 1];
  const filePath = path.resolve(realDir, fileName);
  if (!filePath.startsWith(realDir + path.sep)) {
    throw makeHttpError(403, 'Resolved config file escaped directory boundary');
  }
  if (fs.existsSync(filePath)) {
    const lst = fs.lstatSync(filePath);
    if (lst.isSymbolicLink()) {
      const realTarget = fs.realpathSync(filePath);
      if (!realTarget.startsWith(realHome + path.sep)) {
        throw makeHttpError(403, 'Refused symlink config escaping home directory');
      }
    } else if (!lst.isFile()) {
      throw makeHttpError(409, `Expected regular file at ${spec.displayPath}`);
    }
  }
  return { spec, realDir, filePath };
}

function atomicWriteFile(filePath, content) {
  const tmpPath = `${filePath}.tmp-${process.pid}-${Date.now()}`;
  fs.writeFileSync(tmpPath, content, 'utf8');
  const retryWait = new Int32Array(new SharedArrayBuffer(4));
  let renamed = false;
  try {
    for (let attempt = 0; attempt < 3; attempt += 1) {
      try {
        fs.renameSync(tmpPath, filePath);
        renamed = true;
        break;
      } catch (err) {
        const code = err?.code;
        const isWinLock = code === 'EPERM' || code === 'EBUSY' || code === 'EACCES';
        if (isWinLock && attempt < 2) {
          Atomics.wait(retryWait, 0, 0, 15 * (attempt + 1));
          continue;
        }
        if (isWinLock) {
          fs.copyFileSync(tmpPath, filePath);
          break;
        }
        throw err;
      }
    }
  } finally {
    if (!renamed) {
      try {
        if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
      } catch (unlinkErr) {
        if (process.env.WIRETOK_DEBUG) {
          process.stderr.write(`[wiretok:compact-config] tmp cleanup: ${unlinkErr?.message || unlinkErr}\n`);
        }
      }
    }
  }
}

/**
 * Build copyable official auto-compact config snippets for Codex, Claude Code, OpenCode, and Antigravity SDK.
 * @param {object} settings
 * @param {{ targetTokens?: number, contextWindow?: number, homeDir?: string, privacyMask?: boolean }} [opts]
 */
export function buildCompactSnippets(settings = {}, opts = {}) {
  const homeDir = opts.homeDir || os.homedir();
  const targets = settings.compact_targets || {};
  const privacyMask = opts.privacyMask !== undefined ? Boolean(opts.privacyMask) : Boolean(settings.privacyMask ?? true);
  const overrideTarget =
    opts.targetTokens !== undefined && Number.isFinite(Number(opts.targetTokens)) && Number(opts.targetTokens) >= 1024
      ? Math.min(100_000_000, Math.round(Number(opts.targetTokens)))
      : null;
  const overrideWindow =
    opts.contextWindow !== undefined && Number.isFinite(Number(opts.contextWindow)) && Number(opts.contextWindow) >= 4096
      ? Math.min(100_000_000, Math.round(Number(opts.contextWindow)))
      : null;

  const snippets = [];
  const byHarness = Object.create(null);

  for (const key of ['codex', 'claude-code', 'opencode', 'antigravity-sdk']) {
    const spec = DEFAULT_HARNESS_SPECS[key];
    const lookupSource = key === 'antigravity-sdk' ? 'antigravity' : key;
    const matched = resolveCompactTarget(lookupSource, '*', targets);
    const targetTokens = overrideTarget ?? matched.tokens ?? spec.defaultTarget;
    const contextWindow = overrideWindow ?? Math.max(spec.defaultWindow, targetTokens);
    const targetPct = computeCompactPct(targetTokens, contextWindow);
    const reservedTokens = computeReservedTokens(targetTokens, contextWindow);

    let exists = false;
    let configPath = spec.displayPath;
    if (spec.relSegments) {
      const fullPath = path.join(homeDir, ...spec.relSegments);
      exists = fs.existsSync(fullPath);
      configPath = privacyMask ? maskWorkspacePath(fullPath) : fullPath;
    }

    const entry = {
      harness: spec.harness,
      label: spec.label,
      apply_supported: spec.applySupported,
      copy_only: !spec.applySupported,
      display_path: spec.displayPath,
      config_path: configPath,
      exists,
      target_tokens: targetTokens,
      context_window: contextWindow,
      target_pct: targetPct,
      reserved_tokens: reservedTokens,
      rule: overrideTarget !== null ? 'query' : matched.rule || 'default',
      format: spec.format,
      snippet: formatSnippet(spec.harness, targetTokens, contextWindow),
    };
    snippets.push(entry);
    if (isSafeObjectKey(key) && key !== '__proto__' && key !== 'constructor' && key !== 'prototype') {
      byHarness[key] = entry;
    }
  }

  return {
    ok: true,
    compact_targets: targets,
    agy_compact_hook: settings.agy_compact_hook || {
      mode: 'off',
      cooldown_minutes: 10,
      skip_subagents: true,
    },
    snippets,
    byHarness,
  };
}

/**
 * Dry-run evaluation of auto-compact rules for a sample `(source_tool, model_id, current_tokens)`.
 * Accepts optional draft `compact_targets` / `agy_compact_hook` without mutating DB or disk.
 * @param {object} settings
 * @param {object} input
 */
export function previewCompactPolicy(settings = {}, input = {}) {
  const sourceTool = String(input.source_tool || input.sourceTool || 'antigravity').trim().toLowerCase();
  const rawModel = String(input.model_id || input.modelId || 'unknown').trim();
  const normModel = normalizeModelId(rawModel || 'unknown');
  const currentTokens = Math.max(0, Math.round(Number(input.current_tokens ?? input.currentTokens ?? 0) || 0));
  const isSubagent = Boolean(input.is_subagent ?? input.isSubagent ?? false);

  const rawTargets = isPlainObject(input.compact_targets)
    ? input.compact_targets
    : settings.compact_targets || {};
  const cleanTargets = Object.create(null);
  for (const [k, v] of Object.entries(rawTargets)) {
    if (!isSafeObjectKey(k) || k === '__proto__' || k === 'constructor' || k === 'prototype') continue;
    const n = Math.round(Number(v));
    if (Number.isFinite(n) && n >= 1024 && n <= 100_000_000) {
      cleanTargets[String(k).trim().toLowerCase()] = n;
    }
  }

  const baseHook = settings.agy_compact_hook || {
    mode: 'off',
    cooldown_minutes: 10,
    skip_subagents: true,
  };
  const draftHook = isPlainObject(input.agy_compact_hook) ? input.agy_compact_hook : {};
  const rawMode = String(draftHook.mode ?? baseHook.mode ?? 'off').trim().toLowerCase();
  const mode = ['off', 'notify', 'gate', 'auto_inject'].includes(rawMode) ? rawMode : 'off';
  const skipSubagents =
    draftHook.skip_subagents !== undefined
      ? Boolean(draftHook.skip_subagents)
      : baseHook.skip_subagents !== undefined
      ? Boolean(baseHook.skip_subagents)
      : true;

  const defaultWin =
    HARNESS_DEFAULT_CONTEXT_WINDOWS[sourceTool] ||
    DEFAULT_HARNESS_SPECS[sourceTool]?.defaultWindow ||
    1000000;
  const reqWin = Math.round(Number(input.context_window ?? input.contextWindow ?? 0) || 0);
  const contextWindow = reqWin >= 1024 ? Math.min(100_000_000, reqWin) : defaultWin;

  const matched = resolveCompactTarget(sourceTool, normModel, cleanTargets);
  const targetTokens = matched.tokens;
  const matchedRule = matched.rule;
  const pct =
    targetTokens !== null && targetTokens > 0
      ? Math.round((currentTokens / targetTokens) * 1000) / 10
      : null;
  const targetWindowPct =
    targetTokens !== null && contextWindow > 0
      ? Math.round((targetTokens / contextWindow) * 1000) / 10
      : null;
  const overTarget = targetTokens !== null && currentTokens >= targetTokens;
  const remainingTokens = targetTokens !== null ? Math.max(0, targetTokens - currentTokens) : null;
  const isAgy = sourceTool.startsWith('antigravity');
  const skippedSubagent = isAgy && isSubagent && skipSubagents;

  let wouldTrigger = false;
  let action = 'none';
  let reason = 'No compact target rule matched';

  if (targetTokens === null) {
    reason = 'No compact target rule matched';
  } else if (!overTarget) {
    reason = `${remainingTokens.toLocaleString('en-US')} tokens below target (${matchedRule})`;
  } else if (isAgy) {
    if (mode === 'off') {
      reason = 'Target reached, but Antigravity hook mode is off';
    } else if (skippedSubagent) {
      reason = 'Target reached, skipped because subagent skip is enabled';
    } else {
      wouldTrigger = true;
      action = mode;
      reason = `Would emit ${mode} via Antigravity PreInvocation hook (${matchedRule})`;
    }
  } else {
    wouldTrigger = true;
    action = 'native_config';
    reason = `Target reached; apply native ${sourceTool} config or run /compact (${matchedRule})`;
  }

  return {
    ok: true,
    source_tool: sourceTool,
    model_id: normModel,
    current_tokens: currentTokens,
    context_window: contextWindow,
    matched_rule: matchedRule,
    target_tokens: targetTokens,
    pct,
    target_window_pct: targetWindowPct,
    remaining_tokens: remainingTokens,
    over_target: overTarget,
    skipped_subagent: skippedSubagent,
    mode,
    skip_subagents: skipSubagents,
    would_trigger: wouldTrigger,
    action,
    reason,
  };
}

/**
 * Safely apply an auto-compact target to one of the 3 strictly allowlisted user config files.
 * Creates `<file>.bak-wiretok` backup before atomic temp+rename write. Never echoes config secrets.
 * @param {{ harness: string, target_tokens: number, context_window?: number, confirm: boolean, homeDir?: string }} opts
 */
export function applyCompactConfig(opts = {}) {
  if (opts.confirm !== true) {
    throw makeHttpError(400, 'Applying native harness config requires explicit { confirm: true }');
  }
  const harness = String(opts.harness || '').trim().toLowerCase();
  if (!APPLY_ALLOWLIST.has(harness)) {
    throw makeHttpError(
      400,
      `Harness "${harness}" does not support direct apply. Allowed: codex, claude-code, opencode`
    );
  }
  const targetTokens = Math.round(Number(opts.target_tokens));
  if (!Number.isFinite(targetTokens) || targetTokens < 1024 || targetTokens > 100_000_000) {
    throw makeHttpError(400, 'target_tokens must be an integer between 1024 and 100000000');
  }

  const { spec, realDir, filePath } = resolveAllowlistedConfigPath(harness, opts.homeDir);
  const rawWin = opts.context_window !== undefined && opts.context_window !== null && opts.context_window !== ''
    ? Math.round(Number(opts.context_window))
    : spec.defaultWindow;
  if (!Number.isFinite(rawWin) || rawWin < 4096 || rawWin > 100_000_000) {
    throw makeHttpError(400, 'context_window must be an integer between 4096 and 100000000');
  }
  const contextWindow = rawWin;

  const existed = fs.existsSync(filePath);
  const prevRaw = existed ? stripUtf8Bom(fs.readFileSync(filePath, 'utf8')) : '';

  let nextContent = '';
  let applied = {};

  if (harness === 'codex') {
    nextContent = patchCodexToml(prevRaw, targetTokens, spec.displayPath);
    applied = {
      key: 'model_auto_compact_token_limit',
      target_tokens: targetTokens,
    };
  } else {
    let parsed = {};
    if (prevRaw.trim()) {
      try {
        parsed = JSON.parse(prevRaw);
      } catch {
        throw makeHttpError(409, `Existing ${spec.displayPath} contains invalid JSON; refusing to overwrite`);
      }
      if (!isPlainObject(parsed)) {
        throw makeHttpError(409, `Existing ${spec.displayPath} root must be a JSON object`);
      }
    }

    if (harness === 'claude-code') {
      const pct = computeCompactPct(targetTokens, contextWindow);
      if (parsed.env !== undefined && !isPlainObject(parsed.env)) {
        throw makeHttpError(409, `Existing ${spec.displayPath} "env" field is not an object`);
      }
      const nextEnv = isPlainObject(parsed.env) ? { ...parsed.env } : {};
      nextEnv.CLAUDE_AUTOCOMPACT_PCT_OVERRIDE = String(pct);
      parsed = { ...parsed, env: nextEnv };
      nextContent = `${JSON.stringify(parsed, null, 2)}\n`;
      applied = {
        key: 'env.CLAUDE_AUTOCOMPACT_PCT_OVERRIDE',
        value: String(pct),
        target_tokens: targetTokens,
        context_window: contextWindow,
        target_pct: pct,
      };
    } else if (harness === 'opencode') {
      const reserved = computeReservedTokens(targetTokens, contextWindow);
      if (parsed.compaction !== undefined && !isPlainObject(parsed.compaction)) {
        throw makeHttpError(409, `Existing ${spec.displayPath} "compaction" field is not an object`);
      }
      const nextCompaction = isPlainObject(parsed.compaction) ? { ...parsed.compaction } : {};
      nextCompaction.auto = true;
      nextCompaction.reserved = reserved;
      parsed = { ...parsed, compaction: nextCompaction };
      nextContent = `${JSON.stringify(parsed, null, 2)}\n`;
      applied = {
        key: 'compaction',
        auto: true,
        reserved,
        target_tokens: targetTokens,
        context_window: contextWindow,
      };
    }
  }

  let backupCreated = false;
  const backupName = `${path.basename(filePath)}.bak-wiretok`;
  if (existed) {
    const backupPath = path.resolve(realDir, backupName);
    if (!backupPath.startsWith(realDir + path.sep)) {
      throw makeHttpError(403, 'Backup path escaped directory boundary');
    }
    fs.copyFileSync(filePath, backupPath);
    backupCreated = true;
  }

  atomicWriteFile(filePath, nextContent);

  return {
    ok: true,
    harness,
    display_path: spec.displayPath,
    backup_created: backupCreated,
    backup_name: backupCreated ? backupName : null,
    applied,
  };
}

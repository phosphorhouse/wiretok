#!/usr/bin/env node
/**
 * Wiretok CLI (`bin/wiretok.mjs`)
 * Full terminal interface + JSON mode (`--json`) for AI agents, skills, and developers.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  DATA_DIR,
  DEFAULT_FX_USD_TRY,
  DEFAULT_TEE_PORT,
  DEFAULT_WEB_PORT,
  HOOK_EVENTS_LOG,
  PLUGIN_DIR,
  ROOT_DIR,
  VERSION,
  maskWorkspacePath,
  stripUtf8Bom,
} from '../src/contracts.mjs';
import * as dbApi from '../src/db/index.mjs';
import { runSyncAll } from '../src/collectors/index.mjs';
import {
  analyzeForensics,
  compactAnalysis,
  createTeeProxy,
  probeEndpoint,
  toForensicRecord,
} from '../src/forensics/index.mjs';
import {
  configureIntegration,
  getIntegrationStatusLive,
} from '../src/integrations/integrator.mjs';
import { DEFAULT_LAN_PORT } from '../src/server/lan-auth.mjs';
import { accountToEdit, maskPrivate, maskSettings, rememberAccounts, resolveShown } from '../src/server/privacy.mjs';
import { startServer } from '../src/server/server.mjs';

const BOOLEAN_FLAGS = new Set([
  'json',
  'all',
  'apply',
  'fix',
  'force',
  'full',
  'save',
  'no-save',
  'oneliner',
  'dry-run',
  'reset-cursors',
  'no-sync',
  'no-cross-source',
  'no-wild-speed',
  'include-raw-hops',
  'include-probes',
  'probes',
  'confirm',
  'help',
  'lan',
  'list',
  'set',
  'version',
]);

function debugLog(context, err) {
  if (process.env.WIRETOK_DEBUG) {
    console.error(`[wiretok:cli:${context}]`, err?.message || err);
  }
}

function parseArgs(argv) {
  const positionals = [];
  const flags = {};
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--') {
      positionals.push(...argv.slice(i + 1));
      break;
    }
    if (arg.startsWith('--')) {
      const eq = arg.indexOf('=');
      if (eq !== -1) {
        flags[arg.slice(2, eq)] = arg.slice(eq + 1);
      } else {
        const key = arg.slice(2);
        const next = argv[i + 1];
        if (
          next !== undefined &&
          !next.startsWith('--') &&
          !BOOLEAN_FLAGS.has(key)
        ) {
          flags[key] = next;
          i += 1;
        } else {
          flags[key] = true;
        }
      }
    } else if (arg === '-h') {
      flags.help = true;
    } else if (arg === '-v') {
      flags.version = true;
    } else {
      positionals.push(arg);
    }
  }
  return { command: positionals[0] || 'status', args: positionals.slice(1), flags };
}

function fmtNum(val, decimals = 0) {
  const n = val == null ? NaN : Number(val);
  if (!Number.isFinite(n)) return '—';
  return n.toLocaleString('en-US', {
    minimumFractionDigits: decimals,
    maximumFractionDigits: decimals,
  });
}

function fmtTok(val) {
  const n = val == null ? NaN : Number(val);
  if (!Number.isFinite(n)) return '—';
  const a = Math.abs(n);
  if (a >= 1e9) return `${(n / 1e9).toFixed(2)}B`;
  if (a >= 1e6) return `${(n / 1e6).toFixed(2)}M`;
  if (a >= 1e3) return `${(n / 1e3).toFixed(1)}K`;
  return String(Math.round(n));
}

function fmtRate(rate) {
  return Number.isFinite(rate) ? `$${rate}` : '--';
}

function fmtModelListCost(model) {
  const cost = fmtUsd(model.api_list_cost_usd);
  if (!model.unpriced_requests) return cost;
  return model.unpriced_requests === model.requests ? 'Unknown' : `${cost} (partial)`;
}

function fmtUsd(val, fx = DEFAULT_FX_USD_TRY, withTry = false) {
  const n = val == null ? NaN : Number(val);
  if (!Number.isFinite(n)) return '—';
  const decimals = Math.abs(n) > 0 && Math.abs(n) < 0.05 ? 4 : 2;
  const usdStr = `$${n.toFixed(decimals)}`;
  if (!withTry) return usdStr;
  const tryVal = n * (Number(fx) || DEFAULT_FX_USD_TRY);
  return `${usdStr} (₺${tryVal.toFixed(2)})`;
}

function pad(str, width, alignRight = false) {
  const s = String(str ?? '');
  if (s.length >= width) return s.slice(0, width);
  const fill = ' '.repeat(width - s.length);
  return alignRight ? fill + s : s + fill;
}

/**
 * What the command line prints. With masking on, whole values are covered before a table shortens
 * them, because half an address no longer looks like one.
 */
const plain = (value) => value;
const output = { print: console.log, cover: plain };
const printJson = (data) => output.print(JSON.stringify(output.cover(data), null, 2));

function maskOutput(db, command) {
  rememberAccounts(db);
  // These commands print settings and folders that the owner needs in full.
  output.cover = ['init', 'integrate', 'backup'].includes(command) ? maskSettings : maskPrivate;
  const [log, warn] = [console.log, console.error];
  const line = (part) => (typeof part === 'string' ? maskSettings(part) : part);
  console.log = (...parts) => log(...parts.map(line));
  console.error = (...parts) => warn(...parts.map(line));
}

function printTable(columns, found) {
  const rows = output.cover(found);
  if (!rows.length) {
    console.log('(no rows)');
    return;
  }
  const widths = columns.map((col) =>
    Math.max(
      col.label.length,
      ...rows.map((r) => String(col.get(r) ?? '').length)
    )
  );
  const header = columns.map((c, i) => pad(c.label, widths[i], c.right)).join('  ');
  const sep = widths.map((w) => '-'.repeat(w)).join('  ');
  output.print(header);
  output.print(sep);
  for (const r of rows) {
    output.print(columns.map((c, i) => pad(c.get(r), widths[i], c.right)).join('  '));
  }
}

function readStdinSyncSafe() {
  return new Promise((resolve) => {
    if (process.stdin.isTTY) return resolve('');
    const chunks = [];
    process.stdin.on('data', (c) => chunks.push(c));
    process.stdin.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    process.stdin.on('error', (err) => {
      debugLog('stdin', err);
      resolve('');
    });
  });
}

function printHelp() {
  console.log(`Wiretok CLI v${VERSION} - Context, Token, Cache, Cost & SSE Forensics

Usage:
  wiretok <command> [options]

Commands:
  init           One-shot auto-detect local tools, initial sync & setup summary (--apply optional)
  status         Overview KPIs, costs, cache hit %, 5h burn rate & 3-segment context (--oneliner supported)
  today          Today's token usage and API list value
  accounts       Per-account tokens, cache %, API list value, subscription fee, multiplier, quotas
  models         Model pricing catalog ($/1M, $/req, credit multiplier) and usage
  requests       Request log with per-request cost, context %, TTFT, TPOT, tok/s
  sessions       Active & historical sessions + Swarm cost trees
  live           Active 3-segment context occupancy monitor with compaction risk ETA
  quota          List or upsert quota snapshots (--list | --set --account <id> ...)
  sync           Incremental read-only sync across all supported local harnesses (--full to reset cursors)
  pause          Pause automatic telemetry collection (persisted in SQLite meta)
  resume         Resume automatic telemetry collection
  dedup          Soft-merge duplicate/proxy-hop rows & clean wild speed/TTFT spikes (--dry-run)
  backfill-timing  Safe UPDATE-only timing, breakdown & response_id backfill (--dry-run, --source)
  doctor         Inspect plugins/config JSON for UTF-8 BOM, hook freshness & native binaries (--fix)
  backup         Create a safe timestamped snapshot under ~/.wiretok/backups/
  purge          Delete rows or truncate logs (--probes | --scope <name> --confirm)
  sync-models    Fetch live model prices (OpenRouter, LMSpeed, TokenPricing) & USD/TRY FX
  retag          Assign historical/unattributed requests to an account
  inspect-sse    Analyze raw SSE capture file (or '-' for stdin)
  probe          Live endpoint fingerprint probe (API key via --key-env <ENV>)
  tee-proxy      Start local transparent SSE tee proxy (default :${DEFAULT_TEE_PORT})
  integrate      Check or configure tool integration (claude|codex|opencode|9router|omniroute|tee-proxy)
  export         Export requests/summary as CSV or JSON
  web            Start HTTP + SSE dashboard server (default :${DEFAULT_WEB_PORT}, opt-in --lan [--lan-port ${DEFAULT_LAN_PORT}])

Common Flags:
  --json                 Output machine-readable JSON
  --era <live|all>       Filter by post-milestone live era or all history
  --from <ISO/date>      Filter start timestamp
  --to <ISO/date>        Filter end timestamp
  --account <id>         Filter or target account ID
  --model <id>           Filter or probe model ID
  --source <tool>        Filter by source tool
  --include-raw-hops     Include merged proxy-hop rows in totals/lists
  --include-probes       Include synthetic/probe rows in totals/lists
  -v, --version          Print CLI version (${VERSION})
`);
}

function buildFilterOpts(flags) {
  return {
    era: flags.era || 'live',
    from: flags.from,
    to: flags.to,
    accountId: flags.account || flags.accountId,
    modelId: flags.model || flags.modelId,
    sourceTool: flags.source || flags.sourceTool,
    workspace: flags.workspace,
    q: flags.q,
    status: flags.status,
    limit: flags.limit ? Number(flags.limit) : undefined,
    offset: flags.offset ? Number(flags.offset) : undefined,
    sort: flags.sort,
    dir: flags.dir,
    ...(flags['include-raw-hops'] ? { includeRawHops: true } : {}),
    ...(flags['include-probes'] ? { includeProbes: true } : {}),
  };
}

function upsertQuotasViaApi(db, items) {
  if (typeof dbApi.upsertQuotaSnapshots === 'function') {
    return dbApi.upsertQuotaSnapshots(db, items);
  }
  db.exec('BEGIN');
  try {
    for (const item of items) {
      dbApi.upsertQuotaSnapshot(db, item);
    }
    db.exec('COMMIT');
    return { upserted: items.length };
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }
}

function queryQuotaSnapshots(db, flags) {
  const clauses = [];
  const params = [];
  if (flags.source || flags.sourceTool) {
    clauses.push('source_tool = ?');
    params.push(String(flags.source || flags.sourceTool));
  }
  if (flags.account || flags.accountId) {
    clauses.push('account_id = ?');
    params.push(String(flags.account || flags.accountId));
  }
  if (flags.model || flags.modelId) {
    clauses.push('(model_id = ? OR tier_or_model = ?)');
    const m = String(flags.model || flags.modelId);
    params.push(m, m);
  }
  const whereSql = clauses.length ? `WHERE ${clauses.join(' AND ')}` : '';
  const limit = Math.min(100, Math.max(1, Number(flags.limit) || 50));
  params.push(limit);
  return db
    .prepare(
      `SELECT quota_id, captured_at, source_tool, account_id, provider, model_id, tier_or_model,
              window_key, tokens_used, token_limit, limit_requests, remaining_requests,
              limit_tokens, remaining_tokens, remaining_pct, used_percent,
              window_start, window_reset, reset_at, is_exhausted, status, updated_at
       FROM quota_snapshots
       ${whereSql}
       ORDER BY updated_at DESC, captured_at DESC
       LIMIT ?`
    )
    .all(...params);
}

function hasUtf8Bom(buf) {
  return Buffer.isBuffer(buf) && buf.length >= 3 && buf[0] === 0xef && buf[1] === 0xbb && buf[2] === 0xbf;
}

let atomicWriteSeq = 0;

function atomicWriteBufferNoBom(filePath, contentBuf, allowedRootDir) {
  const realRoot = fs.realpathSync(allowedRootDir);
  const realTarget = fs.realpathSync(filePath);
  if (realTarget !== realRoot && !realTarget.startsWith(realRoot + path.sep)) {
    throw new Error('Refused to modify file outside allowed directory');
  }
  atomicWriteSeq += 1;
  const tmpPath = `${realTarget}.tmp-${process.pid}-${Date.now()}-${atomicWriteSeq}`;
  const retryWait = new Int32Array(new SharedArrayBuffer(4));
  let renamed = false;
  try {
    fs.writeFileSync(tmpPath, contentBuf, { flag: 'wx' });
    for (let attempt = 0; attempt < 3; attempt += 1) {
      try {
        fs.renameSync(tmpPath, realTarget);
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
          fs.copyFileSync(tmpPath, realTarget);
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
        debugLog('doctor.tmpCleanup', unlinkErr);
      }
    }
  }
}

function collectPluginJsonFiles(baseDir, maxDepth = 4) {
  const out = [];
  if (!fs.existsSync(baseDir)) return out;
  let realBase;
  try {
    realBase = fs.realpathSync(baseDir);
  } catch (err) {
    debugLog('doctor.pluginRealpath', err);
    return out;
  }
  const walk = (dir, depth) => {
    if (depth < 0) return;
    let entries = [];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch (err) {
      debugLog('doctor.readdir', err);
      return;
    }
    for (const entry of entries) {
      const candidate = path.resolve(dir, entry.name);
      if (!candidate.startsWith(realBase + path.sep)) continue;
      if (entry.isDirectory()) {
        if (entry.name === 'node_modules' || entry.name === '.git') continue;
        walk(candidate, depth - 1);
      } else if (entry.isFile() && entry.name.toLowerCase().endsWith('.json')) {
        const rel = path.relative(ROOT_DIR, candidate).replace(/\\/g, '/');
        out.push({ label: rel, filePath: candidate, allowedRoot: realBase });
      }
    }
  };
  walk(realBase, maxDepth);
  out.sort((a, b) => a.label.localeCompare(b.label));
  return out;
}

function runDoctor({ fix = false } = {}) {
  const homeDir = os.homedir();
  const dataDir = process.env.WIRETOK_DATA_DIR
    ? path.resolve(process.env.WIRETOK_DATA_DIR)
    : DATA_DIR;
  const hookLogPath = process.env.WIRETOK_DATA_DIR
    ? path.join(dataDir, 'hook_events.jsonl')
    : HOOK_EVENTS_LOG;
  const pluginsJsonPath = path.join(homeDir, '.gemini', 'config', 'plugins.json');
  const compactPolicyPath = path.join(dataDir, 'compact-policy.json');

  const jsonTargets = [
    {
      label: '~/.gemini/config/plugins.json',
      filePath: pluginsJsonPath,
      allowedRoot: path.join(homeDir, '.gemini', 'config'),
      optional: true,
    },
    ...collectPluginJsonFiles(PLUGIN_DIR).map((f) => ({ ...f, optional: false })),
    {
      label: 'package.json',
      filePath: path.join(ROOT_DIR, 'package.json'),
      allowedRoot: ROOT_DIR,
      optional: false,
    },
    {
      label: '~/.wiretok/compact-policy.json',
      filePath: compactPolicyPath,
      allowedRoot: dataDir,
      optional: true,
    },
  ];

  const jsonChecks = [];
  const bomFiles = [];
  const fixedFiles = [];
  const invalidJsonFiles = [];

  for (const t of jsonTargets) {
    if (!fs.existsSync(t.filePath)) {
      jsonChecks.push({
        file: t.label,
        exists: false,
        optional: t.optional,
        hasBom: false,
        validJson: null,
        fixed: false,
        status: t.optional ? 'missing_optional' : 'missing',
      });
      continue;
    }
    let buf;
    try {
      buf = fs.readFileSync(t.filePath);
    } catch (err) {
      jsonChecks.push({
        file: t.label,
        exists: true,
        hasBom: false,
        validJson: false,
        fixed: false,
        status: 'error',
        error: err?.message || 'Read failed',
      });
      invalidJsonFiles.push(t.label);
      continue;
    }
    const bom = hasUtf8Bom(buf);
    const bodyBuf = bom ? buf.subarray(3) : buf;
    let validJson = true;
    let parseError = null;
    try {
      JSON.parse(bodyBuf.toString('utf8'));
    } catch (err) {
      validJson = false;
      parseError = err?.message || 'Invalid JSON';
    }
    let fixed = false;
    let fixError = null;
    if (bom && fix && validJson) {
      try {
        atomicWriteBufferNoBom(t.filePath, bodyBuf, t.allowedRoot);
        fixed = true;
        fixedFiles.push(t.label);
      } catch (err) {
        fixError = err?.message || 'Failed to rewrite without BOM';
      }
    }
    const stillHasBom = bom && !fixed;
    if (stillHasBom) bomFiles.push(t.label);
    if (!validJson) invalidJsonFiles.push(t.label);
    jsonChecks.push({
      file: t.label,
      exists: true,
      bytes: fixed ? bodyBuf.length : buf.length,
      hasBom: stillHasBom,
      hadBom: bom,
      validJson,
      fixed,
      status: !validJson ? 'invalid_json' : stillHasBom ? 'bom_detected' : fixed ? 'fixed' : 'ok',
      ...(parseError ? { error: parseError } : {}),
      ...(fixError ? { fixError } : {}),
    });
  }

  let hookLog = {
    file: '~/.wiretok/hook_events.jsonl',
    exists: false,
    bytes: 0,
    mtime: null,
    ageSec: null,
    fresh: false,
    hasBom: false,
    fixed: false,
    status: 'missing',
  };
  if (fs.existsSync(hookLogPath)) {
    let sawHookBom = false;
    try {
      const st = fs.statSync(hookLogPath);
      if (!st.isFile()) {
        throw new Error('hook_events.jsonl is not a regular file');
      }
      const fd = fs.openSync(hookLogPath, 'r');
      const head = Buffer.alloc(3);
      let bytesRead = 0;
      try {
        bytesRead = fs.readSync(fd, head, 0, 3, 0);
      } finally {
        fs.closeSync(fd);
      }
      const bom = bytesRead === 3 && hasUtf8Bom(head);
      sawHookBom = bom;
      let fixed = false;
      let finalSize = st.size;
      if (bom && fix) {
        const full = fs.readFileSync(hookLogPath);
        if (hasUtf8Bom(full)) {
          const stripped = full.subarray(3);
          atomicWriteBufferNoBom(hookLogPath, stripped, dataDir);
          fixed = true;
          finalSize = stripped.length;
          fixedFiles.push('~/.wiretok/hook_events.jsonl');
        } else {
          // Concurrent rotation/cleanup removed the BOM between head peek and full read.
          sawHookBom = false;
          finalSize = full.length;
        }
      }
      const stillBom = sawHookBom && !fixed;
      if (stillBom) bomFiles.push('~/.wiretok/hook_events.jsonl');
      const ageSec = Math.max(0, Math.round((Date.now() - st.mtimeMs) / 1000));
      const fresh = finalSize > 0 && ageSec <= 86400;
      hookLog = {
        file: '~/.wiretok/hook_events.jsonl',
        exists: true,
        bytes: finalSize,
        mtime: st.mtime.toISOString(),
        ageSec,
        fresh,
        hasBom: stillBom,
        hadBom: bom,
        fixed,
        status: stillBom ? 'bom_detected' : finalSize === 0 ? 'empty' : fresh ? 'fresh' : 'stale',
      };
    } catch (err) {
      if (sawHookBom && !bomFiles.includes('~/.wiretok/hook_events.jsonl')) {
        bomFiles.push('~/.wiretok/hook_events.jsonl');
      }
      hookLog = { ...hookLog, exists: true, hadBom: sawHookBom, hasBom: sawHookBom, status: 'error', error: err?.message || 'Stat failed' };
    }
  }

  const ext = process.platform === 'win32' ? '.exe' : '';
  const binaryChecks = [`wiretok-hook${ext}`, `wiretok-scan${ext}`].map((name) => {
    const p = path.join(ROOT_DIR, 'bin', name);
    try {
      const st = fs.statSync(p);
      return {
        name,
        file: `bin/${name}`,
        present: st.isFile(),
        bytes: st.isFile() ? st.size : 0,
        status: st.isFile() ? 'ok' : 'missing',
      };
    } catch {
      return { name, file: `bin/${name}`, present: false, bytes: 0, status: 'missing' };
    }
  });

  const missingRequiredJson = jsonChecks.filter((c) => !c.exists && !c.optional).map((c) => c.file);
  const warnings = [];
  if (bomFiles.length > 0) {
    warnings.push(`UTF-8 BOM detected in ${bomFiles.length} file(s): ${bomFiles.join(', ')} (run "wiretok doctor --fix")`);
  }
  if (invalidJsonFiles.length > 0) {
    warnings.push(`Invalid JSON in ${invalidJsonFiles.length} file(s): ${invalidJsonFiles.join(', ')}`);
  }
  if (missingRequiredJson.length > 0) {
    warnings.push(`Missing required JSON file(s): ${missingRequiredJson.join(', ')}`);
  }
  for (const b of binaryChecks) {
    if (!b.present) warnings.push(`Optional native binary missing: ${b.file}`);
  }
  if (!hookLog.exists) {
    warnings.push('Hook log ~/.wiretok/hook_events.jsonl not created yet');
  } else if (hookLog.status === 'stale') {
    warnings.push(`Hook log ~/.wiretok/hook_events.jsonl last updated ${Math.round((hookLog.ageSec || 0) / 3600)}h ago`);
  }

  if (hookLog.status === 'error') {
    warnings.push(`Hook log error: ${hookLog.error || 'unreadable'}`);
  }

  const ok = bomFiles.length === 0
    && invalidJsonFiles.length === 0
    && missingRequiredJson.length === 0
    && hookLog.status !== 'error';
  return {
    ok,
    version: VERSION,
    fixApplied: Boolean(fix),
    bomFiles,
    fixedFiles,
    invalidJsonFiles,
    missingRequiredJson,
    jsonChecks,
    hookLog,
    binaries: binaryChecks,
    warnings,
  };
}

async function main() {
  const { command, args, flags } = parseArgs(process.argv.slice(2));
  if (flags.version) {
    console.log(VERSION);
    return;
  }
  if (flags.help || command === 'help') {
    printHelp();
    return;
  }

  const jsonMode = Boolean(flags.json);
  if (command === 'doctor') {
    const report = runDoctor({ fix: Boolean(flags.fix) });
    if (jsonMode) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(`=== Wiretok v${VERSION} Doctor ${flags.fix ? '[FIX]' : '[CHECK]'} ===`);
      for (const c of report.jsonChecks) {
        const tag = c.status.toUpperCase();
        console.log(`  [${pad(tag, 16)}] ${c.file}${c.error ? ` (${c.error})` : ''}`);
      }
      const h = report.hookLog;
      const ageTxt = h.ageSec !== null ? `age=${h.ageSec}s bytes=${fmtNum(h.bytes)}` : 'not found';
      console.log(`  [${pad(h.status.toUpperCase(), 16)}] ${h.file} (${ageTxt})`);
      for (const b of report.binaries) {
        const sz = b.present ? `${fmtNum(b.bytes)} bytes` : 'missing (Node fallback)';
        console.log(`  [${pad(b.status.toUpperCase(), 16)}] ${b.file} (${sz})`);
      }
      if (report.fixedFiles.length > 0) {
        console.log(`Stripped UTF-8 BOM from ${report.fixedFiles.length} file(s): ${report.fixedFiles.join(', ')}`);
      }
      if (report.warnings.length > 0) {
        console.log('Warnings:');
        for (const w of report.warnings) console.log(`  - ${w}`);
      } else {
        console.log('All checks clean (UTF-8 NO-BOM verified).');
      }
    }
    if (!report.ok) process.exitCode = 1;
    return;
  }

  const db = dbApi.openDatabase(flags.db);
  if (dbApi.getSettings(db).privacyMask) {
    maskOutput(db, command);
    const changes = command === 'retag' || (command === 'quota' && flags.set);
    if (command === 'retag') flags.account ||= flags.accountId || args[0];
    Object.assign(flags, Object.fromEntries(Object.entries(flags).map(([name, value]) => {
      const isTarget = changes && typeof value === 'string' && ['account', 'accountId'].includes(name);
      return [name, isTarget ? accountToEdit(db, value, { masked: true }) : resolveShown(value, name)];
    })));
  }

  try {
    switch (command) {
      case 'init': {
        const settings = dbApi.getSettings(db);
        const syncRes = await runSyncAll(db, {
          milestoneAt: settings.milestoneAt,
          dryRun: Boolean(flags['dry-run']),
        });
        const integrations = await getIntegrationStatusLive();
        const appliedIntegrations = [];
        if (flags.apply) {
          for (const toolInfo of integrations) {
            if (toolInfo.apply_supported && toolInfo.detected && toolInfo.status === 'available') {
              const res = configureIntegration(toolInfo.tool, {
                apply: true,
                force: Boolean(flags.force),
              });
              appliedIntegrations.push(res);
            }
          }
        }
        const ov = dbApi.getOverview(db, { era: flags.era || 'all' });
        const docCheck = runDoctor({ fix: false });
        const doctorWarnings = docCheck.bomFiles.length > 0 || docCheck.invalidJsonFiles.length > 0
          ? docCheck.warnings.filter((w) => w.includes('BOM') || w.includes('Invalid JSON'))
          : [];
        const summary = {
          ok: true,
          version: VERSION,
          privacyMask: settings.privacyMask,
          milestoneAt: settings.milestoneAt,
          sync: {
            durationMs: syncRes.durationMs,
            syncedCounts: syncRes.syncedCounts,
            quotaRows: syncRes.quotaRows || 0,
            errors: syncRes.errors || [],
          },
          integrations: integrations.map((i) => ({
            tool: i.tool,
            label: i.label,
            detected: i.detected,
            configured: i.configured,
            status: i.status,
          })),
          appliedIntegrations,
          ...(doctorWarnings.length ? { doctorWarnings } : {}),
          kpis: ov.kpis,
        };
        if (jsonMode) {
          printJson(summary);
          break;
        }
        console.log(`=== Wiretok v${VERSION} Init ===`);
        console.log(`Privacy Mask:  ${settings.privacyMask ? 'ON (masked)' : 'OFF'}`);
        console.log(`Milestone:     ${settings.milestoneAt}`);
        console.log(`Synced (${syncRes.durationMs}ms):`);
        for (const [src, cnt] of Object.entries(syncRes.syncedCounts || {})) {
          console.log(`  ${pad(src, 16)} ${fmtNum(cnt)} new`);
        }
        console.log('Detected Tools:');
        for (const i of integrations) {
          console.log(`  ${pad(i.tool, 16)} detected=${i.detected ? 'yes' : 'no'} status=${i.status}`);
        }
        if (appliedIntegrations.length) {
          console.log(`Applied ${appliedIntegrations.length} integration(s).`);
        }
        for (const w of doctorWarnings) {
          console.error(`[warn] ${w}`);
        }
        console.log(`Next: run "wiretok web" (http://127.0.0.1:${DEFAULT_WEB_PORT}) or "wiretok web --lan" for mobile QR.`);
        break;
      }

      case 'status': {
        const era = flags.era || 'live';
        const ov = dbApi.getOverview(db, buildFilterOpts({ ...flags, era }));
        const fx = ov.fxUsdTry || DEFAULT_FX_USD_TRY;
        if (flags.oneliner) {
          const activeList = ov.activeSessions || ov.activeContextSessions || [];
          const active = activeList.find(
            (s) => (s.latest_context_tokens || s.peak_context_tokens || 0) > 0
          );
          const ctxPct = active?.utilization_pct != null ? `${active.utilization_pct.toFixed(0)}%` : '--';
          const k = ov.kpis;
          console.log(
            `Wiretok(${era}): ${fmtTok(k.totalTokens)} tok | ${fmtUsd(k.apiListCostUsd, fx, true)}${k.unpriced_requests ? ' (partial)' : ''} | Ctx ${ctxPct} | Cache ${k.cacheHitPct}%`
          );
          break;
        }
        if (jsonMode) {
          printJson({ version: VERSION, era, ...ov });
          break;
        }
        const k = ov.kpis;
        const pr = ov.perRequestStats;
        console.log(`=== Wiretok v${VERSION} Status [era=${era}] ===`);
        console.log(`Milestone:             ${ov.milestoneAt}`);
        console.log(`FX Rate (USD/TRY):     1 USD = ${fx} TRY`);
        console.log(`Requests:              ${fmtNum(k.totalRequests)}`);
        console.log(
          `Tokens:                ${fmtTok(k.totalTokens)} (in ${fmtTok(k.inputTokens)} | cache_read ${fmtTok(k.cacheReadTokens)} | cache_write ${fmtTok(k.cacheWriteTokens)} | out ${fmtTok(k.outputTokens)} | reason ${fmtTok(k.reasoningTokens)})`
        );
        console.log(`Cache Hit Ratio:       ${k.cacheHitPct}%`);
        if (k.unpriced_requests) console.log(`Missing list prices: ${k.unpriced_requests} requests`);
        console.log(`API Liste Ederi:       ${fmtUsd(k.apiListCostUsd, fx, true)}`);
        console.log(`Effective Paid:        ${fmtUsd(k.effectivePaidUsd, fx, true)} (sub ${fmtUsd(k.subscriptionFeesUsd)} + api ${fmtUsd(k.billedCostUsd)})`);
        console.log(`Liste Ederi Carpani:   ${k.listValueMultiplier !== null ? `${k.listValueMultiplier}x` : '—'}`);
        console.log(`Cache + RTK Savings:   ${fmtUsd(k.totalSavingsUsd, fx, true)}`);
        console.log(
          `Per-Request Cost:      avg ${fmtUsd(pr.avg)} | p50 ${fmtUsd(pr.p50)} | p95 ${fmtUsd(pr.p95)} | max ${fmtUsd(pr.max)}`
        );
        if (k.avgTtftMs !== null || k.avgTokPerSec !== null || k.p50TtftMs !== null || k.p50Tps !== null) {
          console.log(
            `Speed:                 p50 TTFT ${k.p50TtftMs ?? '-'} ms (p95 ${k.p95TtftMs ?? '-'} | avg ${k.avgTtftMs ?? '-'}) | p50 ${k.p50Tps ?? '-'} tok/s (p95 ${k.p95Tps ?? '-'} | measured ${k.measuredSpeedPct ?? 0}%)`
          );
        }
        if (ov.rolling5h) {
          console.log(
            `Rolling 5h Window:     ${fmtTok(ov.rolling5h.tokens)} tok (${fmtNum(ov.rolling5h.requests)} reqs, ${fmtUsd(ov.rolling5h.api_list_cost_usd)}, ${fmtTok(ov.rolling5h.burn_rate_tok_min)} tok/min)`
          );
        }
        console.log(
          `Collection:            ${ov.collectionPaused ? 'PAUSED' : 'ACTIVE'} | hide_probes=${ov.hideProbes ? 'on' : 'off'} | merge_hops=${ov.mergeProxyHops ? 'on' : 'off'}`
        );
        const liveList = ov.activeSessions || ov.activeContextSessions || [];
        if (liveList.length) {
          const top = liveList[0];
          if (!top.effective_context_window) {
            console.log(`Latest Active Context: ${top.source_tool} ${fmtTok(top.latest_context_tokens)} tokens (limit unknown)`);
            break;
          }
          const etaTxt =
            top.turns_until_compaction_eta !== null && top.turns_until_compaction_eta !== undefined
              ? ` | ETA ~${top.turns_until_compaction_eta} turns`
              : '';
          const compTxt = top.compaction_count > 0 ? ` | compactions=${top.compaction_count}` : '';
          console.log(
            `Latest Active Context: ${top.source_tool} ${fmtTok(top.latest_context_tokens)}/${fmtTok(top.effective_context_window ?? top.context_window)} (${top.utilization_pct}%, ${top.window_source || 'model_seed'}) [${top.warning_level}]`
          );
          console.log(
            `  3-Segment Breakdown: instr ${fmtTok(top.instructions_tokens)} (${top.instructions_pct ?? 0}%) | conv ${fmtTok(top.conversation_tokens)} (${top.conversation_pct ?? 0}%) | free ${fmtTok(top.free_tokens)} (${top.free_pct ?? 0}%)${etaTxt}${compTxt}`
          );
        }
        break;
      }

      case 'today': {
        const start = new Date();
        start.setHours(0, 0, 0, 0);
        const fromIso = start.toISOString();
        const ov = dbApi.getOverview(db, {
          ...buildFilterOpts({ ...flags, era: flags.era || 'all' }),
          from: fromIso,
        });
        if (jsonMode) {
          printJson({ version: VERSION, from: fromIso, ...ov });
          break;
        }
        const k = ov.kpis;
        const fx = ov.fxUsdTry || DEFAULT_FX_USD_TRY;
        console.log(`=== Wiretok Today (since ${fromIso}) ===`);
        console.log(`Requests:        ${fmtNum(k.totalRequests)}`);
        console.log(`Total Tokens:    ${fmtTok(k.totalTokens)} (Cache Hit ${k.cacheHitPct}%)`);
        if (k.unpriced_requests) console.log(`Missing list prices: ${k.unpriced_requests} requests`);
        console.log(`API Liste Ederi: ${fmtUsd(k.apiListCostUsd, fx, true)}`);
        console.log(`Cache Savings:   ${fmtUsd(k.totalSavingsUsd, fx, true)}`);
        console.log(`Avg $/Request:   ${fmtUsd(k.avgCostPerRequestUsd)}`);
        break;
      }

      case 'accounts': {
        const era = flags.era || 'live';
        const settings = dbApi.getSettings(db);
        const accounts = dbApi.listAccounts(db, buildFilterOpts({ ...flags, era }));
        if (jsonMode) {
          printJson({ era, fxUsdTry: settings.fxUsdTry, privacyMask: settings.privacyMask, accounts });
          break;
        }
        printTable(
          [
            { label: 'Account', get: (a) => a.email_or_label || a.account_id },
            { label: 'Tool', get: (a) => a.source_tool },
            { label: 'Plan', get: (a) => a.plan_type },
            { label: 'Reqs', right: true, get: (a) => fmtNum(a.requests) },
            { label: 'Tokens', right: true, get: (a) => fmtTok(a.total_tokens) },
            { label: 'Cache%', right: true, get: (a) => `${a.cache_hit_pct ?? 0}%` },
            { label: 'API List', right: true, get: (a) => fmtUsd(a.api_list_cost_usd) },
            { label: 'Fee', right: true, get: (a) => fmtUsd(a.subscription_fee_usd) },
            { label: 'Mult', right: true, get: (a) => (a.list_value_multiplier != null ? `${a.list_value_multiplier}x` : '—') },
            { label: 'Avg$/Req', right: true, get: (a) => fmtUsd(a.avg_cost_per_request_usd) },
          ],
          accounts
        );
        break;
      }

      case 'models': {
        const settings = dbApi.getSettings(db);
        const modelFilters = buildFilterOpts({ ...flags, era: flags.era || 'all' });
        let models = dbApi.listModels(db, modelFilters);
        if (flags.q) {
          const needle = String(flags.q).toLowerCase();
          models = models.filter((m) =>
            `${m.model_id} ${m.display_name} ${m.provider}`.toLowerCase().includes(needle)
          );
        }
        if (jsonMode) {
          printJson({ fxUsdTry: settings.fxUsdTry, models });
          break;
        }
        printTable(
          [
            { label: 'Model', get: (m) => m.model_id },
            { label: 'Provider', get: (m) => m.provider },
            { label: 'Ctx', right: true, get: (m) => fmtTok(m.context_window || null) },
            { label: 'In/1M', right: true, get: (m) => fmtRate(m.input_per_1m) },
            { label: 'Out/1M', right: true, get: (m) => fmtRate(m.output_per_1m) },
            { label: 'CR/1M', right: true, get: (m) => fmtRate(m.cache_read_per_1m) },
            { label: 'Reqs', right: true, get: (m) => fmtNum(m.requests) },
            { label: 'API List', right: true, get: fmtModelListCost },
            { label: 'Custom', get: (m) => (m.is_custom ? 'yes' : m.source) },
          ],
          models.slice(0, Number(flags.limit) || 60)
        );
        break;
      }

      case 'requests': {
        const filters = buildFilterOpts({ ...flags, era: flags.era || 'live', limit: flags.limit || 25 });
        const res = dbApi.listRequests(db, filters);
        if (jsonMode) {
          printJson(res);
          break;
        }
        printTable(
          [
            { label: 'Created (UTC)', get: (r) => String(r.created_at || '').slice(0, 19).replace('T', ' ') },
            { label: 'Tool', get: (r) => r.source_tool },
            { label: 'Model', get: (r) => r.model_id },
            { label: 'In', right: true, get: (r) => fmtTok(r.input_tokens) },
            { label: 'CR', right: true, get: (r) => fmtTok(r.cache_read_tokens) },
            { label: 'Out', right: true, get: (r) => fmtTok(r.output_tokens) },
            { label: 'Ctx%', right: true, get: (r) => r.context_pct == null ? '--' : `${r.context_pct}%` },
            { label: 'TTFT', right: true, get: (r) => (r.ttft_ms != null ? `${Math.round(r.ttft_ms)}ms` : '—') },
            { label: 'API List', right: true, get: (r) => fmtUsd(r.api_list_cost_usd) },
          ],
          res.items
        );
        console.log(`Showing ${res.items.length} of ${res.total} requests.`);
        break;
      }

      case 'sessions': {
        const filters = buildFilterOpts({ ...flags, era: flags.era || 'live', limit: flags.limit || 25 });
        const res = dbApi.listSessions(db, filters);
        const trees = dbApi.getSwarmTrees(db, filters);
        if (jsonMode) {
          printJson({ ...res, swarmTrees: trees });
          break;
        }
        printTable(
          [
            { label: 'Last Event', get: (s) => String(s.last_event_at || '').slice(0, 19).replace('T', ' ') },
            { label: 'Tool', get: (s) => s.source_tool },
            { label: 'Title', get: (s) => String(s.title || s.session_id).slice(0, 32) },
            { label: 'Reqs', right: true, get: (s) => fmtNum(s.total_requests) },
            { label: 'Ctx', right: true, get: (s) => `${fmtTok(s.latest_context_tokens)}/${fmtTok(s.context_window || null)}` },
            { label: 'Ctx%', right: true, get: (s) => s.utilization_pct == null ? '--' : `${s.utilization_pct}%` },
            { label: 'API List', right: true, get: (s) => fmtUsd(s.total_api_list_cost_usd) },
          ],
          res.items
        );
        break;
      }

      case 'live': {
        let active;
        let recent = [];
        if (typeof dbApi.getLiveContext === 'function') {
          const live = dbApi.getLiveContext(db, { era: 'all', limit: Number(flags.limit) || 20 });
          active = live.activeSessions || live.sessions || [];
          recent = live.recentSessions || [];
        } else {
          const res = dbApi.listSessions(db, { era: 'all', limit: Number(flags.limit) || 20 });
          active = res.items.filter(
            (s) =>
              Number(s.killed || 0) === 0 &&
              (s.latest_context_tokens || s.peak_context_tokens || 0) > 0
          );
        }
        if (jsonMode) {
          printJson({ sessions: active, activeSessions: active, recentSessions: recent, updatedAt: new Date().toISOString() });
          break;
        }
        printTable(
          [
            { label: 'Session', get: (s) => String(s.title || s.session_id).slice(0, 28) },
            { label: 'Tool', get: (s) => s.source_tool },
            { label: 'Model', get: (s) => s.model_id || s.primary_model_id || 'unknown' },
            { label: 'Occupancy', right: true, get: (s) => `${fmtTok(s.latest_context_tokens)}/${fmtTok(s.effective_context_window || null)}` },
            { label: 'Instr/Conv/Free', right: true, get: (s) => `${fmtTok(s.instructions_tokens)}/${fmtTok(s.conversation_tokens)}/${fmtTok(s.free_tokens)}` },
            { label: 'Ctx%', right: true, get: (s) => s.utilization_pct == null ? '--' : `${s.utilization_pct}%` },
            { label: 'ETA', right: true, get: (s) => (s.turns_until_compaction_eta != null ? `~${s.turns_until_compaction_eta}t` : '-') },
            { label: 'Cache%', right: true, get: (s) => `${s.cache_hit_pct}%` },
            { label: 'Alert', get: (s) => (s.warning_level === 'critical' ? 'CRITICAL (/compact)' : s.warning_level === 'warning' ? 'WARN (/compact)' : 'ok') },
          ],
          active
        );
        break;
      }

      case 'quota': {
        if (flags.set) {
          let items = [];
          if (flags['json-input'] || args[0] === '-') {
            const rawJson = flags['json-input'] || (await readStdinSyncSafe());
            let parsed;
            try {
              parsed = JSON.parse(stripUtf8Bom(rawJson));
            } catch (err) {
              throw new Error(`Invalid quota JSON: ${err?.message || err}`);
            }
            items = Array.isArray(parsed)
              ? parsed
              : Array.isArray(parsed?.quotas)
              ? parsed.quotas
              : [parsed];
          } else {
            const item = {
              source_tool: flags.source || flags.sourceTool || 'manual',
              account_id: flags.account || flags.accountId || 'unknown',
              provider: flags.provider || '',
              model_id: flags.model || flags.modelId || '',
              tier_or_model: flags.tier || flags.model || '',
              window_key: flags.window || 'default',
              status: flags.status || 'ok',
            };
            if (flags['quota-id']) item.quota_id = String(flags['quota-id']);
            if (flags.used !== undefined) item.tokens_used = Number(flags.used);
            if (flags.limit !== undefined) item.token_limit = Number(flags.limit);
            if (flags.remaining !== undefined) item.remaining_tokens = Number(flags.remaining);
            if (flags['remaining-pct'] !== undefined) item.remaining_pct = Number(flags['remaining-pct']);
            if (flags['used-pct'] !== undefined) item.used_percent = Number(flags['used-pct']);
            if (flags['reset-at']) item.reset_at = String(flags['reset-at']);
            items = [item];
          }
          const res = upsertQuotasViaApi(db, items);
          const upserted = res?.upserted ?? res?.count ?? items.length;
          if (jsonMode) {
            printJson({ ok: true, upserted });
          } else {
            console.log(`Upserted ${upserted} quota snapshot(s).`);
          }
          break;
        }

        const quotas = queryQuotaSnapshots(db, flags);
        if (jsonMode) {
          printJson({ quotas });
          break;
        }
        printTable(
          [
            { label: 'Tool', get: (q) => q.source_tool },
            { label: 'Account', get: (q) => q.account_id },
            { label: 'Model/Tier', get: (q) => q.tier_or_model || q.model_id || '—' },
            { label: 'Window', get: (q) => q.window_key || 'default' },
            { label: 'Remain%', right: true, get: (q) => (q.remaining_pct != null ? `${q.remaining_pct}%` : '—') },
            { label: 'Status', get: (q) => (q.is_exhausted ? 'EXHAUSTED' : q.status || 'ok') },
            { label: 'Reset', get: (q) => String(q.reset_at || q.window_reset || '—').slice(0, 19) },
          ],
          quotas
        );
        break;
      }

      case 'pause': {
        const updated = dbApi.updateSettings(db, { collection_paused: true });
        if (jsonMode) {
          console.log(JSON.stringify({ ok: true, collection_paused: updated.collection_paused }));
        } else {
          console.log('Wiretok collection paused (persisted in meta.collection_paused).');
        }
        break;
      }

      case 'resume': {
        const updated = dbApi.updateSettings(db, { collection_paused: false });
        if (jsonMode) {
          console.log(JSON.stringify({ ok: true, collection_paused: updated.collection_paused }));
        } else {
          console.log('Wiretok collection resumed (meta.collection_paused = 0).');
        }
        break;
      }

      case 'backup': {
        const settings = dbApi.getSettings(db);
        const backup = dbApi.createBackup(db, {
          dbPath: flags.db,
          label: typeof flags.label === 'string' ? flags.label : '',
          privacyMask: false,
        });
        if (jsonMode) {
          printJson({ ok: true, backup, privacyMask: settings.privacyMask });
        } else if (backup.skipped) {
          console.log(`Backup skipped: ${backup.reason}`);
        } else {
          console.log(`Backup created: ${backup.name} (${fmtNum(backup.bytes)} bytes) -> ${backup.path}`);
        }
        break;
      }

      case 'dedup': {
        const dryRun = Boolean(flags['dry-run']);
        const result = dbApi.runDedup(db, {
          dryRun,
          includeCrossSource: !flags['no-cross-source'],
          cleanWildSpeed: !flags['no-wild-speed'],
          dbPath: flags.db,
        });
        if (jsonMode) {
          printJson(result);
          break;
        }
        const tag = dryRun ? '[DRY-RUN]' : '[APPLIED]';
        console.log(`=== Wiretok Dedup ${tag} ===`);
        console.log(`OmniRoute dupes:    ${fmtNum(result.omniroute_dupes)}`);
        console.log(`OpenCode dupes:     ${fmtNum(result.opencode_dupes)}`);
        console.log(`SillyTavern dupes:  ${fmtNum(result.sillytavern_dupes)}`);
        console.log(`Cross-source hops:  ${fmtNum(result.cross_source_dupes)}`);
        console.log(`Probe rows found:   ${fmtNum(result.probe_rows)}${dryRun ? '' : ` (${fmtNum(result.probes_marked)} newly marked)`}`);
        console.log(`Wild speed rows:    ${fmtNum(result.wild_speed_rows)}`);
        console.log(`Wild TTFT rows:     ${fmtNum(result.wild_ttft_rows)}`);
        console.log(`Total merged:       ${fmtNum(result.total_merged)}`);
        if (!dryRun && result.backup?.name) {
          console.log(`Auto-backup:        ${result.backup.name} (${fmtNum(result.backup.bytes)} bytes)`);
        }
        break;
      }

      case 'backfill-timing': {
        const dryRun = Boolean(flags['dry-run']);
        const rawSrc = flags.source || flags.sources || flags.sourceTool;
        const sources =
          typeof rawSrc === 'string' && rawSrc.trim()
            ? rawSrc
                .split(',')
                .map((s) => s.trim().toLowerCase())
                .filter(Boolean)
            : undefined;
        const settings = dbApi.getSettings(db);
        const result = await dbApi.backfillTiming(db, {
          dryRun,
          sources,
          customPaths: settings.custom_paths,
          dbPath: flags.db,
          privacyMask: settings.privacyMask,
        });
        if (jsonMode) {
          printJson(result);
          break;
        }
        const tag = dryRun ? '[DRY-RUN]' : '[APPLIED]';
        console.log(`=== Wiretok Timing Backfill ${tag} (${result.durationMs}ms) ===`);
        console.log(`Scanned records:    ${fmtNum(result.scanned)}`);
        console.log(`Rows updated:       ${fmtNum(result.updated)}`);
        for (const [src, cnt] of Object.entries(result.bySource || {})) {
          console.log(`  ${pad(src, 16)} ${fmtNum(cnt)} updated`);
        }
        console.log(`TTFT outliers null: ${fmtNum(result.ttftOutliersCleaned)}`);
        console.log(`ST dupes merged:    ${fmtNum(result.sillytavernDupesMerged)}`);
        console.log(`Cross-src linked:   ${fmtNum(result.crossSourceLinked)}`);
        if (result.backupPath) {
          console.log(`Auto-backup:        ${maskWorkspacePath(result.backupPath)}`);
        }
        if (result.errors?.length) {
          console.error(`Warnings/Errors (${result.errors.length}):`);
          for (const e of result.errors) console.error(`  - ${e}`);
        }
        break;
      }

      case 'purge': {
        const scope = flags.probes ? 'probes' : String(flags.scope || '').trim();
        if (!scope) {
          throw new Error('purge requires --probes or --scope <probes|older_than|source|logs|cursors|all_requests> --confirm');
        }
        if (flags['dry-run']) {
          const stats = dbApi.getMaintenanceStats(db, { dbPath: flags.db });
          const preview = { ok: true, dryRun: true, scope, probe_rows: stats.probe_rows, total_rows: stats.total_rows, logs: stats.logs };
          if (jsonMode) printJson(preview);
          else console.log(`[DRY-RUN] scope=${scope} probe_rows=${stats.probe_rows} total_rows=${stats.total_rows}`);
          break;
        }
        const confirmed = Boolean(flags.confirm) || scope === 'probes';
        if (!confirmed) {
          throw new Error(`Destructive purge scope "${scope}" requires --confirm`);
        }
        const result = dbApi.runPurge(db, {
          scope,
          days: flags.days !== undefined ? Number(flags.days) : undefined,
          source_tool: flags.source || flags.sourceTool,
          confirm: true,
          dbPath: flags.db,
        });
        if (jsonMode) {
          printJson(result);
          break;
        }
        console.log(
          `Purged (${result.scope}): requests=${fmtNum(result.deleted_requests)} sessions=${fmtNum(result.deleted_sessions)} cursors=${fmtNum(result.deleted_cursors)}${result.truncated_logs?.length ? ` logs=[${result.truncated_logs.join(',')}]` : ''}`
        );
        if (result.backup?.name) {
          console.log(`Auto-backup: ${result.backup.name} (${fmtNum(result.backup.bytes)} bytes)`);
        }
        break;
      }

      case 'sync': {
        const isDryRun = Boolean(flags['dry-run']);
        if ((flags['reset-cursors'] || flags.full) && !isDryRun) {
          db.prepare('DELETE FROM sync_cursors').run();
        }
        const sources = flags.sources
          ? String(flags.sources).split(',').map((s) => s.trim()).filter(Boolean)
          : undefined;
        const settings = dbApi.getSettings(db);
        const result = await runSyncAll(db, {
          sources,
          disabledSources: sources ? [] : settings.disabled_sources,
          milestoneAt: settings.milestoneAt,
          customPaths: settings.custom_paths,
          useRustScanner: settings.use_rust_scanner,
          force: true,
          dryRun: isDryRun,
        });
        if (jsonMode) {
          printJson(result);
          break;
        }
        console.log(`Synced in ${result.durationMs}ms at ${result.syncedAt}:`);
        for (const [src, cnt] of Object.entries(result.syncedCounts || {})) {
          console.log(`  ${pad(src, 16)} ${fmtNum(cnt)} new`);
        }
        if (result.quotaRows) console.log(`  quota_snapshots: ${result.quotaRows}`);
        if (result.errors?.length) {
          console.error(`Warnings/Errors (${result.errors.length}):`);
          for (const e of result.errors) console.error(`  - ${e}`);
        }
        break;
      }

      case 'sync-models': {
        const [modelRes, fxRes] = await Promise.all([
          dbApi.syncLiveModels(db),
          dbApi.syncUsdTry(db, { force: true }),
        ]);
        if (jsonMode) {
          printJson({ ...modelRes, fx: fxRes });
          break;
        }
        console.log(
          `Models synced: ${modelRes.upsertedCount} updated (${modelRes.totalModels} total) | Sources: OR=${modelRes.sourcesReached.openrouter}, LMS=${modelRes.sourcesReached.lmspeed}, TP=${modelRes.sourcesReached.tokenpricing}`
        );
        console.log(`USD/TRY rate: ${fxRes.rate} (${fxRes.source})`);
        break;
      }

      case 'retag': {
        const accountId = flags.account || flags.accountId || args[0];
        if (!accountId) {
          throw new Error('Missing required --account <id>');
        }
        const scope = flags.scope || '';
        const retagOpts = {
          accountId,
          from: flags.from,
          to: flags.to,
          workspace: flags.workspace,
          sourceTool: flags.source || flags.sourceTool,
          era: flags.era,
        };
        if (scope === 'pre_milestone') retagOpts.era = 'pre_milestone';
        else if (scope === 'untagged') retagOpts.onlyUnattributed = true;
        else if (scope === 'all') {
          retagOpts.era = 'all';
          if (!retagOpts.from && !retagOpts.to && !retagOpts.workspace && !retagOpts.sourceTool) {
            retagOpts.from = '1970-01-01T00:00:00.000Z';
          }
        }
        const res = dbApi.retagLegacy(db, retagOpts);
        if (jsonMode) {
          printJson({ ...res, updatedCount: res.updatedRequests });
          break;
        }
        console.log(
          `Re-tagged ${res.updatedRequests} requests and ${res.updatedSessions} sessions to "${res.targetAccountId}".`
        );
        break;
      }

      case 'inspect-sse': {
        const fileTarget = args[0] || flags.file;
        let raw = '';
        if (!fileTarget || fileTarget === '-') {
          raw = await readStdinSyncSafe();
        } else {
          raw = stripUtf8Bom(fs.readFileSync(path.resolve(fileTarget), 'utf8'));
        }
        if (!raw.trim()) {
          throw new Error('Empty SSE input');
        }
        const mode = flags.mode || 'auto';
        const analysis = analyzeForensics(raw, {
          mode,
          endpointMode: mode !== 'auto' ? mode : undefined,
          claimedModel: flags['claimed-model'] || flags.model || '',
          privacy: true,
        });
        let savedId = null;
        if (flags.save) {
          const rec = toForensicRecord(analysis, {
            source_tool: 'cli-inspect',
            base_url: fileTarget && fileTarget !== '-' ? path.basename(fileTarget) : '',
            rawExcerpt: raw.slice(0, 4000),
          });
          const saved = dbApi.saveForensicCapture(db, rec);
          savedId = saved?.capture_id || rec.capture_id;
        }
        const compact = output.cover(compactAnalysis(analysis));
        if (jsonMode) {
          printJson({ ok: true, analysis: compact, savedId });
          break;
        }
        const p = compact.parsed || {};
        console.log(`=== SSE Forensics ===`);
        console.log(`Verdict:      ${compact.verdict} (${compact.authenticityScore}/100)`);
        console.log(`Mode:         ${compact.mode} | Response ID: ${p.id || '—'} (${p.idFormat || '—'})`);
        console.log(`Wire Model:   ${compact.wireModel || '—'}`);
        console.log(`Self-Report:  ${compact.selfReportVsWire?.selfReportedModels?.join(', ') || 'none'} (mismatch=${compact.selfReportVsWire?.mismatch})`);
        if (p.tokens) {
          console.log(
            `Tokens:       in=${p.tokens.input_tokens} out=${p.tokens.output_tokens} cache_read=${p.tokens.cache_read_tokens} cache_write=${p.tokens.cache_write_tokens} reason=${p.tokens.reasoning_tokens}`
          );
        }
        if (p.attribution) {
          console.log(
            `Attribution:  instructions=${p.attribution.instructions_input_tokens} items_in=${p.attribution.items_input_tokens} reconciles=${p.attribution.input_reconciles}`
          );
        }
        if (p.timing) {
          console.log(
            `Timing:       TTFT=${p.timing.ttftMs ?? '—'}ms TPOT=${p.timing.tpotMs ?? '—'}ms tok/s=${p.timing.tokPerSec ?? '—'}`
          );
        }
        break;
      }

      case 'probe': {
        const baseUrl = flags.url;
        const model = flags.model;
        const endpointMode = flags.mode || 'responses';
        if (!baseUrl || !model) {
          throw new Error('probe requires --url <base> and --model <model>');
        }
        const keyEnv = flags['key-env'];
        const apiKey = keyEnv ? process.env[keyEnv] || '' : '';
        const res = await probeEndpoint({
          baseUrl,
          apiKey,
          endpointMode,
          model,
          prompt: flags.prompt,
          timeoutMs: Number(flags.timeout) || 30000,
          privacy: true,
        });
        let savedId = null;
        if (res.forensics && !flags['no-save']) {
          const rec = toForensicRecord(res.forensics, {
            source_tool: 'cli-probe',
            base_url: res.url,
            headers: res.headers,
          });
          const saved = dbApi.saveForensicCapture(db, rec);
          savedId = saved?.capture_id || rec.capture_id;
        }
        const out = {
          ok: res.ok,
          status: res.status,
          url: res.url,
          headers: res.headers,
          capture: res.capture,
          analysis: res.forensics ? compactAnalysis(res.forensics) : null,
          savedId,
          error: res.error || null,
        };
        if (jsonMode) {
          printJson(out);
          if (!res.ok) process.exitCode = 1;
          break;
        }
        if (!res.ok) {
          console.error(`Probe failed (${res.status}): ${res.error}`);
          process.exitCode = 1;
          break;
        }
        console.log(
          `Probe OK (${res.status}) -> ${out.analysis.verdict} (${out.analysis.authenticityScore}/100) | wire=${out.analysis.wireModel} | TTFT=${out.analysis.timing?.ttftMs ?? '—'}ms`
        );
        break;
      }

      case 'tee-proxy': {
        const upstream = flags.upstream;
        if (!upstream) {
          throw new Error('tee-proxy requires --upstream <url>');
        }
        const port = Number(flags.port) || DEFAULT_TEE_PORT;
        dbApi.closeDatabase(db);
        const proxy = createTeeProxy({ port, upstreamBaseUrl: upstream, persist: true });
        await proxy.listen();
        console.error(`[wiretok] tee-proxy listening on ${proxy.url} -> ${upstream}`);
        await new Promise((resolve) => {
          const stop = async () => {
            await proxy.close();
            resolve();
          };
          process.once('SIGINT', stop);
          process.once('SIGTERM', stop);
          process.once('SIGHUP', stop);
        });
        return;
      }

      case 'integrate': {
        const rawTool = args[0] || flags.tool;
        if (!rawTool || rawTool === 'status') {
          const list = await getIntegrationStatusLive();
          if (jsonMode) {
            printJson({ integrations: list });
            break;
          }
          printTable(
            [
              { label: 'Tool', get: (i) => i.tool },
              { label: 'Status', get: (i) => i.status },
              { label: 'Detected', get: (i) => (i.detected ? 'yes' : 'no') },
              { label: 'Apply', get: (i) => (i.apply_supported ? 'yes' : 'passive') },
              { label: 'Note', get: (i) => String((i.notes && i.notes[0]) || '').slice(0, 60) },
            ],
            list
          );
          break;
        }
        const tool = rawTool === 'claude' ? 'claude-code' : rawTool;
        const result = configureIntegration(tool, {
          apply: Boolean(flags.apply),
          force: Boolean(flags.force),
        });
        if (jsonMode) {
          printJson(result);
          if (!result.ok) process.exitCode = 1;
          break;
        }
        console.log(`[${result.tool}] ${result.message}`);
        if (result.snippet) console.log(`\nSnippet:\n${result.snippet}`);
        if (!result.ok) process.exitCode = 1;
        break;
      }

      case 'export': {
        const format = String(flags.format || 'json').toLowerCase() === 'csv' ? 'csv' : 'json';
        const data = dbApi.exportData(db, buildFilterOpts({ ...flags, era: flags.era || 'all' }), format);
        if (flags.out) {
          fs.writeFileSync(path.resolve(flags.out), data, 'utf8');
          if (jsonMode) {
            console.log(JSON.stringify({ ok: true, format, out: path.resolve(flags.out) }));
          } else {
            console.error(`Exported ${format.toUpperCase()} to ${path.resolve(flags.out)}`);
          }
        } else {
          process.stdout.write(data + (data.endsWith('\n') ? '' : '\n'));
        }
        break;
      }

      case 'web': {
        dbApi.closeDatabase(db);
        const lanPort = flags['lan-port'] !== undefined ? Number(flags['lan-port']) : DEFAULT_LAN_PORT;
        const handle = await startServer({
          port: flags.port ? Number(flags.port) : DEFAULT_WEB_PORT,
          host: flags.host || '127.0.0.1',
          dbPath: flags.db,
          enableSyncLoop: !flags['no-sync'],
          lan: Boolean(flags.lan),
          lanPort,
        });
        await new Promise((resolve) => {
          const stop = async () => {
            await handle.close();
            resolve();
          };
          process.once('SIGINT', stop);
          process.once('SIGTERM', stop);
          process.once('SIGHUP', stop);
        });
        return;
      }

      default:
        console.error(`Unknown command: ${command}`);
        printHelp();
        process.exitCode = 1;
    }
  } finally {
    dbApi.closeDatabase(db, flags.db);
  }
}

main().catch((err) => {
  console.error(`wiretok error: ${err.message}`);
  process.exit(1);
});

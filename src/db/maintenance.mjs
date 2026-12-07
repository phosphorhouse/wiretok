/**
 * Wiretok — Safe SQLite Maintenance, Backups, Deduplication, Purge & Vacuum
 * All duplicate collapsing is soft-merged via `merged_into_id` (non-destructive).
 * All backup and log paths are canonicalized with `realpathSync` + `path.sep` (SEC-005).
 */
import fs from 'node:fs';
import path from 'node:path';
import {
  BACKUPS_DIR,
  DATA_DIR,
  MAX_SANE_TTFT_MS,
  PROXY_SOURCE_TOOLS,
  SPEED_CONFIDENCES,
  isWildSpeed,
  isWildTtft,
  maskWorkspacePath,
} from '../contracts.mjs';

const PROXY_SET = new Set(PROXY_SOURCE_TOOLS);
const SPEED_CONFIDENCE_SET = new Set(SPEED_CONFIDENCES);
const LEGACY_BAK_SUFFIXES = Object.freeze(['.bak-v0.2', '.bak-v0.3']);

function isLegacyProtectedBackup(nameOrPath) {
  const s = String(nameOrPath || '');
  return LEGACY_BAK_SUFFIXES.some((sfx) => s.endsWith(sfx));
}
const GENERIC_OMR_ACCOUNTS = new Set(['', 'unknown', 'omniroute', 'omniroute-default']);
const ALLOWED_LOG_FILES = Object.freeze([
  'hook_events.jsonl',
  'ingest_events.jsonl',
  'forensics_captures.jsonl',
]);
const ALLOWED_PURGE_SCOPES = new Set([
  'probes',
  'older_than',
  'source',
  'logs',
  'cursors',
  'all_requests',
]);
const OMR_PAIR_WINDOW_MS = 5000;
const CROSS_SOURCE_WINDOW_MS = 5000;
const PROBE_MODELS = new Set(['connection-test', 'model-sync', 'health-check', 'healthcheck']);

function extractNormalizedEmail(row) {
  const em = String(row?.account_email || '').trim().toLowerCase();
  if (em.includes('@')) return em;
  const id = String(row?.account_id || '').trim().toLowerCase();
  if (id.includes('@')) return id;
  return '';
}

function isPassthroughOrDefaultAccount(row) {
  const id = String(row?.account_id || '').trim().toLowerCase();
  const em = String(row?.account_email || '').trim().toLowerCase();
  if (em.includes('@') || id.includes('@')) return false;
  if (
    !id ||
    id === 'unknown' ||
    id === 'legacy_unattributed' ||
    id === 'omniroute' ||
    id === '9router' ||
    id === 'tee-proxy' ||
    id === 'antigravity-main' ||
    id.endsWith('-default')
  ) {
    return true;
  }
  if (/^(?:opencode|codex|claude-code|cursor|cherry-studio|copilot-cli|hermes|sillytavern):(?:omniroute|9router|tee-proxy|local|proxy)/i.test(id)) {
    return true;
  }
  return false;
}

function hasCompatibleCrossSourceIdentity(clientRow, proxyRow) {
  const cResp = String(clientRow.response_id || '').trim();
  const pResp = String(proxyRow.response_id || '').trim();
  if (cResp && pResp && cResp !== pResp) return false;

  const cEmail = extractNormalizedEmail(clientRow);
  const pEmail = extractNormalizedEmail(proxyRow);
  if (cEmail && pEmail && cEmail !== pEmail) return false;

  const cPass = isPassthroughOrDefaultAccount(clientRow);
  const pPass = isPassthroughOrDefaultAccount(proxyRow);
  if (!cPass && !pPass) {
    const cId = String(clientRow.account_id || '').trim().toLowerCase();
    const pId = String(proxyRow.account_id || '').trim().toLowerCase();
    const sameEmail = Boolean(cEmail && pEmail && cEmail === pEmail);
    if (cId !== pId && !sameEmail) return false;
  }

  // Never merge two rows with distinct positive billed costs unless linked by response_id
  const cBilled = Number(clientRow.billed_cost_usd || 0);
  const pBilled = Number(proxyRow.billed_cost_usd || 0);
  if (cBilled > 0 && pBilled > 0 && Math.abs(cBilled - pBilled) > 1e-6) {
    return false;
  }
  return true;
}

function isDetectedProbeRow(r) {
  if (Number(r.is_probe || 0) === 1) return true;
  if (r.source_tool === 'active-prober' || r.source_tool === 'cli-probe') return true;
  const ep = String(r.endpoint || '').toLowerCase();
  if (ep.includes('/api/providers/') || ep.includes('count_tokens') || ep.endsWith('/health')) {
    return true;
  }
  const mId = String(r.model_id || '').toLowerCase();
  const mRaw = String(r.model_raw || '').toLowerCase();
  if (PROBE_MODELS.has(mId) || PROBE_MODELS.has(mRaw)) return true;
  if (
    r.source_tool === 'omniroute' &&
    Number(r.input_tokens || 0) === 0 &&
    Number(r.output_tokens || 0) === 0 &&
    Number(r.cache_read_tokens || 0) === 0 &&
    Number(r.cache_write_tokens || 0) === 0 &&
    Number(r.reasoning_tokens || 0) === 0
  ) {
    return true;
  }
  return false;
}

function debugLog(context, err) {
  if (process.env.WIRETOK_DEBUG) {
    process.stderr.write(`[wiretok:maintenance:${context}] ${err?.message || err}\n`);
  }
}

function makeHttpError(statusCode, message) {
  const err = new Error(message);
  err.statusCode = statusCode;
  return err;
}

function formatBackupStamp(date = new Date()) {
  const pad2 = (n) => String(n).padStart(2, '0');
  return [
    date.getUTCFullYear(),
    pad2(date.getUTCMonth() + 1),
    pad2(date.getUTCDate()),
    '-',
    pad2(date.getUTCHours()),
    pad2(date.getUTCMinutes()),
    pad2(date.getUTCSeconds()),
    '-',
    String(date.getUTCMilliseconds()).padStart(3, '0'),
  ].join('');
}

function sanitizeLabel(label) {
  if (!label || typeof label !== 'string') return '';
  return label
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9._-]/g, '-')
    .replace(/-+/g, '-')
    .replace(/^[.-]+|[.-]+$/g, '')
    .slice(0, 24);
}

function safeFileSize(filePath) {
  if (!filePath || filePath === ':memory:') return 0;
  try {
    const st = fs.statSync(filePath);
    return st.isFile() ? st.size : 0;
  } catch (err) {
    debugLog('safeFileSize', err);
    return 0;
  }
}

/**
 * Resolve the live file path for SQLite `main` database (`':memory:'` if in-memory).
 * @param {import('node:sqlite').DatabaseSync} db
 * @param {string} [explicitPath]
 */
export function resolveDbFilePath(db, explicitPath) {
  if (explicitPath === ':memory:') return ':memory:';
  if (explicitPath && typeof explicitPath === 'string') return path.resolve(explicitPath);
  try {
    const rows = db.prepare('PRAGMA database_list').all();
    const main = rows.find((r) => r.name === 'main');
    if (main?.file) return path.resolve(main.file);
  } catch (err) {
    debugLog('resolveDbFilePath', err);
  }
  return ':memory:';
}

/**
 * Compute backups directory co-located beside `dbPath`.
 * @param {string} dbPath
 */
export function getBackupsDir(dbPath) {
  if (!dbPath || dbPath === ':memory:') return BACKUPS_DIR;
  return path.join(path.dirname(path.resolve(dbPath)), 'backups');
}

function resolveSafeChild(baseDir, childName) {
  const realBase = fs.realpathSync(baseDir);
  const candidate = path.resolve(realBase, childName);
  if (!candidate.startsWith(realBase + path.sep)) {
    throw makeHttpError(403, 'Refused path outside allowed maintenance directory');
  }
  return { realBase, candidate };
}

/**
 * Create a consistent snapshot backup under `<dbDir>/backups/wiretok-<ts>[-label].sqlite`.
 * Never overwrites or removes `*.bak-v0.2` files.
 * @param {import('node:sqlite').DatabaseSync} db
 * @param {{ dbPath?: string, label?: string, privacyMask?: boolean }} [opts]
 */
export function createBackup(db, opts = {}) {
  const dbPath = resolveDbFilePath(db, opts.dbPath);
  if (dbPath === ':memory:') {
    return { skipped: true, reason: 'in-memory database', name: null, path: null, bytes: 0, created_at: new Date().toISOString() };
  }

  const backupsDir = getBackupsDir(dbPath);
  fs.mkdirSync(backupsDir, { recursive: true });

  const cleanLabel = sanitizeLabel(opts.label);
  const baseName = cleanLabel
    ? `wiretok-${cleanLabel}-${formatBackupStamp()}.sqlite`
    : `wiretok-${formatBackupStamp()}.sqlite`;
  const { realBase, candidate } = resolveSafeChild(backupsDir, baseName);

  // Guard against overwriting an existing snapshot or legacy .bak-v0.2 / .bak-v0.3
  if (isLegacyProtectedBackup(candidate) || fs.existsSync(candidate)) {
    throw makeHttpError(409, 'Backup filename already exists; retry shortly');
  }

  let method = 'vacuum_into';
  try {
    db.prepare('VACUUM INTO ?').run(candidate);
  } catch (vacuumErr) {
    debugLog('createBackup.vacuumInto', vacuumErr);
    method = 'checkpoint_copy';
    try {
      db.exec('PRAGMA wal_checkpoint(PASSIVE)');
    } catch (ckptErr) {
      debugLog('createBackup.checkpoint', ckptErr);
    }
    const realSrc = fs.realpathSync(dbPath);
    fs.copyFileSync(realSrc, candidate);
  }

  const realCreated = fs.realpathSync(candidate);
  if (!realCreated.startsWith(realBase + path.sep)) {
    throw makeHttpError(403, 'Backup target resolved outside backups directory');
  }
  const st = fs.statSync(realCreated);
  const createdAt = st.mtime.toISOString();

  return {
    skipped: false,
    name: path.basename(realCreated),
    path: opts.privacyMask ? maskWorkspacePath(realCreated) : realCreated,
    bytes: st.size,
    method,
    created_at: createdAt,
  };
}

/**
 * List available `.sqlite` snapshots in `<dbDir>/backups/`, newest first (max 100).
 * @param {string} dbPath
 */
export function listBackups(dbPath) {
  if (!dbPath || dbPath === ':memory:') return [];
  const backupsDir = getBackupsDir(dbPath);
  if (!fs.existsSync(backupsDir)) return [];

  let realBase;
  try {
    realBase = fs.realpathSync(backupsDir);
  } catch (err) {
    debugLog('listBackups.realpath', err);
    return [];
  }

  let entries = [];
  try {
    entries = fs.readdirSync(realBase, { withFileTypes: true });
  } catch (err) {
    debugLog('listBackups.readdir', err);
    return [];
  }

  const out = [];
  for (const entry of entries) {
    if (!entry.name.endsWith('.sqlite') || isLegacyProtectedBackup(entry.name)) continue;
    try {
      const target = path.resolve(realBase, entry.name);
      const realTarget = fs.realpathSync(target);
      if (!realTarget.startsWith(realBase + path.sep)) continue;
      const st = fs.statSync(realTarget);
      if (!st.isFile()) continue;
      out.push({
        name: entry.name,
        bytes: st.size,
        created_at: st.mtime.toISOString(),
      });
    } catch (err) {
      debugLog('listBackups.stat', err);
    }
  }

  out.sort((a, b) => b.created_at.localeCompare(a.created_at) || b.name.localeCompare(a.name));
  return out.slice(0, 100);
}

/**
 * Create a single automatic pre-v0.3 backup if none exists yet in `backups/`.
 * Never touches `wiretok.sqlite.bak-v0.2`.
 * @param {import('node:sqlite').DatabaseSync} db
 * @param {string} [dbPath]
 */
export function ensurePreV03Backup(db, dbPath) {
  const resolved = resolveDbFilePath(db, dbPath);
  if (resolved === ':memory:') return null;
  const existing = listBackups(resolved);
  const found = existing.find((b) => b.name.startsWith('wiretok-pre-v0.3'));
  if (found) return { skipped: true, reason: 'already exists', ...found };
  return createBackup(db, { dbPath: resolved, label: 'pre-v0.3' });
}

/**
 * Create a single automatic pre-v0.4 backup if none exists yet in `backups/`.
 * Never touches `wiretok.sqlite.bak-v0.2` or `wiretok.sqlite.bak-v0.3`.
 * @param {import('node:sqlite').DatabaseSync} db
 * @param {string} [dbPath]
 */
export function ensurePreV04Backup(db, dbPath) {
  const resolved = resolveDbFilePath(db, dbPath);
  if (resolved === ':memory:') return null;
  const existing = listBackups(resolved);
  const found = existing.find((b) => b.name.startsWith('wiretok-pre-v0.4'));
  if (found) return { skipped: true, reason: 'already exists', ...found };
  return createBackup(db, { dbPath: resolved, label: 'pre-v0.4' });
}

function makeSillyTavernDupeKey(row) {
  if (!row || row.source_tool !== 'sillytavern') return null;
  const outTok = Number(row.output_tokens || 0);
  const latMs = Number(row.latency_ms || 0);
  if (!(outTok > 0) || !(latMs > 0)) return null;
  const sec = String(row.created_at || '').slice(0, 19);
  if (!sec) return null;
  return `${sec}|${row.model_id || 'unknown'}|${outTok}|${latMs}`;
}

/**
 * Find exact unmerged SillyTavern branched-chat duplicates (keeps earliest `id`).
 * @param {import('node:sqlite').DatabaseSync} db
 * @returns {Array<{ loserId: number, winnerId: number, loser: object, winner: object, kind: 'sillytavern' }>}
 */
export function findSillyTavernDupes(db) {
  const rows = db
    .prepare(
      `SELECT id, created_at, source_tool, model_id, output_tokens, latency_ms,
              ttft_ms, billed_cost_usd, provider_cost_usd, reported_cost_usd, combo_name
       FROM requests
       WHERE source_tool = 'sillytavern'
         AND merged_into_id IS NULL
         AND output_tokens > 0
         AND latency_ms > 0
       ORDER BY id ASC
       LIMIT 500000`
    )
    .all();

  const seen = new Map();
  const dupes = [];
  for (const r of rows) {
    const key = makeSillyTavernDupeKey(r);
    if (!key) continue;
    const winner = seen.get(key);
    if (!winner) {
      seen.set(key, r);
    } else {
      dupes.push({ loserId: r.id, winnerId: winner.id, loser: r, winner, kind: 'sillytavern' });
    }
  }
  return dupes;
}

function toEpochMs(iso) {
  if (!iso) return 0;
  const ms = Date.parse(String(iso));
  return Number.isFinite(ms) ? ms : 0;
}

function rowRichness(r) {
  let score = 0;
  if (r.dedup_key && r.dedup_key.startsWith('omr:cl:')) score += 4;
  if (r.combo_name) score += 2;
  if (r.session_id) score += 2;
  if (r.ttft_ms != null) score += 2;
  if (r.provider_cost_usd != null) score += 2;
  if (r.tok_per_sec != null && !isWildSpeed(r.tok_per_sec, r.latency_ms, (r.output_tokens || 0) + (r.reasoning_tokens || 0))) {
    score += 1;
  }
  return score;
}

/**
 * O(N) bucketed duplicate, proxy-hop, probe, and wild-speed detector.
 * Operates exclusively on rows with `merged_into_id IS NULL`.
 * @param {import('node:sqlite').DatabaseSync} db
 * @param {{ includeCrossSource?: boolean, cleanWildSpeed?: boolean }} [opts]
 */
export function analyzeDuplicatesAndAnomalies(db, opts = {}) {
  const includeCrossSource = opts.includeCrossSource !== false;
  const cleanWildSpeed = opts.cleanWildSpeed !== false;
  const cleanWildTtft = opts.cleanWildTtft !== false;

  const rows = db
    .prepare(
      `SELECT
         id, dedup_key, dedup_sig, response_id, created_at, source_tool, account_id, account_email, session_id,
         model_id, model_raw, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens,
         reasoning_tokens, ttft_ms, tpot_ms, latency_ms, tok_per_sec,
         billed_cost_usd, provider_cost_usd, reported_cost_usd, combo_name, is_probe, endpoint
       FROM requests
       WHERE merged_into_id IS NULL
       ORDER BY id ASC
       LIMIT 500000`
    )
    .all();

  const mergedIds = new Set();
  const merges = [];
  let omnirouteDupes = 0;
  let opencodeDupes = 0;
  let sillytavernDupes = 0;
  let sameSourceSigDupes = 0;
  let crossSourceDupes = 0;
  let probeRows = 0;
  const markProbeIds = [];
  const wildSpeedIds = [];
  const wildTtftIds = [];

  const omrRows = [];
  const ocGroups = new Map();
  const stGroups = new Map();
  const sigGroups = new Map();

  for (const r of rows) {
    const genTokens = Number(r.output_tokens || 0) + Number(r.reasoning_tokens || 0);
    if (Number(r.is_probe || 0) === 1) {
      probeRows += 1;
    } else if (isDetectedProbeRow(r)) {
      probeRows += 1;
      markProbeIds.push(r.id);
    }
    if (cleanWildSpeed && r.tok_per_sec !== null && r.tok_per_sec !== undefined) {
      if (isWildSpeed(r.tok_per_sec, r.latency_ms, genTokens)) {
        wildSpeedIds.push(r.id);
      }
    }
    if (cleanWildTtft && r.ttft_ms !== null && r.ttft_ms !== undefined) {
      if (isWildTtft(r.ttft_ms, r.latency_ms)) {
        wildTtftIds.push(r.id);
      }
    }

    if (r.dedup_sig) {
      const sk = `${r.source_tool}|${r.dedup_sig}`;
      const existingWinner = sigGroups.get(sk);
      if (existingWinner) {
        mergedIds.add(r.id);
        const isSt = r.source_tool === 'sillytavern';
        merges.push({
          loserId: r.id,
          winnerId: existingWinner.id,
          loser: r,
          winner: existingWinner,
          kind: isSt ? 'sillytavern' : 'sig',
        });
        if (isSt) sillytavernDupes += 1;
        else sameSourceSigDupes += 1;
        continue;
      }
      sigGroups.set(sk, r);
    }

    if (r.source_tool === 'omniroute') {
      omrRows.push(r);
    } else if (r.source_tool === 'sillytavern') {
      const stKey = makeSillyTavernDupeKey(r);
      if (stKey) {
        const existing = stGroups.get(stKey);
        if (!existing) {
          stGroups.set(stKey, r);
        } else {
          mergedIds.add(r.id);
          merges.push({ loserId: r.id, winnerId: existing.id, loser: r, winner: existing, kind: 'sillytavern' });
          sillytavernDupes += 1;
        }
      }
    } else if (r.source_tool === 'opencode') {
      const key = `${r.created_at}|${r.model_id}|${r.input_tokens}|${r.output_tokens}|${r.cache_read_tokens}|${r.cache_write_tokens}|${r.reasoning_tokens}`;
      const existing = ocGroups.get(key);
      if (!existing) {
        ocGroups.set(key, r);
      } else {
        // Keep earliest row unless challenger has timing and winner lacks it
        const pickChallenger =
          existing.ttft_ms == null && existing.tok_per_sec == null && (r.ttft_ms != null || r.tok_per_sec != null);
        if (pickChallenger) {
          ocGroups.set(key, r);
          mergedIds.add(existing.id);
          merges.push({ loserId: existing.id, winnerId: r.id, loser: existing, winner: r, kind: 'opencode' });
        } else {
          mergedIds.add(r.id);
          merges.push({ loserId: r.id, winnerId: existing.id, loser: r, winner: existing, kind: 'opencode' });
        }
        opencodeDupes += 1;
      }
    }
  }

  // A. OmniRoute same-source dedup: exact-ms same-prefix, then 1-to-1 omr:uh <-> omr:cl within 5000ms
  const omrExactSeen = new Map();
  const omrUh = [];
  const omrClBuckets = new Map();

  for (const r of omrRows) {
    const dk = String(r.dedup_key || '');
    const prefix = dk.startsWith('omr:uh:') ? 'uh' : dk.startsWith('omr:cl:') ? 'cl' : 'other';
    const exactKey = `${prefix}|${r.created_at}|${r.account_id}|${r.model_id}|${r.input_tokens}|${r.output_tokens}|${r.cache_read_tokens}`;
    const prev = omrExactSeen.get(exactKey);
    if (prev) {
      mergedIds.add(r.id);
      merges.push({ loserId: r.id, winnerId: prev.id, loser: r, winner: prev, kind: 'omniroute' });
      omnirouteDupes += 1;
      continue;
    }
    omrExactSeen.set(exactKey, r);

    const entry = { row: r, ms: toEpochMs(r.created_at) };
    if (prefix === 'uh') {
      omrUh.push(entry);
    } else if (prefix === 'cl') {
      const bk = `${r.model_id}|${r.input_tokens}|${r.output_tokens}|${r.cache_read_tokens}`;
      let list = omrClBuckets.get(bk);
      if (!list) {
        list = [];
        omrClBuckets.set(bk, list);
      }
      list.push(entry);
    }
  }

  const omrCandidatePairs = [];
  for (const u of omrUh) {
    const r = u.row;
    const bk = `${r.model_id}|${r.input_tokens}|${r.output_tokens}|${r.cache_read_tokens}`;
    const cands = omrClBuckets.get(bk);
    if (!cands || cands.length === 0) continue;

    for (const c of cands) {
      const dt = Math.abs(c.ms - u.ms);
      if (dt > OMR_PAIR_WINDOW_MS) continue;
      const accMatch =
        c.row.account_id === r.account_id ||
        GENERIC_OMR_ACCOUNTS.has(c.row.account_id) ||
        GENERIC_OMR_ACCOUNTS.has(r.account_id);
      if (!accMatch) continue;
      omrCandidatePairs.push({ u: r, c: c.row, dt });
    }
  }
  omrCandidatePairs.sort((a, b) => a.dt - b.dt || a.u.id - b.u.id || a.c.id - b.c.id);

  const matchedUhIds = new Set();
  const matchedClIds = new Set();
  for (const pair of omrCandidatePairs) {
    if (matchedUhIds.has(pair.u.id) || matchedClIds.has(pair.c.id)) continue;
    matchedUhIds.add(pair.u.id);
    matchedClIds.add(pair.c.id);
    const winner = rowRichness(pair.c) >= rowRichness(pair.u) ? pair.c : pair.u;
    const loser = winner.id === pair.c.id ? pair.u : pair.c;
    mergedIds.add(loser.id);
    merges.push({ loserId: loser.id, winnerId: winner.id, loser, winner, kind: 'omniroute' });
    omnirouteDupes += 1;
  }

  // D. Cross-source proxy hop collapsing: merge proxy rows (omniroute/9router/tee-proxy) into client rows
  if (includeCrossSource) {
    const proxyByResponseId = new Map();
    const proxyBySig = new Map();
    const proxyBuckets = new Map();
    const clientRows = [];

    for (const r of rows) {
      if (mergedIds.has(r.id)) continue;
      const ms = toEpochMs(r.created_at);
      if (PROXY_SET.has(r.source_tool)) {
        const entry = { row: r, ms };
        const respId = typeof r.response_id === 'string' ? r.response_id.trim() : '';
        if (respId) {
          let list = proxyByResponseId.get(respId);
          if (!list) {
            list = [];
            proxyByResponseId.set(respId, list);
          }
          list.push(entry);
        }
        if (r.dedup_sig) {
          let list = proxyBySig.get(r.dedup_sig);
          if (!list) {
            list = [];
            proxyBySig.set(r.dedup_sig, list);
          }
          list.push(entry);
        }
        const outTok = Number(r.output_tokens || 0);
        const totalGen = outTok + Number(r.reasoning_tokens || 0);
        if (outTok > 0 && ms > 0) {
          const bucket = Math.floor(ms / CROSS_SOURCE_WINDOW_MS);
          const outKeys = totalGen !== outTok && totalGen > 0 ? [outTok, totalGen] : [outTok];
          for (const ok of outKeys) {
            if (ok <= 0) continue;
            for (const b of [bucket - 1, bucket, bucket + 1]) {
              const key = `${b}|${r.model_id}|${ok}`;
              let list = proxyBuckets.get(key);
              if (!list) {
                list = [];
                proxyBuckets.set(key, list);
              }
              list.push(entry);
            }
          }
        }
      } else {
        clientRows.push({ row: r, ms });
      }
    }

    // Collect candidate cross-source edges; require matching response_id OR compatible identity + exact token parity within <= 5000ms.
    const crossCandidates = [];
    for (const c of clientRows) {
      const cr = c.row;
      const seenProxyForClient = new Set();

      const cRespId = typeof cr.response_id === 'string' ? cr.response_id.trim() : '';
      if (cRespId) {
        const respCands = proxyByResponseId.get(cRespId) || [];
        for (const p of respCands) {
          if (seenProxyForClient.has(p.row.id)) continue;
          seenProxyForClient.add(p.row.id);
          crossCandidates.push({
            client: cr,
            proxy: p.row,
            priority: 0,
            dt: Math.abs(p.ms - c.ms),
            inDiff: 0,
          });
        }
      }

      if (cr.dedup_sig) {
        const sigCands = proxyBySig.get(cr.dedup_sig) || [];
        for (const p of sigCands) {
          if (seenProxyForClient.has(p.row.id)) continue;
          if (!hasCompatibleCrossSourceIdentity(cr, p.row)) continue;
          seenProxyForClient.add(p.row.id);
          crossCandidates.push({
            client: cr,
            proxy: p.row,
            priority: 1,
            dt: Math.abs(p.ms - c.ms),
            inDiff: 0,
          });
        }
      }

      const cOut = Number(cr.output_tokens || 0);
      const cGen = cOut + Number(cr.reasoning_tokens || 0);
      if (cOut > 0 && c.ms > 0) {
        const bucket = Math.floor(c.ms / CROSS_SOURCE_WINDOW_MS);
        const outKeys = cGen !== cOut && cGen > 0 ? [cOut, cGen] : [cOut];
        const clientIn = Number(cr.input_tokens || 0);
        const clientTotalIn = clientIn + Number(cr.cache_read_tokens || 0);
        for (const ok of outKeys) {
          if (ok <= 0) continue;
          const hit = proxyBuckets.get(`${bucket}|${cr.model_id}|${ok}`);
          if (!hit) continue;
          for (const p of hit) {
            if (seenProxyForClient.has(p.row.id)) continue;
            const dt = Math.abs(p.ms - c.ms);
            if (dt > CROSS_SOURCE_WINDOW_MS) continue;
            const pr = p.row;
            if (!hasCompatibleCrossSourceIdentity(cr, pr)) continue;
            const proxyIn = Number(pr.input_tokens || 0);
            const proxyTotalIn = proxyIn + Number(pr.cache_read_tokens || 0);
            const exactInputParity =
              proxyIn === clientIn ||
              proxyTotalIn === clientTotalIn ||
              proxyIn === clientTotalIn ||
              proxyTotalIn === clientIn;
            if (!exactInputParity) continue;
            seenProxyForClient.add(pr.id);
            crossCandidates.push({ client: cr, proxy: pr, priority: 2, dt, inDiff: 0 });
          }
        }
      }
    }

    crossCandidates.sort(
      (a, b) =>
        a.priority - b.priority ||
        a.dt - b.dt ||
        a.inDiff - b.inDiff ||
        a.client.id - b.client.id ||
        a.proxy.id - b.proxy.id
    );

    const existingProxyParents = new Set(
      db
        .prepare(
          `SELECT DISTINCT merged_into_id
           FROM requests
           WHERE merged_into_id IS NOT NULL
             AND source_tool IN ('omniroute', '9router', 'tee-proxy')`
        )
        .all()
        .map((row) => row.merged_into_id)
    );

    const matchedClientIds = new Set(existingProxyParents);
    const matchedProxyIds = new Set();
    for (const edge of crossCandidates) {
      if (matchedClientIds.has(edge.client.id) || matchedProxyIds.has(edge.proxy.id)) continue;
      matchedClientIds.add(edge.client.id);
      matchedProxyIds.add(edge.proxy.id);
      mergedIds.add(edge.proxy.id);
      merges.push({
        loserId: edge.proxy.id,
        winnerId: edge.client.id,
        loser: edge.proxy,
        winner: edge.client,
        kind: 'cross_source',
      });
      crossSourceDupes += 1;
    }
  }

  return {
    counts: {
      omniroute_dupes: omnirouteDupes,
      opencode_dupes: opencodeDupes,
      sillytavern_dupes: sillytavernDupes,
      same_source_sig_dupes: sameSourceSigDupes,
      cross_source_dupes: crossSourceDupes,
      probe_rows: probeRows,
      unmarked_probe_rows: markProbeIds.length,
      wild_speed_rows: wildSpeedIds.length,
      wild_ttft_rows: wildTtftIds.length,
    },
    merges,
    markProbeIds,
    wildSpeedIds,
    wildTtftIds,
  };
}

/**
 * Recompute session aggregate totals from canonical non-probe requests.
 * Runs inside the caller's transaction if `inTransaction` is true.
 * @param {import('node:sqlite').DatabaseSync} db
 * @param {{ inTransaction?: boolean }} [opts]
 */
export function recomputeSessionTotals(db, opts = {}) {
  const execWork = () => {
    const aggRows = db
      .prepare(
        `SELECT
           session_id,
           COUNT(*) AS total_requests,
           COALESCE(SUM(input_tokens), 0) AS total_input_tokens,
           COALESCE(SUM(output_tokens), 0) AS total_output_tokens,
           COALESCE(SUM(cache_read_tokens), 0) AS total_cache_read_tokens,
           COALESCE(SUM(cache_write_tokens), 0) AS total_cache_write_tokens,
           COALESCE(SUM(reasoning_tokens), 0) AS total_reasoning_tokens,
           ROUND(COALESCE(SUM(api_list_cost_usd), 0), 8) AS total_api_list_cost_usd,
           ROUND(COALESCE(SUM(billed_cost_usd), 0), 8) AS total_billed_cost_usd,
           ROUND(COALESCE(SUM(cache_savings_usd), 0), 8) AS total_cache_savings_usd
         FROM requests
         WHERE session_id IS NOT NULL
           AND merged_into_id IS NULL
           AND COALESCE(is_probe, 0) = 0
         GROUP BY session_id`
      )
      .all();

    db.prepare(
      `UPDATE sessions
       SET total_requests = 0,
           total_input_tokens = 0,
           total_output_tokens = 0,
           total_cache_read_tokens = 0,
           total_cache_write_tokens = 0,
           total_reasoning_tokens = 0,
           total_api_list_cost_usd = 0,
           total_billed_cost_usd = 0,
           total_cache_savings_usd = 0`
    ).run();

    const updStmt = db.prepare(
      `UPDATE sessions
       SET total_requests = ?,
           total_input_tokens = ?,
           total_output_tokens = ?,
           total_cache_read_tokens = ?,
           total_cache_write_tokens = ?,
           total_reasoning_tokens = ?,
           total_api_list_cost_usd = ?,
           total_billed_cost_usd = ?,
           total_cache_savings_usd = ?
       WHERE session_id = ?`
    );

    let updated = 0;
    for (const a of aggRows) {
      const res = updStmt.run(
        a.total_requests,
        a.total_input_tokens,
        a.total_output_tokens,
        a.total_cache_read_tokens,
        a.total_cache_write_tokens,
        a.total_reasoning_tokens,
        a.total_api_list_cost_usd,
        a.total_billed_cost_usd,
        a.total_cache_savings_usd,
        a.session_id
      );
      if (res.changes > 0) updated += 1;
    }
    return updated;
  };

  if (opts.inTransaction) return execWork();
  db.exec('BEGIN');
  try {
    const count = execWork();
    db.exec('COMMIT');
    return count;
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }
}

/**
 * Run deduplication & wild-speed cleanup (dry-run by default).
 * Automatically creates a backup snapshot before mutating when `dryRun === false`.
 * @param {import('node:sqlite').DatabaseSync} db
 * @param {{
 *   dryRun?: boolean,
 *   includeCrossSource?: boolean,
 *   cleanWildSpeed?: boolean,
 *   skipBackup?: boolean,
 *   backupLabel?: string,
 *   dbPath?: string,
 *   privacyMask?: boolean,
 * }} [opts]
 */
export function runDedup(db, opts = {}) {
  const dryRun = opts.dryRun !== false;
  const includeCrossSource = opts.includeCrossSource !== false;
  const cleanWildSpeed = opts.cleanWildSpeed !== false;
  const cleanWildTtft = opts.cleanWildTtft !== false;

  const { counts, merges, markProbeIds, wildSpeedIds, wildTtftIds } = analyzeDuplicatesAndAnomalies(db, {
    includeCrossSource,
    cleanWildSpeed,
    cleanWildTtft,
  });

  if (dryRun) {
    return {
      ok: true,
      dryRun: true,
      backup: null,
      ...counts,
      total_merged: merges.length,
      probes_marked: 0,
      sessions_recomputed: 0,
    };
  }

  let backup = null;
  if (
    !opts.skipBackup &&
    (merges.length > 0 || markProbeIds.length > 0 || wildSpeedIds.length > 0 || wildTtftIds.length > 0)
  ) {
    backup = createBackup(db, {
      dbPath: opts.dbPath,
      label: opts.backupLabel || 'pre-dedup',
      privacyMask: opts.privacyMask,
    });
  }

  let totalMerged = 0;
  let probesMarked = 0;
  let wildCleaned = 0;
  let wildTtftCleaned = 0;
  let sessionsRecomputed = 0;

  if (merges.length > 0 || markProbeIds.length > 0 || wildSpeedIds.length > 0 || wildTtftIds.length > 0) {
    const mergeStmt = db.prepare(
      `UPDATE requests SET merged_into_id = ? WHERE id = ? AND merged_into_id IS NULL`
    );
    const enrichWinnerStmt = db.prepare(
      `UPDATE requests
       SET ttft_ms = COALESCE(ttft_ms, ?),
           billed_cost_usd = CASE
             WHEN COALESCE(billed_cost_usd, 0) > 0 THEN billed_cost_usd
             WHEN ? > 0 THEN ?
             ELSE billed_cost_usd
           END,
           provider_cost_usd = CASE
             WHEN provider_cost_usd IS NOT NULL AND provider_cost_usd > 0 THEN provider_cost_usd
             WHEN ? IS NOT NULL AND ? > 0 THEN ?
             ELSE COALESCE(provider_cost_usd, ?)
           END,
           reported_cost_usd = CASE
             WHEN reported_cost_usd IS NOT NULL AND reported_cost_usd > 0 THEN reported_cost_usd
             WHEN ? IS NOT NULL AND ? > 0 THEN ?
             ELSE COALESCE(reported_cost_usd, ?)
           END,
           combo_name = CASE WHEN combo_name = '' AND ? != '' THEN ? ELSE combo_name END
       WHERE id = ?`
    );
    const markProbeStmt = db.prepare(
      `UPDATE requests SET is_probe = 1 WHERE id = ? AND COALESCE(is_probe, 0) = 0`
    );
    const clearSpeedStmt = db.prepare(
      `UPDATE requests
       SET tok_per_sec = NULL,
           tpot_ms = NULL,
           speed_confidence = 'unavailable'
       WHERE id = ?`
    );
    const clearTtftStmt = db.prepare(
      `UPDATE requests SET ttft_ms = NULL WHERE id = ? AND ttft_ms IS NOT NULL`
    );

    db.exec('BEGIN');
    try {
      for (const m of merges) {
        const res = mergeStmt.run(m.winnerId, m.loserId);
        if (res.changes > 0) {
          totalMerged += 1;
          const l = m.loser;
          const safeHopTtft =
            l?.ttft_ms != null && !isWildTtft(l.ttft_ms, m.winner?.latency_ms)
              ? Number(l.ttft_ms)
              : null;
          const hopBilled = Number(l?.billed_cost_usd || 0);
          const hopProvider = l?.provider_cost_usd != null ? Number(l.provider_cost_usd) : null;
          const hopReported = l?.reported_cost_usd != null ? Number(l.reported_cost_usd) : null;
          if (
            l &&
            (safeHopTtft !== null ||
              hopBilled > 0 ||
              hopProvider !== null ||
              hopReported !== null ||
              l.combo_name)
          ) {
            enrichWinnerStmt.run(
              safeHopTtft,
              hopBilled,
              hopBilled,
              hopProvider,
              hopProvider,
              hopProvider,
              hopProvider,
              hopReported,
              hopReported,
              hopReported,
              hopReported,
              String(l.combo_name || ''),
              String(l.combo_name || ''),
              m.winnerId
            );
          }
        }
      }
      for (const id of markProbeIds) {
        const res = markProbeStmt.run(id);
        if (res.changes > 0) probesMarked += 1;
      }
      for (const id of wildSpeedIds) {
        const res = clearSpeedStmt.run(id);
        if (res.changes > 0) wildCleaned += 1;
      }
      for (const id of wildTtftIds) {
        const res = clearTtftStmt.run(id);
        if (res.changes > 0) wildTtftCleaned += 1;
      }
      if (totalMerged > 0 || probesMarked > 0) {
        sessionsRecomputed = recomputeSessionTotals(db, { inTransaction: true });
      }
      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
  }

  return {
    ok: true,
    dryRun: false,
    backup,
    ...counts,
    wild_speed_rows: wildCleaned,
    wild_ttft_rows: wildTtftCleaned,
    probes_marked: probesMarked,
    total_merged: totalMerged,
    sessions_recomputed: sessionsRecomputed,
  };
}

export const runDeduplication = runDedup;

function toNullableNonNeg(val) {
  if (val === null || val === undefined || val === '') return null;
  const n = Number(val);
  return Number.isFinite(n) && n >= 0 ? n : null;
}

function toNullablePos(val) {
  if (val === null || val === undefined || val === '') return null;
  const n = Number(val);
  return Number.isFinite(n) && n > 0 ? n : null;
}

function normalizeConfidenceValue(raw) {
  if (typeof raw !== 'string') return null;
  const s = raw.trim().toLowerCase();
  return SPEED_CONFIDENCE_SET.has(s) ? s : null;
}

function inferCanonicalConfidence(sourceTool, ttftMs, tokPerSec, rawConf) {
  if (tokPerSec === null || tokPerSec === undefined) return 'unavailable';
  const norm = normalizeConfidenceValue(rawConf);
  if (norm === 'measured' || norm === 'estimated') return norm;
  const src = String(sourceTool || '').toLowerCase();
  if (
    src === 'omniroute' ||
    src === 'cherry-studio' ||
    src === 'tee-proxy' ||
    src === 'claude-code'
  ) {
    return 'measured';
  }
  if (src === 'opencode' && ttftMs !== null && ttftMs > 0) {
    return 'measured';
  }
  return 'estimated';
}

function numsEqual(a, b) {
  if (a === null || a === undefined) return b === null || b === undefined;
  if (b === null || b === undefined) return false;
  return Math.abs(Number(a) - Number(b)) < 1e-6;
}

function mergeCandidateRecord(prev, next) {
  if (!prev) return { ...next };
  const prevMeasured = prev.speed_confidence === 'measured';
  const nextMeasured = next.speed_confidence === 'measured';
  const out = { ...prev };
  const preferNext = nextMeasured && !prevMeasured;
  const timingKeys = [
    'latency_ms',
    'tok_per_sec',
    'tpot_ms',
    'ttft_ms',
    'ttfr_ms',
    'ttfa_ms',
    'queue_wait_ms',
    'added_wait_ms',
    'reasoning_duration_ms',
    'tool_duration_ms',
  ];
  for (const k of timingKeys) {
    const nv = next[k];
    if (nv === null || nv === undefined) continue;
    if (out[k] === null || out[k] === undefined || preferNext) {
      out[k] = nv;
    }
  }
  if (!out.response_id && next.response_id) out.response_id = next.response_id;
  if (!out.dedup_sig && next.dedup_sig) out.dedup_sig = next.dedup_sig;
  if (Number(next.instructions_tokens || 0) > Number(out.instructions_tokens || 0)) {
    out.instructions_tokens = next.instructions_tokens;
  }
  if (preferNext || (!prevMeasured && next.speed_confidence === 'estimated')) {
    out.speed_confidence = next.speed_confidence;
  }
  return out;
}

function computeRowBackfillPatch(existing, cand) {
  const genTokens = Number(existing.output_tokens || 0) + Number(existing.reasoning_tokens || 0);
  const rawCandLat = toNullablePos(cand.latency_ms ?? cand.duration_ms);
  const rawCandTtft = toNullableNonNeg(cand.ttft_ms);
  const candTtft =
    rawCandTtft !== null && !isWildTtft(rawCandTtft, rawCandLat ?? existing.latency_ms)
      ? rawCandTtft
      : null;
  let candTps = toNullablePos(cand.tok_per_sec);
  let candTpot = toNullablePos(cand.tpot_ms);
  const effectiveCandLat = rawCandLat ?? toNullablePos(existing.latency_ms);
  if (candTps !== null && isWildSpeed(candTps, effectiveCandLat, genTokens)) {
    candTps = null;
    candTpot = null;
  }
  const candTtfr = toNullableNonNeg(cand.ttfr_ms);
  const candTtfa = toNullableNonNeg(cand.ttfa_ms);
  const candQueueWait = toNullableNonNeg(cand.queue_wait_ms);
  const candAddedWait = toNullableNonNeg(cand.added_wait_ms);
  const candReasoningMs = toNullableNonNeg(cand.reasoning_duration_ms);
  const candToolMs = toNullableNonNeg(cand.tool_duration_ms);
  const candResponseId = typeof cand.response_id === 'string' && cand.response_id.trim()
    ? cand.response_id.trim()
    : null;
  const candDedupSig = typeof cand.dedup_sig === 'string' && cand.dedup_sig.trim()
    ? cand.dedup_sig.trim()
    : null;
  const candInstr = Math.max(0, Math.round(Number(cand.instructions_tokens || 0) || 0));

  const candConf = normalizeConfidenceValue(cand.speed_confidence);
  const existingConf = String(existing.speed_confidence || 'unknown').toLowerCase();
  const existingMeasured = existingConf === 'measured';
  const candMeasured = candConf === 'measured';
  const hasNewWaitAdjust =
    candMeasured &&
    existingMeasured &&
    existing.queue_wait_ms == null &&
    existing.added_wait_ms == null &&
    ((candQueueWait !== null && candQueueWait > 0) || (candAddedWait !== null && candAddedWait > 0));
  const upgradePrecision = (candMeasured && !existingMeasured) || hasNewWaitAdjust;
  const repairShortArtifact =
    !existingMeasured &&
    existing.latency_ms != null &&
    Number(existing.latency_ms) < 50 &&
    existing.tok_per_sec == null &&
    rawCandLat !== null &&
    rawCandLat >= 50;

  let nextLat = existing.latency_ms != null ? Number(existing.latency_ms) : null;
  if (rawCandLat !== null && (nextLat === null || upgradePrecision || repairShortArtifact)) {
    nextLat = rawCandLat;
  }

  let nextTtft = existing.ttft_ms != null ? Number(existing.ttft_ms) : null;
  if (nextTtft !== null && isWildTtft(nextTtft, nextLat)) {
    nextTtft = null;
  }
  if (
    candTtft !== null &&
    !isWildTtft(candTtft, nextLat) &&
    (nextTtft === null || upgradePrecision)
  ) {
    nextTtft = candTtft;
  }

  let nextTps = existing.tok_per_sec != null ? Number(existing.tok_per_sec) : null;
  let nextTpot = existing.tpot_ms != null ? Number(existing.tpot_ms) : null;
  if (nextTps !== null && isWildSpeed(nextTps, nextLat, genTokens)) {
    nextTps = null;
    nextTpot = null;
  }
  if (candTps !== null && (nextTps === null || upgradePrecision || repairShortArtifact)) {
    nextTps = candTps;
    if (candTpot !== null) nextTpot = candTpot;
  } else if (candTpot !== null && (nextTpot === null || upgradePrecision)) {
    nextTpot = candTpot;
  }

  const pickAdditive = (cur, incoming) => {
    const c = cur != null ? Number(cur) : null;
    if (incoming === null) return c;
    if (c === null || upgradePrecision) return incoming;
    return c;
  };
  const nextTtfr = pickAdditive(existing.ttfr_ms, candTtfr);
  const nextTtfa = pickAdditive(existing.ttfa_ms, candTtfa);
  const nextQueueWait = pickAdditive(existing.queue_wait_ms, candQueueWait);
  const nextAddedWait = pickAdditive(existing.added_wait_ms, candAddedWait);
  const nextReasoningMs = pickAdditive(existing.reasoning_duration_ms, candReasoningMs);
  const nextToolMs = pickAdditive(existing.tool_duration_ms, candToolMs);

  const curRespId = typeof existing.response_id === 'string' && existing.response_id.trim()
    ? existing.response_id.trim()
    : null;
  const nextRespId = curRespId || candResponseId;

  const curDedupSig = typeof existing.dedup_sig === 'string' && existing.dedup_sig.trim()
    ? existing.dedup_sig.trim()
    : null;
  const nextDedupSig = curDedupSig || candDedupSig;

  const curInstr = Math.max(0, Math.round(Number(existing.instructions_tokens || 0) || 0));
  const nextInstr = Math.max(curInstr, candInstr);

  let nextConf = existingConf;
  if (nextTps === null) {
    if (existingConf !== 'unavailable') nextConf = 'unavailable';
  } else if (existingMeasured) {
    nextConf = 'measured';
  } else if (candMeasured) {
    nextConf = 'measured';
  } else if (existingConf !== 'estimated') {
    nextConf = inferCanonicalConfidence(existing.source_tool, nextTtft, nextTps, candConf);
  }

  const changed =
    !numsEqual(existing.latency_ms, nextLat) ||
    !numsEqual(existing.tok_per_sec, nextTps) ||
    !numsEqual(existing.tpot_ms, nextTpot) ||
    !numsEqual(existing.ttft_ms, nextTtft) ||
    !numsEqual(existing.ttfr_ms, nextTtfr) ||
    !numsEqual(existing.ttfa_ms, nextTtfa) ||
    !numsEqual(existing.queue_wait_ms, nextQueueWait) ||
    !numsEqual(existing.added_wait_ms, nextAddedWait) ||
    !numsEqual(existing.reasoning_duration_ms, nextReasoningMs) ||
    !numsEqual(existing.tool_duration_ms, nextToolMs) ||
    (!curRespId && Boolean(nextRespId)) ||
    (!curDedupSig && Boolean(nextDedupSig)) ||
    curInstr !== nextInstr ||
    existingConf !== nextConf;

  if (!changed) return null;
  return {
    id: existing.id,
    dedup_key: existing.dedup_key,
    source_tool: existing.source_tool,
    latency_ms: nextLat,
    tok_per_sec: nextTps,
    tpot_ms: nextTpot,
    ttft_ms: nextTtft,
    ttfr_ms: nextTtfr,
    ttfa_ms: nextTtfa,
    queue_wait_ms: nextQueueWait,
    added_wait_ms: nextAddedWait,
    reasoning_duration_ms: nextReasoningMs,
    tool_duration_ms: nextToolMs,
    response_id: nextRespId,
    dedup_sig: nextDedupSig,
    instructions_tokens: nextInstr,
    speed_confidence: nextConf,
    addedResponseId: !curRespId && Boolean(nextRespId),
  };
}

function findResponseIdCrossLinks(db, extraResponseIdById = null) {
  const hasExtra = Boolean(extraResponseIdById && extraResponseIdById.size > 0);
  const rows = hasExtra
    ? db
        .prepare(
          `SELECT id, source_tool, response_id, created_at, ttft_ms, latency_ms,
                  billed_cost_usd, provider_cost_usd, reported_cost_usd, combo_name
           FROM requests
           WHERE merged_into_id IS NULL
           ORDER BY id ASC
           LIMIT 500000`
        )
        .all()
    : db
        .prepare(
          `SELECT id, source_tool, response_id, created_at, ttft_ms, latency_ms,
                  billed_cost_usd, provider_cost_usd, reported_cost_usd, combo_name
           FROM requests
           WHERE merged_into_id IS NULL
             AND response_id IS NOT NULL
             AND response_id != ''
           ORDER BY id ASC
           LIMIT 500000`
        )
        .all();

  if (rows.length === 0) return [];

  const existingProxyParents = new Set(
    db
      .prepare(
        `SELECT DISTINCT merged_into_id
         FROM requests
         WHERE merged_into_id IS NOT NULL
           AND source_tool IN ('omniroute', '9router', 'tee-proxy')`
      )
      .all()
      .map((r) => r.merged_into_id)
  );

  const proxyByResp = new Map();
  const clients = [];
  for (const r of rows) {
    const override = extraResponseIdById ? extraResponseIdById.get(r.id) : null;
    const rid = String(override || r.response_id || '').trim();
    if (!rid) continue;
    const entry = { row: r, rid, ms: toEpochMs(r.created_at) };
    if (PROXY_SET.has(r.source_tool)) {
      let list = proxyByResp.get(rid);
      if (!list) {
        list = [];
        proxyByResp.set(rid, list);
      }
      list.push(entry);
    } else {
      clients.push(entry);
    }
  }

  const edges = [];
  for (const c of clients) {
    const proxies = proxyByResp.get(c.rid);
    if (!proxies) continue;
    for (const p of proxies) {
      edges.push({ client: c.row, proxy: p.row, dt: Math.abs(p.ms - c.ms) });
    }
  }
  edges.sort((a, b) => a.dt - b.dt || a.client.id - b.client.id || a.proxy.id - b.proxy.id);

  const matchedClients = new Set(existingProxyParents);
  const matchedProxies = new Set();
  const links = [];
  for (const e of edges) {
    if (matchedClients.has(e.client.id) || matchedProxies.has(e.proxy.id)) continue;
    matchedClients.add(e.client.id);
    matchedProxies.add(e.proxy.id);
    links.push(e);
  }
  return links;
}

/**
 * Safe UPDATE-only timing, breakdown, `response_id`, and `speed_confidence` backfill.
 * Runs read-only collector scans and NEVER inserts or deletes rows in `requests`.
 * Automatically creates a `VACUUM INTO` backup before mutating file-backed databases.
 * @param {import('node:sqlite').DatabaseSync} db
 * @param {{
 *   dryRun?: boolean,
 *   sources?: string[],
 *   customPaths?: object,
 *   dbPath?: string,
 *   privacyMask?: boolean,
 *   skipBackup?: boolean,
 * }} [opts]
 */
export async function backfillTiming(db, opts = {}) {
  const t0 = Date.now();
  const dryRun = Boolean(opts.dryRun);
  const resolvedDbPath = resolveDbFilePath(db, opts.dbPath);

  const collectorsMod = await import('../collectors/index.mjs');
  const allCollectorIds = collectorsMod.COLLECTORS
    .map((c) => c.id)
    .filter((id) => id !== 'passive-intel');

  let collectorIds = allCollectorIds;
  let agRoots = null;
  if (Array.isArray(opts.sources) && opts.sources.length > 0) {
    const requested = opts.sources.map((s) => String(s || '').trim().toLowerCase()).filter(Boolean);
    const agRequested = requested.filter(
      (s) => s === 'antigravity' || s === 'antigravity-ide' || s === 'antigravity-cli'
    );
    const idSet = new Set();
    for (const s of requested) {
      if (s === 'antigravity-ide' || s === 'antigravity-cli') idSet.add('antigravity');
      else if (allCollectorIds.includes(s)) idSet.add(s);
    }
    collectorIds = [...idSet];
    if (agRequested.length > 0 && !agRequested.includes('antigravity')) {
      agRoots = agRequested;
    }
  }

  const candidateMap = new Map();
  const errors = [];
  let scanned = 0;

  const ingestCandidate = (item) => {
    if (!item || typeof item !== 'object') return;
    const dk = String(item.dedup_key || item.dedupKey || '').trim();
    if (!dk) return;
    scanned += 1;
    candidateMap.set(dk, mergeCandidateRecord(candidateMap.get(dk), item));
  };

  if (collectorIds.length > 0) {
    const scanOpts = {
      dryRun: true,
      fetchLiveUsage: false,
      returnEvents: true,
      sources: collectorIds,
      customPaths: opts.customPaths,
      ...(agRoots ? { roots: agRoots } : {}),
    };
    const scanRes = await collectorsMod.collectAll(null, scanOpts);
    for (const e of scanRes?.errors || []) errors.push(String(e));

    if (Array.isArray(scanRes?.events)) {
      for (const ev of scanRes.events) ingestCandidate(ev);
      if (Array.isArray(scanRes.timingBackfills)) {
        for (const tb of scanRes.timingBackfills) ingestCandidate(tb);
      }
    } else {
      // Compatibility fallback if collector orchestrator does not attach `events` on dry-run.
      const idSet = new Set(collectorIds);
      for (const c of collectorsMod.COLLECTORS) {
        if (!idSet.has(c.id)) continue;
        try {
          const cOpts = {
            dryRun: true,
            fetchLiveUsage: false,
            customPaths: opts.customPaths,
            ...(c.id === 'antigravity' && agRoots ? { roots: agRoots } : {}),
          };
          const r = c.run(null, cOpts);
          for (const e of r?.errors || []) errors.push(String(e));
          for (const ev of r?.events || []) ingestCandidate(ev);
          for (const tb of r?.timingBackfills || []) ingestCandidate(tb);
        } catch (err) {
          errors.push(`${c.id}: ${err?.message || err}`);
        }
      }
    }
  }

  const selectStmt = db.prepare(`
    SELECT id, dedup_key, source_tool, output_tokens, reasoning_tokens,
           latency_ms, tok_per_sec, tpot_ms, ttft_ms, ttfr_ms, ttfa_ms,
           queue_wait_ms, added_wait_ms, reasoning_duration_ms, tool_duration_ms,
           response_id, dedup_sig, speed_confidence, instructions_tokens
    FROM requests
    WHERE dedup_key = ?
    LIMIT 1
  `);

  const patches = [];
  const bySource = Object.create(null);
  const newRespIdMap = new Map();
  let newResponseIds = 0;

  for (const [dk, cand] of candidateMap.entries()) {
    const existing = selectStmt.get(dk);
    if (!existing) continue;
    const patch = computeRowBackfillPatch(existing, cand);
    if (!patch) continue;
    patches.push(patch);
    const src = String(existing.source_tool || 'unknown');
    if (src !== '__proto__' && src !== 'constructor' && src !== 'prototype') {
      bySource[src] = (bySource[src] || 0) + 1;
    }
    if (patch.addedResponseId && patch.response_id) {
      newResponseIds += 1;
      newRespIdMap.set(existing.id, patch.response_id);
    }
  }

  const wildTtftRow = db
    .prepare(
      `SELECT COUNT(*) AS cnt FROM requests
       WHERE ttft_ms IS NOT NULL
         AND (
           ttft_ms < 0
           OR ttft_ms > ?
           OR (latency_ms IS NOT NULL AND latency_ms > 0 AND ttft_ms > latency_ms * 1.05)
         )`
    )
    .get(MAX_SANE_TTFT_MS);
  const stDupes = findSillyTavernDupes(db);

  if (dryRun) {
    const simulatedLinks = findResponseIdCrossLinks(db, newRespIdMap);
    return {
      ok: true,
      dryRun: true,
      backupPath: null,
      scanned,
      updated: patches.length,
      bySource: Object.assign({}, bySource),
      ttftOutliersCleaned: Number(wildTtftRow?.cnt || 0),
      sillytavernDupesMerged: stDupes.length,
      crossSourceLinked: simulatedLinks.length,
      newResponseIds,
      errors,
      durationMs: Date.now() - t0,
    };
  }

  let backup = null;
  if (!opts.skipBackup && resolvedDbPath !== ':memory:') {
    backup = createBackup(db, {
      dbPath: resolvedDbPath,
      label: 'pre-backfill-timing',
      privacyMask: Boolean(opts.privacyMask),
    });
  }

  let updated = 0;
  let ttftOutliersCleaned = 0;
  let sillytavernDupesMerged = 0;
  let crossSourceLinked = 0;

  const updateStmt = db.prepare(`
    UPDATE requests
    SET latency_ms = ?,
        tok_per_sec = ?,
        tpot_ms = ?,
        ttft_ms = ?,
        ttfr_ms = ?,
        ttfa_ms = ?,
        queue_wait_ms = ?,
        added_wait_ms = ?,
        reasoning_duration_ms = ?,
        tool_duration_ms = ?,
        response_id = ?,
        dedup_sig = ?,
        instructions_tokens = ?,
        speed_confidence = ?
    WHERE dedup_key = ?
  `);

  db.exec('BEGIN');
  try {
    for (const p of patches) {
      const res = updateStmt.run(
        p.latency_ms,
        p.tok_per_sec,
        p.tpot_ms,
        p.ttft_ms,
        p.ttfr_ms,
        p.ttfa_ms,
        p.queue_wait_ms,
        p.added_wait_ms,
        p.reasoning_duration_ms,
        p.tool_duration_ms,
        p.response_id,
        p.dedup_sig,
        p.instructions_tokens,
        p.speed_confidence,
        p.dedup_key
      );
      if (res.changes > 0) updated += 1;
    }

    const ttftRes = db
      .prepare(
        `UPDATE requests
         SET ttft_ms = NULL
         WHERE ttft_ms IS NOT NULL
           AND (
             ttft_ms < 0
             OR ttft_ms > ?
             OR (latency_ms IS NOT NULL AND latency_ms > 0 AND ttft_ms > latency_ms * 1.05)
           )`
      )
      .run(MAX_SANE_TTFT_MS);
    ttftOutliersCleaned = Number(ttftRes.changes || 0);

    const mergeStmt = db.prepare(
      'UPDATE requests SET merged_into_id = ? WHERE id = ? AND merged_into_id IS NULL'
    );
    for (const d of stDupes) {
      const mr = mergeStmt.run(d.winnerId, d.loserId);
      if (mr.changes > 0) sillytavernDupesMerged += 1;
    }

    const links = findResponseIdCrossLinks(db);
    if (links.length > 0) {
      const enrichWinnerStmt = db.prepare(
        `UPDATE requests
         SET ttft_ms = COALESCE(ttft_ms, ?),
             billed_cost_usd = CASE
               WHEN COALESCE(billed_cost_usd, 0) > 0 THEN billed_cost_usd
               WHEN ? > 0 THEN ?
               ELSE billed_cost_usd
             END,
             provider_cost_usd = CASE
               WHEN provider_cost_usd IS NOT NULL AND provider_cost_usd > 0 THEN provider_cost_usd
               WHEN ? IS NOT NULL AND ? > 0 THEN ?
               ELSE COALESCE(provider_cost_usd, ?)
             END,
             reported_cost_usd = CASE
               WHEN reported_cost_usd IS NOT NULL AND reported_cost_usd > 0 THEN reported_cost_usd
               WHEN ? IS NOT NULL AND ? > 0 THEN ?
               ELSE COALESCE(reported_cost_usd, ?)
             END,
             combo_name = CASE WHEN combo_name = '' AND ? != '' THEN ? ELSE combo_name END
         WHERE id = ?`
      );
      for (const link of links) {
        const mr = mergeStmt.run(link.client.id, link.proxy.id);
        if (mr.changes > 0) {
          crossSourceLinked += 1;
          const p = link.proxy;
          const safeTtft =
            p.ttft_ms != null && !isWildTtft(p.ttft_ms, link.client.latency_ms)
              ? Number(p.ttft_ms)
              : null;
          const billed = Number(p.billed_cost_usd || 0);
          const prov = p.provider_cost_usd != null ? Number(p.provider_cost_usd) : null;
          const rep = p.reported_cost_usd != null ? Number(p.reported_cost_usd) : null;
          if (safeTtft !== null || billed > 0 || prov !== null || rep !== null || p.combo_name) {
            enrichWinnerStmt.run(
              safeTtft,
              billed,
              billed,
              prov,
              prov,
              prov,
              prov,
              rep,
              rep,
              rep,
              rep,
              String(p.combo_name || ''),
              String(p.combo_name || ''),
              link.client.id
            );
          }
        }
      }
    }

    if (sillytavernDupesMerged > 0 || crossSourceLinked > 0) {
      recomputeSessionTotals(db, { inTransaction: true });
    }
    db.exec('COMMIT');
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }

  return {
    ok: true,
    dryRun: false,
    backupPath: backup?.path ?? null,
    backup,
    scanned,
    updated,
    bySource: Object.assign({}, bySource),
    ttftOutliersCleaned,
    sillytavernDupesMerged,
    crossSourceLinked,
    newResponseIds,
    errors,
    durationMs: Date.now() - t0,
  };
}

function getLogsDir(dbPath) {
  if (!dbPath || dbPath === ':memory:') return DATA_DIR;
  return path.dirname(path.resolve(dbPath));
}

function inspectLogFiles(logsDir) {
  const logs = Object.create(null);
  let realBase = null;
  if (fs.existsSync(logsDir)) {
    try {
      realBase = fs.realpathSync(logsDir);
    } catch (err) {
      debugLog('inspectLogFiles.realpath', err);
    }
  }
  for (const name of ALLOWED_LOG_FILES) {
    if (!realBase) {
      logs[name] = { exists: false, bytes: 0 };
      continue;
    }
    try {
      const candidate = path.resolve(realBase, name);
      if (!candidate.startsWith(realBase + path.sep) || !fs.existsSync(candidate)) {
        logs[name] = { exists: false, bytes: 0 };
        continue;
      }
      const realTarget = fs.realpathSync(candidate);
      if (!realTarget.startsWith(realBase + path.sep)) {
        logs[name] = { exists: false, bytes: 0 };
        continue;
      }
      const st = fs.statSync(realTarget);
      logs[name] = { exists: st.isFile(), bytes: st.isFile() ? st.size : 0 };
    } catch (err) {
      debugLog(`inspectLogFiles.${name}`, err);
      logs[name] = { exists: false, bytes: 0 };
    }
  }
  return logs;
}

/**
 * Perform a confirmed destructive purge (`confirm: true` required).
 * Auto-creates a backup before mutating SQLite rows.
 * @param {import('node:sqlite').DatabaseSync} db
 * @param {{
 *   scope: 'probes'|'older_than'|'source'|'logs'|'cursors'|'all_requests',
 *   days?: number,
 *   source_tool?: string,
 *   confirm: boolean,
 *   dbPath?: string,
 *   privacyMask?: boolean,
 * }} opts
 */
export function runPurge(db, opts = {}) {
  if (opts.confirm !== true) {
    throw makeHttpError(400, 'Purge requires explicit { confirm: true }');
  }
  const scope = String(opts.scope || '').trim();
  if (!ALLOWED_PURGE_SCOPES.has(scope)) {
    throw makeHttpError(
      400,
      `Invalid purge scope "${scope}". Allowed: probes, older_than, source, logs, cursors, all_requests`
    );
  }

  const dbPath = resolveDbFilePath(db, opts.dbPath);
  let backup = null;
  let deletedRequests = 0;
  let deletedSessions = 0;
  let deletedCursors = 0;
  const truncatedLogs = [];

  if (scope === 'logs') {
    const logsDir = getLogsDir(dbPath);
    if (fs.existsSync(logsDir)) {
      const realBase = fs.realpathSync(logsDir);
      for (const name of ALLOWED_LOG_FILES) {
        const candidate = path.resolve(realBase, name);
        if (!candidate.startsWith(realBase + path.sep) || !fs.existsSync(candidate)) continue;
        const realTarget = fs.realpathSync(candidate);
        if (!realTarget.startsWith(realBase + path.sep)) continue;
        const st = fs.statSync(realTarget);
        if (st.isFile()) {
          fs.truncateSync(realTarget, 0);
          truncatedLogs.push(name);
        }
      }
    }
    return {
      ok: true,
      scope,
      backup: null,
      deleted_requests: 0,
      deleted_sessions: 0,
      deleted_cursors: 0,
      truncated_logs: truncatedLogs,
    };
  }

  if (scope === 'older_than') {
    const days = Number(opts.days);
    if (!Number.isFinite(days) || days < 1 || days > 3650) {
      throw makeHttpError(400, 'older_than purge requires days between 1 and 3650');
    }
  }
  if (scope === 'source') {
    const srcTool = String(opts.source_tool || '').trim();
    if (!srcTool) {
      throw makeHttpError(400, 'source purge requires non-empty source_tool');
    }
  }

  backup = createBackup(db, {
    dbPath,
    label: `pre-purge-${scope}`,
    privacyMask: opts.privacyMask,
  });

  db.exec('BEGIN');
  try {
    if (scope === 'probes') {
      db.prepare(
        `UPDATE requests
         SET merged_into_id = NULL
         WHERE merged_into_id IN (SELECT id FROM requests WHERE COALESCE(is_probe, 0) = 1)`
      ).run();
      deletedRequests = Number(
        db.prepare(`DELETE FROM requests WHERE COALESCE(is_probe, 0) = 1`).run().changes || 0
      );
      recomputeSessionTotals(db, { inTransaction: true });
    } else if (scope === 'older_than') {
      const cutoffIso = new Date(Date.now() - Number(opts.days) * 86400 * 1000).toISOString();
      db.prepare(
        `UPDATE requests
         SET merged_into_id = NULL
         WHERE merged_into_id IN (SELECT id FROM requests WHERE created_at < ?)`
      ).run(cutoffIso);
      deletedRequests = Number(
        db.prepare(`DELETE FROM requests WHERE created_at < ?`).run(cutoffIso).changes || 0
      );
      deletedSessions = Number(
        db
          .prepare(
            `DELETE FROM sessions
             WHERE last_event_at < ?
               AND NOT EXISTS (SELECT 1 FROM requests r WHERE r.session_id = sessions.session_id)`
          )
          .run(cutoffIso).changes || 0
      );
      recomputeSessionTotals(db, { inTransaction: true });
    } else if (scope === 'source') {
      const srcTool = String(opts.source_tool).trim();
      db.prepare(
        `UPDATE requests
         SET merged_into_id = NULL
         WHERE merged_into_id IN (SELECT id FROM requests WHERE source_tool = ?)`
      ).run(srcTool);
      deletedRequests = Number(
        db.prepare(`DELETE FROM requests WHERE source_tool = ?`).run(srcTool).changes || 0
      );
      deletedSessions = Number(
        db.prepare(`DELETE FROM sessions WHERE source_tool = ?`).run(srcTool).changes || 0
      );
      deletedCursors = Number(
        db.prepare(`DELETE FROM sync_cursors WHERE source_tool = ?`).run(srcTool).changes || 0
      );
    } else if (scope === 'cursors') {
      deletedCursors = Number(db.prepare(`DELETE FROM sync_cursors`).run().changes || 0);
    } else if (scope === 'all_requests') {
      deletedRequests = Number(db.prepare(`DELETE FROM requests`).run().changes || 0);
      deletedSessions = Number(db.prepare(`DELETE FROM sessions`).run().changes || 0);
      deletedCursors = Number(db.prepare(`DELETE FROM sync_cursors`).run().changes || 0);
    }
    db.exec('COMMIT');
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }

  return {
    ok: true,
    scope,
    backup,
    deleted_requests: deletedRequests,
    deleted_sessions: deletedSessions,
    deleted_cursors: deletedCursors,
    truncated_logs: truncatedLogs,
  };
}

/**
 * Truncate WAL journal and run SQLite VACUUM to reclaim disk pages.
 * @param {import('node:sqlite').DatabaseSync} db
 * @param {{ dbPath?: string }} [opts]
 */
export function runVacuum(db, opts = {}) {
  const dbPath = resolveDbFilePath(db, opts.dbPath);
  const beforeBytes = safeFileSize(dbPath) + safeFileSize(`${dbPath}-wal`);
  db.exec('PRAGMA wal_checkpoint(TRUNCATE); VACUUM;');
  const afterBytes = safeFileSize(dbPath) + safeFileSize(`${dbPath}-wal`);
  return {
    ok: true,
    before_bytes: beforeBytes,
    after_bytes: afterBytes,
    freed_bytes: Math.max(0, beforeBytes - afterBytes),
  };
}

/**
 * Collect DB/WAL/SHM sizes, backup inventory, JSONL log sizes, and dry-run dedup counts.
 * @param {import('node:sqlite').DatabaseSync} db
 * @param {{ dbPath?: string, privacyMask?: boolean }} [opts]
 */
export function getMaintenanceStats(db, opts = {}) {
  const dbPath = resolveDbFilePath(db, opts.dbPath);
  const privacyMask = opts.privacyMask !== false;

  const rowStats =
    db
      .prepare(
        `SELECT
           COUNT(*) AS total_rows,
           SUM(CASE WHEN merged_into_id IS NULL AND COALESCE(is_probe, 0) = 0 THEN 1 ELSE 0 END) AS visible_rows,
           SUM(CASE WHEN merged_into_id IS NOT NULL THEN 1 ELSE 0 END) AS merged_rows,
           SUM(CASE WHEN COALESCE(is_probe, 0) = 1 THEN 1 ELSE 0 END) AS probe_rows
         FROM requests`
      )
      .get() || {};

  const dedupMeta = db.prepare(`SELECT value FROM meta WHERE key = 'v03_dedup_done' LIMIT 1`).get();
  const v04Meta = db.prepare(`SELECT value FROM meta WHERE key = 'v04_timing_cleanup_done' LIMIT 1`).get();
  const { counts } = analyzeDuplicatesAndAnomalies(db, {
    includeCrossSource: true,
    cleanWildSpeed: true,
    cleanWildTtft: true,
  });

  return {
    ok: true,
    db_path: dbPath === ':memory:' ? ':memory:' : privacyMask ? maskWorkspacePath(dbPath) : dbPath,
    db_bytes: safeFileSize(dbPath),
    wal_bytes: safeFileSize(`${dbPath}-wal`),
    shm_bytes: safeFileSize(`${dbPath}-shm`),
    total_rows: Number(rowStats.total_rows || 0),
    visible_rows: Number(rowStats.visible_rows || 0),
    merged_rows: Number(rowStats.merged_rows || 0),
    probe_rows: Number(rowStats.probe_rows || 0),
    backups: listBackups(dbPath),
    logs: inspectLogFiles(getLogsDir(dbPath)),
    dry_run_counts: counts,
    v03_dedup_done: dedupMeta?.value === '1',
    v04_timing_cleanup_done: v04Meta?.value === '1',
  };
}

import { createHmac, randomBytes } from 'node:crypto';
import { quotaOutlook } from './quota-outlook.mjs';

const HOUR = 3600000;
const SAMPLE = 5;
// Link rows within this server run without publishing guessable hashes of email addresses.
const maskKey = randomBytes(32);
const alias = value => createHmac('sha256', maskKey).update(value).digest('hex').slice(0, 8);
const dollars = n => Math.round(n * 1e8) / 1e8;

function summarize(rows) {
  const sum = key => rows.reduce((total, row) => total + row[key], 0);
  const input = sum('uncached_input_tokens') + sum('cache_read_tokens') + sum('cache_write_tokens');
  const waits = rows.map(r => r.ttft_ms).filter(n => n > 0).sort((a, b) => a - b);
  return {
    tokens: input + sum('output_tokens') + sum('reasoning_tokens'),
    cache: input ? 100 * sum('cache_read_tokens') / input : null,
    ttft: waits.length === SAMPLE ? waits[2] : null,
    list: rows.every(r => r.pricing_status === 'priced') ? dollars(sum('api_list_cost_usd') / SAMPLE) : null,
  };
}

function finish(group) {
  const { first, last, ...result } = group;
  result.billed = dollars(result.billed);
  result.errorCost = dollars(result.errorCost);
  result.cache = result.ttft = result.list = null;
  result.costJump = false;
  if (group.successes >= SAMPLE * 2 && group.session) {
    const before = summarize(first);
    const after = summarize(last);
    for (const key of ['cache', 'ttft', 'list']) {
      if (before[key] !== null && after[key] !== null) result[key] = [before[key], after[key]];
    }
    // A growing context naturally costs more. Flag a jump only when the
    // average price per token also rises substantially within this model.
    result.costJump = Boolean(result.list && before.tokens && after.tokens && before.list > 0 &&
      after.list >= 2 * before.list && after.list / after.tokens >= 1.25 * before.list / before.tokens);
  }
  result.cacheDrop = Boolean(result.cache && result.cache[0] - result.cache[1] >= 20);
  result.slower = Boolean(result.ttft && result.ttft[1] >= Math.max(1000, result.ttft[0] * 2));
  return result;
}

function priority(row) {
  if (row.lastFailed) return 3;
  if (row.cacheDrop || row.slower || row.costJump) return 2;
  return row.errors ? 1 : 0;
}

// A checkpoint stores both event time and the last ingested row. Late events
// are counted once, still bounded by the same seven-day retention window.
export function checkInStart(from, to, sinceRow, prefix = '') {
  const column = `${prefix}created_at`;
  if (!/^\d+$/.test(sinceRow) || !Number.isFinite(Date.parse(to))) {
    return { clause: `${column} >= ?`, params: [from] };
  }
  return {
    clause: `(${column} >= ? OR (${prefix}id > ? AND ${column} >= ?))`,
    params: [from, Number(sinceRow), new Date(Date.parse(to) - 168 * HOUR).toISOString()],
  };
}

// Read only structured usage metadata. Do not select titles, workspace paths,
// request bodies or raw payloads. A numeric row anchors the log drill-down.
export function getCheckIn(db, { now = Date.now(), after, sinceRow, hours, privacy = true } = {}) {
  const mark = Date.parse(after);
  const marked = Number.isFinite(mark) && mark <= now;
  const lookback = [1, 6, 24].includes(Number(hours)) ? Number(hours) : 6;
  const start = marked ? mark + 1 : now - lookback * HOUR;
  const clipped = start < now - 168 * HOUR;
  const from = new Date(Math.max(start, now - 168 * HOUR)).toISOString();
  const to = new Date(now).toISOString();
  const throughRow = db.prepare('SELECT COALESCE(MAX(id), 0) AS id FROM requests').get().id;
  const cursor = marked && !clipped && /^\d+$/.test(sinceRow) && Number(sinceRow) <= throughRow ? Number(sinceRow) : null;
  const lower = checkInStart(from, to, cursor);
  const accountLabel = id => privacy ? `A-${alias(id)}` : id;
  const groups = new Map();
  const totals = { late: 0, requests: 0, tokens: 0, billed: 0, unknown: 0, errors: 0 };
  const rows = db.prepare(`SELECT id, created_at, account_id, source_tool, session_id, model_id,
    input_tokens, uncached_input_tokens, cache_read_tokens, cache_write_tokens, output_tokens,
    reasoning_tokens, ttft_ms, status_code, status, pricing_status, billed_cost_usd, api_list_cost_usd
    FROM requests WHERE merged_into_id IS NULL AND COALESCE(is_probe, 0) = 0 AND ${lower.clause} AND created_at <= ? AND id <= ?
    ORDER BY created_at, id`).iterate(...lower.params, to, throughRow);
  for (const r of rows) {
    const key = JSON.stringify([r.account_id, r.source_tool, r.session_id, r.model_id]);
    let g = groups.get(key);
    if (!g) {
      g = { id: r.id, source: r.source_tool, account: accountLabel(r.account_id), model: r.model_id,
        session: r.session_id ? (privacy ? `S-${alias(r.session_id)}` : r.session_id) : null,
        late: 0, requests: 0, successes: 0, recovered: false, errors: 0, errorCost: 0, unknownErrors: 0, unknown: 0, billed: 0, first: [], last: [] };
      groups.set(key, g);
    }
    if (r.created_at < from) { totals.late++; g.late++; }
    totals.requests++;
    totals.tokens += r.input_tokens + r.cache_read_tokens + r.cache_write_tokens + r.output_tokens + r.reasoning_tokens;
    totals.billed += r.billed_cost_usd;
    g.requests++;
    g.billed += r.billed_cost_usd;
    const missing = r.pricing_status === 'unknown';
    if (missing) { totals.unknown++; g.unknown++; }
    const code = r.status_code >= 400 ? r.status_code : Number(/^(?:error:)?([45]\d\d)$/i.exec(r.status)?.[1]) || null;
    g.lastAt = r.created_at;
    g.lastFailed = code !== null || /^(error\b|failed$|timeout$|aborted$)/i.test(r.status);
    if (g.lastFailed) {
      totals.errors++;
      g.errors++;
      g.recovered = false;
      g.code = code;
      g.errorCost += r.billed_cost_usd;
      if (missing) g.unknownErrors++;
    } else if (/^(ok|success|succeeded|completed|2\d\d)$/i.test(r.status)) {
      g.successes++;
      g.recovered = g.errors > 0;
      if (g.first.length < SAMPLE) g.first.push(r);
      g.last.push(r);
      if (g.last.length > SAMPLE) g.last.shift();
    }
  }
  const ranked = [...groups.values()].map(finish).sort((a, b) =>
    priority(b) - priority(a) || b.billed - a.billed || b.lastAt.localeCompare(a.lastAt));
  const quotas = quotaOutlook(db, now).map(q => ({ ...q, account: accountLabel(q.account) }));
  return { from, to, marked, clipped, throughRow, sinceRow: cursor, ...totals, billed: dollars(totals.billed),
    groupCount: ranked.length, groups: ranked.slice(0, 50),
    attention: ranked.filter(r => priority(r) >= 2).length,
    quotaCount: quotas.length, quotas: quotas.slice(0, 50) };
}

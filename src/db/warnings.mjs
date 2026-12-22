/** The few things worth interrupting for. Each has a key, so that hiding it hides exactly this one. */
import { createHmac, randomBytes } from 'node:crypto';
import { summarizeRoutes } from '../forensics/passive-judge.mjs';
import { quotaOutlook } from './quota-outlook.mjs';
import { readUsage } from './usage-index.mjs';

const HOUR = 3_600_000;
const FAIL_STREAK = 5;
/** Daily costs swing a lot, so a jump has to stand out from the usual day and from the dearest one. */
const JUMP_OVER_USUAL = 3;
const JUMP_OVER_HIGHEST = 1.5;
const JUMP_MIN_USD = 5;
const HIDDEN_LIMIT = 200;

export const failed = (row) => row.status_code >= 400 || /^(error\b|failed$|timeout$|aborted$)/i.test(row.status || '');

function quotaWarnings(db, now, lowPct) {
  return quotaOutlook(db, now).flatMap((q) => {
    const low = q.remaining <= lowPct && (q.state === 'learning' || q.state === 'unknown');
    if (q.state !== 'risk' && q.state !== 'exhausted' && !low) return [];
    return [{
      kind: 'quota', level: q.state === 'exhausted' ? 'bad' : 'warn', state: low ? 'low' : q.state,
      key: `quota|${q.source}|${q.account}|${q.window}|${q.model || ''}|${String(q.reset || '').slice(0, 16)}|${low ? 'low' : q.state}`,
      source: q.source, account: q.account, window: q.window, remaining: q.remaining, eta: q.eta, reset: q.reset,
    }];
  });
}

function modelWarnings(routes) {
  return routes.flatMap((r) => {
    const route = { source: r.source, account: r.account, provider: r.provider, model: r.model, requestId: r.requestId };
    if (r.mismatches) {
      return [{ ...route, kind: 'model', level: r.verdict === 'version' ? 'note' : 'warn', state: 'other', answered: r.answered,
        count: r.mismatches, key: `model|${r.key}|${r.answered}` }];
    }
    if (r.change) return [{ ...route, kind: 'model', level: 'warn', state: 'changed', ...r.change, key: `model|${r.key}|${r.change.at}` }];
    return [];
  });
}

/** Today against the user's own limit, or money really billed today against the days before. */
function costWarnings(db, now, timeZone, budget) {
  const usage = readUsage(db, { from: new Date(Math.floor(now / HOUR) * HOUR - 30 * 24 * HOUR).toISOString() }, timeZone);
  if (!usage) return null;
  const days = usage.byDay();
  const today = new Intl.DateTimeFormat('sv-SE', { timeZone }).format(now);
  const day = days.find((d) => d.date === today);
  // The limit in the settings is one for the API list value, as its description says.
  const value = day?.api_list_cost_usd || 0;
  if (budget > 0 && value >= budget) return [{ kind: 'cost', level: 'warn', state: 'budget', spent: value, usual: budget, key: `cost|budget|${today}` }];
  const spent = day?.billed_cost_usd || 0;
  const past = days.filter((d) => d.date < today && d.billed_cost_usd > 0).map((d) => d.billed_cost_usd).sort((a, b) => a - b);
  const usual = past[past.length >> 1];
  const highest = past[past.length - 1];
  if (past.length < 5 || spent < usual * JUMP_OVER_USUAL || spent < highest * JUMP_OVER_HIGHEST || spent - usual < JUMP_MIN_USD) return [];
  return [{ kind: 'cost', level: 'warn', state: 'jump', spent, usual, highest, key: `cost|jump|${today}` }];
}

/** Sessions whose newest requests all failed. */
function failingWarnings(db, now) {
  const rows = db.prepare(`SELECT id, created_at, source_tool, account_id, session_id, model_id, status, status_code FROM requests
    WHERE merged_into_id IS NULL AND COALESCE(is_probe, 0) = 0 AND created_at >= ? AND created_at <= ?
    ORDER BY created_at DESC, id DESC`).iterate(new Date(now - 3 * HOUR).toISOString(), new Date(now).toISOString());
  const sessions = new Map();
  for (const row of rows) {
    const key = JSON.stringify([row.source_tool, row.account_id, row.session_id]);
    let s = sessions.get(key);
    if (!s) sessions.set(key, (s = { newest: row, streak: 0, over: false }));
    if (s.over) continue;
    if (failed(row)) {
      s.streak += 1;
      s.since = row.created_at;
    } else s.over = true;
  }
  return [...sessions].flatMap(([key, { newest, streak, since }]) =>
    streak < FAIL_STREAK || now - Date.parse(newest.created_at) > HOUR ? [] : [{
      kind: 'failing', level: 'bad', state: 'failing', count: streak, since, lastAt: newest.created_at,
      code: newest.status_code >= 400 ? newest.status_code : null, key: `failing|${key}|${since}`,
      source: newest.source_tool, account: newest.account_id, model: newest.model_id, session: newest.session_id,
    }]);
}

/** What stored answers say per route, or null while the totals are being prepared. */
export function readIdentity(db, { now = Date.now(), days = 30 } = {}) {
  const from = new Date(Math.floor(now / HOUR) * HOUR - days * 24 * HOUR).toISOString();
  const usage = readUsage(db, { from, includeRawHops: true });
  return usage && summarizeRoutes(usage.routes(), now);
}

function readHidden(db) {
  try {
    return JSON.parse(db.prepare("SELECT value FROM meta WHERE key = 'warnings_hidden'").get()?.value || '{}');
  } catch {
    return {};
  }
}

export function hideWarning(db, key, hidden = true) {
  const { [key]: _old, ...rest } = readHidden(db);
  const kept = Object.entries(rest).slice(-HIDDEN_LIMIT + 1);
  if (hidden) kept.push([key, new Date().toISOString()]);
  db.prepare(`INSERT INTO meta (key, value, updated_at) VALUES ('warnings_hidden', ?, ?)
    ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`)
    .run(JSON.stringify(Object.fromEntries(kept)), new Date().toISOString());
}

/** Names a warning without saying whom it is about. The secret keeps addresses from being guessed. */
function opaqueKeys(db) {
  const read = () => db.prepare("SELECT value FROM meta WHERE key = 'warnings_secret'").get()?.value;
  if (!read()) {
    db.prepare("INSERT OR IGNORE INTO meta (key, value, updated_at) VALUES ('warnings_secret', ?, ?)")
      .run(randomBytes(16).toString('hex'), new Date().toISOString());
  }
  const secret = read();
  return (key) => createHmac('sha256', secret).update(key).digest('base64url').slice(0, 22);
}

/** Null while the totals are being prepared, because an empty list would mean that all is well. */
export function readWarnings(db, alerts, { now = Date.now(), timeZone = Intl.DateTimeFormat().resolvedOptions().timeZone } = {}) {
  if (!alerts.enabled) return [];
  const hidden = readHidden(db);
  const order = { bad: 0, warn: 1, note: 2 };
  const routes = alerts.warn_model ? readIdentity(db, { now }) : [];
  const costs = alerts.warn_cost ? costWarnings(db, now, timeZone, alerts.daily_budget_usd) : [];
  if (!routes || !costs) return null;
  const all = [
    ...(alerts.warn_quota ? quotaWarnings(db, now, alerts.quota_low_pct) : []),
    ...(alerts.warn_failing ? failingWarnings(db, now) : []),
    ...modelWarnings(routes),
    ...costs,
  ];
  if (!all.length) return all;
  const opaque = opaqueKeys(db);
  return all.map((w) => ({ ...w, key: opaque(w.key) }))
    .filter((w) => !hidden[w.key]).sort((a, b) => order[a.level] - order[b.level]);
}

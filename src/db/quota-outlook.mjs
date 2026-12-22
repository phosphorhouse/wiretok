// A quota point is one percent of a reported window, not a token conversion.
const MINUTE = 60000;
const DAY = 1440 * MINUTE;

/** Called inside the same transaction as the latest snapshot. Keep only the
 * last measurement per minute, without copying headers or raw provider data. */
export function prepareQuotaHistory(db, now) {
  db.prepare('DELETE FROM quota_readings WHERE captured_ms < ?').run(now - DAY);
  const restart = db.prepare(`DELETE FROM quota_readings
    WHERE source_tool = ? AND account_id = ? AND provider = ? AND model_id = ? AND window_key = ?`);
  const save = db.prepare(`INSERT INTO quota_readings
    (source_tool, account_id, provider, model_id, window_key, minute, captured_ms, reset_ms, remaining_pct)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT DO UPDATE SET captured_ms = excluded.captured_ms, reset_ms = excluded.reset_ms,
      remaining_pct = excluded.remaining_pct WHERE excluded.captured_ms >= quota_readings.captured_ms`);
  return ({ source, account, provider, model, window, captured, reset, remaining }) => {
    // A changed but undated snapshot supersedes the last known balance, not
    // its timestamp. Start a new series rather than projecting a stale balance.
    if (captured === '') {
      restart.run(source, account, provider, model, window);
      return;
    }
    const ms = Date.parse(captured);
    const resetMs = Date.parse(reset);
    if (!Number.isFinite(ms) || ms < now - DAY || ms > now || account === 'unknown') return;
    if (!Number.isFinite(remaining) || remaining < 0 || remaining > 100) return;
    save.run(source, account, provider, model, window, Math.floor(ms / MINUTE),
      ms, Number.isFinite(resetMs) ? resetMs : null, remaining);
  };
}

function project(series, now) {
  const last = series[0];
  if (last.reset_ms != null && last.reset_ms <= now) return null;
  const outlook = {
    source: last.source_tool, account: last.account_id, provider: last.provider, model: last.model_id,
    window: last.window_key, remaining: last.remaining_pct, captured: new Date(last.captured_ms).toISOString(),
    reset: last.reset_ms == null ? null : new Date(last.reset_ms).toISOString(),
    state: 'learning', eta: null, pointsPerHour: null, minutes: 0, samples: 1,
  };
  if (now - last.captured_ms > 15 * MINUTE) return { ...outlook, state: 'stale' };
  if (last.remaining_pct === 0) return { ...outlook, state: 'exhausted' };
  if (!last.reset_ms) return { ...outlook, state: 'unknown' };
  // Walk backwards only through uninterrupted observations in the same reset cycle.
  let first = last;
  let drops = 0;
  for (const prior of series.slice(1)) {
    // A countdown in whole seconds can differ from an absolute reset by up to one second.
    if (!prior.reset_ms || Math.abs(prior.reset_ms - last.reset_ms) > 1000 || prior.remaining_pct < first.remaining_pct ||
        first.captured_ms - prior.captured_ms > 30 * MINUTE || last.captured_ms - prior.captured_ms > 120 * MINUTE) break;
    if (prior.remaining_pct > first.remaining_pct) drops++;
    first = prior;
    outlook.samples++;
  }
  const span = last.captured_ms - first.captured_ms;
  outlook.minutes = Math.round(span / MINUTE);
  if (outlook.samples < 3 || span < 15 * MINUTE) return outlook;
  if (!drops) return { ...outlook, state: 'steady' };
  if (drops < 2) return outlook;
  const pace = (first.remaining_pct - last.remaining_pct) / span;
  const eta = last.captured_ms + last.remaining_pct / pace;
  if (eta <= now) return { ...outlook, state: 'stale' };
  outlook.pointsPerHour = pace * 60 * MINUTE;
  outlook.state = eta < last.reset_ms ? 'risk' : 'reset';
  if (outlook.state === 'risk') outlook.eta = new Date(eta).toISOString();
  return outlook;
}

export function quotaOutlook(db, now = Date.now()) {
  const groups = new Map();
  const readings = db.prepare(`SELECT source_tool, account_id, provider, model_id, window_key,
    captured_ms, reset_ms, remaining_pct FROM quota_readings
    WHERE captured_ms BETWEEN ? AND ? ORDER BY captured_ms DESC`);
  for (const row of readings.iterate(now - DAY, now)) {
    const key = JSON.stringify([row.source_tool, row.account_id, row.provider, row.model_id, row.window_key]);
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(row);
  }
  const priority = { exhausted: 0, risk: 1, reset: 2, learning: 3, steady: 4, unknown: 5, stale: 6 };
  return [...groups.values()].map(group => project(group, now)).filter(Boolean)
    .sort((a, b) => priority[a.state] - priority[b.state] || (a.eta || '').localeCompare(b.eta || '') || a.remaining - b.remaining);
}

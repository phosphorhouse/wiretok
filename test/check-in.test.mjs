import { sandbox } from './isolated-home.mjs';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { openDatabase, closeDatabase, upsertQuotaSnapshots, upsertQuotaSnapshot } from '../src/db/index.mjs';
import { runSyncAll } from '../src/collectors/index.mjs';
import { quotaOutlook } from '../src/db/quota-outlook.mjs';

export async function runCheckInSuite(check) {
  const withDb = (name, fn) => check(name, async () => {
    const db = openDatabase(':memory:');
    try { await fn(db); } finally { closeDatabase(db); }
  });
  const now = Date.now();
  const at = minutes => new Date(now + minutes * 60000).toISOString();
  const sample = (minute, remaining_pct, extra = {}) => ({
    account_id: 'orchard', source_tool: 'omniroute', window_key: '5h', reset_at: at(90),
    captured_at: at(minute), remaining_pct, ...extra,
  });

  await withDb('Quota pace uses actual readings and distinguishes reset-first from runout', db => {
    const data = [sample(-30, 25), sample(-15, 17), sample(0, 10)];
    upsertQuotaSnapshots(db, data);
    upsertQuotaSnapshots(db, data.map(q => ({ ...q, window_key: '7d', reset_at: at(15) })));
    upsertQuotaSnapshot(db, sample(-15, 17));
    const rows = quotaOutlook(db, now);
    assert.deepEqual(rows.map(r => [r.window, r.state]), [['5h', 'risk'], ['7d', 'reset']]);
    assert.equal(rows[0].eta, at(20));
    assert.equal(rows[0].samples, 3);
    assert.equal(rows[0].minutes, 30);
    assert.equal(rows[0].pointsPerHour, 30);
    assert.equal(rows[1].eta, null);
    assert.equal(db.prepare('SELECT COUNT(*) AS n FROM quota_snapshots').get().n, 2);
  });

  await withDb('Quota outlook withholds unsupported ETAs and ignores expired windows', db => {
    for (const [account_id, series, state] of [
      ['stale', [[-60, 33], [-40, 25], [-20, 17]], 'stale'],
      ['gap', [[-100, 45], [-20, 32], [0, 20]], 'learning'],
      ['refill', [[-40, 30], [-25, 20], [-15, 40], [0, 35]], 'learning'],
      ['sparse', [[-8, 24], [-4, 15], [0, 12]], 'learning'],
      ['one-drop', [[-30, 35], [-15, 35], [0, 14]], 'learning'],
      ['flat', [[-30, 20], [-15, 20], [0, 20]], 'steady'],
      ['empty', [[0, 0]], 'exhausted'],
    ]) {
      upsertQuotaSnapshots(db, series.map(([m, pct]) => sample(m, pct, { account_id })));
      const row = quotaOutlook(db, now).find(r => r.account === account_id);
      assert.equal(row.state, state);
      assert.equal(row.eta, null);
    }
    upsertQuotaSnapshots(db, [sample(-35, 40), sample(-20, 25), sample(0, 15, { reset_at: at(110) })]);
    assert.equal(quotaOutlook(db, now).find(r => r.account === 'orchard').samples, 1);
    assert.deepEqual(quotaOutlook(db, now + 120 * 60000), []);
  });

  await withDb('Codex rate-limit frames produce a repeatable outlook without reading chat content', async db => {
    const codexSessionsDir = path.join(sandbox, 'rate-limit-fixture');
    fs.mkdirSync(codexSessionsDir, { recursive: true });
    const frames = [-30, -15, 0].map((minute, i) => JSON.stringify({ timestamp: at(minute), type: 'event_msg',
      payload: { type: 'token_count', rate_limits: { primary: { used_percent: 60 + i * 15, resets_at: at(80) } } } }));
    fs.writeFileSync(path.join(codexSessionsDir, 'usage.jsonl'), frames.join('\n') + '\n');
    for (let i = 0; i < 2; i++) {
      db.exec('DELETE FROM sync_cursors');
      const result = await runSyncAll(db, { sources: ['codex'], codexSessionsDir, useRustScanner: false });
      assert.deepEqual(result.errors, []);
      const rows = quotaOutlook(db, now);
      assert.deepEqual(rows.map(r => [r.source, r.samples, r.eta]), [['codex', 3, at(10)]]);
    }
  });
}

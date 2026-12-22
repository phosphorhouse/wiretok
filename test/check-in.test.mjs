import { sandbox } from './isolated-home.mjs';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createHash } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import path from 'node:path';
import { openDatabase, closeDatabase, insertRequestBatch, listRequests, upsertQuotaSnapshots, upsertQuotaSnapshot } from '../src/db/index.mjs';
import { startServer } from '../src/server/server.mjs';
import { runSyncAll } from '../src/collectors/index.mjs';
import { getCheckIn } from '../src/db/check-in.mjs';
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

  await withDb('A fresh zero needs attention even if its reset is unknown', db => {
    upsertQuotaSnapshots(db, [sample(-1, 0, { reset_at: null }),
      sample(-1, 10, { reset_at: null, account_id: 'partial' }),
      sample(-20, 0, { reset_at: null, account_id: 'old' })]);
    const rows = quotaOutlook(db, now);
    assert.deepEqual(rows.map(row => row.state), ['exhausted', 'unknown', 'stale']);
    assert.ok(rows.every(row => row.reset === null && row.eta === null));
  });

  await withDb('Future readings cannot block a subsequent valid quota snapshot', db => {
    upsertQuotaSnapshot(db, sample(1440, 0));
    upsertQuotaSnapshot(db, sample(-1, 21));
    assert.equal(db.prepare('SELECT remaining_pct FROM quota_snapshots').get().remaining_pct, 21);
    assert.equal(quotaOutlook(db, now)[0].remaining, 21);
  });

  await withDb('Quota estimates allow rounded resets but not a moving reset window', db => {
    for (const [account_id, drift] of [['rounded', 400], ['moving', 900000]]) {
      upsertQuotaSnapshots(db, [-30, -15, 0].map((m, i) => sample(m, 30 - i * 10, {
        account_id, reset_at: new Date(now + 3600000 + i * drift).toISOString(),
      })));
    }
    assert.deepEqual(quotaOutlook(db, now).map(q => [q.account, q.state]), [['rounded', 'risk'], ['moving', 'learning']]);
  });

  await withDb('Blank quota fields do not become zero or a full allowance', db => {
    upsertQuotaSnapshots(db, [sample(0, '  '), sample(0, null, { account_id: 'other', used_percent: '' }),
      sample(0, null, { account_id: 'third', token_limit: 100, remaining_tokens: '' })]);
    assert.deepEqual(quotaOutlook(db, now), []);
  });

  await withDb('OmniRoute imports readings recorded while offline without regressing the latest window', async db => {
    const dbPath = path.join(sandbox, 'omni-readings.sqlite');
    const source = new DatabaseSync(dbPath);
    try {
      source.exec(`CREATE TABLE quota_snapshots (id INTEGER PRIMARY KEY, provider, connection_id, window_key,
        remaining_percentage, is_exhausted, next_reset_at, window_duration_ms, created_at)`);
      const add = source.prepare(`INSERT INTO quota_snapshots VALUES (NULL, 'provider', 'demo', '5h', ?, 0, ?, 18000000, ?)`);
      const sync = async () => {
        const result = await runSyncAll(db, { sources: ['omniroute'], dbPath, fetchLiveUsage: false });
        assert.deepEqual(result.errors, []);
      };
      add.run(40, at(90), at(-45));
      await sync();
      add.run(30, at(90), at(-30));
      add.run(20, at(90), at(-15));
      add.run(10, at(90), at(0));
      await sync();
      await sync();
      assert.deepEqual(quotaOutlook(db, now).map(q => [q.samples, q.eta]), [[4, at(15)]]);
      assert.equal(db.prepare('SELECT remaining_pct FROM quota_snapshots').get().remaining_pct, 10);
      db.exec('DELETE FROM sync_cursors; DELETE FROM quota_readings');
      await sync();
      assert.equal(quotaOutlook(db, now)[0].samples, 4);
      add.run(7, at(90), null);
      await sync();
      add.run(8, at(90), at(-1));
      add.run(7, at(90), null);
      await sync();
      assert.equal(db.prepare('SELECT remaining_pct FROM quota_snapshots').get().remaining_pct, 7);
      assert.deepEqual(quotaOutlook(db, now), []);
    } finally { source.close(); }
  });

  await withDb('Undated OmniRoute state updates legacy snapshots without inventing a forecast', async db => {
    const dbPath = path.join(sandbox, 'omni-undated.sqlite');
    const source = new DatabaseSync(dbPath);
    try {
      source.exec(`CREATE TABLE provider_quota_state (connection_id, model, tokens_used, token_limit, window_start, window_reset, updated_at);
        INSERT INTO provider_quota_state VALUES ('demo', 'fixture', 5, 100, NULL, NULL, NULL)`);
      const sync = async expectedWrites => {
        const result = await runSyncAll(db, { sources: ['omniroute'], dbPath, fetchLiveUsage: false });
        assert.deepEqual(result.errors, []);
        assert.equal(result.quotaRows, expectedWrites);
        return db.prepare('SELECT remaining_pct FROM quota_snapshots').get().remaining_pct;
      };
      assert.equal(await sync(1), 95);
      assert.deepEqual(quotaOutlook(db, Date.now()), []);
      // Older versions stamped undated snapshots with the local sync time.
      db.prepare('UPDATE quota_snapshots SET captured_at = ?').run(at(-1));
      source.exec('UPDATE provider_quota_state SET tokens_used = 100');
      assert.equal(await sync(1), 0);
      assert.equal(db.prepare('SELECT is_exhausted FROM quota_snapshots').get().is_exhausted, 1);
      assert.deepEqual(quotaOutlook(db, Date.now()), []);
      source.prepare('UPDATE provider_quota_state SET tokens_used = 40, updated_at = ?').run(at(-5));
      assert.equal(await sync(1), 60);
      assert.equal(quotaOutlook(db, now)[0].remaining, 60);
      source.exec('UPDATE provider_quota_state SET tokens_used = 50, updated_at = NULL');
      assert.equal(await sync(1), 50);
      assert.equal(await sync(0), 50);
      assert.deepEqual(quotaOutlook(db, now), []);
    } finally { source.close(); }
  });

  await withDb('Codex rate-limit frames produce a repeatable outlook without reading chat content', async db => {
    const codexSessionsDir = path.join(sandbox, 'rate-limit-fixture');
    fs.mkdirSync(codexSessionsDir, { recursive: true });
    const frames = [-30, -15, 0].map((minute, i) => JSON.stringify({ timestamp: at(minute), type: 'event_msg',
      payload: { type: 'token_count', rate_limits: { secondary: { used_percent: '  ' },
        primary: { used_percent: 60 + i * 15, ...(i ? { resets_at: at(80) } : { resets_in_seconds: 6600 }) } } } }));
    fs.writeFileSync(path.join(codexSessionsDir, 'usage.jsonl'), frames.join('\n') + '\n');
    for (let i = 0; i < 2; i++) {
      db.exec('DELETE FROM sync_cursors');
      const result = await runSyncAll(db, { sources: ['codex'], codexSessionsDir, useRustScanner: false });
      assert.deepEqual(result.errors, []);
      const rows = quotaOutlook(db, now);
      assert.deepEqual(rows.map(r => [r.source, r.samples, r.eta]), [['codex', 3, at(10)]]);
    }
  });

  const turn = { source_tool: 'codex', session_id: 'orchard-run', account_id: 'orchard',
    model_id: 'gpt-6-astra', input_tokens: 1000, output_tokens: 10, plan_type: 'api',
    created_at: at(-3), title: 'Private title', workspace: 'private-path' };

  await withDb('Check-in excludes replayed hops, probes, future rows and events through the checkpoint', db => {
    insertRequestBatch(db, [
      { ...turn, dedup_key: 'marked', created_at: at(-5) },
      { ...turn, dedup_key: 'fresh', billed_cost_usd: 0.125 },
      { ...turn, dedup_key: 'future', created_at: at(1) },
      { ...turn, dedup_key: 'probe', is_probe: 1 },
      { ...turn, dedup_key: 'hop', merged_into_id: 2 },
      { ...turn, dedup_key: 'missing', model_id: 'future-id' },
    ]);
    upsertQuotaSnapshot(db, sample(-1, 0));
    const report = getCheckIn(db, { after: at(-5), now });
    assert.deepEqual([report.requests, report.billed, report.unknown, report.tokens], [2, 0.125, 1, 2020]);
    assert.doesNotMatch(JSON.stringify(report), /orchard|Private title|private-path/);
    assert.equal(report.quotas[0].state, 'exhausted');
    assert.equal(getCheckIn(db, { after: report.to, now: now + 1 }).requests, 0);
    assert.equal(getCheckIn(db, { after: at(-15000), now }).clipped, true);
    assert.equal(getCheckIn(db, { hours: 'junk', now }).from, at(-360));
  });

  await withDb('Checkpoint includes late arrivals once and fixes the log to the report boundary', db => {
    insertRequestBatch(db, [{ ...turn, dedup_key: 'seen', created_at: at(-32) }]);
    const initial = getCheckIn(db, { now: now - 30 * 60000 });
    insertRequestBatch(db, [
      { ...turn, dedup_key: 'late', created_at: at(-31), status: 'error:429', billed_cost_usd: 0.25 },
      { ...turn, dedup_key: 'recent', created_at: at(-1), billed_cost_usd: 0.5 },
      { ...turn, dedup_key: 'ancient', created_at: at(-15000) },
    ]);
    const next = getCheckIn(db, { now, after: initial.to, sinceRow: initial.throughRow });
    assert.deepEqual([next.requests, next.late, next.errors, next.billed], [2, 1, 1, 0.75]);
    insertRequestBatch(db, [{ ...turn, dedup_key: 'later', created_at: at(-2) }]);
    const scope = { checkInRow: next.groups[0].id, sinceRow: next.sinceRow, throughRow: next.throughRow, from: next.from, to: next.to };
    assert.deepEqual(listRequests(db, scope).items.map(r => r.dedup_key), ['recent', 'late']);
    const final = getCheckIn(db, { now: now + 1, after: next.to, sinceRow: next.throughRow });
    assert.deepEqual([final.late, final.requests], [1, 1]);
  });

  await withDb('Masked account aliases match across reports but cannot be guessed with a plain digest', db => {
    insertRequestBatch(db, [{ ...turn, dedup_key: 'masked' }]);
    const label = getCheckIn(db, { now }).groups[0].account;
    assert.equal(label, getCheckIn(db, { now }).groups[0].account);
    assert.notEqual(label, `A-${createHash('sha256').update(turn.account_id).digest('hex').slice(0, 6)}`);
  });

  await withDb('Proportional growth alone does not trigger a cost warning', db => {
    insertRequestBatch(db, Array.from({ length: 10 }, (_, i) => ({ ...turn, dedup_key: `larger-${i}`,
      created_at: at(i - 15), input_tokens: i < 5 ? 500 : 5000, output_tokens: i < 5 ? 100 : 1000 })));
    const report = getCheckIn(db, { now });
    const [row] = report.groups;
    assert.ok(row.list[1] > 2 * row.list[0]);
    assert.equal(row.costJump, false);
    assert.equal(report.attention, 0);
  });

  await withDb('Check-in ranks outstanding failures, separates recovery and opens the same request group', db => {
    insertRequestBatch(db, [
      { ...turn, dedup_key: 'recovered', status_code: 503, created_at: at(-4) },
      { ...turn, dedup_key: 'success' },
      { ...turn, dedup_key: 'other', model_id: 'gpt-6-sol' },
      { ...turn, dedup_key: 'older', session_id: null, created_at: at(-80) },
      { ...turn, dedup_key: 'failure', session_id: null, status: 'error:429', billed_cost_usd: 0.3 },
      { ...turn, dedup_key: 'peer', account_id: 'birch', session_id: null },
    ]);
    const { groups, from, to, errors } = getCheckIn(db, { now, hours: 1, privacy: false });
    assert.equal(errors, 2);
    assert.equal(groups.length, 4);
    assert.deepEqual([groups[0].account, groups[0].lastFailed, groups[0].code, groups[0].errorCost], ['orchard', true, 429, 0.3]);
    assert.equal(groups.find(g => g.requests === 2).lastFailed, false);
    assert.deepEqual(listRequests(db, { checkInRow: groups[0].id, from, to }).items.map(r => r.dedup_key), ['failure']);
  });

  await withDb('Pending requests cannot prove recovery or complete a comparison', db => {
    insertRequestBatch(db, [
      ...Array.from({ length: 9 }, (_, i) => ({ ...turn, dedup_key: `ok-${i}`, created_at: at(-20 + i) })),
      { ...turn, dedup_key: 'failed', status: 'error:429', created_at: at(-5) },
      { ...turn, dedup_key: 'pending', status: 'pending' },
    ]);
    const [row] = getCheckIn(db, { now }).groups;
    assert.equal(row.recovered, false);
    assert.equal(row.successes, 9);
    assert.equal(row.cache, null);
  });

  await withDb('Check-in compares the first and last five successful turns of one model only', db => {
    const events = Array.from({ length: 10 }, (_, i) => ({ ...turn, dedup_key: `turn-${i}`, created_at: at(i - 15),
      input_tokens: i < 5 ? 500 : 8000, cache_write_tokens: 500, cache_read_tokens: i < 5 ? 9000 : 1500,
      ttft_ms: i < 5 ? 500 : 3500, latency_ms: 5000 }));
    insertRequestBatch(db, [...events, { ...turn, dedup_key: 'other-model', model_id: 'gpt-6-sol' },
      { ...turn, dedup_key: 'ignored', status_code: 500 }]);
    const report = getCheckIn(db, { now });
    const group = report.groups.find(g => g.model === turn.model_id);
    assert.deepEqual(group.cache, [90, 15]);
    assert.deepEqual(group.ttft, [500, 3500]);
    assert.ok(group.list[1] > group.list[0]);
    assert.equal(group.costJump, true);
    assert.equal(report.groups.find(g => g.requests === 1).cache, null);
  });

  await check('Check-in HTTP drill-down and export share the same bounded group and masked account', async () => {
    const srv = await startServer({ port: 0, dbPath: path.join(sandbox, 'check-in.sqlite'), enableSyncLoop: false, quiet: true });
    const read = async url => {
      const res = await fetch(`http://127.0.0.1:${srv.ports[0]}/api/${url}`);
      assert.equal(res.status, 200);
      return res.json();
    };
    try {
      insertRequestBatch(srv.db, [{ ...turn, dedup_key: 'in' }, { ...turn, dedup_key: 'out', created_at: at(-120) },
        { ...turn, dedup_key: 'neighbor', session_id: 'orchard-other' }]);
      const report = await read('check-in?hours=1');
      assert.equal(report.groups.length, 2);
      assert.doesNotMatch(JSON.stringify(report), /orchard|Private title|private-path/);
      const { groups, from, to } = await read('check-in?hours=1&privacyMask=0');
      const match = groups.find(g => g.session === turn.session_id);
      const scope = new URLSearchParams({ checkInRow: match.id, from, to });
      assert.deepEqual((await read(`requests?${scope}`)).rows.map(r => r.dedup_key), ['in']);
      assert.equal((await read(`export?${scope}`)).exported_requests, 1);
      insertRequestBatch(srv.db, [{ ...turn, dedup_key: 'late', created_at: at(-3) }]);
      const late = await read(`check-in?${new URLSearchParams({ after: report.to, sinceRow: report.throughRow })}`);
      assert.equal(late.late, 1);
      const lateScope = new URLSearchParams({ checkInRow: late.groups[0].id, sinceRow: late.sinceRow,
        throughRow: late.throughRow, from: late.from, to: late.to });
      insertRequestBatch(srv.db, [{ ...turn, dedup_key: 'later', created_at: at(-1) }]);
      assert.deepEqual((await read(`requests?${lateScope}`)).rows.map(r => r.dedup_key), ['late']);
      assert.equal((await read(`export?${lateScope}`)).exported_requests, 1);
    } finally { await srv.close(); }
  });
}

export async function exerciseCheckIn(browser) {
  const srv = await startServer({ port: 0, dbPath: path.join(sandbox, 'check-browser.sqlite'), enableSyncLoop: false, quiet: true });
  const now = Date.now();
  const at = minutes => new Date(now + minutes * 60000).toISOString();
  try {
    const turn = { source_tool: 'codex', session_id: 'orchard-run', account_id: 'orchard',
      model_id: 'gpt-6-astra', context_tokens: 9400, context_window: 10000, input_tokens: 1000, output_tokens: 10 };
    insertRequestBatch(srv.db, [
      ...Array.from({ length: 10 }, (_, i) => ({ ...turn, dedup_key: `ok-${i}`, created_at: at(-13 + i),
        ttft_ms: i < 5 ? 500 : 3000, latency_ms: 5000 })),
      { ...turn, dedup_key: 'failed', status: 'error:429', created_at: at(-2) },
      { ...turn, dedup_key: 'other', session_id: 'other', context_tokens: 1000, created_at: at(-1) },
      { ...turn, dedup_key: 'old', created_at: at(-120) },
    ]);
    upsertQuotaSnapshots(srv.db, [-30, -15, 0].map((minute, i) => ({
      source_tool: 'omniroute', account_id: turn.account_id, window_key: '5h', captured_at: at(minute),
      remaining_pct: 30 - i * 10, reset_at: at(90),
    })));
    const page = await browser.newPage({ viewport: { width: 375, height: 812 }, reducedMotion: 'reduce', serviceWorkers: 'block' });
    page.setDefaultTimeout(5000);
    const check = id => page.getByTestId(`check-${id}`);
    const first = check('activity').first();
    const errors = [];
    page.on('pageerror', err => errors.push(err.message));
    try {
      await page.goto(`http://127.0.0.1:${srv.ports[0]}/#/overview`);
      await check('toggle').press('Enter');
      await first.waitFor();
      assert.doesNotMatch(await check('in').textContent(), /orchard/);
      assert.match(await first.textContent(), /429/);
      await check('quota').locator('summary').press('Space');
      await check('quota').getByText(/3 readings over 30 min/).waitFor();
      await page.getByTestId('warnings').getByText(/quota ends at .* before its reset/).waitFor();
      upsertQuotaSnapshot(srv.db, { account_id: 'empty', remaining_pct: 0 });
      await check('refresh').click();
      await check('quota').getByText(/Quota exhausted/).waitFor();
      await check('inspect').click();
      assert.match(await page.getByTestId('ctx-hero').textContent(), /94%/);
      await check('range').selectOption('1');
      await first.getByText('Requests: 11', { exact: false }).waitFor();
      assert.match(await first.textContent(), /Median first token/);
      await check('mark').click();
      await check('toggle').getByText(/No requests/).waitFor();
      await check('undo').press('Enter');
      await first.waitFor();
      assert.equal(await check('range').inputValue(), '1');
      await page.locator('#btn-privacy').click();
      await first.getByText(/orchard-run/).waitFor();
      await page.route('**/api/check-in?*', route => route.fulfill({ status: 503, body: '{}' }), { times: 1 });
      await check('refresh').click();
      await check('retry').click();
      await first.locator('summary').press('Enter');
      await first.getByTestId('check-log').click();
      await check('filter').waitFor();
      const rows = page.getByTestId('req-table').locator('tbody tr');
      await rows.first().waitFor();
      assert.equal(await rows.count(), 11);
      assert.match(await rows.first().textContent(), /429/);
      assert.doesNotMatch(page.url(), /orchard/);
      await check('clear').click();
      await check('filter').waitFor({ state: 'hidden' });
      await rows.nth(12).waitFor();
      await page.goBack();
      await check('filter').waitFor();
      await page.goBack();
      await first.waitFor();
      await check('mark').click();
      await check('toggle').getByText(/No requests/).waitFor();
      await page.reload();
      await check('toggle').getByText(/No requests/).waitFor();
      assert.equal(await check('range').inputValue(), 'mark');
      insertRequestBatch(srv.db, [{ ...turn, dedup_key: 'late-sync', created_at: at(-3), status: 'error:429' }]);
      await check('refresh').click();
      await check('in').getByText(/Earlier requests synced after the checkpoint: 1/).waitFor();
      await first.locator('summary').click();
      await first.getByTestId('check-log').click();
      await check('filter').getByText(/Includes late arrivals/).waitFor();
      await rows.first().waitFor();
      assert.equal(await rows.count(), 1);
      assert.match(await rows.first().textContent(), /429/);
      assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
      assert.deepEqual(errors, []);
    } finally { await page.close(); }
  } finally { await srv.close(); }
}

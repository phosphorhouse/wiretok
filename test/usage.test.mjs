import { sandbox } from './isolated-home.mjs';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { execFileSync } from 'node:child_process';
import { runSyncAll } from '../src/collectors/index.mjs';
import assert from 'node:assert/strict';
import { openDatabase, closeDatabase, insertRequestBatch, getOverview, listSessions, listRequests, updateSettings, computeRequestCost, listAccounts, listModels, updateAccount, updateModel, runDedup, backfillTiming, runV03Migrations, runV04Migrations } from '../src/db/index.mjs';
import { normalizeIngestEvent } from '../src/server/ingest.mjs';
import { resolveModel, knownModelSet } from '../src/collectors/util.mjs';
import { syncLiveModels } from '../src/pricing/sync-models.mjs';

const base = { source_tool: 'codex', session_id: 'sample', model_id: 'gpt-6-astra', dedup_key: 'one', input_tokens: 1000, output_tokens: 100 };

export async function runUsageSuite(check) {
  const withDb = (name, fn) => check(name, async () => {
    const db = openDatabase(':memory:');
    try { await fn(db); } finally { closeDatabase(db); }
  });

  await withDb('Inclusive usage becomes disjoint buckets before aggregation and billing', (db) => {
    const event = normalizeIngestEvent({
      model: base.model_id, session_id: base.session_id, source_tool: 'codex',
      usage: { input_tokens: 1000, input_tokens_details: { cached_tokens: 600, cache_write_tokens: 100 },
        output_tokens: 100, output_tokens_details: { reasoning_tokens: 30 } },
    });
    insertRequestBatch(db, [event]);
    const row = listRequests(db).items[0];
    assert.deepEqual([row.input_tokens, row.output_tokens, row.context_tokens], [300, 70, 1000]);
    const expected = computeRequestCost({ ...base, input_tokens: 300, cache_read_tokens: 600, cache_write_tokens: 100, output_tokens: 70, reasoning_tokens: 30 });
    assert.equal(row.api_list_cost_usd, expected.api_list_cost_usd);
    const ov = getOverview(db);
    for (const r of [ov.kpis, ov.bySource[0], ov.timeseries[0], listAccounts(db)[0]]) {
      assert.equal(r.total_tokens, 1100);
      assert.equal(r.cache_hit_pct, 60);
    }
    assert.equal(listSessions(db).items[0].cache_hit_pct, 60);
    assert.equal(ov.rolling5h.tokens, 1100);
    assert.equal(ov.byModel[0].total_tokens, 1100);
  });

  await withDb('Newest reported limit beats the catalog and late history; explicit override wins', (db) => {
    insertRequestBatch(db, [
      { ...base, created_at: '2026-03-03T02:00:00Z', context_window: 256000, context_tokens: 218000 },
      { ...base, created_at: '2026-03-02T22:00:00Z', dedup_key: 'older', model_id: 'gpt-6-sol', context_window: 800000 },
    ]);
    const s = listSessions(db).items[0];
    assert.deepEqual([s.model_id, s.effective_context_window, s.utilization_pct, s.window_source], [base.model_id, 256000, 85.2, 'reported']);
    insertRequestBatch(db, [{ ...base, dedup_key: 'newest', created_at: '2026-03-03T03:00:00Z', context_window: 1100000, context_tokens: 240000 }]);
    const newest = listSessions(db).items[0];
    assert.deepEqual([newest.effective_context_window, newest.utilization_pct], [1100000, 21.8]);
    updateSettings(db, { context_window_overrides: { 'codex:*': 300000 } });
    assert.equal(listSessions(db).items[0].effective_context_window, 300000);
  });

  await withDb('Plan changes distinguish unknown charges from included usage and restore provider amounts', (db) => {
    const event = { ...base, account_id: 'sample', plan_type: 'api', model_id: 'no-rate' };
    insertRequestBatch(db, [event, { ...event, dedup_key: 'reported', provider_cost_usd: 0.21 }]);
    updateAccount(db, 'sample', { plan_type: 'subscription', monthly_fee_usd: 20 });
    assert.equal(getOverview(db).kpis.unbilled_requests, 0);
    assert.deepEqual(listRequests(db).items.map(r => r.billed_cost_usd), [0, 0]);
    updateAccount(db, 'sample', { plan_type: 'api' });
    assert.equal(getOverview(db).kpis.unbilled_requests, 1);
    assert.equal(listRequests(db).items.find(r => r.dedup_key === 'one').billed_cost_usd, null);
    assert.equal(listSessions(db).items[0].total_billed_cost_usd, 0.21);
  });

  await withDb('Null optional buckets are absent rather than explicit zeros', (db) => {
    insertRequestBatch(db, [normalizeIngestEvent({ ...base, uncached_input_tokens: null, context_tokens: null })]);
    const row = listRequests(db).items[0];
    assert.deepEqual([row.input_tokens, row.context_tokens], [1000, 1000]);
  });

  await withDb('New model names never inherit prefix rates, limits or a zero-dollar bill', (db) => {
    const model_id = 'gpt-6-astra-next';
    assert.equal(resolveModel('gpt-6-astra-free', new Set([base.model_id])).model_id, 'gpt-6-astra-free');
    for (const id of [model_id, 'gpt-6', 'new-provider-v9']) {
      const cost = computeRequestCost({ ...base, model_id: id });
      assert.equal(cost.model_id, id);
      assert.equal(cost.api_list_cost_usd, null);
      assert.equal(cost.billed_cost_usd, null);
    }
    insertRequestBatch(db, [{ ...base, model_id, provider_cost_usd: 0.125 }]);
    const row = listRequests(db).items[0];
    assert.equal(row.api_list_cost_usd, null);
    assert.equal(row.billed_cost_usd, 0.125);
    assert.equal(listModels(db, { modelId: model_id })[0].source, 'observed');
    updateModel(db, model_id, { input_per_1m: 4, output_per_1m: 8, context_window: 123000 });
    insertRequestBatch(db, [{ ...base, model_id, dedup_key: 'priced' }]);
    const ov = getOverview(db);
    assert.equal(ov.kpis.unpriced_requests, 1);
    assert.equal(ov.kpis.api_list_cost_usd, 0.0048);
    assert.equal(ov.kpis.billed_cost_usd, 0.1298);
    assert.equal(ov.perRequestStats.avg, 0.0048);
    assert.equal(ov.perRequestStats.p50, 0.0048);
    assert.equal(listSessions(db).items[0].unpriced_requests, 1);
  });

  await withDb('Feed entries without rates or limits cannot invent prices or windows', async (db) => {
    db.exec(`INSERT INTO models(model_id,source,updated_at) VALUES ('new-v5','lmspeed','old')`);
    const placeholder = listModels(db, { modelId: 'new-v5' })[0];
    assert.equal(placeholder.input_per_1m, null);
    assert.equal(placeholder.context_window, 0);
    const original = globalThis.fetch;
    try {
      globalThis.fetch = async (url) => url.includes('openrouter')
        ? Response.json({ data: [{ id: 'vendor/new-v4', pricing: { prompt: '0.000002', completion: '0.000008' } }] })
        : new Response('- [New V5](https://lmspeed.net/model/new-v5): context 512K');
      await syncLiveModels(db);
    } finally { globalThis.fetch = original; }
    insertRequestBatch(db, [{ ...base, model_id: 'new-v4' }, { ...base, model_id: 'new-v5', dedup_key: 'missing', session_id: 'other' }]);
    insertRequestBatch(db, [{ ...base, model_id: 'new-v4', cache_read_tokens: 80, dedup_key: 'no-cache-rate' }]);
    const rows = listRequests(db).items;
    assert.equal(rows.find(r => r.dedup_key === 'no-cache-rate').api_list_cost_usd, null);
    assert.equal(rows.find(r => r.dedup_key === 'one').api_list_cost_usd, 0.0028);
    assert.equal(rows.find(r => r.model_id === 'new-v5').api_list_cost_usd, null);
    const sessions = listSessions(db).items;
    assert.equal(sessions.find(s => s.model_id === 'new-v5').effective_context_window, 512000);
    const unknown = sessions.find(s => s.model_id === 'new-v4');
    assert.equal(unknown.effective_context_window, 0);
    assert.equal(unknown.utilization_pct, null);
    assert.equal(unknown.turns_until_compaction_eta, null);
  });

  await withDb('Calendar days follow browser timezone across midnight and daylight saving', (db) => {
    insertRequestBatch(db, ['2026-03-08T04:30:00Z', '2026-03-09T04:30:00Z'].map((created_at, i) => ({ ...base, created_at, dedup_key: `day-${i}` })));
    const days = timeZone => getOverview(db, { timeZone }).heatmap.map(r => r.date);
    assert.deepEqual(days('America/New_York'), ['2026-03-07', '2026-03-09']);
    assert.deepEqual(days('Asia/Tokyo'), ['2026-03-08', '2026-03-09']);
    assert.deepEqual(days('not-a-zone'), days('UTC'));
  });

  await withDb('Copilot full re-scan preserves 0.4.0 shutdown totals across catalog changes', async (db) => {
    const copilotSessionDir = path.join(sandbox, 'copilot-rescan');
    const fixture = path.join(copilotSessionDir, 'demo', 'events.jsonl');
    fs.mkdirSync(path.dirname(fixture), { recursive: true });
    const timestamp = '2026-06-10T12:00:00.000Z';
    const modelMetrics = {};
    // Persisted fields from running the 0.4.0 collector against this fixture.
    for (const [raw, model, cost] of [
      ['gpt-6-codex-max', 'gpt-6-codex', 0.003],
      ['claude-opus-5-5-thinking', 'claude-opus-5-5', 0.006],
    ]) {
      modelMetrics[raw] = { usage: { inputTokens: 1000, outputTokens: 100 } };
      db.prepare(`INSERT INTO requests (dedup_key, created_at, source_tool, session_id, model_raw, raw_model,
        model_id, input_tokens, output_tokens, api_list_cost_usd) VALUES (?, ?, 'copilot-cli', 'copilot:demo', ?, ?, ?, 1000, 100, ?)`)
        .run(`copilot:demo:shutdown:1:${model}`, timestamp, raw, raw, model, cost);
    }
    const shutdown = { type: 'session.shutdown', timestamp, data: { modelMetrics } };
    fs.writeFileSync(fixture, JSON.stringify(shutdown) + '\n');
    const scan = async () => {
      db.exec('DELETE FROM sync_cursors');
      const result = await runSyncAll(db, { sources: ['copilot-cli'], copilotSessionDir, useRustScanner: false, returnEvents: true });
      assert.deepEqual(result.errors, []);
      assert.equal(result.events.length, 2);
      const k = getOverview(db).kpis;
      assert.deepEqual([k.totalRequests, k.total_tokens, k.api_list_cost_usd], [2, 2200, 0.009]);
    };
    await scan();
    updateModel(db, 'claude-opus-5-5-thinking', { input_per_1m: 2, output_per_1m: 3 });
    await scan();
  });

  await withDb('Upgrading a 0.4.0 session retains a specific limit but not a fallback million', (db) => {
    db.exec(`ALTER TABLE sessions DROP COLUMN reported_context_window;
      INSERT INTO sessions(session_id, source_tool, primary_model_id, context_window, latest_context_tokens, started_at, last_event_at)
      VALUES ('old','codex','codex-next-v9',256000,218000,'2026-06-10','2026-06-10'),
             ('fallback','codex','unlisted',1000000,218000,'2026-06-10','2026-06-10')`);
    runV04Migrations(db);
    runV04Migrations(db);
    const sessions = listSessions(db).items;
    const old = sessions.find(s => s.session_id === 'old');
    assert.deepEqual([old.effective_context_window, old.utilization_pct], [256000, 85.2]);
    assert.equal(sessions.find(s => s.session_id === 'fallback').utilization_pct, null);
  });

  await withDb('OmniRoute late charges update request, session and pricing availability', async (db) => {
    const dbPath = path.join(sandbox, 'late-usage.sqlite');
    const src = new DatabaseSync(dbPath);
    const sync = async () => {
      const result = await runSyncAll(db, { sources: ['omniroute'], dbPath, useRustScanner: false });
      assert.deepEqual(result.errors, []);
      return result;
    };
    try {
      src.exec(`CREATE TABLE call_logs(id TEXT, timestamp TEXT, model TEXT, tokens_in INTEGER, tokens_out INTEGER, client_session_id TEXT);
        INSERT INTO call_logs VALUES ('one','2026-04-10T10:00:00.000Z','brand-new-v1',1000,100,'sample');
        CREATE TABLE usage_history(id INTEGER, timestamp TEXT, model TEXT, tokens_input INTEGER, tokens_output INTEGER, provider_cost_usd REAL)`);
      await sync();
      assert.equal(getOverview(db).kpis.unbilled_requests, 1);
      src.exec(`INSERT INTO usage_history VALUES (1,'2026-04-10T10:00:00.000Z','brand-new-v1',1000,100,0.42)`);
      assert.equal((await sync()).costUpdatesApplied, 1);
      assert.equal(listRequests(db).items[0].billed_cost_usd, 0.42);
      assert.equal(listSessions(db).items[0].total_billed_cost_usd, 0.42);
      assert.equal(getOverview(db).kpis.unbilled_requests, 0);
      assert.equal(getOverview(db).kpis.unpriced_requests, 1);
      // A tier-only update is not a charge. A later zero-dollar provider quote is.
      src.exec(`INSERT INTO call_logs VALUES ('two','2026-04-10T10:00:05.000Z','brand-new-v2',1000,100,'second')`);
      await sync();
      src.exec(`ALTER TABLE usage_history ADD COLUMN service_tier TEXT;
        INSERT INTO usage_history VALUES (2,'2026-04-10T10:00:05.000Z','brand-new-v2',1000,100,NULL,'fast')`);
      await sync();
      assert.equal(getOverview(db).kpis.unbilled_requests, 1);
      src.exec(`INSERT INTO usage_history VALUES (3,'2026-04-10T10:00:05.000Z','brand-new-v2',1000,100,0,'fast')`);
      await sync();
      assert.equal(getOverview(db).kpis.unbilled_requests, 0);
    } finally { src.close(); }
  });

  for (const mode of ['dedup', 'backfill']) {
    await withDb(`A proxy charge merged by ${mode} is billed but still lacks a list quote`, async (db) => {
      const event = { ...base, model_id: 'brand-new-v1', response_id: 'resp_merge', plan_type: 'api' };
      insertRequestBatch(db, [event, { ...event, source_tool: 'omniroute', session_id: 'proxy', dedup_key: 'proxy', provider_cost_usd: 0.33 }]);
      if (mode === 'dedup') runDedup(db, { dryRun: false, skipBackup: true });
      else await backfillTiming(db, { sources: ['none'] });
      const rows = listRequests(db).items;
      assert.equal(rows.length, 1);
      assert.deepEqual([rows[0].api_list_cost_usd, rows[0].billed_cost_usd], [null, 0.33]);
      assert.equal(getOverview(db).kpis.unbilled_requests, 0);
    });
  }

  await withDb('Display variants use a known price without collapsing distinct catalog entries', (db) => {
    const known = knownModelSet(db);
    const model = resolveModel('Claude Opus 5.5 (Thinking)', known);
    assert.equal(model.model_id, 'claude-opus-5-5');
    assert.equal(computeRequestCost({ ...base, ...model }).api_list_cost_usd, 0.006);
    const display = normalizeIngestEvent({ ...base, model_id: 'Claude Opus 5.5 (Thinking)' });
    insertRequestBatch(db, [display]);
    assert.equal(listRequests(db).items[0].api_list_cost_usd, 0.006);
    known.add('future-v9');
    for (const suffix of ['thinking', 'standard']) assert.equal(resolveModel(`future-v9-${suffix}`, known).model_id, 'future-v9');
    known.add('future-v9-thinking');
    for (const id of ['future-v9-thinking', 'future-v9-free', 'next-v10-thinking']) assert.equal(resolveModel(id, known).model_id, id);
  });

  await check('Models CLI distinguishes missing catalog rates from free rates', () => {
    const file = path.join(sandbox, 'cli-models.sqlite');
    const db = openDatabase(file);
    try {
      insertRequestBatch(db, [{ ...base, model_id: 'fixture-unknown' }]);
      updateModel(db, 'fixture-free', { input_per_1m: 0, output_per_1m: 0 });
    } finally { closeDatabase(db, file); }
    const out = execFileSync(process.execPath, ['--no-warnings', 'bin/wiretok.mjs', 'models', '--db', file, '--q', 'fixture-'], { encoding: 'utf8' });
    assert.match(out, /fixture-unknown.*--\s+--\s+--\s+1\s+Unknown/);
    assert.match(out, /fixture-free.*\$0/);
    assert.doesNotMatch(out, /\$(null|undefined|NaN)/);
  });

  await withDb('Calendar costs carry missing quote counts for unknown and mixed days', (db) => {
    const missing = { ...base, model_id: 'unknown-new', created_at: '2026-03-03T02:00:00Z' };
    insertRequestBatch(db, [missing, { ...missing, created_at: '2026-03-04T02:00:00Z', dedup_key: 'two' },
      { ...base, created_at: '2026-03-04T04:00:00Z', dedup_key: 'three' }]);
    const ov = getOverview(db);
    for (const days of [ov.heatmap, ov.timeseries]) {
      assert.deepEqual(days.map(d => [d.requests, d.unpriced_requests]), [[1, 1], [2, 1]]);
    }
  });

  await withDb('Requests and sessions ignore a legacy placeholder window during offline collection', async (db) => {
    db.exec(`INSERT INTO models(model_id,source,updated_at) VALUES ('no-spec','lmspeed','old')`);
    const ingestFile = path.join(sandbox, 'usage-fixture.jsonl');
    fs.writeFileSync(ingestFile, JSON.stringify({ ...base, model_id: 'no-spec', input_tokens: 200000 }) + '\n');
    const result = await runSyncAll(db, { sources: ['ingest'], ingestFile, useRustScanner: false });
    assert.deepEqual(result.errors, []);
    const row = listRequests(db).items[0];
    assert.equal(row.context_tokens, 200000);
    assert.equal(row.context_pct, null);
    assert.equal(listSessions(db).items[0].utilization_pct, null);
  });

  await withDb('Explicit API bills survive a round trip through an included plan', (db) => {
    const event = { ...base, account_id: 'amount', plan_type: 'api' };
    insertRequestBatch(db, [normalizeIngestEvent({ ...event, billed_cost_usd: 0.7 }),
      { ...event, dedup_key: 'free', billed_cost_usd: 0 },
      { ...event, dedup_key: 'unlisted', model_id: 'next-model', billed_cost_usd: 0.2, provider_cost_usd: 0.4 }]);
    updateAccount(db, 'amount', { plan_type: 'subscription' });
    assert.equal(getOverview(db).kpis.billed_cost_usd, 0);
    updateAccount(db, 'amount', { plan_type: 'api' });
    const rows = listRequests(db).items;
    assert.equal(rows.find(r => r.dedup_key === 'one').billed_cost_usd, 0.7);
    assert.equal(rows.find(r => r.dedup_key === 'free').billed_cost_usd, 0);
    assert.equal(rows.find(r => r.dedup_key === 'unlisted').billed_cost_usd, 0.2);
    assert.equal(getOverview(db).kpis.unbilled_requests, 0);
    assert.equal(listSessions(db).items[0].total_billed_cost_usd, 0.9);
  });

  await withDb('Final usage and plan changes retain an unlisted explicit zero bill', (db) => {
    const event = { ...base, account_id: 'stream', plan_type: 'api', model_id: 'new-model' };
    insertRequestBatch(db, [{ ...event, billed_cost_usd: 0 }]);
    insertRequestBatch(db, [{ ...event, output_tokens: 400 }]);
    assert.equal(listRequests(db).items[0].billed_cost_usd, 0);
    updateAccount(db, 'stream', { plan_type: 'free' });
    updateAccount(db, 'stream', { plan_type: 'api' });
    assert.equal(getOverview(db).kpis.unbilled_requests, 0);
    assert.equal(listRequests(db).items[0].billed_cost_usd, 0);
  });

  await withDb('Upgrade preserves existing API bills different from provider or list rates', (db) => {
    insertRequestBatch(db, [{ ...base, account_id: 'legacy', billed_cost_usd: 0.7, provider_cost_usd: 0.5 }]);
    db.exec(`ALTER TABLE requests DROP COLUMN explicit_billed_cost_usd`);
    runV03Migrations(db);
    runV03Migrations(db);
    updateAccount(db, 'legacy', { plan_type: 'subscription' });
    updateAccount(db, 'legacy', { plan_type: 'api' });
    assert.equal(listRequests(db).items[0].billed_cost_usd, 0.7);
  });

  await withDb('Merged explicit bills take precedence over estimates and survive plan changes', (db) => {
    const event = { ...base, account_id: 'merged', plan_type: 'api', response_id: 'resp_quoted' };
    insertRequestBatch(db, [event, { ...event, source_tool: 'omniroute', session_id: 'proxy',
      dedup_key: 'proxy', provider_cost_usd: 0.5, billed_cost_usd: 0.3 }]);
    runDedup(db, { dryRun: false, skipBackup: true });
    assert.equal(getOverview(db).kpis.billed_cost_usd, 0.3);
    updateAccount(db, 'merged', { plan_type: 'subscription' });
    updateAccount(db, 'merged', { plan_type: 'api' });
    assert.equal(getOverview(db).kpis.billed_cost_usd, 0.3);
  });
}

import assert from 'node:assert/strict';
import { openDatabase, closeDatabase, insertRequestBatch, getOverview, listSessions, listRequests, updateSettings, computeRequestCost, listAccounts, updateModel } from '../src/db/index.mjs';
import { normalizeIngestEvent } from '../src/server/ingest.mjs';
import { resolveModel } from '../src/collectors/util.mjs';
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
    updateSettings(db, { context_window_overrides: { 'codex:*': 300000 } });
    assert.equal(listSessions(db).items[0].effective_context_window, 300000);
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
    for (const s of listSessions(db).items) {
      assert.equal(s.effective_context_window, 0);
      assert.equal(s.utilization_pct, null);
      assert.equal(s.turns_until_compaction_eta, null);
    }
  });

  await withDb('Calendar days follow browser timezone across midnight and daylight saving', (db) => {
    insertRequestBatch(db, ['2026-03-08T04:30:00Z', '2026-03-09T04:30:00Z'].map((created_at, i) => ({ ...base, created_at, dedup_key: `day-${i}` })));
    const days = timeZone => getOverview(db, { timeZone }).heatmap.map(r => r.date);
    assert.deepEqual(days('America/New_York'), ['2026-03-07', '2026-03-09']);
    assert.deepEqual(days('Asia/Tokyo'), ['2026-03-08', '2026-03-09']);
    assert.deepEqual(days('not-a-zone'), days('UTC'));
  });
}
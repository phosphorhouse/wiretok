import { withV03Context } from './v03-context.mjs';
import assert from 'node:assert/strict';
import { insertRequestBatch, openDatabase, retagLegacy, syncLiveModels } from '../src/db/index.mjs';
import { correlationCases } from './v03-correlation.mjs';
import { harnessCases } from './v03-harnesses.mjs';
import { apiCases } from './v03-api.mjs';
import { autoCompactCases } from './v03-autocompact.mjs';

export async function runV03RegressionSuite(check) {
  await withV03Context(check, async context => {
    await autoCompactCases(context);
    await correlationCases(context);
    await harnessCases(context);
    await apiCases(context);
    await check('Retagging unattributed history leaves owned requests and sessions unchanged', () => {
      const db = openDatabase(':memory:');
      try {
        const accounts = ['legacy_unattributed', 'unknown', 'already-owned'];
        insertRequestBatch(db, accounts.map((account_id, i) => ({
          source_tool: 'codex', account_id, session_id: 's' + i, dedup_key: 'r' + i,
          created_at: '2025-01-01T00:00:00Z', era: 'pre_milestone', input_tokens: 100 + i,
        })));
        const result = retagLegacy(db, { accountId: 'new-owner', onlyUnattributed: true });
        assert.deepEqual([result.updatedRequests, result.updatedSessions], [2, 2]);
        for (const rows of [
          db.prepare('SELECT account_id FROM requests ORDER BY session_id').all(),
          db.prepare('SELECT account_id FROM sessions ORDER BY session_id').all(),
        ]) {
          assert.deepEqual(rows.map(r => r.account_id), ['new-owner', 'new-owner', 'already-owned']);
        }
      } finally {
        db.close();
      }
    });
    await check('Offline model sync preserves non-custom prices for a seeded model', async () => {
      const db = openDatabase(':memory:');
      const fetchBefore = globalThis.fetch;
      try {
        const changed = db.prepare(`UPDATE models SET input_per_1m=17.25, output_per_1m=39.5
          WHERE model_id='gpt-6-astra' AND is_custom=0`).run();
        assert.equal(changed.changes, 1);
        globalThis.fetch = async () => { throw new Error('fixture: offline'); };
        const result = await syncLiveModels(db);
        assert.equal(result.offline, true);
        assert.equal(result.upsertedCount, 0);
        const row = db.prepare("SELECT is_custom, input_per_1m, output_per_1m FROM models WHERE model_id='gpt-6-astra' LIMIT 1").get();
        assert.deepEqual([row.is_custom, row.input_per_1m, row.output_per_1m], [0, 17.25, 39.5]);
      } finally {
        globalThis.fetch = fetchBefore;
        db.close();
      }
    });
  });
}

if (import.meta.main) {
  let passed = 0;
  let failed = 0;
  await runV03RegressionSuite(async (name, fn) => {
    try {
      await fn();
      passed++;
      console.log('  [PASS]', name);
    } catch (err) {
      failed++;
      console.error('  [FAIL]', name, '\n', err);
    }
  });
  console.log(`v0.3 regression: ${passed}/${passed + failed} checks passed, ${failed} failed`);
  process.exitCode = failed ? 1 : 0;
}

import assert from 'node:assert/strict';
import fs from 'node:fs';
import { writeFile } from 'node:fs/promises';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { mock } from 'node:test';
import { collectOpencode, runSyncAll } from '../src/collectors/index.mjs';
import { openDatabase, insertRequestBatch, runDedup } from '../src/db/index.mjs';

const model = 'gemini-4-carbon';
const iso = (ms) => new Date(ms).toISOString();

async function withMemory(fn) {
  const db = openDatabase(':memory:');
  try {
    await fn(db);
  } finally {
    db.close();
  }
}

async function sync(db, source, options) {
  const result = await runSyncAll(db, {
    sources: [source], useRustScanner: false, fetchLiveUsage: false, ...options,
  });
  assert.deepEqual(result.errors, []);
  return result.syncedCounts[source];
}

async function readApi(base, resource) {
  const target = new URL(resource, base);
  assert.equal(target.hostname, '127.0.0.1');
  const res = await fetch(target, { redirect: 'error', signal: AbortSignal.timeout(5000) });
  assert.equal(res.status, 200, resource);
  return res.json();
}

function omniFixture(root, name) {
  const dbPath = path.join(root, name + '.sqlite');
  const src = new DatabaseSync(dbPath);
  src.exec(`
    CREATE TABLE usage_history (id INTEGER PRIMARY KEY, timestamp TEXT, model TEXT,
      tokens_input INTEGER, tokens_output INTEGER, provider_cost_usd REAL);
    CREATE TABLE call_logs (id TEXT PRIMARY KEY, timestamp TEXT, model TEXT,
      tokens_in INTEGER, tokens_out INTEGER, path TEXT, source_format TEXT, client_session_id TEXT);
  `);
  const usage = src.prepare('INSERT INTO usage_history VALUES (?, ?, ?, ?, ?, ?)');
  const call = src.prepare('INSERT INTO call_logs VALUES (?, ?, ?, ?, ?, ?, ?, ?)');
  return { dbPath, usage, call, close: () => src.close() };
}

function rows(db, sql) {
  return db.prepare(sql).all().map((r) => ({ ...r }));
}

export async function correlationCases({ check, root, withServer }) {
  await check('OmniRoute waits for both tables to settle before accounting for a turn', () => withMemory(async (db) => {
    const fixture = omniFixture(root, 'omni-cutoff');
    const t = Date.now();
    let clock = t;
    const now = mock.method(Date, 'now', () => clock);
    try {
      fixture.usage.run(1, iso(t - 500), model, 1000, 200, 0.125);
      fixture.call.run('turn', iso(t - 200), model, 1000, 200, '/v1/responses', 'responses', 'editor');
      const opts = { dbPath: fixture.dbPath, settleMs: 3000 };
      assert.equal(await sync(db, 'omniroute', opts), 0, 'unsettled usage must not advance its cursor');
      clock += 3001;
      assert.equal(await sync(db, 'omniroute', opts), 1);
      assert.equal(await sync(db, 'omniroute', opts), 0, 'replaying the settled tick is idempotent');
      assert.deepEqual(rows(db, 'SELECT dedup_key, input_tokens, output_tokens, provider_cost_usd FROM requests'), [
        { dedup_key: 'omr:cl:turn', input_tokens: 1000, output_tokens: 200, provider_cost_usd: 0.125 },
      ]);
      assert.deepEqual(rows(db, `SELECT session_id, total_requests, total_input_tokens, total_output_tokens,
        total_billed_cost_usd FROM sessions`), [{
        session_id: 'omr:editor', total_requests: 1, total_input_tokens: 1000,
        total_output_tokens: 200, total_billed_cost_usd: 0.125,
      }]);
    } finally {
      now.mock.restore();
      fixture.close();
    }
  }));

  await check('OmniRoute matches a late usage row against an already committed call', () => withMemory(async (db) => {
    const fixture = omniFixture(root, 'omni-lookback');
    try {
      const t = Date.now() - 10000;
      const opts = { dbPath: fixture.dbPath, settleMs: 3000 };
      fixture.call.run('earlier', iso(t), model, 700, 45, '/v1/responses', 'responses', 'prior');
      assert.equal(await sync(db, 'omniroute', opts), 1);
      fixture.usage.run(1, iso(t - 300), model, 700, 45, null);
      fixture.usage.run(2, iso(t - 320), model, 700, 46, null);
      assert.equal(await sync(db, 'omniroute', opts), 1, 'only the unmatched usage may be emitted');
      assert.deepEqual(rows(db, 'SELECT dedup_key, output_tokens FROM requests ORDER BY id'), [
        { dedup_key: 'omr:cl:earlier', output_tokens: 45 },
        { dedup_key: 'omr:uh:2', output_tokens: 46 },
      ]);
    } finally {
      fixture.close();
    }
  }));

  await check('OmniRoute probe classification and default API visibility', () => withServer(async ({ db, url }) => {
    const fixture = omniFixture(root, 'omni-probes');
    try {
      const t = iso(Date.now() - 10000);
      const probes = [
        ['conn', 'connection-test', '/v1/responses', 'responses', 10, 2],
        ['sync', 'model-sync', '/v1/responses', 'responses', 10, 2],
        ['provider', model, '/api/providers/example', 'responses', 10, 2],
        ['format', model, '/v1/responses', 'test', 10, 2],
        ['empty', model, '/v1/responses', 'responses', 0, 0],
      ];
      for (const [id, mid, endpoint, fmt, input, output] of probes) {
        fixture.call.run(id, t, mid, input, output, endpoint, fmt, 'health');
      }
      fixture.call.run('real', t, model, 110, 12, '/v1/responses', 'responses', 'client');
      assert.equal(await sync(db, 'omniroute', { dbPath: fixture.dbPath }), 6);
      const visible = await readApi(url, '/api/requests');
      assert.deepEqual(visible.rows.map((r) => [r.dedup_key, r.is_probe]), [['omr:cl:real', 0]]);
      const all = await readApi(url, '/api/requests?includeProbes=1');
      assert.equal(all.total, 6);
      assert.deepEqual(all.rows.filter((r) => r.is_probe === 1).map((r) => r.dedup_key).sort(),
        probes.map(([id]) => 'omr:cl:' + id).sort());
      const normal = (await readApi(url, '/api/overview')).kpis;
      const expanded = (await readApi(url, '/api/overview?includeProbes=1')).kpis;
      assert.deepEqual([normal.requests, normal.total_tokens], [1, 122]);
      assert.deepEqual([expanded.requests, expanded.total_tokens], [6, 170]);
    } finally {
      fixture.close();
    }
  }));

  await check('OpenCode reads both schemas once and preserves only new turns across forks', () => withMemory(async (db) => {
    const opencodeDb = path.join(root, 'opencode.sqlite');
    const src = new DatabaseSync(opencodeDb);
    try {
      src.exec(`CREATE TABLE message (id TEXT PRIMARY KEY, session_id TEXT, time_created INTEGER, data TEXT);
        CREATE TABLE session_v2 (id TEXT PRIMARY KEY, parent_id TEXT, fork_session_id TEXT);
        CREATE TABLE session_message (id TEXT PRIMARY KEY, session_id TEXT, type TEXT,
          time_created INTEGER, time_updated INTEGER, data TEXT);
        INSERT INTO session_v2 VALUES ('original', NULL, NULL), ('fork', NULL, 'original');`);
      const t = Date.now() - 20000;
      const payload = (start) => JSON.stringify({ role: 'assistant', modelID: model, tokens: { input: 50, output: 20 },
        time: { created: start, completed: start + 1000 } });
      src.prepare('INSERT INTO message VALUES (?, ?, ?, ?)').run('msg_one', 'original', t, payload(t));
      const v2 = src.prepare("INSERT INTO session_message VALUES (?, ?, 'assistant', ?, ?, ?)");
      v2.run('msg_one', 'original', t, t, payload(t));
      const both = collectOpencode(db, { opencodeDb });
      assert.deepEqual(both.errors, []);
      assert.deepEqual(both.events.map((r) => r.dedup_key), ['opencode:msg_one'], 'before storage uniqueness can hide double emission');
      assert.equal(await sync(db, 'opencode', { opencodeDb }), 1);
      // A clone gets a fresh database creation time and message ID, but copies the embedded turn time.
      v2.run('msg_clone', 'fork', t + 4000, t + 4000, payload(t));
      assert.equal(await sync(db, 'opencode', { opencodeDb }), 0);
      v2.run('msg_new', 'fork', t + 8000, t + 8000, payload(t + 8000));
      assert.equal(await sync(db, 'opencode', { opencodeDb }), 1);
      assert.deepEqual(rows(db, 'SELECT dedup_key, session_id FROM requests ORDER BY id'), [
        { dedup_key: 'opencode:msg_one', session_id: 'original' },
        { dedup_key: 'opencode:msg_new', session_id: 'fork' },
      ]);
    } finally {
      src.close();
    }
  }));

  for (const client of ['codex', 'claude-code', 'opencode']) {
    await check(client + ' plus OmniRoute yields one billed turn and two inspectable hops', () => withServer(async ({ db, url }) => {
      const t = Date.now() - 10000;
      const turn = { model_id: model, input_tokens: 1000, output_tokens: 100, billed_cost_usd: 0.12 };
      db.prepare('UPDATE models SET input_per_1m=2, output_per_1m=10, request_fee_usd=0 WHERE model_id=?').run(model);
      insertRequestBatch(db, [
        { ...turn, source_tool: 'omniroute', session_id: 'proxy', dedup_key: 'omr:cl:hop', created_at: iso(t + 350), ttft_ms: 310 },
        { ...turn, source_tool: client, session_id: 'client', dedup_key: client + ':turn', created_at: iso(t) },
      ]);
      runDedup(db, { dryRun: false, skipBackup: true });
      const visible = await readApi(url, '/api/requests');
      assert.deepEqual(visible.rows.map((r) => r.source_tool), [client]);
      const canonical = visible.rows[0];
      assert.equal(canonical.merged_hop?.count, 1);
      assert.equal(canonical.merged_hop.source_tool, 'omniroute');
      assert.equal(canonical.merged_hop.ttft_ms, 310);
      const raw = await readApi(url, '/api/requests?includeRawHops=1');
      assert.equal(raw.rows.length, 2);
      const hop = raw.rows.find((r) => r.source_tool === 'omniroute');
      assert.equal(hop?.merged_into_id, canonical.id);
      assert.deepEqual(canonical.merged_hop.hop_ids, [hop.id]);
      const kpis = (await readApi(url, '/api/overview')).kpis;
      assert.deepEqual([kpis.requests, kpis.total_tokens, kpis.api_list_cost_usd, kpis.billed_cost_usd], [1, 1100, 0.003, 0.12]);
      const { sessions } = await readApi(url, '/api/sessions');
      const sum = (key) => sessions.reduce((n, row) => n + row[key], 0);
      assert.deepEqual([sum('total_requests'), sum('total_input_tokens'), sum('total_output_tokens'),
        sum('total_api_list_cost_usd'), sum('total_billed_cost_usd')], [1, 1000, 100, 0.003, 0.12]);
    }));
  }

  await check('Codex times generation, not the 7 ms after tool output', () => withMemory(async (db) => {
    const dir = path.join(root, 'codex-speed');
    fs.mkdirSync(dir);
    const t = Date.now() - 10000;
    const frames = [
      [0, 'turn_context', { model }],
      [100, 'event_msg', { type: 'task_started' }],
      [2100, 'response_item', { type: 'custom_tool_call' }],
      [4100, 'response_item', { type: 'custom_tool_call_output' }],
      [4107, 'event_msg', { type: 'token_count', info: { last_token_usage: { input_tokens: 40, output_tokens: 100 } } }],
    ];
    await writeFile(path.join(dir, 'turn.jsonl'), frames.map(([dt, type, payload]) =>
      JSON.stringify({ timestamp: iso(t + dt), type, payload })).join('\n') + '\n');
    assert.equal(await sync(db, 'codex', { codexSessionsDir: dir }), 1);
    assert.deepEqual(rows(db, 'SELECT latency_ms, completed_at, tok_per_sec FROM requests'), [
      { latency_ms: 2000, completed_at: iso(t + 2100), tok_per_sec: 50 },
    ]);
  }));

  await check('SQLite preserves rejected speeds, even when rate inference would otherwise be possible', () => withMemory(async (db) => {
    const event = { source_tool: 'codex', model_id: model, output_tokens: 100 };
    insertRequestBatch(db, [
      { ...event, dedup_key: 'short', latency_ms: 7, tok_per_sec: null },
      { ...event, dedup_key: 'rejected', latency_ms: 500, tok_per_sec: null },
      { ...event, dedup_key: 'infer', latency_ms: 500 },
    ]);
    const timing = rows(db, 'SELECT dedup_key, tok_per_sec, speed_confidence FROM requests ORDER BY id');
    assert.deepEqual(timing.map((r) => [r.dedup_key, r.tok_per_sec]), [['short', null], ['rejected', null], ['infer', 200]]);
    assert.ok(['low', 'unknown'].includes(timing[0].speed_confidence));
    assert.ok(['low', 'unknown'].includes(timing[1].speed_confidence));
  }));
}

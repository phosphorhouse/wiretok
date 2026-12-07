import assert from 'node:assert/strict';
import fs from 'node:fs';
import { writeFile } from 'node:fs/promises';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { parseJson } from './isolated-home.mjs';
import { openDatabase, listSessions, insertRequestBatch, updateSettings } from '../src/db/index.mjs';
import { runSyncAll, collectPassiveIntel, collectSillyTavern } from '../src/collectors/index.mjs';
import { safeReadText } from '../src/collectors/util.mjs';

const baseTime = Date.parse('2026-07-18T12:00:00Z');
const iso = (seconds) => new Date(baseTime + seconds * 1000).toISOString();
const model = 'gemini-4-neon';

function writeRows(file, rows) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.appendFileSync(file, rows.map((r) => JSON.stringify(r)).join('\n') + '\n');
}

function editSource(file, fn) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const db = new DatabaseSync(file);
  try {
    fn(db);
  } finally {
    db.close();
  }
}

async function sync(db, sources, opts) {
  const result = await runSyncAll(db, {
    ...opts, sources, fetchLiveUsage: false, useRustScanner: false,
  });
  assert.deepEqual(result.errors, []);
  return result;
}

function assertFields(row, expected) {
  assert.ok(row, 'missing fixture record');
  for (const [field, value] of Object.entries(expected)) {
    assert.deepEqual(row[field], value, field);
  }
}

function persistedTelemetry(db) {
  return [
    db.prepare('SELECT * FROM requests LIMIT 200').all(),
    db.prepare('SELECT * FROM sessions LIMIT 200').all(),
    db.prepare('SELECT * FROM accounts LIMIT 200').all(),
    db.prepare('SELECT * FROM sync_cursors LIMIT 200').all(),
    db.prepare('SELECT * FROM meta LIMIT 200').all(),
    db.prepare('SELECT * FROM quota_snapshots LIMIT 200').all(),
  ];
}

export async function harnessCases({ root, check }) {
  const withDb = (name, fn) => check(name, async () => {
    const db = openDatabase(':memory:');
    try {
      await fn(db);
    } finally {
      db.close();
    }
  });

  await withDb('Antigravity direct model and checkpoint state survive incremental syncs', async (db) => {
    const dir = path.join(root, 'antigravity');
    const transcript = path.join(dir, 'brain', 'ctx-demo', '.system_generated', 'logs', 'transcript.jsonl');
    const opts = { antigravityRoots: [{ tool: 'antigravity', dir }], hookFile: path.join(dir, 'no-hooks.jsonl') };
    const planner = (step, input) => ({
      type: 'PLANNER_RESPONSE', step_index: step, created_at: iso(step), model,
      input_tokens: input, output_tokens: 10, cache_read_tokens: 0,
    });
    const tick = () => sync(db, ['antigravity'], opts);
    const session = () => listSessions(db).items[0];

    writeRows(transcript, [
      { type: 'USER_INPUT', created_at: iso(0), content: '0123456789abcdef' },
      planner(1, 1004),
    ]);
    await tick();
    const first = db.prepare('SELECT model_id, meta_json FROM requests').get();
    assert.equal(first.model_id, model);
    assert.equal(parseJson(first.meta_json, 'first.meta_json').model_source, 'transcript_model');
    assertFields(session(), {
      instructions_tokens: 1000, conversation_tokens: 4, free_tokens: 523284,
      effective_context_window: 524288, nominal_context_window: 1048576, window_source: 'harness_default',
      compaction_count: 0, compacted_since_last_response: false,
    });

    writeRows(transcript, [
      { type: 'CHECKPOINT', step_index: 2, created_at: iso(2), input_tokens: 575000, cache_read_tokens: 25000, output_tokens: 40 },
      { type: 'CHECKPOINT', step_index: 3, created_at: iso(3), input_tokens: 400000, cache_read_tokens: 10000, output_tokens: 50 },
    ]);
    await tick();
    assertFields(session(), {
      compaction_count: 2, last_compaction_at: iso(3), last_compaction_step: 3,
      last_compaction_summary_tokens: 50, observed_compaction_peak: 600000,
      compacted_since_last_response: true, latest_context_tokens: 1050,
      effective_context_window: 600000, window_source: 'calibrated',
    });

    writeRows(transcript, [
      { type: 'USER_INPUT', created_at: iso(4), content: '01234567' },
      planner(5, 1052), planner(6, 1152), planner(7, 1352),
    ]);
    await tick();
    assertFields(session(), {
      compacted_since_last_response: false, compaction_count: 2, instructions_tokens: 1000,
      conversation_tokens: 352, free_tokens: 598648, avg_turn_growth_tokens: 167,
      turns_until_compaction_eta: 3584,
    });
    const pair = { ['antigravity:' + model]: 8000 };
    const byModel = { [model]: 7000 };
    const bySource = { 'antigravity:*': 6000 };
    for (const [overrides, expected] of [
      [{ ...pair, ...byModel, ...bySource }, 8000],
      [{ ...byModel, ...bySource }, 7000],
      [bySource, 6000],
    ]) {
      updateSettings(db, { context_window_overrides: overrides });
      assertFields(session(), { effective_context_window: expected, window_source: 'override', free_tokens: expected - 1352 });
    }
    updateSettings(db, { context_window_overrides: {} });
    assertFields(session(), { effective_context_window: 600000, window_source: 'calibrated' });

    insertRequestBatch(db, [{
      dedup_key: 'seed-fallback', source_tool: 'cursor', session_id: 'seed-only', model_id: model,
      created_at: iso(8), input_tokens: 10, output_tokens: 5,
    }]);
    assertFields(listSessions(db, { sourceTool: 'cursor' }).items[0], {
      effective_context_window: 1048576, window_source: 'model_seed',
    });
  });

  await withDb('Cherry Studio imports split usage, reported USD, and first-token timing', async (db) => {
    const cherryDb = path.join(root, 'cherry', 'Data', 'cherrystudio.sqlite');
    editSource(cherryDb, (src) => {
      src.exec(`CREATE TABLE ai_usage_record(id TEXT, created_at INTEGER, model_id TEXT, source_id TEXT,
        input_tokens INTEGER, cache_read_tokens INTEGER, output_tokens INTEGER, reasoning_tokens INTEGER,
        time_first_token_ms INTEGER, time_completion_ms INTEGER, cost REAL, cost_currency TEXT)`);
      src.prepare('INSERT INTO ai_usage_record VALUES (?,?,?,?,?,?,?,?,?,?,?,?)')
        .run('usage1', baseTime, model, 'topic1', 100, 20, 24, 4, 300, 1300, 0.125, 'USD');
    });
    const result = await sync(db, ['cherry-studio'], { cherryDb });
    assert.equal(result.syncedCounts['cherry-studio'], 1);
    assertFields(db.prepare('SELECT * FROM requests LIMIT 1').get(), {
      dedup_key: 'cherry:usage1', source_tool: 'cherry-studio', model_id: model, session_id: 'cherry:topic1',
      input_tokens: 80, output_tokens: 20, cache_read_tokens: 20, reasoning_tokens: 4,
      ttft_ms: 300, latency_ms: 1300, tok_per_sec: 24, reported_cost_usd: 0.125,
    });
  });

  await withDb('Cursor bubble usage resolves its model from the parent composer', async (db) => {
    const cursorDb = path.join(root, 'cursor', 'User', 'globalStorage', 'state.vscdb');
    editSource(cursorDb, (src) => {
      src.exec('CREATE TABLE cursorDiskKV(key TEXT PRIMARY KEY, value BLOB)');
      const put = src.prepare('INSERT INTO cursorDiskKV VALUES (?, ?)');
      put.run('composerData:thread', JSON.stringify({ composerId: 'thread', modelConfig: { modelName: model } }));
      put.run('bubbleId:thread:reply', Buffer.from(JSON.stringify({
        tokenCount: { inputTokens: 50, outputTokens: 16, cachedTokens: 7 },
        timingInfo: { clientStartTime: baseTime, clientEndTime: baseTime + 800 },
      })));
    });
    const result = await sync(db, ['cursor'], { cursorDb });
    assert.equal(result.syncedCounts.cursor, 1);
    assertFields(db.prepare('SELECT * FROM requests LIMIT 1').get(), {
      dedup_key: 'cursor:bubble:thread:reply', session_id: 'cursor:thread', model_id: model,
      input_tokens: 50, output_tokens: 16, cache_read_tokens: 7, latency_ms: 800, tok_per_sec: 20,
    });
  });

  await withDb('Copilot CLI joins turn usage with workspace.yaml metadata', async (db) => {
    const copilotSessionDir = path.join(root, 'copilot', 'session-state');
    const dir = path.join(copilotSessionDir, 'folder');
    writeRows(path.join(dir, 'events.jsonl'), [
      { type: 'session.start', timestamp: iso(0), data: { selectedModel: model } },
      { type: 'assistant.turn_start', timestamp: iso(1), data: { turnId: 't1' } },
      { type: 'assistant.usage', timestamp: iso(3), id: 'u1', data: { usage: { inputTokens: 11, outputTokens: 14 } } },
    ]);
    await writeFile(path.join(dir, 'workspace.yaml'), 'id: yaml-id\ncwd: /fixture/work\nsummary: fixture review\n');
    await sync(db, ['copilot-cli'], { copilotSessionDir });
    assertFields(db.prepare('SELECT * FROM requests LIMIT 1').get(), {
      session_id: 'copilot:yaml-id', model_id: model, input_tokens: 11, output_tokens: 14, latency_ms: 2000,
    });
    assertFields(db.prepare('SELECT * FROM sessions LIMIT 1').get(), { workspace: '/fixture/work', title: 'fixture review' });
  });

  await withDb('SillyTavern persists usage but no chat prose or user turns', async (db) => {
    const sillytavernDir = path.join(root, 'sillytavern');
    const prose = 'fixture prose forbidden in telemetry';
    writeRows(path.join(sillytavernDir, 'data', 'user', 'chats', 'fiction', 'chat.jsonl'), [
      { chat_metadata: {}, character_name: 'Narrator' },
      { is_user: true, mes: prose, extra: { token_count: 999 } },
      { is_user: false, mes: prose, gen_started: iso(0), gen_finished: iso(2),
        extra: { model, api: 'local', token_count: 18, prompt_tokens: 23 } },
    ]);
    const preview = collectSillyTavern(db, { sillytavernDir });
    assert.deepEqual(preview.errors, []);
    assert.equal(preview.events.length, 1);
    assertFields(preview.events[0], { model_id: model, input_tokens: 23, output_tokens: 18, latency_ms: 2000 });
    assert.equal(JSON.stringify(preview).includes(prose), false, 'chat prose returned by collector');
    const result = await sync(db, ['sillytavern'], { sillytavernDir });
    assert.equal(result.syncedCounts.sillytavern, 1);
    assertFields(db.prepare('SELECT * FROM requests LIMIT 1').get(), { output_tokens: 18, provider: 'local' });
    assert.equal(JSON.stringify(persistedTelemetry(db)).includes(prose), false, 'chat prose stored by sync');
  });

  await withDb('Hermes cumulative bucket adds only the new tokens and cost on the next sync', async (db) => {
    const hermesDir = path.join(root, 'hermes');
    const file = path.join(hermesDir, 'state.db');
    editSource(file, (src) => {
      src.exec(`CREATE TABLE session_model_usage(session_id TEXT, model TEXT, billing_provider TEXT,
        input_tokens INTEGER, output_tokens INTEGER, cache_read_tokens INTEGER, cache_write_tokens INTEGER,
        reasoning_tokens INTEGER, api_call_count INTEGER, last_seen TEXT, actual_cost_usd REAL)`);
      src.prepare('INSERT INTO session_model_usage VALUES (?,?,?,?,?,?,?,?,?,?,?)')
        .run('bucket', model, 'fixture', 100, 30, 20, 4, 5, 1, iso(0), 0.125);
    });
    const tick = () => sync(db, ['hermes'], { hermesDir });
    assert.equal((await tick()).syncedCounts.hermes, 1);
    editSource(file, (src) => {
      src.prepare(`UPDATE session_model_usage SET input_tokens = 140, output_tokens = 50,
        cache_read_tokens = 26, cache_write_tokens = 6, reasoning_tokens = 8,
        api_call_count = 2, last_seen = ?, actual_cost_usd = 0.375`).run(iso(1));
    });
    assert.equal((await tick()).syncedCounts.hermes, 1);
    assert.equal((await tick()).syncedCounts.hermes, 0);
    const rows = db.prepare('SELECT * FROM requests ORDER BY created_at LIMIT 200').all();
    assert.equal(rows.length, 2);
    assertFields(rows[0], {
      session_id: 'hermes:bucket', input_tokens: 100, output_tokens: 25, cache_read_tokens: 20,
      cache_write_tokens: 4, reasoning_tokens: 5, reported_cost_usd: 0.125,
    });
    assertFields(rows[1], {
      session_id: 'hermes:bucket', input_tokens: 40, output_tokens: 17, cache_read_tokens: 6,
      cache_write_tokens: 2, reasoning_tokens: 3, reported_cost_usd: 0.25,
    });
  });

  await withDb('Passive intel captures safe config and stream metadata without credentials', async (db) => {
    const dir = path.join(root, 'passive-codex');
    const codexSessionsDir = path.join(dir, 'sessions');
    writeRows(path.join(codexSessionsDir, 'turn.jsonl'), [
      { type: 'session_meta', timestamp: iso(0), payload: { id: 'intel', originator: 'fixture' } },
      { type: 'turn_context', timestamp: iso(1), payload: { model } },
      { type: 'event_msg', timestamp: iso(2), payload: { type: 'token_count', rate_limits: {
        plan_type: 'plus', primary: { used_percent: 23 },
      }, info: { last_token_usage: { input_tokens: 12, output_tokens: 5 } } } },
    ]);
    const blockedFiles = ['oauth_creds.json', '.credentials.json', 'auth.json', 'secrets.json', '.env'];
    const sentinels = blockedFiles.map((_, i) => 'fixture-private-marker-' + i);
    for (const [i, name] of blockedFiles.entries()) {
      const file = path.join(dir, name);
      await writeFile(file, name === '.env' ? 'FIXTURE_VALUE=' + sentinels[i] : JSON.stringify({ value: sentinels[i] }));
      assert.equal(safeReadText(file), '', 'credential file read: ' + name);
    }
    const configMarker = 'fixture-private-config-value';
    await writeFile(path.join(dir, 'config.toml'), `service_tier = "priority"\nignored_value = "${configMarker}"\n`);
    const opts = { customPaths: { codexSessionsDir } };
    const preview = collectPassiveIntel(db, opts);
    assert.deepEqual(preview.errors, []);
    assertFields(preview.accountIntel.find((a) => a.account_id === 'codex-default'), {
      detected_plan: 'plus', fast_tier: true, quota_5h_remaining_pct: 77,
    });
    const result = await sync(db, ['codex', 'passive-intel'], opts);
    assert.equal(result.syncedCounts.codex, 1);
    const account = db.prepare("SELECT fast_tier, detected_plan, quota_5h_remaining_pct, metadata_json FROM accounts WHERE account_id = 'codex-default' LIMIT 1").get();
    assertFields(account, { fast_tier: 1, detected_plan: 'plus', quota_5h_remaining_pct: 77 });
    assert.equal(parseJson(account.metadata_json, 'account.metadata_json').service_tier, 'priority');
    const outputs = JSON.stringify([preview, result, persistedTelemetry(db)]);
    for (const sentinel of [...sentinels, configMarker]) {
      assert.equal(outputs.includes(sentinel), false, 'private marker leaked');
    }
  });
}

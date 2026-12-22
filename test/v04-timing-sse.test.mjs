import { parseJson, sandbox } from './isolated-home.mjs';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { EventEmitter, once } from 'node:events';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import http from 'node:http';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { mock } from 'node:test';
import { setTimeout as sleep } from 'node:timers/promises';
import { withV03Context } from './v03-context.mjs';
import { ROOT_DIR, MAX_SANE_TTFT_MS } from '../src/contracts.mjs';
import { collectAntigravity } from '../src/collectors/antigravity.mjs';
import { collectCherryStudio, collectSillyTavern } from '../src/collectors/extra-harnesses.mjs';
import { collectOmniroute } from '../src/collectors/omniroute.mjs';
import { sanitizeTtftMs } from '../src/collectors/util.mjs';
import { analyzeDuplicatesAndAnomalies, backfillTiming, insertRequestBatch, openDatabase } from '../src/db/index.mjs';
import { getMeta } from '../src/db/queries.mjs';
import {
  analyzeForensics, BUILTIN_MODEL_TESTS, parseSse, probeEndpoint, evaluateModelTest, runEndpointDuel, runModelTestSuite,
} from '../src/forensics/index.mjs';
import { ADAPTIVE_TIERS, createSyncScheduler } from '../src/server/watcher.mjs';

const model = 'diagnostic-model';
const epoch = Date.parse('2026-11-10T12:00:00Z');
const iso = (offset = 0) => new Date(epoch + offset).toISOString();
const jsonl = (rows) => rows.map((r) => JSON.stringify(r)).join('\n') + '\n';
const data = (value) => `data: ${JSON.stringify(value)}\n\n`;
const delta = (content) => data({ id: 'fixture-stream', model, choices: [{ delta: { content } }] });
const reasoning = (reasoning_content) => data({ model, choices: [{ delta: { reasoning_content } }] });
const usage = (tokens = 30, cached = 0) => data({
  model, choices: [], usage: { prompt_tokens: 1500, completion_tokens: tokens, prompt_tokens_details: { cached_tokens: cached } },
});
const done = 'data: [DONE]\n\n';
const fakeCredential = 'sample /+fixture key=?';
const variations = [
  fakeCredential, `Bearer ${fakeCredential}`, encodeURIComponent(fakeCredential),
  Buffer.from(fakeCredential).toString('base64'), Buffer.from(fakeCredential).toString('base64url'),
];

function editSource(file, edit) {
  const db = new DatabaseSync(file);
  try {
    edit(db);
  } finally {
    db.close();
  }
}

async function withMemory(fn) {
  const db = openDatabase(':memory:');
  try {
    await fn(db);
  } finally {
    db.close();
  }
}

async function request(base, resource, { method = 'GET', body, status = 200, headers = {} } = {}) {
  const url = new URL(resource, base);
  assert.equal(url.hostname, '127.0.0.1');
  const response = await fetch(url, {
    method, redirect: 'error', signal: AbortSignal.timeout(8000),
    headers: { ...(body == null ? {} : { 'Content-Type': 'application/json' }), ...headers },
    ...(body == null ? {} : { body: JSON.stringify(body) }),
  });
  const text = await response.text();
  assert.equal(response.status, status, `${method} ${resource}: ${text.slice(0, 300)}`);
  const value = response.headers.get('content-type')?.includes('json') ? parseJson(text, resource) : text;
  return { value, headers: response.headers };
}

async function localServer(handler) {
  const server = http.createServer(handler);
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  return {
    url: `http://127.0.0.1:${server.address().port}`,
    async close() {
      const closed = once(server, 'close');
      server.close();
      server.closeAllConnections();
      await closed;
    },
  };
}

function mockStream(values) {
  let index = 0;
  const encoder = new TextEncoder();
  return new Response(new ReadableStream({
    async pull(controller) {
      if (index >= values.length) { controller.close(); return; }
      const [delay, text] = values[index++];
      if (delay) await sleep(delay);
      controller.enqueue(encoder.encode(text));
    },
  }), { headers: { 'content-type': 'text/event-stream' } });
}

async function until(fn, message) {
  for (let i = 0; i < 120; i++) {
    if (fn()) return;
    await sleep(15);
  }
  assert.fail(message);
}

async function readEvents(base) {
  const url = new URL('/api/stream', base);
  assert.equal(url.hostname, '127.0.0.1');
  const controller = new AbortController();
  const response = await fetch(url, { redirect: 'error', signal: AbortSignal.any([controller.signal, AbortSignal.timeout(10000)]) });
  assert.equal(response.status, 200);
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let buffer = '';
  const events = [];
  const pump = async () => {
    try {
      for (;;) {
        const { value, done: ended } = await reader.read();
        if (ended) return;
        buffer += decoder.decode(value, { stream: true });
        let end;
        while ((end = buffer.indexOf('\n\n')) !== -1) {
          const frame = buffer.slice(0, end);
          buffer = buffer.slice(end + 2);
          const match = /^event: (.+)\ndata: (.+)$/m.exec(frame);
          if (match) events.push({ event: match[1], data: parseJson(match[2], 'SSE event') });
        }
      }
    } catch (err) {
      if (!controller.signal.aborted) throw err;
    }
  };
  const pending = pump();
  return {
    events,
    async close() {
      // Cancel the open body directly: aborting the original fetch alone can
      // leave reader.read() waiting for another event on a quiet SSE connection.
      try { await reader.cancel(); } finally { controller.abort(); await pending; }
    },
  };
}

function insertTurn(db, key, overrides = {}) {
  return insertRequestBatch(db, [{
    source_tool: 'codex', dedup_key: key, session_id: key, created_at: iso(),
    model_id: model, input_tokens: 60, output_tokens: 24, latency_ms: 2400, ...overrides,
  }]);
}

async function timingCases(check, root, withServer) {
  await check('v0.4 schema and request APIs preserve timing fields and overview percentiles', () => withServer(async ({ db, url }) => {
    const sample = { queue_wait_ms: 25, added_wait_ms: 15, reasoning_duration_ms: 130, tool_duration_ms: 480,
      ttfr_ms: 170, ttfa_ms: 300, speed_confidence: 'measured', response_id: 'resp_timing_01' };
    insertTurn(db, 'timing-fields', { ...sample, ttft_ms: 170, tok_per_sec: 20 });
    const listed = (await request(url, '/api/requests?era=all')).value.rows;
    assert.equal(listed.length, 1);
    const detail = (await request(url, `/api/requests/${listed[0].id}`)).value;
    for (const [field, value] of Object.entries(sample)) {
      assert.equal(listed[0][field], value, field);
      assert.equal((detail.request ?? detail)[field], value, field);
    }
    const overview = (await request(url, '/api/overview?era=all')).value.kpis;
    assert.deepEqual([overview.p50_ttft_ms, overview.p95_ttft_ms, overview.p50_tps, overview.p95_tps,
      overview.p50_latency_ms, overview.measured_speed_pct, overview.avg_queue_wait_ms, overview.p50_reasoning_ms],
    [170, 170, 20, 20, 2400, 100, 25, 130]);
  }));

  await check('Timing outlier cleanup leaves the 180-second boundary and never inserts rows', () => withMemory(async (db) => {
    assert.equal(MAX_SANE_TTFT_MS, 180000);
    assert.equal(sanitizeTtftMs(180000, 200000), 180000);
    assert.equal(sanitizeTtftMs(180001, 200000), null);
    insertTurn(db, 'wild', { latency_ms: 200000, ttft_ms: 180001 });
    insertTurn(db, 'boundary', { latency_ms: 200000, ttft_ms: 180000 });
    db.prepare('UPDATE requests SET ttft_ms = ? WHERE dedup_key = ?').run(180001, 'wild');
    const before = () => db.prepare('SELECT id, ttft_ms FROM requests ORDER BY id LIMIT 5').all().map((r) => [r.id, r.ttft_ms]);
    const rows = before();
    const preview = await backfillTiming(db, { dryRun: true, sources: ['none'] });
    assert.equal(preview.ttftOutliersCleaned, 1);
    assert.deepEqual(before(), rows);
    const applied = await backfillTiming(db, { sources: ['none'] });
    assert.equal(applied.ttftOutliersCleaned, 1);
    assert.deepEqual(before(), [[rows[0][0], null], [rows[1][0], 180000]]);
    const repeat = await backfillTiming(db, { sources: ['none'] });
    assert.deepEqual([repeat.updated, repeat.ttftOutliersCleaned], [0, 0]);
  }));

  await check('Antigravity respects GENERIC timing and unions overlapping PreToolUse/PostToolUse intervals', () => withMemory(async (db) => {
    const dir = path.join(root, 'agy');
    const hookFile = path.join(dir, 'hook_events.jsonl');
    const transcript = path.join(dir, 'brain', 'tool-timing', '.system_generated', 'logs', 'transcript.jsonl');
    const genericTranscript = path.join(dir, 'brain', 'generic-timing', '.system_generated', 'logs', 'transcript.jsonl');
    await mkdir(path.dirname(transcript), { recursive: true });
    await mkdir(path.dirname(genericTranscript), { recursive: true });
    const planner = (step_index, ms) => ({ type: 'PLANNER_RESPONSE', step_index, created_at: iso(ms),
      model: 'gemini-4-neon', input_tokens: 200, output_tokens: 25, tool_calls: [{ name: 'fixture' }] });
    await writeFile(transcript, jsonl([planner(1, 550), { type: 'GENERIC', step_index: 2, created_at: iso(1200) }]));
    await writeFile(genericTranscript, jsonl([planner(1, 10000), { type: 'GENERIC', step_index: 2, created_at: iso(12300) }]));
    const hook = (hookEventName, offset, toolCallId) => ({
      conversationId: 'tool-timing', hookEventName, tsMs: epoch + offset, invocationNum: 1, initialNumSteps: 1, stepIdx: 1, toolCallId,
    });
    await writeFile(hookFile, jsonl([
      hook('PreInvocation', 100), hook('PreToolUse', 600, 'tool-a'), hook('PreToolUse', 700, 'tool-b'),
      hook('PostToolUse', 1000, 'tool-a'), hook('PostToolUse', 1200, 'tool-b'), hook('PostInvocation', 1400),
    ]));
    const result = collectAntigravity(db, { antigravityRoots: [{ tool: 'antigravity', dir }], hookFile });
    assert.deepEqual(result.errors, []);
    const rows = new Map(result.events.map((event) => [event.session_id, [event.latency_ms, event.tool_duration_ms, event.meta_json]]));
    const paired = rows.get('tool-timing');
    const generic = rows.get('generic-timing');
    assert.equal(rows.size, 2);
    assert.deepEqual(paired.slice(0, 2), [500, 600]);
    assert.deepEqual(generic.slice(0, 2), [2300, null]);
  }));

  await check('OmniRoute persists queue, added wait, reasoning and response ID separately', () => withMemory(async (db) => {
    const dbPath = path.join(root, 'router.sqlite');
    editSource(dbPath, (src) => {
      src.exec(`CREATE TABLE call_logs (id TEXT PRIMARY KEY, timestamp TEXT, model TEXT, tokens_in INTEGER, tokens_out INTEGER,
        path TEXT, ttft_ms INTEGER, duration INTEGER, queue_wait_ms INTEGER, added_wait_ms INTEGER,
        reasoning_duration_ms INTEGER, response_id TEXT)`);
      src.prepare('INSERT INTO call_logs VALUES (?,?,?,?,?,?,?,?,?,?,?,?)')
        .run('router-a', iso(), model, 60, 24, '/v1/chat/completions', 450, 1800, 80, 20, 300, 'resp_diagonal');
    });
    const collected = collectOmniroute(db, { dbPath, settleMs: 0 });
    assert.deepEqual(collected.errors, []);
    assert.equal(collected.events.length, 1);
    insertRequestBatch(db, collected.events);
    const row = db.prepare(`SELECT queue_wait_ms, added_wait_ms, reasoning_duration_ms, response_id,
      ttft_ms, latency_ms, ttfr_ms, ttfa_ms, speed_confidence FROM requests LIMIT 1`).get();
    assert.deepEqual({ ...row }, { queue_wait_ms: 80, added_wait_ms: 20, reasoning_duration_ms: 300, response_id: 'resp_diagonal',
      ttft_ms: 350, latency_ms: 1700, ttfr_ms: 350, ttfa_ms: 650, speed_confidence: 'measured' });
  }));

  await check('Cherry time_thinking_ms is used for UPDATE-only, idempotent backfill', async () => {
    const cherryDir = path.join(root, 'cherry');
    await mkdir(cherryDir, { recursive: true });
    const cherryDb = path.join(cherryDir, 'cherrystudio.sqlite');
    editSource(cherryDb, (src) => {
      src.exec(`CREATE TABLE ai_usage_record(id TEXT, created_at INTEGER, model_id TEXT,
        input_tokens INTEGER, output_tokens INTEGER, time_first_token_ms INTEGER, time_completion_ms INTEGER, time_thinking_ms INTEGER)`);
      const add = src.prepare('INSERT INTO ai_usage_record VALUES (?,?,?,?,?,?,?,?)');
      add.run('old-turn', epoch, model, 100, 30, 500, 2500, 200);
      add.run('never-imported', epoch + 1, model, 100, 30, 500, 2500, 300);
    });
    await withMemory(async (db) => {
      const opts = { sources: ['cherry-studio'], customPaths: { 'cherry-studio': cherryDir } };
      const collected = collectCherryStudio(db, { cherryDb });
      assert.equal(collected.events.length, 2);
      assert.deepEqual(collected.events.map((r) => [r.reasoning_duration_ms, r.ttfr_ms, r.ttfa_ms]), [[200, 300, 500], [300, 200, 500]]);
      const old = collected.events.find(({ dedup_key }) => dedup_key === 'cherry:old-turn');
      insertRequestBatch(db, [{ ...old, reasoning_duration_ms: null, ttfr_ms: null, ttfa_ms: null }]);
      const rows = () => db.prepare('SELECT id, dedup_key, reasoning_duration_ms, ttfr_ms, ttfa_ms FROM requests LIMIT 5').all()
        .map((r) => [r.id, r.dedup_key, r.reasoning_duration_ms, r.ttfr_ms, r.ttfa_ms]);
      const [id] = rows()[0];
      const dryRun = await backfillTiming(db, { ...opts, dryRun: true });
      assert.equal(dryRun.updated, 1);
      assert.deepEqual(rows(), [[id, 'cherry:old-turn', null, null, null]]);
      const applied = await backfillTiming(db, opts);
      assert.equal(applied.updated, 1);
      assert.deepEqual(rows(), [[id, 'cherry:old-turn', 200, 300, 500]]);
      assert.equal((await backfillTiming(db, opts)).updated, 0);
    });
  });

  await check('SillyTavern branch copies merge into the first row without deleting history', () => withMemory(async (db) => {
    const sillytavernDir = path.join(root, 'sillytavern');
    const chat = path.join(sillytavernDir, 'data', 'user', 'chats', 'fixture');
    await mkdir(chat, { recursive: true });
    const turn = { is_user: false, gen_started: iso(), gen_finished: iso(2400), extra: { model, api: 'local', token_count: 24, prompt_tokens: 60 } };
    await writeFile(path.join(chat, 'main.jsonl'), jsonl([turn]));
    await writeFile(path.join(chat, 'branch.jsonl'), jsonl([turn]));
    const collected = collectSillyTavern(db, { sillytavernDir });
    assert.deepEqual(collected.errors, []);
    assert.deepEqual([collected.events.length, collected.counts.sillytavern_dupes_skipped], [1, 1]);
    const [turnRow] = collected.events;
    insertRequestBatch(db, [turnRow, { ...turnRow, dedup_key: 'st:legacy-branch', dedup_sig: 'legacy-branch', session_id: 'legacy-branch' }]);
    const applied = await backfillTiming(db, { sources: ['none'] });
    assert.equal(applied.sillytavernDupesMerged, 1);
    const rows = db.prepare('SELECT id, merged_into_id FROM requests ORDER BY id LIMIT 3').all();
    assert.deepEqual(rows.map((r) => r.merged_into_id), [null, rows[0].id]);
    assert.equal((await backfillTiming(db, { sources: ['none'] })).sillytavernDupesMerged, 0);
  }));

  await check('Cross-source matching rejects conflicting response IDs and links matching IDs', () => withMemory(async (db) => {
    insertTurn(db, 'client', { account_id: 'codex:omniroute', response_id: 'resp_a' });
    insertTurn(db, 'proxy', { source_tool: 'omniroute', account_id: 'omniroute', response_id: 'resp_b', created_at: iso(100) });
    const links = () => db.prepare('SELECT merged_into_id FROM requests ORDER BY id LIMIT 3').all().map((r) => r.merged_into_id);
    const checkDedup = () => analyzeDuplicatesAndAnomalies(db, { crossSource: true });
    assert.equal(checkDedup().counts.cross_source_dupes, 0);
    assert.equal((await backfillTiming(db, { sources: ['none'] })).crossSourceLinked, 0);
    assert.deepEqual(links(), [null, null]);
    db.prepare('UPDATE requests SET response_id = ? WHERE dedup_key = ?').run('resp_a', 'proxy');
    const client = db.prepare('SELECT id FROM requests WHERE dedup_key = ? LIMIT 1').get('client');
    assert.equal((await backfillTiming(db, { sources: ['none'] })).crossSourceLinked, 1);
    assert.deepEqual(links(), [null, client.id]);
  }));

  await check('Watcher batches source writes, ignores its own DB and backs off when clients disconnect', async () => {
    const clock = mock.method(Date, 'now');
    const file = path.join(root, 'watched.jsonl');
    const ownDb = path.join(root, 'wiretok.sqlite');
    await writeFile(file, '');
    let settings = { watch_mode: 'auto', poll_interval_ms: 5100 };
    let clients = 1;
    const triggers = [];
    const scheduler = createSyncScheduler({
      getWatchTargets: () => [{ source: 'codex', filePath: file }, { source: 'self', filePath: ownDb }],
      getSettings: () => settings, getSseClientCount: () => clients,
      onTrigger: (info) => triggers.push(info), debounceMs: 120, maxWaitMs: 1000,
    });
    scheduler.start();
    try {
      assert.equal(scheduler.getStatus().mode, 'watch');
      assert.equal(scheduler.getStatus().activeTierMs, ADAPTIVE_TIERS.idleMs);
      await writeFile(ownDb, 'not a telemetry source');
      await writeFile(file, 'first');
      await writeFile(file, 'second', { flag: 'a' });
      await until(() => triggers.length > 0, 'Watcher did not trigger for registered file');
      await sleep(150);
      assert.deepEqual(triggers, [{ reason: 'watch', sources: ['codex'] }]);
      assert.equal(scheduler.getStatus().activeTierMs, ADAPTIVE_TIERS.activeMs);
      const advanced = Date.now() + ADAPTIVE_TIERS.activeWindowMs + 10;
      clock.mock.mockImplementation(() => advanced);
      scheduler.notifyClientsChanged();
      assert.equal(scheduler.getStatus().activeTierMs, ADAPTIVE_TIERS.warmMs);
      clients = 0;
      scheduler.notifyClientsChanged();
      assert.equal(scheduler.getStatus().activeTierMs, ADAPTIVE_TIERS.noClientMs);
      settings = { ...settings, watch_mode: 'poll' };
      scheduler.reschedule();
      assert.deepEqual([scheduler.getStatus().mode, scheduler.getStatus().watchedCount, scheduler.getStatus().activeTierMs], ['poll', 0, 5100]);
      settings.collection_paused = true;
      scheduler.reschedule();
      assert.deepEqual([scheduler.getStatus().mode, scheduler.getStatus().activeTierMs], ['paused', null]);
    } finally {
      scheduler.close();
      clock.mock.restore();
    }
  });

  await check('doctor detects and repairs a UTF-8 BOM in an isolated plugin config', async () => {
    const dir = path.join(sandbox, '.gemini', 'config');
    const file = path.join(dir, 'plugins.json');
    await mkdir(dir, { recursive: true });
    const json = Buffer.from('{"plugins":[],"label":"çığ"}\n');
    await writeFile(file, Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), json]));
    const doctor = (...args) => spawnSync(process.execPath, ['--no-warnings', path.join(ROOT_DIR, 'bin/wiretok.mjs'),
      'doctor', '--json', ...args], { encoding: 'utf8', timeout: 8000 });
    const scan = doctor();
    assert.equal(scan.status, 1, scan.stderr);
    const label = '~/.gemini/config/plugins.json';
    assert.equal(parseJson(scan.stdout).jsonChecks.find((row) => row.file === label).status, 'bom_detected');
    const fix = doctor('--fix');
    assert.equal(fix.status, 0, fix.stderr);
    assert.ok(parseJson(fix.stdout).fixedFiles.includes(label));
    assert.deepEqual(await readFile(file), json);
  });
}

async function streamCases(check, withServer) {
  await check('SSE telemetry separates transport wait, reasoning, decode and timed delta gaps', () => {
    const inputs = [
      { t: 70, text: data({ model, choices: [{ delta: { role: 'assistant' } }] }) },
      { t: 100, text: ': keepalive\r\n\r\n' },
      { t: 130, text: reasoning('thinking') },
      { t: 210, text: delta('one') },
      { t: 290, text: delta('two') },
      { t: 370, text: delta('three') },
      { t: 435, text: usage() + done },
    ];
    const stream = analyzeForensics(inputs, { t0: 20, tEnd: 470, connectMs: 30, headersMs: 45 });
    assert.deepEqual(stream.waterfall, { connect_ms: 30, wait_ms: 15, ttfr_ms: 110, reasoning_ms: 80,
      ttfa_ms: 190, decode_ms: 260, total_ms: 450 });
    assert.deepEqual(stream.itl, { count: 3, p50_ms: 80, p95_ms: 80, max_ms: 80, mean_ms: 80, std_ms: 0, cv: 0,
      samples_ms: [80, 80, 80], stalls: [] });
    assert.equal(stream.streaming_integrity.verdict, 'REAL_STREAM');
    assert.equal(stream.streaming_integrity.score, 100);
    assert.deepEqual(stream.timeline.map((frame) => [frame.kind, frame.t_ms, frame.dt_ms]),
      [['meta', 50, 50], ['keepalive', 80, 30], ['reasoning', 110, 30], ['answer', 190, 80],
        ['answer', 270, 80], ['answer', 350, 80], ['usage', 415, 65], ['done', 415, 0]]);
  });

  await check('Integrity classifies tail dumps, low chunk counts, stalls, paste and single-shot JSON', () => {
    const timed = (times, texts, { end, tokens = 30 } = {}) => parseSse([
      ...times.map((t, i) => ({ t, text: delta(texts[i]) })),
      { t: end, text: usage(tokens) + done },
    ], { t0: 0, tEnd: end });
    const tail = timed([150, 855, 900, 940, 967], ['1', '21', '222', '3333', '44444'], { end: 1000 });
    assert.equal(tail.streaming_integrity.verdict, 'BUFFERED_FAKE_STREAM');
    assert.equal(tail.streaming_integrity.tail_dump_ratio, 0.93);
    const nearInstant = timed([5, 10], ['large', 'payload'], { end: 30 });
    assert.equal(nearInstant.streaming_integrity.verdict, 'BUFFERED_FAKE_STREAM');
    const stalled = timed([100, 160, 2160, 2240], ['a', 'b', 'c', 'd'], { end: 3200 });
    assert.equal(stalled.streaming_integrity.verdict, 'BURSTY_STREAM');
    assert.deepEqual(stalled.itl.stalls, [{ at_ms: 2160, gap_ms: 2000 }]);
    assert.equal(stalled.itl.p95_ms, 2000);
    const paste = parseSse(delta('a') + delta('b') + done);
    assert.equal(paste.streaming_integrity.verdict, 'UNKNOWN');
    assert.equal(paste.itl.p50_ms, null);
    const single = parseSse({ object: 'response', status: 'completed', output: [
      { id: 'msg_1', type: 'message', role: 'assistant', content: [{ type: 'output_text', text: 'single' }] },
    ] });
    assert.equal(single.streaming_integrity.verdict, 'SINGLE_SHOT');
    assert.equal(single.output_text, 'single');
    const long = timed(Array.from({ length: 450 }, (_, i) => i * 10), Array(450).fill('a'), { end: 4500 });
    assert.deepEqual([long.timeline.length, long.itl.count, long.itl.samples_ms.length], [400, 449, 120]);
  });

  await check('Evaluators distinguish exact, contains, bounded regex, JSON, cache, stream and tool receipts', () => {
    const testResult = (mode, expected, actual) => evaluateModelTest({ match_mode: mode, expected }, { actual }).status;
    assert.deepEqual([
      testResult('contains', 'part', 'only part of it'),
      testResult('contains', 'missing', 'only part of it'),
      testResult('exact', 'part', 'only part of it'),
      testResult('exact', 'part', ' part '),
      testResult('not_contains', 'bad', 'clean'),
      testResult('not_contains', 'bad', ''),
      testResult('regex', '^item-[0-9]+$', 'ITEM-42'),
      testResult('regex', '^item-[0-9]+$', 'item-42-more'),
      testResult('regex', '(a+)+$', 'aaaa!'),
      testResult('regex', '(a|aa)(a|aa)$', 'aa'),
      testResult('regex', 'x'.repeat(201), 'x'),
      testResult('json_keys', 'name, value', '{"name":"n","value":2}'),
      testResult('json_keys', 'name, value', '{"name":"n"}'),
      testResult('json_keys', 'name', '\x60\x60\x60{"name":"n"}\x60\x60\x60'),
    ], ['pass', 'fail', 'fail', 'pass', 'pass', 'fail', 'pass', 'fail', 'error', 'error', 'error', 'pass', 'fail', 'fail']);
    const builtin = (id) => BUILTIN_MODEL_TESTS.find((test) => test.id === id);
    const cache = evaluateModelTest(builtin('cache_repeat'), { timing: { ttftMs: 100 } }, {
      repeat: { timing: { ttftMs: 70 }, tokens: { cache_read_tokens: 1200 } },
    });
    assert.deepEqual([cache.status, cache.cache_delta], ['pass', {
      cache_read_tokens: 1200, ttft_speedup_ms: 30, first_ttft_ms: 100, repeat_ttft_ms: 70,
    }]);
    assert.equal(evaluateModelTest(builtin('cache_repeat'), { timing: { ttftMs: 100 } }, {
      repeat: { timing: { ttftMs: 110 }, tokens: { cache_read_tokens: 1200 } },
    }).status, 'warn');
    assert.equal(evaluateModelTest(builtin('buffer_stream'), { streaming_integrity: { verdict: 'BUFFERED_FAKE_STREAM' } }).status, 'fail');
    const tc = builtin('tool_schema');
    const toolFrame = (name, args) => data({ model, choices: [{ delta: { tool_calls: [{ index: 0, function: { name, arguments: args } }] } }] });
    const call = analyzeForensics(toolFrame('record_temperature', '{"city":"Ankara",') + toolFrame(undefined, '"celsius":21}') + done);
    assert.equal(evaluateModelTest(tc, call).status, 'pass');
    assert.equal(evaluateModelTest(tc, analyzeForensics(toolFrame('record_temperature', '{"city":"Ankara","celsius":20}') + done)).status, 'fail');
  });

  await check('Cache suite performs two identical long-prefix probes and evaluates the warm result', async () => {
    const requests = [];
    const cacheCase = BUILTIN_MODEL_TESTS.find(({ id }) => id === 'cache_repeat');
    const fetchImpl = async (_url, opts) => {
      requests.push(parseJson(opts.body));
      return requests.length === 1
        ? mockStream([[65, delta('READY')], [0, usage(1) + done]])
        : mockStream([[0, delta('READY')], [0, usage(1, 1400) + done]]);
    };
    const result = await runModelTestSuite({ baseUrl: 'https://fixture.example', model, protocol: 'chat_completions', testCases: [cacheCase], fetchImpl });
    assert.equal(requests.length, 2);
    assert.deepEqual(requests[0], requests[1]);
    assert.ok(requests[0].messages[0].content.length >= 5800);
    assert.deepEqual(result.summary, { total: 1, pass: 1, fail: 0, warn: 0, error: 0 });
    assert.equal(result.results[0].cache_delta.cache_read_tokens, 1400);
    assert.ok(result.results[0].cache_delta.ttft_speedup_ms > 20);
  });

  await check('Duel winner directions are correct and missing timing never wins', async () => {
    const requested = [];
    const fetchImpl = async (url) => {
      requested.push(url.hostname);
      return url.hostname === 'left.example'
        ? mockStream([[3, delta('a')], [12, delta('b')], [12, delta('c')], [12, usage() + done]])
        : mockStream([[60, delta('abc')], [32, usage() + done]]);
    };
    const endpoint = (id) => ({ baseUrl: `https://${id}.example`, model, protocol: 'chat_completions' });
    const duel = await runEndpointDuel({ left: endpoint('left'), right: endpoint('right'), runs: 2, fetchImpl });
    assert.deepEqual(requested, ['left.example', 'right.example', 'right.example', 'left.example']);
    assert.equal(duel.runs, 2);
    assert.deepEqual([duel.left.ok_runs, duel.right.ok_runs], [2, 2]);
    assert.equal(duel.winners.ttft_ms, 'left');
    assert.equal(duel.winners.ttfa_ms, 'left');
    assert.equal(duel.winners.itl_p50_ms, null);
    assert.equal(duel.winners.authenticity_score, 'tie');
    assert.equal(duel.winners.streaming_score, 'left');
    const failure = await runEndpointDuel({
      left: endpoint('left'), right: endpoint('right'), runs: 9,
      fetchImpl: async () => new Response('fixture error', { status: 500 }),
    });
    assert.equal(failure.runs, 5);
    assert.equal(failure.left.ok_runs, 0);
    assert.deepEqual(Object.values(failure.winners), [null, null, null, null, null, null]);
  });

  await check('Live prober redacts credential variants across network and SSE delta boundaries', async () => {
    const midpoint = Math.floor(fakeCredential.length / 2);
    const fakeData = delta(fakeCredential.slice(0, midpoint)) + delta(fakeCredential.slice(midpoint));
    const upstream = await localServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'text/event-stream', 'x-request-id': variations[3] });
      res.write(fakeData.slice(0, 20));
      res.end(fakeData.slice(20) + delta(' ' + variations.join(' ')) + usage() + done);
    });
    try {
      const events = [];
      const result = await probeEndpoint({ baseUrl: upstream.url, endpointMode: 'chat_completions', model, apiKey: fakeCredential,
        onChunk: (event) => events.push(event), keepFrames: true });
      assert.equal(result.ok, true, result.error);
      assert.ok(Number.isFinite(result.forensics.waterfall.connect_ms));
      assert.ok(Number.isFinite(result.forensics.waterfall.wait_ms));
      assert.deepEqual(events.map((event) => event.phase), ['start', 'delta', 'delta', 'delta', 'done']);
      const liveText = events.map((event) => event.text || '').join('');
      assert.ok(liveText.includes('[REDACTED]'));
      assert.match(result.forensics.parsed.output_text, /^\[REDACTED\]/);
      for (const secret of variations) {
        assert.equal(JSON.stringify(result).includes(secret), false);
        assert.equal(liveText.includes(secret), false);
      }
    } finally {
      await upstream.close();
    }
  });

  await check('Quota writes report clock skew and broadcast only accepted snapshots', () => withServer(async ({ url }) => {
    const stream = await readEvents(url);
    try {
      const future = { account_id: 'fast-clock', captured_at: new Date(Date.now() + 60000).toISOString(), remaining_pct: 20 };
      const post = (body, status) => request(url, '/api/quotas', { method: 'POST', body, status });
      await post(future, 400);
      const { value } = await post([future, { account_id: 'on-time', remaining_pct: 50 }], 200);
      assert.equal(value.upserted, 1);
      assert.equal(value.rejectedFuture, 1);
      const updates = () => stream.events.filter(e => e.data.kind === 'quotas_updated');
      await until(() => updates().length, 'Missing quota update');
      assert.deepEqual(updates().map(e => e.data.count), [1]);
    } finally { await stream.close(); }
  }));

  await check('SSE Lab HTTP routes persist only safe profile and test fields and guard loopback writes', () => withServer(async ({ db, url }) => {
    const endpoint = { baseUrl: 'https://fixture.example/v1', model, protocol: 'chat_completions' };
    const profile = { ...endpoint, name: 'Safe profile', token: fakeCredential, apiKey: fakeCredential, api_key: fakeCredential,
      authorization: fakeCredential, secret: fakeCredential, headers: { authorization: fakeCredential }, password: fakeCredential };
    const denied = await request(url, '/api/forensics/profiles', { method: 'POST', body: profile, status: 403,
      headers: { 'Sec-Fetch-Site': 'cross-site' } });
    assert.equal(denied.value.ok, false);
    await request(url, '/api/forensics/profiles', { method: 'POST', body: profile, status: 403,
      headers: { Origin: 'http://127.0.0.1:1' } });
    await request(url, '/api/maintenance/backfill-timing', { method: 'POST', body: { dryRun: true }, status: 403,
      headers: { Origin: 'http://127.0.0.1:1', 'Sec-Fetch-Site': 'same-site' } });
    assert.equal(getMeta(db, 'forensics_profiles'), null);
    const saved = (await request(url, '/api/forensics/profiles', { method: 'POST', body: profile, headers: { Origin: url } })).value.profile;
    assert.deepEqual(saved, { id: saved.id, name: profile.name, ...endpoint });
    const profiles = (await request(url, '/api/forensics/profiles')).value.profiles;
    assert.deepEqual(profiles.find(({ id }) => id === saved.id), saved);
    assert.deepEqual(parseJson(getMeta(db, 'forensics_profiles')), [saved]);
    await request(url, `/api/forensics/profiles/${saved.id}`, { method: 'DELETE' });
    assert.deepEqual(parseJson(getMeta(db, 'forensics_profiles')), []);
    await request(url, '/api/forensics/profiles', { method: 'POST', body: { ...profile, baseUrl: 'https://fixture.example/v1?api_key=forbidden' }, status: 400 });
    const input = { name: 'Fixture test', prompt: 'reply hello', expected: 'hello', match_mode: 'exact', token: fakeCredential };
    const created = (await request(url, '/api/forensics/tests', { method: 'POST', body: input })).value.test;
    const listing = (await request(url, '/api/forensics/tests')).value;
    assert.deepEqual(listing.builtin.map(({ id }) => id), ['cutoff_identity', 'reasoning_math', 'strict_json',
      'turkish_diacritics', 'tool_schema', 'cache_repeat', 'buffer_stream']);
    assert.deepEqual(listing.custom, [created]);
    assert.equal(Object.hasOwn(created, 'token'), false);
    await request(url, `/api/forensics/tests/${created.id}`, { method: 'DELETE' });
    assert.deepEqual(parseJson(getMeta(db, 'forensics_custom_tests')), []);
    const snippets = (await request(url, '/api/tee/snippets')).value;
    assert.deepEqual(snippets.snippets.map(({ harness }) => harness), ['codex', 'claude-code', 'opencode', 'cherry-studio', 'sillytavern']);
    assert.ok(snippets.snippets.every(({ command }) => command.includes(snippets.proxyUrl)));
  }));

  await check('Probe, test suite and Tee emit loopback-only SSE and return scrubbed history, capture and exports', () => withServer(async ({ url, server }) => {
    const contents = '346 ' + variations.join(' ') + ' /home/example/private/path';
    const upstream = await localServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'text/event-stream', 'x-request-id': variations[3] });
      res.write(delta(contents));
      res.end(delta(' later') + usage(20) + done);
    });
    const events = await readEvents(url);
    const lanFrames = [];
    const lanRequest = new EventEmitter();
    const lanResponse = Object.assign(new EventEmitter(), {
      writeHead(status) { assert.equal(status, 200); },
      write(frame) { lanFrames.push(frame); },
      end() {},
    });
    assert.equal(server.sseHub.addClient(lanRequest, lanResponse, {}, { isLan: true }), true);
    try {
      const base = { baseUrl: upstream.url, model, apiKey: fakeCredential };
      const probe = (await request(url, '/api/forensics/probe', {
        method: 'POST', body: { ...base, endpointMode: 'chat_completions', save: true, streamId: 'probe-check' },
      })).value;
      assert.equal(probe.ok, true);
      assert.ok(probe.savedId);
      const suite = (await request(url, '/api/forensics/run-test', {
        method: 'POST', body: { ...base, protocol: 'chat_completions', testIds: ['reasoning_math'], save: true, streamId: 'run-check' },
      })).value;
      assert.equal(suite.summary.fail, 1);
      assert.ok(suite.results[0].capture_id);
      assert.equal(suite.results[0].timeline[0].kind, 'answer');
      await until(() => events.events.some((event) => event.data.streamId === 'run-check' && event.data.phase === 'done'), 'Expected live test completion');
      const probes = events.events.filter(({ event, data: value }) => event === 'forensics_chunk' && value.streamId === 'probe-check');
      assert.deepEqual(probes.map((e) => e.data.phase), ['start', 'delta', 'delta', 'done']);
      const history = (await request(url, '/api/forensics/history')).value;
      const found = history.captures.find((item) => item.capture_id === probe.savedId);
      assert.ok(found);
      assert.deepEqual(found.waterfall, probe.analysis.waterfall);
      const detail = (await request(url, `/api/forensics/capture/${probe.savedId}?privacyMask=1`)).value.capture;
      assert.equal(detail.analysis.parsed.output_text, '[redacted]');
      assert.ok(detail.timeline.every(({ preview }) => preview === ''));
      const raw = (await request(url, `/api/forensics/capture/${probe.savedId}?privacyMask=0`)).value.capture;
      assert.match(raw.analysis.parsed.output_text, /\/home\/example\/private\/path/);
      for (const format of ['json', 'md']) {
        const exported = await request(url, `/api/forensics/export/${probe.savedId}?format=${format}&download=1`);
        assert.equal(exported.headers.get('content-disposition'), `attachment; filename="wiretok-forensic.${format}"`);
        assert.equal(JSON.stringify(exported.value).includes('/home/example'), false);
        assert.equal(JSON.stringify(exported.value).includes('\u2014'), false);
        for (const secret of variations) assert.equal(JSON.stringify(exported.value).includes(secret), false);
      }
      for (const secret of variations) {
        assert.equal(JSON.stringify({ probe, suite, raw, events: events.events }).includes(secret), false);
      }
      const tee = (await request(url, '/api/tee/start', { method: 'POST', body: { upstreamBaseUrl: upstream.url } })).value;
      const proxied = await request(tee.url, '/v1/chat/completions', {
        method: 'POST', body: { model, stream: true }, headers: { Authorization: `Bearer ${fakeCredential}` },
      });
      assert.ok(proxied.value.includes(contents), 'Tee must forward the response unchanged to its originating client');
      await until(() => events.events.some(({ event }) => event === 'tee_capture'), 'Tee did not broadcast its saved capture');
      const liveTee = events.events.find(({ event }) => event === 'tee_capture').data;
      const savedTee = (await request(url, `/api/forensics/capture/${liveTee.id}?privacyMask=0`)).value.capture;
      assert.ok(Number.isFinite(savedTee.waterfall.connect_ms));
      assert.equal(savedTee.itl.count, 1);
      assert.equal(liveTee.streaming_verdict, savedTee.streaming_integrity.verdict);
      assert.equal(liveTee.total_tokens, 1520);
      for (const secret of variations) assert.equal(JSON.stringify({ savedTee, liveTee }).includes(secret), false);
      const lanFeed = lanFrames.join('');
      assert.match(lanFeed, /event: forensic\n/, 'LAN SSE receives the permitted receipt');
      assert.doesNotMatch(lanFeed, /event: (forensics_chunk|tee_capture)\n/);
      await request(url, '/api/tee/stop', { method: 'POST', body: {} });
    } finally {
      lanRequest.emit('close');
      await events.close();
      await upstream.close();
    }
  }));
}

export async function runV04TimingSseSuite(check) {
  await withV03Context(check, async ({ root, withServer }) => {
    await timingCases(check, root, withServer);
    await streamCases(check, withServer);
  });
}

if (import.meta.main) {
  let passed = 0;
  let failed = 0;
  await runV04TimingSseSuite(async (name, fn) => {
    try {
      await fn();
      passed++;
      console.log('  [PASS]', name);
    } catch (err) {
      failed++;
      console.error('  [FAIL]', name, '\n', err);
    }
  });
  console.log(`v0.4 timing & SSE: ${passed}/${passed + failed} checks passed, ${failed} failed`);
  process.exitCode = failed ? 1 : 0;
}

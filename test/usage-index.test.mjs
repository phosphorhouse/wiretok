/** The quarter-hour totals must answer exactly like plain SQL over all requests. */
import { sandbox } from './isolated-home.mjs';
import assert from 'node:assert/strict';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import {
  closeDatabase, compareAccounts, getOverview, getSwarmTrees, insertRequestBatch, listAccounts,
  listModels, listRequests, openDatabase, refreshUsageIndex, sourceCounts, updateAccount,
} from '../src/db/index.mjs';
import { readUsage } from '../src/db/usage-index.mjs';
import { startServer } from '../src/server/server.mjs';

/** Matches every workspace, but is a filter the totals do not know, so plain SQL answers. */
const PLAIN = { workspace: '%' };
const HOUR = 3_600_000;

function randomizer(seed) {
  let n = seed;
  return (limit) => {
    n = (n * 1103515245 + 12345) % 2147483648;
    return Math.floor((n / 2147483648) * limit);
  };
}

function sampleEvents(count, now, seed = 7) {
  const pick = randomizer(seed);
  return Array.from({ length: count }, (_, i) => {
    const latency = pick(5) ? 200 + pick(90_000) : null;
    return {
      dedup_key: `sample:${seed}:${i}`,
      created_at: new Date(now - pick(40 * 24) * HOUR - pick(HOUR)).toISOString(),
      source_tool: ['codex', 'claude-code', 'opencode'][pick(3)],
      account_id: ['a@example.test', 'team', 'proxy'][pick(3)],
      session_id: `session-${pick(12)}`,
      model_id: ['claude-opus-5-6', 'gpt-6-astra', 'nobody-knows-this-model', 'gemini-3.1-pro'][pick(4)],
      provider: ['anthropic', 'openai', 'router'][pick(3)],
      input_tokens: pick(200_000), output_tokens: pick(9000), cache_read_tokens: pick(90_000),
      cache_write_tokens: pick(3000), reasoning_tokens: pick(500),
      latency_ms: latency, ttft_ms: pick(3) ? pick(latency ?? 9000) : null,
      reasoning_duration_ms: pick(4) ? null : pick(4000), queue_wait_ms: pick(4) ? null : pick(50),
      ...(pick(9) ? {} : { billed_cost_usd: pick(1000) / 3000 }),
      ...(pick(12) ? {} : { is_probe: true }),
      ...(pick(12) ? {} : { merged_into_id: 1 + pick(20) }),
    };
  });
}

/** What the server does in the background: short steps until nothing is stale, or somebody else writes. */
function build(db) {
  for (let step = refreshUsageIndex(db); step.left && !step.blocked; step = refreshUsageIndex(db));
}

/** Take the database back to the state in which the published version leaves it. */
function withoutTotals(db) {
  db.exec(`DROP TRIGGER usage_slot_insert; DROP TRIGGER usage_slot_update; DROP TRIGGER usage_slot_delete;
    DROP TRIGGER IF EXISTS usage_slot_replace; DROP TRIGGER IF EXISTS usage_slot_displace; DROP INDEX IF EXISTS idx_requests_unplaced;
    DROP TABLE usage_slots; DELETE FROM meta WHERE key LIKE 'usage_index%'`);
}

/** Times that older versions and other writers may have stored. */
const ODD_TIMES = [
  '2026-12-20T00:10:xxZ', '2026-13-40T12:15:00Z', '2026-12-20T24:00:00.000Z', '2026-02-30T01:00:00.000Z', '2026-12-20T00:14:59Z',
  '2025-01-01T04:05:06+01:00', '1969-12-30T00:00:00.000Z', '1969-12-31T23:30:00.000Z', '20 Dec 2026', '', 'now',
  '2006-10-29T02:15:00.000Z', '2006-10-29T02:30:00.000Z', '2006-10-29T02:45:00.000Z', '2006-10-29T03:30:00.000Z',
];

function assertSameAsSql(db, now, note) {
  if (!db.isTransaction) build(db);
  const at = (hours, ms = 0) => new Date(now - hours * HOUR + ms).toISOString();
  const periods = [
    {}, { from: at(30, 1234) }, { from: at(24 * 8, 777) }, { to: at(50, 5) },
    { from: at(90, 61_000), to: at(20, 1) }, { from: at(40), to: at(40, 90_000) }, { from: '2026-12-01', to: '2026-12-10' },
  ];
  const strip = (overview) => ({ ...overview, rolling5h: { ...overview.rolling5h, since: null } });
  for (const period of periods) {
    for (const hidden of [{}, { includeRawHops: true }, { includeProbes: true, includeRawHops: true }]) {
      const filters = { ...period, ...hidden, privacyMask: false };
      assert.ok(readUsage(db, filters), `${note}: the totals must answer`);
      for (const timeZone of ['Europe/Istanbul', 'America/St_Johns', 'UTC']) {
        assert.deepEqual(strip(getOverview(db, { ...filters, timeZone })), strip(getOverview(db, { ...filters, ...PLAIN, timeZone })), note);
      }
      const { updatedAt: _a, ...compared } = compareAccounts(db, filters);
      const { updatedAt: _b, ...expected } = compareAccounts(db, { ...filters, ...PLAIN });
      assert.deepEqual(compared, expected, note);
      assert.deepEqual(listAccounts(db, filters), listAccounts(db, { ...filters, ...PLAIN }), note);
      assert.deepEqual(listModels(db, filters), listModels(db, { ...filters, ...PLAIN }), note);
      assert.equal(listRequests(db, filters).total, listRequests(db, { ...filters, ...PLAIN }).total, note);
    }
  }
}

export async function runUsageIndexSuite(check) {
  const now = Date.parse('2026-12-20T09:41:17.500Z');
  const withDb = async (name, run) => check(name, async () => {
    const file = path.join(sandbox, `usage-${name.length}-${Math.random().toString(36).slice(2)}.sqlite`);
    const db = openDatabase(file);
    try {
      await run(db, file);
    } finally {
      closeDatabase(db, file);
    }
  });

  await withDb('Totals equal plain SQL after inserts, edits, moves and deletions', async (db) => {
    insertRequestBatch(db, sampleEvents(1500, now));
    assertSameAsSql(db, now, 'first import');
    insertRequestBatch(db, sampleEvents(300, now, 11));
    db.exec("UPDATE requests SET created_at = '2026-12-19T23:59:59.999Z' WHERE id % 17 = 0");
    db.exec('UPDATE requests SET merged_into_id = 1 WHERE id % 29 = 0');
    db.exec('DELETE FROM requests WHERE id % 13 = 0');
    updateAccount(db, 'team', { plan_type: 'subscription', monthly_fee_usd: 20 });
    assertSameAsSql(db, now, 'after edits');
    db.exec('DELETE FROM requests');
    assertSameAsSql(db, now, 'empty');
  });

  await withDb('Repeated edits of a single quarter hour are never missed', async (db) => {
    insertRequestBatch(db, sampleEvents(1, now));
    for (const tokens of [1, 2, 3]) {
      db.prepare('UPDATE requests SET output_tokens = ?').run(tokens);
      assert.equal(readUsage(db, { includeProbes: true, includeRawHops: true }).total().output_tokens, tokens);
    }
  });

  await withDb('Only touched quarter hours are built again', async (db) => {
    insertRequestBatch(db, sampleEvents(400, now));
    build(db);
    const stale = () => db.prepare('SELECT COUNT(*) AS n FROM usage_slots WHERE rev = 0').get().n;
    assert.equal(stale(), 0);
    insertRequestBatch(db, sampleEvents(400, now));
    db.exec("UPDATE requests SET title = 'new title', provider = provider");
    assert.equal(stale(), 0, 'a repeated import and a new title change no total');
    db.exec('UPDATE requests SET output_tokens = output_tokens + 1 WHERE id = 5');
    assert.equal(stale(), 1);
  });

  await withDb('A page is answered while another process writes', async (db, file) => {
    insertRequestBatch(db, sampleEvents(200, now));
    assertSameAsSql(db, now, 'before');
    insertRequestBatch(db, sampleEvents(50, now, 3));
    const other = new DatabaseSync(file);
    try {
      build(db);
      other.exec('UPDATE requests SET output_tokens = output_tokens + 1 WHERE id < 20');
      other.exec('BEGIN IMMEDIATE');
      const started = performance.now();
      readUsage(db);
      assert.ok(performance.now() - started < 2500, 'must not sit out the 5 second lock timeout');
      assertSameAsSql(db, now, 'while locked');
      other.exec("UPDATE requests SET output_tokens = 9 WHERE id = 3; COMMIT");
      assertSameAsSql(db, now, 'after the other process');
    } finally {
      other.close();
    }
  });

  await withDb('A write in the middle of an answer hides no quarter hour', async (db, file) => {
    const now = Date.parse('2026-12-20T15:07:00.000Z');
    insertRequestBatch(db, sampleEvents(300, now));
    build(db);
    const busiest = db.prepare('SELECT slot FROM usage_slots ORDER BY LENGTH(cells) DESC LIMIT 1').get().slot;
    const other = new DatabaseSync(file);
    const prepare = db.prepare;
    try {
      // Another process edits a request each time the page looks at the saved totals.
      let writes = 0;
      db.prepare = function (sql) {
        if (/FROM usage_slots/.test(sql)) {
          writes += 1;
          other.prepare('UPDATE requests SET input_tokens = input_tokens + 1 WHERE created_at >= ? AND created_at < ?')
            .run(new Date(busiest * 900_000).toISOString(), new Date((busiest + 1) * 900_000).toISOString());
        }
        return prepare.call(this, sql);
      };
      for (const zone of ['UTC', 'Asia/Tokyo', 'Europe/Istanbul']) {
        const usage = readUsage(db, { includeRawHops: true, includeProbes: true }, zone);
        assert.equal(usage.requests, 300, zone);
      }
      assert.ok(writes > 3);
    } finally {
      delete db.prepare;
      other.close();
    }
    assertSameAsSql(db, now, 'afterwards');
  });

  await withDb('A damaged total is added up again from the requests', async (db) => {
    const now = Date.parse('2026-12-20T15:07:00.000Z');
    insertRequestBatch(db, sampleEvents(300, now));
    build(db);
    db.exec("UPDATE usage_slots SET cells = substr(cells, 1, 20) WHERE slot % 2 = 0; UPDATE usage_slots SET cells = 'null' WHERE slot % 5 = 0");
    db.exec(`UPDATE usage_slots SET cells = '[null, []]' WHERE slot % 7 = 0; UPDATE usage_slots SET cells = '[{"bad": null}, []]' WHERE slot % 11 = 0`);
    assertSameAsSql(db, now, 'damaged');
  });

  await withDb('Times in other notations are stored in one shape', async (db) => {
    const event = { source_tool: 'codex', account_id: 'x', model_id: 'gpt-6-astra', input_tokens: 5, output_tokens: 1 };
    insertRequestBatch(db, [
      { ...event, dedup_key: 'offset', created_at: '2026-12-20T03:10:00+03:00' },
      { ...event, dedup_key: 'short', created_at: '2026-12-20T00:14:59Z' },
    ]);
    assert.deepEqual(db.prepare('SELECT created_at FROM requests ORDER BY id').all().map((r) => r.created_at),
      ['2026-12-20T00:10:00.000Z', '2026-12-20T00:14:59.000Z']);
    assert.equal(readUsage(db).requests, 2);
  });

  await withDb('Times that fit no quarter hour never block an upgrade and count like in SQL', async (db, file) => {
    insertRequestBatch(db, sampleEvents(200 + ODD_TIMES.length, now));
    withoutTotals(db);
    ODD_TIMES.forEach((time, i) => db.prepare('UPDATE requests SET created_at = ? WHERE id = ?').run(time, 201 + i));
    // The neighbours of an unreadable time: its place must not be given to it as a free number.
    db.exec("UPDATE requests SET created_at = '2026-12-20T00:00:00.000Z' WHERE id = 1; UPDATE requests SET created_at = '2026-12-20T00:15:00.000Z' WHERE id = 2");
    closeDatabase(db, file);
    const upgraded = openDatabase(file);
    try {
      const { n } = upgraded.prepare('SELECT COUNT(*) AS n FROM requests').get();
      assert.equal(n, 200 + ODD_TIMES.length, 'nothing is lost');
      assertSameAsSql(upgraded, now, 'odd times');
      upgraded.exec("UPDATE requests SET created_at = '2026-12-19T10:00:00.000Z' WHERE id = 203");
      upgraded.exec("UPDATE requests SET created_at = 'yesterday' WHERE id = 5");
      upgraded.exec('DELETE FROM requests WHERE id = 206');
      assertSameAsSql(upgraded, now, 'odd times moved');
      const to = '2026-12-20T00:14:59.999Z';
      assert.equal(readUsage(upgraded, { to }).requests, getOverview(upgraded, { to, ...PLAIN }).kpis.requests, 'compared as text, like SQL');
    } finally {
      closeDatabase(upgraded, file);
    }
  });

  await withDb('An old time cannot reset what the totals have already seen', async (db) => {
    const all = { includeProbes: true, includeRawHops: true };
    const set = (tokens) => db.prepare('UPDATE requests SET input_tokens = ? WHERE id = 1').run(tokens);
    const same = () => assert.equal(readUsage(db, all).total().input_tokens, db.prepare('SELECT SUM(input_tokens) AS n FROM requests').get().n);
    insertRequestBatch(db, sampleEvents(1, now));
    for (const tokens of [50, 2, 3]) { set(tokens); same(); }
    for (const [i, time] of ['1969-12-31T23:30:00.000Z', '1969-12-31T23:45:00.000Z', '1970-01-01T00:00:00.000Z'].entries()) {
      insertRequestBatch(db, [{ ...sampleEvents(1, now, 20 + i)[0], created_at: time }]);
      set(900 + i);
      same();
    }
  });

  await withDb('Clocks that go back over midnight put every request on one day', async (db) => {
    const event = { source_tool: 'codex', account_id: 'x', model_id: 'gpt-6-astra', input_tokens: 5, output_tokens: 1 };
    // Asunción: 27 March 2022, 00:00 became 23:00 of the day before.
    insertRequestBatch(db, ['2022-03-27T02:15', '2022-03-27T02:59', '2022-03-27T03:10', '2022-03-27T03:59', '2022-03-27T04:01',
      '2006-10-29T02:15', '2006-10-29T02:30', '2006-10-29T02:45', '2006-10-29T03:30'].map((time, i) => ({
      ...event, dedup_key: `clock-${i}`, created_at: `${time}:00.000Z` })));
    build(db);
    for (const timeZone of ['America/Asuncion', 'America/St_Johns', 'America/Goose_Bay', 'Asia/Kathmandu', 'UTC']) {
      const days = getOverview(db, { timeZone }).timeseries;
      assert.deepEqual(days, getOverview(db, { timeZone, ...PLAIN }).timeseries, timeZone);
      assert.equal(days.reduce((n, day) => n + day.requests, 0), 9, timeZone);
    }
  });

  await withDb('Edits that are rolled back leave no trace', async (db) => {
    insertRequestBatch(db, sampleEvents(60, now));
    build(db);
    const tokens = () => readUsage(db).total().input_tokens;
    const committed = tokens();
    db.exec('BEGIN; UPDATE requests SET input_tokens = 123 WHERE id < 20');
    assert.notEqual(tokens(), committed);
    db.exec('ROLLBACK');
    assert.equal(tokens(), committed);
    db.exec("BEGIN; UPDATE requests SET input_tokens = 123 WHERE id < 20; UPDATE requests SET created_at = '2025-05-05T05:05:05.000Z' WHERE id = 4");
    assertSameAsSql(db, now, 'inside');
    db.exec('ROLLBACK');
    assertSameAsSql(db, now, 'rolled back');
    db.exec('BEGIN; UPDATE requests SET input_tokens = 321 WHERE id > 40');
    assertSameAsSql(db, now, 'inside again');
    db.exec('COMMIT');
    assertSameAsSql(db, now, 'committed');
  });

  await withDb('A rollback does not hide what another process saved meanwhile', async (db, file) => {
    const other = new DatabaseSync(file);
    // Only one time zone: a change of zones would clear the memory and hide the mistake.
    const same = (note) => assert.equal(readUsage(db, { includeRawHops: true, includeProbes: true }, 'UTC').total().input_tokens,
      db.prepare('SELECT SUM(input_tokens) AS n FROM requests').get().n, note);
    try {
      insertRequestBatch(db, sampleEvents(60, now));
      for (const end of ['ROLLBACK', 'COMMIT']) {
        build(db);
        same('before');
        // The other process saves new numbers, and a request in a quarter hour that had none.
        other.exec("UPDATE requests SET input_tokens = input_tokens + 10; UPDATE requests SET created_at = '2026-10-05T05:05:05.000Z' WHERE id = 30");
        build(other);
        db.exec("BEGIN; UPDATE requests SET input_tokens = 123 WHERE id < 20 OR id = 30");
        same('inside');
        db.exec(end);
        same(`after ${end}`);
      }
    } finally {
      other.close();
    }
  });

  await withDb('The last quarter hour of the calendar and dates that do not exist count like in SQL', async (db) => {
    insertRequestBatch(db, sampleEvents(40, now));
    const times = ['9999-12-31T23:59:59.999Z', '9999-12-31T23:45:00.000Z', '2026-03-01T04:05:06.000Z', '2026-03-02T00:00:00.000Z',
      '2026-03-02T12:05:31.000Z', '2026-02-28T23:59:59.999Z'];
    times.forEach((time, i) => db.prepare('UPDATE requests SET created_at = ?, merged_into_id = NULL, is_probe = 0 WHERE id = ?').run(time, i + 1));
    assertSameAsSql(db, now, 'edges');
    for (const day of ['2026-02-30', '2026-02-29', '2026-02-29T04:00:00.000Z', '2026-02-28T24:00:00.000Z', '9999-12-31']) {
      for (const filters of [{ from: day }, { to: day }]) {
        const { total, items } = listRequests(db, { ...filters, limit: 100 });
        assert.equal(total, items.length, JSON.stringify(filters));
        assert.equal(getOverview(db, filters).kpis.input_tokens, getOverview(db, { ...filters, ...PLAIN }).kpis.input_tokens, JSON.stringify(filters));
      }
    }
  });

  await withDb('Replaced rows and changed ids move with their request', async (db) => {
    insertRequestBatch(db, sampleEvents(80, now));
    assertSameAsSql(db, now, 'before');
    const columns = db.prepare('PRAGMA table_info(requests)').all().map((c) => c.name).filter((name) => name !== 'id');
    const read = columns.map((name) => (name === 'created_at' ? "'2026-12-01T08:00:00.000Z'" : name));
    db.exec(`INSERT OR REPLACE INTO requests (${columns}) SELECT ${read} FROM requests WHERE id = 7`);
    assertSameAsSql(db, now, 'replaced by its key');
    db.exec(`INSERT OR REPLACE INTO requests (id, ${columns}) SELECT id, ${read.map((c) => (c === 'dedup_key' ? "'other'" : c))} FROM requests WHERE id = 9`);
    assertSameAsSql(db, now, 'replaced by its id');
    db.exec('UPDATE requests SET id = 5000 WHERE id = 11');
    assertSameAsSql(db, now, 'new id');
    db.exec('UPDATE OR REPLACE requests SET dedup_key = (SELECT dedup_key FROM requests WHERE id = 13) WHERE id = 14');
    assertSameAsSql(db, now, 'another row took its key');
  });

  await withDb('A page that asks before the totals are ready takes no lock', async (db, file) => {
    insertRequestBatch(db, sampleEvents(900, now));
    const stale = () => db.prepare('SELECT COUNT(*) AS n FROM usage_slots WHERE rev = 0').get().n;
    const before = stale();
    assert.ok(before > 300);
    assert.equal(readUsage(db), null);
    assert.equal(getOverview(db).kpis.requests, getOverview(db, PLAIN).kpis.requests, 'plain SQL answers');
    assert.equal(stale(), before, 'and nothing was built under a lock');
    refreshUsageIndex(db);
    assert.ok(stale() < before && stale() > 0, 'one step stays short');
    const server = await startServer({ port: 0, dbPath: file, enableSyncLoop: false, quiet: true });
    try {
      const { routes } = await (await fetch(`http://127.0.0.1:${server.ports[0]}/api/identity`)).json();
      assert.ok(routes.length > 5, 'the model check waits for the totals instead of finding nothing');
    } finally {
      await server.close();
    }
  });

  await withDb('Time alone can change an answer, and then it is sent again', async (db, file) => {
    const server = await startServer({ port: 0, dbPath: file, enableSyncLoop: false, quiet: true });
    const realNow = Date.now;
    try {
      const event = { source_tool: 'codex', account_id: 'x', model_id: 'gpt-6-astra', context_tokens: 900, context_window: 1000, input_tokens: 5 };
      insertRequestBatch(server.db, [14.8, 2].map((minutes, i) => ({
        ...event, dedup_key: `live-${i}`, session_id: `live-${i}`, created_at: new Date(realNow() - minutes * 60_000).toISOString() })));
      const ask = (tag) => fetch(`http://127.0.0.1:${server.ports[0]}/api/context-live`, tag ? { headers: { 'If-None-Match': tag } } : {});
      const first = await ask();
      assert.equal((await first.json()).activeSessions.length, 2);
      Date.now = () => realNow() + 30_000;
      const later = await ask(first.headers.get('etag'));
      assert.equal(later.status, 200);
      assert.equal((await later.json()).activeSessions.length, 1);
    } finally {
      Date.now = realNow;
      await server.close();
    }
  });

  await withDb('A word is searched as a word, also when it is "all"', async (db) => {
    insertRequestBatch(db, sampleEvents(20, now));
    for (const filters of [{ q: 'all' }, { search: 'all' }, { sessionId: 'all' }, { session_id: 'all' }]) {
      const { items, total } = listRequests(db, filters);
      assert.deepEqual([items.length, total], [0, 0], JSON.stringify(filters));
    }
    assert.equal(listRequests(db, { accountId: 'all', model: 'all', status: 'all' }).total, listRequests(db).total);
  });

  await withDb('A database from before the totals is taken over once', async (db, file) => {
    insertRequestBatch(db, sampleEvents(300, now));
    withoutTotals(db);
    closeDatabase(db, file);
    const upgraded = openDatabase(file);
    try {
      assertSameAsSql(upgraded, now, 'upgraded');
      assert.equal(sourceCounts(upgraded).reduce((n, s) => n + s.requests, 0), readUsage(upgraded).requests);
    } finally {
      closeDatabase(upgraded, file);
    }
    const again = openDatabase(file);
    assert.equal(again.prepare('SELECT COUNT(*) AS n FROM usage_slots WHERE rev = 0').get().n, 0, 'not built twice');
    closeDatabase(again, file);
  });

  await withDb('Session cards read the newest measured request', async (db) => {
    insertRequestBatch(db, sampleEvents(600, now));
    for (const tree of getSwarmTrees(db)) {
      const rows = db.prepare(`SELECT * FROM requests WHERE session_id = ? AND merged_into_id IS NULL AND is_probe = 0
        ORDER BY created_at DESC, id DESC`).all(tree.session_id);
      const newest = rows.find((r) => r.ttft_ms !== null || r.tpot_ms !== null || r.tok_per_sec !== null) || rows[0];
      assert.equal(tree.latest_ttft_ms, newest?.ttft_ms ?? null);
      assert.equal(tree.unbilled_requests, rows.filter((r) => r.pricing_status === 'unknown').length);
      assert.equal(tree.unpriced_requests, rows.filter((r) => ['unknown', 'reported'].includes(r.pricing_status)).length);
    }
  });

  await withDb('An unchanged page costs nothing, and every writer is noticed', async (db, file) => {
    insertRequestBatch(db, sampleEvents(50, now));
    const server = await startServer({ port: 0, dbPath: file, enableSyncLoop: false, quiet: true });
    const other = new DatabaseSync(file);
    try {
      const ask = async (route, tag) => fetch(`http://127.0.0.1:${server.ports[0]}${route}`, tag ? { headers: { 'If-None-Match': tag } } : {});
      for (const route of ['/api/overview?view=dashboard', '/api/context-live', '/api/accounts/compare', '/api/identity']) {
        const first = await ask(route);
        assert.equal(first.status, 200);
        const again = await ask(route, first.headers.get('etag'));
        assert.equal(again.status, 304, route);
        assert.equal(await again.text(), '');
        assert.equal((await ask(`${route}${route.includes('?') ? '&' : '?'}privacyMask=0`, first.headers.get('etag'))).status, 200, 'masked and open answers differ');
        other.exec("UPDATE requests SET output_tokens = output_tokens + 1, context_tokens = context_tokens + 7, model_id = model_id || 'x'");
        other.exec("UPDATE sessions SET title = COALESCE(title, '') || 'x'");
        assert.equal((await ask(route, first.headers.get('etag'))).status, 200, `${route} after another process wrote`);
      }
      const whole = await (await ask('/api/overview')).json();
      const page = await (await ask('/api/overview?view=dashboard')).json();
      for (const key of ['kpis', 'byModel', 'bySource', 'timeseries', 'perRequestStats']) assert.deepEqual(page[key], whole[key], key);
      assert.ok(whole.swarmTrees && whole.byAccount && whole.heatmap && !page.swarmTrees, 'scripts still get the full answer');
    } finally {
      other.close();
      await server.close();
    }
  });
}

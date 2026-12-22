/** What stored requests say about a model, and the few warnings that follow from it. */
import { sandbox } from './isolated-home.mjs';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import {
  closeDatabase, exportData, getOverview, getRequestById, getSettings, hideWarning, listRequests, saveForensicCapture, insertRequestBatch, openDatabase,
  readIdentity, readWarnings, updateSettings, upsertAccountIntel, upsertQuotaSnapshots,
} from '../src/db/index.mjs';
import { runSyncAll } from '../src/collectors/index.mjs';
import { getForensicCaptureById } from '../src/db/queries.mjs';
import { compareNames, describeId, judgeRequest } from '../src/forensics/passive-judge.mjs';
import { toRequestEvent } from '../src/forensics/fingerprint-engine.mjs';
import { maskAddresses, maskPrivateText, resolveAddresses } from '../src/server/privacy.mjs';
import { startServer } from '../src/server/server.mjs';

const CLAUDE_ID = 'msg_01AbCdEfGhJkLmNpQrStUvWx';
const RESP_ID = `resp_${'0a1b2c3d'.repeat(6)}`;
const CHAT_ID = 'chatcmpl-AbCdEfGhIjKlMnOpQrStUvWxYz012';
const MINUTE = 60_000;

export async function runIdentitySuite(check) {
  const now = Date.now();
  const withDb = (name, run) => check(name, async () => {
    const db = openDatabase(':memory:');
    try {
      await run(db);
    } finally {
      closeDatabase(db);
    }
  });
  let serial = 0;
  /** `count` requests, one per minute, the last one `minutesAgo` minutes ago. */
  const series = (count, minutesAgo, extra = {}) => Array.from({ length: count }, (_, i) => {
    const { requested, ...event } = extra;
    return {
      dedup_key: `identity:${serial++}`, created_at: new Date(now - (minutesAgo + count - 1 - i) * MINUTE).toISOString(),
      source_tool: 'omniroute', account_id: 'route-a', session_id: 'omr:s', provider: 'reseller', model_id: 'claude-opus-5-6',
      input_tokens: 100, output_tokens: 10, status_code: 200, ...event,
      meta_json: JSON.stringify({ ...(requested && { requested_model: requested }) }),
    };
  });
  const only = (db) => {
    const routes = readIdentity(db, { now });
    assert.equal(routes.length, 1, JSON.stringify(routes));
    return routes[0];
  };
  const modelWarnings = (db) => readWarnings(db, getSettings(db).alerts, { now }).filter((w) => w.kind === 'model');

  await check('ID forms name a maker only where one maker writes them', () => {
    assert.deepEqual(describeId(CLAUDE_ID), { form: 'anthropic', maker: 'anthropic' });
    assert.deepEqual(describeId('msg_bdrk_01AbCdEfGhJkLmNpQrStUvWx'), { form: 'bedrock', maker: 'anthropic' });
    assert.deepEqual(describeId(RESP_ID), { form: 'openai_responses', maker: 'openai' });
    for (const id of [CHAT_ID, 'chatcmpl-0b1c2d3e-aaaa-4bbb-8ccc-1234567890ab', 'gen-1766400000-AbCdEf', '0b1c2d3e-aaaa-4bbb-8ccc-1234567890ab', 'x']) {
      assert.equal(describeId(id).maker, null, id);
    }
    assert.deepEqual(describeId(null), { form: 'none', maker: null });
  });

  await check('Names differ only when the model really differs', () => {
    for (const [asked, answered] of [
      ['cc/claude-opus-5-6', 'claude-opus-5-6-20261201'], ['gpt-6-astra-high', 'gpt-6-astra'],
      ['openrouter/anthropic/claude-opus-5-6:beta', 'claude-opus-5-6'], ['claude-sonnet-4-5', 'claude-sonnet-4.5'], ['Gemini 4 Neon (High)', 'gemini-4-neon'],
      ['gpt-6-astra', 'gpt-6-astra-2026-12-01'],
    ]) assert.equal(compareNames(asked, answered), 'same', `${asked} ${answered}`);
    for (const [asked, answered] of [
      ['claude-opus-5-6', 'claude-haiku-5-5'], ['gpt-6-astra', 'gpt-6-astra-mini'], ['gpt-5', 'gpt-5.1'], ['claude-opus-4', 'claude-opus-4-1'],
    ]) assert.equal(compareNames(asked, answered), 'version', `${asked} ${answered}`);
    assert.equal(compareNames('claude-opus-5-6', 'gpt-6-astra'), 'maker');
    assert.equal(compareNames('my-fast-alias', 'gpt-6-astra'), null, 'an alias says nothing');
  });

  await check('A single request is judged by what it carries, never as genuine', () => {
    const verdict = (row) => judgeRequest({ source_tool: 'omniroute', model_id: 'claude-opus-5-6', ...row }).verdict;
    assert.equal(verdict({ response_id: CLAUDE_ID }), 'fits');
    assert.equal(verdict({ response_id: CHAT_ID }), 'translated');
    assert.equal(verdict({ response_id: 'req-77' }), 'none');
    assert.equal(verdict({}), 'none');
    assert.equal(verdict({ model_id: 'gpt-6-astra', response_id: CHAT_ID }), 'none', 'many servers write chatcmpl IDs');
    assert.equal(verdict({ model_id: 'gpt-6-astra', response_id: CLAUDE_ID }), 'translated');
    assert.equal(verdict({ model_id: 'home-model', response_id: CLAUDE_ID }), 'none');
    assert.equal(verdict({ model_id: 'gpt-6-astra', meta_json: '{"requested_model":"claude-opus-5-6"}' }), 'maker');
    assert.equal(verdict({ combo_name: 'team', model_id: 'gpt-6-astra', meta_json: '{"requested_model":"claude-opus-5-6"}' }), 'none');
    assert.equal(judgeRequest({ meta_json: '{requested_model broken' }).verdict, 'none');
  });

  await withDb('A route that changes its ID form warns once, stays hidden, and becomes normal', async (db) => {
    insertRequestBatch(db, series(40, 300, { response_id: CLAUDE_ID }));
    insertRequestBatch(db, series(4, 60, { response_id: CHAT_ID }));
    assert.deepEqual(modelWarnings(db), [], 'four answers are not enough');
    insertRequestBatch(db, series(3, 20, { response_id: CHAT_ID }));
    const [warning, ...more] = modelWarnings(db);
    assert.deepEqual(more, []);
    assert.deepEqual([warning.state, warning.from, warning.to, warning.before, warning.since], ['changed', 'anthropic', 'chatcmpl', 40, 7]);
    assert.equal(only(db).verdict, 'changed');
    hideWarning(db, warning.key);
    insertRequestBatch(db, series(5, 5, { response_id: CHAT_ID }));
    assert.deepEqual(modelWarnings(db), []);
    hideWarning(db, warning.key, false);
    assert.equal(modelWarnings(db).length, 1);
    assert.deepEqual(readIdentity(db, { now: now + 8 * 24 * 60 * MINUTE })[0].change, null);
  });

  await withDb('No false alarm: mixed routes, missing IDs, new models, probes, combos and failures', async (db) => {
    for (let i = 0; i < 40; i++) insertRequestBatch(db, series(1, 400 - i, { account_id: 'mixed', response_id: i % 3 ? CLAUDE_ID : CHAT_ID }));
    insertRequestBatch(db, series(8, 10, { account_id: 'mixed', response_id: CHAT_ID }));
    insertRequestBatch(db, series(60, 400, { account_id: 'strays', response_id: CLAUDE_ID }));
    insertRequestBatch(db, series(3, 60, { account_id: 'strays', response_id: CHAT_ID }));
    insertRequestBatch(db, series(30, 40, { account_id: 'strays', response_id: CLAUDE_ID }));
    insertRequestBatch(db, series(40, 300, { account_id: 'late-ids' }));
    insertRequestBatch(db, series(10, 5, { account_id: 'late-ids', response_id: CLAUDE_ID }));
    insertRequestBatch(db, series(40, 300, { account_id: 'lost-ids', response_id: CLAUDE_ID }));
    insertRequestBatch(db, series(10, 5, { account_id: 'lost-ids' }));
    insertRequestBatch(db, series(40, 300, { account_id: 'new-model', response_id: CLAUDE_ID }));
    insertRequestBatch(db, series(10, 5, { account_id: 'new-model', model_id: 'gpt-6-astra', response_id: RESP_ID }));
    insertRequestBatch(db, series(40, 300, { account_id: 'probe', response_id: CLAUDE_ID }));
    insertRequestBatch(db, series(10, 5, { account_id: 'probe', response_id: CHAT_ID, is_probe: true }));
    insertRequestBatch(db, series(10, 5, { account_id: 'combo', combo_name: 'team', model_id: 'gpt-6-astra', requested: 'claude-opus-5-6' }));
    insertRequestBatch(db, series(10, 5, { account_id: 'failed', model_id: 'gpt-6-astra', requested: 'claude-opus-5-6', status: 'error:502', status_code: 502 }));
    insertRequestBatch(db, series(2, 5, { account_id: 'twice', model_id: 'gpt-6-astra', requested: 'claude-opus-5-6' }));
    assert.deepEqual(modelWarnings(db), []);
  });

  await withDb('Another model than the one asked for is named with both names', async (db) => {
    insertRequestBatch(db, series(30, 100, { requested: 'claude-opus-5-6', model_id: 'claude-opus-5-6-20261201', response_id: CLAUDE_ID }));
    assert.equal(only(db).verdict, 'fits');
    insertRequestBatch(db, series(3, 5, { requested: 'claude-opus-5-6', model_id: 'gpt-6-astra', response_id: RESP_ID }));
    const [warning] = modelWarnings(db);
    assert.deepEqual([warning.state, warning.model, warning.answered, warning.count, warning.level],
      ['other', 'claude-opus-5-6', 'gpt-6-astra', 3, 'warn']);
    const detail = getRequestById(db, warning.requestId);
    assert.equal(detail.identity.verdict, 'maker');
    updateSettings(db, { alerts: { warn_model: false } });
    assert.deepEqual(modelWarnings(db), []);
    assert.equal(getSettings(db).alerts.warn_quota, true, 'other switches stay on');
  });

  await withDb('Order in time counts, not the order of import', async (db) => {
    insertRequestBatch(db, series(10, 5, { response_id: CHAT_ID }));
    insertRequestBatch(db, series(40, 600, { response_id: CLAUDE_ID }));
    assert.equal(only(db).change.to, 'chatcmpl');
    insertRequestBatch(db, series(1, 0, { response_id: CLAUDE_ID }));
    assert.equal(only(db).change, null, 'the old form came back');
  });

  await withDb('Claude Code logs: message ID, request ID and signed thinking, without keeping the signature', async (db) => {
    const dir = path.join(sandbox, 'identity-claude', 'project');
    fs.mkdirSync(dir, { recursive: true });
    const signature = 'Ab9/'.repeat(40);
    const line = (uuid, content) => JSON.stringify({
      type: 'assistant', uuid, sessionId: 'sess', requestId: 'req_011AbCdEfGhJkLmNpQrStUvW', timestamp: new Date(now - MINUTE).toISOString(),
      message: { id: CLAUDE_ID, model: 'claude-opus-5-6', content, usage: { input_tokens: 5, output_tokens: 9 } },
    });
    fs.writeFileSync(path.join(dir, 'a.jsonl'), [
      line('1', [{ type: 'thinking', thinking: 'private', signature }]), line('2', [{ type: 'text', text: 'private' }]), '',
    ].join('\n'));
    const result = await runSyncAll(db, { sources: ['claude-code'], claudeProjectsDir: path.dirname(dir), fetchLiveUsage: false });
    assert.deepEqual(result.errors, []);
    const route = only(db);
    assert.equal(route.verdict, 'fits');
    for (const reason of ['id_fits', 'signed', 'request_id', 'named_by_answer']) assert.ok(route.reasons.includes(reason), reason);
    const stored = JSON.stringify(db.prepare('SELECT * FROM requests LIMIT 100').all());
    assert.ok(!stored.includes(signature.slice(0, 40)) && !stored.includes('private'));
  });

  await withDb('Quota, cost and failing agents warn with facts and can be switched off', async (db) => {
    const at = (minutes) => new Date(now + minutes * MINUTE).toISOString();
    upsertQuotaSnapshots(db, [[-30, 25], [-15, 17], [0, 10]].map(([m, remaining_pct]) => ({
      account_id: 'orchard', source_tool: 'codex', window_key: '5h', reset_at: at(90), captured_at: at(m), remaining_pct,
    })));
    for (let day = 1; day <= 6; day++) insertRequestBatch(db, series(1, day * 1440, { billed_cost_usd: 2, plan_type: 'api' }));
    insertRequestBatch(db, series(4, 1, { session_id: 'loop', status: 'error:429', status_code: 429 }));
    const read = (moment = now) => readWarnings(db, getSettings(db).alerts, { now: moment, timeZone: 'UTC' });
    assert.deepEqual(read().map((w) => [w.kind, w.state]), [['quota', 'risk']]);
    insertRequestBatch(db, series(1, 0, { session_id: 'loop', status: 'error:429', status_code: 429 }));
    insertRequestBatch(db, series(1, 0, { billed_cost_usd: 9, plan_type: 'api', session_id: 'other' }));
    const all = read();
    assert.deepEqual(all.map((w) => [w.kind, w.state, w.level]), [['failing', 'failing', 'bad'], ['quota', 'risk', 'warn'], ['cost', 'jump', 'warn']]);
    assert.deepEqual([all[0].count, all[0].code], [5, 429]);
    assert.ok(all[2].spent >= 9 && all[2].usual === 2);
    insertRequestBatch(db, series(1, 3 * 1440, { billed_cost_usd: 6, plan_type: 'api' }));
    assert.ok(!read().some((w) => w.kind === 'cost'), 'a day of 8 happened before, so 9 is no jump');
    insertRequestBatch(db, series(1, 0, { billed_cost_usd: 4, plan_type: 'api', session_id: 'other' }));
    assert.ok(read().some((w) => w.kind === 'cost' && w.highest === 8));
    insertRequestBatch(db, series(1, 0, { session_id: 'loop' }));
    assert.ok(!read().some((w) => w.kind === 'failing'), 'one success ends it');
    updateSettings(db, { alerts: { warn_quota: false, warn_cost: false } });
    assert.deepEqual(read(), []);
    updateSettings(db, { alerts: { warn_cost: true, daily_budget_usd: 4 } });
    assert.deepEqual(read().map((w) => w.state), ['jump'], 'the limit is one for the list value');
    db.prepare("UPDATE requests SET api_list_cost_usd = 5, pricing_status = 'priced' WHERE id = (SELECT MAX(id) FROM requests)").run();
    assert.deepEqual(read().map((w) => w.state), ['budget']);
    updateSettings(db, { alerts: { enabled: false } });
    assert.deepEqual(read(), []);
  });

  await withDb('One unusual old time or a value of another type silences nothing', async (db) => {
    insertRequestBatch(db, series(3, 5, { requested: 'claude-opus-5-6', model_id: 'gpt-6-astra', response_id: RESP_ID }));
    db.prepare("UPDATE requests SET api_list_cost_usd = 9, pricing_status = 'priced'").run();
    updateSettings(db, { alerts: { daily_budget_usd: 4 } });
    const kinds = () => readWarnings(db, getSettings(db).alerts, { now, timeZone: 'UTC' }).map((w) => w.kind);
    assert.deepEqual(kinds(), ['model', 'cost']);
    insertRequestBatch(db, series(4, 9000, { account_id: 'old' }));
    ['2025-01-01T04:05:06+01:00', '1969-12-31T23:30:00.000Z', 'soon', '2025-13-40T12:15:00Z'].forEach((time, i) =>
      db.prepare('UPDATE requests SET created_at = ? WHERE id = ?').run(time, 4 + i));
    for (const [i, value] of [123, ['x'], { a: 1 }, true, null, 'y'.repeat(5000)].entries()) {
      const meta = JSON.stringify({ requested_model: value, message_id: value, request_id: value, thinking: value });
      insertRequestBatch(db, [{ ...series(1, i, { account_id: `type-${i}` })[0], meta_json: meta }]);
    }
    assert.deepEqual(kinds(), ['model', 'cost']);
    assert.equal(readIdentity(db, { now }).filter((r) => r.account.startsWith('type-') && r.verdict === 'none').length, 6);
  });

  await withDb('A day has 24 hours: older and future mismatches do not count', async (db) => {
    const wrong = { requested: 'claude-opus-5-6', model_id: 'gpt-6-astra', response_id: RESP_ID };
    for (const hours of [200, 72, 1, -3, -30]) insertRequestBatch(db, series(1, hours * 60, wrong));
    assert.deepEqual(modelWarnings(db), []);
    insertRequestBatch(db, series(2, 5, wrong));
    assert.deepEqual(modelWarnings(db).map((w) => w.count), [3]);
  });

  await withDb('The newest answer counts, however often forms take turns or hops hide', async (db) => {
    const ids = [CLAUDE_ID, CHAT_ID, RESP_ID];
    insertRequestBatch(db, Array.from({ length: 41 }, (_, i) => ({ ...series(1, 0)[0], response_id: ids[i % 3],
      created_at: new Date(now - 60_000 + i * 1000).toISOString() })));
    const { requestId, lastAt } = only(db);
    assert.equal(requestId, db.prepare('SELECT MAX(id) AS id FROM requests').get().id);
    assert.equal(lastAt, new Date(now - 20_000).toISOString());
    assert.equal(only(db).requests, 41);
    db.exec('DELETE FROM requests');
    insertRequestBatch(db, series(25, 30, { response_id: CLAUDE_ID }));
    insertRequestBatch(db, series(6, 1, { response_id: CHAT_ID }));
    db.exec('UPDATE requests SET merged_into_id = (SELECT MAX(id) FROM requests) WHERE id <= (SELECT MIN(id) + 24 FROM requests)');
    assert.deepEqual([only(db).change?.from, only(db).change?.to], ['anthropic', 'chatcmpl']);
  });

  await withDb('A model group of the router never warns', async (db) => {
    insertRequestBatch(db, series(20, 60, { combo_name: 'team', model_id: 'gpt-6-astra', response_id: RESP_ID }));
    insertRequestBatch(db, series(6, 5, { combo_name: 'team', model_id: 'glm-5.2', response_id: CHAT_ID }));
    assert.deepEqual(modelWarnings(db), []);
    assert.ok(readIdentity(db, { now }).every((r) => r.verdict !== 'changed'));
  });

  await withDb('Nothing is claimed that was not seen', async (db) => {
    const dir = path.join(sandbox, 'identity-redacted', 'project');
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, 'a.jsonl'), `${JSON.stringify({
      type: 'assistant', uuid: '1', sessionId: 'sess', timestamp: new Date(now - MINUTE).toISOString(),
      message: { id: CLAUDE_ID, model: 'claude-opus-5-6', content: [{ type: 'redacted_thinking', data: 'opaque' }], usage: { input_tokens: 5, output_tokens: 9 } },
    })}\n`);
    await runSyncAll(db, { sources: ['claude-code'], claudeProjectsDir: path.dirname(dir), fetchLiveUsage: false });
    assert.ok(!only(db).reasons.includes('signed'));
    const unnamed = judgeRequest(toRequestEvent({ claimedModel: 'claude-opus-5-6', flags: [], parsed: { id: CHAT_ID } }));
    assert.ok(unnamed.reasons.includes('named_by_tool') && !unnamed.reasons.includes('name_same'));
    const named = judgeRequest(toRequestEvent({ claimedModel: 'claude-opus-5-6', wireModel: 'claude-opus-5-6', flags: [], parsed: { id: CLAUDE_ID } }));
    assert.ok(named.reasons.includes('named_by_answer') && named.reasons.includes('name_same'));
  });

  await withDb('Known account facts are not written again', async (db) => {
    const fact = { account_id: 'relay', source_tool: 'omniroute', provider: 'x', quota_5h_remaining_pct: 40, quota_5h_reset_at: '2026-12-22T20:00:00.000Z', fast_tier: false, detected_plan: 'pro' };
    assert.equal(upsertAccountIntel(db, [fact]).updated, 1);
    const writes = db.prepare('SELECT total_changes() AS n').get().n;
    assert.equal(upsertAccountIntel(db, [fact]).updated, 0);
    assert.equal(upsertAccountIntel(db, [{ account_id: 'relay', source_tool: 'omniroute' }]).updated, 0);
    assert.equal(db.prepare('SELECT total_changes() AS n').get().n, writes);
    for (const news of [{ quota_5h_remaining_pct: 39 }, { fast_tier: true }, { detected_plan: 'max' }]) {
      assert.equal(upsertAccountIntel(db, [{ ...fact, quota_5h_remaining_pct: 39, ...news }]).updated, 1, JSON.stringify(news));
      Object.assign(fact, { quota_5h_remaining_pct: 39 }, news);
    }
  });

  await withDb('With masking on, stored details show no user name and no key', async (db) => {
    const key = `sk-${'fakeWiretokOnly0123456789'.repeat(2)}`;
    insertRequestBatch(db, series(3, 5, { endpoint: '/v1/generate?key=in-the-address', workspace: 'C:\\Users\\alice\\demo' }));
    db.prepare('UPDATE requests SET meta_json = ?').run(JSON.stringify({ client_secret: 'in-the-details', note: `Bearer ${key}`,
      path: 'C:\\Users\\alice\\test', files: ['/home/alice/a'], message_id: 'kept' }));
    const { id } = db.prepare('SELECT MIN(id) AS id FROM requests').get();
    const answers = (privacyMask) => JSON.stringify([listRequests(db, { privacyMask }), getRequestById(db, id, { privacyMask }), getOverview(db, { privacyMask })]);
    for (const secret of ['alice', key, 'in-the-details', 'in-the-address']) {
      assert.ok(!answers(true).includes(secret), secret);
      assert.ok(answers(false).includes(secret), `${secret} is still there for its owner`);
    }
    assert.equal(getRequestById(db, id, { privacyMask: true }).meta.message_id, 'kept');
  });

  await check('With masking on, captures, exports and the command line show no address, key or user name', async () => {
    const file = path.join(sandbox, 'private-text.sqlite');
    const db = openDatabase(file);
    const key = `sk-proj-${'fakeWiretokOnly0123456789'.repeat(2)}`;
    const person = 'person+work@example.test';
    const home = 'C:\\Users\\alice\\demo';
    const hidden = ['person+', encodeURIComponent('person+work'), 'person%2', key, 'alice', 'in-the-query', 'in-the-login', 'in-a-field', 'dXNlcjpwYXNz', 'ghp_0123'];
    const inside = JSON.stringify({ note: `at ${home}\n${key}`, url: 'https://me:in-the-login@relay.test/v1?key=in-the-query', api_secret: 'in-a-field',
      custom: 'Basic dXNlcjpwYXNz', pat: `ghp_${'0123456789'.repeat(4)}` });
    const none = (text, where) => { for (const word of hidden) assert.ok(!text.includes(word), `${where} shows ${word}`); };
    try {
      insertRequestBatch(db, series(6, 1, { account_id: person, session_id: `run:${person}:${key}`, title: `Fix ${home} with ${key}`,
        endpoint: `/v1/${encodeURIComponent(person)}?key=in-the-query`, status: `error: ${key} ${home}`, status_code: 429 }));
      db.prepare('UPDATE requests SET meta_json = ?').run(inside);
      upsertQuotaSnapshots(db, [{ account_id: person, source_tool: 'omniroute', window_key: '5h', provider: 'demo', remaining_pct: 9, captured_at: new Date(now).toISOString() }]);
      saveForensicCapture(db, { capture_id: 'cap', source_tool: 'tee-proxy', base_url: 'https://me:in-the-login@relay.test/v1?key=in-the-query', account_id: person, requested_model: 'm' });
      db.prepare('UPDATE sse_forensics SET headers_json = ?, analysis_json = ?, attribution_json = ?').run(inside, inside, inside);
      for (const maskAccountIdDirectly of [true, false]) none(maskPrivateText(JSON.stringify(getForensicCaptureById(db, 'cap', { privacyMask: true, maskAccountIdDirectly }))), 'capture');
      for (const format of ['json', 'csv']) none(exportData(db, {}, format), format);
      const run = (...args) => execFileSync(process.execPath, ['--no-warnings', 'bin/wiretok.mjs', ...args, '--db', file], { encoding: 'utf8', windowsHide: true });
      for (const args of [['export'], ['export', '--format', 'csv'], ['accounts', '--json'], ['today', '--json'], ['status', '--json'], ['accounts']]) none(run(...args), args.join(' '));
      updateSettings(db, { privacy_mask: false });
      assert.ok(run('export').includes(person), 'open exports stay open');
      updateSettings(db, { privacy_mask: true });
    } finally {
      closeDatabase(db, file);
    }
    const server = await startServer({ port: 0, dbPath: file, enableSyncLoop: false, quiet: true });
    try {
      const routes = ['requests', 'requests/1', 'overview', 'sessions', 'warnings', 'accounts', 'live-context', 'forensics/history', 'forensics/capture/cap', 'export?format=json', 'export?format=csv'];
      const read = async (route) => {
        const res = await fetch(`http://127.0.0.1:${server.ports[0]}/api/${route}`, { signal: AbortSignal.timeout(30000) });
        assert.equal(res.status, 200, route);
        return res.text();
      };
      for (const route of routes) none(await read(route), route);
    } finally {
      await server.close();
    }
  });

  await check('The first warnings are read while another process writes', () => {
    const file = path.join(sandbox, 'busy-warnings.sqlite');
    const db = openDatabase(file);
    const other = new DatabaseSync(file);
    try {
      insertRequestBatch(db, series(6, 1, { status_code: 429, status: 'error' }));
      db.exec('PRAGMA busy_timeout = 40');
      other.exec("BEGIN IMMEDIATE; UPDATE requests SET title = 'x'");
      assert.equal(readWarnings(db, getSettings(db).alerts, { now }).filter((w) => w.kind === 'failing').length, 1);
      assert.equal(db.prepare('PRAGMA busy_timeout').get().timeout, 40, 'the patience of the caller is kept');
    } finally {
      other.close();
      closeDatabase(db, file);
    }
  });

  await check('With masking on, no answer holds an address, and what is shown can be used', async () => {
    const file = path.join(sandbox, 'privacy.sqlite');
    const server = await startServer({ port: 0, dbPath: file, enableSyncLoop: false, quiet: true });
    const [port] = server.ports;
    const call = async (route, method = 'GET', body) => {
      const res = await fetch(`http://127.0.0.1:${port}${route}`, { method, signal: AbortSignal.timeout(30000), headers: { 'Content-Type': 'application/json' }, ...(body && { body: JSON.stringify(body) }) });
      return res.text();
    };
    const stream = new AbortController();
    try {
      const people = ['person@example.test', 'polson@example.test', 'person@123mail.test', 'person@latest.test', 'person+work@123mail.test', 'per.son_x@123mail.xn--p1ai'];
      for (const [i, person] of people.entries()) {
        const everywhere = { account_id: person, account_email: person, session_id: `agent:${person}`, title: `Mail to ${person}\nand **${person}**`,
          workspace: `C:\\Users\\x\\${person}`, endpoint: `/v1/${person}`, provider: person, safety_identifier: person };
        insertRequestBatch(server.db, series(6, 1, { ...everywhere, status: `error: ${person}`, status_code: 429, id: undefined }));
        insertRequestBatch(server.db, series(4, 20, { ...everywhere, requested: `relay/${person}`, response_id: RESP_ID }));
        insertRequestBatch(server.db, series(4, 40, { ...everywhere, requested: 'claude-opus-5-6', model_id: 'gpt-6-astra' }));
        upsertAccountIntel(server.db, [{ account_id: person, source_tool: 'omniroute', email_or_label: person, metadata_json: { login: person, [person]: 1 } }]);
        upsertQuotaSnapshots(server.db, [30, 15, 0].map((m) => ({ account_id: person, source_tool: 'omniroute', window_key: '5h', provider: `demo-${person}`,
          remaining_pct: 9 + m, reset_at: new Date(now + 9e6).toISOString(), captured_at: new Date(now - m * MINUTE).toISOString(), raw_json: { person } })));
        saveForensicCapture(server.db, { capture_id: `cap-${i}`, source_tool: 'tee-proxy', base_url: `https://x.test/${encodeURIComponent(person)}`,
          account_id: person, requested_model: 'm', raw_excerpt: `id: ${person}` });
      }
      updateSettings(server.db, { privacy_mask: true });
      const frames = [];
      const events = await fetch(`http://127.0.0.1:${port}/api/stream`, { signal: stream.signal });
      const listening = (async () => { for await (const chunk of events.body) frames.push(Buffer.from(chunk).toString()); })().catch((error) => { if (!stream.signal.aborted) throw error; });

      const { id } = server.db.prepare('SELECT MIN(id) AS id FROM requests').get();
      const routes = ['overview', 'overview?view=dashboard', 'requests', `requests/${id}`, 'sessions', 'swarm-trees', 'live-context', 'context-live',
        'accounts/compare', 'accounts', 'models', 'identity', 'warnings', 'check-in', 'check-in?hours=24', 'export?format=json', 'export?format=csv',
        'forensics/history', 'forensics/capture/cap-0', 'forensics/profiles', 'forensics/tests', 'tee/status', 'tee/snippets', 'sync/status',
        'maintenance/stats', 'settings', 'settings/compact-snippets', 'integrations', 'health', 'auth/status', 'lan/status', `nothing/${people[0]}`];
      const leaks = (text) => people.filter((person) => text.includes(person) || text.includes(encodeURIComponent(person)));
      let held = 0;
      for (const route of routes) {
        const text = await call(`/api/${route}`);
        assert.deepEqual(leaks(text), [], route);
        if (!route.startsWith('export?format=csv')) JSON.parse(text);
        if (text.includes('@example.test') || text.includes('%40example.test')) held += 1;
        const open = `${route}${route.includes('?') ? '&' : '?'}privacyMask=1`;
        assert.deepEqual(leaks(await call(`/api/${open}`)), [], open);
      }
      assert.ok(held >= 12, `the addresses really were in many answers, not only ${held}`);
      assert.deepEqual(leaks(await call('/api/requests?privacyMask=0')), people, 'open answers stay open');

      // Both people share the mask "p***n". The page can still ask for one of them, and change one of them.
      const accounts = JSON.parse(await call('/api/accounts')).accounts.map((a) => a.account_id);
      assert.equal(new Set(accounts).size, accounts.length, accounts.join());
      const shown = accounts.filter((a) => a.includes('@example.test'));
      assert.equal(shown.length, 2, accounts.join());
      const { rows } = JSON.parse(await call('/api/requests?limit=50'));
      for (const row of rows) {
        const same = JSON.parse(await call(`/api/requests?limit=50&sessionId=${encodeURIComponent(row.session_id)}`));
        assert.equal(same.total, 14, row.session_id);
      }
      const answer = await call(`/api/accounts/${encodeURIComponent(shown[1])}`, 'PATCH', { display_name: `Work ${shown[1]}` });
      assert.deepEqual(leaks(answer), []);
      const saved = server.db.prepare("SELECT account_id, display_name FROM accounts WHERE display_name LIKE 'Work %'").all();
      assert.equal(saved.length, 1);
      assert.equal(saved[0].display_name, `Work ${saved[0].account_id}`);
      for (let i = 0; i < 50 && !frames.join('').includes('account_updated'); i++) await new Promise((resolve) => { setTimeout(resolve, 20); });
      assert.match(frames.join(''), /account_updated/);
      assert.deepEqual(leaks(frames.join('')), [], 'live stream');
      stream.abort();
      await listening;
    } finally {
      stream.abort();
      await server.close();
    }
  });

  await check('Masking leaves everything else alone', () => {
    for (const text of ['left-pad@1.2.3', 'a@2.0.0-rc.1', 'x@default', 'claude-opus-4@20250514', 'npm i wiretok@latest', '@types/node', 'a @ b', '{"a":"\\n@x"}']) assert.equal(maskAddresses(text), text);
    for (const value of ['\nbob@example.test', '\u0007bob@example.test', 'C:\\bob@example.test', '**bob@example.test**', 'bob%40example.test', 'BOB+x@Example.TEST', 'é.ö@bücher.example']) {
      const masked = maskAddresses(JSON.stringify({ value, [value]: 1 }));
      assert.doesNotMatch(masked, /bob@|bob%40|BOB\+x@|é\.ö@/);
      assert.equal(resolveAddresses(JSON.parse(masked)).value, value);
      assert.equal(maskAddresses(masked), masked, 'twice is the same');
    }
    const started = performance.now();
    maskAddresses(`${'x'.repeat(1_000_000)}@`);
    assert.ok(performance.now() - started < 1500);
  });

  await check('Endpoints mask accounts, hide on request and refuse strangers', async () => {
    const file = path.join(sandbox, 'identity-api.sqlite');
    const db = openDatabase(file);
    insertRequestBatch(db, series(5, 1, { account_id: 'person@example.test', requested: 'claude-opus-5-6', model_id: 'gpt-6-astra' }));
    const server = await startServer({ port: 0, dbPath: file, enableSyncLoop: false, quiet: true });
    try {
      const [port] = server.ports;
      const get = async (route) => (await fetch(`http://127.0.0.1:${port}${route}`, { signal: AbortSignal.timeout(30000) })).json();
      const masked = await get('/api/identity?privacyMask=1');
      assert.ok(!JSON.stringify(masked).includes('person@'));
      assert.equal((await get('/api/identity?privacyMask=0')).routes[0].account, 'person@example.test');
      const { warnings } = await get('/api/warnings?privacyMask=1');
      assert.equal(warnings.length, 1);
      const hide = (body, headers = {}) => fetch(`http://127.0.0.1:${port}/api/warnings/hide`, {
        method: 'POST', signal: AbortSignal.timeout(30000), headers: { 'Content-Type': 'application/json', ...headers }, body: JSON.stringify(body),
      });
      assert.equal((await hide({})).status, 400);
      assert.equal((await hide({ key: warnings[0].key }, { Origin: 'https://evil.example' })).status, 403);
      assert.equal((await hide({ key: warnings[0].key })).status, 200);
      assert.deepEqual((await get('/api/warnings')).warnings, []);
    } finally {
      await server.close();
    }
  });
}

/** The same facts in a real page: a line, its request, hiding it, and the switch. */
export async function exerciseIdentity(browser) {
  const srv = await startServer({ port: 0, dbPath: path.join(sandbox, 'identity-browser.sqlite'), enableSyncLoop: false, quiet: true });
  const page = await browser.newPage({ viewport: { width: 375, height: 812 }, reducedMotion: 'reduce', serviceWorkers: 'block' });
  page.setDefaultTimeout(8000);
  const errors = [];
  page.on('pageerror', (err) => errors.push(err.message));
  try {
    const now = Date.now();
    insertRequestBatch(srv.db, Array.from({ length: 4 }, (_, i) => ({
      dedup_key: `swap-${i}`, created_at: new Date(now - i * 60_000).toISOString(), source_tool: 'omniroute', account_id: 'harbour',
      session_id: 'omr:night', provider: 'relay', model_id: 'glm-5.2', status_code: 200, input_tokens: 10, output_tokens: 5,
      meta_json: JSON.stringify({ requested_model: 'claude-opus-5-6' }),
    })));
    const base = `http://127.0.0.1:${srv.ports[0]}/#`;
    const strip = page.getByTestId('warnings');
    const line = strip.getByText(/claude-opus-5-6 was asked for, but glm-5\.2 is on record/);
    await page.goto(`${base}/overview`);
    await line.click();
    await page.getByTestId('request-identity').getByText(/from another maker/).waitFor();
    assert.equal(await page.locator('.nav-count').textContent(), '1');
    // What arrives while the window is hidden is on the open page as soon as it is shown again.
    await page.goto(`${base}/requests`);
    const total = page.getByTestId('req-table').locator('tbody tr');
    await total.nth(3).waitFor();
    const show = (hidden) => page.evaluate((value) => {
      Object.defineProperty(document, 'hidden', { configurable: true, get: () => value });
      document.dispatchEvent(new Event('visibilitychange'));
    }, hidden);
    await show(true);
    await fetch(`http://127.0.0.1:${srv.ports[0]}/api/ingest`, { method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ source_tool: 'codex', model: 'gpt-6-astra', id: 'while-hidden', input_tokens: 5, output_tokens: 1 }) });
    await page.waitForTimeout(1500);
    assert.equal(await total.count(), 4);
    await show(false);
    await total.nth(4).waitFor();
    await page.goto(`${base}/forensics`);
    const card = page.getByTestId('identity-card');
    await card.getByText('To look at: 1.', { exact: false }).waitFor();
    await card.getByTestId('identity-route').locator('summary').press('Enter');
    await card.getByText(/not read from the answer/).waitFor();
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    await page.goto(`${base}/overview`);
    await strip.getByTestId('warning-hide').press('Enter');
    await line.waitFor({ state: 'hidden' });
    await strip.getByTestId('warning-undo').press('Enter');
    await line.waitFor();
    await page.goto(`${base}/settings?tab=context`);
    await page.locator('#sw-warn-model').click();
    await page.waitForFunction(async () => (await (await fetch('/api/settings')).json()).alerts?.warn_model === false);
    await page.goto(`${base}/overview`);
    await page.getByTestId('kpi-row').waitFor();
    await strip.waitFor({ state: 'hidden' });
    assert.deepEqual(errors, []);
  } finally {
    await page.close();
    await srv.close();
  }
}

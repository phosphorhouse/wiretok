/** What stored requests say about a model, and the few warnings that follow from it. */
import { sandbox } from './isolated-home.mjs';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import {
  closeDatabase, getRequestById, getSettings, hideWarning, insertRequestBatch, openDatabase,
  readIdentity, readWarnings, updateSettings, upsertQuotaSnapshots,
} from '../src/db/index.mjs';
import { runSyncAll } from '../src/collectors/index.mjs';
import { compareNames, describeId, judgeRequest } from '../src/forensics/passive-judge.mjs';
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
    const stored = JSON.stringify(db.prepare('SELECT * FROM requests').all());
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

  await check('Endpoints mask accounts, hide on request and refuse strangers', async () => {
    const file = path.join(sandbox, 'identity-api.sqlite');
    const db = openDatabase(file);
    insertRequestBatch(db, series(5, 1, { account_id: 'person@example.test', requested: 'claude-opus-5-6', model_id: 'gpt-6-astra' }));
    const server = await startServer({ port: 0, dbPath: file, enableSyncLoop: false, quiet: true });
    try {
      const base = `http://127.0.0.1:${server.ports[0]}`;
      const get = async (route) => (await fetch(base + route)).json();
      const masked = await get('/api/identity?privacyMask=1');
      assert.ok(!JSON.stringify(masked).includes('person@'));
      assert.equal((await get('/api/identity?privacyMask=0')).routes[0].account, 'person@example.test');
      const { warnings } = await get('/api/warnings?privacyMask=1');
      assert.equal(warnings.length, 1);
      const hide = (body, headers = {}) => fetch(`${base}/api/warnings/hide`, {
        method: 'POST', headers: { 'Content-Type': 'application/json', ...headers }, body: JSON.stringify(body),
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

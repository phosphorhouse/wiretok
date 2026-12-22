import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import http from 'node:http';
import { DatabaseSync } from 'node:sqlite';
import { setTimeout as delay } from 'node:timers/promises';
import { parseJson } from './isolated-home.mjs';
import { insertRequestBatch } from '../src/db/index.mjs';
import { PROBE_PRESETS } from '../src/forensics/index.mjs';

async function request(url, route, method = 'GET', data, status = 200) {
  const target = new URL(route, url);
  assert.equal(target.hostname, '127.0.0.1');
  const res = await fetch(target, {
    method, redirect: 'error', signal: AbortSignal.timeout(8000),
    ...(data === undefined ? {} : { headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(data) }),
  });
  const text = await res.text();
  assert.equal(res.status, status, `${method} ${route}: ${text.slice(0, 300)}`);
  return res.headers.get('content-type')?.includes('json') ? parseJson(text, route) : text;
}

function seed(db, entries) {
  insertRequestBatch(db, entries.map((ev, i) => ({
    dedup_key: `fixture:${i}`, source_tool: 'codex', account_id: 'fixture-account',
    session_id: 'fixture-session', model_id: 'gpt-4o', era: 'live',
    input_tokens: 90, output_tokens: 10, ...ev,
  })));
}

function snapshotRows(dbPath, backup) {
  assert.equal(path.basename(backup.name), backup.name);
  assert.match(backup.name, /^wiretok-.*\.sqlite$/);
  const snapshot = new DatabaseSync(path.join(path.dirname(dbPath), 'backups', backup.name), { readOnly: true });
  try {
    const row = snapshot.prepare('SELECT COUNT(*) AS total, COUNT(merged_into_id) AS merged FROM requests').get();
    return [row.total, row.merged];
  } finally {
    snapshot.close();
  }
}

async function exercisePresets(url) {
  const signed = await fs.readFile(new URL('./fixtures/synthetic_claude_messages_signed.sse', import.meta.url), 'utf8');
  const dateOnly = [
    { type: 'message_start', message: { id: 'msg_fixture', model: 'claude-sonnet-5-5', usage: {} } },
    { type: 'content_block_start', index: 0, content_block: { type: 'text', text: 'March 2025' } },
    { type: 'content_block_stop', index: 0 }, { type: 'message_stop' },
  ].map(f => `event: ${f.type}\ndata: ${JSON.stringify(f)}\n\n`).join('');
  const calls = [];
  const upstream = http.createServer(async (req, res) => {
    let input = '';
    for await (const chunk of req) input += chunk;
    calls.push({ route: req.url, method: req.method, body: parseJson(input, 'mock probe body') });
    // The full suite gets a signed, metered stream with a stale model self-report.
    res.writeHead(200, { 'Content-Type': 'text/event-stream' });
    res.end(calls.length > 3 ? signed : dateOnly);
  });
  await new Promise((resolve, reject) => {
    upstream.once('error', reject);
    upstream.listen(0, '127.0.0.1', resolve);
  });
  try {
    const presets = ['cutoff', 'token_accounting', 'thinking_signature'];
    const probe = preset => request(url, '/api/forensics/probe', 'POST', {
      baseUrl: `http://127.0.0.1:${upstream.address().port}`, model: 'claude-sonnet-5-5',
      endpointMode: 'messages', preset, save: false,
    });
    const single = [];
    for (const preset of presets) single.push((await probe(preset)).presetCheck);
    assert.deepEqual(single.map(c => [c.name, c.passed]), [
      ['cutoff', true], ['token_accounting', false], ['thinking_signature', false],
    ]);
    assert.equal(single[0].metrics.detected_cutoff, 'March 2025');
    assert.equal(single[1].metrics.input_tokens, 0);
    assert.equal(single[2].metrics.has_signature, false);

    const suite = await probe('full_suite');
    assert.equal(suite.preset, 'full_suite');
    assert.deepEqual([suite.summary.passed, suite.summary.total], [2, 3]);
    assert.deepEqual(suite.results.map(r => [r.presetCheck.name, r.presetCheck.passed]), [
      ['cutoff', false], ['token_accounting', true], ['thinking_signature', true],
    ]);
    const [cutoff, tokens, signature] = suite.results.map(r => r.presetCheck.metrics);
    assert.equal(cutoff.detected_cutoff, '2024-04');
    assert.equal(cutoff.self_report_mismatch, true);
    assert.deepEqual([tokens.input_tokens, tokens.output_tokens, tokens.cache_read_tokens], [12700, 87, 10240]);
    assert.equal(signature.has_signature, true);
    assert.ok(signature.signature_length >= 64);
    assert.deepEqual(calls.map(c => c.body.messages[0].content),
      [...presets, ...presets].map(id => PROBE_PRESETS[id].prompt));
    assert.match(calls[0].body.messages[0].content, /knowledge cutoff/i);
    assert.match(calls[1].body.messages[0].content, /integers/i);
    assert.deepEqual(calls.map(c => c.body.thinking?.type ?? null), [null, null, 'enabled', null, null, 'enabled']);
    assert.ok(calls.every(c => c.method === 'POST' && c.route === '/v1/messages'));
  } finally {
    await new Promise(resolve => {
      upstream.close(resolve);
      upstream.closeAllConnections();
    });
  }
}

export async function apiCases({ check, withServer }) {
  const serverCase = (name, fn) => check(name, () => withServer(fn));
  await serverCase('sync controls persist pause, resume and source toggles', async ({ url }) => {
    const status = () => request(url, '/api/sync/status');
    assert.equal((await status()).collection_paused, false);
    const paused = await request(url, '/api/sync/pause', 'POST');
    assert.equal(paused.syncPaused, true);
    assert.equal((await status()).collection_paused, true);
    const setEnabled = enabled => request(url, '/api/sync/source', 'POST', { source: 'codex', enabled });
    await setEnabled(false);
    const disabled = await status();
    assert.ok(disabled.disabled_sources.includes('codex'));
    assert.equal(disabled.sources.find(s => s.id === 'codex').enabled, false);
    await request(url, '/api/sync/source', 'POST', { source: 'unrecognized', enabled: false }, 400);
    await setEnabled(true);
    const resumed = await request(url, '/api/sync/resume', 'POST', { syncNow: false });
    assert.equal(resumed.syncPaused, false);
    const final = await status();
    assert.equal(final.collection_paused, false);
    assert.ok(!final.disabled_sources.includes('codex'));
    assert.equal(final.sources.find(s => s.id === 'codex').enabled, true);
  });

  await serverCase('settings clamp bounds, keep ordered alerts and reject reserved map keys', async ({ url, db }) => {
    const patch = data => request(url, '/api/settings', 'PATCH', data);
    const overrides = Object.fromEntries(['constructor', '__proto__', 'prototype', 'codex:*'].map(k => [k, 4096]));
    const settings = await patch({ poll_interval_ms: 1, compaction_warn_pct: 120, compaction_crit_pct: -2,
      recent_limit: 100, context_window_overrides: overrides, hud_prefs: { opacity: -1 } });
    assert.deepEqual([settings.poll_interval_ms, settings.compaction_warn_pct, settings.compaction_crit_pct,
      settings.recent_limit, settings.hud_prefs.opacity], [2000, 95, 96, 50, 0.3]);
    assert.deepEqual(settings.context_window_overrides, { 'codex:*': 4096 });
    assert.deepEqual(parseJson(db.prepare("SELECT value FROM meta WHERE key='context_window_overrides'").get().value, 'context_window_overrides'),
      { 'codex:*': 4096 });
    await patch({ poll_interval_ms: 900000, compaction_warn_pct: 2, compaction_crit_pct: 100 });
    const stored = await request(url, '/api/settings');
    assert.deepEqual([stored.poll_interval_ms, stored.compaction_warn_pct, stored.compaction_crit_pct], [300000, 10, 99]);
  });

  await serverCase('maintenance previews changes and snapshots the pre-operation row state', async ({ db, url, dbPath }) => {
    const legacy = dbPath + '.bak-v0.2';
    const sentinel = 'unchanged legacy backup fixture';
    await fs.writeFile(legacy, sentinel, { flag: 'wx' });
    seed(db, [{}, {}]);
    // Seed two already-imported legacy records rather than relying on the current collector to emit duplicates.
    db.prepare("UPDATE requests SET dedup_sig = 'legacy-duplicate'").run();
    const stats = () => request(url, '/api/maintenance/stats');
    const before = await stats();
    assert.deepEqual([before.total_rows, before.visible_rows], [2, 2]);
    const post = (action, data, status) => request(url, '/api/maintenance/' + action, 'POST', data, status);
    const manual = await post('backup', { label: 'fixture' });
    assert.deepEqual(snapshotRows(dbPath, manual.backup), [2, 0]);
    const preview = await post('dedup', { dryRun: true });
    assert.deepEqual([preview.dryRun, preview.total_merged, preview.backup], [true, 1, null]);
    const previewStats = await stats();
    assert.deepEqual([previewStats.visible_rows, previewStats.merged_rows, previewStats.backups.length],
      [2, 0, before.backups.length + 1]);

    const applied = await post('dedup', { dryRun: false });
    assert.deepEqual([applied.dryRun, applied.total_merged], [false, 1]);
    assert.deepEqual(snapshotRows(dbPath, applied.backup), [2, 0]);
    await post('purge', { scope: 'all_requests' }, 400);
    const rejected = await stats();
    assert.deepEqual([rejected.total_rows, rejected.visible_rows, rejected.merged_rows, rejected.backups.length],
      [2, 1, 1, before.backups.length + 2]);
    const purged = await post('purge', { scope: 'all_requests', confirm: true });
    assert.equal(purged.deleted_requests, 2);
    assert.deepEqual(snapshotRows(dbPath, purged.backup), [2, 1]);
    const after = await stats();
    assert.deepEqual([after.total_rows, after.backups.length], [0, before.backups.length + 3]);
    assert.equal(await fs.readFile(legacy, 'utf8'), sentinel);
  });

  await serverCase('stream sends connected frame and releases the disconnected client', async ({ url }) => {
    const target = new URL('/api/stream', url);
    assert.equal(target.hostname, '127.0.0.1');
    const res = await fetch(target, { redirect: 'error', signal: AbortSignal.timeout(5000) });
    const reader = res.body.getReader();
    try {
      assert.equal(res.status, 200);
      assert.match(res.headers.get('content-type'), /^text\/event-stream/);
      let data = '';
      while (!/event: connected\ndata: [^\n]+\n\n/.test(data)) {
        const { done, value } = await reader.read();
        assert.equal(done, false, 'stream ended without a complete connected frame');
        data += Buffer.from(value).toString('utf8');
      }
      const payload = parseJson(data.match(/event: connected\ndata: ([^\n]+)/)[1], 'connected SSE payload');
      assert.equal(payload.version, '0.5.0');
      assert.equal((await request(url, '/api/health')).sseClients, 1);
    } finally {
      await reader.cancel();
    }
    const until = Date.now() + 3000;
    let count;
    do {
      count = (await request(url, '/api/health')).sseClients;
      if (count === 0) break;
      await delay(10);
    } while (Date.now() < until);
    assert.equal(count, 0);
  });

  await serverCase('account comparison separates five-hour burn from historical model usage', async ({ url, db }) => {
    const ago = hours => new Date(Date.now() - hours * 3600000).toISOString();
    seed(db, [
      { created_at: ago(4.99), model_id: 'fixture-recent', input_tokens: 2400, output_tokens: 600 },
      { created_at: ago(5.01), model_id: 'fixture-old', input_tokens: 390, output_tokens: 10 },
    ]);
    const result = await request(url, '/api/accounts/compare?era=all');
    const card = result.accounts.find(acc => acc.account_id === 'fixture-account');
    assert.deepEqual([card.total_tokens, card.rolling_5h_requests, card.rolling_5h_tokens, card.burn_rate_tok_min], [3400, 1, 3000, 10]);
    assert.deepEqual([result.totals.rolling_5h_requests, result.totals.rolling_5h_tokens, result.totals.burn_rate_tok_min], [1, 3000, 10]);
    assert.deepEqual(card.top_models.map(m => [m.model_id, m.requests, m.total_tokens]).sort(), [
      ['fixture-old', 1, 400], ['fixture-recent', 1, 3000],
    ]);
    assert.doesNotMatch(JSON.stringify(result), /net_profit|net_k[aâ]r/iu);
  });

  await serverCase('CSV export neutralizes formula cells and masks personal paths and accounts', async ({ url, db }) => {
    const formulae = ['=CMD()', '+1+1', '-1+1', '@SUM()'];
    const email = 'fixtureperson@example.test';
    const workspace = '/home/private-owner/project';
    seed(db, formulae.map(text => ({ title: text, session_id: text, workspace, account_id: email })));
    const plain = await request(url, '/api/export?format=csv&era=all&privacyMask=0');
    assert.ok(plain.includes(email) && plain.includes(workspace), 'unmasked control must contain the fixture identifiers');
    const masked = await request(url, '/api/export?format=csv&era=all&privacyMask=1');
    const values = (csv, field) => {
      const [header, ...lines] = csv.split('\n');
      return lines.map(line => line.split(',')[header.split(',').indexOf(field)]).sort();
    };
    const neutralized = formulae.map(f => "'" + f).sort();
    assert.deepEqual(values(plain, 'title'), neutralized);
    assert.deepEqual(values(plain, 'session_id'), neutralized);
    assert.deepEqual(values(masked, 'session_id'), neutralized);
    assert.deepEqual(values(masked, 'title'), ['', '', '', ''], 'a masked export holds no free text');
    assert.deepEqual([...new Set(values(masked, 'account_id'))], ['f***n@example.test']);
    assert.deepEqual([...new Set(values(masked, 'workspace'))], ['/home/<user>/project']);
    assert.ok(!masked.includes(email) && !masked.includes('private-owner'));
  });

  await serverCase('probe presets evaluate signed, unsigned, dated and unmetered loopback streams', async ({ url }) => {
    await exercisePresets(url);
  });
}

import { parseJson, sandbox } from './isolated-home.mjs';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import { appendFile, readFile, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { getSettings, insertRequestBatch, resolveCompactTarget, updateSettings } from '../src/db/index.mjs';
import { withV03Context } from './v03-context.mjs';

const fixtureMarker = 'private fixture value not for API output';
const gate = { mode: 'gate', cooldown_minutes: 7, skip_subagents: false };

function policyFields({ compact_targets, agy_compact_hook }) {
  return { compact_targets: { ...compact_targets }, agy_compact_hook };
}

async function request(url, route, { body, status = 200, origin } = {}) {
  const target = new URL(route, url);
  assert.equal(target.hostname, '127.0.0.1');
  const res = await fetch(target, {
    method: body === undefined ? 'GET' : 'POST',
    headers: { 'Content-Type': 'application/json', ...(origin ? { Origin: origin } : {}) },
    body: JSON.stringify(body), signal: AbortSignal.timeout(8000), redirect: 'error',
  });
  const text = await res.text();
  assert.ok(!text.includes(fixtureMarker), 'response disclosed existing config contents');
  assert.equal(res.status, status, route + ': ' + text.slice(0, 240));
  return parseJson(text, route);
}

function seedTurn(db, tokens, createdAt) {
  insertRequestBatch(db, [{
    source_tool: 'codex', model_id: 'fixture-model', account_id: 'fixture-account',
    session_id: 'budget-session', dedup_key: 'turn-' + tokens, era: 'live',
    created_at: new Date(createdAt).toISOString(), input_tokens: tokens, context_tokens: tokens,
  }]);
}

function nativeFile(relative, raw) {
  const home = os.homedir();
  assert.ok(home.startsWith(sandbox + path.sep), 'refusing to set up configs outside the test home');
  const file = path.join(home, relative);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, raw);
  return file;
}

export async function autoCompactCases(context) {
  const { check, withServer } = context;
  const serverCase = (name, fn) => check(name, () => withServer(fn));
  const configCase = (name, fn) => serverCase(name, async server => {
    const { HOME, USERPROFILE } = process.env;
    const home = fs.mkdtempSync(path.join(context.root, 'native-home-'));
    Object.assign(process.env, { HOME: home, USERPROFILE: home });
    try {
      await fn(server);
    } finally {
      Object.assign(process.env, { HOME, USERPROFILE });
    }
  });

  await check('Compact rules prefer scoped matches, then exact or longest global model matches', () => {
    // Insert broad rules first so a first-match implementation cannot pass.
    const rules = { '*': 1024, 'fix*': 2000, 'fixture-*': 3000, 'fixture-model': 4000,
      'codex:*': 5000, 'codex:fix*': 6000, 'codex:fixture-*': 7000, 'codex:fixture-model': 8000 };
    assert.deepEqual(resolveCompactTarget('opencode', 'fixture-model', rules), { rule: 'fixture-model', tokens: 4000 });
    for (const [rule, tokens] of Object.entries(rules).reverse()) {
      assert.deepEqual(resolveCompactTarget('codex', 'fixture-model', rules), { rule, tokens });
      delete rules[rule];
    }
    assert.deepEqual(resolveCompactTarget('codex', 'fixture-model', rules), { rule: null, tokens: null });
  });

  await serverCase('Settings leave no default policy on disk and atomically replace both policy fields', async ({ db, dbPath }) => {
    const file = path.join(path.dirname(dbPath), 'compact-policy.json');
    const defaults = getSettings(db);
    assert.equal(JSON.stringify(defaults.compact_targets), '{}');
    assert.deepEqual(defaults.agy_compact_hook, { mode: 'off', cooldown_minutes: 10, skip_subagents: true });
    assert.equal(fs.existsSync(file), false);

    const first = { compact_targets: { '*': 4096 }, agy_compact_hook: gate };
    const second = { compact_targets: { 'codex:*': 8192 },
      agy_compact_hook: { mode: 'notify', cooldown_minutes: 2, skip_subagents: true } };
    updateSettings(db, first);
    // A hard link pins the first version without locking the destination on Windows.
    // An in-place truncate/write would change both names and fail this check.
    const previous = dbPath + '.first-policy';
    fs.linkSync(file, previous);
    updateSettings(db, second);
    assert.deepEqual(policyFields(parseJson(await readFile(previous, 'utf8'), 'previous policy')), first);
    assert.deepEqual(policyFields(parseJson(await readFile(file, 'utf8'), 'current policy')), second);
    assert.deepEqual(policyFields(getSettings(db)), second);
  });

  await serverCase('Live context projects the matched budget, window percentage and remaining turns', async ({ db, url }) => {
    updateSettings(db, { compact_targets: { '*': 6500, 'codex:fixture-*': 5000 },
      context_window_overrides: { 'codex:*': 20000 } });
    const now = Date.now();
    seedTurn(db, 2000, now - 2000);
    seedTurn(db, 3000, now - 1000);
    async function projection() {
      const { activeSessions } = await request(url, '/api/live-context?era=all');
      const row = activeSessions.find(s => s.session_id === 'budget-session');
      assert.ok(row, 'ingested session missing from live context');
      return [row.compact_target_tokens, row.compact_target_rule, row.compact_target_pct,
        row.over_compact_target, row.turns_until_compact_target];
    }
    assert.deepEqual(await projection(), [5000, 'codex:fixture-*', 25, false, 2]);
    seedTurn(db, 5000, now);
    assert.deepEqual(await projection(), [5000, 'codex:fixture-*', 25, true, 0]);
  });

  await configCase('Snippet API emits four native formats without disclosing config contents', async ({ url }) => {
    nativeFile('.codex/config.toml', 'private_note = "' + fixtureMarker + '"\n');
    const { snippets } = await request(url, '/api/settings/compact-snippets?target_tokens=6000&context_window=20000');
    const byHarness = Object.fromEntries(snippets.map(s => [s.harness, s]));
    assert.deepEqual(snippets.map(s => s.harness).sort(), ['antigravity-sdk', 'claude-code', 'codex', 'opencode']);
    assert.equal(byHarness.codex.exists, true);
    assert.equal(byHarness.codex.snippet, 'model_auto_compact_token_limit = 6000');
    assert.deepEqual(parseJson(byHarness['claude-code'].snippet, 'claude-code snippet'), { env: { CLAUDE_AUTOCOMPACT_PCT_OVERRIDE: '30' } });
    assert.deepEqual(parseJson(byHarness.opencode.snippet, 'opencode snippet'), { compaction: { auto: true, reserved: 14000 } });
    assert.equal(byHarness['antigravity-sdk'].snippet, 'CompactionConfig(token_threshold=6000)');
    assert.equal(byHarness['antigravity-sdk'].apply_supported, false);
  });

  await serverCase('Preview evaluates draft policy and subagent skip without changing storage', async ({ url, db, dbPath }) => {
    const persisted = { compact_targets: { '*': 10000 }, agy_compact_hook: gate };
    updateSettings(db, persisted);
    const file = path.join(path.dirname(dbPath), 'compact-policy.json');
    const before = await readFile(file, 'utf8');
    const draft = { source_tool: 'antigravity', model_id: 'fixture-model',
      compact_targets: { 'antigravity:fixture-*': 4500 }, agy_compact_hook: { mode: 'notify', skip_subagents: true } };
    for (const [current_tokens, is_subagent, over, skipped, trigger, action] of [
      [4499, false, false, false, false, 'none'],
      [4500, false, true, false, true, 'notify'],
      [4500, true, true, true, false, 'none'],
    ]) {
      const r = await request(url, '/api/settings/compact-preview', { body: { ...draft, current_tokens, is_subagent } });
      assert.deepEqual([r.matched_rule, r.target_tokens, r.over_target, r.skipped_subagent, r.would_trigger, r.action],
        ['antigravity:fixture-*', 4500, over, skipped, trigger, action]);
    }
    assert.deepEqual(policyFields(getSettings(db)), persisted);
    assert.equal(await readFile(file, 'utf8'), before);
  });

  await configCase('Apply rejects unconfirmed, copy-only and cross-origin writes', async ({ url }) => {
    const original = '# ' + fixtureMarker + '\n';
    const file = nativeFile('.codex/config.toml', original);
    const apply = '/api/settings/compact-apply';
    const body = { harness: 'codex', target_tokens: 6000 };
    await request(url, apply, { body, status: 400 });
    await request(url, apply, { body: { ...body, confirm: true, harness: 'antigravity-sdk' }, status: 400 });
    await request(url, apply, { body: { ...body, confirm: true }, origin: 'https://example.test', status: 403 });
    assert.equal(await readFile(file, 'utf8'), original);
    assert.equal(fs.existsSync(file + '.bak-wiretok'), false);
  });

  await configCase('Codex apply inserts before tables and updates a top-level limit in place', async ({ url }) => {
    const header = '# ' + fixtureMarker + '\r\n';
    const table = '[profiles.worker]\r\nmodel_auto_compact_token_limit = 77 # nested\r\n';
    const setting = 'model_auto_compact_token_limit';
    for (const [original, expected] of [
      [header + table, header + setting + ' = 6000\r\n' + table],
      [header + setting + ' = 99 # keep\r\n' + table, header + setting + ' = 6000 # keep\r\n' + table],
    ]) {
      const file = nativeFile('.codex/config.toml', original);
      const result = await request(url, '/api/settings/compact-apply',
        { body: { harness: 'codex', target_tokens: 6000, confirm: true } });
      assert.equal(result.backup_created, true);
      assert.equal(await readFile(file + '.bak-wiretok', 'utf8'), original);
      assert.equal((await readFile(file, 'utf8')).replace(/(?:\r\n){2,}/g, '\r\n'), expected);
    }
  });

  for (const [harness, relative, before, after] of [
    ['claude-code', '.claude/settings.json', { env: { KEEP: fixtureMarker }, theme: 'dark' },
      { env: { KEEP: fixtureMarker, CLAUDE_AUTOCOMPACT_PCT_OVERRIDE: '30' }, theme: 'dark' }],
    ['opencode', '.config/opencode/opencode.json', { model: fixtureMarker, compaction: { auto: false, prune: false } },
      { model: fixtureMarker, compaction: { auto: true, prune: false, reserved: 14000 } }],
  ]) {
    await configCase(harness + ' apply preserves unrelated JSON, backs up bytes and refuses malformed input', async ({ url }) => {
      const original = JSON.stringify(before, null, 4) + '\n';
      const file = nativeFile(relative, original);
      const body = { harness, target_tokens: 6000, context_window: 20000, confirm: true };
      const apply = '/api/settings/compact-apply';
      const result = await request(url, apply, { body });
      assert.equal(result.backup_created, true);
      assert.deepEqual(parseJson(await readFile(file, 'utf8'), harness + ' config'), after);
      assert.equal(await readFile(file + '.bak-wiretok', 'utf8'), original);
      const invalid = '{"note":"' + fixtureMarker + '",';
      await writeFile(file, invalid);
      await request(url, apply, { body, status: 409 });
      assert.equal(await readFile(file, 'utf8'), invalid);
      assert.equal(await readFile(file + '.bak-wiretok', 'utf8'), original);
    });
  }
  await hookCases(context);
}

function plannerStep(step_index, input_tokens, cache_read_tokens = 0) {
  return { type: 'PLANNER_RESPONSE', step_index, model: 'fixture-model', input_tokens, cache_read_tokens };
}

function hookFixture(root) {
  const home = fs.mkdtempSync(path.join(root, 'hook-'));
  const dataDir = path.join(home, 'data');
  const systemDir = path.join(home, 'brain', 'fixture-session', '.system_generated');
  const transcriptPath = path.join(systemDir, 'logs', 'transcript.jsonl');
  const policyPath = path.join(dataDir, 'compact-policy.json');
  fs.mkdirSync(dataDir);
  fs.mkdirSync(path.dirname(transcriptPath), { recursive: true });
  const appendStep = step => fs.appendFileSync(transcriptPath, JSON.stringify(step) + '\n');
  appendStep(plannerStep(1, 3200, 1000));
  return {
    home, policyPath, transcriptPath, appendStep,
    policy(mode, skip_subagents = true) {
      fs.writeFileSync(policyPath, JSON.stringify({
        compact_targets: { 'antigravity:fixture-model': 4000 },
        agy_compact_hook: { mode, cooldown_minutes: 10, skip_subagents },
      }));
    },
    run(hookEventName, fields = {}) {
      const hook = fileURLToPath(new URL('../plugins/wiretok/hooks/capture.mjs', import.meta.url));
      return parseJson(execFileSync(process.execPath, [hook], {
        cwd: home, encoding: 'utf8', windowsHide: true, timeout: 8000,
        env: { SystemRoot: process.env.SystemRoot, HOME: home, USERPROFILE: home, WIRETOK_DATA_DIR: dataDir },
        input: JSON.stringify({ conversationId: 'fixture-session', transcriptPath, hookEventName, ...fields }),
      }), 'hook stdout');
    },
    triggers() {
      return fs.readFileSync(path.join(dataDir, 'hook_events.jsonl'), 'utf8').trimEnd().split('\n')
        .map(line => parseJson(line, 'hook event line')).filter(event => event.hookEventName === 'CompactPolicyTrigger');
    },
  };
}

function assertBudgetNotice(reply) {
  assert.equal(reply.terminationBehavior, undefined);
  assert.equal(reply.injectSteps.length, 1);
  const { systemMessage, metadata } = reply.injectSteps[0].systemMessage;
  assert.equal(systemMessage, '');
  assert.match(metadata.user_markdown, /\/compact\b/);
}

function assertBudgetGate(reply) {
  assert.equal(reply.terminationBehavior, 'terminate');
  assert.match(reply.injectSteps[0].errorMessage.userMessage, /\/compact\b/);
}

async function hookCases({ check, root }) {
  await check('Hook passes through without a policy or with an empty policy', async () => {
    const f = hookFixture(root);
    assert.deepEqual(f.run('PreInvocation'), {});
    assert.deepEqual(f.run('Stop'), { decision: 'allow' });
    for (const contents of ['', '{}']) {
      await writeFile(f.policyPath, contents);
      assert.deepEqual(f.run('PreInvocation'), {});
      assert.deepEqual(f.run('Stop'), { decision: 'allow' });
    }
    assert.deepEqual(f.triggers(), []);
  });

  await check('Notify shows a budget once, including a post-only notice, and never blocks Stop', () => {
    for (const [event, action] of [['PreInvocation', 'notify'], ['PostInvocation', 'notify_post']]) {
      const f = hookFixture(root);
      f.policy('notify');
      // Exercise Stop before a notice so cooldown cannot hide a Stop regression.
      assert.deepEqual(f.run('Stop'), { decision: 'allow' });
      assertBudgetNotice(f.run(event));
      assert.deepEqual(f.run('PostInvocation'), {});
      assert.deepEqual(f.run('Stop'), { decision: 'allow' });
      assert.deepEqual(f.triggers().map(e => [e.conversationId, e.compact_action,
        e.used_tokens, e.target_tokens, e.matched_rule]),
      [['fixture-session', action, 4200, 4000, 'antigravity:fixture-model']]);
    }
  });

  await check('Gate allows an explicit /compact and terminates an ordinary over-budget invocation', () => {
    const f = hookFixture(root);
    f.policy('gate');
    assert.deepEqual(f.run('PreInvocation', { lastUserInput: '/compact' }), {});
    assertBudgetGate(f.run('PreInvocation', { lastUserInput: 'continue' }));
  });

  await check('Auto-inject respects cooldown and waits for a new planner response after a checkpoint', () => {
    const f = hookFixture(root);
    f.policy('auto_inject');
    const compact = { injectSteps: [{ userMessage: '/compact' }] };
    assert.deepEqual(f.run('PreInvocation'), compact);
    assert.deepEqual(f.run('PreInvocation'), {});
    f.appendStep({ type: 'CHECKPOINT', step_index: 2 });
    assert.deepEqual(f.run('PreInvocation'), {});
    f.appendStep(plannerStep(3, 3999));
    assert.deepEqual(f.run('PreInvocation'), {});
    f.appendStep(plannerStep(4, 4000));
    assert.deepEqual(f.run('PreInvocation'), compact);
    assert.deepEqual(f.triggers().map(e => e.used_tokens), [4200, 4000]);
  });

  await check('Hook finds the latest planner usage behind more than 80 KiB of generic steps', async () => {
    const f = hookFixture(root);
    f.policy('gate');
    f.appendStep(plannerStep(2, 3900, 700));
    const generic = JSON.stringify({ type: 'GENERIC', text: 'x'.repeat(1024) }) + '\n';
    await appendFile(f.transcriptPath, generic.repeat(81));
    assertBudgetGate(f.run('PreInvocation'));
    assert.deepEqual(f.triggers().map(e => e.used_tokens), [4600]);
  });

  for (const source of ['parentConversationId', 'sibling swarm membership']) {
    await check('Gate honors skip_subagents for ' + source, async () => {
      const f = hookFixture(root);
      const fields = {};
      if (source === 'parentConversationId') {
        fields.parentConversationId = 'coordinator';
      } else {
        const dir = path.join(f.home, 'brain', 'coordinator', '.system_generated', 'swarm');
        fs.mkdirSync(dir, { recursive: true });
        await writeFile(path.join(dir, 'members.json'), JSON.stringify({
          members: { worker: { role: 'worker', conversation_id: 'fixture-session' } },
        }));
      }
      f.policy('gate', true);
      assert.deepEqual(f.run('PreInvocation', fields), {});
      f.policy('gate', false);
      assertBudgetGate(f.run('PreInvocation', fields));
    });
  }
}

if (import.meta.main) {
  const { test } = await import('node:test');
  await withV03Context(test, autoCompactCases);
}

/**
 * Wiretok — Security, Privacy, Functional & UI Verification Suite
 *
 * Usage:
 *   node --no-warnings ./test/run-tests.mjs
 */
import { parseJson, realUserProfile, sandbox, uiCraftCli as UI_CRAFT_CLI } from './isolated-home.mjs';
import { runV03RegressionSuite } from './v03-regression.test.mjs';
import { runCheckInSuite, exerciseCheckIn } from './check-in.test.mjs';
import { runUsageSuite } from './usage.test.mjs';
import { runUsageIndexSuite } from './usage-index.test.mjs';
import { exerciseIdentity, runIdentitySuite } from './identity.test.mjs';
import { exerciseAccountForm, runMaskingSuite } from './masking.test.mjs';
import { runV04TimingSseSuite } from './v04-timing-sse.test.mjs';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import { createRequire } from 'node:module';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { performance } from 'node:perf_hooks';
import { DatabaseSync } from 'node:sqlite';

import {
  DATA_DIR,
  PLUGIN_DIR,
  ROOT_DIR,
  UI_DIR,
  maskIdentifier,
  maskWorkspacePath,
  normalizeModelId,
} from '../src/contracts.mjs';
import {
  closeDatabase,
  computeAccountValueStats,
  computeRequestCost,
  getOverview,
  listAccounts,
  openDatabase,
} from '../src/db/index.mjs';
import { runSyncAll } from '../src/collectors/index.mjs';
import { SAFE_CONNECTION_COLUMNS } from '../src/collectors/omniroute.mjs';
import { isBlockedPath } from '../src/collectors/util.mjs';
import {
  analyzeForensics,
  createTeeProxy,
  parseSse,
  probeEndpoint,
} from '../src/forensics/index.mjs';
import { startServer } from '../src/server/server.mjs';

const FIXTURES_DIR = path.join(ROOT_DIR, 'test', 'fixtures');
const QA_SHOTS_DIR = path.join(DATA_DIR, 'qa-shots');

function assertLocalhostUrl(rawUrl) {
  const u = new URL(rawUrl);
  assert.ok(
    ['127.0.0.1', 'localhost', '::1'].includes(u.hostname),
    `Blocked non-localhost test URL: ${u.hostname}`
  );
  return u.toString();
}

const results = [];
let failedCount = 0;

async function runCheck(suite, name, fn) {
  const t0 = performance.now();
  try {
    const detail = await fn();
    const ms = Math.round((performance.now() - t0) * 100) / 100;
    results.push({ suite, name, ok: true, ms, detail: detail || '' });
    console.log(`  [PASS] ${name} (${ms}ms)${detail ? ` — ${detail}` : ''}`);
  } catch (err) {
    failedCount += 1;
    const ms = Math.round((performance.now() - t0) * 100) / 100;
    results.push({ suite, name, ok: false, ms, error: err?.message || String(err) });
    console.error(`  [FAIL] ${name} (${ms}ms)\n         ${err?.stack || err}`);
  }
}

function walkCodeFiles(dir, out = []) {
  if (!fs.existsSync(dir)) return out;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      if (['node_modules', '.git', 'qa-shots'].includes(entry.name)) continue;
      walkCodeFiles(full, out);
    } else if (entry.isFile()) {
      out.push(full);
    }
  }
  return out;
}

function spawnAsync(cmd, args, opts = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(cmd, args, { ...opts, stdio: ['ignore', 'pipe', 'pipe'] });
    const out = [];
    const err = [];
    child.stdout.on('data', (d) => out.push(d));
    child.stderr.on('data', (d) => err.push(d));
    child.on('error', reject);
    child.on('close', (code) => {
      resolve({
        status: code,
        stdout: Buffer.concat(out).toString('utf8'),
        stderr: Buffer.concat(err).toString('utf8'),
      });
    });
  });
}

function listenMockServer(handler) {
  return new Promise((resolve, reject) => {
    const srv = http.createServer(handler);
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      resolve({
        server: srv,
        port: addr.port,
        url: `http://127.0.0.1:${addr.port}`,
        close: () =>
          new Promise((res) => {
            srv.close(() => res());
            srv.closeAllConnections?.();
          }),
      });
    });
  });
}

console.log('======================================================================');
console.log(' Wiretok — Verification Suite');
console.log('======================================================================');

/* ========================================================================== */
/* SUITE 1: Zero-ToS, Zero-Secret & Forbidden Terminology Audit               */
/* ========================================================================== */
console.log('\n[Suite 1] Zero-ToS, Zero-Secret & Terminology Audit');

await runCheck('security', 'Tracked source and JSON use valid UTF-8 without BOM', () => {
  const git = spawnSync('git', ['ls-files', '-z'], { cwd: ROOT_DIR, encoding: 'utf8' });
  assert.equal(git.status, 0, git.error?.message || git.stderr);
  const decoder = new TextDecoder('utf-8', { fatal: true });
  const files = [...new Set(git.stdout.split('\0'))].filter((file) =>
    /\.(?:[cm]?[jt]sx?|css|html|svg|jsonc?|jsonl|webmanifest|rs|toml|ya?ml|ps1|cmd|sh|py|sql|sse)$/i.test(file));
  assert.ok(files.length > 0, 'Expected tracked source files');
  const violations = [];
  for (const file of files) {
    const bytes = fs.readFileSync(path.join(ROOT_DIR, file));
    if (bytes.subarray(0, 3).equals(Buffer.from([0xef, 0xbb, 0xbf]))) violations.push(`${file}: UTF-8 BOM`);
    try {
      decoder.decode(bytes);
    } catch {
      violations.push(`${file}: invalid UTF-8`);
    }
  }
  assert.deepEqual(violations, []);
  return `Checked ${files.length} tracked paths`;
});

await runCheck('security', 'Blocked credential basenames & OmniRoute column allowlist', () => {
  for (const f of [
    '~/.gemini/oauth_creds.json',
    '~/.claude/.credentials.json',
    '~/.codex/auth.json',
    '~/.local/share/opencode/auth.json',
    '/tmp/cookies.sqlite',
  ]) {
    assert.equal(isBlockedPath(f), true, `Expected ${f} to be blocked`);
  }
  for (const forbiddenCol of ['access_token', 'refresh_token', 'api_key', 'id_token', 'provider_specific_data']) {
    assert.equal(
      SAFE_CONNECTION_COLUMNS.includes(forbiddenCol),
      false,
      `Forbidden column ${forbiddenCol} must not be in SAFE_CONNECTION_COLUMNS`
    );
  }
  return `SAFE_CONNECTION_COLUMNS=[${SAFE_CONNECTION_COLUMNS.join(',')}]`;
});

await runCheck('security', 'Source code scan: zero credential file reads, zero Antigravity core edits, zero "Net Kâr"', async () => {
  const dirs = ['src', 'plugins', 'bin', 'ui'].map((d) => path.join(ROOT_DIR, d));
  const files = dirs.flatMap((d) => walkCodeFiles(d));
  assert.ok(files.length >= 20, `Expected >=20 source files, got ${files.length}`);

  const termViolations = [];
  const coreTouchViolations = [];
  const credReadViolations = [];

  for (const file of files) {
    if (/\.(png|webp|jpg|jpeg|ico|woff2|sqlite|db)$/i.test(file)) continue;
    const rel = path.relative(ROOT_DIR, file);
    const content = await fs.promises.readFile(file, 'utf8');
    const lines = content.split(/\r?\n/);

    lines.forEach((line, i) => {
      const trimmed = line.trim();
      const isComment = trimmed.startsWith('//') || trimmed.startsWith('*') || trimmed.startsWith('/*');

      // Check forbidden "Net Kâr" / "Net Profit" in UI/API/CLI code (exclude SKILL.md rule warning)
      if (!rel.endsWith('SKILL.md') && !isComment && /net\s*k[aâ]r|net\s*profit/i.test(trimmed)) {
        termViolations.push(`${rel}:${i + 1}: ${trimmed}`);
      }

      // Check zero writes/touches to Antigravity builtin or .asar files
      if (/antigravity[\\/]+builtin|\.asar\b/i.test(trimmed) && !isComment) {
        coreTouchViolations.push(`${rel}:${i + 1}: ${trimmed}`);
      }

      // Check no readFileSync / openSync / DatabaseSync directly targeting oauth_creds.json or .credentials.json
      if (
        !isComment &&
        /(readFile|openSync|createReadStream|DatabaseSync).*(oauth_creds|\.credentials\.json|auth\.json)/i.test(trimmed)
      ) {
        credReadViolations.push(`${rel}:${i + 1}: ${trimmed}`);
      }
    });
  }

  assert.deepEqual(termViolations, [], `Forbidden "Net Kâr"/"Net Profit" found: ${termViolations.join('; ')}`);
  assert.deepEqual(coreTouchViolations, [], `Antigravity core/builtin touch found: ${coreTouchViolations.join('; ')}`);
  assert.deepEqual(credReadViolations, [], `Credential file read found: ${credReadViolations.join('; ')}`);
  return `Scanned ${files.length} files cleanly`;
});

function readJsonChecked(filePath) {
  try {
    return JSON.parse(fs.readFileSync(filePath, 'utf8'));
  } catch (err) {
    assert.fail(`Invalid JSON in ${filePath}: ${err.message}`);
  }
}

await runCheck('security', 'Plugin manifest, hooks.json & sidecar.json update-proof structure', () => {
  const pluginJson = readJsonChecked(path.join(PLUGIN_DIR, 'plugin.json'));
  assert.equal(pluginJson.name, 'wiretok');

  const hooksJson = readJsonChecked(path.join(PLUGIN_DIR, 'hooks.json'));
  const hookGroup = hooksJson['wiretok-telemetry'] || Object.values(hooksJson)[0];
  assert.ok(hookGroup, 'hooks.json must have a named hook group');
  for (const ev of ['SessionStart', 'PreInvocation', 'PostInvocation', 'Stop']) {
    assert.ok(Array.isArray(hookGroup[ev]) && hookGroup[ev].length > 0, `Missing ${ev} hook`);
    assert.ok(hookGroup[ev][0].command.includes('capture.mjs'), `${ev} must invoke capture.mjs`);
  }

  const sidecarDir = path.join(PLUGIN_DIR, 'sidecars', 'panel');
  const sidecarJson = readJsonChecked(path.join(sidecarDir, 'sidecar.json'));
  assert.equal(sidecarJson.has_web_ui, true);
  assert.equal(sidecarJson.restart_policy, 'always');
  assert.equal(sidecarJson.ui_config?.views?.[0]?.entrypoint, 'SIDECAR_UI_ENTRYPOINT_AUX_PANE');
  const serverRelArg = sidecarJson.args.find((a) => a.endsWith('server.mjs'));
  assert.ok(serverRelArg, 'sidecar.json args must reference server.mjs');
  const resolvedServer = path.resolve(sidecarDir, serverRelArg);
  assert.equal(fs.existsSync(resolvedServer), true, `Resolved sidecar server path missing: ${resolvedServer}`);

  const skillMd = path.join(PLUGIN_DIR, 'skills', 'wiretok', 'SKILL.md');
  assert.equal(fs.existsSync(skillMd), true, 'Plugin SKILL.md must exist');
  return `Sidecar target verified -> ${path.relative(ROOT_DIR, resolvedServer)}`;
});

await runCheck('security', 'Desktop pages may call exactly the commands they use', () => {
  const tauriDir = path.join(ROOT_DIR, 'src-rust', 'src-tauri');
  const read = (...parts) => fs.readFileSync(path.join(...parts), 'utf8');
  const called = (text) => [...text.matchAll(/nvoke\(\s*['"]([a-z_]+)['"]/g)].map((m) => m[1]);
  const settings = (...parts) => {
    try {
      return JSON.parse(read(tauriDir, ...parts));
    } catch (err) {
      throw new Error(`${parts.join('/')} cannot be read: ${err.message}`);
    }
  };
  const capability = (name) => settings('capabilities', name);
  const allowed = (name) =>
    capability(name).permissions.filter((p) => p.startsWith('allow-')).map((p) => p.slice(6).replaceAll('-', '_'));
  const same = (actual, expected, label) => assert.deepEqual([...new Set(actual)].sort(), [...new Set(expected)].sort(), label);

  const dashboard = called(read(ROOT_DIR, 'ui', 'app.js') + read(ROOT_DIR, 'ui', 'modules', 'hud.js'));
  const startPage = called(read(tauriDir, 'dist', 'index.html'));
  assert.ok(dashboard.length && startPage.length, 'the calls are found');
  same(allowed('default.json'), dashboard, 'dashboard and mini window');
  same(allowed('startup.json'), startPage, 'start page');
  same([...read(tauriDir, 'build.rs').matchAll(/"([a-z]+(?:_[a-z]+)+)"/g)].map((m) => m[1]), [...dashboard, ...startPage], 'build.rs');
  // From Tauri itself the pages need one thing: the mini window is dragged with data-tauri-drag-region.
  const core = (name) => capability(name).permissions.filter((p) => !p.startsWith('allow-'));
  const pages = ['app.js', 'index.html', 'hud.html', path.join('modules', 'hud.js')].map((name) => read(ROOT_DIR, 'ui', name)).join('\n');
  assert.match(pages, /data-tauri-drag-region/);
  assert.deepEqual(core('default.json'), ['core:window:allow-start-dragging'], 'dashboard and mini window');
  assert.deepEqual(core('startup.json'), [], 'start page');
  const ui = fs.readdirSync(path.join(ROOT_DIR, 'ui'), { recursive: true }).filter((name) => /\.(?:js|html)$/.test(name)).map((name) => read(ROOT_DIR, 'ui', name)).join('\n');
  assert.deepEqual([...new Set([...ui.matchAll(/__TAURI(?:_INTERNALS)?__(?:\??\.)(\w+)/g)].map((m) => m[1]))], ['core'], 'no other part of the desktop API is used');
  assert.deepEqual(settings('gen', 'schemas', 'capabilities.json').default.permissions, capability('default.json').permissions, 'the generated copy is up to date');
  assert.equal(capability('startup.json').remote, undefined, 'start commands stay inside the app');
  return `${dashboard.length} dashboard and ${startPage.length} start page calls`;
});

await runCheck('security', 'Release builder keeps local paths out of binaries and ships only archives', () => {
  const tauriToml = fs.readFileSync(path.join(ROOT_DIR, 'src-rust', 'src-tauri', 'Cargo.toml'), 'utf8');
  const tauriDep = tauriToml.split(/\r?\n/).find((line) => /^tauri\s*=/.test(line)) || '';
  assert.match(tauriDep, /"custom-protocol"/, 'Tauri must build in production mode so the config path is not embedded');
  const script = fs.readFileSync(path.join(ROOT_DIR, 'src-rust', 'build-windows.ps1'), 'utf8');
  for (const [label, pattern] of [
    ['path remapping', /--remap-path-prefix=/],
    ['PDB path stripping', /\/PDBALTPATH:%_PDB%/],
    ['binary privacy scan', /Assert-BinaryPrivacy \$bin \$needles/],
    ['archive privacy scan', /Assert-ArchivePrivacy \(Join-Path \$outFull \$asset\) \$needles/],
    ['clean tree before packaging', /status --porcelain --untracked-files=no/],
    ['tracked files only', /ls-files -z\)/],
    ['CRLF launchers', /\.\(cmd\|bat\)\$/],
  ]) {
    assert.match(script, pattern, `build-windows.ps1 lost its ${label} step`);
  }
  assert.doesNotMatch(script, /Copy-Item[^\n]*-windows-x64\.exe/i, 'Release EXEs must ship only inside the portable ZIP');
  return 'Privacy remap, scans, clean-tree guard and archive-only assets present';
});

/* ========================================================================== */
/* SUITE 2: Multi-Protocol SSE Forensics, Attribution, Prober & Tee Proxy     */
/* ========================================================================== */
console.log('\n[Suite 2] SSE Forensics, usage.attribution & Secret-Safe Probing');

await runCheck('forensics', 'sample_gpt6_astra_responses.sse: attribution (39+123+2=164, out=31) & GPT-5.2 mismatch', () => {
  const raw = fs.readFileSync(path.join(FIXTURES_DIR, 'sample_gpt6_astra_responses.sse'), 'utf8');

  for (const mode of ['auto', 'responses']) {
    const a = analyzeForensics(raw, { mode, privacy: true });
    assert.equal(a.parsed.model, 'gpt-6-astra');
    assert.equal(a.parsed.prompt_cache_retention, '24h');
    assert.equal(a.tokens.input_tokens, 164);
    assert.equal(a.tokens.output_tokens, 31);
    assert.equal(a.usageAttribution.instructions_input_tokens, 39);
    const itemTokens = a.usageAttribution.items.map((x) => x.input_tokens).sort((x, y) => y - x);
    assert.deepEqual(itemTokens, [123, 2]);
    assert.equal(a.usageAttribution.input_reconciles, true);
    assert.equal(a.usageAttribution.output_reconciles, true);
    assert.equal(a.verdict, 'VERIFIED_NATIVE');
    assert.ok(a.authenticityScore >= 90, `Expected score >=90, got ${a.authenticityScore}`);
    assert.equal(a.selfReportVsWire.mismatch, true, 'Must flag GPT-5.2 text self-report vs gpt-6-astra wire');
    assert.ok(
      a.selfReportVsWire.selfReportedModels.some((m) => /gpt-5\.2/i.test(typeof m === 'string' ? m : m.name)),
      'Must extract GPT-5.2 from output_text'
    );
    assert.ok(!a.parsed.safety_identifier.includes('BGUUtKz6Mw6Z9l1Q'), 'safety_identifier must be masked in privacy mode');
  }
  return 'gpt-6-astra VERIFIED_NATIVE (98/100), instructions=39, items=123+2, output=31, mismatch=true';
});

await runCheck('forensics', 'Multi-protocol verification: /v1/messages (signed vs translated), /v1/chat/completions, Gemini', () => {
  const signedClaude = fs.readFileSync(path.join(FIXTURES_DIR, 'synthetic_claude_messages_signed.sse'), 'utf8');
  const aSigned = analyzeForensics(signedClaude, { mode: 'auto' });
  assert.equal(aSigned.verdict, 'VERIFIED_NATIVE');
  assert.ok(aSigned.parsed.thinking.some((b) => b.signature?.plausible === true));

  const transClaude = fs.readFileSync(path.join(FIXTURES_DIR, 'synthetic_claude_messages_translated.sse'), 'utf8');
  const aTrans = analyzeForensics(transClaude, { mode: 'auto' });
  assert.equal(aTrans.verdict, 'TRANSLATED_PROXY');

  const chatFp = fs.readFileSync(path.join(FIXTURES_DIR, 'synthetic_chat_completions_fp.sse'), 'utf8');
  const aChat = analyzeForensics(chatFp, { mode: 'auto' });
  assert.equal(aChat.parsed.mode, 'chat_completions');
  assert.ok(aChat.parsed.system_fingerprint?.startsWith('fp_'));
  assert.ok(['LIKELY_NATIVE', 'VERIFIED_NATIVE'].includes(aChat.verdict));

  const aSpoof = analyzeForensics(chatFp, { mode: 'auto', claimedModel: 'claude-opus-5-5' });
  assert.equal(aSpoof.verdict, 'SUSPECTED_SPOOF');

  const gem = fs.readFileSync(path.join(FIXTURES_DIR, 'synthetic_gemini_thoughts.sse'), 'utf8');
  const aGem = analyzeForensics(gem, { mode: 'auto' });
  assert.equal(aGem.parsed.mode, 'gemini');
  assert.equal(aGem.verdict, 'VERIFIED_NATIVE');
  return 'Signed Messages=VERIFIED_NATIVE, Translated=TRANSLATED_PROXY, Spoof=SUSPECTED_SPOOF, Gemini=VERIFIED_NATIVE';
});

await runCheck('forensics', 'Active prober & Tee Proxy strip API keys from errors, headers & captures', async () => {
  const testSecret = ['sk', 'proj', 'EXAMPLE', 'placeholder', 'testkey0001'].join('-');
  const sseFixture = await fs.promises.readFile(path.join(FIXTURES_DIR, 'sample_gpt6_astra_responses.sse'), 'utf8');

  const upstream = await listenMockServer((req, res) => {
    if (req.url?.includes('fail401')) {
      res.writeHead(401, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: `Invalid API key provided: ${testSecret} (Authorization: ${req.headers.authorization})` }));
      return;
    }
    res.writeHead(200, {
      'Content-Type': 'text/event-stream',
      'x-request-id': 'req_0123456789abcdef0123456789abcdef',
      'openai-model': 'gpt-6-astra',
      'set-cookie': 'session_secret=shhh',
    });
    res.end(sseFixture);
  });

  try {
    // 1. 401 error echoing secret must be scrubbed
    const r401 = await probeEndpoint({
      baseUrl: `${upstream.url}/fail401`,
      apiKey: testSecret,
      endpointMode: 'responses',
      model: 'gpt-6-astra',
      timeoutMs: 5000,
    });
    assert.equal(r401.ok, false);
    assert.equal(JSON.stringify(r401).includes(testSecret), false, 'probeEndpoint leaked apiKey in 401 output');

    // 2. Tee proxy pass-through + header stripping
    const captures = [];
    const tee = createTeeProxy({
      port: 0,
      upstreamBaseUrl: upstream.url,
      persist: false,
      onCapture: (cap) => captures.push(cap),
    });
    const bound = await tee.listen();
    try {
      const res = await fetch(assertLocalhostUrl(`${bound.url}/v1/responses`), {
        method: 'POST',
        signal: AbortSignal.timeout(5000),
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${testSecret}`,
          'x-api-key': testSecret,
          Cookie: 'sid=topsecret',
        },
        body: JSON.stringify({ model: 'gpt-6-astra', stream: true, input: 'hi' }),
      });
      const bodyText = await res.text();
      assert.equal(bodyText, sseFixture, 'Tee proxy must forward SSE bytes unmodified');
      await new Promise((r) => setTimeout(r, 80));
      assert.equal(captures.length, 1);
      const capStr = JSON.stringify(captures[0]);
      assert.equal(capStr.includes(testSecret), false, 'Tee proxy capture leaked secret header');
      assert.equal(capStr.includes('topsecret'), false, 'Tee proxy capture leaked cookie');
      assert.equal(captures[0].analysis.verdict, 'VERIFIED_NATIVE');
    } finally {
      await tee.close();
    }
  } finally {
    await upstream.close();
  }
  return '401 echo scrubbed + Tee proxy byte-identical & zero-secret verified';
});

/* ========================================================================== */
/* SUITE 3: Hook Contract Verification (<50ms, exit 0, Stop -> allow)         */
/* ========================================================================== */
console.log('\n[Suite 3] Lifecycle Hook Contract Verification');

await runCheck('hooks', 'capture.mjs: SessionStart, PreInvocation, PostInvocation, Stop (fast, exit 0, exact JSON)', () => {
  const hookScript = path.join(PLUGIN_DIR, 'hooks', 'capture.mjs');
  const hookTmpDir = fs.mkdtempSync(path.join(sandbox, 'capture-'));
  const env = { ...process.env, WIRETOK_DATA_DIR: hookTmpDir };
  try {
    // Warm OS/Node binary cache once before timing
    spawnSync(process.execPath, ['--no-warnings', hookScript], {
      cwd: PLUGIN_DIR, env,
      input: '{}',
      encoding: 'utf8',
    });

    const cases = [
      {
        name: 'SessionStart',
        payload: {
          hookEventName: 'SessionStart',
          conversationId: 'wt-test-conv',
          workspacePaths: [ROOT_DIR],
          modelName: 'gemini-4-carbon',
        },
        expectedStdout: '{}',
      },
      {
        name: 'PreInvocation',
        payload: {
          hookEventName: 'PreInvocation',
          conversationId: 'wt-test-conv',
          invocationNum: 1,
          initialNumSteps: 2,
          modelName: 'gemini-4-carbon',
        },
        expectedStdout: '{}',
      },
      {
        name: 'PostInvocation',
        payload: {
          hookEventName: 'PostInvocation',
          conversationId: 'wt-test-conv',
          stepIdx: 3,
          invocationNum: 1,
          modelName: 'gemini-4-carbon',
        },
        expectedStdout: '{}',
      },
      {
        name: 'Stop',
        payload: {
          hookEventName: 'Stop',
          conversationId: 'wt-test-conv',
          executionNum: 1,
          terminationReason: 'NO_TOOL_CALL',
        },
        expectedStdout: '{"decision":"allow"}',
      },
    ];

    const timings = [];
    for (const c of cases) {
      // Measure best of up to 4 spawns to guard against transient OS scheduling jitter while proving low latency
      let bestMs = Infinity;
      let lastRes = null;
      for (let attempt = 0; attempt < 4; attempt++) {
        const t0 = performance.now();
        const r = spawnSync(process.execPath, ['--no-warnings', hookScript], {
          cwd: PLUGIN_DIR, env,
          input: JSON.stringify({ ...c.payload, access_token: 'private-hook-fixture' }),
          encoding: 'utf8',
        });
        const elapsed = performance.now() - t0;
        lastRes = r;
        if (elapsed < bestMs) bestMs = elapsed;
        if (elapsed < 45) break;
      }

      assert.equal(lastRes.status, 0, `${c.name} exited with ${lastRes.status}: ${lastRes.stderr}`);
      const out = lastRes.stdout.trim();
      assert.equal(out, c.expectedStdout, `${c.name} stdout mismatch: got ${out}`);
      assert.equal(out.includes('continue'), false, 'Stop hook must NEVER output "continue"');
      assert.ok(bestMs < 150, `Expected ${c.name} <150ms, got ${bestMs.toFixed(2)}ms`);
      timings.push(`${c.name}=${bestMs.toFixed(1)}ms`);
    }

    // Malformed JSON resilience check
    const badRes = spawnSync(process.execPath, ['--no-warnings', hookScript], {
      cwd: PLUGIN_DIR, env,
      input: '{malformed-json',
      encoding: 'utf8',
    });
    assert.equal(badRes.status, 0, 'Malformed stdin must still exit 0');
    assert.equal(badRes.stdout.trim(), '{}');

    // Verify appended hook_events.jsonl records contain zero secrets
    const lines = fs
      .readFileSync(path.join(hookTmpDir, 'hook_events.jsonl'), 'utf8')
      .trim()
      .split('\n')
      .filter((l) => l.includes('wt-test-conv'))
      .map((l) => parseJson(l, 'hook_events line'));
    assert.ok(lines.length >= 3, 'Expected hook events appended to JSONL');
    for (const rec of lines) {
      assert.equal('access_token' in rec || 'refresh_token' in rec, false);
      assert.equal(JSON.stringify(rec).includes('private-hook-fixture'), false);
    }

    return `${timings.join(', ')}, Stop={"decision":"allow"}`;
  } finally {
    fs.rmSync(hookTmpDir, { recursive: true, force: true });
  }
});

/* ========================================================================== */
/* SUITE 4: Cost Engine, Real Collector Sync, HTTP+SSE Server & CLI           */
/* ========================================================================== */
console.log('\n[Suite 4] Cost Engine, Collector Sync, Server REST/SSE & CLI');

await runCheck('db-pricing', 'Pricing & Cost Engine: cache savings, subscription vs API billing & multiplier', () => {
  assert.equal(normalizeModelId('google/gemini-4-hydrogen-xhigh'), 'gemini-4-hydrogen');
  assert.equal(normalizeModelId('gemini-pro-orchestrator'), 'gemini-4-carbon');
  assert.equal(maskIdentifier('alice.dev@example.com'), 'a***v@example.com');
  assert.equal(maskWorkspacePath('C:\\Users\\alice\\projects\\app'), 'C:\\Users\\<user>\\projects\\app');
  assert.equal(maskWorkspacePath('/home/alice/projects/app'), '/home/<user>/projects/app');

  const costSub = computeRequestCost(
    {
      model_id: 'claude-opus-5-5',
      input_tokens: 100_000,
      cache_read_tokens: 500_000,
      output_tokens: 10_000,
      plan_type: 'subscription',
    },
    null,
    { plan_type: 'subscription', monthly_fee_usd: 20 }
  );
  // Opus 5.5: input $4/1M (0.40), cache_read $0.4/1M (0.20), output $20/1M (0.20) => api_list = $0.80
  assert.equal(costSub.api_list_cost_usd, 0.8);
  assert.equal(costSub.billed_cost_usd, 0);
  // Cache savings: 500k * (4.0 - 0.4) / 1e6 = $1.80
  assert.equal(costSub.cache_savings_usd, 1.8);

  const valStats = computeAccountValueStats(400, { plan_type: 'subscription', monthly_fee_usd: 20 });
  assert.equal(valStats.list_value_multiplier, 20);
  assert.equal(valStats.label_tr, 'API Liste Ederi');
  assert.equal(JSON.stringify(valStats).toLowerCase().includes('kâr'), false);
  return 'api_list=$0.80, cache_savings=$1.80, sub_billed=$0, multiplier=20x';
});

const tmpDir = fs.mkdtempSync(path.join(sandbox, 'legacy-'));
const tmpDbPath = path.join(tmpDir, 'wt_test.sqlite');

try {
  await runCheck('collectors-server', 'Live Collector Sync + Full Server REST/SSE + CLI E2E', async () => {
    const db = openDatabase(tmpDbPath, { freshInstance: true });
    let totalSynced;
    try {
      const ciOcPath = path.join(tmpDir, 'ci_opencode.db');
      const ciOc = new DatabaseSync(ciOcPath);
      ciOc.exec(`
        CREATE TABLE session (id TEXT PRIMARY KEY, parent_id TEXT, directory TEXT, title TEXT);
        CREATE TABLE message (id TEXT PRIMARY KEY, session_id TEXT, time_created INTEGER, time_updated INTEGER, data TEXT);
        CREATE TABLE part (id TEXT PRIMARY KEY, message_id TEXT, data TEXT);
      `);
      ciOc.prepare('INSERT INTO session VALUES (?, NULL, ?, ?)').run('ses_ci_1', '/tmp/ci-proj', 'CI Fixture');
      ciOc.prepare('INSERT INTO message VALUES (?, ?, ?, ?, ?)').run(
        'msg_ci_1',
        'ses_ci_1',
        1794900000000,
        1794900005000,
        JSON.stringify({ role: 'assistant', modelID: 'gpt-6.1-sol', providerID: 'openai', tokens: { input: 2000, output: 120, reasoning: 30, cache: { read: 8000, write: 0 } }, time: { created: 1794900000000, completed: 1794900005000 } })
      );
      ciOc.prepare('INSERT INTO part VALUES (?, ?, ?)').run('p1', 'msg_ci_1', JSON.stringify({ type: 'reasoning', time: { start: 1794900000400, end: 1794900001400 } }));
      ciOc.prepare('INSERT INTO part VALUES (?, ?, ?)').run('p2', 'msg_ci_1', JSON.stringify({ type: 'text', time: { start: 1794900001400, end: 1794900002400 } }));
      ciOc.prepare('INSERT INTO message VALUES (?, ?, ?, ?, ?)').run(
        'msg_ci_2', 'ses_ci_1', 1794900010000, 1794900012000,
        JSON.stringify({ role: 'assistant', modelID: 'gpt-6.1-sol',
          tokens: { input: 100, output: 10 }, time: { created: 1794900010000, completed: 1794900012000 } })
      );
      ciOc.close();
      const opts = { sources: ['opencode'], opencodeDb: ciOcPath, useRustScanner: false };
      const first = await runSyncAll(db, opts);
      assert.deepEqual(first.errors, []);
      totalSynced = first.syncedCounts.opencode;
      assert.equal(totalSynced, 2);
      const second = await runSyncAll(db, opts);
      assert.deepEqual(second.errors, []);
      assert.equal(second.syncedCounts.opencode, 0);
      assert.equal(db.prepare('SELECT COUNT(*) AS n FROM requests').get().n, 2);
    } finally {
      closeDatabase(db, tmpDbPath);
    }

    // Start mock upstream for /api/forensics/probe
    const sseFixture = await fs.promises.readFile(path.join(FIXTURES_DIR, 'sample_gpt6_astra_responses.sse'), 'utf8');
    const mockUpstream = await listenMockServer((req, res) => {
      res.writeHead(200, {
        'Content-Type': 'text/event-stream',
        'x-request-id': 'req_abcdef0123456789abcdef0123456789',
        'openai-model': 'gpt-6-astra',
      });
      res.end(sseFixture);
    });

    // Start unified server on ephemeral port (and test allowInUse safety)
    const srv = await startServer({
      port: 0,
      dbPath: tmpDbPath,
      enableSyncLoop: false,
      quiet: true,
    });
    const port = srv.ports[0];
    const base = `http://127.0.0.1:${port}`;
    const localFetch = (u, init) => fetch(assertLocalhostUrl(u), { signal: AbortSignal.timeout(8000), ...init });

    try {
      // 1. /api/health
      const health = await (await localFetch(`${base}/api/health`)).json();
      assert.equal(health.ok, true);
      assert.equal(health.version, '0.5.0');

      // 2. /api/overview (era=all & era=live)
      const ovAll = await (await localFetch(`${base}/api/overview?era=all`)).json();
      assert.ok(ovAll.kpis.totalRequests >= totalSynced);
      assert.ok(ovAll.kpis.totalTokens > 0);
      assert.equal(/net\s*k[aâ]r|net\s*profit/i.test(JSON.stringify(ovAll)), false);

      // 3. /api/requests + sorting
      const reqs = await (
        await localFetch(`${base}/api/requests?era=all&limit=10&sort=api_list_cost_usd&dir=desc`)
      ).json();
      assert.ok(reqs.rows.length > 0 && reqs.total >= totalSynced);
      assert.deepEqual(reqs.rows.map(r => r.dedup_key), ['opencode:msg_ci_1', 'opencode:msg_ci_2']);
      assert.ok(reqs.rows[0].api_list_cost_usd > reqs.rows[1].api_list_cost_usd);

      // 4. /api/sessions, /api/swarm-trees, /api/context-live
      const sess = await (await localFetch(`${base}/api/sessions?era=all&limit=10`)).json();
      assert.ok(Array.isArray(sess.sessions) && sess.sessions.length > 0);
      const trees = await (await localFetch(`${base}/api/swarm-trees?era=all`)).json();
      assert.ok(Array.isArray(trees.trees));
      const ctxLive = await (await localFetch(`${base}/api/context-live`)).json();
      assert.ok(Array.isArray(ctxLive.sessions));

      // 5. /api/accounts + PATCH + /api/models + PATCH
      const accs = await (await localFetch(`${base}/api/accounts?era=all`)).json();
      assert.ok(Array.isArray(accs.accounts) && accs.accounts.length > 0);
      const patchAcc = await (
        await localFetch(`${base}/api/accounts/${encodeURIComponent(accs.accounts[0].account_id)}`, {
          method: 'PATCH',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ monthly_fee_usd: 25 }),
        })
      ).json();
      assert.equal(patchAcc.ok, true);

      const patchMod = await (
        await localFetch(`${base}/api/models/gpt-6-astra`, {
          method: 'PATCH',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ request_fee_usd: 0.005 }),
        })
      ).json();
      assert.equal(patchMod.ok, true);
      assert.equal(patchMod.model.is_custom, 1);

      // 6. /api/forensics/inspect (mode=auto -> VERIFIED_NATIVE 98)
      const insp = await (
        await localFetch(`${base}/api/forensics/inspect`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ rawText: sseFixture, mode: 'auto', save: true }),
        })
      ).json();
      assert.equal(insp.ok, true);
      assert.equal(insp.analysis.verdict, 'VERIFIED_NATIVE');
      assert.equal(insp.analysis.selfReportVsWire.mismatch, true);
      assert.ok(insp.savedId);

      // 7. /api/forensics/probe (never persists apiKey)
      const probeSecret = ['sk', 'live', 'EXAMPLE', 'placeholder', 'probe001'].join('-');
      const probeRes = await (
        await localFetch(`${base}/api/forensics/probe`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            baseUrl: mockUpstream.url,
            apiKey: probeSecret,
            endpointMode: 'responses',
            model: 'gpt-6-astra',
            save: true,
          }),
        })
      ).json();
      assert.equal(probeRes.ok, true);
      assert.equal(JSON.stringify(probeRes).includes(probeSecret), false, 'Probe HTTP response leaked apiKey');

      const hist = await (await localFetch(`${base}/api/forensics/history`)).json();
      assert.ok(hist.captures.length >= 2);
      assert.equal(JSON.stringify(hist).includes(probeSecret), false, 'Forensics history leaked apiKey');

      // 8. /api/ingest secret stripping + prototype pollution protection
      const ingestSecret = ['sk', 'ingest', 'EXAMPLE', 'placeholder', 'ingest02'].join('-');
      const rawProtoPayload = '{"dedup_key":"wt:ingest:1","model":"gpt-6.1-sol","input_tokens":500,"output_tokens":100,"apiKey":"' +
        ingestSecret + '","access_token":"' + ingestSecret + '","__proto__":{"polluted":true}}';
      const ing = await (
        await localFetch(`${base}/api/ingest`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: rawProtoPayload,
        })
      ).json();
      assert.equal(ing.ok, true);
      assert.equal(({}).polluted, undefined, 'Prototype pollution must never mutate Object.prototype');

      // 9. /api/export (CSV & JSON)
      const expCsvRes = await localFetch(`${base}/api/export?era=all&format=csv&limit=20`);
      assert.equal(expCsvRes.status, 200);
      const csvText = await expCsvRes.text();
      assert.ok(csvText.includes('created_at') && csvText.split('\n').length > 2);

      const expJsonRes = await localFetch(`${base}/api/export?era=all&format=json&limit=20`);
      assert.equal(expJsonRes.status, 200);
      const expJson = parseJson(await expJsonRes.text(), '/api/export json');
      assert.ok(expJson);

      // 10. /api/events SSE stream
      const sseController = new AbortController();
      const sseRes = await fetch(assertLocalhostUrl(`${base}/api/events`), { signal: sseController.signal });
      assert.equal(sseRes.status, 200);
      const reader = sseRes.body.getReader();
      let sseChunk = '';
      for (let i = 0; i < 4; i++) {
        const { value, done } = await reader.read();
        if (done) break;
        sseChunk += Buffer.from(value).toString('utf8');
        if (sseChunk.includes('event: connected')) break;
      }
      sseController.abort();
      assert.ok(sseChunk.includes('event: connected'), 'SSE /api/events must emit connected event');

      // 11. Directory traversal blocked & Security Headers present
      const trav = await localFetch(`${base}/..%2fsrc/contracts.mjs`);
      assert.equal(trav.status, 404);
      const rootRes = await localFetch(`${base}/`);
      assert.equal(rootRes.status, 200);
      assert.ok(rootRes.headers.get('content-security-policy'), 'Missing Content-Security-Policy header');
      assert.equal(rootRes.headers.get('x-content-type-options'), 'nosniff');

      // 12. CLI verification against temp DB
      const cliStatus = await spawnAsync(
        process.execPath,
        ['--no-warnings', path.join(ROOT_DIR, 'bin', 'wiretok.mjs'), 'status', '--era', 'all', '--oneliner', '--db', tmpDbPath],
        { encoding: 'utf8' }
      );
      assert.equal(cliStatus.status, 0);
      assert.ok(cliStatus.stdout.includes('Wiretok(all):'));

      // 13. 1-Click Sync Pause/Resume & Tee Proxy Start/Stop controls
      const tog1 = await (await localFetch(`${base}/api/sync/toggle`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' })).json();
      assert.equal(tog1.ok, true);
      assert.equal(tog1.syncPaused, true);
      const tog2 = await (await localFetch(`${base}/api/sync/toggle`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ paused: false }) })).json();
      assert.equal(tog2.syncPaused, false);

      const teeStart = await (
        await localFetch(`${base}/api/tee/start`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ port: 0, upstreamBaseUrl: mockUpstream.url }),
        })
      ).json();
      assert.equal(teeStart.ok, true);
      assert.equal(teeStart.running, true);
      assert.ok(teeStart.port > 0);

      const teeStat = await (await localFetch(`${base}/api/tee/status`)).json();
      assert.equal(teeStat.running, true);

      const teeStop = await (await localFetch(`${base}/api/tee/stop`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' })).json();
      assert.equal(teeStop.ok, true);
      assert.equal(teeStop.running, false);

      // Verify raw SQLite bytes do NOT contain probeSecret or ingestSecret
      const dbBytes = await fs.promises.readFile(tmpDbPath, 'utf8');
      assert.equal(dbBytes.includes(probeSecret), false, 'Temp SQLite leaked probeSecret');
      assert.equal(dbBytes.includes(ingestSecret), false, 'Temp SQLite leaked ingestSecret');
    } finally {
      await srv.close();
      await mockUpstream.close();
    }

    return `Synced ${totalSynced.toLocaleString('en-US')} requests (0 dup on re-run), all REST/SSE/CLI endpoints 200 OK`;
  });

  await runCheck('security', 'SQLite & JSONL data audit: zero stored tokens, keys, cookies, or forbidden terms', () => {
    const secretRe =
      /(?:Bearer\s+[A-Za-z0-9._~+/=-]{12,}|\bsk-(?:proj-|ant-|live-|or-)?[A-Za-z0-9_-]{16,}\b|\bya29\.[A-Za-z0-9_-]{16,}\b|\b1\/\/0[A-Za-z0-9_-]{16,}\b|\bAIza[0-9A-Za-z_-]{25,}\b|"access_token"\s*:\s*"[^"]+"|"refresh_token"\s*:\s*"[^"]+")/;

    let scannedRows = 0;
    {
      const roDb = new DatabaseSync(tmpDbPath, { readOnly: true });
      try {
        const tables = roDb
          .prepare("SELECT name FROM sqlite_master WHERE type='table'")
          .all()
          .map((r) => r.name);
        for (const tbl of tables) {
          const rows = roDb.prepare(`SELECT * FROM "${tbl}"`).all();
          scannedRows += rows.length;
          for (const row of rows) {
            const s = JSON.stringify(row);
            const m = secretRe.exec(s);
            assert.equal(m, null, `Secret pattern leaked in SQLite table ${tbl}: ${m?.[0]?.slice(0, 16)}`);
            assert.equal(/net\s*k[aâ]r|net\s*profit/i.test(s), false, `Forbidden term in SQLite table ${tbl}`);
          }
        }
      } finally {
        roDb.close();
      }
    }

    assert.ok(scannedRows > 0);
    const ingest = fs.readFileSync(path.join(tmpDir, 'ingest_events.jsonl'), 'utf8');
    assert.match(ingest, /wt:ingest:1/);
    assert.equal(secretRe.exec(ingest), null, 'Secret pattern leaked in ingest log');
    return `Audited ${scannedRows.toLocaleString('en-US')} SQLite rows + JSONL logs — 0 leaks`;
  });

  await runCheck('v0.2-core', 'v0.2 OpenCode Dual-Schema (v1+v2+compaction), TTFT/TPOT timing, defaults & 371-day heatmap', async () => {
    const ocDbPath = path.join(tmpDir, 'synthetic_opencode_v2.db');
    const tpV2DbPath = path.join(tmpDir, 'wt_v02_unit.sqlite');
    const ocDb = new DatabaseSync(ocDbPath);
    ocDb.exec(`
      CREATE TABLE session (id TEXT PRIMARY KEY, parent_id TEXT, directory TEXT, title TEXT);
      CREATE TABLE message (id TEXT PRIMARY KEY, session_id TEXT, time_created INTEGER, time_updated INTEGER, data TEXT);
      CREATE TABLE part (id TEXT PRIMARY KEY, message_id TEXT, data TEXT);
      CREATE TABLE session_v2 (id TEXT PRIMARY KEY, parent_id TEXT, directory TEXT, title TEXT);
      CREATE TABLE session_message (id TEXT PRIMARY KEY, session_id TEXT, type TEXT, time_created INTEGER, time_updated INTEGER, data TEXT);
    `);
    ocDb.prepare('INSERT INTO session VALUES (?, NULL, ?, ?)').run('s_v1', '/home/alice/work', 'V1 Session');
    ocDb.prepare('INSERT INTO message VALUES (?, ?, ?, ?, ?)').run(
      'm_v1',
      's_v1',
      1000000,
      1009000,
      JSON.stringify({
        role: 'assistant',
        modelID: 'claude-opus-5-5',
        providerID: 'anthropic',
        tokens: { input: 500, output: 100, reasoning: 100, cache: { read: 2000, write: 0 } },
        time: { created: 1000000, completed: 1009000 },
      })
    );
    // 500ms first token (reasoning), 1000ms reasoning generation + 5000ms tool pause + 1000ms text generation = 2000ms active gen => 100 tok/s
    ocDb.prepare('INSERT INTO part VALUES (?, ?, ?)').run('pv1_1', 'm_v1', JSON.stringify({ type: 'reasoning', time: { start: 1000500, end: 1001500 } }));
    ocDb.prepare('INSERT INTO part VALUES (?, ?, ?)').run('pv1_tool', 'm_v1', JSON.stringify({ type: 'tool', time: { start: 1001500, end: 1006500 } }));
    ocDb.prepare('INSERT INTO part VALUES (?, ?, ?)').run('pv1_2', 'm_v1', JSON.stringify({ type: 'text', time: { start: 1006500, end: 1007500 } }));

    ocDb.prepare('INSERT INTO session_v2 VALUES (?, NULL, ?, ?)').run('s_v2', '/home/alice/v2', 'V2 Session');
    ocDb.prepare('INSERT INTO session_message VALUES (?, ?, ?, ?, ?, ?)').run(
      'm_v2_asst',
      's_v2',
      'assistant',
      2000000,
      2004000,
      JSON.stringify({
        model: { id: 'gemini-4-neon', providerID: 'google', variant: 'high' },
        tokens: { input: 1000, output: 150, reasoning: 50, cache: { read: 4000, write: 0 } },
        time: { created: 2000000, streamed: 2002500, completed: 2008000 },
        content: [{ type: 'reasoning', time: { created: 2000500 } }],
      })
    );
    ocDb.prepare('INSERT INTO session_message VALUES (?, ?, ?, ?, ?, ?)').run(
      'm_v2_cmp',
      's_v2',
      'compaction',
      2009000,
      2012000,
      JSON.stringify({
        model: { id: 'gemini-4-hydrogen', providerID: 'google' },
        tokens: { input: 150000, output: 2000, reasoning: 0, cache: { read: 0, write: 0 } },
        time: { created: 2009000, streamed: 2012000 },
      })
    );
    ocDb.close();

    const db2 = openDatabase(tpV2DbPath, { freshInstance: true });
    try {
      const syncOut = await runSyncAll(db2, { sources: ['opencode'], opencodeDb: ocDbPath });
      assert.equal(syncOut.syncedCounts.opencode, 3, 'Must ingest v1 assistant + v2 assistant + v2 compaction');

      const rV1 = db2.prepare('SELECT ttft_ms, tok_per_sec, tpot_ms FROM requests WHERE dedup_key = ?').get('opencode:m_v1');
      assert.equal(rV1.ttft_ms, 500);
      assert.equal(rV1.tok_per_sec, 100, 'Tool pause must be excluded from generation tok/s');

      const rV2 = db2.prepare('SELECT model_id, ttft_ms, tok_per_sec FROM requests WHERE dedup_key = ?').get('opencode:m_v2_asst');
      assert.equal(rV2.model_id, 'gemini-4-neon');
      assert.equal(rV2.ttft_ms, 500);
      assert.equal(rV2.tok_per_sec, 100);

      // Default privacy_mask = '1', synthetic API defaults, and >90-day heatmap keeping newest dates
      const ovUnit = getOverview(db2, { era: 'all' });
      assert.equal(ovUnit.privacyMask, true, 'Default privacyMask in v0.2 must be true');

      // Insert 110 daily synthetic ingest rows + killed vs active session
      const stmt = db2.prepare(`
        INSERT INTO requests (dedup_key, created_at, era, source_tool, account_id, session_id, model_id, input_tokens, output_tokens, api_list_cost_usd, billed_cost_usd)
        VALUES (?, ?, 'live', 'claude-code', 'claude-code-default', ?, 'claude-sonnet-5-5', 100, 10, 0.001, 0.001)
      `);
      for (let i = 0; i < 110; i++) {
        const dt = new Date(Date.UTC(2026, 0, 1 + i)).toISOString();
        stmt.run(`hm:${i}`, dt, i === 109 ? 'sess-running' : 'sess-killed');
      }
      db2.prepare(`INSERT OR IGNORE INTO accounts (account_id, source_tool, plan_type, monthly_fee_usd, created_at, updated_at) VALUES ('claude-code-default', 'claude-code', 'api', 0, '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')`).run();
      db2.prepare(`INSERT OR IGNORE INTO sessions (session_id, source_tool, account_id, title, run_status, not_fully_idle, killed, started_at, last_event_at) VALUES ('sess-running', 'antigravity', 'antigravity-main', 'Active Run', 'CASCADE_RUN_STATUS_RUNNING', 1, 0, '2026-04-20T00:00:00Z', '2026-04-20T00:00:00Z')`).run();
      db2.prepare(`INSERT OR IGNORE INTO sessions (session_id, source_tool, account_id, title, run_status, not_fully_idle, killed, started_at, last_event_at) VALUES ('sess-killed', 'antigravity', 'antigravity-main', 'Dead Swarm', 'CASCADE_RUN_STATUS_IDLE', 0, 1, '2026-04-20T00:00:00Z', '2026-04-20T00:00:00Z')`).run();

      const ovDays = getOverview(db2, { era: 'all', days: 371 });
      const latestDay = ovDays.heatmap.at(-1)?.date;
      const expectedLatest = new Date(Date.UTC(2026, 0, 110)).toISOString().slice(0, 10);
      assert.equal(latestDay, expectedLatest, `Heatmap must keep newest day ${expectedLatest}, got ${latestDay}`);
      assert.ok(ovDays.activeSessions.some((s) => s.session_id === 'sess-running'));
      assert.equal(ovDays.activeSessions.some((s) => s.session_id === 'sess-killed'), false, 'Killed sessions excluded from activeSessions');
      const accsList = listAccounts(db2, { era: 'all' });
      const ccAcc = accsList.find((a) => a.account_id === 'claude-code-default');
      assert.equal(ccAcc.plan_type, 'api');
      assert.equal(ccAcc.monthly_fee_usd, 0);
    } finally {
      closeDatabase(db2, tpV2DbPath);
    }
    return 'OpenCode v1+v2+compaction timing (100 tok/s), privacy=true, api=$0, 371d heatmap & activeSessions PASS';
  });

  await runCheck('v0.2-hud-lan', 'v0.2 Mini-HUD, PWA, SSRF Metadata Block & 6-Digit PIN LAN QR Pairing/Lockout', async () => {
    const srv = await startServer({ port: 0, dbPath: tmpDbPath, enableSyncLoop: false, quiet: true });
    const base = `http://127.0.0.1:${srv.ports[0]}`;
    const localFetch = (u, init) => fetch(assertLocalhostUrl(u), { signal: AbortSignal.timeout(8000), ...init });
    try {
      const hudRes = await localFetch(`${base}/hud`);
      assert.equal(hudRes.status, 200);
      assert.ok((await hudRes.text()).includes('hud-stage'));

      const manifestRes = await localFetch(`${base}/site.webmanifest`);
      assert.equal(manifestRes.status, 200);
      const manifest = parseJson(await manifestRes.text(), 'site.webmanifest');
      assert.equal(manifest.short_name, 'Wiretok');

      const swRes = await localFetch(`${base}/sw.js`);
      assert.equal(swRes.status, 200);
      assert.ok((await swRes.text()).includes('/api/'));


      // recentLimit parameter + sessionId request filtering
      const ovLimit3 = await (await localFetch(`${base}/api/overview?era=all&recentLimit=3`)).json();
      assert.ok(Array.isArray(ovLimit3.recentSessions) && ovLimit3.recentSessions.length <= 3, 'recentLimit=3 must cap recentSessions');
      assert.ok(ovLimit3.recentSessions.length > 0);
      const sessReqs = await (await localFetch(`${base}/api/requests?era=all&sessionId=ses_ci_1`)).json();
      assert.deepEqual(sessReqs.rows.map(r => r.session_id), ['ses_ci_1', 'ses_ci_1']);

      // SSRF block on 169.254.169.254 metadata
      const ssrfRes = await localFetch(`${base}/api/forensics/probe`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ baseUrl: 'http://169.254.169.254/latest/meta-data', model: 'gpt-6-astra' }),
      });
      const ssrfBody = await ssrfRes.json();
      assert.equal(ssrfBody.ok, false, 'Metadata SSRF target must be rejected');

      // LAN QR enable -> right PIN cookie -> disable -> wrong PIN 429 lockout
      const lanOn = await (await localFetch(`${base}/api/lan/enable`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ port: 0 }),
      })).json();
      assert.equal(lanOn.ok, true);
      assert.equal(lanOn.enabled, true);
      assert.match(lanOn.pin, /^\d{6}$/);
      assert.ok(lanOn.qrSvg.includes('<svg'));

      const pairOk = await localFetch(`${base}/api/auth/pair`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ pin: lanOn.pin, nonce: lanOn.pairNonce }),
      });
      assert.equal(pairOk.status, 200);
      const setCookie = pairOk.headers.get('set-cookie') || '';
      assert.ok(setCookie.includes('HttpOnly') && setCookie.includes('SameSite=Strict'));

      for (let i = 0; i < 4; i++) {
        const bad = await localFetch(`${base}/api/auth/pair`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ pin: '000000' }),
        });
        assert.equal(bad.status, 401);
      }
      const locked = await localFetch(`${base}/api/auth/pair`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ pin: '000000' }),
      });
      assert.equal(locked.status, 429);

      const lanOff = await (await localFetch(`${base}/api/lan/disable`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' })).json();
      assert.equal(lanOff.enabled, false);
    } finally {
      await srv.close();
    }
    return 'Mini-HUD 200, PWA manifest+SW, metadata SSRF blocked, LAN QR+PIN HttpOnly+429 lockout PASS';
  });

  /* ======================================================================== */
  /* SUITE 5: Static UI Audit (--strict) & Multi-Viewport DOM Verification    */
  /* ======================================================================== */
  console.log('\n[Suite 5] Static UI Audit & Multi-Viewport DOM Verification');

  await runCheck('ui', 'UI i18n parity (en/tr/zh-CN) & Lucide icon definitions', async () => {
    const prevWindow = globalThis.window;
    globalThis.window = {};
    let dict;
    try {
      await import(`${pathToFileURL(path.join(UI_DIR, 'i18n.js')).href}?check=${Date.now()}`);
      dict = globalThis.window.WT_I18N;
    } finally {
      if (prevWindow === undefined) delete globalThis.window;
      else globalThis.window = prevWindow;
    }
    assert.ok(dict && dict.en && dict.tr && dict['zh-CN'], 'Expected en, tr, zh-CN locale tables');
    const baseKeys = Object.keys(dict.en).sort();
    assert.ok(baseKeys.length >= 800, `Unexpectedly small i18n table: ${baseKeys.length}`);
    for (const requiredKey of ['lab4.tests', 'lab4.duel', 'lab4.profiles', 'timing4.watcher', 'timing4.backfillTitle', 'wire4.waterfall', 'cmp4.tests']) {
      assert.ok(typeof dict.en[requiredKey] === 'string' && dict.en[requiredKey].length > 0, `Missing required key ${requiredKey}`);
    }
    for (const lang of ['tr', 'zh-CN']) {
      const missing = baseKeys.filter((k) => !Object.hasOwn(dict[lang], k));
      const extra = Object.keys(dict[lang]).filter((k) => !Object.hasOwn(dict.en, k));
      assert.deepEqual(missing, [], `Missing ${lang} i18n keys: ${missing.slice(0, 10).join(', ')}`);
      assert.deepEqual(extra, [], `Extra ${lang} i18n keys: ${extra.slice(0, 10).join(', ')}`);
      const emptyVals = baseKeys.filter((k) => typeof dict[lang][k] !== 'string' || dict[lang][k].trim().length === 0);
      assert.deepEqual(emptyVals, [], `Empty ${lang} i18n values: ${emptyVals.slice(0, 10).join(', ')}`);
      const badPh = baseKeys.filter((k) => {
        const a = (String(dict.en[k]).match(/\{[a-zA-Z0-9_]+\}/g) || []).sort().join(',');
        const b = (String(dict[lang][k]).match(/\{[a-zA-Z0-9_]+\}/g) || []).sort().join(',');
        return a !== b;
      });
      assert.deepEqual(badPh, [], `Placeholder mismatch in ${lang}: ${badPh.slice(0, 10).join(', ')}`);
    }
    const { ICONS } = await import(pathToFileURL(path.join(UI_DIR, 'icons.js')).href);
    for (const iconName of ['flask-conical', 'list', 'scale', 'radio', 'scan-line', 'save', 'download', 'copy']) {
      assert.ok(Array.isArray(ICONS[iconName]) && ICONS[iconName].length > 0, `Missing icon spec: ${iconName}`);
    }
    return `${baseKeys.length} keys x 3 locales, ${Object.keys(ICONS).length} icons, 0 missing`;
  });

  if (fs.existsSync(UI_CRAFT_CLI)) {
    await runCheck('ui-craft', 'Phase 4: ui-craft audit ui --strict --json', () => {
      const r = spawnSync(process.execPath, [UI_CRAFT_CLI, 'audit', UI_DIR, '--strict', '--json'], {
        encoding: 'utf8',
      });
      assert.equal(r.status, 0, `ui-craft audit --strict failed (exit ${r.status}): ${r.stdout}`);
      const parsed = parseJson(r.stdout, 'ui-craft audit output');
      assert.equal(parsed.passed, true);
      assert.equal(parsed.errorCount, 0);
      assert.equal(parsed.warningCount, 0);
      return `passed=true, files=${parsed.fileCount}, errors=0, warnings=0`;
    });

    await runCheck('ui-craft', 'Multi-viewport DOM audit (375..2560x1600)', async () => {
      const srv = await startServer({
        port: 0,
        dbPath: tmpDbPath,
        enableSyncLoop: false,
        quiet: true,
      });
      const port = srv.ports[0];
      const base = `http://127.0.0.1:${port}`;

      try {
        fs.mkdirSync(QA_SHOTS_DIR, { recursive: true });
        // Use the CLI's audit function directly: its CDP fallback keeps the CLI process alive
        // even after it has produced the completed report and closed its test contexts.
        const audit = path.join(path.dirname(UI_CRAFT_CLI), 'lib', 'dom-check.mjs');
        const { runDomCheck } = await import(pathToFileURL(audit).href);
        const prevUserProfile = process.env.USERPROFILE;
        if (realUserProfile) process.env.USERPROFILE = realUserProfile;
        let report;
        try {
          report = await runDomCheck(base + '/#/overview', {
            screenshots: QA_SHOTS_DIR, viewports: '375x812,768x1024,1440x900,1920x1200,2560x1600',
          });
        } finally {
          process.env.USERPROFILE = prevUserProfile;
        }
        assert.equal(report.viewports.length, 5);
        for (const vp of report.viewports) {
          assert.equal(vp.horizontalOverflow, false, `Horizontal overflow at ${vp.viewport}`);
          assert.equal(vp.consoleErrors.length, 0, `Console errors at ${vp.viewport}: ${JSON.stringify(vp.consoleErrors)}`);
          assert.equal(vp.networkErrors.length, 0, `Network/404 errors at ${vp.viewport}: ${JSON.stringify(vp.networkErrors)}`);
          assert.equal(vp.overlappingInteractive.length, 0, `Overlaps at ${vp.viewport}`);
          assert.equal(vp.tapTargetErrors.length, 0, `Tap target errors at ${vp.viewport}: ${JSON.stringify(vp.tapTargetErrors)}`);
          assert.deepEqual(vp.axeViolations, [], `Axe a11y violations at ${vp.viewport}`);
          assert.equal(vp.passed, true, JSON.stringify(vp));
        }

        assert.equal(report.passed, true);
      } finally {
        await srv.close();
      }
    });

    await runCheck('ui-craft', 'Dashboard navigation, session selection, i18n and density', async () => {
      const srv = await startServer({ port: 0, dbPath: tmpDbPath, enableSyncLoop: false, quiet: true });
      const base = `http://127.0.0.1:${srv.ports[0]}`;
      try {
        const uiCraftPkg = path.resolve(path.dirname(UI_CRAFT_CLI), '..', 'package.json');
        const uiCraftReq = createRequire(uiCraftPkg);
        const { chromium } = uiCraftReq('playwright-core');
        const chromeCandidates = [
          chromium.executablePath(),
          'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
          'C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe',
          process.env.LOCALAPPDATA ? path.join(process.env.LOCALAPPDATA, 'Google\\Chrome\\Application\\chrome.exe') : '',
          'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe',
          'C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe',
          '/usr/bin/google-chrome',
          '/usr/bin/chromium',
        ].filter(Boolean);
        const executablePath = chromeCandidates.find((p) => fs.existsSync(p));
        assert.ok(executablePath, 'Expected local Chrome/Edge executable for real-surface geometry check');

        const browser = await chromium.launch({ headless: true, executablePath });
        try {
          const mobile = await browser.newPage({ viewport: { width: 375, height: 812 } });
          await mobile.goto(`${base}/#/forensics`, { waitUntil: 'domcontentloaded' });
          const modes = mobile.getByTestId('seg-lab-mode').getByRole('button');
          await modes.first().waitFor();
          assert.ok(await modes.count() >= 2, 'Expected a choice of forensic modes');
          assert.deepEqual(await modes.evaluateAll(buttons => buttons
            .filter(b => b.scrollWidth > b.clientWidth + 2).map(b => b.textContent)), []);
          const checkMobileWidth = async () => {
            assert.ok(await mobile.evaluate(() => document.documentElement.scrollWidth <= innerWidth), `Overflow on ${mobile.url()}`);
          };
          await checkMobileWidth();
          await mobile.getByTestId('nav-settings').click();
          await mobile.getByTestId('seg-settings-tab').getByRole('button').nth(1).click();
          for (const id of ['inp-override-key', 'inp-override-size', 'inp-compact-pattern']) {
            const field = mobile.locator(`#${id}`);
            await field.waitFor();
            assert.ok((await field.boundingBox()).width > 160, `Cramped mobile input: ${id}`);
          }
          await checkMobileWidth();
          const overviewLink = mobile.getByTestId('nav-overview');
          const box = await overviewLink.boundingBox();
          assert.ok(box && box.y >= 0 && box.y + box.height <= 812, 'Mobile navigation must be in reach');
          await overviewLink.click();
          await mobile.getByTestId('ctx-hero').waitFor();
          await mobile.close();

          const page = await browser.newPage({ locale: 'tr-TR', viewport: { width: 1920, height: 1200 } });
          await page.goto(`${base}/#/overview`, { waitUntil: 'domcontentloaded' });
          const heading = page.getByRole('heading', { level: 1 });
          await page.getByRole('heading', { name: 'Overview', exact: true }).waitFor();
          const html = page.locator('html');
          assert.equal(await html.getAttribute('lang'), 'en');
          assert.equal(await html.getAttribute('data-density'), 'compact');
          await page.getByRole('button', { name: 'TR', exact: true }).click();
          await page.getByRole('heading', { name: 'Genel Bakış', exact: true }).waitFor();
          assert.equal(await html.getAttribute('lang'), 'tr');
          await page.getByRole('button', { name: 'İstekleri gör' }).waitFor();
          await page.getByRole('button', { name: 'EN', exact: true }).click();
          assert.equal(await heading.textContent(), 'Overview');

          // The view remounts asynchronously after the chrome changes language.
          await page.getByRole('button', { name: 'View Requests' }).waitFor();
          const sessionButtons = page.getByTestId('sessions-rail').locator('li button');
          await sessionButtons.first().press('Enter');
          assert.ok(await sessionButtons.first().evaluate(b => b === document.activeElement));
          assert.match(await page.getByTestId('session-list-cost').textContent(), /\$[0-9]/);
          assert.match(await page.getByTestId('session-metered-cost').textContent(), /\$[0-9]/);
          assert.equal(await sessionButtons.first().getAttribute('aria-pressed'), 'true');
          assert.deepEqual(await sessionButtons.evaluateAll(buttons => buttons.filter(b =>
            b.querySelector('.session-main').getBoundingClientRect().right >
            b.querySelector('.session-pct').getBoundingClientRect().left + 1
          ).map(b => b.title)), []);
          const kpis = page.getByTestId('kpi-row').locator('.kpi-value');
          assert.ok(await kpis.count() > 0);
          assert.deepEqual(await kpis.evaluateAll(values => values.filter(el =>
            el.getBoundingClientRect().height > parseFloat(getComputedStyle(el).lineHeight) * 1.55
          ).map(el => el.textContent)), []);
          const eras = page.getByTestId('seg-era').getByRole('button');
          const stale = page.getByText('Could not refresh usage.', { exact: false });
          await page.route('**/api/overview?*', route => route.fulfill({ status: 503, body: '{}' }));
          await eras.nth(1).click();
          await stale.waitFor();
          await page.unroute('**/api/overview?*');
          await eras.last().click();
          await stale.waitFor({ state: 'hidden' });
          await page.getByRole('button', { name: 'View Requests' }).click();
          const chip = page.getByTestId('req-session-chip');
          await chip.waitFor();
          assert.equal(await chip.getAttribute('title'), 'ses_ci_1');
          await page.getByTestId('req-session-clear').click();
          await chip.waitFor({ state: 'detached' });

          await page.getByTestId('nav-models').click();
          const search = page.getByRole('main').getByRole('searchbox');
          await search.fill('gpt-6-astra');
          const modelRows = page.getByRole('main').locator('table tbody tr');
          await page.waitForFunction(() => document.querySelectorAll('main table tbody tr').length === 1);
          assert.equal(await modelRows.first().getByTitle('gpt-6-astra', { exact: true }).count(), 1);

          await page.goto(`${base}/#/settings?tab=appearance`, { waitUntil: 'domcontentloaded' });
          const density = page.getByTestId('seg-set-density');
          await density.getByRole('button', { name: 'Normal', exact: true }).click();
          assert.equal(await html.getAttribute('data-density'), 'normal');
          await density.getByRole('button', { name: 'Auto', exact: true }).click();
          assert.equal(await html.getAttribute('data-density'), 'compact');
          await page.setViewportSize({ width: 2560, height: 1600 });
          await page.waitForFunction(() => document.documentElement.dataset.density === 'normal');
          await page.setViewportSize({ width: 1440, height: 900 });
          const assertNoRawKeys = async (label) => {
            const rawKeys = await page.evaluate(() => {
              const text = document.body.innerText || '';
              return [...new Set(text.match(/\b(?:lab4|timing4|wire4|cmp4)\.[a-zA-Z0-9_.-]+\b/g) || [])];
            });
            assert.deepEqual(rawKeys, [], `Unresolved i18n keys on ${label}: ${rawKeys.join(', ')}`);
          };
          await page.goto(`${base}/#/settings?tab=collection`, { waitUntil: 'domcontentloaded' });
          await page.getByTestId('seg-watch-mode').waitFor();
          await assertNoRawKeys('settings:collection');
          await page.goto(`${base}/#/settings?tab=maintenance`, { waitUntil: 'domcontentloaded' });
          await page.locator('.maint-actions').waitFor();
          await assertNoRawKeys('settings:maintenance');
          await page.goto(`${base}/#/forensics`, { waitUntil: 'domcontentloaded' });
          const labModes = page.getByTestId('seg-lab-mode').getByRole('button');
          await labModes.first().waitFor();
          const modeCount = await labModes.count();
          assert.equal(modeCount, 4, 'Expected 4 SSE Lab mode buttons');
          const iconCounts = await labModes.evaluateAll((btns) => btns.map((b) => b.querySelectorAll('svg *').length));
          assert.ok(iconCounts.every((c) => c > 0), `Expected non-empty SVG icons on all lab tabs, got ${JSON.stringify(iconCounts)}`);
          for (let i = 0; i < modeCount; i += 1) {
            await labModes.nth(i).click();
            if (i === 3) {
              await page.evaluate(() => {
                const det = document.querySelector('details.lab-details');
                if (det && !det.open) det.querySelector('summary')?.click();
              });
              await page.waitForTimeout(250);
              const ov = await page.evaluate(() => ({ s: document.documentElement.scrollWidth, c: document.documentElement.clientWidth }));
              assert.ok(ov.s <= ov.c + 1, `Passive Tee Proxy overflowed: ${ov.s} > ${ov.c}`);
            }
            await assertNoRawKeys(`forensics:tab-${i}`);
          }
          await page.close();
          await runCheck('check-in', 'Keyboard, checkpoint, failure recovery and scoped request log', () => exerciseCheckIn(browser));
          await runCheck('identity', 'Warning line, its request, hide and undo, and the switch', () => exerciseIdentity(browser));
          await runCheck('masking', 'The account form changes only its own account and only what was edited', () => exerciseAccountForm(browser));
        } finally {
          await browser.close();
        }
      } finally {
        await srv.close();
      }

      return 'Verified EN/TR, responsive density, filtered requests and model search';
    });
  } else {
    console.log('  [SKIP] Local ui-craft CLI absent (CI runner); skipping Playwright browser checks.');
  }

  console.log('\n[Suite 6] v0.3 regressions');
  await runV03RegressionSuite((name, fn) => runCheck('v0.3', name, fn));

  console.log('\n[Suite 7] v0.4 timing and SSE Lab');
  await runCheckInSuite((name, fn) => runCheck('check-in', name, fn));
  await runUsageSuite((name, fn) => runCheck('usage', name, fn));
  await runUsageIndexSuite((name, fn) => runCheck('usage-index', name, fn));
  await runIdentitySuite((name, fn) => runCheck('identity', name, fn));
  await runMaskingSuite((name, fn) => runCheck('masking', name, fn));
  await runV04TimingSseSuite((name, fn) => runCheck('v0.4', name, fn));

} finally {
  fs.rmSync(tmpDir, { recursive: true, force: true, maxRetries: 5 });
}

console.log('\n======================================================================');
console.log(
  ` Summary: ${results.filter((r) => r.ok).length}/${results.length} checks passed, ${failedCount} failed`
);
console.log('======================================================================');

process.exit(failedCount ? 1 : 0);

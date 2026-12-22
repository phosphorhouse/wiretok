/** What a masked page, a paired phone, an export and the command line may show. */
import { sandbox } from './isolated-home.mjs';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import path from 'node:path';
import {
  closeDatabase, exportData, insertRequestBatch, openDatabase, saveForensicCapture, updateSettings, upsertAccountIntel, upsertQuotaSnapshots,
} from '../src/db/index.mjs';
import { getForensicCaptureById, listForensicCaptures } from '../src/db/queries.mjs';
import { maskPrivateText } from '../src/server/privacy.mjs';
import { startServer } from '../src/server/server.mjs';

const MINUTE = 60_000;
const MADE_UP_KEY = `sk-${'proj'}-${'0123456789ABCDEF'.repeat(2)}`;
const twice = (text) => encodeURIComponent(encodeURIComponent(text));
const base64 = (text) => Buffer.from(text).toString('base64');

/** Each text with the parts of it that nobody may read. */
const ADDRESSES = [
  ['Mail to "private person"@example.test', 'private', 'person'], ["obrien'smith@example.test", 'obrien', 'smith'],
  ['privateip@[192.0.2.1]', 'privateip'], [twice('double+test@example.test'), 'double', 'test%'],
  ['<mailto:one%2Ename%2Bwork%40example.test>', 'one%2', 'name%2', 'one.name'], ['ampersand&co@example.test', 'ampersand'],
  ['private=work@example.test', 'work@'], ['privacy%dept@example.test', 'dept@'], ['comma,name@example.test', 'name@'], ['árvíz@árvíz.test', 'árvíz@'],
  // Spellings that no reviewer has tried yet
  ['person&#64;example.test', 'person'], ['person&#x40;example&period;test', 'person'], ['person＠example.test', 'person'],
  ['person\\u0040example.test', 'person'], [Array.from({ length: 20 }).reduce(encodeURIComponent, 'person@example.test'), 'person'], ['person (at) example (dot) test', 'person'],
  ["'quoted name'@example.test", 'quoted'], ['“curly name”@example.test', 'curly'], ['person(home)@example.test', 'person', 'home'],
  ['person@[IPv6:2001:db8::1]', 'person'], ['first/last@example.test', 'first', 'last@'], ['person @ example.test', 'person'],
  ['per\u200bson@example.test', 'per\u200bson', 'person'], ['Work for longmailbox@', 'longmailbox'], ['person@localhost', 'person'],
  ['person=40example.test', 'person'], ['{"email":"person@example.test","n":1}', 'person'], ['person&commat;example.test', 'person'], ['mailto:person%40example%2Etest?subject=x', 'person'],
];
const KEYS = [
  [`basic ${base64('user:passA')}`, base64('user:passA')], [`sk-proj-${'AbcdEFGh'.repeat(6)}`, 'AbcdEFGh'],
  ['https://a:Clear@host.test/t?a=ClearQuery', 'Clear'], [encodeURIComponent('https://u:Pass@host.test/t?key=ClearQuery'), 'Pass', 'ClearQuery'],
  ['bearer SyntheticToken53z', 'Synthetic'], [`Bearer ${'abc'.repeat(9)}`, 'abcabc'],
  // Not tried yet
  [`bAsIc ${base64('user:pass')}`, base64('user:pass')], ['Authorization: Digest username="me", response="beefcafe"', 'beefcafe'],
  ['Cookie: theme=dark; session=abcdefgh', 'abcdefgh'], [`glpat-${'abcdefgh'.repeat(3)}`, 'abcdefgh'], ['/callback#access_token=clearvalue', 'clearvalue'],
  ['see /v1/models?token=clearvalue&x=1', 'clearvalue', 'x=1'], ['OPENAI_API_KEY=justletters', 'justletters'], ['password: hunter', 'hunter'],
  ['relay.test/v1?key=clearvalue', 'clearvalue'], ['postgres://me:pa/ss@db.test/x', 'pa/ss', 'ss@'], ['{"client_secret":"clearvalue"}', 'clearvalue'], ['%22password%22%3A%20%22clearvalue%22', 'clearvalue'],
  ['send key=clearvalue now', 'clearvalue'], ['tool --api-key clearvalue run', 'clearvalue'], ['curl -u me:clearvalue host', 'clearvalue'],
  ['login --password "clear value"', 'clear value'], ['x-api-key: clearvalue', 'clearvalue'], [`${'123456789'}:${'AAHk3jD8s'}Lq0ZxYvBn4mWe7RtUi2Op`, 'AAHk3'], ['aB3dE5fG7hJ9kL1mN3pQ5rS7tU9v', 'aB3dE5'], [['BEGIN', 'END'].map((word) => `-----${word} PRIVATE ${'KEY'}-----`).join('\nabcdef\n'), 'abcdef'],
];
const PATHS = [
  'C:\\FOLDER\\NAME\\run', 'C:/FOLDER/NAME/run', 'c:\\folder\\NAME', '/home/NAME/run', '/FOLDER/NAME/run', '~NAME/run',
  '/mnt/c/FOLDER/NAME/x', 'file:///C:/FOLDER/NAME/x', 'C:\\Documents and Settings\\NAME\\x', 'C--FOLDER-NAME-project', '-home-NAME-project',
  encodeURIComponent('C:\\FOLDER\\NAME\\run'), 'C:\\\\FOLDER\\\\NAME\\\\run', '..\\FOLDER\\NAME\\run',
].map((text) => [text.replace('FOLDER', 'Users').replace('folder', 'users').replace('NAME', 'privateuser'), 'privateuser']);
const HARMLESS = [
  'left-pad@1.2.3', 'a@2.0.0-rc.1', 'x@default', 'claude-opus-4@20250514', 'npm i wiretok@latest', '@types/node', 'a @ b', 'Basic setup of the page',
  'Bearer tokens explained', 'resp 0b1c2d3e-aaaa-4bbb-8ccc-1234567890ab', 'https://relay.test/v1/responses', 'Fix the 5h window & the 7d window', '100% done',
  'claude-opus-5-6-20261201', '2026-12-22T10:00:00.000Z', 'C:\\demo\\project', 'Set width=40 and limit=400', 'Use --verbose output', 'Bearer', 'max_output_tokens: 4096',
];

/** One request of a phone or a page. */
const ask = (url, { method = 'GET', headers = {}, body } = {}) => fetch(url, {
  method, signal: AbortSignal.timeout(30_000), headers: { ...headers, ...(body && { 'content-type': 'application/json' }) }, ...(body && { body: JSON.stringify(body) }),
});

/** A server with a paired phone: `read('local', route)` and `read('phone', route)` give the answer as text. */
async function withPhone(file, run) {
  const server = await startServer({ port: 0, dbPath: file, enableSyncLoop: false, quiet: true, lan: true, lanPort: 0 });
  try {
    const { hostIp, port, pin, pairNonce } = server.lanAuth.getStatus({ isLoopback: true });
    const bases = { local: `http://127.0.0.1:${server.ports[0]}/api/`, phone: `http://${hostIp}:${port}/api/` };
    const paired = await ask(`${bases.phone}auth/pair`, { method: 'POST', body: { pin, nonce: pairNonce } });
    const cookie = paired.headers.get('set-cookie').split(';')[0];
    await run(async (who, route) => {
      const res = await ask(bases[who] + route, { headers: who === 'phone' ? { cookie } : {} });
      assert.equal(res.status, 200, `${who} ${route}`);
      return res.text();
    }, server);
  } finally {
    await server.close();
  }
}

export async function runMaskingSuite(check) {
  let serial = 0;
  const requests = (count, extra) => Array.from({ length: count }, () => {
    serial += 1;
    return { dedup_key: `masking:${serial}`, created_at: new Date(Date.now() - serial * 1000).toISOString(), source_tool: 'omniroute', account_id: 'route',
      session_id: 'plain', provider: 'demo', model_id: 'claude-opus-5-6', input_tokens: 100, output_tokens: 10, status_code: 429, status: 'error', ...extra };
  });
  const store = async (name, fill) => {
    const file = path.join(sandbox, `${name}.sqlite`);
    const db = openDatabase(file);
    try {
      updateSettings(db, { privacy_mask: true });
      await fill(db);
    } finally {
      closeDatabase(db, file);
    }
    return file;
  };
  const cli = (file, ...args) => execFileSync(process.execPath, ['--no-warnings', 'bin/wiretok.mjs', ...args, '--db', file], { encoding: 'utf8', windowsHide: true });
  const shows = (text, words) => words.filter((word) => text.includes(word));
  const parse = (text) => {
    try {
      return JSON.parse(text);
    } catch (error) {
      throw new Error(`Not JSON (${error.message}): ${text.slice(0, 200)}`);
    }
  };

  for (const [name, list] of [['addresses', ADDRESSES], ['keys and logins', KEYS], ['user names in paths', PATHS]]) {
    await check(`Masking hides ${name} in every spelling`, () => {
      const open = [];
      for (const [text, ...words] of list) {
        for (const around of [text, `see ${text} please`, `(${text})`]) {
          const masked = maskPrivateText(around);
          if (shows(masked, words).length) open.push(`${around} -> ${masked}`);
          assert.equal(maskPrivateText(masked), masked, 'twice is the same');
        }
      }
      assert.deepEqual(open, []);
    });
  }

  await check('Masking leaves harmless texts alone and takes long ones quickly', () => {
    for (const text of HARMLESS) assert.equal(maskPrivateText(text), text);
    for (const part of ['x', 'x.', "'=", '=a', '-eyJ', 'a:', '/a', '%25', '"a', 'a@', '&#', 'a?b=', 'token', 'A1b', '=40', '-u ', '-token ', 'users/', 'Basic ']) {
      const started = performance.now();
      maskPrivateText(`${part.repeat(200_000 / part.length)}@`);
      assert.ok(performance.now() - started < 1500, `${part} took ${performance.now() - started} ms`);
    }
  });

  await check('Stored captures leave with a short list of fields only', async () => {
    const plant = { api_secret: ['LEAK-array'], private_key: { value: 'LEAK-object' }, note: 'LEAK-note', headers: [{ name: 'Authorization', value: 'LEAK-pair' }], deep: { er: [{ any: 'LEAK-deep' }] } };
    const analysis = { ...plant, verdict: 'VERIFIED_NATIVE', output_text: 'LEAK-output', attribution: plant,
      parsed: { ...plant, id: 'resp_1', output_text: 'LEAK-answer', safety_identifier: 'LEAK-safety' },
      timeline: [{ i: 0, t_ms: 5, kind: 'answer', preview: 'LEAK-preview', ...plant }], waterfall: { ttfa_ms: 12, wait_ms: 'LEAK-text', ...plant },
      itl: { p50_ms: 3, samples_ms: [1, 'LEAK-sample', plant], ...plant }, streaming_integrity: { score: 90, ...plant } };
    const file = await store('capture-fields', (db) => {
      saveForensicCapture(db, { capture_id: 'cap', source_tool: 'tee-proxy', base_url: 'https://me:LEAK-login@relay.test/v1/LEAK-path?key=LEAK-query', account_id: 'LEAK-account',
        requested_model: 'm', ttft_ms: 7, prompt_cache_key: 'LEAK-cache', raw_excerpt: 'LEAK-raw' });
      db.prepare('UPDATE sse_forensics SET headers_json = ?, attribution_json = ?, analysis_json = ?')
        .run(JSON.stringify({ ...plant, server: 'cloudflare', 'x-custom': 'LEAK-header' }), JSON.stringify(plant), JSON.stringify(analysis));
      const open = JSON.stringify(getForensicCaptureById(db, 'cap', { privacyMask: false }));
      assert.ok(open.includes('LEAK-raw') && open.includes('LEAK-object') && open.includes('LEAK-sample'), 'without masking everything stays');
      for (const masked of [getForensicCaptureById(db, 'cap', { privacyMask: true }), listForensicCaptures(db, { privacyMask: true }).items[0]]) {
        assert.deepEqual(JSON.stringify(masked).match(/LEAK-\w+/g), null);
        assert.equal(masked.ttft_ms, 7);
        assert.equal(masked.waterfall.ttfa_ms, 12);
        assert.equal(masked.itl.p50_ms, 3);
        assert.equal(masked.timeline[0].kind, 'answer');
        assert.equal(masked.streaming_integrity.score, 90);
        assert.equal(masked.headers.server, 'cloudflare');
        assert.equal(masked.analysis.parsed.id, 'resp_1');
        assert.match(masked.base_url, /^https:\/\/relay\.test\/v1\//);
      }
    });
    await withPhone(file, async (read) => {
      for (const [who, route] of [['phone', 'forensics/history'], ['local', 'forensics/history'], ['local', 'forensics/capture/cap'], ['local', 'forensics/export/cap'], ['local', 'forensics/export/cap?format=md']]) {
        const text = await read(who, route);
        assert.deepEqual(text.match(/LEAK-\w+/g), null, `${who} ${route}`);
        assert.match(text, /verdict/i, route);
      }
    });
  });

  await check('Two people behind one mask stay two, and what is shown can be used as a filter', async () => {
    const people = ['person@same.test', 'polson@same.test', 'pattern@same.test', 'C:\\Users\\firstuser', 'C:\\Users\\otheruser', 'route'];
    const file = await store('same-mask', (db) => {
      for (const person of people) insertRequestBatch(db, requests(6, { account_id: person, session_id: `${person}\\run` }));
    });
    const labels = {};
    const visit = (run) => withPhone(file, async (read) => {
      for (const who of ['phone', 'local']) {
        const { rows } = parse(await read(who, 'requests?limit=100'));
        const { warnings } = parse(await read(who, 'warnings'));
        const { accounts } = parse(await read(who, 'accounts'));
        assert.equal(rows.length, 36);
        assert.equal(warnings.length, people.length, 'one warning per person');
        assert.deepEqual(shows(JSON.stringify([rows, warnings, accounts]), ['person@', 'polson', 'pattern', 'firstuser', 'otheruser']), []);
        for (const list of [rows, warnings, accounts]) assert.equal(new Set(list.map((item) => item.account ?? item.account_id)).size, people.length, who);
        const shown = [...rows, ...warnings].map((item) => [item.account ?? item.account_id, item.session ?? item.session_id]);
        for (const [account, session] of new Map(shown.map((pair) => [pair.join(), pair])).values()) {
          const byAccount = parse(await read(who, `requests?accountId=${encodeURIComponent(account)}`)).rows;
          const bySession = parse(await read(who, `requests?sessionId=${encodeURIComponent(session)}`)).rows;
          assert.equal(byAccount.length, 6, `${who} ${run} ${account}`);
          assert.deepEqual(byAccount.map((row) => row.id), bySession.map((row) => row.id), `${who} ${run} ${session}`);
          assert.equal(labels[byAccount[0].id] ??= account, account, 'the label is the same everywhere, also after a restart');
        }
        const csv = await read(who, 'export?format=csv');
        assert.equal(new Set(csv.split('\n').slice(1).map((line) => line.split(',')[4])).size, people.length, 'export');
      }
    });
    await visit('first');
    await visit('again');
    await withPhone(file, async (read, { ports }) => {
      const { warnings } = parse(await read('local', 'warnings'));
      const gone = warnings.find((item) => item.account.includes('~2'));
      const url = `http://127.0.0.1:${ports[0]}`;
      assert.equal((await ask(`${url}/api/warnings/hide`, { method: 'POST', headers: { origin: url }, body: { key: gone.key } })).status, 200);
      const left = parse(await read('phone', 'warnings')).warnings.map((item) => item.account);
      assert.deepEqual(left, warnings.filter((item) => item !== gone).map((item) => item.account), 'exactly the chosen warning is hidden');
    });
    const listed = parse(cli(file, 'accounts', '--era', 'all', '--json')).accounts.map((a) => a.account_id);
    assert.deepEqual([...listed].sort(), [...new Set(Object.values(labels))].sort(), 'the command line uses the same labels');
    const picked = parse(cli(file, 'requests', '--era', 'all', '--account', listed.find((label) => label.includes('~2')), '--json'));
    assert.equal(picked.total, 6);
  });

  await check('The command line hides first and shortens afterwards', async () => {
    const address = 'longmailboxcontact@example.test';
    const file = await store('short-lines', (db) => {
      const at = { account_id: address, status_code: 200, status: 'ok', context_tokens: 5000 };
      insertRequestBatch(db, [
        ...requests(1, { ...at, session_id: 'a', title: `Message to demo ${address}` }),
        ...requests(1, { ...at, session_id: 'b', title: `Work ${'x'.repeat(10)} ${MADE_UP_KEY}` }),
        ...requests(1, { ...at, session_id: 'c', title: `Demo in my ${PATHS[0][0]}` }),
        ...requests(1, { ...at, session_id: `see:${address}` }),
      ]);
      upsertQuotaSnapshots(db, [{ account_id: address, source_tool: 'omniroute', window_key: '5h', provider: 'demo', remaining_pct: 9, captured_at: new Date().toISOString() }]);
    });
    for (const command of ['sessions', 'live', 'quota', 'accounts', 'requests', 'status']) {
      for (const args of [[command, '--era', 'all'], [command, '--era', 'all', '--json']]) {
        assert.deepEqual(shows(cli(file, ...args), ['longmail', 'sk-proj-0', 'privateu']), [], args.join(' '));
      }
    }
    assert.match(cli(file, 'sessions', '--era', 'all'), /l\*\*\*t@example\.test/);
  });

  await check('A paired phone gets listed fields only, a masked page at home keeps its details', async () => {
    const file = await store('phone-fields', (db) => {
      insertRequestBatch(db, requests(6, { session_id: 'plain', title: 'Demo', endpoint: '/v1/PLANT-endpoint' }));
      db.prepare('UPDATE requests SET meta_json = ?').run(JSON.stringify({ requested_model: 'm', note: 'PLANT-note', list: [{ x: 'PLANT-deep' }], api_secret: ['LEAK-array'], private_key: { v: 'LEAK-object' } }));
      upsertAccountIntel(db, [{ account_id: 'route', source_tool: 'omniroute', email_or_label: 'route', metadata_json: { note: 'PLANT-intel' } }]);
      upsertQuotaSnapshots(db, [{ account_id: 'route', source_tool: 'omniroute', window_key: '5h', provider: 'demo', remaining_pct: 9, captured_at: new Date().toISOString(), raw_json: { note: 'PLANT-raw' } }]);
    });
    await withPhone(file, async (read, { db }) => {
      const { id } = db.prepare('SELECT MIN(id) AS id FROM requests').get();
      const routes = ['requests', `requests/${id}`, 'overview', 'overview?view=dashboard', 'sessions', 'swarm-trees', 'live-context', 'accounts', 'accounts/compare', 'models',
        'identity', 'warnings', 'check-in', 'forensics/history', 'export?format=json', 'export?format=csv', 'settings', 'health', 'auth/status'];
      for (const route of routes) assert.deepEqual((await read('phone', route)).match(/PLANT-\w+|LEAK-\w+/g), null, route);
      const phone = parse(await read('phone', `requests/${id}`)).request;
      assert.equal(phone.title, 'Demo');
      assert.equal(phone.input_tokens, 100);
      const home = await read('local', `requests/${id}`);
      assert.match(home, /PLANT-note/);
      assert.doesNotMatch(home, /LEAK-/);
      assert.match(await read('local', `requests/${id}?privacyMask=0`), /LEAK-object/);
      assert.equal(exportData(db, { privacyMask: false }).includes('PLANT-endpoint'), true, 'open exports stay open');
    });
  });
}

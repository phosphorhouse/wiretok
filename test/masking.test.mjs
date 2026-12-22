/** What a masked page, a paired phone, an export and the command line may show. */
import { sandbox } from './isolated-home.mjs';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { normalizeModelId } from '../src/contracts.mjs';
import {
  closeDatabase, exportData, insertRequestBatch, listRequests, openDatabase, saveForensicCapture, updateAccount, updateModel, updateSettings, upsertAccountIntel, upsertQuotaSnapshots,
} from '../src/db/index.mjs';
import { getForensicCaptureById, listForensicCaptures } from '../src/db/queries.mjs';
import { maskPrivate, maskPrivateText } from '../src/server/privacy.mjs';
import { startServer } from '../src/server/server.mjs';

const MINUTE = 60_000;
const MADE_UP_KEY = `sk-${'proj'}-${'0123456789ABCDEF'.repeat(2)}`;
const twice = (text) => encodeURIComponent(encodeURIComponent(text));
const base64 = (text) => Buffer.from(text).toString('base64');
const winHome = (...parts) => ['C:', 'Users', ...parts].join('\\');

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
  ['person@[IPv6:2001:db8::1]', 'person'], ['first/last@example.test', 'first', 'last@'], ['person @ example.test', 'person'], ['billing.team  @  example.test', 'billing', 'team'],
  ['"Privacy Demo" @example.test', 'Privacy', 'Demo'], ['given.family (work)@example.test', 'given', 'family'],
  ['per\u200bson@example.test', 'per\u200bson', 'person'], ['Work for longmailbox@', 'longmailbox'], ['person@localhost', 'person'],
  ['person=40example.test', 'person'], ['{"email":"person@example.test","n":1}', 'person'], ['person&commat;example.test', 'person'], ['mailto:person%40example%2Etest?subject=x', 'person'],
];
const KEYS = [
  [`basic ${base64('user:passA')}`, base64('user:passA')], [`sk-proj-${'AbcdEFGh'.repeat(6)}`, 'AbcdEFGh'],
  ['https://a:Clear@host.test/t?a=ClearQuery', 'Clear'], [encodeURIComponent('https://u:Pass@host.test/t?key=ClearQuery'), 'Pass', 'ClearQuery'],
  ['bearer SyntheticToken53z', 'Synthetic'], ['API returned 401 for Bearer qmbjtzxvdpwrc', 'qmbj'], [`Bearer ${'abc'.repeat(9)}`, 'abcabc'],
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

  await check('Masking leaves harmless texts alone', () => {
    for (const text of HARMLESS) assert.equal(maskPrivateText(text), text);
  });

  await check('The time to mask a text grows evenly with its length', () => {
    const parts = [' ', '\t\n', '\\', '\u200b\ud800', 'x', 'x.', '"', "'", '=', "'=", '=a', '-eyJ', 'a:', 'a://', ':', '/', '/a', 'www.', '%25', '"a', 'a@', '@', ' @', '&#', '&a', 'a?b=', '?', 'token', 'token ',
      'token=', 'A1b', '=40', '-u ', '-u=', '--token ', 'users/', 'home\\', '~a', 'Basic ', 'cookie', '-----BEGIN KEY', '(', '( ', '[ at', '(a)', '*', '~1', '1.', '@1.', 'é', '"\\'];
    const slow = [];
    const time = (text) => {
      const started = performance.now();
      maskPrivateText(text);
      return performance.now() - started;
    };
    for (const part of parts) {
      for (const [before, after] of [['', ''], ['Report ', ' end'], ['"', ' x@example.test'], ['a@', '?b=c'], ['Bearer ', ' //@']]) {
        for (const length of [10_000, 50_000, 100_000]) {
          const text = before + part.repeat(length / part.length) + after;
          // The best of three, because another program can take the processor for a moment.
          const taken = time(text) < 100 ? 0 : Math.min(time(`${text} `), time(`${text}  `));
          if (taken >= 100) slow.push(`${JSON.stringify(before + part + after)} ${length}: ${Math.round(taken)} ms`);
          if (taken >= 100) break;
        }
      }
    }
    assert.deepEqual(slow, []);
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

  await check('An edit reaches the account that was shown, or nobody', async () => {
    const [first, literal, later] = ['person@edit.test', 'p***n@edit.test', 'polson@edit.test'];
    const file = await store('edit-label', (db) => {
      insertRequestBatch(db, requests(1, { account_id: 'plain', title: `Meeting with ${later} and stranger@edit.test` }));
      for (const person of [first, literal, later]) insertRequestBatch(db, requests(6, { account_id: person, session_id: `agent:${person}` }));
    });
    await withPhone(file, async (read, { db, ports }) => {
      const url = `http://127.0.0.1:${ports[0]}`;
      const edit = (id, body, query = '') => ask(`${url}/api/accounts/${encodeURIComponent(id)}${query}`, { method: 'PATCH', headers: { origin: url }, body });
      const names = () => Object.fromEntries(db.prepare('SELECT account_id, display_name FROM accounts').all().map((row) => [row.account_id, row.display_name]));
      const { rows } = parse(await read('local', 'requests?limit=100'));
      const label = Object.fromEntries(rows.map((row) => [db.prepare('SELECT account_id FROM requests WHERE id = ?').get(row.id).account_id, row.account_id]));
      assert.equal(new Set(Object.values(label)).size, 4, JSON.stringify(label));
      const cards = parse(await read('local', 'accounts/compare')).accounts;
      assert.equal(new Set(cards.map((card) => card.display_name)).size, 4, 'four accounts have four names on the page');
      const before = names();
      assert.equal((await edit(label[literal], { display_name: 'Second' })).status, 200);
      assert.equal((await edit(label[later], { display_name: 'Third' })).status, 200);
      assert.deepEqual(names(), { ...before, [literal]: 'Second', [later]: 'Third' });
      // The label of the first person is also the real name of the second. Without a word about masking nobody can tell.
      assert.equal((await edit(label[first], { display_name: 'Wrong' })).status, 409);
      assert.equal((await edit(label[first], { display_name: 'First' }, '?privacyMask=1')).status, 200);
      assert.equal((await edit(literal, { display_name: 'Open' }, '?privacyMask=0')).status, 200);
      assert.equal((await edit('p***n~9@edit.test', { display_name: 'Nobody' })).status, 409, 'an unknown label creates no account');
      assert.deepEqual(names(), { ...before, [first]: 'First', [literal]: 'Open', [later]: 'Third' });
      // Saving a form without a change keeps what is stored, also when the page only knows the masked form.
      db.prepare("UPDATE accounts SET display_name = 'other+name@edit.test' WHERE account_id = ?").run(later);
      const shown = parse(await read('local', 'accounts')).accounts.find((item) => item.account_id === label[later]);
      assert.doesNotMatch(shown.display_name, /other/);
      assert.equal((await edit(label[later], { display_name: shown.display_name, plan_type: 'free' })).status, 200);
      assert.equal(names()[later], 'other+name@edit.test');
      assert.equal((await edit(label[later], { display_name: `My ${shown.display_name}` })).status, 409, 'a masked name is not saved as a name');
      const moved = await ask(`${url}/api/retag`, { method: 'POST', headers: { origin: url }, body: { accountId: 'p***n~9@edit.test', era: 'all', from: '1970-01-01T00:00:00Z' } });
      assert.equal(moved.status, 409);
    });
  });

  await check('A title takes no label, and every process gives an account the same one', async () => {
    const file = await store('title-first', (db) => {
      insertRequestBatch(db, requests(1, { account_id: 'plain', title: 'Planning meeting for peter@sequence.test' }));
    });
    await withPhone(file, async (read, { db }) => {
      const titleOnly = parse(await read('local', 'requests')).rows[0].title.split(' ').at(-1);
      assert.doesNotMatch(titleOnly, /peter|~/);
      insertRequestBatch(db, requests(6, { account_id: 'porter@sequence.test', session_id: 'agent:porter@sequence.test', input_tokens: 222 }));
      insertRequestBatch(db, requests(6, { account_id: 'peter@sequence.test', session_id: 'agent:peter@sequence.test', input_tokens: 333 }));
      for (const who of ['local', 'phone']) {
        const { rows } = parse(await read(who, 'requests?limit=100'));
        for (const tokens of [222, 333]) {
          const { account_id: label } = rows.find((row) => row.input_tokens === tokens);
          const filtered = parse(await read(who, `requests?accountId=${encodeURIComponent(label)}`)).rows;
          assert.deepEqual([...new Set(filtered.map((row) => row.input_tokens))], [tokens], `${who} ${label}`);
          const listed = parse(cli(file, 'requests', '--era', 'all', '--account', label, '--json'));
          assert.deepEqual([...new Set(listed.rows.map((row) => row.input_tokens))], [tokens], `command line ${label}`);
        }
        assert.equal(rows.find((row) => row.title).title.split(' ').at(-1), rows.find((row) => row.input_tokens === 333).account_id, 'a known account has one label everywhere');
        assert.equal(parse(await read(who, `requests?accountId=${encodeURIComponent(titleOnly)}`)).total, 0, 'the mask in a title leads to nobody');
      }
    });
  });

  await check('Secrets go whatever type or place they have, counters stay', async () => {
    const strange = `ghp_${'CanaryHiddenFieldTestLoremIpsumDolor'}`;
    const secret = { admin_token: 482073, personal_token: 334455, one_time_token: 783403, accessToken: 761904, pin: 4711, api_key: 815, auth_tokens: [99887], [strange]: 1, deep: { [strange]: { refresh_token: 55443 } } };
    const counters = { input_tokens: 101, token_count: 102, totalTokenCount: 103, max_tokens: 104, tokens: { input: 105 }, time_first_token_ms: 106, input_cost_per_token: 108, cached_token_count: 109, tokens_per_sec: 107 };
    const file = await store('number-secrets', (db) => {
      insertRequestBatch(db, requests(1, {}));
      db.prepare('UPDATE requests SET meta_json = ?').run(JSON.stringify({ ...secret, ...counters }));
    });
    await withPhone(file, async (read) => {
      const { meta } = parse(await read('local', 'requests/1')).request;
      assert.deepEqual({ ...meta, deep: undefined }, { ...counters, deep: undefined, '[REDACTED]': 1 });
      for (const text of [await read('local', 'requests/1'), await read('local', 'export?format=json'), cli(file, 'requests', '--era', 'all', '--json')]) {
        assert.deepEqual(shows(text, ['482073', '334455', '783403', '761904', '4711', '815,', '99887', '55443', 'CanaryHidden']), []);
      }
    });
  });

  await check('A model name made from a private one does not bring it back', async () => {
    const names = [winHome('ModelPrivate', 'models', 'qwen.gguf'), 'https://relay.example.test/model?key=privatequeryfixture', 'someone.private@example.test', winHome('ModelPrivate'), `sk-proj-${'privatekey'.repeat(3)}`];
    for (const model of names) assert.doesNotMatch(normalizeModelId(model), /modelprivate|privatequery|someone|privatekey/, model);
    for (const [model, id] of [['kr/claude-opus-4@20250514', 'claude-opus-420250514'], ['Gemini 4 Neon (High)', 'gemini-4-neon'], ['@cf/meta/llama-3.1-8b', 'llama-3.1-8b'], ['xai-grok-4-fast-reasoning', 'xai-grok-4-fast-reasoning'],
      ['hf-internal-testing-tiny', 'hf-internal-testing-tiny'], ['openrouter/x/y:free', 'yfree'], ['gpt-6-astra-2026-12-01', 'gpt-6-astra-2026-12-01']]) {
      assert.equal(normalizeModelId(model), id);
      assert.equal(normalizeModelId(id), id, 'twice is the same');
      assert.equal(maskPrivate({ model_id: id }).model_id, id, 'an ordinary model stays readable');
    }
    const file = await store('model-names', (db) => { for (const model of names) insertRequestBatch(db, requests(2, { model, model_id: undefined })); });
    const hidden = ['odelPrivate', 'modelprivate', 'privatequery', 'someone', 'privatekey'];
    await withPhone(file, async (read) => {
      for (const who of ['local', 'phone']) {
        for (const route of ['requests', 'sessions', 'models', 'overview', 'warnings', 'export?format=json', 'export?format=csv']) assert.deepEqual(shows(await read(who, route), hidden), [], `${who} ${route}`);
        const { rows } = parse(await read(who, 'requests'));
        for (const { model_id: id } of rows) assert.ok(parse(await read(who, `requests?modelId=${encodeURIComponent(id)}`)).total >= 2, id);
      }
    });
    for (const command of ['requests', 'models', 'live']) assert.deepEqual(shows(cli(file, command, '--era', 'all'), hidden), [], command);
  });

  await check('Only model IDs that an older version made from a private name are repaired', async () => {
    const owner = winHome('OldOwner', 'models', 'qwen.gguf');
    const last = winHome('LastOwner', 'last.gguf');
    const folder = ['C:', 'models', 'atlas', 'weights.gguf'].join('\\');
    // What the version before stored for these names.
    const dated = winHome('DateOwner', 'models', 'qwen-20250514-high');
    const query = 'https://relay.example.test/qwen-20250514-high?region=west';
    // Not private, and the client named the model itself. The old rule makes the same ID from this name by chance.
    const chance = ['qwen', '3-20250514-high'].join('\\');
    // The ingest route applied the rule twice, so this one lost its date as well.
    const madeByOld = { [owner]: 'cusersoldownermodelsqwen.gguf', [last]: 'cuserslastownerlast.gguf', [dated]: 'cusersdateownermodelsqwen', [query]: 'qwen-20250514-highregionwest' };
    const file = await store('old-model-names', (db) => {
      insertRequestBatch(db, [
        ...requests(3, { model: owner, session_id: 'old' }), ...requests(1, { model: 'atlas', session_id: 'normal' }), ...requests(1, { model: folder, model_id: 'atlas', session_id: 'runner' }),
        ...requests(1, { model: 'weights.gguf', session_id: 'other' }), ...requests(1, { model: 'x@y.test', model_id: 'gpt-5', session_id: 'mail' }),
        ...requests(1, {}).flatMap((row) => Array.from({ length: 5001 }, (_, i) => ({ ...row, dedup_key: `filler:${i}`, model: `a-${i}@20250514` }))), ...requests(1, { model: last, session_id: 'last' }), ...requests(1, { model: dated, session_id: 'dated' }), ...requests(1, { model: query, session_id: 'query' }), ...requests(1, { model: chance, model_id: 'qwen3', session_id: 'chance' }),
      ].map((row) => ({ ...row, model_id: row.model_id === 'claude-opus-5-6' ? undefined : row.model_id })));
      for (const [raw, id] of Object.entries(madeByOld)) db.prepare('UPDATE requests SET model_id = ? WHERE model_raw = ?').run(id, raw);
      db.prepare('UPDATE sessions SET primary_model_id = ? WHERE session_id = ?').run(madeByOld[owner], 'old');
      db.prepare('UPDATE sessions SET primary_model_id = ? WHERE session_id = ?').run(madeByOld[last], 'last');
      db.prepare('UPDATE sessions SET primary_model_id = ? WHERE session_id = ?').run(madeByOld[dated], 'dated');
      db.prepare('UPDATE sessions SET primary_model_id = ? WHERE session_id = ?').run(madeByOld[query], 'query');
      for (const [id, price] of [['atlas', 17.25], ['weights.gguf', 9], ['priced-private', 3]]) updateModel(db, id, { input_per_1m: price });
      db.prepare("UPDATE models SET model_id = ? WHERE model_id = 'priced-private'").run(madeByOld[owner]);
      db.exec("DELETE FROM meta WHERE key = 'v05_model_ids'");
    });
    const snapshot = () => {
      const db = openDatabase(file);
      try {
        const pairs = (sql) => Object.fromEntries(db.prepare(sql).all().map((row) => Object.values(row)));
        return {
          requests: pairs("SELECT session_id, model_id FROM requests WHERE session_id != 'plain'"), sessions: pairs("SELECT session_id, primary_model_id FROM sessions WHERE session_id != 'plain'"),
          prices: pairs("SELECT model_id, input_per_1m FROM models WHERE source = 'custom'"), leaks: /oldowner|lastowner|dateowner/i.test(exportData(db, {}, 'csv')),
        };
      } finally {
        closeDatabase(db, file);
      }
    };
    const models = { old: 'qwen.gguf', normal: 'atlas', runner: 'atlas', other: 'weights.gguf', mail: 'gpt-5', last: 'last.gguf', dated: 'qwen', query: 'qwen', chance: 'qwen3' };
    const expected = { requests: models, sessions: models, prices: { atlas: 17.25, 'weights.gguf': 9, [madeByOld[owner]]: 3 }, leaks: false };
    assert.deepEqual(snapshot(), expected);
    assert.deepEqual(snapshot(), expected, 'opening it again changes nothing');
  });

  await check('A shared export holds listed fields only', async () => {
    const note = 'Quarterly contract with SampleCustomer';
    const file = await store('shared-export', (db) => {
      insertRequestBatch(db, [
        ...requests(1, { status: `failed: ${note}` }), ...requests(1, { status: 'ok', provider: note, effort: note, agent_name: note, combo_name: note, endpoint: note, completed_at: note }), ...requests(1, { status: 'error:429' }),
      ].map((row) => ({ ...row, account_id: 'person@share.test' })));
      upsertQuotaSnapshots(db, [{ account_id: 'person@share.test', source_tool: 'omniroute', window_key: '5h', provider: note, remaining_pct: 9, status: note, reset_at: note, captured_at: new Date().toISOString(), raw_json: { note } }]);
      upsertAccountIntel(db, [{ account_id: 'person@share.test', source_tool: 'omniroute', metadata_json: { note } }]);
      updateAccount(db, 'person@share.test', { display_name: note, group_name: note });
    });
    await withPhone(file, async (read) => {
      const local = await read('local', 'export?format=json');
      for (const text of [local, await read('local', 'export?format=csv'), await read('phone', 'export?format=json'), await read('phone', 'export?format=csv'), cli(file, 'export', '--format', 'json'), cli(file, 'export', '--format', 'csv')]) {
        assert.deepEqual(shows(text, ['SampleCustomer', 'Quarterly', 'person@']), []);
      }
      const { byAccount: [account], requests: rows, byModel, bySource, kpis } = parse(local);
      assert.deepEqual(rows.map((row) => row.status).sort(), ['error', 'error:429', 'ok']);
      assert.equal(account.account_id, 'p***n@share.test');
      assert.deepEqual([account.quotas[0].raw_json, account.quotas[0].meta_json, account.metadata_json], [null, null, null]);
      assert.deepEqual([account.quotas[0].remaining_pct, account.quotas[0].window_key, account.quotas[0].status], [9, '5h', 'error']);
      assert.deepEqual([kpis.requests, byModel[0].model_id, bySource[0].source_tool, rows[0].input_tokens], [3, 'claude-opus-5-6', 'omniroute', 100]);
      const open = parse(await read('local', 'export?format=json&privacyMask=0'));
      const names = (value) => [Object.keys(value), ...['byAccount', 'byModel', 'bySource', 'requests'].map((part) => Object.keys(value[part][0]).filter((name) => !['account_id_masked', 'auth_type'].includes(name)))];
      assert.deepEqual(names(parse(local)), names(open), 'the format stays the same');
      assert.equal((await read('local', 'export?format=csv')).split('\n')[0].split(',').length, 39);
    });
  });

  await check('A masked export names the same accounts and sessions as the page', async () => {
    const people = ['person@same.test', 'p***n@same.test'];
    const file = await store('same-names', (db) => insertRequestBatch(db, people.flatMap((account_id, i) => requests(1, { account_id, session_id: `${account_id}-run`, input_tokens: 101 * (i + 1) }))));
    await withPhone(file, async (read) => {
      const names = (rows) => rows.map((row) => [Number(row.input_tokens), row.account_id, row.session_id].join(' ')).sort();
      const page = names(parse(await read('local', 'requests')).rows.filter((row) => row.session_id.includes('-run')));
      assert.equal(new Set(page.map((line) => line.split(' ')[1])).size, 2);
      for (const from of ['local', 'phone']) {
        assert.deepEqual(names(parse(await read(from, 'export?format=json')).requests), page, `JSON ${from}`);
        const [head, ...lines] = (await read(from, 'export?format=csv')).split('\n').map((line) => line.split(','));
        assert.deepEqual(names(lines.map((line) => Object.fromEntries(head.map((name, i) => [name, line[i]])))), page, `CSV ${from}`);
        assert.equal(parse(await read(from, 'export?format=json')).requests[0].meta_json, null);
      }
    });
  });

  await check('What is saved without a change stays as it was, and null means empty', async () => {
    const people = ['person@form.test', 'p***n@form.test'];
    const file = await store('forms', (db) => {
      for (const person of people) {
        insertRequestBatch(db, requests(1, { account_id: person }));
        updateAccount(db, person, { plan_type: 'subscription', monthly_fee_usd: 20, daily_budget_usd: 15, monthly_budget_usd: 120, display_name: 'imaginary+work@form.test', group_name: 'Team' });
      }
      updateSettings(db, { custom_paths: { codex: winHome('FormOwner', 'codex') }, compact_targets: { 'codex:gpt-*': 5000 }, context_window_overrides: { 'ft:alpha@org.test': 4096, ordinary: 8192 }, alerts: { daily_budget_usd: 4 } });
    });
    await withPhone(file, async (read, { db, ports }) => {
      const url = `http://127.0.0.1:${ports[0]}`;
      const send = (route, body) => ask(`${url}/api/${route}`, { method: 'PATCH', headers: { origin: url }, body });
      const accounts = () => db.prepare('SELECT * FROM accounts ORDER BY account_id LIMIT 100').all().map((row) => ({ ...row, updated_at: '' }));
      const settings = () => Object.fromEntries(db.prepare("SELECT key, value FROM meta WHERE key != 'fx_updated_at' AND key NOT LIKE 'usage_index%'").all().map((row) => [row.key, row.value]));
      const before = accounts();
      const saved = settings();
      for (const mask of [0, 1]) {
        for (const card of parse(await read('local', `accounts/compare?privacyMask=${mask}`)).accounts) {
          const { plan_type, display_name, monthly_fee_usd, daily_budget_usd, monthly_budget_usd } = card;
          for (const body of [{ plan_type, display_name, monthly_fee_usd, daily_budget_usd, monthly_budget_usd }, { plan_type }]) {
            assert.equal((await send(`accounts/${encodeURIComponent(card.account_id)}?privacyMask=${mask}`, body)).status, 200);
          }
        }
        assert.deepEqual(accounts(), before, `accounts ${mask}`);
        assert.equal((await send(`settings?privacyMask=${mask}`, parse(await read('local', `settings?privacyMask=${mask}`)))).status, 200);
        assert.deepEqual(settings(), saved, `settings ${mask}`);
      }
      const both = { 'ft:alpha@org.test': 4096, 'ft:annie@org.test': 16384, ordinary: 8192 };
      await send('settings?privacyMask=0', { context_window_overrides: both });
      const shown = parse(await read('local', 'settings')).context_window_overrides;
      assert.equal((await send('settings', { context_window_overrides: { ...shown, ordinary: 1 }, poll_interval_ms: 9000 })).status, 409);
      const now = parse(await read('local', 'settings?privacyMask=0'));
      assert.deepEqual([now.context_window_overrides, now.poll_interval_ms], [both, 6000]);
      // The answer to "masking off" is the first open one. A page keeps it for its next save.
      const opened = parse(await (await send('settings', { privacy_mask: false })).text());
      assert.deepEqual(opened.context_window_overrides, both);
      // The other spelling of a setting goes through the same check.
      const saveShown = async () => (await send('settings?privacyMask=1', { contextWindowOverrides: parse(await read('local', 'settings?privacyMask=1')).context_window_overrides })).status;
      const overrides = async () => parse(await read('local', 'settings?privacyMask=0')).context_window_overrides;
      assert.deepEqual([await saveShown(), await overrides()], [409, both]);
      const single = { 'ft:alpha@org.test': 4096, ordinary: 8192 };
      await send('settings?privacyMask=0', { context_window_overrides: single });
      assert.deepEqual([await saveShown(), await overrides()], [200, single]);
      updateAccount(db, people[0], { display_name: null, daily_budget_usd: null, monthly_fee_usd: null, email_or_label: 'mail' });
      const emptied = accounts().find((row) => row.account_id === people[0]);
      assert.deepEqual([emptied.display_name, emptied.daily_budget_usd, emptied.monthly_fee_usd, emptied.monthly_budget_usd, emptied.group_name, emptied.email_or_label], ['', 0, 0, 120, 'Team', 'mail']);
      for (const plan_type of ['api', 'subscription']) updateAccount(db, people[1], { plan_type });
      assert.equal(accounts().find((row) => row.account_id === people[1]).monthly_fee_usd, 20, 'a change of the plan keeps the fee');
    });
  });

  await check('A stream follows its own switch', async () => {
    const id = '/home/StreamSwitch/agent';
    for (const stored of [true, false]) {
      const file = await store(`stream-switch-${stored}`, () => {});
      await withPhone(file, async (read, { db, ports }) => {
        updateSettings(db, { privacy_mask: stored });
        const url = `http://127.0.0.1:${ports[0]}`;
        const readers = [];
        try {
          for (const query of ['?privacyMask=1', '?privacyMask=0', '']) {
            const res = await ask(`${url}/api/stream${query}`);
            readers.push(res.body.pipeThrough(new TextDecoderStream()).getReader());
          }
          await ask(`${url}/api/accounts/${encodeURIComponent(id)}`, { method: 'PATCH', headers: { origin: url }, body: { plan_type: 'api' } });
          const seen = [];
          for (const reader of readers) {
            let text = '';
            while (!text.includes('account_updated')) text += (await reader.read()).value;
            seen.push([/"privacyMask":(\w+)/.exec(text)[1], text.includes('StreamSwitch')]);
          }
          assert.deepEqual(seen, [['true', false], ['false', true], [String(stored), !stored]]);
        } finally {
          await Promise.all(readers.map((reader) => reader.cancel()));
        }
      });
    }
  });

  await check('The live stream and the plain inspection follow the same rule', async () => {
    const file = await store('stream', () => {});
    await withPhone(file, async (read, { ports }) => {
      const url = `http://127.0.0.1:${ports[0]}`;
      const res = await fetch(`http://127.0.0.1:${ports[0]}/api/stream`, { signal: AbortSignal.timeout(20_000) });
      const reader = res.body.pipeThrough(new TextDecoderStream()).getReader();
      let frames = '';
      try {
        const edits = [['accounts', '/home/StreamAccount/agent', { plan_type: 'api' }], ['models', winHome('StreamModel', 'm.gguf'), { display_name: 'x' }], ['models', 'https://relay.test/m?key=StreamQuery', { display_name: 'y' }]];
        for (const [kind, id, body] of edits) await ask(`${url}/api/${kind}/${encodeURIComponent(id)}`, { method: 'POST', headers: { origin: url }, body });
        while (frames.split('_updated').length <= edits.length) frames += (await reader.read()).value;
      } finally {
        await reader.cancel();
      }
      assert.deepEqual(shows(frames, ['StreamAccount', 'StreamModel', 'StreamQuery']), []);
    });
    const sample = path.join(sandbox, 'answer.json');
    for (const model of [winHome('LocalOwner', 'qwen.gguf'), 'https://relay.test/model?key=CliQuery', '/home/PosixOwner/model.gguf']) {
      fs.writeFileSync(sample, JSON.stringify({ object: 'response', id: 'resp_dummy123456789', status: 'completed', model, output: [], usage: { input_tokens: 10, output_tokens: 4 } }));
      for (const args of [[], ['--json']]) assert.deepEqual(shows(cli(file, 'inspect-sse', sample, '--mode', 'responses', ...args), ['LocalOwner', 'CliQuery', 'PosixOwner']), []);
    }
  });

  await check('A capture is masked before it is shortened', async () => {
    const file = await store('long-capture', (db) => {
      const at = (word) => `${'a'.repeat(582)} user${word}MailboxAccount@demo.test`;
      saveForensicCapture(db, { capture_id: 'cap', source_tool: 'tee-proxy', base_url: 'https://relay.test/v1', requested_model: at('Asked') });
      db.prepare('UPDATE sse_forensics SET headers_json = ?, analysis_json = ?').run(JSON.stringify({ server: at('Server') }), JSON.stringify({ claimedModel: at('Claimed') }));
    });
    await withPhone(file, async (read) => {
      for (const who of ['local', 'phone']) {
        const text = await read(who, 'forensics/history');
        assert.deepEqual(text.match(/user(?:Asked|Server|Claimed)\w*/g), null);
        assert.ok(parse(text).captures[0].headers.server.length <= 600);
      }
    });
  });

  await check('Only a clear "off" opens an answer, and a masked export has no free text', async () => {
    const file = await store('switch', (db) => {
      insertRequestBatch(db, requests(6, { account_id: 'person@switch.test', session_id: 's', title: 'A quite personal title' }));
      db.prepare('UPDATE requests SET meta_json = ?').run(JSON.stringify({ note: 'A quite personal note' }));
    });
    await withPhone(file, async (read) => {
      const routes = ['requests', 'export?format=json', 'export?format=csv', 'accounts', 'warnings', 'overview'];
      const asked = (route, value) => read('local', `${route}${route.includes('?') ? '&' : '?'}privacyMask=${value}`);
      for (const route of routes) {
        for (const value of ['TRUE', 'yes', 'On', '1', '2', 'maybe', '', 'null']) assert.doesNotMatch(await asked(route, value), /person@/, `${route} ${value}`);
        for (const value of ['0', 'FALSE', 'off', 'No']) assert.match(await asked(route, value), /person@/, `${route} ${value}`);
        assert.doesNotMatch(await read('phone', `${route}${route.includes('?') ? '&' : '?'}privacyMask=0`), /person@/, route);
      }
      assert.doesNotMatch(await asked('check-in', 'yes'), /person@/);
      for (const who of ['local', 'phone']) {
        assert.match(await read(who, 'requests'), /quite personal title/, 'the page still shows titles');
        const { requests: exported } = parse(await read(who, 'export?format=json'));
        assert.deepEqual(exported.map((row) => row.title), Array(6).fill(''));
        const csv = await read(who, 'export?format=csv');
        assert.match(csv.split('\n')[0], /,title$/);
        assert.doesNotMatch(csv + JSON.stringify(exported), /quite personal/);
      }
      assert.match(await asked('export?format=csv', '0'), /quite personal title/);
    });
    for (const format of ['csv', 'json']) assert.doesNotMatch(cli(file, 'export', '--format', format), /quite personal/);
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

/** The account form of the page: it belongs to the account it was opened for, and sends only what was changed. */
export async function exerciseAccountForm(browser) {
  const srv = await startServer({ port: 0, dbPath: path.join(sandbox, 'form-browser.sqlite'), enableSyncLoop: false, quiet: true });
  const context = await browser.newContext({ viewport: { width: 1300, height: 900 }, reducedMotion: 'reduce', serviceWorkers: 'block' });
  context.setDefaultTimeout(8000);
  try {
    const [first, second] = ['person@form.test', 'p***n@form.test'];
    for (const account of [first, second]) {
      insertRequestBatch(srv.db, [{ dedup_key: account, created_at: new Date().toISOString(), source_tool: 'omniroute', account_id: account, session_id: account, model_id: 'gpt-6-astra', input_tokens: 10, output_tokens: 5 }]);
    }
    updateAccount(srv.db, first, { plan_type: 'subscription', monthly_fee_usd: 20, daily_budget_usd: 15, monthly_budget_usd: 120, display_name: 'other+name@form.test' });
    const stored = () => Object.fromEntries(srv.db.prepare('SELECT * FROM accounts LIMIT 100').all().map((row) => [row.account_id, { ...row, updated_at: '' }]));
    const before = stored();
    const base = `http://127.0.0.1:${srv.ports[0]}/#`;
    const page = await context.newPage();
    await page.goto(`${base}/accounts`);
    const open = async (label) => {
      await page.locator(`[data-account="${label}"] .acct-head button`).first().click();
      return page.getByRole('dialog');
    };
    const save = async (dialog) => {
      await dialog.locator('.btn-primary').click();
      await dialog.waitFor({ state: 'hidden' });
    };
    const other = await context.newPage();
    await other.goto(`${base}/overview`);
    const privacy = async (on) => {
      await other.locator('#btn-privacy').click();
      await page.locator(`#btn-privacy[aria-pressed="${on}"]`).waitFor();
    };
    const label = 'p***n@form.test'; // of the first account while masking is on, and the real name of the second
    let dialog = await open(label);
    assert.deepEqual(await dialog.locator('input').evaluateAll((inputs) => inputs.map((input) => input.value).slice(-3)), ['20', '15', '120']);
    await save(dialog);
    assert.deepEqual(stored(), before, 'saved without a change');
    dialog = await open(label);
    await dialog.locator('input[type=text]').fill('Renamed');
    await privacy(false);
    await save(dialog);
    assert.deepEqual(stored(), { ...before, [first]: { ...before[first], display_name: 'Renamed' } }, 'a switch in another tab does not change the account');
    await page.locator(`[data-account="${first}"]`).waitFor();
    dialog = await open(first);
    await save(dialog);
    dialog = await open(first);
    await dialog.locator('input[type=text]').fill('');
    await dialog.locator('input[type=number]').nth(1).fill('');
    await save(dialog);
    assert.deepEqual(stored(), { ...before, [first]: { ...before[first], display_name: '', daily_budget_usd: 0 } });
  } finally {
    await context.close();
    await srv.close();
  }
}

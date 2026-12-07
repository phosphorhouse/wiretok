/* Model checks and paired endpoint measurements share the same test catalog. */
import { el } from '../dom.js';
import { api, get, post } from '../api.js';
import { t } from '../store.js';
import { badge, button, card, iconButton, segmented } from '../ui.js';
import { modal, toast } from '../toasts.js';
import { fmtInt, fmtMs, fmtSpeed } from '../format.js';
import { phaseWaterfall } from '../charts.js';
import { integrityBadge } from './forensics-wire.js';

const modes = ['contains', 'exact', 'regex', 'json_keys', 'not_contains', 'cache_repeat', 'stream_integrity', 'tool_call'];
const tones = { pass: 'accent', fail: 'coral', warn: 'amber', error: 'coral' };
const tr = (key, vars) => t('cmp4.' + key, vars);
const field = (name, control) => el('label', { class: 'field' }, el('span', null, name), control);
const option = (value, text) => el('option', { value }, text);
const column = (...items) => el('div', { class: 'span-6 stack' }, items);
const display = (val) => typeof val === 'object' && val !== null ? JSON.stringify(val, null, 2) : String(val ?? '--');
const output = (title, value) => el('section', { class: 'preview-box' }, el('h4', { class: 'fs-sm' }, title),
  el('pre', { class: 'cmp4-output mono' }, display(value)));

// Match only glob * and ?. Never execute a user-supplied regular expression in the UI.
function matchesModel(glob, model) {
  const pattern = (glob || '*').toLowerCase();
  const text = (model || '').toLowerCase();
  let at = 0, pos = 0, star = -1, retry = 0;
  while (pos < text.length) {
    if (pattern[at] === '*') { star = at++; retry = pos; }
    else if (pattern[at] === '?' || pattern[at] === text[pos]) { at++; pos++; }
    else if (star >= 0) { at = star + 1; pos = ++retry; }
    else return false;
  }
  while (pattern[at] === '*') at++;
  return at === pattern.length;
}

function reportError(err) {
  return t('error.generic', { e: err.message });
}

function testEditor(onSave) {
  const inputs = {};
  const entry = (key, tag, props) => {
    inputs[key] = el(tag, { class: 'input', ...props });
    return field(tr(key), inputs[key]);
  };
  const mode = el('select', { class: 'select' }, modes.map((m) => option(m, tr('mode.' + m))));
  const error = el('p', { role: 'alert', class: 't-coral' });
  const submit = el('button', { type: 'submit', class: 'btn btn-primary' }, t('action.save'));
  const form = el('form', { class: 'stack' },
    entry('name', 'input', { required: true }),
    el('div', { class: 'grid' }, column(entry('category', 'input', {})), column(entry('model_pattern', 'input', { placeholder: '*' }))),
    entry('prompt', 'textarea', { required: true, rows: 3 }),
    entry('expected', 'textarea', { rows: 2 }),
    el('div', { class: 'grid' }, column(field(tr('match_mode'), mode)),
      column(entry('max_tokens', 'input', { type: 'number', min: 1, step: 1, value: 256, required: true }))),
    error, el('div', { class: 'row' }, submit));
  let closed = false;
  const layer = modal({ title: tr('add'), body: form, onClose: () => { closed = true; } });
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    if (submit.disabled) return;
    submit.disabled = true;
    error.textContent = '';
    const values = Object.fromEntries(Object.entries(inputs).map(([key, node]) => [key, node.value.trim()]));
    try {
      await post('/api/forensics/tests', { ...values, model_pattern: values.model_pattern || '*', match_mode: mode.value, max_tokens: Number(values.max_tokens) });
      if (!closed) layer.close();
      await onSave();
    } catch (err) {
      if (!closed) error.textContent = reportError(err);
    } finally {
      submit.disabled = false;
    }
  });
  return { close: () => { if (!closed) layer.close(); } };
}

function resultCard(result, inspectWire) {
  const status = Object.hasOwn(tones, result.status) ? result.status : 'error';
  const metrics = [
    badge('TTFT ' + fmtMs(result.ttft_ms)), badge(fmtSpeed(result.tok_per_sec)),
  ];
  if (result.cache_delta?.cache_read_tokens != null) {
    const delta = Number(result.cache_delta.cache_read_tokens);
    metrics.push(badge(tr('cacheDelta', { n: (delta > 0 ? '+' : '') + fmtInt(delta) }), delta > 0 ? 'accent' : ''));
  }
  if (result.streaming_integrity) metrics.push(integrityBadge(result.streaming_integrity));
  return el('article', { class: 'cmp4-result stack', 'data-status': status },
    el('div', { class: 'row' }, badge(tr(status), tones[status]), el('h3', { class: 'fs-sm' }, result.name)),
    el('div', { class: 'grid' }, column(output(tr('expected'), result.expected)), column(output(tr('actual'), result.actual))),
    result.reason ? el('p', { class: 't-2 fs-sm' }, result.reason) : null,
    el('div', { class: 'row' }, metrics, button(tr('inspect'), { iconName: 'scan-line', size: 'sm', onClick: () => inspectWire(result) })));
}

const verdictOrder = ['SUSPECTED_SPOOF', 'TRANSLATED_PROXY', 'LIKELY_NATIVE', 'VERIFIED_NATIVE'];
const verdictKeys = ['spoof', 'translated', 'likely', 'verified'];
function duelTable(receipt) {
  const { left, right, winners } = receipt;
  const ms = (v) => v === 0 ? '0 ms' : fmtMs(v);
  const signature = (v) => t(v ? 'lab.sigShortYes' : 'lab.sigShortNo');
  const verdict = (v) => t('lab.verdict.' + (verdictKeys[verdictOrder.indexOf(v)] || 'unverified'));
  const scored = (a, b, lower) => a == null || b == null || a === b ? null : ((a < b) === lower ? 'left' : 'right');
  const good = left.ok_runs > 0 && right.ok_runs > 0;
  const rank = (v) => verdictOrder.includes(v) ? verdictOrder.indexOf(v) : null;
  const metrics = [
    ['TTFT p50', 'p50_ttft_ms', ms, winners?.ttft_ms],
    ['TTFA p50', 'p50_ttfa_ms', ms, winners?.ttfa_ms],
    ['TPOT', 'p50_tpot_ms', ms, scored(left.p50_tpot_ms, right.p50_tpot_ms, true)],
    ['tok/s p50', 'p50_tok_per_sec', fmtSpeed, winners?.tok_per_sec],
    ['ITL p50', 'p50_itl_ms', ms, winners?.itl_p50_ms],
    ['ITL p95', 'p95_itl_ms', ms, scored(left.p95_itl_ms, right.p95_itl_ms, true)],
    [tr('integrity'), 'streaming_integrity', integrityBadge, winners?.streaming_score],
    [t('lab.col.signature'), 'has_signature', signature, scored(left.has_signature, right.has_signature, false)],
    [tr('score'), 'avg_authenticity_score', fmtInt, winners?.authenticity_score],
    [t('lab.col.verdict'), 'verdict', verdict, scored(rank(left.verdict), rank(right.verdict), false)],
  ];
  return el('div', { class: 'table-wrap' }, el('table', { class: 'tbl' },
    el('thead', null, el('tr', null, [tr('metric'), tr('left'), tr('right')].map((v) => el('th', { scope: 'col' }, v)))),
    el('tbody', null, metrics.map(([label, key, format, winner]) => el('tr', null,
      el('th', { scope: 'row' }, label), ['left', 'right'].map((side) => {
        const data = receipt[side], value = data[key];
        return el('td', null, el('div', { class: 'row' }, data.ok_runs > 0 && value != null ? format(value) : '--',
          good && side === winner ? badge(tr('winner'), 'accent') : null));
      }))))));
}

function duelResults(receipt) {
  return el('div', { class: 'stack' },
    el('h3', { class: 'fs-sm' }, receipt.prompt_label, ' · ', tr('runs'), ': ', fmtInt(receipt.runs)),
    duelTable(receipt),
    el('div', { class: 'grid' }, ['left', 'right'].map((side) => {
      const item = receipt[side];
      return column(el('h4', { class: 'fs-sm' }, tr(side), ' · ', item.model),
        el('span', { class: 'fs-xs t-3' }, tr('completed', { ok: item.ok_runs, n: receipt.runs })),
        item.error ? el('p', { class: 't-coral fs-sm' }, item.error) : null,
        item.last_waterfall ? phaseWaterfall(item.last_waterfall) : null, output(tr('sample'), item.actual_sample));
    })));
}

export function createComparisons({ getEndpoint, endpointNode, makeEndpointForm, inspectWire, onSaved }) {
  let catalog = [], refreshId = 0, disposed = false, editor, testing = false;
  const selected = new Set();
  const category = el('select', { class: 'select', 'aria-label': tr('category') });
  const list = el('div', { class: 'stack' });
  const results = el('div', { class: 'stack', 'aria-live': 'polite' });
  const run = button(tr('run'), { iconName: 'play', variant: 'primary', onClick: runTests, disabled: true });
  const add = button(tr('add'), { iconName: 'plus', size: 'sm', onClick: () => { editor = testEditor(refresh); } });
  const tests = card({ title: tr('tests'), sub: tr('testsSub'), actions: add,
    body: el('div', { class: 'stack' }, el('div', { class: 'row' }, category), list, el('div', { class: 'row' }, run), results) });
  const left = makeEndpointForm(tr('left')), right = makeEndpointForm(tr('right'));
  const pick = el('select', { class: 'select' }, option('', tr('custom')));
  const prompt = el('textarea', { class: 'input', rows: 3 });
  const promptField = field(tr('prompt'), prompt);
  pick.addEventListener('change', () => { promptField.hidden = Boolean(pick.value); });
  const runs = segmented({ label: tr('runs'), value: '1', options: ['1', '3', '5'].map((value) => ({ label: value, value })) });
  const duelResult = el('div', { class: 'stack', 'aria-live': 'polite' });
  const compare = button(tr('runDuel'), { iconName: 'play', variant: 'primary', onClick: runDuel });
  const duel = card({ title: tr('duel'), sub: tr('duelSub'), body: el('div', { class: 'stack' },
    el('div', { class: 'grid' }, column(left.node), column(right.node)), field(tr('promptSource'), pick), promptField,
    el('div', { class: 'row' }, el('span', { class: 'fs-sm' }, tr('runs')), runs, compare), duelResult) });

  function renderList() {
    const model = getEndpoint().model;
    const filtered = catalog.filter((item) => !category.value || item.category === category.value);
    list.replaceChildren(...filtered.map((item) => {
      const pattern = item.model_pattern || '*';
      const any = pattern === '*';
      const match = model && matchesModel(pattern, model);
      const cb = el('input', { type: 'checkbox', checked: selected.has(item.id), onchange: (e) => {
        if (e.target.checked) selected.add(item.id);
        else selected.delete(item.id);
        run.disabled = testing || !selected.size;
      } });
      return el('div', { class: 'cmp4-test-row' },
        el('label', { class: 'row' }, cb, el('strong', { class: 'fs-sm', title: item.description || item.prompt }, item.name),
          el('span', { class: 'fs-xs t-3' }, item.category),
          badge(any ? tr('anyModel') : model ? tr(match ? 'match' : 'other', { pattern }) : pattern, !any && match ? 'accent' : '')),
        item.builtin ? null : iconButton('trash-2', t('action.remove') + ': ' + item.name, { onClick: async (e) => {
          const btn = e.currentTarget;
          btn.disabled = true;
          try {
            await api('/api/forensics/tests/' + encodeURIComponent(item.id), { method: 'DELETE' });
            await refresh();
          } catch (err) {
            if (!disposed) toast(reportError(err), 'err');
          } finally { btn.disabled = false; }
        } }));
    }));
    if (!filtered.length) list.append(el('p', { class: 'fs-sm t-3' }, t('empty.noData')));
  }
  category.addEventListener('change', renderList);
  endpointNode?.addEventListener('input', renderList);

  async function refresh() {
    if (disposed) return;
    const seq = ++refreshId;
    try {
      const data = await get('/api/forensics/tests');
      if (disposed || seq !== refreshId) return;
      catalog = data.all || [...(data.builtin || []), ...(data.custom || [])];
      for (const id of selected) if (!catalog.some((v) => v.id === id)) selected.delete(id);
      const activeCategory = category.value, testId = pick.value;
      const cats = Array.from(new Set(catalog.map((v) => v.category).filter(Boolean))).sort();
      category.replaceChildren(option('', tr('all')), ...cats.map((name) => option(name, name)));
      category.value = cats.includes(activeCategory) ? activeCategory : '';
      pick.replaceChildren(option('', tr('custom')), ...catalog.map((v) => option(v.id, v.name)));
      pick.value = catalog.some((v) => v.id === testId) ? testId : '';
      promptField.hidden = Boolean(pick.value);
      renderList();
      run.disabled = testing || !selected.size;
    } catch (err) {
      if (!disposed && seq === refreshId) list.replaceChildren(el('p', { role: 'alert' }, reportError(err)),
        button(t('action.retry'), { size: 'sm', onClick: refresh }));
    }
  }
  async function runTests() {
    if (run.disabled) return;
    const endpoint = getEndpoint();
    if (!endpoint.baseUrl || !endpoint.model) { toast(t('lab.probeRequired'), 'warn'); return; }
    testing = run.disabled = true;
    results.textContent = tr('running');
    const ids = [...selected];
    try {
      const receipt = await post('/api/forensics/run-test', { ...endpoint, testIds: ids, save: true },
        { timeoutMs: (ids.length + 1) * 120000 });
      if (disposed) return;
      const { pass, fail, warn, error } = receipt.summary;
      results.replaceChildren(el('div', { class: 'row' },
        badge(tr('summary', { pass, fail, warn })), error > 0 ? badge(tr('errors', { n: error }), 'coral') : null),
        ...receipt.results.map((r) => resultCard(r, inspectWire)));
      onSaved?.();
    } catch (err) {
      if (!disposed) results.textContent = reportError(err);
    } finally { testing = false; run.disabled = !selected.size; }
  }
  async function runDuel() {
    if (compare.disabled) return;
    const a = left.read(), b = right.read();
    if (!a.baseUrl || !a.model || !b.baseUrl || !b.model) { toast(t('lab.probeRequired'), 'warn'); return; }
    if (!pick.value && !prompt.value.trim()) { prompt.focus(); toast(tr('needPrompt'), 'warn'); return; }
    const n = Number(runs.value);
    compare.disabled = true;
    duelResult.textContent = tr('running');
    try {
      const receipt = await post('/api/forensics/duel', { left: a, right: b, runs: n, save: true,
        ...(pick.value ? { testId: pick.value } : { prompt: prompt.value.trim() }) }, { timeoutMs: (n + 1) * 120000 });
      if (disposed) return;
      duelResult.replaceChildren(duelResults(receipt));
      onSaved?.();
    } catch (err) {
      if (!disposed) duelResult.textContent = reportError(err);
    } finally { compare.disabled = false; }
  }
  return { tests, duel, refresh, destroy() {
    disposed = true;
    editor?.close();
    endpointNode?.removeEventListener('input', renderList);
    left.destroy(); right.destroy();
  } };
}

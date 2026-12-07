import { el, safeJson } from '../dom.js';
import { t } from '../store.js';
import { fmtInt } from '../format.js';
import { badge, button } from '../ui.js';
import { toast } from '../toasts.js';
import { phaseWaterfall, itlJitterChart } from '../charts.js';
import { icon } from '../../icons.js';

const integrityLabels = new Map([
  ['REAL_STREAM', ['real', 'accent']],
  ['BURSTY_STREAM', ['bursty', 'amber']],
  ['BUFFERED_FAKE_STREAM', ['buffered', 'coral']],
  ['SINGLE_SHOT', ['single', '']],
]);

export function integrityBadge(integrity) {
  const verdict = typeof integrity === 'string' ? integrity : integrity?.verdict;
  const [label, tone] = integrityLabels.get(verdict) || ['unknown', ''];
  return badge(t('wire4.' + label), tone, { title: integrity?.note });
}

function framesTable(frames) {
  const details = el('details', { class: 'wire-frames' }, el('summary', null,
    t('wire4.frames', { n: fmtInt(frames.length) })));
  if (!frames.length) return details;
  const search = el('input', {
    class: 'input', type: 'search', placeholder: t('wire4.search'), 'aria-label': t('wire4.search'),
  });
  const body = el('tbody');
  const kinds = ['all', 'reasoning', 'answer', 'tool', 'usage', 'keepalive'];
  let selected = 'all';
  const filters = el('div', { class: 'row', role: 'group', 'aria-label': t('wire4.kind') },
    kinds.map((kind) => el('button', {
      type: 'button', class: 'btn btn-sm', 'aria-pressed': String(kind === selected),
      onclick: () => {
        selected = kind;
        Array.from(filters.children).forEach((node, i) => node.setAttribute('aria-pressed', String(kinds[i] === kind)));
        render();
      },
    }, kind === 'all' ? t('era.all') : t('wire4.' + kind))));
  const headings = ['#', '+ms', 'Δms', t('wire4.bytes'), t('wire4.kind'), t('wire4.event'), t('wire4.preview')];
  function render() {
    const needle = search.value.trim().toLowerCase();
    const matches = frames.filter((f) => (selected === 'all' || f.kind === selected) &&
      (!needle || [f.i, f.kind, f.event, f.preview].some((v) => String(v ?? '').toLowerCase().includes(needle))));
    body.replaceChildren(...matches.map((f) => el('tr', null,
      [f.i, f.t_ms, f.dt_ms, f.bytes].map((n) => el('td', { class: 'num' }, Number.isFinite(n) ? fmtInt(n) : '--')),
      el('td', null, f.kind), el('td', { class: 'mono' }, f.event), el('td', { class: 'mono wire-preview' }, f.preview))));
    if (!matches.length) body.append(el('tr', null, el('td', { colspan: 7 }, t('wire4.noMatch'))));
  }
  search.addEventListener('input', render);
  details.addEventListener('toggle', () => {
    if (details.open && !body.firstChild) render();
  });
  details.append(el('div', { class: 'stack mt-8' }, filters, search, el('div', { class: 'table-wrap', tabindex: '0',
    role: 'region', 'aria-label': t('wire4.frames', { n: fmtInt(frames.length) }) },
  el('table', { class: 'tbl' }, el('thead', null, el('tr', null, headings.map((value, i) =>
    el('th', { scope: 'col', class: i < 4 ? 'num' : undefined }, value)))), body))));
  return details;
}

function exportActions(id) {
  const path = '/api/forensics/export/' + encodeURIComponent(id);
  const copy = button(t('wire4.copy'), { size: 'sm', iconName: 'copy', onClick: async () => {
    copy.disabled = true;
    try {
      const res = await fetch(path + '?format=md', { signal: AbortSignal.timeout(15000), redirect: 'error' });
      if (!res.ok) throw new Error(String(res.status));
      const text = await res.text();
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(text);
      } else {
        const input = el('textarea', { value: text, style: { position: 'fixed', opacity: '0' } });
        document.body.appendChild(input);
        try {
          input.select();
          if (!document.execCommand('copy')) throw new Error(t('wire4.copy'));
        } finally {
          input.remove();
          copy.focus();
        }
      }
      toast(t('action.copied'), 'ok');
    } catch (error) {
      toast(t('error.generic', { e: error.message }), 'err');
    } finally {
      copy.disabled = false;
    }
  } });
  return el('div', { class: 'row' }, el('a', {
    class: 'btn btn-sm', href: path + '?format=json&download=1', download: true,
  }, icon('download', { size: 14 }), t('wire4.download')), copy);
}

/** Old captures have evidence but no frame telemetry. Do not reconstruct measurements from text. */
export function wireInspector(payload = {}) {
  const row = payload.capture || {};
  const analysis = payload.analysis || row.analysis || safeJson(row.analysis_json ?? payload.analysis_json, {}) || {};
  const waterfall = payload.waterfall ?? analysis.waterfall ?? row.waterfall;
  const itl = payload.itl ?? analysis.itl ?? row.itl;
  const integrity = payload.streaming_integrity ?? analysis.streaming_integrity ?? row.streaming_integrity;
  const timeline = payload.timeline ?? analysis.timeline ?? row.timeline;
  const id = payload.savedId ?? payload.capture_id ?? row.capture_id ?? analysis.capture_id;
  const node = el('section', { class: 'stack wire-inspector', 'aria-label': t('wire4.inspector') });
  if (integrity) {
    const ratio = integrity.tail_dump_ratio;
    node.append(el('div', { class: 'row' }, el('strong', { class: 'fs-sm' }, t('wire4.integrity')),
      integrityBadge(integrity), el('span', { class: 'mono fs-xs t-2' },
        t('wire4.integrityStats', {
          ratio: Number.isFinite(ratio) ? fmtInt(100 * ratio) + '%' : '--',
          n: Number.isFinite(integrity.chunk_count) ? fmtInt(integrity.chunk_count) : '--',
        }))));
  }
  if (waterfall) node.append(phaseWaterfall(waterfall));
  if (itl) node.append(itlJitterChart(itl));
  if (Array.isArray(timeline)) node.append(framesTable(timeline.slice(0, 400)));
  if (!integrity && !waterfall && !itl && !Array.isArray(timeline)) {
    node.append(el('span', { class: 'fs-xs t-2' }, t('wire4.noTelemetry')));
  }
  if (id) node.append(exportActions(id));
  return node;
}

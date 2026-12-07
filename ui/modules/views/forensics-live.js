import { el, setText, safeJson } from '../dom.js';
import { get } from '../api.js';
import { t } from '../store.js';
import { fmtInt, fmtMs, fmtSpeed, fmtDateTime, shortModel } from '../format.js';
import { badge, button, iconButton } from '../ui.js';

export function labLive({ copyText, openCapture }) {
  let streamId = null;
  let startTime = 0;
  let timer;
  let closed = false;
  let snippetsRevision = 0;
  let latest;
  const elapsed = el('strong');
  const first = el('strong');
  const speed = el('strong');
  const reasoning = el('pre', { class: 'lab-preview-text' });
  const answer = el('pre', { class: 'lab-preview-text' });
  const metric = (label, value) => el('div', { class: 'lab-live-metric' }, el('span', null, label), value);
  const preview = el('section', { class: 'lab-live-strip', hidden: true, 'aria-label': t('lab4.preview') },
    el('h3', { class: 'section-label' }, t('lab4.preview')),
    el('div', { class: 'row' }, metric(t('lab4.elapsed'), elapsed), metric('TTFT', first), metric(t('lab4.estSpeed'), speed)),
    el('div', { class: 'lab-preview-grid' },
      el('div', null, el('span', { class: 'section-label' }, t('lab4.reasoning')), reasoning),
      el('div', null, el('span', { class: 'section-label' }, t('lab4.answer')), answer)));

  function paint() {
    setText(elapsed, fmtInt(performance.now() - startTime) + ' ms');
    setText(first, fmtMs(latest.ttft, { allowZero: true }));
    setText(speed, fmtSpeed(latest.speed));
    setText(reasoning, latest.reasoning || '…');
    setText(answer, latest.answer || '…');
  }
  function begin() {
    clearInterval(timer);
    streamId = crypto.randomUUID?.() || String(Date.now()) + '-' + crypto.getRandomValues(new Uint32Array(1))[0];
    startTime = performance.now();
    latest = { reasoning: '', answer: '', ttft: null, speed: null };
    preview.hidden = false;
    paint();
    timer = setInterval(paint, 125);
    return streamId;
  }
  function finish() {
    clearInterval(timer);
    if (streamId) paint();
    streamId = null;
  }
  function chunk(event) {
    const data = safeJson(event.data, null);
    if (!streamId || data?.streamId !== streamId) return;
    if (data.ttft_ms != null) latest.ttft = data.ttft_ms;
    if (data.tok_per_sec != null) latest.speed = data.tok_per_sec;
    if (data.text && ['reasoning', 'answer'].includes(data.kind)) {
      latest[data.kind] = (latest[data.kind] + data.text).slice(-1500);
    }
  }

  const list = el('ol', { class: 'lab-feed' });
  const waiting = el('p', { class: 't-3 fs-xs' }, t('lab4.feedEmpty'));
  const feed = el('section', { class: 'stack' }, el('h3', { class: 'section-label' }, t('lab4.feed')), waiting, list);
  function capture(event) {
    const row = safeJson(event.data, null);
    if (!row?.id) return;
    waiting.hidden = true;
    const inspect = button(shortModel(row.model || row.endpoint_mode || row.id), {
      variant: 'ghost', size: 'sm', title: t('lab4.openCapture'), onClick: () => openCapture(row.id),
    });
    list.prepend(el('li', { class: 'row' }, inspect, badge(fmtMs(row.ttft_ms)),
      el('time', { class: 't-3 fs-xs' }, fmtDateTime(row.created_at))));
    if (list.children.length > 12) list.lastElementChild.remove();
  }

  // The app stream forwards a fixed v0.3 event list. This subscription lasts only while the lab is mounted.
  const stream = typeof EventSource === 'function' ? new EventSource('/api/stream') : null;
  stream?.addEventListener('forensics_chunk', chunk);
  stream?.addEventListener('tee_capture', capture);
  const snippetBody = el('div', { class: 'stack' });
  const snippets = el('details', { class: 'lab-details' }, el('summary', null, t('lab4.snippets')), snippetBody);
  async function refreshSnippets() {
    const rev = ++snippetsRevision;
    if (!snippets.open) return;
    try {
      const data = await get('/api/tee/snippets');
      if (closed || rev !== snippetsRevision) return;
      snippetBody.replaceChildren(...(data.snippets || []).map(s => el('div', null,
        el('div', { class: 'row' }, el('strong', { class: 'fs-xs' }, s.label || s.harness),
          iconButton('copy', t('lab4.copySnippet', { name: s.label || s.harness }), { onClick: () => copyText(s.command) })),
        el('pre', { class: 'code' }, s.command))));
    } catch (e) {
      if (!closed && rev === snippetsRevision) snippetBody.replaceChildren(e.message, button(t('action.retry'), { size: 'sm', onClick: refreshSnippets }));
    }
  }
  snippets.addEventListener('toggle', refreshSnippets);
  return { preview, feed, snippets, refreshSnippets, begin, finish, destroy() { closed = true; finish(); stream?.close(); } };
}

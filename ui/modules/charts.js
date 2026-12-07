/* SVG charts: sparkline, 371-day heatmap, horizontal bar list. No canvas, no deps. */
import { el, svg } from './dom.js';
import { drawPath, reducedMotion } from './motion.js';
import { showTip, hideTip, setBar, bar } from './ui.js';
import { locale, t } from './store.js';
import { fmtTokens, fmtInt, fmtMoney, fmtDate } from './format.js';

export function sparkline(values, { cls = '', height = 28 } = {}) {
  const data = (values || []).map((v) => Number(v) || 0);
  const w = 120;
  const node = svg('svg', { class: `spark ${cls}`.trim(), viewBox: `0 0 ${w} ${height}`, preserveAspectRatio: 'none', 'aria-hidden': 'true' });
  if (data.length < 2) return node;
  const max = Math.max(...data, 1);
  const min = Math.min(...data, 0);
  const span = max - min || 1;
  const step = w / (data.length - 1);
  const pts = data.map((v, i) => [i * step, height - 2 - ((v - min) / span) * (height - 4)]);
  const line = pts.map(([x, y], i) => `${i ? 'L' : 'M'}${x.toFixed(1)},${y.toFixed(1)}`).join('');
  node.append(
    svg('path', { class: 'area', d: `${line}L${w},${height}L0,${height}Z` }),
    svg('path', { class: 'line', d: line })
  );
  requestAnimationFrame(() => drawPath(node.querySelector('.line'), 700));
  return node;
}

/** GitHub-style activity heatmap over the last 371 days, Monday-first rows. */
export function heatmap(days, { metric = 'tokens' } = {}) {
  const byDate = new Map();
  for (const d of days || []) if (d && d.date) byDate.set(String(d.date).slice(0, 10), d);

  const today = new Date();
  today.setHours(0, 0, 0, 0);
  const end = new Date(today);
  const start = new Date(today);
  start.setDate(start.getDate() - 370);
  const dow = (start.getDay() + 6) % 7;
  start.setDate(start.getDate() - dow);

  const cell = 11;
  const gap = 3;
  const left = 30;
  const top = 18;
  const cols = Math.ceil(((end - start) / 86400000 + 1) / 7);
  const width = left + cols * (cell + gap);
  const height = top + 7 * (cell + gap);

  const value = (d) => (metric === 'requests' ? Number(d.requests || d.count || 0) : Number(d.tokens || d.total_tokens || 0));
  const vals = [...byDate.values()].map(value).filter((v) => v > 0).sort((a, b) => a - b);
  const q = (p) => (vals.length ? vals[Math.min(vals.length - 1, Math.floor(p * vals.length))] : 0);
  const thresholds = [q(0.25), q(0.5), q(0.75)];
  const level = (v) => (v <= 0 ? 0 : v <= thresholds[0] ? 1 : v <= thresholds[1] ? 2 : v <= thresholds[2] ? 3 : 4);

  const root = svg('svg', { class: 'heatmap', viewBox: `0 0 ${width} ${height}`, role: 'img', 'aria-label': t('overview.heatmap') });
  const monthFmt = new Intl.DateTimeFormat(locale(), { month: 'short' });
  const dayFmt = new Intl.DateTimeFormat(locale(), { weekday: 'short' });

  // Weekday labels (Mon, Wed, Fri)
  const monday = new Date(2024, 0, 1);
  for (const row of [0, 2, 4]) {
    const d = new Date(monday);
    d.setDate(monday.getDate() + row);
    root.appendChild(svg('text', { x: 0, y: top + row * (cell + gap) + cell - 2, text: dayFmt.format(d) }));
  }

  let lastMonth = -1;
  const cells = [];
  const cursor = new Date(start);
  for (let c = 0; c < cols; c += 1) {
    for (let r = 0; r < 7; r += 1) {
      if (cursor > end) break;
      const key = `${cursor.getFullYear()}-${String(cursor.getMonth() + 1).padStart(2, '0')}-${String(cursor.getDate()).padStart(2, '0')}`;
      if (r === 0 && cursor.getMonth() !== lastMonth && cursor.getDate() <= 7) {
        lastMonth = cursor.getMonth();
        if (c < cols - 2) root.appendChild(svg('text', { x: left + c * (cell + gap), y: 10, text: monthFmt.format(cursor) }));
      }
      const d = byDate.get(key);
      const v = d ? value(d) : 0;
      const rect = svg('rect', {
        class: 'cell',
        x: left + c * (cell + gap),
        y: top + r * (cell + gap),
        width: cell,
        height: cell,
        rx: 2,
        fill: `var(--heat-${level(v)})`,
      });
      rect.dataset.date = key;
      cells.push(rect);
      root.appendChild(rect);
      cursor.setDate(cursor.getDate() + 1);
    }
  }

  root.addEventListener('pointermove', (e) => {
    const target = e.target;
    if (!(target instanceof SVGRectElement) || !target.dataset.date) {
      hideTip();
      return;
    }
    const d = byDate.get(target.dataset.date);
    showTip(
      e.clientX,
      e.clientY,
      el('div', { class: 't-2' }, fmtDate(target.dataset.date + 'T12:00:00', { weekday: 'short', month: 'short', day: 'numeric', year: 'numeric' })),
      d
        ? el(
            'div',
            { class: 'mt-8' },
            el('b', null, fmtTokens(d.tokens || d.total_tokens)), ' ', t('unit.tokens'), ' · ',
            el('b', null, fmtInt(d.requests || d.count)), ' ', t('unit.requests'), ' · ',
            el('b', null, fmtMoney(d.api_list_cost_usd))
          )
        : el('div', { class: 'mt-8 t-3' }, t('overview.noActivity'))
    );
  });
  root.addEventListener('pointerleave', hideTip);

  if (!reducedMotion()) {
    root.animate([{ opacity: 0 }, { opacity: 1 }], { duration: 260, easing: 'ease-out' });
  }
  const legend = el(
    'div',
    { class: 'heat-legend' },
    el('span', null, t('overview.less')),
    [0, 1, 2, 3, 4].map((i) => el('i', { style: { background: `var(--heat-${i})` } })),
    el('span', null, t('overview.more'))
  );
  const wrap = el('div', { class: 'heatmap-wrap', tabindex: '0', role: 'region', 'aria-label': t('overview.heatmap') }, root);
  requestAnimationFrame(() => {
    if (wrap.scrollWidth > wrap.clientWidth) wrap.scrollLeft = wrap.scrollWidth;
  });
  return { node: wrap, legend };
}

/** Horizontal bars with right-aligned values. items: [{ label, value, display, sub }] */
export function hbars(items, { tone = '' } = {}) {
  const max = Math.max(1, ...items.map((i) => Number(i.value) || 0));
  return el(
    'div',
    { class: 'hbars' },
    items.map((item) => {
      const b = bar(0, tone);
      requestAnimationFrame(() => requestAnimationFrame(() => setBar(b, ((Number(item.value) || 0) / max) * 100)));
      return el(
        'div',
        { class: 'hbar' },
        el('div', { class: 'hbar-top' }, el('span', { class: 'hbar-name', title: item.label }, item.label), el('span', { class: 'hbar-val' }, item.display)),
        b
      );
    })
  );
}

/* SVG charts: sparkline, 371-day heatmap, horizontal bar list. No canvas, no deps. */
import { el, svg } from './dom.js';
import { drawPath, reducedMotion } from './motion.js';
import { showTip, hideTip, setBar, bar } from './ui.js';
import { locale, t } from './store.js';
import { fmtTokens, fmtInt, fmtCost, fmtDate } from './format.js';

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
            el('b', null, fmtCost(d.api_list_cost_usd, d.unpriced_requests, d.requests ?? d.count))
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

const measuredMs = (value) => Number.isFinite(value) && value >= 0;
const msLabel = (value) => measuredMs(value) ? `${fmtInt(value)} ms` : '--';

function plot(height, label, children) {
  return svg('svg', {
    class: 'wire-plot', width: '100%', height, viewBox: `0 0 100 ${height}`,
    preserveAspectRatio: 'none', role: 'img', 'aria-label': label,
  }, children);
}

/** Non-overlapping duration slices supplied by the request inspector. */
export function miniTimingBar(segments) {
  const slices = segments.filter(({ ms }) => measuredMs(ms) && ms > 0);
  const total = slices.reduce((sum, slice) => sum + slice.ms, 0);
  const legends = slices.map(({ label, ms }) => `${label}: ${msLabel(ms)}`);
  let offset = 0;
  const bars = slices.map(({ ms, color }, i) => {
    const width = 100 * ms / total;
    const barNode = svg('rect', { x: offset, y: 0, width, height: 8, fill: color }, svg('title', { text: legends[i] }));
    offset += width;
    return barNode;
  });
  return el('div', { class: 'wire-chart' },
    bars.length ? plot(8, legends.join(' · '), svg('g', { class: 'wire-draw' }, bars)) : null,
    el('div', { class: 'row fs-xs t-2' }, slices.map(({ label, color }, i) => el('span', { title: legends[i] },
      el('i', { class: 'wire-legend-key', style: { '--key': color } }), label))),
  );
}

/** Milestones are elapsed timestamps, not extra durations to add to the waterfall. */
export function phaseWaterfall(waterfall = {}) {
  const w = waterfall || {};
  const lanes = [
    ['connect', 0, w.connect_ms, 'var(--text-3)'],
    ['wait', w.connect_ms, w.wait_ms, 'var(--cyan)'],
    ['ttfr', w.ttfr_ms, null, 'var(--amber)'],
    ['reasoning', w.ttfr_ms, w.reasoning_ms, 'var(--amber)'],
    ['ttfa', w.ttfa_ms, null, 'var(--accent)'],
    ['decode', w.ttfa_ms, w.decode_ms, 'var(--accent)'],
  ];
  const extent = Math.max(measuredMs(w.total_ms) ? w.total_ms : 0, ...lanes.map(([, start, duration]) =>
    measuredMs(start) ? start + (measuredMs(duration) ? duration : 0) : 0));
  const grid = el('div', { class: 'wire-phase' });
  const scale = (ms) => 100 * ms / (extent || 1);
  for (const [name, start, duration, color] of lanes) {
    const milestone = name === 'ttfr' || name === 'ttfa';
    const value = milestone ? start : duration;
    const label = name === 'ttfr' || name === 'ttfa' ? name.toUpperCase() : t('wire4.' + name);
    const mark = !measuredMs(start) || !measuredMs(value) ? null :
      milestone ? svg('line', { x1: scale(start), x2: scale(start), y1: 0, y2: 12, stroke: color, 'stroke-width': 3, 'vector-effect': 'non-scaling-stroke' }) :
        svg('rect', { class: 'wire-draw', x: scale(start), y: 2, width: scale(duration), height: 8, fill: color });
    grid.append(el('span', { class: 'fs-xs t-2' }, label),
      plot(12, `${label}: ${msLabel(value)}`, [svg('rect', { width: 100, y: 5, height: 2, fill: 'var(--line-strong)' }), mark]),
      el('span', { class: 'mono fs-xs' }, msLabel(value)));
  }
  grid.append(el('span'), el('div', { class: 'wire-axis fs-xs mono t-2' },
    el('span', null, '0 ms'), extent > 0 ? el('span', null, msLabel(extent)) : null));
  return el('figure', { class: 'wire-chart' }, el('figcaption', null, t('wire4.waterfall')), grid);
}

export function itlJitterChart(itl = {}) {
  const data = itl || {};
  const samples = Array.isArray(data.samples_ms) ? data.samples_ms.slice(0, 120).filter(measuredMs) : [];
  const chart = el('figure', { class: 'wire-chart' }, el('figcaption', null, t('wire4.jitter')));
  if (!samples.length) {
    chart.append(el('span', { class: 'fs-xs t-2' }, t('wire4.noSamples')));
    return chart;
  }
  const references = [['p50', data.p50_ms, 'var(--text-2)'], ['p95', data.p95_ms, 'var(--amber)']];
  const max = Math.max(1, ...samples, ...references.map(([, ms]) => measuredMs(ms) ? ms : 0));
  const h = 64;
  const y = (ms) => 2 + (h - 4) * (1 - ms / max);
  const pitch = 100 / samples.length;
  const bars = samples.map((ms, i) => svg('rect', {
    x: i * pitch, y: y(ms), width: pitch * 0.85, height: Math.max(1, h - 1 - y(ms)),
    fill: ms > 2000 ? 'var(--coral)' : 'var(--cyan)',
  }, svg('title', { text: `#${i + 1} · ${msLabel(ms)}` })));
  const guides = references.filter(([, ms]) => measuredMs(ms)).map(([name, ms, color]) =>
    svg('line', { x1: 0, x2: 100, y1: y(ms), y2: y(ms), stroke: color,
      'stroke-dasharray': name === 'p95' ? '5 3' : '2 3', 'vector-effect': 'non-scaling-stroke' },
    svg('title', { text: `${name}: ${msLabel(ms)}` })));
  chart.append(plot(h, t('wire4.jitter'), [svg('g', { class: 'wire-rise' }, bars), guides]),
    el('div', { class: 'row fs-xs mono t-2' },
      references.map(([label, ms, color]) => el('span', null, el('i', { class: 'wire-legend-key', style: { '--key': color } }), `${label} ${msLabel(ms)}`)),
      el('span', null, el('i', { class: 'wire-legend-key', style: { '--key': 'var(--coral)' } }), t('wire4.stall'))));
  return chart;
}

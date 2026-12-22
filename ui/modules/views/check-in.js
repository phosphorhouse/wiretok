import { el, setText } from '../dom.js';
import { normalizeSession } from '../context.js';
import { get } from '../api.js';
import { state, setPrefs, t, locale } from '../store.js';
import { button, iconButton } from '../ui.js';
import { icon } from '../../icons.js';
import { fmtCost, fmtDateTime, fmtInt, fmtMoney, fmtMs, fmtPct, fmtRelative, fmtTime, fmtTokens, harnessName, shortModel } from '../format.js';

const note = text => el('p', { class: 'check-note' }, text);
const change = (values, format) => values.map(v => format(v)).join(' → ');
const tally = (key, n) => t(`check.${key}`, { n: fmtInt(n) });
const spend = row => fmtCost(row.billed, row.unknown, row.requests);
const when = iso => new Date(iso).toDateString() === new Date().toDateString() ? fmtTime(iso) : fmtDateTime(iso);
const signal = (text, tone = '') => el('span', { class: `check-signal ${tone}` }, text);

function highlights(row) {
  const signals = [];
  if (row.errors) {
    const code = row.code ? ` (${row.code})` : '';
    signals.push(signal(t(row.lastFailed ? 'check.lastFail' : row.recovered ? 'check.recovered' : 'check.earlier') + code, row.lastFailed ? 'bad' : ''));
  }
  if (row.cacheDrop) signals.push(signal(`${t('check.cache')} ${change(row.cache, fmtPct)}`, 'warn'));
  if (row.slower) signals.push(signal(`${t('check.wait')} ${change(row.ttft, fmtMs)}`, 'warn'));
  if (row.costJump) signals.push(signal(`${t('check.list')} ${change(row.list, fmtMoney)}`, 'warn'));
  if (row.unknown) signals.push(signal(t('cost.incomplete'), 'warn'));
  return signals;
}

function activityRow(row, report, ctx) {
  const summary = el('summary', null,
    el('span', { class: 'check-copy' },
      el('strong', null, row.account, ' · ', shortModel(row.model)),
      el('span', null, [harnessName(row.source), row.session, fmtRelative(row.lastAt)].filter(Boolean).join(' · ')),
      highlights(row)),
    el('span', { class: 'check-value' }, el('b', null, spend(row)), `${t('unit.requestsTitle')}: ${fmtInt(row.requests)}`),
    icon('chevron-down', { size: 15 }));
  const details = el('div', { class: 'check-evidence' });
  if (row.errors) {
    details.append(note(`${tally('errors', row.errors)} · ${t('check.failedBill', { cost: fmtCost(row.errorCost, row.unknownErrors, row.errors) })}`));
  }
  const measures = [['cache', fmtPct], ['ttft', fmtMs], ['list', fmtMoney]].filter(([key]) => row[key]);
  if (measures.length) {
    details.append(note(t('check.compare')), el('dl', null, measures.map(([key, fmt]) => [
      el('dt', null, t(`check.${key === 'ttft' ? 'wait' : key}`)), el('dd', { class: 'mono' }, change(row[key], fmt)),
    ])));
  } else if (row.session && row.successes < 10) details.append(note(t('check.need')));
  const tip = row.lastFailed && row.code === 429 ? 'retry' : row.cacheDrop ? 'cacheTip' : row.slower ? 'waitTip' : row.costJump ? 'costTip' : null;
  if (tip) details.append(el('p', null, t(`check.${tip}`)));
  details.append(button(t('ctx.viewRequests'), {
    iconName: 'list', testId: 'check-log', size: 'sm',
    onClick: () => ctx.navigate('requests', {
      checkInRow: row.id, from: report.from, to: report.to, throughRow: report.throughRow,
      ...(row.late && { sinceRow: report.sinceRow }),
    }),
  }));
  return el('details', { 'data-key': `activity-${row.id}`, 'data-testid': 'check-activity' }, summary, details);
}

function quotaSignal(q) {
  const tone = q.state === 'risk' ? 'warn' : q.state === 'exhausted' ? 'bad' : '';
  return signal(t(`check.${q.state}`, { time: q.eta ? when(q.eta) : '' }), tone);
}

function quotaRow(q) {
  const windowLabel = ['primary', 'secondary'].includes(q.window) ? t(`check.${q.window}`)
    : ['provider_quota_state', 'default'].includes(q.window) ? '' : q.window;
  const numbers = new Intl.NumberFormat(locale(), { maximumFractionDigits: 2, maximumSignificantDigits: 3 });
  const basis = q.pointsPerHour != null && note(t('check.pace', {
    rate: numbers.format(q.pointsPerHour), n: fmtInt(q.samples), m: fmtInt(q.minutes),
  }));
  const key = JSON.stringify([q.source, q.account, q.provider, q.model, q.window]);
  return el('details', { 'data-key': key, 'data-testid': 'check-quota' },
    el('summary', null,
      el('span', { class: 'check-copy' },
        el('strong', null, [q.account, windowLabel, q.model].filter(Boolean).join(' · ')),
        quotaSignal(q),
        el('span', { class: 'check-track', 'aria-hidden': 'true' }, el('span', {
          class: q.state === 'risk' ? 'risk' : '', style: { width: `${q.remaining}%` },
        }))),
      el('span', { class: 'check-value' }, el('b', null, t('check.left', { pct: `${numbers.format(q.remaining)}%` })),
        q.reset && t('check.resetAt', { time: when(q.reset) })),
      icon('chevron-down', { size: 15 })),
    el('div', { class: 'check-evidence' },
      note(`${harnessName(q.source)} · ${t('check.observed', { time: fmtDateTime(q.captured) })}`),
      basis, q.source === 'codex' && note(t('check.codex'))));
}

function section(title, rows, total, render, empty, sub, footer, expanded) {
  const extra = el('div', null);
  const more = button(tally('show', rows.length), { variant: 'ghost', size: 'sm', testId: 'check-more', onClick: () => show(extra.hidden) });
  more.hidden = rows.length <= 3;
  function show(all) {
    if (all && !extra.childElementCount) {
      for (const row of rows.slice(3)) extra.append(render(row));
      if (total > rows.length) extra.append(note(tally('cap', total)));
    }
    const label = all ? t('check.less') : tally('show', rows.length);
    more.setAttribute('aria-label', `${label}: ${title}`);
    more.setAttribute('aria-expanded', String(all));
    setText(more.querySelector('span'), label);
    extra.hidden = !all;
  }
  show(Boolean(expanded && !more.hidden));
  return el('section', { class: 'check-section' },
    el('div', { class: 'check-line' }, el('h3', null, title), el('span', { class: 'check-note' }, sub)),
    rows.length ? rows.slice(0, 3).map(render) : note(empty), extra, more, footer);
}

export function checkIn(ctx) {
  let report = null;
  let undo = null;
  let seq = 0;
  let lastLoad = 0;
  const status = el('span', { class: 'check-signals' });
  const peak = signal('');
  const period = el('span', { class: 'check-period' });
  const toggle = el('button', { type: 'button', class: 'check-toggle', 'aria-controls': 'check-body',
    'data-testid': 'check-toggle', onclick: () => setPrefs({ checkInOpen: !state.prefs.checkInOpen }) },
    el('span', { class: 'check-title' }, icon('history', { size: 17 }), t('check.title'), period),
    status, icon('chevron-down', { size: 16 }));
  const since = el('option', { value: 'mark' }, t('check.marked'));
  const picker = el('select', { class: 'select', 'data-testid': 'check-range', 'aria-label': t('check.range'),
    onchange: () => setPrefs({ checkInRange: picker.value }) }, since,
    [1, 6, 24].map(h => el('option', { value: String(h) }, tally('last', h))));
  const mark = button(t('check.mark'), { iconName: 'check', title: t('check.markHint'), testId: 'check-mark', onClick: () => {
    if (!report) return;
    undo = { checkInAt: state.prefs.checkInAt, checkInCursor: state.prefs.checkInCursor, checkInRange: state.prefs.checkInRange };
    const saved = setPrefs({ checkInAt: report.to, checkInCursor: report.throughRow, checkInRange: 'mark' });
    setText(hint, t(saved === false ? 'check.unsaved' : 'check.markHint'));
    revert.focus({ preventScroll: true });
  } });
  const revert = button(t('check.undo'), { variant: 'ghost', testId: 'check-undo', onClick: () => {
    const previous = undo;
    undo = null;
    if (previous) setPrefs(previous);
    setText(hint, t('check.markHint'));
    picker.focus({ preventScroll: true });
  } });
  const refresh = iconButton('refresh-cw', t('check.refresh'), { onClick: () => load(), testId: 'check-refresh' });
  const hint = note(t('check.markHint'));
  hint.setAttribute('role', 'status');
  let highest = null;
  const inspect = button(t('check.inspect'), { iconName: 'chevron-down', testId: 'check-inspect', onClick: () => {
    if (!highest) return;
    setPrefs({ pinnedSession: highest.id });
    ctx.hero.focus({ preventScroll: true });
    ctx.hero.scrollIntoView({ block: 'center' });
  } });
  function updatePeak() {
    const active = (state.data.live?.activeSessions || []).map(normalizeSession).filter(s => s?.window && s.pct >= s.warn);
    highest = active.sort((a, b) => b.pct - a.pct)[0];
    peak.hidden = inspect.hidden = !highest;
    if (!highest) return;
    peak.className = `check-signal ${highest.pct >= highest.crit ? 'bad' : 'warn'}`;
    setText(peak, t('check.peak', { pct: fmtPct(highest.pct) }));
  }
  const timestamp = el('p', { class: 'check-note' });
  const content = el('div', { class: 'check-columns' });
  const body = el('div', { id: 'check-body' },
    el('div', { class: 'check-controls' }, el('div', { class: 'row' }, picker, mark, revert, refresh, inspect),
      el('div', { class: 'check-times' }, timestamp, hint)), content);
  const root = el('section', { class: 'span-12 check-in', 'data-testid': 'check-in' }, toggle, body);

  function render() {
    if (!report) return;
    const r = report;
    const first = r.quotas[0];
    const urgent = first && ['risk', 'exhausted'].includes(first.state);
    setText(period, r.clipped ? tally('last', 168) : r.marked ? t('check.since', { time: when(r.from) }) : picker.selectedOptions[0].textContent);
    status.replaceChildren(
      signal(r.requests ? `${t('kpi.paid')} ${spend(r)}` : t('check.quiet')),
      ...(r.errors ? [signal(tally('errors', r.errors), 'bad')] : []),
      ...(r.attention ? [signal(tally('review', r.attention), 'warn')] : []),
      peak,
      ...(urgent ? [el('span', { class: 'check-risk' }, `${first.account} · `, quotaSignal(first))] : []));
    setText(timestamp, [r.clipped && t('check.clipped'), r.late && tally('late', r.late),
      t('check.window', { start: fmtDateTime(r.from), end: fmtDateTime(r.to) })].filter(Boolean).join(' '));
    if (body.hidden) return;
    const opened = new Set([...content.querySelectorAll('details[open]')].map(d => d.dataset.key));
    const more = [...content.querySelectorAll('[data-testid="check-more"]')].map(b => b.getAttribute('aria-expanded') === 'true');
    const active = document.activeElement;
    const key = active?.closest('details')?.dataset.key;
    const focusedMore = [...content.querySelectorAll('[data-testid="check-more"]')].indexOf(active);
    content.replaceChildren(
      section(t('check.activity'), r.groups, r.groupCount, row => activityRow(row, r, ctx), t('check.quiet'),
        `${t('unit.requestsTitle')}: ${fmtInt(r.requests)} · ${fmtTokens(r.tokens)} ${t('unit.tokens')}`, note(t('check.scope')), more[0]),
      section(t('check.quota'), r.quotas, r.quotaCount, quotaRow, t('check.noQuota'), t('check.now'),
        el('details', { class: 'check-method', 'data-key': 'how' }, el('summary', null, t('check.more')), note(t('check.method'))), more[1]));
    content.querySelectorAll('[data-testid="check-more"]').forEach((btn, i) => {
      if (focusedMore === i) btn.focus({ preventScroll: true });
    });
    for (const d of content.querySelectorAll('details')) {
      if (opened.has(d.dataset.key)) d.open = true;
      if (key === d.dataset.key) d.querySelector(active.tagName === 'BUTTON' ? 'button' : 'summary')?.focus({ preventScroll: true });
    }
  }

  async function load(reset = false) {
    const request = ++seq;
    const prefs = state.prefs;
    since.disabled = !(Date.parse(prefs.checkInAt) <= Date.now());
    picker.value = prefs.checkInRange === 'mark' && !since.disabled ? 'mark' : ['1', '24'].includes(prefs.checkInRange) ? prefs.checkInRange : '6';
    revert.hidden = !undo;
    if (reset) {
      report = null;
      mark.disabled = true;
      status.replaceChildren(signal(t('check.loading')));
      content.replaceChildren();
      setText(timestamp, '');
      setText(period, picker.selectedOptions[0].textContent);
    }
    root.setAttribute('aria-busy', 'true');
    lastLoad = Date.now();
    try {
      const params = picker.value === 'mark' ? { after: prefs.checkInAt, sinceRow: prefs.checkInCursor } : { hours: picker.value };
      const next = await get('/api/check-in', { ...params, privacyMask: prefs.privacy ? 1 : 0 });
      if (request !== seq) return;
      report = next;
      mark.disabled = false;
      render();
    } catch (err) {
      if (request !== seq) return;
      report = null;
      mark.disabled = true;
      status.replaceChildren(signal(t('check.failed'), 'bad'));
      setText(timestamp, '');
      content.replaceChildren(button(t('action.retry'), { testId: 'check-retry', onClick: () => load() }));
    } finally {
      if (request === seq) root.removeAttribute('aria-busy');
    }
  }

  function expand() {
    body.hidden = !state.prefs.checkInOpen;
    toggle.setAttribute('aria-expanded', String(!body.hidden));
    if (!body.hidden) render();
    if (!body.hidden && Date.now() - lastLoad > 15000) load();
  }
  updatePeak();
  load(true);
  expand();
  const timer = setInterval(() => { if (!document.hidden) load(); }, 60000);
  const resume = () => { if (!document.hidden) load(); };
  document.addEventListener('visibilitychange', resume);
  return {
    root,
    update(keys) {
      if (keys.includes('data.live')) updatePeak();
      if (keys.includes('prefs.checkInOpen')) expand();
      if (keys.some(k => ['prefs.checkInAt', 'prefs.checkInCursor', 'prefs.checkInRange', 'prefs.privacy'].includes(k))) load(true);
      else if (keys.includes('prefs.currency') || keys.includes('data.settings')) render();
      else if (keys.includes('data.overview') && Date.now() - lastLoad > 15000) load();
    },
    destroy() {
      seq++;
      clearInterval(timer);
      document.removeEventListener('visibilitychange', resume);
    },
  };
}

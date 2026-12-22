/* The few warnings worth reading, as quiet lines above the overview. No pop-ups. */
import { el, setText } from './dom.js';
import { icon } from '../icons.js';
import { get, post } from './api.js';
import { state, setData, t } from './store.js';
import { button, iconButton } from './ui.js';
import { fmtDateTime, fmtInt, fmtMoney, fmtPct, fmtTime, harnessName, shortModel } from './format.js';
import { formName } from './views/identity.js';

const FIRST = 3;
const when = (iso) => (new Date(iso).toDateString() === new Date().toDateString() ? fmtTime(iso) : fmtDateTime(iso));

export async function loadWarnings() {
  try {
    const res = await get('/api/warnings', { privacyMask: state.prefs.privacy ? 1 : 0, timeZone: Intl.DateTimeFormat().resolvedOptions().timeZone });
    setData('warnings', res.warnings);
  } catch {
    // intentional: the overview shows its own notice when the server is away
  }
}

function sentence(w) {
  const facts = {
    risk: () => t(w.reset ? 'warning.risk' : 'warning.riskNoReset', { eta: when(w.eta), reset: when(w.reset) }),
    exhausted: () => t(w.reset ? 'warning.exhausted' : 'warning.exhaustedNoReset', { reset: when(w.reset) }),
    low: () => t('warning.low', { pct: fmtPct(w.remaining) }),
    other: () => t('warning.other', { asked: shortModel(w.model), answered: shortModel(w.answered), n: fmtInt(w.count) }),
    changed: () => t('warning.changed', { model: shortModel(w.model), from: formName(w.from), to: formName(w.to), at: when(w.at) }),
    jump: () => t('warning.jump', { spent: fmtMoney(w.spent), usual: fmtMoney(w.usual), highest: fmtMoney(w.highest) }),
    budget: () => t('warning.budget', { spent: fmtMoney(w.spent), limit: fmtMoney(w.usual) }),
    failing: () => t(w.code ? 'warning.failingCode' : 'warning.failing', { model: shortModel(w.model), n: fmtInt(w.count), code: w.code, at: when(w.since) }),
  };
  return facts[w.state]();
}

const TARGET = {
  quota: () => ['accounts'],
  model: (w) => ['requests', { requestId: w.requestId }],
  cost: () => ['models'],
  failing: (w) => ['requests', { sessionId: w.session }],
};

export function warningStrip(ctx) {
  let all = false;
  let undo = null;
  const root = el('section', { class: 'span-12 warnings', 'aria-label': t('warning.title'), 'data-testid': 'warnings' });

  async function hide(w, hidden) {
    undo = hidden ? w : null;
    try {
      await post('/api/warnings/hide', { key: w.key, hidden });
    } catch {
      undo = null; // the line simply stays
    }
    await loadWarnings();
    render();
    root.querySelector(hidden ? '[data-testid="warning-undo"]' : 'button')?.focus({ preventScroll: true });
  }

  function row(w) {
    const window = ['primary', 'secondary'].includes(w.window) ? t(`check.${w.window}`) : ['provider_quota_state', 'default'].includes(w.window) ? '' : w.window;
    return el('div', { class: `warning ${w.level}`, 'data-testid': 'warning' },
      el('button', { type: 'button', class: 'warning-go', title: t('warning.show'), onclick: () => ctx.navigate(...TARGET[w.kind](w)) },
        icon(w.level === 'note' ? 'info' : 'triangle-alert', { size: 16 }),
        el('span', null, sentence(w), ' ',
          w.source ? el('span', { class: 'check-note' }, harnessName(w.source), w.account ? [' · ', el('span', { class: 'pii' }, w.account)] : null, window ? ` · ${window}` : null) : null)),
      w.key ? iconButton('x', t('warning.hide'), { onClick: () => hide(w, true), size: 14, testId: 'warning-hide' }) : null);
  }

  function render() {
    const warnings = state.data.warnings || [];
    const focusKey = document.activeElement?.closest?.('.warnings') ? [...root.querySelectorAll('button')].indexOf(document.activeElement) : -1;
    root.replaceChildren(
      ...(all ? warnings : warnings.slice(0, FIRST)).map(row),
      ...(warnings.length > FIRST ? [button(all ? t('check.less') : t('check.show', { n: fmtInt(warnings.length) }), { size: 'sm', variant: 'ghost', onClick: () => { all = !all; render(); } })] : []),
      ...(undo ? [el('div', { class: 'warning note' }, el('p', { class: 'check-note' }, t('warning.hidden')),
        button(t('check.undo'), { size: 'sm', variant: 'ghost', testId: 'warning-undo', onClick: () => hide(undo, false) }))] : []));
    root.hidden = !root.childElementCount;
    if (focusKey >= 0) root.querySelectorAll('button')[focusKey]?.focus({ preventScroll: true });
  }
  render();
  return {
    root,
    update(keys) {
      if (keys.some((key) => ['data.warnings', 'prefs.currency', 'data.settings'].includes(key))) render();
    },
  };
}

/** A small number next to "Overview" while another view is open. */
export function markWarnings(link, view) {
  const n = view === 'overview' ? 0 : (state.data.warnings || []).filter((w) => w.level !== 'note').length;
  let mark = link.querySelector('.nav-count');
  if (!mark) link.append((mark = el('span', { class: 'nav-count' })));
  mark.hidden = !n;
  setText(mark, n ? String(n) : '');
  link.setAttribute('aria-label', n ? `${t('nav.overview')} (${t('warning.count', { n })})` : t('nav.overview'));
}

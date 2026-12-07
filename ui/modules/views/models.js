/* Models: searchable pricing catalog with nominal vs effective context windows and inline overrides. */
import { el, clear, setText, debounce } from '../dom.js';
import { icon } from '../../icons.js';
import { get, post, patch } from '../api.js';
import { state, t, setData, eraParams } from '../store.js';
import { card, badge, button, emptyState, skeletonLines, toggleRow } from '../ui.js';
import { toast } from '../toasts.js';
import { fmtTokens, fmtInt, fmtMoney, fmtWindow } from '../format.js';

/** "200K" / "1M" / "524288" -> number, or null when empty, NaN when invalid. */
export function parseWindow(text) {
  const s = String(text || '').trim().toUpperCase().replace(/[\s,_]/g, '');
  if (!s) return null;
  const m = s.match(/^(\d+(?:\.\d+)?)([KM]?)$/);
  if (!m) return NaN;
  const base = Number(m[1]);
  const binaryK = [32, 64, 128, 256, 512, 1024, 2048].includes(base);
  const value = m[2] === 'M' ? base * 1024 * 1024 : m[2] === 'K' ? base * (binaryK ? 1024 : 1000) : base;
  return value >= 1024 && value <= 100 * 1024 * 1024 ? Math.round(value) : NaN;
}

function price(v) {
  const x = Number(v);
  if (!Number.isFinite(x) || x <= 0) return '--';
  return fmtMoney(x);
}

function mount(root) {
  let models = null;
  let query = '';
  let usedOnly = false;
  let error = null;

  const search = el('input', { class: 'input', type: 'search', placeholder: t('models.search'), 'aria-label': t('models.search') });
  search.addEventListener('input', debounce(() => {
    query = search.value.trim().toLowerCase();
    renderTable();
  }, 120));
  const usedToggle = toggleRow(t('models.usedOnly'), { checked: usedOnly, onChange: (v) => { usedOnly = v; renderTable(); } });
  const count = el('span', { class: 't-3 fs-sm' });
  const syncBtn = button(t('models.sync'), { iconName: 'refresh-cw', size: 'sm', testId: 'btn-models-sync' });
  syncBtn.addEventListener('click', async () => {
    syncBtn.disabled = true;
    try {
      const res = await post('/api/models/sync', {}, { timeoutMs: 60000 });
      toast(`${t('models.synced')}${res && res.updated !== undefined ? ` (${fmtInt(res.updated)})` : ''}`, 'ok');
      await load();
    } catch (err) {
      toast(t('error.generic', { e: err.message }), 'err');
    } finally {
      syncBtn.disabled = false;
    }
  });

  const tableSlot = el('div', { class: 'table-wrap' });
  root.appendChild(
    card({
      title: t('nav.models'),
      sub: t('models.sub'),
      actions: syncBtn,
      body: [el('div', { class: 'toolbar' }, el('div', { class: 'search-box' }, icon('search', { size: 14 }), search), usedToggle, el('span', { class: 'grow' }), count), tableSlot],
    })
  );

  const overrides = () => {
    const o = state.data.settings?.context_window_overrides;
    return o && typeof o === 'object' ? o : {};
  };

  async function saveOverride(modelId, value, input) {
    const next = { ...overrides() };
    if (value === null) delete next[modelId];
    else next[modelId] = value;
    try {
      const res = await patch('/api/settings', { context_window_overrides: next });
      setData('settings', { ...(state.data.settings || {}), ...(res || {}), context_window_overrides: res?.context_window_overrides || next });
      toast(value === null ? t('models.overrideCleared') : t('models.overrideSaved'), 'ok');
      renderTable();
    } catch (err) {
      toast(t('error.generic', { e: err.message }), 'err');
      if (input) input.focus();
    }
  }

  function overrideInput(m) {
    const current = overrides()[m.model_id];
    const input = el('input', {
      class: 'input mono',
      type: 'text',
      inputmode: 'numeric',
      placeholder: t('models.overridePlaceholder'),
      'aria-label': `${t('models.override')}: ${m.model_id}`,
      value: current ? fmtWindow(current) : '',
      style: { width: '96px' },
    });
    const commit = () => {
      const parsed = parseWindow(input.value);
      if (Number.isNaN(parsed)) {
        input.setAttribute('aria-invalid', 'true');
        toast(t('models.invalidWindow'), 'warn');
        return;
      }
      input.removeAttribute('aria-invalid');
      if ((parsed ?? null) === (current ?? null)) return;
      saveOverride(m.model_id, parsed, input);
    };
    input.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') commit();
      if (e.key === 'Escape') input.value = current ? fmtWindow(current) : '';
    });
    input.addEventListener('change', commit);
    return input;
  }

  function renderTable() {
    clear(tableSlot);
    if (error) {
      tableSlot.appendChild(emptyState(t('error.generic', { e: error }), { action: button(t('action.retry'), { onClick: load }) }));
      return;
    }
    if (!models) {
      tableSlot.appendChild(el('div', { style: { padding: '0 var(--pad-card)' } }, skeletonLines(6)));
      return;
    }
    const ov = overrides();
    const list = models
      .filter((m) => !usedOnly || m.requests > 0)
      .filter((m) => !query || `${m.model_id} ${m.display_name || ''} ${m.provider || ''}`.toLowerCase().includes(query))
      .sort((a, b) => (b.requests || 0) - (a.requests || 0) || String(a.model_id).localeCompare(String(b.model_id)));
    setText(count, t('models.count', { n: fmtInt(list.length) }));
    if (!list.length) {
      tableSlot.appendChild(emptyState(t('models.empty')));
      return;
    }
    const head = el(
      'tr',
      null,
      ['models.col.model', 'models.col.provider'].map((k) => el('th', null, t(k))),
      ['models.col.input', 'models.col.output', 'models.col.cacheRead', 'models.col.cacheWrite', 'models.col.nominal', 'models.col.effective'].map((k) => el('th', { class: 'num' }, t(k))),
      el('th', null, t('models.override')),
      el('th', { class: 'num' }, t('models.col.requests'))
    );
    const rows = list.slice(0, 400).map((m) => {
      const eff = ov[m.model_id] || m.effective_context_window || m.context_window;
      return el(
        'tr',
        null,
        el(
          'td',
          null,
          el('div', { class: 'row', style: { flexWrap: 'nowrap' } }, el('span', { class: 'cell-trunc mono', title: m.model_id }, m.display_name && m.display_name !== m.model_id ? m.display_name : m.model_id), m.is_custom ? badge(t('models.custom'), 'cyan') : null)
        ),
        el('td', null, m.provider ? badge(m.provider) : '--'),
        el('td', { class: 'num' }, price(m.input_per_1m)),
        el('td', { class: 'num' }, price(m.output_per_1m)),
        el('td', { class: 'num' }, price(m.cache_read_per_1m)),
        el('td', { class: 'num' }, price(m.cache_write_per_1m)),
        el('td', { class: 'num' }, fmtWindow(m.context_window)),
        el('td', { class: 'num' + (ov[m.model_id] ? ' t-accent' : '') }, fmtWindow(eff)),
        el('td', null, overrideInput(m)),
        el('td', { class: 'num', title: m.requests ? `${fmtTokens(m.total_tokens)} ${t('unit.tokens')}` : '' }, m.requests ? fmtInt(m.requests) : '--')
      );
    });
    tableSlot.appendChild(el('table', { class: 'tbl' }, el('thead', null, head), el('tbody', null, rows)));
  }

  async function load() {
    error = null;
    try {
      const res = await get('/api/models', { ...eraParams(), includeProbes: state.prefs.showProbes ? 1 : 0, includeRawHops: state.prefs.showRawHops ? 1 : 0 });
      models = Array.isArray(res) ? res : res.models || res.items || [];
    } catch (err) {
      error = err.message;
    }
    renderTable();
  }

  renderTable();
  load();
  if (!state.data.settings) {
    get('/api/settings').then((s) => setData('settings', s)).catch(() => null); // intentional: overrides stay empty until settings load
  }

  return {
    update(keys) {
      if (keys.includes('data.settings') || keys.includes('prefs.currency')) renderTable();
      if (keys.includes('prefs.era')) load();
    },
    onSync: load,
  };
}

export default { id: 'models', mount };

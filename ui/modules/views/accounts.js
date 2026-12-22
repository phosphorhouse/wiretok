/* Accounts & Quotas: comparable account cards, live 5h / 7d gauges, compare table, plan editor. */
import { el, clear, setText } from '../dom.js';
import { icon } from '../../icons.js';
import { getFirst, patch } from '../api.js';
import { state, t, setData, filterParams } from '../store.js';
import { card, badge, button, iconButton, bar, emptyState, skeletonLines, confidenceBadge, segmented } from '../ui.js';
import { toast, modal } from '../toasts.js';
import { fmtTokens, fmtInt, fmtPct, fmtMoney, fmtCost, fmtMult, fmtCountdown, harnessName, shortModel } from '../format.js';

const n = (v) => (v === null || v === undefined || v === '' ? null : Number(v));

function quotaGauge(label, remaining, resetAt, countdowns) {
  const rem = n(remaining);
  if (rem === null) return null;
  const used = Math.max(0, Math.min(100, 100 - rem));
  const tone = used >= 85 ? 'crit' : used >= 65 ? 'warn' : '';
  const reset = el('span', { class: 'mono' });
  if (resetAt) countdowns.push([reset, resetAt]);
  return el(
    'div',
    { class: 'gauge' },
    el('div', { class: 'gauge-top' }, el('span', null, label), el('span', null, el('b', null, fmtPct(used)), ' ', resetAt ? el('span', null, '· ', reset) : null)),
    bar(used, tone)
  );
}

function metric(label, value, cls = '') {
  return el('div', { class: 'metric' }, el('div', { class: 'm-label' }, label), el('div', { class: `m-value ${cls}`.trim() }, value));
}

function planLabel(a) {
  const type = a.plan_type || 'api';
  const fee = n(a.monthly_fee_usd);
  return type === 'subscription' && fee ? `${t('plan.subscription')} · ${fmtMoney(fee)}` : t('plan.' + type);
}

/** `masked` is how this account was shown. Its ID means something else after a switch of the masking. */
function editPlan(account, masked, onSaved) {
  const name = account.display_name || account.account_id;
  const planSeg = segmented({
    id: 'seg-plan-type',
    label: t('accounts.planType'),
    value: account.plan_type || 'api',
    options: ['api', 'subscription', 'free'].map((v) => ({ value: v, label: t('plan.' + v) })),
  });
  const field = (label, input) => el('label', { class: 'field' }, el('span', null, label), input);
  const numInput = (value) => el('input', { class: 'input', type: 'number', min: '0', step: '0.01', inputmode: 'decimal', value: value ?? '' });
  const labelIn = el('input', { class: 'input', type: 'text', value: account.display_name || '', maxlength: '80' });
  const feeIn = numInput(account.monthly_fee_usd);
  const dailyIn = numInput(account.daily_budget_usd);
  const monthlyIn = numInput(account.monthly_budget_usd);
  const save = el('button', { type: 'button', class: 'btn btn-primary' }, t('action.save'));
  const cancel = el('button', { type: 'button', class: 'btn' }, t('action.cancel'));
  const layer = modal({
    title: t('accounts.editTitle', { name }),
    body: [field(t('accounts.planType'), planSeg), field(t('accounts.label'), labelIn), field(t('accounts.monthlyFee'), feeIn), el('div', { class: 'row' }, el('div', { class: 'grow' }, field(t('accounts.dailyBudget'), dailyIn)), el('div', { class: 'grow' }, field(t('accounts.monthlyBudget'), monthlyIn)))],
    actions: [cancel, save],
  });
  const num = (input) => (input.value === '' ? null : Math.max(0, Number(input.value)));
  const read = () => ({
    plan_type: planSeg.value,
    display_name: labelIn.value.trim() || null,
    monthly_fee_usd: num(feeIn),
    daily_budget_usd: num(dailyIn),
    monthly_budget_usd: num(monthlyIn),
  });
  const before = read();
  cancel.addEventListener('click', layer.close);
  save.addEventListener('click', async () => {
    const changes = Object.entries(read()).filter(([name, value]) => value !== before[name]);
    save.disabled = true;
    try {
      if (changes.length) await patch(`/api/accounts/${encodeURIComponent(account.account_id)}?privacyMask=${masked ? 1 : 0}`, Object.fromEntries(changes));
      toast(t('accounts.saved'), 'ok');
      layer.close();
      onSaved();
    } catch (err) {
      save.disabled = false;
      toast(t('error.generic', { e: err.message }), 'err');
    }
  });
}

function mount(root, ctx) {
  const selected = new Set();
  let query = '';
  let countdowns = [];

  const search = el('input', { class: 'input', type: 'search', placeholder: t('accounts.searchPlaceholder'), 'aria-label': t('accounts.searchPlaceholder') });
  search.addEventListener('input', () => {
    query = search.value.trim().toLowerCase();
    renderGrid();
  });
  const totals = el('span', { class: 't-3 fs-sm truncate' });
  const compareBtn = button(t('accounts.compare'), { iconName: 'columns-2', variant: 'primary', size: 'sm', testId: 'btn-compare' });
  const clearBtn = button(t('accounts.clearSelection'), { size: 'sm', variant: 'ghost', iconName: 'x' });
  const toolbar = el('div', { class: 'toolbar' }, el('div', { class: 'search-box' }, icon('search', { size: 14 }), search), totals, el('span', { class: 'grow' }), clearBtn, compareBtn);
  const compareSlot = el('div');
  const grid = el('div', { class: 'acct-grid', 'data-testid': 'acct-grid' });
  root.append(toolbar, compareSlot, grid);

  let comparing = false;
  compareBtn.addEventListener('click', () => {
    comparing = !comparing;
    renderCompare();
    if (comparing) compareSlot.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
  });
  clearBtn.addEventListener('click', () => {
    selected.clear();
    comparing = false;
    renderGrid();
    renderCompare();
  });

  const accounts = () => {
    const list = state.data.accounts?.accounts || [];
    return list.filter((a) => !query || `${a.display_name || ''} ${a.account_id} ${a.source_tool} ${a.provider || ''}`.toLowerCase().includes(query));
  };

  function renderToolbar() {
    const data = state.data.accounts;
    const list = data?.accounts || [];
    const tot = data?.totals || (list.length
      ? {
          account_count: list.length,
          api_list_cost_usd: list.reduce((s, a) => s + Number(a.api_list_cost_usd || 0), 0),
          effective_paid_usd: list.reduce((s, a) => s + Number(a.effective_paid_usd ?? a.billed_cost_usd ?? 0), 0),
        }
      : null);
    const missing = list.reduce((sum, a) => sum + (a.unpriced_requests || 0), 0);
    const unbilled = list.reduce((sum, a) => sum + (a.unbilled_requests || 0), 0);
    const requests = list.reduce((sum, a) => sum + a.total_requests, 0);
    setText(totals, tot ? t('accounts.totals', { n: fmtInt(tot.account_count), v: fmtCost(tot.api_list_cost_usd, missing, requests), p: fmtCost(tot.effective_paid_usd ?? tot.billed_cost_usd, unbilled, requests) }) : '');
    compareBtn.disabled = selected.size < 2;
    setText(compareBtn.lastChild, selected.size >= 2 ? t('accounts.compareN', { n: selected.size }) : t('accounts.compare'));
    clearBtn.hidden = selected.size === 0;
    compareBtn.title = selected.size < 2 ? t('accounts.selectHint') : '';
  }

  function accountCard(a) {
    const isSel = selected.has(a.account_id);
    const masked = state.data.accounts.privacyMask;
    const selBtn = iconButton(isSel ? 'circle-check' : 'circle-dot', t('accounts.select'), {
      pressed: isSel,
      onClick: () => {
        if (selected.has(a.account_id)) selected.delete(a.account_id);
        else selected.add(a.account_id);
        renderGrid();
        if (comparing) renderCompare();
      },
    });
    const editBtn = iconButton('pencil', t('accounts.edit'), { onClick: () => editPlan(a, masked, () => ctx.refresh()) });
    const gauges = [quotaGauge(t('accounts.quota5h'), a.quota_5h_remaining_pct, a.quota_5h_reset_at, countdowns), quotaGauge(t('accounts.quota7d'), a.quota_7d_remaining_pct, a.quota_7d_reset_at, countdowns)].filter(Boolean);
    const tops = (a.top_models || []).slice(0, 3);
    return el(
      'article',
      { class: 'card acct-card' + (isSel ? ' selected' : ''), 'data-account': a.account_id },
      el(
        'div',
        { class: 'acct-head' },
        el('div', { class: 'acct-id' }, el('span', { class: 'acct-name pii', title: a.display_name || a.account_id }, a.display_name || a.account_id), el('span', { class: 'acct-src' }, [harnessName(a.source_tool), a.provider].filter(Boolean).join(' · '))),
        editBtn,
        selBtn
      ),
      el(
        'div',
        { class: 'row' },
        badge(planLabel(a), a.plan_type === 'subscription' ? 'accent' : ''),
        a.detected_plan ? badge(a.detected_plan, 'cyan', { iconName: 'scan-line' }) : null,
        confidenceBadge(a.is_user_configured ? 'manual' : a.detected_tier_confidence, a.detected_tier_source),
        a.fast_tier ? badge(t('accounts.fastTier'), 'amber', { iconName: 'zap' }) : null
      ),
      gauges.length ? el('div', { class: 'stack', style: { gap: '10px' } }, gauges) : el('p', { class: 't-3 fs-xs' }, t('accounts.noQuota')),
      el(
        'div',
        { class: 'metric-grid' },
        metric(t('accounts.apiList'), fmtCost(a.api_list_cost_usd, a.unpriced_requests, a.total_requests)),
        metric(t('accounts.paid'), fmtCost(a.effective_paid_usd ?? a.billed_cost_usd, a.unbilled_requests, a.total_requests)),
        metric(t('accounts.mult'), fmtMult(a.list_value_multiplier), 't-accent'),
        metric(t('accounts.cacheHit'), fmtPct(a.cache_hit_pct, 1)),
        metric(t('accounts.burn'), a.burn_rate_tok_min ? `${fmtTokens(a.burn_rate_tok_min)}/min` : '--'),
        metric(t('accounts.tokens'), fmtTokens(a.total_tokens))
      ),
      tops.length
        ? el('div', { class: 'stack', style: { gap: '4px' } }, el('span', { class: 'section-label' }, t('accounts.topModels')), tops.map((m) => el('div', { class: 'hbar-top' }, el('span', { class: 'hbar-name' }, shortModel(m.model_id)), el('span', { class: 'hbar-val' }, `${fmtTokens(m.total_tokens)} · ${fmtCost(m.api_list_cost_usd, m.unpriced_requests, m.requests)}`))))
        : null
    );
  }

  function renderGrid() {
    countdowns = [];
    clear(grid);
    const data = state.data.accounts;
    if (!data) {
      grid.append(...Array.from({ length: 3 }, () => card({ body: skeletonLines(5) })));
      renderToolbar();
      return;
    }
    const list = accounts();
    if (!list.length) {
      grid.appendChild(card({ body: emptyState(t('accounts.empty'), { withArt: true }) }));
    } else {
      for (const a of list) grid.appendChild(accountCard(a));
    }
    tickCountdowns();
    renderToolbar();
  }

  function renderCompare() {
    clear(compareSlot);
    if (!comparing || selected.size < 2) {
      comparing = false;
      return;
    }
    const list = (state.data.accounts?.accounts || []).filter((a) => selected.has(a.account_id));
    const rows = [
      [t('accounts.plan'), (a) => planLabel(a)],
      [t('accounts.quota5h'), (a) => (n(a.quota_5h_remaining_pct) === null ? '--' : t('accounts.used', { p: fmtPct(100 - a.quota_5h_remaining_pct) }))],
      [t('accounts.quota7d'), (a) => (n(a.quota_7d_remaining_pct) === null ? '--' : t('accounts.used', { p: fmtPct(100 - a.quota_7d_remaining_pct) }))],
      [t('accounts.apiList'), (a) => fmtCost(a.api_list_cost_usd, a.unpriced_requests, a.total_requests)],
      [t('accounts.paid'), (a) => fmtCost(a.effective_paid_usd ?? a.billed_cost_usd, a.unbilled_requests, a.total_requests)],
      [t('accounts.mult'), (a) => fmtMult(a.list_value_multiplier)],
      [t('accounts.cacheHit'), (a) => fmtPct(a.cache_hit_pct, 1)],
      [t('accounts.burn'), (a) => (a.burn_rate_tok_min ? `${fmtTokens(a.burn_rate_tok_min)}/min` : '--')],
      [t('accounts.requests'), (a) => fmtInt(a.total_requests)],
      [t('accounts.tokens'), (a) => fmtTokens(a.total_tokens)],
      [t('accounts.topModels'), (a) => (a.top_models || []).slice(0, 2).map((m) => shortModel(m.model_id)).join(', ') || '--'],
    ];
    const table = el(
      'table',
      { class: 'tbl compare-tbl' },
      el('thead', null, el('tr', null, el('th', null, t('accounts.metric')), list.map((a) => el('th', { class: 'num pii' }, a.display_name || a.account_id)))),
      el('tbody', null, rows.map(([label, fn]) => el('tr', null, el('td', null, label), list.map((a) => el('td', { class: 'num' }, fn(a))))))
    );
    compareSlot.appendChild(card({ title: t('accounts.compareTitle'), cls: 'mt-0', body: el('div', { class: 'table-wrap' }, table), actions: iconButton('x', t('action.close'), { onClick: () => { comparing = false; renderCompare(); } }) }));
    compareSlot.firstChild.style.marginBottom = 'var(--gap)';
  }

  function tickCountdowns() {
    for (const [node, iso] of countdowns) {
      if (node.isConnected) setText(node, t('quota.resetsIn', { t: fmtCountdown(iso) }));
    }
  }

  async function ensureData() {
    if (state.data.accounts) return;
    try {
      setData('accounts', await getFirst(['/api/accounts/compare', '/api/accounts'], filterParams()));
    } catch (err) {
      clear(grid).appendChild(card({ body: emptyState(t('error.generic', { e: err.message }), { action: button(t('action.retry'), { onClick: () => ensureData() }) }) }));
    }
  }

  renderGrid();
  ensureData();
  const timer = setInterval(() => !document.hidden && tickCountdowns(), 1000);

  return {
    update(keys) {
      if (keys.some((k) => k === 'data.accounts' || k === 'prefs.currency')) {
        renderGrid();
        if (comparing) renderCompare();
      }
    },
    destroy() {
      clearInterval(timer);
    },
  };
}

export default { id: 'accounts', mount };

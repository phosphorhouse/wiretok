/* Overview: context window hero, recent sessions, KPI bento, harness bar, heatmap, burn rate, top models. */
import { checkIn } from './check-in.js';
import { warningStrip } from '../warnings.js';
import { el, clear, setText } from '../dom.js';
import { icon } from '../../icons.js';
import { get, post } from '../api.js';
import { state, setPrefs, t } from '../store.js';
import { springNumber } from '../motion.js';
import { normalizeSession, contextCard } from '../context.js';
import { sparkline, heatmap, hbars } from '../charts.js';
import { card, segmented, badge, button, bar, setBar, emptyState, skeletonLines, iconButton, attachTip, hideTip, kvList } from '../ui.js';
import { toast } from '../toasts.js';
import {
  fmtTokens, fmtInt, fmtPct, fmtMoney, fmtCost, fmtMult, fmtRelative, fmtMs, fmtSpeed,
  harnessName, shortModel, levelFor, HARNESS_IDS,
} from '../format.js';

function mount(root, ctx) {
  /* ---------------- context hero */
  const pinnedBadge = badge(t('ctx.pinned'), 'cyan', { iconName: 'pin' });
  const backLive = button(t('ctx.backToLive'), { size: 'sm', variant: 'ghost', iconName: 'radio', onClick: () => setPrefs({ pinnedSession: null }) });
  const viewReqs = button(t('ctx.viewRequests'), { size: 'sm', iconName: 'list', onClick: () => current && ctx.navigate('requests', { sessionId: current.id }) });
  const ctxActions = el('div', { class: 'card-actions' }, pinnedBadge, backLive, viewReqs);
  const ctxCard = contextCard({ actions: ctxActions });
  const hero = el('section', { class: 'card', tabindex: '-1', 'data-testid': 'ctx-hero' }, ctxCard);

  /* ---------------- sessions rail */
  const sessionList = el('ul', { class: 'session-list' });
  const countSeg = segmented({
    id: 'seg-recent',
    label: t('overview.recentCount'),
    value: String(state.prefs.recentLimit),
    options: ['3', '6', '12', '24'].map((v) => ({ value: v, label: v })),
    onChange: (v) => setPrefs({ recentLimit: Number(v) }),
  });
  const sessionsCard = card({ title: t('overview.sessions'), actions: countSeg, body: sessionList, testId: 'sessions-rail' });

  /* ---------------- KPI bento */
  const kpiDefs = [
    { key: 'requests', label: t('kpi.requests'), icon: 'activity', fmt: fmtInt, spark: 'requests' },
    { key: 'tokens', label: t('kpi.tokens'), icon: 'layers', fmt: (v) => fmtTokens(v), spark: 'total_tokens' },
    { key: 'cache', label: t('kpi.cacheHit'), icon: 'database', fmt: (v) => fmtPct(v, 1), spark: 'cache_hit_pct', tone: 'cyan' },
    { key: 'list', label: t('kpi.apiList'), icon: 'tag', fmt: (v) => fmtMoney(v, { compact: true }), spark: 'api_list_cost_usd' },
    { key: 'paid', label: t('kpi.paid'), icon: 'wallet', fmt: (v) => fmtMoney(v, { compact: true }), spark: 'billed_cost_usd', tone: 'cyan' },
    { key: 'mult', label: t('kpi.multiplier'), icon: 'trending-up', fmt: fmtMult, spark: null },
  ];
  const kpiNodes = {};
  let timingRows = [];
  const kpiRow = el(
    'div',
    { class: 'kpis', 'data-testid': 'kpi-row' },
    kpiDefs.map((d) => {
      const value = el('div', { class: 'kpi-value', 'data-testid': `kpi-${d.key}` }, '--');
      const sub = el('div', { class: 'kpi-sub' });
      if (d.key === 'requests') {
        sub.tabIndex = 0;
        attachTip(sub, () => kvList(timingRows));
      }
      const sparkSlot = el('div');
      kpiNodes[d.key] = { value, sub, sparkSlot, def: d };
      return el('section', { class: 'card kpi' }, el('div', { class: 'kpi-label' }, icon(d.icon, { size: 13 }), el('span', null, d.label)), value, sub, sparkSlot);
    })
  );

  /* ---------------- harness bar */
  const harnessBar = el('div', { class: 'harness-bar', 'data-testid': 'harness-bar' });
  const harnessCard = card({ title: t('overview.harnesses'), body: harnessBar, actions: button(t('nav.settings'), { size: 'sm', variant: 'ghost', iconName: 'sliders-horizontal', onClick: () => ctx.navigate('settings', { tab: 'collection' }) }) });

  /* ---------------- heatmap */
  const heatSlot = el('div');
  const heatLegendSlot = el('div');
  let heatMetric = 'tokens';
  const heatSeg = segmented({
    id: 'seg-heat',
    label: t('overview.heatMetric'),
    value: heatMetric,
    options: [
      { value: 'tokens', label: t('unit.tokensTitle') },
      { value: 'requests', label: t('unit.requestsTitle') },
    ],
    onChange: (v) => {
      heatMetric = v;
      renderHeat();
    },
  });
  const heatCard = card({ title: t('overview.heatmap'), sub: t('overview.heatmapSub'), actions: heatSeg, body: [heatSlot, el('div', { class: 'row mt-14' }, el('span', { class: 'grow' }), heatLegendSlot)], cls: 'span-8' });

  /* ---------------- burn rate */
  const burnMetrics = {};
  function metricGrid(defs) {
    return el('div', { class: 'metric-grid' }, defs.map(([key, label]) => {
      const value = el('div', { class: key === 'ttft' ? 'm-value burn-timing' : 'm-value' }, '--');
      burnMetrics[key] = value;
      return el('div', { class: 'metric' }, el('div', { class: 'm-label', title: label }, label), value);
    }));
  }
  const burnGrid = metricGrid([
    ['tokens5h', t('burn.tokens5h')],
    ['rate', t('burn.rate')],
    ['cost5h', t('burn.cost5h')],
    ['req5h', t('burn.requests5h')],
  ]);
  const periodGrid = metricGrid([
    ['savings', t('burn.cacheSavings')],
    ['ttft', t('timing4.burnLabel')],
  ]);
  const savingsBar = bar(0, 'cyan');
  const savingsNote = el('div', { class: 'gauge-top' });
  const burnCard = card({
    title: t('burn.title'), cls: 'span-4',
    body: [burnGrid, el('hr', { class: 'divider' }), el('h3', { class: 'section-label' }, t('burn.period')),
      periodGrid, el('div', { class: 'gauge mt-8' }, savingsNote, savingsBar)],
  });

  /* ---------------- top models + sources */
  const modelsSlot = el('div');
  const modelsCard = card({ title: t('overview.topModels'), body: modelsSlot, cls: 'span-7', actions: button(t('nav.models'), { size: 'sm', variant: 'ghost', iconName: 'box', onClick: () => ctx.navigate('models') }) });
  const sourcesSlot = el('div');
  const sourcesCard = card({ title: t('overview.bySource'), body: sourcesSlot, cls: 'span-5' });

  const stale = el('p', { class: 'notice span-12', role: 'status', hidden: true }, t('overview.stale'));
  const briefing = checkIn({ navigate: ctx.navigate, hero });
  const warnings = warningStrip(ctx);
  const grid = el(
    'div',
    { class: 'grid' },
    stale,
    warnings.root,
    briefing.root,
    el('div', { class: 'span-12 ctx-split' }, hero, sessionsCard),
    el('div', { class: 'span-12' }, kpiRow),
    el('div', { class: 'span-12' }, harnessCard),
    heatCard,
    burnCard,
    modelsCard,
    sourcesCard
  );
  root.appendChild(grid);

  let current = null;
  let syncStatus = null;

  /* ---------------- renderers */
  function renderContext(selectionOnly = false) {
    const live = state.data.live;
    if (!live) {
      ctxCard.update(null);
      clear(sessionList).appendChild(skeletonLines(4));
      pinnedBadge.hidden = backLive.hidden = true;
      viewReqs.disabled = true;
      return;
    }
    const active = (live.activeSessions || []).map(normalizeSession).filter(Boolean);
    const recent = (live.recentSessions || []).map(normalizeSession).filter(Boolean);
    const activeIds = new Set(active.map((s) => s.id));
    const all = [...active, ...recent];
    const pinned = state.prefs.pinnedSession;
    current = (pinned && all.find((s) => s.id === pinned)) || active[0] || recent[0] || null;
    ctxCard.update(current);
    const isPinned = Boolean(pinned && current && current.id === pinned);
    pinnedBadge.hidden = !isPinned;
    backLive.hidden = !isPinned;
    viewReqs.disabled = !current;

    if (selectionOnly) {
      for (const btn of sessionList.querySelectorAll('button')) {
        btn.setAttribute('aria-pressed', String(btn.dataset.session === current?.id));
      }
      return;
    }
    const focusId = sessionList.contains(document.activeElement) ? document.activeElement.dataset.session : null;
    clear(sessionList);
    const shown = all.slice(0, Math.max(state.prefs.recentLimit, active.length));
    if (!shown.length) {
      sessionList.appendChild(el('li', null, emptyState(t('overview.noSessions'), { withArt: true })));
      return;
    }
    for (const s of shown) {
      const lvl = levelFor(s.pct, s.warn, s.crit);
      const running = activeIds.has(s.id) && !state.paused;
      const pctBar = bar(s.pct, lvl === 'ok' ? '' : lvl);
      sessionList.appendChild(
        el(
          'li',
          null,
          el(
            'button',
            {
              type: 'button',
              class: 'session-item',
              dataset: { session: s.id },
              'aria-pressed': current && current.id === s.id ? 'true' : 'false',
              title: s.title,
              onclick: () => setPrefs({ pinnedSession: s.id }),
            },
            el('span', { class: `dot ${running ? 'ok live' : 'idle'}` }),
            el(
              'span',
              { class: 'session-main' },
              el('span', { class: 'session-title pii' }, s.title),
              el('span', { class: 'session-meta' }, [harnessName(s.source), shortModel(s.model), fmtRelative(s.lastEventAt)].filter((x) => x && x !== '--').join(' · '))
            ),
            el('span', { class: 'session-pct' }, s.window ? fmtPct(s.pct) : '--', pctBar)
          )
        )
      );
    }
    if (focusId) {
      const buttons = sessionList.querySelectorAll('button');
      Array.from(buttons).find(btn => btn.dataset.session === focusId)?.focus({ preventScroll: true });
    }
  }

  function renderKpis() {
    const ov = state.data.overview;
    if (!ov) return;
    const k = ov.kpis || {};
    const p50 = k.p50_ttft_ms ?? k.p50TtftMs;
    const avg = k.avg_ttft_ms ?? k.avgTtftMs;
    timingRows = [
      ['p50 TTFT', fmtMs(p50)],
      ['p95 TTFT', fmtMs(k.p95_ttft_ms ?? k.p95TtftMs)],
      [t('timing4.avgTtft'), fmtMs(avg)],
      [t('timing4.measuredSpeed'), fmtPct(k.measured_speed_pct ?? k.measuredSpeedPct, 1)],
      [t('timing4.avgQueue'), fmtMs(k.avg_queue_wait_ms ?? k.avgQueueWaitMs, { allowZero: true })],
      [t('timing4.p50Reasoning'), fmtMs(k.p50_reasoning_ms ?? k.p50ReasoningMs)],
    ];
    kpiNodes.requests.sub.setAttribute('aria-label', timingRows.map(([label, value]) => `${label}: ${value}`).join('; '));
    const values = {
      requests: k.totalRequests ?? k.requests,
      tokens: k.totalTokens,
      cache: k.cacheHitPct,
      list: k.apiListCostUsd,
      paid: k.effectivePaidUsd ?? k.billedCostUsd,
      mult: k.listValueMultiplier,
    };
    const subs = {
      requests: p50 != null ? `p50 TTFT ${fmtMs(p50)}` : avg != null ? t('kpi.sub.ttft', { v: fmtMs(avg) }) : t('kpi.sub.period'),
      tokens: t('kpi.sub.io', { i: fmtTokens(k.inputTokens), o: fmtTokens(k.outputTokens) }),
      cache: t('kpi.sub.cacheRead', { v: fmtTokens(k.cacheReadTokens) }),
      list: k.unpriced_requests ? t('cost.missing', { n: fmtInt(k.unpriced_requests) }) : t('kpi.sub.avgReq', { v: fmtMoney(k.avgCostPerRequestUsd) }),
      paid: k.unbilled_requests ? t('cost.missing', { n: fmtInt(k.unbilled_requests) }) : Number(k.subscriptionFeesUsd) > 0 ? t('kpi.sub.subs', { v: fmtMoney(k.subscriptionFeesUsd) }) : t('kpi.sub.metered'),
      mult: k.unpriced_requests ? t('cost.incomplete') : values.mult ? t('kpi.sub.mult') : t('kpi.sub.multNone'),
    };
    const series = (ov.timeseries || []).slice(-30);
    for (const [key, node] of Object.entries(kpiNodes)) {
      const v = values[key];
      const missing = key === 'list' ? k.unpriced_requests : key === 'paid' ? k.unbilled_requests : 0;
      setText(node.value, missing === values.requests && missing > 0 ? t('wire4.unknown') : v == null ? '--' : node.def.fmt(v));
      setText(node.sub, subs[key]);
      node.sub.classList.toggle('t-amber', missing > 0);
      if (!node.def.spark) continue;
      const points = series.map(d => d[node.def.spark]);
      const pointKey = points.join(',');
      if (node.renderedPoints !== pointKey) {
        node.renderedPoints = pointKey;
        node.sparkSlot.replaceChildren(sparkline(points, { cls: node.def.tone || '' }));
      }
    }
  }

  async function loadSyncStatus() {
    try {
      syncStatus = await get('/api/sync/status');
    } catch {
      syncStatus = null;
    }
    renderHarnesses();
  }

  function renderHarnesses() {
    const ov = state.data.overview;
    const live = state.data.live;
    const disabled = new Set(syncStatus?.sources?.filter((s) => s.enabled === false).map((s) => s.id) || state.data.settings?.disabled_sources || state.data.health?.disabledSources || []);
    const counts = new Map((ov?.bySource || []).map((s) => [s.source_tool, s.requests]));
    const detected = new Map((syncStatus?.sources || []).map((s) => [s.id, s]));
    const activeSources = new Set((live?.activeSessions || []).map((s) => (s.source_tool || '').replace(/-(ide|cli)$/, '')));
    const ids = HARNESS_IDS.filter((id) => counts.has(id) || detected.get(id)?.detected || counts.has(id + '-ide') || counts.has(id + '-cli'));
    clear(harnessBar);
    if (!ids.length) {
      harnessBar.appendChild(el('p', { class: 't-3 fs-sm' }, t('overview.noHarness')));
      return;
    }
    for (const id of ids) {
      const paused = disabled.has(id) || state.paused;
      const count = (counts.get(id) || 0) + (counts.get(id + '-ide') || 0) + (counts.get(id + '-cli') || 0);
      const dotCls = paused ? 'dot idle' : activeSources.has(id) ? 'dot ok live' : count ? 'dot warn' : 'dot idle';
      const toggle = iconButton(disabled.has(id) ? 'play' : 'pause', disabled.has(id) ? t('harness.resume', { n: harnessName(id) }) : t('harness.pause', { n: harnessName(id) }), {
        size: 13,
        onClick: async () => {
          try {
            await post('/api/sync/source', { source: id, enabled: disabled.has(id) });
            toast(disabled.has(id) ? t('harness.resumed', { n: harnessName(id) }) : t('harness.paused', { n: harnessName(id) }), 'ok');
            loadSyncStatus();
          } catch (err) {
            toast(t('error.generic', { e: err.message }), 'err');
          }
        },
      });
      harnessBar.appendChild(el('span', { class: 'harness-pill' + (paused ? ' paused' : '') }, el('span', { class: dotCls }), el('span', null, harnessName(id)), el('span', { class: 'count' }, fmtInt(count)), toggle));
    }
  }

  function renderHeat() {
    const days = state.data.heat;
    if (!days) {
      heatSlot.replaceChildren(skeletonLines(3));
      return;
    }
    const { node, legend } = heatmap(days, { metric: heatMetric });
    heatSlot.replaceChildren(node);
    heatLegendSlot.replaceChildren(legend);
  }

  function renderBurn() {
    const ov = state.data.overview;
    if (!ov) return;
    const r = ov.rolling5h || {};
    const k = ov.kpis || {};
    springNumber(burnMetrics.tokens5h, r.tokens, (v) => fmtTokens(v));
    springNumber(burnMetrics.rate, r.burn_rate_tok_min, (v) => `${fmtTokens(v)}/min`);
    setText(burnMetrics.cost5h, fmtCost(r.api_list_cost_usd, r.unpriced_requests, r.requests));
    springNumber(burnMetrics.req5h, r.requests, fmtInt);
    setText(burnMetrics.savings, fmtCost(k.cacheSavingsUsd, k.unpriced_requests, k.totalRequests));
    savingsNote.hidden = savingsBar.hidden = Boolean(k.unpriced_requests);
    setText(burnMetrics.ttft, `${fmtMs(k.p50_ttft_ms ?? k.p50TtftMs)} · ${fmtSpeed(k.p50_tps ?? k.p50Tps)}`);
    burnMetrics.ttft.title = t('timing4.burnScope');
    const list = Number(k.apiListCostUsd) || 0;
    const saved = Number(k.cacheSavingsUsd) || 0;
    const share = list + saved > 0 ? (saved / (list + saved)) * 100 : 0;
    savingsNote.replaceChildren(el('span', null, t('burn.savedShare')), el('b', null, fmtPct(share, 1)));
    setBar(savingsBar, share, 'cyan');
  }

  function renderModels() {
    const ov = state.data.overview;
    if (!ov) {
      modelsSlot.replaceChildren(skeletonLines(5));
      sourcesSlot.replaceChildren(skeletonLines(4));
      return;
    }
    const models = (ov.byModel || []).slice().sort((a, b) => (b.total_tokens || 0) - (a.total_tokens || 0)).slice(0, 8);
    modelsSlot.replaceChildren(
      models.length
        ? hbars(models.map((m) => ({ label: shortModel(m.display_name || m.model_id), value: m.total_tokens, display: `${fmtTokens(m.total_tokens)} · ${fmtCost(m.api_list_cost_usd, m.unpriced_requests, m.requests)}` })))
        : emptyState(t('empty.noData'))
    );
    const sources = (ov.bySource || []).slice().sort((a, b) => (b.total_tokens || 0) - (a.total_tokens || 0)).slice(0, 8);
    sourcesSlot.replaceChildren(
      sources.length
        ? hbars(sources.map((s) => ({ label: harnessName(s.source_tool), value: s.total_tokens, display: `${fmtTokens(s.total_tokens)} · ${fmtPct(s.cache_hit_pct)} ${t('unit.cache')}` })), { tone: 'cyan' })
        : emptyState(t('empty.noData'))
    );
  }

  function renderStatus() {
    stale.hidden = !state.data.overviewError && !state.data.liveError;
  }

  function renderAll() {
    renderStatus();
    renderContext();
    renderKpis();
    renderHarnesses();
    renderHeat();
    renderBurn();
    renderModels();
  }

  renderAll();
  loadSyncStatus();
  const etaTimer = setInterval(() => !document.hidden && renderContext(), 30000);

  return {
    update(keys) {
      briefing.update(keys);
      warnings.update(keys);
      if (keys.includes('data.overviewError') || keys.includes('data.liveError')) renderStatus();
      if (keys.some((k) => k === 'prefs.currency' || k === 'data.settings' || k === 'data.live' || k === 'prefs.pinnedSession' || k === 'status.paused' || k === 'prefs.recentLimit')) {
        renderContext(keys.length === 1 && keys[0] === 'prefs.pinnedSession');
      }
      if (keys.includes('prefs.recentLimit')) countSeg.set(String(state.prefs.recentLimit));
      if (keys.some((k) => k === 'data.overview' || k === 'prefs.currency')) {
        renderKpis();
        renderBurn();
        renderModels();
        renderHarnesses();
      }
      if (keys.some((k) => k === 'data.heat' || k === 'prefs.theme')) renderHeat();
      if (keys.some((k) => k === 'data.settings' || k === 'data.health' || k === 'status.paused')) renderHarnesses();
    },
    onEvent(type) {
      if (type === 'status') loadSyncStatus();
    },
    destroy() {
      briefing.destroy();
      clearInterval(etaTimer);
      hideTip();
    },
  };
}

export default { id: 'overview', mount };

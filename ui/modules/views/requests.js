/* Requests log: filterable dense telemetry table, CSV/JSON export, and slide-over Request Inspector. */
import { requestEvidence } from './identity.js';
import { el, clear, setText, safeJson, debounce } from '../dom.js';
import { icon } from '../../icons.js';
import { get, downloadUrl } from '../api.js';
import { state, setPrefs, filterParams, t } from '../store.js';
import {
  card, toggleRow, badge, button, iconButton, emptyState, skeletonLines, kvList,
} from '../ui.js';
import { toast, drawer } from '../toasts.js';
import { miniTimingBar } from '../charts.js';
import {
  fmtTokens, fmtInt, fmtPct, fmtMoney, fmtMult, fmtMs, fmtSpeed, fmtDateTime,
  harnessName, shortModel, HARNESS_IDS,
} from '../format.js';

const PAGE_SIZE = 100;

function numOrNull(v) {
  if (v === null || v === undefined || v === '') return null;
  const n = Number(v);
  return Number.isFinite(n) ? n : null;
}

function rowTotalTokens(r) {
  const direct = numOrNull(r.total_tokens);
  if (direct !== null) return direct;
  const sum =
    (Number(r.input_tokens) || 0) +
    (Number(r.output_tokens) || 0) +
    (Number(r.cache_read_tokens) || 0) +
    (Number(r.cache_write_tokens) || 0) +
    (Number(r.reasoning_tokens) || 0);
  return sum;
}

function isErrorRow(r) {
  const code = numOrNull(r.status_code);
  if (code !== null && code >= 400) return true;
  const s = String(r.status || '').toLowerCase();
  return /^(error\b|failed$|timeout$|aborted$|[45]\d\d$)/.test(s);
}

function statusBadge(r) {
  const rawStatus = String(r.status || '').trim();
  const code = numOrNull(/^(?:error:)?([45]\d\d)$/i.exec(rawStatus)?.[1] ?? r.status_code);
  const err = isErrorRow(r);
  const label = err
    ? code !== null && code >= 400
      ? `${t('requests.statusError')} ${code}`
      : t('requests.statusError')
    : code !== null && code >= 200 && code < 300
    ? `${t('requests.statusOk')} ${code}`
    : rawStatus && rawStatus.toLowerCase() !== 'ok'
    ? rawStatus
    : t('requests.statusOk');
  return badge(label, err ? 'coral' : 'accent', {
    iconName: err ? 'circle-x' : 'circle-check',
  });
}

function hopBadge(hop) {
  if (!hop) return null;
  const count = Number(hop.count) || 1;
  const src = hop.source_tool ? harnessName(hop.source_tool) : '';
  const detail = [
    src,
    hop.provider && hop.provider !== 'unknown' ? hop.provider : '',
    hop.combo_name || '',
  ].filter(Boolean).join(' · ');
  const label = count > 1 ? `+${count}` : t('requests.hopShort');
  return badge(label, 'cyan', {
    iconName: 'git-merge',
    title: detail ? t('requests.hopTitleDetail', { n: count, d: detail }) : t('requests.hopTitle', { n: count }),
  });
}

function kvSection(title, entries) {
  return el(
    'section',
    { class: 'kv-section' },
    el('h4', null, title),
    kvList(entries)
  );
}

function fmtTpot(v) {
  const n = numOrNull(v);
  if (n === null || n <= 0) return '--';
  return `${n >= 100 ? Math.round(n) : n.toFixed(1)} ms/tok`;
}

function timingPhases(req) {
  const queue = Math.max(0, numOrNull(req.queue_wait_ms) ?? 0);
  const ttfr = numOrNull(req.ttfr_ms);
  const ttft = numOrNull(req.ttft_ms);
  const first = ttfr == null || (ttft != null && ttft < ttfr) ? ttft : ttfr;
  const answer = numOrNull(req.ttfa_ms);
  const reasoning = numOrNull(req.reasoning_duration_ms) ?? (answer != null && ttfr != null ? Math.max(0, answer - ttfr) : 0);
  const tool = Math.max(0, numOrNull(req.tool_duration_ms) ?? 0);
  // OmniRoute's stored TTFT and latency already exclude queue and added wait.
  const includedQueue = req.source_tool === 'omniroute' ? 0 : queue;
  const firstMark = first ?? (answer == null ? null : Math.max(0, answer - reasoning));
  const wait = firstMark == null ? 0 : Math.max(0, firstMark - includedQueue);
  const decodeStart = Math.max(answer ?? 0, (firstMark ?? 0) + reasoning);
  const decode = firstMark == null ? 0 : Math.max(0, (numOrNull(req.latency_ms) ?? 0) - decodeStart - tool);
  return [
    { label: t('timing4.queue'), ms: queue, color: 'var(--text-3)' },
    { label: first == null ? 'TTFA' : first === ttfr ? 'TTFR' : 'TTFT', ms: wait, color: 'var(--cyan)' },
    { label: t('requests.inspector.reasoning'), ms: reasoning, color: 'var(--amber)' },
    { label: t('timing4.decode'), ms: decode, color: 'var(--accent)' },
    { label: t('timing4.tool'), ms: tool, color: 'var(--coral)' },
  ].filter((phase) => phase.ms > 0);
}

async function copyText(text) {
  if (!text) return;
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(text);
    } else {
      const ta = el('textarea', { value: text, style: { position: 'fixed', opacity: '0' } });
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      ta.remove();
    }
    toast(t('action.copied'), 'ok');
  } catch {
    toast(t('error.generic', { e: 'clipboard' }), 'err');
  }
}

function mount(root, ctx, initialParams = {}) {
  let destroyed = false;
  let reqSeq = 0;
  let loading = false;
  let loadError = null;
  let rows = [];
  let total = 0;
  let page = 0;
  let cursors = [null];
  let hasNextCursor = false;
  let activeDrawer = null;
  let activeInspectorReq = null;

  function checkInScope(params) {
    if (!/^\d+$/.test(params.checkInRow) || !Number.isFinite(Date.parse(params.from)) || !Number.isFinite(Date.parse(params.to))) return null;
    return {
      checkInRow: params.checkInRow, from: params.from, to: params.to,
      sinceRow: /^\d+$/.test(params.sinceRow) ? params.sinceRow : undefined,
      throughRow: /^\d+$/.test(params.throughRow) ? params.throughRow : undefined,
    };
  }
  let scope = checkInScope(initialParams);
  const filters = {
    search: initialParams.search || initialParams.q || '',
    source: initialParams.source || '',
    model: initialParams.model || '',
    status: initialParams.status || '',
    sessionId: initialParams.sessionId || '',
  };

  /* ---------------- toolbar controls */
  const searchInput = el('input', {
    type: 'search',
    class: 'input',
    value: filters.search,
    placeholder: t('requests.searchPlaceholder'),
    'aria-label': t('requests.searchLabel'),
    'data-testid': 'req-search',
  });
  const searchBox = el('div', { class: 'search-box' }, icon('search', { size: 14 }), searchInput);

  const sourceSelect = el('select', {
    class: 'select',
    'aria-label': t('requests.sourceFilter'),
    'data-testid': 'req-source',
  });

  const modelSelect = el('select', {
    class: 'select',
    'aria-label': t('requests.modelFilter'),
    'data-testid': 'req-model',
  });

  const statusSelect = el(
    'select',
    {
      class: 'select',
      'aria-label': t('requests.statusFilter'),
      'data-testid': 'req-status',
    },
    el('option', { value: '' }, t('requests.statusAll')),
    el('option', { value: 'ok' }, t('requests.statusOk')),
    el('option', { value: 'error' }, t('requests.statusError'))
  );
  statusSelect.value = filters.status;

  const sessionChipSlot = el('div', { class: 'row' });

  const rawHopsToggle = toggleRow(t('requests.showRawHops'), {
    checked: Boolean(state.prefs.showRawHops),
    onChange: (next) => setPrefs({ showRawHops: next }),
  });

  const probesToggle = toggleRow(t('requests.showProbes'), {
    checked: Boolean(state.prefs.showProbes),
    onChange: (next) => setPrefs({ showProbes: next }),
  });

  const csvBtn = button(t('requests.exportCsv'), {
    iconName: 'download',
    size: 'sm',
    onClick: () => triggerExport('csv'),
    testId: 'req-export-csv',
  });
  const jsonBtn = button(t('requests.exportJson'), {
    iconName: 'download',
    size: 'sm',
    onClick: () => triggerExport('json'),
    testId: 'req-export-json',
  });

  const toolbar = el(
    'div',
    { class: 'toolbar', 'data-testid': 'req-toolbar' },
    searchBox,
    sourceSelect,
    modelSelect,
    statusSelect,
    sessionChipSlot,
    rawHopsToggle,
    probesToggle,
    el('div', { class: 'row', style: { marginLeft: 'auto' } }, csvBtn, jsonBtn)
  );

  /* ---------------- table + pager */
  const countLabel = el('span', { class: 'card-sub mono', 'data-testid': 'req-total' }, '--');
  const tableSlot = el('div', { 'data-testid': 'req-table-slot' });
  const pagerInfo = el('span', { class: 'mono' }, '--');
  const prevBtn = button(t('requests.prev'), {
    iconName: 'chevron-left',
    size: 'sm',
    onClick: () => {
      if (page <= 0) return;
      page -= 1;
      loadRequests();
    },
    testId: 'req-prev',
  });
  const nextBtn = button(t('requests.next'), {
    iconName: 'chevron-right',
    size: 'sm',
    onClick: () => {
      if (!canGoNext()) return;
      page += 1;
      loadRequests();
    },
    testId: 'req-next',
  });
  const pager = el(
    'div',
    { class: 'pager', 'data-testid': 'req-pager' },
    pagerInfo,
    el('div', { class: 'row' }, prevBtn, nextBtn)
  );

  const scopeBar = el('div', { class: 'check-filter', 'data-testid': 'check-filter' });
  function renderScope() {
    scopeBar.hidden = !scope;
    rawHopsToggle.hidden = probesToggle.hidden = Boolean(scope);
    if (!scope) return;
    scopeBar.replaceChildren(el('span', null, t('check.log', { from: fmtDateTime(scope.from), to: fmtDateTime(scope.to) }),
      scope.sinceRow && ` ${t('check.logLate')}`),
      iconButton('x', t('check.clear'), { testId: 'check-clear', onClick: () => ctx.navigate('requests') }));
  }
  renderScope();
  const mainCard = card({
    title: t('requests.title'),
    headExtra: countLabel,
    body: [scopeBar, toolbar, tableSlot, pager],
    testId: 'requests-card',
  });

  root.appendChild(mainCard);

  /* ---------------- filter option hydration */
  function syncSelectOptions() {
    const ov = state.data.overview || {};
    const seenSources = new Set(HARNESS_IDS);
    for (const s of ov.bySource || []) {
      if (s && s.source_tool) seenSources.add(String(s.source_tool));
    }
    for (const r of rows) {
      if (r && r.source_tool) seenSources.add(String(r.source_tool));
    }
    if (filters.source) seenSources.add(filters.source);

    const prevSource = filters.source;
    clear(sourceSelect);
    sourceSelect.appendChild(el('option', { value: '' }, t('requests.sourceAll')));
    for (const id of Array.from(seenSources)) {
      sourceSelect.appendChild(el('option', { value: id }, harnessName(id)));
    }
    sourceSelect.value = prevSource;

    const seenModels = new Set();
    for (const m of ov.byModel || []) {
      const id = m && (m.model_id || m.id || m.key);
      if (id) seenModels.add(String(id));
    }
    for (const r of rows) {
      const id = r && (r.model_id || r.raw_model || r.model_raw);
      if (id) seenModels.add(String(id));
    }
    if (filters.model) seenModels.add(filters.model);

    const prevModel = filters.model;
    clear(modelSelect);
    modelSelect.appendChild(el('option', { value: '' }, t('requests.modelAll')));
    for (const id of Array.from(seenModels).sort()) {
      modelSelect.appendChild(el('option', { value: id }, shortModel(id)));
    }
    modelSelect.value = prevModel;
  }

  function renderSessionChip() {
    clear(sessionChipSlot);
    if (!filters.sessionId) {
      sessionChipSlot.hidden = true;
      return;
    }
    sessionChipSlot.hidden = false;
    const dismissBtn = iconButton('x', t('requests.clearSession'), {
      size: 12,
      onClick: () => {
        filters.sessionId = '';
        resetPageAndLoad();
        ctx.navigate('requests');
      },
      testId: 'req-session-clear',
    });
    const chip = el(
      'span',
      { class: 'chip', title: filters.sessionId, 'data-testid': 'req-session-chip' },
      el('span', { class: 'pii' }, t('requests.sessionChip', { id: filters.sessionId })),
      dismissBtn
    );
    sessionChipSlot.appendChild(chip);
  }

  /* ---------------- query & export helpers */
  function buildFilterQuery(extra = {}) {
    const q = filterParams({
      search: filters.search.trim() || undefined,
      source: filters.source || undefined,
      model: filters.model || undefined,
      status: filters.status || undefined,
      sessionId: filters.sessionId || undefined,
      ...(scope && { ...scope, includeProbes: 0, includeRawHops: 0 }),
      ...extra,
    });
    return q;
  }

  function triggerExport(format) {
    const url = downloadUrl('/api/export', buildFilterQuery({ format }));
    const a = el('a', {
      href: url,
      download: `wiretok-export.${format}`,
      rel: 'noopener',
      style: { display: 'none' },
    });
    document.body.appendChild(a);
    a.click();
    a.remove();
    toast(t('requests.exportStarted', { fmt: format.toUpperCase() }), 'info');
  }

  function canGoNext() {
    if (hasNextCursor) return true;
    return (page + 1) * PAGE_SIZE < total;
  }

  function hasActiveFilters() {
    return Boolean(scope || filters.search.trim() || filters.source || filters.model || filters.status || filters.sessionId);
  }

  function resetFilters() {
    filters.search = '';
    filters.source = '';
    filters.model = '';
    filters.status = '';
    filters.sessionId = '';
    searchInput.value = '';
    sourceSelect.value = '';
    modelSelect.value = '';
    statusSelect.value = '';
    renderSessionChip();
    resetPageAndLoad();
    ctx.navigate('requests');
  }

  function resetPageAndLoad() {
    page = 0;
    cursors = [null];
    hasNextCursor = false;
    loadRequests();
  }

  /* ---------------- data fetch */
  async function loadRequests({ silent = false } = {}) {
    const seq = ++reqSeq;
    loadError = null;
    if (!silent) {
      loading = true;
      renderTable();
    }
    const pageCursor = cursors[page];
    const query = buildFilterQuery({
      limit: PAGE_SIZE,
      offset: page * PAGE_SIZE,
      cursor: pageCursor || undefined,
    });
    try {
      const res = await get('/api/requests', query);
      if (destroyed || seq !== reqSeq) return;
      rows = Array.isArray(res.rows) ? res.rows : Array.isArray(res.requests) ? res.requests : [];
      total = Number.isFinite(Number(res.total)) ? Number(res.total) : rows.length;
      const nextCursor = numOrNull(res.nextCursor);
      hasNextCursor = Boolean(nextCursor && rows.length >= PAGE_SIZE);
      if (nextCursor) cursors[page + 1] = nextCursor;
      loading = false;
      syncSelectOptions();
      renderTable();
    } catch (err) {
      if (destroyed || seq !== reqSeq) return;
      loading = false;
      loadError = err && err.message ? err.message : 'failed';
      renderTable();
    }
  }

  /* ---------------- table renderer */
  function renderPager() {
    const pages = Math.max(1, Math.ceil(total / PAGE_SIZE));
    const from = total > 0 && rows.length > 0 ? page * PAGE_SIZE + 1 : 0;
    const to = from > 0 ? Math.min(total || from + rows.length - 1, from + rows.length - 1) : 0;
    setText(countLabel, t('requests.totalBadge', { n: fmtInt(total) }));
    setText(
      pagerInfo,
      t('requests.pagerRange', {
        from: fmtInt(from),
        to: fmtInt(to),
        total: fmtInt(total),
        page: fmtInt(page + 1),
        pages: fmtInt(pages),
      })
    );
    prevBtn.disabled = loading || page <= 0;
    nextBtn.disabled = loading || !canGoNext();
  }

  function renderTable() {
    renderPager();
    clear(tableSlot);

    if (loading && !rows.length) {
      tableSlot.appendChild(skeletonLines(6));
      return;
    }

    if (loadError) {
      const retry = button(t('action.retry'), {
        size: 'sm',
        iconName: 'refresh-cw',
        onClick: () => loadRequests(),
      });
      tableSlot.appendChild(
        el(
          'div',
          { class: 'notice', role: 'alert' },
          icon('triangle-alert', { size: 16 }),
          el('div', null, t('error.generic', { e: loadError })),
          retry
        )
      );
      return;
    }

    if (!rows.length) {
      const resetBtn = hasActiveFilters()
        ? button(t('requests.resetFilters'), { size: 'sm', iconName: 'rotate-ccw', onClick: resetFilters })
        : null;
      tableSlot.appendChild(
        emptyState(hasActiveFilters() ? t('requests.emptyFiltered') : t('requests.empty'), {
          withArt: true,
          action: resetBtn,
        })
      );
      return;
    }

    const columns = [
      { label: t('requests.col.time') },
      { label: t('requests.col.harness') },
      { label: t('requests.col.model') },
      { label: t('requests.col.session') },
      { label: t('requests.col.input'), num: true },
      { label: t('requests.col.output'), num: true },
      { label: t('requests.col.cacheRead'), num: true },
      { label: t('requests.col.total'), num: true },
      { label: t('requests.col.ttft'), num: true },
      { label: t('requests.col.speed'), num: true },
      { label: t('requests.col.listValue'), num: true },
      { label: t('requests.col.status') },
    ];

    const thead = el(
      'thead',
      null,
      el(
        'tr',
        null,
        columns.map((col) => el('th', { scope: 'col', class: col.num ? 'num' : undefined }, col.label))
      )
    );

    const tbody = el(
      'tbody',
      null,
      rows.map((r) => {
        const rawModel = r.model_id || r.raw_model || r.model_raw || '';
        const sessionLabel = r.title || r.workspace || r.session_id || '--';
        const totalTok = rowTotalTokens(r);
        const speedText = fmtSpeed(r.tok_per_sec ?? r.tokens_per_sec, r.speed_confidence);
        const listUsd = numOrNull(r.api_list_cost_usd) ?? numOrNull(r.cost_usd);
        const hopNode = hopBadge(r.merged_hop);
        const probeNode = Number(r.is_probe) === 1
          ? badge(t('requests.probeTag'), 'amber')
          : null;
        const rawHopChildNode = r.merged_into_id != null
          ? badge(t('requests.rawHopTag'), '', { iconName: 'git-merge', title: `#${r.merged_into_id}` })
          : null;

        const openRow = () => openInspector(r);
        const tr = el(
          'tr',
          {
            class: 'clickable',
            tabIndex: 0,
            'data-testid': `req-row-${r.id}`,
            onclick: openRow,
            onkeydown: (e) => {
              if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                openRow();
              }
            },
          },
          el('td', { class: 'mono' }, fmtDateTime(r.created_at)),
          el(
            'td',
            null,
            el('div', { class: 'row' }, el('span', null, harnessName(r.source_tool)), hopNode, rawHopChildNode, probeNode)
          ),
          el('td', { class: 'mono', title: rawModel }, shortModel(rawModel)),
          el('td', null, el('span', { class: 'cell-trunc pii', title: sessionLabel }, sessionLabel)),
          el('td', { class: 'num' }, fmtTokens(r.input_tokens)),
          el('td', { class: 'num' }, fmtTokens(r.output_tokens)),
          el('td', { class: 'num' }, fmtTokens(r.cache_read_tokens)),
          el('td', { class: 'num' }, fmtTokens(totalTok)),
          el('td', { class: 'num' }, fmtMs(r.ttft_ms)),
          el('td', { class: 'num' }, speedText),
          el('td', { class: 'num' }, fmtMoney(listUsd)),
          el('td', null, statusBadge(r))
        );
        return tr;
      })
    );

    tableSlot.appendChild(
      el('div', { class: 'table-wrap' }, el('table', { class: 'tbl', 'data-testid': 'req-table' }, thead, tbody))
    );
  }

  /* ---------------- Request Inspector drawer */
  function buildInspectorContent(req) {
    const totalTok = rowTotalTokens(req);
    const cacheInDenom = (Number(req.uncached_input_tokens ?? req.input_tokens) || 0) + (Number(req.cache_read_tokens) || 0) + (Number(req.cache_write_tokens) || 0);
    const cacheHitPct = cacheInDenom > 0 ? ((Number(req.cache_read_tokens) || 0) / cacheInDenom) * 100 : null;
    const ctxWin = numOrNull(req.context_window) || null;
    const ctxTok = numOrNull(req.context_tokens);
    const ctxPct = numOrNull(req.context_pct) ?? (ctxWin && ctxTok !== null ? (ctxTok / ctxWin) * 100 : null);

    const headerBadges = el(
      'div',
      { class: 'row' },
      statusBadge(req),
      badge(harnessName(req.source_tool), '', { iconName: 'server' }),
      badge(shortModel(req.model_id || req.raw_model || req.model_raw), 'cyan', { iconName: 'cpu' }),
      Number(req.is_probe) === 1 ? badge(t('requests.probeTag'), 'amber') : null,
      req.merged_hops && req.merged_hops.length
        ? badge(t('requests.hopsCount', { n: req.merged_hops.length }), 'cyan', { iconName: 'git-merge' })
        : null
    );

    const filterSessionBtn = req.session_id
      ? button(t('requests.filterThisSession'), {
          size: 'sm',
          variant: 'ghost',
          iconName: 'filter',
          onClick: () => {
            if (activeDrawer) activeDrawer.close();
            filters.sessionId = req.session_id;
            renderSessionChip();
            resetPageAndLoad();
            ctx.navigate('requests', { sessionId: req.session_id });
          },
        })
      : null;

    const overviewSec = kvSection(t('requests.inspector.summary'), [
      [t('requests.inspector.id'), `#${req.id}`],
      [t('requests.col.time'), fmtDateTime(req.created_at)],
      req.completed_at ? [t('requests.inspector.completedAt'), fmtDateTime(req.completed_at)] : null,
      [t('requests.col.harness'), harnessName(req.source_tool)],
      [t('requests.col.model'), req.model_id || req.raw_model || '--'],
      req.raw_model && req.raw_model !== req.model_id ? [t('requests.inspector.rawModel'), req.raw_model] : null,
      [t('requests.inspector.provider'), req.provider || '--'],
      [t('requests.inspector.account'), req.account_email || req.account_id || '--', 'pii'],
      [t('requests.col.session'), req.title || req.session_id || '--', 'pii'],
      req.endpoint_mode || req.endpoint
        ? [t('requests.inspector.endpoint'), [req.endpoint_mode, req.endpoint].filter(Boolean).join(' · ')]
        : null,
      req.effort ? [t('requests.inspector.effort'), req.effort] : null,
      req.service_tier ? [t('requests.inspector.serviceTier'), req.service_tier] : null,
      req.plan_type ? [t('requests.inspector.planType'), req.plan_type] : null,
      req.response_id ? [t('requests.inspector.responseId'), req.response_id] : null,
      req.dedup_sig ? [t('requests.inspector.dedupSig'), req.dedup_sig] : null,
    ]);

    const tokensSec = kvSection(t('requests.inspector.tokens'), [
      [t('requests.col.input'), fmtInt(req.input_tokens)],
      [t('requests.inspector.uncachedInput'), fmtInt(req.uncached_input_tokens)],
      [t('requests.col.output'), fmtInt(req.output_tokens)],
      [t('requests.inspector.reasoning'), fmtInt(req.reasoning_tokens)],
      [t('requests.inspector.instructions'), fmtInt(req.instructions_tokens)],
      [t('requests.col.cacheRead'), fmtInt(req.cache_read_tokens)],
      [t('requests.inspector.cacheWrite'), fmtInt(req.cache_write_tokens)],
      numOrNull(req.compressed_tokens) ? [t('requests.inspector.compressed'), fmtInt(req.compressed_tokens)] : null,
      [t('requests.col.total'), fmtInt(totalTok)],
      ctxTok !== null || ctxWin !== null
        ? [
            t('requests.inspector.context'),
            `${fmtTokens(ctxTok)} / ${fmtTokens(ctxWin)}${ctxPct !== null ? ` (${fmtPct(ctxPct, 1)})` : ''}`,
          ]
        : null,
    ]);

    const cacheSec = kvSection(t('requests.inspector.cacheTtl'), [
      [t('requests.inspector.cacheHit'), cacheHitPct !== null ? fmtPct(cacheHitPct, 1) : '--'],
      [t('requests.inspector.cache5m'), fmtInt(req.cache_write_5m_tokens)],
      [t('requests.inspector.cache1h'), fmtInt(req.cache_write_1h_tokens)],
      [t('requests.inspector.ttl30m'), fmtInt(req.cache_ttl_30m_tokens)],
      [t('requests.inspector.ttl12h'), fmtInt(req.cache_ttl_12h_tokens)],
      [t('requests.inspector.cacheRetention'), req.prompt_cache_retention || '--'],
    ]);

    const confidence = ['measured', 'estimated'].includes(req.speed_confidence) ? req.speed_confidence : 'unavailable';
    const timingSec = kvSection(t('requests.inspector.timing'), [
      [t('timing4.queue'), fmtMs(req.queue_wait_ms, { allowZero: true })],
      [t('timing4.added'), fmtMs(req.added_wait_ms, { allowZero: true })],
      ['TTFT', fmtMs(req.ttft_ms)],
      [t('timing4.ttfr'), fmtMs(req.ttfr_ms)],
      [t('timing4.reasoning'), fmtMs(req.reasoning_duration_ms, { allowZero: true })],
      [t('timing4.ttfa'), fmtMs(req.ttfa_ms)],
      [t('timing4.tool'), fmtMs(req.tool_duration_ms, { allowZero: true })],
      [t('timing4.tpot'), fmtTpot(req.tpot_ms)],
      [t('requests.inspector.latency'), fmtMs(req.latency_ms)],
      [t('requests.col.speed'), fmtSpeed(req.tok_per_sec ?? req.tokens_per_sec, req.speed_confidence)],
      [t('requests.inspector.speedConfidence'), badge(t('timing4.' + confidence), confidence === 'measured' ? 'accent' : '', { cls: confidence === 'unavailable' ? 'muted' : '' })],
    ]);
    const phases = timingPhases(req);
    if (phases.length) timingSec.insertBefore(miniTimingBar(phases), timingSec.lastElementChild);

    const pricingSec = kvSection(t('requests.inspector.pricing'), [
      [t('requests.col.listValue'), fmtMoney(req.api_list_cost_usd ?? req.cost_usd)],
      [t('requests.inspector.tokenCost'), fmtMoney(req.token_cost_usd)],
      [t('requests.inspector.requestFee'), fmtMoney(req.request_fee_usd)],
      [t('requests.inspector.toolSurcharge'), fmtMoney(req.tool_surcharge_usd)],
      [t('requests.inspector.billedCost'), fmtMoney(req.billed_cost_usd)],
      [t('requests.inspector.reportedCost'), fmtMoney(req.reported_cost_usd ?? req.provider_cost_usd)],
      [t('requests.inspector.cacheSavings'), fmtMoney(req.cache_savings_usd)],
      numOrNull(req.compression_savings_usd)
        ? [t('requests.inspector.compressionSavings'), fmtMoney(req.compression_savings_usd)]
        : null,
      [t('requests.inspector.creditMultiplier'), fmtMult(req.credit_multiplier)],
    ]);

    /* ---------------- proxy hop provenance comparison */
    const hops = Array.isArray(req.merged_hops) ? req.merged_hops : [];
    const parentReq = req.parent_request || null;
    const hopNodes = [];

    if (parentReq) {
      hopNodes.push(
        el(
          'div',
          { class: 'notice info' },
          icon('git-merge', { size: 16 }),
          el(
            'div',
            null,
            t('requests.inspector.mergedInto', {
              id: parentReq.id,
              src: harnessName(parentReq.source_tool),
            })
          ),
          button(t('requests.inspector.openParent'), {
            size: 'sm',
            onClick: () => openInspector({ id: parentReq.id, model_id: parentReq.model_id }),
          })
        )
      );
    }

    if (hops.length) {
      const compareRows = [
        { role: t('requests.inspector.primaryRow'), item: req },
        ...hops.map((h, i) => ({ role: t('requests.inspector.hopRow', { n: i + 1 }), item: h })),
      ];
      hopNodes.push(
        el(
          'div',
          { class: 'table-wrap' },
          el(
            'table',
            { class: 'tbl' },
            el(
              'thead',
              null,
              el(
                'tr',
                null,
                el('th', { scope: 'col' }, t('requests.inspector.hopRole')),
                el('th', { scope: 'col' }, t('requests.col.harness')),
                el('th', { scope: 'col' }, t('requests.inspector.provider')),
                el('th', { scope: 'col', class: 'num' }, t('requests.col.input')),
                el('th', { scope: 'col', class: 'num' }, t('requests.col.output')),
                el('th', { scope: 'col', class: 'num' }, t('requests.col.ttft')),
                el('th', { scope: 'col', class: 'num' }, t('requests.col.speed')),
                el('th', { scope: 'col', class: 'num' }, t('requests.col.listValue'))
              )
            ),
            el(
              'tbody',
              null,
              compareRows.map(({ role, item }) =>
                el(
                  'tr',
                  null,
                  el('td', null, role),
                  el('td', null, harnessName(item.source_tool)),
                  el('td', null, [item.provider, item.combo_name].filter((x) => x && x !== 'unknown').join(' / ') || '--'),
                  el('td', { class: 'num' }, fmtTokens(item.input_tokens)),
                  el('td', { class: 'num' }, fmtTokens(item.output_tokens)),
                  el('td', { class: 'num' }, fmtMs(item.ttft_ms)),
                  el('td', { class: 'num' }, fmtSpeed(item.tok_per_sec ?? item.tokens_per_sec, item.speed_confidence)),
                  el('td', { class: 'num' }, fmtMoney(item.api_list_cost_usd))
                )
              )
            )
          )
        )
      );
    } else if (!parentReq) {
      hopNodes.push(el('p', { class: 't-3 fs-sm' }, t('requests.inspector.noHops')));
    }

    const hopsSec = el(
      'section',
      { class: 'kv-section' },
      el('h4', null, t('requests.inspector.provenance')),
      hopNodes
    );

    /* ---------------- sanitized meta */
    const parsedMeta = req.meta !== undefined && req.meta !== null
      ? req.meta
      : safeJson(req.meta_json, null);
    let metaPretty = '';
    if (parsedMeta && typeof parsedMeta === 'object' && Object.keys(parsedMeta).length) {
      try {
        metaPretty = JSON.stringify(parsedMeta, null, 2);
      } catch {
        metaPretty = '';
      }
    }
    const metaSec = el(
      'section',
      { class: 'kv-section' },
      el(
        'div',
        { class: 'row', style: { marginBottom: '8px' } },
        el('h4', { style: { marginBottom: '0' } }, t('requests.inspector.metadata')),
        el('span', { class: 'grow' }),
        metaPretty
          ? button(t('action.copy'), {
              size: 'sm',
              variant: 'ghost',
              iconName: 'copy',
              onClick: () => copyText(metaPretty),
            })
          : null
      ),
      metaPretty
        ? el('pre', { class: 'code' }, metaPretty)
        : el('p', { class: 't-3 fs-sm' }, t('requests.inspector.noMeta'))
    );

    return el(
      'div',
      { class: 'stack' },
      el('div', { class: 'row' }, headerBadges, el('span', { class: 'grow' }), filterSessionBtn),
      overviewSec,
      requestEvidence(req.identity),
      tokensSec,
      cacheSec,
      timingSec,
      pricingSec,
      hopsSec,
      metaSec
    );
  }

  async function openInspector(row) {
    if (!row || !row.id) return;
    if (activeDrawer) activeDrawer.close();
    activeInspectorReq = null;

    const title = t('requests.inspector.title', { id: row.id });
    const layer = drawer({
      title,
      body: skeletonLines(8),
      onClose: () => {
        if (activeDrawer === layer) {
          activeDrawer = null;
          activeInspectorReq = null;
        }
      },
    });
    activeDrawer = layer;

    try {
      const res = await get(`/api/requests/${encodeURIComponent(row.id)}`, {
        privacyMask: state.prefs.privacy ? 1 : 0,
      });
      if (destroyed || activeDrawer !== layer) return;
      const detail = res.request || res;
      activeInspectorReq = detail;
      layer.body.replaceChildren(buildInspectorContent(detail));
    } catch (err) {
      if (destroyed || activeDrawer !== layer) return;
      const retry = button(t('action.retry'), {
        size: 'sm',
        iconName: 'refresh-cw',
        onClick: () => openInspector(row),
      });
      layer.body.replaceChildren(
        el(
          'div',
          { class: 'stack' },
          el(
            'div',
            { class: 'notice', role: 'alert' },
            icon('triangle-alert', { size: 16 }),
            el('div', null, t('error.generic', { e: err && err.message ? err.message : 'failed' })),
            retry
          ),
          row.created_at ? buildInspectorContent(row) : null
        )
      );
    }
  }

  /* ---------------- input bindings */
  const onSearchInput = debounce(() => {
    filters.search = searchInput.value;
    resetPageAndLoad();
  }, 240);

  searchInput.addEventListener('input', onSearchInput);
  sourceSelect.addEventListener('change', () => {
    filters.source = sourceSelect.value;
    resetPageAndLoad();
  });
  modelSelect.addEventListener('change', () => {
    filters.model = modelSelect.value;
    resetPageAndLoad();
  });
  statusSelect.addEventListener('change', () => {
    filters.status = statusSelect.value;
    resetPageAndLoad();
  });

  syncSelectOptions();
  renderSessionChip();
  loadRequests();
  if (initialParams.requestId) openInspector({ id: initialParams.requestId });

  return {
    update(keys) {
      if (scope && keys.includes('prefs.era')) {
        ctx.navigate('requests');
        return;
      }
      if (keys.includes('prefs.showRawHops')) rawHopsToggle.sw.set(Boolean(state.prefs.showRawHops));
      if (keys.includes('prefs.showProbes')) probesToggle.sw.set(Boolean(state.prefs.showProbes));
      if (keys.includes('data.overview')) syncSelectOptions();
      if (keys.some((k) => k === 'prefs.era' || k === 'prefs.privacy' || k === 'prefs.showRawHops' || k === 'prefs.showProbes')) {
        resetPageAndLoad();
        if (activeDrawer && activeInspectorReq && keys.includes('prefs.privacy')) {
          openInspector(activeInspectorReq);
        }
        return;
      }
      if (keys.includes('prefs.currency')) {
        renderTable();
        if (activeDrawer && activeInspectorReq) {
          activeDrawer.body.replaceChildren(buildInspectorContent(activeInspectorReq));
        }
      }
    },
    setParams(nextParams = {}) {
      const nextScope = checkInScope(nextParams);
      const nextSession = nextParams.sessionId || '';
      const nextSource = nextParams.source !== undefined ? nextParams.source : filters.source;
      const nextModel = nextParams.model !== undefined ? nextParams.model : filters.model;
      const changed =
        nextScope?.sinceRow !== scope?.sinceRow || nextScope?.throughRow !== scope?.throughRow ||
        nextScope?.checkInRow !== scope?.checkInRow || nextScope?.from !== scope?.from || nextScope?.to !== scope?.to ||
        nextSession !== filters.sessionId ||
        nextSource !== filters.source ||
        nextModel !== filters.model;
      scope = nextScope;
      renderScope();
      filters.sessionId = nextSession;
      filters.source = nextSource;
      filters.model = nextModel;
      sourceSelect.value = filters.source;
      modelSelect.value = filters.model;
      renderSessionChip();
      if (changed) resetPageAndLoad();
      if (nextParams.requestId) openInspector({ id: nextParams.requestId });
    },
    onSync() {
      loadRequests({ silent: true });
    },
    destroy() {
      destroyed = true;
      reqSeq += 1;
      if (activeDrawer) {
        activeDrawer.close();
        activeDrawer = null;
      }
    },
  };
}

export default { id: 'requests', mount };

/* Context window model + the 3-segment card shared by Overview and the HUD. */
import { el, setText } from './dom.js';
import { icon } from '../icons.js';
import { t } from './store.js';
import { fmtCost, fmtCtxTokens, fmtWindow, fmtPct, fmtSpeed, fmtInt, fmtMs, harnessName, shortModel, levelFor } from './format.js';
import { badge, attachTip } from './ui.js';
import { toast } from './toasts.js';

const n = (v) => (v === null || v === undefined || v === '' ? null : Number.isFinite(Number(v)) ? Number(v) : null);

/** Normalize v0.3 (and older v0.2) session rows into one shape. */
export function normalizeSession(s) {
  if (!s) return null;
  const windowSize = n(s.effective_context_window) ?? n(s.context_window) ?? 0;
  const used = n(s.latest_context_tokens) ?? n(s.peak_context_tokens) ?? 0;
  const instr = Math.min(used, n(s.instructions_tokens) ?? 0);
  const conv = n(s.conversation_tokens) ?? Math.max(0, used - instr);
  const free = n(s.free_tokens) ?? Math.max(0, windowSize - used);
  const pct = windowSize > 0 ? (used / windowSize) * 100 : n(s.utilization_pct) ?? 0;
  const runStatus = String(s.run_status || '');
  return {
    raw: s,
    id: s.session_id,
    title: s.title || s.session_id || '--',
    source: s.source_tool || '',
    model: s.model_id || s.primary_model_id || '',
    effort: s.effort || '',
    plan: s.detected_plan || '',
    used,
    peak: n(s.peak_context_tokens) ?? used,
    peakPct: n(s.peak_utilization_pct),
    requests: n(s.total_requests),
    listCost: n(s.total_api_list_cost_usd),
    meteredCost: n(s.total_billed_cost_usd),
    unpriced: n(s.unpriced_requests),
    unbilled: n(s.unbilled_requests),
    ttft: n(s.latest_ttft_ms),
    window: windowSize,
    nominal: n(s.nominal_context_window),
    windowSource: s.window_source || '',
    instr,
    conv,
    free,
    pct,
    warn: n(s.warn_pct) ?? 65,
    crit: n(s.crit_pct) ?? 80,
    compacted: Boolean(Number(s.compacted_since_last_response) || s.compacted_since_last_response === true),
    compactions: n(s.compaction_count) ?? 0,
    eta: n(s.turns_until_compaction_eta),
    growth: n(s.avg_turn_growth_tokens),
    speed: n(s.speed_tok_s) ?? n(s.latest_tok_per_sec),
    speedConf: s.speed_confidence || '',
    cacheHit: n(s.cache_hit_pct),
    lastEventAt: s.last_event_at || null,
    running: runStatus.includes('RUNNING') || Boolean(Number(s.not_fully_idle)),
    accountId: s.account_id || '',
    compactTarget: n(s.compact_target_tokens),
    compactRule: s.compact_target_rule || '',
    compactTargetPct: n(s.compact_target_pct),
    overCompactTarget: Boolean(s.over_compact_target),
    turnsUntilTarget: n(s.turns_until_compact_target),
  };
}

export function windowSourceLabel(src) {
  if (!src) return '';
  return t('ctx.window.' + src);
}

export async function copyCompactCommand() {
  try {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      await navigator.clipboard.writeText('/compact');
    } else {
      const ta = el('textarea', { value: '/compact', 'aria-hidden': 'true', style: { position: 'fixed', opacity: '0', left: '-9999px' } });
      document.body.appendChild(ta);
      ta.select();
      const ok = document.execCommand('copy');
      ta.remove();
      if (!ok) throw new Error('clipboard unavailable');
    }
    toast(t('ctx.compactCopied'), 'ok', { timeout: 2200 });
  } catch (err) {
    toast(t('error.generic', { e: err.message }), 'err');
  }
}

/** Build the card once; call card.update(session) to patch values in place. */
export function contextCard({ compact = false, actions } = {}) {
  const title = el('span', { class: 'ctx-title pii', 'data-testid': 'ctx-title' });
  const modelBadge = badge('--', '', { iconName: 'cpu' });
  const tierBadge = badge('', 'accent');
  const head = el('div', { class: 'ctx-top' }, el('h2', { class: 'ctx-label' }, t('ctx.title')), title, modelBadge, tierBadge, actions || null);

  const usedNum = el('span', { 'data-testid': 'ctx-used-pct' });
  const usedLabel = el('small', null, t('ctx.used'));
  const used = el('div', { class: 'ctx-used' }, usedNum, usedLabel);
  const listCost = el('strong', { 'data-testid': 'session-list-cost' });
  const meteredCost = el('strong', { 'data-testid': 'session-metered-cost' });
  const costs = compact ? null : el('div', { class: 'ctx-costs' },
    el('div', null, el('span', null, t('ctx.listCost')), listCost),
    el('div', null, el('span', null, t('ctx.billedCost')), meteredCost));
  const usedTokens = el('b');
  const windowTokens = el('b');
  const windowBadge = el('span', { class: 'badge', tabIndex: 0 });
  const limit = el('span', null, ' ', t('ctx.of'), ' ', windowTokens);
  const total = el('div', { class: 'ctx-total' }, el('span', null, usedTokens, limit, ' ', t('unit.tokens')), windowBadge);
  attachTip(windowBadge, () => t('ctx.windowTip'));

  const sInstr = el('i', { class: 's-instr' });
  const sConv = el('i', { class: 's-conv' });
  const tickWarn = el('i', { class: 'tick' });
  const tickCrit = el('i', { class: 'tick crit' });
  const tickTarget = el('i', { class: 'tick target', hidden: true });
  const barNode = el('div', { class: 'ctx-bar' + (compact ? ' slim' : ''), role: 'meter', 'aria-valuemin': '0', 'aria-valuemax': '100', 'aria-label': t('ctx.title') }, sInstr, sConv, tickWarn, tickCrit, tickTarget);

  const legendVals = { instr: el('span', { class: 'val' }), conv: el('span', { class: 'val' }), free: el('span', { class: 'val' }) };
  const legend = el(
    'div',
    { class: 'legend' },
    ['instr', 'conv', 'free'].map((k) => el('div', { class: 'legend-row' }, el('span', { class: `swatch ${k}` }), el('span', { class: 'lbl' }, t('ctx.seg.' + k)), legendVals[k]))
  );

  const noticeText = el('div');
  const noticeCount = badge('', 'amber');
  const notice = el('div', { class: 'notice', hidden: true, role: 'status' }, icon('shrink', { size: 16 }), noticeText, noticeCount);

  let currentRule = '';
  const targetChip = badge('', 'cyan', { iconName: 'gauge' });
  targetChip.hidden = true;
  targetChip.tabIndex = 0;
  attachTip(targetChip, () => currentRule ? `${t('ctx.targetRule')}: ${currentRule}` : t('ctx.targetTip'));
  const etaChip = badge('', '', { iconName: 'timer' });
  const speedChip = badge('', '', { iconName: 'zap' });
  const cacheChip = badge('', '', { iconName: 'layers' });
  const copyCompactBtn = compact
    ? null
    : el(
        'button',
        {
          type: 'button',
          class: 'btn btn-sm btn-ghost copy-compact-btn',
          hidden: true,
          title: t('ctx.copyCompactTip'),
          'data-testid': 'btn-copy-compact',
          onclick: copyCompactCommand,
        },
        icon('copy', { size: 12 }),
        el('span', null, t('ctx.copyCompact'))
      );
  const foot = el('div', { class: 'ctx-foot' }, targetChip, etaChip, speedChip, cacheChip, copyCompactBtn);

  const metaVals = compact
    ? null
    : {
        peak: el('div', { class: 'm-value' }, '--'),
        turns: el('div', { class: 'm-value' }, '--'),
        compactions: el('div', { class: 'm-value' }, '--'),
        latency: el('div', { class: 'm-value' }, '--'),
      };
  const metaStrip = compact
    ? null
    : el(
        'div',
        { class: 'ctx-meta-strip', 'data-testid': 'ctx-meta-strip' },
        [
          ['peak', t('ctx.meta.peak')],
          ['turns', t('ctx.meta.turns')],
          ['compactions', t('ctx.meta.compactions')],
          ['latency', t('ctx.meta.speedLatency')],
        ].map(([k, label]) => el('div', { class: 'metric' }, el('div', { class: 'm-label' }, label), metaVals[k]))
      );

  const emptyNote = el('p', { class: 't-3 fs-sm', hidden: true }, t('ctx.empty'));
  const readings = el('div', { class: 'ctx-stat' }, compact ? [used, total] : [el('div', null, used, total), costs]);
  const root = el('div', { class: 'ctx-card', 'data-testid': 'context-card' }, head, readings, barNode, legend, notice, foot, emptyNote, metaStrip);

  root.update = (s) => {
    const has = Boolean(s && s.window > 0);
    emptyNote.hidden = has;
    setText(emptyNote, t(s ? 'ctx.missingLimit' : 'ctx.empty'));
    limit.hidden = barNode.hidden = legend.hidden = !has;
    readings.hidden = foot.hidden = !s;
    if (metaStrip) metaStrip.hidden = !s;
    if (!has) barNode.removeAttribute('aria-valuenow');
    if (!s) {
      setText(title, t('ctx.noSession'));
      title.removeAttribute('title');
      setText(usedNum, '--');
      setText(usedTokens, '--');
      setText(windowTokens, '--');
      windowBadge.hidden = true;
      modelBadge.hidden = true;
      tierBadge.hidden = true;
      notice.hidden = true;
      tickTarget.hidden = true;
      targetChip.hidden = etaChip.hidden = speedChip.hidden = cacheChip.hidden = true;
      if (copyCompactBtn) copyCompactBtn.hidden = true;
      if (metaVals) for (const node of Object.values(metaVals)) setText(node, '--');
      for (const k of ['instr', 'conv', 'free']) setText(legendVals[k], '--');
      barNode.style.setProperty('--a', '0');
      barNode.style.setProperty('--b', '0');
      return;
    }
    setText(title, s.title);
    title.title = s.title;
    const pctDigits = s.pct > 0 && s.pct < 10 ? 1 : 0;
    const winSize = s.window;
    const lvl = levelFor(s.pct, s.warn, s.crit);
    root.dataset.level = has ? lvl : 'unknown';
    setText(usedNum, has ? fmtPct(s.pct, pctDigits) : '--');
    const label = s.pct >= 100 ? 'ctx.full' : lvl === 'ok' ? 'ctx.used' : `ctx.${lvl}`;
    setText(usedLabel, t(has ? label : 'ctx.window.unknown'));
    setText(usedTokens, fmtCtxTokens(s.used, winSize));
    setText(windowTokens, fmtWindow(winSize));
    if (costs) {
      setText(listCost, fmtCost(s.listCost, s.unpriced, s.requests));
      setText(meteredCost, fmtCost(s.meteredCost, s.unbilled, s.requests));
    }
    windowBadge.hidden = !has || !s.windowSource;
    setText(windowBadge, windowSourceLabel(s.windowSource));
    windowBadge.className = 'badge ' + (s.windowSource === 'calibrated' ? 'accent' : s.windowSource === 'override' ? 'cyan' : '');

    const modelText = [harnessName(s.source), shortModel(s.model), s.effort].filter((x) => x && x !== '--').join(' · ');
    modelBadge.hidden = !modelText;
    setText(modelBadge.lastChild, modelText);
    tierBadge.hidden = !s.plan;
    setText(tierBadge.lastChild, s.plan);

    const w = s.window || 1;
    const a = Math.min(1, Math.max(0, s.instr / w));
    const b = Math.min(1 - a, Math.max(0, s.conv / w));
    barNode.style.setProperty('--a', a.toFixed(4));
    barNode.style.setProperty('--b', b.toFixed(4));
    if (has) barNode.setAttribute('aria-valuenow', Math.min(100, s.pct).toFixed(1));
    tickWarn.style.left = `${s.warn}%`;
    tickCrit.style.left = `${s.crit}%`;
    const hasTarget = s.compactTarget !== null && s.compactTarget > 0 && has;
    const tPct = hasTarget ? (s.compactTargetPct ?? (s.compactTarget / w) * 100) : null;
    tickTarget.hidden = !(hasTarget && tPct > 0 && tPct <= 100);
    if (!tickTarget.hidden) {
      tickTarget.style.left = `${Math.min(99.5, Math.max(0.5, tPct)).toFixed(2)}%`;
      tickTarget.classList.toggle('over', s.overCompactTarget);
    }

    currentRule = s.compactRule || '';
    targetChip.hidden = !hasTarget;
    if (hasTarget) {
      targetChip.className = 'badge ' + (s.overCompactTarget ? 'coral' : 'cyan');
      const tLabel = fmtWindow(s.compactTarget);
      const chipText = s.overCompactTarget
        ? t('ctx.targetOver', { t: tLabel })
        : s.turnsUntilTarget !== null && s.turnsUntilTarget >= 0
          ? t('ctx.targetEta', { t: tLabel, n: s.turnsUntilTarget })
          : t('ctx.target', { t: tLabel });
      setText(targetChip.lastChild, chipText);
    }

    if (copyCompactBtn) {
      copyCompactBtn.hidden = !has;
      copyCompactBtn.className = 'btn btn-sm copy-compact-btn ' + (s.overCompactTarget ? 'btn-danger' : 'btn-ghost');
    }

    for (const key of ['instr', 'conv', 'free']) setText(legendVals[key], fmtCtxTokens(s[key], winSize));

    notice.hidden = !s.compacted;
    setText(noticeText, t('ctx.compacted'));
    noticeCount.hidden = !s.compactions;
    setText(noticeCount.lastChild, t('ctx.compactions', { n: s.compactions }));

    etaChip.hidden = !(s.eta !== null && s.growth > 0);
    etaChip.className = 'badge ' + (lvl === 'crit' ? 'coral' : lvl === 'warn' ? 'amber' : '');
    setText(etaChip.lastChild, t('ctx.eta', { n: s.eta ?? '--', g: fmtCtxTokens(s.growth, winSize) }));
    const speedText = fmtSpeed(s.speed, s.speedConf);
    speedChip.hidden = speedText === '--';
    setText(speedChip.lastChild, speedText);
    cacheChip.hidden = s.cacheHit === null;
    setText(cacheChip.lastChild, t('ctx.cache', { p: fmtPct(s.cacheHit) }));

    if (metaVals) {
      const peakStr = s.peak > 0 ? `${fmtCtxTokens(s.peak, winSize)}${s.peakPct !== null ? ` (${fmtPct(s.peakPct, s.peakPct < 10 ? 1 : 0)})` : ''}` : '--';
      setText(metaVals.peak, peakStr);
      setText(metaVals.turns, s.requests !== null ? fmtInt(s.requests) : '--');
      setText(metaVals.compactions, fmtInt(s.compactions));
      const parts = [speedText !== '--' ? speedText : null, s.ttft ? fmtMs(s.ttft) : null].filter(Boolean);
      setText(metaVals.latency, parts.length ? parts.join(' · ') : '--');
    }
  };
  return root;
}

/* What stored answers say about the models behind them: the card in the lab and the lines in a request. */
import { el, clear } from '../dom.js';
import { icon } from '../../icons.js';
import { get } from '../api.js';
import { state, t } from '../store.js';
import { badge, button, card, skeletonLines } from '../ui.js';
import { fmtDateTime, fmtInt, fmtRelative, harnessName, shortModel } from '../format.js';

const VERDICTS = {
  changed: ['amber', 'triangle-alert'],
  maker: ['coral', 'triangle-alert'],
  version: ['amber', 'info'],
  translated: ['cyan', 'route'],
  fits: ['accent', 'circle-check'],
  none: ['', 'minus'],
};
/** What the ID looks like is the same in every language. */
const FORMS = {
  anthropic: 'msg_01', bedrock: 'msg_bdrk (Amazon Bedrock)', vertex: 'msg_vrtx (Google Vertex AI)',
  openai_responses: 'resp + hex', resp_other: 'resp', chatcmpl: 'chatcmpl', chatcmpl_uuid: 'chatcmpl + UUID',
  openrouter: 'gen (OpenRouter)', uuid: 'UUID',
};
const FIRST = 6;

export const formName = (form) => FORMS[form] || t('identity.form.other');
const verdictBadge = (verdict) => badge(t(`identity.${verdict}`), VERDICTS[verdict][0], { iconName: VERDICTS[verdict][1] });
const sentences = (reasons, facts) => el('ul', { class: 'why-list' }, reasons.map((reason) => el('li', null, t(`identity.why.${reason}`, facts))));

/** Lines for one request, or null when it failed before an answer. */
export function requestEvidence(seen) {
  if (!seen) return null;
  return el('section', { class: 'stack', 'data-testid': 'request-identity' },
    el('div', { class: 'row' }, el('h3', { class: 'section-label' }, t('identity.title')), verdictBadge(seen.verdict)),
    sentences(seen.reasons, { asked: seen.asked, answered: seen.answered, form: formName(seen.form) }),
    seen.verdict === 'none' ? null : el('p', { class: 'check-note' }, t('identity.caveat')));
}

function routeRow(route, ctx) {
  const { change } = route;
  const where = [harnessName(route.source), route.provider !== 'unknown' && route.provider].filter(Boolean).join(' · ');
  return el('details', { 'data-key': JSON.stringify([route.source, route.account, route.provider, route.model, route.combo]), 'data-testid': 'identity-route' },
    el('summary', null,
      el('span', { class: 'check-copy' },
        el('strong', { title: route.model }, shortModel(route.model)),
        el('span', null, `${where} · `, el('span', { class: 'pii' }, route.account || '--'))),
      el('span', { class: 'check-value' }, verdictBadge(route.verdict), `${fmtInt(route.requests)} · ${fmtRelative(route.lastAt)}`),
      icon('chevron-down', { size: 15 })),
    el('div', { class: 'check-evidence' },
      change ? el('p', null, t('identity.changedText', {
        from: formName(change.from), to: formName(change.to), at: fmtDateTime(change.at), before: fmtInt(change.before), since: fmtInt(change.since),
      })) : null,
      sentences(route.reasons, { asked: route.model, answered: route.answered, form: formName(route.form) }),
      route.withId && route.withId < route.requests
        ? el('p', { class: 'check-note' }, t('identity.withId', { n: fmtInt(route.withId), total: fmtInt(route.requests) })) : null,
      button(t('identity.open'), { size: 'sm', iconName: 'list', onClick: () => ctx.navigate('requests', { requestId: route.requestId }) })));
}

/** Tools that log nothing useful, one line each. */
function silentRow(routes) {
  const tools = new Map();
  for (const route of routes) {
    const tool = tools.get(route.source) || { requests: 0, withId: 0 };
    tool.requests += route.requests;
    tool.withId += route.withId;
    tools.set(route.source, tool);
  }
  return el('details', { 'data-key': 'silent', 'data-testid': 'identity-silent' },
    el('summary', null,
      el('span', { class: 'check-copy' }, el('strong', null, t('identity.silent', { n: fmtInt(routes.length) })), el('span', null, t('identity.silentSub'))),
      el('span', { class: 'check-value' }), icon('chevron-down', { size: 15 })),
    el('ul', { class: 'why-list check-evidence' }, [...tools].sort((a, b) => b[1].requests - a[1].requests).map(([source, tool]) =>
      el('li', null, t(tool.withId ? 'identity.silentCommon' : 'identity.silentTool', { tool: harnessName(source), n: fmtInt(tool.requests) })))));
}

export function identityCard(ctx) {
  let routes = null;
  let seq = 0;
  let all = false;
  const summary = el('p', { class: 'identity-sum' });
  const list = el('div', null, skeletonLines(2));
  const root = card({
    title: t('identity.title'), sub: t('identity.sub'), cls: 'check-in identity', testId: 'identity-card',
    body: [summary, list, el('p', { class: 'check-note' }, t('identity.caveat'))],
  });

  function render() {
    const opened = new Set([...list.querySelectorAll('details[open]')].map((d) => d.dataset.key));
    const focused = document.activeElement?.closest?.('.identity details')?.dataset.key;
    const seen = routes.filter((r) => r.verdict !== 'none');
    const silent = routes.filter((r) => r.verdict === 'none');
    const count = (...verdicts) => routes.filter((r) => verdicts.includes(r.verdict)).length;
    const odd = count('changed', 'maker', 'version');
    summary.replaceChildren(!routes.length ? t('identity.empty') : [
      odd ? t('identity.sumOdd', { n: fmtInt(odd) }) : t('identity.sumCalm'),
      t('identity.sum', { fits: fmtInt(count('fits')), translated: fmtInt(count('translated')), none: fmtInt(silent.length) }),
    ].join(' '));
    clear(list);
    list.append(...(all ? seen : seen.slice(0, FIRST)).map((r) => routeRow(r, ctx)));
    if (seen.length > FIRST) {
      list.append(button(all ? t('check.less') : t('check.show', { n: fmtInt(seen.length) }), {
        size: 'sm', variant: 'ghost', testId: 'identity-more', onClick: () => { all = !all; render(); list.querySelector('[data-testid="identity-more"]').focus({ preventScroll: true }); },
      }));
    }
    if (silent.length) list.append(silentRow(silent));
    for (const d of list.querySelectorAll('details')) {
      if (opened.has(d.dataset.key)) d.open = true;
      if (focused === d.dataset.key) d.querySelector('summary').focus({ preventScroll: true });
    }
  }

  async function load() {
    const mine = ++seq;
    try {
      const res = await get('/api/identity', { privacyMask: state.prefs.privacy ? 1 : 0 });
      if (mine !== seq || res.routes === routes) return;
      routes = res.routes;
      render();
    } catch (err) {
      if (mine !== seq || routes) return;
      clear(list);
      list.append(el('p', { class: 'check-note' }, t('error.generic', { e: err.message })), button(t('action.retry'), { size: 'sm', onClick: load }));
    }
  }
  load();
  return { root, load, destroy: () => { seq += 1; } };
}

/**
 * What an already stored request says about the model behind it. Nothing is sent anywhere.
 *
 * Two facts are used: the form of the ID the answer carried, and whether the model name on
 * record is the one that was asked for. Both can be copied by a router, so the best result
 * is "fits", never "genuine". Most tools keep neither, and then the result is "none".
 */
import { normalizeModelId } from '../contracts.mjs';
import { modelFamily } from './fingerprint-engine.mjs';
import { idFormat } from './sse-parser.mjs';

/** ID form -> [group for noticing a change, maker whose own API writes it]. */
const FORMS = {
  anthropic_msg: ['anthropic', 'anthropic'],
  openai_resp_hex: ['openai_responses', 'openai'],
  openai_chatcmpl: ['chatcmpl', null],
  chatcmpl_uuid: ['chatcmpl_uuid', null],
  chatcmpl_other: ['chatcmpl', null],
  resp_other: ['resp_other', null],
  openrouter_gen: ['openrouter', null],
  uuid: ['uuid', null],
};
/** Makers whose own API never writes the common OpenAI-compatible forms. */
const OWN_FORM_ONLY = new Set(['anthropic', 'google']);
const COMPATIBLE = new Set(['openai_responses', 'chatcmpl', 'chatcmpl_uuid', 'resp_other', 'openrouter']);
/** In these logs the model name comes out of the answer. Elsewhere it is what the tool or router chose. */
const NAMED_BY_ANSWER = new Set(['claude-code', 'tee-proxy']);

export function describeId(id) {
  if (!id) return { form: 'none', maker: null };
  // Claude hosted by Amazon or Google keeps Anthropic's ID behind a prefix.
  if (/^msg_(bdrk|vrtx)_01[0-9A-Za-z]{10,}$/.test(id)) return { form: id.slice(4, 8) === 'bdrk' ? 'bedrock' : 'vertex', maker: 'anthropic' };
  const [form, maker] = FORMS[idFormat(id)] || ['other', null];
  return { form, maker };
}

/** Model name without provider prefix, date, effort and mode suffixes. */
function plainName(name) {
  let plain = normalizeModelId(String(name || '').split(':')[0]);
  for (let before = ''; before !== plain;) {
    before = plain;
    plain = plain.replace(/-(xhigh|high|medium|low|minimal|max|thinking|standard|latest|preview|request|antigravity)$/, '');
  }
  return plain.replace(/(\d)\.(?=\d)/g, '$1-'); // 4.5 and 4-5 are the same version
}
/** An alias and its dated release are one model. "-mini" or ".2" after the name is another one. */
const releaseOf = (a, b) => a.startsWith(b) && /^[-@](\d{3}|\d{4}|\d{6}|\d{8}|\d{4}-\d{2}-\d{2})$/.test(a.slice(b.length));

/** 'same', 'version' (same maker, other model), 'maker', or null when a name is unknown. */
export function compareNames(asked, answered) {
  const makers = [modelFamily(asked), modelFamily(answered)];
  if (makers.some((m) => !m || m === 'other')) return null;
  if (makers[0] !== makers[1]) return 'maker';
  const [a, b] = [plainName(asked), plainName(answered)];
  return a === b || releaseOf(a, b) || releaseOf(b, a) ? 'same' : 'version';
}

function parseMeta(value) {
  if (value && typeof value === 'object') return value;
  if (typeof value !== 'string' || !/requested_model|message_id|request_id|thinking|model_named/.test(value)) return {};
  try {
    return JSON.parse(value) || {};
  } catch {
    return {};
  }
}

/**
 * @param {object} row stored request
 * @returns {{ verdict: 'maker'|'version'|'translated'|'fits'|'none', reasons: string[], form: string,
 *   maker: string|null, asked: string|null, answered: string, claimed: string|null, combo: string }}
 */
export function judgeRequest(row) {
  const meta = parseMeta(row.meta_json ?? row.meta);
  // Anyone can send metadata, so a value of another type is no evidence.
  const text = (value) => (typeof value === 'string' && value.length <= 300 ? value : null);
  const answered = row.model_id || 'unknown';
  const claimed = modelFamily(answered === 'unknown' ? '' : answered);
  const { form, maker } = describeId(row.response_id || text(meta.message_id));
  const combo = row.combo_name || '';
  const asked = text(meta.requested_model) || null;
  const reasons = [];
  let verdict = 'none';

  // Without a name in the answer, the one on record is only the name that was asked for.
  const names = asked && !combo && meta.model_named !== false ? compareNames(asked, answered) : null;
  if (names === 'maker' || names === 'version') {
    verdict = names;
    reasons.push(names === 'maker' ? 'name_maker' : 'name_version');
  } else if (names === 'same') {
    reasons.push('name_same');
  }
  if (combo) reasons.push('combo');

  const known = claimed && claimed !== 'other';
  if (form === 'none') {
    reasons.push('no_id');
  } else if (known && maker === claimed) {
    reasons.push('id_fits');
    if (verdict === 'none') verdict = 'fits';
  } else if (known && ((maker && maker !== claimed) || (OWN_FORM_ONLY.has(claimed) && COMPATIBLE.has(form)))) {
    reasons.push('id_foreign');
    if (verdict === 'none') verdict = 'translated';
  } else {
    reasons.push('id_common');
  }

  if (row.has_signature || meta.thinking === 'signed') reasons.push('signed');
  else if (meta.thinking === 'unsigned' && claimed === 'anthropic') {
    reasons.push('unsigned');
    if (verdict === 'fits' || verdict === 'none') verdict = 'translated';
  }
  if (claimed === 'anthropic' && /^req_01[0-9A-Za-z]{20,}$/.test(text(meta.request_id) || '')) reasons.push('request_id');
  reasons.push(NAMED_BY_ANSWER.has(row.source_tool) && meta.model_named !== false ? 'named_by_answer' : 'named_by_tool');
  return { verdict, reasons, form, maker, asked, answered, claimed, combo };
}

/** Failed requests have no answer to judge. */
export const hasAnswer = (row) => !(row.status_code >= 400) && !/^(error|failed|timeout|aborted)/i.test(row.status || '');

const SLOT_MS = 900_000;
const RUNS_PER_SLOT = 6;
const WARN_MIN = 3;
const NEW_MIN = 5;
const OLD_MIN = 20;
const OLD_SHARE = 0.9;
const DAY = 86_400_000;

/**
 * Add one request, in time order, to the runs of its route.
 * A run is [verdict, form, answered, reasons, count, first time, last time, last request id].
 */
export function addToRoutes(routes, row) {
  const seen = judgeRequest(row);
  const route = [row.source_tool, row.account_id, row.provider, seen.combo ? `combo:${seen.combo}` : seen.asked || seen.answered];
  const key = JSON.stringify(route);
  const runs = routes[key] ??= [];
  const what = [seen.verdict, seen.form, seen.answered, seen.reasons.join(' ')];
  const same = (run) => what.every((value, i) => run[i] === value);
  const last = runs[runs.length - 1];
  if (last && same(last)) {
    last[4] += 1;
    last[6] = row.created_at;
    last[7] = row.id;
    return;
  }
  runs.push([...what, 1, row.created_at, row.created_at, row.id]);
  if (runs.length <= RUNS_PER_SLOT) return;
  // Forms that keep taking turns: fold the oldest run into a later one like it. The newest stays as it is.
  const alike = (a, b) => [0, 1, 2, 3].every((i) => a[i] === b[i]);
  for (let old = 0; old < runs.length - 2; old += 1) {
    const like = runs.slice(old + 1, -1).find((run) => alike(run, runs[old]));
    if (!like) continue;
    like[4] += runs[old][4];
    like[5] = runs[old][5];
    runs.splice(old, 1);
    return;
  }
}

const wrongModel = (run) => run[0] === 'maker' || run[0] === 'version';
/** Wrong answers are counted for one day exactly, so their runs stay as short as a slot. */
const mayJoin = (last, run) => [0, 1, 2, 3].every((i) => last[i] === run[i]) &&
  (!wrongModel(run) || Math.floor(Date.parse(last[5]) / SLOT_MS) === Math.floor(Date.parse(run[6]) / SLOT_MS));

/** Append later runs to earlier ones. */
export function joinRoutes(target, later) {
  for (const [key, runs] of Object.entries(later)) {
    const all = target[key] ??= [];
    for (const run of runs) {
      const last = all[all.length - 1];
      if (last && mayJoin(last, run)) {
        all[all.length - 1] = [...last.slice(0, 4), last[4] + run[4], last[5], run[6], run[7]];
      } else all.push(run);
    }
  }
  return target;
}

/** A long uniform past followed by a clear new form. Routes that always mixed forms never count. */
function findChange(runs, now) {
  const seen = runs.filter((run) => run[1] !== 'none');
  if (seen.length < 2) return null;
  const look = (run) => run[1];
  const to = look(seen[seen.length - 1]);
  let start = seen.length;
  let fresh = 0;
  while (start > 0 && look(seen[start - 1]) === to) fresh += seen[--start][4];
  const past = new Map();
  let total = 0;
  for (const run of seen.slice(0, start)) {
    past.set(look(run), (past.get(look(run)) || 0) + run[4]);
    total += run[4];
  }
  const [from, count] = [...past].sort((a, b) => b[1] - a[1])[0] || [];
  // Going back to the usual form after a few strays is no change.
  if (from === to || fresh < NEW_MIN || !(count >= OLD_MIN) || count / total < OLD_SHARE) return null;
  const at = seen[start][5];
  if (now - Date.parse(at) > 7 * DAY) return null; // the new normal by now
  return { from, to, at, before: count, since: fresh };
}

const RANK = { changed: 0, maker: 1, version: 2, translated: 3, fits: 4, none: 5 };

/** The names in a stored route key, or null when the key is damaged. */
function routeOf(key) {
  try {
    return JSON.parse(key);
  } catch {
    return null;
  }
}

/** One line per route: what its recent answers looked like, and whether that changed. */
export function summarizeRoutes(routes, now = Date.now()) {
  return Object.entries(routes).filter(([key]) => routeOf(key)).map(([key, runs]) => {
    const [source, account, provider, model] = routeOf(key);
    const evident = runs.filter((run) => run[0] !== 'none');
    // Only runs that lie completely inside the last day: rather one too few than one too many.
    const wrong = runs.filter((run) => wrongModel(run) && now - Date.parse(run[5]) < DAY && Date.parse(run[6]) <= now);
    const mismatches = wrong.reduce((n, run) => n + run[4], 0);
    // The members of a router's model group take turns on purpose.
    const change = model.startsWith('combo:') ? null : findChange(runs.filter((run) => Date.parse(run[6]) <= now), now);
    const shown = (mismatches >= WARN_MIN && wrong[wrong.length - 1]) || evident[evident.length - 1] || runs[runs.length - 1];
    return {
      key, source, account, provider, model: model.replace(/^combo:/, ''), combo: model.startsWith('combo:'),
      verdict: change ? 'changed' : shown[0],
      form: shown[1], answered: shown[2], reasons: shown[3].split(' '),
      change, mismatches: mismatches >= WARN_MIN ? mismatches : 0,
      requests: runs.reduce((n, run) => n + run[4], 0),
      withId: runs.reduce((n, run) => n + (run[1] === 'none' ? 0 : run[4]), 0),
      lastAt: runs[runs.length - 1][6], requestId: shown[7],
    };
  }).sort((a, b) => RANK[a.verdict] - RANK[b.verdict] || b.requests - a.requests);
}

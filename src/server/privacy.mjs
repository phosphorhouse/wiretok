/**
 * The one place that decides what a masked account, path, title or key looks like. The server,
 * exports, warnings, filters and the command line all use it, always on whole values and never on
 * finished JSON or on shortened text.
 *
 * - A text is judged by what it says, not by how it is spelled: it is decoded first.
 * - What might be an address or a key is hidden, also when that is not certain.
 * - Stored captures and paired viewers get the fields on a short list, and nothing else.
 * - What was shown can be used in a filter: resolveShown() finds the real value again. An edit goes
 *   through accountToEdit(), which refuses a name that is not clear.
 * - Rules look at each part of a text once. A long text must not stop the server.
 */
import { maskIdentifier, maskWorkspacePath } from '../contracts.mjs';

const HIDDEN = '[REDACTED]';

/* ------------------------------------------------------------- What a text really says */

const ENTITIES = { commat: '@', period: '.', colon: ':', sol: '/', quot: '"', apos: "'", lt: '<', gt: '>', equals: '=', quest: '?', amp: '&' };
const character = (code) => (code > 0 && code < 0x110000 ? String.fromCodePoint(code) : '');
const percent = (bytes) => {
  try {
    return decodeURIComponent(bytes);
  } catch {
    return Buffer.from(bytes.replaceAll('%', ''), 'hex').toString('latin1'); // not UTF-8
  }
};

/** Undo URL, HTML and JSON spellings, also several on top of each other, and look-alike characters. */
function decode(text) {
  let plain = text;
  for (let round = 0; round < 50; round += 1) {
    const before = plain;
    if (plain.includes('%')) plain = plain.replace(/(?:%[0-9a-f]{2})+/gi, percent);
    if (plain.includes('&')) {
      plain = plain.replace(/&#(?:x([0-9a-f]{1,6})|(\d{1,7}));?/gi, (_, hex, dec) => character(hex ? parseInt(hex, 16) : Number(dec)))
        .replace(/&([a-z]{2,6});/gi, (all, name) => ENTITIES[name.toLowerCase()] ?? all);
    }
    if (plain.includes('\\')) plain = plain.replace(/(?<!\\)\\+(?:u\{([0-9a-f]{1,6})\}|u([0-9a-f]{4})|x([0-9a-f]{2}))/gi, (_, ...hex) => character(parseInt(hex[0] || hex[1] || hex[2], 16)));
    if (plain.includes('=40')) plain = plain.replace(/=40(?=[\w-]+(?:\.|=2E)\w)/gi, '@').replace(/(?<=@[\w.-]{1,60})=2E/gi, '.');
    if (plain === before) break;
  }
  if (/[^\x00-\x7f]/.test(plain)) plain = plain.replace(/[\u00ad\u200b-\u200f\u2060-\u2064\ufeff]/g, '').normalize('NFKC');
  return plain.replace(/(?<!\s)\s*[[({<]\s*at\s*[\])}>]\s*/gi, '@').replace(/(?<!\s)\s*[[({<]\s*dot\s*[\])}>]\s*/gi, '.');
}

/* ------------------------------------------------------------- Addresses */

/** Stored account <-> its label. rememberAccounts() fills it, nothing else does. */
const accounts = { label: new Map(), id: new Map() };
const VEILED = /(?:^|[^\p{L}\p{N}])(?:.\*\*\*.?|.\*)(?:~\d+)*$/u; // p***n, or p***n~2 for the next one

/** First and last letter, for the label of an account. */
const initials = (local, domain) => `${maskIdentifier(`${local.replaceAll('@', '') || '*'}@x`).slice(0, -2)}@${domain}`;
/** In a text: the label of a known account, otherwise only the first letter, which is nobody's label. */
const mention = (local, domain) => accounts.label.get(`${local}@${domain}`) ?? `${[...local.replace(/^[^\p{L}\p{N}]+/u, '')][0] ?? ''}***@${domain}`;

/** After an @: a host, an IP address or nothing at all, but not "package@latest", "package@1.2.3" or "claude@20250514". */
const DOMAIN = String.raw`(?!(?:latest|default|next|beta|canary|v?\d+(?:\.\d+){0,2}(?:[-+][\w.]+)?)(?![\w-]|\.\w))(\[[^\]\s]{1,60}\]|[\p{L}\p{N}_][\p{L}\p{N}._-]*|(?![\p{L}\p{N}_\[]))`;
const WORD = String.raw`[^\s"<>()\[\]{},;:|\\/@]`;
/** Spaces and a comment between a name and its @, when a real domain follows. */
const LOOSE = /(?<!\s)(?:\s*\([^()\n]{1,60}\))?\s*@\s*(?=[\p{L}\p{N}_-]+(?:\.[\p{L}\p{N}_-]+)*\.\p{L}{2,})/gu;
const QUOTED = new RegExp(String.raw`(["'“”„‘’])((?:(?!\1)[^\n@\\]|\\.){1,80})["'“”‘’]@` + DOMAIN, 'gu');
const WITH_SLASH = new RegExp(String.raw`(?<![^\s"(<:,;|])([^\s@/\p{L}\p{N}]{0,3})([\p{L}\p{N}](?:${WORD}|/)*/${WORD}+)@` + DOMAIN, 'gu');
const PLAIN = new RegExp(String.raw`(?<!${WORD})(${WORD}+)@` + DOMAIN, 'gu');
/** An address with something in front of the @ that no rule above knows. */
const ODD = new RegExp(String.raw`(?<![^\s])([^\s@]*[^\s@\p{L}\p{N}])@` + DOMAIN, 'gu');

function maskAddresses(text, name = mention) {
  if (!text.includes('@')) return text;
  const veil = (local, domain) => (VEILED.test(local) ? `${local}@${domain}` : name(local, domain));
  return text
    .replace(LOOSE, '@')
    .replace(QUOTED, (_, quote, local, domain) => veil(local, domain))
    .replace(WITH_SLASH, (_, before, local, domain) => before + veil(local, domain))
    .replace(PLAIN, (all, word, domain) => {
      const local = word.replace(/^[^\p{L}\p{N}]+/u, '');
      return local ? word.slice(0, word.length - local.length) + veil(local, domain) : all;
    })
    .replace(ODD, (all, local, domain) => (/[\p{L}\p{N}]/u.test(local) && (domain.includes('.') || !local.endsWith('/')) ? veil(local, domain) : all));
}

/* ------------------------------------------------------------- Keys, logins and web addresses */

/** Known beginnings of keys, whatever follows. */
const KNOWN_KEY = /(?<![A-Za-z0-9])(?:(?:sk|rk|pk)[-_][\w-]{10,}|(?:gh[a-z]|github_pat|glpat|xox[a-z]|xapp|whsec)[-_][\w-]{12,}|(?:hf|npm|gsk|xai)[-_]\w{16,}|(?:AIza|ya29\.|A[KS]IA)[\w-]{14,}|eyJ[\w-]{6,}(?:\.[\w-]*)*)/gi;
const PEM = /-----BEGIN [^-]{0,40}KEY[^-]{0,40}-----[\s\S]*?(?:-----END [^-]*-----|$)/g;
const SECRET_NAME = String.raw`secret|passw|passcode|passphrase|pwd|credential|authoriz|cookie|bearer|jwt|(?:api|private|access|signing|encryption|client|auth)[-_ ]?key|(?<![a-z])(?:auth|pat|pin|otp)(?![a-z])|token(?!s|i[sz])|(?:access|auth|refresh|session|bearer|api|login)[-_ ]?tokens`;
const HEADER = /\b((?:proxy-)?authorization|(?:set-)?cookie)(["']?\s*[:=]\s*)[^\r\n]+/gi;
const NAMED = new RegExp(String.raw`((?:${SECRET_NAME}|_key|(?<![a-z])key(?=["']?\s*=))[\w.-]{0,60}["']?\s*(?:=>|[:=])\s*)(\[REDACTED\]|"[^"]*"|'[^']*'|[^\s"',;&}]+)`, 'gi');
/** curl -u me:pass, --api-key value */
const OPTION = new RegExp(String.raw`(?<!\S)(--?[\w-]{0,40}(?:${SECRET_NAME})[\w-]{0,40}\s+|(?:-u|--user)[\s=]{1,3}(?=\S+:))(\[REDACTED\]|"[^"]*"|'[^']*'|\S+)`, 'gi');
const LOGIN = /\b(Bearer|Basic|Digest|Negotiate)(\s+)([\w.~+/-]{4,}=*)/gi;
const URL_LOGIN = /(\b[a-z][a-z0-9+.-]{0,30}:\/\/)(?:[^\s/?#<>]*@|[^\s@/]{0,200}:(?!\d+(?:[/?#\s]|$))[^\s@]{0,200}@)/gi;
const QUERY = /(?<=[\w/)\]}])[?#&][\w.~[\]-]+=[^\s<>]*/g;

/** A web address or an absolute path ends where its query or fragment starts. */
function cutQuery(word) {
  const end = word.search(/[?#]/);
  return end > 0 && /:\/\/|(?:^|["'(=])(?:\/|www\.)/i.test(word.slice(0, end)) ? word.slice(0, end) : word;
}

/** "Basic setup" and "Bearer token" are words, "Basic dXNlcjpwYXNz" and "Bearer qmbjt" are logins. */
function maskLogin(all, scheme, space, value) {
  if (/^bearer$/i.test(scheme)) return /^(?:tokens?|auth\w*|headers?|schemes?|keys?|logins?)$/i.test(value) ? all : `${scheme}${space}${HIDDEN}`;
  if (/^[A-Z]?[a-z]{1,15}[.]?$/.test(value) && !(/^basic$/i.test(scheme) && /^[\x20-\x7e]*:[\x20-\x7e]*$/.test(Buffer.from(value, 'base64').toString('latin1')))) return all;
  return `${scheme}${space}${HIDDEN}`;
}

const UUID = /[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}/gi;
/** A long word that jumps between small letters, capitals and digits was not written by a person. */
function maskUnknownKey(word) {
  const jumps = word.replace(UUID, '').match(/[a-z](?=[A-Z0-9])|[A-Z](?=[0-9])|[0-9](?=[A-Za-z])/g);
  return jumps && jumps.length >= 5 ? HIDDEN : word;
}

const maskKeys = (text) => text.replace(PEM, HIDDEN).replace(KNOWN_KEY, HIDDEN);

/** Everything that may not be read in a text. `isId` keeps long IDs, which look like unknown keys. */
function hide(text, isId, name) {
  let safe = text;
  if (safe.includes('//')) safe = safe.replace(URL_LOGIN, '$1');
  if (/[?#&]/.test(safe)) safe = safe.replace(/[^\s<>]+/g, cutQuery).replace(QUERY, '');
  safe = maskKeys(safe).replace(LOGIN, maskLogin).replace(HEADER, `$1$2${HIDDEN}`).replace(NAMED, `$1${HIDDEN}`).replace(OPTION, `$1${HIDDEN}`);
  safe = maskAddresses(maskWorkspacePath(safe), name);
  return isId ? safe : safe.replace(/[\w+=~-]{20,}/g, maskUnknownKey);
}

/** Hide what is private however it is spelled. Only a text with something behind its spelling is shown decoded. */
function inEverySpelling(text, cover) {
  const safe = cover(text);
  const plain = decode(safe);
  if (plain === safe) return safe;
  const cleaned = cover(plain);
  return cleaned === plain ? safe : cleaned;
}

const known = new Map(); // answers repeat the same names over and over
const KNOWN_LIMIT = 20_000;

/** One text as it may be shown. */
export function maskPrivateText(value, { isId = false } = {}) {
  const text = String(value);
  if (text.length < 3) return text;
  const cache = `${isId ? 'i' : 't'}${text}`;
  let safe = known.get(cache);
  if (safe !== undefined) return safe;
  safe = inEverySpelling(text, (part) => hide(part, isId));
  if (known.size >= KNOWN_LIMIT) known.clear();
  if (text.length < 1000) known.set(cache, safe);
  return safe;
}

/** The same for a name that becomes part of a stored ID. It must not depend on the known accounts. */
export const maskStoredName = (text) => inEverySpelling(text, (part) => hide(part, true, initials));

/* ------------------------------------------------------------- IDs that can be used again */

const LOOKS_MASKED = /\*|<user>|\[REDACTED\]|~\d+$/;

/** p***n@mail.test, p***n~2@mail.test and so on: the first one that is still free. */
function freeLabel(masked, taken) {
  let label = masked;
  for (let n = 2; taken.has(label); n += 1) label = masked.replace(/@(?=[^@]*$)|$/, `~${n}$&`);
  return label;
}

let remembered = '';
/**
 * Give every stored account its label, in the order in which the accounts were stored. Only that
 * decides, so the page, a phone, an export and the command line always agree, also after a restart.
 */
export function rememberAccounts(db) {
  const ids = db.prepare('SELECT account_id FROM accounts ORDER BY rowid').all().map((row) => row.account_id);
  const list = ids.join('\n');
  if (list === remembered) return;
  remembered = list;
  known.clear();
  accounts.label.clear();
  accounts.id.clear();
  for (const id of ids) {
    const masked = maskStoredName(id);
    // A name that already looks masked needs a label of its own too.
    if (masked === id && !LOOKS_MASKED.test(id)) continue;
    const label = freeLabel(masked, accounts.id);
    accounts.label.set(id, label);
    accounts.id.set(label, id);
  }
}

const idShown = new Map(); // other IDs, such as sessions -> what is shown for them
const idMeant = new Map(); // and back

/** Two sessions never become one, and a filter finds the right one. */
function maskId(id) {
  let label = idShown.get(id);
  if (label !== undefined) return label;
  const masked = maskPrivateText(id, { isId: true });
  if (masked === id && !LOOKS_MASKED.test(id)) return id;
  label = freeLabel(masked, idMeant);
  idShown.set(id, label);
  idMeant.set(label, id);
  return label;
}

const ACCOUNT_FIELD = /^account(?:_?id)?$/i;
/** Often a copy of the account ID, so it shows the same label. */
const ACCOUNT_NAME = /^(?:account_email|email_or_label|display_name)$/;
const ADDRESS = /(?<![^\s"<>()[\]{},;:|\\/@])[^\s"<>()[\]{},;:|\\/@]+@(?:\[[^\]\s]{1,60}\]|[\p{L}\p{N}_][\p{L}\p{N}._-]*)/gu;
const labelsToNames = (text) => text.replace(ADDRESS, (label) => accounts.id.get(label) ?? label);

/** The stored value behind a value that a masked viewer typed or clicked, for a filter called `name`. */
export function resolveShown(value, name = '') {
  if (typeof value !== 'string') return value;
  if (ACCOUNT_FIELD.test(name)) return accounts.id.get(value) ?? value;
  return idMeant.get(value) ?? labelsToNames(value);
}

function unclear(what) {
  return Object.assign(new Error(`${what} is a masked name that does not say clearly what is meant. Turn masking off to change it.`), { statusCode: 409 });
}

/**
 * The stored account that an edit is for. `masked` says whether the caller sees labels, `sure` whether
 * it said so itself. A wrong guess would change another person's account, so there is none.
 */
export function accountToEdit(db, shown, { masked, sure = false }) {
  const stored = Boolean(db.prepare('SELECT 1 FROM accounts WHERE account_id = ?').get(shown));
  if (masked) rememberAccounts(db);
  const id = masked ? accounts.id.get(shown) : undefined;
  if (id === undefined ? !stored && LOOKS_MASKED.test(shown) : id !== shown && stored && !sure) throw unclear(shown);
  return id ?? shown;
}

/** A form that comes back from a masked page: what was not changed keeps its stored value. */
export function restoreShown(body, stored, cover, field = '') {
  if (typeof body === 'string') {
    if (typeof stored === 'string' && body === cover(stored, field)) return stored;
    const text = labelsToNames(body);
    if (/\*(?:~\d+)*@/.test(text) && !accounts.label.has(text)) throw unclear(body);
    return text;
  }
  if (Array.isArray(body)) return body.map((item, i) => restoreShown(item, stored?.[i], cover, field));
  if (!body || typeof body !== 'object') return body;
  const known = Object.keys(stored ?? {});
  const names = new Map(known.map((name) => [cover(name), name]));
  // Two names behind one mask came back as one. Saving that would lose the other.
  if (names.size < known.length) throw unclear(`A name in ${field}`);
  return Object.fromEntries(Object.entries(body).map(([key, item]) => {
    const name = names.get(key) ?? key;
    // Settings can also be sent as contextWindowOverrides, but they are stored as context_window_overrides.
    const before = stored?.[name] ?? stored?.[name.replace(/[A-Z]/g, (letter) => `_${letter.toLowerCase()}`)];
    return [name, restoreShown(item, before, cover, name)];
  }));
}

/* ------------------------------------------------------------- Whole answers */

const ID_FIELD = /(?:^|[-_])(?:ids?|key|hash|fingerprint)$|I[dD]s?$|^(?:session|account|parent|root|self)$|model|^(?:answered|asked|request_ids)$/;
const PRIVATE_FIELD = new RegExp(SECRET_NAME, 'i');
/** Numbers that Wiretok and the providers call a token something. Any other number with such a name may be a login. */
const COUNTERS = new Set(`token_count token_limit token_budget token_threshold token_cost token_cost_usd token_frames token_frame_count
  input_token_count output_token_count cached_token_count reasoning_token_count tool_token_count total_token_count
  prompt_token_count candidates_token_count thoughts_token_count cached_content_token_count tool_use_prompt_token_count
  first_token_ms time_first_token_ms time_to_first_token time_to_first_token_ms model_auto_compact_token_limit
  input_cost_per_token output_cost_per_token cache_read_input_token_cost cache_creation_input_token_cost`.replaceAll('_', '').split(/\s+/));
const isCounter = (field) => COUNTERS.has(field.replace(/[-_]/g, '').toLowerCase());
const isSecret = (field, value) => value !== null && typeof value !== 'boolean' && PRIVATE_FIELD.test(field) && !(typeof value === 'number' && isCounter(field));
/** What a tool or a provider sent along. Its field names are not ours and can be private too. */
const FOREIGN = /^(?:meta|headers|attribution|raw|extra)$|_json$/;
/** Remembers in a masked copy which values are labels already. A label can look like another stored ID. */
const LABELS = Symbol('labels');

function maskJson(text) {
  try {
    return JSON.stringify(maskPrivate(JSON.parse(text), '', true));
  } catch {
    return maskPrivateText(text);
  }
}

/** A copy of an answer in which every text is masked and secrets are gone, whatever type they have. */
export function maskPrivate(value, field = '', foreign = false) {
  if (typeof value === 'string') {
    if (field.endsWith('_json')) return maskJson(value);
    if (ACCOUNT_FIELD.test(field) || ACCOUNT_NAME.test(field)) return accounts.label.get(value) ?? maskPrivateText(value, { isId: ACCOUNT_FIELD.test(field) });
    return ID_FIELD.test(field) ? maskId(value) : maskPrivateText(value);
  }
  if (!value || typeof value !== 'object' || value instanceof Date) return value;
  if (Array.isArray(value)) return value.map((item) => maskPrivate(item, field, foreign));
  const named = typeof value.name === 'string' && 'value' in value && PRIVATE_FIELD.test(value.name); // { name: 'Cookie', value: … }
  const out = {};
  const labels = new Map();
  for (const [key, item] of Object.entries(value)) {
    if (isSecret(key, item) || (named && key === 'value')) continue;
    const isLabel = value[LABELS]?.get(key) === item;
    const masked = isLabel ? item : maskPrivate(item, key, foreign || FOREIGN.test(key));
    if (isLabel || (typeof item === 'string' && masked !== item && (ID_FIELD.test(key) || ACCOUNT_NAME.test(key)))) labels.set(key, masked);
    const name = foreign || !/^\w+$/.test(key) ? maskPrivateText(key) : maskKeys(key);
    Object.defineProperty(out, name, { value: masked, enumerable: true, configurable: true, writable: true });
  }
  if (labels.size) out[LABELS] = labels;
  return out;
}

/** The owner's own settings stay usable: paths and web addresses remain, addresses and known keys do not. */
export function maskSettings(value) {
  if (typeof value === 'string') return inEverySpelling(value, (text) => maskAddresses(maskKeys(text)));
  if (!value || typeof value !== 'object' || value instanceof Date) return value;
  if (Array.isArray(value)) return value.map(maskSettings);
  return Object.fromEntries(Object.entries(value).map(([key, item]) => [maskSettings(key), maskSettings(item)]));
}

/* ------------------------------------------------------------- Short lists of what may leave */

const NUMBER = 'number';
const TEXT = 'text';
const numbers = (names) => Object.fromEntries(names.split(' ').map((name) => [name, NUMBER]));
const texts = (names) => Object.fromEntries(names.split(' ').map((name) => [name, TEXT]));

/** Copy only what the list names, and only in the type that it names. */
function pick(value, list) {
  if (list === NUMBER) return typeof value === 'number' || typeof value === 'boolean' ? value : null;
  if (list === TEXT) return typeof value === 'string' ? value : pick(value, NUMBER);
  if (Array.isArray(list)) return Array.isArray(value) ? value.slice(0, 400).map((item) => pick(item, list[0])) : null;
  if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
  return Object.fromEntries(Object.entries(list).filter(([name]) => value[name] !== undefined).map(([name, inner]) => [name, pick(value[name], inner)]));
}

const STREAM = {
  waterfall: numbers('connect_ms wait_ms ttfr_ms reasoning_ms ttfa_ms decode_ms total_ms'),
  itl: { ...numbers('count p50_ms p95_ms max_ms mean_ms std_ms cv'), samples_ms: [NUMBER], stalls: [numbers('at_ms gap_ms')] },
  timeline: [{ ...numbers('i t_ms dt_ms bytes'), ...texts('kind event') }],
  streaming_integrity: { ...numbers('score tail_dump_ratio chunk_count'), ...texts('verdict') },
};
const TOKENS = numbers('input_tokens uncached_input_tokens output_tokens reasoning_tokens cache_read_tokens cache_write_tokens cache_write_5m_tokens cache_write_1h_tokens cache_write_30m_tokens cache_write_12h_tokens');
const EVIDENCE = [{ ...numbers('points'), ...texts('code kind detail') }];
const ANALYSIS = {
  ...texts('engineVersion mode endpointMode claimedModel wireModel wireFamily claimedFamily verdict summary'),
  ...numbers('authenticityScore proofCount truncated'),
  evidence: { ...numbers('positivePoints negativePoints referencePoints'), positive: EVIDENCE, negative: EVIDENCE },
  flags: [texts('severity code detail')],
  selfReportVsWire: { ...numbers('mismatch familyConflict'), selfReportedModels: [TEXT] },
  timing: numbers('ttftMs ttfrMs ttfaMs tpotMs tokPerSec totalMs chunkCount jitterMs'),
  tokens: TOKENS,
  parsed: {
    ...texts('id model mode service_tier prompt_cache_retention system_fingerprint output_text'), ...numbers('frameCount'),
    thinking: [{ ...numbers('textChars'), signature: numbers('present plausible length') }],
  },
  ...STREAM,
};
const HEADERS = texts('server via content-type openai-model openai-version openai-processing-ms x-request-id request-id cf-ray x-goog-request-id x-envoy-upstream-service-time');
const CAPTURE = {
  ...texts('capture_id created_at source_tool endpoint_mode requested_model wire_model self_reported_model response_id system_fingerprint service_tier prompt_cache_retention verdict base_url'),
  ...numbers(`id has_signature signature_length input_tokens output_tokens cache_read_tokens cache_write_tokens cache_ttl_30m_tokens
    cache_ttl_12h_tokens reasoning_tokens instructions_tokens ttft_ms ttfr_ms ttfa_ms tpot_ms total_ms tok_per_sec chunk_count jitter_ms authenticity_score`.replace(/\s+/g, ' ')),
  ...STREAM, headers: HEADERS, analysis: ANALYSIS,
};

/** Shorten only what is masked already. Half an address no longer looks like one. */
function shorten(value) {
  if (typeof value === 'string') return value.slice(0, 600);
  if (Array.isArray(value)) return value.map(shorten);
  return value && typeof value === 'object' ? { ...value, ...Object.fromEntries(Object.entries(value).map(([name, item]) => [name, shorten(item)])) } : value;
}

/** Host and plain path words. A path can hold an account or a key. */
function plainUrl(url) {
  const [, host, rest] = /^([a-z][a-z0-9+.-]*:\/\/[^/?#]*)([^?#]*)/i.exec(maskPrivateText(url)) ?? [];
  return host ? host + rest.split('/').map((part) => (/^(?:[a-z]{0,20}|v\d\w{0,8})$/.test(part) ? part : '…')).join('/') : '';
}

/** A stored capture without its texts: measurements, verdict and evidence. */
export function captureForDisplay(capture) {
  const card = pick(capture, CAPTURE);
  const frames = [...(card.timeline ?? []), ...(card.analysis?.timeline ?? [])];
  for (const frame of frames.filter(Boolean)) frame.preview = ''; // the page expects a text
  if (card.base_url) card.base_url = plainUrl(card.base_url);
  if (card.analysis?.parsed?.output_text) card.analysis.parsed.output_text = '[redacted]';
  return shorten(maskPrivate(card));
}

/** Every name under which a text, a list or an object may reach a paired phone. Numbers always may. */
const PHONE = new Set(`
  ok type title detail error service version ts updatedAt updated_at exported_at privacyMask
  requests request rows sessions activeSessions recentSessions activeContextSessions trees children swarmTrees merged_hops topExpensiveRequests
  accounts models routes warnings groups quotas byAccount byModel bySource top_models totals kpis rolling5h perRequestStats timeseries heatmap filters
  created_at started_at last_event_at first_seen_at last_seen_at captured_at captured date from to since lastAt eta reset reset_at window_reset
  quota_5h_reset_at quota_7d_reset_at milestoneAt milestone_at era
  source source_tool sourceTool provider model model_id modelId model_raw raw_model primary_model_id requested_model combo combo_name display_name plan_type
  account account_id account_id_masked account_email email_or_label group_name detected_plan detected_tier_source detected_tier_confidence tier_or_model
  session session_id parent_session_id workspace agent_role run_status warning_level window window_key window_source
  status state kind level endpoint_mode speed_confidence pricing_status currency
  identity asked answered claimed form verdict reasons captureId
  alerts hud_prefs compact_targets context_window_overrides agy_compact_hook mode watch_mode watcher teeProxy ports custom_paths disabled_sources disabledSources
`.trim().split(/\s+/));
const listNames = (list) => {
  for (const [name, inner] of Object.entries(Array.isArray(list) ? list[0] : list)) {
    if (inner === NUMBER) continue;
    PHONE.add(name);
    if (typeof inner === 'object' && typeof inner[0] !== 'string') listNames(inner);
  }
};
listNames({ captures: CAPTURE, items: CAPTURE });

function onlyListed(value) {
  if (Array.isArray(value)) return value.map(onlyListed);
  if (!value || typeof value !== 'object') return value;
  return Object.fromEntries(Object.entries(value).filter(([name, item]) => PHONE.has(name) || item === null || !['string', 'object'].includes(typeof item))
    .map(([name, item]) => [name, onlyListed(item)]));
}

/** An answer for a paired phone: only listed fields, and those masked. */
export const forPairedViewer = (value) => onlyListed(maskPrivate(value));

/* ------------------------------------------------------------- Exports that are made to be shared */

const PARTS = new Set('filters kpis rolling5h perRequestStats byAccount byModel bySource requests quotas merged_hop'.split(' '));
const NAMES = new Set('account_id account_id_masked account_email session_id parent_session_id model_id modelId model_raw raw_model workspace'.split(' '));
const CODES = new Set('provider source_tool sourceTool era plan_type detected_plan effort service_tier window_key speed_confidence pricing_status endpoint_mode verdict'.split(' '));
const TIME = /_at$|^(?:from|to|since|window_start|window_reset)$/;
const STATUS = /^(?:(?:error:)?\d{3}|ok|success|succeeded|completed?|error|failed|failure|timeout|cancell?ed|aborted|incomplete|pending|running|unknown)$/i;

/** For a masked export: masked names, codes, times and numbers. Every other field stays, but it is empty. */
export function forSharing(value, name = '') {
  if (typeof value === 'string') {
    if (name === 'title') return '';
    if (name === 'status') return STATUS.test(value) ? value : 'error';
    if (CODES.has(name)) return /^[\w.:+-]{0,40}$/.test(value) ? value : null;
    if (TIME.test(name)) return /^[\dT :.Z+-]*$/.test(value) ? value : null;
    return NAMES.has(name) ? value : null;
  }
  if (!value || typeof value !== 'object') return value;
  if (name && !PARTS.has(name)) return null;
  if (Array.isArray(value)) return value.map((item) => forSharing(item, name));
  return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, forSharing(item, key)]));
}

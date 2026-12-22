/**
 * Usage totals without rescanning every request.
 *
 * `usage_slots` keeps one row per quarter hour with everything the dashboard adds up.
 * Triggers on `requests` mark a slot as stale (rev = 0) whoever writes it: this server,
 * the CLI or an older Wiretok. Only stale slots are read again. In memory the slots are
 * joined to calendar days of the viewer's time zone, because every zone offset in use is
 * a multiple of 15 minutes.
 *
 * Percentiles stay exact: a slot also keeps the measured values themselves.
 * While a slot is read, every answer in it is also judged once (see passive-judge.mjs).
 */
import { MAX_SANE_TOK_PER_SEC, MAX_SANE_TTFT_MS } from '../contracts.mjs';
import { addToRoutes, hasAnswer, joinRoutes } from '../forensics/passive-judge.mjs';

const SLOT_MS = 900_000;
const TOP_REQUESTS = 15;
const MAX_ZONES = 2;
/** This row only counts how often slots were built. Slot -1 holds times that cannot be read. */
const COUNTER = -2;
/** Bump when a slot stores or judges something differently; every slot is then built again. */
const FORMAT = '2';

/** Columns whose change makes a slot stale. */
const TRACKED = [
  'created_at', 'account_id', 'account_email', 'source_tool', 'model_id', 'provider',
  'merged_into_id', 'is_probe', 'pricing_status', 'speed_confidence',
  'input_tokens', 'uncached_input_tokens', 'output_tokens', 'cache_read_tokens', 'cache_write_tokens',
  'reasoning_tokens', 'compressed_tokens', 'api_list_cost_usd', 'billed_cost_usd',
  'cache_savings_usd', 'compression_savings_usd',
  'ttft_ms', 'latency_ms', 'tok_per_sec', 'queue_wait_ms', 'reasoning_duration_ms',
  'response_id', 'combo_name', 'has_signature', 'status', 'status_code', 'meta_json',
];

const TOKENS = [
  'input_tokens', 'uncached_input_tokens', 'output_tokens', 'cache_read_tokens', 'cache_write_tokens',
  'reasoning_tokens', 'compressed_tokens',
];
const COSTS = ['api_list_cost_usd', 'billed_cost_usd', 'cache_savings_usd', 'compression_savings_usd'];
const WHOLE = [
  ...TOKENS, 'requests', 'unpriced_requests', 'unbilled_requests',
  'ttft_n', 'latency_n', 'tps_n', 'measured_n', 'queue_n', 'ttft_all_n', 'tps_all_n',
];
const BROKEN = [...COSTS, 'ttft_sum', 'latency_sum', 'tps_sum', 'queue_sum', 'ttft_all_sum', 'tps_all_sum'];
// A cell keeps its numbers in one array: whole numbers, amounts, then a correction per amount.
const AMOUNTS = WHOLE.length;
const CARRY = AMOUNTS + BROKEN.length;
const WIDTH = CARRY + BROKEN.length;
const AT = Object.fromEntries([...WHOLE, ...BROKEN].map((key, i) => [key, i]));
const SAMPLES = ['cost', 'ttft', 'tps', 'latency', 'reasoning'];

/** Any other shape than UTC ISO text cannot be ordered as text and lands in slot -1. */
const slotSql = (col) => `CASE WHEN ${col} GLOB '????-??-??T??:??:??*Z' THEN unixepoch(${col}) / 900 ELSE -1 END`;
const markSql = (row) => `
  UPDATE usage_slots SET rev = 0 WHERE slot = ${slotSql(`${row}.created_at`)} AND rev != 0;
  INSERT INTO usage_slots (slot) SELECT ${slotSql(`${row}.created_at`)}
    WHERE NOT EXISTS (SELECT 1 FROM usage_slots WHERE slot = ${slotSql(`${row}.created_at`)});`;

/** A request with any measured time, as the session index stores it. */
export const HAS_TIMING_SQL = 'ttft_ms IS NOT NULL OR tpot_ms IS NOT NULL OR tok_per_sec IS NOT NULL';

/** Create the table, its triggers and the stale marks for rows that were there before. */
export function initUsageIndex(db) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS usage_slots (
      slot INTEGER PRIMARY KEY,
      rev INTEGER NOT NULL DEFAULT 0,
      cells TEXT NOT NULL DEFAULT '[]'
    );
    CREATE INDEX IF NOT EXISTS idx_usage_slots_rev ON usage_slots(rev);
    -- Replaced by the two below, or the first part of another index.
    DROP INDEX IF EXISTS idx_requests_visible_created;
    DROP INDEX IF EXISTS idx_requests_merged_into_id;
    DROP INDEX IF EXISTS idx_requests_is_probe;
    DROP INDEX IF EXISTS idx_requests_source_tool;
    DROP INDEX IF EXISTS idx_requests_era;
    -- Hidden proxy hops by the request they belong to. Without the visible rows, SQLite
    -- no longer picks this index to list those.
    CREATE INDEX IF NOT EXISTS idx_requests_hop_of ON requests(merged_into_id) WHERE merged_into_id IS NOT NULL;
    -- Visible requests by time, and by session with what a session card needs.
    CREATE INDEX IF NOT EXISTS idx_requests_shown ON requests(created_at, id)
      WHERE merged_into_id IS NULL AND COALESCE(is_probe, 0) = 0;
    CREATE INDEX IF NOT EXISTS idx_requests_session_shown
      ON requests(session_id, created_at, id, context_tokens, (${HAS_TIMING_SQL}), pricing_status)
      WHERE merged_into_id IS NULL AND COALESCE(is_probe, 0) = 0;`);
  if (db.prepare("SELECT value FROM meta WHERE key = 'usage_index'").get()?.value === FORMAT) return;
  const list = (row) => TRACKED.map((c) => `${row}.${c}`).join(', ');
  db.exec('SAVEPOINT usage_index');
  try {
    db.exec(`
      DROP TRIGGER IF EXISTS usage_slot_insert;
      DROP TRIGGER IF EXISTS usage_slot_delete;
      DROP TRIGGER IF EXISTS usage_slot_update;
      CREATE TRIGGER usage_slot_insert AFTER INSERT ON requests BEGIN ${markSql('NEW')} END;
      CREATE TRIGGER usage_slot_delete AFTER DELETE ON requests BEGIN ${markSql('OLD')} END;
      CREATE TRIGGER usage_slot_update AFTER UPDATE OF ${TRACKED.join(', ')} ON requests
        WHEN (${list('OLD')}) IS NOT (${list('NEW')})
        BEGIN ${markSql('OLD')} ${markSql('NEW')} END;
      DELETE FROM usage_slots WHERE slot != ${COUNTER};
      INSERT INTO usage_slots (slot) SELECT DISTINCT ${slotSql('created_at')} FROM requests;
      INSERT INTO meta (key, value, updated_at) VALUES ('usage_index', '${FORMAT}', strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
        ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at;
      RELEASE usage_index`);
  } catch (err) {
    db.exec('ROLLBACK TO usage_index; RELEASE usage_index');
    throw err;
  }
}

/** Neumaier sum, the method SQLite uses for SUM(). The correction is stored with each
 *  slot and applied once at the end, so both paths round to the same amount. */
function add(numbers, at, value) {
  const sum = numbers[at];
  const next = sum + value;
  numbers[at + BROKEN.length] += Math.abs(sum) >= Math.abs(value) ? sum - next + value : value - next + sum;
  numbers[at] = next;
}
const later = (a, b) => (a === null || (b !== null && b > a) ? b : a);
const earlier = (a, b) => (a === null || (b !== null && b < a) ? b : a);

function emptyCell(account_id = '', source_tool = '', model_id = '', key = '') {
  return {
    key, account_id, source_tool, model_id,
    provider: null, account_email: null, source_max: null, first_seen_at: null, last_seen_at: null,
    min_cost: null, max_cost: null,
    numbers: new Float64Array(WIDTH),
  };
}

function mergeCell(target, cell) {
  const to = target.numbers;
  const from = cell.numbers;
  for (let i = 0; i < AMOUNTS; i += 1) to[i] += from[i];
  for (let i = AMOUNTS; i < CARRY; i += 1) if (from[i]) add(to, i, from[i]);
  for (let i = CARRY; i < WIDTH; i += 1) to[i] += from[i];
  target.min_cost = earlier(target.min_cost, cell.min_cost);
  target.max_cost = later(target.max_cost, cell.max_cost);
  target.provider = later(target.provider, cell.provider);
  target.account_email = later(target.account_email, cell.account_email);
  target.source_max = later(target.source_max, cell.source_max);
  target.first_seen_at = earlier(target.first_seen_at, cell.first_seen_at);
  target.last_seen_at = later(target.last_seen_at, cell.last_seen_at);
}

/** The cell with named columns, like a row of the SQL it replaces. */
function named({ numbers, ...cell }) {
  WHOLE.forEach((key, i) => { cell[key] = numbers[i]; });
  BROKEN.forEach((key, i) => { cell[key] = numbers[AMOUNTS + i] + numbers[CARRY + i]; });
  return cell;
}

/** Requests that are hidden for the same reason share one group. */
const groupKey = (row) => (row.merged_into_id === null ? 0 : 1) + (row.is_probe ? 2 : 0);
const emptyGroup = () => ({ cells: new Map(), top: [], routes: {}, samples: Object.fromEntries(SAMPLES.map((s) => [s, []])) });
const cellKey = (c) => `${c.account_id}\u0000${c.source_tool}\u0000${c.model_id}`;
const byCost = (a, b) => b[0] - a[0] || b[1] - a[1];

/** Add up raw request rows into a part: `{ [group]: { cells, top, samples } }`. */
function buildPart(rows) {
  const part = {};
  for (const row of rows) {
    const group = (part[groupKey(row)] ??= emptyGroup());
    const key = cellKey(row);
    let cell = group.cells.get(key);
    if (!cell) group.cells.set(key, (cell = emptyCell(row.account_id, row.source_tool, row.model_id, key)));
    const { numbers } = cell;
    const count = (name) => { numbers[AT[name]] += 1; };
    const measure = (name, value) => {
      count(`${name}_n`);
      add(numbers, AT[`${name}_sum`], value);
    };
    count('requests');
    const unpriced = row.pricing_status === 'unknown' || row.pricing_status === 'reported';
    if (unpriced) count('unpriced_requests');
    if (row.pricing_status === 'unknown') count('unbilled_requests');
    for (const name of TOKENS) numbers[AT[name]] += row[name];
    for (const name of COSTS) add(numbers, AT[name], row[name]);
    if (!unpriced) {
      cell.min_cost = earlier(cell.min_cost, row.api_list_cost_usd);
      group.samples.cost.push(row.api_list_cost_usd);
    }
    cell.max_cost = later(cell.max_cost, row.api_list_cost_usd);
    cell.provider = later(cell.provider, row.provider);
    cell.account_email = later(cell.account_email, row.account_email);
    cell.source_max = later(cell.source_max, row.source_tool);
    cell.first_seen_at = earlier(cell.first_seen_at, row.created_at);
    cell.last_seen_at = later(cell.last_seen_at, row.created_at);

    const { ttft_ms: ttft, latency_ms: latency, tok_per_sec: tps, queue_wait_ms: queue, reasoning_duration_ms: reasoning } = row;
    if (ttft !== null) measure('ttft_all', ttft);
    if (tps !== null) measure('tps_all', tps);
    if (ttft !== null && ttft >= 0 && ttft <= MAX_SANE_TTFT_MS && (latency === null || latency <= 0 || ttft <= latency * 1.05)) {
      measure('ttft', ttft);
      group.samples.ttft.push(ttft);
    }
    if (latency !== null) {
      measure('latency', latency);
      if (latency > 0) group.samples.latency.push(latency);
    }
    if (tps !== null && tps > 0 && tps <= MAX_SANE_TOK_PER_SEC) {
      measure('tps', tps);
      group.samples.tps.push(tps);
      if (row.speed_confidence === 'measured') count('measured_n');
    }
    if (queue !== null && queue >= 0) measure('queue', queue);
    if (reasoning !== null && reasoning > 0) group.samples.reasoning.push(reasoning);
    if (hasAnswer(row)) addToRoutes(group.routes, row);
    // The request list shows no price for these, and sorts them last.
    group.top.push([unpriced ? -1 : row.api_list_cost_usd, row.id]);
  }
  return finishPart(part);
}

function finishPart(part) {
  for (const group of Object.values(part)) {
    group.top = group.top.sort(byCost).slice(0, TOP_REQUESTS);
    for (const name of SAMPLES) group.samples[name] = Float64Array.from(group.samples[name]).sort();
  }
  return part;
}

function mergeParts(parts) {
  if (parts.length === 1) return parts[0];
  const out = {};
  for (const part of parts) {
    for (const [id, group] of Object.entries(part)) {
      const target = (out[id] ??= { ...emptyGroup(), lists: Object.fromEntries(SAMPLES.map((s) => [s, []])) });
      for (const [key, cell] of group.cells) {
        let sum = target.cells.get(key);
        if (!sum) target.cells.set(key, (sum = emptyCell(cell.account_id, cell.source_tool, cell.model_id, key)));
        mergeCell(sum, cell);
      }
      for (const entry of group.top) target.top.push(entry);
      joinRoutes(target.routes, group.routes);
      for (const name of SAMPLES) target.lists[name].push(group.samples[name]);
    }
  }
  for (const group of Object.values(out)) {
    group.top = group.top.sort(byCost).slice(0, TOP_REQUESTS);
    for (const name of SAMPLES) {
      const lists = group.lists[name];
      const joined = new Float64Array(lists.reduce((n, l) => n + l.length, 0));
      let at = 0;
      for (const list of lists) {
        joined.set(list, at);
        at += list.length;
      }
      group.samples[name] = joined.sort();
    }
    delete group.lists;
  }
  return out;
}

const FIELDS = [
  'account_id', 'source_tool', 'model_id', 'provider', 'account_email', 'source_max',
  'first_seen_at', 'last_seen_at', 'min_cost', 'max_cost',
];

const encode = (part) => JSON.stringify(Object.entries(part).map(([id, g]) => [
  Number(id), [...g.cells.values()].map((c) => [...FIELDS.map((f) => c[f]), ...c.numbers]), g.top, SAMPLES.map((s) => [...g.samples[s]]), g.routes,
]));

function decode(text) {
  const part = {};
  for (const [id, cells, top, samples, routes] of JSON.parse(text)) {
    const group = { cells: new Map(), top, routes, samples: {} };
    for (const values of cells) {
      const cell = emptyCell();
      for (let i = 0; i < FIELDS.length; i += 1) cell[FIELDS[i]] = values[i];
      for (let i = 0; i < WIDTH; i += 1) cell.numbers[i] = values[FIELDS.length + i];
      cell.key = cellKey(cell);
      group.cells.set(cell.key, cell);
    }
    SAMPLES.forEach((name, i) => { group.samples[name] = Float64Array.from(samples[i]); });
    part[id] = group;
  }
  return part;
}

const minuteText = (slot) => new Date(slot * SLOT_MS).toISOString().slice(0, 16);
const rowsBetween = (db, from, to, inclusive = false) => db.prepare(
  `SELECT id, ${TRACKED.join(', ')} FROM requests WHERE created_at >= ? AND created_at ${inclusive ? '<=' : '<'} ? ORDER BY created_at, id`
).all(from, to);
const buildSlot = (db, slot) => buildPart(rowsBetween(db, minuteText(slot), minuteText(slot + 1)));

/**
 * Build stale slots. Another process may hold the write lock for a while, and a page must
 * not wait for it, so a slot that cannot be saved is only answered from memory.
 * @returns {{ left: number, unsaved: Map<number, object> }}
 */
export function refreshUsageIndex(db, limit = Infinity) {
  const unsaved = new Map();
  const stale = db.prepare('SELECT slot FROM usage_slots WHERE rev = 0 AND slot >= 0 ORDER BY slot DESC').all();
  if (!stale.length) return { left: 0, unsaved };
  const batch = stale.slice(0, limit);
  const nested = db.isTransaction === true;
  let writable = !nested;
  if (writable) {
    try {
      db.exec('PRAGMA busy_timeout = 0; BEGIN IMMEDIATE');
    } catch {
      writable = false; // busy: another process is writing
    } finally {
      db.exec('PRAGMA busy_timeout = 5000');
    }
  }
  if (!writable) {
    for (const { slot } of batch) unsaved.set(slot, buildSlot(db, slot));
    return { left: stale.length, unsaved };
  }
  try {
    // Not MAX(rev) + 1: editing the newest slot would hand out a number that was already seen.
    const { rev } = db.prepare(`INSERT INTO usage_slots (slot, rev) VALUES (${COUNTER}, 1)
      ON CONFLICT(slot) DO UPDATE SET rev = rev + 1 RETURNING rev`).get();
    const save = db.prepare('UPDATE usage_slots SET rev = ?, cells = ? WHERE slot = ?');
    for (const { slot } of batch) save.run(rev, encode(buildSlot(db, slot)), slot);
    db.exec('COMMIT');
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }
  return { left: stale.length - batch.length, unsaved };
}

/** @type {WeakMap<object, { seen: number, zones: Map<string, object> }>} */
const memory = new WeakMap();

function zoneFormatter(timeZone) {
  if (!timeZone || timeZone === 'UTC') return (slot) => new Date(slot * SLOT_MS).toISOString().slice(0, 10);
  const calendar = new Intl.DateTimeFormat('sv-SE', { timeZone });
  return (slot) => calendar.format(slot * SLOT_MS);
}

/** Days of one time zone, kept up to date slot by slot. */
function openZone(db, timeZone) {
  let state = memory.get(db);
  if (!state) memory.set(db, (state = { zones: new Map() }));
  let zone = state.zones.get(timeZone);
  if (zone) {
    state.zones.delete(timeZone);
  } else {
    zone = { seen: 0, dayOf: zoneFormatter(timeZone), days: new Map() };
  }
  state.zones.set(timeZone, zone);
  if (state.zones.size > MAX_ZONES) state.zones.delete(state.zones.keys().next().value);

  const { unsaved } = refreshUsageIndex(db);
  const changed = db.prepare('SELECT slot, rev FROM usage_slots WHERE rev > ? AND slot >= 0').all(zone.seen);
  for (const { slot, rev } of changed) {
    touch(zone, slot);
    if (rev > zone.seen) zone.next = Math.max(zone.next || 0, rev);
  }
  if (zone.next) zone.seen = zone.next;
  for (const slot of unsaved.keys()) touch(zone, slot);
  zone.unsaved = unsaved;
  return zone;
}

/** The zone that was asked for last, so that its days are not joined a second time for UTC. */
const lastZone = (db) => [...(memory.get(db)?.zones.keys() ?? [])].pop() ?? 'UTC';

function touch(zone, slot) {
  const date = zone.dayOf(slot);
  let day = zone.days.get(date);
  if (!day) zone.days.set(date, (day = { date, first: slot, last: slot, part: null }));
  day.first = Math.min(day.first, slot);
  day.last = Math.max(day.last, slot);
  day.part = null;
}

function slotsBetween(db, zone, first, last) {
  const parts = [];
  for (const row of db.prepare('SELECT slot, cells FROM usage_slots WHERE slot BETWEEN ? AND ? AND rev > 0').all(first, last)) {
    if (!zone.unsaved.has(row.slot)) parts.push([row.slot, decode(row.cells)]);
  }
  for (const [slot, part] of zone.unsaved) if (slot >= first && slot <= last) parts.push([slot, part]);
  return mergeParts(parts.sort((a, b) => a[0] - b[0]).map(([, part]) => part));
}

/** Read a few days ahead of the first question. Returns how many are left. */
export function warmUsageIndex(db, timeZone, limit = 5) {
  const cold = [...openZone(db, timeZone).days.values()].filter((day) => !day.part);
  for (const day of cold.slice(0, limit)) day.part = slotsBetween(db, openZone(db, timeZone), day.first, day.last);
  return Math.max(0, cold.length - limit);
}

const UTC_ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
/** Filters that the index does not know are answered by the plain SQL in queries.mjs. */
const OTHER_FILTERS = [
  'era', 'accountId', 'account_id', 'account', 'modelId', 'model_id', 'model', 'sourceTool', 'source_tool',
  'source', 'workspace', 'sessionId', 'session_id', 'status', 'q', 'search', 'checkInRow',
];

/**
 * Totals for a period, or null when this question needs the plain SQL.
 * @param {import('node:sqlite').DatabaseSync} db
 * @param {{ from?: string, to?: string, includeRawHops?: boolean, includeProbes?: boolean }} filters
 * @param {string} [timeZone] only matters for byDay()
 */
export function readUsage(db, filters = {}, timeZone = lastZone(db)) {
  if (OTHER_FILTERS.some((key) => filters[key] && filters[key] !== 'all')) return null;
  let from = filters.from ? String(filters.from).trim() : '';
  let to = filters.to ? String(filters.to).trim() : '';
  if (/^\d{4}-\d{2}-\d{2}$/.test(from)) from += 'T00:00:00.000Z';
  if (/^\d{4}-\d{2}-\d{2}$/.test(to)) to += 'T23:59:59.999Z';
  if ((from && !UTC_ISO.test(from)) || (to && !UTC_ISO.test(to))) return null;
  const fromMs = from ? Date.parse(from) : -Infinity;
  const toMs = to ? Date.parse(to) : Infinity;
  if (Number.isNaN(fromMs) || Number.isNaN(toMs)) return null;
  if (db.prepare(`SELECT 1 FROM usage_slots WHERE slot = -1 AND EXISTS
      (SELECT 1 FROM requests WHERE ${slotSql('created_at')} = -1)`).get()) return null;

  let zone;
  try {
    zone = openZone(db, timeZone);
  } catch (err) {
    if (err instanceof RangeError) return readUsage(db, filters, 'UTC'); // unknown time zone name
    throw err;
  }

  // Slots that lie completely inside the period; its two ends are cut from the requests.
  const first = from ? Math.ceil(fromMs / SLOT_MS) : -Infinity;
  const last = to ? Math.floor((toMs + 1) / SLOT_MS) - 1 : Infinity;
  const days = [];
  const push = (date, part) => { if (Object.keys(part).length) days.push({ date, part }); };
  const edge = (start, end) => {
    if (start <= end) push(zone.dayOf(Math.floor(Date.parse(start) / SLOT_MS)), buildPart(rowsBetween(db, start, end, true)));
  };
  const iso = (ms) => new Date(ms).toISOString();
  if (from && fromMs % SLOT_MS) edge(from, iso(Math.min(toMs, first * SLOT_MS - 1)));
  for (const day of zone.days.values()) {
    if (day.last < first || day.first > last) continue;
    if (day.first >= first && day.last <= last) {
      day.part ??= slotsBetween(db, zone, day.first, day.last);
      push(day.date, day.part);
    } else {
      push(day.date, slotsBetween(db, zone, Math.max(first, day.first), Math.min(last, day.last)));
    }
  }
  if (to && (toMs + 1) % SLOT_MS && !(from && fromMs % SLOT_MS && first > last + 1)) {
    edge(iso(Math.max(fromMs, (last + 1) * SLOT_MS)), to);
  }

  // Edges and days in calendar order, because runs of a route are joined in time.
  days.sort((a, b) => compareText(a.date, b.date));
  const groups = [];
  for (const { date, part } of days) {
    for (const [id, group] of Object.entries(part)) {
      if (id & 1 && !filters.includeRawHops) continue;
      if (id & 2 && !filters.includeProbes) continue;
      groups.push({ date, group });
    }
  }
  return new Usage(groups);
}

/** k-th smallest value of several sorted lists. */
function kthOf(lists, k) {
  const ranges = lists.filter((l) => l.length).map((list) => ({ list, lo: 0, hi: list.length }));
  let rank = k;
  for (;;) {
    let widest = null;
    for (const r of ranges) if (!widest || r.hi - r.lo > widest.hi - widest.lo) widest = r;
    if (!widest || widest.hi <= widest.lo) return null;
    const pivot = widest.list[(widest.lo + widest.hi) >> 1];
    let below = 0;
    let upTo = 0;
    for (const r of ranges) {
      r.below = bound(r, pivot, false);
      r.upTo = bound(r, pivot, true);
      below += r.below - r.lo;
      upTo += r.upTo - r.lo;
    }
    if (rank >= below && rank < upTo) return pivot;
    if (rank < below) for (const r of ranges) r.hi = r.below;
    else {
      rank -= upTo;
      for (const r of ranges) r.lo = r.upTo;
    }
  }
}
function bound({ list, lo, hi }, value, after) {
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (list[mid] < value || (after && list[mid] === value)) lo = mid + 1;
    else hi = mid;
  }
  return lo;
}

const compareText = (a, b) => (a < b ? -1 : a > b ? 1 : 0);

function sumBy(cells, keyOf) {
  const out = new Map();
  for (const cell of cells) {
    const key = keyOf(cell);
    let sum = out.get(key);
    if (!sum) out.set(key, (sum = emptyCell(cell.account_id, cell.source_tool, cell.model_id, key)));
    mergeCell(sum, cell);
  }
  return [...out].sort((a, b) => compareText(a[0], b[0])).map(([, cell]) => cell);
}

class Usage {
  constructor(groups) {
    this.groups = groups;
  }

  /** One summed cell per account, tool and model. Every other view adds these up. */
  get cells() {
    return (this.summed ??= sumBy(this.groups.flatMap(({ group }) => [...group.cells.values()]), (cell) => cell.key));
  }

  /** One summed cell per key, in key order like GROUP BY. */
  by(keyOf) {
    return sumBy(this.cells, keyOf).map(named);
  }

  byDay() {
    const days = new Map();
    for (const { date, group } of this.groups) {
      if (!days.has(date)) days.set(date, []);
      days.get(date).push(...group.cells.values());
    }
    return [...days]
      .map(([date, cells]) => ({ ...named(sumBy(cells, () => '')[0]), date }))
      .sort((a, b) => compareText(a.date, b.date));
  }

  total() {
    return this.by(() => '')[0] || named(emptyCell());
  }

  get requests() {
    return this.total().requests;
  }

  /** Same element as `ORDER BY value LIMIT 1 OFFSET floor((n - 1) * q)`, or null without values. */
  quantile(name, q) {
    const lists = this.groups.map(({ group }) => group.samples[name]);
    const n = lists.reduce((sum, list) => sum + list.length, 0);
    return n ? kthOf(lists, Math.floor((n - 1) * q)) : null;
  }

  sampleCount(name) {
    return this.groups.reduce((sum, { group }) => sum + group.samples[name].length, 0);
  }

  /** What the answers of each route looked like, as runs in time order. */
  routes() {
    return this.groups.reduce((all, { group }) => joinRoutes(all, group.routes), {});
  }

  /** IDs of the most expensive requests, highest first. */
  topRequestIds(limit = TOP_REQUESTS) {
    return this.groups.flatMap(({ group }) => group.top).sort(byCost).slice(0, limit).map(([, id]) => id);
  }
}

export const mostExpensiveFirst = (a, b) => b.api_list_cost_usd - a.api_list_cost_usd || b.requests - a.requests;

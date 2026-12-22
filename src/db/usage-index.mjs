/**
 * Usage totals without rescanning every request.
 *
 * `usage_slots` keeps one row per quarter hour with everything the dashboard adds up.
 * Triggers on `requests` mark a slot as stale (rev = 0) whoever writes it: this server,
 * the CLI or an older Wiretok. Only stale slots are read again. In memory the slots are
 * joined to calendar days of the viewer's time zone. That works from 2020 on, because since
 * then no zone has had an offset or a change of clocks inside a quarter hour.
 *
 * Requests from before 2020, or with a time in any other shape than toISOString() writes, are
 * never put into a slot. They are read again for every question and compared as text like in SQL.
 *
 * Percentiles stay exact: a slot also keeps the measured values themselves.
 * While a slot is read, every answer in it is also judged once (see passive-judge.mjs).
 */
import { MAX_SANE_TOK_PER_SEC, MAX_SANE_TTFT_MS } from '../contracts.mjs';
import { addToRoutes, hasAnswer, joinRoutes } from '../forensics/passive-judge.mjs';

const SLOT_MS = 900_000;
const FIRST_MS = Date.UTC(2020, 0, 1);
const TOP_REQUESTS = 15;
const MAX_ZONES = 2;
/** Slots built in one go. More than this many stale ones are left to the background. */
const STEP = 40;
const STEP_MS = 80;
/** Bump when a slot stores or judges something differently; every slot is then built again. */
const FORMAT = '4';

/** Columns whose change makes a slot stale. */
const TRACKED = [
  'id', 'created_at', 'account_id', 'account_email', 'source_tool', 'model_id', 'provider',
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

/** True for a time that has a certain place. The CASE keeps text like 'now' away from strftime(). */
const placedSql = (col) => `CASE WHEN ${col} >= '2020-01-01T00:00:00.000Z' AND ${col} < '9999' AND ${col}
  GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9]Z'
  AND substr(${col}, 12, 2) < '24' THEN strftime('%Y-%m-%dT%H:%M:%fZ', ${col}) IS ${col} ELSE 0 END`;
const PLACED = placedSql('created_at');
/** Number of the quarter hour, or NULL. */
const slotSql = (col) => `CASE WHEN ${placedSql(col)} THEN unixepoch(${col}) / 900 END`;
const markSql = (row) => `
  UPDATE usage_slots SET rev = 0 WHERE slot = ${slotSql(`${row}.created_at`)} AND rev != 0;
  INSERT INTO usage_slots (slot) SELECT ${slotSql(`${row}.created_at`)}
    WHERE ${placedSql(`${row}.created_at`)}
      AND NOT EXISTS (SELECT 1 FROM usage_slots WHERE slot = ${slotSql(`${row}.created_at`)});`;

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
      WHERE merged_into_id IS NULL AND COALESCE(is_probe, 0) = 0;
    CREATE INDEX IF NOT EXISTS idx_requests_unplaced ON requests(created_at) WHERE NOT (${PLACED});`);
  const triggers = db.prepare("SELECT COUNT(*) AS n FROM sqlite_master WHERE type = 'trigger' AND name LIKE 'usage_slot_%'").get().n;
  if (triggers === 5 && db.prepare("SELECT value FROM meta WHERE key = 'usage_index'").get()?.value === FORMAT) return;
  const list = (row) => TRACKED.map((c) => `${row}.${c}`).join(', ');
  db.exec('SAVEPOINT usage_index');
  try {
    db.exec(`
      DROP TRIGGER IF EXISTS usage_slot_insert;
      DROP TRIGGER IF EXISTS usage_slot_delete;
      DROP TRIGGER IF EXISTS usage_slot_update;
      DROP TRIGGER IF EXISTS usage_slot_replace;
      DROP TRIGGER IF EXISTS usage_slot_displace;
      -- INSERT OR REPLACE and UPDATE OR REPLACE remove the old row without telling the delete trigger.
      CREATE TRIGGER usage_slot_replace BEFORE INSERT ON requests BEGIN
        UPDATE usage_slots SET rev = 0 WHERE rev != 0 AND slot IN (SELECT ${slotSql('created_at')} FROM requests
          WHERE (dedup_key = NEW.dedup_key OR id = NEW.id) AND created_at IS NOT NEW.created_at);
      END;
      CREATE TRIGGER usage_slot_displace BEFORE UPDATE OF id, dedup_key ON requests BEGIN
        UPDATE usage_slots SET rev = 0 WHERE rev != 0 AND slot IN (SELECT ${slotSql('created_at')} FROM requests
          WHERE (dedup_key = NEW.dedup_key OR id = NEW.id) AND id != OLD.id);
      END;
      CREATE TRIGGER usage_slot_insert AFTER INSERT ON requests BEGIN ${markSql('NEW')} END;
      CREATE TRIGGER usage_slot_delete AFTER DELETE ON requests BEGIN ${markSql('OLD')} END;
      CREATE TRIGGER usage_slot_update AFTER UPDATE OF ${TRACKED.join(', ')} ON requests
        WHEN (${list('OLD')}) IS NOT (${list('NEW')})
        BEGIN ${markSql('OLD')} ${markSql('NEW')} END;
      DELETE FROM usage_slots;
      INSERT INTO usage_slots (slot) SELECT DISTINCT ${slotSql('created_at')} FROM requests WHERE ${PLACED};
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

/**
 * A part is what one stretch of time adds up to: `groups` by why a request is hidden, and the
 * `routes` of all of them together, because only then their answers are in order.
 */
const emptyPart = () => ({ groups: {}, routes: {} });
const groupKey = (row) => (row.merged_into_id === null ? 0 : 1) + (row.is_probe ? 2 : 0);
const emptyGroup = () => ({ cells: new Map(), top: [], samples: Object.fromEntries(SAMPLES.map((s) => [s, []])) });
const cellKey = (c) => `${c.account_id}\u0000${c.source_tool}\u0000${c.model_id}`;
const byCost = (a, b) => b[0] - a[0] || b[1] - a[1];

/** Add up raw request rows, oldest first. */
function buildPart(rows, { judge = true } = {}) {
  const part = emptyPart();
  for (const row of rows) {
    const group = (part.groups[groupKey(row)] ??= emptyGroup());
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
    if (judge && !row.is_probe && hasAnswer(row)) addToRoutes(part.routes, row);
    // The request list shows no price for these, and sorts them last.
    group.top.push([unpriced ? -1 : row.api_list_cost_usd, row.id]);
  }
  return finishPart(part);
}

function finishPart(part) {
  for (const group of Object.values(part.groups)) {
    group.top = group.top.sort(byCost).slice(0, TOP_REQUESTS);
    for (const name of SAMPLES) group.samples[name] = Float64Array.from(group.samples[name]).sort();
  }
  return part;
}

function mergeParts(parts) {
  if (parts.length === 1) return parts[0];
  const out = emptyPart();
  for (const part of parts) {
    joinRoutes(out.routes, part.routes);
    for (const [id, group] of Object.entries(part.groups)) {
      const target = (out.groups[id] ??= { ...emptyGroup(), lists: Object.fromEntries(SAMPLES.map((s) => [s, []])) });
      for (const [key, cell] of group.cells) {
        let sum = target.cells.get(key);
        if (!sum) target.cells.set(key, (sum = emptyCell(cell.account_id, cell.source_tool, cell.model_id, key)));
        mergeCell(sum, cell);
      }
      for (const entry of group.top) target.top.push(entry);
      for (const name of SAMPLES) target.lists[name].push(group.samples[name]);
    }
  }
  for (const group of Object.values(out.groups)) {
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

const encode = (part) => JSON.stringify([part.routes, Object.entries(part.groups).map(([id, g]) => [
  Number(id), [...g.cells.values()].map((c) => [...FIELDS.map((f) => c[f]), ...c.numbers]), g.top, SAMPLES.map((s) => [...g.samples[s]]),
])]);

/** The saved total, or null when it is damaged. */
function decode(text) {
  try {
    return unpack(JSON.parse(text));
  } catch {
    return null; // the requests themselves are asked instead
  }
}

function unpack([routes, groups]) {
  if (!Object.values(routes).every(Array.isArray)) throw new TypeError('damaged routes');
  const part = { groups: {}, routes };
  for (const [id, cells, top, samples] of groups) {
    const group = { cells: new Map(), top, samples: {} };
    for (const values of cells) {
      const cell = emptyCell();
      for (let i = 0; i < FIELDS.length; i += 1) cell[FIELDS[i]] = values[i];
      for (let i = 0; i < WIDTH; i += 1) cell.numbers[i] = values[FIELDS.length + i];
      cell.key = cellKey(cell);
      group.cells.set(cell.key, cell);
    }
    SAMPLES.forEach((name, i) => { group.samples[name] = Float64Array.from(samples[i]); });
    part.groups[id] = group;
  }
  return part;
}

const minuteText = (slot) => new Date(slot * SLOT_MS).toISOString().slice(0, 16);
const rowsBetween = (db, from, to, inclusive = false) => db.prepare(
  `SELECT ${TRACKED.join(', ')} FROM requests
    WHERE created_at >= ? AND created_at ${inclusive ? '<=' : '<'} ? AND ${PLACED} ORDER BY created_at, id`
).all(from, to);
const buildSlot = (db, slot) => buildPart(rowsBetween(db, minuteText(slot), minuteText(slot + 1)));

/** Requests without a certain place, by the day that SQL gives them. */
function unplacedDays(db, from, to, timeZone) {
  const rows = db.prepare(`SELECT ${TRACKED.join(', ')}, date(created_at) AS utc_day FROM requests
    WHERE NOT (${PLACED}) AND created_at >= ? ${to ? 'AND created_at <= ?' : ''} ORDER BY created_at, id`).all(from, ...(to ? [to] : []));
  const dayOf = timeZone && timeZone !== 'UTC' ? dayFormatter(timeZone) : null;
  const days = new Map();
  for (const row of rows) {
    const date = dayOf ? dayOf(row.created_at) : row.utc_day;
    if (!days.has(date)) days.set(date, []);
    days.get(date).push(row);
  }
  // Without a certain time nobody knows which answer came first, so these are not judged.
  return [...days].map(([date, list]) => ({ date, part: buildPart(list, { judge: false }) }));
}

const staleSlots = (db, limit) => db.prepare('SELECT slot FROM usage_slots WHERE rev = 0 ORDER BY slot DESC LIMIT ?').all(limit).map((r) => r.slot);
const otherWrites = (db) => db.prepare('PRAGMA data_version').get().data_version;

/**
 * Build a few stale slots and save them. They are added up before the write lock is taken, so
 * the lock is held for a moment only, and nobody waits for it: nothing is saved while another
 * process or a transaction of the caller is writing.
 * @returns {{ left: number, blocked: boolean }}
 */
export function refreshUsageIndex(db, limit = STEP) {
  const stale = staleSlots(db, limit + 1);
  if (!stale.length) return { left: 0, blocked: false };
  if (db.isTransaction) return { left: stale.length, blocked: true };
  const version = otherWrites(db);
  const started = performance.now();
  const parts = new Map();
  for (const slot of stale.slice(0, limit)) {
    parts.set(slot, buildSlot(db, slot));
    if (performance.now() - started > STEP_MS && limit <= STEP) break;
  }
  const blocked = { left: stale.length, blocked: true };
  const { timeout } = db.prepare('PRAGMA busy_timeout').get();
  try {
    db.exec('PRAGMA busy_timeout = 0; BEGIN IMMEDIATE');
  } catch {
    return blocked; // busy: another process is writing
  } finally {
    db.exec(`PRAGMA busy_timeout = ${timeout}`);
  }
  try {
    // Somebody wrote while the parts were added up: they may be old, so the next step does them again.
    if (otherWrites(db) !== version) {
      db.exec('ROLLBACK');
      return blocked;
    }
    // Not MAX(rev) + 1: editing the newest slot would hand out a number that was already seen.
    const { rev } = db.prepare(`INSERT INTO meta (key, value, updated_at)
      VALUES ('usage_index_rev', '1', strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
      ON CONFLICT(key) DO UPDATE SET value = CAST(value AS INTEGER) + 1 RETURNING CAST(value AS INTEGER) AS rev`).get();
    const save = db.prepare('UPDATE usage_slots SET rev = ?, cells = ? WHERE slot = ?');
    for (const [slot, part] of parts) save.run(rev, encode(part), slot);
    db.exec('COMMIT');
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }
  return { left: stale.length - parts.size, blocked: false };
}

/** @type {WeakMap<object, Map<string, object>>} */
const memory = new WeakMap();

/**
 * Calendar day of a time in one zone. Formatting is slow, so since 2020 it is done once per
 * quarter hour. Older clock changes can lie inside one.
 */
export function dayFormatter(timeZone) {
  const calendar = new Intl.DateTimeFormat('sv-SE', { timeZone: timeZone || 'UTC' });
  const known = new Map();
  return (time) => {
    const ms = typeof time === 'number' ? time : Date.parse(time);
    if (!Number.isFinite(ms)) return null;
    if (ms < FIRST_MS) return calendar.format(ms);
    const slot = Math.floor(ms / SLOT_MS);
    if (!known.has(slot)) known.set(slot, calendar.format(ms));
    return known.get(slot);
  };
}

/**
 * Read from one state of the database, also when another process writes meanwhile. The answer is
 * null while more is stale than a question should have to wait for.
 */
function readConsistently(db, timeZone, read) {
  const tooMany = () => staleSlots(db, STEP + 1).length > STEP;
  if (tooMany()) return null;
  refreshUsageIndex(db);
  const own = !db.isTransaction;
  if (own) db.exec('BEGIN');
  try {
    return tooMany() ? null : read(openZone(db, timeZone));
  } finally {
    if (own && db.isTransaction) db.exec('COMMIT');
  }
}

/** Days of one time zone, kept up to date slot by slot. */
function openZone(db, timeZone) {
  let zones = memory.get(db);
  if (!zones) memory.set(db, (zones = new Map()));
  let zone = zones.get(timeZone);
  if (zone) zones.delete(timeZone);
  else zone = { seen: 0, dayOf: dayFormatter(timeZone), days: new Map() };
  zones.set(timeZone, zone);
  if (zones.size > MAX_ZONES) zones.delete(zones.keys().next().value);

  zone.unsaved = new Map(staleSlots(db, STEP).map((slot) => [slot, buildSlot(db, slot)]));
  let seen = zone.seen;
  // An unsaved slot also makes its day forget: after a rollback it may carry a number that was passed over here.
  for (const { slot, rev } of db.prepare('SELECT slot, rev FROM usage_slots WHERE rev > ? OR rev = 0').all(zone.seen)) {
    const date = zone.dayOf(slot * SLOT_MS);
    let day = zone.days.get(date);
    if (!day) zone.days.set(date, (day = { date, first: slot, last: slot, part: null }));
    day.first = Math.min(day.first, slot);
    day.last = Math.max(day.last, slot);
    day.part = null;
    seen = Math.max(seen, rev);
  }
  zone.seen = seen;
  return zone;
}

/** The zone that was asked for last, so that its days are not joined a second time for UTC. */
const lastZone = (db) => [...(memory.get(db)?.keys() ?? [])].pop() ?? 'UTC';

/** The saved slots of a day, or the piece of it that lies inside a period, with those not saved yet. */
function readDay(db, zone, day, first = day.first, last = day.last) {
  const mine = (slot) => slot >= first && slot <= last && zone.dayOf(slot * SLOT_MS) === day.date;
  const parts = [...zone.unsaved].filter(([slot]) => mine(slot));
  // What is not saved may still be taken back, so it is never kept in memory.
  const whole = !parts.length && first <= day.first && last >= day.last;
  if (whole && day.part) return day.part;
  const rows = db.prepare('SELECT slot, cells FROM usage_slots WHERE slot BETWEEN ? AND ? AND rev > 0')
    .all(Math.max(first, day.first), Math.min(last, day.last));
  for (const { slot, cells } of rows) if (mine(slot)) parts.push([slot, decode(cells) ?? buildSlot(db, slot)]);
  const part = mergeParts(parts.sort((a, b) => a[0] - b[0]).map(([, p]) => p));
  if (whole) day.part = part;
  return part;
}

/** Read a few days ahead of the first question. Returns how many are left. */
export function warmUsageIndex(db, timeZone, limit = 5) {
  return readConsistently(db, timeZone, (zone) => {
    const cold = [...zone.days.values()].filter((day) => !day.part);
    for (const day of cold.slice(0, limit)) readDay(db, zone, day);
    return Math.max(0, cold.length - limit);
  }) ?? 0;
}

const toIso = (ms) => (Number.isNaN(ms) ? null : new Date(ms).toISOString());
const UTC_ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
/** Filters that the index does not know are answered by the plain SQL in queries.mjs. */
const OTHER_FILTERS = [
  'era', 'accountId', 'account_id', 'account', 'modelId', 'model_id', 'model', 'sourceTool', 'source_tool',
  'source', 'workspace', 'status',
];
/** For these "all" is a word like any other. */
const LITERAL_FILTERS = ['sessionId', 'session_id', 'q', 'search', 'checkInRow'];

/**
 * Totals for a period, or null when this question needs the plain SQL: for a filter that is
 * unknown here, and while many slots are still to be built.
 * @param {import('node:sqlite').DatabaseSync} db
 * @param {{ from?: string, to?: string, includeRawHops?: boolean, includeProbes?: boolean }} filters
 * @param {string} [timeZone] only matters for byDay()
 */
export function readUsage(db, filters = {}, timeZone = lastZone(db)) {
  if (OTHER_FILTERS.some((key) => filters[key] && filters[key] !== 'all')) return null;
  if (LITERAL_FILTERS.some((key) => filters[key])) return null;
  let from = filters.from ? String(filters.from).trim() : '';
  let to = filters.to ? String(filters.to).trim() : '';
  if (/^\d{4}-\d{2}-\d{2}$/.test(from)) from += 'T00:00:00.000Z';
  if (/^\d{4}-\d{2}-\d{2}$/.test(to)) to += 'T23:59:59.999Z';
  if ((from && !UTC_ISO.test(from)) || (to && !UTC_ISO.test(to))) return null;
  const fromMs = from ? Date.parse(from) : -Infinity;
  const toMs = to ? Date.parse(to) : Infinity;
  // SQL compares text, so only a date that really exists means the same here.
  if ((from && toIso(fromMs) !== from) || (to && toIso(toMs) !== to)) return null;

  const read = (zone) => readPeriod(db, zone, filters, { from, to, fromMs, toMs, timeZone });
  try {
    return readConsistently(db, timeZone, read);
  } catch (err) {
    if (err instanceof RangeError) return readUsage(db, filters, 'UTC'); // unknown time zone name
    throw err;
  }
}

function readPeriod(db, zone, filters, { from, to, fromMs, toMs, timeZone }) {
  // Slots that lie completely inside the period; its two ends are cut from the requests.
  const first = from ? Math.ceil(fromMs / SLOT_MS) : -Infinity;
  const last = to ? Math.floor((toMs + 1) / SLOT_MS) - 1 : Infinity;
  const days = [];
  const edge = (start, end) => {
    if (start <= end) days.push({ date: zone.dayOf(start), part: buildPart(rowsBetween(db, start, end, true)) });
  };
  if (from && fromMs % SLOT_MS) edge(from, toIso(Math.min(toMs, first * SLOT_MS - 1)));
  for (const day of zone.days.values()) days.push({ date: day.date, part: readDay(db, zone, day, first, last) });
  if (to && (toMs + 1) % SLOT_MS && !(from && fromMs % SLOT_MS && first > last + 1)) {
    edge(toIso(Math.max(fromMs, (last + 1) * SLOT_MS)), to);
  }
  days.push(...unplacedDays(db, filters.from ? String(filters.from).trim() : '', to, timeZone));

  // Edges and days in calendar order, because runs of a route are joined in time.
  days.sort((a, b) => compareText(a.date ?? '', b.date ?? ''));
  const groups = [];
  for (const { date, part } of days) {
    for (const [id, group] of Object.entries(part.groups)) {
      if (id & 1 && !filters.includeRawHops) continue;
      if (id & 2 && !filters.includeProbes) continue;
      groups.push({ date, group });
    }
  }
  return new Usage(groups, days);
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
  constructor(groups, days) {
    this.groups = groups;
    this.days = days;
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
      .sort((a, b) => compareText(a.date ?? '', b.date ?? ''));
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

  /** What the answers of each route looked like, hidden hops included, as runs in time order. */
  routes() {
    return this.days.reduce((all, { part }) => joinRoutes(all, part.routes), {});
  }

  /** IDs of the most expensive requests, highest first. */
  topRequestIds(limit = TOP_REQUESTS) {
    return this.groups.flatMap(({ group }) => group.top).sort(byCost).slice(0, limit).map(([, id]) => id);
  }
}

export const mostExpensiveFirst = (a, b) => b.api_list_cost_usd - a.api_list_cost_usd || b.requests - a.requests;

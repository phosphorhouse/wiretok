// Before price availability was tracked, benchmark-only entries received this
// exact placeholder tariff. Do not trust it offline or rewrite custom quotes.
export const LEGACY_PLACEHOLDER = `is_custom = 0 AND source = 'lmspeed'
  AND input_per_1m = 2 AND output_per_1m = 10 AND reasoning_per_1m = 10
  AND cache_read_per_1m = 0.2 AND cache_write_per_1m = 2.5`;
export const CATALOG_WINDOW = `CASE WHEN context_window = 1000000 AND ${LEGACY_PLACEHOLDER}
  THEN 0 ELSE context_window END AS context_window`;

export function catalogWindows(db) {
  return db.prepare(`SELECT model_id, ${CATALOG_WINDOW} FROM models LIMIT 50000`).all();
}

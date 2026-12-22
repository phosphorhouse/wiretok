/**
 * Wiretok — Unified Database, Maintenance & Pricing Facade (`src/db/index.mjs`)
 */
export {
  openDatabase,
  openDb,
  getDb,
  initDb,
  closeDatabase,
  initSchema,
  runV03Migrations,
  runV04Migrations,
} from './schema.mjs';

export {
  getMeta,
  setMeta,
  setSetting,
  getSettings,
  updateSettings,
  resolveCompactTarget,
  getSyncCursor,
  setSyncCursor,
  upsertAccount,
  upsertAccountIntel,
  upsertQuotaSnapshot,
  upsertQuotaSnapshots,
  insertRequestBatch,
  updateSessionStates,
  backfillRequestTimings,
  buildFilterClause,
  listAccounts,
  compareAccounts,
  updateAccount,
  listModels,
  updateModel,
  listRequests,
  getRequestById,
  listSessions,
  getLiveContext,
  getSwarmTrees,
  getOverview,
  saveForensicCapture,
  listForensicCaptures,
  exportData,
  sourceCounts,
} from './queries.mjs';

export { hideWarning, readIdentity, readWarnings } from './warnings.mjs';
export { refreshUsageIndex, warmUsageIndex } from './usage-index.mjs';

export {
  resolveDbFilePath,
  getBackupsDir,
  createBackup,
  listBackups,
  ensurePreV03Backup,
  ensurePreV04Backup,
  findSillyTavernDupes,
  analyzeDuplicatesAndAnomalies,
  recomputeSessionTotals,
  runDedup,
  runDeduplication,
  backfillTiming,
  runPurge,
  runVacuum,
  getMaintenanceStats,
} from './maintenance.mjs';

export {
  retagLegacy,
  retagRequests,
} from './retag.mjs';

export {
  computeRequestCost,
  computeAccountValueStats,
  resolveModelPricing,
} from '../pricing/cost-engine.mjs';

export {
  syncLiveModels,
  parseLmspeedTxt,
  parseTokenPricingTxt,
  parseOpenRouterModels,
} from '../pricing/sync-models.mjs';

export {
  syncUsdTry,
  getUsdTry,
} from '../pricing/fx.mjs';

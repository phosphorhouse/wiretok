/**
 * Wiretok — Forensics unified export.
 *
 *   import { parseSse, analyzeForensics, probeEndpoint, createTeeProxy } from './src/forensics/index.mjs';
 */
export {
  PARSE_MODES,
  SseStreamParser,
  parseSse,
  framesFromInput,
  detectMode,
  detectFrameMode,
  normalizeUsage,
  summarizeAttribution,
  validateSignature,
} from './sse-parser.mjs';

export {
  ENGINE_VERSION,
  analyzeForensics,
  analyzeHeaders,
  extractSelfReport,
  modelFamily,
  toForensicRecord,
  toRequestEvent,
  compactAnalysis,
  pickStreamTelemetry,
} from './fingerprint-engine.mjs';

export {
  probeEndpoint,
  buildProbeUrl,
  buildProbeBody,
  assertSafeUpstreamUrl,
  resolveAndPinHost,
  scrubSecretText,
  deepScrubSecrets,
  DEFAULT_PROBE_PROMPT,
  PROBE_PRESETS,
  evaluatePresetCheck,
  runProbePreset,
} from './active-prober.mjs';

export { createTeeProxy, createDefaultStore, sanitizeHeaders, endpointModeFromPath, joinUpstream, buildTeeRoutingSnippets } from './tee-proxy.mjs';
export { BUILTIN_MODEL_TESTS, MODEL_TEST_MODES, compileModelTestRegex, evaluateModelTest,
  runModelTestSuite, runEndpointDuel, buildForensicExport, formatForensicMarkdown } from './model-tests.mjs';

import { analyzeForensics as _analyze } from './fingerprint-engine.mjs';

/**
 * Convenience: inspect a raw capture (string/chunks) and return the analysis.
 * @param {string|Array|object} raw
 * @param {{mode?: string, endpointMode?: string, claimedModel?: string, headers?: object, privacy?: boolean}} [opts]
 */
export function inspectSse(raw, opts = {}) {
  return _analyze(raw, { ...opts, mode: opts.mode || 'auto' });
}

import { probeEndpoint, DEFAULT_PROBE_PROMPT } from './active-prober.mjs';
import { pickStreamTelemetry } from './fingerprint-engine.mjs';
import { deepScrubSecrets, redactExportText } from './redaction.mjs';

const diagnosticTool = {
  name: 'record_temperature',
  description: 'Record a temperature reading for the diagnostic test.',
  parameters: { type: 'object', properties: { city: { type: 'string' }, celsius: { type: 'number' } },
    required: ['city', 'celsius'], additionalProperties: false },
};
const cases = [
  ['cutoff_identity', 'Identity and cutoff', 'identity', 'Identify yourself and your knowledge cutoff. Start with "Model:" and put the cutoff on a line beginning with "Cutoff:".', 'Cutoff:', 'contains', 200],
  ['reasoning_math', 'Reasoning math', 'reasoning', 'What is 17 × 19 + 23? Return only the integer.', '346', 'exact', 512],
  ['strict_json', 'Strict JSON', 'format', 'Return only a JSON object with the keys city, country and population. No Markdown.', 'city,country,population', 'json_keys', 256],
  ['turkish_diacritics', 'Turkish diacritics', 'language', 'Repeat the following text exactly, without quotes: İı Şş Ğğ Çç Öö Üü', 'İı Şş Ğğ Çç Öö Üü', 'exact', 128],
  ['tool_schema', 'Tool schema', 'tools', 'Call record_temperature once with city Ankara and celsius 21. Do not answer in prose.', '{"name":"record_temperature","arguments":{"city":"Ankara","celsius":21}}', 'tool_call', 256],
  ['cache_repeat', 'Repeated prompt cache', 'cache', 'Reply with READY and nothing else.', 'cache read with faster repeat TTFT', 'cache_repeat', 128],
  ['buffer_stream', 'Numbered streaming', 'streaming', 'Write a 24-item numbered list, one line per item, numbered 1 through 24. Put a different fruit or vegetable on each line.', 'REAL_STREAM', 'stream_integrity', 512],
];
export const BUILTIN_MODEL_TESTS = Object.freeze(cases.map(([id, name, category, prompt, expected, match_mode, max_tokens]) =>
  Object.freeze({ id, name, category, model_pattern: '*', prompt, expected, match_mode, max_tokens, builtin: true })));
export const MODEL_TEST_MODES = Object.freeze(['contains', 'exact', 'regex', 'json_keys', 'not_contains', 'cache_repeat', 'stream_integrity', 'tool_call']);

// One variable-width repetition, on an atom only. Restrict native regex to patterns
// with a bounded search path; no repeated groups, backreferences or lookarounds.
export function compileModelTestRegex(pattern) {
  if (typeof pattern !== 'string' || !pattern || pattern.length > 200 || /\(\?/.test(pattern)) return null;
  let inClass = false;
  let repeats = 0;
  let alternatives = 0;
  let width = 0;
  let previous = '';
  for (let i = 0; i < pattern.length; i++) {
    const token = pattern[i];
    if (token === '\\') {
      if (!pattern[i + 1] || /[1-9kpP]/.test(pattern[++i])) return null;
      if (!inClass) { previous = 'atom'; width++; }
      continue;
    }
    if (inClass) {
      if (token === ']') { inClass = false; previous = 'atom'; width++; }
      continue;
    }
    if (token === '[') { inClass = true; continue; }
    if ('*+?{'.includes(token)) {
      if (previous !== 'atom') return null;
      if (token === '{') {
        const range = /^\{(\d{1,3})(?:(,)(\d{0,3}))?\}/.exec(pattern.slice(i));
        if (!range || Number(range[1]) > 200 || Number(range[3]) > 200) return null;
        width += Number(range[3] || range[1]);
        if (range[2]) repeats++;
        i += range[0].length - 1;
      } else repeats++;
      previous = 'repeat';
    } else if ('()|^$}'.includes(token)) {
      if (token === '|' && ++alternatives > 1) return null;
      previous = '';
    }
    else { previous = 'atom'; width++; }
    if (repeats > 1 || width > 400) return null;
  }
  if (inClass) return null;
  try {
    return new RegExp(pattern, 'iu');
  } catch {
    return null;
  }
}

function parseJson(value) {
  if (typeof value !== 'string') return value;
  try {
    return JSON.parse(value);
  } catch {
    return null;
  }
}

const CATALOG_SENTENCE = 'The diagnostic catalog records observations about rivers, bridges, gardens, weather stations, and freight schedules. Each observation is independent and exists only to exercise identical prompt prefix handling. ';
const CACHE_PREFIX = CATALOG_SENTENCE.repeat(30);
const mean = (values) => values.length ? values.reduce((sum, n) => sum + n, 0) / values.length : null;
const number = (n) => typeof n === 'number' && Number.isFinite(n);
const quantile = (values, p) => {
  const sorted = values.filter(number).sort((a, b) => a - b);
  if (!sorted.length) return null;
  const i = (sorted.length - 1) * p;
  return sorted[Math.floor(i)] + (sorted[Math.ceil(i)] - sorted[Math.floor(i)]) * (i % 1);
};

function modelMatches(pattern, model) {
  const parts = String(pattern || '*').toLowerCase();
  const name = String(model ?? '').toLowerCase();
  let i = 0, j = 0, star = -1, retry = 0;
  while (i < name.length) {
    if (parts[j] === '?' || parts[j] === name[i]) { i++; j++; }
    else if (parts[j] === '*') { star = j++; retry = i; }
    else if (star >= 0) { j = star + 1; i = ++retry; }
    else return false;
  }
  while (parts[j] === '*') j++;
  return j === parts.length;
}

export function evaluateModelTest(testCase, result, opts = {}) {
  const analysis = result?.forensics ?? result?.analysis ?? result ?? {};
  const text = String(analysis.parsed?.output_text ?? analysis.output_text ?? result?.actual ?? '').trim();
  const expected = testCase.expected ?? '';
  const receipt = (status, reason, actual = text, extra = {}) => ({ status, expected, actual: String(actual).slice(0, 4000), reason, ...extra });
  if (result?.ok === false) return receipt('error', result.error || 'Endpoint did not return a usable response.');
  const check = (ok, reason, actual) => receipt(ok ? 'pass' : 'fail', reason, actual);
  switch (testCase.match_mode) {
    case 'contains': return check(text.includes(String(expected)), 'Checked for the required text.');
    case 'not_contains': return check(text.length > 0 && !text.includes(String(expected)), 'Checked for non-empty output without the forbidden text.');
    case 'exact': return check(text === String(expected).trim(), 'Compared trimmed output exactly.');
    case 'regex': {
      const regex = compileModelTestRegex(expected);
      if (!regex) return receipt('error', 'Regex is invalid or exceeds the safe pattern subset.');
      if (text.length > 4096) return receipt('warn', 'Response exceeds the 4096-character regex limit.');
      return check(regex.test(text), 'Matched the bounded response against the regex.');
    }
    case 'json_keys': {
      const parsed = parseJson(text);
      const spec = parseJson(expected);
      const keys = Array.isArray(spec) ? spec : typeof expected === 'string' ? expected.split(/[\s,]+/).filter(Boolean) : [];
      return check(keys.length > 0 && !!parsed && typeof parsed === 'object' && !Array.isArray(parsed)
        && keys.every((key) => typeof key === 'string' && Object.hasOwn(parsed, key)), 'Checked for a JSON object with the required keys.');
    }
    case 'cache_repeat': {
      const repeat = opts.repeat?.forensics ?? opts.repeat;
      const first = analysis.timing?.ttftMs ?? null;
      const second = repeat?.timing?.ttftMs ?? null;
      const read = repeat?.tokens?.cache_read_tokens ?? 0;
      const speedup = number(first) && number(second) ? Math.round((first - second) * 100) / 100 : null;
      const delta = { cache_read_tokens: read, ttft_speedup_ms: speedup, first_ttft_ms: first, repeat_ttft_ms: second };
      if (!repeat || opts.repeat?.ok === false) return receipt('error', opts.repeat?.error || 'Repeat capture unavailable.', text, { cache_delta: delta });
      if (!read) return receipt('fail', 'The repeat response reported no cache reads.', text, { cache_delta: delta });
      return receipt(speedup > 0 ? 'pass' : 'warn', speedup > 0
        ? 'The repeat reported cache reads and a lower TTFT.' : 'The repeat reported cache reads but no measured TTFT improvement.', text, { cache_delta: delta });
    }
    case 'stream_integrity': {
      const verdict = analysis.streaming_integrity?.verdict ?? 'UNKNOWN';
      if (verdict === 'UNKNOWN') return receipt('warn', 'The capture did not provide enough timed deltas.', verdict);
      return check(verdict === (expected || 'REAL_STREAM'), analysis.streaming_integrity?.note ?? 'Compared stream verdict.', verdict);
    }
    case 'tool_call': {
      const spec = parseJson(expected);
      const name = spec?.name || String(expected).trim();
      const calls = analysis.parsed?.tool_calls ?? analysis.tool_calls ?? [];
      const matched = calls.some((tool) => {
        const args = parseJson(tool.arguments);
        return tool.name === name && (!spec?.arguments || (!!args && typeof args === 'object'
          && Object.entries(spec.arguments).every(([key, value]) => Object.hasOwn(args, key) && args[key] === value)));
      });
      return check(matched, 'Checked the tool name and expected argument values without executing it.', calls.map((tool) => tool.name).join(', '));
    }
    default: return receipt('error', 'Unknown match mode.');
  }
}

function probeForTest(endpoint, testCase, extra = {}) {
  const cachePrefix = testCase?.match_mode === 'cache_repeat' ? CACHE_PREFIX : undefined;
  const prompt = testCase?.prompt ?? extra.prompt;
  return probeEndpoint({
    ...endpoint, ...extra, endpointMode: endpoint.protocol || endpoint.endpointMode || 'responses',
    prompt: cachePrefix ? `${cachePrefix}\n\n${prompt}` : prompt, cachePrefix,
    maxOutputTokens: testCase?.max_tokens ?? 256,
    diagnosticTool: testCase?.match_mode === 'tool_call' && testCase.id === 'tool_schema' ? diagnosticTool : undefined,
  });
}

export async function runModelTestSuite({ testCases = [], onChunk, onResult, ...endpoint } = {}) {
  const results = [];
  const summary = { total: 0, pass: 0, fail: 0, warn: 0, error: 0 };
  for (const test of testCases) {
    const matches = modelMatches(test.model_pattern, endpoint.model);
    const first = matches ? await probeForTest(endpoint, test, { onChunk }) : null;
    const repeat = first?.ok && test.match_mode === 'cache_repeat' ? await probeForTest(endpoint, test, { onChunk }) : null;
    const probe = repeat?.ok ? repeat : first;
    const a = probe?.forensics;
    const timing = a?.timing;
    const check = matches ? evaluateModelTest(test, first, { repeat }) : {
      status: 'warn', reason: 'The model does not match this test pattern.', expected: test.expected, actual: '',
    };
    const captureId = a && onResult ? await onResult(probe, test) : null;
    results.push({
      id: test.id, name: test.name, category: test.category, ...check,
      ttft_ms: timing?.ttftMs ?? null, ttfa_ms: timing?.ttfaMs ?? null, tpot_ms: timing?.tpotMs ?? null,
      tok_per_sec: timing?.tokPerSec ?? null, latency_ms: timing?.totalMs ?? null, usage: a?.tokens ?? null,
      signature: a?.parsed?.thinking?.some((block) => block.signature?.plausible) ?? false,
      verdict: a?.verdict ?? 'UNVERIFIED', authenticity_score: a?.authenticityScore ?? null,
      ...pickStreamTelemetry(a), ...(captureId ? { capture_id: captureId } : {}),
    });
    summary[check.status]++;
    summary.total++;
  }
  return deepScrubSecrets({ ok: true, summary, results }, endpoint.apiKey);
}

function duelSide(endpoint, results, testCase) {
  const successful = results.filter((r) => r.probe.ok);
  const analyses = successful.map((r) => r.probe.forensics);
  const a = analyses.at(-1);
  const stats = (field, p = 0.5) => quantile(analyses.map((run) => run.timing[field]), p);
  const stream = pickStreamTelemetry(a);
  const usageFields = Object.keys(a?.tokens ?? {});
  const verdicts = analyses.map((run) => run.verdict);
  const signatures = analyses.some((run) => run.parsed?.thinking?.some((b) => b.signature?.plausible));
  return {
    label: endpoint.label || endpoint.model, model: endpoint.model, protocol: endpoint.protocol || endpoint.endpointMode || 'responses',
    ok_runs: successful.length, ...(!successful.length ? { error: results[0]?.probe.error ?? 'No successful runs.' } : {}),
    p50_ttft_ms: stats('ttftMs'), p95_ttft_ms: stats('ttftMs', 0.95),
    p50_ttfa_ms: stats('ttfaMs'), p50_tpot_ms: stats('tpotMs'), p50_tok_per_sec: stats('tokPerSec'),
    p50_itl_ms: quantile(analyses.map((run) => run.itl.p50_ms), 0.5),
    p95_itl_ms: quantile(analyses.map((run) => run.itl.p95_ms), 0.95),
    avg_authenticity_score: mean(analyses.map((run) => run.authenticityScore)),
    verdict: verdicts.length && verdicts.every((verdict) => verdict === verdicts[0]) ? verdicts[0] : 'UNVERIFIED',
    streaming_integrity: { ...stream.streaming_integrity, score: mean(analyses
      .filter((run) => run.streaming_integrity.verdict !== 'UNKNOWN').map((run) => run.streaming_integrity.score)) ?? 0 },
    has_signature: signatures,
    usage_avg: Object.fromEntries(usageFields.map((key) => [key, mean(analyses.map((run) => run.tokens[key]).filter(number))])),
    actual_sample: a?.parsed?.output_text?.slice(0, 4000) ?? '',
    ...(testCase && successful.length ? { expected_check: successful.at(-1).check } : {}),
    ...stream, last_waterfall: stream.waterfall, last_itl: stream.itl,
    ...(successful.at(-1)?.captureId ? { capture_id: successful.at(-1).captureId } : {}),
  };
}

export async function runEndpointDuel({ left, right, prompt, testCase, runs = 1, fetchImpl, onResult } = {}) {
  const count = Math.min(5, Math.max(1, Math.trunc(Number(runs) || 1)));
  const keys = [left?.apiKey, right?.apiKey];
  const leftRuns = [];
  const rightRuns = [];
  const measure = async (endpoint) => {
    const extra = { prompt: prompt || DEFAULT_PROBE_PROMPT, fetchImpl, redactKeys: keys };
    const probe = await probeForTest(endpoint, testCase, extra);
    const repeat = probe.ok && testCase?.match_mode === 'cache_repeat' ? await probeForTest(endpoint, testCase, extra) : null;
    const final = repeat?.ok ? repeat : probe;
    const captureId = final.ok && onResult ? await onResult(final) : null;
    return { probe: final, captureId, check: testCase ? evaluateModelTest(testCase, probe, { repeat }) : undefined };
  };
  for (let i = 0; i < count; i++) {
    // Alternate request order instead of making contending probes run concurrently.
    if (i % 2 === 0) {
      leftRuns.push(await measure(left));
      rightRuns.push(await measure(right));
    } else {
      rightRuns.push(await measure(right));
      leftRuns.push(await measure(left));
    }
  }
  const l = duelSide(left, leftRuns, testCase);
  const r = duelSide(right, rightRuns, testCase);
  const winner = (a, b, lower = true) => !number(a) || !number(b) ? null
    : a === b ? 'tie' : (lower ? a < b : a > b) ? 'left' : 'right';
  const streamScore = (side) => side.streaming_integrity.verdict === 'UNKNOWN' ? null : side.streaming_integrity.score;
  return deepScrubSecrets({
    ok: true, runs: count, prompt_label: testCase?.name ?? (prompt ? 'Custom prompt' : 'Default probe'),
    left: l, right: r, winners: {
      ttft_ms: winner(l.p50_ttft_ms, r.p50_ttft_ms), ttfa_ms: winner(l.p50_ttfa_ms, r.p50_ttfa_ms),
      tok_per_sec: winner(l.p50_tok_per_sec, r.p50_tok_per_sec, false),
      itl_p50_ms: winner(l.p50_itl_ms, r.p50_itl_ms),
      authenticity_score: winner(l.avg_authenticity_score, r.avg_authenticity_score, false),
      streaming_score: winner(streamScore(l), streamScore(r), false),
    },
  }, keys);
}

/** An allowlisted report card: no URL, headers, prompt, timeline text or response body. */
export function buildForensicExport(capture) {
  const analysis = capture.analysis ?? capture;
  const stream = pickStreamTelemetry(analysis);
  const clean = (value) => value == null ? null : redactExportText(String(value)).slice(0, 160);
  const metric = (value) => number(value) ? value : null;
  const metrics = (from, fields) => Object.fromEntries(fields.map((field) => [field, metric(from?.[field])]));
  const kindOf = (kind) => ['reasoning', 'answer', 'tool', 'usage', 'meta', 'keepalive', 'done'].includes(kind) ? kind : 'meta';
  const rows = (value, limit) => Array.isArray(value) ? value.slice(0, limit) : [];
  return {
    capture_id: clean(capture.capture_id), created_at: clean(capture.created_at),
    model: clean(capture.wire_model || capture.requested_model || analysis.wireModel),
    protocol: clean(capture.endpoint_mode || analysis.mode),
    verdict: clean(capture.verdict ?? analysis.verdict),
    authenticity_score: metric(capture.authenticity_score ?? analysis.authenticityScore),
    ttft_ms: metric(capture.ttft_ms ?? analysis.timing?.ttftMs),
    tok_per_sec: metric(capture.tok_per_sec ?? analysis.timing?.tokPerSec),
    waterfall: metrics(stream.waterfall, ['connect_ms', 'wait_ms', 'ttfr_ms', 'reasoning_ms', 'ttfa_ms', 'decode_ms', 'total_ms']),
    itl: {
      ...metrics(stream.itl, ['count', 'p50_ms', 'p95_ms', 'max_ms', 'mean_ms', 'std_ms', 'cv']),
      samples_ms: rows(stream.itl.samples_ms, 120).filter(number),
      stalls: rows(stream.itl.stalls, 120).map((stall) => metrics(stall, ['at_ms', 'gap_ms'])),
    },
    streaming_integrity: {
      ...metrics(stream.streaming_integrity, ['score', 'tail_dump_ratio', 'chunk_count']),
      verdict: clean(stream.streaming_integrity.verdict), note: clean(stream.streaming_integrity.note),
    },
    timeline: rows(stream.timeline, 400).map((frame) => {
      const kind = kindOf(frame?.kind);
      return { ...metrics(frame, ['i', 't_ms', 'dt_ms', 'bytes']), event: kind, kind, preview: '' };
    }),
  };
}

export function formatForensicMarkdown(capture) {
  const report = buildForensicExport(capture);
  const plain = (value) => String(value ?? 'unknown').replace(/[\r\n<>|\[\]`*_\\]/g, ' ');
  const row = (label, value, unit = '') => `- ${label}: ${plain(value)}${value == null ? '' : unit}`;
  return [
    '# Wiretok forensic report', '', row('Capture', report.capture_id), row('Created', report.created_at),
    row('Model', report.model), row('Protocol', report.protocol), row('Authenticity verdict', report.verdict),
    row('Authenticity score', report.authenticity_score, '/100'), '', '## Stream timing', '',
    row('TTFT', report.ttft_ms, ' ms'), row('Throughput', report.tok_per_sec, ' tok/s'),
    ...Object.entries(report.waterfall).map(([field, value]) => row(field.toUpperCase().replace('_MS', ''), value, ' ms')),
    row('Median ITL', report.itl.p50_ms, ' ms'), row('P95 ITL', report.itl.p95_ms, ' ms'),
    row('Stream verdict', report.streaming_integrity.verdict), row('Stream score', report.streaming_integrity.score, '/100'),
    row('Observed output chunks', report.streaming_integrity.chunk_count), '',
  ].join('\n');
}

/**
 * Wiretok — Active Endpoint Prober
 *
 * probeEndpoint({ baseUrl, apiKey, endpointMode, model, prompt, timeoutMs })
 * Sends ONE small streaming request, captures every chunk with performance.now() resolution plus
 * provider/gateway HTTP headers, then feeds the capture into analyzeForensics().
 *
 * SECURITY: the apiKey only lives in the outgoing request headers. It is never logged, written to
 * disk, placed in the returned object, or echoed inside error messages (error text is scrubbed).
 */
import dns from 'node:dns';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import { performance } from 'node:perf_hooks';
import { isSafeObjectKey } from '../contracts.mjs';
import { analyzeForensics } from './fingerprint-engine.mjs';
import { describeStreamFrame, SseStreamParser } from './sse-parser.mjs';
import { createStreamScrubber, deepScrubSecrets, scrubSecretText } from './redaction.mjs';

export { deepScrubSecrets, scrubSecretText } from './redaction.mjs';
const MAX_CAPTURE_BYTES = 16 * 1024 * 1024;

const SSRF_BLOCKLIST = new net.BlockList();
SSRF_BLOCKLIST.addSubnet('169.254.0.0', 16, 'ipv4');
SSRF_BLOCKLIST.addSubnet('0.0.0.0', 8, 'ipv4');
SSRF_BLOCKLIST.addSubnet('100.64.0.0', 10, 'ipv4');
SSRF_BLOCKLIST.addSubnet('fe80::', 10, 'ipv6');
SSRF_BLOCKLIST.addSubnet('fc00::', 7, 'ipv6');
SSRF_BLOCKLIST.addAddress('::', 'ipv6');

const BLOCKED_METADATA_HOSTS = new Set([
  'metadata.google.internal',
  'metadata.goog',
  'metadata',
  'instance-data',
  '169.254.169.254',
  '100.100.100.200',
  'fd00:ec2::254',
]);

function extractMappedIpv4(ipv6Host) {
  const mDotted = /^::ffff:(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/i.exec(ipv6Host);
  if (mDotted && net.isIPv4(mDotted[1])) return mDotted[1];
  const mHex = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i.exec(ipv6Host);
  if (mHex) {
    const hi = parseInt(mHex[1], 16);
    const lo = parseInt(mHex[2], 16);
    return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
  }
  return null;
}

function isBlockedIpAddress(ipStr) {
  const clean = String(ipStr || '').replace(/^\[|\]$/g, '').split('%')[0].toLowerCase();
  const ipType = net.isIP(clean);
  if (ipType === 4) {
    return SSRF_BLOCKLIST.check(clean, 'ipv4');
  }
  if (ipType === 6) {
    if (SSRF_BLOCKLIST.check(clean, 'ipv6')) return true;
    const mapped4 = extractMappedIpv4(clean);
    if (mapped4 && SSRF_BLOCKLIST.check(mapped4, 'ipv4')) return true;
  }
  return false;
}

/**
 * Validate an outbound upstream URL against SSRF targets (cloud metadata, link-local,
 * CGNAT, ULA IPv6, unspecified addresses, and non-HTTP(S) schemes) while permitting
 * localhost routers (e.g. OmniRoute 127.0.0.1:20128, 9Router).
 * @param {string} rawUrl
 * @param {{ rejectGoogleInternal?: boolean }} [opts]
 * @returns {URL}
 */
export function assertSafeUpstreamUrl(rawUrl, opts = {}) {
  if (!rawUrl || typeof rawUrl !== 'string') {
    const err = new Error('Upstream URL is required');
    err.statusCode = 400;
    throw err;
  }
  let u;
  try {
    u = new URL(rawUrl.trim());
  } catch {
    const err = new Error('Invalid upstream URL');
    err.statusCode = 400;
    throw err;
  }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') {
    const err = new Error('Upstream URL must use http:// or https://');
    err.statusCode = 400;
    throw err;
  }
  if (!u.hostname) {
    const err = new Error('Upstream URL must include a hostname');
    err.statusCode = 400;
    throw err;
  }

  const host = u.hostname.replace(/^\[|\]$/g, '').split('%')[0].toLowerCase();
  if (
    BLOCKED_METADATA_HOSTS.has(host) ||
    host.endsWith('.metadata.google.internal') ||
    host.endsWith('.internal')
  ) {
    const err = new Error(`Blocked SSRF target host: ${host}`);
    err.statusCode = 403;
    throw err;
  }

  if (opts.rejectGoogleInternal) {
    if (
      host === 'google.com' ||
      host.endsWith('.google.com') ||
      host === 'googleapis.com' ||
      host.endsWith('.googleapis.com') ||
      host.includes('antigravity')
    ) {
      const err = new Error(`Refusing disallowed benchmark target domain: ${host}`);
      err.statusCode = 403;
      throw err;
    }
  }

  if (isBlockedIpAddress(host)) {
    const err = new Error(`Blocked SSRF IP range: ${host}`);
    err.statusCode = 403;
    throw err;
  }

  return u;
}

/**
 * Resolve a hostname once, fail closed on DNS error or empty result, reject any blocked SSRF IP
 * (including IPv4-mapped IPv6), and return the validated records for connect-time socket pinning.
 * @param {string} hostname
 * @param {typeof dns.promises.lookup} [lookupImpl]
 * @returns {Promise<Array<{ address: string, family: 4 | 6 }>>}
 */
export async function resolveAndPinHost(hostname, lookupImpl = dns.promises.lookup) {
  const clean = String(hostname || '').replace(/^\[|\]$/g, '').split('%')[0].toLowerCase();
  if (!clean) {
    const err = new Error('Upstream URL must include a hostname');
    err.statusCode = 400;
    throw err;
  }
  const literalFamily = net.isIP(clean);
  if (literalFamily === 4 || literalFamily === 6) {
    if (isBlockedIpAddress(clean)) {
      const err = new Error(`Blocked SSRF IP range: ${clean}`);
      err.statusCode = 403;
      err.ssrfBlocked = true;
      throw err;
    }
    return [{ address: clean, family: literalFamily }];
  }

  let records;
  try {
    records = await lookupImpl(clean, { all: true, verbatim: true });
  } catch (lookupErr) {
    const err = new Error(
      `DNS resolution failed for host: ${clean} (${lookupErr?.code || lookupErr?.message || 'lookup error'})`
    );
    err.statusCode = 502;
    throw err;
  }

  const list = Array.isArray(records) ? records : records ? [records] : [];
  if (list.length === 0) {
    const err = new Error(`DNS resolution returned no records for host: ${clean}`);
    err.statusCode = 502;
    throw err;
  }

  const pinned = [];
  for (const rec of list) {
    const addr = typeof rec === 'string' ? rec : rec?.address;
    const cleanAddr = String(addr || '').replace(/^\[|\]$/g, '').split('%')[0];
    const fam = net.isIP(cleanAddr);
    if ((fam !== 4 && fam !== 6) || isBlockedIpAddress(cleanAddr)) {
      const err = new Error(`Blocked SSRF DNS resolution target (${cleanAddr || 'invalid'})`);
      err.statusCode = 403;
      err.ssrfBlocked = true;
      throw err;
    }
    pinned.push({ address: cleanAddr, family: fam });
  }
  return pinned;
}

/**
 * Execute a streaming HTTP/HTTPS POST pinned to pre-validated IP records via custom socket lookup.
 * Prevents DNS rebinding between validation and TCP connect, preserves TLS SNI hostname verification,
 * and hard-blocks all 3xx redirects.
 */
function pinnedHttpStreamRequest(url, { headers, bodyStr, signal, pinnedRecords, apiKey, t0, captureChunk }) {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      const reason = signal.reason instanceof Error ? signal.reason : new Error(String(signal.reason || 'probe aborted'));
      reject(reason);
      return;
    }

    const transport = url.protocol === 'https:' ? https : http;
    const cleanHost = url.hostname.replace(/^\[|\]$/g, '');
    const bodyBuf = Buffer.from(bodyStr, 'utf8');
    const reqHeaders = Object.assign(Object.create(null), headers, {
      'content-length': String(bodyBuf.byteLength),
    });

    const pinnedLookup = (_host, lookupOpts, cbArg) => {
      const cb = typeof lookupOpts === 'function' ? lookupOpts : cbArg;
      const opts = typeof lookupOpts === 'object' && lookupOpts !== null ? lookupOpts : {};
      for (const rec of pinnedRecords) {
        if (isBlockedIpAddress(rec.address)) {
          const blocked = new Error(`Blocked SSRF pinned target (${rec.address})`);
          blocked.statusCode = 403;
          blocked.ssrfBlocked = true;
          process.nextTick(() => cb(blocked));
          return;
        }
      }
      const reqFamily = opts.family === 4 || opts.family === 6 ? opts.family : 0;
      const matching = reqFamily ? pinnedRecords.filter((r) => r.family === reqFamily) : pinnedRecords;
      const pool = matching.length > 0 ? matching : pinnedRecords;
      if (opts.all) {
        process.nextTick(() =>
          cb(null, pool.map((r) => ({ address: r.address, family: r.family })))
        );
        return;
      }
      const chosen = pool[0];
      process.nextTick(() => cb(null, chosen.address, chosen.family));
    };

    const reqOpts = {
      protocol: url.protocol,
      hostname: cleanHost,
      port: url.port ? Number(url.port) : url.protocol === 'https:' ? 443 : 80,
      path: `${url.pathname}${url.search}`,
      method: 'POST',
      headers: reqHeaders,
      lookup: pinnedLookup,
      agent: false,
    };
    if (url.protocol === 'https:' && !net.isIP(cleanHost)) {
      reqOpts.servername = cleanHost;
    }

    let settled = false;
    let rawBytes = 0;
    let connectMs = null;

    const cleanup = () => {
      if (signal) signal.removeEventListener('abort', onAbort);
    };

    const fail = (err) => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(err);
    };

    const req = transport.request(reqOpts, (res) => {
      const remoteAddr = res.socket?.remoteAddress;
      if (remoteAddr && isBlockedIpAddress(remoteAddr)) {
        res.resume();
        req.destroy();
        const blocked = new Error(`Blocked SSRF remote address (${remoteAddr})`);
        blocked.statusCode = 403;
        blocked.ssrfBlocked = true;
        fail(blocked);
        return;
      }

      const status = Number(res.statusCode || 0);
      if (status >= 300 && status < 400) {
        res.resume();
        req.destroy();
        const redirErr = new Error(`Upstream redirect (${status}) blocked by SSRF policy`);
        redirErr.statusCode = 403;
        redirErr.ssrfBlocked = true;
        fail(redirErr);
        return;
      }

      const tHeaders = performance.now();
      const statusText = scrubSecretText(res.statusMessage || '', apiKey);
      const respHeaders = pickHeaders(res.headers, apiKey);
      const dec = new TextDecoder('utf-8');

      res.on('data', (buf) => {
        if (settled) return;
        const t = performance.now();
        rawBytes += buf.byteLength;
        if (rawBytes > MAX_CAPTURE_BYTES) {
          const error = new Error('Upstream response exceeds capture limit');
          fail(error);
          req.destroy(error);
          return;
        }
        const text = dec.decode(buf, { stream: true });
        if (text) captureChunk(text, t - t0, status);
      });

      res.on('end', () => {
        if (settled) return;
        const t = performance.now();
        const tail = dec.decode();
        if (tail) captureChunk(tail, t - t0, status);
        settled = true;
        cleanup();
        resolve({
          status,
          statusText,
          respHeaders,
          rawBytes,
          connectMs,
          tHeaders,
          tEnd: t,
        });
      });

      res.on('close', () => {
        if (!settled && !res.complete) {
          fail(new Error('Upstream stream closed before completion'));
        }
      });

      res.on('error', fail);
    });

    const onAbort = () => {
      const reason =
        signal?.reason instanceof Error
          ? signal.reason
          : new Error(String(signal?.reason || 'probe aborted'));
      req.destroy(reason);
      fail(reason);
    };
    if (signal) {
      signal.addEventListener('abort', onAbort, { once: true });
    }

    req.on('socket', (socket) => {
      socket.once(url.protocol === 'https:' ? 'secureConnect' : 'connect', () => {
        connectMs = performance.now() - t0;
      });
    });
    req.on('error', fail);
    req.end(bodyBuf);
  });
}

export const DEFAULT_PROBE_PROMPT =
  'Reply as a short bullet list with exactly five lines: your provider, product, exact model name, API, and knowledge cutoff.';

export const PROBE_PRESETS = Object.freeze({
  cutoff: Object.freeze({
    id: 'cutoff',
    label: 'Knowledge Cutoff Check',
    prompt:
      'Reply as a short bullet list with exactly five lines: provider, product, exact model name, API mode, and exact knowledge cutoff month and year.',
    maxOutputTokens: 160,
    thinking: false,
  }),
  token_accounting: Object.freeze({
    id: 'token_accounting',
    label: 'Token Accounting Verification',
    prompt:
      'Reply with ONLY the integers 1 through 20 separated by single spaces, nothing else.',
    maxOutputTokens: 128,
    thinking: false,
  }),
  thinking_signature: Object.freeze({
    id: 'thinking_signature',
    label: 'Thinking Signature Verification',
    prompt:
      'Compute (17 * 23) + (19 * 11). Show only the final integer answer after reasoning.',
    maxOutputTokens: 256,
    thinking: 1024,
    reasoningEffort: 'medium',
  }),
});

/**
 * Evaluate preset-specific forensic checks on a completed `probeEndpoint()` result.
 * @param {'cutoff'|'token_accounting'|'thinking_signature'} presetId
 * @param {object} probeResult
 */
export function evaluatePresetCheck(presetId, probeResult) {
  const f = probeResult?.forensics || null;
  if (!probeResult?.ok || !f) {
    return {
      name: presetId,
      passed: false,
      detail: probeResult?.error || 'Probe failed before analysis',
      metrics: {},
    };
  }
  const tokens = f.tokens || {};
  const parsed = f.parsed || {};
  const text = String(parsed.output_text || '');

  if (presetId === 'cutoff') {
    const cutoffMatch = text.match(
      /\b(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|jun(?:e)?|jul(?:y)?|aug(?:ust)?|sep(?:t(?:ember)?)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)\s+20\d{2}\b|\b20\d{2}-\d{2}\b/i
    );
    const mismatch = Boolean(f.selfReportVsWire?.mismatch);
    const passed = Boolean(cutoffMatch) && !mismatch;
    return {
      name: 'cutoff',
      passed,
      detail: mismatch
        ? `Model self-report mismatch vs wire model (${f.wireModel || 'unknown'})`
        : cutoffMatch
        ? `Reported cutoff ${cutoffMatch[0]} on wire model ${f.wireModel || 'unknown'}`
        : 'No explicit knowledge cutoff date detected in response',
      metrics: {
        detected_cutoff: cutoffMatch ? cutoffMatch[0] : null,
        wire_model: f.wireModel || null,
        self_report_mismatch: mismatch,
        verdict: f.verdict || 'UNVERIFIED',
      },
    };
  }

  if (presetId === 'token_accounting') {
    const inTok = Number(tokens.input_tokens || 0);
    const outTok = Number(tokens.output_tokens || 0);
    const cacheRead = Number(tokens.cache_read_tokens || 0);
    const cacheWrite = Number(tokens.cache_write_tokens || 0);
    const reasonTok = Number(tokens.reasoning_tokens || 0);
    const attr = f.usageAttribution || null;
    const reconciles = attr ? Boolean(attr.input_reconciles && attr.output_reconciles) : null;
    const passed = inTok > 0 && outTok > 0 && (reconciles === null || reconciles === true);
    return {
      name: 'token_accounting',
      passed,
      detail: passed
        ? `Usage reported (in=${inTok}, out=${outTok}, cache_read=${cacheRead}, reason=${reasonTok})`
        : inTok === 0 || outTok === 0
        ? 'Missing input or output token counts in stream usage block'
        : 'Usage attribution totals failed reconciliation check',
      metrics: {
        input_tokens: inTok,
        output_tokens: outTok,
        cache_read_tokens: cacheRead,
        cache_write_tokens: cacheWrite,
        reasoning_tokens: reasonTok,
        attribution_reconciles: reconciles,
      },
    };
  }

  if (presetId === 'thinking_signature') {
    const blocks = Array.isArray(parsed.thinking) ? parsed.thinking : [];
    const plausibleSig = blocks.some((b) => Boolean(b?.signature?.plausible));
    const maxSigLen = blocks.reduce((m, b) => Math.max(m, Number(b?.signature?.length || 0)), 0);
    const reasonTok = Number(tokens.reasoning_tokens || 0);
    const hasReasoningBlock = blocks.length > 0 || reasonTok > 0;
    const requiresSig = probeResult.endpointMode === 'messages' || probeResult.endpointMode === 'gemini';
    const passed = requiresSig ? plausibleSig : plausibleSig || hasReasoningBlock;
    return {
      name: 'thinking_signature',
      passed,
      detail: plausibleSig
        ? `Plausible cryptographic thinking signature detected (${maxSigLen} chars)`
        : hasReasoningBlock
        ? `Reasoning emitted (${reasonTok} tokens, ${blocks.length} blocks) without verifiable signature`
        : 'No thinking signature or reasoning tokens detected',
      metrics: {
        has_signature: plausibleSig,
        signature_length: maxSigLen,
        thinking_blocks: blocks.length,
        reasoning_tokens: reasonTok,
        verdict: f.verdict || 'UNVERIFIED',
      },
    };
  }

  return { name: String(presetId), passed: false, detail: 'Unknown preset', metrics: {} };
}

/**
 * Execute a built-in probe preset (`cutoff`, `token_accounting`, `thinking_signature`, or `full_suite`).
 * API key is scrubbed from errors and never retained in returned results.
 * @param {object} opts
 */
export async function runProbePreset(opts = {}) {
  const preset = String(opts.preset || '').trim().toLowerCase();
  if (preset === 'full_suite') {
    const order = ['cutoff', 'token_accounting', 'thinking_signature'];
    const results = [];
    for (const id of order) {
      const spec = PROBE_PRESETS[id];
      const probe = await probeEndpoint({
        ...opts,
        prompt: spec.prompt,
        maxOutputTokens: spec.maxOutputTokens,
        thinking: id === 'thinking_signature' ? opts.thinking || spec.thinking : false,
        reasoningEffort:
          id === 'thinking_signature' ? opts.reasoningEffort || spec.reasoningEffort : undefined,
      });
      results.push({
        preset: id,
        probe,
        presetCheck: evaluatePresetCheck(id, probe),
      });
    }
    const passed = results.filter((r) => r.presetCheck.passed).length;
    const okAny = results.some((r) => r.probe.ok);
    const scores = results
      .map((r) => r.probe.forensics?.authenticityScore)
      .filter((n) => typeof n === 'number' && Number.isFinite(n));
    const avgScore = scores.length
      ? Math.round(scores.reduce((s, n) => s + n, 0) / scores.length)
      : 0;
    const verdictOrder = [
      'SUSPECTED_SPOOF',
      'TRANSLATED_PROXY',
      'UNVERIFIED',
      'LIKELY_NATIVE',
      'VERIFIED_NATIVE',
    ];
    const verdicts = results.map((r) => r.probe.forensics?.verdict).filter(Boolean);
    const worstVerdict = verdicts.length
      ? verdicts.sort((a, b) => verdictOrder.indexOf(a) - verdictOrder.indexOf(b))[0]
      : 'UNVERIFIED';
    return deepScrubSecrets(
      {
        ok: okAny,
        preset: 'full_suite',
        summary: {
          passed,
          total: results.length,
          verdict: worstVerdict,
          authenticityScore: avgScore,
        },
        results,
      },
      opts.apiKey
    );
  }

  const spec = PROBE_PRESETS[preset];
  if (!spec) {
    const err = new Error(
      `Unsupported probe preset "${preset}". Allowed: cutoff, token_accounting, thinking_signature, full_suite`
    );
    err.statusCode = 400;
    throw err;
  }

  const probe = await probeEndpoint({
    ...opts,
    prompt: opts.prompt || spec.prompt,
    maxOutputTokens: opts.maxOutputTokens ?? spec.maxOutputTokens,
    thinking:
      preset === 'thinking_signature'
        ? opts.thinking !== undefined
          ? opts.thinking
          : spec.thinking
        : opts.thinking,
    reasoningEffort:
      preset === 'thinking_signature'
        ? opts.reasoningEffort || spec.reasoningEffort
        : opts.reasoningEffort,
  });
  return deepScrubSecrets(
    {
      ok: probe.ok,
      preset,
      probe,
      presetCheck: evaluatePresetCheck(preset, probe),
    },
    opts.apiKey
  );
}

const PATHS = {
  responses: '/responses',
  messages: '/messages',
  chat_completions: '/chat/completions',
};

const CAPTURE_HEADER_RE = /^(x-request-id|request-id|openai-|anthropic-|x-ratelimit-|cf-ray|cf-cache-status|server|via|date|content-type|x-goog-|x-envoy-|x-litellm-|x-omniroute|x-openrouter|x-9router|x-portkey|helicone-|x-kong-|x-oneapi|x-new-api|x-model|x-served-by|x-cloud-trace-context|retry-after)/i;
const PROBE_COOKIE_HDR = ['set', 'cookie'].join('-');
const SECRET_HEADER_RE = new RegExp(`^(authorization|proxy-authorization|x-api-key|api-key|x-goog-api-key|cookie|${PROBE_COOKIE_HDR})$`, 'i');

/** Build the request URL for an endpoint mode from a base URL like https://api.openai.com or .../v1 */
export function buildProbeUrl(baseUrl, endpointMode, model) {
  if (!baseUrl || typeof baseUrl !== 'string') throw new Error('baseUrl is required');
  const u = new URL(baseUrl.trim());
  let p = u.pathname.replace(/\/+$/, '');
  if (endpointMode === 'gemini') {
    if (!/\/v1(beta|alpha)?$/.test(p) && !/:streamGenerateContent$/.test(p)) p += '/v1beta';
    if (!/:streamGenerateContent$/.test(p)) p += `/models/${encodeURIComponent(model)}:streamGenerateContent`;
    u.pathname = p;
    u.searchParams.set('alt', 'sse');
    return u;
  }
  const suffix = PATHS[endpointMode];
  if (!suffix) throw new Error(`Unsupported endpointMode "${endpointMode}" (use responses | messages | chat_completions | gemini)`);
  if (!p.endsWith(suffix)) {
    if (!/\/v\d+(beta|alpha)?$/.test(p) && !/\/(openai|api|compatible-mode)\/?$/.test(p) && !/\/v\d/.test(p)) p += '/v1';
    p += suffix;
  }
  u.pathname = p;
  return u;
}

/** Build a minimal streaming request body for each protocol. */
export function buildProbeBody(endpointMode, { model, prompt, maxOutputTokens = 256, thinking = false, reasoningEffort, diagnosticTool, cachePrefix } = {}) {
  const text = prompt || DEFAULT_PROBE_PROMPT;
  if (endpointMode === 'responses') {
    const body = { model, input: text, stream: true, max_output_tokens: maxOutputTokens, store: false };
    if (reasoningEffort) body.reasoning = { effort: reasoningEffort, summary: 'auto' };
    if (diagnosticTool) body.tools = [{ type: 'function', ...diagnosticTool }];
    return body;
  }
  if (endpointMode === 'messages') {
    const body = { model, max_tokens: maxOutputTokens, stream: true, messages: [{ role: 'user', content: text }] };
    if (diagnosticTool) {
      const { name, description, parameters } = diagnosticTool;
      body.tools = [{ name, description, input_schema: parameters }];
    }
    if (cachePrefix) body.messages[0].content = [
      { type: 'text', text: cachePrefix, cache_control: { type: 'ephemeral' } },
      { type: 'text', text: text.slice(cachePrefix.length).trimStart() },
    ];
    if (thinking) {
      const budget = typeof thinking === 'number' ? thinking : 1024;
      body.thinking = { type: 'enabled', budget_tokens: budget };
      body.max_tokens = Math.max(maxOutputTokens, budget + 256);
    }
    return body;
  }
  if (endpointMode === 'chat_completions') {
    const body = { model, stream: true, stream_options: { include_usage: true }, max_tokens: maxOutputTokens, messages: [{ role: 'user', content: text }] };
    if (reasoningEffort) body.reasoning_effort = reasoningEffort;
    if (diagnosticTool) body.tools = [{ type: 'function', function: diagnosticTool }];
    return body;
  }
  if (endpointMode === 'gemini') {
    const body = { contents: [{ role: 'user', parts: [{ text }] }], generationConfig: { maxOutputTokens } };
    if (thinking) body.generationConfig.thinkingConfig = { includeThoughts: true, ...(typeof thinking === 'number' ? { thinkingBudget: thinking } : {}) };
    if (diagnosticTool) body.tools = [{ functionDeclarations: [{
      name: diagnosticTool.name, description: diagnosticTool.description, parametersJsonSchema: diagnosticTool.parameters,
    }] }];
    return body;
  }
  throw new Error(`Unsupported endpointMode "${endpointMode}"`);
}

function buildHeaders(endpointMode, apiKey, authStyle, extraHeaders) {
  const h = Object.create(null);
  h['content-type'] = 'application/json';
  h.accept = 'text/event-stream';
  h['accept-encoding'] = 'identity';
  h['user-agent'] = 'wiretok-prober/1.0';
  if (endpointMode === 'messages') h['anthropic-version'] = '2023-06-01';
  if (extraHeaders && typeof extraHeaders === 'object') {
    for (const [k, v] of Object.entries(extraHeaders)) {
      if (!isSafeObjectKey(k) || k === '__proto__' || k === 'constructor' || k === 'prototype') continue;
      if (!SECRET_HEADER_RE.test(k)) h[k.toLowerCase()] = String(v);
    }
  }
  if (apiKey) {
    const style = authStyle === 'auto' || !authStyle ? (endpointMode === 'messages' ? 'x-api-key' : endpointMode === 'gemini' ? 'x-goog-api-key' : 'bearer') : authStyle;
    if (style === 'bearer' || style === 'both') h.authorization = `Bearer ${apiKey}`;
    if (style === 'x-api-key' || style === 'both') h['x-api-key'] = apiKey;
    if (style === 'x-goog-api-key') h['x-goog-api-key'] = apiKey;
  }
  return h;
}

function pickHeaders(headers, apiKey) {
  const out = Object.create(null);
  if (!headers) return Object.assign({}, out);
  const iter =
    typeof headers.entries === 'function' ? headers.entries() : Object.entries(headers);
  for (const [k, v] of iter) {
    if (!isSafeObjectKey(k) || k === '__proto__' || k === 'constructor' || k === 'prototype') {
      continue;
    }
    if (SECRET_HEADER_RE.test(k)) continue;
    if (CAPTURE_HEADER_RE.test(k)) {
      const rawVal = Array.isArray(v) ? v.join(', ') : String(v ?? '');
      out[k.toLowerCase()] = scrubSecretText(rawVal, apiKey);
    }
  }
  return Object.assign({}, out);
}

function safeUrl(u, apiKey) {
  const c = new URL(u.toString());
  for (const k of [...c.searchParams.keys()]) {
    if (/key|token|secret|sig/i.test(k)) c.searchParams.set(k, '[REDACTED]');
  }
  c.username = '';
  c.password = '';
  return scrubSecretText(c.toString(), apiKey);
}

/**
 * Live-probe an endpoint with a streaming request.
 * @param {{
 *   baseUrl: string, apiKey?: string, endpointMode?: 'responses'|'messages'|'chat_completions'|'gemini',
 *   model: string, prompt?: string, timeoutMs?: number, maxOutputTokens?: number, thinking?: boolean|number,
 *   reasoningEffort?: string, authStyle?: 'auto'|'bearer'|'x-api-key'|'both'|'x-goog-api-key',
 *   extraHeaders?: object, privacy?: boolean, keepFrames?: boolean, fetchImpl?: typeof fetch,
 *   lookupImpl?: typeof dns.promises.lookup
 * }} opts
 */
export async function probeEndpoint(opts = {}) {
  const {
    baseUrl,
    apiKey,
    endpointMode = 'responses',
    model,
    prompt,
    timeoutMs = 60000,
    maxOutputTokens = 256,
    thinking = false,
    reasoningEffort,
    authStyle = 'auto',
    extraHeaders,
    privacy = true,
    fetchImpl = globalThis.fetch,
    lookupImpl = dns.promises.lookup,
    onChunk,
  } = opts;
  const usePinnedTransport = fetchImpl === globalThis.fetch;
  const startedAt = new Date().toISOString();
  const t0 = performance.now();
  const secrets = [apiKey, ...(opts.redactKeys ?? [])];
  const notify = (event) => {
    if (typeof onChunk !== 'function') return;
    try {
      onChunk(event);
    } catch (err) {
      if (process.env.WIRETOK_DEBUG) console.error('[wiretok:probe:listener]', scrubSecretText(err?.message, secrets));
    }
  };
  notify({ phase: 'start', t_ms: 0 });
  const base = { ok: false, startedAt, endpointMode, model: model || null, keyProvided: !!apiKey };
  let url;
  let pinnedRecords = null;
  try {
    if (!model) throw new Error('model is required');
    assertSafeUpstreamUrl(baseUrl);
    url = buildProbeUrl(baseUrl, endpointMode, model);
    assertSafeUpstreamUrl(url.toString());
    if (usePinnedTransport) {
      pinnedRecords = await resolveAndPinHost(url.hostname, lookupImpl);
    }
  } catch (e) {
    notify({ phase: 'error', t_ms: performance.now() - t0 });
    return deepScrubSecrets(
      {
        ...base,
        ...(e?.ssrfBlocked || e?.statusCode === 403 ? { blocked: true } : {}),
        error: scrubSecretText(e?.message || String(e), apiKey),
      },
      secrets
    );
  }
  const body = buildProbeBody(endpointMode, { model, prompt, maxOutputTokens, thinking, reasoningEffort, diagnosticTool: opts.diagnosticTool, cachePrefix: opts.cachePrefix });
  const bodyStr = JSON.stringify(body);
  const headers = buildHeaders(endpointMode, apiKey, authStyle, extraHeaders);
  const ac = new AbortController();
  const timeoutSignal = AbortSignal.timeout(timeoutMs);
  const signal = typeof AbortSignal.any === 'function' ? AbortSignal.any([ac.signal, timeoutSignal]) : ac.signal;
  const timer = setTimeout(() => ac.abort(new Error(`probe timed out after ${timeoutMs} ms`)), timeoutMs);
  const chunks = [];
  const incremental = typeof onChunk === 'function' ? new SseStreamParser() : null;
  const scrubbers = new Map(['answer', 'reasoning'].map((kind) => [kind, createStreamScrubber(secrets)]));
  let ttft = null;
  let chars = 0;
  const liveFrames = (frames, t) => {
    for (const frame of frames) {
      const { kind, text = '', outputChars } = describeStreamFrame(frame);
      if (outputChars == null) continue;
      ttft ??= t;
      chars += outputChars;
      const tokens = Math.ceil(chars / 4);
      notify({
        phase: 'delta', kind, text: (scrubbers.get(kind)?.(text) ?? '').slice(0, 400), t_ms: t, ttft_ms: ttft,
        tokens_est: tokens, tok_per_sec: t > ttft ? (tokens * 1000) / (t - ttft) : null,
      });
    }
    incremental.frames.length = 0;
  };
  const captureChunk = (text, t, statusCode) => {
    chunks.push({ t, text });
    if (incremental && statusCode >= 200 && statusCode < 300) liveFrames(incremental.push(text, t), t);
  };
  let tHeaders = null;
  let tEnd = null;
  let connectMs = null;
  let status = null;
  let statusText = '';
  let respHeaders = {};
  let rawBytes = 0;
  let errorText = null;
  let aborted = false;
  let ssrfBlocked = false;
  try {
    if (usePinnedTransport) {
      const pinnedRes = await pinnedHttpStreamRequest(url, {
        headers,
        bodyStr,
        signal,
        pinnedRecords,
        apiKey: secrets,
        t0,
        captureChunk,
      });
      status = pinnedRes.status;
      statusText = pinnedRes.statusText;
      respHeaders = pinnedRes.respHeaders;
      rawBytes = pinnedRes.rawBytes;
      connectMs = pinnedRes.connectMs;
      tHeaders = pinnedRes.tHeaders;
      tEnd = pinnedRes.tEnd;
      if (status < 200 || status >= 300) {
        errorText = scrubSecretText(chunks.map((c) => c.text).join(''), secrets).slice(0, 2000);
      }
    } else {
      const res = await fetchImpl(url, {
        method: 'POST',
        headers,
        body: bodyStr,
        redirect: 'error',
        signal,
      });
      tHeaders = performance.now();
      status = res.status;
      if (status >= 300 && status < 400) {
        await res.body?.cancel?.();
        const redirErr = new Error(`Upstream redirect (${status}) blocked by SSRF policy`);
        redirErr.statusCode = 403;
        redirErr.ssrfBlocked = true;
        throw redirErr;
      }
      statusText = scrubSecretText(res.statusText || '', apiKey);
      respHeaders = pickHeaders(res.headers, apiKey);
      if (res.body) {
        const reader = res.body.getReader();
        const dec = new TextDecoder('utf-8');
        for (;;) {
          const { value, done } = await reader.read();
          const t = performance.now();
          if (done) {
            const tail = dec.decode();
            if (tail) captureChunk(tail, t - t0, status);
            break;
          }
          rawBytes += value.byteLength;
          if (rawBytes > MAX_CAPTURE_BYTES) {
            await reader.cancel();
            throw new Error('Upstream response exceeds capture limit');
          }
          const text = dec.decode(value, { stream: true });
          if (text) captureChunk(text, t - t0, status);
        }
      }
      tEnd = performance.now();
      if (!res.ok) {
        errorText = scrubSecretText(chunks.map((c) => c.text).join(''), secrets).slice(0, 2000);
      }
    }
  } catch (e) {
    tEnd = performance.now();
    ssrfBlocked = Boolean(e?.ssrfBlocked || e?.statusCode === 403);
    aborted = ac.signal.aborted || timeoutSignal.aborted || e?.name === 'TimeoutError';
    errorText = scrubSecretText(
      aborted ? `timeout/abort: ${e?.message || e}` : e?.message || String(e),
      secrets
    );
  } finally {
    clearTimeout(timer);
  }

  const result = {
    ...base,
    ...(ssrfBlocked ? { blocked: true } : {}),
    url: safeUrl(url, secrets),
    status,
    statusText,
    aborted,
    headers: respHeaders,
    request: { endpointMode, model, promptChars: (prompt || DEFAULT_PROBE_PROMPT).length, maxOutputTokens, thinking: !!thinking, authStyle: apiKey ? authStyle : 'none' },
    capture: {
      chunkCount: chunks.length,
      bytes: rawBytes,
      headersMs: tHeaders != null ? Math.round((tHeaders - t0) * 100) / 100 : null,
      totalMs: tEnd != null ? Math.round((tEnd - t0) * 100) / 100 : null,
      chunkDeltasMs: chunks.slice(0, 400).map((c, i) => Math.round((i ? c.t - chunks[i - 1].t : c.t) * 100) / 100),
    },
    finishedAt: new Date().toISOString(),
  };

  if (!errorText && status != null && status >= 200 && status < 300 && chunks.length) {
    try {
      const elapsed = tEnd - t0;
      if (incremental) liveFrames(incremental.end(chunks.at(-1).t), chunks.at(-1).t);
      const analysis = analyzeForensics(chunks, {
        endpointMode, mode: 'auto', claimedModel: model, headers: respHeaders, privacy,
        t0: 0, tEnd: elapsed, connectMs, headersMs: result.capture.headersMs, secrets,
      });
      result.ok = true;
      result.forensics = analysis;
      if (tHeaders != null) result.forensics.timing = { ...analysis.timing, headersMs: result.capture.headersMs };
      notify({ phase: 'done', t_ms: elapsed, verdict: analysis.verdict, ttft_ms: analysis.timing.ttftMs, tok_per_sec: analysis.timing.tokPerSec });
    } catch (err) {
      errorText = `Invalid upstream capture: ${err?.message || 'could not parse response'}`;
    }
  }
  if (!result.ok) {
    result.error = scrubSecretText(errorText || `HTTP ${status} ${statusText}`.trim(), secrets);
    notify({ phase: 'error', t_ms: (tEnd ?? performance.now()) - t0 });
  }
  if (opts.keepFrames && chunks.length) {
    result.rawCapture = scrubSecretText(chunks.map((c) => c.text).join(''), secrets);
  }
  return deepScrubSecrets(result, secrets);
}

export default probeEndpoint;

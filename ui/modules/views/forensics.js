/* SSE Lab: guided endpoint verification probes, passive stream capture, local Tee proxy, and capture history. */
import { identityCard } from './identity.js';
import { endpointProfiles } from './forensics-profiles.js';
import { createComparisons } from './forensics-compare.js';
import { wireInspector } from './forensics-wire.js';
import { labLive } from './forensics-live.js';
import { el, clear, setText, safeJson } from '../dom.js';
import { icon } from '../../icons.js';
import { get, post } from '../api.js';
import { state, t } from '../store.js';
import {
  card, segmented, toggleRow, badge, button, iconButton, emptyState, skeletonLines, kvList,
} from '../ui.js';
import { toast, drawer } from '../toasts.js';
import {
  fmtInt, fmtMs, fmtSpeed, fmtDateTime, fmtRelative, harnessName, shortModel,
} from '../format.js';

const VERDICT_META = {
  VERIFIED_NATIVE: { key: 'lab.verdict.verified', tone: 'accent', ico: 'shield-check' },
  LIKELY_NATIVE: { key: 'lab.verdict.likely', tone: 'cyan', ico: 'circle-check' },
  TRANSLATED_PROXY: { key: 'lab.verdict.translated', tone: 'amber', ico: 'route' },
  SUSPECTED_SPOOF: { key: 'lab.verdict.spoof', tone: 'coral', ico: 'triangle-alert' },
  UNVERIFIED: { key: 'lab.verdict.unverified', tone: '', ico: 'circle-x' },
};

const PRESETS = [
  { id: 'cutoff', ico: 'clock', titleKey: 'lab.preset.cutoff', descKey: 'lab.preset.cutoffDesc' },
  { id: 'token_accounting', ico: 'layers', titleKey: 'lab.preset.tokens', descKey: 'lab.preset.tokensDesc' },
  { id: 'thinking_signature', ico: 'fingerprint', titleKey: 'lab.preset.signature', descKey: 'lab.preset.signatureDesc' },
  { id: 'full_suite', ico: 'shield-check', titleKey: 'lab.preset.suite', descKey: 'lab.preset.suiteDesc' },
];

function numOrNull(v) {
  if (v === null || v === undefined || v === '') return null;
  const n = Number(v);
  return Number.isFinite(n) ? n : null;
}

function verdictBadge(verdictKey) {
  const key = String(verdictKey || 'UNVERIFIED').toUpperCase();
  const meta = VERDICT_META[key] || VERDICT_META.UNVERIFIED;
  return badge(t(meta.key), meta.tone, { iconName: meta.ico, title: key });
}

function scoreToneClass(score) {
  if (score === null) return 't-3';
  if (score >= 75) return 't-accent';
  if (score >= 45) return 't-amber';
  return 't-coral';
}

function fmtTpot(v) {
  const n = numOrNull(v);
  if (n === null || n <= 0) return '--';
  return `${n >= 100 ? Math.round(n) : n.toFixed(1)} ms/tok`;
}

function localProxyUrl(port, explicitUrl) {
  if (explicitUrl) return String(explicitUrl);
  const proto = window.location.protocol === 'https:' ? 'https:' : 'http:';
  const host = window.location.hostname || 'localhost';
  return `${proto}//${host}:${Number(port) || 19841}`;
}

async function copyText(text) {
  if (!text) return;
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(text);
    } else {
      const ta = el('textarea', { value: text, style: { position: 'fixed', opacity: '0' } });
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      ta.remove();
    }
    toast(t('action.copied'), 'ok');
  } catch {
    toast(t('error.generic', { e: 'clipboard' }), 'err');
  }
}

let sampleLoadPromise = null;
function loadSampleSse() {
  if (typeof window.WT_SAMPLE_SSE === 'string' && window.WT_SAMPLE_SSE.trim()) {
    return Promise.resolve(window.WT_SAMPLE_SSE);
  }
  if (!sampleLoadPromise) {
    sampleLoadPromise = new Promise((resolve, reject) => {
      const script = document.createElement('script');
      script.src = '/sample-sse.js';
      script.async = true;
      script.onload = () => {
        if (typeof window.WT_SAMPLE_SSE === 'string' && window.WT_SAMPLE_SSE.trim()) {
          resolve(window.WT_SAMPLE_SSE);
        } else {
          reject(new Error('sample stream unavailable'));
        }
      };
      script.onerror = () => {
        sampleLoadPromise = null;
        reject(new Error('failed to load sample-sse.js'));
      };
      document.head.appendChild(script);
    });
  }
  return sampleLoadPromise;
}

function extractSignatureInfo(analysis, rawRow) {
  const parsed = analysis && analysis.parsed && typeof analysis.parsed === 'object' ? analysis.parsed : {};
  const blocks = Array.isArray(parsed.thinking) ? parsed.thinking : [];
  const plausible =
    blocks.some((b) => Boolean(b && b.signature && b.signature.plausible)) ||
    Boolean(rawRow && Number(rawRow.has_signature) === 1);
  const sigLen = blocks.reduce((m, b) => Math.max(m, Number(b && b.signature && b.signature.length) || 0), 0) ||
    (rawRow ? Number(rawRow.signature_length) || 0 : 0);
  const tokens = (analysis && analysis.tokens) || parsed.tokens || {};
  const reasonTok = Number(tokens.reasoning_tokens ?? (rawRow && rawRow.reasoning_tokens)) || 0;
  const hasReasoning = blocks.length > 0 || reasonTok > 0;
  return { plausible, sigLen, blocks: blocks.length, hasReasoning, reasonTok };
}

function collectEvidence(analysis) {
  const ev = analysis && analysis.evidence;
  if (!ev) return [];
  if (Array.isArray(ev)) return ev;
  const pos = Array.isArray(ev.positive) ? ev.positive.map((e) => ({ ...e, pass: true })) : [];
  const neg = Array.isArray(ev.negative) ? ev.negative.map((e) => ({ ...e, pass: false })) : [];
  return [...pos, ...neg];
}

function presetLabel(id) {
  const hit = PRESETS.find((p) => p.id === id);
  return hit ? t(hit.titleKey) : String(id || '');
}

function buildCheckItem(pass, title, detail, extraBadge) {
  return el(
    'div',
    { class: `check-item ${pass ? 'pass' : 'fail'}` },
    icon(pass ? 'circle-check' : 'circle-x', { size: 15 }),
    el('strong', { class: 'fs-sm', style: { flexShrink: '0' } }, title),
    detail ? el('span', { title: detail }, detail) : null,
    extraBadge || null
  );
}

function buildVerdictView(payload, rawRow = null) {
  if (!payload) return null;

  /* Full suite multi-probe result */
  if (payload.preset === 'full_suite' && Array.isArray(payload.results)) {
    const summary = payload.summary || {};
    const score = numOrNull(summary.authenticityScore);
    const verdictKey = summary.verdict || 'UNVERIFIED';
    const passedCount = Number(summary.passed) || 0;
    const totalCount = Number(summary.total) || payload.results.length;
    const sigItem = payload.results.find((r) => r.preset === 'thinking_signature');
    const sigPassed = Boolean(sigItem && sigItem.presetCheck && sigItem.presetCheck.passed);

    const banner = el(
      'div',
      { class: 'verdict', 'data-testid': 'lab-verdict' },
      el('div', { class: `verdict-score ${scoreToneClass(score)}` }, score === null ? '--' : `${fmtInt(score)}`),
      el(
        'div',
        { class: 'stack', style: { gap: '6px', flex: '1 1 220px' } },
        el(
          'div',
          { class: 'row' },
          verdictBadge(verdictKey),
          badge(t('lab.suitePassed', { p: passedCount, n: totalCount }), passedCount === totalCount ? 'accent' : 'amber', {
            iconName: passedCount === totalCount ? 'circle-check' : 'triangle-alert',
          }),
          badge(sigPassed ? t('lab.sigVerified') : t('lab.sigMissing'), sigPassed ? 'accent' : 'amber', {
            iconName: sigPassed ? 'fingerprint' : 'lock',
          })
        ),
        el('div', { class: 't-3 fs-xs' }, t('lab.suiteSub'))
      )
    );

    const suiteChecks = el(
      'div',
      { class: 'check-list' },
      payload.results.map((item) => {
        const chk = item.presetCheck || {};
        const itemAnalysis = item.analysis || (item.probe && item.probe.forensics) || null;
        const itemVerdict = itemAnalysis && itemAnalysis.verdict ? verdictBadge(itemAnalysis.verdict) : null;
        return buildCheckItem(
          Boolean(chk.passed),
          presetLabel(item.preset || chk.name),
          chk.detail || (item.probe && item.probe.error) || '',
          itemVerdict
        );
      })
    );

    const detailNodes = payload.results
      .map((item) => {
        const itemAnalysis = item.analysis || (item.probe && item.probe.forensics) || null;
        if (!itemAnalysis) return null;
        const ev = collectEvidence(itemAnalysis);
        if (!ev.length && !itemAnalysis.waterfall && !item.savedId) return null;
        return el(
          'section',
          { class: 'kv-section' },
          el('h4', null, `${presetLabel(item.preset)} · ${t('lab.evidence')}`),
          wireInspector(item),
          el(
            'div',
            { class: 'check-list' },
            ev.slice(0, 12).map((e) => {
              const pts = numOrNull(e.points ?? e.delta);
              const ptsBadge = pts !== null ? badge(`${pts > 0 ? '+' : ''}${pts}`, pts >= 0 ? 'accent' : 'coral') : null;
              return buildCheckItem(
                e.pass !== false,
                String(e.code || e.label || e.name || ''),
                String(e.detail || e.message || ''),
                ptsBadge
              );
            })
          )
        );
      })
      .filter(Boolean);

    return el('div', { class: 'stack' }, banner, el('section', { class: 'kv-section' }, el('h4', null, t('lab.presetChecks')), suiteChecks), ...detailNodes);
  }

  /* Single probe, passive inspect, or historical capture */
  const A = (payload.analysis && typeof payload.analysis === 'object') ? payload.analysis : payload;
  const P = A.parsed && typeof A.parsed === 'object' ? A.parsed : {};
  const score = numOrNull(A.authenticityScore ?? A.authenticity_score ?? (rawRow && rawRow.authenticity_score));
  const verdictKey = A.verdict || (rawRow && rawRow.verdict) || 'UNVERIFIED';
  const mode = A.mode || A.endpointMode || P.mode || (rawRow && rawRow.endpoint_mode) || '';
  const wireModel = A.wireModel || P.model || (rawRow && rawRow.wire_model) || '';
  const sr = A.selfReportVsWire || {};
  const mismatch = Boolean(sr.mismatch);
  const sig = extractSignatureInfo(A, rawRow);
  const presetCheck = payload.presetCheck || null;
  const evidence = collectEvidence(A);
  const flags = Array.isArray(A.flags) ? A.flags : [];
  const tokens = A.tokens || P.tokens || {};
  const timing = A.timing || P.timing || {};
  const headersObj =
    payload.httpHeaders ||
    payload.headers ||
    (A.headers && A.headers.notable) ||
    (rawRow && (typeof rawRow.headers === 'object' ? rawRow.headers : safeJson(rawRow.headers_json, null))) ||
    null;

  const sigBadgeNode = sig.plausible
    ? badge(
        sig.sigLen ? t('lab.sigPresentLen', { n: fmtInt(sig.sigLen) }) : t('lab.sigVerified'),
        'accent',
        { iconName: 'fingerprint' }
      )
    : sig.hasReasoning
    ? badge(t('lab.sigUnsigned'), 'amber', { iconName: 'triangle-alert' })
    : badge(t('lab.sigNone'), '', { iconName: 'lock' });

  const banner = el(
    'div',
    { class: 'verdict', 'data-testid': 'lab-verdict' },
    el('div', { class: `verdict-score ${scoreToneClass(score)}` }, score === null ? '--' : `${fmtInt(score)}`),
    el(
      'div',
      { class: 'stack', style: { gap: '6px', flex: '1 1 220px' } },
      el(
        'div',
        { class: 'row' },
        verdictBadge(verdictKey),
        sigBadgeNode,
        mode ? badge(String(mode), 'cyan', { iconName: 'terminal' }) : null,
        wireModel ? badge(shortModel(wireModel), '', { iconName: 'cpu', title: String(wireModel) }) : null,
        mismatch ? badge(t('lab.selfReportMismatch'), 'amber', { iconName: 'triangle-alert' }) : null
      ),
      A.summary ? el('div', { class: 'mono fs-xs t-3 truncate', title: A.summary }, A.summary) : null
    )
  );

  const checks = [];
  if (presetCheck) {
    checks.push(
      buildCheckItem(
        Boolean(presetCheck.passed),
        presetLabel(presetCheck.name || payload.preset),
        String(presetCheck.detail || ''),
        badge(presetCheck.passed ? t('lab.checkPass') : t('lab.checkFail'), presetCheck.passed ? 'accent' : 'coral')
      )
    );
  }
  for (const e of evidence.slice(0, 24)) {
    const pts = numOrNull(e.points ?? e.delta);
    const ptsBadge = pts !== null ? badge(`${pts > 0 ? '+' : ''}${pts}`, pts >= 0 ? 'accent' : 'coral') : null;
    checks.push(
      buildCheckItem(
        e.pass !== false,
        String(e.code || e.label || e.name || ''),
        String(e.detail || e.message || ''),
        ptsBadge
      )
    );
  }
  for (const f of flags.slice(0, 10)) {
    const sev = String(f.severity || f.level || '').toLowerCase();
    checks.push(
      buildCheckItem(
        false,
        String(f.code || ''),
        String(f.detail || f.message || ''),
        badge(sev || 'flag', /crit|err|high/.test(sev) ? 'coral' : 'amber')
      )
    );
  }

  const checkSection = checks.length
    ? el('section', { class: 'kv-section' }, el('h4', null, t('lab.checksTitle')), el('div', { class: 'check-list' }, checks))
    : null;

  const selfReported = Array.isArray(sr.selfReportedModels) && sr.selfReportedModels.length
    ? sr.selfReportedModels.join(', ')
    : (rawRow && rawRow.self_reported_model) || '--';

  const wireEntries = [
    [t('lab.kv.wireModel'), wireModel || '--'],
    [t('lab.kv.selfReport'), selfReported],
    [t('lab.kv.responseId'), P.id || (rawRow && rawRow.response_id) || '--'],
    [t('lab.kv.fingerprint'), P.system_fingerprint || (rawRow && rawRow.system_fingerprint) || '--'],
    [t('lab.kv.serviceTier'), P.service_tier || (rawRow && rawRow.service_tier) || '--'],
    [t('lab.kv.cacheRetention'), P.prompt_cache_retention || (rawRow && rawRow.prompt_cache_retention) || '--'],
  ];

  const tokEntries = [
    [t('lab.kv.input'), fmtInt(tokens.input_tokens ?? (rawRow && rawRow.input_tokens))],
    [t('lab.kv.output'), fmtInt(tokens.output_tokens ?? (rawRow && rawRow.output_tokens))],
    [t('lab.kv.reasoning'), fmtInt(tokens.reasoning_tokens ?? (rawRow && rawRow.reasoning_tokens))],
    [t('lab.kv.cacheRead'), fmtInt(tokens.cache_read_tokens ?? (rawRow && rawRow.cache_read_tokens))],
    [t('lab.kv.cacheWrite'), fmtInt(tokens.cache_write_tokens ?? (rawRow && rawRow.cache_write_tokens))],
    [t('lab.kv.ttl30m'), fmtInt(tokens.cache_write_30m_tokens ?? (rawRow && rawRow.cache_ttl_30m_tokens))],
    [t('lab.kv.ttl12h'), fmtInt(tokens.cache_write_12h_tokens ?? (rawRow && rawRow.cache_ttl_12h_tokens))],
  ];

  const timEntries = [
    ['TTFT', fmtMs(timing.ttftMs ?? (rawRow && rawRow.ttft_ms))],
    ['TTFR', fmtMs(timing.ttfrMs ?? (rawRow && rawRow.ttfr_ms))],
    ['TTFA', fmtMs(timing.ttfaMs ?? (rawRow && rawRow.ttfa_ms))],
    ['TPOT', fmtTpot(timing.tpotMs ?? (rawRow && rawRow.tpot_ms))],
    ['tok/s', fmtSpeed(timing.tokPerSec ?? (rawRow && rawRow.tok_per_sec), 'high')],
    [t('lab.kv.totalMs'), fmtMs(timing.totalMs ?? (rawRow && rawRow.total_ms))],
    [t('lab.kv.chunks'), fmtInt(timing.chunkCount ?? P.frameCount ?? (rawRow && rawRow.chunk_count))],
    [t('lab.kv.jitter'), fmtMs(timing.jitterMs ?? (rawRow && rawRow.jitter_ms))],
  ];

  const telemetryGrid = el(
    'div',
    { class: 'grid' },
    el('section', { class: 'kv-section span-4' }, el('h4', null, t('lab.secWire')), kvList(wireEntries)),
    el('section', { class: 'kv-section span-4' }, el('h4', null, t('lab.secTokens')), kvList(tokEntries)),
    el('section', { class: 'kv-section span-4' }, el('h4', null, t('lab.secTiming')), kvList(timEntries))
  );

  const headerEntries = headersObj && typeof headersObj === 'object'
    ? Object.entries(headersObj).slice(0, 12).map(([k, v]) => [k, String(v)])
    : [];
  const headersSec = headerEntries.length
    ? el('section', { class: 'kv-section' }, el('h4', null, t('lab.secHeaders')), kvList(headerEntries))
    : null;

  const errNotice = payload.error
    ? el('div', { class: 'notice', role: 'alert' }, icon('triangle-alert', { size: 16 }), el('div', null, String(payload.error)))
    : null;

  const excerptSec = rawRow && rawRow.raw_excerpt
    ? el(
        'section',
        { class: 'kv-section' },
        el('h4', null, t('lab.rawExcerpt')),
        el('pre', { class: 'code' }, String(rawRow.raw_excerpt))
      )
    : null;

  return el('div', { class: 'stack' }, banner, errNotice, wireInspector({ ...rawRow, ...payload }), checkSection, telemetryGrid, headersSec, excerptSec);
}

function mount(root, ctx, initialParams = {}) {
  let destroyed = false;
  const modes = ['probe', 'tests', 'duel', 'passive'];
  let activeMode = modes.includes(initialParams.mode) ? initialParams.mode : 'probe';
  let selectedPreset = 'cutoff';
  let probeRunning = false;
  let inspectRunning = false;
  let teeBusy = false;
  let teeState = { running: false, port: 19841, upstreamBaseUrl: '', url: '', stats: null, startedAt: null };
  let historyRows = [];
  let historyLoading = false;
  let historyError = null;
  let historySeq = 0;
  let activeDrawer = null;
  let lastResult = null;
  const profiles = endpointProfiles();
  const guided = profiles.makeEndpointForm(t('lab4.endpoint'), true);
  const live = labLive({ copyText, openCapture: id => openCaptureDrawer({ capture_id: id }, true) });
  const comparisons = createComparisons({
    getEndpoint: guided.read, endpointNode: guided.node, makeEndpointForm: profiles.makeEndpointForm,
    inspectWire: result => showDrawer(t('lab4.openCapture'), wireInspector(result)),
    onSaved: () => loadHistory({ silent: true }),
  });

  /* ---------------- mode switcher */
  const modeSeg = segmented({
    id: 'seg-lab-mode',
    label: t('lab.modeLabel'),
    value: activeMode,
    options: [
      { value: 'probe', label: t('lab.mode.probe'), icon: 'flask-conical' },
      { value: 'tests', label: t('lab4.tests'), icon: 'list' },
      { value: 'duel', label: t('lab4.duel'), icon: 'scale' },
      { value: 'passive', label: t('lab.mode.passive'), icon: 'radio' },
    ],
    onChange: (next) => {
      activeMode = next;
      syncModeVisibility();
    },
  });

  const topRow = el(
    'div',
    { class: 'row' },
    modeSeg,
    el('span', { class: 't-3 fs-xs' }, t('lab.subtitle'))
  );

  /* ---------------- Guided Probe panel */
  const endpointCard = card({ title: t('lab4.endpoint'), body: guided.node, testId: 'lab-endpoint-card' });
  const prompt = el('textarea', { class: 'input', rows: 2, maxLength: 32000, placeholder: t('lab4.promptHint') });
  const presetButtons = new Map();
  const presetGrid = el(
    'div',
    { class: 'preset-grid', role: 'group', 'aria-label': t('lab.presetsLabel'), 'data-testid': 'lab-presets' },
    PRESETS.map((p) => {
      const btn = el(
        'button',
        {
          type: 'button',
          class: 'preset',
          'aria-pressed': p.id === selectedPreset ? 'true' : 'false',
          'data-testid': `lab-preset-${p.id}`,
          onclick: () => {
            selectedPreset = p.id;
            for (const [id, b] of presetButtons.entries()) {
              b.setAttribute('aria-pressed', id === selectedPreset ? 'true' : 'false');
            }
          },
        },
        el('b', null, icon(p.ico, { size: 15 }), el('span', null, t(p.titleKey))),
        el('span', null, t(p.descKey))
      );
      presetButtons.set(p.id, btn);
      return btn;
    })
  );

  let probeSave = true;
  const probeSaveToggle = toggleRow(t('lab.saveCapture'), {
    checked: probeSave,
    onChange: (v) => {
      probeSave = v;
    },
  });
  const probeStatus = el('span', { class: 'fs-xs t-3' });
  const runProbeBtn = button(t('lab.runProbe'), {
    variant: 'primary',
    iconName: 'play',
    onClick: runProbe,
    testId: 'lab-run-probe',
  });

  const probeCard = card({
    title: t('lab.probeTitle'),
    sub: t('lab.probeSub'),
    body: el(
      'div',
      { class: 'stack' },
      el('div', { class: 'field' }, el('span', null, t('lab.presetsLabel')), presetGrid),
      el('label', { class: 'field' }, el('span', null, t('lab4.prompt')), prompt),
      el('div', { class: 'row' }, runProbeBtn, probeSaveToggle, probeStatus), live.preview
    ),
    testId: 'lab-probe-card',
  });

  /* ---------------- Passive Capture panel */
  const rawInput = el('textarea', {
    class: 'input',
    rows: '8',
    placeholder: t('lab.rawPlaceholder'),
    spellcheck: 'false',
    'data-testid': 'lab-raw-sse',
  });

  const filePicker = el('input', {
    type: 'file',
    accept: '.sse,.txt,.log,.json,text/plain,text/event-stream',
    hidden: true,
    'aria-label': t('lab.chooseFile'),
  });

  async function readDroppedFile(file) {
    if (!file) return;
    if (file.size > 4 * 1024 * 1024) {
      toast(t('lab.fileTooLarge'), 'warn');
      return;
    }
    try {
      const text = await file.text();
      rawInput.value = text;
      toast(t('lab.fileLoaded', { name: file.name }), 'ok');
    } catch (err) {
      toast(t('error.generic', { e: err && err.message ? err.message : 'read' }), 'err');
    }
  }

  filePicker.addEventListener('change', () => {
    const file = filePicker.files && filePicker.files[0];
    if (file) readDroppedFile(file);
    filePicker.value = '';
  });

  const chooseFileBtn = button(t('lab.chooseFile'), {
    size: 'sm',
    iconName: 'upload',
    onClick: () => filePicker.click(),
  });

  const dropzone = el(
    'div',
    { class: 'dropzone', 'data-testid': 'lab-dropzone' },
    icon('upload', { size: 20 }),
    el('span', null, t('lab.dropHint')),
    chooseFileBtn,
    filePicker
  );

  dropzone.addEventListener('dragenter', (e) => {
    e.preventDefault();
    dropzone.classList.add('over');
  });
  dropzone.addEventListener('dragover', (e) => {
    e.preventDefault();
    dropzone.classList.add('over');
  });
  dropzone.addEventListener('dragleave', (e) => {
    if (!dropzone.contains(e.relatedTarget)) dropzone.classList.remove('over');
  });
  dropzone.addEventListener('drop', (e) => {
    e.preventDefault();
    dropzone.classList.remove('over');
    const file = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
    if (file) readDroppedFile(file);
  });

  let inspectSave = true;
  const inspectSaveToggle = toggleRow(t('lab.saveCapture'), {
    checked: inspectSave,
    onChange: (v) => {
      inspectSave = v;
    },
  });

  const loadSampleBtn = button(t('lab.loadSample'), {
    size: 'sm',
    iconName: 'file-text',
    onClick: async () => {
      loadSampleBtn.disabled = true;
      try {
        const sample = await loadSampleSse();
        if (destroyed) return;
        rawInput.value = sample;
        toast(t('lab.sampleLoaded'), 'ok');
      } catch (err) {
        toast(t('error.generic', { e: err && err.message ? err.message : 'sample' }), 'err');
      } finally {
        loadSampleBtn.disabled = false;
      }
    },
    testId: 'lab-load-sample',
  });

  const clearRawBtn = button(t('action.clear'), {
    size: 'sm',
    variant: 'ghost',
    iconName: 'x',
    onClick: () => {
      rawInput.value = '';
    },
  });

  const inspectBtn = button(t('lab.inspectRun'), {
    variant: 'primary',
    iconName: 'scan-line',
    onClick: runInspect,
    testId: 'lab-inspect-run',
  });

  const inspectCard = card({
    title: t('lab.passiveTitle'),
    sub: t('lab.passiveSub'),
    actions: el('div', { class: 'row' }, loadSampleBtn, clearRawBtn),
    cls: 'span-7',
    body: el(
      'div',
      { class: 'stack' },
      dropzone,
      el('label', { class: 'field' }, el('span', null, t('lab.rawLabel')), rawInput),
      el('div', { class: 'row' }, inspectBtn, inspectSaveToggle)
    ),
    testId: 'lab-passive-card',
  });

  /* ---------------- Local Tee Proxy card */
  const teeBadgeSlot = el('span');
  const teeUrlText = el('code', { class: 'mono fs-xs truncate' }, '--');
  const teeCopyBtn = iconButton('copy', t('lab.teeCopyUrl'), {
    size: 14,
    onClick: () => copyText(localProxyUrl(teeState.port, teeState.url)),
  });
  const teePortInput = el('input', {
    type: 'number',
    class: 'input',
    min: '1024',
    max: '65535',
    value: '19841',
    'data-testid': 'lab-tee-port',
  });
  const teeUpstreamInput = el('input', {
    type: 'url',
    class: 'input',
    placeholder: 'https://api.example.com/v1',
    'data-testid': 'lab-tee-upstream',
  });
  const teeToggleBtn = button(t('lab.teeStart'), {
    variant: 'primary',
    iconName: 'play',
    onClick: toggleTee,
    testId: 'lab-tee-toggle',
  });
  const teeStatsSlot = el('div');

  const teeCard = card({
    title: t('lab.teeTitle'),
    sub: t('lab.teeSub'),
    headExtra: teeBadgeSlot,
    cls: 'span-5',
    body: el(
      'div',
      { class: 'stack' },
      el('div', { class: 'row' }, teeUrlText, teeCopyBtn),
      el(
        'div',
        { class: 'grid' },
        el('label', { class: 'field span-4' }, el('span', null, t('lab.teePort')), teePortInput),
        el('label', { class: 'field span-8' }, el('span', null, t('lab.teeUpstream')), teeUpstreamInput)
      ),
      el('div', { class: 'row' }, teeToggleBtn),
      el('hr', { class: 'divider' }),
      teeStatsSlot, live.snippets, live.feed
    ),
    testId: 'lab-tee-card',
  });

  const passiveGrid = el('div', { class: 'grid' }, inspectCard, teeCard);

  /* ---------------- Verdict result card */
  const verdictSlot = el('div', { 'data-testid': 'lab-result-slot' });
  const clearVerdictBtn = button(t('action.clear'), {
    size: 'sm',
    variant: 'ghost',
    iconName: 'x',
    onClick: () => {
      lastResult = null;
      renderResult();
    },
  });
  const verdictCard = card({
    title: t('lab.verdictTitle'),
    actions: clearVerdictBtn,
    body: verdictSlot,
    testId: 'lab-verdict-card',
  });
  verdictCard.hidden = true;

  /* ---------------- History card */
  const historySlot = el('div', { 'data-testid': 'lab-history-slot' });
  const historyRefreshBtn = button(t('lab.refreshHistory'), {
    size: 'sm',
    variant: 'ghost',
    iconName: 'refresh-cw',
    onClick: () => loadHistory(),
  });
  const historyCard = card({
    title: t('lab.historyTitle'),
    sub: t('lab.historySub'),
    actions: historyRefreshBtn,
    body: historySlot,
    testId: 'lab-history-card',
  });

  const identity = identityCard(ctx);
  const layout = el('div', { class: 'stack' }, identity.root, topRow, endpointCard, probeCard, comparisons.tests, comparisons.duel, passiveGrid, verdictCard, historyCard);
  root.appendChild(layout);

  /* ---------------- visibility & state renderers */
  function syncModeVisibility() {
    endpointCard.hidden = activeMode !== 'probe' && activeMode !== 'tests';
    probeCard.hidden = activeMode !== 'probe';
    comparisons.tests.hidden = activeMode !== 'tests';
    comparisons.duel.hidden = activeMode !== 'duel';
    verdictCard.hidden = !lastResult || lastResult.mode !== activeMode;
    passiveGrid.hidden = activeMode !== 'passive';
  }

  function renderResult() {
    clear(verdictSlot);
    if (!lastResult) {
      verdictCard.hidden = true;
      return;
    }
    verdictCard.hidden = lastResult.mode !== activeMode;
    if (lastResult.loading) {
      verdictSlot.appendChild(skeletonLines(5));
      return;
    }
    if (lastResult.errorOnly) {
      verdictSlot.appendChild(
        el(
          'div',
          { class: 'notice', role: 'alert' },
          icon('triangle-alert', { size: 16 }),
          el('div', null, lastResult.errorOnly)
        )
      );
      return;
    }
    const view = buildVerdictView(lastResult.payload);
    if (view) verdictSlot.appendChild(view);
  }

  function renderTee() {
    const running = Boolean(teeState.running);
    const urlStr = localProxyUrl(teeState.port, teeState.url);
    teeBadgeSlot.replaceChildren(
      badge(running ? t('lab.teeRunning') : t('lab.teeStopped'), running ? 'accent' : '', {
        iconName: running ? 'radio' : 'power',
      })
    );
    setText(teeUrlText, urlStr);
    if (!teePortInput.matches(':focus')) teePortInput.value = String(teeState.port || 19841);
    if (!teeUpstreamInput.matches(':focus') && teeState.upstreamBaseUrl && !teeUpstreamInput.value) {
      teeUpstreamInput.value = teeState.upstreamBaseUrl;
    }
    teePortInput.disabled = running || teeBusy;
    teeUpstreamInput.disabled = running || teeBusy;
    teeToggleBtn.disabled = teeBusy;
    teeToggleBtn.className = `btn ${running ? 'btn-danger' : 'btn-primary'}`;
    teeToggleBtn.replaceChildren(
      icon(running ? 'power' : 'play', { size: 14 }),
      el('span', null, running ? t('lab.teeStop') : t('lab.teeStart'))
    );

    const st = teeState.stats || {};
    teeStatsSlot.replaceChildren(
      kvList([
        [t('lab.teeReqs'), running ? fmtInt(st.requests || 0) : '--'],
        [t('lab.teeCaps'), running ? fmtInt(st.captures || 0) : '--'],
        [t('lab.teeErrs'), running ? fmtInt(st.errors || 0) : '--'],
        [t('lab.teeStarted'), running && teeState.startedAt ? fmtRelative(teeState.startedAt) : '--'],
      ])
    );
  }

  /* ---------------- actions */
  async function runProbe() {
    if (probeRunning) return;
    const { baseUrl, model, protocol, apiKey } = guided.read();
    if (!baseUrl || !model) {
      toast(t('lab.probeRequired'), 'warn');
      return;
    }
    probeRunning = true;
    runProbeBtn.disabled = true;
    setText(probeStatus, t('lab.probeRunning'));
    lastResult = { mode: 'probe', loading: true };
    renderResult();

    const streamId = live.begin();
    try {
      const res = await post(
        '/api/forensics/probe',
        {
          preset: prompt.value.trim() ? undefined : selectedPreset,
          prompt: prompt.value.trim() || undefined,
          streamId,
          baseUrl,
          model,
          endpointMode: protocol,
          apiKey: apiKey || undefined,
          save: probeSave,
        },
        { timeoutMs: selectedPreset === 'full_suite' ? 120000 : 60000 }
      );
      if (destroyed) return;
      lastResult = { mode: 'probe', payload: res };
      renderResult();
      setText(probeStatus, t('lab.probeDone'));
      if (probeSave) loadHistory({ silent: true });
    } catch (err) {
      if (destroyed) return;
      const body = err && err.body && typeof err.body === 'object' ? err.body : null;
      if (body && (body.analysis || body.results || body.presetCheck)) {
        lastResult = { mode: 'probe', payload: body };
      } else {
        lastResult = { mode: 'probe', errorOnly: t('error.generic', { e: err && err.message ? err.message : 'probe failed' }) };
      }
      renderResult();
      setText(probeStatus, '');
      toast(t('error.generic', { e: err && err.message ? err.message : 'probe failed' }), 'err');
    } finally {
      live.finish();
      probeRunning = false;
      runProbeBtn.disabled = false;
    }
  }

  async function runInspect() {
    if (inspectRunning) return;
    const rawText = rawInput.value.trim();
    if (!rawText) {
      toast(t('lab.rawRequired'), 'warn');
      return;
    }
    inspectRunning = true;
    inspectBtn.disabled = true;
    lastResult = { mode: 'passive', loading: true };
    renderResult();
    try {
      const res = await post('/api/forensics/inspect', {
        rawText,
        raw: rawText,
        mode: 'auto',
        save: inspectSave,
      });
      if (destroyed) return;
      lastResult = { mode: 'passive', payload: res };
      renderResult();
      if (inspectSave) loadHistory({ silent: true });
    } catch (err) {
      if (destroyed) return;
      lastResult = { mode: 'passive', errorOnly: t('error.generic', { e: err && err.message ? err.message : 'inspect failed' }) };
      renderResult();
      toast(t('error.generic', { e: err && err.message ? err.message : 'inspect failed' }), 'err');
    } finally {
      inspectRunning = false;
      inspectBtn.disabled = false;
    }
  }

  async function loadTeeStatus() {
    try {
      const res = await get('/api/tee/status');
      if (destroyed) return;
      teeState = { ...teeState, ...res };
      renderTee();
    } catch {
      if (!destroyed) renderTee();
    }
  }

  async function toggleTee() {
    if (teeBusy) return;
    teeBusy = true;
    renderTee();
    try {
      if (teeState.running) {
        const res = await post('/api/tee/stop', {});
        if (destroyed) return;
        teeState = { ...teeState, ...res, running: false };
        toast(t('lab.teeStoppedToast'), 'ok');
      } else {
        const port = Number(teePortInput.value) || 19841;
        const upstreamBaseUrl = teeUpstreamInput.value.trim() || undefined;
        const res = await post('/api/tee/start', { port, upstreamBaseUrl });
        if (destroyed) return;
        teeState = { ...teeState, ...res, running: true };
        toast(t('lab.teeStartedToast', { url: localProxyUrl(teeState.port, teeState.url) }), 'ok');
      }
    } catch (err) {
      if (!destroyed) toast(t('error.generic', { e: err && err.message ? err.message : 'tee error' }), 'err');
    } finally {
      teeBusy = false;
      if (!destroyed) { renderTee(); live.refreshSnippets(); }
    }
  }

  /* ---------------- history fetch & inspector */
  async function loadHistory({ silent = false } = {}) {
    const seq = ++historySeq;
    historyError = null;
    if (!silent) {
      historyLoading = true;
      renderHistory();
    }
    try {
      const res = await get('/api/forensics/history', {
        limit: 50,
        privacyMask: state.prefs.privacy ? 1 : 0,
      });
      if (destroyed || seq !== historySeq) return;
      historyRows = Array.isArray(res.captures) ? res.captures : Array.isArray(res.items) ? res.items : [];
      historyLoading = false;
      renderHistory();
    } catch (err) {
      if (destroyed || seq !== historySeq) return;
      historyLoading = false;
      historyError = err && err.message ? err.message : 'failed';
      renderHistory();
    }
  }

  function showDrawer(title, body) {
    activeDrawer?.close();
    const layer = drawer({ title, body, onClose: () => { if (activeDrawer === layer) activeDrawer = null; } });
    activeDrawer = layer;
    return layer;
  }

  async function openCaptureDrawer(row, fetchDetail = false) {
    const id = row.capture_id || row.id;
    const title = t('lab.captureTitle', { model: shortModel(row.wire_model || row.requested_model || id || '--') });
    const render = data => buildVerdictView({ analysis: data.analysis || safeJson(data.analysis_json, null) || data }, data);
    const layer = showDrawer(title, fetchDetail ? skeletonLines(3) : render(row));
    if (!id || (!fetchDetail && (row.timeline || row.analysis?.timeline))) return;
    try {
      const { capture } = await get('/api/forensics/capture/' + encodeURIComponent(id), { privacyMask: state.prefs.privacy ? 1 : 0 });
      if (capture && layer === activeDrawer) layer.body.replaceChildren(render(capture));
    } catch (e) {
      if (fetchDetail && activeDrawer === layer) layer.body.replaceChildren(el('p', { role: 'alert' }, e.message));
    }
  }

  function renderHistory() {
    clear(historySlot);
    if (historyLoading && !historyRows.length) {
      historySlot.appendChild(skeletonLines(5));
      return;
    }
    if (historyError) {
      historySlot.appendChild(
        el(
          'div',
          { class: 'notice', role: 'alert' },
          icon('triangle-alert', { size: 16 }),
          el('div', null, t('error.generic', { e: historyError })),
          button(t('action.retry'), { size: 'sm', iconName: 'refresh-cw', onClick: () => loadHistory() })
        )
      );
      return;
    }
    if (!historyRows.length) {
      historySlot.appendChild(emptyState(t('lab.historyEmpty'), { withArt: true }));
      return;
    }

    const head = [
      { label: t('lab.col.time') },
      { label: t('lab.col.source') },
      { label: t('lab.col.model') },
      { label: t('lab.col.mode') },
      { label: t('lab.col.score'), num: true },
      { label: t('lab.col.verdict') },
      { label: t('lab.col.signature') },
      { label: t('lab.col.ttft'), num: true },
    ];

    const thead = el(
      'thead',
      null,
      el('tr', null, head.map((c) => el('th', { scope: 'col', class: c.num ? 'num' : undefined }, c.label)))
    );

    const tbody = el(
      'tbody',
      null,
      historyRows.map((c) => {
        const score = numOrNull(c.authenticity_score ?? c.score);
        const hasSig = Number(c.has_signature) === 1;
        const modelStr = c.wire_model || c.requested_model || '--';
        const srcText = c.base_url || harnessName(c.source_tool);
        const openRow = () => openCaptureDrawer(c);

        return el(
          'tr',
          {
            class: 'clickable',
            tabIndex: 0,
            onclick: openRow,
            onkeydown: (e) => {
              if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                openRow();
              }
            },
          },
          el('td', { class: 'mono' }, fmtDateTime(c.created_at)),
          el('td', null, el('span', { class: 'cell-trunc pii', title: srcText }, srcText)),
          el('td', { class: 'mono', title: modelStr }, shortModel(modelStr)),
          el('td', { class: 'mono' }, c.endpoint_mode || '--'),
          el('td', { class: `num ${scoreToneClass(score)}` }, score === null ? '--' : fmtInt(score)),
          el('td', null, verdictBadge(c.verdict)),
          el(
            'td',
            null,
            hasSig
              ? badge(t('lab.sigShortYes'), 'accent', { iconName: 'fingerprint' })
              : badge(t('lab.sigShortNo'), '')
          ),
          el('td', { class: 'num' }, fmtMs(c.ttft_ms))
        );
      })
    );

    historySlot.appendChild(
      el('div', { class: 'table-wrap' }, el('table', { class: 'tbl', 'data-testid': 'lab-history-table' }, thead, tbody))
    );
  }

  syncModeVisibility();
  profiles.refresh();
  comparisons.refresh();
  renderTee();
  loadTeeStatus();
  loadHistory();

  return {
    update(keys) {
      if (keys.includes('prefs.privacy')) {
        loadHistory({ silent: true });
        identity.load();
      }
    },
    setParams(nextParams = {}) {
      if (modes.includes(nextParams.mode)) {
        activeMode = nextParams.mode;
        modeSeg.set(activeMode);
        syncModeVisibility();
      }
    },
    onSync() {
      identity.load();
      loadHistory({ silent: true });
      loadTeeStatus();
    },
    onEvent(type, payload) {
      if (type === 'forensic') loadHistory({ silent: true });
      if (type === 'settings' && payload && payload.teeProxy) {
        teeState = { ...teeState, ...payload.teeProxy };
        renderTee();
      }
    },
    destroy() {
      destroyed = true;
      historySeq += 1;
      identity.destroy();
      guided.destroy();
      profiles.destroy();
      comparisons.destroy();
      live.destroy();
      if (activeDrawer) {
        activeDrawer.close();
        activeDrawer = null;
      }
    },
  };
}

export default { id: 'forensics', mount };

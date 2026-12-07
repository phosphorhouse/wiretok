/* Auto-Compact Budgets card (Settings -> Context Windows & Alerts).
 * Manages compact_targets pattern rules, Antigravity PreInvocation hook mode,
 * and native harness config snippet copy / backup-safe apply. */
import { el, clear } from '../dom.js';
import { get, post } from '../api.js';
import { t } from '../store.js';
import { card, segmented, badge, button, iconButton, emptyState, skeletonLines, toggleSwitch } from '../ui.js';
import { toast, confirmDialog } from '../toasts.js';
import { fmtWindow, fmtInt, fmtPct, harnessName, HARNESS_IDS } from '../format.js';

const UNSAFE_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const HOOK_MODES = ['off', 'notify', 'gate', 'auto_inject'];

const PRESETS = [
  { id: 'agy400', labelKey: 'settings.compact.presetAgy400', patch: { 'antigravity:gemini-*': 400000, 'antigravity:claude-*': 400000 } },
  { id: 'global750', labelKey: 'settings.compact.presetGlobal750', patch: { '*': 750000 } },
  { id: 'codex320', labelKey: 'settings.compact.presetCodex320', patch: { 'codex:*': 320000 } },
];

const SNIPPET_ORDER = [
  { id: 'codex', title: 'Codex CLI', file: '~/.codex/config.toml', apply: true, defaultWin: 400000 },
  { id: 'claude-code', title: 'Claude Code', file: '~/.claude/settings.json', apply: true, defaultWin: 200000 },
  { id: 'opencode', title: 'OpenCode', file: '~/.config/opencode/opencode.json', apply: true, defaultWin: 1000000 },
  { id: 'antigravity-sdk', title: 'Antigravity SDK', file: 'CompactionConfig', apply: false, defaultWin: 524288 },
];

function safeMap(raw) {
  const out = Object.create(null);
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return out;
  for (const [k, v] of Object.entries(raw)) {
    if (k === '__proto__' || k === 'constructor' || k === 'prototype' || UNSAFE_KEYS.has(k) || !k.trim()) continue;
    const num = Number(v);
    if (Number.isFinite(num) && num >= 1024) out[k] = Math.round(num);
  }
  return out;
}

async function copyText(text) {
  if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
    await navigator.clipboard.writeText(text);
    return;
  }
  const ta = el('textarea', { value: text, 'aria-hidden': 'true', style: { position: 'fixed', opacity: '0', left: '-9999px' } });
  document.body.appendChild(ta);
  ta.select();
  const ok = document.execCommand('copy');
  ta.remove();
  if (!ok) throw new Error('clipboard unavailable');
}

function buildFallbackSnippet(meta, targets) {
  const target = targets[`${meta.id}:*`] || targets[meta.id] || targets['*'] || (meta.id === 'codex' ? 320000 : meta.id === 'antigravity-sdk' ? 400000 : 400000);
  const win = meta.defaultWin;
  if (meta.id === 'codex') {
    return { harness: meta.id, target_tokens: target, context_window: win, path: meta.file, snippet: `model_auto_compact_token_limit = ${target}`, can_apply: true };
  }
  if (meta.id === 'claude-code') {
    const pct = Math.max(10, Math.min(95, Math.round((target / win) * 100)));
    return { harness: meta.id, target_tokens: target, context_window: win, path: meta.file, snippet: JSON.stringify({ env: { CLAUDE_AUTOCOMPACT_PCT_OVERRIDE: String(pct) } }, null, 2), can_apply: true };
  }
  if (meta.id === 'opencode') {
    const reserved = Math.max(4096, win - target);
    return { harness: meta.id, target_tokens: target, context_window: win, path: meta.file, snippet: JSON.stringify({ compaction: { auto: true, reserved } }, null, 2), can_apply: true };
  }
  return { harness: meta.id, target_tokens: target, context_window: win, path: meta.file, snippet: `CompactionConfig(token_threshold=${target})`, can_apply: false };
}

function normalizeSnippets(payload, targets) {
  const byId = Object.create(null);
  const raw = payload && (payload.snippets || payload.items || payload);
  if (Array.isArray(raw)) {
    for (const item of raw) {
      const id = item && (item.harness || item.id);
      if (id && !UNSAFE_KEYS.has(id)) byId[id] = item;
    }
  } else if (raw && typeof raw === 'object') {
    for (const [k, v] of Object.entries(raw)) {
      if (k === '__proto__' || k === 'constructor' || k === 'prototype' || UNSAFE_KEYS.has(k) || !v || typeof v !== 'object') continue;
      if (typeof v.snippet === 'string' || typeof v.content === 'string' || v.target_tokens) byId[k] = { harness: k, ...v };
    }
  }
  return SNIPPET_ORDER.map((meta) => {
    const item = byId[meta.id] || buildFallbackSnippet(meta, targets);
    const snippetText = typeof item.snippet === 'string' ? item.snippet : typeof item.content === 'string' ? item.content : '';
    return {
      meta,
      displayPath: item.display_path || meta.file,
      path: item.display_path || item.path || item.configPath || item.file || item.config_path || meta.file,
      fullPath: item.config_path || item.path || '',
      exists: Boolean(item.exists),
      rule: item.rule || 'default',
      target: Number(item.target_tokens ?? item.targetTokens ?? item.target ?? 0) || buildFallbackSnippet(meta, targets).target_tokens,
      window: Number(item.context_window ?? item.contextWindow ?? meta.defaultWin) || meta.defaultWin,
      snippet: snippetText || buildFallbackSnippet(meta, targets).snippet,
      canApply: meta.apply && item.apply_supported !== false && item.can_apply !== false && item.applicable !== false && item.copy_only !== true,
      supportedByServer: Boolean(byId[meta.id]),
    };
  });
}

export function createCompactBudgetsCard({ currentSettings, saveSettings, parseWindowTokens, onAfterChange, isDestroyed }) {
  let snippetsPayload = null;
  let snippetsLoading = false;
  let snippetsError = null;
  let snippetsLoaded = false;

  /* ---- Quick preset pills */
  const presetButtons = PRESETS.map((p) =>
    button(t(p.labelKey), {
      size: 'sm',
      iconName: 'zap',
      testId: `preset-compact-${p.id}`,
      onClick: async () => {
        const next = safeMap(currentSettings().compact_targets);
        for (const [k, v] of Object.entries(p.patch)) {
          if (k === '__proto__' || k === 'constructor' || k === 'prototype' || UNSAFE_KEYS.has(k)) continue;
          next[k] = v;
        }
        const ok = await saveSettings({ compact_targets: next }, { message: t('settings.compact.presetApplied', { name: t(p.labelKey) }) });
        if (ok) {
          if (onAfterChange) onAfterChange();
          loadSnippets(true);
        }
      },
    })
  );

  /* ---- Add pattern form */
  const patInput = el('input', {
    id: 'inp-compact-pattern',
    type: 'text',
    class: 'input mono',
    placeholder: 'antigravity:gemini-*',
    maxlength: '120',
    autocomplete: 'off',
    spellcheck: 'false',
  });
  const tokInput = el('input', {
    id: 'inp-compact-tokens',
    type: 'text',
    class: 'input mono',
    placeholder: '400K',
    maxlength: '24',
    inputmode: 'numeric',
    style: { width: '116px' },
  });

  async function addTarget() {
    const key = patInput.value.trim();
    if (!key || UNSAFE_KEYS.has(key) || key.length > 120) {
      toast(t('settings.compact.invalidPattern'), 'warn');
      patInput.focus();
      return;
    }
    const tokens = parseWindowTokens(tokInput.value);
    if (!tokens) {
      toast(t('settings.ctx.invalidSize'), 'warn');
      tokInput.focus();
      return;
    }
    const next = safeMap(currentSettings().compact_targets);
    next[key] = tokens;
    addBtn.disabled = true;
    const ok = await saveSettings({ compact_targets: next }, { message: t('settings.compact.ruleSaved', { k: key }) });
    if (!isDestroyed()) {
      addBtn.disabled = false;
      if (ok) {
        patInput.value = '';
        tokInput.value = '';
        if (onAfterChange) onAfterChange();
        loadSnippets(true);
      }
    }
  }

  const addBtn = button(t('settings.ctx.add'), { variant: 'primary', iconName: 'plus', onClick: addTarget, testId: 'btn-compact-add' });
  const onEnter = (e) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      addTarget();
    }
  };
  patInput.addEventListener('keydown', onEnter);
  tokInput.addEventListener('keydown', onEnter);

  const tableSlot = el('div', { class: 'mt-14' });

  function renderTable() {
    clear(tableSlot);
    const targets = safeMap(currentSettings().compact_targets);
    const entries = Object.entries(targets).sort(([a], [b]) => (a === '*' ? 1 : b === '*' ? -1 : a.localeCompare(b)));
    if (!entries.length) {
      tableSlot.appendChild(emptyState(t('settings.compact.empty')));
      return;
    }
    const tbody = el('tbody');
    for (const [key, val] of entries) {
      const editIn = el('input', {
        type: 'text',
        class: 'input mono',
        value: fmtWindow(val),
        'aria-label': `${t('settings.compact.colBudget')}: ${key}`,
      });
      const saveRow = async () => {
        const parsed = parseWindowTokens(editIn.value);
        if (!parsed) {
          toast(t('settings.ctx.invalidSize'), 'warn');
          editIn.focus();
          return;
        }
        const next = safeMap(currentSettings().compact_targets);
        next[key] = parsed;
        const ok = await saveSettings({ compact_targets: next }, { message: t('settings.compact.ruleSaved', { k: key }) });
        if (ok) {
          if (onAfterChange) onAfterChange();
          loadSnippets(true);
        }
      };
      editIn.addEventListener('keydown', (e) => {
        if (e.key === 'Enter') {
          e.preventDefault();
          saveRow();
        }
      });
      const saveBtn = iconButton('check', t('settings.ctx.saveAria', { k: key }), { size: 14, onClick: saveRow });
      const delBtn = iconButton('trash-2', t('settings.ctx.removeAria', { k: key }), {
        size: 14,
        onClick: async () => {
          const next = safeMap(currentSettings().compact_targets);
          delete next[key];
          const ok = await saveSettings({ compact_targets: next }, { message: t('settings.compact.ruleRemoved', { k: key }) });
          if (ok) {
            if (onAfterChange) onAfterChange();
            loadSnippets(true);
          }
        },
      });
      tbody.appendChild(
        el(
          'tr',
          null,
          el('td', { class: 'mono' }, key),
          el('td', { class: 'mono' }, editIn),
          el('td', { class: 'num' }, fmtInt(val)),
          el('td', { class: 'num' }, el('span', { class: 'row', style: { justifyContent: 'flex-end' } }, saveBtn, delBtn))
        )
      );
    }
    tableSlot.appendChild(
      el(
        'div',
        { class: 'table-wrap', tabindex: '0' },
        el(
          'table',
          { class: 'tbl override-tbl' },
          el(
            'thead',
            null,
            el(
              'tr',
              null,
              el('th', null, t('settings.compact.colPattern')),
              el('th', null, t('settings.compact.colBudget')),
              el('th', { class: 'num' }, t('settings.ctx.colTokens')),
              el('th', { class: 'num' }, t('settings.ctx.colActions'))
            )
          ),
          tbody
        )
      )
    );
  }

  /* ---- Antigravity Plugin Hook Mode */
  function readHook() {
    const raw = currentSettings().agy_compact_hook;
    const mode = raw && HOOK_MODES.includes(raw.mode) ? raw.mode : 'off';
    const cd = Number(raw?.cooldown_minutes);
    const skip = raw && raw.skip_subagents !== undefined ? Boolean(raw.skip_subagents) : true;
    return { mode, cooldown_minutes: Number.isFinite(cd) && cd >= 1 ? Math.min(1440, Math.round(cd)) : 10, skip_subagents: skip };
  }

  const skipSubSw = toggleSwitch({
    id: 'sw-hook-skip-sub',
    checked: true,
    label: t('settings.compact.skipSubLabel'),
    onChange: async (next) => {
      skipSubSw.disabled = true;
      await saveSettings({ agy_compact_hook: { ...readHook(), skip_subagents: next } }, { message: t('settings.compact.hookSaved') });
      if (!isDestroyed()) skipSubSw.disabled = false;
    },
  });

  const hookSeg = segmented({
    id: 'seg-agy-hook',
    label: t('settings.compact.hookLabel'),
    value: 'off',
    options: [
      { value: 'off', label: t('settings.compact.hook.off') },
      { value: 'notify', label: t('settings.compact.hook.notify') },
      { value: 'gate', label: t('settings.compact.hook.gate') },
      { value: 'auto_inject', label: t('settings.compact.hook.autoInject') },
    ],
    onChange: async (mode) => {
      const hook = { ...readHook(), mode };
      await saveSettings({ agy_compact_hook: hook }, { message: t('settings.compact.hookSaved') });
    },
  });
  hookSeg.classList.add('seg-wrap');

  const cooldownIn = el('input', {
    id: 'inp-hook-cooldown',
    type: 'number',
    class: 'input mono',
    min: '1',
    max: '1440',
    step: '1',
    value: '10',
    style: { width: '88px' },
  });
  const saveCooldown = async () => {
    const parsed = Math.min(1440, Math.max(1, Math.round(Number(cooldownIn.value) || 10)));
    cooldownIn.value = String(parsed);
    const hook = { ...readHook(), cooldown_minutes: parsed };
    await saveSettings({ agy_compact_hook: hook }, { message: t('settings.compact.hookSaved') });
  };
  cooldownIn.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      saveCooldown();
    }
  });

  /* ---- Interactive dry-run rule tester (POST /api/settings/compact-preview) */
  const testHarness = el(
    'select',
    { id: 'sel-compact-test-src', class: 'select', 'aria-label': t('settings.compact.testHarness') },
    HARNESS_IDS.map((id) => el('option', { value: id }, harnessName(id)))
  );
  const testModel = el('input', {
    id: 'inp-compact-test-model',
    type: 'text',
    class: 'input mono',
    placeholder: 'model-id',
    autocomplete: 'off',
    spellcheck: 'false',
    style: { width: '160px' },
  });
  const testTokens = el('input', {
    id: 'inp-compact-test-tok',
    type: 'text',
    class: 'input mono',
    value: '420K',
    placeholder: '420K',
    inputmode: 'numeric',
    style: { width: '96px' },
  });
  const testSub = el('input', { id: 'chk-compact-test-sub', type: 'checkbox' });
  const testOut = el('div', { class: 'preview-result', hidden: true, role: 'status', 'aria-live': 'polite', 'data-testid': 'compact-preview-result' });

  function draftTargets() {
    const map = safeMap(currentSettings().compact_targets);
    const dk = patInput.value.trim();
    const dv = parseWindowTokens(tokInput.value);
    if (dk && dv && dk !== '__proto__' && dk !== 'constructor' && dk !== 'prototype' && !UNSAFE_KEYS.has(dk)) {
      map[dk] = dv;
    }
    return map;
  }

  async function runPreview() {
    const tokens = parseWindowTokens(testTokens.value);
    if (!tokens) {
      toast(t('settings.ctx.invalidSize'), 'warn');
      testTokens.focus();
      return;
    }
    testBtn.disabled = true;
    try {
      const res = await post('/api/settings/compact-preview', {
        source_tool: testHarness.value,
        model_id: testModel.value.trim() || '*',
        current_tokens: tokens,
        is_subagent: testSub.checked,
        compact_targets: draftTargets(),
        agy_compact_hook: { ...readHook(), mode: hookSeg.value || readHook().mode },
      });
      if (isDestroyed()) return;
      clear(testOut);
      testOut.hidden = false;
      const triggerTone = res.would_trigger ? (res.action === 'gate' || res.action === 'auto_inject' ? 'coral' : 'amber') : res.over_target ? 'amber' : 'accent';
      const triggerText = res.would_trigger
        ? t('settings.compact.previewTriggers', { a: res.action || res.mode })
        : res.skipped_subagent
          ? t('settings.compact.previewSkippedSub')
          : res.over_target
            ? t('settings.compact.previewOverNoHook')
            : t('settings.compact.previewPass');
      testOut.append(
        badge(triggerText, triggerTone, { iconName: res.would_trigger ? 'triangle-alert' : 'circle-check' }),
        badge(`${t('settings.compact.previewRule')}: ${res.matched_rule || t('settings.compact.previewNone')}`, res.matched_rule ? 'cyan' : ''),
        res.target_tokens ? badge(`${t('settings.compact.colBudget')}: ${fmtWindow(res.target_tokens)}`, '') : null,
        res.pct !== null && res.pct !== undefined ? badge(fmtPct(res.pct, 1), 'mono') : null,
        res.action ? badge(`${t('settings.compact.previewAction')}: ${res.action}`, '') : null,
        res.reason ? el('span', { class: 't-3 fs-xs' }, res.reason) : null
      );
    } catch (err) {
      if (!isDestroyed()) toast(t('error.generic', { e: err.message }), 'err');
    } finally {
      if (!isDestroyed()) testBtn.disabled = false;
    }
  }

  const testBtn = button(t('settings.compact.testBtn'), { size: 'sm', iconName: 'play', onClick: runPreview, testId: 'btn-compact-test' });
  for (const inp of [testModel, testTokens]) {
    inp.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') {
        e.preventDefault();
        runPreview();
      }
    });
  }
  const previewBox = el(
    'div',
    { class: 'preview-box mt-8', 'data-testid': 'compact-preview-box' },
    el('span', { class: 'section-label' }, t('settings.compact.testTitle')),
    el(
      'div',
      { class: 'preview-form' },
      el('label', { class: 'field', for: 'sel-compact-test-src' }, el('span', null, t('settings.compact.testHarness')), testHarness),
      el('label', { class: 'field', for: 'inp-compact-test-model' }, el('span', null, t('settings.compact.testModel')), testModel),
      el('label', { class: 'field', for: 'inp-compact-test-tok' }, el('span', null, t('settings.compact.testTokens')), testTokens),
      el('label', { class: 'check-inline', for: 'chk-compact-test-sub' }, testSub, el('span', null, t('settings.compact.testSubagent'))),
      testBtn
    ),
    testOut
  );

  /* ---- Native Harness Config Sync */
  const snippetsSlot = el('div', { class: 'snippet-list mt-8' });

  function renderSnippets() {
    clear(snippetsSlot);
    if (snippetsLoading && !snippetsPayload) {
      snippetsSlot.appendChild(skeletonLines(3));
      return;
    }
    const targets = safeMap(currentSettings().compact_targets);
    const list = normalizeSnippets(snippetsPayload, targets);
    for (const row of list) {
      const copyBtn = button(t('settings.compact.copySnippet'), {
        size: 'sm',
        iconName: 'copy',
        onClick: async () => {
          try {
            await copyText(row.snippet);
            toast(t('action.copied'), 'ok', { timeout: 2200 });
          } catch (err) {
            toast(t('error.generic', { e: err.message }), 'err');
          }
        },
      });
      const applyBtn = row.canApply
        ? button(t('settings.compact.applyBak'), {
            size: 'sm',
            iconName: 'save',
            disabled: snippetsError === '404' && !row.supportedByServer,
            onClick: async () => {
              const confirmed = await confirmDialog({
                title: t('settings.compact.applyTitle', { name: row.meta.title }),
                message: t('settings.compact.applyMsg', { file: row.path, t: fmtWindow(row.target) }),
                note: t('settings.compact.applyNote'),
                confirmLabel: t('settings.compact.applyBak'),
              });
              if (!confirmed || isDestroyed()) return;
              applyBtn.disabled = true;
              try {
                await post('/api/settings/compact-apply', {
                  harness: row.meta.id,
                  target_tokens: row.target,
                  context_window: row.window,
                  confirm: true,
                });
                toast(t('settings.compact.applyDone', { name: row.meta.title }), 'ok');
              } catch (err) {
                toast(t('error.generic', { e: err.message }), 'err');
              } finally {
                if (!isDestroyed()) applyBtn.disabled = false;
              }
            },
          })
        : badge(t('settings.compact.copyOnly'));

      const srcBadge = row.rule && row.rule !== 'default'
        ? badge(t('settings.compact.srcRule', { r: row.rule }))
        : badge(t('settings.compact.srcDefault'));
      snippetsSlot.appendChild(
        el(
          'div',
          { class: 'snippet-row' },
          el(
            'div',
            { class: 'snippet-head' },
            el('strong', null, row.meta.title),
            el('span', { class: 'mono fs-xs t-3 truncate', title: row.fullPath || row.displayPath }, row.displayPath),
            badge(fmtWindow(row.target), 'cyan'),
            srcBadge,
            row.exists ? badge(t('settings.compact.srcDetected'), 'accent') : null,
            el('span', { class: 'grow' }),
            copyBtn,
            applyBtn
          ),
          el('pre', { class: 'code snippet-code' }, row.snippet)
        )
      );
    }
  }

  async function loadSnippets(force = false) {
    if (snippetsLoading || (snippetsLoaded && !force)) return;
    snippetsLoading = true;
    snippetsError = null;
    renderSnippets();
    try {
      snippetsPayload = await get('/api/settings/compact-snippets');
      snippetsLoaded = true;
    } catch (err) {
      snippetsError = err && err.status === 404 ? '404' : err?.message || 'error';
      snippetsLoaded = true;
    } finally {
      snippetsLoading = false;
      if (!isDestroyed()) renderSnippets();
    }
  }

  const refreshSnipBtn = button(t('settings.compact.refreshSnippets'), {
    size: 'sm',
    variant: 'ghost',
    iconName: 'refresh-cw',
    onClick: () => loadSnippets(true),
  });

  const node = card({
    title: t('settings.compact.title'),
    sub: t('settings.compact.sub'),
    testId: 'settings-compact-card',
    body: [
      el('div', { class: 'row' }, el('span', { class: 'section-label' }, t('settings.compact.presets')), presetButtons),
      el(
        'div',
        { class: 'row mt-14', style: { alignItems: 'flex-end' } },
        el('label', { class: 'field grow', for: 'inp-compact-pattern' }, el('span', null, t('settings.compact.patternLabel')), patInput),
        el('label', { class: 'field', for: 'inp-compact-tokens' }, el('span', null, t('settings.compact.tokensLabel')), tokInput),
        addBtn
      ),
      tableSlot,
      el('hr', { class: 'divider' }),
      el(
        'div',
        { class: 'set-row' },
        el('div', null, el('h4', null, t('settings.compact.hookLabel')), el('p', null, t('settings.compact.hookNote'))),
        hookSeg
      ),
      el(
        'div',
        { class: 'set-row' },
        el('div', null, el('h4', null, el('label', { for: 'inp-hook-cooldown' }, t('settings.compact.cooldownLabel'))), el('p', null, t('settings.compact.cooldownDesc'))),
        el('div', { class: 'row' }, cooldownIn, button(t('action.save'), { size: 'sm', onClick: saveCooldown }))
      ),
      el(
        'div',
        { class: 'set-row' },
        el('div', null, el('h4', null, el('label', { for: 'sw-hook-skip-sub' }, t('settings.compact.skipSubLabel'))), el('p', null, t('settings.compact.skipSubDesc'))),
        skipSubSw
      ),
      previewBox,
      el('hr', { class: 'divider' }),
      el('div', { class: 'row' }, el('div', { class: 'grow' }, el('h4', { class: 'fs-sm' }, t('settings.compact.syncTitle')), el('p', { class: 'fs-xs t-3' }, t('settings.compact.syncSub'))), refreshSnipBtn),
      snippetsSlot,
    ],
  });

  function sync() {
    const hook = readHook();
    hookSeg.set(hook.mode);
    skipSubSw.set(hook.skip_subagents);
    if (document.activeElement !== cooldownIn) cooldownIn.value = String(hook.cooldown_minutes);
    renderTable();
    renderSnippets();
  }

  return {
    node,
    sync,
    activate: () => loadSnippets(false),
  };
}

/**
 * Antigravity collector (Antigravity 2.0 / IDE / CLI) — strictly read-only & incremental.
 *
 * Sources
 *  - <root>/brain/<conv>/.system_generated/logs/transcript.jsonl   (PLANNER_RESPONSE steps carry input/cache_read/output tokens)
 *  - <root>/conversation_summaries.db                              (title, workspace_uris, parent, agent_name, group_id, status, not_fully_idle, killed, nesting_depth) [readOnly]
 *  - <root>/brain/<conv>/.system_generated/swarm/members.json      (swarm worker -> model)
 *  - <DATA_DIR>/hook_events.jsonl                                  (live PreInvocation/PostInvocation stamps: timing, model, workspace)
 *  - ~/.gemini/google_accounts.json                                (opt-in ONLY when useGeminiCliEmail=true; never read by default)
 *
 * Never reads oauth_creds.json. Never writes to any Antigravity file.
 */
import fs from 'node:fs';
import path from 'node:path';
import {
  HOOK_EVENTS_LOG,
  SEED_MODELS,
} from '../contracts.mjs';
import {
  ANTIGRAVITY_DEFAULT_CONTEXT_WINDOW,
  computeSpeedMetrics,
  debugLog,
  emptyResult,
  exists,
  fileUriToPath,
  getCursor,
  getMeta,
  hasTable,
  knownModelSet,
  makeDedupSig,
  mergeIntervalsMs,
  num,
  openReadOnly,
  parseJsonSafe,
  readJsonlIncremental,
  resolveLocalPaths,
  resolveModel,
  statSafe,
  stripBom,
  tableColumns,
  toIso,
} from './util.mjs';

const SETTINGS_RE = /`Model Selection` from (.*?) to (.+?)\.\s+(?:No need|If reporting)/s;
const MODEL_NAME_RE = /^[A-Za-z][A-Za-z0-9 .()_\/-]{1,60}$/;

export function parseSettingsChange(content) {
  if (typeof content !== 'string' || !content.includes('USER_SETTINGS_CHANGE')) return null;
  const blocks = content.match(/<USER_SETTINGS_CHANGE>[\s\S]*?<\/USER_SETTINGS_CHANGE>/g);
  if (!blocks) return null;
  let found = null;
  for (const b of blocks) {
    const m = SETTINGS_RE.exec(b);
    if (m && MODEL_NAME_RE.test(m[2].trim())) found = { from: m[1].trim(), to: m[2].trim() };
  }
  return found && found.to && found.to !== 'None' ? found : null;
}

/** ONLY the `active` string is ever extracted from google_accounts.json (opt-in only). */
export function readActiveAccount(file) {
  try {
    const j = parseJsonSafe(fs.readFileSync(file, 'utf8'));
    const a = j && typeof j.active === 'string' ? j.active.trim() : null;
    return a || null;
  } catch (err) {
    debugLog(err, 'readActiveAccount');
    return null;
  }
}

function listConversationDirs(root) {
  const brain = path.join(root, 'brain');
  let names = [];
  try {
    names = fs.readdirSync(brain, { withFileTypes: true }).filter((e) => e.isDirectory()).map((e) => e.name);
  } catch (err) {
    debugLog(err, 'listConversationDirs');
    return [];
  }
  return names.map((id) => ({ id, dir: path.join(brain, id) }));
}

function safeRead(f) {
  try {
    return stripBom(fs.readFileSync(f, 'utf8'));
  } catch (err) {
    debugLog(err, 'safeRead');
    return '';
  }
}

/** conversation_id -> { model, agent, role } from every swarm/members.json under brain/. */
export function loadSwarmMembers(root) {
  const map = new Map();
  for (const c of listConversationDirs(root)) {
    const f = path.join(c.dir, '.system_generated', 'swarm', 'members.json');
    if (!exists(f)) continue;
    const j = parseJsonSafe(safeRead(f));
    if (!j?.members) continue;
    for (const [name, m] of Object.entries(j.members)) {
      if (!m?.conversation_id) continue;
      const model = m.applied_model || m.desired_model || m.model || null;
      map.set(m.conversation_id, { model, agent: name, role: m.role || null });
    }
  }
  return map;
}

export function loadSummaries(root) {
  const out = new Map();
  const dbFile = path.join(root, 'conversation_summaries.db');
  const db = openReadOnly(dbFile);
  if (!db) return out;
  try {
    const cols = new Set(tableColumns(db, 'conversation_summaries'));
    const want = [
      'conversation_id',
      'title',
      'workspace_uris',
      'parent_conversation_id',
      'agent_name',
      'group_id',
      'source',
      'step_count',
      'status',
      'not_fully_idle',
      'killed',
      'nesting_depth',
      'last_modified_time',
    ];
    const sel = want.filter((c) => cols.has(c));
    if (sel.length && sel.includes('conversation_id')) {
      const orderClause = cols.has('last_modified_time') ? 'ORDER BY last_modified_time DESC ' : '';
      const rows = db
        .prepare(`SELECT ${sel.join(', ')} FROM conversation_summaries ${orderClause}LIMIT 5000`)
        .all();
      for (const r of rows) {
        let ws = null;
        const arr = parseJsonSafe(r.workspace_uris || '[]');
        if (Array.isArray(arr) && arr.length) ws = fileUriToPath(arr[0]);
        out.set(r.conversation_id, {
          title: r.title || null,
          workspace: ws,
          parent: r.parent_conversation_id || null,
          agent_name: r.agent_name || null,
          group_id: r.group_id || null,
          run_status: r.status !== null && r.status !== undefined ? String(r.status) : '',
          not_fully_idle: r.not_fully_idle ? 1 : 0,
          killed: r.killed ? 1 : 0,
          nesting_depth: num(r.nesting_depth, 0),
          last_modified_time: toIso(r.last_modified_time),
        });
      }
    }
    if (hasTable(db, 'conversation_parents')) {
      for (const r of db.prepare('SELECT conversation_id, parent_id FROM conversation_parents LIMIT 5000').all()) {
        const cur = out.get(r.conversation_id);
        if (cur && !cur.parent) cur.parent = r.parent_id;
        else if (!cur) {
          out.set(r.conversation_id, {
            title: null,
            workspace: null,
            parent: r.parent_id,
            agent_name: null,
            group_id: null,
            run_status: '',
            not_fully_idle: 0,
            killed: 0,
            nesting_depth: 0,
            last_modified_time: null,
          });
        }
      }
    }
  } catch (err) {
    debugLog(err, 'loadSummaries');
  } finally {
    try {
      db.close();
    } catch (err) {
      debugLog(err, 'loadSummaries:close');
    }
  }
  return out;
}

function computeInvocationToolTiming(preTsMs, toolEvents) {
  let firstPreToolMs = null;
  const openById = new Map();
  const openByName = new Map();
  const intervals = [];

  for (const ev of toolEvents) {
    if (!ev.ts) continue;
    if (ev.hookEventName === 'PreToolUse') {
      if (preTsMs && ev.ts > preTsMs && (firstPreToolMs === null || ev.ts < firstPreToolMs)) {
        firstPreToolMs = ev.ts;
      }
      if (ev.toolCallId) {
        openById.set(ev.toolCallId, ev.ts);
      } else {
        const key = ev.toolName || '*';
        const q = openByName.get(key) || [];
        q.push(ev.ts);
        openByName.set(key, q);
      }
    } else if (ev.hookEventName === 'PostToolUse') {
      let startMs = null;
      if (ev.toolCallId && openById.has(ev.toolCallId)) {
        startMs = openById.get(ev.toolCallId);
        openById.delete(ev.toolCallId);
      } else {
        const key = ev.toolName || '*';
        const q = openByName.get(key) || openByName.get('*');
        if (q && q.length) startMs = q.shift();
      }
      if (startMs !== null && ev.ts > startMs && ev.ts - startMs <= 600000) {
        intervals.push([startMs, ev.ts]);
      }
    }
  }

  const merged = mergeIntervalsMs(intervals);
  return {
    firstPreToolMs,
    toolDurationMs: merged > 0 ? Math.round(merged) : null,
  };
}

/**
 * Live stamps: convId -> sorted [{ ts, step, model, account, hookEventName, invocationNum, initialNumSteps, workspace }]
 * with `.invocations` containing paired PreInvocation/PostInvocation + PreToolUse/PostToolUse timing records.
 */
export function loadHookStamps(file = HOOK_EVENTS_LOG) {
  const map = new Map();
  const invMaps = new Map(); // convId -> Map<invocationNum, pairedObj>
  const toolEventsByConv = new Map(); // convId -> [{ ts, hookEventName, invocationNum, toolCallId, toolName }]
  const st = statSafe(file);
  if (!st) return map;
  let text = '';
  try {
    if (st.size > 32 * 1024 * 1024) {
      const fd = fs.openSync(file, 'r');
      try {
        const len = 32 * 1024 * 1024;
        const buf = Buffer.allocUnsafe(len);
        fs.readSync(fd, buf, 0, len, st.size - len);
        text = buf.toString('utf8');
        text = text.slice(text.indexOf('\n') + 1);
      } finally {
        fs.closeSync(fd);
      }
    } else {
      text = stripBom(fs.readFileSync(file, 'utf8'));
    }
  } catch (err) {
    debugLog(err, 'loadHookStamps');
    return map;
  }

  for (const line of text.split('\n')) {
    if (!line.trim()) continue;
    const o = parseJsonSafe(line);
    if (!o || typeof o !== 'object') continue;
    const conv = o.conversationId || o.conversation_id || o.session_id || o.sessionId || o.trajectory_id;
    if (!conv) continue;
    const hookEventName = typeof o.hookEventName === 'string' ? o.hookEventName : '';
    const model = o.modelName || o.model_name || o.model_id || o.model || o.selected_model || null;
    const account = o.activeAccount || o.account || o.account_id || o.email || o.active_account || null;
    const workspace = (Array.isArray(o.workspacePaths) && o.workspacePaths[0]) || o.cwd || null;
    const invocationNum = Number.isFinite(Number(o.invocationNum)) && o.invocationNum !== null ? Number(o.invocationNum) : null;
    const initialNumSteps = Number.isFinite(Number(o.initialNumSteps)) && o.initialNumSteps !== null ? Number(o.initialNumSteps) : null;
    const step = o.stepIdx ?? o.step_index ?? o.stepIndex ?? null;
    if (!model && !account && !hookEventName) continue;
    const ts = Number(o.tsMs) || Date.parse(toIso(o.ts || o.timestamp || o.created_at || o.time) || '') || 0;

    if (hookEventName === 'PreToolUse' || hookEventName === 'PostToolUse') {
      const tArr = toolEventsByConv.get(conv) || [];
      tArr.push({
        ts,
        hookEventName,
        invocationNum,
        toolCallId: typeof o.toolCallId === 'string' && o.toolCallId.trim() ? o.toolCallId.trim() : null,
        toolName: typeof o.toolName === 'string' && o.toolName.trim() ? o.toolName.trim() : null,
      });
      toolEventsByConv.set(conv, tArr);
      continue;
    }

    const arr = map.get(conv) || [];
    arr.push({
      ts,
      step,
      model,
      account,
      hookEventName,
      invocationNum,
      initialNumSteps,
      workspace,
    });
    map.set(conv, arr);

    if ((hookEventName === 'PreInvocation' || hookEventName === 'PostInvocation') && invocationNum !== null) {
      let imap = invMaps.get(conv);
      if (!imap) {
        imap = new Map();
        invMaps.set(conv, imap);
      }
      let pair = imap.get(invocationNum);
      if (!pair) {
        pair = {
          invocationNum,
          preTsMs: null,
          postTsMs: null,
          firstPreToolMs: null,
          toolDurationMs: null,
          initialNumSteps: null,
          step: null,
          model: null,
          account: null,
          workspace: null,
        };
        imap.set(invocationNum, pair);
      }
      if (hookEventName === 'PreInvocation') {
        if (ts && (!pair.preTsMs || ts < pair.preTsMs)) pair.preTsMs = ts;
        if (initialNumSteps !== null) pair.initialNumSteps = initialNumSteps;
      } else if (hookEventName === 'PostInvocation') {
        if (ts && (!pair.postTsMs || ts > pair.postTsMs)) pair.postTsMs = ts;
      }
      if (step !== null && step !== undefined) pair.step = Number(step);
      if (model && !pair.model) pair.model = model;
      if (account && !pair.account) pair.account = account;
      if (workspace && !pair.workspace) pair.workspace = workspace;
    }
  }

  for (const [conv, arr] of map.entries()) {
    arr.sort((a, b) => a.ts - b.ts);
    const imap = invMaps.get(conv);
    const invs = imap
      ? [...imap.values()].sort((a, b) => (a.preTsMs || a.postTsMs || 0) - (b.preTsMs || b.postTsMs || 0))
      : [];
    const tEvents = toolEventsByConv.get(conv);
    if (tEvents?.length && invs.length) {
      tEvents.sort((a, b) => a.ts - b.ts);
      for (let idx = 0; idx < invs.length; idx++) {
        const pair = invs[idx];
        const nextPre = invs[idx + 1]?.preTsMs || null;
        const winEnd = pair.postTsMs ? pair.postTsMs + 50 : nextPre ? nextPre - 1 : pair.preTsMs ? pair.preTsMs + 600000 : null;
        const matched = [];
        for (const te of tEvents) {
          if (te.invocationNum !== null) {
            if (te.invocationNum === pair.invocationNum) matched.push(te);
          } else if (pair.preTsMs && te.ts >= pair.preTsMs - 50 && (winEnd === null || te.ts <= winEnd)) {
            matched.push(te);
          }
        }
        if (matched.length) {
          const tt = computeInvocationToolTiming(pair.preTsMs, matched);
          pair.firstPreToolMs = tt.firstPreToolMs;
          pair.toolDurationMs = tt.toolDurationMs;
        }
      }
    }
    arr.invocations = invs;
  }
  return map;
}

export function pickStamp(stamps, stepIndex, tsMs) {
  if (!stamps?.length) return { exact: null, before: null, paired: null };
  let exact = null;
  let before = null;
  for (const s of stamps) {
    if (s.step !== null && s.step !== undefined && Number(s.step) === Number(stepIndex) && s.ts && Math.abs(s.ts - tsMs) < 120000) {
      exact = s;
    }
    if (s.ts && s.ts <= tsMs + 1500) before = s;
  }

  let paired = null;
  const invs = Array.isArray(stamps.invocations) ? stamps.invocations : [];
  if (invs.length) {
    // 1. Exact step match
    for (const p of invs) {
      const refTs = p.preTsMs || p.postTsMs || 0;
      if (p.step !== null && Number.isFinite(stepIndex) && Number(p.step) === Number(stepIndex) && refTs && Math.abs(refTs - tsMs) < 120000) {
        paired = p;
        break;
      }
    }
    // 2. initialNumSteps + timestamp containment (resolves even when stepIdx is null!)
    if (!paired && Number.isFinite(stepIndex)) {
      for (const p of invs) {
        if (p.initialNumSteps === null) continue;
        if (stepIndex >= p.initialNumSteps && stepIndex <= p.initialNumSteps + 4) {
          const preOk = !p.preTsMs || p.preTsMs <= tsMs + 1500;
          const postOk = !p.postTsMs || tsMs <= p.postTsMs + 1500;
          if (preOk && postOk) {
            paired = p;
            break;
          }
        }
      }
    }
    // 3. Timestamp containment [preTsMs, postTsMs]
    if (!paired && tsMs) {
      let bestSpan = Infinity;
      for (const p of invs) {
        if (p.preTsMs && p.postTsMs && p.preTsMs - 1500 <= tsMs && tsMs <= p.postTsMs + 1500) {
          const span = Math.max(0, p.postTsMs - p.preTsMs);
          if (span < bestSpan) {
            bestSpan = span;
            paired = p;
          }
        }
      }
    }
    // 4. Closest open/in-flight PreInvocation preceding tsMs within 300s (never match an already-closed invocation!)
    if (!paired && tsMs) {
      let bestDelta = Infinity;
      for (const p of invs) {
        if (p.postTsMs && tsMs > p.postTsMs + 1500) continue;
        if (p.preTsMs && p.preTsMs <= tsMs + 1500) {
          const delta = tsMs - p.preTsMs;
          if (delta <= 300000 && delta < bestDelta) {
            bestDelta = delta;
            paired = p;
          }
        }
      }
    }
  }

  return { exact, before, paired };
}

function defaultAccountMeta(tool) {
  if (tool === 'antigravity') return { id: 'antigravity-main', label: 'Antigravity 2.0' };
  if (tool === 'antigravity-ide') return { id: 'antigravity-ide-main', label: 'Antigravity IDE' };
  if (tool === 'antigravity-cli') return { id: 'antigravity-cli-main', label: 'Antigravity CLI' };
  return { id: `${tool}-main`, label: tool };
}

function peekNextStepInfo(lines, startIdx) {
  for (let j = startIdx + 1; j < lines.length; j++) {
    const txt = lines[j]?.text;
    if (!txt || !txt.trim()) continue;
    const nextObj = parseJsonSafe(txt);
    if (!nextObj) continue;
    const iso = toIso(nextObj.created_at);
    const ms = iso ? Date.parse(iso) : NaN;
    return {
      ms: Number.isFinite(ms) ? ms : null,
      type: typeof nextObj.type === 'string' ? nextObj.type : null,
    };
  }
  return null;
}

function calibratedAntigravityWindow(observedPeak, rootMedianPeak) {
  const peak = num(observedPeak) || num(rootMedianPeak);
  if (peak > 560000) {
    return peak <= 1048576 ? 1048576 : Math.ceil(peak / 65536) * 65536;
  }
  if (peak >= 480000 && peak <= 560000) {
    return ANTIGRAVITY_DEFAULT_CONTEXT_WINDOW;
  }
  return ANTIGRAVITY_DEFAULT_CONTEXT_WINDOW;
}

function medianOf(nums) {
  if (!nums.length) return 0;
  const sorted = [...nums].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  return sorted.length % 2 === 1 ? sorted[mid] : Math.round((sorted[mid - 1] + sorted[mid]) / 2);
}

/**
 * @param {import('node:sqlite').DatabaseSync|null} db  wiretok DB (for cursors / milestone / known models); may be null for dry runs
 * @param {{milestoneAt?:string, roots?:string[], antigravityRoots?:Array<{tool:string, dir:string}>, useGeminiCliEmail?:boolean, limitConversations?:number, hookFile?:string, customPaths?:object}} [opts]
 */
export function collectAntigravity(db, opts = {}) {
  const res = emptyResult('antigravity');
  const paths = resolveLocalPaths(opts.customPaths);
  const baseRoots = Array.isArray(opts.antigravityRoots)
    ? opts.antigravityRoots
    : [
        { tool: 'antigravity', dir: paths.antigravityDir },
        { tool: 'antigravity-ide', dir: paths.antigravityIdeDir },
        { tool: 'antigravity-cli', dir: paths.antigravityCliDir },
      ];
  const roots = baseRoots.filter((r) => !opts.roots || opts.roots.includes(r.tool));

  const milestoneIso = opts.milestoneAt || getMeta(db, 'milestone_at') || null;
  const milestoneMs = milestoneIso ? Date.parse(milestoneIso) : null;
  const known = knownModelSet(db);
  const ctxWindow = new Map(SEED_MODELS.map((m) => [m.model_id, m.context_window]));
  try {
    if (db) {
      for (const r of db.prepare('SELECT model_id, context_window FROM models LIMIT 50000').all()) {
        if (r.context_window) ctxWindow.set(r.model_id, r.context_window);
      }
    }
  } catch (err) {
    debugLog(err, 'collectAntigravity:models');
  }

  // Opt-in only: never attribute stale Gemini CLI email to Antigravity 2.0 by default
  const useGeminiCliEmail =
    opts.useGeminiCliEmail === true || process.env.WIRETOK_USE_GEMINI_CLI_EMAIL === '1';
  const activeAccount = useGeminiCliEmail ? readActiveAccount(paths.googleAccountsJson) : null;
  const stampsAll = loadHookStamps(opts.hookFile || HOOK_EVENTS_LOG);

  for (const root of roots) {
    if (!exists(root.dir)) continue;
    const counts = { events: 0, files: 0, filesChanged: 0 };
    const acctDef = defaultAccountMeta(root.tool);
    try {
      const summaries = loadSummaries(root.dir);
      const sessionStateMap = new Map();
      // Emit sessionStates for ALL conversations in summaries so live status flags refresh on every sync
      for (const [convId, s] of summaries.entries()) {
        const entry = {
          session_id: convId,
          source_tool: root.tool,
          run_status: s.run_status || '',
          not_fully_idle: s.not_fully_idle ? 1 : 0,
          killed: s.killed ? 1 : 0,
          nesting_depth: num(s.nesting_depth, 0),
          last_modified_time: s.last_modified_time || null,
          title: s.title || null,
          workspace: s.workspace || null,
          parent_session_id: s.parent || null,
          agent_name: s.agent_name || null,
          group_id: s.group_id || null,
        };
        sessionStateMap.set(convId, entry);
        res.sessionStates.push(entry);
      }

      const members = loadSwarmMembers(root.dir);
      const loadedMembers = members;
      const convs = listConversationDirs(root.dir);
      const finalModel = new Map();
      const observedPeaks = [];
      const startIdx = res.events.length;

      for (const conv of convs) {
        try {
          const file = path.join(conv.dir, '.system_generated', 'logs', 'transcript.jsonl');
          if (!exists(file)) continue;
          counts.files++;
          const ckey = `agy:${root.tool}:${conv.id}`;
          const cur = getCursor(db, ckey);
          const r = readJsonlIncremental(file, cur);
          if (!r) continue;
          const state = r.reset ? {} : { ...(cur.extra || {}) };
          if (state.model) finalModel.set(conv.id, { model_id: state.model, effort: state.effort, raw: state.raw_model });
          if (num(state.observed_compaction_peak) > 0) observedPeaks.push(num(state.observed_compaction_peak));
          if (!r.lines.length && !r.reset) continue;
          counts.filesChanged++;
          const sum = summaries.get(conv.id) || {};
          const member = members.get(conv.id) || null;
          const stamps = stampsAll.get(conv.id) || null;
          const usedPairedInvs = new Set();
          let checkpointTouched = false;

          for (let li = 0; li < r.lines.length; li++) {
            const ln = r.lines[li];
            const t = ln.text;
            if (!t) continue;
            const hasPlanner = t.includes('"PLANNER_RESPONSE"');
            const hasCheckpoint = t.includes('"CHECKPOINT"');
            const hasTrigger =
              t.includes('"USER_INPUT"') ||
              t.includes('"TOOL_RESPONSE"') ||
              t.includes('"GENERIC"') ||
              t.includes('"SYSTEM_MESSAGE"');
            const hasSetting = t.includes('Model Selection');
            if (!hasPlanner && !hasCheckpoint && !hasTrigger && !hasSetting) continue;
            const o = parseJsonSafe(t);
            if (!o) continue;

            if (
              o.type === 'USER_INPUT' ||
              o.type === 'TOOL_RESPONSE' ||
              o.type === 'GENERIC' ||
              o.type === 'SYSTEM_MESSAGE' ||
              o.type === 'CHECKPOINT'
            ) {
              const trigIso = toIso(o.created_at);
              const trigMs = trigIso ? Date.parse(trigIso) : 0;
              if (trigMs && (!state.lastTriggerMs || trigMs >= state.lastTriggerMs)) {
                state.lastTriggerMs = trigMs;
              }
              if (o.type === 'USER_INPUT') {
                state.lastUserChars = typeof o.content === 'string' ? o.content.length : 0;
              }
            }

            if (hasSetting && o.type === 'USER_INPUT' && typeof o.content === 'string') {
              const ch = parseSettingsChange(o.content);
              if (ch) {
                const rm = resolveModel(ch.to, known);
                state.model = rm.model_id;
                state.effort = rm.effort;
                state.raw_model = ch.to;
              }
            }
            if (hasSetting && state.model) finalModel.set(conv.id, { model_id: state.model, effort: state.effort, raw: state.raw_model });

            if (o.type === 'CHECKPOINT') {
              checkpointTouched = true;
              const cpPeak = num(o.input_tokens) + num(o.cache_read_tokens);
              const cpSummary = num(o.output_tokens);
              const cpIso = toIso(o.created_at);
              state.compaction_count = num(state.compaction_count) + 1;
              if (cpIso) state.last_compaction_at = cpIso;
              if (Number.isFinite(o.step_index)) {
                state.last_compaction_step = o.step_index;
                state.lastCheckpointStep = o.step_index;
              }
              state.last_compaction_summary_tokens = cpSummary;
              if (cpPeak > 0) {
                state.observed_compaction_peak = Math.max(num(state.observed_compaction_peak), cpPeak);
                observedPeaks.push(cpPeak);
              }
              state.compacted_since_last_response = 1;
              state.awaitingPostCompactionTurn = true;
              continue;
            }

            if (o.type !== 'PLANNER_RESPONSE') continue;

            // Step indices can restart inside one transcript (context checkpoints / resumed trajectories). Keep the first
            // generation's key exactly `agy:<conv>:<step>`; later generations get a deterministic `~gN` suffix so no request is dropped.
            if (Number.isFinite(o.step_index)) {
              if (state.lastStep !== undefined && o.step_index <= state.lastStep) state.gen = (state.gen || 0) + 1;
              state.lastStep = o.step_index;
              state.lastPlannerStep = o.step_index;
            }
            const inTok = num(o.input_tokens);
            const outTok = num(o.output_tokens);
            const cacheRead = num(o.cache_read_tokens);
            if (inTok + outTok + cacheRead <= 0) continue;
            const totalCtx = inTok + cacheRead;
            const createdIso = toIso(o.created_at);
            const tsMs = createdIso ? Date.parse(createdIso) : 0;
            const toolCallsCount = Array.isArray(o.tool_calls) ? o.tool_calls.length : 0;

            // Derive steady baseline instructions_tokens on first turn or first post-compaction turn
            if (state.instructions_tokens === undefined || state.awaitingPostCompactionTurn) {
              const prevSummary = state.awaitingPostCompactionTurn ? num(state.last_compaction_summary_tokens) : 0;
              const estUserTokens = Math.round(num(state.lastUserChars) / 4);
              const derived = Math.max(0, Math.min(totalCtx, totalCtx - prevSummary - estUserTokens));
              state.instructions_tokens = derived;
              state.awaitingPostCompactionTurn = false;
            }
            const instructions_tokens = Math.max(0, Math.min(totalCtx, num(state.instructions_tokens)));
            state.lastUserChars = 0;
            state.compacted_since_last_response = 0;
            state.latest_context_tokens = totalCtx;

            // Model precedence: transcript o.model > exact hook stamp > paired hook invocation > settings change > latest hook stamp > swarm member > unknown
            const { exact, before, paired } = pickStamp(stamps, o.step_index, tsMs);
            let model_id = null;
            let effort = null;
            let raw_model = null;
            let modelSource = null;
            const directModel = typeof o.model === 'string' && o.model.trim() ? o.model.trim() : null;
            if (directModel) {
              const rm = resolveModel(directModel, known);
              ({ model_id, effort } = rm);
              raw_model = directModel;
              modelSource = 'transcript_model';
              state.model = model_id;
              state.effort = effort;
              state.raw_model = raw_model;
              finalModel.set(conv.id, { model_id, effort, raw: raw_model });
            } else if (exact?.model) {
              const rm = resolveModel(exact.model, known);
              ({ model_id, effort } = rm);
              raw_model = exact.model;
              modelSource = 'hook_exact';
            } else if (paired?.model) {
              const rm = resolveModel(paired.model, known);
              ({ model_id, effort } = rm);
              raw_model = paired.model;
              modelSource = 'hook_paired';
            } else if (state.model) {
              model_id = state.model;
              effort = state.effort;
              raw_model = state.raw_model;
              modelSource = 'settings_change';
            } else if (before?.model) {
              const rm = resolveModel(before.model, known);
              ({ model_id, effort } = rm);
              raw_model = before.model;
              modelSource = 'hook_stamp';
            } else if (member?.model) {
              const rm = resolveModel(member.model, known);
              ({ model_id, effort } = rm);
              raw_model = member.model;
              modelSource = 'swarm_member';
            } else {
              model_id = 'unknown';
              modelSource = 'none';
            }

            // Latency timing: hook_pre_to_tool > hook_pre_post > hook_pre_next_step > hook_pre_step > step_delta_1s (never fabricate ttft_ms)
            // Each paired PreInvocation..PostInvocation owns timing for at most one PLANNER_RESPONSE step
            const invTimingKey = paired ? `${paired.invocationNum}:${paired.preTsMs || 0}` : null;
            const timingPaired = paired && invTimingKey && !usedPairedInvs.has(invTimingKey) ? paired : null;
            if (timingPaired) usedPairedInvs.add(invTimingKey);

            let latency_ms = null;
            let latencySource = null;
            let nextStep = null;
            let completedAt = null;
            const tool_duration_ms = timingPaired?.toolDurationMs > 0 ? timingPaired.toolDurationMs : null;

            if (timingPaired?.preTsMs) {
              if (timingPaired.firstPreToolMs && timingPaired.firstPreToolMs > timingPaired.preTsMs) {
                const dt = timingPaired.firstPreToolMs - timingPaired.preTsMs;
                if (dt >= 1 && dt <= 600000) {
                  latency_ms = Math.round(dt);
                  latencySource = 'hook_pre_to_tool';
                  completedAt = new Date(timingPaired.firstPreToolMs).toISOString();
                }
              } else if (toolCallsCount === 0 && timingPaired.postTsMs && timingPaired.postTsMs > timingPaired.preTsMs) {
                const dt = timingPaired.postTsMs - timingPaired.preTsMs;
                if (dt >= 1 && dt <= 600000) {
                  latency_ms = Math.round(dt);
                  latencySource = 'hook_pre_post';
                  completedAt = new Date(timingPaired.postTsMs).toISOString();
                }
              } else if (toolCallsCount > 0) {
                nextStep = peekNextStepInfo(r.lines, li);
                if (
                  nextStep?.ms &&
                  (nextStep.type === 'GENERIC' || nextStep.type === 'TOOL_RESPONSE') &&
                  nextStep.ms > timingPaired.preTsMs
                ) {
                  const dt = nextStep.ms - timingPaired.preTsMs;
                  if (dt >= 1 && dt <= 600000) {
                    latency_ms = Math.round(dt);
                    latencySource = 'hook_pre_next_step';
                    completedAt = new Date(timingPaired.preTsMs + latency_ms).toISOString();
                  }
                } else if (tsMs && tsMs > timingPaired.preTsMs) {
                  const dt = tsMs - timingPaired.preTsMs;
                  if (dt >= 1 && dt <= 600000) {
                    latency_ms = Math.round(dt);
                    latencySource = 'hook_pre_step';
                  }
                }
              } else if (tsMs && tsMs > timingPaired.preTsMs) {
                const dt = tsMs - timingPaired.preTsMs;
                if (dt >= 1 && dt <= 600000) {
                  latency_ms = Math.round(dt);
                  latencySource = 'hook_pre_step';
                }
              }
            }
            if (latency_ms === null && toolCallsCount > 0 && tsMs) {
              if (nextStep === null) nextStep = peekNextStepInfo(r.lines, li);
              if (
                nextStep?.ms &&
                (nextStep.type === 'GENERIC' || nextStep.type === 'TOOL_RESPONSE') &&
                nextStep.ms > tsMs
              ) {
                const delta = nextStep.ms - tsMs;
                if (delta >= 1000 && delta <= 300000) {
                  latency_ms = Math.round(delta);
                  latencySource = 'step_delta_1s';
                  completedAt = new Date(nextStep.ms).toISOString();
                }
              }
            }
            if (latency_ms === null && state.lastTriggerMs && tsMs > state.lastTriggerMs) {
              const delta = tsMs - state.lastTriggerMs;
              if (delta >= 1000 && delta <= 300000) {
                latency_ms = Math.round(delta);
                latencySource = 'step_delta_1s';
              }
            }
            state.lastTriggerMs = null;

            const speed = computeSpeedMetrics(outTok, latency_ms ?? 0, {
              minMs: 250,
              minTokens: 8,
              maxTps: 800,
              measured: latencySource === 'hook_pre_to_tool',
            });

            // Account identity: Antigravity 2.0 defaults to antigravity-main / '' / 'Antigravity 2.0'
            let account_id = acctDef.id;
            let account_email = '';
            let account_label = acctDef.label;
            if (useGeminiCliEmail) {
              const stampAcct =
                exact?.account ||
                paired?.account ||
                (before?.account && tsMs - before.ts < 6 * 3600 * 1000 ? before.account : null);
              const optAcct = stampAcct || activeAccount || null;
              if (optAcct) {
                account_id = optAcct;
                account_email = optAcct.includes('@') ? optAcct : '';
                account_label = optAcct;
              }
            }

            const era = milestoneMs === null || tsMs >= milestoneMs ? 'live' : 'pre_milestone';
            const workspace = sum.workspace || paired?.workspace || exact?.workspace || before?.workspace || null;
            const effWindow = calibratedAntigravityWindow(state.observed_compaction_peak, 0);
            res.events.push({
              dedup_key: `agy:${conv.id}:${o.step_index}${state.gen ? `~g${state.gen}` : ''}`,
              dedup_sig: makeDedupSig(root.tool, createdIso, model_id, inTok, outTok, cacheRead),
              source_tool: root.tool,
              created_at: createdIso,
              completed_at: completedAt,
              session_id: conv.id,
              step_index: o.step_index,
              account_id,
              account_email,
              account_label,
              model_id,
              raw_model,
              provider: model_id.startsWith('claude') ? 'anthropic' : model_id.startsWith('gpt') ? 'openai' : 'google',
              endpoint_mode: 'gemini',
              endpoint: null,
              input_tokens: inTok,
              output_tokens: outTok,
              cache_read_tokens: cacheRead,
              cache_write_tokens: 0,
              reasoning_tokens: 0,
              instructions_tokens,
              context_tokens: totalCtx,
              context_window: effWindow,
              ttft_ms: null,
              tpot_ms: speed.tpot_ms,
              tok_per_sec: speed.tok_per_sec,
              speed_confidence: speed.speed_confidence,
              latency_ms,
              tool_duration_ms,
              is_probe: 0,
              status: o.error ? 'error' : 'ok',
              era,
              workspace,
              title: sum.title || null,
              parent_session_id: sum.parent || null,
              agent_name: sum.agent_name || member?.agent || null,
              group_id: sum.group_id || null,
              effort: effort || null,
              run_status: sum.run_status || '',
              not_fully_idle: sum.not_fully_idle ? 1 : 0,
              killed: sum.killed ? 1 : 0,
              nesting_depth: num(sum.nesting_depth, 0),
              compaction_count: num(state.compaction_count, 0),
              last_compaction_at: state.last_compaction_at || null,
              last_compaction_step: state.last_compaction_step ?? null,
              last_compaction_summary_tokens: num(state.last_compaction_summary_tokens, 0),
              compacted_since_last_response: 0,
              observed_compaction_peak: num(state.observed_compaction_peak, 0),
              meta_json: JSON.stringify({
                model_source: modelSource,
                latency_source: latencySource || undefined,
                speed_confidence: speed.speed_confidence,
                tool_duration_ms: tool_duration_ms ?? undefined,
                tool_calls: toolCallsCount,
                swarm_role: member?.role || undefined,
                run_status: sum.run_status || undefined,
                not_fully_idle: sum.not_fully_idle ? 1 : undefined,
                killed: sum.killed ? 1 : undefined,
                nesting_depth: sum.nesting_depth || undefined,
                nominal_context_window: ctxWindow.get(model_id) ?? undefined,
              }),
            });
            counts.events++;
          }

          // Always reflect latest compaction & instructions state into sessionStates (even if CHECKPOINT was last line)
          if (checkpointTouched || state.compaction_count || state.instructions_tokens !== undefined) {
            const compactedNow =
              state.compacted_since_last_response === 1 ||
              (Number.isFinite(state.lastCheckpointStep) &&
                Number.isFinite(state.lastPlannerStep) &&
                state.lastCheckpointStep > state.lastPlannerStep)
                ? 1
                : 0;
            const existingState = sessionStateMap.get(conv.id);
            const patch = {
              session_id: conv.id,
              source_tool: root.tool,
              instructions_tokens: num(state.instructions_tokens, 0),
              compaction_count: num(state.compaction_count, 0),
              last_compaction_at: state.last_compaction_at || null,
              last_compaction_step: state.last_compaction_step ?? null,
              last_compaction_summary_tokens: num(state.last_compaction_summary_tokens, 0),
              compacted_since_last_response: compactedNow,
              observed_compaction_peak: num(state.observed_compaction_peak, 0),
              effort: state.effort || undefined,
              primary_model_id: state.model || undefined,
            };
            if (compactedNow) {
              patch.latest_context_tokens =
                num(state.instructions_tokens, 0) + num(state.last_compaction_summary_tokens, 0);
            } else if (num(state.latest_context_tokens) > 0) {
              patch.latest_context_tokens = num(state.latest_context_tokens);
            }
            if (existingState) {
              Object.assign(existingState, patch);
            } else {
              const full = {
                run_status: sum.run_status || '',
                not_fully_idle: sum.not_fully_idle ? 1 : 0,
                killed: sum.killed ? 1 : 0,
                nesting_depth: num(sum.nesting_depth, 0),
                ...patch,
              };
              sessionStateMap.set(conv.id, full);
              res.sessionStates.push(full);
            }
          }

          res.cursorUpdates.push({
            key: ckey,
            byte_offset: r.newOffset,
            line_no: r.newLineNo,
            mtime_ms: Math.round(r.mtimeMs),
            size: r.size,
            extra: state,
          });
        } catch (e) {
          res.errors.push(`antigravity[${root.tool}/${conv.id}]: ${e.message}`);
        }
      }

      // Apply root-level calibrated context window across events when observed checkpoint peaks exist
      const rootMedianPeak = medianOf(observedPeaks);
      if (rootMedianPeak > 0) {
        const rootWin = calibratedAntigravityWindow(0, rootMedianPeak);
        for (let i = startIdx; i < res.events.length; i++) {
          const ev = res.events[i];
          if (!ev.observed_compaction_peak) {
            ev.context_window = rootWin;
          }
        }
      }

      // Children without their own model record (sub-agents, 'inherit') take the nearest ancestor's model.
      for (let i = startIdx; i < res.events.length; i++) {
        const ev = res.events[i];
        if (ev.model_id !== 'unknown') continue;
        let pid = ev.parent_session_id;
        for (let depth = 0; pid && depth < 8; depth++) {
          let m = finalModel.get(pid);
          if (!m) {
            const pc = getCursor(db, `agy:${root.tool}:${pid}`);
            if (pc.extra?.model) m = { model_id: pc.extra.model, effort: pc.extra.effort, raw: pc.extra.raw_model };
          }
          if (!m) {
            const pm = loadedMembers.get(pid);
            if (pm?.model) {
              const rm = resolveModel(pm.model, known);
              m = { model_id: rm.model_id, effort: rm.effort, raw: pm.model };
            }
          }
          if (m) {
            ev.model_id = m.model_id;
            ev.effort = m.effort || null;
            ev.raw_model = m.raw || null;
            ev.context_window = calibratedAntigravityWindow(ev.observed_compaction_peak, rootMedianPeak);
            ev.provider = m.model_id.startsWith('claude') ? 'anthropic' : m.model_id.startsWith('gpt') ? 'openai' : 'google';
            ev.meta_json = ev.meta_json.replace('"model_source":"none"', '"model_source":"inherited_parent"');
            break;
          }
          pid = summaries.get(pid)?.parent || null;
        }
      }
    } catch (e) {
      res.errors.push(`antigravity[${root.tool}]: ${e.message}`);
    }
    res.counts[root.tool] = counts.events;
    res.notes.push(`${root.tool}: ${counts.files} transcripts, ${counts.filesChanged} changed, ${counts.events} new step events`);
  }
  return res;
}

/**
 * Read-only scan returning per-dedup_key timing & instructions updates for safe UPDATE-only backfill.
 * Never mutates cursors, transcripts, or DB state.
 */
export function scanAntigravityTimingBackfill(opts = {}) {
  const scanned = collectAntigravity(null, { ...opts, dryRun: true });
  const updates = [];
  for (const ev of scanned.events) {
    if (!ev?.dedup_key) continue;
    if (
      ev.latency_ms === null &&
      ev.tok_per_sec === null &&
      ev.tpot_ms === null &&
      ev.tool_duration_ms === null &&
      !(ev.instructions_tokens > 0)
    ) {
      continue;
    }
    updates.push({
      dedup_key: ev.dedup_key,
      latency_ms: ev.latency_ms ?? null,
      tok_per_sec: ev.tok_per_sec ?? null,
      tpot_ms: ev.tpot_ms ?? null,
      speed_confidence: ev.speed_confidence || 'unavailable',
      tool_duration_ms: ev.tool_duration_ms ?? null,
      instructions_tokens: ev.instructions_tokens ?? null,
      completed_at: ev.completed_at ?? null,
    });
  }
  return {
    updates,
    events: scanned.events,
    counts: scanned.counts,
    notes: scanned.notes,
    errors: scanned.errors,
  };
}

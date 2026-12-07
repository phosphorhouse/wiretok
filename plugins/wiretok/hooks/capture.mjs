import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const homeDir = process.env.USERPROFILE || process.env.HOME || os.homedir();
const defaultDataDir = process.env.WIRETOK_DATA_DIR
  ? path.resolve(process.env.WIRETOK_DATA_DIR)
  : path.join(homeDir, '.wiretok');
const hookEventsLog = path.join(defaultDataDir, 'hook_events.jsonl');
const compactPolicyPath = path.join(defaultDataDir, 'compact-policy.json');
const compactStatePath = path.join(defaultDataDir, 'compact-state.json');
const googleAccountsJson = path.join(homeDir, '.gemini', 'google_accounts.json');

const MAX_STDIN_BYTES = 256 * 1024;
const VALID_MODES = new Set(['notify', 'gate', 'auto_inject']);
const TAIL_STEPS = [65536, 262144, 1048576];
const STATE_TTL_MS = 7 * 24 * 60 * 60 * 1000;

function debugHook(err) {
  if (process.env.WIRETOK_DEBUG === '1') {
    const msg = err instanceof Error ? err.message : String(err || 'unknown error');
    process.stderr.write(`[wiretok:hook] ${msg}\n`);
  }
}

function isSafeKey(k) {
  return typeof k === 'string' && k.length > 0 && k !== '__proto__' && k !== 'constructor' && k !== 'prototype';
}

function parseJsonSafe(raw) {
  try {
    return JSON.parse(raw.replace(/^\uFEFF/, ''));
  } catch {
    // Syntax errors can quote input that is not safe to log.
    return null;
  }
}

function readStdin() {
  return new Promise((resolve) => {
    if (process.stdin.isTTY) return resolve('');
    const buffer = Buffer.allocUnsafe(MAX_STDIN_BYTES);
    let length = 0;
    let settled = false;
    const done = (raw = buffer.toString('utf8', 0, length)) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      process.stdin.pause();
      resolve(raw);
    };
    const timer = setTimeout(done, 500);
    process.stdin.on('data', (chunk) => {
      if (settled) return;
      length += chunk.copy(buffer, length);
      const raw = buffer.toString('utf8', 0, length);
      const trimmed = raw.trim();
      // A complete object does not need EOF, which inherited pipes may never send.
      if (length === MAX_STDIN_BYTES ||
          (trimmed.startsWith('{') && trimmed.endsWith('}') && parseJsonSafe(trimmed))) {
        done(raw);
      }
    });
    process.stdin.on('end', () => done());
    process.stdin.on('error', () => done());
  });
}

function readActiveAccountOnly(filePath) {
  try {
    const raw = fs.readFileSync(filePath, 'utf8');
    const parsed = parseJsonSafe(raw);
    return typeof parsed?.active === 'string' && parsed.active.trim()
      ? parsed.active.trim()
      : null;
  } catch (err) {
    debugHook(err);
    return null;
  }
}

function normalizeModelSlug(rawModel) {
  if (typeof rawModel !== 'string' || !rawModel.trim()) return '';
  let m = rawModel.trim().toLowerCase();
  if (m.includes('/')) {
    const parts = m.split('/');
    m = parts[parts.length - 1];
  }
  m = m
    .replace(/\((xhigh|high|medium|low|minimal|max)\)/gi, '')
    .replace(/\s+/g, '-')
    .replace(/[^a-z0-9._-]/g, '')
    .replace(/-+/g, '-')
    .replace(/^-|-$/g, '')
    .replace(/-(xhigh|high|medium|low|minimal|max)$/i, '');
  return m;
}

function resolveCompactTarget(targets, rawModel) {
  if (!targets || typeof targets !== 'object') return null;
  const model = normalizeModelSlug(rawModel);
  const rules = [];
  // Break ties between keys that normalize to the same rule in UTF-8 order, as the native hook does.
  const entries = Object.entries(targets).sort(([a], [b]) => Buffer.compare(Buffer.from(a), Buffer.from(b)));
  for (const [k, v] of entries) {
    const rawPattern = k.trim();
    const pattern = rawPattern.toLowerCase();
    if (!isSafeKey(pattern)) continue;
    const n = Number(v);
    if (!Number.isFinite(n) || n <= 0) continue;
    rules.push({ pattern, rawPattern, tokens: Math.round(n) });
  }
  if (!rules.length) return null;

  const findExact = (pat) => {
    const found = rules.find((r) => r.pattern === pat);
    return found ? { tokens: found.tokens, rule: found.rawPattern } : null;
  };
  const findWildcard = (prefixScope, targetModel) => {
    if (!targetModel) return null;
    let best = null;
    let bestLen = -1;
    for (const r of rules) {
      if (!r.pattern.endsWith('*')) continue;
      if (prefixScope) {
        if (!r.pattern.startsWith(prefixScope)) continue;
        const body = r.pattern.slice(prefixScope.length, -1);
        if (!body) continue;
        if (targetModel.startsWith(body) && body.length > bestLen) {
          best = { tokens: r.tokens, rule: r.rawPattern };
          bestLen = body.length;
        }
      } else {
        if (r.pattern.includes(':') || r.pattern === '*') continue;
        const body = r.pattern.slice(0, -1);
        if (body && targetModel.startsWith(body) && body.length > bestLen) {
          best = { tokens: r.tokens, rule: r.rawPattern };
          bestLen = body.length;
        }
      }
    }
    return best;
  };

  if (model) {
    const exactScoped = findExact(`antigravity:${model}`);
    if (exactScoped) return exactScoped;
    const wildScoped = findWildcard('antigravity:', model);
    if (wildScoped) return wildScoped;
  }
  const sourceStar = findExact('antigravity:*');
  if (sourceStar) return sourceStar;
  if (model) {
    const exactModel = findExact(model);
    if (exactModel) return exactModel;
    const wildModel = findWildcard('', model);
    if (wildModel) return wildModel;
  }
  return findExact('*');
}

function parseTranscriptChunk(text) {
  let latestPlannerStep = null;
  let latestPlannerContext = 0;
  let latestPlannerModel = '';
  let latestCheckpointStep = null;

  for (const line of text.split(/\r?\n/)) {
    if (!line || (!line.includes('"PLANNER_RESPONSE"') && !line.includes('"CHECKPOINT"'))) continue;
    const obj = parseJsonSafe(line);
    if (!obj || typeof obj !== 'object') continue;
    const step = Number.isFinite(Number(obj.step_index)) ? Number(obj.step_index) : null;
    if (obj.type === 'CHECKPOINT') {
      if (step !== null) latestCheckpointStep = step;
      else latestCheckpointStep = (latestCheckpointStep ?? -1) + 1;
    } else if (obj.type === 'PLANNER_RESPONSE') {
      const inTok = Number(obj.input_tokens) || 0;
      const crTok = Number(obj.cache_read_tokens) || 0;
      if (inTok + crTok > 0) {
        latestPlannerStep = step;
        latestPlannerContext = inTok + crTok;
        if (typeof obj.model === 'string' && obj.model.trim()) {
          latestPlannerModel = obj.model.trim();
        }
      }
    }
  }

  return {
    latestPlannerStep,
    latestPlannerContext,
    latestPlannerModel,
    latestCheckpointStep,
  };
}

function readTranscriptContextTail(rawTranscriptPath) {
  if (typeof rawTranscriptPath !== 'string' || !rawTranscriptPath.trim()) return null;
  let transcriptPath = rawTranscriptPath.trim();
  if (process.platform === 'win32' && transcriptPath.startsWith('\\\\?\\')) {
    transcriptPath = transcriptPath.slice(4);
    if (transcriptPath.slice(0, 4).toUpperCase() === 'UNC\\') {
      transcriptPath = '\\\\' + transcriptPath.slice(4);
    }
  }
  let realPath;
  try {
    realPath = fs.realpathSync(transcriptPath);
  } catch (err) {
    debugHook(err);
    return null;
  }
  if (!realPath.toLowerCase().endsWith('.jsonl')) return null;

  let st;
  try {
    st = fs.statSync(realPath);
  } catch (err) {
    debugHook(err);
    return null;
  }
  if (!st.isFile() || st.size === 0) return null;

  // Progressive tail read: 64 KB -> 256 KB -> 1 MB so large tool bursts never hide latest tokens
  let lastResult = null;
  for (const stepBytes of TAIL_STEPS) {
    const len = Math.min(st.size, stepBytes);
    let text = '';
    try {
      const buf = Buffer.allocUnsafe(len);
      const fd = fs.openSync(realPath, 'r');
      let bytesRead = 0;
      try {
        bytesRead = fs.readSync(fd, buf, 0, len, Math.max(0, st.size - len));
      } finally {
        fs.closeSync(fd);
      }
      if (bytesRead <= 0) break;
      text = buf.subarray(0, bytesRead).toString('utf8');
      if (st.size > len) {
        const nl = text.indexOf('\n');
        if (nl >= 0) text = text.slice(nl + 1);
      }
    } catch (err) {
      debugHook(err);
      return null;
    }
    const parsed = parseTranscriptChunk(text);
    lastResult = { ...parsed, realPath };
    if (parsed.latestPlannerContext > 0 || parsed.latestCheckpointStep !== null || st.size <= stepBytes) {
      break;
    }
  }
  return lastResult;
}

function membersFileListsSubagent(membersFile, convId) {
  try {
    if (!fs.existsSync(membersFile)) return false;
    const j = parseJsonSafe(fs.readFileSync(membersFile, 'utf8'));
    if (!j?.members || typeof j.members !== 'object') return false;
    for (const m of Object.values(j.members)) {
      if (m && typeof m === 'object' && m.conversation_id === convId) {
        const role = typeof m.role === 'string' ? m.role.toLowerCase() : '';
        if (role !== 'coordinator') return true;
      }
    }
  } catch (err) {
    debugHook(err);
  }
  return false;
}

function isSubagentConversation(payload, record, realTranscriptPath) {
  if (payload?.isSubagent === true || payload?.is_subagent === true) return true;
  if ([payload?.parentConversationId, payload?.parent_conversation_id]
    .some((id) => typeof id === 'string' && id.trim().length > 0)) return true;
  if (!record.conversationId || !realTranscriptPath) return false;

  // Transcript lives at <root>/brain/<convId>/.system_generated/logs/transcript.jsonl
  try {
    const logsDir = path.dirname(realTranscriptPath);
    const sysGenDir = path.dirname(logsDir);
    const convDir = path.dirname(sysGenDir);
    const brainDir = path.dirname(convDir);

    // 1. Check sibling swarm/members.json under this conversation's .system_generated
    if (membersFileListsSubagent(path.join(sysGenDir, 'swarm', 'members.json'), record.conversationId)) {
      return true;
    }

    // 2. Check sibling conversations in brain/ that own a swarm/members.json (fast existence scan)
    if (path.basename(brainDir).toLowerCase() === 'brain') {
      const entries = fs.readdirSync(brainDir, { withFileTypes: true });
      for (const e of entries) {
        if (!e.isDirectory() || e.name === record.conversationId) continue;
        const mFile = path.join(brainDir, e.name, '.system_generated', 'swarm', 'members.json');
        if (membersFileListsSubagent(mFile, record.conversationId)) {
          return true;
        }
      }
    }
  } catch (err) {
    debugHook(err);
  }
  return false;
}

function readCompactState() {
  const map = new Map();
  try {
    if (!fs.existsSync(compactStatePath)) return map;
    const parsed = parseJsonSafe(fs.readFileSync(compactStatePath, 'utf8'));
    if (!parsed || typeof parsed !== 'object') return map;
    const now = Date.now();
    for (const [k, v] of Object.entries(parsed)) {
      if (k === '__proto__' || k === 'constructor' || k === 'prototype' || !isSafeKey(k)) continue;
      if (!v || typeof v !== 'object') continue;
      if (Number.isFinite(v.lastFiredMs) && now - v.lastFiredMs <= STATE_TTL_MS) {
        map.set(k, {
          lastCheckpointStep: v.lastCheckpointStep ?? null,
          lastFiredMs: v.lastFiredMs,
        });
      }
    }
  } catch (err) {
    debugHook(err);
  }
  return map;
}

function writeCompactStateAtomic(stateMap) {
  let tmpPath = '';
  try {
    fs.mkdirSync(defaultDataDir, { recursive: true });
    tmpPath = `${compactStatePath}.${process.pid}.${Date.now()}.tmp`;
    fs.writeFileSync(tmpPath, JSON.stringify(Object.fromEntries(stateMap)), 'utf8');
    for (let attempt = 0; attempt < 3; attempt++) {
      try {
        fs.renameSync(tmpPath, compactStatePath);
        tmpPath = '';
        return true;
      } catch (err) {
        const code = err && typeof err === 'object' ? err.code : '';
        if (attempt < 2 && (code === 'EPERM' || code === 'EBUSY' || code === 'EACCES')) {
          continue;
        }
        debugHook(err);
        break;
      }
    }
    fs.copyFileSync(tmpPath, compactStatePath);
    return true;
  } catch (err) {
    debugHook(err);
    return false;
  } finally {
    if (tmpPath) {
      try {
        fs.unlinkSync(tmpPath);
      } catch (err) {
        debugHook(err);
      }
    }
  }
}

function appendCompactAuditLine(record, action, usedTokens, targetTokens, matchedRule) {
  try {
    const entry = {
      ts: record.ts,
      tsMs: record.tsMs,
      hookEventName: 'CompactPolicyTrigger',
      conversationId: record.conversationId,
      modelName: record.modelName,
      compact_action: action,
      used_tokens: usedTokens,
      target_tokens: targetTokens,
      matched_rule: matchedRule,
    };
    fs.appendFileSync(hookEventsLog, `${JSON.stringify(entry)}\n`, 'utf8');
    return true;
  } catch (err) {
    debugHook(err);
    return false;
  }
}

function formatTokensCompact(n) {
  const num = Math.max(0, Number(n) || 0);
  if (num >= 1_000_000) return `${(num / 1_000_000).toFixed(2).replace(/\.?0+$/, '')}M`;
  if (num >= 1_000) return `${(num / 1_000).toFixed(1).replace(/\.0$/, '')}K`;
  return String(Math.round(num));
}

function evaluateCompactPolicy(payload, record) {
  try {
    const isPre = record.hookEventName === 'PreInvocation';
    const isPost = record.hookEventName === 'PostInvocation';
    if (!isPre && !isPost) return null;
    if (!fs.existsSync(compactPolicyPath)) return null;
    const policy = parseJsonSafe(fs.readFileSync(compactPolicyPath, 'utf8'));
    if (!policy || typeof policy !== 'object') return null;

    const hookCfg = policy.agy_compact_hook;
    const mode = typeof hookCfg?.mode === 'string' ? hookCfg.mode.trim().toLowerCase() : 'off';
    if (!VALID_MODES.has(mode)) return null;

    // On PostInvocation hook, ONLY emit a non-blocking notify banner (never gate or auto_inject)
    if (isPost && mode !== 'notify') return null;

    // Never block or double an explicit /compact command from the user
    if (isPre && typeof payload?.lastUserInput === 'string' && /^\s*\/compact\b/i.test(payload.lastUserInput)) {
      return null;
    }

    const tail = readTranscriptContextTail(record.transcriptPath);
    if (!tail || tail.latestPlannerContext <= 0) return null;

    // Honor skip_subagents !== false (default true): do not gate/notify/inject nested workers
    if (hookCfg?.skip_subagents !== false && isSubagentConversation(payload, record, tail.realPath)) {
      return null;
    }

    // If a CHECKPOINT occurred after the latest PLANNER_RESPONSE, context was just compacted
    if (
      tail.latestCheckpointStep !== null &&
      (tail.latestPlannerStep === null || tail.latestCheckpointStep > tail.latestPlannerStep)
    ) {
      return null;
    }

    const rawModel = record.modelName || tail.latestPlannerModel || '';
    const resolved = resolveCompactTarget(policy.compact_targets, rawModel);
    if (!resolved || tail.latestPlannerContext < resolved.tokens) return null;

    const cooldownMin = Number.isFinite(Number(hookCfg?.cooldown_minutes))
      ? Math.max(1, Math.min(1440, Number(hookCfg.cooldown_minutes)))
      : 10;
    const cooldownMs = cooldownMin * 60_000;
    const convKey = isSafeKey(record.conversationId) ? record.conversationId : 'default';
    const cpMarker = tail.latestCheckpointStep ?? -1;
    const now = Date.now();

    const stateMap = readCompactState();
    const prev = stateMap.get(convKey);
    if (prev && prev.lastCheckpointStep === cpMarker && now - prev.lastFiredMs < cooldownMs) {
      return null;
    }

    stateMap.set(convKey, { lastCheckpointStep: cpMarker, lastFiredMs: now });
    if (!writeCompactStateAtomic(stateMap)) return null;
    if (!appendCompactAuditLine(record, isPost ? 'notify_post' : mode, tail.latestPlannerContext, resolved.tokens, resolved.rule)) {
      return null;
    }

    const usedStr = formatTokensCompact(tail.latestPlannerContext);
    const targetStr = formatTokensCompact(resolved.tokens);
    const modelLabel = normalizeModelSlug(rawModel) || 'active-model';
    const notifyStep = {
      systemMessage: {
        systemMessage: '',
        metadata: {
          user_markdown: `**Wiretok Context Budget:** \`${usedStr}\` / \`${targetStr}\` (\`${modelLabel}\`). Send \`/compact\` to compact now.`,
        },
      },
    };

    if (isPost || mode === 'notify') {
      return { injectSteps: [notifyStep] };
    }
    if (mode === 'gate') {
      return {
        injectSteps: [
          {
            errorMessage: {
              userMessage: `Wiretok budget pause: context reached ${usedStr} / ${targetStr} (${modelLabel}). Send /compact to summarize and continue, or raise the limit in Wiretok Settings.`,
            },
          },
        ],
        terminationBehavior: 'terminate',
      };
    }
    if (mode === 'auto_inject') {
      return {
        injectSteps: [{ userMessage: '/compact' }],
      };
    }
  } catch (err) {
    debugHook(err);
  }
  return null;
}

let hookEventName = '';
let hookOutput = null;

function eventNumber(value) {
  return Number.isFinite(value) ? Math.trunc(Math.max(-(2 ** 63), Math.min(2 ** 63, value))) : null;
}

try {
  const rawStdin = await readStdin();
  const payload = parseJsonSafe(rawStdin.trim()) || {};
  hookEventName = typeof payload?.hookEventName === 'string' ? payload.hookEventName : '';
  const isToolEvent = hookEventName === 'PreToolUse' || hookEventName === 'PostToolUse';
  const activeAccount =
    process.env.WIRETOK_USE_GEMINI_CLI_EMAIL === '1'
      ? readActiveAccountOnly(googleAccountsJson)
      : null;

  const tsMs = Date.now();
  const record = {
    ts: new Date(tsMs).toISOString(),
    tsMs,
    hookEventName,
    conversationId: typeof payload?.conversationId === 'string' ? payload.conversationId : '',
    workspacePaths: Array.isArray(payload?.workspacePaths) ? payload.workspacePaths : [],
    cwd: typeof payload?.cwd === 'string' ? payload.cwd : '',
    transcriptPath: typeof payload?.transcriptPath === 'string' ? payload.transcriptPath : '',
    modelName: typeof payload?.modelName === 'string' ? payload.modelName : '',
    stepIdx: eventNumber(payload?.stepIdx),
    invocationNum: eventNumber(payload?.invocationNum),
    initialNumSteps: eventNumber(payload?.initialNumSteps),
    executionNum: eventNumber(payload?.executionNum),
    terminationReason: typeof payload?.terminationReason === 'string' ? payload.terminationReason : null,
    toolName: isToolEvent && typeof payload?.toolCall?.name === 'string' ? payload.toolCall.name : null,
    toolCallId: isToolEvent && typeof payload?.toolCall?.id === 'string' ? payload.toolCall.id : null,
    toolError: Boolean(payload?.error),
    activeAccount,
  };

  fs.mkdirSync(defaultDataDir, { recursive: true });
  fs.appendFileSync(hookEventsLog, `${JSON.stringify(record)}\n`, 'utf8');

  hookOutput = evaluateCompactPolicy(payload, record);
} catch (err) {
  // Never fail or block the host agent loop.
  debugHook(err);
}

if (hookEventName === 'Stop' || hookEventName === 'PreToolUse') {
  process.stdout.write('{"decision":"allow"}\n');
} else if (hookEventName === 'PostToolUse' || !hookOutput) {
  process.stdout.write('{}\n');
} else {
  process.stdout.write(`${JSON.stringify(hookOutput)}\n`);
}

process.exit(0);

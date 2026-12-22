/* Number, money, time and label formatting. All output is locale aware. */
import { state, locale, t } from './store.js';

const num = (v) => (v === null || v === undefined || v === '' ? NaN : Number(v));

/** 46_900 -> "46.9K", 1_250_000 -> "1.25M". */
export function fmtTokens(value, { digits = 1 } = {}) {
  const v = num(value);
  if (!Number.isFinite(v)) return '--';
  const abs = Math.abs(v);
  const units = [
    [1e12, 'T'],
    [1e9, 'B'],
    [1e6, 'M'],
    [1e3, 'K'],
  ];
  for (const [size, suffix] of units) {
    if (abs >= size) {
      const scaled = v / size;
      const d = Math.abs(scaled) >= 100 ? 0 : size >= 1e6 && Math.abs(scaled) < 10 ? 2 : digits;
      return trimZeros(scaled.toFixed(d)) + suffix;
    }
  }
  return String(Math.round(v));
}

function trimZeros(s) {
  return s.includes('.') ? s.replace(/\.?0+$/, '') : s;
}

const BINARY_K_WINDOWS = new Set([16, 32, 64, 128, 256, 512, 1024, 2048]);
const BINARY_M_WINDOWS = new Set([1, 2, 4, 8, 16]);
const MIN_WINDOW = 1024;
const MAX_WINDOW = 100_000_000;

/** Parse window strings like "200K", "512K", "1M", "524288" into an integer token count. */
export function parseWindowTokens(raw) {
  const cleaned = String(raw ?? '').trim().replace(/[,\s_]+/g, '');
  if (!cleaned) return null;
  const match = /^(\d+(?:\.\d+)?)([kKmM])?$/.exec(cleaned);
  if (!match) return null;
  const num = Number(match[1]);
  if (!Number.isFinite(num) || num <= 0) return null;
  const suffix = match[2] ? match[2].toLowerCase() : '';
  let tokens;
  if (suffix === 'k') {
    tokens = BINARY_K_WINDOWS.has(num) ? num * 1024 : Math.round(num * 1000);
  } else if (suffix === 'm') {
    tokens = BINARY_M_WINDOWS.has(num) ? num * 1048576 : Math.round(num * 1000000);
  } else {
    tokens = Math.round(num);
  }
  if (!Number.isFinite(tokens) || tokens < MIN_WINDOW || tokens > MAX_WINDOW) return null;
  return tokens;
}

const BINARY_WINDOWS = new Set([16384, 32768, 65536, 131072, 262144, 524288, 1048576, 2097152, 4194304, 8388608]);

export function isBinaryWindow(value) {
  const v = num(value);
  if (!Number.isFinite(v) || v < 1024) return false;
  return BINARY_WINDOWS.has(v) || (v % 1024 === 0 && v % 1000 !== 0);
}

/** 512K style window size (binary-aware: 524288 -> 512K, 1048576 -> 1024K). */
export function fmtWindow(value) {
  const v = num(value);
  if (!Number.isFinite(v) || v <= 0) return '--';
  if (isBinaryWindow(v) && v < 1024 * 1024 * 16) {
    const k = v / 1024;
    if (k <= 1024) return `${k}K`;
    return k % 1024 === 0 ? `${k / 1024}M` : `${k}K`;
  }
  return fmtTokens(v);
}

/** Format context segment counts on the same unit basis (1024 vs 1000) as windowSize
 * so Instructions + Conversation + Free visually sum to the displayed window. */
export function fmtCtxTokens(value, windowSize) {
  const v = num(value);
  if (!Number.isFinite(v)) return '--';
  if (!isBinaryWindow(windowSize)) return fmtTokens(v);
  const abs = Math.abs(v);
  const M = 1024 * 1024;
  if (abs >= M && windowSize > M) return trimZeros((v / M).toFixed(abs >= M * 100 ? 0 : 2)) + 'M';
  if (abs >= 1024) {
    return trimZeros((v / 1024).toFixed(1)) + 'K';
  }
  return String(Math.round(v));
}

export function fmtInt(value) {
  const v = num(value);
  if (!Number.isFinite(v)) return '--';
  return Math.round(v).toLocaleString(locale());
}

export function fmtPct(value, digits = 0) {
  const v = num(value);
  if (!Number.isFinite(v)) return '--';
  return `${v.toFixed(digits)}%`;
}

export function fmtMult(value) {
  const v = num(value);
  if (!Number.isFinite(v) || v <= 0) return '--';
  return `${v >= 100 ? Math.round(v) : v.toFixed(v >= 10 ? 1 : 2)}x`;
}

export function fxRate() {
  const d = state.data;
  return Number(d.settings?.fx_usd_try || d.settings?.fxUsdTry || d.overview?.fxUsdTry || 0) || 0;
}

/** A missing price is neither a zero rate nor a complete subtotal. */
export function fmtCost(usd, missing, requests) {
  if (!missing) return fmtMoney(usd, { compact: true });
  if (missing === requests) return t('wire4.unknown');
  return t('cost.partial', { v: fmtMoney(usd, { compact: true }) });
}

/** Money in the preferred currency. Falls back to USD when no FX rate is known. */
export function fmtMoney(usd, { compact = false } = {}) {
  const v = num(usd);
  if (!Number.isFinite(v)) return '--';
  const rate = fxRate();
  const useTry = state.prefs.currency === 'TRY' && rate > 0;
  const amount = useTry ? v * rate : v;
  const currency = useTry ? 'TRY' : 'USD';
  const abs = Math.abs(amount);
  if (compact && abs >= 10000) {
    const sym = useTry ? '₺' : '$';
    return sym + fmtTokens(amount);
  }
  const digits = abs > 0 && abs < 0.001 ? Math.min(8, 1 - Math.floor(Math.log10(abs))) : abs > 0 && abs < 1 ? 3 : 2;
  try {
    return new Intl.NumberFormat(locale(), { style: 'currency', currency, minimumFractionDigits: digits, maximumFractionDigits: digits }).format(amount);
  } catch {
    return (useTry ? '₺' : '$') + amount.toFixed(digits);
  }
}

export function fmtMs(value, { allowZero = false } = {}) {
  const v = num(value);
  if (!Number.isFinite(v) || v < 0 || (!allowZero && v === 0)) return '--';
  if (v >= 60000) return `${(v / 60000).toFixed(1)}m`;
  if (v >= 1000) return `${(v / 1000).toFixed(2)}s`;
  return `${Math.round(v)}ms`;
}

export function fmtSpeed(value, confidence) {
  const v = num(value);
  if (!Number.isFinite(v) || v <= 0 || v > 2500 || confidence === 'unknown' || confidence === 'unavailable') return '--';
  return `${v >= 100 ? Math.round(v) : v.toFixed(1)} t/s`;
}

export function fmtBytes(value) {
  const v = num(value);
  if (!Number.isFinite(v) || v < 0) return '--';
  if (v < 1024) return `${v} B`;
  const units = ['KB', 'MB', 'GB', 'TB'];
  let x = v / 1024;
  let i = 0;
  while (x >= 1024 && i < units.length - 1) {
    x /= 1024;
    i += 1;
  }
  return `${x.toFixed(x >= 100 ? 0 : 1)} ${units[i]}`;
}

export function fmtDate(iso, opts = { month: 'short', day: 'numeric' }) {
  const d = iso ? new Date(iso) : null;
  if (!d || Number.isNaN(d.getTime())) return '--';
  return d.toLocaleDateString(locale(), opts);
}

export function fmtDateTime(iso) {
  const d = iso ? new Date(iso) : null;
  if (!d || Number.isNaN(d.getTime())) return '--';
  return d.toLocaleString(locale(), { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

export function fmtTime(iso) {
  const d = iso ? new Date(iso) : null;
  if (!d || Number.isNaN(d.getTime())) return '--';
  return d.toLocaleTimeString(locale(), { hour: '2-digit', minute: '2-digit' });
}

export function fmtRelative(iso) {
  const d = iso ? new Date(iso) : null;
  if (!d || Number.isNaN(d.getTime())) return '--';
  const diff = (d.getTime() - Date.now()) / 1000;
  const abs = Math.abs(diff);
  const rtf = new Intl.RelativeTimeFormat(locale(), { numeric: 'auto', style: 'short' });
  if (abs < 45) return t('time.now');
  if (abs < 3600) return rtf.format(Math.round(diff / 60), 'minute');
  if (abs < 86400) return rtf.format(Math.round(diff / 3600), 'hour');
  return rtf.format(Math.round(diff / 86400), 'day');
}

/** Countdown "3h 12m" until an ISO timestamp. */
export function fmtCountdown(iso) {
  const d = iso ? new Date(iso) : null;
  if (!d || Number.isNaN(d.getTime())) return '--';
  let s = Math.max(0, Math.round((d.getTime() - Date.now()) / 1000));
  const days = Math.floor(s / 86400);
  s -= days * 86400;
  const h = Math.floor(s / 3600);
  s -= h * 3600;
  const m = Math.floor(s / 60);
  if (days > 0) return `${days}d ${h}h`;
  if (h > 0) return `${h}h ${String(m).padStart(2, '0')}m`;
  return `${m}m ${String(s - m * 60).padStart(2, '0')}s`;
}

const HARNESS_NAMES = {
  antigravity: 'Antigravity',
  'antigravity-ide': 'Antigravity IDE',
  'antigravity-cli': 'Antigravity CLI',
  opencode: 'OpenCode',
  codex: 'Codex',
  'claude-code': 'Claude Code',
  omniroute: 'OmniRoute',
  '9router': '9Router',
  'cherry-studio': 'Cherry Studio',
  cursor: 'Cursor',
  'copilot-cli': 'Copilot CLI',
  sillytavern: 'SillyTavern',
  hermes: 'Hermes',
  'tee-proxy': 'Tee Proxy',
  'manual-ingest': 'Manual Ingest',
};
export const HARNESS_IDS = ['antigravity', 'opencode', 'codex', 'claude-code', 'omniroute', 'cherry-studio', 'cursor', 'copilot-cli', 'sillytavern', 'hermes'];
export function harnessName(id, { knownOnly = false } = {}) {
  return Object.hasOwn(HARNESS_NAMES, id) ? HARNESS_NAMES[id] : (!knownOnly && id ? String(id) : '--');
}

/** Short model badge: strips provider prefixes, and date suffixes. */
export function shortModel(id) {
  if (!id) return '--';
  return String(id).replace(/^models\//, '').replace(/-\d{8}$/, '');
}

export function levelFor(pct, warn = 65, crit = 80) {
  const v = num(pct);
  if (!Number.isFinite(v)) return 'ok';
  if (v >= crit) return 'crit';
  if (v >= warn) return 'warn';
  return 'ok';
}

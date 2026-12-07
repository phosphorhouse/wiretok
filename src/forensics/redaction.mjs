import { isSafeObjectKey } from '../contracts.mjs';

const SECRET_FIELD = /^(authorization|proxyauthorization|apikey|xapikey|xgoogapikey|cookie|setcookie|token|secret|password|accesstoken|authtoken|refreshtoken|clientsecret)$/i;
const secretField = (key) => SECRET_FIELD.test(key.replace(/[-_]/g, ''));
const marker = '[REDACTED]';

function secretNeedles(secrets) {
  const values = new Set();
  for (const value of Array.isArray(secrets) ? secrets : [secrets]) {
    if (typeof value !== 'string' || !value.trim()) continue;
    for (const key of new Set([value, value.trim(), value.trim().replace(/^Bearer\s+/i, '')])) {
      if (!key) continue;
      for (const raw of [key, `Bearer ${key}`, `bearer ${key}`, `BEARER ${key}`]) {
        values.add(raw);
        values.add(JSON.stringify(raw).slice(1, -1));
        const bytes = Buffer.from(raw, 'utf8');
        const b64 = bytes.toString('base64');
        values.add(b64);
        values.add(b64.replace(/=+$/, ''));
        values.add(bytes.toString('base64url'));
        // URL encoders can differ in the case of hex escapes and encoding of spaces.
        const enc = new URLSearchParams({ v: raw }).toString().slice(2);
        values.add(enc);
        values.add(enc.replace(/%[\da-f]{2}/gi, (part) => part.toLowerCase()));
        try {
          const uri = encodeURIComponent(raw);
          values.add(uri);
          values.add(uri.replace(/%[\da-f]{2}/gi, (part) => part.toLowerCase()));
        } catch (err) {
          if (!(err instanceof URIError)) throw err;
        }
      }
    }
  }
  return [...values].sort((a, b) => b.length - a.length);
}

function genericScrub(text) {
  return text
    .replace(/(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}/gi, '$1[REDACTED]')
    .replace(/((?:"?(?:authorization|x-api-key|api[-_]?key|x-goog-api-key|token|secret|password)"?)\s*[:=]\s*"?)[^"\s,}&]+/gi, '$1[REDACTED]')
    .replace(/\b(sk|rk|pk|sess|key|AIza)[-_A-Za-z0-9]{12,}/g, marker);
}

function literalMatcher(needles) {
  return needles.length ? new RegExp(needles.map((needle) => needle.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|'), 'g') : null;
}

export function scrubSecretText(text, secrets) {
  const matcher = literalMatcher(secretNeedles(secrets));
  const value = String(text ?? '');
  return genericScrub(matcher ? value.replace(matcher, marker) : value);
}

/** Never publish a suffix that could be the beginning of a known credential in the next delta. */
export function createStreamScrubber(secrets) {
  const needles = secretNeedles(secrets);
  const matcher = literalMatcher(needles);
  if (!matcher) return genericScrub;
  let pending = '';
  return (text) => {
    const joined = pending + text;
    let end = joined.length;
    for (const needle of needles) {
      for (let length = Math.min(needle.length - 1, joined.length); length > joined.length - end; length--) {
        if (joined.endsWith(needle.slice(0, length))) {
          end = joined.length - length;
          break;
        }
      }
    }
    let safe = '';
    let start = 0;
    for (const match of joined.matchAll(matcher)) {
      if (match.index >= end) break;
      safe += joined.slice(start, match.index) + marker;
      start = match.index + match[0].length;
    }
    end = Math.max(start, end);
    pending = joined.slice(end);
    return genericScrub(safe + joined.slice(start, end));
  };
}

export function deepScrubSecrets(value, secrets) {
  const matcher = literalMatcher(secretNeedles(secrets));
  const scrub = (text) => genericScrub(matcher ? text.replace(matcher, marker) : text);
  function visit(item, depth) {
    if (typeof item === 'string') return scrub(item);
    if (!item || typeof item !== 'object') return item;
    if (depth > 20) return null;
    if (item instanceof Date) return item.toISOString();
    if (Array.isArray(item)) return item.map((entry) => visit(entry, depth + 1));
    return Object.fromEntries(Object.entries(item)
      .filter(([key]) => isSafeObjectKey(key) && !secretField(key))
      .map(([key, child]) => [key.length >= 8 ? scrub(key) : key, visit(child, depth + 1)]));
  }
  return visit(value, 0);
}

export function redactExportText(value) {
  return scrubSecretText(value)
    .replace(/https?:\/\/[^\s<>"`]+/gi, (text) =>
      text.replace(/(https?:\/\/)[^/@]+@/i, '$1').replace(/[?#].*$/, ''))
    .replace(/(?:[A-Z]:[\\/]|\\{2}|\/(?:home|Users|root|mnt|private|tmp|var|opt)\/)[^\s<>"`]+/gi, '[path redacted]')
    .replace(/(^|[\s="'(])\/[^\s<>"'`]+/g, '$1[path redacted]')
    .replace(/\b[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}\b/g, '[email redacted]')
    .replaceAll('\u2014', '-');
}

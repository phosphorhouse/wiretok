/**
 * The last step before an answer, an export or a line on the command line gets out. With
 * masking on, it holds no address and no key,
 * whichever field, key, name or composite ID it sits in. The page can still use what it was
 * shown: a masked address in a later request means the real one again.
 */
import { maskEmail } from '../contracts.mjs';

const PART = String.raw`[^\s"'\\<>()\[\]{},;:|/@=*%&?#]`;
/** Not "package@latest", "package@1.2.3" or "claude@20250514", but also "123mail.test". */
const LETTERS = String.raw`(?:\p{L}{2,63}|xn--[a-z0-9-]{1,59})`;
const DOMAIN = String.raw`(?!(?:latest|default)(?![\p{L}\p{N}-]|\.[\p{L}\p{N}]))(\p{L}[\p{L}\p{N}.-]{0,250}|\p{N}[\p{L}\p{N}-]{0,62}(?:\.[\p{L}\p{N}-]{1,63}){0,9}\.${LETTERS}(?![\p{L}\p{N}-])|\d{1,3}(?:\.\d{1,3}){3}(?![\d.]))`;
/** Also "name%2Bwork", but nothing in front of an encoded space, quote, slash, colon and the like. */
const LOCAL = String.raw`${PART}(?:${PART}|%(?!40|0[ad]|2[0267cf]|3[a-f])[0-9a-f]{2}){0,63}`;
/** This runs over finished JSON text, so it must not start inside an escape like \n or \u0007. */
const NOT_ESCAPED = String.raw`(?<!(?:^|[^\\])(?:\\\\)*\\(?:u[0-9a-f]{0,3})?)`;
const VEILED = String.raw`${PART}(?:\*\*\*${PART}|\*)(?:~\d+)?(?:@|%40)`; // p***n@, or p***n~2@ for the next one
/** An address, or first of all one that is masked already. */
const ADDRESS = new RegExp(String.raw`${VEILED}[\p{L}\p{N}]|${NOT_ESCAPED}(${LOCAL})(@|%40)${DOMAIN}`, 'giu');
const MASKED = new RegExp(VEILED + DOMAIN, 'gu');

const shown = new Map(); // address -> what is shown for it
const meant = new Map(); // what is shown -> address

function mask(address, local, at, domain) {
  if (!local) return address;
  let text = shown.get(address);
  if (text) return text;
  const plain = maskEmail(`${local}@${domain}`).split('@')[0];
  // Two people can share a mask. A number keeps them apart.
  for (let n = 1; text === undefined || meant.has(text); n += 1) text = `${plain}${n > 1 ? `~${n}` : ''}${at}${domain}`;
  shown.set(address, text);
  meant.set(text, address);
  return text;
}

/** @param {string} text plain or JSON text */
export function maskAddresses(text) {
  return text.includes('@') || text.includes('%40') ? text.replace(ADDRESS, mask) : text;
}

/** Keys by their shape. The first part finds the start of a word, also right after an escape like \n. */
const KEY = new RegExp(String.raw`(?:(?<![a-z0-9_])|(?<=(?<!\\)(?:\\\\)*\\[nrtbf]))(?:` + [
  String.raw`(?:sk|rk|pk)[-_](?=[\w-]*\d)[\w-]{16,}`,
  String.raw`AIza[\w-]{20,}`,
  String.raw`gh[pousr]_\w{20,}`,
  String.raw`github_pat_\w{20,}`,
  String.raw`eyJ[\w-]{8,}\.[\w-]{8,}(?:\.[\w-]+)?`,
].join('|') + ')', 'gi');
const LOGIN = /\b(Bearer|Basic)(\s+)(?=[\w.~+/-]*(?:\d|=|[a-z][A-Z]))[\w.~+/-]{8,}=*/g;

/** @param {string} text plain or JSON text */
export function maskPrivateText(text) {
  return maskAddresses(text.replace(KEY, '[REDACTED]').replace(LOGIN, '$1$2[REDACTED]'));
}

/** Undo maskAddresses() in text, or in every string of a parsed body. */
export function resolveAddresses(value) {
  if (typeof value === 'string') return value.includes('*') ? value.replace(MASKED, (text) => meant.get(text) ?? text) : value;
  if (Array.isArray(value)) return value.map(resolveAddresses);
  if (value && typeof value === 'object') return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, resolveAddresses(item)]));
  return value;
}

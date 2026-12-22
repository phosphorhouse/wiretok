/* HTTP + live stream client. Always same-origin, so the console works on any port
 * (browser, Tauri webview, LAN viewer) without hardcoded hosts. */
import { safeJson } from './dom.js';

export const ORIGIN = window.location.origin && window.location.origin !== 'null' ? window.location.origin : '';

export class ApiError extends Error {
  constructor(message, status, body) {
    super(message);
    this.status = status;
    this.body = body;
  }
}

function buildUrl(path, params) {
  const safePath = String(path || '').startsWith('/') && !String(path || '').startsWith('//') ? String(path) : '/';
  const url = new URL(safePath, ORIGIN || window.location.href);
  if (ORIGIN && url.origin !== ORIGIN) throw new ApiError('cross-origin blocked', 0, null);
  if (params) {
    for (const [key, value] of Object.entries(params)) {
      if (value === undefined || value === null || value === '') continue;
      url.searchParams.set(key, String(value));
    }
  }
  return url;
}

/** Last answer per path. The server says 304 while nothing was written, and the page then
 *  gets the very same object back, so it has nothing to draw. */
const lastAnswers = new Map();

export async function api(path, { method = 'GET', body, params, timeoutMs = 20000 } = {}) {
  const url = buildUrl(path, params);
  const rel = `${url.pathname}${url.search}`;
  const init = {
    method,
    credentials: 'same-origin',
    redirect: 'error',
    headers: { Accept: 'application/json' },
    signal: AbortSignal.timeout ? AbortSignal.timeout(timeoutMs) : undefined,
  };
  if (body !== undefined) {
    init.headers['Content-Type'] = 'application/json';
    init.body = JSON.stringify(body);
  }
  const last = method === 'GET' ? lastAnswers.get(path) : null;
  const known = last?.rel === rel ? last : null;
  if (known) init.headers['If-None-Match'] = known.tag;
  let res;
  try {
    res = await fetch(rel, { ...init, signal: init.signal || (AbortSignal.timeout ? AbortSignal.timeout(timeoutMs) : undefined) });
  } catch (err) {
    throw new ApiError(err && err.name === 'TimeoutError' ? 'timeout' : 'network', 0, null);
  }
  if (known && res.status === 304) return known.data;
  const text = await res.text();
  const data = safeJson(text, null);
  if (!res.ok || (data && data.ok === false)) {
    const msg = (data && (data.detail || data.error || data.title)) || res.statusText || 'request failed';
    throw new ApiError(String(msg), res.status, data);
  }
  const tag = res.headers.get('etag');
  if (method === 'GET' && tag && data) lastAnswers.set(path, { rel, tag, data });
  return data ?? {};
}

export const get = (path, params, opts) => api(path, { ...opts, params });
export const post = (path, body, opts) => api(path, { ...opts, method: 'POST', body: body ?? {} });
export const patch = (path, body, opts) => api(path, { ...opts, method: 'PATCH', body: body ?? {} });

/** GET the first path that exists (older servers expose v0.2 aliases only). */
export async function getFirst(paths, params, opts) {
  let lastErr = null;
  for (const path of paths) {
    try {
      return await get(path, params, opts);
    } catch (err) {
      lastErr = err;
      if (err.status !== 404 && err.status !== 405) throw err;
    }
  }
  throw lastErr;
}

export function downloadUrl(path, params) {
  return buildUrl(path, params).toString();
}

/**
 * Live stream with automatic reconnect. Tries /api/stream then falls back to /api/events.
 * handlers: { onEvent(type, payload), onState(connected) }
 */
export function openStream({ onEvent, onState }) {
  if (typeof EventSource === 'undefined') return () => {};
  const types = ['connected', 'sync', 'context', 'status', 'alert', 'settings', 'forensic', 'ingest', 'message'];
  let source = null;
  let closed = false;
  let retry = 0;
  let paths = ['/api/stream', '/api/events'];
  let timer = 0;

  const connect = () => {
    if (closed) return;
    const path = paths[0];
    source = new EventSource(buildUrl(path).toString());
    source.onopen = () => {
      retry = 0;
      if (onState) onState(true);
    };
    source.onerror = () => {
      if (onState) onState(false);
      if (source) source.close();
      source = null;
      retry += 1;
      if (retry === 2 && paths.length > 1) paths = paths.slice(1).concat(paths[0]);
      const delay = Math.min(30000, 1000 * 2 ** Math.min(retry, 5));
      timer = setTimeout(connect, delay);
    };
    for (const type of types) {
      source.addEventListener(type, (event) => {
        const payload = safeJson(event.data, {});
        if (onEvent) onEvent(type === 'message' && payload && payload.type ? payload.type : type, payload || {});
      });
    }
  };
  connect();
  return () => {
    closed = true;
    clearTimeout(timer);
    if (source) source.close();
  };
}

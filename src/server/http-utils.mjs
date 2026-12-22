/**
 * Wiretok — HTTP Static Asset Server, Security Headers, Safe Body Parser, and SSE Broadcast Hub.
 */
import { forPairedViewer, maskPrivate, maskSettings } from './privacy.mjs';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { UI_DIR, stripUtf8Bom } from '../contracts.mjs';

export const SECURITY_HEADERS = Object.freeze({
  'Content-Security-Policy':
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; img-src 'self' data: blob:; connect-src 'self'; font-src 'self' https://fonts.gstatic.com data:; object-src 'none'; base-uri 'self'; frame-ancestors 'self'",
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'SAMEORIGIN',
  'Referrer-Policy': 'no-referrer',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
});

const MIME_TYPES = new Map([
  ['.html', 'text/html; charset=utf-8'],
  ['.css', 'text/css; charset=utf-8'],
  ['.js', 'text/javascript; charset=utf-8'],
  ['.mjs', 'text/javascript; charset=utf-8'],
  ['.json', 'application/json; charset=utf-8'],
  ['.webmanifest', 'application/manifest+json; charset=utf-8'],
  ['.svg', 'image/svg+xml'],
  ['.png', 'image/png'],
  ['.jpg', 'image/jpeg'],
  ['.jpeg', 'image/jpeg'],
  ['.webp', 'image/webp'],
  ['.ico', 'image/x-icon'],
  ['.woff2', 'font/woff2'],
  ['.txt', 'text/plain; charset=utf-8'],
]);

let cachedPreloadJs = null;

function debugLog(context, err) {
  if (process.env.WIRETOK_DEBUG) {
    console.error(`[wiretok:http:${context}]`, err?.message || err);
  }
}

function getPreloadJs() {
  if (cachedPreloadJs !== null) return cachedPreloadJs;
  const candidate = path.join(
    os.homedir(),
    '.gemini',
    'antigravity',
    'lib',
    'node_modules',
    'sidecar_sdk',
    'preload.js'
  );
  try {
    cachedPreloadJs = stripUtf8Bom(fs.readFileSync(candidate, 'utf8'));
  } catch (err) {
    debugLog('preload', err);
    cachedPreloadJs = 'window.sidecar = window.sidecar || {};\n';
  }
  return cachedPreloadJs;
}

/** Every answer passes here. For a masked viewer the server sets `cover`, which hides what is private. */
const outgoing = (res, data) => JSON.stringify(res.cover ? res.cover(data) : data);

export function sendJson(res, status, data, extraHeaders = {}) {
  if (res.writableEnded) return;
  const body = outgoing(res, data);
  res.writeHead(status, {
    ...SECURITY_HEADERS,
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    ...extraHeaders,
  });
  res.end(body);
}

export function sendProblem(res, status, title, detail, extra = {}, extraHeaders = {}) {
  if (res.writableEnded) return;
  const safeDetail = detail || title;
  // The page behind an error is not always a settings page, so its text is masked in full.
  if (res.cover === maskSettings) res.cover = maskPrivate;
  const body = outgoing(res, {
    type: `https://httpstatuses.com/${status}`,
    title,
    status,
    detail: safeDetail,
    ok: false,
    error: safeDetail,
    ...extra,
  });
  res.writeHead(status, {
    ...SECURITY_HEADERS,
    'Content-Type': 'application/problem+json; charset=utf-8',
    'Cache-Control': 'no-store',
    ...extraHeaders,
  });
  res.end(body);
}

/** Send a finished text. Whoever builds it covers its values first. */
export function sendText(res, status, text, contentType = 'text/plain; charset=utf-8', extraHeaders = {}) {
  if (res.writableEnded) return;
  res.writeHead(status, {
    ...SECURITY_HEADERS,
    'Content-Type': contentType,
    'Cache-Control': 'no-store',
    ...extraHeaders,
  });
  res.end(text);
}

/**
 * Safely parse a JSON request body with bounded byte size.
 * @param {import('node:http').IncomingMessage} req
 * @param {number} [maxBytes]
 */
export function readJsonBody(req, maxBytes = 10 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    let settled = false;

    const fail = (status, message) => {
      if (settled) return;
      settled = true;
      const err = new Error(message);
      err.statusCode = status;
      reject(err);
    };

    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        req.destroy();
        fail(413, 'Request body exceeds maximum allowed size');
        return;
      }
      chunks.push(chunk);
    });

    req.on('end', () => {
      if (settled) return;
      settled = true;
      const raw = stripUtf8Bom(Buffer.concat(chunks).toString('utf8')).trim();
      if (!raw) {
        resolve({});
        return;
      }
      try {
        resolve(JSON.parse(raw));
      } catch (err) {
        debugLog('readJsonBody', err);
        const bad = new Error('Invalid JSON payload');
        bad.statusCode = 400;
        reject(bad);
      }
    });

    req.on('error', (err) => {
      fail(400, err?.message || 'Request stream error');
    });
  });
}

/**
 * Serve static files from UI_DIR (or /preload.js for Antigravity Sidecar compatibility).
 * Prevents directory traversal and symlink escapes outside UI_DIR.
 * @returns {boolean} true if handled, false if 404
 */
export function serveStaticAsset(pathname, res, uiDir = UI_DIR, method = 'GET') {
  if (pathname === '/preload.js') {
    const js = getPreloadJs();
    if (method === 'HEAD') {
      res.writeHead(200, {
        ...SECURITY_HEADERS,
        'Content-Type': 'text/javascript; charset=utf-8',
        'Content-Length': Buffer.byteLength(js),
        'Cache-Control': 'no-store',
      });
      res.end();
      return true;
    }
    sendText(res, 200, js, 'text/javascript; charset=utf-8');
    return true;
  }

  let rel =
    pathname === '/' || pathname === ''
      ? 'index.html'
      : pathname === '/hud' || pathname === '/hud/'
      ? 'hud.html'
      : pathname.startsWith('/ui/')
      ? pathname.slice(4)
      : pathname.replace(/^\/+/, '');
  try {
    rel = decodeURIComponent(rel);
  } catch (err) {
    debugLog('decodeURIComponent', err);
    return false;
  }
  if (rel.includes('\0')) return false;

  const rootResolved = path.resolve(uiDir);
  const target = path.resolve(rootResolved, rel);
  if (target !== rootResolved && !target.startsWith(rootResolved + path.sep)) {
    return false;
  }

  let stat;
  try {
    stat = fs.statSync(target);
  } catch (err) {
    debugLog('statTarget', err);
    return false;
  }

  const filePath = stat.isDirectory() ? path.join(target, 'index.html') : target;
  try {
    const realRoot = fs.realpathSync(rootResolved);
    const realTarget = fs.realpathSync(filePath);
    if (realTarget !== realRoot && !realTarget.startsWith(realRoot + path.sep)) {
      return false;
    }
    const fileStat = fs.statSync(realTarget);
    if (!fileStat.isFile()) return false;

    const ext = path.extname(realTarget).toLowerCase();
    const contentType = MIME_TYPES.get(ext) || 'application/octet-stream';
    const isServiceWorker = path.basename(realTarget) === 'sw.js';
    const data = fs.readFileSync(realTarget);

    const headers = {
      ...SECURITY_HEADERS,
      'Content-Type': contentType,
      'Content-Length': data.length,
      'Cache-Control': isServiceWorker
        ? 'no-cache'
        : ext === '.svg' || ext === '.png' || ext === '.webp' || ext === '.ico' || ext === '.woff2'
        ? 'public, max-age=300'
        : 'no-store',
    };
    if (isServiceWorker) {
      headers['Service-Worker-Allowed'] = '/';
    }

    res.writeHead(200, headers);
    if (method === 'HEAD') {
      res.end();
    } else {
      res.end(data);
    }
    return true;
  } catch (err) {
    debugLog('serveStaticAsset', err);
    return false;
  }
}

/**
 * SSE Broadcast Hub for live telemetry pushes on /api/stream and /api/events.
 * Enforces a hard upper bound on concurrent connected clients and supports revoking LAN viewers.
 * @param {number} [heartbeatMs]
 * @param {number} [maxClients]
 * @param {{ transformForLan?: (eventName: string, payload: object) => object | null | undefined }} [hubOpts]
 */
export function createSseHub(heartbeatMs = 15000, maxClients = 16, hubOpts = {}) {
  const clients = new Map(); // res -> { isLan: boolean, masked?: boolean }, masked only when the client asked for one or the other
  const transformForLan =
    typeof hubOpts?.transformForLan === 'function' ? hubOpts.transformForLan : null;
  const coverFor =
    typeof hubOpts?.coverFor === 'function' ? hubOpts.coverFor : (eventName, { isLan }) => (isLan ? forPairedViewer : maskPrivate);
  const onClientChange =
    typeof hubOpts?.onClientChange === 'function' ? hubOpts.onClientChange : null;

  const notifyChange = () => {
    if (!onClientChange) return;
    try {
      onClientChange(clients.size);
    } catch (err) {
      debugLog('sseOnClientChange', err);
    }
  };

  const heartbeat = setInterval(() => {
    let removed = false;
    for (const res of clients.keys()) {
      if (res.writableEnded || res.destroyed) {
        if (clients.delete(res)) removed = true;
        continue;
      }
      try {
        res.write(':ping\n\n');
      } catch (err) {
        debugLog('sseHeartbeat', err);
        if (clients.delete(res)) removed = true;
      }
    }
    if (removed) notifyChange();
  }, heartbeatMs);
  if (typeof heartbeat.unref === 'function') heartbeat.unref();

  function addClient(req, res, initialPayload = {}, opts = {}) {
    for (const c of clients.keys()) {
      if (c.writableEnded || c.destroyed) clients.delete(c);
    }
    if (clients.size >= maxClients) {
      sendProblem(res, 503, 'Service Unavailable', `Too many concurrent SSE clients (max ${maxClients})`);
      return false;
    }

    const isLan = Boolean(opts.isLan);
    const viewer = { isLan, masked: opts.masked };
    const connectPayload =
      isLan && transformForLan ? transformForLan('connected', initialPayload) : initialPayload;

    req.socket?.setTimeout?.(0);
    res.writeHead(200, {
      ...SECURITY_HEADERS,
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-cache, no-transform',
      Connection: 'keep-alive',
      'X-Accel-Buffering': 'no',
    });
    res.write(':ok\n\n');
    const safeInitial =
      connectPayload && typeof connectPayload === 'object' ? connectPayload : {};
    res.write(
      `event: connected\ndata: ${JSON.stringify(coverFor('connected', viewer)({ ts: new Date().toISOString(), ...safeInitial }))}\n\n`
    );
    clients.set(res, viewer);
    notifyChange();

    const cleanup = () => {
      if (clients.delete(res)) {
        notifyChange();
      }
    };
    req.on('close', cleanup);
    req.on('aborted', cleanup);
    res.on('close', cleanup);
    res.on('error', cleanup);
    return true;
  }

  function broadcast(eventName, payload = {}) {
    if (clients.size === 0) return 0;
    const ts = new Date().toISOString();
    const localFrames = new Map(); // one per answer to "masked?"
    let lanFrameResolved = false;
    let lanFrame = null;
    let sent = 0;
    let removed = false;
    for (const [res, meta] of clients.entries()) {
      if (res.writableEnded || res.destroyed) {
        if (clients.delete(res)) removed = true;
        continue;
      }
      let frame;
      if (meta.isLan && transformForLan) {
        if (!lanFrameResolved) {
          lanFrameResolved = true;
          const redacted = transformForLan(eventName, payload);
          if (redacted !== null && redacted !== undefined && typeof redacted === 'object') {
            lanFrame = `event: ${eventName}\ndata: ${JSON.stringify(coverFor(eventName, meta)({ ts, ...redacted }))}\n\n`;
          }
        }
        if (lanFrame === null) continue;
        frame = lanFrame;
      } else {
        if (!localFrames.has(meta.masked)) {
          localFrames.set(meta.masked, `event: ${eventName}\ndata: ${JSON.stringify(coverFor(eventName, meta)({ ts, ...payload }))}\n\n`);
        }
        frame = localFrames.get(meta.masked);
      }
      try {
        res.write(frame);
        sent += 1;
      } catch (err) {
        debugLog('sseBroadcast', err);
        if (clients.delete(res)) removed = true;
      }
    }
    if (removed) notifyChange();
    return sent;
  }

  function closeLanClients() {
    let closedCount = 0;
    for (const [res, meta] of clients.entries()) {
      if (!meta.isLan) continue;
      clients.delete(res);
      closedCount += 1;
      try {
        res.end();
      } catch (err) {
        debugLog('sseCloseLan', err);
      }
    }
    if (closedCount > 0) notifyChange();
    return closedCount;
  }

  function closeAll() {
    clearInterval(heartbeat);
    for (const res of clients.keys()) {
      try {
        res.end();
      } catch (err) {
        debugLog('sseClose', err);
      }
    }
    clients.clear();
  }

  return {
    addClient,
    broadcast,
    closeLanClients,
    closeAll,
    get clientCount() {
      return clients.size;
    },
    get maxClients() {
      return maxClients;
    },
  };
}

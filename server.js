'use strict';

const http = require('node:http');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { Monitor } = require('./lib/monitor');

const requestedPort = Number.parseInt(process.env.NETWATCH_PORT ?? '', 10);
const PORT = Number.isFinite(requestedPort) && requestedPort > 0 && requestedPort < 65536 ? requestedPort : 4177;
const HOST = process.env.NETWATCH_HOST || '127.0.0.1';
const requestedPoll = Number.parseInt(process.env.NETWATCH_POLL_MS ?? '', 10);
const POLL_MS = Number.isFinite(requestedPoll) && requestedPoll >= 1000 ? requestedPoll : 2500;
const PUBLIC_DIR = path.join(__dirname, 'public');

// The dashboard is a local page, but "local" is not a security boundary on its
// own: a site you visit can point its own hostname at 127.0.0.1 (DNS rebinding)
// and become same-origin with this server, and a plain cross-site POST needs no
// preflight. So every request has to name a loopback host, a mutation may not
// carry a foreign Origin, and the API wants a token that only this run knows.
const TOKEN = crypto.randomBytes(24).toString('hex');
const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '[::1]']);
const HOST_IS_LOOPBACK = LOOPBACK_HOSTS.has(HOST.toLowerCase());
const HOST_IS_WILDCARD = HOST === '0.0.0.0' || HOST === '::' || HOST === '';
let originSet = null;

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon',
  '.json': 'application/json; charset=utf-8'
};

// Scanning costs a process spawn per tick, so when nobody has the dashboard
// open the monitor slows down instead of burning CPU in the background. It
// still keeps learning, and the next request or stream resumes full speed.
const IDLE_MS = Math.max(POLL_MS * 4, 10_000);
const IDLE_AFTER = 30_000;

const monitor = new Monitor({ pollMs: POLL_MS });
const clients = new Set();
let lastActivity = Date.now();
let tickTimer = null;

function sendJson(res, status, body) {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(payload),
    'Cache-Control': 'no-store'
  });
  res.end(payload);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let data = '';
    let size = 0;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > 64 * 1024) {
        reject(new Error('request body too large'));
        req.destroy();
        return;
      }
      data += chunk;
    });
    req.on('end', () => {
      if (!data) return resolve({});
      try {
        resolve(JSON.parse(data));
      } catch {
        reject(new Error('invalid JSON body'));
      }
    });
    req.on('error', reject);
  });
}

/* ------------------------------------------------------------------ guards */

function boundPort() {
  const address = server.address();
  return typeof address === 'object' && address ? address.port : PORT;
}

function namesAllowed() {
  const names = new Set(LOOPBACK_HOSTS);
  // A deliberate NETWATCH_HOST override still works; the wildcard case cannot
  // be checked by name, and the token is what protects it.
  if (!HOST_IS_LOOPBACK && !HOST_IS_WILDCARD) names.add(HOST.toLowerCase());
  return names;
}

function splitHost(value) {
  if (!value) return null;
  const match = /^(\[[0-9a-fA-F:.]+\]|[^:\s]+)(?::(\d+))?$/.exec(value.trim());
  if (!match) return null;
  return { name: match[1].toLowerCase(), port: match[2] ? Number(match[2]) : null };
}

// A rebinding page asks for http://its-own-name:4177, so the Host it sends is
// the one thing it cannot make look local.
function hostAllowed(req) {
  if (HOST_IS_WILDCARD) return true;
  const host = splitHost(req.headers.host);
  if (!host) return false;
  if (!namesAllowed().has(host.name)) return false;
  return host.port === null || host.port === boundPort();
}

function originsAllowed() {
  if (originSet) return originSet;
  const port = boundPort();
  originSet = new Set([...namesAllowed()].map((name) => `http://${name}:${port}`));
  return originSet;
}

function originAllowed(req) {
  const origin = req.headers.origin;
  if (!origin) return true; // curl and other non-browser clients send none
  return originsAllowed().has(String(origin).toLowerCase());
}

function tokenOk(req, url) {
  const given = req.headers['x-aw-token'] || url.searchParams.get('t') || '';
  if (typeof given !== 'string' || given.length !== TOKEN.length) return false;
  return crypto.timingSafeEqual(Buffer.from(given), Buffer.from(TOKEN));
}

function forbid(res, reason) {
  res.writeHead(403, { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(`Forbidden: ${reason}`);
}

function broadcast() {
  if (!clients.size) return;
  const payload = `data: ${JSON.stringify(monitor.snapshot)}\n\n`;
  for (const res of clients) {
    try {
      res.write(payload);
    } catch {
      clients.delete(res);
    }
  }
}

// User actions always reach the browser; scans only do when something changed.
function publish() {
  monitor.takeViewChange();
  broadcast();
}

function openStream(req, res) {
  res.writeHead(200, {
    'Content-Type': 'text/event-stream; charset=utf-8',
    'Cache-Control': 'no-store, no-transform',
    Connection: 'keep-alive',
    'X-Accel-Buffering': 'no'
  });
  res.write(`retry: 2000\n\n`);
  res.write(`data: ${JSON.stringify(monitor.snapshot)}\n\n`);
  clients.add(res);
  // A tab opened during the idle window should not wait for the slow tick.
  lastActivity = Date.now();
  monitor.tick().then(() => {
    if (monitor.takeViewChange()) broadcast();
  });
  const beat = setInterval(() => {
    try {
      res.write(': ping\n\n');
    } catch {
      clearInterval(beat);
    }
  }, 15000);
  req.on('close', () => {
    clearInterval(beat);
    clients.delete(res);
  });
}

function serveStatic(req, res, pathname) {
  const rel = pathname === '/' ? 'index.html' : decodeURIComponent(pathname).replace(/^\/+/, '');
  const target = path.normalize(path.join(PUBLIC_DIR, rel));
  if (!target.startsWith(PUBLIC_DIR)) {
    res.writeHead(403).end('Forbidden');
    return;
  }
  fs.readFile(target, (err, buf) => {
    if (err) {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' }).end('Not found');
      return;
    }
    res.writeHead(200, {
      'Content-Type': MIME[path.extname(target).toLowerCase()] || 'application/octet-stream',
      'Content-Length': buf.length,
      'Cache-Control': 'no-store'
    });
    res.end(buf);
  });
}

async function handle(req, res) {
  const url = new URL(req.url, 'http://localhost');
  const { pathname } = url;

  if (!hostAllowed(req)) return forbid(res, 'host is not loopback');
  if (!originAllowed(req)) return forbid(res, 'origin is not this dashboard');

  // Only a page served from here can read the token, and only a request that
  // already carries it reaches the API.
  if (pathname === '/api/session' && req.method === 'GET') {
    return sendJson(res, 200, { token: TOKEN, pollMs: POLL_MS });
  }
  if (pathname.startsWith('/api/') && !tokenOk(req, url)) {
    return sendJson(res, 403, { error: 'missing or invalid session token' });
  }

  lastActivity = Date.now();

  if (pathname === '/api/state' && req.method === 'GET') {
    return sendJson(res, 200, monitor.snapshot);
  }
  if (pathname === '/api/stream' && req.method === 'GET') {
    return openStream(req, res);
  }

  if (req.method === 'POST' && pathname.startsWith('/api/')) {
    let body = {};
    try {
      body = await readBody(req);
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }

    if (pathname === '/api/trust') {
      const state = monitor.trust(String(body.ip || ''));
      publish();
      return sendJson(res, 200, state);
    }
    if (pathname === '/api/untrust') {
      const state = monitor.untrust(String(body.ip || ''));
      publish();
      return sendJson(res, 200, state);
    }
    if (pathname === '/api/ack') {
      const state = monitor.acknowledge(String(body.key || ''));
      publish();
      return sendJson(res, 200, state);
    }
    if (pathname === '/api/alerts/clear') {
      const state = monitor.clearFeed();
      publish();
      return sendJson(res, 200, state);
    }
    if (pathname === '/api/baseline') {
      const state = monitor.baselineNow();
      publish();
      return sendJson(res, 200, state);
    }
    return sendJson(res, 404, { error: 'unknown action' });
  }

  if (req.method === 'GET' || req.method === 'HEAD') {
    return serveStatic(req, res, pathname);
  }

  res.writeHead(405, { 'Content-Type': 'text/plain; charset=utf-8' }).end('Method not allowed');
}

const server = http.createServer((req, res) => {
  handle(req, res).catch((err) => {
    console.error('[netwatch] request failed:', err);
    if (!res.headersSent) sendJson(res, 500, { error: 'internal error' });
    else res.end();
  });
});

async function loop() {
  await monitor.tick();
  // Nothing new to show means nothing on the wire.
  if (monitor.takeViewChange()) broadcast();
  const idle = clients.size === 0 && Date.now() - lastActivity > IDLE_AFTER;
  tickTimer = setTimeout(loop, idle ? IDLE_MS : POLL_MS);
  tickTimer.unref?.();
}

server.listen(PORT, HOST, () => {
  const address = server.address();
  const boundPort = typeof address === 'object' && address ? address.port : PORT;
  lastActivity = Date.now();
  loop();
  console.log(
    `[netwatch] listening on http://${HOST}:${boundPort} (pid ${process.pid}, poll ${POLL_MS}ms, idle ${IDLE_MS}ms, api token required)`
  );
});

for (const signal of ['SIGINT', 'SIGTERM']) {
  process.on(signal, () => {
    if (tickTimer) clearTimeout(tickTimer);
    monitor.save();
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(0), 800).unref();
  });
}

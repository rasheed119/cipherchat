// CipherChat relay.
// It forwards opaque, client-encrypted blobs between members of a room and
// keeps a short in-memory backlog so late joiners can catch up. It never sees
// keys or plaintext: room ids are hashes of the room key, and every message
// body is AES-GCM ciphertext produced in the browser.

import http from 'node:http';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { WebSocketServer } from 'ws';

const PORT = Number(process.env.PORT) || 8080;
const CLIENT_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../client');

// A 1.5 MB GIF grows to ~2.7 MB after JSON + base64 + encryption + base64url.
const MAX_MESSAGE_BYTES = 3 * 1024 * 1024;  // one encrypted chat message
const HISTORY_PER_ROOM = 200;               // ciphertext backlog per room (count)
const HISTORY_BYTES_PER_ROOM = 20 * 1024 * 1024;
const HISTORY_BYTES_TOTAL = 150 * 1024 * 1024; // keeps a 512 MB free instance safe
const HISTORY_TTL_MS = 24 * 60 * 60 * 1000;
const RATE_LIMIT = { tokens: 20, refillPerSec: 5 };
const BYTE_LIMIT = { bytes: 6 * 1024 * 1024, refillPerSec: 512 * 1024 };
let totalHistoryBytes = 0;
const ROOM_ID = /^[a-f0-9]{32}$/;

/** @type {Map<string, {members: Set<import('ws').WebSocket>, history: {ts:number,data:string}[]}>} */
const rooms = new Map();

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json',
  '.webmanifest': 'application/manifest+json',
  '.png': 'image/png',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon',
};

const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'X-Frame-Options': 'DENY',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
};

async function serveStatic(req, res) {
  const url = new URL(req.url, 'http://x');
  if (url.pathname === '/healthz') {
    res.writeHead(200, { 'Content-Type': 'application/json', ...SECURITY_HEADERS });
    res.end(JSON.stringify({ ok: true, rooms: rooms.size, historyMB: +(totalHistoryBytes / 1048576).toFixed(1) }));
    return;
  }
  let rel = decodeURIComponent(url.pathname);
  if (rel.endsWith('/')) rel += 'index.html';
  const file = path.resolve(CLIENT_DIR, '.' + rel);
  if (!file.startsWith(CLIENT_DIR + path.sep)) {
    res.writeHead(403).end();
    return;
  }
  try {
    const body = await fs.readFile(file);
    const ext = path.extname(file);
    // App code must always be revalidated, or an old app.js can pair with a new index.html.
    // Only icons are safe to cache for a while.
    const longCache = rel.startsWith('/icons/');
    res.writeHead(200, {
      'Content-Type': MIME[ext] || 'application/octet-stream',
      'Cache-Control': longCache ? 'public, max-age=86400' : 'no-cache',
      ...SECURITY_HEADERS,
    });
    res.end(body);
  } catch {
    res.writeHead(404, { 'Content-Type': 'text/plain', ...SECURITY_HEADERS }).end('Not found');
  }
}

function getRoom(id) {
  let room = rooms.get(id);
  if (!room) {
    room = { members: new Set(), history: [], bytes: 0 };
    rooms.set(id, room);
  }
  return room;
}

function dropOldest(room) {
  const item = room.history.shift();
  room.bytes -= item.data.length;
  totalHistoryBytes -= item.data.length;
}

function pruneHistory(room) {
  const cutoff = Date.now() - HISTORY_TTL_MS;
  while (room.history.length && room.history[0].ts < cutoff) dropOldest(room);
  while (room.history.length > HISTORY_PER_ROOM || room.bytes > HISTORY_BYTES_PER_ROOM) dropOldest(room);
}

// When the whole server is over budget, evict the oldest backlog first.
function pruneGlobal() {
  while (totalHistoryBytes > HISTORY_BYTES_TOTAL) {
    let oldest = null;
    for (const room of rooms.values()) {
      if (room.history.length && (!oldest || room.history[0].ts < oldest.history[0].ts)) oldest = room;
    }
    if (!oldest) break;
    dropOldest(oldest);
  }
}

function send(ws, obj) {
  if (ws.readyState === ws.OPEN) ws.send(JSON.stringify(obj));
}

function broadcastPresence(room) {
  for (const m of room.members) send(m, { t: 'presence', n: room.members.size });
}

const server = http.createServer(serveStatic);
const wss = new WebSocketServer({ server, path: '/ws', maxPayload: MAX_MESSAGE_BYTES + 1024 });

wss.on('connection', (ws) => {
  ws.isAlive = true;
  ws.roomId = null;
  ws.bucket = { tokens: RATE_LIMIT.tokens, bytes: BYTE_LIMIT.bytes, last: Date.now() };
  ws.on('pong', () => { ws.isAlive = true; });

  ws.on('message', (raw) => {
    // Token buckets per connection: one for message count, one for bytes.
    const now = Date.now();
    const b = ws.bucket;
    const elapsed = (now - b.last) / 1000;
    b.tokens = Math.min(RATE_LIMIT.tokens, b.tokens + elapsed * RATE_LIMIT.refillPerSec);
    b.bytes = Math.min(BYTE_LIMIT.bytes, b.bytes + elapsed * BYTE_LIMIT.refillPerSec);
    b.last = now;
    if (b.tokens < 1 || b.bytes < raw.length) return send(ws, { t: 'error', error: 'rate_limited' });
    b.tokens -= 1;
    b.bytes -= raw.length;

    let msg;
    try { msg = JSON.parse(raw.toString()); } catch { return; }

    if (msg.t === 'join' && typeof msg.room === 'string' && ROOM_ID.test(msg.room)) {
      if (ws.roomId) leave(ws);
      const room = getRoom(msg.room);
      ws.roomId = msg.room;
      room.members.add(ws);
      pruneHistory(room);
      send(ws, { t: 'history', items: room.history });
      broadcastPresence(room);
      return;
    }

    if (msg.t === 'msg' && ws.roomId && typeof msg.data === 'string') {
      if (msg.data.length > MAX_MESSAGE_BYTES) return send(ws, { t: 'error', error: 'too_large' });
      const room = rooms.get(ws.roomId);
      if (!room) return;
      const item = { ts: Date.now(), data: msg.data };
      room.history.push(item);
      room.bytes += item.data.length;
      totalHistoryBytes += item.data.length;
      pruneHistory(room);
      pruneGlobal();
      for (const m of room.members) send(m, { t: 'msg', ...item });
    }
  });

  ws.on('close', () => leave(ws));
});

function leave(ws) {
  const id = ws.roomId;
  const room = id && rooms.get(id);
  ws.roomId = null;
  if (!room) return;
  room.members.delete(ws);
  if (room.members.size === 0 && room.history.length === 0) rooms.delete(id);
  else broadcastPresence(room);
}

// Drop dead sockets, and forget rooms whose backlog has expired.
setInterval(() => {
  for (const ws of wss.clients) {
    if (!ws.isAlive) { ws.terminate(); continue; }
    ws.isAlive = false;
    ws.ping();
  }
  for (const [id, room] of rooms) {
    pruneHistory(room);
    if (room.members.size === 0 && room.history.length === 0) rooms.delete(id);
  }
}, 30_000).unref();

server.listen(PORT, () => console.log(`CipherChat relay on http://localhost:${PORT}`));

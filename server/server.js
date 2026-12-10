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

const MAX_MESSAGE_BYTES = 16 * 1024;      // one encrypted chat message
const HISTORY_PER_ROOM = 200;             // ciphertext backlog per room
const HISTORY_TTL_MS = 24 * 60 * 60 * 1000;
const RATE_LIMIT = { tokens: 20, refillPerSec: 5 };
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
    res.end(JSON.stringify({ ok: true, rooms: rooms.size }));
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
    const noCache = ext === '.html' || rel === '/sw.js' || rel === '/config.js';
    res.writeHead(200, {
      'Content-Type': MIME[ext] || 'application/octet-stream',
      'Cache-Control': noCache ? 'no-cache' : 'public, max-age=3600',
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
    room = { members: new Set(), history: [] };
    rooms.set(id, room);
  }
  return room;
}

function pruneHistory(room) {
  const cutoff = Date.now() - HISTORY_TTL_MS;
  while (room.history.length && room.history[0].ts < cutoff) room.history.shift();
  while (room.history.length > HISTORY_PER_ROOM) room.history.shift();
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
  ws.bucket = { tokens: RATE_LIMIT.tokens, last: Date.now() };
  ws.on('pong', () => { ws.isAlive = true; });

  ws.on('message', (raw) => {
    // Token bucket rate limit per connection.
    const now = Date.now();
    const b = ws.bucket;
    b.tokens = Math.min(RATE_LIMIT.tokens, b.tokens + ((now - b.last) / 1000) * RATE_LIMIT.refillPerSec);
    b.last = now;
    if (b.tokens < 1) return send(ws, { t: 'error', error: 'rate_limited' });
    b.tokens -= 1;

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

    if (msg.t === 'msg' && ws.roomId && typeof msg.data === 'string' && msg.data.length <= MAX_MESSAGE_BYTES) {
      const room = rooms.get(ws.roomId);
      if (!room) return;
      const item = { ts: Date.now(), data: msg.data };
      room.history.push(item);
      pruneHistory(room);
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

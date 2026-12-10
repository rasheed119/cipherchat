// CipherChat server: accounts, contacts and end-to-end encrypted 1:1 chats.
//
// It stores users and conversations in MongoDB and relays/stores message
// *ciphertext*. Each message is encrypted in the browser with an AES-GCM-256
// key derived (ECDH P-256 + HKDF) from the two participants' private keys,
// which never leave their devices in plain form. The server cannot read them.

import http from 'node:http';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { WebSocketServer } from 'ws';
import { connect, col, oid, db } from './db.js';
import {
  hashPassword, verifyPassword, createSession, deleteSession, userForToken, verifyGoogleToken, sha256,
} from './auth.js';
import {
  vapidKeys, cleanSubscription, saveSubscription, removeSubscription, removeSessionSubscriptions, notify,
} from './push.js';

const PORT = Number(process.env.PORT) || 8080;
const CLIENT_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../client');
const GOOGLE_CLIENT_ID = process.env.GOOGLE_CLIENT_ID || '';
const CORS_ORIGINS = new Set((process.env.CORS_ORIGINS || 'https://cipherchat-rose.vercel.app')
  .split(',').map((s) => s.trim()).filter(Boolean));

// A 1.5 MB GIF grows to ~2.7 MB after JSON + base64 + encryption + base64url.
const MAX_MESSAGE_BYTES = 3 * 1024 * 1024;
const PREVIEW_BYTES = 4096;
const RATE_LIMIT = { tokens: 20, refillPerSec: 5 };
const BYTE_LIMIT = { bytes: 6 * 1024 * 1024, refillPerSec: 512 * 1024 };

const EMAIL = /^[^\s@]{1,64}@[^\s@]{1,190}\.[^\s@]{2,63}$/;
const PUBLIC_KEY = /^[A-Za-z0-9_-]{87}$/;           // raw P-256 point, 65 bytes
const B64URL = /^[A-Za-z0-9_-]+$/;
const AVATAR_MAX_BYTES = 200 * 1024;

/** Content type from magic bytes; only formats browsers render safely as <img>. */
function imageType(b) {
  if (b.length > 3 && b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) return 'image/jpeg';
  if (b.length > 8 && b.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))) return 'image/png';
  if (b.length > 12 && b.toString('latin1', 0, 4) === 'RIFF' && b.toString('latin1', 8, 12) === 'WEBP') return 'image/webp';
  return null;
}
const CLIENT_ID = /^[A-Za-z0-9_-]{8,40}$/;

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

// ---- helpers ---------------------------------------------------------------

class HttpError extends Error {
  constructor(status, code, message) { super(message || code); this.status = status; this.code = code; }
}

function json(res, status, body, extra = {}) {
  res.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...SECURITY_HEADERS, ...extra });
  res.end(JSON.stringify(body));
}

async function readJson(req, limit = 16 * 1024) {
  const chunks = [];
  let n = 0;
  for await (const c of req) {
    n += c.length;
    if (n > limit) throw new HttpError(413, 'too_large');
    chunks.push(c);
  }
  if (!n) return {};
  try { return JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch { throw new HttpError(400, 'bad_json'); }
}

const str = (v, max) => (typeof v === 'string' ? v.trim().slice(0, max) : '');
const normEmail = (v) => str(v, 254).toLowerCase();

function clientIp(req) {
  return String(req.headers['x-forwarded-for'] || '').split(',')[0].trim() || req.socket.remoteAddress || '';
}

// Login/registration throttle per IP: 10 attempts, refilled at one per 30 s.
const authBuckets = new Map();
function throttleAuth(req) {
  const ip = clientIp(req);
  const now = Date.now();
  const b = authBuckets.get(ip) || { tokens: 10, last: now };
  b.tokens = Math.min(10, b.tokens + (now - b.last) / 30_000);
  b.last = now;
  authBuckets.set(ip, b);
  if (b.tokens < 1) throw new HttpError(429, 'too_many_attempts', 'Too many attempts. Wait a minute and try again.');
  b.tokens -= 1;
}

const sockets = new Map(); // userId -> Set<WebSocket>
const isOnline = (id) => sockets.has(String(id));
// Someone with the app open in front of them doesn't need a push notification.
const isWatching = (id) => [...(sockets.get(String(id)) || [])].some((ws) => ws.visible);

function publicUser(u) {
  return {
    id: String(u._id), name: u.name, email: u.email, publicKey: u.publicKey || null,
    google: !!u.googleSub, online: isOnline(u._id), lastSeen: u.lastSeen?.getTime() ?? null,
    avatar: u.avatarV || null, // version stamp; the image itself is fetched from /api/users/:id/avatar
  };
}

function selfUser(u) {
  return { ...publicUser(u), keyBackup: u.keyBackup || null };
}

function messageOut(m) {
  return {
    id: String(m._id), conv: String(m.conv), from: String(m.from), clientId: m.clientId, data: m.data,
    ts: m.ts.getTime(), deliveredAt: m.deliveredAt?.getTime() ?? null, readAt: m.readAt?.getTime() ?? null,
  };
}

function pushTo(userId, obj) {
  const set = sockets.get(String(userId));
  if (!set) return false;
  const s = JSON.stringify(obj);
  for (const ws of set) if (ws.readyState === ws.OPEN) ws.send(s);
  return true;
}

async function contactsOf(userId) {
  const convs = await col('conversations').find({ members: userId }, { projection: { members: 1 } }).limit(1000).toArray();
  return convs.map((c) => c.members.find((m) => !m.equals(userId))).filter(Boolean);
}

async function broadcastPresence(user, online) {
  const lastSeen = user.lastSeen?.getTime() ?? Date.now();
  for (const c of await contactsOf(user._id)) pushTo(c, { t: 'presence', user: String(user._id), online, lastSeen });
}

async function broadcastProfile(u) {
  const ev = { t: 'profile', user: String(u._id), name: u.name, avatar: u.avatarV || null };
  for (const c of await contactsOf(u._id)) pushTo(c, ev);
  pushTo(u._id, ev);
}

async function loadConversation(user, convId) {
  const id = oid(convId);
  const conv = id && await col('conversations').findOne({ _id: id, members: user._id });
  if (!conv) throw new HttpError(404, 'not_found', 'Conversation not found');
  return conv;
}

const peerOf = (conv, user) => conv.members.find((m) => !m.equals(user._id));

async function conversationOut(conv, user, peerDoc) {
  const peer = peerDoc || await col('users').findOne({ _id: peerOf(conv, user) });
  return {
    id: String(conv._id), peer: peer ? publicUser(peer) : null,
    last: conv.last ? {
      from: String(conv.last.from), ts: conv.last.ts.getTime(), clientId: conv.last.clientId, data: conv.last.data || null,
    } : null,
    unread: conv.unread?.[String(user._id)] || 0, updatedAt: conv.updatedAt.getTime(),
  };
}

async function markRead(user, conv) {
  const now = new Date();
  const r = await col('messages').updateMany({ conv: conv._id, to: user._id, readAt: null }, { $set: { readAt: now } });
  await col('messages').updateMany({ conv: conv._id, to: user._id, deliveredAt: null }, { $set: { deliveredAt: now } });
  await col('conversations').updateOne({ _id: conv._id }, { $set: { [`unread.${user._id}`]: 0 } });
  if (r.modifiedCount) pushTo(peerOf(conv, user), { t: 'read', conv: String(conv._id), at: now.getTime() });
}

// Per-user send budget (messages and bytes), shared by all of a user's devices.
const sendBuckets = new Map();
function takeSendToken(userId, size) {
  const id = String(userId);
  const now = Date.now();
  const b = sendBuckets.get(id) || { tokens: RATE_LIMIT.tokens, bytes: BYTE_LIMIT.bytes, last: now };
  const elapsed = (now - b.last) / 1000;
  b.tokens = Math.min(RATE_LIMIT.tokens, b.tokens + elapsed * RATE_LIMIT.refillPerSec);
  b.bytes = Math.min(BYTE_LIMIT.bytes, b.bytes + elapsed * BYTE_LIMIT.refillPerSec);
  b.last = now;
  sendBuckets.set(id, b);
  if (b.tokens < 1 || b.bytes < size) return false;
  b.tokens -= 1;
  b.bytes -= size;
  return true;
}

/** Stores one encrypted message and delivers it. Idempotent on (sender, clientId). */
async function storeMessage(user, convId, clientId, data) {
  if (!CLIENT_ID.test(clientId || '')) throw new HttpError(400, 'bad_message');
  if (typeof data !== 'string' || !B64URL.test(data) || data.length < 40) throw new HttpError(400, 'bad_message');
  if (data.length > MAX_MESSAGE_BYTES) throw new HttpError(413, 'too_large');
  if (!takeSendToken(user._id, data.length)) throw new HttpError(429, 'rate_limited', 'Slow down a little');
  const conv = await loadConversation(user, convId);
  const to = peerOf(conv, user);
  const now = new Date();
  const doc = {
    conv: conv._id, from: user._id, to, clientId, data, ts: now,
    deliveredAt: isOnline(to) ? now : null, readAt: null,
  };
  try {
    const r = await col('messages').insertOne(doc);
    doc._id = r.insertedId;
  } catch (e) {
    if (e.code !== 11000) throw e;
    const existing = await col('messages').findOne({ from: user._id, clientId });
    if (!existing || !existing.conv.equals(conv._id)) throw new HttpError(409, 'duplicate');
    return { message: messageOut(existing), duplicate: true };
  }
  await col('conversations').updateOne({ _id: conv._id }, {
    // Small (text) ciphertexts ride along for the chat-list preview; big GIFs don't.
    $set: { updatedAt: now, last: { from: user._id, ts: now, clientId, data: data.length <= PREVIEW_BYTES ? data : null } },
    $inc: { [`unread.${to}`]: 1 },
  });
  const out = messageOut(doc);
  pushTo(to, { t: 'msg', message: out });
  pushTo(user._id, { t: 'msg', message: out });
  if (!isWatching(to)) {
    // Fire and forget: the push carries ciphertext only; the recipient's device decrypts it.
    notify(to, {
      t: 'msg', conv: out.conv, to: String(to), from: out.from, fromName: user.name,
      peerKey: user.publicKey || null, clientId, data: data.length <= 2000 ? data : null, ts: out.ts,
    });
  }
  return { message: out };
}

// ---- REST API ---------------------------------------------------------------

async function authed(req) {
  const m = /^Bearer (.+)$/.exec(req.headers.authorization || '');
  const user = m && await userForToken(m[1]);
  if (!user) throw new HttpError(401, 'unauthorized', 'Please sign in again');
  return user;
}

async function api(req, res, url) {
  const p = url.pathname;
  const method = req.method;

  if (p === '/api/config' && method === 'GET') {
    return json(res, 200, { googleClientId: GOOGLE_CLIENT_ID || null });
  }

  if (p === '/api/auth/register' && method === 'POST') {
    throttleAuth(req);
    const body = await readJson(req);
    const email = normEmail(body.email);
    const name = str(body.name, 60);
    const password = typeof body.password === 'string' ? body.password : '';
    if (!EMAIL.test(email)) throw new HttpError(400, 'bad_email', 'Enter a valid email address');
    if (!name) throw new HttpError(400, 'bad_name', 'Enter your name');
    if (password.length < 8 || password.length > 200) throw new HttpError(400, 'bad_password', 'Password must be at least 8 characters');
    const now = new Date();
    const user = { email, name, passwordHash: await hashPassword(password), createdAt: now, lastSeen: now };
    try {
      user._id = (await col('users').insertOne(user)).insertedId;
    } catch (e) {
      if (e.code === 11000) throw new HttpError(409, 'email_taken', 'An account with this email already exists');
      throw e;
    }
    return json(res, 201, { token: await createSession(user._id), user: selfUser(user) });
  }

  if (p === '/api/auth/login' && method === 'POST') {
    throttleAuth(req);
    const body = await readJson(req);
    const user = await col('users').findOne({ email: normEmail(body.email) });
    const ok = await verifyPassword(typeof body.password === 'string' ? body.password : '', user?.passwordHash);
    if (!user || !ok) {
      const googleOnly = user && !user.passwordHash && user.googleSub;
      throw new HttpError(401, 'bad_credentials', googleOnly ? 'This account uses Google sign-in' : 'Wrong email or password');
    }
    return json(res, 200, { token: await createSession(user._id), user: selfUser(user) });
  }

  if (p === '/api/auth/google' && method === 'POST') {
    throttleAuth(req);
    const body = await readJson(req);
    const claims = await verifyGoogleToken(body.credential, GOOGLE_CLIENT_ID);
    const email = normEmail(claims.email);
    let user = await col('users').findOne({ googleSub: claims.sub });
    if (!user) {
      const existing = await col('users').findOne({ email });
      if (existing) {
        // Email sign-ups aren't email-verified, so never merge them silently into a Google login.
        throw new HttpError(409, 'email_taken', 'This email is registered with a password. Sign in with email and password.');
      }
      const now = new Date();
      user = { email, name: str(claims.name, 60) || email.split('@')[0], googleSub: claims.sub, createdAt: now, lastSeen: now };
      user._id = (await col('users').insertOne(user)).insertedId;
    }
    return json(res, 200, { token: await createSession(user._id), user: selfUser(user) });
  }

  if (p === '/api/auth/logout' && method === 'POST') {
    const m = /^Bearer (.+)$/.exec(req.headers.authorization || '');
    if (m) await removeSessionSubscriptions(sha256(m[1]));
    await deleteSession(m?.[1]);
    return json(res, 200, { ok: true });
  }

  const user = await authed(req);

  // Push notifications
  if (p === '/api/push/key' && method === 'GET') {
    return json(res, 200, { publicKey: (await vapidKeys()).publicKey });
  }
  if (p === '/api/push/subscribe' && method === 'POST') {
    const sub = cleanSubscription(await readJson(req));
    if (!sub) throw new HttpError(400, 'bad_subscription', 'This browser gave an unsupported push subscription');
    const token = /^Bearer (.+)$/.exec(req.headers.authorization)[1];
    await saveSubscription(user._id, sha256(token), sub);
    return json(res, 200, { ok: true });
  }
  if (p === '/api/push/unsubscribe' && method === 'POST') {
    const body = await readJson(req);
    if (typeof body.endpoint === 'string') await removeSubscription(user._id, body.endpoint);
    return json(res, 200, { ok: true });
  }

  // Profile photo: a small square image (the client resizes it to 256x256).
  if (p === '/api/me/avatar' && method === 'PUT') {
    const body = await readJson(req, AVATAR_MAX_BYTES * 2);
    let bytes;
    try { bytes = Buffer.from(String(body.data || ''), 'base64'); } catch { bytes = Buffer.alloc(0); }
    const type = imageType(bytes);
    if (!type) throw new HttpError(400, 'bad_image', 'Use a JPEG, PNG or WebP image');
    if (bytes.length > AVATAR_MAX_BYTES) throw new HttpError(413, 'too_large', 'That image is too large');
    const avatarV = Date.now();
    await col('avatars').replaceOne({ _id: user._id }, { _id: user._id, type, data: bytes, updatedAt: new Date() }, { upsert: true });
    await col('users').updateOne({ _id: user._id }, { $set: { avatarV } });
    const updated = { ...user, avatarV };
    await broadcastProfile(updated);
    return json(res, 200, { user: selfUser(updated) });
  }

  if (p === '/api/me/avatar' && method === 'DELETE') {
    await col('avatars').deleteOne({ _id: user._id });
    await col('users').updateOne({ _id: user._id }, { $unset: { avatarV: '' } });
    const updated = { ...user, avatarV: null };
    await broadcastProfile(updated);
    return json(res, 200, { user: selfUser(updated) });
  }

  let am;
  if ((am = /^\/api\/users\/([a-f0-9]{24})\/avatar$/.exec(p)) && method === 'GET') {
    // Only you and people you have a chat with can see your photo.
    const id = oid(am[1]);
    const allowed = id.equals(user._id)
      || await col('conversations').findOne({ members: { $all: [user._id, id] } }, { projection: { _id: 1 } });
    const a = allowed && await col('avatars').findOne({ _id: id });
    if (!a) throw new HttpError(404, 'not_found');
    const img = Buffer.from(a.data.buffer ?? a.data);
    res.writeHead(200, {
      'Content-Type': a.type, 'Content-Length': img.length,
      'Cache-Control': 'private, max-age=31536000, immutable',
      'Content-Security-Policy': "default-src 'none'; sandbox", ...SECURITY_HEADERS,
    });
    return res.end(img);
  }

  if (p === '/api/me' && method === 'GET') return json(res, 200, { user: selfUser(user) });

  if (p === '/api/me' && method === 'PATCH') {
    const name = str((await readJson(req)).name, 60);
    if (!name) throw new HttpError(400, 'bad_name', 'Enter your name');
    await col('users').updateOne({ _id: user._id }, { $set: { name } });
    const updated = { ...user, name };
    await broadcastProfile(updated);
    return json(res, 200, { user: selfUser(updated) });
  }

  // Upload the public key and the passphrase-encrypted private key backup.
  if (p === '/api/me/keys' && method === 'PUT') {
    const body = await readJson(req);
    const b = body.backup || {};
    if (!PUBLIC_KEY.test(body.publicKey || '')
      || !/^[A-Za-z0-9_-]{22}$/.test(b.salt || '') || !/^[A-Za-z0-9_-]{16}$/.test(b.iv || '')
      || !B64URL.test(b.data || '') || b.data.length > 4096
      || !Number.isInteger(b.iterations) || b.iterations < 100_000 || b.iterations > 10_000_000) {
      throw new HttpError(400, 'bad_keys');
    }
    if (user.publicKey && body.reset !== true) throw new HttpError(409, 'keys_exist', 'Keys already set up');
    const keyBackup = { salt: b.salt, iv: b.iv, data: b.data, iterations: b.iterations };
    await col('users').updateOne({ _id: user._id }, { $set: { publicKey: body.publicKey, keyBackup, keysUpdatedAt: new Date() } });
    const updated = { ...user, publicKey: body.publicKey, keyBackup };
    for (const c of await contactsOf(user._id)) pushTo(c, { t: 'peer_keys', user: String(user._id), publicKey: body.publicKey });
    return json(res, 200, { user: selfUser(updated) });
  }

  if (p === '/api/conversations' && method === 'GET') {
    const convs = await col('conversations').find({ members: user._id }).sort({ updatedAt: -1 }).limit(300).toArray();
    const visible = convs.filter((c) => c.last || c.createdBy?.equals(user._id));
    const peers = await col('users').find({ _id: { $in: visible.map((c) => peerOf(c, user)) } }).toArray();
    const byId = new Map(peers.map((u) => [String(u._id), u]));
    const out = await Promise.all(visible.map((c) => conversationOut(c, user, byId.get(String(peerOf(c, user))))));
    return json(res, 200, { conversations: out.filter((c) => c.peer) });
  }

  // Start (or reopen) a chat with someone, found by exact email address.
  if (p === '/api/conversations' && method === 'POST') {
    const email = normEmail((await readJson(req)).email);
    if (!EMAIL.test(email)) throw new HttpError(400, 'bad_email', 'Enter a valid email address');
    const peer = await col('users').findOne({ email });
    if (!peer) throw new HttpError(404, 'no_user', 'No CipherChat account uses that email');
    if (peer._id.equals(user._id)) throw new HttpError(400, 'self', "That's you");
    const members = [user._id, peer._id].sort((a, b) => String(a).localeCompare(String(b)));
    const pairKey = members.join(':');
    const now = new Date();
    let conv;
    for (let i = 0; i < 2 && !conv; i++) {
      try {
        conv = await col('conversations').findOneAndUpdate(
          { pairKey },
          { $setOnInsert: { members, pairKey, createdBy: user._id, createdAt: now, updatedAt: now, unread: {} } },
          { upsert: true, returnDocument: 'after' },
        );
      } catch (e) { if (e.code !== 11000) throw e; }
    }
    return json(res, 200, { conversation: await conversationOut(conv, user, peer) });
  }

  let m;
  if ((m = /^\/api\/conversations\/([a-f0-9]{24})\/messages$/.exec(p))) {
    const conv = await loadConversation(user, m[1]);
    if (method === 'GET') {
      const limit = Math.min(Math.max(Number(url.searchParams.get('limit')) || 50, 1), 100);
      const before = oid(url.searchParams.get('before') || '');
      const q = { conv: conv._id, ...(before && { _id: { $lt: before } }) };
      const items = await col('messages').find(q).sort({ _id: -1 }).limit(limit).toArray();
      return json(res, 200, { messages: items.reverse().map(messageOut), more: items.length === limit });
    }
    if (method === 'POST') {
      const body = await readJson(req, MAX_MESSAGE_BYTES + 1024);
      return json(res, 201, await storeMessage(user, m[1], body.clientId, body.data));
    }
  }

  if ((m = /^\/api\/conversations\/([a-f0-9]{24})\/read$/.exec(p)) && method === 'POST') {
    await markRead(user, await loadConversation(user, m[1]));
    return json(res, 200, { ok: true });
  }

  throw new HttpError(404, 'not_found');
}

// ---- static files -------------------------------------------------------------

async function serveStatic(req, res, url) {
  let rel;
  try { rel = decodeURIComponent(url.pathname); } catch { return res.writeHead(400).end(); }
  if (rel.endsWith('/')) rel += 'index.html';
  const file = path.resolve(CLIENT_DIR, '.' + rel);
  if (!file.startsWith(CLIENT_DIR + path.sep)) return res.writeHead(403).end();
  try {
    const body = await fs.readFile(file);
    const longCache = rel.startsWith('/icons/');
    res.writeHead(200, {
      'Content-Type': MIME[path.extname(file)] || 'application/octet-stream',
      'Cache-Control': longCache ? 'public, max-age=86400' : 'no-cache',
      ...SECURITY_HEADERS,
    });
    res.end(body);
  } catch {
    res.writeHead(404, { 'Content-Type': 'text/plain', ...SECURITY_HEADERS }).end('Not found');
  }
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://x');
  if (url.pathname === '/healthz') return json(res, 200, { ok: true, db: !!db, online: sockets.size });
  if (!url.pathname.startsWith('/api/')) return serveStatic(req, res, url);

  const origin = req.headers.origin;
  if (origin && CORS_ORIGINS.has(origin)) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Vary', 'Origin');
  }
  if (req.method === 'OPTIONS') {
    res.writeHead(204, {
      'Access-Control-Allow-Methods': 'GET, POST, PUT, PATCH, DELETE',
      'Access-Control-Allow-Headers': 'Authorization, Content-Type', 'Access-Control-Max-Age': '600',
    });
    return res.end();
  }
  try {
    await api(req, res, url);
    if (!res.headersSent) json(res, 404, { error: 'not_found' });
  } catch (e) {
    const status = e.status || 500;
    if (status >= 500) console.error(e);
    const message = status < 500 || e.code === 'db_unavailable' ? e.message : 'Server error';
    if (!res.headersSent) json(res, status, { error: e.code || 'server_error', message });
  }
});

// ---- WebSocket: live delivery, typing, read receipts, presence ---------------------

const wss = new WebSocketServer({ server, path: '/ws', maxPayload: MAX_MESSAGE_BYTES + 1024 });
const send = (ws, obj) => { if (ws.readyState === ws.OPEN) ws.send(JSON.stringify(obj)); };

async function onAuthed(ws, user) {
  ws.user = user;
  ws.visible = true; // until the page says it's hidden
  const id = String(user._id);
  const first = !sockets.has(id);
  if (first) sockets.set(id, new Set());
  sockets.get(id).add(ws);
  send(ws, { t: 'ready', user: id });

  // Everything queued for this user while offline is now delivered.
  const now = new Date();
  const pending = await col('messages').aggregate([
    { $match: { to: user._id, deliveredAt: null } },
    { $group: { _id: { conv: '$conv', from: '$from' } } },
  ]).toArray();
  if (pending.length) {
    await col('messages').updateMany({ to: user._id, deliveredAt: null }, { $set: { deliveredAt: now } });
    for (const p of pending) pushTo(p._id.from, { t: 'delivered', conv: String(p._id.conv), at: now.getTime() });
  }
  if (first) await broadcastPresence(user, true);
}

wss.on('connection', (ws) => {
  ws.isAlive = true;
  ws.user = null;
  ws.bucket = { tokens: RATE_LIMIT.tokens, bytes: BYTE_LIMIT.bytes, last: Date.now() };
  ws.on('pong', () => { ws.isAlive = true; });
  const authTimer = setTimeout(() => { if (!ws.user) ws.close(4001, 'auth timeout'); }, 10_000);

  ws.on('message', async (raw) => {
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

    try {
      if (!ws.user) {
        if (msg.t !== 'auth') return;
        const user = await userForToken(msg.token);
        if (!user) return ws.close(4001, 'unauthorized');
        clearTimeout(authTimer);
        return await onAuthed(ws, user);
      }
      const user = ws.user;
      if (msg.t === 'send') {
        await storeMessage(user, msg.conv, msg.clientId, msg.data);
      } else if (msg.t === 'typing') {
        const conv = await loadConversation(user, msg.conv);
        pushTo(peerOf(conv, user), { t: 'typing', conv: String(conv._id), user: String(user._id) });
      } else if (msg.t === 'visible') {
        ws.visible = !!msg.on;
      } else if (msg.t === 'read') {
        await markRead(user, await loadConversation(user, msg.conv));
      }
    } catch (e) {
      if (!e.status || e.status >= 500) console.error(e);
      send(ws, { t: 'error', error: e.code || 'server_error', clientId: msg.clientId });
    }
  });

  ws.on('close', async () => {
    clearTimeout(authTimer);
    if (!ws.user) return;
    const id = String(ws.user._id);
    const set = sockets.get(id);
    set?.delete(ws);
    if (set && set.size === 0) {
      sockets.delete(id);
      const lastSeen = new Date();
      try {
        await col('users').updateOne({ _id: ws.user._id }, { $set: { lastSeen } });
        await broadcastPresence({ ...ws.user, lastSeen }, false);
      } catch (e) { console.error(e); }
    }
  });
});

setInterval(() => {
  for (const ws of wss.clients) {
    if (!ws.isAlive) { ws.terminate(); continue; }
    ws.isAlive = false;
    ws.ping();
  }
  const cutoff = Date.now() - 3600_000;
  for (const [ip, b] of authBuckets) if (b.last < cutoff) authBuckets.delete(ip);
  for (const [id, b] of sendBuckets) if (b.last < cutoff) sendBuckets.delete(id);
}, 30_000).unref();

// ---- start ----------------------------------------------------------------------

export async function start({ mongoUri = process.env.MONGODB_URI, port = PORT } = {}) {
  if (mongoUri) {
    try {
      await connect(mongoUri);
      console.log('Connected to MongoDB');
    } catch (e) {
      console.error('MongoDB connection failed:', e.message);
    }
  } else {
    console.error('MONGODB_URI is not set: the API will answer 503 until it is configured.');
  }
  await new Promise((r) => server.listen(port, r));
  console.log(`CipherChat on http://localhost:${server.address().port}`);
  return server;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) start();

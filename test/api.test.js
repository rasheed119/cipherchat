// End-to-end API test against a real (in-memory) MongoDB.
import test from 'node:test';
import assert from 'node:assert/strict';
import { MongoMemoryServer } from 'mongodb-memory-server';
import WebSocket from 'ws';
import * as C from '../client/crypto.js';

let mongo, server, base;

test.before(async () => {
  mongo = await MongoMemoryServer.create();
  const { start } = await import('../server/server.js');
  server = await start({ mongoUri: mongo.getUri(), port: 0 });
  base = `http://127.0.0.1:${server.address().port}`;
});

test.after(async () => {
  await new Promise((r) => setTimeout(r, 300)); // let sockets finish closing
  server.closeAllConnections?.();
  await new Promise((r) => server.close(r));
  const { close } = await import('../server/db.js');
  await close();
  await mongo.stop();
  setTimeout(() => process.exit(0), 100).unref();
});

async function call(path, { method = 'GET', body, token } = {}) {
  const res = await fetch(base + path, {
    method,
    headers: { ...(body && { 'Content-Type': 'application/json' }), ...(token && { Authorization: `Bearer ${token}` }) },
    body: body && JSON.stringify(body),
  });
  return { status: res.status, body: await res.json().catch(() => ({})) };
}

async function account(name, email) {
  const r = await call('/api/auth/register', { method: 'POST', body: { name, email, password: 'password123' } });
  assert.equal(r.status, 201, JSON.stringify(r.body));
  const id = await C.generateIdentity();
  const backup = await C.wrapPrivateKey(id.jwk, 'my backup phrase', id.publicKey);
  const k = await call('/api/me/keys', { method: 'PUT', token: r.body.token, body: { publicKey: id.publicKey, backup } });
  assert.equal(k.status, 200, JSON.stringify(k.body));
  return { token: r.body.token, user: k.body.user, priv: await C.importPrivateKey(id.jwk), jwk: id.jwk };
}

function socket(token) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(base.replace('http', 'ws') + '/ws');
    const events = [];
    ws.events = events;
    ws.on('message', (d) => events.push(JSON.parse(d)));
    ws.on('open', () => ws.send(JSON.stringify({ t: 'auth', token })));
    ws.on('error', reject);
    const t = setInterval(() => { if (events.some((e) => e.t === 'ready')) { clearInterval(t); resolve(ws); } }, 10);
  });
}

const until = async (fn, ms = 3000) => {
  const end = Date.now() + ms;
  while (Date.now() < end) { const v = fn(); if (v) return v; await new Promise((r) => setTimeout(r, 20)); }
  throw new Error('timed out');
};

test('register, login, keys, chat, delivery and read receipts', async () => {
  const alice = await account('Alice', 'Alice@Example.com');
  const bob = await account('Bob', 'bob@example.com');

  // Account rules
  assert.equal((await call('/api/auth/register', { method: 'POST', body: { name: 'X', email: 'alice@example.com', password: 'password123' } })).status, 409);
  assert.equal((await call('/api/auth/login', { method: 'POST', body: { email: 'alice@example.com', password: 'nope-nope' } })).status, 401);
  const login = await call('/api/auth/login', { method: 'POST', body: { email: 'ALICE@example.com', password: 'password123' } });
  assert.equal(login.status, 200);
  assert.equal(login.body.user.email, 'alice@example.com');
  assert.ok(login.body.user.keyBackup, 'backup is returned to its owner');
  assert.equal((await call('/api/me')).status, 401);
  assert.equal((await call('/api/me/keys', { method: 'PUT', token: alice.token, body: { publicKey: alice.user.publicKey, backup: alice.user.keyBackup } })).status, 409);

  // Start a chat by email
  const c = await call('/api/conversations', { method: 'POST', token: alice.token, body: { email: 'bob@example.com' } });
  assert.equal(c.status, 200);
  const conv = c.body.conversation;
  assert.equal(conv.peer.name, 'Bob');
  assert.equal(conv.peer.keyBackup, undefined, "peer's key backup is never exposed");
  assert.equal((await call('/api/conversations', { method: 'POST', token: alice.token, body: { email: 'nobody@example.com' } })).status, 404);
  assert.equal((await call('/api/conversations', { method: 'POST', token: alice.token, body: { email: 'alice@example.com' } })).status, 400);
  // Same pair -> same conversation, from either side
  const again = await call('/api/conversations', { method: 'POST', token: bob.token, body: { email: 'alice@example.com' } });
  assert.equal(again.body.conversation.id, conv.id);

  // Bob sees nothing until a message arrives (empty chat started by Alice)
  const bobWs = await socket(bob.token);

  // Alice encrypts and sends while Bob is online
  const kA = await C.conversationKey(alice.priv, bob.user.publicKey, conv.id);
  const meta = { conv: conv.id, from: alice.user.id, clientId: 'client-000001' };
  const data = await C.seal(kA, meta, { text: 'hello bob' });
  const sent = await call(`/api/conversations/${conv.id}/messages`, { method: 'POST', token: alice.token, body: { clientId: meta.clientId, data } });
  assert.equal(sent.status, 201, JSON.stringify(sent.body));
  assert.ok(sent.body.message.deliveredAt, 'delivered immediately to an online recipient');
  // Idempotent retry
  const dup = await call(`/api/conversations/${conv.id}/messages`, { method: 'POST', token: alice.token, body: { clientId: meta.clientId, data } });
  assert.equal(dup.body.message.id, sent.body.message.id);

  // Bob gets it live and can decrypt; the server only has ciphertext
  const live = await until(() => bobWs.events.find((e) => e.t === 'msg'));
  const kB = await C.conversationKey(bob.priv, alice.user.publicKey, conv.id);
  assert.deepEqual(await C.open(kB, { conv: conv.id, from: live.message.from, clientId: live.message.clientId }, live.message.data), { text: 'hello bob' });
  assert.ok(!JSON.stringify(live).includes('hello bob'));

  // Conversation list: unread count and preview ciphertext
  const list = await call('/api/conversations', { token: bob.token });
  assert.equal(list.body.conversations.length, 1);
  assert.equal(list.body.conversations[0].unread, 1);
  assert.equal(list.body.conversations[0].last.data, data);

  // History is stored in MongoDB
  const hist = await call(`/api/conversations/${conv.id}/messages`, { token: bob.token });
  assert.equal(hist.body.messages.length, 1);
  assert.equal(hist.body.messages[0].data, data);

  // Read receipt reaches Alice
  const aliceWs = await socket(alice.token);
  assert.equal((await call(`/api/conversations/${conv.id}/read`, { method: 'POST', token: bob.token })).status, 200);
  await until(() => aliceWs.events.find((e) => e.t === 'read' && e.conv === conv.id));
  assert.equal((await call('/api/conversations', { token: bob.token })).body.conversations[0].unread, 0);

  // Typing indicator via WebSocket
  aliceWs.send(JSON.stringify({ t: 'typing', conv: conv.id }));
  await until(() => bobWs.events.find((e) => e.t === 'typing'));

  // Offline delivery: Bob disconnects, Alice sends, Bob reconnects -> Alice gets "delivered"
  bobWs.close();
  await until(() => aliceWs.events.find((e) => e.t === 'presence' && !e.online));
  const meta2 = { ...meta, clientId: 'client-000002' };
  const sent2 = await call(`/api/conversations/${conv.id}/messages`, { method: 'POST', token: alice.token, body: { clientId: meta2.clientId, data: await C.seal(kA, meta2, { text: 'you there?' }) } });
  assert.equal(sent2.body.message.deliveredAt, null);
  const bobWs2 = await socket(bob.token);
  await until(() => aliceWs.events.find((e) => e.t === 'delivered'));

  // A stranger can't read or post into the conversation
  const eve = await account('Eve', 'eve@example.com');
  assert.equal((await call(`/api/conversations/${conv.id}/messages`, { token: eve.token })).status, 404);
  assert.equal((await call(`/api/conversations/${conv.id}/messages`, { method: 'POST', token: eve.token, body: { clientId: 'client-eve-01', data } })).status, 404);

  // Logout kills the session
  await call('/api/auth/logout', { method: 'POST', token: eve.token });
  assert.equal((await call('/api/me', { token: eve.token })).status, 401);

  // Cross-origin requests from the Vercel app are allowed, others are not
  const cors = await fetch(base + '/api/config', { headers: { Origin: 'https://cipherchat-rose.vercel.app' } });
  assert.equal(cors.headers.get('access-control-allow-origin'), 'https://cipherchat-rose.vercel.app');
  const bad = await fetch(base + '/api/config', { headers: { Origin: 'https://evil.example' } });
  assert.equal(bad.headers.get('access-control-allow-origin'), null);

  aliceWs.close();
  bobWs2.close();
});

test('profile photos: upload, visible to contacts only, removable', async () => {
  const carol = await account('Carol', 'carol@example.com');
  const dan = await account('Dan', 'dan@example.com');
  const stranger = await account('Stranger', 'stranger@example.com');
  // 1x1 PNG
  const png = 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==';

  assert.equal((await call('/api/me/avatar', { method: 'PUT', token: carol.token, body: { data: Buffer.from('<svg/>').toString('base64') } })).status, 400);
  const up = await call('/api/me/avatar', { method: 'PUT', token: carol.token, body: { data: png } });
  assert.equal(up.status, 200);
  assert.ok(up.body.user.avatar, 'version stamp returned');

  const path = `/api/users/${carol.user.id}/avatar`;
  const get = (token) => fetch(base + path, { headers: { Authorization: `Bearer ${token}` } });
  assert.equal((await get(carol.token)).status, 200, 'owner can see it');
  assert.equal((await get(dan.token)).status, 404, 'not visible before a chat exists');

  const conv = (await call('/api/conversations', { method: 'POST', token: dan.token, body: { email: 'carol@example.com' } })).body.conversation;
  assert.equal(conv.peer.avatar, up.body.user.avatar);
  const res = await get(dan.token);
  assert.equal(res.status, 200, 'contact can see it');
  assert.equal(res.headers.get('content-type'), 'image/png');
  assert.equal(Buffer.from(await res.arrayBuffer()).toString('base64'), png);
  assert.equal((await get(stranger.token)).status, 404, 'strangers cannot');

  assert.equal((await call('/api/me/avatar', { method: 'DELETE', token: carol.token })).body.user.avatar, null);
  assert.equal((await get(dan.token)).status, 404);
});

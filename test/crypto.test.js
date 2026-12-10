import test from 'node:test';
import assert from 'node:assert/strict';
import * as C from '../client/crypto.js';

test('both sides derive the same conversation key; outsiders and tampering fail', async () => {
  const alice = await C.generateIdentity();
  const bob = await C.generateIdentity();
  const eve = await C.generateIdentity();
  const conv = 'a'.repeat(24);
  const kA = await C.conversationKey(await C.importPrivateKey(alice.jwk), bob.publicKey, conv);
  const kB = await C.conversationKey(await C.importPrivateKey(bob.jwk), alice.publicKey, conv);
  const kE = await C.conversationKey(await C.importPrivateKey(eve.jwk), alice.publicKey, conv);
  const meta = { conv, from: 'alice-id', clientId: 'abcdefgh1234' };

  const data = await C.seal(kA, meta, { text: 'hi <b>bob</b>' });
  assert.deepEqual(await C.open(kB, meta, data), { text: 'hi <b>bob</b>' });
  assert.equal(await C.open(kE, meta, data), null, 'third party cannot read');
  assert.equal(await C.open(kB, { ...meta, from: 'bob-id' }, data), null, 'sender is bound');
  assert.equal(await C.open(kB, { ...meta, conv: 'b'.repeat(24) }, data), null, 'conversation is bound');
  const bytes = C.b64urlDecode(data);
  bytes[20] ^= 1;
  assert.equal(await C.open(kB, meta, C.b64urlEncode(bytes)), null, 'tampering detected');

  const otherConv = await C.conversationKey(await C.importPrivateKey(bob.jwk), alice.publicKey, 'c'.repeat(24));
  assert.equal(await C.open(otherConv, meta, data), null, 'per-conversation keys differ');
});

test('private key backup round-trips only with the right passphrase', async () => {
  const id = await C.generateIdentity();
  const backup = await C.wrapPrivateKey(id.jwk, 'correct horse battery', id.publicKey);
  assert.equal(backup.iterations, C.PBKDF2_ITERATIONS);
  assert.match(backup.salt, /^[A-Za-z0-9_-]{22}$/);
  assert.match(backup.iv, /^[A-Za-z0-9_-]{16}$/);
  const jwk = await C.unwrapPrivateKey(backup, 'correct horse battery', id.publicKey);
  assert.equal(C.publicKeyFromJwk(jwk), id.publicKey);
  await assert.rejects(C.unwrapPrivateKey(backup, 'wrong passphrase', id.publicKey), /Wrong passphrase/);
});

test('safety code is symmetric and well-formed', async () => {
  const a = await C.generateIdentity();
  const b = await C.generateIdentity();
  const s1 = await C.safetyCode(a.publicKey, b.publicKey);
  const s2 = await C.safetyCode(b.publicKey, a.publicKey);
  assert.equal(s1, s2);
  assert.match(s1, /^(\d{5} ){5}\d{5}$/);
  assert.match(a.publicKey, /^[A-Za-z0-9_-]{87}$/);
});

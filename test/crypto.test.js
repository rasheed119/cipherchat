import { test } from 'node:test';
import assert from 'node:assert/strict';
import { newSecret, secretFromPassphrase, openRoom, seal, open } from '../client/crypto.js';

test('round-trips a message and binds it to the room', async () => {
  const a = await openRoom(newSecret());
  const b = await openRoom(newSecret());
  const sealed = await seal(a, { id: 'x', text: 'hello' });
  assert.deepEqual(await open(a, sealed), { id: 'x', text: 'hello' });
  assert.equal(await open(b, sealed), null, 'other keys cannot read it');
  assert.ok(!sealed.includes('hello'));
});

test('rejects tampered ciphertext', async () => {
  const r = await openRoom(newSecret());
  const sealed = await seal(r, { text: 'hi' });
  const flipped = sealed.slice(0, 20) + (sealed[20] === 'A' ? 'B' : 'A') + sealed.slice(21);
  assert.equal(await open(r, flipped), null);
});

test('same passphrase gives the same room; room id reveals nothing obvious', async () => {
  const [s1, s2] = await Promise.all([secretFromPassphrase('correct horse battery'), secretFromPassphrase('correct horse battery')]);
  const [r1, r2] = await Promise.all([openRoom(s1), openRoom(s2)]);
  assert.equal(r1.roomId, r2.roomId);
  assert.equal(r1.safety, r2.safety);
  assert.match(r1.roomId, /^[a-f0-9]{32}$/);
  assert.match(r1.safety, /^(\d{5} ){5}\d{5}$/);
});

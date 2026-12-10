// MongoDB storage. The server stores accounts and *ciphertext*: message bodies
// are AES-GCM blobs encrypted in the browser with keys the server never holds.
//
// Collections
//   users         { email, name, passwordHash?, googleSub?, publicKey?, keyBackup?, createdAt, lastSeen }
//   sessions      { tokenHash, user, createdAt, expiresAt }          (TTL index on expiresAt)
//   conversations { members:[a,b], pairKey, createdBy, createdAt, updatedAt, last?, unread:{uid:n} }
//   messages      { conv, from, to, clientId, data, ts, deliveredAt, readAt }
//   pushSubs      { endpoint, keys, user, tokenHash, updatedAt }       (Web Push subscriptions)
//   config        { _id: 'vapid', publicKey, privateKey }

import { MongoClient, ObjectId } from 'mongodb';

export { ObjectId };

/** @type {import('mongodb').Db | null} */
export let db = null;
let client = null;

export const col = (name) => {
  if (!db) throw Object.assign(new Error('Database not connected'), { status: 503, code: 'db_unavailable' });
  return db.collection(name);
};

export async function connect(uri, dbName = process.env.MONGODB_DB || 'cipherchat') {
  client = new MongoClient(uri, { serverSelectionTimeoutMS: 15_000, appName: 'cipherchat' });
  await client.connect();
  const d = client.db(dbName);
  await Promise.all([
    d.collection('users').createIndex({ email: 1 }, { unique: true }),
    d.collection('users').createIndex({ googleSub: 1 }, { unique: true, partialFilterExpression: { googleSub: { $type: 'string' } } }),
    d.collection('sessions').createIndex({ tokenHash: 1 }, { unique: true }),
    d.collection('sessions').createIndex({ expiresAt: 1 }, { expireAfterSeconds: 0 }),
    d.collection('conversations').createIndex({ pairKey: 1 }, { unique: true }),
    d.collection('conversations').createIndex({ members: 1, updatedAt: -1 }),
    d.collection('messages').createIndex({ conv: 1, _id: -1 }),
    d.collection('messages').createIndex({ from: 1, clientId: 1 }, { unique: true }),
    d.collection('messages').createIndex({ to: 1, deliveredAt: 1 }),
    d.collection('pushSubs').createIndex({ endpoint: 1 }, { unique: true }),
    d.collection('pushSubs').createIndex({ user: 1 }),
    d.collection('pushSubs').createIndex({ tokenHash: 1 }),
  ]);
  db = d;
  return d;
}

export async function close() {
  await client?.close();
  db = null;
}

export function oid(v) {
  if (v instanceof ObjectId) return v;
  if (typeof v !== 'string' || !ObjectId.isValid(v) || v.length !== 24) return null;
  return new ObjectId(v);
}

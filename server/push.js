// Web Push notifications.
//
// The server never sees message text, so a push carries what it already has:
// the sender's name and the message *ciphertext* (when small enough). The
// service worker on the recipient's device decrypts it with the key kept in
// that device's IndexedDB and shows the text; if it can't, it shows
// "New message".
//
// VAPID keys come from VAPID_PUBLIC_KEY / VAPID_PRIVATE_KEY if set, otherwise
// they are generated once and kept in MongoDB, so pushes keep working across
// restarts and redeploys with no extra setup.

import webpush from 'web-push';
import { col } from './db.js';

const SUBJECT = process.env.VAPID_SUBJECT || 'https://cipherchat-rose.vercel.app';
// Push services we will POST to. Anything else is refused, so a subscription
// can't make the server send requests to arbitrary hosts.
const PUSH_HOSTS = [
  /(^|\.)googleapis\.com$/, /(^|\.)mozilla\.com$/, /(^|\.)mozaws\.net$/,
  /(^|\.)push\.apple\.com$/, /(^|\.)notify\.windows\.com$/,
];
// Leave room for web-push's encryption overhead within the 4 KB limit.
const MAX_PAYLOAD = 3000;

let vapid = null;

export async function vapidKeys() {
  if (vapid) return vapid;
  if (process.env.VAPID_PUBLIC_KEY && process.env.VAPID_PRIVATE_KEY) {
    vapid = { publicKey: process.env.VAPID_PUBLIC_KEY, privateKey: process.env.VAPID_PRIVATE_KEY };
  } else {
    const fresh = webpush.generateVAPIDKeys();
    // $setOnInsert: if two instances race, both end up with the first one's keys.
    await col('config').updateOne({ _id: 'vapid' }, { $setOnInsert: { ...fresh, createdAt: new Date() } }, { upsert: true });
    const doc = await col('config').findOne({ _id: 'vapid' });
    vapid = { publicKey: doc.publicKey, privateKey: doc.privateKey };
  }
  return vapid;
}

/** Validates a PushSubscription from the browser; returns a clean copy or null. */
export function cleanSubscription(sub) {
  const endpoint = typeof sub?.endpoint === 'string' ? sub.endpoint : '';
  const p256dh = sub?.keys?.p256dh;
  const auth = sub?.keys?.auth;
  if (endpoint.length > 1000 || typeof p256dh !== 'string' || typeof auth !== 'string') return null;
  if (!/^[A-Za-z0-9_=-]{80,100}$/.test(p256dh) || !/^[A-Za-z0-9_=-]{16,30}$/.test(auth)) return null;
  let url;
  try { url = new URL(endpoint); } catch { return null; }
  if (url.protocol !== 'https:' || url.port || !PUSH_HOSTS.some((re) => re.test(url.hostname))) return null;
  return { endpoint, keys: { p256dh, auth } };
}

export async function saveSubscription(userId, tokenHash, sub) {
  await col('pushSubs').updateOne(
    { endpoint: sub.endpoint },
    { $set: { user: userId, tokenHash, keys: sub.keys, updatedAt: new Date() } },
    { upsert: true },
  );
}

export const removeSubscription = (userId, endpoint) => col('pushSubs').deleteOne({ user: userId, endpoint });
export const removeSessionSubscriptions = (tokenHash) => col('pushSubs').deleteMany({ tokenHash });

/** Sends one notification to every device the user enabled. Never throws. */
export async function notify(userId, payload) {
  try {
    const subs = await col('pushSubs').find({ user: userId }).limit(20).toArray();
    if (!subs.length) return 0;
    const keys = await vapidKeys();
    // Signed-out sessions don't get notifications.
    const live = new Set((await col('sessions')
      .find({ tokenHash: { $in: subs.map((s) => s.tokenHash) } }, { projection: { tokenHash: 1 } })
      .toArray()).map((s) => s.tokenHash));
    let body = JSON.stringify(payload);
    if (body.length > MAX_PAYLOAD) body = JSON.stringify({ ...payload, data: null });
    let sent = 0;
    await Promise.all(subs.map(async (s) => {
      if (!live.has(s.tokenHash)) return col('pushSubs').deleteOne({ _id: s._id });
      try {
        await webpush.sendNotification({ endpoint: s.endpoint, keys: s.keys }, body, {
          vapidDetails: { subject: SUBJECT, ...keys },
          TTL: 24 * 3600,
          urgency: 'high',
          topic: payload.conv, // a newer push for the same chat replaces an undelivered one
          timeout: 10_000,
        });
        sent++;
      } catch (e) {
        if (e.statusCode === 404 || e.statusCode === 410) await col('pushSubs').deleteOne({ _id: s._id });
        else console.error('push failed:', e.statusCode || e.message);
      }
    }));
    return sent;
  } catch (e) {
    console.error('push error:', e.message);
    return 0;
  }
}

/** For tests: lets them swap the transport. */
export function _setTransport(fn) { webpush.sendNotification = fn; }

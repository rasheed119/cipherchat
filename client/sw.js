// Offline app shell (API calls and chat traffic are never cached) and push notifications.
const CACHE = 'cipherchat-v7';
const SHELL = [
  './', 'index.html', 'styles.css?v=7', 'app.js?v=7', 'crypto.js', 'config.js',
  'manifest.webmanifest', 'icons/icon.svg', 'icons/icon-192.png', 'icons/icon-512.png', 'icons/badge-96.png',
];

self.addEventListener('install', (e) => {
  e.waitUntil(caches.open(CACHE).then((c) => c.addAll(SHELL)).then(() => self.skipWaiting()));
});

self.addEventListener('activate', (e) => {
  e.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim()),
  );
});

// Network first so deploys show up immediately; fall back to cache when offline.
self.addEventListener('fetch', (e) => {
  const req = e.request;
  const url = new URL(req.url);
  if (req.method !== 'GET' || url.origin !== location.origin || url.pathname.startsWith('/api/')) return;
  // Always revalidate with the server so a stale HTTP cache can't mix old scripts with new HTML.
  const fresh = req.mode === 'navigate' ? fetch(req) : fetch(req, { cache: 'no-cache' });
  e.respondWith(
    fresh
      .then((res) => {
        if (res.ok) { const copy = res.clone(); caches.open(CACHE).then((c) => c.put(req, copy)); }
        return res;
      })
      .catch(() => caches.match(req, { ignoreSearch: true }).then((r) => r || caches.match('index.html'))),
  );
});

// ---- push notifications ---------------------------------------------------------
//
// The push carries the sender's name and the message *ciphertext*. We open it
// here with this device's private key (the same non-extractable CryptoKey the
// app keeps in IndexedDB), so the text never passes through the server or the
// push service in readable form. Same scheme as crypto.js, kept in sync by hand.

const enc = new TextEncoder();
const dec = new TextDecoder();

function b64urlDecode(str) {
  const s = atob(str.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((str.length + 3) % 4));
  return Uint8Array.from(s, (c) => c.charCodeAt(0));
}

function loadDeviceKey(userId) {
  return new Promise((resolve) => {
    const req = indexedDB.open('cipherchat', 1);
    req.onupgradeneeded = () => req.result.createObjectStore('keys');
    req.onerror = () => resolve(null);
    req.onsuccess = () => {
      const d = req.result;
      try {
        const g = d.transaction('keys', 'readonly').objectStore('keys').get(userId);
        g.onsuccess = () => { d.close(); resolve(g.result || null); };
        g.onerror = () => { d.close(); resolve(null); };
      } catch { d.close(); resolve(null); }
    };
  });
}

async function decryptPush(p) {
  if (!p.data || !p.peerKey) return null;
  const device = await loadDeviceKey(p.to);
  if (!device?.privateKey) return null;
  const ECDH = { name: 'ECDH', namedCurve: 'P-256' };
  const peer = await crypto.subtle.importKey('raw', b64urlDecode(p.peerKey), ECDH, false, []);
  const shared = await crypto.subtle.deriveBits({ name: 'ECDH', public: peer }, device.privateKey, 256);
  const hkdf = await crypto.subtle.importKey('raw', shared, 'HKDF', false, ['deriveKey']);
  const salt = new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(`cipherchat/conv/${p.conv}`)));
  const key = await crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt, info: enc.encode('cipherchat/dm/aes-gcm/v1') },
    hkdf, { name: 'AES-GCM', length: 256 }, false, ['decrypt'],
  );
  const bytes = b64urlDecode(p.data);
  const pt = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: bytes.slice(0, 12), additionalData: enc.encode(`cipherchat/msg/v1/${p.conv}/${p.from}/${p.clientId}`) },
    key, bytes.slice(12),
  );
  return JSON.parse(dec.decode(pt));
}

async function showPush(p) {
  let body = 'New message';
  try {
    const m = await decryptPush(p);
    if (m?.gif) body = '🎞️ GIF';
    else if (typeof m?.text === 'string') body = m.text.length > 180 ? m.text.slice(0, 180) + '…' : m.text;
  } catch { /* can't read it here: keep the generic text */ }

  // Stack messages from the same chat into one notification.
  const tag = `conv-${p.conv}`;
  const previous = (await self.registration.getNotifications({ tag }))[0];
  const lines = [...(previous?.data?.lines || []), body].slice(-5);
  const count = (previous?.data?.count || 0) + 1;
  await self.registration.showNotification(p.fromName || 'CipherChat', {
    body: count > 1 ? lines.join('\n') : body,
    tag,
    renotify: true,
    icon: 'icons/icon-192.png',
    badge: 'icons/badge-96.png',
    timestamp: p.ts || Date.now(),
    data: { conv: p.conv, lines, count },
  });
}

self.addEventListener('push', (e) => {
  let p = {};
  try { p = e.data ? e.data.json() : {}; } catch { /* malformed */ }
  e.waitUntil(p.t === 'msg' ? showPush(p) : self.registration.showNotification('CipherChat', {
    body: 'You have a new message', icon: 'icons/icon-192.png', badge: 'icons/badge-96.png',
  }));
});

self.addEventListener('notificationclick', (e) => {
  e.notification.close();
  const conv = e.notification.data?.conv;
  const url = new URL(conv ? `./#/c/${conv}` : './', self.registration.scope).href;
  e.waitUntil((async () => {
    const wins = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
    const win = wins.find((w) => w.url.startsWith(self.registration.scope));
    if (win) {
      await win.focus();
      if (conv) win.postMessage({ t: 'open', conv });
      return;
    }
    await self.clients.openWindow(url);
  })());
});

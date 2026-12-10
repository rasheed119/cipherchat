// All cryptography runs here, in the browser, with the Web Crypto API.
//
// Every account has an identity key pair (ECDH P-256). The public key is
// published through the server; the private key stays on the device
// (IndexedDB, non-extractable). A copy of it is kept on the server only
// encrypted with the user's backup passphrase (PBKDF2-SHA-256, 600k rounds ->
// AES-GCM-256), so a new device can restore it. The server never sees the
// passphrase.
//
// For each 1:1 chat both sides compute the same secret with ECDH and derive
//   - an AES-GCM-256 key via HKDF-SHA-256 (salted with the conversation id)
// Each message is sealed with a fresh 96-bit IV, and its conversation id,
// sender id and message id are bound in as associated data, so the server
// can't move a message to another chat or pass it off as the other person's.
// A safety code (hash of both public keys) can be compared in person.

const enc = new TextEncoder();
const dec = new TextDecoder();
export const PBKDF2_ITERATIONS = 600_000;
const ECDH = { name: 'ECDH', namedCurve: 'P-256' };

export function b64urlEncode(bytes) {
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function b64urlDecode(str) {
  const s = atob(str.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((str.length + 3) % 4));
  return Uint8Array.from(s, (c) => c.charCodeAt(0));
}

async function sha256(...parts) {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const buf = new Uint8Array(total);
  let o = 0;
  for (const p of parts) { buf.set(p, o); o += p.length; }
  return new Uint8Array(await crypto.subtle.digest('SHA-256', buf));
}

/** Raw public key (0x04 || x || y) from a private or public JWK. */
export function publicKeyFromJwk(jwk) {
  const x = b64urlDecode(jwk.x);
  const y = b64urlDecode(jwk.y);
  const raw = new Uint8Array(65);
  raw[0] = 4; raw.set(x, 1); raw.set(y, 33);
  return b64urlEncode(raw);
}

/** New identity. Returns the private JWK (only for backing up) and the public key. */
export async function generateIdentity() {
  const pair = await crypto.subtle.generateKey(ECDH, true, ['deriveBits']);
  const jwk = await crypto.subtle.exportKey('jwk', pair.privateKey);
  return { jwk, publicKey: publicKeyFromJwk(jwk) };
}

/** Imports the private key as non-extractable: page code can use it but never read it out. */
export function importPrivateKey(jwk) {
  return crypto.subtle.importKey('jwk', jwk, ECDH, false, ['deriveBits']);
}

async function passphraseKey(passphrase, salt, iterations) {
  const base = await crypto.subtle.importKey('raw', enc.encode(passphrase.normalize('NFKC')), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', hash: 'SHA-256', salt, iterations },
    base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt'],
  );
}

/** Encrypts the private JWK with a passphrase, for the server-side backup. */
export async function wrapPrivateKey(jwk, passphrase, publicKey) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await passphraseKey(passphrase, salt, PBKDF2_ITERATIONS);
  const ct = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: enc.encode(`cipherchat/backup/v1/${publicKey}`) },
    key, enc.encode(JSON.stringify(jwk)),
  );
  return { salt: b64urlEncode(salt), iv: b64urlEncode(iv), data: b64urlEncode(new Uint8Array(ct)), iterations: PBKDF2_ITERATIONS };
}

/** Decrypts the backup. Throws on a wrong passphrase. */
export async function unwrapPrivateKey(backup, passphrase, publicKey) {
  const key = await passphraseKey(passphrase, b64urlDecode(backup.salt), backup.iterations);
  let pt;
  try {
    pt = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: b64urlDecode(backup.iv), additionalData: enc.encode(`cipherchat/backup/v1/${publicKey}`) },
      key, b64urlDecode(backup.data),
    );
  } catch {
    throw new Error('Wrong passphrase');
  }
  const jwk = JSON.parse(dec.decode(pt));
  if (publicKeyFromJwk(jwk) !== publicKey) throw new Error('Backup does not match your public key');
  return jwk;
}

/** The shared AES-GCM-256 key for one conversation. */
export async function conversationKey(privateKey, peerPublicKey, convId) {
  const peer = await crypto.subtle.importKey('raw', b64urlDecode(peerPublicKey), ECDH, false, []);
  const shared = await crypto.subtle.deriveBits({ name: 'ECDH', public: peer }, privateKey, 256);
  const hkdf = await crypto.subtle.importKey('raw', shared, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: await sha256(enc.encode(`cipherchat/conv/${convId}`)), info: enc.encode('cipherchat/dm/aes-gcm/v1') },
    hkdf, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt'],
  );
}

/** 6 groups of 5 digits from both public keys; identical on both phones. */
export async function safetyCode(publicKeyA, publicKeyB) {
  const [a, b] = [publicKeyA, publicKeyB].sort();
  const h = await sha256(enc.encode('cipherchat/verify/v2/'), b64urlDecode(a), b64urlDecode(b));
  return Array.from({ length: 6 }, (_, i) => {
    const n = ((h[i * 4] << 24) | (h[i * 4 + 1] << 16) | (h[i * 4 + 2] << 8) | h[i * 4 + 3]) >>> 0;
    return String(n % 100000).padStart(5, '0');
  }).join(' ');
}

const aad = ({ conv, from, clientId }) => enc.encode(`cipherchat/msg/v1/${conv}/${from}/${clientId}`);

/** Encrypts a JSON-serialisable message. Output: base64url(iv || ciphertext+tag). */
export async function seal(key, meta, payload) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: aad(meta) }, key, enc.encode(JSON.stringify(payload)),
  ));
  const out = new Uint8Array(iv.length + ct.length);
  out.set(iv); out.set(ct, iv.length);
  return b64urlEncode(out);
}

/** Decrypts; returns null for anything tampered with, misattributed or under another key. */
export async function open(key, meta, data) {
  try {
    const bytes = b64urlDecode(data);
    const pt = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: bytes.slice(0, 12), additionalData: aad(meta) }, key, bytes.slice(12),
    );
    return JSON.parse(dec.decode(pt));
  } catch {
    return null;
  }
}

// ---- device key storage (IndexedDB keeps CryptoKey objects without exposing them) ----

function idb() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open('cipherchat', 1);
    req.onupgradeneeded = () => req.result.createObjectStore('keys');
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function tx(mode, fn) {
  const d = await idb();
  return new Promise((resolve, reject) => {
    const t = d.transaction('keys', mode);
    const r = fn(t.objectStore('keys'));
    t.oncomplete = () => { d.close(); resolve(r?.result); };
    t.onerror = () => { d.close(); reject(t.error); };
  });
}

export const loadDeviceKey = (userId) => tx('readonly', (s) => s.get(userId));
export const saveDeviceKey = (userId, value) => tx('readwrite', (s) => s.put(value, userId));
export const deleteDeviceKey = (userId) => tx('readwrite', (s) => s.delete(userId));

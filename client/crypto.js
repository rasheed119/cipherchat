// All cryptography runs here, in the browser, with the Web Crypto API.
//
// A room is defined by one 256-bit secret. It lives only in the invite link's
// #fragment (never sent to any server) or is derived from a shared passphrase.
// From it we derive:
//   - an AES-GCM-256 key that encrypts every message (fresh 96-bit IV each time)
//   - a room id = SHA-256("cipherchat/room/" || secret)[0..16], which is all the relay sees
//   - a safety code = SHA-256("cipherchat/verify/" || secret), to compare out of band

const enc = new TextEncoder();
const dec = new TextDecoder();
const PBKDF2_ITERATIONS = 600_000;
const PASSPHRASE_SALT = enc.encode('cipherchat/passphrase/v1');

export function b64urlEncode(bytes) {
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function b64urlDecode(str) {
  const s = atob(str.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((str.length + 3) % 4));
  return Uint8Array.from(s, (c) => c.charCodeAt(0));
}

const toHex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');

async function sha256(...parts) {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const buf = new Uint8Array(total);
  let o = 0;
  for (const p of parts) { buf.set(p, o); o += p.length; }
  return new Uint8Array(await crypto.subtle.digest('SHA-256', buf));
}

export function newSecret() {
  return crypto.getRandomValues(new Uint8Array(32));
}

export async function secretFromPassphrase(passphrase) {
  const base = await crypto.subtle.importKey('raw', enc.encode(passphrase.normalize('NFKC')), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', hash: 'SHA-256', salt: PASSPHRASE_SALT, iterations: PBKDF2_ITERATIONS },
    base, 256,
  );
  return new Uint8Array(bits);
}

/** Everything a client needs for one room, derived from its secret. */
export async function openRoom(secret) {
  if (!(secret instanceof Uint8Array) || secret.length !== 32) throw new Error('Invalid room key');
  const hkdfBase = await crypto.subtle.importKey('raw', secret, 'HKDF', false, ['deriveKey']);
  const key = await crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: enc.encode('cipherchat/aes-gcm/v1') },
    hkdfBase, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt'],
  );
  const roomId = toHex((await sha256(enc.encode('cipherchat/room/'), secret)).slice(0, 16));
  const verify = await sha256(enc.encode('cipherchat/verify/'), secret);
  // 6 groups of 5 digits, like a safety number.
  const safety = Array.from({ length: 6 }, (_, i) => {
    const n = ((verify[i * 4] << 24) | (verify[i * 4 + 1] << 16) | (verify[i * 4 + 2] << 8) | verify[i * 4 + 3]) >>> 0;
    return String(n % 100000).padStart(5, '0');
  }).join(' ');
  return { key, roomId, safety, secret };
}

/** Encrypts a JSON-serialisable message. Output: base64url(iv || ciphertext+tag). */
export async function seal(room, payload) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ad = enc.encode(room.roomId); // bind ciphertext to this room
  const ct = new Uint8Array(await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: ad }, room.key, enc.encode(JSON.stringify(payload)),
  ));
  const out = new Uint8Array(iv.length + ct.length);
  out.set(iv); out.set(ct, iv.length);
  return b64urlEncode(out);
}

/** Decrypts; returns null for anything tampered with or encrypted under another key. */
export async function open(room, data) {
  try {
    const bytes = b64urlDecode(data);
    const pt = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: bytes.slice(0, 12), additionalData: enc.encode(room.roomId) },
      room.key, bytes.slice(12),
    );
    return JSON.parse(dec.decode(pt));
  } catch {
    return null;
  }
}

// Accounts: email + password (scrypt) and Google Sign-In (ID token verified
// against Google's published keys). Sessions are random bearer tokens; only
// their SHA-256 hash is stored.

import crypto from 'node:crypto';
import { promisify } from 'node:util';
import { col } from './db.js';

const scrypt = promisify(crypto.scrypt);
const SCRYPT = { N: 16384, r: 8, p: 1, keylen: 64 };
const SESSION_DAYS = 30;

export async function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const hash = await scrypt(password.normalize('NFKC'), salt, SCRYPT.keylen, { N: SCRYPT.N, r: SCRYPT.r, p: SCRYPT.p });
  return ['scrypt', SCRYPT.N, SCRYPT.r, SCRYPT.p, salt.toString('base64'), hash.toString('base64')].join('$');
}

export async function verifyPassword(password, stored) {
  if (typeof stored !== 'string') {
    // Spend the same time as a real check so timing doesn't reveal which accounts exist.
    await hashPassword(password);
    return false;
  }
  const [alg, N, r, p, salt, hash] = stored.split('$');
  if (alg !== 'scrypt') return false;
  const expected = Buffer.from(hash, 'base64');
  const got = await scrypt(password.normalize('NFKC'), Buffer.from(salt, 'base64'), expected.length, { N: +N, r: +r, p: +p });
  return crypto.timingSafeEqual(expected, got);
}

export const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');

export async function createSession(userId) {
  const token = crypto.randomBytes(32).toString('base64url');
  const now = new Date();
  await col('sessions').insertOne({
    tokenHash: sha256(token), user: userId, createdAt: now,
    expiresAt: new Date(now.getTime() + SESSION_DAYS * 864e5),
  });
  return token;
}

export async function deleteSession(token) {
  if (token) await col('sessions').deleteOne({ tokenHash: sha256(token) });
}

/** Returns the user document for a bearer token, or null. */
export async function userForToken(token) {
  if (typeof token !== 'string' || token.length < 20 || token.length > 100) return null;
  const s = await col('sessions').findOne({ tokenHash: sha256(token) });
  if (!s || s.expiresAt < new Date()) return null;
  return col('users').findOne({ _id: s.user });
}

// ---- Google Sign-In ------------------------------------------------------

let jwksCache = { keys: null, until: 0 };

async function googleKeys() {
  if (jwksCache.keys && Date.now() < jwksCache.until) return jwksCache.keys;
  const res = await fetch('https://www.googleapis.com/oauth2/v3/certs');
  if (!res.ok) throw new Error('Could not fetch Google signing keys');
  const { keys } = await res.json();
  const maxAge = Number(/max-age=(\d+)/.exec(res.headers.get('cache-control') || '')?.[1]) || 3600;
  jwksCache = { keys, until: Date.now() + maxAge * 1000 };
  return keys;
}

/** Verifies a Google ID token (JWT, RS256) and returns its claims, or throws. */
export async function verifyGoogleToken(idToken, clientId) {
  if (!clientId) throw Object.assign(new Error('Google sign-in is not configured'), { status: 501, code: 'google_disabled' });
  const fail = () => Object.assign(new Error('Invalid Google credential'), { status: 401, code: 'bad_google_token' });
  if (typeof idToken !== 'string' || idToken.length > 4096) throw fail();
  const parts = idToken.split('.');
  if (parts.length !== 3) throw fail();
  let header, claims;
  try {
    header = JSON.parse(Buffer.from(parts[0], 'base64url'));
    claims = JSON.parse(Buffer.from(parts[1], 'base64url'));
  } catch { throw fail(); }
  if (header.alg !== 'RS256') throw fail();
  const jwk = (await googleKeys()).find((k) => k.kid === header.kid);
  if (!jwk) throw fail();
  const ok = crypto.verify(
    'RSA-SHA256', Buffer.from(`${parts[0]}.${parts[1]}`),
    crypto.createPublicKey({ key: jwk, format: 'jwk' }), Buffer.from(parts[2], 'base64url'),
  );
  const now = Date.now() / 1000;
  if (!ok
    || !['accounts.google.com', 'https://accounts.google.com'].includes(claims.iss)
    || claims.aud !== clientId
    || !(claims.exp > now - 60)
    || !claims.sub
    || !claims.email || claims.email_verified !== true) throw fail();
  return claims;
}

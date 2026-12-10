import * as C from './crypto.js';

const $ = (id) => document.getElementById(id);
const API = (window.CIPHERCHAT_API || '').replace(/\/$/, '');
const WS_URL = API
  ? API.replace(/^http/, 'ws') + '/ws'
  : `${location.protocol === 'https:' ? 'wss' : 'ws'}://${location.host}/ws`;
const MAX_GIF_BYTES = 1.5 * 1024 * 1024;

const state = {
  token: localStorage.getItem('cc.token'),
  me: null,
  privateKey: null,
  convs: new Map(),      // id -> conversation from the server (+ preview)
  keys: new Map(),       // convId -> { peerKey, key: Promise<CryptoKey> }
  msgs: new Map(),       // convId -> { list: [], more: bool }
  active: null,
  ws: null,
  wsRetry: 0,
  typing: new Map(),     // convId -> timeout
  blobUrls: [],
  keysMode: 'setup',
};

// ---------------------------------------------------------------- utilities

function toast(text) {
  const t = $('toast');
  t.textContent = text;
  t.hidden = false;
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => { t.hidden = true; }, 2600);
}

function show(view) {
  for (const v of ['loading', 'auth', 'keys', 'app']) $(v).hidden = v !== view;
}

async function api(path, { method = 'GET', body } = {}) {
  let res;
  try {
    res = await fetch(API + path, {
      method,
      headers: {
        ...(body !== undefined && { 'Content-Type': 'application/json' }),
        ...(state.token && { Authorization: `Bearer ${state.token}` }),
      },
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
  } catch {
    throw Object.assign(new Error("Can't reach the server. Check your connection."), { status: 0 });
  }
  let data = {};
  try { data = await res.json(); } catch { /* empty body */ }
  if (res.status === 401 && state.token && !path.startsWith('/api/auth/')) {
    signOutLocal();
    throw Object.assign(new Error('Your session expired. Please sign in again.'), { status: 401 });
  }
  if (!res.ok) throw Object.assign(new Error(data.message || `Request failed (${res.status})`), { status: res.status, code: data.error });
  return data;
}

const randomId = () => C.b64urlEncode(crypto.getRandomValues(new Uint8Array(12)));

function initials(name) {
  const parts = String(name || '?').trim().split(/\s+/);
  return ((parts[0]?.[0] || '?') + (parts.length > 1 ? parts.at(-1)[0] : '')).toUpperCase();
}

// Profile photos are fetched with the session token (they're private to your contacts)
// and kept as blob URLs, keyed by user id + version.
const avatarCache = new Map();
function avatarUrl(id, v) {
  const key = `${id}:${v}`;
  if (!avatarCache.has(key)) {
    avatarCache.set(key, fetch(`${API}/api/users/${id}/avatar?v=${v}`, { headers: { Authorization: `Bearer ${state.token}` } })
      .then((r) => (r.ok ? r.blob() : null))
      .then((b) => (b && b.type.startsWith('image/') ? URL.createObjectURL(b) : null))
      .catch(() => null));
  }
  return avatarCache.get(key);
}

/** Paints initials on a coloured circle, then the profile photo once it has loaded. */
const AVATAR_GRADIENTS = [
  ['#7b6cff', '#b94cf0'], ['#ff6a9b', '#ff9a5b'], ['#22c1e9', '#5b6cf9'], ['#14a38f', '#3fe08a'],
  ['#f7971e', '#f5c400'], ['#ee0979', '#ff6a00'], ['#8e2de2', '#4a3cf0'], ['#00a99d', '#8fc93d'],
  ['#fc5c7d', '#6a82fb'], ['#36c9a0', '#1d6fb0'], ['#f857a6', '#a457ff'], ['#3a7bd5', '#00d2ff'],
];

function paintAvatar(el, user) {
  const name = user?.name || '?';
  let h = 0;
  for (const ch of String(name)) h = (h * 31 + ch.codePointAt(0)) >>> 0;
  const stamp = `${user?.id}:${user?.avatar || ''}`;
  el.dataset.stamp = stamp;
  el.textContent = initials(name);
  h = Math.imul(h ^ (h >>> 15), 2246822507) >>> 0;
  const [c1, c2] = AVATAR_GRADIENTS[((h ^ (h >>> 13)) >>> 0) % AVATAR_GRADIENTS.length];
  el.style.background = `linear-gradient(135deg, ${c1}, ${c2})`;
  if (!user?.avatar) return;
  avatarUrl(user.id, user.avatar).then((url) => {
    if (!url || el.dataset.stamp !== stamp) return;
    const img = document.createElement('img');
    img.alt = '';
    img.src = url;
    el.replaceChildren(img);
  });
}

/** Center-crops and scales a picked image to a 256x256 JPEG. */
async function squareJpeg(file) {
  const bmp = await createImageBitmap(file);
  const side = Math.min(bmp.width, bmp.height);
  const canvas = document.createElement('canvas');
  canvas.width = canvas.height = 256;
  const ctx = canvas.getContext('2d');
  ctx.fillStyle = '#fff';
  ctx.fillRect(0, 0, 256, 256);
  ctx.drawImage(bmp, (bmp.width - side) / 2, (bmp.height - side) / 2, side, side, 0, 0, 256, 256);
  bmp.close?.();
  const blob = await new Promise((r) => canvas.toBlob(r, 'image/jpeg', 0.85));
  const bytes = new Uint8Array(await blob.arrayBuffer());
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
}

function renderMe() {
  paintAvatar($('me-avatar'), state.me);
  $('me-name').textContent = state.me.name;
  $('menu-remove-photo').hidden = !state.me.avatar;
}

async function setProfilePhoto(file) {
  if (!file) return;
  if (!file.type.startsWith('image/')) return toast('Choose an image');
  try {
    const data = await squareJpeg(file);
    const { user } = await api('/api/me/avatar', { method: 'PUT', body: { data } });
    state.me = { ...state.me, avatar: user.avatar };
    renderMe();
    toast('Profile photo updated');
  } catch (e) {
    toast(e.status !== undefined ? e.message : "Couldn't read that image");
  }
}

const sameDay = (a, b) => new Date(a).toDateString() === new Date(b).toDateString();
const timeOf = (ts) => new Date(ts).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });

function dayLabel(ts) {
  const now = Date.now();
  if (sameDay(ts, now)) return 'Today';
  if (sameDay(ts, now - 864e5)) return 'Yesterday';
  return new Date(ts).toLocaleDateString([], { weekday: 'short', day: 'numeric', month: 'short', year: 'numeric' });
}

function shortWhen(ts) {
  if (sameDay(ts, Date.now())) return timeOf(ts);
  if (sameDay(ts, Date.now() - 864e5)) return 'Yesterday';
  return new Date(ts).toLocaleDateString([], { day: 'numeric', month: 'short' });
}

function lastSeenText(peer) {
  if (peer.online) return 'online';
  if (!peer.lastSeen) return '';
  return sameDay(peer.lastSeen, Date.now())
    ? `last seen today at ${timeOf(peer.lastSeen)}`
    : `last seen ${shortWhen(peer.lastSeen)} at ${timeOf(peer.lastSeen)}`;
}

// ---------------------------------------------------------------- auth

let authMode = 'login';

function setAuthMode(mode) {
  authMode = mode;
  $('tab-login').classList.toggle('active', mode === 'login');
  $('tab-register').classList.toggle('active', mode === 'register');
  $('tab-login').setAttribute('aria-selected', mode === 'login');
  $('tab-register').setAttribute('aria-selected', mode === 'register');
  $('name-row').hidden = mode !== 'register';
  $('auth-submit').textContent = mode === 'login' ? 'Sign in' : 'Create account';
  $('auth-password').autocomplete = mode === 'login' ? 'current-password' : 'new-password';
  $('auth-error').hidden = true;
}

function authError(text) {
  $('auth-error').textContent = text;
  $('auth-error').hidden = !text;
}

let googleReady = false;
async function setupGoogle() {
  if (googleReady) return;
  let cfg;
  try { cfg = await api('/api/config'); } catch { return; }
  if (!cfg.googleClientId) return;
  googleReady = true;
  const s = document.createElement('script');
  s.src = 'https://accounts.google.com/gsi/client';
  s.async = true;
  s.onload = () => {
    window.google.accounts.id.initialize({
      client_id: cfg.googleClientId,
      callback: async ({ credential }) => {
        try { await loggedIn(await api('/api/auth/google', { method: 'POST', body: { credential } })); } catch (e) { authError(e.message); }
      },
    });
    window.google.accounts.id.renderButton($('google-btn'), { theme: 'outline', size: 'large', text: 'continue_with', width: 300 });
    $('google-area').hidden = false;
  };
  document.head.append(s);
}

function showAuth() {
  show('auth');
  setAuthMode(authMode);
  setupGoogle();
}

async function submitAuth(e) {
  e.preventDefault();
  const email = $('auth-email').value.trim();
  const password = $('auth-password').value;
  const name = $('auth-name').value.trim();
  if (!email || !password) return authError('Enter your email and password');
  if (authMode === 'register' && !name) return authError('Enter your name');
  if (authMode === 'register' && password.length < 8) return authError('Password must be at least 8 characters');
  $('auth-submit').disabled = true;
  authError('');
  try {
    const r = authMode === 'login'
      ? await api('/api/auth/login', { method: 'POST', body: { email, password } })
      : await api('/api/auth/register', { method: 'POST', body: { email, password, name } });
    $('auth-password').value = '';
    await loggedIn(r);
  } catch (err) {
    authError(err.message);
  } finally {
    $('auth-submit').disabled = false;
  }
}

async function loggedIn({ token, user }) {
  state.token = token;
  localStorage.setItem('cc.token', token);
  await afterLogin(user);
}

function signOutLocal() {
  const id = state.me?.id;
  state.token = null;
  state.me = null;
  state.privateKey = null;
  localStorage.removeItem('cc.token');
  // The device copy of the private key goes too; the passphrase restores it next time.
  if (id) C.deleteDeviceKey(id).catch(() => {});
  state.ws?.close();
  state.ws = null;
  state.convs.clear(); state.keys.clear(); state.msgs.clear();
  state.active = null;
  revokeBlobs();
  if (location.hash) history.replaceState(null, '', location.pathname);
  showAuth();
}

async function signOut() {
  await disablePushLocally();
  try { await api('/api/auth/logout', { method: 'POST' }); } catch { /* already gone */ }
  signOutLocal();
}

// ---------------------------------------------------------------- encryption keys

async function afterLogin(user) {
  state.me = user;
  if (!user.publicKey) return showKeys('setup');
  const device = await C.loadDeviceKey(user.id).catch(() => null);
  if (device && device.publicKey === user.publicKey) {
    state.privateKey = device.privateKey;
    return startApp();
  }
  showKeys('unlock');
}

function showKeys(mode) {
  state.keysMode = mode;
  show('keys');
  const setup = mode !== 'unlock';
  $('keys-title').textContent = mode === 'unlock' ? 'Unlock your chats' : mode === 'reset' ? 'Reset your encryption keys' : 'Protect your chats';
  $('keys-text').textContent = mode === 'unlock'
    ? 'This device is new to your account. Enter your backup passphrase to restore your encryption key. Without it, your messages cannot be read.'
    : mode === 'reset'
      ? 'This makes a new encryption key. Messages sent before now can no longer be decrypted on any device, and your contacts will see a new safety code.'
      : 'Choose a backup passphrase. Your private key is encrypted with it before a backup is stored, so you can sign in on other devices. We never see it and cannot recover it.';
  $('keys-confirm-row').hidden = !setup;
  $('keys-pass').autocomplete = setup ? 'new-password' : 'current-password';
  $('keys-pass').value = '';
  $('keys-pass2').value = '';
  $('keys-reset').hidden = mode !== 'unlock';
  $('keys-submit').textContent = mode === 'unlock' ? 'Unlock' : 'Create keys';
  $('keys-error').hidden = true;
  $('keys-pass').focus();
}

async function submitKeys(e) {
  e.preventDefault();
  const pass = $('keys-pass').value;
  const err = (t) => { $('keys-error').textContent = t; $('keys-error').hidden = !t; };
  if (pass.length < 8) return err('Use at least 8 characters, ideally a few words.');
  if (state.keysMode !== 'unlock' && pass !== $('keys-pass2').value) return err('The passphrases do not match.');
  $('keys-submit').disabled = true;
  $('keys-submit').textContent = state.keysMode === 'unlock' ? 'Unlocking…' : 'Creating keys…';
  err('');
  try {
    let jwk, user = state.me;
    if (state.keysMode === 'unlock') {
      jwk = await C.unwrapPrivateKey(user.keyBackup, pass, user.publicKey);
    } else {
      const id = await C.generateIdentity();
      jwk = id.jwk;
      const backup = await C.wrapPrivateKey(jwk, pass, id.publicKey);
      ({ user } = await api('/api/me/keys', { method: 'PUT', body: { publicKey: id.publicKey, backup, reset: state.keysMode === 'reset' } }));
      state.me = user;
    }
    state.privateKey = await C.importPrivateKey(jwk);
    await C.saveDeviceKey(user.id, { privateKey: state.privateKey, publicKey: user.publicKey });
    startApp();
  } catch (e2) {
    err(e2.message);
  } finally {
    $('keys-submit').disabled = false;
    if (!$('keys').hidden) $('keys-submit').textContent = state.keysMode === 'unlock' ? 'Unlock' : 'Create keys';
  }
}

function convKey(conv) {
  const peerKey = conv.peer?.publicKey;
  if (!peerKey || !state.privateKey) return null;
  let k = state.keys.get(conv.id);
  if (!k || k.peerKey !== peerKey) {
    k = { peerKey, key: C.conversationKey(state.privateKey, peerKey, conv.id) };
    state.keys.set(conv.id, k);
  }
  return k.key;
}

async function decryptMessage(conv, m) {
  if (m.plain !== undefined) return m.plain;
  const key = convKey(conv);
  m.plain = key ? await C.open(await key, { conv: conv.id, from: m.from, clientId: m.clientId }, m.data) : null;
  return m.plain;
}

// ---------------------------------------------------------------- app shell

async function startApp() {
  show('app');
  renderMe();
  connect();
  await loadConversations();
  const m = /^#\/c\/([a-f0-9]{24})$/.exec(location.hash);
  if (m && state.convs.has(m[1])) openChat(m[1], false);
  syncPush();
}

// ---------------------------------------------------------------- push notifications
//
// The server pushes the sender's name and the message ciphertext. sw.js opens it
// with this device's private key (IndexedDB), so the notification can show the
// text without the server or the push service ever seeing it.

const pushSupported = () => 'serviceWorker' in navigator && 'PushManager' in window && 'Notification' in window;
const isIos = /iPad|iPhone|iPod/.test(navigator.userAgent) || (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);
const isStandalone = matchMedia('(display-mode: standalone)').matches || navigator.standalone === true;

async function subscribePush() {
  const reg = await navigator.serviceWorker.ready;
  const { publicKey } = await api('/api/push/key');
  let sub = await reg.pushManager.getSubscription();
  const want = C.b64urlEncode(C.b64urlDecode(publicKey));
  const have = sub?.options?.applicationServerKey && C.b64urlEncode(new Uint8Array(sub.options.applicationServerKey));
  if (sub && have && have !== want) { await sub.unsubscribe(); sub = null; } // server key changed
  if (!sub) sub = await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: C.b64urlDecode(publicKey) });
  await api('/api/push/subscribe', { method: 'POST', body: sub.toJSON() });
  state.pushActive = true;
}

async function disablePushLocally() {
  state.pushActive = false;
  if (!pushSupported()) return;
  try {
    const sub = await (await navigator.serviceWorker.ready).pushManager.getSubscription();
    if (!sub) return;
    await api('/api/push/unsubscribe', { method: 'POST', body: { endpoint: sub.endpoint } }).catch(() => {});
    await sub.unsubscribe();
  } catch { /* nothing to undo */ }
}

/** Re-registers this device after sign-in if notifications were already allowed. */
async function syncPush() {
  renderPushUi();
  if (!pushSupported() || Notification.permission !== 'granted' || localStorage.getItem('cc.push') === 'off') return;
  try { await subscribePush(); } catch (e) { state.pushActive = false; console.warn('push', e); }
  renderPushUi();
}

async function enablePush() {
  if (!pushSupported()) {
    return toast(isIos && !isStandalone
      ? 'On iPhone: tap Share, then "Add to Home Screen", and open CipherChat from there'
      : "This browser can't show notifications");
  }
  const perm = await Notification.requestPermission();
  if (perm !== 'granted') {
    renderPushUi();
    return toast(perm === 'denied' ? 'Notifications are blocked. Allow them in your browser settings.' : 'Notifications not turned on');
  }
  try {
    await subscribePush();
    localStorage.removeItem('cc.push');
    toast('Notifications on 🔔');
  } catch (e) {
    state.pushActive = false;
    toast("Couldn't turn on notifications: " + (e.message || e));
  }
  renderPushUi();
}

async function disablePush() {
  localStorage.setItem('cc.push', 'off');
  await disablePushLocally();
  toast('Notifications off');
  renderPushUi();
}

function pushIsOn() {
  return !!state.pushActive && Notification.permission === 'granted';
}

function renderPushUi() {
  const on = pushIsOn();
  $('menu-push').textContent = on ? 'Turn off notifications' : 'Turn on notifications';
  const dismissed = localStorage.getItem('cc.pushBanner') === 'no';
  const denied = pushSupported() && Notification.permission === 'denied';
  $('push-banner').hidden = on || dismissed || denied || localStorage.getItem('cc.push') === 'off';
}

function clearNotifications(convId) {
  navigator.serviceWorker?.getRegistration()
    .then((reg) => reg?.getNotifications({ tag: `conv-${convId}` }))
    .then((list) => list?.forEach((n) => n.close()))
    .catch(() => {});
}

function reportVisibility() {
  wsSend({ t: 'visible', on: document.visibilityState === 'visible' });
}

async function loadConversations() {
  try {
    const { conversations } = await api('/api/conversations');
    state.convs = new Map(conversations.map((c) => [c.id, { ...c, typing: !!state.convs.get(c.id)?.typing }]));
    await Promise.all([...state.convs.values()].map(previewOf));
    renderConvList();
    if (state.active && state.convs.has(state.active)) renderChatHeader();
  } catch (e) {
    toast(e.message);
  }
}

async function previewOf(conv) {
  conv.preview = '';
  if (!conv.last) return;
  if (!conv.last.data) { conv.preview = '🔒 Media'; return; }
  const p = await decryptMessage(conv, conv.last);
  conv.preview = !p ? '🔒 Encrypted message' : p.gif ? 'GIF' : p.text;
}

function renderConvList() {
  const ul = $('conv-list');
  const list = [...state.convs.values()].sort((a, b) => b.updatedAt - a.updatedAt);
  $('conv-empty').hidden = list.length > 0;
  ul.replaceChildren(...list.map((c) => {
    const li = document.createElement('li');
    li.className = 'conv' + (c.id === state.active ? ' active' : '');
    li.tabIndex = 0;
    li.dataset.id = c.id;
    const av = document.createElement('div');
    av.className = 'avatar' + (c.peer.online ? ' online' : '');
    paintAvatar(av, c.peer);
    const body = document.createElement('div');
    body.className = 'conv-body';
    const top = document.createElement('div');
    top.className = 'conv-top';
    const name = document.createElement('strong');
    name.textContent = c.peer.name;
    const when = document.createElement('span');
    when.className = 'small muted';
    when.textContent = c.last ? shortWhen(c.last.ts) : '';
    top.append(name, when);
    const bottom = document.createElement('div');
    bottom.className = 'conv-bottom';
    const prev = document.createElement('span');
    prev.className = 'preview small muted';
    if (c.typing) { prev.textContent = 'typing…'; prev.classList.add('typing'); }
    else prev.textContent = (c.last && c.last.from === state.me.id ? '✓ ' : '') + (c.preview || (c.last ? '' : 'New chat'));
    bottom.append(prev);
    if (c.unread && c.id !== state.active) {
      const badge = document.createElement('span');
      badge.className = 'badge';
      badge.textContent = c.unread > 99 ? '99+' : c.unread;
      bottom.append(badge);
    }
    body.append(top, bottom);
    li.append(av, body);
    return li;
  }));
  const unread = list.reduce((n, c) => n + (c.id === state.active ? 0 : c.unread || 0), 0);
  document.title = unread ? `(${unread}) CipherChat` : 'CipherChat';
}

// ---------------------------------------------------------------- one chat

function revokeBlobs() {
  for (const u of state.blobUrls) URL.revokeObjectURL(u);
  state.blobUrls = [];
}

function renderChatHeader() {
  const conv = state.convs.get(state.active);
  if (!conv) return;
  paintAvatar($('peer-avatar'), conv.peer);
  $('peer-name').textContent = conv.peer.name;
  $('peer-status').textContent = conv.typing ? 'typing…' : lastSeenText(conv.peer) || conv.peer.email;
  $('peer-status').classList.toggle('typing', !!conv.typing);
  const ready = !!conv.peer.publicKey;
  setComposerEnabled(ready, ready ? 'Message' : `Waiting for ${conv.peer.name} to set up encryption…`);
}

async function openChat(id, push = true) {
  const conv = state.convs.get(id);
  if (!conv) return;
  if (push && location.hash !== `#/c/${id}`) history.pushState(null, '', `#/c/${id}`);
  state.active = id;
  clearNotifications(id);
  revokeBlobs();
  $('placeholder').hidden = true;
  $('chat').hidden = false;
  $('app').classList.add('show-chat');
  $('safety').hidden = true;
  renderChatHeader();
  renderConvList();
  $('messages').replaceChildren();

  if (state.msgs.get(id)) await renderAll(conv);
  try {
    const { messages, more } = await api(`/api/conversations/${id}/messages?limit=50`);
    if (state.active !== id) return;
    const pending = (state.msgs.get(id)?.list || []).filter((m) => m.pending || m.failed);
    state.msgs.set(id, { list: [...messages, ...pending], more });
    await renderAll(conv);
  } catch (e) {
    toast(e.message);
  }
  markRead(conv);
  if (matchMedia('(min-width: 760px)').matches) $('text').focus();
}

function closeChat() {
  state.active = null;
  revokeBlobs();
  $('chat').hidden = true;
  $('placeholder').hidden = false;
  $('app').classList.remove('show-chat');
  renderConvList();
}

function markRead(conv) {
  if (!conv || document.hidden || state.active !== conv.id) return;
  const hasUnread = conv.unread > 0 || state.msgs.get(conv.id)?.list.some((m) => m.from !== state.me.id && !m.readAt);
  if (!hasUnread) return;
  conv.unread = 0;
  for (const m of state.msgs.get(conv.id)?.list || []) if (m.from !== state.me.id) m.readAt ||= Date.now();
  renderConvList();
  api(`/api/conversations/${conv.id}/read`, { method: 'POST' }).catch(() => {});
}

function isNearBottom() {
  const el = $('messages');
  return el.scrollHeight - el.scrollTop - el.clientHeight < 120;
}

async function renderAll(conv) {
  const box = state.msgs.get(conv.id);
  const ol = $('messages');
  await Promise.all(box.list.map((m) => decryptMessage(conv, m)));
  if (state.active !== conv.id) return;
  revokeBlobs();
  const items = [];
  if (box.more) {
    const li = document.createElement('li');
    li.className = 'load-more';
    const b = document.createElement('button');
    b.className = 'link small';
    b.textContent = 'Load earlier messages';
    b.onclick = () => loadEarlier(conv);
    li.append(b);
    items.push(li);
  } else {
    const intro = document.createElement('li');
    intro.className = 'system';
    intro.textContent = '🔒 Messages are end-to-end encrypted. Nobody outside this chat, not even CipherChat, can read them.';
    items.push(intro);
  }
  let prev = null;
  for (const m of box.list) {
    if (!prev || !sameDay(prev.ts, m.ts)) items.push(dayDivider(m.ts));
    items.push(messageEl(m));
    prev = m;
  }
  ol.replaceChildren(...items);
  ol.scrollTop = ol.scrollHeight;
}

async function loadEarlier(conv) {
  const box = state.msgs.get(conv.id);
  const first = box.list.find((m) => m.id);
  if (!first) return;
  try {
    const { messages, more } = await api(`/api/conversations/${conv.id}/messages?limit=50&before=${first.id}`);
    const ol = $('messages');
    const fromBottom = ol.scrollHeight - ol.scrollTop;
    box.list = [...messages, ...box.list];
    box.more = more;
    await renderAll(conv);
    ol.scrollTop = ol.scrollHeight - fromBottom;
  } catch (e) {
    toast(e.message);
  }
}

function dayDivider(ts) {
  const li = document.createElement('li');
  li.className = 'day';
  li.dataset.day = new Date(ts).toDateString();
  li.textContent = dayLabel(ts);
  return li;
}

function ticks(m) {
  if (m.failed) return { text: '!', cls: 'failed', title: 'Not sent. Tap to retry.' };
  if (m.pending) return { text: '🕓', cls: 'pending', title: 'Sending' };
  if (m.readAt) return { text: '✓✓', cls: 'read', title: 'Read' };
  if (m.deliveredAt) return { text: '✓✓', cls: '', title: 'Delivered' };
  return { text: '✓', cls: '', title: 'Sent' };
}

function isGif(bytes) {
  return bytes.length > 10 && bytes[0] === 0x47 && bytes[1] === 0x49 && bytes[2] === 0x46 && bytes[3] === 0x38
    && (bytes[4] === 0x37 || bytes[4] === 0x39) && bytes[5] === 0x61;
}

function gifElement(b64) {
  let bytes;
  try { bytes = C.b64urlDecode(b64); } catch { return null; }
  if (!isGif(bytes)) return null;
  const img = document.createElement('img');
  img.alt = 'GIF';
  img.decoding = 'async';
  img.width = bytes[6] | (bytes[7] << 8);
  img.height = bytes[8] | (bytes[9] << 8);
  const url = URL.createObjectURL(new Blob([bytes], { type: 'image/gif' }));
  state.blobUrls.push(url);
  img.src = url;
  return img;
}

function messageEl(m) {
  const mine = m.from === state.me.id;
  const li = document.createElement('li');
  li.className = 'msg ' + (mine ? 'mine' : 'theirs');
  li.dataset.client = m.clientId;
  const bubble = document.createElement('div');
  bubble.className = 'bubble';
  const p = m.plain;
  if (!p) {
    bubble.classList.add('undecryptable');
    bubble.textContent = '🔒 This message can’t be decrypted. The encryption keys changed since it was sent.';
  } else if (typeof p.gif === 'string') {
    const img = gifElement(p.gif);
    if (img) { bubble.classList.add('media'); bubble.append(img); } else bubble.textContent = '[invalid GIF]';
  } else {
    const t = document.createElement('span');
    t.className = 'text';
    t.textContent = String(p.text ?? '');
    bubble.append(t);
  }
  const meta = document.createElement('span');
  meta.className = 'meta';
  meta.textContent = timeOf(m.ts);
  if (mine) {
    const tk = ticks(m);
    const s = document.createElement('span');
    s.className = 'ticks ' + tk.cls;
    s.title = tk.title;
    s.textContent = tk.text;
    meta.append(' ', s);
    if (m.failed) li.onclick = () => retry(m);
  }
  bubble.append(meta);
  li.append(bubble);
  return li;
}

function updateMessageEl(m) {
  if (!state.active || m.conv !== state.active) return;
  const el = $('messages').querySelector(`li[data-client="${CSS.escape(m.clientId)}"]`);
  if (el) el.replaceWith(messageEl(m));
}

async function appendMessage(conv, m) {
  await decryptMessage(conv, m);
  if (state.active !== conv.id) return;
  const ol = $('messages');
  const stick = isNearBottom() || m.from === state.me.id;
  const lastDay = [...ol.querySelectorAll('li.day')].at(-1)?.dataset.day;
  if (lastDay !== new Date(m.ts).toDateString()) ol.append(dayDivider(m.ts));
  const el = messageEl(m);
  el.classList.add('enter');
  ol.append(el);
  if (stick) ol.scrollTop = ol.scrollHeight;
}

// ---------------------------------------------------------------- sending

async function sendContent(content) {
  const conv = state.convs.get(state.active);
  if (!conv) return;
  const key = convKey(conv);
  if (!key) return toast(`${conv.peer.name} hasn't set up encryption yet`);
  const clientId = randomId();
  const m = { clientId, from: state.me.id, conv: conv.id, ts: Date.now(), pending: true, plain: content };
  m.data = await C.seal(await key, { conv: conv.id, from: state.me.id, clientId }, content);
  const box = state.msgs.get(conv.id) || { list: [], more: false };
  state.msgs.set(conv.id, box);
  box.list.push(m);
  await appendMessage(conv, m);
  await deliver(conv, m);
}

async function deliver(conv, m) {
  try {
    const { message } = await api(`/api/conversations/${conv.id}/messages`, { method: 'POST', body: { clientId: m.clientId, data: m.data } });
    acceptServerMessage(message);
  } catch (e) {
    m.failed = true;
    m.pending = false;
    updateMessageEl(m);
    toast(e.code === 'too_large' ? 'That is too large to send' : e.message);
  }
}

function retry(m) {
  const conv = state.convs.get(m.conv);
  if (!conv || !m.failed) return;
  m.failed = false;
  m.pending = true;
  updateMessageEl(m);
  deliver(conv, m);
}

// The message box is a contenteditable <div>, not a <textarea>: Android keyboards
// (Gboard, Samsung) only offer their GIF/sticker buttons to fields that accept rich
// content, and Chrome only advertises that for contenteditable elements.
const MAX_TEXT = 4000;

function composerText() {
  return $('text').innerText.replace(/\u00a0/g, ' ').trim();
}

function clearComposer() {
  $('text').replaceChildren();
}

function setComposerEnabled(on, placeholder) {
  const box = $('text');
  box.contentEditable = on ? 'true' : 'false';
  box.setAttribute('aria-disabled', String(!on));
  box.dataset.placeholder = placeholder;
}

async function sendText() {
  const text = composerText();
  if (!text) return;
  if (text.length > MAX_TEXT) return toast(`Message is too long (max ${MAX_TEXT} characters)`);
  clearComposer();
  await sendContent({ text });
}

async function sendGif(file) {
  if (!file) return;
  if (file.type && file.type !== 'image/gif') return toast('Only GIFs can be sent here');
  if (file.size > MAX_GIF_BYTES) return toast('GIF is too big (max 1.5 MB)');
  const bytes = new Uint8Array(await file.arrayBuffer());
  if (!isGif(bytes)) return toast('That file is not a GIF');
  await sendContent({ gif: C.b64urlEncode(bytes) });
}

function firstImage(dt) {
  return [...(dt?.files || [])].find((f) => f.type.startsWith('image/'))
    || [...(dt?.items || [])].find((i) => i.kind === 'file' && i.type.startsWith('image/'))?.getAsFile();
}

// Some keyboards insert the GIF as an <img> instead of firing a paste event:
// pull it out of the box and send it.
async function takeInsertedImages() {
  const imgs = [...$('text').querySelectorAll('img')];
  if (!imgs.length) return;
  imgs.forEach((img) => img.remove());
  for (const img of imgs) {
    try {
      const res = await fetch(img.src);
      await sendGif(await res.blob());
    } catch {
      toast("Couldn't read that GIF. Use the GIF button instead.");
    }
  }
}

let lastTypingSent = 0;
function sendTyping() {
  if (!state.active || Date.now() - lastTypingSent < 2500) return;
  lastTypingSent = Date.now();
  wsSend({ t: 'typing', conv: state.active });
}

// ---------------------------------------------------------------- live updates

function setStatus(text, cls) {
  $('status').textContent = text;
  $('status-dot').className = 'dot ' + (cls || '');
}

function wsSend(obj) {
  if (state.ws?.readyState === WebSocket.OPEN) state.ws.send(JSON.stringify(obj));
}

function connect() {
  if (!state.token || state.ws) return;
  setStatus(state.wsRetry ? 'Reconnecting…' : 'Connecting…', 'warn');
  const ws = new WebSocket(WS_URL);
  state.ws = ws;
  ws.onopen = () => ws.send(JSON.stringify({ t: 'auth', token: state.token }));
  ws.onmessage = (e) => { let msg; try { msg = JSON.parse(e.data); } catch { return; } onEvent(msg); };
  ws.onclose = (e) => {
    if (state.ws !== ws) return;
    state.ws = null;
    if (!state.token) return;
    if (e.code === 4001) return signOutLocal();
    setStatus('Offline · reconnecting', 'bad');
    const delay = Math.min(30_000, 1000 * 2 ** state.wsRetry++);
    setTimeout(connect, delay);
  };
}

/** Merges a server copy into local state. Returns the new message if it wasn't known yet. */
function acceptServerMessage(sm) {
  if (!state.convs.has(sm.conv)) return null;
  const box = state.msgs.get(sm.conv);
  let m = box?.list.find((x) => x.clientId === sm.clientId && x.from === sm.from);
  if (m) {
    const plain = m.plain;
    Object.assign(m, sm, { pending: false, failed: false });
    if (plain !== undefined) m.plain = plain;
    updateMessageEl(m);
    return null;
  }
  m = { ...sm };
  if (box) box.list.push(m);
  return m;
}

async function onEvent(msg) {
  switch (msg.t) {
    case 'ready': {
      reportVisibility();
      const reconnect = state.wsRetry > 0;
      state.wsRetry = 0;
      setStatus('Encrypted · online', 'ok');
      if (reconnect) {
        await loadConversations();
        if (state.active) openChat(state.active, false);
      }
      break;
    }
    case 'msg': {
      const sm = msg.message;
      let conv = state.convs.get(sm.conv);
      let justLoaded = false; // a freshly loaded chat already counts this message as unread
      if (!conv) { await loadConversations(); conv = state.convs.get(sm.conv); justLoaded = true; if (!conv) return; }
      const fresh = acceptServerMessage(sm);
      conv.last = { from: sm.from, ts: sm.ts, clientId: sm.clientId, data: sm.data.length <= 4096 ? sm.data : null };
      conv.updatedAt = sm.ts;
      if (sm.from !== state.me.id) {
        conv.typing = false;
        if (fresh && !justLoaded && !(state.active === sm.conv && !document.hidden)) conv.unread = (conv.unread || 0) + 1;
      }
      if (fresh && state.active === sm.conv) await appendMessage(conv, fresh);
      await previewOf(conv);
      if (state.active === sm.conv) { renderChatHeader(); if (sm.from !== state.me.id) markRead(conv); }
      renderConvList();
      break;
    }
    case 'delivered':
    case 'read': {
      for (const m of state.msgs.get(msg.conv)?.list || []) {
        if (m.from !== state.me.id || !m.id || m.ts > msg.at) continue;
        if (msg.t === 'read' && !m.readAt) { m.readAt = msg.at; m.deliveredAt ||= msg.at; updateMessageEl(m); }
        if (msg.t === 'delivered' && !m.deliveredAt) { m.deliveredAt = msg.at; updateMessageEl(m); }
      }
      break;
    }
    case 'typing': {
      const conv = state.convs.get(msg.conv);
      if (!conv) return;
      conv.typing = true;
      clearTimeout(state.typing.get(msg.conv));
      state.typing.set(msg.conv, setTimeout(() => {
        conv.typing = false;
        renderConvList();
        if (state.active === conv.id) renderChatHeader();
      }, 4000));
      renderConvList();
      if (state.active === conv.id) renderChatHeader();
      break;
    }
    case 'presence': {
      for (const conv of state.convs.values()) {
        if (conv.peer.id !== msg.user) continue;
        conv.peer.online = msg.online;
        conv.peer.lastSeen = msg.lastSeen;
        if (!msg.online) conv.typing = false;
      }
      renderConvList();
      renderChatHeader();
      break;
    }
    case 'peer_keys': {
      for (const conv of state.convs.values()) {
        if (conv.peer.id !== msg.user) continue;
        conv.peer.publicKey = msg.publicKey;
        state.keys.delete(conv.id);
        for (const m of state.msgs.get(conv.id)?.list || []) if (m.id) delete m.plain;
        if (conv.last) delete conv.last.plain;
        await previewOf(conv);
        toast(`${conv.peer.name}'s security code changed`);
        if (state.active === conv.id) { renderChatHeader(); $('safety').hidden = true; renderAll(conv); }
      }
      renderConvList();
      break;
    }
    case 'profile': {
      if (msg.user === state.me.id) {
        state.me = { ...state.me, name: msg.name, avatar: msg.avatar };
        renderMe();
      }
      for (const conv of state.convs.values()) {
        if (conv.peer.id !== msg.user) continue;
        conv.peer.name = msg.name;
        conv.peer.avatar = msg.avatar;
      }
      renderConvList();
      renderChatHeader();
      break;
    }
    case 'error':
      if (msg.error === 'rate_limited') toast('Slow down a little');
      break;
    default:
  }
}

// ---------------------------------------------------------------- wiring

$('tab-login').onclick = () => setAuthMode('login');
$('tab-register').onclick = () => setAuthMode('register');
$('auth-form').addEventListener('submit', submitAuth);
$('keys-form').addEventListener('submit', submitKeys);
$('keys-logout').onclick = signOut;
$('keys-reset').onclick = () => {
  if (confirm('Reset your encryption keys? Messages sent before now will no longer be readable on any device.')) showKeys('reset');
};

$('menu-btn').onclick = (e) => { e.stopPropagation(); $('menu').hidden = !$('menu').hidden; };
document.addEventListener('click', () => { $('menu').hidden = true; });
$('menu-logout').onclick = signOut;
$('avatar-file').addEventListener('change', (e) => { setProfilePhoto(e.target.files[0]); e.target.value = ''; });
$('menu-remove-photo').onclick = async () => {
  try {
    const { user } = await api('/api/me/avatar', { method: 'DELETE' });
    state.me = { ...state.me, avatar: user.avatar };
    renderMe();
    toast('Profile photo removed');
  } catch (e) { toast(e.message); }
};
$('menu-rename').onclick = async () => {
  const name = prompt('Your name', state.me.name);
  if (!name || !name.trim()) return;
  try {
    const { user } = await api('/api/me', { method: 'PATCH', body: { name: name.trim() } });
    state.me = { ...state.me, name: user.name };
    renderMe();
  } catch (e) { toast(e.message); }
};

$('new-chat').addEventListener('submit', async (e) => {
  e.preventDefault();
  const email = $('new-chat-email').value.trim();
  if (!email) return;
  try {
    const { conversation } = await api('/api/conversations', { method: 'POST', body: { email } });
    const existing = state.convs.get(conversation.id);
    state.convs.set(conversation.id, existing ? { ...existing, peer: conversation.peer } : conversation);
    await previewOf(state.convs.get(conversation.id));
    $('new-chat-email').value = '';
    renderConvList();
    openChat(conversation.id);
  } catch (err) { toast(err.message); }
});

$('conv-list').addEventListener('click', (e) => {
  const li = e.target.closest('li.conv');
  if (li) openChat(li.dataset.id);
});
$('conv-list').addEventListener('keydown', (e) => {
  const li = e.target.closest('li.conv');
  if (li && (e.key === 'Enter' || e.key === ' ')) { e.preventDefault(); openChat(li.dataset.id); }
});

$('back').onclick = () => { if (location.hash) history.back(); else closeChat(); };
window.addEventListener('popstate', () => {
  const m = /^#\/c\/([a-f0-9]{24})$/.exec(location.hash);
  if (m && state.convs.has(m[1])) openChat(m[1], false); else if (state.active) closeChat();
});

$('verify').onclick = async () => {
  const s = $('safety');
  if (!s.hidden) { s.hidden = true; return; }
  const conv = state.convs.get(state.active);
  if (!conv?.peer.publicKey) return toast(`${conv?.peer.name || 'They'} hasn't set up encryption yet`);
  $('safety-peer').textContent = conv.peer.name;
  $('safety-code').textContent = await C.safetyCode(state.me.publicKey, conv.peer.publicKey);
  s.hidden = false;
};

$('composer').addEventListener('submit', (e) => { e.preventDefault(); sendText(); });
$('text').addEventListener('keydown', (e) => {
  if (e.key === 'Enter' && !e.shiftKey && !e.isComposing) { e.preventDefault(); sendText(); }
});
$('text').addEventListener('beforeinput', (e) => {
  const f = firstImage(e.dataTransfer);
  if (f) { e.preventDefault(); sendGif(f); }
});
$('text').addEventListener('input', () => {
  const box = $('text');
  if (box.querySelector('img')) takeInsertedImages();
  // Keep :empty (and so the placeholder) working after everything is deleted.
  if (!box.textContent && !box.querySelector('img')) box.replaceChildren();
  if (box.textContent) sendTyping();
});
$('gif-file').addEventListener('change', (e) => { sendGif(e.target.files[0]); e.target.value = ''; });
$('gif-btn').addEventListener('keydown', (e) => {
  if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); $('gif-file').click(); }
});
$('text').addEventListener('paste', (e) => {
  e.preventDefault();
  const f = firstImage(e.clipboardData);
  if (f) return sendGif(f);
  // Paste as plain text only, never as formatted HTML.
  const text = e.clipboardData?.getData('text/plain');
  if (text) document.execCommand('insertText', false, text);
});
const chatEl = $('chat');
chatEl.addEventListener('dragover', (e) => { e.preventDefault(); chatEl.classList.add('dragging'); });
chatEl.addEventListener('dragleave', () => chatEl.classList.remove('dragging'));
chatEl.addEventListener('drop', (e) => {
  e.preventDefault();
  chatEl.classList.remove('dragging');
  sendGif(firstImage(e.dataTransfer));
});

$('menu-push').onclick = () => { $('menu').hidden = true; (pushIsOn() ? disablePush : enablePush)(); };
$('push-enable').onclick = enablePush;
$('push-dismiss').onclick = () => { localStorage.setItem('cc.pushBanner', 'no'); renderPushUi(); };
// Tapping a notification while the app is already open: jump to that chat.
navigator.serviceWorker?.addEventListener('message', (e) => {
  if (e.data?.t === 'open' && state.convs.has(e.data.conv)) openChat(e.data.conv);
});
document.addEventListener('visibilitychange', reportVisibility);
window.addEventListener('pagehide', () => wsSend({ t: 'visible', on: false }));
document.addEventListener('visibilitychange', () => {
  if (!document.hidden && state.active) markRead(state.convs.get(state.active));
});

let installEvent = null;
window.addEventListener('beforeinstallprompt', (e) => { e.preventDefault(); installEvent = e; $('install').hidden = false; });
$('install').onclick = async () => { if (!installEvent) return; installEvent.prompt(); installEvent = null; $('install').hidden = true; };

if ('serviceWorker' in navigator) navigator.serviceWorker.register('sw.js').catch(() => {});

// ---------------------------------------------------------------- boot

async function boot() {
  if (!state.token) return showAuth();
  const slow = setTimeout(() => {
    $('loading').querySelector('p').textContent = 'Waking up the server… (free hosting sleeps when idle, this can take up to a minute)';
  }, 3000);
  try {
    const { user } = await api('/api/me');
    await afterLogin(user);
  } catch (e) {
    if (e.status === 401) return;
    $('loading').querySelector('p').textContent = e.message;
    setTimeout(boot, 5000);
  } finally {
    clearTimeout(slow);
  }
}

boot();

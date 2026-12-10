import { newSecret, secretFromPassphrase, openRoom, seal, open, b64urlEncode, b64urlDecode } from './crypto.js';

const $ = (id) => document.getElementById(id);
const store = {
  get(k, d) { try { const v = localStorage.getItem(k); return v == null ? d : JSON.parse(v); } catch { return d; } },
  set(k, v) { try { localStorage.setItem(k, JSON.stringify(v)); } catch { /* private mode */ } },
};

// A random per-device id so we can tell our own messages apart. Sent only inside ciphertext.
let clientId = store.get('cc.client', null);
if (!clientId) { clientId = b64urlEncode(crypto.getRandomValues(new Uint8Array(9))); store.set('cc.client', clientId); }

let room = null;        // { key, roomId, safety, secret }
let ws = null;
let retry = 0;
let retryTimer = null;
const seen = new Set();

// ---------- helpers ----------
function toast(text) {
  const t = $('toast');
  t.textContent = text;
  t.hidden = false;
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => { t.hidden = true; }, 2200);
}

function displayName() {
  return ($('name').value.trim() || 'Anonymous').slice(0, 32);
}

function relayUrl() {
  if (window.CIPHERCHAT_RELAY) return window.CIPHERCHAT_RELAY;
  return `${location.protocol === 'https:' ? 'wss' : 'ws'}://${location.host}/ws`;
}

function inviteLink(secret) {
  return `${location.origin}${location.pathname}#k=${b64urlEncode(secret)}`;
}

// ---------- recent rooms (kept only on this device) ----------
function recents() { return store.get('cc.recent', []); }
function remember(r, label) {
  const list = recents().filter((x) => x.id !== r.roomId);
  list.unshift({ id: r.roomId, k: b64urlEncode(r.secret), label, at: Date.now() });
  store.set('cc.recent', list.slice(0, 10));
}
function renderRecents() {
  const list = recents();
  $('recent-card').hidden = list.length === 0;
  const ul = $('recent');
  ul.replaceChildren();
  for (const r of list) {
    const li = document.createElement('li');
    const openBtn = document.createElement('button');
    openBtn.className = 'open';
    openBtn.textContent = `${r.label} · ${new Date(r.at).toLocaleDateString()}`;
    openBtn.onclick = () => { location.hash = `k=${r.k}`; };
    const forget = document.createElement('button');
    forget.className = 'forget';
    forget.textContent = 'Forget';
    forget.title = 'Remove this room key from this device';
    forget.onclick = () => { store.set('cc.recent', recents().filter((x) => x.id !== r.id)); renderRecents(); };
    li.append(openBtn, forget);
    ul.append(li);
  }
}

// ---------- views ----------
function showHome() {
  disconnect();
  room = null;
  $('chat').hidden = true;
  $('home').hidden = false;
  renderRecents();
}

async function enterRoom(secret, label) {
  room = await openRoom(secret);
  const existing = recents().find((x) => x.id === room.roomId);
  const name = existing?.label || label || `Room ${room.roomId.slice(0, 6)}`;
  remember(room, name);
  seen.clear();
  for (const img of $('messages').querySelectorAll('img[src^="blob:"]')) URL.revokeObjectURL(img.src);
  $('messages').replaceChildren();
  $('room-label').textContent = name;
  $('safety-code').textContent = room.safety;
  $('safety').hidden = true;
  $('home').hidden = true;
  $('chat').hidden = false;
  system('Messages are end-to-end encrypted. Share the invite link only with people you trust.');
  connect();
  $('text').focus();
}

async function route() {
  const m = /^#k=([A-Za-z0-9_-]{43})$/.exec(location.hash);
  if (!m) return showHome();
  try {
    await enterRoom(b64urlDecode(m[1]));
  } catch {
    toast('That invite link is not valid');
    history.replaceState(null, '', location.pathname);
    showHome();
  }
}

// ---------- connection ----------
function setStatus(text, cls) {
  $('status').textContent = text;
  $('status-dot').className = `dot ${cls || ''}`;
}

function connect() {
  disconnect();
  const current = room;
  setStatus('Connecting…');
  const sock = new WebSocket(relayUrl());
  ws = sock;
  sock.onopen = () => {
    retry = 0;
    setStatus('Encrypted', 'ok');
    sock.send(JSON.stringify({ t: 'join', room: current.roomId }));
  };
  sock.onmessage = async (ev) => {
    let msg;
    try { msg = JSON.parse(ev.data); } catch { return; }
    if (room !== current) return;
    if (msg.t === 'presence') $('presence').textContent = msg.n;
    else if (msg.t === 'history') for (const item of msg.items) await receive(item);
    else if (msg.t === 'msg') await receive(msg);
    else if (msg.t === 'error' && msg.error === 'rate_limited') toast('Slow down a little');
    else if (msg.t === 'error' && msg.error === 'too_large') toast('That message was too large to send');
  };
  sock.onclose = () => {
    if (ws !== sock || room !== current) return;
    setStatus('Offline — reconnecting', 'bad');
    retryTimer = setTimeout(connect, Math.min(15000, 500 * 2 ** retry++));
  };
}

function disconnect() {
  clearTimeout(retryTimer);
  if (ws) { const s = ws; ws = null; s.close(); }
}

// ---------- GIFs ----------
const MAX_GIF_BYTES = 1.5 * 1024 * 1024;

function isGif(bytes) {
  // "GIF87a" or "GIF89a"
  return bytes.length > 10 && bytes[0] === 0x47 && bytes[1] === 0x49 && bytes[2] === 0x46 && bytes[3] === 0x38
    && (bytes[4] === 0x37 || bytes[4] === 0x39) && bytes[5] === 0x61;
}

// Turns decrypted GIF bytes into an <img>. Bytes are checked to really be a GIF and
// the Blob is forced to image/gif, so a sender cannot smuggle in SVG or HTML.
function gifElement(b64) {
  let bytes;
  try { bytes = b64urlDecode(b64); } catch { return null; }
  if (!isGif(bytes)) return null;
  const img = document.createElement('img');
  img.alt = 'GIF';
  img.decoding = 'async';
  img.width = bytes[6] | (bytes[7] << 8);  // logical screen size from the header,
  img.height = bytes[8] | (bytes[9] << 8); // so the layout does not jump on load
  img.src = URL.createObjectURL(new Blob([bytes], { type: 'image/gif' }));
  return img;
}

async function sendGif(file) {
  if (!file || !room) return;
  if (file.type && file.type !== 'image/gif') return toast('Only GIF files are supported');
  if (file.size > MAX_GIF_BYTES) return toast('GIF is too big (max 1.5 MB)');
  const bytes = new Uint8Array(await file.arrayBuffer());
  if (!isGif(bytes)) return toast('That file is not a GIF');
  toast('Encrypting GIF…');
  await sendPayload({ gif: b64urlEncode(bytes) });
}

// ---------- messages ----------
async function receive({ data, ts }) {
  const p = await open(room, data);
  if (!p || typeof p.id !== 'string') return; // not for us / tampered
  if (typeof p.text !== 'string' && typeof p.gif !== 'string') return;
  if (seen.has(p.id)) return;
  seen.add(p.id);
  render({ ...p, ts: ts || p.ts });
}

function system(text) {
  const li = document.createElement('li');
  li.className = 'system';
  li.textContent = text;
  $('messages').append(li);
}

function render(p) {
  const list = $('messages');
  const atBottom = list.scrollHeight - list.scrollTop - list.clientHeight < 80;
  const li = document.createElement('li');
  li.className = `msg${p.from === clientId ? ' mine' : ''}`;
  const meta = document.createElement('div');
  meta.className = 'meta';
  meta.textContent = `${p.from === clientId ? 'You' : String(p.name || 'Anonymous').slice(0, 32)} · ${new Date(p.ts).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}`;
  const bubble = document.createElement('div');
  bubble.className = 'bubble';
  if (typeof p.gif === 'string') {
    const img = gifElement(p.gif);
    if (!img) return;
    bubble.classList.add('media');
    bubble.append(img);
    img.addEventListener('load', () => { if (atBottom || p.from === clientId) list.scrollTop = list.scrollHeight; });
  } else {
    bubble.textContent = p.text; // never innerHTML
  }
  li.append(meta, bubble);
  list.append(li);
  if (atBottom || p.from === clientId) list.scrollTop = list.scrollHeight;
  if (document.hidden && p.from !== clientId) document.title = '• CipherChat';
}

async function sendPayload(content) {
  if (!ws || ws.readyState !== WebSocket.OPEN) { toast('Not connected yet'); return false; }
  const payload = { id: b64urlEncode(crypto.getRandomValues(new Uint8Array(12))), from: clientId, name: displayName(), ts: Date.now(), ...content };
  ws.send(JSON.stringify({ t: 'msg', data: await seal(room, payload) }));
  return true;
}

async function sendMessage() {
  const box = $('text');
  const text = box.value.trim();
  if (!text || !room) return;
  if (!(await sendPayload({ text }))) return;
  box.value = '';
  box.style.height = '';
}

// ---------- wiring ----------
$('name').value = store.get('cc.name', '');
$('name').addEventListener('input', () => store.set('cc.name', $('name').value.trim()));

$('create').onclick = () => { location.hash = `k=${b64urlEncode(newSecret())}`; };

$('pass-form').onsubmit = async (e) => {
  e.preventDefault();
  const pass = $('passphrase').value;
  if (pass.length < 12) return toast('Use at least 12 characters');
  $('pass-btn').disabled = true;
  $('pass-btn').textContent = 'Deriving key…';
  try {
    const secret = await secretFromPassphrase(pass);
    $('passphrase').value = '';
    const r = await openRoom(secret);
    if (!recents().some((x) => x.id === r.roomId)) remember(r, 'Passphrase room');
    location.hash = `k=${b64urlEncode(secret)}`;
  } finally {
    $('pass-btn').disabled = false;
    $('pass-btn').textContent = 'Join room';
  }
};

$('back').onclick = () => { history.replaceState(null, '', location.pathname); showHome(); };
$('verify').onclick = () => { $('safety').hidden = !$('safety').hidden; };
$('share').onclick = async () => {
  const url = inviteLink(room.secret);
  if (navigator.share) {
    try { await navigator.share({ title: 'Join my encrypted CipherChat room', url }); return; } catch { /* cancelled */ }
  }
  try { await navigator.clipboard.writeText(url); toast('Invite link copied'); }
  catch { prompt('Copy this invite link', url); }
};

$('composer').onsubmit = (e) => { e.preventDefault(); sendMessage(); };
$('text').addEventListener('keydown', (e) => {
  if (e.key === 'Enter' && !e.shiftKey && !e.isComposing) { e.preventDefault(); sendMessage(); }
});
$('text').addEventListener('input', (e) => {
  e.target.style.height = '';
  e.target.style.height = `${Math.min(e.target.scrollHeight, 140)}px`;
});
// GIFs: button, paste, drag and drop.
// The GIF button is a <label for="gif-file">, so a click opens the picker natively.
// Enter/Space do the same for keyboard users.
$('gif-btn').addEventListener('keydown', (e) => {
  if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); $('gif-file').click(); }
});
$('gif-file').onchange = (e) => { sendGif(e.target.files[0]); e.target.value = ''; };
$('text').addEventListener('paste', (e) => {
  const file = [...(e.clipboardData?.files || [])].find((f) => f.type === 'image/gif');
  if (file) { e.preventDefault(); sendGif(file); }
});
let dragDepth = 0;
$('chat').addEventListener('dragenter', (e) => { if (e.dataTransfer?.types.includes('Files')) { dragDepth++; $('chat').classList.add('dragging'); } });
$('chat').addEventListener('dragleave', () => { if (--dragDepth <= 0) { dragDepth = 0; $('chat').classList.remove('dragging'); } });
$('chat').addEventListener('dragover', (e) => e.preventDefault());
$('chat').addEventListener('drop', (e) => {
  e.preventDefault();
  dragDepth = 0;
  $('chat').classList.remove('dragging');
  sendGif([...(e.dataTransfer?.files || [])][0]);
});

document.addEventListener('visibilitychange', () => { if (!document.hidden) document.title = 'CipherChat'; });

// PWA install + offline shell
let installEvent = null;
window.addEventListener('beforeinstallprompt', (e) => { e.preventDefault(); installEvent = e; $('install').hidden = false; });
$('install').onclick = async () => { if (!installEvent) return; installEvent.prompt(); await installEvent.userChoice; installEvent = null; $('install').hidden = true; };
if ('serviceWorker' in navigator) navigator.serviceWorker.register('sw.js').catch(() => {});

window.addEventListener('hashchange', route);
route();

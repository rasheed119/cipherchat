# CipherChat

An end-to-end encrypted chat app that installs as a PWA. Messages are encrypted in the
browser with the Web Crypto API; the relay server only ever stores and forwards ciphertext.

- **Vercel** hosts the static PWA (`client/`).
- **Render** runs the WebSocket relay (`server/`), which also serves the same PWA.

## How the encryption works

| Piece | What it is |
| --- | --- |
| Room secret | 32 random bytes, kept in the invite link's `#k=` fragment. Browsers never send the fragment to a server. |
| Passphrase rooms | Secret = PBKDF2-SHA-256(passphrase, 600 000 iterations). Same passphrase → same room. |
| Message key | HKDF-SHA-256(secret) → AES-GCM-256 key, non-extractable. |
| Each message | `{id, from, name, ts, text}` or `{…, gif}` as JSON, sealed with AES-GCM, a fresh 96-bit IV and the room id as associated data. Display names are inside the ciphertext. |
| Room id (all the relay sees) | First 16 bytes of SHA-256("cipherchat/room/" ‖ secret). |
| Safety code | 30 digits from SHA-256("cipherchat/verify/" ‖ secret); compare out of band to confirm you share the key. |

**GIFs** (up to 1.5 MB) are sent with the GIF button, by pasting, or by dropping a file on the
chat. The file bytes travel inside the same encrypted message, so the relay sees only
ciphertext, and no third-party GIF service is contacted. On receipt the bytes must start
with a GIF header and are shown from an `image/gif` blob, so a sender cannot slip in SVG or HTML.

The relay keeps up to 200 ciphertext messages (at most 20 MB) per room for 24 hours, in memory
only, with a 150 MB cap across all rooms, so people who join late can catch up. Restarting the
relay wipes it.

### Limits, honestly stated

- Anyone holding the invite link can read and post. There are no per-user keys, so there is
  no forward secrecy and no way to remove someone except moving to a new room.
- Recent room links are saved in this browser's `localStorage` so you can reopen them;
  use **Forget** to remove one.
- You are trusting whichever host serves you the JavaScript. Self-host if that matters.
- The relay can see timing, message sizes, IP addresses and how many people are in a room.

## Run locally

```bash
npm install
npm start          # http://localhost:8080 (serves the PWA and the relay)
npm test           # crypto round-trip and tamper tests
npm run icons      # regenerate PNG icons
```

## Deploy

**Render** — `render.yaml` defines a free Node web service named `cipherchat-relay`
(`npm ci --omit=dev`, `npm start`, health check `/healthz`).

**Vercel** — `vercel.json` publishes `client/` as a static site with no build step.
`client/config.js` points non-Render hosts at `wss://cipherchat-relay-3tkd.onrender.com/ws`;
change it if your relay lives elsewhere.

Free Render services sleep when idle, so the first connection after a quiet spell can take
up to a minute; the client keeps retrying until it connects.

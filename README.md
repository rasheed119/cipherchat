# CipherChat

A WhatsApp-style messenger with end-to-end encryption that installs as a PWA.

- Sign up with **email and password** or **Continue with Google**.
- Start a 1:1 chat by entering someone's email. You get live delivery, typing indicators,
  online and last-seen status, and ✓ / ✓✓ / blue ✓✓ ticks for sent, delivered and read.
- Set a **profile photo** from the ⋮ menu or by tapping your avatar. It's cropped to a square on
  your device, and only you and people you have a chat with can load it.
- Text and **GIFs** (up to 1.5 MB) are encrypted in the browser. **MongoDB** stores accounts
  and the *ciphertext* history, so chats sync across devices.
- **Vercel** hosts the static PWA (`client/`).
- **Render** runs the API and WebSocket server (`server/`), which also serves the same PWA.

## How the encryption works

| Piece | What it is |
| --- | --- |
| Identity key | Each account has an ECDH P-256 key pair made in the browser. The public key is published. The private key stays on the device in IndexedDB as a non-extractable `CryptoKey`. |
| Key backup | So a new device can restore it, the private key is encrypted with your **backup passphrase** before it is uploaded: PBKDF2-SHA-256 with 600 000 iterations and a random salt, then AES-GCM-256. The server never sees the passphrase, and it cannot be recovered. |
| Chat key | ECDH(my private key, their public key) → HKDF-SHA-256, salted with the conversation id → an AES-GCM-256 key per conversation. |
| Each message | `{text}` or `{gif}` as JSON, sealed with AES-GCM, a fresh 96-bit IV, and the conversation id, sender id and message id as associated data. The server cannot move a message to another chat or attribute it to the other person. |
| Safety code | 30 digits from SHA-256 of both public keys. Compare it in person or on a call (the 🔒 button) to rule out a server-substituted key. |

**What MongoDB holds:**

- `users`: email, name, scrypt password hash or Google id, public key, and the encrypted key backup.
- `sessions`: SHA-256 hashes of login tokens, with a 30-day TTL.
- `conversations`: the two members, timestamps and unread counts.
- `messages`: sender, recipient, ciphertext and timestamps.
- `avatars`: profile photos (256×256 JPEG). These are **not** end-to-end encrypted, like
  profile photos in most messengers.

The server never stores message text, GIFs or private keys in readable form.

**GIFs** travel inside the same encrypted message. When one arrives, its bytes must start with a
GIF header, and it is shown from an `image/gif` blob, so a sender can't slip in SVG or HTML.

### Push notifications

Turn them on from the banner in the chat list or the ⋮ menu. When a message arrives and none of
your open CipherChat tabs is in front of you, the server sends a Web Push to each device you
enabled. The push holds the sender's name and the message **ciphertext**, never the text. The
service worker (`client/sw.js`) opens it with the private key already stored on that device and
shows the text, so neither the server nor the push service (Google, Mozilla, Apple) can read it.
A device that can't decrypt shows "New message". Big messages such as GIFs are announced as
"New message" too.

- Signing out removes the device's subscription.
- The server only sends to the known push services (Google, Mozilla, Apple, Microsoft).
- **iPhone/iPad:** iOS only allows web push for installed apps. Open the site in Safari, tap
  Share, then **Add to Home Screen**, and turn notifications on from the app on your home screen.
- VAPID keys are created on first use and kept in MongoDB (`config` collection). To manage
  them yourself, set `VAPID_PUBLIC_KEY` and `VAPID_PRIVATE_KEY`.

### Limits, honestly stated

- **No forward secrecy.** The chat key is fixed for each pair of identity keys. If a private key
  *and* the stored ciphertext both leak, past messages can be read. Signal-style ratcheting
  would fix this.
- **The backup is only as strong as the backup passphrase.** The server holds the encrypted
  backup, so a weak passphrase could be brute-forced offline. Use a few random words.
- **Email sign-ups are not verified.** No mail is sent, so someone could register an address
  they don't own. Check the safety code with people who matter. Google sign-ins are verified
  by Google. An email that is already registered with a password can't then be used for
  Google sign-in, and the reverse holds too.
- **Resetting keys** ("Forgot passphrase?") makes earlier messages unreadable everywhere, and
  your contacts see a new safety code.
- **The server can see metadata:** who talks to whom, when, message sizes, and IP addresses.
- **You trust whoever serves the JavaScript.** Self-host if that matters.

## Run locally

```bash
npm install
npm run dev        # http://localhost:8080, using a throwaway in-memory MongoDB
MONGODB_URI=mongodb://localhost:27017 npm run dev   # or a real database
npm test           # crypto tests + full API/WebSocket test against an in-memory MongoDB
```

## Configuration (environment variables)

| Variable | Needed | What it does |
| --- | --- | --- |
| `MONGODB_URI` | yes | MongoDB connection string, e.g. a MongoDB Atlas `mongodb+srv://…` URI. Without it the API answers 503. |
| `MONGODB_DB` | no | Database name (default `cipherchat`). |
| `GOOGLE_CLIENT_ID` | no | OAuth 2.0 Web client id. When set, the "Continue with Google" button appears. |
| `CORS_ORIGINS` | no | Comma-separated origins allowed to call the API (default `https://cipherchat-rose.vercel.app`). |
| `VAPID_PUBLIC_KEY`, `VAPID_PRIVATE_KEY` | no | Web Push keys (from `npx web-push generate-vapid-keys`). If unset, they are generated once and stored in MongoDB. |
| `VAPID_SUBJECT` | no | Contact URL or `mailto:` sent to push services (default: the Vercel site URL). |

### MongoDB Atlas

1. Create a free M0 cluster.
2. Add a database user.
3. Under Network Access, allow `0.0.0.0/0`, because Render's free IPs aren't fixed.
4. Copy the `mongodb+srv://` connection string into `MONGODB_URI` on Render.

### Google sign-in

1. In Google Cloud Console → APIs & Services → Credentials, create an **OAuth client ID**
   of type **Web application**.
2. Add these **Authorized JavaScript origins**:
   - `https://cipherchat-rose.vercel.app`
   - `https://cipherchat-relay-3tkd.onrender.com`
   - `http://localhost:8080`
3. Put the client id in `GOOGLE_CLIENT_ID` on Render.

The server checks Google's ID-token signature against Google's published keys, along with
the audience, issuer, expiry and `email_verified`.

## Deploy

- **Render:** `render.yaml` defines the `cipherchat-relay` web service
  (`npm ci --omit=dev`, `npm start`, health check `/healthz`). Set the environment variables
  above in the dashboard.
- **Vercel:** `vercel.json` publishes `client/` as a static site with no build step.
  `client/config.js` points every non-Render host at `https://cipherchat-relay-3tkd.onrender.com`.
  The CSP in `client/index.html` allows that host too. Update both if your server moves.

Free Render services sleep when idle, so the first request after a quiet spell can take
up to a minute. The app shows "Waking up the server…" and retries on its own.

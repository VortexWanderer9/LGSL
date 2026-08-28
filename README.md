# Local Game Security Lab

A self-contained, local-only lab for learning how HTTPS interception, session
authentication, and client-side tampering work — against a tiny game you own
and run entirely on your own machine and your own test iPhone.

**Scope reminder:** everything here talks only to `localhost`/your LAN. Do not
point the client at any server you don't own, and do not use these techniques
against anyone else's traffic or software.

```
Computer
  ↓
Local Game Server   (this repo: server/)
  ↓
HTTP Toolkit         (intercepting proxy, runs on the same computer)
  ↓
Wi-Fi                (same LAN as your iPhone)
  ↓
My test iPhone
  ↓
My test game         (this repo: client/, opened in Safari)
```

---

## 1. Project layout

```
game-security-lab/
  server/           Node.js/Express backend + SQLite dev database
    server.js       All routes, two lab modes, tampering demo
    db.js           SQLite schema (users, characters, sessions)
    generate-cert.js  Creates a self-signed HTTPS cert for the server itself
    certs/          Generated cert/key (after you run gen-cert)
  client/
    index.html      Single-page test client (works in any browser, incl. Safari on iPhone)
  README.md         This file
```

Why a web client instead of a native iPhone app: a real native app needs
Xcode, an Apple ID, and code signing, none of which can be produced from a
text-generation environment. A web page served over HTTPS and opened in
Safari on your iPhone behaves identically for the purposes of this lab —
HTTP Toolkit intercepts its traffic exactly the same way it would a native
app's. If you later want a native shell, you can wrap this same client in an
`WKWebView`-based Xcode project yourself; the server/API side needs no
changes either way.

---

## 2. Start the game server

```bash
cd server
npm install
npm run gen-cert        # generates server/certs/server.key + server.cert (one-time)

# Pick ONE mode:
LAB_MODE=secure PORT=4443 npm start
# or
LAB_MODE=vulnerable PORT=4443 npm start
```

You should see:

```
=== LOCAL SECURITY LAB SERVER (HTTPS) ===
Mode: SECURE
Listening on https://0.0.0.0:4443
```

Leave this running in its own terminal. It prints a labeled trace
(`[LAB][...]`) of every login, auth check, and game request as it happens —
this is your "development-only observe mode" for watching login → token
issuance → authenticated requests → tampering attempts in real time.

**Modes, what they mean:**

| | `LAB_MODE=vulnerable` | `LAB_MODE=secure` |
|---|---|---|
| Token type | random opaque bearer token | short-lived JWT (15 min) |
| Expiration | effectively none | enforced, 15 minutes |
| Storage | returned in plain JSON only | httpOnly + Secure + SameSite cookie, also returned once for the test client |
| Logout | marks DB row revoked | clears cookie; JWT also expires on its own |
| Purpose | let you *see* the consequence of long-lived, unprotected tokens | show the fix |

Both modes always expose `/game/move-unsafe` (trusts client speed) and
`/game/move-safe` (server computes movement) so you can compare them however
the server session mode is configured.

---

## 3. Open the test client

Locally on your computer, just open `client/index.html` in a browser, or
serve it:

```bash
cd client
python3 -m http.server 8080
```

Then visit `http://localhost:8080`. Set the "development server URL" field
to `https://localhost:4443` (or your LAN IP — see below) and click **Check
connection**.

You can register a test user, log in, view the game screen (player name, ID,
position, speed, coins, inventory), and trigger the movement tampering demo.

---

## 4. Find your computer's LAN IP

- **macOS:** System Settings → Wi-Fi → Details → IP Address, or run
  `ipconfig getifaddr en0` in Terminal.
- **Windows:** `ipconfig` in Command Prompt, look for "IPv4 Address" under
  your active adapter.
- **Linux:** `ip addr show` or `hostname -I`.

It will look like `192.168.1.50` or `10.0.0.23`. Your iPhone and computer
must be on the **same Wi-Fi network** for the next steps to work.

Update the client's "development server URL" field to
`https://<your-LAN-IP>:4443` once you move to testing from the iPhone.

---

## 5. Install and start HTTP Toolkit

1. Download HTTP Toolkit from https://httptoolkit.com/ and install it on
   your computer (the same machine running the game server).
2. Launch it and choose **"Intercept" → "Android/iOS device via QR code"**
   (or similar — the option intercepts traffic from another device on your
   LAN through this computer).
3. HTTP Toolkit will show a QR code and/or a proxy address + port
   (commonly port `8000`).

Leave HTTP Toolkit running with its interception view open — this is where
you'll watch your test game's requests appear.

---

## 6. Configure the iPhone's Wi-Fi proxy

On your **test iPhone**:

1. Settings → Wi-Fi → tap the ⓘ next to your connected network.
2. Scroll to **HTTP Proxy** → set to **Manual**.
3. **Server**: your computer's LAN IP (from step 4).
4. **Port**: the port HTTP Toolkit showed you (often `8000`).
5. Save.

All HTTP/HTTPS traffic from the iPhone now routes through HTTP Toolkit on
your computer.

---

## 7. Install and trust the HTTP Toolkit CA certificate on the test iPhone

This is a **separate certificate from the one the game server generated** in
step 2 — this one lets HTTP Toolkit decrypt HTTPS traffic for inspection.

1. In HTTP Toolkit, open the menu for installing its CA certificate on iOS
   (it typically gives you a URL to visit, e.g. `http://amiusing.httptoolkit.tech/certificate`
   or a direct download link — check the app's own instructions, since the
   exact wording changes between versions).
2. On the iPhone (with the proxy already configured so it can reach your
   computer), open Safari and visit that URL, or use HTTP Toolkit's QR code
   to trigger the download directly.
3. iOS will prompt "This website is trying to download a configuration
   profile" → **Allow**.
4. Go to Settings → **Profile Downloaded** (near the top) → **Install** →
   enter your passcode → **Install** again → **Done**.
5. **Critical extra step on iOS:** go to Settings → General → About →
   Certificate Trust Settings → toggle **full trust** ON for the HTTP
   Toolkit root certificate. Without this step the profile is installed but
   HTTPS interception will still fail.

You can remove this profile any time — see the "undo" section below.

---

## 8. Verify your test game's HTTPS traffic appears

1. Make sure the game server is running (step 2) and reachable at
   `https://<LAN-IP>:4443` from the iPhone's browser — you may see a
   certificate warning the first time because the *server's own* cert is
   self-signed; that's expected in this lab and safe to proceed past for
   your own dev server.
2. On the iPhone, open Safari, go to `http://<computer-LAN-IP>:8080`
   (wherever you're serving `client/index.html`), enter
   `https://<computer-LAN-IP>:4443` as the server URL, and tap **Check
   connection**.
3. Switch to HTTP Toolkit on your computer — you should see the
   `GET /lab/info` request appear, along with headers and body.
4. Register a test user and log in from the iPhone client; watch
   `POST /register` and `POST /login` show up in HTTP Toolkit, and compare
   with the `[LAB][...]` log lines printed in your server terminal.

If you see the requests in HTTP Toolkit, interception is working.

---

## 9. Try the tampering demonstration

With HTTP Toolkit intercepting:

1. Trigger a "Move (unsafe)" action from the client.
2. In HTTP Toolkit, find that `POST /game/move-unsafe` request and use its
   "intercept and edit" / "rewrite" feature to change `"speed": 10` to
   something like `"speed": 999` before it reaches the server.
3. Refresh the game state in the client — you'll see the tampered speed was
   accepted and stored, because the vulnerable endpoint trusts whatever the
   client says.
4. Do the same with "Move (safe)" — no matter what you try to inject, the
   server only ever applies its own fixed `BASE_SPEED`, because that
   endpoint recalculates movement itself instead of trusting client input.

This is the core lesson: **the client is not a trustworthy source of game
state.** Anything that determines what's fair (speed, damage, currency,
score) must be computed or validated server-side.

---

## 10. Session security demonstration

1. Run the server with `LAB_MODE=vulnerable`. Log in, capture the token
   from HTTP Toolkit (as if it had been intercepted), and replay it much
   later, or after logging out from a different client — because the
   vulnerable-mode token doesn't meaningfully expire and isn't checked
   against a short TTL, a stolen copy remains usable.
2. Restart with `LAB_MODE=secure`. Repeat: log in, replay the same JWT after
   the 15-minute expiry (or edit the client to wait), and observe
   `401 Invalid or expired session`. Also confirm that logging out clears
   the cookie and that the cookie itself is marked `httpOnly`/`Secure`, so
   it's inaccessible to page JavaScript and only ever sent over HTTPS.

---

## 11. Undoing the iPhone proxy + certificate afterward

**Remove the proxy:**
Settings → Wi-Fi → ⓘ next to your network → HTTP Proxy → set back to **Off**.

**Remove the CA certificate:**
Settings → General → VPN & Device Management → find the HTTP Toolkit
profile → **Remove Profile** → enter passcode to confirm.

Do this as soon as you're done testing — leaving a MITM-capable CA trusted
on a device is itself a security risk if the device is later used for
anything else.

---

## 12. Troubleshooting

**Certificate not trusted / Safari won't load pages**
Re-check step 7, especially the "Certificate Trust Settings" full-trust
toggle — installing the profile alone is not enough on iOS.

**HTTPS traffic not appearing in HTTP Toolkit**
- Confirm the iPhone's proxy settings (step 6) still point at your computer.
- Confirm the CA cert is installed *and* fully trusted.
- Some apps/frameworks bypass the system proxy for HTTPS unless configured
  to respect it — this test client uses plain `fetch()`, which does respect
  the OS proxy setting.

**Wrong LAN IP**
Re-run the command from step 4 — LAN IPs can change when you reconnect to
Wi-Fi or switch networks (e.g. DHCP lease renewal).

**Firewall blocking the port**
Make sure your computer's firewall allows inbound connections on the game
server's port (4443) and HTTP Toolkit's proxy port (often 8000) from your
local network.

**iPhone and computer on different networks**
Both devices must be on the *same* Wi-Fi network (not one on Wi-Fi and one
on cellular, and not two different Wi-Fi networks/guest networks).

**Certificate pinning in the test client**
This lab's client does **not** implement certificate pinning, specifically
so you can observe interception working. If you want to see pinning in
action as a *defense*, you could add it to a native version of the client
(pin the server's own dev certificate) — pinning is a legitimate,
development-only security feature whose purpose is to make ordinary MITM
interception (even with a trusted CA) fail, because the app checks that the
certificate presented matches a specific pinned one rather than just "any
certificate a trusted CA issued." That's also exactly why real production
apps use it, and why security researchers testing their own apps sometimes
need to temporarily disable it in a build they control.

---

## 13. What I learned

- **What a MITM proxy does:** sits between client and server, decrypting,
  displaying, and optionally modifying traffic in transit — useful for
  debugging and security testing your own systems, harmful if used against
  systems or people without authorization.
- **What HTTPS protects:** confidentiality and integrity of data in transit,
  and (via certificate validation) some assurance you're talking to the
  server you think you are — but only if the client actually validates the
  certificate chain against certificates it should trust.
- **What a trusted CA certificate does:** the OS/browser trusts any
  certificate signed by that CA. Installing HTTP Toolkit's CA is what lets
  HTTPS interception happen at all — normally your phone would reject
  HTTP Toolkit's substituted certificate as untrusted.
- **Why certificate pinning can prevent ordinary interception:** pinning
  hardcodes which exact certificate (or public key) an app should accept,
  so even a CA the OS trusts isn't good enough — this is why pinned apps
  resist MITM tools even when a rogue/compromised CA is installed.
- **Why session tokens must be protected:** in vulnerable mode, a token that
  never expires and is easy to intercept gives an attacker indefinite access
  if stolen. Short expiry, httpOnly/Secure cookies (or equivalent token
  handling), and real server-side revocation on logout all shrink that
  window.
- **Why game logic should be server-authoritative:** the `/game/move-unsafe`
  vs `/game/move-safe` comparison shows that any value the client can send,
  a MITM tool (or a modified client) can change. Speed, damage, currency,
  and other fairness-critical values must be computed or validated on the
  server, not trusted from the client.
- **Why the client should be treated as untrusted:** everything the client
  sends — including who it claims to be, what it claims its state is, and
  how fast it claims to be moving — can be observed and edited in transit
  by design in this lab, and by an attacker without your permission in the
  real world. Server-side validation, authorization checks, and rate
  limiting exist precisely because the client is not a trusted party.

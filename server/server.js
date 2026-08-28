/**
 * ============================================================
 *  LOCAL SECURITY LABORATORY — GAME SERVER
 * ============================================================
 * This server is a deliberately instrumented sandbox for learning
 * about session security, HTTPS/MITM interception, and why a
 * server must never trust client-supplied game state.
 *
 * It runs in one of two modes, set via LAB_MODE env var:
 *   LAB_MODE=vulnerable   -> weak session handling (for observing the problem)
 *   LAB_MODE=secure       -> hardened session handling (the fix)
 *
 * Independent of LAB_MODE, there are always two movement endpoints
 * so you can compare client-trusting vs. server-authoritative logic
 * side by side:
 *   POST /game/move-unsafe   (trusts client speed — DO NOT ship this)
 *   POST /game/move-safe     (server computes movement itself)
 *
 * DO NOT deploy this server publicly or reuse it for real accounts.
 * ============================================================
 */
const fs = require('fs');
const path = require('path');
const https = require('https');
const http = require('http');
const crypto = require('crypto');
const express = require('express');
const cookieParser = require('cookie-parser');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const rateLimit = require('express-rate-limit');
const db = require('./db');

const LAB_MODE = (process.env.LAB_MODE || 'secure').toLowerCase(); // 'secure' | 'vulnerable'
const PORT = process.env.PORT || 4443;
const JWT_SECRET = process.env.LAB_JWT_SECRET || crypto.randomBytes(32).toString('hex');
const TOKEN_TTL_SECONDS = 15 * 60; // 15 minutes for secure mode

const app = express();
app.use(cors({ origin: true, credentials: true }));
app.use(express.json());
app.use(cookieParser());

// ------------------------------------------------------------------
// DEV-ONLY OBSERVATION LOGGER
// Prints a labeled trace of each lab-relevant request so you can watch
// login -> token issuance -> authenticated requests happen in real time,
// alongside what you see in HTTP Toolkit.
// ------------------------------------------------------------------
function labLog(stage, details) {
  const ts = new Date().toISOString();
  console.log(`\n[LAB][${LAB_MODE.toUpperCase()}][${stage}] ${ts}`);
  console.log(JSON.stringify(details, null, 2));
}

app.use((req, res, next) => {
  // Never log passwords or secrets, even in the dev observation log.
  const safeBody = { ...req.body };
  if (safeBody.password) safeBody.password = '[REDACTED]';
  labLog('REQUEST', { method: req.method, path: req.path, body: safeBody });
  next();
});

// ------------------------------------------------------------------
// Rate limiting on auth endpoints (present in BOTH modes — there's no
// pedagogical value in demonstrating brute-forceable auth).
// ------------------------------------------------------------------
const authLimiter = rateLimit({
  windowMs: 5 * 60 * 1000,
  limit: 20,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many attempts. Try again later.' },
});

// ------------------------------------------------------------------
// Session helpers
// ------------------------------------------------------------------
function issueSecureToken(userId) {
  return jwt.sign({ sub: userId }, JWT_SECRET, { expiresIn: TOKEN_TTL_SECONDS });
}

function issueVulnerableToken(userId) {
  // VULNERABLE-MODE ONLY: a random opaque token with NO expiration and
  // NO server-side revocation list checked on every request. Once issued,
  // it is valid forever (until the process restarts / db entry is deleted),
  // and stealing it via MITM would grant indefinite access.
  const token = crypto.randomBytes(24).toString('hex');
  const expires = new Date(Date.now() + 1000 * 60 * 60 * 24 * 365).toISOString(); // "forever"
  db.prepare('INSERT INTO sessions (token, user_id, expires_at) VALUES (?, ?, ?)').run(token, userId, expires);
  return token;
}

function authenticate(req, res, next) {
  const authHeader = req.headers.authorization || '';
  const bearer = authHeader.startsWith('Bearer ') ? authHeader.slice(7) : null;
  const cookieToken = req.cookies && req.cookies.session;
  const token = bearer || cookieToken;

  if (!token) {
    labLog('AUTH_FAIL', { reason: 'no token supplied' });
    return res.status(401).json({ error: 'Not authenticated' });
  }

  if (LAB_MODE === 'secure') {
    try {
      const payload = jwt.verify(token, JWT_SECRET);
      req.userId = payload.sub;
      labLog('AUTH_OK', { userId: req.userId, mode: 'secure-jwt' });
      return next();
    } catch (err) {
      labLog('AUTH_FAIL', { reason: 'invalid/expired jwt', error: err.message });
      return res.status(401).json({ error: 'Invalid or expired session' });
    }
  } else {
    // VULNERABLE MODE: just check the token exists in the table, never
    // checks expiration meaningfully, and does not rotate on privilege-
    // relevant actions. This is intentionally weak for the lab.
    const row = db.prepare('SELECT * FROM sessions WHERE token = ? AND revoked = 0').get(token);
    if (!row) {
      labLog('AUTH_FAIL', { reason: 'unknown token (vulnerable mode)' });
      return res.status(401).json({ error: 'Not authenticated' });
    }
    req.userId = row.user_id;
    labLog('AUTH_OK', { userId: req.userId, mode: 'vulnerable-bearer', note: 'no expiry enforced' });
    return next();
  }
}

// ------------------------------------------------------------------
// Input validation helpers (present in both modes)
// ------------------------------------------------------------------
function isValidUsername(u) {
  return typeof u === 'string' && /^[a-zA-Z0-9_]{3,20}$/.test(u);
}
function isValidPassword(p) {
  return typeof p === 'string' && p.length >= 8 && p.length <= 128;
}

// ==================================================================
// ROUTES
// ==================================================================

app.post('/register', authLimiter, (req, res) => {
  const { username, password } = req.body || {};
  if (!isValidUsername(username) || !isValidPassword(password)) {
    return res.status(400).json({ error: 'Invalid username or password format' });
  }
  const existing = db.prepare('SELECT id FROM users WHERE username = ?').get(username);
  if (existing) return res.status(409).json({ error: 'Username already taken' });

  const hash = bcrypt.hashSync(password, 10);
  const info = db.prepare('INSERT INTO users (username, password_hash) VALUES (?, ?)').run(username, hash);
  const userId = info.lastInsertRowid;

  const playerId = 'P-' + crypto.randomBytes(4).toString('hex').toUpperCase();
  db.prepare('INSERT INTO characters (user_id, player_id) VALUES (?, ?)').run(userId, playerId);

  labLog('REGISTER', { username, userId, playerId });
  res.status(201).json({ message: 'Test account created', username });
});

app.post('/login', authLimiter, (req, res) => {
  const { username, password } = req.body || {};
  if (!isValidUsername(username) || typeof password !== 'string') {
    return res.status(400).json({ error: 'Invalid request' });
  }
  const user = db.prepare('SELECT * FROM users WHERE username = ?').get(username);
  if (!user || !bcrypt.compareSync(password, user.password_hash)) {
    labLog('LOGIN_FAIL', { username });
    return res.status(401).json({ error: 'Invalid username or password' });
  }

  let token;
  if (LAB_MODE === 'secure') {
    token = issueSecureToken(user.id);
    res.cookie('session', token, {
      httpOnly: true,
      secure: true,      // HTTPS only
      sameSite: 'strict',
      maxAge: TOKEN_TTL_SECONDS * 1000,
    });
  } else {
    token = issueVulnerableToken(user.id);
    // Vulnerable mode also hands the token back in plain JSON with no
    // httpOnly/secure flags to illustrate why that's risky if intercepted.
  }

  labLog('LOGIN_OK', { username, mode: LAB_MODE, tokenPreview: token.slice(0, 8) + '...' });
  res.json({
    message: 'Login successful',
    token, // returned for the test client to use as a Bearer token
    mode: LAB_MODE,
    expiresInSeconds: LAB_MODE === 'secure' ? TOKEN_TTL_SECONDS : null,
  });
});

app.post('/logout', authenticate, (req, res) => {
  if (LAB_MODE === 'vulnerable') {
    // Even in vulnerable mode we at least demonstrate what SHOULD happen;
    // compare this to secure mode's proper invalidation.
    const authHeader = req.headers.authorization || '';
    const bearer = authHeader.startsWith('Bearer ') ? authHeader.slice(7) : null;
    const cookieToken = req.cookies && req.cookies.session;
    const token = bearer || cookieToken;
    db.prepare('UPDATE sessions SET revoked = 1 WHERE token = ?').run(token);
    labLog('LOGOUT', { mode: 'vulnerable', note: 'revoked in DB, but any copies of the token made before logout were valid until this moment' });
  } else {
    res.clearCookie('session');
    labLog('LOGOUT', { mode: 'secure', note: 'cookie cleared; JWT also naturally expires within 15 min' });
  }
  res.json({ message: 'Logged out' });
});

app.get('/profile', authenticate, (req, res) => {
  const user = db.prepare('SELECT id, username, created_at FROM users WHERE id = ?').get(req.userId);
  labLog('PROFILE_REQUEST', { userId: req.userId });
  res.json({ profile: user });
});

app.get('/inventory', authenticate, (req, res) => {
  const char = db.prepare('SELECT coins, inventory FROM characters WHERE user_id = ?').get(req.userId);
  labLog('INVENTORY_REQUEST', { userId: req.userId });
  res.json({ coins: char.coins, inventory: JSON.parse(char.inventory) });
});

app.get('/game/state', authenticate, (req, res) => {
  const char = db.prepare('SELECT * FROM characters WHERE user_id = ?').get(req.userId);
  labLog('GAME_STATE_REQUEST', { userId: req.userId });
  res.json({
    playerId: char.player_id,
    x: char.x,
    y: char.y,
    speed: char.speed,
    coins: char.coins,
    inventory: JSON.parse(char.inventory),
  });
});

// ------------------------------------------------------------------
// TAMPERING DEMONSTRATION
// ------------------------------------------------------------------

// VULNERABLE: server blindly trusts whatever speed/position the client sends.
// Try intercepting this request in HTTP Toolkit and editing "speed" to 999 —
// the server will happily record it.
app.post('/game/move-unsafe', authenticate, (req, res) => {
  const { x, y, speed } = req.body || {};
  if (typeof x !== 'number' || typeof y !== 'number' || typeof speed !== 'number') {
    return res.status(400).json({ error: 'x, y, speed must be numbers' });
  }
  db.prepare('UPDATE characters SET x = ?, y = ?, speed = ? WHERE user_id = ?').run(x, y, speed, req.userId);
  labLog('MOVE_UNSAFE', { userId: req.userId, x, y, speed, note: 'server trusted client-supplied speed verbatim' });
  res.json({ x, y, speed, warning: 'This endpoint trusts client input. For demonstration only.' });
});

// SECURE: server computes movement itself from a fixed base speed and
// elapsed time, ignoring any speed value the client sends.
const BASE_SPEED = 5; // units/sec, server-defined, not client-controlled
const lastMoveAt = new Map(); // userId -> timestamp, for simple server-side throttling

app.post('/game/move-safe', authenticate, (req, res) => {
  const { dx, dy } = req.body || {}; // client only sends a requested *direction*, not a speed
  if (typeof dx !== 'number' || typeof dy !== 'number') {
    return res.status(400).json({ error: 'dx, dy must be numbers' });
  }
  const now = Date.now();
  const prev = lastMoveAt.get(req.userId) || now;
  const elapsedSec = Math.min((now - prev) / 1000, 1); // clamp to avoid huge jumps
  lastMoveAt.set(req.userId, now);

  // Normalize direction so the client can't sneak in speed via a huge dx/dy
  const magnitude = Math.hypot(dx, dy) || 1;
  const normDx = dx / magnitude;
  const normDy = dy / magnitude;

  const char = db.prepare('SELECT * FROM characters WHERE user_id = ?').get(req.userId);
  const newX = char.x + normDx * BASE_SPEED * elapsedSec;
  const newY = char.y + normDy * BASE_SPEED * elapsedSec;

  db.prepare('UPDATE characters SET x = ?, y = ?, speed = ? WHERE user_id = ?').run(newX, newY, BASE_SPEED, req.userId);
  labLog('MOVE_SAFE', { userId: req.userId, requestedDx: dx, requestedDy: dy, appliedSpeed: BASE_SPEED, newX, newY, note: 'client-supplied speed, if any, was ignored' });
  res.json({ x: newX, y: newY, speed: BASE_SPEED, note: 'Server calculated this movement; client input was only a direction hint.' });
});

// Health/info endpoint so the client (and you) can see which mode is live
app.get('/lab/info', (req, res) => {
  res.json({
    mode: LAB_MODE,
    description: LAB_MODE === 'secure'
      ? 'Hardened configuration: short-lived JWT, httpOnly+secure cookies, server-authoritative movement available at /game/move-safe.'
      : 'Deliberately weak configuration: long-lived bearer token with no real expiry, for observing session-security risk. Use /game/move-unsafe to see client-trusted movement.',
  });
});

// ------------------------------------------------------------------
// Start server (HTTPS with local dev cert, so HTTP Toolkit has real
// TLS traffic to intercept, matching how the real game would behave)
// ------------------------------------------------------------------
const certDir = path.join(__dirname, 'certs');
const keyPath = path.join(certDir, 'server.key');
const certPath = path.join(certDir, 'server.cert');

if (fs.existsSync(keyPath) && fs.existsSync(certPath)) {
  const options = {
    key: fs.readFileSync(keyPath),
    cert: fs.readFileSync(certPath),
  };
  https.createServer(options, app).listen(PORT, '0.0.0.0', () => {
    console.log(`\n=== LOCAL SECURITY LAB SERVER (HTTPS) ===`);
    console.log(`Mode: ${LAB_MODE.toUpperCase()}`);
    console.log(`Listening on https://0.0.0.0:${PORT}`);
    console.log(`Run "npm run gen-cert" first if you saw a missing-cert warning.\n`);
  });
} else {
  console.warn('No TLS cert found in server/certs — run "npm run gen-cert" first.');
  console.warn('Falling back to plain HTTP for now (NOT suitable for the MITM/HTTPS lab).');
  http.createServer(app).listen(PORT, '0.0.0.0', () => {
    console.log(`Listening on http://0.0.0.0:${PORT} (HTTP fallback, no TLS)`);
  });
}

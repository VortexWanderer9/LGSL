/**
 * Local development database (SQLite file on disk).
 * This is a TEST database for the lab only — never point this at
 * production data or reuse real passwords.
 */
const Database = require('better-sqlite3');
const path = require('path');

const db = new Database(path.join(__dirname, 'lab.db'));

db.pragma('journal_mode = WAL');

db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS characters (
  user_id INTEGER PRIMARY KEY,
  player_id TEXT NOT NULL,
  x REAL DEFAULT 0,
  y REAL DEFAULT 0,
  speed REAL DEFAULT 5,
  coins INTEGER DEFAULT 100,
  inventory TEXT DEFAULT '["starter_sword","starter_shield"]',
  FOREIGN KEY(user_id) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS sessions (
  token TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP,
  expires_at TEXT NOT NULL,
  revoked INTEGER DEFAULT 0,
  FOREIGN KEY(user_id) REFERENCES users(id)
);
`);

module.exports = db;

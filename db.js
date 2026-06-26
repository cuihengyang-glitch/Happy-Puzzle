// ═══════════════════════════════════════════
// PuzzleMate v2 — Database (sql.js / SQLite)
// ═══════════════════════════════════════════

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const initSqlJs = require('sql.js');

const DB_PATH = (() => {
  if (process.env.RENDER && fs.existsSync('/data')) {
    return path.join('/data', 'puzzle.db');
  }
  return path.join(__dirname, 'puzzle.db');
})();

let db;
let ready = false;

async function initDB() {
  const SQL = await initSqlJs();

  if (fs.existsSync(DB_PATH)) {
    const buffer = fs.readFileSync(DB_PATH);
    db = new SQL.Database(buffer);
  } else {
    db = new SQL.Database();
  }

  db.run('PRAGMA foreign_keys = ON');

  db.run(`
    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      phone TEXT UNIQUE NOT NULL,
      uid TEXT UNIQUE,
      password_hash TEXT DEFAULT '',
      avatar TEXT DEFAULT '',
      created_at TEXT DEFAULT (datetime('now')),
      last_active_at TEXT DEFAULT (datetime('now')),
      status TEXT DEFAULT 'active'
    )
  `);

  // Migrate: add columns if missing (existing DBs)
  try { db.run('ALTER TABLE users ADD COLUMN password_hash TEXT DEFAULT \'\''); } catch(e) {}
  try { db.run('ALTER TABLE users ADD COLUMN uid TEXT UNIQUE'); } catch(e) {}
  // Drop nickname column if it exists (sql.js doesn't support DROP COLUMN easily, just ignore)

  db.run(`
    CREATE TABLE IF NOT EXISTS verify_codes (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      phone TEXT NOT NULL,
      code TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      used INTEGER DEFAULT 0,
      created_at TEXT DEFAULT (datetime('now'))
    )
  `);

  db.run(`
    CREATE TABLE IF NOT EXISTS game_sessions (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      grid_size INTEGER,
      started_at TEXT DEFAULT (datetime('now')),
      ended_at TEXT,
      duration_seconds INTEGER,
      completed INTEGER DEFAULT 0
    )
  `);

  db.run(`
    CREATE TABLE IF NOT EXISTS friends (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id TEXT NOT NULL,
      friend_id TEXT NOT NULL,
      created_at TEXT DEFAULT (datetime('now')),
      UNIQUE(user_id, friend_id)
    )
  `);

  db.run(`
    CREATE TABLE IF NOT EXISTS shares (
      id TEXT PRIMARY KEY,
      from_user_id TEXT NOT NULL,
      to_user_id TEXT NOT NULL,
      puzzle_url TEXT NOT NULL,
      grid_size INTEGER,
      challenge_time TEXT,
      created_at TEXT DEFAULT (datetime('now'))
    )
  `);

  db.run(`
    CREATE TABLE IF NOT EXISTS piece_challenges (
      id TEXT PRIMARY KEY,
      from_user_id TEXT NOT NULL,
      to_user_id TEXT NOT NULL,
      pieces_data TEXT NOT NULL,
      grid_size INTEGER NOT NULL,
      message TEXT DEFAULT '',
      status TEXT DEFAULT 'pending',
      created_at TEXT DEFAULT (datetime('now'))
    )
  `);

  db.run(`
    CREATE TABLE IF NOT EXISTS feedbacks (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id TEXT,
      phone TEXT,
      type TEXT DEFAULT '建议',
      content TEXT NOT NULL,
      page TEXT,
      is_read INTEGER DEFAULT 0,
      created_at TEXT DEFAULT (datetime('now'))
    )
  `);

  checkChurnInternal();
  ready = true;
  return db;
}

function saveDB() {
  if (!db) return;
  const data = db.export();
  fs.writeFileSync(DB_PATH, Buffer.from(data));
}

// ── Helper: prepare ──
function prepare(sql) {
  return {
    run(...args) {
      db.run(sql, args);
      saveDB();
      return { changes: db.getRowsModified() };
    },
    get(...args) {
      const r = db.exec(sql, args);
      if (!r.length || !r[0].values.length) return null;
      const cols = r[0].columns;
      const vals = r[0].values[0];
      const obj = {};
      cols.forEach((c, i) => { obj[c] = vals[i]; });
      return obj;
    },
    all(...args) {
      const r = db.exec(sql, args);
      if (!r.length || !r[0].values.length) return [];
      const cols = r[0].columns;
      return r[0].values.map(vals => {
        const obj = {};
        cols.forEach((c, i) => { obj[c] = vals[i]; });
        return obj;
      });
    },
  };
}

// ── Churn ──
function checkChurnInternal() {
  db.run(`UPDATE users SET status = 'churned' WHERE status = 'active' AND last_active_at < datetime('now', '-15 days')`);
  saveDB();
}
function checkChurn() { checkChurnInternal(); }

// ── Password ──
function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return salt + ':' + hash;
}

function verifyPassword(password, stored) {
  if (!stored || !stored.includes(':')) return false;
  const [salt, hash] = stored.split(':');
  const verify = crypto.scryptSync(password, salt, 64).toString('hex');
  return hash === verify;
}

// ── Verify Code ──
function generateCode() {
  return String(Math.floor(100000 + Math.random() * 900000));
}

function sendCode(phone, code) {
  const smsMode = process.env.SMS_MODE || 'demo';
  if (smsMode === 'live') {
    console.log(`📱 [LIVE] Would send SMS to ${phone}: ${code}`);
  } else {
    console.log(`\n📱 ====== [DEMO 验证码] ======`);
    console.log(`   手机号: ${phone}`);
    console.log(`   验证码: ${code}`);
    console.log(`   (测试可用: 123456)`);
    console.log(`   有效期: 5分钟`);
    console.log(`================================\n`);
  }
  prepare('INSERT INTO verify_codes (phone, code, expires_at) VALUES (?, ?, datetime(\'now\', \'+5 minutes\'))').run(phone, code);
  if (smsMode !== 'live') {
    prepare('INSERT INTO verify_codes (phone, code, expires_at) VALUES (?, ?, datetime(\'now\', \'+5 minutes\'))').run(phone, '123456');
  }
}

function getValidCode(phone) {
  return prepare('SELECT * FROM verify_codes WHERE phone = ? AND used = 0 AND expires_at > datetime(\'now\') ORDER BY id DESC LIMIT 1').get(phone);
}

function markCodeUsed(id) {
  prepare('UPDATE verify_codes SET used = 1 WHERE id = ?').run(id);
}

// ── Auth: Register & Login ──

function registerUser(phone, code, uid, password) {
  const { v4: uuidv4 } = require('uuid');
  // Validate code
  const record = getValidCode(phone);
  if (!record) return { ok: false, error: '验证码已过期或不存在' };
  if (record.code !== code) return { ok: false, error: '验证码不正确' };
  markCodeUsed(record.id);

  // Check if phone already registered
  const existing = prepare('SELECT * FROM users WHERE phone = ?').get(phone);
  if (existing && existing.password_hash) {
    return { ok: false, error: '该手机号已注册，请直接登录' };
  }

  // Validate uid
  if (!uid || !/^[a-zA-Z0-9_一-龥]{2,16}$/.test(uid)) {
    return { ok: false, error: 'ID需2-16位，支持字母/数字/下划线/中文' };
  }
  const uidExists = prepare('SELECT id FROM users WHERE uid = ?').get(uid);
  if (uidExists) {
    return { ok: false, error: '该ID已被使用，请换一个' };
  }

  // Validate password
  if (!password || !/^\d{6}$/.test(password)) {
    return { ok: false, error: '密码必须为6位数字' };
  }

  const pwHash = hashPassword(password);
  const id = uuidv4();
  prepare('INSERT INTO users (id, phone, uid, password_hash) VALUES (?, ?, ?, ?)').run(id, phone, uid, pwHash);
  return { ok: true, user: { id, phone, uid, isNew: true } };
}

function loginUser(phoneOrUid, password) {
  const user = prepare('SELECT * FROM users WHERE phone = ? OR uid = ?').get(phoneOrUid, phoneOrUid);
  if (!user) return { ok: false, error: '手机号或ID未注册' };
  if (!user.password_hash) return { ok: false, error: '该账号尚未设置密码，请先注册' };
  if (!verifyPassword(password, user.password_hash)) {
    return { ok: false, error: '密码不正确' };
  }
  prepare('UPDATE users SET last_active_at = datetime(\'now\'), status = \'active\' WHERE id = ?').run(user.id);
  return { ok: true, user: { id: user.id, phone: user.phone, uid: user.uid } };
}

module.exports = {
  initDB, saveDB, prepare, checkChurn,
  generateCode, sendCode, getValidCode, markCodeUsed,
  registerUser, loginUser, hashPassword, verifyPassword,
  get db() { return db; },
  get ready() { return ready; },
};

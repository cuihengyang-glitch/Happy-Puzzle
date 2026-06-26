// ═══════════════════════════════════════════
// PuzzleMate v2 — Server (Express + API + Static)
// ═══════════════════════════════════════════

const https = require('https');
const fs = require('fs');
const path = require('path');
const os = require('os');
const express = require('express');
const jwt = require('jsonwebtoken');
const { v4: uuidv4 } = require('uuid');

const { initDB, prepare, saveDB, checkChurn, registerUser, loginUser } = require('./db');
const { sendVerificationCode, verifyPhoneCode, SMS_MODE } = require('./sms');

const PORT = process.env.PORT || 8443;
const JWT_SECRET = process.env.JWT_SECRET || 'puzzlemate-secret-key-change-in-production';
const JWT_EXPIRES = '30d';
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'admin123';
const ADMIN_TOKEN_SECRET = process.env.ADMIN_TOKEN_SECRET || 'puzzlemate-admin-secret';
const ADMIN_TOKEN_EXPIRES = '1h';

const app = express();

// ── Middleware ──

app.use(express.json({ limit: '50mb' }));

// Force no-cache for all responses
app.use((req, res, next) => {
  res.set('Cache-Control', 'no-store, no-cache, must-revalidate, max-age=0');
  res.set('Pragma', 'no-cache');
  res.set('Expires', '0');
  next();
});

app.use(express.static(__dirname));

app.use((req, res, next) => {
  res.header('Access-Control-Allow-Origin', '*');
  res.header('Access-Control-Allow-Headers', 'Content-Type, Authorization');
  res.header('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE, OPTIONS');
  if (req.method === 'OPTIONS') return res.sendStatus(200);
  next();
});

// ── Auth Middleware ──

function authRequired(req, res, next) {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).json({ error: '请先登录' });
  }
  try {
    const token = authHeader.split(' ')[1];
    req.user = jwt.verify(token, JWT_SECRET);
    prepare('UPDATE users SET last_active_at = datetime(\'now\'), status = \'active\' WHERE id = ?').run(req.user.user_id);
    next();
  } catch (e) {
    return res.status(401).json({ error: '登录已过期，请重新登录' });
  }
}

function authOptional(req, res, next) {
  const authHeader = req.headers.authorization;
  if (authHeader && authHeader.startsWith('Bearer ')) {
    try {
      const token = authHeader.split(' ')[1];
      req.user = jwt.verify(token, JWT_SECRET);
      if (req.user) {
        prepare('UPDATE users SET last_active_at = datetime(\'now\'), status = \'active\' WHERE id = ?').run(req.user.user_id);
      }
    } catch (e) { /* ignore */ }
  }
  next();
}

function adminAuth(req, res, next) {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).json({ error: '请输入管理密码' });
  }
  try {
    const token = authHeader.split(' ')[1];
    jwt.verify(token, ADMIN_TOKEN_SECRET);
    next();
  } catch (e) {
    return res.status(401).json({ error: '管理会话已过期，请重新登录' });
  }
}

function maskPhone(phone) {
  if (!phone) return '匿名';
  return phone.replace(/(\d{3})\d{4}(\d{4})/, '$1****$2');
}

// ═══════════════════════════════════════════
// API Routes
// ═══════════════════════════════════════════

// ── Auth ──

app.post('/api/auth/send-code', (req, res) => {
  const { phone } = req.body;
  if (!phone || !/^1\d{10}$/.test(phone)) {
    return res.status(400).json({ error: '请输入正确的11位手机号' });
  }
  const result = sendVerificationCode(phone);
  if (!result.sent) return res.status(400).json({ error: result.error });
  res.json({ ok: true, mode: SMS_MODE });
});

app.post('/api/auth/register', (req, res) => {
  const { phone, code, uid, password, password2 } = req.body;
  if (!phone || !code || !uid || !password) {
    return res.status(400).json({ error: '请填写完整信息' });
  }
  if (!/^\d{6}$/.test(password)) {
    return res.status(400).json({ error: '密码必须为6位数字' });
  }
  if (password !== password2) {
    return res.status(400).json({ error: '两次密码不一致' });
  }

  const result = registerUser(phone, code, uid, password);
  if (!result.ok) return res.status(400).json({ error: result.error });

  const user = result.user;
  const token = jwt.sign({ user_id: user.id, phone: user.phone }, JWT_SECRET, { expiresIn: JWT_EXPIRES });
  res.json({
    ok: true, token,
    user: { id: user.id, phone: maskPhone(user.phone), uid: user.uid, isNew: true },
  });
});

app.post('/api/auth/login', (req, res) => {
  const { phone, password } = req.body;
  if (!phone || !password) {
    return res.status(400).json({ error: '请输入手机号/ID和密码' });
  }
  const result = loginUser(phone, password);
  if (!result.ok) return res.status(400).json({ error: result.error });

  const user = result.user;
  const token = jwt.sign({ user_id: user.id, phone: user.phone }, JWT_SECRET, { expiresIn: JWT_EXPIRES });
  res.json({
    ok: true, token,
    user: { id: user.id, phone: maskPhone(user.phone), uid: user.uid },
  });
});

app.get('/api/auth/me', authRequired, (req, res) => {
  const user = prepare('SELECT id, phone, uid, created_at, last_active_at, status FROM users WHERE id = ?').get(req.user.user_id);
  if (!user) return res.status(404).json({ error: '用户不存在' });
  res.json({ user: { ...user, phone: maskPhone(user.phone) } });
});

app.put('/api/user/nickname', authRequired, (req, res) => {
  const { nickname } = req.body;
  if (!nickname || nickname.length > 20) {
    return res.status(400).json({ error: '昵称长度1-20个字符' });
  }
  prepare('UPDATE users SET uid = ? WHERE id = ?').run(nickname, req.user.user_id);
  res.json({ ok: true, nickname });
});

// ── Friends ──

app.post('/api/friends/search', authRequired, (req, res) => {
  const { query } = req.body;
  if (!query || query.length < 1) {
    return res.status(400).json({ error: '请输入搜索内容' });
  }
  const pattern = `%${query}%`;
  const users = prepare(
    `SELECT id, phone, uid, status FROM users
     WHERE (phone LIKE ? OR uid LIKE ? OR id LIKE ?) AND id != ?
     LIMIT 20`
  ).all(pattern, pattern, pattern, req.user.user_id);
  res.json({ users: users.map(u => ({ ...u, phone: maskPhone(u.phone) })) });
});

app.post('/api/friends/add', authRequired, (req, res) => {
  const { friend_id } = req.body;
  if (!friend_id) return res.status(400).json({ error: '请指定好友' });
  if (friend_id === req.user.user_id) return res.status(400).json({ error: '不能添加自己' });
  const friend = prepare('SELECT id FROM users WHERE id = ?').get(friend_id);
  if (!friend) return res.status(404).json({ error: '用户不存在' });
  prepare('INSERT OR IGNORE INTO friends (user_id, friend_id) VALUES (?, ?)').run(req.user.user_id, friend_id);
  prepare('INSERT OR IGNORE INTO friends (user_id, friend_id) VALUES (?, ?)').run(friend_id, req.user.user_id);
  res.json({ ok: true });
});

app.get('/api/friends', authRequired, (req, res) => {
  const friends = prepare(
    `SELECT u.id, u.phone, u.uid, u.status, f.created_at as friend_since
     FROM friends f JOIN users u ON f.friend_id = u.id
     WHERE f.user_id = ? ORDER BY f.created_at DESC`
  ).all(req.user.user_id);
  res.json({ friends: friends.map(f => ({ ...f, phone: maskPhone(f.phone) })) });
});

app.get('/api/shares/inbox', authRequired, (req, res) => {
  const shares = prepare(
    `SELECT s.*, u.phone, u.uid FROM shares s
     JOIN users u ON s.from_user_id = u.id
     WHERE s.to_user_id = ? ORDER BY s.created_at DESC LIMIT 20`
  ).all(req.user.user_id);
  res.json({ shares });
});

// ── Game Sessions ──

app.post('/api/game/start', authOptional, (req, res) => {
  const sessionId = uuidv4();
  const userId = req.user ? req.user.user_id : 'anonymous';
  const { grid_size } = req.body;
  prepare('INSERT INTO game_sessions (id, user_id, grid_size) VALUES (?, ?, ?)').run(sessionId, userId, grid_size || null);
  res.json({ session_id: sessionId });
});

app.post('/api/game/end', authOptional, (req, res) => {
  const { session_id, duration_seconds, completed } = req.body;
  if (!session_id) return res.status(400).json({ error: 'session_id required' });
  prepare('UPDATE game_sessions SET ended_at = datetime(\'now\'), duration_seconds = ?, completed = ? WHERE id = ?')
    .run(duration_seconds || 0, completed ? 1 : 0, session_id);
  res.json({ ok: true });
});

// ── Share ──

app.post('/api/share', authRequired, (req, res) => {
  const { to_user_id, puzzle_url, grid_size, challenge_time } = req.body;
  if (!to_user_id || !puzzle_url) {
    return res.status(400).json({ error: '缺少必要参数' });
  }
  const shareId = uuidv4();
  prepare('INSERT INTO shares (id, from_user_id, to_user_id, puzzle_url, grid_size, challenge_time) VALUES (?, ?, ?, ?, ?, ?)')
    .run(shareId, req.user.user_id, to_user_id, puzzle_url, grid_size || 3, challenge_time || '');
  res.json({ ok: true, share_id: shareId });
});

// ── Piece Challenges ──

app.post('/api/challenge/store', authRequired, (req, res) => {
  const { pieces_data, grid_size, challenge_id, message } = req.body;
  if (!pieces_data || !grid_size || !challenge_id) {
    return res.status(400).json({ error: '缺少必要参数' });
  }
  // Store challenge without recipient (pending share)
  prepare('INSERT INTO piece_challenges (id, from_user_id, to_user_id, pieces_data, grid_size, message) VALUES (?, ?, ?, ?, ?, ?)')
    .run(challenge_id, req.user.user_id, req.user.user_id, typeof pieces_data === 'string' ? pieces_data : JSON.stringify(pieces_data), grid_size, message || '');
  saveDB();
  res.json({ ok: true, challenge_id });
});

app.post('/api/challenge/send', authRequired, (req, res) => {
  const { to_user_id, pieces_data, grid_size, challenge_id, message } = req.body;
  if (!to_user_id || !pieces_data || !grid_size) {
    return res.status(400).json({ error: '缺少必要参数' });
  }
  const challengeId = challenge_id || uuidv4();
  // Upsert: create or update existing challenge
  const existing = prepare('SELECT id FROM piece_challenges WHERE id = ?').get(challengeId);
  const pd = typeof pieces_data === 'string' ? pieces_data : JSON.stringify(pieces_data);
  const msg = message || '';
  if (existing) {
    prepare('UPDATE piece_challenges SET to_user_id = ?, pieces_data = ?, grid_size = ?, status = ?, message = ? WHERE id = ?')
      .run(to_user_id, pd, grid_size, 'pending', msg, challengeId);
  } else {
    prepare('INSERT INTO piece_challenges (id, from_user_id, to_user_id, pieces_data, grid_size, message) VALUES (?, ?, ?, ?, ?, ?)')
      .run(challengeId, req.user.user_id, to_user_id, pd, grid_size, msg);
  }
  saveDB();
  res.json({ ok: true, challenge_id: challengeId });
});

app.get('/api/challenge/inbox', authRequired, (req, res) => {
  const challenges = prepare(
    `SELECT c.*, u.uid, u.phone FROM piece_challenges c
     JOIN users u ON c.from_user_id = u.id
     WHERE (c.to_user_id = ? AND c.from_user_id != c.to_user_id AND c.status = 'pending')
        OR (c.from_user_id = ? AND c.status = 'request_next')
     ORDER BY c.created_at DESC LIMIT 20`
  ).all(req.user.user_id, req.user.user_id);
  res.json({ challenges });
});

app.get('/api/challenge/check/:id', authRequired, (req, res) => {
  const challenge = prepare('SELECT id FROM piece_challenges WHERE id = ?').get(req.params.id);
  res.json({ exists: !!challenge });
});

app.get('/api/challenge/:id', authRequired, (req, res) => {
  const challenge = prepare(
    `SELECT c.*, u.uid, u.phone FROM piece_challenges c
     JOIN users u ON c.from_user_id = u.id
     WHERE c.id = ?`
  ).get(req.params.id);
  if (!challenge) return res.status(404).json({ error: '挑战不存在' });
  res.json({ challenge: { ...challenge, pieces_data: JSON.parse(challenge.pieces_data) } });
});

app.post('/api/challenge/complete', authRequired, (req, res) => {
  const { challenge_id } = req.body;
  prepare('UPDATE piece_challenges SET status = ? WHERE id = ?').run('completed', challenge_id);
  res.json({ ok: true });
});

app.post('/api/challenge/request-next', authRequired, (req, res) => {
  const { challenge_id } = req.body;
  const challenge = prepare('SELECT * FROM piece_challenges WHERE id = ?').get(challenge_id);
  if (!challenge) return res.status(404).json({ error: '挑战不存在' });
  prepare('UPDATE piece_challenges SET status = ? WHERE id = ?').run('request_next', challenge_id);
  res.json({ ok: true });
});

// ── Feedback ──

app.post('/api/feedback', authRequired, (req, res) => {
  const { type, content, page } = req.body;
  if (!content || content.trim().length < 1) {
    return res.status(400).json({ error: '请输入反馈内容' });
  }
  const user = prepare('SELECT phone FROM users WHERE id = ?').get(req.user.user_id);
  prepare('INSERT INTO feedbacks (user_id, phone, type, content, page) VALUES (?, ?, ?, ?, ?)')
    .run(req.user.user_id, user ? user.phone : null, type || '建议', content.trim(), page || '');
  res.json({ ok: true });
});

app.post('/api/feedback/anon', (req, res) => {
  const { type, content, page } = req.body;
  if (!content || content.trim().length < 1) {
    return res.status(400).json({ error: '请输入反馈内容' });
  }
  prepare('INSERT INTO feedbacks (user_id, phone, type, content, page) VALUES (?, ?, ?, ?, ?)')
    .run(null, null, type || '建议', content.trim(), page || '');
  res.json({ ok: true });
});

// ═══════════════════════════════════════════
// ADMIN Routes
// ═══════════════════════════════════════════

app.post('/admin/login', (req, res) => {
  const { password } = req.body;
  if (password !== ADMIN_PASSWORD) {
    return res.status(401).json({ error: '密码错误' });
  }
  const token = jwt.sign({ role: 'admin' }, ADMIN_TOKEN_SECRET, { expiresIn: ADMIN_TOKEN_EXPIRES });
  res.json({ ok: true, token });
});

app.get('/admin/stats', adminAuth, (req, res) => {
  checkChurn();
  const totalUsers = prepare('SELECT COUNT(*) as count FROM users').get().count;
  const activeUsers = prepare('SELECT COUNT(*) as count FROM users WHERE status = \'active\'').get().count;
  const churnedUsers = prepare('SELECT COUNT(*) as count FROM users WHERE status = \'churned\'').get().count;
  const totalSessions = prepare('SELECT COUNT(*) as count FROM game_sessions').get().count;
  const avgDuration = Math.round(prepare('SELECT COALESCE(AVG(duration_seconds), 0) as avg FROM game_sessions WHERE completed = 1').get().avg);
  const unreadFeedback = prepare('SELECT COUNT(*) as count FROM feedbacks WHERE is_read = 0').get().count;
  const weeklyStats = prepare(
    `SELECT strftime('%Y-%W', created_at) as week, COUNT(*) as new_users,
            SUM(CASE WHEN status = 'active' THEN 1 ELSE 0 END) as active_now
     FROM users WHERE created_at > datetime('now', '-56 days')
     GROUP BY week ORDER BY week DESC LIMIT 8`
  ).all();
  res.json({ totalUsers, activeUsers, churnedUsers, totalSessions, avgDuration, unreadFeedback, weeklyStats });
});

app.get('/admin/users', adminAuth, (req, res) => {
  const page = parseInt(req.query.page) || 1;
  const limit = Math.min(parseInt(req.query.limit) || 20, 100);
  const offset = (page - 1) * limit;
  const users = prepare(
    `SELECT u.*,
      (SELECT COUNT(*) FROM game_sessions WHERE user_id = u.id AND completed = 1) as game_count,
      (SELECT COALESCE(SUM(duration_seconds), 0) FROM game_sessions WHERE user_id = u.id AND completed = 1) as total_time
     FROM users u ORDER BY u.created_at DESC LIMIT ? OFFSET ?`
  ).all(limit, offset);
  res.json({ users: users.map(u => ({ ...u, phone: maskPhone(u.phone) })), page, limit });
});

app.get('/admin/sessions', adminAuth, (req, res) => {
  const page = parseInt(req.query.page) || 1;
  const limit = Math.min(parseInt(req.query.limit) || 50, 200);
  const offset = (page - 1) * limit;
  const sessions = prepare(
    `SELECT gs.*, u.phone, u.uid FROM game_sessions gs
     LEFT JOIN users u ON gs.user_id = u.id
     ORDER BY gs.started_at DESC LIMIT ? OFFSET ?`
  ).all(limit, offset);
  res.json({
    sessions: sessions.map(s => ({ ...s, phone: s.phone ? maskPhone(s.phone) : '匿名' })),
    page, limit,
  });
});

app.get('/admin/feedbacks', adminAuth, (req, res) => {
  const page = parseInt(req.query.page) || 1;
  const limit = Math.min(parseInt(req.query.limit) || 30, 100);
  const offset = (page - 1) * limit;
  const feedbacks = prepare('SELECT * FROM feedbacks ORDER BY created_at DESC LIMIT ? OFFSET ?').all(limit, offset);
  res.json({
    feedbacks: feedbacks.map(f => ({ ...f, phone: f.phone ? maskPhone(f.phone) : '匿名' })),
    page, limit,
  });
});

app.post('/admin/feedbacks/read', adminAuth, (req, res) => {
  const { id } = req.body;
  if (!id) return res.status(400).json({ error: 'id required' });
  prepare('UPDATE feedbacks SET is_read = 1 WHERE id = ?').run(id);
  res.json({ ok: true });
});

app.post('/admin/feedbacks/read-all', adminAuth, (req, res) => {
  prepare('UPDATE feedbacks SET is_read = 1 WHERE is_read = 0').run();
  res.json({ ok: true });
});

// ── Admin page route ──
app.get('/admin', (req, res) => {
  res.sendFile(path.join(__dirname, 'admin.html'));
});

// ── SPA Fallback ──
app.get('*', (req, res) => {
  if (req.path.startsWith('/api/') || req.path.startsWith('/admin/')) {
    return res.status(404).json({ error: 'Not found' });
  }
  res.sendFile(path.join(__dirname, 'index.html'));
});

// ═══════════════════════════════════════════
// Start Server
// ═══════════════════════════════════════════

async function start() {
  await initDB();

  const isRender = !!process.env.RENDER;
  const port = process.env.PORT || PORT;

  if (isRender) {
    // Render: HTTP (they auto-add HTTPS)
    const http = require('http');
    http.createServer(app).listen(port, () => {
      console.log('🧩 开心拼 v2 running on Render, port=' + port);
    });
  } else {
    // Local: HTTPS with self-signed certs
    const sslOptions = {
      key: fs.readFileSync(path.join(__dirname, 'key.pem')),
      cert: fs.readFileSync(path.join(__dirname, 'cert.pem')),
    };
    https.createServer(sslOptions, app).listen(port, () => {
      console.log('\n🧩  开心拼 v2  Server\n');
      console.log(`  验证码模式: ${SMS_MODE === 'live' ? '📡 真实短信' : '🔧 Demo (控制台查看)'}`);
      console.log(`  管理密码:   ${ADMIN_PASSWORD}\n`);
      console.log(`  Local:  https://localhost:${port}/`);
      for (const [name, addrs] of Object.entries(os.networkInterfaces())) {
        for (const addr of addrs) {
          if (addr.family === 'IPv4' && !addr.internal) {
            console.log(`  Phone:  https://${addr.address}:${port}/`);
          }
        }
      }
      console.log(`  Admin:  https://<IP>:${port}/admin\n`);
    });
  }
}

start().catch(err => {
  console.error('Failed to start server:', err);
  process.exit(1);
});

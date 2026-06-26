// ═══════════════════════════════════════════
// PuzzleMate v2 — SMS Verification Module
// ═══════════════════════════════════════════

const { generateCode, sendCode, getValidCode, markCodeUsed } = require('./db');

const SMS_MODE = process.env.SMS_MODE || 'demo';

function sendVerificationCode(phone) {
  // Check if already registered
  const { prepare } = require('./db');
  const existing = prepare('SELECT * FROM users WHERE phone = ? AND password_hash != \'\'').get(phone);
  if (existing) {
    return { sent: false, error: '该手机号已注册，请直接登录' };
  }
  const code = generateCode();
  sendCode(phone, code);
  return { sent: true, mode: SMS_MODE };
}

function verifyPhoneCode(phone, code) {
  if (SMS_MODE === 'demo' && code === '123456') {
    const record = getValidCode(phone);
    if (record && record.code === '123456') {
      markCodeUsed(record.id);
    }
    return { ok: true };
  }
  const record = getValidCode(phone);
  if (!record) return { ok: false, error: '验证码已过期或不存在，请重新获取' };
  if (record.code !== code) return { ok: false, error: '验证码不正确' };
  markCodeUsed(record.id);
  return { ok: true };
}

module.exports = { sendVerificationCode, verifyPhoneCode, SMS_MODE };

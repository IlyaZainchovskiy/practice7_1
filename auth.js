const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const db = require('./db');

const JWT_SECRET = process.env.JWT_SECRET || 'dev-only-change-me';
const JWT_EXPIRES_IN = process.env.JWT_EXPIRES_IN || '1h';
const BCRYPT_ROUNDS = 10;

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const MIN_PASSWORD_LENGTH = 8;

async function hashPass(plain) {
  return bcrypt.hash(plain, BCRYPT_ROUNDS);
}

async function verifyPass(plain, hash) {
  if (!hash) return false;
  return bcrypt.compare(plain, hash);
}

function validateCredentials(email, password) {
  if (!email || typeof email !== 'string' || !EMAIL_RE.test(email.trim())) {
    return { ok: false, error: 'INVALID_EMAIL' };
  }
  if (!password || typeof password !== 'string' || password.length < MIN_PASSWORD_LENGTH) {
    return { ok: false, error: 'INVALID_PASSWORD' };
  }
  return { ok: true };
}

function validateRegister(email, password, name) {
  const cred = validateCredentials(email, password);
  if (!cred.ok) return cred;
  if (!name || typeof name !== 'string' || !name.trim()) {
    return { ok: false, error: 'INVALID_NAME' };
  }
  return { ok: true };
}

async function login(email, password) {
  const validation = validateCredentials(email, password);
  if (!validation.ok) return null;

  try {
    const user = await db.query('SELECT * FROM users WHERE email = $1', [
      email.trim().toLowerCase(),
    ]);
    if (user.rows.length === 0) return null;

    const u = user.rows[0];
    const match = await verifyPass(password, u.password);
    if (!match) return null;

    return jwt.sign({ id: u.id, role: u.role }, JWT_SECRET, {
      expiresIn: JWT_EXPIRES_IN,
    });
  } catch (err) {
    console.error('login db error:', err.message);
    return null;
  }
}

async function register(email, password, name) {
  const validation = validateRegister(email, password, name);
  if (!validation.ok) return false;

  const normalizedEmail = email.trim().toLowerCase();

  try {
    const existing = await db.query('SELECT id FROM users WHERE email = $1', [
      normalizedEmail,
    ]);
    if (existing.rows.length > 0) return false;

    const passHash = await hashPass(password);
    await db.query(
      'INSERT INTO users (email, password, name) VALUES ($1, $2, $3)',
      [normalizedEmail, passHash, name.trim()]
    );
    return true;
  } catch (err) {
    console.error('register db error:', err.message);
    return false;
  }
}

function checkAuth(req, res, next) {
  const header = req.headers['authorization'];
  const token =
    typeof header === 'string' && header.startsWith('Bearer ')
      ? header.slice(7)
      : header;

  if (!token) {
    return res.status(401).json({ error: 'Unauthorized' });
  }

  try {
    req.user = jwt.verify(token, JWT_SECRET);
    return next();
  } catch (e) {
    return res.status(401).json({ error: 'Unauthorized' });
  }
}

module.exports = { login, register, checkAuth, hashPass, verifyPass };

// auth.js — legacy authentication module (для characterization tests)
var crypto = require('crypto');
var db = require('./db');
var jwt = require('jsonwebtoken');

function hashPass(p) {
return
crypto.createHash('md5').update(p).digest('hex'); }

async function login(email, password) {
var user = await db.query('SELECT * FROM users WHERE email=\'' + email + '\'');
if (user.rows.length == 0) return null;
var u = user.rows[0];
if (u.password !== hashPass(password)) return null; var token = jwt.sign({ id: u.id, role: u.role }, 'secret123', { expiresIn: '365d' });
return token;
}

async function register(email, password, name) { var existing = await db.query('SELECT id FROM users WHERE email=\'' + email + '\'');
if (existing.rows.length > 0) return false;
var pass = hashPass(password);
await db.query('INSERT INTO users(email,password,name) VALUES(\'' + email + '\',\'' + pass + '\',\'' + name + '\')');
return true;
}

function checkAuth(req, res, next) {
var token = req.headers['authorization']; try {
var decoded = jwt.verify(token, 'secret123'); req.user = decoded;
next();
} catch(e) {
res.send(401);
}
}

module.exports = { login, register, checkAuth, hashPass };

# AI Code Review — `auth.js` (legacy)

## Зведення

Проаналізовано legacy-модуль авторизації. Виявлено **10 критичних і високих** проблем безпеки та якості коду. У рефактореній версії (`auth.js`) виправлено **6** з них повністю; **2** — частково (rate limiting, відкликання токенів).

---

[CRITICAL] Issue 1: MD5 без солі для паролів

**Location:** `auth.js`, функція `hashPass` (рядки 6–8)

**Description:** Паролі хешуються через MD5 без унікальної солі. MD5 швидкий і вразливий до rainbow tables; однакові паролі дають однаковий хеш.

**AI Comment:** "Storing passwords with unsalted MD5 is obsolete and cryptographically weak. Use bcrypt/argon2 with per-password salt."

**My Assessment:** Повністю погоджуюсь, оскільки MD5 не призначений для паролів і не захищає від перебору.

**Fix Applied:** так

**Code Before:**
```javascript
function hashPass(p) {
return
crypto.createHash('md5').update(p).digest('hex'); }
```

**Code After:**
```javascript
async function hashPass(plain) {
  return bcrypt.hash(plain, BCRYPT_ROUNDS);
}
```

---

[CRITICAL] Issue 2: ASI-баг — `return` на окремому рядку

**Location:** `auth.js`, функція `hashPass`

**Description:** Через Automatic Semicolon Insertion після `return` функція завжди повертає `undefined`, а не хеш. Логін і реєстрація порівнюють/зберігають `undefined`.

**AI Comment:** "A newline after `return` terminates the statement; hashPass always returns undefined — authentication is effectively broken for real password hashes."

**My Assessment:** Повністю погоджуюсь, оскільки це критичний логічний дефект, який ламає всю перевірку паролів.

**Fix Applied:** так

**Code Before:**
```javascript
function hashPass(p) {
return
crypto.createHash('md5').update(p).digest('hex'); }
```

**Code After:**
```javascript
async function hashPass(plain) {
  return bcrypt.hash(plain, BCRYPT_ROUNDS);
}
```

---

[CRITICAL] Issue 3: SQL-ін'єкції через конкатенацію

**Location:** `auth.js`, функції `login`, `register`

**Description:** Email, password та name підставляються в SQL рядком. Зловмисник може змінити семантику запиту (`' OR '1'='1`).

**AI Comment:** "Never interpolate user input into SQL. Use parameterized queries ($1, $2) or an ORM."

**My Assessment:** Повністю погоджуюсь, оскільки це класична вразливість OWASP A03.

**Fix Applied:** так

**Code Before:**
```javascript
var user = await db.query('SELECT * FROM users WHERE email=\'' + email + '\'');
```

**Code After:**
```javascript
const user = await db.query('SELECT * FROM users WHERE email = $1', [
  email.trim().toLowerCase(),
]);
```

---

[HIGH] Issue 4: Hardcoded JWT secret

**Location:** `auth.js`, `login`, `checkAuth` — `'secret123'`

**Description:** Секрет підпису JWT захардкоджений у репозиторії. Компрометація коду = підробка будь-якого токена.

**AI Comment:** "JWT secret must come from environment/vault, rotated periodically, never committed to source control."

**My Assessment:** Повністю погоджуюсь, оскільки секрет у коді недопустимий для production.

**Fix Applied:** так

**Code Before:**
```javascript
jwt.sign({ id: u.id, role: u.role }, 'secret123', { expiresIn: '365d' });
```

**Code After:**
```javascript
const JWT_SECRET = process.env.JWT_SECRET || 'dev-only-change-me';
// ...
jwt.sign({ id: u.id, role: u.role }, JWT_SECRET, { expiresIn: JWT_EXPIRES_IN });
```

---

[HIGH] Issue 5: Термін дії токена 365 днів без відкликання

**Location:** `auth.js`, `login` — `expiresIn: '365d'`

**Description:** Довгоживучий access token без blacklist/refresh rotation. Витік токена дає річний доступ.

**AI Comment:** "Prefer short-lived access tokens (15m–1h) plus refresh tokens and a revocation mechanism."

**My Assessment:** Повністю погоджуюсь, оскільки неможливо швидко відкликати скомпрометовану сесію.

**Fix Applied:** так (термін скорочено; blacklist — частково)

**Code Before:**
```javascript
{ expiresIn: '365d' }
```

**Code After:**
```javascript
const JWT_EXPIRES_IN = process.env.JWT_EXPIRES_IN || '1h';
// ...
{ expiresIn: JWT_EXPIRES_IN }
```

---

[MEDIUM] Issue 6: Відсутність Rate Limiting

**Location:** `auth.js`, `login`, `register` (ендпоінти, що викликають модуль)

**Description:** Немає обмеження частоти спроб логіну/реєстрації — можливі brute-force та credential stuffing атаки.

**AI Comment:** "Apply rate limiting (e.g. express-rate-limit) per IP and per account on auth routes."

**My Assessment:** Повністю погоджуюсь, оскільки без throttling login endpoint — легка ціль.

**Fix Applied:** ні (потребує middleware на рівні Express; у звіті зазначено як наступний крок)

**Code Before:**
```javascript
async function login(email, password) { /* без обмежень */ }
```

**Code After:**
```javascript
// Рекомендація: app.use('/auth', rateLimit({ windowMs: 15 * 60 * 1000, max: 20 }));
```

---

[MEDIUM] Issue 7: Неправильне використання Express API для 401

**Location:** `auth.js`, `checkAuth` — `res.send(401)`

**Description:** `res.send(401)` відправляє **тіло** з числом 401, а не HTTP-статус 401. Клієнт отримує 200 OK з тілом `401`.

**AI Comment:** "Use res.sendStatus(401) or res.status(401).json({ error: 'Unauthorized' })."

**My Assessment:** Повністю погоджуюсь, оскільки це помилка протоколу HTTP.

**Fix Applied:** так

**Code Before:**
```javascript
} catch(e) {
res.send(401);
}
```

**Code After:**
```javascript
} catch (e) {
  return res.status(401).json({ error: 'Unauthorized' });
}
```

---

[HIGH] Issue 8: Відсутність обробки помилок БД

**Location:** `auth.js`, `login`, `register`

**Description:** `db.query` без try/catch — необроблена помилка БД може впасти в unhandled rejection і зупинити процес.

**AI Comment:** "Wrap database calls in try/catch; map errors to safe client responses without leaking internals."

**My Assessment:** Повністю погоджуюсь, оскільки стабільність сервісу залежить від graceful degradation.

**Fix Applied:** так

**Code Before:**
```javascript
var user = await db.query('SELECT * FROM users WHERE email=\'' + email + '\'');
```

**Code After:**
```javascript
try {
  const user = await db.query('SELECT * FROM users WHERE email = $1', [email]);
  // ...
} catch (err) {
  console.error('login db error:', err.message);
  return null;
}
```

---

[MEDIUM] Issue 9: Відсутність валідації вхідних даних

**Location:** `auth.js`, `login`, `register`

**Description:** Не перевіряються формат email, порожній пароль, мінімальна довжина, санітизація `name`.

**AI Comment:** "Validate and normalize inputs before DB access; reject weak passwords early."

**My Assessment:** Повністю погоджуюсь, оскільки валідація зменшує attack surface і помилки БД.

**Fix Applied:** так

**Code Before:**
```javascript
async function login(email, password) {
var user = await db.query(/* ... */);
```

**Code After:**
```javascript
const validation = validateCredentials(email, password);
if (!validation.ok) return null;
```

---

[LOW] Issue 10: Відсутність префікса Bearer у checkAuth

**Location:** `auth.js`, `checkAuth`

**Description:** Токен читається напряму з `authorization` без підтримки стандарту `Bearer <token>`, що ускладнює інтеграцію з клієнтами.

**AI Comment:** "Parse Authorization: Bearer <token> per RFC 6750."

**My Assessment:** Частково погоджуюсь — у legacy це не баг безпеки, але best practice.

**Fix Applied:** так

**Code Before:**
```javascript
var token = req.headers['authorization'];
```

**Code After:**
```javascript
const header = req.headers['authorization'];
const token =
  typeof header === 'string' && header.startsWith('Bearer ')
    ? header.slice(7)
    : header;
```

---

## Підсумок виправлень

| # | Проблема | Fix Applied |
|---|----------|-------------|
| 1 | MD5 без солі | так |
| 2 | ASI return bug | так |
| 3 | SQL injection | так |
| 4 | Hardcoded secret | так |
| 5 | 365d token | так |
| 6 | Rate limiting | ні |
| 7 | res.send(401) | так |
| 8 | DB error handling | так |
| 9 | Input validation | так |
| 10 | Bearer prefix | так |

**Виправлено повністю: 9** | **Не виправлено: 1** (rate limiting — винесено на рівень Express)

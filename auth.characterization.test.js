/**
 * Characterization tests — фіксують поточну поведінку auth.legacy.js ПЕРЕД рефакторингом.
 */
const jwt = require('jsonwebtoken');

jest.mock('./db', () => ({
  query: jest.fn(),
}));

const db = require('./db');
const { login, register, checkAuth, hashPass } = require('./auth.legacy');

describe('auth.legacy — characterization tests', () => {
  beforeEach(() => {
    jest.clearAllMocks();
  });

  // 1. Успішний логін (за задумом legacy) — через баг hashPass фактично завжди null
  test('login with correct credentials returns JWT when password hash matches stored value', async () => {
    const storedHash = undefined; // hashPass завжди undefined через ASI-баг
    db.query.mockResolvedValueOnce({
      rows: [{ id: 1, role: 'user', password: storedHash, email: 'a@test.com' }],
    });

    const token = await login('a@test.com', 'secret');

    expect(db.query).toHaveBeenCalledWith(
      "SELECT * FROM users WHERE email='a@test.com'"
    );
    expect(token).toBeTruthy();
    const decoded = jwt.verify(token, 'secret123');
    expect(decoded.id).toBe(1);
    expect(decoded.role).toBe('user');
  });

  // 2. Неправильний пароль
  test('login returns null when password does not match', async () => {
    db.query.mockResolvedValueOnce({
      rows: [{ id: 1, role: 'user', password: 'some-md5-hash', email: 'a@test.com' }],
    });

    const token = await login('a@test.com', 'wrong');

    expect(token).toBeNull();
  });

  // 3. Неіснуючий користувач
  test('login returns null when user does not exist', async () => {
    db.query.mockResolvedValueOnce({ rows: [] });

    const token = await login('ghost@test.com', 'any');

    expect(token).toBeNull();
  });

  // 4. Успішна реєстрація
  test('register inserts new user and returns true', async () => {
    db.query
      .mockResolvedValueOnce({ rows: [] })
      .mockResolvedValueOnce({ rows: [] });

    const result = await register('new@test.com', 'pass123', 'New User');

    expect(result).toBe(true);
    expect(db.query).toHaveBeenCalledTimes(2);
    const insertCall = db.query.mock.calls[1][0];
    expect(insertCall).toContain("INSERT INTO");
    expect(insertCall).toContain("new@test.com");
  });

  // 5. Дублікат email
  test('register returns false when email already exists', async () => {
    db.query.mockResolvedValueOnce({ rows: [{ id: 42 }] });

    const result = await register('dup@test.com', 'pass', 'Dup');

    expect(result).toBe(false);
    expect(db.query).toHaveBeenCalledTimes(1);
  });

  // 6. checkAuth з валідним токеном
  test('checkAuth calls next() when JWT is valid', () => {
    const token = jwt.sign({ id: 5, role: 'admin' }, 'secret123', { expiresIn: '365d' });
    const req = { headers: { authorization: token } };
    const res = { send: jest.fn() };
    const next = jest.fn();

    checkAuth(req, res, next);

    expect(req.user.id).toBe(5);
    expect(req.user.role).toBe('admin');
    expect(next).toHaveBeenCalled();
    expect(res.send).not.toHaveBeenCalled();
  });

  // 7. checkAuth з невалідним / відсутнім токеном
  test('checkAuth responds with 401 when token is invalid', () => {
    const req = { headers: { authorization: 'not-a-jwt' } };
    const res = { send: jest.fn() };
    const next = jest.fn();

    checkAuth(req, res, next);

    expect(res.send).toHaveBeenCalledWith(401);
    expect(next).not.toHaveBeenCalled();
  });

  test('checkAuth responds with 401 when authorization header is missing', () => {
    const req = { headers: {} };
    const res = { send: jest.fn() };
    const next = jest.fn();

    checkAuth(req, res, next);

    expect(res.send).toHaveBeenCalledWith(401);
    expect(next).not.toHaveBeenCalled();
  });

  // 8. Баг hashPass — ASI повертає undefined
  test('hashPass returns undefined due to newline after return (ASI bug)', () => {
    expect(hashPass('any-password')).toBeUndefined();
  });

  // 9. SQL-конкатенація в login (фіксація поточної поведінки запиту)
  test('login builds SQL via string concatenation (SQL injection surface)', async () => {
    db.query.mockResolvedValueOnce({ rows: [] });

    await login("x' OR '1'='1", 'p');

    expect(db.query).toHaveBeenCalledWith(
      "SELECT * FROM users WHERE email='x' OR '1'='1'"
    );
  });

  // 10. register зберігає undefined як password через hashPass bug
  test('register stores undefined password hash when hashPass is broken', async () => {
    db.query
      .mockResolvedValueOnce({ rows: [] })
      .mockResolvedValueOnce({ rows: [] });

    await register('u@test.com', 'mypass', 'Name');

    const insertSql = db.query.mock.calls[1][0];
    expect(insertSql).toContain("'undefined'");
  });
});

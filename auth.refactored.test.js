const jwt = require('jsonwebtoken');
const bcrypt = require('bcrypt');

jest.mock('./db', () => ({
  query: jest.fn(),
}));

const db = require('./db');
const { login, register, checkAuth, hashPass } = require('./auth');

describe('auth.js — refactored module', () => {
  beforeEach(() => {
    jest.clearAllMocks();
    process.env.JWT_SECRET = 'test-secret';
  });

  test('hashPass returns bcrypt hash string', async () => {
    const hash = await hashPass('password123');
    expect(typeof hash).toBe('string');
    expect(hash).toMatch(/^\$2[aby]\$/);
  });

  test('login uses parameterized query', async () => {
    const hash = await bcrypt.hash('password123', 10);
    db.query.mockResolvedValueOnce({
      rows: [{ id: 1, role: 'user', password: hash, email: 'a@test.com' }],
    });

    const token = await login('a@test.com', 'password123');

    expect(db.query).toHaveBeenCalledWith('SELECT * FROM users WHERE email = $1', [
      'a@test.com',
    ]);
    expect(token).toBeTruthy();
  });

  test('login rejects invalid email', async () => {
    const token = await login('not-email', 'password123');
    expect(token).toBeNull();
    expect(db.query).not.toHaveBeenCalled();
  });

  test('checkAuth uses res.status(401)', () => {
    const req = { headers: {} };
    const res = {
      status: jest.fn().mockReturnThis(),
      json: jest.fn(),
    };
    const next = jest.fn();

    checkAuth(req, res, next);

    expect(res.status).toHaveBeenCalledWith(401);
    expect(res.json).toHaveBeenCalledWith({ error: 'Unauthorized' });
  });
});

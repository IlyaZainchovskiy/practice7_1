// Stub — у тестах підміняється через jest.mock
async function query() {
  throw new Error('db.query is not configured');
}

module.exports = { query };

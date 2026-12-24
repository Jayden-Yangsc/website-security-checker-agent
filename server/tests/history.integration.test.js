const { test } = require('node:test');
const assert = require('node:assert/strict');
const { createScanHistory } = require('../db/scanHistory');

// Real-MySQL integration test. Skipped unless TEST_DB_HOST, TEST_DB_USER
// and TEST_DB_NAME point at a database where schema.sql has been applied,
// e.g.:
//   mysql -uroot < server/database/schema.sql
//   TEST_DB_HOST=127.0.0.1 TEST_DB_USER=root TEST_DB_NAME=website_security_checker npm test
const configured = process.env.TEST_DB_HOST && process.env.TEST_DB_USER && process.env.TEST_DB_NAME;

test('scan history round-trips through MySQL', { skip: !configured }, async () => {
  const history = createScanHistory({
    env: {
      DB_HOST: process.env.TEST_DB_HOST,
      DB_PORT: process.env.TEST_DB_PORT,
      DB_USER: process.env.TEST_DB_USER,
      DB_PASSWORD: process.env.TEST_DB_PASSWORD,
      DB_NAME: process.env.TEST_DB_NAME,
    },
  });
  let id;
  try {
    id = await history.saveScan({
      url: 'https://example.com',
      finalUrl: 'https://example.com/',
      score: 91,
      results: { kind: 'classic', grade: 'A', score: 91 },
    });
    assert.ok(id > 0);
    const scans = await history.listScans(5);
    assert.ok(scans.some((scan) => scan.id === id && scan.grade === 'A'));
    const scan = await history.getScan(id);
    assert.equal(scan.results.kind, 'classic');
  } finally {
    if (id) {
      const mysql = require('mysql2/promise');
      const pool = mysql.createPool({
        host: process.env.TEST_DB_HOST,
        port: Number(process.env.TEST_DB_PORT) || 3306,
        user: process.env.TEST_DB_USER,
        password: process.env.TEST_DB_PASSWORD || '',
        database: process.env.TEST_DB_NAME,
      });
      await pool.execute('DELETE FROM scans WHERE id = ?', [id]);
      await pool.end();
    }
    await history.close();
  }
});

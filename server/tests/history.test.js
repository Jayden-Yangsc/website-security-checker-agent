const { test } = require('node:test');
const assert = require('node:assert/strict');
const express = require('express');
const { createScanHistory, clampLimit } = require('../db/scanHistory');
const { createHistoryRouter } = require('../routes/history');
const { createScanRouter } = require('../routes/scan');

function fakePool() {
  const calls = [];
  return {
    calls,
    async execute(sql, params) {
      calls.push({ sql, params });
      if (sql.startsWith('INSERT')) return [{ insertId: 42 }];
      if (sql.includes('WHERE id = ?')) {
        return [[{
          id: params[0],
          url: 'https://example.com',
          finalUrl: 'https://example.com/',
          score: 90,
          results: JSON.stringify({ kind: 'classic', grade: 'A', score: 90 }),
          createdAt: '2026-12-24 10:00:00',
        }]];
      }
      throw new Error(`Unexpected execute: ${sql}`);
    },
    async query(sql, params) {
      calls.push({ sql, params });
      return [[{
        id: 42, url: 'https://example.com', finalUrl: 'https://example.com/',
        score: 90, grade: 'A', kind: 'classic', mode: null,
        createdAt: '2026-12-24 10:00:00',
      }]];
    },
    async end() {},
  };
}

async function withServer(app, fn) {
  const server = app.listen(0, '127.0.0.1');
  await new Promise((resolve) => server.once('listening', resolve));
  try {
    await fn(`http://127.0.0.1:${server.address().port}`);
  } finally {
    server.close();
  }
}

test('history is disabled without DB configuration and never touches a pool', async () => {
  const history = createScanHistory({ env: {} });
  assert.equal(history.enabled, false);
  assert.equal(await history.saveScan({ url: 'https://example.com', results: {} }), null);
  assert.equal(await history.listScans(20), null);
});

test('saveScan inserts url, final url, score and JSON results', async () => {
  const pool = fakePool();
  const history = createScanHistory({ pool });
  const id = await history.saveScan({
    url: 'https://example.com',
    finalUrl: 'https://example.com/',
    score: 90,
    results: { kind: 'classic', grade: 'A' },
  });
  assert.equal(id, 42);
  assert.match(pool.calls[0].sql, /INSERT INTO scans/);
  assert.deepEqual(pool.calls[0].params.slice(0, 3),
    ['https://example.com', 'https://example.com/', 90]);
  assert.deepEqual(JSON.parse(pool.calls[0].params[3]), { kind: 'classic', grade: 'A' });
});

test('listScans clamps the limit and getScan parses stored JSON', async () => {
  const pool = fakePool();
  const history = createScanHistory({ pool });
  const scans = await history.listScans(5000);
  assert.equal(pool.calls[0].params[0], 100);
  assert.equal(scans[0].grade, 'A');
  const scan = await history.getScan(42);
  assert.equal(scan.results.kind, 'classic');
  assert.equal(clampLimit('nonsense'), 20);
  assert.equal(clampLimit(0), 20);
  assert.equal(clampLimit(5), 5);
});

test('history endpoints return 503 when not configured', async () => {
  const app = express();
  app.use('/api/history', createHistoryRouter({ history: createScanHistory({ env: {} }) }));
  await withServer(app, async (base) => {
    const response = await fetch(`${base}/api/history`);
    assert.equal(response.status, 503);
    assert.match((await response.json()).error, /not configured/);
  });
});

test('scan route saves history and reports the id', async () => {
  const pool = fakePool();
  const history = createScanHistory({ pool });
  const app = express();
  app.use(express.json());
  app.use('/api/scan', createScanRouter({
    history,
    scanFn: async () => ({
      url: 'https://example.com', finalUrl: 'https://example.com/',
      score: 90, grade: 'A', checks: [],
    }),
  }));
  app.use('/api/history', createHistoryRouter({ history }));
  await withServer(app, async (base) => {
    const scan = await fetch(`${base}/api/scan`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ url: 'https://example.com' }),
    });
    const body = await scan.json();
    assert.equal(body.historySaved, true);
    assert.equal(body.historyId, 42);

    const list = await (await fetch(`${base}/api/history?limit=5`)).json();
    assert.equal(list.scans[0].id, 42);
    const one = await (await fetch(`${base}/api/history/42`)).json();
    assert.equal(one.results.grade, 'A');
    const bad = await fetch(`${base}/api/history/nope`);
    assert.equal(bad.status, 400);
  });
});

test('a database failure never fails the scan itself', async () => {
  const history = createScanHistory({
    pool: {
      async execute() { throw new Error('connect ECONNREFUSED'); },
      async query() { throw new Error('connect ECONNREFUSED'); },
      async end() {},
    },
  });
  const app = express();
  app.use(express.json());
  app.use('/api/scan', createScanRouter({
    history,
    scanFn: async () => ({
      url: 'https://example.com', finalUrl: 'https://example.com/',
      score: 90, grade: 'A', checks: [],
    }),
  }));
  app.use('/api/history', createHistoryRouter({ history }));
  await withServer(app, async (base) => {
    const scan = await fetch(`${base}/api/scan`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ url: 'https://example.com' }),
    });
    assert.equal(scan.status, 200);
    assert.equal((await scan.json()).historySaved, false);
    const list = await fetch(`${base}/api/history`);
    assert.equal(list.status, 503);
  });
});

test('agent scan route stores the trace and report in history', async () => {
  const { createAgentScanRouter } = require('../routes/agentScan');
  const pool = fakePool();
  const history = createScanHistory({ pool });
  const app = express();
  app.use(express.json());
  app.use('/api/agent-scan', createAgentScanRouter({
    history,
    runAgentScanFn: async () => ({
      url: 'https://example.com',
      mode: 'mock',
      model: 'mock',
      steps: 6,
      trace: [{ step: 1, type: 'tool_call', tool: 'check_https' }],
      report: { score: 88, grade: 'B', finalUrl: 'https://example.com/', checks: [] },
    }),
  }));
  await withServer(app, async (base) => {
    const response = await fetch(`${base}/api/agent-scan`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ url: 'https://example.com' }),
    });
    const body = await response.json();
    assert.equal(body.historySaved, true);
    const stored = JSON.parse(pool.calls[0].params[3]);
    assert.equal(stored.kind, 'agent');
    assert.equal(stored.mode, 'mock');
    assert.equal(stored.trace[0].tool, 'check_https');
    assert.equal(pool.calls[0].params[2], 88);
  });
});

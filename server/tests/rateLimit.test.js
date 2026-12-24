const { test } = require('node:test');
const assert = require('node:assert/strict');
const express = require('express');
const {
  createRateLimiter,
  createConcurrencyLimiter,
  rateLimitConfig,
} = require('../middleware/rateLimit');

async function withServer(app, fn) {
  const server = app.listen(0, '127.0.0.1');
  await new Promise((resolve) => server.once('listening', resolve));
  try {
    await fn(`http://127.0.0.1:${server.address().port}`);
  } finally {
    server.close();
  }
}

test('rate limiter allows up to the limit, then returns 429 with headers', async () => {
  const app = express();
  app.use(createRateLimiter({ windowMs: 60000, max: 3 }));
  app.get('/', (req, res) => res.json({ ok: true }));
  await withServer(app, async (base) => {
    for (let i = 0; i < 3; i += 1) {
      const response = await fetch(base);
      assert.equal(response.status, 200);
      assert.equal(response.headers.get('ratelimit-limit'), '3');
      assert.equal(response.headers.get('ratelimit-remaining'), String(2 - i));
    }
    const blocked = await fetch(base);
    assert.equal(blocked.status, 429);
    assert.ok(Number(blocked.headers.get('retry-after')) > 0);
    assert.match((await blocked.json()).error, /Too many requests/);
  });
});

test('rate limiter window resets and IPs are tracked separately', async () => {
  let currentTime = 1000000;
  const limiter = createRateLimiter({
    windowMs: 1000,
    max: 1,
    now: () => currentTime,
    keyFn: (req) => req.headers['x-test-ip'],
  });
  const app = express();
  app.use(limiter);
  app.get('/', (req, res) => res.json({ ok: true }));
  await withServer(app, async (base) => {
    const as = (ip) => fetch(base, { headers: { 'x-test-ip': ip } });
    assert.equal((await as('1.1.1.1')).status, 200);
    assert.equal((await as('1.1.1.1')).status, 429);
    assert.equal((await as('2.2.2.2')).status, 200);
    currentTime += 1001;
    assert.equal((await as('1.1.1.1')).status, 200);
  });
});

test('concurrency limiter caps simultaneous requests per IP', async () => {
  const app = express();
  app.use(createConcurrencyLimiter({ perIp: 1, global: 10 }));
  app.get('/', (req, res) => setTimeout(() => res.json({ ok: true }), 150));
  await withServer(app, async (base) => {
    const first = fetch(base);
    await new Promise((resolve) => setTimeout(resolve, 30));
    const second = await fetch(base);
    assert.equal(second.status, 429);
    assert.match((await second.json()).error, /in progress/);
    assert.equal((await first).status, 200);
    // Slot is released after the first request finishes.
    assert.equal((await fetch(base)).status, 200);
  });
});

test('rate limit config reads env with safe defaults', () => {
  const defaults = rateLimitConfig({});
  assert.equal(defaults.scanMax, 30);
  assert.equal(defaults.agentMax, 10);
  assert.equal(defaults.historyMax, 120);
  const custom = rateLimitConfig({
    SCAN_RATE_LIMIT_MAX: '5',
    AGENT_RATE_LIMIT_MAX: 'nonsense',
    RATE_LIMIT_WINDOW_MS: '60000',
  });
  assert.equal(custom.scanMax, 5);
  assert.equal(custom.agentMax, 10);
  assert.equal(custom.windowMs, 60000);
});

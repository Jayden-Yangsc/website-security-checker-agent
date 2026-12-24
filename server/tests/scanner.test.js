const { test } = require('node:test');
const assert = require('node:assert/strict');
const { scanUrl } = require('../utils/scanner');
const { evaluateResponse } = require('../utils/checks');
const { SsrfError, isBlockedIp } = require('../utils/ssrfGuard');

const goodCertificate = {
  validFrom: '2026-01-01T00:00:00.000Z',
  validTo: '2027-06-01T00:00:00.000Z',
  issuer: 'Test CA',
  subject: 'example.com',
  authorized: true,
  authorizationError: null,
};
const fetchGoodCertificate = async () => goodCertificate;

const publicLookup = async () => [{ address: '93.184.216.34', family: 4 }];
const fakeResponse = (status, headers = {}) => new Response(null, { status, headers });

test('classic scan follows HTTP -> HTTPS and scores the final response', async () => {
  const fetchFn = async (url) => (url.protocol === 'http:'
    ? fakeResponse(301, { location: 'https://example.com/' })
    : fakeResponse(200, {
      'strict-transport-security': 'max-age=31536000; includeSubDomains',
      'content-security-policy': "default-src 'self'",
      'x-frame-options': 'SAMEORIGIN',
      'x-content-type-options': 'nosniff',
      'referrer-policy': 'strict-origin-when-cross-origin',
    }));
  const result = await scanUrl('http://example.com', { fetchFn, lookup: publicLookup, fetchCertificateFn: fetchGoodCertificate, now: new Date('2026-12-24T00:00:00.000Z') });
  assert.equal(result.finalUrl, 'https://example.com/');
  assert.equal(result.redirectChain.length, 2);
  assert.equal(result.score, 100);
});

test('redirect loops are capped', async () => {
  const fetchFn = async () => fakeResponse(302, { location: 'https://example.com/loop' });
  await assert.rejects(
    () => scanUrl('https://example.com', { fetchFn, lookup: publicLookup }),
    /Too many redirects/,
  );
});

test('missing headers score low with recommendations', () => {
  const { score, grade, checks } = evaluateResponse({
    finalUrl: new URL('https://example.com/'),
    headers: {},
    setCookies: ['session=abc; Path=/'],
  });
  assert.ok(score < 40);
  assert.equal(grade, 'F');
  assert.ok(checks.every((c) => c.status === 'pass' || c.recommendation));
});

test('SSRF guard blocks private/reserved addresses', () => {
  for (const ip of ['127.0.0.1', '10.0.0.5', '192.168.1.1', '169.254.169.254',
    '172.16.0.1', '::1', 'fe80::1', '::ffff:192.168.0.1']) {
    assert.equal(isBlockedIp(ip), true, ip);
  }
  assert.equal(isBlockedIp('93.184.216.34'), false);
});

test('hostname resolving to a private IP is rejected', async () => {
  const privateLookup = async () => [{ address: '192.168.1.10', family: 4 }];
  await assert.rejects(
    () => scanUrl('https://sneaky.example.com', { fetchFn: async () => fakeResponse(200), lookup: privateLookup }),
    SsrfError,
  );
});

test('TLS certificate check is part of the scan', async () => {
  const fetchFn = async () => fakeResponse(200, {
    'strict-transport-security': 'max-age=31536000; includeSubDomains',
    'content-security-policy': "default-src 'self'",
    'x-frame-options': 'SAMEORIGIN',
    'x-content-type-options': 'nosniff',
    'referrer-policy': 'strict-origin-when-cross-origin',
  });
  const result = await scanUrl('https://example.com', {
    fetchFn,
    lookup: publicLookup,
    fetchCertificateFn: async () => ({ ...goodCertificate, validTo: '2027-01-05T00:00:00.000Z' }),
    now: new Date('2026-12-24T00:00:00.000Z'),
  });
  const tls = result.checks.find((c) => c.id === 'tls-certificate');
  assert.equal(tls.status, 'warn');
  assert.match(tls.detail, /12 days remaining/);
});

test('default fetch reads status and headers without enforcing TLS validation', async () => {
  const http = require('node:http');
  const { insecureFetch } = require('../utils/scanner');
  const server = http.createServer((req, res) => {
    res.writeHead(200, {
      'x-content-type-options': 'nosniff',
      'set-cookie': ['a=1; Secure; HttpOnly; SameSite=Lax', 'b=2; Secure; HttpOnly; SameSite=Lax'],
    });
    res.end('body that must be discarded');
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    const { port } = server.address();
    const response = await insecureFetch(new URL(`http://127.0.0.1:${port}/`), { headers: {} });
    assert.equal(response.status, 200);
    assert.equal(response.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(response.headers.getSetCookie().length, 2);
  } finally {
    server.close();
  }
});

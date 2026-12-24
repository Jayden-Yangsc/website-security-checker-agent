const { test } = require('node:test');
const assert = require('node:assert/strict');
const { runAgentScan, AgentTimeoutError } = require('../agent/agent');
const { createTools } = require('../agent/tools');
const { createModel } = require('../agent/model');
const { SsrfError } = require('../utils/ssrfGuard');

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

function fakeResponse(status, headers = {}) {
  return new Response(null, { status, headers });
}

const goodFetch = async (url) => {
  if (url.protocol === 'http:') return fakeResponse(301, { location: 'https://example.com/' });
  return fakeResponse(200, {
    'strict-transport-security': 'max-age=31536000; includeSubDomains',
    'content-security-policy': "default-src 'self'",
    'x-frame-options': 'SAMEORIGIN',
    'x-content-type-options': 'nosniff',
    'referrer-policy': 'strict-origin-when-cross-origin',
  });
};

test('mock model runs the full loop and returns trace + report', async () => {
  const result = await runAgentScan('http://example.com', {
    env: {}, fetchFn: goodFetch, lookup: publicLookup, fetchCertificateFn: fetchGoodCertificate,
  });
  assert.equal(result.mode, 'mock');
  assert.deepEqual(
    result.trace.filter((t) => t.type === 'tool_call').map((t) => t.tool),
    ['check_https', 'check_tls_certificate', 'check_redirects', 'check_security_headers', 'check_cookies'],
  );
  assert.equal(result.trace.at(-1).type, 'final');
  assert.equal(result.report.score, 100);
  assert.equal(result.report.grade, 'A');
  assert.equal(result.report.complete, true);
  assert.match(result.report.summary, /100\/100/);
  assert.equal(
    result.report.checks.find((c) => c.id === 'tls-certificate').status, 'pass');
});

test('step cap stops a model that never finishes', async () => {
  const loopingModel = {
    mode: 'mock', name: 'looping',
    async decide() {
      return { type: 'tool_call', id: 'x', name: 'check_https', args: { url: 'https://example.com' } };
    },
  };
  const result = await runAgentScan('https://example.com', {
    model: loopingModel, fetchFn: goodFetch, lookup: publicLookup, fetchCertificateFn: fetchGoodCertificate, maxSteps: 3,
  });
  assert.equal(result.steps, 3);
  assert.equal(result.report.complete, false);
  assert.equal(result.report.stoppedReason, 'max_steps');
  assert.equal(result.trace.length, 3);
});

test('unknown tool becomes an error observation, loop continues', async () => {
  let calls = 0;
  const model = {
    mode: 'mock', name: 'confused',
    async decide(history) {
      calls += 1;
      if (calls === 1) return { type: 'tool_call', id: '1', name: 'port_scan', args: {} };
      const last = history.at(-1);
      assert.match(last.result.error, /Unknown tool/);
      return { type: 'final', text: 'recovered' };
    },
  };
  const result = await runAgentScan('https://example.com', {
    model, fetchFn: goodFetch, lookup: publicLookup, fetchCertificateFn: fetchGoodCertificate,
  });
  assert.equal(result.report.summary, 'recovered');
  assert.match(result.trace[0].result.error, /Unknown tool/);
});

test('SSRF targets are rejected before any model call', async () => {
  let modelCalled = false;
  const model = {
    mode: 'mock', name: 'spy',
    async decide() { modelCalled = true; return { type: 'final', text: 'x' }; },
  };
  await assert.rejects(
    () => runAgentScan('http://127.0.0.1/admin', { model, fetchFn: goodFetch, lookup: publicLookup }),
    SsrfError,
  );
  await assert.rejects(
    () => runAgentScan('http://169.254.169.254/latest/meta-data/', { model, fetchFn: goodFetch, lookup: publicLookup }),
    SsrfError,
  );
  assert.equal(modelCalled, false);
});

test('redirect to a private address is blocked inside a tool', async () => {
  const fetchFn = async () => fakeResponse(302, { location: 'http://127.0.0.1/admin' });
  const result = await runAgentScan('https://example.com', {
    env: {}, fetchFn, lookup: publicLookup,
  });
  const httpsStep = result.trace.find((t) => t.tool === 'check_https');
  assert.match(httpsStep.result.error, /Private or reserved/);
  assert.equal(result.report.score, null);
});

test('tools refuse to inspect any URL except the user-submitted one', async () => {
  const { executors } = createTools('https://example.com', {
    fetchFn: goodFetch, lookup: publicLookup, fetchCertificateFn: fetchGoodCertificate,
  });
  await assert.rejects(
    () => executors.check_https({ url: 'https://other.example.org' }),
    /Refused/,
  );
  const ok = await executors.check_https({ url: 'https://example.com' });
  assert.equal(ok.https, true);
  await assert.rejects(
    () => executors.check_tls_certificate({ url: 'https://other.example.org' }),
    /Refused/,
  );
  const tls = await executors.check_tls_certificate({ url: 'https://example.com' });
  assert.equal(tls.certificate.issuer, 'Test CA');
});

test('overall timeout aborts a slow model with the trace attached', async () => {
  const slowModel = {
    mode: 'mock', name: 'slow',
    decide: () => new Promise((resolve) => {
      setTimeout(() => resolve({ type: 'final', text: 'too late' }), 200);
    }),
  };
  await assert.rejects(
    () => runAgentScan('https://example.com', {
      model: slowModel, fetchFn: goodFetch, lookup: publicLookup, timeoutMs: 30,
    }),
    AgentTimeoutError,
  );
});

test('provider selection: no key -> mock, keys -> real providers', () => {
  assert.equal(createModel({ env: {}, targetUrl: 'https://example.com' }).mode, 'mock');
  assert.equal(
    createModel({ env: { ANTHROPIC_API_KEY: 'test' }, targetUrl: 'https://example.com' }).mode,
    'anthropic',
  );
  assert.equal(
    createModel({ env: { OPENAI_API_KEY: 'test' }, targetUrl: 'https://example.com' }).mode,
    'openai',
  );
  assert.equal(
    createModel({ env: { AGENT_PROVIDER: 'mock', OPENAI_API_KEY: 'test' }, targetUrl: 'https://example.com' }).mode,
    'mock',
  );
  assert.throws(
    () => createModel({ env: { AGENT_PROVIDER: 'anthropic' }, targetUrl: 'https://example.com' }),
    /ANTHROPIC_API_KEY is not set/,
  );
});

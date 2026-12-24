'use strict';

const { scanUrl } = require('../utils/scanner');

/**
 * Agent tools: the classic scanner, split into focused checks the model
 * can choose between. Two safety properties hold no matter what the model
 * asks for:
 *   1. Tools only ever inspect the exact URL the user submitted. A tool
 *      call naming any other URL is refused (the refusal is returned as an
 *      observation, so the model can correct itself).
 *   2. Every network fetch goes through scanUrl, i.e. the SSRF guard runs
 *      on the initial URL and on every redirect hop.
 * The underlying scan is cached per run, so five tool calls cost one fetch
 * plus one TLS handshake.
 */

const HEADER_CHECK_IDS = ['hsts', 'csp', 'frame-protection', 'content-type-options', 'referrer-policy'];

const TOOL_DEFINITIONS = [
  {
    name: 'check_https',
    description: 'Check whether the target site is finally served over HTTPS. Returns the final URL, status code and the HTTPS check result.',
    parameters: {
      type: 'object',
      properties: { url: { type: 'string', description: 'The exact URL the user asked to scan.' } },
      required: ['url'],
    },
  },
  {
    name: 'check_tls_certificate',
    description: 'Inspect the TLS certificate: expiry date, days remaining, issuer and whether it validates for this hostname. Fails for plain HTTP, expired or untrusted certificates.',
    parameters: {
      type: 'object',
      properties: { url: { type: 'string', description: 'The exact URL the user asked to scan.' } },
      required: ['url'],
    },
  },
  {
    name: 'check_redirects',
    description: 'Inspect the redirect chain (max 5 hops), e.g. whether HTTP redirects to HTTPS.',
    parameters: {
      type: 'object',
      properties: { url: { type: 'string', description: 'The exact URL the user asked to scan.' } },
      required: ['url'],
    },
  },
  {
    name: 'check_security_headers',
    description: 'Evaluate HSTS, Content-Security-Policy, clickjacking protection, X-Content-Type-Options and Referrer-Policy. Returns per-check results plus the overall score and grade.',
    parameters: {
      type: 'object',
      properties: { url: { type: 'string', description: 'The exact URL the user asked to scan.' } },
      required: ['url'],
    },
  },
  {
    name: 'check_cookies',
    description: 'Check Secure / HttpOnly / SameSite flags on cookies set by the final response. Reports observed=false when the site sets no cookies.',
    parameters: {
      type: 'object',
      properties: { url: { type: 'string', description: 'The exact URL the user asked to scan.' } },
      required: ['url'],
    },
  },
];

function normalise(input) {
  try {
    return new URL(String(input).trim()).toString();
  } catch {
    return null;
  }
}

function createTools(targetUrl, { fetchFn, lookup, fetchCertificateFn } = {}) {
  const target = normalise(targetUrl);
  let scanPromise = null;

  function scanOnce() {
    if (!scanPromise) scanPromise = scanUrl(targetUrl, { fetchFn, lookup, fetchCertificateFn });
    return scanPromise;
  }

  async function guard(args) {
    const requested = normalise(args && args.url);
    if (!requested || requested !== target) {
      throw new Error(
        `Refused: tools may only inspect the user-submitted URL (${targetUrl}).`
      );
    }
    return scanOnce();
  }

  const executors = {
    async check_https(args) {
      const scan = await guard(args);
      return {
        finalUrl: scan.finalUrl,
        statusCode: scan.statusCode,
        https: scan.finalUrl.startsWith('https:'),
        check: scan.checks.find((c) => c.id === 'https'),
      };
    },
    async check_tls_certificate(args) {
      const scan = await guard(args);
      return {
        certificate: scan.certificate,
        check: scan.checks.find((c) => c.id === 'tls-certificate') || null,
      };
    },
    async check_redirects(args) {
      const scan = await guard(args);
      const first = scan.redirectChain[0];
      return {
        redirectChain: scan.redirectChain,
        redirectCount: Math.max(0, scan.redirectChain.length - 1),
        httpToHttps: Boolean(first) && first.url.startsWith('http:') &&
          scan.finalUrl.startsWith('https:'),
        finalUrl: scan.finalUrl,
      };
    },
    async check_security_headers(args) {
      const scan = await guard(args);
      return {
        score: scan.score,
        grade: scan.grade,
        checks: scan.checks.filter((c) => HEADER_CHECK_IDS.includes(c.id)),
      };
    },
    async check_cookies(args) {
      const scan = await guard(args);
      const check = scan.checks.find((c) => c.id === 'cookie-flags') || null;
      return { observed: Boolean(check), check };
    },
  };

  return { definitions: TOOL_DEFINITIONS, executors };
}

module.exports = { createTools, TOOL_DEFINITIONS, HEADER_CHECK_IDS };

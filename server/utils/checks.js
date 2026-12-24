'use strict';

/**
 * Deterministic scoring rules (same weights as the classic edition).
 * The agent decides WHICH checks to run and explains the outcome, but the
 * score itself always comes from these pure functions — never from the
 * model's imagination. No network access here; everything is unit-testable.
 */

function makeCheck(id, label, status, points, maxPoints, detail, recommendation) {
  return { id, label, status, points, maxPoints, detail, recommendation };
}

function httpsCheck(finalUrl) {
  const ok = finalUrl.protocol === 'https:';
  return makeCheck('https', 'HTTPS', ok ? 'pass' : 'fail', ok ? 15 : 0, 15,
    ok ? 'Final URL is served over HTTPS.' : 'Final URL is served over plain HTTP.',
    ok ? null : 'Serve the site over HTTPS and redirect HTTP to HTTPS.');
}

function hstsCheck(headers, isHttps) {
  const label = 'Strict-Transport-Security (HSTS)';
  const value = headers['strict-transport-security'];
  if (!isHttps) {
    return makeCheck('hsts', label, 'fail', 0, 10,
      'HSTS only takes effect over HTTPS.',
      'Enable HTTPS first, then add Strict-Transport-Security.');
  }
  if (!value) {
    return makeCheck('hsts', label, 'fail', 0, 10, 'Header is missing.',
      'Add: Strict-Transport-Security: max-age=31536000; includeSubDomains');
  }
  const maxAge = Number((value.match(/max-age\s*=\s*(\d+)/i) || [])[1] || 0);
  const strong = maxAge >= 15552000;
  return makeCheck('hsts', label, strong ? 'pass' : 'warn', strong ? 10 : 5, 10,
    `max-age=${maxAge}${/includesubdomains/i.test(value) ? ', includeSubDomains' : ''}.`,
    strong ? null : 'Raise max-age to at least 15552000 (180 days).');
}

function cspCheck(headers) {
  const value = headers['content-security-policy'];
  if (!value) {
    return makeCheck('csp', 'Content-Security-Policy', 'fail', 0, 15, 'Header is missing.',
      "Add a Content-Security-Policy, starting from default-src 'self'.");
  }
  const weak = /unsafe-inline|unsafe-eval|\*/i.test(value);
  return makeCheck('csp', 'Content-Security-Policy', weak ? 'warn' : 'pass',
    weak ? 7 : 15, 15,
    weak ? "Policy allows 'unsafe-inline', 'unsafe-eval' or a wildcard."
      : 'Policy present without obvious unsafe sources.',
    weak ? 'Remove unsafe-inline/unsafe-eval and wildcards where possible.' : null);
}

function frameCheck(headers) {
  const xfo = (headers['x-frame-options'] || '').toUpperCase();
  const csp = headers['content-security-policy'] || '';
  const ok = xfo === 'DENY' || xfo === 'SAMEORIGIN' || /frame-ancestors/i.test(csp);
  return makeCheck('frame-protection', 'Clickjacking protection', ok ? 'pass' : 'fail',
    ok ? 10 : 0, 10,
    ok ? 'Framing is restricted.' : 'Neither X-Frame-Options nor CSP frame-ancestors is set.',
    ok ? null : 'Add X-Frame-Options: SAMEORIGIN or a CSP frame-ancestors directive.');
}

function contentTypeCheck(headers) {
  const ok = (headers['x-content-type-options'] || '').toLowerCase() === 'nosniff';
  return makeCheck('content-type-options', 'X-Content-Type-Options', ok ? 'pass' : 'fail',
    ok ? 10 : 0, 10,
    ok ? 'nosniff is set.' : 'Header is missing or not set to nosniff.',
    ok ? null : 'Add X-Content-Type-Options: nosniff.');
}

function referrerCheck(headers) {
  const value = (headers['referrer-policy'] || '').toLowerCase();
  const ok = value !== '' && value !== 'unsafe-url';
  return makeCheck('referrer-policy', 'Referrer-Policy', ok ? 'pass' : 'fail',
    ok ? 10 : 0, 10,
    value ? `Policy: ${value}.` : 'Header is missing.',
    ok ? null : 'Add Referrer-Policy: strict-origin-when-cross-origin.');
}

function parseCookie(raw) {
  const [pair, ...attrs] = String(raw).split(';').map((s) => s.trim());
  const flags = new Set(attrs.map((a) => a.split('=')[0].toLowerCase()));
  const sameSiteAttr = attrs.find((a) => /^samesite=/i.test(a));
  return {
    name: pair.split('=')[0],
    secure: flags.has('secure'),
    httpOnly: flags.has('httponly'),
    sameSite: sameSiteAttr ? sameSiteAttr.split('=')[1] : null,
  };
}

function cookieCheck(setCookies, isHttps) {
  if (!setCookies || setCookies.length === 0) return null;
  const cookies = setCookies.map(parseCookie);
  const problems = [];
  for (const cookie of cookies) {
    if (isHttps && !cookie.secure) problems.push(`${cookie.name}: missing Secure`);
    if (!cookie.httpOnly) problems.push(`${cookie.name}: missing HttpOnly`);
    if (!cookie.sameSite) problems.push(`${cookie.name}: missing SameSite`);
  }
  const clean = problems.length === 0;
  return makeCheck('cookie-flags', 'Cookie flags', clean ? 'pass' : 'warn',
    clean ? 15 : 7, 15,
    clean ? `${cookies.length} cookie(s) with Secure, HttpOnly and SameSite.`
      : `${problems.join('; ')}.`,
    clean ? null : 'Set Secure, HttpOnly and SameSite on session cookies.');
}


function tlsCheck(certificate, isHttps, now = new Date()) {
  const label = 'TLS certificate';
  if (!isHttps) {
    return makeCheck('tls-certificate', label, 'fail', 0, 15,
      'No TLS certificate: the final URL is served over plain HTTP.',
      'Serve the site over HTTPS with a valid TLS certificate.');
  }
  if (certificate === undefined) return null; // not inspected: exclude rather than guess
  if (!certificate || certificate.error) {
    const reason = certificate && certificate.error ? `: ${certificate.error}` : '.';
    return makeCheck('tls-certificate', label, 'fail', 0, 15,
      `Could not inspect the TLS certificate${reason}`,
      'Fix the TLS configuration so a valid certificate is presented.');
  }
  const validTo = new Date(certificate.validTo);
  const validFrom = certificate.validFrom ? new Date(certificate.validFrom) : null;
  if (Number.isNaN(validTo.getTime())) {
    return makeCheck('tls-certificate', label, 'fail', 0, 15,
      'The TLS certificate has no readable expiry date.',
      'Replace the certificate with one issued by a trusted certificate authority.');
  }
  const daysRemaining = Math.floor((validTo.getTime() - now.getTime()) / 86400000);
  const expiry = validTo.toISOString().slice(0, 10);
  const issuer = certificate.issuer ? `, issued by ${certificate.issuer}` : '';
  const detail = `Certificate expires on ${expiry} (${daysRemaining} day${daysRemaining === 1 ? '' : 's'} remaining)${issuer}.`;
  if (validFrom && !Number.isNaN(validFrom.getTime()) && validFrom > now) {
    return makeCheck('tls-certificate', label, 'fail', 0, 15,
      `Certificate is not valid yet (valid from ${validFrom.toISOString().slice(0, 10)}).`,
      'Install a certificate whose validity period has started.');
  }
  if (daysRemaining < 0) {
    return makeCheck('tls-certificate', label, 'fail', 0, 15,
      `Certificate expired on ${expiry} (${Math.abs(daysRemaining)} days ago)${issuer}.`,
      'Renew the TLS certificate immediately and automate renewal.');
  }
  if (certificate.authorized === false) {
    const why = certificate.authorizationError ? ` (${certificate.authorizationError})` : '';
    return makeCheck('tls-certificate', label, 'fail', 0, 15,
      `${detail} Certificate validation failed${why}.`,
      'Install a certificate that validates for this hostname (trusted CA, correct name, full chain).');
  }
  if (daysRemaining <= 14) {
    return makeCheck('tls-certificate', label, 'warn', 5, 15, detail,
      'Renew the TLS certificate now and automate renewal.');
  }
  if (daysRemaining <= 30) {
    return makeCheck('tls-certificate', label, 'warn', 10, 15, detail,
      'Renew the TLS certificate soon and automate renewal.');
  }
  return makeCheck('tls-certificate', label, 'pass', 15, 15, detail, null);
}

function evaluateResponse({ finalUrl, headers = {}, setCookies = [], certificate, now }) {
  const isHttps = finalUrl.protocol === 'https:';
  const checks = [
    httpsCheck(finalUrl),
    tlsCheck(certificate, isHttps, now),
    hstsCheck(headers, isHttps),
    cspCheck(headers),
    frameCheck(headers),
    contentTypeCheck(headers),
    referrerCheck(headers),
    cookieCheck(setCookies, isHttps),
  ].filter(Boolean);
  const earned = checks.reduce((sum, c) => sum + c.points, 0);
  const possible = checks.reduce((sum, c) => sum + c.maxPoints, 0);
  const score = possible === 0 ? 0 : Math.round((earned / possible) * 100);
  const grade = score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : score >= 40 ? 'D' : 'F';
  return { score, grade, checks };
}

module.exports = { evaluateResponse, tlsCheck, parseCookie };

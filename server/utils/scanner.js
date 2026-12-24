'use strict';

const { assertPublicUrl } = require('./ssrfGuard');
const { evaluateResponse } = require('./checks');
const { fetchCertificate } = require('./tls');

const MAX_REDIRECTS = 5;
const TIMEOUT_MS = 8000;

/**
 * Defensive fetch + evaluation, shared by the classic endpoint and every
 * agent tool. Redirects are followed manually (max 5) and each hop is
 * re-validated by the SSRF guard; the body is discarded unread because
 * only status and headers are needed.
 */
async function scanUrl(input, { fetchFn = fetch, lookup, fetchCertificateFn = fetchCertificate, now } = {}) {
  const redirectChain = [];
  let current = input;

  for (let hop = 0; hop <= MAX_REDIRECTS; hop += 1) {
    const { url } = await assertPublicUrl(current, lookup);
    const response = await fetchFn(url, {
      method: 'GET',
      redirect: 'manual',
      signal: AbortSignal.timeout(TIMEOUT_MS),
      headers: { 'User-Agent': 'WebsiteSecurityCheckerAgent/0.2 (+defensive header check)' },
    });
    if (response.body) await response.body.cancel().catch(() => {});

    const location = response.headers.get('location');
    const isRedirect = response.status >= 300 && response.status < 400 && location;
    redirectChain.push({ url: url.toString(), status: response.status });

    if (!isRedirect) {
      const headers = {};
      response.headers.forEach((value, name) => { headers[name.toLowerCase()] = value; });
      const setCookies = typeof response.headers.getSetCookie === 'function'
        ? response.headers.getSetCookie()
        : [];
      let certificate = null;
      if (url.protocol === 'https:') {
        try {
          certificate = await fetchCertificateFn(url, { lookup });
        } catch (err) {
          certificate = { error: err.message };
        }
      }
      const { score, grade, checks } = evaluateResponse({
        finalUrl: url,
        headers,
        setCookies,
        certificate,
        now,
      });
      return {
        url: input,
        finalUrl: url.toString(),
        statusCode: response.status,
        redirectChain,
        score,
        grade,
        checks,
        certificate: certificate && !certificate.error ? certificate : null,
      };
    }

    if (hop === MAX_REDIRECTS) {
      throw new Error(`Too many redirects (more than ${MAX_REDIRECTS}).`);
    }
    current = new URL(location, url).toString();
  }
  throw new Error('Scan failed.');
}

module.exports = { scanUrl, MAX_REDIRECTS, TIMEOUT_MS };

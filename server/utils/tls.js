'use strict';

const tls = require('node:tls');
const net = require('node:net');
const { assertPublicUrl } = require('./ssrfGuard');

const TLS_TIMEOUT_MS = 5000;

function formatName(name) {
  if (!name || typeof name !== 'object') return null;
  return name.CN || name.O || null;
}

/**
 * Inspect the TLS certificate presented by an HTTPS URL.
 *
 * The SSRF guard runs first, exactly as for the HTTP fetch, so the TLS
 * connection can never be aimed at a private/reserved address.
 * rejectUnauthorized is deliberately false: an expired or self-signed
 * certificate is a finding to report, not a reason to abort the scan.
 * Whether the certificate actually validates is captured in `authorized`
 * (and `authorizationError`) for the scoring rules to judge.
 */
async function fetchCertificate(input, { lookup, connectFn = tls.connect, timeoutMs = TLS_TIMEOUT_MS } = {}) {
  const { url } = await assertPublicUrl(input, lookup);
  if (url.protocol !== 'https:') return null;

  const host = url.hostname.replace(/^\[|\]$/g, '');
  const port = url.port ? Number(url.port) : 443;

  return new Promise((resolve, reject) => {
    const socket = connectFn({
      host,
      port,
      servername: net.isIP(host) ? undefined : host,
      rejectUnauthorized: false,
      timeout: timeoutMs,
    });

    socket.once('secureConnect', () => {
      const cert = socket.getPeerCertificate();
      const result = {
        validFrom: cert.valid_from || null,
        validTo: cert.valid_to || null,
        issuer: formatName(cert.issuer),
        subject: formatName(cert.subject),
        authorized: socket.authorized,
        authorizationError: socket.authorizationError
          ? String(socket.authorizationError.message || socket.authorizationError)
          : null,
        protocol: socket.getProtocol ? socket.getProtocol() : null,
      };
      socket.end();
      if (!result.validTo) {
        reject(new Error('The server did not present a TLS certificate.'));
        return;
      }
      resolve(result);
    });
    socket.once('timeout', () => {
      socket.destroy();
      reject(new Error('TLS connection timed out.'));
    });
    socket.once('error', reject);
  });
}

module.exports = { fetchCertificate, TLS_TIMEOUT_MS };

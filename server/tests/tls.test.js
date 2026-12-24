const { test } = require('node:test');
const assert = require('node:assert/strict');
const { EventEmitter } = require('node:events');
const { fetchCertificate } = require('../utils/tls');
const { SsrfError } = require('../utils/ssrfGuard');

const publicLookup = async () => [{ address: '93.184.216.34', family: 4 }];

test('fetchCertificate inspects the presented certificate without rejecting it', async () => {
  let options;
  const connectFn = (opts) => {
    options = opts;
    const socket = new EventEmitter();
    socket.authorized = false;
    socket.authorizationError = new Error('self-signed certificate');
    socket.getPeerCertificate = () => ({
      valid_from: 'Jan  1 00:00:00 2026 GMT',
      valid_to: 'Jun  1 00:00:00 2027 GMT',
      issuer: { CN: 'Test CA' },
      subject: { CN: 'example.com' },
    });
    socket.getProtocol = () => 'TLSv1.3';
    socket.end = () => {};
    process.nextTick(() => socket.emit('secureConnect'));
    return socket;
  };

  const certificate = await fetchCertificate('https://example.com', {
    lookup: publicLookup,
    connectFn,
  });

  // Expired/self-signed certificates must be reported, not abort the scan.
  assert.equal(options.rejectUnauthorized, false);
  assert.equal(options.servername, 'example.com');
  assert.equal(options.port, 443);
  assert.equal(certificate.issuer, 'Test CA');
  assert.equal(certificate.authorized, false);
  assert.match(certificate.authorizationError, /self-signed/);
  assert.equal(certificate.protocol, 'TLSv1.3');
});

test('fetchCertificate refuses private targets before connecting', async () => {
  let connected = false;
  await assert.rejects(
    () => fetchCertificate('https://127.0.0.1', {
      lookup: publicLookup,
      connectFn: () => { connected = true; throw new Error('should not connect'); },
    }),
    SsrfError,
  );
  assert.equal(connected, false);
});

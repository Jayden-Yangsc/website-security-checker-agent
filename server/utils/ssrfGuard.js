'use strict';

const dns = require('node:dns').promises;
const net = require('node:net');

/**
 * SSRF guard for the agent edition.
 *
 * The agent (and especially a real LLM driving it) must never be able to
 * point the scanner at internal infrastructure. Every URL that reaches the
 * network layer passes through here first:
 *   - http/https only, no embedded credentials
 *   - localhost / .local / .internal hostnames rejected
 *   - every DNS-resolved address must be a public IP (private, loopback,
 *     link-local incl. 169.254.169.254, CGNAT, multicast and reserved
 *     ranges are rejected for IPv4 and IPv6, including IPv4-mapped IPv6)
 * Redirect hops are re-validated by the scanner, so a public URL cannot
 * bounce the agent onto a private address either.
 */

class SsrfError extends Error {
  constructor(message) {
    super(message);
    this.name = 'SsrfError';
    this.statusCode = 400;
  }
}

function ipv4Number(ip) {
  return ip.split('.').reduce((acc, part) => acc * 256 + Number(part), 0);
}

const BLOCKED_V4 = [
  ['0.0.0.0', 8],
  ['10.0.0.0', 8],
  ['100.64.0.0', 10],
  ['127.0.0.0', 8],
  ['169.254.0.0', 16],
  ['172.16.0.0', 12],
  ['192.0.0.0', 24],
  ['192.0.2.0', 24],
  ['192.88.99.0', 24],
  ['192.168.0.0', 16],
  ['198.18.0.0', 15],
  ['198.51.100.0', 24],
  ['203.0.113.0', 24],
  ['224.0.0.0', 4],
  ['240.0.0.0', 4],
];

function isBlockedIpv4(ip) {
  const value = ipv4Number(ip);
  return BLOCKED_V4.some(([base, prefix]) => {
    const blockSize = 2 ** (32 - prefix);
    return Math.floor(value / blockSize) === Math.floor(ipv4Number(base) / blockSize);
  });
}

function ipv6Groups(ip) {
  let addr = ip.toLowerCase().split('%')[0];
  const v4 = addr.match(/(\d+\.\d+\.\d+\.\d+)$/);
  let tail = [];
  if (v4) {
    const n = ipv4Number(v4[1]);
    tail = [Math.floor(n / 65536), n % 65536];
    addr = addr.slice(0, -v4[1].length).replace(/:$/, '');
  }
  const halves = addr.split('::');
  const left = halves[0] ? halves[0].split(':').filter(Boolean) : [];
  const right = halves.length > 1 && halves[1] ? halves[1].split(':').filter(Boolean) : [];
  const zeros = Array(Math.max(0, 8 - tail.length - left.length - right.length)).fill('0');
  return [...left, ...zeros, ...right].map((g) => parseInt(g, 16)).concat(tail).slice(0, 8);
}

function isBlockedIpv6(ip) {
  const g = ipv6Groups(ip);
  if (g.every((x) => x === 0)) return true; // :: unspecified
  if (g.slice(0, 7).every((x) => x === 0) && g[7] === 1) return true; // ::1
  if (g.slice(0, 5).every((x) => x === 0) && g[5] === 0xffff) {
    return isBlockedIpv4(`${g[6] >> 8}.${g[6] & 255}.${g[7] >> 8}.${g[7] & 255}`);
  }
  if ((g[0] & 0xffc0) === 0xfe80) return true; // link-local
  if ((g[0] & 0xfe00) === 0xfc00) return true; // unique local
  if ((g[0] & 0xff00) === 0xff00) return true; // multicast
  if (g[0] === 0x2001 && g[1] === 0x0db8) return true; // documentation
  if (g[0] === 0x0100 && (g[1] & 0xffc0) === 0) return true; // discard-only
  return false;
}

function isBlockedIp(ip) {
  const kind = net.isIP(ip);
  if (kind === 4) return isBlockedIpv4(ip);
  if (kind === 6) return isBlockedIpv6(ip);
  return true;
}

function parseAndValidateUrl(input) {
  if (typeof input !== 'string' || input.trim() === '') {
    throw new SsrfError('A URL is required.');
  }
  let url;
  try {
    url = new URL(input.trim());
  } catch {
    throw new SsrfError('Invalid URL.');
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new SsrfError('Only http:// and https:// URLs can be scanned.');
  }
  if (url.username || url.password) {
    throw new SsrfError('URLs with embedded credentials are not allowed.');
  }
  const host = url.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (host === 'localhost' || host.endsWith('.localhost') ||
      host.endsWith('.local') || host.endsWith('.internal')) {
    throw new SsrfError('Local/internal hostnames cannot be scanned.');
  }
  if (net.isIP(host) && isBlockedIp(host)) {
    throw new SsrfError('Private or reserved IP addresses cannot be scanned.');
  }
  return url;
}

async function assertPublicUrl(input, lookup = dns.lookup) {
  const url = parseAndValidateUrl(input);
  const host = url.hostname.replace(/^\[|\]$/g, '');
  if (net.isIP(host)) return { url, addresses: [host] };
  let records;
  try {
    records = await lookup(host, { all: true, verbatim: true });
  } catch {
    throw new SsrfError('Could not resolve the hostname.');
  }
  if (!records || records.length === 0) {
    throw new SsrfError('Could not resolve the hostname.');
  }
  for (const { address } of records) {
    if (isBlockedIp(address)) {
      throw new SsrfError('The hostname resolves to a private or reserved IP address.');
    }
  }
  return { url, addresses: records.map((r) => r.address) };
}

module.exports = { SsrfError, isBlockedIp, isBlockedIpv4, isBlockedIpv6, parseAndValidateUrl, assertPublicUrl };

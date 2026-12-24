'use strict';

/**
 * Per-IP rate limiting and concurrency caps, hand-rolled with no extra
 * dependency. State is in-memory, which is correct for a single instance;
 * a multi-instance deployment should move the counters to Redis (or put a
 * rate limiter at the reverse proxy) so limits are shared.
 *
 * A scanner endpoint is an abuse magnet — it makes outbound requests on
 * demand, and the agent edition can spend real LLM tokens — so limits are
 * applied per route with the expensive routes capped hardest. Clients get
 * standard RateLimit-* headers and a 429 with Retry-After when exceeded.
 */

const MAX_TRACKED_KEYS = 10000;

function positiveInt(value, fallback) {
  const parsed = Number(value);
  return Number.isInteger(parsed) && parsed > 0 ? parsed : fallback;
}

function clientKey(req) {
  // req.ip honours Express 'trust proxy' when the operator enables it;
  // otherwise it is the socket address and cannot be spoofed by headers.
  return req.ip || req.socket?.remoteAddress || 'unknown';
}

function createRateLimiter({ windowMs, max, now = Date.now, keyFn = clientKey } = {}) {
  const window = positiveInt(windowMs, 15 * 60 * 1000);
  const limit = positiveInt(max, 30);
  const hits = new Map(); // key -> { count, resetAt }

  function prune(currentTime) {
    for (const [key, entry] of hits) {
      if (entry.resetAt <= currentTime) hits.delete(key);
    }
    // Bound memory under a flood of distinct IPs: evict oldest entries.
    while (hits.size > MAX_TRACKED_KEYS) {
      hits.delete(hits.keys().next().value);
    }
  }

  return function rateLimiter(req, res, next) {
    const currentTime = now();
    const key = keyFn(req);
    let entry = hits.get(key);
    if (!entry || entry.resetAt <= currentTime) {
      if (hits.size >= MAX_TRACKED_KEYS) prune(currentTime);
      entry = { count: 0, resetAt: currentTime + window };
      hits.set(key, entry);
    }
    entry.count += 1;

    const remaining = Math.max(0, limit - entry.count);
    const resetSeconds = Math.max(0, Math.ceil((entry.resetAt - currentTime) / 1000));
    res.set('RateLimit-Limit', String(limit));
    res.set('RateLimit-Remaining', String(remaining));
    res.set('RateLimit-Reset', String(resetSeconds));

    if (entry.count > limit) {
      res.set('Retry-After', String(resetSeconds));
      return res.status(429).json({
        error: `Too many requests. Please try again in ${resetSeconds} seconds.`,
      });
    }
    return next();
  };
}

/**
 * Caps simultaneous in-flight requests per IP and globally, so a burst
 * cannot hold many outbound scans (or LLM calls) open at once even inside
 * the rate-limit window.
 */
function createConcurrencyLimiter({ perIp = 2, global = 10, keyFn = clientKey } = {}) {
  const perIpLimit = positiveInt(perIp, 2);
  const globalLimit = positiveInt(global, 10);
  const active = new Map(); // key -> count
  let activeTotal = 0;

  return function concurrencyLimiter(req, res, next) {
    const key = keyFn(req);
    const keyActive = active.get(key) || 0;
    if (keyActive >= perIpLimit || activeTotal >= globalLimit) {
      res.set('Retry-After', '5');
      return res.status(429).json({
        error: 'Too many scans in progress. Please wait for the current scan to finish.',
      });
    }
    active.set(key, keyActive + 1);
    activeTotal += 1;
    let released = false;
    const release = () => {
      if (released) return;
      released = true;
      const count = (active.get(key) || 1) - 1;
      if (count <= 0) active.delete(key);
      else active.set(key, count);
      activeTotal -= 1;
    };
    res.once('finish', release);
    res.once('close', release);
    return next();
  };
}

/** Route limits from environment, with safe defaults. */
function rateLimitConfig(env = process.env) {
  return {
    windowMs: positiveInt(env.RATE_LIMIT_WINDOW_MS, 15 * 60 * 1000),
    scanMax: positiveInt(env.SCAN_RATE_LIMIT_MAX, 30),
    agentMax: positiveInt(env.AGENT_RATE_LIMIT_MAX, 10),
    historyMax: positiveInt(env.HISTORY_RATE_LIMIT_MAX, 120),
    scanConcurrencyPerIp: positiveInt(env.SCAN_CONCURRENCY_PER_IP, 2),
    scanConcurrencyGlobal: positiveInt(env.SCAN_CONCURRENCY_GLOBAL, 10),
  };
}

module.exports = { createRateLimiter, createConcurrencyLimiter, rateLimitConfig, clientKey };

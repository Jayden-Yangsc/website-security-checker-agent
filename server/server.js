require('dotenv').config();
const express = require('express');
const cors = require('cors');
const scanRouter = require('./routes/scan');
const agentScanRouter = require('./routes/agentScan');
const historyRouter = require('./routes/history');
const { getDefaultHistory } = require('./db/scanHistory');
const {
  createRateLimiter,
  createConcurrencyLimiter,
  rateLimitConfig,
} = require('./middleware/rateLimit');

const app = express();
const PORT = process.env.PORT || 5000;

// Only trust X-Forwarded-For when a reverse proxy we control sets it;
// otherwise clients could spoof their IP to dodge the rate limiter.
if (process.env.TRUST_PROXY) {
  const hops = Number(process.env.TRUST_PROXY);
  app.set('trust proxy', Number.isInteger(hops) && hops > 0 ? hops : process.env.TRUST_PROXY === 'true');
}

app.use(cors({ origin: process.env.CLIENT_ORIGIN || 'http://localhost:5173' }));
app.use(express.json({ limit: '100kb' }));

app.get('/api/health', (req, res) => {
  res.json({
    status: 'ok',
    agentProvider: (process.env.AGENT_PROVIDER || 'auto').toLowerCase(),
    agentMode: process.env.ANTHROPIC_API_KEY ? 'anthropic'
      : process.env.OPENAI_API_KEY ? 'openai' : 'mock',
    historyEnabled: getDefaultHistory().enabled,
  });
});

const limits = rateLimitConfig();
const scanConcurrency = createConcurrencyLimiter({
  perIp: limits.scanConcurrencyPerIp,
  global: limits.scanConcurrencyGlobal,
});
app.use(
  '/api/scan',
  createRateLimiter({ windowMs: limits.windowMs, max: limits.scanMax }),
  scanConcurrency,
  scanRouter,
);
// Agent scans can spend real LLM tokens, so they are capped hardest.
app.use(
  '/api/agent-scan',
  createRateLimiter({ windowMs: limits.windowMs, max: limits.agentMax }),
  scanConcurrency,
  agentScanRouter,
);
app.use(
  '/api/history',
  createRateLimiter({ windowMs: limits.windowMs, max: limits.historyMax }),
  historyRouter,
);

app.use((req, res) => res.status(404).json({ error: 'Not found.' }));

// Central error handler: never leak internal error details to clients.
// eslint-disable-next-line no-unused-vars
app.use((err, req, res, next) => {
  console.error(err);
  res.status(err.statusCode || 500).json({
    error: err.statusCode ? err.message : 'Internal server error.',
  });
});

if (require.main === module) {
  app.listen(PORT, () => console.log(`Server is running on port ${PORT}`));
}

module.exports = app;

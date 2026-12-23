const express = require('express');
const { SsrfError } = require('../utils/ssrfGuard');
const { runAgentScan, AgentTimeoutError } = require('../agent/agent');

const router = express.Router();

/**
 * POST /api/agent-scan  { "url": "https://example.com" }
 *
 * Runs the agent loop (mock model when no API key is configured) and
 * returns the full tool-call trace plus the final report:
 * { url, mode, model, steps, trace, report: { score, grade, checks,
 *   recommendations, summary, ... } }
 */
router.post('/', async (req, res, next) => {
  try {
    const { url } = req.body || {};
    res.json(await runAgentScan(url));
  } catch (err) {
    if (err instanceof SsrfError) return res.status(400).json({ error: err.message });
    if (err instanceof AgentTimeoutError) {
      return res.status(504).json({ error: err.message, trace: err.trace });
    }
    if (/Model API error|AGENT_PROVIDER|Unknown AGENT_PROVIDER/.test(err.message)) {
      return res.status(502).json({ error: err.message });
    }
    return next(err);
  }
});

module.exports = router;

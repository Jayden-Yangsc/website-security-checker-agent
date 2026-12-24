const express = require('express');
const { SsrfError } = require('../utils/ssrfGuard');
const { runAgentScan, AgentTimeoutError } = require('../agent/agent');
const { getDefaultHistory } = require('../db/scanHistory');

function createAgentScanRouter({ runAgentScanFn = runAgentScan, history = getDefaultHistory() } = {}) {
  const router = express.Router();

  /**
   * POST /api/agent-scan  { "url": "https://example.com" }
   *
   * Runs the agent loop (mock model when no API key is configured) and
   * returns the full tool-call trace plus the final report:
   * { url, mode, model, steps, trace, report: { score, grade, checks,
   *   recommendations, summary, ... } }
   * When MySQL history is configured the whole result — trace included —
   * is stored; a database failure never fails the scan itself.
   */
  router.post('/', async (req, res, next) => {
    try {
      const { url } = req.body || {};
      const result = await runAgentScanFn(url);
      let historyId = null;
      let historySaved = false;
      if (history.enabled) {
        try {
          historyId = await history.saveScan({
            url: result.url,
            finalUrl: result.report ? result.report.finalUrl : null,
            score: result.report ? result.report.score : null,
            results: {
              kind: 'agent',
              grade: result.report ? result.report.grade : null,
              mode: result.mode,
              ...result,
            },
          });
          historySaved = historyId !== null;
        } catch (err) {
          console.error('Failed to save agent scan history:', err.message);
        }
      }
      res.json({ ...result, historyId, historySaved });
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

  return router;
}

module.exports = createAgentScanRouter();
module.exports.createAgentScanRouter = createAgentScanRouter;

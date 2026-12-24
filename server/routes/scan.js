const express = require('express');
const { SsrfError } = require('../utils/ssrfGuard');
const { scanUrl } = require('../utils/scanner');
const { getDefaultHistory } = require('../db/scanHistory');

function createScanRouter({ scanFn = scanUrl, history = getDefaultHistory() } = {}) {
  const router = express.Router();

  /**
   * POST /api/scan  { "url": "https://example.com" }
   *
   * Validates the URL (SSRF guard on the initial URL and every redirect
   * hop), fetches response headers defensively, and returns a score with
   * per-check results and remediation advice, including the TLS
   * certificate check. When MySQL history is configured the scan is
   * stored and the response carries historyId/historySaved; a database
   * failure never fails the scan itself.
   */
  router.post('/', async (req, res, next) => {
    try {
      const { url } = req.body || {};
      const result = await scanFn(url);
      let historyId = null;
      let historySaved = false;
      if (history.enabled) {
        try {
          historyId = await history.saveScan({
            url: result.url,
            finalUrl: result.finalUrl,
            score: result.score,
            results: { kind: 'classic', grade: result.grade, ...result },
          });
          historySaved = historyId !== null;
        } catch (err) {
          console.error('Failed to save scan history:', err.message);
        }
      }
      res.json({ ...result, historyId, historySaved });
    } catch (err) {
      if (err instanceof SsrfError) {
        return res.status(400).json({ error: err.message });
      }
      if (err.name === 'TimeoutError' || err.name === 'AbortError') {
        return res.status(504).json({ error: 'The site took too long to respond.' });
      }
      if (/Too many redirects/.test(err.message)) {
        return res.status(502).json({ error: err.message });
      }
      return next(err);
    }
  });

  return router;
}

module.exports = createScanRouter();
module.exports.createScanRouter = createScanRouter;

const express = require('express');
const { getDefaultHistory } = require('../db/scanHistory');

function createHistoryRouter({ history = getDefaultHistory() } = {}) {
  const router = express.Router();

  function requireHistory(res) {
    if (history.enabled) return true;
    res.status(503).json({
      error: 'Scan history is not configured. Set DB_HOST, DB_USER and DB_NAME and apply server/database/schema.sql.',
    });
    return false;
  }

  // GET /api/history?limit=20 — most recent scans first.
  router.get('/', async (req, res) => {
    if (!requireHistory(res)) return;
    try {
      const scans = await history.listScans(req.query.limit);
      res.json({ scans });
    } catch (err) {
      console.error('Failed to list scan history:', err.message);
      res.status(503).json({ error: 'Scan history is unavailable (database error).' });
    }
  });

  // GET /api/history/:id — one stored scan with its full result.
  router.get('/:id', async (req, res) => {
    if (!requireHistory(res)) return;
    const id = Number(req.params.id);
    if (!Number.isInteger(id) || id < 1) {
      return res.status(400).json({ error: 'History id must be a positive integer.' });
    }
    try {
      const scan = await history.getScan(id);
      if (!scan) return res.status(404).json({ error: 'Scan not found.' });
      return res.json(scan);
    } catch (err) {
      console.error('Failed to load scan history entry:', err.message);
      return res.status(503).json({ error: 'Scan history is unavailable (database error).' });
    }
  });

  return router;
}

module.exports = createHistoryRouter();
module.exports.createHistoryRouter = createHistoryRouter;

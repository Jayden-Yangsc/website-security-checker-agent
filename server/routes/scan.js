const express = require('express');
const { SsrfError } = require('../utils/ssrfGuard');
const { scanUrl } = require('../utils/scanner');

const router = express.Router();

/**
 * POST /api/scan  { "url": "https://example.com" }
 * Classic fixed-pipeline scan, kept from the original edition so the two
 * approaches can be compared side by side.
 */
router.post('/', async (req, res, next) => {
  try {
    const { url } = req.body || {};
    res.json(await scanUrl(url));
  } catch (err) {
    if (err instanceof SsrfError) return res.status(400).json({ error: err.message });
    if (err.name === 'TimeoutError' || err.name === 'AbortError') {
      return res.status(504).json({ error: 'The site took too long to respond.' });
    }
    if (/Too many redirects/.test(err.message)) {
      return res.status(502).json({ error: err.message });
    }
    return next(err);
  }
});

module.exports = router;

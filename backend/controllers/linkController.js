'use strict';

const { analyzeLink } = require('../services/linkService');

/**
 * POST /api/link/check
 * Body: { url: string }
 * Response: { verdict, confidence, reasons, advice }
 */
async function checkLink(req, res, next) {
  try {
    const { url } = req.body || {};
    if (!url || typeof url !== 'string' || url.trim().length === 0) {
      return res.status(400).json({ error: 'Field "url" is required and must be a non-empty string.' });
    }
    const result = await analyzeLink(url);
    return res.json(result);
  } catch (err) {
    return next(err);
  }
}

module.exports = { checkLink };

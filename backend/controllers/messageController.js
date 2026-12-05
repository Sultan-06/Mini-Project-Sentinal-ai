'use strict';

const { analyzeMessage } = require('../services/messageService');

/**
 * POST /api/message/check
 * Body: { message: string }
 * Response: { verdict, confidence, reasons, advice }
 */
async function checkMessage(req, res, next) {
  try {
    const { message } = req.body || {};
    if (!message || typeof message !== 'string' || message.trim().length === 0) {
      return res.status(400).json({ error: 'Field "message" is required and must be a non-empty string.' });
    }
    const result = await analyzeMessage(message);
    return res.json(result);
  } catch (err) {
    return next(err);
  }
}

module.exports = { checkMessage };

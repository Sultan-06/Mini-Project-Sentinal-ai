'use strict';

const { analyzeImage } = require('../services/imageService');

const ALLOWED_TYPES = new Set(['image/jpeg', 'image/png', 'image/webp']);

/**
 * POST /api/image/check
 * multipart/form-data, field name: "image"
 * Response: { verdict, confidence, reasons }
 */
async function checkImage(req, res, next) {
  try {
    if (!req.file) {
      return res.status(400).json({ error: 'An image file is required. Use multipart/form-data with field name "image".' });
    }

    const { mimetype, buffer, size } = req.file;

    if (!ALLOWED_TYPES.has(mimetype)) {
      return res.status(400).json({ error: 'Only JPEG, PNG, and WEBP images are accepted.' });
    }

    // Extra size guard (upload middleware already limits, but double-check)
    if (size > 10 * 1024 * 1024) {
      return res.status(400).json({ error: 'Image exceeds the 10 MB size limit.' });
    }

    const result = await analyzeImage(buffer, mimetype);
    return res.json(result);
  } catch (err) {
    return next(err);
  }
}

module.exports = { checkImage };

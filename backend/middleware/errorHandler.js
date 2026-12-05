'use strict';

/**
 * Centralized error handling middleware.
 * Never leaks API keys, stack traces, or raw upstream errors to the client.
 */

function maskSecrets(value) {
  let str = String(value || '');
  if (process.env.GEMINI_API_KEY) {
    str = str.split(process.env.GEMINI_API_KEY).join('****');
  }
  return str
    .replace(/AIza[0-9A-Za-z\-_]{10,}/g, 'AIza****')
    .replace(/AQ\.[0-9A-Za-z\-_]{10,}/g, 'AQ.****')
    .replace(/sk-[0-9A-Za-z\-_]{10,}/g, 'sk-****')
    .replace(/ghp_[0-9A-Za-z]{10,}/g, 'ghp_****');
}

function notFound(req, res) {
  res.status(404).json({ error: `Route not found: ${req.method} ${req.originalUrl}` });
}

// eslint-disable-next-line no-unused-vars
function errorHandler(err, _req, res, _next) {
  // Malformed JSON request body from express.json()
  if (err.type === 'entity.parse.failed') {
    return res.status(400).json({ error: 'Invalid JSON in request body.' });
  }

  // Payload too large
  if (err.type === 'entity.too.large') {
    return res.status(413).json({ error: 'Request payload is too large.' });
  }

  // Multer file size error
  if (err.code === 'LIMIT_FILE_SIZE') {
    return res.status(400).json({ error: 'Image exceeds the 10 MB size limit.' });
  }

  // Multer unexpected field error
  if (err.code === 'LIMIT_UNEXPECTED_FILE') {
    return res.status(400).json({ error: 'Unexpected file field. Use field name "image".' });
  }

  const status = err.status || err.statusCode || 500;

  // Known client validation / CORS errors
  if (status >= 400 && status < 500) {
    return res.status(status).json({ error: maskSecrets(err.message) });
  }

  // Normalized upstream (502/503) or unexpected 500 errors:
  // Log masked details server-side only; return generic safe message to client.
  console.error(`[Server Error ${status}]`, maskSecrets(err.stack || err.message));

  if (status === 502 || status === 503) {
    return res.status(status).json({
      error: 'AI analysis service is temporarily unavailable. Please try again later.',
    });
  }

  return res.status(500).json({ error: 'Internal server error.' });
}

module.exports = { notFound, errorHandler, maskSecrets };

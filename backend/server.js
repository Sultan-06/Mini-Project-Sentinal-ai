'use strict';

require('dotenv').config();

// Refuse to start if GEMINI_API_KEY is missing
if (!process.env.GEMINI_API_KEY || !process.env.GEMINI_API_KEY.trim()) {
  console.error('❌  FATAL: GEMINI_API_KEY is missing. Set it in backend/.env before starting the server.');
  process.exit(1);
}

const express = require('express');
const helmet = require('helmet');
const cors = require('cors');
const rateLimit = require('express-rate-limit');

const messageRouter = require('./routes/message');
const linkRouter = require('./routes/link');
const imageRouter = require('./routes/image');
const { MODEL } = require('./services/geminiService');
const { errorHandler, notFound, maskSecrets } = require('./middleware/errorHandler');

const app = express();
const PORT = Number(process.env.PORT) || 5000;

// ── Security headers ──────────────────────────────────────────────────────────
app.use(helmet());

// ── CORS (strictly FRONTEND_ORIGIN from env, never "*") ───────────────────────
const allowedOrigins = (process.env.FRONTEND_ORIGIN || 'http://localhost:5173')
  .split(',')
  .map((o) => o.trim().replace(/\/$/, ''))
  .filter((o) => o && o !== '*');

app.use(
  cors({
    origin(origin, callback) {
      if (!origin || allowedOrigins.includes(origin.replace(/\/$/, ''))) {
        return callback(null, true);
      }
      return callback(Object.assign(new Error('Origin not allowed by CORS.'), { status: 403 }));
    },
    methods: ['GET', 'POST'],
    allowedHeaders: ['Content-Type'],
  }),
);

// ── Global rate limit (100 req / 15 min per IP) ───────────────────────────────
app.use(
  rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 100,
    standardHeaders: true,
    legacyHeaders: false,
    message: { error: 'Too many requests, please try again later.' },
  }),
);

// ── Body parser ───────────────────────────────────────────────────────────────
app.use(express.json({ limit: '1mb' }));

// ── Health ────────────────────────────────────────────────────────────────────
app.get('/api/health', (_req, res) => {
  res.json({
    status: 'ok',
    model: MODEL,
    timestamp: new Date().toISOString(),
  });
});

// ── Routes ────────────────────────────────────────────────────────────────────
app.use('/api/message', messageRouter);
app.use('/api/link', linkRouter);
app.use('/api/image', imageRouter);

// ── 404 / Error ───────────────────────────────────────────────────────────────
app.use(notFound);
app.use(errorHandler);

// ── Process-level safety nets ─────────────────────────────────────────────────
process.on('unhandledRejection', (reason) => {
  console.error('[Unhandled Rejection]', maskSecrets(reason?.stack || reason));
});

process.on('uncaughtException', (err) => {
  console.error('[Uncaught Exception]', maskSecrets(err?.stack || err));
});

// ── Start ─────────────────────────────────────────────────────────────────────
app.listen(PORT, () => {
  console.log(`✅  Sentinel AI backend running on http://localhost:${PORT}`);
  console.log(`    Model : ${MODEL}`);
  console.log(`    CORS  : ${allowedOrigins.join(', ')}`);
});

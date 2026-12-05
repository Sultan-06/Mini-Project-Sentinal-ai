'use strict';

/**
 * Sentinel AI — Gemini service
 *
 * Thin wrapper around @google/genai that:
 *  - Reads the key from process.env.GEMINI_API_KEY
 *  - Defaults the model to gemini-3-flash-preview
 *  - Always requests JSON output via responseMimeType
 *  - Retries once on transient 429 / 503 errors
 *  - Normalizes Gemini API errors into clean HTTP errors
 */

const { GoogleGenAI } = require('@google/genai');

const MODEL = process.env.GEMINI_MODEL || 'gemini-3-flash-preview';

let genaiClient = null;

function getClient() {
  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey || typeof apiKey !== 'string' || apiKey.trim().length === 0) {
    throw Object.assign(
      new Error('GEMINI_API_KEY is not configured on the server.'),
      { status: 503 },
    );
  }
  if (!genaiClient) {
    genaiClient = new GoogleGenAI({ apiKey: apiKey.trim() });
  }
  return genaiClient;
}

function extractHttpStatus(err) {
  if (!err) return 500;
  if (typeof err.status === 'number') return err.status;
  if (typeof err.statusCode === 'number') return err.statusCode;
  if (typeof err.code === 'number') return err.code;
  const msg = String(err.message || '');
  const match = msg.match(/"code"\s*:\s*(\d{3})/);
  if (match) return Number(match[1]);
  return 500;
}

function normalizeGeminiError(err) {
  const code = extractHttpStatus(err);
  if (code === 429) {
    return Object.assign(
      new Error('AI service rate limit reached. Please try again shortly.'),
      { status: 429 },
    );
  }
  if (code === 503) {
    return Object.assign(
      new Error('AI service is temporarily busy. Please try again in a moment.'),
      { status: 503 },
    );
  }
  if (code === 401 || code === 403) {
    return Object.assign(
      new Error('AI service authentication failed. Check server API key configuration.'),
      { status: 502 },
    );
  }
  if (code === 400) {
    return Object.assign(
      new Error('AI service rejected the request input.'),
      { status: 400 },
    );
  }
  return Object.assign(
    new Error('AI analysis service failed. Please try again later.'),
    { status: 502 },
  );
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/**
 * Ask Gemini to return a JSON object.
 * Retries once on 429 or 503.
 *
 * @param {string} prompt
 * @param {Array}  parts
 * @param {object} [options]
 * @param {number} [options.temperature=0.2]
 * @returns {Promise<object>}
 */
async function askGeminiJson(prompt, parts = [], options = {}) {
  const client = getClient();
  const temperature = typeof options.temperature === 'number' ? options.temperature : 0.2;

  const contents = [
    {
      role: 'user',
      parts: [{ text: prompt }, ...parts],
    },
  ];

  let response;
  let lastErr;

  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      response = await client.models.generateContent({
        model: MODEL,
        contents,
        config: {
          responseMimeType: 'application/json',
          temperature,
        },
      });
      lastErr = null;
      break;
    } catch (err) {
      lastErr = err;
      const code = extractHttpStatus(err);
      if ((code === 429 || code === 503) && attempt === 0) {
        await sleep(1200);
        continue;
      }
      throw normalizeGeminiError(err);
    }
  }

  if (lastErr) {
    throw normalizeGeminiError(lastErr);
  }

  let raw = response?.text;
  if (!raw || typeof raw !== 'string') {
    throw Object.assign(new Error('AI service returned an empty response.'), { status: 502 });
  }

  // Strip accidental markdown code fences if present
  raw = raw.trim().replace(/^```(?:json)?\s*/i, '').replace(/\s*```$/i, '').trim();

  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw Object.assign(
      new Error('AI service returned invalid JSON output.'),
      { status: 502 },
    );
  }

  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw Object.assign(
      new Error('AI service returned an unexpected JSON structure.'),
      { status: 502 },
    );
  }

  return parsed;
}

module.exports = { askGeminiJson, MODEL };

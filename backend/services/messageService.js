'use strict';

/**
 * messageService — Scam / fraud detection for text messages.
 *
 * Response shape (matches frontend result object):
 * {
 *   verdict:    "safe" | "suspicious" | "fraud",
 *   confidence: 0-100,
 *   reasons:    string[],
 *   advice:     string
 * }
 */

const { askGeminiJson } = require('./geminiService');

const SCHEMA_DESCRIPTION = `
Return ONLY a JSON object with exactly these keys (no extra keys, no markdown):
{
  "verdict":    "safe" | "suspicious" | "fraud",
  "confidence": integer between 0 and 100,
  "reasons":    array of 2-4 short strings, each one human-readable reason for the verdict,
  "advice":     single string of calm, plain-English advice for the user
}
`.trim();

async function analyzeMessage(text) {
  if (!text || typeof text !== 'string') {
    throw Object.assign(new Error('Message text is required.'), { status: 400 });
  }
  const trimmed = text.trim();
  if (trimmed.length === 0) {
    throw Object.assign(new Error('Message text must not be empty.'), { status: 400 });
  }
  if (trimmed.length > 5000) {
    throw Object.assign(new Error('Message is too long (max 5000 characters).'), { status: 400 });
  }

  const prompt = `
You are a scam and fraud detection expert. Analyze the following message for signs of fraud, phishing, or scam tactics.

${SCHEMA_DESCRIPTION}

Verdict guide:
- "safe"       — No suspicious patterns; ordinary, benign message.
- "suspicious" — Some warning signs (urgency, vague prize, suspicious link, odd phrasing) but not conclusive.
- "fraud"      — Strong indicators: asks for OTP/PIN/password, impersonates a bank or authority, demands upfront fees, uses lookalike URLs, creates extreme urgency to prevent thinking.

Message to analyze:
"""
${trimmed}
"""
`.trim();

  const result = await askGeminiJson(prompt);
  return validateMessageResult(result);
}

function validateMessageResult(result) {
  const validVerdicts = ['safe', 'suspicious', 'fraud'];
  if (!validVerdicts.includes(result.verdict)) {
    result.verdict = 'suspicious'; // safe fallback
  }
  result.confidence = clamp(Number(result.confidence) || 70, 0, 100);
  result.reasons = Array.isArray(result.reasons)
    ? result.reasons.filter((r) => typeof r === 'string').slice(0, 4)
    : ['Analysis complete.'];
  result.advice =
    typeof result.advice === 'string' && result.advice.length > 0
      ? result.advice
      : 'Stay cautious and do not share personal information.';
  return result;
}

function clamp(value, min, max) {
  return Math.min(Math.max(value, min), max);
}

module.exports = { analyzeMessage };

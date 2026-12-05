'use strict';

/**
 * linkService — Phishing / malicious URL analysis.
 *
 * We perform local structural checks first, then send findings to Gemini
 * for a final AI-powered risk assessment.
 *
 * We NEVER fetch or visit the URL.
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

// ── Structural heuristics ─────────────────────────────────────────────────────

const SHORTENERS = new Set([
  'bit.ly', 'tinyurl.com', 't.co', 'rb.gy', 'is.gd',
  'ow.ly', 'cutt.ly', 'goo.gl', 'short.io', 'tiny.cc',
  'clck.ru', 'bl.ink', 'rebrand.ly',
]);

const RISKY_TLDS = new Set([
  '.xyz', '.top', '.tk', '.ml', '.click', '.gq', '.cf',
  '.work', '.pw', '.biz', '.info', '.live', '.online',
]);

const TRUSTED_DOMAINS = [
  'google.com', 'youtube.com', 'facebook.com', 'wikipedia.org',
  'amazon.com', 'apple.com', 'microsoft.com', 'github.com',
  'gov.in', 'nic.in', 'rbi.org.in', 'npci.org.in',
  'twitter.com', 'x.com', 'linkedin.com', 'reddit.com',
];

const BRAND_KEYWORDS =
  /bank|hdfc|sbi|icici|paypal|paypa1|arnazon|amazon|google|g00gle|apple|verify|secure-login|update-account|paytm|phonepe|bhim|upi/i;

function structuralAnalysis(rawUrl) {
  const flags = [];

  // Normalize
  let cleaned = rawUrl.trim();
  if (!/^https?:\/\//i.test(cleaned)) cleaned = 'http://' + cleaned;

  let parsed;
  try {
    parsed = new URL(cleaned);
  } catch {
    throw Object.assign(
      new Error("That doesn't look like a valid website link. Please paste the full URL."),
      { status: 400 },
    );
  }

  const host = parsed.hostname.toLowerCase();
  const parts = host.split('.');
  const tld = parts.length > 1 ? '.' + parts[parts.length - 1] : '';
  const isHttps = parsed.protocol === 'https:';
  const isIpHost = /^\d{1,3}(\.\d{1,3}){3}$/.test(host);
  const isShortener = SHORTENERS.has(host) || [...SHORTENERS].some((d) => host.endsWith('.' + d));
  const hasRiskyTld = RISKY_TLDS.has(tld);
  const isTrusted = TRUSTED_DOMAINS.some((d) => host === d || host.endsWith('.' + d));
  const looksLikeSpoof = !isTrusted && BRAND_KEYWORDS.test(host);
  const hasSubdomainSpoof = !isTrusted && host.split('.').length > 3;
  const hasOddPort = parsed.port && !['80', '443', ''].includes(parsed.port);

  if (!isHttps) flags.push('Not using HTTPS — connection is unencrypted');
  if (isIpHost) flags.push('URL uses a raw IP address instead of a domain name');
  if (looksLikeSpoof) flags.push('Domain mimics a known brand or financial institution');
  if (hasRiskyTld) flags.push(`Uses a high-risk TLD: ${tld}`);
  if (isShortener) flags.push('URL is a shortener that hides the real destination');
  if (hasSubdomainSpoof) flags.push('Excessive subdomains may be used to impersonate a trusted brand');
  if (hasOddPort) flags.push(`Unusual port ${parsed.port} in URL`);

  return {
    host,
    tld,
    isHttps,
    isIpHost,
    isShortener,
    hasRiskyTld,
    isTrusted,
    looksLikeSpoof,
    flags,
  };
}

// ── Gemini prompt ─────────────────────────────────────────────────────────────

const SCHEMA_DESCRIPTION = `
Return ONLY a JSON object with exactly these keys (no extra keys, no markdown):
{
  "verdict":    "safe" | "suspicious" | "fraud",
  "confidence": integer between 0 and 100,
  "reasons":    array of 2-4 short strings, each one human-readable reason,
  "advice":     single string of calm, plain-English advice for the user
}
`.trim();

async function analyzeLink(rawUrl) {
  if (!rawUrl || typeof rawUrl !== 'string') {
    throw Object.assign(new Error('URL is required.'), { status: 400 });
  }
  const trimmed = rawUrl.trim();
  if (trimmed.length === 0) {
    throw Object.assign(new Error('URL must not be empty.'), { status: 400 });
  }
  if (trimmed.length > 2048) {
    throw Object.assign(new Error('URL is too long (max 2048 characters).'), { status: 400 });
  }

  // Run structural checks first
  const structural = structuralAnalysis(trimmed);

  const prompt = `
You are a cybersecurity expert specialising in phishing and malicious URL detection.
You have been given a URL to analyze. Do NOT visit or fetch the URL — analyze only its structure and the heuristic findings below.

URL: ${trimmed}

Heuristic findings from automated analysis:
- Host: ${structural.host}
- TLD: ${structural.tld}
- Uses HTTPS: ${structural.isHttps}
- Is raw IP address: ${structural.isIpHost}
- Is URL shortener: ${structural.isShortener}
- Uses risky TLD: ${structural.hasRiskyTld}
- Domain is in trusted list: ${structural.isTrusted}
- Domain looks like brand spoof: ${structural.looksLikeSpoof}
- Automatic flags raised: ${structural.flags.length > 0 ? structural.flags.join('; ') : 'none'}

${SCHEMA_DESCRIPTION}

Verdict guide:
- "safe"       — Looks like a genuine, well-known, or low-risk URL.
- "suspicious" — Some warning signs (shortener, odd TLD, minor spoof signals).
- "fraud"      — Strong phishing indicators: brand impersonation, raw IP, HTTP only, risky TLD combined with spoof keywords.
`.trim();

  const result = await askGeminiJson(prompt);
  return validateLinkResult(result);
}

function validateLinkResult(result) {
  const validVerdicts = ['safe', 'suspicious', 'fraud'];
  if (!validVerdicts.includes(result.verdict)) {
    result.verdict = 'suspicious';
  }
  result.confidence = Math.min(Math.max(Number(result.confidence) || 70, 0), 100);
  result.reasons = Array.isArray(result.reasons)
    ? result.reasons.filter((r) => typeof r === 'string').slice(0, 4)
    : ['Analysis complete.'];
  result.advice =
    typeof result.advice === 'string' && result.advice.length > 0
      ? result.advice
      : 'Do not enter passwords or personal information on this site.';
  return result;
}

module.exports = { analyzeLink };

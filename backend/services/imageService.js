'use strict';

/**
 * imageService — Deepfake / AI-generated / composited image detection.
 *
 * Combines:
 *  1. Non-AI forensic signals via `sharp` (dimensions, embedded text/XMP/EXIF buffers)
 *     and `exifr` (camera Make/Model, LensModel, DateTimeOriginal, Software, AI/C2PA markers).
 *  2. Gemini multimodal forensic analysis at temperature 0 with strict JSON output,
 *     prioritising physical plausibility before visual artifacts.
 *  3. A deterministic scoring & policy function that caps "real" confidence at 70,
 *     forces "likely_fake" when an implausible scene lacks EXIF, and keeps reasons honest.
 *
 * Response shape (preserved for frontend compatibility):
 * {
 *   verdict:    "real" | "likely_fake" | "uncertain",
 *   confidence: 0-100,
 *   reasons:    string[]
 * }
 */

const sharp = require('sharp');
const exifr = require('exifr');
const { askGeminiJson } = require('./geminiService');

// Common exact output dimensions of popular AI image generators
const AI_GENERATOR_DIMENSIONS = new Set([
  '512x512',
  '768x768',
  '1024x1024',
  '1024x1792',
  '1792x1024',
  '1024x1536',
  '1536x1024',
  '1152x896',
  '896x1152',
  '1216x832',
  '832x1216',
  '1344x768',
  '768x1344',
  '1408x768',
  '768x1408',
  '1408x792',
  '792x1408',
]);

const AI_MARKER_PATTERN =
  /\b(midjourney|dall[-_ ]?e|stable\s*diffusion|comfyui|automatic1111|invokeai|novelai|adobe\s*firefly|imagen|ideogram|flux\.?1|leonardo\.ai|ai[-_ ]generated|trainedalgorithmicmedia|digitalSourceType)\b/i;

const C2PA_PATTERN = /\b(c2pa|jumbf|content\s*credentials)\b/i;

const SCHEMA_DESCRIPTION = `
Return ONLY a JSON object with exactly these keys (no extra keys, no markdown):
{
  "plausible":  boolean (true ONLY if the scene is physically and behaviorally plausible in real life; false if implausible, surreal, or composited),
  "verdict":    "real" | "likely_fake" | "uncertain",
  "confidence": integer between 0 and 100,
  "reasons":    array of 2-4 short, honest plain-English strings explaining what was observed
}
`.trim();

/**
 * Extract non-AI metadata signals using sharp and exifr.
 * Never throws on malformed/missing metadata; degrades gracefully.
 */
async function extractMetadataSignals(fileBuffer) {
  const signals = {
    width: null,
    height: null,
    suspiciousDimensions: false,
    hasExif: false,
    hasCameraInfo: false,
    cameraLabel: null,
    hasTimestamp: false,
    hasC2pa: false,
    aiMarkerMatch: null,
  };

  let sharpMeta = null;
  try {
    sharpMeta = await sharp(fileBuffer).metadata();
    signals.width = sharpMeta.width || null;
    signals.height = sharpMeta.height || null;
    if (signals.width && signals.height) {
      signals.suspiciousDimensions = AI_GENERATOR_DIMENSIONS.has(
        `${signals.width}x${signals.height}`,
      );
    }
  } catch {
    // Ignore sharp metadata failure; continue with exifr
  }

  let exifData = null;
  try {
    exifData = await exifr.parse(fileBuffer, {
      tiff: true,
      exif: true,
      gps: true,
      xmp: true,
      iptc: true,
      icc: false,
    });
  } catch {
    exifData = null;
  }

  if (exifData && typeof exifData === 'object' && Object.keys(exifData).length > 0) {
    signals.hasExif = true;
    const make = typeof exifData.Make === 'string' ? exifData.Make.trim() : '';
    const model = typeof exifData.Model === 'string' ? exifData.Model.trim() : '';
    const lens = typeof exifData.LensModel === 'string' ? exifData.LensModel.trim() : '';
    const dt = exifData.DateTimeOriginal || exifData.CreateDate || exifData.ModifyDate;

    if (make || model || lens) {
      signals.hasCameraInfo = true;
      signals.cameraLabel = [make, model].filter(Boolean).join(' ') || lens;
    }
    if (dt) {
      signals.hasTimestamp = true;
    }
  }

  // Inspect serialized EXIF/XMP + raw sharp metadata chunks (e.g. PNG tEXt/iTXt, XMP, JUMBF)
  const textChunks = [];
  if (exifData) {
    try {
      textChunks.push(JSON.stringify(exifData));
    } catch {
      // ignore
    }
  }
  if (sharpMeta?.xmp) {
    textChunks.push(Buffer.from(sharpMeta.xmp).toString('utf8'));
  }
  if (sharpMeta?.exif) {
    textChunks.push(Buffer.from(sharpMeta.exif).toString('latin1'));
  }
  // Check first 64 KB of image header/chunks for C2PA / PNG tEXt AI markers
  textChunks.push(fileBuffer.subarray(0, 65536).toString('latin1'));

  const combinedText = textChunks.join('\n');
  const aiMatch = combinedText.match(AI_MARKER_PATTERN);
  if (aiMatch) {
    signals.aiMarkerMatch = aiMatch[0];
  }
  if (C2PA_PATTERN.test(combinedText)) {
    signals.hasC2pa = true;
  }

  return signals;
}

/**
 * Combine model assessment and non-AI forensic metadata signals into the final verdict.
 */
function combineSignals(modelResult, meta) {
  const validVerdicts = ['real', 'likely_fake', 'uncertain'];
  const rawVerdict = validVerdicts.includes(modelResult.verdict)
    ? modelResult.verdict
    : 'uncertain';

  const plausible = typeof modelResult.plausible === 'boolean' ? modelResult.plausible : true;
  let confidence = clamp(Math.round(Number(modelResult.confidence) || 60), 0, 100);

  let reasons = Array.isArray(modelResult.reasons)
    ? modelResult.reasons
        .filter((r) => typeof r === 'string' && r.trim().length > 0)
        .map((r) => sanitizeReason(r.trim()))
    : [];

  let verdict = rawVerdict;

  // 1. Hard metadata override: explicit AI generator marker found
  if (meta.aiMarkerMatch) {
    verdict = 'likely_fake';
    confidence = Math.max(confidence, 88);
    reasons.unshift(`Embedded metadata references an AI generation tool (${meta.aiMarkerMatch}).`);
  }

  // 2. Implausible scene rules
  if (!plausible) {
    if (!meta.hasExif || !meta.hasCameraInfo) {
      // Required rule: implausible + missing EXIF => force likely_fake even if model said "real"
      verdict = 'likely_fake';
      confidence = Math.max(confidence, 82);
    } else if (verdict === 'real') {
      // Never return "real" for an implausible or composited scene
      verdict = 'uncertain';
      confidence = Math.min(confidence, 65);
    }
  }

  // 3. Suspicious AI-standard dimensions + missing EXIF nudges "real" down to "uncertain"
  if (verdict === 'real' && meta.suspiciousDimensions && !meta.hasCameraInfo) {
    verdict = 'uncertain';
    confidence = Math.min(confidence, 60);
    reasons.push(
      `Dimensions (${meta.width}x${meta.height}) match common AI generator output and camera EXIF is missing.`,
    );
  }

  // 4. Honest metadata context
  if (meta.hasC2pa) {
    reasons.push('Content Credentials (C2PA) metadata was detected in the file.');
  }

  if (meta.hasCameraInfo) {
    reasons.push(`Camera EXIF metadata is present (${meta.cameraLabel}).`);
    if (verdict === 'real') {
      // Moderate confidence with camera EXIF, capped at 70
      confidence = clamp(Math.max(confidence, 58), 0, 70);
    }
  } else if (!meta.hasExif) {
    reasons.push('No camera EXIF metadata found (common in both AI images and re-saved social media photos).');
    if (verdict === 'real') {
      // Weak signal toward uncertainty when EXIF is absent
      confidence = Math.min(confidence, 58);
    }
  }

  // 5. Strict cap: never output > 70 for "real", and ensure honest safe wording
  if (verdict === 'real') {
    confidence = Math.min(confidence, 70);
    if (reasons.length === 0 || !reasons.some((r) => /no obvious signs/i.test(r))) {
      reasons.unshift('No obvious signs of manipulation or AI generation were found.');
    }
  } else if (reasons.length === 0) {
    reasons.push('Visual or metadata signals suggest the image may be AI-generated or edited.');
  }

  // Deduplicate and keep 2-4 concise reasons
  const uniqueReasons = Array.from(new Set(reasons)).slice(0, 4);

  return {
    verdict,
    confidence: clamp(confidence, 0, 100),
    reasons: uniqueReasons,
  };
}

/**
 * Strip overconfident claims about camera authenticity from model-provided reasons.
 */
function sanitizeReason(reason) {
  if (/genuine picture taken by a real camera|proves? (it is|this is) real|100% real/i.test(reason)) {
    return 'No obvious signs of manipulation were observed in the visual details.';
  }
  return reason;
}

function clamp(value, min, max) {
  return Math.min(Math.max(value, min), max);
}

async function analyzeImage(fileBuffer, mimeType) {
  if (!fileBuffer || fileBuffer.length === 0) {
    throw Object.assign(new Error('No image data received.'), { status: 400 });
  }

  const meta = await extractMetadataSignals(fileBuffer);
  const base64 = fileBuffer.toString('base64');

  const prompt = `
You are a sceptical digital forensics analyst evaluating whether an image is a real unedited photograph, AI-generated/composited, or uncertain.
IMPORTANT: You CANNOT prove an image is real—you can only report whether you found signs of manipulation, AI generation, or physical implausibility.

Follow this exact evaluation order:
1. PHYSICAL & BEHAVIORAL PLAUSIBILITY FIRST:
   - Is the scene physically, biologically, and behaviorally plausible in real life?
   - Watch carefully for wild or dangerous animals behaving tamely with strangers/children (e.g., a child hugging a wild lion), impossible poses or anatomy/proportions, surreal lighting, or unnatural composition.
   - If the scene is implausible, staged in an impossible way, or appears composited, you MUST set "plausible": false and "verdict" MUST be "uncertain" or "likely_fake" — NEVER "real".
2. FORENSIC VISUAL ARTIFACT CHECK:
   - Hands and fingers (count, joint angles, merging)
   - Hair and fur edges (blending, floating strands, cut-out halos around subjects)
   - Eye reflections and pupils (mismatched catchlights, asymmetry)
   - Background text, signs, or fine details (garbled glyphs, warped geometry)
   - Shadow direction and lighting consistency across subjects
   - Over-smooth or waxy skin/fur, repeating background patterns, or unnatural bokeh
3. VERDICT & HONESTY:
   - "likely_fake": clear AI artifacts, implausible scene, or compositing clues.
   - "uncertain": ambiguous, heavily compressed/filtered, or mildly suspicious.
   - "real": plausible scene AND no obvious signs of manipulation found (state "No obvious signs of manipulation found" rather than claiming proof of a real camera).

Technical metadata observed by server:
- Dimensions: ${meta.width && meta.height ? `${meta.width}x${meta.height}` : 'unknown'}${meta.suspiciousDimensions ? ' (matches common AI generator resolution)' : ''}
- Camera EXIF present: ${meta.hasExif ? (meta.hasCameraInfo ? `yes (${meta.cameraLabel})` : 'partial (no camera make/model)') : 'none'}

${SCHEMA_DESCRIPTION}
`.trim();

  const imagePart = {
    inlineData: {
      mimeType,
      data: base64,
    },
  };

  const modelResult = await askGeminiJson(prompt, [imagePart], { temperature: 0 });
  return combineSignals(modelResult, meta);
}

module.exports = {
  analyzeImage,
  extractMetadataSignals,
  combineSignals,
};

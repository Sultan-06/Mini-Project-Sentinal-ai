'use strict';

/**
 * Sentinel AI Backend — Integration & Unit Test Script
 *
 * Runs:
 *  1. Unit tests for imageService.combineSignals() and extractMetadataSignals()
 *  2. Live HTTP tests against server.js:
 *     - GET  /api/health
 *     - POST /api/message/check (valid + validation error without Content-Type)
 *     - POST /api/link/check    (valid + invalid URL)
 *     - POST /api/image/check   (implausible child-and-lion image -> uncertain|likely_fake)
 *     - POST /api/image/check   (normal photo with EXIF -> real, confidence <= 70)
 *     - GET  /api/nonexistent   (404 JSON)
 */

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { spawn } = require('node:child_process');
const sharp = require('sharp');
const { combineSignals, extractMetadataSignals } = require('./services/imageService');

const TEST_PORT = Number(process.env.TEST_PORT || 5055);
const BASE_URL = `http://127.0.0.1:${TEST_PORT}`;

async function waitForHealth(timeoutMs = 10000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(`${BASE_URL}/api/health`);
      if (res.ok) return await res.json();
    } catch {
      // Server not ready yet
    }
    await new Promise((r) => setTimeout(r, 250));
  }
  throw new Error(`Server did not become healthy within ${timeoutMs}ms`);
}

async function createNormalCameraPhotoBuffer() {
  // Natural-looking gradient sky/horizon JPEG (non-AI dimensions 1280x960) with Canon EXIF
  const width = 1280;
  const height = 960;
  const raw = Buffer.alloc(width * height * 3);
  for (let y = 0; y < height; y++) {
    for (let x = 0; x < width; x++) {
      const idx = (y * width + x) * 3;
      if (y < height * 0.55) {
        // Sky gradient
        const t = y / (height * 0.55);
        raw[idx] = Math.round(120 + t * 80);
        raw[idx + 1] = Math.round(170 + t * 50);
        raw[idx + 2] = Math.round(230 - t * 20);
      } else {
        // Ground/grass gradient with subtle natural noise
        const noise = ((x * 37 + y * 17) % 15) - 7;
        raw[idx] = Math.max(0, Math.min(255, 65 + noise));
        raw[idx + 1] = Math.max(0, Math.min(255, 115 + noise));
        raw[idx + 2] = Math.max(0, Math.min(255, 55 + noise));
      }
    }
  }

  return sharp(raw, { raw: { width, height, channels: 3 } })
    .jpeg({ quality: 88 })
    .withExif({
      IFD0: {
        Make: 'Canon',
        Model: 'Canon EOS R5',
      },
      IFD2: {
        DateTimeOriginal: '2025:06:15 10:30:00',
        LensModel: 'RF 24-70mm F2.8L IS USM',
      },
    })
    .toBuffer();
}

async function runUnitTests() {
  console.log('--- Unit Tests: imageService ---');

  // 1. Implausible + missing EXIF + model says "real" -> MUST force "likely_fake"
  const forcedFake = combineSignals(
    { plausible: false, verdict: 'real', confidence: 91, reasons: ['Looks smooth.'] },
    { hasExif: false, hasCameraInfo: false, suspiciousDimensions: false, aiMarkerMatch: null, hasC2pa: false },
  );
  assert.equal(forcedFake.verdict, 'likely_fake', 'Implausible + missing EXIF must force likely_fake');
  assert.ok(forcedFake.confidence >= 80);
  console.log('PASS: implausible + missing EXIF -> likely_fake', forcedFake);

  // 2. Plausible + camera EXIF + model says "real" at 95% -> capped at 70, honest wording
  const realCapped = combineSignals(
    { plausible: true, verdict: 'real', confidence: 95, reasons: ['Genuine picture taken by a real camera.'] },
    { hasExif: true, hasCameraInfo: true, cameraLabel: 'Canon Canon EOS R5', suspiciousDimensions: false, aiMarkerMatch: null, hasC2pa: false },
  );
  assert.equal(realCapped.verdict, 'real');
  assert.ok(realCapped.confidence <= 70, `Expected confidence <= 70, got ${realCapped.confidence}`);
  assert.ok(!realCapped.reasons.some((r) => /genuine picture taken by a real camera/i.test(r)));
  console.log('PASS: plausible + EXIF -> real (capped <= 70)', realCapped);

  // 3. EXIF extraction on generated camera JPEG
  const camBuf = await createNormalCameraPhotoBuffer();
  const meta = await extractMetadataSignals(camBuf);
  assert.equal(meta.hasExif, true);
  assert.equal(meta.hasCameraInfo, true);
  assert.equal(meta.suspiciousDimensions, false);
  console.log('PASS: extractMetadataSignals detected Canon EXIF:', meta.cameraLabel);
}

async function runIntegrationTests() {
  console.log('\n--- Integration Tests: HTTP Endpoints ---');

  const serverProc = spawn(process.execPath, ['server.js'], {
    cwd: __dirname,
    env: { ...process.env, PORT: String(TEST_PORT) },
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  serverProc.stderr.on('data', (d) => process.stderr.write(`[server stderr] ${d}`));

  try {
    const health = await waitForHealth();
    assert.equal(health.status, 'ok');
    console.log('PASS: GET /api/health ->', health);

    // Text scam check
    const msgRes = await fetch(`${BASE_URL}/api/message/check`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        message: 'URGENT: Your bank account will be blocked in 2 hours. Share OTP at http://bank-kyc-update.xyz',
      }),
    });
    const msgJson = await msgRes.json();
    assert.equal(msgRes.status, 200);
    assert.ok(['safe', 'suspicious', 'fraud'].includes(msgJson.verdict));
    assert.equal(typeof msgJson.confidence, 'number');
    assert.ok(Array.isArray(msgJson.reasons));
    assert.equal(typeof msgJson.advice, 'string');
    console.log('PASS: POST /api/message/check ->', msgJson);

    // Missing Content-Type / empty body should return 400 (not 500)
    const badMsgRes = await fetch(`${BASE_URL}/api/message/check`, { method: 'POST' });
    assert.equal(badMsgRes.status, 400);
    console.log('PASS: POST /api/message/check (no body) -> 400');

    // Phishing link check
    const linkRes = await fetch(`${BASE_URL}/api/link/check`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: 'http://secure-hdfc-bank-verify.xyz/login' }),
    });
    const linkJson = await linkRes.json();
    assert.equal(linkRes.status, 200);
    assert.ok(['safe', 'suspicious', 'fraud'].includes(linkJson.verdict));
    assert.equal(typeof linkJson.confidence, 'number');
    assert.ok(Array.isArray(linkJson.reasons));
    assert.equal(typeof linkJson.advice, 'string');
    console.log('PASS: POST /api/link/check ->', linkJson);

    // Image check 1: Lion-and-child implausible image
    const lionPath = path.join(__dirname, 'test-fixtures', 'child-lion.jpg');
    if (fs.existsSync(lionPath)) {
      const lionBuf = fs.readFileSync(lionPath);
      const form = new FormData();
      form.append('image', new Blob([lionBuf], { type: 'image/jpeg' }), 'child-lion.jpg');
      const lionRes = await fetch(`${BASE_URL}/api/image/check`, { method: 'POST', body: form });
      const lionJson = await lionRes.json();
      assert.equal(lionRes.status, 200);
      assert.ok(
        ['uncertain', 'likely_fake'].includes(lionJson.verdict),
        `Expected uncertain or likely_fake for lion-and-child image, got ${lionJson.verdict}`,
      );
      console.log('PASS: POST /api/image/check (child-lion.jpg) ->', lionJson);
    } else {
      console.log('SKIP: test-fixtures/child-lion.jpg not found');
    }

    // Image check 2: Normal camera photo with EXIF
    const realCamPath = path.join(__dirname, 'test-fixtures', 'real-camera.jpg');
    const camBuf = fs.existsSync(realCamPath)
      ? fs.readFileSync(realCamPath)
      : await createNormalCameraPhotoBuffer();
    const camForm = new FormData();
    camForm.append('image', new Blob([camBuf], { type: 'image/jpeg' }), 'real-camera.jpg');
    const camRes = await fetch(`${BASE_URL}/api/image/check`, { method: 'POST', body: camForm });
    const camJson = await camRes.json();
    assert.equal(camRes.status, 200);
    assert.equal(camJson.verdict, 'real', `Expected real for normal camera photo with EXIF, got ${camJson.verdict}`);
    assert.ok(camJson.confidence <= 70, `Expected confidence <= 70, got ${camJson.confidence}`);
    console.log('PASS: POST /api/image/check (normal camera photo + EXIF) ->', camJson);

    // 404 check
    const notFoundRes = await fetch(`${BASE_URL}/api/nonexistent`);
    assert.equal(notFoundRes.status, 404);
    console.log('PASS: GET /api/nonexistent -> 404');
  } finally {
    serverProc.kill();
  }
}

(async () => {
  await runUnitTests();
  await runIntegrationTests();
  console.log('\nALL TESTS PASSED');
})().catch((err) => {
  console.error('\nTEST FAILED:', err);
  process.exit(1);
});

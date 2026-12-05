# Sentinel AI — Backend

> Node.js + Express API powering the **ClearCheck** / Sentinel AI frontend.  
> Uses Google Gemini (via `@google/genai`) for AI-driven scam and deepfake detection.

---

## Project Structure

```
backend/
├── server.js                  # Express entry point
├── .env.example               # Copy to .env and fill in keys
├── .env                       # (gitignored) your real secrets
├── package.json
├── routes/
│   ├── message.js             # POST /api/message/check
│   ├── link.js                # POST /api/link/check
│   └── image.js               # POST /api/image/check
├── controllers/
│   ├── messageController.js
│   ├── linkController.js
│   └── imageController.js
├── services/
│   ├── geminiService.js       # @google/genai wrapper (JSON mode)
│   ├── messageService.js      # Scam text analysis
│   ├── linkService.js         # Phishing URL analysis (no fetching)
│   └── imageService.js        # Deepfake / AI-image detection
├── middleware/
│   ├── upload.js              # multer (memory storage, 10 MB, jpeg/png/webp)
│   └── errorHandler.js        # Centralised 404 + error middleware
├── test.js                    # Unit + HTTP integration tests (npm test)
└── test-fixtures/             # Sample images for automated tests
```

---

## Setup

### 1. Prerequisites
- Node.js ≥ 18
- A valid Google Gemini API key

### 2. Install dependencies

```bash
cd backend
npm install
```

### 3. Configure environment

```bash
cp .env.example .env
# Edit .env and set GEMINI_API_KEY to your real key
```

| Variable          | Default              | Description                              |
|-------------------|----------------------|------------------------------------------|
| `GEMINI_API_KEY`  | *(required)*         | Your Google Gemini API key               |
| `GEMINI_MODEL`    | `gemini-3-flash-preview` | Gemini model name                        |
| `PORT`            | `5000`               | HTTP port                                |
| `FRONTEND_ORIGIN` | `http://localhost:5173` | CORS-allowed frontend origin          |

### 4. Run

```bash
# Production
npm start

# Development (auto-restart on file changes)
npm run dev
```

The server starts at **http://localhost:5000**.

### 5. Test

```bash
npm test
```

---

## API Reference

### Health check

```
GET /api/health
```

```json
{ "status": "ok", "model": "gemini-3-flash-preview", "timestamp": "..." }
```

---

### 1. Text Scam Detection

```
POST /api/message/check
Content-Type: application/json
```

**Request body**
```json
{ "message": "URGENT: Your bank account will be blocked..." }
```

**Response**
```json
{
  "verdict":    "fraud",
  "confidence": 95,
  "reasons":    [
    "Uses extreme urgency to prevent rational thinking.",
    "Asks for OTP — legitimate banks never request this.",
    "Contains a suspicious non-bank domain link."
  ],
  "advice": "Do not reply or click any links. Call your bank on the number printed on your card."
}
```

| Field        | Type            | Values                        |
|--------------|-----------------|-------------------------------|
| `verdict`    | string          | `safe` \| `suspicious` \| `fraud` |
| `confidence` | integer 0–100   |                               |
| `reasons`    | string[]        | 2–4 items                     |
| `advice`     | string          |                               |

---

### 2. Phishing Link Analysis

```
POST /api/link/check
Content-Type: application/json
```

> ⚠️ The backend **never fetches or visits** the URL — only structural analysis is performed.

**Request body**
```json
{ "url": "http://secure-hdfc-bank-verify.xyz/login?confirm=account" }
```

**Response** — same shape as message check (`verdict`, `confidence`, `reasons`, `advice`).

---

### 3. Image Authenticity (Deepfake Detection)

```
POST /api/image/check
Content-Type: multipart/form-data
```

**Form field**: `image` — JPEG, PNG, or WEBP, max **10 MB**.

**Response**
```json
{
  "verdict":    "likely_fake",
  "confidence": 91,
  "reasons":    [
    "Skin texture is unusually smooth, typical of GAN-generated faces.",
    "Lighting has no consistent directional source.",
    "Background shows repeating patterns common in diffusion models."
  ]
}
```

| Field        | Type          | Values                             |
|--------------|---------------|------------------------------------|
| `verdict`    | string        | `real` \| `likely_fake` \| `uncertain` |
| `confidence` | integer 0–100 |                                    |
| `reasons`    | string[]      | 2–4 items                          |

---

## Example curl Requests

```bash
# Health
curl http://localhost:5000/api/health

# Message check
curl -X POST http://localhost:5000/api/message/check \
  -H "Content-Type: application/json" \
  -d '{"message":"URGENT: Your bank account will be blocked in 2 hours. Share OTP immediately at http://bank-kyc-update.xyz"}'

# Link check
curl -X POST http://localhost:5000/api/link/check \
  -H "Content-Type: application/json" \
  -d '{"url":"http://secure-hdfc-bank-verify.xyz/login"}'

# Image check (replace photo.jpg with an actual file)
curl -X POST http://localhost:5000/api/image/check \
  -F "image=@/path/to/photo.jpg"
```

---

## Security Notes

- API key is read **only** from `process.env.GEMINI_API_KEY` via dotenv — never hardcoded, never sent to the frontend.
- `helmet` sets security headers.
- `express-rate-limit` caps at **100 requests per 15 minutes per IP**.
- `multer` uses **memory storage** — images are never written to disk.
- CORS is restricted to the configured frontend origin.

---

## Connecting to the Frontend

The current frontend (`/frontend`) runs all analysis **locally in the browser** (pure JS heuristics) and makes **no backend API calls**. To wire it up:

1. Add `VITE_API_BASE=http://localhost:5000` to `frontend/.env.local`.
2. In `clearCheckLogic.js` (or new `api.js` file), replace the heuristic functions with `fetch` calls to the endpoints above, matching the response shapes the frontend already renders.
3. No frontend file restructuring is needed — the response fields (`verdict`, `confidence`, `reasons`, `advice`) align with the existing result object used in `App.jsx`.

> See **Frontend Mismatch Notes** in the main README for the full mapping.

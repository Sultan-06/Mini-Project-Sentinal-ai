const API_BASE = (import.meta.env.VITE_API_BASE || '').replace(/\/$/, '');
const REQUEST_TIMEOUT_MS = 60_000;

export class ApiError extends Error {
  constructor(message, status = 0) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
  }
}

function formatHttpError(status, serverMessage) {
  if (status === 400) {
    return serverMessage || 'Please check your input and try again.';
  }
  if (status === 413) {
    return 'File is too large. Maximum allowed image size is 10 MB.';
  }
  if (status === 415) {
    return 'Unsupported file type. Please upload a PNG, JPG, or WEBP image.';
  }
  if (status === 429) {
    return 'Too many requests right now. Please wait a moment and try again.';
  }
  if (status >= 500) {
    return 'The analysis server is temporarily unavailable. Please try again.';
  }
  return serverMessage || 'Something went wrong while checking this request.';
}

async function request(path, options = {}, { onSlow } = {}) {
  if (!API_BASE) {
    throw new ApiError('Backend API URL (VITE_API_BASE) is not configured.');
  }

  const controller = new AbortController();
  const timeoutId = window.setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
  const slowId = typeof onSlow === 'function'
    ? window.setTimeout(() => onSlow(), 5000)
    : null;

  try {
    const response = await fetch(`${API_BASE}${path}`, {
      ...options,
      signal: controller.signal,
    });

    let payload = null;
    try {
      payload = await response.json();
    } catch {
      payload = null;
    }

    if (!response.ok) {
      const serverMsg = payload && typeof payload.error === 'string' ? payload.error : '';
      throw new ApiError(formatHttpError(response.status, serverMsg), response.status);
    }

    return payload;
  } catch (err) {
    if (err instanceof ApiError) {
      throw err;
    }
    if (err && err.name === 'AbortError') {
      throw new ApiError(
        'The request timed out after 60 seconds. The server may still be waking up — please try again.',
        408,
      );
    }
    throw new ApiError(
      'Could not reach the Sentinel AI server. Please check your connection or try again.',
      0,
    );
  } finally {
    window.clearTimeout(timeoutId);
    if (slowId !== null) window.clearTimeout(slowId);
  }
}

export function checkBackendHealth() {
  return request('/api/health', { method: 'GET' });
}

export function checkMessage(message, hooks) {
  return request(
    '/api/message/check',
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ message }),
    },
    hooks,
  );
}

export function checkLink(url, hooks) {
  return request(
    '/api/link/check',
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url }),
    },
    hooks,
  );
}

export function checkImage(file, hooks) {
  const formData = new FormData();
  formData.append('image', file);
  return request(
    '/api/image/check',
    {
      method: 'POST',
      body: formData,
    },
    hooks,
  );
}

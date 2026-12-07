// rateLimit.js — best-effort per-isolate limiter.
//
// Cloudflare runs many isolates, so this does not stop a distributed flood.
// It does stop one isolate from spending its whole CPU budget on 600k-iteration
// PBKDF2. A real deployment should also put a WAF or rate-limiting rule on
// POST /mcp. There is no rate-limit binding in this project; KV would be
// eventually consistent and slower than the check is worth.

import { MCP_RATE_WINDOW_MS } from './constants.js';

const buckets = new Map();
let decryptInFlight = 0;

export function clientIp(request) {
  const cf = request.headers.get('CF-Connecting-IP');
  if (cf) return cf.trim().slice(0, 128);
  const xff = request.headers.get('X-Forwarded-For');
  if (xff) return xff.split(',')[0].trim().slice(0, 128);
  return 'unknown';
}

/**
 * @returns {{ ok: boolean, retryAfterSec: number }}
 */
export function takeToken(bucketKey, limit) {
  const now = Date.now();
  let b = buckets.get(bucketKey);
  if (!b || now >= b.reset) {
    b = { count: 0, reset: now + MCP_RATE_WINDOW_MS };
    buckets.set(bucketKey, b);
  }
  b.count += 1;
  if (buckets.size > 2000) {
    for (const [k, v] of buckets) {
      if (now >= v.reset) buckets.delete(k);
    }
  }
  const retryAfterSec = Math.max(1, Math.ceil((b.reset - now) / 1000));
  return { ok: b.count <= limit, retryAfterSec };
}

export function tryAcquireDecrypt(maxInFlight) {
  if (decryptInFlight >= maxInFlight) return false;
  decryptInFlight += 1;
  return true;
}

export function releaseDecrypt() {
  decryptInFlight = Math.max(0, decryptInFlight - 1);
}

// constants.js — MCP limits. One number is the security boundary for
// server-side decryption: the Worker will not hold more than this much
// ciphertext (and therefore plaintext) in memory.
//
// 5 MiB covers the things people actually paste into an agent (notes,
// credentials, small documents) while refusing to turn an unauthenticated
// endpoint into a multi-hundred-megabyte decrypt proxy. RSv2 objects are
// larger than 500 MB by frontend policy, so they always take the local path.
// PBKDF2 cost does not grow with file size; the cap bounds memory and how
// much plaintext a compromised or logged request could expose.
//
// MCP_DECRYPT_MAX_BYTES may lower this ceiling. It cannot raise it.

/** Hard ceiling on ciphertext bytes download-decrypted-blob will process. */
export const MCP_DECRYPT_MAX_CIPHERTEXT_BYTES = 5 * 1024 * 1024;

export const PBKDF2_ITERATIONS = 600_000;

/** Matches the GET presign TTL in routes/presignGet.js (15 minutes). */
export const PRESIGN_GET_EXPIRES_IN = 900;

export const MCP_MAX_BODY_BYTES = 32 * 1024;
export const MCP_MAX_PASSWORD_CHARS = 1024;
export const MCP_MAX_TEMPKEY_CHARS = 256;

export const MCP_RATE_WINDOW_MS = 60_000;
export const MCP_DECRYPT_RATE_PER_MIN = 8;
export const MCP_ENCRYPTED_RATE_PER_MIN = 60;
export const MCP_UPLOAD_RATE_PER_MIN = 20;
export const MCP_GENERAL_RATE_PER_MIN = 120;

/** Per-isolate cap on concurrent PBKDF2 operations. Not a global limit. */
export const MCP_DECRYPT_INFLIGHT = 4;

export const MCP_PROTOCOL_VERSIONS = [
  '2025-03-26',
  '2025-06-18',
  '2025-11-25',
  '2026-07-28',
];

/** Newest protocol version this server implements. */
export const MCP_LATEST_PROTOCOL = '2026-07-28';

/** Versions that require the mirrored Mcp-Method / Mcp-Name headers. */
export const MCP_MODERN_PROTOCOL = '2026-07-28';

const REGIONS = new Set(['us', 'eu', 'apac']);

export function isKnownRegion(region) {
  return REGIONS.has(region);
}

/**
 * Effective decrypt cap for this request. The code constant is a hard
 * ceiling; MCP_DECRYPT_MAX_BYTES may only lower it.
 */
export function decryptCap(env) {
  const hard = MCP_DECRYPT_MAX_CIPHERTEXT_BYTES;
  const raw = env && env.MCP_DECRYPT_MAX_BYTES;
  if (raw == null || raw === '') return hard;
  const n = Number(raw);
  if (!Number.isFinite(n) || n < 1) return hard;
  return Math.min(hard, Math.floor(n));
}

/**
 * Server-side decrypt is off unless the operator opted in.
 * Accepted opt-in values: on, yes, true, 1. Anything else, including
 * unset, is off. deploy.sh writes "on" or "off" from ENABLE_SERVER_DECRYPT.
 */
export function serverDecryptAllowed(env) {
  const raw = env && env.MCP_ALLOW_SERVER_DECRYPT;
  if (raw == null || String(raw).trim() === '') return false;
  const s = String(raw).trim().toLowerCase();
  return s === 'on' || s === 'yes' || s === 'true' || s === '1';
}

/** create-upload-url is on unless MCP_ALLOW_UPLOAD is off, no, false, or 0. */
export function mcpUploadAllowed(env) {
  const raw = env && env.MCP_ALLOW_UPLOAD;
  if (raw == null || String(raw).trim() === '') return true;
  const s = String(raw).trim().toLowerCase();
  return !(s === 'off' || s === 'no' || s === 'false' || s === '0');
}

export function intEnv(env, name, fallback, min, max) {
  const raw = env && env[name];
  if (raw == null || raw === '') return fallback;
  const n = Number(raw);
  if (!Number.isFinite(n)) return fallback;
  return Math.min(max, Math.max(min, Math.floor(n)));
}

// crypto.js — server-side RSv1 / RSv2 decrypt for the MCP fallback tool.
//
// This is a direct port of frontend/assets/crypto.js (decrypt path only).
// Layout and KDF parameters must stay in lockstep with that file:
//
//   passphrase = trim(password) + trim(tempKey)   // UTF-8, no separator
//   key        = PBKDF2-HMAC-SHA256(passphrase, 16-byte salt, 600000) -> 256 bits
//   cipher     = AES-GCM, 12-byte nonce, 16-byte tag appended to ciphertext
//
// RSv1: magic(8) || salt(16) || iv(12) || ciphertext||tag
// RSv2: magic(8) || chunkSize u32le || totalSize u64le || salt(16) || baseIV(12)
//       then records of u32le ctLen || ciphertext||tag
//       chunk IV = baseIV with the last 4 bytes XOR the little-endian index
//
// Nothing in this file logs its inputs. Callers must not either.

import { PBKDF2_ITERATIONS } from './constants.js';
import { readUint32LE, readUint64LE } from './bytes.js';

const MAGIC_V1 = [0x52, 0x53, 0x76, 0x31, 0, 0, 0, 0]; // "RSv1\0\0\0\0"
const MAGIC_V2 = [0x52, 0x53, 0x76, 0x32, 0, 0, 0, 0]; // "RSv2\0\0\0\0"
const SALT_LEN = 16;
const IV_LEN = 12;
const V1_HEADER = 8 + SALT_LEN + IV_LEN; // 36
const V2_HEADER = 48;
const TAG_LEN = 16;

const enc = new TextEncoder();

function magicIs(bytes, magic) {
  if (bytes.length < magic.length) return false;
  for (let i = 0; i < magic.length; i++) {
    if (bytes[i] !== magic[i]) return false;
  }
  return true;
}

export function detectFormat(bytes) {
  if (magicIs(bytes, MAGIC_V1)) return 'RSv1';
  if (magicIs(bytes, MAGIC_V2)) return 'RSv2';
  return null;
}

/**
 * Describe the header of a blob. `bytes` may be the whole object or just
 * the first 48 bytes. Does not return key material (there is none in the
 * header). Throws on a short or unknown header.
 */
export function describeHeader(bytes) {
  const format = detectFormat(bytes);
  if (!format) {
    const err = new Error('Unknown blob format (expected RSv1 or RSv2)');
    err.code = 'BAD_FORMAT';
    throw err;
  }
  if (format === 'RSv1') {
    if (bytes.length < V1_HEADER) {
      const err = new Error('RSv1 header is truncated');
      err.code = 'BAD_FORMAT';
      throw err;
    }
    const salt = bytes.slice(8, 8 + SALT_LEN);
    const iv = bytes.slice(24, V1_HEADER);
    return {
      format,
      headerLength: V1_HEADER,
      saltHex: hex(salt),
      ivHex: hex(iv),
      tagBytes: TAG_LEN,
      ciphertextOffset: V1_HEADER,
    };
  }
  if (bytes.length < V2_HEADER) {
    const err = new Error('RSv2 header is truncated');
    err.code = 'BAD_FORMAT';
    throw err;
  }
  const salt = bytes.slice(20, 36);
  const baseIV = bytes.slice(36, 48);
  return {
    format,
    headerLength: V2_HEADER,
    saltHex: hex(salt),
    baseIvHex: hex(baseIV),
    chunkSize: readUint32LE(bytes, 8),
    totalPlaintextBytes: readUint64LE(bytes, 12),
    tagBytes: TAG_LEN,
    chunkRecord: 'uint32-le ciphertext length, then ciphertext||16-byte tag',
    chunkIv: 'baseIV with the last 4 bytes XOR the little-endian chunk index',
  };
}

function hex(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += bytes[i].toString(16).padStart(2, '0');
  return s;
}

async function deriveKey(password, tempKey, salt) {
  const passphrase = (password || '') + (tempKey || '');
  const base = await crypto.subtle.importKey(
    'raw',
    enc.encode(passphrase),
    { name: 'PBKDF2' },
    false,
    ['deriveKey']
  );
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: PBKDF2_ITERATIONS, hash: 'SHA-256' },
    base,
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt']
  );
}

function chunkIv(baseIV, index) {
  const iv = new Uint8Array(baseIV);
  iv[8] ^= index & 0xff;
  iv[9] ^= (index >>> 8) & 0xff;
  iv[10] ^= (index >>> 16) & 0xff;
  iv[11] ^= (index >>> 24) & 0xff;
  return iv;
}

function decryptFailed() {
  const err = new Error('decryption failed — wrong key or password, or the blob is corrupt');
  err.code = 'DECRYPT_FAILED';
  return err;
}

async function aesGcmDecrypt(key, iv, ctAndTag) {
  try {
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, ctAndTag);
    return new Uint8Array(pt);
  } catch {
    throw decryptFailed();
  }
}

async function decryptV1(bytes, password, tempKey) {
  if (bytes.length < V1_HEADER + TAG_LEN) {
    const err = new Error('Blob too small to be a valid RSv1 payload');
    err.code = 'BAD_FORMAT';
    throw err;
  }
  const salt = bytes.slice(8, 8 + SALT_LEN);
  const iv = bytes.slice(24, V1_HEADER);
  const ct = bytes.slice(V1_HEADER);
  const key = await deriveKey(password, tempKey, salt);
  return aesGcmDecrypt(key, iv, ct);
}

async function decryptV2(bytes, password, tempKey) {
  if (bytes.length < V2_HEADER) {
    const err = new Error('Blob too small to be a valid RSv2 payload');
    err.code = 'BAD_FORMAT';
    throw err;
  }
  const totalSize = readUint64LE(bytes, 12);
  // Plaintext cannot exceed the blob. A lying totalSize must not allocate.
  if (!Number.isFinite(totalSize) || totalSize < 0 || totalSize > bytes.length) {
    const err = new Error('RSv2 total size is not credible for this object');
    err.code = 'BAD_FORMAT';
    throw err;
  }
  const salt = bytes.slice(20, 36);
  const baseIV = bytes.slice(36, 48);
  const key = await deriveKey(password, tempKey, salt);

  const out = new Uint8Array(totalSize);
  let pos = V2_HEADER;
  let index = 0;
  let filled = 0;
  while (filled < totalSize) {
    if (pos + 4 > bytes.length) throw decryptFailed();
    const ctLen = readUint32LE(bytes, pos);
    pos += 4;
    if (ctLen < TAG_LEN || pos + ctLen > bytes.length) throw decryptFailed();
    const iv = chunkIv(baseIV, index);
    const pt = await aesGcmDecrypt(key, iv, bytes.subarray(pos, pos + ctLen));
    if (filled + pt.length > totalSize) throw decryptFailed();
    out.set(pt, filled);
    filled += pt.length;
    pos += ctLen;
    index += 1;
    if (index > 1_000_000) throw decryptFailed();
  }
  return out;
}

export async function decryptBlob(bytes, password, tempKey) {
  const format = detectFormat(bytes);
  if (format === 'RSv1') return decryptV1(bytes, password, tempKey);
  if (format === 'RSv2') return decryptV2(bytes, password, tempKey);
  const err = new Error('Unknown blob format (expected RSv1 or RSv2)');
  err.code = 'BAD_FORMAT';
  throw err;
}

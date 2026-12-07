#!/usr/bin/env node
// RelaySecret local decrypt. Node.js standard library only (node:crypto).
//
// This matches the browser (frontend/assets/crypto.js):
//   passphrase = trim(password) + trim(tempKey)     UTF-8, no separator
//   tempKey is the URL fragment as text, NOT hex-decoded
//   key = PBKDF2-HMAC-SHA256(passphrase, salt, 600000 iterations, 32 bytes)
//   AES-256-GCM, 12-byte nonce, 16-byte tag stuck on the end of the ciphertext
//
// Usage:
//   node decrypt.mjs <blob> <tempKey> [password]
//
// Plaintext is written to stdout. Errors go to stderr and do not include the key.

import { readFileSync } from 'node:fs';
import { pbkdf2Sync, createDecipheriv } from 'node:crypto';

const PBKDF2_ITERATIONS = 600_000;

function die(message) {
  process.stderr.write(message + '\n');
  process.exit(1);
}

function deriveKey(password, tempKey, salt) {
  const pass = Buffer.from(String(password) + String(tempKey), 'utf8');
  return pbkdf2Sync(pass, salt, PBKDF2_ITERATIONS, 32, 'sha256');
}

function gcmDecrypt(key, iv, ctAndTag) {
  if (ctAndTag.length < 16) die('ciphertext is shorter than the 16-byte GCM tag');
  const tag = ctAndTag.subarray(ctAndTag.length - 16);
  const ct = ctAndTag.subarray(0, ctAndTag.length - 16);
  const decipher = createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ct), decipher.final()]);
}

function chunkIv(baseIV, index) {
  const iv = Buffer.from(baseIV);
  iv[8] ^= index & 0xff;
  iv[9] ^= (index >>> 8) & 0xff;
  iv[10] ^= (index >>> 16) & 0xff;
  iv[11] ^= (index >>> 24) & 0xff;
  return iv;
}

function decryptV1(blob, password, tempKey) {
  if (blob.length < 36 + 16) die('blob too small to be RSv1');
  if (blob.subarray(4, 8).some((b) => b !== 0)) die('bad RSv1 magic');
  const salt = blob.subarray(8, 24);
  const iv = blob.subarray(24, 36);
  const ct = blob.subarray(36);
  return gcmDecrypt(deriveKey(password, tempKey, salt), iv, ct);
}

function decryptV2(blob, password, tempKey) {
  if (blob.length < 48) die('blob too small to be RSv2');
  if (blob.subarray(4, 8).some((b) => b !== 0)) die('bad RSv2 magic');
  const total = Number(blob.readBigUInt64LE(12));
  if (!Number.isFinite(total) || total < 0 || total > blob.length) die('RSv2 total size is not credible');
  const salt = blob.subarray(20, 36);
  const baseIV = blob.subarray(36, 48);
  const aesKey = deriveKey(password, tempKey, salt);
  const parts = [];
  let pos = 48;
  let index = 0;
  let got = 0;
  while (got < total) {
    if (pos + 4 > blob.length) die('truncated RSv2 record');
    const ctLen = blob.readUInt32LE(pos);
    pos += 4;
    if (ctLen < 16 || pos + ctLen > blob.length) die('truncated RSv2 ciphertext');
    const pt = gcmDecrypt(aesKey, chunkIv(baseIV, index), blob.subarray(pos, pos + ctLen));
    parts.push(pt);
    got += pt.length;
    pos += ctLen;
    index += 1;
  }
  return Buffer.concat(parts);
}

const [blobPath, rawTempKey, rawPassword] = process.argv.slice(2);
const tempKey = (rawTempKey || '').trim();
const password = (rawPassword || '').trim();

if (!blobPath || !tempKey) {
  process.stderr.write('usage: node decrypt.mjs <blob> <tempKey> [password]\n');
  process.exit(2);
}

let blob;
try {
  blob = readFileSync(blobPath);
} catch {
  die('could not read blob');
}

const magic = blob.subarray(0, 4).toString('ascii');
let plain;
try {
  if (magic === 'RSv1') plain = decryptV1(blob, password, tempKey);
  else if (magic === 'RSv2') plain = decryptV2(blob, password, tempKey);
  else die('unknown blob format (expected RSv1 or RSv2)');
} catch (err) {
  die(err && err.message ? err.message : 'decryption failed');
}
process.stdout.write(plain);

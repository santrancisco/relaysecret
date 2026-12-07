#!/usr/bin/env node
// RelaySecret local encrypt (RSv1). Node.js standard library only.
//
// Produces the same blob as the browser (frontend/assets/crypto.js):
//   passphrase = trim(password) + trim(tempKey)     UTF-8, no separator
//   key = PBKDF2-HMAC-SHA256(passphrase, salt, 600000 iterations, 32 bytes)
//   blob = "RSv1\0\0\0\0" || salt(16) || iv(12) || AES-256-GCM ciphertext || tag(16)
//
// Usage:
//   node encrypt.mjs <file|-> <tempKey> [password] > blob.bin
//   node encrypt.mjs --newkey           prints a fresh 32-hex temp key

import { readFileSync } from 'node:fs';
import { pbkdf2Sync, createCipheriv, randomBytes } from 'node:crypto';

const PBKDF2_ITERATIONS = 600_000;

function die(message) {
  process.stderr.write(message + '\n');
  process.exit(1);
}

function encrypt(input, tempKey, password) {
  let plain;
  try {
    plain = readFileSync(input === '-' ? 0 : input);
  } catch {
    die('could not read input');
  }
  const salt = randomBytes(16);
  const iv = randomBytes(12);
  const key = pbkdf2Sync(Buffer.from(password + tempKey, 'utf8'), salt, PBKDF2_ITERATIONS, 32, 'sha256');
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  const ct = Buffer.concat([cipher.update(plain), cipher.final(), cipher.getAuthTag()]);
  return Buffer.concat([Buffer.from('RSv1\0\0\0\0', 'latin1'), salt, iv, ct]);
}

const [input, rawTempKey, rawPassword] = process.argv.slice(2);
const tempKey = (rawTempKey || '').trim();

if (input === '--newkey') {
  process.stdout.write(randomBytes(16).toString('hex') + '\n');
} else if (!input || !tempKey) {
  process.stderr.write(
    'usage: node encrypt.mjs <file|-> <tempKey> [password] > blob.bin\n' +
    '       node encrypt.mjs --newkey\n'
  );
  process.exit(2);
} else {
  process.stdout.write(encrypt(input, tempKey, (rawPassword || '').trim()));
}

# RelaySecret MCP skill

Use this when an agent is given a RelaySecret share URL and needs the file. The MCP server is anonymous (no account). The decryption key is the URL fragment — the characters after `#` — optionally combined with a password the sender chose.

The server's `initialize` instructions point here. Clients can also read this document as the MCP resource `relaysecret://skill`.

## Security rules

1. Prefer `download-encrypted-blob`. Decrypt on the machine you are running on. The fragment and the password stay local.
2. Do not pass `tempKey`, `password`, or the `#fragment` to `download-encrypted-blob`. The tool rejects `tempKey` and `password`. If a fragment is still on the URL, the server discards it and sets `fragmentDiscarded: true` — that means the key was sent and then thrown away. Strip it yourself before the call.
3. `download-decrypted-blob` is not on a default deployment. The operator has to opt in (`ENABLE_SERVER_DECRYPT=yes`). If the tool is absent from `tools/list`, server-side decryption is not available on this deployment. Decrypt locally. Do not send the fragment. When the tool is listed, calling it sends the fragment and the password to the server, which sees the plaintext in memory.
4. Never log the fragment, the password, or the plaintext. Never put them in an HTTP header.
5. Plain `openssl enc` cannot decrypt these blobs. It does not implement AES-GCM in a way that accepts this layout. Use one of the recipes below.

## Which tool

Try a local decryptor first, in this order:

1. `node` is on `PATH` — use the Node recipe. It needs only the Node standard library.
2. Else `python3 -c "import cryptography"` succeeds — use the Python recipe.
3. Else if `download-decrypted-blob` is not in `tools/list`, stop. Server-side decryption is not available on this deployment. Tell the user a machine with Node or Python is required. Do not send the fragment.
4. Else, if you are not headless, ask the user before doing anything else. See "Fallback" below.
5. Else, if you are headless, follow the headless policy below. Do not guess.

`download-encrypted-blob` returns JSON text:

- `format` — `RSv1` or `RSv2`
- `header.saltHex`, and `header.ivHex` (RSv1) or `header.baseIvHex` (RSv2)
- `ciphertextBase64` — the full object, present when the object is at or under `capBytes` (5242880, 5 MiB)
- `presignedGetUrl` — 15-minute R2 GET of the same bytes. Use it when `ciphertextBase64` is null. No extra headers.
- `deleteOnDownload` and, when that is true, `afterSuccessfulLocalDecrypt.url`

`ciphertextBase64` is the whole blob (magic, salt, nonce, ciphertext and the 16-byte tag), not the AES ciphertext alone. The recipes below consume those bytes unchanged.

### Strip the fragment before the encrypted call

```javascript
const hash = shareUrl.indexOf('#');
const tempKey = hash >= 0 ? decodeURIComponent(shareUrl.slice(hash + 1)).trim() : '';
const withoutKey = hash >= 0 ? shareUrl.slice(0, hash) : shareUrl;
// Call download-encrypted-blob with { url: withoutKey } only.
// Keep tempKey and the optional password in local variables.
```

Share URLs from the browser look like `https://{host}/?obj={n}day/{hex}&region=us#{tempKey}`. A path form `https://{host}/{n}day/{hex}#{tempKey}` is also accepted. Room files keep the temp key on the room URL (`/tunnel/?tunnelid={16hex}#{sha256(room)}`) and the object key is separate (`1day/{16hex}/{64hex}`). Pass that key as `key` and the region as `region`. Still do not send the fragment to the encrypted tool.

The fragment for a one-recipient link is 32 hex characters (128 bits). For a room it is 64 hex characters (SHA-256 of the room name). Either way it is text, not raw key bytes.

## Parameters (both formats)

| Item | Value |
| --- | --- |
| Passphrase | UTF-8 of `trim(password) + trim(tempKey)`. No separator, no hashing first. Empty password means the passphrase is the fragment alone. |
| tempKey | The fragment string. Do not hex-decode it before PBKDF2. |
| KDF | PBKDF2-HMAC-SHA256, **600000** iterations, 32-byte output |
| Salt | 16 bytes. RSv1 at offset 8. RSv2 at offset 20. |
| Cipher | AES-256-GCM |
| Nonce | 12 bytes. RSv1 at offset 24, random per file. |
| Tag | 16 bytes appended to the ciphertext. GCM authenticates. A wrong key throws. It does not return garbage. |

### RSv1 layout

```
offset  size  field
0       8     magic "RSv1" + 4 NUL bytes
8       16    salt
24      12    IV
36      rest  ciphertext || 16-byte tag
```

### RSv2 layout

Files over 500 MB use RSv2. Each chunk is its own AES-GCM. The server decrypt cap is 5 MiB, so a real RSv2 object will not fit through `download-decrypted-blob`. Decrypt it locally from `presignedGetUrl`.

```
offset  size  field
0       8     magic "RSv2" + 4 NUL bytes
8       4     chunkSize, uint32 little-endian (plaintext bytes per chunk, 128 MiB in the app)
12      8     totalSize, uint64 little-endian (plaintext bytes)
20      16    salt
36      12    base IV
48      ...   records: uint32-le ciphertext length, then ciphertext || 16-byte tag
```

Chunk `i` uses `baseIV` with the last 4 bytes XOR the little-endian chunk index. The same PBKDF2 key is used for every chunk. The recipes below implement this.

## Recipe A — Node.js (preferred, tested)

No packages. Save the following as `decrypt.mjs` (this is `docs/mcp/decrypt.mjs` in the RelaySecret repo) and run:

```bash
node decrypt.mjs blob.bin "$TEMPKEY" "$PASSWORD"
# omit the password argument when the sender set none
# plaintext is written to stdout
```

```javascript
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
//   node decrypt.mjs --key-hex <64-hex-chars> <blob>
//
// The second form skips PBKDF2. Use it after `openssl kdf` (see the skill).
// Plaintext is written to stdout. Errors go to stderr and do not include the key.

import { readFileSync } from 'node:fs';
import { pbkdf2Sync, createDecipheriv } from 'node:crypto';

const PBKDF2_ITERATIONS = 600_000;

function usage() {
  process.stderr.write(
    'usage: node decrypt.mjs <blob> <tempKey> [password]\n' +
    '       node decrypt.mjs --key-hex <64-hex-chars> <blob>\n'
  );
}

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

function decryptV1(blob, password, tempKey, key) {
  if (blob.length < 36 + 16) die('blob too small to be RSv1');
  if (blob.subarray(4, 8).some((b) => b !== 0)) die('bad RSv1 magic');
  const salt = blob.subarray(8, 24);
  const iv = blob.subarray(24, 36);
  const ct = blob.subarray(36);
  return gcmDecrypt(key || deriveKey(password, tempKey, salt), iv, ct);
}

function decryptV2(blob, password, tempKey, key) {
  if (blob.length < 48) die('blob too small to be RSv2');
  if (blob.subarray(4, 8).some((b) => b !== 0)) die('bad RSv2 magic');
  const total = Number(blob.readBigUInt64LE(12));
  if (!Number.isFinite(total) || total < 0 || total > blob.length) die('RSv2 total size is not credible');
  const salt = blob.subarray(20, 36);
  const baseIV = blob.subarray(36, 48);
  const aesKey = key || deriveKey(password, tempKey, salt);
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

const argv = process.argv.slice(2);
let rawKey = null;
if (argv[0] === '--key-hex') {
  rawKey = argv[1] || '';
  argv.splice(0, 2);
}

const blobPath = argv[0];
const tempKey = (argv[1] || '').trim();
const password = (argv[2] || '').trim();

if (!blobPath || (rawKey == null && !tempKey)) {
  usage();
  process.exit(2);
}

let key = null;
if (rawKey != null) {
  if (!/^[0-9a-fA-F]{64}$/.test(rawKey.trim())) die('--key-hex must be 64 hex characters (32 bytes)');
  key = Buffer.from(rawKey.trim(), 'hex');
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
  if (magic === 'RSv1') plain = decryptV1(blob, password, tempKey, key);
  else if (magic === 'RSv2') plain = decryptV2(blob, password, tempKey, key);
  else die('unknown blob format (expected RSv1 or RSv2)');
} catch (err) {
  die(err && err.message ? err.message : 'decryption failed');
}
process.stdout.write(plain);
```

## Recipe B — Python (tested)

Requires `cryptography` (`pip install cryptography` if you are allowed to install it). Save as `decrypt.py` (this is `docs/mcp/decrypt.py` in the repo):

```bash
python3 decrypt.py blob.bin "$TEMPKEY" "$PASSWORD"
```

```python
#!/usr/bin/env python3
"""RelaySecret local decrypt. Requires the 'cryptography' package.

Matches the browser (frontend/assets/crypto.js):

    passphrase = trim(password) + trim(tempKey)   # UTF-8, no separator
    tempKey is the URL fragment as text, NOT hex-decoded
    key = PBKDF2-HMAC-SHA256(passphrase, salt, 600000 iterations, 32 bytes)
    AES-256-GCM, 12-byte nonce, 16-byte tag appended to the ciphertext

Usage:
    python3 decrypt.py <blob> <tempKey> [password]

Plaintext is written to stdout. Errors go to stderr and do not include the key.
"""

import sys

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

PBKDF2_ITERATIONS = 600_000


def die(message):
    sys.stderr.write(message + '\n')
    sys.exit(1)


def derive_key(password, temp_key, salt):
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    return kdf.derive((password + temp_key).encode('utf-8'))


def gcm_decrypt(key, iv, ct_and_tag):
    if len(ct_and_tag) < 16:
        die('ciphertext is shorter than the 16-byte GCM tag')
    try:
        return AESGCM(key).decrypt(bytes(iv), bytes(ct_and_tag), None)
    except Exception:
        die('decryption failed — wrong key or password, or the blob is corrupt')


def decrypt_v1(blob, password, temp_key):
    if blob[:4] != b'RSv1' or blob[4:8] != b'\x00\x00\x00\x00':
        die('not RSv1')
    if len(blob) < 36 + 16:
        die('blob too small to be RSv1')
    salt = blob[8:24]
    iv = blob[24:36]
    return gcm_decrypt(derive_key(password, temp_key, salt), iv, blob[36:])


def decrypt_v2(blob, password, temp_key):
    if blob[:4] != b'RSv2' or blob[4:8] != b'\x00\x00\x00\x00':
        die('not RSv2')
    if len(blob) < 48:
        die('blob too small to be RSv2')
    total = int.from_bytes(blob[12:20], 'little')
    if total < 0 or total > len(blob):
        die('RSv2 total size is not credible')
    salt = blob[20:36]
    base_iv = blob[36:48]
    key = derive_key(password, temp_key, salt)
    pos = 48
    index = 0
    got = 0
    parts = []
    while got < total:
        if pos + 4 > len(blob):
            die('truncated RSv2 record')
        ct_len = int.from_bytes(blob[pos:pos + 4], 'little')
        pos += 4
        if ct_len < 16 or pos + ct_len > len(blob):
            die('truncated RSv2 ciphertext')
        iv = bytearray(base_iv)
        iv[8] ^= index & 0xff
        iv[9] ^= (index >> 8) & 0xff
        iv[10] ^= (index >> 16) & 0xff
        iv[11] ^= (index >> 24) & 0xff
        pt = gcm_decrypt(key, bytes(iv), blob[pos:pos + ct_len])
        parts.append(pt)
        got += len(pt)
        pos += ct_len
        index += 1
    return b''.join(parts)


def main():
    if len(sys.argv) < 3:
        sys.stderr.write('usage: python3 decrypt.py <blob> <tempKey> [password]\n')
        sys.exit(2)
    try:
        blob = open(sys.argv[1], 'rb').read()
    except OSError:
        die('could not read blob')
    temp_key = sys.argv[2].strip()
    password = sys.argv[3].strip() if len(sys.argv) > 3 else ''
    if not temp_key:
        die('tempKey is required')
    magic = blob[:4]
    if magic == b'RSv1':
        plain = decrypt_v1(blob, password, temp_key)
    elif magic == b'RSv2':
        plain = decrypt_v2(blob, password, temp_key)
    else:
        die('unknown blob format (expected RSv1 or RSv2)')
    sys.stdout.buffer.write(plain)


if __name__ == '__main__':
    main()
```

## Recipe C — openssl kdf, then Node for AES-GCM (tested)

`openssl enc -aes-256-gcm` does not round-trip this layout: the `enc` tool's GCM support does not take the appended 16-byte tag the way WebCrypto produces it. Derive the key with `openssl kdf`, then decrypt with Recipe A and `--key-hex`.

`hexpass` is the hex encoding of the UTF-8 passphrase (`password + tempKey`), not the temp key itself. `hexsalt` is `header.saltHex` from the tool, or bytes 8–24 (RSv1) / 20–36 (RSv2) of the blob.

```bash
HEXPASS=$(node -e 'process.stdout.write(Buffer.from(process.argv[1], "utf8").toString("hex"))' "${PASSWORD}${TEMPKEY}")
HEXSALT="<header.saltHex>"
KEY=$(openssl kdf -keylen 32 \
  -kdfopt digest:SHA256 \
  -kdfopt "hexpass:${HEXPASS}" \
  -kdfopt "hexsalt:${HEXSALT}" \
  -kdfopt iter:600000 \
  PBKDF2 | tr -d ':' | tr -d '[:space:]' | tr 'A-F' 'a-f')
node decrypt.mjs --key-hex "$KEY" blob.bin
```

OpenSSL prints the key as colon-separated hex. The `tr` line turns that into 64 plain hex characters.

## After a local decrypt

If `deleteOnDownload` is true, the browser deletes the object only after decryption succeeds. Do the same, and send `afterSuccessfulLocalDecrypt.headers` with the request. Production rejects `DELETE /obj` unless `Origin` is the public site origin (the check the browser passes on its own). That origin is not a secret. `headers` is empty when the deployment is in devmode and the check is off.

```bash
# ORIGIN is afterSuccessfulLocalDecrypt.headers.Origin, if present
curl -X DELETE ${ORIGIN:+-H "Origin: $ORIGIN"} "$URL"
```

`URL` is `afterSuccessfulLocalDecrypt.url` (`DELETE /obj?region=…&key=…` on the Worker). If decryption fails, do not delete. The sender can still retry with the right password until the object expires. The encrypted tool itself never deletes.

## Fallback — download-decrypted-blob

Most deployments do not offer this tool. If it is absent from `tools/list`, server-side decryption is not available on this deployment. Do not call it. A call anyway returns `DECRYPT_DISABLED` and does not decrypt. Use the local recipes, or tell the user those tools are missing.

Use the tool only when it is listed, and only when Recipe A and Recipe B are both unavailable (no working `node`, and no `python3` with `cryptography`).

The tool accepts ciphertext up to **5242880 bytes (5 MiB)**. Above that it returns `code: TOO_LARGE` and does not delete the object. Tell the user the file is too large to decrypt on the server and that a machine with Node or Python is required. Do not keep retrying.

`deleteOnDownload` matches the browser: the object is removed only after decryption succeeds. A wrong password leaves it in place.

### Ask first when a person is present

If you can ask the user, you must ask and wait for an explicit yes before calling `download-decrypted-blob`. "Please download the file" is not approval. The question has to say that the URL fragment (the decryption key) and the password will be sent to the RelaySecret server, which will see the plaintext in memory.

If they say no, stop. Do not call the tool.

### Headless policy

If nobody can be asked (batch job, no input channel):

- Call `download-decrypted-blob` only when the operator set `RELAYSECRET_ALLOW_SERVER_DECRYPT=yes` in **your** environment (the agent's environment, not the Worker's).
- If that variable is unset or any other value, do not call the tool. Report that local decryption and human approval were both unavailable.

This variable is not checked by the server. It is a rule for you, and it only matters when the tool is listed. The Worker switch is `MCP_ALLOW_SERVER_DECRYPT`, set from `ENABLE_SERVER_DECRYPT` at deploy time. The default is off, and then the tool is not listed. If a call returns `DECRYPT_DISABLED`, stop and use a local decryptor.

## What not to do

- Do not send the fragment to `download-encrypted-blob`.
- Do not use `openssl enc` for AES-GCM on these files.
- Do not hex-decode the fragment before PBKDF2.
- Do not delete a `deleteOnDownload` object before the auth tag verifies.
- Do not print the fragment, the password, or the plaintext into logs, issue comments, or shell history more than the decrypt command already requires. Prefer passing them as arguments the recipe reads, and avoid `set -x`.

# RelaySecret MCP skill

Use this when an agent is given a RelaySecret share URL and needs the file, or needs to send a file through RelaySecret. The MCP server is anonymous (no account). The decryption key is the URL fragment — the characters after `#` — optionally combined with a password the sender chose. Encryption and decryption both happen on the agent's machine. The server only stores ciphertext.

The server's `initialize` instructions point here. Clients can also read this document as the MCP resource `relaysecret://skill`.

## Security rules

1. Prefer `download-encrypted-blob`. Decrypt on the machine you are running on. The fragment and the password stay local.
2. Do not pass `tempKey`, `password`, or the `#fragment` to `download-encrypted-blob`. The tool rejects `tempKey` and `password`. If a fragment is still on the URL, the server discards it and sets `fragmentDiscarded: true` — that means the key was sent and then thrown away. Strip it yourself before the call.
3. `download-decrypted-blob` is not on a default deployment. The operator has to opt in (`ENABLE_SERVER_DECRYPT=yes`). If the tool is absent from `tools/list`, server-side decryption is not available on this deployment. Decrypt locally. Do not send the fragment. When the tool is listed, calling it sends the fragment and the password to the server, which sees the plaintext in memory.
4. Never log the fragment, the password, or the plaintext. Never put them in an HTTP header.
5. `openssl enc -aes-256-gcm` does not work: `openssl enc` refuses AEAD ciphers. If the machine has only bash and OpenSSL 3, use Recipe C (`relaysecret.sh`), which builds AES-GCM from AES-CTR plus a GHASH written in bash. It checks the tag.
6. When sending, never pass the temp key, the password, or the plaintext to `create-upload-url`. Only the encrypted blob leaves the machine.

## Receiving: which decryptor

Try a local decryptor first, in this order:

1. `node` is on `PATH` — use Recipe A. It needs only the Node standard library.
2. Else `python3 -c "import cryptography"` succeeds — use Recipe B.
3. Else `bash` and OpenSSL 3 are present (`openssl kdf -keylen 16 -kdfopt digest:SHA256 -kdfopt pass:x -kdfopt salt:y -kdfopt iter:1 PBKDF2` succeeds) — use Recipe C. It handles RSv1 only, at roughly 50 KB/s. That is fine for secrets and documents. macOS ships LibreSSL as `/usr/bin/openssl`, which has no `kdf`. Homebrew's `openssl@3` works. Point the script at it with `OPENSSL=/opt/homebrew/opt/openssl@3/bin/openssl`.
4. Else if `download-decrypted-blob` is not in `tools/list`, stop. Server-side decryption is not available on this deployment. Tell the user that Node, Python with `cryptography`, or OpenSSL 3 is required. Do not send the fragment.
5. Else, if you are not headless, ask the user before doing anything else. See "Fallback" below.
6. Else, if you are headless, follow the headless policy below. Do not guess.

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

## Recipe C — bash and OpenSSL 3 only (tested)

No Node, no Python. Needs `bash` 3.2 or later, OpenSSL 3.0 or later (for `openssl kdf`), and `od`, `head`, `tail`, `wc`, `tr`. Tested with macOS `/bin/bash` 3.2, with Alpine (busybox), and with Debian. Save the following as `relaysecret.sh` (this is `docs/mcp/relaysecret.sh` in the repo) and run:

```bash
bash relaysecret.sh decrypt blob.bin "$TEMPKEY" "$PASSWORD" > plaintext
# omit the password argument when the sender set none
```

`openssl enc` refuses GCM, so the script does it in parts. OpenSSL computes the AES blocks: AES-CTR for the data, starting at counter `IV || 00000002`. Bash computes the GHASH authentication tag with 64-bit arithmetic. The script checks the tag before it writes any plaintext. A wrong key or password, or a tampered blob, prints an error and exits 1 with nothing on stdout. RSv2 is refused; use Recipe A or B for those.

The derived key goes to `openssl` on its command line. Another user on the same machine could see it in `ps` while that runs. Do not use this recipe on a shared host you do not trust.

```bash
#!/usr/bin/env bash
# relaysecret.sh: RelaySecret RSv1 encrypt and decrypt with only bash and OpenSSL 3.
#
#   relaysecret.sh newkey
#   relaysecret.sh encrypt <file|-> <tempKey> [password] > blob.bin
#   relaysecret.sh decrypt <blob> <tempKey> [password]   > plaintext
#
# Same format as the browser (frontend/assets/crypto.js):
#   key  = PBKDF2-HMAC-SHA256(trim(password) + trim(tempKey), salt, 600000, 32 bytes)
#   blob = "RSv1\0\0\0\0" || salt(16) || iv(12) || ciphertext || tag(16)
# `openssl enc` refuses AES-GCM, so GCM is built from parts: AES-CTR from
# counter IV||00000002 for the data, and tag = GHASH_H(ct) XOR E_K(IV||00000001)
# with H = E_K(0^128). GHASH is computed in bash. Decrypt checks the tag before
# it writes any plaintext.
#
# The hex passphrase and the derived key are on openssl's command line while
# it runs, so other users of this machine can see them with `ps`.
# OPENSSL=/path/to/openssl picks the binary. LibreSSL (macOS /usr/bin/openssl)
# has no `kdf` and will not work.

set -eu
export LC_ALL=C

OPENSSL="${OPENSSL:-openssl}"
PBKDF2_ITERATIONS=600000

die() { printf '%s\n' "relaysecret.sh: $*" >&2; exit 1; }

usage() {
  cat >&2 <<'EOF'
usage: relaysecret.sh newkey
       relaysecret.sh encrypt <file|-> <tempKey> [password] > blob.bin
       relaysecret.sh decrypt <blob> <tempKey> [password]   > plaintext
EOF
  exit 2
}

trim() {
  local s=$1
  s="${s#"${s%%[![:space:]]*}"}"
  s="${s%"${s##*[![:space:]]}"}"
  printf '%s' "$s"
}

# A path that starts with "-" would be read as an option by head/tail/od.
safe_path() { case $1 in -*) printf './%s' "$1" ;; *) printf '%s' "$1" ;; esac; }

# LibreSSL exits 0 on an unknown command, so check the output, not the status.
check_openssl() {
  local out
  command -v "$OPENSSL" >/dev/null 2>&1 || die "openssl not found (set OPENSSL=/path/to/openssl)"
  out=$("$OPENSSL" kdf -keylen 16 -kdfopt digest:SHA256 -kdfopt pass:x -kdfopt salt:y \
    -kdfopt iter:1 PBKDF2 2>/dev/null | tr -d ': \n' | tr 'A-F' 'a-f') || true
  is_hex "$out" 32 || die "this openssl has no 'kdf' command. OpenSSL 3.0 or later is required."
}

str_hex() { printf '%s' "$1" | od -An -v -tx1 | tr -d ' \n'; }

is_hex() { [[ ${#1} -eq $2 && "$1" != *[!0-9a-f]* ]]; }

# Write hex as raw bytes. Only used for the salt, the IV, and the tag.
hex_out() {
  local h=$1 i
  for ((i = 0; i < ${#h}; i += 2)); do
    # shellcheck disable=SC2059
    printf "\\$(printf '%03o' "$((16#${h:i:2}))")"
  done
}

file_size() { local n; n=$(wc -c < "$1"); echo $((n + 0)); }

derive_key() { # <passphrase> <salthex>
  local out
  out=$("$OPENSSL" kdf -keylen 32 -kdfopt digest:SHA256 -kdfopt "hexpass:$(str_hex "$1")" \
    -kdfopt "hexsalt:$2" -kdfopt "iter:${PBKDF2_ITERATIONS}" PBKDF2 2>/dev/null | tr -d ': \n' | tr 'A-F' 'a-f')
  is_hex "$out" 64 || exit 1
  printf '%s' "$out"
}

# E_K(block): one AES-CTR block over zeros, with the block as the counter.
aes_block() { # <keyhex> <blockhex>
  local out
  out=$(head -c 16 /dev/zero | "$OPENSSL" enc -aes-256-ctr -K "$1" -iv "$2" | od -An -v -tx1 | tr -d ' \n')
  is_hex "$out" 32 || exit 1
  printf '%s' "$out"
}

# GHASH in GF(2^128). A block is two 64-bit words, hi = bytes 0-7, lo = bytes
# 8-15; bit 0 is the top bit of byte 0. T[i] = H * x^i, and M[j*256 + b] is H
# times the block whose only non-zero byte is byte j = b, so one multiply is
# 16 table lookups.
MASK63=$(( (1 << 63) - 1 ))
R_HI=$(( 0xE1 << 56 ))

build_tables() { # <Hhex>
  local h=$1 vh vl lsb i j b k idx
  vh=$(( (16#${h:0:8} << 32) | 16#${h:8:8} ))
  vl=$(( (16#${h:16:8} << 32) | 16#${h:24:8} ))
  TH=(); TL=()
  for ((i = 0; i < 128; i++)); do
    TH[i]=$vh; TL[i]=$vl
    lsb=$(( vl & 1 ))
    vl=$(( ((vl >> 1) & MASK63) | ((vh & 1) << 63) ))
    vh=$(( (vh >> 1) & MASK63 ))
    (( lsb )) && vh=$(( vh ^ R_HI ))
  done
  local -a POS  # bit index (0 = 0x80) of each single-bit byte value
  POS[1]=7; POS[2]=6; POS[4]=5; POS[8]=4; POS[16]=3; POS[32]=2; POS[64]=1; POS[128]=0
  MH=(); ML=()
  for ((j = 0; j < 16; j++)); do
    MH[j * 256]=0; ML[j * 256]=0
    for ((b = 1; b < 256; b++)); do
      k=$(( j * 8 + POS[b & -b] ))
      idx=$(( j * 256 + (b & (b - 1)) ))
      MH[j * 256 + b]=$(( MH[idx] ^ TH[k] ))
      ML[j * 256 + b]=$(( ML[idx] ^ TL[k] ))
    done
  done
}

# GHASH of the ciphertext file, then the length block (there is no AAD).
ghash_file() { # <file> <bytecount>
  local yh=0 yl=0 zh zl x0 x1 x2 x3 x4 x5 x6 x7 x8 x9 x10 x11 x12 x13 x14 x15 lenhex lenline
  lenhex=$(printf '%016x' $(( $2 * 8 )))
  lenline="00 00 00 00 00 00 00 00 ${lenhex:0:2} ${lenhex:2:2} ${lenhex:4:2} ${lenhex:6:2} ${lenhex:8:2} ${lenhex:10:2} ${lenhex:12:2} ${lenhex:14:2}"
  # od prints 16 bytes per line. Missing bytes on a short last line count as 0.
  while read -r x0 x1 x2 x3 x4 x5 x6 x7 x8 x9 x10 x11 x12 x13 x14 x15; do
    [[ -n "$x0" ]] || continue
    zh=$(( MH[       ((yh >> 56) & 255) ^ 16#${x0:-0}  ] ^ MH[ 256 + (((yh >> 48) & 255) ^ 16#${x1:-0})  ] \
         ^ MH[ 512 + (((yh >> 40) & 255) ^ 16#${x2:-0})  ] ^ MH[ 768 + (((yh >> 32) & 255) ^ 16#${x3:-0})  ] \
         ^ MH[1024 + (((yh >> 24) & 255) ^ 16#${x4:-0})  ] ^ MH[1280 + (((yh >> 16) & 255) ^ 16#${x5:-0})  ] \
         ^ MH[1536 + (((yh >>  8) & 255) ^ 16#${x6:-0})  ] ^ MH[1792 + (( yh        & 255) ^ 16#${x7:-0})  ] \
         ^ MH[2048 + (((yl >> 56) & 255) ^ 16#${x8:-0})  ] ^ MH[2304 + (((yl >> 48) & 255) ^ 16#${x9:-0})  ] \
         ^ MH[2560 + (((yl >> 40) & 255) ^ 16#${x10:-0}) ] ^ MH[2816 + (((yl >> 32) & 255) ^ 16#${x11:-0}) ] \
         ^ MH[3072 + (((yl >> 24) & 255) ^ 16#${x12:-0}) ] ^ MH[3328 + (((yl >> 16) & 255) ^ 16#${x13:-0}) ] \
         ^ MH[3584 + (((yl >>  8) & 255) ^ 16#${x14:-0}) ] ^ MH[3840 + (( yl        & 255) ^ 16#${x15:-0}) ] ))
    zl=$(( ML[       ((yh >> 56) & 255) ^ 16#${x0:-0}  ] ^ ML[ 256 + (((yh >> 48) & 255) ^ 16#${x1:-0})  ] \
         ^ ML[ 512 + (((yh >> 40) & 255) ^ 16#${x2:-0})  ] ^ ML[ 768 + (((yh >> 32) & 255) ^ 16#${x3:-0})  ] \
         ^ ML[1024 + (((yh >> 24) & 255) ^ 16#${x4:-0})  ] ^ ML[1280 + (((yh >> 16) & 255) ^ 16#${x5:-0})  ] \
         ^ ML[1536 + (((yh >>  8) & 255) ^ 16#${x6:-0})  ] ^ ML[1792 + (( yh        & 255) ^ 16#${x7:-0})  ] \
         ^ ML[2048 + (((yl >> 56) & 255) ^ 16#${x8:-0})  ] ^ ML[2304 + (((yl >> 48) & 255) ^ 16#${x9:-0})  ] \
         ^ ML[2560 + (((yl >> 40) & 255) ^ 16#${x10:-0}) ] ^ ML[2816 + (((yl >> 32) & 255) ^ 16#${x11:-0}) ] \
         ^ ML[3072 + (((yl >> 24) & 255) ^ 16#${x12:-0}) ] ^ ML[3328 + (((yl >> 16) & 255) ^ 16#${x13:-0}) ] \
         ^ ML[3584 + (((yl >>  8) & 255) ^ 16#${x14:-0}) ] ^ ML[3840 + (( yl        & 255) ^ 16#${x15:-0}) ] ))
    yh=$zh; yl=$zl
  done < <(od -An -v -tx1 "$1"; printf '%s\n' "$lenline")
  printf '%016x%016x' "$yh" "$yl"
}

# Runs in $(...), where bash does not apply `set -e`, so every step is checked.
gcm_tag() { # <keyhex> <ivhex> <ctfile> <ctbytes>
  local h ej g
  h=$(aes_block "$1" 00000000000000000000000000000000) || exit 1
  ej=$(aes_block "$1" "${2}00000001") || exit 1
  build_tables "$h" || exit 1
  g=$(ghash_file "$3" "$4") || exit 1
  is_hex "$g" 32 || exit 1
  printf '%016x%016x' \
    $(( ((16#${g:0:8} << 32) | 16#${g:8:8}) ^ ((16#${ej:0:8} << 32) | 16#${ej:8:8}) )) \
    $(( ((16#${g:16:8} << 32) | 16#${g:24:8}) ^ ((16#${ej:16:8} << 32) | 16#${ej:24:8}) ))
}

TMPD=
make_tmp() {
  TMPD=$(mktemp -d "${TMPDIR:-/tmp}/relaysecret.XXXXXX") || die "mktemp failed"
  trap 'rm -rf "$TMPD"' EXIT
  trap 'exit 1' HUP INT TERM
}

passphrase_from_args() { # <tempKey> [password]
  local t
  t=$(trim "$1")
  [[ -n "$t" ]] || die "tempKey is required"
  printf '%s%s' "$(trim "${2:-}")" "$t"
}

cmd_encrypt() { # <file|-> <tempKey> [password]
  [[ $# -ge 2 ]] || usage
  local in=$1 pass salt iv key size tag
  pass=$(passphrase_from_args "$2" "${3:-}")
  if [[ "$in" != "-" ]]; then
    [[ -f "$in" && -r "$in" ]] || die "cannot read input file"
  fi
  check_openssl
  make_tmp
  salt=$("$OPENSSL" rand -hex 16)
  iv=$("$OPENSSL" rand -hex 12)
  is_hex "$salt" 32 && is_hex "$iv" 24 || die "openssl rand failed"
  key=$(derive_key "$pass" "$salt") || die "key derivation failed"
  # Stdin goes straight into openssl, so the plaintext never touches disk.
  if [[ "$in" == "-" ]]; then
    "$OPENSSL" enc -aes-256-ctr -K "$key" -iv "${iv}00000002" -out "$TMPD/ct" || die "AES-CTR failed"
  else
    "$OPENSSL" enc -aes-256-ctr -K "$key" -iv "${iv}00000002" -in "$in" -out "$TMPD/ct" || die "AES-CTR failed"
  fi
  size=$(file_size "$TMPD/ct")
  tag=$(gcm_tag "$key" "$iv" "$TMPD/ct" "$size") || die "tag computation failed"
  {
    printf 'RSv1\000\000\000\000'
    hex_out "$salt"
    hex_out "$iv"
    cat "$TMPD/ct"
    hex_out "$tag"
  }
}

cmd_decrypt() { # <blob> <tempKey> [password]
  [[ $# -ge 2 ]] || usage
  local blob pass total hdr salt iv key ctlen want got
  blob=$(safe_path "$1")
  pass=$(passphrase_from_args "$2" "${3:-}")
  [[ -f "$blob" && -r "$blob" ]] || die "cannot read blob"
  total=$(file_size "$blob")
  hdr=$(head -c 36 "$blob" | od -An -v -tx1 | tr -d ' \n')
  case "${hdr:0:16}" in
    5253763100000000) ;;
    5253763200000000) die "RSv2 (files over 500 MB) is not supported here. Use the Node or Python recipe." ;;
    *) die "unknown blob format (expected RSv1)" ;;
  esac
  (( total >= 52 )) || die "blob too small to be RSv1"
  check_openssl
  salt=${hdr:16:32}
  iv=${hdr:48:24}
  ctlen=$(( total - 52 ))
  make_tmp
  if (( ctlen > 0 )); then
    tail -c +37 "$blob" | head -c "$ctlen" > "$TMPD/ct"
  else
    : > "$TMPD/ct"
  fi
  [[ $(file_size "$TMPD/ct") -eq $ctlen ]] || die "could not read ciphertext"
  want=$(tail -c 16 "$blob" | od -An -v -tx1 | tr -d ' \n')
  key=$(derive_key "$pass" "$salt") || die "key derivation failed"
  got=$(gcm_tag "$key" "$iv" "$TMPD/ct" "$ctlen") || die "tag computation failed"
  is_hex "$want" 32 && [[ "$got" == "$want" ]] \
    || die "decryption failed: wrong key or password, or the blob is corrupt"
  "$OPENSSL" enc -d -aes-256-ctr -K "$key" -iv "${iv}00000002" -in "$TMPD/ct" \
    || die "AES-CTR failed"
}

case "${1:-}" in
  newkey)
    command -v "$OPENSSL" >/dev/null 2>&1 || die "openssl not found"
    "$OPENSSL" rand -hex 16
    ;;
  encrypt) shift; cmd_encrypt "$@" ;;
  decrypt) shift; cmd_decrypt "$@" ;;
  *) usage ;;
esac
```

## After a local decrypt

If `deleteOnDownload` is true, the browser deletes the object only after decryption succeeds. Do the same, and send `afterSuccessfulLocalDecrypt.headers` with the request. Production rejects `DELETE /obj` unless `Origin` is the public site origin (the check the browser passes on its own). That origin is not a secret. `headers` is empty when the deployment is in devmode and the check is off.

```bash
# ORIGIN is afterSuccessfulLocalDecrypt.headers.Origin, if present
curl -X DELETE ${ORIGIN:+-H "Origin: $ORIGIN"} "$URL"
```

`URL` is `afterSuccessfulLocalDecrypt.url` (`DELETE /obj?region=…&key=…` on the Worker). If decryption fails, do not delete. The sender can still retry with the right password until the object expires. The encrypted tool itself never deletes.

## Fallback — download-decrypted-blob

Most deployments do not offer this tool. If it is absent from `tools/list`, server-side decryption is not available on this deployment. Do not call it. A call anyway returns `DECRYPT_DISABLED` and does not decrypt. Use the local recipes, or tell the user those tools are missing.

Use the tool only when it is listed, and only when Recipes A, B and C are all unavailable (no working `node`, no `python3` with `cryptography`, and no OpenSSL 3).

The tool accepts ciphertext up to **5242880 bytes (5 MiB)**. Above that it returns `code: TOO_LARGE` and does not delete the object. Tell the user the file is too large to decrypt on the server and that a machine with Node, Python, or OpenSSL 3 is required. Do not keep retrying.

`deleteOnDownload` matches the browser: the object is removed only after decryption succeeds. A wrong password leaves it in place.

### Ask first when a person is present

If you can ask the user, you must ask and wait for an explicit yes before calling `download-decrypted-blob`. "Please download the file" is not approval. The question has to say that the URL fragment (the decryption key) and the password will be sent to the RelaySecret server, which will see the plaintext in memory.

If they say no, stop. Do not call the tool.

### Headless policy

If nobody can be asked (batch job, no input channel):

- Call `download-decrypted-blob` only when the operator set `RELAYSECRET_ALLOW_SERVER_DECRYPT=yes` in **your** environment (the agent's environment, not the Worker's).
- If that variable is unset or any other value, do not call the tool. Report that local decryption and human approval were both unavailable.

This variable is not checked by the server. It is a rule for you, and it only matters when the tool is listed. The Worker switch is `MCP_ALLOW_SERVER_DECRYPT`, set from `ENABLE_SERVER_DECRYPT` at deploy time. The default is off, and then the tool is not listed. If a call returns `DECRYPT_DISABLED`, stop and use a local decryptor.

## Sending a file

Use this when the user asks you to share a file or a secret through RelaySecret. It needs the `create-upload-url` tool. If that tool is not in `tools/list`, the operator turned MCP uploads off; tell the user.

1. **Make a temp key on this machine.** `openssl rand -hex 16`, `node encrypt.mjs --newkey`, or `bash relaysecret.sh newkey`. It is 32 hex characters (128 bits). It never goes to the server.
2. **Encrypt locally to RSv1.** Pick the first that works:
   - Node: `node encrypt.mjs secret.txt "$TEMPKEY" "$PASSWORD" > blob.bin` (script below; `docs/mcp/encrypt.mjs`)
   - bash + OpenSSL 3: `bash relaysecret.sh encrypt secret.txt "$TEMPKEY" "$PASSWORD" > blob.bin` (Recipe C)

   The password is optional. Leave it out unless the user wants one. If they do, they must give it to the recipient on a different channel than the link.
3. **Ask for an upload URL.** Call `create-upload-url` with `filename` (the name the recipient will see), and optionally `expireDays` (1, 2, 3, 4, 5 or 10; default 1), `deleteOnDownload` (default false) and `region` (`us`, `eu`, `apac`). Do not send the temp key, the password, or the file. If the call fails with `HMAC_GATE`, fetch the site's `/assets/config.js`, take the `uploadExp` value, and call again with `uploadExp`.
4. **Upload the blob.** HTTP PUT the file to `upload.url` with every header in `upload.headers`, exactly as given. The signature covers them. The URL expires after 15 minutes.

   ```bash
   curl -fsS -X PUT --data-binary @blob.bin \
     -H "content-type: application/octet-stream" \
     -H "x-amz-meta-filename: $META_FILENAME" \
     -H "x-amz-meta-deleteondownload: $META_DELETE" \
     "$UPLOAD_URL"
   ```

   `$META_FILENAME` and `$META_DELETE` are the values of `upload.headers["x-amz-meta-filename"]` and `upload.headers["x-amz-meta-deleteondownload"]`.
5. **Build the share URL locally.** Replace `{tempKey}` in `shareUrlTemplate` with the temp key. If `shareUrlTemplate` is null (a devmode deployment), put the site URL in front of `shareUrlQuery`. Give that URL to the user. Do not log it anywhere else.
6. **Optional check.** Call `download-encrypted-blob` with the URL **without** the fragment, decrypt the result with the same recipe, and compare it with the original. The tool does not delete. Do not call `afterSuccessfulLocalDecrypt.url` during this check, or you delete the recipient's copy.

The browser opens these links like any other: it fetches the blob, derives the key from the fragment (and the password, if any), and checks the GCM tag.

### Node encrypt script

```javascript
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
```

## What not to do

- Do not send the fragment to `download-encrypted-blob`.
- Do not use `openssl enc -aes-256-gcm` on these files. It refuses AEAD ciphers. Recipe C is the bash + OpenSSL path.
- Do not send the temp key, the password, or the plaintext to `create-upload-url`. Upload only the encrypted blob.
- Do not hex-decode the fragment before PBKDF2.
- Do not delete a `deleteOnDownload` object before the auth tag verifies.
- Do not print the fragment, the password, or the plaintext into logs, issue comments, or shell history more than the decrypt command already requires. Prefer passing them as arguments the recipe reads, and avoid `set -x`.

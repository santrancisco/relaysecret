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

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

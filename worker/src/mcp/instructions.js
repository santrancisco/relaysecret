// instructions.js — text the MCP client shows the model at initialize time.
// The long, tested recipes live in the relaysecret://skill resource
// (docs/mcp/SKILL.md). This string is the policy the model must follow
// even if it never reads that resource.

import { MCP_DECRYPT_MAX_CIPHERTEXT_BYTES, PBKDF2_ITERATIONS } from './constants.js';

export function serverInstructions() {
  const cap = MCP_DECRYPT_MAX_CIPHERTEXT_BYTES;
  const mib = cap / (1024 * 1024);
  return [
    'RelaySecret stores client-encrypted files. The decryption key is the URL fragment (the characters after #) plus an optional password. That fragment is not a credential for this server, and this server has no accounts.',
    '',
    'Prefer the tool download-encrypted-blob. It does not take the fragment or the password. Decrypt on the machine you are running on. Read the MCP resource relaysecret://skill (resources/read) and follow its tested recipes. The KDF is PBKDF2-HMAC-SHA256, ' +
      PBKDF2_ITERATIONS +
      ' iterations, passphrase = trimmed password concatenated with the trimmed fragment (UTF-8, no separator; the fragment is a hex string used as text, not hex-decoded), then AES-256-GCM. Plain `openssl enc` cannot decrypt these blobs.',
    '',
    'download-decrypted-blob sends the fragment and the password to this server. The Worker decrypts in memory and returns plaintext. It does not log or store them, but the server operator and the platform can see the request. Do not call it unless you asked a person and they explicitly approved server-side decryption, or you are headless and the operator set RELAYSECRET_ALLOW_SERVER_DECRYPT=yes in your own environment. The skill resource states that policy in full.',
    '',
    'The server refuses to decrypt ciphertext larger than ' +
      cap +
      ' bytes (' +
      mib +
      ' MiB). When that happens, use download-encrypted-blob and decrypt locally. Objects marked delete-on-download are removed only after a successful decrypt, matching the browser. The encrypted tool does not delete; after local decryption succeeds, DELETE the URL it returns and send the headers it returns (production requires the site Origin). Do not delete if decryption fails.',
    '',
    'Never log the fragment, the password, or the plaintext. Do not put the fragment in download-encrypted-blob arguments.',
  ].join('\n');
}

// instructions.js — text the MCP client shows the model at initialize time.
// The long, tested recipes live in the relaysecret://skill resource
// (docs/mcp/SKILL.md). This string is the policy the model must follow
// even if it never reads that resource.

import { MCP_DECRYPT_MAX_CIPHERTEXT_BYTES, PBKDF2_ITERATIONS, mcpUploadAllowed, serverDecryptAllowed } from './constants.js';
import { SKILL_MD } from './skill.js';

const KDF =
  'The KDF is PBKDF2-HMAC-SHA256, ' + PBKDF2_ITERATIONS +
  ' iterations, passphrase = trimmed password concatenated with the trimmed fragment (UTF-8, no separator; the fragment is a hex string used as text, not hex-decoded), then AES-256-GCM. `openssl enc` refuses AES-GCM; on a machine with only bash and OpenSSL 3, use relaysecret.sh from the skill (Recipe C), which encrypts and decrypts with the tag checked.';

export function serverInstructions(env) {
  const cap = MCP_DECRYPT_MAX_CIPHERTEXT_BYTES;
  const mib = cap / (1024 * 1024);
  const common = [
    'RelaySecret stores client-encrypted files. The decryption key is the URL fragment (the characters after #) plus an optional password. That fragment is not a credential for this server, and this server has no accounts.',
    '',
    'Use download-encrypted-blob. It does not take the fragment or the password. Decrypt on the machine you are running on. Read the MCP resource relaysecret://skill (resources/read) and follow its tested recipes. ' + KDF,
    '',
  ];
  const upload = mcpUploadAllowed(env)
    ? [
        '',
        'To send a file: make a 32-hex temp key locally, encrypt locally to RSv1 (skill: "Sending a file"), call create-upload-url with only the filename and options, PUT the encrypted blob to the returned URL with the returned headers, then put your temp key in place of {tempKey} in shareUrlTemplate. Never send the temp key, the password, or the plaintext to this server.',
      ]
    : [
        '',
        'Uploads through MCP are turned off on this deployment. create-upload-url is not offered.',
      ];
  const tail = upload.concat([
    '',
    'Objects marked delete-on-download are removed only after a successful decrypt, matching the browser. The encrypted tool does not delete; after local decryption succeeds, DELETE the URL it returns and send the headers it returns (production requires the site Origin). Do not delete if decryption fails.',
    '',
    'Never log the fragment, the password, or the plaintext. Do not put the fragment in download-encrypted-blob arguments.',
  ]);
  if (!serverDecryptAllowed(env)) {
    return common.concat([
      'Server-side decryption is not available on this deployment. download-decrypted-blob is not offered. Do not send the fragment or the password to this server. If you have no local decryptor, tell the user; do not try the server.',
    ], tail).join('\n');
  }
  return common.concat([
    'This deployment has opted in to server-side decryption, so download-decrypted-blob is listed. It sends the fragment and the password to this server. The Worker decrypts in memory and returns plaintext. It does not log or store them, but the server operator and the platform can see the request. Do not call it unless you asked a person and they explicitly approved server-side decryption, or you are headless and the operator set RELAYSECRET_ALLOW_SERVER_DECRYPT=yes in your own environment. The skill resource states that policy in full.',
    '',
    'The server refuses to decrypt ciphertext larger than ' + cap + ' bytes (' + mib + ' MiB). When that happens, use download-encrypted-blob and decrypt locally.',
  ], tail).join('\n');
}

/** Live skill text: a one-line deployment status, then the repo skill. */
export function skillDocument(env) {
  const banner = serverDecryptAllowed(env)
    ? '> This deployment has opted in to server-side decryption. `download-decrypted-blob` is listed. Calling it sends the URL fragment and the optional password to the server, which sees the plaintext in memory. Use the local recipes below unless a person has approved the server path (or you are headless and RELAYSECRET_ALLOW_SERVER_DECRYPT=yes is set in your environment).\n\n'
    : '> Server-side decryption is not available on this deployment. `download-decrypted-blob` is not offered. Decrypt locally with the recipes below. Do not send the URL fragment or the password to the server.\n\n';
  return banner + SKILL_MD;
}

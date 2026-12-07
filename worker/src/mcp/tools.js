// tools.js — the anonymous MCP tools.
//
// create-upload-url returns the same presigned PUT as /presign/put, behind
// the same HMAC gate. The agent encrypts locally; the key never reaches us.
//
// download-encrypted-blob never derives a key and never deletes. It returns
// a short-lived presigned GET plus the header fields a local decrypt needs.
// When the object is under the decrypt cap it also inlines the ciphertext so
// an agent that cannot reach R2 directly still has the bytes.
//
// download-decrypted-blob is the explicit exception to "the Worker never
// sees plaintext". It holds the key, the password, and the plaintext only
// in memory, only under the cap, and only long enough to build the response.
// Do not log any of those. Do not add them to error messages.

import { KEY_REGEX, sanitizeFilename } from '../util/keys.js';
import { resolveRegion } from '../util/regions.js';
import { presignR2 } from '../util/sigv4.js';
import {
  MCP_DECRYPT_MAX_CIPHERTEXT_BYTES,
  MCP_DECRYPT_INFLIGHT,
  MCP_DECRYPT_RATE_PER_MIN,
  MCP_ENCRYPTED_RATE_PER_MIN,
  MCP_UPLOAD_RATE_PER_MIN,
  MCP_MAX_PASSWORD_CHARS,
  MCP_MAX_TEMPKEY_CHARS,
  PBKDF2_ITERATIONS,
  PRESIGN_GET_EXPIRES_IN,
  decryptCap,
  intEnv,
  mcpUploadAllowed,
  serverDecryptAllowed,
} from './constants.js';
import { checkHmacGate } from '../util/hmacGate.js';
import { ALLOWED_EXPIRE, mintSendPut } from '../routes/presignPut.js';
import { b64urlDecode, bytesToBase64, mimeForFilename } from './bytes.js';
import { parseShareInput } from './shareUrl.js';
import { decryptBlob, describeHeader } from './crypto.js';
import { releaseDecrypt, takeToken, tryAcquireDecrypt } from './rateLimit.js';

const KDF_NOTE =
  'PBKDF2-HMAC-SHA256, ' + PBKDF2_ITERATIONS +
  ' iterations, 32-byte key. Passphrase is UTF-8(trim(password) + trim(tempKey)) with no separator. ' +
  'tempKey is the URL fragment as a string, not hex-decoded. AES-256-GCM, 12-byte nonce, 16-byte tag appended to the ciphertext. ' +
  'Recipes: MCP resource relaysecret://skill.';

export function toolDefinitions(env) {
  const cap = MCP_DECRYPT_MAX_CIPHERTEXT_BYTES;
  const [encrypted, decrypted] = [
    {
      name: 'download-encrypted-blob',
      title: 'Download encrypted blob',
      description:
        'PREFERRED path. Fetch a RelaySecret object without the decryption key. ' +
        'Pass the share URL or the object key ({n}day/… or {n}day/{16-hex}/{64-hex}). ' +
        'Do NOT send the URL fragment, a tempKey argument, or a password — those are rejected, ' +
        'and a fragment left on the URL is discarded and never used. Keep the key on the machine that will decrypt. ' +
        'The result is JSON text with format (RSv1 or RSv2), salt, IV or base IV, filename, size, deleteOnDownload, ' +
        'a 15-minute presignedGetUrl, and ciphertextBase64 of the full blob when the object is at or under ' +
        cap + ' bytes. Above that, ciphertextBase64 is omitted and you must HTTP GET presignedGetUrl. ' +
        'Decrypt locally (see MCP resource relaysecret://skill). ' +
        'KDF: PBKDF2-HMAC-SHA256, ' + PBKDF2_ITERATIONS + ' iterations; passphrase = password + tempKey (UTF-8, no separator); AES-256-GCM. ' +
        'openssl enc alone cannot do AES-GCM; with no Node or Python use the bash + OpenSSL 3 script relaysecret.sh from the skill. ' +
        'This tool does not delete the object. If deleteOnDownload is true, after local decryption succeeds send DELETE to afterSuccessfulLocalDecrypt.url and include afterSuccessfulLocalDecrypt.headers (the site Origin). Without that header, production rejects the delete. ' +
        'Anyone who already has the unguessable object key can already download ciphertext via /presign/get.',
      inputSchema: {
        type: 'object',
        properties: {
          url: {
            type: 'string',
            description:
              'Share URL or bare object key. Strip the #fragment before sending so the decryption key never reaches the server. ' +
              'Accepted: https://host/?obj={key}&region={region}, https://host/{n}day/{hex}, or {n}day/{hex}.',
          },
          key: {
            type: 'string',
            description: 'Object key if it is not in url. Form {n}day/{64-hex} or {n}day/{16-hex}/{64-hex}.',
          },
          region: {
            type: 'string',
            description: 'us, eu, or apac. Defaults to the region in the URL, then us.',
            enum: ['us', 'eu', 'apac'],
          },
        },
      },
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    {
      name: 'download-decrypted-blob',
      title: 'Download decrypted blob (server sees the key)',
      description:
        'FALLBACK only. This sends the decryption key to the RelaySecret server. ' +
        'Pass the full share URL including the #fragment temp key, and the optional password. ' +
        'The Worker fetches the ciphertext, derives the key, and returns plaintext base64 plus filename and mime. ' +
        'The fragment, the password, and the plaintext are held only in memory for this request. They are not logged or written to R2 or KV. ' +
        'The server operator and the hosting platform can still see them. ' +
        'Do NOT call this tool unless a person explicitly approved server-side decryption after you told them the key would leave their machine, ' +
        'or you are headless and RELAYSECRET_ALLOW_SERVER_DECRYPT=yes is set in your environment (see relaysecret://skill). ' +
        'Hard cap: ' + cap + ' bytes of ciphertext (' + (cap / (1024 * 1024)) + ' MiB). ' +
        'Larger objects fail with code TOO_LARGE and are not deleted — use download-encrypted-blob and decrypt locally. ' +
        'deleteOnDownload matches the browser: the object is deleted only after decryption succeeds. A wrong password leaves it in place. ' +
        'This tool is listed only when the operator opted in (ENABLE_SERVER_DECRYPT=yes). ' +
        // url / password / tempKey are intentionally NOT annotated with x-mcp-header.
        // Those headers are mirrored by proxies and end up in access logs.
        'Never place the fragment or the password in an HTTP header.',
      inputSchema: {
        type: 'object',
        properties: {
          url: {
            type: 'string',
            description:
              'Full share URL INCLUDING the #fragment. The fragment is the temp key and is sent to the server by this tool. ' +
              'For a room file, pass the room URL (with its fragment) and also pass key and region.',
          },
          key: {
            type: 'string',
            description: 'Object key override. Required for room files, whose share URL does not contain the object key.',
          },
          region: {
            type: 'string',
            description: 'us, eu, or apac. Defaults to the region in the URL, then us.',
            enum: ['us', 'eu', 'apac'],
          },
          password: {
            type: 'string',
            description:
              'Optional sender password. Combined as trim(password)+trim(tempKey) with no separator. ' +
              'Omit when the sender set no password. This value is sent to the server.',
          },
          tempKey: {
            type: 'string',
            description:
              'Fragment temp key, only if your client strips URL fragments. Sending this exposes the key to the server.',
          },
        },
      },
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: false,
        openWorldHint: true,
      },
    },
  ];
  const upload = {
    name: 'create-upload-url',
    title: 'Create upload URL (send a file you encrypted locally)',
    description:
      'Send a file through RelaySecret. Encrypt it on your own machine FIRST (RSv1: PBKDF2-HMAC-SHA256 ' + PBKDF2_ITERATIONS +
      ' iterations over trim(password)+trim(tempKey), AES-256-GCM, layout "RSv1\\0\\0\\0\\0" || salt(16) || iv(12) || ciphertext || tag(16)). ' +
      'Recipes, including relaysecret.sh for machines with only bash and OpenSSL 3, are in MCP resource relaysecret://skill. ' +
      'Generate the temp key locally (32 hex characters, e.g. `openssl rand -hex 16`). Do NOT send the temp key, the password, or the plaintext to this tool. Only the arguments below are accepted. ' +
      'This tool returns a 15-minute presigned PUT URL, the exact headers that PUT must carry, and shareUrlTemplate. ' +
      'Upload the encrypted blob with HTTP PUT to upload.url and every header in upload.headers, then replace {tempKey} in shareUrlTemplate with your temp key and give that URL to the recipient. ' +
      'The recipient also needs the password, if you set one; send it on a different channel. ' +
      'If the deployment gates uploads, pass uploadExp (the value of window.CONFIG.uploadExp in the site\'s /assets/config.js).',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        filename: {
          type: 'string',
          description: 'Name the recipient sees. Characters outside A-Z a-z 0-9 . _ - become _.',
        },
        expireDays: {
          type: 'integer',
          description: 'Days before the object is deleted. Default 1.',
          enum: [1, 2, 3, 4, 5, 10],
        },
        deleteOnDownload: {
          type: 'boolean',
          description: 'Delete after the first successful decrypt. Default false.',
        },
        region: {
          type: 'string',
          description: 'us, eu, or apac. Default us.',
          enum: ['us', 'eu', 'apac'],
        },
        uploadExp: {
          type: 'string',
          description: 'Upload token "<unix_ts>.<hex>" when the deployment uses an HMAC gate. Not a secret: it is published in the site\'s /assets/config.js.',
        },
      },
      required: ['filename'],
    },
    annotations: {
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: true,
    },
  };
  const listed = [encrypted];
  if (mcpUploadAllowed(env)) listed.push(upload);
  if (serverDecryptAllowed(env)) listed.push(decrypted);
  return listed;
}

export class ToolFailure extends Error {
  constructor(message, code, extra) {
    super(message);
    this.code = code || 'BAD_INPUT';
    this.extra = extra || null;
  }
}

function toolText(payload, isError) {
  return {
    resultType: 'complete',
    content: [{ type: 'text', text: JSON.stringify(payload, null, 2) }],
    isError: !!isError,
  };
}

function failureResult(err) {
  const payload = {
    error: err.message,
    code: err.code || 'BAD_INPUT',
  };
  if (err.extra && typeof err.extra === 'object') {
    for (const [k, v] of Object.entries(err.extra)) payload[k] = v;
  }
  return toolText(payload, true);
}

function filenameOf(meta) {
  const name = b64urlDecode(meta.filename || '') || 'unknown-file-name';
  return name.replace(/[\r\n\0]/g, '').slice(0, 255) || 'unknown-file-name';
}

function deleteFlag(meta) {
  return (meta.deleteondownload || 'false') === 'true';
}

function objectUrl(request, region, key) {
  const u = new URL(request.url);
  u.pathname = '/obj';
  u.search = '';
  u.hash = '';
  u.searchParams.set('region', region);
  u.searchParams.set('key', key);
  return u.toString();
}

// DELETE /obj is behind the browser referer gate. An agent is not a browser,
// so the response has to name the Origin the gate already allows. That value
// is the public site origin, not a secret. devmode has no gate.
function browserOrigin(env) {
  const raw = env && env.FRONTEND_ORIGIN;
  if (!raw || raw === 'devmode') return null;
  const first = String(raw).split(',')[0].trim();
  return first || null;
}

async function readBytes(binding, key, size, cap) {
  if (size <= cap) {
    const obj = await binding.get(key);
    if (!obj) return null;
    return { bytes: new Uint8Array(await obj.arrayBuffer()), partial: false };
  }
  const obj = await binding.get(key, { range: { offset: 0, length: 48 } });
  if (!obj) return null;
  return { bytes: new Uint8Array(await obj.arrayBuffer()), partial: true };
}

function canPresign(env) {
  return !!(env && env.R2_ACCOUNT_ID && env.R2_ACCESS_KEY_ID && env.R2_SECRET_ACCESS_KEY && env.R2_ACCOUNT_ID !== 'undefined');
}

async function loadObject(env, parsed) {
  if (!parsed.key || !KEY_REGEX.test(parsed.key)) {
    throw new ToolFailure(
      'invalid object key — expected {n}day/{64-hex} or {n}day/{16-hex}/{64-hex}, via url or key',
      'BAD_INPUT'
    );
  }
  const region = resolveRegion(parsed.region, env);
  if (!region.binding) {
    throw new ToolFailure('region unavailable', 'NO_BINDING');
  }
  const head = await region.binding.head(parsed.key);
  if (!head) {
    throw new ToolFailure('object not found or expired', 'NOT_FOUND');
  }
  const meta = head.customMetadata || {};
  return {
    region,
    head,
    meta,
    filename: filenameOf(meta),
    deleteOnDownload: deleteFlag(meta),
  };
}

function assertLengths(parsed, { requireKey }) {
  if (requireKey && parsed.tempKey.length > MCP_MAX_TEMPKEY_CHARS) {
    throw new ToolFailure('temp key is too long', 'BAD_INPUT');
  }
  if (parsed.password.length > MCP_MAX_PASSWORD_CHARS) {
    throw new ToolFailure('password is too long', 'BAD_INPUT');
  }
}

export async function callTool(name, args, env, request, ip) {
  if (name === 'download-encrypted-blob') {
    const limit = intEnv(env, 'MCP_ENCRYPTED_RATE_PER_MIN', MCP_ENCRYPTED_RATE_PER_MIN, 1, 1000);
    const gate = takeToken('enc:' + ip, limit);
    if (!gate.ok) {
      const err = new ToolFailure('rate limited — retry shortly', 'RATE_LIMITED', {
        retryAfterSec: gate.retryAfterSec,
      });
      err.httpStatus = 429;
      err.retryAfterSec = gate.retryAfterSec;
      throw err;
    }
    return toolText(await encryptedBlob(args, env, request));
  }
  if (name === 'create-upload-url') {
    if (!mcpUploadAllowed(env)) {
      throw new ToolFailure('uploads through MCP are turned off on this deployment', 'UPLOAD_DISABLED');
    }
    const limit = intEnv(env, 'MCP_UPLOAD_RATE_PER_MIN', MCP_UPLOAD_RATE_PER_MIN, 1, 1000);
    const gate = takeToken('up:' + ip, limit);
    if (!gate.ok) {
      const err = new ToolFailure('rate limited — retry shortly', 'RATE_LIMITED', {
        retryAfterSec: gate.retryAfterSec,
      });
      err.httpStatus = 429;
      err.retryAfterSec = gate.retryAfterSec;
      throw err;
    }
    return toolText(await createUploadUrl(args, env));
  }
  if (name === 'download-decrypted-blob') {
    if (!serverDecryptAllowed(env)) {
      throw new ToolFailure(
        'server-side decryption is not available on this deployment. The operator did not opt in. Use download-encrypted-blob and decrypt locally. Do not send the URL fragment.',
        'DECRYPT_DISABLED'
      );
    }
    const limit = intEnv(env, 'MCP_DECRYPT_RATE_PER_MIN', MCP_DECRYPT_RATE_PER_MIN, 1, 1000);
    const gate = takeToken('dec:' + ip, limit);
    if (!gate.ok) {
      const err = new ToolFailure(
        'rate limited — server-side decryption is expensive (PBKDF2, ' + PBKDF2_ITERATIONS + ' iterations). Retry shortly or decrypt locally.',
        'RATE_LIMITED',
        { retryAfterSec: gate.retryAfterSec }
      );
      err.httpStatus = 429;
      err.retryAfterSec = gate.retryAfterSec;
      throw err;
    }
    return toolText(await decryptedBlob(args, env, request));
  }
  throw new ToolFailure('unknown tool: ' + name, 'UNKNOWN_TOOL');
}

async function encryptedBlob(args, env, request) {
  const parsed = parseShareInput(args, { keepFragment: false });
  if (parsed.sentTempKeyArg || parsed.sentPassword) {
    throw new ToolFailure(
      'download-encrypted-blob does not accept tempKey or password. Strip them and decrypt locally. The key must not be sent to this tool.',
      'KEY_NOT_ACCEPTED'
    );
  }
  assertLengths(parsed, { requireKey: false });
  const loaded = await loadObject(env, parsed);
  const cap = decryptCap(env);
  const size = loaded.head.size;
  const got = await readBytes(loaded.region.binding, parsed.key, size, cap);
  if (!got) throw new ToolFailure('object not found or expired', 'NOT_FOUND');

  let header = null;
  let format = null;
  try {
    header = describeHeader(got.bytes);
    format = header.format;
  } catch (err) {
    if (err.code !== 'BAD_FORMAT') throw err;
    header = { error: err.message };
  }

  let presignedGetUrl = null;
  if (canPresign(env) && loaded.region.bucketName) {
    try {
      const signed = await presignR2({
        method: 'GET',
        accountId: env.R2_ACCOUNT_ID,
        accessKeyId: env.R2_ACCESS_KEY_ID,
        secretAccessKey: env.R2_SECRET_ACCESS_KEY,
        bucket: loaded.region.bucketName,
        key: parsed.key,
        region: 'auto',
        expiresIn: PRESIGN_GET_EXPIRES_IN,
        signedHeaders: {},
      });
      presignedGetUrl = signed.url;
    } catch {
      // Credentials were present but signing failed. Small objects can still
      // be returned inline; large ones error below.
      presignedGetUrl = null;
    }
  }

  if (!presignedGetUrl && got.partial) {
    throw new ToolFailure(
      'object is larger than the inline cap and a presigned URL could not be minted (R2 credentials missing)',
      'PRESIGN_UNAVAILABLE',
      { size, cap }
    );
  }

  const body = {
    format,
    key: parsed.key,
    region: loaded.region.region,
    filename: loaded.filename,
    mime: mimeForFilename(loaded.filename),
    ciphertextBytes: size,
    deleteOnDownload: loaded.deleteOnDownload,
    capBytes: cap,
    presignedGetUrl,
    presignedGetExpiresIn: presignedGetUrl ? PRESIGN_GET_EXPIRES_IN : null,
    header,
    kdf: KDF_NOTE,
    fragmentDiscarded: parsed.fragmentPresent,
    ciphertextBase64: got.partial ? null : bytesToBase64(got.bytes),
    ciphertextIncluded: !got.partial,
  };
  if (loaded.deleteOnDownload) {
    const origin = browserOrigin(env);
    body.afterSuccessfulLocalDecrypt = {
      method: 'DELETE',
      url: objectUrl(request, loaded.region.region, parsed.key),
      headers: origin ? { Origin: origin } : {},
      note: 'Delete only after local decryption succeeds. A wrong password must leave the object in place, matching the browser. This tool did not delete it. In production, send headers.Origin or the delete is rejected by the same Origin check the browser passes.',
    };
  }
  if (!got.partial) {
    body.note = 'ciphertextBase64 is the full object (magic, salt, nonce, ciphertext and tag), not the AES ciphertext alone. The local recipes consume these bytes unchanged.';
  } else {
    body.note = 'Object is above capBytes, so the ciphertext is not inlined. HTTP GET presignedGetUrl (no extra headers) and decrypt locally. The header fields above were read from the first bytes.';
  }
  return body;
}

// Allow-list, so a temp key or plaintext under any argument name is refused.
// The error names no values.
const UPLOAD_ARGS = new Set(['filename', 'expireDays', 'deleteOnDownload', 'region', 'uploadExp']);

async function createUploadUrl(args, env) {
  const src = args && typeof args === 'object' ? args : {};
  if (Object.keys(src).some((k) => !UPLOAD_ARGS.has(k))) {
    throw new ToolFailure(
      'create-upload-url accepts only filename, expireDays, deleteOnDownload, region, and uploadExp. Never send the temp key, the password, or file contents. Encrypt locally and PUT only the encrypted blob.',
      'KEY_NOT_ACCEPTED'
    );
  }

  const origin = browserOrigin(env);
  if (!(await checkHmacGate(env, typeof src.uploadExp === 'string' ? src.uploadExp.trim() : ''))) {
    throw new ToolFailure(
      'this deployment requires an upload token. Pass uploadExp: the value of window.CONFIG.uploadExp in ' +
        (origin ? origin : 'the site') + '/assets/config.js.',
      'HMAC_GATE'
    );
  }

  const cleanName = sanitizeFilename(typeof src.filename === 'string' ? src.filename.trim() : '');
  if (!cleanName) throw new ToolFailure('filename required', 'BAD_INPUT');

  const expire = src.expireDays == null ? 1 : src.expireDays;
  if (!ALLOWED_EXPIRE.has(expire)) {
    throw new ToolFailure('expireDays must be one of 1, 2, 3, 4, 5, 10', 'BAD_INPUT');
  }
  if (src.deleteOnDownload != null && typeof src.deleteOnDownload !== 'boolean') {
    throw new ToolFailure('deleteOnDownload must be true or false', 'BAD_INPUT');
  }
  const deleteOnDownload = src.deleteOnDownload === true;

  const regionName = typeof src.region === 'string' && src.region ? src.region.trim().toLowerCase() : 'us';
  if (!['us', 'eu', 'apac'].includes(regionName)) {
    throw new ToolFailure('region must be us, eu, or apac', 'BAD_INPUT');
  }
  const region = resolveRegion(regionName, env);
  if (!canPresign(env) || !region.bucketName) {
    throw new ToolFailure('uploads are unavailable: R2 credentials are not configured', 'PRESIGN_UNAVAILABLE');
  }

  const minted = await mintSendPut(env, { region, expire, cleanName, deleteOnDownload });
  const query = '?obj=' + encodeURIComponent(minted.key) + '&region=' + encodeURIComponent(region.region);
  return {
    key: minted.key,
    region: region.region,
    filename: cleanName,
    expireDays: expire,
    deleteOnDownload,
    upload: {
      method: 'PUT',
      url: minted.url,
      headers: minted.signedHeaders,
      expiresIn: 900,
    },
    shareUrlTemplate: origin ? origin + '/' + query + '#{tempKey}' : null,
    shareUrlQuery: query + '#{tempKey}',
    note:
      'PUT the encrypted RSv1 blob to upload.url with exactly upload.headers, then replace {tempKey} with your temp key locally.' +
      (origin ? '' : ' No public site origin is configured (devmode): prefix shareUrlQuery with the site URL.'),
  };
}

async function decryptedBlob(args, env, request) {
  const parsed = parseShareInput(args, { keepFragment: true });
  assertLengths(parsed, { requireKey: true });
  if (!parsed.tempKey) {
    throw new ToolFailure(
      'missing temp key — pass the full share URL including the #fragment, or pass tempKey if your client strips fragments. This sends the key to the server.',
      'KEY_REQUIRED'
    );
  }
  const loaded = await loadObject(env, parsed);
  const cap = decryptCap(env);
  const size = loaded.head.size;
  if (size > cap) {
    throw new ToolFailure(
      'ciphertext is ' + size + ' bytes, over the ' + cap +
        ' byte server-decrypt cap. Use download-encrypted-blob and decrypt locally. The server will not decrypt objects larger than ' +
        (cap / (1024 * 1024)) + ' MiB.',
      'TOO_LARGE',
      { size, cap, formatHint: 'download-encrypted-blob' }
    );
  }

  const maxInFlight = intEnv(env, 'MCP_DECRYPT_INFLIGHT', MCP_DECRYPT_INFLIGHT, 1, 32);
  if (!tryAcquireDecrypt(maxInFlight)) {
    const err = new ToolFailure(
      'server is busy deriving keys — retry shortly, or decrypt locally with download-encrypted-blob',
      'BUSY'
    );
    err.httpStatus = 429;
    err.retryAfterSec = 2;
    throw err;
  }

  try {
    const obj = await loaded.region.binding.get(parsed.key);
    if (!obj) throw new ToolFailure('object not found or expired', 'NOT_FOUND');
    const bytes = new Uint8Array(await obj.arrayBuffer());
    if (bytes.length > cap) {
      throw new ToolFailure(
        'ciphertext is ' + bytes.length + ' bytes, over the ' + cap + ' byte server-decrypt cap. Use download-encrypted-blob and decrypt locally.',
        'TOO_LARGE',
        { size: bytes.length, cap }
      );
    }
    let plain;
    try {
      plain = await decryptBlob(bytes, parsed.password, parsed.tempKey);
    } catch (err) {
      if (err && (err.code === 'DECRYPT_FAILED' || err.code === 'BAD_FORMAT')) {
        throw new ToolFailure(err.message, err.code);
      }
      throw new ToolFailure('decryption failed — wrong key or password, or the blob is corrupt', 'DECRYPT_FAILED');
    }

    let deleted = false;
    if (loaded.deleteOnDownload) {
      try {
        await loaded.region.binding.delete(parsed.key);
        deleted = true;
      } catch {
        deleted = false;
      }
    }

    const payload = {
      filename: loaded.filename,
      mime: mimeForFilename(loaded.filename),
      size: plain.length,
      plaintextBase64: bytesToBase64(plain),
      deleteOnDownload: loaded.deleteOnDownload,
      deleted,
    };
    if (loaded.deleteOnDownload && !deleted) {
      payload.warning = 'Decryption succeeded but the object could not be deleted. It may still be downloadable until it expires.';
    }
    return payload;
  } finally {
    releaseDecrypt();
  }
}

export { failureResult, toolText };

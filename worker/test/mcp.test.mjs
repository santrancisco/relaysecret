// End-to-end tests for the anonymous MCP endpoint.
//
// Blobs are produced by frontend/assets/crypto.js (the same functions the
// browser uses) and decrypted three ways: the Worker fallback, the Node
// recipe in docs/mcp/decrypt.mjs, and the Python recipe in docs/mcp/decrypt.py.
// RSv1 is also checked against the bash + OpenSSL 3 script (docs/mcp/relaysecret.sh),
// in both directions, and the Node encrypt recipe (docs/mcp/encrypt.mjs). The
// upload tool is checked by encrypting locally, storing the blob under the key
// it minted, and decrypting with the browser's own decryptBlob.
//
// Run: node --test worker/test/mcp.test.mjs

import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHmac } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

import worker from '../src/index.js';
import { SKILL_MD } from '../src/mcp/skill.js';
import { skillDocument } from '../src/mcp/instructions.js';
import { MCP_DECRYPT_MAX_CIPHERTEXT_BYTES, PBKDF2_ITERATIONS, mcpUploadAllowed, serverDecryptAllowed } from '../src/mcp/constants.js';
import { KEY_REGEX, b64urlEncode } from '../src/util/keys.js';
import { encryptBlob, decryptBlob, createChunkedEncryptContext } from '../../frontend/assets/crypto.js';

const ROOT = fileURLToPath(new URL('../../', import.meta.url));
const NODE_RECIPE = join(ROOT, 'docs/mcp/decrypt.mjs');
const PY_RECIPE = join(ROOT, 'docs/mcp/decrypt.py');
const SH_RECIPE = join(ROOT, 'docs/mcp/relaysecret.sh');
const NODE_ENCRYPT = join(ROOT, 'docs/mcp/encrypt.mjs');
const SKILL_PATH = join(ROOT, 'docs/mcp/SKILL.md');

const TEMP = '00112233445566778899aabbccddeeff';
const PASS = 's3cret';
const KEY = '1day/' + 'ab'.repeat(32);
const KEY_OPEN = '2day/' + 'ba'.repeat(32);
const KEY_DOD = '1day/' + 'cd'.repeat(8) + '/' + 'ef'.repeat(32);
const KEY_BIG = '5day/' + '11'.repeat(32);

function mockBucket() {
  const store = new Map();
  return {
    store,
    async head(key) {
      const o = store.get(key);
      if (!o) return null;
      return { size: o.bytes.length, customMetadata: o.customMetadata };
    },
    async get(key, opts) {
      const o = store.get(key);
      if (!o) return null;
      let bytes = o.bytes;
      if (opts && opts.range) {
        const off = opts.range.offset || 0;
        const len = opts.range.length == null ? bytes.length - off : opts.range.length;
        bytes = bytes.subarray(off, Math.min(bytes.length, off + len));
      }
      const copy = new Uint8Array(bytes);
      return {
        size: o.bytes.length,
        customMetadata: o.customMetadata,
        async arrayBuffer() {
          return copy.buffer.slice(copy.byteOffset, copy.byteOffset + copy.byteLength);
        },
      };
    },
    async delete(key) {
      store.delete(key);
    },
    put(key, bytes, customMetadata) {
      store.set(key, { bytes: new Uint8Array(bytes), customMetadata: customMetadata || {} });
    },
  };
}

function makeEnv(bucket, extra) {
  return {
    R2_US: bucket,
    R2_EU: bucket,
    R2_APAC: bucket,
    R2_US_BUCKET: 'relaysecret-us',
    R2_EU_BUCKET: 'relaysecret-eu',
    R2_APAC_BUCKET: 'relaysecret-apac',
    R2_ACCOUNT_ID: 'acct',
    R2_ACCESS_KEY_ID: 'AKIA_TEST',
    R2_SECRET_ACCESS_KEY: 'secretsecretsecret',
    FRONTEND_ORIGIN: 'devmode',
    SEED: 'seed',
    MCP_DECRYPT_INFLIGHT: '8',
    MCP_GENERAL_RATE_PER_MIN: '1000',
    ...extra,
  };
}

async function postMcp(env, method, params, opts = {}) {
  const id = opts.id === undefined ? 1 : opts.id;
  const protocol = opts.protocol || '2025-11-25';
  const body = { jsonrpc: '2.0', method };
  if (params !== undefined) body.params = params;
  if (id !== null) body.id = id;
  const headers = {
    'Content-Type': 'application/json',
    Accept: 'application/json, text/event-stream',
    'MCP-Protocol-Version': protocol,
    ...(opts.headers || {}),
  };
  if (opts.ip) headers['CF-Connecting-IP'] = opts.ip;
  if (protocol === '2026-07-28' && !opts.omitModernHeaders) {
    headers['Mcp-Method'] = opts.mcpMethod || method;
    if (opts.mcpName) headers['Mcp-Name'] = opts.mcpName;
  }
  const res = await worker.fetch(new Request('https://api.relaysecret.test/mcp', {
    method: 'POST',
    headers,
    body: JSON.stringify(body),
  }), env);
  const text = await res.text();
  let json = null;
  if (text) {
    try { json = JSON.parse(text); } catch { json = { raw: text }; }
  }
  return { status: res.status, json, headers: res.headers };
}

function toolPayload(rpc) {
  const text = rpc.json && rpc.json.result && rpc.json.result.content && rpc.json.result.content[0].text;
  assert.equal(typeof text, 'string', JSON.stringify(rpc.json));
  return JSON.parse(text);
}

function b64ToBuf(b64) {
  return Buffer.from(b64, 'base64');
}

function runRecipe(cmd, args) {
  try {
    return execFileSync(cmd, args, { maxBuffer: 8 * 1024 * 1024 });
  } catch (err) {
    const stderr = err.stderr ? err.stderr.toString() : String(err);
    throw new Error(cmd + ' ' + args[0] + ' failed: ' + stderr);
  }
}

const WORK = mkdtempSync(join(tmpdir(), 'relaysecret-mcp-'));
let fileCount = 0;

function writeBlob(bytes) {
  const file = join(WORK, 'blob' + fileCount++ + '.bin');
  writeFileSync(file, Buffer.from(bytes));
  return file;
}

async function encryptV2(password, tempKey, plaintext) {
  const ctx = await createChunkedEncryptContext(password, tempKey, 8, plaintext.length);
  const parts = [ctx.header];
  for (let i = 0, idx = 0; i < plaintext.length; i += 8, idx++) {
    parts.push(await ctx.encryptChunk(plaintext.subarray(i, i + 8), idx));
  }
  let len = 0;
  for (const p of parts) len += p.length;
  const out = new Uint8Array(len);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

describe('anonymous MCP', { concurrency: 1 }, () => {
  const bucket = mockBucket();
  const env = makeEnv(bucket); // decrypt off, the deploy default
  const on = makeEnv(bucket, { MCP_ALLOW_SERVER_DECRYPT: 'on' });
  const samples = {};

  after(() => rmSync(WORK, { recursive: true, force: true }));

  before(async () => {
    const withPass = new TextEncoder().encode('hello from the browser');
    const noPass = new TextEncoder().encode('no password here');
    const chunked = new TextEncoder().encode('rsv2-chunks-ok'); // 14 bytes, 8-byte chunks
    samples.withPass = {
      plain: withPass,
      bytes: await encryptBlob(withPass, PASS, TEMP),
      tempKey: TEMP,
      password: PASS,
    };
    samples.noPass = {
      plain: noPass,
      bytes: await encryptBlob(noPass, '', TEMP),
      tempKey: TEMP,
      password: '',
    };
    samples.v2 = {
      plain: chunked,
      bytes: await encryptV2(PASS, TEMP, chunked),
      tempKey: TEMP,
      password: PASS,
    };
    samples.big = await encryptBlob(new Uint8Array(80), '', TEMP);

    const meta = (name, dod) => ({
      filename: b64urlEncode(name),
      deleteondownload: dod ? 'true' : 'false',
    });
    bucket.put(KEY, samples.withPass.bytes, meta('notes.txt', false));
    bucket.put(KEY_OPEN, samples.noPass.bytes, meta('messageinbrowser.txt', false));
    bucket.put(KEY_DOD, samples.withPass.bytes, meta('secret.txt', true));
    bucket.put(KEY_BIG, samples.big, meta('big.bin', true));
  });

  it('serves initialize, tools, and the skill resource without an account', async () => {
    const init = await postMcp(env, 'initialize', {
      protocolVersion: '2025-11-25',
      capabilities: {},
      clientInfo: { name: 'test', version: '0' },
    }, { ip: 'init' });
    assert.equal(init.status, 200);
    assert.equal(init.json.result.protocolVersion, '2025-11-25');
    assert.equal(init.json.result.serverInfo.name, 'relaysecret');
    assert.match(init.json.result.instructions, /download-encrypted-blob/);
    assert.match(init.json.result.instructions, /relaysecret:\/\/skill/);
    assert.match(init.json.result.instructions, /not available on this deployment/);

    const tools = await postMcp(env, 'tools/list', {}, { ip: 'init' });
    const names = tools.json.result.tools.map((t) => t.name);
    assert.deepEqual(names, ['download-encrypted-blob', 'create-upload-url']);

    const skill = await postMcp(env, 'resources/read', { uri: 'relaysecret://skill' }, { ip: 'init' });
    assert.equal(skill.json.result.contents[0].text, skillDocument(env));
    assert.match(skill.json.result.contents[0].text, /not available on this deployment/);
    assert.equal(SKILL_MD, readFileSync(SKILL_PATH, 'utf8'));
    assert.equal(MCP_DECRYPT_MAX_CIPHERTEXT_BYTES, 5 * 1024 * 1024);
    assert.equal(PBKDF2_ITERATIONS, 600_000);
    assert.ok(SKILL_MD.includes(readFileSync(NODE_RECIPE, 'utf8').trim()));
    assert.ok(SKILL_MD.includes(readFileSync(PY_RECIPE, 'utf8').trim()));
    assert.ok(SKILL_MD.includes(readFileSync(SH_RECIPE, 'utf8').trim()));
    assert.ok(SKILL_MD.includes(readFileSync(NODE_ENCRYPT, 'utf8').trim()));
    assert.match(init.json.result.instructions, /create-upload-url/);
    assert.match(SKILL_MD, /PBKDF2_ITERATIONS=600000/);
    assert.match(SKILL_MD, /RELAYSECRET_ALLOW_SERVER_DECRYPT=yes/);
    assert.match(SKILL_MD, /not available on this deployment/);
    assert.equal(serverDecryptAllowed({}), false);
    assert.equal(serverDecryptAllowed({ MCP_ALLOW_SERVER_DECRYPT: '' }), false);
    assert.equal(serverDecryptAllowed({ MCP_ALLOW_SERVER_DECRYPT: 'no' }), false);
    assert.equal(serverDecryptAllowed({ MCP_ALLOW_SERVER_DECRYPT: 'off' }), false);
    assert.equal(serverDecryptAllowed({ MCP_ALLOW_SERVER_DECRYPT: 'on' }), true);
    assert.equal(serverDecryptAllowed({ MCP_ALLOW_SERVER_DECRYPT: 'yes' }), true);
    assert.equal(mcpUploadAllowed({}), true);
    assert.equal(mcpUploadAllowed({ MCP_ALLOW_UPLOAD: 'on' }), true);
    assert.equal(mcpUploadAllowed({ MCP_ALLOW_UPLOAD: 'off' }), false);
    assert.equal(mcpUploadAllowed({ MCP_ALLOW_UPLOAD: 'no' }), false);
  });

  it('lists the decrypt tool only after an explicit opt-in', async () => {
    const init = await postMcp(on, 'initialize', {
      protocolVersion: '2025-11-25',
      capabilities: {},
      clientInfo: { name: 'test', version: '0' },
    }, { ip: 'init-on' });
    assert.match(init.json.result.instructions, /opted in/);
    assert.match(init.json.result.instructions, /5242880/);

    const tools = await postMcp(on, 'tools/list', {}, { ip: 'init-on' });
    const names = tools.json.result.tools.map((t) => t.name);
    assert.deepEqual(names, ['download-encrypted-blob', 'create-upload-url', 'download-decrypted-blob']);
    const decTool = tools.json.result.tools.find((t) => t.name === 'download-decrypted-blob');
    assert.equal(decTool.annotations.destructiveHint, true);

    const skill = await postMcp(on, 'resources/read', { uri: 'relaysecret://skill' }, { ip: 'init-on' });
    assert.equal(skill.json.result.contents[0].text, skillDocument(on));
    assert.match(skill.json.result.contents[0].text, /opted in to server-side decryption/);
  });

  it('accepts a notification and rejects GET', async () => {
    const note = await postMcp(env, 'notifications/initialized', {}, { id: null, ip: 'note' });
    assert.equal(note.status, 202);
    assert.equal(note.json, null);

    const get = await worker.fetch(new Request('https://api.relaysecret.test/mcp', {
      headers: { Accept: 'text/event-stream' },
    }), env);
    assert.equal(get.status, 405);
  });

  it('is outside the browser referer gate and still checks Origin', async () => {
    const locked = makeEnv(bucket, { FRONTEND_ORIGIN: 'https://www.relaysecret.com' });
    const presign = await worker.fetch(new Request('https://api.relaysecret.test/presign/get?region=us&key=' + KEY), locked);
    assert.equal(presign.status, 403);

    const mcp = await postMcp(locked, 'ping', {}, { ip: 'origin' });
    assert.equal(mcp.status, 200);

    const evil = await worker.fetch(new Request('https://api.relaysecret.test/mcp', {
      method: 'POST',
      headers: {
        Origin: 'https://evil.example',
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' }),
    }), locked);
    assert.equal(evil.status, 403);

    const pages = await worker.fetch(new Request('https://api.relaysecret.test/mcp', {
      method: 'POST',
      headers: {
        Origin: 'https://www.relaysecret.com',
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' }),
    }), locked);
    assert.equal(pages.status, 200);
  });

  it('requires mirrored headers on protocol 2026-07-28', async () => {
    const missing = await postMcp(env, 'tools/list', {}, {
      protocol: '2026-07-28',
      ip: 'modern-missing',
      omitModernHeaders: true,
    });
    assert.equal(missing.status, 400);
    assert.match(missing.json.error.message, /Mcp-Method/);

    const mismatch = await postMcp(env, 'tools/list', {}, {
      protocol: '2026-07-28',
      ip: 'modern-mismatch',
      mcpMethod: 'tools/call',
    });
    assert.equal(mismatch.status, 400);
    assert.equal(mismatch.json.error.code, -32020);

    const ok = await postMcp(env, 'tools/list', {}, { protocol: '2026-07-28', ip: 'modern-ok' });
    assert.equal(ok.status, 200);
    assert.equal(ok.json.result.tools.length, 2);

    const call = await postMcp(env, 'tools/call', {
      name: 'download-encrypted-blob',
      arguments: { key: KEY, region: 'us' },
    }, { protocol: '2026-07-28', mcpName: 'download-encrypted-blob', ip: 'modern-call' });
    assert.equal(call.status, 200);
    assert.equal(call.json.result.isError, false);
  });

  it('returns ciphertext and metadata without the fragment', async () => {
    const share = 'https://www.relaysecret.com/?obj=' + encodeURIComponent(KEY) + '&region=us#' + TEMP;
    const rpc = await postMcp(env, 'tools/call', {
      name: 'download-encrypted-blob',
      arguments: { url: share },
    }, { ip: 'enc' });
    assert.equal(rpc.status, 200);
    assert.equal(rpc.json.result.isError, false);
    const body = toolPayload(rpc);
    assert.equal(body.format, 'RSv1');
    assert.equal(body.key, KEY);
    assert.equal(body.filename, 'notes.txt');
    assert.equal(body.mime, 'text/plain');
    assert.equal(body.deleteOnDownload, false);
    assert.equal(body.fragmentDiscarded, true);
    assert.equal(body.ciphertextIncluded, true);
    assert.equal(body.header.saltHex.length, 32);
    assert.equal(body.header.ivHex.length, 24);
    assert.equal(body.capBytes, 5242880);
    assert.match(body.presignedGetUrl, /X-Amz-Signature=/);
    assert.match(body.presignedGetUrl, /1day/);
    const leaked = JSON.stringify({
      header: body.header,
      kdf: body.kdf,
      note: body.note,
      filename: body.filename,
      key: body.key,
    });
    assert.equal(leaked.includes(TEMP), false);
    assert.equal(leaked.includes(PASS), false);
    assert.deepEqual(b64ToBuf(body.ciphertextBase64), Buffer.from(samples.withPass.bytes));
  });

  it('rejects key material on the encrypted tool without echoing it', async () => {
    const rpc = await postMcp(env, 'tools/call', {
      name: 'download-encrypted-blob',
      arguments: { key: KEY, tempKey: TEMP, password: 'super-secret-password-value' },
    }, { ip: 'reject-key' });
    const body = toolPayload(rpc);
    assert.equal(rpc.json.result.isError, true);
    assert.equal(body.code, 'KEY_NOT_ACCEPTED');
    const dumped = JSON.stringify(rpc.json);
    assert.equal(dumped.includes(TEMP), false);
    assert.equal(dumped.includes('super-secret-password-value'), false);
    assert.equal(bucket.store.has(KEY), true);
  });

  it('round-trips RSv1 through the worker, node, python, and bash + openssl', async () => {
    const share = 'https://www.relaysecret.com/?obj=' + KEY + '&region=eu#' + TEMP;
    // region in the URL is eu, but the object lives in the shared mock bucket,
    // and resolveRegion('eu') uses R2_EU which is that same bucket.
    const dec = await postMcp(on, 'tools/call', {
      name: 'download-decrypted-blob',
      arguments: { url: share, password: '  ' + PASS + '  ' },
    }, { ip: 'dec-pass' });
    assert.equal(dec.json.result.isError, false, JSON.stringify(dec.json));
    const got = toolPayload(dec);
    assert.equal(got.filename, 'notes.txt');
    assert.equal(got.mime, 'text/plain');
    assert.equal(got.deleted, false);
    assert.deepEqual(b64ToBuf(got.plaintextBase64), Buffer.from(samples.withPass.plain));

    const file = writeBlob(samples.withPass.bytes);
    const nodeOut = runRecipe(process.execPath, [NODE_RECIPE, file, '  ' + TEMP + '  ', '  ' + PASS + '  ']);
    assert.deepEqual(nodeOut, Buffer.from(samples.withPass.plain));
    const pyOut = runRecipe('python3', [PY_RECIPE, file, TEMP, PASS]);
    assert.deepEqual(pyOut, Buffer.from(samples.withPass.plain));

    const enc = await postMcp(env, 'tools/call', {
      name: 'download-encrypted-blob',
      arguments: { key: KEY, region: 'us' },
    }, { ip: 'enc-openssl' });
    const meta = toolPayload(enc);
    const fromTool = writeBlob(b64ToBuf(meta.ciphertextBase64));
    const shOut = runRecipe('bash', [SH_RECIPE, 'decrypt', fromTool, '  ' + TEMP + '  ', '  ' + PASS + '  ']);
    assert.deepEqual(shOut, Buffer.from(samples.withPass.plain));
  });

  it('round-trips an empty password and an RSv2 blob', async () => {
    const url = 'https://files.example/' + KEY_OPEN + '#' + TEMP;
    const dec = await postMcp(on, 'tools/call', {
      name: 'download-decrypted-blob',
      arguments: { url },
    }, { ip: 'dec-empty' });
    const got = toolPayload(dec);
    assert.equal(dec.json.result.isError, false);
    assert.equal(got.filename, 'messageinbrowser.txt');
    assert.equal(got.mime, 'text/plain');
    assert.deepEqual(b64ToBuf(got.plaintextBase64), Buffer.from(samples.noPass.plain));

    const file = writeBlob(samples.noPass.bytes);
    assert.deepEqual(
      runRecipe(process.execPath, [NODE_RECIPE, file, TEMP]),
      Buffer.from(samples.noPass.plain)
    );

    bucket.put('10day/' + '22'.repeat(32), samples.v2.bytes, {
      filename: b64urlEncode('chunks.bin'),
      deleteondownload: 'false',
    });
    const v2key = '10day/' + '22'.repeat(32);
    const dec2 = await postMcp(on, 'tools/call', {
      name: 'download-decrypted-blob',
      arguments: { key: v2key, region: 'apac', tempKey: TEMP, password: PASS },
    }, { ip: 'dec-v2' });
    assert.equal(dec2.json.result.isError, false, JSON.stringify(dec2.json));
    const got2 = toolPayload(dec2);
    assert.equal(got2.mime, 'application/octet-stream');
    assert.deepEqual(b64ToBuf(got2.plaintextBase64), Buffer.from(samples.v2.plain));

    const v2file = writeBlob(samples.v2.bytes);
    assert.deepEqual(runRecipe(process.execPath, [NODE_RECIPE, v2file, TEMP, PASS]), Buffer.from(samples.v2.plain));
    assert.deepEqual(runRecipe('python3', [PY_RECIPE, v2file, TEMP, PASS]), Buffer.from(samples.v2.plain));

    const enc = await postMcp(env, 'tools/call', {
      name: 'download-encrypted-blob',
      arguments: { key: v2key, region: 'apac' },
    }, { ip: 'enc-v2' });
    const meta = toolPayload(enc);
    assert.equal(meta.format, 'RSv2');
    assert.equal(meta.header.chunkSize, 8);
    assert.equal(meta.header.totalPlaintextBytes, samples.v2.plain.length);
    assert.equal(meta.header.baseIvHex.length, 24);
  });

  it('deletes delete-on-download objects only after a successful decrypt', async () => {
    const wrong = await postMcp(on, 'tools/call', {
      name: 'download-decrypted-blob',
      arguments: {
        url: 'https://www.relaysecret.com/?obj=' + encodeURIComponent(KEY_DOD) + '&region=us#' + TEMP,
        password: 'nope',
      },
    }, { ip: 'dod-wrong' });
    assert.equal(wrong.json.result.isError, true);
    assert.equal(toolPayload(wrong).code, 'DECRYPT_FAILED');
    assert.equal(bucket.store.has(KEY_DOD), true);

    const enc = await postMcp(env, 'tools/call', {
      name: 'download-encrypted-blob',
      arguments: { key: KEY_DOD, region: 'us' },
    }, { ip: 'dod-enc' });
    const meta = toolPayload(enc);
    assert.equal(meta.deleteOnDownload, true);
    assert.equal(bucket.store.has(KEY_DOD), true);
    assert.match(meta.afterSuccessfulLocalDecrypt.url, /\/obj\?/);
    assert.match(meta.afterSuccessfulLocalDecrypt.method, /DELETE/);

    const right = await postMcp(on, 'tools/call', {
      name: 'download-decrypted-blob',
      arguments: { key: KEY_DOD, region: 'us', tempKey: TEMP, password: PASS },
    }, { ip: 'dod-right' });
    assert.equal(right.json.result.isError, false, JSON.stringify(right.json));
    const got = toolPayload(right);
    assert.equal(got.deleted, true);
    assert.equal(got.deleteOnDownload, true);
    assert.deepEqual(b64ToBuf(got.plaintextBase64), Buffer.from(samples.withPass.plain));
    assert.equal(bucket.store.has(KEY_DOD), false);
  });

  it('refuses server decrypt above the cap and still returns a presigned URL', async () => {
    const tiny = makeEnv(bucket, { MCP_DECRYPT_MAX_BYTES: '100', MCP_ALLOW_SERVER_DECRYPT: 'on' });
    const dec = await postMcp(tiny, 'tools/call', {
      name: 'download-decrypted-blob',
      arguments: { key: KEY_BIG, tempKey: TEMP },
    }, { ip: 'big-dec' });
    assert.equal(dec.json.result.isError, true);
    const err = toolPayload(dec);
    assert.equal(err.code, 'TOO_LARGE');
    assert.match(err.error, /download-encrypted-blob/);
    assert.equal(err.cap, 100);
    assert.equal(bucket.store.has(KEY_BIG), true);

    const enc = await postMcp(tiny, 'tools/call', {
      name: 'download-encrypted-blob',
      arguments: { key: KEY_BIG, region: 'us' },
    }, { ip: 'big-enc' });
    const body = toolPayload(enc);
    assert.equal(enc.json.result.isError, false, JSON.stringify(enc.json));
    assert.equal(body.ciphertextIncluded, false);
    assert.equal(body.ciphertextBase64, null);
    assert.equal(body.format, 'RSv1');
    assert.match(body.presignedGetUrl, /^https:\/\//);
    assert.equal(bucket.store.has(KEY_BIG), true, 'encrypted tool must not delete');
  });

  it('names the Origin required to delete after a local decrypt', async () => {
    const prod = makeEnv(bucket, {
      FRONTEND_ORIGIN: 'https://www.relaysecret.com,https://relaysecret.com',
    });
    const key = '3day/' + '44'.repeat(32);
    bucket.put(key, samples.withPass.bytes, {
      filename: b64urlEncode('once.txt'),
      deleteondownload: 'true',
    });
    const enc = await postMcp(prod, 'tools/call', {
      name: 'download-encrypted-blob',
      arguments: { key, region: 'us' },
    }, { ip: 'del-url' });
    const body = toolPayload(enc);
    assert.equal(body.afterSuccessfulLocalDecrypt.headers.Origin, 'https://www.relaysecret.com');
    const url = body.afterSuccessfulLocalDecrypt.url;

    const blocked = await worker.fetch(new Request(url, { method: 'DELETE' }), prod);
    assert.equal(blocked.status, 403);
    assert.equal(bucket.store.has(key), true);

    const ok = await worker.fetch(new Request(url, {
      method: 'DELETE',
      headers: body.afterSuccessfulLocalDecrypt.headers,
    }), prod);
    assert.equal(ok.status, 200);
    assert.equal(bucket.store.has(key), false);
  });

  it('hides server decrypt when unset and when explicitly off', async () => {
    for (const [label, target] of [['unset', env], ['off', makeEnv(bucket, { MCP_ALLOW_SERVER_DECRYPT: 'off' })]]) {
      const listed = await postMcp(target, 'tools/list', {}, { ip: 'off-list-' + label });
      assert.deepEqual(listed.json.result.tools.map((t) => t.name), ['download-encrypted-blob', 'create-upload-url']);
      const dec = await postMcp(target, 'tools/call', {
        name: 'download-decrypted-blob',
        arguments: { key: KEY, tempKey: TEMP, password: PASS },
      }, { ip: 'off-call-' + label });
      const body = toolPayload(dec);
      assert.equal(body.code, 'DECRYPT_DISABLED');
      assert.match(body.error, /not available on this deployment/);
      assert.equal(JSON.stringify(dec.json).includes(TEMP), false);
      assert.equal(JSON.stringify(dec.json).includes(PASS), false);
    }
    assert.equal(bucket.store.has(KEY), true);
  });

  it('rate limits server decrypt', async () => {
    const limited = makeEnv(bucket, { MCP_DECRYPT_RATE_PER_MIN: '1', MCP_ALLOW_SERVER_DECRYPT: 'yes' });
    const first = await postMcp(limited, 'tools/call', {
      name: 'download-decrypted-blob',
      arguments: { key: KEY_OPEN, tempKey: TEMP },
    }, { ip: 'rate-1' });
    assert.equal(first.json.result.isError, false);
    const second = await postMcp(limited, 'tools/call', {
      name: 'download-decrypted-blob',
      arguments: { key: KEY_OPEN, tempKey: TEMP },
    }, { ip: 'rate-1' });
    assert.equal(second.status, 429);
    assert.equal(second.json.error.data.code, 'RATE_LIMITED');
    assert.ok(Number(second.headers.get('Retry-After')) >= 1);
  });
  it('bash + openssl script encrypts for the browser and refuses bad input without output', async () => {
    for (const size of [0, 1, 15, 16, 17, 33, 1000]) {
      const plain = Buffer.alloc(size);
      for (let i = 0; i < size; i++) plain[i] = (i * 31 + size) & 0xff;
      const input = join(WORK, 'p' + size);
      writeFileSync(input, plain);
      for (const pw of ['', 'pá ss']) {
        const blob = runRecipe('bash', [SH_RECIPE, 'encrypt', input, TEMP, pw]);
        const back = await decryptBlob(new Uint8Array(blob), pw, TEMP);
        assert.deepEqual(Buffer.from(back), plain, 'size ' + size);
        const browserBlob = writeBlob(await encryptBlob(new Uint8Array(plain), pw, TEMP));
        assert.deepEqual(runRecipe('bash', [SH_RECIPE, 'decrypt', browserBlob, TEMP, pw]), plain);
      }
    }
    const good = writeBlob(samples.withPass.bytes);
    const tampered = Buffer.from(samples.withPass.bytes);
    tampered[40] ^= 1;
    const bad = writeBlob(tampered);
    for (const [file, pw] of [[good, 'wrong'], [bad, PASS], [writeBlob(samples.v2.bytes), PASS]]) {
      let res;
      try {
        res = execFileSync('bash', [SH_RECIPE, 'decrypt', file, TEMP, pw], { stdio: ['ignore', 'pipe', 'pipe'] });
      } catch (err) {
        res = err;
      }
      assert.equal(res.status, 1);
      assert.equal(res.stdout.length, 0);
    }
    const key = runRecipe('bash', [SH_RECIPE, 'newkey']).toString().trim();
    assert.match(key, /^[0-9a-f]{32}$/);
  });

  it('creates an upload URL without key material, and the browser opens what an agent uploads', async () => {
    const prod = makeEnv(bucket, { FRONTEND_ORIGIN: 'https://www.relaysecret.com,https://relaysecret.com' });
    const res = await postMcp(prod, 'tools/call', {
      name: 'create-upload-url',
      arguments: { filename: 'db creds.txt', expireDays: 3, deleteOnDownload: true, region: 'eu' },
    }, { ip: 'up-1' });
    assert.equal(res.json.result.isError, false, JSON.stringify(res.json));
    const up = toolPayload(res);
    assert.match(up.key, KEY_REGEX);
    assert.match(up.key, /^3day\//);
    assert.equal(up.region, 'eu');
    assert.equal(up.filename, 'db_creds.txt');
    assert.equal(up.upload.method, 'PUT');
    assert.match(up.upload.url, /^https:\/\/acct\.r2\.cloudflarestorage\.com\/relaysecret-eu\//);
    assert.deepEqual(up.upload.headers, {
      'content-type': 'application/octet-stream',
      'x-amz-meta-filename': b64urlEncode('db_creds.txt'),
      'x-amz-meta-deleteondownload': 'true',
    });
    assert.equal(up.shareUrlTemplate,
      'https://www.relaysecret.com/?obj=' + encodeURIComponent(up.key) + '&region=eu#{tempKey}');

    // The agent encrypts locally (bash script and Node script) and PUTs the
    // blob. Simulate R2 storing it with the signed metadata headers.
    const secret = Buffer.from('user=admin\npass=hunter2\n');
    const input = join(WORK, 'secret.txt');
    writeFileSync(input, secret);
    for (const recipe of [['bash', SH_RECIPE, 'encrypt'], [process.execPath, NODE_ENCRYPT]]) {
      const blob = runRecipe(recipe[0], [...recipe.slice(1), input, TEMP, PASS]);
      bucket.put(up.key, blob, {
        filename: up.upload.headers['x-amz-meta-filename'],
        deleteondownload: up.upload.headers['x-amz-meta-deleteondownload'],
      });
      const share = up.shareUrlTemplate.replace('{tempKey}', TEMP);
      const hash = share.indexOf('#');
      const dl = await postMcp(prod, 'tools/call', {
        name: 'download-encrypted-blob',
        arguments: { url: share.slice(0, hash) },
      }, { ip: 'up-dl' });
      const body = toolPayload(dl);
      assert.equal(body.filename, 'db_creds.txt');
      assert.equal(body.deleteOnDownload, true);
      const plain = await decryptBlob(new Uint8Array(b64ToBuf(body.ciphertextBase64)), PASS, share.slice(hash + 1));
      assert.deepEqual(Buffer.from(plain), secret);
    }
    bucket.delete(up.key);

    // devmode has no public origin: only the query part is returned.
    const dev = toolPayload(await postMcp(env, 'tools/call', {
      name: 'create-upload-url',
      arguments: { filename: 'a.txt' },
    }, { ip: 'up-2' }));
    assert.equal(dev.shareUrlTemplate, null);
    assert.match(dev.shareUrlQuery, /^\?obj=1day%2F[0-9a-f]{64}&region=us#\{tempKey\}$/);
    assert.equal(dev.upload.headers['x-amz-meta-deleteondownload'], 'false');
  });

  it('refuses key material, bad options, a missing gate token, and a disabled switch', async () => {
    for (const extra of [{ tempKey: TEMP }, { password: PASS }, { passphrase: PASS }, { url: 'https://x/#' + TEMP }, { content: 'hunter2' }]) {
      const res = await postMcp(env, 'tools/call', {
        name: 'create-upload-url',
        arguments: { filename: 'a.txt', ...extra },
      }, { ip: 'up-key' });
      const body = toolPayload(res);
      assert.equal(body.code, 'KEY_NOT_ACCEPTED');
      const raw = JSON.stringify(res.json);
      assert.equal(raw.includes(TEMP) || raw.includes(PASS) || raw.includes('hunter2'), false);
    }
    for (const args of [{}, { filename: 'a', expireDays: 7 }, { filename: 'a', expireDays: '3' }, { filename: 'a', expireDays: true }, { filename: 'a', region: 'mars' }, { filename: 'a', deleteOnDownload: 'yes' }]) {
      const body = toolPayload(await postMcp(env, 'tools/call', { name: 'create-upload-url', arguments: args }, { ip: 'up-bad' }));
      assert.equal(body.code, 'BAD_INPUT', JSON.stringify(args));
    }

    const gated = makeEnv(bucket, { HMAC_SECRET: 'gate-secret', FRONTEND_ORIGIN: 'https://www.relaysecret.com' });
    const denied = toolPayload(await postMcp(gated, 'tools/call', {
      name: 'create-upload-url', arguments: { filename: 'a.txt' },
    }, { ip: 'up-gate' }));
    assert.equal(denied.code, 'HMAC_GATE');
    assert.match(denied.error, /https:\/\/www\.relaysecret\.com\/assets\/config\.js/);
    const ts = String(Math.floor(Date.now() / 1000) + 3600);
    const token = ts + '.' + createHmac('sha256', 'gate-secret').update(ts).digest('hex');
    const allowed = await postMcp(gated, 'tools/call', {
      name: 'create-upload-url', arguments: { filename: 'a.txt', uploadExp: token },
    }, { ip: 'up-gate' });
    assert.equal(allowed.json.result.isError, false, JSON.stringify(allowed.json));

    const off = makeEnv(bucket, { MCP_ALLOW_UPLOAD: 'off' });
    const listed = await postMcp(off, 'tools/list', {}, { ip: 'up-off' });
    assert.deepEqual(listed.json.result.tools.map((t) => t.name), ['download-encrypted-blob']);
    const init = await postMcp(off, 'initialize', {
      protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 't', version: '0' },
    }, { ip: 'up-off' });
    assert.match(init.json.result.instructions, /Uploads through MCP are turned off/);
    const call = toolPayload(await postMcp(off, 'tools/call', {
      name: 'create-upload-url', arguments: { filename: 'a.txt' },
    }, { ip: 'up-off' }));
    assert.equal(call.code, 'UPLOAD_DISABLED');
  });

  it('rate limits upload URLs', async () => {
    const limited = makeEnv(bucket, { MCP_UPLOAD_RATE_PER_MIN: '1' });
    const first = await postMcp(limited, 'tools/call', { name: 'create-upload-url', arguments: { filename: 'a' } }, { ip: 'up-rate' });
    assert.equal(first.json.result.isError, false);
    const second = await postMcp(limited, 'tools/call', { name: 'create-upload-url', arguments: { filename: 'a' } }, { ip: 'up-rate' });
    assert.equal(second.status, 429);
  });
});

# MCP endpoint

RelaySecret's Worker serves an anonymous MCP server at `POST /mcp` so an agent can retrieve a share without an account. The browser upload and download path is unchanged: the Worker still only mints presigned URLs, and the Pages app still keeps the decryption key in the URL fragment.

This document is the operator and reviewer view. The text an agent should follow is [mcp/SKILL.md](mcp/SKILL.md), also served as the MCP resource `relaysecret://skill`.

## Endpoint

Streamable HTTP, one JSON-RPC message per POST, JSON response (not a long-lived SSE stream). No `Authorization` header, no session id, no Cloudflare Access in front unless you add it yourself.

```json
{
  "mcpServers": {
    "relaysecret": {
      "url": "https://api.relaysecret.com/mcp"
    }
  }
}
```

Against `wrangler dev`:

```json
{
  "mcpServers": {
    "relaysecret": {
      "url": "http://127.0.0.1:8787/mcp"
    }
  }
}
```

`GET` and `DELETE` return 405. Notifications return 202. Protocol versions `2025-03-26`, `2025-06-18`, `2025-11-25`, and `2026-07-28` are accepted. A `2026-07-28` client must send `MCP-Protocol-Version`, `Mcp-Method`, and `Mcp-Name` (on tool calls and resource reads) matching the body.

`/mcp` does not use the browser referer gate. Agents do not send the Pages `Origin`. A request with no `Origin` is allowed. A browser `Origin` must be the Worker itself, a configured `FRONTEND_ORIGIN`, localhost, or listed in `MCP_ALLOWED_ORIGINS` (use `*` to allow any). `FRONTEND_ORIGIN=devmode` allows every origin, matching the rest of the Worker.

## Tools

### `download-encrypted-blob` (preferred)

Input is a share URL or an object key, plus an optional region. The fragment is not required. If the caller sends `tempKey` or `password`, the call is rejected and those values are not echoed. A fragment left on the URL is discarded.

The response is JSON text:

- format (`RSv1` or `RSv2`), salt, IV or base IV, and the byte layout
- filename, guessed mime, size, `deleteOnDownload`
- `ciphertextBase64` — the full object, when it is at or under the 5 MiB cap
- `presignedGetUrl` — the same bytes, 15-minute SigV4 GET, for anything larger (and also for small objects)
- when `deleteOnDownload` is set, `afterSuccessfulLocalDecrypt.url` to `DELETE` after the local auth tag verifies, plus `headers` (the site `Origin` production requires on `DELETE /obj`)

The Worker does not delete on this path. It cannot tell whether the agent's local decrypt succeeded. That matches the browser, which deletes only after a successful decrypt. `DELETE /obj` stays behind the browser Origin check. The tool names the Origin to send because an agent is not a browser. Curl can already spoof that header; a web page cannot.

Object keys are already unguessable, and `GET /presign/get` is already unauthenticated. This tool does not widen who can fetch ciphertext. It widens convenience: parsed headers, an inline copy under the cap, and a delete URL.

### `download-decrypted-blob` (fallback, opt-in)

Off by default. `deploy/config.example.env` sets `ENABLE_SERVER_DECRYPT=no`, and `deploy.sh` writes `MCP_ALLOW_SERVER_DECRYPT=off`. The tool is then omitted from `tools/list`. `initialize` instructions and the skill resource say server-side decryption is not available on this deployment. A call still returns `DECRYPT_DISABLED` and does not read the object.

Set `ENABLE_SERVER_DECRYPT=yes` to list the tool. Input is the full share URL including `#fragment`, and the optional password. The Worker reads the ciphertext from the R2 binding, runs the same PBKDF2 + AES-GCM as `frontend/assets/crypto.js`, and returns `plaintextBase64`, filename, and mime.

The fragment, the password, and the plaintext exist only in that request's memory. They are not written to R2, KV, or logs. The response is `Cache-Control: no-store`. The tool schemas do not mark those fields as `x-mcp-header`, because MCP clients would copy them into HTTP headers and proxies would log them.

This is still a real exposure. Whoever operates the Worker, and whoever can read the request on the platform, can see the key and the file. Agents must ask a person first. The question has to say that the key will be sent to the server. A headless agent may call the tool only when its own environment has `RELAYSECRET_ALLOW_SERVER_DECRYPT=yes`. The server does not check that variable. It is an instruction in the skill.

`deleteOnDownload` matches the browser: the object is deleted only after decryption succeeds. A wrong password or a blob over the cap leaves it in place.

## The 5 MiB cap

`MCP_DECRYPT_MAX_CIPHERTEXT_BYTES` in `worker/src/mcp/constants.js` is **5242880** (5 MiB). `MCP_DECRYPT_MAX_BYTES` may lower it. It cannot raise it.

Why 5 MiB:

- The thing we are bounding is how much plaintext sits in Worker memory and in the JSON response, not CPU. PBKDF2 is 600000 iterations either way.
- Notes, credentials, and small documents fit. The browser will encrypt up to 2 GB (RSv1 under 500 MB, RSv2 above that). The server should not take that job.
- 5 MiB of ciphertext is about 6.7 MiB of base64, which a single JSON response can carry. Past that, the encrypted tool returns a presigned URL and the agent decrypts locally, which is the path that already scales.
- The frontend only writes RSv2 above 500 MB, so every real RSv2 object hits the cap and must be decrypted locally. The server still implements RSv2 decrypt for a small blob, so the format is covered by tests.

Over the cap the tool returns `TOO_LARGE` and names `download-encrypted-blob`. It does not delete the object.

## Local decrypt

Tested recipes, copied into the skill and checked by `worker/test/mcp.test.mjs`:

- `docs/mcp/decrypt.mjs` — Node.js `node:crypto` only. PBKDF2-HMAC-SHA256, 600000 iterations, then AES-256-GCM with the tag split off the end. Handles RSv1 and RSv2.
- `docs/mcp/decrypt.py` — the same, via the `cryptography` package. Python's hashlib can do PBKDF2, but the stdlib has no AES-GCM.
- `openssl kdf` (digest SHA-256, `iter:600000`, `hexpass` = hex of the UTF-8 passphrase, `hexsalt` = the header salt) plus `node decrypt.mjs --key-hex`. `hexpass` is not the temp key. It is hex(`password + tempKey`).

`openssl enc` is not a recipe. Its AES-GCM mode does not accept this WebCrypto layout (12-byte nonce, 16-byte tag appended).

Passphrase is `trim(password) + trim(tempKey)` as UTF-8, with no separator. The temp key is the fragment string. It is not hex-decoded before PBKDF2. An empty password means the passphrase is the fragment alone. RSv2 chunk `i` uses the base IV with the last four bytes XOR the little-endian index. Same key for every chunk.

## Abuse limits

Each isolate keeps a one-minute counter: 8 server decrypts, 60 encrypted downloads, 120 other MCP calls, per `CF-Connecting-IP`. A second counter allows 4 decrypts in flight on that isolate. `MCP_DECRYPT_RATE_PER_MIN`, `MCP_ENCRYPTED_RATE_PER_MIN`, and `MCP_DECRYPT_INFLIGHT` override those. This is not a global limit. Cloudflare runs many isolates, and the counter resets when an isolate dies.

600000 iterations of PBKDF2 is the expensive part, and it does not depend on file size. An open decrypt tool is a CPU sink if someone scripts it. On the Workers free plan the CPU budget is far below one derivation, so the decrypt tool will fail there even for a tiny file. Paid Workers (and `wrangler dev`) can finish it. That is why the tool is opt-in, and why a deployment that turns it on should put a WAF or rate-limiting rule on `POST /mcp`. The encrypted tool does not do PBKDF2 and stays available either way.

There is no rate-limit binding in this project. Adding one would be a new Cloudflare product binding, not a use of R2 or KV. KV is the wrong shape for a counter (one write per second per key, eventual consistency).

## What this does not change

- Browser uploads and downloads still go straight to R2. The fragment is still not sent as part of those requests.
- Object keys, lifecycle prefixes, regions, and `deleteOnDownload` metadata are the same.
- No npm dependency was added. The Worker is still plain ES modules. WebCrypto does the server decrypt, which is the same API the browser uses.

## Tests

```bash
node --test worker/test/mcp.test.mjs
```

The test encrypts with `frontend/assets/crypto.js`, stores the blob in an in-memory R2, calls both tools through the Worker's `fetch`, and checks the Node, Python, and openssl recipes against that blob. It covers decrypt both off (the default: tool hidden, `DECRYPT_DISABLED`, instructions and skill say it is not available) and on. It also checks the cap, the delete-on-download rule (no delete on a bad password, no delete from the encrypted tool, delete after a good server decrypt), the Origin header on that delete, the referer-gate exemption, and that a fragment sent to the encrypted tool is not echoed.

`worker/src/mcp/skill.js` is a byte copy of [mcp/SKILL.md](mcp/SKILL.md) so the Worker can serve the skill without a bundler text import. The test fails if the two differ. After editing the markdown, rewrite the JS export with `JSON.stringify` of the file.

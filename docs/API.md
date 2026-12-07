# RelaySecret Worker API Contract

All endpoints live on the Worker (deployed at e.g. `https://api.relaysecret.com`). Pages frontend is served from `https://www.relaysecret.com`.

On the browser routes the Worker **never sees plaintext**. Encryption and decryption are done in the browser with WebCrypto. Those routes:
1. Mint short-lived **SigV4 presigned R2 URLs** so the client can PUT/GET encrypted blobs directly against R2's S3-compatible endpoint.
2. Proxy VirusTotal SHA-1 lookups (so the API key stays server-side).
3. Store and fetch encrypted clipboard blobs in KV.
4. Delete an object when the browser asks.

`POST /mcp` can decrypt one size-capped object in memory, but only when the operator opted in (`MCP_ALLOW_SERVER_DECRYPT=on`, set from `ENABLE_SERVER_DECRYPT=yes` at deploy). The default is off: the tool is not listed. Details: [MCP.md](MCP.md).

## R2 key layout (unchanged from the AWS version)

```
{n}day/{64-hex}                        # single-recipient send
{n}day/{tunnelHash}/{64-hex}           # room / tunnel mode (n is always 1)
```

`n ∈ {1,2,3,4,5,10}` — used by R2 lifecycle rules to auto-expire objects by prefix.
`tunnelHash` = first 16 chars of SHA-256(tunnelName) — avoids leaking room names into R2 listings.
`64-hex` = SHA-256 of (seed + timestamp + 256 crypto-random bits). Collision-free.

## Regions

Three R2 buckets, one per jurisdiction, selected by `?region=` query param:

| Param | R2 bucket binding | R2 location hint |
|-------|-------------------|------------------|
| `us`  | `R2_US`           | `wnam` (Western North America) |
| `eu`  | `R2_EU`           | `eeur` (Eastern Europe) |
| `apac`| `R2_APAC`         | `apac` (Asia-Pacific) |

Default region is `us` if `region` is missing or unknown.

## Endpoints

### `GET /presign/put?region=X&expire=N&filename=F&deleteOnDownload=B`
Returns a SigV4 presigned R2 PUT URL plus the object key.

- `region`: one of `us|eu|apac`
- `expire`: one of `1|2|3|4|5|10` (days, maps to lifecycle prefix)
- `filename`: plaintext filename (kept in object metadata, never in the URL)
- `deleteOnDownload`: `true|false`

Response:
```json
{
  "url": "https://<account>.r2.cloudflarestorage.com/<bucket>/1day/<hex>?X-Amz-...",
  "key": "1day/<hex>",
  "region": "us",
  "requiredHeaders": {
    "x-amz-meta-filename": "<b64url(filename)>",
    "x-amz-meta-deleteondownload": "true",
    "content-type": "application/octet-stream"
  }
}
```

Client must PUT the ciphertext with **exactly** those headers. Max body 2 GB, enforced client-side.

### `GET /presign/tunnel-put?region=X&tunnel=NAME&filename=F&deleteOnDownload=B`
Same as `/presign/put` but key is scoped under `1day/<tunnelHash>/...`. Always 1-day expiry.

### `GET /presign/get?region=X&key=KEY`
Returns a short-lived (1h) presigned R2 GET URL + file metadata.

Response:
```json
{
  "url": "https://...?X-Amz-...",
  "key": "1day/<hex>",
  "objsize": 12345,
  "objname": "photo.png",
  "deleteondownload": false
}
```

### `GET /tunnel/list?region=X&tunnel=NAME`
Lists objects under `1day/<tunnelHash>/`. Uses R2 binding `list()` server-side with full pagination. Returns at most 200 objects; `truncated: true` when more exist.

Response:
```json
{
  "objects": [{ "key": "...", "objsize": 1234, "objname": "photo.png", "deleteondownload": false }],
  "truncated": false
}
```

### `DELETE /obj?region=X&key=KEY`
Deletes the object via R2 binding. Simpler than presigning a DELETE.

### `GET /sha1/:hash`
Proxies VirusTotal v3 `GET /api/v3/files/{id}` for the given SHA-1. API key stays in Worker secret. Returns `{sha1, positives, total, vtlink, detect, error}`.

`positives` is the sum of `malicious` + `suspicious` engines from `last_analysis_stats`. `total` is the sum of all engine counts. `vtlink` points to the VirusTotal GUI page for the file (using the SHA-256 returned by the v3 API). If the file is unknown to VirusTotal (HTTP 404 from upstream), `positives` and `total` are `0` and `detect` is `false`.

### `POST /clipboard/:id` — body `{"data": "<hex>"}`
Stores ciphertext in KV under the given clipboard id with a TTL of 1 day.

### `GET /clipboard/:id`
Returns `{"data": "<hex>"}` or 404.

### `POST /mcp`
Anonymous Streamable HTTP MCP endpoint. No account, no `Authorization` header, and it is **not** subject to the browser referer gate (agents do not send the Pages origin). `GET` and `DELETE` return 405. A notification (no `id`) returns 202 with an empty body. A request returns one JSON-RPC object (`Content-Type: application/json`).

Supported protocol versions: `2025-03-26`, `2025-06-18`, `2025-11-25`, `2026-07-28`. Clients speaking `2026-07-28` must send `MCP-Protocol-Version`, `Mcp-Method`, and (on `tools/call` and `resources/read`) `Mcp-Name`, and those headers must match the body. There is no session id.

Send `Accept: application/json, text/event-stream`. The server answers with JSON, not an SSE stream.

Tools:

- `download-encrypted-blob` — `{ url? , key? , region? }`. Returns JSON text: format, salt, IV or base IV, filename, mime, size, `deleteOnDownload`, a 15-minute `presignedGetUrl`, and `ciphertextBase64` of the full blob when the object is at or under the 5 MiB cap. The URL fragment, `tempKey`, and `password` are not accepted. If `deleteOnDownload` is true the result includes `afterSuccessfulLocalDecrypt.url` (`DELETE /obj?...`) and `headers` (the site `Origin` production requires on that route) for the agent to call **after** local decryption succeeds.
- `create-upload-url` — `{ filename, expireDays?, deleteOnDownload?, region?, uploadExp? }`. Listed unless `MCP_ALLOW_UPLOAD` is `off`/`no`/`false`/`0`. Same HMAC gate as `/presign/put`: when `HMAC_SECRET` is set, pass `uploadExp` (published in the site's `/assets/config.js`) or get tool error `HMAC_GATE`. Any other argument (so any attempt to send `tempKey`, `password`, or file contents) is rejected with `KEY_NOT_ACCEPTED`, and no value is echoed. Returns `{ key, region, filename, expireDays, deleteOnDownload, upload: { method: 'PUT', url, headers, expiresIn }, shareUrlTemplate, shareUrlQuery, note }`. `shareUrlTemplate` is `https://{site}/?obj={key}&region={region}#{tempKey}`, or null in devmode. The agent PUTs its locally encrypted RSv1 blob with exactly `upload.headers`, then fills in `{tempKey}` itself. 20 calls per minute per IP per isolate (`MCP_UPLOAD_RATE_PER_MIN`).
- `download-decrypted-blob` — listed only when `MCP_ALLOW_SERVER_DECRYPT` is `on`/`yes`/`true`/`1`. Otherwise it is omitted from `tools/list`, and a call returns tool error `DECRYPT_DISABLED` without reading the object. When enabled: `{ url, key?, region?, password?, tempKey? }`. The fragment (or `tempKey`) is required. Returns `{ filename, mime, size, plaintextBase64, deleteOnDownload, deleted }`. Refuses ciphertext larger than 5242880 bytes with tool error `TOO_LARGE` (the object is left in place). Wrong key returns `DECRYPT_FAILED` and does not delete. `deleteOnDownload` objects are deleted only after decryption succeeds.

Resource `relaysecret://skill` is the agent skill ([mcp/SKILL.md](mcp/SKILL.md)) with a one-line banner that says whether this deployment opted in. `initialize.instructions` says the same thing. When decrypt is off, both tell the agent to use the local path.

Operator switches (Worker env):

| Variable | Effect |
| --- | --- |
| `MCP_ALLOW_SERVER_DECRYPT` | Unset or anything other than `on`/`yes`/`true`/`1` hides `download-decrypted-blob`. `deploy.sh` sets `on` or `off` from `ENABLE_SERVER_DECRYPT` (default `no`). |
| `MCP_ALLOW_UPLOAD` | `off`/`no`/`false`/`0` hides `create-upload-url`. Unset means on. `deploy.sh` sets it from `ENABLE_MCP_UPLOAD` (default `yes`). |
| `MCP_DECRYPT_MAX_BYTES` | Lowers the 5 MiB ceiling. Values above 5242880 are clamped. |
| `MCP_ALLOWED_ORIGINS` | Extra browser `Origin` values allowed to call `/mcp`, or `*` . Requests with no `Origin` are always allowed. Ignored when `FRONTEND_ORIGIN=devmode`. |

`/mcp` is unauthenticated. Possession of the object key is the same capability as `GET /presign/get` today. Server-side plaintext exists only after opt-in, and only under the cap.

### `OPTIONS /*`
CORS preflight. `Access-Control-Allow-Origin` is pinned to the configured frontend origin (e.g. `https://www.relaysecret.com`) in prod, `*` in dev. `OPTIONS /mcp` is handled by the MCP route and allows `*`.

## Error shape

```json
{ "error": "human readable", "code": "SHORT_CODE" }
```

Status codes: `400` bad input, `403` referer/origin mismatch, `404` not found, `500` internal.

## Referer check

In prod, the Worker rejects any request whose `Origin` or `Referer` does not start with the configured frontend URL, matching the original Lambda's behaviour. Dev mode disables this.

## Secrets / bindings (wrangler.toml)

Bindings:
- `R2_US`, `R2_EU`, `R2_APAC` — R2 bucket bindings
- `CLIPBOARD_KV` — KV namespace

Secrets (via `wrangler secret put`):
- `R2_ACCESS_KEY_ID`, `R2_SECRET_ACCESS_KEY` — R2 S3-compatible credentials (used only for SigV4 presigning)
- `R2_ACCOUNT_ID` — Cloudflare account id (used to build the R2 S3 endpoint URL)
- `VT_API_KEY` — VirusTotal API key (or `"none"` to disable)
- `HMAC_SECRET` — optional time-bound HMAC gate (`"none"` to disable)
- `FRONTEND_ORIGIN` — e.g. `https://www.relaysecret.com`, or a comma-separated list `https://www.relaysecret.com,https://relaysecret.com` to allow multiple origins (or `"devmode"` to disable the gate)
- `SEED` — random string used to salt object-key generation

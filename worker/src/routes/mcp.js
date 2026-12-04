// mcp.js — anonymous Streamable HTTP MCP endpoint at POST /mcp.
//
// Stateless on purpose: no session id, no SSE stream, no account. A client
// POSTs one JSON-RPC message and gets one JSON object back (or 202 for a
// notification). Protocol versions 2025-03-26 through 2026-07-28 are
// accepted. 2026-07-28 clients must send MCP-Protocol-Version, Mcp-Method,
// and (for tools/call and resources/read) Mcp-Name, and those headers must
// match the body so a proxy cannot route on a different tool than we run.
//
// The decryption key is never written to a header. Tool schemas do not use
// x-mcp-header for url, password, or tempKey.

import { SKILL_MD } from '../mcp/skill.js';
import { serverInstructions } from '../mcp/instructions.js';
import {
  MCP_LATEST_PROTOCOL,
  MCP_MAX_BODY_BYTES,
  MCP_MODERN_PROTOCOL,
  MCP_PROTOCOL_VERSIONS,
  MCP_GENERAL_RATE_PER_MIN,
  intEnv,
} from '../mcp/constants.js';
import { clientIp, takeToken } from '../mcp/rateLimit.js';
import { callTool, failureResult, toolDefinitions, ToolFailure } from '../mcp/tools.js';

const SKILL_URI = 'relaysecret://skill';
const SUPPORTED = new Set(MCP_PROTOCOL_VERSIONS);

function corsHeaders(extra) {
  return {
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Headers':
      'Content-Type, Accept, MCP-Protocol-Version, MCP-Session-Id, Mcp-Method, Mcp-Name, Last-Event-ID',
    'Access-Control-Allow-Methods': 'POST, GET, DELETE, OPTIONS',
    'Access-Control-Expose-Headers': 'MCP-Protocol-Version, Retry-After',
    'Cache-Control': 'no-store',
    ...(extra || {}),
  };
}

function jsonResponse(status, body, extra) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'Content-Type': 'application/json',
      ...corsHeaders(extra),
    },
  });
}

function rpcError(id, code, message, status, data, extraHeaders) {
  const error = { code, message };
  if (data) error.data = data;
  const body = { jsonrpc: '2.0', error };
  if (id !== undefined) body.id = id;
  return jsonResponse(status, body, extraHeaders);
}

function rpcOk(id, result, extraHeaders) {
  return jsonResponse(200, { jsonrpc: '2.0', id, result }, extraHeaders);
}

function originAllowed(request, env) {
  const origin = request.headers.get('Origin');
  if (!origin) return true;
  const frontend = env && env.FRONTEND_ORIGIN;
  if (!frontend || frontend === 'devmode') return true;
  const extra = String((env && env.MCP_ALLOWED_ORIGINS) || '');
  const pieces = extra.split(',').map((s) => s.trim()).filter(Boolean);
  if (pieces.includes('*')) return true;
  const allowed = new Set(pieces);
  for (const part of String(frontend).split(',')) {
    const t = part.trim();
    if (t && t !== 'devmode') allowed.add(t);
  }
  try {
    allowed.add(new URL(request.url).origin);
  } catch {
    /* ignore bad request url */
  }
  if (/^https?:\/\/(localhost|127\.0\.0\.1|\[::1\])(:\d+)?$/i.test(origin)) return true;
  return allowed.has(origin);
}

function decodeHeaderValue(value) {
  if (typeof value !== 'string') return '';
  if (value.startsWith('=?base64?') && value.endsWith('?=')) {
    try {
      const b64 = value.slice('=?base64?'.length, -2);
      const bin = atob(b64);
      const bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
      return new TextDecoder().decode(bytes);
    } catch {
      return null;
    }
  }
  return value;
}

function bodyProtocol(msg) {
  if (!msg || typeof msg !== 'object' || !msg.params || typeof msg.params !== 'object') return null;
  if (msg.method === 'initialize' && typeof msg.params.protocolVersion === 'string') {
    return msg.params.protocolVersion;
  }
  const meta = msg.params._meta;
  if (meta && typeof meta === 'object' && typeof meta['io.modelcontextprotocol/protocolVersion'] === 'string') {
    return meta['io.modelcontextprotocol/protocolVersion'];
  }
  return null;
}

function negotiate(request, msg) {
  const header = request.headers.get('MCP-Protocol-Version');
  const fromBody = bodyProtocol(msg);
  if (header && fromBody && header !== fromBody) {
    return {
      error: rpcError(
        msg && msg.id !== undefined ? msg.id : null,
        -32020,
        'Header mismatch: MCP-Protocol-Version does not match the protocol version in the body',
        400,
        { code: 'HeaderMismatch' }
      ),
    };
  }
  const requested = header || fromBody || '2025-03-26';
  if (header && !SUPPORTED.has(header)) {
    return {
      error: rpcError(
        msg && msg.id !== undefined ? msg.id : null,
        -32602,
        'Unsupported protocol version',
        400,
        { code: 'UnsupportedProtocolVersion', supported: MCP_PROTOCOL_VERSIONS, requested: header }
      ),
    };
  }
  // Legacy initialize negotiation: answer with the newest version we speak
  // when the client names one we do not. The client disconnects if it cannot
  // speak that version. A header (as opposed to the body field) that names
  // an unknown version was already rejected above.
  let version = requested;
  if (!SUPPORTED.has(version)) version = MCP_LATEST_PROTOCOL;
  if (!header && !fromBody) version = '2025-03-26';
  return { version };
}

function headerMismatch(id, message) {
  return rpcError(id, -32020, message, 400, { code: 'HeaderMismatch' });
}

function checkModernHeaders(request, msg, version) {
  const methodHeader = request.headers.get('Mcp-Method');
  const nameHeaderRaw = request.headers.get('Mcp-Name');
  if (methodHeader != null && methodHeader !== msg.method) {
    return headerMismatch(
      msg.id !== undefined ? msg.id : null,
      'Header mismatch: Mcp-Method does not match the JSON-RPC method'
    );
  }
  if (nameHeaderRaw != null) {
    const decoded = decodeHeaderValue(nameHeaderRaw);
    if (decoded == null) {
      return headerMismatch(msg.id !== undefined ? msg.id : null, 'Mcp-Name header is not valid base64');
    }
    const expected =
      msg.method === 'tools/call'
        ? msg.params && msg.params.name
        : msg.method === 'resources/read'
          ? msg.params && msg.params.uri
          : null;
    if (expected != null && decoded !== expected) {
      return headerMismatch(
        msg.id !== undefined ? msg.id : null,
        'Header mismatch: Mcp-Name does not match the request body'
      );
    }
  }
  if (version !== MCP_MODERN_PROTOCOL) return null;
  if (!request.headers.get('MCP-Protocol-Version')) {
    return headerMismatch(
      msg.id !== undefined ? msg.id : null,
      'MCP-Protocol-Version header is required for protocol ' + MCP_MODERN_PROTOCOL
    );
  }
  if (!methodHeader) {
    return headerMismatch(
      msg.id !== undefined ? msg.id : null,
      'Mcp-Method header is required for protocol ' + MCP_MODERN_PROTOCOL
    );
  }
  if (msg.method === 'tools/call' || msg.method === 'resources/read') {
    if (!nameHeaderRaw) {
      return headerMismatch(
        msg.id !== undefined ? msg.id : null,
        'Mcp-Name header is required for ' + msg.method + ' on protocol ' + MCP_MODERN_PROTOCOL
      );
    }
  }
  return null;
}

function skillResource() {
  return {
    uri: SKILL_URI,
    name: 'relaysecret-skill',
    title: 'RelaySecret MCP skill',
    description:
      'How to decrypt a RelaySecret share locally (preferred) and when the server-decrypt fallback is allowed.',
    mimeType: 'text/markdown',
  };
}

async function dispatch(msg, version, env, request, ip) {
  const method = msg.method;
  const params = msg.params && typeof msg.params === 'object' ? msg.params : {};
  const id = msg.id;

  if (method === 'initialize') {
    const requested = typeof params.protocolVersion === 'string' ? params.protocolVersion : version;
    const spoken = SUPPORTED.has(requested) ? requested : MCP_LATEST_PROTOCOL;
    return rpcOk(id, {
      protocolVersion: spoken,
      capabilities: {
        tools: { listChanged: false },
        resources: { listChanged: false },
      },
      serverInfo: { name: 'relaysecret', version: '1', title: 'RelaySecret' },
      instructions: serverInstructions(),
    }, { 'MCP-Protocol-Version': spoken });
  }

  if (method === 'ping' || method === 'logging/setLevel') {
    return rpcOk(id, {});
  }

  if (method === 'tools/list') {
    return rpcOk(id, { resultType: 'complete', tools: toolDefinitions() });
  }

  if (method === 'tools/call') {
    const name = params.name;
    if (typeof name !== 'string' || !name) {
      return rpcError(id, -32602, 'tools/call requires params.name', 200);
    }
    const args = params.arguments && typeof params.arguments === 'object' ? params.arguments : {};
    try {
      const result = await callTool(name, args, env, request, ip);
      return rpcOk(id, result);
    } catch (err) {
      if (err instanceof ToolFailure && err.httpStatus) {
        return rpcError(id, -32000, err.message, err.httpStatus, {
          code: err.code,
          retryAfterSec: err.retryAfterSec,
        }, err.retryAfterSec ? { 'Retry-After': String(err.retryAfterSec) } : undefined);
      }
      if (err instanceof ToolFailure) {
        return rpcOk(id, failureResult(err));
      }
      console.log('mcp tool failure:', err && err.name ? err.name : 'Error');
      return rpcOk(id, failureResult(new ToolFailure('internal error', 'INTERNAL')));
    }
  }

  if (method === 'resources/list') {
    return rpcOk(id, { resultType: 'complete', resources: [skillResource()] });
  }

  if (method === 'resources/templates/list') {
    return rpcOk(id, { resultType: 'complete', resourceTemplates: [] });
  }

  if (method === 'resources/read') {
    if (params.uri !== SKILL_URI) {
      return rpcError(id, -32002, 'resource not found', 200, { uri: typeof params.uri === 'string' ? params.uri : '' });
    }
    return rpcOk(id, {
      contents: [
        {
          uri: SKILL_URI,
          mimeType: 'text/markdown',
          text: SKILL_MD,
        },
      ],
    });
  }

  return rpcError(id, -32601, 'method not found: ' + method, 404);
}

export async function handleMcp(request, env) {
  const method = request.method.toUpperCase();

  if (method === 'OPTIONS') {
    return new Response(null, { status: 204, headers: corsHeaders() });
  }

  if (method === 'GET' || method === 'DELETE') {
    return new Response(
      JSON.stringify({
        jsonrpc: '2.0',
        error: {
          code: -32601,
          message: 'This MCP server is stateless. Send JSON-RPC requests with POST. GET and DELETE are not used.',
        },
      }),
      {
        status: 405,
        headers: {
          Allow: 'POST, OPTIONS',
          'Content-Type': 'application/json',
          ...corsHeaders(),
        },
      }
    );
  }

  if (method !== 'POST') {
    return rpcError(null, -32600, 'method not allowed', 405);
  }

  if (!originAllowed(request, env)) {
    return new Response(
      JSON.stringify({
        jsonrpc: '2.0',
        error: {
          code: -32000,
          message: 'origin not allowed',
          data: { code: 'FORBIDDEN' },
        },
      }),
      {
        status: 403,
        headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' },
      }
    );
  }

  const accept = request.headers.get('Accept');
  if (accept) {
    const a = accept.toLowerCase();
    if (!a.includes('application/json') && !a.includes('text/event-stream') && !a.includes('*/*')) {
      return rpcError(null, -32600, 'Accept must include application/json or text/event-stream', 406);
    }
  }

  const ct = (request.headers.get('Content-Type') || '').toLowerCase();
  if (!ct.includes('application/json')) {
    return rpcError(null, -32600, 'Content-Type must be application/json', 415);
  }

  const declared = request.headers.get('Content-Length');
  if (declared && Number(declared) > MCP_MAX_BODY_BYTES) {
    return rpcError(null, -32600, 'request body too large', 413);
  }

  let text;
  try {
    text = await request.text();
  } catch {
    return rpcError(null, -32700, 'could not read body', 400);
  }
  if (text.length > MCP_MAX_BODY_BYTES) {
    return rpcError(null, -32600, 'request body too large', 413);
  }

  let msg;
  try {
    msg = JSON.parse(text);
  } catch {
    return rpcError(null, -32700, 'parse error', 400);
  }
  if (Array.isArray(msg)) {
    return rpcError(null, -32600, 'JSON-RPC batches are not supported', 400);
  }
  if (!msg || typeof msg !== 'object' || msg.jsonrpc !== '2.0' || typeof msg.method !== 'string') {
    return rpcError(msg && msg.id !== undefined ? msg.id : null, -32600, 'invalid request', 400);
  }

  // Notifications have no id. Accept and do nothing — there is no session
  // state to update. (initialized, cancelled, ...)
  if (!Object.prototype.hasOwnProperty.call(msg, 'id')) {
    if (msg.method.startsWith('notifications/')) {
      return new Response(null, { status: 202, headers: corsHeaders() });
    }
    return rpcError(null, -32600, 'request is missing id', 400);
  }

  const negotiated = negotiate(request, msg);
  if (negotiated.error) return negotiated.error;

  const headerError = checkModernHeaders(request, msg, negotiated.version);
  if (headerError) return headerError;

  // Tool calls apply their own tighter limits. Everything else shares a
  // generous bucket so a client can initialize and list without tripping
  // the decrypt limiter.
  if (msg.method !== 'tools/call') {
    const limit = intEnv(env, 'MCP_GENERAL_RATE_PER_MIN', MCP_GENERAL_RATE_PER_MIN, 1, 5000);
    const gate = takeToken('gen:' + clientIp(request), limit);
    if (!gate.ok) {
      return rpcError(msg.id, -32000, 'rate limited', 429, {
        code: 'RATE_LIMITED',
        retryAfterSec: gate.retryAfterSec,
      }, { 'Retry-After': String(gate.retryAfterSec) });
    }
  }

  try {
    return await dispatch(msg, negotiated.version, env, request, clientIp(request));
  } catch (err) {
    console.log('mcp internal error:', err && err.name ? err.name : 'Error');
    return rpcError(msg.id, -32603, 'internal error', 500);
  }
}

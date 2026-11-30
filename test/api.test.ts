import { test, type TestContext } from 'node:test';
import assert from 'node:assert/strict';
import { ApiClient, type ApiClientOptions } from '../dist/api.js';
import { McpError } from '../dist/errors.js';
import { USER_AGENT } from '../dist/version.js';
import { SAMPLE_DEVICES, SAMPLE_USAGE, startFakeGlobalserver, type FakeGsOptions } from './helpers/fakeGlobalserver.js';

const TOKEN = 'header.payload.signature';
const SERVER = 'https://globalserver.example/';

interface Api {
  api: ApiClient;
  gs: ReturnType<typeof startFakeGlobalserver>;
}

function setup(
  t: TestContext,
  opts: FakeGsOptions = {},
  apiOpts: Partial<ApiClientOptions> = {},
): Api {
  const gs = startFakeGlobalserver(opts);
  const api = new ApiClient({ serverUrl: SERVER, fetchImpl: gs.fetchImpl, ...apiOpts });
  t.after(() => {});
  return { api, gs };
}

async function rejectsCode(p: Promise<unknown>, code: string, pattern?: RegExp): Promise<McpError> {
  try {
    await p;
  } catch (err) {
    assert.ok(err instanceof McpError, `expected McpError, got ${String(err)}`);
    assert.equal((err as McpError).code, code, (err as McpError).message);
    if (pattern) assert.match((err as McpError).message, pattern);
    return err as McpError;
  }
  throw new Error(`expected rejection with ${code}`);
}

test('every call goes to the configured server with a JSON accept header', async (t) => {
  const { api, gs } = setup(t);
  await api.getMe(TOKEN);
  const call = gs.calls[0]!;
  assert.equal(call.method, 'GET');
  assert.equal(call.path, '/api/me');
  assert.equal(call.query, '');
  assert.equal(call.auth, `Bearer ${TOKEN}`);
  assert.equal(call.headers['accept'], 'application/json');
  assert.equal(call.headers['user-agent'], USER_AGENT);
});

test('getMe returns the account and exposes a renewed token once', async (t) => {
  const { api } = setup(t, { newToken: 'fresh.token' });
  assert.deepEqual(await api.getMe(TOKEN), { id: 7, username: 'alice', display_name: 'Alice', plan: 'plus' });
  assert.equal(api.consumeRenewedToken(), 'fresh.token');
  assert.equal(api.consumeRenewedToken(), null, 'picked up only once');
  // Missing optional fields fall back instead of producing "undefined".
  const sparse = setup(t, { me: { id: 1, username: 'bob' } });
  assert.deepEqual(await sparse.api.getMe(TOKEN), { id: 1, username: 'bob', display_name: null, plan: 'free' });
});

test('getMe maps rejected credentials to LOGIN_REQUIRED', async (t) => {
  const rejected = setup(t, { meStatus: 401 });
  await rejectsCode(rejected.api.getMe('bad'), 'LOGIN_REQUIRED', /invalid token/);
  // A renewed token is only picked up from a successful response.
  assert.equal(rejected.api.consumeRenewedToken(), null);

  // 200 with an auth error code in the envelope counts as well (deleted account).
  const deleted = setup(t, { meStatus: 404, meError: { code: 10005, msg: 'user not found' } });
  await rejectsCode(deleted.api.getMe('bad'), 'LOGIN_REQUIRED');
});

test('server-side failures are SERVER, transport failures are NETWORK', async (t) => {
  const down = setup(t, { meStatus: 503, meError: { code: -1, msg: 'down' } });
  await rejectsCode(down.api.getMe(TOKEN), 'SERVER', /HTTP 503 down/);

  const dead = setup(t, { networkFail: (path) => path === '/api/me' });
  await rejectsCode(dead.api.getMe(TOKEN), 'NETWORK', /ECONNREFUSED/);

  // An endpoint the server does not know (older worker) is a server error too.
  const old = setup(t);
  const base = old.gs.fetchImpl;
  const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(typeof input === 'string' ? input : input instanceof URL ? input.href : input.url);
    if (url.pathname === '/api/mcp/usage') return new Response(JSON.stringify({ code: -1, msg: 'not found' }), { status: 404 });
    return base(input, init);
  }) as typeof fetch;
  const api = new ApiClient({ serverUrl: SERVER, fetchImpl });
  await rejectsCode(api.getUsage(TOKEN), 'SERVER', /not found/);
  // call() itself only reports; it does not interpret the envelope.
  const raw = await api.call('GET', '/api/nope');
  assert.equal(raw.status, 404);
  assert.equal(raw.code, -1);
});

test('listDevices asks for live online state and maps the fields', async (t) => {
  const { api, gs } = setup(t, {
    devices: [
      { id: 3, accesskey: 'k3', device_name: 'pc', created_at: Number('1700000000'), daemon_version: null, online: false },
      { id: 4, accesskey: '55', device_name: '', created_at: 0, daemon_version: '1.1.0' },
    ],
  });
  const devices = await api.listDevices(TOKEN);
  assert.equal(gs.calls[0]!.query, '?online=1');
  assert.deepEqual(devices, [
    { id: 3, accesskey: 'k3', device_name: 'pc', created_at: 1700000000, daemon_version: null, online: false },
    { id: 4, accesskey: '55', device_name: '', created_at: 0, daemon_version: '1.1.0' },
  ]);
  assert.equal(SAMPLE_DEVICES.length, 2);
  // An empty account is an empty list, not an error.
  const empty = setup(t, { devices: [] });
  assert.deepEqual(await empty.api.listDevices(TOKEN), []);
});

test('browserConnect returns the relay address and detects an offline device', async (t) => {
  const ok = setup(t);
  assert.deepEqual(await ok.api.browserConnect('k'.repeat(32)), { addr: 'wss://relay.example/ws' });
  assert.equal(ok.gs.calls[0]!.query, `?accesskey=${'k'.repeat(32)}&src=mcp`);
  // browser-connect is unauthenticated: no bearer header is sent.
  assert.equal(ok.gs.calls[0]!.auth, null);

  const offline = setup(t, { browserConnect: { status: 404, body: { code: 40002, msg: 'device offline' } } });
  await rejectsCode(offline.api.browserConnect('k'), 'DEVICE_OFFLINE', /device offline/);
  // The error code decides, even when the status line differs.
  const codeOnly = setup(t, { browserConnect: { status: 200, body: { code: 40002, msg: 'offline' } } });
  await rejectsCode(codeOnly.api.browserConnect('k'), 'DEVICE_OFFLINE');

  const broken = setup(t, { browserConnect: { status: 200, body: { code: 0, data: {} } } });
  await rejectsCode(broken.api.browserConnect('k'), 'SERVER', /no relay address/);
  const net = setup(t, { browserConnect: 'network-error' });
  await rejectsCode(net.api.browserConnect('k'), 'NETWORK');
});

test('getUsage returns the quota', async (t) => {
  const { api, gs } = setup(t);
  assert.deepEqual(await api.getUsage(TOKEN), SAMPLE_USAGE);
  assert.equal(gs.calls[0]!.path, '/api/mcp/usage');
});

test('QR login: create posts kind=mcp, check polls, the page URL derives from the server', async (t) => {
  const { api, gs } = setup(t);
  assert.equal(await api.qrCreate(), 'sid-123');
  assert.equal(gs.calls[0]!.method, 'POST');
  assert.deepEqual(gs.calls[0]!.body, { kind: 'mcp' });
  assert.equal(gs.calls[0]!.headers['content-type'], 'application/json');
  assert.equal(await api.qrCheck('sid-123'), 'pending');
  assert.equal(gs.calls[1]!.query, '?sid=sid-123');
  assert.equal(api.loginPageUrl('sid-123'), 'https://globalserver.example/mcp/login?s=sid-123');

  // check answers pending / expired / jwt.
  const withJwt = withCheck(t, { code: 0, msg: 'ok', data: { jwt: 'the.jwt' } });
  assert.deepEqual(await withJwt.api.qrCheck('sid-123'), { jwt: 'the.jwt' });
  const expired = withCheck(t, { code: -1, msg: 'expired' });
  assert.equal(await expired.api.qrCheck('sid-123'), 'expired');
});

function withCheck(t: TestContext, body: unknown): Api {
  const base = setup(t);
  const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(typeof input === 'string' ? input : input instanceof URL ? input.href : input.url);
    if (url.pathname === '/api/qr-login/check') return new Response(JSON.stringify(body), { status: 200 });
    return base.gs.fetchImpl(input, init);
  }) as typeof fetch;
  return { api: new ApiClient({ serverUrl: SERVER, fetchImpl }), gs: base.gs };
}

test('a malformed success response is SERVER, never a crash', async (t) => {
  const base = setup(t);
  const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(typeof input === 'string' ? input : input instanceof URL ? input.href : input.url);
    if (url.pathname === '/api/devices') return new Response('<html>bad gateway</html>', { status: 502 });
    if (url.pathname === '/api/qr-login/create') return new Response(JSON.stringify({ code: 0, data: {} }), { status: 200 });
    return base.gs.fetchImpl(input, init);
  }) as typeof fetch;
  const api = new ApiClient({ serverUrl: SERVER, fetchImpl });
  await rejectsCode(api.listDevices(TOKEN), 'SERVER', /502/);
  await rejectsCode(api.qrCreate(), 'SERVER', /no session id/);
});

test('the request times out instead of hanging', async (t) => {
  const hanging = (async (_input: RequestInfo | URL, init?: RequestInit) =>
    new Promise<Response>((_resolve, reject) => {
      // A real fetch holds a socket open; keep the loop alive the same way,
      // and honour the abort signal like a real fetch would.
      const keepAlive = setInterval(() => {}, 1_000);
      init?.signal?.addEventListener('abort', () => {
        clearInterval(keepAlive);
        reject(new DOMException('aborted', 'AbortError'));
      });
    })) as typeof fetch;
  const api = new ApiClient({ serverUrl: SERVER, fetchImpl: hanging, timeoutMs: 30 });
  t.after(() => {});
  await rejectsCode(api.getMe(TOKEN), 'NETWORK', /aborted/);
});

test('trailing slashes are stripped from the server URL', async (t) => {
  const { gs } = setup(t);
  const api = new ApiClient({ serverUrl: 'https://x.example///', fetchImpl: gs.fetchImpl });
  assert.equal(api.serverUrl, 'https://x.example');
  assert.equal(api.loginPageUrl('s'), 'https://x.example/mcp/login?s=s');
});

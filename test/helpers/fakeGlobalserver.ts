// A stand-in for globalserver_worker: an injected `fetch` that answers the
// handful of endpoints the package uses, with the real {code, msg, data}
// envelope, and records every call.

import type { Device, Usage } from '../../dist/api.js';

export interface RecordedCall {
  method: string;
  path: string;
  query: string;
  auth: string | null;
  body: unknown;
  headers: Record<string, string>;
}

export interface FakeGsOptions {
  /** Account info returned by /api/me on success. */
  me?: Record<string, unknown>;
  /** HTTP status for /api/me; 401 means the token was rejected. */
  meStatus?: number;
  /** Body for a non-200 /api/me. */
  meError?: { code: number; msg: string };
  /** Renewed JWT handed back through X-New-Token. */
  newToken?: string | null;
  devices?: Device[];
  usage?: Usage;
  browserConnect?: { status: number; body: unknown } | 'network-error';
  /** Tokens accepted by /api/me; when set, anything else gets `rejectStatus`. */
  acceptTokens?: string[];
  rejectStatus?: number;
  /** Return true to simulate a network failure for a path. */
  networkFail?: (path: string) => boolean;
}

export const SAMPLE_ME = { id: 7, type: 1, username: 'alice', display_name: 'Alice', plan: 'plus', plan_expires_at: 0, unread_count: 0 };

/** 32-character accesskeys, the format the daemon and relay use. */
export const SAMPLE_DEVICES: Device[] = [
  { id: 1, accesskey: 'Cq9vT2xL8mNpK0abcdefghijklmnopqr', device_name: 'home-pc', created_at: 1, daemon_version: '1.1.0', online: true },
  { id: 2, accesskey: 'Zx9vT2xL8mNpK0abcdefghijklmnopqr', device_name: 'laptop', created_at: 2, daemon_version: '1.1.0', online: false },
];

export const SAMPLE_USAGE: Usage = { plan: 'plus', limit: 1000, used: 12, remaining: 988, reset_at: 1_800_000_000 };

/** Builds an unsigned JWT-shaped token (header.payload.signature) with the given exp. */
export function shapedToken(expSeconds: number, extra: Record<string, unknown> = {}): string {
  const enc = (value: unknown): string => Buffer.from(JSON.stringify(value)).toString('base64url');
  return `${enc({ alg: 'HS256', typ: 'JWT' })}.${enc({ user_id: 7, plan: 'plus', exp: expSeconds, ...extra })}.c2lnbmF0dXJl`;
}

export interface FakeGs {
  fetchImpl: typeof fetch;
  calls: RecordedCall[];
  paths(): string[];
}

export function startFakeGlobalserver(opts: FakeGsOptions = {}): FakeGs {
  const calls: RecordedCall[] = [];
  const json = (status: number, body: unknown, headers: Record<string, string> = {}): Response =>
    new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json', ...headers } });

  const fetchImpl: typeof fetch = async (input, init) => {
    const url = new URL(typeof input === 'string' ? input : input instanceof URL ? input.href : input.url);
    const method = init?.method ?? 'GET';
    const headers: Record<string, string> = {};
    new Headers(init?.headers).forEach((value, key) => {
      headers[key] = value;
    });
    const rawBody = typeof init?.body === 'string' ? init.body : undefined;
    calls.push({
      method,
      path: url.pathname,
      query: url.search,
      auth: headers['authorization'] ?? null,
      body: rawBody === undefined ? undefined : JSON.parse(rawBody),
      headers,
    });
    if (opts.networkFail?.(url.pathname)) throw new TypeError('fetch failed', { cause: new Error('ECONNREFUSED') });

    switch (url.pathname) {
      case '/api/me': {
        const status = opts.meStatus ?? 200;
        if (status !== 200) return json(status, opts.meError ?? { code: 50002, msg: 'invalid token' });
        if (opts.acceptTokens && !opts.acceptTokens.includes(headers['authorization']?.replace(/^Bearer /, '') ?? '')) {
          return json(opts.rejectStatus ?? 401, { code: 50002, msg: 'invalid token' });
        }
        return json(200, { code: 0, msg: 'ok', data: opts.me ?? SAMPLE_ME }, opts.newToken ? { 'x-new-token': opts.newToken } : {});
      }
      case '/api/devices':
        return json(200, { code: 0, msg: 'ok', data: opts.devices ?? SAMPLE_DEVICES });
      case '/api/mcp/usage':
        return json(200, { code: 0, msg: 'ok', data: opts.usage ?? SAMPLE_USAGE });
      case '/api/turn/browser-connect': {
        const bc = opts.browserConnect;
        if (bc === 'network-error') throw new TypeError('fetch failed');
        if (bc) return json(bc.status, bc.body);
        return json(200, { code: 0, data: { turn_server: { addr: 'wss://relay.example/ws' }, ice_servers: [] } });
      }
      case '/api/qr-login/create':
        return json(200, { code: 0, msg: 'ok', data: { session_id: 'sid-123' } });
      case '/api/qr-login/check':
        return json(200, { code: 1, msg: 'waiting for scan' });
      default:
        return json(404, { code: -1, msg: 'not found' });
    }
  };

  return { fetchImpl, calls, paths: () => calls.map((c) => c.path) };
}

/** A temp config directory with a saved credential. */
export const FAR_FUTURE = 4_102_444_800; // 2100-01-01

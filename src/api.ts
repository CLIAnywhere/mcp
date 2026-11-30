// api.ts — HTTP calls to globalserver_worker.
//
// All endpoints return the {code, msg, data} envelope. The account JWT travels
// as a Bearer token; globalserver silently renews it through the X-New-Token
// response header of /api/me.

import { McpError } from './errors.js';
import { USER_AGENT } from './version.js';

export interface Me {
  id: number;
  username: string;
  display_name: string | null;
  plan: string;
}

export interface Device {
  id: number;
  accesskey: string;
  device_name: string;
  created_at: number;
  daemon_version: string | null;
  /** Only present with ?online=1; absent on older servers. */
  online?: boolean;
}

export interface Usage {
  plan: string;
  limit: number;
  used: number;
  remaining: number;
  /** unix seconds, Beijing midnight */
  reset_at: number;
}

export interface ApiResponse<T> {
  status: number;
  code: number;
  msg: string;
  data: T | null;
  /** Renewed JWT from the X-New-Token response header, when present. */
  newToken: string | null;
}

export interface ApiClientOptions {
  serverUrl: string;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
}

interface CallOptions {
  token?: string;
  query?: Record<string, string>;
  body?: unknown;
}

// ERR_NOT_LOGGED_IN / ERR_TOKEN_INVALID from globalserver's jwt middleware,
// plus ERR_USER_NOT_FOUND (the account was deleted).
const AUTH_ERROR_CODES = new Set([50001, 50002, 10005]);
// ERR_DEVICE_OFFLINE
const DEVICE_OFFLINE_CODE = 40002;

export class ApiClient {
  readonly serverUrl: string;
  private readonly fetchImpl: typeof fetch;
  private readonly timeoutMs: number;
  /** Renewed JWT received from the server and not picked up by the session yet. */
  private renewedToken: string | null = null;

  constructor(opts: ApiClientOptions) {
    this.serverUrl = opts.serverUrl.replace(/\/+$/, '');
    this.fetchImpl = opts.fetchImpl ?? fetch;
    this.timeoutMs = opts.timeoutMs ?? 15_000;
  }

  /**
   * Returns the renewed JWT globalserver handed back through X-New-Token since
   * the last call, and forgets it.
   */
  consumeRenewedToken(): string | null {
    const token = this.renewedToken;
    this.renewedToken = null;
    return token;
  }

  /** Performs one API call. Network failures throw NETWORK; nothing else is interpreted here. */
  async call<T>(method: 'GET' | 'POST', path: string, opts: CallOptions = {}): Promise<ApiResponse<T>> {
    const url = new URL(`${this.serverUrl}${path}`);
    for (const [key, value] of Object.entries(opts.query ?? {})) url.searchParams.set(key, value);

    const headers: Record<string, string> = { Accept: 'application/json', 'User-Agent': USER_AGENT };
    if (opts.token) headers['Authorization'] = `Bearer ${opts.token}`;
    let body: string | undefined;
    if (opts.body !== undefined) {
      headers['Content-Type'] = 'application/json';
      body = JSON.stringify(opts.body);
    }

    let res: Response;
    try {
      res = await this.fetchImpl(url, {
        method,
        headers,
        body,
        signal: AbortSignal.timeout(this.timeoutMs),
        redirect: 'follow',
      });
    } catch (err) {
      const cause = (err as { cause?: unknown }).cause;
      const detail = err instanceof Error ? err.message : String(err);
      const causeText = cause instanceof Error ? ` (${cause.message})` : '';
      throw new McpError('NETWORK', `${method} ${path} failed: ${detail}${causeText}`, { path });
    }

    const text = await res.text().catch(() => '');
    let parsed: { code?: unknown; msg?: unknown; data?: unknown } | null = null;
    try {
      parsed = text === '' ? null : (JSON.parse(text) as { code?: unknown; msg?: unknown; data?: unknown });
    } catch {
      parsed = null;
    }
    const code = parsed && typeof parsed.code === 'number' ? parsed.code : -1;
    const msg = parsed && typeof parsed.msg === 'string' ? parsed.msg : (text.slice(0, 200) || `HTTP ${res.status}`);
    const newToken = res.headers.get('x-new-token');

    if (newToken && code === 0) this.renewedToken = newToken;

    return { status: res.status, code, msg, data: parsed && parsed.data !== undefined ? (parsed.data as T) : null, newToken };
  }

  /** Turns a non-success response into the right McpError. */
  private ensureOk<T>(res: ApiResponse<T>, what: string): T {
    if (res.status === 401 || AUTH_ERROR_CODES.has(res.code)) {
      throw new McpError('LOGIN_REQUIRED', res.msg || 'credentials rejected', { source: what });
    }
    if (res.status >= 500) {
      throw new McpError('SERVER', `${what}: HTTP ${res.status} ${res.msg}`, { source: what });
    }
    if (res.code !== 0 || res.data === null) {
      throw new McpError('SERVER', `${what}: ${res.msg} (code ${res.code})`, { source: what });
    }
    return res.data;
  }

  /** Current user. Throws LOGIN_REQUIRED when the token is no longer valid. */
  async getMe(token: string): Promise<Me> {
    const data = this.ensureOk(await this.call<Partial<Me>>('GET', '/api/me', { token }), 'get account info');
    return {
      id: Number(data.id),
      username: String(data.username ?? ''),
      display_name: data.display_name ?? null,
      plan: data.plan ?? 'free',
    };
  }

  /** Devices of the account, with live online state. */
  async listDevices(token: string): Promise<Device[]> {
    const data = this.ensureOk(await this.call<Partial<Device>[]>('GET', '/api/devices', { token, query: { online: '1' } }), 'list devices');
    return (Array.isArray(data) ? data : []).map((d) => ({
      id: Number(d.id),
      accesskey: String(d.accesskey ?? ''),
      device_name: String(d.device_name ?? ''),
      created_at: Number(d.created_at ?? 0),
      daemon_version: d.daemon_version ?? null,
      ...(typeof d.online === 'boolean' ? { online: d.online } : {}),
    }));
  }

  /**
   * Relay WebSocket address for a device. Throws DEVICE_OFFLINE when
   * globalserver reports the daemon offline.
   */
  async browserConnect(accesskey: string): Promise<{ addr: string }> {
    const res = await this.call<{ turn_server?: { addr?: string } }>('GET', '/api/turn/browser-connect', {
      query: { accesskey, src: 'mcp' },
    });
    if (res.status === 404 || res.code === DEVICE_OFFLINE_CODE) {
      throw new McpError('DEVICE_OFFLINE', res.msg || 'device offline');
    }
    const data = this.ensureOk(res, 'discover relay');
    const addr = data.turn_server?.addr;
    if (typeof addr !== 'string' || addr === '') {
      throw new McpError('SERVER', 'discover relay: response has no relay address');
    }
    return { addr };
  }

  /** Today's MCP quota for the account. */
  async getUsage(token: string): Promise<Usage> {
    const data = this.ensureOk(await this.call<Partial<Usage>>('GET', '/api/mcp/usage', { token }), 'get usage');
    return {
      plan: data.plan ?? 'free',
      limit: Number(data.limit ?? 0),
      used: Number(data.used ?? 0),
      remaining: Number(data.remaining ?? 0),
      reset_at: Number(data.reset_at ?? 0),
    };
  }

  /** Starts a QR login session (kind=mcp). Returns the session id. */
  async qrCreate(): Promise<string> {
    const data = this.ensureOk(await this.call<{ session_id?: unknown }>('POST', '/api/qr-login/create', { body: { kind: 'mcp' } }), 'create login session');
    if (typeof data.session_id !== 'string' || data.session_id === '') {
      throw new McpError('SERVER', 'create login session: no session id');
    }
    return data.session_id;
  }

  /** Polls a QR login session. */
  async qrCheck(sessionId: string): Promise<'pending' | 'expired' | { jwt: string }> {
    const res = await this.call<{ jwt?: unknown }>('GET', '/api/qr-login/check', { query: { sid: sessionId } });
    if (res.code === 1) return 'pending';
    if (res.code !== 0 || res.data === null) return 'expired';
    return typeof res.data.jwt === 'string' ? { jwt: res.data.jwt } : 'expired';
  }

  /** URL of the login page for a session. */
  loginPageUrl(sessionId: string): string {
    return `${this.serverUrl}/mcp/login?s=${encodeURIComponent(sessionId)}`;
  }
}

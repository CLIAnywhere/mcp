// client.ts — the operations behind the tools.
//
// Owns the login session, the device list and the query_id → device mapping,
// and turns tool arguments into encrypted requests on the right device link.
//
// Session rule: the relay is never contacted with an unverified credential.
// Before the first relay connection the saved token is checked against
// /api/me (which also renews it); a 401 becomes LOGIN_REQUIRED without any
// relay traffic, because the relay counts a rejected JWT as a malicious
// attempt from the user's IP.

import { ApiClient, type Device, type Me } from './api.js';
import { deleteConfig, isLoggedIn, loadConfig, normalizeServerUrl, saveConfig, type StoredConfig } from './config.js';
import { McpError } from './errors.js';
import { isJwtExpired, jwtExpiry, renewDelayMs } from './jwt.js';
import { noopLogger, type Logger } from './log.js';
import {
  EXEC_DEFAULT_WAIT_MS,
  MCP_EXEC,
  MCP_KILL,
  MCP_LIST,
  MCP_QUERY,
  MCP_SHELLS,
  QUERY_DEFAULT_MAX_BYTES,
  QUERY_MAX_MAX_BYTES,
  QUERY_MAX_WAIT_MS,
  type McpReply,
  type ReplyKill,
  type ReplyList,
  type ReplyShells,
  type ReplyTask,
} from './protocol.js';
import { RelayClient, type RelayOptions } from './relay.js';

/** How long a successful /api/me check is trusted before it is repeated. */
export const SESSION_RECHECK_MS = 5 * 60_000;
/** How long the device list is cached. */
export const DEVICE_CACHE_MS = 60_000;

export interface ClientOptions {
  configPath: string;
  log?: Logger;
  now?: () => number;
  fetchImpl?: typeof fetch;
  relayOptions?: Pick<RelayOptions, 'WebSocketImpl' | 'timeouts'>;
  sessionRecheckMs?: number;
  deviceCacheMs?: number;
}

export interface DeviceArgs {
  accesskey?: string;
  security_code?: string;
}

export interface ExecArgs extends DeviceArgs {
  cmd: string;
  cwd?: string;
  env?: Record<string, string>;
  /** Shell name from listShells; omitted for the device's default shell. */
  shell?: string;
}

export interface ExecTimedArgs extends ExecArgs {
  timeout_ms?: number;
}

export interface QueryArgs extends DeviceArgs {
  query_id: string;
  offset?: number;
  max_bytes?: number;
  wait_ms?: number;
}

export interface TaskArgs extends DeviceArgs {
  query_id: string;
}

interface RequestOptions {
  securityCode?: string;
  waitMs: number;
  retryOnTransient: boolean;
  op: string;
}

export class CliAnywhereClient {
  readonly configPath: string;
  private readonly log: Logger;
  private readonly now: () => number;
  private readonly sessionRecheckMs: number;
  private readonly deviceCacheMs: number;
  private readonly fetchImpl: typeof fetch;
  private readonly relayOptions: Pick<RelayOptions, 'WebSocketImpl' | 'timeouts'>;

  private cfg: StoredConfig | null = null;
  private api: ApiClient | null = null;
  private relay: RelayClient | null = null;
  private token = '';
  private verifiedAt = 0;
  private verifying: Promise<string> | null = null;
  private renewTimer: NodeJS.Timeout | null = null;
  private deviceCache: { devices: Device[]; at: number } | null = null;
  /** query_id → accesskey, so query/kill normally need no accesskey. Memory only. */
  private readonly owners = new Map<string, string>();

  constructor(opts: ClientOptions) {
    this.configPath = opts.configPath;
    this.log = opts.log ?? noopLogger;
    this.now = opts.now ?? (() => Date.now());
    this.sessionRecheckMs = opts.sessionRecheckMs ?? SESSION_RECHECK_MS;
    this.deviceCacheMs = opts.deviceCacheMs ?? DEVICE_CACHE_MS;
    this.fetchImpl = opts.fetchImpl ?? fetch;
    this.relayOptions = opts.relayOptions ?? {};
  }

  /** Reads the config file and prepares the API client. Must run before anything else. */
  async load(): Promise<StoredConfig> {
    this.applyConfig(await loadConfig(this.configPath));
    return this.cfg!;
  }

  private applyConfig(cfg: StoredConfig): void {
    const serverChanged = this.api !== null && this.api.serverUrl !== cfg.server_url.replace(/\/+$/, '');
    this.cfg = cfg;
    if (!this.api || serverChanged) {
      this.api = new ApiClient({ serverUrl: cfg.server_url, fetchImpl: this.fetchImpl });
      // A different server means every existing relay connection is meaningless.
      this.relay?.closeAll();
      this.relay = null;
    }
  }

  /** Points the client at another globalserver and persists the change. */
  async setServerUrl(serverUrl: string): Promise<void> {
    const cfg = this.cfg ?? (await loadConfig(this.configPath));
    await saveConfig(this.configPath, { ...cfg, server_url: normalizeServerUrl(serverUrl) });
    this.token = '';
    this.verifiedAt = 0;
    this.applyConfig(await loadConfig(this.configPath));
  }

  /** The globalserver client for the configured server. */
  apiClient(): ApiClient {
    if (!this.api) throw new McpError('SERVER', 'client is not loaded');
    return this.api;
  }

  private relayClient(): RelayClient {
    if (!this.relay) {
      this.relay = new RelayClient({
        api: { browserConnect: (accesskey) => this.apiClient().browserConnect(accesskey) },
        token: () => this.token,
        log: this.log,
        ...this.relayOptions,
        // The relay rejected our token: re-verify before touching it again.
        onAuthRejected: () => {
          this.verifiedAt = 0;
        },
      });
    }
    return this.relay;
  }

  // ── session ──

  /**
   * Returns a token that globalserver has accepted recently. Throws
   * LOGIN_REQUIRED when there is no usable credential; the relay is not
   * contacted in that case.
   */
  async ensureSession(): Promise<string> {
    if (this.token && this.now() - this.verifiedAt < this.sessionRecheckMs) return this.token;
    this.verifying ??= this.verifySession().finally(() => {
      this.verifying = null;
    });
    return this.verifying;
  }

  private async verifySession(): Promise<string> {
    // Always re-read the file: the user may have logged in or out elsewhere.
    this.applyConfig(await loadConfig(this.configPath));
    const cfg = this.cfg!;
    if (!isLoggedIn(cfg)) throw new McpError('LOGIN_REQUIRED', 'not logged in on this machine');
    if (isJwtExpired(jwtExpiry(cfg.token), this.now())) {
      throw new McpError('LOGIN_REQUIRED', 'the saved credential has expired');
    }

    this.token = cfg.token;
    let me: Me;
    try {
      me = await this.apiClient().getMe(cfg.token);
    } catch (err) {
      if (err instanceof McpError && err.code === 'LOGIN_REQUIRED') {
        this.token = '';
        this.verifiedAt = 0;
      }
      throw err;
    }
    this.verifiedAt = this.now();
    const renewed = this.apiClient().consumeRenewedToken();
    if (renewed) this.token = renewed;
    // Persist a renewed credential before anything else uses it, and keep the
    // display fields in sync with what the server says.
    if (renewed || me.username !== cfg.username || me.plan !== cfg.plan || me.id !== cfg.user_id) {
      await this.persistToken(this.token, me);
    }
    this.scheduleRenewal(jwtExpiry(this.token));
    return this.token;
  }

  /** Saves a (renewed) token and updates the in-memory copy. */
  async persistToken(token: string, me?: Me): Promise<void> {
    this.token = token;
    const next: StoredConfig = { ...(this.cfg ?? (await loadConfig(this.configPath))), token };
    if (me) {
      next.username = me.username;
      next.plan = me.plan;
      next.user_id = me.id;
    }
    await saveConfig(this.configPath, next);
    this.cfg = next;
  }

  /**
   * Renews the token once inside the last 12 hours of its validity.
   * A very long-lived token is re-checked when the timer cap runs out, which
   * simply reschedules further out.
   */
  private scheduleRenewal(expSeconds: number | null): void {
    if (this.renewTimer) clearTimeout(this.renewTimer);
    const delay = renewDelayMs(expSeconds, this.now());
    if (delay === null) return;
    // setTimeout overflows beyond 2^31-1 ms (Node would fire it after 1 ms).
    this.renewTimer = setTimeout(() => {
      this.renewTimer = null;
      void this.renewToken().catch((err: unknown) => this.log.warn(`[session] renewal failed: ${String(err)}`));
    }, Math.min(delay, 0x7fffffff));
    this.renewTimer.unref?.();
  }

  /** Calls /api/me to obtain a renewed token and saves it. */
  async renewToken(): Promise<void> {
    const token = await this.ensureSession();
    const me = await this.apiClient().getMe(token);
    this.verifiedAt = this.now();
    const renewed = this.apiClient().consumeRenewedToken();
    if (renewed) await this.persistToken(renewed, me);
    this.scheduleRenewal(jwtExpiry(this.token));
  }

  /** Logs out on this machine: deletes the credential and drops every relay connection. */
  async logout(): Promise<void> {
    if (this.renewTimer) clearTimeout(this.renewTimer);
    this.renewTimer = null;
    this.relay?.closeAll();
    this.relay = null;
    this.owners.clear();
    this.deviceCache = null;
    this.token = '';
    this.verifiedAt = 0;
    await deleteConfig(this.configPath);
    this.cfg = null;
    this.api = null;
  }

  /** Releases connections and timers. The session state is kept. */
  close(): void {
    if (this.renewTimer) clearTimeout(this.renewTimer);
    this.renewTimer = null;
    this.relay?.closeAll();
    this.relay = null;
    this.owners.clear();
  }

  // ── devices ──

  /** Devices of the account with live online state. */
  async listDevices(): Promise<Device[]> {
    const token = await this.ensureSession();
    return this.fetchDevices(token);
  }

  private async fetchDevices(token: string): Promise<Device[]> {
    const devices = await this.apiClient().listDevices(token);
    this.deviceCache = { devices, at: this.now() };
    return devices;
  }

  private async devices(token: string): Promise<Device[]> {
    const cached = this.deviceCache;
    if (cached && this.now() - cached.at < this.deviceCacheMs) return cached.devices;
    return this.fetchDevices(token);
  }

  /**
   * Resolves the device a call is addressed to. An accesskey that is not in
   * the account's device list is refused here, before it reaches the relay
   * (where it would be counted as a malicious attempt).
   */
  private async resolveDevice(accesskey?: string): Promise<Device> {
    const token = await this.ensureSession();
    let devices = await this.devices(token);
    for (let attempt = 0; attempt < 2; attempt++) {
      if (accesskey) {
        const device = devices.find((d) => d.accesskey === accesskey);
        if (device) return device;
      } else if (devices.length === 1) {
        return devices[0]!;
      } else {
        throw new McpError('DEVICE_UNKNOWN', devices.length === 0 ? 'the account has no devices' : 'accesskey is required', {
          deviceCount: devices.length,
        });
      }
      // Not found in a cached list: refresh once before declaring it unknown.
      devices = await this.fetchDevices(token);
    }
    throw new McpError('DEVICE_UNKNOWN', 'accesskey is not in the account device list', { accesskey });
  }

  /** Device that owns a query_id; the agent only needs to pass accesskey after an MCP restart. */
  private resolveTaskDevice(args: TaskArgs | QueryArgs): Promise<Device> {
    return this.resolveDevice(this.owners.get(args.query_id) ?? args.accesskey);
  }

  private remember(queryId: unknown, accesskey: string): void {
    if (typeof queryId === 'string' && queryId !== '') this.owners.set(queryId, accesskey);
  }

  // ── requests ──

  private async callDevice<T extends McpReply>(accesskey: string, request: Record<string, unknown>, opts: RequestOptions): Promise<T> {
    const reply = await this.relayClient().send(accesskey, request, {
      securityCode: opts.securityCode,
      waitMs: opts.waitMs,
      retryOnTransient: opts.retryOnTransient,
    });
    if (!reply.ok) throw daemonError(reply.code, reply.error, request['query_id']);
    if (reply.op !== opts.op) {
      throw new McpError('SERVER', `unexpected reply from the device (op ${String(reply.op)})`);
    }
    return reply as T;
  }

  /** exec: run a command and wait up to timeout_ms. */
  async exec(args: ExecTimedArgs): Promise<ReplyTask> {
    const device = await this.resolveDevice(args.accesskey);
    const waitMs = args.timeout_ms ?? EXEC_DEFAULT_WAIT_MS;
    const reply = await this.callDevice<ReplyTask>(device.accesskey, { type: MCP_EXEC, ...execFields(args), wait_ms: waitMs }, {
      securityCode: args.security_code,
      waitMs,
      // Never retried: the command may already be running.
      retryOnTransient: false,
      op: 'exec',
    });
    this.remember(reply.query_id, device.accesskey);
    return reply;
  }

  /** exec_async: start a command and return its query_id immediately. */
  async execAsync(args: ExecArgs): Promise<ReplyTask> {
    const device = await this.resolveDevice(args.accesskey);
    const reply = await this.callDevice<ReplyTask>(device.accesskey, { type: MCP_EXEC, ...execFields(args), wait_ms: 0 }, {
      securityCode: args.security_code,
      waitMs: 0,
      retryOnTransient: false,
      op: 'exec',
    });
    this.remember(reply.query_id, device.accesskey);
    return reply;
  }

  /** query: read status and output of a task. Idempotent, so a lost reply is retried once. */
  async query(args: QueryArgs): Promise<ReplyTask> {
    const device = await this.resolveTaskDevice(args);
    const offset = args.offset ?? 0;
    const maxBytes = args.max_bytes ?? QUERY_DEFAULT_MAX_BYTES;
    const waitMs = args.wait_ms ?? 0;
    if (!Number.isInteger(offset) || offset < 0) throw new McpError('SERVER', 'offset must be a non-negative integer');
    if (!Number.isInteger(maxBytes) || maxBytes < 1 || maxBytes > QUERY_MAX_MAX_BYTES) {
      throw new McpError('SERVER', `max_bytes must be between 1 and ${QUERY_MAX_MAX_BYTES}`);
    }
    if (!Number.isInteger(waitMs) || waitMs < 0 || waitMs > QUERY_MAX_WAIT_MS) {
      throw new McpError('SERVER', `wait_ms must be between 0 and ${QUERY_MAX_WAIT_MS}`);
    }
    const reply = await this.callDevice<ReplyTask>(
      device.accesskey,
      { type: MCP_QUERY, query_id: args.query_id, offset, max_bytes: maxBytes, wait_ms: waitMs },
      { securityCode: args.security_code, waitMs, retryOnTransient: true, op: 'query' },
    );
    this.remember(reply.query_id, device.accesskey);
    return reply;
  }

  /** kill: stop a task. Idempotent. */
  async kill(args: TaskArgs): Promise<ReplyKill> {
    const device = await this.resolveTaskDevice(args);
    return this.callDevice<ReplyKill>(device.accesskey, { type: MCP_KILL, query_id: args.query_id }, {
      securityCode: args.security_code,
      waitMs: 0,
      retryOnTransient: true,
      op: 'kill',
    });
  }

  /** list_tasks: running and recently finished tasks. Idempotent. */
  async listTasks(args: DeviceArgs): Promise<ReplyList> {
    const device = await this.resolveDevice(args.accesskey);
    const reply = await this.callDevice<ReplyList>(device.accesskey, { type: MCP_LIST }, {
      securityCode: args.security_code,
      waitMs: 0,
      retryOnTransient: true,
      op: 'list',
    });
    for (const task of reply.tasks ?? []) this.remember(task.query_id, device.accesskey);
    return reply;
  }

  /** list_shells: the shells the device can run commands with. Idempotent. */
  async listShells(args: DeviceArgs): Promise<ReplyShells> {
    const device = await this.resolveDevice(args.accesskey);
    return this.callDevice<ReplyShells>(device.accesskey, { type: MCP_SHELLS }, {
      securityCode: args.security_code,
      waitMs: 0,
      retryOnTransient: true,
      op: 'shells',
    });
  }
}

/** Maps a daemon failure reply (ok=false) to the error code returned to the agent. */
function daemonError(code: unknown, detail: unknown, queryId: unknown): McpError {
  const text = typeof detail === 'string' ? detail : 'request rejected';
  switch (code) {
    case 'NOT_FOUND':
      return new McpError('TASK_NOT_FOUND', text, { queryId: typeof queryId === 'string' ? queryId : undefined });
    case 'TOO_MANY_TASKS':
      return new McpError('TOO_MANY_TASKS', text);
    default:
      return new McpError('SERVER', `the device rejected the request: ${String(code ?? 'ERROR')}: ${text}`);
  }
}

function execFields(args: ExecArgs): { cmd: string; cwd?: string; env?: Record<string, string>; shell?: string } {
  return {
    cmd: args.cmd,
    ...(args.cwd ? { cwd: args.cwd } : {}),
    ...(args.env && Object.keys(args.env).length > 0 ? { env: args.env } : {}),
    ...(args.shell ? { shell: args.shell } : {}),
  };
}

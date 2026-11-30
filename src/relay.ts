// relay.ts — the connection to one device through the relay.
//
// Per device there is at most one relay WebSocket at a time, created lazily on
// the first tool call and reused afterwards. The connection is end-to-end
// encrypted with the daemon: the relay only ever sees the SPAKE2 handshake and
// the outer enc_term envelopes.
//
// Rules that exist to protect the user's own account, all enforced here:
//   - login_error and sec_code_error are never retried: a rejected JWT is
//     counted as a malicious attempt against the user's IP, and wrong security
//     codes count toward the daemon's shutdown budget.
//   - no handshake is started without a security code when the daemon requires
//     one.
//   - the keepalive is the bare text "ping", which the relay edge answers
//     without waking the Durable Object.

import { randomBytes } from 'node:crypto';
import { newSpake2Client, scalarFromPassword, verifyTag, type Spake2Keys, type Spake2State } from './crypto/spake2.js';
import { SecureChannel, SecureChannelError } from './crypto/secureChannel.js';
import { isTransient, McpError, type ErrorDetail } from './errors.js';
import { noopLogger, type Logger } from './log.js';
import {
  CONNECT_TIMEOUT_MS,
  DEFAULT_SEC_CODE,
  HANDSHAKE_TIMEOUT_MS,
  KEEPALIVE_DEAD_MS,
  KEEPALIVE_INTERVAL_MS,
  KEEPALIVE_TEXT,
  MCP_INNER_MAX_BYTES,
  REPLY_GRACE_MS,
  TYPE_ENC_TERM,
  TYPE_ERROR,
  TYPE_JWT,
  TYPE_KICKED,
  TYPE_LOGIN,
  TYPE_LOGIN_ERROR,
  TYPE_LOGIN_OK,
  TYPE_PAKE_REPLY,
  TYPE_PAKE_START,
  TYPE_PEER_OFFLINE,
  TYPE_PEER_ONLINE,
  TYPE_QUOTA_EXCEEDED,
  TYPE_SEC_CODE_ERROR,
  TYPE_SEC_CONFIRM,
  TYPE_SEC_OK,
  TYPE_SEC_STATUS,
  TYPE_SECURE_READY,
  TYPE_SERVER_DISCONNECT,
  b64,
  encodeFrame,
  isMcpReply,
  parseIncomingFrame,
  unb64,
  type McpReply,
} from './protocol.js';

/** The one API call the relay client needs from globalserver. */
export interface RelayApi {
  browserConnect(accesskey: string): Promise<{ addr: string }>;
}

export interface RelayTimeouts {
  connect: number;
  login: number;
  handshake: number;
  replyGrace: number;
  keepaliveInterval: number;
  keepaliveDead: number;
}

export interface RelayOptions {
  api: RelayApi;
  /** Current account JWT (the latest renewed one). Empty when logged out. */
  token: () => string;
  log?: Logger;
  WebSocketImpl?: typeof WebSocket;
  timeouts?: Partial<RelayTimeouts>;
  now?: () => number;
  /** Called when the relay rejected the credential, so the session can be re-verified. */
  onAuthRejected?: () => void;
}

export interface SendOptions {
  /** 6-digit security code; only needed until the first successful handshake on this device. */
  securityCode?: string;
  /** How long the daemon may hold the request before replying (long poll). */
  waitMs?: number;
  /** Retry once after reconnecting when the reply is lost. Only for idempotent requests. */
  retryOnTransient?: boolean;
}

export interface LinkState {
  connected: boolean;
  daemonOnline: boolean;
  channelReady: boolean;
}

interface Deferred<T> {
  promise: Promise<T>;
  resolve: (value: T) => void;
  reject: (reason: unknown) => void;
}

function deferred<T>(): Deferred<T> {
  let resolve!: (value: T) => void;
  let reject!: (reason: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

interface PendingRequest {
  resolve: (reply: McpReply) => void;
  reject: (reason: unknown) => void;
  timer: NodeJS.Timeout;
}

interface Handshake {
  /** Security code this handshake was started with; cached once it succeeds. */
  code: string;
  sid: Uint8Array;
  state: Spake2State;
  keys: Spake2Keys | null;
  /** tag_b the daemon must present. */
  tagB: Uint8Array | null;
  done: Deferred<void>;
  timer: NodeJS.Timeout;
}

const DEFAULT_TIMEOUTS: RelayTimeouts = {
  connect: CONNECT_TIMEOUT_MS,
  login: CONNECT_TIMEOUT_MS,
  handshake: HANDSHAKE_TIMEOUT_MS,
  replyGrace: REPLY_GRACE_MS,
  keepaliveInterval: KEEPALIVE_INTERVAL_MS,
  keepaliveDead: KEEPALIVE_DEAD_MS,
};

export interface RelayDeps {
  api: RelayApi;
  token: () => string;
  log: Logger;
  WebSocketImpl: typeof WebSocket;
  timeouts: RelayTimeouts;
  now: () => number;
  onAuthRejected?: () => void;
}

/** Relay WebSocket URL for a device: <addr>?role=mcp&k=<accesskey>. */
export function relayUrl(addr: string, accesskey: string): string {
  return `${addr}?role=mcp&k=${encodeURIComponent(accesskey)}`;
}

function describe(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

function num(value: unknown): number | undefined {
  return typeof value === 'number' && Number.isFinite(value) ? value : undefined;
}

function str(value: unknown): string | undefined {
  return typeof value === 'string' && value !== '' ? value : undefined;
}

/** Maps a relay login_error to the error code returned to the agent. */
export function mapLoginError(accesskey: string, message: Record<string, unknown>): McpError {
  const reason = message['reason'];
  const text = str(message['msg']) ?? 'login rejected';
  const daemonVersion = str(message['daemon_version']);
  switch (reason) {
    case 'invalid_jwt':
      return new McpError('LOGIN_REQUIRED', `the relay rejected the credential: ${text}`);
    case 'device_not_found':
      return new McpError('DEVICE_UNKNOWN', text, { accesskey });
    case 'daemon_offline':
      return new McpError('DEVICE_OFFLINE', text, { daemonVersion });
    case 'daemon_mcp_unsupported':
      return new McpError('DAEMON_TOO_OLD', text, { daemonVersion });
    case 'quota_exceeded':
      return new McpError('QUOTA_EXCEEDED', text, {
        used: num(message['used']),
        limit: num(message['limit']),
        resetAt: num(message['reset_at']),
      });
    case 'quota_unavailable':
      return new McpError('SERVER', `quota service unavailable: ${text}`);
    case 'too_many_mcp':
      return new McpError('SERVER', `too many MCP connections to this device: ${text}`);
    default:
      // The browser-path rejections carry no reason: invalid accesskey, or a
      // JWT that does not own the accesskey.
      return new McpError('DEVICE_UNKNOWN', text, { accesskey });
  }
}

/**
 * One device's relay connection: login, per-cid SPAKE2 handshake, encrypted
 * request/reply, keepalive.
 */
export class DeviceLink {
  readonly accesskey: string;
  private readonly deps: RelayDeps;
  private readonly label: string;

  private ws: WebSocket | null = null;
  /** Bumped on every teardown; events from older sockets are ignored. */
  private epoch = 0;
  private cid: string | null = null;
  private channel: SecureChannel | null = null;
  /** Security code that produced a successful handshake; memory only. */
  private cachedCode: string | null = null;
  private daemonOnline = false;
  daemonVersion: string | null = null;
  secCodeEnabled = false;
  secureCap = false;
  /** Epoch ms until which calls fail fast because the daily quota is used up. */
  private quotaBlockedUntil = 0;
  private quotaInfo: Record<string, ErrorDetail> = {};

  private rid = 0;
  private pending = new Map<number, PendingRequest>();
  private loginWaiter: Deferred<void> | null = null;
  private handshake: Handshake | null = null;
  private keepaliveTimer: NodeJS.Timeout | null = null;
  private lastPongAt = 0;
  private disposed = false;

  constructor(accesskey: string, deps: RelayDeps) {
    this.accesskey = accesskey;
    this.deps = deps;
    this.label = `device ${accesskey.slice(0, 6)}…`;
  }

  get isConnected(): boolean {
    return this.ws !== null && this.ws.readyState === this.deps.WebSocketImpl.OPEN && this.cid !== null;
  }

  get isChannelReady(): boolean {
    return this.channel !== null && this.channel.isActive;
  }

  get isDaemonOnline(): boolean {
    return this.daemonOnline;
  }

  /** Makes the link ready for an encrypted request: connected, daemon online, channel established. */
  async ensureReady(securityCode?: string): Promise<void> {
    if (this.disposed) throw new McpError('NETWORK', 'relay client was shut down');

    if (this.deps.now() < this.quotaBlockedUntil) {
      throw new McpError('QUOTA_EXCEEDED', 'daily quota reached', this.quotaInfo);
    }
    if (this.quotaBlockedUntil !== 0) {
      // Past the reset time: start over so the relay re-checks the quota.
      this.quotaBlockedUntil = 0;
      this.quotaInfo = {};
      this.drop('quota reset');
    }

    if (!this.isConnected) await this.connect();
    if (!this.daemonOnline) {
      throw new McpError('DEVICE_OFFLINE', 'daemon is not connected to the relay');
    }
    await this.ensureChannel(securityCode);
  }

  /** Sends one encrypted request and waits for the mcp_reply with the same rid. */
  async request(request: Record<string, unknown>, waitMs: number): Promise<McpReply> {
    const channel = this.channel;
    const cid = this.cid;
    if (!channel || !cid) throw new McpError('NETWORK', 'secure channel is not established');
    const rid = ++this.rid;
    const envelope = channel.wrapJSON({ rid, ...request });
    const waiter = deferred<McpReply>();
    const timer = setTimeout(() => {
      this.pending.delete(rid);
      waiter.reject(new McpError('TIMEOUT', `${waitMs + this.deps.timeouts.replyGrace} ms`));
    }, waitMs + this.deps.timeouts.replyGrace);
    this.pending.set(rid, { resolve: waiter.resolve, reject: waiter.reject, timer });
    try {
      this.sendRaw(encodeFrame(cid, { type: envelope.type, seq: envelope.seq, data: envelope.data }));
    } catch (err) {
      clearTimeout(timer);
      this.pending.delete(rid);
      this.drop('relay send failed');
      waiter.reject(err);
    }
    return waiter.promise;
  }

  /** Tears the connection down. In-flight requests fail with NETWORK; the cached security code is kept. */
  drop(reason: string): void {
    this.epoch++;
    this.stopKeepalive();
    const ws = this.ws;
    this.ws = null;
    this.cid = null;
    this.daemonOnline = false;
    if (ws) {
      try {
        ws.close();
      } catch {
        /* already closed */
      }
    }
    const err = new McpError('NETWORK', reason);
    this.resetChannel();
    const login = this.loginWaiter;
    this.loginWaiter = null;
    login?.reject(err);
    this.failPending(err);
    this.deps.log.debug(`[relay] ${this.label}: link dropped (${reason})`);
  }

  dispose(): void {
    this.disposed = true;
    this.cachedCode = null;
    this.drop('shut down');
  }

  state(): LinkState {
    return { connected: this.isConnected, daemonOnline: this.daemonOnline, channelReady: this.isChannelReady };
  }

  // ── connect + login ──

  private async connect(): Promise<void> {
    const token = this.deps.token();
    if (!token) throw new McpError('LOGIN_REQUIRED', 'no saved credential');

    const { addr } = await this.deps.api.browserConnect(this.accesskey);

    if (this.ws) this.drop('reconnecting');
    const epoch = ++this.epoch;
    const waiter = deferred<void>();
    this.loginWaiter = waiter;
    this.daemonOnline = false;

    let ws: WebSocket;
    try {
      ws = new this.deps.WebSocketImpl(relayUrl(addr, this.accesskey));
    } catch (err) {
      this.loginWaiter = null;
      throw new McpError('SERVER', `cannot open relay connection: ${describe(err)}`);
    }
    this.ws = ws;

    const timer = setTimeout(() => this.drop('relay login timed out'), this.deps.timeouts.login);
    timer.unref?.();
    try {
      ws.addEventListener('open', () => {
        if (epoch !== this.epoch) return;
        try {
          // Same two-step login as the browser role: JWT first, then accesskey.
          this.sendRaw(JSON.stringify({ type: TYPE_JWT, token }));
          this.sendRaw(JSON.stringify({ type: TYPE_LOGIN, accesskey: this.accesskey }));
        } catch (err) {
          this.drop(describe(err));
        }
      });
      ws.addEventListener('message', (event: MessageEvent) => {
        if (epoch !== this.epoch || typeof event.data !== 'string') return; // the mcp lane is text only
        this.onFrame(event.data);
      });
      ws.addEventListener('close', (event: CloseEvent) => {
        if (epoch !== this.epoch) return;
        const reason = str(event.reason);
        this.drop(`relay connection closed (code ${event.code}${reason ? `: ${reason}` : ''})`);
      });
      await waiter.promise;
    } finally {
      clearTimeout(timer);
      if (this.loginWaiter === waiter) this.loginWaiter = null;
    }
    if (epoch !== this.epoch) throw new McpError('NETWORK', 'relay connection closed');

    // Fresh connection: request ids and the crypto sequence both start over.
    this.rid = 0;
    this.lastPongAt = this.deps.now();
    this.startKeepalive(epoch);
    this.deps.log.info(`[relay] ${this.label}: logged in (daemon ${this.daemonVersion ?? 'unknown'})`);
  }

  private sendRaw(text: string): void {
    const ws = this.ws;
    if (!ws || ws.readyState !== this.deps.WebSocketImpl.OPEN) {
      throw new McpError('NETWORK', 'relay connection is not open');
    }
    try {
      ws.send(text);
    } catch (err) {
      throw new McpError('NETWORK', `relay send failed: ${describe(err)}`);
    }
  }

  private startKeepalive(epoch: number): void {
    this.stopKeepalive();
    const timer = setInterval(() => {
      if (epoch !== this.epoch) return;
      const since = this.deps.now() - this.lastPongAt;
      if (since > this.deps.timeouts.keepaliveDead) {
        this.drop(`no keepalive reply for ${Math.round(since / 1000)}s`);
        return;
      }
      try {
        // Bare "ping": answered at the relay edge, the Durable Object stays asleep.
        this.sendRaw(KEEPALIVE_TEXT);
      } catch (err) {
        this.drop(describe(err));
      }
    }, this.deps.timeouts.keepaliveInterval);
    timer.unref?.();
    this.keepaliveTimer = timer;
  }

  private stopKeepalive(): void {
    if (this.keepaliveTimer) clearInterval(this.keepaliveTimer);
    this.keepaliveTimer = null;
  }

  // ── inbound frames ──

  private onFrame(text: string): void {
    const frame = parseIncomingFrame(text);
    switch (frame.kind) {
      case 'keepalive':
        this.lastPongAt = this.deps.now();
        return;
      case 'control':
        this.onControl(frame.type, frame.message);
        return;
      case 'lane':
        this.onLane(frame.type, frame.message);
        return;
      default:
        this.deps.log.debug(`[relay] ${this.label}: dropped an unrecognized frame`);
    }
  }

  private onControl(type: string, message: Record<string, unknown>): void {
    const role = message['role'];
    switch (type) {
      case TYPE_LOGIN_OK:
        this.onLoginOk(message);
        return;
      case TYPE_LOGIN_ERROR:
        this.onLoginError(message);
        return;
      case TYPE_PEER_ONLINE:
        if (role === 'daemon') {
          // New daemon connection: keys do not carry over, re-run the handshake.
          this.daemonOnline = true;
          this.resetChannel();
        }
        return;
      case TYPE_PEER_OFFLINE:
        if (role === 'daemon') {
          this.daemonOnline = false;
          this.resetChannel();
          this.failPending(new McpError('DEVICE_OFFLINE', 'daemon went offline'));
        }
        return;
      case TYPE_SEC_STATUS: {
        const enabled = message['sec_code_enabled'] === true;
        if (enabled !== this.secCodeEnabled) {
          // The daemon set or cleared its code: the remembered one is stale.
          this.cachedCode = null;
        }
        this.secCodeEnabled = enabled;
        this.secureCap = message['secure_cap'] === true;
        return;
      }
      case TYPE_QUOTA_EXCEEDED: {
        this.quotaInfo = { used: num(message['used']), limit: num(message['limit']), resetAt: num(message['reset_at']) };
        this.quotaBlockedUntil = (num(message['reset_at']) ?? 0) * 1000;
        this.failPending(new McpError('QUOTA_EXCEEDED', 'daily quota reached', this.quotaInfo));
        return;
      }
      case TYPE_KICKED:
      case TYPE_SERVER_DISCONNECT:
        // Never expected for the mcp role; treat as a dropped link.
        this.drop(`relay ended the connection (${type})`);
        return;
      case TYPE_ERROR:
        this.failPending(new McpError('SERVER', `relay: ${String(message['msg'] ?? 'error')}`));
        return;
      default:
    }
  }

  private onLoginOk(message: Record<string, unknown>): void {
    const cid = str(message['cid']);
    if (message['role'] !== 'mcp' || !cid) {
      // An older relay treats mcp as browser. Refuse to continue on that link.
      const waiter = this.loginWaiter;
      this.loginWaiter = null;
      this.drop('relay does not support the mcp role');
      waiter?.reject(new McpError('SERVER', 'the relay does not support the mcp role yet (it needs to be upgraded)'));
      return;
    }
    this.cid = cid;
    this.secCodeEnabled = message['sec_code_enabled'] === true;
    this.secureCap = message['secure_cap'] === true;
    this.daemonVersion = str(message['daemon_version']) ?? null;
    // The relay only accepts an mcp login while the daemon is online.
    this.daemonOnline = true;
    this.loginWaiter?.resolve();
  }

  private onLoginError(message: Record<string, unknown>): void {
    const err = mapLoginError(this.accesskey, message);
    if (err.code === 'QUOTA_EXCEEDED') {
      this.quotaInfo = { ...err.details };
      this.quotaBlockedUntil = (num(err.details['resetAt']) ?? 0) * 1000;
    }
    if (err.code === 'LOGIN_REQUIRED') this.deps.onAuthRejected?.();
    // Never retried. The relay closes the socket after this message.
    const waiter = this.loginWaiter;
    this.loginWaiter = null;
    this.resetChannel();
    waiter?.reject(err);
  }

  private onLane(type: string, message: Record<string, unknown>): void {
    switch (type) {
      case TYPE_PAKE_REPLY:
        this.onPakeReply(message);
        return;
      case TYPE_SEC_OK:
        this.onSecOk(message);
        return;
      case TYPE_SECURE_READY:
        this.onSecureReady();
        return;
      case TYPE_SEC_CODE_ERROR:
        this.onSecCodeError(message);
        return;
      case TYPE_ENC_TERM: {
        if (!this.channel) return; // nothing is accepted before secure_ready
        let inner: unknown;
        try {
          inner = this.channel.unwrapJSON(message);
        } catch (err) {
          this.deps.log.warn(
            `[relay] ${this.label}: dropped an undecryptable frame (${err instanceof SecureChannelError ? err.kind : describe(err)})`,
          );
          return;
        }
        if (isMcpReply(inner)) this.settle(inner); // anything else is silently ignored
        return;
      }
      default:
        this.deps.log.debug(`[relay] ${this.label}: ignored lane message ${type}`);
    }
  }

  private settle(reply: McpReply): void {
    const pending = this.pending.get(reply.rid);
    if (!pending) return;
    this.pending.delete(reply.rid);
    clearTimeout(pending.timer);
    pending.resolve(reply);
  }

  private failPending(err: McpError): void {
    for (const [rid, pending] of this.pending) {
      this.pending.delete(rid);
      clearTimeout(pending.timer);
      pending.reject(err);
    }
  }

  // ── handshake ──

  private async ensureChannel(securityCode?: string): Promise<void> {
    if (this.isChannelReady) return;
    if (!this.secureCap) {
      throw new McpError('DAEMON_TOO_OLD', 'daemon does not advertise the secure channel', {
        daemonVersion: this.daemonVersion ?? undefined,
      });
    }
    let code = securityCode ?? this.cachedCode ?? undefined;
    if (code === undefined) {
      if (this.secCodeEnabled) {
        // Do not even try: a guess costs one of the daemon's attempts.
        throw new McpError('SECURITY_CODE_REQUIRED', 'device requires a security code');
      }
      code = DEFAULT_SEC_CODE;
    }
    await this.runHandshake(code);
  }

  private runHandshake(code: string): Promise<void> {
    const cid = this.cid;
    if (!cid) return Promise.reject(new McpError('NETWORK', 'not logged in to the relay'));
    // A handshake still in progress (e.g. after a reconnect) is abandoned.
    this.rejectHandshake(new McpError('NETWORK', 'handshake superseded'));

    const sid = randomBytes(16);
    const hs: Handshake = {
      code,
      sid,
      state: newSpake2Client(scalarFromPassword(code)),
      keys: null,
      tagB: null,
      done: deferred<void>(),
      timer: setTimeout(() => {
        if (this.handshake !== hs) return;
        this.finishHandshake(new McpError('TIMEOUT', `handshake timed out after ${this.deps.timeouts.handshake} ms`));
      }, this.deps.timeouts.handshake),
    };
    hs.timer.unref?.();
    this.handshake = hs;
    try {
      this.sendRaw(encodeFrame(cid, { type: TYPE_PAKE_START, sid: b64(sid), pa: b64(hs.state.shareBytes()) }));
    } catch (err) {
      // Nobody awaits hs.done yet, so clear it without settling.
      this.handshake = null;
      clearTimeout(hs.timer);
      return Promise.reject(err);
    }
    return hs.done.promise;
  }

  private onPakeReply(message: Record<string, unknown>): void {
    const hs = this.handshake;
    const pb = str(message['pb']);
    if (!hs || message['sid'] !== b64(hs.sid) || !pb) return;
    try {
      // The transcript is bound to accesskey|cid so a handshake cannot be
      // moved to another lane by the relay.
      const result = hs.state.finish(hs.sid, `${this.accesskey}|${this.cid ?? ''}`, unb64(pb));
      hs.keys = result.keys;
      hs.tagB = result.tagB;
      // Prove we know the code, then wait for the daemon's own proof (sec_ok).
      this.sendRaw(encodeFrame(this.cid ?? '', { type: TYPE_SEC_CONFIRM, tag_a: b64(result.tagA) }));
    } catch (err) {
      this.finishHandshake(new McpError('SERVER', `handshake failed: ${describe(err)}`));
    }
  }

  private onSecOk(message: Record<string, unknown>): void {
    const hs = this.handshake;
    const tagB = str(message['tag_b']);
    if (!hs || !hs.keys || !hs.tagB || !tagB) return;
    if (!verifyTag(unb64(tagB), hs.tagB)) {
      // With a correct code this only happens when the peer is not the real
      // daemon: refuse to send anything on this channel.
      this.finishHandshake(new McpError('SERVER', 'handshake verification failed: the daemon identity could not be confirmed'));
    }
  }

  private onSecureReady(): void {
    const hs = this.handshake;
    if (!hs || !hs.keys) return;
    this.channel = SecureChannel.client({ kc2s: hs.keys.kc2s, ks2c: hs.keys.ks2c }, MCP_INNER_MAX_BYTES);
    this.cachedCode = hs.code;
    this.deps.log.debug(`[relay] ${this.label}: secure channel established`);
    this.finishHandshake(null);
  }

  private onSecCodeError(message: Record<string, unknown>): void {
    // Forget the cached code so the agent is asked again. Never retried here.
    this.cachedCode = null;
    this.finishHandshake(
      new McpError('WRONG_SECURITY_CODE', 'the daemon rejected the security code', {
        remainingAttempts: num(message['remaining_attempts']),
      }),
    );
  }

  private finishHandshake(err: McpError | null): void {
    const hs = this.handshake;
    this.handshake = null;
    if (!hs) return;
    clearTimeout(hs.timer);
    if (err) hs.done.reject(err);
    else hs.done.resolve();
  }

  private rejectHandshake(err: McpError): void {
    this.finishHandshake(err);
  }

  /** Clears the secure channel (keys zeroed). The cached security code survives. */
  private resetChannel(): void {
    this.rejectHandshake(new McpError('NETWORK', 'secure channel was reset'));
    this.channel?.reset();
    this.channel = null;
  }
}

/**
 * Routes requests to the right device link and applies the retry policy: only
 * idempotent requests are retried, once, after a reconnect.
 */
export class RelayClient {
  private readonly deps: RelayDeps;
  private readonly links = new Map<string, DeviceLink>();
  /** Per-device promise chains that serialize the "become ready" steps. */
  private readonly gates = new Map<string, Promise<void>>();

  constructor(opts: RelayOptions) {
    this.deps = {
      api: opts.api,
      token: opts.token,
      log: opts.log ?? noopLogger,
      WebSocketImpl: opts.WebSocketImpl ?? WebSocket,
      timeouts: { ...DEFAULT_TIMEOUTS, ...opts.timeouts },
      now: opts.now ?? (() => Date.now()),
      onAuthRejected: opts.onAuthRejected,
    };
  }

  private link(accesskey: string): DeviceLink {
    let link = this.links.get(accesskey);
    if (!link) {
      link = new DeviceLink(accesskey, this.deps);
      this.links.set(accesskey, link);
    }
    return link;
  }

  /** Runs `task` once every earlier ready-step of the same device has settled. */
  private gate(accesskey: string, task: () => Promise<void>): Promise<void> {
    const previous = this.gates.get(accesskey) ?? Promise.resolve();
    let release!: () => void;
    const turn = new Promise<void>((resolve) => {
      release = resolve;
    });
    this.gates.set(accesskey, previous.then(() => turn));
    return previous.then(task).finally(release);
  }

  /**
   * Sends one request to the daemon on `accesskey` and returns its decrypted
   * reply. Throws McpError for every infrastructure failure.
   */
  async send(accesskey: string, request: Record<string, unknown>, opts: SendOptions = {}): Promise<McpReply> {
    const link = this.link(accesskey);
    const waitMs = opts.waitMs ?? 0;
    const once = async (): Promise<McpReply> => {
      await this.gate(accesskey, () => link.ensureReady(opts.securityCode));
      return link.request(request, waitMs);
    };
    try {
      return await once();
    } catch (err) {
      if (!opts.retryOnTransient || !isTransient(err)) throw err;
      this.deps.log.info(`[relay] device ${accesskey.slice(0, 6)}…: retrying once after ${describe(err)}`);
      link.drop('retrying after a lost reply');
      return once();
    }
  }

  state(accesskey: string): LinkState {
    return this.link(accesskey).state();
  }

  /** Drops every relay connection and forgets the cached security codes. */
  closeAll(): void {
    for (const link of this.links.values()) link.dispose();
    this.links.clear();
    this.gates.clear();
  }
}

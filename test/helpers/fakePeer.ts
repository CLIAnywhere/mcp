// A stand-in for "relay + daemon" on one WebSocket connection, built from the
// server side of the crypto port. It follows the wire protocol the way the
// Go daemon does: two-step login, per-cid SPAKE2 handshake, enc_term data
// plane. Tests use it to drive the real relay client over a real socket.

import { newSpake2Server, scalarFromPassword, verifyTag, type Spake2State } from '../../dist/crypto/spake2.js';
import { SecureChannel } from '../../dist/crypto/secureChannel.js';
import { MCP_INNER_MAX_BYTES, b64, encodeFrame, unb64 } from '../../dist/protocol.js';
import { startWsServer, type WsConn, type WsServerOptions, type WsTestServer } from './wsServer.js';

export interface FakePeerOptions {
  cid?: string;
  secCodeEnabled?: boolean;
  securityCode?: string;
  daemonVersion?: string;
  secureCap?: boolean;
  /** When set, answered with login_error instead of login_ok. */
  loginError?: Record<string, unknown>;
  /** When set, sent verbatim instead of the normal login_ok (old-relay emulation). */
  loginOkOverride?: Record<string, unknown>;
  /** Produces the inner reply for a decrypted request. Return null to lose the reply. */
  reply?: (inner: Record<string, unknown>, peer: FakePeer) => Record<string, unknown> | null;
  /** Send a wrong tag_b (a peer that cannot prove it knows the code). */
  forgeTagB?: boolean;
  /** Leave requests unanswered without a channel, to simulate a dead daemon. */
  answerPing?: boolean;
}

const QUERY_ID = '0123456789abcdef0123456789abcdef';

export function defaultReply(inner: Record<string, unknown>): Record<string, unknown> {
  const rid = inner['rid'];
  switch (inner['type']) {
    case 'mcp_exec':
      return {
        type: 'mcp_reply',
        rid,
        ok: true,
        op: 'exec',
        query_id: QUERY_ID,
        status: 'exited',
        data: 'hello\n',
        offset: 0,
        next_offset: 6,
        eof: true,
        total_bytes: 6,
        started_at: 1_000,
        ended_at: 1_500,
      };
    case 'mcp_query':
      return { type: 'mcp_reply', rid, ok: true, op: 'query', query_id: inner['query_id'], status: 'running', eof: false, total_bytes: 0 };
    case 'mcp_kill':
      return { type: 'mcp_reply', rid, ok: true, op: 'kill', query_id: inner['query_id'], status: 'killed' };
    case 'mcp_shells':
      return {
        type: 'mcp_reply',
        rid,
        ok: true,
        op: 'shells',
        default: 'cmd',
        shells: [
          { name: 'cmd', path: 'C:\\Windows\\system32\\cmd.exe', default: true },
          { name: 'powershell', path: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe' },
        ],
      };
    default:
      return { type: 'mcp_reply', rid, ok: true, op: 'list', tasks: [] };
  }
}

export class FakePeer {
  readonly accesskey: string;
  readonly opts: FakePeerOptions;
  readonly cid: string;

  logins: string[] = [];
  jwt: string | null = null;
  /** Plaintext lane frames received (handshake), decoded. */
  lane: Record<string, unknown>[] = [];
  /** Decrypted inner requests, in order. */
  requests: Record<string, unknown>[] = [];
  pings = 0;
  handshakes = 0;
  rejectedCodes = 0;
  private conn: WsConn | null = null;
  private pake: Spake2State | null = null;
  private sid = '';
  private pa = '';
  private channel: SecureChannel | null = null;

  constructor(accesskey: string, opts: FakePeerOptions = {}) {
    this.accesskey = accesskey;
    this.opts = opts;
    this.cid = opts.cid ?? '3f9a1c2b';
  }

  attach(conn: WsConn): void {
    this.conn = conn;
    conn.onText((text) => {
      void this.onText(text);
    });
  }

  /** Sends a plaintext control message (no cid), like the relay does. */
  control(message: Record<string, unknown>): void {
    this.conn?.sendText(JSON.stringify(message));
  }

  /** Sends an arbitrary encrypted inner message once the channel exists. */
  sendInner(message: Record<string, unknown>): void {
    if (this.channel) this.sendLane({ ...this.channel.wrapJSON(message) });
  }

  /** Sends a raw text frame as-is. */
  sendRaw(text: string): void {
    this.conn?.sendText(text);
  }

  /** Closes the connection from the relay side. */
  drop(code = 1001, reason = 'going away'): void {
    this.conn?.close(code, reason);
  }

  private sendLane(message: Record<string, unknown>): void {
    this.conn?.sendText(encodeFrame(this.cid, message));
  }

  private async onText(text: string): Promise<void> {
    if (text === 'ping') {
      // The relay edge answers the keepalive without waking the DO.
      this.pings++;
      if (this.opts.answerPing !== false) this.conn?.sendText('pong');
      return;
    }
    let msg: Record<string, unknown>;
    try {
      msg = JSON.parse(text) as Record<string, unknown>;
    } catch {
      return;
    }
    const type = msg['type'];

    if (type === 'jwt') {
      this.jwt = String(msg['token'] ?? '');
      return;
    }
    if (type === 'login') {
      this.logins.push(String(msg['accesskey'] ?? ''));
      if (this.opts.loginError) {
        this.control({ type: 'login_error', ...this.opts.loginError });
        this.conn?.close(1008, 'login rejected');
        return;
      }
      if (this.opts.loginOkOverride) {
        this.control(this.opts.loginOkOverride);
        return;
      }
      this.control({
        type: 'login_ok',
        role: 'mcp',
        cid: this.cid,
        daemon_version: this.opts.daemonVersion ?? '1.1.0',
        sec_code_enabled: this.opts.secCodeEnabled === true,
        secure_cap: this.opts.secureCap !== false,
      });
      return;
    }

    if (!text.startsWith(`{"cid":"${this.cid}"`)) return; // not for this lane
    this.lane.push(msg);
    switch (type) {
      case 'pake_start': {
        this.handshakes++;
        const code = this.opts.securityCode ?? '000000';
        this.pake = newSpake2Server(scalarFromPassword(code));
        this.sid = String(msg['sid'] ?? '');
        this.pa = String(msg['pa'] ?? '');
        this.sendLane({ type: 'pake_reply', sid: this.sid, pb: b64(this.pake.shareBytes()) });
        return;
      }
      case 'sec_confirm': {
        if (!this.pake) return;
        const result = this.pake.finish(unb64(this.sid), `${this.accesskey}|${this.cid}`, unb64(this.pa));
        const tagA = unb64(String(msg['tag_a'] ?? ''));
        if (!verifyTag(tagA, result.tagA)) {
          this.rejectedCodes++;
          this.sendLane({ type: 'sec_code_error', remaining_attempts: 10 });
          return;
        }
        this.sendLane({ type: 'sec_ok', tag_b: b64(this.opts.forgeTagB ? new Uint8Array(16).fill(7) : result.tagB) });
        this.channel = SecureChannel.server({ kc2s: result.keys.kc2s, ks2c: result.keys.ks2c }, MCP_INNER_MAX_BYTES);
        this.sendLane({ type: 'secure_ready' });
        return;
      }
      case 'enc_term': {
        if (!this.channel) return;
        const inner = this.channel.unwrapJSON(msg) as Record<string, unknown>;
        this.requests.push(inner);
        const reply = this.opts.reply ? await this.opts.reply(inner, this) : defaultReply(inner);
        if (reply) this.sendLane({ ...this.channel.wrapJSON(reply) });
        return;
      }
      default:
    }
  }
}

export interface FakeRelay {
  server: WsTestServer;
  /** One peer per accepted connection, in order. */
  peers: FakePeer[];
  /** API object handed to the relay client. */
  api: { browserConnect(accesskey: string): Promise<{ addr: string }> };
  connectCalls: number;
}

/** Starts a local "relay" that behaves like the daemon for `accesskey`. */
export async function startFakeRelay(
  accesskey: string,
  opts: FakePeerOptions & Pick<WsServerOptions, 'rejectStatus'> = {},
): Promise<FakeRelay> {
  const peers: FakePeer[] = [];
  const { rejectStatus, ...peerOptions } = opts;
  const server = await startWsServer({
    rejectStatus,
    onConnection: (conn: WsConn) => {
      const peer = new FakePeer(accesskey, peerOptions);
      peer.attach(conn);
      peers.push(peer);
    },
  });
  const relay: FakeRelay = {
    server,
    peers,
    connectCalls: 0,
    api: {
      browserConnect: async (key: string) => {
        if (key !== accesskey) throw new Error(`unexpected accesskey ${key}`);
        relay.connectCalls++;
        return { addr: server.url };
      },
    },
  };
  return relay;
}

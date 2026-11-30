// protocol.ts — wire constants and frame helpers for the mcp lane
//.
//
// Every mcp-lane frame is a WebSocket text frame whose JSON first key is the
// connection id: {"cid":"3f9a1c2b","type":…}. The relay routes on that prefix
// without parsing the rest, so the cid must stay the first key.

/** Inner JSON budget of the mcp lane (only rides the relay, never P2P). */
export const MCP_INNER_MAX_BYTES = 192 * 1024;

/** Public default code used by daemons that have no security code set. */
export const DEFAULT_SEC_CODE = '000000';

export const MAX_CMD_BYTES = 16 * 1024;
export const MAX_ENV_ENTRIES = 32;
export const MAX_ENV_KEY_LENGTH = 64;
export const MAX_ENV_VALUE_BYTES = 2048;
export const MAX_CWD_BYTES = 4096;
/** Longest shell name accepted in an mcp_exec request. */
export const MAX_SHELL_NAME_LENGTH = 32;

export const EXEC_DEFAULT_WAIT_MS = 5_000;
export const EXEC_MAX_WAIT_MS = 60_000;
export const QUERY_DEFAULT_MAX_BYTES = 32_768;
export const QUERY_MAX_MAX_BYTES = 131_072;
export const QUERY_MAX_WAIT_MS = 30_000;

/** Extra time allowed on top of wait_ms for a reply to arrive. */
export const REPLY_GRACE_MS = 20_000;

export const CONNECT_TIMEOUT_MS = 10_000;
export const HANDSHAKE_TIMEOUT_MS = 10_000;
export const KEEPALIVE_INTERVAL_MS = 30_000;
export const KEEPALIVE_DEAD_MS = 90_000;

/** Bare keepalive text: the relay edge answers it with "pong" without waking the DO. */
export const KEEPALIVE_TEXT = 'ping';
export const KEEPALIVE_REPLY = 'pong';

/** Plaintext handshake messages (first key is the cid). */
export const TYPE_PAKE_START = 'pake_start';
export const TYPE_PAKE_REPLY = 'pake_reply';
export const TYPE_SEC_CONFIRM = 'sec_confirm';
export const TYPE_SEC_OK = 'sec_ok';
export const TYPE_SECURE_READY = 'secure_ready';
export const TYPE_SEC_CODE_ERROR = 'sec_code_error';

/** Encrypted envelope type; the inner payload is one of the MCP_* messages. */
export const TYPE_ENC_TERM = 'enc_term';

/** Inner request messages (encrypted). */
export const MCP_EXEC = 'mcp_exec';
export const MCP_QUERY = 'mcp_query';
export const MCP_KILL = 'mcp_kill';
export const MCP_LIST = 'mcp_list';
export const MCP_SHELLS = 'mcp_shells';
export const MCP_REPLY = 'mcp_reply';

/** Relay login handshake (same as the browser role). */
export const TYPE_JWT = 'jwt';
export const TYPE_LOGIN = 'login';
export const TYPE_LOGIN_OK = 'login_ok';
export const TYPE_LOGIN_ERROR = 'login_error';

/** Relay control messages addressed to the MCP connection (no cid, never counted). */
export const TYPE_PEER_ONLINE = 'peer_online';
export const TYPE_PEER_OFFLINE = 'peer_offline';
export const TYPE_SEC_STATUS = 'sec_status';
export const TYPE_QUOTA_EXCEEDED = 'quota_exceeded';
export const TYPE_KICKED = 'kicked';
export const TYPE_SERVER_DISCONNECT = 'server_disconnect';
export const TYPE_ERROR = 'error';

export const CID_PREFIX = '{"cid":"';

const utf8 = new TextEncoder();

export function byteLength(text: string): number {
  return utf8.encode(text).length;
}

/**
 * Serializes a mcp-lane frame with the cid as the first key. The daemon does
 * the same splice on its side (it prefixes {"cid":"…", to its own JSON).
 */
export function encodeFrame(cid: string, message: Record<string, unknown>): string {
  const body = JSON.stringify(message);
  return `${CID_PREFIX}${JSON.stringify(cid).slice(1, -1)}",${body.slice(1)}`;
}

/** cid of a frame whose first key is "cid"; null for anything else. */
export function frameCid(text: string): string | null {
  if (!text.startsWith(CID_PREFIX)) return null;
  const end = text.indexOf('"', CID_PREFIX.length);
  if (end < 0) return null;
  return text.slice(CID_PREFIX.length, end);
}

export type IncomingFrame =
  | { kind: 'keepalive' }
  | { kind: 'lane'; type: string; message: Record<string, unknown> }
  | { kind: 'control'; type: string; message: Record<string, unknown> }
  | { kind: 'unknown' };

/** Classifies one incoming text frame. Unparseable frames are reported as unknown. */
export function parseIncomingFrame(text: string): IncomingFrame {
  if (text === KEEPALIVE_REPLY) return { kind: 'keepalive' };
  if (!text.startsWith('{')) return { kind: 'unknown' };
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return { kind: 'unknown' };
  }
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) return { kind: 'unknown' };
  const message = parsed as Record<string, unknown>;
  const type = typeof message['type'] === 'string' ? (message['type'] as string) : '';
  if (!type) return { kind: 'unknown' };
  if (text.startsWith(CID_PREFIX)) return { kind: 'lane', type, message };
  return { kind: 'control', type, message };
}

export function b64(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('base64');
}

export function unb64(text: string): Uint8Array {
  return Uint8Array.from(Buffer.from(text, 'base64'));
}

// ── inner messages of the encrypted data plane ──

export type TaskStatus = 'running' | 'exited' | 'killed';

/** One entry of an op=list reply. */
export interface TaskInfo {
  query_id: string;
  status: TaskStatus;
  exit_code?: number;
  started_at?: number;
  ended_at?: number;
  total_bytes?: number;
  truncated?: boolean;
  /** Command text, truncated to 200 characters by the daemon. */
  cmd?: string;
}

interface ReplyBase {
  type: typeof MCP_REPLY;
  rid: number;
}

/** daemon → MCP reply (decrypted). A failed reply carries code/error instead of a payload. */
export interface ReplyFailure extends ReplyBase {
  /**
   * Absent when false: the daemon is Go and omits zero-valued fields, so a
   * failed reply arrives without "ok" at all.
   */
  ok?: false;
  code?: string;
  error?: string;
}

export interface ReplyTask extends ReplyBase {
  ok: true;
  op: 'exec' | 'query';
  query_id: string;
  status: TaskStatus;
  /** Omitted when 0; -1 when the process was killed by a signal. */
  exit_code?: number;
  exit_desc?: string;
  /** UTF-8 chunk starting at offset; omitted when empty. */
  data?: string;
  offset?: number;
  next_offset?: number;
  eof?: boolean;
  truncated?: boolean;
  total_bytes?: number;
  started_at?: number;
  ended_at?: number;
}

export interface ReplyKill extends ReplyBase {
  ok: true;
  op: 'kill';
  query_id: string;
  status: TaskStatus;
}

export interface ReplyList extends ReplyBase {
  ok: true;
  op: 'list';
  tasks?: TaskInfo[];
}

/** One entry of an op=shells reply: a shell the device can run commands with. */
export interface ShellInfo {
  /** Value for the `shell` field of an mcp_exec request. */
  name: string;
  /** Absolute path of the interpreter. */
  path?: string;
  /** True for the shell used when mcp_exec names no shell. */
  default?: boolean;
}

export interface ReplyShells extends ReplyBase {
  ok: true;
  op: 'shells';
  /** Name of the default shell. */
  default: string;
  /** Available shells, the default one first. */
  shells?: ShellInfo[];
}

export type McpReply = ReplyFailure | ReplyTask | ReplyKill | ReplyList | ReplyShells;

/**
 * Narrowing helper for the relay client. A failed reply may legally arrive
 * without "ok" (see ReplyFailure); treating that as "not a reply" would leave
 * the request pending until it times out.
 */
export function isMcpReply(value: unknown): value is McpReply {
  if (value === null || typeof value !== 'object') return false;
  const v = value as Record<string, unknown>;
  if (v['type'] !== MCP_REPLY) return false;
  const rid = v['rid'];
  const ok = v['ok'];
  return typeof rid === 'number' && Number.isInteger(rid) && (ok === undefined || typeof ok === 'boolean');
}

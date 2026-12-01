// errors.ts — the error vocabulary returned to the calling agent.
//
// Every infrastructure failure surfaces as a tool error whose text starts with
// a stable error code, so the agent can branch on it. A
// non-zero exit code of a remote command is NOT an error here: that is a normal
// result carrying the exit code.

export const ERROR_CODES = [
  'LOGIN_REQUIRED',
  'DEVICE_UNKNOWN',
  'DEVICE_OFFLINE',
  'DAEMON_TOO_OLD',
  'SECURITY_CODE_REQUIRED',
  'WRONG_SECURITY_CODE',
  'QUOTA_EXCEEDED',
  'TASK_NOT_FOUND',
  'TOO_MANY_TASKS',
  'TIMEOUT',
  'NETWORK',
  'SERVER',
] as const;

export type ErrorCode = (typeof ERROR_CODES)[number];

export type ErrorDetail = string | number | boolean | null | undefined;

export class McpError extends Error {
  readonly code: ErrorCode;
  /** Machine-readable context used when rendering the message (never secrets). */
  readonly details: Record<string, ErrorDetail>;

  constructor(code: ErrorCode, message: string, details: Record<string, ErrorDetail> = {}) {
    super(message);
    this.name = 'McpError';
    this.code = code;
    this.details = { ...details };
  }
}

const QUOTA_RESET_FORMAT = new Intl.DateTimeFormat('en-US', {
  timeZone: 'Asia/Shanghai',
  year: 'numeric',
  month: '2-digit',
  day: '2-digit',
  hour: '2-digit',
  minute: '2-digit',
  hourCycle: 'h23',
});

function short(value: string): string {
  return value.length > 12 ? `${value.slice(0, 12)}…` : value;
}

function quotaResetAt(resetAt: unknown): string {
  const seconds = typeof resetAt === 'number' ? resetAt : Number(resetAt);
  if (!Number.isFinite(seconds) || seconds <= 0) return 'the next day (00:00 Beijing time)';
  const date = new Date(seconds * 1000);
  return `${QUOTA_RESET_FORMAT.format(date)} Beijing time`;
}

/** Renders the user-facing guidance that goes with an error code. */
export function errorText(err: McpError): string {
  const d = err.details;
  switch (err.code) {
    case 'LOGIN_REQUIRED':
      return `LOGIN_REQUIRED: Not logged in, or the saved credential has expired. Ask the user to run "npx clianywhere-mcp login" in their terminal, then retry. (${err.message})`;
    case 'DEVICE_UNKNOWN': {
      const key = typeof d['accesskey'] === 'string' ? (d['accesskey'] as string) : '';
      if (!key) {
        const count = typeof d['deviceCount'] === 'number' ? ` The account has ${String(d['deviceCount'])} device(s), so accesskey is required.` : '';
        return `DEVICE_UNKNOWN: accesskey is missing or not one of this account's devices.${count} Call list_devices and pass an accesskey from that list.`;
      }
      return `DEVICE_UNKNOWN: accesskey "${short(key)}" is not one of this account's devices. Call list_devices and use an accesskey from that list.`;
    }
    case 'DEVICE_OFFLINE':
      return `DEVICE_OFFLINE: The device is offline (its daemon is not connected). Ask the user to start the CLIAnywhere daemon on that computer, then retry later.`;
    case 'DAEMON_TOO_OLD': {
      const version = typeof d['daemonVersion'] === 'string' && d['daemonVersion'] ? ` (version ${d['daemonVersion']})` : '';
      return `DAEMON_TOO_OLD: The daemon on this device${version} does not support MCP. Ask the user to update the CLIAnywhere daemon on that computer to version 1.1.0 or later.`;
    }
    case 'SECURITY_CODE_REQUIRED':
      return 'SECURITY_CODE_REQUIRED: This device requires its 6-digit security code. Ask the user for it (the code set for CLIAnywhere on that computer) and retry with security_code. Do not guess: wrong guesses can shut the daemon down.';
    case 'WRONG_SECURITY_CODE': {
      const left = typeof d['remainingAttempts'] === 'number' ? ` (${String(d['remainingAttempts'])} attempts left before the daemon shuts down)` : '';
      return `WRONG_SECURITY_CODE: The security code was rejected${left}. Ask the user to confirm the code before trying again. Do not retry on your own.`;
    }
    case 'QUOTA_EXCEEDED': {
      const usage = typeof d['used'] === 'number' && typeof d['limit'] === 'number' ? ` (${String(d['used'])}/${String(d['limit'])} used today)` : '';
      return `QUOTA_EXCEEDED: The daily MCP quota for this account is used up${usage}. It resets at ${quotaResetAt(d['resetAt'])}. Tell the user they can wait until then, or upgrade the subscription (Plus or Pro) for a higher daily quota.`;
    }
    case 'TASK_NOT_FOUND': {
      const id = typeof d['queryId'] === 'string' ? ` "${String(d['queryId'])}"` : '';
      return `TASK_NOT_FOUND: query_id${id} is unknown. It may have expired (results are kept for about 10 minutes after a task ends) or the daemon or MCP server was restarted.`;
    }
    case 'TOO_MANY_TASKS':
      return `TOO_MANY_TASKS: The device has too many tasks. Call list_tasks and kill the ones no longer needed. (${err.message})`;
    case 'TIMEOUT':
      return `TIMEOUT: No reply from the device in time (${err.message}). The command may still have started: call list_tasks to check before running it again.`;
    case 'NETWORK':
      return `NETWORK: Could not reach the CLIAnywhere servers (${err.message}). You can retry.`;
    case 'SERVER':
      return `SERVER: The server reported an error (${err.message}).`;
    default: {
      // Exhaustiveness guard: a new code must get its own guidance.
      const unreachable: never = err.code;
      throw new Error(`unhandled error code: ${String(unreachable)}`);
    }
  }
}

/** Tool result shape for a failed call (structurally compatible with the SDK's CallToolResult). */
export type ToolErrorResult = {
  content: { type: 'text'; text: string }[];
  isError: true;
};

/** Converts any thrown value into a tool error result. */
export function toToolError(err: unknown): ToolErrorResult {
  const text = err instanceof McpError ? errorText(err) : `SERVER: Unexpected error (${err instanceof Error ? err.message : String(err)}).`;
  return { content: [{ type: 'text', text }], isError: true };
}

/** True when a retry after reconnecting is meaningful (the link or reply was lost). */
export function isTransient(err: unknown): boolean {
  return err instanceof McpError && (err.code === 'NETWORK' || err.code === 'TIMEOUT');
}

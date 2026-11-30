// commands.ts — the human-facing CLI subcommands (login / logout / status / config).
//
// These run outside MCP server mode, so they write to stdout freely. All texts
// are English, like the agent-facing tool texts.

import type { Readable } from 'node:stream';
import type { Me } from '../api.js';
import { CliAnywhereClient } from '../client.js';
import { ConfigError, isLoggedIn, normalizeServerUrl } from '../config.js';
import { McpError } from '../errors.js';
import { jwtExpiry } from '../jwt.js';
import { PACKAGE_NAME } from '../version.js';
import { openBrowser } from './browser.js';
import { PromptAborted, readLine } from './prompt.js';

export interface Io {
  input: Readable;
  /** Normal output. */
  out(line: string): void;
  /** Error output. */
  err(line: string): void;
}

export const USAGE = `Usage: clianywhere-mcp [options] [command]

Commands:
  (none)               Start the MCP server on stdio (launched by an MCP client)
  login                Sign in by scanning a QR code, then save the credential
  logout               Delete the saved credential
  status               Show the account, today's quota and the devices
  config               Show the current configuration
  config server <url>  Switch to another globalserver URL
  --version            Print the version

Options:
  --config-dir <dir>   Configuration directory (default: the per-OS user config directory; also CLIAW_MCP_CONFIG_DIR)
  --server <url>       Server URL used by login
  --no-browser         Do not open a browser for login, only print the link
  --verbose            Write debug logs to stderr (also CLIAW_MCP_DEBUG=1)
  -h, --help           Show this help`;

const PLAN_NAMES: Record<string, string> = { free: 'Free', plus: 'Plus', pro: 'Pro' };

function planName(plan: string): string {
  return PLAN_NAMES[plan] ?? plan;
}

function failure(err: unknown): string {
  if (err instanceof McpError) {
    return err.code === 'NETWORK'
      ? `Cannot reach the server: ${err.message}`
      : err.code === 'LOGIN_REQUIRED'
        ? 'The credential is invalid or has expired'
        : err.message;
  }
  return err instanceof Error ? err.message : String(err);
}

/** login: QR session in the browser, then the pasted credential is verified and saved. */
export async function runLogin(client: CliAnywhereClient, io: Io, opts: { open: boolean; attempts?: number }): Promise<number> {
  const api = client.apiClient();
  const attempts = opts.attempts ?? 3;

  let sessionId: string;
  try {
    sessionId = await api.qrCreate();
  } catch (err) {
    io.err(`Failed to create the login session: ${failure(err)}`);
    return 1;
  }
  const url = api.loginPageUrl(sessionId);
  io.out('Complete the sign-in in your browser:');
  io.out(url);
  io.out('');
  const opened = opts.open ? await openBrowser(url) : false;
  io.out(opened ? 'Tried to open your browser; if it did not open, copy the link above manually.' : 'Could not open a browser automatically, copy the link above manually.');
  io.out('Scan the QR code on that page with the CLIAnywhere app and confirm, then copy the credential shown on the page, paste it here and press Enter (Ctrl+C to cancel).');
  io.out('The QR code is valid for 4 minutes. Once signed in, an AI agent can run commands on the devices bound to your account.');
  io.out('');

  for (let attempt = 1; attempt <= attempts; attempt++) {
    io.out(attempt === 1 ? 'Paste the credential: ' : `Paste the credential again (${attemptsLeft(attempts - attempt + 1)}): `);
    let pasted: string;
    try {
      pasted = await readLine(io.input, { mute: true });
    } catch (err) {
      if (err instanceof PromptAborted) {
        io.out('');
        io.out('Cancelled.');
        return 130;
      }
      io.err(`Failed to read input: ${err instanceof Error ? err.message : String(err)}`);
      return 1;
    }
    // Tolerate surrounding whitespace and the quotes some clipboards add.
    const token = pasted.trim().replace(/^["'`]+|["'`]+$/g, '').trim();
    if (token === '') {
      io.err('No credential was received.');
      continue;
    }
    let me: Me;
    try {
      me = await api.getMe(token);
    } catch (err) {
      if (err instanceof McpError && err.code === 'LOGIN_REQUIRED') {
        io.err('The credential is invalid or has expired. Copy it again from the web page; if the QR code has expired, run login again.');
        continue;
      }
      io.err(`Failed to verify the credential: ${failure(err)}`);
      return 1;
    }
    try {
      await client.persistToken(token, me);
    } catch (err) {
      io.err(`Failed to save the credential: ${err instanceof Error ? err.message : String(err)}`);
      return 1;
    }
    io.out(`Signed in as ${me.username} (${planName(me.plan)}). The credential is saved in ${client.configPath}`);
    io.out('');
    io.out('Add this to your MCP client configuration (npx can be replaced with clianywhere-mcp):');
    io.out(`{ "mcpServers": { "clianywhere": { "command": "npx", "args": ["-y", "${PACKAGE_NAME}"] } } }`);
    return 0;
  }
  io.err('Too many invalid attempts, sign-in failed. Run login again.');
  return 1;
}

const BEIJING_TIME = new Intl.DateTimeFormat('en-US', {
  timeZone: 'Asia/Shanghai',
  year: 'numeric',
  month: '2-digit',
  day: '2-digit',
  hour: '2-digit',
  minute: '2-digit',
  hourCycle: 'h23',
});

/**
 * A unix timestamp as a person reads it: `2026/11/25 04:16 Beijing time`. The
 * day is the one the quota uses (UTC+8), and year-month-day avoids the
 * month/day ambiguity of the en-US default order.
 */
export function beijingTime(seconds: number): string {
  const part = Object.fromEntries(BEIJING_TIME.formatToParts(new Date(seconds * 1000)).map((p) => [p.type, p.value]));
  return `${part['year']}/${part['month']}/${part['day']} ${part['hour']}:${part['minute']} Beijing time`;
}

/** "3 attempts left", "1 attempt left". */
function attemptsLeft(count: number): string {
  return `${count} ${count === 1 ? 'attempt' : 'attempts'} left`;
}

/** logout: forgets the credential on this machine. */
export async function runLogout(client: CliAnywhereClient, io: Io): Promise<number> {
  const cfg = await client.load();
  if (!isLoggedIn(cfg)) {
    io.out('Not logged in.');
    return 0;
  }
  await client.logout();
  io.out('Signed out, the local credential was deleted.');
  return 0;
}

/** status: account, quota for today, devices. */
export async function runStatus(client: CliAnywhereClient, io: Io): Promise<number> {
  const cfg = await client.load();
  io.out(`Server: ${cfg.server_url}`);
  io.out(`Config file: ${client.configPath}`);
  if (!isLoggedIn(cfg)) {
    io.out('Sign-in: not logged in. Run clianywhere-mcp login.');
    return 0;
  }

  const api = client.apiClient();
  let me: Me;
  try {
    me = await api.getMe(cfg.token);
  } catch (err) {
    io.out(err instanceof McpError && err.code === 'LOGIN_REQUIRED' ? 'Sign-in: the credential is no longer valid, run login again.' : `Sign-in: could not be confirmed (${failure(err)})`);
    return 1;
  }
  const exp = jwtExpiry(cfg.token);
  io.out(`Signed in as ${me.username}, plan ${planName(me.plan)}`);
  io.out(exp ? `Credential valid until: ${beijingTime(exp)}` : 'Credential valid until: unknown');

  try {
    const usage = await api.getUsage(cfg.token);
    const reset = usage.reset_at ? beijingTime(usage.reset_at) : 'midnight Beijing time';
    io.out(`MCP quota today: ${usage.used}/${usage.limit} used, resets at ${reset}`);
  } catch (err) {
    io.out(`MCP quota today: unavailable (${failure(err)})`);
  }

  try {
    const devices = await api.listDevices(cfg.token);
    io.out(`Devices (${devices.length}):`);
    for (const device of devices) {
      const state = typeof device.online === 'boolean' ? (device.online ? 'online' : 'offline') : 'unknown';
      io.out(`  - ${device.device_name || 'Unnamed device'}  ${state}  daemon ${device.daemon_version ?? 'unknown'}  accesskey ${device.accesskey}`);
    }
  } catch (err) {
    io.out(`Devices: unavailable (${failure(err)})`);
  }
  return 0;
}

/** config: show settings, or `config server <url>` to switch server. */
export async function runConfig(client: CliAnywhereClient, args: string[], io: Io): Promise<number> {
  if (args.length === 0) {
    const cfg = await client.load();
    io.out(`server_url = ${cfg.server_url}`);
    io.out(`config file = ${client.configPath}`);
    io.out('To change the server: clianywhere-mcp config server <url>');
    return 0;
  }
  if (args[0] === 'server' && args.length <= 2) {
    const cfg = await client.load();
    if (args.length === 2) {
      let url: string;
      try {
        url = normalizeServerUrl(args[1]!);
      } catch (err) {
        io.err(err instanceof ConfigError ? err.message : String(err));
        return 2;
      }
      try {
        await client.setServerUrl(url);
      } catch (err) {
        io.err(err instanceof ConfigError ? err.message : String(err));
        return 1;
      }
      io.out(`Server URL updated to ${url}`);
      return 0;
    }
    io.out(`server_url = ${cfg.server_url}`);
    return 0;
  }
  io.err(`Unknown config arguments: ${args.join(' ')}`);
  io.err('Usage: clianywhere-mcp config [server <url>]');
  return 2;
}

// index.ts — bin entry point.
//
//   clianywhere-mcp                 MCP server on stdio (launched by an MCP client)
//   clianywhere-mcp login           QR login, saves the credential
//   clianywhere-mcp logout          forgets the credential
//   clianywhere-mcp status          account, quota, devices
//   clianywhere-mcp config [...]    show or change the server URL
//
// Without a command nothing but the MCP protocol is ever written to stdout.
//
// This module has no side effects on import; the executable wrapper is
// bin/clianywhere-mcp.js.

import type { Readable } from 'node:stream';
import { CliAnywhereClient } from './client.js';
import { runConfig, runLogin, runLogout, runStatus, USAGE, type Io } from './cli/commands.js';
import { CONFIG_DIR_ENV, ConfigError, configFilePath, defaultConfigDir, normalizeServerUrl } from './config.js';
import { loggerFromEnv } from './log.js';
import { startServer } from './server.js';
import { PACKAGE_NAME, VERSION } from './version.js';

export interface ParsedArgs {
  configDir: string;
  verbose: boolean;
  serverUrl?: string;
  openBrowser: boolean;
  positional: string[];
}

/** Parses command line arguments. Returns an error message instead of throwing. */
export function parseArgs(argv: string[], env: Record<string, string | undefined> = process.env): { args: ParsedArgs; error?: string } {
  const args: ParsedArgs = {
    configDir: env[CONFIG_DIR_ENV] || defaultConfigDir(env),
    verbose: false,
    openBrowser: true,
    positional: [],
  };
  let error: string | undefined;
  const valueAfter = (name: string, index: number): string | undefined => {
    const value = argv[index + 1];
    if (value === undefined || (value.startsWith('-') && value !== '-')) {
      error = `${name} requires a value`;
      return undefined;
    }
    return value;
  };

  for (let i = 0; i < argv.length && !error; i++) {
    const arg = argv[i]!;
    if (arg === '--') {
      args.positional.push(...argv.slice(i + 1));
      break;
    } else if (arg.startsWith('--config-dir=')) {
      args.configDir = arg.slice('--config-dir='.length);
    } else if (arg === '--config-dir') {
      const value = valueAfter(arg, i);
      if (value !== undefined) args.configDir = value;
      i++;
    } else if (arg.startsWith('--server=')) {
      args.serverUrl = arg.slice('--server='.length);
    } else if (arg === '--server') {
      const value = valueAfter(arg, i);
      if (value !== undefined) args.serverUrl = value;
      i++;
    } else if (arg === '--no-browser') {
      args.openBrowser = false;
    } else if (arg === '--verbose') {
      args.verbose = true;
    } else if (arg.startsWith('-') && arg !== '-') {
      error = `Unknown option: ${arg}`;
    } else {
      args.positional.push(arg);
    }
  }
  return { args, error };
}

export interface MainIo {
  stdin: Readable;
  stdout(line: string): void;
  stderr(line: string): void;
  env: Record<string, string | undefined>;
}

/** Runs one CLI invocation and returns the process exit code. */
export async function main(argv: string[], io: MainIo): Promise<number> {
  if (argv.includes('--help') || argv.includes('-h')) {
    io.stdout(USAGE);
    return 0;
  }
  if (argv.includes('--version') || argv.includes('-v')) {
    io.stdout(VERSION);
    return 0;
  }
  const { args, error } = parseArgs(argv, io.env);
  if (error) {
    io.stderr(error);
    io.stderr(`Run ${PACKAGE_NAME} --help for usage.`);
    return 2;
  }

  const log = loggerFromEnv(args.verbose, io.env);
  const configPath = configFilePath(args.configDir);
  const client = new CliAnywhereClient({ configPath, log });
  const cliIo: Io = { input: io.stdin, out: (line) => io.stdout(line), err: (line) => io.stderr(line) };
  const command = args.positional[0] ?? 'serve';

  try {
    switch (command) {
      case 'serve': {
        const running = await startServer({ configPath, log });
        // The stdio transport closes by itself when the client goes away.
        const protocol = running.server.server;
        const closed = new Promise<void>((resolve) => {
          const previous = protocol.onclose;
          protocol.onclose = () => {
            resolve();
            previous?.();
          };
        });
        await closed;
        await running.close();
        return 0;
      }
      case 'login': {
        await client.load();
        if (args.serverUrl) await client.setServerUrl(normalizeServerUrl(args.serverUrl));
        return runLogin(client, cliIo, { open: args.openBrowser });
      }
      case 'logout':
        return runLogout(client, cliIo);
      case 'status':
        return runStatus(client, cliIo);
      case 'config':
        return runConfig(client, args.positional.slice(1), cliIo);
      default:
        io.stderr(`Unknown command: ${command}`);
        io.stderr(`Run ${PACKAGE_NAME} --help for usage.`);
        return 2;
    }
  } catch (err) {
    const message = err instanceof ConfigError ? err.message : err instanceof Error ? err.message : String(err);
    io.stderr(message);
    return 1;
  }
  // Note: stdin is deliberately not touched here. Pausing it while a command
  // is still waiting for input would stop that command from ever receiving a
  // line (a paused stream stays paused even once a listener is attached).
}

/** Wires main() to the real process and exits with its code. Called by bin/clianywhere-mcp.js. */
export async function run(): Promise<void> {
  let code = 1;
  try {
    code = await main(process.argv.slice(2), {
      stdin: process.stdin,
      stdout: (line) => process.stdout.write(`${line}\n`),
      stderr: (line) => process.stderr.write(`${line}\n`),
      env: process.env,
    });
  } catch (err) {
    process.stderr.write(`${err instanceof Error ? (err.stack ?? err.message) : String(err)}\n`);
  } finally {
    process.exitCode = code;
    // Flush stdout before exiting; the timer is a safety net if it never drains.
    process.stdout.write('', () => process.exit(code));
    setTimeout(() => process.exit(code), 1000).unref();
  }
}

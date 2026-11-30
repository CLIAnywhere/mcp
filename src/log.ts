// log.ts — diagnostics that never touch stdout.
//
// In MCP server mode stdout carries the protocol, so every log line goes to
// stderr. Logging is off by default (enable with --verbose or
// CLIAW_MCP_DEBUG=1). Credentials, security codes and command output must
// never be logged, regardless of this switch.

export interface Logger {
  debug(message: string): void;
  info(message: string): void;
  warn(message: string): void;
  error(message: string): void;
}

export const noopLogger: Logger = {
  debug: () => {},
  info: () => {},
  warn: () => {},
  error: () => {},
};

/** Creates a stderr logger. */
export function createLogger(write: (line: string) => void = (line) => process.stderr.write(line)): Logger {
  const emit = (level: string, message: string): void => {
    write(`${new Date().toISOString()} [${level}] ${message}\n`);
  };
  return {
    debug: (message) => emit('debug', message),
    info: (message) => emit('info', message),
    warn: (message) => emit('warn', message),
    error: (message) => emit('error', message),
  };
}

/** Resolves the logger from the environment: --verbose or CLIAW_MCP_DEBUG=1 enables it. */
export function loggerFromEnv(verbose: boolean, env: Record<string, string | undefined> = process.env): Logger {
  const flag = env['CLIAW_MCP_DEBUG'];
  return verbose || (flag !== undefined && flag !== '' && flag !== '0') ? createLogger() : noopLogger;
}

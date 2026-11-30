// config.ts — where the account credential lives on this machine.
//
// One JSON file, mode 0600, written atomically (temp file + rename). It holds
// the account JWT, which grants command execution on the user's devices: it is
// never logged and never written anywhere else.

import { chmod, mkdir, readFile, rename, rm, writeFile } from 'node:fs/promises';
import { randomBytes } from 'node:crypto';
import { homedir } from 'node:os';
import path from 'node:path';

export const DEFAULT_SERVER_URL = 'https://globalserver.clianywhere.com';

/** Environment variable that overrides the config directory (also --config-dir). */
export const CONFIG_DIR_ENV = 'CLIAW_MCP_CONFIG_DIR';

export interface StoredConfig {
  server_url: string;
  /** Account JWT; empty string when logged out. */
  token: string;
  username?: string;
  plan?: string;
  user_id?: number;
}

export class ConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ConfigError';
  }
}

export function defaultConfig(): StoredConfig {
  return { server_url: DEFAULT_SERVER_URL, token: '' };
}

/** Resolves the per-OS config directory: Linux ~/.config, macOS ~/Library/Application Support, Windows %APPDATA%. */
export function defaultConfigDir(
  env: Record<string, string | undefined> = process.env,
  platform: string = process.platform,
  home: string = homedir(),
): string {
  if (platform === 'win32') {
    const appData = env['APPDATA'];
    return path.join(appData && appData !== '' ? appData : path.join(home, 'AppData', 'Roaming'), 'clianywhere-mcp');
  }
  if (platform === 'darwin') {
    return path.join(home, 'Library', 'Application Support', 'clianywhere-mcp');
  }
  const xdg = env['XDG_CONFIG_HOME'];
  return path.join(xdg && xdg !== '' && path.isAbsolute(xdg) ? xdg : path.join(home, '.config'), 'clianywhere-mcp');
}

export function configFilePath(configDir: string): string {
  return path.join(configDir, 'config.json');
}

/** Normalizes a server URL: http(s) only, no trailing slash. Throws ConfigError otherwise. */
export function normalizeServerUrl(url: string): string {
  let parsed: URL;
  try {
    parsed = new URL(url.trim());
  } catch {
    throw new ConfigError(`Invalid server URL: ${url}`);
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new ConfigError(`The server URL must start with http:// or https://: ${url}`);
  }
  if (parsed.pathname !== '/' || parsed.search !== '' || parsed.hash !== '') {
    throw new ConfigError(`The server URL must be only a scheme and host, without a path: ${url}`);
  }
  return parsed.origin;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

/**
 * Loads the config. A missing file means "logged out with defaults". A file
 * that exists but cannot be understood is an error rather than a silent
 * logout, so the user does not lose a credential to a glitch.
 */
export async function loadConfig(filePath: string): Promise<StoredConfig> {
  let text: string;
  try {
    text = await readFile(filePath, 'utf8');
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return defaultConfig();
    throw new ConfigError(`Cannot read the config file ${filePath}: ${(err as Error).message}`);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new ConfigError(`The config file is not valid JSON: ${filePath}`);
  }
  if (!isPlainObject(parsed)) throw new ConfigError(`The config file has an unexpected format: ${filePath}`);
  const cfg = defaultConfig();
  if (typeof parsed['server_url'] === 'string' && parsed['server_url'] !== '') cfg.server_url = parsed['server_url'];
  if (typeof parsed['token'] === 'string') cfg.token = parsed['token'];
  if (typeof parsed['username'] === 'string') cfg.username = parsed['username'];
  if (typeof parsed['plan'] === 'string') cfg.plan = parsed['plan'];
  if (typeof parsed['user_id'] === 'number' && Number.isFinite(parsed['user_id'])) cfg.user_id = parsed['user_id'];
  return cfg;
}

/**
 * Writes the config atomically: the new content goes to a temp file in the same
 * directory (created 0600), which then replaces the target via rename. A crash
 * midway leaves either the old or the new file, never a half-written one.
 */
export async function saveConfig(filePath: string, cfg: StoredConfig): Promise<void> {
  const dir = path.dirname(filePath);
  await mkdir(dir, { recursive: true, mode: 0o700 });
  const tmp = path.join(dir, `.${path.basename(filePath)}.${process.pid}.${randomBytes(6).toString('hex')}.tmp`);
  const body = `${JSON.stringify(cfg, null, 2)}\n`;
  try {
    await writeFile(tmp, body, { mode: 0o600, flag: 'wx' });
    await rename(tmp, filePath);
  } catch (err) {
    await rm(tmp, { force: true }).catch(() => {});
    throw new ConfigError(`Cannot write the config file ${filePath}: ${(err as Error).message}`);
  }
  // rename keeps the temp file's 0600, but be explicit for odd filesystems.
  await chmod(filePath, 0o600).catch(() => {});
}

/** Deletes the config file. A missing file is not an error. */
export async function deleteConfig(filePath: string): Promise<void> {
  await rm(filePath, { force: true });
}

export function isLoggedIn(cfg: StoredConfig): boolean {
  return cfg.token.trim() !== '';
}

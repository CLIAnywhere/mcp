// browser.ts — opening the login page in the user's default browser.

import { spawn, type ChildProcess, type SpawnOptions } from 'node:child_process';

/** Spawn implementation; tests inject a fake so no real browser is ever launched. */
export type SpawnFn = (command: string, args: string[], options: SpawnOptions) => ChildProcess;

/** The opener command of each platform. */
export function commandFor(url: string, platform: string): [string, string[]] {
  switch (platform) {
    case 'darwin':
      return ['open', [url]];
    case 'win32':
      // rundll32 avoids the quoting rules of `cmd /c start`.
      return ['rundll32', ['url.dll,FileProtocolHandler', url]];
    default:
      return ['xdg-open', [url]];
  }
}

/**
 * Opens the URL in the default browser. Resolves false when no browser could
 * be started (headless host, missing xdg-open); the caller then relies on the
 * printed link.
 */
export function openBrowser(url: string, platform: string = process.platform, spawnImpl: SpawnFn = spawn): Promise<boolean> {
  return new Promise<boolean>((resolve) => {
    const [command, args] = commandFor(url, platform);
    let settled = false;
    try {
      const child = spawnImpl(command, args, { stdio: 'ignore', detached: true });
      child.once('error', () => {
        if (!settled) {
          settled = true;
          resolve(false);
        }
      });
      child.once('spawn', () => {
        child.unref();
        if (!settled) {
          settled = true;
          resolve(true);
        }
      });
    } catch {
      resolve(false);
    }
  });
}

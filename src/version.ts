// version.ts - the package name and version, read from package.json.
//
// npm always ships package.json with the package, whatever `files` lists, so
// the published CLI reports the version it was published as without a second
// copy of the number to keep in sync. A hard-coded copy was wrong once
// already: 1.0.1 answered --version with 1.0.0.

import { createRequire } from 'node:module';

const manifest = createRequire(import.meta.url)('../package.json') as { name?: string; version?: string };

export const PACKAGE_NAME = manifest.name ?? 'clianywhere-mcp';

export const VERSION = manifest.version ?? '0.0.0';

export const USER_AGENT = `${PACKAGE_NAME}/${VERSION}`;

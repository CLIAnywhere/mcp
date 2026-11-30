import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { PACKAGE_NAME, USER_AGENT, VERSION } from '../dist/version.js';

// False whenever the version is copied by hand instead of being read from the
// manifest: a release bumped to 1.0.1 kept answering --version with 1.0.0.
test('the name and version come from package.json', () => {
  const manifest = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')) as {
    name: string;
    version: string;
  };
  assert.equal(VERSION, manifest.version);
  assert.equal(PACKAGE_NAME, manifest.name);
  assert.equal(USER_AGENT, `${manifest.name}/${manifest.version}`);
  assert.match(manifest.version, /^\d+\.\d+\.\d+/);
});

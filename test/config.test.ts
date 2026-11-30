import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readdir, readFile, rm, stat, writeFile, chmod, mkdir } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import type { TestContext } from 'node:test';
import {
  CONFIG_DIR_ENV,
  DEFAULT_SERVER_URL,
  ConfigError,
  configFilePath,
  defaultConfig,
  defaultConfigDir,
  deleteConfig,
  isLoggedIn,
  loadConfig,
  normalizeServerUrl,
  saveConfig,
} from '../dist/config.js';

// Every test writes into its own temporary directory, never the real user config.
async function tempDir(t: TestContext): Promise<string> {
  const dir = await mkdtemp(path.join(tmpdir(), 'clianywhere-mcp-test-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  return dir;
}

test('defaultConfigDir follows the OS convention', () => {
  assert.equal(defaultConfigDir({}, 'linux', '/home/me'), '/home/me/.config/clianywhere-mcp');
  assert.equal(defaultConfigDir({ XDG_CONFIG_HOME: '/xdg' }, 'linux', '/home/me'), '/xdg/clianywhere-mcp');
  // A relative XDG_CONFIG_HOME is ignored.
  assert.equal(defaultConfigDir({ XDG_CONFIG_HOME: 'relative' }, 'linux', '/home/me'), '/home/me/.config/clianywhere-mcp');
  assert.equal(defaultConfigDir({}, 'darwin', '/Users/me'), '/Users/me/Library/Application Support/clianywhere-mcp');
  assert.equal(
    defaultConfigDir({ APPDATA: 'C:\\Users\\me\\AppData\\Roaming' }, 'win32', 'C:\\Users\\me'),
    path.join('C:\\Users\\me\\AppData\\Roaming', 'clianywhere-mcp'),
  );
  assert.equal(defaultConfigDir({}, 'win32', 'C:\\Users\\me'), path.join('C:\\Users\\me', 'AppData', 'Roaming', 'clianywhere-mcp'));
  assert.equal(CONFIG_DIR_ENV, 'CLIAW_MCP_CONFIG_DIR');
  assert.equal(configFilePath('/dir'), path.join('/dir', 'config.json'));
});

test('normalizeServerUrl accepts origins only', () => {
  assert.equal(normalizeServerUrl('https://globalserver.clianywhere.com'), 'https://globalserver.clianywhere.com');
  assert.equal(normalizeServerUrl(' https://example.com/ '), 'https://example.com');
  assert.equal(normalizeServerUrl('http://127.0.0.1:8787'), 'http://127.0.0.1:8787');
  for (const bad of ['ftp://x', 'example.com', 'https://x/api', 'https://x?a=1', 'https://x#h', '']) {
    assert.throws(() => normalizeServerUrl(bad), ConfigError, bad);
  }
});

test('a missing config file means logged out with defaults', async (t) => {
  const dir = await tempDir(t);
  const file = configFilePath(dir);
  assert.deepEqual(await loadConfig(file), defaultConfig());
  assert.equal(defaultConfig().server_url, DEFAULT_SERVER_URL);
  assert.equal(isLoggedIn(await loadConfig(file)), false);
  await deleteConfig(file); // not an error
});

test('saveConfig writes 0600 in a 0700 directory, atomically, with no leftovers', async (t) => {
  const dir = path.join(await tempDir(t), 'nested', 'config');
  const file = configFilePath(dir);

  await saveConfig(file, { server_url: 'https://s.example', token: 'tok', username: 'u', plan: 'plus', user_id: 3 });

  if (process.platform !== 'win32') {
    assert.equal((await stat(dir)).mode & 0o777, 0o700);
    assert.equal((await stat(file)).mode & 0o777, 0o600);
  }
  assert.deepEqual(await loadConfig(file), { server_url: 'https://s.example', token: 'tok', username: 'u', plan: 'plus', user_id: 3 });
  // Only config.json is left behind: no temp file from the atomic write.
  assert.deepEqual((await readdir(dir)).sort(), ['config.json']);

  // Tightens a file that previously had wider permissions.
  if (process.platform !== 'win32') {
    await chmod(file, 0o644);
    await saveConfig(file, { server_url: 'https://s.example', token: 'tok2' });
    assert.equal((await stat(file)).mode & 0o777, 0o600);
  }
  assert.deepEqual(await loadConfig(file), { server_url: 'https://s.example', token: 'tok2' });
});

test('the temp file of an interrupted save never replaces a good config', async (t) => {
  const dir = await tempDir(t);
  const file = configFilePath(dir);
  await saveConfig(file, { server_url: 'https://s.example', token: 'good' });

  // Simulate a crash: a half-written temp file sits next to the config.
  await writeFile(path.join(dir, '.config.json.999.abc.tmp'), '{"token": "ba');
  assert.equal((await loadConfig(file)).token, 'good');

  // The next save still succeeds and leaves exactly one config file.
  await saveConfig(file, { server_url: 'https://s.example', token: 'next' });
  assert.equal((await loadConfig(file)).token, 'next');
  assert.deepEqual((await readdir(dir)).filter((name) => !name.endsWith('.tmp')), ['config.json']);
});

test('concurrent saves always leave a complete, valid file', async (t) => {
  const dir = await tempDir(t);
  const file = configFilePath(dir);
  await saveConfig(file, defaultConfig());
  await Promise.all(Array.from({ length: 12 }, (_, i) => saveConfig(file, { server_url: 'https://s.example', token: `token-${i}` })));
  const cfg = await loadConfig(file);
  assert.ok(/^token-\d+$/.test(cfg.token), cfg.token);
  assert.ok(JSON.parse(await readFile(file, 'utf8')), 'file is valid JSON');
});

test('an unreadable config is an error, not a silent logout', async (t) => {
  const dir = await tempDir(t);
  const file = configFilePath(dir);
  await writeFile(file, '{not json');
  await assert.rejects(loadConfig(file), ConfigError);
  for (const bad of ['[]', '"x"', 'null', '42']) {
    await writeFile(file, bad);
    await assert.rejects(loadConfig(file), ConfigError, bad);
  }
});

test('loadConfig keeps only well-typed fields and fills the rest with defaults', async (t) => {
  const dir = await tempDir(t);
  const file = configFilePath(dir);
  await writeFile(
    file,
    JSON.stringify({ server_url: 'https://x.example', token: 't', username: 5, plan: 'pro', user_id: '9', extra: 'ignored' }),
  );
  assert.deepEqual(await loadConfig(file), { server_url: 'https://x.example', token: 't', plan: 'pro' });
});

test('saveConfig reports an unwritable location instead of throwing a raw error', async (t) => {
  const dir = await tempDir(t);
  // A directory where the config file should be makes the rename fail.
  await mkdir(configFilePath(dir));
  await assert.rejects(saveConfig(configFilePath(dir), defaultConfig()), ConfigError);
});

test('isLoggedIn ignores whitespace and logout clears the token', async (t) => {
  const dir = await tempDir(t);
  const file = configFilePath(dir);
  await saveConfig(file, { server_url: 'https://s.example', token: '  ' });
  assert.equal(isLoggedIn(await loadConfig(file)), false);
  await saveConfig(file, { server_url: 'https://s.example', token: 'abc' });
  assert.equal(isLoggedIn(await loadConfig(file)), true);
  await deleteConfig(file);
  assert.deepEqual(await loadConfig(file), defaultConfig());
});

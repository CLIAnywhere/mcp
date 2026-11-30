// The command line: argument parsing, the hidden prompt, login/logout/status/config,
// and the built bin as a real MCP server process.

import { test, type TestContext } from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtemp, readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { Readable } from 'node:stream';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/client';
import { StdioClientTransport } from '@modelcontextprotocol/client/stdio';
import { USAGE, beijingTime } from '../dist/cli/commands.js';
import { EventEmitter } from 'node:events';
import type { ChildProcess, SpawnOptions } from 'node:child_process';
import { commandFor, openBrowser, type SpawnFn } from '../dist/cli/browser.js';
import { PromptAborted, readLine } from '../dist/cli/prompt.js';
import { CONFIG_DIR_ENV, configFilePath, defaultConfigDir, loadConfig, saveConfig } from '../dist/config.js';
import { main, parseArgs } from '../dist/index.js';
import { PACKAGE_NAME, VERSION } from '../dist/version.js';
import { FAR_FUTURE, shapedToken, startFakeGlobalserver } from './helpers/fakeGlobalserver.js';

const BIN = fileURLToPath(new URL('../bin/clianywhere-mcp.js', import.meta.url));
const DEFAULT_SERVER = 'https://globalserver.clianywhere.com';
const NO_ENV: Record<string, string | undefined> = {};

async function tempDir(t: TestContext): Promise<string> {
  const dir = await mkdtemp(path.join(tmpdir(), 'clianywhere-mcp-cli-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  return dir;
}

interface Run {
  code: number;
  out: string[];
  err: string[];
}

/** Runs one CLI invocation against a private config directory. */
async function run(argv: string[], opts: { dir: string; stdin?: string[] }): Promise<Run> {
  const out: string[] = [];
  const err: string[] = [];
  const code = await main(argv, {
    stdin: Readable.from(opts.stdin ?? [], { objectMode: false }),
    stdout: (line) => out.push(line),
    stderr: (line) => err.push(line),
    env: { [CONFIG_DIR_ENV]: opts.dir },
  });
  return { code, out, err };
}

async function withFetch<T>(fetchImpl: typeof fetch, body: () => Promise<T>): Promise<T> {
  const original = globalThis.fetch;
  globalThis.fetch = fetchImpl;
  try {
    return await body();
  } finally {
    globalThis.fetch = original;
  }
}

test('parseArgs: commands, options and errors', () => {
  const base = parseArgs([], NO_ENV);
  assert.equal(base.error, undefined);
  assert.deepEqual(base.args.positional, []);
  assert.equal(base.args.openBrowser, true);
  assert.equal(base.args.verbose, false);
  assert.equal(base.args.serverUrl, undefined);
  assert.equal(base.args.configDir, defaultConfigDir(NO_ENV));

  const full = parseArgs(['login', '--config-dir', '/cfg', '--server=https://s.example', '--no-browser', '--verbose'], NO_ENV);
  assert.equal(full.error, undefined);
  assert.deepEqual(full.args.positional, ['login']);
  assert.equal(full.args.configDir, '/cfg');
  assert.equal(full.args.serverUrl, 'https://s.example');
  assert.equal(full.args.openBrowser, false);
  assert.equal(full.args.verbose, true);

  assert.deepEqual(parseArgs(['config', 'server', 'https://x'], NO_ENV).args.positional, ['config', 'server', 'https://x']);
  assert.equal(parseArgs(['--config-dir=/a'], NO_ENV).args.configDir, '/a');
  assert.equal(parseArgs([], { [CONFIG_DIR_ENV]: '/from-env' }).args.configDir, '/from-env', 'the environment variable sets the default');
  assert.equal(parseArgs(['--config-dir', '/flag'], { [CONFIG_DIR_ENV]: '/from-env' }).args.configDir, '/flag', 'the flag wins');
  assert.deepEqual(parseArgs(['exec', '--', '--not-an-option'], NO_ENV).args.positional, ['exec', '--not-an-option']);

  assert.match(parseArgs(['--config-dir'], NO_ENV).error!, /--config-dir/);
  assert.match(parseArgs(['--server', '--verbose'], NO_ENV).error!, /--server/);
  assert.match(parseArgs(['--bogus'], NO_ENV).error!, /--bogus/);
});

test('main: --version, --help, unknown command, unknown option', async (t) => {
  const dir = await tempDir(t);
  assert.deepEqual(await run(['--version'], { dir }), { code: 0, out: [VERSION], err: [] });
  assert.deepEqual(await run(['-v'], { dir }), { code: 0, out: [VERSION], err: [] });
  const help = await run(['--help'], { dir });
  assert.equal(help.code, 0);
  assert.deepEqual(help.out, [USAGE]);
  const unknownCommand = await run(['nonsense'], { dir });
  assert.equal(unknownCommand.code, 2);
  assert.deepEqual(unknownCommand.err, ['Unknown command: nonsense', `Run ${PACKAGE_NAME} --help for usage.`]);
  assert.equal((await run(['--bogus'], { dir })).code, 2);
});

test('readLine: one line from a pipe, CRLF, backspace, Ctrl+C, EOF', async () => {
  assert.equal(await readLine(Readable.from(['abc\nmore']), {}), 'abc');
  assert.equal(await readLine(Readable.from(['ab', 'cd\r\nef']), {}), 'abcd');
  assert.equal(await readLine(Readable.from(['abc\u007fd']), {}), 'abd');
  assert.equal(await readLine(Readable.from(['no newline at all']), {}), 'no newline at all');
  assert.equal(await readLine(Readable.from([]), {}), '', 'EOF without a line is an empty answer');
  // A multi-byte character split across chunks.
  assert.equal(await readLine(Readable.from([Buffer.from([0xe2]), Buffer.from([0x82, 0xac, 0xc3, 0x9f, 0x0a])]), {}), '€ß');
  await assert.rejects(readLine(Readable.from(['ab\u0003cd']), {}), PromptAborted);
});

test('openBrowser: platform commands, success and failure (no real browser is launched)', async () => {
  assert.deepEqual(commandFor('https://x.example', 'darwin'), ['open', ['https://x.example']]);
  assert.deepEqual(commandFor('https://x.example', 'win32'), ['rundll32', ['url.dll,FileProtocolHandler', 'https://x.example']]);
  assert.deepEqual(commandFor('https://x.example', 'linux'), ['xdg-open', ['https://x.example']]);
  assert.deepEqual(commandFor('https://x.example', 'freebsd'), ['xdg-open', ['https://x.example']]);

  const spawned: Array<[string, string[], SpawnOptions]> = [];
  let outcome: 'spawn' | 'error' | 'throw' = 'spawn';
  const fakeSpawn: SpawnFn = (command, args, options) => {
    spawned.push([command, args, options]);
    if (outcome === 'throw') throw new Error('EACCES');
    const child = new EventEmitter() as EventEmitter & { unref(): void };
    child.unref = () => {};
    process.nextTick(() => child.emit(outcome));
    return child as unknown as ChildProcess;
  };

  assert.equal(await openBrowser('https://x.example', 'linux', fakeSpawn), true);
  assert.deepEqual(spawned[0]!.slice(0, 2), ['xdg-open', ['https://x.example']]);
  assert.deepEqual(spawned[0]![2], { stdio: 'ignore', detached: true }, 'detached and silent: the CLI must not wait on the browser');

  outcome = 'error';
  assert.equal(await openBrowser('https://x.example', 'linux', fakeSpawn), false, 'missing opener');
  outcome = 'throw';
  assert.equal(await openBrowser('https://x.example', 'linux', fakeSpawn), false, 'spawn failure');
});

test('login: the pasted credential is verified and saved', async (t) => {
  const dir = await tempDir(t);
  const gs = startFakeGlobalserver({ acceptTokens: ['good.token'] });
  const result = await withFetch(gs.fetchImpl, () => run(['login', '--no-browser'], { dir, stdin: ['good.token\n'] }));

  assert.equal(result.code, 0, result.err.join('\n'));
  assert.deepEqual(result.err, []);
  assert.equal(result.out[0], 'Complete the sign-in in your browser:');
  assert.equal(result.out[1], `${DEFAULT_SERVER}/mcp/login?s=sid-123`);
  assert.ok(result.out.includes('Could not open a browser automatically, copy the link above manually.'));
  assert.ok(result.out.includes('Scan the QR code on that page with the CLIAnywhere app and confirm, then copy the credential shown on the page, paste it here and press Enter (Ctrl+C to cancel).'));
  assert.ok(result.out.includes('The QR code is valid for 4 minutes. Once signed in, an AI agent can run commands on the devices bound to your account.'));
  assert.ok(result.out.includes('Paste the credential: '));
  assert.ok(result.out.includes(`Signed in as alice (Plus). The credential is saved in ${configFilePath(dir)}`));
  assert.equal(result.out.at(-2), 'Add this to your MCP client configuration (npx can be replaced with clianywhere-mcp):');
  assert.equal(result.out.at(-1), `{ "mcpServers": { "clianywhere": { "command": "npx", "args": ["-y", "${PACKAGE_NAME}"] } } }`);
  // The credential itself is never printed back.
  assert.ok(!result.out.join('\n').includes('good.token'));

  assert.deepEqual(await loadConfig(configFilePath(dir)), { server_url: DEFAULT_SERVER, token: 'good.token', username: 'alice', plan: 'plus', user_id: 7 });
  assert.deepEqual(gs.paths(), ['/api/qr-login/create', '/api/me']);
  assert.deepEqual(gs.calls[0]!.body, { kind: 'mcp' });
  assert.deepEqual(await readdir(dir), ['config.json']);
});

test('login: quotes and whitespace around the credential are tolerated', async (t) => {
  const dir = await tempDir(t);
  const gs = startFakeGlobalserver({ acceptTokens: ['good.token'] });
  const result = await withFetch(gs.fetchImpl, () => run(['login', '--no-browser'], { dir, stdin: ['  "good.token"  \n'] }));
  assert.equal(result.code, 0, result.err.join('\n'));
  assert.equal((await loadConfig(configFilePath(dir))).token, 'good.token');
});

test('login: an invalid credential is asked again; three bad attempts fail', async (t) => {
  const dir = await tempDir(t);
  const gs = startFakeGlobalserver({ acceptTokens: ['good.token'], rejectStatus: 401 });
  const result = await withFetch(gs.fetchImpl, () =>
    run(['login', '--no-browser'], { dir, stdin: ['bad.token\n', ' \n', 'also-bad.token\n', 'good.token\n'] }),
  );
  assert.equal(result.code, 1, result.err.join('\n'));
  assert.ok(result.out.includes('Paste the credential: '));
  assert.ok(result.out.includes('Paste the credential again (2 attempts left): '));
  assert.ok(result.out.includes('Paste the credential again (1 attempt left): '));
  assert.deepEqual(
    result.err.filter((line) => line.startsWith('The credential is invalid')),
    ['The credential is invalid or has expired. Copy it again from the web page; if the QR code has expired, run login again.', 'The credential is invalid or has expired. Copy it again from the web page; if the QR code has expired, run login again.'],
  );
  assert.ok(result.err.includes('No credential was received.'));
  assert.equal(result.err.at(-1), 'Too many invalid attempts, sign-in failed. Run login again.');
  assert.equal((await loadConfig(configFilePath(dir))).token, '', 'nothing is saved on failure');
});

test('login: Ctrl+C aborts; an unreachable server is reported', async (t) => {
  const dir = await tempDir(t);
  const gs = startFakeGlobalserver();
  const aborted = await withFetch(gs.fetchImpl, () => run(['login', '--no-browser'], { dir, stdin: ['\u0003'] }));
  assert.equal(aborted.code, 130);
  assert.ok(aborted.out.includes('Cancelled.'));
  assert.equal((await loadConfig(configFilePath(dir))).token, '');

  const dead = startFakeGlobalserver({ networkFail: (p) => p === '/api/qr-login/create' });
  const failed = await withFetch(dead.fetchImpl, () => run(['login', '--no-browser'], { dir, stdin: [] }));
  assert.equal(failed.code, 1);
  assert.ok(failed.err[0]!.startsWith('Failed to create the login session: Cannot reach the server'));
});

test('login: --server points at another globalserver and is saved without the trailing slash', async (t) => {
  const dir = await tempDir(t);
  const gs = startFakeGlobalserver({ acceptTokens: ['good.token'] });
  const result = await withFetch(gs.fetchImpl, () => run(['login', '--no-browser', '--server', 'https://self-host.example/'], { dir, stdin: ['good.token\n'] }));
  assert.equal(result.code, 0, result.err.join('\n'));
  assert.equal(result.out[1], 'https://self-host.example/mcp/login?s=sid-123');
  assert.equal((await loadConfig(configFilePath(dir))).server_url, 'https://self-host.example');
});

test('logout, status and config', async (t) => {
  const dir = await tempDir(t);
  const token = shapedToken(FAR_FUTURE);
  const gs = startFakeGlobalserver({ acceptTokens: [token] });

  const signedOut = await withFetch(gs.fetchImpl, () => run(['status'], { dir }));
  assert.equal(signedOut.code, 0);
  assert.equal(signedOut.out[0], `Server: ${DEFAULT_SERVER}`);
  assert.equal(signedOut.out[1], `Config file: ${configFilePath(dir)}`);
  assert.equal(signedOut.out[2], 'Sign-in: not logged in. Run clianywhere-mcp login.');
  assert.deepEqual(gs.paths(), []);
  assert.equal((await run(['logout'], { dir })).out[0], 'Not logged in.');

  // Settings: show, change, reject.
  const shown = await run(['config'], { dir });
  assert.equal(shown.code, 0);
  assert.equal(shown.out[0], `server_url = ${DEFAULT_SERVER}`);
  assert.equal(shown.out[1], `config file = ${configFilePath(dir)}`);
  const changed = await run(['config', 'server', 'https://new.example/'], { dir });
  assert.equal(changed.code, 0, changed.err.join('\n'));
  assert.deepEqual(changed.out, ['Server URL updated to https://new.example']);
  assert.equal((await run(['config', 'server'], { dir })).out[0], 'server_url = https://new.example');
  const bad = await run(['config', 'server', 'ftp://nope'], { dir });
  assert.equal(bad.code, 2);
  assert.equal(bad.err[0], 'The server URL must start with http:// or https://: ftp://nope');
  assert.equal((await run(['config', 'bogus'], { dir })).code, 2);

  // Signed in: account, quota, devices.
  await saveConfig(configFilePath(dir), { server_url: DEFAULT_SERVER, token });
  const status = await withFetch(gs.fetchImpl, () => run(['status'], { dir }));
  assert.equal(status.code, 0, status.err.join('\n'));
  assert.equal(status.out[2], 'Signed in as alice, plan Plus');
  // Times are shown in Beijing time: that is the day boundary the quota uses.
  assert.equal(beijingTime(Date.parse('2027-01-15T08:00:00Z') / 1000), '2027/01/15 16:00 Beijing time');
  assert.equal(status.out[3], `Credential valid until: ${beijingTime(FAR_FUTURE)}`);
  assert.equal(status.out[4], `MCP quota today: 12/1000 used, resets at ${beijingTime(Date.parse('2027-01-15T08:00:00Z') / 1000)}`);
  assert.equal(status.out[5], 'Devices (2):');
  assert.equal(status.out[6], `  - home-pc  online  daemon 1.1.0  accesskey Cq9vT2xL8mNpK0abcdefghijklmnopqr`);
  assert.equal(status.out[7], '  - laptop  offline  daemon 1.1.0  accesskey Zx9vT2xL8mNpK0abcdefghijklmnopqr');

  const logged = await withFetch(gs.fetchImpl, () => run(['logout'], { dir }));
  assert.equal(logged.code, 0);
  assert.deepEqual(logged.out, ['Signed out, the local credential was deleted.']);
  assert.equal((await loadConfig(configFilePath(dir))).token, '');

  // A credential the server no longer accepts is an error.
  await saveConfig(configFilePath(dir), { server_url: DEFAULT_SERVER, token });
  const rejected = await withFetch(startFakeGlobalserver({ meStatus: 401 }).fetchImpl, () => run(['status'], { dir }));
  assert.equal(rejected.code, 1);
  assert.equal(rejected.out.at(-1), 'Sign-in: the credential is no longer valid, run login again.');
});

test('the built bin speaks MCP on stdio and puts nothing else on stdout', async (t) => {
  const dir = await tempDir(t);
  const transport = new StdioClientTransport({ command: process.execPath, args: [BIN, '--config-dir', dir, '--verbose'] });
  const client = new Client({ name: 'cli-test', version: '1.0.0' });
  await client.connect(transport);
  try {
    const { tools } = await client.listTools();
    assert.deepEqual(
      tools.map((tool) => tool.name),
      ['list_devices', 'list_shells', 'exec', 'exec_async', 'query', 'kill', 'list_tasks'],
    );
    // Not logged in, even with logging enabled: the protocol stream stays clean.
    const result = (await client.callTool({ name: 'exec', arguments: { cmd: 'ls' } })) as { isError?: boolean; content: { type: string; text: string }[] };
    assert.equal(result.isError, true);
    assert.match(result.content[0]!.text, /^LOGIN_REQUIRED: /);
  } finally {
    await client.close();
  }

  const version = await new Promise<string>((resolve, reject) => {
    execFile(process.execPath, [BIN, '--version'], (err, stdout) => (err ? reject(err) : resolve(stdout)));
  });
  assert.equal(version, `${VERSION}\n`);
});

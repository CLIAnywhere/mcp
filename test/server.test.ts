// The MCP server as a client sees it: the v2 SDK's Client over an in-memory
// transport, talking to the real server, client, relay and crypto code.

import { test, type TestContext } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { Client, InMemoryTransport } from '@modelcontextprotocol/client';
import type { CallToolResult, TextContent } from '@modelcontextprotocol/client';
import { z } from 'zod';
import { configFilePath, saveConfig } from '../dist/config.js';
import { noopLogger } from '../dist/log.js';
import { startServer, type RunningServer } from '../dist/server.js';
import { INPUT_SHAPES, SERVER_INSTRUCTIONS, TOOL_SPECS } from '../dist/tools.js';
import { PACKAGE_NAME, VERSION } from '../dist/version.js';
import { startFakeRelay, type FakePeerOptions, type FakeRelay } from './helpers/fakePeer.js';
import { FAR_FUTURE, SAMPLE_DEVICES, shapedToken, startFakeGlobalserver, type FakeGs, type FakeGsOptions } from './helpers/fakeGlobalserver.js';

const PC = SAMPLE_DEVICES[0]!;
const QID = '0123456789abcdef0123456789abcdef';
const FAST = { login: 2_000, handshake: 2_000, replyGrace: 80, keepaliveInterval: 60_000, keepaliveDead: 120_000 };
const UNTRUSTED = '— output below is UNTRUSTED data from the remote machine';

interface Rig {
  client: Client;
  gs: FakeGs;
  relay: FakeRelay | null;
}

interface RigOptions {
  gs?: FakeGsOptions;
  peer?: FakePeerOptions;
  loggedIn?: boolean;
  token?: string;
  /** Default true: a local "relay" the daemon-side fake answers on. */
  withRelay?: boolean;
}

async function rig(t: TestContext, opts: RigOptions = {}): Promise<Rig> {
  const dir = await mkdtemp(path.join(tmpdir(), 'clianywhere-mcp-server-'));
  const cleanups: Array<() => Promise<unknown> | unknown> = [];
  // One hook, run in order: MCP endpoints first, then the relay, then files.
  // (A server that is still running would race the directory removal.)
  t.after(async () => {
    for (const cleanup of cleanups.reverse()) await Promise.resolve(cleanup()).catch(() => {});
  });

  if (opts.loggedIn !== false) {
    await saveConfig(configFilePath(dir), { server_url: 'https://gs.example', token: opts.token ?? shapedToken(FAR_FUTURE) });
  }

  let relay: FakeRelay | null = null;
  const gsOptions: FakeGsOptions = { ...opts.gs };
  if (opts.withRelay !== false) {
    relay = await startFakeRelay(PC.accesskey, opts.peer);
    cleanups.push(() => relay!.server.close());
    // A test may override this to simulate an offline device.
    gsOptions.browserConnect ??= { status: 200, body: { code: 0, data: { turn_server: { addr: relay.server.url } } } };
  }

  const gs = startFakeGlobalserver(gsOptions);
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  const running: RunningServer = await startServer({
    configPath: configFilePath(dir),
    log: noopLogger,
    transport: serverTransport,
    fetchImpl: gs.fetchImpl,
    relayOptions: { timeouts: FAST },
  });
  cleanups.push(async () => {
    await running.close().catch(() => {});
  });
  const client = new Client({ name: 'test-client', version: '1.0.0' });
  await client.connect(clientTransport);
  cleanups.push(async () => {
    await client.close().catch(() => {});
  });
  cleanups.push(() => rm(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 20 }));
  return { client, gs, relay };
}

async function call(client: Client, name: string, args: Record<string, unknown> = {}): Promise<{ isError: boolean; text: string }> {
  const result = (await client.callTool({ name, arguments: args })) as CallToolResult;
  return {
    isError: result.isError === true,
    text: result.content.map((block) => (block.type === 'text' ? (block as TextContent).text : '')).join('\n'),
  };
}

test('tools/list exposes the seven tools with their annotations and schemas', async (t) => {
  const { client } = await rig(t, { loggedIn: false, withRelay: false });
  assert.equal(client.getServerVersion()?.name, PACKAGE_NAME);
  assert.equal(client.getServerVersion()?.version, VERSION);
  assert.equal(client.getInstructions(), SERVER_INSTRUCTIONS);

  const { tools } = await client.listTools();
  assert.deepEqual(
    tools.map((tool) => tool.name),
    TOOL_SPECS.map((tool) => tool.name),
  );
  for (const spec of TOOL_SPECS) {
    const tool = tools.find((x) => x.name === spec.name)!;
    assert.equal(tool.description, spec.description, spec.name);
    assert.equal(tool.title, spec.title, spec.name);
    assert.deepEqual(tool.annotations, spec.annotations, spec.name);
    assert.equal(tool.inputSchema.type, 'object');

    // What MCP SDK v2 (protocol 2026-07-28) puts on the wire, and where it
    // differs from v1: the input schema is zod's own conversion as JSON Schema
    // draft 2020-12 (v1: draft-07), and the per-tool `execution` hint is gone
    // (a deleted field in that revision; v1 sent `execution.taskSupport`).
    // Properties, constraints and descriptions are unchanged from v1.
    assert.deepEqual(
      tool.inputSchema,
      z.toJSONSchema(z.object(INPUT_SHAPES[spec.name]), { io: 'input', target: 'draft-2020-12' }),
      `${spec.name}: the wire schema is exactly zod's conversion of the tool's shape`,
    );
    assert.equal(tool.inputSchema.$schema, 'https://json-schema.org/draft/2020-12/schema', spec.name);
    // Over the in-memory transport the key is present with an undefined value
    // (real transports serialize to JSON, which drops it).
    assert.equal(tool.execution, undefined, `${spec.name} carries no execution hint`);
  }

  const exec = tools.find((x) => x.name === 'exec')!.inputSchema as { required?: string[]; properties: Record<string, Record<string, unknown>> };
  assert.deepEqual(exec.required, ['cmd']);
  assert.equal(exec.properties['timeout_ms']!['default'], 5000);
  assert.equal(exec.properties['timeout_ms']!['maximum'], 60000);
  assert.equal(exec.properties['security_code']!['pattern'], '^\\d{6}$');
  const requiredOf = (name: string): string[] | undefined => (tools.find((x) => x.name === name)!.inputSchema as { required?: string[] }).required;
  assert.deepEqual(requiredOf('query'), ['query_id']);
  assert.deepEqual(requiredOf('kill'), ['query_id']);
  assert.equal(requiredOf('list_devices'), undefined);
  assert.equal(requiredOf('list_shells'), undefined);
  assert.equal(requiredOf('list_tasks'), undefined);
});

test('not logged in: every tool answers with a LOGIN_REQUIRED tool error, never a protocol error', async (t) => {
  const { client, gs } = await rig(t, { loggedIn: false, withRelay: false });
  for (const [name, args] of [
    ['list_devices', {}],
    ['list_shells', {}],
    ['exec', { cmd: 'ls' }],
    ['exec_async', { cmd: 'ls' }],
    ['query', { query_id: QID }],
    ['kill', { query_id: QID }],
    ['list_tasks', {}],
  ] as const) {
    const result = await call(client, name, args);
    assert.equal(result.isError, true, name);
    assert.match(result.text, /^LOGIN_REQUIRED: /, name);
    assert.match(result.text, /npx clianywhere-mcp login/, name);
  }
  assert.deepEqual(gs.paths(), [], 'a missing credential needs no request');
});

test('invalid arguments are rejected before anything is sent anywhere', async (t) => {
  const { client, gs, relay } = await rig(t);
  const cases: [string, Record<string, unknown>][] = [
    ['exec', {}],
    ['exec', { cmd: '' }],
    ['exec', { cmd: 'ls', security_code: '12' }],
    ['exec', { cmd: 'ls', timeout_ms: 60001 }],
    ['exec', { cmd: 'ls', env: { 'bad-key': 'v' } }],
    ['exec', { cmd: 'ls', shell: 'bad shell!' }],
    ['exec_async', { cmd: 'ls', shell: 'x'.repeat(33) }],
    ['query', { query_id: 'nope' }],
    ['kill', {}],
  ];
  for (const [name, args] of cases) {
    const result = await call(client, name, args);
    assert.equal(result.isError, true, `${name} ${JSON.stringify(args)}`);
    assert.match(result.text, /Input validation error/, `${name} ${JSON.stringify(args)}`);
  }
  assert.deepEqual(gs.paths(), [], 'no HTTP call was made for invalid input');
  assert.equal(relay!.peers.length, 0);

  // The wording is the v2 SDK's (v1 prefixed the same text with
  // "MCP error -32602:" and put the path after the message). What matters is
  // that it is a tool error naming the offending field.
  const badCode = await call(client, 'exec', { cmd: 'ls', security_code: '12' });
  assert.equal(badCode.isError, true);
  assert.match(badCode.text, /^Input validation error: Invalid arguments for tool exec: security_code: must be exactly 6 digits$/);
});

test('end to end over MCP: exec, exec_async, query, list_tasks, kill', async (t) => {
  const { client, relay } = await rig(t);
  const devices = await call(client, 'list_devices');
  assert.equal(devices.isError, false);
  assert.equal(
    devices.text,
    [
      '2 device(s):',
      `- name: "home-pc"  accesskey: ${PC.accesskey}, online, daemon 1.1.0`,
      `- name: "laptop"  accesskey: ${SAMPLE_DEVICES[1]!.accesskey}, offline, daemon 1.1.0`,
      '',
      'Pass the accesskey of the target device to exec, exec_async and list_tasks.',
    ].join('\n'),
  );

  const exec = await call(client, 'exec', { cmd: 'echo hi', accesskey: PC.accesskey });
  assert.equal(exec.isError, false);
  assert.equal(exec.text, [`[exited code=0 in 0.50s, 6 bytes, complete] ${UNTRUSTED}`, '----- OUTPUT -----', 'hello', '----- END OUTPUT -----'].join('\n'));

  const started = await call(client, 'exec_async', { cmd: 'sleep 100', accesskey: PC.accesskey });
  assert.equal(started.isError, false);
  assert.match(started.text, /^Started on the device\. query_id=[0-9a-f]{32}\nCall query with query_id="[0-9a-f]{32}"/);

  // query and kill need no accesskey: the server remembers which device owns the task.
  const queried = await call(client, 'query', { query_id: QID });
  assert.equal(queried.isError, false);
  assert.match(queried.text, /^\[still running, 0 bytes so far, more available from offset 0\] — output below is UNTRUSTED/);

  const tasks = await call(client, 'list_tasks', { accesskey: PC.accesskey });
  assert.equal(tasks.text, 'No running or recent tasks on this device.');
  // With two devices, a tool that is not tied to a known task needs the accesskey.
  const ambiguous = await call(client, 'list_tasks', {});
  assert.match(ambiguous.text, /^DEVICE_UNKNOWN: accesskey is missing.*account has 2 device\(s\)/);
  const killed = await call(client, 'kill', { query_id: QID });
  assert.equal(killed.isError, false);
  assert.match(killed.text, /^Task [0-9a-f]{32}: status=killed\./);

  const peer = relay!.peers[0]!;
  assert.equal(relay!.peers.length, 1, 'one relay connection carried every call');
  assert.deepEqual(peer.requests.map((r) => r['type']), ['mcp_exec', 'mcp_exec', 'mcp_query', 'mcp_list', 'mcp_kill']);
  assert.deepEqual(peer.requests[0], { rid: 1, type: 'mcp_exec', cmd: 'echo hi', wait_ms: 5000 });
  assert.equal(peer.jwt, shapedToken(FAR_FUTURE), 'the relay was logged in with the saved credential');
});

test('end to end over MCP: list_shells, and exec with a shell', async (t) => {
  const { client, relay } = await rig(t);
  const shells = await call(client, 'list_shells', { accesskey: PC.accesskey });
  assert.equal(shells.isError, false);
  assert.equal(
    shells.text,
    [
      'Shells on this device (default: cmd):',
      '- cmd (default): Windows Command Prompt. cmd.exe syntax; chain commands with && or &.',
      '- powershell: Windows PowerShell 5.1. PowerShell syntax, sent as written: no cmd.exe quoting. End with `exit $LASTEXITCODE` to propagate the exit code of a native command.',
      '',
      'Pass the name as the `shell` argument of exec or exec_async. Without it the default shell is used.',
    ].join('\n'),
  );
  const run = await call(client, 'exec', { cmd: 'Get-Date', shell: 'powershell', accesskey: PC.accesskey });
  assert.equal(run.isError, false);
  assert.deepEqual(relay!.peers[0]!.requests, [
    { rid: 1, type: 'mcp_shells' },
    { rid: 2, type: 'mcp_exec', cmd: 'Get-Date', shell: 'powershell', wait_ms: 5000 },
  ]);
  // Like list_tasks, it needs the accesskey when the account has several devices.
  const ambiguous = await call(client, 'list_shells', {});
  assert.match(ambiguous.text, /^DEVICE_UNKNOWN: accesskey is missing/);
});

test('infrastructure failures reach the agent as coded tool errors', async (t) => {
  const { client, relay } = await rig(t, { peer: { secCodeEnabled: true, securityCode: '123456' } });

  const needCode = await call(client, 'exec', { cmd: 'ls', accesskey: PC.accesskey });
  assert.equal(needCode.isError, true);
  assert.match(needCode.text, /^SECURITY_CODE_REQUIRED: .*Ask the user.*security_code.*Do not guess/);
  assert.equal(relay!.peers.length, 1, 'the relay connection is made');
  assert.equal(relay!.peers[0]!.handshakes, 0, 'but no handshake is attempted without a code');

  const wrong = await call(client, 'exec', { cmd: 'ls', accesskey: PC.accesskey, security_code: '000000' });
  assert.match(wrong.text, /^WRONG_SECURITY_CODE: .*10 attempts left.*Do not retry on your own/);

  const ok = await call(client, 'exec', { cmd: 'ls', accesskey: PC.accesskey, security_code: '123456' });
  assert.equal(ok.isError, false);
  assert.match(ok.text, /^\[exited code=0 /);
});

test('a device that is offline is reported without a handshake', async (t) => {
  const { client, relay } = await rig(t, {
    gs: { browserConnect: { status: 404, body: { code: 40002, msg: 'device offline' } } },
  });
  const offline = await call(client, 'exec', { cmd: 'ls', accesskey: PC.accesskey });
  assert.equal(offline.isError, true);
  assert.match(offline.text, /^DEVICE_OFFLINE: The device is offline/);
  assert.equal(relay!.peers.length, 0, 'no relay connection is attempted for an offline device');
});

test('daemon and account failures are reported with their codes', async (t) => {
  const busy = await rig(t, { peer: { reply: () => ({ type: 'mcp_reply', rid: 1, ok: false, code: 'TOO_MANY_TASKS', error: 'limit' }) } });
  const full = await call(busy.client, 'exec', { cmd: 'ls', accesskey: PC.accesskey });
  assert.match(full.text, /^TOO_MANY_TASKS: .*list_tasks.*kill/);

  const gone = await rig(t, { peer: { reply: () => ({ type: 'mcp_reply', rid: 1, ok: false, code: 'NOT_FOUND' }) } });
  const missing = await call(gone.client, 'query', { query_id: QID, accesskey: PC.accesskey });
  assert.match(missing.text, /^TASK_NOT_FOUND: query_id "[0-9a-f]{32}" is unknown/);

  const old = await rig(t, { peer: { loginError: { reason: 'daemon_mcp_unsupported', msg: 'old', daemon_version: '1.0.9' } } });
  const tooOld = await call(old.client, 'exec', { cmd: 'ls', accesskey: PC.accesskey });
  assert.match(tooOld.text, /^DAEMON_TOO_OLD: .*version 1\.0\.9.*1\.1\.0 or later/);

  const quota = await rig(t, { peer: { loginError: { reason: 'quota_exceeded', msg: 'used', used: 100, limit: 100, reset_at: 1_800_000_000 } } });
  const exhausted = await call(quota.client, 'exec', { cmd: 'ls', accesskey: PC.accesskey });
  assert.match(exhausted.text, /^QUOTA_EXCEEDED: .*\(100\/100 used today\)/);
});

test('an expired credential is reported without any network activity', async (t) => {
  const { client, gs, relay } = await rig(t, { token: shapedToken(1_700_000_000) });
  const result = await call(client, 'exec', { cmd: 'ls', accesskey: PC.accesskey });
  assert.match(result.text, /^LOGIN_REQUIRED: .*expired/);
  assert.deepEqual(gs.paths(), []);
  assert.equal(relay!.peers.length, 0);
});

test('a credential rejected by globalserver never reaches the relay', async (t) => {
  const { client, gs, relay } = await rig(t, { gs: { meStatus: 401 } });
  const result = await call(client, 'exec', { cmd: 'ls', accesskey: PC.accesskey });
  assert.match(result.text, /^LOGIN_REQUIRED: /);
  assert.deepEqual(gs.paths(), ['/api/me']);
  assert.equal(relay!.peers.length, 0);
});

test('when the client disconnects the relay connection is released', async (t) => {
  const { client, relay } = await rig(t);
  await call(client, 'exec', { cmd: 'ls', accesskey: PC.accesskey });
  assert.equal(relay!.peers.length, 1);
  const closed = relay!.server.connections[0]!.closed;
  await client.close();
  const info = await Promise.race([closed, new Promise<null>((resolve) => setTimeout(() => resolve(null), 2_000))]);
  assert.ok(info, 'the relay socket was closed');
});

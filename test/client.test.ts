import { test, type TestContext } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { CliAnywhereClient } from '../dist/client.js';
import { configFilePath, loadConfig, saveConfig } from '../dist/config.js';
import { McpError } from '../dist/errors.js';
import { defaultReply, startFakeRelay, type FakePeerOptions, type FakeRelay } from './helpers/fakePeer.js';
import {
  FAR_FUTURE,
  SAMPLE_DEVICES,
  SAMPLE_ME,
  shapedToken,
  startFakeGlobalserver,
  type FakeGs,
  type FakeGsOptions,
} from './helpers/fakeGlobalserver.js';

const [PC] = SAMPLE_DEVICES as [typeof SAMPLE_DEVICES[number], typeof SAMPLE_DEVICES[number]];
const QID = '0123456789abcdef0123456789abcdef';
const FAST = { login: 2_000, handshake: 2_000, replyGrace: 80, keepaliveInterval: 60_000, keepaliveDead: 120_000 };

interface Harness {
  client: CliAnywhereClient;
  gs: FakeGs;
  relay: FakeRelay;
  file: string;
  meCalls(): number;
  deviceCalls(): number;
  /** How many times a relay address was looked up (= relay connections attempted). */
  relayCalls(): number;
}

interface Setup {
  gs?: FakeGsOptions;
  peer?: FakePeerOptions;
  token?: string;
  loggedIn?: boolean;
}

async function setup(t: TestContext, opts: Setup = {}): Promise<Harness> {
  const dir = await mkdtemp(path.join(tmpdir(), 'clianywhere-mcp-client-'));
  const cleanups: Array<() => Promise<unknown> | unknown> = [];
  // One hook, in order: the client, then the relay, then the directory.
  t.after(async () => {
    for (const cleanup of cleanups.reverse()) await Promise.resolve(cleanup()).catch(() => {});
  });
  const file = configFilePath(dir);
  if (opts.loggedIn !== false) await saveConfig(file, { server_url: 'https://gs.example', token: opts.token ?? shapedToken(FAR_FUTURE) });

  const relay = await startFakeRelay(PC.accesskey, opts.peer);
  cleanups.push(() => relay.server.close());
  const gs = startFakeGlobalserver({
    ...opts.gs,
    browserConnect: { status: 200, body: { code: 0, data: { turn_server: { addr: relay.server.url } } } },
  });
  const client = new CliAnywhereClient({ configPath: file, fetchImpl: gs.fetchImpl, relayOptions: { timeouts: FAST } });
  cleanups.push(() => client.close());
  cleanups.push(() => rm(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 20 }));
  await client.load();

  return {
    client,
    gs,
    relay,
    file,
    meCalls: () => gs.calls.filter((c) => c.path === '/api/me').length,
    deviceCalls: () => gs.calls.filter((c) => c.path === '/api/devices').length,
    /** How many times a relay address was looked up (= relay connections attempted). */
    relayCalls: () => gs.calls.filter((c) => c.path === '/api/turn/browser-connect').length,
  };
}

async function code(p: Promise<unknown>): Promise<string> {
  try {
    await p;
  } catch (err) {
    assert.ok(err instanceof McpError, `expected McpError, got ${String(err)}`);
    return (err as McpError).code;
  }
  throw new Error('expected a rejection');
}

test('not logged in: LOGIN_REQUIRED with no device or relay traffic', async (t) => {
  const h = await setup(t, { loggedIn: false });
  assert.equal(await code(h.client.exec({ cmd: 'ls' })), 'LOGIN_REQUIRED');
  assert.equal(await code(h.client.listDevices()), 'LOGIN_REQUIRED');
  assert.deepEqual(h.gs.paths(), []);
  assert.equal(h.relay.peers.length, 0);
  assert.equal(h.relay.peers.length, 0);
});

test('an expired token is refused locally, without a single request', async (t) => {
  const h = await setup(t, { token: shapedToken(1_700_000_000) }); // in the past
  assert.equal(await code(h.client.exec({ cmd: 'ls' })), 'LOGIN_REQUIRED');
  assert.deepEqual(h.gs.paths(), []);
  assert.equal(h.relay.peers.length, 0);
});

test('a credential rejected by globalserver never reaches the relay', async (t) => {
  const h = await setup(t, { gs: { meStatus: 401 } });
  assert.equal(await code(h.client.exec({ cmd: 'ls', accesskey: PC.accesskey })), 'LOGIN_REQUIRED');
  assert.equal(h.meCalls(), 1);
  assert.equal(h.deviceCalls(), 0);
  assert.equal(h.relay.peers.length, 0, 'the relay counts a bad JWT as a malicious attempt, so it must not be contacted');
});

test('globalserver unreachable: NETWORK, and again no relay traffic', async (t) => {
  const h = await setup(t, { gs: { networkFail: (p) => p === '/api/me' } });
  assert.equal(await code(h.client.exec({ cmd: 'ls', accesskey: PC.accesskey })), 'NETWORK');
  assert.equal(h.relay.peers.length, 0);
});

test('accesskey resolution: omitted on a one-device account, required with several, unknown ones never reach the relay', async (t) => {
  const single = await setup(t, { gs: { devices: [PC] } });
  assert.deepEqual((await single.client.listDevices()).map((d) => d.accesskey), [PC.accesskey]);
  assert.equal((await single.client.exec({ cmd: 'ls' })).status, 'exited');
  assert.deepEqual(single.relay.peers[0]!.requests[0], { rid: 1, type: 'mcp_exec', cmd: 'ls', wait_ms: 5000 });

  const multi = await setup(t);
  assert.equal(await code(multi.client.exec({ cmd: 'ls' })), 'DEVICE_UNKNOWN');
  assert.equal(multi.relay.peers.length, 0);
  assert.equal((await multi.client.exec({ cmd: 'ls', accesskey: PC.accesskey })).status, 'exited');
  // list_devices always reflects the live state: two calls, two requests.
  await multi.client.listDevices();
  await multi.client.listDevices();
  assert.equal(multi.deviceCalls(), 3);

  const unknown = await setup(t);
  assert.equal(await code(unknown.client.exec({ cmd: 'ls', accesskey: 'Z'.repeat(32) })), 'DEVICE_UNKNOWN');
  assert.equal(unknown.relay.peers.length, 0, 'an accesskey outside the account is refused before the relay sees it');

  const none = await setup(t, { gs: { devices: [] } });
  assert.equal(await code(none.client.exec({ cmd: 'ls' })), 'DEVICE_UNKNOWN');
});

test('exec sends exactly the documented request fields', async (t) => {
  const h = await setup(t, { gs: { devices: [PC] } });
  const reply = await h.client.exec({ cmd: 'git status', cwd: '/repo', env: { CI: 'true' }, timeout_ms: 1234 });
  assert.equal(reply.ok, true);
  assert.equal(reply.op, 'exec');
  assert.deepEqual(h.relay.peers[0]!.requests, [
    { rid: 1, type: 'mcp_exec', cmd: 'git status', cwd: '/repo', env: { CI: 'true' }, wait_ms: 1234 },
  ]);
  // Optional fields are left out when absent.
  await h.client.exec({ cmd: 'ls' });
  assert.deepEqual(h.relay.peers[0]!.requests[1], { rid: 2, type: 'mcp_exec', cmd: 'ls', wait_ms: 5000 });
});

test('shell is passed through on exec and exec_async; listShells sends mcp_shells', async (t) => {
  const h = await setup(t, { gs: { devices: [PC] } });
  await h.client.exec({ cmd: 'Get-Date', shell: 'powershell' });
  assert.deepEqual(h.relay.peers[0]!.requests[0], { rid: 1, type: 'mcp_exec', cmd: 'Get-Date', shell: 'powershell', wait_ms: 5000 });
  await h.client.execAsync({ cmd: 'echo $0', shell: 'zsh' });
  assert.deepEqual(h.relay.peers[0]!.requests[1], { rid: 2, type: 'mcp_exec', cmd: 'echo $0', shell: 'zsh', wait_ms: 0 });
  // An empty name means "the device default" and is left out.
  await h.client.exec({ cmd: 'ls', shell: '' });
  assert.deepEqual(h.relay.peers[0]!.requests[2], { rid: 3, type: 'mcp_exec', cmd: 'ls', wait_ms: 5000 });

  const shells = await h.client.listShells({ accesskey: PC.accesskey });
  assert.equal(shells.op, 'shells');
  assert.equal(shells.default, 'cmd');
  assert.deepEqual(shells.shells, [
    { name: 'cmd', path: 'C:\\Windows\\system32\\cmd.exe', default: true },
    { name: 'powershell', path: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe' },
  ]);
  assert.deepEqual(h.relay.peers[0]!.requests[3], { rid: 4, type: 'mcp_shells' });
  assert.equal(h.relay.peers.length, 1, 'one relay connection serves every call');
});

test('an unknown shell is the device\'s BAD_PARAMS, reported as SERVER with the list of names', async (t) => {
  const h = await setup(t, {
    gs: { devices: [PC] },
    peer: { reply: (inner) => ({ type: 'mcp_reply', rid: inner['rid'], code: 'BAD_PARAMS', error: 'unknown shell "tcsh"; available: cmd, powershell' }) },
  });
  const err = await h.client.exec({ cmd: 'ls', shell: 'tcsh' }).catch((e: unknown) => e as McpError);
  assert.ok(err instanceof McpError && err.code === 'SERVER');
  assert.match(err.message, /BAD_PARAMS: unknown shell "tcsh"; available: cmd, powershell/);
});

test('a lost list_shells reply is retried once, like query', async (t) => {
  let drop = true;
  const h = await setup(t, {
    gs: { devices: [PC] },
    peer: {
      reply: (inner) => {
        if (drop && inner['type'] === 'mcp_shells') {
          drop = false;
          return null;
        }
        return defaultReply(inner);
      },
    },
  });
  assert.equal((await h.client.listShells({})).op, 'shells');
  assert.equal(h.relay.peers.length, 2, 'the retry went over a new connection');
});

test('exec_async starts with wait_ms 0; query and kill find the device from the query_id', async (t) => {
  const h = await setup(t);
  const started = await h.client.execAsync({ cmd: 'sleep 100', accesskey: PC.accesskey });
  assert.equal(started.status, 'exited'); // the fake replies the same way
  assert.deepEqual(h.relay.peers[0]!.requests[0], { rid: 1, type: 'mcp_exec', cmd: 'sleep 100', wait_ms: 0 });
  assert.equal(h.deviceCalls(), 1);

  // No accesskey needed any more, and no device-list request either.
  const queried = await h.client.query({ query_id: QID, offset: 10, max_bytes: 2048, wait_ms: 250 });
  assert.equal(queried.op, 'query');
  assert.deepEqual(h.relay.peers[0]!.requests[1], { rid: 2, type: 'mcp_query', query_id: QID, offset: 10, max_bytes: 2048, wait_ms: 250 });
  assert.equal((await h.client.kill({ query_id: QID })).status, 'killed');
  assert.deepEqual(h.relay.peers[0]!.requests[2], { rid: 3, type: 'mcp_kill', query_id: QID });
  const listed = await h.client.listTasks({ accesskey: PC.accesskey });
  assert.deepEqual(h.relay.peers[0]!.requests[3], { rid: 4, type: 'mcp_list' });
  assert.deepEqual(listed.tasks, []);
  assert.equal(h.deviceCalls(), 1, 'the device list is cached; nothing here needed a second fetch');
  assert.equal(h.relay.peers.length, 1, 'one relay connection serves every call');

  // query() defaults
  await h.client.query({ query_id: QID, accesskey: PC.accesskey });
  assert.deepEqual(h.relay.peers[0]!.requests[4], { rid: 5, type: 'mcp_query', query_id: QID, offset: 0, max_bytes: 32768, wait_ms: 0 });
});

test('after an MCP restart the query_id is unknown: the agent must pass accesskey', async (t) => {
  const single = await setup(t, { gs: { devices: [PC] } });
  assert.equal((await single.client.query({ query_id: QID })).op, 'query', 'one device: still unambiguous');

  const multi = await setup(t);
  assert.equal(await code(multi.client.query({ query_id: QID })), 'DEVICE_UNKNOWN');
  assert.equal((await multi.client.kill({ query_id: QID, accesskey: PC.accesskey })).status, 'killed', 'with accesskey it works');
  assert.deepEqual(multi.relay.peers[0]!.requests[0], { rid: 1, type: 'mcp_kill', query_id: QID });
});

test('retry policy: exec is never retried, query is retried once', async (t) => {
  let drop = true;
  const peer: FakePeerOptions = {
    reply: (inner) => {
      if (drop && inner['type'] === 'mcp_exec') {
        drop = false;
        return null;
      }
      return defaultReply(inner);
    },
  };
  const h = await setup(t, { gs: { devices: [PC] }, peer });
  assert.equal(await code(h.client.exec({ cmd: 'rm -rf build', timeout_ms: 0 })), 'TIMEOUT');
  assert.equal(h.relay.peers.length, 1, 'a command that may have started is not sent twice');

  // The fake answers everything else; a lost query reply is retried on a new connection.
  let dropQuery = true;
  const h2 = await setup(t, {
    gs: { devices: [PC] },
    peer: {
      reply: (inner) => {
        if (dropQuery && inner['type'] === 'mcp_query') {
          dropQuery = false;
          return null;
        }
        return defaultReply(inner);
      },
    },
  });
  await h2.client.execAsync({ cmd: 'ls', accesskey: PC.accesskey });
  assert.equal((await h2.client.query({ query_id: QID })).ok, true);
  assert.equal(h2.relay.peers.length, 2);
});

test('daemon failure replies become error codes', async (t) => {
  const replies: Record<string, Record<string, unknown>> = {
    mcp_exec: { type: 'mcp_reply', ok: false, code: 'TOO_MANY_TASKS', error: 'limit reached' },
    mcp_query: { type: 'mcp_reply', ok: false, code: 'NOT_FOUND' },
    mcp_list: { type: 'mcp_reply', ok: false, code: 'INTERNAL', error: 'boom' },
  };
  const h = await setup(t, { gs: { devices: [PC] }, peer: { reply: (inner) => ({ rid: inner['rid'], ...replies[String(inner['type'])]! }) } });
  assert.equal(await code(h.client.exec({ cmd: 'ls' })), 'TOO_MANY_TASKS');
  await assert.rejects(h.client.query({ query_id: QID }), (err: unknown) => err instanceof McpError && err.code === 'TASK_NOT_FOUND' && err.details['queryId'] === QID);
  const list = await h.client.listTasks({}).catch((err: unknown) => err as McpError);
  assert.ok(list instanceof McpError && list.code === 'SERVER');
  assert.match(list.message, /INTERNAL: boom/);

  const odd = await setup(t, { gs: { devices: [PC] }, peer: { reply: () => ({ type: 'mcp_reply', rid: 1, ok: true, op: 'query' }) } });
  assert.equal(await code(odd.client.exec({ cmd: 'ls' })), 'SERVER', 'a reply with the wrong op is not trusted');
});

test('a failure reply without "ok" (Go omitempty on the daemon) is still an error', async (t) => {
  // Seen in the end-to-end run against the real daemon: BAD_PARAMS and NOT_FOUND
  // replies carry no "ok" field. They used to be ignored as non-replies, so the
  // tool call hung until it timed out.
  const replies: Record<string, Record<string, unknown>> = {
    mcp_exec: { type: 'mcp_reply', code: 'BAD_PARAMS', error: 'cwd does not exist: /nope' },
    mcp_query: { type: 'mcp_reply', code: 'NOT_FOUND', error: 'unknown query_id: ' + QID },
    mcp_kill: { type: 'mcp_reply', code: 'TOO_MANY_TASKS', error: 'limit' },
  };
  const h = await setup(t, { gs: { devices: [PC] }, peer: { reply: (inner) => ({ rid: inner['rid'], ...replies[String(inner['type'])]! }) } });
  const exec = await h.client.exec({ cmd: 'ls' }).catch((err: unknown) => err as McpError);
  assert.ok(exec instanceof McpError && exec.code === 'SERVER');
  assert.match(exec.message, /BAD_PARAMS: cwd does not exist/);
  await assert.rejects(h.client.query({ query_id: QID }), (err: unknown) => err instanceof McpError && err.code === 'TASK_NOT_FOUND');
  await assert.rejects(h.client.kill({ query_id: QID }), (err: unknown) => err instanceof McpError && err.code === 'TOO_MANY_TASKS');
});

test('the session is verified once; a renewed token is saved and used by the relay', async (t) => {
  const h = await setup(t, { gs: { devices: [PC], newToken: 'renewed.jwt.token' } });
  await h.client.exec({ cmd: 'a' });
  await h.client.exec({ cmd: 'b' });
  await h.client.listDevices();
  await new Promise((resolve) => setTimeout(resolve, 20)); // let the background save finish
  assert.equal(h.meCalls(), 1, 'one verification within the recheck window');
  assert.equal((await loadConfig(h.file)).token, 'renewed.jwt.token', 'the renewed JWT is persisted');
  assert.equal(h.relay.peers.length, 1);
  assert.equal(h.relay.peers[0]!.jwt, 'renewed.jwt.token', 'the relay gets the latest token');
  assert.deepEqual(
    (await loadConfig(h.file)).username,
    SAMPLE_ME.username,
    'display fields follow the server',
  );
});

test('a credential rejected by the relay forces a re-verification on the next call', async (t) => {
  const h = await setup(t, { gs: { devices: [PC] } });
  await h.client.exec({ cmd: 'ls' });
  assert.equal(h.meCalls(), 1);

  // The relay starts rejecting the token (e.g. it was invalidated server-side).
  h.relay.peers[0]!.opts.loginError = { reason: 'invalid_jwt', msg: 'expired' };
  h.relay.peers[0]!.drop();
  await new Promise((resolve) => setTimeout(resolve, 20));

  assert.equal(await code(h.client.exec({ cmd: 'ls' })), 'LOGIN_REQUIRED');
  assert.equal(h.meCalls(), 1, 'the still-verified token is what the relay just rejected');
  assert.equal(await code(h.client.exec({ cmd: 'ls' })), 'LOGIN_REQUIRED');
  assert.equal(h.meCalls(), 2, 'the next call re-checks the session with globalserver before going back to the relay');
});

test('quota state seen by the relay fails fast without new connections', async (t) => {
  const h = await setup(t, {
    gs: { devices: [PC] },
    peer: {
      reply: (inner, peer) => {
        if (inner['type'] === 'mcp_exec') {
          setTimeout(() => peer.control({ type: 'quota_exceeded', used: 100, limit: 100, reset_at: FAR_FUTURE }), 5);
          return null;
        }
        return defaultReply(inner);
      },
    },
  });
  assert.equal(await code(h.client.exec({ cmd: 'ls' })), 'QUOTA_EXCEEDED');
  assert.equal(await code(h.client.listTasks({})), 'QUOTA_EXCEEDED');
  assert.equal(h.relay.peers.length, 1, 'no second connection while the quota is exhausted');
});

test('logout deletes the credential and drops the connection', async (t) => {
  const h = await setup(t, { gs: { devices: [PC] } });
  await h.client.exec({ cmd: 'ls' });
  await h.client.logout();
  assert.equal((await loadConfig(h.file)).token, '');
  assert.equal(await code(h.client.exec({ cmd: 'ls' })), 'LOGIN_REQUIRED');
  // A missing credential is refused on the spot: no request at all.
  assert.deepEqual(h.gs.paths(), ['/api/me', '/api/devices', '/api/turn/browser-connect']);
});

test('setServerUrl switches the server and keeps the credential', async (t) => {
  const h = await setup(t);
  await h.client.setServerUrl('https://other.example/');
  assert.deepEqual(await loadConfig(h.file), { server_url: 'https://other.example', token: shapedToken(FAR_FUTURE) });
  assert.equal(h.client.apiClient().serverUrl, 'https://other.example');
});

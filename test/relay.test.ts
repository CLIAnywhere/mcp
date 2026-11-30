import { test, type TestContext } from 'node:test';
import assert from 'node:assert/strict';
import { McpError } from '../dist/errors.js';
import { RelayClient, mapLoginError, relayUrl, type RelayOptions } from '../dist/relay.js';
import { defaultReply, startFakeRelay, type FakePeerOptions, type FakeRelay } from './helpers/fakePeer.js';

const AK = 'Cq9vT2xL8mNpK0abcdefghijklmnopqrstuv';
const CID = '3f9a1c2b';
const LIST = { type: 'mcp_list' };
const LIST_REPLY = { type: 'mcp_reply', rid: 1, ok: true, op: 'list', tasks: [] };
const QUERY = { type: 'mcp_query', query_id: 'x'.repeat(32) };

const FAST: RelayOptions['timeouts'] = { login: 2_000, handshake: 2_000, replyGrace: 80, keepaliveInterval: 60_000, keepaliveDead: 120_000 };

interface Harness {
  relay: RelayClient;
  fake: FakeRelay;
  setToken(token: string): void;
}

type PeerOpts = FakePeerOptions & { rejectStatus?: number; timeouts?: RelayOptions['timeouts']; now?: () => number };

async function withRelay(t: TestContext, opts: PeerOpts, run: (h: Harness) => Promise<void>): Promise<void> {
  const fake = await startFakeRelay(AK, opts);
  let token = 'jwt-token';
  const relay = new RelayClient({ api: fake.api, token: () => token, timeouts: { ...FAST, ...opts.timeouts }, now: opts.now });
  t.after(() => relay.closeAll());
  t.after(() => fake.server.close());
  await run({ relay, fake, setToken: (next) => (token = next) });
}

type Outcome = { ok: true; value: unknown } | { ok: false; error: unknown };

async function outcome(p: Promise<unknown>): Promise<Outcome> {
  try {
    return { ok: true, value: await p };
  } catch (error) {
    return { ok: false, error };
  }
}

function codeOf(result: Outcome): string {
  assert.equal(result.ok, false, `expected a rejection, got ${JSON.stringify(result.ok ? result.value : null)}`);
  assert.ok(result.error instanceof McpError, `expected McpError, got ${String(result.error)}`);
  return (result.error as McpError).code;
}

const sleep = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));

/** Polls until the condition holds; fails with `message` after the deadline. */
async function waitFor(condition: () => boolean, timeoutMs: number, message: string): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!condition()) {
    if (Date.now() > deadline) assert.fail(message);
    await sleep(5);
  }
}

test('login, handshake and an encrypted request/reply over a real socket', async (t) => {
  await withRelay(t, {}, async ({ relay, fake }) => {
    assert.deepEqual(await relay.send(AK, LIST), LIST_REPLY);

    assert.equal(fake.server.urls[0], `/ws?role=mcp&k=${AK}`);
    const wire = fake.server.connections[0]!.received;
    assert.deepEqual(JSON.parse(wire[0]!), { type: 'jwt', token: 'jwt-token' });
    assert.deepEqual(JSON.parse(wire[1]!), { type: 'login', accesskey: AK });

    // Handshake frames are plaintext with the cid as the first key.
    assert.ok(wire[2]!.startsWith(`{"cid":"${CID}","type":"pake_start"`));
    const start = JSON.parse(wire[2]!) as { sid: string; pa: string };
    assert.equal(Buffer.from(start.sid, 'base64').length, 16);
    assert.equal(Buffer.from(start.pa, 'base64').length, 65);
    assert.ok(wire[3]!.startsWith(`{"cid":"${CID}","type":"sec_confirm"`));

    // Data plane: only the envelope is visible.
    assert.ok(wire[4]!.startsWith(`{"cid":"${CID}","type":"enc_term","seq":0,"data":"`));
    assert.ok(!wire[4]!.includes('mcp_list'));
    assert.deepEqual(fake.peers[0]!.requests, [{ rid: 1, type: 'mcp_list' }]);

    // Second request: same connection, next rid and seq.
    await relay.send(AK, { type: 'mcp_list', extra: true });
    assert.ok(wire[5]!.startsWith(`{"cid":"${CID}","type":"enc_term","seq":1,"data":"`));
    assert.deepEqual(fake.peers[0]!.requests[1], { rid: 2, type: 'mcp_list', extra: true });
    assert.equal(fake.peers.length, 1);
    assert.equal(fake.connectCalls, 1);
    assert.deepEqual(relay.state(AK), { connected: true, daemonOnline: true, channelReady: true });
  });
});

test('relayUrl builds the mcp-role URL', () => {
  assert.equal(relayUrl('wss://ts.example.com/ws', 'abc123'), 'wss://ts.example.com/ws?role=mcp&k=abc123');
  assert.equal(relayUrl('ws://127.0.0.1:1/ws', 'a b'), 'ws://127.0.0.1:1/ws?role=mcp&k=a%20b');
});

test('a device with a security code: no handshake without a code, cached once it worked', async (t) => {
  await withRelay(t, { secCodeEnabled: true, securityCode: '123456' }, async ({ relay, fake }) => {
    const missing = await outcome(relay.send(AK, LIST));
    assert.equal(codeOf(missing), 'SECURITY_CODE_REQUIRED');
    const peer = fake.peers[0]!;
    assert.equal(peer.handshakes, 0, 'no handshake must be started without a code');
    assert.equal(peer.lane.length, 0);

    const wrong = await outcome(relay.send(AK, LIST, { securityCode: '000000' }));
    assert.equal(codeOf(wrong), 'WRONG_SECURITY_CODE');
    assert.equal((wrong as { error: McpError }).error.details['remainingAttempts'], 10);
    assert.equal(peer.handshakes, 1, 'a rejected code is never retried');
    // The client always sends its own proof (sec_confirm) and only then learns
    // that the code was wrong; nothing encrypted ever follows.
    assert.equal(peer.lane.filter((m) => m['type'] === 'sec_confirm').length, 1);
    assert.equal(peer.requests.length, 0);

    assert.deepEqual(await relay.send(AK, LIST, { securityCode: '123456' }), LIST_REPLY);
    assert.equal(peer.handshakes, 2);

    // The code that worked is remembered for the life of the process.
    assert.deepEqual(await relay.send(AK, LIST), { ...LIST_REPLY, rid: 2 });
    assert.equal(peer.handshakes, 2);
  });
});

test('a daemon that cannot prove the code is refused before anything is sent', async (t) => {
  await withRelay(t, { forgeTagB: true }, async ({ relay, fake }) => {
    const result = await outcome(relay.send(AK, LIST));
    assert.equal(codeOf(result), 'SERVER');
    assert.match((result as { error: Error }).error.message, /verification failed/);
    assert.equal(fake.peers[0]!.requests.length, 0, 'nothing is sent on an unverified channel');
  });
});

test('login_error reasons map to error codes and are never retried', async (t) => {
  const cases: [FakePeerOptions, string][] = [
    [{ loginError: { reason: 'invalid_jwt', msg: 'bad' } }, 'LOGIN_REQUIRED'],
    [{ loginError: { reason: 'device_not_found', msg: 'gone' } }, 'DEVICE_UNKNOWN'],
    [{ loginError: { reason: 'daemon_offline', msg: 'offline', daemon_version: '1.0.9' } }, 'DEVICE_OFFLINE'],
    [{ loginError: { reason: 'daemon_mcp_unsupported', msg: 'old', daemon_version: '1.0.9' } }, 'DAEMON_TOO_OLD'],
    [{ loginError: { reason: 'quota_exceeded', msg: 'used up', used: 100, limit: 100, reset_at: 1_800_000_000 } }, 'QUOTA_EXCEEDED'],
    [{ loginError: { reason: 'quota_unavailable', msg: 'down' } }, 'SERVER'],
    [{ loginError: { reason: 'too_many_mcp', msg: 'busy' } }, 'SERVER'],
    // The legacy browser-path rejections carry no reason field.
    [{ loginError: { msg: 'accesskey not owned by user', fatal: true } }, 'DEVICE_UNKNOWN'],
  ];
  for (const [opts, expected] of cases) {
    await t.test(expected, async (sub) => {
      let rejected = 0;
      await withRelay(sub, opts, async ({ fake }) => {
        const relay = new RelayClient({ api: fake.api, token: () => 'jwt-token', timeouts: FAST, onAuthRejected: () => rejected++ });
        sub.after(() => relay.closeAll());
        const result = await outcome(relay.send(AK, LIST, { retryOnTransient: true }));
        assert.equal(codeOf(result), expected);
        assert.equal(fake.connectCalls, 1, 'a login error is not retried');
        assert.equal(fake.peers.length, 1);
        assert.equal(rejected, expected === 'LOGIN_REQUIRED' ? 1 : 0, 'only a rejected credential invalidates the session');
      });
    });
  }
});

test('an old relay that answers like the browser role is refused', async (t) => {
  await withRelay(t, { loginOkOverride: { type: 'login_ok', role: 'browser' } }, async ({ relay, fake }) => {
    const result = await outcome(relay.send(AK, LIST));
    assert.equal(codeOf(result), 'SERVER');
    assert.match((result as { error: Error }).error.message, /mcp role/);
    assert.equal(fake.peers[0]!.lane.length, 0, 'no handshake is started on such a link');
  });
});

test('no credential, or a rejected upgrade, fails before a channel is set up', async (t) => {
  await withRelay(t, {}, async ({ fake, setToken }) => {
    setToken('');
    const relay = new RelayClient({ api: fake.api, token: () => '', timeouts: FAST });
    t.after(() => relay.closeAll());
    const result = await outcome(relay.send(AK, LIST));
    assert.equal(codeOf(result), 'LOGIN_REQUIRED');
    assert.equal(fake.connectCalls, 0, 'the relay is never contacted without a credential');
  });

  await withRelay(t, { rejectStatus: 403 }, async ({ relay }) => {
    const result = await outcome(relay.send(AK, LIST));
    assert.equal(codeOf(result), 'NETWORK');
  });
});

test('mapLoginError extracts the quota details', () => {
  const err = mapLoginError(AK, { reason: 'quota_exceeded', msg: 'x', used: 5, limit: 100, reset_at: 123 });
  assert.deepEqual(err.details, { used: 5, limit: 100, resetAt: 123 });
  assert.equal(mapLoginError(AK, { reason: 'daemon_mcp_unsupported' }).details['daemonVersion'], undefined);
});

test('daemon going offline fails in-flight requests and forces a re-handshake when it returns', async (t) => {
  await withRelay(
    t,
    {
      reply: (inner, peer) => {
        if (inner['type'] === 'mcp_query') {
          setTimeout(() => peer.control({ type: 'peer_offline', role: 'daemon' }), 5);
          return null; // the reply is lost because the daemon went away
        }
        return defaultReply(inner);
      },
    },
    async ({ relay, fake }) => {
      assert.deepEqual(await relay.send(AK, LIST), LIST_REPLY);
      const peer = fake.peers[0]!;

      const inflight = await outcome(relay.send(AK, QUERY, { waitMs: 2_000 }));
      assert.equal(codeOf(inflight), 'DEVICE_OFFLINE');

      // Offline is reported without touching the network again.
      const still = await outcome(relay.send(AK, LIST));
      assert.equal(codeOf(still), 'DEVICE_OFFLINE');
      assert.equal(fake.connectCalls, 1);
      assert.equal(relay.state(AK).daemonOnline, false);

      peer.control({ type: 'peer_online', role: 'daemon' });
      await sleep(10);
      // rid stays monotonic on the same relay connection (1 list, 2 query, 3 list).
      assert.deepEqual(await relay.send(AK, LIST), { ...LIST_REPLY, rid: 3 });
      assert.equal(peer.handshakes, 2, 'keys do not survive a daemon reconnect');
      assert.equal(fake.peers.length, 1, 'the relay connection itself is reused');
    },
  );
});

test('sec_status updates the security code state', async (t) => {
  await withRelay(t, {}, async ({ relay, fake }) => {
    assert.equal(relay.state(AK).channelReady, false);
    await relay.send(AK, LIST); // handshake with the default code
    const peer = fake.peers[0]!;
    // The daemon turns its code on and the relay relays the new state.
    peer.opts.secCodeEnabled = true;
    peer.opts.securityCode = '654321';
    peer.control({ type: 'sec_status', sec_code_enabled: true, secure_cap: true });
    await sleep(10);
    // A daemon reconnect drops the channel: the next call must re-handshake.
    peer.control({ type: 'peer_online', role: 'daemon' });
    await sleep(10);
    const result = await outcome(relay.send(AK, LIST));
    assert.equal(codeOf(result), 'SECURITY_CODE_REQUIRED');
    assert.equal(peer.handshakes, 1, 'no new handshake without a code');
  });
});

test('quota_exceeded fails pending requests and fails fast until the reset time', async (t) => {
  let now = 1_700_000_000_000;
  const RESET_AT = Math.floor(now / 1000) + 3600;
  await withRelay(
    t,
    {
      now: () => now,
      reply: (inner, peer) => {
        if (inner['type'] === 'mcp_exec') {
          setTimeout(() => peer.control({ type: 'quota_exceeded', used: 100, limit: 100, reset_at: RESET_AT }), 5);
          return null;
        }
        return defaultReply(inner);
      },
    },
    async ({ relay, fake }) => {
      const hit = await outcome(relay.send(AK, { type: 'mcp_exec', cmd: 'ls' }, { waitMs: 0 }));
      assert.equal(codeOf(hit), 'QUOTA_EXCEEDED');
      assert.deepEqual((hit as { error: McpError }).error.details, { used: 100, limit: 100, resetAt: RESET_AT });

      const again = await outcome(relay.send(AK, LIST));
      assert.equal(codeOf(again), 'QUOTA_EXCEEDED');
      assert.equal(fake.connectCalls, 1, 'no reconnect while the quota is exhausted');

      now += 3600_000 + 1;
      assert.deepEqual(await relay.send(AK, LIST), LIST_REPLY);
      assert.equal(fake.connectCalls, 2, 'after the reset the relay re-checks the quota on a fresh login');
    },
  );
});

test('a lost reply is TIMEOUT; only idempotent requests are retried', async (t) => {
  let dropFirst = true;
  const opts: FakePeerOptions = {
    reply: (inner) => {
      if (dropFirst) {
        dropFirst = false;
        return null;
      }
      return defaultReply(inner);
    },
  };
  await withRelay(t, opts, async ({ relay, fake }) => {
    const exec = await outcome(relay.send(AK, { type: 'mcp_exec', cmd: 'ls' }));
    assert.equal(codeOf(exec), 'TIMEOUT');
    assert.equal(fake.peers.length, 1, 'exec is never retried');
  });

  dropFirst = true;
  await withRelay(t, opts, async ({ relay, fake }) => {
    const result = await outcome(relay.send(AK, LIST, { retryOnTransient: true }));
    assert.equal(result.ok, true);
    assert.equal(fake.peers.length, 2, 'retried once on a fresh connection');
    assert.deepEqual(fake.peers[1]!.requests, [{ rid: 1, type: 'mcp_list' }]);
  });
});

test('keepalive is the bare "ping"; a link without pong is dropped', async (t) => {
  await withRelay(t, { timeouts: { keepaliveInterval: 10, keepaliveDead: 400 } }, async ({ relay, fake }) => {
    await relay.send(AK, LIST);
    const peer = fake.peers[0]!;
    await waitFor(() => peer.pings >= 3, 2_000, `pings are sent periodically (got ${peer.pings})`);
    assert.ok(!peer.lane.some((m) => m['type'] === 'ping'), 'never the JSON {"type":"ping"}, which wakes the Durable Object');
    assert.equal(relay.state(AK).connected, true);
  });

  await withRelay(t, { timeouts: { keepaliveInterval: 10, keepaliveDead: 40 }, answerPing: false }, async ({ relay, fake }) => {
    await relay.send(AK, LIST);
    await sleep(150);
    assert.equal(relay.state(AK).connected, false, 'a link that stopped answering is dropped');
    // The next call reconnects transparently.
    assert.deepEqual(await relay.send(AK, LIST), LIST_REPLY);
    assert.equal(fake.peers.length, 2);
  });
});

test('undecryptable, foreign and unsolicited frames are ignored', async (t) => {
  await withRelay(t, {}, async ({ relay, fake }) => {
    await relay.send(AK, LIST);
    const peer = fake.peers[0]!;

    // Garbage ciphertext and foreign inner types are ignored...
    peer.sendRaw(`{"cid":"${CID}","type":"enc_term","seq":50,"data":"AAAA"}`);
    peer.sendInner({ type: 'output', session_id: 's', data: 'not for this lane' });
    peer.sendRaw('not json at all');
    // ...and so is a reply for a request that was never made.
    peer.sendInner({ type: 'mcp_reply', rid: 99, ok: true, op: 'list', tasks: [] });
    await sleep(10);
    // None of it disturbs the next real request.
    assert.deepEqual(await relay.send(AK, LIST), { ...LIST_REPLY, rid: 2 });
  });
});

test('a relay-side close fails in-flight requests with NETWORK and the next call reconnects', async (t) => {
  await withRelay(t, { reply: (inner) => (inner['type'] === 'mcp_query' ? null : defaultReply(inner)) }, async ({ relay, fake }) => {
    await relay.send(AK, LIST);
    const inflight = outcome(relay.send(AK, QUERY, { waitMs: 2_000 }));
    await sleep(10);
    fake.peers[0]!.drop(1011, 'server restart');
    assert.equal(codeOf(await inflight), 'NETWORK');
    assert.equal(relay.state(AK).connected, false);

    assert.deepEqual(await relay.send(AK, LIST), LIST_REPLY);
    assert.equal(fake.peers.length, 2);
  });
});

test('relay control messages that end the link are treated as a disconnect', async (t) => {
  const controls = [
    { type: 'kicked', reason: 'browser_reconnect' },
    { type: 'server_disconnect', reason: 'peer_stale' },
  ];
  for (const control of controls) {
    await withRelay(t, { reply: (inner) => (inner['type'] === 'mcp_query' ? null : defaultReply(inner)) }, async ({ relay, fake }) => {
      await relay.send(AK, LIST);
      const inflight = outcome(relay.send(AK, QUERY, { waitMs: 2_000 }));
      await sleep(10);
      fake.peers[0]!.control(control);
      assert.equal(codeOf(await inflight), 'NETWORK', JSON.stringify(control));
      assert.equal(relay.state(AK).connected, false);
    });
  }
});

test('a relay error fails the pending request with SERVER', async (t) => {
  await withRelay(
    t,
    {
      reply: (inner, peer) => {
        if (inner['type'] === 'mcp_query') {
          setTimeout(() => peer.control({ type: 'error', msg: 'daemon offline' }), 5);
          return null;
        }
        return defaultReply(inner);
      },
    },
    async ({ relay }) => {
      await relay.send(AK, LIST);
      const result = await outcome(relay.send(AK, QUERY, { waitMs: 2_000 }));
      assert.equal(codeOf(result), 'SERVER');
    },
  );
});

test('concurrent calls share one connection and one handshake', async (t) => {
  await withRelay(t, {}, async ({ relay, fake }) => {
    const results = await Promise.all([relay.send(AK, LIST), relay.send(AK, LIST), relay.send(AK, LIST)]);
    assert.deepEqual(
      results.map((r) => r.rid),
      [1, 2, 3],
    );
    assert.equal(fake.peers.length, 1);
    assert.equal(fake.peers[0]!.handshakes, 1);
  });
});

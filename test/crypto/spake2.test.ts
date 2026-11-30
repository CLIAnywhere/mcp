import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  Spake2Error,
  newSpake2Client,
  newSpake2Server,
  randomScalar,
  scalarFromPassword,
  verifyTag,
} from '../../dist/crypto/spake2.js';

// Same file as daemon_go/cmd/claw/testdata/vectors.json and app/test/vectors.json:
// the cross-language lock for the SPAKE2 byte layout.
interface Vector {
  code: string;
  sid: string;
  accesskey: string;
  x: string;
  y: string;
  a: string;
  b: string;
  tt: string;
  k_main: string;
  kca: string;
  kcd: string;
  kc2s: string;
  ks2c: string;
  tag_a: string;
  tag_b: string;
}

const vectors: Vector[] = JSON.parse(readFileSync(new URL('../../test/vectors.json', import.meta.url), 'utf8'));

const hex = (bytes: Uint8Array): string => Buffer.from(bytes).toString('hex');
const fromHex = (s: string): Uint8Array => Uint8Array.from(Buffer.from(s, 'hex'));

// NIST P-256 group order.
const N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;

test('vectors.json is the shared daemon/app vector file', () => {
  assert.equal(vectors.length, 2);
  assert.equal(vectors[0]?.code, '123456');
  assert.equal(vectors[1]?.code, '000000');
});

for (const [index, v] of vectors.entries()) {
  test(`vector ${index}: client share, server share, transcript, keys and tags match`, () => {
    const w = scalarFromPassword(v.code);
    const client = newSpake2Client(w, BigInt(`0x${v.x}`));
    const server = newSpake2Server(w, BigInt(`0x${v.y}`));

    assert.equal(hex(client.shareBytes()), v.a, 'client share (A)');
    assert.equal(hex(server.shareBytes()), v.b, 'server share (B)');

    const sid = fromHex(v.sid);
    const clientResult = client.finish(sid, v.accesskey, server.shareBytes());
    assert.equal(hex(clientResult.transcript), v.tt, 'transcript');
    assert.equal(hex(clientResult.keys.kca), v.kca);
    assert.equal(hex(clientResult.keys.kcd), v.kcd);
    assert.equal(hex(clientResult.keys.kc2s), v.kc2s);
    assert.equal(hex(clientResult.keys.ks2c), v.ks2c);
    assert.equal(hex(clientResult.tagA), v.tag_a);
    assert.equal(hex(clientResult.tagB), v.tag_b);

    const serverResult = server.finish(sid, v.accesskey, client.shareBytes());
    assert.equal(hex(serverResult.transcript), v.tt);
    for (const k of ['kca', 'kcd', 'kc2s', 'ks2c'] as const) {
      assert.equal(hex(serverResult.keys[k]), hex(clientResult.keys[k]), `server ${k}`);
    }
    assert.equal(hex(serverResult.tagA), v.tag_a);
    assert.equal(hex(serverResult.tagB), v.tag_b);

    assert.equal(verifyTag(clientResult.tagA, serverResult.tagA), true);
    assert.equal(verifyTag(clientResult.tagB, serverResult.tagB), true);
  });
}

test('vector 0 with swapped scalars: x on the server side still derives the same keys', () => {
  const v = vectors[0]!;
  const w = scalarFromPassword(v.code);
  const client = newSpake2Client(w, BigInt(`0x${v.y}`));
  const server = newSpake2Server(w, BigInt(`0x${v.x}`));
  const c = client.finish(fromHex(v.sid), v.accesskey, server.shareBytes());
  const s = server.finish(fromHex(v.sid), v.accesskey, client.shareBytes());
  assert.equal(hex(c.keys.ks2c), hex(s.keys.ks2c));
  assert.equal(hex(c.tagA), hex(s.tagA));
});

test('random scalars: client and server agree, and the mcp-lane binding is accesskey|cid', () => {
  const w = scalarFromPassword('000000');
  const client = newSpake2Client(w);
  const server = newSpake2Server(w);
  const sid = new Uint8Array(16).map((_, i) => (i * 7 + 3) & 0xff);
  const binding = 'Cq9vT2xL8mNpK|3f9a1c2b';
  const c = client.finish(sid, binding, server.shareBytes());
  const s = server.finish(sid, binding, client.shareBytes());
  assert.equal(hex(c.transcript), hex(s.transcript));
  assert.equal(hex(c.keys.kc2s), hex(s.keys.kc2s));
  assert.equal(hex(c.keys.ks2c), hex(s.keys.ks2c));
  assert.ok(verifyTag(c.tagA, s.tagA));
  assert.ok(verifyTag(c.tagB, s.tagB));
});

test('binding the cid into the transcript changes keys and tags', () => {
  const v = vectors[0]!;
  const w = scalarFromPassword(v.code);
  const client = newSpake2Client(w, BigInt(`0x${v.x}`));
  const server = newSpake2Server(w, BigInt(`0x${v.y}`));
  const plain = client.finish(fromHex(v.sid), v.accesskey, server.shareBytes());
  const bound = client.finish(fromHex(v.sid), `${v.accesskey}|3f9a1c2b`, server.shareBytes());
  assert.notEqual(hex(bound.transcript), hex(plain.transcript));
  assert.notEqual(hex(bound.keys.kc2s), hex(plain.keys.kc2s));
  assert.equal(verifyTag(bound.tagA, plain.tagA), false);
});

test('a wrong security code fails key confirmation', () => {
  const client = newSpake2Client(scalarFromPassword('123456'));
  const server = newSpake2Server(scalarFromPassword('654321'));
  const sid = new Uint8Array(16).fill(0xab);
  const c = client.finish(sid, 'ak', server.shareBytes());
  const s = server.finish(sid, 'ak', client.shareBytes());
  // The transcript only covers the shares; a wrong code shows up as different keys.
  assert.equal(hex(c.transcript), hex(s.transcript));
  assert.notEqual(hex(c.keys.kc2s), hex(s.keys.kc2s));
  assert.equal(verifyTag(c.tagA, s.tagA), false);
});

test('malformed and off-curve peer shares are rejected', () => {
  const client = newSpake2Client(scalarFromPassword('123456'));
  const sid = new Uint8Array(16);
  assert.throws(() => client.finish(sid, 'ak', new Uint8Array(64)), Spake2Error);
  assert.throws(() => client.finish(sid, 'ak', new Uint8Array(65).fill(0)), Spake2Error); // wrong prefix
  const bad = Uint8Array.from(client.shareBytes());
  bad[10]! ^= 1;
  assert.throws(() => client.finish(sid, 'ak', bad), Spake2Error); // not on curve
});

test('randomScalar is uniform in [1, N)', () => {
  const seen = new Set<bigint>();
  for (let i = 0; i < 32; i++) {
    const k = randomScalar();
    assert.ok(k > 0n && k < N);
    seen.add(k);
  }
  assert.equal(seen.size, 32);
});

test('zero password or ephemeral scalars are rejected', () => {
  assert.throws(() => newSpake2Client(0n), Spake2Error);
  assert.throws(() => newSpake2Client(1n, 0n), Spake2Error);
  assert.throws(() => newSpake2Server(-1n), Spake2Error);
});

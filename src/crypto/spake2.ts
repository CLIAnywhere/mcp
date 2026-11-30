// spake2.ts — SPAKE2 over NIST P-256, TypeScript port of
// daemon_go/cmd/claw/spake2.go (the Flutter app mirrors the same layout in
// app/lib/services/crypto/spake2.dart).
//
// Byte layout is locked by the shared test vectors in
// daemon_go/cmd/claw/testdata/vectors.json (copied to test/vectors.json).
// Changing ANY layout here requires regenerating those vectors.
//
//   client (A): share = x·G + w·M        server (B): share = y·G + w·N
//   shared Z = x·(B − w·N) = y·(A − w·M) = x·y·G
//
// The security code only ever feeds the password scalar w; it is never put on
// the wire and an eavesdropper (the relay) cannot test guesses offline.

import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { p256 } from '@noble/curves/nist.js';
import type { WeierstrassPoint } from '@noble/curves/abstract/weierstrass.js';

const SPAKE2_DOMAIN = 'CAW-SPAKE2-v1';
const SPAKE2_KEY_SALT = 'caw.v1.keys';
const SPAKE2_KEY_INFO = 'caw-secure-channel';
const SPAKE2_PW_PREFIX = 'caw.v1:';
const SPAKE2_M_SEED = 'CAW-SPAKE2-M-v1';
const SPAKE2_N_SEED = 'CAW-SPAKE2-N-v1';

// NIST P-256 parameters (needed explicitly for hash-to-point).
const P256_P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;
const P256_N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const P256_B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn;

const utf8 = new TextEncoder();

/** Non-descript error: the wire never reveals why a handshake failed. */
export class Spake2Error extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'Spake2Error';
  }
}

type Point = WeierstrassPoint<bigint>;

// ── scalar helpers ──

function mod(a: bigint, m: bigint): bigint {
  const r = a % m;
  return r < 0n ? r + m : r;
}

function modPow(base: bigint, exp: bigint, m: bigint): bigint {
  let result = 1n;
  let b = mod(base, m);
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % m;
    b = (b * b) % m;
    e >>= 1n;
  }
  return result;
}

function bytesToBigInt(bytes: Uint8Array): bigint {
  let v = 0n;
  for (const byte of bytes) v = (v << 8n) | BigInt(byte);
  return v;
}

// ── point arithmetic (P-256, via @noble/curves) ──

/** Decodes an uncompressed SEC1 point (65B) and validates it. */
function pointFromBytes(bytes: Uint8Array): Point {
  if (bytes.length !== 65 || bytes[0] !== 0x04) {
    throw new Spake2Error('malformed point');
  }
  try {
    return p256.Point.fromBytes(bytes);
  } catch {
    throw new Spake2Error('point not on curve');
  }
}

/** Encodes a point as an uncompressed SEC1 point (65B). */
function pointToBytes(p: Point): Uint8Array {
  return p.toBytes(false);
}

/**
 * sqrt(a) mod p for P-256 (p ≡ 3 mod 4). Returns undefined if a is not a
 * quadratic residue. Both Go and Dart compute the same residue, so every
 * implementation derives identical M/N points.
 */
function modSqrt(a: bigint): bigint | undefined {
  // Legendre symbol check: a^((p-1)/2) mod p == 1 → QR
  const legendre = modPow(a, (P256_P - 1n) >> 1n, P256_P);
  if (legendre !== 1n) return undefined;
  return modPow(a, (P256_P + 1n) >> 2n, P256_P);
}

/**
 * Deterministically maps a seed to a P-256 point via try-and-increment over
 * SHA-256. Both sides hash the same seeds, so M and N are identical everywhere.
 */
function hashToPoint(seed: string): Point {
  const prefix = utf8.encode(seed);
  for (let i = 0; i < 256; i++) {
    const x = mod(bytesToBigInt(createHash('sha256').update(prefix).update(Uint8Array.of(i)).digest()), P256_P);
    // y² = x³ - 3x + b
    const rhs = mod(x * x * x - 3n * x + P256_B, P256_P);
    const y = modSqrt(rhs);
    if (y !== undefined) {
      return p256.Point.fromAffine({ x, y });
    }
  }
  throw new Spake2Error('hashToPoint: no point found');
}

let mPoint: Point | undefined;
let nPoint: Point | undefined;

function getM(): Point {
  mPoint ??= hashToPoint(SPAKE2_M_SEED);
  return mPoint;
}

function getN(): Point {
  nPoint ??= hashToPoint(SPAKE2_N_SEED);
  return nPoint;
}

// ── scalars and password ──

/**
 * Derives the SPAKE2 password scalar from the security code: a 256-bit digest
 * reduced mod the group order. The raw code is never put on the wire.
 */
export function scalarFromPassword(code: string): bigint {
  return bytesToBigInt(createHash('sha256').update(utf8.encode(SPAKE2_PW_PREFIX + code)).digest()) % P256_N;
}

/** Uniform random scalar in [1, N). */
export function randomScalar(): bigint {
  for (;;) {
    const k = bytesToBigInt(randomBytes(32));
    if (k > 0n && k < P256_N) return k;
  }
}

// ── HKDF-SHA256 (RFC 5869) ──

function hkdfExtract(secret: Uint8Array, salt: Uint8Array): Uint8Array {
  return createHmac('sha256', salt).update(secret).digest();
}

function hkdfExpand(prk: Uint8Array, info: Uint8Array, length: number): Uint8Array {
  const out = new Uint8Array(length);
  let t = new Uint8Array(0);
  let offset = 0;
  let counter = 1;
  while (offset < length) {
    t = createHmac('sha256', prk).update(t).update(info).update(Uint8Array.of(counter)).digest();
    out.set(t.subarray(0, Math.min(t.length, length - offset)), offset);
    offset += t.length;
    if (counter === 255) throw new Spake2Error('hkdf expand too long');
    counter++;
  }
  return out;
}

// ── SPAKE2 state machine ──

/** Key material derived after a successful handshake. */
export interface Spake2Keys {
  /** Kca / Kcd key the confirmation tags; Kc2s / Ks2c are the traffic keys. */
  kca: Uint8Array;
  kcd: Uint8Array;
  kc2s: Uint8Array;
  ks2c: Uint8Array;
}

/** Result of finishing the exchange. */
export interface Spake2Result {
  keys: Spake2Keys;
  /** Transcript hash input; the confirmation tags are HMACs over it. */
  transcript: Uint8Array;
  /** Client → server confirmation tag (proves the client knows the code). */
  tagA: Uint8Array;
  /** Server → client confirmation tag. */
  tagB: Uint8Array;
}

/**
 * One side of a SPAKE2 exchange. The `binding` string (accesskey, and for the
 * mcp lane accesskey + "|" + cid) ties the keys to this device/session so they
 * cannot be replayed elsewhere.
 */
export class Spake2State {
  private readonly client: boolean;
  private readonly w: bigint;
  private readonly scalar: bigint;
  private readonly share: Point;

  constructor(client: boolean, w: bigint, scalar: bigint) {
    if (w <= 0n || scalar <= 0n) {
      throw new Spake2Error('bad password scalar or ephemeral');
    }
    this.client = client;
    this.w = w;
    this.scalar = scalar;
    // client: A = x·G + w·M      server: B = y·G + w·N
    const gen = client ? getM() : getN();
    this.share = p256.Point.BASE.multiply(scalar).add(gen.multiply(w));
  }

  /** This side's 65-byte uncompressed SEC1 point. */
  shareBytes(): Uint8Array {
    return pointToBytes(this.share);
  }

  /**
   * Derives the shared keys from the peer's 65-byte SEC1 share. `sid` is the
   * 16-byte session id generated by the client and echoed by the server.
   */
  finish(sid: Uint8Array, binding: string, peerShare: Uint8Array): Spake2Result {
    // Z = scalar·(peerShare − w·opponentGenerator) = x·y·G
    const oppGen = this.client ? getN() : getM();
    const peer = pointFromBytes(peerShare);
    const z = peer.subtract(oppGen.multiply(this.w)).multiply(this.scalar);
    if (z.is0()) {
      throw new Spake2Error('bad shared secret');
    }

    // Transcript: A = client share, B = server share.
    const a = this.client ? this.share : peer;
    const b = this.client ? peer : this.share;
    const tt = buildTranscript(sid, binding, pointToBytes(a), pointToBytes(b));

    // K_main = SHA256(0x04‖Zx‖Zy ‖ TT)
    const kMain = createHash('sha256').update(pointToBytes(z)).update(tt).digest();
    const prk = hkdfExtract(kMain, utf8.encode(SPAKE2_KEY_SALT));
    const okm = hkdfExpand(prk, utf8.encode(SPAKE2_KEY_INFO), 128);
    const keys: Spake2Keys = {
      kca: okm.subarray(0, 32),
      kcd: okm.subarray(32, 64),
      kc2s: okm.subarray(64, 96),
      ks2c: okm.subarray(96, 128),
    };
    return {
      keys,
      transcript: tt,
      tagA: tagOf(keys.kca, tt),
      tagB: tagOf(keys.kcd, tt),
    };
  }
}

/**
 * Transcript layout (identical on both sides):
 *   domain(13B) || len(sid)2B || sid || len("client")2B || "client"
 *   || len("server")2B || "server" || 0x00 || len(A)2B || A
 *   || 0x01 || len(B)2B || B || len(binding)2B || binding
 */
function buildTranscript(sid: Uint8Array, binding: string, a: Uint8Array, b: Uint8Array): Uint8Array {
  const parts: Uint8Array[] = [
    utf8.encode(SPAKE2_DOMAIN),
    len2(sid),
    sid,
    len2(CLIENT_LABEL),
    CLIENT_LABEL,
    len2(SERVER_LABEL),
    SERVER_LABEL,
    Uint8Array.of(0x00),
    len2(a),
    a,
    Uint8Array.of(0x01),
    len2(b),
    b,
  ];
  const bindingBytes = utf8.encode(binding);
  parts.push(len2(bindingBytes), bindingBytes);
  const total = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
}

const CLIENT_LABEL = utf8.encode('client');
const SERVER_LABEL = utf8.encode('server');

function len2(bytes: Uint8Array): Uint8Array {
  return Uint8Array.of((bytes.length >> 8) & 0xff, bytes.length & 0xff);
}

/** TagA: app→daemon confirmation tag (HMAC-SHA256 over the transcript, 16B). */
export function tagOf(key: Uint8Array, transcript: Uint8Array): Uint8Array {
  return createHmac('sha256', key).update(transcript).digest().subarray(0, 16);
}

/** Constant-time tag comparison. */
export function verifyTag(actual: Uint8Array, expected: Uint8Array): boolean {
  if (actual.length !== expected.length || actual.length === 0) return false;
  return timingSafeEqual(actual, expected);
}

/** Creates the client (A) side. `w` is the password scalar. */
export function newSpake2Client(w: bigint, scalar: bigint = randomScalar()): Spake2State {
  return new Spake2State(true, w, scalar);
}

/** Creates the server (B) side. `w` is the password scalar. */
export function newSpake2Server(w: bigint, scalar: bigint = randomScalar()): Spake2State {
  return new Spake2State(false, w, scalar);
}

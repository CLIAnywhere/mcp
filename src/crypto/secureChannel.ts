// secureChannel.ts — encrypted data plane, port of
// daemon_go/cmd/claw/securechannel.go (and app/lib/services/crypto/secure_channel.dart).
//
// AES-256-GCM; nonce = [4-byte direction prefix][8-byte big-endian seq]. Seq is
// strictly increasing per direction and never reused (replay protection). Text
// messages are wrapped as {"type":"enc_term","seq":n,"data":b64}.

import { createCipheriv, createDecipheriv } from 'node:crypto';

export const TYPE_ENC_TERM = 'enc_term';

// App/MCP → Daemon is "C2S", Daemon → App/MCP is "S2C".
export const DIR_C2S = Uint8Array.of(0x43, 0x32, 0x53, 0x00);
export const DIR_S2C = Uint8Array.of(0x53, 0x32, 0x43, 0x00);

/** Mirrors SecureMaxTextPayload: max size of the inner JSON before encryption. */
export const DEFAULT_MAX_TEXT_PAYLOAD = 24000;

export type SecureChannelErrorKind = 'inactive' | 'replay' | 'decrypt' | 'too_large';

export class SecureChannelError extends Error {
  readonly kind: SecureChannelErrorKind;

  constructor(kind: SecureChannelErrorKind, message: string) {
    super(message);
    this.name = 'SecureChannelError';
    this.kind = kind;
  }
}

/** Outer envelope produced by wrapJSON. */
export interface EncEnvelope {
  type: typeof TYPE_ENC_TERM;
  seq: number;
  /** base64(ciphertext || 16-byte GCM tag) */
  data: string;
}

/** Loose shape accepted by unwrapJSON (fields come off the wire). */
export interface EnvelopeLike {
  seq?: unknown;
  data?: unknown;
}

export interface SecureChannelInit {
  /** 32-byte traffic key this side sends with. */
  sendKey: Uint8Array;
  /** 32-byte traffic key this side receives with. */
  recvKey: Uint8Array;
  sendDir: Uint8Array;
  recvDir: Uint8Array;
  /** Max inner JSON size in bytes; defaults to DEFAULT_MAX_TEXT_PAYLOAD. */
  maxTextPayload?: number;
}

const utf8 = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true });

function nonce(dir: Uint8Array, seq: number): Uint8Array {
  const n = new Uint8Array(12);
  n.set(dir.subarray(0, 4), 0);
  new DataView(n.buffer).setUint32(4, Math.floor(seq / 0x100000000), false);
  new DataView(n.buffer).setUint32(8, seq >>> 0, false);
  return n;
}

function copy32(key: Uint8Array, name: string): Uint8Array {
  if (key.length !== 32) {
    throw new TypeError(`${name} must be 32 bytes, got ${key.length}`);
  }
  return Uint8Array.from(key);
}

/**
 * Per-direction encrypted transport. The mcp lane uses a much larger text
 * budget than the app lane because it only rides the relay (4MB frames) and
 * never the P2P DataChannel.
 */
export class SecureChannel {
  private readonly sendKey: Uint8Array;
  private readonly recvKey: Uint8Array;
  private readonly sendDir: Uint8Array;
  private readonly recvDir: Uint8Array;
  private readonly maxTextPayload: number;
  private active = true;
  private sendSeq = 0;
  private recvSeq = 0;
  private hasRecv = false;

  constructor(init: SecureChannelInit) {
    this.sendKey = copy32(init.sendKey, 'sendKey');
    this.recvKey = copy32(init.recvKey, 'recvKey');
    this.sendDir = Uint8Array.from(init.sendDir);
    this.recvDir = Uint8Array.from(init.recvDir);
    this.maxTextPayload = init.maxTextPayload ?? DEFAULT_MAX_TEXT_PAYLOAD;
  }

  /** Client side (app / MCP): sends with K_c2s, receives with K_s2c. */
  static client(keys: { kc2s: Uint8Array; ks2c: Uint8Array }, maxTextPayload?: number): SecureChannel {
    return new SecureChannel({ sendKey: keys.kc2s, recvKey: keys.ks2c, sendDir: DIR_C2S, recvDir: DIR_S2C, maxTextPayload });
  }

  /** Server side (daemon): sends with K_s2c, receives with K_c2s. */
  static server(keys: { kc2s: Uint8Array; ks2c: Uint8Array }, maxTextPayload?: number): SecureChannel {
    return new SecureChannel({ sendKey: keys.ks2c, recvKey: keys.kc2s, sendDir: DIR_S2C, recvDir: DIR_C2S, maxTextPayload });
  }

  get isActive(): boolean {
    return this.active;
  }

  /** Zeroes the keys and returns the channel to inactive. */
  reset(): void {
    this.active = false;
    this.sendSeq = 0;
    this.recvSeq = 0;
    this.hasRecv = false;
    this.sendKey.fill(0);
    this.recvKey.fill(0);
  }

  /** Encrypts an inner JSON-serializable value into an outer envelope. */
  wrapJSON(inner: unknown): EncEnvelope {
    if (!this.active) throw new SecureChannelError('inactive', 'secure channel not active');
    const plain = utf8.encode(JSON.stringify(inner));
    if (plain.length > this.maxTextPayload) {
      throw new SecureChannelError('too_large', `secure wrap: inner JSON exceeds ${this.maxTextPayload} bytes`);
    }
    const seq = this.sendSeq++;
    const cipher = createCipheriv('aes-256-gcm', this.sendKey, nonce(this.sendDir, seq));
    const ct = cipher.update(plain);
    const tail = cipher.final();
    const tag = cipher.getAuthTag();
    const out = new Uint8Array(ct.length + tail.length + tag.length);
    out.set(ct, 0);
    out.set(tail, ct.length);
    out.set(tag, ct.length + tail.length);
    return { type: TYPE_ENC_TERM, seq, data: Buffer.from(out).toString('base64') };
  }

  /**
   * Decrypts an outer enc_* envelope back to the inner value. A gap in the
   * sequence is accepted (the transport is ordered, so a gap only appears after
   * a dropped message); a reused or lower seq is a replay and rejected.
   */
  unwrapJSON(outer: EnvelopeLike): unknown {
    if (!this.active) throw new SecureChannelError('inactive', 'secure channel not active');
    if (typeof outer.data !== 'string' || typeof outer.seq !== 'number' || !Number.isSafeInteger(outer.seq) || outer.seq < 0) {
      throw new SecureChannelError('decrypt', 'malformed envelope');
    }
    if (this.hasRecv && outer.seq <= this.recvSeq) {
      throw new SecureChannelError('replay', 'replay or out-of-order seq');
    }
    const ct = Buffer.from(outer.data, 'base64');
    if (ct.length < 16) throw new SecureChannelError('decrypt', 'decrypt failed');
    const decipher = createDecipheriv('aes-256-gcm', this.recvKey, nonce(this.recvDir, outer.seq));
    decipher.setAuthTag(ct.subarray(ct.length - 16));
    let plain: Buffer;
    try {
      plain = Buffer.concat([decipher.update(ct.subarray(0, ct.length - 16)), decipher.final()]);
    } catch {
      throw new SecureChannelError('decrypt', 'decrypt failed');
    }
    this.recvSeq = outer.seq;
    this.hasRecv = true;
    try {
      return JSON.parse(decoder.decode(plain)) as unknown;
    } catch {
      throw new SecureChannelError('decrypt', 'decrypt failed');
    }
  }
}

// Minimal RFC 6455 server for tests: enough of the protocol to stand in for
// the relay when exercising the real WebSocket client (handshake, masked
// client frames, text frames, close, ping/pong). No extensions, no
// fragmentation.

import { createHash } from 'node:crypto';
import { createServer, type IncomingMessage, type Server } from 'node:http';
import type { Duplex } from 'node:stream';

const GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';

export interface CloseInfo {
  code: number;
  reason: string;
}

export interface WsConn {
  /** Text frames received from the client, in order. */
  readonly received: string[];
  readonly closed: Promise<CloseInfo>;
  sendText(text: string): void;
  close(code?: number, reason?: string): void;
  /** Registers a handler for each incoming text frame. */
  onText(handler: (text: string) => void): void;
}

export interface WsTestServer {
  /** ws://127.0.0.1:<port>/ws */
  readonly url: string;
  readonly connections: WsConn[];
  /** Request target of every upgrade, in order (path plus query). */
  readonly urls: string[];
  close(): Promise<void>;
}

class Conn implements WsConn {
  readonly received: string[] = [];
  readonly closed: Promise<CloseInfo>;
  private readonly socket: Duplex;
  private readonly handlers: ((text: string) => void)[] = [];
  private closeSent = false;
  private resolveClose!: (info: CloseInfo) => void;

  constructor(socket: Duplex) {
    this.socket = socket;
    this.closed = new Promise<CloseInfo>((resolve) => {
      this.resolveClose = resolve;
    });
    let buffer = Buffer.alloc(0);
    socket.on('data', (chunk: Buffer) => {
      buffer = Buffer.concat([buffer, chunk]);
      for (;;) {
        if (buffer.length < 2) return;
        const opcode = buffer[0]! & 0x0f;
        const masked = (buffer[1]! & 0x80) !== 0;
        let length = buffer[1]! & 0x7f;
        let offset = 2;
        if (length === 126) {
          if (buffer.length < 4) return;
          length = buffer.readUInt16BE(2);
          offset = 4;
        } else if (length === 127) {
          if (buffer.length < 10) return;
          length = Number(buffer.readBigUInt64BE(2));
          offset = 10;
        }
        const maskLength = masked ? 4 : 0;
        if (buffer.length < offset + maskLength + length) return;
        const mask = masked ? buffer.subarray(offset, offset + 4) : null;
        offset += maskLength;
        const payload = Buffer.from(buffer.subarray(offset, offset + length));
        if (mask) {
          for (let i = 0; i < payload.length; i++) payload[i] = payload[i]! ^ mask[i & 3]!;
        }
        buffer = buffer.subarray(offset + length);
        this.onFrame(opcode, payload);
      }
    });
    socket.on('error', () => this.finish(1006, ''));
    socket.on('close', () => this.finish(1006, ''));
  }

  private onFrame(opcode: number, payload: Buffer): void {
    switch (opcode) {
      case 0x1: {
        const text = payload.toString('utf8');
        this.received.push(text);
        for (const handler of [...this.handlers]) handler(text);
        return;
      }
      case 0x8: {
        const code = payload.length >= 2 ? payload.readUInt16BE(0) : 1005;
        const reason = payload.subarray(2).toString('utf8');
        if (!this.closeSent) {
          this.closeSent = true;
          this.writeFrame(0x8, payload.subarray(0, 2));
        }
        this.socket.end();
        this.resolveClose({ code, reason });
        return;
      }
      case 0x9:
        this.writeFrame(0xa, payload);
        return;
      default:
    }
  }

  private writeFrame(opcode: number, payload: Buffer): void {
    const length = payload.length;
    let header: Buffer;
    if (length < 126) {
      header = Buffer.from([0x80 | opcode, length]);
    } else if (length < 65_536) {
      header = Buffer.alloc(4);
      header[0] = 0x80 | opcode;
      header[1] = 126;
      header.writeUInt16BE(length, 2);
    } else {
      header = Buffer.alloc(10);
      header[0] = 0x80 | opcode;
      header[1] = 127;
      header.writeBigUInt64BE(BigInt(length), 2);
    }
    this.socket.write(Buffer.concat([header, payload]));
  }

  sendText(text: string): void {
    this.writeFrame(0x1, Buffer.from(text, 'utf8'));
  }

  close(code = 1000, reason = ''): void {
    if (this.closeSent) return;
    this.closeSent = true;
    const reasonBytes = Buffer.from(reason, 'utf8').subarray(0, 123);
    const payload = Buffer.alloc(2 + reasonBytes.length);
    payload.writeUInt16BE(code, 0);
    reasonBytes.copy(payload, 2);
    this.writeFrame(0x8, payload);
    this.socket.end();
  }

  onText(handler: (text: string) => void): void {
    this.handlers.push(handler);
  }

  private finish(code: number, reason: string): void {
    this.resolveClose({ code, reason });
  }
}

export interface WsServerOptions {
  /** Called for every accepted connection. */
  onConnection?: (conn: WsConn, request: IncomingMessage) => void;
  /** Answer the upgrade with a plain HTTP status instead (e.g. 403). */
  rejectStatus?: number;
}

/** Starts a WebSocket endpoint on 127.0.0.1 with an ephemeral port. */
export async function startWsServer(opts: WsServerOptions = {}): Promise<WsTestServer> {
  const connections: Conn[] = [];
  const urls: string[] = [];
  const sockets = new Set<Duplex>();
  const server: Server = createServer((_req, res) => {
    res.writeHead(404);
    res.end();
  });
  server.on('upgrade', (request, socket, head) => {
    if (opts.rejectStatus !== undefined) {
      socket.write(`HTTP/1.1 ${opts.rejectStatus} Rejected\r\nConnection: close\r\n\r\n`);
      socket.destroy();
      return;
    }
    const key = String(request.headers['sec-websocket-key'] ?? '');
    const accept = createHash('sha1').update(key + GUID).digest('base64');
    socket.write(
      ['HTTP/1.1 101 Switching Protocols', 'Upgrade: websocket', 'Connection: Upgrade', `Sec-WebSocket-Accept: ${accept}`, '', ''].join('\r\n'),
    );
    sockets.add(socket);
    socket.on('close', () => sockets.delete(socket));
    urls.push(request.url ?? '');
    const conn = new Conn(socket);
    connections.push(conn);
    if (head.length > 0) socket.emit('data', head);
    opts.onConnection?.(conn, request);
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  if (address === null || typeof address === 'string') throw new Error('no address');
  return {
    url: `ws://127.0.0.1:${address.port}/ws`,
    connections,
    urls,
    close: () =>
      new Promise<void>((resolve) => {
        for (const socket of sockets) socket.destroy();
        server.close(() => resolve());
      }),
  };
}

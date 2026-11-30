// prompt.ts — reading lines from a terminal without a readline echo.
//
// One LineSource per input stream stays attached for the life of the process:
// lines that arrive together (a piped `printf 'a\nb\n' | … login`, or a paste
// with several lines) are queued instead of being dropped between reads.

import { StringDecoder } from 'node:string_decoder';
import type { Readable } from 'node:stream';

/** Thrown when the user presses Ctrl+C while a line is being read. */
export class PromptAborted extends Error {
  constructor() {
    super('aborted');
    this.name = 'PromptAborted';
  }
}

interface RawTTY {
  isTTY?: boolean;
  isRaw?: boolean;
  setRawMode(mode: boolean): void;
}

interface Waiter {
  resolve(line: string): void;
  reject(err: Error): void;
}

/** Buffers complete lines of one stream and hands them out one by one. */
class LineSource {
  private readonly decoder = new StringDecoder('utf8');
  private buffer = '';
  private afterCR = false;
  private readonly lines: string[] = [];
  private readonly waiters: Waiter[] = [];
  private ended = false;
  private interrupted = false;

  constructor(input: Readable) {
    input.on('data', (chunk: Buffer) => this.onData(chunk));
    input.once('end', () => this.onEnd());
    input.once('error', (err) => this.onEnd(err));
    // Attaching a listener does not resume a stream that was paused before.
    input.resume();
  }

  private onData(chunk: Buffer): void {
    for (const ch of this.decoder.write(chunk)) {
      if (this.interrupted) continue;
      if (ch === '\n' || ch === '\r') {
        if (ch === '\n' && this.afterCR) {
          // The second half of CRLF: the line was already completed by CR.
          this.afterCR = false;
          continue;
        }
        this.afterCR = ch === '\r';
        this.deliver(this.buffer);
        this.buffer = '';
      } else if (ch === '\u0003') {
        this.interrupted = true;
        this.buffer = '';
        this.waiters.shift()?.reject(new PromptAborted());
      } else {
        this.afterCR = false;
        if (ch === '\u007f' || ch === '\b') this.buffer = this.buffer.slice(0, -1);
        else if (ch >= ' ') this.buffer += ch;
      }
    }
  }

  private deliver(line: string): void {
    const waiter = this.waiters.shift();
    if (waiter) waiter.resolve(line);
    else this.lines.push(line);
  }

  private onEnd(err?: Error): void {
    this.ended = true;
    // Whatever is left without a newline is still a line (EOF ends it).
    if (err === undefined && this.buffer !== '' && !this.interrupted) {
      const rest = this.buffer;
      this.buffer = '';
      this.deliver(rest);
    }
    for (const waiter of this.waiters.splice(0)) {
      if (err) waiter.reject(err);
      else waiter.resolve('');
    }
  }

  read(): Promise<string> {
    if (this.interrupted) return Promise.reject(new PromptAborted());
    const line = this.lines.shift();
    if (line !== undefined) return Promise.resolve(line);
    if (this.ended) return Promise.resolve('');
    return new Promise<string>((resolve, reject) => {
      this.waiters.push({ resolve, reject });
    });
  }
}

const sources = new WeakMap<Readable, LineSource>();

function sourceOf(input: Readable): LineSource {
  let source = sources.get(input);
  if (!source) {
    source = new LineSource(input);
    sources.set(input, source);
  }
  return source;
}

/**
 * Reads one line (ended by Enter or EOF). With `mute`, and when the input is a
 * TTY, echo is switched off while waiting so a pasted credential is not shown
 * on screen. Ctrl+C rejects with PromptAborted.
 */
export async function readLine(input: Readable, opts: { mute?: boolean } = {}): Promise<string> {
  const tty = input as Readable & Partial<RawTTY>;
  const canRaw = opts.mute === true && tty.isTTY === true && typeof tty.setRawMode === 'function';
  const source = sourceOf(input);
  if (!canRaw) return source.read();

  const wasRaw = Boolean(tty.isRaw);
  tty.setRawMode!(true);
  try {
    return await source.read();
  } finally {
    try {
      tty.setRawMode!(wasRaw);
    } catch {
      /* the TTY may already be gone */
    }
  }
}

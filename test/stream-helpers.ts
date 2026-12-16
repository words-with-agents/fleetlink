// Fakes and clients the stream tests share: a pairing authority, a span recorder, a clock you
// advance by hand, and a WebSocket client that queues frames.
import { connect as netConnect, type Socket } from "node:net";
import type { Clock } from "../src/shared/clock.ts";
import { FleetlinkError } from "../src/shared/errors.ts";
import type { Frame } from "../src/shared/frames.ts";
import type { KeyPair } from "../src/shared/keys.ts";
import type { Span, SpanRecorder } from "../src/shared/trace.ts";
import type {
  AuthenticatedSession,
  PairingAuthority,
  RedeemInput,
  RevokeEvent,
} from "../src/pairing/index.ts";

export const CLIENT_TRACE = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
export const CLIENT_TRACE_ID = "4bf92f3577b34da6a3ce929d0e0e4736";
export const CLIENT_SPAN_ID = "00f067aa0ba902b7";

export interface FakePairing extends PairingAuthority {
  addSession(id: string, scopes: readonly string[]): AuthenticatedSession;
  ticketFor(sessionId: string): string;
  readonly redeemCalls: RedeemInput[];
  /** Awaited inside `checkSession`, so a test can append while a request is in flight. */
  checkDelay: () => Promise<void>;
}

export function fakePairing(): FakePairing {
  const sessions = new Map<string, { session: AuthenticatedSession; revoked: boolean }>();
  const tickets = new Map<string, string>();
  const revokeListeners = new Set<(event: RevokeEvent) => void>();
  let ticketCount = 0;
  const live = (id: string) => {
    const entry = sessions.get(id);
    if (!entry) throw new FleetlinkError("session_invalid");
    if (entry.revoked) throw new FleetlinkError("session_revoked");
    return entry.session;
  };
  const machineKey = {
    publicJwk: { kty: "EC", crv: "P-256", x: "machine-x", y: "machine-y" },
    thumbprint: "machine-thumbprint",
  } as unknown as KeyPair;
  const pairing: FakePairing = {
    machineKey,
    machineThumbprint: machineKey.thumbprint,
    redeemCalls: [],
    checkDelay: async () => {},
    addSession(id, scopes) {
      const session = { sessionId: id, scopes, thumbprint: "device", label: null, expiresAt: 9e15 };
      sessions.set(id, { session, revoked: false });
      return session;
    },
    ticketFor(sessionId) {
      const ticket = `ticket-${++ticketCount}`;
      tickets.set(ticket, sessionId);
      return ticket;
    },
    createGrant: async () => {
      throw new Error("unused");
    },
    async redeem(input) {
      pairing.redeemCalls.push(input);
      if (input.secret !== "good-secret" || input.proof === "")
        throw new FleetlinkError("grant_invalid", "This grant is not valid.");
      return { session: pairing.addSession("redeemed", ["read"]), accessToken: "access-token" };
    },
    async authenticate(request) {
      const token = request.headers.get("authorization")?.replace(/^DPoP /, "") ?? "";
      if (!request.headers.get("dpop")) throw new FleetlinkError("missing_proof");
      return live(token);
    },
    verifySession: async ({ sessionId }) => live(sessionId),
    async checkSession(sessionId) {
      await pairing.checkDelay();
      return live(sessionId);
    },
    issueTicket: async (session) => ({
      ticket: pairing.ticketFor(session.sessionId),
      expiresAt: 1,
    }),
    async consumeTicket(ticket) {
      const sessionId = tickets.get(ticket);
      tickets.delete(ticket);
      if (!sessionId) throw new FleetlinkError("ticket_invalid", "This ticket is not valid.");
      return live(sessionId);
    },
    list: async () => ({ grants: [], sessions: [] }),
    async revoke(id) {
      const entry = sessions.get(id);
      if (!entry) return false;
      entry.revoked = true;
      for (const listener of revokeListeners) listener({ id, kind: "session" });
      return true;
    },
    onRevoke(listener) {
      revokeListeners.add(listener);
      return () => revokeListeners.delete(listener);
    },
  };
  return pairing;
}

export function memoryRecorder(): SpanRecorder & { spans: Span[] } {
  const spans: Span[] = [];
  return {
    spans,
    record: (span) => spans.push(span),
    byTrace: (traceId) => spans.filter((span) => span.traceId === traceId),
  };
}

export const throwingRecorder: SpanRecorder = {
  record() {
    throw new Error("recorder down");
  },
  byTrace() {
    throw new Error("recorder down");
  },
};

export interface FakeClock extends Clock {
  advance(ms: number): void;
}

export function fakeClock(start = 1_700_000_000_000): FakeClock {
  let now = start;
  let nextId = 0;
  const timers = new Map<number, { at: number; callback: () => void }>();
  return {
    now: () => now,
    setTimeout(callback, ms) {
      const id = ++nextId;
      timers.set(id, { at: now + ms, callback });
      return id;
    },
    clearTimeout: (handle) => void timers.delete(handle as number),
    advance(ms) {
      const until = now + ms;
      for (;;) {
        const due = [...timers.entries()]
          .filter(([, timer]) => timer.at <= until)
          .sort((a, b) => a[1].at - b[1].at)[0];
        if (!due) break;
        timers.delete(due[0]);
        now = due[1].at;
        due[1].callback();
      }
      now = until;
    },
  };
}

type AnyFrame = Frame & Record<string, unknown>;

/** A global `WebSocket` that queues every frame it receives. */
export class TestClient {
  readonly socket: WebSocket;
  readonly frames: AnyFrame[] = [];
  readonly closed: Promise<{ code: number; reason: string }>;
  private waiters: Array<() => void> = [];
  private read = 0;

  constructor(url: string) {
    this.socket = new WebSocket(url);
    this.socket.addEventListener("message", (event) => {
      this.frames.push(JSON.parse(String(event.data)) as AnyFrame);
      for (const wake of this.waiters.splice(0)) wake();
    });
    this.closed = new Promise((resolve) =>
      this.socket.addEventListener("close", (event) => {
        resolve({ code: event.code, reason: event.reason });
        for (const wake of this.waiters.splice(0)) wake();
      }),
    );
  }

  /** The next frame not yet read, waiting for it if needed. */
  async next(): Promise<AnyFrame> {
    while (this.read >= this.frames.length) {
      if (this.socket.readyState === WebSocket.CLOSED) throw new Error("socket closed");
      await new Promise<void>((resolve) => this.waiters.push(resolve));
    }
    return this.frames[this.read++] as AnyFrame;
  }

  /** Reads frames until one matches. */
  async until(match: (frame: AnyFrame) => boolean): Promise<AnyFrame> {
    for (;;) {
      const frame = await this.next();
      if (match(frame)) return frame;
    }
  }

  send(frame: unknown): void {
    this.socket.send(typeof frame === "string" ? frame : JSON.stringify(frame));
  }

  request(id: string, method: string, params?: unknown, timeoutMs = 15_000): void {
    this.send({ t: "req", id, method, params, timeoutMs, trace: CLIENT_TRACE });
  }

  async response(id: string): Promise<AnyFrame> {
    return this.until((frame) => frame.t === "res" && frame.id === id);
  }

  close(): void {
    this.socket.close();
  }
}

/** A raw TCP client for handshake and framing edge cases. */
export class RawClient {
  /** Every client opened, so a test's cleanup can drop them instead of waiting on close timers. */
  static readonly opened = new Set<RawClient>();
  private buffer = Buffer.alloc(0);
  private waiters: Array<() => void> = [];
  ended = false;

  readonly socket: Socket;

  private constructor(socket: Socket) {
    this.socket = socket;
    socket.on("data", (chunk: Buffer) => {
      this.buffer = Buffer.concat([this.buffer, chunk]);
      for (const wake of this.waiters.splice(0)) wake();
    });
    socket.on("close", () => {
      this.ended = true;
      for (const wake of this.waiters.splice(0)) wake();
    });
  }

  static async open(port: number): Promise<RawClient> {
    const socket = netConnect(port, "127.0.0.1");
    await new Promise<void>((resolve, reject) => {
      socket.once("connect", resolve);
      socket.once("error", reject);
    });
    const client = new RawClient(socket);
    RawClient.opened.add(client);
    return client;
  }

  private async wait(): Promise<void> {
    if (this.ended) throw new Error("socket ended");
    await new Promise<void>((resolve) => this.waiters.push(resolve));
  }

  /** Sends an HTTP request and returns the raw response head and whatever body came with it. */
  async handshake(lines: readonly string[]): Promise<{ head: string; body: string }> {
    this.socket.write(`${lines.join("\r\n")}\r\n\r\n`);
    for (;;) {
      const end = this.buffer.indexOf("\r\n\r\n");
      if (end >= 0) {
        const head = this.buffer.subarray(0, end).toString();
        this.buffer = this.buffer.subarray(end + 4);
        if (!head.startsWith("HTTP/1.1 101")) {
          while (!this.ended) await this.wait();
          return { head, body: this.buffer.toString() };
        }
        return { head, body: "" };
      }
      await this.wait();
    }
  }

  /** Writes a client frame; masked unless told otherwise. */
  writeFrame(opcode: number, payload: Buffer, options: { fin?: boolean; mask?: boolean } = {}) {
    const fin = options.fin ?? true;
    const mask = options.mask ?? true;
    const length = payload.byteLength;
    const header =
      length < 126 ? Buffer.alloc(2) : length < 65_536 ? Buffer.alloc(4) : Buffer.alloc(10);
    header[0] = (fin ? 0x80 : 0) | opcode;
    if (length < 126) header[1] = length;
    else if (length < 65_536) {
      header[1] = 126;
      header.writeUInt16BE(length, 2);
    } else {
      header[1] = 127;
      header.writeBigUInt64BE(BigInt(length), 2);
    }
    if (mask) header[1] = (header[1] ?? 0) | 0x80;
    const key = Buffer.from([1, 2, 3, 4]);
    const body = Buffer.from(payload);
    if (mask)
      for (let i = 0; i < body.byteLength; i++) body[i] = (body[i] ?? 0) ^ (key[i % 4] ?? 0);
    this.socket.write(Buffer.concat(mask ? [header, key, body] : [header, body]));
  }

  /** Reads the next server frame (servers never mask). */
  async readFrame(): Promise<{ fin: boolean; opcode: number; payload: Buffer }> {
    for (;;) {
      if (this.buffer.byteLength >= 2) {
        const first = this.buffer[0] ?? 0;
        let length = (this.buffer[1] ?? 0) & 0x7f;
        let offset = 2;
        if (length === 126 && this.buffer.byteLength >= 4) {
          length = this.buffer.readUInt16BE(2);
          offset = 4;
        } else if (length === 127 && this.buffer.byteLength >= 10) {
          length = Number(this.buffer.readBigUInt64BE(2));
          offset = 10;
        }
        if (length < 126 || offset > 2) {
          if (this.buffer.byteLength >= offset + length) {
            const payload = this.buffer.subarray(offset, offset + length);
            this.buffer = this.buffer.subarray(offset + length);
            return { fin: (first & 0x80) !== 0, opcode: first & 0x0f, payload };
          }
        }
      }
      await this.wait();
    }
  }

  /** Reads frames until a close frame and returns its code and reason. */
  async readClose(): Promise<{ code: number; reason: string }> {
    for (;;) {
      const frame = await this.readFrame();
      if (frame.opcode === 8)
        return {
          code: frame.payload.readUInt16BE(0),
          reason: frame.payload.subarray(2).toString(),
        };
    }
  }

  async waitEnd(): Promise<void> {
    while (!this.ended) await this.wait();
  }
}

export function upgradeLines(port: number, path: string, extra: readonly string[] = []): string[] {
  return [
    `GET ${path} HTTP/1.1`,
    `Host: 127.0.0.1:${port}`,
    "Upgrade: websocket",
    "Connection: Upgrade",
    "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==",
    "Sec-WebSocket-Version: 13",
    ...extra,
  ];
}

export const tick = () => new Promise<void>((resolve) => setImmediate(resolve));

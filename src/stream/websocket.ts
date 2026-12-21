// The server half of RFC 6455 over a socket a `node:http` server hands to its `upgrade` event.
// Only types come from Node, so a browser bundle of the stream entry never loads `node:*`.
import type { IncomingMessage } from "node:http";
import type { Duplex } from "node:stream";
import { fromUtf8, utf8 } from "../shared/encoding.ts";
import type { WebSocketLike } from "../shared/socket.ts";

const GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const OPCODE = { continuation: 0, text: 1, binary: 2, close: 8, ping: 9, pong: 10 } as const;
const KNOWN_OPCODES: ReadonlySet<number> = new Set(Object.values(OPCODE));
const textEncoder = new TextEncoder();
const EMPTY_TEXT_FRAME = new Uint8Array([0x80 | OPCODE.text, 0]);
/** RFC 6455 §7.4.1 codes the codec closes with on its own. */
export const PROTOCOL_CLOSE_CODES = {
  protocolError: 1002,
  unsupportedData: 1003,
  noStatus: 1005,
  abnormal: 1006,
  invalidPayload: 1007,
} as const;
/** How long a close waits for the peer's close frame before dropping the TCP socket. */
const CLOSE_TIMEOUT_MS = 2_000;
const DEFAULT_MAX_FRAGMENTS = 1_024;
/** Unsent bytes, in messages of `maxPayload`, after which a peer that does not read is dropped. */
const MAX_UNSENT_MESSAGES = 4;

/** Codes a peer may send in a close frame (RFC 6455 §7.4.1, §7.4.2 and the IANA registry). */
const validCloseCode = (code: number) =>
  (code >= 1000 && code <= 1003) ||
  (code >= 1007 && code <= 1014) ||
  (code >= 3000 && code <= 4999);
const STATUS_TEXT: Readonly<Record<number, string>> = {
  400: "Bad Request",
  403: "Forbidden",
  426: "Upgrade Required",
};

export interface ServerSocketOptions {
  /** Largest message, after reassembling fragments. */
  readonly maxPayload: number;
  /** Close code and reason for a message over `maxPayload` or `maxFragments`. */
  readonly tooBig: { readonly code: number; readonly reason: string };
  /** Most frames one message may be split into. Default 1024. */
  readonly maxFragments?: number;
  /** Headers added to the 101 answer. */
  readonly headers?: Readonly<Record<string, string>>;
}

export type HandshakeCheck =
  | { readonly ok: true; readonly key: string }
  | { readonly ok: false; readonly status: 400 | 426 };

/** Checks an upgrade request against RFC 6455 §4.2.1 before anything else reads it. */
export function checkHandshake(request: IncomingMessage): HandshakeCheck {
  const header = (name: string) => {
    const value = request.headers[name];
    return Array.isArray(value) ? value.join(",") : (value ?? "");
  };
  const tokens = (name: string) =>
    header(name)
      .toLowerCase()
      .split(/\s*,\s*/);
  const key = header("sec-websocket-key").trim();
  const valid =
    request.method === "GET" &&
    tokens("upgrade").includes("websocket") &&
    tokens("connection").includes("upgrade") &&
    /^[A-Za-z0-9+/]{22}==$/.test(key);
  if (!valid) return { ok: false, status: 400 };
  if (header("sec-websocket-version").trim() !== "13") return { ok: false, status: 426 };
  return { ok: true, key };
}

/** `Sec-WebSocket-Accept` for a `Sec-WebSocket-Key`. */
export async function acceptKey(key: string): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-1", utf8(key + GUID)));
  return btoa(String.fromCharCode(...digest));
}

/** Answers an upgrade request that will not be upgraded with plain HTTP, then closes the socket. */
export function refuseUpgrade(
  socket: Duplex,
  status: number,
  body: unknown,
  headers: Readonly<Record<string, string>> = {},
): void {
  const text = JSON.stringify(body);
  const lines = [
    `HTTP/1.1 ${status} ${STATUS_TEXT[status] ?? "Error"}`,
    "content-type: application/json",
    `content-length: ${utf8(text).byteLength}`,
    "connection: close",
    // A client that spoke another version learns which one this server speaks (RFC 6455 §4.4).
    ...(status === 426 ? ["sec-websocket-version: 13"] : []),
    ...Object.entries(headers).map(([name, value]) => `${name}: ${value}`),
  ];
  // `node:http` sockets allow half-open, so ending alone would hold the socket until the peer ends.
  socket.end(`${lines.join("\r\n")}\r\n\r\n${text}`, () => socket.destroy());
}

type EventType = "open" | "message" | "close" | "error";

/**
 * Writes the 101 and returns the open socket. `head` is what the HTTP parser read past the request
 * headers. Incoming frames wait until the first `message` listener, so a caller that authenticates
 * first loses nothing.
 */
export async function acceptWebSocket(
  socket: Duplex,
  key: string,
  head: Uint8Array,
  options: ServerSocketOptions,
): Promise<WebSocketLike> {
  const listeners: Record<EventType, Set<(event: unknown) => void>> = {
    open: new Set(),
    message: new Set(),
    close: new Set(),
    error: new Set(),
  };
  const emit = (type: EventType, event?: unknown) => {
    for (const listener of listeners[type]) listener(event);
  };

  let readyState = 1;
  let reading = false;
  // Received bytes stay in the chunks they came in and are copied once, when a frame is complete,
  // so a frame sent in many small chunks costs time linear in its size.
  let chunks: Uint8Array[] = head.byteLength > 0 ? [Uint8Array.from(head)] : [];
  let firstChunk = 0;
  let firstOffset = 0;
  let available = head.byteLength;
  const headerScratch = new Uint8Array(14);
  const maxFragments = options.maxFragments ?? DEFAULT_MAX_FRAGMENTS;
  let fragments: Uint8Array[] | null = null;
  let fragmentBytes = 0;
  let closeTimer: ReturnType<typeof setTimeout> | undefined;
  let closeEvent: { code: number; reason: string } | null = null;

  const compact = () => {
    if (firstChunk > 64 && firstChunk * 2 > chunks.length) {
      chunks = chunks.slice(firstChunk);
      firstChunk = 0;
    }
  };
  /** Advances the read cursor by `n` bytes (`n <= available`). */
  const skip = (n: number): void => {
    let remaining = n;
    while (remaining > 0) {
      const chunk = chunks[firstChunk]!;
      const left = chunk.byteLength - firstOffset;
      if (remaining < left) {
        firstOffset += remaining;
        remaining = 0;
      } else {
        remaining -= left;
        chunks[firstChunk++] = new Uint8Array(0);
        firstOffset = 0;
      }
    }
    available -= n;
    compact();
  };
  /** Fills `headerScratch` with `n` bytes (`n <= 14 <= available`) when a header spans chunks. */
  const fillHeader = (n: number): Uint8Array => {
    let at = 0;
    let idx = firstChunk;
    let off = firstOffset;
    while (at < n) {
      const chunk = chunks[idx++]!;
      const takeLen = Math.min(chunk.byteLength - off, n - at);
      headerScratch.set(chunk.subarray(off, off + takeLen), at);
      at += takeLen;
      off = 0;
    }
    return headerScratch;
  };
  /** Consumes `length` payload bytes while unmasking them in a single pass. */
  const takeUnmasked = (
    length: number,
    m0: number,
    m1: number,
    m2: number,
    m3: number,
  ): Uint8Array => {
    if (length === 0) return new Uint8Array(0);
    const out = new Uint8Array(length);
    const first = chunks[firstChunk]!;
    const firstLeft = first.byteLength - firstOffset;
    if (firstLeft >= length) {
      const base = firstOffset;
      const end4 = length & ~3;
      let i = 0;
      for (; i < end4; i += 4) {
        out[i] = first[base + i]! ^ m0;
        out[i + 1] = first[base + i + 1]! ^ m1;
        out[i + 2] = first[base + i + 2]! ^ m2;
        out[i + 3] = first[base + i + 3]! ^ m3;
      }
      if (i < length) out[i] = first[base + i]! ^ m0;
      if (i + 1 < length) out[i + 1] = first[base + i + 1]! ^ m1;
      if (i + 2 < length) out[i + 2] = first[base + i + 2]! ^ m2;
      if (firstLeft === length) {
        chunks[firstChunk++] = new Uint8Array(0);
        firstOffset = 0;
      } else {
        firstOffset = base + length;
      }
      available -= length;
      compact();
      return out;
    }
    const mask = [m0, m1, m2, m3] as const;
    let at = 0;
    while (at < length) {
      const chunk = chunks[firstChunk]!;
      const left = chunk.byteLength - firstOffset;
      const takeLen = Math.min(left, length - at);
      const base = firstOffset;
      for (let i = 0; i < takeLen; i++) {
        out[at + i] = chunk[base + i]! ^ mask[(at + i) & 3]!;
      }
      at += takeLen;
      if (takeLen === left) {
        chunks[firstChunk++] = new Uint8Array(0);
        firstOffset = 0;
      } else {
        firstOffset = base + takeLen;
      }
    }
    available -= length;
    compact();
    return out;
  };
  const discard = () => {
    chunks = [];
    firstChunk = 0;
    firstOffset = 0;
    available = 0;
  };

  const write = (opcode: number, payload: Uint8Array) => {
    if (socket.destroyed || !socket.writable) return;
    // A peer that stops reading would otherwise hold every message sent to it in memory.
    if (socket.writableLength > MAX_UNSENT_MESSAGES * options.maxPayload) {
      socket.destroy();
      return;
    }
    const length = payload.byteLength;
    const headerLen = length < 126 ? 2 : length < 65_536 ? 4 : 10;
    const frame = new Uint8Array(headerLen + length);
    frame[0] = 0x80 | opcode;
    if (length < 126) {
      frame[1] = length;
    } else if (length < 65_536) {
      frame[1] = 126;
      frame[2] = length >>> 8;
      frame[3] = length & 0xff;
    } else {
      frame[1] = 127;
      const hi = Math.floor(length / 0x100000000);
      const lo = length >>> 0;
      frame[2] = (hi >>> 24) & 0xff;
      frame[3] = (hi >>> 16) & 0xff;
      frame[4] = (hi >>> 8) & 0xff;
      frame[5] = hi & 0xff;
      frame[6] = (lo >>> 24) & 0xff;
      frame[7] = (lo >>> 16) & 0xff;
      frame[8] = (lo >>> 8) & 0xff;
      frame[9] = lo & 0xff;
    }
    if (length > 0) frame.set(payload, headerLen);
    socket.write(frame);
  };

  const writeText = (data: string) => {
    if (socket.destroyed || !socket.writable) return;
    if (socket.writableLength > MAX_UNSENT_MESSAGES * options.maxPayload) {
      socket.destroy();
      return;
    }
    const len = data.length;
    if (len === 0) {
      socket.write(EMPTY_TEXT_FRAME);
      return;
    }
    if (len < 126) {
      const frame = new Uint8Array(2 + len);
      const { read, written } = textEncoder.encodeInto(data, frame.subarray(2));
      if (read === len) {
        frame[0] = 0x80 | OPCODE.text;
        frame[1] = written;
        socket.write(frame);
        return;
      }
    } else if (len < 65_536) {
      const frame = new Uint8Array(4 + len);
      const { read, written } = textEncoder.encodeInto(data, frame.subarray(4));
      if (read === len) {
        frame[0] = 0x80 | OPCODE.text;
        frame[1] = 126;
        frame[2] = written >>> 8;
        frame[3] = written & 0xff;
        socket.write(frame);
        return;
      }
    }
    write(OPCODE.text, utf8(data));
  };

  const finish = (code: number, reason: string) => {
    if (readyState === 3) return;
    readyState = 3;
    clearTimeout(closeTimer);
    closeEvent ??= { code, reason };
    socket.destroy();
    emit("close", closeEvent);
  };

  const sendClose = (code: number, reason: string) => {
    if (readyState !== 1) return;
    readyState = 2;
    closeEvent = { code, reason };
    const reasonBytes = utf8(reason).subarray(0, 123);
    const payload = new Uint8Array(2 + reasonBytes.byteLength);
    new DataView(payload.buffer).setUint16(0, code);
    payload.set(reasonBytes, 2);
    write(OPCODE.close, payload);
    closeTimer = setTimeout(() => finish(code, reason), CLOSE_TIMEOUT_MS);
    closeTimer.unref?.();
  };

  /** Closes for a protocol violation: nothing the peer sends after it is read. */
  const fail = (code: number, reason: string) => {
    sendClose(code, reason);
    socket.end();
    discard();
  };

  const onClose = (payload: Uint8Array) => {
    if (payload.byteLength === 1) return fail(PROTOCOL_CLOSE_CODES.protocolError, "bad_frame");
    let code: number = PROTOCOL_CLOSE_CODES.noStatus;
    let reason = "";
    if (payload.byteLength >= 2) {
      code = new DataView(payload.buffer, payload.byteOffset).getUint16(0);
      if (!validCloseCode(code)) return fail(PROTOCOL_CLOSE_CODES.protocolError, "bad_frame");
      try {
        reason = fromUtf8(payload.subarray(2));
      } catch {
        // An undecodable close reason is a payload error like any other (RFC 6455 §8.1).
        return fail(PROTOCOL_CLOSE_CODES.invalidPayload, "bad_frame");
      }
    }
    if (readyState === 1) {
      // Echo the peer's code (RFC 6455 §5.5.1); the TCP close follows.
      readyState = 2;
      closeEvent = { code, reason };
      write(OPCODE.close, payload.subarray(0, Math.min(2, payload.byteLength)));
      socket.end();
    }
    finish(code, reason);
  };

  const onMessage = (payload: Uint8Array) => {
    let text: string;
    try {
      text = fromUtf8(payload);
    } catch {
      // Text frames must be UTF-8 (RFC 6455 §8.1).
      return fail(PROTOCOL_CLOSE_CODES.invalidPayload, "bad_frame");
    }
    emit("message", { data: text });
  };

  /** Reads every complete frame received; returns when it needs more bytes. */
  const parse = () => {
    while (reading && readyState !== 3 && available >= 2) {
      const peekLen = Math.min(available, 14);
      const firstBuf = chunks[firstChunk]!;
      let hdr: Uint8Array;
      let hdrOff: number;
      if (firstBuf.byteLength - firstOffset >= peekLen) {
        hdr = firstBuf;
        hdrOff = firstOffset;
      } else {
        hdr = fillHeader(peekLen);
        hdrOff = 0;
      }
      const first = hdr[hdrOff]!;
      const second = hdr[hdrOff + 1]!;
      const fin = (first & 0x80) !== 0;
      const opcode = first & 0x0f;
      const control = opcode >= 8;
      let length = second & 0x7f;
      let offset = 2;
      // Clients must mask, set no reserved bit, and never fragment or oversize a control frame.
      if (
        (first & 0x70) !== 0 ||
        (second & 0x80) === 0 ||
        !KNOWN_OPCODES.has(opcode) ||
        (control && (!fin || length > 125))
      )
        return fail(PROTOCOL_CLOSE_CODES.protocolError, "bad_frame");
      if (length === 126) {
        if (available < 4) return;
        length = (hdr[hdrOff + 2]! << 8) | hdr[hdrOff + 3]!;
        offset = 4;
      } else if (length === 127) {
        if (available < 10) return;
        const hi =
          ((hdr[hdrOff + 2]! << 24) |
            (hdr[hdrOff + 3]! << 16) |
            (hdr[hdrOff + 4]! << 8) |
            hdr[hdrOff + 5]!) >>>
          0;
        const lo =
          ((hdr[hdrOff + 6]! << 24) |
            (hdr[hdrOff + 7]! << 16) |
            (hdr[hdrOff + 8]! << 8) |
            hdr[hdrOff + 9]!) >>>
          0;
        const big = hi * 0x100000000 + lo;
        length = hi >= 0x200000 || big > options.maxPayload ? Number.POSITIVE_INFINITY : big;
        offset = 10;
      }
      if (!control && (fragments ? fragmentBytes : 0) + length > options.maxPayload)
        return fail(options.tooBig.code, options.tooBig.reason);
      if (!control && opcode === OPCODE.continuation && (fragments?.length ?? 0) >= maxFragments)
        return fail(options.tooBig.code, options.tooBig.reason);
      if (available < offset + 4 + length) return;
      const m0 = hdr[hdrOff + offset]!;
      const m1 = hdr[hdrOff + offset + 1]!;
      const m2 = hdr[hdrOff + offset + 2]!;
      const m3 = hdr[hdrOff + offset + 3]!;
      skip(offset + 4);
      const payload = takeUnmasked(length, m0, m1, m2, m3);

      if (opcode === OPCODE.close) {
        onClose(payload);
        continue;
      }
      // After our close frame only the peer's close matters.
      if (readyState !== 1) continue;
      if (opcode === OPCODE.ping) {
        // A pong is owed only to a peer that reads; one that does not gets none queued.
        if (!socket.writableNeedDrain) write(OPCODE.pong, payload);
        continue;
      }
      if (opcode === OPCODE.pong) continue;
      if (opcode === OPCODE.binary) return fail(PROTOCOL_CLOSE_CODES.unsupportedData, "bad_frame");
      if (opcode === OPCODE.continuation) {
        if (!fragments) return fail(PROTOCOL_CLOSE_CODES.protocolError, "bad_frame");
        fragments.push(payload);
        fragmentBytes += payload.byteLength;
      } else {
        if (fragments) return fail(PROTOCOL_CLOSE_CODES.protocolError, "bad_frame");
        if (fin) {
          onMessage(payload);
          continue;
        }
        fragments = [payload];
        fragmentBytes = payload.byteLength;
      }
      if (!fin) continue;
      const message = new Uint8Array(fragmentBytes);
      let at = 0;
      for (const part of fragments) {
        message.set(part, at);
        at += part.byteLength;
      }
      fragments = null;
      fragmentBytes = 0;
      onMessage(message);
    }
  };

  socket.on("data", (chunk: Uint8Array) => {
    if (chunk.byteLength === 0) return;
    chunks.push(chunk);
    available += chunk.byteLength;
    parse();
  });
  socket.on("error", () => emit("error"));
  // `node:http` sockets allow half-open: a peer that ended can no longer send its close frame.
  socket.on("end", () => finish(PROTOCOL_CLOSE_CODES.abnormal, ""));
  socket.on("close", () => finish(PROTOCOL_CLOSE_CODES.abnormal, ""));

  const lines = [
    "HTTP/1.1 101 Switching Protocols",
    "Upgrade: websocket",
    "Connection: Upgrade",
    `Sec-WebSocket-Accept: ${await acceptKey(key)}`,
    ...Object.entries(options.headers ?? {}).map(([name, value]) => `${name}: ${value}`),
  ];
  if (!socket.destroyed) socket.write(`${lines.join("\r\n")}\r\n\r\n`);

  const addEventListener = (type: EventType, listener: (event: unknown) => void) => {
    listeners[type].add(listener);
    if (type === "message" && !reading) {
      reading = true;
      queueMicrotask(parse);
    }
  };
  return {
    get readyState() {
      return readyState;
    },
    send(data: string) {
      if (readyState === 1) writeText(data);
    },
    close(code = 1000, reason = "") {
      sendClose(code, reason);
    },
    addEventListener: addEventListener as WebSocketLike["addEventListener"],
  };
}

// A loopback reverse proxy that plays the part of a TLS-terminating third party such as Cloudflare:
// it ends the client's connection, opens its own to the machine, rewrites `Host`, adds
// `CF-Connecting-IP`, and records everything it can read. After a WebSocket handshake it parses
// frames both ways, so it records payloads unmasked and can flip a bit in, drop, replay or reorder a
// data message. Node only; the e2e runner reuses it.
import { createServer, request as httpRequest, type IncomingHttpHeaders } from "node:http";
import type { Socket } from "node:net";
import type { Duplex } from "node:stream";

export type Direction = "toMachine" | "toClient";

export type ProxyFault =
  /** Flips `bit` (default 1) of payload byte `byte` (default the middle one), or the byte it picks. */
  | {
      readonly kind: "flip";
      readonly direction: Direction;
      readonly byte?: number | ((payload: Buffer) => number);
      readonly bit?: number;
    }
  /** Swallows the message. */
  | { readonly kind: "drop"; readonly direction: Direction }
  /** Forwards the message twice. */
  | { readonly kind: "replay"; readonly direction: Direction }
  /** Holds the message and forwards it after the next one. */
  | { readonly kind: "reorder"; readonly direction: Direction };

export interface RecordedChunk {
  readonly direction: Direction;
  readonly bytes: Buffer;
}

export interface RecordedMessage {
  readonly direction: Direction;
  readonly opcode: number;
  readonly payload: Buffer;
}

export interface RecordedClose {
  readonly direction: Direction;
  readonly code: number;
  readonly reason: string;
}

export interface RecordingProxyOptions {
  /** The machine listener, e.g. `http://127.0.0.1:4100`. */
  readonly target: string;
  /** `Host` on the machine leg. Default the target's host. */
  readonly host?: string;
  /** Sent as `CF-Connecting-IP`. Default `203.0.113.10`. */
  readonly clientIp?: string;
}

export interface RecordingProxy {
  /** `http://127.0.0.1:<port>`; the WebSocket URL is the same origin with `ws:`. */
  readonly url: string;
  /**
   * Everything the proxy read, in order: each HTTP message as a head and a whole body, and each
   * WebSocket frame as its header and unmasked payload.
   */
  readonly chunks: readonly RecordedChunk[];
  /** WebSocket data and control messages after the handshake, unmasked. */
  readonly messages: readonly RecordedMessage[];
  /** WebSocket close frames: `toClient` is the machine closing, `toMachine` the client. */
  readonly closes: readonly RecordedClose[];
  /** The recording as one buffer, optionally one direction only. */
  bytes(direction?: Direction): Buffer;
  /** Arms a fault for the next data message in its direction, on any socket. It fires once. */
  fault(fault: ProxyFault): void;
  close(): Promise<void>;
}

/** A secret and the forms it could hide in: hex, URL encoding, base64 at any alignment. */
export function secretForms(secret: string): string[] {
  const bytes = Buffer.from(secret);
  const found = [
    secret,
    encodeURIComponent(secret),
    bytes.toString("hex"),
    bytes.toString("hex").toUpperCase(),
  ];
  for (let shift = 0; shift < 3; shift += 1) {
    const base64 = Buffer.concat([Buffer.alloc(shift), bytes]).toString("base64");
    // Skip the characters that mix in the prefix and the ones the padding can change.
    const core = base64.slice(Math.ceil((shift * 8) / 6), -4);
    found.push(core, core.replaceAll("+", "-").replaceAll("/", "_"));
  }
  return found;
}

// Hop-by-hop headers end at the proxy; the machine leg sets its own.
const HOP_BY_HOP = new Set([
  "connection",
  "keep-alive",
  "proxy-connection",
  "transfer-encoding",
  "upgrade",
  "te",
  "trailer",
]);

function headLines(
  first: string,
  headers: Readonly<Record<string, string | string[] | number | undefined>>,
) {
  const lines = [first];
  for (const [name, value] of Object.entries(headers)) {
    if (value === undefined) continue;
    for (const item of Array.isArray(value) ? value : [value]) lines.push(`${name}: ${item}`);
  }
  return Buffer.from(`${lines.join("\r\n")}\r\n\r\n`);
}

interface Frame {
  readonly raw: Buffer;
  readonly opcode: number;
  /** Offset of the payload in `raw`. */
  readonly payloadAt: number;
  readonly payload: Buffer;
}

function readFrame(buffer: Buffer): Frame | null {
  if (buffer.length < 2) return null;
  const masked = (buffer[1]! & 0x80) !== 0;
  let length = buffer[1]! & 0x7f;
  let offset = 2;
  if (length === 126) {
    if (buffer.length < 4) return null;
    length = buffer.readUInt16BE(2);
    offset = 4;
  } else if (length === 127) {
    if (buffer.length < 10) return null;
    length = Number(buffer.readBigUInt64BE(2));
    offset = 10;
  }
  const mask = masked ? buffer.subarray(offset, offset + 4) : null;
  const payloadAt = offset + (masked ? 4 : 0);
  if (buffer.length < payloadAt + length) return null;
  const raw = Buffer.from(buffer.subarray(0, payloadAt + length));
  const payload = Buffer.from(raw.subarray(payloadAt));
  if (mask) for (let i = 0; i < payload.length; i += 1) payload[i] = payload[i]! ^ mask[i % 4]!;
  return { raw, opcode: buffer[0]! & 0x0f, payloadAt, payload };
}

export async function startRecordingProxy(options: RecordingProxyOptions): Promise<RecordingProxy> {
  const target = new URL(options.target);
  const host = options.host ?? target.host;
  const clientIp = options.clientIp ?? "203.0.113.10";
  const chunks: RecordedChunk[] = [];
  const messages: RecordedMessage[] = [];
  const closes: RecordedClose[] = [];
  const faults = new Map<Direction, ProxyFault>();
  const sockets = new Set<Duplex>();

  const record = (direction: Direction, ...parts: Buffer[]) =>
    chunks.push({ direction, bytes: Buffer.concat(parts) });

  const machineHeaders = (headers: IncomingHttpHeaders, keep: readonly string[] = []) => {
    const out: Record<string, string | string[]> = {};
    for (const [name, value] of Object.entries(headers))
      if (value !== undefined && (!HOP_BY_HOP.has(name) || keep.includes(name))) out[name] = value;
    out.host = host;
    out["cf-connecting-ip"] = clientIp;
    return out;
  };

  const track = (socket: Duplex) => {
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
    socket.on("error", () => socket.destroy());
  };

  /** Forwards frames from `from` to `to`, recording each and applying an armed fault. */
  const relay = (from: Duplex, to: Duplex, direction: Direction, initial: Buffer) => {
    let buffer = initial;
    let held: Buffer | null = null;
    const forward = (frame: Frame) => {
      record(direction, frame.raw.subarray(0, frame.payloadAt), frame.payload);
      messages.push({ direction, opcode: frame.opcode, payload: frame.payload });
      if (frame.opcode === 8 && frame.payload.length >= 2)
        closes.push({
          direction,
          code: frame.payload.readUInt16BE(0),
          reason: frame.payload.subarray(2).toString("utf8"),
        });
      const fault = frame.opcode <= 2 ? faults.get(direction) : undefined;
      if (!fault) {
        to.write(frame.raw);
        if (held && frame.opcode <= 2) {
          to.write(held);
          held = null;
        }
        return;
      }
      faults.delete(direction);
      switch (fault.kind) {
        case "flip": {
          const raw = Buffer.from(frame.raw);
          const byte =
            typeof fault.byte === "function"
              ? fault.byte(frame.payload)
              : (fault.byte ?? Math.floor(frame.payload.length / 2));
          raw[frame.payloadAt + byte] = raw[frame.payloadAt + byte]! ^ (1 << (fault.bit ?? 1));
          to.write(raw);
          break;
        }
        case "drop":
          break;
        case "replay":
          to.write(frame.raw);
          to.write(frame.raw);
          break;
        case "reorder":
          held = frame.raw;
          break;
      }
    };
    const drain = () => {
      for (let frame = readFrame(buffer); frame; frame = readFrame(buffer)) {
        buffer = buffer.subarray(frame.raw.length);
        forward(frame);
      }
    };
    from.on("data", (chunk: Buffer) => {
      buffer = Buffer.concat([buffer, chunk]);
      drain();
    });
    from.on("close", () => to.destroy());
    drain();
  };

  const server = createServer((request, response) => {
    const body: Buffer[] = [];
    request.on("data", (chunk: Buffer) => body.push(chunk));
    request.on("end", () => {
      const payload = Buffer.concat(body);
      const headers = machineHeaders(request.headers);
      headers["content-length"] = String(payload.length);
      record("toMachine", headLines(`${request.method} ${request.url} HTTP/1.1`, headers), payload);
      const upstream = httpRequest(
        {
          host: target.hostname,
          port: target.port,
          method: request.method,
          path: request.url,
          headers,
          agent: false,
        },
        (answer) => {
          const parts: Buffer[] = [];
          answer.on("data", (chunk: Buffer) => parts.push(chunk));
          answer.on("end", () => {
            const answerBody = Buffer.concat(parts);
            const answerHeaders = machineHeaders(answer.headers);
            delete answerHeaders.host;
            delete answerHeaders["cf-connecting-ip"];
            answerHeaders["content-length"] = String(answerBody.length);
            record(
              "toClient",
              headLines(`HTTP/1.1 ${answer.statusCode} ${answer.statusMessage}`, answerHeaders),
              answerBody,
            );
            response.writeHead(answer.statusCode ?? 502, answerHeaders);
            response.end(answerBody);
          });
        },
      );
      upstream.on("error", () => response.destroy());
      upstream.end(payload);
    });
  });

  server.on("upgrade", (request, client: Socket, head: Buffer) => {
    track(client);
    const headers = machineHeaders(request.headers, ["connection", "upgrade"]);
    record("toMachine", headLines(`${request.method} ${request.url} HTTP/1.1`, headers));
    const upstream = httpRequest({
      host: target.hostname,
      port: target.port,
      method: request.method,
      path: request.url,
      headers,
      agent: false,
    });
    upstream.on("upgrade", (answer, machine: Socket, machineHead: Buffer) => {
      track(machine);
      const accepted = headLines(`HTTP/1.1 101 ${answer.statusMessage}`, answer.headers);
      record("toClient", accepted);
      client.write(accepted);
      relay(client, machine, "toMachine", head);
      relay(machine, client, "toClient", machineHead);
    });
    // A refused upgrade comes back as a plain response; pass it on and end the socket.
    upstream.on("response", (answer) => {
      const parts: Buffer[] = [];
      answer.on("data", (chunk: Buffer) => parts.push(chunk));
      answer.on("end", () => {
        const answerBody = Buffer.concat(parts);
        const answerHeaders = {
          ...answer.headers,
          "content-length": String(answerBody.length),
          connection: "close",
        };
        delete answerHeaders["transfer-encoding"];
        const refused = headLines(
          `HTTP/1.1 ${answer.statusCode} ${answer.statusMessage}`,
          answerHeaders,
        );
        record("toClient", refused, answerBody);
        client.end(Buffer.concat([refused, answerBody]));
      });
    });
    upstream.on("error", () => client.destroy());
    upstream.end();
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address() as { port: number };

  return {
    url: `http://127.0.0.1:${port}`,
    chunks,
    messages,
    closes,
    bytes: (direction) =>
      Buffer.concat(
        chunks
          .filter((chunk) => !direction || chunk.direction === direction)
          .map((chunk) => chunk.bytes),
      ),
    fault: (fault) => void faults.set(fault.direction, fault),
    async close() {
      for (const socket of sockets) socket.destroy();
      server.closeAllConnections();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}

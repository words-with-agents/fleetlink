// RFC 6455 edge cases against the endpoint's own server, over raw TCP.
import { createHash } from "node:crypto";
import { Duplex } from "node:stream";
import { afterEach, describe, expect, it } from "vite-plus/test";
import {
  createEventLog,
  createMachineEndpoint,
  type MachineEndpoint,
} from "../src/stream/index.ts";
import { acceptWebSocket } from "../src/stream/websocket.ts";
import {
  CLIENT_TRACE,
  CLIENT_TRACE_ID,
  fakePairing,
  RawClient,
  upgradeLines,
  type FakePairing,
} from "./stream-helpers.ts";

const endpoints: MachineEndpoint[] = [];
afterEach(async () => {
  for (const client of RawClient.opened) client.socket.destroy();
  RawClient.opened.clear();
  for (const endpoint of endpoints.splice(0)) await endpoint.close();
});

async function start(): Promise<{ port: number; pairing: FakePairing }> {
  const pairing = fakePairing();
  pairing.addSession("s1", ["read"]);
  const endpoint = createMachineEndpoint({
    pairing,
    log: createEventLog(),
    snapshot: () => ({ data: null }),
    handlers: {},
    scopesFor: () => [],
    allowedOrigins: ["https://playground.example"],
  });
  endpoints.push(endpoint);
  const listener = await endpoint.listen();
  return { port: listener.origin.port, pairing };
}

/** A raw client past the handshake and the `hello`. */
async function admitted(): Promise<RawClient> {
  const { port, pairing } = await start();
  const client = await RawClient.open(port);
  const { head } = await client.handshake(
    upgradeLines(port, `/fleetlink/ws?ticket=${pairing.ticketFor("s1")}`),
  );
  expect(head).toMatch(/^HTTP\/1\.1 101/);
  const hello = await client.readFrame();
  expect(JSON.parse(hello.payload.toString())).toMatchObject({ t: "hello" });
  return client;
}

const text = (value: unknown) => Buffer.from(JSON.stringify(value));

describe("websocket server", () => {
  it("answers the handshake with the RFC 6455 accept key and a trace id", async () => {
    const { port, pairing } = await start();
    const client = await RawClient.open(port);
    const { head } = await client.handshake(
      upgradeLines(port, `/fleetlink/ws?ticket=${pairing.ticketFor("s1")}`),
    );
    const expected = createHash("sha1")
      .update("dGhlIHNhbXBsZSBub25jZQ==258EAFA5-E914-47DA-95CA-C5AB0DC85B11")
      .digest("base64");
    expect(expected).toBe("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
    expect(head).toContain(`Sec-WebSocket-Accept: ${expected}`);
    expect(head).toMatch(/x-fleetlink-trace-id: [0-9a-f]{32}/);
  });

  it("takes the connect span's parent from a traceparent query, and from the header when both", async () => {
    const { port, pairing } = await start();
    const query = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01";
    const header = `traceparent: ${CLIENT_TRACE}`;
    const path = () => `/fleetlink/ws?ticket=${pairing.ticketFor("s1")}&traceparent=${query}`;
    const fromQuery = await (await RawClient.open(port)).handshake(upgradeLines(port, path()));
    expect(fromQuery.head).toContain("x-fleetlink-trace-id: 0af7651916cd43dd8448eb211c80319c");
    const both = await (await RawClient.open(port)).handshake(upgradeLines(port, path(), [header]));
    expect(both.head).toContain(`x-fleetlink-trace-id: ${CLIENT_TRACE_ID}`);
  });

  it("refuses a bad handshake, another version and a disallowed origin over plain HTTP", async () => {
    const { port } = await start();
    const noKey = await RawClient.open(port);
    const refused = await noKey.handshake(
      upgradeLines(port, "/fleetlink/ws").filter((line) => !line.startsWith("Sec-WebSocket-Key")),
    );
    expect(refused.head).toMatch(/^HTTP\/1\.1 400/);
    expect(JSON.parse(refused.body)).toMatchObject({ error: { code: "invalid_request" } });

    const oldVersion = await RawClient.open(port);
    const version = await oldVersion.handshake(
      upgradeLines(port, "/fleetlink/ws").map((line) =>
        line.startsWith("Sec-WebSocket-Version") ? "Sec-WebSocket-Version: 8" : line,
      ),
    );
    expect(version.head).toMatch(/^HTTP\/1\.1 426/);
    expect(version.head).toContain("sec-websocket-version: 13");

    const evil = await RawClient.open(port);
    const origin = await evil.handshake(
      upgradeLines(port, "/fleetlink/ws", ["Origin: https://evil.example"]),
    );
    expect(origin.head).toMatch(/^HTTP\/1\.1 403/);
    expect(JSON.parse(origin.body)).toMatchObject({
      error: { code: "origin_not_allowed", traceId: expect.stringMatching(/^[0-9a-f]{32}$/) },
    });

    const allowed = await RawClient.open(port);
    const allowedHead = await allowed.handshake(
      upgradeLines(port, "/fleetlink/ws", ["Origin: https://playground.example"]),
    );
    expect(allowedHead.head).toMatch(/^HTTP\/1\.1 101/);
  });

  it("drops an upgrade for a path it does not own", async () => {
    const { port } = await start();
    const client = await RawClient.open(port);
    client.socket.write(`${upgradeLines(port, "/elsewhere").join("\r\n")}\r\n\r\n`);
    await client.waitEnd();
    expect(client.ended).toBe(true);
  });

  it("closes with a protocol error on an unmasked client frame", async () => {
    const client = await admitted();
    client.writeFrame(1, text({ t: "ping", ts: 1 }), { mask: false });
    expect(await client.readClose()).toEqual({ code: 1002, reason: "bad_frame" });
  });

  it("closes on a frame larger than the limit before reading its payload", async () => {
    const client = await admitted();
    const header = Buffer.alloc(14);
    header[0] = 0x81;
    header[1] = 0x80 | 127;
    header.writeBigUInt64BE(BigInt(2 * 1024 * 1024), 2);
    client.socket.write(header);
    expect(await client.readClose()).toEqual({ code: 4400, reason: "bad_frame" });
  });

  it("closes when fragments add up past the limit", async () => {
    const client = await admitted();
    const half = Buffer.alloc(600 * 1024, 0x20);
    client.writeFrame(1, half, { fin: false });
    client.writeFrame(0, half, { fin: true });
    expect(await client.readClose()).toEqual({ code: 4400, reason: "bad_frame" });
  });

  it("reassembles a fragmented message with a ping between the fragments", async () => {
    const client = await admitted();
    const message = text({ t: "ping", ts: 42 });
    client.writeFrame(1, message.subarray(0, 5), { fin: false });
    client.writeFrame(9, Buffer.from("hb"));
    client.writeFrame(0, message.subarray(5, 9), { fin: false });
    client.writeFrame(0, message.subarray(9), { fin: true });
    const pong = await client.readFrame();
    expect(pong).toMatchObject({ opcode: 10 });
    expect(pong.payload.toString()).toBe("hb");
    const reply = await client.readFrame();
    expect(reply.opcode).toBe(1);
    expect(JSON.parse(reply.payload.toString())).toEqual({ t: "pong", ts: 42 });
  });

  it("refuses a continuation with no message, binary frames and invalid UTF-8", async () => {
    const stray = await admitted();
    stray.writeFrame(0, Buffer.from("x"));
    expect((await stray.readClose()).code).toBe(1002);

    const binary = await admitted();
    binary.writeFrame(2, Buffer.from([1, 2, 3]));
    expect((await binary.readClose()).code).toBe(1003);

    const utf8 = await admitted();
    utf8.writeFrame(1, Buffer.from([0xff, 0xfe]));
    expect((await utf8.readClose()).code).toBe(1007);
  });

  it("closes a message split into more than 1024 fragments as too big", async () => {
    const client = await admitted();
    client.writeFrame(1, Buffer.from("{"), { fin: false });
    for (let i = 0; i < 1024; i++) client.writeFrame(0, Buffer.alloc(0), { fin: false });
    expect(await client.readClose()).toEqual({ code: 4400, reason: "bad_frame" });
  });

  it("refuses a close frame with a code a peer may not send", async () => {
    for (const code of [999, 1005, 1006, 1015, 2000, 5000]) {
      const client = await admitted();
      const payload = Buffer.alloc(2);
      payload.writeUInt16BE(code);
      client.writeFrame(8, payload);
      expect(await client.readClose()).toEqual({ code: 1002, reason: "bad_frame" });
    }
  });

  it("drops a peer that leaves more than four messages unread", async () => {
    const peer = new Duplex({ read() {}, write() {} });
    const socket = await acceptWebSocket(peer, "dGhlIHNhbXBsZSBub25jZQ==", new Uint8Array(0), {
      maxPayload: 1024,
      tooBig: { code: 1009, reason: "too_big" },
    });
    for (let i = 0; i < 8 && !peer.destroyed; i++) socket.send("x".repeat(1000));
    expect(peer.destroyed).toBe(true);
  });

  it("echoes the client's close frame and ends the connection", async () => {
    const client = await admitted();
    const payload = Buffer.alloc(2);
    payload.writeUInt16BE(1000);
    client.writeFrame(8, payload);
    expect(await client.readClose()).toEqual({ code: 1000, reason: "" });
    await client.waitEnd();
    expect(client.ended).toBe(true);
  });

  it("writes each text frame in one socket write with minimal RFC 6455 length headers", async () => {
    const writes: Uint8Array[] = [];
    const peer = new Duplex({
      read() {},
      write(chunk: Uint8Array, _enc, cb) {
        writes.push(Uint8Array.from(chunk));
        cb();
      },
    });
    const socket = await acceptWebSocket(peer, "dGhlIHNhbXBsZSBub25jZQ==", new Uint8Array(0), {
      maxPayload: 256 * 1024,
      tooBig: { code: 1009, reason: "too_big" },
    });
    writes.length = 0;

    const samples = [
      { text: "", headerLen: 2 },
      { text: "hello", headerLen: 2 },
      { text: "a".repeat(125), headerLen: 2 },
      // 100 multi-byte chars (< 126 code units, 200 UTF-8 bytes) must use 4-byte extended length.
      { text: "é".repeat(100), headerLen: 4 },
      { text: "b".repeat(256), headerLen: 4 },
      // 40_000 multi-byte chars (< 65_536 code units, 80_000 UTF-8 bytes) must use 10-byte length.
      { text: "é".repeat(40_000), headerLen: 10 },
      { text: "c".repeat(70_000), headerLen: 10 },
    ];
    for (const sample of samples) {
      writes.length = 0;
      socket.send(sample.text);
      expect(writes).toHaveLength(1);
      const frame = writes[0]!;
      const expectedPayload = new TextEncoder().encode(sample.text);
      expect(frame[0]).toBe(0x81);
      expect(frame.byteLength).toBe(sample.headerLen + expectedPayload.byteLength);
      expect(new TextDecoder().decode(frame.subarray(sample.headerLen))).toBe(sample.text);
    }
  });

  it("unmasks frames split across uneven chunks and ignores empty chunks", async () => {
    const peer = new Duplex({
      read() {},
      write(_c, _e, cb) {
        cb();
      },
    });
    const socket = await acceptWebSocket(peer, "dGhlIHNhbXBsZSBub25jZQ==", new Uint8Array(0), {
      maxPayload: 256 * 1024,
      tooBig: { code: 1009, reason: "too_big" },
    });
    const messages: string[] = [];
    socket.addEventListener("message", (event) => messages.push(String(event.data)));
    await Promise.resolve();

    const mask = [0x37, 0xfa, 0x21, 0x3d] as const;
    const textPayload = `${"alpha-β-".repeat(25)}end`;
    const raw = new TextEncoder().encode(textPayload);
    const frame = new Uint8Array(4 + 4 + raw.byteLength);
    frame[0] = 0x81;
    frame[1] = 0x80 | 126;
    frame[2] = raw.byteLength >>> 8;
    frame[3] = raw.byteLength & 0xff;
    frame.set(mask, 4);
    for (let i = 0; i < raw.byteLength; i++) frame[8 + i] = raw[i]! ^ mask[i & 3]!;

    // Deliver header split at 1, 2, 3 bytes, empty chunks, and uneven payload slices.
    const cuts = [0, 1, 3, 6, 9, 14, 21, 60, frame.byteLength];
    for (let i = 0; i < cuts.length - 1; i++) {
      peer.emit("data", new Uint8Array(0));
      peer.emit("data", frame.subarray(cuts[i]!, cuts[i + 1]!));
    }
    expect(messages).toEqual([textPayload]);
  });
});

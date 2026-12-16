// A device paired and connected through a third party that terminates TLS (Cloudflare's place),
// played by the recording proxy. Whatever the proxy reads, the app's data and the credentials stay
// out of it, and any change it makes to a sealed frame ends the connection with a stable code.
import { randomBytes } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it } from "vite-plus/test";
import { connect, type Connection, type StreamMessage } from "../src/client/index.ts";
import { createKeyPair } from "../src/identity/index.ts";
import {
  buildPairingLink,
  createPairingAuthority,
  memoryPairingStore,
  redeemPairing,
} from "../src/pairing/index.ts";
import { loopbackRoute } from "../src/routes/index.ts";
import type { Route, RouteEndpoint } from "../src/shared/route.ts";
import type { Credential } from "../src/shared/wire.ts";
import type { KeyPair } from "../src/shared/keys.ts";
import {
  createEventLog,
  createMachineEndpoint,
  type EventLog,
  type MachineEndpoint,
} from "../src/stream/index.ts";
import {
  startRecordingProxy,
  type Direction,
  type ProxyFault,
  type RecordingProxy,
} from "./helpers/recording-proxy.ts";

const marker = (place: string) => `fleetlink-${place}-${randomBytes(12).toString("hex")}`;
const REQUEST_MARKER = marker("request");
const RESPONSE_MARKER = marker("response");
const EVENT_MARKER = marker("event");

/** The secret itself and the forms it could hide in: hex, URL encoding, base64 at any alignment. */
function forms(secret: string): string[] {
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

function expectAbsent(recording: Buffer, secret: string) {
  const text = recording.toString("latin1");
  for (const form of forms(secret)) expect(text.includes(form), `found ${form}`).toBe(false);
}

async function until(check: () => boolean, what: string) {
  const deadline = Date.now() + 5000;
  while (!check()) {
    if (Date.now() > deadline) throw new Error(`timed out waiting for ${what}`);
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
}

let endpoint: MachineEndpoint;
let log: EventLog;
let proxy: RecordingProxy;
let route: Route;
let key: KeyPair;
let credential: Credential;
let grantSecret: string;
const connections: Connection[] = [];

beforeAll(async () => {
  const authority = await createPairingAuthority({
    machineKey: await createKeyPair({ extractable: true }),
    store: memoryPairingStore(),
  });
  log = createEventLog();
  endpoint = createMachineEndpoint({
    pairing: authority,
    log,
    snapshot: (topic) => (topic === "board" ? { data: { cards: 0 } } : undefined),
    handlers: {
      echo: (params) => ({
        reply: RESPONSE_MARKER,
        heard: (params as { note?: unknown }).note === REQUEST_MARKER,
      }),
    },
    scopesFor: () => [],
  });
  const listener = await endpoint.listen({ exposure: "public" });
  proxy = await startRecordingProxy({ target: listener.url });

  const published: RouteEndpoint = {
    route: "tunnel",
    httpUrl: proxy.url,
    wsUrl: `${proxy.url.replace("http", "ws")}/fleetlink/ws`,
    needsEnvelope: true,
  };
  // The device signs its proof for the URL it sees, the proxy's.
  endpoint.setEndpoints([published]);
  route = { ...loopbackRoute(), id: "tunnel", needsEnvelope: true };
  const grant = await authority.createGrant({ scopes: ["read"], label: "phone" });
  grantSecret = grant.secret;
  key = await createKeyPair();
  credential = await redeemPairing({
    target: buildPairingLink({
      base: "https://app.example/pair",
      payload: {
        v: 1,
        endpoints: [published],
        machineThumbprint: authority.machineThumbprint,
        secret: grant.secret,
      },
    }),
    key,
    routes: [route],
  });
});

afterAll(async () => {
  for (const connection of connections) connection.close();
  await endpoint.close();
  await proxy.close();
});

function open(): Connection {
  const connection = connect({
    credential,
    key,
    routes: [route],
    wakeups: () => () => {},
    // One attempt per test: a reconnect would muddy which socket a fault hit.
    backoff: { initialMs: 60_000, maxMs: 60_000, jitter: 0 },
  });
  connections.push(connection);
  return connection;
}

describe("through a TLS-terminating third party", () => {
  it("pairs, subscribes and requests end to end", async () => {
    const connection = open();
    const received: StreamMessage[] = [];
    connection.subscribe("board", (message) => received.push(message));
    expect(await connection.request("echo", { note: REQUEST_MARKER })).toEqual({
      reply: RESPONSE_MARKER,
      heard: true,
    });
    await until(() => received.length === 1, "the snapshot");
    log.append("board", { note: EVENT_MARKER });
    await until(() => received.length === 2, "the event");
    expect(received).toMatchObject([
      { kind: "snapshot", topic: "board", data: { cards: 0 } },
      { kind: "event", topic: "board", data: { note: EVENT_MARKER } },
    ]);
    connection.close();
  });

  it("shows the proxy no app data and no usable credential", async () => {
    const recording = proxy.bytes();
    // The recording is real: the proxy read the handshake and the session id in the clear.
    expect(recording.toString("latin1")).toContain('"t":"env-open"');
    expect(recording.toString("latin1")).toContain(credential.sessionId);

    for (const secret of [
      REQUEST_MARKER,
      RESPONSE_MARKER,
      EVENT_MARKER,
      grantSecret,
      credential.accessToken,
    ])
      expectAbsent(recording, secret);

    // No ticket is ever issued on a public route, so none can leak.
    const requests = proxy.chunks
      .filter(
        (chunk) =>
          chunk.direction === "toMachine" && /^[A-Z]+ /u.test(chunk.bytes.toString("latin1")),
      )
      .map((chunk) => chunk.bytes.toString("latin1").split("\r\n")[0])
      // A trace id is not a credential.
      .map((line) => line?.replace(/\?traceparent=00-[0-9a-f]{32}-[0-9a-f]{16}-01/u, ""));
    expect(new Set(requests)).toEqual(
      new Set([
        "GET /.well-known/fleetlink HTTP/1.1",
        "POST /fleetlink/redeem HTTP/1.1",
        "GET /fleetlink/ws HTTP/1.1",
      ]),
    );
    expect(recording.toString("latin1")).not.toMatch(/ticket/iu);

    // On the socket: one clear handshake each way, then only sealed frames.
    const types = (direction: Direction) =>
      proxy.messages
        .filter((message) => message.direction === direction && message.opcode === 1)
        .map((message) => (JSON.parse(message.payload.toString("utf8")) as { t: string }).t);
    expect(types("toMachine")[0]).toBe("env-open");
    expect(types("toClient")[0]).toBe("env-accept");
    expect(new Set([...types("toMachine").slice(1), ...types("toClient").slice(1)])).toEqual(
      new Set(["sealed"]),
    );
  });

  const faults: Array<[ProxyFault["kind"], Direction, string]> = [
    ["flip", "toMachine", "envelope_decrypt_failed"],
    ["drop", "toMachine", "envelope_replay"],
    ["replay", "toMachine", "envelope_replay"],
    ["reorder", "toMachine", "envelope_replay"],
    ["flip", "toClient", "envelope_decrypt_failed"],
    ["drop", "toClient", "envelope_replay"],
    ["replay", "toClient", "envelope_replay"],
    ["reorder", "toClient", "envelope_replay"],
  ];

  it.each(faults)(
    "a %s of a sealed frame %s ends the connection with %s",
    async (kind, direction, code) => {
      const connection = open();
      await connection.request("echo", { note: "warm up" });
      const closesBefore = proxy.closes.length;
      proxy.fault({ kind, direction });
      // Two messages each way: a drop or reorder only shows when the next frame arrives.
      const calls = [
        connection.request("echo", { note: 1 }).catch(() => {}),
        connection.request("echo", { note: 2 }).catch(() => {}),
      ];
      await until(() => connection.state !== "open", "the connection to end");
      await Promise.all(calls);
      // The side that caught the fault closed with 4400 and the code; the proxy saw that close frame.
      const closer = direction === "toMachine" ? "toClient" : "toMachine";
      expect(proxy.closes.slice(closesBefore)).toContainEqual({
        direction: closer,
        code: 4400,
        reason: code,
      });
      expect(connection.status.error?.code).toBe(code);
      connection.close();
    },
  );
});

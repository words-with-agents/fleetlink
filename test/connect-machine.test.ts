// The device connection against the real pairing authority and machine endpoint on loopback: trace
// links across the socket, endpoints the machine announces after pairing, and epoch-checked cursors.
import { afterEach, describe, expect, it } from "vite-plus/test";
import type { RouteEndpoint } from "../src/shared/route.ts";
import type { Credential } from "../src/shared/wire.ts";
import { createKeyPair } from "../src/identity/index.ts";
import {
  buildPairingLink,
  createPairingAuthority,
  redeemPairing,
  type PairingAuthority,
} from "../src/pairing/index.ts";
import { loopbackRoute } from "../src/routes/index.ts";
import {
  connect,
  createEventLog,
  createMachineEndpoint,
  type Connection,
  type ConnectOptions,
  type EventLog,
  type Handlers,
  type MachineEndpoint,
  type MachineListener,
  type StreamMessage,
} from "../src/stream/index.ts";
import { newTrace } from "../src/trace/index.ts";
import { memoryRecorder } from "./stream-helpers.ts";

async function until(check: () => boolean, what: string): Promise<void> {
  const deadline = Date.now() + 5_000;
  while (!check()) {
    if (Date.now() > deadline) throw new Error(`timed out waiting for ${what}`);
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
}

const cleanups: Array<() => unknown> = [];
afterEach(async () => {
  for (const cleanup of cleanups.splice(0).reverse()) await cleanup();
});

const route = loopbackRoute();

async function machine(
  authority: PairingAuthority,
  handlers: (log: EventLog) => Handlers = () => ({}),
) {
  const log = createEventLog();
  const recorder = memoryRecorder();
  const endpoint: MachineEndpoint = createMachineEndpoint({
    pairing: authority,
    log,
    snapshot: (topic) => ({ data: { topic } }),
    handlers: handlers(log),
    scopesFor: () => [],
    trace: recorder,
  });
  cleanups.push(() => endpoint.close());
  const publish = async () => {
    const listener: MachineListener = await endpoint.listen();
    const published = await route.publish!(listener.origin);
    return { listener, endpoint: published.endpoint };
  };
  return { log, recorder, endpoint, publish };
}

async function pair(authority: PairingAuthority, endpoints: readonly RouteEndpoint[]) {
  const grant = await authority.createGrant({ scopes: ["read"] });
  const link = buildPairingLink({
    base: "https://app.example/pair",
    payload: {
      v: 1,
      endpoints,
      machineThumbprint: authority.machineThumbprint,
      secret: grant.secret,
    },
  });
  const key = await createKeyPair();
  const credential = await redeemPairing({ target: link, key, routes: [route] });
  return { key, credential };
}

function open(
  device: { key: ConnectOptions["key"]; credential: Credential },
  extra: Partial<ConnectOptions> = {},
): Connection {
  const connection = connect({
    ...device,
    routes: [route],
    backoff: { initialMs: 10, maxMs: 40 },
    wakeups: () => () => {},
    ...extra,
  });
  cleanups.push(() => connection.close());
  return connection;
}

const authority = () =>
  createKeyPair({ extractable: true }).then((machineKey) => createPairingAuthority({ machineKey }));

describe("traces across the socket", () => {
  it("delivers the trace of the request whose handler appended an event", async () => {
    const pairing = await authority();
    const box = await machine(pairing, (log) => ({
      send: (params, context) => {
        log.append("chat", params, { trace: context.trace });
        return { sent: true };
      },
    }));
    const { endpoint } = await box.publish();
    const connection = open(await pair(pairing, [endpoint]));
    const messages: StreamMessage[] = [];
    connection.subscribe("chat", (message) => messages.push(message));
    await until(() => messages.some((m) => m.kind === "snapshot"), "snapshot");

    const parent = newTrace();
    await connection.request("send", { text: "hi" }, { trace: parent });
    await until(() => messages.some((m) => m.kind === "event"), "event");
    const event = messages.find((m) => m.kind === "event");
    expect(event).toMatchObject({ kind: "event", data: { text: "hi" } });
    expect(event?.kind === "event" && event.trace?.traceId).toBe(parent.traceId);
  });

  it("parents the machine's connect span on the device's connect span", async () => {
    const pairing = await authority();
    const box = await machine(pairing);
    const { endpoint } = await box.publish();
    const device = memoryRecorder();
    const connection = open(await pair(pairing, [endpoint]), { trace: device });
    await until(() => connection.state === "open", "open");
    const clientConnect = device.spans.find((span) => span.name === "client.connect");
    connection.close();
    await until(() => box.recorder.spans.some((s) => s.name === "machine.connect"), "connect span");
    const machineConnect = box.recorder.spans.find((span) => span.name === "machine.connect");
    expect(machineConnect?.traceId).toBe(clientConnect?.traceId);
    expect(machineConnect?.parentId).toBe(clientConnect?.spanId);
  });
});

describe("endpoints the machine announces", () => {
  it("reconnects through an endpoint announced after pairing when the paired one dies", async () => {
    const pairing = await authority();
    const box = await machine(pairing);
    const a = await box.publish();
    const b = await box.publish();
    const connection = open(await pair(pairing, [a.endpoint]));
    const announced: Array<readonly RouteEndpoint[]> = [];
    connection.onEndpoints((list) => announced.push(list));
    await until(() => connection.state === "open", "open through A");
    expect(connection.route?.httpUrl).toBe(a.endpoint.httpUrl);

    box.endpoint.setEndpoints([b.endpoint]);
    await until(() => announced.length > 0, "announced endpoints");
    expect(connection.endpoints).toEqual([b.endpoint, a.endpoint]);
    expect(announced.at(-1)).toEqual([b.endpoint, a.endpoint]);

    await a.listener.close();
    await until(
      () => connection.state === "open" && connection.route?.httpUrl === b.endpoint.httpUrl,
      "open through B",
    );
  });

  it("sends the current endpoints in hello", async () => {
    const pairing = await authority();
    const box = await machine(pairing);
    const a = await box.publish();
    const b = await box.publish();
    box.endpoint.setEndpoints([a.endpoint, b.endpoint]);
    const connection = open(await pair(pairing, [a.endpoint]));
    await until(() => connection.state === "open", "open");
    expect(connection.endpoints).toEqual([a.endpoint, b.endpoint]);
  });
});

describe("cursors across a machine restart", () => {
  it("turns a cursor from another epoch into a gap and a fresh snapshot", async () => {
    const pairing = await authority();
    const first = await machine(pairing);
    const one = await first.publish();
    const device = await pair(pairing, [one.endpoint]);
    for (const n of [1, 2, 3]) first.log.append("chat", { n });
    const before = open(device);
    const seen: StreamMessage[] = [];
    before.subscribe("chat", (message) => seen.push(message));
    await until(() => seen.some((m) => m.kind === "snapshot"), "first snapshot");
    expect(before.cursor("chat")).toEqual({ seq: 3, epoch: first.log.epoch });
    const saved = before.cursor("chat")!;
    before.close();
    await first.endpoint.close();

    const second = await machine(pairing);
    const two = await second.publish();
    for (const n of [1, 2, 3, 4, 5]) second.log.append("chat", { n });
    const after = open(device, { endpoints: [two.endpoint] });
    const messages: StreamMessage[] = [];
    after.subscribe("chat", (message) => messages.push(message), { cursor: saved });
    await until(() => messages.some((m) => m.kind === "snapshot"), "second snapshot");
    expect(messages.map((m) => m.kind)).toEqual(["gap", "snapshot"]);
    expect(messages[1]).toMatchObject({ kind: "snapshot", seq: 5 });
    expect(after.cursor("chat")).toEqual({ seq: 5, epoch: second.log.epoch });
  });

  it("resumes from the cursor it handed out, and its types refuse any other shape", async () => {
    const pairing = await authority();
    const box = await machine(pairing);
    const { endpoint } = await box.publish();
    for (const n of [1, 2, 3, 4]) box.log.append("chat", { n });
    const connection = open(await pair(pairing, [endpoint]));
    const first: StreamMessage[] = [];
    const stop = connection.subscribe("chat", (message) => first.push(message));
    await until(() => first.some((m) => m.kind === "snapshot"), "snapshot");
    const cursor = connection.cursor("chat");
    stop();
    for (const n of [5, 6]) box.log.append("chat", { n });
    const resumed: StreamMessage[] = [];
    connection.subscribe("chat", (message) => resumed.push(message), { cursor });
    await until(() => resumed.length === 2, "the replay");
    expect(resumed.map((m) => [m.kind, "seq" in m ? m.seq : null])).toEqual([
      ["event", 5],
      ["event", 6],
    ]);

    // Never called: the shapes that used to fall silently to a snapshot do not compile.
    const refused = (listener: (message: StreamMessage) => void) => {
      // @ts-expect-error: a seq is a cursor's field, not `from`.
      connection.subscribe("chat", listener, { from: 4, epoch: box.log.epoch });
      // @ts-expect-error: the cursor goes in `{ cursor }`.
      connection.subscribe("chat", listener, cursor!);
      // @ts-expect-error: a cursor needs its epoch.
      connection.subscribe("chat", listener, { cursor: { seq: 4 } });
    };
    expect(typeof refused).toBe("function");
  });
});

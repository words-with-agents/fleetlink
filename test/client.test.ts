// The reconnecting device connection against the real machine endpoint on loopback, with Node's
// global WebSocket, a fake pairing authority and a clock the tests advance by hand.
import { getEventListeners } from "node:events";
import { queryObjects } from "node:v8";
import { afterEach, describe, expect, it } from "vite-plus/test";
import { backoffDelay, browserWakeups } from "../src/client/backoff.ts";
import { sealedTransport } from "../src/client/transport.ts";
import {
  acceptChannel,
  openChannel,
  type Channel,
  type EnvelopeOpenFrame,
} from "../src/envelope/index.ts";
import { createKeyPair } from "../src/identity/index.ts";
import { loopbackRoute } from "../src/routes/loopback.ts";
import { FleetlinkError, isHostError } from "../src/shared/errors.ts";
import type { KeyPair } from "../src/shared/keys.ts";
import type { Route, RouteEndpoint } from "../src/shared/route.ts";
import type { SpanRecorder } from "../src/shared/trace.ts";
import type { Credential } from "../src/shared/wire.ts";
import type { SealedFrame } from "../src/shared/frames.ts";
import {
  connect,
  createEventLog,
  createMachineEndpoint,
  encodeFrame,
  parseFrame,
  type Connection,
  type ConnectionStatus,
  type ConnectOptions,
  type EventLog,
  type Frame,
  type Handlers,
  type MachineEndpoint,
  type MachineListener,
  type StreamFrame,
  type StreamMessage,
  type WebSocketConstructor,
  type WebSocketLike,
} from "../src/stream/index.ts";
import {
  fakeClock,
  fakePairing,
  memoryRecorder,
  tick,
  throwingRecorder,
  type FakeClock,
  type FakePairing,
} from "./stream-helpers.ts";

// The global WebSocket must satisfy the interface the client opens sockets through.
const globalSocket: WebSocketConstructor = WebSocket;

/** Polls until `check` holds. Each poll yields to the network for a few milliseconds. */
async function until(check: () => boolean, what = "condition"): Promise<void> {
  const deadline = Date.now() + 5_000;
  while (!check()) {
    if (Date.now() > deadline) throw new Error(`timed out waiting for ${what}`);
    await new Promise((resolve) => setTimeout(resolve, 2));
  }
}

/** A fake clock that also counts the timers still pending. */
function countingClock(): FakeClock & { pending(): number } {
  const inner = fakeClock();
  const live = new Set<unknown>();
  return {
    now: () => inner.now(),
    advance: (ms) => inner.advance(ms),
    setTimeout(callback, ms) {
      const handle: unknown = inner.setTimeout(() => {
        live.delete(handle);
        callback();
      }, ms);
      live.add(handle);
      return handle;
    },
    clearTimeout(handle) {
      live.delete(handle);
      inner.clearTimeout(handle);
    },
    pending: () => live.size,
  };
}

/** Node's WebSocket, recorded, and mutable so a test can make one go silent. */
function recordingSockets() {
  const sockets: { socket: WebSocketLike; muted: boolean }[] = [];
  const Socket = function (this: unknown, url: string): WebSocketLike {
    const entry = { socket: new globalSocket(url), muted: false };
    sockets.push(entry);
    return {
      get readyState() {
        return entry.socket.readyState;
      },
      send: (data) => {
        if (!entry.muted) entry.socket.send(data);
      },
      close: (code, reason) => entry.socket.close(code, reason),
      addEventListener: (type: string, listener: (event: never) => void) =>
        entry.socket.addEventListener(type as "message", (event) => {
          if (type !== "message" || !entry.muted) listener(event as never);
        }),
    } as WebSocketLike;
  } as unknown as WebSocketConstructor;
  return { Socket, sockets };
}

function manualWakeups() {
  let wake: (() => void) | null = null;
  return {
    source: (callback: () => void) => {
      wake = callback;
      return () => {
        wake = null;
      };
    },
    wake: () => wake?.(),
    listening: () => wake !== null,
  };
}

const routeNamed = (id: string): Route => ({ ...loopbackRoute(), id });

const endpointFor = (listener: MachineListener, route: string): RouteEndpoint => ({
  route,
  httpUrl: listener.url,
  wsUrl: `${listener.url.replace("http", "ws")}/fleetlink/ws`,
  needsEnvelope: false,
});

interface Machine {
  pairing: FakePairing;
  log: EventLog;
  endpoint: MachineEndpoint;
  listeners: MachineListener[];
  /** Calls per host method. */
  calls: Map<string, number>;
  release: () => void;
}

const machines: Machine[] = [];
const connections: Connection[] = [];
afterEach(async () => {
  for (const connection of connections.splice(0)) connection.close();
  for (const machine of machines.splice(0)) await machine.endpoint.close();
});

async function startMachine(
  options: { listeners?: number; logCapacity?: number; trace?: SpanRecorder } = {},
): Promise<Machine> {
  const pairing = fakePairing();
  pairing.addSession("s1", ["read"]);
  const log = createEventLog({ capacity: options.logCapacity ?? 1_000 });
  const calls = new Map<string, number>();
  let release = () => {};
  const count = (method: string) => calls.set(method, (calls.get(method) ?? 0) + 1);
  const handlers: Handlers = {
    echo: (params) => {
      count("echo");
      return params;
    },
    hang: (_params, context) => {
      count("hang");
      return new Promise((_, reject) =>
        context.signal.addEventListener("abort", () => reject(context.signal.reason)),
      );
    },
    busy: () => {
      throw new FleetlinkError("host:session_busy", "The session is busy.");
    },
    slow: () => {
      count("slow");
      return new Promise<string>((resolve) => {
        release = () => resolve("done");
      });
    },
  };
  const endpoint = createMachineEndpoint({
    pairing,
    log,
    snapshot: (topic) =>
      topic === "missing" ? undefined : { data: { topic, head: log.head(topic) } },
    handlers,
    scopesFor: () => [],
    ...(options.trace ? { trace: options.trace } : {}),
  });
  const listeners: MachineListener[] = [];
  for (let i = 0; i < (options.listeners ?? 1); i++) listeners.push(await endpoint.listen());
  const machine: Machine = {
    pairing,
    log,
    endpoint,
    listeners,
    calls,
    release: () => release(),
  };
  machines.push(machine);
  return machine;
}

/** Drops every socket of listener `index` and stops listening; `restart` listens on the same port. */
async function stopListener(machine: Machine, index = 0) {
  const listener = machine.listeners[index]!;
  await listener.close();
  return async () => {
    machine.listeners[index] = await machine.endpoint.listen({ port: listener.origin.port });
  };
}

function credentialFor(endpoints: readonly RouteEndpoint[], clock: FakeClock): Credential {
  return {
    v: 1,
    machine: {
      thumbprint: "machine-thumbprint",
      jwk: { kty: "EC", crv: "P-256", x: "machine-x", y: "machine-y" },
    },
    sessionId: "s1",
    accessToken: "s1",
    scopes: ["read"],
    expiresAt: clock.now() + 86_400_000,
    endpoints,
    label: null,
  };
}

let deviceKey: KeyPair | undefined;

async function open(
  machine: Machine,
  overrides: Partial<ConnectOptions> & { routeIds?: readonly string[] } = {},
) {
  deviceKey ??= await createKeyPair();
  const clock = countingClock();
  const sockets = recordingSockets();
  const wakeups = manualWakeups();
  const fetches: string[] = [];
  const routeIds = overrides.routeIds ?? ["primary"];
  const endpoints = routeIds.map((id, index) => endpointFor(machine.listeners[index]!, id));
  const states: ConnectionStatus[] = [];
  const connection = connect({
    credential: credentialFor(endpoints, clock),
    key: deviceKey,
    routes: routeIds.map(routeNamed),
    preference: routeIds,
    clock,
    WebSocket: sockets.Socket,
    wakeups: wakeups.source,
    random: () => 0,
    fetch: (input, init) => {
      fetches.push(input instanceof Request ? input.url : input.toString());
      return fetch(input, init);
    },
    ...overrides,
  });
  connections.push(connection);
  connection.onState((status) => states.push(status));
  return { connection, clock, sockets, wakeups, fetches, states };
}

type Opened = Awaited<ReturnType<typeof open>>;

const waitOpen = (opened: Opened) =>
  until(() => opened.connection.state === "open", "the connection to open");

/** Runs the pending retry now, without firing the timers that come after it. */
async function retryNow(opened: Opened) {
  await until(() => opened.connection.state === "backoff", "backoff");
  opened.clock.advance(opened.connection.status.retryAt! - opened.clock.now());
}

describe("connect", () => {
  it("keeps a subscriber at exactly 1..N across 5 server drops while events are appended", async () => {
    const machine = await startMachine();
    const opened = await open(machine);
    await waitOpen(opened);
    const messages: StreamMessage[] = [];
    opened.connection.subscribe("t", (message) => messages.push(message));
    await until(() => messages.length === 1, "the snapshot");

    for (let drop = 0; drop < 5; drop++) {
      machine.log.append("t", `before-${drop}`);
      machine.log.append("t", `before-${drop}b`);
      const restart = await stopListener(machine);
      machine.log.append("t", `down-${drop}`);
      await restart();
      await retryNow(opened);
      await waitOpen(opened);
      machine.log.append("t", `after-${drop}`);
    }
    const total = machine.log.head("t");
    expect(total).toBe(20);
    await until(() => messages.length === total + 1, "every event");

    expect(messages[0]).toMatchObject({ kind: "snapshot", seq: 0 });
    const events = messages.slice(1);
    expect(events.every((message) => message.kind === "event")).toBe(true);
    expect(events.map((message) => (message.kind === "event" ? message.seq : -1))).toEqual(
      Array.from({ length: total }, (_, i) => i + 1),
    );
    expect(opened.sockets.sockets).toHaveLength(6);
    expect(opened.connection.status).toMatchObject({ state: "open", attempt: 0, error: null });
  });

  it("delivers a gap and then a fresh snapshot when the cursor is older than the log", async () => {
    const machine = await startMachine({ logCapacity: 3 });
    const opened = await open(machine);
    await waitOpen(opened);
    const messages: StreamMessage[] = [];
    opened.connection.subscribe("t", (message) => messages.push(message));
    await until(() => messages.length === 1, "the snapshot");
    machine.log.append("t", 1);
    await until(() => messages.length === 2, "the first event");

    const restart = await stopListener(machine);
    for (let i = 2; i <= 8; i++) machine.log.append("t", i);
    await restart();
    await retryNow(opened);
    await until(() => messages.length === 4, "gap and snapshot");
    expect(messages.map((message) => message.kind)).toEqual([
      "snapshot",
      "event",
      "gap",
      "snapshot",
    ]);
    expect(messages[2]).toEqual({ kind: "gap", topic: "t", from: 1, oldest: 6, head: 8 });
    expect(messages[3]).toMatchObject({ kind: "snapshot", seq: 8, data: { head: 8 } });

    machine.log.append("t", 9);
    await until(() => messages.length === 5, "the next event");
    expect(messages[4]).toMatchObject({ kind: "event", seq: 9 });
  });

  it("ends blocked on a revoked session and never tries again", async () => {
    const machine = await startMachine();
    const opened = await open(machine);
    await waitOpen(opened);
    await machine.pairing.revoke("s1");
    await until(() => opened.connection.state === "blocked", "blocked");
    expect(opened.connection.status.error?.code).toBe("session_revoked");
    expect(opened.sockets.sockets[0]!.socket.readyState).toBe(WebSocket.CLOSED);

    const fetches = opened.fetches.length;
    opened.wakeups.wake();
    opened.clock.advance(10 * 60_000);
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(opened.fetches).toHaveLength(fetches);
    expect(opened.sockets.sockets).toHaveLength(1);
    expect(opened.wakeups.listening()).toBe(false);
    expect(opened.clock.pending()).toBe(0);
    await expect(opened.connection.request("echo", 1)).rejects.toMatchObject({
      code: "session_revoked",
      traceId: expect.stringMatching(/^[0-9a-f]{32}$/),
    });
    expect(opened.states.map((status) => status.state)).toEqual(["open", "blocked"]);
  });

  it("ends blocked when the ticket call answers that the session is revoked", async () => {
    const machine = await startMachine();
    await machine.pairing.revoke("s1");
    const opened = await open(machine);
    await until(() => opened.connection.state === "blocked", "blocked");
    expect(opened.connection.status.error).toMatchObject({
      code: "session_revoked",
      traceId: expect.stringMatching(/^[0-9a-f]{32}$/),
    });
    expect(opened.fetches.filter((url) => url.endsWith("/fleetlink/ticket"))).toHaveLength(1);
    expect(opened.sockets.sockets).toHaveLength(0);
  });

  it("fails over to the second route and back to the preferred one", async () => {
    const machine = await startMachine({ listeners: 2 });
    const restartPrimary = await stopListener(machine, 0);
    const opened = await open(machine, { routeIds: ["primary", "secondary"] });
    await waitOpen(opened);
    expect(opened.connection.route?.route).toBe("secondary");
    const messages: StreamMessage[] = [];
    opened.connection.subscribe("t", (message) => messages.push(message));
    await until(() => messages.length === 1, "the snapshot");
    machine.log.append("t", 1);
    await until(() => messages.length === 2, "the first event");

    await restartPrimary();
    await stopListener(machine, 1);
    await retryNow(opened);
    await waitOpen(opened);
    expect(opened.connection.route?.route).toBe("primary");
    expect(opened.states.map((status) => [status.state, status.route?.route])).toEqual([
      ["open", "secondary"],
      ["backoff", "secondary"],
      ["connecting", "secondary"],
      ["open", "primary"],
    ]);
    machine.log.append("t", 2);
    await until(() => messages.length === 3, "the event after failback");
    expect(messages.map((message) => message.kind)).toEqual(["snapshot", "event", "event"]);
  });

  it("hands the caller a host's own refusal code", async () => {
    const machine = await startMachine();
    const opened = await open(machine);
    await waitOpen(opened);
    const error = await opened.connection.request("busy").catch((reason: unknown) => reason);
    expect(isHostError(error, "host:session_busy")).toBe(true);
    expect((error as Error).message).toBe("The session is busy.");
  });

  it("never sends an already aborted request, even on an open socket", async () => {
    const machine = await startMachine();
    const opened = await open(machine);
    await waitOpen(opened);
    await expect(
      opened.connection.request("echo", "cancelled", { signal: AbortSignal.abort() }),
    ).rejects.toMatchObject({
      code: "connection_closed",
      traceId: expect.any(String),
    });
    expect(await opened.connection.request("echo", "next")).toBe("next");
    expect(machine.calls.get("echo")).toBe(1);
  });

  it("cancels just one request while another is pending", async () => {
    const machine = await startMachine();
    const opened = await open(machine);
    await waitOpen(opened);
    const controller = new AbortController();
    const first = opened.connection.request("slow");
    const second = opened.connection.request("hang", null, { signal: controller.signal });
    await until(() => machine.calls.has("slow") && machine.calls.has("hang"));
    controller.abort();
    await expect(second).rejects.toMatchObject({ code: "connection_closed" });
    machine.release();
    expect(await first).toBe("done");
  });

  it("leaves no abort listener when a closed connection rejects immediately", async () => {
    const opened = await open(await startMachine());
    opened.connection.close();
    const { signal } = new AbortController();
    await expect(opened.connection.request("echo", null, { signal })).rejects.toMatchObject({
      code: "connection_closed",
    });
    expect(getEventListeners(signal, "abort")).toHaveLength(0);
  });

  it("times out a request on its own clock with the request's trace id", async () => {
    const recorder = memoryRecorder();
    const machine = await startMachine();
    const opened = await open(machine, { trace: recorder });
    await waitOpen(opened);
    const pending = opened.connection.request("hang", null, { timeoutMs: 5_000 });
    await until(() => machine.calls.get("hang") === 1, "the handler");
    opened.clock.advance(5_000);
    const error = (await pending.catch((reason: unknown) => reason)) as FleetlinkError;
    expect(error.code).toBe("timeout");
    const span = recorder.spans.find((candidate) => candidate.name === "client.request")!;
    expect(span).toMatchObject({ code: "timeout", traceId: error.traceId });
  });

  it("releases rejected request data even while the socket is still closing", async () => {
    class Payload {
      data = "in flight";
    }
    const opened = await open(await startMachine());
    await waitOpen(opened);
    const pending = opened.connection
      .request("hang", new Payload())
      .catch((error: FleetlinkError) => error.code);
    opened.connection.close();
    expect(await pending).toBe("connection_closed");
    // The recorded socket still holds its message listener.
    await tick();
    expect(queryObjects(Payload, { format: "count" })).toBe(0);
  });

  it("rejects a request in flight when the socket drops and does not resend it", async () => {
    const machine = await startMachine();
    const opened = await open(machine);
    await waitOpen(opened);
    const pending = opened.connection.request("slow");
    await until(() => machine.calls.get("slow") === 1, "the handler");
    const restart = await stopListener(machine);
    await expect(pending).rejects.toMatchObject({
      code: "connection_closed",
      traceId: expect.stringMatching(/^[0-9a-f]{32}$/),
    });
    await restart();
    await retryNow(opened);
    await waitOpen(opened);
    expect(await opened.connection.request("echo", { ok: 1 })).toEqual({ ok: 1 });
    expect(machine.calls.get("slow")).toBe(1);
  });

  it("sends a request made while connecting once the socket opens", async () => {
    const machine = await startMachine();
    const opened = await open(machine);
    expect(opened.connection.state).toBe("connecting");
    expect(await opened.connection.request("echo", "early")).toBe("early");
  });

  it("parents the ticket and request spans across hops and survives a throwing recorder", async () => {
    const recorder = memoryRecorder();
    const machine = await startMachine({ trace: recorder });
    const opened = await open(machine, { trace: recorder });
    await waitOpen(opened);
    const action = {
      traceId: "4bf92f3577b34da6a3ce929d0e0e4736",
      spanId: "00f067aa0ba902b7",
      sampled: true,
    };
    await opened.connection.request("echo", 1, { trace: action });
    await until(() => recorder.spans.some((span) => span.name === "client.request"), "spans");
    const named = (name: string) => recorder.spans.find((span) => span.name === name)!;
    const connectSpan = named("client.connect");
    expect(named("route.probe")).toMatchObject({
      traceId: connectSpan.traceId,
      parentId: connectSpan.spanId,
    });
    expect(named("client.ticket")).toMatchObject({
      traceId: connectSpan.traceId,
      parentId: connectSpan.spanId,
    });
    expect(named("machine.ticket")).toMatchObject({ parentId: named("client.ticket").spanId });
    expect(named("client.request")).toMatchObject({
      traceId: action.traceId,
      parentId: action.spanId,
    });
    expect(named("machine.request")).toMatchObject({
      traceId: action.traceId,
      parentId: named("client.request").spanId,
    });

    const quiet = await open(machine, { trace: throwingRecorder });
    expect(await quiet.connection.request("echo", 2)).toBe(2);
  });

  it("drops a silent socket after two heartbeats and retries", async () => {
    const machine = await startMachine();
    const opened = await open(machine);
    await waitOpen(opened);
    opened.sockets.sockets[0]!.muted = true;
    opened.clock.advance(15_000);
    opened.clock.advance(15_000);
    expect(opened.connection.status).toMatchObject({
      state: "backoff",
      error: { code: "timeout" },
    });
    await until(() => opened.sockets.sockets[0]!.socket.readyState === WebSocket.CLOSED, "close");
    await retryNow(opened);
    await waitOpen(opened);
  });

  it("retries at once on a wake-up in backoff, and replaces a socket that misses the wake-up ping", async () => {
    const machine = await startMachine();
    const opened = await open(machine);
    await waitOpen(opened);
    const restart = await stopListener(machine);
    await until(() => opened.connection.state === "backoff", "backoff");
    await restart();
    opened.wakeups.wake();
    await waitOpen(opened);
    expect(opened.sockets.sockets).toHaveLength(2);

    opened.sockets.sockets[1]!.muted = true;
    opened.wakeups.wake();
    opened.clock.advance(3_000);
    expect(opened.connection.state).toBe("connecting");
    await waitOpen(opened);
    expect(opened.sockets.sockets).toHaveLength(3);
    expect(opened.states.map((status) => status.state)).toEqual([
      "open",
      "backoff",
      "connecting",
      "open",
      "connecting",
      "open",
    ]);
  });

  it("ends a refused subscription with an error and resumes another from the caller's cursor", async () => {
    const machine = await startMachine();
    const opened = await open(machine);
    await waitOpen(opened);
    const refused: StreamMessage[] = [];
    opened.connection.subscribe("missing", (message) => refused.push(message));
    await until(() => refused.length === 1, "the refusal");
    expect(refused[0]).toMatchObject({
      kind: "error",
      topic: "missing",
      error: { code: "not_found" },
    });

    machine.log.append("t", 1);
    machine.log.append("t", 2);
    const messages: StreamMessage[] = [];
    opened.connection.subscribe("t", (message) => messages.push(message), {
      cursor: { seq: 1, epoch: machine.log.epoch },
    });
    await until(() => messages.length === 1, "the replay");
    expect(messages).toEqual([expect.objectContaining({ kind: "event", seq: 2 })]);
  });

  it("shares one machine subscription between listeners and unsubscribes after the last", async () => {
    const machine = await startMachine();
    const opened = await open(machine);
    await waitOpen(opened);
    const first: StreamMessage[] = [];
    const second: StreamMessage[] = [];
    const stopFirst = opened.connection.subscribe("t", (message) => first.push(message));
    await until(() => first.length === 1, "the snapshot");
    const stopSecond = opened.connection.subscribe("t", (message) => second.push(message));
    machine.log.append("t", 1);
    await until(() => second.length === 1, "the shared event");
    stopFirst();
    stopSecond();
    expect(await opened.connection.request("echo", "flush")).toBe("flush");
    machine.log.append("t", 2);
    expect(await opened.connection.request("echo", "flush")).toBe("flush");
    expect(first).toHaveLength(2);
    expect(second).toHaveLength(1);
  });

  it("subscribes just once when an open listener adds a topic", async () => {
    const machine = await startMachine();
    const { connection } = await open(machine);
    const messages: StreamMessage[] = [];
    connection.onState(({ state }) => {
      if (state === "open") connection.subscribe("t", (message) => messages.push(message));
    });
    await until(() => messages.length > 0, "snapshot");
    await connection.request("echo", "flush");
    expect(messages.map((message) => message.kind)).toEqual(["snapshot"]);
  });

  it("stays closed when a trace listener closes while a drop rejects a request", async () => {
    const machine = await startMachine();
    const trace = memoryRecorder();
    const opened = await open(machine, { trace });
    await waitOpen(opened);
    const { connection, clock } = opened;
    trace.record = (span) => {
      if (span.name === "client.request") connection.close();
    };
    const pending = connection.request("hang");
    await until(() => machine.calls.has("hang"));
    await stopListener(machine);
    await expect(pending).rejects.toMatchObject({ code: "connection_closed" });
    expect(connection.state).toBe("closed");
    expect(clock.pending()).toBe(0);
  });

  it("stays closed when a listener closes on the endpoints in hello", async () => {
    const machine = await startMachine();
    machine.endpoint.setEndpoints([endpointFor(machine.listeners[0]!, "renamed")]);
    const { connection, clock, sockets, states } = await open(machine);
    connection.onEndpoints(() => connection.close());
    await until(() => states.at(-1)?.state === "closed", "close from hello");
    expect(connection.state).toBe("closed");
    expect(clock.pending()).toBe(0);
    await until(() => sockets.sockets[0]!.socket.readyState === WebSocket.CLOSED, "socket close");
  });

  it.each(["backoff", "connecting"])(
    "stops a retry when a listener closes on %s",
    async (state) => {
      const machine = await startMachine();
      const opened = await open(machine);
      await waitOpen(opened);
      const { connection, clock } = opened;
      connection.onState((status) => {
        if (status.state === state) connection.close();
      });
      await stopListener(machine);
      if (state === "connecting") await retryNow(opened);
      await until(() => connection.state === "closed", "close from retry");
      expect(clock.pending()).toBe(0);
    },
  );

  it("leaves no timer, socket or listener behind after close()", async () => {
    const machine = await startMachine();
    const opened = await open(machine);
    await waitOpen(opened);
    opened.connection.subscribe("t", () => {});
    const pending = opened.connection.request("slow");
    await until(() => machine.calls.get("slow") === 1, "the handler");
    opened.connection.close();
    await expect(pending).rejects.toMatchObject({ code: "connection_closed" });
    expect(opened.clock.pending()).toBe(0);
    expect(opened.wakeups.listening()).toBe(false);
    await until(
      () => opened.sockets.sockets.every(({ socket }) => socket.readyState === WebSocket.CLOSED),
      "every socket to close",
    );
    expect(opened.states.at(-1)?.state).toBe("closed");
    await expect(opened.connection.request("echo")).rejects.toMatchObject({
      code: "connection_closed",
    });

    // Closing in backoff and while connecting clears the retry and the attempt.
    const restart = await stopListener(machine);
    const waiting = await open(machine);
    await until(() => waiting.connection.state === "backoff", "backoff");
    waiting.connection.close();
    expect(waiting.clock.pending()).toBe(0);
    await restart();
    const connecting = await open(machine);
    connecting.connection.close();
    expect(connecting.clock.pending()).toBe(0);
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(
      connecting.sockets.sockets.every(({ socket }) => socket.readyState === WebSocket.CLOSED),
    ).toBe(true);
    expect(connecting.states.map((status) => status.state)).toEqual(["closed"]);
  });
});

describe("backoffDelay", () => {
  it("doubles from 500 ms to 30 s and takes up to 20 % off", () => {
    expect([0, 1, 2, 3, 4, 5, 6, 7].map((n) => backoffDelay(n, {}, () => 0))).toEqual([
      500, 1_000, 2_000, 4_000, 8_000, 16_000, 30_000, 30_000,
    ]);
    expect(backoffDelay(0, {}, () => 1)).toBe(400);
    expect(backoffDelay(2, { initialMs: 100, factor: 3, jitter: 0.5 }, () => 1)).toBe(450);
  });
});

/** A socket the test plays the machine on. */
class ScriptedSocket implements WebSocketLike {
  readyState = 0;
  readonly sent: Frame[] = [];
  onSend: (frame: Frame) => void = () => {};
  private readonly listeners = new Map<string, ((event: never) => void)[]>();

  readonly url: string;

  constructor(url: string) {
    this.url = url;
    queueMicrotask(() => {
      this.readyState = 1;
      this.emit("open", undefined as never);
    });
  }
  send(data: string) {
    const frame = parseFrame(data)!;
    this.sent.push(frame);
    this.onSend(frame);
  }
  close(code = 1000, reason = "") {
    if (this.readyState >= 2) return;
    this.readyState = 3;
    this.emit("close", { code, reason } as never);
  }
  addEventListener(type: string, listener: (event: never) => void) {
    this.listeners.set(type, [...(this.listeners.get(type) ?? []), listener]);
  }
  receive(frame: Frame) {
    this.emit("message", { data: encodeFrame(frame) } as never);
  }
  private emit(type: string, event: never) {
    for (const listener of this.listeners.get(type) ?? []) listener(event);
  }
}

const machineKey = await createKeyPair();

/** The machine's half of the real handshake for session `s1`, bound to `deviceKey`. */
const acceptFor = (open: EnvelopeOpenFrame) =>
  acceptChannel({
    machineKey,
    open,
    authorize: async ({ thumbprint }) => {
      if (thumbprint !== deviceKey!.thumbprint) throw new Error("not the paired device");
    },
  });

describe("sealed transport", () => {
  it("runs the real handshake in the clear, then seals out and opens in", async () => {
    deviceKey ??= await createKeyPair();
    const socket = new ScriptedSocket("wss://tunnel.example/fleetlink/ws");
    await Promise.resolve();
    let machineChannel: Channel | undefined;
    socket.onSend = (frame) => {
      if (frame.t === "env-open")
        void acceptFor(frame).then((accepted) => {
          machineChannel = accepted.channel;
          socket.receive(accepted.accept);
        });
    };
    const transport = await sealedTransport(socket, {
      key: deviceKey,
      machineJwk: machineKey.publicJwk,
      sessionId: "s1",
      now: Date.now(),
      openChannel,
    });
    const received: StreamFrame[] = [];
    transport.onFrame((frame) => received.push(frame));
    socket.receive(await machineChannel!.seal({ t: "ping", ts: 1 }));
    transport.send({ t: "pong", ts: 1 });
    await until(() => received.length === 1 && socket.sent.length === 2, "the sealed frames");
    expect(received).toEqual([{ t: "ping", ts: 1 }]);
    expect(socket.sent.map((frame) => frame.t)).toEqual(["env-open", "sealed"]);
    expect(await machineChannel!.open(socket.sent[1] as SealedFrame)).toEqual({ t: "pong", ts: 1 });

    socket.receive({ t: "ping", ts: 2 });
    expect(socket.readyState).toBe(3);
  });

  it("connects to a public listener with the real envelope and no ticket", async () => {
    deviceKey ??= await createKeyPair();
    const machine = await startMachine({ listeners: 0 });
    Object.assign(machine.pairing, {
      machineKey,
      machineThumbprint: machineKey.thumbprint,
      verifySession: ({ sessionId, thumbprint }: { sessionId: string; thumbprint: string }) =>
        thumbprint === deviceKey!.thumbprint
          ? machine.pairing.checkSession(sessionId)
          : Promise.reject(new Error("not the paired device")),
    });
    const listener = await machine.endpoint.listen({ exposure: "public" });
    const endpoint: RouteEndpoint = { ...endpointFor(listener, "tunnel"), needsEnvelope: true };
    const sockets = recordingSockets();
    const fetches: string[] = [];
    const credential = credentialFor([endpoint], fakeClock(Date.now()));
    const connection = connect({
      credential: {
        ...credential,
        machine: { thumbprint: machineKey.thumbprint, jwk: machineKey.publicJwk },
      },
      key: deviceKey,
      routes: [routeNamed("tunnel")],
      WebSocket: sockets.Socket,
      wakeups: () => () => {},
      fetch: (input, init) => {
        fetches.push(input instanceof Request ? input.url : input.toString());
        return fetch(input, init);
      },
    });
    connections.push(connection);
    expect(await connection.request("echo", "sealed")).toBe("sealed");
    expect(machine.calls.get("echo")).toBe(1);
    expect(fetches.every((url) => url.endsWith("/.well-known/fleetlink"))).toBe(true);
    expect(sockets.sockets).toHaveLength(1);
    connection.close();
  });

  async function scriptedConnection(closeOn: "first request" | "ping" | "never") {
    deviceKey ??= await createKeyPair();
    const clock = countingClock();
    const wakeups = manualWakeups();
    const endpoints: RouteEndpoint[] = [
      {
        route: "primary",
        httpUrl: "http://127.0.0.1:4321",
        wsUrl: "ws://127.0.0.1:4321/fleetlink/ws",
        needsEnvelope: false,
      },
    ];
    const openedSockets: ScriptedSocket[] = [];
    const Socket = function (url: string) {
      const sock = new ScriptedSocket(url);
      openedSockets.push(sock);
      const attempt = openedSockets.length;
      sock.addEventListener("open", () => {
        sock.receive({
          t: "hello",
          v: 1,
          epoch: `e${attempt}`,
          sessionId: "s1",
          scopes: ["read"],
          machine: "machine-thumbprint",
          heartbeatMs: 10_000,
        });
      });
      sock.onSend = (frame) => {
        if (frame.t === "ping") {
          if (closeOn === "ping") sock.close(1006, "dropped");
          else sock.receive({ t: "pong", ts: frame.ts });
        } else if (closeOn === "first request" && attempt === 1 && frame.t === "req") {
          sock.close(1006, "dropped");
        } else if (frame.t === "req") {
          sock.receive({
            t: "res",
            id: frame.id,
            ok: true,
            result: frame.params,
            trace: frame.trace,
          });
        }
      };
      return sock;
    } as unknown as WebSocketConstructor;

    const fakeFetch: typeof fetch = async (input) => {
      const url = input instanceof Request ? input.url : input.toString();
      if (url.endsWith("/.well-known/fleetlink"))
        return new Response(
          JSON.stringify({
            v: 1,
            machineThumbprint: "machine-thumbprint",
            machineJwk: { kty: "EC", crv: "P-256", x: "machine-x", y: "machine-y" },
            exposure: "private",
          }),
          { status: 200 },
        );
      return new Response(JSON.stringify({ ticket: "tk-1" }), { status: 200 });
    };

    const connection = connect({
      credential: credentialFor(endpoints, clock),
      key: deviceKey,
      routes: [routeNamed("primary")],
      clock,
      WebSocket: Socket,
      wakeups: wakeups.source,
      random: () => 0,
      fetch: fakeFetch,
    });
    connections.push(connection);

    return { connection, clock, wakeups, openedSockets };
  }

  it.each(["wake", "heartbeat"])(
    "clears the %s timer if sending a ping closes the socket",
    async (trigger) => {
      const { connection, clock, wakeups, openedSockets } = await scriptedConnection("ping");
      await until(() => connection.state === "open");
      const seen: number[] = [];
      connection.subscribe("topic", (message) => {
        if (message.kind === "event") seen.push(message.seq);
      });
      for (let seq = 1; seq <= 5; seq++) {
        await tick();
        const socket = openedSockets.at(-1)!;
        const event = { t: "event", topic: "topic", seq, data: seq, at: 1 } as const;
        socket.receive(event);
        socket.receive(event);
        if (trigger === "wake") wakeups.wake();
        else clock.advance(10_000);
        expect(connection.state).toBe("backoff");
        expect(clock.pending()).toBe(1);
        wakeups.wake();
        await until(() => connection.state === "open");
      }
      connection.close();
      expect(clock.pending()).toBe(0);
      expect(seen).toEqual([1, 2, 3, 4, 5]);
    },
  );

  it("keeps the socket open when a wake ping gets an immediate pong", async () => {
    const { connection, clock, wakeups, openedSockets } = await scriptedConnection("never");
    await until(() => connection.state === "open");
    wakeups.wake();
    clock.advance(3_001);
    expect(connection.state).toBe("open");
    expect(openedSockets).toHaveLength(1);
  });

  it("drops and retries when the socket closes synchronously while goLive flushes queued work", async () => {
    const { connection, clock, openedSockets } = await scriptedConnection("first request");
    const queued = connection.request("echo", "first");
    queued.catch(() => {});
    await until(() => openedSockets[0]?.readyState === 3, "first socket closed during goLive");
    expect(connection.state).toBe("backoff");
    await expect(queued).rejects.toMatchObject({ code: "connection_closed" });

    clock.advance(connection.status.retryAt! - clock.now());
    await until(() => connection.state === "open", "reconnect after goLive close");
    expect(await connection.request("echo", "recovered")).toBe("recovered");
  });

  it("serializes rapid subscribe/unsubscribe cycles without sending a duplicate unsubscribe or racing an in-flight unsubscribe", async () => {
    deviceKey ??= await createKeyPair();
    const clock = countingClock();
    const endpoints: RouteEndpoint[] = [
      {
        route: "primary",
        httpUrl: "http://127.0.0.1:4322",
        wsUrl: "ws://127.0.0.1:4322/fleetlink/ws",
        needsEnvelope: false,
      },
    ];
    let activeSocket: ScriptedSocket | null = null;
    const reqs: Array<{ id: string; method: string }> = [];
    const heldUnsubscribes: Array<{ id: string; trace: string }> = [];
    const Socket = function (url: string) {
      const sock = new ScriptedSocket(url);
      activeSocket = sock;
      sock.addEventListener("open", () => {
        sock.receive({
          t: "hello",
          v: 1,
          epoch: "e1",
          sessionId: "s1",
          scopes: ["read"],
          machine: "machine-thumbprint",
          heartbeatMs: 10_000,
        });
      });
      sock.onSend = (frame) => {
        if (frame.t !== "req") return;
        reqs.push({ id: frame.id, method: frame.method });
        if (frame.method === "subscribe") {
          sock.receive({
            t: "res",
            id: frame.id,
            ok: true,
            result: { topic: "t", mode: "snapshot", head: 0 },
            trace: frame.trace,
          });
          sock.receive({ t: "snapshot", topic: "t", seq: 0, data: null });
        } else if (frame.method === "unsubscribe") {
          heldUnsubscribes.push({ id: frame.id, trace: frame.trace });
        }
      };
      return sock;
    } as unknown as WebSocketConstructor;

    const fakeFetch: typeof fetch = async (input) => {
      const url = input instanceof Request ? input.url : input.toString();
      if (url.endsWith("/.well-known/fleetlink"))
        return new Response(
          JSON.stringify({
            v: 1,
            machineThumbprint: "machine-thumbprint",
            machineJwk: { kty: "EC", crv: "P-256", x: "machine-x", y: "machine-y" },
            exposure: "private",
          }),
          { status: 200 },
        );
      return new Response(JSON.stringify({ ticket: "tk-1" }), { status: 200 });
    };

    const connection = connect({
      credential: credentialFor(endpoints, clock),
      key: deviceKey,
      routes: [routeNamed("primary")],
      clock,
      WebSocket: Socket,
      wakeups: () => () => {},
      fetch: fakeFetch,
    });
    connections.push(connection);
    await until(() => connection.state === "open", "open");

    const stop1 = connection.subscribe("t", () => {});
    await until(() => reqs.some((r) => r.method === "subscribe"), "first subscribe");

    // Unsubscribe 1 is now in flight on the wire (held by the server).
    stop1();
    await until(() => heldUnsubscribes.length === 1, "first unsubscribe in flight");

    // Mount 2 -> Unmount 2 while Unsubscribe 1 is still in flight, then Mount 3.
    const stop2 = connection.subscribe("t", () => {});
    stop2();
    const stop3 = connection.subscribe("t", () => {});
    await Promise.resolve();
    await Promise.resolve();

    // Unmount 2 must not send a redundant unsubscribe, and Mount 3 must still wait for Unsubscribe 1.
    expect(reqs.filter((r) => r.method === "unsubscribe")).toHaveLength(1);
    expect(reqs.filter((r) => r.method === "subscribe")).toHaveLength(1);

    // Completing Unsubscribe 1 now lets Mount 3 subscribe cleanly.
    const firstUnsub = heldUnsubscribes[0]!;
    activeSocket!.receive({
      t: "res",
      id: firstUnsub.id,
      ok: true,
      result: { topic: "t" },
      trace: firstUnsub.trace,
    });
    await until(
      () => reqs.filter((r) => r.method === "subscribe").length === 2,
      "mount 3 subscribe",
    );
    stop3();
  });

  it("browserWakeups fires on online and visible visibilitychange, ignores hidden, and detaches on dispose", () => {
    const windowTarget = new EventTarget();
    const docTarget = new EventTarget();
    let visibilityState = "hidden";
    Object.defineProperty(docTarget, "visibilityState", {
      get: () => visibilityState,
      configurable: true,
    });

    const g = globalThis as Record<string, unknown>;
    const prevAdd = g.addEventListener;
    const prevRemove = g.removeEventListener;
    const prevDoc = g.document;
    try {
      g.addEventListener = windowTarget.addEventListener.bind(windowTarget);
      g.removeEventListener = windowTarget.removeEventListener.bind(windowTarget);
      g.document = docTarget;

      let wakes = 0;
      const stop = browserWakeups(() => {
        wakes++;
      });

      windowTarget.dispatchEvent(new Event("online"));
      expect(wakes).toBe(1);

      visibilityState = "hidden";
      docTarget.dispatchEvent(new Event("visibilitychange"));
      expect(wakes).toBe(1);

      visibilityState = "visible";
      docTarget.dispatchEvent(new Event("visibilitychange"));
      expect(wakes).toBe(2);

      stop();
      windowTarget.dispatchEvent(new Event("online"));
      docTarget.dispatchEvent(new Event("visibilitychange"));
      expect(wakes).toBe(2);
    } finally {
      g.addEventListener = prevAdd;
      g.removeEventListener = prevRemove;
      if (prevDoc === undefined) delete g.document;
      else g.document = prevDoc;
    }
  });
});

import { afterEach, describe, expect, it } from "vite-plus/test";
import { FleetlinkError } from "../src/shared/errors.ts";
import { DEFAULTS } from "../src/shared/wire.ts";
import type { Span, SpanRecorder } from "../src/shared/trace.ts";
import { createTraceOwners } from "../src/stream/connection.ts";
import { startSpan } from "../src/trace/index.ts";
import {
  CLOSE_CODES,
  createEventLog,
  createMachineEndpoint,
  type EventLog,
  type Handlers,
  type MachineEndpoint,
  type MachineEndpointOptions,
  type MachineListener,
  type RequestContext,
} from "../src/stream/index.ts";
import {
  CLIENT_SPAN_ID,
  CLIENT_TRACE,
  CLIENT_TRACE_ID,
  fakeClock,
  fakePairing,
  memoryRecorder,
  TestClient,
  throwingRecorder,
  tick,
  type FakePairing,
} from "./stream-helpers.ts";

describe("createEventLog", () => {
  it("numbers events from 1 per topic and reads after a cursor", () => {
    const log = createEventLog();
    expect(log.head("a")).toBe(0);
    expect(log.oldest("a")).toBe(1);
    expect(log.read("a", 0)).toEqual({ kind: "events", events: [] });
    log.append("a", "a1");
    log.append("b", "b1");
    const second = log.append("a", "a2", {
      trace: { traceId: CLIENT_TRACE_ID, spanId: CLIENT_SPAN_ID, sampled: true },
    });
    expect(second).toMatchObject({ topic: "a", seq: 2, data: "a2", trace: CLIENT_TRACE });
    expect(log.head("a")).toBe(2);
    expect(log.head("b")).toBe(1);
    const read = log.read("a", 1);
    expect(read.kind === "events" && read.events.map((event) => event.data)).toEqual(["a2"]);
    expect(log.read("a", 2)).toEqual({ kind: "events", events: [] });
  });

  it("drops the oldest events past capacity and reports a gap for older or future cursors", () => {
    const log = createEventLog({ capacity: 3 });
    for (let i = 1; i <= 5; i++) log.append("t", i);
    expect(log.oldest("t")).toBe(3);
    expect(log.read("t", 1)).toEqual({ kind: "gap", oldest: 3, head: 5 });
    const read = log.read("t", 2);
    expect(read.kind === "events" && read.events.map((event) => event.seq)).toEqual([3, 4, 5]);
    const tail = log.read("t", 3);
    expect(tail.kind === "events" && tail.events.map((event) => event.seq)).toEqual([4, 5]);
    expect(log.read("t", 5)).toEqual({ kind: "events", events: [] });
    expect(log.read("t", 6)).toEqual({ kind: "gap", oldest: 3, head: 5 });
    expect(log.read("empty", 4)).toEqual({ kind: "gap", oldest: 1, head: 0 });
  });

  it("delivers nested appends to every listener in sequence", () => {
    const log = createEventLog({ capacity: 1 });
    const seen: number[] = [];
    log.subscribe("t", (event) => {
      if (event.seq === 1) log.append("t", "second");
    });
    log.subscribe("t", (event) => seen.push(event.seq));
    log.append("t", "first");
    expect(seen).toEqual([1, 2]);
  });

  it("drains nested appends before propagating a listener error", () => {
    const log = createEventLog({ capacity: 1 });
    const seen: number[] = [];
    log.subscribe("t", (event) => {
      if (event.seq !== 1) return;
      log.append("t", "second");
      throw new Error("listener failed");
    });
    log.subscribe("t", (event) => seen.push(event.seq));
    expect(() => log.append("t", "first")).toThrow("listener failed");
    log.append("t", "third");
    expect(seen).toEqual([1, 2, 3]);
  });

  it("only delivers appends made after a listener joins during notification", () => {
    const log = createEventLog({ capacity: 1 });
    const seen: number[] = [];
    log.subscribe("t", (event) => {
      if (event.seq !== 1) return;
      log.append("t", "second");
      log.subscribe("t", (next) => seen.push(next.seq));
      log.append("t", "third");
    });
    log.append("t", "first");
    expect(seen).toEqual([3]);
  });

  it("keeps a new listener and its replay when a previous unsubscribe runs again", () => {
    const log = createEventLog();
    const seen: number[] = [];
    const listen = (event: { seq: number }) => seen.push(event.seq);
    const other = log.subscribe("t", () => {});
    const leave = log.subscribe("t", listen);
    leave();
    const stop = log.subscribe("t", listen);
    other();
    leave();
    log.append("t", "first");
    stop();
    expect(seen).toEqual([1]);
    expect(log.read("t", 0)).toMatchObject({ kind: "events", events: [{ seq: 1 }] });
  });

  it("has a random epoch and calls subscribers until they leave", () => {
    const log = createEventLog();
    expect(log.epoch).not.toBe(createEventLog().epoch);
    const seen: number[] = [];
    const stop = log.subscribe("t", (event) => seen.push(event.seq));
    log.append("t", null);
    log.append("other", null);
    stop();
    log.append("t", null);
    expect(seen).toEqual([1]);
    expect(() => createEventLog({ capacity: 0 })).toThrow(RangeError);
    expect(() => createEventLog({ maxIdleTopics: -1 })).toThrow(RangeError);
    expect(() => createEventLog({ maxIdleTopics: 1.5 })).toThrow(RangeError);
  });

  it("keeps the 32 most recently used idle buffers by default", () => {
    const log = createEventLog();
    for (let i = 0; i < 32; i++) log.append(String(i), i);
    expect(log.read("0", 0).kind).toBe("events");
    log.append("32", 32);
    expect(log.read("1", 0)).toEqual({ kind: "gap", oldest: 2, head: 1 });
    expect(log.read("0", 0).kind).toBe("events");
  });

  it("evicts replay buffers for old idle topics while preserving head, gap detection, and wrap-around", () => {
    const log = createEventLog({ capacity: 3, maxIdleTopics: 2 });
    log.append("t1", "a1");
    log.append("t1", "a2");
    log.append("t2", "b1");
    log.append("t3", "c1");

    expect(log.head("t1")).toBe(2);
    expect(log.oldest("t1")).toBe(3);
    expect(log.read("t1", 0)).toEqual({ kind: "gap", oldest: 3, head: 2 });
    expect(log.read("t1", 1)).toEqual({ kind: "gap", oldest: 3, head: 2 });
    expect(log.read("t1", 2)).toEqual({ kind: "events", events: [] });
    expect(log.read("t2", 0)).toMatchObject({ kind: "events", events: [{ seq: 1, data: "b1" }] });
    expect(log.read("t3", 0)).toMatchObject({ kind: "events", events: [{ seq: 1, data: "c1" }] });

    // Resuming an evicted topic keeps numbering monotonically and wraps cleanly past capacity.
    for (let i = 3; i <= 7; i++) log.append("t1", `a${i}`);
    expect(log.head("t1")).toBe(7);
    expect(log.oldest("t1")).toBe(5);
    expect(log.read("t1", 3)).toEqual({ kind: "gap", oldest: 5, head: 7 });
    const replay = log.read("t1", 4);
    expect(replay.kind === "events" && replay.events.map((e) => [e.seq, e.data])).toEqual([
      [5, "a5"],
      [6, "a6"],
      [7, "a7"],
    ]);
  });

  it("never evicts subscribed topics and releases them once the last subscriber leaves", () => {
    const log = createEventLog({ capacity: 4, maxIdleTopics: 1 });
    const stop = log.subscribe("active", () => {});
    log.append("active", "m1");
    log.append("active", "m2");
    log.append("idle1", "x1");
    log.append("idle2", "y1");

    expect(log.oldest("active")).toBe(1);
    expect(log.read("active", 0)).toMatchObject({
      kind: "events",
      events: [{ seq: 1 }, { seq: 2 }],
    });
    expect(log.read("idle1", 0)).toEqual({ kind: "gap", oldest: 2, head: 1 });

    stop();
    log.append("idle3", "z1");
    expect(log.head("active")).toBe(2);
    expect(log.oldest("active")).toBe(3);
    expect(log.read("active", 0)).toEqual({ kind: "gap", oldest: 3, head: 2 });
  });

  it("supports maxIdleTopics: 0 without breaking live subscribers", () => {
    const log = createEventLog({ capacity: 4, maxIdleTopics: 0 });
    const seen: number[] = [];
    const stop = log.subscribe("live", (event) => seen.push(event.seq));
    log.append("live", "a");
    log.append("live", "b");
    expect(log.read("live", 0)).toMatchObject({
      kind: "events",
      events: [{ seq: 1 }, { seq: 2 }],
    });
    stop();
    expect(log.head("live")).toBe(2);
    expect(log.oldest("live")).toBe(3);
    expect(log.read("live", 1)).toEqual({ kind: "gap", oldest: 3, head: 2 });
    log.append("live", "c");
    expect(log.head("live")).toBe(3);
    expect(log.oldest("live")).toBe(4);
    expect(seen).toEqual([1, 2]);
  });

  it("preserves cursor and delivery invariants across randomized idle evictions", () => {
    const capacity = 5;
    const maxIdleTopics = 4;
    const log = createEventLog({ capacity, maxIdleTopics });
    const oracle = new Map<string, number[]>();
    const active = new Map<
      string,
      Array<{ stop: () => void; expectedNext: number; received: number[] }>
    >();

    let state = 0x1234_5678;
    const nextInt = (max: number) => {
      state = (Math.imul(state, 1_664_525) + 1_013_904_223) >>> 0;
      return state % max;
    };

    const topicCount = 40;
    for (let step = 0; step < 25_000; step++) {
      const topic = `t${nextInt(topicCount)}`;
      const op = nextInt(10);
      const history = oracle.get(topic) ?? [];

      if (op < 4) {
        const value = step;
        const appended = log.append(topic, value);
        history.push(value);
        oracle.set(topic, history);
        expect(appended.seq).toBe(history.length);
        for (const sub of active.get(topic) ?? []) {
          expect(sub.received.at(-1)).toBe(appended.seq);
          expect(sub.expectedNext).toBe(appended.seq + 1);
        }
      } else if (op < 6) {
        const subs = active.get(topic) ?? [];
        const entry = {
          stop: () => {},
          expectedNext: history.length + 1,
          received: [] as number[],
        };
        entry.stop = log.subscribe(topic, (event) => {
          expect(event.seq).toBe(entry.expectedNext);
          entry.expectedNext += 1;
          entry.received.push(event.seq);
        });
        subs.push(entry);
        active.set(topic, subs);
      } else if (op < 8) {
        const subs = active.get(topic);
        if (subs && subs.length > 0) {
          const idx = nextInt(subs.length);
          const [removed] = subs.splice(idx, 1);
          removed!.stop();
        }
      } else {
        const head = log.head(topic);
        const oldest = log.oldest(topic);
        expect(head).toBe(history.length);
        expect(oldest).toBeGreaterThanOrEqual(1);
        expect(oldest).toBeLessThanOrEqual(head + 1);
        const after = nextInt(head + 3) - 1;
        const res = log.read(topic, after);
        if (after < oldest - 1 || after > head) {
          expect(res).toEqual({ kind: "gap", oldest, head });
        } else {
          expect(res.kind).toBe("events");
          if (res.kind === "events") {
            expect(res.events.map((e) => e.seq)).toEqual(
              Array.from({ length: head - after }, (_, i) => after + 1 + i),
            );
            expect(res.events.map((e) => e.data)).toEqual(history.slice(after, head));
          }
        }
      }
    }

    for (const subs of active.values()) {
      for (const sub of subs) sub.stop();
    }
  });
});

interface Harness {
  pairing: FakePairing;
  log: EventLog;
  endpoint: MachineEndpoint;
  listener: MachineListener;
  url: string;
  wsUrl: (ticket?: string) => string;
  client: (sessionId?: string) => Promise<TestClient>;
}

const harnesses: Harness[] = [];
afterEach(async () => {
  for (const harness of harnesses.splice(0)) await harness.endpoint.close();
});

async function start(
  overrides: Partial<MachineEndpointOptions> & { handlers?: Handlers } = {},
): Promise<Harness> {
  const pairing = (overrides.pairing as FakePairing | undefined) ?? fakePairing();
  pairing.addSession("s1", ["read", "send"]);
  const log = overrides.log ?? createEventLog();
  const endpoint = createMachineEndpoint({
    log,
    snapshot: (topic) =>
      topic === "missing" ? undefined : { data: { topic, head: log.head(topic) } },
    handlers: {},
    scopesFor: () => [],
    allowedOrigins: ["https://playground.example"],
    ...overrides,
    pairing,
  });
  const listener = await endpoint.listen();
  const wsUrl = (ticket?: string) =>
    `${listener.url.replace("http", "ws")}/fleetlink/ws${ticket === undefined ? "" : `?ticket=${ticket}`}`;
  const harness: Harness = {
    pairing,
    log,
    endpoint,
    listener,
    url: listener.url,
    wsUrl,
    async client(sessionId = "s1") {
      const client = new TestClient(wsUrl(pairing.ticketFor(sessionId)));
      const hello = await client.next();
      expect(hello.t).toBe("hello");
      return client;
    },
  };
  harnesses.push(harness);
  return harness;
}

describe("machine endpoint over HTTP", () => {
  it("serves the descriptor with a trace id header", async () => {
    const { url, pairing } = await start();
    const response = await fetch(`${url}/.well-known/fleetlink`);
    expect(response.status).toBe(200);
    expect(response.headers.get("x-fleetlink-trace-id")).toMatch(/^[0-9a-f]{32}$/);
    expect(await response.json()).toEqual({
      v: 1,
      machineJwk: pairing.machineKey.publicJwk,
      machineThumbprint: "machine-thumbprint",
      exposure: "private",
    });
  });

  it("answers an allowed origin's private network preflight and nothing for another origin", async () => {
    const { url } = await start();
    const allowed = await fetch(`${url}/fleetlink/redeem`, {
      method: "OPTIONS",
      headers: {
        origin: "https://playground.example",
        "access-control-request-method": "POST",
        "access-control-request-private-network": "true",
      },
    });
    expect(allowed.status).toBe(204);
    expect(Object.fromEntries(allowed.headers)).toMatchObject({
      "access-control-allow-origin": "https://playground.example",
      vary: "Origin",
      "access-control-allow-methods": "GET, POST, OPTIONS",
      "access-control-allow-headers": "authorization, content-type, dpop, traceparent",
      "access-control-expose-headers": "www-authenticate, x-fleetlink-trace-id",
      "access-control-max-age": "600",
      "access-control-allow-private-network": "true",
    });

    const other = await fetch(`${url}/fleetlink/redeem`, {
      method: "OPTIONS",
      headers: {
        origin: "https://evil.example",
        "access-control-request-method": "POST",
        "access-control-request-private-network": "true",
      },
    });
    expect([...other.headers.keys()].filter((name) => name.startsWith("access-control-"))).toEqual(
      [],
    );

    const simple = await fetch(`${url}/.well-known/fleetlink`, {
      headers: { origin: "https://playground.example" },
    });
    expect(simple.headers.get("access-control-allow-origin")).toBe("https://playground.example");
    expect(simple.headers.get("access-control-allow-private-network")).toBeNull();
  });

  it("redeems through the authority with the proof and the request URL", async () => {
    const { url, pairing } = await start();
    const response = await fetch(`${url}/fleetlink/redeem`, {
      method: "POST",
      headers: { dpop: "proof-jwt", "content-type": "application/json", traceparent: CLIENT_TRACE },
      body: JSON.stringify({ secret: "good-secret", label: "phone" }),
    });
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({
      sessionId: "redeemed",
      accessToken: "access-token",
      tokenType: "DPoP",
      scopes: ["read"],
      expiresAt: 9e15,
    });
    expect(pairing.redeemCalls[0]).toMatchObject({
      secret: "good-secret",
      proof: "proof-jwt",
      method: "POST",
      url: `${url}/fleetlink/redeem`,
      label: "phone",
    });
    expect(pairing.redeemCalls[0]?.trace?.traceId).toBe(CLIENT_TRACE_ID);
  });

  it("answers failures with the error body, status, www-authenticate and trace id", async () => {
    const { url } = await start();
    const response = await fetch(`${url}/fleetlink/redeem`, {
      method: "POST",
      headers: { dpop: "proof-jwt" },
      body: JSON.stringify({ secret: "wrong" }),
    });
    expect(response.status).toBe(401);
    expect(response.headers.get("www-authenticate")).toBe('DPoP error="grant_invalid"');
    const body = (await response.json()) as { error: { code: string; traceId: string } };
    expect(body.error.code).toBe("grant_invalid");
    expect(body.error.traceId).toBe(response.headers.get("x-fleetlink-trace-id"));

    const notJson = await fetch(`${url}/fleetlink/redeem`, { method: "POST", body: "{" });
    expect(notJson.status).toBe(400);
    expect(((await notJson.json()) as { error: { code: string } }).error.code).toBe(
      "invalid_request",
    );

    const missing = await fetch(`${url}/nope`);
    expect(missing.status).toBe(404);
    expect(((await missing.json()) as { error: { code: string } }).error.code).toBe("not_found");

    const huge = await fetch(`${url}/fleetlink/redeem`, {
      method: "POST",
      body: "x".repeat(1024 * 1024 + 1),
    });
    expect(huge.status).toBe(400);
  });

  it("rate-limits redeem per client address and window", async () => {
    const clock = fakeClock();
    const { endpoint } = await start({ clock, redeemLimit: { max: 2, windowMs: 60_000 } });
    const redeem = (clientAddress: string) =>
      endpoint.fetch(
        new Request("http://127.0.0.1/fleetlink/redeem", {
          method: "POST",
          body: JSON.stringify({ secret: "wrong" }),
        }),
        { clientAddress },
      );
    expect((await redeem("a")).status).toBe(401);
    expect((await redeem("a")).status).toBe(401);
    const limited = await redeem("a");
    expect(limited.status).toBe(429);
    expect(((await limited.json()) as { error: { code: string } }).error.code).toBe("rate_limited");
    expect((await redeem("b")).status).toBe(401);
    clock.advance(60_000);
    expect((await redeem("a")).status).toBe(401);
  });

  it("keys the public redeem limit on CF-Connecting-IP when cloudflared is the loopback peer", async () => {
    const clock = fakeClock();
    const { endpoint } = await start({ clock, redeemLimit: { max: 1, windowMs: 60_000 } });
    const redeem = (clientAddress: string, client?: string) =>
      endpoint.fetch(
        new Request("http://127.0.0.1/fleetlink/redeem", {
          method: "POST",
          headers: client ? { "cf-connecting-ip": client } : {},
          body: JSON.stringify({ secret: "wrong" }),
        }),
        { clientAddress, exposure: "public" },
      );
    expect((await redeem("127.0.0.1", "203.0.113.1")).status).not.toBe(429);
    expect((await redeem("127.0.0.1", "203.0.113.2")).status).not.toBe(429);
    expect((await redeem("127.0.0.1", "203.0.113.1")).status).toBe(429);
    expect((await redeem("::ffff:127.0.0.1", "203.0.113.2")).status).toBe(429);
    // A peer that is not loopback is the client itself, whatever header it sends.
    expect((await redeem("198.51.100.7", "203.0.113.3")).status).not.toBe(429);
    expect((await redeem("198.51.100.7", "203.0.113.4")).status).toBe(429);
  });

  it("bounds the redeem limiter: past 1024 clients in a window, new ones wait for the next", async () => {
    const clock = fakeClock();
    const { endpoint } = await start({ clock, redeemLimit: { max: 1, windowMs: 60_000 } });
    const redeem = (clientAddress: string) =>
      endpoint.fetch(
        new Request("http://127.0.0.1/fleetlink/redeem", { method: "POST", body: "{}" }),
        { clientAddress },
      );
    for (let i = 0; i < 1024; i += 1)
      expect((await redeem(`10.0.${i >> 8}.${i & 255}`)).status).not.toBe(429);
    expect((await redeem("10.9.9.9")).status).toBe(429);
    clock.advance(60_000);
    expect((await redeem("10.9.9.9")).status).not.toBe(429);
  });

  it("issues a ticket to an authenticated session, and only on a private listener", async () => {
    const { url, endpoint } = await start();
    const response = await fetch(`${url}/fleetlink/ticket`, {
      method: "POST",
      headers: { authorization: "DPoP s1", dpop: "proof" },
    });
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({
      ticket: expect.stringMatching(/^ticket-/),
      expiresAt: 1,
    });

    const unauthenticated = await fetch(`${url}/fleetlink/ticket`, { method: "POST" });
    expect(unauthenticated.status).toBe(401);
    expect(unauthenticated.headers.get("www-authenticate")).toBe('DPoP error="missing_proof"');

    const publicTicket = await endpoint.fetch(
      new Request("http://127.0.0.1/fleetlink/ticket", {
        method: "POST",
        headers: { authorization: "DPoP s1", dpop: "proof" },
      }),
      { exposure: "public" },
    );
    expect(publicTicket.status).toBe(404);
  });

  it("records a machine span under the caller's traceparent", async () => {
    const recorder = memoryRecorder();
    const { url } = await start({ trace: recorder });
    const response = await fetch(`${url}/.well-known/fleetlink`, {
      headers: { traceparent: CLIENT_TRACE },
    });
    expect(response.headers.get("x-fleetlink-trace-id")).toBe(CLIENT_TRACE_ID);
    expect(recorder.spans).toContainEqual(
      expect.objectContaining({
        traceId: CLIENT_TRACE_ID,
        parentId: CLIENT_SPAN_ID,
        hop: "machine",
        name: "machine.descriptor",
        code: "ok",
      }),
    );
  });

  it("refuses reserved handler names and non-loopback listeners", async () => {
    const base = {
      pairing: fakePairing(),
      log: createEventLog(),
      snapshot: () => undefined,
      scopesFor: () => [],
    };
    expect(() => createMachineEndpoint({ ...base, handlers: { subscribe: () => 1 } })).toThrow(
      FleetlinkError,
    );
    const endpoint = createMachineEndpoint({ ...base, handlers: {} });
    await expect(endpoint.listen({ host: "0.0.0.0" })).rejects.toMatchObject({
      code: "origin_not_loopback",
    });
    await endpoint.close();
  });

  it("rejects oversized POST bodies on the Node listener and keeps serving afterwards", async () => {
    const { url } = await start();
    const oversized = "x".repeat(DEFAULTS.maxFrameBytes + 1024);
    const rejected = await fetch(`${url}/fleetlink/redeem`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: oversized,
    });
    expect(rejected.status).toBe(400);
    expect(await rejected.json()).toMatchObject({
      error: { code: "invalid_request", message: "The body is too large." },
    });

    const healthy = await fetch(`${url}/.well-known/fleetlink`);
    expect(healthy.status).toBe(200);
  });
});

describe("machine endpoint sockets", () => {
  it("admits a socket with a ticket once and says hello", async () => {
    const { pairing, wsUrl, log } = await start();
    const ticket = pairing.ticketFor("s1");
    const client = new TestClient(wsUrl(ticket));
    expect(await client.next()).toMatchObject({
      t: "hello",
      v: 1,
      epoch: log.epoch,
      sessionId: "s1",
      scopes: ["read", "send"],
      machine: "machine-thumbprint",
      heartbeatMs: 15_000,
    });

    const reused = new TestClient(wsUrl(ticket));
    expect(await reused.closed).toEqual({
      code: CLOSE_CODES.unauthorized,
      reason: "ticket_invalid",
    });
    expect(reused.frames).toEqual([]);
    const missing = new TestClient(wsUrl());
    expect(await missing.closed).toEqual({ code: 4401, reason: "ticket_invalid" });
    const unknown = new TestClient(wsUrl("made-up"));
    expect(await unknown.closed).toEqual({ code: 4401, reason: "ticket_invalid" });
  });

  it("forgets a socket refused before acceptSocket returns", async () => {
    const { endpoint, url } = await start();
    let closed = false;
    let checksAfterClose = 0;
    endpoint.acceptSocket(
      {
        get readyState() {
          if (closed) checksAfterClose++;
          return closed ? 3 : 1;
        },
        send() {},
        close() {
          closed = true;
        },
        addEventListener() {},
      },
      new Request(`${url}/fleetlink/ws`),
    );
    expect(closed).toBe(true);
    await endpoint.close();
    expect(checksAfterClose).toBe(0);
  });

  it("does not start a heartbeat when admission finishes after shutdown", async () => {
    const clock = fakeClock();
    const delays: number[] = [];
    const { pairing, endpoint, wsUrl } = await start({
      clock: {
        ...clock,
        setTimeout(callback, ms) {
          delays.push(ms);
          return clock.setTimeout(callback, ms);
        },
      },
    });
    const started = Promise.withResolvers<void>();
    const finish = Promise.withResolvers<void>();
    const consume = pairing.consumeTicket.bind(pairing);
    pairing.consumeTicket = async (ticket) => {
      started.resolve();
      await finish.promise;
      return consume(ticket);
    };
    const client = new TestClient(wsUrl(pairing.ticketFor("s1")));
    await started.promise;
    await endpoint.close();
    await client.closed;
    finish.resolve();
    await tick();
    expect(delays).toEqual([]);
  });

  it("sends a snapshot, then live events", async () => {
    const { client: open, log } = await start();
    log.append("t", "one");
    const client = await open();
    client.request("1", "subscribe", { topic: "t" });
    expect(await client.next()).toMatchObject({
      t: "res",
      id: "1",
      ok: true,
      result: { topic: "t", mode: "snapshot", head: 1 },
    });
    expect(await client.next()).toMatchObject({
      t: "snapshot",
      topic: "t",
      seq: 1,
      data: { topic: "t", head: 1 },
    });
    log.append("t", "two");
    expect(await client.next()).toMatchObject({ t: "event", topic: "t", seq: 2, data: "two" });

    client.request("2", "subscribe", { topic: "missing" });
    expect((await client.response("2")).error).toMatchObject({ code: "not_found" });
  });

  it("replays from a cursor with no gap and no duplicate while events keep coming", async () => {
    const { client: open, log, pairing } = await start();
    for (let i = 1; i <= 100; i++) log.append("t", i);
    const client = await open();
    const total = 400;
    let appending = true;
    pairing.checkDelay = async () => {
      for (let i = 0; i < 5; i++) await tick();
    };
    const appender = (async () => {
      while (log.head("t") < total) {
        log.append("t", log.head("t") + 1);
        if (log.head("t") % 7 === 0) await tick();
      }
      appending = false;
    })();
    client.request("1", "subscribe", { topic: "t", from: 30, epoch: log.epoch });
    const res = await client.response("1");
    expect(res.result).toMatchObject({ topic: "t", mode: "replay" });
    await appender;
    expect(appending).toBe(false);
    const seqs: number[] = [];
    while (seqs.at(-1) !== total) {
      const frame = await client.next();
      expect(frame.t).toBe("event");
      seqs.push(frame.seq as number);
    }
    expect(seqs).toEqual(Array.from({ length: total - 30 }, (_, i) => 31 + i));
  });

  it.each([1, 3])(
    "keeps the replay in order when listeners append before delivery (capacity %i)",
    async (capacity) => {
      const log = createEventLog({ capacity });
      log.subscribe("t", (event) => {
        if (event.seq === 2) log.append("t", "third");
      });
      log.append("t", "first");
      const { client: open } = await start({
        log,
        trace: {
          byTrace: () => [],
          record(span) {
            if (span.name === "machine.request") log.append("t", "second");
          },
        },
      });
      const client = await open();
      client.request("1", "subscribe", { topic: "t", from: 0 });
      expect((await client.response("1")).result).toMatchObject({ mode: "replay" });
      expect(await client.next()).toMatchObject({ t: "event", seq: 1, data: "first" });
      expect(await client.next()).toMatchObject({ t: "event", seq: 2, data: "second" });
      expect(await client.next()).toMatchObject({ t: "event", seq: 3, data: "third" });
    },
  );

  it("rejects a snapshot missing evicted events but fills a replayable snapshot", async () => {
    const log = createEventLog({ maxIdleTopics: 1 });
    log.append("t", "one");
    log.append("other", null);
    let seq = 0;
    const { client: open } = await start({ log, snapshot: () => ({ data: "state", seq }) });
    const client = await open();
    client.request("1", "subscribe", { topic: "t", from: 0 });
    expect((await client.response("1")).error).toMatchObject({ code: "handler_error" });

    seq = 1;
    log.append("t", "two");
    client.request("2", "subscribe", { topic: "t" });
    await client.response("2");
    expect(await client.next()).toMatchObject({ t: "snapshot", seq: 1 });
    expect(await client.next()).toMatchObject({ t: "event", seq: 2 });
  });

  it("follows a slow snapshot with exactly the events appended while it ran", async () => {
    const log = createEventLog();
    let release: (() => void) | undefined;
    const { client: open } = await start({
      log,
      snapshot: async (topic) => {
        const head = log.head(topic);
        await new Promise<void>((resolve) => (release = resolve));
        return { data: "state", seq: head };
      },
    });
    for (let i = 1; i <= 10; i++) log.append("t", i);
    const client = await open();
    client.request("1", "subscribe", { topic: "t" });
    while (!release) await tick();
    for (let i = 11; i <= 25; i++) log.append("t", i);
    release();
    await client.response("1");
    expect(await client.next()).toMatchObject({ t: "snapshot", seq: 10 });
    log.append("t", 26);
    const seqs: number[] = [];
    while (seqs.at(-1) !== 26) seqs.push((await client.next()).seq as number);
    expect(seqs).toEqual(Array.from({ length: 16 }, (_, i) => 11 + i));
  });

  it("answers a cursor older than the log with a gap and a fresh snapshot", async () => {
    const log = createEventLog({ capacity: 10 });
    const { client: open } = await start({ log });
    for (let i = 1; i <= 30; i++) log.append("t", i);
    const client = await open();
    client.request("1", "subscribe", { topic: "t", from: 5, epoch: log.epoch });
    expect((await client.next()).result).toEqual({ topic: "t", mode: "gap", head: 30 });
    expect(await client.next()).toMatchObject({
      t: "gap",
      topic: "t",
      from: 5,
      oldest: 21,
      head: 30,
    });
    expect(await client.next()).toMatchObject({ t: "snapshot", topic: "t", seq: 30 });
    log.append("t", 31);
    expect(await client.next()).toMatchObject({ t: "event", seq: 31 });
  });

  it("answers a cursor from another epoch with a gap even when the seq is held", async () => {
    const { client: open, log } = await start();
    for (let i = 1; i <= 3; i++) log.append("t", i);
    const client = await open();
    client.request("1", "subscribe", { topic: "t", from: 2, epoch: "old-epoch" });
    expect((await client.next()).result).toMatchObject({ mode: "gap" });
    expect(await client.next()).toMatchObject({ t: "gap", from: 2, oldest: 1, head: 3 });
    expect(await client.next()).toMatchObject({ t: "snapshot", seq: 3 });
  });

  it.each(["unsubscribe", "subscribe"])(
    "discards a slow snapshot after a later %s",
    async (method) => {
      const started = Promise.withResolvers<void>();
      const finish = Promise.withResolvers<void>();
      const { client: open, log } = await start({
        snapshot: async () => {
          started.resolve();
          await finish.promise;
          return { data: "stale" };
        },
      });
      const client = await open();
      client.request("1", "subscribe", { topic: "t" });
      await started.promise;
      client.request(
        "2",
        method,
        method === "subscribe" ? { topic: "t", from: 0 } : { topic: "t" },
      );
      expect((await client.response("2")).ok).toBe(true);
      finish.resolve();
      await client.response("1");
      log.append("t", "current");
      client.send({ t: "ping", ts: 5 });
      if (method === "subscribe")
        expect(await client.next()).toMatchObject({ t: "event", data: "current" });
      expect(await client.next()).toEqual({ t: "pong", ts: 5 });
    },
  );

  it("stops sending a topic after unsubscribe", async () => {
    const { client: open, log } = await start();
    const client = await open();
    client.request("1", "subscribe", { topic: "t" });
    await client.until((frame) => frame.t === "snapshot");
    client.request("2", "unsubscribe", { topic: "t" });
    expect((await client.response("2")).result).toEqual({ topic: "t" });
    log.append("t", "after");
    client.send({ t: "ping", ts: 5 });
    expect(await client.next()).toEqual({ t: "pong", ts: 5 });
  });

  it("checks scopes before subscriptions and requests", async () => {
    const { client: open, pairing } = await start({
      handlers: { send: () => "sent" },
      scopesFor: (action) =>
        action.kind === "subscribe" ? ["read"] : action.method === "send" ? ["send"] : [],
    });
    pairing.addSession("reader", ["read"]);
    const client = await open("reader");
    client.request("1", "send", { text: "hi" });
    const refused = await client.response("1");
    expect(refused).toMatchObject({
      ok: false,
      error: { code: "insufficient_scope", traceId: CLIENT_TRACE_ID },
    });
    client.request("2", "subscribe", { topic: "t" });
    expect((await client.response("2")).ok).toBe(true);
  });

  it("answers handler results, unknown methods and handler failures with coded errors", async () => {
    const recorder = memoryRecorder();
    let seen: RequestContext | undefined;
    const { client: open } = await start({
      trace: recorder,
      handlers: {
        echo: (params, context) => {
          seen = context;
          return { params };
        },
        broken: () => {
          throw new Error("secret detail");
        },
        coded: async () => {
          throw new FleetlinkError("not_found", "No such agent.");
        },
      },
    });
    const client = await open();
    client.request("1", "echo", { a: 1 });
    const ok = await client.response("1");
    expect(ok).toMatchObject({ ok: true, result: { params: { a: 1 } } });
    expect(seen?.session.sessionId).toBe("s1");
    expect(seen?.trace.traceId).toBe(CLIENT_TRACE_ID);

    const machineSpan = recorder.spans.find((span) => span.name === "machine.request");
    const handlerSpan = recorder.spans.find((span) => span.name === "handler.echo");
    expect(machineSpan).toMatchObject({ hop: "machine", parentId: CLIENT_SPAN_ID, code: "ok" });
    expect(handlerSpan).toMatchObject({ hop: "handler", parentId: machineSpan?.spanId });
    expect(seen?.trace.spanId).toBe(handlerSpan?.spanId);
    expect(ok.trace).toBe(`00-${CLIENT_TRACE_ID}-${machineSpan?.spanId}-01`);

    client.request("2", "nope");
    expect((await client.response("2")).error).toMatchObject({
      code: "unknown_method",
      traceId: CLIENT_TRACE_ID,
    });
    client.request("3", "broken");
    const broken = await client.response("3");
    expect(broken.error).toMatchObject({ code: "handler_error", traceId: CLIENT_TRACE_ID });
    expect(JSON.stringify(broken)).not.toContain("secret detail");
    client.request("4", "coded");
    expect((await client.response("4")).error).toMatchObject({
      code: "not_found",
      message: "No such agent.",
    });

    client.request("5", "trace.get", { traceId: CLIENT_TRACE_ID });
    const spans = (await client.response("5")).result as { spans: { name: string }[] };
    expect(spans.spans.map((span) => span.name)).toContain("handler.echo");
  });

  it("sends a host's own code unchanged and puts it on the handler span", async () => {
    const recorder = memoryRecorder();
    const { client: open } = await start({
      trace: recorder,
      handlers: {
        busy: () => {
          throw new FleetlinkError("host:session_busy", "The session is busy.");
        },
        broken: () => {
          throw new Error("/home/someone/secret");
        },
        malformed: () => {
          throw new FleetlinkError("host:Not a code", "x");
        },
      },
    });
    const client = await open();
    client.request("3", "malformed");
    expect((await client.response("3")).error).toMatchObject({ code: "handler_error" });
    client.request("1", "busy");
    expect((await client.response("1")).error).toEqual({
      code: "host:session_busy",
      message: "The session is busy.",
      traceId: CLIENT_TRACE_ID,
    });
    expect(recorder.spans.find((span) => span.name === "handler.busy")?.code).toBe(
      "host:session_busy",
    );
    client.request("2", "broken");
    const broken = await client.response("2");
    expect(broken.error).toEqual({
      code: "handler_error",
      message: "handler_error",
      traceId: CLIENT_TRACE_ID,
    });
    expect(recorder.spans.find((span) => span.name === "handler.broken")?.code).toBe(
      "handler_error",
    );
  });

  it("does not start a handler if the request expired during the session check", async () => {
    const clock = fakeClock();
    const check = Promise.withResolvers<void>();
    let calls = 0;
    const { client: open, pairing } = await start({ clock, handlers: { count: () => ++calls } });
    const client = await open();
    pairing.checkDelay = () => check.promise;
    client.request("1", "count", undefined, 3_000);
    client.send({ t: "ping", ts: 1 });
    expect(await client.next()).toEqual({ t: "pong", ts: 1 });
    clock.advance(2_000);
    expect((await client.response("1")).error).toMatchObject({ code: "deadline_exceeded" });
    check.resolve();
    await tick();
    expect(calls).toBe(0);
  });

  it("stops buffering events at the deadline even if the snapshot never returns", async () => {
    const clock = fakeClock();
    const log = createEventLog();
    const started = Promise.withResolvers<void>();
    let delivered = 0;
    const { client: open } = await start({
      clock,
      log: {
        ...log,
        subscribe: (topic, listener) =>
          log.subscribe(topic, (event) => {
            delivered++;
            listener(event);
          }),
      },
      snapshot: () => {
        started.resolve();
        return new Promise(() => {});
      },
    });
    const client = await open();
    client.request("1", "subscribe", { topic: "t" }, 3_000);
    await started.promise;
    log.append("t", "before");
    clock.advance(2_000);
    expect((await client.response("1")).error).toMatchObject({ code: "deadline_exceeded" });
    log.append("t", "after");
    expect(delivered).toBe(1);
  });

  it("ends a hanging request at the machine deadline, a second before the client's timeout", async () => {
    const clock = fakeClock();
    const recorder = memoryRecorder();
    let signal: AbortSignal | undefined;
    const { client: open } = await start({
      clock,
      trace: recorder,
      handlers: {
        hang: (_params, context) => {
          signal = context.signal;
          expect(context.deadline).toBe(clock.now() + 2_000);
          return new Promise(() => {});
        },
      },
    });
    const client = await open();
    client.request("1", "hang", undefined, 3_000);
    while (!signal) await tick();
    clock.advance(1_999);
    client.send({ t: "ping", ts: 1 });
    expect(await client.next()).toEqual({ t: "pong", ts: 1 });
    expect(signal.aborted).toBe(false);
    clock.advance(1);
    expect(await client.next()).toMatchObject({
      t: "res",
      id: "1",
      ok: false,
      error: { code: "deadline_exceeded", traceId: CLIENT_TRACE_ID },
    });
    expect(signal.aborted).toBe(true);
    expect(recorder.spans).toContainEqual(
      expect.objectContaining({ name: "machine.request", code: "deadline_exceeded" }),
    );
    expect(recorder.spans).toContainEqual(
      expect.objectContaining({ name: "handler.hang", code: "deadline_exceeded" }),
    );
  });

  it("closes every socket of a revoked session and leaves the others open", async () => {
    const { client: open, pairing } = await start();
    pairing.addSession("s2", ["read"]);
    const first = await open("s1");
    const second = await open("s1");
    const other = await open("s2");
    await pairing.revoke("s1");
    expect(await first.closed).toEqual({ code: CLOSE_CODES.revoked, reason: "session_revoked" });
    expect(await second.closed).toEqual({ code: 4403, reason: "session_revoked" });
    other.send({ t: "ping", ts: 2 });
    expect(await other.next()).toEqual({ t: "pong", ts: 2 });
  });

  it("refuses a request once the session is gone and closes with the revoked code", async () => {
    const { client: open, pairing } = await start();
    const client = await open();
    // Revoked behind the endpoint's back: no event, only the per-request check sees it.
    pairing.checkDelay = async () => {
      throw new FleetlinkError("session_revoked");
    };
    client.request("1", "subscribe", { topic: "t" });
    expect((await client.response("1")).error).toMatchObject({ code: "session_revoked" });
    expect(await client.closed).toEqual({ code: 4403, reason: "session_revoked" });
  });

  it("closes on a frame that does not parse", async () => {
    const { client: open } = await start();
    const client = await open();
    client.send("{not json");
    expect(await client.closed).toEqual({ code: CLOSE_CODES.badFrame, reason: "bad_frame" });
  });

  it("pings on the heartbeat and closes a socket that stays silent", async () => {
    const clock = fakeClock();
    const { client: open } = await start({ clock, heartbeatMs: 1_000 });
    const client = await open();
    clock.advance(1_000);
    expect(await client.next()).toEqual({ t: "ping", ts: clock.now() });
    clock.advance(1_000);
    await client.next();
    clock.advance(1_000);
    expect(await client.closed).toEqual({ code: CLOSE_CODES.goingAway, reason: "timeout" });
  });

  it("gives trace.get a session's own traces, with spans that end later, and no other's", async () => {
    const recorder = memoryRecorder();
    let finish!: () => void;
    const { client: open, pairing } = await start({
      trace: recorder,
      handlers: {
        echo: (params, context) => {
          const late = startSpan(recorder, { parent: context.trace, hop: "handler", name: "late" });
          finish = () => late.end("ok");
          return params;
        },
      },
    });
    pairing.addSession("s2", ["read"]);
    const owner = await open("s1");
    const other = await open("s2");
    owner.request("1", "echo", 1);
    await owner.response("1");
    finish();
    owner.request("2", "trace.get", { traceId: CLIENT_TRACE_ID });
    const names = ((await owner.response("2")).result as { spans: Span[] }).spans.map(
      (s) => s.name,
    );
    expect(names).toEqual(expect.arrayContaining(["machine.request", "handler.echo", "late"]));
    // Sending a request under the learned trace id does not make it the other session's.
    other.request("3", "trace.get", { traceId: CLIENT_TRACE_ID });
    expect((await other.response("3")).result).toEqual({ spans: [] });
  });

  it("closes at a session expiry past 2^31 ms with steps the timer can take", async () => {
    const real = fakeClock();
    const delays: number[] = [];
    const clock = {
      ...real,
      setTimeout: (callback: () => void, ms: number) => {
        delays.push(ms);
        return real.setTimeout(callback, ms);
      },
    };
    const { client: open, pairing } = await start({ clock, heartbeatMs: 40 * 86_400_000 });
    Object.assign(pairing.addSession("long", ["read"]), {
      expiresAt: clock.now() + 30 * 86_400_000,
    });
    const client = await open("long");
    real.advance(30 * 86_400_000 - 1);
    expect(client.socket.readyState).toBe(WebSocket.OPEN);
    real.advance(1);
    expect(await client.closed).toEqual({ code: CLOSE_CODES.revoked, reason: "session_invalid" });
    expect(Math.max(...delays.filter((ms) => ms < 40 * 86_400_000))).toBeLessThanOrEqual(
      2 ** 31 - 1,
    );
  });

  it("keeps working when the span recorder throws", async () => {
    const recorder: SpanRecorder = throwingRecorder;
    const { client: open, url } = await start({ trace: recorder, handlers: { echo: (p) => p } });
    expect((await fetch(`${url}/.well-known/fleetlink`)).status).toBe(200);
    const client = await open();
    client.request("1", "echo", 7);
    expect((await client.response("1")).result).toBe(7);
    client.request("2", "trace.get", { traceId: CLIENT_TRACE_ID });
    expect((await client.response("2")).result).toEqual({ spans: [] });
  });

  it("closes sockets with going away when the endpoint closes", async () => {
    const { client: open, endpoint } = await start();
    const client = await open();
    await endpoint.close();
    expect((await client.closed).code).toBe(CLOSE_CODES.goingAway);
  });

  it("bounds trace ownership globally across sessions and forgets revoked sessions", () => {
    const owners = createTraceOwners(undefined);
    for (let s = 0; s < 700; s++) {
      const sid = `s-${s}`;
      for (let t = 0; t < 30; t++) {
        owners.claim(sid, `${s}-${t}`);
      }
    }
    expect(owners.owns("s-0", "0-0")).toBe(false);
    expect(owners.owns("s-699", "699-29")).toBe(true);
    owners.forget?.("s-699");
    expect(owners.owns("s-699", "699-29")).toBe(false);
  });
});

// Security review: each test names an attack. A failing test is a weakness that is still open; a
// passing one is an attack the library withstands that no other test proves.
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Duplex } from "node:stream";
import { afterEach, describe, expect, it } from "vite-plus/test";
import {
  openChannel,
  type Channel,
  type EnvelopeAcceptFrame,
  type SealedFrame,
} from "../src/envelope/index.ts";
import {
  createKeyPair,
  createProof,
  createReplayGuard,
  verifyProof,
} from "../src/identity/index.ts";
import { createPairingAuthority, filePairingStore } from "../src/pairing/index.ts";
import { fromBase64Url, toBase64Url } from "../src/shared/encoding.ts";
import { FleetlinkError } from "../src/shared/errors.ts";
import type { StreamFrame } from "../src/shared/frames.ts";
import type { Span } from "../src/shared/trace.ts";
import {
  createEventLog,
  createMachineEndpoint,
  type MachineEndpoint,
  type MachineEndpointOptions,
} from "../src/stream/index.ts";
import { acceptWebSocket } from "../src/stream/websocket.ts";
import { createTunnelAllocator, memoryTunnelStore } from "../src/tunnels/index.ts";
import { startFakeCloudflare } from "./helpers/fake-cloudflare.ts";
import {
  fakeClock,
  fakePairing,
  memoryRecorder,
  RawClient,
  TestClient,
  upgradeLines,
  type FakePairing,
} from "./stream-helpers.ts";

const [machineKey, device] = await Promise.all([
  createKeyPair({ extractable: true }),
  createKeyPair(),
]);

const cleanups: Array<() => Promise<unknown> | void> = [];
afterEach(async () => {
  for (const client of RawClient.opened) client.socket.destroy();
  RawClient.opened.clear();
  for (const cleanup of cleanups.splice(0).reverse()) await cleanup();
});

function endpointFor(
  pairing: FakePairing,
  overrides: Partial<MachineEndpointOptions> = {},
): MachineEndpoint {
  const endpoint = createMachineEndpoint({
    log: createEventLog(),
    snapshot: () => ({ data: null }),
    handlers: {},
    scopesFor: () => [],
    ...overrides,
    pairing,
  });
  cleanups.push(() => endpoint.close());
  return endpoint;
}

async function privateHarness(overrides: Partial<MachineEndpointOptions> = {}) {
  const pairing = fakePairing();
  const endpoint = endpointFor(pairing, overrides);
  const listener = await endpoint.listen();
  const ws = `${listener.url.replace("http", "ws")}/fleetlink/ws`;
  const client = async (sessionId: string) => {
    const opened = new TestClient(`${ws}?ticket=${pairing.ticketFor(sessionId)}`);
    expect((await opened.next()).t).toBe("hello");
    cleanups.push(() => opened.close());
    return opened;
  };
  return { pairing, endpoint, listener, client };
}

/** A public listener with the real envelope: the fake authority signs with the machine key. */
async function publicHarness(overrides: Partial<MachineEndpointOptions> = {}) {
  const pairing = fakePairing();
  pairing.addSession("s1", ["read"]);
  Object.assign(pairing, {
    machineKey,
    machineThumbprint: machineKey.thumbprint,
    async verifySession({ sessionId, thumbprint }: { sessionId: string; thumbprint: string }) {
      if (thumbprint !== device.thumbprint) throw new FleetlinkError("session_invalid");
      return pairing.checkSession(sessionId);
    },
  });
  const endpoint = endpointFor(pairing, overrides);
  const listener = await endpoint.listen({ exposure: "public" });
  return { endpoint, listener, wsUrl: `${listener.url.replace("http", "ws")}/fleetlink/ws` };
}

async function sealedClient(wsUrl: string): Promise<{ client: TestClient; channel: Channel }> {
  const client = new TestClient(wsUrl);
  cleanups.push(() => client.close());
  await new Promise((resolve) => client.socket.addEventListener("open", resolve));
  const channel = await openChannel({
    key: device,
    machineJwk: machineKey.publicJwk,
    sessionId: "s1",
    exchange: async (open) => {
      client.send(open);
      return (await client.next()) as unknown as EnvelopeAcceptFrame;
    },
  });
  return { client, channel };
}

const readSealed = async (client: TestClient, channel: Channel) =>
  (await channel.open((await client.next()) as unknown as SealedFrame)) as StreamFrame &
    Record<string, unknown>;

/** A client frame, masked as RFC 6455 requires. */
function clientFrame(opcode: number, payload: Uint8Array): Buffer {
  const length = payload.byteLength;
  const header = Buffer.alloc(length < 126 ? 2 : length < 65_536 ? 4 : 10);
  header[0] = 0x80 | opcode;
  if (length < 126) header[1] = 0x80 | length;
  else if (length < 65_536) {
    header[1] = 0x80 | 126;
    header.writeUInt16BE(length, 2);
  } else {
    header[1] = 0x80 | 127;
    header.writeBigUInt64BE(BigInt(length), 2);
  }
  const mask = Buffer.from([7, 1, 9, 3]);
  const body = Buffer.from(payload);
  for (let i = 0; i < body.byteLength; i++) body[i] = (body[i] ?? 0) ^ (mask[i % 4] ?? 0);
  return Buffer.concat([header, mask, body]);
}

const SOCKET_OPTIONS = { maxPayload: 1 << 20, tooBig: { code: 1009, reason: "too_big" } };
const WS_KEY = "dGhlIHNhbXBsZSBub25jZQ==";
const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

describe("security: weaknesses", () => {
  it("[high] refuses a captured ticket request replayed after the machine restarts", async () => {
    // A captured token + DPoP proof replayed to a restarted machine within 300 s mints a ticket;
    // freshness must survive a restart (persisted jti store or proofs older than boot refused).
    const dir = await mkdtemp(join(tmpdir(), "fleetlink-sec-"));
    cleanups.push(() => rm(dir, { recursive: true, force: true }));
    const path = join(dir, "pairing.json");
    const before = await createPairingAuthority({
      machineKey,
      store: await filePairingStore(path),
    });
    const grant = await before.createGrant({ scopes: ["read", "send"] });
    const redeemUrl = "http://127.0.0.1:4000/fleetlink/redeem";
    const { accessToken } = await before.redeem({
      secret: grant.secret,
      proof: await createProof({ key: device, method: "POST", url: redeemUrl }),
      method: "POST",
      url: redeemUrl,
    });
    const ticketUrl = "http://127.0.0.1:4000/fleetlink/ticket";
    const headers = {
      authorization: `DPoP ${accessToken}`,
      dpop: await createProof({ key: device, method: "POST", url: ticketUrl, accessToken }),
    };
    await before.authenticate(new Request(ticketUrl, { method: "POST", headers }));

    const after = await createPairingAuthority({ machineKey, store: await filePairingStore(path) });
    await expect(
      after.authenticate(new Request(ticketUrl, { method: "POST", headers })),
    ).rejects.toBeInstanceOf(FleetlinkError);
  });

  it("[medium] keeps a public socket open when the machine announces new endpoints", async () => {
    // setEndpoints sends a sealed `endpoints` frame the envelope refuses as bad_frame, so every
    // public device drops on each tunnel URL change; the device must open it as a stream frame.
    const { endpoint, wsUrl } = await publicHarness();
    const { client, channel } = await sealedClient(wsUrl);
    expect(await readSealed(client, channel)).toMatchObject({ t: "hello" });
    endpoint.setEndpoints([
      {
        route: "quick-tunnel",
        httpUrl: "https://moved.example",
        wsUrl: "wss://moved.example/fleetlink/ws",
        needsEnvelope: true,
      },
    ]);
    expect(await readSealed(client, channel)).toMatchObject({ t: "endpoints" });
  });

  it("[medium] does not let a read session fetch another session's request spans with trace.get", async () => {
    // A reader learns a writer's trace id from an event and reads the spans of that request;
    // trace.get must return only the caller's own spans (or need a scope).
    const recorder = memoryRecorder();
    const log = createEventLog();
    const { pairing, client } = await privateHarness({
      log,
      trace: recorder,
      handlers: {
        send: (params, context) => {
          log.append("chat", params, { trace: context.trace });
          return { sent: true };
        },
      },
      scopesFor: (action) =>
        action.kind === "subscribe" ? ["read"] : action.method === "send" ? ["send"] : [],
    });
    pairing.addSession("writer", ["read", "send"]);
    pairing.addSession("reader", ["read"]);
    const reader = await client("reader");
    reader.request("1", "subscribe", { topic: "chat" });
    await reader.until((frame) => frame.t === "snapshot");
    const writer = await client("writer");
    const writerTrace = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01";
    writer.send({
      t: "req",
      id: "2",
      method: "send",
      params: {},
      timeoutMs: 5_000,
      trace: writerTrace,
    });
    expect((await writer.response("2")).ok).toBe(true);
    const event = await reader.until((frame) => frame.t === "event");
    const traceId = String(event.trace).split("-")[1];
    expect(writerTrace).toContain(`-${traceId}-`);
    await sleep(20);
    reader.request("3", "trace.get", { traceId });
    const answer = (await reader.response("3")) as { ok: boolean; result?: { spans: Span[] } };
    expect(answer.ok ? answer.result?.spans : []).toEqual([]);
  });

  it("[medium] stops delivering events to a socket whose session has expired", async () => {
    // Expiry is checked only on the heartbeat tick, so events keep flowing for up to heartbeatMs
    // after the session ends; delivery must re-check expiry.
    const clock = fakeClock(Date.now());
    const log = createEventLog();
    const { pairing, client } = await privateHarness({ log, clock, heartbeatMs: 30_000 });
    Object.assign(pairing.addSession("short", ["read"]), { expiresAt: clock.now() + 1_000 });
    const socket = await client("short");
    socket.request("1", "subscribe", { topic: "t" });
    await socket.until((frame) => frame.t === "snapshot");
    clock.advance(2_000);
    log.append("t", "after expiry");
    await sleep(100);
    expect(socket.frames.some((frame) => frame.t === "event")).toBe(false);
  });

  it("[medium] refuses a descriptor request whose Host is not the machine's (DNS rebinding)", async () => {
    // A page on a rebound name reaches the loopback listener same-origin and reads the machine
    // key and endpoints; the listener must answer only Hosts it knows.
    const { listener } = await privateHarness();
    const port = listener.origin.port;
    const get = async (host: string) =>
      (
        await (
          await RawClient.open(port)
        ).handshake(["GET /.well-known/fleetlink HTTP/1.1", `Host: ${host}`, "Connection: close"])
      ).head;
    expect(await get(`127.0.0.1:${port}`)).toMatch(/^HTTP\/1\.1 200/);
    expect(await get(`rebind.attacker.example:${port}`)).not.toMatch(/^HTTP\/1\.1 200/);
  });

  it("[medium] keeps a pending public slot for a second client when one client opens many sockets", async () => {
    // One internet client (one CF-Connecting-IP) holds every pre-handshake slot for 10 s at a
    // time and locks every other device out; the cap must be per client too.
    const { listener } = await publicHarness({ maxPendingPublic: 4 });
    const port = listener.origin.port;
    const upgrade = async (ip: string) =>
      (
        await (
          await RawClient.open(port)
        ).handshake(upgradeLines(port, "/fleetlink/ws", [`CF-Connecting-IP: ${ip}`]))
      ).head;
    for (let i = 0; i < 4; i++) await upgrade("203.0.113.9");
    expect(await upgrade("198.51.100.7")).toMatch(/^HTTP\/1\.1 101/);
  });

  it("[medium] stops answering pings from a peer that never reads", async () => {
    // Pongs are written with no regard for socket.write's backpressure, so an unadmitted public
    // client that pings and never reads grows the machine's memory without bound.
    const peer = new Duplex({ read() {}, write() {} });
    const socket = await acceptWebSocket(peer, WS_KEY, new Uint8Array(0), SOCKET_OPTIONS);
    socket.addEventListener("message", () => {});
    const pings = Buffer.concat(
      Array.from({ length: 100 }, () => clientFrame(0x9, new Uint8Array(125))),
    );
    for (let i = 0; i < 200 && !peer.destroyed; i++) {
      peer.push(pings);
      await new Promise((resolve) => setImmediate(resolve));
    }
    expect(peer.destroyed || peer.writableLength <= 1 << 20).toBe(true);
  });

  it("[medium] reads a large frame sent in small chunks in linear time", async () => {
    // Every chunk copies the whole buffer, so a 1 MiB frame in 16-byte chunks costs O(n^2)
    // copying; 32 such public sockets pin a CPU.
    const peer = new Duplex({
      read() {},
      write(_chunk, _encoding, done) {
        done();
      },
    });
    const socket = await acceptWebSocket(peer, WS_KEY, new Uint8Array(0), SOCKET_OPTIONS);
    let received = 0;
    socket.addEventListener("message", (event) => {
      received = String(event.data).length;
    });
    const frame = clientFrame(0x1, new Uint8Array((1 << 20) - 1024).fill(0x61));
    const started = performance.now();
    for (let at = 0; at < frame.byteLength; at += 16)
      peer.emit("data", frame.subarray(at, at + 16));
    const elapsed = performance.now() - started;
    expect(received).toBe((1 << 20) - 1024);
    expect(elapsed).toBeLessThan(1_000);
  }, 60_000);

  it("[medium] holds an owner to its tunnel limit when two machines provision at once", async () => {
    // The limit check and the reservation are serialised per (owner, machine), not per owner, so
    // concurrent provisions for different machines all pass the count.
    const cf = await startFakeCloudflare();
    cleanups.push(() => cf.stop());
    const allocator = createTunnelAllocator({
      cloudflare: {
        accountId: cf.accountId,
        zoneId: cf.zoneId,
        apiToken: cf.apiToken,
        baseUrl: cf.baseUrl,
      },
      baseDomain: "tunnels.example.com",
      store: memoryTunnelStore(),
      maxPerOwner: 1,
    });
    const origin = { host: "127.0.0.1", port: 3773 };
    const results = await Promise.allSettled(
      ["machine-1", "machine-2", "machine-3"].map((machineId) =>
        allocator.provision({ owner: "owner-a", machineId, origin }),
      ),
    );
    expect(results.filter((result) => result.status === "fulfilled")).toHaveLength(1);
  });
});

describe("security: attacks that hold", () => {
  it("refuses a replay whose signature was made high-S (ECDSA malleability)", async () => {
    // Rewriting s to n - s gives a second valid signature; the replay guard keys on the key and jti,
    // so the malleated copy is still a replay.
    const url = "https://box.example/fleetlink/ticket";
    const guard = createReplayGuard();
    const proof = await createProof({ key: device, method: "POST", url });
    const [header, payload, signature] = proof.split(".") as [string, string, string];
    const raw = fromBase64Url(signature);
    const n = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
    const s = BigInt(`0x${Buffer.from(raw.subarray(32)).toString("hex")}`);
    const flipped = Buffer.from((n - s).toString(16).padStart(64, "0"), "hex");
    const malleated = `${header}.${payload}.${toBase64Url(new Uint8Array([...raw.subarray(0, 32), ...flipped]))}`;
    const outcome = async (candidate: string) => {
      const result = await verifyProof({ proof: candidate, method: "POST", url });
      if (!result.ok) return result.code;
      return (await guard.check(result)) ? "fresh" : "replayed";
    };
    expect(await outcome(proof)).toBe("fresh");
    expect(await outcome(malleated)).not.toBe("fresh");
  });

  it("refuses a proof whose htu differs by a trailing dot, scheme, port or encoded path", async () => {
    // The htu comparison must not treat look-alike URLs as the request's.
    const url = "https://box.example/fleetlink/ticket";
    for (const signedFor of [
      "https://box.example./fleetlink/ticket",
      "http://box.example/fleetlink/ticket",
      "https://box.example:8443/fleetlink/ticket",
      "https://box.example/fleetlink/%74icket",
      "https://box.example/fleetlink/ticket/",
      "https://box.example/fleetlink/Ticket",
    ]) {
      const proof = await createProof({ key: device, method: "POST", url: signedFor });
      const result = await verifyProof({ proof, method: "POST", url });
      expect(result.ok ? "accepted" : result.code, signedFor).toBe("url_mismatch");
      const proxied = await verifyProof({
        proof,
        method: "POST",
        url: "http://127.0.0.1:4000/fleetlink/ticket",
        acceptedOrigins: ["https://box.example"],
      });
      expect(proxied.ok ? "accepted" : proxied.code, signedFor).toBe("url_mismatch");
    }
  });

  it("answers prototype names as unknown methods and keeps such topics apart", async () => {
    // `__proto__`, `constructor` and `toString` must not reach Object.prototype as handlers.
    const { pairing, client } = await privateHarness({ handlers: { echo: () => "echo" } });
    pairing.addSession("s1", ["read"]);
    const socket = await client("s1");
    for (const [index, method] of [
      "__proto__",
      "constructor",
      "toString",
      "hasOwnProperty",
    ].entries()) {
      socket.request(String(index), method, {});
      expect(await socket.response(String(index))).toMatchObject({
        ok: false,
        error: { code: "unknown_method" },
      });
    }
    socket.request("topic", "subscribe", { topic: "__proto__" });
    expect((await socket.response("topic")).ok).toBe(true);
    expect(socket.socket.readyState).toBe(WebSocket.OPEN);
  });

  it("reflects no CORS grant for a null, suffix or prefix look-alike origin", async () => {
    // Only an exact allowed origin gets Access-Control-Allow-Origin.
    const { listener } = await privateHarness({ allowedOrigins: ["https://app.example"] });
    for (const origin of [
      "null",
      "https://app.example.evil.com",
      "https://evilapp.example",
      "http://app.example",
      "https://app.example:444",
    ]) {
      const response = await fetch(`${listener.url}/.well-known/fleetlink`, {
        headers: { origin },
      });
      expect(response.headers.get("access-control-allow-origin"), origin).toBeNull();
      const preflight = await fetch(`${listener.url}/fleetlink/ticket`, {
        method: "OPTIONS",
        headers: {
          origin,
          "access-control-request-method": "POST",
          "access-control-request-private-network": "true",
        },
      });
      expect(preflight.headers.get("access-control-allow-origin"), origin).toBeNull();
      expect(preflight.headers.get("access-control-allow-private-network"), origin).toBeNull();
    }
  });

  it("refuses a WebSocket upgrade from a look-alike origin on a private listener", async () => {
    // A page on another origin must not open the socket even with a valid ticket.
    const { pairing, listener } = await privateHarness({ allowedOrigins: ["https://app.example"] });
    pairing.addSession("s1", ["read"]);
    const port = listener.origin.port;
    const raw = await RawClient.open(port);
    const { head } = await raw.handshake(
      upgradeLines(port, `/fleetlink/ws?ticket=${pairing.ticketFor("s1")}`, [
        "Origin: https://app.example.evil.com",
      ]),
    );
    expect(head).not.toMatch(/^HTTP\/1\.1 101/);
  });
});

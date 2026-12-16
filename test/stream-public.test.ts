// A public listener: sealed redeem, no ticket route, and a socket that speaks only after the
// envelope handshake. The envelope itself is another layer, so a transparent fake stands in for it:
// these tests check what the endpoint does around it, not the cryptography.
import { afterEach, describe, expect, it, vi } from "vite-plus/test";
import { fromBase64Url, fromUtf8, toBase64Url, utf8 } from "../src/shared/encoding.ts";
import { FleetlinkError } from "../src/shared/errors.ts";
import type { SealedBox } from "../src/shared/wire.ts";
import {
  createEventLog,
  createMachineEndpoint,
  type MachineEndpoint,
} from "../src/stream/index.ts";
import {
  CLIENT_TRACE,
  fakeClock,
  fakePairing,
  TestClient,
  type FakeClock,
} from "./stream-helpers.ts";

const jwk = { kty: "EC", crv: "P-256", x: "eA", y: "eQ" } as const;
const box = (value: unknown): SealedBox => ({
  v: 1,
  epk: jwk,
  iv: "aXY",
  ct: toBase64Url(utf8(JSON.stringify(value))),
});
const unbox = (sealed: SealedBox): unknown => JSON.parse(fromUtf8(fromBase64Url(sealed.ct)));

vi.mock("../src/envelope/index.ts", () => ({
  async openSealed(_key: unknown, sealed: SealedBox) {
    return {
      bytes: fromBase64Url(sealed.ct),
      sealReply: async (bytes: Uint8Array) => ({ ...sealed, ct: toBase64Url(bytes) }),
    };
  },
  async acceptChannel(input: {
    open: { sessionId: string; nonce: string; iat: number; sig: string };
    authorize: (input: { sessionId: string; thumbprint: string }) => Promise<unknown>;
    fresh?: (input: { thumbprint: string; nonce: string; iat: number }) => Promise<boolean>;
  }) {
    if (input.open.sig !== "c2ln") throw new FleetlinkError("envelope_bad_signature");
    await input.authorize({ sessionId: input.open.sessionId, thumbprint: "device" });
    if (
      input.fresh &&
      !(await input.fresh({ thumbprint: "device", nonce: input.open.nonce, iat: input.open.iat }))
    )
      throw new FleetlinkError("proof_replayed");
    let sent = 0;
    let received = 0;
    return {
      accept: { t: "env-accept", v: 1, epk: jwk, nonce: "bQ", sig: "c2ln" },
      channel: {
        sessionId: input.open.sessionId,
        peerThumbprint: "device",
        seal: async (frame: unknown) => ({
          t: "sealed",
          n: sent++,
          d: toBase64Url(utf8(JSON.stringify(frame))),
        }),
        async open(frame: { n: number; d: string }) {
          if (frame.n !== received++) throw new FleetlinkError("envelope_replay");
          return JSON.parse(fromUtf8(fromBase64Url(frame.d)));
        },
      },
    };
  },
}));

const endpoints: MachineEndpoint[] = [];
afterEach(async () => {
  for (const endpoint of endpoints.splice(0)) await endpoint.close();
});

async function start(clock?: FakeClock) {
  const pairing = fakePairing();
  pairing.addSession("s1", ["read"]);
  const log = createEventLog();
  const endpoint = createMachineEndpoint({
    pairing,
    log,
    snapshot: () => ({ data: "state" }),
    handlers: {},
    scopesFor: () => [],
    endpoints: [
      {
        route: "test-tunnel",
        httpUrl: "https://box.example",
        wsUrl: "wss://box.example/fleetlink/ws",
        needsEnvelope: true,
      },
    ],
    ...(clock ? { clock } : {}),
  });
  endpoints.push(endpoint);
  const listener = await endpoint.listen({ exposure: "public" });
  return {
    pairing,
    log,
    endpoint,
    listener,
    wsUrl: `${listener.url.replace("http", "ws")}/fleetlink/ws`,
  };
}

const open = (nonce = "bm9uY2U", sig = "c2ln") => ({
  t: "env-open",
  v: 1,
  sessionId: "s1",
  client: jwk,
  epk: jwk,
  nonce,
  iat: 1,
  sig,
});

const sealed = (n: number, frame: unknown) => ({
  t: "sealed",
  n,
  d: toBase64Url(utf8(JSON.stringify(frame))),
});
const unseal = (frame: Record<string, unknown>) => {
  expect(frame.t).toBe("sealed");
  return JSON.parse(fromUtf8(fromBase64Url(frame.d as string))) as Record<string, unknown>;
};

describe("public listener", () => {
  it("serves its descriptor, refuses tickets and takes only a sealed redeem", async () => {
    const { listener, pairing } = await start();
    const descriptor = await fetch(`${listener.url}/.well-known/fleetlink`);
    expect(await descriptor.json()).toMatchObject({ exposure: "public" });
    const ticket = await fetch(`${listener.url}/fleetlink/ticket`, { method: "POST" });
    expect(ticket.status).toBe(404);

    const plain = await fetch(`${listener.url}/fleetlink/redeem`, {
      method: "POST",
      body: JSON.stringify({ secret: "good-secret" }),
    });
    expect(plain.status).toBe(400);
    expect(((await plain.json()) as { error: { code: string } }).error.code).toBe(
      "envelope_required",
    );

    const htu = "https://box.example/fleetlink/redeem";
    const response = await fetch(`${listener.url}/fleetlink/redeem`, {
      method: "POST",
      headers: { traceparent: CLIENT_TRACE },
      body: JSON.stringify({ sealed: box({ secret: "good-secret", proof: "jwt", htu }) }),
    });
    expect(response.status).toBe(200);
    const reply = (await response.json()) as { sealed: SealedBox };
    expect(unbox(reply.sealed)).toMatchObject({
      sessionId: "redeemed",
      accessToken: "access-token",
    });
    // The proof is checked for the path on the machine's own origins, not for the box's own claim.
    expect(pairing.redeemCalls[0]).toMatchObject({
      proof: "jwt",
      url: `${listener.url}/fleetlink/redeem`,
      acceptedOrigins: [listener.url, "https://box.example"],
      method: "POST",
    });

    const wrongPath = await fetch(`${listener.url}/fleetlink/redeem`, {
      method: "POST",
      body: JSON.stringify({
        sealed: box({ secret: "good-secret", proof: "jwt", htu: "https://box.example/other" }),
      }),
    });
    expect(wrongPath.status).toBe(400);
  });

  it("speaks only sealed frames after the envelope handshake", async () => {
    const { wsUrl, log } = await start();
    const client = new TestClient(wsUrl);
    await new Promise((resolve) => client.socket.addEventListener("open", resolve));
    client.send(open());
    expect(await client.next()).toMatchObject({ t: "env-accept", v: 1 });
    expect(unseal(await client.next())).toMatchObject({
      t: "hello",
      sessionId: "s1",
      epoch: log.epoch,
    });
    client.send(
      sealed(0, {
        t: "req",
        id: "1",
        method: "subscribe",
        params: { topic: "t" },
        timeoutMs: 5_000,
        trace: CLIENT_TRACE,
      }),
    );
    expect(unseal(await client.next())).toMatchObject({ t: "res", id: "1", ok: true });
    expect(unseal(await client.next())).toMatchObject({ t: "snapshot", topic: "t", data: "state" });
    log.append("t", "live");
    expect(unseal(await client.next())).toMatchObject({ t: "event", seq: 1, data: "live" });

    client.send({ t: "ping", ts: 1 });
    expect(await client.closed).toEqual({ code: 4400, reason: "envelope_required" });
  });

  it("closes on a plaintext frame before the handshake, a bad open or a replayed counter", async () => {
    const { wsUrl } = await start();
    const early = new TestClient(wsUrl);
    await new Promise((resolve) => early.socket.addEventListener("open", resolve));
    early.send({ t: "ping", ts: 1 });
    expect(await early.closed).toEqual({ code: 4400, reason: "envelope_required" });

    const forged = new TestClient(wsUrl);
    await new Promise((resolve) => forged.socket.addEventListener("open", resolve));
    forged.send(open("bm9uY2U", "YmFk"));
    expect(await forged.closed).toEqual({ code: 4401, reason: "envelope_bad_signature" });

    const replayed = new TestClient(wsUrl);
    await new Promise((resolve) => replayed.socket.addEventListener("open", resolve));
    replayed.send(open("b25jZQ"));
    await replayed.next();
    await replayed.next();
    replayed.send(sealed(1, { t: "ping", ts: 1 }));
    expect(await replayed.closed).toEqual({ code: 4400, reason: "envelope_replay" });

    const reusedNonce = new TestClient(wsUrl);
    await new Promise((resolve) => reusedNonce.socket.addEventListener("open", resolve));
    reusedNonce.send(open("b25jZQ"));
    expect(await reusedNonce.closed).toEqual({ code: 4401, reason: "proof_replayed" });
  });

  it("closes a socket with no envelope handshake after ten seconds", async () => {
    const clock = fakeClock();
    const { wsUrl } = await start(clock);
    const client = new TestClient(wsUrl);
    await new Promise((resolve) => client.socket.addEventListener("open", resolve));
    clock.advance(9_999);
    expect(client.socket.readyState).toBe(WebSocket.OPEN);
    clock.advance(1);
    expect(await client.closed).toEqual({ code: 4408, reason: "envelope_handshake_failed" });
  });
});

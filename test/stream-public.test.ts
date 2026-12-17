// A public listener: sealed redeem, no ticket route, and a socket that speaks only after the
// envelope handshake, with the real envelope on both ends.
import { afterEach, describe, expect, it } from "vite-plus/test";
import {
  openChannel,
  sealTo,
  type Channel,
  type EnvelopeAcceptFrame,
  type EnvelopeOpenFrame,
  type SealedFrame,
} from "../src/envelope/index.ts";
import { createKeyPair } from "../src/identity/index.ts";
import { fromUtf8, utf8 } from "../src/shared/encoding.ts";
import { FleetlinkError } from "../src/shared/errors.ts";
import type { StreamFrame } from "../src/shared/frames.ts";
import type { SealedBox } from "../src/shared/wire.ts";
import {
  createEventLog,
  createMachineEndpoint,
  type MachineEndpoint,
  type MachineEndpointOptions,
} from "../src/stream/index.ts";
import {
  CLIENT_TRACE,
  fakeClock,
  fakePairing,
  RawClient,
  TestClient,
  upgradeLines,
  type FakeClock,
} from "./stream-helpers.ts";

const [machineKey, device, stranger] = await Promise.all([
  createKeyPair(),
  createKeyPair(),
  createKeyPair(),
]);

const endpoints: MachineEndpoint[] = [];
afterEach(async () => {
  for (const endpoint of endpoints.splice(0)) await endpoint.close();
});

async function start(
  clock?: FakeClock,
  limits: Pick<
    MachineEndpointOptions,
    "maxPendingPublic" | "maxPendingPublicPerClient" | "handshakeTimeoutMs"
  > = {},
) {
  const pairing = fakePairing();
  pairing.addSession("s1", ["read"]);
  // The real envelope signs with the machine key and checks the session's device key.
  Object.assign(pairing, {
    machineKey,
    machineThumbprint: machineKey.thumbprint,
    async verifySession({ sessionId, thumbprint }: { sessionId: string; thumbprint: string }) {
      if (thumbprint !== device.thumbprint) throw new FleetlinkError("session_invalid");
      return pairing.checkSession(sessionId);
    },
  });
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
    ...limits,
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

async function opened(url: string) {
  const client = new TestClient(url);
  await new Promise((resolve) => client.socket.addEventListener("open", resolve));
  return client;
}

/** Runs the device's handshake over `client`; `onOpen` sees (and may replace) the env-open. */
function handshake(
  client: TestClient,
  key = device,
  onOpen: (open: EnvelopeOpenFrame) => EnvelopeOpenFrame = (open) => open,
): Promise<Channel> {
  return openChannel({
    key,
    machineJwk: machineKey.publicJwk,
    sessionId: "s1",
    exchange: async (open) => {
      client.send(onOpen(open));
      return (await client.next()) as unknown as EnvelopeAcceptFrame;
    },
  });
}

const read = async (client: TestClient, channel: Channel) =>
  (await channel.open((await client.next()) as unknown as SealedFrame)) as StreamFrame &
    Record<string, unknown>;

async function redeemBody(htu: string) {
  const sealed = await sealTo(
    machineKey.publicJwk,
    utf8(JSON.stringify({ secret: "good-secret", proof: "jwt", htu })),
  );
  return { sealed, body: JSON.stringify({ sealed: sealed.box }) };
}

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
    const { sealed, body } = await redeemBody(htu);
    expect(body).not.toContain("good-secret");
    const response = await fetch(`${listener.url}/fleetlink/redeem`, {
      method: "POST",
      headers: { traceparent: CLIENT_TRACE },
      body,
    });
    expect(response.status).toBe(200);
    const text = await response.text();
    expect(text).not.toContain("access-token");
    const reply = (JSON.parse(text) as { sealed: SealedBox }).sealed;
    expect(JSON.parse(fromUtf8(await sealed.openReply(reply)))).toMatchObject({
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
      body: (await redeemBody("https://box.example/other")).body,
    });
    expect(wrongPath.status).toBe(400);

    const box = JSON.parse((await redeemBody(htu)).body) as { sealed: SealedBox };
    const tampered = await fetch(`${listener.url}/fleetlink/redeem`, {
      method: "POST",
      body: JSON.stringify({ sealed: { ...box.sealed, ct: `A${box.sealed.ct.slice(1)}` } }),
    });
    expect(tampered.status).toBe(400);
    expect(((await tampered.json()) as { error: { code: string } }).error.code).toBe(
      "envelope_decrypt_failed",
    );
  });

  it("speaks only sealed frames after the envelope handshake", async () => {
    const { wsUrl, log } = await start();
    const client = await opened(wsUrl);
    const channel = await handshake(client);
    expect(channel.peerThumbprint).toBe(machineKey.thumbprint);
    expect(await read(client, channel)).toMatchObject({
      t: "hello",
      sessionId: "s1",
      epoch: log.epoch,
    });
    client.send(
      await channel.seal({
        t: "req",
        id: "1",
        method: "subscribe",
        params: { topic: "t" },
        timeoutMs: 5_000,
        trace: CLIENT_TRACE,
      }),
    );
    expect(await read(client, channel)).toMatchObject({ t: "res", id: "1", ok: true });
    expect(await read(client, channel)).toMatchObject({ t: "snapshot", topic: "t", data: "state" });
    log.append("t", "live");
    expect(await read(client, channel)).toMatchObject({ t: "event", seq: 1, data: "live" });
    expect(client.frames.every((frame) => !JSON.stringify(frame).includes("live"))).toBe(true);

    client.send({ t: "ping", ts: 1 });
    expect(await client.closed).toEqual({ code: 4400, reason: "envelope_required" });
  });

  it("closes on a plaintext frame before the handshake, a bad open or a replayed counter", async () => {
    const { wsUrl } = await start();
    const early = await opened(wsUrl);
    early.send({ t: "ping", ts: 1 });
    expect(await early.closed).toEqual({ code: 4400, reason: "envelope_required" });

    // The stranger names the paired device's key but signs with its own.
    const forged = await opened(wsUrl);
    void handshake(forged, stranger, (open) => ({ ...open, client: device.publicJwk })).catch(
      () => {},
    );
    expect(await forged.closed).toEqual({ code: 4401, reason: "envelope_bad_signature" });

    const unbound = await opened(wsUrl);
    void handshake(unbound, stranger).catch(() => {});
    expect(await unbound.closed).toEqual({ code: 4401, reason: "session_invalid" });

    let first: EnvelopeOpenFrame | undefined;
    const replayed = await opened(wsUrl);
    const channel = await handshake(replayed, device, (open) => (first = open));
    await read(replayed, channel);
    await channel.seal({ t: "ping", ts: 1 });
    replayed.send(await channel.seal({ t: "ping", ts: 2 }));
    expect(await replayed.closed).toEqual({ code: 4400, reason: "envelope_replay" });

    const reusedNonce = await opened(wsUrl);
    reusedNonce.send(first);
    expect(await reusedNonce.closed).toEqual({ code: 4401, reason: "proof_replayed" });
  });

  it("closes a socket with no envelope handshake after ten seconds", async () => {
    const clock = fakeClock();
    const { wsUrl } = await start(clock);
    const client = await opened(wsUrl);
    clock.advance(9_999);
    expect(client.socket.readyState).toBe(WebSocket.OPEN);
    clock.advance(1);
    expect(await client.closed).toEqual({ code: 4408, reason: "envelope_handshake_failed" });
  });

  it("caps the sockets waiting for the handshake and frees a slot on admission or timeout", async () => {
    const clock = fakeClock(Date.now());
    const { wsUrl, listener, endpoint } = await start(clock, {
      maxPendingPublic: 2,
      maxPendingPublicPerClient: 2,
      handshakeTimeoutMs: 1000,
    });
    const refusedUpgrade = async () => {
      const raw = await RawClient.open(listener.origin.port);
      return raw.handshake(upgradeLines(listener.origin.port, "/fleetlink/ws"));
    };
    const admitted = await opened(wsUrl);
    const waiting = await opened(wsUrl);
    const refused = await refusedUpgrade();
    expect(refused.head).toMatch(/^HTTP\/1\.1 429/u);
    expect(refused.body).toContain("rate_limited");

    const channel = await handshake(admitted);
    await read(admitted, channel);
    const third = await opened(wsUrl);
    expect((await refusedUpgrade()).head).toMatch(/^HTTP\/1\.1 429/u);

    clock.advance(1000);
    expect(await waiting.closed).toEqual({ code: 4408, reason: "envelope_handshake_failed" });
    expect(await third.closed).toEqual({ code: 4408, reason: "envelope_handshake_failed" });
    await opened(wsUrl);
    await opened(wsUrl);

    let closed: [number?, string?] | undefined;
    endpoint.acceptSocket(
      {
        readyState: 1,
        send() {},
        close: (code, reason) => void (closed = [code, reason]),
        addEventListener() {},
      },
      new Request("http://127.0.0.1/fleetlink/ws"),
      { exposure: "public" },
    );
    expect(closed).toEqual([4429, "rate_limited"]);
  });
});

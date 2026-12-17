import { describe, expect, it } from "vite-plus/test";
import { toBase64Url } from "../src/shared/encoding.ts";
import { FleetlinkError } from "../src/shared/errors.ts";
import type { KeyPair } from "../src/shared/keys.ts";
import type { Route, RouteEndpoint } from "../src/shared/route.ts";
import type { ErrorBody, SealedBox } from "../src/shared/wire.ts";
import { createKeyPair, createProof, verifyProof } from "../src/identity/index.ts";
import {
  buildPairingLink,
  createPairingAuthority,
  type PairingAuthority,
  type PairingLinkPayload,
} from "../src/pairing/index.ts";
import { redeemPairing, redeemWith, type RedeemDeps } from "../src/pairing/redeem.ts";
import { loopbackRoute } from "../src/routes/index.ts";
import { createEventLog, createMachineEndpoint } from "../src/stream/index.ts";
import { memoryRecorder } from "./stream-helpers.ts";

const PRIVATE: RouteEndpoint = {
  route: "loopback",
  httpUrl: "http://127.0.0.1:4000",
  wsUrl: "ws://127.0.0.1:4000/fleetlink/ws",
  needsEnvelope: false,
};
const PUBLIC: RouteEndpoint = {
  route: "test-tunnel",
  httpUrl: "https://words.example.net",
  wsUrl: "wss://words.example.net/fleetlink/ws",
  needsEnvelope: true,
};
const tunnelRoute: Route = { ...loopbackRoute(), id: "test-tunnel", needsEnvelope: true };

const unusedSealTo: RedeemDeps = {
  sealTo: () => Promise.reject(new Error("a private endpoint must not seal")),
};

async function machine(endpoints: readonly RouteEndpoint[] = [PRIVATE, PUBLIC]) {
  const authority = await createPairingAuthority({ machineKey: await createKeyPair() });
  const machineTrace = memoryRecorder();
  const endpoint = createMachineEndpoint({
    trace: machineTrace,
    endpoints,
    pairing: authority,
    log: createEventLog(),
    snapshot: () => undefined,
    handlers: {},
    scopesFor: () => [],
  });
  const requests: Request[] = [];
  const fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const request = new Request(input, init);
    requests.push(request.clone());
    return endpoint.fetch(request);
  }) as typeof globalThis.fetch;
  return { authority, fetch, requests, machineTrace };
}

async function link(authority: PairingAuthority, endpoint: RouteEndpoint = PRIVATE) {
  const grant = await authority.createGrant({ scopes: ["read", "send"] });
  const payload: PairingLinkPayload = {
    v: 1,
    endpoints: [endpoint],
    machineThumbprint: authority.machineThumbprint,
    secret: grant.secret,
    label: "Laptop",
  };
  return { grant, payload, url: buildPairingLink({ base: "https://app.example/pair", payload }) };
}

async function failure(promise: Promise<unknown>): Promise<FleetlinkError> {
  try {
    await promise;
  } catch (error) {
    if (error instanceof FleetlinkError) return error;
    throw error;
  }
  throw new Error("expected a rejection");
}

describe("redeemPairing on a private endpoint", () => {
  it("checks the machine and redeems with a DPoP proof for a credential bound to the key", async () => {
    const { authority, fetch, requests, machineTrace } = await machine();
    const key = await createKeyPair();
    const recorder = memoryRecorder();
    const { url } = await link(authority);
    const credential = await redeemWith(
      { target: url, key, routes: [loopbackRoute()], fetch, label: "Pixel", trace: recorder },
      unusedSealTo,
    );

    expect(credential).toEqual({
      v: 1,
      machine: { thumbprint: authority.machineThumbprint, jwk: authority.machineKey.publicJwk },
      sessionId: expect.any(String),
      accessToken: expect.stringMatching(/^[A-Za-z0-9_-]{43}$/),
      scopes: ["read", "send"],
      expiresAt: expect.any(Number),
      endpoints: [PRIVATE],
      label: "Laptop",
    });
    const session = await authority.checkSession(credential.sessionId);
    expect(session).toMatchObject({ thumbprint: key.thumbprint, label: "Pixel" });

    const redeem = requests.find((request) => request.method === "POST")!;
    expect(redeem.url).toBe(`${PRIVATE.httpUrl}/fleetlink/redeem`);
    expect(await redeem.json()).toEqual({ secret: expect.any(String), label: "Pixel" });
    expect(redeem.headers.get("content-type")).toBe("application/json");
    const proof = await verifyProof({
      proof: redeem.headers.get("dpop"),
      method: "POST",
      url: redeem.url,
    });
    expect(proof).toMatchObject({ ok: true, thumbprint: key.thumbprint });

    const [pair] = recorder.spans.filter((span) => span.name === "client.pair");
    expect(pair).toMatchObject({ hop: "client", code: "ok", parentId: null });
    expect(pair!.attributes).toEqual({ session: credential.sessionId });
    const client = (name: string) => recorder.spans.find((span) => span.name === name)!;
    for (const name of ["route.probe", "client.identity", "client.redeem"])
      expect(client(name), name).toMatchObject({ traceId: pair!.traceId, parentId: pair!.spanId });
    expect(redeem.headers.get("traceparent")).toBe(
      `00-${pair!.traceId}-${client("client.redeem").spanId}-01`,
    );
    // The machine continues the trace: one span under each request the device made.
    const machineSpans = machineTrace.byTrace(pair!.traceId);
    expect(machineSpans.map((span) => [span.name, span.parentId])).toEqual([
      ["machine.descriptor", client("route.probe").spanId],
      ["machine.descriptor", client("client.identity").spanId],
      ["machine.redeem", client("client.redeem").spanId],
    ]);
  });

  it("takes a parsed payload as well as a link", async () => {
    const { authority, fetch } = await machine();
    const { payload } = await link(authority);
    const credential = await redeemWith(
      { target: payload, key: await createKeyPair(), routes: [loopbackRoute()], fetch },
      unusedSealTo,
    );
    expect(credential.label).toBe("Laptop");
  });

  it("refuses a link that does not parse", async () => {
    const error = await failure(
      redeemWith(
        { target: "https://app.example/pair#nothing", key: await createKeyPair(), routes: [] },
        unusedSealTo,
      ),
    );
    expect(error.code).toBe("invalid_link");
  });

  it("refuses a machine whose key is not the one the link names", async () => {
    const { fetch } = await machine();
    const { authority: other } = await machine();
    const { payload } = await link(other);
    const error = await failure(
      redeemWith(
        { target: payload, key: await createKeyPair(), routes: [loopbackRoute()], fetch },
        unusedSealTo,
      ),
    );
    expect(error.code).toBe("machine_mismatch");
  });

  it("refuses a descriptor that claims the right thumbprint with another key", async () => {
    const { authority } = await machine();
    const impostor = await createKeyPair();
    const { payload } = await link(authority);
    const posts: string[] = [];
    const fetch = (async (input: string | URL | Request, init?: RequestInit) => {
      if (init?.method === "POST") posts.push(new Request(input).url);
      return Response.json({
        v: 1,
        machineJwk: impostor.publicJwk,
        machineThumbprint: authority.machineThumbprint,
        exposure: "private",
      });
    }) as typeof globalThis.fetch;
    const recorder = memoryRecorder();
    const error = await failure(
      redeemWith(
        {
          target: payload,
          key: await createKeyPair(),
          routes: [loopbackRoute()],
          fetch,
          trace: recorder,
        },
        unusedSealTo,
      ),
    );
    expect(error.code).toBe("machine_mismatch");
    expect(recorder.spans.map((span) => [span.name, span.code])).toEqual([
      ["route.probe", "ok"],
      ["client.identity", "machine_mismatch"],
      ["client.pair", "machine_mismatch"],
    ]);
    expect(posts).toEqual([]);
  });

  it("rethrows the machine's coded error with its trace id", async () => {
    const { authority, fetch } = await machine();
    const recorder = memoryRecorder();
    const { payload } = await link(authority);
    const input = { target: payload, routes: [loopbackRoute()], fetch, trace: recorder };
    await redeemWith({ ...input, key: await createKeyPair() }, unusedSealTo);
    const error = await failure(redeemWith({ ...input, key: await createKeyPair() }, unusedSealTo));
    expect(error.code).toBe("grant_invalid");
    expect(error.traceId).toMatch(/^[0-9a-f]{32}$/);
    expect(recorder.spans.filter((span) => span.name === "client.pair").at(-1)).toMatchObject({
      traceId: error.traceId,
      code: "grant_invalid",
    });
  });

  it("fails with no_route when no route can reach an endpoint", async () => {
    const { authority, fetch } = await machine();
    const { payload } = await link(authority);
    const error = await failure(
      redeemWith({ target: payload, key: await createKeyPair(), routes: [], fetch }, unusedSealTo),
    );
    expect(error.code).toBe("no_route");
  });
});

describe("redeemPairing on an endpoint that needs the envelope", () => {
  /** The real endpoint answering as a public listener, with every request body it saw. */
  async function publicMachine() {
    const { authority } = await machine();
    const endpoint = createMachineEndpoint({
      pairing: authority,
      log: createEventLog(),
      snapshot: () => undefined,
      handlers: {},
      scopesFor: () => [],
      endpoints: [PUBLIC],
    });
    const bodies: string[] = [];
    const answers: string[] = [];
    const headers: Headers[] = [];
    const fetch = (async (input: string | URL | Request, init?: RequestInit) => {
      const request = new Request(input, init);
      if (request.method === "POST") {
        bodies.push(await request.clone().text());
        headers.push(request.headers);
      }
      const response = await endpoint.fetch(request, { exposure: "public" });
      if (request.method === "POST") answers.push(await response.clone().text());
      return response;
    }) as typeof globalThis.fetch;
    return { authority, fetch, bodies, answers, headers };
  }

  it("seals the secret and the proof to the machine key and opens the sealed answer", async () => {
    const { authority, fetch, bodies, answers, headers } = await publicMachine();
    const key: KeyPair = await createKeyPair();
    const { url, grant } = await link(authority, PUBLIC);

    const credential = await redeemPairing({
      target: url,
      key,
      routes: [tunnelRoute],
      fetch,
      label: "Pixel",
    });

    expect(bodies).toHaveLength(1);
    const body = JSON.parse(bodies[0]!) as { sealed: SealedBox };
    expect(Object.keys(body)).toEqual(["sealed"]);
    expect(body.sealed.epk).not.toEqual(authority.machineKey.publicJwk);
    expect(headers[0]!.get("dpop")).toBeNull();
    expect(bodies[0]).not.toContain(grant.secret);
    expect(bodies[0]).not.toContain("Pixel");
    expect(Object.keys(JSON.parse(answers[0]!) as object)).toEqual(["sealed"]);
    expect(answers[0]).not.toContain(credential.accessToken);
    expect(credential).toMatchObject({
      machine: { thumbprint: authority.machineThumbprint },
      scopes: ["read", "send"],
      endpoints: [PUBLIC],
    });
    expect(await authority.checkSession(credential.sessionId)).toMatchObject({
      thumbprint: key.thumbprint,
      label: "Pixel",
    });
  });

  it("refuses an answer that is not sealed", async () => {
    const { authority } = await machine();
    const { payload } = await link(authority, PUBLIC);
    const fetch = (async (_: string | URL | Request, init?: RequestInit) =>
      init?.method === "POST"
        ? Response.json({ sessionId: "s", accessToken: "t", tokenType: "DPoP" })
        : Response.json({
            v: 1,
            machineJwk: authority.machineKey.publicJwk,
            machineThumbprint: authority.machineThumbprint,
            exposure: "public",
          })) as typeof globalThis.fetch;
    const error = await failure(
      redeemPairing({ target: payload, key: await createKeyPair(), routes: [tunnelRoute], fetch }),
    );
    expect(error.code).toBe("envelope_required");
  });

  it("refuses a sealed answer that does not open", async () => {
    const { authority, fetch } = await publicMachine();
    const { payload } = await link(authority, PUBLIC);
    const tampering = (async (input: string | URL | Request, init?: RequestInit) => {
      const response = await fetch(input, init);
      if (init?.method !== "POST") return response;
      const { sealed } = (await response.json()) as { sealed: SealedBox };
      return Response.json({ sealed: { ...sealed, iv: toBase64Url(new Uint8Array(12)) } });
    }) as typeof globalThis.fetch;
    const error = await failure(
      redeemPairing({
        target: payload,
        key: await createKeyPair(),
        routes: [tunnelRoute],
        fetch: tampering,
      }),
    );
    expect(error.code).toBe("envelope_decrypt_failed");
  });
});

describe("the redeem proof's htu", () => {
  async function redeemAt(requestUrl: string, proofUrl: string) {
    const { authority, fetch } = await machine();
    const { grant } = await link(authority);
    const key = await createKeyPair();
    const proof = await createProof({ key, method: "POST", url: proofUrl });
    const response = await fetch(requestUrl, {
      method: "POST",
      headers: { dpop: proof, "content-type": "application/json" },
      body: JSON.stringify({ secret: grant.secret }),
    });
    return {
      status: response.status,
      body: (await response.json()) as { tokenType?: string; error?: { code: string } },
    };
  }

  it("refuses a proof made for another host, replayed here with that host in Host", async () => {
    const other = "https://other.example.com/fleetlink/redeem";
    const answer = await redeemAt(other, other);
    expect(answer.status).toBe(401);
    expect(answer.body.error?.code).toBe("url_mismatch");
  });

  it("accepts a proof for a published endpoint when a proxy rewrote Host", async () => {
    const answer = await redeemAt(
      "http://127.0.0.1:9/fleetlink/redeem",
      `${PRIVATE.httpUrl}/fleetlink/redeem`,
    );
    expect(answer.status).toBe(200);
    expect(answer.body.tokenType).toBe("DPoP");
  });

  it("refuses every proof when the machine knows no origin of its own", async () => {
    const { authority, fetch } = await machine([]);
    const { grant } = await link(authority);
    const url = `${PRIVATE.httpUrl}/fleetlink/redeem`;
    const proof = await createProof({ key: await createKeyPair(), method: "POST", url });
    const response = await fetch(url, {
      method: "POST",
      headers: { dpop: proof },
      body: JSON.stringify({ secret: grant.secret }),
    });
    expect(response.status).toBe(401);
    expect(((await response.json()) as ErrorBody).error.code).toBe("url_mismatch");
  });
});

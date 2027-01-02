import { describe, expect, it } from "vite-plus/test";
import { sha256Base64Url } from "../src/shared/encoding.ts";
import { FleetlinkError } from "../src/shared/errors.ts";
import type { KeyPair } from "../src/shared/keys.ts";
import type { PairingStore } from "../src/shared/stores.ts";
import type { TraceContext } from "../src/shared/trace.ts";
import { createKeyPair, createProof, exportKeyPair } from "../src/identity/index.ts";
import {
  createPairingAuthority,
  memoryPairingStore,
  type PairingAuthority,
  type RevokeEvent,
} from "../src/pairing/index.ts";
import { fakeClock, memoryRecorder, type FakeClock } from "./stream-helpers.ts";

const ORIGIN = "http://127.0.0.1:4000";
const REDEEM_URL = `${ORIGIN}/fleetlink/redeem`;
const TICKET_URL = `${ORIGIN}/fleetlink/ticket`;
const PUBLISHED = "https://box.tailnet.ts.net";
const PARENT: TraceContext = {
  traceId: "4bf92f3577b34da6a3ce929d0e0e4736",
  spanId: "00f067aa0ba902b7",
  sampled: true,
};

interface Setup {
  readonly clock: FakeClock;
  readonly recorder: ReturnType<typeof memoryRecorder>;
  readonly store: PairingStore;
  readonly machineKey: KeyPair;
  readonly device: KeyPair;
  readonly authority: PairingAuthority;
}

async function setup(store: PairingStore = memoryPairingStore()): Promise<Setup> {
  const clock = fakeClock();
  const recorder = memoryRecorder();
  const machineKey = await createKeyPair({ extractable: true });
  const device = await createKeyPair();
  const authority = await createPairingAuthority({ machineKey, store, clock, trace: recorder });
  return { clock, recorder, store, machineKey, device, authority };
}

function redeemProof(ctx: Setup, key: KeyPair = ctx.device, url = REDEEM_URL): Promise<string> {
  return createProof({ key, method: "POST", url, now: ctx.clock.now() });
}

async function redeem(ctx: Setup, secret: string, key: KeyPair = ctx.device) {
  return ctx.authority.redeem({
    secret,
    proof: await redeemProof(ctx, key),
    method: "POST",
    url: REDEEM_URL,
  });
}

async function paired(ctx: Setup, scopes: readonly string[] = ["read", "send"]) {
  const grant = await ctx.authority.createGrant({ scopes, label: "Julius iPhone" });
  return { grant, ...(await redeem(ctx, grant.secret)) };
}

interface TicketRequestOptions {
  readonly key?: KeyPair;
  readonly url?: string;
  readonly method?: string;
  readonly proofUrl?: string;
  readonly proofMethod?: string;
  /** The token the proof's `ath` hashes; null for a proof without `ath`. */
  readonly proofToken?: string | null;
  readonly proof?: string;
  readonly authorization?: string | null;
}

async function ticketRequest(ctx: Setup, token: string, options: TicketRequestOptions = {}) {
  const url = options.url ?? TICKET_URL;
  const method = options.method ?? "POST";
  const proofToken = options.proofToken === undefined ? token : options.proofToken;
  const proof =
    options.proof ??
    (await createProof({
      key: options.key ?? ctx.device,
      method: options.proofMethod ?? method,
      url: options.proofUrl ?? url,
      now: ctx.clock.now(),
      ...(proofToken === null ? {} : { accessToken: proofToken }),
    }));
  const headers: Record<string, string> = { dpop: proof };
  const authorization =
    options.authorization === undefined ? `DPoP ${token}` : options.authorization;
  if (authorization !== null) headers.authorization = authorization;
  return new Request(url, { method, headers });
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

describe("memoryPairingStore", () => {
  const grant = (overrides: Partial<Parameters<PairingStore["putGrant"]>[0]> = {}) => ({
    id: "g1",
    secretHash: "hash-1",
    scopes: ["read"],
    label: null,
    createdAt: 0,
    expiresAt: 1000,
    consumedAt: null,
    revokedAt: null,
    ...overrides,
  });

  it("consumes a grant once and refuses unknown, used, expired and revoked ones", async () => {
    const store = memoryPairingStore();
    await store.putGrant(grant());
    await store.putGrant(grant({ id: "g2", secretHash: "hash-2" }));
    await store.putGrant(grant({ id: "g3", secretHash: "hash-3" }));
    expect(await store.consumeGrant("hash-1", 10)).toMatchObject({ id: "g1", consumedAt: null });
    expect(await store.consumeGrant("hash-1", 11)).toBeNull();
    expect(await store.consumeGrant("unknown", 10)).toBeNull();
    expect(await store.consumeGrant("hash-2", 1000)).toBeNull();
    expect(await store.revoke("g3", 20)).toBe("grant");
    expect(await store.consumeGrant("hash-3", 21)).toBeNull();
    const { grants } = await store.list();
    expect(grants.find((g) => g.id === "g1")?.consumedAt).toBe(10);
    expect(grants.find((g) => g.id === "g3")?.revokedAt).toBe(20);
  });

  it("lets exactly one of many concurrent consumes win", async () => {
    const store = memoryPairingStore();
    await store.putGrant(grant());
    const results = await Promise.all(
      Array.from({ length: 8 }, () => store.consumeGrant("hash-1", 10)),
    );
    expect(results.filter((result) => result !== null)).toHaveLength(1);
  });

  it("deletes a ticket on consume and refuses an expired one", async () => {
    const store = memoryPairingStore();
    await store.putTicket({ ticketHash: "t1", sessionId: "s1", expiresAt: 100 });
    await store.putTicket({ ticketHash: "t2", sessionId: "s1", expiresAt: 100 });
    expect(await store.consumeTicket("t1", 50)).toEqual({
      ticketHash: "t1",
      sessionId: "s1",
      expiresAt: 100,
    });
    expect(await store.consumeTicket("t1", 50)).toBeNull();
    expect(await store.consumeTicket("t2", 100)).toBeNull();
  });

  it("revokes sessions, keeps the first revocation time and reports unknown ids", async () => {
    const store = memoryPairingStore();
    await store.putSession({
      id: "s1",
      tokenHash: "th",
      thumbprint: "tp",
      scopes: ["read"],
      label: null,
      grantId: "g1",
      createdAt: 0,
      expiresAt: 1000,
      revokedAt: null,
      lastSeenAt: null,
    });
    expect(await store.sessionByTokenHash("th")).toMatchObject({ id: "s1" });
    expect(await store.sessionByTokenHash("other")).toBeNull();
    await store.touchSession("s1", 5);
    expect(await store.revoke("s1", 10)).toBe("session");
    expect(await store.revoke("s1", 20)).toBe("session");
    expect(await store.getSession("s1")).toMatchObject({ revokedAt: 10, lastSeenAt: 5 });
    expect(await store.revoke("nope", 10)).toBeNull();
  });
});

describe("createGrant", () => {
  it("issues a one-time secret and stores only its hash", async () => {
    const ctx = await setup();
    const issued = await ctx.authority.createGrant({ scopes: ["read", "send"], label: "phone" });
    expect(issued.secret).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(issued).toMatchObject({ scopes: ["read", "send"], label: "phone" });
    expect(issued.expiresAt).toBe(ctx.clock.now() + 300_000);
    const { grants } = await ctx.store.list();
    expect(grants).toHaveLength(1);
    expect(grants[0]!.secretHash).toBe(await sha256Base64Url(issued.secret));
    expect(JSON.stringify(grants)).not.toContain(issued.secret);
  });

  it("takes a custom lifetime and defaults the label to null", async () => {
    const ctx = await setup();
    const issued = await ctx.authority.createGrant({ scopes: ["read"], ttlSeconds: 30 });
    expect(issued.label).toBeNull();
    expect(issued.expiresAt).toBe(ctx.clock.now() + 30_000);
    const other = await ctx.authority.createGrant({ scopes: ["read"] });
    expect(other.secret).not.toBe(issued.secret);
    expect(other.id).not.toBe(issued.id);
  });

  it.each([
    ["no scopes", { scopes: [] }],
    ["duplicate scopes", { scopes: ["read", "read"] }],
    ["an empty scope", { scopes: [""] }],
    ["a zero lifetime", { scopes: ["read"], ttlSeconds: 0 }],
    ["an infinite lifetime", { scopes: ["read"], ttlSeconds: Infinity }],
  ])("refuses %s", async (_, input) => {
    const ctx = await setup();
    expect((await failure(ctx.authority.createGrant(input))).code).toBe("invalid_request");
    expect((await ctx.store.list()).grants).toHaveLength(0);
  });
});

describe("redeem", () => {
  it("opens a session bound to the proof key with the grant's scopes and label", async () => {
    const ctx = await setup();
    const { grant, session, accessToken } = await paired(ctx);
    expect(session).toEqual({
      sessionId: expect.any(String),
      scopes: ["read", "send"],
      thumbprint: ctx.device.thumbprint,
      label: "Julius iPhone",
      expiresAt: ctx.clock.now() + 30 * 24 * 3600 * 1000,
    });
    expect(accessToken).toMatch(/^[A-Za-z0-9_-]{43}$/);
    const stored = await ctx.store.getSession(session.sessionId);
    expect(stored).toMatchObject({ grantId: grant.id, revokedAt: null, lastSeenAt: null });
    expect(stored!.tokenHash).toBe(await sha256Base64Url(accessToken));
    expect(JSON.stringify(await ctx.store.list())).not.toContain(accessToken);
  });

  it("uses the device's label when the grant has none", async () => {
    const ctx = await setup();
    const grant = await ctx.authority.createGrant({ scopes: ["read"] });
    const result = await ctx.authority.redeem({
      secret: grant.secret,
      proof: await redeemProof(ctx),
      method: "POST",
      url: REDEEM_URL,
      label: "Pixel",
    });
    expect(result.session.label).toBe("Pixel");
  });

  it("redeems a grant only once", async () => {
    const ctx = await setup();
    const { grant } = await paired(ctx);
    expect((await failure(redeem(ctx, grant.secret))).code).toBe("grant_invalid");
  });

  it("lets exactly one of eight concurrent redeems win", async () => {
    const ctx = await setup();
    const grant = await ctx.authority.createGrant({ scopes: ["read"] });
    const results = await Promise.allSettled(
      Array.from({ length: 8 }, () => redeem(ctx, grant.secret)),
    );
    const won = results.filter((result) => result.status === "fulfilled");
    const lost = results.filter((result) => result.status === "rejected");
    expect(won).toHaveLength(1);
    expect(lost).toHaveLength(7);
    for (const result of lost) expect(result.reason).toMatchObject({ code: "grant_invalid" });
    expect((await ctx.store.list()).sessions).toHaveLength(1);
  });

  it("refuses an expired grant", async () => {
    const ctx = await setup();
    const grant = await ctx.authority.createGrant({ scopes: ["read"] });
    ctx.clock.advance(299_999);
    const early = await ctx.authority.createGrant({ scopes: ["read"] });
    await redeem(ctx, early.secret);
    ctx.clock.advance(1);
    expect((await failure(redeem(ctx, grant.secret))).code).toBe("grant_invalid");
  });

  it("refuses a revoked grant, an unknown secret and an empty one with the same code", async () => {
    const ctx = await setup();
    const grant = await ctx.authority.createGrant({ scopes: ["read"] });
    expect(await ctx.authority.revoke(grant.id)).toBe(true);
    for (const secret of [grant.secret, "not-a-secret", ""]) {
      const error = await failure(redeem(ctx, secret));
      expect(error.code).toBe("grant_invalid");
      expect(error.message).toBe("This pairing grant is not valid.");
    }
  });

  it("revokes the session a consumed grant opened when the grant is revoked", async () => {
    const ctx = await setup();
    const { grant, session } = await paired(ctx);
    const heard: unknown[] = [];
    ctx.authority.onRevoke((event) => heard.push(event));
    expect(await ctx.authority.revoke(grant.id)).toBe(true);
    expect(heard).toEqual([
      { id: grant.id, kind: "grant" },
      { id: session.sessionId, kind: "session" },
    ]);
    const error = await failure(ctx.authority.checkSession(session.sessionId));
    expect(error.code).toBe("session_revoked");
  });

  it("revokes the new session when its grant is revoked while the redeem is storing it", async () => {
    const inner = memoryPairingStore();
    let revoking: (() => Promise<boolean>) | null = null;
    const ctx = await setup({
      ...inner,
      async putSession(session) {
        await revoking?.();
        await inner.putSession(session);
      },
    });
    const grant = await ctx.authority.createGrant({ scopes: ["read"] });
    revoking = () => ctx.authority.revoke(grant.id);
    expect((await failure(redeem(ctx, grant.secret))).code).toBe("grant_invalid");
    const { sessions } = await inner.list();
    expect(sessions).toHaveLength(1);
    expect(sessions[0]!.revokedAt).not.toBeNull();
  });

  it("refuses a replayed proof without spending the second grant", async () => {
    const ctx = await setup();
    const first = await ctx.authority.createGrant({ scopes: ["read"] });
    const second = await ctx.authority.createGrant({ scopes: ["read"] });
    const proof = await redeemProof(ctx);
    const input = { proof, method: "POST", url: REDEEM_URL };
    await ctx.authority.redeem({ ...input, secret: first.secret });
    const error = await failure(ctx.authority.redeem({ ...input, secret: second.secret }));
    expect(error.code).toBe("proof_replayed");
    await redeem(ctx, second.secret);
  });

  it.each([
    ["missing_proof", { proof: "" }],
    ["malformed_proof", { proof: "a.b" }],
    ["method_mismatch", { method: "PUT" }],
    ["url_mismatch", { url: `${ORIGIN}/elsewhere` }],
  ])("refuses a proof failing with %s and keeps the grant", async (code, override) => {
    const ctx = await setup();
    const grant = await ctx.authority.createGrant({ scopes: ["read"] });
    const input = {
      secret: grant.secret,
      proof: await redeemProof(ctx),
      method: "POST",
      url: REDEEM_URL,
      ...override,
    };
    expect((await failure(ctx.authority.redeem(input))).code).toBe(code);
    await redeem(ctx, grant.secret);
  });

  it("refuses a proof outside the time window", async () => {
    const ctx = await setup();
    const proof = await redeemProof(ctx);
    ctx.clock.advance(301_000);
    const grant = await ctx.authority.createGrant({ scopes: ["read"] });
    const input = { secret: grant.secret, proof, method: "POST", url: REDEEM_URL };
    expect((await failure(ctx.authority.redeem(input))).code).toBe("time_window");
    await redeem(ctx, grant.secret);
  });

  it("accepts a proof signed for a published origin when the caller allows it", async () => {
    const ctx = await setup();
    const grant = await ctx.authority.createGrant({ scopes: ["read"] });
    const proof = await redeemProof(ctx, ctx.device, `${PUBLISHED}/fleetlink/redeem`);
    const input = { secret: grant.secret, proof, method: "POST", url: REDEEM_URL };
    expect((await failure(ctx.authority.redeem(input))).code).toBe("url_mismatch");
    const result = await ctx.authority.redeem({ ...input, acceptedOrigins: [PUBLISHED] });
    expect(result.session.thumbprint).toBe(ctx.device.thumbprint);
  });

  it("records a machine span under the caller's trace with ids, never secrets", async () => {
    const ctx = await setup();
    const grant = await ctx.authority.createGrant({ scopes: ["read"] });
    const result = await ctx.authority.redeem({
      secret: grant.secret,
      proof: await redeemProof(ctx),
      method: "POST",
      url: REDEEM_URL,
      trace: PARENT,
    });
    await failure(
      ctx.authority.redeem({
        secret: grant.secret,
        proof: await redeemProof(ctx),
        method: "POST",
        url: REDEEM_URL,
        trace: PARENT,
      }),
    );
    const spans = ctx.recorder.byTrace(PARENT.traceId);
    expect(spans.map((span) => [span.name, span.hop, span.parentId, span.code])).toEqual([
      ["machine.pairing.redeem", "machine", PARENT.spanId, "ok"],
      ["machine.pairing.redeem", "machine", PARENT.spanId, "grant_invalid"],
    ]);
    expect(spans[0]!.attributes).toEqual({ grant: grant.id, session: result.session.sessionId });
  });
});

describe("authenticate", () => {
  it("accepts the session's token with a fresh proof bound to it and touches lastSeenAt", async () => {
    const ctx = await setup();
    const { session, accessToken } = await paired(ctx);
    ctx.clock.advance(5000);
    const authenticated = await ctx.authority.authenticate(await ticketRequest(ctx, accessToken));
    expect(authenticated).toEqual(session);
    expect((await ctx.store.getSession(session.sessionId))?.lastSeenAt).toBe(ctx.clock.now());
    const listed = (await ctx.authority.list()).sessions[0];
    expect(listed?.lastSeenAt).toBe(ctx.clock.now());
  });

  it("accepts the scheme in any case", async () => {
    const ctx = await setup();
    const { accessToken } = await paired(ctx);
    const request = await ticketRequest(ctx, accessToken, {
      authorization: `dpop ${accessToken}`,
    });
    await ctx.authority.authenticate(request);
  });

  it("refuses a stolen token presented with another key", async () => {
    const ctx = await setup();
    const { accessToken } = await paired(ctx);
    const thief = await createKeyPair();
    const request = await ticketRequest(ctx, accessToken, { key: thief });
    expect((await failure(ctx.authority.authenticate(request))).code).toBe("key_mismatch");
  });

  it("refuses a proof without ath or with the hash of another token", async () => {
    const ctx = await setup();
    const { accessToken } = await paired(ctx);
    for (const proofToken of [null, "another-token"]) {
      const request = await ticketRequest(ctx, accessToken, { proofToken });
      expect((await failure(ctx.authority.authenticate(request))).code).toBe(
        "access_token_hash_mismatch",
      );
    }
  });

  it("refuses a replayed proof", async () => {
    const ctx = await setup();
    const { accessToken } = await paired(ctx);
    const request = await ticketRequest(ctx, accessToken);
    const proof = request.headers.get("dpop")!;
    await ctx.authority.authenticate(request);
    const replay = await ticketRequest(ctx, accessToken, { proof });
    expect((await failure(ctx.authority.authenticate(replay))).code).toBe("proof_replayed");
  });

  it("refuses a proof for another method or URL, unless the URL is a published origin", async () => {
    const ctx = await setup();
    const { accessToken } = await paired(ctx);
    const method = await ticketRequest(ctx, accessToken, { proofMethod: "GET" });
    expect((await failure(ctx.authority.authenticate(method))).code).toBe("method_mismatch");
    const proofUrl = `${PUBLISHED}/fleetlink/ticket`;
    const published = await ticketRequest(ctx, accessToken, { proofUrl });
    expect((await failure(ctx.authority.authenticate(published))).code).toBe("url_mismatch");
    const allowed = await ticketRequest(ctx, accessToken, { proofUrl });
    await ctx.authority.authenticate(allowed, { acceptedOrigins: [PUBLISHED] });
  });

  it("refuses a missing proof", async () => {
    const ctx = await setup();
    const { accessToken } = await paired(ctx);
    const request = new Request(TICKET_URL, {
      method: "POST",
      headers: { authorization: `DPoP ${accessToken}` },
    });
    expect((await failure(ctx.authority.authenticate(request))).code).toBe("missing_proof");
  });

  it.each([
    ["no authorization", null],
    ["a Bearer token", "Bearer TOKEN"],
    ["an empty DPoP token", "DPoP "],
    ["an unknown token", "DPoP not-a-token"],
  ])("refuses %s with session_invalid", async (_, authorization) => {
    const ctx = await setup();
    const { accessToken } = await paired(ctx);
    const request = await ticketRequest(ctx, accessToken, {
      authorization: authorization?.replace("TOKEN", accessToken) ?? null,
    });
    expect((await failure(ctx.authority.authenticate(request))).code).toBe("session_invalid");
  });

  it("refuses an expired session with session_invalid and a revoked one with session_revoked", async () => {
    const ctx = await setup();
    const expiring = await paired(ctx);
    const revoked = await paired(ctx);
    await ctx.authority.revoke(revoked.session.sessionId);
    const revokedError = await failure(
      ctx.authority.authenticate(await ticketRequest(ctx, revoked.accessToken)),
    );
    expect(revokedError.code).toBe("session_revoked");
    ctx.clock.advance(30 * 24 * 3600 * 1000);
    const expiredError = await failure(
      ctx.authority.authenticate(await ticketRequest(ctx, expiring.accessToken)),
    );
    expect(expiredError.code).toBe("session_invalid");
  });

  it("honours a custom session lifetime", async () => {
    const clock = fakeClock();
    const authority = await createPairingAuthority({
      machineKey: await createKeyPair(),
      clock,
      sessionTtlSeconds: 60,
    });
    const device = await createKeyPair();
    const grant = await authority.createGrant({ scopes: ["read"] });
    const proof = await createProof({
      key: device,
      method: "POST",
      url: REDEEM_URL,
      now: clock.now(),
    });
    const { session } = await authority.redeem({
      secret: grant.secret,
      proof,
      method: "POST",
      url: REDEEM_URL,
    });
    expect(session.expiresAt).toBe(clock.now() + 60_000);
    clock.advance(60_000);
    expect((await failure(authority.checkSession(session.sessionId))).code).toBe("session_invalid");
  });
});

describe("verifySession and checkSession", () => {
  it("verifies a live session bound to the thumbprint and touches it", async () => {
    const ctx = await setup();
    const { session } = await paired(ctx);
    ctx.clock.advance(1000);
    const input = { sessionId: session.sessionId, thumbprint: ctx.device.thumbprint };
    expect(await ctx.authority.verifySession(input)).toEqual(session);
    expect((await ctx.store.getSession(session.sessionId))?.lastSeenAt).toBe(ctx.clock.now());
    expect(await ctx.authority.checkSession(session.sessionId)).toEqual(session);
  });

  it("refuses another key, an unknown session, a revoked one and an expired one", async () => {
    const ctx = await setup();
    const { session } = await paired(ctx);
    const other = await createKeyPair();
    const verify = (sessionId: string, thumbprint: string) =>
      failure(ctx.authority.verifySession({ sessionId, thumbprint }));
    expect((await verify(session.sessionId, other.thumbprint)).code).toBe("session_invalid");
    expect((await verify("unknown", ctx.device.thumbprint)).code).toBe("session_invalid");
    expect((await failure(ctx.authority.checkSession("unknown"))).code).toBe("session_invalid");

    const revoked = await paired(ctx);
    await ctx.authority.revoke(revoked.session.sessionId);
    expect((await verify(revoked.session.sessionId, ctx.device.thumbprint)).code).toBe(
      "session_revoked",
    );
    expect((await failure(ctx.authority.checkSession(revoked.session.sessionId))).code).toBe(
      "session_revoked",
    );

    ctx.clock.advance(30 * 24 * 3600 * 1000);
    expect((await verify(session.sessionId, ctx.device.thumbprint)).code).toBe("session_invalid");
    expect((await failure(ctx.authority.checkSession(session.sessionId))).code).toBe(
      "session_invalid",
    );
  });
});

describe("tickets", () => {
  it("opens one socket once, for its session", async () => {
    const ctx = await setup();
    const { session } = await paired(ctx);
    const issued = await ctx.authority.issueTicket(session);
    expect(issued.expiresAt).toBe(ctx.clock.now() + 60_000);
    expect(await ctx.authority.consumeTicket(issued.ticket)).toEqual(session);
    expect((await failure(ctx.authority.consumeTicket(issued.ticket))).code).toBe("ticket_invalid");
    expect((await failure(ctx.authority.consumeTicket("unknown"))).code).toBe("ticket_invalid");
  });

  it("refuses an expired ticket", async () => {
    const ctx = await setup();
    const { session } = await paired(ctx);
    const late = await ctx.authority.issueTicket(session);
    ctx.clock.advance(59_999);
    const onTime = await ctx.authority.issueTicket(session);
    await ctx.authority.consumeTicket(onTime.ticket);
    ctx.clock.advance(1);
    expect((await failure(ctx.authority.consumeTicket(late.ticket))).code).toBe("ticket_invalid");
  });

  it("honours a custom ticket lifetime", async () => {
    const clock = fakeClock();
    const authority = await createPairingAuthority({
      machineKey: await createKeyPair(),
      clock,
      ticketTtlSeconds: 5,
    });
    const device = await createKeyPair();
    const grant = await authority.createGrant({ scopes: ["read"] });
    const proof = await createProof({
      key: device,
      method: "POST",
      url: REDEEM_URL,
      now: clock.now(),
    });
    const { session } = await authority.redeem({
      secret: grant.secret,
      proof,
      method: "POST",
      url: REDEEM_URL,
    });
    const issued = await authority.issueTicket(session);
    expect(issued.expiresAt).toBe(clock.now() + 5000);
    clock.advance(5000);
    expect((await failure(authority.consumeTicket(issued.ticket))).code).toBe("ticket_invalid");
  });

  it("lets exactly one of eight concurrent consumes win", async () => {
    const ctx = await setup();
    const { session } = await paired(ctx);
    const { ticket } = await ctx.authority.issueTicket(session);
    const results = await Promise.allSettled(
      Array.from({ length: 8 }, () => ctx.authority.consumeTicket(ticket)),
    );
    expect(results.filter((result) => result.status === "fulfilled")).toHaveLength(1);
    for (const result of results.filter((r) => r.status === "rejected")) {
      expect(result.reason).toMatchObject({ code: "ticket_invalid" });
    }
  });

  it("re-checks the session: revoked and expired sessions refuse their tickets", async () => {
    const ctx = await setup();
    const revoked = await paired(ctx);
    const revokedTicket = await ctx.authority.issueTicket(revoked.session);
    await ctx.authority.revoke(revoked.session.sessionId);
    expect((await failure(ctx.authority.consumeTicket(revokedTicket.ticket))).code).toBe(
      "session_revoked",
    );

    const clock = fakeClock();
    const authority = await createPairingAuthority({
      machineKey: await createKeyPair(),
      clock,
      sessionTtlSeconds: 1,
    });
    const grant = await authority.createGrant({ scopes: ["read"] });
    const proof = await createProof({
      key: ctx.device,
      method: "POST",
      url: REDEEM_URL,
      now: clock.now(),
    });
    const short = await authority.redeem({
      secret: grant.secret,
      proof,
      method: "POST",
      url: REDEEM_URL,
    });
    const ticket = await authority.issueTicket(short.session);
    clock.advance(2000);
    expect((await failure(authority.consumeTicket(ticket.ticket))).code).toBe("session_invalid");
  });

  it("stores only the ticket's hash", async () => {
    const ctx = await setup();
    const { session } = await paired(ctx);
    const putTicket = ctx.store.putTicket.bind(ctx.store);
    const stored: unknown[] = [];
    ctx.store.putTicket = (ticket) => {
      stored.push(ticket);
      return putTicket(ticket);
    };
    const { ticket } = await ctx.authority.issueTicket(session);
    expect(stored).toEqual([
      {
        ticketHash: await sha256Base64Url(ticket),
        sessionId: session.sessionId,
        expiresAt: expect.any(Number),
      },
    ]);
  });
});

describe("revoke", () => {
  it("notifies a revoked session even when listing records is unavailable", async () => {
    const memory = memoryPairingStore();
    let offline = false;
    let failWrite = false;
    const ctx = await setup({
      ...memory,
      async revoke(id, now) {
        const kind = await memory.revoke(id, now);
        if (failWrite) throw new Error("save failed");
        return kind;
      },
      async list() {
        if (offline) throw new Error("list unavailable");
        return memory.list();
      },
    });
    const { session } = await paired(ctx);
    const heard: RevokeEvent[] = [];
    ctx.authority.onRevoke((event) => heard.push(event));
    offline = true;
    expect(await ctx.authority.revoke(session.sessionId)).toBe(true);
    expect(heard).toEqual([{ id: session.sessionId, kind: "session" }]);
    heard.length = 0;
    failWrite = true;
    await expect(ctx.authority.revoke(session.sessionId)).rejects.toThrow("save failed");
    expect(heard).toEqual([{ id: session.sessionId, kind: "session" }]);
  });

  it("retries saving an already marked session when its grant is revoked again", async () => {
    const memory = memoryPairingStore();
    let attempts = 0;
    const ctx = await setup({
      ...memory,
      async revoke(id, now) {
        const kind = await memory.revoke(id, now);
        if (kind === "session" && ++attempts === 1) throw new Error("disk full");
        return kind;
      },
    });
    const { grant } = await paired(ctx);
    await expect(ctx.authority.revoke(grant.id)).rejects.toThrow("disk full");
    expect(await ctx.authority.revoke(grant.id)).toBe(true);
    expect(attempts).toBe(2);
  });

  it("tells listeners about a session before it resolves", async () => {
    const ctx = await setup();
    const { session } = await paired(ctx);
    let resolved = false;
    const heard: { event: RevokeEvent; resolved: boolean }[] = [];
    ctx.authority.onRevoke((event) => heard.push({ event, resolved }));
    const revoking = ctx.authority.revoke(session.sessionId).then((result) => {
      resolved = true;
      return result;
    });
    expect(await revoking).toBe(true);
    expect(heard).toEqual([{ event: { id: session.sessionId, kind: "session" }, resolved: false }]);
  });

  it("revokes grants too, stops telling a listener that left and ignores one that throws", async () => {
    const ctx = await setup();
    const grant = await ctx.authority.createGrant({ scopes: ["read"] });
    const heard: RevokeEvent[] = [];
    const left: RevokeEvent[] = [];
    ctx.authority.onRevoke(() => {
      throw new Error("listener down");
    });
    ctx.authority.onRevoke((event) => heard.push(event));
    const leave = ctx.authority.onRevoke((event) => left.push(event));
    leave();
    expect(await ctx.authority.revoke(grant.id)).toBe(true);
    expect(heard).toEqual([{ id: grant.id, kind: "grant" }]);
    expect(left).toEqual([]);
    expect((await ctx.authority.list()).grants[0]?.revokedAt).toBe(ctx.clock.now());
  });

  it("resolves false for an unknown id and tells no one", async () => {
    const ctx = await setup();
    const heard: RevokeEvent[] = [];
    ctx.authority.onRevoke((event) => heard.push(event));
    expect(await ctx.authority.revoke("unknown")).toBe(false);
    expect(heard).toEqual([]);
  });
});

describe("list", () => {
  it("shows grants and sessions with no secret, token or hash", async () => {
    const ctx = await setup();
    const { grant, session, accessToken } = await paired(ctx);
    const pending = await ctx.authority.createGrant({ scopes: ["read"], ttlSeconds: 60 });
    const { ticket } = await ctx.authority.issueTicket(session);
    const listed = await ctx.authority.list();
    expect(listed.grants).toEqual([
      {
        id: grant.id,
        scopes: ["read", "send"],
        label: "Julius iPhone",
        createdAt: ctx.clock.now(),
        expiresAt: grant.expiresAt,
        consumedAt: ctx.clock.now(),
        revokedAt: null,
      },
      {
        id: pending.id,
        scopes: ["read"],
        label: null,
        createdAt: ctx.clock.now(),
        expiresAt: pending.expiresAt,
        consumedAt: null,
        revokedAt: null,
      },
    ]);
    expect(listed.sessions).toEqual([
      {
        id: session.sessionId,
        scopes: ["read", "send"],
        label: "Julius iPhone",
        thumbprint: ctx.device.thumbprint,
        createdAt: ctx.clock.now(),
        expiresAt: session.expiresAt,
        revokedAt: null,
        lastSeenAt: null,
      },
    ]);
    const text = JSON.stringify(listed);
    for (const secret of [grant.secret, pending.secret, accessToken, ticket]) {
      expect(text).not.toContain(secret);
      expect(text).not.toContain(await sha256Base64Url(secret));
    }
  });
});

describe("secrets", () => {
  it("never reach an error message or a span attribute", async () => {
    const ctx = await setup();
    const { grant, session, accessToken } = await paired(ctx);
    const { ticket } = await ctx.authority.issueTicket(session);
    const thief = await createKeyPair();
    const requests = [
      await ticketRequest(ctx, accessToken, { key: thief }),
      await ticketRequest(ctx, `${accessToken}x`),
      await ticketRequest(ctx, accessToken, { proofToken: null }),
    ];
    const errors = await Promise.all([
      failure(redeem(ctx, grant.secret)),
      failure(redeem(ctx, `${grant.secret}x`)),
      ...requests.map((request) => failure(ctx.authority.authenticate(request))),
    ]);
    await ctx.authority.consumeTicket(ticket);
    errors.push(await failure(ctx.authority.consumeTicket(ticket)));
    await ctx.authority.revoke(session.sessionId);
    errors.push(
      await failure(ctx.authority.authenticate(await ticketRequest(ctx, accessToken))),
      await failure(ctx.authority.checkSession(session.sessionId)),
    );
    const { d } = await exportKeyPair(ctx.machineKey);
    const text = JSON.stringify([
      errors.map((error) => [error.message, JSON.stringify(error.cause ?? null)]),
      ctx.recorder.spans,
    ]);
    expect(ctx.recorder.spans.length).toBeGreaterThan(0);
    for (const secret of [grant.secret, accessToken, ticket, d]) {
      expect(text).not.toContain(secret);
    }
  });
});

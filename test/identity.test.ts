// Cases 1 to 7 of the first `describe` are T3 Code's `dpop.test.ts`, ported one to one.
import * as NodeCrypto from "node:crypto";
import { calculateJwkThumbprint, exportJWK, importJWK, jwtVerify, SignJWT } from "jose";
import { describe, expect, it } from "vite-plus/test";
import {
  createKeyPair,
  createProof,
  createReplayGuard,
  exportKeyPair,
  importKeyPair,
  memoryReplayStore,
  PROOF_FAILURE_CODES,
  thumbprint,
  verifyProof,
  type ProofFailureCode,
  type PublicJwk,
} from "../src/identity/index.ts";
import type { Clock } from "../src/shared/clock.ts";
import { PROOF_FAILURE_CODES as SHARED_CODES } from "../src/shared/errors.ts";

const URL_TOKEN = "https://example.com/oauth/token";

function b64(value: string | Buffer): string {
  return Buffer.from(value).toString("base64url");
}

function nodeThumbprint(jwk: { crv: string; kty: string; x: string; y: string }): string {
  const json = `{"crv":"${jwk.crv}","kty":"${jwk.kty}","x":"${jwk.x}","y":"${jwk.y}"}`;
  return NodeCrypto.createHash("sha256").update(json).digest("base64url");
}

function accessTokenHash(token: string): string {
  return NodeCrypto.createHash("sha256").update(token).digest("base64url");
}

/** Signs a proof by hand with node:crypto, as T3 Code's test does, so the verifier is checked against an outside signer. */
function signManual(input: {
  readonly method: string;
  readonly url: string;
  readonly iat: number;
  readonly privateKey: NodeCrypto.KeyObject;
  readonly publicJwk: object;
  readonly accessToken?: string;
  readonly header?: object;
  readonly payload?: object;
}): string {
  const header = b64(
    JSON.stringify(input.header ?? { typ: "dpop+jwt", alg: "ES256", jwk: input.publicJwk }),
  );
  const payload = b64(
    JSON.stringify(
      input.payload ?? {
        htm: input.method,
        htu: input.url,
        jti: "proof-1",
        iat: input.iat,
        ...(input.accessToken ? { ath: accessTokenHash(input.accessToken) } : {}),
      },
    ),
  );
  const signature = NodeCrypto.sign("sha256", Buffer.from(`${header}.${payload}`), {
    key: input.privateKey,
    dsaEncoding: "ieee-p1363",
  }).toString("base64url");
  return `${header}.${payload}.${signature}`;
}

function failureCode(result: Awaited<ReturnType<typeof verifyProof>>): ProofFailureCode {
  if (result.ok) throw new Error("expected the proof to fail");
  return result.code;
}

function fakeClock(start = 0): Clock & { t: number } {
  const clock = {
    t: start,
    now: () => clock.t,
    setTimeout: () => 0,
    clearTimeout: () => {},
  };
  return clock;
}

describe("verifyProof (T3 Code's dpop.test.ts)", () => {
  const { privateKey, publicKey } = NodeCrypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
  const publicJwk = publicKey.export({ format: "jwk" }) as PublicJwk;
  const proof = signManual({ method: "POST", url: URL_TOKEN, iat: 100, privateKey, publicJwk });
  const now = 101_000;

  it("verifies an ES256 DPoP proof and returns the RFC 7638 thumbprint", async () => {
    const expected = nodeThumbprint(publicJwk);
    const result = await verifyProof({
      proof,
      method: "POST",
      url: URL_TOKEN,
      now,
      expectedThumbprint: expected,
    });
    if (!result.ok) throw new Error(result.reason);
    expect(result.thumbprint).toBe(expected);
    expect(result.jti).toBe("proof-1");
    expect(result.iat).toBe(100);
    expect(result.jwk).toEqual(publicJwk);
  });

  it("rejects malformed DPoP header and payload JSON", async () => {
    const [header, payload, signature] = proof.split(".");
    const malformedJson = b64("{");

    const malformedHeader = await verifyProof({
      proof: `${malformedJson}.${payload}.${signature}`,
      method: "POST",
      url: URL_TOKEN,
      now,
    });
    expect(malformedHeader).toMatchObject({
      ok: false,
      code: "malformed_proof",
      reason: "Invalid DPoP JWT header.",
    });

    const malformedPayload = await verifyProof({
      proof: `${header}.${malformedJson}.${signature}`,
      method: "POST",
      url: URL_TOKEN,
      now,
    });
    expect(malformedPayload).toMatchObject({
      ok: false,
      code: "malformed_proof",
      reason: "Invalid DPoP JWT payload.",
    });
  });

  it("rejects method, URL, thumbprint, and time-window mismatches", async () => {
    const expected = nodeThumbprint(publicJwk);
    const base = { proof, method: "POST", url: URL_TOKEN, now, expectedThumbprint: expected };
    expect((await verifyProof({ ...base, method: "GET" })).ok).toBe(false);
    expect((await verifyProof({ ...base, url: "https://example.com/other" })).ok).toBe(false);
    expect((await verifyProof({ ...base, expectedThumbprint: "other-thumbprint" })).ok).toBe(false);
    expect((await verifyProof({ ...base, now: 1_000_000 })).ok).toBe(false);
  });

  it("reports a time-window failure only after the proof signature is valid", async () => {
    const expected = nodeThumbprint(publicJwk);
    const outside = await verifyProof({
      proof,
      method: "POST",
      url: URL_TOKEN,
      now: 1_000_000,
      expectedThumbprint: expected,
    });
    expect(failureCode(outside)).toBe("time_window");

    const other = NodeCrypto.generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey;
    const invalidSignatureProof = signManual({
      method: "POST",
      url: URL_TOKEN,
      iat: 100,
      privateKey: other,
      publicJwk,
    });
    const invalidSignature = await verifyProof({
      proof: invalidSignatureProof,
      method: "POST",
      url: URL_TOKEN,
      now: 1_000_000,
      expectedThumbprint: expected,
    });
    expect(failureCode(invalidSignature)).toBe("invalid_signature");
  });

  it("requires the RFC 9449 access token hash when an access token is expected", async () => {
    const expected = nodeThumbprint(publicJwk);
    const url = "https://example.com/v1/environments/env/connect";
    const accessTokenProof = signManual({
      method: "POST",
      url,
      iat: 100,
      privateKey,
      publicJwk,
      accessToken: "clerk-access-token",
    });
    const base = { method: "POST", url, now, expectedThumbprint: expected };

    expect(
      (
        await verifyProof({
          ...base,
          proof: accessTokenProof,
          accessToken: "clerk-access-token",
        })
      ).ok,
    ).toBe(true);

    const missingHash = await verifyProof({
      proof,
      method: "POST",
      url: URL_TOKEN,
      now,
      expectedThumbprint: expected,
      accessToken: "clerk-access-token",
    });
    expect(missingHash).toMatchObject({
      ok: false,
      code: "access_token_hash_mismatch",
      reason: "DPoP access token hash mismatch.",
    });

    const mismatched = await verifyProof({
      ...base,
      proof: accessTokenProof,
      accessToken: "other-access-token",
    });
    expect(mismatched).toMatchObject({
      ok: false,
      code: "access_token_hash_mismatch",
      reason: "DPoP access token hash mismatch.",
    });
  });

  it("normalizes htu by excluding query and fragment components per RFC 9449", async () => {
    const queryProof = signManual({
      method: "POST",
      url: "https://example.com/v1/environments/env/connect",
      iat: 100,
      privateKey,
      publicJwk,
    });
    const result = await verifyProof({
      proof: queryProof,
      method: "POST",
      url: "https://example.com/v1/environments/env/connect?foo=bar#frag",
      now,
      expectedThumbprint: nodeThumbprint(publicJwk),
    });
    expect(result.ok).toBe(true);
  });

  it("rejects DPoP public JWK headers that expose private key material", async () => {
    const privateJwk = privateKey.export({ format: "jwk" });
    const leaking = signManual({
      method: "POST",
      url: URL_TOKEN,
      iat: 100,
      privateKey,
      publicJwk: privateJwk,
    });
    const result = await verifyProof({
      proof: leaking,
      method: "POST",
      url: URL_TOKEN,
      now,
      expectedThumbprint: nodeThumbprint(publicJwk),
    });
    expect(result).toMatchObject({
      ok: false,
      code: "malformed_proof",
      reason: "Invalid DPoP JWT header.",
    });
  });
});

describe("keys", () => {
  it("creates a non-extractable pair that cannot be exported", async () => {
    const pair = await createKeyPair();
    expect(pair.signingKey.extractable).toBe(false);
    expect(pair.agreementKey.extractable).toBe(false);
    expect(pair.signingKey.usages).toEqual(["sign"]);
    expect(pair.agreementKey.usages).toEqual(["deriveBits"]);
    expect(pair.publicJwk).toEqual({
      kty: "EC",
      crv: "P-256",
      x: expect.any(String),
      y: expect.any(String),
    });
    expect(pair.thumbprint).toBe(nodeThumbprint(pair.publicJwk));
    await expect(exportKeyPair(pair)).rejects.toBeInstanceOf(TypeError);
  });

  it("round-trips an extractable pair through export and import", async () => {
    const pair = await createKeyPair({ extractable: true });
    const privateJwk = await exportKeyPair(pair);
    expect(Object.keys(privateJwk).sort()).toEqual(["crv", "d", "kty", "x", "y"]);
    const restored = await importKeyPair(JSON.parse(JSON.stringify(privateJwk)));
    expect(restored.thumbprint).toBe(pair.thumbprint);
    expect(restored.publicJwk).toEqual(pair.publicJwk);
    expect(await exportKeyPair(restored)).toEqual(privateJwk);

    const result = await verifyProof({
      proof: await createProof({ key: restored, method: "GET", url: URL_TOKEN, now: 5_000 }),
      method: "GET",
      url: URL_TOKEN,
      now: 5_000,
      expectedThumbprint: pair.thumbprint,
    });
    expect(result.ok).toBe(true);
  });

  it("uses one scalar for signing and key agreement", async () => {
    const a = await createKeyPair({ extractable: true });
    const b = await createKeyPair();
    const agreementJwk = await crypto.subtle.exportKey("jwk", a.agreementKey);
    expect(agreementJwk.d).toBe((await exportKeyPair(a)).d);

    const publicOf = (jwk: PublicJwk) =>
      crypto.subtle.importKey("jwk", jwk, { name: "ECDH", namedCurve: "P-256" }, false, []);
    const ab = await crypto.subtle.deriveBits(
      { name: "ECDH", public: await publicOf(b.publicJwk) },
      a.agreementKey,
      256,
    );
    const ba = await crypto.subtle.deriveBits(
      { name: "ECDH", public: await publicOf(a.publicJwk) },
      b.agreementKey,
      256,
    );
    expect(Buffer.from(ab).equals(Buffer.from(ba))).toBe(true);
  });

  it("rejects a private JWK that is not on the curve", async () => {
    const pair = await createKeyPair({ extractable: true });
    const privateJwk = await exportKeyPair(pair);
    await expect(importKeyPair({ ...privateJwk, x: privateJwk.y })).rejects.toThrow();
  });
});

describe("thumbprint (RFC 7638)", () => {
  // The P-256 key of RFC 7517 appendix A.1.
  const rfcKey: PublicJwk = {
    kty: "EC",
    crv: "P-256",
    x: "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",
    y: "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM",
  };

  it("hashes crv, kty, x, y in that order with SHA-256, as an independent computation does", async () => {
    const canonical =
      '{"crv":"P-256","kty":"EC","x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4","y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM"}';
    const expected = NodeCrypto.createHash("sha256").update(canonical).digest("base64url");
    expect(await thumbprint(rfcKey)).toBe(expected);
    expect(await thumbprint(rfcKey)).toBe(await calculateJwkThumbprint({ ...rfcKey }, "sha256"));
  });

  it("does not depend on member order or extra members", async () => {
    const reordered = { y: rfcKey.y, x: rfcKey.x, crv: rfcKey.crv, kty: rfcKey.kty };
    expect(await thumbprint(reordered)).toBe(await thumbprint(rfcKey));
    const withExtras = { ...rfcKey, kid: "a", use: "sig" } as PublicJwk;
    expect(await thumbprint(withExtras)).toBe(await thumbprint(rfcKey));
  });

  it("is 43 base64url characters", async () => {
    expect(await thumbprint(rfcKey)).toMatch(/^[A-Za-z0-9_-]{43}$/);
  });
});

describe("createProof", () => {
  it("builds a compact ES256 JWT with the claims RFC 9449 names", async () => {
    const key = await createKeyPair();
    const proof = await createProof({
      key,
      method: "post",
      url: "https://example.com/a/b?x=1#frag",
      accessToken: "token-1",
      now: 1_700_000_123_456,
      jti: "id-1",
    });
    const [header, payload] = proof
      .split(".")
      .slice(0, 2)
      .map((part) => JSON.parse(Buffer.from(part, "base64url").toString()));
    expect(header).toEqual({ typ: "dpop+jwt", alg: "ES256", jwk: key.publicJwk });
    expect(payload).toEqual({
      htm: "POST",
      htu: "https://example.com/a/b",
      jti: "id-1",
      iat: 1_700_000_123,
      ath: accessTokenHash("token-1"),
    });
    expect(proof.split(".")[2]).toMatch(/^[A-Za-z0-9_-]{86}$/);
  });

  it("omits ath without an access token and generates distinct jti values", async () => {
    const key = await createKeyPair();
    const a = await createProof({ key, method: "GET", url: URL_TOKEN });
    const b = await createProof({ key, method: "GET", url: URL_TOKEN });
    const claims = (proof: string) =>
      JSON.parse(Buffer.from(proof.split(".")[1]!, "base64url").toString());
    expect(claims(a)).not.toHaveProperty("ath");
    expect(claims(a).jti).not.toBe(claims(b).jti);
    expect(claims(a).jti).toMatch(/^[A-Za-z0-9_-]{22}$/);
  });

  it("rejects a URL that does not parse", async () => {
    const key = await createKeyPair();
    await expect(createProof({ key, method: "GET", url: "not a url" })).rejects.toBeInstanceOf(
      TypeError,
    );
  });
});

describe("verifyProof failures", () => {
  const now = 1_700_000_000_000;
  const iat = now / 1000;

  async function setup() {
    const key = await createKeyPair();
    const proof = await createProof({ key, method: "POST", url: URL_TOKEN, now, jti: "j" });
    return { key, proof };
  }

  it("covers every failure code", () => {
    expect(PROOF_FAILURE_CODES).toBe(SHARED_CODES);
  });

  it("accepts a fresh proof and returns its claims", async () => {
    const { key, proof } = await setup();
    expect(
      await verifyProof({
        proof,
        method: "post",
        url: URL_TOKEN,
        now,
        expectedThumbprint: key.thumbprint,
      }),
    ).toEqual({ ok: true, thumbprint: key.thumbprint, jwk: key.publicJwk, jti: "j", iat });
  });

  it.each([null, undefined, "", "   "])("missing_proof for %j", async (proof) => {
    expect(failureCode(await verifyProof({ proof, method: "GET", url: URL_TOKEN }))).toBe(
      "missing_proof",
    );
  });

  it.each(["a.b", "a.b.c.d", "a..c", ".b.c", "abc"])("malformed_proof for %j", async (proof) => {
    expect(failureCode(await verifyProof({ proof, method: "GET", url: URL_TOKEN }))).toBe(
      "malformed_proof",
    );
  });

  it.each([
    ["typ", { typ: "JWT" }],
    ["alg", { alg: "ES384" }],
    ["alg none", { alg: "none" }],
    ["kty", { jwk: { kty: "RSA" } }],
    ["crv", { jwk: { crv: "P-384" } }],
    ["a missing x", { jwk: { x: "" } }],
  ])("malformed_proof for a wrong %s in the header", async (_name, change) => {
    const { privateKey, publicKey } = NodeCrypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
    const jwk = publicKey.export({ format: "jwk" });
    const header: Record<string, unknown> = { typ: "dpop+jwt", alg: "ES256", jwk };
    for (const [name, value] of Object.entries(change)) {
      header[name] = name === "jwk" ? { ...jwk, ...(value as object) } : value;
    }
    const proof = signManual({
      method: "POST",
      url: URL_TOKEN,
      iat,
      privateKey,
      publicJwk: jwk,
      header,
    });
    expect(failureCode(await verifyProof({ proof, method: "POST", url: URL_TOKEN, now }))).toBe(
      "malformed_proof",
    );
  });

  it.each([
    ["htm", { htm: 5 }],
    ["htu", { htu: "" }],
    ["jti", { jti: undefined }],
    ["a fractional iat", { iat: 1.5 }],
    ["a string iat", { iat: "1700000000" }],
    ["a numeric ath", { ath: 4 }],
  ])("malformed_proof for a bad %s in the payload", async (_name, change) => {
    const { privateKey, publicKey } = NodeCrypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
    const jwk = publicKey.export({ format: "jwk" });
    const payload = { htm: "POST", htu: URL_TOKEN, jti: "j", iat, ...change };
    const proof = signManual({
      method: "POST",
      url: URL_TOKEN,
      iat,
      privateKey,
      publicJwk: jwk,
      payload,
    });
    expect(failureCode(await verifyProof({ proof, method: "POST", url: URL_TOKEN, now }))).toBe(
      "malformed_proof",
    );
  });

  it("invalid_proof for segments that are not base64url or a key that is not on the curve", async () => {
    const { key, proof } = await setup();
    const [header, payload, signature] = proof.split(".");
    expect(
      failureCode(
        await verifyProof({
          proof: `!!!.${payload}.${signature}`,
          method: "POST",
          url: URL_TOKEN,
          now,
        }),
      ),
    ).toBe("invalid_proof");
    expect(
      failureCode(
        await verifyProof({
          proof: `${header}.${payload}.***`,
          method: "POST",
          url: URL_TOKEN,
          now,
        }),
      ),
    ).toBe("invalid_proof");

    const offCurve = { ...key.publicJwk, y: key.publicJwk.x };
    const forged = signManual({
      method: "POST",
      url: URL_TOKEN,
      iat,
      privateKey: NodeCrypto.generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey,
      publicJwk: offCurve,
    });
    expect(
      failureCode(await verifyProof({ proof: forged, method: "POST", url: URL_TOKEN, now })),
    ).toBe("invalid_proof");
  });

  it("key_mismatch, method_mismatch and url_mismatch", async () => {
    const { key, proof } = await setup();
    const other = await createKeyPair();
    expect(
      failureCode(
        await verifyProof({
          proof,
          method: "POST",
          url: URL_TOKEN,
          now,
          expectedThumbprint: other.thumbprint,
        }),
      ),
    ).toBe("key_mismatch");
    expect(failureCode(await verifyProof({ proof, method: "GET", url: URL_TOKEN, now }))).toBe(
      "method_mismatch",
    );
    expect(
      failureCode(
        await verifyProof({ proof, method: "POST", url: "https://example.com/oauth/other", now }),
      ),
    ).toBe("url_mismatch");
    expect(
      failureCode(
        await verifyProof({ proof, method: "POST", url: "https://evil.example/oauth/token", now }),
      ),
    ).toBe("url_mismatch");
    expect(failureCode(await verifyProof({ proof, method: "POST", url: "not a url", now }))).toBe(
      "url_mismatch",
    );
    expect(
      (
        await verifyProof({
          proof,
          method: "POST",
          url: URL_TOKEN,
          now,
          expectedThumbprint: key.thumbprint,
        })
      ).ok,
    ).toBe(true);
  });

  it("accepts a rewritten origin only when it is listed and the path is the request's", async () => {
    const key = await createKeyPair();
    const signedFor = "https://machine.example.com/fleetlink/ticket";
    const proof = await createProof({ key, method: "POST", url: signedFor, now });
    const behindProxy = "http://127.0.0.1:4000/fleetlink/ticket";
    const base = { proof, method: "POST", url: behindProxy, now };

    expect(failureCode(await verifyProof(base))).toBe("url_mismatch");
    expect(failureCode(await verifyProof({ ...base, acceptedOrigins: [] }))).toBe("url_mismatch");
    expect(
      failureCode(await verifyProof({ ...base, acceptedOrigins: ["https://other.example.com"] })),
    ).toBe("url_mismatch");
    expect(
      (await verifyProof({ ...base, acceptedOrigins: ["https://machine.example.com"] })).ok,
    ).toBe(true);
    expect(
      (await verifyProof({ ...base, acceptedOrigins: ["https://machine.example.com/"] })).ok,
    ).toBe(true);
    expect(
      failureCode(
        await verifyProof({
          ...base,
          url: "http://127.0.0.1:4000/fleetlink/redeem",
          acceptedOrigins: ["https://machine.example.com"],
        }),
      ),
    ).toBe("url_mismatch");
  });

  it("access_token_hash_mismatch when the proof has no ath", async () => {
    const { proof } = await setup();
    expect(
      failureCode(
        await verifyProof({ proof, method: "POST", url: URL_TOKEN, now, accessToken: "t" }),
      ),
    ).toBe("access_token_hash_mismatch");
  });

  it("invalid_signature for a flipped signature bit and for a tampered payload", async () => {
    const { proof } = await setup();
    const [header, payload, signature] = proof.split(".") as [string, string, string];
    const bytes = Buffer.from(signature, "base64url");
    bytes[10]! ^= 1;
    const flipped = `${header}.${payload}.${bytes.toString("base64url")}`;
    expect(
      failureCode(await verifyProof({ proof: flipped, method: "POST", url: URL_TOKEN, now })),
    ).toBe("invalid_signature");

    const claims = JSON.parse(Buffer.from(payload, "base64url").toString());
    const tampered = `${header}.${b64(JSON.stringify({ ...claims, jti: "other" }))}.${signature}`;
    expect(
      failureCode(await verifyProof({ proof: tampered, method: "POST", url: URL_TOKEN, now })),
    ).toBe("invalid_signature");
  });

  it("time_window at the edges of the age and the clock skew", async () => {
    const { proof } = await setup();
    const at = (seconds: number) =>
      verifyProof({ proof, method: "POST", url: URL_TOKEN, now: now + seconds * 1000 });
    expect((await at(0)).ok).toBe(true);
    expect((await at(300)).ok).toBe(true);
    expect(failureCode(await at(301))).toBe("time_window");
    expect((await at(-5)).ok).toBe(true);
    expect(failureCode(await at(-6))).toBe("time_window");
  });

  it("honours maxAgeSeconds", async () => {
    const { proof } = await setup();
    const at = (seconds: number, maxAgeSeconds: number) =>
      verifyProof({
        proof,
        method: "POST",
        url: URL_TOKEN,
        now: now + seconds * 1000,
        maxAgeSeconds,
      });
    expect((await at(30, 30)).ok).toBe(true);
    expect(failureCode(await at(31, 30))).toBe("time_window");
    expect((await at(3000, 3600)).ok).toBe(true);
  });

  it("never throws on garbage", async () => {
    const garbage = [
      "{}",
      "...",
      "a.b.c",
      "é.é.é",
      "e30.e30.e30",
      `${b64("[]")}.${b64("[]")}.${b64("x")}`,
      "\u0000.\u0000.\u0000",
    ];
    for (const proof of garbage) {
      const result = await verifyProof({ proof, method: "GET", url: URL_TOKEN, now });
      expect(result.ok).toBe(false);
      if (!result.ok) expect(PROOF_FAILURE_CODES).toContain(result.code);
    }
  });
});

describe("ReplayGuard", () => {
  const input = { thumbprint: "t1", jti: "j1", iat: 1_000 };

  it("accepts a proof id once and refuses it again", async () => {
    const clock = fakeClock(1_000_000);
    const guard = createReplayGuard({ clock });
    expect(await guard.check(input)).toBe(true);
    expect(await guard.check(input)).toBe(false);
    expect(await guard.check(input)).toBe(false);
  });

  it("keys on the thumbprint and the jti together", async () => {
    const guard = createReplayGuard({ clock: fakeClock(1_000_000) });
    expect(await guard.check(input)).toBe(true);
    expect(await guard.check({ ...input, jti: "j2" })).toBe(true);
    expect(await guard.check({ ...input, thumbprint: "t2" })).toBe(true);
    expect(await guard.check({ ...input, jti: "j2" })).toBe(false);
  });

  it("forgets an id once the proof can no longer pass the time window", async () => {
    const clock = fakeClock(1_000_000);
    const guard = createReplayGuard({ clock, maxAgeSeconds: 300 });
    expect(await guard.check(input)).toBe(true);
    clock.t = 1_300_999;
    expect(await guard.check(input)).toBe(false);
    clock.t = 1_301_000;
    expect(await guard.check(input)).toBe(true);
  });

  it("refuses the replay of a proof verifyProof still accepts, up to its last second", async () => {
    const key = await createKeyPair();
    const clock = fakeClock(1_700_000_000_000);
    const guard = createReplayGuard({ clock });
    const proof = await createProof({ key, method: "GET", url: URL_TOKEN, now: clock.t });
    const run = async () => {
      const result = await verifyProof({ proof, method: "GET", url: URL_TOKEN, now: clock.t });
      if (!result.ok) return result.code;
      return (await guard.check(result)) ? "fresh" : "replayed";
    };
    expect(await run()).toBe("fresh");
    expect(await run()).toBe("replayed");
    clock.t += 300_999;
    expect(await run()).toBe("replayed");
    clock.t += 1;
    expect(await run()).toBe("time_window");
  });

  it("uses a store the host supplies", async () => {
    const remembered: Array<[string, number]> = [];
    const guard = createReplayGuard({
      maxAgeSeconds: 10,
      store: {
        remember: async (key, expiresAt) => {
          remembered.push([key, expiresAt]);
          return remembered.length === 1;
        },
      },
    });
    expect(await guard.check(input)).toBe(true);
    expect(await guard.check(input)).toBe(false);
    expect(remembered[0]![1]).toBe((1_000 + 10 + 1) * 1000);
    expect(remembered[0]![0]).toBe(remembered[1]![0]);
    expect(remembered[0]![0]).not.toContain("j1");
  });
});

describe("memoryReplayStore", () => {
  it("refuses a live key and accepts it again after expiry", async () => {
    const clock = fakeClock(100);
    const store = memoryReplayStore({ clock });
    expect(await store.remember("a", 200)).toBe(true);
    expect(await store.remember("a", 200)).toBe(false);
    clock.t = 199;
    expect(await store.remember("a", 300)).toBe(false);
    clock.t = 200;
    expect(await store.remember("a", 300)).toBe(true);
  });

  it("does not hold a key that has already expired", async () => {
    const store = memoryReplayStore({ clock: fakeClock(100) });
    expect(await store.remember("a", 100)).toBe(true);
    expect(await store.remember("a", 100)).toBe(true);
  });

  it("stays bounded: a full store refuses new keys instead of forgetting old ones, and frees room as entries expire", async () => {
    const clock = fakeClock(0);
    const store = memoryReplayStore({ clock, maxEntries: 3 });
    expect(await store.remember("a", 10)).toBe(true);
    expect(await store.remember("b", 20)).toBe(true);
    expect(await store.remember("c", 30)).toBe(true);
    expect(await store.remember("d", 40)).toBe(false);
    expect(await store.remember("a", 10)).toBe(false);
    clock.t = 10;
    expect(await store.remember("d", 40)).toBe(true);
    expect(await store.remember("e", 50)).toBe(false);
    clock.t = 40;
    expect(await store.remember("e", 50)).toBe(true);
    expect(await store.remember("b", 60)).toBe(true);
  });

  it("holds one entry per key however often it is replayed", async () => {
    const store = memoryReplayStore({ clock: fakeClock(0), maxEntries: 2 });
    for (let i = 0; i < 50; i++) await store.remember("a", 10);
    expect(await store.remember("b", 10)).toBe(true);
    expect(await store.remember("c", 10)).toBe(false);
  });
});

describe("jose cross-check", () => {
  it("verifies a fleetlink proof with jose, and the thumbprints agree", async () => {
    const key = await createKeyPair();
    const proof = await createProof({
      key,
      method: "POST",
      url: "https://example.com/token?q=1",
      accessToken: "tok",
      now: 1_700_000_000_000,
      jti: "jose-1",
    });
    const { payload, protectedHeader } = await jwtVerify(
      proof,
      (header) => importJWK(header.jwk!, "ES256"),
      { typ: "dpop+jwt", algorithms: ["ES256"], currentDate: new Date(1_700_000_000_000) },
    );
    expect(payload).toMatchObject({ htm: "POST", htu: "https://example.com/token", jti: "jose-1" });
    const jwk = protectedHeader.jwk!;
    expect(jwk).toEqual(key.publicJwk);
    expect(await calculateJwkThumbprint(jwk, "sha256")).toBe(key.thumbprint);
    expect(await thumbprint(jwk as PublicJwk)).toBe(key.thumbprint);
  });

  it("verifies a proof signed with jose", async () => {
    const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, [
      "sign",
      "verify",
    ]);
    const publicJwk = await exportJWK(pair.publicKey);
    const proof = await new SignJWT({
      htm: "POST",
      htu: "https://example.com/token",
      jti: "jose-2",
      iat: 1_700_000_000,
      ath: accessTokenHash("tok"),
    })
      .setProtectedHeader({ typ: "dpop+jwt", alg: "ES256", jwk: publicJwk })
      .sign(pair.privateKey);

    const expected = await calculateJwkThumbprint(publicJwk, "sha256");
    const result = await verifyProof({
      proof,
      method: "POST",
      url: "https://example.com/token?ignored=1",
      accessToken: "tok",
      now: 1_700_000_010_000,
      expectedThumbprint: expected,
    });
    expect(result).toMatchObject({
      ok: true,
      thumbprint: expected,
      jti: "jose-2",
      iat: 1_700_000_000,
    });

    const wrongKey = await verifyProof({
      proof,
      method: "POST",
      url: "https://example.com/token",
      now: 1_700_000_010_000,
      expectedThumbprint: (await createKeyPair()).thumbprint,
    });
    expect(failureCode(wrongKey)).toBe("key_mismatch");
  });
});

import { describe, expect, it } from "vite-plus/test";
import {
  FleetlinkError,
  type Frame,
  errorStatus,
  isErrorCode,
  isFrame,
  isHostError,
  isHostErrorCode,
  isLoopbackHost,
  machineDeadlineMs,
  parseFrame,
} from "../src/index.ts";
import { fromBase64Url, sha256Base64Url, toBase64Url } from "../src/shared/encoding.ts";

const trace = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
const jwk = { kty: "EC", crv: "P-256", x: "AAAA", y: "BBBB" } as const;

const endpoint = {
  route: "loopback",
  httpUrl: "http://127.0.0.1:4000",
  wsUrl: "ws://127.0.0.1:4000/fleetlink/ws",
  needsEnvelope: false,
};

const valid: Frame[] = [
  {
    t: "hello",
    v: 1,
    epoch: "e1",
    sessionId: "s1",
    scopes: ["read"],
    machine: "m",
    heartbeatMs: 15_000,
  },
  {
    t: "hello",
    v: 1,
    epoch: "e1",
    sessionId: "s1",
    scopes: ["read"],
    machine: "m",
    heartbeatMs: 15_000,
    endpoints: [endpoint],
  },
  { t: "endpoints", endpoints: [endpoint] },
  { t: "snapshot", topic: "sessions", seq: 0, data: null },
  { t: "event", topic: "sessions", seq: 1, data: { a: 1 }, at: 1, trace },
  { t: "gap", topic: "sessions", from: 3, oldest: 10, head: 20 },
  { t: "req", id: "1", method: "send", params: { text: "hi" }, timeoutMs: 15_000, trace },
  { t: "res", id: "1", ok: true, result: 1, trace },
  {
    t: "res",
    id: "1",
    ok: false,
    error: {
      code: "deadline_exceeded",
      message: "late",
      traceId: "4bf92f3577b34da6a3ce929d0e0e4736",
    },
    trace,
  },
  { t: "ping", ts: 1 },
  { t: "pong", ts: 1 },
  {
    t: "env-open",
    v: 1,
    sessionId: "s1",
    client: jwk,
    epk: jwk,
    nonce: "bm9uY2U",
    iat: 1,
    sig: "c2ln",
  },
  { t: "env-accept", v: 1, epk: jwk, nonce: "bm9uY2U", sig: "c2ln" },
  { t: "sealed", n: 0, d: "Y3Q" },
];

describe("parseFrame", () => {
  it.each(valid.map((frame) => [frame.t, frame] as const))("accepts %s", (_t, frame) => {
    expect(parseFrame(JSON.stringify(frame))).toEqual(frame);
  });

  it.each([
    ["not JSON", "{"],
    ["unknown type", JSON.stringify({ t: "nope" })],
    ["an array", "[]"],
    ["endpoints without a url", JSON.stringify({ t: "endpoints", endpoints: [{ route: "x" }] })],
    [
      "endpoints with a bad url",
      JSON.stringify({ t: "endpoints", endpoints: [{ ...endpoint, httpUrl: "not a url" }] }),
    ],
    ["event with seq 0", JSON.stringify({ t: "event", topic: "a", seq: 0, data: 1, at: 1 })],
    ["event without data", JSON.stringify({ t: "event", topic: "a", seq: 1, at: 1 })],
    ["req without trace", JSON.stringify({ t: "req", id: "1", method: "m", timeoutMs: 1 })],
    [
      "req with zero trace id",
      JSON.stringify({
        t: "req",
        id: "1",
        method: "m",
        timeoutMs: 1,
        trace: `00-${"0".repeat(32)}-00f067aa0ba902b7-01`,
      }),
    ],
    [
      "res with unknown code",
      JSON.stringify({
        t: "res",
        id: "1",
        ok: false,
        error: { code: "nope", message: "", traceId: "" },
        trace,
      }),
    ],
    [
      "env-open with a private key",
      JSON.stringify({
        ...valid.find((frame) => frame.t === "env-open"),
        client: { ...jwk, d: "AAAA" },
      }),
    ],
    ["sealed with a negative counter", JSON.stringify({ t: "sealed", n: -1, d: "Y3Q" })],
  ])("rejects %s", (_name, text) => {
    expect(parseFrame(text)).toBeNull();
  });

  it("rejects frames over the size limit", () => {
    const big = JSON.stringify({
      t: "event",
      topic: "a",
      seq: 1,
      at: 1,
      data: "x".repeat(1024 * 1024),
    });
    expect(parseFrame(big)).toBeNull();
    expect(isFrame(JSON.parse(big))).toBe(true);
  });
});

describe("errors", () => {
  it("round-trips through the wire form with a trace id", () => {
    const error = new FleetlinkError("session_revoked", "Revoked.");
    const wire = error.toWire("abc");
    expect(wire).toEqual({ code: "session_revoked", message: "Revoked.", traceId: "abc" });
    const back = FleetlinkError.fromWire(wire);
    expect(back).toBeInstanceOf(FleetlinkError);
    expect([back.code, back.traceId]).toEqual(["session_revoked", "abc"]);
  });

  it("maps codes to HTTP statuses", () => {
    expect(errorStatus("time_window")).toBe(401);
    expect(errorStatus("insufficient_scope")).toBe(403);
    expect(errorStatus("rate_limited")).toBe(429);
    expect(errorStatus("internal_error")).toBe(500);
  });
});

describe("host error codes", () => {
  it("accepts a host prefix and a short lowercase name, and nothing else", () => {
    for (const code of ["host:session_busy", "host:a", "host:quota.exceeded-2"])
      expect(isHostErrorCode(code), code).toBe(true);
    for (const code of [
      "host:",
      "host:Busy",
      "host:two words",
      "busy",
      "timeout",
      `host:${"a".repeat(65)}`,
    ])
      expect(isHostErrorCode(code), code).toBe(false);
    expect(isErrorCode("host:session_busy")).toBe(false);
  });

  it("keeps a host code through the wire form, and types it apart from the library's", () => {
    const error = new FleetlinkError("host:session_busy", "The session is busy.");
    const wire = error.toWire("t1");
    expect(wire).toEqual({
      code: "host:session_busy",
      message: "The session is busy.",
      traceId: "t1",
    });
    const back = FleetlinkError.fromWire(wire);
    expect(isHostError(back, "host:session_busy")).toBe(true);
    expect(isHostError(back, "host:other")).toBe(false);
    expect(isHostError(new FleetlinkError("timeout"))).toBe(false);
    if (isHostError(back)) {
      const code: `host:${string}` = back.code;
      expect(code).toBe("host:session_busy");
    }
    // @ts-expect-error: a code outside the library's union needs the host prefix.
    expect(new FleetlinkError("session_busy").code).toBe("session_busy");
  });
});

describe("helpers", () => {
  it("encodes base64url without padding", async () => {
    const bytes = new Uint8Array([251, 255, 191]);
    expect(toBase64Url(bytes)).toBe("-_-_");
    expect(fromBase64Url("-_-_")).toEqual(bytes);
    expect(() => fromBase64Url("a+b")).toThrow(SyntaxError);
    expect(await sha256Base64Url("abc")).toBe("ungWv48Bz-pBQUDeXa4iI7ADYaOWF3qctBD_YfIAFa0");
  });

  it("knows loopback hosts", () => {
    for (const host of ["localhost", "127.0.0.1", "127.8.9.10", "::1", "[::1]"])
      expect(isLoopbackHost(host), host).toBe(true);
    for (const host of ["0.0.0.0", "100.64.0.1", "example.com", "128.0.0.1"])
      expect(isLoopbackHost(host), host).toBe(false);
  });

  it("gives the machine a deadline a second before the client's timeout", () => {
    expect(machineDeadlineMs(15_000)).toBe(14_000);
    expect(machineDeadlineMs(1_500)).toBe(750);
  });
});

import { describe, expect, it } from "vite-plus/test";
import {
  buildPairingLink,
  readPairingLink,
  type PairingLinkPayload,
} from "../src/pairing/index.ts";

const payload: PairingLinkPayload = {
  v: 1,
  endpoints: [
    {
      route: "tailscale",
      httpUrl: "https://box.tailnet.ts.net",
      wsUrl: "wss://box.tailnet.ts.net/fleetlink/ws",
      needsEnvelope: false,
    },
    {
      route: "quick-tunnel",
      httpUrl: "https://random-words.trycloudflare.com",
      wsUrl: "wss://random-words.trycloudflare.com/fleetlink/ws",
      needsEnvelope: true,
    },
    {
      route: "loopback",
      httpUrl: "http://127.0.0.1:4000",
      wsUrl: "ws://127.0.0.1:4000/fleetlink/ws",
      needsEnvelope: false,
    },
  ],
  machineThumbprint: "mt-0123456789abcdefghijklmnopqrstuvwxyzABCDEFG",
  secret: "s3cret_-value",
  label: "Slimbook, é中😀",
};

function withFragment(value: unknown, base = "https://app.example/pair"): string {
  const encoded = Buffer.from(JSON.stringify(value)).toString("base64url");
  return `${base}#fleetlink=${encoded}`;
}

describe("pairing link", () => {
  it("round-trips a payload with several endpoints and a non-ASCII label", () => {
    const link = buildPairingLink({ base: "https://app.example/pair", payload });
    expect(readPairingLink(link)).toEqual(payload);
    expect(readPairingLink(new URL(link))).toEqual(payload);
  });

  it("round-trips a payload without a label", () => {
    const { label: _label, ...rest } = payload;
    const link = buildPairingLink({ base: "https://app.example/pair", payload: rest });
    const read = readPairingLink(link);
    expect(read).toEqual(rest);
    expect(read).not.toHaveProperty("label");
  });

  it("puts the payload after the # so no server sees the secret", () => {
    const link = buildPairingLink({ base: "https://app.example/pair?utm=1", payload });
    const url = new URL(link);
    expect(url.hash.startsWith("#fleetlink=")).toBe(true);
    expect(url.search).toBe("?utm=1");
    expect(link.split("#")[0]).not.toContain(payload.secret);
    expect(link.split("#")[0]).not.toContain("fleetlink=");
    expect(url.hash).toMatch(/^#fleetlink=[A-Za-z0-9_-]+$/);
  });

  it("replaces a fragment the base already has", () => {
    const link = buildPairingLink({ base: "https://app.example/pair#old=1", payload });
    expect(link).not.toContain("old=1");
    expect(readPairingLink(link)).toEqual(payload);
  });

  it("reads the link among other fragment parameters", () => {
    const link = `${buildPairingLink({ base: "https://app.example/pair", payload })}&other=1`;
    expect(readPairingLink(link)).toEqual(payload);
  });

  it("returns null for a URL with no payload", () => {
    expect(readPairingLink("https://app.example/pair")).toBeNull();
    expect(readPairingLink("https://app.example/pair#")).toBeNull();
    expect(readPairingLink("https://app.example/pair#fleetlink=")).toBeNull();
    expect(readPairingLink("https://app.example/pair#other=1")).toBeNull();
    expect(readPairingLink("https://app.example/pair?fleetlink=abc")).toBeNull();
  });

  it("returns null for a string that is not a URL", () => {
    expect(readPairingLink("not a url")).toBeNull();
    expect(readPairingLink("")).toBeNull();
  });

  it("returns null for a payload that is not base64url, UTF-8 or JSON", () => {
    expect(readPairingLink("https://app.example/pair#fleetlink=***")).toBeNull();
    expect(
      readPairingLink(
        `https://app.example/pair#fleetlink=${Buffer.from([0xff, 0xfe]).toString("base64url")}`,
      ),
    ).toBeNull();
    expect(
      readPairingLink(
        `https://app.example/pair#fleetlink=${Buffer.from("{").toString("base64url")}`,
      ),
    ).toBeNull();
    expect(readPairingLink(withFragment("text"))).toBeNull();
    expect(readPairingLink(withFragment([payload]))).toBeNull();
    expect(readPairingLink(withFragment(null))).toBeNull();
  });

  it("returns null for an unknown or missing version", () => {
    expect(readPairingLink(withFragment({ ...payload, v: 2 }))).toBeNull();
    expect(readPairingLink(withFragment({ ...payload, v: 0 }))).toBeNull();
    expect(readPairingLink(withFragment({ ...payload, v: "1" }))).toBeNull();
    const { v: _v, ...noVersion } = payload;
    expect(readPairingLink(withFragment(noVersion))).toBeNull();
  });

  it.each([
    ["no endpoints", { endpoints: [] }],
    ["endpoints that are not a list", { endpoints: "x" }],
    ["a missing machine thumbprint", { machineThumbprint: undefined }],
    ["an empty machine thumbprint", { machineThumbprint: "" }],
    ["a missing secret", { secret: undefined }],
    ["an empty secret", { secret: "" }],
    ["a label that is not a string", { label: 4 }],
  ])("returns null for %s", (_name, change) => {
    expect(readPairingLink(withFragment({ ...payload, ...change }))).toBeNull();
  });

  it.each([
    ["an http URL on a ws field", { wsUrl: "https://box.example/fleetlink/ws" }],
    ["a ws URL on an http field", { httpUrl: "wss://box.example" }],
    ["an ftp URL", { httpUrl: "ftp://box.example" }],
    ["a javascript URL", { httpUrl: "javascript:alert(1)" }],
    ["a URL that does not parse", { httpUrl: "box.example" }],
    ["a missing route", { route: undefined }],
    ["a needsEnvelope that is not a boolean", { needsEnvelope: "yes" }],
  ])("returns null when one endpoint has %s", (_name, change) => {
    const endpoint = { ...payload.endpoints[0]!, ...change };
    expect(
      readPairingLink(withFragment({ ...payload, endpoints: [payload.endpoints[1], endpoint] })),
    ).toBeNull();
  });

  it("drops members it does not know", () => {
    const read = readPairingLink(
      withFragment({ ...payload, extra: 1, endpoints: [{ ...payload.endpoints[0], extra: 2 }] }),
    );
    expect(read).toEqual({ ...payload, endpoints: [payload.endpoints[0]] });
  });
});

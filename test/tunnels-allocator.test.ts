// Portions derived from T3 Code (https://github.com/pingdotgg/t3code).
// Copyright (c) 2026 T3 Tools Inc. MIT License; see NOTICE.
import { randomUUID } from "node:crypto";
import { afterEach, beforeEach, describe, expect, it } from "vite-plus/test";
import type { Clock } from "../src/shared/clock.ts";
import type { TunnelKey, TunnelStore } from "../src/shared/stores.ts";
import type { Span } from "../src/shared/trace.ts";
import { createSpanRecorder } from "../src/trace/index.ts";
import {
  createTunnelAllocator,
  memoryTunnelStore,
  type TunnelAllocatorOptions,
} from "../src/tunnels/index.ts";
import {
  type FakeCall,
  type FakeCloudflare,
  startFakeCloudflare,
} from "./helpers/fake-cloudflare.ts";

const BASE_DOMAIN = "tunnels.example.com";
const key: TunnelKey = { owner: "owner-a", machineId: "machine-1" };
const origin = { host: "127.0.0.1", port: 3773 };
const request = { ...key, origin };

let cf: FakeCloudflare;
beforeEach(async () => {
  cf = await startFakeCloudflare();
});
afterEach(() => cf.stop());

/** Fires every timer on the next turn and moves time forward by its delay. */
function instantClock() {
  let now = 1_000_000;
  const delays: number[] = [];
  const clock: Clock = {
    now: () => now,
    setTimeout(callback, ms) {
      delays.push(ms);
      now += ms;
      return setImmediate(callback);
    },
    clearTimeout(handle) {
      clearImmediate(handle as ReturnType<typeof setImmediate>);
    },
  };
  return { clock, delays };
}

const STORE_METHODS = [
  "get",
  "reserve",
  "countByOwner",
  "recordTunnel",
  "recordDns",
  "markReady",
  "claimRelease",
  "claimDeprovision",
  "removeClaimed",
] as const;

/** Wraps a store, logging each method called and replacing the ones in `overrides`. */
function spyStore(inner: TunnelStore, overrides: Partial<TunnelStore> = {}) {
  const calls: string[] = [];
  const store = Object.fromEntries(
    STORE_METHODS.map((method) => [
      method,
      (input: never) => {
        calls.push(method);
        const run = (overrides[method] ?? inner[method]) as (input: never) => Promise<unknown>;
        return run(input);
      },
    ]),
  ) as unknown as TunnelStore;
  return { store, calls };
}

async function rejection(pending: Promise<unknown>): Promise<Error> {
  try {
    await pending;
  } catch (error) {
    return error as Error;
  }
  throw new Error("expected a rejection");
}

function setup(overrides: Partial<TunnelAllocatorOptions> = {}) {
  const { clock, delays } = instantClock();
  const store = overrides.store ?? memoryTunnelStore({ clock });
  const spans: Span[] = [];
  const trace = createSpanRecorder({ sink: (span) => void spans.push(span) });
  const allocator = createTunnelAllocator({
    cloudflare: {
      accountId: cf.accountId,
      zoneId: cf.zoneId,
      apiToken: cf.apiToken,
      baseUrl: cf.baseUrl,
    },
    baseDomain: BASE_DOMAIN,
    clock,
    trace,
    ...overrides,
    store,
  });
  return { allocator, store, delays, trace, spans };
}

function operation(call: FakeCall): string {
  const { method, path } = call;
  if (path.includes("/dns_records")) {
    const named = { GET: "list-dns", POST: "create-dns", PUT: "update-dns", DELETE: "delete-dns" };
    return named[method as keyof typeof named];
  }
  if (path.endsWith("/configurations")) return "put-configuration";
  if (path.endsWith("/token")) return "get-token";
  if (method === "GET") return "list-tunnels";
  return method === "POST" ? "create-tunnel" : "delete-tunnel";
}
const operations = (from = 0) => cf.calls.slice(from).map(operation);

const TUNNEL_ITEM = /\/cfd_tunnel\/[^/]+$/;
const DNS_ITEM = /\/dns_records\/[^/]+$/;
const tunnelCollection = () => `/accounts/${cf.accountId}/cfd_tunnel`;
const dnsCollection = () => `/zones/${cf.zoneId}/dns_records`;

describe("provision", () => {
  it("creates the tunnel, its configuration, the CNAME and the connector token", async () => {
    const spy = spyStore(memoryTunnelStore());
    const { allocator, store } = setup({ store: spy.store });
    const result = await allocator.provision(request);

    const [tunnel] = cf.tunnels();
    expect(cf.tunnels()).toHaveLength(1);
    expect(result).toEqual({
      hostname: expect.stringMatching(new RegExp(`\\.${BASE_DOMAIN.replaceAll(".", "\\.")}$`)),
      httpUrl: `https://${result.hostname}`,
      wsUrl: `wss://${result.hostname}/fleetlink/ws`,
      tunnelId: tunnel!.id,
      tunnelName: tunnel!.name,
      connectorToken: tunnel!.token,
    });
    expect(operations()).toEqual([
      "list-tunnels",
      "create-tunnel",
      "put-configuration",
      "list-dns",
      "create-dns",
      "get-token",
    ]);
    expect(cf.calls[0]!.query).toEqual({ name: result.tunnelName, is_deleted: "false" });
    expect(cf.calls[1]!.body).toEqual({ name: result.tunnelName, config_src: "cloudflare" });
    expect(tunnel!.config).toEqual({
      ingress: [
        { hostname: result.hostname, service: "http://127.0.0.1:3773" },
        { service: "http_status:404" },
      ],
    });
    expect(cf.records()).toEqual([
      {
        id: expect.any(String),
        type: "CNAME",
        name: result.hostname,
        content: `${tunnel!.id}.cfargotunnel.com`,
        ttl: 1,
        proxied: true,
      },
    ]);
    expect(spy.calls).toEqual([
      "get",
      "countByOwner",
      "reserve",
      "recordTunnel",
      "recordDns",
      "markReady",
    ]);
    expect(await store.get(key)).toMatchObject({
      tunnelId: tunnel!.id,
      dnsRecordId: cf.records()[0]!.id,
      readyAt: expect.any(Number),
    });
  });

  it("checks the tunnel limit before reserving an allocation", async () => {
    const spy = spyStore(memoryTunnelStore());
    await setup({ store: spy.store }).allocator.provision(request);
    expect(spy.calls.indexOf("countByOwner")).toBeLessThan(spy.calls.indexOf("reserve"));
  });

  it("refuses to provision past the limit without side effects", async () => {
    const { allocator, store } = setup({ maxPerOwner: 2 });
    await allocator.provision({ ...request, machineId: "m1" });
    await allocator.provision({ ...request, machineId: "m2" });
    const before = cf.calls.length;
    await expect(allocator.provision({ ...request, machineId: "m3" })).rejects.toMatchObject({
      code: "tunnel_limit_exceeded",
      message: "managed tunnel limit reached: 2 of 2 in use",
    });
    expect(cf.calls).toHaveLength(before);
    expect(await store.get({ ...key, machineId: "m3" })).toBeNull();
  });

  it("names the hostname and tunnel with a random DNS-safe label, never the owner or machine", async () => {
    const { allocator } = setup();
    const odd = { owner: "Owner With Spaces/../", machineId: "MACHINE_ÄÖ.1" };
    const first = await allocator.provision({ ...odd, origin });
    const second = await allocator.provision({ ...odd, machineId: "MACHINE_ÄÖ.2", origin });
    for (const tunnel of [first, second]) {
      const label = tunnel.hostname.slice(0, -BASE_DOMAIN.length - 1);
      expect(label).toMatch(/^[0-9a-f]{32}$/);
      expect(tunnel.tunnelName).toBe(`fleetlink-${label}`);
      expect(tunnel.tunnelName.length).toBeLessThanOrEqual(63);
      expect(tunnel.hostname).not.toMatch(/owner|machine/i);
    }
    expect(first.hostname).not.toBe(second.hostname);
  });

  it("normalises the base domain", async () => {
    const { allocator } = setup({ baseDomain: " Tunnels.Example.COM. " });
    const { hostname } = await allocator.provision(request);
    expect(hostname.endsWith(`.${BASE_DOMAIN}`)).toBe(true);
  });

  it("formats IPv6 loopback origins as valid ingress service URLs", async () => {
    const { allocator } = setup();
    await allocator.provision({ ...key, origin: { host: "::1", port: 3773 } });
    await allocator.provision({ ...key, machineId: "m2", origin: { host: "[::1]", port: 3773 } });
    expect(
      cf.tunnels().map((t) => (t.config as { ingress: { service: string }[] }).ingress[0]!.service),
    ).toEqual(["http://[::1]:3773", "http://[::1]:3773"]);
  });

  it("rejects non-loopback origins before calling Cloudflare or the store", async () => {
    const spy = spyStore(memoryTunnelStore());
    const { allocator } = setup({ store: spy.store });
    for (const host of ["10.0.0.1", "example.com", "0.0.0.0", "::", "192.168.1.2"]) {
      await expect(
        allocator.provision({ ...key, origin: { host, port: 3773 } }),
      ).rejects.toMatchObject({
        code: "origin_not_loopback",
      });
    }
    expect(cf.calls).toEqual([]);
    expect(spy.calls).toEqual([]);
  });

  it("rejects invalid origin ports before calling Cloudflare", async () => {
    const { allocator } = setup();
    for (const port of [0, -1, 65_536, 3773.5, Number.NaN]) {
      await expect(
        allocator.provision({ ...key, origin: { host: "127.0.0.1", port } }),
      ).rejects.toMatchObject({
        code: "origin_not_loopback",
      });
    }
    expect(cf.calls).toEqual([]);
  });

  it("reconciles an existing same-host DNS record", async () => {
    const { allocator, store } = setup();
    const hostname = `fixed.${BASE_DOMAIN}`;
    await store.reserve({ ...key, hostname, tunnelName: "fleetlink-fixed" });
    const existing = cf.addRecord({
      type: "CNAME",
      name: hostname,
      content: "old.cfargotunnel.com",
      ttl: 1,
      proxied: true,
    });
    const result = await allocator.provision(request);
    expect(result.hostname).toBe(hostname);
    expect(operations().filter((op) => op.endsWith("-dns"))).toEqual(["list-dns", "update-dns"]);
    expect(cf.records()).toEqual([{ ...existing, content: `${result.tunnelId}.cfargotunnel.com` }]);
  });

  it("keeps one of several records for the hostname and deletes the rest", async () => {
    const { allocator, store } = setup();
    const hostname = `fixed.${BASE_DOMAIN}`;
    await store.reserve({ ...key, hostname, tunnelName: "fleetlink-fixed" });
    const record = {
      type: "CNAME",
      name: hostname,
      content: "old.cfargotunnel.com",
      ttl: 1,
      proxied: true,
    };
    const kept = cf.addRecord(record);
    cf.addRecord(record);
    await allocator.provision(request);
    expect(operations().filter((op) => op.endsWith("-dns"))).toEqual([
      "list-dns",
      "delete-dns",
      "update-dns",
    ]);
    expect(cf.records().map((r) => r.id)).toEqual([kept.id]);
  });

  it("reuses checkpointed resources when provisioning is retried", async () => {
    const spy = spyStore(memoryTunnelStore());
    const { allocator } = setup({ store: spy.store });
    const first = await allocator.provision(request);
    const mark = cf.calls.length;
    const second = await allocator.provision(request);
    expect(operations(mark)).toEqual([
      "list-tunnels",
      "put-configuration",
      "update-dns",
      "get-token",
    ]);
    expect(second).toEqual(first);
    expect(cf.tunnels()).toHaveLength(1);
    expect(cf.records()).toHaveLength(1);
    expect(spy.calls.slice(6)).toEqual([
      "get",
      "countByOwner",
      "reserve",
      "recordTunnel",
      "recordDns",
      "markReady",
    ]);
  });

  it("recreates a checkpointed DNS record that was removed externally", async () => {
    const { allocator } = setup();
    await allocator.provision(request);
    cf.removeRecord(cf.records()[0]!.id);
    const mark = cf.calls.length;
    const result = await allocator.provision(request);
    expect(operations(mark)).toEqual([
      "list-tunnels",
      "put-configuration",
      "update-dns",
      "list-dns",
      "create-dns",
      "get-token",
    ]);
    expect(cf.calls[mark + 2]!.status).toBe(404);
    expect(cf.records()).toMatchObject([{ name: result.hostname }]);
  });

  it("does not hide checkpoint update failures other than not found", async () => {
    const { allocator } = setup();
    await allocator.provision(request);
    cf.failNext(DNS_ITEM, 400, { method: "PUT" });
    const mark = cf.calls.length;
    await expect(allocator.provision(request)).rejects.toMatchObject({
      code: "cloudflare_api_error",
      message: "Cloudflare update-dns-record failed with HTTP 400 (error 10400)",
    });
    expect(operations(mark)).toEqual(["list-tunnels", "put-configuration", "update-dns"]);
  });

  it("creates one tunnel for two concurrent calls", async () => {
    const { allocator } = setup();
    const [a, b] = await Promise.all([allocator.provision(request), allocator.provision(request)]);
    expect(cf.tunnels()).toHaveLength(1);
    expect(cf.records()).toHaveLength(1);
    expect(operations().filter((op) => op === "create-tunnel")).toHaveLength(1);
    expect(b).toEqual(a);
  });

  it("creates one tunnel when another process sharing the store creates it first", async () => {
    const store = memoryTunnelStore();
    const first = setup({ store }).allocator;
    let reachedCreate!: () => void;
    const reached = new Promise<void>((resolve) => (reachedCreate = resolve));
    let open!: () => void;
    const gate = new Promise<void>((resolve) => (open = resolve));
    let held = false;
    const second = setup({
      store,
      fetch: async (url, init) => {
        if (!held && init?.method === "POST" && (url as string).endsWith("/cfd_tunnel")) {
          held = true;
          reachedCreate();
          await gate;
        }
        return fetch(url, init);
      },
    }).allocator;

    const pending = second.provision(request);
    await reached;
    const winner = await first.provision(request);
    open();
    const loser = await pending;

    expect(cf.tunnels()).toHaveLength(1);
    expect(loser.tunnelId).toBe(winner.tunnelId);
    expect(loser.hostname).toBe(winner.hostname);
    expect(cf.calls.filter((c) => operation(c) === "create-tunnel").map((c) => c.status)).toEqual([
      200, 409,
    ]);
    expect(cf.records()).toHaveLength(1);
  });

  it("finishes a half-finished allocation on the next call", async () => {
    const { allocator, store } = setup();
    cf.failNext(dnsCollection(), 400, { method: "POST" });
    await expect(allocator.provision(request)).rejects.toMatchObject({
      code: "cloudflare_api_error",
    });
    const half = await store.get(key);
    expect(half).toMatchObject({ tunnelId: cf.tunnels()[0]!.id, dnsRecordId: null, readyAt: null });

    const mark = cf.calls.length;
    const result = await allocator.provision(request);
    expect(operations(mark)).toEqual([
      "list-tunnels",
      "put-configuration",
      "list-dns",
      "create-dns",
      "get-token",
    ]);
    expect(result.hostname).toBe(half!.hostname);
    expect(cf.tunnels()).toHaveLength(1);
    expect(cf.records()).toHaveLength(1);
  });

  it("scopes resources by owner", async () => {
    const { allocator } = setup();
    const a = await allocator.provision({ owner: "owner-a", machineId: "shared", origin });
    const b = await allocator.provision({ owner: "owner-b", machineId: "shared", origin });
    expect(a.hostname).not.toBe(b.hostname);
    expect(a.tunnelId).not.toBe(b.tunnelId);
    expect(
      cf.calls.filter((c) => operation(c) === "list-tunnels").map((c) => c.query.name),
    ).toEqual([a.tunnelName, b.tunnelName]);
  });

  it("recovers when DNS creation reports failure after the record became visible", async () => {
    const { allocator } = setup();
    cf.failNext(dnsCollection(), 400, { method: "POST", afterApplying: true });
    const result = await allocator.provision(request);
    expect(operations().filter((op) => op.endsWith("-dns"))).toEqual([
      "list-dns",
      "create-dns",
      "list-dns",
      "update-dns",
    ]);
    expect(cf.records()).toMatchObject([{ content: `${result.tunnelId}.cfargotunnel.com` }]);
  });

  it("gives up on a failed DNS create after four rechecks 200 ms apart", async () => {
    const { allocator, delays } = setup();
    cf.failNext(dnsCollection(), 400, { method: "POST" });
    await expect(allocator.provision(request)).rejects.toMatchObject({
      message: "Cloudflare create-dns-record failed with HTTP 400 (error 10400)",
    });
    expect(operations().filter((op) => op.endsWith("-dns"))).toEqual([
      "list-dns",
      "create-dns",
      ...Array<string>(5).fill("list-dns"),
    ]);
    expect(delays).toEqual([200, 200, 200, 200]);
  });

  it("reports a mismatched tunnel response without touching DNS", async () => {
    const { allocator, store } = setup({
      fetch: async (url, init) =>
        init?.method === "POST" && (url as string).endsWith("/cfd_tunnel")
          ? Response.json({
              success: true,
              errors: [],
              result: { id: "returned-id", name: "unexpected" },
            })
          : fetch(url, init),
    });
    const error = await rejection(allocator.provision(request));
    expect(error).toMatchObject({
      code: "tunnel_provision_failed",
      message: "managed tunnel validate-tunnel-response failed",
    });
    expect(error.cause).toBeUndefined();
    expect(operations().filter((op) => op.endsWith("-dns"))).toEqual([]);
    expect((await store.get(key))?.tunnelId).toBeNull();
  });

  it("fails provisioning when listing DNS records fails", async () => {
    const { allocator } = setup();
    cf.failNext(dnsCollection(), 403, { method: "GET" });
    await expect(allocator.provision(request)).rejects.toMatchObject({
      code: "cloudflare_api_error",
      message: "Cloudflare list-dns-records failed with HTTP 403 (error 10403)",
    });
  });

  it("wraps a store failure in tunnel_provision_failed with the stage", async () => {
    const cause = new Error("database is down");
    const { allocator } = setup({
      store: spyStore(memoryTunnelStore(), { recordDns: () => Promise.reject(cause) }).store,
    });
    await expect(allocator.provision(request)).rejects.toMatchObject({
      code: "tunnel_provision_failed",
      message: "managed tunnel record-dns failed",
      cause,
    });
  });

  it("rejects a token that is not a string", async () => {
    const { allocator } = setup({
      fetch: async (url, init) =>
        (url as string).endsWith("/token")
          ? Response.json({ success: true, errors: [], result: null })
          : fetch(url, init),
    });
    await expect(allocator.provision(request)).rejects.toMatchObject({
      code: "tunnel_provision_failed",
      message: "managed tunnel get-tunnel-token failed",
    });
  });
});

describe("retries", () => {
  it("retries 5xx with exponential backoff on the clock", async () => {
    const { allocator, delays } = setup();
    cf.failNext(tunnelCollection(), 503, { method: "POST", times: 2 });
    await allocator.provision(request);
    expect(cf.calls.filter((c) => operation(c) === "create-tunnel").map((c) => c.status)).toEqual([
      503, 503, 200,
    ]);
    expect(delays).toEqual([500, 1000]);
    expect(cf.tunnels()).toHaveLength(1);
  });

  it("retries 429 after the Retry-After delay, capped at maxMs", async () => {
    const { allocator, delays } = setup();
    cf.failNext(/\/token$/, 429, { retryAfter: 3 });
    cf.failNext(/\/configurations$/, 429, { retryAfter: 600 });
    await allocator.provision(request);
    expect(delays).toEqual([8000, 3000]);
  });

  it("does not retry other 4xx", async () => {
    const { allocator, delays } = setup();
    cf.failNext(/\/configurations$/, 409);
    await expect(allocator.provision(request)).rejects.toMatchObject({
      code: "cloudflare_api_error",
      message: "Cloudflare put-configuration failed with HTTP 409 (error 10409)",
    });
    expect(operations().filter((op) => op === "put-configuration")).toHaveLength(1);
    expect(delays).toEqual([]);
  });

  it("gives up after the last attempt with the last status", async () => {
    const { allocator, delays } = setup();
    cf.failNext(/\/configurations$/, 502, { times: 10 });
    await expect(allocator.provision(request)).rejects.toMatchObject({
      code: "cloudflare_api_error",
      message: "Cloudflare put-configuration failed with HTTP 502 (error 10502)",
    });
    expect(operations().filter((op) => op === "put-configuration")).toHaveLength(4);
    expect(delays).toEqual([500, 1000, 2000]);
  });

  it("takes attempts and delays from the retry option", async () => {
    const { allocator, delays } = setup({ retry: { attempts: 2, initialMs: 100, maxMs: 150 } });
    cf.failNext(/\/configurations$/, 500, { times: 3 });
    await expect(allocator.provision(request)).rejects.toMatchObject({
      code: "cloudflare_api_error",
    });
    expect(delays).toEqual([100]);
  });

  it("reports a network failure without the URL and does not retry it", async () => {
    let calls = 0;
    const { allocator } = setup({
      fetch: async (url) => {
        calls += 1;
        throw new TypeError(`fetch failed: ${url as string}`);
      },
    });
    const error = await rejection(allocator.provision(request));
    expect(error).toMatchObject({
      code: "cloudflare_api_error",
      message: "Cloudflare list-tunnels got no response",
    });
    expect(error.cause).toBeUndefined();
    expect(calls).toBe(1);
  });

  it("treats a 2xx body that is not a success envelope as a failure", async () => {
    const { allocator } = setup({
      fetch: async (url, init) =>
        init?.method === undefined || init.method === "GET"
          ? new Response("<html>gateway</html>", { status: 200 })
          : fetch(url, init),
    });
    await expect(allocator.provision(request)).rejects.toMatchObject({
      code: "cloudflare_api_error",
      message: "Cloudflare list-tunnels failed with HTTP 200",
    });
  });
});

describe("release", () => {
  it("deletes the tunnel and keeps the allocation, DNS record and hostname", async () => {
    const spy = spyStore(memoryTunnelStore());
    const { allocator } = setup({ store: spy.store });
    const first = await allocator.provision(request);
    expect(await allocator.release(key)).toBe(true);
    expect(cf.tunnels()).toEqual([]);
    expect(cf.records()).toHaveLength(1);
    const second = await allocator.provision(request);
    expect(second.hostname).toBe(first.hostname);
    expect(second.tunnelId).not.toBe(first.tunnelId);
    expect(operations()).toEqual([
      "list-tunnels",
      "create-tunnel",
      "put-configuration",
      "list-dns",
      "create-dns",
      "get-token",
      "delete-tunnel",
      "list-tunnels",
      "create-tunnel",
      "put-configuration",
      "update-dns",
      "get-token",
    ]);
    expect(cf.records()).toMatchObject([{ content: `${second.tunnelId}.cfargotunnel.com` }]);
    expect(spy.calls).not.toContain("claimDeprovision");
    expect(spy.calls).not.toContain("removeClaimed");
  });

  it("treats a machine without a recorded tunnel as already released", async () => {
    const { allocator } = setup();
    expect(await allocator.release(key)).toBe(true);
    expect(cf.calls).toEqual([]);
  });

  it("keeps the record of a provision that raced the release", async () => {
    const inner = memoryTunnelStore();
    const other = setup({ store: inner }).allocator;
    const racing = spyStore(inner, {
      claimRelease: async (input) => {
        await other.provision(request);
        return inner.claimRelease(input);
      },
    });
    const { allocator } = setup({ store: racing.store });
    const provisioned = await allocator.provision(request);
    expect(await allocator.release(key)).toBe(false);
    const fresh = (await inner.get(key))!.tunnelId;
    expect(fresh).not.toBe(provisioned.tunnelId);
    expect(cf.tunnels().map((t) => t.id)).toEqual([fresh]);
  });

  it("keeps the tunnel id when the delete fails, so the next release retries it", async () => {
    const store = memoryTunnelStore();
    const { allocator } = setup({ store });
    const provisioned = await allocator.provision(request);
    cf.failNext(TUNNEL_ITEM, 400, { method: "DELETE" });
    await expect(allocator.release(key)).rejects.toMatchObject({
      code: "tunnel_deprovision_failed",
    });
    expect((await store.get(key))!.tunnelId).toBe(provisioned.tunnelId);
    expect(cf.tunnels().map((t) => t.id)).toEqual([provisioned.tunnelId]);
    expect(await allocator.release(key)).toBe(true);
    expect(cf.tunnels()).toEqual([]);
    expect((await store.get(key))!.tunnelId).toBeNull();
  });

  it("treats an already deleted tunnel as released", async () => {
    const { allocator } = setup();
    await allocator.provision(request);
    cf.failNext(TUNNEL_ITEM, 404, { method: "DELETE" });
    expect(await allocator.release(key)).toBe(true);
  });

  it("surfaces tunnel deletion failures other than not found", async () => {
    const { allocator } = setup();
    await allocator.provision(request);
    cf.failNext(TUNNEL_ITEM, 400, { method: "DELETE" });
    const error = await rejection(allocator.release(key));
    expect(error).toMatchObject({
      code: "tunnel_deprovision_failed",
      message: "managed tunnel delete-tunnel failed",
    });
    expect(error.cause).toMatchObject({ code: "cloudflare_api_error" });
  });
});

describe("deprovision", () => {
  it("deletes the DNS record and tunnel before removing the allocation", async () => {
    const spy = spyStore(memoryTunnelStore());
    const { allocator, store } = setup({ store: spy.store });
    await allocator.provision(request);
    const mark = cf.calls.length;
    expect(await allocator.deprovision(key)).toBe(true);
    expect(operations(mark)).toEqual(["delete-dns", "delete-tunnel"]);
    expect(spy.calls.slice(6)).toEqual(["get", "claimDeprovision", "removeClaimed"]);
    expect(cf.tunnels()).toEqual([]);
    expect(cf.records()).toEqual([]);
    expect(await store.get(key)).toBeNull();
  });

  it("does not deprovision an allocation a concurrent provision superseded", async () => {
    const inner = memoryTunnelStore();
    const other = setup({ store: inner }).allocator;
    const racing = spyStore(inner, {
      claimDeprovision: async (input) => {
        await other.provision(request);
        return inner.claimDeprovision(input);
      },
    });
    const { allocator } = setup({ store: racing.store });
    await allocator.provision(request);
    const callsBefore = racing.calls.length;
    expect(await allocator.deprovision(key)).toBe(false);
    expect(racing.calls.slice(callsBefore)).toEqual(["get", "claimDeprovision"]);
    expect(operations()).not.toContain("delete-tunnel");
    expect(operations()).not.toContain("delete-dns");
    expect(cf.tunnels()).toHaveLength(1);
    expect(await inner.get(key)).not.toBeNull();
  });

  it("treats an absent allocation as already deprovisioned", async () => {
    const spy = spyStore(memoryTunnelStore());
    const { allocator } = setup({ store: spy.store });
    expect(await allocator.deprovision(key)).toBe(true);
    expect(cf.calls).toEqual([]);
    expect(spy.calls).toEqual(["get"]);
  });

  it("keeps the allocation when tunnel cleanup fails so a retry can finish", async () => {
    const spy = spyStore(memoryTunnelStore());
    const { allocator, store } = setup({ store: spy.store });
    await allocator.provision(request);
    cf.failNext(TUNNEL_ITEM, 400, { method: "DELETE" });
    const error = await rejection(allocator.deprovision(key));
    expect(error).toMatchObject({
      code: "tunnel_deprovision_failed",
      message: "managed tunnel delete-tunnel failed",
    });
    expect(error.cause).toMatchObject({ code: "cloudflare_api_error" });
    expect(spy.calls.slice(6)).toEqual(["get", "claimDeprovision"]);
    expect(await store.get(key)).not.toBeNull();

    const mark = spy.calls.length;
    expect(await allocator.deprovision(key)).toBe(true);
    expect(spy.calls.slice(mark)).toEqual(["get", "claimDeprovision", "removeClaimed"]);
    expect(cf.tunnels()).toEqual([]);
    expect(await store.get(key)).toBeNull();
  });

  it("treats already deleted remote resources as deprovisioned", async () => {
    const { allocator, store } = setup();
    await allocator.provision(request);
    cf.failNext(TUNNEL_ITEM, 404, { method: "DELETE" });
    cf.failNext(DNS_ITEM, 404, { method: "DELETE" });
    expect(await allocator.deprovision(key)).toBe(true);
    expect(await store.get(key)).toBeNull();
  });

  it("rolls back a half-finished allocation whose tunnel was never recorded", async () => {
    let failOnce = true;
    const inner = memoryTunnelStore();
    const store = spyStore(inner, {
      recordTunnel: (input) => {
        if (!failOnce) return inner.recordTunnel(input);
        failOnce = false;
        return Promise.reject(new Error("database is down"));
      },
    }).store;
    const { allocator } = setup({ store });
    await expect(allocator.provision(request)).rejects.toMatchObject({
      code: "tunnel_provision_failed",
      message: "managed tunnel record-tunnel failed",
    });
    expect(cf.tunnels()).toHaveLength(1);
    const mark = cf.calls.length;
    expect(await allocator.deprovision(key)).toBe(true);
    expect(operations(mark)).toEqual(["list-dns", "list-tunnels", "delete-tunnel"]);
    expect(cf.tunnels()).toEqual([]);
    expect(await inner.get(key)).toBeNull();
  });

  it("deletes the DNS record a release kept", async () => {
    const { allocator } = setup();
    await allocator.provision(request);
    await allocator.release(key);
    expect(await allocator.deprovision(key)).toBe(true);
    expect(cf.records()).toEqual([]);
    expect(cf.tunnels()).toEqual([]);
  });
});

describe("maxPerOwner", () => {
  const machines = (n: number) =>
    Array.from({ length: n }, (_, i) => ({ ...request, machineId: `m${i}` }));

  it("allows three by default and refuses the fourth", async () => {
    const { allocator } = setup();
    for (const input of machines(3)) await allocator.provision(input);
    await expect(allocator.provision({ ...request, machineId: "m3" })).rejects.toMatchObject({
      code: "tunnel_limit_exceeded",
    });
  });

  it("takes a limit above or below the default", async () => {
    const five = setup({ maxPerOwner: 5 }).allocator;
    for (const input of machines(5)) await five.provision(input);
    await expect(five.provision({ ...request, machineId: "m5" })).rejects.toMatchObject({
      code: "tunnel_limit_exceeded",
    });
    const one = setup({ maxPerOwner: 1 }).allocator;
    await one.provision({ ...request, owner: "owner-b" });
    await expect(
      one.provision({ ...request, owner: "owner-b", machineId: "m2" }),
    ).rejects.toMatchObject({
      code: "tunnel_limit_exceeded",
    });
  });

  it("lets a machine at the limit provision again", async () => {
    const { allocator } = setup({ maxPerOwner: 1 });
    await allocator.provision(request);
    await expect(allocator.provision(request)).resolves.toMatchObject({
      tunnelName: expect.any(String),
    });
  });

  it("counts only live allocations, not released ones", async () => {
    const { allocator } = setup({ maxPerOwner: 1 });
    await allocator.provision(request);
    await allocator.release(key);
    await expect(allocator.provision({ ...request, machineId: "m2" })).resolves.toBeDefined();
  });

  it("counts a half-finished allocation as live", async () => {
    const { allocator } = setup({ maxPerOwner: 1 });
    cf.failNext(/\/configurations$/, 400);
    await expect(allocator.provision(request)).rejects.toMatchObject({
      code: "cloudflare_api_error",
    });
    await expect(allocator.provision({ ...request, machineId: "m2" })).rejects.toMatchObject({
      code: "tunnel_limit_exceeded",
    });
  });

  it("counts per owner", async () => {
    const { allocator } = setup({ maxPerOwner: 1 });
    await allocator.provision(request);
    await expect(allocator.provision({ ...request, owner: "owner-b" })).resolves.toBeDefined();
  });

  it("fails with tunnel_provision_failed when the store cannot count", async () => {
    const cause = new Error("database is down");
    const { allocator } = setup({
      store: spyStore(memoryTunnelStore(), { countByOwner: () => Promise.reject(cause) }).store,
    });
    await expect(allocator.provision(request)).rejects.toMatchObject({
      code: "tunnel_provision_failed",
      message: "managed tunnel check-tunnel-limit failed",
      cause,
    });
    expect(cf.calls).toEqual([]);
  });
});

describe("memoryTunnelStore", () => {
  const reserve = (store: TunnelStore) =>
    store.reserve({ ...key, hostname: "h.example.com", tunnelName: "t" });

  it("returns the existing allocation on a second reserve", async () => {
    const store = memoryTunnelStore();
    const first = await reserve(store);
    expect(await store.reserve({ ...key, hostname: "other.example.com", tunnelName: "u" })).toEqual(
      first,
    );
  });

  it("rewrites the generation on every mutation", async () => {
    const store = memoryTunnelStore();
    const seen = new Set([(await reserve(store)).generation]);
    await store.recordTunnel({ ...key, tunnelId: "t1" });
    seen.add((await store.get(key))!.generation);
    await store.recordDns({ ...key, dnsRecordId: "d1" });
    seen.add((await store.get(key))!.generation);
    await store.markReady({ ...key, at: 5 });
    seen.add((await store.get(key))!.generation);
    expect(seen.size).toBe(4);
    expect(await store.get(key)).toMatchObject({ tunnelId: "t1", dnsRecordId: "d1", readyAt: 5 });
  });

  it("claims a release only while the tunnel and generation both match", async () => {
    const store = memoryTunnelStore();
    await reserve(store);
    await store.recordTunnel({ ...key, tunnelId: "t1" });
    const { generation } = (await store.get(key))!;
    expect(await store.claimRelease({ ...key, tunnelId: "t2", generation })).toBe(false);
    expect(await store.claimRelease({ ...key, tunnelId: "t1", generation: "stale" })).toBe(false);
    expect(await store.claimRelease({ ...key, tunnelId: "t1", generation })).toBe(true);
    expect((await store.get(key))!.tunnelId).toBeNull();
    expect(await store.claimRelease({ ...key, tunnelId: "t1", generation })).toBe(false);
  });

  it("claims a deprovision only when the generation matches", async () => {
    const store = memoryTunnelStore();
    const { generation } = await reserve(store);
    expect(await store.claimDeprovision({ ...key, generation: "stale" })).toBeNull();
    const claim = await store.claimDeprovision({ ...key, generation });
    expect(claim).toEqual(expect.any(String));
    expect(claim).not.toBe(generation);
    expect(await store.claimDeprovision({ ...key, generation })).toBeNull();
    expect(
      await store.claimDeprovision({ owner: "nobody", machineId: "none", generation }),
    ).toBeNull();
  });

  it("removes a claimed allocation unless a mutation superseded the claim", async () => {
    const store = memoryTunnelStore();
    const { generation } = await reserve(store);
    const claim = (await store.claimDeprovision({ ...key, generation }))!;
    await store.recordTunnel({ ...key, tunnelId: "t1" });
    expect(await store.removeClaimed({ ...key, generation: claim })).toBe(false);
    expect(await store.get(key)).not.toBeNull();
    const fresh = (await store.claimDeprovision({
      ...key,
      generation: (await store.get(key))!.generation,
    }))!;
    expect(await store.removeClaimed({ ...key, generation: fresh })).toBe(true);
    expect(await store.get(key)).toBeNull();
  });

  it("counts live allocations per owner", async () => {
    const store = memoryTunnelStore();
    await reserve(store);
    await store.reserve({ ...key, machineId: "m2", hostname: "h2", tunnelName: "t2" });
    await store.reserve({ ...key, owner: "owner-b", hostname: "h3", tunnelName: "t3" });
    expect(await store.countByOwner(key.owner)).toBe(2);
    await store.recordTunnel({ ...key, tunnelId: "t1" });
    await store.markReady({ ...key, at: 1 });
    const { generation } = (await store.get(key))!;
    await store.claimRelease({ ...key, tunnelId: "t1", generation });
    expect(await store.countByOwner(key.owner)).toBe(1);
  });

  it("refuses a reservation past maxPerOwner in the same step, a revived one included", async () => {
    const store = memoryTunnelStore();
    await store.reserve({ ...key, hostname: "h1", tunnelName: "t1", maxPerOwner: 1 });
    const second = { ...key, machineId: "m2", hostname: "h2", tunnelName: "t2", maxPerOwner: 1 };
    await expect(store.reserve(second)).rejects.toMatchObject({
      code: "tunnel_limit_exceeded",
      message: "managed tunnel limit reached: 1 of 1 in use",
    });
    expect(
      await store.reserve({ ...key, hostname: "h1", tunnelName: "t1", maxPerOwner: 1 }),
    ).toMatchObject({ hostname: "h1" });

    await store.recordTunnel({ ...key, tunnelId: "t1" });
    await store.markReady({ ...key, at: 1 });
    await store.claimRelease({
      ...key,
      tunnelId: "t1",
      generation: (await store.get(key))!.generation,
    });
    expect(await store.countByOwner(key.owner)).toBe(0);
    expect(
      await store.reserve({ ...key, hostname: "h1", tunnelName: "t1", maxPerOwner: 1 }),
    ).toMatchObject({ hostname: "h1", readyAt: null });
    await expect(store.reserve(second)).rejects.toMatchObject({ code: "tunnel_limit_exceeded" });
    expect(await store.countByOwner(key.owner)).toBe(1);
  });
});

describe("secrets and spans", () => {
  it("never puts the API token, account, zone or connector token in errors, spans or the store", async () => {
    const { allocator, store, spans } = setup();
    const errors: unknown[] = [];
    const capture = (pending: Promise<unknown>) =>
      pending.catch((error: unknown) => errors.push(error));

    const provisioned = await allocator.provision(request);
    cf.failNext(/\/configurations$/, 400);
    await capture(allocator.provision({ ...request, machineId: "m2" }));
    cf.failNext(/\/token$/, 500, { times: 4 });
    await capture(allocator.provision(request));
    cf.failNext(TUNNEL_ITEM, 400, { method: "DELETE" });
    await capture(allocator.release(key));
    await capture(
      createTunnelAllocator({
        cloudflare: {
          accountId: cf.accountId,
          zoneId: cf.zoneId,
          apiToken: cf.apiToken,
          baseUrl: "http://127.0.0.1:1",
        },
        baseDomain: BASE_DOMAIN,
      }).provision(request),
    );
    expect(errors).toHaveLength(4);

    const describeError = (error: unknown): string =>
      error instanceof Error ? `${error.message} ${describeError(error.cause)}` : String(error);
    const seen = [
      ...errors.map(describeError),
      JSON.stringify(spans),
      JSON.stringify([await store.get(key), await store.get({ ...key, machineId: "m2" })]),
    ];
    const secrets = [
      cf.apiToken,
      cf.accountId,
      cf.zoneId,
      provisioned.connectorToken,
      ...cf.tunnels().map((t) => t.token),
    ];
    for (const text of seen) {
      for (const secret of secrets) expect(text).not.toContain(secret);
    }
    expect(spans.length).toBeGreaterThan(10);
  });

  it("records a route span per Cloudflare call under the operation's span", async () => {
    const { allocator, trace } = setup();
    const parentTrace = { traceId: "a".repeat(32), spanId: "b".repeat(16), sampled: true };
    cf.failNext(/\/configurations$/, 503);
    await allocator.provision({ ...request, parentTrace });
    const spans = trace.byTrace(parentTrace.traceId);
    const outer = spans.find((s) => s.name === "route.tunnel.provision")!;
    expect(outer).toMatchObject({ hop: "route", parentId: parentTrace.spanId, code: "ok" });
    const calls = spans.filter((s) => s.name.startsWith("route.cloudflare."));
    expect(calls.map((s) => s.name)).toEqual([
      "route.cloudflare.list-tunnels",
      "route.cloudflare.create-tunnel",
      "route.cloudflare.put-configuration",
      "route.cloudflare.list-dns-records",
      "route.cloudflare.create-dns-record",
      "route.cloudflare.get-token",
    ]);
    expect(
      calls.every((s) => s.hop === "route" && s.parentId === outer.spanId && s.code === "ok"),
    ).toBe(true);
    expect(calls[2]!.attributes).toEqual({
      operation: "put-configuration",
      method: "PUT",
      status: 200,
      attempts: 2,
    });

    await allocator.release({ ...key, parentTrace });
    cf.failNext(DNS_ITEM, 400, { method: "DELETE" });
    await allocator.deprovision({ ...key, parentTrace }).catch(() => undefined);
    const after = trace.byTrace(parentTrace.traceId);
    expect(after.find((s) => s.name === "route.tunnel.release")).toMatchObject({ code: "ok" });
    expect(after.find((s) => s.name === "route.tunnel.deprovision")).toMatchObject({
      code: "tunnel_deprovision_failed",
    });
    expect(after.find((s) => s.name === "route.cloudflare.delete-dns-record")).toMatchObject({
      code: "cloudflare_api_error",
      attributes: { status: 400, attempts: 1 },
    });
  });
});

describe.skipIf(process.env.FLEETLINK_CF_LIVE !== "1")("Cloudflare, live", () => {
  const env = (name: string) => {
    const value = process.env[name];
    if (!value) throw new Error(`${name} is not set`);
    return value;
  };

  it("provisions a tunnel with its CNAME, then deprovisions both", async () => {
    const cloudflare = {
      accountId: env("FLEETLINK_CF_ACCOUNT_ID"),
      zoneId: env("FLEETLINK_CF_ZONE_ID"),
      apiToken: env("FLEETLINK_CF_API_TOKEN"),
    };
    const records = async (hostname: string) => {
      const url = `https://api.cloudflare.com/client/v4/zones/${cloudflare.zoneId}/dns_records?name.exact=${hostname}`;
      const response = await fetch(url, {
        headers: { authorization: `Bearer ${cloudflare.apiToken}` },
      });
      return ((await response.json()) as { result: { content: string }[] }).result;
    };
    const allocator = createTunnelAllocator({
      cloudflare,
      baseDomain: env("FLEETLINK_CF_BASE_DOMAIN"),
    });
    const liveKey = { owner: "fleetlink-live-test", machineId: randomUUID() };
    const tunnel = await allocator.provision({
      ...liveKey,
      origin: { host: "127.0.0.1", port: 8787 },
    });
    try {
      expect(tunnel.connectorToken.length).toBeGreaterThan(0);
      expect(await records(tunnel.hostname)).toMatchObject([
        { content: `${tunnel.tunnelId}.cfargotunnel.com` },
      ]);
    } finally {
      expect(await allocator.deprovision(liveKey)).toBe(true);
    }
    expect(await records(tunnel.hostname)).toEqual([]);
  });
});

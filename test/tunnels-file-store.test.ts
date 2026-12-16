import { mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, afterEach, beforeEach, describe, expect, it } from "vite-plus/test";
import type { TunnelKey } from "../src/shared/stores.ts";
import { createTunnelAllocator, fileTunnelStore } from "../src/tunnels/index.ts";
import { type FakeCloudflare, startFakeCloudflare } from "./helpers/fake-cloudflare.ts";

const root = mkdtempSync(join(tmpdir(), "fleetlink-tunnel-store-"));
afterAll(() => rmSync(root, { recursive: true, force: true }));
let counter = 0;
const nextPath = () => join(root, `state-${(counter += 1)}`, "nested", "tunnels.json");

const key: TunnelKey = { owner: "owner-a", machineId: "machine-1" };
const reservation = { ...key, hostname: "a1.tunnels.example.com", tunnelName: "fl-a1" };

describe("fileTunnelStore", () => {
  it("writes at mode 0600 in a 0700 folder, by rename, and reads it back after a restart", async () => {
    const path = nextPath();
    const store = await fileTunnelStore(path);
    const reserved = await store.reserve(reservation);
    await store.recordTunnel({ ...key, tunnelId: "t-1" });
    await store.recordDns({ ...key, dnsRecordId: "d-1" });
    await store.markReady({ ...key, at: 42 });
    expect(statSync(path).mode & 0o777).toBe(0o600);
    expect(statSync(join(path, "..")).mode & 0o777).toBe(0o700);
    expect(readdirSync(join(path, ".."))).toEqual(["tunnels.json"]);

    const reopened = await fileTunnelStore(path);
    const row = await reopened.get(key);
    expect(row).toEqual({
      ...reservation,
      tunnelId: "t-1",
      dnsRecordId: "d-1",
      readyAt: 42,
      generation: expect.any(String),
    });
    expect(row!.generation).not.toBe(reserved.generation);
    expect(await reopened.reserve(reservation)).toEqual(row);
    expect(await reopened.list()).toEqual([row]);
    expect(await reopened.countByOwner("owner-a")).toBe(1);
  });

  it("lets one of two racing claims win, and keeps that outcome on disk", async () => {
    const path = nextPath();
    const store = await fileTunnelStore(path);
    await store.reserve(reservation);
    await store.recordTunnel({ ...key, tunnelId: "t-1" });
    await store.markReady({ ...key, at: 1 });
    const { generation } = (await store.get(key))!;
    const claims = await Promise.all([
      store.claimRelease({ ...key, tunnelId: "t-1", generation }),
      store.claimRelease({ ...key, tunnelId: "t-1", generation }),
    ]);
    expect(claims.filter(Boolean)).toHaveLength(1);
    const released = await (await fileTunnelStore(path)).get(key);
    expect(released).toMatchObject({ tunnelId: null, readyAt: 1 });
    expect(await store.countByOwner("owner-a")).toBe(0);

    const claim = await store.claimDeprovision({ ...key, generation: released!.generation });
    expect(claim).not.toBeNull();
    expect(await store.claimDeprovision({ ...key, generation: released!.generation })).toBeNull();
    expect(await store.removeClaimed({ ...key, generation: "stale" })).toBe(false);
    expect(await store.removeClaimed({ ...key, generation: claim! })).toBe(true);
    expect(JSON.parse(readFileSync(path, "utf8"))).toEqual([]);
  });

  it("fails loudly on a file it cannot parse rather than starting empty", async () => {
    const path = nextPath();
    const store = await fileTunnelStore(path);
    await store.reserve(reservation);
    writeFileSync(path, "{not json");
    await expect(fileTunnelStore(path)).rejects.toThrow(SyntaxError);
  });
});

describe("fileTunnelStore under the allocator", () => {
  let cf: FakeCloudflare;
  beforeEach(async () => {
    cf = await startFakeCloudflare();
  });
  afterEach(() => cf.stop());

  const allocator = async (path: string) =>
    createTunnelAllocator({
      cloudflare: {
        accountId: cf.accountId,
        zoneId: cf.zoneId,
        apiToken: cf.apiToken,
        baseUrl: cf.baseUrl,
      },
      baseDomain: "tunnels.example.com",
      store: await fileTunnelStore(path),
    });

  it("reuses the tunnel after a restart and stores no token", async () => {
    const path = nextPath();
    const request = { ...key, origin: { host: "127.0.0.1", port: 3773 } };
    const first = await (await allocator(path)).provision(request);
    const created = cf.calls.length;
    const again = await (await allocator(path)).provision(request);
    expect(again.tunnelId).toBe(first.tunnelId);
    expect(again.hostname).toBe(first.hostname);
    expect(cf.tunnels()).toHaveLength(1);
    expect(cf.calls.slice(created).some((call) => call.method === "POST")).toBe(false);
    const file = readFileSync(path, "utf8");
    expect(file).not.toContain(first.connectorToken);
    expect(file).not.toContain(cf.apiToken);

    expect(await (await allocator(path)).deprovision(key)).toBe(true);
    expect(cf.tunnels()).toHaveLength(0);
    expect(JSON.parse(readFileSync(path, "utf8"))).toEqual([]);
  });
});

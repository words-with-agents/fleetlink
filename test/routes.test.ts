import { execFileSync } from "node:child_process";
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync, existsSync } from "node:fs";
import { createServer, type Server } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vite-plus/test";
import {
  loopbackRoute,
  networkPermission,
  resolveRoute,
  tailscaleRoute,
  tunnelEndpoint,
  tunnelRoute,
  type PublishableRoute,
  type Route,
  type RouteEndpoint,
} from "../src/routes/index.ts";
import { managedTunnelRoute, quickTunnelRoute } from "../src/tunnels/index.ts";
import { FleetlinkError } from "../src/shared/errors.ts";
import type { Span, SpanRecorder } from "../src/shared/trace.ts";
import { PROTOCOL_VERSION, type MachineDescriptor } from "../src/shared/wire.ts";

const THUMBPRINT = "thumb-machine";
const descriptor: MachineDescriptor = {
  v: PROTOCOL_VERSION,
  machineJwk: { kty: "EC", crv: "P-256", x: "x", y: "y" },
  machineThumbprint: THUMBPRINT,
  exposure: "private",
};

function endpoint(route: string, host: string): RouteEndpoint {
  return {
    route,
    httpUrl: `https://${host}`,
    wsUrl: `wss://${host}/fleetlink/ws`,
    needsEnvelope: false,
  };
}

/** A fetch that answers per host: a descriptor, a status, a hang until aborted, or a network error. */
type Answer = "ok" | number | "hang" | "error" | "garbage" | { delayMs: number };
function fakeFetch(answers: Record<string, Answer>, seen: string[] = []): typeof fetch {
  return (async (input: URL | string, init?: RequestInit) => {
    const url = new URL(input.toString());
    seen.push(url.toString());
    const answer = answers[url.host];
    if (answer === "error") throw new TypeError("fetch failed");
    if (answer === "hang" || (typeof answer === "object" && answer !== undefined)) {
      await new Promise<void>((resolve, reject) => {
        const timer = setTimeout(resolve, typeof answer === "object" ? answer.delayMs : 60_000);
        init?.signal?.addEventListener("abort", () => {
          clearTimeout(timer);
          reject(init.signal?.reason);
        });
      });
    }
    if (typeof answer === "number") return new Response("no", { status: answer });
    if (answer === "garbage") return new Response(JSON.stringify({ hello: "world" }));
    return new Response(JSON.stringify(descriptor), {
      headers: { "content-type": "application/json" },
    });
  }) as typeof fetch;
}

function recorder(): SpanRecorder & { spans: Span[] } {
  const spans: Span[] = [];
  return {
    spans,
    record: (span) => void spans.push(span),
    byTrace: (traceId) => spans.filter((s) => s.traceId === traceId),
  };
}

describe("loopbackRoute", () => {
  const route = loopbackRoute();

  it("publishes the origin itself", async () => {
    const published = await route.publish!({ host: "127.0.0.1", port: 4100 });
    expect(published.endpoint).toEqual({
      route: "loopback",
      httpUrl: "http://127.0.0.1:4100",
      wsUrl: "ws://127.0.0.1:4100/fleetlink/ws",
      needsEnvelope: false,
    });
    await published.close();
    await published.close();
  });

  it("brackets an IPv6 host and honours the host option", async () => {
    const v6 = await route.publish!({ host: "::1", port: 4100 });
    expect(v6.endpoint.httpUrl).toBe("http://[::1]:4100");
    const named = await loopbackRoute({ host: "localhost" }).publish!({
      host: "127.0.0.1",
      port: 4100,
    });
    expect(named.endpoint.wsUrl).toBe("ws://localhost:4100/fleetlink/ws");
  });

  it("refuses a host that is not loopback", async () => {
    for (const host of ["0.0.0.0", "192.168.1.5", "example.com", "100.64.0.1"]) {
      await expect(route.publish!({ host, port: 1 })).rejects.toMatchObject({
        code: "origin_not_loopback",
      });
    }
  });

  it("probes the descriptor", async () => {
    const seen: string[] = [];
    const result = await route.probe(endpoint("loopback", "127.0.0.1:4100"), {
      fetch: fakeFetch({ "127.0.0.1:4100": "ok" }, seen),
      machineThumbprint: THUMBPRINT,
    });
    expect(result).toMatchObject({ ok: true, descriptor });
    expect(seen).toEqual(["https://127.0.0.1:4100/.well-known/fleetlink"]);
  });
});

describe("probe", () => {
  const route = loopbackRoute();
  const at = endpoint("loopback", "box");

  it("fails with machine_mismatch for another thumbprint", async () => {
    const result = await route.probe(at, {
      fetch: fakeFetch({ box: "ok" }),
      machineThumbprint: "someone-else",
    });
    expect(result).toMatchObject({ ok: false, code: "machine_mismatch" });
  });

  it("fails with envelope_required when the exposure and the route's envelope disagree", async () => {
    const publicFetch = (async () =>
      Response.json({ ...descriptor, exposure: "public" })) as unknown as typeof fetch;
    const plainToPublic = await route.probe(at, { fetch: publicFetch });
    expect(plainToPublic).toMatchObject({ ok: false, code: "envelope_required" });

    const sealedToPrivate = await route.probe(
      { ...at, needsEnvelope: true },
      { fetch: fakeFetch({ box: "ok" }) },
    );
    expect(sealedToPrivate).toMatchObject({ ok: false, code: "envelope_required" });

    const sealedToPublic = await route.probe(
      { ...at, needsEnvelope: true },
      { fetch: publicFetch },
    );
    expect(sealedToPublic).toMatchObject({ ok: true });
  });

  it("fails with probe_failed for a bad status, a bad body and a network error", async () => {
    for (const answer of [500, 404, "garbage", "error"] as const) {
      const result = await route.probe(at, { fetch: fakeFetch({ box: answer }) });
      expect(result).toMatchObject({ ok: false, code: "probe_failed" });
    }
  });

  it("fails with timeout when nothing answers in time", async () => {
    const result = await route.probe(at, { fetch: fakeFetch({ box: "hang" }), timeoutMs: 30 });
    expect(result).toMatchObject({ ok: false, code: "timeout" });
  });

  describe("while the browser asks for local network access", () => {
    class Permission extends EventTarget {
      state = "prompt";
      answer(state: string) {
        this.state = state;
        this.dispatchEvent(new Event("change"));
      }
    }
    function browser(known: string) {
      const permission = new Permission();
      const asked: string[] = [];
      vi.stubGlobal("navigator", {
        permissions: {
          query: async ({ name }: { name: string }) => {
            asked.push(name);
            if (name !== known) throw new TypeError(`unknown permission ${name}`);
            return permission;
          },
        },
      });
      return { permission, asked };
    }
    /** Holds every request until the permission changes, as Chrome does. */
    const heldFetch = (permission: Permission, after: Answer) =>
      (async (input: URL, init?: RequestInit) => {
        await new Promise((resolve, reject) => {
          permission.addEventListener("change", resolve);
          init?.signal?.addEventListener("abort", () => reject(init.signal?.reason));
        });
        if (permission.state === "denied") throw new TypeError("Failed to fetch");
        return fakeFetch({ box: after })(input, init);
      }) as typeof fetch;
    afterEach(() => vi.unstubAllGlobals());

    it.each(["local-network", "local-network-access"])(
      "waits for the answer (%s)",
      async (name) => {
        const { permission } = browser(name);
        const pending = route.probe(at, { fetch: heldFetch(permission, "ok"), timeoutMs: 30 });
        setTimeout(() => permission.answer("granted"), 120);
        expect(await pending).toMatchObject({ ok: true });
      },
    );

    it("gives the machine its usual time once the user allows it", async () => {
      const { permission } = browser("local-network");
      const pending = route.probe(at, { fetch: heldFetch(permission, "hang"), timeoutMs: 30 });
      setTimeout(() => permission.answer("granted"), 60);
      expect(await pending).toMatchObject({ code: "timeout", message: "no answer within 30 ms" });
    });

    it("fails when the user refuses", async () => {
      const { permission } = browser("local-network");
      const pending = route.probe(at, { fetch: heldFetch(permission, "ok"), timeoutMs: 30 });
      setTimeout(() => permission.answer("denied"), 60);
      expect(await pending).toMatchObject({ ok: false, code: "probe_failed" });
    });

    it("does not wait on a tunnel, which is a public address", async () => {
      const { permission, asked } = browser("local-network");
      const sealed = { ...at, needsEnvelope: true };
      const pending = route.probe(sealed, {
        fetch: heldFetch(permission, "ok"),
        timeoutMs: 30,
      });
      expect(await pending).toMatchObject({ ok: false, code: "timeout" });
      expect(asked).toEqual([]);
    });

    it("asks about loopback by its own name", async () => {
      const { asked } = browser("loopback-network");
      await networkPermission("http://127.0.0.1:4100");
      expect(asked).toEqual(["loopback-network"]);
    });
  });

  it("fails with probe_failed when the caller aborts", async () => {
    const controller = new AbortController();
    const pending = route.probe(at, {
      fetch: fakeFetch({ box: "hang" }),
      signal: controller.signal,
    });
    controller.abort();
    expect(await pending).toMatchObject({ ok: false, code: "probe_failed" });
  });
});

describe("resolveRoute", () => {
  const routes: Route[] = [
    { ...loopbackRoute(), id: "a" },
    { ...loopbackRoute(), id: "b" },
    { ...loopbackRoute(), id: "c" },
  ];

  it("returns the most preferred endpoint that answered, not the fastest", async () => {
    const result = await resolveRoute(
      [endpoint("a", "a"), endpoint("b", "b"), endpoint("c", "c")],
      {
        routes,
        preference: ["c", "b", "a"],
        fetch: fakeFetch({ a: "ok", b: "error", c: { delayMs: 40 } }),
      },
    );
    expect(result.endpoint.route).toBe("c");
    expect(result.route.id).toBe("c");
    expect(result.latencyMs).toBeGreaterThanOrEqual(30);
  });

  it("gives a verified fallback one grace period for all preferred routes", async () => {
    vi.useFakeTimers();
    try {
      const chosen = vi.fn();
      const pending = resolveRoute([endpoint("a", "a"), endpoint("b", "b"), endpoint("c", "c")], {
        routes,
        machineThumbprint: THUMBPRINT,
        fetch: fakeFetch({ a: "hang", b: { delayMs: 100 }, c: "ok" }),
      }).then(chosen);
      await vi.advanceTimersByTimeAsync(149);
      expect(chosen).not.toHaveBeenCalled();
      await vi.advanceTimersByTimeAsync(1);
      expect(chosen).toHaveBeenCalledWith(expect.objectContaining({ route: routes[1] }));
      await pending;
    } finally {
      vi.useRealTimers();
    }
  });

  it("keeps the full probe deadline until a route verifies the machine", async () => {
    vi.useFakeTimers();
    try {
      const pending = resolveRoute([endpoint("a", "a"), endpoint("b", "b")], {
        routes,
        machineThumbprint: THUMBPRINT,
        fetch: fakeFetch({ a: { delayMs: 2400 }, b: 503 }),
      });
      await vi.advanceTimersByTimeAsync(2400);
      await expect(pending).resolves.toMatchObject({ route: routes[0] });
    } finally {
      vi.useRealTimers();
    }
  });

  it("falls to the next preference when the first fails", async () => {
    const result = await resolveRoute([endpoint("a", "a"), endpoint("b", "b")], {
      routes,
      preference: ["a", "b"],
      fetch: fakeFetch({ a: 503, b: "ok" }),
    });
    expect(result.endpoint.route).toBe("b");
  });

  it("puts routes outside the preference after, in their own order", async () => {
    const result = await resolveRoute(
      [endpoint("c", "c"), endpoint("a", "a"), endpoint("b", "b")],
      { routes, preference: ["b"], fetch: fakeFetch({ a: "ok", b: "error", c: "ok" }) },
    );
    expect(result.endpoint.route).toBe("c");
  });

  it("probes every endpoint at once", async () => {
    const started = Date.now();
    await resolveRoute([endpoint("a", "a"), endpoint("b", "b"), endpoint("c", "c")], {
      routes,
      fetch: fakeFetch({ a: { delayMs: 80 }, b: { delayMs: 80 }, c: { delayMs: 80 } }),
    });
    expect(Date.now() - started).toBeLessThan(200);
  });

  it("stops a pending probe after choosing a route without aborting the caller", async () => {
    const controller = new AbortController();
    const fetch = vi.fn(fakeFetch({ a: "ok", b: "hang" }));
    const result = await resolveRoute([endpoint("a", "a"), endpoint("b", "b")], {
      routes,
      fetch,
      signal: controller.signal,
    });
    expect(result.endpoint.route).toBe("a");
    expect(fetch.mock.calls[0]?.[1]?.signal?.aborted).toBe(false);
    expect(fetch.mock.calls[1]?.[1]?.signal?.aborted).toBe(true);
    expect(controller.signal.aborted).toBe(false);
  });

  it("rejects with no_route and each probe's code", async () => {
    const error = await resolveRoute([endpoint("a", "a"), endpoint("b", "b"), endpoint("c", "c")], {
      routes,
      timeoutMs: 30,
      fetch: fakeFetch({ a: 500, b: "hang", c: "garbage" }),
    }).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(FleetlinkError);
    expect((error as FleetlinkError).code).toBe("no_route");
    expect((error as FleetlinkError).message).toContain("a: probe_failed");
    expect((error as FleetlinkError).message).toContain("b: timeout");
    expect((error as FleetlinkError).message).toContain("c: probe_failed");
  });

  it("rejects with machine_mismatch in the message when the thumbprint is wrong", async () => {
    await expect(
      resolveRoute([endpoint("a", "a")], {
        routes,
        machineThumbprint: "other",
        fetch: fakeFetch({ a: "ok" }),
      }),
    ).rejects.toThrow("a: machine_mismatch");
  });

  it("rejects with no_route for an endpoint whose route is not given, and for none at all", async () => {
    await expect(
      resolveRoute([endpoint("zzz", "z")], { routes, fetch: fakeFetch({ z: "ok" }) }),
    ).rejects.toMatchObject({ code: "no_route" });
    await expect(resolveRoute([], { routes })).rejects.toMatchObject({ code: "no_route" });
  });

  it("honours the abort signal", async () => {
    const controller = new AbortController();
    const pending = resolveRoute([endpoint("a", "a")], {
      routes,
      signal: controller.signal,
      timeoutMs: 10_000,
      fetch: fakeFetch({ a: "hang" }),
    });
    controller.abort();
    await expect(pending).rejects.toMatchObject({ code: "no_route" });
  });

  it("records one span per probe under the parent trace", async () => {
    const trace = recorder();
    const parentTrace = { traceId: "a".repeat(32), spanId: "b".repeat(16), sampled: true };
    await resolveRoute([endpoint("a", "a"), endpoint("b", "b")], {
      routes,
      trace,
      parentTrace,
      fetch: fakeFetch({ a: "error", b: "ok" }),
    });
    expect(trace.spans).toHaveLength(2);
    expect(trace.spans.every((s) => s.hop === "route" && s.name === "route.probe")).toBe(true);
    expect(trace.spans.every((s) => s.traceId === parentTrace.traceId)).toBe(true);
    expect(trace.spans.every((s) => s.parentId === parentTrace.spanId)).toBe(true);
    const byRoute = Object.fromEntries(trace.spans.map((s) => [s.attributes?.route, s.code]));
    expect(byRoute).toEqual({ a: "probe_failed", b: "ok" });
  });

  it("is not changed by a recorder that throws", async () => {
    const trace: SpanRecorder = {
      record: () => {
        throw new Error("sink is down");
      },
      byTrace: () => [],
    };
    const result = await resolveRoute([endpoint("a", "a")], {
      routes,
      trace,
      fetch: fakeFetch({ a: "ok" }),
    });
    expect(result.endpoint.route).toBe("a");
  });
});

describe("tunnelRoute", () => {
  const publicDescriptor = (thumb: string): typeof fetch =>
    (async () =>
      new Response(
        JSON.stringify({ ...descriptor, machineThumbprint: thumb, exposure: "public" }),
      )) as typeof fetch;

  it("is the probe-only, sealed device half of both tunnel routes", async () => {
    for (const id of ["quick-tunnel", "managed-tunnel"] as const) {
      const route = tunnelRoute(id);
      expect(route).toMatchObject({ id, needsEnvelope: true });
      expect(route).not.toHaveProperty("publish");
    }
    expect(tunnelEndpoint("quick-tunnel", "https://calm-river.trycloudflare.com")).toEqual({
      route: "quick-tunnel",
      httpUrl: "https://calm-river.trycloudflare.com",
      wsUrl: "wss://calm-river.trycloudflare.com/fleetlink/ws",
      needsEnvelope: true,
    });
  });

  it("resolves a tunnel endpoint that serves a public descriptor, and refuses a private one", async () => {
    const sealed = tunnelEndpoint("managed-tunnel", "https://box.example.com");
    const resolved = await resolveRoute([sealed], {
      routes: [tunnelRoute("managed-tunnel")],
      fetch: publicDescriptor(THUMBPRINT),
      machineThumbprint: THUMBPRINT,
    });
    expect(resolved.endpoint).toEqual(sealed);
    expect(await tunnelRoute("managed-tunnel").probe(sealed, { fetch: fakeFetch({}) })).toEqual({
      ok: false,
      code: "envelope_required",
      message: "the route needs the envelope but the listener is private",
    });
  });
});

describe("tailscaleRoute", () => {
  let dir: string;
  beforeAll(() => {
    dir = mkdtempSync(join(tmpdir(), "fleetlink-ts-"));
  });
  afterAll(() => rmSync(dir, { recursive: true, force: true }));

  interface Step {
    stdout?: string;
    stderr?: string;
    code?: number;
    hang?: boolean;
  }
  interface Plan {
    status?: Step;
    serve?: Step;
    off?: Step;
  }
  const running = (dnsName = "box.tail1234.ts.net.") =>
    JSON.stringify({ BackendState: "Running", Self: { DNSName: dnsName } });

  /** A fake `tailscale` that logs its arguments and answers from a plan. */
  function fake(name: string, plan: Plan) {
    const bin = join(dir, name);
    const log = join(dir, `${name}.log`);
    writeFileSync(
      bin,
      `#!/usr/bin/env node
const fs = require("node:fs");
const plan = ${JSON.stringify(plan)};
fs.appendFileSync(${JSON.stringify(log)}, JSON.stringify(process.argv.slice(2)) + "\\n");
const a = process.argv.slice(2);
const step = (a[0] === "status" ? plan.status : a.includes("off") ? plan.off : plan.serve) ?? {};
if (step.hang) setInterval(() => {}, 1000);
else {
  process.stdout.write(step.stdout ?? "");
  process.stderr.write(step.stderr ?? "");
  process.exit(step.code ?? 0);
}
`,
    );
    chmodSync(bin, 0o755);
    const calls = () =>
      existsSync(log)
        ? readFileSync(log, "utf8")
            .trim()
            .split("\n")
            .map((l) => JSON.parse(l) as string[])
        : [];
    return { bin, calls };
  }

  const origin = { host: "127.0.0.1", port: 4321 };

  it("publishes through serve and closes exactly that mapping", async () => {
    const t = fake("ok", { status: { stdout: running() } });
    const published = await tailscaleRoute({ bin: t.bin, servePort: 18477 }).publish!(origin);
    expect(published.endpoint).toEqual({
      route: "tailscale",
      httpUrl: "https://box.tail1234.ts.net:18477",
      wsUrl: "wss://box.tail1234.ts.net:18477/fleetlink/ws",
      needsEnvelope: false,
    });
    expect(t.calls()).toEqual([
      ["status", "--json"],
      ["serve", "--bg", "--https=18477", "http://127.0.0.1:4321"],
    ]);
    await published.close();
    await published.close();
    expect(t.calls().slice(2)).toEqual([["serve", "--https=18477", "off"]]);
  });

  it("leaves the port out of the URL on 443 and brackets an IPv6 origin", async () => {
    const t = fake("port443", { status: { stdout: running("box.example.ts.net") } });
    const published = await tailscaleRoute({ bin: t.bin }).publish!({ host: "::1", port: 9 });
    expect(published.endpoint.httpUrl).toBe("https://box.example.ts.net");
    expect(t.calls()[1]).toEqual(["serve", "--bg", "--https=443", "http://[::1]:9"]);
  });

  it("refuses a non-loopback origin before running anything", async () => {
    const t = fake("refuse", { status: { stdout: running() } });
    await expect(
      tailscaleRoute({ bin: t.bin }).publish!({ host: "10.0.0.2", port: 1 }),
    ).rejects.toMatchObject({ code: "origin_not_loopback" });
    expect(t.calls()).toEqual([]);
  });

  it("reports a missing CLI", async () => {
    await expect(
      tailscaleRoute({ bin: join(dir, "does-not-exist") }).publish!(origin),
    ).rejects.toMatchObject({ code: "tailscale_not_installed" });
  });

  it("reports a logged-out node, from the backend state and from stderr", async () => {
    const byState = fake("loggedout", {
      status: { stdout: JSON.stringify({ BackendState: "NeedsLogin", Self: {} }) },
    });
    await expect(tailscaleRoute({ bin: byState.bin }).publish!(origin)).rejects.toMatchObject({
      code: "tailscale_logged_out",
    });
    const byStderr = fake("loggedout2", {
      status: { code: 1, stderr: "Logged out. Log in at https://login.tailscale.com/a/abc" },
    });
    const error = await tailscaleRoute({ bin: byStderr.bin }).publish!(origin).catch(
      (e: unknown) => e,
    );
    expect(error).toMatchObject({ code: "tailscale_logged_out" });
    expect((error as Error).message).not.toContain("login.tailscale.com");
  });

  it("reports a stopped node and an unreachable daemon", async () => {
    const stopped = fake("stopped", {
      status: { stdout: JSON.stringify({ BackendState: "Stopped", Self: { DNSName: "x." } }) },
    });
    await expect(tailscaleRoute({ bin: stopped.bin }).publish!(origin)).rejects.toMatchObject({
      code: "tailscale_stopped",
    });
    const noDaemon = fake("nodaemon", {
      status: { code: 1, stderr: "failed to connect to local tailscaled; is tailscaled running?" },
    });
    await expect(tailscaleRoute({ bin: noDaemon.bin }).publish!(origin)).rejects.toMatchObject({
      code: "tailscale_stopped",
    });
  });

  it("reports a node with no MagicDNS name and unreadable status", async () => {
    const noName = fake("noname", { status: { stdout: running("") } });
    await expect(tailscaleRoute({ bin: noName.bin }).publish!(origin)).rejects.toMatchObject({
      code: "route_publish_failed",
    });
    const junk = fake("junk", { status: { stdout: "not json" } });
    await expect(tailscaleRoute({ bin: junk.bin }).publish!(origin)).rejects.toMatchObject({
      code: "route_publish_failed",
    });
  });

  it("reports a refused serve without echoing stderr", async () => {
    const t = fake("refused", {
      status: { stdout: running() },
      serve: { code: 1, stderr: "Access denied: tskey-auth-SECRET123 serve config denied" },
    });
    const error = await tailscaleRoute({ bin: t.bin }).publish!(origin).catch((e: unknown) => e);
    expect(error).toMatchObject({ code: "tailscale_serve_refused" });
    expect((error as Error).message).toContain("permission-denied");
    expect((error as Error).message).not.toContain("SECRET123");
  });

  it("times out status and serve", async () => {
    const slowStatus = fake("slowstatus", { status: { hang: true } });
    await expect(
      tailscaleRoute({ bin: slowStatus.bin, statusTimeoutMs: 150 }).publish!(origin),
    ).rejects.toThrow("timed out after 150 ms");
    const slowServe = fake("slowserve", { status: { stdout: running() }, serve: { hang: true } });
    await expect(
      tailscaleRoute({ bin: slowServe.bin, serveTimeoutMs: 150 }).publish!(origin),
    ).rejects.toMatchObject({ code: "route_publish_failed" });
  });

  it("treats closing a mapping that is already off as done, and surfaces other failures", async () => {
    const already = fake("already", {
      status: { stdout: running() },
      off: { code: 1, stderr: "error: handler does not exist" },
    });
    const published = await tailscaleRoute({ bin: already.bin, servePort: 18477 }).publish!(origin);
    await expect(published.close()).resolves.toBeUndefined();

    const broken = fake("brokenoff", {
      status: { stdout: running() },
      off: { code: 1, stderr: "permission denied" },
    });
    const second = await tailscaleRoute({ bin: broken.bin, servePort: 18477 }).publish!(origin);
    await expect(second.close()).rejects.toMatchObject({ code: "tailscale_serve_refused" });
    await expect(second.close()).rejects.toMatchObject({ code: "tailscale_serve_refused" });
    expect(broken.calls().filter((c) => c.includes("off"))).toHaveLength(2);
  });

  it("probes the published endpoint", async () => {
    const result = await tailscaleRoute().probe(endpoint("tailscale", "box.ts.net:18477"), {
      fetch: fakeFetch({ "box.ts.net:18477": "ok" }),
    });
    expect(result.ok).toBe(true);
  });
});

describe.skipIf(process.env.FLEETLINK_LIVE !== "1")("tailscale, live", () => {
  const serveStatus = () => execFileSync("tailscale", ["serve", "status"], { encoding: "utf8" });

  it("serves a loopback listener on port 18477, probes it and turns it off", async () => {
    const server: Server = createServer((req, res) => {
      if (req.url === "/.well-known/fleetlink") {
        res.setHeader("content-type", "application/json");
        res.end(JSON.stringify(descriptor));
      } else {
        res.statusCode = 404;
        res.end();
      }
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const port = (server.address() as { port: number }).port;
    const before = serveStatus();
    const route = tailscaleRoute({ servePort: 18477 });
    let closed = false;
    const published = await route.publish!({ host: "127.0.0.1", port });
    try {
      expect(published.endpoint.httpUrl).toMatch(/^https:\/\/[^/]+\.ts\.net:18477$/);
      const during = serveStatus();
      expect(during).toContain(":18477");
      expect(during).toContain(`proxy http://127.0.0.1:${port}`);
      // Only 18477's block is new: take it out and the rest is what it was.
      const rest = during.split("\n\n").filter((block) => !block.includes(":18477"));
      expect(rest.join("\n\n").trim()).toBe(before.trim());
      const result = await route.probe(published.endpoint, {
        machineThumbprint: THUMBPRINT,
        timeoutMs: 10_000,
      });
      expect(result).toMatchObject({ ok: true });
    } finally {
      await published.close();
      closed = true;
      await new Promise((resolve) => server.close(resolve));
    }
    expect(closed).toBe(true);
    expect(serveStatus()).toBe(before);
  });
});

describe("PublishableRoute typing", () => {
  it("types machine route factories with required publish while keeping Route assignability", async () => {
    const loop: PublishableRoute = loopbackRoute();
    const ts: PublishableRoute = tailscaleRoute();
    const quick: PublishableRoute = quickTunnelRoute({ cloudflared: "/bin/true" });
    const managed: PublishableRoute = managedTunnelRoute({
      cloudflared: "/bin/true",
      hostname: "box.example",
      connectorToken: "token",
    });
    const probeOnly: Route = tunnelRoute("quick-tunnel");
    const routes: Route[] = [loop, ts, quick, managed, probeOnly];
    expect(routes).toHaveLength(5);
    expect("publish" in probeOnly).toBe(false);

    const published = await loop.publish({ host: "127.0.0.1", port: 4100 });
    expect(published.endpoint.httpUrl).toBe("http://127.0.0.1:4100");
    await published.close();
  });
});

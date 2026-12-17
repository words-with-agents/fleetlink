import { execFileSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import {
  chmodSync,
  existsSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { createServer, type Server } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vite-plus/test";
import type { Clock } from "../src/shared/clock.ts";
import { FleetlinkError } from "../src/shared/errors.ts";
import type { RouteEndpoint } from "../src/shared/route.ts";
import type { Span, SpanRecorder } from "../src/shared/trace.ts";
import { PROTOCOL_VERSION, type MachineDescriptor } from "../src/shared/wire.ts";
import {
  classifyCloudflaredLine,
  CLOUDFLARED_VERSION,
  cloudflaredAsset,
  ensureCloudflared,
  managedTunnelRoute,
  quickTunnelRoute,
  superviseTunnel,
  type TunnelState,
  type TunnelSupervisor,
} from "../src/tunnels/index.ts";

const descriptor: MachineDescriptor = {
  v: PROTOCOL_VERSION,
  machineJwk: { kty: "EC", crv: "P-256", x: "x", y: "y" },
  machineThumbprint: "thumb-machine",
  exposure: "public",
};

const QUICK_LINES = [
  "2026-12-16T10:00:00Z INF Requesting new quick Tunnel on trycloudflare.com...",
  "2026-12-16T10:00:01Z INF |  https://calm-river-demo-test.trycloudflare.com  |",
];
const CONNECTED = "2026-12-16T10:00:02Z INF Registered tunnel connection connIndex=0";

interface RunPlan {
  /** Lines written to stderr at start. */
  lines?: string[];
  /** Exit by itself after this many ms. */
  exitAfterMs?: number;
  exitCode?: number;
  ignoreSigterm?: boolean;
}

let root: string;
beforeAll(() => {
  root = mkdtempSync(join(tmpdir(), "fleetlink-cf-"));
});
afterAll(() => rmSync(root, { recursive: true, force: true }));

let counter = 0;
/**
 * A fake `cloudflared`: prints the lines of its run's plan (the last plan repeats), records its
 * arguments and environment, exits on a plan's timer or when `<bin>.exit<run>` appears, and exits
 * on SIGTERM unless the plan says to ignore it.
 */
function fakeCloudflared(plans: RunPlan[]) {
  const bin = join(root, `cloudflared-${(counter += 1)}`);
  writeFileSync(`${bin}.json`, JSON.stringify(plans));
  writeFileSync(
    bin,
    `#!/usr/bin/env node
const fs = require("node:fs");
const bin = ${JSON.stringify(bin)};
const runsFile = bin + ".runs";
const index = fs.existsSync(runsFile) ? fs.readFileSync(runsFile, "utf8").trim().split("\\n").length : 0;
const plans = JSON.parse(fs.readFileSync(bin + ".json", "utf8"));
const plan = plans[Math.min(index, plans.length - 1)];
fs.appendFileSync(runsFile, JSON.stringify({ argv: process.argv.slice(2), token: process.env.TUNNEL_TOKEN ?? null, pid: process.pid }) + "\\n");
for (const line of plan.lines ?? []) process.stderr.write(line + "\\n");
process.on("SIGTERM", () => { if (!plan.ignoreSigterm) process.exit(0); });
if (plan.exitAfterMs !== undefined) setTimeout(() => process.exit(plan.exitCode ?? 1), plan.exitAfterMs);
setInterval(() => { if (fs.existsSync(bin + ".exit" + index)) process.exit(Number(fs.readFileSync(bin + ".exit" + index, "utf8")) || 0); }, 10);
`,
  );
  chmodSync(bin, 0o755);
  return {
    bin,
    runs: () =>
      existsSync(`${bin}.runs`)
        ? readFileSync(`${bin}.runs`, "utf8")
            .trim()
            .split("\n")
            .map((l) => JSON.parse(l) as { argv: string[]; token: string | null; pid: number })
        : [],
    exit: (run: number, code = 1) => writeFileSync(`${bin}.exit${run}`, String(code)),
  };
}

function alive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

async function waitFor(condition: () => boolean, what: string, timeoutMs = 10_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!condition()) {
    if (Date.now() > deadline) throw new Error(`timed out waiting for ${what}`);
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
}

function fakeClock() {
  let now = 1_000_000;
  let timers: { cb: () => void; at: number }[] = [];
  const delays: number[] = [];
  const clock: Clock = {
    now: () => now,
    setTimeout(cb, ms) {
      delays.push(ms);
      const timer = { cb, at: now + ms };
      timers.push(timer);
      return timer;
    },
    clearTimeout(handle) {
      timers = timers.filter((t) => t !== handle);
    },
  };
  return {
    clock,
    delays,
    pending: () => timers.length,
    advance(ms: number) {
      now += ms;
      const due = timers.filter((t) => t.at <= now);
      timers = timers.filter((t) => t.at > now);
      for (const timer of due) timer.cb();
    },
  };
}

const supervisors: TunnelSupervisor[] = [];
afterEach(async () => {
  await Promise.all(supervisors.splice(0).map((s) => s.stop()));
});
function supervise(...args: Parameters<typeof superviseTunnel>): TunnelSupervisor {
  const supervisor = superviseTunnel(...args);
  supervisors.push(supervisor);
  return supervisor;
}

const quickOrigin = { kind: "quick", origin: { host: "127.0.0.1", port: 4555 } } as const;
const noJitter = { initialMs: 1000, maxMs: 30_000, factor: 2, jitter: 0 };

describe("classifyCloudflaredLine", () => {
  it("reads cloudflared's lines the way T3 Code does", () => {
    expect(classifyCloudflaredLine(CONNECTED)).toBe("connected");
    expect(classifyCloudflaredLine("INF registered tunnel connection x")).toBe("connected");
    expect(classifyCloudflaredLine("2026 ERR failed to dial")).toBe("warning");
    expect(classifyCloudflaredLine("2026 WRN retrying")).toBe("warning");
    expect(classifyCloudflaredLine("2026 FTL no ingress")).toBe("warning");
    expect(classifyCloudflaredLine("2026 PNC boom")).toBe("warning");
    expect(classifyCloudflaredLine("2026 INF Starting metrics server")).toBe("debug");
    expect(classifyCloudflaredLine("ERRORS in the word only")).toBe("debug");
  });
});

describe("cloudflaredAsset", () => {
  it("pins the 2026.5.2 release per platform", () => {
    expect(CLOUDFLARED_VERSION).toBe("2026.5.2");
    const base = "https://github.com/cloudflare/cloudflared/releases/download/2026.5.2";
    expect(cloudflaredAsset("linux", "x64")).toEqual({
      url: `${base}/cloudflared-linux-amd64`,
      sha256: "5286698547f03df745adb2355f04c12dde52ef425491e81f433642d695521886",
      archive: "binary",
    });
    expect(cloudflaredAsset("linux", "arm64")).toEqual({
      url: `${base}/cloudflared-linux-arm64`,
      sha256: "5a4e8ce2701105271412059f44b6a0bf1ae4542b4d98ff3180c0c019443a5815",
      archive: "binary",
    });
    expect(cloudflaredAsset("darwin", "arm64")).toEqual({
      url: `${base}/cloudflared-darwin-arm64.tgz`,
      sha256: "ba94054c9fd4297645093d59d51442e5e546d07bb0516120e694a13d5b216d38",
      archive: "tgz",
    });
    expect(cloudflaredAsset("darwin", "x64")).toEqual({
      url: `${base}/cloudflared-darwin-amd64.tgz`,
      sha256: "7240f709506bc2c1eb9da4d89cf2555499c60280ecb854b7d80e8f17d4b7903d",
      archive: "tgz",
    });
    expect(cloudflaredAsset("win32", "x64")).toEqual({
      url: `${base}/cloudflared-windows-amd64.exe`,
      sha256: "20b9638f685333d623798e733effbad2487093f15ba592f6c7752360ff3b7ab7",
      archive: "binary",
    });
  });

  it("returns null where cloudflared ships nothing", () => {
    expect(cloudflaredAsset("freebsd", "x64")).toBeNull();
    expect(cloudflaredAsset("linux", "riscv64")).toBeNull();
    expect(cloudflaredAsset("win32", "arm64")).toBeNull();
  });
});

describe("superviseTunnel", () => {
  it("starts, reads the quick tunnel's URL, connects and reports each state once", async () => {
    const fake = fakeCloudflared([{ lines: [...QUICK_LINES, CONNECTED] }]);
    const states: TunnelState[] = [];
    const lines: string[] = [];
    const supervisor = supervise({
      cloudflared: fake.bin,
      mode: quickOrigin,
      onState: (s) => states.push(s),
      onLine: (l) => lines.push(l),
    });
    expect(supervisor.state).toBe("starting");
    expect(await supervisor.ready()).toBe("https://calm-river-demo-test.trycloudflare.com");
    expect(supervisor.state).toBe("connected");
    expect(supervisor.url).toBe("https://calm-river-demo-test.trycloudflare.com");
    expect(states).toEqual(["starting", "connected"]);
    expect(lines).toContain(CONNECTED);
    expect(fake.runs()[0]?.argv).toEqual([
      "tunnel",
      "--no-autoupdate",
      "--metrics",
      "127.0.0.1:0",
      "--url",
      "http://127.0.0.1:4555",
    ]);
  });

  it("ignores api.trycloudflare.com in an error line when looking for the tunnel's name", async () => {
    const fake = fakeCloudflared([
      {
        lines: [
          "ERR failed to request https://api.trycloudflare.com/tunnel: timeout",
          "INF https://real-name-here.trycloudflare.com",
          CONNECTED,
        ],
      },
    ]);
    const supervisor = supervise({ cloudflared: fake.bin, mode: quickOrigin });
    expect(await supervisor.ready()).toBe("https://real-name-here.trycloudflare.com");
  });

  it("passes a managed token only in the environment, and never in a line, span or error", async () => {
    const token = "eyJ-super-secret-token-value";
    const fake = fakeCloudflared([
      { lines: [`INF starting with token ${token}`, CONNECTED], exitAfterMs: 400 },
    ]);
    const lines: string[] = [];
    const spans: Span[] = [];
    const trace: SpanRecorder = { record: (s) => void spans.push(s), byTrace: () => [] };
    const clock = fakeClock();
    const supervisor = supervise({
      cloudflared: fake.bin,
      mode: { kind: "managed", token, hostname: "box.tunnels.example.com" },
      onLine: (l) => lines.push(l),
      trace,
      clock: clock.clock,
      maxRestarts: 1,
    });
    expect(await supervisor.ready()).toBe("https://box.tunnels.example.com");
    const run = fake.runs()[0]!;
    expect(run.token).toBe(token);
    expect(run.argv).toEqual(["tunnel", "--no-autoupdate", "--metrics", "127.0.0.1:0", "run"]);
    expect(run.argv.join(" ")).not.toContain(token);
    expect(lines.join("\n")).toContain("<redacted>");
    expect(lines.join("\n")).not.toContain(token);

    await waitFor(() => supervisor.state === "failed", "failure after the exit");
    const error = await supervisor.ready().catch((e: unknown) => e);
    expect(error).toMatchObject({ code: "tunnel_exited" });
    expect(String((error as Error).message)).not.toContain(token);
    expect(spans.length).toBeGreaterThan(0);
    expect(JSON.stringify(spans)).not.toContain(token);
  });

  it("rejects ready with tunnel_ready_timeout on its clock while cloudflared stays silent", async () => {
    const fake = fakeCloudflared([{ lines: [] }]);
    const clock = fakeClock();
    const supervisor = supervise({ cloudflared: fake.bin, mode: quickOrigin, clock: clock.clock });
    const ready = supervisor.ready({ timeoutMs: 15_000 }).catch((e: unknown) => e);
    await waitFor(() => fake.runs().length === 1, "the process");
    clock.advance(14_999);
    clock.advance(1);
    expect(await ready).toMatchObject({
      code: "tunnel_ready_timeout",
      message: "cloudflared did not connect within 15000 ms",
    });
    expect(supervisor.state).toBe("starting");
    expect(clock.pending()).toBe(0);
  });

  it("does not hand a quick tunnel the parent's TUNNEL_TOKEN", async () => {
    process.env.TUNNEL_TOKEN = "parent-token";
    try {
      const fake = fakeCloudflared([{ lines: [...QUICK_LINES, CONNECTED] }]);
      const supervisor = supervise({ cloudflared: fake.bin, mode: quickOrigin });
      await supervisor.ready();
      expect(fake.runs()[0]?.token).toBeNull();
    } finally {
      delete process.env.TUNNEL_TOKEN;
    }
  });

  it("restarts with growing backoff on a fake clock and reports restarting then connected", async () => {
    const fake = fakeCloudflared([
      { lines: ["INF start"], exitAfterMs: 0 },
      { lines: ["INF start"], exitAfterMs: 0 },
      { lines: [...QUICK_LINES, CONNECTED] },
    ]);
    const clock = fakeClock();
    const states: TunnelState[] = [];
    const supervisor = supervise({
      cloudflared: fake.bin,
      mode: quickOrigin,
      clock: clock.clock,
      backoff: noJitter,
      onState: (s) => states.push(s),
    });
    await waitFor(() => supervisor.state === "restarting", "the first exit");
    expect(fake.runs()).toHaveLength(1);
    expect(clock.delays).toEqual([1000]);

    clock.advance(999);
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(fake.runs()).toHaveLength(1);
    clock.advance(1);
    await waitFor(() => fake.runs().length === 2, "the second run");
    await waitFor(() => clock.delays.length === 2, "the second exit");
    expect(clock.delays).toEqual([1000, 2000]);

    clock.advance(2000);
    expect(await supervisor.ready()).toBe("https://calm-river-demo-test.trycloudflare.com");
    expect(states).toEqual(["starting", "restarting", "connected"]);
    expect(fake.runs()).toHaveLength(3);
  });

  it("caps the delay at maxMs", async () => {
    const fake = fakeCloudflared([{ exitAfterMs: 0 }]);
    const clock = fakeClock();
    supervise({
      cloudflared: fake.bin,
      mode: quickOrigin,
      clock: clock.clock,
      backoff: { initialMs: 1000, maxMs: 2500, factor: 2, jitter: 0 },
      maxRestarts: 10,
    });
    for (let i = 1; i <= 4; i += 1) {
      await waitFor(() => clock.delays.length === i, `exit ${i}`);
      clock.advance(10_000);
    }
    expect(clock.delays).toEqual([1000, 2000, 2500, 2500]);
  });

  it("fails after maxRestarts exits in a row and rejects ready with tunnel_exited", async () => {
    const fake = fakeCloudflared([{ exitAfterMs: 0, exitCode: 3 }]);
    const clock = fakeClock();
    const states: TunnelState[] = [];
    const supervisor = supervise({
      cloudflared: fake.bin,
      mode: quickOrigin,
      clock: clock.clock,
      backoff: noJitter,
      maxRestarts: 3,
      onState: (s) => states.push(s),
    });
    const ready = supervisor.ready().catch((e: unknown) => e);
    for (let i = 1; i <= 2; i += 1) {
      await waitFor(() => clock.delays.length === i, `exit ${i}`);
      clock.advance(60_000);
    }
    const error = await ready;
    expect(error).toBeInstanceOf(FleetlinkError);
    expect(error).toMatchObject({ code: "tunnel_exited" });
    expect(supervisor.state).toBe("failed");
    expect(states).toEqual(["starting", "restarting", "failed"]);
    expect(fake.runs()).toHaveLength(3);
    clock.advance(60_000);
    expect(clock.pending()).toBe(0);
    await supervisor.stop();
    expect(supervisor.state).toBe("failed");
  });

  it("starts the count over after a run that stayed connected for a while", async () => {
    const fake = fakeCloudflared([
      { exitAfterMs: 0 },
      { lines: [...QUICK_LINES, CONNECTED] },
      { lines: [...QUICK_LINES, CONNECTED] },
    ]);
    const clock = fakeClock();
    const supervisor = supervise({
      cloudflared: fake.bin,
      mode: quickOrigin,
      clock: clock.clock,
      backoff: noJitter,
      maxRestarts: 2,
    });
    await waitFor(() => clock.delays.length === 1, "the first exit");
    clock.advance(1000);
    await supervisor.ready();
    clock.advance(31_000);
    fake.exit(1);
    await waitFor(() => supervisor.state === "restarting", "the exit of the healthy run");
    expect(supervisor.state).toBe("restarting");
    clock.advance(1000);
    await waitFor(() => supervisor.state === "connected", "the third run");
  });

  it("gives a restarted quick tunnel the URL its new process printed", async () => {
    const fake = fakeCloudflared([
      { lines: ["INF https://first-name-aaaa.trycloudflare.com", CONNECTED] },
      { lines: ["INF https://second-name-bbbb.trycloudflare.com", CONNECTED] },
    ]);
    const clock = fakeClock();
    const supervisor = supervise({
      cloudflared: fake.bin,
      mode: quickOrigin,
      clock: clock.clock,
      backoff: noJitter,
    });
    expect(await supervisor.ready()).toBe("https://first-name-aaaa.trycloudflare.com");
    fake.exit(0);
    await waitFor(() => supervisor.state === "restarting", "the exit");
    expect(supervisor.url).toBeNull();
    clock.advance(1000);
    await waitFor(() => supervisor.state === "connected", "the restart");
    expect(supervisor.url).toBe("https://second-name-bbbb.trycloudflare.com");
  });

  it("stops cleanly with SIGTERM and leaves no process behind", async () => {
    const fake = fakeCloudflared([{ lines: [...QUICK_LINES, CONNECTED] }]);
    const states: TunnelState[] = [];
    const supervisor = supervise({
      cloudflared: fake.bin,
      mode: quickOrigin,
      onState: (s) => states.push(s),
    });
    await supervisor.ready();
    const pid = fake.runs()[0]!.pid;
    expect(alive(pid)).toBe(true);
    await supervisor.stop();
    await supervisor.stop();
    expect(supervisor.state).toBe("stopped");
    expect(alive(pid)).toBe(false);
    expect(states).toEqual(["starting", "connected", "stopped"]);
    await expect(supervisor.ready()).rejects.toMatchObject({ code: "tunnel_exited" });
  });

  it("kills with SIGKILL once the grace period passes on the clock", async () => {
    const fake = fakeCloudflared([{ lines: [...QUICK_LINES, CONNECTED], ignoreSigterm: true }]);
    const clock = fakeClock();
    const supervisor = supervise({
      cloudflared: fake.bin,
      mode: quickOrigin,
      clock: clock.clock,
      stopGraceMs: 5000,
    });
    await supervisor.ready();
    await new Promise((resolve) => setTimeout(resolve, 100));
    const pid = fake.runs()[0]!.pid;
    const stopped = supervisor.stop();
    await new Promise((resolve) => setTimeout(resolve, 150));
    expect(alive(pid)).toBe(true);
    expect(supervisor.state).toBe("connected");
    clock.advance(4999);
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(alive(pid)).toBe(true);
    clock.advance(1);
    await stopped;
    expect(alive(pid)).toBe(false);
    expect(supervisor.state).toBe("stopped");
  });

  it("cancels a pending restart when stopped", async () => {
    const fake = fakeCloudflared([{ exitAfterMs: 0 }]);
    const clock = fakeClock();
    const supervisor = supervise({
      cloudflared: fake.bin,
      mode: quickOrigin,
      clock: clock.clock,
      backoff: noJitter,
    });
    await waitFor(() => supervisor.state === "restarting", "the exit");
    await supervisor.stop();
    expect(clock.pending()).toBe(0);
    clock.advance(60_000);
    await new Promise((resolve) => setTimeout(resolve, 100));
    expect(fake.runs()).toHaveLength(1);
    expect(supervisor.state).toBe("stopped");
  });

  it("treats a binary that cannot start as an exit", async () => {
    const clock = fakeClock();
    const supervisor = supervise({
      cloudflared: join(root, "no-such-cloudflared"),
      mode: quickOrigin,
      clock: clock.clock,
      backoff: noJitter,
      maxRestarts: 2,
    });
    const ready = supervisor.ready().catch((e: unknown) => e);
    await waitFor(() => clock.delays.length === 1, "the first failed spawn");
    clock.advance(1000);
    expect(await ready).toMatchObject({ code: "tunnel_exited" });
    expect(supervisor.state).toBe("failed");
  });

  it("honours an abort signal on ready", async () => {
    const fake = fakeCloudflared([{ lines: ["INF nothing yet"] }]);
    const supervisor = supervise({ cloudflared: fake.bin, mode: quickOrigin });
    const controller = new AbortController();
    const ready = supervisor.ready({ signal: controller.signal });
    controller.abort(new Error("gave up"));
    await expect(ready).rejects.toThrow("gave up");
    await expect(
      supervisor.ready({ signal: AbortSignal.abort(new Error("already")) }),
    ).rejects.toThrow("already");
  });

  it("records a span per run, and a failing recorder changes nothing", async () => {
    const spans: Span[] = [];
    const fake = fakeCloudflared([{ lines: [...QUICK_LINES, CONNECTED] }]);
    const supervisor = supervise({
      cloudflared: fake.bin,
      mode: quickOrigin,
      trace: { record: (s) => void spans.push(s), byTrace: () => [] },
    });
    await supervisor.ready();
    await supervisor.stop();
    expect(spans).toHaveLength(1);
    expect(spans[0]).toMatchObject({
      hop: "route",
      name: "route.cloudflared",
      code: "ok",
      attributes: { mode: "quick" },
    });

    const fake2 = fakeCloudflared([{ lines: [...QUICK_LINES, CONNECTED] }]);
    const quiet = supervise({
      cloudflared: fake2.bin,
      mode: quickOrigin,
      trace: {
        record: () => {
          throw new Error("sink down");
        },
        byTrace: () => [],
      },
    });
    await quiet.ready();
    await quiet.stop();
    expect(quiet.state).toBe("stopped");
  });

  it("survives callbacks that throw", async () => {
    const fake = fakeCloudflared([{ lines: [...QUICK_LINES, CONNECTED] }]);
    const supervisor = supervise({
      cloudflared: fake.bin,
      mode: quickOrigin,
      onState: () => {
        throw new Error("host bug");
      },
      onLine: () => {
        throw new Error("host bug");
      },
    });
    expect(await supervisor.ready()).toContain("trycloudflare.com");
  });
});

describe("tunnel routes", () => {
  const origin = { host: "127.0.0.1", port: 4555 };
  const quick = { initialMs: 1, maxMs: 2, jitter: 0 };
  const reachable = async () => ({ ok: true as const, latencyMs: 0, descriptor });

  it("publishes a quick tunnel, names https and wss, and closes the process", async () => {
    const fake = fakeCloudflared([{ lines: [...QUICK_LINES, CONNECTED] }]);
    const route = quickTunnelRoute({ cloudflared: fake.bin, backoff: quick, probe: reachable });
    expect(route.id).toBe("quick-tunnel");
    expect(route.needsEnvelope).toBe(true);
    const published = await route.publish!(origin);
    expect(published.endpoint).toEqual({
      route: "quick-tunnel",
      httpUrl: "https://calm-river-demo-test.trycloudflare.com",
      wsUrl: "wss://calm-river-demo-test.trycloudflare.com/fleetlink/ws",
      needsEnvelope: true,
    });
    const pid = fake.runs()[0]!.pid;
    await published.close();
    await published.close();
    expect(alive(pid)).toBe(false);
  });

  it("reports the quick tunnel's new endpoint when cloudflared restarts at another URL", async () => {
    const fake = fakeCloudflared([
      { lines: ["INF https://first-name-aaaa.trycloudflare.com", CONNECTED] },
      { lines: ["INF https://second-name-bbbb.trycloudflare.com", CONNECTED] },
    ]);
    const changes: RouteEndpoint[] = [];
    const published = await quickTunnelRoute({
      cloudflared: fake.bin,
      backoff: quick,
      probe: reachable,
    }).publish!(origin, { onEndpoint: (endpoint) => changes.push(endpoint) });
    expect(published.endpoint.httpUrl).toBe("https://first-name-aaaa.trycloudflare.com");
    expect(changes).toEqual([]);
    fake.exit(0);
    await waitFor(() => changes.length === 1, "the new endpoint");
    expect(changes).toEqual([
      {
        route: "quick-tunnel",
        httpUrl: "https://second-name-bbbb.trycloudflare.com",
        wsUrl: "wss://second-name-bbbb.trycloudflare.com/fleetlink/ws",
        needsEnvelope: true,
      },
    ]);
    await published.close();
  });

  it("follows a URL that changes while publish waits for reachability", async () => {
    const fake = fakeCloudflared([
      { lines: ["INF https://first-name-aaaa.trycloudflare.com", CONNECTED] },
      { lines: ["INF https://second-name-bbbb.trycloudflare.com", CONNECTED] },
    ]);
    const probed: string[] = [];
    const changes: RouteEndpoint[] = [];
    const published = await quickTunnelRoute({
      cloudflared: fake.bin,
      backoff: quick,
      probe: async (endpoint) => {
        probed.push(endpoint.httpUrl);
        if (endpoint.httpUrl.includes("second-name")) return reachable();
        // The first name never resolves; cloudflared restarts at another one meanwhile.
        if (probed.length === 1) fake.exit(0);
        return { ok: false, code: "probe_failed", message: "no such host" };
      },
    }).publish!(origin, { onEndpoint: (endpoint) => changes.push(endpoint) });
    expect(published.endpoint.httpUrl).toBe("https://second-name-bbbb.trycloudflare.com");
    expect(probed[0]).toBe("https://first-name-aaaa.trycloudflare.com");
    expect(probed.at(-1)).toBe("https://second-name-bbbb.trycloudflare.com");
    expect(changes).toEqual([]);
    await published.close();
  });

  it("rejects publish with tunnel_ready_timeout when cloudflared stays silent, and stops it", async () => {
    const fake = fakeCloudflared([{ lines: [] }]);
    const route = quickTunnelRoute({
      cloudflared: fake.bin,
      connectTimeoutMs: 200,
      probe: reachable,
    });
    await expect(route.publish!(origin)).rejects.toMatchObject({ code: "tunnel_ready_timeout" });
    await waitFor(() => !alive(fake.runs()[0]!.pid), "the process to stop");
  });

  it("resolves the binary through a function", async () => {
    const fake = fakeCloudflared([{ lines: [...QUICK_LINES, CONNECTED] }]);
    const published = await quickTunnelRoute({
      cloudflared: () => Promise.resolve(fake.bin),
      probe: reachable,
    }).publish!(origin);
    expect(published.endpoint.needsEnvelope).toBe(true);
    await published.close();
  });

  it("refuses a non-loopback origin without starting a process", async () => {
    const fake = fakeCloudflared([{ lines: [CONNECTED] }]);
    for (const route of [
      quickTunnelRoute({ cloudflared: fake.bin }),
      managedTunnelRoute({
        cloudflared: fake.bin,
        hostname: "box.example.com",
        connectorToken: "t",
      }),
    ]) {
      await expect(route.publish!({ host: "10.1.2.3", port: 80 })).rejects.toMatchObject({
        code: "origin_not_loopback",
      });
    }
    expect(fake.runs()).toEqual([]);
  });

  it("rejects publish with tunnel_exited when cloudflared never connects, and leaves nothing running", async () => {
    const fake = fakeCloudflared([{ lines: ["ERR no"], exitAfterMs: 0 }]);
    const route = quickTunnelRoute({ cloudflared: fake.bin, backoff: quick });
    await expect(route.publish!(origin)).rejects.toMatchObject({ code: "tunnel_exited" });
    expect(fake.runs().every((run) => !alive(run.pid))).toBe(true);
  });

  it("resolves publish only once its own public endpoint answers the probe", async () => {
    const fake = fakeCloudflared([{ lines: [...QUICK_LINES, CONNECTED] }]);
    const probed: RouteEndpoint[] = [];
    let answer!: (result: Awaited<ReturnType<typeof reachable>>) => void;
    const pending = quickTunnelRoute({
      cloudflared: fake.bin,
      probe: (endpoint) => {
        probed.push(endpoint);
        return new Promise((resolve) => (answer = resolve));
      },
    }).publish!(origin);
    let settled = false;
    void pending.then(() => (settled = true));
    await waitFor(() => probed.length === 1, "the probe");
    expect(probed[0]!.httpUrl).toBe("https://calm-river-demo-test.trycloudflare.com");
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(settled).toBe(false);
    answer(await reachable());
    const published = await pending;
    await published.close();
  });

  it("rejects publish with route_publish_failed when the endpoint never answers, and stops the process", async () => {
    const fake = fakeCloudflared([{ lines: [...QUICK_LINES, CONNECTED] }]);
    let attempts = 0;
    const route = quickTunnelRoute({
      cloudflared: fake.bin,
      readyTimeoutMs: 50,
      probe: async () => {
        attempts += 1;
        return { ok: false, code: "envelope_required", message: "private listener" };
      },
    });
    const error = await route.publish!(origin).catch((reason: unknown) => reason);
    expect(error).toMatchObject({ code: "route_publish_failed" });
    expect(String(error)).toContain("envelope_required");
    expect(attempts).toBe(1);
    await waitFor(() => !alive(fake.runs()[0]!.pid), "the process to stop");
  });

  it("honours the publish signal and stops the process", async () => {
    const fake = fakeCloudflared([{ lines: ["INF waiting"] }]);
    const controller = new AbortController();
    const pending = quickTunnelRoute({ cloudflared: fake.bin }).publish!(origin, {
      signal: controller.signal,
    });
    await waitFor(() => fake.runs().length === 1, "the process");
    controller.abort(new Error("cancelled"));
    await expect(pending).rejects.toThrow("cancelled");
    await waitFor(() => !alive(fake.runs()[0]!.pid), "the process to stop");
  });

  it("publishes a managed tunnel on the allocated hostname with the token in the environment", async () => {
    const fake = fakeCloudflared([{ lines: [CONNECTED] }]);
    const route = managedTunnelRoute({
      cloudflared: fake.bin,
      hostname: "box.tunnels.example.com",
      connectorToken: "managed-token-1",
      origin,
      backoff: quick,
      probe: reachable,
    });
    expect(route.id).toBe("managed-tunnel");
    expect(route.needsEnvelope).toBe(true);
    const published = await route.publish!(origin);
    expect(published.endpoint).toEqual({
      route: "managed-tunnel",
      httpUrl: "https://box.tunnels.example.com",
      wsUrl: "wss://box.tunnels.example.com/fleetlink/ws",
      needsEnvelope: true,
    });
    const run = fake.runs()[0]!;
    expect(run.token).toBe("managed-token-1");
    expect(run.argv.join(" ")).not.toContain("managed-token-1");
    await published.close();
    expect(alive(run.pid)).toBe(false);
  });

  it("refuses a managed publish for an origin the ingress does not point at", async () => {
    const fake = fakeCloudflared([{ lines: [CONNECTED] }]);
    const route = managedTunnelRoute({
      cloudflared: fake.bin,
      hostname: "box.example.com",
      connectorToken: "t",
      origin: { host: "127.0.0.1", port: 9999 },
    });
    await expect(route.publish!(origin)).rejects.toMatchObject({ code: "route_publish_failed" });
    expect(fake.runs()).toEqual([]);
  });

  it("probes through the shared probe", async () => {
    const route = quickTunnelRoute({ cloudflared: "unused" });
    const result = await route.probe(
      {
        route: "quick-tunnel",
        httpUrl: "https://x.trycloudflare.com",
        wsUrl: "wss://x.trycloudflare.com/fleetlink/ws",
        needsEnvelope: true,
      },
      { fetch: (async () => new Response(JSON.stringify(descriptor))) as typeof fetch },
    );
    expect(result).toMatchObject({ ok: true, descriptor });
    const mismatch = await route.probe(
      {
        route: "quick-tunnel",
        httpUrl: "https://x.trycloudflare.com",
        wsUrl: "wss://x.trycloudflare.com/fleetlink/ws",
        needsEnvelope: true,
      },
      {
        machineThumbprint: "other",
        fetch: (async () => new Response(JSON.stringify(descriptor))) as typeof fetch,
      },
    );
    expect(mismatch).toMatchObject({ ok: false, code: "machine_mismatch" });
  });
});

describe("ensureCloudflared", () => {
  const FAKE_BINARY = '#!/bin/sh\necho "cloudflared version 9.9.9 (built test)"\n';
  const sha = (bytes: Uint8Array | string) => createHash("sha256").update(bytes).digest("hex");

  let server: Server;
  let base: string;
  let hits: string[];
  let tgz: Buffer;
  beforeAll(async () => {
    const work = mkdtempSync(join(root, "tgz-"));
    writeFileSync(join(work, "cloudflared"), FAKE_BINARY);
    chmodSync(join(work, "cloudflared"), 0o644);
    execFileSync("tar", ["-czf", join(root, "fake.tgz"), "-C", work, "cloudflared"]);
    tgz = readFileSync(join(root, "fake.tgz"));
    hits = [];
    server = createServer((req, res) => {
      hits.push(req.url ?? "");
      if (req.url === "/binary") res.end(FAKE_BINARY);
      else if (req.url === "/archive.tgz") res.end(tgz);
      else if (req.url === "/broken") res.end("#!/bin/sh\nexit 3\n");
      else {
        res.statusCode = 404;
        res.end("nope");
      }
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    base = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
  });
  afterAll(() => new Promise((resolve) => server.close(resolve)));

  const newDir = () => mkdtempSync(join(root, "managed-"));
  const files = (dir: string): string[] =>
    readdirSync(dir, { recursive: true, withFileTypes: true })
      .filter((entry) => entry.isFile())
      .map((entry) => join(entry.parentPath, entry.name));

  it("downloads, verifies and installs an executable managed copy once", async () => {
    const dir = newDir();
    hits.length = 0;
    const options = {
      dir,
      allowPath: false,
      platform: "linux",
      arch: "x64",
      asset: { url: `${base}/binary`, sha256: sha(FAKE_BINARY), archive: "binary" as const },
    };
    const found = await ensureCloudflared(options);
    expect(found.source).toBe("managed");
    expect(found.version).toBe(CLOUDFLARED_VERSION);
    expect(found.path).toBe(
      join(dir, "cloudflared", CLOUDFLARED_VERSION, "linux-x64", "cloudflared"),
    );
    expect(statSync(found.path).mode & 0o111).not.toBe(0);
    expect(execFileSync(found.path, ["--version"], { encoding: "utf8" })).toContain("9.9.9");
    expect(files(dir)).toEqual([found.path]);

    const again = await ensureCloudflared(options);
    expect(again).toEqual(found);
    expect(hits).toEqual(["/binary"]);
  });

  it("downloads once for concurrent callers", async () => {
    const dir = newDir();
    hits.length = 0;
    const options = {
      dir,
      allowPath: false,
      platform: "linux",
      arch: "x64",
      asset: { url: `${base}/binary`, sha256: sha(FAKE_BINARY), archive: "binary" as const },
    };
    const [a, b] = await Promise.all([ensureCloudflared(options), ensureCloudflared(options)]);
    expect(a.path).toBe(b.path);
    expect(hits).toEqual(["/binary"]);
  });

  it("extracts a tgz asset", async () => {
    const dir = newDir();
    const found = await ensureCloudflared({
      dir,
      allowPath: false,
      platform: "darwin",
      arch: "arm64",
      asset: { url: `${base}/archive.tgz`, sha256: sha(tgz), archive: "tgz" },
    });
    expect(found.path).toBe(
      join(dir, "cloudflared", CLOUDFLARED_VERSION, "darwin-arm64", "cloudflared"),
    );
    expect(statSync(found.path).mode & 0o111).not.toBe(0);
    expect(files(dir)).toEqual([found.path]);
  });

  it("never leaves a file behind when the checksum does not match", async () => {
    const dir = newDir();
    const wrong = createHash("sha256").update(randomBytes(8)).digest("hex");
    const error = await ensureCloudflared({
      dir,
      allowPath: false,
      platform: "linux",
      arch: "x64",
      asset: { url: `${base}/binary`, sha256: wrong, archive: "binary" },
    }).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(FleetlinkError);
    expect(error).toMatchObject({ code: "cloudflared_checksum_mismatch" });
    expect(files(dir)).toEqual([]);
  });

  it("rejects a platform cloudflared does not ship for", async () => {
    await expect(
      ensureCloudflared({ dir: newDir(), allowPath: false, platform: "plan9", arch: "x64" }),
    ).rejects.toMatchObject({ code: "cloudflared_unsupported_platform" });
  });

  it("rejects a failed download, from a status and from a dead server", async () => {
    const dir = newDir();
    await expect(
      ensureCloudflared({
        dir,
        allowPath: false,
        platform: "linux",
        arch: "x64",
        asset: { url: `${base}/missing`, sha256: sha("x"), archive: "binary" },
      }),
    ).rejects.toMatchObject({ code: "cloudflared_download_failed" });
    await expect(
      ensureCloudflared({
        dir,
        allowPath: false,
        platform: "linux",
        arch: "x64",
        asset: { url: "http://127.0.0.1:1/binary", sha256: sha("x"), archive: "binary" },
      }),
    ).rejects.toMatchObject({ code: "cloudflared_download_failed" });
    expect(files(dir)).toEqual([]);
  });

  it("rejects a verified download that does not run, and installs nothing", async () => {
    const dir = newDir();
    await expect(
      ensureCloudflared({
        dir,
        allowPath: false,
        platform: "linux",
        arch: "x64",
        asset: { url: `${base}/broken`, sha256: sha("#!/bin/sh\nexit 3\n"), archive: "binary" },
      }),
    ).rejects.toMatchObject({ code: "cloudflared_download_failed" });
    expect(files(dir)).toEqual([]);
  });

  it("looks up the override, then PATH, then the managed copy", async () => {
    const managedDir = newDir();
    const managed = await ensureCloudflared({
      dir: managedDir,
      allowPath: false,
      platform: "linux",
      arch: "x64",
      asset: { url: `${base}/binary`, sha256: sha(FAKE_BINARY), archive: "binary" },
    });

    const pathDir = mkdtempSync(join(root, "onpath-"));
    writeFileSync(join(pathDir, "cloudflared"), '#!/bin/sh\necho "cloudflared version 1.2.3"\n');
    chmodSync(join(pathDir, "cloudflared"), 0o755);
    const override = join(root, "override-cloudflared");
    writeFileSync(override, '#!/bin/sh\necho "cloudflared version 4.5.6"\n');
    chmodSync(override, 0o755);

    const savedPath = process.env.PATH;
    process.env.PATH = `${pathDir}:${savedPath}`;
    try {
      const options = { dir: managedDir, platform: "linux", arch: "x64" };
      expect(await ensureCloudflared({ ...options, path: override })).toEqual({
        path: override,
        version: "4.5.6",
        source: "override",
      });
      expect(await ensureCloudflared(options)).toEqual({
        path: join(pathDir, "cloudflared"),
        version: "1.2.3",
        source: "path",
      });
      expect(await ensureCloudflared({ ...options, allowPath: false })).toEqual(managed);
    } finally {
      process.env.PATH = savedPath;
    }
  });

  it("rejects an override that is not an executable file", async () => {
    const notExecutable = join(root, "plain-file");
    writeFileSync(notExecutable, "x");
    chmodSync(notExecutable, 0o644);
    for (const path of [notExecutable, join(root, "missing-file"), root]) {
      await expect(ensureCloudflared({ dir: newDir(), path })).rejects.toMatchObject({
        code: "invalid_request",
      });
    }
  });
});

describe.skipIf(process.env.FLEETLINK_LIVE !== "1")("quick tunnel, live", () => {
  it("publishes a loopback listener, serves the descriptor publicly and reports on WebSocket", async () => {
    const { createHash: sha1Hash } = await import("node:crypto");
    const GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    const server = createServer((req, res) => {
      if (req.url === "/.well-known/fleetlink") {
        res.setHeader("content-type", "application/json");
        res.end(JSON.stringify(descriptor));
      } else {
        res.statusCode = 404;
        res.end();
      }
    });
    // A minimal echo: accept the upgrade, then send back each text frame the client masks and sends.
    server.on("upgrade", (req, socket) => {
      const key = String(req.headers["sec-websocket-key"]);
      const accept = sha1Hash("sha1")
        .update(key + GUID)
        .digest("base64");
      socket.write(
        `HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`,
      );
      socket.on("data", (chunk: Buffer) => {
        const opcode = chunk[0]! & 0x0f;
        if (opcode === 8) return void socket.end(Buffer.from([0x88, 0x00]));
        const length = chunk[1]! & 0x7f;
        const mask = chunk.subarray(2, 6);
        const payload = Buffer.from(chunk.subarray(6, 6 + length));
        for (let i = 0; i < payload.length; i += 1) payload[i] = payload[i]! ^ mask[i % 4]!;
        socket.write(Buffer.concat([Buffer.from([0x81, payload.length]), payload]));
      });
      socket.on("error", () => {});
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const port = (server.address() as { port: number }).port;

    const route = quickTunnelRoute({ cloudflared: "/usr/local/bin/cloudflared" });
    const published = await route.publish!({ host: "127.0.0.1", port }, {});
    try {
      expect(published.endpoint.httpUrl).toMatch(/^https:\/\/[a-z0-9-]+\.trycloudflare\.com$/);
      expect(published.endpoint.wsUrl).toMatch(
        /^wss:\/\/[a-z0-9-]+\.trycloudflare\.com\/fleetlink\/ws$/,
      );

      const deadline = Date.now() + 30_000;
      let probed = await route.probe(published.endpoint, { timeoutMs: 5000 });
      let attempts = 1;
      while (!probed.ok && Date.now() < deadline) {
        await new Promise((resolve) => setTimeout(resolve, 1000));
        probed = await route.probe(published.endpoint, { timeoutMs: 5000 });
        attempts += 1;
      }
      console.info(
        `LIVE descriptor through ${published.endpoint.httpUrl}: ok=${probed.ok} ${probed.ok ? "" : probed.code + ": " + probed.message} after ${attempts} attempt(s)`,
      );
      expect(probed).toMatchObject({ ok: true, descriptor: { exposure: "public" } });

      const outcome = await new Promise<string>((resolve) => {
        const timer = setTimeout(() => resolve("timeout: no upgrade or echo within 20 s"), 20_000);
        const ws = new WebSocket(published.endpoint.wsUrl);
        ws.addEventListener("open", () => ws.send("through-the-quick-tunnel"));
        ws.addEventListener("message", (event) => {
          clearTimeout(timer);
          resolve(`echoed ${JSON.stringify(event.data)}`);
          ws.close();
        });
        ws.addEventListener("error", () => {
          clearTimeout(timer);
          resolve("error before open or echo");
        });
        ws.addEventListener("close", (event) => {
          clearTimeout(timer);
          resolve(`closed code=${event.code} before echo`);
        });
      });
      console.info(`LIVE WebSocket through the quick tunnel: ${outcome}`);
      expect(outcome.length).toBeGreaterThan(0);
    } finally {
      await published.close();
      await new Promise((resolve) => server.close(resolve));
    }
  }, 90_000);
});

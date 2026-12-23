// Portions derived from T3 Code (https://github.com/pingdotgg/t3code).
// Copyright (c) 2026 T3 Tools Inc. MIT License; see NOTICE.
//
// The machine side of Cloudflare tunnels: install a pinned cloudflared, keep it running, and publish
// a listener through a quick tunnel or a managed one. Node only. Both routes need the envelope:
// Cloudflare terminates TLS, so only sealed frames may cross it.
import { execFile, spawn, type ChildProcess } from "node:child_process";
import { chmod, mkdir, mkdtemp, rename, rm, stat, writeFile } from "node:fs/promises";
import { delimiter, join } from "node:path";
import { createInterface } from "node:readline";
import type { Clock } from "../shared/clock.ts";
import { systemClock } from "../shared/clock.ts";
import { FleetlinkError } from "../shared/errors.ts";
import type {
  LoopbackOrigin,
  ProbeOptions,
  ProbeResult,
  PublishableRoute,
  Route,
  RouteEndpoint,
} from "../shared/route.ts";
import { ROUTE_IDS } from "../shared/route.ts";
import type { ActiveSpan, SpanRecorder, TraceContext } from "../shared/trace.ts";
import { newTrace, startSpan } from "../trace/index.ts";
import type { BackoffOptions } from "../client/index.ts";
import { assertLoopbackOrigin } from "../routes/loopback.ts";
import { loopbackUrlHost, probeEndpoint } from "../routes/probe.ts";
import { tunnelEndpoint, tunnelRoute, type TunnelRouteId } from "../routes/tunnel.ts";

/** The cloudflared release this library pins, with a SHA-256 per platform. */
export const CLOUDFLARED_VERSION = "2026.5.2";

export interface CloudflaredAsset {
  readonly url: string;
  /** Lowercase hex SHA-256 of the download. */
  readonly sha256: string;
  /** `tgz` on macOS, a bare binary elsewhere. */
  readonly archive: "tgz" | "binary";
}

const RELEASE = `https://github.com/cloudflare/cloudflared/releases/download/${CLOUDFLARED_VERSION}`;

const ASSETS: Readonly<Record<string, CloudflaredAsset>> = {
  "darwin-arm64": {
    url: `${RELEASE}/cloudflared-darwin-arm64.tgz`,
    sha256: "ba94054c9fd4297645093d59d51442e5e546d07bb0516120e694a13d5b216d38",
    archive: "tgz",
  },
  "darwin-x64": {
    url: `${RELEASE}/cloudflared-darwin-amd64.tgz`,
    sha256: "7240f709506bc2c1eb9da4d89cf2555499c60280ecb854b7d80e8f17d4b7903d",
    archive: "tgz",
  },
  "linux-arm64": {
    url: `${RELEASE}/cloudflared-linux-arm64`,
    sha256: "5a4e8ce2701105271412059f44b6a0bf1ae4542b4d98ff3180c0c019443a5815",
    archive: "binary",
  },
  "linux-x64": {
    url: `${RELEASE}/cloudflared-linux-amd64`,
    sha256: "5286698547f03df745adb2355f04c12dde52ef425491e81f433642d695521886",
    archive: "binary",
  },
  "win32-x64": {
    url: `${RELEASE}/cloudflared-windows-amd64.exe`,
    sha256: "20b9638f685333d623798e733effbad2487093f15ba592f6c7752360ff3b7ab7",
    archive: "binary",
  },
};

/** The pinned asset for a platform and architecture, or null when cloudflared ships none. */
export function cloudflaredAsset(platform: string, arch: string): CloudflaredAsset | null {
  return ASSETS[`${platform}-${arch}`] ?? null;
}

export interface EnsureCloudflaredOptions {
  /** Where a managed copy lives, e.g. the host's state folder. */
  readonly dir: string;
  /** An explicit binary to use as is. */
  readonly path?: string;
  /** Use a `cloudflared` on `PATH` before downloading. Default true. */
  readonly allowPath?: boolean;
  /** Default `process.platform`. */
  readonly platform?: string;
  /** Default `process.arch`. */
  readonly arch?: string;
  /** Replaces the pinned asset for this platform. For mirrors and tests. */
  readonly asset?: CloudflaredAsset;
  readonly fetch?: typeof fetch;
  readonly signal?: AbortSignal;
}

export interface CloudflaredBinary {
  readonly path: string;
  readonly version: string;
  readonly source: "override" | "path" | "managed";
}

function executableName(platform: string): string {
  return platform === "win32" ? "cloudflared.exe" : "cloudflared";
}

async function isExecutableFile(path: string, platform: string): Promise<boolean> {
  try {
    const info = await stat(path);
    return info.isFile() && (platform === "win32" || (info.mode & 0o111) !== 0);
  } catch {
    // A missing file and an unreadable one both mean "not usable here".
    return false;
  }
}

function runQuiet(command: string, args: readonly string[], timeoutMs = 10_000): Promise<string> {
  return new Promise((resolve, reject) => {
    execFile(command, [...args], { timeout: timeoutMs, killSignal: "SIGKILL" }, (error, out, err) =>
      error ? reject(error) : resolve(`${out}${err}`),
    );
  });
}

async function versionOf(path: string): Promise<string> {
  try {
    const output = await runQuiet(path, ["--version"]);
    return /version\s+(\S+)/i.exec(output)?.[1] ?? "unknown";
  } catch {
    return "unknown";
  }
}

async function findOnPath(platform: string): Promise<string | null> {
  for (const directory of (process.env.PATH ?? "").split(delimiter)) {
    const trimmed = directory.trim().replace(/^"|"$/gu, "");
    if (trimmed.length === 0) continue;
    const candidate = join(trimmed, executableName(platform));
    if (await isExecutableFile(candidate, platform)) return candidate;
  }
  return null;
}

async function sha256Hex(bytes: Uint8Array): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", bytes as Uint8Array<ArrayBuffer>);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

async function install(
  options: EnsureCloudflaredOptions,
  platform: string,
  arch: string,
  managedPath: string,
): Promise<void> {
  const asset = options.asset ?? cloudflaredAsset(platform, arch);
  if (!asset) {
    throw new FleetlinkError(
      "cloudflared_unsupported_platform",
      `cloudflared ships no build for ${platform}-${arch}`,
    );
  }
  let bytes: Uint8Array;
  try {
    const response = await (options.fetch ?? fetch)(asset.url, { signal: options.signal });
    if (!response.ok) throw new Error(`the server answered ${response.status}`);
    bytes = new Uint8Array(await response.arrayBuffer());
  } catch (cause) {
    throw new FleetlinkError("cloudflared_download_failed", "could not download cloudflared", {
      cause,
    });
  }
  if ((await sha256Hex(bytes)) !== asset.sha256) {
    throw new FleetlinkError(
      "cloudflared_checksum_mismatch",
      "the download does not match the pinned SHA-256",
    );
  }

  await mkdir(join(managedPath, ".."), { recursive: true });
  const work = await mkdtemp(join(managedPath, "..", ".install-"));
  try {
    const target = join(work, executableName(platform));
    if (asset.archive === "tgz") {
      const archive = join(work, "cloudflared.tgz");
      await writeFile(archive, bytes, { mode: 0o600 });
      await runQuiet("tar", ["-xzf", archive, "-C", work]);
    } else {
      await writeFile(target, bytes, { mode: 0o600 });
    }
    if (platform !== "win32") await chmod(target, 0o755);
    try {
      await runQuiet(target, ["--version"]);
    } catch (cause) {
      throw new FleetlinkError(
        "cloudflared_download_failed",
        "the downloaded cloudflared did not run",
        { cause },
      );
    }
    await rename(target, managedPath);
  } finally {
    await rm(work, { recursive: true, force: true });
  }
}

const installs = new Map<string, Promise<void>>();

/**
 * Finds or installs cloudflared: the override, then `PATH`, then a managed copy in `dir`, downloaded
 * and checked against the pinned SHA-256 (`cloudflared_checksum_mismatch`) before it is made
 * executable. Rejects with `cloudflared_unsupported_platform` or `cloudflared_download_failed`.
 */
export async function ensureCloudflared(
  options: EnsureCloudflaredOptions,
): Promise<CloudflaredBinary> {
  const platform = options.platform ?? process.platform;
  const arch = options.arch ?? process.arch;

  if (options.path !== undefined) {
    if (!(await isExecutableFile(options.path, platform))) {
      throw new FleetlinkError(
        "invalid_request",
        "the cloudflared override is not an executable file",
      );
    }
    return { path: options.path, version: await versionOf(options.path), source: "override" };
  }
  if (options.allowPath ?? true) {
    const found = await findOnPath(platform);
    if (found) return { path: found, version: await versionOf(found), source: "path" };
  }

  const managedPath = join(
    options.dir,
    "cloudflared",
    CLOUDFLARED_VERSION,
    `${platform}-${arch}`,
    executableName(platform),
  );
  if (!(await isExecutableFile(managedPath, platform))) {
    // One download per target at a time; a second caller waits for the first.
    let pending = installs.get(managedPath);
    if (!pending) {
      pending = install(options, platform, arch, managedPath).finally(() =>
        installs.delete(managedPath),
      );
      installs.set(managedPath, pending);
    }
    await pending;
  }
  return { path: managedPath, version: CLOUDFLARED_VERSION, source: "managed" };
}

/** How cloudflared's output lines read: T3 Code's classification. */
export function classifyCloudflaredLine(line: string): "connected" | "warning" | "debug" {
  if (/\bRegistered tunnel connection\b/iu.test(line)) return "connected";
  // zerolog level tokens; FTL and PNC are worse than ERR and must not hide at debug.
  return /\b(?:ERR|WRN|FTL|PNC)\b/u.test(line) ? "warning" : "debug";
}

export type TunnelMode =
  /** `cloudflared tunnel --url http://<origin>`: a random `*.trycloudflare.com` name, no account. */
  | { readonly kind: "quick"; readonly origin: LoopbackOrigin }
  /** `cloudflared tunnel run` with the token in `TUNNEL_TOKEN`: a named tunnel the allocator configured. */
  | { readonly kind: "managed"; readonly token: string; readonly hostname: string };

export type TunnelState = "starting" | "connected" | "restarting" | "stopped" | "failed";

export interface SuperviseTunnelOptions {
  /** Path to the binary, from `ensureCloudflared`. */
  readonly cloudflared: string;
  readonly mode: TunnelMode;
  /** Restart delays after an exit. */
  readonly backoff?: BackoffOptions;
  /** Exits in a row before `failed`. Default 5. */
  readonly maxRestarts?: number;
  /** Time between SIGTERM and SIGKILL on `stop`. Default 5000. */
  readonly stopGraceMs?: number;
  readonly onState?: (state: TunnelState) => void;
  /** Each time the tunnel connects at a URL other than the one it last connected at, including the first. */
  readonly onUrl?: (url: string) => void;
  /** Each output line, for the host's logs. The library logs nothing itself. */
  readonly onLine?: (line: string) => void;
  readonly clock?: Clock;
  readonly trace?: SpanRecorder;
  readonly parentTrace?: TraceContext;
}

export interface TunnelSupervisor {
  readonly state: TunnelState;
  /** The public `https://` URL once known. */
  readonly url: string | null;
  /**
   * Resolves with the public URL once cloudflared reports a connection; rejects with `tunnel_exited`
   * on `failed`, and with `tunnel_ready_timeout` when `timeoutMs` passes on the supervisor's clock
   * first, e.g. while cloudflared prints nothing.
   */
  ready(options?: { readonly signal?: AbortSignal; readonly timeoutMs?: number }): Promise<string>;
  onState(listener: (state: TunnelState) => void): () => void;
  /** Stops cloudflared and restarts no more. */
  stop(): Promise<void>;
}

// A run that stayed connected this long counts as healthy: the next exit starts the backoff over.
const STABLE_UPTIME_MS = 30_000;
const QUICK_URL = /https:\/\/(?!api\.)[a-z0-9-]+\.trycloudflare\.com/iu;

function backoffDelay(options: BackoffOptions | undefined, attempt: number): number {
  const initial = options?.initialMs ?? 500;
  const max = options?.maxMs ?? 30_000;
  const factor = options?.factor ?? 2;
  const jitter = options?.jitter ?? 0.2;
  const base = Math.min(max, initial * factor ** attempt);
  return Math.round(base * (1 - jitter * Math.random()));
}

/** Runs cloudflared as a child process and restarts it with backoff when it exits. */
export function superviseTunnel(options: SuperviseTunnelOptions): TunnelSupervisor {
  const clock = options.clock ?? systemClock;
  const maxRestarts = options.maxRestarts ?? 5;
  const stopGraceMs = options.stopGraceMs ?? 5000;
  const { mode } = options;
  const token = mode.kind === "managed" ? mode.token : null;
  const parent = options.parentTrace ?? newTrace();

  let state: TunnelState = "starting";
  let url: string | null = mode.kind === "managed" ? `https://${mode.hostname}` : null;
  let child: ChildProcess | null = null;
  let stopping: Promise<void> | null = null;
  let restartTimer: unknown = null;
  let exitsInARow = 0;
  let connectedAt: number | null = null;
  let announcedUrl: string | null = null;
  const listeners = new Set<(state: TunnelState) => void>();
  const waiters = new Set<{ resolve(url: string): void; reject(error: unknown): void }>();

  // Every listener is host code; one that throws must not stop the supervisor.
  const guarded = (fn: (() => void) | undefined) => {
    try {
      fn?.();
    } catch {
      // Host callback failure; the tunnel keeps running.
    }
  };

  const killOnExit = () => child?.kill("SIGKILL");
  process.on("exit", killOnExit);
  const release = () => process.off("exit", killOnExit);

  const setState = (next: TunnelState) => {
    if (state === next) return;
    state = next;
    guarded(() => options.onState?.(next));
    for (const listener of listeners) guarded(() => listener(next));
  };

  const settleReady = () => {
    if (state !== "connected" || url === null) return;
    if (url !== announcedUrl) {
      const connectedUrl = url;
      announcedUrl = connectedUrl;
      guarded(() => options.onUrl?.(connectedUrl));
    }
    for (const waiter of waiters) waiter.resolve(url);
  };

  const rejectReady = (error: FleetlinkError) => {
    for (const waiter of waiters) waiter.reject(error);
  };

  const args =
    mode.kind === "quick"
      ? [
          "tunnel",
          "--no-autoupdate",
          "--metrics",
          "127.0.0.1:0",
          "--url",
          `http://${loopbackUrlHost(mode.origin.host)}:${mode.origin.port}`,
        ]
      : ["tunnel", "--no-autoupdate", "--metrics", "127.0.0.1:0", "run"];

  const handleLine = (raw: string) => {
    const line = raw.trim();
    if (line.length === 0) return;
    const safe = token ? line.replaceAll(token, "<redacted>") : line;
    guarded(() => options.onLine?.(safe));
    if (mode.kind === "quick" && url === null) {
      const found = QUICK_URL.exec(line)?.[0];
      if (found) url = found;
    }
    if (classifyCloudflaredLine(line) === "connected") {
      connectedAt ??= clock.now();
      setState("connected");
    }
    settleReady();
  };

  const onExit = (
    exited: ChildProcess,
    span: ActiveSpan,
    code: number | null,
    signal: string | null,
  ) => {
    if (child !== exited) return;
    child = null;
    span.annotate({ exitCode: code ?? -1, signal: signal ?? "none" });
    span.end(stopping || code === 0 ? "ok" : "tunnel_exited");
    if (mode.kind === "quick") url = null;
    const uptime = connectedAt === null ? 0 : clock.now() - connectedAt;
    connectedAt = null;
    if (stopping) return;
    exitsInARow = uptime >= STABLE_UPTIME_MS ? 1 : exitsInARow + 1;
    if (exitsInARow >= maxRestarts) {
      setState("failed");
      release();
      rejectReady(
        new FleetlinkError(
          "tunnel_exited",
          `cloudflared exited ${exitsInARow} times in a row (last exit code ${code ?? "none"})`,
        ),
      );
      return;
    }
    setState("restarting");
    restartTimer = clock.setTimeout(launch, backoffDelay(options.backoff, exitsInARow - 1));
  };

  function launch() {
    restartTimer = null;
    const env = { ...process.env };
    delete env.TUNNEL_TOKEN;
    if (token) env.TUNNEL_TOKEN = token;
    const span = startSpan(options.trace, {
      parent,
      hop: "route",
      name: "route.cloudflared",
      attributes: { mode: mode.kind },
    });
    const spawned = spawn(options.cloudflared, args, { env, stdio: ["ignore", "pipe", "pipe"] });
    child = spawned;
    for (const stream of [spawned.stdout, spawned.stderr]) {
      createInterface({ input: stream }).on("line", handleLine);
    }
    // A binary that cannot start reports `error` and may never report `close`.
    spawned.once("error", () => onExit(spawned, span, null, null));
    spawned.once("close", (code, signal) => onExit(spawned, span, code, signal));
  }

  guarded(() => options.onState?.("starting"));
  launch();

  return {
    get state() {
      return state;
    },
    get url() {
      return url;
    },
    ready(readyOptions) {
      return new Promise<string>((resolve, reject) => {
        if (state === "connected" && url !== null) return resolve(url);
        if (state === "failed" || state === "stopped") {
          return reject(new FleetlinkError("tunnel_exited", `the tunnel is ${state}`));
        }
        const signal = readyOptions?.signal;
        if (signal?.aborted) return reject(signal.reason);
        const timeoutMs = readyOptions?.timeoutMs;
        let timer: unknown = null;
        const settle = () => {
          signal?.removeEventListener("abort", onAbort);
          if (timer !== null) clock.clearTimeout(timer);
          waiters.delete(waiter);
        };
        const waiter = {
          resolve: (value: string) => {
            settle();
            resolve(value);
          },
          reject: (error: unknown) => {
            settle();
            reject(error);
          },
        };
        const onAbort = () => waiter.reject(signal?.reason);
        signal?.addEventListener("abort", onAbort, { once: true });
        if (timeoutMs !== undefined) {
          timer = clock.setTimeout(() => {
            timer = null;
            waiter.reject(
              new FleetlinkError(
                "tunnel_ready_timeout",
                `cloudflared did not connect within ${timeoutMs} ms`,
              ),
            );
          }, timeoutMs);
        }
        waiters.add(waiter);
      });
    },
    onState(listener) {
      listeners.add(listener);
      return () => listeners.delete(listener);
    },
    stop() {
      stopping ??= (async () => {
        if (restartTimer !== null) clock.clearTimeout(restartTimer);
        restartTimer = null;
        const running = child;
        if (running) {
          const exited = new Promise<void>((resolve) => {
            running.once("close", () => resolve());
            running.once("error", () => resolve());
          });
          running.kill("SIGTERM");
          const killer = clock.setTimeout(() => running.kill("SIGKILL"), stopGraceMs);
          await exited;
          clock.clearTimeout(killer);
        }
        release();
        if (state !== "failed") setState("stopped");
        rejectReady(new FleetlinkError("tunnel_exited", "the tunnel was stopped"));
      })();
      return stopping;
    },
  };
}

const DEFAULT_CONNECT_TIMEOUT_MS = 60_000;
const DEFAULT_READY_TIMEOUT_MS = 60_000;
const READY_ATTEMPT_MS = 5000;
const READY_RETRY_MS = 1000;

type TunnelRouteOptions = Pick<
  QuickTunnelRouteOptions,
  "backoff" | "connectTimeoutMs" | "onLine" | "probe" | "readyTimeoutMs"
>;

/**
 * Probes the tunnel's public endpoint until it serves a public descriptor and returns the URL that
 * did. A fresh quick-tunnel name takes seconds to resolve, so a failed attempt is retried until the
 * deadline, and each attempt asks the supervisor for its URL: a restart during the wait moves it.
 */
async function awaitReachable(
  id: TunnelRouteId,
  supervisor: TunnelSupervisor,
  options: TunnelRouteOptions,
  signal: AbortSignal | undefined,
): Promise<string> {
  const probe = options.probe ?? probeEndpoint;
  const timeoutMs = options.readyTimeoutMs ?? DEFAULT_READY_TIMEOUT_MS;
  const deadline = AbortSignal.timeout(timeoutMs);
  const stop = signal ? AbortSignal.any([signal, deadline]) : deadline;
  let last = "no attempt";
  for (;;) {
    try {
      const url = await supervisor.ready({ signal: stop });
      const result = await probe(tunnelEndpoint(id, url), {
        signal: stop,
        timeoutMs: READY_ATTEMPT_MS,
      });
      if (result.ok) return url;
      last = result.code;
      await pause(READY_RETRY_MS, stop);
    } catch (error) {
      if (!stop.aborted) throw error;
    }
    if (stop.aborted) {
      signal?.throwIfAborted();
      throw new FleetlinkError(
        "route_publish_failed",
        `the tunnel's public endpoint did not serve a public descriptor within ${timeoutMs} ms (${last})`,
      );
    }
  }
}

function pause(ms: number, signal: AbortSignal): Promise<void> {
  return new Promise((resolve) => {
    const timer = setTimeout(done, ms);
    signal.addEventListener("abort", done, { once: true });
    function done() {
      clearTimeout(timer);
      signal.removeEventListener("abort", done);
      resolve();
    }
  });
}

async function publishTunnel(
  id: TunnelRouteId,
  binary: string | (() => Promise<string>),
  mode: TunnelMode,
  options: TunnelRouteOptions,
  publishOptions: Parameters<NonNullable<Route["publish"]>>[1],
) {
  const cloudflared = typeof binary === "string" ? binary : await binary();
  let publishedUrl: string | null = null;
  const supervisor = superviseTunnel({
    cloudflared,
    mode,
    backoff: options.backoff,
    onLine: options.onLine,
    // Before `publish` resolves, `awaitReachable` follows the URL; after, the host hears of it.
    onUrl: (url) => {
      if (publishedUrl === null || url === publishedUrl) return;
      publishedUrl = url;
      publishOptions?.onEndpoint?.(tunnelEndpoint(id, url));
    },
    trace: publishOptions?.trace,
    parentTrace: publishOptions?.parentTrace,
  });
  try {
    await supervisor.ready({
      signal: publishOptions?.signal,
      timeoutMs: options.connectTimeoutMs ?? DEFAULT_CONNECT_TIMEOUT_MS,
    });
    publishedUrl = await awaitReachable(id, supervisor, options, publishOptions?.signal);
    return { endpoint: tunnelEndpoint(id, publishedUrl), close: () => supervisor.stop() };
  } catch (error) {
    await supervisor.stop();
    throw error;
  }
}

export interface QuickTunnelRouteOptions {
  /** A binary path, or a function that resolves one (e.g. `ensureCloudflared`). */
  readonly cloudflared: string | (() => Promise<string>);
  readonly backoff?: BackoffOptions;
  readonly onLine?: (line: string) => void;
  /** Checks the published endpoint before `publish` resolves. Defaults to the shared probe. */
  readonly probe?: (endpoint: RouteEndpoint, options: ProbeOptions) => Promise<ProbeResult>;
  /** How long `publish` waits for cloudflared to connect before `tunnel_ready_timeout`. Default 60000. */
  readonly connectTimeoutMs?: number;
  /** How long `publish` then waits for its public endpoint to answer. Default 60000. */
  readonly readyTimeoutMs?: number;
}

/** Id `quick-tunnel`, envelope required. `publish` supervises a quick tunnel to the origin. */
export function quickTunnelRoute(options: QuickTunnelRouteOptions): PublishableRoute {
  return {
    ...tunnelRoute(ROUTE_IDS.quickTunnel),
    async publish(origin, publishOptions) {
      assertLoopbackOrigin(origin);
      return publishTunnel(
        ROUTE_IDS.quickTunnel,
        options.cloudflared,
        { kind: "quick", origin },
        options,
        publishOptions,
      );
    },
  };
}

export interface ManagedTunnelRouteOptions {
  readonly cloudflared: string | (() => Promise<string>);
  /** From `TunnelAllocator.provision`. */
  readonly hostname: string;
  readonly connectorToken: string;
  /** The origin the allocator pointed the tunnel's ingress at. `publish` refuses any other. */
  readonly origin?: LoopbackOrigin;
  readonly backoff?: BackoffOptions;
  readonly onLine?: (line: string) => void;
  /** Checks the published endpoint before `publish` resolves. Defaults to the shared probe. */
  readonly probe?: (endpoint: RouteEndpoint, options: ProbeOptions) => Promise<ProbeResult>;
  /** How long `publish` waits for cloudflared to connect before `tunnel_ready_timeout`. Default 60000. */
  readonly connectTimeoutMs?: number;
  /** How long `publish` then waits for its public endpoint to answer. Default 60000. */
  readonly readyTimeoutMs?: number;
}

/**
 * Id `managed-tunnel`, envelope required. `publish` runs the named tunnel; the allocator already
 * pointed its ingress at the origin, so `publish` checks the origin matches.
 */
export function managedTunnelRoute(options: ManagedTunnelRouteOptions): PublishableRoute {
  return {
    ...tunnelRoute(ROUTE_IDS.managedTunnel),
    async publish(origin, publishOptions) {
      assertLoopbackOrigin(origin);
      const expected = options.origin;
      if (expected && (expected.host !== origin.host || expected.port !== origin.port)) {
        throw new FleetlinkError(
          "route_publish_failed",
          "the managed tunnel's ingress points at a different origin",
        );
      }
      return publishTunnel(
        ROUTE_IDS.managedTunnel,
        options.cloudflared,
        { kind: "managed", token: options.connectorToken, hostname: options.hostname },
        options,
        publishOptions,
      );
    },
  };
}

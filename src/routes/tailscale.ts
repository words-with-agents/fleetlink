// Portions derived from T3 Code (https://github.com/pingdotgg/t3code).
// Copyright (c) 2026 T3 Tools Inc. MIT License; see NOTICE.
import { FleetlinkError } from "../shared/errors.ts";
import { ROUTE_IDS, type PublishableRoute } from "../shared/route.ts";
import { PATHS } from "../shared/wire.ts";
import { assertLoopbackOrigin } from "./loopback.ts";
import { loopbackUrlHost, probeEndpoint } from "./probe.ts";

const DEFAULT_SERVE_PORT = 443;

export interface TailscaleRouteOptions {
  /** The tailscale CLI. Default `tailscale` on `PATH`. */
  readonly bin?: string;
  /** HTTPS port `tailscale serve` listens on. Default 443. */
  readonly servePort?: number;
  /** Default 1500, T3 Code's status timeout. */
  readonly statusTimeoutMs?: number;
  /** Default 10000, T3 Code's serve timeout. */
  readonly serveTimeoutMs?: number;
}

type StderrDiagnostic = "no-existing-handler" | "not-logged-in" | "permission-denied" | "unknown";

// Stderr can hold auth keys and node names, so it is reduced to one of these labels and dropped.
const STDERR_PATTERNS: ReadonlyArray<readonly [RegExp, Exclude<StderrDiagnostic, "unknown">]> = [
  [/handler does not exist/i, "no-existing-handler"],
  [/not logged in|logged out|needs? login/i, "not-logged-in"],
  [/permission denied|access denied|must be root|operation not permitted/i, "permission-denied"],
];

function diagnose(stderr: string): StderrDiagnostic {
  return STDERR_PATTERNS.find(([pattern]) => pattern.test(stderr))?.[1] ?? "unknown";
}

interface CommandResult {
  readonly exitCode: number;
  readonly stdout: string;
  readonly stderr: string;
}

function run(
  bin: string,
  args: readonly string[],
  timeoutMs: number,
  what: string,
): Promise<CommandResult> {
  // Not `import()`: a page imports this route to probe, and a bundler pulls in every module an
  // `import()` names, even one only `publish` reaches.
  const { execFile } = process.getBuiltinModule("node:child_process");
  return new Promise((resolve, reject) => {
    execFile(
      bin,
      [...args],
      { timeout: timeoutMs, killSignal: "SIGKILL", maxBuffer: 8 * 1024 * 1024 },
      (error, stdout, stderr) => {
        if (!error) return resolve({ exitCode: 0, stdout, stderr });
        const failure = error as NodeJS.ErrnoException & { killed?: boolean };
        if (failure.code === "ENOENT" || failure.code === "EACCES" || failure.code === "ENOTDIR") {
          return reject(
            new FleetlinkError("tailscale_not_installed", "the tailscale CLI was not found"),
          );
        }
        if (failure.killed) {
          return reject(
            new FleetlinkError("route_publish_failed", `${what} timed out after ${timeoutMs} ms`),
          );
        }
        if (typeof failure.code === "number") {
          return resolve({ exitCode: failure.code, stdout, stderr });
        }
        return reject(new FleetlinkError("route_publish_failed", `${what} could not run`));
      },
    );
  });
}

async function readMagicDnsName(bin: string, timeoutMs: number): Promise<string> {
  const status = await run(bin, ["status", "--json"], timeoutMs, "tailscale status");
  if (status.exitCode !== 0) {
    if (diagnose(status.stderr) === "not-logged-in") {
      throw new FleetlinkError("tailscale_logged_out", "this node is logged out of its tailnet");
    }
    if (/failed to connect|is tailscaled running|stopped/i.test(status.stderr)) {
      throw new FleetlinkError("tailscale_stopped", "tailscale is not running");
    }
    throw new FleetlinkError(
      "route_publish_failed",
      `tailscale status exited with code ${status.exitCode}`,
    );
  }
  let parsed: { BackendState?: unknown; Self?: { DNSName?: unknown } };
  try {
    parsed = JSON.parse(status.stdout);
  } catch {
    throw new FleetlinkError("route_publish_failed", "tailscale status did not print JSON");
  }
  if (parsed.BackendState === "NeedsLogin" || parsed.BackendState === "NeedsMachineAuth") {
    throw new FleetlinkError("tailscale_logged_out", "this node is logged out of its tailnet");
  }
  if (parsed.BackendState !== undefined && parsed.BackendState !== "Running") {
    throw new FleetlinkError("tailscale_stopped", "tailscale is not running");
  }
  const dnsName = parsed.Self?.DNSName;
  const name = typeof dnsName === "string" ? dnsName.trim().replace(/\.$/u, "") : "";
  if (name.length === 0) {
    throw new FleetlinkError(
      "route_publish_failed",
      "tailscale reports no MagicDNS name; enable MagicDNS and HTTPS for the tailnet",
    );
  }
  return name;
}

/**
 * Id `tailscale`, no envelope: WireGuard already encrypts end to end and serve terminates TLS on the
 * machine. `publish` reads `tailscale status --json` for the MagicDNS name and runs
 * `tailscale serve --bg --https=<port> http://<origin>`; `close` turns that mapping off.
 * Node only for `publish`; `probe` runs anywhere.
 */
export function tailscaleRoute(options: TailscaleRouteOptions = {}): PublishableRoute {
  const bin = options.bin ?? "tailscale";
  const servePort = options.servePort ?? DEFAULT_SERVE_PORT;
  const statusTimeoutMs = options.statusTimeoutMs ?? 1500;
  const serveTimeoutMs = options.serveTimeoutMs ?? 10_000;

  return {
    id: ROUTE_IDS.tailscale,
    needsEnvelope: false,
    async publish(origin) {
      assertLoopbackOrigin(origin);
      const name = await readMagicDnsName(bin, statusTimeoutMs);
      const target = `http://${loopbackUrlHost(origin.host)}:${origin.port}`;
      const serve = await run(
        bin,
        ["serve", "--bg", `--https=${servePort}`, target],
        serveTimeoutMs,
        "tailscale serve",
      );
      if (serve.exitCode !== 0) {
        const diagnostic = diagnose(serve.stderr);
        if (diagnostic === "not-logged-in") {
          throw new FleetlinkError(
            "tailscale_logged_out",
            "this node is logged out of its tailnet",
          );
        }
        throw new FleetlinkError(
          "tailscale_serve_refused",
          `tailscale serve exited with code ${serve.exitCode} (${diagnostic})`,
        );
      }
      const authority = servePort === DEFAULT_SERVE_PORT ? name : `${name}:${servePort}`;
      let closing: Promise<void> | undefined;
      return {
        endpoint: {
          route: ROUTE_IDS.tailscale,
          httpUrl: `https://${authority}`,
          wsUrl: `wss://${authority}${PATHS.socket}`,
          needsEnvelope: false,
        },
        close() {
          closing ??= (async () => {
            const off = await run(
              bin,
              ["serve", `--https=${servePort}`, "off"],
              serveTimeoutMs,
              "tailscale serve off",
            );
            const diagnostic = diagnose(off.stderr);
            // Already off is the state `close` wants.
            if (off.exitCode !== 0 && diagnostic !== "no-existing-handler") {
              throw new FleetlinkError(
                "tailscale_serve_refused",
                `tailscale serve off exited with code ${off.exitCode} (${diagnostic})`,
              );
            }
          })().catch((error: unknown) => {
            closing = undefined;
            throw error;
          });
          return closing;
        },
      };
    },
    probe: probeEndpoint,
  };
}

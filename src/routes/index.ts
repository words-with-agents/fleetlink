// fleetlink/routes: the route contract, the loopback and Tailscale routes, and route choice on the
// device. Tunnel routes live in fleetlink/tunnels.
import type { Route, RouteEndpoint } from "../shared/route.ts";
import type { SpanRecorder, TraceContext } from "../shared/trace.ts";

export {
  isLoopbackHost,
  type LoopbackOrigin,
  type ProbeOptions,
  type ProbeResult,
  type PublishedRoute,
  type PublishOptions,
  type Route,
  type RouteEndpoint,
  ROUTE_IDS,
} from "../shared/route.ts";

export interface LoopbackRouteOptions {
  /** Host the published endpoint names. Default the origin's host. */
  readonly host?: string;
}

/**
 * Id `loopback`, no envelope. `publish` returns `http://<host>:<port>` and `ws://…/fleetlink/ws`
 * for the origin itself; `probe` reads the descriptor.
 */
export function loopbackRoute(options?: LoopbackRouteOptions): Route {
  throw new Error("fleetlink: not implemented");
}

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

/**
 * Id `tailscale`, no envelope: WireGuard already encrypts end to end and serve terminates TLS on the
 * machine. `publish` reads `tailscale status --json` for the MagicDNS name and runs
 * `tailscale serve --bg --https=<port> http://<origin>`; `close` turns that mapping off.
 * Node only for `publish`; `probe` runs anywhere.
 */
export function tailscaleRoute(options?: TailscaleRouteOptions): Route {
  throw new Error("fleetlink: not implemented");
}

export interface ResolveRouteOptions {
  readonly routes: readonly Route[];
  /** Route ids, most preferred first. Endpoints of routes not listed come after, in their own order. */
  readonly preference?: readonly string[];
  readonly machineThumbprint?: string;
  /** Per probe. Default 2500. */
  readonly timeoutMs?: number;
  readonly signal?: AbortSignal;
  readonly fetch?: typeof fetch;
  readonly trace?: SpanRecorder;
  readonly parentTrace?: TraceContext;
}

export interface ResolvedRoute {
  readonly route: Route;
  readonly endpoint: RouteEndpoint;
  readonly latencyMs: number;
}

/**
 * Probes endpoints in preference order, all at once, and returns the most preferred one that
 * answered. Rejects with `no_route`, carrying each probe's code in its message, when none did.
 */
export function resolveRoute(
  endpoints: readonly RouteEndpoint[],
  options: ResolveRouteOptions,
): Promise<ResolvedRoute> {
  throw new Error("fleetlink: not implemented");
}

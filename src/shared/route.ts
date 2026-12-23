import type { ErrorCode } from "./errors.ts";
import type { SpanRecorder, TraceContext } from "./trace.ts";
import type { MachineDescriptor } from "./wire.ts";

/** Ids of the routes the library ships. A host may add routes with ids of its own. */
export const ROUTE_IDS = {
  loopback: "loopback",
  tailscale: "tailscale",
  quickTunnel: "quick-tunnel",
  managedTunnel: "managed-tunnel",
} as const;

/** One way to reach a machine, as a pairing link and a credential carry it. */
export interface RouteEndpoint {
  /** The `Route.id` that published it and can probe it. */
  readonly route: string;
  /** Base URL the HTTP paths resolve against, e.g. `https://box.tailnet.ts.net`. No trailing path. */
  readonly httpUrl: string;
  /** Full WebSocket URL, `ws(s)://…/fleetlink/ws`, without the ticket. */
  readonly wsUrl: string;
  /** True when someone else's server carries the bytes; then only sealed frames travel after the handshake. */
  readonly needsEnvelope: boolean;
}

/** A loopback address a machine listener holds. Routes publish only these. */
export interface LoopbackOrigin {
  /** `127.0.0.1`, `::1` or `localhost`. */
  readonly host: string;
  readonly port: number;
}

/** A route published on the machine. */
export interface PublishedRoute {
  readonly endpoint: RouteEndpoint;
  /** Stops publishing: `tailscale serve off`, stops cloudflared. Idempotent. */
  close(): Promise<void>;
}

export interface ProbeOptions {
  readonly signal?: AbortSignal;
  /** Fails the probe with `machine_mismatch` when the descriptor's thumbprint differs. */
  readonly machineThumbprint?: string;
  /** Default 2500. Starts over once the user answers the browser's local network prompt. */
  readonly timeoutMs?: number;
  readonly fetch?: typeof fetch;
  /** Sent as `traceparent`, so the machine's descriptor span joins the caller's trace. */
  readonly trace?: TraceContext;
}

/** A probe `GET`s the endpoint's descriptor. */
export type ProbeResult =
  | { readonly ok: true; readonly latencyMs: number; readonly descriptor: MachineDescriptor }
  | { readonly ok: false; readonly code: ErrorCode; readonly message: string };

export interface PublishOptions {
  readonly signal?: AbortSignal;
  readonly trace?: SpanRecorder;
  readonly parentTrace?: TraceContext;
  /** Called with the new endpoint each time it changes after `publish` resolved, e.g. when a quick tunnel restarts at a new URL. */
  onEndpoint?(endpoint: RouteEndpoint): void;
}

/**
 * A way to carry bytes between a device and a machine. A route is a pipe: it never reads frames,
 * and one with `needsEnvelope` carries only the redeem call and sealed frames.
 */
export interface Route {
  readonly id: string;
  readonly needsEnvelope: boolean;
  /**
   * Machine side: makes the listener at `origin` reachable and returns the endpoint to put in
   * pairing links. Rejects with `origin_not_loopback` for any other origin.
   */
  publish?(origin: LoopbackOrigin, options?: PublishOptions): Promise<PublishedRoute>;
  /** Device side: whether this endpoint reaches the machine now. Never rejects. */
  probe(endpoint: RouteEndpoint, options?: ProbeOptions): Promise<ProbeResult>;
}

/**
 * A route that can also publish a machine listener, as `loopbackRoute`, `tailscaleRoute`,
 * `quickTunnelRoute` and `managedTunnelRoute` return. Assignable to `Route`.
 */
export interface PublishableRoute extends Route {
  publish(origin: LoopbackOrigin, options?: PublishOptions): Promise<PublishedRoute>;
}

const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "::1"]);

/** True for `localhost`, `::1`, `[::1]` and any `127.x.y.z`. */
export function isLoopbackHost(host: string): boolean {
  const normalized = host
    .trim()
    .toLowerCase()
    .replace(/^\[(.*)\]$/, "$1");
  return LOOPBACK_HOSTS.has(normalized) || /^127(?:\.\d{1,3}){3}$/.test(normalized);
}

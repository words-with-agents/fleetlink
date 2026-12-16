// The machine side of Cloudflare tunnels: install a pinned cloudflared, keep it running, and publish
// a listener through a quick tunnel or a managed one. Node only. Both routes need the envelope:
// Cloudflare terminates TLS, so only sealed frames may cross it.
import type { Clock } from "../shared/clock.ts";
import type { LoopbackOrigin, Route } from "../shared/route.ts";
import type { SpanRecorder } from "../shared/trace.ts";
import type { BackoffOptions } from "../client/index.ts";

/** The cloudflared release this library pins, with a SHA-256 per platform. */
export const CLOUDFLARED_VERSION = "2026.5.2";

export interface CloudflaredAsset {
  readonly url: string;
  /** Lowercase hex SHA-256 of the download. */
  readonly sha256: string;
  /** `tgz` on macOS, a bare binary elsewhere. */
  readonly archive: "tgz" | "binary";
}

/** The pinned asset for a platform and architecture, or null when cloudflared ships none. */
export function cloudflaredAsset(platform: string, arch: string): CloudflaredAsset | null {
  throw new Error("fleetlink: not implemented");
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
  readonly fetch?: typeof fetch;
  readonly signal?: AbortSignal;
}

export interface CloudflaredBinary {
  readonly path: string;
  readonly version: string;
  readonly source: "override" | "path" | "managed";
}

/**
 * Finds or installs cloudflared: the override, then `PATH`, then a managed copy in `dir`, downloaded
 * and checked against the pinned SHA-256 (`cloudflared_checksum_mismatch`) before it is made
 * executable. Rejects with `cloudflared_unsupported_platform` or `cloudflared_download_failed`.
 */
export function ensureCloudflared(options: EnsureCloudflaredOptions): Promise<CloudflaredBinary> {
  throw new Error("fleetlink: not implemented");
}

/** How cloudflared's output lines read: T3 Code's classification. */
export function classifyCloudflaredLine(line: string): "connected" | "warning" | "debug" {
  throw new Error("fleetlink: not implemented");
}

export type TunnelMode =
  /** `cloudflared tunnel --url http://<origin>`: a random `*.trycloudflare.com` name, no account. */
  | { readonly kind: "quick"; readonly origin: LoopbackOrigin }
  /** `cloudflared tunnel run --token <token>`: a named tunnel the allocator configured. */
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
  readonly onState?: (state: TunnelState) => void;
  /** Each output line, for the host's logs. The library logs nothing itself. */
  readonly onLine?: (line: string) => void;
  readonly clock?: Clock;
  readonly trace?: SpanRecorder;
}

export interface TunnelSupervisor {
  readonly state: TunnelState;
  /** The public `https://` URL once known. */
  readonly url: string | null;
  /** Resolves with the public URL once cloudflared reports a connection; rejects with `tunnel_exited` on `failed`. */
  ready(options?: { readonly signal?: AbortSignal }): Promise<string>;
  onState(listener: (state: TunnelState) => void): () => void;
  /** Stops cloudflared and restarts no more. */
  stop(): Promise<void>;
}

/** Runs cloudflared as a child process and restarts it with backoff when it exits. */
export function superviseTunnel(options: SuperviseTunnelOptions): TunnelSupervisor {
  throw new Error("fleetlink: not implemented");
}

export interface QuickTunnelRouteOptions {
  /** A binary path, or a function that resolves one (e.g. `ensureCloudflared`). */
  readonly cloudflared: string | (() => Promise<string>);
  readonly backoff?: BackoffOptions;
  readonly onLine?: (line: string) => void;
}

/** Id `quick-tunnel`, envelope required. `publish` supervises a quick tunnel to the origin. */
export function quickTunnelRoute(options: QuickTunnelRouteOptions): Route {
  throw new Error("fleetlink: not implemented");
}

export interface ManagedTunnelRouteOptions {
  readonly cloudflared: string | (() => Promise<string>);
  /** From `TunnelAllocator.provision`. */
  readonly hostname: string;
  readonly connectorToken: string;
  readonly backoff?: BackoffOptions;
  readonly onLine?: (line: string) => void;
}

/**
 * Id `managed-tunnel`, envelope required. `publish` runs the named tunnel; the allocator already
 * pointed its ingress at the origin, so `publish` checks the origin matches.
 */
export function managedTunnelRoute(options: ManagedTunnelRouteOptions): Route {
  throw new Error("fleetlink: not implemented");
}

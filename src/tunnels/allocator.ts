// The server side of managed tunnels: give each machine a named Cloudflare tunnel and a hostname
// under a base domain, through Cloudflare's REST API (`fetch`, no SDK). T3 Code's five calls:
// create tunnel, put its configuration, create the CNAME, get the connector token, delete.
import type { Clock } from "../shared/clock.ts";
import type { LoopbackOrigin } from "../shared/route.ts";
import type { TunnelKey, TunnelStore } from "../shared/stores.ts";
import type { SpanRecorder } from "../shared/trace.ts";

export interface CloudflareConfig {
  readonly accountId: string;
  readonly zoneId: string;
  /** Needs Cloudflare Tunnel edit and DNS edit on the zone. */
  readonly apiToken: string;
  /** Default `https://api.cloudflare.com/client/v4`; tests point it at a fake. */
  readonly baseUrl?: string;
}

export interface TunnelAllocatorOptions {
  readonly cloudflare: CloudflareConfig;
  /** Hostnames are `<random>.<baseDomain>`, a zone of `cloudflare.zoneId`. */
  readonly baseDomain: string;
  /** Default `memoryTunnelStore()`. */
  readonly store?: TunnelStore;
  /** Default 3, T3 Code's limit. */
  readonly maxPerOwner?: number;
  readonly fetch?: typeof fetch;
  readonly clock?: Clock;
  readonly trace?: SpanRecorder;
}

export interface ProvisionInput extends TunnelKey {
  /** Must be loopback (`origin_not_loopback`): the tunnel's ingress points here on the machine. */
  readonly origin: LoopbackOrigin;
}

export interface ProvisionedTunnel {
  readonly hostname: string;
  readonly httpUrl: string;
  readonly wsUrl: string;
  readonly tunnelId: string;
  readonly tunnelName: string;
  /** For `managedTunnelRoute` on the machine. A secret: send it only to that machine. */
  readonly connectorToken: string;
}

export interface TunnelAllocator {
  /**
   * Idempotent per key: reuses the allocation's hostname and finishes whatever step a previous call
   * stopped at. Rejects with `tunnel_limit_exceeded`, `origin_not_loopback`,
   * `tunnel_provision_failed` or `cloudflare_api_error`.
   */
  provision(input: ProvisionInput): Promise<ProvisionedTunnel>;
  /** Deletes the tunnel, keeps the hostname for the next provision. False when there was none or a provision raced it. */
  release(input: TunnelKey): Promise<boolean>;
  /** Deletes the tunnel and DNS record and forgets the allocation. False when a provision raced it. */
  deprovision(input: TunnelKey): Promise<boolean>;
}

export function createTunnelAllocator(options: TunnelAllocatorOptions): TunnelAllocator {
  throw new Error("fleetlink: not implemented");
}

/** A `TunnelStore` in a `Map`. Lost on restart, which orphans tunnels: use it in tests. */
export function memoryTunnelStore(options?: { readonly clock?: Clock }): TunnelStore {
  throw new Error("fleetlink: not implemented");
}

import { ROUTE_IDS, type Route, type RouteEndpoint } from "../shared/route.ts";
import { PATHS } from "../shared/wire.ts";
import { probeEndpoint } from "./probe.ts";

/** The ids of the two Cloudflare tunnel routes. */
export type TunnelRouteId = typeof ROUTE_IDS.quickTunnel | typeof ROUTE_IDS.managedTunnel;

/** The endpoint a tunnel route publishes for its public `https://` URL. Always sealed. */
export function tunnelEndpoint(route: string, httpsUrl: string): RouteEndpoint {
  const host = new URL(httpsUrl).host;
  return { route, httpUrl: httpsUrl, wsUrl: `wss://${host}${PATHS.socket}`, needsEnvelope: true };
}

/**
 * Device side of a Cloudflare tunnel: probes the endpoints `quickTunnelRoute` or
 * `managedTunnelRoute` publish, and needs the envelope. It cannot publish; the machine-side routes
 * live in `fleetlink/tunnels`, which is Node only.
 */
export function tunnelRoute(id: TunnelRouteId): Route {
  return { id, needsEnvelope: true, probe: probeEndpoint };
}

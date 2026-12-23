// fleetlink/routes: the route contract, the loopback and Tailscale routes, the device side of the
// tunnel routes, and route choice on the device. Publishing a tunnel lives in fleetlink/tunnels.
export {
  isLoopbackHost,
  type LoopbackOrigin,
  type ProbeOptions,
  type ProbeResult,
  type PublishableRoute,
  type PublishedRoute,
  type PublishOptions,
  type Route,
  type RouteEndpoint,
  ROUTE_IDS,
} from "../shared/route.ts";
export { loopbackRoute, type LoopbackRouteOptions } from "./loopback.ts";
export { networkPermission, type NetworkPermission } from "./permission.ts";
export { probeEndpoint } from "./probe.ts";
export { resolveRoute, type ResolvedRoute, type ResolveRouteOptions } from "./resolve.ts";
export { tailscaleRoute, type TailscaleRouteOptions } from "./tailscale.ts";
export { tunnelEndpoint, tunnelRoute, type TunnelRouteId } from "./tunnel.ts";

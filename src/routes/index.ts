// fleetlink/routes: the route contract, the loopback and Tailscale routes, and route choice on the
// device. Tunnel routes live in fleetlink/tunnels.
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
export { loopbackRoute, type LoopbackRouteOptions } from "./loopback.ts";
export { resolveRoute, type ResolvedRoute, type ResolveRouteOptions } from "./resolve.ts";
export { tailscaleRoute, type TailscaleRouteOptions } from "./tailscale.ts";

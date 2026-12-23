import { FleetlinkError } from "../shared/errors.ts";
import {
  isLoopbackHost,
  ROUTE_IDS,
  type LoopbackOrigin,
  type PublishableRoute,
} from "../shared/route.ts";
import { PATHS } from "../shared/wire.ts";
import { loopbackUrlHost, probeEndpoint } from "./probe.ts";

export interface LoopbackRouteOptions {
  /** Host the published endpoint names. Default the origin's host. */
  readonly host?: string;
}

/** Throws `origin_not_loopback` unless the origin is a loopback address. */
export function assertLoopbackOrigin(origin: LoopbackOrigin): void {
  if (!isLoopbackHost(origin.host)) {
    throw new FleetlinkError("origin_not_loopback", "a route publishes only loopback listeners");
  }
}

/**
 * Id `loopback`, no envelope. `publish` returns `http://<host>:<port>` and `ws://…/fleetlink/ws`
 * for the origin itself; `probe` reads the descriptor.
 */
export function loopbackRoute(options: LoopbackRouteOptions = {}): PublishableRoute {
  return {
    id: ROUTE_IDS.loopback,
    needsEnvelope: false,
    async publish(origin) {
      assertLoopbackOrigin(origin);
      const authority = `${loopbackUrlHost(options.host ?? origin.host)}:${origin.port}`;
      return {
        endpoint: {
          route: ROUTE_IDS.loopback,
          httpUrl: `http://${authority}`,
          wsUrl: `ws://${authority}${PATHS.socket}`,
          needsEnvelope: false,
        },
        close: () => Promise.resolve(),
      };
    },
    probe: probeEndpoint,
  };
}

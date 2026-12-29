import { FleetlinkError } from "../shared/errors.ts";
import type { ProbeResult, Route, RouteEndpoint } from "../shared/route.ts";
import type { SpanRecorder, TraceContext } from "../shared/trace.ts";
import { newTrace, startSpan } from "../trace/index.ts";

const PREFERENCE_GRACE_MS = 150;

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
 * Probes all endpoints at once. Once a probe matches the expected machine, a more preferred
 * endpoint has another 150 ms to answer. Without an expected thumbprint, wait in order.
 * Rejects with `no_route`, carrying each probe's code in its message, when none did.
 */
export async function resolveRoute(
  endpoints: readonly RouteEndpoint[],
  options: ResolveRouteOptions,
): Promise<ResolvedRoute> {
  const preference = options.preference ?? [];
  const rank = (endpoint: RouteEndpoint) => {
    const index = preference.indexOf(endpoint.route);
    return index === -1 ? preference.length : index;
  };
  const ordered = endpoints
    .map((endpoint, position) => ({ endpoint, position }))
    .toSorted((a, b) => rank(a.endpoint) - rank(b.endpoint) || a.position - b.position)
    .map(({ endpoint }) => endpoint);
  const parent = options.parentTrace ?? newTrace();
  const pending = new Set<AbortController>();

  let best = ordered.length;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const probes = ordered.map(async (endpoint, index) => {
    const route = options.routes.find((candidate) => candidate.id === endpoint.route);
    if (!route) {
      return {
        route,
        endpoint,
        result: {
          ok: false,
          code: "probe_failed",
          message: `no route "${endpoint.route}" is available`,
        } satisfies ProbeResult,
      };
    }
    const span = startSpan(options.trace, {
      parent,
      hop: "route",
      name: "route.probe",
      attributes: { route: endpoint.route, url: endpoint.httpUrl },
    });
    const controller = new AbortController();
    pending.add(controller);
    const { signal } = controller;
    const result = await route.probe(endpoint, {
      signal: options.signal ? AbortSignal.any([options.signal, signal]) : signal,
      machineThumbprint: options.machineThumbprint,
      timeoutMs: options.timeoutMs,
      fetch: options.fetch,
      trace: span.context,
    });
    pending.delete(controller);
    span.end(result.ok ? "ok" : result.code);
    if (result.ok && options.machineThumbprint && index < best) {
      best = index;
      // A better answer during the grace period wins without restarting the wait.
      if (index > 0)
        timer ??= setTimeout(() => fallback.resolve(probes[best]!), PREFERENCE_GRACE_MS);
    }
    return { route, endpoint, result };
  });

  const fallback = Promise.withResolvers<Awaited<(typeof probes)[number]>>();
  const failures: string[] = [];
  for (const probe of probes) {
    const { route, endpoint, result } = await Promise.race([probe, fallback.promise]);
    if (route && result.ok) {
      clearTimeout(timer);
      // A slower route can still be waiting for a network prompt or its timeout.
      for (const controller of pending) controller.abort();
      return { route, endpoint, latencyMs: result.latencyMs };
    }
    if (!result.ok) failures.push(`${endpoint.route}: ${result.code}`);
  }
  throw new FleetlinkError(
    "no_route",
    failures.length > 0
      ? `no route reached the machine (${failures.join(", ")})`
      : "no route reached the machine (no endpoints)",
  );
}

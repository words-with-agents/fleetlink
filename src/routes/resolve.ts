import { FleetlinkError } from "../shared/errors.ts";
import type { ProbeResult, Route, RouteEndpoint } from "../shared/route.ts";
import { randomHex } from "../shared/hex.ts";
import type { Span, SpanRecorder, TraceContext } from "../shared/trace.ts";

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

function record(
  recorder: SpanRecorder | undefined,
  parent: TraceContext | undefined,
  traceId: string,
  endpoint: RouteEndpoint,
  startMs: number,
  result: ProbeResult,
): void {
  if (!recorder) return;
  const span: Span = {
    traceId,
    spanId: randomHex(8),
    parentId: parent?.spanId ?? null,
    hop: "route",
    name: "route.probe",
    startMs,
    endMs: Date.now(),
    code: result.ok ? "ok" : result.code,
    attributes: { route: endpoint.route, url: endpoint.httpUrl },
  };
  try {
    recorder.record(span);
  } catch {
    // A recorder that throws must not change which route wins.
  }
}

/**
 * Probes endpoints in preference order, all at once, and returns the most preferred one that
 * answered. Rejects with `no_route`, carrying each probe's code in its message, when none did.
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
  const traceId = options.parentTrace?.traceId ?? randomHex(16);

  const probes = ordered.map(async (endpoint) => {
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
    const startMs = Date.now();
    const result = await route.probe(endpoint, {
      signal: options.signal,
      machineThumbprint: options.machineThumbprint,
      timeoutMs: options.timeoutMs,
      fetch: options.fetch,
    });
    record(options.trace, options.parentTrace, traceId, endpoint, startMs, result);
    return { route, endpoint, result };
  });

  const failures: string[] = [];
  for (const probe of probes) {
    const { route, endpoint, result } = await probe;
    if (route && result.ok) {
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

// Portions derived from T3 Code (https://github.com/pingdotgg/t3code).
// Copyright (c) 2026 T3 Tools Inc. MIT License; see NOTICE.
import type { ErrorCode } from "../shared/errors.ts";
import type { ProbeOptions, ProbeResult, RouteEndpoint } from "../shared/route.ts";
import { HEADERS, PATHS, PROTOCOL_VERSION, type MachineDescriptor } from "../shared/wire.ts";
import { formatTraceparent } from "../trace/index.ts";

const DEFAULT_PROBE_TIMEOUT_MS = 2500;

function fail(code: ErrorCode, message: string): ProbeResult {
  return { ok: false, code, message };
}

function isDescriptor(value: unknown): value is MachineDescriptor {
  if (typeof value !== "object" || value === null) return false;
  const d = value as Record<string, unknown>;
  return (
    d.v === PROTOCOL_VERSION &&
    typeof d.machineThumbprint === "string" &&
    typeof d.machineJwk === "object" &&
    d.machineJwk !== null &&
    (d.exposure === "private" || d.exposure === "public")
  );
}

/**
 * Reads the descriptor at `<httpUrl>/.well-known/fleetlink`. Never rejects. Shared by every route
 * so a probe means the same thing on loopback, a tailnet and a tunnel.
 */
export async function probeEndpoint(
  endpoint: RouteEndpoint,
  options: ProbeOptions = {},
): Promise<ProbeResult> {
  const timeoutMs = options.timeoutMs ?? DEFAULT_PROBE_TIMEOUT_MS;
  const timeout = AbortSignal.timeout(timeoutMs);
  const signal = options.signal ? AbortSignal.any([options.signal, timeout]) : timeout;
  const doFetch = options.fetch ?? fetch;
  const started = performance.now();
  try {
    const response = await doFetch(new URL(PATHS.descriptor, endpoint.httpUrl), {
      headers: {
        accept: "application/json",
        ...(options.trace ? { [HEADERS.traceparent]: formatTraceparent(options.trace) } : {}),
      },
      signal,
    });
    if (!response.ok) return fail("probe_failed", `descriptor answered ${response.status}`);
    const body: unknown = await response.json();
    if (!isDescriptor(body)) return fail("probe_failed", "descriptor has an unexpected shape");
    if (options.machineThumbprint && body.machineThumbprint !== options.machineThumbprint) {
      return fail("machine_mismatch", "the machine's thumbprint is not the one expected");
    }
    // A public listener seals every frame, a private one does not; a mismatch would send the access
    // token across a tunnel or stall the handshake.
    if (endpoint.needsEnvelope && body.exposure !== "public") {
      return fail("envelope_required", "the route needs the envelope but the listener is private");
    }
    if (!endpoint.needsEnvelope && body.exposure !== "private") {
      return fail("envelope_required", "the listener is public but the route is not sealed");
    }
    return { ok: true, latencyMs: performance.now() - started, descriptor: body };
  } catch (error) {
    if (timeout.aborted) return fail("timeout", `no answer within ${timeoutMs} ms`);
    if (options.signal?.aborted) return fail("probe_failed", "probe aborted");
    const reason = error instanceof Error ? error.message : "request failed";
    return fail("probe_failed", reason);
  }
}

export function loopbackUrlHost(host: string): string {
  return host.includes(":") && !host.startsWith("[") ? `[${host}]` : host;
}

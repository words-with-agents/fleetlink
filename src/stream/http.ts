// Portions derived from T3 Code (https://github.com/pingdotgg/t3code).
// Copyright (c) 2026 T3 Tools Inc. MIT License; see NOTICE.
//
// The HTTP half of the machine endpoint as a `fetch` handler: descriptor, redeem, ticket, CORS and
// private network access. Every answer names its trace in `x-fleetlink-trace-id`.
import type { Clock } from "../shared/clock.ts";
import { fromUtf8, utf8 } from "../shared/encoding.ts";
import { errorStatus, FleetlinkError, isFleetlinkError, type ErrorCode } from "../shared/errors.ts";
import { isPublicJwk } from "../shared/frames.ts";
import { isLoopbackHost } from "../shared/route.ts";
import type { SpanRecorder } from "../shared/trace.ts";
import {
  CORS_ALLOWED_HEADERS,
  CORS_ALLOWED_METHODS,
  CORS_EXPOSED_HEADERS,
  CORS_MAX_AGE_SECONDS,
  HEADERS,
  PATHS,
  PROTOCOL_VERSION,
  type ErrorBody,
  type Exposure,
  type MachineDescriptor,
  type RedeemResponse,
  type SealedBody,
  type TicketResponse,
} from "../shared/wire.ts";
import { openSealed } from "../envelope/index.ts";
import type { PairingAuthority, RedeemResult } from "../pairing/index.ts";
import { parseTraceparent, startSpan } from "../trace/index.ts";

export interface HttpDeps {
  readonly pairing: PairingAuthority;
  readonly recorder: SpanRecorder | undefined;
  readonly clock: Clock;
  readonly allowedOrigins: ReadonlySet<string>;
  /** The listeners' own origins and the published endpoints' `httpUrl`s: what a DPoP `htu` may name. */
  readonly knownOrigins: () => readonly string[];
  readonly redeemLimit: { readonly max: number; readonly windowMs: number };
}

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);

/** CORS headers for an allowed `Origin`, none for any other. */
export function corsHeaders(
  request: Request,
  allowedOrigins: ReadonlySet<string>,
): Record<string, string> {
  const origin = request.headers.get("origin");
  if (!origin || !allowedOrigins.has(origin)) return {};
  const headers: Record<string, string> = {
    "access-control-allow-origin": origin,
    vary: "Origin",
    "access-control-expose-headers": CORS_EXPOSED_HEADERS.join(", "),
  };
  if (request.method !== "OPTIONS") return headers;
  headers["access-control-allow-methods"] = CORS_ALLOWED_METHODS.join(", ");
  headers["access-control-allow-headers"] = CORS_ALLOWED_HEADERS.join(", ");
  headers["access-control-max-age"] = String(CORS_MAX_AGE_SECONDS);
  // Chrome asks before a public page reaches a loopback or private address.
  if (request.headers.get("access-control-request-private-network") === "true")
    headers["access-control-allow-private-network"] = "true";
  return headers;
}

// Distinct clients the redeem limiter tracks per window. Past it, new clients wait for the window,
// so a flood of addresses cannot grow the map.
const MAX_TRACKED_CLIENTS = 1024;

/** Fixed-window counter per client address, over at most `MAX_TRACKED_CLIENTS` addresses. */
function createRateLimiter(clock: Clock, limit: { max: number; windowMs: number }) {
  const windows = new Map<string, { start: number; count: number }>();
  return (key: string): boolean => {
    const now = clock.now();
    for (const [address, window] of windows)
      if (now - window.start >= limit.windowMs) windows.delete(address);
    if (!windows.has(key) && windows.size >= MAX_TRACKED_CLIENTS) return false;
    const window = windows.get(key) ?? { start: now, count: 0 };
    windows.set(key, window);
    window.count += 1;
    return window.count <= limit.max;
  };
}

/**
 * The client a per-client limit counts against. On a public listener a loopback peer is cloudflared,
 * so the client is the one Cloudflare names in `CF-Connecting-IP`; elsewhere that header is ignored.
 */
export function clientKey(
  cfConnectingIp: string | null | undefined,
  exposure: Exposure,
  address = "unknown",
): string {
  if (exposure !== "public" || !isLoopbackHost(address.replace(/^::ffff:/iu, ""))) return address;
  return cfConnectingIp?.trim() || "unknown";
}

async function readJson(request: Request): Promise<unknown> {
  try {
    return await request.json();
  } catch {
    // Any unreadable body is the same client mistake.
    throw new FleetlinkError("invalid_request", "The body must be JSON.");
  }
}

const redeemResponse = ({ session, accessToken }: RedeemResult): RedeemResponse => ({
  sessionId: session.sessionId,
  accessToken,
  tokenType: "DPoP",
  scopes: session.scopes,
  expiresAt: session.expiresAt,
});

const isSealedBody = (value: unknown): value is SealedBody =>
  isRecord(value) &&
  isRecord(value.sealed) &&
  value.sealed.v === PROTOCOL_VERSION &&
  isPublicJwk(value.sealed.epk) &&
  typeof value.sealed.iv === "string" &&
  typeof value.sealed.ct === "string";

export function createHttpHandler(deps: HttpDeps) {
  const { pairing } = deps;
  const allowRedeem = createRateLimiter(deps.clock, deps.redeemLimit);
  // `htu` is checked against the machine's own origins, never against `Host` or a sealed body's
  // claim, so a proof made for another server cannot be replayed here.
  const bound = (path: string) => {
    const acceptedOrigins = deps.knownOrigins();
    const [first] = acceptedOrigins;
    if (first === undefined)
      throw new FleetlinkError(
        "url_mismatch",
        "The machine knows no origin to check the proof for.",
      );
    return { url: new URL(path, first).toString(), acceptedOrigins };
  };

  const redeem = async (
    request: Request,
    exposure: Exposure,
    trace: ReturnType<typeof startSpan>["context"],
  ): Promise<unknown> => {
    const body = await readJson(request);
    if (exposure === "public") {
      if (!isSealedBody(body))
        throw new FleetlinkError("envelope_required", "A public listener takes a sealed redeem.");
      const opened = await openSealed(pairing.machineKey, body.sealed);
      let plain: unknown;
      try {
        plain = JSON.parse(fromUtf8(opened.bytes));
      } catch {
        // A box that opens to something other than JSON is a malformed request.
        throw new FleetlinkError("invalid_request", "The sealed body must hold JSON.");
      }
      if (
        !isRecord(plain) ||
        typeof plain.secret !== "string" ||
        typeof plain.proof !== "string" ||
        typeof plain.htu !== "string" ||
        (plain.label !== undefined && typeof plain.label !== "string") ||
        !URL.canParse(plain.htu) ||
        new URL(plain.htu).pathname !== PATHS.redeem
      )
        throw new FleetlinkError(
          "invalid_request",
          "The sealed body needs { secret, proof, htu }.",
        );
      const result = await pairing.redeem({
        secret: plain.secret,
        proof: plain.proof,
        method: "POST",
        ...bound(PATHS.redeem),
        ...(plain.label === undefined ? {} : { label: plain.label }),
        trace,
      });
      return {
        sealed: await opened.sealReply(utf8(JSON.stringify(redeemResponse(result)))),
      } satisfies SealedBody;
    }
    if (
      !isRecord(body) ||
      typeof body.secret !== "string" ||
      (body.label !== undefined && typeof body.label !== "string")
    )
      throw new FleetlinkError("invalid_request", "The body needs { secret, label? }.");
    const result = await pairing.redeem({
      secret: body.secret,
      proof: request.headers.get(HEADERS.dpop) ?? "",
      method: request.method,
      ...bound(new URL(request.url).pathname),
      ...(body.label === undefined ? {} : { label: body.label }),
      trace,
    });
    return redeemResponse(result);
  };

  return async (
    request: Request,
    options: { exposure?: Exposure; clientAddress?: string; failure?: FleetlinkError } = {},
  ): Promise<Response> => {
    const exposure = options.exposure ?? "private";
    const path = new URL(request.url).pathname;
    const route =
      request.method === "OPTIONS"
        ? "preflight"
        : request.method === "GET" && path === PATHS.descriptor
          ? "descriptor"
          : request.method === "POST" && path === PATHS.redeem
            ? "redeem"
            : request.method === "POST" && path === PATHS.ticket && exposure === "private"
              ? "ticket"
              : "not_found";
    const span = startSpan(deps.recorder, {
      clock: deps.clock,
      parent: parseTraceparent(request.headers.get(HEADERS.traceparent)),
      hop: "machine",
      name: `machine.${route}`,
      attributes: { method: request.method, path, exposure },
    });
    const headers: Record<string, string> = {
      ...corsHeaders(request, deps.allowedOrigins),
      [HEADERS.traceId]: span.context.traceId,
      "cache-control": "no-store",
    };
    const json = (status: number, body: unknown) => {
      span.annotate({ status });
      return new Response(JSON.stringify(body), {
        status,
        headers: { ...headers, "content-type": "application/json" },
      });
    };

    try {
      if (options.failure) throw options.failure;
      let body: unknown;
      switch (route) {
        case "preflight":
          span.end("ok");
          return new Response(null, { status: 204, headers });
        case "descriptor":
          body = {
            v: PROTOCOL_VERSION,
            machineJwk: pairing.machineKey.publicJwk,
            machineThumbprint: pairing.machineThumbprint,
            exposure,
          } satisfies MachineDescriptor;
          break;
        case "redeem":
          if (
            !allowRedeem(
              clientKey(request.headers.get("cf-connecting-ip"), exposure, options.clientAddress),
            )
          )
            throw new FleetlinkError("rate_limited", "Too many redeem calls; wait a minute.");
          body = await redeem(request, exposure, span.context);
          break;
        case "ticket": {
          const { url, acceptedOrigins } = bound(path);
          const session = await pairing.authenticate(
            new Request(url, { method: request.method, headers: request.headers }),
            { acceptedOrigins, trace: span.context },
          );
          body = (await pairing.issueTicket(session)) satisfies TicketResponse;
          break;
        }
        case "not_found":
          throw new FleetlinkError("not_found", "No such path.");
      }
      const response = json(200, body);
      span.end("ok");
      return response;
    } catch (error) {
      const failure = isFleetlinkError(error)
        ? error
        : new FleetlinkError("internal_error", "The machine failed to answer.", { cause: error });
      const code: ErrorCode = failure.code;
      const status = errorStatus(code);
      if (status === 401) headers[HEADERS.wwwAuthenticate] = `DPoP error="${code}"`;
      const response = json(status, {
        error: failure.toWire(span.context.traceId),
      } satisfies ErrorBody);
      span.end(code);
      return response;
    }
  };
}

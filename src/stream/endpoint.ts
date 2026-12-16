// Portions derived from T3 Code (https://github.com/pingdotgg/t3code).
// Copyright (c) 2026 T3 Tools Inc. MIT License; see NOTICE.
import type { IncomingMessage } from "node:http";
import type { Duplex } from "node:stream";
import { systemClock } from "../shared/clock.ts";
import { FleetlinkError } from "../shared/errors.ts";
import { BUILT_IN_METHODS, CLOSE_CODES } from "../shared/frames.ts";
import { isLoopbackHost, type RouteEndpoint } from "../shared/route.ts";
import type { WebSocketLike } from "../shared/socket.ts";
import {
  DEFAULTS,
  HEADERS,
  PATHS,
  TICKET_QUERY_PARAM,
  TRACEPARENT_QUERY_PARAM,
  type Exposure,
} from "../shared/wire.ts";
import {
  createTraceOwners,
  openConnection,
  type Connection,
  type ConnectionDeps,
} from "./connection.ts";
import { createHttpHandler } from "./http.ts";
import { parseTraceparent, startSpan } from "../trace/index.ts";
import type {
  ListenOptions,
  MachineEndpoint,
  MachineEndpointOptions,
  MachineListener,
  ServeOptions,
} from "./types.ts";
import { acceptWebSocket, checkHandshake, refuseUpgrade } from "./websocket.ts";

const DEFAULT_MAX_PENDING_PUBLIC = 32;
const REFUSALS = {
  invalid_request: "Not a WebSocket upgrade.",
  origin_not_allowed: "This origin may not connect.",
  rate_limited: "Too many sockets are waiting for the handshake.",
} as const;

export function createMachineEndpoint(options: MachineEndpointOptions): MachineEndpoint {
  const reserved = Object.values(BUILT_IN_METHODS).filter((name) =>
    Object.hasOwn(options.handlers, name),
  );
  if (reserved.length > 0)
    throw new FleetlinkError("invalid_request", `Reserved method names: ${reserved.join(", ")}.`);

  const clock = options.clock ?? systemClock;
  const recorder = options.trace;
  const allowedOrigins: ReadonlySet<string> = new Set(options.allowedOrigins ?? []);
  const connections = new Set<Connection>();
  const listeners = new Set<MachineListener>();
  const nonces = new Map<string, number>();
  let endpoints: readonly RouteEndpoint[] = [...(options.endpoints ?? [])];
  const nonceWindowMs = (DEFAULTS.proofMaxAgeSeconds + DEFAULTS.proofClockSkewSeconds) * 1000;
  // Public sockets between the upgrade and admission: anyone on the internet can open one, so their
  // number is bounded, and `handshakeTimeoutMs` bounds how long each may wait.
  const maxPendingPublic = options.maxPendingPublic ?? DEFAULT_MAX_PENDING_PUBLIC;
  const pendingPublic = new Set<Connection>();
  let upgradingPublic = 0;
  const publicBacklogFull = () => {
    for (const connection of pendingPublic)
      if (connection.sessionId !== null) pendingPublic.delete(connection);
    return upgradingPublic + pendingPublic.size >= maxPendingPublic;
  };

  const deps: ConnectionDeps = {
    pairing: options.pairing,
    log: options.log,
    snapshot: options.snapshot,
    handlers: options.handlers,
    scopesFor: options.scopesFor,
    recorder,
    clock,
    heartbeatMs: options.heartbeatMs ?? DEFAULTS.heartbeatMs,
    endpoints: () => endpoints,
    traces: createTraceOwners(recorder),
    handshakeTimeoutMs: options.handshakeTimeoutMs ?? DEFAULTS.handshakeTimeoutMs,
    freshNonce({ thumbprint, nonce }) {
      const now = clock.now();
      for (const [key, expiresAt] of nonces) if (expiresAt <= now) nonces.delete(key);
      const key = `${thumbprint}.${nonce}`;
      if (nonces.has(key)) return false;
      nonces.set(key, now + nonceWindowMs);
      return true;
    },
  };

  const http = createHttpHandler({
    pairing: options.pairing,
    recorder,
    clock,
    allowedOrigins,
    knownOrigins: () => [
      ...[...listeners].map((listener) => listener.url),
      ...endpoints.map((endpoint) => endpoint.httpUrl),
    ],
    redeemLimit: options.redeemLimit ?? DEFAULTS.redeemLimit,
  });

  const stopRevocations = options.pairing.onRevoke((event) => {
    if (event.kind !== "session") return;
    for (const connection of connections)
      if (connection.sessionId === event.id)
        connection.close(CLOSE_CODES.revoked, "session_revoked");
  });

  const originAllowed = (origin: string | null | undefined) =>
    !origin || allowedOrigins.has(origin);

  const serve = (
    socket: WebSocketLike,
    url: URL,
    exposure: Exposure,
    connectSpan: ReturnType<typeof startSpan>,
    owned?: Set<Connection>,
  ) => {
    const connection = openConnection(
      deps,
      socket,
      exposure === "public"
        ? { kind: "envelope" }
        : { kind: "ticket", ticket: url.searchParams.get(TICKET_QUERY_PARAM) },
      connectSpan,
      (closed) => {
        pendingPublic.delete(closed);
        connections.delete(closed);
        owned?.delete(closed);
      },
    );
    connections.add(connection);
    owned?.add(connection);
    if (exposure === "public") pendingPublic.add(connection);
  };

  const connectSpanFor = (header: string | null | undefined, url: URL, exposure: Exposure) =>
    startSpan(recorder, {
      clock,
      parent: parseTraceparent(header ?? url.searchParams.get(TRACEPARENT_QUERY_PARAM)),
      hop: "machine",
      name: "machine.connect",
      attributes: { exposure },
    });

  const upgrade = (
    request: IncomingMessage,
    socket: Duplex,
    head: Buffer,
    exposure: Exposure,
    owned?: Set<Connection>,
  ) => {
    const url = new URL(request.url ?? "/", "http://localhost");
    if (url.pathname !== PATHS.socket) {
      socket.destroy();
      return;
    }
    const traceparent = request.headers[HEADERS.traceparent];
    const span = connectSpanFor(
      typeof traceparent === "string" ? traceparent : null,
      url,
      exposure,
    );
    const traceHeader = { [HEADERS.traceId]: span.context.traceId };
    const refuse = (
      status: number,
      code: "invalid_request" | "origin_not_allowed" | "rate_limited",
    ) => {
      span.end(code);
      const error = new FleetlinkError(code, REFUSALS[code]);
      refuseUpgrade(socket, status, { error: error.toWire(span.context.traceId) }, traceHeader);
    };
    const handshake = checkHandshake(request);
    if (!handshake.ok) return refuse(handshake.status, "invalid_request");
    if (!originAllowed(request.headers.origin)) return refuse(403, "origin_not_allowed");
    const counted = exposure === "public";
    if (counted && publicBacklogFull()) return refuse(429, "rate_limited");
    if (counted) upgradingPublic += 1;
    acceptWebSocket(socket, handshake.key, head, {
      maxPayload: DEFAULTS.maxFrameBytes,
      tooBig: { code: CLOSE_CODES.badFrame, reason: "bad_frame" },
      headers: traceHeader,
    }).then(
      (webSocket) => {
        if (counted) upgradingPublic -= 1;
        serve(webSocket, url, exposure, span, owned);
      },
      () => {
        if (counted) upgradingPublic -= 1;
        // WebCrypto refused SHA-1 or the socket broke mid-handshake: nothing to answer on.
        span.end("internal_error");
        socket.destroy();
      },
    );
  };

  const acceptSocket = (socket: WebSocketLike, request: Request, serveOptions?: ServeOptions) => {
    const exposure = serveOptions?.exposure ?? "private";
    const url = new URL(request.url);
    const span = connectSpanFor(request.headers.get(HEADERS.traceparent), url, exposure);
    if (!originAllowed(request.headers.get("origin"))) {
      span.end("origin_not_allowed");
      socket.close(CLOSE_CODES.unauthorized, "origin_not_allowed");
      return;
    }
    if (exposure === "public" && publicBacklogFull()) {
      span.end("rate_limited");
      socket.close(CLOSE_CODES.rateLimited, "rate_limited");
      return;
    }
    serve(socket, url, exposure, span);
  };

  const listen = async (listenOptions: ListenOptions = {}): Promise<MachineListener> => {
    const host = listenOptions.host ?? "127.0.0.1";
    if (!isLoopbackHost(host))
      throw new FleetlinkError("origin_not_loopback", "The endpoint listens on loopback only.");
    const exposure = listenOptions.exposure ?? "private";
    const { startNodeServer } = await import("./node.ts");
    const owned = new Set<Connection>();
    const server = await startNodeServer({
      host,
      port: listenOptions.port ?? 0,
      fetch: (request, clientAddress, failure) =>
        http(request, {
          exposure,
          ...(clientAddress ? { clientAddress } : {}),
          ...(failure ? { failure } : {}),
        }),
      upgrade: (request, socket, head) => upgrade(request, socket, head, exposure, owned),
    });
    const listener: MachineListener = {
      origin: { host, port: server.port },
      exposure,
      url: server.url,
      close: async () => {
        if (!listeners.delete(listener)) return;
        for (const connection of owned)
          connection.close(CLOSE_CODES.goingAway, "connection_closed");
        await server.close();
      },
    };
    listeners.add(listener);
    return listener;
  };

  return {
    fetch: (request, serveOptions) => http(request, serveOptions),
    handleUpgrade: (request, socket, head, serveOptions) =>
      upgrade(request, socket, head, serveOptions?.exposure ?? "private"),
    acceptSocket,
    listen,
    setEndpoints(list) {
      endpoints = [...list];
      for (const connection of connections) connection.announce(endpoints);
    },
    async close() {
      stopRevocations();
      for (const connection of connections)
        connection.close(CLOSE_CODES.goingAway, "connection_closed");
      await Promise.all([...listeners].map((listener) => listener.close()));
    },
  };
}

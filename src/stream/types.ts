import type { IncomingMessage } from "node:http";
import type { Duplex } from "node:stream";
import type { Clock } from "../shared/clock.ts";
import type { LoopbackOrigin, RouteEndpoint } from "../shared/route.ts";
import type { WebSocketLike } from "../shared/socket.ts";
import type { SpanRecorder, TraceContext } from "../shared/trace.ts";
import type { Exposure } from "../shared/wire.ts";
import type { AuthenticatedSession, PairingAuthority } from "../pairing/index.ts";
import type { EventLog } from "./log.ts";

/** What a handler or snapshot function learns about the request. */
export interface RequestContext {
  readonly session: AuthenticatedSession;
  /** The handler's span; pass it to `log.append` so events link back. */
  readonly trace: TraceContext;
  /** Aborts at the machine's deadline or when the socket closes. */
  readonly signal: AbortSignal;
  /** Epoch milliseconds. */
  readonly deadline: number;
}

/** A host request handler. Throw a `FleetlinkError`, with a `host:` code for a refusal of your own; anything else is `handler_error`. */
export type Handler = (params: unknown, context: RequestContext) => unknown;

/** Host methods by name. Built-in names are reserved. */
export type Handlers = Readonly<Record<string, Handler>>;

export interface Snapshot {
  readonly data: unknown;
  /** The seq `data` reflects. Default: the topic's head read just before the call. */
  readonly seq?: number;
}

/** A topic's current state, or undefined for a topic that does not exist (`not_found`). */
export type SnapshotSource = (
  topic: string,
  context: RequestContext,
) => Snapshot | undefined | Promise<Snapshot | undefined>;

/** Something a session asks to do, for `scopesFor`. */
export type Action =
  | { readonly kind: "subscribe"; readonly topic: string }
  | { readonly kind: "request"; readonly method: string; readonly params: unknown };

/**
 * The scopes an action needs; the session must hold all of them (`insufficient_scope`). An empty
 * list lets any session through. `trace.get` and `unsubscribe` skip it.
 */
export type ScopesFor = (action: Action) => readonly string[];

export interface MachineEndpointOptions {
  readonly pairing: PairingAuthority;
  readonly log: EventLog;
  readonly snapshot: SnapshotSource;
  readonly handlers: Handlers;
  readonly scopesFor: ScopesFor;
  /** Spans for this endpoint, and the source `trace.get` answers from. */
  readonly trace?: SpanRecorder;
  /**
   * Browser origins allowed to call it, e.g. a playground's. CORS and private-network preflights
   * are answered for these; a socket upgrade with another `Origin` gets 403. Requests without an
   * `Origin` (non-browser clients) are always allowed. Default none.
   */
  readonly allowedOrigins?: readonly string[];
  /**
   * The endpoints the machine is published at now; see `MachineEndpoint.setEndpoints`. Default none.
   * A DPoP `htu` must name a listener's own origin or one of these `httpUrl`s, whatever `Host` says.
   */
  readonly endpoints?: readonly RouteEndpoint[];
  /** Default `DEFAULTS.heartbeatMs`. */
  readonly heartbeatMs?: number;
  /** Redeem calls per client address per window. Default `DEFAULTS.redeemLimit`. */
  readonly redeemLimit?: { readonly max: number; readonly windowMs: number };
  /**
   * Public sockets that may wait for the envelope handshake at once. Past it, an upgrade gets 429.
   * Default 32.
   */
  readonly maxPendingPublic?: number;
  /**
   * Of those, how many one client may hold: the peer address, or `CF-Connecting-IP` when cloudflared
   * is the loopback peer of a public listener. Default `maxPendingPublic / 8`, at least 1.
   */
  readonly maxPendingPublicPerClient?: number;
  /** How long a public socket may wait for the envelope handshake. Default `DEFAULTS.handshakeTimeoutMs`. */
  readonly handshakeTimeoutMs?: number;
  readonly clock?: Clock;
}

export interface ServeOptions {
  /** Default `private`. Use `public` for a listener a tunnel publishes. */
  readonly exposure?: Exposure;
  /** The caller's address, the key the redeem rate limit counts by. `listen` passes the socket's. */
  readonly clientAddress?: string;
}

export interface ListenOptions {
  /** Default `private`. Use `public` for a listener a tunnel publishes. */
  readonly exposure?: Exposure;
  /** A loopback host. Default `127.0.0.1`; anything else rejects with `origin_not_loopback`. */
  readonly host?: string;
  /** Default 0, any free port. */
  readonly port?: number;
}

export interface MachineListener {
  readonly origin: LoopbackOrigin;
  readonly exposure: Exposure;
  /** `http://<host>:<port>`. */
  readonly url: string;
  close(): Promise<void>;
}

export interface MachineEndpoint {
  /** The HTTP API and CORS preflights, for any runtime with `Request` and `Response`. */
  fetch(request: Request, options?: ServeOptions): Promise<Response>;
  /** Node: hand a `node:http` server's `upgrade` event here. Destroys the socket for paths it does not own. */
  handleUpgrade(
    request: IncomingMessage,
    socket: Duplex,
    head: Buffer,
    options?: ServeOptions,
  ): void;
  /** Other runtimes: a server-side socket the host already accepted, and the upgrade request. */
  acceptSocket(socket: WebSocketLike, request: Request, options?: ServeOptions): void;
  /** Node: a `node:http` server on a loopback port serving `fetch` and `handleUpgrade`. */
  listen(options?: ListenOptions): Promise<MachineListener>;
  /**
   * The endpoints the machine is published at now, in order of preference. Paired devices learn them
   * in `hello` and, while connected, in an `endpoints` frame, so a route that gets a new name after
   * pairing still reaches them. Call it from each route's `onEndpoint` and after every `publish`.
   * A private listener answers only a `Host` that is a loopback name or one of these endpoints'
   * hosts, so call it before anything reaches the listener through a new endpoint, a probe included.
   */
  setEndpoints(endpoints: readonly RouteEndpoint[]): void;
  /** Closes listeners and sockets (`1001`) and stops heartbeats. */
  close(): Promise<void>;
}

// fleetlink/stream: the event log with replay, the machine endpoint (HTTP API, WebSocket, requests)
// and, from src/client/, the reconnecting device connection. Zero dependencies: on Node the
// endpoint speaks RFC 6455 over `node:http` upgrades itself; elsewhere the host hands it a socket.
import type { IncomingMessage } from "node:http";
import type { Duplex } from "node:stream";
import type { Clock } from "../shared/clock.ts";
import type { LoopbackOrigin } from "../shared/route.ts";
import type { WebSocketLike } from "../shared/socket.ts";
import type { SpanRecorder, TraceContext } from "../shared/trace.ts";
import type { Exposure } from "../shared/wire.ts";
import type { AuthenticatedSession, PairingAuthority } from "../pairing/index.ts";

export {
  connect,
  type BackoffOptions,
  type Connection,
  type ConnectionState,
  type ConnectionStatus,
  type ConnectOptions,
  type RequestOptions,
  type StreamMessage,
  type SubscribeOptions,
} from "../client/index.ts";
export {
  BUILT_IN_METHODS,
  CLOSE_CODES,
  encodeFrame,
  type EventFrame,
  type Frame,
  type GapFrame,
  type HelloFrame,
  isFrame,
  parseFrame,
  type PingFrame,
  type PongFrame,
  type RequestFrame,
  type ResponseFrame,
  type SnapshotFrame,
  type StreamFrame,
  type SubscribeParams,
  type SubscribeResult,
} from "../shared/frames.ts";
export type { WebSocketConstructor, WebSocketLike } from "../shared/socket.ts";
export type { Exposure } from "../shared/wire.ts";

/** An event as the log holds it. */
export interface LoggedEvent {
  readonly topic: string;
  /** From 1 per topic, never skipping. */
  readonly seq: number;
  readonly data: unknown;
  readonly at: number;
  /** `traceparent` of the span that appended it. */
  readonly trace: string | null;
}

export type ReadResult =
  | { readonly kind: "events"; readonly events: readonly LoggedEvent[] }
  /** `after` is older than the oldest event held, or ahead of the head (another epoch). */
  | { readonly kind: "gap"; readonly oldest: number; readonly head: number };

export interface EventLogOptions {
  /** Events kept per topic. Default `DEFAULTS.logCapacity` (1000). */
  readonly capacity?: number;
  readonly clock?: Clock;
}

/** In-memory, per-topic event log. Its `epoch` is random per instance, so a restart reads as a gap. */
export interface EventLog {
  readonly epoch: string;
  append(topic: string, data: unknown, options?: { readonly trace?: TraceContext }): LoggedEvent;
  /** Last seq appended to the topic; 0 when none. */
  head(topic: string): number;
  /** Oldest seq still held; `head + 1` when the topic holds none. */
  oldest(topic: string): number;
  /** Events with seq above `after`, oldest first, or a gap. */
  read(topic: string, after: number): ReadResult;
  /** Calls `listener` for each later append to the topic. */
  subscribe(topic: string, listener: (event: LoggedEvent) => void): () => void;
}

export function createEventLog(options?: EventLogOptions): EventLog {
  throw new Error("fleetlink: not implemented");
}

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

/** A host request handler. Throw a `FleetlinkError` for a coded failure; anything else is `handler_error`. */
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
   * Origins the machine is published at, for DPoP `htu` checks behind a proxy that rewrites `Host`
   * (`tailscale serve`). Pass the `httpUrl`s of the endpoints in your pairing links.
   */
  readonly publishedOrigins?: () => readonly string[];
  /** Default `DEFAULTS.heartbeatMs`. */
  readonly heartbeatMs?: number;
  /** Redeem calls per client address per window. Default `DEFAULTS.redeemLimit`. */
  readonly redeemLimit?: { readonly max: number; readonly windowMs: number };
  readonly clock?: Clock;
}

export interface ServeOptions {
  /** Default `private`. Use `public` for a listener a tunnel publishes. */
  readonly exposure?: Exposure;
}

export interface ListenOptions extends ServeOptions {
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
  /** Closes listeners and sockets (`1001`) and stops heartbeats. */
  close(): Promise<void>;
}

export function createMachineEndpoint(options: MachineEndpointOptions): MachineEndpoint {
  throw new Error("fleetlink: not implemented");
}

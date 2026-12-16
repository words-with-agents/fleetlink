// The public shape of the device's connection to a machine. Exported from fleetlink/stream.
import type { Clock } from "../shared/clock.ts";
import type { FleetlinkError } from "../shared/errors.ts";
import type { KeyPair } from "../shared/keys.ts";
import type { Route, RouteEndpoint } from "../shared/route.ts";
import type { WebSocketConstructor } from "../shared/socket.ts";
import type { SpanRecorder, TraceContext } from "../shared/trace.ts";
import type { Credential } from "../shared/wire.ts";

export interface BackoffOptions {
  /** Default 500. */
  readonly initialMs?: number;
  /** Default 30000. */
  readonly maxMs?: number;
  /** Default 2. */
  readonly factor?: number;
  /** Fraction of each delay randomized, 0 to 1. Default 0.2. */
  readonly jitter?: number;
}

export interface ConnectOptions {
  readonly credential: Credential;
  /** The key the credential is bound to. */
  readonly key: KeyPair;
  /** Default `credential.endpoints`. */
  readonly endpoints?: readonly RouteEndpoint[];
  readonly routes: readonly Route[];
  /** Route ids, most preferred first. */
  readonly preference?: readonly string[];
  readonly trace?: SpanRecorder;
  /** Default `DEFAULTS.requestTimeoutMs`. */
  readonly requestTimeoutMs?: number;
  readonly backoff?: BackoffOptions;
  readonly clock?: Clock;
  readonly fetch?: typeof fetch;
  /** Default the global `WebSocket`. */
  readonly WebSocket?: WebSocketConstructor;
  /** Signals that end a backoff at once or check an open socket. Default `browserWakeups`. */
  readonly wakeups?: WakeupSource;
  /** Jitter source, 0 to 1. Default `Math.random`. */
  readonly random?: () => number;
}

/**
 * Calls `wake` when the device may be reachable again (back online, tab visible again) and returns
 * the function that stops listening.
 */
export type WakeupSource = (wake: () => void) => () => void;

/**
 * `connecting`: choosing a route, fetching a ticket, opening, handshaking. `open`: hello received.
 * `backoff`: waiting to retry. `blocked`: the machine refused the credential (revoked, expired,
 * wrong machine); no retry until a new credential. `closed`: `close()` was called.
 */
export type ConnectionState = "connecting" | "open" | "backoff" | "blocked" | "closed";

export interface ConnectionStatus {
  readonly state: ConnectionState;
  /** The endpoint in use or last tried. */
  readonly route: RouteEndpoint | null;
  /** Failed attempts since the last `open`. */
  readonly attempt: number;
  /** When the next attempt starts, in `backoff`. */
  readonly retryAt: number | null;
  /** Why the last attempt failed, with its trace id. */
  readonly error: FleetlinkError | null;
}

/**
 * What a subscriber receives. After a reconnect the client resubscribes from the last seq it
 * delivered, so a subscriber sees no duplicate and no hole; when the machine cannot replay, it sees
 * a `gap` and then a fresh `snapshot`. An `error` means the machine refused the subscription
 * (`not_found`, `insufficient_scope`, …) and ends it.
 */
export type StreamMessage =
  | {
      readonly kind: "snapshot";
      readonly topic: string;
      readonly seq: number;
      readonly data: unknown;
    }
  | {
      readonly kind: "event";
      readonly topic: string;
      readonly seq: number;
      readonly data: unknown;
      readonly at: number;
      /** The span that appended it, e.g. the handler of the request that caused it. */
      readonly trace?: TraceContext;
    }
  | {
      readonly kind: "gap";
      readonly topic: string;
      readonly from: number;
      readonly oldest: number;
      readonly head: number;
    }
  | {
      readonly kind: "error";
      readonly topic: string;
      readonly error: FleetlinkError;
    };

export interface SubscribeOptions {
  /** Resume after this seq instead of starting from a snapshot. Used by a topic's first listener. */
  readonly from?: number;
  /**
   * The epoch `from` was delivered under, from `Connection.cursor`. A non-zero `from` without the
   * machine's current epoch gets a `gap` and a fresh snapshot, never a silent skip or repeat.
   */
  readonly epoch?: string;
}

/** Where a topic's stream stands: the last seq delivered and the machine epoch it came from. */
export interface StreamCursor {
  readonly seq: number;
  readonly epoch: string;
}

export interface RequestOptions {
  /** Default the connection's `requestTimeoutMs`. */
  readonly timeoutMs?: number;
  readonly signal?: AbortSignal;
  /** Parent for the request span. */
  readonly trace?: TraceContext;
}

export interface Connection {
  readonly state: ConnectionState;
  readonly route: RouteEndpoint | null;
  readonly status: ConnectionStatus;
  /** What the next attempt probes: the endpoints the machine announced, then the ones it had before. */
  readonly endpoints: readonly RouteEndpoint[];
  /**
   * Subscribes now, or on the next `open`. Returns the unsubscribe. Listeners of one topic share
   * one machine subscription; a listener that joins a live topic gets the messages after it joined.
   */
  subscribe(
    topic: string,
    listener: (message: StreamMessage) => void,
    options?: SubscribeOptions,
  ): () => void;
  /**
   * Sends a request and resolves with its result. Waits for `open` within the timeout. Rejects with
   * a `FleetlinkError` that carries the trace id: the machine's code, `timeout`, or `connection_closed`.
   */
  request<T = unknown>(method: string, params?: unknown, options?: RequestOptions): Promise<T>;
  /** The topic's cursor, to persist and pass back to `subscribe` after a page load; null before a snapshot. */
  cursor(topic: string): StreamCursor | null;
  onState(listener: (status: ConnectionStatus) => void): () => void;
  /**
   * Called when the machine announces endpoints that change `endpoints`. Persist them with the
   * credential, so the next page load still finds a machine whose route was renamed.
   */
  onEndpoints(listener: (endpoints: readonly RouteEndpoint[]) => void): () => void;
  /** Closes the socket and stops reconnecting. Pending requests reject with `connection_closed`. */
  close(): void;
}

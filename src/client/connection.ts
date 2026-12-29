// Portions derived from T3 Code (https://github.com/pingdotgg/t3code).
// Copyright (c) 2026 T3 Tools Inc. MIT License; see NOTICE.
//
// The device's connection supervisor: each attempt probes the routes again, fetches a ticket (or
// runs the envelope handshake), opens the socket and waits for `hello`; a drop resubscribes every
// topic from its cursor after a backoff; a refused credential ends in `blocked`.
import { systemClock } from "../shared/clock.ts";
import { FleetlinkError, isErrorCode, isFleetlinkError, type ErrorCode } from "../shared/errors.ts";
import {
  BUILT_IN_METHODS,
  CLOSE_CODES,
  type HelloFrame,
  type StreamFrame,
  type SubscribeParams,
} from "../shared/frames.ts";
import type { RouteEndpoint } from "../shared/route.ts";
import type { WebSocketConstructor, WebSocketLike } from "../shared/socket.ts";
import type { ActiveSpan, TraceContext } from "../shared/trace.ts";
import {
  DEFAULTS,
  HEADERS,
  PATHS,
  TICKET_QUERY_PARAM,
  TRACEPARENT_QUERY_PARAM,
  type ErrorBody,
} from "../shared/wire.ts";
import { openChannel, type Channel, type OpenChannelInput } from "../envelope/index.ts";
import { createProof } from "../identity/index.ts";
import { resolveRoute } from "../routes/resolve.ts";
import { formatTraceparent, parseTraceparent, startSpan } from "../trace/index.ts";
import { backoffDelay, browserWakeups } from "./backoff.ts";
import { plainTransport, sealedTransport, type Transport } from "./transport.ts";
import type {
  Connection,
  ConnectionStatus,
  ConnectOptions,
  RequestOptions,
  StreamCursor,
  StreamMessage,
  SubscribeOptions,
} from "./types.ts";

/** T3 Code's `CONNECTION_ESTABLISHMENT_TIMEOUT`: route, ticket, socket and `hello` together. */
const CONNECT_TIMEOUT_MS = 15_000;
/** T3 Code's `BACKOFF_RESET_AFTER_MS`: a socket that drops sooner keeps the backoff climbing. */
const BACKOFF_RESET_AFTER_MS = 30_000;
/** T3 Code's foreground probe on mobile: an open socket must answer a wake-up ping this fast. */
const WAKE_PROBE_TIMEOUT_MS = 3_000;
/** Answers that no retry can change until the device holds a new credential. */
const BLOCKING_CODES: ReadonlySet<ErrorCode> = new Set([
  "session_invalid",
  "session_revoked",
  "machine_mismatch",
  "key_mismatch",
]);

export interface ConnectionDeps {
  readonly openChannel: (input: OpenChannelInput) => Promise<Channel>;
}

interface Outgoing {
  id?: string;
  readonly method: string;
  readonly params: unknown;
  readonly timeoutMs: number;
  readonly startedAt: number;
  readonly span: ActiveSpan;
  settle(error: FleetlinkError | null, result?: unknown): void;
}

/** One socket from `hello` until it drops. */
interface Live {
  readonly socket: WebSocketLike;
  readonly transport: Transport;
  readonly endpoint: RouteEndpoint;
  readonly epoch: string;
  readonly heartbeatMs: number;
  readonly openedAt: number;
  readonly pending: Map<string, Outgoing>;
  /** Unsubscribes in flight; a resubscribe to the topic waits, since the machine runs requests side by side. */
  readonly unsubscribing: Map<string, Promise<void>>;
  lastHeard: number;
  nextId: number;
  heartbeat: unknown;
  probe: unknown;
}

interface Subscription {
  readonly topic: string;
  readonly listeners: Set<(message: StreamMessage) => void>;
  /** Last seq delivered, or the seq of the caller's cursor; null until a snapshot. */
  cursor: number | null;
  /** The `hello.epoch` the cursor was delivered under. */
  epoch: string | undefined;
  /** The socket this topic is subscribed on, once its `res` arrived. */
  liveOn: Live | null;
  /** The socket on which `subscribe` was actually sent for this subscription. */
  sentOn: Live | null;
  /** Settles with the `subscribe` request in flight, so an unsubscribe goes after it. */
  subscribing: Promise<void>;
}

const withTrace = (error: unknown, fallback: ErrorCode, traceId: string): FleetlinkError => {
  if (isFleetlinkError(error))
    return error.traceId ? error : new FleetlinkError(error.code, error.message, { traceId });
  return new FleetlinkError(fallback, fallback, { traceId, cause: error });
};

/** Throws asynchronously, so a host callback that throws reaches the host and not the supervisor. */
const report = (error: unknown) =>
  queueMicrotask(() => {
    throw error;
  });

const closeError = (code: number, reason: string): FleetlinkError => {
  if (isErrorCode(reason)) return new FleetlinkError(reason, `The socket closed (${code}).`);
  return new FleetlinkError(
    code === CLOSE_CODES.revoked ? "session_revoked" : "connection_closed",
    `The socket closed (${code}).`,
  );
};

const isTicket = (value: unknown): value is { ticket: string } =>
  typeof value === "object" &&
  value !== null &&
  typeof (value as { ticket?: unknown }).ticket === "string";

const isErrorBody = (value: unknown): value is ErrorBody =>
  typeof value === "object" &&
  value !== null &&
  typeof (value as { error?: { code?: unknown } }).error === "object" &&
  isErrorCode((value as { error: { code?: unknown } }).error.code);

/** Starts connecting at once and keeps the connection up until `close()` or `blocked`. */
export function connect(options: ConnectOptions): Connection {
  return createConnection(options, { openChannel });
}

export function createConnection(options: ConnectOptions, deps: ConnectionDeps): Connection {
  const { credential, key } = options;
  const clock = options.clock ?? systemClock;
  const doFetch = options.fetch ?? fetch;
  const Socket = options.WebSocket ?? (globalThis.WebSocket as WebSocketConstructor);
  const random = options.random ?? Math.random;
  const recorder = options.trace;
  let endpoints = options.endpoints ?? credential.endpoints;
  const requestTimeoutMs = options.requestTimeoutMs ?? DEFAULTS.requestTimeoutMs;

  let status: ConnectionStatus = {
    state: "connecting",
    route: null,
    attempt: 0,
    retryAt: null,
    error: null,
  };
  const stateListeners = new Set<(status: ConnectionStatus) => void>();
  const endpointListeners = new Set<(endpoints: readonly RouteEndpoint[]) => void>();
  const subscriptions = new Map<string, Subscription>();
  const waiting = new Set<Outgoing>();
  let live: Live | null = null;
  /** Index into the backoff ladder. */
  let failures = 0;
  let retryTimer: unknown;
  let attemptTimer: unknown;
  let attemptRun = 0;
  let attemptAbort: AbortController | null = null;

  const span = (
    name: string,
    parent: TraceContext | null,
    attributes: Record<string, string | number> = {},
  ) => startSpan(recorder, { parent, hop: "client", name, attributes, clock });

  const setStatus = (patch: Partial<ConnectionStatus>) => {
    const changed = patch.state !== undefined && patch.state !== status.state;
    status = { ...status, ...patch };
    if (!changed) return;
    for (const listener of stateListeners) {
      try {
        listener(status);
      } catch (error) {
        report(error);
      }
    }
  };

  const emit = (subscription: Subscription, message: StreamMessage) => {
    for (const listener of subscription.listeners) {
      try {
        listener(message);
      } catch (error) {
        report(error);
      }
    }
  };

  const learn = (announced: readonly RouteEndpoint[]) => {
    const same = (a: RouteEndpoint, b: RouteEndpoint) =>
      a.route === b.route && a.httpUrl === b.httpUrl && a.wsUrl === b.wsUrl;
    const merged = [
      ...announced,
      ...endpoints.filter((old) => !announced.some((e) => same(e, old))),
    ];
    if (JSON.stringify(merged) === JSON.stringify(endpoints)) return;
    endpoints = merged;
    for (const listener of endpointListeners) {
      try {
        listener(merged);
      } catch (error) {
        report(error);
      }
    }
  };

  // Requests

  const transmit = (session: Live, outgoing: Outgoing) => {
    const id = String(++session.nextId);
    outgoing.id = id;
    session.pending.set(id, outgoing);
    session.transport.send({
      t: "req",
      id,
      method: outgoing.method,
      ...(outgoing.params === undefined ? {} : { params: outgoing.params }),
      timeoutMs: Math.max(1, outgoing.timeoutMs - (clock.now() - outgoing.startedAt)),
      trace: formatTraceparent(outgoing.span.context),
    });
  };

  /** Sends now when open, else on the next `open`; settles once, on the answer, the timeout or a drop. */
  const send = (
    method: string,
    params: unknown,
    timeoutMs: number,
    parent: TraceContext | null,
    settle: (error: FleetlinkError | null, result?: unknown) => void,
    signal?: AbortSignal,
  ): void => {
    const requestSpan = span("client.request", parent, { method });
    const traceId = requestSpan.context.traceId;
    let done = false;
    const outgoing: Outgoing = {
      method,
      params,
      timeoutMs,
      startedAt: clock.now(),
      span: requestSpan,
      settle(error, result) {
        if (done) return;
        done = true;
        clock.clearTimeout(timer);
        signal?.removeEventListener("abort", abort);
        if (outgoing.id === undefined) waiting.delete(outgoing);
        else live?.pending.delete(outgoing.id);
        const failure = error && withTrace(error, error.code, traceId);
        requestSpan.end(failure?.code ?? "ok");
        settle(failure, result);
      },
    };
    const timer = clock.setTimeout(
      () =>
        outgoing.settle(
          new FleetlinkError("timeout", `No answer within ${timeoutMs} ms.`, { traceId }),
        ),
      timeoutMs,
    );
    // A request already transmitted may still run on the machine. There is no cancel frame.
    function abort() {
      requestSpan.annotate({ aborted: true });
      outgoing.settle(new FleetlinkError("connection_closed", "The request was aborted."));
    }
    if (signal?.aborted) return abort();
    signal?.addEventListener("abort", abort, { once: true });
    if (status.state === "closed")
      outgoing.settle(new FleetlinkError("connection_closed", "The connection is closed."));
    else if (status.state === "blocked")
      outgoing.settle(
        new FleetlinkError(
          status.error?.code ?? "session_invalid",
          "The machine refused this credential.",
        ),
      );
    else if (live) transmit(live, outgoing);
    else waiting.add(outgoing);
  };

  const request = <T>(method: string, params?: unknown, requestOptions: RequestOptions = {}) =>
    new Promise<T>((resolve, reject) => {
      send(
        method,
        params,
        requestOptions.timeoutMs ?? requestTimeoutMs,
        requestOptions.trace ?? null,
        (error, result) => {
          if (error) reject(error);
          else resolve(result as T);
        },
        requestOptions.signal,
      );
    });

  // Subscriptions

  const subscribeOn = (session: Live, subscription: Subscription) => {
    const { topic } = subscription;
    const go = (): Promise<void> => {
      if (subscriptions.get(topic) !== subscription || live !== session) return Promise.resolve();
      subscription.sentOn = session;
      const params: SubscribeParams =
        subscription.cursor === null
          ? { topic }
          : {
              topic,
              from: subscription.cursor,
              ...(subscription.epoch === undefined ? {} : { epoch: subscription.epoch }),
            };
      return new Promise((resolve) =>
        send(BUILT_IN_METHODS.subscribe, params, requestTimeoutMs, null, (error) => {
          resolve();
          if (subscriptions.get(topic) !== subscription) return;
          if (!error) {
            // Settled inside the frame handler, so the snapshot or replay right behind it counts.
            if (live === session) subscription.liveOn = session;
            return;
          }
          // A drop resubscribes on the next socket; anything else ends the subscription.
          if (error.code === "connection_closed") return;
          subscriptions.delete(topic);
          emit(subscription, { kind: "error", topic, error });
        }),
      );
    };
    const prior = session.unsubscribing.get(topic);
    subscription.subscribing = prior ? prior.then(go) : go();
  };

  const subscribe = (
    topic: string,
    listener: (message: StreamMessage) => void,
    subscribeOptions: SubscribeOptions = {},
  ) => {
    let subscription = subscriptions.get(topic);
    if (!subscription) {
      subscription = {
        topic,
        listeners: new Set(),
        cursor: subscribeOptions.cursor?.seq ?? null,
        epoch: subscribeOptions.cursor?.epoch,
        liveOn: null,
        sentOn: null,
        subscribing: Promise.resolve(),
      };
      subscriptions.set(topic, subscription);
      if (live) subscribeOn(live, subscription);
    }
    const joined = subscription;
    joined.listeners.add(listener);
    return () => {
      joined.listeners.delete(listener);
      if (joined.listeners.size > 0 || subscriptions.get(topic) !== joined) return;
      subscriptions.delete(topic);
      const session = live;
      if (!session) return;
      const done = joined.subscribing.then(
        () =>
          new Promise<void>((resolve) => {
            if (live !== session || joined.sentOn !== session) return resolve();
            send(BUILT_IN_METHODS.unsubscribe, { topic }, requestTimeoutMs, null, () => resolve());
          }),
      );
      session.unsubscribing.set(topic, done);
      void done.then(() => {
        if (session.unsubscribing.get(topic) === done) session.unsubscribing.delete(topic);
      });
    };
  };

  const onTopicFrame = (session: Live, frame: StreamFrame & { topic: string }) => {
    const subscription = subscriptions.get(frame.topic);
    if (!subscription || subscription.liveOn !== session) return;
    switch (frame.t) {
      case "snapshot":
        subscription.cursor = frame.seq;
        subscription.epoch = session.epoch;
        return emit(subscription, {
          kind: "snapshot",
          topic: frame.topic,
          seq: frame.seq,
          data: frame.data,
        });
      case "event": {
        if (subscription.cursor !== null && frame.seq <= subscription.cursor) return;
        subscription.cursor = frame.seq;
        subscription.epoch = session.epoch;
        const trace = parseTraceparent(frame.trace);
        return emit(subscription, {
          kind: "event",
          topic: frame.topic,
          seq: frame.seq,
          data: frame.data,
          at: frame.at,
          ...(trace ? { trace } : {}),
        });
      }
      case "gap":
        // State lost: the snapshot that follows sets the cursor again.
        subscription.cursor = null;
        return emit(subscription, {
          kind: "gap",
          topic: frame.topic,
          from: frame.from,
          oldest: frame.oldest,
          head: frame.head,
        });
    }
  };

  // The socket

  const receive = (session: Live, frame: StreamFrame) => {
    if (live !== session) return;
    session.lastHeard = clock.now();
    clock.clearTimeout(session.probe);
    session.probe = undefined;
    switch (frame.t) {
      case "ping":
        return session.transport.send({ t: "pong", ts: frame.ts });
      case "pong":
        return;
      case "endpoints":
        return learn(frame.endpoints);
      case "res": {
        const outgoing = session.pending.get(frame.id);
        if (!outgoing) return;
        return frame.ok
          ? outgoing.settle(null, frame.result)
          : outgoing.settle(FleetlinkError.fromWire(frame.error));
      }
      case "snapshot":
      case "event":
      case "gap":
        return onTopicFrame(session, frame);
      default:
        return drop(
          session,
          new FleetlinkError("bad_frame", `The machine sent an unexpected ${frame.t} frame.`),
          { closeCode: CLOSE_CODES.badFrame },
        );
    }
  };

  const heartbeat = (session: Live) => {
    if (live !== session) return;
    const now = clock.now();
    if (now - session.lastHeard >= 2 * session.heartbeatMs)
      return drop(session, new FleetlinkError("timeout", "The machine stopped answering."));
    // A socket may close synchronously during send, so release must already see this timer.
    session.heartbeat = clock.setTimeout(() => heartbeat(session), session.heartbeatMs);
    session.transport.send({ t: "ping", ts: now });
  };

  /** Ends a live socket. The socket's own `close` event may come much later on a dead network. */
  const release = (session: Live, closeCode: number, reason: string) => {
    if (live !== session) return false;
    live = null;
    clock.clearTimeout(session.heartbeat);
    clock.clearTimeout(session.probe);
    if (session.socket.readyState < 2) session.socket.close(closeCode, reason);
    for (const outgoing of session.pending.values())
      outgoing.settle(
        new FleetlinkError("connection_closed", "The socket closed before the machine answered."),
      );
    // settle removes requests from the live socket, which we already detached.
    session.pending.clear();
    for (const subscription of subscriptions.values()) subscription.liveOn = null;
    return true;
  };

  const drop = (
    session: Live,
    error: FleetlinkError,
    how: { closeCode?: number; immediate?: boolean } = {},
  ) => {
    if (!release(session, how.closeCode ?? CLOSE_CODES.normal, error.code)) return;
    if (status.state === "closed") return;
    if (clock.now() - session.openedAt >= BACKOFF_RESET_AFTER_MS) failures = 0;
    retry(error, how.immediate ?? false);
  };

  const block = (error: FleetlinkError) => {
    stopWakeups();
    setStatus({ state: "blocked", retryAt: null, error });
    for (const outgoing of waiting)
      outgoing.settle(new FleetlinkError(error.code, "The machine refused this credential."));
  };

  const retry = (error: FleetlinkError, immediate: boolean) => {
    if (BLOCKING_CODES.has(error.code)) return block(error);
    const attempt = status.attempt + 1;
    if (immediate) {
      setStatus({ attempt, error });
      return void run();
    }
    const delay = backoffDelay(failures, options.backoff, random);
    failures += 1;
    retryTimer = clock.setTimeout(() => {
      retryTimer = undefined;
      void run();
    }, delay);
    // A listener can close the connection or wake it immediately.
    setStatus({ state: "backoff", attempt, retryAt: clock.now() + delay, error });
  };

  const goLive = (
    socket: WebSocketLike,
    transport: Transport,
    endpoint: RouteEndpoint,
    hello: HelloFrame,
    onLive: (session: Live) => void,
  ): Live => {
    const now = clock.now();
    const session: Live = {
      socket,
      transport,
      endpoint,
      epoch: hello.epoch,
      heartbeatMs: hello.heartbeatMs > 0 ? hello.heartbeatMs : DEFAULTS.heartbeatMs,
      openedAt: now,
      pending: new Map(),
      unsubscribing: new Map(),
      lastHeard: now,
      nextId: 0,
      heartbeat: undefined,
      probe: undefined,
    };
    live = session;
    onLive(session);
    transport.onFrame((frame) => receive(session, frame));
    if (live !== session) return session;
    session.heartbeat = clock.setTimeout(() => heartbeat(session), session.heartbeatMs);
    // Topics added by open listeners already subscribe on the live socket.
    const resuming = [...subscriptions.values()];
    setStatus({ state: "open", route: endpoint, attempt: 0, retryAt: null, error: null });
    for (const subscription of resuming) {
      if (live !== session) return session;
      subscribeOn(session, subscription);
    }
    for (const outgoing of waiting) {
      if (live !== session) return session;
      waiting.delete(outgoing);
      transmit(session, outgoing);
    }
    return session;
  };

  const fetchTicket = async (
    endpoint: RouteEndpoint,
    parent: ActiveSpan,
    signal: AbortSignal,
  ): Promise<string> => {
    const ticketSpan = span("client.ticket", parent.context, { route: endpoint.route });
    try {
      const url = new URL(PATHS.ticket, endpoint.httpUrl).toString();
      const proof = await createProof({
        key,
        method: "POST",
        url,
        accessToken: credential.accessToken,
        now: clock.now(),
      });
      let response: Response;
      try {
        response = await doFetch(url, {
          method: "POST",
          headers: {
            [HEADERS.authorization]: `DPoP ${credential.accessToken}`,
            [HEADERS.dpop]: proof,
            [HEADERS.traceparent]: formatTraceparent(ticketSpan.context),
          },
          signal,
        });
      } catch (error) {
        throw new FleetlinkError("no_route", "The ticket call did not reach the machine.", {
          cause: error,
        });
      }
      const body: unknown = await response.json().catch(() => null);
      if (!response.ok) {
        if (isErrorBody(body)) throw FleetlinkError.fromWire(body.error);
        throw new FleetlinkError("internal_error", `The ticket call answered ${response.status}.`, {
          traceId: response.headers.get(HEADERS.traceId) ?? ticketSpan.context.traceId,
        });
      }
      if (!isTicket(body))
        throw new FleetlinkError("internal_error", "The ticket answer has an unexpected shape.");
      ticketSpan.end("ok");
      return body.ticket;
    } catch (error) {
      const failure = withTrace(error, "internal_error", ticketSpan.context.traceId);
      ticketSpan.end(failure.code);
      throw failure;
    }
  };

  /** One attempt: route, ticket or handshake, socket, `hello`. */
  const run = async () => {
    const runId = ++attemptRun;
    const abort = new AbortController();
    attemptAbort = abort;
    setStatus({ state: "connecting", retryAt: null });
    if (abort.signal.aborted) return;
    const connectSpan = span("client.connect", null, { attempt: status.attempt + 1 });
    let socket: WebSocketLike | null = null;
    const aborted = new Promise<never>((_, reject) =>
      abort.signal.addEventListener("abort", () => reject(abort.signal.reason), { once: true }),
    );
    aborted.catch(() => {});
    const guard = <T>(step: Promise<T>) => Promise.race([step, aborted]);
    attemptTimer = clock.setTimeout(
      () =>
        abort.abort(
          new FleetlinkError("timeout", `No connection within ${CONNECT_TIMEOUT_MS} ms.`),
        ),
      CONNECT_TIMEOUT_MS,
    );
    try {
      if (credential.expiresAt <= clock.now())
        throw new FleetlinkError("session_invalid", "The credential has expired.");
      const resolved = await guard(
        resolveRoute(endpoints, {
          routes: options.routes,
          ...(options.preference ? { preference: options.preference } : {}),
          machineThumbprint: credential.machine.thumbprint,
          fetch: doFetch,
          signal: abort.signal,
          ...(recorder ? { trace: recorder } : {}),
          parentTrace: connectSpan.context,
        }),
      );
      const { endpoint } = resolved;
      status = { ...status, route: endpoint };
      connectSpan.annotate({ route: endpoint.route });

      const url = new URL(endpoint.wsUrl);
      if (!endpoint.needsEnvelope)
        url.searchParams.set(
          TICKET_QUERY_PARAM,
          await guard(fetchTicket(endpoint, connectSpan, abort.signal)),
        );
      url.searchParams.set(TRACEPARENT_QUERY_PARAM, formatTraceparent(connectSpan.context));
      const opened = new Socket(url.toString());
      socket = opened;
      const plain = endpoint.needsEnvelope ? null : plainTransport(opened);
      let onClose = (code: number, reason: string) => abort.abort(closeError(code, reason));
      opened.addEventListener("close", (event) => onClose(event.code, event.reason));
      await guard(
        new Promise<void>((resolve) => {
          if (opened.readyState === 1) resolve();
          else opened.addEventListener("open", () => resolve());
        }),
      );
      const transport =
        plain ??
        (await guard(
          sealedTransport(opened, {
            key,
            machineJwk: credential.machine.jwk,
            sessionId: credential.sessionId,
            now: clock.now(),
            openChannel: deps.openChannel,
          }),
        ));
      const hello = await guard(
        new Promise<HelloFrame>((resolve, reject) =>
          transport.onFrame((frame) =>
            frame.t === "hello"
              ? resolve(frame)
              : reject(new FleetlinkError("bad_frame", `Expected hello, got ${frame.t}.`)),
          ),
        ),
      );
      if (hello.machine !== credential.machine.thumbprint)
        throw new FleetlinkError("machine_mismatch", "The machine is not the one paired.");
      if (hello.sessionId !== credential.sessionId)
        throw new FleetlinkError("session_invalid", "The machine admitted another session.");
      abort.signal.throwIfAborted();
      clock.clearTimeout(attemptTimer);
      connectSpan.end("ok");
      if (hello.endpoints) learn(hello.endpoints);
      abort.signal.throwIfAborted();
      goLive(opened, transport, endpoint, hello, (session) => {
        onClose = (code, reason) => drop(session, closeError(code, transport.closedFor ?? reason));
      });
    } catch (error) {
      clock.clearTimeout(attemptTimer);
      const failure = withTrace(error, "internal_error", connectSpan.context.traceId);
      connectSpan.end(failure.code);
      if (socket && socket.readyState < 2)
        socket.close(
          failure.code === "bad_frame" ? CLOSE_CODES.badFrame : CLOSE_CODES.normal,
          failure.code,
        );
      if (runId !== attemptRun || status.state === "closed") return;
      retry(failure, false);
    }
  };

  const wake = () => {
    if (status.state === "backoff") {
      clock.clearTimeout(retryTimer);
      retryTimer = undefined;
      failures = 0;
      void run();
      return;
    }
    // An open socket may be dead after a sleep; it gets one ping and a short deadline.
    const session = live;
    if (status.state !== "open" || !session || session.probe !== undefined) return;
    session.probe = clock.setTimeout(
      () =>
        drop(
          session,
          new FleetlinkError("timeout", "The machine did not answer after a wake-up."),
          {
            immediate: true,
          },
        ),
      WAKE_PROBE_TIMEOUT_MS,
    );
    session.transport.send({ t: "ping", ts: clock.now() });
  };
  const stopWakeups = (options.wakeups ?? browserWakeups)(wake);

  const close = () => {
    if (status.state === "closed") return;
    attemptRun += 1;
    clock.clearTimeout(retryTimer);
    clock.clearTimeout(attemptTimer);
    stopWakeups();
    const closed = new FleetlinkError("connection_closed", "The connection was closed.");
    attemptAbort?.abort(closed);
    if (live) release(live, CLOSE_CODES.normal, "connection_closed");
    for (const outgoing of waiting) outgoing.settle(closed);
    subscriptions.clear();
    setStatus({ state: "closed", retryAt: null });
    stateListeners.clear();
    endpointListeners.clear();
  };

  void run();

  return {
    get state() {
      return status.state;
    },
    get route() {
      return status.route;
    },
    get status() {
      return status;
    },
    get endpoints() {
      return endpoints;
    },
    subscribe,
    request,
    cursor(topic): StreamCursor | null {
      const subscription = subscriptions.get(topic);
      if (!subscription || subscription.cursor === null || subscription.epoch === undefined)
        return null;
      return { seq: subscription.cursor, epoch: subscription.epoch };
    },
    onState(listener) {
      stateListeners.add(listener);
      return () => stateListeners.delete(listener);
    },
    onEndpoints(listener) {
      endpointListeners.add(listener);
      return () => endpointListeners.delete(listener);
    },
    close,
  };
}

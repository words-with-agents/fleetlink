// Portions derived from T3 Code (https://github.com/pingdotgg/t3code).
// Copyright (c) 2026 T3 Tools Inc. MIT License; see NOTICE.
//
// One admitted socket: ticket or envelope admission, `hello`, heartbeats, subscriptions with replay,
// and requests with scope checks and deadlines. Works on any `WebSocketLike`.
import type { Clock } from "../shared/clock.ts";
import {
  FleetlinkError,
  isErrorCode,
  isFleetlinkError,
  isHostErrorCode,
  type ErrorCode,
} from "../shared/errors.ts";
import {
  BUILT_IN_METHODS,
  CLOSE_CODES,
  encodeFrame,
  errorResponse,
  parseFrame,
  type EnvelopeOpenFrame,
  type EventFrame,
  type RequestFrame,
  type StreamFrame,
  type SubscribeResult,
} from "../shared/frames.ts";
import type { RouteEndpoint } from "../shared/route.ts";
import { createOrderedPipeline, type OrderedPipeline } from "../shared/pipeline.ts";
import type { WebSocketLike } from "../shared/socket.ts";
import type { ActiveSpan, Span, SpanRecorder } from "../shared/trace.ts";
import { machineDeadlineMs } from "../shared/wire.ts";
import { acceptChannel, type Channel } from "../envelope/index.ts";
import type { AuthenticatedSession, PairingAuthority } from "../pairing/index.ts";
import type { EventLog, LoggedEvent } from "./log.ts";
import { formatTraceparent, parseTraceparent, startSpan } from "../trace/index.ts";
import type { Action, Handlers, RequestContext, ScopesFor, SnapshotSource } from "./types.ts";

export interface ConnectionDeps {
  readonly pairing: PairingAuthority;
  readonly log: EventLog;
  readonly snapshot: SnapshotSource;
  readonly handlers: Handlers;
  readonly scopesFor: ScopesFor;
  readonly recorder: SpanRecorder | undefined;
  readonly clock: Clock;
  readonly heartbeatMs: number;
  /** The endpoints the machine publishes now, for `hello`. */
  readonly endpoints: () => readonly RouteEndpoint[];
  readonly handshakeTimeoutMs: number;
  /** Whether this session was revoked while the endpoint ran. */
  readonly revoked: (sessionId: string) => boolean;
  /** Refuses an envelope nonce seen before. */
  readonly freshNonce: (input: { thumbprint: string; nonce: string; iat: number }) => boolean;
  readonly traces: TraceOwners;
}

/** Which session started each trace, so `trace.get` shows a session only its own requests' spans. */
export interface TraceOwners {
  claim(sessionId: string, traceId: string): void;
  owns(sessionId: string, traceId: string): boolean;
  forget?(sessionId: string): void;
}

/** Traces remembered per session, oldest forgotten first. */
const TRACES_PER_SESSION = 256;
/** Global cap across all sessions so long-lived endpoints keep bounded memory. */
const MAX_OWNED_TRACES = 16_384;
/** Bounded crypto concurrency per encrypted connection. */
const SEAL_CONCURRENCY = 8;

export function createTraceOwners(recorder: SpanRecorder | undefined): TraceOwners {
  const owners = new Map<string, string>();
  const bySession = new Map<string, Set<string>>();
  return {
    claim(sessionId, traceId) {
      // A trace the recorder already holds spans of belongs to someone else, even once forgotten.
      if (owners.has(traceId) || spansFor(recorder, traceId).length > 0) return;
      owners.set(traceId, sessionId);
      let traces = bySession.get(sessionId);
      if (!traces) {
        traces = new Set<string>();
        bySession.set(sessionId, traces);
      }
      traces.add(traceId);
      if (traces.size > TRACES_PER_SESSION) {
        const oldest = traces.values().next().value!;
        traces.delete(oldest);
        owners.delete(oldest);
      }
      while (owners.size > MAX_OWNED_TRACES) {
        const first = owners.entries().next().value;
        if (!first) break;
        const [oldestTrace, oldestSession] = first;
        owners.delete(oldestTrace);
        const set = bySession.get(oldestSession);
        if (set) {
          set.delete(oldestTrace);
          if (set.size === 0) bySession.delete(oldestSession);
        }
      }
    },
    owns: (sessionId, traceId) => owners.get(traceId) === sessionId,
    forget(sessionId) {
      const traces = bySession.get(sessionId);
      if (!traces) return;
      for (const traceId of traces) owners.delete(traceId);
      bySession.delete(sessionId);
    },
  };
}

/** `setTimeout` fires at once for anything past 2^31 - 1 ms, so a long wait is taken in steps. */
const MAX_TIMER_MS = 2 ** 31 - 1;

export type Admission =
  | { readonly kind: "ticket"; readonly ticket: string | null }
  | { readonly kind: "envelope" };

export interface Connection {
  /** Null until the socket is admitted. */
  readonly sessionId: string | null;
  /** Tells an admitted device the machine's endpoints changed. */
  announce(endpoints: readonly RouteEndpoint[]): void;
  close(code: number, reason: string): void;
}

interface Subscription {
  /** Highest seq sent for the topic; anything at or below it is a duplicate. */
  lastSent: number;
  /** False while the snapshot or replay is being prepared; events wait in `buffer`. */
  live: boolean;
  buffer: LoggedEvent[];
  stop: () => void;
}

interface Outcome {
  readonly result: unknown;
  /** Frames that follow the `res`, sent only if the `res` is. */
  readonly after?: () => void;
  /** Undoes the request's effect when its `res` lost to the deadline. */
  readonly cancel?: () => void;
}

const fleetlinkError = (error: unknown, fallback: ErrorCode): FleetlinkError =>
  isFleetlinkError(error) && (isErrorCode(error.code) || isHostErrorCode(error.code))
    ? error
    : new FleetlinkError(fallback, fallback, { cause: error });

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);

export function openConnection(
  deps: ConnectionDeps,
  socket: WebSocketLike,
  admission: Admission,
  connectSpan: ActiveSpan,
  onClose: (connection: Connection) => void,
): Connection | null {
  const { clock, log, pairing } = deps;
  let session: AuthenticatedSession | null = null;
  let channel: Channel | null = null;
  let closed = false;
  let lastHeard = clock.now();
  let heartbeat: unknown;
  let handshakeTimer: unknown;
  let expiryTimer: unknown;
  let outbox: OrderedPipeline<StreamFrame> | null = null;
  const subscriptions = new Map<string, Subscription>();
  const pending = new Map<string, (error: FleetlinkError) => void>();

  const connection: Connection = {
    get sessionId() {
      return session?.sessionId ?? null;
    },
    announce(endpoints) {
      if (session) send({ t: "endpoints", endpoints });
    },
    close(code, reason) {
      if (socket.readyState < 2) socket.close(code, reason);
      cleanup();
    },
  };

  const cleanup = () => {
    if (closed) return;
    closed = true;
    outbox?.stop();
    outbox = null;
    clock.clearTimeout(heartbeat);
    clock.clearTimeout(handshakeTimer);
    clock.clearTimeout(expiryTimer);
    for (const subscription of subscriptions.values()) subscription.stop();
    subscriptions.clear();
    for (const abort of pending.values())
      abort(new FleetlinkError("connection_closed", "The socket closed."));
    connectSpan.end(session ? "ok" : "connection_closed");
    onClose(connection);
  };

  const expired = () => session !== null && clock.now() >= session.expiresAt;

  const send = (frame: StreamFrame) => {
    if (closed || socket.readyState !== 1) return;
    if (expired()) return connection.close(CLOSE_CODES.revoked, "session_invalid");
    if (!channel) return socket.send(encodeFrame(frame));
    if (!outbox) {
      const sealing = channel;
      // Sealing assigns counters synchronously, so up to SEAL_CONCURRENCY frames encrypt side by
      // side while wire writes stay strictly ordered and stop immediately on close.
      outbox = createOrderedPipeline(
        SEAL_CONCURRENCY,
        (next) => sealing.seal(next),
        (sealed) => {
          if (closed || socket.readyState !== 1) return outbox?.stop();
          socket.send(encodeFrame(sealed));
        },
        (error) =>
          connection.close(CLOSE_CODES.internal, fleetlinkError(error, "internal_error").code),
      );
    }
    outbox.push(frame);
  };

  const deliver = (topic: string, subscription: Subscription, event: LoggedEvent) => {
    if (event.seq <= subscription.lastSent) return;
    subscription.lastSent = event.seq;
    const frame: EventFrame = {
      t: "event",
      topic,
      seq: event.seq,
      data: event.data,
      at: event.at,
      ...(event.trace ? { trace: event.trace } : {}),
    };
    send(frame);
  };

  const requireScopes = (action: Action, current: AuthenticatedSession) => {
    const needed = deps.scopesFor(action);
    const missing = needed.filter((scope) => !current.scopes.includes(scope));
    if (missing.length > 0)
      throw new FleetlinkError("insufficient_scope", `This session lacks: ${missing.join(", ")}.`);
  };

  const timed = async <T>(
    span: ActiveSpan,
    name: string,
    attributes: Record<string, string>,
    context: Omit<RequestContext, "trace">,
    run: (context: RequestContext) => T | Promise<T>,
  ): Promise<T> => {
    const handlerSpan = startSpan(deps.recorder, {
      clock,
      parent: span.context,
      hop: "handler",
      name,
      attributes,
    });
    // A handler that ignores its signal still leaves a finished span at the deadline.
    context.signal.addEventListener(
      "abort",
      () => handlerSpan.end(fleetlinkError(context.signal.reason, "connection_closed").code),
      { once: true },
    );
    try {
      const value = await run({ ...context, trace: handlerSpan.context });
      handlerSpan.end("ok");
      return value;
    } catch (error) {
      const failure = fleetlinkError(error, "handler_error");
      handlerSpan.end(failure.code);
      throw failure;
    }
  };

  const subscribe = async (
    params: unknown,
    current: AuthenticatedSession,
    span: ActiveSpan,
    context: Omit<RequestContext, "trace">,
  ): Promise<Outcome> => {
    if (
      !isRecord(params) ||
      typeof params.topic !== "string" ||
      params.topic === "" ||
      (params.from !== undefined &&
        !(Number.isSafeInteger(params.from) && Number(params.from) >= 0)) ||
      (params.epoch !== undefined && typeof params.epoch !== "string")
    )
      throw new FleetlinkError("invalid_request", "subscribe needs { topic, from?, epoch? }.");
    const topic = params.topic;
    const from = params.from as number | undefined;
    requireScopes({ kind: "subscribe", topic }, current);
    span.annotate({ topic });

    subscriptions.get(topic)?.stop();
    // Attach before reading the log or taking the snapshot, so nothing appended meanwhile is lost;
    // `deliver` drops what the snapshot or replay already covered.
    const subscription: Subscription = { lastSent: 0, live: false, buffer: [], stop: () => {} };
    const detach = log.subscribe(topic, (event) => {
      if (subscription.live) deliver(topic, subscription, event);
      else subscription.buffer.push(event);
    });
    subscription.stop = () => {
      if (subscriptions.get(topic) !== subscription) return;
      subscriptions.delete(topic);
      subscription.buffer.length = 0;
      detach();
    };
    subscriptions.set(topic, subscription);

    // A snapshot that ignores its signal may never return to release the listener.
    context.signal.addEventListener("abort", subscription.stop, { once: true });
    try {
      const frames: StreamFrame[] = [];
      let replay: readonly LoggedEvent[] = [];
      let mode: SubscribeResult["mode"] = "snapshot";
      if (from !== undefined) {
        // A cursor from another log, or one that cannot say which, may skip or repeat events.
        const sameEpoch = from === 0 || params.epoch === log.epoch;
        const read = sameEpoch ? log.read(topic, from) : null;
        if (read?.kind === "events") {
          replay = read.events;
          mode = "replay";
          subscription.lastSent = from;
        } else {
          mode = "gap";
          frames.push({
            t: "gap",
            topic,
            from,
            oldest: read?.oldest ?? log.oldest(topic),
            head: read?.head ?? log.head(topic),
            trace: formatTraceparent(span.context),
          });
        }
      }
      if (mode !== "replay") {
        const headBefore = log.head(topic);
        const snapshot = await timed(span, "handler.snapshot", { topic }, context, (ctx) =>
          deps.snapshot(topic, ctx),
        );
        if (snapshot === undefined)
          throw new FleetlinkError("not_found", `There is no topic ${JSON.stringify(topic)}.`);
        const seq = snapshot.seq ?? headBefore;
        // The listener buffers appends during the snapshot, but earlier events need replay.
        if (seq < headBefore) {
          const fill = log.read(topic, seq);
          if (fill.kind === "gap")
            throw new FleetlinkError("handler_error", "Snapshot predates available replay events.");
          replay = fill.events;
        }
        subscription.lastSent = seq;
        frames.push({
          t: "snapshot",
          topic,
          seq,
          data: snapshot.data,
          trace: formatTraceparent(span.context),
        });
      }
      span.annotate({ mode });
      return {
        result: { topic, mode, head: log.head(topic) } satisfies SubscribeResult,
        after() {
          if (subscriptions.get(topic) !== subscription) return;
          for (const frame of frames) send(frame);
          for (const event of replay) deliver(topic, subscription, event);
          for (const event of subscription.buffer.splice(0)) deliver(topic, subscription, event);
          subscription.live = true;
        },
        cancel: subscription.stop,
      };
    } catch (error) {
      subscription.stop();
      throw error;
    } finally {
      context.signal.removeEventListener("abort", subscription.stop);
    }
  };

  const dispatch = async (
    frame: RequestFrame,
    span: ActiveSpan,
    signal: AbortSignal,
    deadline: number,
  ): Promise<Outcome> => {
    if (!session) throw new FleetlinkError("session_invalid");
    const current = await pairing.checkSession(session.sessionId);
    signal.throwIfAborted();
    session = current;
    const context = { session: current, signal, deadline };
    switch (frame.method) {
      case BUILT_IN_METHODS.unsubscribe: {
        const params = frame.params;
        if (!isRecord(params) || typeof params.topic !== "string")
          throw new FleetlinkError("invalid_request", "unsubscribe needs { topic }.");
        subscriptions.get(params.topic)?.stop();
        return { result: { topic: params.topic } };
      }
      case BUILT_IN_METHODS.traceGet: {
        const params = frame.params;
        if (!isRecord(params) || typeof params.traceId !== "string")
          throw new FleetlinkError("invalid_request", "trace.get needs { traceId }.");
        const own = deps.traces.owns(current.sessionId, params.traceId);
        return { result: { spans: own ? spansFor(deps.recorder, params.traceId) : [] } };
      }
      case BUILT_IN_METHODS.subscribe:
        return subscribe(frame.params, current, span, context);
      default: {
        const handler = Object.hasOwn(deps.handlers, frame.method)
          ? deps.handlers[frame.method]
          : undefined;
        if (!handler)
          throw new FleetlinkError("unknown_method", `No method ${JSON.stringify(frame.method)}.`);
        requireScopes({ kind: "request", method: frame.method, params: frame.params }, current);
        const result = await timed(
          span,
          `handler.${frame.method}`,
          { method: frame.method },
          context,
          (ctx) => handler(frame.params, ctx),
        );
        return { result };
      }
    }
  };

  const request = async (frame: RequestFrame) => {
    const span = startSpan(deps.recorder, {
      clock,
      parent: parseTraceparent(frame.trace),
      hop: "machine",
      name: "machine.request",
      attributes: { method: frame.method },
    });
    if (session) deps.traces.claim(session.sessionId, span.context.traceId);
    if (pending.has(frame.id)) {
      const error = new FleetlinkError("invalid_request", "A request with this id is pending.");
      send(
        errorResponse(
          frame.id,
          error.toWire(span.context.traceId),
          formatTraceparent(span.context),
        ),
      );
      span.end(error.code);
      return;
    }
    const controller = new AbortController();
    const deadlineMs = machineDeadlineMs(frame.timeoutMs);
    let answered = false;
    const answer = (
      outcome: { ok: true; value: Outcome } | { ok: false; error: FleetlinkError },
    ) => {
      if (answered) return false;
      answered = true;
      clock.clearTimeout(timer);
      pending.delete(frame.id);
      if (outcome.ok) {
        send({
          t: "res",
          id: frame.id,
          ok: true,
          result: outcome.value.result,
          trace: formatTraceparent(span.context),
        });
        span.end("ok");
        outcome.value.after?.();
      } else {
        send(
          errorResponse(
            frame.id,
            outcome.error.toWire(span.context.traceId),
            formatTraceparent(span.context),
          ),
        );
        span.end(outcome.error.code);
      }
      return true;
    };
    const stop = (error: FleetlinkError) => {
      answer({ ok: false, error });
      controller.abort(error);
    };
    const timer = clock.setTimeout(
      () =>
        stop(
          new FleetlinkError(
            "deadline_exceeded",
            "The machine stopped the request at its deadline.",
          ),
        ),
      deadlineMs,
    );
    pending.set(frame.id, stop);
    try {
      const value = await dispatch(frame, span, controller.signal, clock.now() + deadlineMs);
      if (!answer({ ok: true, value })) value.cancel?.();
    } catch (error) {
      const failure = fleetlinkError(error, "internal_error");
      answer({ ok: false, error: failure });
      if (failure.code === "session_revoked" || failure.code === "session_invalid")
        connection.close(CLOSE_CODES.revoked, failure.code);
    }
  };

  const tick = () => {
    if (closed) return;
    const now = clock.now();
    if (now - lastHeard > 2 * deps.heartbeatMs)
      return connection.close(CLOSE_CODES.goingAway, "timeout");
    send({ t: "ping", ts: now });
    if (!closed) heartbeat = clock.setTimeout(tick, deps.heartbeatMs);
  };

  const refuse = (code: number, error: unknown, fallback: ErrorCode) => {
    const failure = fleetlinkError(error, fallback);
    connectSpan.end(failure.code);
    connection.close(code, failure.code);
  };

  const admit = (admitted: AuthenticatedSession) => {
    if (closed) return;
    // A revoke may land after the session was checked, before this socket had one to be closed by.
    if (deps.revoked(admitted.sessionId))
      return refuse(CLOSE_CODES.revoked, null, "session_revoked");
    session = admitted;
    clock.clearTimeout(handshakeTimer);
    connectSpan.annotate({ session: admitted.sessionId });
    const endpoints = deps.endpoints();
    send({
      t: "hello",
      v: 1,
      epoch: log.epoch,
      sessionId: admitted.sessionId,
      scopes: admitted.scopes,
      machine: pairing.machineThumbprint,
      heartbeatMs: deps.heartbeatMs,
      ...(endpoints.length > 0 ? { endpoints } : {}),
      trace: formatTraceparent(connectSpan.context),
    });
    if (!closed) heartbeat = clock.setTimeout(tick, deps.heartbeatMs);
    watchExpiry();
  };

  const watchExpiry = () => {
    if (closed || !session) return;
    const left = session.expiresAt - clock.now();
    if (left <= 0) return connection.close(CLOSE_CODES.revoked, "session_invalid");
    expiryTimer = clock.setTimeout(watchExpiry, Math.min(left, MAX_TIMER_MS));
  };

  const acceptEnvelope = async (open: EnvelopeOpenFrame) => {
    // Set inside `authorize`, which the handshake calls only after the signature verifies.
    let verified = null as AuthenticatedSession | null;
    try {
      const accepted = await acceptChannel({
        machineKey: pairing.machineKey,
        open,
        authorize: async (input) => {
          verified = await pairing.verifySession(input);
        },
        fresh: async (input) => deps.freshNonce(input),
        now: clock.now(),
      });
      if (closed) return;
      if (!verified) throw new FleetlinkError("session_invalid");
      socket.send(encodeFrame(accepted.accept));
      channel = accepted.channel;
      admit(verified);
    } catch (error) {
      refuse(CLOSE_CODES.unauthorized, error, "envelope_handshake_failed");
    }
  };

  const receive = async (data: unknown) => {
    if (closed) return;
    const frame = typeof data === "string" ? parseFrame(data) : null;
    if (!frame) return connection.close(CLOSE_CODES.badFrame, "bad_frame");
    lastHeard = clock.now();
    let streamFrame: StreamFrame;
    if (admission.kind === "envelope") {
      if (!session) {
        if (frame.t !== "env-open")
          return connection.close(CLOSE_CODES.badFrame, "envelope_required");
        return acceptEnvelope(frame);
      }
      if (frame.t !== "sealed" || !channel)
        return connection.close(CLOSE_CODES.badFrame, "envelope_required");
      try {
        streamFrame = await channel.open(frame);
      } catch (error) {
        return connection.close(
          CLOSE_CODES.badFrame,
          fleetlinkError(error, "envelope_decrypt_failed").code,
        );
      }
    } else if (frame.t === "env-open" || frame.t === "env-accept" || frame.t === "sealed") {
      return connection.close(CLOSE_CODES.badFrame, "bad_frame");
    } else {
      streamFrame = frame;
    }
    if (closed || !session) return;
    switch (streamFrame.t) {
      case "ping":
        return send({ t: "pong", ts: streamFrame.ts });
      case "pong":
        return;
      case "req":
        // Requests run side by side; the inbox only orders decoding.
        void request(streamFrame);
        return;
      default:
        return connection.close(CLOSE_CODES.badFrame, "bad_frame");
    }
  };

  socket.addEventListener("close", cleanup);
  let inbox: Promise<void>;
  if (admission.kind === "ticket") {
    const { ticket } = admission;
    inbox = (async () => {
      try {
        if (!ticket) throw new FleetlinkError("ticket_invalid", "The upgrade carried no ticket.");
        admit(await pairing.consumeTicket(ticket));
      } catch (error) {
        refuse(CLOSE_CODES.unauthorized, error, "ticket_invalid");
      }
    })();
  } else {
    inbox = Promise.resolve();
    handshakeTimer = clock.setTimeout(() => {
      if (!session) refuse(CLOSE_CODES.handshakeTimeout, null, "envelope_handshake_failed");
    }, deps.handshakeTimeoutMs);
  }
  // A missing ticket can close the socket before the endpoint registers it.
  if (closed) return null;
  socket.addEventListener("message", (event) => {
    inbox = inbox.then(() => receive(event.data));
  });
  return connection;
}

/** The recorder's spans for a trace, or none when it has no recorder or throws. */
function spansFor(recorder: SpanRecorder | undefined, traceId: string): readonly Span[] {
  try {
    return recorder?.byTrace(traceId) ?? [];
  } catch {
    // Same rule as recording: `trace.get` answers with what it can read.
    return [];
  }
}

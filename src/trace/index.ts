// Portions derived from T3 Code (https://github.com/pingdotgg/t3code).
// Copyright (c) 2026 T3 Tools Inc. MIT License; see NOTICE.
// fleetlink/trace: W3C trace context, spans and the recorder every layer writes to. Tracing is
// best-effort: nothing here throws into a caller or changes what the caller does.
import { type Clock, systemClock } from "../shared/clock.ts";
import { randomHex } from "../shared/encoding.ts";
import type {
  ActiveSpan,
  Hop,
  Span,
  SpanCode,
  SpanRecorder,
  SpanSink,
  TraceContext,
} from "../shared/trace.ts";

export type {
  ActiveSpan,
  Hop,
  Span,
  SpanCode,
  SpanRecorder,
  SpanSink,
  TraceContext,
} from "../shared/trace.ts";
export { BUILT_IN_METHODS } from "../shared/frames.ts";

/** The built-in request that returns a machine's spans for one trace: params `{ traceId }`, result `{ spans }`. */
export const TRACE_GET_METHOD = "trace.get";

/** A fresh, sampled root context: random 16-byte trace id, random 8-byte span id. */
export function newTrace(): TraceContext {
  return { traceId: randomId(16), spanId: randomId(8), sampled: true };
}

/** An id the W3C spec accepts: random, and not all zero. */
function randomId(bytes: number): string {
  let id = randomHex(bytes);
  while (/^0+$/.test(id)) id = randomHex(bytes);
  return id;
}

/** A context for a new span under `parent`: same trace id and sampling, new span id. */
export function childSpan(parent: TraceContext): TraceContext {
  return { traceId: parent.traceId, spanId: randomId(8), sampled: parent.sampled };
}

/** `00-<traceId>-<spanId>-<01|00>`. */
export function formatTraceparent(context: TraceContext): string {
  return `00-${context.traceId}-${context.spanId}-${context.sampled ? "01" : "00"}`;
}

const TRACEPARENT = /^([0-9a-f]{2})-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})(-.*)?$/;

/** The context in a `traceparent` header or frame field, or null for anything malformed. Never throws. */
export function parseTraceparent(value: string | null | undefined): TraceContext | null {
  if (typeof value !== "string") return null;
  const match = TRACEPARENT.exec(value);
  if (!match) return null;
  const [, version, traceId, spanId, flags, extra] = match;
  // Version 00 has exactly four fields; later versions may append more after a dash. `ff` is never valid.
  if (version === "ff" || (version === "00" && extra !== undefined)) return null;
  if (/^0+$/.test(traceId!) || /^0+$/.test(spanId!)) return null;
  return { traceId: traceId!, spanId: spanId!, sampled: (parseInt(flags!, 16) & 1) === 1 };
}

export interface StartSpanInput {
  /** The span this one runs under. Omit to start a new trace. */
  readonly parent?: TraceContext | null;
  readonly hop: Hop;
  readonly name: string;
  readonly attributes?: Readonly<Record<string, string | number | boolean>>;
  /** Default: the wall time in fractional milliseconds from a monotonic source. */
  readonly clock?: Clock;
}

type Attributes = Readonly<Record<string, string | number | boolean>>;

/**
 * Starts a span. With no recorder the span still has a context to pass on, and `end` records
 * nothing. Never throws. A span under an unsampled parent is not recorded.
 */
export function startSpan(recorder: SpanRecorder | undefined, input: StartSpanInput): ActiveSpan {
  // The system clock counts whole milliseconds; an injected one (a test's) is used as is.
  const clock = input.clock === undefined || input.clock === systemClock ? precise : input.clock;
  const context = input.parent ? childSpan(input.parent) : newTrace();
  const parentId = input.parent?.spanId ?? null;
  const startMs = safeNow(clock, Date.now());
  let attributes: Attributes = { ...input.attributes };
  let finished: Span | undefined;

  return {
    context,
    parentId,
    annotate(more) {
      if (finished === undefined) attributes = { ...attributes, ...more };
    },
    end(code: SpanCode = "ok") {
      if (finished !== undefined) return finished;
      finished = {
        traceId: context.traceId,
        spanId: context.spanId,
        parentId,
        hop: input.hop,
        name: input.name,
        startMs,
        endMs: Math.max(startMs, safeNow(clock, startMs)),
        code,
        ...(Object.keys(attributes).length > 0 ? { attributes } : {}),
      };
      if (context.sampled) {
        try {
          recorder?.record(finished);
        } catch {
          // Tracing never changes what the caller does.
        }
      }
      return finished;
    },
  };
}

// Spans that start in the same millisecond still sort by start: epoch milliseconds with a fraction,
// counted by the monotonic clock from the wall time the page or process started at.
const precise: Pick<Clock, "now"> = {
  now: () => performance.timeOrigin + performance.now(),
};

function safeNow(clock: Pick<Clock, "now">, fallback: number): number {
  try {
    return clock.now();
  } catch {
    return fallback;
  }
}

export interface SpanRecorderOptions {
  /** Gets every finished span, e.g. to print it or ship it as OTLP. Errors it throws are swallowed. */
  readonly sink?: SpanSink;
  /** Spans held for `byTrace`, oldest dropped first. Default 2000. */
  readonly capacity?: number;
}

export function createSpanRecorder(options: SpanRecorderOptions = {}): SpanRecorder {
  const capacity = Math.max(0, Math.floor(options.capacity ?? 2000));
  const byTraceId = new Map<string, Span[]>();
  const order: Span[] = [];
  let head = 0;

  function evictOldest(): void {
    const oldest = order[head++]!;
    const held = byTraceId.get(oldest.traceId)!;
    // Both lists are in end order, so the oldest span overall is the first of its trace.
    held.shift();
    if (held.length === 0) byTraceId.delete(oldest.traceId);
    if (head > 1024 && head * 2 > order.length) {
      order.splice(0, head);
      head = 0;
    }
  }

  return {
    record(span) {
      if (capacity > 0) {
        const held = byTraceId.get(span.traceId);
        if (held) held.push(span);
        else byTraceId.set(span.traceId, [span]);
        order.push(span);
        while (order.length - head > capacity) evictOldest();
      }
      try {
        const result: unknown = options.sink?.(span);
        if (result instanceof Promise) result.catch(() => {});
      } catch {
        // A broken sink must not break the request the span describes.
      }
    },
    byTrace(traceId) {
      return [...(byTraceId.get(traceId) ?? [])];
    },
  };
}

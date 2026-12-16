// fleetlink/trace: W3C trace context, spans and the recorder every layer writes to. Tracing is
// best-effort: nothing here throws into a caller or changes what the caller does.
import type { Clock } from "../shared/clock.ts";
import type { ActiveSpan, Hop, SpanRecorder, SpanSink, TraceContext } from "../shared/trace.ts";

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
  throw new Error("fleetlink: not implemented");
}

/** A context for a new span under `parent`: same trace id and sampling, new span id. */
export function childSpan(parent: TraceContext): TraceContext {
  throw new Error("fleetlink: not implemented");
}

/** `00-<traceId>-<spanId>-<01|00>`. */
export function formatTraceparent(context: TraceContext): string {
  throw new Error("fleetlink: not implemented");
}

/** The context in a `traceparent` header or frame field, or null for anything malformed. Never throws. */
export function parseTraceparent(value: string | null | undefined): TraceContext | null {
  throw new Error("fleetlink: not implemented");
}

export interface StartSpanInput {
  /** The span this one runs under. Omit to start a new trace. */
  readonly parent?: TraceContext | null;
  readonly hop: Hop;
  readonly name: string;
  readonly attributes?: Readonly<Record<string, string | number | boolean>>;
  readonly clock?: Clock;
}

/**
 * Starts a span. With no recorder the span still has a context to pass on, and `end` records
 * nothing. Never throws.
 */
export function startSpan(recorder: SpanRecorder | undefined, input: StartSpanInput): ActiveSpan {
  throw new Error("fleetlink: not implemented");
}

export interface SpanRecorderOptions {
  /** Gets every finished span, e.g. to print it or ship it as OTLP. Errors it throws are swallowed. */
  readonly sink?: SpanSink;
  /** Spans held for `byTrace`, oldest dropped first. Default 2000. */
  readonly capacity?: number;
}

export function createSpanRecorder(options?: SpanRecorderOptions): SpanRecorder {
  throw new Error("fleetlink: not implemented");
}

import type { WireErrorCode } from "./errors.ts";

/** Where a span ran. A request's trace holds one span per hop it crossed. */
export type Hop =
  /** The paired device: route choice, ticket, socket, the request as the caller saw it. */
  | "client"
  /** A route publishing or probing: tailscale serve, cloudflared, the allocator. */
  | "route"
  /** The machine endpoint: authentication, framing, deadline. */
  | "machine"
  /** The host's handler or snapshot function, timed by the machine endpoint. */
  | "handler";

/** W3C trace context: what a `traceparent` header and a frame's `trace` field carry. */
export interface TraceContext {
  /** 32 lowercase hex characters, not all zero. */
  readonly traceId: string;
  /** 16 lowercase hex characters, not all zero. The span this context was taken in. */
  readonly spanId: string;
  readonly sampled: boolean;
}

/** `ok`, or the code the span failed with: the library's or a host's. */
export type SpanCode = "ok" | WireErrorCode;

/** A finished span. Recorders receive spans when they end, never before. */
export interface Span {
  readonly traceId: string;
  readonly spanId: string;
  readonly parentId: string | null;
  readonly hop: Hop;
  /** Dotted and stable, e.g. `client.request`, `machine.ticket`, `handler.send`. */
  readonly name: string;
  /** Epoch milliseconds with a sub-millisecond fraction, so siblings sort by start. */
  readonly startMs: number;
  readonly endMs: number;
  readonly code: SpanCode;
  /** Small facts for a person reading the trace: route id, method, topic, status. Never secrets. */
  readonly attributes?: Readonly<Record<string, string | number | boolean>>;
}

/** Where a recorder hands each finished span. A sink that throws is ignored. */
export type SpanSink = (span: Span) => void;

/**
 * Collects finished spans for one process. Layers take one as their `trace` option; without it they
 * record nothing. Recording never throws into the caller and never changes behaviour.
 */
export interface SpanRecorder {
  record(span: Span): void;
  /** The spans this recorder still holds for a trace, in end order. */
  byTrace(traceId: string): readonly Span[];
}

/** A span in progress, from `startSpan`. */
export interface ActiveSpan {
  /** Context to hand to the next hop, e.g. in a `traceparent` header or a frame's `trace` field. */
  readonly context: TraceContext;
  readonly parentId: string | null;
  /** Adds attributes. Safe to call after `end`, which ignores them. */
  annotate(attributes: Readonly<Record<string, string | number | boolean>>): void;
  /** Ends the span once and records it. Later calls return the first result. */
  end(code?: SpanCode): Span;
}

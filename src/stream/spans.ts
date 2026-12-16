// The endpoint's own span helper. It writes straight to the host's `SpanRecorder`, so recording
// stays best-effort here: a recorder that throws never reaches a request.
import type { Clock } from "../shared/clock.ts";
import { randomHex } from "../shared/encoding.ts";
import type { Hop, Span, SpanCode, SpanRecorder, TraceContext } from "../shared/trace.ts";

type Attributes = Readonly<Record<string, string | number | boolean>>;

const TRACEPARENT = /^00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$/;

export function parseTraceparent(value: string | null | undefined): TraceContext | null {
  const match = value ? TRACEPARENT.exec(value) : null;
  if (!match) return null;
  const [, traceId = "", spanId = "", flags = ""] = match;
  if (/^0+$/.test(traceId) || /^0+$/.test(spanId)) return null;
  return { traceId, spanId, sampled: (Number.parseInt(flags, 16) & 1) === 1 };
}

export function formatTraceparent(context: TraceContext): string {
  return `00-${context.traceId}-${context.spanId}-${context.sampled ? "01" : "00"}`;
}

export interface EndpointSpan {
  readonly context: TraceContext;
  readonly traceparent: string;
  annotate(attributes: Attributes): void;
  end(code?: SpanCode): void;
}

export function startSpan(
  recorder: SpanRecorder | undefined,
  clock: Clock,
  input: { parent: TraceContext | null; hop: Hop; name: string; attributes?: Attributes },
): EndpointSpan {
  const context: TraceContext = {
    traceId: input.parent?.traceId ?? randomHex(16),
    spanId: randomHex(8),
    sampled: input.parent?.sampled ?? true,
  };
  const startMs = clock.now();
  let attributes: Record<string, string | number | boolean> = { ...input.attributes };
  let ended = false;
  return {
    context,
    traceparent: formatTraceparent(context),
    annotate(more) {
      if (!ended) attributes = { ...attributes, ...more };
    },
    end(code = "ok") {
      if (ended) return;
      ended = true;
      const span: Span = {
        traceId: context.traceId,
        spanId: context.spanId,
        parentId: input.parent?.spanId ?? null,
        hop: input.hop,
        name: input.name,
        startMs,
        endMs: clock.now(),
        code,
        ...(Object.keys(attributes).length > 0 ? { attributes } : {}),
      };
      try {
        recorder?.record(span);
      } catch {
        // Tracing never changes behaviour; a broken recorder loses this span and nothing else.
      }
    },
  };
}

/** The recorder's spans for a trace, or none when it has no recorder or throws. */
export function spansFor(recorder: SpanRecorder | undefined, traceId: string): readonly Span[] {
  try {
    return recorder?.byTrace(traceId) ?? [];
  } catch {
    // Same rule as recording: `trace.get` answers with what it can read.
    return [];
  }
}

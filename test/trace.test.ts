import { describe, expect, it } from "vite-plus/test";
import { systemClock, type Clock } from "../src/shared/clock.ts";
import {
  childSpan,
  createSpanRecorder,
  formatTraceparent,
  newTrace,
  parseTraceparent,
  startSpan,
  TRACE_GET_METHOD,
  type Span,
} from "../src/trace/index.ts";
import { BUILT_IN_METHODS } from "../src/shared/frames.ts";

function fakeClock(start = 1_000): Clock & { t: number } {
  const clock = { t: start, now: () => clock.t, setTimeout: () => 0, clearTimeout: () => {} };
  return clock;
}

function span(traceId: string, n: number): Span {
  return {
    traceId,
    spanId: n.toString(16).padStart(16, "0"),
    parentId: null,
    hop: "machine",
    name: `s${n}`,
    startMs: n,
    endMs: n,
    code: "ok",
  };
}

const TRACE_ID = "4bf92f3577b34da6a3ce929d0e0e4736";
const SPAN_ID = "00f067aa0ba902b7";

describe("contexts", () => {
  it("creates random sampled roots with well formed ids", () => {
    const a = newTrace();
    const b = newTrace();
    expect(a.traceId).toMatch(/^[0-9a-f]{32}$/);
    expect(a.spanId).toMatch(/^[0-9a-f]{16}$/);
    expect(a.sampled).toBe(true);
    expect(a.traceId).not.toBe(b.traceId);
    expect(a.spanId).not.toBe(b.spanId);
  });

  it("keeps the trace id and sampling in a child and changes the span id", () => {
    const parent = { traceId: TRACE_ID, spanId: SPAN_ID, sampled: false };
    const child = childSpan(parent);
    expect(child.traceId).toBe(TRACE_ID);
    expect(child.sampled).toBe(false);
    expect(child.spanId).toMatch(/^[0-9a-f]{16}$/);
    expect(child.spanId).not.toBe(SPAN_ID);
  });

  it("names the built-in request", () => {
    expect(TRACE_GET_METHOD).toBe("trace.get");
    expect(BUILT_IN_METHODS.traceGet).toBe(TRACE_GET_METHOD);
  });
});

describe("traceparent", () => {
  it("formats the W3C example", () => {
    expect(formatTraceparent({ traceId: TRACE_ID, spanId: SPAN_ID, sampled: true })).toBe(
      `00-${TRACE_ID}-${SPAN_ID}-01`,
    );
    expect(formatTraceparent({ traceId: TRACE_ID, spanId: SPAN_ID, sampled: false })).toBe(
      `00-${TRACE_ID}-${SPAN_ID}-00`,
    );
  });

  it("round-trips a fresh trace", () => {
    const context = newTrace();
    expect(parseTraceparent(formatTraceparent(context))).toEqual(context);
    const unsampled = { ...context, sampled: false };
    expect(parseTraceparent(formatTraceparent(unsampled))).toEqual(unsampled);
  });

  it("parses the W3C example and reads only the sampled bit of the flags", () => {
    expect(parseTraceparent(`00-${TRACE_ID}-${SPAN_ID}-01`)).toEqual({
      traceId: TRACE_ID,
      spanId: SPAN_ID,
      sampled: true,
    });
    expect(parseTraceparent(`00-${TRACE_ID}-${SPAN_ID}-03`)?.sampled).toBe(true);
    expect(parseTraceparent(`00-${TRACE_ID}-${SPAN_ID}-02`)?.sampled).toBe(false);
  });

  it("accepts a later version that appends fields, never version 00 with extras", () => {
    expect(parseTraceparent(`01-${TRACE_ID}-${SPAN_ID}-01-extra-fields`)).toEqual({
      traceId: TRACE_ID,
      spanId: SPAN_ID,
      sampled: true,
    });
    expect(parseTraceparent(`01-${TRACE_ID}-${SPAN_ID}-01extra`)).toBeNull();
    expect(parseTraceparent(`00-${TRACE_ID}-${SPAN_ID}-01-extra`)).toBeNull();
  });

  it.each([
    ["undefined", undefined],
    ["null", null],
    ["empty", ""],
    ["the version ff", `ff-${TRACE_ID}-${SPAN_ID}-01`],
    ["an all zero trace id", `00-${"0".repeat(32)}-${SPAN_ID}-01`],
    ["an all zero span id", `00-${TRACE_ID}-${"0".repeat(16)}-01`],
    ["a short trace id", `00-${TRACE_ID.slice(1)}-${SPAN_ID}-01`],
    ["a long trace id", `00-${TRACE_ID}0-${SPAN_ID}-01`],
    ["a short span id", `00-${TRACE_ID}-${SPAN_ID.slice(1)}-01`],
    ["a long span id", `00-${TRACE_ID}-${SPAN_ID}0-01`],
    ["uppercase hex", `00-${TRACE_ID.toUpperCase()}-${SPAN_ID}-01`],
    ["uppercase flags", `00-${TRACE_ID}-${SPAN_ID}-0A`],
    ["a non hex digit", `00-${"g".repeat(32)}-${SPAN_ID}-01`],
    ["missing flags", `00-${TRACE_ID}-${SPAN_ID}`],
    ["a one digit flag", `00-${TRACE_ID}-${SPAN_ID}-1`],
    ["a leading space", ` 00-${TRACE_ID}-${SPAN_ID}-01`],
    ["a trailing newline", `00-${TRACE_ID}-${SPAN_ID}-01\n`],
    ["plain text", "hello"],
  ])("returns null for %s", (_name, value) => {
    expect(parseTraceparent(value)).toBeNull();
  });

  it("never throws on a value that is not a string", () => {
    expect(parseTraceparent(5 as never)).toBeNull();
    expect(parseTraceparent({} as never)).toBeNull();
  });
});

describe("startSpan", () => {
  it("records a finished span with its parent, timing and attributes", () => {
    const clock = fakeClock(1_000);
    const recorder = createSpanRecorder();
    const parent = newTrace();
    const active = startSpan(recorder, {
      parent,
      hop: "client",
      name: "client.request",
      attributes: { method: "send" },
      clock,
    });
    expect(active.context.traceId).toBe(parent.traceId);
    expect(active.context.spanId).not.toBe(parent.spanId);
    expect(active.parentId).toBe(parent.spanId);
    active.annotate({ route: "tailscale", retries: 2 });
    clock.t = 1_250;
    const done = active.end("timeout");
    expect(done).toEqual({
      traceId: parent.traceId,
      spanId: active.context.spanId,
      parentId: parent.spanId,
      hop: "client",
      name: "client.request",
      startMs: 1_000,
      endMs: 1_250,
      code: "timeout",
      attributes: { method: "send", route: "tailscale", retries: 2 },
    });
    expect(recorder.byTrace(parent.traceId)).toEqual([done]);
  });

  it("starts a new trace without a parent and omits empty attributes", () => {
    const recorder = createSpanRecorder();
    const active = startSpan(recorder, { hop: "route", name: "route.probe" });
    expect(active.parentId).toBeNull();
    const done = active.end();
    expect(done.code).toBe("ok");
    expect(done).not.toHaveProperty("attributes");
    expect(recorder.byTrace(active.context.traceId)).toEqual([done]);
  });

  it("ends once: later ends and annotations change nothing and record nothing", () => {
    const clock = fakeClock();
    const recorder = createSpanRecorder();
    const active = startSpan(recorder, { hop: "machine", name: "machine.ticket", clock });
    clock.t += 5;
    const first = active.end("ok");
    clock.t += 100;
    active.annotate({ late: true });
    expect(active.end("internal_error")).toBe(first);
    expect(first.code).toBe("ok");
    expect(first.endMs).toBe(1_005);
    expect(first).not.toHaveProperty("attributes");
    expect(recorder.byTrace(first.traceId)).toHaveLength(1);
  });

  it("gives a context and a span without a recorder", () => {
    const active = startSpan(undefined, { hop: "handler", name: "handler.send" });
    expect(parseTraceparent(formatTraceparent(active.context))).toEqual(active.context);
    expect(active.end().name).toBe("handler.send");
  });

  it("never lets the end time precede the start", () => {
    const clock = fakeClock(500);
    const active = startSpan(undefined, { hop: "machine", name: "m", clock });
    clock.t = 400;
    expect(active.end().endMs).toBe(500);
  });

  it("does not record under an unsampled parent but still passes the context on", () => {
    const recorder = createSpanRecorder();
    const parent = { ...newTrace(), sampled: false };
    const active = startSpan(recorder, { parent, hop: "machine", name: "m" });
    expect(active.context.sampled).toBe(false);
    active.end();
    expect(recorder.byTrace(parent.traceId)).toEqual([]);
  });

  it("orders sibling spans started in the same millisecond by their start", () => {
    const parent = newTrace();
    const before = Date.now();
    const started = Array.from({ length: 20 }, (_, n) =>
      startSpan(undefined, { parent, hop: "client", name: `s${n}` }),
    );
    const ended = started.map((active) => active.end());
    const after = Date.now();
    const starts = ended.map((span) => span.startMs);
    expect(starts).toEqual(starts.toSorted((a, b) => a - b));
    expect(new Set(starts).size).toBe(starts.length);
    expect(starts.some((start) => !Number.isInteger(start))).toBe(true);
    for (const span of ended) {
      expect(span.endMs).toBeGreaterThanOrEqual(span.startMs);
      // Anchored to the wall clock; the monotonic source may drift from it by a little.
      expect(span.startMs).toBeGreaterThan(before - 50);
      expect(span.endMs).toBeLessThan(after + 50);
    }
    const viaSystemClock = startSpan(undefined, { hop: "client", name: "s", clock: systemClock });
    expect(Number.isInteger(viaSystemClock.end().startMs)).toBe(false);
  });

  it("does not throw into the caller when the recorder or the clock throws", () => {
    const broken = {
      record: () => {
        throw new Error("recorder down");
      },
      byTrace: () => [],
    };
    const clock: Clock = {
      now: () => {
        throw new Error("clock down");
      },
      setTimeout: () => 0,
      clearTimeout: () => {},
    };
    const active = startSpan(broken, { hop: "machine", name: "m", clock });
    expect(() => active.end("ok")).not.toThrow();
    expect(active.end().code).toBe("ok");
  });
});

describe("createSpanRecorder", () => {
  it("hands each finished span to the sink and keeps it for byTrace in end order", () => {
    const seen: Span[] = [];
    const recorder = createSpanRecorder({ sink: (s) => void seen.push(s) });
    const a = startSpan(recorder, { hop: "client", name: "a" });
    const b = startSpan(recorder, { parent: a.context, hop: "machine", name: "b" });
    const other = startSpan(recorder, { hop: "client", name: "other" });
    const endedB = b.end();
    other.end();
    const endedA = a.end();
    expect(seen.map((s) => s.name)).toEqual(["b", "other", "a"]);
    expect(recorder.byTrace(a.context.traceId)).toEqual([endedB, endedA]);
    expect(recorder.byTrace("f".repeat(32))).toEqual([]);
  });

  it("returns a copy that later spans do not change", () => {
    const recorder = createSpanRecorder();
    recorder.record(span("t", 1));
    const held = recorder.byTrace("t");
    recorder.record(span("t", 2));
    expect(held).toHaveLength(1);
    expect(recorder.byTrace("t")).toHaveLength(2);
  });

  it("a sink that throws does not break end() and the span is still recorded", () => {
    const recorder = createSpanRecorder({
      sink: () => {
        throw new Error("sink down");
      },
    });
    const active = startSpan(recorder, { hop: "machine", name: "m" });
    expect(() => active.end("ok")).not.toThrow();
    expect(recorder.byTrace(active.context.traceId)).toHaveLength(1);
  });

  it("a sink that rejects does not leave an unhandled rejection", async () => {
    const unhandled: unknown[] = [];
    const onUnhandled = (reason: unknown) => unhandled.push(reason);
    process.on("unhandledRejection", onUnhandled);
    try {
      const recorder = createSpanRecorder({
        sink: () => Promise.reject(new Error("async sink down")) as never,
      });
      recorder.record(span("t", 1));
      await new Promise((resolve) => setTimeout(resolve, 10));
      expect(unhandled).toEqual([]);
      expect(recorder.byTrace("t")).toHaveLength(1);
    } finally {
      process.off("unhandledRejection", onUnhandled);
    }
  });

  it("drops the oldest spans first once past capacity, across traces", () => {
    const recorder = createSpanRecorder({ capacity: 3 });
    recorder.record(span("a", 1));
    recorder.record(span("b", 2));
    recorder.record(span("a", 3));
    expect(recorder.byTrace("a").map((s) => s.name)).toEqual(["s1", "s3"]);
    recorder.record(span("b", 4));
    expect(recorder.byTrace("a").map((s) => s.name)).toEqual(["s3"]);
    expect(recorder.byTrace("b").map((s) => s.name)).toEqual(["s2", "s4"]);
    recorder.record(span("c", 5));
    recorder.record(span("c", 6));
    expect(recorder.byTrace("a")).toEqual([]);
    expect(recorder.byTrace("b").map((s) => s.name)).toEqual(["s4"]);
    expect(recorder.byTrace("c").map((s) => s.name)).toEqual(["s5", "s6"]);
  });

  it("holds at most capacity spans after a long run, and the newest are kept", () => {
    const recorder = createSpanRecorder({ capacity: 50 });
    for (let n = 0; n < 5_000; n++) recorder.record(span(`t${n % 7}`, n));
    const newest = Array.from({ length: 50 }, (_, i) => 4_950 + i);
    for (let i = 0; i < 7; i++) {
      expect(recorder.byTrace(`t${i}`).map((s) => s.startMs)).toEqual(
        newest.filter((n) => n % 7 === i),
      );
    }
  });

  it("holds nothing at capacity 0 but still calls the sink", () => {
    const seen: Span[] = [];
    const recorder = createSpanRecorder({ capacity: 0, sink: (s) => void seen.push(s) });
    recorder.record(span("t", 1));
    expect(recorder.byTrace("t")).toEqual([]);
    expect(seen).toHaveLength(1);
  });

  it("defaults to 2000 spans", () => {
    const recorder = createSpanRecorder();
    for (let n = 0; n < 2_100; n++) recorder.record(span("t", n));
    const held = recorder.byTrace("t");
    expect(held).toHaveLength(2_000);
    expect(held[0]!.startMs).toBe(100);
  });
});

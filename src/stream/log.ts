// Portions derived from T3 Code (https://github.com/pingdotgg/t3code).
// Copyright (c) 2026 T3 Tools Inc. MIT License; see NOTICE.
import { type Clock, systemClock } from "../shared/clock.ts";
import { randomToken } from "../shared/encoding.ts";
import type { TraceContext } from "../shared/trace.ts";
import { DEFAULTS } from "../shared/wire.ts";
import { formatTraceparent } from "../trace/index.ts";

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

interface Topic {
  head: number;
  /** Ring of the last `capacity` events; `events[0]` has seq `head - events.length + 1`. */
  events: LoggedEvent[];
  listeners: Set<(event: LoggedEvent) => void>;
}

export function createEventLog(options: EventLogOptions = {}): EventLog {
  const capacity = options.capacity ?? DEFAULTS.logCapacity;
  if (!Number.isSafeInteger(capacity) || capacity < 1)
    throw new RangeError("fleetlink: capacity must be a positive integer.");
  const clock = options.clock ?? systemClock;
  const topics = new Map<string, Topic>();

  const topicOf = (name: string): Topic => {
    let topic = topics.get(name);
    if (!topic) {
      topic = { head: 0, events: [], listeners: new Set() };
      topics.set(name, topic);
    }
    return topic;
  };
  const oldestOf = (topic: Topic | undefined) => (topic ? topic.head - topic.events.length + 1 : 1);

  return {
    epoch: randomToken(16),
    append(name, data, appendOptions) {
      const topic = topicOf(name);
      const event: LoggedEvent = {
        topic: name,
        seq: topic.head + 1,
        data,
        at: clock.now(),
        trace: appendOptions?.trace ? formatTraceparent(appendOptions.trace) : null,
      };
      topic.head = event.seq;
      topic.events.push(event);
      if (topic.events.length > capacity) topic.events.shift();
      for (const listener of topic.listeners) listener(event);
      return event;
    },
    head: (name) => topics.get(name)?.head ?? 0,
    oldest: (name) => oldestOf(topics.get(name)),
    read(name, after) {
      const topic = topics.get(name);
      const head = topic?.head ?? 0;
      const oldest = oldestOf(topic);
      // A cursor right before the oldest held event still has nothing missing.
      if (!Number.isSafeInteger(after) || after < oldest - 1 || after > head)
        return { kind: "gap", oldest, head };
      return { kind: "events", events: topic ? topic.events.slice(after - oldest + 1) : [] };
    },
    subscribe(name, listener) {
      const topic = topicOf(name);
      topic.listeners.add(listener);
      return () => topic.listeners.delete(listener);
    },
  };
}

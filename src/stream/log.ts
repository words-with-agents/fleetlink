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
  /** Idle topics (no subscribers) whose replay events stay in memory. Default `DEFAULTS.logIdleTopics` (32). */
  readonly maxIdleTopics?: number;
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
  /** Sequence just before `events[0]`, reset to `head` when idle events are evicted. */
  base: number;
  /** Sequence numbers start at `base + 1`, so `seq` occupies `(seq - 1 - base) % capacity`. */
  events: LoggedEvent[];
  notifying: boolean;
  pending: LoggedEvent[] | undefined;
  /** Last sequence already appended when each listener joined. */
  listeners: Map<(event: LoggedEvent) => void, { after: number }>;
}

export function createEventLog(options: EventLogOptions = {}): EventLog {
  const capacity = options.capacity ?? DEFAULTS.logCapacity;
  if (!Number.isSafeInteger(capacity) || capacity < 1)
    throw new RangeError("fleetlink: capacity must be a positive integer.");
  const maxIdleTopics = options.maxIdleTopics ?? DEFAULTS.logIdleTopics;
  if (!Number.isSafeInteger(maxIdleTopics) || maxIdleTopics < 0)
    throw new RangeError("fleetlink: maxIdleTopics must be a non-negative integer.");
  const clock = options.clock ?? systemClock;
  const topics = new Map<string, Topic>();
  /** Topics with no listeners and buffered events, oldest idle first. */
  const idle = new Set<string>();

  const topicOf = (name: string): Topic => {
    let topic = topics.get(name);
    if (!topic) {
      topic = {
        head: 0,
        base: 0,
        events: [],
        notifying: false,
        pending: undefined,
        listeners: new Map(),
      };
      topics.set(name, topic);
    }
    return topic;
  };
  const oldestOf = (topic: Topic | undefined) => (topic ? topic.head - topic.events.length + 1 : 1);
  const evictIdle = () => {
    while (idle.size > maxIdleTopics) {
      const oldest = idle.values().next().value;
      if (oldest === undefined) break;
      idle.delete(oldest);
      const topic = topics.get(oldest);
      if (!topic || topic.listeners.size > 0) continue;
      topic.events = [];
      topic.base = topic.head;
    }
  };
  const touchIdle = (name: string, topic: Topic) => {
    if (topic.listeners.size > 0 || topic.events.length === 0) return;
    idle.delete(name);
    idle.add(name);
    evictIdle();
  };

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
      if (topic.listeners.size === 0 && maxIdleTopics === 0) {
        topic.base = event.seq;
        return event;
      }
      topic.events[(event.seq - 1 - topic.base) % capacity] = event;
      if (!topic.listeners.size) {
        touchIdle(name, topic);
        return event;
      }
      // A listener can append again before the others have seen this event.
      if (topic.notifying) {
        (topic.pending ??= []).push(event);
        return event;
      }
      topic.notifying = true;
      try {
        let next: LoggedEvent | undefined = event;
        let index = 0;
        let failed = false;
        let firstError: unknown;
        while (next) {
          for (const [listener, { after }] of topic.listeners) {
            if (next.seq <= after) continue;
            try {
              listener(next);
            } catch (error) {
              // Finish delivery before propagating a failure so queued events aren't lost.
              if (!failed) firstError = error;
              failed = true;
            }
          }
          next = topic.pending?.[index++];
        }
        if (failed) throw firstError;
      } finally {
        topic.notifying = false;
        topic.pending = undefined;
      }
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
      if (!topic || after === head) {
        if (topic && idle.delete(name)) idle.add(name);
        return { kind: "events", events: [] };
      }
      if (idle.delete(name)) idle.add(name);
      const start = (after - topic.base) % capacity;
      const end = start + (head - after);
      const events = topic.events.slice(start, end);
      return {
        kind: "events",
        events: end > capacity ? events.concat(topic.events.slice(0, end - capacity)) : events,
      };
    },
    subscribe(name, listener) {
      const topic = topicOf(name);
      idle.delete(name);
      const joined = topic.listeners.get(listener) ?? { after: topic.head };
      topic.listeners.set(listener, joined);
      return () => {
        if (topic.listeners.get(listener) !== joined) return;
        topic.listeners.delete(listener);
        if (topic.head === 0 && topic.listeners.size === 0) {
          topics.delete(name);
          idle.delete(name);
        } else if (topic.listeners.size === 0 && topic.events.length > 0) {
          touchIdle(name, topic);
        }
      };
    },
  };
}

/**
 * Ordered async pipeline with bounded concurrency. Items enter `start` in FIFO order, at most
 * `concurrency` run side by side, and results reach `onResult` in the same order. `stop()` drops
 * queued work immediately and ignores any remaining in-flight settlements.
 */
export interface OrderedPipeline<T> {
  push(item: T): void;
  stop(): void;
}

type Slot<R> =
  | { settled: false }
  | { settled: true; ok: true; value: R }
  | { settled: true; ok: false; error: unknown };

export function createOrderedPipeline<T, R>(
  concurrency: number,
  start: (item: T) => Promise<R>,
  onResult: (result: R) => void,
  onError: (error: unknown) => void,
): OrderedPipeline<T> {
  let queue: (T | undefined)[] = [];
  let qHead = 0;
  let inFlight: (Slot<R> | undefined)[] = [];
  let fHead = 0;
  let stopped = false;
  let flushing = false;
  let pumping = false;

  const compactQueue = () => {
    if (qHead === queue.length) {
      queue.length = 0;
      qHead = 0;
    } else if (qHead > 64 && qHead * 2 > queue.length) {
      queue = queue.slice(qHead);
      qHead = 0;
    }
  };

  const compactFlight = () => {
    if (fHead === inFlight.length) {
      inFlight.length = 0;
      fHead = 0;
    } else if (fHead > 64 && fHead * 2 > inFlight.length) {
      inFlight = inFlight.slice(fHead);
      fHead = 0;
    }
  };

  const stop = () => {
    if (stopped) return;
    stopped = true;
    queue = [];
    qHead = 0;
    inFlight = [];
    fHead = 0;
  };

  const pump = () => {
    if (pumping || stopped) return;
    pumping = true;
    try {
      while (!stopped && inFlight.length - fHead < concurrency && qHead < queue.length) {
        // Only consumed indices below qHead have been cleared.
        const item = queue[qHead]!;
        queue[qHead++] = undefined;
        compactQueue();
        const slot: Slot<R> = { settled: false };
        inFlight.push(slot);
        let promise: Promise<R>;
        try {
          promise = start(item);
        } catch (error) {
          Object.assign(slot, { settled: true, ok: false, error });
          flush();
          return;
        }
        promise.then(
          (value) => {
            if (stopped) return;
            Object.assign(slot, { settled: true, ok: true, value });
            flush();
          },
          (error: unknown) => {
            if (stopped) return;
            Object.assign(slot, { settled: true, ok: false, error });
            flush();
          },
        );
      }
    } finally {
      pumping = false;
    }
  };

  const flush = () => {
    if (flushing || stopped) return;
    flushing = true;
    try {
      while (!stopped && fHead < inFlight.length) {
        const slot = inFlight[fHead]!;
        if (!slot.settled) break;
        inFlight[fHead++] = undefined;
        compactFlight();
        if (!slot.ok) throw slot.error;
        onResult(slot.value);
      }
    } catch (error) {
      stop();
      onError(error);
      return;
    } finally {
      flushing = false;
    }
    pump();
  };

  return {
    push(item) {
      if (stopped) return;
      queue.push(item);
      pump();
    },
    stop,
  };
}

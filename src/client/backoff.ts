// Portions derived from T3 Code (https://github.com/pingdotgg/t3code).
// Copyright (c) 2026 T3 Tools Inc. MIT License; see NOTICE.
import type { BackoffOptions, WakeupSource } from "./types.ts";

/**
 * The wait before retry number `failures` (0 for the first): `initialMs · factor^failures`, capped
 * at `maxMs`, less a random part of up to `jitter` of it so devices that dropped together spread out.
 */
export function backoffDelay(
  failures: number,
  options: BackoffOptions = {},
  random: () => number = Math.random,
): number {
  const initial = options.initialMs ?? 500;
  const max = options.maxMs ?? 30_000;
  const factor = options.factor ?? 2;
  const jitter = Math.min(1, Math.max(0, options.jitter ?? 0.2));
  const base = Math.min(max, initial * factor ** failures);
  return Math.round(base * (1 - jitter * random()));
}

interface Listenable {
  addEventListener(type: string, listener: () => void): void;
  removeEventListener(type: string, listener: () => void): void;
}

/**
 * The browser's wake-ups: `online`, and `visibilitychange` to visible, the signals T3 Code's
 * `application-active` maps to. Listens to nothing where there is no window or document.
 */
export const browserWakeups: WakeupSource = (wake) => {
  const target = globalThis as Partial<Listenable>;
  const page = (globalThis as { document?: Listenable & { readonly visibilityState: string } })
    .document;
  const onVisible = () => {
    if (page?.visibilityState === "visible") wake();
  };
  target.addEventListener?.("online", wake);
  page?.addEventListener("visibilitychange", onVisible);
  return () => {
    target.removeEventListener?.("online", wake);
    page?.removeEventListener("visibilitychange", onVisible);
  };
};

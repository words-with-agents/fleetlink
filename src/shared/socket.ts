/**
 * The part of a WebSocket both ends use. The global `WebSocket` (browsers, Node 22+, Workers,
 * Deno, Bun) fits it, as does a server-side socket from `WebSocketPair` or `Deno.upgradeWebSocket`.
 */
export interface WebSocketLike {
  /** 0 connecting, 1 open, 2 closing, 3 closed. */
  readonly readyState: number;
  send(data: string): void;
  close(code?: number, reason?: string): void;
  addEventListener(type: "open", listener: () => void): void;
  addEventListener(type: "message", listener: (event: { readonly data: unknown }) => void): void;
  addEventListener(
    type: "close",
    listener: (event: { readonly code: number; readonly reason: string }) => void,
  ): void;
  addEventListener(type: "error", listener: () => void): void;
}

/** How the client opens sockets. Default: the global `WebSocket`. */
export type WebSocketConstructor = new (url: string) => WebSocketLike;

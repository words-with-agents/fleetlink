// Stub check until L4 lands.
import { expect, it } from "vite-plus/test";
import { connect, type WebSocketConstructor } from "../src/stream/index.ts";

// The global WebSocket must satisfy the interface the client opens sockets through.
export const globalSocket: WebSocketConstructor = WebSocket;

it("is not implemented yet", () => {
  expect(() => connect({} as never)).toThrow("fleetlink: not implemented");
});

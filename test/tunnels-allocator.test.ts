// Stub check until L9 lands.
import { expect, it } from "vite-plus/test";
import { memoryTunnelStore } from "../src/tunnels/index.ts";

it("is not implemented yet", () => {
  expect(() => memoryTunnelStore()).toThrow("fleetlink: not implemented");
});

// Stub check until L2 lands.
import { expect, it } from "vite-plus/test";
import { memoryPairingStore } from "../src/pairing/index.ts";

it("is not implemented yet", () => {
  expect(() => memoryPairingStore()).toThrow("fleetlink: not implemented");
});

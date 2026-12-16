// Stub check until L1 lands: replace with T3 Code's cases and RFC 7638 / RFC 9449 vectors.
import { expect, it } from "vite-plus/test";
import { createKeyPair } from "../src/identity/index.ts";

it("is not implemented yet", () => {
  expect(() => createKeyPair()).toThrow("fleetlink: not implemented");
});

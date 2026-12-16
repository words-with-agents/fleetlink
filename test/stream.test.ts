// Stub check until L3 lands.
import { expect, it } from "vite-plus/test";
import { createEventLog } from "../src/stream/index.ts";

it("is not implemented yet", () => {
  expect(() => createEventLog()).toThrow("fleetlink: not implemented");
});

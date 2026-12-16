// Stub check until L6 lands.
import { expect, it } from "vite-plus/test";
import { newTrace } from "../src/trace/index.ts";

it("is not implemented yet", () => {
  expect(() => newTrace()).toThrow("fleetlink: not implemented");
});

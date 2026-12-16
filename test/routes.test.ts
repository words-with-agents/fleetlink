// Stub check until L5 lands.
import { expect, it } from "vite-plus/test";
import { loopbackRoute } from "../src/routes/index.ts";

it("is not implemented yet", () => {
  expect(() => loopbackRoute()).toThrow("fleetlink: not implemented");
});

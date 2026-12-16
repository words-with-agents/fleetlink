// Stub check until L8 lands.
import { expect, it } from "vite-plus/test";
import { cloudflaredAsset } from "../src/tunnels/index.ts";

it("is not implemented yet", () => {
  expect(() => cloudflaredAsset("linux", "x64")).toThrow("fleetlink: not implemented");
});

// Stub check until L1 lands.
import { expect, it } from "vite-plus/test";
import { readPairingLink } from "../src/pairing/index.ts";

it("is not implemented yet", () => {
  expect(() => readPairingLink("https://app.example/pair")).toThrow("fleetlink: not implemented");
});

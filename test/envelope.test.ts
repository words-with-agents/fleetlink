// Stub check until L7 lands.
import { expect, it } from "vite-plus/test";
import { openSealed } from "../src/envelope/index.ts";

it("is not implemented yet", () => {
  const box = { v: 1, epk: { kty: "EC", crv: "P-256", x: "x", y: "y" }, iv: "", ct: "" } as const;
  expect(() => openSealed({} as never, box)).toThrow("fleetlink: not implemented");
});

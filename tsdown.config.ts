// ESM with types, one entry per subpath export, and publint on the result. One file per source
// module, so a bundler that takes one function from an entry loads only the modules it needs.
// Platform "neutral": identity, pairing, envelope, trace and the client run in browsers and Workers
// too. Node-only modules (the WebSocket server, cloudflared, tailscale) import `node:*` lazily.
import { defineConfig, type UserConfig } from "tsdown";

const config: UserConfig = defineConfig({
  entry: {
    index: "src/index.ts",
    "identity/index": "src/identity/index.ts",
    "pairing/index": "src/pairing/index.ts",
    "routes/index": "src/routes/index.ts",
    "stream/index": "src/stream/index.ts",
    "envelope/index": "src/envelope/index.ts",
    "tunnels/index": "src/tunnels/index.ts",
    "trace/index": "src/trace/index.ts",
  },
  unbundle: true,
  platform: "neutral",
  format: ["esm"],
  fixedExtension: true,
  dts: true,
  clean: true,
  publint: true,
});

export default config;

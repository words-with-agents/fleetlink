// `pnpm e2e [--route=<id>]`: per route, start a machine endpoint, pair a client from a one-time link,
// open the stream, cut and restore the connection, and send a request (see CONTRACT.md, "The check").
// Routes register here as L10 implements them: loopback, tailscale, quick-tunnel, allocator.
import { parseArgs } from "node:util";

type RouteCheck = () => Promise<void>;

const checks: Record<string, RouteCheck> = {};

const { values } = parseArgs({ options: { route: { type: "string" } }, strict: true });
const ids = values.route === undefined ? Object.keys(checks) : [values.route];

if (Object.keys(checks).length === 0) {
  console.log("no routes implemented");
  process.exit(0);
}

for (const id of ids) {
  const check = checks[id];
  if (!check) {
    console.error(`unknown route: ${id} (known: ${Object.keys(checks).join(", ")})`);
    process.exit(2);
  }
  await check();
  console.log(`ok ${id}`);
}

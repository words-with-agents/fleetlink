#!/usr/bin/env node
// Plays `cloudflared tunnel --url <origin>` for `pnpm e2e --route=third-party`: it announces a quick
// tunnel name and a connection, then runs until stopped. The runner sends that name's traffic to its
// recording proxy instead of Cloudflare.
process.stderr.write(
  "INF |  https://fleetlink-e2e.trycloudflare.com  |\nINF Registered tunnel connection connIndex=0\n",
);
process.on("SIGTERM", () => process.exit(0));
setInterval(() => {}, 60_000);

# fleetlink

Connect a browser or Node device to a machine, using a WebCrypto encrypted envelope over third-party relays.

- TypeScript, WebCrypto only, zero runtime dependencies and browser-safe device entries.
- Your app supplies the pairing page and credential storage.

Pre-release `0.0.1` (API can change). Machines require Node.js 22.20+.

## Pair over loopback

Start an npm project with `{}` in `package.json`.

1. Install `fleetlink`.

```sh
npm install fleetlink
```

2. Save `hello.mjs`. A route reaches a machine (loopback stays local). Redeeming an in-memory one-time grant creates a key-bound session with its scopes. Default storage is in memory, and both `close()` calls stop listeners, reconnects and pending requests.

```js
import { createKeyPair } from "fleetlink/identity";
import { createPairingAuthority, redeemPairing } from "fleetlink/pairing";
import { loopbackRoute } from "fleetlink/routes";
import { connect, createEventLog, createMachineEndpoint } from "fleetlink/stream";

const pairing = await createPairingAuthority({ machineKey: await createKeyPair() });
const endpoint = createMachineEndpoint({
  pairing,
  log: createEventLog(),
  snapshot: () => ({ data: [] }),
  handlers: { echo: (text) => text },
  scopesFor: () => ["echo"],
});
const listener = await endpoint.listen();
const route = loopbackRoute();
const { endpoint: address } = await route.publish(listener.origin);
endpoint.setEndpoints([address]);
const grant = await pairing.createGrant({ scopes: ["echo"] });
const target = {
  v: 1,
  endpoints: [address],
  machineThumbprint: pairing.machineThumbprint,
  secret: grant.secret,
};
const key = await createKeyPair();
const routes = [route];
const credential = await redeemPairing({ target, key, routes });
const connection = connect({ credential, key, routes });
try {
  console.log(await connection.request("echo", "hello"));
} finally {
  connection.close();
  await endpoint.close();
}
```

3. Run it.

```sh
node hello.mjs
```

4. Check the output.

```text [Output]
hello
```

Next: split the server in [Machine](#machine) and client in [Browser](#browser).

```text
Run only the local loopback hello.mjs example in https://github.com/words-with-agents/fleetlink#readme and show its output without printing any pairing link or credential.
```

## Machine

Run one process per `pairing.json`. Use `loadMachineKey` (creates if absent) and `filePairingStore` for grants, sessions and unexpired proofs. Default `endpoint.listen()` opens a private free-port loopback listener. Call `setEndpoints` after publishing and on route changes. Set `allowedOrigins` for CORS, while `scopesFor` enforces access (naming `read` does not restrict `send`).

```ts
import {
  buildPairingLink,
  createPairingAuthority,
  filePairingStore,
  loadMachineKey,
} from "fleetlink/pairing";
import { loopbackRoute } from "fleetlink/routes";
import { createEventLog, createMachineEndpoint } from "fleetlink/stream";

const pairing = await createPairingAuthority({
  machineKey: await loadMachineKey("./state/machine-key.json"),
  store: await filePairingStore("./state/pairing.json"),
});
const log = createEventLog();
const endpoint = createMachineEndpoint({
  pairing,
  log,
  snapshot: (topic) => ({ data: { topic, messages: [] } }),
  handlers: {
    send: (params) => ({ seq: log.append("chat", params).seq }),
  },
  scopesFor: () => ["read"],
  allowedOrigins: ["https://app.example"],
});
const listener = await endpoint.listen();

// To reach it from elsewhere: tailscaleRoute() from fleetlink/routes,
// or quickTunnelRoute({ cloudflared }) from fleetlink/tunnels with endpoint.listen({ exposure: "public" }).
const route = loopbackRoute();
const published = await route.publish!(listener.origin);
endpoint.setEndpoints([published.endpoint]);

const grant = await pairing.createGrant({ scopes: ["read"], label: "phone" });
const link = buildPairingLink({
  base: "https://app.example/pair",
  payload: {
    v: 1,
    endpoints: [published.endpoint],
    machineThumbprint: pairing.machineThumbprint,
    secret: grant.secret,
  },
});
console.log(`Open on the device: ${link}`);
```

The `buildPairingLink` fragment holds v1 endpoints, thumbprint, one-use secret and optional label. Protect that link.

## Browser

Supply your page and origin for `https://app.example/pair`. Reuse the P-256 `key` and `credential` (session ID, token, expiry, scopes, machine identity, endpoints, optional label) to reconnect. Device-only `tunnelRoute("quick-tunnel")` probes tunnels, and `connect` starts immediately.

```ts
import { createKeyPair } from "fleetlink/identity";
import { redeemPairing } from "fleetlink/pairing";
import { loopbackRoute, tailscaleRoute, tunnelRoute } from "fleetlink/routes";
import { connect, type StreamMessage } from "fleetlink/stream";

const routes = [loopbackRoute(), tailscaleRoute(), tunnelRoute("quick-tunnel")];
const key = await createKeyPair();
const credential = await redeemPairing({ target: location.href, key, routes });

const connection = connect({ key, credential, routes });
const messages: StreamMessage[] = [];
connection.subscribe("chat", (message) => messages.push(message));
await connection.request("send", { text: "hello" });
```

In Node, `test/readme.test.ts` injects `location.href` to run both blocks and check the link, snapshot and `chat` event.

Chrome may prompt before public pages reach private networks. Non-envelope routes give `prompt` at least `30000` ms after querying (or a longer timeout). Changes restart the `2500` ms default. Call `await networkPermission(endpoint.httpUrl)` for `granted`, `denied`, `prompt` or `null`.

## Security model

- **Replay and tracing:** Logs retain `1000` events per topic by default. Reconnects replay after a valid cursor, sending a `gap` then snapshot on out-of-range cursors or bad epochs. Traces propagate without a recorder. Pass handler traces to `log.append` to link hops.
- **Keys and revocation:** Devices reject machine thumbprint mismatches. New keys are non-extractable unless `extractable: true` or imported as private JWK. Private sockets spend a one-time ticket obtained via token and key-bound DPoP proof. Session revocation closes sockets with `session_revoked`, and revoking a grant revokes its sessions.
- **Envelopes and logs:** Public listeners expose no tickets. Redemption seals grants and proofs to the machine key. Signed ephemeral ECDH derives AES-256-GCM keys (HKDF-SHA256) with per-direction counters. Altered, replayed or reordered frames close connections, and dropped frames surface on the next frame. Keep secrets out of logs, span attributes (preserved) and host errors (sent unchanged).

## Entries

Wire protocol v1 is in [`CONTRACT.md`](https://github.com/words-with-agents/fleetlink/blob/main/CONTRACT.md).

| Import               | Purpose and Node-only APIs                                                              |
| -------------------- | --------------------------------------------------------------------------------------- |
| `fleetlink/stream`   | Event log, endpoint, `connect` (Node: `listen`, `handleUpgrade`)                        |
| `fleetlink/pairing`  | Links, grants, sessions, `redeemPairing` (Node: `filePairingStore`, `loadMachineKey`)   |
| `fleetlink/routes`   | Loopback, Tailscale, device tunnels, selection (Node: `tailscaleRoute().publish` + CLI) |
| `fleetlink/identity` | Key pairs, thumbprints, DPoP proofs                                                     |
| `fleetlink/trace`    | Trace contexts, W3C `traceparent`, spans                                                |
| `fleetlink/envelope` | Encrypted channel                                                                       |
| `fleetlink/tunnels`  | Node only: `cloudflared`, tunnel publishing, managed allocator                          |
| `fleetlink`          | Shared types, constants, `FleetlinkError`                                               |

## Routes

Tunnels require `endpoint.listen({ exposure: "public" })` as probes reject private envelope listeners. Tailscale needs a running, logged-in node with MagicDNS, HTTPS and Serve.

| Route            | Reach                                        | TLS and visible metadata                                                                                             |
| ---------------- | -------------------------------------------- | -------------------------------------------------------------------------------------------------------------------- |
| `loopback`       | Same machine                                 | Plain `http`/`ws`                                                                                                    |
| `tailscale`      | Your tailnet                                 | WireGuard, TLS ends on machine (`https`/`wss`)                                                                       |
| `quick-tunnel`   | Anywhere (`*.trycloudflare.com`, no account) | Cloudflare ends TLS, sees request lines (trace), handshake, session ID, sizes, timing (data, secrets, tokens sealed) |
| `managed-tunnel` | Anywhere (your Cloudflare base domain)       | Same as `quick-tunnel`                                                                                               |

## Status

Cryptography has had no external review.

| Area            | State                                                                                                            |
| --------------- | ---------------------------------------------------------------------------------------------------------------- |
| Core, loopback  | CI unit tests and `pnpm e2e --route=loopback` (pairing, replay, restart, ticket/proof replay, deadline, tracing) |
| Envelope        | CI unit tests and `pnpm e2e --route=third-party` (recording proxy verifies hidden secrets)                       |
| Quick tunnels   | Fake `cloudflared` unit tests, manual `pnpm e2e --route=quick-tunnel`                                            |
| Managed tunnels | Fake Cloudflare API tests, manual `pnpm e2e --route=managed-tunnel` (needs account)                              |
| Tailscale       | Fake CLI tests, manual `pnpm e2e --route=tailscale` (checks live Serve)                                          |

## Credits

Parts of fleetlink are derived from [T3 Code](https://github.com/pingdotgg/t3code), Copyright (c) 2026 T3 Tools Inc., under the MIT License. The `NOTICE` file lists the derived files and what each takes from it.

## License

MIT

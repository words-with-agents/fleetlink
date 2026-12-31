# fleetlink

Connect a browser or Node device to a machine, using a WebCrypto encrypted envelope over third-party relays.

- TypeScript, WebCrypto only, zero runtime dependencies and browser-safe device entries.
- Your app supplies the pairing page and credential storage.

Pre-release `0.0.1` (API can change). Node.js requires 22.20+.

## Pair over loopback

Start an npm project with `{}` in `package.json`.

1. Install `fleetlink`.

```sh
npm install fleetlink
```

2. Save `hello.mjs`. A route reaches a machine (loopback stays local). Redeeming a one-use grant binds its scopes (permissions) to a device-key session. Pairing defaults to memory. `connection.close()` stops retries and rejects pending requests. `endpoint.close()` stops listeners and sockets.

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

Run one process per `pairing.json`. `loadMachineKey` creates missing keys. `filePairingStore` persists grants, sessions and unexpired ticket proofs. `listen()` defaults to private loopback on a free port. Call `setEndpoints` after publication and changes, before private probes. Set `allowedOrigins` for CORS. `scopesFor` requires every returned scope. Here `read` permits `send`.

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
const published = await route.publish(listener.origin);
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

Protect the link. Its v1 fragment carries endpoints, machine thumbprint, one-use secret and optional machine label.

## Browser

Supply the page and origin for `https://app.example/pair`. Reuse the P-256 key and valid credential (session ID, token, expiry, scopes, machine identity, endpoints, optional machine label). Save `onEndpoints` updates. Device-only `tunnelRoute("quick-tunnel")` probes. `connect` starts immediately.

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

`test/readme.test.ts` injects the link as `location.href` in Node, checking snapshot and event.

Chrome may prompt on public-to-private requests. Import `networkPermission` from `fleetlink/routes`. `(await networkPermission(credential.endpoints[0].httpUrl))?.state` gives `granted`, `denied` or `prompt`. `networkPermission` returns `null` if unavailable. Non-envelope probes allow `prompt` at least `30000` ms after querying. Changes restart the configured timeout (default `2500` ms).

## Security model

- **Replay and tracing:** By default, subscribed topics and 32 recently used idle topics (`maxIdleTopics`) retain up to 1000 events each. Reconnects replay after the cursor. Out-of-range sequences or positive sequences with missing/mismatched epochs trigger `gap` then snapshot. Traces propagate without a recorder. Pass handler traces to `log.append` to link hops.
- **Keys and revocation:** Devices reject machine thumbprint mismatches. New keys are non-extractable unless `extractable: true` or imported as private JWK. Private sockets spend a one-use ticket via token and key-bound DPoP proof. Session revocation closes sockets with `session_revoked`, and revoking a grant revokes its sessions.
- **Envelopes and logs:** Public listeners expose no tickets. Public redemption seals grants and proofs to the machine key and seals replies. Signed ephemeral ECDH derives AES-256-GCM keys (HKDF-SHA256) with per-direction counters. Altered, replayed or reordered frames close connections, and dropped frames surface on the next frame. Keep secrets out of logs, span attributes (preserved) and host errors (sent unchanged).

## Entries

Wire protocol v1 is in [`CONTRACT.md`](https://github.com/words-with-agents/fleetlink/blob/main/CONTRACT.md).

| Import               | Purpose (Node-only APIs)                                                                |
| -------------------- | --------------------------------------------------------------------------------------- |
| `fleetlink/stream`   | Event log, endpoint, `connect` (Node: `listen`, `handleUpgrade`)                        |
| `fleetlink/pairing`  | Links, grants, sessions, `redeemPairing` (Node: `filePairingStore`, `loadMachineKey`)   |
| `fleetlink/routes`   | Loopback, Tailscale, device tunnels, selection (Node: `tailscaleRoute().publish` + CLI) |
| `fleetlink/identity` | Key pairs, thumbprints, DPoP proofs                                                     |
| `fleetlink/trace`    | Trace contexts, W3C `traceparent`, spans                                                |
| `fleetlink/envelope` | Encrypted channel                                                                       |
| `fleetlink/tunnels`  | Node: `cloudflared`, tunnel publishing, managed allocator                               |
| `fleetlink`          | Shared types, constants, `FleetlinkError`                                               |

## Routes

Tunnels require `endpoint.listen({ exposure: "public" })`. Envelope route probes reject private listeners. Run Tailscale logged in with MagicDNS, HTTPS and Serve.

| Route            | Reach                                        | TLS and visible metadata                                                                                             |
| ---------------- | -------------------------------------------- | -------------------------------------------------------------------------------------------------------------------- |
| `loopback`       | Same machine                                 | Plain `http`/`ws`                                                                                                    |
| `tailscale`      | Your tailnet                                 | WireGuard, TLS ends on machine (`https`/`wss`)                                                                       |
| `quick-tunnel`   | Anywhere (`*.trycloudflare.com`, no account) | Cloudflare ends TLS, sees request lines (trace), handshake, session ID, sizes, timing (data, secrets, tokens sealed) |
| `managed-tunnel` | Anywhere (your Cloudflare domain)            | Same                                                                                                                 |

The allocator in `fleetlink/tunnels` is a piece you run yourself, with your own Cloudflare account and API token. It is not a shared service, and fleetlink never creates a tunnel for you. Without it, make the tunnel in your own account and give `managedTunnelRoute` its hostname and connector token. The tunnel's ingress must already point at the origin you publish:

```ts
import { managedTunnelRoute } from "fleetlink/tunnels";

const route = managedTunnelRoute({
  cloudflared,
  hostname: "tunnel.example",
  connectorToken: process.env.TUNNEL_TOKEN!,
});
```

## Status

No external crypto review. Run e2e in a source checkout.

| Area            | State                                                                                                                                                                                           |
| --------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Core, loopback  | CI unit tests, `pnpm e2e --route=loopback` (pairing, replay, restart, ticket/proof replay, deadline, tracing)                                                                                   |
| Envelope        | CI unit tests, `pnpm e2e --route=third-party` (recording proxy verifies hidden secrets)                                                                                                         |
| Quick tunnels   | Fake `cloudflared` tests, manual `pnpm e2e --route=quick-tunnel`                                                                                                                                |
| Managed tunnels | Fake API tests. Manual `pnpm e2e --route=managed-tunnel` provisions a real tunnel with [Cloudflare settings](https://github.com/words-with-agents/fleetlink/blob/main/test/e2e/run.ts#L85-L91). |
| Tailscale       | Fake CLI tests, manual `pnpm e2e --route=tailscale` (checks live Serve)                                                                                                                         |

## Credits

Parts of fleetlink are derived from [T3 Code](https://github.com/pingdotgg/t3code), Copyright (c) 2026 T3 Tools Inc., under the MIT License. The `NOTICE` file lists the derived files and what each takes from it.

## License

MIT

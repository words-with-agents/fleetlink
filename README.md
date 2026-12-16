# fleetlink

fleetlink lets a device such as a phone or a browser tab reach a machine of yours. The device pairs once from a one-time link, then holds a scoped session bound to its own key. It talks to the machine over loopback, Tailscale or a Cloudflare tunnel. The stream replays the events a device missed while it was away, and one trace id follows a request across every hop. Where someone else's server carries the traffic, the stream is encrypted end to end.

TypeScript, no runtime dependencies, WebCrypto only. The machine side runs on Node 22.20 or later. The device side runs in browsers and on Node.

## Status

This is pre-release software, version 0.0.0. The API can still change.

| Part                                                 | State                                                                                                                    |
| ---------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------ |
| Pairing, sessions, DPoP, the stream, replay, tracing | Unit tests, plus an end-to-end run over loopback in CI                                                                   |
| The encrypted envelope for tunnels                   | Unit tests and a run through a recording proxy in CI. Its cryptography has had no outside review                         |
| Quick tunnels (`*.trycloudflare.com`)                | Unit tests with a fake cloudflared; the live leg `pnpm e2e --route=quick-tunnel` is manual                               |
| Managed tunnels on your own Cloudflare zone          | Tested only against a fake Cloudflare API; the live leg `pnpm e2e --route=managed-tunnel` needs an account and is manual |
| Tailscale                                            | Unit tests with a fake CLI; the live leg `pnpm e2e --route=tailscale` needs a tailnet and is manual                      |

## Entries

| Import               | Runs in          | What                                                            |
| -------------------- | ---------------- | --------------------------------------------------------------- |
| `fleetlink/stream`   | Node and browser | the event log, the machine endpoint, the device's `connect`     |
| `fleetlink/pairing`  | Node and browser | pairing links, grants, sessions, `redeemPairing`, file stores   |
| `fleetlink/routes`   | Node and browser | loopback, Tailscale and tunnel routes, route choice             |
| `fleetlink/identity` | Node and browser | key pairs, thumbprints, DPoP proofs                             |
| `fleetlink/trace`    | Node and browser | spans and `traceparent`                                         |
| `fleetlink/envelope` | Node and browser | the encrypted channel                                           |
| `fleetlink/tunnels`  | Node             | installing and supervising cloudflared, managed tunnel accounts |
| `fleetlink`          | Node and browser | shared types, constants and `FleetlinkError`                    |

`CONTRACT.md` describes the wire protocol.

## Machine

The machine keeps its key and pairing state in files, serves an endpoint on loopback, publishes it on a route and prints a pairing link.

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
// or quickTunnelRoute({ cloudflared }) from fleetlink/tunnels.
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

## Browser

The page opened from the link pairs, then subscribes and sends a request. Keep `key` and `credential` (IndexedDB can hold the key) to reconnect later without pairing again.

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

`test/readme.test.ts` runs both examples against each other.

Chrome asks the user before a public site reaches loopback or a tailnet address. A probe waits up to 30 seconds for that answer. `networkPermission(endpoint.httpUrl)` from `fleetlink/routes` returns the permission, so a page can tell the user to choose Allow, or explain a `denied` state. It returns null in browsers without the permission.

## Routes

| Route            | Reaches the machine from     | Who can read the traffic                                                                                                    |
| ---------------- | ---------------------------- | --------------------------------------------------------------------------------------------------------------------------- |
| `loopback`       | the same machine             | the device and the machine; plain HTTP on loopback                                                                          |
| `tailscale`      | devices on your tailnet      | the device and the machine; WireGuard between them and TLS that ends on the machine                                         |
| `quick-tunnel`   | anywhere, no account         | Cloudflare ends TLS and sees request lines, sizes, timing and the session id. App data, grant secrets and tokens are sealed |
| `managed-tunnel` | anywhere, on your own domain | the same as a quick tunnel, on your Cloudflare account                                                                      |

## Security model

- The pairing link carries the machine's key thumbprint and a one-time grant secret. The device refuses a machine whose key differs.
- The device has its own P-256 key, non-extractable in browsers. Its access token is bound to that key with DPoP, so a copied token is useless without the key.
- Each grant carries scopes, and revoking a session closes its socket at once.
- On loopback and Tailscale, a socket opens with a one-time ticket. Through a tunnel no ticket is issued: the redeem is sealed to the machine's key, and every frame after a signed ECDH handshake is sealed with AES-GCM and a counter. A changed, dropped, replayed or reordered frame ends the connection with a stable error code.
- Secrets never reach a log, a span or an error message.

## Credits

Parts of fleetlink are derived from [T3 Code](https://github.com/pingdotgg/t3code), Copyright (c) 2026 T3 Tools Inc., under the MIT License. `NOTICE` lists the files and what each takes from it.

## License

MIT

# fleetlink

fleetlink lets a device reach a machine from anywhere: it pairs them with a one-time grant, binds a scoped session to the device's key (DPoP), carries the stream over a route (loopback, Tailscale, a quick or managed Cloudflare tunnel), replays missed events after a reconnect, encrypts end to end when a route crosses someone else's server, and traces a request across every hop. `CONTRACT.md` is the wire protocol; read it before changing anything that crosses the wire.

## Entries

| Entry                | Folder                                               | What                                                         |
| -------------------- | ---------------------------------------------------- | ------------------------------------------------------------ |
| `fleetlink`          | `src/index.ts`                                       | shared types, constants, `parseFrame`, `FleetlinkError`      |
| `fleetlink/identity` | `src/identity/`                                      | key pairs, thumbprints, DPoP proofs, replay guard            |
| `fleetlink/pairing`  | `src/pairing/`                                       | pairing links, grants, sessions, tickets, `redeemPairing`    |
| `fleetlink/routes`   | `src/routes/`                                        | loopback, Tailscale, tunnel probe routes, `resolveRoute`     |
| `fleetlink/stream`   | `src/stream/`, re-exports `src/client/`              | event log, machine endpoint, `connect`                       |
| `fleetlink/envelope` | `src/envelope/`                                      | the encrypted channel and `sealTo`                           |
| `fleetlink/tunnels`  | `src/tunnels/machine.ts`, `src/tunnels/allocator.ts` | cloudflared, tunnel supervisor and routes, managed allocator |
| `fleetlink/trace`    | `src/trace/`                                         | spans, `traceparent`, recorder                               |

Shared types live in `src/shared/` and every entry imports them from there; `src/shared/encoding.ts` and `src/shared/clock.ts` are internal helpers no entry exports. A new subpath export needs `exports` in `package.json` and `entry` in `tsdown.config.ts`; `test/package.test.ts` loads every export from the build.

## Rules

- Zero runtime dependencies. Crypto is WebCrypto, the WebSocket server is the library's own, and `test/package.test.ts` fails on any `dependencies` field.
- The library and browser entries run on Node 22.20+ and in browsers; only `src/stream/` (the listener), `src/routes/` (Tailscale), `src/pairing/file-store.ts` (the file store and machine key) and `src/tunnels/` may import `node:` modules, and only behind functions a browser never calls. `test/package.test.ts` fails when a browser entry imports one statically.
- It names no program built on it. `test/package.test.ts` packs the package and fails when a packed file names one.
- Errors are `FleetlinkError` with a code from `src/shared/errors.ts`. Codes cross the wire: adding one is fine, renaming or removing one is breaking.
- Code derived from T3 Code keeps the header `NOTICE` describes.
- `src/shared/`, `src/index.ts`, `CONTRACT.md` and the package config change together, in one commit, when the protocol changes.

## Quick checks

| Change                        | Command                                            |
| ----------------------------- | -------------------------------------------------- |
| One layer                     | `vp test <layer>`, e.g. `vp test envelope`         |
| Lint and format changed files | `vp check --fix <files>`                           |
| Lint, format and types        | `pnpm check`                                       |
| Package contents and exports  | `pnpm build && pnpm test run test/package.test.ts` |
| A route end to end            | `pnpm e2e --route=<id>`                            |
| Everything before a PR        | `pnpm ready`                                       |

## Conventions

- Comments say why, never what.
- A `catch` that swallows an error says why in one line.
- A fallback needs a caller that produces that input.
- Secrets (grant secrets, access tokens, tickets, private keys) never reach a log, a span attribute or an error message.
- If a change contradicts a statement in a doc, fix that statement in the same commit. Docs describe the current state.
- Follow [docs/STRUCTURE.md](docs/STRUCTURE.md) for the README sections, examples and length.

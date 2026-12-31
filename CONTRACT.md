# fleetlink wire contract

Protocol version 1. This page and `src/shared/` describe the same protocol; change both in the same commit. Field types live in `src/shared/wire.ts` (HTTP) and `src/shared/frames.ts` (WebSocket).

## Parties and keys

| Party   | Key                                                                         | Identified by                         |
| ------- | --------------------------------------------------------------------------- | ------------------------------------- |
| Machine | P-256 key pair, extractable, kept on disk by the host                       | RFC 7638 thumbprint of its public JWK |
| Device  | P-256 key pair, non-extractable in browsers (IndexedDB holds the CryptoKey) | RFC 7638 thumbprint of its public JWK |

One P-256 scalar serves twice: ECDSA P-256 SHA-256 for signatures (DPoP, envelope) and ECDH for key agreement (envelope, `sealTo`). Thumbprints hash the members `crv`, `kty`, `x`, `y` in that order with SHA-256, base64url without padding.

## Exposure

Every listener binds a loopback address and has one exposure.

| Exposure  | Reached through                                      | Open                                                                    |
| --------- | ---------------------------------------------------- | ----------------------------------------------------------------------- |
| `private` | loopback, a tailnet (`tailscale serve`)              | every path below, plaintext frames                                      |
| `public`  | a tunnel through someone else's server (cloudflared) | descriptor, sealed redeem, enveloped socket. `/fleetlink/ticket` is 404 |

A `RouteEndpoint` with `needsEnvelope: true` points at a public listener.

## Sequence

| Step | Private route                                                                   | Public route                                                                  |
| ---- | ------------------------------------------------------------------------------- | ----------------------------------------------------------------------------- |
| 1    | Machine `createGrant` → link `<base>#fleetlink=<payload>`                       | same                                                                          |
| 2    | Device reads the link, `GET /.well-known/fleetlink`, checks `machineThumbprint` | same                                                                          |
| 3    | `POST /fleetlink/redeem` with a `DPoP` proof → `RedeemResponse`                 | `POST /fleetlink/redeem` with `{ sealed }`, proof inside → `{ sealed }` reply |
| 4    | Device stores a `Credential`                                                    | same                                                                          |
| 5    | `POST /fleetlink/ticket` (DPoP-bound token) → `TicketResponse`                  | skipped: the access token never crosses a tunnel                              |
| 6    | `GET /fleetlink/ws?ticket=<ticket>` (upgrade)                                   | `GET /fleetlink/ws` (upgrade), then `env-open` → `env-accept` within 10 s     |
| 7    | machine sends `hello`                                                           | machine sends `hello` sealed; every frame after `env-accept` is `sealed`      |
| 8    | `req subscribe` → `res` → `snapshot` or replayed `event`s or `gap` + `snapshot` | same, sealed                                                                  |
| 9    | live `event`s, `req`/`res`, `ping`/`pong`                                       | same, sealed                                                                  |

A reconnect repeats steps 5 to 8 with `subscribe { from, epoch }` per topic.

## Pairing link

`<base>#fleetlink=<base64url(JSON PairingLinkPayload)>`. The fragment never reaches a server.

| Field               | Type              | Meaning                                          |
| ------------------- | ----------------- | ------------------------------------------------ |
| `v`                 | `1`               |                                                  |
| `endpoints`         | `RouteEndpoint[]` | machine's order of preference, at least one      |
| `machineThumbprint` | string            | the device refuses a descriptor that differs     |
| `secret`            | string            | one-time grant secret, 32 random bytes base64url |
| `label`             | string, optional  | machine name for the confirm screen              |

`RouteEndpoint`: `{ route, httpUrl, wsUrl, needsEnvelope }`. `httpUrl` is a base URL with no path; `wsUrl` is the full `ws(s)://…/fleetlink/ws` without a ticket.

## HTTP

Paths resolve against `httpUrl`. Bodies are JSON. Every non-2xx answer is `ErrorBody { error: { code, message, traceId } }` with the status from the error table.

| Method, path                 | Exposure | Auth                                    | Request body                                       | 2xx body                              |
| ---------------------------- | -------- | --------------------------------------- | -------------------------------------------------- | ------------------------------------- |
| `GET /.well-known/fleetlink` | both     | none                                    | none                                               | `MachineDescriptor`                   |
| `POST /fleetlink/redeem`     | private  | `dpop: <proof>`                         | `RedeemRequest { secret, label? }`                 | `RedeemResponse`                      |
| `POST /fleetlink/redeem`     | public   | proof inside the box                    | `SealedBody { sealed }` of `SealedRedeemPlaintext` | `SealedBody`, sealed `RedeemResponse` |
| `POST /fleetlink/ticket`     | private  | `authorization: DPoP <token>`, `dpop`   | none                                               | `TicketResponse`                      |
| `GET /fleetlink/ws`          | both     | `?ticket=` (private), envelope (public) | upgrade, `?traceparent=`                           | 101                                   |
| `OPTIONS *`                  | both     | none                                    | CORS preflight                                     | 204                                   |

Bodies:

| Type                    | Fields                                                                           |
| ----------------------- | -------------------------------------------------------------------------------- |
| `MachineDescriptor`     | `v`, `machineJwk`, `machineThumbprint`, `exposure`                               |
| `RedeemResponse`        | `sessionId`, `accessToken`, `tokenType: "DPoP"`, `scopes`, `expiresAt` (ms)      |
| `SealedRedeemPlaintext` | `secret`, `label?`, `proof` (DPoP JWT), `htu` (the URL the proof was signed for) |
| `TicketResponse`        | `ticket`, `expiresAt` (ms)                                                       |
| `SealedBox`             | `v`, `epk` (ephemeral public JWK), `iv` (12 bytes), `ct` (ciphertext + tag)      |

Redeem is rate-limited to 10 calls per client address per 60 s (`rate_limited`, 429). A grant is consumed atomically; an unknown, used, expired or revoked secret is always `grant_invalid`. The session is bound to the thumbprint of the key that signed the redeem proof. The machine stores only the SHA-256 of the access token.

### Headers

| Header          | Direction | Value                                                 |
| --------------- | --------- | ----------------------------------------------------- |
| `authorization` | request   | `DPoP <accessToken>`                                  |
| `dpop`          | request   | DPoP proof JWT                                        |
| `traceparent`   | request   | W3C `00-<32 hex>-<16 hex>-<2 hex>`, the device's span |

Neither browsers nor Node's `WebSocket` can set headers on an upgrade, so the device sends its connect span as `?traceparent=` on `/fleetlink/ws`. A `traceparent` header, when present, wins.
| `x-fleetlink-trace-id` | response | the trace the machine recorded the request under, every answer |
| `www-authenticate` | response | `DPoP error="<code>"` on 401 |

### DPoP proofs (RFC 9449)

| Part    | Value                                                                                                                                                                            |
| ------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Header  | `{ typ: "dpop+jwt", alg: "ES256", jwk: <device public JWK> }`                                                                                                                    |
| Payload | `{ htm, htu, jti, iat, ath? }`. `htu` has no query or fragment. `ath` = base64url SHA-256 of the access token, required when one is sent                                         |
| Window  | `iat` at most 300 s old, at most 5 s ahead                                                                                                                                       |
| Replay  | each `(thumbprint, jti)` once within the window (`proof_replayed`); ticket proofs are kept through the `PairingStore` until their window ends, so a restart does not forget them |
| `htu`   | the request's path on an origin the machine knows: a listener's own origin or a published endpoint's `httpUrl`, never one built from `Host` or a sealed body's claim             |

Failure codes: `missing_proof`, `malformed_proof`, `key_mismatch`, `method_mismatch`, `url_mismatch`, `access_token_hash_mismatch`, `time_window`, `invalid_signature`, `invalid_proof`.

### CORS and private network access

Only origins in `allowedOrigins` get CORS headers; a socket upgrade with any other `Origin` gets 403 `origin_not_allowed`. Requests without `Origin` are allowed.

A private listener answers a request or upgrade only when its `Host` is a loopback name or address or the host of an endpoint passed to `setEndpoints` (or the `endpoints` option); any other gets 403 `origin_not_allowed`, so a page on a DNS name rebound to 127.0.0.1 cannot read it. `tailscale serve` forwards the original `Host`, so a host calls `setEndpoints` after `publish` and before anything, a probe included, reaches the listener through the new endpoint. A public listener does not check `Host`.

| Header                                 | Value                                            |
| -------------------------------------- | ------------------------------------------------ |
| `Access-Control-Allow-Origin`          | the request's `Origin`, plus `Vary: Origin`      |
| `Access-Control-Allow-Methods`         | `GET, POST, OPTIONS`                             |
| `Access-Control-Allow-Headers`         | `authorization, content-type, dpop, traceparent` |
| `Access-Control-Expose-Headers`        | `www-authenticate, x-fleetlink-trace-id`         |
| `Access-Control-Max-Age`               | `600`                                            |
| `Access-Control-Allow-Private-Network` | `true`, when the preflight asks for it           |

## WebSocket frames

One JSON text message per frame, discriminated by `t`, at most 1 MiB. A message that fails `parseFrame` closes the socket with 4400, and so does one split into more than 1024 fragments. A close frame with a code a peer may not send (outside 1000–1003, 1007–1014 and 3000–4999) closes with 1002. The machine answers no ping while the peer has unread data waiting, and drops a socket that leaves more than 4 MiB unread.

| `t`          | Direction | Fields                                                                                                |
| ------------ | --------- | ----------------------------------------------------------------------------------------------------- |
| `hello`      | M → D     | `v: 1`, `epoch`, `sessionId`, `scopes`, `machine` (thumbprint), `heartbeatMs`, `endpoints?`, `trace?` |
| `endpoints`  | M → D     | `endpoints` (`RouteEndpoint[]`), after `hello`, when the machine's published endpoints change         |
| `snapshot`   | M → D     | `topic`, `seq`, `data`, `trace?`                                                                      |
| `event`      | M → D     | `topic`, `seq` (from 1 per topic, no gaps), `data`, `at` (ms), `trace?`                               |
| `gap`        | M → D     | `topic`, `from`, `oldest`, `head`, `trace?`; a `snapshot` follows                                     |
| `req`        | D → M     | `id`, `method`, `params?`, `timeoutMs` (> 0), `trace` (traceparent)                                   |
| `res`        | M → D     | `id`, `ok: true`, `result?`, `trace` or `id`, `ok: false`, `error`, `trace`                           |
| `ping`       | both      | `ts`                                                                                                  |
| `pong`       | both      | `ts`, echoed                                                                                          |
| `env-open`   | D → M     | `v: 1`, `sessionId`, `client` (JWK), `epk` (JWK), `nonce`, `iat` (s), `sig`                           |
| `env-accept` | M → D     | `v: 1`, `epk` (JWK), `nonce`, `sig`                                                                   |
| `sealed`     | both      | `n` (counter from 0 per direction), `d` (base64url ciphertext + tag)                                  |

`hello.endpoints` and the `endpoints` frame carry the endpoints the machine publishes now, in its order of preference. The device probes them first on its next attempt, keeps the endpoints it had after them, and hands the merged list to the host app to store with the credential, so a route renamed after pairing (a new tunnel name) still reaches the machine.

The machine pings every `heartbeatMs` (15 s); silence for twice that means the socket is dead. The machine answers a `req` within `machineDeadlineMs(timeoutMs)`: `timeoutMs − 1000`, or half when `timeoutMs` ≤ 2000. Default `timeoutMs` is 15000.

### Built-in methods

| Method        | Params                     | Result                  | Then                                                                                |
| ------------- | -------------------------- | ----------------------- | ----------------------------------------------------------------------------------- |
| `subscribe`   | `{ topic, from?, epoch? }` | `{ topic, mode, head }` | `snapshot` (no cursor), replayed `event`s (`replay`), or `gap` + `snapshot` (`gap`) |
| `unsubscribe` | `{ topic }`                | `{ topic }`             | no more frames for the topic                                                        |
| `trace.get`   | `{ traceId }`              | `{ spans: Span[] }`     | only a trace this session's own `req` started; any other returns no spans           |

`mode` is `gap` when `from` is older than the log holds, or `from` is above 0 and `epoch` is missing or differs from the current `hello.epoch`. The log keeps up to 1000 events per topic (`capacity`) for subscribed topics and the 32 most recently used topics without subscribers (`maxIdleTopics`). Set `maxIdleTopics` to 0 to disable idle replay.

Eviction clears the buffer but preserves `head`. Until the next append, `oldest` is `head + 1`. A cursor behind that head gets a `gap` and a snapshot even if the topic never reached capacity. If the snapshot itself needs events that are no longer available, the subscription fails with `handler_error`.

### Close codes

The close reason is the error code.

| Code | Name              | When                                                                                           |
| ---- | ----------------- | ---------------------------------------------------------------------------------------------- |
| 1000 | normal            | either side closed on purpose                                                                  |
| 1001 | going away        | machine shutting down                                                                          |
| 4400 | bad frame         | unparsable frame, a plaintext frame on a public socket, or a `sealed` frame that fails to open |
| 4401 | unauthorized      | missing or used ticket, failed envelope handshake                                              |
| 4403 | revoked           | session revoked while open, or at the moment it expires (`session_invalid`)                    |
| 4408 | handshake timeout | no `env-open` within 10 s on a public socket                                                   |
| 4429 | rate limited      |                                                                                                |
| 4500 | internal          |                                                                                                |

## Envelope

On a public socket the ticket step is replaced by a handshake. The device's `env-open` signature proves the session's key; the machine calls `verifySession({ sessionId, thumbprint })`.

Transcripts are UTF-8, lines joined with `\n`, no trailing newline. `T(k)` is the thumbprint of public JWK `k`. Signatures are ECDSA P-256 SHA-256, raw `r‖s` (64 bytes), base64url. Nonces are 16 random bytes, base64url.

| Message      | Signed by   | Transcript lines                                                                                                       |
| ------------ | ----------- | ---------------------------------------------------------------------------------------------------------------------- |
| `env-open`   | device key  | `fleetlink-envelope-v1`, `open`, sessionId, machineThumbprint, `T(client)`, `T(epk_d)`, nonce_d, iat                   |
| `env-accept` | machine key | `fleetlink-envelope-v1`, `accept`, sessionId, machineThumbprint, `T(client)`, `T(epk_d)`, `T(epk_m)`, nonce_d, nonce_m |

The machine checks, in order: `T(client)` is bound to `sessionId`, the open signature, `iat` within the DPoP window, `(T(client), nonce_d)` not seen before. Any failure closes with 4401 and `envelope_bad_signature`, `envelope_handshake_failed` or `session_invalid`. Seen nonces live in memory only: an `env-open` replayed after a restart gains nothing, because the channel keys come from ECDH with `epk_d`, whose private key the replayer does not have.

A public listener holds at most 32 sockets that are not yet admitted, and at most 4 from one client (the peer address, or `CF-Connecting-IP` when cloudflared is the loopback peer); more get 429 `rate_limited` on the upgrade.

| Step      | Value                                                                                                                                                                    |
| --------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Shared    | ECDH(`epk_d`, `epk_m`), 32 bytes                                                                                                                                         |
| Keys      | HKDF-SHA256, salt = nonce_d bytes ‖ nonce_m bytes, info `fleetlink-envelope-v1 c2m` (device → machine) and `fleetlink-envelope-v1 m2c` (machine → device), 32 bytes each |
| Cipher    | AES-256-GCM, 16-byte tag                                                                                                                                                 |
| IV        | 4 zero bytes ‖ `n` as uint64 big-endian                                                                                                                                  |
| AAD       | UTF-8 `<sessionId>\|<c2m or m2c>\|<n>`                                                                                                                                   |
| Counter   | `n` starts at 0 per direction and goes up by 1; anything else is `envelope_replay`                                                                                       |
| Plaintext | UTF-8 JSON of one stream frame                                                                                                                                           |

A frame that fails to open closes the socket with 4400 and the channel refuses everything after.

### `sealTo` (sealed redeem)

| Step    | Value                                                                                                            |
| ------- | ---------------------------------------------------------------------------------------------------------------- |
| Shared  | ECDH(fresh ephemeral key, machine static key)                                                                    |
| Request | HKDF-SHA256, empty salt, info `fleetlink-seal-v1 request`, AES-256-GCM, random 12-byte IV, no AAD                |
| Reply   | same shared secret, info `fleetlink-seal-v1 reply`, fresh random IV; the reply box's `epk` repeats the request's |

## Tracing

Every hop (`client`, `route`, `machine`, `handler`) records spans under one trace id. HTTP carries the parent in `traceparent` (the socket upgrade in `?traceparent=`); frames carry it in `trace`. The machine answers every HTTP call with `x-fleetlink-trace-id` and puts `traceId` in every error, so a person can quote it. `trace.get` returns the machine's spans of a trace the asking session's own request started, those that end after the answer included; a trace id seen anywhere else returns none. The machine remembers the last 256 such traces per session.

| Span field                      | Meaning                                      |
| ------------------------------- | -------------------------------------------- |
| `traceId`, `spanId`, `parentId` | W3C ids, lowercase hex                       |
| `hop`, `name`                   | where and what, e.g. `machine`, `redeem`     |
| `startMs`, `endMs`              | epoch milliseconds                           |
| `code`                          | `ok` or an error code                        |
| `attributes?`                   | string, number or boolean values, no secrets |

## Scopes

A grant carries scopes (non-empty, no duplicates), the session inherits them, and `hello.scopes` repeats them. Before each `subscribe` and host request the machine asks `scopesFor(action)` and requires every returned scope (`insufficient_scope`, 403 or an error `res`). `unsubscribe` and `trace.get` skip the check. The library names no scopes; hosts choose them, e.g. `read` and `send`.

## Errors

`code` is stable; `message` is for people and never holds a secret, token or path.

| Status | Codes                                                                                                                                                                             |
| ------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 400    | `invalid_request`, `invalid_link`, `bad_frame`, `envelope_required`, `envelope_bad_signature`, `envelope_replay`, `envelope_decrypt_failed`, `envelope_handshake_failed`          |
| 401    | the DPoP failure codes, `proof_replayed`, `grant_invalid`, `session_invalid`, `session_revoked`, `ticket_invalid`                                                                 |
| 403    | `insufficient_scope`, `origin_not_allowed`, `origin_not_loopback`                                                                                                                 |
| 404    | `not_found`, `unknown_method`                                                                                                                                                     |
| 429    | `rate_limited`, `tunnel_limit_exceeded`                                                                                                                                           |
| 502    | `cloudflare_api_error`, `tunnel_provision_failed`, `tunnel_deprovision_failed`                                                                                                    |
| 504    | `timeout`, `deadline_exceeded`, `tunnel_ready_timeout`                                                                                                                            |
| 500    | everything else: `handler_error`, `connection_closed`, `no_route`, `probe_failed`, `machine_mismatch`, `route_publish_failed`, `cloudflared_*`, `tunnel_exited`, `internal_error` |

A host handler refuses with a code of its own by throwing `new FleetlinkError("host:session_busy", message)`: `host:`, then 1 to 64 of `a-z`, `0-9`, `_`, `.` and `-`, starting with a letter or digit. It reaches the device in the `res` frame and ends the handler's span unchanged. A malformed host code, like any other throw, becomes `handler_error`.

## Defaults

| Name                      | Value                                 |
| ------------------------- | ------------------------------------- |
| Grant lifetime            | 300 s                                 |
| Session lifetime          | 30 days                               |
| Ticket lifetime           | 60 s, one use                         |
| DPoP window               | 300 s back, 5 s ahead                 |
| Request timeout           | 15 s                                  |
| Deadline margin           | 1 s                                   |
| Heartbeat                 | 15 s                                  |
| Envelope handshake        | 10 s                                  |
| Redeem limit              | 10 per 60 s                           |
| Replay capacity per topic | 1000                                  |
| Idle replay buffers       | 32                                    |
| Largest frame             | 1 MiB                                 |
| Managed tunnels per owner | 3                                     |
| Reconnect backoff         | 500 ms doubling to 30 s, jitter 0.2   |
| cloudflared               | 2026.5.2, SHA-256 pinned per platform |

# fleetlink documentation

An application author wants to pair two peers and get one reply locally. During the first week they separate the processes, choose a route and decide what to persist or log.

Site total: at most 678 words of prose and tables

| Page        | Kind  | Title     | Budget | Table words | Holds                                                                                                |
| ----------- | ----- | --------- | -----: | ----------: | ---------------------------------------------------------------------------------------------------- |
| `README.md` | entry | fleetlink |    499 |         178 | Use “Pair over loopback” as the first working example. Follow it with the tasks and reference below. |

## Sections in reading order

The budget counts prose. The table column estimates the words in tables. Code and its output count separately. Start with one working example, show the result and link to the next tasks. Keep the requirements for each task beside its first step.

| Section            | Kind        | Prose | Tables | Holds                                                                                                                                                                                                                                                                                  |
| ------------------ | ----------- | ----: | -----: | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| fleetlink          | entry       |    45 |      0 | Device, machine, encrypted envelope, Node 22.20+, TypeScript, WebCrypto, no dependencies, pre-release 0.0.1.                                                                                                                                                                           |
| Pair over loopback | quick start |    71 |      0 | Define loopback, grant, scope and key-bound session. Link to Machine and Browser.                                                                                                                                                                                                      |
| Machine            | guide       |    65 |      0 | State files, one process per pairing file, host origin and private endpoint. Refresh endpoints after publishing. `scopesFor` controls access even when a scope is named `read`. Protect the printed one-use link.                                                                      |
| Browser            | guide       |    92 |      0 | App, credential, subscription and key reuse. On non-envelope routes a permission prompt gets at least 30,000 ms after the query or the longer timeout. Changes restart the ordinary timer, default 2,500 ms. Permission can be null.                                                   |
| Security model     | concept     |   152 |      0 | Cursor, replay of 1,000 retained events per topic by default, gap and snapshot, trace propagation, thumbprint, DPoP, private tickets, grant and session revocation and public encryption. Missing frames surface on the next frame. Protect logs, trace attributes and error messages. |
| Entries            | reference   |     8 |     57 | Entry, purpose, Node-only operations including `listen`, `handleUpgrade`, `filePairingStore`, `loadMachineKey`, tunnel publishing and Tailscale publishing. Link to the repository’s `CONTRACT.md`.                                                                                    |
| Routes             | reference   |    20 |     49 | Reach, prerequisites, TLS termination and visible metadata. Tailscale needs its CLI and Serve. Both tunnels require `endpoint.listen({ exposure: "public" })`.                                                                                                                         |
| Status             | reference   |    11 |     72 | CI, fake services and optional live checks in the checkout. No external crypto review.                                                                                                                                                                                                 |
| Credits            | reference   |    33 |      0 | Keep the T3 Code link, Copyright (c) 2026 T3 Tools Inc., MIT and NOTICE attribution.                                                                                                                                                                                                   |
| License            | reference   |     2 |      0 | MIT.                                                                                                                                                                                                                                                                                   |

Leave implementation constants, internal types and error strings in the code. Keep access rules, credits and license information. Use loopback for examples and keep credentials private.

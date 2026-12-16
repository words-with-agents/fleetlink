// `pnpm e2e [--route=<id>]`: per route, a real machine endpoint (file store, real authority) pairs a
// fresh device key from a one-time link and the device drives it through cuts, a restart, replays,
// a hang, a trace, CORS, a missing scope and a revocation. Only the package entries a host imports
// are used, no fakes. A TCP relay between the route and the listener stands in for the network, so
// a cut drops every socket the way a lost connection does. One line per assertion, then a summary;
// the exit code is 1 when any assertion failed.
import { execFile } from "node:child_process";
import { mkdtemp, rm } from "node:fs/promises";
import { createServer, connect as tcpConnect, type Socket } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parseArgs, promisify } from "node:util";
import { PATHS, type Credential, type ErrorBody, type TicketResponse } from "../../src/index.ts";
import { createKeyPair, createProof } from "../../src/identity/index.ts";
import {
  buildPairingLink,
  createPairingAuthority,
  filePairingStore,
  loadMachineKey,
  redeemPairing,
} from "../../src/pairing/index.ts";
import { loopbackRoute, tailscaleRoute } from "../../src/routes/index.ts";
import {
  connect,
  createEventLog,
  createMachineEndpoint,
  type Connection,
  type ConnectionState,
  type MachineEndpoint,
  type StreamMessage,
} from "../../src/stream/index.ts";
import { createSpanRecorder, newTrace, type Span } from "../../src/trace/index.ts";
import type { KeyPair } from "../../src/shared/keys.ts";
import type { LoopbackOrigin, PublishedRoute, Route } from "../../src/shared/route.ts";

const ALLOWED_ORIGIN = "https://app.example";
const HANG_TIMEOUT_MS = 2_500;

/** A route under test. Routes that need the envelope are `null` in `adapters` until it exists. */
interface RouteAdapter {
  readonly route: Route;
  /** Runs before publishing; the function it returns runs after the route is closed. */
  readonly guard?: () => Promise<() => Promise<void>>;
}

const tailscaleServeStatus = async () =>
  (await promisify(execFile)("tailscale", ["serve", "status"])).stdout;

const TAILSCALE_PORT = 18477;

const adapters: Record<string, (() => RouteAdapter) | null> = {
  loopback: () => ({ route: loopbackRoute() }),
  tailscale: () => ({
    route: tailscaleRoute({ servePort: TAILSCALE_PORT }),
    // `tailscale serve` is shared by every service on the machine: this run adds one port and
    // removes it, and must leave the rest exactly as it found it.
    async guard() {
      const before = await tailscaleServeStatus();
      if (before.includes(`:${TAILSCALE_PORT} `))
        throw new Error(`tailscale serve already holds port ${TAILSCALE_PORT}`);
      return async () => {
        const after = await tailscaleServeStatus();
        check(
          "tailscale serve status is unchanged",
          after === before,
          after === before ? "" : "it differs after the run",
        );
      };
    },
  }),
  // The envelope is a stub on this branch, so routes that need it cannot run yet.
  "third-party": null,
  "quick-tunnel": null,
  "managed-tunnel": null,
};

let current = "";
const results: Array<{ route: string; ok: boolean }> = [];

function check(name: string, ok: boolean, detail: string): void {
  results.push({ route: current, ok });
  console.log(`${ok ? "ok  " : "FAIL"} ${current}: ${name}${detail ? ` (${detail})` : ""}`);
}

/** Runs one assertion; a throw is its failure, and the run goes on to the next one. */
async function step(name: string, run: () => Promise<string>): Promise<void> {
  try {
    check(name, true, await run());
  } catch (error) {
    check(name, false, error instanceof Error ? error.message : String(error));
  }
}

function assert(condition: unknown, message: string): asserts condition {
  if (!condition) throw new Error(message);
}

async function until(test: () => boolean, what: string): Promise<void> {
  const deadline = Date.now() + 10_000;
  while (!test()) {
    if (Date.now() > deadline) throw new Error(`timed out waiting for ${what}`);
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
}

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

/** The network between the route and the listener: forwards to `target`, and `cut` drops it all. */
async function relay(target: number) {
  const sockets = new Set<Socket>();
  const server = createServer((incoming) => {
    const outgoing = tcpConnect(target, "127.0.0.1");
    for (const [from, to] of [
      [incoming, outgoing],
      [outgoing, incoming],
    ] as const) {
      sockets.add(from);
      from.pipe(to);
      from.on("error", () => to.destroy());
      from.on("close", () => {
        sockets.delete(from);
        to.destroy();
      });
    }
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  assert(typeof address === "object" && address, "relay has no address");
  return {
    origin: { host: "127.0.0.1", port: address.port } satisfies LoopbackOrigin,
    retarget(port: number) {
      target = port;
    },
    cut() {
      for (const socket of sockets) socket.destroy();
    },
    close: () =>
      new Promise<void>((resolve) => {
        for (const socket of sockets) socket.destroy();
        server.close(() => resolve());
      }),
  };
}

/** A machine process: its own log and recorder, the pairing state and key from `dir`. */
async function startMachine(dir: string) {
  const store = await filePairingStore(join(dir, "pairing.json"));
  const machineKey = await loadMachineKey(join(dir, "machine-key.json"));
  const spans: Span[] = [];
  const trace = createSpanRecorder({ sink: (span) => void spans.push(span) });
  const pairing = await createPairingAuthority({ machineKey, store, trace });
  const log = createEventLog({ capacity: 50 });
  const endpoint: MachineEndpoint = createMachineEndpoint({
    pairing,
    log,
    snapshot: (topic) => ({ data: { topic, epoch: log.epoch } }),
    handlers: {
      send: (params, context) => ({
        seq: log.append("chat", params, { trace: context.trace }).seq,
      }),
      hang: () => new Promise(() => {}),
      admin: () => ({ done: true }),
    },
    scopesFor: (action) =>
      action.kind === "request" && action.method === "admin" ? ["admin"] : ["read"],
    trace,
    allowedOrigins: [ALLOWED_ORIGIN],
  });
  const listener = await endpoint.listen();
  return { pairing, log, endpoint, listener, trace, spans };
}

type Machine = Awaited<ReturnType<typeof startMachine>>;

function open(device: { key: KeyPair; credential: Credential }, route: Route) {
  const spans: Span[] = [];
  const trace = createSpanRecorder({ sink: (span) => void spans.push(span) });
  const states: ConnectionState[] = [];
  const connection: Connection = connect({
    ...device,
    routes: [route],
    trace,
    backoff: { initialMs: 100, maxMs: 200 },
    wakeups: () => () => {},
  });
  connection.onState((status) => states.push(status.state));
  return { connection, trace, spans, states };
}

/** Opens a socket and reports its first message, or how it closed before one arrived. */
function firstFrame(url: string): Promise<{ frame?: { t: string }; close?: string }> {
  return new Promise((resolve) => {
    const socket = new WebSocket(url);
    socket.onmessage = (event) => {
      resolve({ frame: JSON.parse(String(event.data)) });
      socket.close();
    };
    socket.onclose = (event) => resolve({ close: `${event.code} ${event.reason}` });
  });
}

async function runRoute(id: string, adapter: RouteAdapter): Promise<void> {
  const dir = await mkdtemp(join(tmpdir(), "fleetlink-e2e-"));
  const cleanups: Array<() => unknown> = [() => rm(dir, { recursive: true, force: true })];
  const { route } = adapter;
  try {
    const afterGuard = await adapter.guard?.();
    if (afterGuard) cleanups.push(afterGuard);

    let machine: Machine = await startMachine(dir);
    cleanups.push(() => machine.endpoint.close());
    const network = await relay(machine.listener.origin.port);
    cleanups.push(() => network.close());
    const published: PublishedRoute = await route.publish!(network.origin);
    cleanups.push(() => published.close());
    const endpoint = published.endpoint;
    machine.endpoint.setEndpoints([endpoint]);

    const grant = await machine.pairing.createGrant({ scopes: ["read"], label: "e2e" });
    const link = buildPairingLink({
      base: "https://app.example/pair",
      payload: {
        v: 1,
        endpoints: [endpoint],
        machineThumbprint: machine.pairing.machineThumbprint,
        secret: grant.secret,
      },
    });
    const key = await createKeyPair();
    const credential = await redeemPairing({ target: link, key, routes: [route] });
    const device = { key, credential };
    let client = open(device, route);
    cleanups.push(() => client.connection.close());
    console.log(`     ${id}: paired through ${endpoint.httpUrl}`);

    await step("events before, during and after three cuts arrive once and in order", async () => {
      const chat: StreamMessage[] = [];
      client.connection.subscribe("chat", (message) => chat.push(message));
      await until(() => chat.some((m) => m.kind === "snapshot"), "the first snapshot");
      const append = (count: number) => {
        for (let n = 0; n < count; n++) machine.log.append("chat", { n });
      };
      append(5);
      for (let cut = 1; cut <= 3; cut++) {
        const opened = client.states.filter((s) => s === "open").length;
        network.cut();
        await until(() => client.connection.state !== "open", `cut ${cut} to land`);
        append(5);
        await until(
          () => client.states.filter((s) => s === "open").length > opened,
          `reconnect ${cut}`,
        );
        append(5);
      }
      const head = machine.log.head("chat");
      await until(() => chat.some((m) => m.kind === "event" && m.seq === head), `seq ${head}`);
      const seqs = chat.filter((m) => m.kind === "event").map((m) => m.seq);
      const expected = Array.from({ length: head }, (_, i) => i + 1);
      assert(
        JSON.stringify(seqs) === JSON.stringify(expected),
        `got ${seqs.join(",")}, want 1..${head}`,
      );
      assert(!chat.some((m) => m.kind === "gap"), "a gap arrived");
      return `seq 1..${head}, 3 reconnects`;
    });

    await step("a cursor older than the log gets a gap, then a snapshot", async () => {
      for (let n = 0; n < 60; n++) machine.log.append("burst", { n });
      const burst: StreamMessage[] = [];
      client.connection.subscribe("burst", (message) => burst.push(message), {
        from: 1,
        epoch: machine.log.epoch,
      });
      await until(() => burst.some((m) => m.kind === "snapshot"), "the snapshot");
      const kinds = burst.map((m) => m.kind).join(",");
      assert(kinds === "gap,snapshot", `got ${kinds}`);
      const gap = burst[0] as Extract<StreamMessage, { kind: "gap" }>;
      return `from 1, log holds ${gap.oldest}..${gap.head}`;
    });

    await step(
      "a restart on the same files keeps the device paired; the old cursor gaps",
      async () => {
        const saved = client.connection.cursor("chat");
        assert(saved, "no cursor before the restart");
        client.connection.close();
        const thumbprint = machine.pairing.machineThumbprint;
        await machine.endpoint.close();
        machine = await startMachine(dir);
        network.retarget(machine.listener.origin.port);
        machine.endpoint.setEndpoints([endpoint]);
        assert(machine.pairing.machineThumbprint === thumbprint, "the machine key changed");
        client = open(device, route);
        const chat: StreamMessage[] = [];
        client.connection.subscribe("chat", (message) => chat.push(message), {
          from: saved.seq,
          epoch: saved.epoch,
        });
        await until(() => chat.some((m) => m.kind === "snapshot"), "the snapshot after restart");
        const kinds = chat.map((m) => m.kind).join(",");
        assert(kinds === "gap,snapshot", `got ${kinds}`);
        assert(client.connection.cursor("chat")?.epoch === machine.log.epoch, "cursor epoch");
        return `cursor ${saved.seq}@${saved.epoch.slice(0, 8)} -> gap, epoch ${machine.log.epoch.slice(0, 8)}`;
      },
    );

    await step("a ticket used twice is refused, and so is a replayed proof", async () => {
      const ticketUrl = new URL(PATHS.ticket, endpoint.httpUrl).toString();
      const proof = await createProof({
        key,
        method: "POST",
        url: ticketUrl,
        accessToken: credential.accessToken,
      });
      const ask = () =>
        fetch(ticketUrl, {
          method: "POST",
          headers: { authorization: `DPoP ${credential.accessToken}`, dpop: proof },
        });
      const issued = await ask();
      assert(issued.ok, `ticket answered ${issued.status}`);
      const { ticket } = (await issued.json()) as TicketResponse;
      const replayed = await ask();
      const replayCode = ((await replayed.json()) as ErrorBody).error.code;
      assert(
        replayCode === "proof_replayed",
        `replayed proof got ${replayed.status} ${replayCode}`,
      );
      const socketUrl = new URL(endpoint.wsUrl);
      socketUrl.searchParams.set("ticket", ticket);
      const first = await firstFrame(socketUrl.toString());
      assert(first.frame?.t === "hello", `first use got ${first.close}`);
      const second = await firstFrame(socketUrl.toString());
      assert(!second.frame, `second use got a ${second.frame?.t} frame`);
      return `second use closed ${second.close}; proof ${replayCode}`;
    });

    await step(
      "a handler that never answers ends a second before the client's timeout",
      async () => {
        const started = Date.now();
        const failure = await client.connection
          .request("hang", {}, { timeoutMs: HANG_TIMEOUT_MS })
          .then(
            () => null,
            (error: { code: string }) => error,
          );
        const waited = Date.now() - started;
        assert(failure, "the hang answered");
        const span = machine.spans.find((s) => s.name === "handler.hang");
        assert(span, "the machine recorded no handler.hang span");
        const margin = started + HANG_TIMEOUT_MS - span.endMs;
        assert(span.code === "deadline_exceeded", `machine span ended ${span.code}`);
        assert(margin >= 900, `machine span ended ${margin} ms before the client's timeout`);
        assert(failure.code === "deadline_exceeded", `client got ${failure.code}`);
        return `client ${failure.code} after ${waited} ms; machine span ended ${margin} ms before the ${HANG_TIMEOUT_MS} ms timeout`;
      },
    );

    await step("one trace id runs through every span of a request and its event", async () => {
      const root = newTrace();
      const chat: StreamMessage[] = [];
      const stop = client.connection.subscribe("chat", (message) => chat.push(message));
      const { seq } = await client.connection.request<{ seq: number }>(
        "send",
        { text: "traced" },
        { trace: root },
      );
      const caused = () => chat.find((m) => m.kind === "event" && m.seq === seq);
      await until(() => caused() !== undefined, "the event the request caused");
      stop();
      const { spans: fetched } = await client.connection.request<{ spans: Span[] }>("trace.get", {
        traceId: root.traceId,
      });
      const local = machine.trace.byTrace(root.traceId);
      const all = [...client.trace.byTrace(root.traceId), ...local];
      const byName = new Map(all.map((s) => [s.name, s]));
      const chain = ["client.request", "machine.request", "handler.send"];
      for (const [index, name] of chain.entries()) {
        const span = byName.get(name);
        assert(span, `no ${name} span`);
        const parent = index === 0 ? root.spanId : byName.get(chain[index - 1]!)!.spanId;
        assert(span.parentId === parent, `${name} has parent ${span.parentId}`);
      }
      assert(
        all.every((s) => s.traceId === root.traceId),
        "a span has another trace id",
      );
      const fetchedNames = fetched.map((s) => s.name).sort();
      const localNames = local.map((s) => s.name).sort();
      assert(
        JSON.stringify(fetchedNames) === JSON.stringify(localNames),
        `trace.get gave ${fetchedNames.join(",")}, the machine holds ${localNames.join(",")}`,
      );
      const event = caused();
      assert(event?.kind === "event", "the event did not arrive");
      assert(event.trace?.traceId === root.traceId, `event trace ${event.trace?.traceId}`);
      // Spans often share a millisecond, so the hop list follows the parent links instead.
      const depth = (span: Span): number => {
        const parent = all.find((s) => s.spanId === span.parentId);
        return parent ? depth(parent) + 1 : 0;
      };
      const hops = all
        .map((s) => ({ s, d: depth(s) }))
        .sort((a, b) => a.d - b.d)
        .map(({ s }) => `${s.hop}:${s.name}`)
        .join(" > ");
      return `${root.traceId.slice(0, 8)}: ${hops} > event ${seq}`;
    });

    await step("CORS and private-network preflight for an allowed origin only", async () => {
      const preflight = (origin: string) =>
        fetch(new URL(PATHS.ticket, endpoint.httpUrl), {
          method: "OPTIONS",
          headers: {
            origin,
            "access-control-request-method": "POST",
            "access-control-request-private-network": "true",
          },
        });
      const allowed = await preflight(ALLOWED_ORIGIN);
      const allowOrigin = allowed.headers.get("access-control-allow-origin");
      const privateNetwork = allowed.headers.get("access-control-allow-private-network");
      assert(allowOrigin === ALLOWED_ORIGIN, `allow-origin ${allowOrigin}`);
      assert(privateNetwork === "true", `allow-private-network ${privateNetwork}`);
      const other = await preflight("https://elsewhere.example");
      const leaked = [...other.headers.keys()].filter((name) => name.startsWith("access-control-"));
      assert(leaked.length === 0, `another origin got ${leaked.join(", ")}`);
      return `${allowed.status} for ${ALLOWED_ORIGIN}, ${other.status} with no CORS headers for another`;
    });

    await step("a missing scope is refused with insufficient_scope", async () => {
      const failure = await client.connection.request("admin").then(
        () => null,
        (error: { code: string }) => error,
      );
      assert(failure?.code === "insufficient_scope", `got ${failure?.code ?? "a result"}`);
      return failure.code;
    });

    await step("revoking the session closes its socket and blocks the client", async () => {
      await until(() => client.connection.state === "open", "an open connection");
      await machine.pairing.revoke(credential.sessionId);
      await until(() => client.connection.state === "blocked", "blocked");
      const settled = client.states.length;
      await sleep(600);
      const later = client.states.slice(settled);
      assert(later.length === 0, `then went ${later.join(", ")}`);
      return `blocked with ${client.connection.status.error?.code}, no attempt in 600 ms`;
    });
  } catch (error) {
    check("setup", false, error instanceof Error ? (error.stack ?? error.message) : String(error));
  } finally {
    for (const cleanup of cleanups.reverse()) {
      try {
        await cleanup();
      } catch (error) {
        check("cleanup", false, error instanceof Error ? error.message : String(error));
      }
    }
  }
}

const { values } = parseArgs({ options: { route: { type: "string" } }, strict: true });
const ids = values.route === undefined ? Object.keys(adapters) : [values.route];

for (const id of ids) {
  current = id;
  if (!(id in adapters)) {
    console.error(`unknown route: ${id} (known: ${Object.keys(adapters).join(", ")})`);
    process.exit(2);
  }
  const adapter = adapters[id];
  if (!adapter) {
    console.log(`skip ${id}: not in this run (needs the envelope)`);
    if (values.route !== undefined) results.push({ route: id, ok: false });
    continue;
  }
  await runRoute(id, adapter());
  const mine = results.filter((result) => result.route === id);
  const failed = mine.filter((result) => !result.ok).length;
  console.log(`${id}: ${mine.length - failed} passed, ${failed} failed`);
}

process.exit(results.some((result) => !result.ok) ? 1 : 0);

// The file-backed pairing store and machine key: single-use consumes under concurrency, files only
// the owner can read holding hashes only, and a device that stays paired across a machine restart.
import { chmod, mkdtemp, readFile, rm, stat, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vite-plus/test";
import { createKeyPair, createProof } from "../src/identity/index.ts";
import {
  buildPairingLink,
  createPairingAuthority,
  filePairingStore,
  loadMachineKey,
  redeemPairing,
} from "../src/pairing/index.ts";
import { loopbackRoute } from "../src/routes/index.ts";
import {
  connect,
  createEventLog,
  createMachineEndpoint,
  type StreamMessage,
} from "../src/stream/index.ts";

const REDEEM_URL = "http://127.0.0.1:4000/fleetlink/redeem";

const cleanups: Array<() => unknown> = [];
afterEach(async () => {
  for (const cleanup of cleanups.splice(0).reverse()) await cleanup();
});

async function folder(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), "fleetlink-store-"));
  cleanups.push(() => rm(dir, { recursive: true, force: true }));
  return dir;
}

const mode = async (path: string) => (await stat(path)).mode & 0o777;

async function until(check: () => boolean, what: string): Promise<void> {
  const deadline = Date.now() + 5_000;
  while (!check()) {
    if (Date.now() > deadline) throw new Error(`timed out waiting for ${what}`);
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
}

async function authorityOn(dir: string) {
  const store = await filePairingStore(join(dir, "state", "pairing.json"));
  const machineKey = await loadMachineKey(join(dir, "state", "machine-key.json"));
  return { store, authority: await createPairingAuthority({ machineKey, store }) };
}

async function redeem(
  authority: Awaited<ReturnType<typeof authorityOn>>["authority"],
  secret: string,
) {
  const key = await createKeyPair();
  const proof = await createProof({ key, method: "POST", url: REDEEM_URL });
  return authority.redeem({ secret, proof, method: "POST", url: REDEEM_URL });
}

describe("filePairingStore", () => {
  it("starts empty when the file does not exist", async () => {
    const store = await filePairingStore(join(await folder(), "missing", "pairing.json"));
    expect(await store.list()).toEqual({ grants: [], sessions: [] });
  });

  it("lets exactly one of eight concurrent redeems win and saves one session", async () => {
    const dir = await folder();
    const { authority } = await authorityOn(dir);
    const grant = await authority.createGrant({ scopes: ["read"] });
    const results = await Promise.allSettled(
      Array.from({ length: 8 }, () => redeem(authority, grant.secret)),
    );
    expect(results.filter((result) => result.status === "fulfilled")).toHaveLength(1);
    for (const result of results.filter((r) => r.status === "rejected"))
      expect(result.reason).toMatchObject({ code: "grant_invalid" });
    const reread = await filePairingStore(join(dir, "state", "pairing.json"));
    expect((await reread.list()).sessions).toHaveLength(1);
  });

  it("lets exactly one of eight concurrent ticket consumes win", async () => {
    const { authority } = await authorityOn(await folder());
    const grant = await authority.createGrant({ scopes: ["read"] });
    const { session } = await redeem(authority, grant.secret);
    const { ticket } = await authority.issueTicket(session);
    const results = await Promise.allSettled(
      Array.from({ length: 8 }, () => authority.consumeTicket(ticket)),
    );
    expect(results.filter((result) => result.status === "fulfilled")).toHaveLength(1);
  });

  it("writes files only the owner can read, holding hashes and never secrets", async () => {
    const dir = await folder();
    const { authority } = await authorityOn(dir);
    const grant = await authority.createGrant({ scopes: ["read"] });
    const { accessToken } = await redeem(authority, grant.secret);
    expect(await mode(join(dir, "state"))).toBe(0o700);
    expect(await mode(join(dir, "state", "pairing.json"))).toBe(0o600);
    expect(await mode(join(dir, "state", "machine-key.json"))).toBe(0o600);
    const text = await readFile(join(dir, "state", "pairing.json"), "utf8");
    expect(text).not.toContain(grant.secret);
    expect(text).not.toContain(accessToken);
    expect(JSON.parse(text).sessions[0].revokedAt).toBeNull();
  });

  it("keeps a revocation across a reload", async () => {
    const dir = await folder();
    const first = await authorityOn(dir);
    const grant = await first.authority.createGrant({ scopes: ["read"] });
    const { session } = await redeem(first.authority, grant.secret);
    await first.authority.revoke(session.sessionId);
    const second = await authorityOn(dir);
    await expect(second.authority.checkSession(session.sessionId)).rejects.toMatchObject({
      code: "session_revoked",
    });
  });

  it("loads a file written before proofs were kept, and keeps only proofs inside their window", async () => {
    const path = join(await folder(), "pairing.json");
    await writeFile(path, JSON.stringify({ grants: [], sessions: [] }), { mode: 0o600 });
    const store = await filePairingStore(path);
    expect(await store.rememberProof("a", 2_000, 1_000)).toBe(true);
    expect(await store.rememberProof("a", 2_000, 1_500)).toBe(false);
    const reloaded = await filePairingStore(path);
    expect(await reloaded.rememberProof("a", 2_000, 1_900)).toBe(false);
    expect(await reloaded.rememberProof("b", 9_000, 2_000)).toBe(true);
    expect(JSON.parse(await readFile(path, "utf8")).proofs).toEqual({ b: 9_000 });
  });
});

describe("loadMachineKey", () => {
  it("creates the key once and loads the same one afterwards", async () => {
    const path = join(await folder(), "machine-key.json");
    const created = await loadMachineKey(path);
    const loaded = await loadMachineKey(path);
    expect(loaded.thumbprint).toBe(created.thumbprint);
    expect(JSON.parse(await readFile(path, "utf8"))).toMatchObject({ kty: "EC", crv: "P-256" });
  });

  it("refuses a key file other accounts can read, or a symlink to one", async () => {
    const dir = await folder();
    const path = join(dir, "machine-key.json");
    await loadMachineKey(path);
    const link = join(dir, "link.json");
    await symlink(path, link);
    const unsafe = { code: "internal_error", message: expect.stringContaining("chmod 600") };
    await expect(loadMachineKey(link)).rejects.toMatchObject(unsafe);
    await chmod(path, 0o640);
    await expect(loadMachineKey(path)).rejects.toMatchObject(unsafe);
    await chmod(path, 0o600);
    await expect(loadMachineKey(path)).resolves.toBeDefined();
  });
});

describe("a machine restart on the same files", () => {
  it("keeps the device paired", async () => {
    const dir = await folder();
    const route = loopbackRoute();
    const start = async (port?: number) => {
      const { authority } = await authorityOn(dir);
      const log = createEventLog();
      const endpoint = createMachineEndpoint({
        pairing: authority,
        log,
        snapshot: () => ({ data: { boot: log.epoch } }),
        handlers: {},
        scopesFor: () => [],
      });
      cleanups.push(() => endpoint.close());
      const listener = await endpoint.listen({ port });
      const published = await route.publish!(listener.origin);
      return { authority, log, endpoint, listener, published: published.endpoint };
    };

    const first = await start();
    const grant = await first.authority.createGrant({ scopes: ["read"] });
    const link = buildPairingLink({
      base: "https://app.example/pair",
      payload: {
        v: 1,
        endpoints: [first.published],
        machineThumbprint: first.authority.machineThumbprint,
        secret: grant.secret,
      },
    });
    const key = await createKeyPair();
    const credential = await redeemPairing({ target: link, key, routes: [route] });
    await first.endpoint.close();

    const second = await start(Number(new URL(first.listener.url).port));
    expect(second.authority.machineThumbprint).toBe(first.authority.machineThumbprint);
    const connection = connect({
      key,
      credential,
      routes: [route],
      backoff: { initialMs: 10, maxMs: 40 },
      wakeups: () => () => {},
    });
    cleanups.push(() => connection.close());
    const messages: StreamMessage[] = [];
    connection.subscribe("chat", (message) => messages.push(message));
    await until(() => messages.length > 0, "a snapshot from the restarted machine");
    expect(messages[0]).toMatchObject({ kind: "snapshot", data: { boot: second.log.epoch } });
  });
});

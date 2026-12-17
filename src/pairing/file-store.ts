// Node only: grants, sessions and the machine key in files, so paired devices survive a restart.
// `node:*` loads inside the functions, so a browser that imports `fleetlink/pairing` never loads it.
import type { KeyPair, PrivateJwk } from "../shared/keys.ts";
import type { PairingStore } from "../shared/stores.ts";
import { FleetlinkError } from "../shared/errors.ts";
import { createKeyPair, exportKeyPair, importKeyPair } from "../identity/index.ts";
import { memoryPairingRecords, type PairingRecords } from "./store.ts";

/** Reads a JSON file, or null when there is none yet. */
async function readJson<T>(path: string): Promise<T | null> {
  const { readFile } = await import("node:fs/promises");
  try {
    return JSON.parse(await readFile(path, "utf8")) as T;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return null;
    throw error;
  }
}

/**
 * Replaces the file in one step: a temp file beside it at mode 0600, then a rename, so a crash
 * leaves the old content or the new, never half of it. Creates missing directories at mode 0700.
 */
async function writeJson(path: string, value: unknown): Promise<void> {
  const { mkdir, rename, writeFile } = await import("node:fs/promises");
  const { dirname } = await import("node:path");
  await mkdir(dirname(path), { recursive: true, mode: 0o700 });
  const temp = `${path}.${crypto.randomUUID()}.tmp`;
  await writeFile(temp, JSON.stringify(value), { mode: 0o600 });
  await rename(temp, path);
}

/**
 * A `PairingStore` that keeps grants, sessions and the ticket requests' proofs still inside their
 * time window in a JSON file at `path`, so a device stays paired across machine restarts and a
 * captured proof stays spent. It holds hashes only, as every store does. Tickets live seconds and
 * stay in memory. Each change is made in memory first, which keeps consumes single-use under concurrency,
 * and resolves once a write that started after it has finished. One process per file.
 */
export async function filePairingStore(path: string): Promise<PairingStore> {
  const { store: memory, records } = memoryPairingRecords(
    (await readJson<PairingRecords>(path)) ?? undefined,
  );
  let running: Promise<unknown> = Promise.resolve();
  let queued: Promise<void> | null = null;
  // Changes that land while a write runs share the next one.
  const save = (): Promise<void> => {
    queued ??= running.then(async () => {
      queued = null;
      await writeJson(path, records());
    });
    // A failed write rejects the changes that waited on it; the next change still gets its own.
    running = queued.catch(() => {});
    return queued;
  };
  const persist = async <T>(change: Promise<T>): Promise<T> => {
    const result = await change;
    await save();
    return result;
  };

  return {
    ...memory,
    putGrant: (grant) => persist(memory.putGrant(grant)),
    consumeGrant: (secretHash, now) => persist(memory.consumeGrant(secretHash, now)),
    putSession: (session) => persist(memory.putSession(session)),
    touchSession: (id, now) => persist(memory.touchSession(id, now)),
    revoke: (id, now) => persist(memory.revoke(id, now)),
    async rememberProof(key, expiresAt, now) {
      const fresh = await memory.rememberProof(key, expiresAt, now);
      if (fresh) await save();
      return fresh;
    },
  };
}

/** Reads the key file through a handle opened without following a symlink, or null when absent. */
async function readKeyFile(path: string): Promise<PrivateJwk | null> {
  const { constants, promises } = await import("node:fs");
  const unsafe = () =>
    new FleetlinkError(
      "internal_error",
      "The machine key file must be a regular file, not a symlink, readable only by its owner (chmod 600).",
    );
  let handle;
  try {
    handle = await promises.open(path, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (code === "ENOENT") return null;
    if (code === "ELOOP" || code === "EMLINK") throw unsafe();
    throw error;
  }
  try {
    const info = await handle.stat();
    // Windows keeps file access in ACLs, not in these mode bits.
    const shared = process.platform !== "win32" && (info.mode & 0o077) !== 0;
    if (!info.isFile() || shared) throw unsafe();
    return JSON.parse(await handle.readFile("utf8")) as PrivateJwk;
  } finally {
    await handle.close();
  }
}

/**
 * The machine's key pair from a private JWK file at `path`, created on first use at mode 0600. The
 * thumbprint in pairing links stays the same across restarts only while this file does. Rejects
 * with `internal_error` when the file is a symlink, not a regular file, or readable or writable by
 * group or others, since another account could then read or swap the machine's identity.
 */
export async function loadMachineKey(path: string): Promise<KeyPair> {
  const saved = await readKeyFile(path);
  if (saved) return importKeyPair(saved);
  const created = await createKeyPair({ extractable: true });
  await writeJson(path, await exportKeyPair(created));
  return created;
}

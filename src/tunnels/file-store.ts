// Node only: managed tunnel allocations in a JSON file, so a machine that restarts reuses its
// tunnel instead of provisioning another. Same file conventions as `filePairingStore`.
import { mkdir, readFile, rename, writeFile } from "node:fs/promises";
import { dirname } from "node:path";
import type { TunnelAllocation, TunnelKey, TunnelStore } from "../shared/stores.ts";

export interface FileTunnelStore extends TunnelStore {
  /** Every allocation in the file, e.g. to release them all when the host is uninstalled. */
  list(): Promise<readonly TunnelAllocation[]>;
}

const keyOf = (key: TunnelKey) => JSON.stringify([key.owner, key.machineId]);

// Released: the tunnel is gone but the row stays, so the hostname is reused on the next provision.
const isLive = (row: TunnelAllocation) => !(row.tunnelId === null && row.readyAt !== null);

/**
 * A `TunnelStore` that keeps allocations in a JSON file at `path`. The file holds hostnames and
 * Cloudflare ids, never a connector token or API token. Each write replaces the file in one step
 * (a temp file at mode 0600 beside it, then a rename) and creates missing directories at mode 0700.
 * Each change is made in memory first, which keeps the claims atomic under concurrency, and
 * resolves once a write that started after it has finished. One process per file.
 */
export async function fileTunnelStore(path: string): Promise<FileTunnelStore> {
  const rows = new Map<string, TunnelAllocation>();
  try {
    const saved = JSON.parse(await readFile(path, "utf8")) as TunnelAllocation[];
    for (const row of saved) rows.set(keyOf(row), row);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
  }

  let running: Promise<unknown> = Promise.resolve();
  let queued: Promise<void> | null = null;
  // Changes that land while a write runs share the next one.
  const save = (): Promise<void> => {
    queued ??= running.then(async () => {
      queued = null;
      await mkdir(dirname(path), { recursive: true, mode: 0o700 });
      const temp = `${path}.${crypto.randomUUID()}.tmp`;
      await writeFile(temp, JSON.stringify([...rows.values()]), { mode: 0o600 });
      await rename(temp, path);
    });
    // A failed write rejects the changes that waited on it; the next change still gets its own.
    running = queued.catch(() => {});
    return queued;
  };

  /** Rewrites the row with a fresh generation and saves; null when there is no row. */
  const update = async (key: TunnelKey, patch: Partial<TunnelAllocation>) => {
    const row = rows.get(keyOf(key));
    if (!row) return null;
    const next = { ...row, ...patch, generation: crypto.randomUUID() };
    rows.set(keyOf(key), next);
    await save();
    return next;
  };

  return {
    async get(key) {
      return rows.get(keyOf(key)) ?? null;
    },
    async reserve(input) {
      const existing = rows.get(keyOf(input));
      if (existing) return existing;
      const created: TunnelAllocation = {
        owner: input.owner,
        machineId: input.machineId,
        hostname: input.hostname,
        tunnelName: input.tunnelName,
        tunnelId: null,
        dnsRecordId: null,
        readyAt: null,
        generation: crypto.randomUUID(),
      };
      rows.set(keyOf(input), created);
      await save();
      return created;
    },
    async countByOwner(owner) {
      let count = 0;
      for (const row of rows.values()) if (row.owner === owner && isLive(row)) count += 1;
      return count;
    },
    async recordTunnel(input) {
      await update(input, { tunnelId: input.tunnelId });
    },
    async recordDns(input) {
      await update(input, { dnsRecordId: input.dnsRecordId });
    },
    async markReady(input) {
      await update(input, { readyAt: input.at });
    },
    async claimRelease(input) {
      const row = rows.get(keyOf(input));
      if (row?.tunnelId !== input.tunnelId || row.generation !== input.generation) return false;
      return (await update(input, { tunnelId: null })) !== null;
    },
    async claimDeprovision(input) {
      if (rows.get(keyOf(input))?.generation !== input.generation) return null;
      return (await update(input, {}))?.generation ?? null;
    },
    async removeClaimed(input) {
      if (rows.get(keyOf(input))?.generation !== input.generation) return false;
      rows.delete(keyOf(input));
      await save();
      return true;
    },
    async list() {
      return [...rows.values()];
    },
  };
}

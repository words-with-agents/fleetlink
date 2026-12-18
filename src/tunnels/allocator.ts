// Portions derived from T3 Code (https://github.com/pingdotgg/t3code).
// Copyright (c) 2026 T3 Tools Inc. MIT License; see NOTICE.
//
// Managed tunnels, allocated from an operator's own Cloudflare account: give each machine a named
// tunnel and a hostname under a base domain, through Cloudflare's REST API (`fetch`, no SDK). Every
// step is checkpointed in the store, so a call that stops halfway leaves an allocation the next
// call finishes. This is a piece each operator runs with their own account and API token, not a
// shared service. Without it, make the tunnel yourself and pass its hostname and connector token to
// `managedTunnelRoute`.
// Guide: https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/get-started/create-remote-tunnel-api/
import { type Clock, systemClock } from "../shared/clock.ts";
import { randomHex } from "../shared/encoding.ts";
import { FleetlinkError, type ErrorCode } from "../shared/errors.ts";
import { isLoopbackHost, type LoopbackOrigin } from "../shared/route.ts";
import type { TunnelAllocation, TunnelKey, TunnelStore } from "../shared/stores.ts";
import type { SpanRecorder, TraceContext } from "../shared/trace.ts";
import { PATHS } from "../shared/wire.ts";
import { loopbackUrlHost } from "../routes/probe.ts";
import { startSpan } from "../trace/index.ts";

export interface CloudflareConfig {
  readonly accountId: string;
  readonly zoneId: string;
  /** Needs Cloudflare Tunnel edit and DNS edit on the zone. */
  readonly apiToken: string;
  /** Default `https://api.cloudflare.com/client/v4`; tests point it at a fake. */
  readonly baseUrl?: string;
}

/** How a Cloudflare call that answered 429 or 5xx is retried. A `Retry-After` header wins, up to `maxMs`. */
export interface CloudflareRetryOptions {
  /** Tries per call, the first included. Default 4. */
  readonly attempts?: number;
  /** Delay before the second try, doubled for each later one. Default 500. */
  readonly initialMs?: number;
  /** Default 8000. */
  readonly maxMs?: number;
}

export interface TunnelAllocatorOptions {
  readonly cloudflare: CloudflareConfig;
  /** Hostnames are `<random>.<baseDomain>`, a zone of `cloudflare.zoneId`. */
  readonly baseDomain: string;
  /** Default `memoryTunnelStore()`. */
  readonly store?: TunnelStore;
  /** Default 3, T3 Code's limit. */
  readonly maxPerOwner?: number;
  readonly fetch?: typeof fetch;
  readonly clock?: Clock;
  readonly trace?: SpanRecorder;
  readonly retry?: CloudflareRetryOptions;
}

export interface ProvisionInput extends TunnelKey {
  /** Must be loopback (`origin_not_loopback`): the tunnel's ingress points here on the machine. */
  readonly origin: LoopbackOrigin;
  readonly parentTrace?: TraceContext;
}

export interface ProvisionedTunnel {
  readonly hostname: string;
  readonly httpUrl: string;
  readonly wsUrl: string;
  readonly tunnelId: string;
  readonly tunnelName: string;
  /** For `managedTunnelRoute` on the machine. A secret: send it only to that machine. */
  readonly connectorToken: string;
}

export interface TeardownInput extends TunnelKey {
  readonly parentTrace?: TraceContext;
}

export interface TunnelAllocator {
  /**
   * Idempotent per key: reuses the allocation's hostname and finishes whatever step a previous call
   * stopped at. Rejects with `tunnel_limit_exceeded`, `origin_not_loopback`,
   * `tunnel_provision_failed` or `cloudflare_api_error`.
   */
  provision(input: ProvisionInput): Promise<ProvisionedTunnel>;
  /**
   * Deletes the tunnel, keeps the hostname and DNS record for the next provision. True when no
   * connector token for the key works any more, including when no tunnel was recorded; false when
   * a provision raced it and its own tunnel stays live. A failed delete keeps the tunnel id so the
   * next call retries it. Rejects with `tunnel_deprovision_failed`.
   */
  release(input: TeardownInput): Promise<boolean>;
  /**
   * Deletes the DNS record and tunnel and forgets the allocation. True when it did or there was
   * none; false when a provision raced it. On failure the allocation stays for a retry. Rejects
   * with `tunnel_deprovision_failed`.
   */
  deprovision(input: TeardownInput): Promise<boolean>;
}

const DEFAULT_BASE_URL = "https://api.cloudflare.com/client/v4";
const DEFAULT_MAX_PER_OWNER = 3;
// T3 Code re-lists a DNS record whose create failed this many more times, 200 ms apart.
const DNS_RECHECKS = 4;
const DNS_RECHECK_MS = 200;

interface CloudflareTunnel {
  readonly id?: string | null;
  readonly name?: string | null;
}

interface DnsRecord {
  readonly id: string;
}

interface CnameRecord {
  readonly type: "CNAME";
  readonly name: string;
  readonly content: string;
  readonly ttl: 1;
  readonly proxied: true;
}

/** A Cloudflare call that failed. The message names the operation, status and Cloudflare's error codes. */
class CloudflareCallError extends FleetlinkError {
  readonly status: number;

  constructor(operation: string, status: number, codes: readonly number[]) {
    super(
      "cloudflare_api_error",
      status === 0
        ? `Cloudflare ${operation} got no response`
        : `Cloudflare ${operation} failed with HTTP ${status}${codes.length > 0 ? ` (error ${codes.join(", ")})` : ""}`,
    );
    this.status = status;
  }
}

const isNotFound = (error: unknown) => error instanceof CloudflareCallError && error.status === 404;

function isValidOrigin(origin: LoopbackOrigin): boolean {
  return (
    isLoopbackHost(origin.host) &&
    Number.isInteger(origin.port) &&
    origin.port > 0 &&
    origin.port <= 65_535
  );
}

/** Released: the tunnel was deleted after it was ready. `maxPerOwner` counts everything else. */
function isLive(allocation: TunnelAllocation): boolean {
  return !(allocation.tunnelId === null && allocation.readyAt !== null);
}

function keyOf(key: TunnelKey): string {
  return JSON.stringify([key.owner, key.machineId]);
}

export function createTunnelAllocator(options: TunnelAllocatorOptions): TunnelAllocator {
  const { accountId, zoneId, apiToken } = options.cloudflare;
  const baseUrl = (options.cloudflare.baseUrl ?? DEFAULT_BASE_URL).replace(/\/+$/u, "");
  const baseDomain = options.baseDomain.trim().toLowerCase().replace(/\.$/u, "");
  const store = options.store ?? memoryTunnelStore({ clock: options.clock });
  const maxPerOwner = options.maxPerOwner ?? DEFAULT_MAX_PER_OWNER;
  const doFetch = options.fetch ?? fetch;
  const clock = options.clock ?? systemClock;
  const recorder = options.trace;
  const attempts = Math.max(1, options.retry?.attempts ?? 4);
  const initialMs = options.retry?.initialMs ?? 500;
  const maxMs = options.retry?.maxMs ?? 8000;

  const sleep = (ms: number) => new Promise<void>((resolve) => clock.setTimeout(resolve, ms));

  const retryDelay = (attempt: number, retryAfter: string | null) => {
    const seconds = retryAfter === null ? Number.NaN : Number(retryAfter);
    const ms = Number.isFinite(seconds) && seconds >= 0 ? seconds * 1000 : initialMs * 2 ** attempt;
    return Math.min(maxMs, ms);
  };

  async function call<T>(
    parent: TraceContext,
    operation: string,
    method: "GET" | "POST" | "PUT" | "DELETE",
    path: string,
    body?: unknown,
  ): Promise<T> {
    const span = startSpan(recorder, {
      parent,
      hop: "route",
      name: `route.cloudflare.${operation}`,
      attributes: { operation, method },
      clock,
    });
    const init: RequestInit = {
      method,
      headers: {
        authorization: `Bearer ${apiToken}`,
        ...(body === undefined ? {} : { "content-type": "application/json" }),
      },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    };
    let tries = 0;
    let status = 0;
    try {
      for (;;) {
        tries += 1;
        let response: Response;
        let text: string;
        try {
          response = await doFetch(`${baseUrl}${path}`, init);
          text = await response.text();
        } catch {
          // The fetch error may name the URL, which carries the account or zone id.
          throw new CloudflareCallError(operation, 0, []);
        }
        status = response.status;
        if ((status === 429 || status >= 500) && tries < attempts) {
          await sleep(retryDelay(tries - 1, response.headers.get("retry-after")));
          continue;
        }
        const envelope = parseEnvelope(text);
        if (!response.ok || envelope?.success !== true) {
          throw new CloudflareCallError(operation, status, envelope?.codes ?? []);
        }
        span.annotate({ status, attempts: tries });
        span.end("ok");
        return envelope.result as T;
      }
    } catch (error) {
      span.annotate({ status, attempts: tries });
      span.end("cloudflare_api_error");
      throw error;
    }
  }

  const tunnelPath = (suffix = "") =>
    `/accounts/${encodeURIComponent(accountId)}/cfd_tunnel${suffix}`;
  const dnsPath = (suffix = "") => `/zones/${encodeURIComponent(zoneId)}/dns_records${suffix}`;

  // https://developers.cloudflare.com/api/resources/zero_trust/subresources/tunnels/subresources/cloudflared/methods/list/
  const listTunnels = (parent: TraceContext, name: string) =>
    call<CloudflareTunnel[]>(
      parent,
      "list-tunnels",
      "GET",
      tunnelPath(`?${new URLSearchParams({ name, is_deleted: "false" }).toString()}`),
    );

  // https://developers.cloudflare.com/api/resources/zero_trust/subresources/tunnels/subresources/cloudflared/methods/create/
  const createTunnel = (parent: TraceContext, name: string) =>
    call<CloudflareTunnel>(parent, "create-tunnel", "POST", tunnelPath(), {
      name,
      config_src: "cloudflare",
    });

  // https://developers.cloudflare.com/api/resources/zero_trust/subresources/tunnels/subresources/cloudflared/subresources/configurations/methods/update/
  const putConfiguration = (parent: TraceContext, tunnelId: string, ingress: unknown[]) =>
    call<unknown>(
      parent,
      "put-configuration",
      "PUT",
      tunnelPath(`/${encodeURIComponent(tunnelId)}/configurations`),
      { config: { ingress } },
    );

  // https://developers.cloudflare.com/api/resources/zero_trust/subresources/tunnels/subresources/cloudflared/subresources/token/methods/get/
  const getToken = (parent: TraceContext, tunnelId: string) =>
    call<unknown>(parent, "get-token", "GET", tunnelPath(`/${encodeURIComponent(tunnelId)}/token`));

  // https://developers.cloudflare.com/api/resources/zero_trust/subresources/tunnels/subresources/cloudflared/methods/delete/
  const deleteTunnel = (parent: TraceContext, tunnelId: string) =>
    call<unknown>(
      parent,
      "delete-tunnel",
      "DELETE",
      tunnelPath(`/${encodeURIComponent(tunnelId)}`),
    );

  // https://developers.cloudflare.com/api/resources/dns/subresources/records/methods/list/
  const listRecords = (parent: TraceContext, hostname: string) =>
    call<DnsRecord[]>(
      parent,
      "list-dns-records",
      "GET",
      dnsPath(`?${new URLSearchParams({ type: "CNAME", "name.exact": hostname }).toString()}`),
    );

  // https://developers.cloudflare.com/api/resources/dns/subresources/records/methods/create/
  const createRecord = (parent: TraceContext, record: CnameRecord) =>
    call<DnsRecord>(parent, "create-dns-record", "POST", dnsPath(), record);

  // https://developers.cloudflare.com/api/resources/dns/subresources/records/methods/update/
  const updateRecord = (parent: TraceContext, id: string, record: CnameRecord) =>
    call<unknown>(
      parent,
      "update-dns-record",
      "PUT",
      dnsPath(`/${encodeURIComponent(id)}`),
      record,
    );

  // https://developers.cloudflare.com/api/resources/dns/subresources/records/methods/delete/
  const deleteRecord = (parent: TraceContext, id: string) =>
    call<unknown>(parent, "delete-dns-record", "DELETE", dnsPath(`/${encodeURIComponent(id)}`));

  const ignoreNotFound = async (pending: Promise<unknown>) => {
    try {
      await pending;
    } catch (error) {
      if (!isNotFound(error)) throw error;
    }
  };

  /** Keeps the preferred record (or the first), deletes the others and points the kept one at the tunnel. */
  async function updateExisting(
    parent: TraceContext,
    records: readonly DnsRecord[],
    preferred: string | null,
    record: CnameRecord,
  ): Promise<string | null> {
    const kept = records.find((candidate) => candidate.id === preferred) ?? records[0];
    if (kept === undefined) return null;
    for (const other of records) {
      if (other.id !== kept.id) await deleteRecord(parent, other.id);
    }
    await updateRecord(parent, kept.id, record);
    return kept.id;
  }

  async function ensureDnsRecord(
    parent: TraceContext,
    preferred: string | null,
    record: CnameRecord,
  ): Promise<string> {
    if (preferred !== null) {
      try {
        await updateRecord(parent, preferred, record);
        return preferred;
      } catch (error) {
        if (!isNotFound(error)) throw error;
      }
    }
    const existing = await updateExisting(
      parent,
      await listRecords(parent, record.name),
      preferred,
      record,
    );
    if (existing !== null) return existing;
    try {
      return (await createRecord(parent, record)).id;
    } catch (createError) {
      // A create can fail after the record landed, or lose a race with another provision.
      let records = await listRecords(parent, record.name);
      for (let check = 0; records.length === 0 && check < DNS_RECHECKS; check++) {
        await sleep(DNS_RECHECK_MS);
        records = await listRecords(parent, record.name);
      }
      const found = await updateExisting(parent, records, preferred, record);
      if (found === null) throw createError;
      return found;
    }
  }

  async function ensureTunnel(parent: TraceContext, name: string): Promise<CloudflareTunnel> {
    const named = async () => (await listTunnels(parent, name)).find((t) => t.name === name);
    const existing = await named();
    if (existing) return existing;
    try {
      return await createTunnel(parent, name);
    } catch (createError) {
      // Another process created the tunnel between our list and create.
      const raced = await named();
      if (raced) return raced;
      throw createError;
    }
  }

  /** Runs a store step, turning its failure into `code` with the stage in the message. */
  async function step<T>(code: ErrorCode, stage: string, run: () => Promise<T>): Promise<T> {
    try {
      return await run();
    } catch (error) {
      if (error instanceof FleetlinkError) throw error;
      throw new FleetlinkError(code, `managed tunnel ${stage} failed`, { cause: error });
    }
  }

  const queues = new Map<string, Promise<unknown>>();

  /** Runs operations on one key one after another in this process. */
  function serialized<T>(key: TunnelKey, run: () => Promise<T>): Promise<T> {
    const id = keyOf(key);
    const result = (queues.get(id) ?? Promise.resolve()).then(run, run);
    const tail = result.then(
      () => undefined,
      () => undefined,
    );
    queues.set(id, tail);
    void tail.then(() => {
      if (queues.get(id) === tail) queues.delete(id);
    });
    return result;
  }

  async function traced<T>(
    name: string,
    parentTrace: TraceContext | undefined,
    run: (context: TraceContext) => Promise<T>,
  ): Promise<T> {
    const span = startSpan(recorder, { parent: parentTrace, hop: "route", name, clock });
    try {
      const result = await run(span.context);
      span.end("ok");
      return result;
    } catch (error) {
      span.end(error instanceof FleetlinkError ? error.code : "internal_error");
      throw error;
    }
  }

  async function provisionNow(
    input: ProvisionInput,
    parent: TraceContext,
  ): Promise<ProvisionedTunnel> {
    const key: TunnelKey = { owner: input.owner, machineId: input.machineId };
    const failed = "tunnel_provision_failed";

    // A cheap refusal for any store. The store's `reserve` is what holds the limit when several
    // machines of one owner provision at once.
    await step(failed, "check-tunnel-limit", async () => {
      const own = await store.get(key);
      const others = (await store.countByOwner(key.owner)) - (own && isLive(own) ? 1 : 0);
      if (others >= maxPerOwner) {
        throw new FleetlinkError(
          "tunnel_limit_exceeded",
          `managed tunnel limit reached: ${others} of ${maxPerOwner} in use`,
        );
      }
    });

    const label = randomHex(16);
    const allocation = await step(failed, "reserve-allocation", () =>
      store.reserve({
        ...key,
        hostname: `${label}.${baseDomain}`,
        tunnelName: `fleetlink-${label}`,
        maxPerOwner,
      }),
    );
    const { hostname, tunnelName } = allocation;

    const tunnel = await ensureTunnel(parent, tunnelName);
    if (!tunnel.id || tunnel.name !== tunnelName) {
      throw new FleetlinkError(failed, "managed tunnel validate-tunnel-response failed");
    }
    const tunnelId = tunnel.id;
    await step(failed, "record-tunnel", () => store.recordTunnel({ ...key, tunnelId }));

    await putConfiguration(parent, tunnelId, [
      { hostname, service: `http://${loopbackUrlHost(input.origin.host)}:${input.origin.port}` },
      { service: "http_status:404" },
    ]);

    const dnsRecordId = await ensureDnsRecord(parent, allocation.dnsRecordId, {
      type: "CNAME",
      name: hostname,
      content: `${tunnelId}.cfargotunnel.com`,
      ttl: 1,
      proxied: true,
    });
    await step(failed, "record-dns", () => store.recordDns({ ...key, dnsRecordId }));

    const connectorToken = await getToken(parent, tunnelId);
    if (typeof connectorToken !== "string" || connectorToken.length === 0) {
      throw new FleetlinkError(failed, "managed tunnel get-tunnel-token failed");
    }
    await step(failed, "mark-allocation-ready", () => store.markReady({ ...key, at: clock.now() }));

    return {
      hostname,
      httpUrl: `https://${hostname}`,
      wsUrl: `wss://${hostname}${PATHS.socket}`,
      tunnelId,
      tunnelName,
      connectorToken,
    };
  }

  async function releaseNow(key: TunnelKey, parent: TraceContext): Promise<boolean> {
    const failed = "tunnel_deprovision_failed";
    const allocation = await step(failed, "load-allocation", () => store.get(key));
    const tunnelId = allocation?.tunnelId ?? null;
    if (allocation === null || tunnelId === null) return true;
    // The record is cleared only after Cloudflare confirms the delete, so a failed delete leaves the
    // tunnel id for the next call to retry instead of a live tunnel nothing remembers.
    await teardownStep("delete-tunnel", () => ignoreNotFound(deleteTunnel(parent, tunnelId)));
    // A provision that raced this release rewrote the generation and recorded its own tunnel, which
    // stays.
    return step(failed, "claim-release", () =>
      store.claimRelease({ ...key, tunnelId, generation: allocation.generation }),
    );
  }

  async function deprovisionNow(key: TunnelKey, parent: TraceContext): Promise<boolean> {
    const failed = "tunnel_deprovision_failed";
    const allocation = await step(failed, "load-allocation", () => store.get(key));
    if (allocation === null) return true;
    const claim = await step(failed, "claim-deprovision", () =>
      store.claimDeprovision({ ...key, generation: allocation.generation }),
    );
    if (claim === null) return false;
    await teardownStep("delete-dns-record", async () => {
      // An id the allocation never recorded is looked up, so a half-finished provision leaks nothing.
      const ids =
        allocation.dnsRecordId === null
          ? (await listRecords(parent, allocation.hostname)).map((record) => record.id)
          : [allocation.dnsRecordId];
      for (const id of ids) await ignoreNotFound(deleteRecord(parent, id));
    });
    await teardownStep("delete-tunnel", async () => {
      const ids =
        allocation.tunnelId === null
          ? (await listTunnels(parent, allocation.tunnelName))
              .filter((tunnel) => tunnel.name === allocation.tunnelName && tunnel.id)
              .map((tunnel) => tunnel.id!)
          : [allocation.tunnelId];
      for (const id of ids) await ignoreNotFound(deleteTunnel(parent, id));
    });
    await step(failed, "remove-allocation", () =>
      store.removeClaimed({ ...key, generation: claim }),
    );
    return true;
  }

  async function teardownStep(stage: string, run: () => Promise<void>): Promise<void> {
    try {
      await run();
    } catch (error) {
      throw new FleetlinkError("tunnel_deprovision_failed", `managed tunnel ${stage} failed`, {
        cause: error,
      });
    }
  }

  return {
    provision(input) {
      if (!isValidOrigin(input.origin)) {
        return Promise.reject(
          new FleetlinkError(
            "origin_not_loopback",
            "a managed tunnel points only at a loopback port",
          ),
        );
      }
      return serialized(input, () =>
        traced("route.tunnel.provision", input.parentTrace, (parent) =>
          provisionNow(input, parent),
        ),
      );
    },
    release(input) {
      const key = { owner: input.owner, machineId: input.machineId };
      return serialized(key, () =>
        traced("route.tunnel.release", input.parentTrace, (parent) => releaseNow(key, parent)),
      );
    },
    deprovision(input) {
      const key = { owner: input.owner, machineId: input.machineId };
      return serialized(key, () =>
        traced("route.tunnel.deprovision", input.parentTrace, (parent) =>
          deprovisionNow(key, parent),
        ),
      );
    },
  };
}

/** Cloudflare's `{ success, errors, result }`, or null when the body is not one. */
function parseEnvelope(
  text: string,
): { readonly success: boolean; readonly codes: number[]; readonly result: unknown } | null {
  let body: unknown;
  try {
    body = JSON.parse(text);
  } catch {
    return null;
  }
  if (typeof body !== "object" || body === null) return null;
  const { success, errors, result } = body as Record<string, unknown>;
  const codes = Array.isArray(errors)
    ? errors.flatMap((error: unknown) => {
        const code = (error as { code?: unknown } | null)?.code;
        return typeof code === "number" ? [code] : [];
      })
    : [];
  return { success: success === true, codes, result };
}

/** A `TunnelStore` in a `Map`. Lost on restart, which orphans tunnels: use it in tests. */
export function memoryTunnelStore(options: { readonly clock?: Clock } = {}): TunnelStore {
  const clock = options.clock ?? systemClock;
  const rows = new Map<string, TunnelAllocation>();
  let counter = 0;
  const nextGeneration = () => `${clock.now()}.${(counter += 1)}`;

  const update = (key: TunnelKey, patch: Partial<TunnelAllocation>) => {
    const row = rows.get(keyOf(key));
    if (row) rows.set(keyOf(key), { ...row, ...patch, generation: nextGeneration() });
  };
  const liveFor = (owner: string) => {
    let count = 0;
    for (const row of rows.values()) if (row.owner === owner && isLive(row)) count += 1;
    return count;
  };

  return {
    async get(key) {
      return rows.get(keyOf(key)) ?? null;
    },
    async reserve(input) {
      const existing = rows.get(keyOf(input));
      if (existing && isLive(existing)) return existing;
      const inUse = liveFor(input.owner);
      if (input.maxPerOwner !== undefined && inUse >= input.maxPerOwner) {
        throw new FleetlinkError(
          "tunnel_limit_exceeded",
          `managed tunnel limit reached: ${inUse} of ${input.maxPerOwner} in use`,
        );
      }
      if (existing) {
        // Live again from here, so the limit counts it before its new tunnel exists.
        update(input, { readyAt: null });
        return rows.get(keyOf(input))!;
      }
      const created: TunnelAllocation = {
        owner: input.owner,
        machineId: input.machineId,
        hostname: input.hostname,
        tunnelName: input.tunnelName,
        tunnelId: null,
        dnsRecordId: null,
        readyAt: null,
        generation: nextGeneration(),
      };
      rows.set(keyOf(input), created);
      return created;
    },
    async countByOwner(owner) {
      return liveFor(owner);
    },
    async recordTunnel(input) {
      update(input, { tunnelId: input.tunnelId });
    },
    async recordDns(input) {
      update(input, { dnsRecordId: input.dnsRecordId });
    },
    async markReady(input) {
      update(input, { readyAt: input.at });
    },
    async claimRelease(input) {
      const row = rows.get(keyOf(input));
      if (row?.tunnelId !== input.tunnelId || row.generation !== input.generation) return false;
      update(input, { tunnelId: null });
      return true;
    },
    async claimDeprovision(input) {
      if (rows.get(keyOf(input))?.generation !== input.generation) return null;
      update(input, {});
      return rows.get(keyOf(input))!.generation;
    },
    async removeClaimed(input) {
      if (rows.get(keyOf(input))?.generation !== input.generation) return false;
      return rows.delete(keyOf(input));
    },
  };
}

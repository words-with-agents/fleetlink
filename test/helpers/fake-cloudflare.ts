// A fake Cloudflare REST API on a real node:http server: the tunnel and DNS calls the allocator
// makes, Cloudflare's response envelope, bearer auth, and failures injected per path.
import { randomBytes, randomUUID } from "node:crypto";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";

export interface FakeTunnel {
  readonly id: string;
  readonly name: string;
  config: unknown;
  readonly token: string;
}

export interface FakeDnsRecord {
  readonly id: string;
  type: string;
  name: string;
  content: string;
  ttl: number;
  proxied: boolean;
}

export interface FakeCall {
  readonly method: string;
  /** Path below `/client/v4`, without the query. */
  readonly path: string;
  readonly query: Record<string, string>;
  readonly body: unknown;
  readonly status: number;
}

export interface FailOptions {
  /** Calls to fail. Default 1. */
  readonly times?: number;
  /** Only calls with this method. */
  readonly method?: string;
  /** Sent as `Retry-After`. */
  readonly retryAfter?: number;
  /** Do the call first, then answer with the failure: a response lost after the change landed. */
  readonly afterApplying?: boolean;
}

export interface FakeCloudflare {
  /** Pass as `cloudflare.baseUrl`. */
  readonly baseUrl: string;
  readonly accountId: string;
  readonly zoneId: string;
  readonly apiToken: string;
  /** Live tunnels. */
  tunnels(): FakeTunnel[];
  records(): FakeDnsRecord[];
  readonly calls: FakeCall[];
  /** Answers the next matching calls with `status`. A string path matches exactly, below `/client/v4`. */
  failNext(path: string | RegExp, status: number, options?: FailOptions): void;
  /** Creates a tunnel as another process would. */
  addTunnel(name: string): FakeTunnel;
  addRecord(record: Omit<FakeDnsRecord, "id">): FakeDnsRecord;
  /** Deletes a DNS record as someone in the dashboard would. */
  removeRecord(id: string): void;
  stop(): Promise<void>;
}

// Assumed codes: Cloudflare documents neither the duplicate tunnel name code nor the DNS one.
const DUPLICATE_TUNNEL = {
  status: 409,
  code: 1013,
  message: "Tunnel with this name already exists",
};
const DUPLICATE_RECORD = {
  status: 400,
  code: 81053,
  message: "A record with that host already exists",
};

interface Failure extends FailOptions {
  readonly path: string | RegExp;
  readonly status: number;
  left: number;
}

export async function startFakeCloudflare(): Promise<FakeCloudflare> {
  const accountId = `acct${randomBytes(8).toString("hex")}`;
  const zoneId = `zone${randomBytes(8).toString("hex")}`;
  const apiToken = `cf-api-${randomBytes(16).toString("hex")}`;
  const tunnels = new Map<string, FakeTunnel>();
  const records = new Map<string, FakeDnsRecord>();
  const calls: FakeCall[] = [];
  const failures: Failure[] = [];

  const addTunnel = (name: string): FakeTunnel => {
    const tunnel = {
      id: randomUUID(),
      name,
      config: null,
      token: `connector-${randomBytes(24).toString("base64url")}`,
    };
    tunnels.set(tunnel.id, tunnel);
    return tunnel;
  };
  const addRecord = (record: Omit<FakeDnsRecord, "id">): FakeDnsRecord => {
    const created = { id: randomBytes(16).toString("hex"), ...record };
    records.set(created.id, created);
    return created;
  };

  type Answer = { status: number; result?: unknown; code?: number; message?: string };
  const ok = (result: unknown): Answer => ({ status: 200, result });
  const notFound = (code: number): Answer => ({ status: 404, code, message: "Not found" });

  const tunnelRoute = new RegExp(
    `^/accounts/${accountId}/cfd_tunnel(?:/([^/]+)(/configurations|/token)?)?$`,
  );
  const dnsRoute = new RegExp(`^/zones/${zoneId}/dns_records(?:/([^/]+))?$`);

  function handle(
    method: string,
    path: string,
    query: Record<string, string>,
    body: unknown,
  ): Answer {
    const tunnel = tunnelRoute.exec(path);
    if (tunnel) {
      const [, id, sub] = tunnel;
      if (id === undefined && method === "GET") {
        return ok(
          [...tunnels.values()]
            .filter((t) => query.name === undefined || t.name === query.name)
            .map(({ id: tunnelId, name }) => ({ id: tunnelId, name })),
        );
      }
      if (id === undefined && method === "POST") {
        const { name } = body as { name: string };
        if ([...tunnels.values()].some((t) => t.name === name)) return DUPLICATE_TUNNEL;
        const created = addTunnel(name);
        return ok({ id: created.id, name: created.name, status: "inactive" });
      }
      const found = id === undefined ? undefined : tunnels.get(id);
      if (!found) return notFound(1003);
      if (sub === "/configurations" && method === "PUT") {
        found.config = (body as { config: unknown }).config;
        return ok({ tunnel_id: found.id, config: found.config, version: 1 });
      }
      if (sub === "/token" && method === "GET") return ok(found.token);
      if (sub === undefined && method === "DELETE") {
        tunnels.delete(found.id);
        return ok({ id: found.id, name: found.name });
      }
    }
    const dns = dnsRoute.exec(path);
    if (dns) {
      const [, id] = dns;
      if (id === undefined && method === "GET") {
        const name = (query["name.exact"] ?? query.name)?.toLowerCase();
        return ok(
          [...records.values()].filter(
            (r) =>
              (name === undefined || r.name === name) && (!query.type || r.type === query.type),
          ),
        );
      }
      const input = body as Omit<FakeDnsRecord, "id">;
      if (id === undefined && method === "POST") {
        if ([...records.values()].some((r) => r.name === input.name.toLowerCase()))
          return DUPLICATE_RECORD;
        return ok(addRecord({ ...input, name: input.name.toLowerCase() }));
      }
      const found = id === undefined ? undefined : records.get(id);
      if (!found) return notFound(81044);
      if (method === "PUT") {
        Object.assign(found, input, { name: input.name.toLowerCase() });
        return ok(found);
      }
      if (method === "DELETE") {
        records.delete(found.id);
        return ok({ id: found.id });
      }
    }
    return { status: 404, code: 7003, message: "No route for that URI" };
  }

  const send = (res: ServerResponse, answer: Answer, headers: Record<string, string> = {}) => {
    const success = answer.status < 400;
    res.writeHead(answer.status, { "content-type": "application/json", ...headers });
    res.end(
      JSON.stringify({
        success,
        errors: success
          ? []
          : [{ code: answer.code ?? 10000 + answer.status, message: answer.message ?? "error" }],
        messages: [],
        result: success ? answer.result : null,
      }),
    );
  };

  const readBody = async (req: IncomingMessage) => {
    const chunks: Buffer[] = [];
    for await (const chunk of req) chunks.push(chunk as Buffer);
    const text = Buffer.concat(chunks).toString("utf8");
    return text.length === 0 ? undefined : (JSON.parse(text) as unknown);
  };

  const server = createServer(async (req, res) => {
    const url = new URL(req.url ?? "/", "http://fake");
    const path = url.pathname.replace(/^\/client\/v4/u, "");
    const query = Object.fromEntries(url.searchParams);
    const method = req.method ?? "GET";
    const body = await readBody(req);
    const log = (status: number) => calls.push({ method, path, query, body, status });

    if (req.headers.authorization !== `Bearer ${apiToken}`) {
      log(403);
      return send(res, { status: 403, code: 10000, message: "Authentication error" });
    }
    const failure = failures.find(
      (f) =>
        f.left > 0 &&
        (f.method === undefined || f.method === method) &&
        (typeof f.path === "string" ? f.path === path : f.path.test(path)),
    );
    if (failure) {
      failure.left -= 1;
      if (failure.afterApplying) handle(method, path, query, body);
      log(failure.status);
      return send(
        res,
        { status: failure.status, code: 10000 + failure.status, message: "injected failure" },
        failure.retryAfter === undefined ? {} : { "retry-after": String(failure.retryAfter) },
      );
    }
    const answer = handle(method, path, query, body);
    log(answer.status);
    send(res, answer);
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address() as AddressInfo;

  return {
    baseUrl: `http://127.0.0.1:${port}/client/v4`,
    accountId,
    zoneId,
    apiToken,
    tunnels: () => [...tunnels.values()],
    records: () => [...records.values()],
    calls,
    failNext(path, status, options = {}) {
      failures.push({ ...options, path, status, left: options.times ?? 1 });
    },
    addTunnel,
    addRecord,
    removeRecord(id) {
      records.delete(id);
    },
    stop: () =>
      new Promise<void>((resolve, reject) => {
        server.closeAllConnections();
        server.close((error) => (error ? reject(error) : resolve()));
      }),
  };
}

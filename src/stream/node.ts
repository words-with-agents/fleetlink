// Node only: the loopback `node:http` server behind `MachineEndpoint.listen`. The endpoint loads
// this file with a dynamic import, so browser bundles of the stream entry never reach `node:http`.
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import type { Duplex } from "node:stream";
import { FleetlinkError } from "../shared/errors.ts";
import { DEFAULTS } from "../shared/wire.ts";

export interface NodeServerInput {
  readonly host: string;
  readonly port: number;
  /** `failure` is set when the body could not be read; the answer is that error. */
  readonly fetch: (
    request: Request,
    clientAddress: string | undefined,
    failure: FleetlinkError | undefined,
  ) => Promise<Response>;
  readonly upgrade: (request: IncomingMessage, socket: Duplex, head: Buffer) => void;
}

async function toRequest(
  message: IncomingMessage,
  fallbackHost: string,
): Promise<{ request: Request; failure?: FleetlinkError }> {
  const headers = new Headers();
  for (const [name, value] of Object.entries(message.headers)) {
    if (Array.isArray(value)) for (const item of value) headers.append(name, item);
    else if (value !== undefined) headers.set(name, value);
  }
  const url = new URL(message.url ?? "/", `http://${message.headers.host ?? fallbackHost}`);
  const method = message.method ?? "GET";
  if (method === "GET" || method === "HEAD")
    return { request: new Request(url, { method, headers }) };
  const body = await new Promise<Buffer | null>((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    message.on("data", (chunk: Buffer) => {
      size += chunk.byteLength;
      // Past the limit the rest is read and dropped, so the answer still reaches the client.
      if (size <= DEFAULTS.maxFrameBytes) chunks.push(chunk);
    });
    message.on("end", () => resolve(size > DEFAULTS.maxFrameBytes ? null : Buffer.concat(chunks)));
    message.on("error", reject);
  });
  if (!body)
    return {
      request: new Request(url, { method, headers }),
      failure: new FleetlinkError("invalid_request", "The body is too large."),
    };
  return { request: new Request(url, { method, headers, body }) };
}

async function writeResponse(response: Response, out: ServerResponse): Promise<void> {
  out.writeHead(response.status, Object.fromEntries(response.headers));
  out.end(Buffer.from(await response.arrayBuffer()));
}

export async function startNodeServer(input: NodeServerInput) {
  const authority = input.host.includes(":") ? `[${input.host}]` : input.host;
  const server = createServer((message, out) => {
    toRequest(message, `${authority}:${input.port}`)
      .then(({ request, failure }) => input.fetch(request, message.socket.remoteAddress, failure))
      .then((response) => writeResponse(response, out))
      // The client hung up mid-body or mid-answer; there is no one left to answer.
      .catch(() => out.destroy());
  });
  server.on("upgrade", input.upgrade);
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(input.port, input.host, () => {
      server.off("error", reject);
      resolve();
    });
  });
  const address = server.address();
  const port = typeof address === "object" && address ? address.port : input.port;
  return {
    port,
    url: `http://${authority}:${port}`,
    close: () =>
      new Promise<void>((resolve) => {
        server.close(() => resolve());
        server.closeAllConnections();
      }),
  };
}

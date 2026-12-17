// Device side of pairing: find a route to the machine, make sure it is the machine the link names,
// and trade the grant secret for a DPoP-bound session.
import { fromUtf8, utf8 } from "../shared/encoding.ts";
import { FleetlinkError, isErrorCode, isFleetlinkError } from "../shared/errors.ts";
import { isPublicJwk } from "../shared/frames.ts";
import type { PublicJwk } from "../shared/keys.ts";
import type { RouteEndpoint } from "../shared/route.ts";
import type { TraceContext } from "../shared/trace.ts";
import {
  HEADERS,
  PATHS,
  PROTOCOL_VERSION,
  type Credential,
  type PairingLinkPayload,
  type RedeemRequest,
  type RedeemResponse,
  type SealedBody,
  type SealedRedeemPlaintext,
} from "../shared/wire.ts";
import { sealTo } from "../envelope/index.ts";
import { createProof, thumbprint } from "../identity/index.ts";
import { resolveRoute } from "../routes/resolve.ts";
import { formatTraceparent, startSpan } from "../trace/index.ts";
import type { RedeemPairingInput } from "./index.ts";
import { readPairingLink } from "./link.ts";

export interface RedeemDeps {
  readonly sealTo: typeof sealTo;
}

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);

function readTarget(target: RedeemPairingInput["target"]): PairingLinkPayload {
  const payload =
    typeof target === "string" || target instanceof URL ? readPairingLink(target) : target;
  if (!payload) throw new FleetlinkError("invalid_link", "This is not a pairing link.");
  return payload;
}

function readRedeemResponse(value: unknown): RedeemResponse {
  if (
    !isRecord(value) ||
    typeof value.sessionId !== "string" ||
    typeof value.accessToken !== "string" ||
    value.tokenType !== "DPoP" ||
    !Array.isArray(value.scopes) ||
    !value.scopes.every((scope) => typeof scope === "string") ||
    typeof value.expiresAt !== "number"
  ) {
    throw new FleetlinkError("internal_error", "The machine answered the redeem with no session.");
  }
  return value as unknown as RedeemResponse;
}

/** The body of a 2xx answer, or the machine's coded error. */
async function readAnswer(response: Response): Promise<unknown> {
  // A proxy in the way may answer with HTML; the status then tells the story.
  const body: unknown = await response.json().catch(() => undefined);
  if (response.ok) return body;
  const error = isRecord(body) && isRecord(body.error) ? body.error : null;
  if (error && isErrorCode(error.code) && typeof error.message === "string") {
    throw FleetlinkError.fromWire({
      code: error.code,
      message: error.message,
      traceId: typeof error.traceId === "string" ? error.traceId : "",
    });
  }
  throw new FleetlinkError("internal_error", `The machine answered ${response.status}.`);
}

async function readDescriptor(
  endpoint: RouteEndpoint,
  expectedThumbprint: string,
  doFetch: typeof fetch,
  headers: Record<string, string>,
  signal: AbortSignal | undefined,
): Promise<PublicJwk> {
  const response = await doFetch(new URL(PATHS.descriptor, endpoint.httpUrl), {
    headers,
    ...(signal ? { signal } : {}),
  });
  const descriptor = await readAnswer(response);
  if (!isRecord(descriptor) || !isPublicJwk(descriptor.machineJwk)) {
    throw new FleetlinkError("internal_error", "The machine answered with no descriptor.");
  }
  // The thumbprint is computed from the key, never taken from the descriptor's own claim: the key
  // is what a sealed redeem encrypts to.
  if ((await thumbprint(descriptor.machineJwk)) !== expectedThumbprint) {
    throw new FleetlinkError("machine_mismatch", "This is not the machine the link names.");
  }
  return descriptor.machineJwk;
}

/** `redeemPairing` with its envelope seam open, so tests can stand in for `sealTo`. */
export async function redeemWith(input: RedeemPairingInput, deps: RedeemDeps): Promise<Credential> {
  const span = startSpan(input.trace, { hop: "client", name: "client.pair" });
  try {
    const credential = await pair(input, deps, span.context);
    span.annotate({ session: credential.sessionId });
    span.end("ok");
    return credential;
  } catch (error) {
    span.end(codeOf(error));
    throw error;
  }
}

const codeOf = (error: unknown) => (isFleetlinkError(error) ? error.code : "internal_error");

/** Runs one step of the pairing in a child span of `parent` that the machine's span continues. */
async function step<T>(
  input: RedeemPairingInput,
  parent: TraceContext,
  name: string,
  run: (headers: Record<string, string>) => Promise<T>,
): Promise<T> {
  const span = startSpan(input.trace, { parent, hop: "client", name });
  try {
    const value = await run({ [HEADERS.traceparent]: formatTraceparent(span.context) });
    span.end("ok");
    return value;
  } catch (error) {
    span.end(codeOf(error));
    throw error;
  }
}

async function pair(
  input: RedeemPairingInput,
  deps: RedeemDeps,
  trace: TraceContext,
): Promise<Credential> {
  const payload = readTarget(input.target);
  const doFetch = input.fetch ?? fetch;
  const { signal } = input;
  const { endpoint } = await resolveRoute(payload.endpoints, {
    routes: input.routes,
    ...(input.preference ? { preference: input.preference } : {}),
    ...(input.trace ? { trace: input.trace } : {}),
    ...(signal ? { signal } : {}),
    fetch: doFetch,
    parentTrace: trace,
  });
  const machineJwk = await step(input, trace, "client.identity", (headers) =>
    readDescriptor(endpoint, payload.machineThumbprint, doFetch, headers, signal),
  );

  const url = new URL(PATHS.redeem, endpoint.httpUrl).toString();
  const request: RedeemRequest = {
    secret: payload.secret,
    ...(input.label === undefined ? {} : { label: input.label }),
  };
  const answer = await step(input, trace, "client.redeem", async (headers) => {
    const proof = await createProof({ key: input.key, method: "POST", url });
    const post = (body: unknown, extra: Record<string, string> = {}) =>
      doFetch(url, {
        method: "POST",
        headers: { ...headers, ...extra, "content-type": "application/json" },
        body: JSON.stringify(body),
        ...(signal ? { signal } : {}),
      });
    if (!endpoint.needsEnvelope) {
      return readRedeemResponse(await readAnswer(await post(request, { [HEADERS.dpop]: proof })));
    }
    const plaintext: SealedRedeemPlaintext = { ...request, proof, htu: url };
    const sealed = await deps.sealTo(machineJwk, utf8(JSON.stringify(plaintext)));
    const reply = await readAnswer(await post({ sealed: sealed.box } satisfies SealedBody));
    if (!isRecord(reply) || !isRecord(reply.sealed)) {
      throw new FleetlinkError("envelope_required", "The machine answered a sealed redeem openly.");
    }
    const opened = await sealed.openReply(reply.sealed as unknown as SealedBody["sealed"]);
    let parsed: unknown;
    try {
      parsed = JSON.parse(fromUtf8(opened));
    } catch {
      // Left undefined, so `readRedeemResponse` reports the coded failure.
    }
    return readRedeemResponse(parsed);
  });

  return {
    v: PROTOCOL_VERSION,
    machine: { thumbprint: payload.machineThumbprint, jwk: machineJwk },
    sessionId: answer.sessionId,
    accessToken: answer.accessToken,
    scopes: answer.scopes,
    expiresAt: answer.expiresAt,
    endpoints: payload.endpoints,
    label: payload.label ?? null,
  };
}

/**
 * Device side: resolves a route, reads the machine descriptor and checks its thumbprint against the
 * link (`machine_mismatch`), then redeems: a DPoP-signed JSON body on a private endpoint, a body
 * sealed to the machine key on one that needs the envelope. With `trace` it records `client.pair`
 * and under it `route.probe`, `client.identity` and `client.redeem`; each request carries its
 * span's `traceparent`, so the machine's spans continue the same trace.
 */
export function redeemPairing(input: RedeemPairingInput): Promise<Credential> {
  return redeemWith(input, { sealTo });
}

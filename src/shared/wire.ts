// The HTTP half of the protocol: paths, headers, bodies and the defaults both ends agree on.
// CONTRACT.md describes the same thing for people; change both together.
import type { WireError } from "./errors.ts";
import type { PublicJwk } from "./keys.ts";
import type { RouteEndpoint } from "./route.ts";

export const PROTOCOL_VERSION = 1;

/** Paths, resolved against `RouteEndpoint.httpUrl`. */
export const PATHS = {
  /** `GET`, open on every listener. Answers a `MachineDescriptor`. */
  descriptor: "/.well-known/fleetlink",
  /** `POST`, open on every listener, rate-limited. Grant secret in, credential out. */
  redeem: "/fleetlink/redeem",
  /** `POST`, DPoP-authenticated, private listeners only. Answers a `TicketResponse`. */
  ticket: "/fleetlink/ticket",
  /** WebSocket upgrade. `?ticket=` on private listeners; no ticket and an envelope handshake on public ones. */
  socket: "/fleetlink/ws",
} as const;

/** Query parameter that carries a WebSocket ticket on the upgrade URL. */
export const TICKET_QUERY_PARAM = "ticket";

/**
 * Query parameter that carries the device's `traceparent` on the upgrade URL, since neither browsers
 * nor Node's `WebSocket` can set headers on an upgrade. A `traceparent` header, when present, wins.
 */
export const TRACEPARENT_QUERY_PARAM = "traceparent";

/** Key, after the `#` of a pairing link, of the base64url JSON `PairingLinkPayload`. */
export const PAIRING_LINK_PARAM = "fleetlink";

/** Header names, lowercase. */
export const HEADERS = {
  authorization: "authorization",
  dpop: "dpop",
  traceparent: "traceparent",
  /** Response header naming the trace the machine recorded the request under. */
  traceId: "x-fleetlink-trace-id",
  wwwAuthenticate: "www-authenticate",
} as const;

/** Request headers a browser may send cross-origin. */
export const CORS_ALLOWED_HEADERS = [
  "authorization",
  "content-type",
  "dpop",
  "traceparent",
] as const;
export const CORS_ALLOWED_METHODS = ["GET", "POST", "OPTIONS"] as const;
/** Response headers a browser script may read. */
export const CORS_EXPOSED_HEADERS = ["www-authenticate", "x-fleetlink-trace-id"] as const;
export const CORS_MAX_AGE_SECONDS = 600;

/**
 * How much a listener trusts the path to it. `private`: loopback or a tailnet, where no one else
 * reads the bytes; the full HTTP API is open. `public`: a tunnel through someone else's server;
 * only the descriptor, a sealed redeem and an enveloped socket are open.
 */
export type Exposure = "private" | "public";

/** What `GET /.well-known/fleetlink` answers. Public: it holds no secret. */
export interface MachineDescriptor {
  readonly v: typeof PROTOCOL_VERSION;
  readonly machineJwk: PublicJwk;
  readonly machineThumbprint: string;
  /** The exposure of the listener that answered. */
  readonly exposure: Exposure;
}

/** An envelope `sealTo` box: ECDH with the machine's key, AES-256-GCM. */
export interface SealedBox {
  readonly v: typeof PROTOCOL_VERSION;
  /** The sender's ephemeral ECDH public key. */
  readonly epk: PublicJwk;
  /** base64url, 12 bytes. */
  readonly iv: string;
  /** base64url ciphertext with its 16-byte tag. */
  readonly ct: string;
}

/**
 * Body of `POST /fleetlink/redeem` on a private listener, as JSON. The `DPoP` header carries a
 * proof for this request, and the session is bound to the key that signed it.
 */
export interface RedeemRequest {
  readonly secret: string;
  /** Shown in the machine's session list. */
  readonly label?: string;
}

/**
 * Plaintext of the sealed redeem body on a public listener. The proof travels inside, with the
 * URL it was signed for, since the tunnel may rewrite the `Host` the machine sees.
 */
export interface SealedRedeemPlaintext extends RedeemRequest {
  readonly proof: string;
  readonly htu: string;
}

/** Body of `POST /fleetlink/redeem` on a public listener, and of its answer. */
export interface SealedBody {
  readonly sealed: SealedBox;
}

/** Answer to a redeem; on a public listener this JSON is sealed back with the request's box. */
export interface RedeemResponse {
  readonly sessionId: string;
  /** Opaque, DPoP-bound to the redeeming key. The machine stores only its hash. */
  readonly accessToken: string;
  readonly tokenType: "DPoP";
  readonly scopes: readonly string[];
  /** Epoch milliseconds. */
  readonly expiresAt: number;
}

/** Answer to `POST /fleetlink/ticket`. A ticket opens one socket, once. */
export interface TicketResponse {
  readonly ticket: string;
  readonly expiresAt: number;
}

/** Body of every non-2xx answer. */
export interface ErrorBody {
  readonly error: WireError;
}

/** What a device keeps after pairing. Holds a secret: store it like a password. */
export interface Credential {
  readonly v: typeof PROTOCOL_VERSION;
  readonly machine: { readonly thumbprint: string; readonly jwk: PublicJwk };
  readonly sessionId: string;
  readonly accessToken: string;
  readonly scopes: readonly string[];
  /** Epoch milliseconds. */
  readonly expiresAt: number;
  /** From the pairing link, in the machine's order. */
  readonly endpoints: readonly RouteEndpoint[];
  readonly label: string | null;
}

/** What a pairing link carries after the `#`, so no server on the way sees the secret. */
export interface PairingLinkPayload {
  readonly v: typeof PROTOCOL_VERSION;
  readonly endpoints: readonly RouteEndpoint[];
  readonly machineThumbprint: string;
  /** One-time grant secret. */
  readonly secret: string;
  /** The machine's name, for the device's confirm screen. */
  readonly label?: string;
}

/** Defaults both ends agree on. */
export const DEFAULTS = {
  /** A grant's lifetime when `createGrant` gets no `ttlSeconds`. */
  grantTtlSeconds: 300,
  sessionTtlSeconds: 30 * 24 * 60 * 60,
  ticketTtlSeconds: 60,
  /** DPoP `iat` may be this old; T3 Code's window. */
  proofMaxAgeSeconds: 300,
  /** DPoP `iat` may be this far in the future. */
  proofClockSkewSeconds: 5,
  requestTimeoutMs: 15_000,
  /** The machine's deadline is this much shorter than the client's timeout. */
  deadlineMarginMs: 1_000,
  heartbeatMs: 15_000,
  /** A public listener closes a socket that has not completed the envelope handshake by then. */
  handshakeTimeoutMs: 10_000,
  redeemLimit: { max: 10, windowMs: 60_000 },
  /** Events each topic keeps for replay. */
  logCapacity: 1_000,
  /** Idle topics (no subscribers) whose replay events stay in memory. */
  logIdleTopics: 32,
  maxFrameBytes: 1024 * 1024,
} as const;

/**
 * The machine's deadline for a request the client will wait `timeoutMs` for: a second shorter, so a
 * hang still ends in a `deadline_exceeded` answer and a finished trace before the client gives up.
 * Timeouts of two seconds or less get half.
 */
export function machineDeadlineMs(timeoutMs: number): number {
  const margin = DEFAULTS.deadlineMarginMs;
  return timeoutMs > 2 * margin ? timeoutMs - margin : Math.floor(timeoutMs / 2);
}

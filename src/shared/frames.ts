// The WebSocket half of the protocol. Every frame is one JSON text message with a `t` field.
// On a route that needs the envelope, the socket carries `env-open`, `env-accept` and then only
// `sealed` frames, whose plaintext is one of the stream frames below.
import { DEFAULTS } from "./wire.ts";
import { isErrorCode, isHostErrorCode, type WireError } from "./errors.ts";
import type { PublicJwk } from "./keys.ts";
import type { RouteEndpoint } from "./route.ts";

/** First frame on every socket, machine to device, once the socket is authenticated. */
export interface HelloFrame {
  readonly t: "hello";
  readonly v: 1;
  /** Changes when the machine's event log restarts; cursors from another epoch get a `gap`. */
  readonly epoch: string;
  readonly sessionId: string;
  readonly scopes: readonly string[];
  /** The machine's key thumbprint. */
  readonly machine: string;
  /** The machine pings this often; silence for twice as long means the socket is dead. */
  readonly heartbeatMs: number;
  /**
   * The endpoints the machine publishes now, in its order of preference. The device merges them into
   * what it probes, so a route renamed after pairing still reaches the machine.
   */
  readonly endpoints?: readonly RouteEndpoint[];
  readonly trace?: string;
}

/** Machine to device, after `hello`: the machine's published endpoints changed. Same use as `hello.endpoints`. */
export interface EndpointsFrame {
  readonly t: "endpoints";
  readonly endpoints: readonly RouteEndpoint[];
}

/** A topic's state at `seq`, sent on subscribe without a usable cursor. Events with `seq` above it follow. */
export interface SnapshotFrame {
  readonly t: "snapshot";
  readonly topic: string;
  readonly seq: number;
  readonly data: unknown;
  readonly trace?: string;
}

/** One event. `seq` counts from 1 per topic and never skips. */
export interface EventFrame {
  readonly t: "event";
  readonly topic: string;
  readonly seq: number;
  readonly data: unknown;
  /** When the machine appended it, epoch milliseconds. */
  readonly at: number;
  /** The `traceparent` of whatever appended it. */
  readonly trace?: string;
}

/** The cursor is older than the log holds, or from another epoch. A fresh `snapshot` follows. */
export interface GapFrame {
  readonly t: "gap";
  readonly topic: string;
  /** The cursor the device asked to resume after. */
  readonly from: number;
  /** The oldest seq the log still holds. */
  readonly oldest: number;
  readonly head: number;
  readonly trace?: string;
}

/** Device to machine. Built-in methods: `subscribe`, `unsubscribe`, `trace.get`. */
export interface RequestFrame {
  readonly t: "req";
  /** Unique among this socket's pending requests. */
  readonly id: string;
  readonly method: string;
  readonly params?: unknown;
  /** How long the device waits; the machine's deadline is `machineDeadlineMs(timeoutMs)`. */
  readonly timeoutMs: number;
  /** `traceparent` of the device's request span. */
  readonly trace: string;
}

export type ResponseFrame =
  | {
      readonly t: "res";
      readonly id: string;
      readonly ok: true;
      readonly result?: unknown;
      readonly trace: string;
    }
  | {
      readonly t: "res";
      readonly id: string;
      readonly ok: false;
      readonly error: WireError;
      readonly trace: string;
    };

/** Either side; the other answers `pong` with the same `ts`. */
export interface PingFrame {
  readonly t: "ping";
  readonly ts: number;
}

export interface PongFrame {
  readonly t: "pong";
  readonly ts: number;
}

/** Frames that travel in the clear on private routes, and inside `sealed` frames on public ones. */
export type StreamFrame =
  | HelloFrame
  | EndpointsFrame
  | SnapshotFrame
  | EventFrame
  | GapFrame
  | RequestFrame
  | ResponseFrame
  | PingFrame
  | PongFrame;

/**
 * Device to machine, first frame on a public socket. `sig` is the device key's ECDSA P-256 SHA-256
 * signature (raw r‖s, base64url) over the open transcript in CONTRACT.md.
 */
export interface EnvelopeOpenFrame {
  readonly t: "env-open";
  readonly v: 1;
  readonly sessionId: string;
  /** The device's static public key; its thumbprint must be the session's. */
  readonly client: PublicJwk;
  /** The device's ephemeral ECDH public key for this socket. */
  readonly epk: PublicJwk;
  /** base64url, 16 random bytes. */
  readonly nonce: string;
  /** Epoch seconds; the machine applies the DPoP time window and remembers `nonce`. */
  readonly iat: number;
  readonly sig: string;
}

/** Machine to device. `sig` is the machine key's signature over the accept transcript. */
export interface EnvelopeAcceptFrame {
  readonly t: "env-accept";
  readonly v: 1;
  readonly epk: PublicJwk;
  readonly nonce: string;
  readonly sig: string;
}

/** One stream frame, encrypted. `n` counts from 0 per direction and never skips or repeats. */
export interface SealedFrame {
  readonly t: "sealed";
  readonly n: number;
  /** base64url AES-256-GCM ciphertext with its tag. */
  readonly d: string;
}

export type EnvelopeFrame = EnvelopeOpenFrame | EnvelopeAcceptFrame | SealedFrame;

export type Frame = StreamFrame | EnvelopeFrame;

/** WebSocket close codes. The close reason is the `ErrorCode`. */
export const CLOSE_CODES = {
  normal: 1000,
  goingAway: 1001,
  /** A frame that failed `parseFrame`, or a plaintext frame on a public socket. */
  badFrame: 4400,
  /** Missing or used ticket, failed envelope handshake. */
  unauthorized: 4401,
  /** The session was revoked or expired while the socket was open. */
  revoked: 4403,
  /** No envelope handshake before `DEFAULTS.handshakeTimeoutMs`. */
  handshakeTimeout: 4408,
  rateLimited: 4429,
  internal: 4500,
} as const;

/** Methods the machine endpoint answers itself. Host handlers cannot take these names. */
export const BUILT_IN_METHODS = {
  /** Params `SubscribeParams`, result `SubscribeResult`, then snapshot, replay or gap frames. */
  subscribe: "subscribe",
  /** Params `{ topic }`, result `{ topic }`. */
  unsubscribe: "unsubscribe",
  /** Params `{ traceId }`, result `{ spans: Span[] }`: the machine's spans for that trace. */
  traceGet: "trace.get",
} as const;

export interface SubscribeParams {
  readonly topic: string;
  /** Resume after this seq. Omit for a snapshot. */
  readonly from?: number;
  /** The `hello.epoch` the cursor came from. With a non-zero `from`, a missing or different epoch means `gap`. */
  readonly epoch?: string;
}

export interface SubscribeResult {
  readonly topic: string;
  /** What follows the response: a snapshot, replayed events, or a gap then a snapshot. */
  readonly mode: "snapshot" | "replay" | "gap";
  readonly head: number;
}

const TRACEPARENT = /^00-(?!0{32})[0-9a-f]{32}-(?!0{16})[0-9a-f]{16}-[0-9a-f]{2}$/;

type Fields = Record<string, unknown>;

const isObject = (value: unknown): value is Fields =>
  typeof value === "object" && value !== null && !Array.isArray(value);
const isText = (value: unknown): value is string => typeof value === "string" && value.length > 0;
const isSeq = (value: unknown): value is number =>
  Number.isSafeInteger(value) && Number(value) >= 0;
const isTime = (value: unknown): value is number =>
  typeof value === "number" && Number.isFinite(value) && value >= 0;
const isTrace = (value: unknown): value is string =>
  typeof value === "string" && TRACEPARENT.test(value);
const optionalTrace = (value: unknown) => value === undefined || isTrace(value);
const isStrings = (value: unknown): value is string[] =>
  Array.isArray(value) && value.every((item) => typeof item === "string");
const isEndpoints = (value: unknown): value is RouteEndpoint[] =>
  Array.isArray(value) &&
  value.every(
    (item) =>
      isObject(item) &&
      isText(item.route) &&
      isText(item.httpUrl) &&
      URL.canParse(item.httpUrl) &&
      isText(item.wsUrl) &&
      URL.canParse(item.wsUrl) &&
      typeof item.needsEnvelope === "boolean",
  );

const isBase64Url = (value: unknown): value is string =>
  typeof value === "string" && /^[A-Za-z0-9_-]+$/.test(value);

/** True for a public P-256 JWK; false when it carries a private `d`. */
export function isPublicJwk(value: unknown): value is PublicJwk {
  return (
    isObject(value) &&
    value.kty === "EC" &&
    value.crv === "P-256" &&
    isBase64Url(value.x) &&
    isBase64Url(value.y) &&
    !("d" in value)
  );
}

function isWireError(value: unknown): value is WireError {
  return (
    isObject(value) &&
    (isErrorCode(value.code) || isHostErrorCode(value.code)) &&
    typeof value.message === "string" &&
    typeof value.traceId === "string"
  );
}

// Typed by the unions, so a new frame type fails to compile until it has a validator here.
const streamValidators: Record<StreamFrame["t"], (frame: Fields) => boolean> = {
  hello: (f) =>
    f.v === 1 &&
    isText(f.epoch) &&
    isText(f.sessionId) &&
    isStrings(f.scopes) &&
    isText(f.machine) &&
    isTime(f.heartbeatMs) &&
    (f.endpoints === undefined || isEndpoints(f.endpoints)) &&
    optionalTrace(f.trace),
  endpoints: (f) => isEndpoints(f.endpoints),
  snapshot: (f) => isText(f.topic) && isSeq(f.seq) && "data" in f && optionalTrace(f.trace),
  event: (f) =>
    isText(f.topic) &&
    isSeq(f.seq) &&
    Number(f.seq) >= 1 &&
    "data" in f &&
    isTime(f.at) &&
    optionalTrace(f.trace),
  gap: (f) =>
    isText(f.topic) && isSeq(f.from) && isSeq(f.oldest) && isSeq(f.head) && optionalTrace(f.trace),
  req: (f) =>
    isText(f.id) &&
    isText(f.method) &&
    isTime(f.timeoutMs) &&
    f.timeoutMs !== 0 &&
    isTrace(f.trace),
  res: (f) =>
    isText(f.id) &&
    isTrace(f.trace) &&
    ((f.ok === true && !("error" in f)) || (f.ok === false && isWireError(f.error))),
  ping: (f) => isTime(f.ts),
  pong: (f) => isTime(f.ts),
};

const validators: Record<Frame["t"], (frame: Fields) => boolean> = {
  ...streamValidators,
  "env-open": (f) =>
    f.v === 1 &&
    isText(f.sessionId) &&
    isPublicJwk(f.client) &&
    isPublicJwk(f.epk) &&
    isBase64Url(f.nonce) &&
    isTime(f.iat) &&
    isBase64Url(f.sig),
  "env-accept": (f) =>
    f.v === 1 && isPublicJwk(f.epk) && isBase64Url(f.nonce) && isBase64Url(f.sig),
  sealed: (f) => isSeq(f.n) && isBase64Url(f.d),
};

/** True when `value` is a well-formed frame. Checks shape only, never signatures or scopes. */
export function isFrame(value: unknown): value is Frame {
  if (!isObject(value) || typeof value.t !== "string" || !Object.hasOwn(validators, value.t))
    return false;
  return validators[value.t as Frame["t"]](value);
}

/** True when `value` is a well-formed stream frame: what a `sealed` frame may carry. */
export function isStreamFrame(value: unknown): value is StreamFrame {
  return isFrame(value) && Object.hasOwn(streamValidators, value.t);
}

/**
 * Parses one WebSocket text message. Returns null for anything that is not a frame: invalid JSON,
 * an unknown `t`, a missing field, or more than `DEFAULTS.maxFrameBytes` characters.
 */
export function parseFrame(text: string): Frame | null {
  if (text.length > DEFAULTS.maxFrameBytes) return null;
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    // Not JSON is just another malformed frame; the caller closes with `bad_frame`.
    return null;
  }
  return isFrame(value) ? value : null;
}

/** Serializes a frame for `send`. */
export function encodeFrame(frame: Frame): string {
  return JSON.stringify(frame);
}

/** Builds an error `res` frame. */
export function errorResponse(id: string, error: WireError, trace: string): ResponseFrame {
  return { t: "res", id, ok: false, error, trace };
}

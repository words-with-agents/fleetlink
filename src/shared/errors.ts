// Every failure the library reports has a stable code from this list. Codes cross the wire (HTTP
// error bodies, `res` frames, close reasons), so removing or renaming one is a breaking change;
// adding one is not.

/** Why a DPoP proof failed verification. The same codes T3 Code's verifier returns. */
export const PROOF_FAILURE_CODES = [
  "missing_proof",
  "malformed_proof",
  "key_mismatch",
  "method_mismatch",
  "url_mismatch",
  "access_token_hash_mismatch",
  "time_window",
  "invalid_signature",
  "invalid_proof",
] as const;
export type ProofFailureCode = (typeof PROOF_FAILURE_CODES)[number];

export const ERROR_CODES = [
  ...PROOF_FAILURE_CODES,
  /** A proof whose `jti` the replay guard has already seen. */
  "proof_replayed",

  // Pairing and sessions
  /** A pairing link that does not parse. */
  "invalid_link",
  /** A grant secret that is unknown, used, expired or revoked. One code, so a caller learns nothing about which. */
  "grant_invalid",
  /** The machine's key does not hash to the thumbprint the pairing link or credential names. */
  "machine_mismatch",
  /** No session for this token or key, or it has expired. */
  "session_invalid",
  "session_revoked",
  /** A WebSocket ticket that is unknown, used or expired. */
  "ticket_invalid",
  /** The session lacks a scope the action needs. */
  "insufficient_scope",
  "rate_limited",
  /** A browser `Origin` outside the endpoint's `allowedOrigins`. */
  "origin_not_allowed",

  // Stream and requests
  "bad_frame",
  "unknown_method",
  /** A handler threw something other than a `FleetlinkError`. */
  "handler_error",
  /** The client gave up waiting for a response. */
  "timeout",
  /** The machine stopped a handler at its deadline, a second before the client's timeout. */
  "deadline_exceeded",
  /** The socket closed with the request still pending, or the connection was closed. */
  "connection_closed",

  // Routes
  /** No route in the preference list reached the machine. */
  "no_route",
  "probe_failed",
  /** A listener or tunnel origin that is not a loopback address. */
  "origin_not_loopback",
  "route_publish_failed",
  /** The `tailscale` CLI is not installed or not on `PATH`. */
  "tailscale_not_installed",
  /** The node needs to log in to a tailnet. */
  "tailscale_logged_out",
  /** The node is installed but stopped, or `tailscaled` is not running. */
  "tailscale_stopped",
  /** `tailscale serve` refused the mapping (permission, HTTPS not enabled, port in use). */
  "tailscale_serve_refused",

  // Envelope
  /** A public listener got a plaintext frame or an unsealed redeem body. */
  "envelope_required",
  "envelope_bad_signature",
  /** A sealed frame whose counter is not the next one expected. */
  "envelope_replay",
  "envelope_decrypt_failed",
  "envelope_handshake_failed",

  // Tunnels
  "cloudflared_unsupported_platform",
  "cloudflared_download_failed",
  "cloudflared_checksum_mismatch",
  /** cloudflared exited and the supervisor has stopped restarting it. */
  "tunnel_exited",
  /** cloudflared did not report a connection within the time `ready` or `publish` allowed. */
  "tunnel_ready_timeout",
  "tunnel_limit_exceeded",
  "tunnel_provision_failed",
  "tunnel_deprovision_failed",
  "cloudflare_api_error",

  // Generic
  "invalid_request",
  "not_found",
  "internal_error",
] as const;
export type ErrorCode = (typeof ERROR_CODES)[number];

/**
 * A code a host defines for a refusal of its own, e.g. `host:session_busy`: `host:` and then 1 to
 * 64 of `a-z`, `0-9`, `_`, `.` and `-`, starting with a letter or digit. A handler throws it in a
 * `FleetlinkError` and the device receives it unchanged.
 */
export type HostErrorCode = `host:${string}`;

/** A code that may cross the wire: the library's own or a host's. */
export type WireErrorCode = ErrorCode | HostErrorCode;

const codes: ReadonlySet<string> = new Set(ERROR_CODES);
const HOST_ERROR_CODE = /^host:[a-z0-9][a-z0-9_.-]{0,63}$/u;

/** True only for the library's own codes. */
export function isErrorCode(value: unknown): value is ErrorCode {
  return typeof value === "string" && codes.has(value);
}

/** True for a well-formed host code. */
export function isHostErrorCode(value: unknown): value is HostErrorCode {
  return typeof value === "string" && HOST_ERROR_CODE.test(value);
}

/** The HTTP status a machine endpoint answers with for each code. Client-side codes map to 500. */
export function errorStatus(code: ErrorCode): number {
  if ((PROOF_FAILURE_CODES as readonly string[]).includes(code)) return 401;
  switch (code) {
    case "proof_replayed":
    case "grant_invalid":
    case "session_invalid":
    case "session_revoked":
    case "ticket_invalid":
      return 401;
    case "insufficient_scope":
    case "origin_not_allowed":
    case "origin_not_loopback":
      return 403;
    case "not_found":
    case "unknown_method":
      return 404;
    case "rate_limited":
    case "tunnel_limit_exceeded":
      return 429;
    case "invalid_request":
    case "invalid_link":
    case "bad_frame":
    case "envelope_required":
    case "envelope_bad_signature":
    case "envelope_replay":
    case "envelope_decrypt_failed":
    case "envelope_handshake_failed":
      return 400;
    case "timeout":
    case "deadline_exceeded":
    case "tunnel_ready_timeout":
      return 504;
    case "cloudflare_api_error":
    case "tunnel_provision_failed":
    case "tunnel_deprovision_failed":
      return 502;
    default:
      return 500;
  }
}

/** An error as it crosses the wire: in HTTP error bodies and in `res` frames. */
export interface WireError<Code extends WireErrorCode = ErrorCode> {
  readonly code: Code;
  /** For people. Never contains a secret, token or path. */
  readonly message: string;
  /** The trace the failure belongs to, so a person can quote it. */
  readonly traceId: string;
}

/**
 * The only error type the library throws or rejects with on purpose. `Code` is the library's union
 * unless a host code is given, e.g. `new FleetlinkError("host:session_busy", "The session is busy.")`.
 */
export class FleetlinkError<Code extends WireErrorCode = ErrorCode> extends Error {
  override readonly name = "FleetlinkError";
  readonly code: Code;
  readonly traceId: string | undefined;

  constructor(
    code: Code,
    message: string = code,
    options: { readonly traceId?: string; readonly cause?: unknown } = {},
  ) {
    super(message, options.cause === undefined ? undefined : { cause: options.cause });
    this.code = code;
    this.traceId = options.traceId;
  }

  /** Rebuilds the error a peer sent. */
  static fromWire<C extends WireErrorCode>(error: WireError<C>): FleetlinkError<C> {
    return new FleetlinkError(error.code, error.message, { traceId: error.traceId });
  }

  /** The wire form. `traceId` falls back to the given one when the error carries none. */
  toWire(traceId: string): WireError<Code> {
    return { code: this.code, message: this.message, traceId: this.traceId ?? traceId };
  }
}

export function isFleetlinkError(value: unknown): value is FleetlinkError {
  return value instanceof FleetlinkError;
}

/** A `FleetlinkError` with a host code, optionally a given one. */
export function isHostError<C extends HostErrorCode = HostErrorCode>(
  value: unknown,
  code?: C,
): value is FleetlinkError<C> {
  return (
    value instanceof FleetlinkError &&
    isHostErrorCode(value.code) &&
    (code === undefined || value.code === code)
  );
}

// fleetlink/pairing: one-time grants, scoped sessions bound to a device key, WebSocket tickets and
// revocation on the machine; redeeming a pairing link on the device. Scopes are opaque strings the
// host chooses; the library only checks that a session holds the ones an action needs.
import type { Clock } from "../shared/clock.ts";
import type { KeyPair } from "../shared/keys.ts";
import type { Route } from "../shared/route.ts";
import type { PairingStore } from "../shared/stores.ts";
import type { SpanRecorder, TraceContext } from "../shared/trace.ts";
import type { PairingLinkPayload, TicketResponse } from "../shared/wire.ts";
import type { ReplayGuard } from "../identity/index.ts";

export { buildPairingLink, type BuildPairingLinkInput, readPairingLink } from "./link.ts";
export { createPairingAuthority } from "./authority.ts";
export { redeemPairing } from "./redeem.ts";
export { memoryPairingStore, type PairingRecords } from "./store.ts";
export { filePairingStore, loadMachineKey } from "./file-store.ts";
export type {
  Credential,
  PairingLinkPayload,
  RedeemRequest,
  RedeemResponse,
  TicketResponse,
} from "../shared/wire.ts";
export type { GrantRecord, PairingStore, SessionRecord, TicketRecord } from "../shared/stores.ts";

export interface PairingAuthorityOptions {
  /** The machine's identity. Its thumbprint goes in pairing links; it signs envelope handshakes. */
  readonly machineKey: KeyPair;
  /** Default `memoryPairingStore()`. */
  readonly store?: PairingStore;
  /**
   * Guards both redeem and ticket proofs when given. Default: a memory guard for redeem proofs and
   * one over `store.rememberProof` for ticket proofs, so those stay spent across a restart.
   */
  readonly replay?: ReplayGuard;
  readonly clock?: Clock;
  /** Default `DEFAULTS.sessionTtlSeconds` (30 days). */
  readonly sessionTtlSeconds?: number;
  /** Default `DEFAULTS.ticketTtlSeconds` (60). */
  readonly ticketTtlSeconds?: number;
  readonly trace?: SpanRecorder;
}

export interface CreateGrantInput {
  /** What the session redeemed from this grant may do, e.g. `["read", "send"]`. Non-empty, no duplicates. */
  readonly scopes: readonly string[];
  /** Default `DEFAULTS.grantTtlSeconds` (300). Keep it short on public routes. */
  readonly ttlSeconds?: number;
  readonly label?: string;
}

/** A new grant. `secret` exists only here: put it in a pairing link and drop it. */
export interface IssuedGrant {
  readonly id: string;
  readonly secret: string;
  readonly scopes: readonly string[];
  readonly label: string | null;
  readonly expiresAt: number;
}

export interface RedeemInput {
  readonly secret: string;
  /** The device's DPoP proof for the redeem request. The session is bound to its key. */
  readonly proof: string;
  readonly method: string;
  /** The URL the proof must be for: the request URL, or `htu` from a sealed redeem body. */
  readonly url: string;
  readonly acceptedOrigins?: readonly string[];
  /** The device's name for itself, shown in `list()`. */
  readonly label?: string;
  readonly trace?: TraceContext;
}

/** An authenticated session as handlers and scope checks see it. */
export interface AuthenticatedSession {
  readonly sessionId: string;
  readonly scopes: readonly string[];
  /** Thumbprint of the device key the session is bound to. */
  readonly thumbprint: string;
  readonly label: string | null;
  readonly expiresAt: number;
}

export interface RedeemResult {
  readonly session: AuthenticatedSession;
  /** Shown once. The store keeps its hash. */
  readonly accessToken: string;
}

export interface AuthenticateOptions {
  /** See `VerifyProofInput.acceptedOrigins`. */
  readonly acceptedOrigins?: readonly string[];
  readonly trace?: TraceContext;
}

/** A grant as `list()` shows it: no secret, no hash. */
export interface GrantInfo {
  readonly id: string;
  readonly scopes: readonly string[];
  readonly label: string | null;
  readonly createdAt: number;
  readonly expiresAt: number;
  readonly consumedAt: number | null;
  readonly revokedAt: number | null;
}

/** A session as `list()` shows it: no token, no hash. */
export interface SessionInfo {
  readonly id: string;
  readonly scopes: readonly string[];
  readonly label: string | null;
  readonly thumbprint: string;
  readonly createdAt: number;
  readonly expiresAt: number;
  readonly revokedAt: number | null;
  readonly lastSeenAt: number | null;
}

export interface RevokeEvent {
  readonly id: string;
  readonly kind: "grant" | "session";
}

/**
 * The machine's side of pairing. Every failure rejects with a `FleetlinkError`: `grant_invalid`,
 * a proof failure code, `proof_replayed`, `session_invalid`, `session_revoked`, `ticket_invalid`.
 */
export interface PairingAuthority {
  readonly machineKey: KeyPair;
  readonly machineThumbprint: string;
  createGrant(input: CreateGrantInput): Promise<IssuedGrant>;
  /** Consumes the grant once, verifies and remembers the proof, and opens a session bound to its key. */
  redeem(input: RedeemInput): Promise<RedeemResult>;
  /**
   * Authenticates `Authorization: DPoP <token>` plus a `DPoP` proof with `ath`, bound to the
   * session's key, not replayed. Touches the session's `lastSeenAt`.
   */
  authenticate(request: Request, options?: AuthenticateOptions): Promise<AuthenticatedSession>;
  /** Authenticates a session by id and device key, for an envelope handshake the caller has verified. */
  verifySession(input: {
    readonly sessionId: string;
    readonly thumbprint: string;
  }): Promise<AuthenticatedSession>;
  /** Re-reads a session, e.g. before each request on a long-lived socket. Rejects once it is revoked or expired. */
  checkSession(sessionId: string): Promise<AuthenticatedSession>;
  issueTicket(session: AuthenticatedSession): Promise<TicketResponse>;
  /** Consumes a ticket once and returns its session, re-checked. */
  consumeTicket(ticket: string): Promise<AuthenticatedSession>;
  list(): Promise<{
    readonly grants: readonly GrantInfo[];
    readonly sessions: readonly SessionInfo[];
  }>;
  /**
   * Revokes a grant or session by id. Resolves false when neither exists. Revoking a grant that was
   * already redeemed also revokes the session it opened, which closes that session's sockets: the
   * safer reading of "take back this pairing". Listeners hear each revocation before it resolves.
   * When the store fails to save, listeners still hear it and then it rejects: what is open closes,
   * and calling it again saves the revocation.
   */
  revoke(id: string): Promise<boolean>;
  /** The machine endpoint listens here to close a revoked session's sockets. */
  onRevoke(listener: (event: RevokeEvent) => void): () => void;
}

export interface RedeemPairingInput {
  /** A pairing link or its parsed payload. */
  readonly target: string | URL | PairingLinkPayload;
  /** The device key the session will be bound to. */
  readonly key: KeyPair;
  /** Routes that can probe the payload's endpoints. Endpoints whose route id is not here are skipped. */
  readonly routes: readonly Route[];
  /** Route ids, most preferred first. Default: the payload's order. */
  readonly preference?: readonly string[];
  readonly label?: string;
  readonly fetch?: typeof fetch;
  readonly trace?: SpanRecorder;
  readonly signal?: AbortSignal;
}

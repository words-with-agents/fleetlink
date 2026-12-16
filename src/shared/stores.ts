// Persistence the host supplies. Each interface has an in-memory default in the layer that uses it
// (`memoryPairingStore` and `memoryReplayStore` in pairing and identity, `memoryTunnelStore` in
// tunnels); a host that must survive restarts passes its own. Methods that decide a race are atomic:
// an implementation over a database does them in one statement or transaction.
//
// Stores hold hashes (`sha256Base64Url`) of secrets, tokens and tickets, never the values.

/** A one-time pairing grant. */
export interface GrantRecord {
  readonly id: string;
  readonly secretHash: string;
  readonly scopes: readonly string[];
  readonly label: string | null;
  readonly createdAt: number;
  readonly expiresAt: number;
  readonly consumedAt: number | null;
  readonly revokedAt: number | null;
}

/** A paired device's session, bound to the thumbprint of the key that redeemed the grant. */
export interface SessionRecord {
  readonly id: string;
  readonly tokenHash: string;
  readonly thumbprint: string;
  readonly scopes: readonly string[];
  readonly label: string | null;
  readonly grantId: string;
  readonly createdAt: number;
  readonly expiresAt: number;
  readonly revokedAt: number | null;
  readonly lastSeenAt: number | null;
}

/** A WebSocket ticket. */
export interface TicketRecord {
  readonly ticketHash: string;
  readonly sessionId: string;
  readonly expiresAt: number;
}

/** Grants, sessions and tickets for one machine. Default: `memoryPairingStore()` from `fleetlink/pairing`. */
export interface PairingStore {
  putGrant(grant: GrantRecord): Promise<void>;
  /**
   * Atomically marks the grant consumed at `now` and returns it as it was before, or returns null
   * when it is unknown, consumed, revoked or expired at `now`. Two concurrent calls with the same
   * hash never both succeed.
   */
  consumeGrant(secretHash: string, now: number): Promise<GrantRecord | null>;
  putSession(session: SessionRecord): Promise<void>;
  getSession(id: string): Promise<SessionRecord | null>;
  sessionByTokenHash(tokenHash: string): Promise<SessionRecord | null>;
  touchSession(id: string, now: number): Promise<void>;
  putTicket(ticket: TicketRecord): Promise<void>;
  /** Atomically deletes and returns the ticket, or null when unknown or expired at `now`. */
  consumeTicket(ticketHash: string, now: number): Promise<TicketRecord | null>;
  list(): Promise<{
    readonly grants: readonly GrantRecord[];
    readonly sessions: readonly SessionRecord[];
  }>;
  /** Marks the grant or session with this id revoked. Returns which it was, or null if neither. */
  revoke(id: string, now: number): Promise<"grant" | "session" | null>;
  /**
   * The replay store for proofs that mint tickets: keeps `key` until `expiresAt` and returns false
   * when it was already there at `now`. Atomic, and resolves only once a restart would remember
   * the key, so a captured proof cannot mint a ticket again after the machine restarts. Forgets
   * keys once `expiresAt` passes.
   */
  rememberProof(key: string, expiresAt: number, now: number): Promise<boolean>;
}

/** Remembers proof ids until they can no longer pass the time window. Default: `memoryReplayStore()` from `fleetlink/identity`. */
export interface ReplayStore {
  /** Stores `key` until `expiresAt`. Returns false when it was already there: a replay. Atomic. */
  remember(key: string, expiresAt: number): Promise<boolean>;
}

/** Identifies one machine's tunnel. */
export interface TunnelKey {
  /** Who asked: an account, a user. Limits count per owner. */
  readonly owner: string;
  readonly machineId: string;
}

/** One machine's managed tunnel, as the allocator records it step by step. */
export interface TunnelAllocation extends TunnelKey {
  readonly hostname: string;
  readonly tunnelName: string;
  readonly tunnelId: string | null;
  readonly dnsRecordId: string | null;
  readonly readyAt: number | null;
  /**
   * Rewritten by every mutation. A release or deprovision claims the allocation only while the
   * generation it loaded still holds, so a provision that raced it keeps its fresh tunnel.
   */
  readonly generation: string;
}

/** Managed tunnel allocations. Default: `memoryTunnelStore()` from `fleetlink/tunnels`. */
export interface TunnelStore {
  get(key: TunnelKey): Promise<TunnelAllocation | null>;
  /**
   * Returns the key's live allocation, or creates one with no tunnel or DNS record yet. A released
   * allocation is made live again (`readyAt` cleared) and keeps its hostname. With `maxPerOwner`,
   * rejects with `FleetlinkError` `tunnel_limit_exceeded` instead of creating or reviving one when
   * the owner already holds that many live allocations. The count and the write are one atomic
   * step: a store shared by several allocator processes must do both in one transaction (or under
   * a per-owner lock), or concurrent provisions for different machines all pass the limit.
   */
  reserve(
    input: TunnelKey & {
      readonly hostname: string;
      readonly tunnelName: string;
      readonly maxPerOwner?: number;
    },
  ): Promise<TunnelAllocation>;
  /**
   * Allocations this owner holds that are not released, for `maxPerOwner`. A released one has
   * `readyAt` set and `tunnelId` cleared.
   */
  countByOwner(owner: string): Promise<number>;
  recordTunnel(input: TunnelKey & { readonly tunnelId: string }): Promise<void>;
  recordDns(input: TunnelKey & { readonly dnsRecordId: string }): Promise<void>;
  markReady(input: TunnelKey & { readonly at: number }): Promise<void>;
  /** Clears the tunnel id if both it and the generation still match. Returns whether it did. */
  claimRelease(
    input: TunnelKey & { readonly tunnelId: string; readonly generation: string },
  ): Promise<boolean>;
  /** Claims the whole allocation for teardown if the generation matches. Returns the claim's generation or null. */
  claimDeprovision(input: TunnelKey & { readonly generation: string }): Promise<string | null>;
  /** Deletes the allocation if the generation is still the claim's. */
  removeClaimed(input: TunnelKey & { readonly generation: string }): Promise<boolean>;
}

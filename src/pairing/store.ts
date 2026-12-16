// Portions derived from T3 Code (https://github.com/pingdotgg/t3code).
// Copyright (c) 2026 T3 Tools Inc. MIT License; see NOTICE.
import { constantTimeEqual } from "../shared/encoding.ts";
import type { GrantRecord, PairingStore, SessionRecord, TicketRecord } from "../shared/stores.ts";

/**
 * Every record is matched by scanning all of them with `constantTimeEqual`, so neither a `Map`
 * lookup nor an early return tells a caller how close a guess came. Each method's body runs without
 * an `await`, which makes it atomic on one event loop: of two concurrent consumes, one sees the
 * record already gone.
 */
function find<T>(records: Iterable<T>, hashOf: (record: T) => string, hash: string): T | null {
  let match: T | null = null;
  for (const record of records) if (constantTimeEqual(hashOf(record), hash)) match = record;
  return match;
}

/** The part of a store worth keeping: grants, sessions and the proofs still inside their window. */
export interface PairingRecords {
  readonly grants: readonly GrantRecord[];
  readonly sessions: readonly SessionRecord[];
  /** Proof key to expiry, epoch ms. Absent in files written before proofs were kept. */
  readonly proofs?: Readonly<Record<string, number>>;
}

/**
 * Proofs held at once. Past it new proofs are refused as replays rather than an old one forgotten.
 * Only sessions' ticket requests land here, each kept about 300 s, so a file stays a few KB.
 */
const MAX_PROOFS = 10_000;

/**
 * A `PairingStore` in `Map`s, starting from `saved` when given. Nothing survives a restart, so
 * paired devices must pair again; `filePairingStore` keeps them on Node.
 */
export function memoryPairingStore(saved?: PairingRecords): PairingStore {
  return memoryPairingRecords(saved).store;
}

/** The memory store and what of it a file keeps. */
export function memoryPairingRecords(saved?: PairingRecords): {
  readonly store: PairingStore;
  readonly records: () => PairingRecords;
} {
  const grants = new Map(saved?.grants.map((grant) => [grant.id, grant]));
  const sessions = new Map(saved?.sessions.map((session) => [session.id, session]));
  const tickets = new Set<TicketRecord>();
  const proofs = new Map(Object.entries(saved?.proofs ?? {}));

  const store: PairingStore = {
    async putGrant(grant) {
      grants.set(grant.id, grant);
    },
    async consumeGrant(secretHash, now) {
      const grant = find(grants.values(), (record) => record.secretHash, secretHash);
      if (!grant || grant.consumedAt !== null || grant.revokedAt !== null) return null;
      if (now >= grant.expiresAt) return null;
      grants.set(grant.id, { ...grant, consumedAt: now });
      return grant;
    },
    async putSession(session) {
      sessions.set(session.id, session);
    },
    async getSession(id) {
      return sessions.get(id) ?? null;
    },
    async sessionByTokenHash(tokenHash) {
      return find(sessions.values(), (record) => record.tokenHash, tokenHash);
    },
    async touchSession(id, now) {
      const session = sessions.get(id);
      if (session) sessions.set(id, { ...session, lastSeenAt: now });
    },
    async putTicket(ticket) {
      tickets.add(ticket);
    },
    async consumeTicket(ticketHash, now) {
      for (const ticket of tickets) if (ticket.expiresAt <= now) tickets.delete(ticket);
      const ticket = find(tickets, (record) => record.ticketHash, ticketHash);
      if (!ticket) return null;
      tickets.delete(ticket);
      return ticket;
    },
    async list() {
      return { grants: [...grants.values()], sessions: [...sessions.values()] };
    },
    async revoke(id, now) {
      const grant = grants.get(id);
      if (grant) {
        if (grant.revokedAt === null) grants.set(id, { ...grant, revokedAt: now });
        return "grant";
      }
      const session = sessions.get(id);
      if (session) {
        if (session.revokedAt === null) sessions.set(id, { ...session, revokedAt: now });
        return "session";
      }
      return null;
    },
    async rememberProof(key, expiresAt, now) {
      for (const [stored, until] of proofs) if (until <= now) proofs.delete(stored);
      if (proofs.has(key) || proofs.size >= MAX_PROOFS) return false;
      proofs.set(key, expiresAt);
      return true;
    },
  };
  return {
    store,
    records: () => ({
      grants: [...grants.values()],
      sessions: [...sessions.values()],
      proofs: Object.fromEntries(proofs),
    }),
  };
}

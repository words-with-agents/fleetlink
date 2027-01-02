// Portions derived from T3 Code (https://github.com/pingdotgg/t3code).
// Copyright (c) 2026 T3 Tools Inc. MIT License; see NOTICE.
// The machine's side of pairing: one-time grants, sessions bound to the redeeming key, DPoP-bound
// access tokens and WebSocket tickets. Grant secrets, tokens and tickets are random, handed out
// once, and stored only as SHA-256 hashes.
import { systemClock } from "../shared/clock.ts";
import { randomToken, sha256Base64Url } from "../shared/encoding.ts";
import { FleetlinkError, isFleetlinkError } from "../shared/errors.ts";
import type { SessionRecord } from "../shared/stores.ts";
import type { TraceContext } from "../shared/trace.ts";
import { DEFAULTS, HEADERS } from "../shared/wire.ts";
import {
  createReplayGuard,
  verifyProof,
  type ReplayGuard,
  type VerifyProofInput,
} from "../identity/index.ts";
import { startSpan } from "../trace/index.ts";
import type {
  AuthenticatedSession,
  PairingAuthority,
  PairingAuthorityOptions,
  RevokeEvent,
} from "./index.ts";
import { memoryPairingStore } from "./store.ts";

const DPOP_SCHEME = /^DPoP[ \t]+(\S+)[ \t]*$/i;

function toSession(record: SessionRecord): AuthenticatedSession {
  return {
    sessionId: record.id,
    scopes: record.scopes,
    thumbprint: record.thumbprint,
    label: record.label,
    expiresAt: record.expiresAt,
  };
}

function validScopes(scopes: readonly string[]): boolean {
  return (
    scopes.length > 0 &&
    scopes.every((scope) => typeof scope === "string" && scope !== "") &&
    new Set(scopes).size === scopes.length
  );
}

function validTtl(seconds: number): boolean {
  return Number.isFinite(seconds) && seconds > 0;
}

export async function createPairingAuthority(
  options: PairingAuthorityOptions,
): Promise<PairingAuthority> {
  const { machineKey } = options;
  const clock = options.clock ?? systemClock;
  const store = options.store ?? memoryPairingStore();
  // A ticket request's proof stays spent across a restart, so the store keeps it. A redeem proof
  // replayed after a restart finds its grant consumed, or binds a session to a key the replayer
  // lacks, so memory is enough there and a flood of redeem attempts never touches the store.
  const redeemReplay = options.replay ?? createReplayGuard({ clock });
  const ticketReplay =
    options.replay ??
    createReplayGuard({
      clock,
      store: { remember: (key, expiresAt) => store.rememberProof(key, expiresAt, clock.now()) },
    });
  const sessionTtlMs = (options.sessionTtlSeconds ?? DEFAULTS.sessionTtlSeconds) * 1000;
  const ticketTtlMs = (options.ticketTtlSeconds ?? DEFAULTS.ticketTtlSeconds) * 1000;
  const revokeListeners = new Set<(event: RevokeEvent) => void>();

  /** Runs `work` in a `machine` span under `parent`, ending it with the failure's code. */
  async function traced<T>(
    name: string,
    parent: TraceContext | undefined,
    work: (annotate: (attributes: Record<string, string>) => void) => Promise<T>,
  ): Promise<T> {
    const span = startSpan(options.trace, { parent, hop: "machine", name, clock });
    try {
      const result = await work((attributes) => span.annotate(attributes));
      span.end("ok");
      return result;
    } catch (error) {
      span.end(isFleetlinkError(error) ? error.code : "internal_error");
      throw error;
    }
  }

  /** Verifies a proof and remembers its `jti`; returns the proof key's thumbprint. */
  async function checkProof(input: VerifyProofInput, replay: ReplayGuard): Promise<string> {
    const result = await verifyProof({ ...input, now: clock.now() });
    if (!result.ok) throw new FleetlinkError(result.code, result.reason);
    if (!(await replay.check(result))) {
      throw new FleetlinkError("proof_replayed", "This DPoP proof was already used.");
    }
    return result.thumbprint;
  }

  /** The session if it is live: `session_revoked` once revoked, `session_invalid` once expired. */
  function live(record: SessionRecord | null): AuthenticatedSession {
    if (!record) throw new FleetlinkError("session_invalid", "Unknown session.");
    if (record.revokedAt !== null) {
      throw new FleetlinkError("session_revoked", "This session was revoked.");
    }
    if (clock.now() >= record.expiresAt) {
      throw new FleetlinkError("session_invalid", "This session has expired.");
    }
    return toSession(record);
  }

  return {
    machineKey,
    machineThumbprint: machineKey.thumbprint,

    async createGrant(input) {
      if (!validScopes(input.scopes)) {
        throw new FleetlinkError("invalid_request", "A grant needs non-empty, distinct scopes.");
      }
      const ttlSeconds = input.ttlSeconds ?? DEFAULTS.grantTtlSeconds;
      if (!validTtl(ttlSeconds)) {
        throw new FleetlinkError(
          "invalid_request",
          "A grant lifetime must be a positive number of seconds.",
        );
      }
      const secret = randomToken(32);
      const now = clock.now();
      const grant = {
        id: randomToken(16),
        secretHash: await sha256Base64Url(secret),
        scopes: [...input.scopes],
        label: input.label ?? null,
        createdAt: now,
        expiresAt: now + ttlSeconds * 1000,
        consumedAt: null,
        revokedAt: null,
      };
      await store.putGrant(grant);
      return {
        id: grant.id,
        secret,
        scopes: grant.scopes,
        label: grant.label,
        expiresAt: grant.expiresAt,
      };
    },

    redeem(input) {
      return traced("machine.pairing.redeem", input.trace, async (annotate) => {
        // The proof is checked and its `jti` spent before the grant, so a bad or replayed proof
        // never burns the grant a legitimate device is about to redeem.
        const thumbprint = await checkProof(
          {
            proof: input.proof,
            method: input.method,
            url: input.url,
            ...(input.acceptedOrigins ? { acceptedOrigins: input.acceptedOrigins } : {}),
          },
          redeemReplay,
        );
        const now = clock.now();
        const grant = await store.consumeGrant(await sha256Base64Url(input.secret), now);
        // Unknown, used, expired and revoked look the same, so a caller learns nothing about which.
        if (!grant) throw new FleetlinkError("grant_invalid", "This pairing grant is not valid.");
        annotate({ grant: grant.id });

        const accessToken = randomToken(32);
        const record: SessionRecord = {
          id: randomToken(16),
          tokenHash: await sha256Base64Url(accessToken),
          thumbprint,
          scopes: grant.scopes,
          // The machine owner's name for the grant wins over the name the device gives itself.
          label: grant.label ?? input.label ?? null,
          grantId: grant.id,
          createdAt: now,
          expiresAt: now + sessionTtlMs,
          revokedAt: null,
          lastSeenAt: null,
        };
        await store.putSession(record);
        // A revoke that landed between consuming the grant and storing the session missed it.
        const { grants } = await store.list();
        if (grants.find((stored) => stored.id === grant.id)?.revokedAt !== null) {
          await store.revoke(record.id, clock.now());
          throw new FleetlinkError("grant_invalid", "This pairing grant is not valid.");
        }
        annotate({ session: record.id });
        return { session: toSession(record), accessToken };
      });
    },

    authenticate(request, authOptions = {}) {
      return traced("machine.pairing.authenticate", authOptions.trace, async (annotate) => {
        const token = DPOP_SCHEME.exec(request.headers.get(HEADERS.authorization) ?? "")?.[1];
        if (!token) throw new FleetlinkError("session_invalid", "Missing DPoP access token.");
        const record = await store.sessionByTokenHash(await sha256Base64Url(token));
        if (!record) throw new FleetlinkError("session_invalid", "Unknown access token.");
        annotate({ session: record.id });
        // Key binding first: only the holder of the session's key learns whether it still holds.
        await checkProof(
          {
            proof: request.headers.get(HEADERS.dpop),
            method: request.method,
            url: request.url,
            expectedThumbprint: record.thumbprint,
            accessToken: token,
            ...(authOptions.acceptedOrigins
              ? { acceptedOrigins: authOptions.acceptedOrigins }
              : {}),
          },
          ticketReplay,
        );
        const session = live(record);
        await store.touchSession(record.id, clock.now());
        return session;
      });
    },

    async verifySession({ sessionId, thumbprint }) {
      const record = await store.getSession(sessionId);
      if (record && record.thumbprint !== thumbprint) {
        throw new FleetlinkError("session_invalid", "The session is bound to another key.");
      }
      const session = live(record);
      await store.touchSession(sessionId, clock.now());
      return session;
    },

    async checkSession(sessionId) {
      return live(await store.getSession(sessionId));
    },

    async issueTicket(session) {
      const ticket = randomToken(32);
      const expiresAt = clock.now() + ticketTtlMs;
      await store.putTicket({
        ticketHash: await sha256Base64Url(ticket),
        sessionId: session.sessionId,
        expiresAt,
      });
      return { ticket, expiresAt };
    },

    async consumeTicket(ticket) {
      const record = await store.consumeTicket(await sha256Base64Url(ticket), clock.now());
      if (!record) {
        throw new FleetlinkError("ticket_invalid", "This ticket is unknown, used or expired.");
      }
      return live(await store.getSession(record.sessionId));
    },

    async list() {
      const { grants, sessions } = await store.list();
      return {
        grants: grants.map((grant) => ({
          id: grant.id,
          scopes: grant.scopes,
          label: grant.label,
          createdAt: grant.createdAt,
          expiresAt: grant.expiresAt,
          consumedAt: grant.consumedAt,
          revokedAt: grant.revokedAt,
        })),
        sessions: sessions.map((session) => ({
          id: session.id,
          scopes: session.scopes,
          label: session.label,
          thumbprint: session.thumbprint,
          createdAt: session.createdAt,
          expiresAt: session.expiresAt,
          revokedAt: session.revokedAt,
          lastSeenAt: session.lastSeenAt,
        })),
      };
    },

    async revoke(id) {
      const now = clock.now();
      let failure: { readonly error: unknown } | undefined;
      // A store that cannot save has still been asked to revoke: close what is open, then reject.
      const write = async (target: string) => {
        try {
          return await store.revoke(target, now);
        } catch (error) {
          failure ??= { error };
          return undefined;
        }
      };
      const kind = await write(id);
      if (kind === null) return false;
      const events: RevokeEvent[] = [];
      if (kind === "session") {
        events.push({ id, kind });
      } else {
        const { grants, sessions } = await store.list().catch((error: unknown) => {
          if (!failure) throw error;
          // With no readable records, still close any socket matching the requested id.
          events.push({ id, kind: "session" });
          return { grants: [], sessions: [] };
        });
        if (kind === "grant" || grants.some((grant) => grant.id === id)) {
          events.push({ id, kind: "grant" });
          for (const session of sessions) {
            if (session.grantId !== id) continue;
            // An earlier attempt may have marked the session without saving it.
            await write(session.id);
            events.push({ id: session.id, kind: "session" });
          }
        } else if (sessions.some((session) => session.id === id)) {
          events.push({ id, kind: "session" });
        }
      }
      for (const event of events) {
        for (const listener of revokeListeners) {
          try {
            listener(event);
          } catch {
            // One broken listener must not keep the others, or the caller, from hearing it.
          }
        }
      }
      if (failure) throw failure.error;
      return true;
    },

    onRevoke(listener) {
      revokeListeners.add(listener);
      return () => revokeListeners.delete(listener);
    },
  };
}

// fleetlink/identity: P-256 keys, RFC 7638 thumbprints, DPoP proofs (RFC 9449) and the replay
// guard. WebCrypto only, so it runs in browsers, Workers and Node alike.
import type { Clock } from "../shared/clock.ts";
import type { ProofFailureCode } from "../shared/errors.ts";
import type { KeyPair, PrivateJwk, PublicJwk } from "../shared/keys.ts";
import type { ReplayStore } from "../shared/stores.ts";

export type { KeyPair, PrivateJwk, PublicJwk } from "../shared/keys.ts";
export { PROOF_FAILURE_CODES, type ProofFailureCode } from "../shared/errors.ts";
export type { ReplayStore } from "../shared/stores.ts";

export interface CreateKeyPairOptions {
  /**
   * Let `exportKeyPair` read the private key, so a machine can store it. Default false: a browser
   * key that can be kept in IndexedDB but never read out.
   */
  readonly extractable?: boolean;
}

/** Creates a P-256 identity: an ECDSA signing key and an ECDH agreement key over one scalar. */
export function createKeyPair(options?: CreateKeyPairOptions): Promise<KeyPair> {
  throw new Error("fleetlink: not implemented");
}

/** Rebuilds a stored identity. The result is extractable, as the JWK already is. */
export function importKeyPair(privateJwk: PrivateJwk): Promise<KeyPair> {
  throw new Error("fleetlink: not implemented");
}

/** The private JWK of an extractable pair. Rejects with a `TypeError` for a non-extractable one. */
export function exportKeyPair(keyPair: KeyPair): Promise<PrivateJwk> {
  throw new Error("fleetlink: not implemented");
}

/** RFC 7638 SHA-256 thumbprint, base64url: SHA-256 over `{"crv","kty","x","y"}` in that order. */
export function thumbprint(jwk: PublicJwk): Promise<string> {
  throw new Error("fleetlink: not implemented");
}

export interface CreateProofInput {
  readonly key: KeyPair;
  /** HTTP method, any case; the proof carries it uppercase. */
  readonly method: string;
  /** Request URL; the proof's `htu` drops its query and fragment. */
  readonly url: string;
  /** Adds `ath`, the base64url SHA-256 of the token, binding the proof to it. */
  readonly accessToken?: string;
  /** Epoch milliseconds; `iat` is its whole seconds. Default `Date.now()`. */
  readonly now?: number;
  /** Default: 16 random bytes, base64url. */
  readonly jti?: string;
}

/**
 * A DPoP proof: a compact ES256 JWT with header `{typ: "dpop+jwt", alg: "ES256", jwk}` and payload
 * `{htm, htu, jti, iat, ath?}`.
 */
export function createProof(input: CreateProofInput): Promise<string> {
  throw new Error("fleetlink: not implemented");
}

export interface VerifyProofInput {
  /** The `DPoP` header value. */
  readonly proof: string | null | undefined;
  readonly method: string;
  /** The URL the request reached, compared with `htu` after dropping query and fragment. */
  readonly url: string;
  /**
   * Other origins the same request may legitimately have been signed for: the machine's published
   * endpoints, when a proxy in front rewrote the `Host`. `htu` must then have the request's path.
   */
  readonly acceptedOrigins?: readonly string[];
  /** Fails with `key_mismatch` when the proof's key has another thumbprint. */
  readonly expectedThumbprint?: string;
  /** Fails with `access_token_hash_mismatch` unless `ath` hashes this token. */
  readonly accessToken?: string;
  /** Epoch milliseconds. Default `Date.now()`. */
  readonly now?: number;
  /** Default `DEFAULTS.proofMaxAgeSeconds` (300). `iat` may also be up to 5 s in the future. */
  readonly maxAgeSeconds?: number;
}

export type ProofResult =
  | {
      readonly ok: true;
      readonly thumbprint: string;
      readonly jwk: PublicJwk;
      readonly jti: string;
      /** Epoch seconds, from the proof. */
      readonly iat: number;
    }
  | { readonly ok: false; readonly code: ProofFailureCode; readonly reason: string };

/** Checks a DPoP proof. Never throws or rejects; replay is the `ReplayGuard`'s job. */
export function verifyProof(input: VerifyProofInput): Promise<ProofResult> {
  throw new Error("fleetlink: not implemented");
}

/** Refuses a proof id it has seen while that proof could still pass the time window. */
export interface ReplayGuard {
  /** Resolves true the first time for a `(thumbprint, jti)` pair and false on every replay. */
  check(input: {
    readonly thumbprint: string;
    readonly jti: string;
    /** Epoch seconds. The pair is remembered until `iat + maxAgeSeconds`. */
    readonly iat: number;
  }): Promise<boolean>;
}

export interface ReplayGuardOptions {
  /** Default `memoryReplayStore()`. */
  readonly store?: ReplayStore;
  /** Default `DEFAULTS.proofMaxAgeSeconds`. */
  readonly maxAgeSeconds?: number;
  readonly clock?: Clock;
}

export function createReplayGuard(options?: ReplayGuardOptions): ReplayGuard {
  throw new Error("fleetlink: not implemented");
}

/** A `ReplayStore` in a `Map`, pruned as entries expire. Lost on restart. */
export function memoryReplayStore(options?: { readonly clock?: Clock }): ReplayStore {
  throw new Error("fleetlink: not implemented");
}

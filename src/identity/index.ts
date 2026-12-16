// Portions derived from T3 Code (https://github.com/pingdotgg/t3code).
// Copyright (c) 2026 T3 Tools Inc. MIT License; see NOTICE.
// fleetlink/identity: P-256 keys, RFC 7638 thumbprints, DPoP proofs (RFC 9449) and the replay
// guard. WebCrypto only, so it runs in browsers, Workers and Node alike.
import type { Clock } from "../shared/clock.ts";
import { systemClock } from "../shared/clock.ts";
import {
  fromBase64Url,
  fromUtf8,
  randomToken,
  sha256Base64Url,
  toBase64Url,
  utf8,
} from "../shared/encoding.ts";
import type { ProofFailureCode } from "../shared/errors.ts";
import type { KeyPair, PrivateJwk, PublicJwk } from "../shared/keys.ts";
import type { ReplayStore } from "../shared/stores.ts";
import { DEFAULTS } from "../shared/wire.ts";

export type { KeyPair, PrivateJwk, PublicJwk } from "../shared/keys.ts";
export { PROOF_FAILURE_CODES, type ProofFailureCode } from "../shared/errors.ts";
export type { ReplayStore } from "../shared/stores.ts";

const DPOP_TYP = "dpop+jwt";
const DPOP_ALG = "ES256";
const ECDSA = { name: "ECDSA", namedCurve: "P-256" } as const;
const ECDH = { name: "ECDH", namedCurve: "P-256" } as const;

export interface CreateKeyPairOptions {
  /**
   * Let `exportKeyPair` read the private key, so a machine can store it. Default false: a browser
   * key that can be kept in IndexedDB but never read out.
   */
  readonly extractable?: boolean;
}

async function buildKeyPair(privateJwk: PrivateJwk, extractable: boolean): Promise<KeyPair> {
  // Only the key material: WebCrypto rejects a JWK whose `alg` or `key_ops` disagree with the usage.
  const jwk = { kty: "EC", crv: "P-256", x: privateJwk.x, y: privateJwk.y, d: privateJwk.d };
  const [signingKey, agreementKey] = await Promise.all([
    crypto.subtle.importKey("jwk", jwk, ECDSA, extractable, ["sign"]),
    crypto.subtle.importKey("jwk", jwk, ECDH, extractable, ["deriveBits"]),
  ]);
  const publicJwk: PublicJwk = { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y };
  return { publicJwk, thumbprint: await thumbprint(publicJwk), signingKey, agreementKey };
}

/** Creates a P-256 identity: an ECDSA signing key and an ECDH agreement key over one scalar. */
export async function createKeyPair(options: CreateKeyPairOptions = {}): Promise<KeyPair> {
  const generated = await crypto.subtle.generateKey(ECDSA, true, ["sign", "verify"]);
  const jwk = await crypto.subtle.exportKey("jwk", generated.privateKey);
  return buildKeyPair(jwk as PrivateJwk, options.extractable ?? false);
}

/** Rebuilds a stored identity. The result is extractable, as the JWK already is. */
export function importKeyPair(privateJwk: PrivateJwk): Promise<KeyPair> {
  return buildKeyPair(privateJwk, true);
}

/** The private JWK of an extractable pair. Rejects with a `TypeError` for a non-extractable one. */
export async function exportKeyPair(keyPair: KeyPair): Promise<PrivateJwk> {
  if (!keyPair.signingKey.extractable) throw new TypeError("The key pair is not extractable.");
  const jwk = await crypto.subtle.exportKey("jwk", keyPair.signingKey);
  return { kty: "EC", crv: "P-256", x: jwk.x!, y: jwk.y!, d: jwk.d! };
}

/** RFC 7638 SHA-256 thumbprint, base64url: SHA-256 over `{"crv","kty","x","y"}` in that order. */
export function thumbprint(jwk: PublicJwk): Promise<string> {
  return sha256Base64Url(
    `{"crv":${JSON.stringify(jwk.crv)},"kty":${JSON.stringify(jwk.kty)},"x":${JSON.stringify(jwk.x)},"y":${JSON.stringify(jwk.y)}}`,
  );
}

/** The URL without query and fragment, as RFC 9449 section 4.2 compares `htu`. Null when it does not parse. */
function normalizeHtu(url: string): string | null {
  try {
    const parsed = new URL(url);
    parsed.hash = "";
    parsed.search = "";
    return parsed.toString();
  } catch {
    return null;
  }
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
export async function createProof(input: CreateProofInput): Promise<string> {
  const htu = normalizeHtu(input.url);
  if (htu === null) throw new TypeError("The proof URL is not a valid URL.");
  const header = { typ: DPOP_TYP, alg: DPOP_ALG, jwk: input.key.publicJwk };
  const payload = {
    htm: input.method.toUpperCase(),
    htu,
    jti: input.jti ?? randomToken(16),
    iat: Math.floor((input.now ?? Date.now()) / 1000),
    ...(input.accessToken === undefined ? {} : { ath: await sha256Base64Url(input.accessToken) }),
  };
  const signingInput = `${toBase64Url(utf8(JSON.stringify(header)))}.${toBase64Url(utf8(JSON.stringify(payload)))}`;
  const signature = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    input.key.signingKey,
    utf8(signingInput),
  );
  return `${signingInput}.${toBase64Url(new Uint8Array(signature))}`;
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

function fail(code: ProofFailureCode, reason: string): ProofResult {
  return { ok: false, code, reason };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function nonEmptyString(value: unknown): value is string {
  return typeof value === "string" && value.length > 0;
}

/** Decoding failures throw (an invalid proof); text that is not JSON is `undefined` (a malformed one). */
function parseJson(segment: string): unknown {
  const text = fromUtf8(fromBase64Url(segment));
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

function readHeaderJwk(header: unknown): PublicJwk | null {
  if (!isRecord(header) || header.typ !== DPOP_TYP || header.alg !== DPOP_ALG) return null;
  const jwk = header.jwk;
  if (!isRecord(jwk) || jwk.kty !== "EC" || jwk.crv !== "P-256" || "d" in jwk) return null;
  if (!nonEmptyString(jwk.x) || !nonEmptyString(jwk.y)) return null;
  return { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y };
}

interface ProofClaims {
  readonly htm: string;
  readonly htu: string;
  readonly jti: string;
  readonly iat: number;
  readonly ath?: string;
}

function readClaims(payload: unknown): ProofClaims | null {
  if (!isRecord(payload)) return null;
  const { htm, htu, jti, iat, ath } = payload;
  if (!nonEmptyString(htm) || !nonEmptyString(htu) || !nonEmptyString(jti)) return null;
  if (typeof iat !== "number" || !Number.isInteger(iat)) return null;
  if (ath !== undefined && typeof ath !== "string") return null;
  return { htm, htu, jti, iat, ...(ath === undefined ? {} : { ath }) };
}

function htuMatches(
  htu: string,
  requestUrl: string,
  acceptedOrigins: readonly string[] | undefined,
): boolean {
  const normalized = normalizeHtu(requestUrl);
  if (normalized === null) return false;
  if (htu === normalized) return true;
  if (!acceptedOrigins?.length) return false;
  const claimed = URL.parse(htu);
  if (claimed === null) return false;
  if (claimed.search !== "" || claimed.hash !== "") return false;
  const accepted = acceptedOrigins.map((origin) => URL.parse(origin)?.origin);
  return accepted.includes(claimed.origin) && claimed.pathname === new URL(normalized).pathname;
}

/** Checks a DPoP proof. Never throws or rejects; replay is the `ReplayGuard`'s job. */
export async function verifyProof(input: VerifyProofInput): Promise<ProofResult> {
  if (!input.proof?.trim()) return fail("missing_proof", "Missing DPoP proof.");
  const parts = input.proof.split(".");
  const [encodedHeader, encodedPayload, encodedSignature] = parts;
  if (parts.length !== 3 || !encodedHeader || !encodedPayload || !encodedSignature) {
    return fail("malformed_proof", "Invalid DPoP compact JWT.");
  }

  try {
    const rawHeader = parseJson(encodedHeader);
    const rawClaims = parseJson(encodedPayload);
    const header = readHeaderJwk(rawHeader);
    if (header === null) return fail("malformed_proof", "Invalid DPoP JWT header.");
    const claims = readClaims(rawClaims);
    if (claims === null) return fail("malformed_proof", "Invalid DPoP JWT payload.");

    const proofThumbprint = await thumbprint(header);
    if (input.expectedThumbprint && proofThumbprint !== input.expectedThumbprint) {
      return fail("key_mismatch", "DPoP key thumbprint mismatch.");
    }
    if (claims.htm.toUpperCase() !== input.method.toUpperCase()) {
      return fail("method_mismatch", "DPoP method mismatch.");
    }
    if (!htuMatches(claims.htu, input.url, input.acceptedOrigins)) {
      return fail("url_mismatch", "DPoP URL mismatch.");
    }
    if (input.accessToken !== undefined) {
      if (claims.ath !== (await sha256Base64Url(input.accessToken))) {
        return fail("access_token_hash_mismatch", "DPoP access token hash mismatch.");
      }
    }

    const publicKey = await crypto.subtle.importKey("jwk", header, ECDSA, false, ["verify"]);
    const verified = await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      publicKey,
      fromBase64Url(encodedSignature),
      utf8(`${encodedHeader}.${encodedPayload}`),
    );
    if (!verified) return fail("invalid_signature", "Invalid DPoP signature.");

    const nowSeconds = Math.floor((input.now ?? Date.now()) / 1000);
    const maxAge = input.maxAgeSeconds ?? DEFAULTS.proofMaxAgeSeconds;
    if (
      claims.iat > nowSeconds + DEFAULTS.proofClockSkewSeconds ||
      nowSeconds - claims.iat > maxAge
    ) {
      return fail("time_window", "DPoP proof is outside the allowed time window.");
    }
    return { ok: true, thumbprint: proofThumbprint, jwk: header, jti: claims.jti, iat: claims.iat };
  } catch {
    return fail("invalid_proof", "Invalid DPoP proof.");
  }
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

export function createReplayGuard(options: ReplayGuardOptions = {}): ReplayGuard {
  const store = options.store ?? memoryReplayStore(options.clock ? { clock: options.clock } : {});
  const maxAge = options.maxAgeSeconds ?? DEFAULTS.proofMaxAgeSeconds;
  return {
    async check({ thumbprint: keyThumbprint, jti, iat }) {
      const key = await sha256Base64Url(`${keyThumbprint}:${jti}`);
      // `verifyProof` passes while floor(now / 1000) <= iat + maxAge, so the entry lives one second longer.
      return store.remember(key, (iat + maxAge + 1) * 1000);
    },
  };
}

export interface MemoryReplayStoreOptions {
  readonly clock?: Clock;
  /**
   * Most entries held at once. Past it the store refuses new ids (reports a replay) rather than
   * forget one, so memory stays bounded and a flood never lets an old proof through. Default 100000.
   */
  readonly maxEntries?: number;
}

/** A `ReplayStore` in a `Map`, pruned as entries expire. Lost on restart. */
export function memoryReplayStore(options: MemoryReplayStoreOptions = {}): ReplayStore {
  const clock = options.clock ?? systemClock;
  const maxEntries = options.maxEntries ?? 100_000;
  const entries = new Map<string, number>();
  let nextExpiry = Infinity;

  function prune(now: number): void {
    if (now < nextExpiry) return;
    nextExpiry = Infinity;
    for (const [key, expiresAt] of entries) {
      if (expiresAt <= now) entries.delete(key);
      else nextExpiry = Math.min(nextExpiry, expiresAt);
    }
  }

  return {
    remember(key, expiresAt) {
      const now = clock.now();
      prune(now);
      const existing = entries.get(key);
      if (existing !== undefined && existing > now) return Promise.resolve(false);
      if (expiresAt <= now) return Promise.resolve(true);
      if (existing === undefined && entries.size >= maxEntries) return Promise.resolve(false);
      entries.set(key, expiresAt);
      nextExpiry = Math.min(nextExpiry, expiresAt);
      return Promise.resolve(true);
    },
  };
}

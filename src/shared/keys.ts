/** A P-256 public key as a JWK. The only key type on the wire. */
export interface PublicJwk {
  readonly kty: "EC";
  readonly crv: "P-256";
  /** base64url, 32 bytes. */
  readonly x: string;
  /** base64url, 32 bytes. */
  readonly y: string;
}

/** A P-256 private key as a JWK, for a machine that stores its key on disk. Never sent anywhere. */
export interface PrivateJwk extends PublicJwk {
  /** base64url, 32 bytes. */
  readonly d: string;
}

/**
 * A device's or machine's identity: one P-256 scalar imported twice, as an ECDSA key that signs
 * DPoP proofs and envelope handshakes, and as an ECDH key that opens `sealTo` boxes.
 *
 * A browser's pair is non-extractable: it can be stored in IndexedDB (structured clone keeps
 * `CryptoKey`s) but never read back out. A machine's pair is created extractable so the host can
 * persist it with `exportKeyPair`.
 */
export interface KeyPair {
  readonly publicJwk: PublicJwk;
  /** RFC 7638 SHA-256 thumbprint of `publicJwk`, base64url. The stable name of this identity. */
  readonly thumbprint: string;
  /** ECDSA P-256 private key, usages `["sign"]`. */
  readonly signingKey: CryptoKey;
  /** ECDH P-256 private key over the same scalar, usages `["deriveBits"]`. */
  readonly agreementKey: CryptoKey;
}

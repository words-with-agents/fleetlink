// fleetlink/envelope: end-to-end encryption for routes through someone else's server. A socket's
// channel comes from ephemeral ECDH signed by both static keys, HKDF-SHA256 and AES-256-GCM with
// per-direction counters and the session id as associated data. `sealTo` protects the one HTTP
// call a public route carries, the redeem. CONTRACT.md fixes the transcripts and labels.
import type { KeyPair, PublicJwk } from "../shared/keys.ts";
import type {
  EnvelopeAcceptFrame,
  EnvelopeOpenFrame,
  SealedFrame,
  StreamFrame,
} from "../shared/frames.ts";
import type { SealedBox } from "../shared/wire.ts";

export type {
  EnvelopeAcceptFrame,
  EnvelopeFrame,
  EnvelopeOpenFrame,
  SealedFrame,
} from "../shared/frames.ts";
export type { SealedBox } from "../shared/wire.ts";

/** One socket's encrypted channel, the same shape on both ends. */
export interface Channel {
  readonly sessionId: string;
  /** Thumbprint of the other end's static key. */
  readonly peerThumbprint: string;
  /** Encrypts the next outgoing frame with the next counter. */
  seal(frame: StreamFrame): Promise<SealedFrame>;
  /**
   * Decrypts the next incoming frame. Rejects with `envelope_replay` when `n` is not the next
   * counter, `envelope_decrypt_failed` when the tag fails, `bad_frame` when the plaintext is not a
   * stream frame. After a rejection the channel refuses everything.
   */
  open(frame: SealedFrame): Promise<StreamFrame>;
}

export interface OpenChannelInput {
  /** The device key the session is bound to. */
  readonly key: KeyPair;
  /** From the credential; the accept signature must verify under it. */
  readonly machineJwk: PublicJwk;
  readonly sessionId: string;
  /** Sends `env-open` and resolves with the machine's `env-accept`. */
  readonly exchange: (open: EnvelopeOpenFrame) => Promise<EnvelopeAcceptFrame>;
  /** Epoch milliseconds for `iat`. */
  readonly now?: number;
}

/** Device side of the handshake. Rejects with `envelope_bad_signature` or `envelope_handshake_failed`. */
export function openChannel(input: OpenChannelInput): Promise<Channel> {
  throw new Error("fleetlink: not implemented");
}

export interface AcceptChannelInput {
  readonly machineKey: KeyPair;
  readonly open: EnvelopeOpenFrame;
  /**
   * Checks that the session exists, is live, and is bound to this device thumbprint; rejects
   * otherwise. Typically `PairingAuthority.verifySession`. Called after the signature verifies.
   */
  readonly authorize: (input: {
    readonly sessionId: string;
    readonly thumbprint: string;
  }) => Promise<unknown>;
  /** Refuses a replayed `(thumbprint, nonce)`; typically a `ReplayGuard` check. */
  readonly fresh?: (input: {
    readonly thumbprint: string;
    readonly nonce: string;
    readonly iat: number;
  }) => Promise<boolean>;
  readonly now?: number;
}

export interface AcceptedChannel {
  readonly channel: Channel;
  /** Send this back, in the clear, before any sealed frame. */
  readonly accept: EnvelopeAcceptFrame;
}

/**
 * Machine side. Rejects with `envelope_bad_signature`, `time_window`, `proof_replayed`, or
 * whatever `authorize` rejects with.
 */
export function acceptChannel(input: AcceptChannelInput): Promise<AcceptedChannel> {
  throw new Error("fleetlink: not implemented");
}

export interface SealedRequest {
  readonly box: SealedBox;
  /** Opens the machine's sealed answer with the same shared secret. */
  openReply(box: SealedBox): Promise<Uint8Array>;
}

/** Device side: seals bytes so only the holder of `machineJwk`'s private key can read them. */
export function sealTo(machineJwk: PublicJwk, bytes: Uint8Array): Promise<SealedRequest> {
  throw new Error("fleetlink: not implemented");
}

export interface OpenedRequest {
  readonly bytes: Uint8Array;
  /** Seals the answer back to the sender. */
  sealReply(bytes: Uint8Array): Promise<SealedBox>;
}

/** Machine side of `sealTo`. Rejects with `envelope_decrypt_failed`. */
export function openSealed(machineKey: KeyPair, box: SealedBox): Promise<OpenedRequest> {
  throw new Error("fleetlink: not implemented");
}

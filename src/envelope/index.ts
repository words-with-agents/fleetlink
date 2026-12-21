// fleetlink/envelope: end-to-end encryption for routes through someone else's server. A socket's
// channel comes from ephemeral ECDH signed by both static keys, HKDF-SHA256 and AES-256-GCM with
// per-direction counters and the session id as associated data. `sealTo` protects the one HTTP
// call a public route carries, the redeem. CONTRACT.md fixes the transcripts and labels.
import { fromBase64Url, fromUtf8, randomBytes, toBase64Url, utf8 } from "../shared/encoding.ts";
import { FleetlinkError, type ErrorCode } from "../shared/errors.ts";
import {
  isPublicJwk,
  isStreamFrame,
  type EnvelopeAcceptFrame,
  type EnvelopeOpenFrame,
  type SealedFrame,
  type StreamFrame,
} from "../shared/frames.ts";
import type { KeyPair, PublicJwk } from "../shared/keys.ts";
import { DEFAULTS, PROTOCOL_VERSION, type SealedBox } from "../shared/wire.ts";
import { thumbprint } from "../identity/index.ts";

export type {
  EnvelopeAcceptFrame,
  EnvelopeFrame,
  EnvelopeOpenFrame,
  SealedFrame,
} from "../shared/frames.ts";
export type { SealedBox } from "../shared/wire.ts";

const LABEL = "fleetlink-envelope-v1";
const SEAL_LABEL = "fleetlink-seal-v1";
const NONCE_BYTES = 16;
const IV_BYTES = 12;
const SIGNATURE_BYTES = 64;
const ECDH = { name: "ECDH", namedCurve: "P-256" } as const;
const ECDSA = { name: "ECDSA", namedCurve: "P-256" } as const;
const SIGN = { name: "ECDSA", hash: "SHA-256" } as const;

type Direction = "c2m" | "m2c";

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

const refuse = (code: ErrorCode, message: string) => new FleetlinkError(code, message);

/** Base64url that decodes to exactly `length` bytes, or null. */
function bytesOf(text: string, length?: number): Uint8Array<ArrayBuffer> | null {
  try {
    const bytes = fromBase64Url(text);
    return length === undefined || bytes.byteLength === length ? bytes : null;
  } catch {
    // Not base64url: the caller answers with its own code.
    return null;
  }
}

const transcript = (lines: readonly (string | number)[]) => utf8(lines.join("\n"));

function concat(left: Uint8Array, right: Uint8Array): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(left.byteLength + right.byteLength);
  out.set(left);
  out.set(right, left.byteLength);
  return out;
}

async function exportPublic(key: CryptoKey): Promise<PublicJwk> {
  const jwk = await crypto.subtle.exportKey("jwk", key);
  return { kty: "EC", crv: "P-256", x: jwk.x!, y: jwk.y! };
}

/** A fresh ephemeral ECDH pair. The private half never leaves WebCrypto. */
async function ephemeral(): Promise<{ privateKey: CryptoKey; publicJwk: PublicJwk }> {
  const pair = await crypto.subtle.generateKey(ECDH, false, ["deriveBits"]);
  return { privateKey: pair.privateKey, publicJwk: await exportPublic(pair.publicKey) };
}

/** The point as an ECDH public key, or null when it is not on P-256. */
async function importPeer(jwk: PublicJwk): Promise<CryptoKey | null> {
  try {
    return await crypto.subtle.importKey(
      "jwk",
      { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y },
      ECDH,
      false,
      [],
    );
  } catch {
    // An invalid point: the caller refuses the handshake or box.
    return null;
  }
}

async function verifySignature(jwk: PublicJwk, signature: string, data: Uint8Array<ArrayBuffer>) {
  const raw = bytesOf(signature, SIGNATURE_BYTES);
  if (!raw) return false;
  try {
    const key = await crypto.subtle.importKey(
      "jwk",
      { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y },
      ECDSA,
      false,
      ["verify"],
    );
    return await crypto.subtle.verify(SIGN, key, raw, data);
  } catch {
    // A key that does not import cannot have signed anything.
    return false;
  }
}

async function sign(key: KeyPair, data: Uint8Array<ArrayBuffer>): Promise<string> {
  return toBase64Url(new Uint8Array(await crypto.subtle.sign(SIGN, key.signingKey, data)));
}

/** HKDF-SHA256 keys from an ECDH secret: the raw bits are zeroed once WebCrypto holds them. */
async function hkdfKeys(
  privateKey: CryptoKey,
  peer: CryptoKey,
  salt: Uint8Array<ArrayBuffer>,
  infos: readonly [encrypt: string, decrypt: string],
): Promise<[CryptoKey, CryptoKey]> {
  const shared = new Uint8Array(
    await crypto.subtle.deriveBits({ name: "ECDH", public: peer }, privateKey, 256),
  );
  const base = await crypto.subtle.importKey("raw", shared, "HKDF", false, ["deriveKey"]);
  shared.fill(0);
  const derive = (info: string, usage: "encrypt" | "decrypt") =>
    crypto.subtle.deriveKey(
      { name: "HKDF", hash: "SHA-256", salt, info: utf8(info) },
      base,
      { name: "AES-GCM", length: 256 },
      false,
      [usage],
    );
  return Promise.all([derive(infos[0], "encrypt"), derive(infos[1], "decrypt")]);
}

/** 4 zero bytes then the counter as uint64 big-endian. */
function counterIv(n: number): Uint8Array<ArrayBuffer> {
  const iv = new Uint8Array(IV_BYTES);
  const hi = Math.floor(n / 0x100000000);
  const lo = n >>> 0;
  iv[4] = (hi >>> 24) & 0xff;
  iv[5] = (hi >>> 16) & 0xff;
  iv[6] = (hi >>> 8) & 0xff;
  iv[7] = hi & 0xff;
  iv[8] = (lo >>> 24) & 0xff;
  iv[9] = (lo >>> 16) & 0xff;
  iv[10] = (lo >>> 8) & 0xff;
  iv[11] = lo & 0xff;
  return iv;
}

/** Appends decimal ASCII digits of a non-negative integer `n` to a pre-encoded UTF-8 prefix. */
function aadWithCounter(prefix: Uint8Array, n: number): Uint8Array<ArrayBuffer> {
  const digits = String(n);
  const out = new Uint8Array(prefix.byteLength + digits.length);
  out.set(prefix);
  for (let i = 0; i < digits.length; i++) out[prefix.byteLength + i] = digits.charCodeAt(i);
  return out;
}

function createChannel(input: {
  sessionId: string;
  peerThumbprint: string;
  sendKey: CryptoKey;
  receiveKey: CryptoKey;
  send: Direction;
  receive: Direction;
}): Channel {
  const { sessionId } = input;
  let sent = 0;
  let expected = 0;
  let broken: FleetlinkError | null = null;
  const sendAadPrefix = utf8(`${sessionId}|${input.send}|`);
  const receiveAadPrefix = utf8(`${sessionId}|${input.receive}|`);
  const fail = (code: ErrorCode, message: string): never => {
    broken = refuse(code, message);
    throw broken;
  };

  return {
    sessionId,
    peerThumbprint: input.peerThumbprint,
    async seal(frame) {
      // The counter is the IV; past 2^53 it would stop being exact, so the channel ends instead.
      if (!Number.isSafeInteger(sent)) throw refuse("envelope_replay", "The send counter ran out.");
      const n = sent++;
      const ciphertext = await crypto.subtle.encrypt(
        {
          name: "AES-GCM",
          iv: counterIv(n),
          additionalData: aadWithCounter(sendAadPrefix, n),
          tagLength: 128,
        },
        input.sendKey,
        utf8(JSON.stringify(frame)),
      );
      return { t: "sealed", n, d: toBase64Url(new Uint8Array(ciphertext)) };
    },
    async open(frame) {
      if (broken) throw broken;
      if (frame.n !== expected) fail("envelope_replay", "A sealed frame arrived out of order.");
      // Taken before the await, so a second call cannot claim the same counter.
      const n = expected++;
      const data =
        bytesOf(frame.d) ?? fail("envelope_decrypt_failed", "A sealed frame is not base64url.");
      let plaintext: Uint8Array;
      try {
        plaintext = new Uint8Array(
          await crypto.subtle.decrypt(
            {
              name: "AES-GCM",
              iv: counterIv(n),
              additionalData: aadWithCounter(receiveAadPrefix, n),
              tagLength: 128,
            },
            input.receiveKey,
            data,
          ),
        );
      } catch {
        return fail("envelope_decrypt_failed", "A sealed frame failed to open.");
      }
      let value: unknown;
      try {
        value = JSON.parse(fromUtf8(plaintext));
      } catch {
        return fail("bad_frame", "A sealed frame does not hold JSON.");
      }
      if (!isStreamFrame(value))
        return fail("bad_frame", "A sealed frame does not hold a stream frame.");
      return value as StreamFrame;
    },
  };
}

function openTranscript(
  open: Pick<EnvelopeOpenFrame, "sessionId" | "nonce" | "iat">,
  machineThumbprint: string,
  clientThumbprint: string,
  deviceEpkThumbprint: string,
) {
  return transcript([
    LABEL,
    "open",
    open.sessionId,
    machineThumbprint,
    clientThumbprint,
    deviceEpkThumbprint,
    open.nonce,
    open.iat,
  ]);
}

function acceptTranscript(
  sessionId: string,
  machineThumbprint: string,
  clientThumbprint: string,
  deviceEpkThumbprint: string,
  machineEpkThumbprint: string,
  deviceNonce: string,
  machineNonce: string,
) {
  return transcript([
    LABEL,
    "accept",
    sessionId,
    machineThumbprint,
    clientThumbprint,
    deviceEpkThumbprint,
    machineEpkThumbprint,
    deviceNonce,
    machineNonce,
  ]);
}

/** Device side of the handshake. Rejects with `envelope_bad_signature` or `envelope_handshake_failed`. */
export async function openChannel(input: OpenChannelInput): Promise<Channel> {
  const { key, sessionId } = input;
  const [machineThumbprint, mine] = await Promise.all([thumbprint(input.machineJwk), ephemeral()]);
  const deviceEpkThumbprint = await thumbprint(mine.publicJwk);
  const nonce = toBase64Url(randomBytes(NONCE_BYTES));
  const iat = Math.floor((input.now ?? Date.now()) / 1000);
  const open: EnvelopeOpenFrame = {
    t: "env-open",
    v: PROTOCOL_VERSION,
    sessionId,
    client: key.publicJwk,
    epk: mine.publicJwk,
    nonce,
    iat,
    sig: await sign(
      key,
      openTranscript(
        { sessionId, nonce, iat },
        machineThumbprint,
        key.thumbprint,
        deviceEpkThumbprint,
      ),
    ),
  };

  const accept = await input.exchange(open);
  const machineNonce = bytesOf(accept.nonce, NONCE_BYTES);
  if (accept.v !== PROTOCOL_VERSION || !isPublicJwk(accept.epk) || !machineNonce)
    throw refuse("envelope_handshake_failed", "The machine's accept is malformed.");
  const signed = acceptTranscript(
    sessionId,
    machineThumbprint,
    key.thumbprint,
    deviceEpkThumbprint,
    await thumbprint(accept.epk),
    nonce,
    accept.nonce,
  );
  if (!(await verifySignature(input.machineJwk, accept.sig, signed)))
    throw refuse("envelope_bad_signature", "The accept is not signed by the paired machine.");
  const peer = await importPeer(accept.epk);
  if (!peer) throw refuse("envelope_handshake_failed", "The machine's ephemeral key is invalid.");

  const salt = concat(fromBase64Url(nonce), machineNonce);
  const [sendKey, receiveKey] = await hkdfKeys(mine.privateKey, peer, salt, [
    `${LABEL} c2m`,
    `${LABEL} m2c`,
  ]);
  return createChannel({
    sessionId,
    peerThumbprint: machineThumbprint,
    sendKey,
    receiveKey,
    send: "c2m",
    receive: "m2c",
  });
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
 * Machine side. Checks the open signature, then `iat` against the DPoP window, then `authorize`,
 * then `fresh`: only a paired device can make the machine remember a nonce. Rejects with
 * `envelope_bad_signature`, `envelope_handshake_failed`, `time_window`, `proof_replayed`, or
 * whatever `authorize` rejects with.
 */
export async function acceptChannel(input: AcceptChannelInput): Promise<AcceptedChannel> {
  const { open, machineKey } = input;
  const deviceNonce = bytesOf(open.nonce, NONCE_BYTES);
  if (open.v !== PROTOCOL_VERSION || !deviceNonce)
    throw refuse("envelope_handshake_failed", "The device's open is malformed.");
  const [clientThumbprint, deviceEpkThumbprint] = await Promise.all([
    thumbprint(open.client),
    thumbprint(open.epk),
  ]);
  const signed = openTranscript(open, machineKey.thumbprint, clientThumbprint, deviceEpkThumbprint);
  if (!(await verifySignature(open.client, open.sig, signed)))
    throw refuse("envelope_bad_signature", "The open is not signed by the device key it names.");

  const nowSeconds = Math.floor((input.now ?? Date.now()) / 1000);
  if (
    open.iat > nowSeconds + DEFAULTS.proofClockSkewSeconds ||
    nowSeconds - open.iat > DEFAULTS.proofMaxAgeSeconds
  )
    throw refuse("time_window", "The open is outside the allowed time window.");
  await input.authorize({ sessionId: open.sessionId, thumbprint: clientThumbprint });
  if (
    input.fresh &&
    !(await input.fresh({ thumbprint: clientThumbprint, nonce: open.nonce, iat: open.iat }))
  )
    throw refuse("proof_replayed", "This handshake was seen before.");
  const peer = await importPeer(open.epk);
  if (!peer) throw refuse("envelope_handshake_failed", "The device's ephemeral key is invalid.");

  const mine = await ephemeral();
  const machineNonce = randomBytes(NONCE_BYTES);
  const nonce = toBase64Url(machineNonce);
  const accept: EnvelopeAcceptFrame = {
    t: "env-accept",
    v: PROTOCOL_VERSION,
    epk: mine.publicJwk,
    nonce,
    sig: await sign(
      machineKey,
      acceptTranscript(
        open.sessionId,
        machineKey.thumbprint,
        clientThumbprint,
        deviceEpkThumbprint,
        await thumbprint(mine.publicJwk),
        open.nonce,
        nonce,
      ),
    ),
  };
  const [sendKey, receiveKey] = await hkdfKeys(
    mine.privateKey,
    peer,
    concat(deviceNonce, machineNonce),
    [`${LABEL} m2c`, `${LABEL} c2m`],
  );
  return {
    accept,
    channel: createChannel({
      sessionId: open.sessionId,
      peerThumbprint: clientThumbprint,
      sendKey,
      receiveKey,
      send: "m2c",
      receive: "c2m",
    }),
  };
}

export interface SealedRequest {
  readonly box: SealedBox;
  /** Opens the machine's sealed answer with the same shared secret. */
  openReply(box: SealedBox): Promise<Uint8Array>;
}

const sameKey = (a: PublicJwk, b: PublicJwk) => a.x === b.x && a.y === b.y;

async function encryptBox(key: CryptoKey, epk: PublicJwk, bytes: Uint8Array): Promise<SealedBox> {
  const iv = randomBytes(IV_BYTES);
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, new Uint8Array(bytes));
  return { v: PROTOCOL_VERSION, epk, iv: toBase64Url(iv), ct: toBase64Url(new Uint8Array(ct)) };
}

async function decryptBox(key: CryptoKey, box: SealedBox): Promise<Uint8Array> {
  const iv = bytesOf(box.iv, IV_BYTES);
  const ct = bytesOf(box.ct);
  if (box.v !== PROTOCOL_VERSION || !iv || !ct)
    throw refuse("envelope_decrypt_failed", "The sealed box is malformed.");
  try {
    return new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, ct));
  } catch {
    throw refuse("envelope_decrypt_failed", "The sealed box failed to open.");
  }
}

/** Device side: seals bytes so only the holder of `machineJwk`'s private key can read them. */
export async function sealTo(machineJwk: PublicJwk, bytes: Uint8Array): Promise<SealedRequest> {
  const machine = await importPeer(machineJwk);
  if (!machine) throw refuse("envelope_handshake_failed", "The machine key is invalid.");
  const mine = await ephemeral();
  const [requestKey, replyKey] = await hkdfKeys(mine.privateKey, machine, new Uint8Array(0), [
    `${SEAL_LABEL} request`,
    `${SEAL_LABEL} reply`,
  ]);
  return {
    box: await encryptBox(requestKey, mine.publicJwk, bytes),
    async openReply(box) {
      if (!isPublicJwk(box.epk) || !sameKey(box.epk, mine.publicJwk))
        throw refuse("envelope_decrypt_failed", "The reply belongs to another box.");
      return decryptBox(replyKey, box);
    },
  };
}

export interface OpenedRequest {
  readonly bytes: Uint8Array;
  /** Seals the answer back to the sender. */
  sealReply(bytes: Uint8Array): Promise<SealedBox>;
}

/** Machine side of `sealTo`. Rejects with `envelope_decrypt_failed`. */
export async function openSealed(machineKey: KeyPair, box: SealedBox): Promise<OpenedRequest> {
  const peer = isPublicJwk(box.epk) ? await importPeer(box.epk) : null;
  if (!peer) throw refuse("envelope_decrypt_failed", "The sealed box's key is invalid.");
  // The reply key decrypts on the device; here it only encrypts, and the request key the reverse.
  const [replyKey, requestKey] = await hkdfKeys(machineKey.agreementKey, peer, new Uint8Array(0), [
    `${SEAL_LABEL} reply`,
    `${SEAL_LABEL} request`,
  ]);
  const epk: PublicJwk = { kty: "EC", crv: "P-256", x: box.epk.x, y: box.epk.y };
  return {
    bytes: await decryptBox(requestKey, box),
    sealReply: (bytes) => encryptBox(replyKey, epk, bytes),
  };
}

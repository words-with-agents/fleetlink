// The envelope against itself, against an attacker on the path, and against node:crypto computing
// the HKDF and AES-GCM steps of CONTRACT.md independently.
import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createPrivateKey,
  createPublicKey,
  diffieHellman,
  generateKeyPairSync,
  hkdfSync,
  sign as nodeSign,
  verify as nodeVerify,
  type KeyObject,
} from "node:crypto";
import { afterEach, describe, expect, it, vi } from "vite-plus/test";
import {
  acceptChannel,
  openChannel,
  openSealed,
  sealTo,
  type AcceptChannelInput,
  type Channel,
  type EnvelopeAcceptFrame,
  type EnvelopeOpenFrame,
  type SealedBox,
  type SealedFrame,
} from "../src/envelope/index.ts";
import { createKeyPair, exportKeyPair } from "../src/identity/index.ts";
import { sealedTransport } from "../src/client/transport.ts";
import { fromBase64Url, fromUtf8, toBase64Url, utf8 } from "../src/shared/encoding.ts";
import { FleetlinkError } from "../src/shared/errors.ts";
import { encodeFrame, parseFrame, type Frame, type StreamFrame } from "../src/shared/frames.ts";
import type { KeyPair, PublicJwk } from "../src/shared/keys.ts";
import type { WebSocketLike } from "../src/shared/socket.ts";
import { createEventLog, createMachineEndpoint } from "../src/stream/index.ts";
import { fakePairing } from "./stream-helpers.ts";

const NOW = 1_800_000_000_000;
const PING: StreamFrame = { t: "ping", ts: 1 };

const [device, machine, stranger] = await Promise.all([
  createKeyPair(),
  createKeyPair({ extractable: true }),
  createKeyPair(),
]);

async function rejection(promise: Promise<unknown>): Promise<FleetlinkError> {
  const error = await promise.then(
    () => null,
    (reason: unknown) => reason,
  );
  expect(error).toBeInstanceOf(FleetlinkError);
  return error as FleetlinkError;
}

/** The machine's side with a nonce memory and a session `s1` bound to `device`. */
function machineSide(overrides: Partial<AcceptChannelInput> = {}) {
  const seen = new Set<string>();
  return (open: EnvelopeOpenFrame) =>
    acceptChannel({
      machineKey: machine,
      open,
      authorize: async ({ sessionId, thumbprint }) => {
        if (sessionId !== "s1" || thumbprint !== device.thumbprint)
          throw new FleetlinkError("session_invalid", "No such session for this key.");
      },
      fresh: async ({ thumbprint, nonce }) => {
        const key = `${thumbprint}.${nonce}`;
        if (seen.has(key)) return false;
        seen.add(key);
        return true;
      },
      now: NOW,
      ...overrides,
    });
}

interface Pair {
  deviceChannel: Channel;
  machineChannel: Channel;
  open: EnvelopeOpenFrame;
  accept: EnvelopeAcceptFrame;
}

/** A full handshake. `tamperAccept` edits the accept on its way to the device. */
async function handshake(
  options: {
    sessionId?: string;
    key?: KeyPair;
    machineJwk?: PublicJwk;
    accept?: ReturnType<typeof machineSide>;
    tamperAccept?: (accept: EnvelopeAcceptFrame) => EnvelopeAcceptFrame;
  } = {},
): Promise<Pair> {
  const accept = options.accept ?? machineSide();
  let machineChannel: Channel | undefined;
  let open: EnvelopeOpenFrame | undefined;
  let sent: EnvelopeAcceptFrame | undefined;
  const deviceChannel = await openChannel({
    key: options.key ?? device,
    machineJwk: options.machineJwk ?? machine.publicJwk,
    sessionId: options.sessionId ?? "s1",
    now: NOW,
    exchange: async (frame) => {
      open = frame;
      const accepted = await accept(frame);
      machineChannel = accepted.channel;
      sent = accepted.accept;
      return options.tamperAccept ? options.tamperAccept(accepted.accept) : accepted.accept;
    },
  });
  return { deviceChannel, machineChannel: machineChannel!, open: open!, accept: sent! };
}

/** The env-open the device would send, without running the rest of the handshake. */
async function captureOpen(sessionId = "s1", key: KeyPair = device): Promise<EnvelopeOpenFrame> {
  let captured: EnvelopeOpenFrame | undefined;
  await openChannel({
    key,
    machineJwk: machine.publicJwk,
    sessionId,
    now: NOW,
    exchange: async (open) => {
      captured = open;
      throw new FleetlinkError("connection_closed", "captured");
    },
  }).catch(() => {});
  return captured!;
}

/** Flips one bit of byte `index` of a base64url string. */
function flip(text: string, index: number): string {
  const bytes = fromBase64Url(text);
  bytes[index] = (bytes[index] ?? 0) ^ 0x01;
  return toBase64Url(bytes);
}

describe("channel", () => {
  it("round-trips frames both ways, large and small, with counters from 0", async () => {
    const { deviceChannel, machineChannel } = await handshake();
    expect(deviceChannel.peerThumbprint).toBe(machine.thumbprint);
    expect(machineChannel.peerThumbprint).toBe(device.thumbprint);
    expect(machineChannel.sessionId).toBe("s1");

    const large: StreamFrame = { t: "event", topic: "t", seq: 1, data: "x".repeat(600_000), at: 1 };
    const small: StreamFrame = { t: "event", topic: "t", seq: 2, data: "", at: 2 };
    const sealed = [await machineChannel.seal(large), await machineChannel.seal(small)];
    expect(sealed.map((frame) => frame.n)).toEqual([0, 1]);
    expect(parseFrame(encodeFrame(sealed[0]!))).not.toBeNull();
    expect(await deviceChannel.open(sealed[0]!)).toEqual(large);
    expect(await deviceChannel.open(sealed[1]!)).toEqual(small);

    const up = await deviceChannel.seal(PING);
    expect(up.n).toBe(0);
    expect(await machineChannel.open(up)).toEqual(PING);
    expect(await machineChannel.open(await deviceChannel.seal({ t: "pong", ts: 0 }))).toEqual({
      t: "pong",
      ts: 0,
    });
  });

  it("refuses a flip in any byte of the ciphertext or tag, then refuses everything", async () => {
    const frame: StreamFrame = { t: "event", topic: "t", seq: 1, data: "marker", at: 1 };
    const probe = await (await handshake()).machineChannel.seal(frame);
    const length = fromBase64Url(probe.d).byteLength;
    expect(length).toBe(utf8(JSON.stringify(frame)).byteLength + 16);
    for (let index = 0; index < length; index++) {
      const { deviceChannel, machineChannel } = await handshake();
      const sealed = await machineChannel.seal(frame);
      const error = await rejection(deviceChannel.open({ ...sealed, d: flip(sealed.d, index) }));
      expect(error.code).toBe("envelope_decrypt_failed");
      expect((await rejection(deviceChannel.open(sealed))).code).toBe("envelope_decrypt_failed");
    }
  });

  it("checks the counter itself: a rewritten n, a replay, a drop and a reorder are refused", async () => {
    const rewritten = await handshake();
    await rewritten.machineChannel.seal(PING);
    const second = await rewritten.machineChannel.seal(PING);
    expect((await rejection(rewritten.deviceChannel.open({ ...second, n: 0 }))).code).toBe(
      "envelope_decrypt_failed",
    );

    const replay = await handshake();
    const first = await replay.machineChannel.seal(PING);
    expect(await replay.deviceChannel.open(first)).toEqual(PING);
    expect((await rejection(replay.deviceChannel.open(first))).code).toBe("envelope_replay");

    const drop = await handshake();
    await drop.machineChannel.seal(PING);
    const afterDrop = await drop.machineChannel.seal(PING);
    expect((await rejection(drop.deviceChannel.open(afterDrop))).code).toBe("envelope_replay");

    const reorder = await handshake();
    const a = await reorder.deviceChannel.seal(PING);
    const b = await reorder.deviceChannel.seal(PING);
    expect((await rejection(reorder.machineChannel.open(b))).code).toBe("envelope_replay");
    expect((await rejection(reorder.machineChannel.open(a))).code).toBe("envelope_replay");
  });

  it("does not open a frame in the other direction or in another session", async () => {
    const one = await handshake();
    const own = await one.deviceChannel.seal(PING);
    expect((await rejection(one.deviceChannel.open(own))).code).toBe("envelope_decrypt_failed");

    const sessionA = await handshake();
    const sessionB = await handshake();
    const fromA = await sessionA.machineChannel.seal(PING);
    expect((await rejection(sessionB.deviceChannel.open(fromA))).code).toBe(
      "envelope_decrypt_failed",
    );
  });

  it("refuses a plaintext that is not a stream frame with bad_frame", async () => {
    const { deviceChannel, machineChannel } = await handshake();
    const smuggled = await machineChannel.seal({
      t: "sealed",
      n: 0,
      d: "AA",
    } as unknown as StreamFrame);
    expect((await rejection(deviceChannel.open(smuggled))).code).toBe("bad_frame");
  });
});

describe("handshake", () => {
  it("refuses a change to any field or signature byte of env-open", async () => {
    const open = await captureOpen();
    const other = await captureOpen();
    const tampered: EnvelopeOpenFrame[] = [
      { ...open, sessionId: "s2" },
      { ...open, client: stranger.publicJwk },
      { ...open, epk: other.epk },
      { ...open, nonce: other.nonce },
      { ...open, iat: open.iat - 1 },
      ...Array.from({ length: 64 }, (_, index) => ({ ...open, sig: flip(open.sig, index) })),
    ];
    for (const frame of tampered) {
      const error = await rejection(machineSide()(frame));
      expect(error.code).toBe("envelope_bad_signature");
    }
    expect((await rejection(machineSide()({ ...open, nonce: "AAAA" }))).code).toBe(
      "envelope_handshake_failed",
    );
    await expect(machineSide()(open)).resolves.toMatchObject({ accept: { t: "env-accept" } });
  });

  it("refuses a change to any field or signature byte of env-accept", async () => {
    const reference = await handshake();
    const changes: ((accept: EnvelopeAcceptFrame) => EnvelopeAcceptFrame)[] = [
      (accept) => ({ ...accept, epk: reference.accept.epk }),
      (accept) => ({ ...accept, nonce: reference.accept.nonce }),
      ...Array.from({ length: 64 }, (_, index) => (accept: EnvelopeAcceptFrame) => ({
        ...accept,
        sig: flip(accept.sig, index),
      })),
    ];
    for (const tamperAccept of changes) {
      const error = await rejection(handshake({ tamperAccept }));
      expect(error.code).toBe("envelope_bad_signature");
    }
    const short = await rejection(
      handshake({ tamperAccept: (accept) => ({ ...accept, nonce: "AA" }) }),
    );
    expect(short.code).toBe("envelope_handshake_failed");
  });

  it("fails the device's handshake against a machine in the middle with its own key", async () => {
    const impostor = await createKeyPair();
    const error = await rejection(
      handshake({ accept: machineSide({ machineKey: impostor }), machineJwk: machine.publicJwk }),
    );
    expect(error.code).toBe("envelope_bad_signature");
  });

  it("fails the machine's handshake for a device key the session is not bound to", async () => {
    expect((await rejection(handshake({ key: stranger }))).code).toBe("session_invalid");
    // The stranger names the paired device's key but can only sign with its own.
    const open = await captureOpen("s1", stranger);
    expect((await rejection(machineSide()({ ...open, client: device.publicJwk }))).code).toBe(
      "envelope_bad_signature",
    );
  });

  it("binds each message to its handshake: a replayed open or accept fails", async () => {
    const accept = machineSide();
    const first = await handshake({ accept });
    expect((await rejection(accept(first.open))).code).toBe("proof_replayed");

    const stale = first.accept;
    expect((await rejection(handshake({ tamperAccept: () => stale }))).code).toBe(
      "envelope_bad_signature",
    );
  });

  it("refuses an open outside the DPoP time window", async () => {
    const open = await captureOpen();
    const late = machineSide({ now: NOW + 301_000 });
    expect((await rejection(late(open))).code).toBe("time_window");
    const early = machineSide({ now: NOW - 6_000 });
    expect((await rejection(early(open))).code).toBe("time_window");
  });
});

describe("sealTo", () => {
  it("round-trips a request and its reply, large and empty", async () => {
    for (const size of [0, 300_000]) {
      const bytes = new Uint8Array(size).map((_, i) => i % 251);
      const sealed = await sealTo(machine.publicJwk, bytes);
      expect(fromBase64Url(sealed.box.iv)).toHaveLength(12);
      const opened = await openSealed(machine, sealed.box);
      expect(opened.bytes).toEqual(bytes);
      const reply = await opened.sealReply(bytes);
      expect(reply.epk).toEqual(sealed.box.epk);
      expect(reply.iv).not.toBe(sealed.box.iv);
      expect(await sealed.openReply(reply)).toEqual(bytes);
    }
  });

  it("refuses a flipped byte, another machine's key, a swapped key and a foreign reply", async () => {
    const sealed = await sealTo(machine.publicJwk, utf8("secret"));
    const ct = fromBase64Url(sealed.box.ct);
    for (let index = 0; index < ct.byteLength; index++) {
      const box = { ...sealed.box, ct: flip(sealed.box.ct, index) };
      expect((await rejection(openSealed(machine, box))).code).toBe("envelope_decrypt_failed");
    }
    const iv = { ...sealed.box, iv: flip(sealed.box.iv, 0) };
    expect((await rejection(openSealed(machine, iv))).code).toBe("envelope_decrypt_failed");
    expect((await rejection(openSealed(stranger, sealed.box))).code).toBe(
      "envelope_decrypt_failed",
    );
    const swapped = { ...sealed.box, epk: stranger.publicJwk };
    expect((await rejection(openSealed(machine, swapped))).code).toBe("envelope_decrypt_failed");

    const other = await sealTo(machine.publicJwk, utf8("other"));
    const otherReply = await (await openSealed(machine, other.box)).sealReply(utf8("answer"));
    expect((await rejection(sealed.openReply(otherReply))).code).toBe("envelope_decrypt_failed");
    const reply = await (await openSealed(machine, sealed.box)).sealReply(utf8("answer"));
    const tamperedReply = { ...reply, ct: flip(reply.ct, 0) };
    expect((await rejection(sealed.openReply(tamperedReply))).code).toBe("envelope_decrypt_failed");
  });
});

describe("known answers from node:crypto", () => {
  const nodeKey = async (pair: KeyPair) =>
    createPrivateKey({ key: { ...(await exportKeyPair(pair)) }, format: "jwk" });
  const publicJwkOf = (key: KeyObject): PublicJwk => {
    const jwk = key.export({ format: "jwk" });
    return { kty: "EC", crv: "P-256", x: jwk.x!, y: jwk.y! };
  };
  const nodeThumbprint = (jwk: PublicJwk) =>
    createHash("sha256")
      .update(`{"crv":"P-256","kty":"EC","x":"${jwk.x}","y":"${jwk.y}"}`)
      .digest("base64url");
  const nodeEcdh = (privateKey: KeyObject, jwk: PublicJwk) =>
    diffieHellman({ privateKey, publicKey: createPublicKey({ key: { ...jwk }, format: "jwk" }) });
  const gcmSeal = (key: Buffer, iv: Buffer, aad: Buffer | null, plaintext: Buffer) => {
    const cipher = createCipheriv("aes-256-gcm", key, iv);
    if (aad) cipher.setAAD(aad);
    return Buffer.concat([cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
  };
  const gcmOpen = (key: Buffer, iv: Buffer, aad: Buffer | null, sealed: Buffer) => {
    const decipher = createDecipheriv("aes-256-gcm", key, iv);
    if (aad) decipher.setAAD(aad);
    decipher.setAuthTag(sealed.subarray(-16));
    return Buffer.concat([decipher.update(sealed.subarray(0, -16)), decipher.final()]);
  };
  const counterIv = (n: number) => {
    const iv = Buffer.alloc(12);
    iv.writeBigUInt64BE(BigInt(n), 4);
    return iv;
  };

  it("derives the channel keys and seals frames exactly as CONTRACT.md says", async () => {
    const staticKey = generateKeyPairSync("ec", { namedCurve: "P-256" });
    const ephemeralKey = generateKeyPairSync("ec", { namedCurve: "P-256" });
    const client = publicJwkOf(staticKey.publicKey);
    const epk = publicJwkOf(ephemeralKey.publicKey);
    const nonce = Buffer.alloc(16, 7).toString("base64url");
    const iat = NOW / 1000;
    const openLines = [
      "fleetlink-envelope-v1",
      "open",
      "s1",
      machine.thumbprint,
      nodeThumbprint(client),
      nodeThumbprint(epk),
      nonce,
      iat,
    ].join("\n");
    const open: EnvelopeOpenFrame = {
      t: "env-open",
      v: 1,
      sessionId: "s1",
      client,
      epk,
      nonce,
      iat,
      sig: nodeSign("sha256", Buffer.from(openLines), {
        key: staticKey.privateKey,
        dsaEncoding: "ieee-p1363",
      }).toString("base64url"),
    };
    const { accept, channel } = await acceptChannel({
      machineKey: machine,
      open,
      authorize: async ({ thumbprint }) => expect(thumbprint).toBe(nodeThumbprint(client)),
      now: NOW,
    });

    const acceptLines = [
      "fleetlink-envelope-v1",
      "accept",
      "s1",
      machine.thumbprint,
      nodeThumbprint(client),
      nodeThumbprint(epk),
      nodeThumbprint(accept.epk),
      nonce,
      accept.nonce,
    ].join("\n");
    const machinePublic = createPublicKey({ key: { ...machine.publicJwk }, format: "jwk" });
    expect(
      nodeVerify(
        "sha256",
        Buffer.from(acceptLines),
        { key: machinePublic, dsaEncoding: "ieee-p1363" },
        fromBase64Url(accept.sig),
      ),
    ).toBe(true);

    const shared = nodeEcdh(ephemeralKey.privateKey, accept.epk);
    const salt = Buffer.concat([
      Buffer.from(nonce, "base64url"),
      Buffer.from(accept.nonce, "base64url"),
    ]);
    const c2m = Buffer.from(hkdfSync("sha256", shared, salt, "fleetlink-envelope-v1 c2m", 32));
    const m2c = Buffer.from(hkdfSync("sha256", shared, salt, "fleetlink-envelope-v1 m2c", 32));

    const event: StreamFrame = { t: "event", topic: "t", seq: 1, data: "known", at: 5 };
    for (const n of [0, 1]) {
      const sealed = await channel.seal(event);
      const expected = gcmSeal(
        m2c,
        counterIv(n),
        Buffer.from(`s1|m2c|${n}`),
        Buffer.from(JSON.stringify(event)),
      );
      expect(sealed).toEqual({ t: "sealed", n, d: expected.toString("base64url") });
    }
    const up: SealedFrame = {
      t: "sealed",
      n: 0,
      d: gcmSeal(
        c2m,
        counterIv(0),
        Buffer.from("s1|c2m|0"),
        Buffer.from(JSON.stringify(PING)),
      ).toString("base64url"),
    };
    expect(await channel.open(up)).toEqual(PING);
  });

  it("seals and opens sealTo boxes exactly as CONTRACT.md says", async () => {
    const machinePrivate = await nodeKey(machine);
    const sealed = await sealTo(machine.publicJwk, utf8("request"));
    const shared = nodeEcdh(machinePrivate, sealed.box.epk);
    const requestKey = Buffer.from(
      hkdfSync("sha256", shared, Buffer.alloc(0), "fleetlink-seal-v1 request", 32),
    );
    const replyKey = Buffer.from(
      hkdfSync("sha256", shared, Buffer.alloc(0), "fleetlink-seal-v1 reply", 32),
    );
    const iv = Buffer.from(sealed.box.iv, "base64url");
    expect(gcmOpen(requestKey, iv, null, Buffer.from(sealed.box.ct, "base64url")).toString()).toBe(
      "request",
    );

    const replyIv = Buffer.alloc(12, 9);
    const reply: SealedBox = {
      ...sealed.box,
      iv: replyIv.toString("base64url"),
      ct: gcmSeal(replyKey, replyIv, null, Buffer.from("reply")).toString("base64url"),
    };
    expect(fromUtf8(await sealed.openReply(reply))).toBe("reply");

    const sender = generateKeyPairSync("ec", { namedCurve: "P-256" });
    const senderShared = nodeEcdh(sender.privateKey, machine.publicJwk);
    const senderRequest = Buffer.from(
      hkdfSync("sha256", senderShared, Buffer.alloc(0), "fleetlink-seal-v1 request", 32),
    );
    const senderReply = Buffer.from(
      hkdfSync("sha256", senderShared, Buffer.alloc(0), "fleetlink-seal-v1 reply", 32),
    );
    const box: SealedBox = {
      v: 1,
      epk: publicJwkOf(sender.publicKey),
      iv: iv.toString("base64url"),
      ct: gcmSeal(senderRequest, iv, null, Buffer.from("from node")).toString("base64url"),
    };
    const opened = await openSealed(machine, box);
    expect(fromUtf8(opened.bytes)).toBe("from node");
    const answer = await opened.sealReply(utf8("to node"));
    const answerIv = Buffer.from(answer.iv, "base64url");
    expect(
      gcmOpen(senderReply, answerIv, null, Buffer.from(answer.ct, "base64url")).toString(),
    ).toBe("to node");
  });
});

describe("secrets", () => {
  afterEach(() => vi.restoreAllMocks());

  it("asks WebCrypto for non-extractable keys only", async () => {
    const subtle = crypto.subtle;
    const generate = vi.spyOn(subtle, "generateKey");
    const imports = vi.spyOn(subtle, "importKey");
    const derive = vi.spyOn(subtle, "deriveKey");
    const { deviceChannel, machineChannel } = await handshake();
    await deviceChannel.open(await machineChannel.seal(PING));
    const sealed = await sealTo(machine.publicJwk, utf8("x"));
    await sealed.openReply(await (await openSealed(machine, sealed.box)).sealReply(utf8("y")));

    expect(generate.mock.calls.length).toBeGreaterThanOrEqual(3);
    expect(generate.mock.calls.every((call) => call[1] === false)).toBe(true);
    expect(imports.mock.calls.length).toBeGreaterThan(0);
    expect(imports.mock.calls.every((call) => call[3] === false)).toBe(true);
    // Two directions per handshake, two keys per box pair, on each side.
    expect(derive.mock.calls).toHaveLength(8);
    expect(derive.mock.calls.every((call) => call[3] === false)).toBe(true);
  });

  it("puts no key, plaintext or ciphertext in an error", async () => {
    const marker = "do-not-leak-7f3a";
    const errors: FleetlinkError[] = [];
    const { deviceChannel, machineChannel } = await handshake();
    const sealed = await machineChannel.seal({
      t: "event",
      topic: marker,
      seq: 1,
      data: marker,
      at: 1,
    });
    errors.push(await rejection(deviceChannel.open({ ...sealed, d: flip(sealed.d, 3) })));
    errors.push(await rejection(deviceChannel.open(sealed)));
    const box = (await sealTo(machine.publicJwk, utf8(marker))).box;
    errors.push(await rejection(openSealed(stranger, box)));
    errors.push(await rejection(machineSide()({ ...(await captureOpen()), sessionId: marker })));
    const machineJwk = await exportKeyPair(machine);
    for (const error of errors) {
      const text = `${error.message} ${JSON.stringify(error)} ${String(error.cause)}`;
      for (const secret of [marker, sealed.d, box.ct, machineJwk.d])
        expect(text).not.toContain(secret);
      expect(error.cause).toBeUndefined();
    }
  });
});

/** A socket the test plays the machine on. */
class MachineSocket implements WebSocketLike {
  readyState = 1;
  readonly sent: Frame[] = [];
  closed: { code: number; reason: string } | null = null;
  onSend: (frame: Frame) => void = () => {};
  private readonly listeners = new Map<string, ((event: never) => void)[]>();
  send(data: string) {
    const frame = parseFrame(data)!;
    this.sent.push(frame);
    this.onSend(frame);
  }
  close(code = 1000, reason = "") {
    if (this.readyState >= 2) return;
    this.readyState = 3;
    this.closed = { code, reason };
    for (const listener of this.listeners.get("close") ?? []) listener({ code, reason } as never);
  }
  addEventListener(type: string, listener: (event: never) => void) {
    this.listeners.set(type, [...(this.listeners.get(type) ?? []), listener]);
  }
  receive(frame: Frame) {
    for (const listener of this.listeners.get("message") ?? [])
      listener({ data: encodeFrame(frame) } as never);
  }
}

describe("plaintext downgrade", () => {
  it("closes the machine's socket on a plaintext frame after the handshake", async () => {
    const pairing = fakePairing();
    pairing.addSession("s1", ["read"]);
    Object.assign(pairing, {
      machineKey: machine,
      machineThumbprint: machine.thumbprint,
      verifySession: ({ sessionId }: { sessionId: string }) => pairing.checkSession(sessionId),
    });
    const endpoint = createMachineEndpoint({
      pairing,
      log: createEventLog(),
      snapshot: () => undefined,
      handlers: {},
      scopesFor: () => [],
    });
    const socket = new MachineSocket();
    endpoint.acceptSocket(socket, new Request("http://127.0.0.1/fleetlink/ws"), {
      exposure: "public",
    });
    const channel = await openChannel({
      key: device,
      machineJwk: machine.publicJwk,
      sessionId: "s1",
      exchange: async (open) => {
        socket.receive(open);
        await vi.waitFor(() => expect(socket.sent.length).toBeGreaterThan(0));
        return socket.sent[0] as EnvelopeAcceptFrame;
      },
    });
    await vi.waitFor(() => expect(socket.sent).toHaveLength(2));
    expect(await channel.open(socket.sent[1] as SealedFrame)).toMatchObject({ t: "hello" });
    socket.receive({ t: "ping", ts: 1 });
    await vi.waitFor(() =>
      expect(socket.closed).toEqual({ code: 4400, reason: "envelope_required" }),
    );
    await endpoint.close();
  });
});

describe("device transport on the real channel", () => {
  async function connected() {
    const socket = new MachineSocket();
    let machineChannel: Channel | undefined;
    const accept = machineSide();
    socket.onSend = (frame) => {
      if (frame.t !== "env-open") return;
      void accept(frame).then((accepted) => {
        machineChannel = accepted.channel;
        socket.receive(accepted.accept);
      });
    };
    const transport = await sealedTransport(socket, {
      key: device,
      machineJwk: machine.publicJwk,
      sessionId: "s1",
      now: NOW,
      openChannel,
    });
    return { socket, transport, machineChannel: machineChannel! };
  }

  it("seals out and opens in, and closes on a plaintext frame after the handshake", async () => {
    const { socket, transport, machineChannel } = await connected();
    const received: StreamFrame[] = [];
    transport.onFrame((frame) => received.push(frame));
    socket.receive(await machineChannel.seal(PING));
    transport.send({ t: "pong", ts: 1 });
    await vi.waitFor(() => expect(received).toHaveLength(1));
    await vi.waitFor(() => expect(socket.sent).toHaveLength(2));
    expect(received).toEqual([PING]);
    expect(socket.sent[1]!.t).toBe("sealed");
    expect(await machineChannel.open(socket.sent[1] as SealedFrame)).toEqual({ t: "pong", ts: 1 });

    socket.receive({ t: "ping", ts: 2 });
    expect(socket.closed).toEqual({ code: 4400, reason: "envelope_required" });
  });

  it("closes with the stable code on a tampered sealed frame", async () => {
    const { socket, machineChannel } = await connected();
    const sealed = await machineChannel.seal(PING);
    socket.receive({ ...sealed, d: flip(sealed.d, 0) });
    await vi.waitFor(() =>
      expect(socket.closed).toEqual({ code: 4400, reason: "envelope_decrypt_failed" }),
    );
  });

  it("preserves frame order across a pipelined burst and stops on a tampered frame", async () => {
    const { socket, transport, machineChannel } = await connected();
    const received: number[] = [];
    transport.onFrame((frame) => {
      if (frame.t === "ping") received.push(frame.ts);
    });
    const frames = await Promise.all(
      Array.from({ length: 24 }, (_, ts) => machineChannel.seal({ t: "ping", ts })),
    );
    for (const frame of frames) socket.receive(frame);
    await vi.waitFor(() => expect(received).toHaveLength(24));
    expect(received).toEqual(Array.from({ length: 24 }, (_, ts) => ts));

    for (let ts = 0; ts < 20; ts++) transport.send({ t: "pong", ts });
    await vi.waitFor(() => expect(socket.sent).toHaveLength(21));
    const opened = await Promise.all(
      socket.sent.slice(1).map((frame) => machineChannel.open(frame as SealedFrame)),
    );
    expect(opened.map((frame) => (frame.t === "pong" ? frame.ts : -1))).toEqual(
      Array.from({ length: 20 }, (_, ts) => ts),
    );

    const beforeTamper = await machineChannel.seal({ t: "ping", ts: 100 });
    const tampered = await machineChannel.seal({ t: "ping", ts: 101 });
    const afterTamper = await machineChannel.seal({ t: "ping", ts: 102 });
    socket.receive(beforeTamper);
    socket.receive({ ...tampered, d: flip(tampered.d, 0) });
    socket.receive(afterTamper);
    await vi.waitFor(() =>
      expect(socket.closed).toEqual({ code: 4400, reason: "envelope_decrypt_failed" }),
    );
    expect(received).toContain(100);
    expect(received).not.toContain(101);
    expect(received).not.toContain(102);
  });

  it("stops delivery when a socket write throws", async () => {
    const { socket, transport } = await connected();
    socket.onSend = () => {
      throw new Error("write failed");
    };
    transport.send(PING);
    transport.send(PING);
    await vi.waitFor(() => expect(socket.closed).toEqual({ code: 4500, reason: "bad_frame" }), {
      timeout: 500,
    });
    expect(socket.sent).toHaveLength(2);
  });

  it("drops queued outbound frames without sealing them after close", async () => {
    const { socket, transport } = await connected();
    const spy = vi.spyOn(crypto.subtle, "encrypt");
    try {
      for (let ts = 0; ts < 100; ts++) transport.send({ t: "pong", ts });
      // The peer has yet to acknowledge the close handshake.
      socket.readyState = 2;
      await Promise.all(spy.mock.results.map((result) => result.value));
      await new Promise((resolve) => setTimeout(resolve, 0));
      expect(spy.mock.calls.length).toBeLessThanOrEqual(8);
    } finally {
      spy.mockRestore();
    }
  });
});

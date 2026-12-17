// The frames a connection speaks, separated from how they cross the socket: in the clear on a
// private route, sealed by an envelope channel on a route through someone else's server.
import { FleetlinkError, isFleetlinkError } from "../shared/errors.ts";
import {
  CLOSE_CODES,
  encodeFrame,
  parseFrame,
  type EnvelopeAcceptFrame,
  type StreamFrame,
} from "../shared/frames.ts";
import type { KeyPair, PublicJwk } from "../shared/keys.ts";
import type { WebSocketLike } from "../shared/socket.ts";
import type { Channel, OpenChannelInput } from "../envelope/index.ts";

export interface Transport {
  send(frame: StreamFrame): void;
  /** One listener; frames arrive in the order the socket received them, those before it included. */
  onFrame(listener: (frame: StreamFrame) => void): void;
  /** The reason this side closed the socket with, if it did. The peer's echo may carry only the code. */
  readonly closedFor: string | null;
}

function closer(socket: WebSocketLike) {
  let reason: string | null = null;
  return {
    close(code: number, why: string) {
      reason ??= why;
      socket.close(code, why);
    },
    get reason() {
      return reason;
    },
  };
}

/** Holds frames until the listener is set, so a frame that lands during setup is not lost. */
function outlet() {
  let listener: ((frame: StreamFrame) => void) | null = null;
  const early: StreamFrame[] = [];
  return {
    deliver(frame: StreamFrame) {
      if (listener) listener(frame);
      else early.push(frame);
    },
    onFrame: (next: (frame: StreamFrame) => void) => {
      listener = next;
      for (const frame of early.splice(0)) next(frame);
    },
  };
}

/** Plaintext frames. Anything that is not a stream frame closes the socket with 4400. */
export function plainTransport(socket: WebSocketLike): Transport {
  const frames = outlet();
  const closing = closer(socket);
  socket.addEventListener("message", (event) => {
    const frame = typeof event.data === "string" ? parseFrame(event.data) : null;
    if (!frame || frame.t === "env-open" || frame.t === "env-accept" || frame.t === "sealed")
      return closing.close(CLOSE_CODES.badFrame, "bad_frame");
    frames.deliver(frame);
  });
  return {
    send(frame) {
      if (socket.readyState === 1) socket.send(encodeFrame(frame));
    },
    onFrame: frames.onFrame,
    get closedFor() {
      return closing.reason;
    },
  };
}

export interface SealedTransportInput {
  readonly key: KeyPair;
  readonly machineJwk: PublicJwk;
  readonly sessionId: string;
  readonly now: number;
  readonly openChannel: (input: OpenChannelInput) => Promise<Channel>;
}

/**
 * Runs the envelope handshake on an open socket, then seals every frame out and opens every frame
 * in. Rejects with the handshake's error, or `connection_closed` if the socket closes first.
 */
export async function sealedTransport(
  socket: WebSocketLike,
  input: SealedTransportInput,
): Promise<Transport> {
  const frames = outlet();
  const closing = closer(socket);
  let acceptSeen = false;
  let accepted: ((frame: EnvelopeAcceptFrame) => void) | null = null;
  let refused: ((error: FleetlinkError) => void) | null = null;
  // The machine's first sealed frame can arrive while the channel's keys are still being derived.
  const {
    promise: ready,
    resolve: channelReady,
    reject: channelFailed,
  } = Promise.withResolvers<Channel>();
  ready.catch(() => {});
  // Sealing and opening are async while counters must stay in order, so each direction queues.
  let outbox = Promise.resolve();
  let inbox = Promise.resolve();

  const fail = (code: number, error: unknown, fallback: "bad_frame" | "envelope_decrypt_failed") =>
    closing.close(code, isFleetlinkError(error) ? error.code : fallback);

  socket.addEventListener("message", (event) => {
    const frame = typeof event.data === "string" ? parseFrame(event.data) : null;
    if (!frame) return closing.close(CLOSE_CODES.badFrame, "bad_frame");
    if (!acceptSeen) {
      if (frame.t !== "env-accept" || !accepted)
        return closing.close(CLOSE_CODES.badFrame, "envelope_required");
      acceptSeen = true;
      return accepted(frame);
    }
    if (frame.t !== "sealed") return closing.close(CLOSE_CODES.badFrame, "envelope_required");
    inbox = inbox.then(async () => {
      try {
        const channel = await ready;
        if (socket.readyState === 1) frames.deliver(await channel.open(frame));
      } catch (error) {
        fail(CLOSE_CODES.badFrame, error, "envelope_decrypt_failed");
      }
    });
  });
  socket.addEventListener("close", () =>
    refused?.(new FleetlinkError("connection_closed", "The socket closed during the handshake.")),
  );

  let channel: Channel;
  try {
    channel = await input.openChannel({
      key: input.key,
      machineJwk: input.machineJwk,
      sessionId: input.sessionId,
      now: input.now,
      exchange: (open) =>
        new Promise<EnvelopeAcceptFrame>((resolve, reject) => {
          accepted = resolve;
          refused = reject;
          socket.send(encodeFrame(open));
        }),
    });
  } catch (error) {
    channelFailed(error);
    throw error;
  }
  refused = null;
  channelReady(channel);
  return {
    send(frame) {
      outbox = outbox.then(async () => {
        if (socket.readyState !== 1) return;
        try {
          const sealed = await channel.seal(frame);
          if (socket.readyState === 1) socket.send(encodeFrame(sealed));
        } catch (error) {
          fail(CLOSE_CODES.internal, error, "bad_frame");
        }
      });
    },
    onFrame: frames.onFrame,
    get closedFor() {
      return closing.reason;
    },
  };
}

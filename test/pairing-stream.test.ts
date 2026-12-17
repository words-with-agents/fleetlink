// Pairing end to end against the real machine endpoint over loopback: no fakes.
import { expect, it } from "vite-plus/test";
import { FleetlinkError } from "../src/shared/errors.ts";
import { CLOSE_CODES, type Frame } from "../src/shared/frames.ts";
import type { TicketResponse } from "../src/shared/wire.ts";
import { createKeyPair, createProof } from "../src/identity/index.ts";
import {
  buildPairingLink,
  createPairingAuthority,
  memoryPairingStore,
  redeemPairing,
} from "../src/pairing/index.ts";
import { loopbackRoute } from "../src/routes/index.ts";
import { createEventLog, createMachineEndpoint } from "../src/stream/index.ts";

it("pairs, gets a ticket, opens a socket, and loses it when its grant is revoked", async () => {
  const authority = await createPairingAuthority({
    machineKey: await createKeyPair({ extractable: true }),
    store: memoryPairingStore(),
  });
  const endpoint = createMachineEndpoint({
    pairing: authority,
    log: createEventLog(),
    snapshot: () => undefined,
    handlers: {},
    scopesFor: () => [],
  });
  const listener = await endpoint.listen();
  try {
    const route = loopbackRoute();
    const published = await route.publish!(listener.origin);
    const grant = await authority.createGrant({ scopes: ["read", "send"], label: "test device" });
    const link = buildPairingLink({
      base: "https://app.example/pair",
      payload: {
        v: 1,
        endpoints: [published.endpoint],
        machineThumbprint: authority.machineThumbprint,
        secret: grant.secret,
      },
    });
    const key = await createKeyPair();

    const credential = await redeemPairing({ target: link, key, routes: [route] });
    expect(credential.scopes).toEqual(["read", "send"]);
    expect(credential.machine.thumbprint).toBe(authority.machineThumbprint);

    const ticketUrl = `${published.endpoint.httpUrl}/fleetlink/ticket`;
    const ticketResponse = await fetch(ticketUrl, {
      method: "POST",
      headers: {
        authorization: `DPoP ${credential.accessToken}`,
        dpop: await createProof({
          key,
          method: "POST",
          url: ticketUrl,
          accessToken: credential.accessToken,
        }),
      },
    });
    expect(ticketResponse.status).toBe(200);
    const { ticket } = (await ticketResponse.json()) as TicketResponse;

    const socket = new WebSocket(
      `${published.endpoint.wsUrl}?ticket=${encodeURIComponent(ticket)}`,
    );
    const closed = new Promise<{ code: number; reason: string }>((resolve) =>
      socket.addEventListener("close", (event) =>
        resolve({ code: event.code, reason: event.reason }),
      ),
    );
    const hello = await new Promise<Frame>((resolve, reject) => {
      socket.addEventListener("message", (event) => resolve(JSON.parse(String(event.data))));
      socket.addEventListener("close", () => reject(new Error("closed before hello")));
    });
    expect(hello).toMatchObject({
      t: "hello",
      sessionId: credential.sessionId,
      scopes: ["read", "send"],
      machine: authority.machineThumbprint,
    });

    // Revoking the consumed grant revokes the session it opened, and so closes the socket.
    expect(await authority.revoke(grant.id)).toBe(true);
    expect(await closed).toEqual({ code: CLOSE_CODES.revoked, reason: "session_revoked" });

    const again = await redeemPairing({ target: link, key, routes: [route] }).catch(
      (error: unknown) => error,
    );
    expect(again).toBeInstanceOf(FleetlinkError);
    expect(again).toMatchObject({ code: "grant_invalid" });
  } finally {
    await endpoint.close();
  }
});

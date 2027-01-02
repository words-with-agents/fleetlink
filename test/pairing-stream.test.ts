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
import { loopbackRoute, tunnelRoute } from "../src/routes/index.ts";
import { connect, createEventLog, createMachineEndpoint } from "../src/stream/index.ts";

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

it.each(["private", "public"] as const)(
  "refuses a %s socket whose session is revoked while it is being admitted",
  async (exposure) => {
    const memory = memoryPairingStore();
    let revokeNext = false;
    const authority = await createPairingAuthority({
      machineKey: await createKeyPair({ extractable: true }),
      store: {
        ...memory,
        // The admission reads a live session, and the revoke lands before it opens the socket.
        async getSession(id) {
          const record = await memory.getSession(id);
          if (revokeNext) {
            revokeNext = false;
            await authority.revoke(id);
          }
          return record;
        },
      },
    });
    const endpoint = createMachineEndpoint({
      pairing: authority,
      log: createEventLog(),
      snapshot: () => undefined,
      handlers: {},
      scopesFor: () => [],
    });
    const local = await endpoint.listen();
    const listener = exposure === "private" ? local : await endpoint.listen({ exposure });
    const route = exposure === "private" ? loopbackRoute() : tunnelRoute("quick-tunnel");
    const url = new URL(listener.url);
    const target = {
      route: route.id,
      httpUrl: url.origin,
      wsUrl: `ws://${url.host}/fleetlink/ws`,
      needsEnvelope: exposure === "public",
    };
    endpoint.setEndpoints([target]);
    const grant = await authority.createGrant({ scopes: ["read"] });
    const key = await createKeyPair();
    const credential = await redeemPairing({
      target: {
        v: 1,
        endpoints: [target],
        machineThumbprint: authority.machineThumbprint,
        secret: grant.secret,
      },
      key,
      routes: [route],
    });
    revokeNext = true;
    const connection = connect({ credential, key, routes: [route] });
    try {
      const settled = await new Promise<string | undefined>((resolve) => {
        setTimeout(() => resolve("never settled"), 2000);
        connection.onState(({ state, error }) => {
          if (state === "blocked") resolve(error?.code);
          if (state === "open") setTimeout(() => resolve(connection.state), 200);
        });
      });
      expect(settled).toBe("session_revoked");
    } finally {
      connection.close();
      await endpoint.close();
    }
  },
);

it.each(["session", "link"])(
  "closes the socket when revoking its %s and the store fails to save",
  async (what) => {
    const memory = memoryPairingStore();
    const authority = await createPairingAuthority({
      machineKey: await createKeyPair(),
      store: {
        ...memory,
        // As a file store on a full disk: the change is made in memory and the write rejects.
        async revoke(id, now) {
          const kind = await memory.revoke(id, now);
          if (kind === "session") throw new Error("disk full");
          return kind;
        },
      },
    });
    const endpoint = createMachineEndpoint({
      pairing: authority,
      log: createEventLog(),
      snapshot: () => undefined,
      handlers: {},
      scopesFor: () => [],
    });
    const listener = await endpoint.listen();
    const routes = [loopbackRoute()];
    const published = await routes[0]!.publish!(listener.origin);
    const grant = await authority.createGrant({ scopes: ["read"] });
    const key = await createKeyPair();
    const credential = await redeemPairing({
      target: {
        v: 1,
        endpoints: [published.endpoint],
        machineThumbprint: authority.machineThumbprint,
        secret: grant.secret,
      },
      key,
      routes,
    });
    const connection = connect({ credential, key, routes });
    try {
      await new Promise<void>((resolve) =>
        connection.onState(({ state }) => state === "open" && resolve()),
      );
      const blocked = new Promise<string | undefined>((resolve) => {
        setTimeout(() => resolve("still open"), 2000);
        connection.onState(({ state, error }) => state === "blocked" && resolve(error?.code));
      });
      const id = what === "link" ? grant.id : credential.sessionId;
      await expect(authority.revoke(id)).rejects.toThrow("disk full");
      expect(await blocked).toBe("session_revoked");
    } finally {
      connection.close();
      await endpoint.close();
    }
  },
);

// Pairing links: `<base>#fleetlink=<base64url JSON PairingLinkPayload>`. The payload sits after
// the `#`, which browsers never send, so no server on the way sees the grant secret.
import type { PairingLinkPayload } from "../shared/wire.ts";

export interface BuildPairingLinkInput {
  /** The page that redeems, e.g. a client app's `/pair`. Its own fragment is replaced. */
  readonly base: string;
  readonly payload: PairingLinkPayload;
}

export function buildPairingLink(input: BuildPairingLinkInput): string {
  throw new Error("fleetlink: not implemented");
}

/**
 * The payload of a pairing link, or null when the URL has none or it does not parse, names no
 * endpoint, or has an endpoint whose URLs are not http(s) and ws(s).
 */
export function readPairingLink(link: string | URL): PairingLinkPayload | null {
  throw new Error("fleetlink: not implemented");
}

// Portions derived from T3 Code (https://github.com/pingdotgg/t3code).
// Copyright (c) 2026 T3 Tools Inc. MIT License; see NOTICE.
// Pairing links: `<base>#fleetlink=<base64url JSON PairingLinkPayload>`. The payload sits after
// the `#`, which browsers never send, so no server on the way sees the grant secret.
import { fromBase64Url, fromUtf8, toBase64Url, utf8 } from "../shared/encoding.ts";
import type { RouteEndpoint } from "../shared/route.ts";
import { PAIRING_LINK_PARAM, PROTOCOL_VERSION, type PairingLinkPayload } from "../shared/wire.ts";

export interface BuildPairingLinkInput {
  /** The page that redeems, e.g. a client app's `/pair`. Its own fragment is replaced. */
  readonly base: string;
  readonly payload: PairingLinkPayload;
}

export function buildPairingLink(input: BuildPairingLinkInput): string {
  const url = new URL(input.base);
  url.hash = new URLSearchParams([
    [PAIRING_LINK_PARAM, toBase64Url(utf8(JSON.stringify(input.payload)))],
  ]).toString();
  return url.toString();
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function hasProtocol(value: unknown, protocols: readonly string[]): value is string {
  return typeof value === "string" && protocols.includes(URL.parse(value)?.protocol ?? "");
}

function readEndpoint(value: unknown): RouteEndpoint | null {
  if (!isRecord(value)) return null;
  const { route, httpUrl, wsUrl, needsEnvelope } = value;
  if (typeof route !== "string" || route === "" || typeof needsEnvelope !== "boolean") return null;
  if (!hasProtocol(httpUrl, ["http:", "https:"]) || !hasProtocol(wsUrl, ["ws:", "wss:"])) {
    return null;
  }
  return { route, httpUrl, wsUrl, needsEnvelope };
}

/**
 * The payload of a pairing link, or null when the URL has none or it does not parse, names no
 * endpoint, or has an endpoint whose URLs are not http(s) and ws(s).
 */
export function readPairingLink(link: string | URL): PairingLinkPayload | null {
  const url = typeof link === "string" ? URL.parse(link) : link;
  if (url === null) return null;
  const encoded = new URLSearchParams(url.hash.slice(1)).get(PAIRING_LINK_PARAM);
  if (!encoded) return null;

  let value: unknown;
  try {
    value = JSON.parse(fromUtf8(fromBase64Url(encoded)));
  } catch {
    return null;
  }
  if (!isRecord(value) || value.v !== PROTOCOL_VERSION) return null;
  const { endpoints, machineThumbprint, secret, label } = value;
  if (!Array.isArray(endpoints) || endpoints.length === 0) return null;
  if (typeof machineThumbprint !== "string" || machineThumbprint === "") return null;
  if (typeof secret !== "string" || secret === "") return null;
  if (label !== undefined && typeof label !== "string") return null;

  const parsed = endpoints.map(readEndpoint);
  if (parsed.some((endpoint) => endpoint === null)) return null;
  return {
    v: PROTOCOL_VERSION,
    endpoints: parsed as RouteEndpoint[],
    machineThumbprint,
    secret,
    ...(label === undefined ? {} : { label }),
  };
}

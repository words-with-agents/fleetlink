// Byte helpers every layer shares. WebCrypto and the encoders exist in browsers, Workers and Node,
// so nothing here imports `node:*`.

const BASE64URL_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const BASE64URL_ENCODE = new Uint8Array(64);
const BASE64URL_DECODE = new Uint8Array(128).fill(255);
for (let i = 0; i < BASE64URL_ALPHABET.length; i++) {
  const code = BASE64URL_ALPHABET.charCodeAt(i);
  BASE64URL_ENCODE[i] = code;
  BASE64URL_DECODE[code] = i;
}

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });

/** Bytes as unpadded base64url (RFC 4648 §5), the encoding of JWKs, JWTs and every binary field on the wire. */
export function toBase64Url(bytes: Uint8Array): string {
  const len = bytes.byteLength;
  if (len === 0) return "";
  const rem = len % 3;
  const full = len - rem;
  const out = new Uint8Array(((full / 3) << 2) + (rem === 0 ? 0 : rem + 1));
  let p = 0;
  for (let i = 0; i < full; i += 3) {
    const n = (bytes[i]! << 16) | (bytes[i + 1]! << 8) | bytes[i + 2]!;
    out[p++] = BASE64URL_ENCODE[n >> 18]!;
    out[p++] = BASE64URL_ENCODE[(n >> 12) & 63]!;
    out[p++] = BASE64URL_ENCODE[(n >> 6) & 63]!;
    out[p++] = BASE64URL_ENCODE[n & 63]!;
  }
  if (rem === 1) {
    const n = bytes[full]!;
    out[p++] = BASE64URL_ENCODE[n >> 2]!;
    out[p] = BASE64URL_ENCODE[(n & 3) << 4]!;
  } else if (rem === 2) {
    const n = (bytes[full]! << 8) | bytes[full + 1]!;
    out[p++] = BASE64URL_ENCODE[n >> 10]!;
    out[p++] = BASE64URL_ENCODE[(n >> 4) & 63]!;
    out[p] = BASE64URL_ENCODE[(n & 15) << 2]!;
  }
  return decoder.decode(out);
}

/** Decodes unpadded or padded base64url. Throws a `SyntaxError` on any other character. */
export function fromBase64Url(text: string): Uint8Array<ArrayBuffer> {
  let end = text.length;
  if (end > 0 && text.charCodeAt(end - 1) === 61) {
    end--;
    if (end > 0 && text.charCodeAt(end - 1) === 61) end--;
  }
  const rem = end & 3;
  if (rem === 1) throw new SyntaxError("Invalid base64url.");
  const outLen = (end >> 2) * 3 + (rem === 0 ? 0 : rem - 1);
  const out = new Uint8Array(outLen);
  const full = end - rem;
  let p = 0;
  for (let i = 0; i < full; i += 4) {
    const c0 = text.charCodeAt(i);
    const c1 = text.charCodeAt(i + 1);
    const c2 = text.charCodeAt(i + 2);
    const c3 = text.charCodeAt(i + 3);
    if ((c0 | c1 | c2 | c3) >= 128) throw new SyntaxError("Invalid base64url.");
    const a = BASE64URL_DECODE[c0]!;
    const b = BASE64URL_DECODE[c1]!;
    const c = BASE64URL_DECODE[c2]!;
    const d = BASE64URL_DECODE[c3]!;
    if ((a | b | c | d) === 255) throw new SyntaxError("Invalid base64url.");
    const n = (a << 18) | (b << 12) | (c << 6) | d;
    out[p++] = n >> 16;
    out[p++] = (n >> 8) & 255;
    out[p++] = n & 255;
  }
  if (rem === 2) {
    const c0 = text.charCodeAt(full);
    const c1 = text.charCodeAt(full + 1);
    if ((c0 | c1) >= 128) throw new SyntaxError("Invalid base64url.");
    const a = BASE64URL_DECODE[c0]!;
    const b = BASE64URL_DECODE[c1]!;
    if ((a | b) === 255) throw new SyntaxError("Invalid base64url.");
    out[p] = (a << 2) | (b >> 4);
  } else if (rem === 3) {
    const c0 = text.charCodeAt(full);
    const c1 = text.charCodeAt(full + 1);
    const c2 = text.charCodeAt(full + 2);
    if ((c0 | c1 | c2) >= 128) throw new SyntaxError("Invalid base64url.");
    const a = BASE64URL_DECODE[c0]!;
    const b = BASE64URL_DECODE[c1]!;
    const c = BASE64URL_DECODE[c2]!;
    if ((a | b | c) === 255) throw new SyntaxError("Invalid base64url.");
    const n = (a << 10) | (b << 4) | (c >> 2);
    out[p++] = n >> 8;
    out[p] = n & 255;
  }
  return out;
}

/** UTF-8 bytes of a string. */
export function utf8(text: string): Uint8Array<ArrayBuffer> {
  return encoder.encode(text);
}

/** The string UTF-8 bytes spell. Throws a `TypeError` on invalid UTF-8. */
export function fromUtf8(bytes: Uint8Array): string {
  return decoder.decode(bytes);
}

/** `length` bytes from the platform's CSPRNG. */
export function randomBytes(length: number): Uint8Array<ArrayBuffer> {
  return crypto.getRandomValues(new Uint8Array(length));
}

/** A random base64url string carrying `bytes` bytes of entropy: grant secrets, tokens, tickets, ids. */
export function randomToken(bytes = 32): string {
  return toBase64Url(randomBytes(bytes));
}

/** `bytes` random bytes as lowercase hex: trace and span ids. */
export function randomHex(bytes: number): string {
  return Array.from(randomBytes(bytes), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

/** Compares two strings in time that depends only on their lengths, for secrets and their hashes. */
export function constantTimeEqual(left: string, right: string): boolean {
  const a = utf8(left);
  const b = utf8(right);
  let difference = a.length ^ b.length;
  for (let i = 0; i < Math.max(a.length, b.length); i++) difference |= (a[i] ?? 0) ^ (b[i] ?? 0);
  return difference === 0;
}

/** SHA-256 as base64url. Stores keep this hash of a secret, never the secret. */
export async function sha256Base64Url(input: string | Uint8Array<ArrayBuffer>): Promise<string> {
  const bytes = typeof input === "string" ? utf8(input) : input;
  return toBase64Url(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)));
}

/** Byte and hex helpers. Pure functions, no I/O. */

export type Hex = `0x${string}`;

export function bytesToHex(b: Uint8Array): Hex {
  let s = "";
  for (const x of b) s += x.toString(16).padStart(2, "0");
  return `0x${s}`;
}

export function hexToBytes(h: string): Uint8Array {
  const s = h.startsWith("0x") || h.startsWith("0X") ? h.slice(2) : h;
  if (s.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(s)) throw new Error("invalid hex");
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export function concatBytes(...parts: Uint8Array[]): Uint8Array {
  const len = parts.reduce((a, p) => a + p.length, 0);
  const out = new Uint8Array(len);
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

export function utf8(s: string): Uint8Array {
  return new TextEncoder().encode(s);
}

export function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i]! ^ b[i]!;
  return d === 0;
}

export function normalizeAddress(a: string): Hex {
  if (!/^0x[0-9a-fA-F]{40}$/.test(a)) throw new Error("invalid address");
  return a.toLowerCase() as Hex;
}

export function isHex32(h: unknown): h is Hex {
  return typeof h === "string" && /^0x[0-9a-fA-F]{64}$/.test(h);
}

export function base64urlEncode(s: string): string {
  return Buffer.from(s, "utf8").toString("base64url");
}

export function base64urlDecode(s: string): string {
  if (!/^[A-Za-z0-9_-]+$/.test(s)) throw new Error("invalid base64url");
  return Buffer.from(s, "base64url").toString("utf8");
}

/** Constant-time string compare for hex digests of equal expected length. */
export function timingSafeEqualHex(a: string, b: string): boolean {
  const x = a.toLowerCase();
  const y = b.toLowerCase();
  if (x.length !== y.length) return false;
  let d = 0;
  for (let i = 0; i < x.length; i++) d |= x.charCodeAt(i) ^ y.charCodeAt(i);
  return d === 0;
}

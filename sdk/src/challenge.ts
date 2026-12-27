/**
 * HTTP 402 Payment Required challenge for private stealth settlement.
 *
 * The provider answers an unpaid request with status 402 and a header
 *
 *   PAYMENT-REQUIRED: base64url(JSON challenge)
 *
 * The challenge names the provider's ERC-6538 stealth meta-address instead of a payout
 * address, so the agent can derive a fresh one-time payment address locally.
 */
import { randomBytes } from "node:crypto";
import { base64urlDecode, base64urlEncode, normalizeAddress, type Hex } from "./bytes.ts";
import { decodeMetaAddress } from "./stealth.ts";

export const CHALLENGE_HEADER = "payment-required";
export const PROOF_HEADER = "x-payment-proof";
export const SCHEME = "exact-stealth";
export const NATIVE_ASSET = "0x0000000000000000000000000000000000000000" as Hex;

export type PaymentChallenge = {
  version: 1;
  scheme: typeof SCHEME;
  requestId: Hex;
  resource: string;
  stealthMetaAddress: string;
  chainId: number;
  asset: Hex;
  amount: string; // decimal integer, smallest unit
  expiry: number; // unix seconds
  requirePOI: boolean;
  settlement: Hex; // settlement contract that records payment + announcement
};

export type ChallengeInput = Omit<PaymentChallenge, "version" | "scheme" | "requestId"> & { requestId?: Hex };

export function newRequestId(): Hex {
  return ("0x" + randomBytes(32).toString("hex")) as Hex;
}

export function buildChallenge(input: ChallengeInput): PaymentChallenge {
  const c: PaymentChallenge = {
    version: 1,
    scheme: SCHEME,
    requestId: input.requestId ?? newRequestId(),
    resource: input.resource,
    stealthMetaAddress: input.stealthMetaAddress,
    chainId: input.chainId,
    asset: normalizeAddress(input.asset),
    amount: input.amount,
    expiry: input.expiry,
    requirePOI: input.requirePOI,
    settlement: normalizeAddress(input.settlement),
  };
  validateChallenge(c);
  return c;
}

export function validateChallenge(c: unknown): asserts c is PaymentChallenge {
  if (typeof c !== "object" || c === null) throw new Error("challenge: not an object");
  const o = c as Record<string, unknown>;
  if (o.version !== 1) throw new Error("challenge: unsupported version");
  if (o.scheme !== SCHEME) throw new Error("challenge: unsupported scheme");
  if (typeof o.requestId !== "string" || !/^0x[0-9a-f]{64}$/.test(o.requestId)) throw new Error("challenge: bad requestId");
  if (typeof o.resource !== "string" || o.resource.length === 0 || o.resource.length > 2048) throw new Error("challenge: bad resource");
  if (typeof o.stealthMetaAddress !== "string") throw new Error("challenge: bad meta-address");
  decodeMetaAddress(o.stealthMetaAddress);
  if (typeof o.chainId !== "number" || !Number.isSafeInteger(o.chainId) || o.chainId <= 0) throw new Error("challenge: bad chainId");
  if (typeof o.asset !== "string" || !/^0x[0-9a-f]{40}$/.test(o.asset)) throw new Error("challenge: bad asset");
  if (typeof o.amount !== "string" || !/^[1-9][0-9]{0,77}$/.test(o.amount)) throw new Error("challenge: bad amount");
  if (typeof o.expiry !== "number" || !Number.isSafeInteger(o.expiry) || o.expiry <= 0) throw new Error("challenge: bad expiry");
  if (typeof o.requirePOI !== "boolean") throw new Error("challenge: bad requirePOI");
  if (typeof o.settlement !== "string" || !/^0x[0-9a-f]{40}$/.test(o.settlement)) throw new Error("challenge: bad settlement");
}

/** Canonical JSON with fixed key order, used for header encoding and request binding. */
export function canonicalChallenge(c: PaymentChallenge): string {
  return JSON.stringify({
    version: c.version,
    scheme: c.scheme,
    requestId: c.requestId,
    resource: c.resource,
    stealthMetaAddress: c.stealthMetaAddress,
    chainId: c.chainId,
    asset: c.asset,
    amount: c.amount,
    expiry: c.expiry,
    requirePOI: c.requirePOI,
    settlement: c.settlement,
  });
}

export function encodeChallengeHeader(c: PaymentChallenge): string {
  validateChallenge(c);
  return base64urlEncode(canonicalChallenge(c));
}

export function decodeChallengeHeader(header: string): PaymentChallenge {
  if (header.length > 8192) throw new Error("challenge: header too large");
  const parsed: unknown = JSON.parse(base64urlDecode(header.trim()));
  validateChallenge(parsed);
  const o = parsed as PaymentChallenge;
  return { ...o, asset: normalizeAddress(o.asset), settlement: normalizeAddress(o.settlement) };
}

/** Build the full 402 response headers for a challenge. */
export function paymentRequiredHeaders(c: PaymentChallenge): Record<string, string> {
  return { [CHALLENGE_HEADER]: encodeChallengeHeader(c), "content-type": "application/json" };
}

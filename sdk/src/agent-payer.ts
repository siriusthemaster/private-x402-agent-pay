/**
 * Autonomous agent payer.
 *
 * Given a 402 challenge, the agent derives a fresh one-time ERC-5564 stealth address for the
 * provider's meta-address entirely offline, pays it through the settlement contract, and
 * returns an X-PAYMENT-PROOF header. The proof is signed with the one-time sender key r.
 * Since R = r * G is published in the announcement, the provider can recover the signer and
 * check it equals R, which binds requestId, stealthAddress, txHash and the optional POI
 * receipt to the party that created the stealth payment, without revealing any agent key.
 */
import { keccak_256 } from "@noble/hashes/sha3";
import { base64urlDecode, base64urlEncode, bytesToHex, concatBytes, hexToBytes, normalizeAddress, utf8, type Hex } from "./bytes.ts";
import { canonicalChallenge, validateChallenge, type PaymentChallenge } from "./challenge.ts";
import { poiReceiptDigest, type POIReceipt } from "./poi.ts";
import { decodeMetaAddress, deriveStealthAddress, randomScalar, signDigest } from "./stealth.ts";

export type PaymentProof = {
  version: 1;
  requestId: Hex;
  chainId: number;
  stealthAddress: Hex;
  announcementPubKey: Hex;
  viewTag: number;
  txHash: Hex;
  poiReceipt?: POIReceipt;
  signature: Hex;
};

export type SettleFn = (p: {
  chainId: number;
  settlement: Hex;
  asset: Hex;
  amount: bigint;
  stealthAddress: Hex;
  announcementPubKey: Hex;
  viewTag: number;
}) => Promise<Hex> | Hex;

export type AgentPayerOptions = {
  settle: SettleFn;
  /** Optional POI receipt source, called only when the challenge sets requirePOI. */
  poiReceipt?: () => POIReceipt;
  now?: () => number; // unix seconds
};

export function challengeDigest(c: PaymentChallenge): Hex {
  return bytesToHex(keccak_256(utf8(canonicalChallenge(c))));
}

export function paymentProofDigest(p: {
  challenge: PaymentChallenge;
  stealthAddress: string;
  announcementPubKey: string;
  txHash: string;
  poiReceipt?: POIReceipt;
}): Hex {
  const enc = concatBytes(
    utf8("private-x402/payment-proof/v1"),
    hexToBytes(challengeDigest(p.challenge)),
    hexToBytes(p.challenge.requestId),
    hexToBytes(normalizeAddress(p.stealthAddress)),
    hexToBytes(p.announcementPubKey),
    hexToBytes(p.txHash),
    hexToBytes(poiReceiptDigest(p.poiReceipt)),
  );
  return bytesToHex(keccak_256(enc));
}

export class AgentPayer {
  private readonly opts: AgentPayerOptions;
  /** Stealth addresses already used by this agent, so a retry never reuses one. */
  private readonly used = new Set<string>();

  constructor(opts: AgentPayerOptions) {
    this.opts = opts;
  }

  /**
   * Derive a fresh stealth address for the challenge. Pure local computation: no RPC,
   * storage, or clipboard access.
   */
  deriveForChallenge(challenge: PaymentChallenge): { stealthAddress: Hex; announcementPubKey: Hex; viewTag: number; senderKey: Uint8Array } {
    validateChallenge(challenge);
    const meta = decodeMetaAddress(challenge.stealthMetaAddress);
    for (let i = 0; i < 16; i++) {
      const senderKey = randomScalar();
      const d = deriveStealthAddress(meta, senderKey);
      if (!this.used.has(d.stealthAddress)) {
        this.used.add(d.stealthAddress);
        return { ...d, senderKey };
      }
    }
    throw new Error("could not derive a fresh stealth address");
  }

  /** Full payment step: derive, settle on chain, build and sign the proof header. */
  async pay(challenge: PaymentChallenge): Promise<{ header: string; proof: PaymentProof }> {
    const now = this.opts.now ?? (() => Math.floor(Date.now() / 1000));
    if (now() > challenge.expiry) throw new Error("challenge expired");
    const d = this.deriveForChallenge(challenge);
    const txHash = await this.opts.settle({
      chainId: challenge.chainId,
      settlement: challenge.settlement,
      asset: challenge.asset,
      amount: BigInt(challenge.amount),
      stealthAddress: d.stealthAddress,
      announcementPubKey: d.announcementPubKey,
      viewTag: d.viewTag,
    });
    let poiReceipt: POIReceipt | undefined;
    if (challenge.requirePOI) {
      if (!this.opts.poiReceipt) throw new Error("provider requires a POI receipt");
      poiReceipt = this.opts.poiReceipt();
    }
    const digest = paymentProofDigest({
      challenge,
      stealthAddress: d.stealthAddress,
      announcementPubKey: d.announcementPubKey,
      txHash,
      ...(poiReceipt ? { poiReceipt } : {}),
    });
    const signature = bytesToHex(signDigest(hexToBytes(digest), d.senderKey));
    const proof: PaymentProof = {
      version: 1,
      requestId: challenge.requestId,
      chainId: challenge.chainId,
      stealthAddress: d.stealthAddress,
      announcementPubKey: d.announcementPubKey,
      viewTag: d.viewTag,
      txHash: txHash.toLowerCase() as Hex,
      ...(poiReceipt ? { poiReceipt } : {}),
      signature,
    };
    return { header: encodeProofHeader(proof), proof };
  }
}

export function encodeProofHeader(p: PaymentProof): string {
  return base64urlEncode(JSON.stringify(p));
}

export function decodeProofHeader(h: string): PaymentProof {
  if (h.length > 16384) throw new Error("proof: header too large");
  const o: unknown = JSON.parse(base64urlDecode(h.trim()));
  if (typeof o !== "object" || o === null) throw new Error("proof: not an object");
  const p = o as Record<string, unknown>;
  if (p.version !== 1) throw new Error("proof: unsupported version");
  for (const k of ["requestId", "txHash"]) {
    if (typeof p[k] !== "string" || !/^0x[0-9a-fA-F]{64}$/.test(p[k] as string)) throw new Error("proof: bad " + k);
  }
  if (typeof p.stealthAddress !== "string" || !/^0x[0-9a-fA-F]{40}$/.test(p.stealthAddress)) throw new Error("proof: bad stealthAddress");
  if (typeof p.announcementPubKey !== "string" || !/^0x0[23][0-9a-fA-F]{64}$/.test(p.announcementPubKey)) throw new Error("proof: bad announcementPubKey");
  if (typeof p.signature !== "string" || !/^0x[0-9a-fA-F]{130}$/.test(p.signature)) throw new Error("proof: bad signature");
  if (typeof p.chainId !== "number" || !Number.isSafeInteger(p.chainId)) throw new Error("proof: bad chainId");
  if (typeof p.viewTag !== "number" || !Number.isInteger(p.viewTag) || p.viewTag < 0 || p.viewTag > 255) throw new Error("proof: bad viewTag");
  return {
    ...(p as unknown as PaymentProof),
    stealthAddress: normalizeAddress(p.stealthAddress),
    txHash: (p.txHash as string).toLowerCase() as Hex,
    requestId: (p.requestId as string).toLowerCase() as Hex,
  };
}

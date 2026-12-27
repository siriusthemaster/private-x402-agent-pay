/**
 * Provider-side verifier for private stealth payments.
 *
 * Checks, in order:
 *   1. the proof refers to a challenge this provider issued, for this resource, not expired;
 *   2. the proof signature recovers to the announcement public key R (binds requestId,
 *      stealthAddress, txHash and POI receipt to the creator of the stealth payment);
 *   3. the stealth address is the one derived from the provider's viewing key and R, and the
 *      view tag matches (proves the address belongs to the provider's keys);
 *   4. the settlement transaction succeeded on the expected chain and settlement contract,
 *      paid at least the requested amount of the requested asset to that stealth address,
 *      and carries the matching announcement;
 *   5. the transaction hash was not used before (replay protection);
 *   6. if required, the hash-based POI receipt verifies against an accepted association root.
 *
 * A receipt is marked used only after every check passes.
 */
import { equalBytes, hexToBytes, type Hex } from "./bytes.ts";
import type { PaymentChallenge } from "./challenge.ts";
import type { ChainReader } from "./chain.ts";
import { decodeProofHeader, paymentProofDigest, type PaymentProof } from "./agent-payer.ts";
import { verifyPOIReceipt } from "./poi.ts";
import { checkAnnouncement, metaOf, encodeMetaAddress, recoverCompressed, type ProviderKeys } from "./stealth.ts";

export type VerifyFailure =
  | "malformed_proof"
  | "unknown_request"
  | "resource_mismatch"
  | "challenge_expired"
  | "request_already_paid"
  | "wrong_chain"
  | "bad_proof_signature"
  | "wrong_stealth_address"
  | "payment_not_found"
  | "payment_failed"
  | "wrong_settlement"
  | "wrong_asset"
  | "insufficient_amount"
  | "announcement_mismatch"
  | "receipt_replayed"
  | "poi_required"
  | "poi_invalid";

export type VerifyResult =
  | { ok: true; stealthAddress: Hex; txHash: Hex; amount: bigint }
  | { ok: false; reason: VerifyFailure };

export type ProviderVerifierOptions = {
  keys: ProviderKeys;
  chain: ChainReader;
  acceptedPOIRoots?: Iterable<string>;
  poiDepth?: number;
  now?: () => number;
};

type Issued = { challenge: PaymentChallenge; paid: boolean };

export class ProviderVerifier {
  readonly usedReceipts = new Set<string>();
  private readonly issued = new Map<string, Issued>();
  private readonly keys: ProviderKeys;
  private readonly chain: ChainReader;
  private readonly roots: Set<string>;
  private readonly poiDepth: number;
  private readonly now: () => number;
  readonly metaAddress: string;

  constructor(opts: ProviderVerifierOptions) {
    this.keys = opts.keys;
    this.chain = opts.chain;
    this.roots = new Set([...(opts.acceptedPOIRoots ?? [])].map((r) => r.toLowerCase()));
    this.poiDepth = opts.poiDepth ?? 16;
    this.now = opts.now ?? (() => Math.floor(Date.now() / 1000));
    this.metaAddress = encodeMetaAddress(metaOf(opts.keys));
  }

  /** Record a challenge as issued. The verifier only accepts proofs for issued challenges. */
  registerChallenge(c: PaymentChallenge): void {
    if (c.stealthMetaAddress !== this.metaAddress) throw new Error("challenge meta-address is not this provider");
    this.issued.set(c.requestId, { challenge: c, paid: false });
  }

  verify(resource: string, proofHeader: string): VerifyResult {
    let proof: PaymentProof;
    try {
      proof = decodeProofHeader(proofHeader);
    } catch {
      return { ok: false, reason: "malformed_proof" };
    }
    const issued = this.issued.get(proof.requestId);
    if (!issued) return { ok: false, reason: "unknown_request" };
    const c = issued.challenge;
    if (c.resource !== resource) return { ok: false, reason: "resource_mismatch" };
    if (this.now() > c.expiry) return { ok: false, reason: "challenge_expired" };
    if (issued.paid) return { ok: false, reason: "request_already_paid" };
    if (proof.chainId !== c.chainId) return { ok: false, reason: "wrong_chain" };

    const digest = paymentProofDigest({
      challenge: c,
      stealthAddress: proof.stealthAddress,
      announcementPubKey: proof.announcementPubKey,
      txHash: proof.txHash,
      ...(proof.poiReceipt ? { poiReceipt: proof.poiReceipt } : {}),
    });
    const recovered = recoverCompressed(hexToBytes(digest), hexToBytes(proof.signature));
    if (recovered === null || !equalBytes(recovered, hexToBytes(proof.announcementPubKey))) {
      return { ok: false, reason: "bad_proof_signature" };
    }

    const match = checkAnnouncement(this.keys, proof.announcementPubKey, proof.stealthAddress);
    if (match === null || match.viewTag !== proof.viewTag) return { ok: false, reason: "wrong_stealth_address" };

    const tx = this.chain.getPayment(proof.txHash);
    if (!tx) return { ok: false, reason: "payment_not_found" };
    if (!tx.success) return { ok: false, reason: "payment_failed" };
    if (tx.chainId !== c.chainId) return { ok: false, reason: "wrong_chain" };
    if (tx.settlement !== c.settlement) return { ok: false, reason: "wrong_settlement" };
    if (tx.stealthAddress !== proof.stealthAddress) return { ok: false, reason: "wrong_stealth_address" };
    if (tx.asset !== c.asset) return { ok: false, reason: "wrong_asset" };
    if (tx.amount < BigInt(c.amount)) return { ok: false, reason: "insufficient_amount" };
    const a = tx.announcement;
    if (a.schemeId !== 1 || a.stealthAddress !== proof.stealthAddress || a.announcementPubKey !== proof.announcementPubKey.toLowerCase()) {
      return { ok: false, reason: "announcement_mismatch" };
    }

    const receiptKey = c.chainId + ":" + proof.txHash;
    if (this.usedReceipts.has(receiptKey)) return { ok: false, reason: "receipt_replayed" };

    if (c.requirePOI) {
      if (!proof.poiReceipt) return { ok: false, reason: "poi_required" };
      if (!verifyPOIReceipt(proof.poiReceipt, this.roots, this.poiDepth)) return { ok: false, reason: "poi_invalid" };
    } else if (proof.poiReceipt && !verifyPOIReceipt(proof.poiReceipt, this.roots, this.poiDepth)) {
      return { ok: false, reason: "poi_invalid" };
    }

    this.usedReceipts.add(receiptKey);
    issued.paid = true;
    return { ok: true, stealthAddress: proof.stealthAddress, txHash: proof.txHash, amount: tx.amount };
  }
}

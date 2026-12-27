/**
 * In-process model of the settlement contract used by the SDK demo and tests.
 *
 * It mirrors AgentStealthSettlement.sol: one atomic call moves the asset to the stealth
 * address and records the ERC-5564 announcement. Transaction hashes are deterministic
 * keccak256 digests of the call contents and a sequence number. No network access.
 */
import { keccak_256 } from "@noble/hashes/sha3";
import { bytesToHex, concatBytes, hexToBytes, normalizeAddress, utf8, type Hex } from "./bytes.ts";

export type Announcement = {
  schemeId: number;
  stealthAddress: Hex;
  caller: Hex;
  announcementPubKey: Hex;
  metadata: Hex;
};

export type PaymentTx = {
  txHash: Hex;
  chainId: number;
  settlement: Hex;
  asset: Hex;
  amount: bigint;
  stealthAddress: Hex;
  payer: Hex;
  announcement: Announcement;
  success: boolean;
};

export interface ChainReader {
  getPayment(txHash: string): PaymentTx | undefined;
}

export class LocalSettlementChain implements ChainReader {
  readonly chainId: number;
  readonly settlement: Hex;
  private seq = 0;
  private readonly txs = new Map<string, PaymentTx>();
  readonly announcements: Announcement[] = [];

  constructor(chainId: number, settlement: Hex) {
    this.chainId = chainId;
    this.settlement = normalizeAddress(settlement);
  }

  private record(
    payer: string,
    asset: string,
    amount: bigint,
    stealthAddress: string,
    announcementPubKey: string,
    viewTag: number,
  ): PaymentTx {
    if (amount <= 0n) throw new Error("zero amount");
    this.seq += 1;
    const stealth = normalizeAddress(stealthAddress);
    const announcement: Announcement = {
      schemeId: 1,
      stealthAddress: stealth,
      caller: this.settlement,
      announcementPubKey: announcementPubKey.toLowerCase() as Hex,
      metadata: ("0x" + viewTag.toString(16).padStart(2, "0")) as Hex,
    };
    const txHash = bytesToHex(
      keccak_256(
        concatBytes(
          utf8("local-settlement"),
          hexToBytes("0x" + this.seq.toString(16).padStart(16, "0")),
          hexToBytes(stealth),
          hexToBytes(announcement.announcementPubKey),
          utf8(amount.toString()),
        ),
      ),
    );
    const tx: PaymentTx = {
      txHash,
      chainId: this.chainId,
      settlement: this.settlement,
      asset: normalizeAddress(asset),
      amount,
      stealthAddress: stealth,
      payer: normalizeAddress(payer),
      announcement,
      success: true,
    };
    this.txs.set(txHash, tx);
    this.announcements.push(announcement);
    return tx;
  }

  /** Mirrors payNative / payERC20: transfer and announcement in one call. */
  pay(
    payer: string,
    asset: string,
    amount: bigint,
    stealthAddress: string,
    announcementPubKey: string,
    viewTag: number,
  ): PaymentTx {
    return this.record(payer, asset, amount, stealthAddress, announcementPubKey, viewTag);
  }

  getPayment(txHash: string): PaymentTx | undefined {
    return this.txs.get(txHash.toLowerCase());
  }
}

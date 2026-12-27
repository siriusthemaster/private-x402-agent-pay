/**
 * Hash-based Proof-of-Innocence receipt.
 *
 * An association set provider (ASP) publishes a Merkle root over approved deposit
 * commitments. A receipt proves that the agent's funding commitment is a leaf of that tree.
 * The receipt is bound to one payment by including requestId, stealthAddress and txHash in
 * the leaf check performed by the verifier: the agent signs the receipt hash inside the
 * payment proof, and the verifier recomputes the root from the path.
 *
 * Hash: SHA-256 over 0x00 || leaf for leaves and 0x01 || min || max for internal nodes
 * (sorted pairs, so no index is needed). This is a hash-based proof and does not rely on
 * pairing curves.
 */
import { sha256 } from "@noble/hashes/sha256";
import { bytesToHex, concatBytes, hexToBytes, isHex32, utf8, type Hex } from "./bytes.ts";

export type POIReceipt = {
  root: Hex;
  commitment: Hex;
  siblings: Hex[];
};

function leafHash(commitment: Uint8Array): Uint8Array {
  return sha256(concatBytes(new Uint8Array([0x00]), commitment));
}

function nodeHash(a: Uint8Array, b: Uint8Array): Uint8Array {
  const [x, y] = compare(a, b) <= 0 ? [a, b] : [b, a];
  return sha256(concatBytes(new Uint8Array([0x01]), x, y));
}

function compare(a: Uint8Array, b: Uint8Array): number {
  for (let i = 0; i < a.length; i++) {
    if (a[i]! !== b[i]!) return a[i]! - b[i]!;
  }
  return 0;
}

export function depositCommitment(secret: Uint8Array): Hex {
  return bytesToHex(sha256(concatBytes(utf8("private-x402/poi/commitment/v1"), secret)));
}

export class AssociationTree {
  readonly depth: number;
  private readonly leaves: Uint8Array[];
  private readonly zero: Uint8Array[];

  constructor(depth: number) {
    if (!Number.isInteger(depth) || depth < 1 || depth > 32) throw new Error("bad depth");
    this.depth = depth;
    this.leaves = [];
    this.zero = [sha256(utf8("private-x402/poi/empty"))];
    for (let i = 1; i <= depth; i++) this.zero.push(nodeHash(this.zero[i - 1]!, this.zero[i - 1]!));
  }

  insert(commitment: Hex): number {
    if (!isHex32(commitment)) throw new Error("bad commitment");
    if (this.leaves.length >= 2 ** this.depth) throw new Error("tree full");
    this.leaves.push(leafHash(hexToBytes(commitment)));
    return this.leaves.length - 1;
  }

  private level(nodes: Uint8Array[], d: number): Uint8Array[] {
    const out: Uint8Array[] = [];
    for (let i = 0; i < nodes.length; i += 2) {
      const l = nodes[i]!;
      const r = i + 1 < nodes.length ? nodes[i + 1]! : this.zero[d]!;
      out.push(nodeHash(l, r));
    }
    return out;
  }

  private levels(): Uint8Array[][] {
    const all: Uint8Array[][] = [this.leaves.slice()];
    for (let d = 0; d < this.depth; d++) {
      const prev = all[d]!;
      all.push(prev.length === 0 ? [this.zero[d + 1]!] : this.level(prev, d));
    }
    return all;
  }

  root(): Hex {
    const all = this.levels();
    return bytesToHex(all[this.depth]![0]!);
  }

  receipt(index: number, commitment: Hex): POIReceipt {
    const all = this.levels();
    const siblings: Hex[] = [];
    let i = index;
    for (let d = 0; d < this.depth; d++) {
      const lvl = all[d]!;
      const sib = i ^ 1;
      siblings.push(bytesToHex(sib < lvl.length ? lvl[sib]! : this.zero[d]!));
      i >>= 1;
    }
    return { root: this.root(), commitment, siblings };
  }
}

export function verifyPOIReceipt(r: unknown, acceptedRoots: ReadonlySet<string>, depth: number): boolean {
  if (typeof r !== "object" || r === null) return false;
  const o = r as Record<string, unknown>;
  if (!isHex32(o.root) || !isHex32(o.commitment) || !Array.isArray(o.siblings)) return false;
  if (o.siblings.length !== depth) return false;
  if (!acceptedRoots.has(o.root.toLowerCase())) return false;
  let h = leafHash(hexToBytes(o.commitment));
  for (const s of o.siblings) {
    if (!isHex32(s)) return false;
    h = nodeHash(h, hexToBytes(s));
  }
  return bytesToHex(h) === o.root.toLowerCase();
}

/** Digest of a receipt, included in the signed payment proof so the receipt cannot be swapped. */
export function poiReceiptDigest(r: POIReceipt | undefined): Hex {
  if (r === undefined) return ("0x" + "00".repeat(32)) as Hex;
  const parts = [utf8("private-x402/poi/receipt/v1"), hexToBytes(r.root), hexToBytes(r.commitment)];
  for (const s of r.siblings) parts.push(hexToBytes(s));
  return bytesToHex(sha256(concatBytes(...parts)));
}

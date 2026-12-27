/**
 * ERC-5564 scheme 1 (secp256k1 with view tags), sender and recipient side.
 *
 *   shared      = keccak256(compressed ECDH(r, K_view)) = keccak256(compressed ECDH(k_view, R))
 *   viewTag     = shared[0]
 *   stealthPub  = K_spend + shared * G
 *   stealthAddr = address(stealthPub)
 *   stealthKey  = (k_spend + shared) mod n
 *
 * Meta-address encoding follows ERC-6538: "st:eth:0x" || spendingPub(33) || viewingPub(33).
 *
 * Every function here is pure and local. Nothing in this module performs network, storage,
 * or clipboard access.
 */
import { secp256k1 } from "@noble/curves/secp256k1";
import { keccak_256 } from "@noble/hashes/sha3";
import { sha256 } from "@noble/hashes/sha256";
import { bytesToHex, concatBytes, hexToBytes, utf8, type Hex } from "./bytes.ts";

const Point = secp256k1.ProjectivePoint;
export const CURVE_N = secp256k1.CURVE.n;
export const SCHEME_ID_SECP256K1 = 1;

export type StealthMeta = {
  spendingPub: Uint8Array; // 33 bytes compressed
  viewingPub: Uint8Array; // 33 bytes compressed
};

export type ProviderKeys = {
  spendingKey: Uint8Array;
  viewingKey: Uint8Array;
  spendingPub: Uint8Array;
  viewingPub: Uint8Array;
};

export type StealthDerivation = {
  stealthAddress: Hex;
  announcementPubKey: Hex; // R = r * G, compressed, published in the announcement
  viewTag: number;
};

export function isScalar(b: Uint8Array): boolean {
  if (b.length !== 32) return false;
  const n = BigInt(bytesToHex(b));
  return n > 0n && n < CURVE_N;
}

export function randomScalar(): Uint8Array {
  for (;;) {
    const b = secp256k1.utils.randomPrivateKey();
    if (isScalar(b)) return b;
  }
}

export function scalarFromLabel(seed: Uint8Array, label: string): Uint8Array {
  // Deterministic key material for tests and the demo only.
  for (let c = 0; c < 256; c++) {
    const out = sha256(concatBytes(utf8(label), seed, new Uint8Array([c])));
    if (isScalar(out)) return out;
  }
  throw new Error("scalar derivation failed");
}


export function providerKeysFromSeed(seed: Uint8Array): ProviderKeys {
  const spendingKey = scalarFromLabel(seed, "erc5564/scheme1/spending");
  const viewingKey = scalarFromLabel(seed, "erc5564/scheme1/viewing");
  return {
    spendingKey,
    viewingKey,
    spendingPub: secp256k1.getPublicKey(spendingKey, true),
    viewingPub: secp256k1.getPublicKey(viewingKey, true),
  };
}

export function metaOf(k: ProviderKeys): StealthMeta {
  return { spendingPub: k.spendingPub, viewingPub: k.viewingPub };
}

function parsePoint(b: Uint8Array): InstanceType<typeof Point> | null {
  if (b.length !== 33) return null;
  try {
    const p = Point.fromHex(b);
    return p.is0() ? null : p;
  } catch {
    return null;
  }
}

export function addressOfPoint(p: InstanceType<typeof Point>): Hex {
  return bytesToHex(keccak_256(p.toRawBytes(false).slice(1)).slice(12));
}

export function addressOfPrivateKey(sk: Uint8Array): Hex {
  return addressOfPoint(Point.fromPrivateKey(sk));
}

export function encodeMetaAddress(m: StealthMeta): string {
  if (parsePoint(m.spendingPub) === null || parsePoint(m.viewingPub) === null) throw new Error("invalid meta key");
  return "st:eth:" + bytesToHex(concatBytes(m.spendingPub, m.viewingPub));
}

export function decodeMetaAddress(s: string): StealthMeta {
  if (!/^st:eth:0x[0-9a-fA-F]{132}$/.test(s)) throw new Error("invalid stealth meta-address");
  const raw = hexToBytes(s.slice(7));
  const spendingPub = raw.slice(0, 33);
  const viewingPub = raw.slice(33, 66);
  if (parsePoint(spendingPub) === null || parsePoint(viewingPub) === null) throw new Error("invalid meta key");
  return { spendingPub, viewingPub };
}

function sharedFromPoint(p: InstanceType<typeof Point>): { shared: bigint; viewTag: number } {
  const h = keccak_256(p.toRawBytes(true));
  const shared = BigInt(bytesToHex(h));
  if (shared === 0n || shared >= CURVE_N) throw new Error("shared secret out of range");
  return { shared, viewTag: h[0]! };
}

/** Sender side: derive a fresh stealth address for the recipient meta-address. Offline. */
export function deriveStealthAddress(meta: StealthMeta, oneTimeSenderKey: Uint8Array = randomScalar()): StealthDerivation {
  if (!isScalar(oneTimeSenderKey)) throw new Error("invalid sender key");
  const view = parsePoint(meta.viewingPub);
  const spend = parsePoint(meta.spendingPub);
  if (view === null || spend === null) throw new Error("invalid meta key");
  const r = BigInt(bytesToHex(oneTimeSenderKey));
  const { shared, viewTag } = sharedFromPoint(view.multiply(r));
  const stealthPub = spend.add(Point.BASE.multiply(shared));
  if (stealthPub.is0()) throw new Error("degenerate stealth key");
  return {
    stealthAddress: addressOfPoint(stealthPub),
    announcementPubKey: bytesToHex(Point.BASE.multiply(r).toRawBytes(true)),
    viewTag,
  };
}

export type StealthMatch = { stealthAddress: Hex; stealthPrivateKey: Uint8Array; viewTag: number };

/**
 * Recipient side: given an announcement public key, check whether the derived stealth address
 * belongs to these keys. Returns null when it does not.
 */
export function checkAnnouncement(
  keys: ProviderKeys,
  announcementPubKey: string,
  expectedStealth?: string,
): StealthMatch | null {
  let R: Uint8Array;
  try {
    R = hexToBytes(announcementPubKey);
  } catch {
    return null;
  }
  const Rp = parsePoint(R);
  if (Rp === null) return null;
  const { shared, viewTag } = sharedFromPoint(Rp.multiply(BigInt(bytesToHex(keys.viewingKey))));
  const sk = (BigInt(bytesToHex(keys.spendingKey)) + shared) % CURVE_N;
  if (sk === 0n) return null;
  const stealthPrivateKey = hexToBytes("0x" + sk.toString(16).padStart(64, "0"));
  const stealthAddress = addressOfPrivateKey(stealthPrivateKey);
  if (expectedStealth !== undefined && stealthAddress !== expectedStealth.toLowerCase()) return null;
  return { stealthAddress, stealthPrivateKey, viewTag };
}

/** SEC1 compressed key that signed `digest` (recovery). Returns null on failure. */
export function recoverCompressed(digest: Uint8Array, signature: Uint8Array): Uint8Array | null {
  if (signature.length !== 65) return null;
  const v = signature[64]!;
  if (v !== 27 && v !== 28) return null;
  try {
    const sig = secp256k1.Signature.fromCompact(signature.slice(0, 64)).addRecoveryBit(v - 27);
    return sig.recoverPublicKey(digest).toRawBytes(true);
  } catch {
    return null;
  }
}

/** Sign a 32-byte digest, returning r || s || v with v in {27, 28} and low-s. */
export function signDigest(digest: Uint8Array, privateKey: Uint8Array): Uint8Array {
  const sig = secp256k1.sign(digest, privateKey, { lowS: true });
  const out = new Uint8Array(65);
  out.set(sig.toCompactRawBytes(), 0);
  out[64] = 27 + sig.recovery;
  return out;
}

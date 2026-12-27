import { test } from "node:test";
import assert from "node:assert/strict";
import { fixture, httpGet, startProvider } from "./helpers.ts";
import { encodeMetaAddress, metaOf, providerKeysFromSeed, CHALLENGE_HEADER, decodeChallengeHeader, encodeChallengeHeader, PROOF_HEADER, decodeProofHeader, encodeProofHeader } from "../src/index.ts";
import { runDemo } from "../src/demo-e2e.ts";

test("challenge header round trip preserves every field", () => {
  const f = fixture({ requirePOI: true });
  const c = f.issue("/v1/x");
  assert.deepEqual(decodeChallengeHeader(encodeChallengeHeader(c)), c);
  assert.throws(() => decodeChallengeHeader(encodeChallengeHeader(c).slice(0, 10) + "!!"));
});

test("HTTP 402 -> private stealth payment -> verified 200", async () => {
  const f = fixture({ requirePOI: true });
  const srv = await startProvider(f, true);
  try {
    const first = await httpGet(srv.port, "/v1/inference");
    assert.equal(first.status, 402);
    const c = decodeChallengeHeader(String(first.headers[CHALLENGE_HEADER]));
    assert.equal(c.requirePOI, true);
    assert.equal(c.stealthMetaAddress, f.verifier.metaAddress);
    const paid = await f.agent.pay(c);
    assert.notEqual(paid.proof.stealthAddress, f.agentTreasury);
    const second = await httpGet(srv.port, "/v1/inference", { [PROOF_HEADER]: paid.header });
    assert.equal(second.status, 200);
    assert.equal(f.verifier.usedReceipts.size, 1);
  } finally {
    await srv.close();
  }
});

test("replay of a used payment proof is rejected over HTTP", async () => {
  const f = fixture();
  const srv = await startProvider(f);
  try {
    const first = await httpGet(srv.port, "/v1/inference");
    const c = decodeChallengeHeader(String(first.headers[CHALLENGE_HEADER]));
    const paid = await f.agent.pay(c);
    assert.equal((await httpGet(srv.port, "/v1/inference", { [PROOF_HEADER]: paid.header })).status, 200);
    const replay = await httpGet(srv.port, "/v1/inference", { [PROOF_HEADER]: paid.header });
    assert.equal(replay.status, 402);
    assert.equal(JSON.parse(replay.body).reason, "request_already_paid");
  } finally {
    await srv.close();
  }
});

test("same settlement tx cannot pay a second challenge", async () => {
  const f = fixture();
  const c1 = f.issue("/v1/a");
  const paid = await f.agent.pay(c1);
  assert.equal(f.verifier.verify("/v1/a", paid.header).ok, true);
  // Provider issues a new challenge; attacker reuses the old tx hash under the new requestId.
  const c2 = f.issue("/v1/a");
  const forged = { ...paid.proof, requestId: c2.requestId };
  const r = f.verifier.verify("/v1/a", encodeProofHeader(forged));
  assert.equal(r.ok, false);
  // Signature binds requestId, so the forgery fails before the receipt set is consulted.
  assert.equal(r.ok === false && r.reason, "bad_proof_signature");
});

test("expired challenge is rejected", async () => {
  const f = fixture({ ttl: 30 });
  const c = f.issue();
  const paid = await f.agent.pay(c);
  f.clock.t += 31;
  const r = f.verifier.verify("/v1/inference", paid.header);
  assert.deepEqual(r, { ok: false, reason: "challenge_expired" });
  await assert.rejects(() => f.agent.pay(c), /expired/);
});

test("wrong stealth address is rejected", async () => {
  const f = fixture();
  const c = f.issue();
  const paid = await f.agent.pay(c);
  // Address that does not belong to the provider keys.
  const other = fixture();
  const foreign = await other.agent.pay(other.issue());
  const swapped = { ...paid.proof, stealthAddress: foreign.proof.stealthAddress };
  const r1 = f.verifier.verify("/v1/inference", encodeProofHeader(swapped));
  assert.equal(r1.ok, false);

  // Tampered view tag.
  const badTag = { ...paid.proof, viewTag: (paid.proof.viewTag + 1) % 256 };
  assert.equal(f.verifier.verify("/v1/inference", encodeProofHeader(badTag)).ok, false);

  // Proof for another provider's challenge cannot be verified by this provider.
  assert.equal(f.verifier.verify("/v1/inference", foreign.header).ok, false);
  assert.equal(f.verifier.verify("/v1/inference", paid.header).ok, true);
});

test("payment to a stealth address of different keys fails ownership check even with a valid signature", async () => {
  const f = fixture();
  const c = f.issue();
  // Agent derives for the wrong meta-address (for example a substituted challenge) but the
  // provider checks against its own keys.
  const wrongChallenge = { ...c, stealthMetaAddress: encodeMetaAddress(metaOf(providerKeysFromSeed(new TextEncoder().encode("unrelated-recipient")))) };
  const d = f.agent.deriveForChallenge(wrongChallenge);
  const tx = f.chain.pay(f.agentTreasury, c.asset, BigInt(c.amount), d.stealthAddress, d.announcementPubKey, d.viewTag);
  const { paymentProofDigest, signDigest, bytesToHex, hexToBytes } = await import("../src/index.ts");
  const digest = paymentProofDigest({ challenge: c, stealthAddress: d.stealthAddress, announcementPubKey: d.announcementPubKey, txHash: tx.txHash });
  const proof = {
    version: 1 as const,
    requestId: c.requestId,
    chainId: c.chainId,
    stealthAddress: d.stealthAddress,
    announcementPubKey: d.announcementPubKey,
    viewTag: d.viewTag,
    txHash: tx.txHash,
    signature: bytesToHex(signDigest(hexToBytes(digest), d.senderKey)),
  };
  assert.deepEqual(f.verifier.verify("/v1/inference", encodeProofHeader(proof)), { ok: false, reason: "wrong_stealth_address" });
});

test("underpayment, wrong asset and unknown tx are rejected", async () => {
  const f = fixture();
  const c = f.issue();
  const d = f.agent.deriveForChallenge(c);
  const tx = f.chain.pay(f.agentTreasury, c.asset, 1n, d.stealthAddress, d.announcementPubKey, d.viewTag);
  const { paymentProofDigest, signDigest, bytesToHex, hexToBytes } = await import("../src/index.ts");
  const mk = (txHash: typeof tx.txHash) => {
    const digest = paymentProofDigest({ challenge: c, stealthAddress: d.stealthAddress, announcementPubKey: d.announcementPubKey, txHash });
    return encodeProofHeader({
      version: 1, requestId: c.requestId, chainId: c.chainId, stealthAddress: d.stealthAddress,
      announcementPubKey: d.announcementPubKey, viewTag: d.viewTag, txHash,
      signature: bytesToHex(signDigest(hexToBytes(digest), d.senderKey)),
    });
  };
  assert.deepEqual(f.verifier.verify("/v1/inference", mk(tx.txHash)), { ok: false, reason: "insufficient_amount" });
  assert.deepEqual(f.verifier.verify("/v1/inference", mk(("0x" + "12".repeat(32)) as typeof tx.txHash)), { ok: false, reason: "payment_not_found" });
  assert.deepEqual(f.verifier.verify("/v1/other", mk(tx.txHash)), { ok: false, reason: "resource_mismatch" });
});

test("tampered POI receipt is rejected", async () => {
  const f = fixture({ requirePOI: true });
  const c = f.issue();
  const paid = await f.agent.pay(c);
  const receipt = paid.proof.poiReceipt!;
  assert.ok(receipt);

  // Swap in a commitment that is not in the association set, keep the path.
  const badCommitment = { ...paid.proof, poiReceipt: { ...receipt, commitment: ("0x" + "ab".repeat(32)) as typeof receipt.commitment } };
  assert.equal(f.verifier.verify("/v1/inference", encodeProofHeader(badCommitment)).ok, false);

  // Flip one sibling.
  const sib = receipt.siblings[0]!;
  const flipped = ((sib.slice(0, 2) === "0x0" ? "0x1" : "0x0") + sib.slice(3)) as typeof sib;
  const badPath = { ...paid.proof, poiReceipt: { ...receipt, siblings: [flipped, ...receipt.siblings.slice(1)] } };
  assert.equal(f.verifier.verify("/v1/inference", encodeProofHeader(badPath)).ok, false);

  // Missing receipt when required.
  const { poiReceipt: _drop, ...noPoi } = paid.proof;
  assert.equal(f.verifier.verify("/v1/inference", encodeProofHeader(noPoi)).ok, false);

  // Untampered receipt passes.
  assert.equal(f.verifier.verify("/v1/inference", paid.header).ok, true);
  assert.equal(decodeProofHeader(paid.header).poiReceipt?.root, receipt.root);
});

test("POI receipt for an unaccepted root is rejected", async () => {
  const f = fixture({ requirePOI: true });
  const c = f.issue();
  const paid = await f.agent.pay(c);
  const { AssociationTree, depositCommitment } = await import("../src/index.ts");
  const rogue = new AssociationTree(16);
  const cm = depositCommitment(new TextEncoder().encode("rogue"));
  rogue.insert(cm);
  const forged = { ...paid.proof, poiReceipt: rogue.receipt(0, cm) };
  assert.equal(f.verifier.verify("/v1/inference", encodeProofHeader(forged)).ok, false);
  assert.equal(f.verifier.verify("/v1/inference", paid.header).ok, true);
});

test("demo: repeated calls from one agent use distinct stealth addresses", async () => {
  const d = await runDemo();
  assert.equal(d.calls.length, 4);
  for (const c of d.calls) {
    assert.equal(c.firstStatus, 402);
    assert.equal(c.finalStatus, 200);
    assert.notEqual(c.stealthAddress, d.agentTreasury);
  }
  assert.equal(d.distinctStealthAddresses, 4);
  assert.equal(d.replayStatus, 402);
});

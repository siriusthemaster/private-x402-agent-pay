import { createServer, request as httpRequest, type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { buildChallenge, CHALLENGE_HEADER, encodeChallengeHeader, PROOF_HEADER, type PaymentChallenge } from "../src/challenge.ts";
import { LocalSettlementChain } from "../src/chain.ts";
import { AgentPayer } from "../src/agent-payer.ts";
import { ProviderVerifier } from "../src/provider-verifier.ts";
import { AssociationTree, depositCommitment } from "../src/poi.ts";
import { addressOfPrivateKey, providerKeysFromSeed, scalarFromLabel, type Hex } from "../src/index.ts";

export const SETTLEMENT = "0x0000000000000000000000000000000000005564" as Hex;
export const USDC = "0x0000000000000000000000000000000000000a5c" as Hex;
export const CHAIN_ID = 8453;
export const POI_DEPTH = 16;

export type Fixture = ReturnType<typeof fixture>;

export function fixture(opts: { requirePOI?: boolean; ttl?: number; clock?: { t: number } } = {}) {
  const clock = opts.clock ?? { t: 1_800_000_000 };
  const provider = providerKeysFromSeed(new TextEncoder().encode("test-provider"));
  const agentTreasury = addressOfPrivateKey(scalarFromLabel(new TextEncoder().encode("test-agent"), "agent"));
  const chain = new LocalSettlementChain(CHAIN_ID, SETTLEMENT);
  const asp = new AssociationTree(POI_DEPTH);
  const commitment = depositCommitment(new TextEncoder().encode("test-agent-deposit"));
  const index = asp.insert(commitment);
  for (let i = 0; i < 5; i++) asp.insert(depositCommitment(new Uint8Array([i + 9])));
  const verifier = new ProviderVerifier({
    keys: provider,
    chain,
    acceptedPOIRoots: [asp.root()],
    poiDepth: POI_DEPTH,
    now: () => clock.t,
  });
  const agent = new AgentPayer({
    settle: (p) => chain.pay(agentTreasury, p.asset, p.amount, p.stealthAddress, p.announcementPubKey, p.viewTag).txHash,
    poiReceipt: () => asp.receipt(index, commitment),
    now: () => clock.t,
  });
  function issue(resource = "/v1/inference", over: Partial<PaymentChallenge> = {}): PaymentChallenge {
    const c = buildChallenge({
      resource,
      stealthMetaAddress: verifier.metaAddress,
      chainId: CHAIN_ID,
      asset: USDC,
      amount: "10000",
      expiry: clock.t + (opts.ttl ?? 60),
      requirePOI: opts.requirePOI ?? false,
      settlement: SETTLEMENT,
      ...over,
    });
    verifier.registerChallenge(c);
    return c;
  }
  return { clock, provider, agentTreasury, chain, asp, commitment, index, verifier, agent, issue };
}

export type HttpResult = { status: number; headers: IncomingMessage["headers"]; body: string };

export function httpGet(port: number, path: string, headers: Record<string, string> = {}): Promise<HttpResult> {
  return new Promise((resolve, reject) => {
    const req = httpRequest({ host: "127.0.0.1", port, path, method: "GET", headers }, (res) => {
      let body = "";
      res.setEncoding("utf8");
      res.on("data", (d) => (body += d));
      res.on("end", () => resolve({ status: res.statusCode ?? 0, headers: res.headers, body }));
    });
    req.on("error", reject);
    req.end();
  });
}

/** Minimal provider HTTP server: 402 with challenge when unpaid, verifier decides otherwise. */
export async function startProvider(f: Fixture, requirePOI = false): Promise<{ port: number; close: () => Promise<void> }> {
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    const resource = req.url ?? "/";
    const proof = req.headers[PROOF_HEADER];
    if (typeof proof !== "string") {
      const c = f.issue(resource, { requirePOI });
      res.writeHead(402, { [CHALLENGE_HEADER]: encodeChallengeHeader(c) });
      res.end("{}");
      return;
    }
    const v = f.verifier.verify(resource, proof);
    res.writeHead(v.ok ? 200 : 402, { "content-type": "application/json" });
    res.end(JSON.stringify(v, (_k, x) => (typeof x === "bigint" ? x.toString() : x)));
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  return {
    port: (server.address() as AddressInfo).port,
    close: () => new Promise<void>((r) => server.close(() => r())),
  };
}

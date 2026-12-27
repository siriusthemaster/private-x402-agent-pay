/**
 * In-process end-to-end demo:
 *   HTTP 402 -> private stealth payment -> verified 200 OK
 * across several API calls from the same agent, showing that each call pays a distinct
 * one-time stealth address while the provider still recognizes every payment with its
 * viewing key.
 *
 * Run: npm run demo
 */
import { createServer, request as httpRequest, type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { performance } from "node:perf_hooks";
import { pathToFileURL } from "node:url";
import type { Hex } from "./bytes.ts";
import { buildChallenge, CHALLENGE_HEADER, decodeChallengeHeader, encodeChallengeHeader, PROOF_HEADER } from "./challenge.ts";
import { LocalSettlementChain } from "./chain.ts";
import { AgentPayer } from "./agent-payer.ts";
import { ProviderVerifier } from "./provider-verifier.ts";
import { AssociationTree, depositCommitment } from "./poi.ts";
import { addressOfPrivateKey, checkAnnouncement, providerKeysFromSeed, scalarFromLabel } from "./stealth.ts";

const SETTLEMENT = "0x0000000000000000000000000000000000005564" as Hex;
const USDC = "0x0000000000000000000000000000000000000a5c" as Hex;
const CHAIN_ID = 8453;
const POI_DEPTH = 16;

export type DemoCall = {
  resource: string;
  firstStatus: number;
  finalStatus: number;
  stealthAddress: Hex;
  txHash: Hex;
  payer: Hex;
  latencyMs: number;
};

export type DemoResult = {
  agentTreasury: Hex;
  calls: DemoCall[];
  replayStatus: number;
  distinctStealthAddresses: number;
  providerRecognized: number;
};

type HttpResult = { status: number; headers: IncomingMessage["headers"]; body: string };

function get(port: number, path: string, headers: Record<string, string> = {}): Promise<HttpResult> {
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

export async function runDemo(opts: { log?: boolean } = {}): Promise<DemoResult> {
  const log = opts.log ?? false;
  const provider = providerKeysFromSeed(new TextEncoder().encode("demo-provider"));
  const agentKey = scalarFromLabel(new TextEncoder().encode("demo-agent"), "agent/treasury");
  const agentTreasury = addressOfPrivateKey(agentKey);

  const chain = new LocalSettlementChain(CHAIN_ID, SETTLEMENT);
  const asp = new AssociationTree(POI_DEPTH);
  const agentCommitment = depositCommitment(new TextEncoder().encode("demo-agent-deposit"));
  const idx = asp.insert(agentCommitment);
  for (let i = 0; i < 7; i++) asp.insert(depositCommitment(new Uint8Array([i + 1])));

  const verifier = new ProviderVerifier({ keys: provider, chain, acceptedPOIRoots: [asp.root()], poiDepth: POI_DEPTH });

  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    const resource = req.url ?? "/";
    const proofHeader = req.headers[PROOF_HEADER];
    if (typeof proofHeader !== "string") {
      const c = buildChallenge({
        resource,
        stealthMetaAddress: verifier.metaAddress,
        chainId: CHAIN_ID,
        asset: USDC,
        amount: "10000",
        expiry: Math.floor(Date.now() / 1000) + 120,
        requirePOI: true,
        settlement: SETTLEMENT,
      });
      verifier.registerChallenge(c);
      res.writeHead(402, { [CHALLENGE_HEADER]: encodeChallengeHeader(c), "content-type": "application/json" });
      res.end(JSON.stringify({ error: "payment required" }));
      return;
    }
    const v = verifier.verify(resource, proofHeader);
    if (!v.ok) {
      res.writeHead(402, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: v.reason }));
      return;
    }
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ result: "inference complete", paidTo: v.stealthAddress }));
  });

  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const port = (server.address() as AddressInfo).port;

  const agent = new AgentPayer({
    settle: (p) => chain.pay(agentTreasury, p.asset, p.amount, p.stealthAddress, p.announcementPubKey, p.viewTag).txHash,
    poiReceipt: () => asp.receipt(idx, agentCommitment),
  });

  const calls: DemoCall[] = [];
  let lastProof = "";
  let lastResource = "";
  try {
    for (const resource of ["/v1/inference?q=1", "/v1/inference?q=2", "/v1/embeddings", "/v1/inference?q=3"]) {
      const t0 = performance.now();
      const first = await get(port, resource);
      if (first.status !== 402) throw new Error("expected 402, got " + first.status);
      const challenge = decodeChallengeHeader(String(first.headers[CHALLENGE_HEADER]));
      const paid = await agent.pay(challenge);
      const second = await get(port, resource, { [PROOF_HEADER]: paid.header });
      const latencyMs = performance.now() - t0;
      calls.push({
        resource,
        firstStatus: first.status,
        finalStatus: second.status,
        stealthAddress: paid.proof.stealthAddress,
        txHash: paid.proof.txHash,
        payer: agentTreasury,
        latencyMs,
      });
      lastProof = paid.header;
      lastResource = resource;
    }
    const replay = await get(port, lastResource, { [PROOF_HEADER]: lastProof });
    // Provider scans announcements with its viewing key and recovers each stealth payment.
  const recognized = chain.announcements.filter(
    (a) => checkAnnouncement(provider, a.announcementPubKey, a.stealthAddress) !== null,
  ).length;
    const result: DemoResult = {
      agentTreasury,
      calls,
      replayStatus: replay.status,
      distinctStealthAddresses: new Set(calls.map((c) => c.stealthAddress)).size,
      providerRecognized: recognized,
    };
    if (log) {
      console.log("agent treasury (payer on every settlement tx): " + agentTreasury);
      for (const c of calls) {
        console.log(
          c.resource.padEnd(20) + " " + c.firstStatus + " -> " + c.finalStatus + "  stealth " + c.stealthAddress + "  " + c.latencyMs.toFixed(2) + " ms",
        );
      }
      console.log("distinct stealth addresses: " + result.distinctStealthAddresses + " of " + calls.length);
      console.log("replay of last proof: HTTP " + result.replayStatus);
      console.log("payments recognized by provider viewing key: " + result.providerRecognized + " of " + calls.length);
    }
    return result;
  } finally {
    await new Promise<void>((r) => server.close(() => r()));
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  runDemo({ log: true }).catch((e) => {
    console.error(e);
    process.exit(1);
  });
}


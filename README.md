# Private x402 Agent Stealth Payments

A local proof of concept for private HTTP 402 payments by autonomous agents. An API or compute
provider answers an unpaid request with `402 Payment Required` and its ERC-6538 stealth
meta-address. The agent derives a fresh one-time ERC-5564 stealth address offline, settles the
payment through a contract that records the transfer and the announcement atomically, and retries
with a signed `X-PAYMENT-PROOF` header. The provider verifies the proof, the payment and an
optional hash-based Proof-of-Innocence (POI) receipt before returning `200 OK`. Accumulated
stealth balances are consolidated into the provider treasury by a sponsor through an EIP-7702
delegation, so the stealth accounts never need to hold ETH for gas.

The payment addresses of one agent are unlinkable from each other and from the provider's public
identity for any observer without the provider's viewing key. See
[What proofs and tests do not cover](#what-proofs-and-tests-do-not-cover) for the payer side.

## Protocol sequence

```mermaid
sequenceDiagram
    participant A as Agent
    participant P as Provider (API / compute)
    participant C as Chain (AgentStealthSettlement)
    participant S as Sponsor
    participant T as Provider treasury

    A->>P: GET /resource
    P-->>A: 402 Payment Required, PAYMENT-REQUIRED: st:eth:meta, chainId, asset, amount, expiry, requirePOI
    Note over A: Derive stealth address offline from st:eth:meta<br/>shared = keccak256(r * K_view), viewTag = shared[0]
    A->>C: payERC20 / payNative (stealth, R = r*G, viewTag, requestId)
    C-->>C: transfer asset to stealth + emit Announcement (atomic)
    Note over A: Sign proof digest with one-time sender key r<br/>binds requestId, stealth, txHash, POI receipt
    A->>P: GET /resource, X-PAYMENT-PROOF
    P->>C: read settlement tx and announcement
    Note over P: recover signer == R<br/>stealth belongs to provider keys<br/>amount, asset, chain, expiry<br/>txHash unused, POI root accepted
    P-->>A: 200 OK + resource
    Note over S,T: Later, provider consolidates
    T->>S: signed SweepAuthorization (maxFee, nonce, deadline)
    S->>C: type-4 tx calling stealth.sweep7702 (delegated code)
    C->>T: amount - fee
    C->>S: fee (<= maxFee)
```

## Quickstart

```bash
# 1. Install the TypeScript dependencies
npm install

# 2. Type-check the SDK (strict) and run the TypeScript tests
npm run typecheck && npm test

# 3. Run the in-process demo: four 402 -> stealth payment -> 200 calls from one agent
npm run demo

# 4. Run the Foundry contract tests and gas measurements
forge test -vv
```

## Layout

| Path | Purpose |
| --- | --- |
| `sdk/src/challenge.ts` | Builds, encodes, parses and validates the `PAYMENT-REQUIRED` challenge (base64url JSON) carrying `st:eth:0x...`, chainId, asset, amount, expiry, `requirePOI`, settlement contract and resource. |
| `sdk/src/agent-payer.ts` | Agent client: offline stealth derivation, settlement call through an injected `settle` function, signed `X-PAYMENT-PROOF` header binding `requestId`, stealth address, tx hash and optional POI receipt. |
| `sdk/src/provider-verifier.ts` | Provider verifier: issued-challenge lookup, resource, expiry, proof signature, stealth ownership via viewing key, settlement tx checks, `usedReceipts` replay set, optional POI check. |
| `sdk/src/stealth.ts` | ERC-5564 scheme 1 sender and recipient derivation, meta-address codec, signing and recovery. |
| `sdk/src/poi.ts` | SHA-256 Merkle association tree and receipt verification with sorted pairs. |
| `sdk/src/chain.ts` | In-process model of the settlement contract for the demo and tests. |
| `sdk/src/demo-e2e.ts` | End-to-end HTTP demo over loopback. |
| `contracts/AgentStealthSettlement.sol` | Atomic payment plus announcement, and the EIP-7702 sweep delegate. |

## Payment proof binding

The proof signature is made with the one-time sender key `r`. The announcement publishes
`R = r * G`, so the provider recovers the signer from the signature and checks that it equals
`R`. The signed digest covers a hash of the full canonical challenge (including `requestId`,
resource, amount and expiry), the stealth address, `R`, the tx hash and a digest of the POI
receipt. A copied proof cannot be moved to another request, and a receipt cannot be swapped
without invalidating the signature. No long-term agent key is used or revealed.

## Verification rules

1. The `requestId` belongs to a challenge this provider issued for this resource, and it has not expired.
2. The proof signature recovers to the announcement public key `R`.
3. The stealth address and view tag equal the values derived from the provider viewing key and `R`.
4. The settlement transaction succeeded on the challenged chain and settlement contract, paid at least the requested amount of the requested asset to that stealth address, and emitted the matching announcement.
5. The transaction hash has not been used before, and the request has not been paid before.
6. If `requirePOI` is set, the receipt recomputes an accepted association root.

A receipt is recorded as used only after all checks pass.

## Measured results

Foundry 1.9.0, solc 0.8.28, EVM Prague, optimizer 10000 runs. Execution gas from `gasleft()`
inside the test, excluding the 21000 intrinsic cost, calldata cost and the EIP-7702 per-authorization
cost of a type-4 transaction.

| Operation | Execution gas |
| --- | ---: |
| `payNative` (transfer + announcement) | 90,202 |
| `payERC20` (transferFrom to cold stealth balance + announcement) | 85,928 |
| `sweep7702` native ETH to treasury + sponsor fee | 107,052 |
| `sweep7702` ERC-20 to treasury + sponsor fee | 121,977 |

Local latency, Node.js v24, loopback HTTP, in-process settlement model:

| Step | Time |
| --- | ---: |
| First demo call, 402 -> derive -> settle -> proof -> 200 (includes warm-up) | about 31 to 35 ms |
| Later demo calls, same flow | about 14 to 17 ms |
| Full TypeScript suite, 14 tests | about 0.43 to 0.49 s |
| Full Foundry suite, 23 tests | about 0.03 s |

Demo output: 4 calls from one agent, 4 distinct stealth addresses, none equal to the agent
treasury, all 4 recognized by the provider viewing key, replay of the last proof answered with 402.

## Tests

TypeScript (`npm test`, 14 tests): challenge round trip, full HTTP 402 -> 200 flow with POI,
replay over HTTP, reuse of one settlement tx for a second challenge, expired challenge, wrong
stealth address, stealth address of different keys with a valid one-time signature, underpayment,
unknown tx, resource mismatch, tampered POI receipt, unaccepted POI root, demo unlinkability, the
zero-outbound-call derivation test, recipient recovery with a foreign-key negative, and meta-address
parsing.

The zero-outbound-call test installs spies on `fetch`, `XMLHttpRequest`, `WebSocket`,
`IndexedDB`, `localStorage`, `sessionStorage`, `navigator.clipboard` and
`navigator.sendBeacon`, derives 8 stealth addresses for a challenge, and asserts that none of
them was called or written.

Foundry (`forge test -vv`, 23 tests): atomic native and ERC-20 payment with announcement, failed
transfer emits no announcement, input validation, gasless ERC-20 and native sweeps, replay revert,
fee cap revert, sponsor cannot raise the fee, wrong signer, foreign sponsor, expired authorization,
undelegated implementation rejects sweeps, sweep bound to another stealth account, two fuzz tests
(512 runs each) on fee cap and balance conservation for ERC-20 and native sweeps, redirected
native treasury revert, unsigned sponsor revert on a native sweep, atomic revert when the treasury
rejects ETH, and 4 gas measurements.

## What proofs and tests do not cover

- **Payer linkability.** The settlement transaction is sent by the agent's own account, so the
  payer address is public and repeated payments from the same agent treasury remain linkable to
  each other through `msg.sender`. The scheme hides which provider stealth identity and which
  payment addresses belong together from observers without the viewing key. Hiding the payer needs
  an unlinked funding source, for example a prior withdrawal from a privacy pool.
- **Network metadata.** HTTP transport, IP addresses, TLS fingerprints and timing can correlate
  requests. No anonymity network is included.
- **Challenge authenticity.** The challenge is not signed by the provider. A man in the middle
  could substitute another meta-address. The agent relies on transport security, and a provider
  signature over the challenge is future work.
- **Chain access.** The SDK reads payments through a `ChainReader` interface. The demo and tests
  use an in-process model, not a live RPC or a deployed contract. The TypeScript model does not
  execute EVM bytecode.
- **EIP-7702 execution.** Foundry tests place the delegation designator `0xef0100 || delegate`
  on the stealth account with `vm.etch`. They do not send type-4 transactions, so authorization
  processing, the per-authorization gas charge and delegation nonce handling are not measured.
- **POI privacy and scope.** The POI receipt is a plain Merkle inclusion proof. It reveals the
  agent's deposit commitment to the provider and is not zero knowledge. The receipt is not bound
  to the paying account on chain. The association set provider is trusted to curate the set.
- **Replay state.** `usedReceipts` and issued challenges are held in memory. A production
  provider needs durable, shared storage.
- **Asset coverage.** ERC-8004 agent identity and reputation registries are not integrated. Fee on
  transfer or rebasing assets are not supported by the sweep accounting.
- **Formal verification.** No Halmos, Echidna or invariant campaign was run. The contract has unit,
  negative and fuzz tests only, and it has not been audited.

## Static analysis

Slither 0.11.6 runs in CI with `--fail-high`. Native sweep payouts are executed inside `sweep7702`,
after the stealth account's EIP-712 signature over the full `SweepAuthorization` is verified, so the
treasury is bound by that signature and the fee can only be paid to the submitter (restricted further
by the signed `sponsor`). Regression tests cover a redirected treasury, an unsigned sponsor, a treasury
that rejects ETH, and a 512-run fuzz of native payout conservation.

## License

MIT. See [LICENSE](LICENSE).

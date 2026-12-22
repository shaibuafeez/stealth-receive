# Test & Pin Coverage Overview

Quick-reference map of every test suite and pin check in `@ephmoney/stealth-receive`.

## Verification commands

```bash
npm run verify:pins          # Offline address, topic, domain-separator, length, lockfile & overview pin check
npm run typecheck            # TypeScript strict check
SKIP_LIVE=1 npm test         # Full offline test suite (tsx + vitest)
```

Saved pin verification log: [`docs/pins-check.log`](docs/pins-check.log).

## Core & ERC-5564 / ERC-6538 suites (`tsx --test`)

| Test file | Area / Spec | Key invariants covered |
| --- | --- | --- |
| `test/stealth.test.ts` | ERC-5564 scheme 1 | Keygen, meta-address encoding, view tags, stealth derivation & recovery |
| `test/negative-ephemeral-keys.test.ts` | Malformed scheme 1 ephemeral keys | Scan reports a miss, spend-key derivation throws, batch scan skips the log and still finds valid payments |
| `test/paylink.test.ts` | Pay-link URI encoding | Compact URI parsing, chain selection, malformed input rejection |
| `test/paylinkscan.test.ts` | Pay-link scanning | Incremental scan, view-tag filtering, metadata decoding |
| `test/scanpaylink.test.ts` | Cursor & chunked scan | Block-range pagination, cursor advancement, RPC range halving |
| `test/erc20-metadata.test.ts` | ERC-20 metadata | Transfer selector, token address, amount encoding & edge cases |
| `test/commitments.test.ts` | ERC-8441 commitments | `commitKeys` calldata, log resolution, commitment verification |
| `test/multi-rpc.test.ts` | Multi-RPC failover | Quorum/failover reads across RPC endpoints |
| `test/verifiedread.test.ts` | Verified state reads | Storage/code proof checks and fail-closed verification |
| `test/poisoning.test.ts` | Address poisoning | Known lookalike/poisoning heuristics |
| `test/anon-credits.test.ts` | Experimental anon credits | Blinded RPC credit accounting and bounds |
| `test/verify-pins.test.ts` | Pin integrity | Runs `scripts/verify-pins.mjs` and checks `OVERVIEW.md` coverage |

## Post-Quantum / ERC-8441 scheme 3 suites (`vitest`)

| Test file | Area / Spec | Key invariants covered |
| --- | --- | --- |
| `test/conformance/conformance.test.ts` | Cross-suite conformance | Scheme 3 conformance vector verification |
| `test/pq/agility.test.ts` | Suite agility | Multi-suite selection and unknown-suite handling |
| `test/pq/combiner.test.ts` | Hybrid combiner | Domain-separated SHA3/Keccak combiner invariants |
| `test/pq/commitments-live.test.ts` | Live Sepolia commitments | On-chain commitment reads (skipped under `SKIP_LIVE=1`) |
| `test/pq/contracts.test.ts` | Registry/Announcer ABI | `announce`, `registerKeys`, `stealthMetaAddressOf` codecs |
| `test/pq/coverage.test.ts` | Spec requirement matrix | Requirement-to-test traceability checks |
| `test/pq/derive.test.ts` | Key derivation | Deterministic 128-byte seed expansion and tracking keys |
| `test/pq/hybrid.test.ts` | Hybrid ML-KEM-768 + secp256k1 | End-to-end send/scan/spend roundtrips and tamper rejection |
| `test/pq/kem.test.ts` | ML-KEM-768 | Keygen, encaps, decaps, malformed ciphertext handling |
| `test/pq/keys.test.ts` | Meta-address & keys | 1250-byte meta-address validation, URI roundtrips |
| `test/pq/lows-8441-01.test.ts` | Low-S / canonical checks | Scalar bounds and canonical encoding checks |
| `test/pq/missing-metadata.test.ts` | Missing metadata | Safe handling of empty/truncated announcement metadata |
| `test/pq/negative-ephemeral-scheme3.test.ts` | Malformed scheme 3 logs | Batch scanners skip malformed logs without crashing |
| `test/pq/offset.test.ts` | Stealth offset | Domain-separated scalar offset derivation |
| `test/pq/receive-flow.test.ts` | Receive flow | Full recipient setup, publish, scan, claim flow |
| `test/pq/receiver-sdk.test.ts` | Receiver SDK | High-level receiver facade |
| `test/pq/receiver.test.ts` | Key-holding receiver handle | `createReceiver`, `close()` zeroization, scan benchmark |
| `test/pq/retired-suite.test.ts` | Retired suites | Rejection of retired/downgraded suite IDs |
| `test/pq/schemeid-normalize.test.ts` | Scheme ID normalization | Rejects non-uint256 scheme IDs with skip instead of throw |
| `test/pq/scanner.test.ts` | Announcement scanner | Batch scanning, view-tag rejection, false-positive handling |
| `test/pq/sdk.test.ts` | PQ SDK entrypoint | Public `/pq` exports and integration |
| `test/pq/sender-parity.test.ts` | Sender parity | Reports schemeId and draws 32-byte esk strictly in (0, n) |
| `test/pq/sender.test.ts` | Sender API | Recipient lookup, encapsulation, announcement calldata |
| `test/pq/verifier-160.test.ts` | 160-bit PQ defaults | SLH-DSA-SHA2-192s default local verifier checks |
| `test/pq/verifier-pin.test.ts` | Verifier pinning | Address + codehash + parameter-set pin enforcement |
| `test/pq/verifier.test.ts` | PQ verifier abstraction | ML-DSA-44 and SLH-DSA-SHA2-128s local verification |
| `test/pq/wallet-kit.test.ts` | Wallet kit | High-level wallet sync, storage, and sweep preparation |
| `test/pq/zero-stealth-key.test.ts` | Zero stealth key guard | Refuses stealth_sk = 0 in key derivation as with point at infinity |

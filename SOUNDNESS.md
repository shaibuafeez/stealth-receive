# Soundness notes for @ephmoney/stealth-receive

What this package promises for private receiving, what each promise rests on, and which existing test fails if it breaks. It covers the ERC-8441 scheme 3 path (`/pq`, schemeId 3: ML-KEM-768 double-sealed with secp256k1) and the hybrid layer that keeps ERC-5564 scheme 1 as a fallback. This is an engineering statement about this implementation, not a proof and not an audit. No independent third-party review has been done.

Run it: `npm test` (55 node tests and 236 vitest tests pass, checked 12 Dec 2026). Test names below are quoted from the files they live in.

## Double sealing in one paragraph

A scheme 3 payment is sealed twice to the recipient. The sender does a secp256k1 ECDH with the recipient's viewing key (`ss_ec`) and an ML-KEM-768 encapsulation to the recipient's encapsulation key (`ss_pq`), and both go into one combiner, `ss = SHA3-256(DS || ss_ec || ss_pq || epk || ct || viewing_pk_ec || ek)` (ERC-8441 section 1.1). The one-time address is `spending_pk + H(ss)G`. To link a payment to its recipient from public data, an attacker has to recover `ss`, which needs **both** the ECDH secret and the ML-KEM secret. A quantum computer that breaks secp256k1 alone gets `ss_ec` but not `ss_pq`; a break of ML-KEM alone gets `ss_pq` but not `ss_ec`. This is the property scheme 3 is for: discovery privacy that holds if either primitive holds.

## Threat model

| Attacker | Has | Scheme 3 (`/pq`) | Scheme 1 (fallback) |
|---|---|---|---|
| Chain observer today | every announcement, registry entry and transfer | cannot link a payment to its recipient | cannot link a payment to its recipient |
| Harvest now, decrypt later (future quantum computer breaks secp256k1) | the same public data, recorded today | still cannot link: `ss_pq` is missing | **can link**: scheme 1 is ECDH only |
| Future quantum computer, at spend time | public keys exposed by a spend | **can forge spends** from a one-time address that still signs with ECDSA | same |
| Holder of the tracking (viewing) key, e.g. a scanning service | `viewing_ec`, `d`, `z` | sees which payments are the recipient's, cannot spend | same |
| Malicious payer or relay | can publish any announcement | cannot make the scanner match a wrong address or throw | same |
| Compromised registry read (wrong meta-address returned) | controls what the payer reads | out of scope here: the payer pays whoever the meta-address belongs to | same |

## Invariants

| Id | Invariant | Why it holds | Test (file: name) |
|---|---|---|---|
| R1 | Completeness. An honest scheme 3 payment is found by the recipient and the returned one-time key controls the announced address. The one case with no usable key, `spending_sk + H(ss) = n` (a zero key, negligible chance), gives `null` from `deriveStealthKey` and an error from `stealthKeyFor`, never 32 zero bytes. | Sender and scanner compute the same `ss`; the spend key is recomputed and compared with the address. | `test/pq/scanner.test.ts`: "the honest announcement matches", "spendKey returns a key that controls the matched address, and scanAnnouncements deduplicates replays"; `test/pq/zero-stealth-key.test.ts`: "deriveStealthKey returns null when spending_sk + H(ss) = n", "stealthKeyFor refuses instead of returning 32 zero bytes" |
| R2 | Double sealing. Corrupting only the ML-KEM half (`ct`) makes the scanner skip; every combiner field is bound in. | ML-KEM implicit rejection gives an unrelated secret; all six fields and `DS` enter SHA3-256 at fixed lengths. | `test/pq/scanner.test.ts`: "V3-14: a modified ciphertext decapsulates to a value and the view tag skips it"; `test/pq/combiner.test.ts`: "V3-06a: ct is bound in", "V3-06b: viewing_pk_ec is bound in", "V3-07: epk is bound in, including its parity byte" |
| R3 | Combiner encoding is injective. `DS` first, no length prefixes, every field checked for its exact length. | Fixed lengths make plain concatenation unambiguous; a wrong length is refused, never padded. | `test/pq/combiner.test.ts`: "V3-05: DS is the first input, neither appended nor length-prefixed", "V3-06: the IKM is exactly ss_ec \|\| ss_pq \|\| epk \|\| ct \|\| viewing_pk_ec \|\| ek", "rejects a field of the wrong length instead of concatenating it" |
| R4 | The announced address decides. A view tag is a filter, never proof; a lie about the address is skipped. | The scanner re-derives the address and compares all 20 bytes. | `test/pq/scanner.test.ts`: "V3-17: the announced address decides: honest matches, a lie is skipped", "a view tag mismatch skips even when the address would match" |
| R5 | Totality. Malformed or foreign announcements (wrong lengths, invalid `epk`, other schemeIds, an object with no `metadata` field) are skipped and never throw. | Length and point checks run before any secret-dependent work. | `test/pq/scanner.test.ts`: "V3-15: only a 1121-byte ephemeralPubKey with at least 1 byte of metadata is processed", "V3-18: an invalid epk (tag 0x05, 0x04, 0x00, x off the curve, x = p + 1) is skipped", "a scheme other than 3 is not processed, and a bad address length is a skip"; `test/pq/hybrid.test.ts`: "malformed or foreign logs are skipped, never thrown"; `test/pq/missing-metadata.test.ts`: "scanAnnouncement skips it instead of throwing", "scanAnnouncements skips it and still finds the honest one next to it" |
| R6 | Sender hygiene. Fresh randomness per payment; no encapsulation to a key that fails the FIPS 203 check. | `preparePqPayment` draws new `esk` and KEM randomness; `ek` is checked first. | `test/pq/sender.test.ts`: "draws fresh randomness on every call", "refuses a meta-address with an invalid encapsulation key"; `test/pq/kem.test.ts`: "refuses to encapsulate to a key that fails the check" |
| R7 | Address derivation matches ERC-8441 byte for byte. | Direct implementation of section 2.4, pinned by the official vectors. | `test/pq/sender.test.ts`: "V3-16: stealth_pk = spending_pk + H(ss)G gives the vector address", "V3-13: the address is keccak256 of the uncompressed key without its prefix, EIP-55 cased" |
| R8 | Keys bound to the meta-address. A tracking key that does not belong to the meta-address is refused at construction. | `bindScanner` checks the viewing key and `ek` against the meta-address. | `test/pq/scanner.test.ts`: "bindScanner rejects a tracking key that is not this meta-address (corrupted z still matches: z is not in ek)", "createScanner throws for malformed caller keys instead of scanning with them" |
| R9 | No silent downgrade. The payer picks scheme 3 whenever the recipient registered a valid scheme 3 key; a fallback to scheme 1 says why; nothing usable gives `null`, never a guess. | Selection reads the registry and validates the scheme 3 entry first. | `test/pq/hybrid.test.ts`: "scheme 3 when registered, even next to scheme 1", "falls back to scheme 1 when scheme 3 is missing, cleared (empty) or malformed, and says why", "null when the recipient registered nothing usable (nothing is guessed)" |
| R10 | Suite separation. Another KEM suite never reuses a schemeId or combiner domain, and its keys differ from scheme 3 keys from the same master. | Suites are registered once and keyed by schemeId. | `test/pq/agility.test.ts`: "a registered schemeId or combiner domain is never replaced", "derives different keys than schemeId 3 from the same master", "keeps the suites apart: wrong lengths and wrong schemeIds are skips, not errors" |
| R11 | Signature-derived keys are stable. Both malleable forms of one wallet signature give the same master; `r` or `s` outside `[1, n-1]` is refused. | Low-S normalization before hashing (fix 8441-01). | `test/pq/lows-8441-01.test.ts`: "both malleable forms of one signature give the same master and keys", "rejects r or s outside [1, n - 1]" |
| R12 | Secret hygiene in the receiver handle. `close()` zero-fills every secret buffer and later calls throw. | The handle owns copies of the caller's keys. | `test/pq/receiver.test.ts`: "close() zero-fills every secret buffer and later calls throw", "does not take ownership of caller buffers" |
| R13 | Replay safety. A repeated announcement is one payment per scheme. | Matches are deduplicated by stealth address. | `test/pq/hybrid.test.ts`: "a repeated announcement is one payment per scheme, and a scheme the caller did not ask for is skipped" |

The 19-case ERC-8441 conformance suite of [erc8441-ts](https://github.com/siriusthemaster/erc8441-ts) also runs here (`test/conformance/`) when an erc8441-ts checkout is next to this repo or `ERC8441_TS_DIR` points to one; the `/pq` byte API passes 19/19 (checked 12 Dec 2026). Without the checkout those tests are skipped and say so.

## What this does not cover

- **Spending is ECDSA.** Scheme 3 protects discovery against a later quantum attacker. It does not protect the one-time key: a stealth address that can still sign with ECDSA is exposed when ECDSA breaks. Never describe a scheme 3 payment as quantum-safe to spend.
- **Scheme 1 is classical.** Payments that fall back to ERC-5564 scheme 1 (recipient has no scheme 3 key) have ECDH-only discovery privacy and can be linked by a harvest-now, decrypt-later attacker.
- **Sender, amount and time are public.** Only the link to the recipient is hidden. This is not a mixer and funds are not pooled. The payer always knows their own payment.
- **Spending links outputs.** Sweeping several one-time addresses to one wallet, or paying gas from a known wallet, links them on chain. The SDK returns unsigned transactions; how they are funded and sent is the wallet's choice.
- **The registry and the RPC are trusted for what they return.** A payer that reads a forged meta-address pays the forger. Wallets should pin or confirm the recipient's meta-address out of band for large payments.
- **Primitives come from `@noble/curves`, `@noble/hashes` and `@noble/post-quantum`.** This package does not re-prove them and has not been measured for timing side channels.
- **Signature-derived master keys** depend on the wallet producing the same signature for the same message (RFC 6979 or equivalent). A wallet with randomized ECDSA would derive different keys each time; the random-seed path exists for that case.
- **The view tag leaks 8 bits per payment** to holders of the tracking key, by design.
- **No external audit.** The conformance suite and the ERC-8441 vectors are cross-checks, not a review.

## How to report a problem

Security problems: privately, as described in [SECURITY.md](SECURITY.md). Anything else: an issue at https://github.com/siriusthemaster/stealth-receive/issues.

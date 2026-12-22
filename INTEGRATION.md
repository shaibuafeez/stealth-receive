# One-day ERC-8441 receive integration (wallet kit)

`createStealthWalletKit` from `@ephmoney/stealth-receive/pq` is the whole receive side of ERC-8441 scheme 3 behind six calls. The wallet keeps every signature and every send. The kit only reads the chain and returns unsigned transactions.

This document is a plan for a wallet team to ship it in one working day. It is not a security review; the kit and the scheme have not been audited.

## What the kit does

| Call | What it does | Chain reads |
| --- | --- | --- |
| `keyRequest()` | The message to ask the user to sign. Same text every time. | none |
| `unlock(signature)` | Derives the scheme 3 keys from the signature, opens a key handle, returns the meta-address, the `st:eth:` URI and an unsigned registration tx (plus a commitment tx if `commitmentsRegistry` is set). | none |
| `sync()` | Scans new Announcer logs from the stored cursor, halves the page when the node refuses a range, stores progress after every page, returns only new payments. | `eth_blockNumber`, `eth_getLogs` |
| `payments()` | Everything found so far, from storage. | none |
| `prepareSend({ metaAddress, amountWei })` | Pays someone else: two unsigned txs (send, announce). Needs no keys. | none |
| `prepareSweep(payment, { to? })` | Re-derives the one-time key from the announcement on chain, checks the destination for EIP-7702 poisoning, reads balance, fee and `eth_estimateGas`, returns the key and an unsigned type-2 tx that moves everything minus the fee. | `eth_getLogs` (one block), `eth_getCode`, `eth_getBalance`, `eth_gasPrice`, `eth_estimateGas` |
| `prepareSendTo({ registrant })` | Pays an account: reads its ERC-6538 entries, pays under scheme 3 when it has a valid scheme 3 key, else under scheme 1 (`fellBack`, `note`). `null` when nothing usable is registered. | `eth_call` (2) |
| `migrate()` | One-call migration for a user who already has a scheme 1 entry: scheme 3 keys from the same signature, the registry read once, the registration to send (empty when the same key is already registered). | `eth_call` (2) |
| `lock()` | Zero-fills the keys. `sync` and `prepareSweep` throw until the next `unlock`. | none |

Hybrid is the default. `unlock` also returns `classicMetaAddress` (scheme 1) and `registerTxs` (scheme 1, then scheme 3), `sync` covers both schemes with one `eth_getLogs` filter, and `prepareSweep` works for payments of either scheme. Pass `schemes: [3]` for scheme 3 only. Existing scheme 1 users pass their keys with `unlock(signature, { classicKeys: { pSpend, pView } })`.

Storage holds public data only: the cursor, the accepted page size and the found payments (address, block, tx hash, amount). No key, tracking key or one-time key is ever written. Tests check this.

## Morning: wire it (2 to 3 hours)

```ts
import { createStealthWalletKit } from '@ephmoney/stealth-receive/pq';

const kit = createStealthWalletKit({
  provider,                 // any EIP-1193 provider for the chain
  storage,                  // { get, set }, sync or async: localStorage, chrome.storage, IndexedDB, a file
  account,                  // the wallet account; namespaces storage and is the default sweep destination
  startBlock,               // block of the user's registration, or the Announcer creation block
});

const sig = await wallet.signMessage(account, kit.keyRequest().message);
const { metaUri, registerTx, commitTx } = kit.unlock(sig);
```

1. Signature source. The keys are only as stable as the signature. Use it only with a deterministic signer (RFC 6979 ECDSA, which most software and hardware wallets use; check yours). If the wallet cannot promise that, derive a 32-byte seed in the keyring and call `generatePqKeys({ master })` plus `createPqReceiver` instead; the rest of the kit is the same.
2. Show `metaUri` on the Receive screen with a copy button and a QR code.
3. Registration is optional. `registerTx` puts the full 1250 bytes in the ERC-6538 registry (about 4.56M gas under Glamsterdam). `commitTx` stores a 32-byte commitment instead (about 160k gas). Let the user choose, show the gas from `eth_estimateGas`, never a fixed number.

## Midday: receive and sweep (2 hours)

```ts
const { newPayments, label } = await kit.sync();   // on unlock and on a timer while unlocked
const sweep = await kit.prepareSweep(newPayments[0], { to: freshDestination });
if (sweep.destination.warning || sweep.privacyWarnings.length > 0) { /* show warnings and ask again */ }
const hash = await wallet.sendWithKey(sweep.privateKey, sweep.tx); // then drop privateKey
```

1. Call `sync()` on unlock and every block or minute while unlocked. Show the new payments in the activity list.
2. Always pass an explicit fresh `{ to }` address. Sweeping to the registrant account is refused by default to protect H1/H3 privacy (pass `allowRegistrant: true` only after showing a hard warning). The kit uses `eth_estimateGas`: after Glamsterdam a first transfer to an address with no history costs far more than 21000.
3. The private key in `PreparedSweep` is for one transaction. Import it into the signer for that transaction only.
4. Call `lock()` when the wallet locks.

## Scan on more than one RPC provider

The scan is the part of a stealth integration that touches an RPC the most: one `eth_getLogs` page after another, from the user's last cursor to the head. One public or free-tier endpoint is the first thing to throttle it, so run it on two or more providers (a managed provider such as Chainstack, Alchemy, Infura or QuickNode, your own node, a public endpoint as the last resort).

`examples/multi-rpc.ts` is a short `multiRpc([urlA, urlB, ...])` that returns one `Rpc` for `scanPayLink` or the wallet kit `provider`:

```ts
import { scanPayLink } from "@ephmoney/stealth-receive";
import { multiRpc } from "./multi-rpc.js"; // copy examples/multi-rpc.ts into your app

const rpc = multiRpc([
  process.env.RPC_URL_A!, // first provider
  process.env.RPC_URL_B!, // a second, different provider
  "https://ethereum-rpc.publicnode.com", // public endpoint as the last resort
]);

let cursor = load();                              // null the first time
const r = await scanPayLink(link, keys, rpc, { cursor });
save(r.state);                                    // same cursor as with one RPC
```

What it does, and why:

- **Rate limit, HTTP 5xx or a network error: next provider.** The provider that failed rests for 30 seconds (`restMs`). When all of them rate limit, the error still reads as a rate limit, so `scanPayLink` backs off and returns `stoppedBy: "rateLimit"` with its cursor, as with one RPC.
- **`eth_blockNumber` returns the lowest head of the providers that answer.** Providers lag each other by a block or two. If the cursor moved to the highest head, the next page would ask a lagging provider for blocks it has not indexed, and a payment in those blocks would be skipped. The test in `test/multi-rpc.test.ts` covers exactly this.
- **A range or result-size refusal is not retried elsewhere.** It is rethrown so `scanPayLink` halves the page itself and remembers the size.
- **Any other error is rethrown at once.** Bad params or a revert do not change with the provider.

Keep each provider's key in an environment variable or your secret store, never in the repo. Providers differ in their free-tier request limits and `eth_getLogs` range caps, so check the plan you use. The code is an example, not part of the published package.

## Hybrid by default: what changes for your integration

1. New users: send every tx in `registerTxs` (scheme 1 first, scheme 3 second). Show the scheme 3 meta-address as the address to share, keep scheme 1 for payers that do not know it yet.
2. Existing users: call `kit.migrate()` (or `migrateToHybrid(provider, { registrant, signature })` without the kit). Show `notes`, send `txs` if any. Safe to call on every unlock: it returns no transactions when the key is already registered.
3. Paying: call `prepareSendTo({ registrant })`. If `schemeId` is 1, show `note` ("classical-only discovery privacy") before the payer confirms. If it is `null`, the recipient has no usable registry entry: ask for a meta-address.
4. Receiving: nothing to change in the UI. Payments carry `schemeId` and `discovery`. Label scheme 1 payments with the classical line, never with the hybrid one.
5. Gas: scheme 3 `registerKeys` is about 4.56M gas under Glamsterdam. Offer the commitment path (`commitmentsRegistry`) where a commitments contract is deployed.

## Afternoon: labels and tests (2 hours)

Show the label the kit returns, as is. Today it reads:

- Discovery: post-quantum hybrid (ML-KEM-768 + secp256k1). Linking this payment to you needs both broken.
- Spending: ECDSA (secp256k1). The one-time address is a normal key, not post-quantum.

Do not call the feature "quantum safe" or "post-quantum wallet". Discovery is hybrid. Spending is classical until the destination is a reviewed post-quantum-only account under Post-Quantum Account Facts (ERCs PR 2327).

Tests to copy: `test/pq/wallet-kit.test.ts` runs the kit against a mock chain that refuses ranges over 1000 blocks, prices a first transfer to a fresh address at 204,600 gas, and has a poisoned EIP-7702 destination. Point the same tests at your provider wrapper and your storage.

Conformance: the scheme 3 core under the kit passes all 19 cases of the ERC-8441 conformance suite in erc8441-ts (`conformance/`), the same suite namnc's Rust reference passes.

## Done checklist

- [ ] Signature or seed source is deterministic, documented in the code.
- [ ] Receive screen shows `st:eth:` URI and QR.
- [ ] Registration is optional and shows estimated gas.
- [ ] `sync()` runs on unlock and on a timer; resumes after a restart without duplicates.
- [ ] Sweep shows the poisoning warning when present and uses estimated gas.
- [ ] `lock()` is called on wallet lock.
- [ ] The label is shown as returned. No "audited" or "quantum safe" claims.

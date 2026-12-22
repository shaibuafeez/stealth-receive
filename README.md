# @ephmoney/stealth-receive

[![npm](https://img.shields.io/npm/v/@ephmoney/stealth-receive)](https://www.npmjs.com/package/@ephmoney/stealth-receive)
[![license](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

Zero-backend TypeScript kit for **ERC-5564** (scheme 1, secp256k1 + view tags) and **ERC-6538** stealth meta-addresses. Wallets and AI agents can add private receiving in about ten minutes, with no server of yours in the path.

Stealth hides the link to the receiver. The sender, the amount and the time stay visible on-chain. This is not a mixer and funds are not pooled.

What ERC-8441 scheme 3 protects against a quantum attacker, and what it does not: [docs/PQ-STATUS.md](docs/PQ-STATUS.md). What each guarantee rests on, the threat model and the test behind every invariant: [SOUNDNESS.md](SOUNDNESS.md).

## 10-minute quickstart

### 1. Install

```bash
npm install @ephmoney/stealth-receive
```

### 2. Recipient: make a reusable receive address

```ts
import { generateStealthKeys, metaUri } from "@ephmoney/stealth-receive";

const keys = generateStealthKeys();
// Share only the public meta-address, never pSpend / pView.
const share = metaUri(keys.metaAddress);
// st:eth:0x02…   (66-byte spend pubkey || 66-byte view pubkey)
```

Store `keys.pSpend` and `keys.pView` the same way you store other wallet secrets. The public `keys.metaAddress` is safe to put on a website, an invoice, or a one-line site embed.

### 3. Sender: pay to a fresh one-time address

```ts
import { preparePayment } from "@ephmoney/stealth-receive";

const pay = preparePayment({
  metaAddress: "st:eth:0x02…",
  amountWei: 10n ** 16n, // 0.01 ETH
});

await wallet.sendTransaction(pay.sendTx);       // ETH to pay.stealthAddress
await wallet.sendTransaction(pay.announceTx);   // ERC-5564 Announcer, no value
```

`announceTx.to` is the canonical Announcer at `0x55649E01…`, the same contract already deployed on Ethereum, Base, Arbitrum One and Robinhood Chain.

### 4. Recipient: scan announcements on a public RPC

```ts
import {
  announcementLogFilter,
  scanAnnouncements,
} from "@ephmoney/stealth-receive";

const logs = await provider.request({
  method: "eth_getLogs",
  params: [announcementLogFilter({ fromBlock: 19_000_000, toBlock: "latest" })],
});
const mine = scanAnnouncements(logs, keys);
// mine[i].stealthAddress, mine[i].stealthPrivateKey, mine[i].amount
```

No ephemeral server is required. Any public RPC that serves `eth_getLogs` is enough. Optionally look up the same meta-address on the ERC-6538 Registry (`encodeMetaOf`, `encodeRegisterKeys`).

## What this package does

| Function | Who uses it |
|---|---|
| `generateStealthKeys`, `parseMetaAddress`, `metaUri` | Recipient, to create or parse an ERC-6538 scheme-1 meta-address |
| `deriveStealthAddress`, `preparePayment` | Sender, to derive the one-time address and build announce + send txs |
| `scanAnnouncement`, `scanAnnouncements`, `parseAnnouncementLog` | Recipient, to find and open payments from Announcer logs |
| `prepareTokenPayment`, `buildErc20Metadata`, `parseAnnouncedAsset` | ERC-20 stealth payments: sender builds the token transfer and announcement; recipient reads `asset` (ETH or ERC-20 token and amount) from a scan result |
| `ANNOUNCER`, `REGISTRY`, `ANNOUNCEMENT_TOPIC` | Both, talking to the canonical contracts |
| `buildPayLink`, `parsePayLink`, `payLinkChain` | Recipient makes an eph.money pay link; a wallet or agent reads one and pays it |

Scheme: ERC-5564 scheme 1 (secp256k1, compressed 33-byte keys, view tag = first byte of `keccak256(compressed ECDH secret)`).

## Pay links (new in 0.3.0)

The same pay links as eph.money/r. Everything is in the URL fragment, so the meta-address, amount and note never reach a server log.

```ts
import { buildPayLink, parsePayLink, preparePayment } from "@ephmoney/stealth-receive";

// Recipient: share this link
const link = buildPayLink(keys.metaAddress, { amount: "0.05", note: "invoice 12", chain: "base" });
// https://eph.money/r#m=st%3Aeth%3A0x...&a=0.05&n=invoice+12&c=base

// Wallet or agent: read it and pay a fresh one-time address
const p = parsePayLink(link); // { metaAddress, amount, amountWei, note, chain: { key, id, hex, name } }
if (p.metaAddress && p.amountWei) {
  const { announceTx, sendTx } = preparePayment({ metaAddress: p.metaAddress, amountWei: p.amountWei });
  // switch the wallet to p.chain.id, then send both txs
}
```

Rules match the live page: chains `eth` (default), `base`, `arb`, `rh` (aliases and chain ids accepted, unknown means Ethereum), amount above 0 and at most 1 ETH with up to 18 decimals, note cut to 80 characters. `buildPayLink` throws on a bad meta-address or amount; `parsePayLink` never throws and returns `metaAddress: null` or `amount: null` for values the page would ignore. The test vectors in `test/fixtures/paylink-live-r.jsonl` come from the live /r bundle.

### Pay links: scan the right chain (unreleased)

A pay link names its chain (`c=base`, `c=arb`, `c=rh`, default Ethereum). `PAY_LINK_SCAN` holds the scan settings the live eph.money/r-scan page uses for each of them, so a wallet can look for the payment where it was sent, with the scan functions above:

```ts
import { httpRpc, parsePayLink, payLinkScanStart, payLinkScanPages, scanAnnouncements, PAY_LINK_SCAN } from "@ephmoney/stealth-receive";

const p = parsePayLink(link);
const cfg = PAY_LINK_SCAN[p.chain.key]; // { id, announcer, schemeId, topics, rpc, logRange, blocksPerDay, scanFromBlock, defaultDays, announcerDeployBlock }
const rpc = httpRpc(cfg.rpc) as (a: { method: string; params?: unknown[] }) => Promise<any>; // or your own RPC
const head = Number(await rpc({ method: "eth_blockNumber" }));
const logs = [];
for (const filter of payLinkScanPages(p, { fromBlock: payLinkScanStart(p, head), toBlock: head })) {
  logs.push(...(await rpc({ method: "eth_getLogs", params: [filter] }))); // { address, topics: [Announcement, scheme 1], fromBlock, toBlock }
}
const mine = scanAnnouncements(logs, keys);
```

| chain | id | eth_getLogs span | default window | Announcer created in block |
|---|---|---|---|---|
| `eth` | 1 | 10,000 | 7 days | 20,042,207 |
| `base` | 8453 | 50,000 | 14 days | 15,502,414 |
| `arb` | 42161 | 1,000,000 | 14 days | 219,468,264 |
| `rh` | 4663 | 10,000,000 | from block 16,159,000 | not checked |

`payLinkScanStart(chain, latestBlock, days?)` uses the /r-scan rule (`days` back from the head, default per chain, never before the fixed Robinhood start) and also never starts before the Announcer was created. `payLinkScanFilter` is the `announcementLogFilter` format with the scheme 1 topic added, the same object /r-scan sends. `payLinkScanPages` cuts a range into pages of at most `logRange` blocks, 40 per call by default; resume from the last `toBlock + 1`. The table and the start-block vectors in `test/fixtures/paylink-scan-live-r-scan.json` come from the live /r-scan bundle. The Robinhood creation block is left unset: no public archive state or explorer API could confirm it, but no Announcement log exists before block 16,158,847.

### Pay links: scan in one call, resume, back off (unreleased)

`scanPayLink(link, keys, rpc?, opts?)` runs the loop above for you, the same way the live /r-scan page does: the link's chain, its `PAY_LINK_SCAN` settings and 40 eth_getLogs pages per run. Without `rpc` it uses the chain's public RPC through `httpRpc`; pass an RPC URL or your own `Rpc` to change that.

```ts
import { scanPayLink } from "@ephmoney/stealth-receive";

let cursor = load(); // null the first time
const r = await scanPayLink(link, keys, undefined, { cursor });
save(r.state);        // JSON-safe, holds no private key
for (const p of r.payments) console.log(p.stealthAddress, p.amount, p.blockNumber); // p.stealthPrivateKey spends it
if (!r.done) { /* r.stoppedBy is "maxPages", "rateLimit" or "aborted": call again with cursor = r.state */ }
```

- Resume: `r.state` records the range and the last block read. Passed back as `cursor`, the next call starts at `lastBlock + 1`, so nothing is read twice and nothing is skipped. Later calls on a finished cursor read only the new blocks. A longer `days` (or an earlier `fromBlock`) restarts the range and keeps what was already found. A cursor is bound to its chain and to the receiving keys; using it elsewhere throws.
- The cursor stores only the public announcement fields of your payments. `r.payments` adds the one-time spend keys again from `keys` on every call.
- Rate limits: HTTP 429, JSON-RPC `-32005` and "rate limit" / "too many requests" / "limit exceeded" errors are retried with exponential backoff (`retries` 5, `backoffMs` 1000, doubled each time up to `maxBackoffMs` 30000). When the limit lasts longer, the call returns `stoppedBy: "rateLimit"` with the progress kept. Other RPC errors throw `PayLinkScanError`, whose `state` is the progress up to the failure.
- Capped ranges: some public RPCs refuse eth_getLogs with "block range too large" or "too many results". The scan then halves the page, retries the same block and stores the accepted size in the cursor as `pageSize`, so the next run starts at that size. `result.shrunk` counts the halvings. A 1 block page that is still refused throws `PayLinkScanError`. `isRangeTooLargeError` tells these errors apart.
- Options: `cursor`, `fromBlock`, `toBlock`, `days`, `maxPages`, `pauseMs`, `retries`, `backoffMs`, `maxBackoffMs`, `onProgress`, `onRateLimit`, `signal` (stops cleanly between pages), `sleep`.
- Scan status, so a slow scan is never silent: `onProgress({ from, to, head, checked, found })` after every page ("checked up to block `to` of `head`"), and `onRateLimit({ method, attempt, waitMs, willRetry, message, lastBlock, head })` before every backoff pause ("RPC is rate limiting, retrying in 4 s"). `willRetry: false` means the call is about to return `stoppedBy: "rateLimit"`; store `result.state` and resume later. Show an empty balance as "not checked yet" until `done` is true.
- `link` may be the pay link string, a `parsePayLink` result, or a chain (`"base"`, `8453`). If `keys.metaAddress` is set and the link names another meta-address, the call throws. `isRateLimitError` is exported too.

### Pay links: scan on more than one RPC provider

One public RPC is the first thing to throttle a scan. `examples/multi-rpc.ts` shows a `multiRpc([urlA, urlB, ...])` that fails over on rate limits, 5xx and network errors, takes the lowest head so no payment is skipped when providers lag, and leaves range refusals to `scanPayLink`. Walkthrough and the reasons in [INTEGRATION.md](INTEGRATION.md#scan-on-more-than-one-rpc-provider).

## EIP-7702 address poisoning check (new in 0.3.0)

Look-alike accounts that delegate (EIP-7702) to a poisoning contract get planted in transfer histories. Before you show a recipient taken from history, read its code and warn:

```ts
import { checkRecipientPoisoning, getCodeFromProvider } from "@ephmoney/stealth-receive";

const check = await checkRecipientPoisoning(recipient, getCodeFromProvider(window.ethereum));
if (check.knownPoisoning) showWarning(check.warning);
```

Code `0xef0100` followed by a delegate on `KNOWN_POISONING_DELEGATES` is flagged. The initial list is the two delegates from the [Ethereum Magicians report](https://ethereum-magicians.org/t/unlabeled-eip-7702-address-poisoning-infrastructure-26-687-delegated-look-alike-accounts-two-delegates/30651). Pass your own list as the third argument.

## ERC-8441 scheme 3: post-quantum stealth addresses (new in 0.2.0)

Scheme 3 combines ML-KEM-768 and secp256k1, so an observer who records announcements today cannot link them to a receiver later. It is ERC-8441, announced under ERC-5564 `schemeId` 3. The code is the [erc8441-ts](https://github.com/siriusthemaster/erc8441-ts) reference and passes its official vectors (section 1, section 2, the Rust payment vector, ACVP ML-KEM-768, the retired-suite vector).

It lives in its own entry point, so the scheme-1 import above stays small and unchanged:

```ts
import {
  generatePqKeys, preparePqPayment, pqAnnouncementLogFilter, scanPqLogs, KEY_DERIVATION_MESSAGE,
} from "@ephmoney/stealth-receive/pq";
```

The `/pq` entry needs Node 20.19 or newer (it depends on `@noble/post-quantum`). The main entry still runs on Node 18.

### Receiver: keys from a seed or a wallet signature

```ts
// 1) from a wallet signature (deterministic wallets only, RFC 6979), or
const signature = await wallet.signMessage(KEY_DERIVATION_MESSAGE);
const keys = generatePqKeys({ signature });
// 2) from a 32-byte master you store:   generatePqKeys({ master, index: 0 })
// 3) or fresh randomness:               generatePqKeys()   // also returns `seed`

keys.metaAddress;  // 0x + 2500 hex, 1250 bytes, public
keys.commitment;   // keccak256(metaAddress), what commitKeys stores
keys.trackingKey;  // 96 bytes, secret, may go to a scanning service
keys.masterKey;    // spending key, secret
```

### Sender: pay a scheme 3 meta-address

```ts
const pay = preparePqPayment({ metaAddress, amountWei: 10n ** 16n });
await wallet.sendTransaction(pay.sendTx);       // ETH to pay.stealthAddress
await wallet.sendTransaction(pay.announceTx);   // Announcer, schemeId 3, 1121-byte ephemeralPubKey
```

### Receiver: scan

```ts
const logs = await provider.request({
  method: "eth_getLogs",
  params: [pqAnnouncementLogFilter({ fromBlock: 24_000_000 })],
});
const payments = scanPqLogs(logs, { trackingKey, metaAddress, masterKey });
// payments[i].stealthAddress, .amountWei, .stealthPrivateKey (only with masterKey)
```

The view tag is checked first, then ML-KEM decapsulation, then the derived address. Anything else is skipped as ERC-8441 section 2.7 says. For several batches build the scanner once with `createPqScanner(keys)` and pass it instead of `keys`.

To keep the secret keys in one handle that you can wipe, use a receiver (unreleased):

```ts
import { createPqReceiver, scanPqLogs } from "@ephmoney/stealth-receive/pq";

const receiver = createPqReceiver({ masterKey, trackingKey, metaAddress }); // one ML-KEM keygen
const payments = scanPqLogs(logs, receiver, { withKeys: true });          // withKeys adds .stealthPrivateKey
receiver.close();                                                          // zero-fills the keys; later calls throw
```

`createReceiver({ seed })` and `createReceiver({ spendingKey, trackingKey })` give the byte-level handle (`scan`, `scanOne`, `deriveStealthKey`, `close`).

The byte-level functions (`generateStealthAddress`, `createScanner`, `scanAnnouncement`, `deriveKeys`, `computeStealthKey`, `selectSuite`, ...) are exported from `/pq` as well. The `/pq` entry has its own `SCHEME_ID` (3), `ANNOUNCER`, `encodeAnnounce` and `ANNOUNCEMENT_TOPIC`, with byte arguments.

## Hybrid by default: scheme 3 first, scheme 1 as the fallback (0.5.0)

Linking a stealth payment to its recipient today needs only secp256k1. An observer that records ERC-5564 announcements now can link them later with a quantum computer ("harvest now, link later"). Scheme 3 (ERC-8441: ML-KEM-768 plus secp256k1) closes that for discovery. These helpers in `@ephmoney/stealth-receive/pq` make it the default path while keeping scheme 1 working for everyone who has not moved yet. Everything reads the chain and returns unsigned transactions. Nothing signs or sends.

What it does not change: spending. A one-time address is still a secp256k1 account, so funds there move with an ECDSA signature. The wallet label stays honest (`honestPqLabel`). ERC-8441 is authored by namnc, this is an independent implementation.

```ts
import {
  generateHybridKeys, buildHybridRegistration, migrateToHybrid,
  prepareHybridPaymentTo, hybridAnnouncementLogFilter, scanHybridLogs, createPqReceiver,
} from "@ephmoney/stealth-receive/pq";

// Recipient, new user: one signature, both schemes, registered side by side in ERC-6538.
const keys = generateHybridKeys({ signature });            // keys.pq (scheme 3), keys.classic (scheme 1)
const txs = buildHybridRegistration({ pqMetaAddress: keys.pq.metaAddress, classicMetaAddress: keys.classic.metaAddress });
// txs[0] registerKeys(1, ...), txs[1] registerKeys(3, ...): the wallet sends both.

// Recipient, existing user: one call. Scheme 1 stays registered and scanned.
const m = await migrateToHybrid(provider, { registrant: account, signature });
// m.status: "new" | "already-registered" | "replaces-existing"; m.txs: what to send (empty when already registered)

// Payer: scheme 3 when the recipient has a valid scheme 3 key, scheme 1 otherwise.
const pay = await prepareHybridPaymentTo(provider, { registrant: bob, amountWei: 10n ** 16n });
// pay.schemeId, pay.sendTx, pay.announceTx, pay.note ("classical-only discovery privacy" on scheme 1), pay.fellBack

// Scanner: one eth_getLogs filter and one pass for both schemes.
const filter = hybridAnnouncementLogFilter({ fromBlock, toBlock });          // topics[1] = [3, 1]
const found = scanHybridLogs(logs, { pq: createPqReceiver(keys.pq), classic: keys.classic });
```

| Function | Does |
| --- | --- |
| `generateHybridKeys({ signature or master, classic? })` | scheme 3 and scheme 1 keys from one secret (separate HKDF salts). `classic: { pSpend, pView }` keeps an existing user's scheme 1 keys, `classic: false` skips scheme 1 |
| `buildHybridRegistration(...)` | scheme 1 `registerKeys`, then scheme 3 `registerKeys` (about 4.56M gas under Glamsterdam) or `commitKeys` (about 159k gas) with `commitmentsRegistry` |
| `migrateToHybrid(provider, { registrant, signature })` | derives scheme 3 keys, reads the registry once, returns the registration. Idempotent. Warns when it would replace a different scheme 3 key |
| `resolveRecipient`, `prepareHybridPaymentTo` | read ERC-6538 (and optionally an ERC-8441 commitment), pick scheme 3 or fall back to scheme 1 and say why. A cleared or malformed scheme 3 entry never blocks payment. `null` when nothing usable is registered |
| `prepareHybridPayment({ recipient })` | for a meta-address you were handed (pay link, QR): 1250 bytes is scheme 3, 66 bytes is scheme 1 |
| `hybridAnnouncementLogFilter`, `scanHybridLogs` | one request and one pass for both schemes. A repeated announcement counts once per scheme. Each log is read only under the scheme it carries |

`createStealthWalletKit` is hybrid by default: `unlock` returns both meta-addresses and `registerTxs` (scheme 1 then scheme 3), `sync` scans both schemes in one filter, `prepareSweep` re-derives the key for either scheme, `prepareSend` follows the meta-address length, `prepareSendTo({ registrant })` reads the registry, and `migrate()` is the one-call migration. Pass `schemes: [3]` for scheme 3 only. `unlock(signature, { classicKeys })` keeps an existing user's scheme 1 keys.

Not changed: the scheme 3 byte-level API, which passes the [erc8441-ts conformance suite](https://github.com/siriusthemaster/erc8441-ts/tree/main/conformance) 19/19. `test/conformance` runs the suite against both the byte API and the hybrid scan path when erc8441-ts is checked out next to this repo (or `ERC8441_TS_DIR` points at it).

## Wallet kit: ERC-8441 receive in one day (0.4.0)

`createStealthWalletKit({ provider, storage, account, startBlock })` from `@ephmoney/stealth-receive/pq` wraps the scheme 3 receive side for a wallet: `keyRequest`, `unlock(signature)` (meta-address, `st:eth:` URI, unsigned registration tx, optional commitment tx), `sync()` (resumable paged scan that halves refused ranges and stores progress after each page), `payments()`, `prepareSend`, `prepareSweep(payment, { to? })` (one-time key, EIP-7702 poisoning check on the destination, `eth_estimateGas`, unsigned type-2 tx) and `lock()`. It never signs or sends, and storage holds public data only. The plan for a wallet team, with UI labels and a done checklist: [INTEGRATION.md](INTEGRATION.md).

## Receive with an honest PQ label (0.4.0)

`receivePqWithLabel({ logs, keys, destination?, provider?, reviewedCodeHashes? })` from `@ephmoney/stealth-receive/pq` scans ERC-8441 scheme 3 announcements and returns the payments with a label a wallet can show as is:

- Discovery: post-quantum hybrid (ML-KEM-768 + secp256k1). Linking a payment to the recipient needs both broken.
- Spending: ECDSA (secp256k1). Every one-time address is a normal key.
- Only when the sweep destination reads `post-quantum-only` under Post-Quantum Account Facts ([ERCs PR 2327](https://github.com/ethereum/ERCs/pull/2327)) on code the wallet has reviewed does the label say spending becomes post-quantum after the sweep. An EIP-7702 delegated EOA, including our own `PrivateReceive7702`, is always classical.

`readPqAccountFacts` and `labelPqAccount` are the same reader as in erc8441-ts. Reads only (`eth_getCode`, `eth_call`), never signs or sends.

## PQ verification after the EIP-8288 / leanPCS fork (unreleased, behind a flag)

`selectPqVerifier({ flags, precompile })` returns one `PqVerifier` interface for ML-DSA and SLH-DSA checks. Today it is `localPqVerifier` (JavaScript, noble). By default it accepts only the parameter sets that reach the 160-bit target of [Magicians 30775](https://ethereum-magicians.org/t/why-160-bits-should-be-ethereums-long-term-security-level/30775): ML-DSA-65 and SLH-DSA-SHA2-192s. ML-DSA-44 and SLH-DSA-SHA2-128s throw `PqBelow160Error` unless you opt in with `allowBelow160: true` (or use `legacyLocalPqVerifier`), for keys made before the move. `PQ_SCHEME_SECURITY` lists the level of each set. With `flags.eip8288Precompile = true` and a precompile or system verifier address, it asks that address by `eth_call` first and falls back to the local check on no code, a revert, a transport error or any output other than one 0 or 1 word. The flag is off by default, and while it is off the provider is never called. `crossCheck` (on by default) also runs the local check and throws on a disagreement. The fork has not fixed an address or a calldata layout, so the address is a required parameter and `defaultPrecompileCalldata` is a placeholder you replace with `encode`.

## Measured gas (receipt)

`gasUsed` from transaction receipts only, never estimates. Each row names the commit that recorded it; a later optimization adds a new row with its own commit and keeps the old one as the baseline.

| What | Network | gasUsed | Tx or run | Recorded at |
| --- | --- | ---: | --- | --- |
| `registerKeys(3, meta)`, 1,250 B scheme 3 meta-address | Ethereum mainnet | 964,761 | [0x7ef94d32...29b2](https://etherscan.io/tx/0x7ef94d32ecfad7f082bd962896627b41fbd5b9407c99ab895e50bb7659bb29b2) | [pq-measure a71d6a5](https://github.com/siriusthemaster/pq-measure/commit/a71d6a5) |
| `commitKeys(3, meta)` (hash in one slot, bytes in the log) | Sepolia (Glamsterdam rules) | 159,719 | [0x1b9e6f56...2805](https://sepolia.etherscan.io/tx/0x1b9e6f56414ed7b457ff2044eea602ff99994c5b71c6d6938cc0b1c3eaf92805) | [pq-measure a71d6a5](https://github.com/siriusthemaster/pq-measure/commit/a71d6a5) |
| `commitHash(3, h)` (hash only) | Sepolia (Glamsterdam rules) | 128,581 | [0x47e1df76...78ac5](https://sepolia.etherscan.io/tx/0x47e1df76693dcdec3df29e480ddf6faadfdffa18bbf9d6e1820e72fae6178ac5) | [pq-measure a71d6a5](https://github.com/siriusthemaster/pq-measure/commit/a71d6a5) |
| `registerKeys(3, meta)`, same 1,250 B | local chain with Sepolia Glamsterdam rules | 4,563,509 | `measure/samples/sample-local-sepolia-rules.json` | [pq-measure f97d4b8](https://github.com/siriusthemaster/pq-measure/commit/f97d4b8) |
| `announce`, scheme 3, view tag only | anvil fork of mainnet, block 26,557,484 | 69,270 | `measure/samples/sample-fork-mainnet.json` | [pq-measure f97d4b8](https://github.com/siriusthemaster/pq-measure/commit/f97d4b8) |
| `announce`, scheme 1, view tag only | same fork | 28,313 | same file | [pq-measure f97d4b8](https://github.com/siriusthemaster/pq-measure/commit/f97d4b8) |
| first payment to a fresh stealth address | local chain with Glamsterdam rules | 204,600 | `measure/samples/sample-local-sepolia-rules.json` | [pq-measure f97d4b8](https://github.com/siriusthemaster/pq-measure/commit/f97d4b8) |
| self-sponsored EIP-7702 delegation by a fresh address | anvil fork of mainnet / Glamsterdam rules | 36,800 / 58,006 | `measure/samples/sample-delegation.jsonl` | [pq-measure f97d4b8](https://github.com/siriusthemaster/pq-measure/commit/f97d4b8) |

`commitKeys` on Sepolia came in 72 gas above the local run (159,647) because the calldata byte pattern differed; `commitHash` matched to the gas.

## Registry commitment: register in about 159k gas, not 4.56M (new in 0.2.0)

Under Glamsterdam (EIP-8037) a first-time `registerKeys(3, meta)` of the 1250-byte meta-address costs 4,563,569 gas, almost all of it 41 new storage slots. ERC-8441 section 4 lets a recipient store `keccak256(meta)` in one slot instead:

| Call | Gas (measured) | What is stored |
|---|---:|---|
| `commitKeys(3, meta)` | 159,647 (live Sepolia: 159,719) | the hash, and the bytes in the event log |
| `commitHash(3, hash)` | 128,581 | only the hash, bytes published elsewhere |
| `registerKeys(commitmentSchemeId, hash)` on the ERC-6538 registry | 239,735 | the hash, no new contract (section 4.3) |
| `registerKeys(3, meta)`, for comparison | 4,563,569 | the full bytes |

Methods and a mainnet run: [ethresear.ch/t/26337](https://ethresear.ch/t/26337). The contract is a sketch and not audited. A verified instance is on Sepolia at `0x0201A0e95407A48c76825Ec0DB7626037553F954` (exported as `COMMITMENTS_SEPOLIA`); there is no mainnet deployment yet, so pass your own `registry`.

### Recipient

```ts
import { buildCommitKeysTx, buildCommitHashTx } from "@ephmoney/stealth-receive";

await wallet.sendTransaction(buildCommitKeysTx({ registry, meta: keys.metaAddress })); // bytes in the log
// or hash only, and publish the bytes elsewhere (ENS, IPFS, your site, a payment request):
await wallet.sendTransaction(buildCommitHashTx({ registry, meta: keys.metaAddress }));
```

Low-level: `encodeCommitKeys`, `encodeCommitHash`, `encodeCommitmentOf`, `encodeRegisterCommitment` (refuses `schemeId` 3, section 4.3), `commitmentOfBytes`.

### Sender: take the bytes from anywhere, trust none of them

```ts
import { httpRpc } from "@ephmoney/stealth-receive";
import { resolveCommittedMetaAddress, preparePqPayment } from "@ephmoney/stealth-receive/pq";

const rpc = httpRpc("https://ethereum-sepolia-rpc.publicnode.com");
const resolved = await resolveCommittedMetaAddress(rpc, { registry, registrant, fromBlock: 12_270_000 });
// null: nothing committed. Throws: committed, but no log carries the bytes (commitHash, or expired).
// For a commitHash registrant pass the bytes from another source: { ..., bytes }
const pay = preparePqPayment({ metaAddress: resolved.metaAddress, amountWei: 10n ** 16n });
```

`resolveCommittedMetaAddress` reads `commitmentOf(registrant, 3)`, takes the bytes from `bytes` or the `StealthMetaAddressCommitted` log, and accepts them only if `keccak256(bytes)` equals the commitment and they pass the section 2.2 checks (length 1250, both points compressed on secp256k1, `ek` passes FIPS 203). The pieces are exported too: `readCommitment`, `fetchCommittedBytes`, `parseCommittedLog`, `committedLogFilter`, `verifyCommitment`, `assertCommitmentMatches` and, from `/pq`, `verifyCommittedMetaAddress`.

Notes:

* Public RPCs often cap `eth_getLogs` ranges (some at 50 blocks). Pass `fromBlock` near the commitment, or `chunk` to walk backwards from the head.
* Logs are not permanent under EIP-4444. A recipient who published the bytes only in a log may have to publish them again; the bytes stay valid while their hash matches.
* `masterKeyFromSignature` and `KEY_DERIVATION_MESSAGE` are an SDK convention, not part of ERC-8441. The signature is a secret: anyone who has it can derive the keys.

## Develop locally

```bash
git clone https://github.com/siriusthemaster/stealth-receive
cd stealth-receive
npm ci
npm run typecheck
npm test            # includes a read-only roundtrip against Sepolia, SKIP_LIVE=1 to skip
npm run build
```


## Try to break it

Try to find a way to break this package: make a scanner accept or miss a payment it should not, derive a stealth address or key that the other side does not agree on, accept a malformed or off-curve key, leak a link between a stealth address and its owner, or make a pay link or poisoning check give a wrong answer.

- Report: send what you find privately to devs@ephemeral.money as a security report. Do not open a public issue for it. Include the package version or commit, steps to reproduce (a failing test is ideal), and what an attacker gains. See [SECURITY.md](SECURITY.md).
- Credit: a valid security report gets public credit in this repository, unless the reporter prefers to stay anonymous. Security reports are handled for credit only. There is no reward or payment for them.

Scope:

- The published package code in src/, including the ERC-5564 scheme 1 helpers, the ERC-8441 scheme 3 code under src/pq/, pay links, scanning and the EIP-7702 address poisoning check.
- The test vectors and conformance fixtures, where a wrong vector could hide a real mismatch.

Out of scope:

- Attacks on Ethereum mainnet or any other live network, or on any real user or third party.
- Third-party code this repository does not control: RPC providers, wallets, dependencies, and the ERC-5564 and ERC-6538 contracts.
- Limits already written down in [SOUNDNESS.md](SOUNDNESS.md) or [docs/PQ-STATUS.md](docs/PQ-STATUS.md), unless you show a larger impact than the text admits.
- The fact that the sender, the amount and the time of a stealth payment stay visible on chain. That is how stealth addresses work.
- Reports from automated scanners with no working proof, and style issues.
- Social engineering, phishing, or attacks on the accounts or infrastructure of maintainers.

Rules (safe harbor style):

- Test locally, on Sepolia, or on a local fork. Never send attack transactions to mainnet, and never move, freeze or put at risk funds that are not yours.
- Do not degrade public RPC endpoints or other shared infrastructure.
- Give us reasonable time to fix a valid report before you publish it.
- Act in good faith and only as far as you need to show the problem.

Published versions and the sha256 of each npm tarball: [RELEASES.md](RELEASES.md).

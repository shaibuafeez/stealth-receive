# Anonymous RPC credits for stealth scanning (experimental PoC)

> **Status: experimental proof of concept.** Not audited, not production, not published to npm. API may change or be removed.
> Code: [src/experimental/anon-credits.ts](../src/experimental/anon-credits.ts), [src/experimental/scan-proxy.ts](../src/experimental/scan-proxy.ts). Tests: [test/anon-credits.test.ts](../test/anon-credits.test.ts).

## Why

Stealth receiving keeps *what* you own private: a wallet downloads ERC-5564 announcements and checks them locally. But the RPC that serves those announcements still sees *who* is scanning: IP, API key, how often, from which block. Over time that is a fingerprint of a receiver.

When you cannot hide the content of a request, hide who sent it. This PoC follows the anonymous rate limited credit idea (zk-API, Privacy Pass): pay or authenticate once, then make scan requests that the RPC side cannot tie back to you.

## How

Blind BLS signatures on BLS12-381 (Boldyreva 2003), built only from audited `@noble/curves` primitives (hash to curve, scalar mult, pairing):

| step | who | what |
| --- | --- | --- |
| 1 | client | picks a random 32 byte nonce per credit, `H = hashToCurve(epoch, nonce)`, blinds `B = r * H` |
| 2 | issuer | authenticates the account, checks quota, returns `sk_epoch * B` |
| 3 | client | unblinds `S = r^-1 * (sk_epoch * B)`, checks `e(S, g2) == e(H, pk_epoch)` against the published key |
| 4 | proxy | per scan request: verifies the credit, atomically burns the nonce, forwards only the JSON-RPC body upstream |

- **Unlinkable:** `r` is uniform, so `B` is a uniform group element for any `H`. The issuer view is independent of the credit later spent, even when issuer and proxy are the same operator. The property test exhibits, for random pairs, the blinding factor that maps one account's transcript onto another account's credit.
- **No double spend:** nonces are burned in a spent set per epoch; a replay is rejected and not forwarded.
- **Rate limited:** at most `perEpochQuota` credits per account per epoch, one key per epoch, so old credits expire.
- **Scan only:** the proxy accepts `eth_getLogs` on the ERC-5564 announcer, `eth_blockNumber` and `eth_chainId`, one request per credit, no batches, and drops all client headers.

```ts
import { blindCredits, finalizeCredits, createCreditedRpc } from "@ephmoney/stealth-receive/experimental";
const pending = blindCredits(20, epoch);
const signed = await issuerApi(pending.map((p) => p.blinded)); // authenticated call
const credits = finalizeCredits(pending, signed, PINNED_EPOCH_KEY);
const rpc = createCreditedRpc({ credits, send: postToProxy });
const logs = await rpc.request("eth_getLogs", [announcementLogFilter({ fromBlock })]);
```

## Honest limitations

- **Network layer:** the proxy still sees the IP of each request. Real anonymity needs Tor, a mixnet or a relay in front. Credits remove the account link, not the network link.
- **Timing:** obtaining credits and spending them right away, or spending them in a recognizable pattern, can be correlated. Obtain in advance, spend with jitter.
- **Key consistency:** a malicious issuer could use a different key per user to tag them. The client checks every credit against the pinned epoch key; that key must be published in one place everyone sees.
- **Upstream still sees the queries:** block ranges are visible to the RPC operator, just not who asked. Fixed size ranges reduce that signal.
- **Not post quantum and not zero knowledge:** this is the classic blind signature construction, not an RLN or zk-SNARK credential. Spending a credit reveals nothing but the credit; there are no slashing or stake semantics.
- **State:** the spent set and quota counters are in memory. A deployment needs an atomic shared store and a way to pay for or earn credits.

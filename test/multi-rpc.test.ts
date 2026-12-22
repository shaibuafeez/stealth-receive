import test from "node:test";
import assert from "node:assert/strict";
import { multiRpc } from "../examples/multi-rpc.ts";
import {
  ANNOUNCEMENT_TOPIC,
  ANNOUNCER,
  buildPayLink,
  generateStealthKeys,
  isRateLimitError,
  preparePayment,
  scanPayLink,
  type PayLinkLogFilter,
} from "../src/index.ts";

// Offline: every provider here is a mock.

type Req = { method: string; params?: unknown[] };
const limited = () => Object.assign(new Error("429 Too Many Requests"), { code: 429 });
const server = (head: number, over?: (r: Req, n: number) => unknown) => {
  const calls: Req[] = [];
  const rpc = async (r: Req) => {
    calls.push(r);
    const o = over?.(r, calls.length);
    if (o !== undefined) return o;
    if (r.method === "eth_blockNumber") return "0x" + head.toString(16);
    if (r.method === "eth_getLogs") return [{ from: head }];
    throw new Error("unexpected " + r.method);
  };
  return { rpc, calls };
};
const logs = { method: "eth_getLogs", params: [{}] };

test("needs two providers", () => {
  assert.throws(() => multiRpc([server(1).rpc]), /at least two/);
});

test("a rate limit moves on to the next provider and the first one rests", async () => {
  let t = 1000;
  const a = server(100, () => { throw limited(); });
  const b = server(100);
  const rpc = multiRpc([a.rpc, b.rpc], { restMs: 5000, now: () => t });
  assert.deepEqual(await rpc(logs), [{ from: 100 }]);
  assert.equal(a.calls.length, 1);
  await rpc(logs);
  assert.equal(a.calls.length, 1, "A is resting, not asked again");
  t += 6000;
  await rpc(logs);
  assert.equal(b.calls.length, 3, "B was the last good provider and keeps serving");
});

test("eth_blockNumber answers with the lowest head", async () => {
  const a = server(105);
  const b = server(103);
  const rpc = multiRpc([a.rpc, b.rpc]);
  assert.equal(await rpc({ method: "eth_blockNumber" }), "0x" + (103).toString(16));
});

test("eth_blockNumber skips a failing provider", async () => {
  const a = server(0, () => { throw limited(); });
  const b = server(77);
  assert.equal(await multiRpc([a.rpc, b.rpc])({ method: "eth_blockNumber" }), "0x4d");
});

test("a range refusal is rethrown so the scan can halve the page", async () => {
  const a = server(1, (r) => { if (r.method === "eth_getLogs") throw new Error("block range too large"); return undefined; });
  const b = server(1);
  await assert.rejects(multiRpc([a.rpc, b.rpc])(logs), /block range/);
  assert.equal(b.calls.length, 0);
});

test("a deterministic error is rethrown at once", async () => {
  const a = server(1, () => { throw new Error("invalid params"); });
  const b = server(1);
  await assert.rejects(multiRpc([a.rpc, b.rpc])(logs), /invalid params/);
  assert.equal(b.calls.length, 0);
});

test("a network error or HTTP 5xx fails over", async () => {
  const a = server(1, () => { throw new Error("RPC eth_getLogs: HTTP 503"); });
  const b = server(1);
  assert.deepEqual(await multiRpc([a.rpc, b.rpc])(logs), [{ from: 1 }]);
  const c = server(1, () => { throw new TypeError("fetch failed"); });
  assert.deepEqual(await multiRpc([c.rpc, server(2).rpc])(logs), [{ from: 2 }]);
});

test("every provider rate limited gives an error scanPayLink backs off on", async () => {
  const a = server(1, () => { throw limited(); });
  const b = server(1, () => { throw limited(); });
  const rpc = multiRpc([a.rpc, b.rpc]);
  await assert.rejects(rpc(logs), (e) => isRateLimitError(e));
  await assert.rejects(rpc({ method: "eth_blockNumber" }), (e) => isRateLimitError(e));
});

test("scanPayLink over two providers: one rate limits, the other lags, the payment near the head is still found", async () => {
  const keys = generateStealthKeys();
  const link = buildPayLink(keys.metaAddress, { amount: "0.02", chain: "base" });
  const headA = 39_000_005; // ahead
  const headB = 39_000_002; // lags 3 blocks
  const pay = preparePayment({ metaAddress: keys.metaAddress, amountWei: 10n ** 16n });
  const d = pay.announceTx.data.slice(10);
  const w = (i: number) => d.slice(i * 64, i * 64 + 64);
  const o2 = BigInt("0x" + w(3)) - 0x80n + 0x40n;
  const blockNumber = headB - 1;
  const log = {
    address: ANNOUNCER,
    topics: [ANNOUNCEMENT_TOPIC, "0x" + w(0), "0x" + w(1), "0x" + "11".repeat(20).padStart(64, "0")],
    data: "0x" + (0x40).toString(16).padStart(64, "0") + o2.toString(16).padStart(64, "0") + d.slice(4 * 64),
    blockNumber: "0x" + blockNumber.toString(16),
    transactionHash: "0x" + "ab".repeat(32),
    logIndex: "0x0",
  };
  const serve = (head: number, limit: boolean) => async (r: Req) => {
    if (limit) throw limited();
    if (r.method === "eth_blockNumber") return "0x" + head.toString(16);
    const f = r.params![0] as PayLinkLogFilter;
    const to = Number(BigInt(f.toBlock));
    if (to > head) return []; // a provider that has not indexed the block returns nothing, which would hide a payment
    return Number(BigInt(f.fromBlock)) <= blockNumber && blockNumber <= to ? [log] : [];
  };
  const rpc = multiRpc([serve(headA, true), serve(headB, false)]);
  const r = await scanPayLink(link, keys, rpc, { maxPages: 100, sleep: () => Promise.resolve(), toBlock: undefined });
  assert.equal(r.done, true);
  assert.equal(r.state.lastBlock, headB, "the cursor stops at the lowest head, never past what every provider has");
  assert.equal(r.payments.length, 1);
  assert.equal(r.payments[0]!.stealthAddress.toLowerCase(), pay.stealthAddress.toLowerCase());
});

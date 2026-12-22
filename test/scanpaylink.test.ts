import test from "node:test";
import assert from "node:assert/strict";
import { secp256k1 } from "@noble/curves/secp256k1";
import {
  ANNOUNCEMENT_TOPIC,
  ANNOUNCER,
  MAX_GETLOGS_BLOCKS,
  PAY_LINK_SCAN,
  PayLinkScanError,
  isRangeTooLargeError,
  buildPayLink,
  generateStealthKeys,
  httpRpc,
  isRateLimitError,
  parsePayLink,
  payLinkScanPages,
  payLinkScanRecipient,
  payLinkScanStart,
  preparePayment,
  publicKeyToAddress,
  scanPayLink,
  type PayLinkLogFilter,
  type ScanPayLinkProgress,
  type ScanPayLinkRateLimit,
  type RpcLog,
} from "../src/index.ts";

// Offline: every RPC here is a mock. Nothing touches the network.

type ChainLog = RpcLog & { address: string };

function logFromAnnounce(data: string, caller: string, blockNumber: number): RpcLog {
  const d = data.slice(10);
  const w = (i: number) => d.slice(i * 64, i * 64 + 64);
  const o2 = BigInt("0x" + w(3)) - 0x80n + 0x40n;
  return {
    topics: [ANNOUNCEMENT_TOPIC, "0x" + w(0), "0x" + w(1), "0x" + caller.slice(2).toLowerCase().padStart(64, "0")],
    data: "0x" + (0x40).toString(16).padStart(64, "0") + o2.toString(16).padStart(64, "0") + d.slice(4 * 64),
    blockNumber: "0x" + blockNumber.toString(16),
    transactionHash: "0x" + blockNumber.toString(16).padStart(64, "0"),
    logIndex: "0x0",
  };
}

function getLogs(logs: ChainLog[], f: PayLinkLogFilter) {
  const from = Number(BigInt(f.fromBlock));
  const to = Number(BigInt(f.toBlock));
  return logs.filter((l) => {
    const b = Number(BigInt(l.blockNumber!));
    return l.address.toLowerCase() === f.address.toLowerCase() && b >= from && b <= to &&
      f.topics.every((t, i) => (l.topics![i] || "").toLowerCase() === t.toLowerCase());
  });
}

/** Mock chain: eth_blockNumber and eth_getLogs, with an optional hook that may throw (rate limits). */
function mockRpc(head: number, logs: ChainLog[], hook?: (method: string, n: number, params: unknown[]) => void) {
  const calls: Array<{ method: string; params: unknown[] }> = [];
  let n = 0;
  const rpc = async ({ method, params = [] }: { method: string; params?: unknown[] }) => {
    n += 1;
    hook?.(method, n, params);
    calls.push({ method, params });
    if (method === "eth_blockNumber") return "0x" + head.toString(16);
    if (method === "eth_getLogs") return getLogs(logs, params[0] as PayLinkLogFilter);
    throw new Error("unexpected " + method);
  };
  return { rpc, calls, getLogsCalls: () => calls.filter((c) => c.method === "eth_getLogs").map((c) => c.params[0] as PayLinkLogFilter) };
}

/** Base pay link, one payment to us near the start, one at the end, plus noise from another receiver. */
function baseFixture() {
  const keys = generateStealthKeys();
  const link = buildPayLink(keys.metaAddress, { amount: "0.02", chain: "base" });
  const p = parsePayLink(link);
  const head = 39_000_000;
  const start = payLinkScanStart(p, head);
  const pay1 = preparePayment({ metaAddress: keys.metaAddress, amountWei: 2n * 10n ** 16n });
  const pay2 = preparePayment({ metaAddress: keys.metaAddress, amountWei: 5n * 10n ** 15n });
  const other = preparePayment({ metaAddress: generateStealthKeys().metaAddress, amountWei: 1n });
  const logs: ChainLog[] = [
    { ...logFromAnnounce(pay1.announceTx.data, "0x" + "11".repeat(20), start + 10), address: ANNOUNCER },
    { ...logFromAnnounce(other.announceTx.data, "0x" + "22".repeat(20), start + 60_000), address: ANNOUNCER },
    { ...logFromAnnounce(pay2.announceTx.data, "0x" + "33".repeat(20), head - 5), address: ANNOUNCER },
  ];
  return { keys, link, p, head, start, pay1, pay2, logs };
}

const noSleep = () => Promise.resolve();
const addr = (priv: string) => publicKeyToAddress(secp256k1.ProjectivePoint.fromPrivateKey(priv.slice(2)));

test("scanPayLink reads the /r-scan pages of the link's chain and finds both payments with their spend keys", async () => {
  const f = baseFixture();
  const m = mockRpc(f.head, f.logs);
  const progress: number[] = [];
  const r = await scanPayLink(f.link, f.keys, m.rpc, { maxPages: 100, sleep: noSleep, onProgress: (x) => progress.push(x.to) });
  assert.equal(r.chain.key, "base");
  assert.equal(r.done, true);
  assert.equal(r.stoppedBy, "done");
  // Same eth_getLogs objects as payLinkScanPages (= /r-scan), Base span 50,000, 14 days = 13 pages.
  const want = payLinkScanPages("base", { fromBlock: f.start, toBlock: f.head, maxPages: 100 });
  assert.deepEqual(m.getLogsCalls(), want);
  assert.equal(r.pages, want.length);
  assert.equal(progress.length, want.length);
  assert.equal(r.checked, 3);
  assert.equal(r.payments.length, 2);
  const byAddr = new Map(r.payments.map((x) => [x.stealthAddress.toLowerCase(), x]));
  for (const pay of [f.pay1, f.pay2]) {
    const hit = byAddr.get(pay.stealthAddress.toLowerCase());
    assert.ok(hit, "payment found");
    assert.equal(addr(hit!.stealthPrivateKey).toLowerCase(), pay.stealthAddress.toLowerCase());
  }
  assert.equal(byAddr.get(f.pay1.stealthAddress.toLowerCase())!.amount, (2n * 10n ** 16n).toString());
  // The cursor is safe to store: no private key material anywhere in it.
  const json = JSON.stringify(r.state);
  for (const x of r.payments) assert.ok(!json.includes(x.stealthPrivateKey.slice(2)));
  assert.ok(!json.includes(f.keys.pView.slice(2)) && !json.includes(f.keys.pSpend.slice(2)));
  assert.equal(r.state.recipient, payLinkScanRecipient(f.keys));
  assert.equal(r.state.lastBlock, f.head);
});

test("resume: maxPages stops early, the JSON cursor continues at lastBlock + 1 with no gap and no re-read", async () => {
  const f = baseFixture();
  const m1 = mockRpc(f.head, f.logs);
  const r1 = await scanPayLink(f.p, f.keys, m1.rpc, { maxPages: 4, sleep: noSleep });
  assert.equal(r1.done, false);
  assert.equal(r1.stoppedBy, "maxPages");
  assert.equal(r1.pages, 4);
  assert.equal(r1.payments.length, 1); // pay1 is in page 1, pay2 near the head
  const saved = JSON.parse(JSON.stringify(r1.state));

  const m2 = mockRpc(f.head, f.logs);
  const r2 = await scanPayLink(f.p, f.keys, m2.rpc, { cursor: saved, maxPages: 100, sleep: noSleep });
  assert.equal(r2.done, true);
  assert.equal(Number(BigInt(m2.getLogsCalls()[0]!.fromBlock)), r1.state.lastBlock! + 1);
  assert.deepEqual([...m1.getLogsCalls(), ...m2.getLogsCalls()], payLinkScanPages("base", { fromBlock: f.start, toBlock: f.head, maxPages: 100 }));
  assert.equal(r2.payments.length, 2); // pay1 kept from the cursor, pay2 new
  assert.equal(r2.state.found.length, 2);
  assert.equal(saved.lastBlock, r1.state.lastBlock); // input cursor not mutated

  // Running again on a finished cursor reads nothing and finds no duplicate.
  const m3 = mockRpc(f.head, f.logs);
  const r3 = await scanPayLink(f.p, f.keys, m3.rpc, { cursor: r2.state, sleep: noSleep });
  assert.equal(m3.getLogsCalls().length, 0);
  assert.equal(r3.done, true);
  assert.equal(r3.payments.length, 2);

  // New blocks later: only the new range is read.
  const m4 = mockRpc(f.head + 120_000, f.logs);
  const r4 = await scanPayLink(f.p, f.keys, m4.rpc, { cursor: r2.state, sleep: noSleep });
  assert.equal(Number(BigInt(m4.getLogsCalls()[0]!.fromBlock)), f.head + 1);
  assert.equal(m4.getLogsCalls().length, Math.ceil(120_000 / MAX_GETLOGS_BLOCKS));
  assert.equal(r4.payments.length, 2);
});

test("rate limit: HTTP 429 is retried with exponential backoff, then the scan carries on", async () => {
  const f = baseFixture();
  let getLogs = 0;
  const m = mockRpc(f.head, f.logs, (method) => {
    if (method !== "eth_getLogs") return;
    getLogs += 1;
    if (getLogs === 3 || getLogs === 4 || getLogs === 5) throw new Error("RPC eth_getLogs: HTTP 429");
  });
  const waits: number[] = [];
  const r = await scanPayLink(f.link, f.keys, m.rpc, { maxPages: 100, sleep: async (ms) => void waits.push(ms), backoffMs: 500 });
  assert.deepEqual(waits, [500, 1000, 2000]);
  assert.equal(r.retried, 3);
  assert.equal(r.done, true);
  assert.equal(r.payments.length, 2);
  assert.deepEqual(m.getLogsCalls(), payLinkScanPages("base", { fromBlock: f.start, toBlock: f.head, maxPages: 100 }));
});

test("rate limit that outlasts the retries returns the progress (stoppedBy rateLimit), resume finishes it", async () => {
  const f = baseFixture();
  let getLogs = 0;
  const limited = mockRpc(f.head, f.logs, (method) => {
    if (method === "eth_getLogs" && ++getLogs > 2) throw Object.assign(new Error("Too Many Requests"), { code: 429 });
  });
  const waits: number[] = [];
  const r1 = await scanPayLink(f.link, f.keys, limited.rpc, {
    retries: 3, backoffMs: 1000, maxBackoffMs: 2500, sleep: async (ms) => void waits.push(ms),
  });
  assert.equal(r1.stoppedBy, "rateLimit");
  assert.equal(r1.done, false);
  assert.match(r1.error!, /Too Many Requests/);
  assert.deepEqual(waits, [1000, 2000, 2500]); // capped at maxBackoffMs
  assert.equal(r1.pages, 2);
  const pages = payLinkScanPages("base", { fromBlock: f.start, toBlock: f.head, maxPages: 100 });
  assert.equal(r1.state.lastBlock, Number(BigInt(pages[1]!.toBlock)));
  assert.equal(r1.payments.length, 1);

  const ok = mockRpc(f.head, f.logs);
  const r2 = await scanPayLink(f.link, f.keys, ok.rpc, { cursor: r1.state, maxPages: 100, sleep: noSleep });
  assert.equal(r2.done, true);
  assert.deepEqual(ok.getLogsCalls(), pages.slice(2));
  assert.equal(r2.payments.length, 2);
});

test("scan status for a wallet UI: onProgress says 'checked up to block n of head', onRateLimit fires before each pause", async () => {
  const f = baseFixture();
  let getLogs = 0;
  const m = mockRpc(f.head, f.logs, (method) => {
    if (method === "eth_getLogs" && ++getLogs === 3) throw new Error("RPC eth_getLogs: HTTP 429");
  });
  const events: Array<["progress", ScanPayLinkProgress] | ["limit", ScanPayLinkRateLimit]> = [];
  const r = await scanPayLink(f.link, f.keys, m.rpc, {
    maxPages: 100,
    backoffMs: 500,
    sleep: noSleep,
    onProgress: (p) => events.push(["progress", p]),
    onRateLimit: (x) => events.push(["limit", x]),
  });
  assert.equal(r.done, true);
  const pages = payLinkScanPages("base", { fromBlock: f.start, toBlock: f.head, maxPages: 100 });
  // The rate limit comes after 2 finished pages and before the third, with the last block read so far.
  assert.deepEqual(events.map((e) => e[0]), ["progress", "progress", "limit", ...pages.slice(2).map(() => "progress")]);
  const lim = events[2]![1] as ScanPayLinkRateLimit;
  assert.deepEqual(lim, {
    method: "eth_getLogs", attempt: 1, waitMs: 500, willRetry: true, message: "RPC eth_getLogs: HTTP 429",
    lastBlock: Number(BigInt(pages[1]!.toBlock)), head: f.head,
  });
  const prog = events.filter((e) => e[0] === "progress").map((e) => e[1] as ScanPayLinkProgress);
  assert.equal(prog.at(-1)!.to, f.head);
  assert.ok(prog.every((p) => p.head === f.head && p.to <= p.head));
});

test("onRateLimit: willRetry false on the last try, then stoppedBy rateLimit; a limit on eth_blockNumber has head null", async () => {
  const f = baseFixture();
  let getLogs = 0;
  const m = mockRpc(f.head, f.logs, (method) => {
    if (method === "eth_getLogs" && ++getLogs > 1) throw Object.assign(new Error("Too Many Requests"), { code: 429 });
  });
  const lims: ScanPayLinkRateLimit[] = [];
  const r = await scanPayLink(f.link, f.keys, m.rpc, {
    retries: 2, backoffMs: 1000, sleep: noSleep, onRateLimit: (x) => lims.push(x),
  });
  assert.equal(r.stoppedBy, "rateLimit");
  assert.deepEqual(lims.map((x) => [x.attempt, x.waitMs, x.willRetry]), [[1, 1000, true], [2, 2000, true], [3, 0, false]]);
  assert.ok(lims.every((x) => x.lastBlock === r.state.lastBlock && x.head === f.head));

  let first = true;
  const m2 = mockRpc(f.head, f.logs, (method) => {
    if (method === "eth_blockNumber" && first) { first = false; throw new Error("HTTP 429"); }
  });
  const lims2: ScanPayLinkRateLimit[] = [];
  const r2 = await scanPayLink(f.link, f.keys, m2.rpc, { maxPages: 100, sleep: noSleep, backoffMs: 10, onRateLimit: (x) => lims2.push(x) });
  assert.equal(r2.done, true);
  assert.deepEqual(lims2, [{ method: "eth_blockNumber", attempt: 1, waitMs: 10, willRetry: true, message: "HTTP 429", lastBlock: null, head: null }]);
});

test("default RPC is the chain's public RPC through httpRpc; HTTP 429 from fetch backs off", async () => {
  const f = baseFixture();
  const realFetch = globalThis.fetch;
  const urls: string[] = [];
  let n = 0;
  globalThis.fetch = (async (url: string, init: { body: string }) => {
    urls.push(String(url));
    const body = JSON.parse(init.body);
    n += 1;
    if (n === 2) return new Response("slow down", { status: 429 });
    const result = body.method === "eth_blockNumber" ? "0x" + f.head.toString(16) : getLogs(f.logs, body.params[0]);
    return new Response(JSON.stringify({ jsonrpc: "2.0", id: body.id, result }), { status: 200 });
  }) as typeof fetch;
  try {
    const waits: number[] = [];
    const r = await scanPayLink(f.link, f.keys, undefined, { maxPages: 100, sleep: async (ms) => void waits.push(ms) });
    assert.ok(urls.every((u) => u === PAY_LINK_SCAN.base.rpc));
    assert.deepEqual(waits, [1000]);
    assert.equal(r.done, true);
    assert.equal(r.payments.length, 2);
    // A URL string works too.
    urls.length = 0;
    n = 10;
    await scanPayLink(f.link, f.keys, "https://rpc.example.invalid", { sleep: noSleep, maxPages: 1 });
    assert.ok(urls.length > 0 && urls.every((u) => u === "https://rpc.example.invalid"));
  } finally {
    globalThis.fetch = realFetch;
  }
  assert.equal(typeof httpRpc, "function");
});

test("other RPC errors throw PayLinkScanError with the progress so far; rate limit before start throws too", async () => {
  const f = baseFixture();
  let getLogs = 0;
  const m = mockRpc(f.head, f.logs, (method) => {
    if (method === "eth_getLogs" && ++getLogs === 3) throw new Error("RPC eth_getLogs: execution reverted");
  });
  await assert.rejects(scanPayLink(f.link, f.keys, m.rpc, { sleep: noSleep }), (e: unknown) => {
    assert.ok(e instanceof PayLinkScanError);
    assert.equal(e.state!.lastBlock, Number(BigInt(payLinkScanPages("base", { fromBlock: f.start, toBlock: f.head })[1]!.toBlock)));
    assert.equal(e.state!.found.length, 1);
    return true;
  });
  const limited = mockRpc(f.head, f.logs, () => { throw new Error("HTTP 429"); });
  await assert.rejects(scanPayLink(f.link, f.keys, limited.rpc, { retries: 1, sleep: noSleep }), (e: unknown) => {
    assert.ok(e instanceof PayLinkScanError && e.state === null && isRateLimitError(e));
    return true;
  });
});

test("guards: cursor of another chain or other keys, a link for other keys, bad maxPages", async () => {
  const f = baseFixture();
  const m = mockRpc(f.head, f.logs);
  const r = await scanPayLink(f.link, f.keys, m.rpc, { maxPages: 1, sleep: noSleep });
  const otherKeys = generateStealthKeys();
  await assert.rejects(scanPayLink("arb", f.keys, m.rpc, { cursor: r.state }), /cursor is for chain base, not arb/);
  await assert.rejects(scanPayLink(1, f.keys, m.rpc, { cursor: r.state }), /not eth/);
  // "base" as a bare word is the chain, so the Base cursor fits.
  assert.equal((await scanPayLink("base", f.keys, m.rpc, { cursor: r.state, maxPages: 1, sleep: noSleep })).chain.key, "base");
  await assert.rejects(scanPayLink(f.p.chain, otherKeys, m.rpc, { cursor: r.state }), /other keys/);
  await assert.rejects(scanPayLink(f.link, otherKeys, m.rpc), /not for these keys/);
  await assert.rejects(scanPayLink(f.link, f.keys, m.rpc, { maxPages: 0 }), /maxPages/);
  await assert.rejects(scanPayLink(f.link, { pView: "", pSpend: "", PSpend: "" }, m.rpc), /keys need/);
  await assert.rejects(scanPayLink(f.link, f.keys, m.rpc, { cursor: { ...r.state, v: 2 as 1 } }), /cursor format/);
});

test("chain forms, explicit range, a longer look-back restarts the range and keeps what was found", async () => {
  const f = baseFixture();
  // Chain id instead of a link (keys without metaAddress), explicit fromBlock/toBlock: no eth_blockNumber call.
  const m = mockRpc(f.head, f.logs);
  const { metaAddress: _m, ...bare } = f.keys;
  void _m;
  const r = await scanPayLink(8453, bare, m.rpc, { fromBlock: f.head - 100, toBlock: f.head, sleep: noSleep });
  assert.equal(m.calls.filter((c) => c.method === "eth_blockNumber").length, 0);
  assert.deepEqual(m.getLogsCalls(), payLinkScanPages("base", { fromBlock: f.head - 100, toBlock: f.head }));
  assert.equal(r.payments.length, 1);
  assert.equal(r.payments[0]!.stealthAddress.toLowerCase(), f.pay2.stealthAddress.toLowerCase());
  // Same cursor with days: 14 starts earlier, so the range restarts and pay2 is kept.
  const m2 = mockRpc(f.head, f.logs);
  const r2 = await scanPayLink(f.p, f.keys, m2.rpc, { cursor: r.state, days: 14, sleep: noSleep });
  assert.equal(r2.state.from, f.start);
  assert.equal(Number(BigInt(m2.getLogsCalls()[0]!.fromBlock)), f.start);
  assert.equal(r2.payments.length, 2);
  // A pause between pages goes through the injected timer.
  const pauses: number[] = [];
  const m3 = mockRpc(f.head, f.logs);
  await scanPayLink(f.p, f.keys, m3.rpc, { maxPages: 3, pauseMs: 250, sleep: async (ms) => void pauses.push(ms) });
  assert.deepEqual(pauses, [250, 250]);
  // Abort between pages: clean stop with a valid cursor.
  const ac = new AbortController();
  const m4 = mockRpc(f.head, f.logs);
  const r4 = await scanPayLink(f.p, f.keys, m4.rpc, { signal: ac.signal, sleep: noSleep, onProgress: () => ac.abort() });
  assert.equal(r4.stoppedBy, "aborted");
  assert.equal(r4.pages, 1);
  assert.equal(r4.done, false);
});

test("isRateLimitError recognises 429, -32005 and the usual messages, not other errors", () => {
  for (const e of [
    new Error("RPC eth_getLogs: HTTP 429"), { code: 429 }, { status: 429 }, { code: -32005, message: "x" },
    new Error("rate limited"), new Error("Rate-limit reached"), new Error("Too Many Requests"),
    new Error("RPC eth_getLogs: daily request limit exceeded"),
  ]) assert.equal(isRateLimitError(e), true, String((e as Error).message ?? JSON.stringify(e)));
  for (const e of [new Error("execution reverted"), new Error("HTTP 500"), null, undefined, { code: -32000 }, new Error("block 4290")]) {
    assert.equal(isRateLimitError(e), false, String(e && (e as Error).message));
  }
});

// Public RPCs that cap eth_getLogs: halve the page, retry, remember the size in the cursor.

/** Mock RPC that refuses eth_getLogs spans wider than `maxSpan` with `message`. */
function cappedRpc(head: number, logs: ChainLog[], maxSpan: number, message = "block range too large") {
  return mockRpc(head, logs, (method, _n, params) => {
    if (method !== "eth_getLogs") return;
    const f = params[0] as PayLinkLogFilter;
    const span = Number(BigInt(f.toBlock)) - Number(BigInt(f.fromBlock)) + 1;
    if (span > maxSpan) throw Object.assign(new Error(message), { code: -32000 });
  });
}

test("block range too large: the page is halved and retried until accepted, size kept in the cursor, no block skipped", async () => {
  const { keys, link, head, start, logs } = baseFixture();
  const cfg = PAY_LINK_SCAN.base;
  const cap = Math.floor(cfg.logRange / 3);
  const m = cappedRpc(head, logs, cap);
  const r = await scanPayLink(link, keys, m.rpc, { toBlock: head, maxPages: 1_000_000 });
  assert.equal(r.done, true);
  assert.equal(r.payments.length, 2);
  // logRange -> /2 -> /4 is the first span <= logRange / 3.
  assert.equal(r.state.pageSize, Math.floor(Math.floor(cfg.logRange / 2) / 2));
  assert.equal(r.shrunk, 2);
  const accepted = m.getLogsCalls().filter((f) => Number(BigInt(f.toBlock)) - Number(BigInt(f.fromBlock)) + 1 <= cap);
  // Accepted pages tile [start, head] with no gap and no overlap.
  let next = start;
  for (const f of accepted) {
    assert.equal(Number(BigInt(f.fromBlock)), next);
    next = Number(BigInt(f.toBlock)) + 1;
  }
  assert.equal(next, head + 1);
  // The cursor is JSON-safe and the learned size survives a round trip.
  const resumed = JSON.parse(JSON.stringify(r.state));
  assert.equal(resumed.pageSize, r.state.pageSize);
});

test("too many results: a resumed scan starts with the remembered page size and does not shrink again", async () => {
  const { keys, link, head, logs } = baseFixture();
  const cfg = PAY_LINK_SCAN.base;
  const cap = Math.floor(cfg.logRange / 2);
  const m1 = cappedRpc(head, logs, cap, "query returned more than 10000 results");
  const r1 = await scanPayLink(link, keys, m1.rpc, { toBlock: head, maxPages: 2 });
  assert.equal(r1.state.pageSize, cap);
  assert.equal(r1.shrunk, 1);
  assert.equal(r1.done, false);
  const m2 = cappedRpc(head, logs, cap, "too many results");
  const r2 = await scanPayLink(link, keys, m2.rpc, { toBlock: head, maxPages: 1_000_000, cursor: JSON.parse(JSON.stringify(r1.state)) });
  assert.equal(r2.shrunk, 0);
  assert.equal(r2.done, true);
  assert.equal(r2.payments.length, 2);
  for (const f of m2.getLogsCalls()) assert.ok(Number(BigInt(f.toBlock)) - Number(BigInt(f.fromBlock)) + 1 <= cap);
});

test("range errors: a 1 block page that is still refused throws PayLinkScanError with the progress; bad cursor pageSize is rejected", async () => {
  const { keys, link, head, logs } = baseFixture();
  const m = cappedRpc(head, logs, 0, "exceed maximum block range: 0");
  await assert.rejects(scanPayLink(link, keys, m.rpc, { toBlock: head }), (e: unknown) => {
    assert.ok(e instanceof PayLinkScanError);
    assert.match((e as Error).message, /1 block page/u);
    assert.equal((e as PayLinkScanError).state?.pageSize, 1);
    return true;
  });
  const ok = await scanPayLink(link, keys, mockRpc(head, logs).rpc, { toBlock: head, maxPages: 1 });
  await assert.rejects(scanPayLink(link, keys, mockRpc(head, logs).rpc, { toBlock: head, cursor: { ...ok.state, pageSize: 0 } }), /pageSize/u);
});

test("isRangeTooLargeError matches the common public RPC messages and is checked before rate limits", () => {
  for (const msg of [
    "block range too large",
    "eth_getLogs block range is too large, max is 10000",
    "query returned more than 10000 results. Try with this block range [0x1, 0x2].",
    "too many results",
    "exceed maximum block range: 50000",
    "Log response size exceeded. You can make eth_getLogs requests with up to a 2K block range",
    "Block range limit exceeded",
  ]) assert.equal(isRangeTooLargeError(new Error(msg)), true, msg);
  for (const msg of ["429 Too Many Requests", "execution reverted", "header not found"]) {
    assert.equal(isRangeTooLargeError(new Error(msg)), false, msg);
  }
});

test("eth_getLogs chunks stay <= 9,999 blocks inclusive over >20,000 blocks with zero gaps/overlaps and clamp oversized cursor.pageSize", async () => {
  const f = baseFixture();
  const fromBlock = 100_000;
  const toBlock = 125_000; // 25,001 blocks inclusive -> 3 pages: [100000..109998], [109999..119997], [119998..125000]
  const m = mockRpc(toBlock, []);
  const oversizedCursor = {
    v: 1 as const,
    chain: "base" as const,
    recipient: payLinkScanRecipient(f.keys),
    from: fromBlock,
    lastBlock: null,
    pageSize: 50_000,
    found: [],
  };
  const r = await scanPayLink("base", f.keys, m.rpc, { cursor: oversizedCursor, fromBlock, toBlock, sleep: noSleep });
  assert.equal(r.done, true);
  const calls = m.getLogsCalls();
  assert.equal(calls.length, 3);
  let expectedFrom = fromBlock;
  for (const c of calls) {
    const lo = Number(BigInt(c.fromBlock));
    const hi = Number(BigInt(c.toBlock));
    assert.equal(lo, expectedFrom, "no gap or overlap");
    assert.ok(hi - lo + 1 <= 9_999, `inclusive span ${hi - lo + 1} exceeds 9999`);
    expectedFrom = hi + 1;
  }
  assert.equal(expectedFrom - 1, toBlock, "exact final toBlock");
});

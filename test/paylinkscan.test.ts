import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import {
  ANNOUNCEMENT_TOPIC,
  ANNOUNCER,
  PAY_LINK_CHAINS,
  MAX_GETLOGS_BLOCKS,
  PAY_LINK_SCAN,
  PAY_LINK_SCAN_MAX_PAGES,
  SCHEME_TOPIC,
  announcementLogFilter,
  buildPayLink,
  generateStealthKeys,
  parsePayLink,
  payLinkScanConfig,
  payLinkScanFilter,
  payLinkScanPages,
  payLinkScanStart,
  preparePayment,
  scanAnnouncements,
  type RpcLog,
} from "../src/index.ts";

// Scan settings and start-block vectors taken from the live eph.money/r-scan.js (fetched 2026-12-06).
const LIVE = JSON.parse(
  readFileSync(fileURLToPath(new URL("./fixtures/paylink-scan-live-r-scan.json", import.meta.url)), "utf8"),
);
const KEYS = ["eth", "base", "arb", "rh"] as const;

test("PAY_LINK_SCAN matches the per-chain table of the live /r-scan bundle", () => {
  assert.deepEqual(Object.keys(PAY_LINK_SCAN).sort(), Object.keys(LIVE.chains).sort());
  for (const k of KEYS) {
    const c = PAY_LINK_SCAN[k];
    const l = LIVE.chains[k];
    for (const f of ["key", "id", "hex", "name", "explorer", "rpc", "blocksPerDay", "defaultDays"]) {
      assert.equal((c as Record<string, unknown>)[f], l[f], `${k}.${f}`);
    }
    assert.equal(c.logRange, Math.min(l.logRange, MAX_GETLOGS_BLOCKS), `${k}.logRange`);
    assert.equal(c.scanFromBlock, l.fromBlock, `${k}.fromBlock`);
    assert.equal(c.announcer, LIVE.announcer);
    assert.deepEqual([...c.topics], [LIVE.announcementTopic, LIVE.schemeTopic]);
    assert.equal(c.schemeId, 1);
  }
  assert.equal(PAY_LINK_SCAN_MAX_PAGES, LIVE.maxPages);
  assert.match(LIVE.getLogsCall, /address:Ln,topics:\[Te,Rn\]/);
});

test("scan chains are exactly the pay-link chains, same ids and names", () => {
  for (const k of KEYS) {
    const { key, id, hex, name } = PAY_LINK_SCAN[k];
    assert.deepEqual({ key, id, hex, name }, PAY_LINK_CHAINS[k]);
  }
  assert.ok(Object.isFrozen(PAY_LINK_SCAN) && Object.isFrozen(PAY_LINK_SCAN.arb));
});

test("Announcer creation blocks checked on explorers and RPCs; Robinhood left unset", () => {
  assert.equal(PAY_LINK_SCAN.eth.announcerDeployBlock, 20042207);
  assert.equal(PAY_LINK_SCAN.base.announcerDeployBlock, 15502414);
  assert.equal(PAY_LINK_SCAN.arb.announcerDeployBlock, 219468264);
  assert.equal(PAY_LINK_SCAN.rh.announcerDeployBlock, null);
  assert.equal(PAY_LINK_SCAN.rh.scanFromBlock, 16159000);
});

test("payLinkScanStart gives the live /r-scan start block (never before the Announcer existed)", () => {
  assert.equal(LIVE.starts.length, 96);
  let same = 0;
  for (const v of LIVE.starts) {
    const deploy = PAY_LINK_SCAN[v.chain as (typeof KEYS)[number]].announcerDeployBlock ?? 0;
    const got = payLinkScanStart(v.chain, v.head, v.days);
    assert.equal(got, Math.max(v.from, deploy), JSON.stringify(v));
    if (got === v.from) same += 1;
  }
  assert.equal(same, 46); // the other 50 (low heads, day 0, very long windows) would start before the Announcer existed
  // Defaults: Ethereum 7 days, Base and Arbitrum 14 days, Robinhood from its fixed block.
  assert.equal(payLinkScanStart("eth", 23_950_000), 23_950_000 - 7 * 7_200);
  assert.equal(payLinkScanStart("base", 39_000_000), 39_000_000 - 14 * 43_200);
  assert.equal(payLinkScanStart("arb", "0x" + (410_000_000).toString(16)), 410_000_000 - 14 * 345_600);
  assert.equal(payLinkScanStart("rh", 131_352_723n), 16_159_000);
  assert.equal(payLinkScanStart("arb", 410_000_000, 0), 219_468_264);
  assert.throws(() => payLinkScanStart("eth", -1));
  assert.throws(() => payLinkScanStart("eth", 100, -2));
});

test("payLinkScanFilter has the announcementLogFilter format plus the scheme 1 topic, like /r-scan", () => {
  for (const k of KEYS) {
    for (const [from, to] of [[19_000_000, 19_009_999], ["0x10", "latest"], [0n, 255n]] as const) {
      const f = payLinkScanFilter(k, { fromBlock: from, toBlock: to });
      const base = announcementLogFilter({ fromBlock: typeof from === "bigint" ? Number(from) : from, toBlock: typeof to === "bigint" ? Number(to) : to });
      assert.equal(f.address, base.address);
      assert.equal(f.topics[0], base.topics[0]);
      assert.equal(f.fromBlock, base.fromBlock);
      assert.equal(f.toBlock, base.toBlock);
      assert.deepEqual(f.topics, [ANNOUNCEMENT_TOPIC, SCHEME_TOPIC]);
      assert.deepEqual(Object.keys(f).sort(), Object.keys(base).sort());
    }
  }
  // Same object /r-scan sends: {address:Ln, topics:[Te,Rn], fromBlock:`0x${a.toString(16)}`, toBlock:`0x${g.toString(16)}`}
  const a = 219_468_264, g = a + PAY_LINK_SCAN.arb.logRange - 1;
  assert.deepEqual(payLinkScanFilter("arb", { fromBlock: a, toBlock: g }), {
    address: LIVE.announcer,
    topics: [LIVE.announcementTopic, LIVE.schemeTopic],
    fromBlock: `0x${a.toString(16)}`,
    toBlock: `0x${g.toString(16)}`,
  });
  assert.equal(payLinkScanFilter("eth", { fromBlock: 1 }).toBlock, "latest");
});

test("payLinkScanConfig accepts keys, aliases, ids and parsed pay links", () => {
  assert.equal(payLinkScanConfig("arbitrum").id, 42161);
  assert.equal(payLinkScanConfig(8453).key, "base");
  assert.equal(payLinkScanConfig("0x1237").key, "rh");
  assert.equal(payLinkScanConfig(undefined).key, "eth");
  assert.equal(payLinkScanConfig("solana").key, "eth");
  const keys = generateStealthKeys();
  const p = parsePayLink(buildPayLink(keys.metaAddress, { chain: "rh" }));
  assert.equal(payLinkScanConfig(p).key, "rh");
  assert.equal(payLinkScanConfig(p.chain).logRange, MAX_GETLOGS_BLOCKS);
});

test("payLinkScanPages splits a range into /r-scan sized eth_getLogs pages", () => {
  const head = 23_950_000;
  const from = payLinkScanStart("eth", head);
  const pages = payLinkScanPages("eth", { fromBlock: from, toBlock: head });
  assert.equal(pages.length, Math.ceil((head - from + 1) / MAX_GETLOGS_BLOCKS));
  assert.equal(pages.length, 6);
  let next = from;
  for (const p of pages) {
    const a = Number(BigInt(p.fromBlock)), b = Number(BigInt(p.toBlock));
    assert.equal(a, next);
    assert.ok(b - a + 1 <= MAX_GETLOGS_BLOCKS);
    next = b + 1;
  }
  assert.equal(next, head + 1);
  // Robinhood: capped at PAY_LINK_SCAN_MAX_PAGES (40) pages of <= 9,999 blocks each.
  const rh = payLinkScanPages("rh", { fromBlock: payLinkScanStart("rh", 131_352_723), toBlock: 131_352_723 });
  assert.equal(rh.length, PAY_LINK_SCAN_MAX_PAGES);
  for (const p of rh) {
    assert.ok(Number(BigInt(p.toBlock)) - Number(BigInt(p.fromBlock)) + 1 <= MAX_GETLOGS_BLOCKS);
  }
  // Cap at maxPages, resume from the last toBlock + 1.
  const capped = payLinkScanPages("base", { fromBlock: 0, toBlock: 10_000_000, maxPages: 3 });
  assert.equal(capped.length, 3);
  assert.equal(capped[2]!.toBlock, "0x" + (3 * MAX_GETLOGS_BLOCKS - 1).toString(16));
  assert.equal(payLinkScanPages("base", { fromBlock: 10, toBlock: 9 }).length, 0);
});

/** The Announcement log the Announcer would emit for an announce() call (offline). */
function logFromAnnounce(data: string, caller: string, blockNumber: number): RpcLog {
  const d = data.slice(10);
  const w = (i: number) => d.slice(i * 64, i * 64 + 64);
  const o2 = BigInt("0x" + w(3)) - 0x80n + 0x40n;
  const tail = d.slice(4 * 64);
  return {
    topics: [ANNOUNCEMENT_TOPIC, "0x" + w(0), "0x" + w(1), "0x" + caller.slice(2).toLowerCase().padStart(64, "0")],
    data: "0x" + (0x40).toString(16).padStart(64, "0") + o2.toString(16).padStart(64, "0") + tail,
    blockNumber: "0x" + blockNumber.toString(16),
    transactionHash: "0x" + "ab".repeat(32),
    logIndex: "0x0",
  };
}

/** Minimal offline stand-in for eth_getLogs: address, topic and block-range match. */
function getLogs(logs: Array<RpcLog & { address: string }>, f: ReturnType<typeof payLinkScanFilter>) {
  const from = Number(BigInt(f.fromBlock));
  const to = f.toBlock === "latest" ? Infinity : Number(BigInt(f.toBlock));
  return logs.filter((l) => {
    const b = Number(BigInt(l.blockNumber!));
    return l.address.toLowerCase() === f.address.toLowerCase() && b >= from && b <= to &&
      f.topics.every((t, i) => (l.topics![i] || "").toLowerCase() === t.toLowerCase());
  });
}

test("end to end offline: pay link on Base, pay, scan the right chain window, find the payment", () => {
  const keys = generateStealthKeys();
  const p = parsePayLink(buildPayLink(keys.metaAddress, { amount: "0.02", chain: "base" }));
  const pay = preparePayment({ metaAddress: p.metaAddress!, amountWei: p.amountWei! });
  assert.equal(pay.announceTx.to.toLowerCase(), ANNOUNCER.toLowerCase());
  const head = 39_000_000;
  const paid = { ...logFromAnnounce(pay.announceTx.data, "0x" + "11".repeat(20), head - 100), address: ANNOUNCER };
  const other = preparePayment({ metaAddress: generateStealthKeys().metaAddress, amountWei: 1n });
  const noise = { ...logFromAnnounce(other.announceTx.data, "0x" + "22".repeat(20), head - 50), address: ANNOUNCER };
  const scheme3 = { ...paid, topics: [paid.topics![0]!, "0x" + "3".padStart(64, "0"), ...paid.topics!.slice(2)] };
  const tooOld = { ...paid, blockNumber: "0x" + (payLinkScanStart(p, head) - 1).toString(16) };
  const chainLogs = [paid, noise, scheme3, tooOld];

  const pages = payLinkScanPages(p, { fromBlock: payLinkScanStart(p, head), toBlock: head, maxPages: 100 });
  const got = pages.flatMap((f) => getLogs(chainLogs, f));
  assert.equal(got.length, 2); // scheme 3 filtered by topic, old one outside the window
  const found = scanAnnouncements(got, keys);
  assert.equal(found.length, 1);
  assert.equal(found[0]!.stealthAddress.toLowerCase(), pay.stealthAddress.toLowerCase());
  assert.equal(found[0]!.amount, (2n * 10n ** 16n).toString());
});

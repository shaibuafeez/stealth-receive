import { ANNOUNCEMENT_TOPIC, ANNOUNCER, SCHEME_ID, SCHEME_TOPIC } from "./constants.js";
import { payLinkChain, type PayLinkChain } from "./paylink.js";

/**
 * Where to look for a pay-link payment: the per-chain scan settings of the live eph.money/r-scan page.
 *
 * A wallet that parsed a pay link (parsePayLink) knows the chain. These settings say which Announcer
 * to read, which topics to filter on, how far back to look and how many blocks one eth_getLogs call
 * may span on that chain's public RPC. The resulting logs go straight into scanAnnouncements.
 */

export type PayLinkScanConfig = PayLinkChain & {
  /** ERC-5564 Announcer (same CREATE2 address on all four chains). */
  announcer: string;
  /** ERC-5564 scheme id the pay links use (1 = secp256k1). */
  schemeId: number;
  /** [Announcement topic, scheme id topic], exactly as /r-scan sends them. */
  topics: readonly [string, string];
  /** Public RPC the /r-scan page uses for this chain. */
  rpc: string;
  explorer: string;
  /** Largest block span /r-scan puts into one eth_getLogs call on this RPC. */
  logRange: number;
  /** Block-rate ceiling /r-scan uses to turn days into blocks. */
  blocksPerDay: number;
  /** Fixed first block /r-scan scans from, or null when it scans the last `defaultDays` days. */
  scanFromBlock: number | null;
  /** Default look-back of /r-scan in days (0 = from scanFromBlock). */
  defaultDays: number;
  /**
   * Block in which the Announcer contract was created on this chain, checked on public explorers and
   * RPCs. null when it could not be checked; scanning from 0 (or scanFromBlock) is then still correct.
   */
  announcerDeployBlock: number | null;
};

const TOPICS = Object.freeze([ANNOUNCEMENT_TOPIC, SCHEME_TOPIC] as const);

/** Inclusive eth_getLogs block-range ceiling (safely under Alchemy PAYG's 10,000-block cap). */
export const MAX_GETLOGS_BLOCKS = 9_999;

/**
 * Values from https://eph.money/r-scan.js (fetched 2026-12-06, sha256 084f5420...62af).
 * announcerDeployBlock, checked 2026-12-06:
 * - eth 20042207: Blockscout creation tx 0xcafab020...a300 (CREATE2 factory 0x4e59...956C) and eth_getCode bisection.
 * - base 15502414: eth_getCode bisection on two public Base RPCs.
 * - arb 219468264: tx 0x9a423b53...2be7 to the CREATE2 factory in that block, no code at 219468263.
 * - rh: not checked (no archive state on the public RPC, explorer API behind a bot check). No Announcement
 *   log exists before block 16158847; the first one is in block 16159684, so scanFromBlock 16159000 misses none.
 */
export const PAY_LINK_SCAN: Readonly<Record<PayLinkChain["key"], Readonly<PayLinkScanConfig>>> = Object.freeze({
  eth: Object.freeze({
    key: "eth", id: 1, hex: "0x1", name: "Ethereum",
    announcer: ANNOUNCER, schemeId: SCHEME_ID, topics: TOPICS,
    rpc: "https://ethereum-rpc.publicnode.com", explorer: "https://etherscan.io",
    logRange: MAX_GETLOGS_BLOCKS, blocksPerDay: 7_200, scanFromBlock: null, defaultDays: 7,
    announcerDeployBlock: 20_042_207,
  }),
  base: Object.freeze({
    key: "base", id: 8453, hex: "0x2105", name: "Base",
    announcer: ANNOUNCER, schemeId: SCHEME_ID, topics: TOPICS,
    rpc: "https://base-rpc.publicnode.com", explorer: "https://basescan.org",
    logRange: MAX_GETLOGS_BLOCKS, blocksPerDay: 43_200, scanFromBlock: null, defaultDays: 14,
    announcerDeployBlock: 15_502_414,
  }),
  arb: Object.freeze({
    key: "arb", id: 42161, hex: "0xa4b1", name: "Arbitrum One",
    announcer: ANNOUNCER, schemeId: SCHEME_ID, topics: TOPICS,
    rpc: "https://arb1.arbitrum.io/rpc", explorer: "https://arbiscan.io",
    logRange: MAX_GETLOGS_BLOCKS, blocksPerDay: 345_600, scanFromBlock: null, defaultDays: 14,
    announcerDeployBlock: 219_468_264,
  }),
  rh: Object.freeze({
    key: "rh", id: 4663, hex: "0x1237", name: "Robinhood Chain",
    announcer: ANNOUNCER, schemeId: SCHEME_ID, topics: TOPICS,
    rpc: "https://rpc.mainnet.chain.robinhood.com", explorer: "https://robinhoodchain.blockscout.com",
    logRange: MAX_GETLOGS_BLOCKS, blocksPerDay: 345_600, scanFromBlock: 16_159_000, defaultDays: 0,
    announcerDeployBlock: null,
  }),
});

/** Default number of eth_getLogs pages /r-scan reads in one run. */
export const PAY_LINK_SCAN_MAX_PAGES = 40;

/** Scan settings for a chain key, alias, chain id or a parsed pay link. Unknown means Ethereum, as on /r. */
export function payLinkScanConfig(chain?: string | number | PayLinkChain | { chain: PayLinkChain } | null): PayLinkScanConfig {
  let c: string | number | null | undefined;
  if (chain && typeof chain === "object") c = "chain" in chain ? chain.chain.key : chain.key;
  else c = chain;
  return PAY_LINK_SCAN[payLinkChain(c).key];
}

function toInt(v: string | number | bigint, what: string): number {
  const n = typeof v === "string" ? Number(BigInt(v)) : Number(v);
  if (!Number.isSafeInteger(n) || n < 0) throw new Error(`${what} must be a block number >= 0`);
  return n;
}

/**
 * First block to scan, the same rule as /r-scan: `days` back from `latestBlock` (default: the chain's
 * defaultDays, or the whole range when the chain has a fixed scanFromBlock), never before scanFromBlock.
 * One addition: never before the Announcer's creation block, where it is known (no log can be older).
 */
export function payLinkScanStart(
  chain: Parameters<typeof payLinkScanConfig>[0],
  latestBlock: string | number | bigint,
  days?: number | null,
): number {
  const c = payLinkScanConfig(chain);
  const head = toInt(latestBlock, "latestBlock");
  const n = days ?? (c.scanFromBlock !== null ? 0 : c.defaultDays);
  if (!(n >= 0) || !Number.isFinite(n)) throw new Error("days must be a number >= 0");
  const back = n > 0 ? Math.max(0, head - Math.ceil(n * c.blocksPerDay)) : 0;
  return Math.max(c.scanFromBlock ?? c.announcerDeployBlock ?? 0, back);
}

export type PayLinkLogFilter = {
  address: string;
  topics: [string, string];
  fromBlock: string;
  toBlock: string;
};

const hex = (v: string | number | bigint) => (typeof v === "string" ? v : "0x" + v.toString(16));

/**
 * eth_getLogs params for pay-link payments on one chain, the same object /r-scan sends: Announcer
 * address, [Announcement topic, scheme 1 topic], hex block bounds. Feed the result logs to scanAnnouncements.
 */
export function payLinkScanFilter(
  chain: Parameters<typeof payLinkScanConfig>[0],
  opts: { fromBlock: string | number | bigint; toBlock?: string | number | bigint },
): PayLinkLogFilter {
  const c = payLinkScanConfig(chain);
  return {
    address: c.announcer,
    topics: [c.topics[0], c.topics[1]],
    fromBlock: hex(opts.fromBlock),
    toBlock: hex(opts.toBlock ?? "latest"),
  };
}

/**
 * The eth_getLogs pages /r-scan would read for this range: spans of at most logRange blocks,
 * at most maxPages (default 40) of them. Read the next run from the last toBlock + 1.
 */
export function payLinkScanPages(
  chain: Parameters<typeof payLinkScanConfig>[0],
  opts: { fromBlock: string | number | bigint; toBlock: string | number | bigint; maxPages?: number },
): PayLinkLogFilter[] {
  const c = payLinkScanConfig(chain);
  const to = toInt(opts.toBlock, "toBlock");
  const max = opts.maxPages ?? PAY_LINK_SCAN_MAX_PAGES;
  const out: PayLinkLogFilter[] = [];
  for (let a = toInt(opts.fromBlock, "fromBlock"); a <= to && out.length < max; ) {
    const span = Math.max(1, Math.min(c.logRange, MAX_GETLOGS_BLOCKS));
    const g = Math.min(to, a + span - 1);
    out.push(payLinkScanFilter(c, { fromBlock: a, toBlock: g }));
    a = g + 1;
  }
  return out;
}

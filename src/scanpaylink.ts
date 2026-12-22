import { httpRpc, type Rpc } from "./commitments.js";
import { keccak256, toHex } from "./hex.js";
import { normalizeMeta, type StealthKeys } from "./meta.js";
import { parsePayLink, type ParsedPayLink, type PayLinkChain } from "./paylink.js";
import {
  MAX_GETLOGS_BLOCKS,
  PAY_LINK_SCAN_MAX_PAGES,
  payLinkScanConfig,
  payLinkScanFilter,
  payLinkScanStart,
  type PayLinkScanConfig,
} from "./paylinkscan.js";
import { scanAnnouncements, type ParsedAnnouncement, type RpcLog, type ScannedPayment } from "./scan.js";

/**
 * One call that scans a pay link's chain for payments to these keys, the same loop as the live
 * eph.money/r-scan page (PAY_LINK_SCAN settings, eth_getLogs pages, at most 40 per run), plus:
 * a JSON-safe cursor to resume where the last run stopped, and backoff when the public RPC rate limits.
 */

/** Resumable scan progress. JSON-safe and holds no private key, so a wallet may store it as is. */
export type PayLinkScanState = {
  v: 1;
  /** Chain this cursor belongs to. */
  chain: PayLinkChain["key"];
  /** Short public fingerprint of the receiving keys (keccak256 of the spend public key, 8 bytes). */
  recipient: string;
  /** First block of the scanned range. */
  from: number;
  /** Last block fully read, or null when nothing has been read yet. The next run starts at lastBlock + 1. */
  lastBlock: number | null;
  /** Announcements that belong to these keys (public fields only); payments are re-derived from them. */
  found: ParsedAnnouncement[];
  /**
   * eth_getLogs span (blocks per page) this RPC accepted, learned after it rejected a larger one with
   * "block range too large" or "too many results". Absent means the chain's logRange. Optional, so
   * cursors from earlier versions stay valid.
   */
  pageSize?: number;
};

export type ScanPayLinkProgress = { from: number; to: number; head: number; checked: number; found: number };

/**
 * Sent while the RPC rate limits, before each backoff pause, so a wallet can say "RPC is rate limiting,
 * retrying in 4 s (checked up to block n)" instead of going silent. `lastBlock` is the last block fully
 * read (null before the first page). `willRetry: false` means retries ran out and the call is about to
 * return `stoppedBy: "rateLimit"` with the cursor kept.
 */
export type ScanPayLinkRateLimit = {
  method: string;
  /** 1 for the first rate limit on this call. */
  attempt: number;
  /** Pause before the next try, 0 when willRetry is false. */
  waitMs: number;
  willRetry: boolean;
  message: string;
  lastBlock: number | null;
  head: number | null;
};

export type ScanPayLinkOptions = {
  /** Cursor from an earlier run (result.state). Continues at lastBlock + 1. */
  cursor?: PayLinkScanState | null;
  /** Explicit first block (default: payLinkScanStart for the chain, or the cursor). */
  fromBlock?: string | number | bigint;
  /** Last block (default: eth_blockNumber). */
  toBlock?: string | number | bigint;
  /** Look-back in days, as on /r-scan. With a cursor, a longer look-back restarts the range and keeps what was found. */
  days?: number | null;
  /** eth_getLogs pages per run (default 40, as /r-scan). */
  maxPages?: number;
  /** Pause between pages in ms (default 0). */
  pauseMs?: number;
  /** Retries per RPC call after a rate limit (default 5). */
  retries?: number;
  /** First backoff in ms, doubled on every retry (default 1000). */
  backoffMs?: number;
  /** Backoff ceiling in ms (default 30000). */
  maxBackoffMs?: number;
  /** Timer used for pauses and backoff (tests pass a fake one). */
  sleep?: (ms: number) => Promise<void>;
  onProgress?: (p: ScanPayLinkProgress) => void;
  /** Called on every rate limit, before the backoff pause (see ScanPayLinkRateLimit). */
  onRateLimit?: (r: ScanPayLinkRateLimit) => void;
  /** Stops cleanly between pages; the cursor stays valid. */
  signal?: AbortSignal;
};

export type ScanPayLinkResult = {
  chain: PayLinkScanConfig;
  /** Store this and pass it back as `cursor` to continue. */
  state: PayLinkScanState;
  /** Payments to these keys found so far (this run and earlier ones), with the one-time spend key. */
  payments: ScannedPayment[];
  head: number;
  /** Announcement logs read in this run. */
  checked: number;
  /** eth_getLogs pages read in this run. */
  pages: number;
  /** Rate-limit retries used in this run. */
  retried: number;
  /** Times the page was halved in this run after a "block range too large" / "too many results" error. */
  shrunk: number;
  /** True when the range is read up to head. */
  done: boolean;
  stoppedBy: "done" | "maxPages" | "rateLimit" | "aborted";
  /** Last rate-limit message when stoppedBy is "rateLimit". */
  error?: string;
};

/** Thrown for errors other than a rate limit. `state` is the progress up to the failure (resume from it). */
export class PayLinkScanError extends Error {
  readonly state: PayLinkScanState | null;
  constructor(message: string, state: PayLinkScanState | null, cause?: unknown) {
    super(message);
    this.name = "PayLinkScanError";
    this.state = state;
    if (cause !== undefined) (this as { cause?: unknown }).cause = cause;
  }
}

/** True for HTTP 429, JSON-RPC -32005 and the usual "rate limit" / "too many requests" / "limit exceeded" messages. */
export function isRateLimitError(e: unknown): boolean {
  const o = (e ?? {}) as { code?: unknown; status?: unknown; message?: unknown };
  if (o.code === 429 || o.status === 429 || o.code === -32005) return true;
  const m = String(typeof o.message === "string" ? o.message : e);
  return /\b429\b|rate.?limit|too many requests|limit exceeded/iu.test(m);
}

/**
 * True when a public RPC refuses eth_getLogs because the block range or the result set is too big:
 * "block range too large", "too many results", "query returned more than 10000 results",
 * "exceed maximum block range", "Log response size exceeded" and similar. Checked before rate limits.
 */
export function isRangeTooLargeError(e: unknown): boolean {
  const o = (e ?? {}) as { message?: unknown; data?: unknown };
  const m = String(typeof o.message === "string" ? o.message : e) + " " + (typeof o.data === "string" ? o.data : "");
  return /block range|range (is )?too (large|big|wide)|range limit|too many (results|logs)|more than \d+ (results|logs)|exceeds? (the )?max(imum)? (block )?range|response size|result(s)? (set )?(is )?too large|limit of \d+ (results|logs)/iu.test(m);
}

/** Public fingerprint of the receiving keys, used to bind a cursor to them. */
export function payLinkScanRecipient(keys: Pick<StealthKeys, "PSpend">): string {
  return toHex(keccak256(String(keys.PSpend).toLowerCase())).slice(0, 18);
}

type Keys = Pick<StealthKeys, "pView" | "pSpend" | "PSpend"> & { metaAddress?: string };

function toBlock(v: string | number | bigint, what: string): number {
  if (v === null || v === undefined || typeof v === "boolean" || (typeof v === "string" && v.trim() === "")) {
    throw new Error(`${what} must be a block number >= 0`);
  }
  let n: number;
  try {
    n = typeof v === "string" ? Number(BigInt(v)) : Number(v);
  } catch {
    n = NaN;
  }
  if (!Number.isSafeInteger(n) || n < 0) throw new Error(`${what} must be a block number >= 0`);
  return n;
}

function rpcCall(rpc: Rpc, method: string, params: unknown[]): Promise<unknown> {
  return typeof rpc === "function" ? rpc({ method, params }) : rpc.request({ method, params });
}

const realSleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

/**
 * Scan the chain of a pay link for payments to `keys`.
 *
 * `link`: a pay link (URL, `#fragment` or query), a parsePayLink result, or a chain (key or alias as a bare
 * word, chain id, PayLinkChain).
 * `rpc`: an Rpc, an RPC URL, or nothing for the chain's public RPC from PAY_LINK_SCAN (through httpRpc).
 *
 * Reads at most `maxPages` eth_getLogs pages per call. Not done yet? Call again with `cursor: result.state`.
 * A rate limit (HTTP 429) is retried with exponential backoff; when retries run out the call returns
 * `stoppedBy: "rateLimit"` with the progress kept. Other RPC errors throw PayLinkScanError with `state`.
 */
export async function scanPayLink(
  link: string | ParsedPayLink | PayLinkChain | number,
  keys: Keys,
  rpc?: Rpc | string | null,
  opts: ScanPayLinkOptions = {},
): Promise<ScanPayLinkResult> {
  // A bare word ("base", "arbitrum", "8453") is a chain; anything else in a string is read as a pay link.
  const bareChain = typeof link === "string" && /^[a-z0-9 _-]{1,32}$/iu.test(link.trim());
  const parsed: ParsedPayLink | null =
    typeof link === "string"
      ? bareChain ? null : parsePayLink(link)
      : link && typeof link === "object" && "chain" in link ? link : null;
  const cfg = payLinkScanConfig(parsed ?? (link as string | PayLinkChain | number));
  if (!keys || !keys.pView || !keys.pSpend || !keys.PSpend) throw new Error("keys need pView, pSpend and PSpend");
  if (parsed?.metaAddress && keys.metaAddress) {
    if (normalizeMeta(keys.metaAddress).toLowerCase() !== parsed.metaAddress.toLowerCase()) {
      throw new Error("this pay link is not for these keys");
    }
  }
  const recipient = payLinkScanRecipient(keys);
  const cursor = opts.cursor ?? null;
  if (cursor) {
    if (cursor.v !== 1 || !Array.isArray(cursor.found)) throw new Error("unknown cursor format");
    if (cursor.chain !== cfg.key) throw new Error(`cursor is for chain ${cursor.chain}, not ${cfg.key}`);
    if (cursor.recipient !== recipient) throw new Error("cursor belongs to other keys");
    if (cursor.pageSize !== undefined && (!Number.isSafeInteger(cursor.pageSize) || cursor.pageSize < 1)) {
      throw new Error("cursor pageSize must be an integer >= 1");
    }
  }
  const maxPages = opts.maxPages ?? PAY_LINK_SCAN_MAX_PAGES;
  if (!Number.isSafeInteger(maxPages) || maxPages < 1) throw new Error("maxPages must be an integer >= 1");
  const retries = Math.max(0, Math.floor(opts.retries ?? 5));
  const backoffMs = Math.max(0, opts.backoffMs ?? 1000);
  const maxBackoffMs = Math.max(backoffMs, opts.maxBackoffMs ?? 30_000);
  const sleep = opts.sleep ?? realSleep;
  const r: Rpc = rpc == null ? httpRpc(cfg.rpc) : typeof rpc === "string" ? httpRpc(rpc) : rpc;

  let state: PayLinkScanState | null = cursor
    ? { ...cursor, found: cursor.found.map((a) => ({ ...a })) }
    : null;
  let retried = 0;
  let shrunk = 0;
  let rateLimitMsg: string | undefined;
  let knownHead: number | null = null;

  // One RPC call with backoff. Returns { ok: false } when the rate limit outlasts the retries, and
  // { ok: false, range } when eth_getLogs was refused for a too large range or result set.
  type CallResult = { ok: true; v: unknown } | { ok: false; range?: string };
  const call = async (method: string, params: unknown[]): Promise<CallResult> => {
    for (let attempt = 0; ; attempt++) {
      try {
        return { ok: true, v: await rpcCall(r, method, params) };
      } catch (e) {
        if (method === "eth_getLogs" && isRangeTooLargeError(e)) return { ok: false, range: String((e as Error)?.message ?? e) };
        if (!isRateLimitError(e)) throw new PayLinkScanError(`RPC ${method} failed: ${(e as Error)?.message ?? e}`, state, e);
        rateLimitMsg = String((e as Error)?.message ?? e);
        const willRetry = !(attempt >= retries || opts.signal?.aborted);
        const waitMs = willRetry ? Math.min(maxBackoffMs, backoffMs * 2 ** attempt) : 0;
        opts.onRateLimit?.({
          method, attempt: attempt + 1, waitMs, willRetry, message: rateLimitMsg,
          lastBlock: state?.lastBlock ?? null, head: knownHead,
        });
        if (!willRetry) return { ok: false };
        retried += 1;
        await sleep(waitMs);
      }
    }
  };

  const finish = (head: number, checked: number, pages: number, stoppedBy: ScanPayLinkResult["stoppedBy"]): ScanPayLinkResult => {
    const s = state!;
    const done = (s.lastBlock ?? s.from - 1) >= head;
    const res: ScanPayLinkResult = {
      chain: cfg, state: s, payments: scanAnnouncements(s.found, keys), head, checked, pages, retried, shrunk,
      done, stoppedBy: done ? "done" : stoppedBy,
    };
    if (!done && stoppedBy === "rateLimit" && rateLimitMsg) res.error = rateLimitMsg;
    return res;
  };

  let head: number;
  if (opts.toBlock != null) head = toBlock(opts.toBlock, "toBlock");
  else {
    const h = await call("eth_blockNumber", []);
    if (!h.ok) {
      if (!state) throw new PayLinkScanError(`rate limited before the scan started: ${rateLimitMsg}`, null);
      return { ...finish(Number.MAX_SAFE_INTEGER, 0, 0, "rateLimit"), head: state.lastBlock ?? state.from };
    }
    try {
      head = toBlock(h.v as string, "eth_blockNumber");
    } catch (e) {
      throw new PayLinkScanError(`RPC eth_blockNumber returned invalid value: ${(e as Error)?.message ?? e}`, state, e);
    }
  }
  knownHead = head;

  const start = opts.fromBlock != null ? toBlock(opts.fromBlock, "fromBlock") : payLinkScanStart(cfg, head, opts.days);
  const restart = opts.fromBlock != null || (opts.days != null);
  if (!state || (restart && start < state.from)) {
    const kept = state?.pageSize;
    state = { v: 1, chain: cfg.key, recipient, from: start, lastBlock: null, found: state?.found ?? [] };
    if (kept !== undefined) state.pageSize = kept;
  }

  let a = state.lastBlock === null ? state.from : state.lastBlock + 1;
  let pages = 0;
  let checked = 0;
  while (a <= head && pages < maxPages) {
    if (opts.signal?.aborted) return finish(head, checked, pages, "aborted");
    const span = Math.max(1, Math.min(cfg.logRange, state.pageSize ?? cfg.logRange, MAX_GETLOGS_BLOCKS));
    const g = Math.min(head, a + span - 1);
    const res = await call("eth_getLogs", [payLinkScanFilter(cfg, { fromBlock: a, toBlock: g })]);
    if (!res.ok && res.range !== undefined) {
      // The RPC refused this range: halve the page, remember it in the cursor and retry the same block.
      const tried = g - a + 1;
      if (tried <= 1) {
        throw new PayLinkScanError(`eth_getLogs refused even a 1 block page at ${a}: ${res.range}`, state);
      }
      state.pageSize = Math.max(1, Math.floor(tried / 2));
      shrunk += 1;
      continue;
    }
    if (!res.ok) return finish(head, checked, pages, opts.signal?.aborted ? "aborted" : "rateLimit");
    if (!Array.isArray(res.v)) {
      throw new PayLinkScanError("RPC eth_getLogs returned no list", state);
    }
    const logs = res.v as RpcLog[];
    checked += logs.length;
    for (const hit of scanAnnouncements(logs, keys)) {
      if (state.found.some((f) => f.stealthAddress.toLowerCase() === hit.stealthAddress.toLowerCase())) continue;
      const { stealthPrivateKey: _secret, ...pub } = hit;
      void _secret;
      state.found.push(pub);
    }
    state.lastBlock = g;
    pages += 1;
    opts.onProgress?.({ from: a, to: g, head, checked, found: state.found.length });
    a = g + 1;
    if (opts.pauseMs && a <= head && pages < maxPages) await sleep(opts.pauseMs);
  }
  return finish(head, checked, pages, "maxPages");
}


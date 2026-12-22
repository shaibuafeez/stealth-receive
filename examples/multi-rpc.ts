/**
 * Scan with more than one RPC provider.
 *
 * A stealth scan reads a lot of eth_getLogs pages, and one public or free-tier RPC is the first thing to throttle it.
 * multiRpc() takes two or more providers and returns one Rpc you pass to scanPayLink or to the wallet kit.
 *
 * Rules it follows:
 *  - Rate limits, HTTP 5xx and network errors move on to the next provider, and the provider that failed rests for a while.
 *  - eth_blockNumber asks every provider that is not resting and answers with the LOWEST head. Providers lag each other
 *    by a block or two, and a cursor that moved past a block one provider has not indexed yet would skip a payment.
 *  - A range or result-size refusal on eth_getLogs is rethrown untouched, so scanPayLink halves the page itself.
 *  - Any other error (bad params, a revert) is rethrown at once: asking a second provider will not change the answer.
 *  - When every provider is rate limited the error says so, so scanPayLink backs off and keeps its cursor.
 *
 * The URLs below are placeholders. Put your own keys in environment variables, never in the repo.
 */
import { httpRpc, isRangeTooLargeError, isRateLimitError, type Rpc } from "../src/index.js";

type Req = { method: string; params?: unknown[] };
const run = (rpc: Rpc, req: Req): Promise<unknown> => (typeof rpc === "function" ? rpc(req) : rpc.request(req));

export type MultiRpcOptions = {
  /** How long a failing provider rests before it is tried again, ms (default 30000). */
  restMs?: number;
  /** Clock, for tests. */
  now?: () => number;
};

/** True for errors another provider could answer: network failure, timeout, HTTP 5xx, 403 from a quota gate. */
function isTransient(e: unknown): boolean {
  const m = String((e as { message?: unknown })?.message ?? e);
  return e instanceof TypeError || /fetch failed|ECONN|ETIMEDOUT|timeout|socket hang up|HTTP (5\d\d|403)\b/iu.test(m);
}

export function multiRpc(sources: Array<string | Rpc>, opts: MultiRpcOptions = {}): (req: Req) => Promise<unknown> {
  if (sources.length < 2) throw new Error("multiRpc needs at least two providers");
  const rpcs = sources.map((s) => (typeof s === "string" ? httpRpc(s) : s));
  const restMs = opts.restMs ?? 30_000;
  const now = opts.now ?? Date.now;
  const restingUntil = rpcs.map(() => 0);
  let first = 0; // start with the provider that answered last

  // Resting is a preference, not a ban: when every provider is resting, ask them all again.
  const usable = () => {
    const ok = rpcs.map((_, i) => i).filter((i) => restingUntil[i]! <= now());
    return ok.length > 0 ? ok : rpcs.map((_, i) => i);
  };

  return async (req: Req) => {
    if (req.method === "eth_blockNumber") {
      const heads: bigint[] = [];
      let lastError: unknown = new Error("no provider answered eth_blockNumber");
      let limited = false;
      await Promise.all(
        usable().map(async (i) => {
          try {
            heads.push(BigInt((await run(rpcs[i]!, req)) as string));
          } catch (e) {
            restingUntil[i] = now() + restMs;
            lastError = e;
            limited ||= isRateLimitError(e);
          }
        }),
      );
      if (heads.length === 0) {
        if (limited) throw new Error("all RPC providers are rate limited (429)");
        throw lastError;
      }
      return "0x" + heads.reduce((a, b) => (a < b ? a : b)).toString(16);
    }

    const order = usable();
    const start = Math.max(0, order.indexOf(first));
    let lastError: unknown;
    let limited = false;
    for (let k = 0; k < order.length; k++) {
      const i = order[(start + k) % order.length]!;
      try {
        const out = await run(rpcs[i]!, req);
        first = i;
        return out;
      } catch (e) {
        if (req.method === "eth_getLogs" && isRangeTooLargeError(e)) throw e;
        const rate = isRateLimitError(e);
        if (!rate && !isTransient(e)) throw e;
        restingUntil[i] = now() + restMs;
        lastError = e;
        limited ||= rate;
      }
    }
    if (limited) throw new Error("all RPC providers are rate limited (429)");
    throw lastError;
  };
}

/*
Usage with the pay link scan:

  import { scanPayLink } from "@ephmoney/stealth-receive";

  const rpc = multiRpc([
    process.env.RPC_URL_A!, // for example a Chainstack, Alchemy, Infura or QuickNode endpoint
    process.env.RPC_URL_B!, // a second, different provider
    "https://ethereum-rpc.publicnode.com", // a public endpoint as the last resort
  ]);
  let cursor = load();
  const r = await scanPayLink(link, keys, rpc, { cursor });
  save(r.state);

Usage with the wallet kit: pass { request: (a) => rpc(a) } as `provider`.
*/

/**
 * EXPERIMENTAL, PROOF OF CONCEPT. Not audited, not for production.
 *
 * A scan-only JSON-RPC proxy that burns one anonymous credit per request, and a
 * client that attaches one credit per request. The proxy forwards only the
 * JSON-RPC body upstream: no client headers, no API key, no IP.
 */
import { ANNOUNCER } from "../constants.js";
import { encodeCredit, type Credit, type CreditVerifier } from "./anon-credits.js";

export const CREDIT_HEADER = "x-eph-credit";
export const SCAN_METHODS = ["eth_getLogs", "eth_blockNumber", "eth_chainId"] as const;

export type ProxyRequest = { headers: Record<string, string | undefined>; body: unknown };
export type ProxyResponse = { status: number; body: unknown };

type RpcBody = { jsonrpc: "2.0"; id: number | string | null; method: string; params?: unknown[] };

function rpcError(id: unknown, code: number, message: string) {
  return { jsonrpc: "2.0", id: id ?? null, error: { code, message } };
}

function onlyAnnouncer(params: unknown[] | undefined): boolean {
  const f = params?.[0] as { address?: unknown } | undefined;
  if (!f || typeof f !== "object") return false;
  const a = f.address;
  const want = ANNOUNCER.toLowerCase();
  if (typeof a === "string") return a.toLowerCase() === want;
  if (Array.isArray(a)) return a.length > 0 && a.every((x) => typeof x === "string" && x.toLowerCase() === want);
  return false;
}

export function createScanProxy(opts: {
  verifier: CreditVerifier;
  /** Sends a JSON-RPC body to the real RPC and returns its JSON response. */
  upstream: (body: RpcBody) => Promise<unknown>;
}) {
  return async function handle(req: ProxyRequest): Promise<ProxyResponse> {
    const body = req.body as RpcBody;
    // Validate the request shape before burning a credit.
    if (Array.isArray(req.body) || !body || typeof body !== "object" || typeof body.method !== "string") {
      return { status: 400, body: rpcError(null, -32600, "one JSON-RPC request per credit, batches not accepted") };
    }
    if (!(SCAN_METHODS as readonly string[]).includes(body.method)) {
      return { status: 403, body: rpcError(body.id, -32601, "scan proxy: method not allowed") };
    }
    if (body.method === "eth_getLogs" && !onlyAnnouncer(body.params)) {
      return { status: 403, body: rpcError(body.id, -32602, "scan proxy: eth_getLogs must target the ERC-5564 announcer") };
    }
    const token = req.headers[CREDIT_HEADER];
    if (!token) return { status: 402, body: rpcError(body.id, -32000, "credit required") };
    const r = opts.verifier.redeem(token);
    if (!r.ok) return { status: 402, body: rpcError(body.id, -32000, "credit rejected: " + r.reason) };
    const clean: RpcBody = { jsonrpc: "2.0", id: body.id, method: body.method, params: body.params ?? [] };
    return { status: 200, body: await opts.upstream(clean) };
  };
}

/** Client side: spends one credit per call, never reuses one. */
export function createCreditedRpc(opts: {
  credits: Credit[];
  send: (req: ProxyRequest) => Promise<ProxyResponse>;
}) {
  const queue = [...opts.credits];
  let id = 1;
  return {
    remaining: () => queue.length,
    async request(method: string, params: unknown[] = []): Promise<unknown> {
      const credit = queue.shift();
      if (!credit) throw new Error("out of credits for this epoch");
      const res = await opts.send({
        headers: { [CREDIT_HEADER]: encodeCredit(credit) },
        body: { jsonrpc: "2.0", id: id++, method, params },
      });
      const b = res.body as { result?: unknown; error?: { message: string } };
      if (res.status !== 200 || b?.error) throw new Error(b?.error?.message ?? "proxy status " + res.status);
      return b.result;
    },
  };
}

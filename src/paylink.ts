import { normalizeMeta } from "./meta.js";

/**
 * eph.money pay links: `https://eph.money/r#m=st:eth:0x<meta>&a=<eth>&n=<note>&c=<chain>`.
 *
 * Everything sits in the URL fragment, so the meta-address, amount and note never reach a server
 * log. Same encoding as the live /r page: URLSearchParams, `c` only when the chain is not Ethereum,
 * note cut to 80 characters, amount as a decimal ETH string.
 */

export type PayLinkChain = {
  key: "eth" | "base" | "arb" | "rh";
  id: number;
  hex: string;
  name: string;
};

export const PAY_LINK_CHAINS: Readonly<Record<PayLinkChain["key"], PayLinkChain>> = Object.freeze({
  eth: { key: "eth", id: 1, hex: "0x1", name: "Ethereum" },
  base: { key: "base", id: 8453, hex: "0x2105", name: "Base" },
  arb: { key: "arb", id: 42161, hex: "0xa4b1", name: "Arbitrum One" },
  rh: { key: "rh", id: 4663, hex: "0x1237", name: "Robinhood Chain" },
});

export const PAY_LINK_HOST = "https://eph.money";
export const PAY_LINK_NOTE_MAX = 80;
/** The /r page accepts amounts up to this many ETH; larger amounts are dropped from the link. */
export const PAY_LINK_MAX_ETH = "1";

const ALIASES: Record<string, PayLinkChain["key"]> = {
  ethereum: "eth",
  mainnet: "eth",
  robinhood: "rh",
  "robinhood-chain": "rh",
  arbitrum: "arb",
  "arbitrum-one": "arb",
};

/** Chain key from a key, alias, decimal id or hex id. Unknown or empty input means Ethereum, as on /r. */
export function payLinkChain(input?: string | number | null): PayLinkChain {
  const v = String(input ?? "").trim().toLowerCase();
  // Own names only: `in` and a plain index also find `constructor` and `__proto__`, which would come back as the chain.
  if (Object.hasOwn(PAY_LINK_CHAINS, v)) return PAY_LINK_CHAINS[v as PayLinkChain["key"]];
  const alias = Object.hasOwn(ALIASES, v) ? ALIASES[v] : undefined;
  if (alias) return PAY_LINK_CHAINS[alias];
  const byId = Object.values(PAY_LINK_CHAINS).find((c) => String(c.id) === v || c.hex === v);
  return byId ?? PAY_LINK_CHAINS.eth;
}

/** Decimal ETH string to wei. Returns null unless 0 < amount <= maxEth (default 1 ETH, the /r limit). */
export function parsePayLinkAmount(amount: string | null | undefined, maxEth: string = PAY_LINK_MAX_ETH): bigint | null {
  const m = /^(\d{1,6})(?:\.(\d{1,18}))?$/u.exec(String(amount ?? "").trim());
  if (!m) return null;
  const wei = BigInt(m[1]!) * 10n ** 18n + BigInt((m[2] ?? "").padEnd(18, "0") || "0");
  const cap = parsePositiveEth(maxEth);
  return wei > 0n && wei <= cap ? wei : null;
}

function parsePositiveEth(v: string): bigint {
  const m = /^(\d{1,6})(?:\.(\d{1,18}))?$/u.exec(String(v).trim());
  if (!m) throw new Error("maxEth must be a decimal ETH amount");
  return BigInt(m[1]!) * 10n ** 18n + BigInt((m[2] ?? "").padEnd(18, "0") || "0");
}

export type BuildPayLinkOptions = {
  /** Decimal ETH, for example "0.05". Must be > 0 and <= 1 ETH (the /r limit). */
  amount?: string;
  /** Free text shown to the payer, cut to 80 characters. */
  note?: string;
  /** "eth" (default), "base", "arb", "rh", an alias or a chain id. */
  chain?: string | number;
  /** Origin of the pay page. Default https://eph.money. */
  host?: string;
};

/** Receiver: make a shareable pay link for a scheme 1 meta-address (0x..., raw hex or st:eth:0x...). */
export function buildPayLink(metaAddress: string, opts: BuildPayLinkOptions = {}): string {
  const meta = normalizeMeta(metaAddress);
  const params = new URLSearchParams({ m: `st:eth:${meta}` });
  if (opts.amount !== undefined && opts.amount !== "") {
    if (parsePayLinkAmount(opts.amount) === null) {
      throw new Error(`Amount must be a decimal ETH value above 0 and at most ${PAY_LINK_MAX_ETH} ETH.`);
    }
    params.set("a", String(opts.amount).trim());
  }
  if (opts.note) params.set("n", opts.note.slice(0, PAY_LINK_NOTE_MAX));
  const chain = payLinkChain(opts.chain);
  if (chain.key !== "eth") params.set("c", chain.key);
  const host = (opts.host ?? PAY_LINK_HOST).replace(/\/+$/u, "");
  return `${host}/r#${params.toString()}`;
}

export type ParsedPayLink = {
  /** Normalised 0x meta-address, or null when the link has no valid one (the page shows the receive form). */
  metaAddress: string | null;
  /** Decimal ETH string as written in the link, or null when missing or out of range. */
  amount: string | null;
  amountWei: bigint | null;
  note: string;
  chain: PayLinkChain;
};

/** Sender or wallet: read a pay link (full URL, `#fragment` or bare query) the same way the /r page does. */
export function parsePayLink(link: string): ParsedPayLink {
  const s = String(link ?? "");
  const hashAt = s.indexOf("#");
  const frag = hashAt >= 0 ? s.slice(hashAt + 1) : s.replace(/^[^?]*\?/u, "");
  const p = new URLSearchParams(frag);
  let metaAddress: string | null = null;
  try {
    const m = p.get("m") ?? "";
    if (m) metaAddress = normalizeMeta(m);
  } catch {
    metaAddress = null;
  }
  const a = p.get("a");
  const amountWei = a ? parsePayLinkAmount(a) : null;
  return {
    metaAddress,
    amount: amountWei !== null ? a!.trim() : null,
    amountWei,
    note: (p.get("n") ?? "").slice(0, PAY_LINK_NOTE_MAX),
    chain: payLinkChain(p.get("c")),
  };
}

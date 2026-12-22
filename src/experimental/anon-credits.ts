/**
 * EXPERIMENTAL, PROOF OF CONCEPT. Not audited, not for production.
 *
 * Anonymous, rate limited credits for ERC-5564 announcement scanning.
 *
 * Problem: a wallet that scans announcements through an RPC shows the RPC its
 * origin (IP, API key, request timing). The RPC cannot learn *what* the wallet
 * owns (scanning is local), but it learns *who* is scanning and how often.
 *
 * Idea (in the spirit of zk-API / Privacy Pass style anonymous tokens): a client
 * obtains N credits from an issuer while authenticated, then spends them one per
 * scan request at a proxy in front of the RPC. Credits are blind BLS signatures
 * (Boldyreva 2003) on BLS12-381, built only from @noble/curves primitives:
 *
 *   token message  H = hashToCurve(epoch || nonce)        (G1)
 *   client blinds  B = r * H                              (r uniform in Fr*)
 *   issuer signs   B' = sk_epoch * B                      (learns nothing about H)
 *   client unblind S = r^-1 * B' = sk_epoch * H
 *   proxy verifies e(S, g2) == e(H, pk_epoch) and burns nonce
 *
 * Because r is uniform, B is a uniform non-identity G1 point whatever H is, so the
 * issuer's view is independent of the redeemed token (perfect blindness). The
 * issuer and the proxy may be the same operator; it still cannot link a spent
 * credit to the account that obtained it.
 *
 * Rate limit: the issuer hands out at most perEpochQuota credits per account per
 * epoch, and each epoch has its own key, so old credits expire with the epoch.
 *
 * Out of scope for this PoC (see docs/ANON-RPC-CREDITS.md): network layer
 * anonymity (use Tor or a mixnet, or the proxy still sees the IP), timing
 * correlation between issuance and spend, key consistency across clients beyond
 * checking the published epoch key, payment for credits, persistent spent sets.
 */
import { bls12_381 as bls } from "@noble/curves/bls12-381";
import { hkdf } from "@noble/hashes/hkdf";
import { sha256 } from "@noble/hashes/sha2";
import { bytesToHex, concatBytes, hexToBytes, randomBytes, utf8ToBytes } from "@noble/hashes/utils";

export const CREDIT_DST = "EPH-ANON-RPC-CREDIT-V0_BLS12381G1_XMD:SHA-256_SSWU_RO_";
export const CREDIT_VERSION = "v0";

const G1 = bls.G1.ProjectivePoint;
const G2 = bls.G2.ProjectivePoint;
const Fr = bls.fields.Fr;
const N = Fr.ORDER;

type G1Point = InstanceType<typeof G1>;
type G2Point = InstanceType<typeof G2>;

export type Credit = { epoch: number; nonce: string; signature: string };
export type PendingCredit = { epoch: number; nonce: string; blind: bigint; blinded: string };

function epochBytes(epoch: number): Uint8Array {
  if (!Number.isSafeInteger(epoch) || epoch < 0) throw new Error("bad epoch");
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, BigInt(epoch));
  return out;
}

function randomScalar(): bigint {
  // 48 random bytes reduced mod (N - 1), plus 1: nonzero and negligibly biased.
  return (BigInt("0x" + bytesToHex(randomBytes(48))) % (N - 1n)) + 1n;
}

/** Message point for a credit. Exported for tests and alternative clients. */
export function creditMessagePoint(epoch: number, nonceHex: string): G1Point {
  const nonce = hexToBytes(strip0x(nonceHex));
  if (nonce.length !== 32) throw new Error("nonce must be 32 bytes");
  return bls.G1.hashToCurve(concatBytes(epochBytes(epoch), nonce), { DST: CREDIT_DST }) as unknown as G1Point;
}

function strip0x(h: string): string {
  return h.startsWith("0x") ? h.slice(2) : h;
}

function parseG1(hex: string): G1Point {
  const p = G1.fromHex(strip0x(hex));
  p.assertValidity(); // on curve and in the prime order subgroup
  if (p.equals(G1.ZERO)) throw new Error("identity point");
  return p;
}

function parseG2(hex: string): G2Point {
  const p = G2.fromHex(strip0x(hex));
  p.assertValidity();
  if (p.equals(G2.ZERO)) throw new Error("identity point");
  return p;
}

// ---------------------------------------------------------------- issuer

export type CreditIssuer = {
  /** Compressed G2 public key for an epoch. Publish it; clients pin it. */
  publicKey(epoch: number): string;
  /** Blind-sign up to the remaining quota for (account, epoch). Throws on quota or bad input. */
  issue(account: string, epoch: number, blinded: string[]): string[];
  remaining(account: string, epoch: number): number;
};

/**
 * In-memory issuer. Authentication of account is the caller's job (API key,
 * SIWE, payment receipt): the issuer only meters per account per epoch.
 */
export function createCreditIssuer(opts: { seed: Uint8Array; perEpochQuota: number }): CreditIssuer {
  if (opts.seed.length < 32) throw new Error("seed must be at least 32 bytes");
  if (!Number.isSafeInteger(opts.perEpochQuota) || opts.perEpochQuota < 1) throw new Error("bad quota");
  const used = new Map<string, number>();
  const keyFor = (epoch: number): bigint => {
    const okm = hkdf(sha256, opts.seed, epochBytes(epoch), utf8ToBytes("eph-anon-rpc-credit/epoch-key"), 48);
    return (BigInt("0x" + bytesToHex(okm)) % (N - 1n)) + 1n;
  };
  const k = (account: string, epoch: number) => epoch + ":" + account;
  return {
    publicKey: (epoch) => G2.BASE.multiply(keyFor(epoch)).toHex(true),
    remaining: (account, epoch) => opts.perEpochQuota - (used.get(k(account, epoch)) ?? 0),
    issue(account, epoch, blinded) {
      const key = k(account, epoch);
      const have = used.get(key) ?? 0;
      if (blinded.length === 0) return [];
      if (have + blinded.length > opts.perEpochQuota) {
        throw new Error("rate limit: quota of " + opts.perEpochQuota + " credits per epoch exceeded");
      }
      const points = blinded.map(parseG1); // validate all before metering
      used.set(key, have + blinded.length);
      const sk = keyFor(epoch);
      return points.map((p) => p.multiply(sk).toHex(true));
    },
  };
}

// ---------------------------------------------------------------- client

/** Step 1: make n blinded requests. Keep the pending list secret; send only .blinded. */
export function blindCredits(n: number, epoch: number): PendingCredit[] {
  const out: PendingCredit[] = [];
  for (let i = 0; i < n; i++) {
    const nonce = bytesToHex(randomBytes(32));
    const blind = randomScalar();
    const blinded = creditMessagePoint(epoch, nonce).multiply(blind).toHex(true);
    out.push({ epoch, nonce, blind, blinded });
  }
  return out;
}

/** Step 2: unblind the issuer's answers and check each against the pinned epoch key. */
export function finalizeCredits(pending: PendingCredit[], signed: string[], issuerPublicKey: string): Credit[] {
  if (signed.length !== pending.length) throw new Error("issuer returned wrong number of signatures");
  return pending.map((p, i) => {
    const s = parseG1(signed[i]!).multiply(Fr.inv(p.blind));
    const credit: Credit = { epoch: p.epoch, nonce: p.nonce, signature: s.toHex(true) };
    if (!verifyCredit(credit, issuerPublicKey)) throw new Error("issuer signature does not verify under the pinned key");
    return credit;
  });
}

export function encodeCredit(c: Credit): string {
  return [CREDIT_VERSION, c.epoch, c.nonce, c.signature].join(".");
}

export function decodeCredit(token: string): Credit | null {
  const parts = token.split(".");
  if (parts.length !== 4 || parts[0] !== CREDIT_VERSION) return null;
  const epoch = Number(parts[1]);
  const nonce = parts[2]!;
  const signature = parts[3]!;
  if (!Number.isSafeInteger(epoch) || epoch < 0 || String(epoch) !== parts[1]) return null;
  if (!/^[0-9a-f]{64}$/.test(nonce) || !/^[0-9a-f]{96}$/.test(signature)) return null;
  return { epoch, nonce, signature };
}

/** e(S, g2) == e(H(epoch, nonce), pk_epoch) */
export function verifyCredit(c: Credit, issuerPublicKey: string): boolean {
  try {
    const S = parseG1(c.signature);
    const H = creditMessagePoint(c.epoch, c.nonce);
    const pk = parseG2(issuerPublicKey);
    return bls.fields.Fp12.eql(bls.pairing(S, G2.BASE), bls.pairing(H, pk));
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------- verifier (proxy side)

/** Spent set. markSpent must be atomic: return false if the nonce was already spent. */
export type SpentStore = { markSpent(epoch: number, nonce: string): boolean };

export function memorySpentStore(): SpentStore {
  const s = new Set<string>();
  return {
    markSpent(epoch, nonce) {
      const k = epoch + ":" + nonce;
      if (s.has(k)) return false;
      s.add(k);
      return true;
    },
  };
}

export type RedeemResult = { ok: true } | { ok: false; reason: "malformed" | "wrong-epoch" | "bad-signature" | "double-spend" };

export type CreditVerifier = { redeem(token: string): RedeemResult };

export function createCreditVerifier(opts: {
  publicKey: (epoch: number) => string;
  currentEpoch: () => number;
  spent?: SpentStore;
}): CreditVerifier {
  const spent = opts.spent ?? memorySpentStore();
  return {
    redeem(token) {
      const c = decodeCredit(token);
      if (!c) return { ok: false, reason: "malformed" };
      if (c.epoch !== opts.currentEpoch()) return { ok: false, reason: "wrong-epoch" };
      // Verify before touching the spent set, so junk cannot fill it.
      if (!verifyCredit(c, opts.publicKey(c.epoch))) return { ok: false, reason: "bad-signature" };
      if (!spent.markSpent(c.epoch, c.nonce)) return { ok: false, reason: "double-spend" };
      return { ok: true };
    },
  };
}

import { safeLogNumber } from "./lognum.js";
import { secp256k1 } from "@noble/curves/secp256k1";
import { ANNOUNCEMENT_TOPIC, SCHEME_ID } from "./constants.js";
import { spendPrivateKeyFrom } from "./derive.js";
import { checksumAddress, decodeBytesAt, isHexBytes, strip0x, toHex } from "./hex.js";
import {
  hashSharedSecret,
  pointFromHex,
  publicKeyToAddress,
  sharedSecretCompressed,
  stealthAddressFromSpendAndShared,
  type StealthKeys,
  viewTagFromSharedHash,
} from "./meta.js";

export type ScanHit = {
  match: true;
  sharedHash: string;
  viewTag: string;
  stealthAddress?: string;
  spendPrivateKey?: string;
  spendAddress?: string;
};

export type ScanMiss = { match: false; reason: string };

/** Thrown when a spend key was asked for and the Announcement's ephemeral public key is not a valid point. */
export class MalformedEphemeralKeyError extends Error {
  readonly reason: string;
  constructor(detail: string) {
    super(`malformed ephemeral key: ${detail}`);
    this.name = "MalformedEphemeralKeyError";
    this.reason = "malformed ephemeral key";
  }
}

/**
 * Recipient: given the view key and an announcement's ephemeral pubkey, recover
 * the shared hash (and, if the spend key is provided, the one-time spend key).
 */
export function scanAnnouncement(input: {
  pView: string;
  ephemeralPublicKey: string;
  expectedTag?: string | number | null;
  pSpend?: string;
  PSpend?: string;
}): ScanHit | ScanMiss {
  let ephemeral: ReturnType<typeof pointFromHex>;
  try {
    ephemeral = pointFromHex(input.ephemeralPublicKey);
  } catch (e) {
    // Anyone can announce any bytes. A scan reports a miss; a call that would hand back a spend key refuses loudly.
    if (input.pSpend) throw new MalformedEphemeralKeyError(e instanceof Error ? e.message : String(e));
    return { match: false, reason: "malformed ephemeral key" };
  }
  const secret = sharedSecretCompressed(input.pView, ephemeral);
  const s_h = hashSharedSecret(secret);
  const tag = viewTagFromSharedHash(s_h);
  if (input.expectedTag !== undefined && input.expectedTag !== null) {
    const exp =
      typeof input.expectedTag === "string" ? parseInt(strip0x(input.expectedTag), 16) : input.expectedTag;
    if (tag !== exp) return { match: false, reason: "view tag mismatch" };
  }
  const out: ScanHit = {
    match: true,
    sharedHash: toHex(s_h),
    viewTag: `0x${tag.toString(16).padStart(2, "0")}`,
  };
  if (input.PSpend) out.stealthAddress = stealthAddressFromSpendAndShared(input.PSpend, s_h);
  if (input.pSpend) {
    const spendPriv = spendPrivateKeyFrom(input.pSpend, s_h);
    const spendPub = secp256k1.getPublicKey(strip0x(spendPriv), false);
    const addr = publicKeyToAddress(secp256k1.ProjectivePoint.fromHex(spendPub));
    out.spendPrivateKey = spendPriv;
    out.spendAddress = addr;
    if (!out.stealthAddress) out.stealthAddress = addr;
  }
  return out;
}

export type ParsedAnnouncement = {
  schemeId: number;
  stealthAddress: string;
  caller: string;
  ephemeralPublicKey: string;
  metadata: string;
  viewTag: string | null;
  token: "ETH" | null;
  amount: string | null;
  /**
   * Asset named by the ERC-5564 metadata: native ETH (selector 0xeeeeeeee) or an ERC-20 transfer
   * (selector 0xa9059cbb or 0x23b872dd), with the token address and amount from bytes 5 to 56.
   * `token`/`amount` above stay ETH only, as before; read ERC-20 payments from here.
   */
  asset?: AnnouncedAsset | null;
  blockNumber: number | null;
  txHash: string | null;
  logIndex: number | null;
};

export type AnnouncedAsset = { kind: "ETH" | "ERC20"; token: string; amount: string };

export const ERC20_METADATA_SELECTORS = ["a9059cbb", "23b872dd"] as const;

/** Decode the asset part of ERC-5564 metadata (view tag | selector | token | amount). Null when unknown. */
export function parseAnnouncedAsset(metadata: string): AnnouncedAsset | null {
  const md = strip0x(metadata || "").toLowerCase();
  if (md.length < 114 || !/^[0-9a-f]*$/.test(md)) return null;
  const sel = md.slice(2, 10);
  const amount = BigInt("0x" + md.slice(50, 114)).toString();
  if (sel === "eeeeeeee") return { kind: "ETH", token: "ETH", amount };
  if ((ERC20_METADATA_SELECTORS as readonly string[]).includes(sel)) {
    return { kind: "ERC20", token: checksumAddress("0x" + md.slice(10, 50)), amount };
  }
  return null;
}

export type RpcLog = {
  topics?: string[];
  data?: string;
  blockNumber?: string | number;
  transactionHash?: string;
  logIndex?: string | number;
};

export function parseAnnouncementLog(log: RpcLog): ParsedAnnouncement | null {
  try {
    const t = log.topics || [];
    if ((t[0] || "").toLowerCase() !== ANNOUNCEMENT_TOPIC) return null;
    const schemeId = Number(BigInt(t[1] || "0x0"));
    const stealthAddress = checksumAddress("0x" + strip0x(t[2] || "").slice(24));
    const caller = checksumAddress("0x" + strip0x(t[3] || "").slice(24));
    const data = log.data || "0x";
    const d = strip0x(data);
    const o1 = Number(BigInt("0x" + d.slice(0, 64)));
    const o2 = Number(BigInt("0x" + d.slice(64, 128)));
    const ephemeralPublicKey = decodeBytesAt(data, o1);
    const metadata = decodeBytesAt(data, o2);
    const md = strip0x(metadata);
    const viewTag = md.length >= 2 ? "0x" + md.slice(0, 2).toLowerCase() : null;
    let token: "ETH" | null = null;
    let amount: string | null = null;
    if (md.length >= 114 && md.slice(2, 10).toLowerCase() === "eeeeeeee") {
      token = "ETH";
      amount = BigInt("0x" + md.slice(50, 114)).toString();
    }
    return {
      schemeId,
      stealthAddress,
      caller,
      ephemeralPublicKey,
      metadata,
      viewTag,
      token,
      amount,
      asset: parseAnnouncedAsset(metadata),
      blockNumber: safeLogNumber(log.blockNumber),
      txHash: log.transactionHash ?? null,
      logIndex: safeLogNumber(log.logIndex),
    };
  } catch {
    return null;
  }
}

export type ScannedPayment = ParsedAnnouncement & { stealthPrivateKey: string; stealthAddress: string };

/**
 * Recipient: filter a list of announcer logs down to payments that belong to these keys.
 * A replayed Announcement (same stealth address announced again in a later transaction) is returned once,
 * from its first matching log.
 */
export function scanAnnouncements(
  logsOrAnnouncements: Array<RpcLog | ParsedAnnouncement>,
  keys: Pick<StealthKeys, "pView" | "pSpend" | "PSpend">,
): ScannedPayment[] {
  const out: ScannedPayment[] = [];
  // The Announcer is permissionless, so anyone can re-emit a payment's Announcement, and overlapping
  // eth_getLogs pages can return one log twice. Report each stealth address once, as the scheme 3 scanners do.
  const seen = new Set<string>();
  for (const item of logsOrAnnouncements || []) {
    const a: ParsedAnnouncement | null =
      item && "ephemeralPublicKey" in item && "schemeId" in item
        ? (item as ParsedAnnouncement)
        : parseAnnouncementLog(item as RpcLog);
    if (!a || a.schemeId !== SCHEME_ID || !isHexBytes(a.ephemeralPublicKey, 33) || !a.viewTag) continue;
    let r;
    try {
      r = scanAnnouncement({
        pView: keys.pView,
        ephemeralPublicKey: a.ephemeralPublicKey,
        expectedTag: a.viewTag,
        pSpend: keys.pSpend,
        PSpend: keys.PSpend,
      });
    } catch {
      continue;
    }
    if (!r.match || !r.stealthAddress || !r.spendPrivateKey || !r.spendAddress) continue;
    if (r.stealthAddress.toLowerCase() !== a.stealthAddress.toLowerCase()) continue;
    if (r.spendAddress.toLowerCase() !== a.stealthAddress.toLowerCase()) continue;
    const key = a.stealthAddress.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({ ...a, stealthPrivateKey: r.spendPrivateKey, stealthAddress: r.stealthAddress });
  }
  return out;
}

/** eth_getLogs params a wallet or agent can send to any public RPC. Zero backend. */
export function announcementLogFilter(opts: { fromBlock: string | number; toBlock?: string | number }) {
  const hex = (v: string | number) => (typeof v === "string" ? v : "0x" + v.toString(16));
  return {
    address: "0x55649E01B5Df198D18D95b5cc5051630cfD45564",
    topics: [ANNOUNCEMENT_TOPIC],
    fromBlock: hex(opts.fromBlock),
    toBlock: hex(opts.toBlock ?? "latest"),
  };
}

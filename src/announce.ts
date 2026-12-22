import {
  ANNOUNCER,
  ETH_SELECTOR,
  ETH_TOKEN,
  REGISTRY,
  SCHEME_ID,
} from "./constants.js";
import { deriveStealthAddress, type DerivedPayment } from "./derive.js";
import {
  checksumAddress,
  encodeBytesTail,
  isHexBytes,
  pad32,
  selector,
  strip0x,
} from "./hex.js";
import { normalizeMeta } from "./meta.js";

export const SEL_ANNOUNCE = selector("announce(uint256,address,bytes,bytes)");
export const SEL_REGISTER = selector("registerKeys(uint256,bytes)");
export const SEL_META_OF = selector("stealthMetaAddressOf(address,uint256)");

export function buildEthMetadata(viewTag: string, amountWei: bigint): string {
  if (!isHexBytes(viewTag, 1)) throw new Error("bad view tag");
  return (
    "0x" +
    strip0x(viewTag).toLowerCase() +
    strip0x(ETH_SELECTOR) +
    strip0x(ETH_TOKEN).toLowerCase() +
    pad32(amountWei.toString(16))
  );
}

/** ERC-5564 metadata for an ERC-20 payment: view tag | transfer selector 0xa9059cbb | token | amount. */
export function buildErc20Metadata(viewTag: string, token: string, amount: bigint): string {
  if (!isHexBytes(viewTag, 1)) throw new Error("bad view tag");
  if (!isHexBytes(token, 20)) throw new Error("bad token address");
  if (amount <= 0n || amount >= 1n << 256n) throw new Error("bad amount");
  return "0x" + strip0x(viewTag).toLowerCase() + "a9059cbb" + strip0x(token).toLowerCase() + pad32(amount.toString(16));
}

export function encodeAnnounce(input: {
  stealthAddress: string;
  ephemeralPublicKey: string;
  metadata: string;
  schemeId?: number;
}): string {
  if (!isHexBytes(input.stealthAddress, 20) || !isHexBytes(input.ephemeralPublicKey, 33)) {
    throw new Error("bad announce args");
  }
  const schemeId = input.schemeId ?? SCHEME_ID;
  const a = encodeBytesTail(input.ephemeralPublicKey);
  const head =
    pad32(BigInt(schemeId).toString(16)) +
    pad32(strip0x(input.stealthAddress).toLowerCase()) +
    pad32((4 * 32).toString(16)) +
    pad32((4 * 32 + a.length / 2).toString(16));
  return SEL_ANNOUNCE + head + a + encodeBytesTail(input.metadata);
}

/** ERC-6538 registerKeys(uint256 schemeId, bytes stealthMetaAddress) calldata. */
export function encodeRegisterKeys(meta: string, schemeId = SCHEME_ID): string {
  const m = normalizeMeta(meta);
  return SEL_REGISTER + pad32(BigInt(schemeId).toString(16)) + pad32("40") + encodeBytesTail(m);
}

/** ERC-6538 stealthMetaAddressOf(address registrant, uint256 schemeId) calldata. */
export function encodeMetaOf(address: string, schemeId = SCHEME_ID): string {
  return SEL_META_OF + pad32(strip0x(address).toLowerCase()) + pad32(BigInt(schemeId).toString(16));
}

export type PreparedPayment = DerivedPayment & {
  metadata: string;
  announceTx: { to: string; value: "0x0"; data: string };
  sendTx: { to: string; value: string; data: "0x" };
};

/** Sender helper: one-time address + the two transactions (announce, then send). Zero backend. */
export function preparePayment(opts: {
  metaAddress: string;
  amountWei: bigint;
  ephemeralPriv?: Uint8Array | string;
}): PreparedPayment {
  if (opts.amountWei <= 0n) throw new Error("amount must be positive");
  const d = deriveStealthAddress(opts.metaAddress, opts.ephemeralPriv);
  const metadata = buildEthMetadata(d.viewTag, opts.amountWei);
  return {
    ...d,
    metadata,
    announceTx: {
      to: ANNOUNCER,
      value: "0x0",
      data: encodeAnnounce({
        stealthAddress: d.stealthAddress,
        ephemeralPublicKey: d.ephemeralPublicKey,
        metadata,
      }),
    },
    sendTx: {
      to: d.stealthAddress,
      value: "0x" + opts.amountWei.toString(16),
      data: "0x",
    },
  };
}

export type PreparedTokenPayment = DerivedPayment & {
  metadata: string;
  announceTx: { to: string; value: "0x0"; data: string };
  transferTx: { to: string; value: "0x0"; data: string };
};

/** Sender helper for an ERC-20: one-time address, the announce tx and the token transfer tx. */
export function prepareTokenPayment(opts: {
  metaAddress: string;
  token: string;
  amount: bigint;
  ephemeralPriv?: Uint8Array | string;
}): PreparedTokenPayment {
  const d = deriveStealthAddress(opts.metaAddress, opts.ephemeralPriv);
  const metadata = buildErc20Metadata(d.viewTag, opts.token, opts.amount);
  return {
    ...d,
    metadata,
    announceTx: {
      to: ANNOUNCER,
      value: "0x0",
      data: encodeAnnounce({ stealthAddress: d.stealthAddress, ephemeralPublicKey: d.ephemeralPublicKey, metadata }),
    },
    transferTx: {
      to: checksumAddress(opts.token),
      value: "0x0",
      data: "0xa9059cbb" + pad32(strip0x(d.stealthAddress).toLowerCase()) + pad32(opts.amount.toString(16)),
    },
  };
}

export { ANNOUNCER, REGISTRY, checksumAddress };

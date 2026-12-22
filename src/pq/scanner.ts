import { assertLength, bytesEqual, fromHex, type Hex } from './bytes.js';
import { hybridCombine } from './combiner.js';
import { POINT_LENGTH, SCALAR_LENGTH } from './constants.js';
import { assertScalar, ecdhX, parseCompressedPoint, publicKeyOf, requireCompressedPoint } from './curve.js';
import { StealthError } from './errors.js';
import type { MetaAddress } from './meta.js';
import { viewTag } from './offset.js';
import { deriveStealthAddress } from './stealth.js';
import { SCHEME_3, type HybridSuite } from './suite.js';

/** Keys a scanner recomputes once from the tracking key and then reuses (ERC-8441 section 2.8). */
export type Scanner = {
  /** `viewing_ec`, 32 bytes. */
  viewingKey: Uint8Array;
  viewingPublicKey: Uint8Array;
  spendingPublicKey: Uint8Array;
  encapsulationKey: Uint8Array;
  /** `dk` expanded from `(d, z)`, 2400 bytes under schemeId 3. */
  decapsulationKey: Uint8Array;
  /**
   * The suite this scanner processes, schemeId 3 when absent (scanners built by hand before KEM
   * agility keep working). Announcements under any other `schemeId` are skipped.
   */
  suite?: HybridSuite;
};

export type AnnouncementFields = {
  /** Only checked when present: anything other than the scanner's `schemeId` is skipped. */
  schemeId?: number | bigint;
  stealthAddress: string | Uint8Array;
  /** `epk || ct`, 1121 bytes. */
  ephemeralPubKey: Uint8Array;
  /**
   * The view tag first, then optional ERC-5564 token metadata. Bytes, not hex: a hex string read
   * from a log has to be decoded first (`decodeAnnouncementLog` does), or the scan skips our own payment.
   */
  metadata: Uint8Array;
};

export type Match = {
  stealthAddress: Hex;
  /** The hybrid payment secret. Never hand it out together with the one-time key (section 2.6). */
  sharedSecret: Uint8Array;
};

/**
 * Build a scanner from the 96-byte tracking key `viewing_ec || d || z` and `spending_pk`. Throws on
 * a key of the wrong length, an invalid `viewing_ec`, or an invalid `spending_pk`, rather than
 * returning a scanner that silently finds nothing.
 */
export function createScanner(trackingKey: Uint8Array, spendingPublicKey: Uint8Array, suite: HybridSuite = SCHEME_3): Scanner {
  assertLength(trackingKey, suite.trackingKeyLength, 'viewing key');
  assertScalar(trackingKey.slice(0, SCALAR_LENGTH), 'viewing_ec');
  requireCompressedPoint(spendingPublicKey, 'spending public key');

  const viewingKey = trackingKey.slice(0, SCALAR_LENGTH);
  const { ek, dk } = suite.kem.keygen(trackingKey.slice(SCALAR_LENGTH));

  return {
    viewingKey,
    viewingPublicKey: publicKeyOf(viewingKey),
    spendingPublicKey: spendingPublicKey.slice(),
    encapsulationKey: ek,
    decapsulationKey: dk,
    suite,
  };
}

/**
 * As {@link createScanner}, and also compares the keys recomputed from the tracking key with the
 * registered meta-address (section 2.5). A corrupted tracking key fails here, not silently later.
 */
export function bindScanner(trackingKey: Uint8Array, metaAddress: MetaAddress, suite: HybridSuite = SCHEME_3): Scanner {
  const scanner = createScanner(trackingKey, metaAddress.spendingPublicKey, suite);

  if (
    !bytesEqual(scanner.viewingPublicKey, metaAddress.viewingPublicKey) ||
    !bytesEqual(scanner.encapsulationKey, metaAddress.encapsulationKey)
  ) {
    throw new StealthError('key-mismatch', 'the tracking key does not belong to this meta-address');
  }

  return scanner;
}

export function addressBytes(address: string | Uint8Array): Uint8Array | null {
  try {
    const bytes = typeof address === 'string' ? fromHex(address) : address;

    return bytes.length === 20 ? bytes : null;
  } catch {
    return null;
  }
}

/** Steps 1 to 3 of section 2.5. `null` for any announcement that must be skipped. */
export function sharedSecretOf(scanner: Scanner, ephemeralPubKey: Uint8Array): Uint8Array | null {
  const suite = scanner.suite ?? SCHEME_3;

  if (ephemeralPubKey.length !== suite.ephemeralPubKeyLength) {
    return null;
  }

  const epk = ephemeralPubKey.slice(0, POINT_LENGTH);
  const ct = ephemeralPubKey.slice(POINT_LENGTH);

  if (parseCompressedPoint(epk) === null) {
    return null;
  }

  return hybridCombine({
    ssEc: ecdhX(scanner.viewingKey, epk),
    ssPq: suite.kem.decapsulate(ct, scanner.decapsulationKey),
    epk,
    ct,
    viewingPublicKey: scanner.viewingPublicKey,
    encapsulationKey: scanner.encapsulationKey,
  }, suite);
}

/**
 * ERC-8441 section 2.5 for one announcement. Returns the match, or `null` for every skip in
 * section 2.7: wrong scheme, wrong lengths, invalid `epk`, empty metadata, view tag mismatch,
 * failed range check, or an announced address that differs from the derived one.
 * It reads only `metadata[0]`; later metadata bytes never cause a skip. A missing `metadata`
 * field, possible from plain JavaScript, is a skip like empty metadata (erc8441-ts parity).
 */
/**
 * A `schemeId` as a bigint, or `null` when it is not a uint256: NaN, Infinity, a fraction, a negative
 * or an unsafe integer number, a string, or a bigint outside 0 to 2^256 - 1. Values that come from JSON
 * can be any of these, so scanning treats them as a skip instead of letting `BigInt()` throw. Same
 * rule as erc8441-ts `normalizeSchemeId`.
 */
export function normalizeSchemeId(value: unknown): bigint | null {
  if (typeof value === 'bigint') {
    return value >= 0n && value < 1n << 256n ? value : null;
  }

  if (typeof value === 'number' && Number.isSafeInteger(value) && value >= 0) {
    return BigInt(value);
  }

  return null;
}

export function scanAnnouncement(scanner: Scanner, announcement: AnnouncementFields): Match | null {
  const announced = addressBytes(announcement.stealthAddress);

  const { schemeId } = announcement;

  if ((schemeId !== undefined && normalizeSchemeId(schemeId) !== BigInt((scanner.suite ?? SCHEME_3).schemeId)) || announced === null) {
    return null;
  }

  // A plain-JS caller may pass an object without `metadata`: treat it like empty metadata (a skip).
  const { metadata } = announcement;

  if (metadata == null || metadata.length === 0) {
    return null;
  }

  const sharedSecret = sharedSecretOf(scanner, announcement.ephemeralPubKey);

  if (sharedSecret === null || viewTag(sharedSecret) !== metadata[0]) {
    return null;
  }

  const derived = deriveStealthAddress(scanner.spendingPublicKey, sharedSecret);

  if (derived === null || !bytesEqual(fromHex(derived), announced)) {
    return null;
  }

  return { stealthAddress: derived, sharedSecret };
}

/** Scan many announcements, deduplicating matches by stealth address (replays are permissionless). */
export function scanAnnouncements(scanner: Scanner, announcements: Iterable<AnnouncementFields>): Match[] {
  const seen = new Set<string>();
  const matches: Match[] = [];

  for (const announcement of announcements) {
    const match = scanAnnouncement(scanner, announcement);

    if (match !== null && !seen.has(match.stealthAddress)) {
      seen.add(match.stealthAddress);
      matches.push(match);
    }
  }

  return matches;
}

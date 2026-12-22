import { StealthError } from './errors.js';
import { decodeMetaAddress } from './meta.js';
import { normalizeSchemeId, scanAnnouncement, type AnnouncementFields, type Match, type Scanner } from './scanner.js';
import { SCHEME_3, type HybridSuite } from './suite.js';

/**
 * ERC-6538 entries a sender has just read for one registrant, keyed by `schemeId`. `null`, an empty
 * value or a missing key all mean unregistered (ERC-8441 section 2.3).
 */
export type RegistryEntries = ReadonlyMap<number, Uint8Array | null>;

export type SuiteChoice = { suite: HybridSuite; metaAddress: Uint8Array };

/**
 * Sender-side scheme selection from a fresh registry read. Walks `preference` in order and returns
 * the first suite whose entry is non-empty and decodes as a valid meta-address of that suite.
 * An entry the recipient cleared (retired) is never chosen. A malformed entry is skipped, not
 * thrown, so one bad entry cannot block payment under another suite. `null` when nothing is usable.
 *
 * This only helps a sender that reads the registry. A copy cached earlier is not invalidated by a
 * clear, so recipients keep scanning retired suites (see {@link createScannerSet}).
 */
export function selectSuite(entries: RegistryEntries, preference: readonly HybridSuite[] = [SCHEME_3]): SuiteChoice | null {
  for (const suite of preference) {
    const value = entries.get(suite.schemeId);

    if (value === null || value === undefined || value.length === 0) {
      continue;
    }

    try {
      decodeMetaAddress(value, suite);
    } catch (error) {
      if (error instanceof StealthError) {
        continue;
      }

      throw error;
    }

    return { suite, metaAddress: value.slice() };
  }

  return null;
}

/** Scanners keyed by `schemeId`: every suite the recipient ever registered, retired ones included. */
export type ScannerSet = ReadonlyMap<number, Scanner>;

/**
 * Build a scanner set. Throws on two scanners for one `schemeId`. There is deliberately no way to
 * drop a suite on retirement: clearing an ERC-6538 entry stops fresh senders only, and a payment
 * made from a cached meta-address after the clear must still be found.
 */
export function createScannerSet(scanners: readonly Scanner[]): ScannerSet {
  const set = new Map<number, Scanner>();

  for (const scanner of scanners) {
    const schemeId = (scanner.suite ?? SCHEME_3).schemeId;

    if (set.has(schemeId)) {
      throw new StealthError('invalid-suite', `two scanners for schemeId ${schemeId}`);
    }

    set.set(schemeId, scanner);
  }

  return set;
}

export type LogMatch = {
  /** The `schemeId` the announcement carried, which picked the scanner. */
  schemeId: number;
  match: Match;
  /** The announcement's `metadata`: view tag, then optional ERC-5564 token metadata. */
  metadata: Uint8Array;
};

/**
 * Scan announcements (for example from `decodeAnnouncementLog`) with a scanner set. Each
 * announcement is processed only under the scanner for the `schemeId` it carries (section 2.3).
 * Announcements without a `schemeId`, or with one the set does not hold, are skipped. Matches come
 * back in log order, deduplicated per `schemeId` and stealth address.
 */
export function scanLog(set: ScannerSet, announcements: Iterable<AnnouncementFields>): LogMatch[] {
  const seen = new Set<string>();
  const out: LogMatch[] = [];

  for (const announcement of announcements) {
    const schemeId = normalizeSchemeId(announcement.schemeId);

    if (schemeId === null || schemeId > BigInt(Number.MAX_SAFE_INTEGER)) {
      continue;
    }

    const id = Number(schemeId);
    const scanner = set.get(id);
    const match = scanner === undefined ? null : scanAnnouncement(scanner, announcement);

    if (match === null) {
      continue;
    }

    const key = `${id}:${match.stealthAddress}`;

    if (!seen.has(key)) {
      seen.add(key);
      out.push({ schemeId: id, match, metadata: announcement.metadata.slice() });
    }
  }

  return out;
}

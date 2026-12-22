import { describe, expect, it } from 'vitest';

import { generateKeys } from '../../src/pq/keys.js';
import { createScanner, normalizeSchemeId, scanAnnouncement, scanAnnouncements } from '../../src/pq/scanner.js';
import { createScannerSet, scanLog } from '../../src/pq/selection.js';
import { generateStealthAddress } from '../../src/pq/sender.js';

/**
 * A `schemeId` that is not a uint256 is a skip, never a throw (A-112). Same table as erc8441-ts main
 * `normalizeSchemeId` (256f052): before this change `BigInt(schemeId)` threw a RangeError on 3.5, NaN and
 * Infinity, and accepted the strings "0x3" and "3".
 */
const keys = generateKeys(Uint8Array.from({ length: 128 }, (_, i) => i));
const payment = generateStealthAddress(keys.metaAddress, { ephemeralSecretKey: new Uint8Array(32).fill(4), encapsulationRandomness: new Uint8Array(32).fill(5) });
const scanner = createScanner(keys.trackingKey, keys.metaAddress.slice(0, 33));
const announcement = (schemeId: unknown) =>
  ({ schemeId, stealthAddress: payment.stealthAddress, ephemeralPubKey: payment.ephemeralPubKey, metadata: Uint8Array.of(payment.viewTag) }) as unknown as Parameters<typeof scanAnnouncement>[1];

describe('schemeId values from JSON: skip, never throw', () => {
  it.each([
    ['3', 3, 'match'],
    ['3n', 3n, 'match'],
    ['the string "0x3"', '0x3', 'skip'],
    ['the string "3"', '3', 'skip'],
    ['3.5', 3.5, 'skip'],
    ['NaN', Number.NaN, 'skip'],
    ['Infinity', Number.POSITIVE_INFINITY, 'skip'],
    ['-3', -3, 'skip'],
    ['2^256 + 3 as a bigint', 2n ** 256n + 3n, 'skip'],
  ] as const)('%s', (_, schemeId, expected) => {
    expect(scanAnnouncement(scanner, announcement(schemeId)) === null ? 'skip' : 'match').toBe(expected);
  });

  it('normalizeSchemeId gives the uint256 or null', () => {
    expect(normalizeSchemeId(3)).toBe(3n);
    expect(normalizeSchemeId(2n ** 256n - 1n)).toBe(2n ** 256n - 1n);
    expect(normalizeSchemeId(2n ** 256n)).toBeNull();
    expect(normalizeSchemeId(Number.MAX_SAFE_INTEGER + 1)).toBeNull();
    expect(normalizeSchemeId(undefined)).toBeNull();
  });

  it('a batch with hostile entries still finds the payment', () => {
    const batch = [3.5, Number.NaN, '0x3', 3].map(announcement);

    expect(scanAnnouncements(scanner, batch)).toHaveLength(1);
    expect(scanLog(createScannerSet([scanner]), batch)).toHaveLength(1);
  });
});

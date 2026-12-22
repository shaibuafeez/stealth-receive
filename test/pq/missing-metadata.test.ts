import { describe, expect, it } from 'vitest';
import { generateKeys } from '../../src/pq/keys.js';
import { decodeMetaAddress } from '../../src/pq/meta.js';
import { createScanner, scanAnnouncement, scanAnnouncements } from '../../src/pq/scanner.js';
import { generateStealthAddress } from '../../src/pq/sender.js';

// Plain JavaScript can hand the scanner an object without `metadata` (for example a log decoded by hand).
// That is a skip, like empty metadata, and never a TypeError. Same tests as erc8441-ts.
const seed = Uint8Array.from({ length: 128 }, (_, i) => (i * 7 + 3) & 0xff);
const keys = generateKeys(seed);
const scanner = createScanner(keys.trackingKey, decodeMetaAddress(keys.metaAddress).spendingPublicKey);
const sent = generateStealthAddress(keys.metaAddress);
const honest = { schemeId: 3, stealthAddress: sent.stealthAddress, ephemeralPubKey: sent.ephemeralPubKey, metadata: Uint8Array.of(sent.viewTag) };

describe('an announcement without metadata', () => {
  it('the honest announcement still matches', () => {
    expect(scanAnnouncement(scanner, honest)).not.toBeNull();
  });

  it('scanAnnouncement skips it instead of throwing', () => {
    const { metadata: _drop, ...noMetadata } = honest;
    expect(scanAnnouncement(scanner, noMetadata as never)).toBeNull();
    expect(scanAnnouncement(scanner, { ...honest, metadata: null } as never)).toBeNull();
  });

  it('scanAnnouncements skips it and still finds the honest one next to it', () => {
    const { metadata: _drop, ...noMetadata } = honest;
    expect(scanAnnouncements(scanner, [noMetadata as never, honest])).toHaveLength(1);
  });
});

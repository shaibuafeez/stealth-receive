import { secp256k1 } from '@noble/curves/secp256k1';
import { describe, expect, it } from 'vitest';

import { bigIntToBytes } from '../../src/pq/bytes.js';
import { CURVE_ORDER } from '../../src/pq/curve.js';
import { stealthKeyFor } from '../../src/pq/methods.js';
import { offsetFromSecret } from '../../src/pq/offset.js';
import { deriveStealthAddress, deriveStealthKey } from '../../src/pq/stealth.js';

// Parity with erc8441-ts main (PR 18): stealth_sk = 0 is not a key. The address path already returns null at the
// point at infinity; the key path now does the same for spending_sk + H(ss) = n.
describe('a zero stealth key is refused, as the point at infinity is', () => {
  const ss = new Uint8Array(32).fill(0x42);
  const offset = offsetFromSecret(ss)!;
  const cancelling = bigIntToBytes(CURVE_ORDER - offset, 32);

  it('deriveStealthKey returns null when spending_sk + H(ss) = n', () => {
    expect(deriveStealthKey(cancelling, ss)).toBeNull();
    expect(deriveStealthKey(bigIntToBytes(CURVE_ORDER - offset + 1n, 32), ss)).toHaveLength(32);
  });

  it('the address path agrees: the matching spending public key gives null at infinity', () => {
    const spendingPublicKey = secp256k1.ProjectivePoint.BASE.multiply(CURVE_ORDER - offset).toRawBytes(true);

    expect(deriveStealthAddress(spendingPublicKey, ss)).toBeNull();
  });

  it('stealthKeyFor refuses instead of returning 32 zero bytes', () => {
    expect(() => stealthKeyFor(cancelling, '0x0000000000000000000000000000000000000001', ss)).toThrow(/outside 1\.\.n-1/);
  });
});

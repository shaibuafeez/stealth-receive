import { describe, expect, it } from 'vitest';

import { bigIntToBytes } from '../../src/pq/bytes.js';
import { CURVE_ORDER, isValidScalar, randomScalar } from '../../src/pq/curve.js';
import { generateKeys } from '../../src/pq/keys.js';
import { generateStealthAddress } from '../../src/pq/sender.js';

// Parity with erc8441-ts main (PR 18): the generated address says which scheme made it, and esk is drawn as
// 32 random bytes, redrawn until 0 < esk < n (ERC-8441 section 2.4), not by a 48-byte reduction.
const seed = Uint8Array.from({ length: 128 }, (_, i) => (i * 37 + 11) & 0xff);

describe('generateStealthAddress reports its schemeId', () => {
  it('a scheme 3 payment carries schemeId 3', () => {
    const { metaAddress } = generateKeys(seed);

    expect(generateStealthAddress(metaAddress).schemeId).toBe(3);
  });
});

describe('randomScalar: 32 bytes, rejection sampling', () => {
  const zero = new Uint8Array(32);
  const n = bigIntToBytes(CURVE_ORDER, 32);
  const nMinus1 = bigIntToBytes(CURVE_ORDER - 1n, 32);

  it('skips 0 and n and returns the first valid draw unchanged', () => {
    const draws = [zero, n, new Uint8Array(32).fill(0xff), nMinus1];
    let calls = 0;
    const out = randomScalar(() => draws[calls++]!);

    expect(calls).toBe(4);
    expect(out).toEqual(nMinus1);
  });

  it('throws invalid-scalar when no valid draw comes', () => {
    expect(() => randomScalar(() => zero)).toThrow(/no valid scalar/);
  });

  it('the default source gives a valid 32-byte scalar', () => {
    const k = randomScalar();

    expect(k).toHaveLength(32);
    expect(isValidScalar(k)).toBe(true);
  });
});

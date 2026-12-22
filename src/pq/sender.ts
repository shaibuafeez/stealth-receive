import { assertLength, concatBytes, type Hex } from './bytes.js';
import { hybridCombine } from './combiner.js';
import { assertScalar, ecdhX, publicKeyOf, randomScalar } from './curve.js';
import { StealthError } from './errors.js';
import { decodeMetaAddress, type MetaAddress } from './meta.js';
import { viewTag } from './offset.js';
import { deriveStealthAddress } from './stealth.js';
import { SCHEME_3, type HybridSuite } from './suite.js';

export type GeneratedStealthAddress = {
  /** `address(stealth_pk)`, EIP-55 checksummed. Pass it to `announce` and pay it. */
  stealthAddress: Hex;
  /** `epk || ct`, 1121 bytes under schemeId 3. */
  ephemeralPubKey: Uint8Array;
  /** `view_tag(ss)`, 0 to 255. Goes first in `metadata`. */
  viewTag: number;
  /** The `schemeId` of the suite that made it. */
  schemeId?: number;
};

/** Fixed randomness for tests. Production callers never pass it. */
export type TestRandomness = {
  /** Ephemeral secret key `esk`, a valid scalar. */
  ephemeralSecretKey: Uint8Array;
  /** `m` for `ML-KEM.Encaps_internal(ek, m)`, 32 bytes. */
  encapsulationRandomness: Uint8Array;
};

const MAX_DRAWS = 8;

function announceOnce(
  meta: MetaAddress,
  esk: Uint8Array,
  m: Uint8Array | undefined,
  suite: HybridSuite,
): GeneratedStealthAddress | null {
  const epk = publicKeyOf(esk);
  const { ct, ss: ssPq } = suite.kem.encapsulate(meta.encapsulationKey, m);
  const ss = hybridCombine({
    ssEc: ecdhX(esk, meta.viewingPublicKey),
    ssPq,
    epk,
    ct,
    viewingPublicKey: meta.viewingPublicKey,
    encapsulationKey: meta.encapsulationKey,
  }, suite);
  const stealthAddress = deriveStealthAddress(meta.spendingPublicKey, ss);

  if (stealthAddress === null) {
    return null;
  }

  return { stealthAddress, ephemeralPubKey: concatBytes(epk, ct), viewTag: viewTag(ss), schemeId: suite.schemeId };
}

/**
 * ERC-8441 section 2.4 / ERC-5564 `generateStealthAddress` for a 1250-byte meta-address. Fresh
 * `esk` and fresh encapsulation randomness come from the platform CSPRNG for every call. If
 * `H(ss)` fails its range check (probability below 2^-127) both are drawn again.
 */
export function generateStealthAddress(
  metaAddress: Uint8Array,
  testing?: TestRandomness,
  suite: HybridSuite = SCHEME_3,
): GeneratedStealthAddress {
  const meta = decodeMetaAddress(metaAddress, suite);

  if (testing !== undefined) {
    assertScalar(testing.ephemeralSecretKey, 'ephemeral secret key');
    assertLength(testing.encapsulationRandomness, suite.kem.encapsulationRandomnessLength, 'encapsulation randomness');

    const fixed = announceOnce(meta, testing.ephemeralSecretKey, testing.encapsulationRandomness, suite);

    if (fixed === null) {
      throw new StealthError('no-valid-offset', 'H(ss) failed its range check for the supplied randomness');
    }

    return fixed;
  }

  for (let draw = 0; draw < MAX_DRAWS; draw++) {
    const generated = announceOnce(meta, randomScalar(), undefined, suite);

    if (generated !== null) {
      return generated;
    }
  }

  throw new StealthError('no-valid-offset', 'no usable randomness after repeated draws');
}

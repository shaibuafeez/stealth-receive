import { describe, expect, it } from 'vitest';

import { bytes as abiBytes, encodeArguments } from '../../src/pq/abi.js';
import { fromHex, toHex } from '../../src/pq/bytes.js';
import { ANNOUNCEMENT_TOPIC, createPqReceiver, generateHybridKeys, prepareHybridPayment, scanHybridLogs, scanPqLogs } from '../../src/pq/index.js';

// TASKS.md T3: malformed scheme 3 logs fed through the batch scanners are skipped, never thrown, and a valid
// payment in the same batch is still found. Single-announcement cases (V3-15, V3-18) live in scanner.test.ts.

const SIG = `0x${'ab'.repeat(64)}1b`;
const word = (hex: string): string => '0x' + hex.replace(/^0x/, '').toLowerCase().padStart(64, '0');
const keys = generateHybridKeys({ signature: SIG });

type Log = { topics: string[]; data: string; blockNumber: string; transactionHash: string; logIndex: string };

function log(stealthAddress: string, data: string, index: number, schemeTopic = word('3')): Log {
  return { topics: [ANNOUNCEMENT_TOPIC, schemeTopic, word(stealthAddress), word('0xcafe')], data, blockNumber: '0x64', transactionHash: word(`64${index}`), logIndex: `0x${index.toString(16)}` };
}

const encode = (epk: Uint8Array, metadata: Uint8Array): string => toHex(encodeArguments([abiBytes(epk), abiBytes(metadata)]));

const good = prepareHybridPayment({ recipient: keys.pq.metaAddress, amountWei: 10n ** 16n });
const epk = fromHex(good.ephemeralPubKey);
const metadata = fromHex(good.metadata);
const goodLog = log(good.stealthAddress, encode(epk, metadata), 0);

const flip = (b: Uint8Array, i: number, v: number): Uint8Array => {
  const c = b.slice();
  c[i] = v;
  return c;
};

// Each case keeps the honest stealth address, so only the malformed part can make it a skip.
const CASES: [string, Log][] = [
  ['epk one byte short (1120)', log(good.stealthAddress, encode(epk.slice(0, 1120), metadata), 1)],
  ['epk one byte long (1122)', log(good.stealthAddress, encode(Uint8Array.from([...epk, 0]), metadata), 1)],
  ['epk only the secp256k1 part (33)', log(good.stealthAddress, encode(epk.slice(0, 33), metadata), 1)],
  ['epk empty', log(good.stealthAddress, encode(new Uint8Array(0), metadata), 1)],
  ['epk point tag 0x05', log(good.stealthAddress, encode(flip(epk, 0, 0x05), metadata), 1)],
  ['epk point x off the curve', log(good.stealthAddress, encode(flip(flip(epk, 1, 0xff), 2, 0xff), metadata), 1)],
  ['ML-KEM ciphertext truncated (epk 33 + 500)', log(good.stealthAddress, encode(epk.slice(0, 533), metadata), 1)],
  ['ML-KEM ciphertext modified', log(good.stealthAddress, encode(flip(epk, 600, epk[600]! ^ 1), metadata), 1)],
  ['metadata empty', log(good.stealthAddress, encode(epk, new Uint8Array(0)), 1)],
  ['data odd-length hex', log(good.stealthAddress, encode(epk, metadata).slice(0, -1), 1)],
  ['data not hex', log(good.stealthAddress, '0xzz' + encode(epk, metadata).slice(4), 1)],
  ['data empty', log(good.stealthAddress, '0x', 1)],
  ['data cut inside the epk bytes', log(good.stealthAddress, encode(epk, metadata).slice(0, 2 + 2 * 600), 1)],
  ['data with an offset past the end', log(good.stealthAddress, '0x' + word('ffff').slice(2) + encode(epk, metadata).slice(66), 1)],
  ['schemeId topic not hex', log(good.stealthAddress, encode(epk, metadata), 1, '0xnothex')],
];

describe('T3: malformed scheme 3 logs in the batch scanners', () => {
  it('the honest log alone is found by both scanners', () => {
    expect(scanPqLogs([goodLog], createPqReceiver(keys.pq)).map((p) => p.stealthAddress.toLowerCase())).toEqual([good.stealthAddress.toLowerCase()]);
    expect(scanHybridLogs([goodLog], { pq: createPqReceiver(keys.pq), classic: keys.classic! }).map((p) => p.stealthAddress.toLowerCase())).toEqual([good.stealthAddress.toLowerCase()]);
  });

  for (const [name, bad] of CASES) {
    it(`scanPqLogs skips: ${name}`, () => {
      // Malformed log first, so a throw or a false match would show before the honest one.
      const found = scanPqLogs([bad, goodLog], createPqReceiver(keys.pq));
      expect(found.map((p) => [p.stealthAddress.toLowerCase(), p.logIndex])).toEqual([[good.stealthAddress.toLowerCase(), 0]]);
    });

    it(`scanHybridLogs skips: ${name}`, () => {
      const found = scanHybridLogs([bad, goodLog], { pq: createPqReceiver(keys.pq), classic: keys.classic! });
      expect(found.map((p) => [p.schemeId, p.stealthAddress.toLowerCase()])).toEqual([[3, good.stealthAddress.toLowerCase()]]);
    });
  }
});

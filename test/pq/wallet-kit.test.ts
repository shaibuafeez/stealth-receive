import { secp256k1 } from '@noble/curves/secp256k1';
import { keccak_256 } from '@noble/hashes/sha3';
import { describe, expect, it } from 'vitest';

import { COMMITMENTS_SEPOLIA, buildCommitKeysTx } from '../../src/commitments.js';
import { KNOWN_POISONING_DELEGATES } from '../../src/poisoning.js';
import { bytes as abiBytes, encodeArguments } from '../../src/pq/abi.js';
import { fromHex, toHex } from '../../src/pq/bytes.js';
import {
  ANNOUNCEMENT_TOPIC,
  KEY_DERIVATION_MESSAGE,
  REGISTRY,
  createStealthWalletKit,
  generatePqKeys,
  memoryStorage,
  preparePqPayment,
  StealthError,
} from '../../src/pq/index.js';

const SIG = `0x${'ab'.repeat(64)}1b`;
const ACCOUNT = '0x1111111111111111111111111111111111111111';
const FRESH = '0x2222222222222222222222222222222222222222';
const POISONED = '0x3333333333333333333333333333333333333333';
const ours = generatePqKeys({ signature: SIG });
const theirs = generatePqKeys({ master: `0x${'0c'.repeat(32)}` });
const word = (hex: string): string => '0x' + hex.replace(/^0x/, '').toLowerCase().padStart(64, '0');
const addressOfKey = (sk: string): string => toHex(keccak_256(secp256k1.getPublicKey(fromHex(sk), false).slice(1)).slice(12));

type Log = { topics: string[]; data: string; blockNumber: string; transactionHash: string; logIndex: string };

/** A tiny chain: announcement logs by block, balances, code, and a node that refuses ranges over 1000 blocks. */
function chain() {
  const logs: Log[] = [];
  const balances = new Map<string, bigint>([[ACCOUNT, 10n ** 18n]]);
  const code = new Map<string, string>([[POISONED, `0xef0100${KNOWN_POISONING_DELEGATES[0]!.slice(2)}`]]);
  let head = 20_000;
  const calls: string[] = [];

  const pay = (meta: string, amountWei: bigint, block: number) => {
    const p = preparePqPayment({ metaAddress: meta, amountWei });
    logs.push({
      topics: [ANNOUNCEMENT_TOPIC, word('3'), word(p.stealthAddress), word('0xcafe')],
      data: toHex(encodeArguments([abiBytes(fromHex(p.ephemeralPubKey)), abiBytes(fromHex(p.metadata))])),
      blockNumber: `0x${block.toString(16)}`,
      transactionHash: word(`${block.toString(16)}${logs.length}`),
      logIndex: '0x0',
    });
    balances.set(p.stealthAddress.toLowerCase(), amountWei);
    head = Math.max(head, block);

    return p;
  };

  const provider = {
    async request({ method, params = [] }: { method: string; params?: unknown[] }): Promise<unknown> {
      calls.push(method);
      switch (method) {
        case 'eth_blockNumber':
          return `0x${head.toString(16)}`;
        case 'eth_getLogs': {
          const f = params[0] as { fromBlock: string; toBlock: string; topics: (string | string[] | null)[] };
          const from = Number(f.fromBlock);
          const to = f.toBlock === 'latest' ? head : Number(f.toBlock);
          if (to - from + 1 > 1000) throw Object.assign(new Error('query exceeds max block range 1000'), { code: -32600 });
          return logs.filter((l) => Number(l.blockNumber) >= from && Number(l.blockNumber) <= to && f.topics.every((t: string | string[] | null, i: number) => t === null || (Array.isArray(t) ? t : [t]).some((x) => l.topics[i]?.toLowerCase() === x.toLowerCase())));
        }
        case 'eth_getBalance':
          return `0x${(balances.get(String(params[0]).toLowerCase()) ?? 0n).toString(16)}`;
        case 'eth_getCode':
          return code.get(String(params[0]).toLowerCase()) ?? '0x';
        case 'eth_gasPrice':
          return '0x3b9aca00';
        case 'eth_estimateGas': {
          const to = String((params[0] as { to: string }).to).toLowerCase();
          // Glamsterdam: a first transfer to a never-used address pays for the new account.
          return balances.has(to) || code.has(to) ? '0x5208' : `0x${(204_600).toString(16)}`;
        }
        default:
          throw new Error(`unexpected ${method}`);
      }
    },
  };

  return { provider, pay, logs, calls, setHead: (h: number) => (head = h) };
}

describe('wallet kit: one-day ERC-8441 receive integration', () => {
  it('unlock derives the keys from one signature and returns the registration tx', () => {
    const c = chain();
    const kit = createStealthWalletKit({ provider: c.provider, storage: memoryStorage(), account: ACCOUNT, startBlock: 10_000 });

    expect(kit.keyRequest().message).toBe(KEY_DERIVATION_MESSAGE);
    expect(kit.locked).toBe(true);
    const u = kit.unlock(SIG);
    expect(kit.locked).toBe(false);
    expect(u.metaAddress).toBe(ours.metaAddress);
    expect(u.metaUri.startsWith('st:eth:0x')).toBe(true);
    expect(u.registerTx.to).toBe(REGISTRY);
    expect(u.registerTx.data.length).toBeGreaterThan(2 + 2 * 1250);
    expect(u.commitTx).toBeNull();

    const withCommit = createStealthWalletKit({ provider: c.provider, storage: memoryStorage(), account: ACCOUNT, startBlock: 0, commitmentsRegistry: COMMITMENTS_SEPOLIA });
    const w = withCommit.unlock(SIG);
    expect(w.commitTx).toEqual(buildCommitKeysTx({ registry: COMMITMENTS_SEPOLIA, meta: ours.metaAddress }));
  });

  it('sync finds our payments among others, halves refused ranges, persists only public data', async () => {
    const c = chain();
    const mine = [c.pay(ours.metaAddress, 10n ** 16n, 10_050), c.pay(ours.metaAddress, 3n * 10n ** 15n, 14_000), c.pay(ours.metaAddress, 10n ** 15n, 19_999)];
    c.pay(theirs.metaAddress, 10n ** 16n, 12_000);
    c.pay(theirs.metaAddress, 10n ** 16n, 19_000);
    const storage = memoryStorage();
    const kit = createStealthWalletKit({ provider: c.provider, storage, account: ACCOUNT, startBlock: 10_000 });

    kit.unlock(SIG);
    const r = await kit.sync();

    expect(r.newPayments.map((p) => p.stealthAddress.toLowerCase())).toEqual(mine.map((p) => p.stealthAddress.toLowerCase()));
    expect(r.newPayments.map((p) => p.amountWei)).toEqual(['10000000000000000', '3000000000000000', '1000000000000000']);
    expect(r.newPayments[1]!.blockNumber).toBe(14_000);
    expect(r.label.spending).toBe('ecdsa');
    expect(r.scannedTo).toBe(20_000);

    const dump = JSON.stringify(storage.dump()).toLowerCase();
    expect(Number(Object.entries(storage.dump()).find(([k]) => k.endsWith(':page'))![1])).toBeLessThanOrEqual(1000);
    for (const secret of [ours.masterKey, ours.trackingKey]) expect(dump.includes(secret.slice(2).toLowerCase())).toBe(false);
    expect(dump.includes('stealthprivatekey')).toBe(false);
  });

  it('a second session resumes from the cursor and returns only what is new', async () => {
    const c = chain();
    c.pay(ours.metaAddress, 10n ** 16n, 10_500);
    const storage = memoryStorage();
    const a = createStealthWalletKit({ provider: c.provider, storage, account: ACCOUNT, startBlock: 10_000 });

    a.unlock(SIG);
    expect((await a.sync()).newPayments).toHaveLength(1);
    a.lock();

    const late = c.pay(ours.metaAddress, 2n * 10n ** 16n, 20_400);
    const b = createStealthWalletKit({ provider: c.provider, storage, account: ACCOUNT, startBlock: 10_000 });
    b.unlock(SIG);
    const r = await b.sync();

    expect(r.scannedFrom).toBe(20_001);
    expect(r.newPayments.map((p) => p.stealthAddress)).toEqual([late.stealthAddress]);
    expect(await b.payments()).toHaveLength(2);
  });

  it('prepareSweep returns the one-time key and an unsigned tx with estimated gas, never a flat 21000', async () => {
    const c = chain();
    const p = c.pay(ours.metaAddress, 10n ** 16n, 10_100);
    const kit = createStealthWalletKit({ provider: c.provider, storage: memoryStorage(), account: ACCOUNT, startBlock: 10_000 });

    kit.unlock(SIG);
    const [found] = (await kit.sync()).newPayments;
    await expect(kit.prepareSweep(found!, {} as never)).rejects.toThrow(/explicit destination/);
    await expect(kit.prepareSweep(found!, { to: ACCOUNT })).rejects.toThrow('H1/H3');
    const toAccount = await kit.prepareSweep(found!, { to: ACCOUNT, allowRegistrant: true });
    expect(toAccount.privacyWarnings.length).toBeGreaterThan(0);

    expect(addressOfKey(toAccount.privateKey)).toBe(p.stealthAddress.toLowerCase());
    expect(toAccount.tx.from.toLowerCase()).toBe(p.stealthAddress.toLowerCase());
    expect(toAccount.tx.to).toBe(ACCOUNT);
    expect(BigInt(toAccount.tx.gas)).toBe(21_000n);
    expect(BigInt(toAccount.tx.value) + 21_000n * BigInt(toAccount.tx.maxFeePerGas)).toBe(10n ** 16n);
    expect(toAccount.destination.warning).toBeNull();

    const toFresh = await kit.prepareSweep(found!, { to: FRESH });
    expect(BigInt(toFresh.tx.gas)).toBe(204_600n);
    expect(BigInt(toFresh.tx.value) + 204_600n * BigInt(toFresh.tx.maxFeePerGas)).toBe(10n ** 16n);
  });

  it('prepareSweep warns about a poisoned EIP-7702 destination', async () => {
    const c = chain();
    c.pay(ours.metaAddress, 10n ** 16n, 10_100);
    const kit = createStealthWalletKit({ provider: c.provider, storage: memoryStorage(), account: ACCOUNT, startBlock: 10_000 });

    kit.unlock(SIG);
    const [found] = (await kit.sync()).newPayments;
    const s = await kit.prepareSweep(found!, { to: POISONED });

    expect(s.destination.knownPoisoning).toBe(true);
    expect(s.destination.warning).not.toBeNull();
  });

  it('refuses to sweep an address that is not ours, or a balance below the fee', async () => {
    const c = chain();
    const other = c.pay(theirs.metaAddress, 10n ** 16n, 10_100);
    const dust = c.pay(ours.metaAddress, 1000n, 10_200);
    const kit = createStealthWalletKit({ provider: c.provider, storage: memoryStorage(), account: ACCOUNT, startBlock: 10_000 });

    kit.unlock(SIG);
    await kit.sync();
    await expect(kit.prepareSweep({ stealthAddress: other.stealthAddress }, { to: FRESH })).rejects.toThrow(/sync first/);
    await expect(kit.prepareSweep({ stealthAddress: other.stealthAddress, blockNumber: 10_100 }, { to: FRESH })).rejects.toThrow(StealthError);
    await expect(kit.prepareSweep({ stealthAddress: dust.stealthAddress }, { to: FRESH })).rejects.toThrow(/does not cover the fee/);
  });

  it('lock() zero-fills the keys; sync and sweep need unlock again; reads never sign or send', async () => {
    const c = chain();
    c.pay(ours.metaAddress, 10n ** 16n, 10_100);
    const kit = createStealthWalletKit({ provider: c.provider, storage: memoryStorage(), account: ACCOUNT, startBlock: 10_000 });

    kit.unlock(SIG);
    await kit.sync();
    kit.lock();
    expect(kit.locked).toBe(true);
    await expect(kit.sync()).rejects.toThrow(/locked/);
    await expect(kit.prepareSweep({ stealthAddress: ACCOUNT, blockNumber: 10_100 }, { to: FRESH })).rejects.toThrow(/locked/);
    kit.unlock(SIG);
    expect((await kit.payments()).length).toBe(1);
    expect(c.calls.some((m) => /send|sign/i.test(m))).toBe(false);
  });

  it('prepareSend pays someone else without unlocking', () => {
    const kit = createStealthWalletKit({ provider: chain().provider, storage: memoryStorage(), account: ACCOUNT, startBlock: 0 });
    const p = kit.prepareSend({ metaAddress: theirs.metaUri, amountWei: 5n * 10n ** 15n });

    expect(p.sendTx.value).toBe('0x11c37937e08000');
    expect(p.announceTx.data.length).toBeGreaterThan(2 + 2 * 1121);
  });
});

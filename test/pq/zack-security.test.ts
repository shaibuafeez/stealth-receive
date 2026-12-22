import { describe, expect, it } from 'vitest';
import { generateStealthKeys } from '../../src/index.js';
import { scanPayLink, PayLinkScanError } from '../../src/scanpaylink.js';
import { bytes as abiBytes, encodeArguments } from '../../src/pq/abi.js';
import { fromHex, toHex } from '../../src/pq/bytes.js';
import {
  ANNOUNCEMENT_TOPIC,
  createStealthWalletKit,
  generatePqKeys,
  memoryStorage,
  preparePqPayment,
  StealthError,
} from '../../src/pq/index.js';

const SIG = `0x${'ab'.repeat(64)}1b`;
const ACCOUNT = '0x1111111111111111111111111111111111111111';
const FRESH = '0x2222222222222222222222222222222222222222';
const PAYER = '0x4444444444444444444444444444444444444444';
const ours = generatePqKeys({ signature: SIG });
const word = (hex: string): string => '0x' + hex.replace(/^0x/, '').toLowerCase().padStart(64, '0');

describe('ZACK security regressions (Findings 1, 2, 6)', () => {
  it('Finding 2: scanPayLink throws PayLinkScanError on null / "null" eth_getLogs and null eth_blockNumber without advancing cursor', async () => {
    const keys = generateStealthKeys();

    for (const badLogs of [null, undefined, 'null', {}, { error: 'pruned' }]) {
      const rpc = async ({ method }: { method: string }) => {
        if (method === 'eth_blockNumber') return '0x64';
        if (method === 'eth_getLogs') return badLogs;
        throw new Error('unexpected ' + method);
      };
      await expect(scanPayLink('eth', keys, rpc, { fromBlock: 50 })).rejects.toBeInstanceOf(PayLinkScanError);
    }

    const nullHeadRpc = async ({ method }: { method: string }) => {
      if (method === 'eth_blockNumber') return null;
      return [];
    };
    await expect(scanPayLink('eth', keys, nullHeadRpc, { fromBlock: 50 })).rejects.toBeInstanceOf(PayLinkScanError);
  });

  it('Finding 2 (wallet-kit): sync() throws on string "null" or null eth_getLogs instead of advancing cursor', async () => {
    const storage = memoryStorage();
    const provider = {
      async request({ method }: { method: string }) {
        if (method === 'eth_chainId') return '0x1';
        if (method === 'eth_blockNumber') return '0x64';
        if (method === 'eth_getLogs') return 'null';
        throw new Error('unexpected ' + method);
      },
    };
    const kit = createStealthWalletKit({ provider, storage, account: ACCOUNT, startBlock: 50 });
    kit.unlock(SIG);
    await expect(kit.sync()).rejects.toBeInstanceOf(StealthError);
    expect(storage.dump()).toEqual({});
  });

  it('Finding 6: wallet-kit sync cursor and payments are bound to chainId and schemes', async () => {
    const storage = memoryStorage();
    const payAt = (block: number) => {
      const p = preparePqPayment({ metaAddress: ours.metaAddress, amountWei: 10n ** 16n });
      return {
        p,
        log: {
          topics: [ANNOUNCEMENT_TOPIC, word('3'), word(p.stealthAddress), word('0xcafe')],
          data: toHex(encodeArguments([abiBytes(fromHex(p.ephemeralPubKey)), abiBytes(fromHex(p.metadata))])),
          blockNumber: `0x${block.toString(16)}`,
          transactionHash: word(`${block.toString(16)}1`),
          logIndex: '0x0',
        },
      };
    };
    const pB = payAt(150);
    let activeChain = '0x1';
    const provider = {
      async request({ method, params = [] }: { method: string; params?: unknown[] }) {
        if (method === 'eth_chainId') return activeChain;
        if (method === 'eth_blockNumber') return activeChain === '0x1' ? '0x12c' : '0xc8'; // 300 on chain A, 200 on chain B
        if (method === 'eth_getLogs') {
          if (activeChain === '0x2105') {
            const f = params[0] as { fromBlock: string; toBlock: string };
            const from = Number(BigInt(f.fromBlock));
            const to = Number(BigInt(f.toBlock));
            return 150 >= from && 150 <= to ? [pB.log] : [];
          }
          return [];
        }
        throw new Error('unexpected ' + method);
      },
    };

    const kitA = createStealthWalletKit({ provider, storage, account: ACCOUNT, startBlock: 100 });
    kitA.unlock(SIG);
    const resA = await kitA.sync();
    expect(resA.scannedTo).toBe(300);

    // Switch network to Base (0x2105, head 200 < chain A cursor 301) sharing same storage & account
    activeChain = '0x2105';
    const kitB = createStealthWalletKit({ provider, storage, account: ACCOUNT, startBlock: 100 });
    kitB.unlock(SIG);
    const resB = await kitB.sync();
    expect(resB.scannedFrom).toBe(100);
    expect(resB.newPayments.map((x) => x.stealthAddress)).toEqual([pB.p.stealthAddress]);
  });

  it('Finding 1: prepareSweep requires explicit destination, blocks registrant by default, and emits H1/H2/H3 warnings', async () => {
    const p = preparePqPayment({ metaAddress: ours.metaAddress, amountWei: 10n ** 16n });
    const log = {
      topics: [ANNOUNCEMENT_TOPIC, word('3'), word(p.stealthAddress), word('0xcafe')],
      data: toHex(encodeArguments([abiBytes(fromHex(p.ephemeralPubKey)), abiBytes(fromHex(p.metadata))])),
      blockNumber: '0x64',
      transactionHash: word('641'),
      logIndex: '0x0',
    };
    const provider = {
      async request({ method }: { method: string }) {
        if (method === 'eth_chainId') return '0x1';
        if (method === 'eth_blockNumber') return '0x64';
        if (method === 'eth_getLogs') return [log];
        if (method === 'eth_getCode') return '0x';
        if (method === 'eth_getBalance') return `0x${(10n ** 16n).toString(16)}`;
        if (method === 'eth_gasPrice') return '0x3b9aca00';
        if (method === 'eth_estimateGas') return '0x5208';
        throw new Error('unexpected ' + method);
      },
    };
    const kit = createStealthWalletKit({ provider, storage: memoryStorage(), account: ACCOUNT, startBlock: 100 });
    kit.unlock(SIG);
    const [found] = (await kit.sync()).newPayments;

    await expect(kit.prepareSweep(found!, undefined as never)).rejects.toThrow(/explicit destination/);
    await expect(kit.prepareSweep(found!, { to: ACCOUNT })).rejects.toThrow('H1/H3');

    const warnedReg = await kit.prepareSweep(found!, { to: ACCOUNT, allowRegistrant: true });
    expect(warnedReg.privacyWarnings.some((w) => w.includes('H1/H3'))).toBe(true);

    const warnedPayer = await kit.prepareSweep(found!, { to: PAYER, payer: PAYER });
    expect(warnedPayer.privacyWarnings.some((w) => w.includes('H2'))).toBe(true);

    const clean = await kit.prepareSweep(found!, { to: FRESH, payer: PAYER });
    expect(clean.privacyWarnings).toEqual([]);
  });
});

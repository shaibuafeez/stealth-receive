import { encodeRegisterKeys } from '../../src/pq/contracts.js';
import { secp256k1 } from '@noble/curves/secp256k1';
import { keccak_256 } from '@noble/hashes/sha3';
import { describe, expect, it } from 'vitest';

import { encodeRegisterKeys as encodeRegisterKeys1 } from '../../src/announce.js';
import { COMMITMENTS_SEPOLIA } from '../../src/commitments.js';
import { parseHex } from '../../src/hex.js';
import { bytes as abiBytes, encodeArguments } from '../../src/pq/abi.js';
import { fromHex, toHex } from '../../src/pq/bytes.js';
import {
  ANNOUNCEMENT_TOPIC,
  CLASSICAL_ONLY_NOTE,
  REGISTRY,
  buildHybridRegistration,
  classicKeysFromMaster,
  createStealthWalletKit,
  generateHybridKeys,
  generatePqKeys,
  hybridAnnouncementLogFilter,
  memoryStorage,
  migrateToHybrid,
  prepareHybridPayment,
  prepareHybridPaymentTo,
  readRegistryEntry,
  recipientFromMetaAddress,
  resolveRecipient,
  scanHybridLogs,
  schemeOfMetaAddress,
  StealthError,
  createPqReceiver,
} from '../../src/pq/index.js';
import { preparePayment } from '../../src/announce.js';
import { generateStealthKeys } from '../../src/meta.js';

const SIG = `0x${'ab'.repeat(64)}1b`;
const ACCOUNT = '0x1111111111111111111111111111111111111111';
const BOB = '0x4444444444444444444444444444444444444444';
const word = (hex: string): string => '0x' + hex.replace(/^0x/, '').toLowerCase().padStart(64, '0');
const addressOfKey = (sk: string): string => toHex(keccak_256(secp256k1.getPublicKey(parseHex(sk), false).slice(1)).slice(12)).toLowerCase();

type Log = { topics: string[]; data: string; blockNumber: string; transactionHash: string; logIndex: string };

/** One announcement log. `epk` and `metadata` are hex. */
function announcementLog(schemeId: number, stealthAddress: string, epk: string, metadata: string, block = 100, index = 0): Log {
  return {
    topics: [ANNOUNCEMENT_TOPIC, word(schemeId.toString(16)), word(stealthAddress), word('0xcafe')],
    data: toHex(encodeArguments([abiBytes(fromHex(epk)), abiBytes(fromHex(metadata))])),
    blockNumber: `0x${block.toString(16)}`,
    transactionHash: word(`${block.toString(16)}${index}`),
    logIndex: `0x${index.toString(16)}`,
  };
}

function pay(meta: string, amountWei: bigint, block = 100, index = 0): { log: Log; address: string; schemeId: 1 | 3 } {
  const p = prepareHybridPayment({ recipient: meta, amountWei });
  const log = announcementLog(p.schemeId, p.stealthAddress, p.ephemeralPubKey, p.metadata, block, index);

  return { log, address: p.stealthAddress.toLowerCase(), schemeId: p.schemeId };
}

/** A tiny chain: ERC-6538 entries, an ERC-8441 commitments contract, announcement logs, balances. */
function chain() {
  const entries = new Map<string, Uint8Array>(); // `${registrant}:${schemeId}`
  const commitments = new Map<string, string>();
  const logs: Log[] = [];
  const balances = new Map<string, bigint>([[ACCOUNT, 10n ** 18n]]);
  let head = 20_000;
  const calls: { method: string; params: unknown[] }[] = [];

  const provider = {
    async request({ method, params = [] }: { method: string; params?: unknown[] }): Promise<unknown> {
      calls.push({ method, params });
      switch (method) {
        case 'eth_blockNumber':
          return `0x${head.toString(16)}`;
        case 'eth_call': {
          const { to, data } = params[0] as { to: string; data: string };
          const registrant = `0x${data.slice(10 + 24, 10 + 64)}`.toLowerCase();
          const schemeId = Number(BigInt(`0x${data.slice(10 + 64, 10 + 128)}`));

          if (to.toLowerCase() === REGISTRY.toLowerCase()) {
            const value = entries.get(`${registrant}:${schemeId}`) ?? new Uint8Array();

            return toHex(encodeArguments([abiBytes(value)]));
          }

          return commitments.get(`${registrant}:${schemeId}`) ?? `0x${'00'.repeat(32)}`;
        }
        case 'eth_getLogs': {
          const f = params[0] as { fromBlock: string; toBlock: string; topics: (string | string[] | null)[] };
          const from = Number(f.fromBlock);
          const to = f.toBlock === 'latest' ? head : Number(f.toBlock);

          return logs.filter(
            (l) =>
              Number(l.blockNumber) >= from &&
              Number(l.blockNumber) <= to &&
              f.topics.every((t, i) => t === null || (Array.isArray(t) ? t : [t]).some((x) => l.topics[i]?.toLowerCase() === x.toLowerCase())),
          );
        }
        case 'eth_getBalance':
          return `0x${(balances.get(String(params[0]).toLowerCase()) ?? 0n).toString(16)}`;
        case 'eth_getCode':
          return '0x';
        case 'eth_gasPrice':
          return '0x3b9aca00';
        case 'eth_estimateGas':
          return '0x5208';
        default:
          throw new Error(`unexpected ${method}`);
      }
    },
  };

  return {
    provider,
    entries,
    commitments,
    logs,
    calls,
    balances,
    setHead: (h: number) => (head = h),
    register: (registrant: string, schemeId: number, value: string | Uint8Array) => entries.set(`${registrant.toLowerCase()}:${schemeId}`, typeof value === 'string' ? fromHex(value) : value),
  };
}

describe('hybrid keys', () => {
  it('derives scheme 3 and scheme 1 keys from one signature, deterministically and independently', () => {
    const a = generateHybridKeys({ signature: SIG });
    const b = generateHybridKeys({ signature: SIG });

    expect(a.pq.metaAddress).toBe(generatePqKeys({ signature: SIG }).metaAddress);
    expect(a.classic).not.toBeNull();
    expect(b.classic!.metaAddress).toBe(a.classic!.metaAddress);
    expect(a.classic!.metaAddress.length).toBe(2 + 132);
    // The scheme 1 keys are not the scheme 3 secp256k1 keys: separate HKDF salt.
    expect(a.pq.metaAddress.slice(2, 68)).not.toBe(a.classic!.PSpend.slice(2));
    expect(a.classic!.pSpend).not.toBe(a.classic!.pView);
    expect(generateHybridKeys({ signature: `0x${'cd'.repeat(64)}1b` }).classic!.metaAddress).not.toBe(a.classic!.metaAddress);
  });

  it('classicKeysFromMaster needs 32 bytes and matches generateHybridKeys with a master', () => {
    const master = `0x${'0c'.repeat(32)}`;

    expect(() => classicKeysFromMaster('0x00')).toThrow(StealthError);
    expect(generateHybridKeys({ master }).classic!.metaAddress).toBe(classicKeysFromMaster(master).metaAddress);
  });

  it('keeps an existing user\'s scheme 1 keys, or skips scheme 1 on request', () => {
    const old = generateStealthKeys();
    const kept = generateHybridKeys({ signature: SIG, classic: { pSpend: old.pSpend, pView: old.pView } });

    expect(kept.classic!.metaAddress).toBe(old.metaAddress);
    expect(generateHybridKeys({ signature: SIG, classic: false }).classic).toBeNull();
  });

  it('random generation returns a seed to back up, and both key sets', () => {
    const r = generateHybridKeys();

    expect(r.seed).toMatch(/^0x[0-9a-f]{256}$/);
    expect(r.classic).not.toBeNull();
  });
});

describe('hybrid scan', () => {
  const keys = generateHybridKeys({ signature: SIG });
  const stranger = generateHybridKeys({ signature: `0x${'ee'.repeat(64)}1b` });

  it('log filter: one request covers both schemes, or one scheme', () => {
    const both = hybridAnnouncementLogFilter({ fromBlock: 5, toBlock: 9 });

    expect(both.topics[0]).toBe(ANNOUNCEMENT_TOPIC);
    expect(both.topics[1]).toEqual([word('3'), word('1')]);
    expect(both.fromBlock).toBe('0x5');
    expect(hybridAnnouncementLogFilter({ fromBlock: 'earliest', schemes: [3] }).topics[1]).toBe(word('3'));
    expect(() => hybridAnnouncementLogFilter({ fromBlock: 0, schemes: [] })).toThrow(StealthError);
  });

  it('finds scheme 3 and scheme 1 payments in one pass and nothing for a stranger', () => {
    const p3 = pay(keys.pq.metaAddress, 10n ** 16n, 100, 0);
    const p1 = pay(keys.classic!.metaAddress, 2n * 10n ** 15n, 101, 1);
    const other = pay(stranger.pq.metaAddress, 1n, 102, 2);
    const logs = [p1.log, other.log, p3.log];
    const receiver = createPqReceiver(keys.pq);
    const found = scanHybridLogs(logs, { pq: receiver, classic: keys.classic! });

    expect(found.map((p) => [p.schemeId, p.stealthAddress.toLowerCase(), p.amountWei])).toEqual([
      [3, p3.address, 10n ** 16n],
      [1, p1.address, 2n * 10n ** 15n],
    ]);
    expect(found.map((p) => p.discovery)).toEqual(['post-quantum-hybrid', 'classical']);
    expect(found.every((p) => p.stealthPrivateKey === undefined)).toBe(true);
    // A stranger's keys find only their own payment, never ours.
    const strangerReceiver = createPqReceiver(stranger.pq);

    expect(scanHybridLogs(logs, { pq: strangerReceiver, classic: stranger.classic! }).map((p) => p.stealthAddress.toLowerCase())).toEqual([other.address]);
    strangerReceiver.close();
    receiver.close();
  });

  it('withKeys returns one-time keys that control each address, under both schemes', () => {
    const p3 = pay(keys.pq.metaAddress, 5n, 100, 0);
    const p1 = pay(keys.classic!.metaAddress, 6n, 101, 1);
    const receiver = createPqReceiver(keys.pq);
    const found = scanHybridLogs([p3.log, p1.log], { pq: receiver, classic: keys.classic! }, { withKeys: true });

    expect(found).toHaveLength(2);
    for (const f of found) expect(addressOfKey(f.stealthPrivateKey!)).toBe(f.stealthAddress.toLowerCase());
    receiver.close();
  });

  it('a repeated announcement is one payment per scheme, and a scheme the caller did not ask for is skipped', () => {
    const p3 = pay(keys.pq.metaAddress, 5n, 100, 0);
    const p1 = pay(keys.classic!.metaAddress, 6n, 101, 1);
    const dup3 = { ...p3.log, logIndex: '0x9' };
    const dup1 = { ...p1.log, logIndex: '0x9' };
    const receiver = createPqReceiver(keys.pq);

    expect(scanHybridLogs([p3.log, dup3, p1.log, dup1], { pq: receiver, classic: keys.classic! })).toHaveLength(2);
    expect(scanHybridLogs([p3.log, p1.log], { classic: keys.classic! }).map((p) => p.schemeId)).toEqual([1]);
    expect(scanHybridLogs([p3.log, p1.log], { pq: receiver }).map((p) => p.schemeId)).toEqual([3]);
    receiver.close();
  });

  it('malformed or foreign logs are skipped, never thrown', () => {
    const p3 = pay(keys.pq.metaAddress, 5n, 100, 0);
    const bad = [
      { topics: [], data: '0x' },
      { topics: [ANNOUNCEMENT_TOPIC, word('9'), word('1'), word('2')], data: p3.log.data },
      { ...p3.log, data: '0x1234' },
      announcementLog(3, p3.address, '0x' + '11'.repeat(33), '0x00'),
      announcementLog(1, p3.address, '0x' + '11'.repeat(1121), '0x00'),
    ];
    const receiver = createPqReceiver(keys.pq);

    expect(scanHybridLogs(bad, { pq: receiver, classic: keys.classic! })).toEqual([]);
    receiver.close();
  });
});

describe('payer: pick the scheme from the registry', () => {
  const bob = generateHybridKeys({ master: `0x${'0b'.repeat(32)}` });

  it('scheme of a meta-address: 1250 bytes is 3, 66 bytes is 1, anything else throws', () => {
    expect(schemeOfMetaAddress(bob.pq.metaAddress)).toBe(3);
    expect(schemeOfMetaAddress(bob.pq.metaUri)).toBe(3);
    expect(schemeOfMetaAddress(bob.classic!.metaAddress)).toBe(1);
    expect(schemeOfMetaAddress(`st:eth:${bob.classic!.metaAddress}`)).toBe(1);
    expect(() => schemeOfMetaAddress('0x1234')).toThrow(StealthError);
    expect(() => recipientFromMetaAddress(`0x02${'11'.repeat(32)}02${'22'.repeat(32)}`)).toThrow();
  });

  it('scheme 3 when registered, even next to scheme 1', async () => {
    const c = chain();

    c.register(BOB, 3, bob.pq.metaAddress);
    c.register(BOB, 1, bob.classic!.metaAddress);
    const r = await resolveRecipient(c.provider, { registrant: BOB });

    expect(r).toMatchObject({ schemeId: 3, source: 'registry', fellBack: false, reason: null, metaAddress: bob.pq.metaAddress });
    const p = await prepareHybridPaymentTo(c.provider, { registrant: BOB, amountWei: 10n ** 15n });

    expect(p!.schemeId).toBe(3);
    expect(p!.discovery).toBe('post-quantum-hybrid');
    expect(p!.note).toBeNull();
    expect(p!.announceTx.to).toBe('0x55649E01B5Df198D18D95b5cc5051630cfD45564');
    expect(p!.ephemeralPubKey.length).toBe(2 + 1121 * 2);
    // announce(uint256 schemeId, ...): the first argument is 3
    expect(BigInt('0x' + p!.announceTx.data.slice(10, 74))).toBe(3n);
    expect(p!.sendTx.to.toLowerCase()).toBe(p!.stealthAddress.toLowerCase());
  });

  it('falls back to scheme 1 when scheme 3 is missing, cleared (empty) or malformed, and says why', async () => {
    const missing = chain();

    missing.register(BOB, 1, bob.classic!.metaAddress);
    const m = await resolveRecipient(missing.provider, { registrant: BOB });

    expect(m).toMatchObject({ schemeId: 1, fellBack: true, reason: 'no scheme 3 key registered' });

    const cleared = chain();

    cleared.register(BOB, 3, new Uint8Array());
    cleared.register(BOB, 1, bob.classic!.metaAddress);
    expect((await resolveRecipient(cleared.provider, { registrant: BOB }))!.schemeId).toBe(1);

    const malformed = chain();
    const broken = fromHex(bob.pq.metaAddress);

    broken[0] = 0x05; // spending key with a bad point tag
    malformed.register(BOB, 3, broken);
    malformed.register(BOB, 1, bob.classic!.metaAddress);
    const mm = await resolveRecipient(malformed.provider, { registrant: BOB });

    expect(mm).toMatchObject({ schemeId: 1, fellBack: true, reason: 'the scheme 3 entry is malformed' });

    const p = await prepareHybridPaymentTo(malformed.provider, { registrant: BOB, amountWei: 10n ** 15n });

    expect(p).toMatchObject({ schemeId: 1, discovery: 'classical', note: CLASSICAL_ONLY_NOTE, fellBack: true });
    expect(p!.ephemeralPubKey.length).toBe(2 + 33 * 2);
    expect(BigInt('0x' + p!.announceTx.data.slice(10, 74))).toBe(1n);
  });

  it('null when the recipient registered nothing usable (nothing is guessed)', async () => {
    const c = chain();

    expect(await resolveRecipient(c.provider, { registrant: BOB })).toBeNull();
    expect(await prepareHybridPaymentTo(c.provider, { registrant: BOB, amountWei: 1n })).toBeNull();
    c.register(BOB, 1, `0x${'05'.repeat(66)}`);
    expect(await resolveRecipient(c.provider, { registrant: BOB })).toBeNull();
  });

  it('resolves scheme 3 from an ERC-8441 commitment when the registry has no entry', async () => {
    const c = chain();

    c.commitments.set(`${BOB.toLowerCase()}:3`, toHex(keccak_256(fromHex(bob.pq.metaAddress))));
    c.register(BOB, 1, bob.classic!.metaAddress);
    const r = await resolveRecipient(c.provider, { registrant: BOB, commitmentsRegistry: COMMITMENTS_SEPOLIA, commitmentBytes: bob.pq.metaAddress });

    expect(r).toMatchObject({ schemeId: 3, source: 'commitment', fellBack: false });

    // Wrong bytes for the commitment: never trusted, scheme 1 with the reason.
    const wrong = await resolveRecipient(c.provider, { registrant: BOB, commitmentsRegistry: COMMITMENTS_SEPOLIA, commitmentBytes: generatePqKeys({ master: `0x${'0d'.repeat(32)}` }).metaAddress });

    expect(wrong).toMatchObject({ schemeId: 1, fellBack: true });
    expect(wrong!.reason).toContain('commitment could not be resolved');
  });

  it('prepareHybridPayment takes a meta-address directly: the scheme follows the length', () => {
    expect(prepareHybridPayment({ recipient: bob.pq.metaUri, amountWei: 1n }).schemeId).toBe(3);
    const one = prepareHybridPayment({ recipient: `st:eth:${bob.classic!.metaAddress}`, amountWei: 1n });

    expect(one.schemeId).toBe(1);
    expect(one.fellBack).toBe(false);
    expect(() => prepareHybridPayment({ recipient: bob.pq.metaAddress, amountWei: 0n })).toThrow();
  });

  it('a scheme 1 payment made here equals the scheme 1 API (same address for the same ephemeral key)', () => {
    const eph = `0x${'07'.repeat(32)}`;
    const direct = preparePayment({ metaAddress: bob.classic!.metaAddress, amountWei: 5n, ephemeralPriv: eph });
    const viaHybrid = prepareHybridPayment({ recipient: recipientFromMetaAddress(bob.classic!.metaAddress), amountWei: 5n });

    expect(viaHybrid.sendTx.value).toBe(direct.sendTx.value);
    expect(viaHybrid.metadata.length).toBe(direct.metadata.length);
  });

  it('readRegistryEntry returns null for an empty entry', async () => {
    const c = chain();

    expect(await readRegistryEntry(c.provider, BOB, 3)).toBeNull();
    c.register(BOB, 1, bob.classic!.metaAddress);
    expect(toHex((await readRegistryEntry(c.provider, BOB, 1))!)).toBe(bob.classic!.metaAddress);
  });
});

describe('recipient: registration under both schemes', () => {
  it('scheme 1 first, then scheme 3 registerKeys, both to the canonical registry', () => {
    const k = generateHybridKeys({ signature: SIG });
    const txs = buildHybridRegistration({ pqMetaAddress: k.pq.metaAddress, classicMetaAddress: k.classic!.metaAddress });

    expect(txs.map((t) => [t.schemeId, t.kind, t.to])).toEqual([
      [1, 'registerKeys', REGISTRY],
      [3, 'registerKeys', REGISTRY],
    ]);
    expect(txs[0]!.data).toBe(encodeRegisterKeys1(k.classic!.metaAddress, 1));
    expect(BigInt('0x' + txs[1]!.data.slice(10, 74))).toBe(3n);
    expect(txs[1]!.data.length).toBeGreaterThan(2 + 2 * 1250);
  });

  it('commitKeys instead of registerKeys for scheme 3 when a commitments registry is set; scheme 3 only without classic', () => {
    const k = generateHybridKeys({ signature: SIG });
    const txs = buildHybridRegistration({ pqMetaAddress: k.pq.metaAddress, classicMetaAddress: k.classic!.metaAddress, commitmentsRegistry: COMMITMENTS_SEPOLIA });

    expect(txs.map((t) => [t.schemeId, t.kind])).toEqual([[1, 'registerKeys'], [3, 'commitKeys']]);
    expect(txs[1]!.to.toLowerCase()).toBe(COMMITMENTS_SEPOLIA.toLowerCase());
    expect(buildHybridRegistration({ pqMetaAddress: k.pq.metaAddress, classicMetaAddress: null })).toHaveLength(1);
    expect(() => buildHybridRegistration({ pqMetaAddress: '0x1234', commitmentsRegistry: COMMITMENTS_SEPOLIA })).toThrow();
  });
});

describe('migrateToHybrid: one call for an existing scheme 1 user', () => {
  const old = generateStealthKeys();

  it('new: returns the scheme 3 registration, keeps the scheme 1 entry, sends nothing itself', async () => {
    const c = chain();

    c.register(ACCOUNT, 1, old.metaAddress);
    const m = await migrateToHybrid(c.provider, { registrant: ACCOUNT, signature: SIG });

    expect(m.status).toBe('new');
    expect(m.pq.metaAddress).toBe(generatePqKeys({ signature: SIG }).metaAddress);
    expect(m.classicMetaAddress).toBe(old.metaAddress);
    expect(m.txs.map((t) => [t.schemeId, t.kind])).toEqual([[3, 'registerKeys']]);
    expect(m.notes[0]).toContain('Scheme 1 stays registered');
    expect(c.calls.every((x) => x.method === 'eth_call')).toBe(true);
  });

  it('idempotent: the same signature again is already-registered with no transactions', async () => {
    const c = chain();

    c.register(ACCOUNT, 1, old.metaAddress);
    c.register(ACCOUNT, 3, generatePqKeys({ signature: SIG }).metaAddress);
    const m = await migrateToHybrid(c.provider, { registrant: ACCOUNT, signature: SIG });

    expect(m.status).toBe('already-registered');
    expect(m.txs).toEqual([]);
  });

  it('replaces-existing warns when another scheme 3 key is registered', async () => {
    const c = chain();

    c.register(ACCOUNT, 3, generatePqKeys({ master: `0x${'0e'.repeat(32)}` }).metaAddress);
    const m = await migrateToHybrid(c.provider, { registrant: ACCOUNT, signature: SIG });

    expect(m.status).toBe('replaces-existing');
    expect(m.txs).toHaveLength(1);
    expect(m.notes.join(' ')).toContain('replaces it');
    expect(m.classicMetaAddress).toBeNull();
    expect(m.notes[0]).toContain('No scheme 1 entry');
  });

  it('commitments mode rotating off an existing ERC-6538 scheme 3 entry clears ERC-6538 first (Surprise R10)', async () => {
    const c = chain();
    const oldPq = generatePqKeys({ master: `0x${'0e'.repeat(32)}` });

    c.register(ACCOUNT, 3, oldPq.metaAddress);
    const m = await migrateToHybrid(c.provider, {
      registrant: ACCOUNT,
      signature: SIG,
      commitmentsRegistry: COMMITMENTS_SEPOLIA,
    });

    expect(m.status).toBe('replaces-existing');
    // Must clear the old ERC-6538 scheme-3 entry before committing the new key,
    // otherwise resolveRecipient returns the stale full ERC-6538 entry forever.
    expect(m.txs.map((t) => [t.schemeId, t.kind])).toEqual([
      [3, 'registerKeys'],
      [3, 'commitKeys'],
    ]);
    // Clearing tx encodes registerKeys(3, 0x)
    expect(m.txs[0]!.data).toBe(encodeRegisterKeys(new Uint8Array(0), 3));
    expect(m.txs[1]!.to.toLowerCase()).toBe(COMMITMENTS_SEPOLIA.toLowerCase());
  });

    it('commitments mode and random keys (seed to back up)', async () => {
    const c = chain();
    const m = await migrateToHybrid(c.provider, { registrant: ACCOUNT, commitmentsRegistry: COMMITMENTS_SEPOLIA });

    expect(m.seed).toMatch(/^0x[0-9a-f]{256}$/);
    expect(m.txs.map((t) => t.kind)).toEqual(['commitKeys']);
  });

  it('after migration payers pick scheme 3 and the old scheme 1 payments are still found', async () => {
    const c = chain();

    c.register(ACCOUNT, 1, old.metaAddress);
    const before = pay(old.metaAddress, 7n, 100, 0);
    const m = await migrateToHybrid(c.provider, { registrant: ACCOUNT, signature: SIG });

    c.register(ACCOUNT, 3, m.pq.metaAddress);
    const after = await prepareHybridPaymentTo(c.provider, { registrant: ACCOUNT, amountWei: 8n });

    expect(after!.schemeId).toBe(3);
    const receiver = createPqReceiver(m.pq);
    const found = scanHybridLogs(
      [before.log, announcementLog(3, after!.stealthAddress, after!.ephemeralPubKey, after!.metadata, 101, 1)],
      { pq: receiver, classic: { pSpend: old.pSpend, pView: old.pView, PSpend: old.PSpend } },
    );

    expect(found.map((p) => p.schemeId).sort()).toEqual([1, 3]);
    receiver.close();
  });
});

describe('wallet kit is hybrid by default', () => {
  it('unlock gives both meta-addresses and both registration transactions', () => {
    const c = chain();
    const kit = createStealthWalletKit({ provider: c.provider, storage: memoryStorage(), account: ACCOUNT, startBlock: 10_000 });
    const u = kit.unlock(SIG);
    const keys = generateHybridKeys({ signature: SIG });

    expect(u.metaAddress).toBe(keys.pq.metaAddress);
    expect(u.classicMetaAddress).toBe(keys.classic!.metaAddress);
    expect(u.registerTxs.map((t) => t.schemeId)).toEqual([1, 3]);
    expect(u.registerTx.to).toBe(REGISTRY);
    expect(u.registerTx.data).toBe(u.registerTxs[1]!.data);
  });

  it('schemes [3] keeps scheme 3 only; existing scheme 1 keys can be passed to unlock', () => {
    const c = chain();
    const only3 = createStealthWalletKit({ provider: c.provider, storage: memoryStorage(), account: ACCOUNT, startBlock: 0, schemes: [3] });
    const u3 = only3.unlock(SIG);

    expect(u3.classicMetaAddress).toBeNull();
    expect(u3.registerTxs.map((t) => t.schemeId)).toEqual([3]);

    const old = generateStealthKeys();
    const kit = createStealthWalletKit({ provider: c.provider, storage: memoryStorage(), account: ACCOUNT, startBlock: 0 });

    expect(kit.unlock(SIG, { classicKeys: { pSpend: old.pSpend, pView: old.pView } }).classicMetaAddress).toBe(old.metaAddress);
    expect(() => createStealthWalletKit({ provider: c.provider, storage: memoryStorage(), account: ACCOUNT, startBlock: 0, schemes: [] })).toThrow(StealthError);
  });

  it('sync finds scheme 3 and scheme 1 payments, and the sweep of each is signed by the right one-time key', async () => {
    const c = chain();
    const storage = memoryStorage();
    const kit = createStealthWalletKit({ provider: c.provider, storage, account: ACCOUNT, startBlock: 10_000, pageSize: 20_000 });
    const u = kit.unlock(SIG);
    const p3 = pay(u.metaAddress, 10n ** 16n, 10_050, 0);
    const p1 = pay(u.classicMetaAddress!, 3n * 10n ** 15n, 10_060, 1);
    const stranger = pay(generateHybridKeys({ master: `0x${'0f'.repeat(32)}` }).classic!.metaAddress, 1n, 10_070, 2);

    c.logs.push(p3.log, p1.log, stranger.log);
    c.balances.set(p3.address, 10n ** 16n);
    c.balances.set(p1.address, 3n * 10n ** 15n);
    const sync = await kit.sync();

    expect(sync.newPayments.map((p) => [p.schemeId, p.stealthAddress.toLowerCase()])).toEqual([[3, p3.address], [1, p1.address]]);
    expect(sync.labels[3].discovery).toBe('post-quantum-hybrid');
    expect(sync.labels[1].discovery).toBe('classical');
    expect(JSON.stringify(storage.dump())).not.toMatch(/stealthPrivateKey|masterKey|trackingKey|pSpend|pView/);

    // The scan request covered both schemes in one filter.
    const logCall = c.calls.find((x) => x.method === 'eth_getLogs')!.params[0] as { topics: unknown[] };

    expect(logCall.topics[1]).toEqual([word('3'), word('1')]);

    for (const p of sync.newPayments) {
      const sweep = await kit.prepareSweep(p, { to: '0x2222222222222222222222222222222222222222' });

      expect(sweep.schemeId).toBe(p.schemeId);
      expect(sweep.label.discovery).toBe(p.schemeId === 3 ? 'post-quantum-hybrid' : 'classical');
      expect(addressOfKey(sweep.privateKey)).toBe(sweep.tx.from.toLowerCase());
      expect(sweep.tx.from.toLowerCase()).toBe(p.stealthAddress.toLowerCase());
    }

    // A second sync finds nothing new.
    expect((await kit.sync()).newPayments).toEqual([]);
    kit.lock();
    await expect(kit.sync()).rejects.toThrow(/locked/);
    await expect(kit.migrate()).rejects.toThrow(/locked/);
  });

  it('a kit on schemes [3] ignores scheme 1 payments', async () => {
    const c = chain();
    const kit = createStealthWalletKit({ provider: c.provider, storage: memoryStorage(), account: ACCOUNT, startBlock: 10_000, schemes: [3] });
    const u = kit.unlock(SIG);

    c.logs.push(pay(generateHybridKeys({ signature: SIG }).classic!.metaAddress, 1n, 10_050, 0).log, pay(u.metaAddress, 9n, 10_051, 1).log);
    const sync = await kit.sync();

    expect(sync.newPayments.map((p) => p.schemeId)).toEqual([3]);
  });

  it('payments stored by an earlier kit (no schemeId) are read as scheme 3 and not duplicated', async () => {
    const c = chain();
    const storage = memoryStorage();
    const kit = createStealthWalletKit({ provider: c.provider, storage, account: ACCOUNT, startBlock: 10_000 });
    const u = kit.unlock(SIG);
    const p3 = pay(u.metaAddress, 9n, 10_051, 1);

    c.logs.push(p3.log);
    await storage.set(
      `eph-stealth-kit:v1:${ACCOUNT}:cunknown:s1,3:adefault:payments`,
      JSON.stringify([{ stealthAddress: p3.address, amountWei: '9', blockNumber: 10_051, transactionHash: null, logIndex: 1 }]),
    );
    expect((await kit.payments())[0]).toMatchObject({ schemeId: 3 });
    expect((await kit.sync()).newPayments).toEqual([]);
  });

  it('prepareSend follows the meta-address, prepareSendTo reads the registry, migrate returns the registration', async () => {
    const c = chain();
    const kit = createStealthWalletKit({ provider: c.provider, storage: memoryStorage(), account: ACCOUNT, startBlock: 0 });
    const u = kit.unlock(SIG);
    const bob = generateHybridKeys({ master: `0x${'0b'.repeat(32)}` });

    expect(kit.prepareSend({ metaAddress: bob.pq.metaAddress, amountWei: 1n }).schemeId).toBe(3);
    expect(kit.prepareSend({ metaAddress: bob.classic!.metaAddress, amountWei: 1n }).schemeId).toBe(1);

    c.register(BOB, 1, bob.classic!.metaAddress);
    expect((await kit.prepareSendTo({ registrant: BOB, amountWei: 1n }))!.schemeId).toBe(1);
    c.register(BOB, 3, bob.pq.metaAddress);
    expect((await kit.prepareSendTo({ registrant: BOB, amountWei: 1n }))!.schemeId).toBe(3);

    c.register(ACCOUNT, 1, u.classicMetaAddress!);
    const m = await kit.migrate();

    expect(m.status).toBe('new');
    expect(m.pq.metaAddress).toBe(u.metaAddress);
    expect(m.classicMetaAddress).toBe(u.classicMetaAddress);
    c.register(ACCOUNT, 3, u.metaAddress);
    expect((await kit.migrate()).status).toBe('already-registered');
  });
});

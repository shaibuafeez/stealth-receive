/**
 * Drop-in ERC-8441 scheme 3 receive for a wallet: the one-day integration.
 *
 * The wallet keeps every signature. This module only reads the chain (eth_blockNumber, eth_getLogs,
 * eth_getBalance, eth_getCode, eth_estimateGas, eth_gasPrice) and returns unsigned transactions.
 *
 *   const kit = createStealthWalletKit({ provider, storage, account, startBlock });
 *   const sig = await wallet.signMessage(kit.keyRequest().message);   // the user signs once
 *   const { metaUri, registerTx } = kit.unlock(sig);                  // registerTx: the wallet sends it once
 *   const { newPayments } = await kit.sync();                         // call on open and on a timer
 *   const sweep = await kit.prepareSweep(newPayments[0]);             // the wallet signs sweep.tx with sweep.privateKey
 *   kit.lock();                                                       // zero-fills the keys
 *
 * Storage holds public data only (scan cursor and found payments), never a key.
 */
import { buildCommitKeysTx } from '../commitments.js';
import { checkRecipientPoisoning, getCodeFromProvider, type Eip1193Like, type PoisoningCheck } from '../poisoning.js';
import { MAX_GETLOGS_BLOCKS } from '../paylinkscan.js';
import { isRangeTooLargeError } from '../scanpaylink.js';
import type { Rpc } from '../commitments.js';
import { REGISTRY, SCHEME_ID } from './constants.js';
import { encodeRegisterKeys } from './contracts.js';
import { fromHex, type Hex } from './bytes.js';
import { StealthError } from './errors.js';
import type { Receiver } from './receiver.js';
import { honestPqLabel, type PqReceiveLabel } from './receive-flow.js';
import {
  KEY_DERIVATION_MESSAGE,
  createPqReceiver,
  generatePqKeys,
  legacyMasterKeyFromSignature,
  masterKeyFromSignature,
  type PqLog,
  type PqKeys,
} from './sdk.js';
import {
  buildHybridRegistration,
  generateHybridKeys,
  hybridAnnouncementLogFilter,
  migrateToHybrid,
  prepareHybridPayment,
  prepareHybridPaymentTo,
  recipientFromMetaAddress,
  scanHybridLogs,
  type ClassicKeyInput,
  type ClassicKeys,
  type HybridMigration,
  type HybridPayment,
  type PreparedHybridPayment,
  type RegistrationTx,
} from './hybrid.js';

export type KitStorage = {
  get(key: string): string | null | undefined | Promise<string | null | undefined>;
  set(key: string, value: string): void | Promise<void>;
};

/** In-memory storage, for tests and for wallets that keep their own state. */
export function memoryStorage(): KitStorage & { dump(): Record<string, string> } {
  const m = new Map<string, string>();

  return { get: (k) => m.get(k) ?? null, set: (k, v) => void m.set(k, v), dump: () => Object.fromEntries(m) };
}

export type StealthWalletKitOptions = {
  provider: Eip1193Like;
  storage: KitStorage;
  /** The wallet account (registrant) the stealth keys belong to. Namespaces storage; never used as an implicit sweep destination (H1/H3). */
  account: string;
  /** Optional explicit chain id when the provider does not expose eth_chainId. Otherwise read via eth_chainId on each sync. */
  chainId?: number | bigint | string;
  /** First block to scan, for example the block of the user's registerKeys. */
  startBlock: number;
  /** Blocks per eth_getLogs page, halved when the node refuses a range. Default 5000. */
  pageSize?: number;
  announcer?: string;
  /**
   * An ERC-8441 section 4 commitments contract. When set, unlock also returns `commitTx` (about 160k gas)
   * next to `registerTx` (registerKeys of the full 1250 bytes, about 4.56M gas under Glamsterdam).
   */
  commitmentsRegistry?: string;
  /** Storage key prefix. Default `eph-stealth-kit:v1`. */
  storagePrefix?: string;
  /**
   * Schemes to receive on. Default `[3, 1]`: hybrid ERC-8441 scheme 3 first, ERC-5564 scheme 1 as the fallback, so
   * payers that do not know scheme 3 still reach the user. Pass `[3]` for scheme 3 only.
   */
  schemes?: readonly (1 | 3)[];
};

/** A found payment as stored: public data only. `schemeId` is 3 for payments stored before the kit scanned scheme 1. */
export type KitPayment = Omit<HybridPayment, 'stealthPrivateKey' | 'amountWei'> & { amountWei: string | null };

export type SyncResult = {
  newPayments: KitPayment[];
  scannedFrom: number;
  scannedTo: number;
  pages: number;
  /** The scheme 3 label (kept for compatibility). Per payment, see `labels`. */
  label: PqReceiveLabel;
  /** The honest label per scheme: `labels[3]` hybrid discovery, `labels[1]` classical. */
  labels: Record<1 | 3, PqReceiveLabel>;
};

export type PreparedSweep = {
  /** The one-time key for `tx.from`. Secret: import into the wallet's signer for this one transaction, then drop. */
  privateKey: Hex;
  tx: { from: Hex; to: string; value: Hex; gas: Hex; maxFeePerGas: Hex; maxPriorityFeePerGas: Hex; type: '0x2' };
  /** The destination's EIP-7702 poisoning check. A non-null `warning` means: show it and ask again. */
  destination: PoisoningCheck;
  /** Privacy warnings (H1/H3 registrant reuse, H2 payer round-trip). Show every warning before signing. */
  privacyWarnings: string[];
  label: PqReceiveLabel;
  /** The scheme the payment arrived under. */
  schemeId: 1 | 3;
};

export type KitUnlock = {
  /** Scheme 3 meta-address, 1250 bytes. */
  metaAddress: Hex;
  metaUri: string;
  /** Scheme 3 registration (`registerKeys(3, ...)`), the wallet sends it once. */
  registerTx: { to: string; value: '0x0'; data: Hex };
  commitTx: { to: string; value: string; data: string } | null;
  /** Scheme 1 meta-address (66 bytes) when scheme 1 is on, else `null`. */
  classicMetaAddress: string | null;
  /** Every registration in order: scheme 1, then scheme 3 (`commitKeys` instead when `commitmentsRegistry` is set). */
  registerTxs: RegistrationTx[];
};

export type StealthWalletKit = {
  readonly locked: boolean;
  /** The message the wallet asks the user to sign to derive the stealth keys. Same message every time. */
  keyRequest(): { message: string };
  /** Derive the keys from the user's signature and open the receiver. Returns what the UI shows and the one-time registration tx. */
  /**
   * `registeredMetaAddress`: the scheme 3 meta-address already on chain for this user, if known. When the signature
   * is high-S and only the pre-8441-01 (legacy) derivation matches it, the legacy keys are opened instead.
   */
  unlock(signature: string, opts?: { classicKeys?: ClassicKeyInput; registeredMetaAddress?: string }): KitUnlock;
  /** Scan new blocks for payments, resume from the stored cursor, store and return what is new. */
  sync(opts?: { toBlock?: number }): Promise<SyncResult>;
  /** Every payment found so far, from storage. */
  payments(): Promise<KitPayment[]>;
  /**
   * Pay someone's stealth meta-address: two unsigned transactions, send then announce. Needs no keys. The scheme
   * follows the meta-address: 1250 bytes pays under scheme 3, 66 bytes under scheme 1.
   */
  prepareSend(opts: { metaAddress: string; amountWei: bigint }): PreparedHybridPayment;
  /**
   * Pay an account: read its ERC-6538 entries and pay under scheme 3 when it has a valid scheme 3 key, else under
   * scheme 1. `null` when the account registered nothing usable.
   */
  prepareSendTo(opts: { registrant: string; amountWei: bigint }): Promise<PreparedHybridPayment | null>;
  /**
   * One-call migration for an existing user: derive this wallet's scheme 3 keys and read what is registered. Returns
   * the registration to send (nothing when the same key is already registered). Needs `unlock` first.
   */
  migrate(): Promise<HybridMigration>;
  /** Move a received payment to an explicit `to` address. Refuses omitting `to` or sweeping to the registrant unless `allowRegistrant: true`. */
  prepareSweep(
    payment: { stealthAddress: string; blockNumber?: number | null },
    opts: { to: string; allowRegistrant?: boolean; payer?: string; maxFeePerGas?: bigint; maxPriorityFeePerGas?: bigint },
  ): Promise<PreparedSweep>;
  /** Zero-fill the keys. sync and prepareSweep throw until unlock is called again. */
  lock(): void;
};

const num = (v: unknown): number => Number(BigInt(String(v)));
const q = (v: bigint): Hex => `0x${v.toString(16)}`;

export function createStealthWalletKit(opts: StealthWalletKitOptions): StealthWalletKit {
  const { provider, storage } = opts;
  const account = opts.account.toLowerCase();
  const schemes = [...new Set(opts.schemes ?? ([3, 1] as const))];
  const withClassic = schemes.includes(1);
  const withPq = schemes.includes(3);
  const prefix = `${opts.storagePrefix ?? 'eph-stealth-kit:v1'}:${account}`;
  const schemesKey = [...schemes].sort((a, b) => a - b).join(',');
  const announcerKey = (opts.announcer ?? 'default').toLowerCase();
  const resolveChainId = async (): Promise<string> => {
    if (opts.chainId !== undefined) return String(BigInt(opts.chainId));
    try {
      const raw = await rpc('eth_chainId');
      if (raw !== null && raw !== undefined && raw !== '') return String(BigInt(String(raw)));
    } catch {
      // Fallback only if provider does not implement eth_chainId (e.g. minimal single-chain mocks).
    }
    return 'unknown';
  };
  const keysForScope = async () => {
    const cid = await resolveChainId();
    const scope = `${prefix}:c${cid}:s${schemesKey}:a${announcerKey}`;
    return {
      keyCursor: `${scope}:cursor`,
      keyPayments: `${scope}:payments`,
      keyPage: `${scope}:page`,
    };
  };
  let receiver: Receiver | null = null;
  let classic: ClassicKeys | null = null;
  let master: Uint8Array | null = null;

  if (schemes.length === 0 || schemes.some((x) => x !== 1 && x !== 3)) throw new StealthError('invalid-suite', 'schemes must be 1, 3 or both');

  const rpc = (method: string, params: unknown[] = []): Promise<unknown> => provider.request({ method, params });
  const live = (): Receiver => {
    if (receiver === null || receiver.closed) throw new StealthError('invalid-key', 'wallet kit is locked: call unlock(signature) first');

    return receiver;
  };
  const scanKeys = () => ({
    ...(withPq ? { pq: live() } : {}),
    ...(withClassic && classic !== null ? { classic } : {}),
  });
  const pk = (p: { schemeId?: 1 | 3; stealthAddress: string }): string => `${p.schemeId ?? 3}:${p.stealthAddress.toLowerCase()}`;
  // Payments stored before scheme 1 was scanned have no schemeId: they are scheme 3.
  const readPayments = async (explicitKey?: string): Promise<KitPayment[]> => {
    const k = explicitKey ?? (await keysForScope()).keyPayments;
    return (JSON.parse((await storage.get(k)) ?? '[]') as KitPayment[]).map((p) => ({
      ...p,
      schemeId: p.schemeId ?? 3,
      discovery: p.discovery ?? 'post-quantum-hybrid',
    }));
  };
  const labels = (): Record<1 | 3, PqReceiveLabel> => ({ 1: honestPqLabel(1), 3: honestPqLabel(SCHEME_ID) });

  return {
    get locked() {
      return receiver === null || receiver.closed;
    },
    keyRequest: () => ({ message: KEY_DERIVATION_MESSAGE }),
    unlock(signature, o = {}) {
      // 8441-01: keys come from the low-S form; a user registered with SDK <= 0.5.x from a high-S signature keeps
      // the legacy twin, used only when it is what the registry holds
      let derivedMaster = masterKeyFromSignature(signature);
      const legacy = legacyMasterKeyFromSignature(signature);
      const want = o.registeredMetaAddress?.toLowerCase();
      if (legacy !== null && want !== undefined && generatePqKeys({ master: derivedMaster }).metaAddress.toLowerCase() !== want) {
        if (generatePqKeys({ master: legacy }).metaAddress.toLowerCase() === want) derivedMaster = legacy;
      }
      const keys = generateHybridKeys({ master: derivedMaster, classic: withClassic ? o.classicKeys : false });
      const pq = keys.pq as PqKeys;

      receiver?.close();
      master?.fill(0);
      receiver = createPqReceiver(pq);
      master = derivedMaster;
      classic = withClassic ? keys.classic : null;

      const registerTxs = buildHybridRegistration({
        pqMetaAddress: pq.metaAddress,
        classicMetaAddress: classic?.metaAddress ?? null,
        commitmentsRegistry: opts.commitmentsRegistry,
      });

      return {
        metaAddress: pq.metaAddress,
        metaUri: pq.metaUri,
        registerTx: { to: REGISTRY, value: '0x0', data: encodeRegisterKeys(fromHex(pq.metaAddress), SCHEME_ID) },
        commitTx: opts.commitmentsRegistry === undefined ? null : buildCommitKeysTx({ registry: opts.commitmentsRegistry, meta: pq.metaAddress }),
        classicMetaAddress: classic?.metaAddress ?? null,
        registerTxs,
      };
    },
    async sync(o = {}) {
      live();
      const keys = scanKeys();
      const head = o.toBlock ?? num(await rpc('eth_blockNumber'));
      const { keyCursor, keyPayments, keyPage } = await keysForScope();
      const stored = await storage.get(keyCursor);
      const from = stored != null ? Number(stored) : opts.startBlock;
      const rawPage = Number((await storage.get(keyPage)) ?? opts.pageSize ?? 5000);
      let page = Math.max(1, Math.min(MAX_GETLOGS_BLOCKS, Number.isFinite(rawPage) ? Math.floor(rawPage) : 5000));
      const known = await readPayments(keyPayments);
      const seen = new Set(known.map(pk));
      const fresh: KitPayment[] = [];
      let at = from;
      let pages = 0;

      while (at <= head) {
        const to = Math.min(head, at + page - 1);
        let logs: PqLog[];

        try {
          const rawLogs = await rpc('eth_getLogs', [hybridAnnouncementLogFilter({ fromBlock: at, toBlock: to, announcer: opts.announcer, schemes })]);
          if (!Array.isArray(rawLogs)) throw new StealthError('invalid-abi', 'eth_getLogs returned no list');
          logs = rawLogs as PqLog[];
        } catch (e) {
          if (isRangeTooLargeError(e) && page > 1) {
            page = Math.max(1, Math.floor(page / 2));
            await storage.set(keyPage, String(page));
            continue;
          }
          throw e;
        }

        pages++;
        for (const p of scanHybridLogs(logs, keys)) {
          if (seen.has(pk(p))) continue;
          seen.add(pk(p));
          fresh.push({ ...p, amountWei: p.amountWei === null ? null : p.amountWei.toString() });
        }
        at = to + 1;
        // Persist after every page, so a crash or a closed tab resumes here.
        await storage.set(keyPayments, JSON.stringify([...known, ...fresh]));
        await storage.set(keyCursor, String(at));
      }

      return { newPayments: fresh, scannedFrom: from, scannedTo: head, pages, label: honestPqLabel(SCHEME_ID), labels: labels() };
    },
    payments: () => readPayments(),
    prepareSend: ({ metaAddress, amountWei }) => prepareHybridPayment({ recipient: recipientFromMetaAddress(metaAddress), amountWei }),
    prepareSendTo: ({ registrant, amountWei }) => prepareHybridPaymentTo(provider, { registrant, amountWei, commitmentsRegistry: opts.commitmentsRegistry }),
    async migrate() {
      live();

      if (master === null) throw new StealthError('invalid-key', 'wallet kit is locked: call unlock(signature) first');

      return migrateToHybrid(provider as Rpc, { registrant: account, master, commitmentsRegistry: opts.commitmentsRegistry });
    },
    async prepareSweep(payment, o) {
      live();
      const keys = scanKeys();
      if (!o?.to) {
        throw new StealthError('invalid-hex', 'prepareSweep requires an explicit destination address (opts.to); sweeping to the registrant account breaks H1/H3 privacy');
      }
      const to = o.to.toLowerCase();
      const privacyWarnings: string[] = [];
      if (to === account) {
        if (!o.allowRegistrant) {
          throw new StealthError('invalid-hex', 'sweeping to the registrant account links this payment to your public identity (H1/H3); use a fresh address or pass allowRegistrant: true');
        }
        privacyWarnings.push('H1/H3: destination is the registrant account, which links this stealth payment to your public identity and collects sweeps in one wallet.');
      }
      if (o.payer && to === o.payer.toLowerCase()) {
        privacyWarnings.push('H2: destination matches the payer address, which links the withdrawal back to the sender.');
      }
      const destination = await checkRecipientPoisoning(to, getCodeFromProvider(provider));
      // Re-derive the key from the announcement on chain: storage is not trusted with key material.
      // One block only: wide ranges are refused by most public nodes.
      const address = payment.stealthAddress.toLowerCase();
      const known = (await readPayments()).find((p) => p.stealthAddress.toLowerCase() === address);
      const block = payment.blockNumber ?? known?.blockNumber ?? null;

      if (block === null || block === undefined) throw new StealthError('key-mismatch', 'unknown payment: sync first, or pass its blockNumber');
      const filter = hybridAnnouncementLogFilter({ fromBlock: block, toBlock: block, announcer: opts.announcer, schemes });
      const rawLogs = await rpc('eth_getLogs', [{ ...filter, topics: [...filter.topics, `0x${address.slice(2).padStart(64, '0')}`] }]);
      if (!Array.isArray(rawLogs)) throw new StealthError('invalid-abi', 'eth_getLogs returned no list');
      const logs = rawLogs as PqLog[];
      const match = scanHybridLogs(logs, keys, { withKeys: true }).find((p) => p.stealthAddress.toLowerCase() === address);

      if (match?.stealthPrivateKey === undefined) throw new StealthError('key-mismatch', 'no announcement for this address belongs to these keys');

      const from = match.stealthAddress;
      const balance = BigInt(String(await rpc('eth_getBalance', [from, 'latest'])));
      const gasPrice = BigInt(String(await rpc('eth_gasPrice')));
      const maxFee = o.maxFeePerGas ?? gasPrice * 2n;
      const tip = o.maxPriorityFeePerGas ?? (gasPrice / 10n > 0n ? gasPrice / 10n : 1n);
      // Never assume 21000: after Glamsterdam a first payment to a fresh address costs far more.
      const gas = BigInt(String(await rpc('eth_estimateGas', [{ from, to, value: '0x1' }])));
      const value = balance - gas * maxFee;

      if (value <= 0n) throw new StealthError('invalid-length', `balance ${balance} does not cover the fee ${gas * maxFee}`);

      return {
        privateKey: match.stealthPrivateKey,
        tx: { from, to, value: q(value), gas: q(gas), maxFeePerGas: q(maxFee), maxPriorityFeePerGas: q(tip), type: '0x2' },
        destination,
        privacyWarnings,
        label: honestPqLabel(match.schemeId),
        schemeId: match.schemeId,
      };
    },
    lock() {
      receiver?.close();
      receiver = null;
      master?.fill(0);
      master = null;
      classic = null;
    },
  };
}

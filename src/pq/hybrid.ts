/**
 * Hybrid by default: ERC-8441 scheme 3 (ML-KEM-768 + secp256k1) first, ERC-5564 scheme 1 as the fallback.
 *
 * - Recipient: one set of keys for both schemes, registered side by side in ERC-6538 ({@link buildHybridRegistration}).
 * - Payer: {@link resolveRecipient} reads the registry and picks scheme 3 when the recipient has a valid scheme 3 key,
 *   scheme 1 otherwise ({@link prepareHybridPayment}).
 * - Scanner: one filter and one pass cover both schemes ({@link hybridAnnouncementLogFilter}, {@link scanHybridLogs}).
 * - Existing users: {@link migrateToHybrid} generates the scheme 3 keys and returns the registration, in one call.
 *
 * Everything here only reads the chain and returns unsigned transactions. Nothing signs or sends.
 *
 * Honesty: scheme 3 protects discovery (linking a payment to its recipient needs both ECDH and ML-KEM broken).
 * Spending from a one-time address is still ECDSA. Scheme 1 payments keep classical-only discovery privacy.
 */
import { secp256k1 } from '@noble/curves/secp256k1';
import { hkdf } from '@noble/hashes/hkdf';
import { sha256 } from '@noble/hashes/sha2';
import { bytesToHex } from '@noble/hashes/utils';

import { encodeRegisterKeys as encodeRegisterKeysClassic, preparePayment } from '../announce.js';
import { buildCommitKeysTx, type Rpc } from '../commitments.js';
import { ANNOUNCEMENT_TOPIC as TOPIC_1 } from '../constants.js';
import { parseHex, toHex as toHex1 } from '../hex.js';
import { encodeMetaAddress as encodeClassicMeta, parseMetaAddress, type StealthKeys } from '../meta.js';
import { parseAnnouncementLog, scanAnnouncements, type RpcLog } from '../scan.js';
import { fromHex, toHex, utf8ToBytes, type Hex } from './bytes.js';
import { decodeBytesAt } from './abi.js';
import { ANNOUNCER, REGISTRY, SCHEME_ID } from './constants.js';
import { decodeStealthMetaAddressResult, encodeRegisterKeys, encodeStealthMetaAddressOf } from './contracts.js';
import { StealthError } from './errors.js';
import { decodeMetaAddress } from './meta.js';
import type { PqReceiveLabel } from './receive-flow.js';
import { selectSuite } from './selection.js';
import {
  generatePqKeys,
  masterKeyFromSignature,
  preparePqPayment,
  resolveCommittedMetaAddress,
  safeLogNumber,
  scanPqLogs,
  type PqKeys,
  type PqLog,
  type PqScanKeys,
} from './sdk.js';
import { SCHEME_3 } from './suite.js';
import type { Receiver } from './receiver.js';
import type { Scanner } from './scanner.js';

/** ERC-5564 scheme 1: secp256k1 ECDH. Classical-only discovery privacy. */
export const SCHEME_CLASSIC = 1;
/** ERC-8441 scheme 3: hybrid ML-KEM-768 + secp256k1. */
export const SCHEME_HYBRID = 3;
/** Order of preference for a payer and for a scanner: hybrid first. */
export const HYBRID_DEFAULT_SCHEMES: readonly (1 | 3)[] = Object.freeze([3, 1] as const);

/** Text a wallet shows wherever scheme 1 is used. Same words as the Snap. */
export const CLASSICAL_ONLY_NOTE = 'classical-only discovery privacy';

type Bytes = Uint8Array | string;
type Scheme = 1 | 3;

const topicOf = (schemeId: number): string => `0x${schemeId.toString(16).padStart(64, '0')}`;
const hex0x = (v: string | number): string => (typeof v === 'string' ? v : `0x${v.toString(16)}`);

// ------------------------------------------------------------------ keys

/** Scheme 1 keys, the same shape the scheme 1 API uses (`pSpend`, `pView`, `PSpend`, `PView`, `metaAddress`). */
export type ClassicKeys = StealthKeys;

/** Existing scheme 1 keys of a user, enough to scan (`pSpend`, `pView`) and to build the meta-address. */
export type ClassicKeyInput = { pSpend: string; pView: string };

const CLASSIC_SALT = 'ephmoney/stealth-receive/classic-from-master/v1';
const N = secp256k1.CURVE.n;

function scalarFromMaster(master: Uint8Array, role: 'spend' | 'view'): Uint8Array {
  // 48 bytes reduced into [1, n-1]: the bias is below 2^-128.
  const wide = hkdf(sha256, master, utf8ToBytes(CLASSIC_SALT), utf8ToBytes(`scheme1-${role}`), 48);
  const k = (BigInt(`0x${bytesToHex(wide)}`) % (N - 1n)) + 1n;

  return fromHex(`0x${k.toString(16).padStart(64, '0')}`);
}

/** Complete scheme 1 keys from private scalars. */
export function classicKeysFromPrivate(input: ClassicKeyInput): ClassicKeys {
  const pSpend = toHex1(parseHex(input.pSpend));
  const pView = toHex1(parseHex(input.pView));
  const PSpend = toHex1(secp256k1.getPublicKey(parseHex(pSpend), true));
  const PView = toHex1(secp256k1.getPublicKey(parseHex(pView), true));

  return { pSpend, pView, PSpend, PView, metaAddress: encodeClassicMeta(PSpend, PView) };
}

/**
 * Scheme 1 keys derived from the same 32-byte master as the scheme 3 keys, with a separate HKDF salt so the
 * two key sets are independent. For new users: one signature, both schemes. Existing users keep their old
 * scheme 1 keys and pass them as `classic` instead.
 */
export function classicKeysFromMaster(master: Bytes): ClassicKeys {
  const m = typeof master === 'string' ? fromHex(master) : master;

  if (m.length !== 32) throw new StealthError('invalid-length', 'master must be 32 bytes');

  return classicKeysFromPrivate({ pSpend: toHex(scalarFromMaster(m, 'spend')), pView: toHex(scalarFromMaster(m, 'view')) });
}

export type HybridKeys = {
  /** Scheme 3 keys (meta-address 1250 bytes). */
  pq: PqKeys;
  /** Scheme 1 keys, or `null` when `classic: false` was asked. */
  classic: ClassicKeys | null;
  /** Random generation only: the 128-byte scheme 3 seed to back up. */
  seed?: Hex;
};

/**
 * Both key sets in one call. With `signature` or `master` it is deterministic (scheme 3 per the ERC-8441
 * reference derivation, scheme 1 by {@link classicKeysFromMaster}). With `classic` the existing scheme 1 keys
 * are kept as they are. With `classic: false` only scheme 3 is created.
 */
export function generateHybridKeys(opts: { master?: Bytes; signature?: Bytes; index?: number; classic?: ClassicKeyInput | false } = {}): HybridKeys {
  const { classic, ...pqOpts } = opts;
  const pq = generatePqKeys(pqOpts);
  const { seed, ...pqKeys } = pq;
  let master: Uint8Array | null = null;

  if (opts.master !== undefined) master = typeof opts.master === 'string' ? fromHex(opts.master) : opts.master;
  else if (opts.signature !== undefined) master = masterKeyFromSignature(opts.signature);

  let classicKeys: ClassicKeys | null;

  if (classic === false) classicKeys = null;
  else if (classic !== undefined) classicKeys = classicKeysFromPrivate(classic);
  else if (master !== null) classicKeys = classicKeysFromMaster(master);
  else {
    const priv = secp256k1.utils.randomPrivateKey();
    const view = secp256k1.utils.randomPrivateKey();

    classicKeys = classicKeysFromPrivate({ pSpend: toHex(priv), pView: toHex(view) });
  }

  return { pq: pqKeys, classic: classicKeys, ...(seed !== undefined ? { seed } : {}) };
}

// ------------------------------------------------------------------ scanning

/** `eth_getLogs` filter for the canonical Announcer, schemeId 3 and (by default) schemeId 1, in one request. */
export function hybridAnnouncementLogFilter(opts: {
  fromBlock: string | number;
  toBlock?: string | number;
  announcer?: string;
  schemes?: readonly Scheme[];
}): { address: string; topics: (string | string[])[]; fromBlock: string; toBlock: string } {
  const schemes = [...new Set(opts.schemes ?? HYBRID_DEFAULT_SCHEMES)];

  if (schemes.length === 0) throw new StealthError('invalid-suite', 'schemes must not be empty');

  const second = schemes.length === 1 ? topicOf(schemes[0]!) : schemes.map(topicOf);

  return { address: opts.announcer ?? ANNOUNCER, topics: [TOPIC_1, second], fromBlock: hex0x(opts.fromBlock), toBlock: hex0x(opts.toBlock ?? 'latest') };
}

export type HybridPayment = {
  schemeId: Scheme;
  stealthAddress: Hex;
  /** Native ETH amount in wei when the metadata carries the ERC-5564 ETH marker, else `null`. */
  amountWei: bigint | null;
  blockNumber: number | null;
  transactionHash: string | null;
  logIndex: number | null;
  /** `post-quantum-hybrid` for scheme 3, `classical` for scheme 1. */
  discovery: PqReceiveLabel['discovery'];
  /** The one-time private key, only with `withKeys`. Secret. */
  stealthPrivateKey?: Hex;
};

export type HybridScanKeys = {
  /** Scheme 1 keys. Omit to skip scheme 1. */
  classic?: Pick<ClassicKeys, 'pSpend' | 'pView' | 'PSpend'>;
  /** Scheme 3: a Receiver (best), or tracking key plus meta-address. Omit to skip scheme 3. */
  pq?: PqScanKeys | (Scanner & { masterKey?: Bytes }) | Receiver;
};

export type HybridLog = PqLog;

/** Amount from a scheme 1 hit as bigint, or null when absent or not a non-negative integer (never throws). */
function safeAmount(v: unknown): bigint | null {
  if (v === null || v === undefined) return null;
  try {
    if (typeof v === 'bigint') return v >= 0n ? v : null;
    if (typeof v === 'number') return Number.isSafeInteger(v) && v >= 0 ? BigInt(v) : null;
    if (typeof v === 'string' && /^(0x[0-9a-fA-F]+|[0-9]+)$/.test(v.trim())) return BigInt(v.trim());
  } catch {
    /* fall through */
  }
  return null;
}

const toNum = (v: string | number | undefined): number | null => safeLogNumber(v); // 8441-01: never throws

/**
 * Find the payments in a list of Announcer logs under both schemes. Each log is read only under the scheme it
 * carries. Results come back in scheme 3 then scheme 1 order, each in log order, and a repeated announcement
 * for one address is counted once per scheme.
 */
export function scanHybridLogs(logs: Iterable<HybridLog>, keys: HybridScanKeys, opts: { withKeys?: boolean } = {}): HybridPayment[] {
  const list = [...logs];
  const out: HybridPayment[] = [];

  if (keys.pq !== undefined) {
    const withKeys = opts.withKeys === true;

    for (const p of scanPqLogs(list, keys.pq as PqScanKeys, { withKeys })) {
      const payment: HybridPayment = {
        schemeId: 3,
        stealthAddress: p.stealthAddress,
        amountWei: p.amountWei,
        blockNumber: p.blockNumber,
        transactionHash: p.transactionHash,
        logIndex: p.logIndex,
        discovery: 'post-quantum-hybrid',
      };

      if (withKeys && p.stealthPrivateKey !== undefined) payment.stealthPrivateKey = p.stealthPrivateKey;
      out.push(payment);
    }
  }

  if (keys.classic !== undefined) {
    const seen = new Set<string>();

    for (const log of list) {
      const parsed = parseAnnouncementLog({ ...log, topics: log.topics === undefined ? undefined : [...log.topics] } as RpcLog);

      if (parsed === null || parsed.schemeId !== SCHEME_CLASSIC) continue;

      const [hit] = scanAnnouncements([parsed], keys.classic);

      if (hit === undefined || seen.has(hit.stealthAddress.toLowerCase())) continue;
      seen.add(hit.stealthAddress.toLowerCase());

      const payment: HybridPayment = {
        schemeId: 1,
        stealthAddress: hit.stealthAddress as Hex,
        amountWei: safeAmount(hit.amount),
        blockNumber: toNum(log.blockNumber),
        transactionHash: log.transactionHash ?? null,
        logIndex: toNum(log.logIndex),
        discovery: 'classical',
      };

      if (opts.withKeys === true) payment.stealthPrivateKey = hit.stealthPrivateKey as Hex;
      out.push(payment);
    }
  }

  return out;
}

// ------------------------------------------------------------------ payer: pick the scheme

/** What a payer should use for one recipient. */
export type HybridRecipient = {
  schemeId: Scheme;
  /** Scheme 3: 1250 bytes. Scheme 1: 66 bytes. As hex. */
  metaAddress: Hex;
  source: 'registry' | 'commitment' | 'provided';
  /** True when the recipient has no usable scheme 3 key and the payment falls back to scheme 1. */
  fellBack: boolean;
  /** Why scheme 3 was not used, when `fellBack`. */
  reason: string | null;
};

const SCHEME_3_HEX_LENGTH = 1250 * 2;
const SCHEME_1_HEX_LENGTH = 66 * 2;

/** The scheme a meta-address is for, by its length: 1250 bytes is scheme 3, 66 bytes is scheme 1. Throws otherwise. */
export function schemeOfMetaAddress(meta: Bytes): Scheme {
  const raw = typeof meta === 'string' ? meta.trim().replace(/^st:[a-z0-9-]+:/i, '').replace(/^0x/i, '') : bytesToHex(meta);

  if (raw.length === SCHEME_3_HEX_LENGTH) return 3;
  if (raw.length === SCHEME_1_HEX_LENGTH) return 1;

  throw new StealthError('invalid-length', 'meta-address must be 1250 bytes (scheme 3) or 66 bytes (scheme 1)');
}

async function call(rpc: Rpc, to: string, data: string): Promise<string> {
  const args = { method: 'eth_call', params: [{ to, data }, 'latest'] };

  return String(await (typeof rpc === 'function' ? rpc(args) : rpc.request(args)));
}

/** The raw ERC-6538 entry for `(registrant, schemeId)`: `null` when empty. Reads one `eth_call`. */
export async function readRegistryEntry(rpc: Rpc, registrant: string, schemeId: number, registry: string = REGISTRY): Promise<Uint8Array | null> {
  const result = await call(rpc, registry, encodeStealthMetaAddressOf(registrant, schemeId));
  const data = fromHex(result);

  if (data.length < 64) return null;

  const value = decodeBytesAt(data, 0);

  return value.length === 0 ? null : value;
}

function validClassic(value: Uint8Array | null): Hex | null {
  if (value === null || value.length !== 66) return null;

  try {
    return parseMetaAddress(toHex(value)).metaAddress as Hex;
  } catch {
    return null;
  }
}

/**
 * Pick the scheme for a payment to `registrant`. Scheme 3 when the recipient has a scheme 3 entry that decodes
 * (ERC-6538 directly, or an ERC-8441 commitment when `commitmentsRegistry` is set), scheme 1 when only a valid
 * scheme 1 entry exists, `null` when the recipient registered nothing usable. A malformed scheme 3 entry
 * never blocks payment: the payer falls back to scheme 1 and `reason` says why.
 */
export async function resolveRecipient(
  rpc: Rpc,
  opts: { registrant: string; registry?: string; commitmentsRegistry?: string; commitmentBytes?: Bytes; fromBlock?: string | number },
): Promise<HybridRecipient | null> {
  const registry = opts.registry ?? REGISTRY;
  const [e3, e1] = await Promise.all([readRegistryEntry(rpc, opts.registrant, 3, registry), readRegistryEntry(rpc, opts.registrant, 1, registry)]);
  const choice = selectSuite(new Map<number, Uint8Array | null>([[3, e3]]), [SCHEME_3]);

  if (choice !== null) {
    return { schemeId: 3, metaAddress: toHex(choice.metaAddress), source: 'registry', fellBack: false, reason: null };
  }

  let reason = e3 === null ? 'no scheme 3 key registered' : 'the scheme 3 entry is malformed';

  if (opts.commitmentsRegistry !== undefined) {
    try {
      const resolved = await resolveCommittedMetaAddress(rpc, {
        registry: opts.commitmentsRegistry,
        registrant: opts.registrant,
        bytes: opts.commitmentBytes,
        fromBlock: opts.fromBlock,
      });

      if (resolved !== null) {
        return { schemeId: 3, metaAddress: resolved.metaAddress, source: 'commitment', fellBack: false, reason: null };
      }
    } catch (error) {
      reason = `scheme 3 commitment could not be resolved: ${error instanceof Error ? error.message : String(error)}`;
    }
  }

  const classic = validClassic(e1);

  if (classic === null) return null;

  return { schemeId: 1, metaAddress: classic, source: 'registry', fellBack: true, reason };
}

/** A recipient from a meta-address a payer was handed directly (pay link, QR, ENS record): the scheme follows its length. */
export function recipientFromMetaAddress(meta: Bytes): HybridRecipient {
  const schemeId = schemeOfMetaAddress(meta);
  const raw = typeof meta === 'string' ? fromHex(meta.trim().replace(/^st:[a-z0-9-]+:/i, '')) : meta;

  if (schemeId === 3) decodeMetaAddress(raw);
  else parseMetaAddress(toHex(raw));

  return { schemeId, metaAddress: toHex(raw), source: 'provided', fellBack: false, reason: null };
}

export type PreparedHybridPayment = {
  schemeId: Scheme;
  stealthAddress: Hex;
  /** Scheme 3: `epk || ct` (1121 bytes). Scheme 1: the 33-byte ephemeral public key. */
  ephemeralPubKey: Hex;
  viewTag: number;
  metadata: Hex;
  announceTx: { to: string; value: '0x0'; data: Hex };
  sendTx: { to: Hex; value: string; data: '0x' };
  /** `post-quantum-hybrid` for scheme 3, `classical` for scheme 1. */
  discovery: PqReceiveLabel['discovery'];
  /** `CLASSICAL_ONLY_NOTE` when scheme 1 was used, else `null`. Show it to the payer. */
  note: string | null;
  /** True when scheme 1 was used only because the recipient has no scheme 3 key. */
  fellBack: boolean;
  fallbackReason: string | null;
};

/** One-time address and the two unsigned transactions (send, then announce) under the scheme the recipient supports. */
export function prepareHybridPayment(opts: { recipient: HybridRecipient | Bytes; amountWei: bigint }): PreparedHybridPayment {
  const recipient = typeof opts.recipient === 'object' && !(opts.recipient instanceof Uint8Array) ? opts.recipient : recipientFromMetaAddress(opts.recipient as Bytes);

  if (recipient.schemeId === 3) {
    const p = preparePqPayment({ metaAddress: recipient.metaAddress, amountWei: opts.amountWei });

    return {
      schemeId: 3,
      stealthAddress: p.stealthAddress,
      ephemeralPubKey: p.ephemeralPubKey,
      viewTag: p.viewTag,
      metadata: p.metadata,
      announceTx: p.announceTx,
      sendTx: p.sendTx,
      discovery: 'post-quantum-hybrid',
      note: null,
      fellBack: false,
      fallbackReason: null,
    };
  }

  const p = preparePayment({ metaAddress: recipient.metaAddress, amountWei: opts.amountWei });

  return {
    schemeId: 1,
    stealthAddress: p.stealthAddress as Hex,
    ephemeralPubKey: p.ephemeralPublicKey as Hex,
    viewTag: parseInt(p.viewTag.slice(2), 16),
    metadata: p.metadata as Hex,
    announceTx: p.announceTx as PreparedHybridPayment['announceTx'],
    sendTx: p.sendTx as PreparedHybridPayment['sendTx'],
    discovery: 'classical',
    note: CLASSICAL_ONLY_NOTE,
    fellBack: recipient.fellBack,
    fallbackReason: recipient.reason,
  };
}

/**
 * Payer, one call: read the registry, pick the scheme, build the payment. `null` when the recipient registered no
 * usable key under either scheme (nothing is guessed).
 */
export async function prepareHybridPaymentTo(
  rpc: Rpc,
  opts: { registrant: string; amountWei: bigint; registry?: string; commitmentsRegistry?: string; commitmentBytes?: Bytes; fromBlock?: string | number },
): Promise<PreparedHybridPayment | null> {
  const recipient = await resolveRecipient(rpc, opts);

  return recipient === null ? null : prepareHybridPayment({ recipient, amountWei: opts.amountWei });
}

// ------------------------------------------------------------------ recipient: register both

export type RegistrationTx = {
  schemeId: Scheme;
  kind: 'registerKeys' | 'commitKeys';
  to: string;
  value: string;
  data: string;
};

/**
 * The transactions that register a recipient under both schemes. Scheme 1 first (about 50k gas), then scheme 3:
 * `registerKeys(3, 1250 bytes)`, about 4.56M gas under Glamsterdam. With `commitmentsRegistry` set, the scheme 3 step is
 * `commitKeys` instead (about 159k gas, ERC-8441 section 4) and the 1250 bytes travel in a log.
 * The wallet signs and sends them. A scheme 1 meta-address of `null` skips scheme 1.
 */
export function buildHybridRegistration(opts: { pqMetaAddress: Bytes; classicMetaAddress?: string | null; commitmentsRegistry?: string }): RegistrationTx[] {
  const txs: RegistrationTx[] = [];

  if (opts.classicMetaAddress !== undefined && opts.classicMetaAddress !== null) {
    txs.push({ schemeId: 1, kind: 'registerKeys', to: REGISTRY, value: '0x0', data: encodeRegisterKeysClassic(opts.classicMetaAddress, 1) });
  }

  const pq = typeof opts.pqMetaAddress === 'string' ? fromHex(opts.pqMetaAddress.replace(/^st:[a-z0-9-]+:/i, '')) : opts.pqMetaAddress;

  if (opts.commitmentsRegistry !== undefined) {
    decodeMetaAddress(pq);
    const c = buildCommitKeysTx({ registry: opts.commitmentsRegistry, meta: toHex(pq) });

    txs.push({ schemeId: 3, kind: 'commitKeys', to: c.to, value: c.value, data: c.data });
  } else {
    txs.push({ schemeId: 3, kind: 'registerKeys', to: REGISTRY, value: '0x0', data: encodeRegisterKeys(pq, SCHEME_ID) });
  }

  return txs;
}

// ------------------------------------------------------------------ existing users: one-call migration

export type MigrationStatus =
  /** Scheme 3 not registered: send `txs`. */
  | 'new'
  /** The same scheme 3 key is already registered: nothing to send. */
  | 'already-registered'
  /** A different scheme 3 key is registered for this account: sending `txs` replaces it. */
  | 'replaces-existing';

export type HybridMigration = {
  status: MigrationStatus;
  /** The new scheme 3 keys. Store `masterKey` and `trackingKey` (or the signature that derives them). Secret. */
  pq: PqKeys;
  /** Random generation only: back this up, it is the only way to recreate the keys. */
  seed?: Hex;
  /** The user's scheme 1 meta-address, kept as it is (the registry entry when no key was passed), or `null`. */
  classicMetaAddress: string | null;
  /** Unsigned registration transactions for the wallet to send, in order. Empty when `already-registered`. */
  txs: RegistrationTx[];
  /** Scheme 1 stays registered and scanned. Say so in the UI. */
  notes: string[];
};

/**
 * Migrate an existing scheme 1 user in one call: generate the scheme 3 keys (from `signature` or `master` so they
 * can be re-derived, or random), read the registry once, and return the registration. Scheme 1 keeps working and
 * stays registered, so payers that do not know scheme 3 still reach the user and old payments are still found.
 * Idempotent: running it again with the same signature returns `already-registered` and no transactions.
 */
export async function migrateToHybrid(
  rpc: Rpc,
  opts: { registrant: string; signature?: Bytes; master?: Bytes; index?: number; commitmentsRegistry?: string; registry?: string },
): Promise<HybridMigration> {
  const registry = opts.registry ?? REGISTRY;
  const gen = generatePqKeys({ signature: opts.signature, master: opts.master, index: opts.index });
  const { seed, ...pq } = gen;
  const [e3, e1] = await Promise.all([readRegistryEntry(rpc, opts.registrant, 3, registry), readRegistryEntry(rpc, opts.registrant, 1, registry)]);
  const classicMetaAddress = validClassic(e1);
  const same = e3 !== null && toHex(e3).toLowerCase() === pq.metaAddress.toLowerCase();
  const status: MigrationStatus = same ? 'already-registered' : e3 === null ? 'new' : 'replaces-existing';
  const notes = [
    classicMetaAddress === null
      ? 'No scheme 1 entry found: only scheme 3 is registered. Payers without scheme 3 support cannot pay this account privately.'
      : 'Scheme 1 stays registered and scanned: payers without scheme 3 support still reach you, with classical-only discovery privacy.',
  ];

  if (status === 'replaces-existing') notes.push('A different scheme 3 key is registered for this account. Sending these transactions replaces it, and payments made to the old key are found only if you keep scanning with the old keys.');
  if (opts.commitmentsRegistry !== undefined) notes.push('Scheme 3 is registered as an ERC-8441 commitment (commitKeys): payers need a resolver that reads commitments.');

  const txs = same
    ? []
    : buildHybridRegistration({ pqMetaAddress: pq.metaAddress, classicMetaAddress: undefined, commitmentsRegistry: opts.commitmentsRegistry });

  // When rotating off an existing ERC-6538 full scheme-3 entry into ERC-8441 commitments mode,
  // clear the ERC-6538 scheme-3 entry first (registerKeys(3, 0x)). Otherwise resolveRecipient
  // keeps returning the old full ERC-6538 entry and never reaches the commitment lookup.
  if (!same && opts.commitmentsRegistry !== undefined && e3 !== null) {
    txs.unshift({ schemeId: 3, kind: 'registerKeys', to: registry, value: '0x0', data: encodeRegisterKeys(new Uint8Array(0), SCHEME_ID) });
    notes.push('Clears the existing ERC-6538 scheme 3 entry before committing the new key so payers resolve the ERC-8441 commitment instead of the old full entry.');
  }

  return {
    status,
    pq,
    ...(seed !== undefined ? { seed } : {}),
    classicMetaAddress,
    txs,
    notes,
  };
}

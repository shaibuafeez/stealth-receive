import { MAX_GETLOGS_BLOCKS } from "./paylinkscan.js";
/**
 * ERC-8441 Section 4: registry commitment (IERC6538Commitments).
 *
 * A recipient stores keccak256(meta-address) in one registry slot instead of the 1250 meta-address
 * bytes. Measured under EIP-8037: commitKeys 159,647 gas, commitHash 128,581 gas, against 4,563,569 gas
 * for a first-time registerKeys(3, 1250 B). Senders take the bytes from any source and accept them only
 * if keccak256(bytes) equals the commitment (Section 4.2).
 *
 * This module does not need the post-quantum code and runs on Node 18. The Section 2.2 checks live in
 * `@ephmoney/stealth-receive/pq` (`verifyCommittedMetaAddress`).
 */
import { keccak_256 } from "@noble/hashes/sha3";
import { checksumAddress, encodeBytesTail, pad32, parseHex, selector, strip0x, toHex } from "./hex.js";

/** ERC6538Commitments sketch, CREATE2, verified on Sepolia (chain id 11155111). Research code, not audited. */
export const COMMITMENTS_SEPOLIA = "0x0201A0e95407A48c76825Ec0DB7626037553F954";
export const COMMITMENTS_SEPOLIA_CHAIN_ID = 11155111;

/** keccak256("StealthMetaAddressCommitted(address,uint256,bytes32,bytes)") */
export const COMMITTED_TOPIC = "0xf53bd9aa4c2f4ea996626bd58e30095ed26efe2047393045148bc0009243c354";

export const SEL_COMMIT_KEYS = selector("commitKeys(uint256,bytes)");
export const SEL_COMMIT_HASH = selector("commitHash(uint256,bytes32)");
export const SEL_COMMITMENT_OF = selector("commitmentOf(address,uint256)");

/** Reserved by ERC-8441 Section 4.3: the commitment-in-registry convention must never use schemeId 3. */
const SCHEME_3 = 3;

export type BytesLike = string | Uint8Array;

function asBytes(value: BytesLike, label: string): Uint8Array {
  if (typeof value === "string") {
    try {
      return parseHex(value);
    } catch {
      throw new Error(`${label} is not valid hex`);
    }
  }
  return value;
}

function schemeWord(schemeId: number | bigint): string {
  const id = BigInt(schemeId);
  if (id < 0n || id >= 1n << 256n) throw new Error("schemeId out of range");
  return pad32(id.toString(16));
}

function addressWord(address: string): string {
  const raw = strip0x(address).toLowerCase();
  if (!/^[0-9a-f]{40}$/.test(raw)) throw new Error("bad address");
  return pad32(raw);
}

/** `keccak256(bytes)` as 0x-hex: the value `commitKeys` stores and `commitHash` expects. */
export function commitmentOfBytes(meta: BytesLike): string {
  return toHex(keccak_256(asBytes(meta, "meta-address")));
}

function assertCommitment(commitment: BytesLike): Uint8Array {
  const bytes = asBytes(commitment, "commitment");
  if (bytes.length !== 32) throw new Error("a commitment is 32 bytes");
  return bytes;
}

/**
 * Calldata for `commitKeys(uint256 schemeId, bytes stealthMetaAddress)`. The contract stores
 * keccak256(meta) and emits the bytes in the log. Empty `meta` is rejected: use `commitHash` to publish
 * the hash only.
 */
export function encodeCommitKeys(meta: BytesLike, schemeId: number | bigint = SCHEME_3): string {
  const bytes = asBytes(meta, "meta-address");
  if (bytes.length === 0) throw new Error("empty meta-address: use encodeCommitHash");
  return SEL_COMMIT_KEYS + schemeWord(schemeId) + pad32("40") + encodeBytesTail(toHex(bytes));
}

/** Calldata for `commitHash(uint256 schemeId, bytes32 commitment)`: stores only the hash. */
export function encodeCommitHash(commitment: BytesLike, schemeId: number | bigint = SCHEME_3): string {
  return SEL_COMMIT_HASH + schemeWord(schemeId) + strip0x(toHex(assertCommitment(commitment)));
}

/** Calldata for `commitmentOf(address registrant, uint256 schemeId)`. */
export function encodeCommitmentOf(registrant: string, schemeId: number | bigint = SCHEME_3): string {
  return SEL_COMMITMENT_OF + addressWord(registrant) + schemeWord(schemeId);
}

/** Decode the `eth_call` result of `commitmentOf`. `null` when nothing is committed (all zero). */
export function decodeCommitmentResult(returnData: BytesLike): string | null {
  const bytes = asBytes(returnData, "return data");
  if (bytes.length !== 32) throw new Error("commitmentOf returns 32 bytes");
  return bytes.every((b) => b === 0) ? null : toHex(bytes);
}

export type CommitTx = { to: string; value: "0x0"; data: string };

/** A transaction request for `commitKeys`, ready for any wallet. `registry` is the commitments contract. */
export function buildCommitKeysTx(opts: { registry: string; meta: BytesLike; schemeId?: number | bigint }): CommitTx {
  return { to: checksumAddress(opts.registry), value: "0x0", data: encodeCommitKeys(opts.meta, opts.schemeId) };
}

/** A transaction request for `commitHash`. Pass `meta` to hash it here, or `commitment` directly. */
export function buildCommitHashTx(opts: {
  registry: string;
  meta?: BytesLike;
  commitment?: BytesLike;
  schemeId?: number | bigint;
}): CommitTx {
  if ((opts.meta === undefined) === (opts.commitment === undefined)) {
    throw new Error("pass exactly one of meta or commitment");
  }
  const commitment = opts.commitment ?? commitmentOfBytes(opts.meta as BytesLike);
  return { to: checksumAddress(opts.registry), value: "0x0", data: encodeCommitHash(commitment, opts.schemeId) };
}

/**
 * Section 4.3: store the 32-byte commitment in the already deployed ERC-6538 registry under a
 * separately agreed `schemeId`. That `schemeId` must not be 3, and a 32-byte value there is a commitment,
 * never a meta-address. Returns `registerKeys(schemeId, commitment)` calldata.
 */
export function encodeRegisterCommitment(commitment: BytesLike, schemeId: number | bigint): string {
  if (BigInt(schemeId) === BigInt(SCHEME_3)) {
    throw new Error("Section 4.3: the commitment convention must not use schemeId 3");
  }
  const bytes = assertCommitment(commitment);
  return selector("registerKeys(uint256,bytes)") + schemeWord(schemeId) + pad32("40") + encodeBytesTail(toHex(bytes));
}

// ---------------------------------------------------------------- verification

export class CommitmentMismatchError extends Error {
  readonly expected: string;
  readonly actual: string;
  constructor(expected: string, actual: string) {
    super(`keccak256(bytes) ${actual} does not equal the commitment ${expected}`);
    this.name = "CommitmentMismatchError";
    this.expected = expected;
    this.actual = actual;
  }
}

/** Section 4.2 step 1: does `keccak256(bytes)` equal `commitment`? */
export function verifyCommitment(bytes: BytesLike, commitment: BytesLike): boolean {
  const expected = assertCommitment(commitment);
  const actual = keccak_256(asBytes(bytes, "bytes"));
  if (actual.length !== expected.length) return false;
  let diff = 0;
  for (let i = 0; i < actual.length; i++) diff |= actual[i]! ^ expected[i]!;
  return diff === 0;
}

/** As {@link verifyCommitment} but throws {@link CommitmentMismatchError}. Returns the bytes on success. */
export function assertCommitmentMatches(bytes: BytesLike, commitment: BytesLike): Uint8Array {
  const raw = asBytes(bytes, "bytes");
  if (!verifyCommitment(raw, commitment)) {
    throw new CommitmentMismatchError(toHex(assertCommitment(commitment)), commitmentOfBytes(raw));
  }
  return raw;
}

// ---------------------------------------------------------------- reading the chain

/** An EIP-1193 provider, or a bare `request` function. */
export type Rpc =
  | { request(args: { method: string; params?: unknown[] }): Promise<unknown> }
  | ((args: { method: string; params?: unknown[] }) => Promise<unknown>);

/** A JSON-RPC over HTTP requester for any public RPC URL (uses global `fetch`, Node 18+). */
export function httpRpc(url: string): Rpc {
  let id = 0;
  return async ({ method, params }) => {
    const res = await fetch(url, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: ++id, method, params: params ?? [] }),
    });
    if (!res.ok) throw new Error(`RPC ${method}: HTTP ${res.status}`);
    const body = (await res.json()) as { result?: unknown; error?: { message?: string } };
    if (body.error) throw new Error(`RPC ${method}: ${body.error.message ?? "error"}`);
    return body.result;
  };
}

function call(rpc: Rpc, method: string, params: unknown[]): Promise<unknown> {
  return typeof rpc === "function" ? rpc({ method, params }) : rpc.request({ method, params });
}

/** `commitmentOf(registrant, schemeId)` through `eth_call`. `null` when nothing is committed. */
export async function readCommitment(
  rpc: Rpc,
  opts: { registry: string; registrant: string; schemeId?: number | bigint; blockTag?: string },
): Promise<string | null> {
  const result = await call(rpc, "eth_call", [
    { to: opts.registry, data: encodeCommitmentOf(opts.registrant, opts.schemeId) },
    opts.blockTag ?? "latest",
  ]);
  if (typeof result !== "string") throw new Error("eth_call returned no data");
  return decodeCommitmentResult(result);
}

export type CommittedLog = {
  registrant: string;
  schemeId: bigint;
  /** Indexed commitment from the event. */
  commitment: string;
  /** The bytes carried in the log, `0x` when the registrant used commitHash (or published nothing). */
  stealthMetaAddress: string;
  blockNumber: number | null;
  transactionHash: string | null;
  logIndex: number | null;
};

export type CommittedRpcLog = {
  topics?: string[];
  data?: string;
  blockNumber?: string | number;
  transactionHash?: string;
  logIndex?: string | number;
};

/** Decode a `StealthMetaAddressCommitted` log. `null` for any other event or a malformed log. */
export function parseCommittedLog(log: CommittedRpcLog): CommittedLog | null {
  try {
    const t = log.topics ?? [];
    if (t.length !== 4 || t[0]!.toLowerCase() !== COMMITTED_TOPIC) return null;
    const data = strip0x(log.data ?? "");
    if (data.length < 128) return null;
    const offset = Number(BigInt("0x" + data.slice(0, 64)));
    const len = Number(BigInt("0x" + data.slice(offset * 2, offset * 2 + 64)));
    const start = offset * 2 + 64;
    if (data.length < start + len * 2) return null;
    const num = (v: string | number | undefined) => (v === undefined ? null : Number(BigInt(v)));
    return {
      registrant: checksumAddress("0x" + strip0x(t[1]!).slice(24)),
      schemeId: BigInt(t[2]!),
      commitment: "0x" + strip0x(t[3]!).toLowerCase(),
      stealthMetaAddress: "0x" + data.slice(start, start + len * 2).toLowerCase(),
      blockNumber: num(log.blockNumber),
      transactionHash: log.transactionHash ?? null,
      logIndex: num(log.logIndex),
    };
  } catch {
    return null;
  }
}

/** `eth_getLogs` filter for the commitment events of one registrant. */
export function committedLogFilter(opts: {
  registry: string;
  registrant: string;
  schemeId?: number | bigint;
  commitment?: BytesLike;
  fromBlock?: string | number;
  toBlock?: string | number;
}) {
  const hex = (v: string | number) => (typeof v === "string" ? v : "0x" + v.toString(16));
  const topics: (string | null)[] = [COMMITTED_TOPIC, "0x" + addressWord(opts.registrant)];
  if (opts.schemeId !== undefined || opts.commitment !== undefined) {
    topics.push(opts.schemeId !== undefined ? "0x" + schemeWord(opts.schemeId) : null);
  }
  if (opts.commitment !== undefined) topics.push(toHex(assertCommitment(opts.commitment)));
  return {
    address: opts.registry,
    topics,
    fromBlock: hex(opts.fromBlock ?? "earliest"),
    toBlock: hex(opts.toBlock ?? "latest"),
  };
}

export type FetchedCommitment = {
  commitment: string;
  /** The verified bytes (keccak256 equals `commitment`), `0x`-hex. */
  bytes: string;
  log: CommittedLog;
};

/**
 * Read `commitmentOf(registrant, schemeId)` and find the newest `StealthMetaAddressCommitted` log whose
 * bytes hash to it. Returns `null` when nothing is committed, or when no log carries the bytes (a
 * `commitHash` registrant, or a log lost to history expiry): get the bytes elsewhere and call
 * {@link assertCommitmentMatches}. Bytes in a log that do not match are ignored, never returned.
 *
 * `fromBlock` defaults to `earliest`. Some public RPCs cap the getLogs range: pass a recent `fromBlock`
 * (the block of the commitment tx) or `chunk` to walk backwards from `toBlock`.
 */
export async function fetchCommittedBytes(
  rpc: Rpc,
  opts: {
    registry: string;
    registrant: string;
    schemeId?: number | bigint;
    fromBlock?: string | number;
    toBlock?: string | number;
    /** Range size for a backward walk. Needs numeric `fromBlock` and `toBlock` or resolves `latest`. */
    chunk?: number;
  },
): Promise<FetchedCommitment | null> {
  const schemeId = opts.schemeId ?? SCHEME_3;
  const commitment = await readCommitment(rpc, { registry: opts.registry, registrant: opts.registrant, schemeId });
  if (commitment === null) return null;

  const scan = async (fromBlock: string | number, toBlock: string | number): Promise<FetchedCommitment | null> => {
    const logs = await call(rpc, "eth_getLogs", [
      committedLogFilter({ registry: opts.registry, registrant: opts.registrant, schemeId, commitment, fromBlock, toBlock }),
    ]);
    if (!Array.isArray(logs)) throw new Error("eth_getLogs returned no list");
    const parsed = logs
      .map((l) => parseCommittedLog(l as CommittedRpcLog))
      .filter((l): l is CommittedLog => l !== null && l.stealthMetaAddress.length > 2 && verifyCommitment(l.stealthMetaAddress, commitment))
      .sort((a, b) => (b.blockNumber ?? 0) - (a.blockNumber ?? 0) || (b.logIndex ?? 0) - (a.logIndex ?? 0));
    const best = parsed[0];
    return best ? { commitment, bytes: best.stealthMetaAddress, log: best } : null;
  };

  const isConcreteBlock = (v: string | number | undefined): v is number | string =>
    typeof v === "number" || (typeof v === "string" && v !== "earliest" && v !== "latest" && v !== "pending" && v !== "safe" && v !== "finalized");
  const concreteChunk = !opts.chunk && isConcreteBlock(opts.fromBlock) && isConcreteBlock(opts.toBlock)
    ? MAX_GETLOGS_BLOCKS
    : undefined;
  const effectiveChunk = opts.chunk ?? concreteChunk;
  if (!effectiveChunk) return scan(opts.fromBlock ?? "earliest", opts.toBlock ?? "latest");

  const chunk = Math.max(1, Math.min(MAX_GETLOGS_BLOCKS, Math.floor(effectiveChunk)));
  const num = async (v: string | number | undefined, dflt: () => Promise<number>) =>
    v === undefined || v === "latest" ? dflt() : v === "earliest" ? 0 : typeof v === "number" ? v : Number(BigInt(v));
  const head = await num(opts.toBlock, async () => Number(BigInt((await call(rpc, "eth_blockNumber", [])) as string)));
  const floor = await num(opts.fromBlock, async () => 0);
  for (let hi = head; hi >= floor; hi -= chunk) {
    const found = await scan(Math.max(floor, hi - chunk + 1), hi);
    if (found) return found;
  }
  return null;
}

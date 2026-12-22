import test from "node:test";
import assert from "node:assert/strict";
import {
  ANNOUNCER,
  ANNOUNCEMENT_TOPIC,
  WORKED_EXAMPLE,
  buildErc20Metadata,
  buildEthMetadata,
  encodeAnnounce,
  generateStealthKeys,
  parseAnnouncedAsset,
  parseAnnouncementLog,
  prepareTokenPayment,
  scanAnnouncements,
} from "../src/index.ts";

// Sepolia USDC (Circle testnet token), 6 decimals.
const USDC = "0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238";
const ONE_USDC = 1_000_000n;

// Independent vectors from Foundry cast (18 Dec 2026), not from this package:
//   metadata = 0xc1 | a9059cbb | USDC | uint256(1000000)
//   cast calldata "announce(uint256,address,bytes,bytes)" 1 <WORKED_EXAMPLE.stealth> <WORKED_EXAMPLE.P_e> <metadata>
const MD_VECTOR =
  "0xc1a9059cbb1c7d4b196cb0c7b01d743fbc6116a902379c723800000000000000000000000000000000000000000000000000000000000f4240";
const ANNOUNCE_VECTOR =
  "0x4d1f95830000000000000000000000000000000000000000000000000000000000000001000000000000000000000000f236126f35184de906a7cdeb00432a682f8352f4000000000000000000000000000000000000000000000000000000000000008000000000000000000000000000000000000000000000000000000000000000e000000000000000000000000000000000000000000000000000000000000000210379cc9a6af9d816bc02cdad69aea1eb9f55b43e5fa0331e86f99c3698442d555d000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000039c1a9059cbb1c7d4b196cb0c7b01d743fbc6116a902379c723800000000000000000000000000000000000000000000000000000000000f424000000000000000";

const word = (h: string) => h.replace(/^0x/, "").toLowerCase().padStart(64, "0");
const tail = (h: string) => {
  const b = h.replace(/^0x/, "").toLowerCase();
  return word((b.length / 2).toString(16)) + b.padEnd(Math.ceil(b.length / 64) * 64, "0");
};
/** The Announcer log a node returns: topics (sig, schemeId, stealth, caller), data abi.encode(bytes epk, bytes metadata). */
function announcementLog(stealthAddress: string, ephemeralPublicKey: string, metadata: string) {
  const a = tail(ephemeralPublicKey);
  return {
    topics: [ANNOUNCEMENT_TOPIC, "0x" + word("1"), "0x" + word(stealthAddress), "0x" + word("11".repeat(20))],
    data: "0x" + word("40") + word((64 + a.length / 2).toString(16)) + a + tail(metadata),
  };
}

test("buildErc20Metadata matches the independent cast vector", () => {
  assert.equal(buildErc20Metadata(WORKED_EXAMPLE.viewTag, USDC, ONE_USDC), MD_VECTOR);
});

test("encodeAnnounce with ERC-20 metadata matches the independent cast vector", () => {
  const data = encodeAnnounce({
    stealthAddress: WORKED_EXAMPLE.stealth,
    ephemeralPublicKey: WORKED_EXAMPLE.P_e,
    metadata: MD_VECTOR,
  });
  assert.equal(data, ANNOUNCE_VECTOR);
});

test("buildErc20Metadata rejects bad inputs", () => {
  assert.throws(() => buildErc20Metadata("0x1", USDC, 1n), /view tag/);
  assert.throws(() => buildErc20Metadata("0xc1", "0x1234", 1n), /token/);
  assert.throws(() => buildErc20Metadata("0xc1", USDC, 0n), /amount/);
  assert.throws(() => buildErc20Metadata("0xc1", USDC, 1n << 256n), /amount/);
});

test("parseAnnouncedAsset reads ERC-20, ETH, transferFrom; null for unknown or short", () => {
  assert.deepEqual(parseAnnouncedAsset(MD_VECTOR), { kind: "ERC20", token: USDC, amount: "1000000" });
  const viaTransferFrom = MD_VECTOR.replace("a9059cbb", "23b872dd");
  assert.deepEqual(parseAnnouncedAsset(viaTransferFrom), { kind: "ERC20", token: USDC, amount: "1000000" });
  assert.deepEqual(parseAnnouncedAsset(buildEthMetadata("0xc1", 5n)), { kind: "ETH", token: "ETH", amount: "5" });
  assert.equal(parseAnnouncedAsset(MD_VECTOR.replace("a9059cbb", "12345678")), null);
  assert.equal(parseAnnouncedAsset("0xc1"), null);
  assert.equal(parseAnnouncedAsset(MD_VECTOR.slice(0, 100)), null);
  assert.equal(parseAnnouncedAsset("0xzz" + MD_VECTOR.slice(4)), null);
});

test("prepareTokenPayment: transfer calldata pays the stealth address, announce carries ERC-20 metadata", () => {
  const keys = generateStealthKeys();
  const p = prepareTokenPayment({ metaAddress: keys.metaAddress, token: USDC, amount: ONE_USDC });
  assert.equal(p.transferTx.to, USDC);
  assert.equal(p.transferTx.value, "0x0");
  const d = p.transferTx.data;
  assert.equal(d.slice(0, 10), "0xa9059cbb");
  assert.equal(d.length, 10 + 128);
  assert.equal("0x" + d.slice(10 + 24, 10 + 64), p.stealthAddress.toLowerCase());
  assert.equal(BigInt("0x" + d.slice(10 + 64)), ONE_USDC);
  assert.equal(p.announceTx.to, ANNOUNCER);
  assert.deepEqual(parseAnnouncedAsset(p.metadata), { kind: "ERC20", token: USDC, amount: "1000000" });
  assert.equal(p.metadata.slice(0, 4), p.viewTag);
});

test("scan detects an ERC-20 stealth payment and exposes the asset; legacy token/amount stay ETH only", () => {
  const keys = generateStealthKeys();
  const p = prepareTokenPayment({ metaAddress: keys.metaAddress, token: USDC, amount: ONE_USDC });
  const log = announcementLog(p.stealthAddress, p.ephemeralPublicKey, p.metadata);
  const parsed = parseAnnouncementLog(log);
  assert.ok(parsed);
  assert.equal(parsed.token, null);
  assert.equal(parsed.amount, null);
  assert.deepEqual(parsed.asset, { kind: "ERC20", token: USDC, amount: "1000000" });
  const hits = scanAnnouncements([log], keys);
  assert.equal(hits.length, 1);
  assert.equal(hits[0].stealthAddress.toLowerCase(), p.stealthAddress.toLowerCase());
  assert.deepEqual(hits[0].asset, { kind: "ERC20", token: USDC, amount: "1000000" });
  assert.equal(scanAnnouncements([log], generateStealthKeys()).length, 0);
});

test("ETH announcements keep token ETH and also get asset kind ETH", () => {
  const md = buildEthMetadata("0xc1", 7n);
  const log = announcementLog(WORKED_EXAMPLE.stealth, WORKED_EXAMPLE.P_e, md);
  const parsed = parseAnnouncementLog(log);
  assert.ok(parsed);
  assert.equal(parsed.token, "ETH");
  assert.equal(parsed.amount, "7");
  assert.deepEqual(parsed.asset, { kind: "ETH", token: "ETH", amount: "7" });
});


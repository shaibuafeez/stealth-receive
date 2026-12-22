import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import {
  PAY_LINK_CHAINS,
  WORKED_EXAMPLE,
  buildPayLink,
  deriveStealthAddress,
  encodeMetaAddress,
  generateStealthKeys,
  parsePayLink,
  parsePayLinkAmount,
  payLinkChain,
  payLinkScanConfig,
  payLinkScanFilter,
  payLinkScanStart,
  preparePayment,
  scanAnnouncement,
} from "../src/index.ts";

const META = encodeMetaAddress(WORKED_EXAMPLE.P_spend, WORKED_EXAMPLE.P_view);

// Vectors produced by the pay-link functions of the live eph.money /r bundle (build of 2026-12-01).
const LIVE = readFileSync(fileURLToPath(new URL("./fixtures/paylink-live-r.jsonl", import.meta.url)), "utf8")
  .trim()
  .split("\n")
  .map((l) => JSON.parse(l));

test("buildPayLink matches the live /r page byte for byte", () => {
  const built = LIVE.filter((v) => v.link);
  assert.equal(built.length, 5);
  for (const v of built) assert.equal(buildPayLink(v.in[0], v.in[1]), v.link);
});

test("parsePayLink reads what the live /r page reads", () => {
  const parsed = LIVE.filter((v) => v.hash);
  assert.equal(parsed.length, 3);
  for (const v of parsed) {
    const got = parsePayLink(v.hash);
    const liveMeta = v.parsed.meta === null ? null : "0x" + String(v.parsed.meta).replace(/^0x/, "");
    assert.equal(got.metaAddress, liveMeta, v.hash);
    assert.equal(got.amount, v.parsed.amount, v.hash);
    assert.equal(got.note, v.parsed.note, v.hash);
    assert.equal(got.chain.key, v.parsed.chain, v.hash);
  }
});

test("round trip: every chain, amount, note, st:eth: and raw meta input", () => {
  for (const key of Object.keys(PAY_LINK_CHAINS)) {
    for (const input of [META, "st:eth:" + META, META.slice(2).toUpperCase()]) {
      const link = buildPayLink(input, { amount: "0.25", note: "rent, march", chain: key });
      const p = parsePayLink(link);
      assert.equal(p.metaAddress, META);
      assert.equal(p.amount, "0.25");
      assert.equal(p.amountWei, 250000000000000000n);
      assert.equal(p.note, "rent, march");
      assert.equal(p.chain.key, key);
      assert.equal(link.includes("&c="), key !== "eth");
    }
  }
});

test("pay link data stays in the fragment, nothing in the query string", () => {
  const link = buildPayLink(META, { amount: "0.1", note: "hi" });
  const u = new URL(link);
  assert.equal(u.search, "");
  assert.equal(u.pathname, "/r");
  assert.ok(u.hash.startsWith("#m=st%3Aeth%3A0x"));
  assert.equal(buildPayLink(META, { host: "https://eph.money///" }).startsWith("https://eph.money/r#"), true);
});

test("amount rules match /r: > 0, <= 1 ETH, max 18 decimals", () => {
  assert.equal(parsePayLinkAmount("1"), 10n ** 18n);
  assert.equal(parsePayLinkAmount("0.000000000000000001"), 1n);
  assert.equal(parsePayLinkAmount(" 0.5 "), 5n * 10n ** 17n);
  for (const bad of ["0", "0.0", "1.000000000000000001", "2", "-1", "1e-3", ".5", "0.1234567890123456789", "", null, undefined]) {
    assert.equal(parsePayLinkAmount(bad as string), null, String(bad));
  }
  assert.equal(parsePayLinkAmount("5", "10"), 5n * 10n ** 18n);
  assert.throws(() => buildPayLink(META, { amount: "1.5" }), /at most 1 ETH/);
  assert.throws(() => buildPayLink(META, { amount: "abc" }));
  assert.equal(buildPayLink(META, { amount: "" }), buildPayLink(META));
});

test("chain aliases and ids; unknown falls back to Ethereum like /r", () => {
  assert.equal(payLinkChain("Base").key, "base");
  assert.equal(payLinkChain(42161).key, "arb");
  assert.equal(payLinkChain("0x1237").key, "rh");
  assert.equal(payLinkChain("robinhood-chain").name, "Robinhood Chain");
  assert.equal(payLinkChain("mainnet").id, 1);
  assert.equal(payLinkChain("solana").key, "eth");
  assert.equal(payLinkChain(undefined).key, "eth");
});

test("a name that exists on Object.prototype is an unknown chain, so Ethereum, not an inherited property", () => {
  // `c=constructor` or `c=__proto__` in a link someone else made. The lookups were `v in PAY_LINK_CHAINS` and `ALIASES[v]`, which find inherited names.
  for (const name of ["constructor", "__proto__", "Constructor", " __PROTO__ "]) {
    const chain = payLinkChain(name);
    assert.equal(chain, PAY_LINK_CHAINS.eth, name);
    assert.equal(parsePayLink(`#m=${META}&c=${name}`).chain, PAY_LINK_CHAINS.eth, name);
    assert.equal(buildPayLink(META, { chain: name }), buildPayLink(META), `${name}: no c= is written for Ethereum`);
    assert.deepEqual(payLinkScanConfig(name), payLinkScanConfig("eth"), name);
    assert.deepEqual(payLinkScanFilter(name, { fromBlock: 1 }), payLinkScanFilter("eth", { fromBlock: 1 }), name);
    assert.equal(payLinkScanStart(name, 100), payLinkScanStart("eth", 100), name);
  }
  // the real aliases and keys still resolve
  assert.equal(payLinkChain("arbitrum").key, "arb");
  assert.equal(payLinkChain("base").key, "base");
});

test("bad meta: build throws, parse returns null meta (page falls back to the receive form)", () => {
  assert.throws(() => buildPayLink("0x1234"));
  assert.throws(() => buildPayLink("0x02" + "00".repeat(32) + "03" + "00".repeat(32)));
  assert.equal(parsePayLink("https://eph.money/r").metaAddress, null);
  assert.equal(parsePayLink("#m=st%3Aeth%3A0xzz").metaAddress, null);
  assert.equal(parsePayLink("https://eph.money/r#n=" + "y".repeat(120)).note.length, 80);
});

test("sender flow: parse a pay link, pay a fresh one-time address the receiver can open", () => {
  const keys = generateStealthKeys();
  const link = buildPayLink(keys.metaAddress, { amount: "0.01", chain: "base" });
  const p = parsePayLink(link);
  assert.ok(p.metaAddress);
  const pay = preparePayment({ metaAddress: p.metaAddress!, amountWei: p.amountWei! });
  assert.equal(pay.sendTx.value, "0x" + (10n ** 16n).toString(16));
  const again = deriveStealthAddress(p.metaAddress!);
  assert.notEqual(pay.stealthAddress.toLowerCase(), again.stealthAddress.toLowerCase());
  const hit = scanAnnouncement({ pView: keys.pView, PSpend: keys.PSpend, pSpend: keys.pSpend, ephemeralPublicKey: pay.ephemeralPublicKey, expectedTag: pay.viewTag });
  assert.equal((hit as { stealthAddress?: string }).stealthAddress?.toLowerCase(), pay.stealthAddress.toLowerCase());
  assert.equal(p.chain.id, 8453);
});

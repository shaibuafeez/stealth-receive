import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { secp256k1 } from "@noble/curves/secp256k1";
import {
  ANNOUNCEMENT_TOPIC,
  MalformedEphemeralKeyError,
  SCHEME_ID,
  encodeMetaAddress,
  parseAnnouncementLog,
  preparePayment,
  scanAnnouncement,
  scanAnnouncements,
  toHex,
  type RpcLog,
} from "../src/index.ts";

type Case = {
  name: string;
  ephemeralPublicKey: string;
  kind: "malformed" | "view-tag-mismatch" | "valid" | "valid-uncompressed";
  expectedTag?: string;
};

const fixture = JSON.parse(
  readFileSync(new URL("./fixtures/negative-ephemeral-keys.json", import.meta.url), "utf8"),
) as { curve: string; p: string; valid: { ephemeralPublicKey: string; viewTag: string }; cases: Case[] };

// Throwaway test scalars: a recipient's view and spend keys, and the sender's ephemeral key behind fixture.valid.
const pView = "0x" + "11".repeat(32);
const pSpend = "0x" + "22".repeat(32);
const esk = new Uint8Array(32).fill(7);
const PView = toHex(secp256k1.getPublicKey(pView.slice(2), true));
const PSpend = toHex(secp256k1.getPublicKey(pSpend.slice(2), true));
const keys = { pView, pSpend, PSpend };
const MISS = { match: false, reason: "malformed ephemeral key" };

const malformed = fixture.cases.filter((c) => c.kind === "malformed");
const valid = fixture.cases.filter((c) => c.kind === "valid");

const pay = preparePayment({ metaAddress: encodeMetaAddress(PSpend, PView), amountWei: 10n ** 16n, ephemeralPriv: esk });

/** An Announcement log as an RPC returns it, with these exact bytes as the ephemeral key. */
function logWith(ephemeralPublicKey: string, logIndex: number): RpcLog {
  const pad = (hex: string) => hex.replace(/^0x/i, "").padStart(64, "0");
  const tail = (hex: string) => {
    const b = hex.replace(/^0x/i, "");
    return (b.length / 2).toString(16).padStart(64, "0") + b.padEnd(Math.ceil(b.length / 64) * 64, "0");
  };
  const eph = tail(ephemeralPublicKey);
  return {
    topics: [
      ANNOUNCEMENT_TOPIC,
      "0x" + pad(SCHEME_ID.toString(16)),
      "0x" + pad(pay.stealthAddress),
      "0x" + pad("1111111111111111111111111111111111111111"),
    ],
    data: "0x" + pad((64).toString(16)) + pad((64 + eph.length / 2).toString(16)) + eph + tail(pay.metadata),
    blockNumber: "0x1234",
    transactionHash: "0x" + "ab".repeat(32),
    logIndex: "0x" + logIndex.toString(16),
  };
}

const direct = scanAnnouncement({ ...keys, ephemeralPublicKey: pay.ephemeralPublicKey, expectedTag: pay.viewTag });

test("the fixture is built from secp256k1's own constants and the fixed key", () => {
  assert.equal(fixture.curve, "secp256k1");
  assert.equal(BigInt(fixture.p), secp256k1.CURVE.Fp.ORDER);
  assert.equal(fixture.valid.ephemeralPublicKey, toHex(secp256k1.getPublicKey(esk, true)));
  assert.equal(pay.ephemeralPublicKey, fixture.valid.ephemeralPublicKey);
  assert.equal(pay.viewTag, fixture.valid.viewTag);
  assert.ok(malformed.length >= 15);
  assert.equal(direct.match, true);
});

for (const c of malformed) {
  test(`malformed ephemeral key, ${c.name}: scanning is a clean miss`, () => {
    assert.deepEqual(scanAnnouncement({ pView, ephemeralPublicKey: c.ephemeralPublicKey }), MISS);
    assert.deepEqual(scanAnnouncement({ pView, PSpend, ephemeralPublicKey: c.ephemeralPublicKey, expectedTag: fixture.valid.viewTag }), MISS);
  });

  test(`malformed ephemeral key, ${c.name}: deriving a spend key throws a typed error and returns no key`, () => {
    let result: unknown;
    assert.throws(
      () => {
        result = scanAnnouncement({ ...keys, ephemeralPublicKey: c.ephemeralPublicKey });
      },
      (e: unknown) => {
        assert.ok(e instanceof MalformedEphemeralKeyError);
        assert.equal(e.name, "MalformedEphemeralKeyError");
        assert.equal(e.reason, "malformed ephemeral key");
        return true;
      },
    );
    assert.equal(result, undefined);
  });

  test(`malformed ephemeral key, ${c.name}: a batch scan skips it and still finds the valid payment`, () => {
    // As an already parsed announcement, ahead of the real one and naming the same stealth address.
    const hostile = { ...parseAnnouncementLog(logWith(pay.ephemeralPublicKey, 0))!, ephemeralPublicKey: c.ephemeralPublicKey };
    const fromParsed = scanAnnouncements([hostile, logWith(pay.ephemeralPublicKey, 1)], keys);
    assert.equal(fromParsed.length, 1);
    assert.equal(fromParsed[0]!.ephemeralPublicKey, pay.ephemeralPublicKey);
    assert.equal(fromParsed[0]!.stealthPrivateKey, (direct as { spendPrivateKey: string }).spendPrivateKey);

    // As a raw log whose key bytes are the malformed value.
    const raw = logWith(c.ephemeralPublicKey, 0);
    let parsed: ReturnType<typeof parseAnnouncementLog> = null;
    assert.doesNotThrow(() => {
      parsed = parseAnnouncementLog(raw);
    });
    assert.ok(parsed === null || typeof (parsed as { ephemeralPublicKey: string }).ephemeralPublicKey === "string");
    let fromRaw: ReturnType<typeof scanAnnouncements> = [];
    assert.doesNotThrow(() => {
      fromRaw = scanAnnouncements([raw, logWith(pay.ephemeralPublicKey, 1)], keys);
    });
    assert.equal(fromRaw.length, 1);
    assert.equal(fromRaw[0]!.ephemeralPublicKey, pay.ephemeralPublicKey);
    assert.equal(fromRaw[0]!.stealthPrivateKey, (direct as { spendPrivateKey: string }).spendPrivateKey);
  });
}

test("a valid key with a flipped view tag is a clean miss with no key, with or without the spend key", () => {
  const cases = fixture.cases.filter((c) => c.kind === "view-tag-mismatch");
  assert.ok(cases.length >= 1);
  for (const c of cases) {
    assert.notEqual(c.expectedTag, fixture.valid.viewTag);
    const miss = { match: false, reason: "view tag mismatch" };
    assert.deepEqual(scanAnnouncement({ pView, ephemeralPublicKey: c.ephemeralPublicKey, expectedTag: c.expectedTag }), miss);
    assert.deepEqual(scanAnnouncement({ ...keys, ephemeralPublicKey: c.ephemeralPublicKey, expectedTag: c.expectedTag }), miss);
  }
});

test("valid controls still match and still derive a spend key", () => {
  assert.ok(valid.length >= 3);
  for (const c of valid) {
    const view = scanAnnouncement({ pView, ephemeralPublicKey: c.ephemeralPublicKey });
    assert.equal(view.match, true, c.name);
    const full = scanAnnouncement({ ...keys, ephemeralPublicKey: c.ephemeralPublicKey });
    assert.equal(full.match, true, c.name);
    if (!full.match) continue;
    assert.match(full.spendPrivateKey ?? "", /^0x[0-9a-f]{64}$/, c.name);
    assert.equal(full.stealthAddress, full.spendAddress, c.name);
  }
  const fixed = scanAnnouncement({ ...keys, ephemeralPublicKey: fixture.valid.ephemeralPublicKey, expectedTag: fixture.valid.viewTag });
  assert.deepEqual(fixed, direct);
  assert.equal(fixed.match && fixed.stealthAddress, pay.stealthAddress);
});

test("an uncompressed 65-byte key is unchanged: scanAnnouncement accepts it, a batch scan skips it", () => {
  const cases = fixture.cases.filter((c) => c.kind === "valid-uncompressed");
  assert.ok(cases.length >= 1);
  for (const c of cases) {
    assert.deepEqual(scanAnnouncement({ ...keys, ephemeralPublicKey: c.ephemeralPublicKey, expectedTag: fixture.valid.viewTag }), direct);
    assert.deepEqual(scanAnnouncements([logWith(c.ephemeralPublicKey, 0)], keys), []);
  }
});

test("a bad view or spend key still throws as before, and is not reported as a malformed ephemeral key", () => {
  const epk = fixture.valid.ephemeralPublicKey;
  for (const bad of [() => scanAnnouncement({ pView: "0x1234", ephemeralPublicKey: epk }), () => scanAnnouncement({ pView, pSpend, PSpend: "0x05" + "11".repeat(32), ephemeralPublicKey: epk })]) {
    assert.throws(bad, (e: unknown) => e instanceof Error && !(e instanceof MalformedEphemeralKeyError));
  }
});

import test from "node:test";
import assert from "node:assert/strict";
import { bls12_381 as bls } from "@noble/curves/bls12-381";
import { randomBytes } from "@noble/hashes/utils";
import {
  ANNOUNCER,
  announcementLogFilter,
} from "../src/index.ts";
import {
  CREDIT_HEADER,
  blindCredits,
  createCreditIssuer,
  createCreditVerifier,
  createCreditedRpc,
  createScanProxy,
  decodeCredit,
  encodeCredit,
  finalizeCredits,
  verifyCredit,
  type ProxyRequest,
} from "../src/experimental/index.ts";

const G1 = bls.G1.ProjectivePoint;
const Fr = bls.fields.Fr;
const rand = () => (BigInt("0x" + Buffer.from(randomBytes(48)).toString("hex")) % (Fr.ORDER - 1n)) + 1n;

function setup(quota = 5) {
  let epoch = 100;
  const issuer = createCreditIssuer({ seed: randomBytes(32), perEpochQuota: quota });
  const verifier = createCreditVerifier({ publicKey: issuer.publicKey, currentEpoch: () => epoch });
  const forwarded: unknown[] = [];
  const handle = createScanProxy({
    verifier,
    upstream: async (body) => {
      forwarded.push(body);
      return { jsonrpc: "2.0", id: body.id, result: body.method === "eth_getLogs" ? [] : "0x1" };
    },
  });
  const obtain = (account: string, n: number) => {
    const pending = blindCredits(n, epoch);
    const signed = issuer.issue(account, epoch, pending.map((p) => p.blinded));
    return finalizeCredits(pending, signed, issuer.publicKey(epoch));
  };
  return { issuer, verifier, handle, forwarded, obtain, setEpoch: (e: number) => (epoch = e), epoch: () => epoch };
}

test("credits: obtain, verify, and spend one per scan request through the proxy", async () => {
  const s = setup();
  const credits = s.obtain("alice", 3);
  for (const c of credits) assert.ok(verifyCredit(c, s.issuer.publicKey(100)));
  const rpc = createCreditedRpc({ credits, send: s.handle });
  const logs = await rpc.request("eth_getLogs", [announcementLogFilter({ fromBlock: 1 })]);
  assert.deepEqual(logs, []);
  assert.equal(await rpc.request("eth_blockNumber"), "0x1");
  assert.equal(rpc.remaining(), 1);
  assert.equal(s.forwarded.length, 2);
});

test("unlinkability (property): every issuance transcript explains every redeemed credit equally well", () => {
  // Test-only construction with known discrete logs (H = h*G instead of hash-to-curve)
  // so we can exhibit the blinding factor that maps account B's transcript onto
  // account A's credit. If such r' always exists, the issuer's view carries no
  // information about which account a redeemed credit came from.
  const issuer = createCreditIssuer({ seed: randomBytes(32), perEpochQuota: 1 });
  for (let i = 0; i < 16; i++) {
    const [hA, rA, hB, rB] = [rand(), rand(), rand(), rand()];
    const HA = G1.BASE.multiply(hA);
    const BA = HA.multiply(rA);
    const BB = G1.BASE.multiply(hB).multiply(rB);
    const [SA_blind] = issuer.issue("A" + i, 7, [BA.toHex(true)]);
    const [SB_blind] = issuer.issue("B" + i, 7, [BB.toHex(true)]);
    const SA = G1.fromHex(SA_blind!).multiply(Fr.inv(rA)); // A's unblinded credit
    // Alternative explanation: A's credit came from B's issuance with blinding r'.
    const rPrime = Fr.mul(Fr.mul(rB, hB), Fr.inv(hA));
    assert.ok(HA.multiply(rPrime).equals(BB), "B's blinded request is a valid blinding of A's token");
    assert.ok(G1.fromHex(SB_blind!).multiply(Fr.inv(rPrime)).equals(SA), "and unblinds to exactly A's credit");
  }
});

test("unlinkability (real flow): the issuer transcript never contains the redeemed values", async () => {
  const s = setup(4);
  const transcript: string[] = [];
  const accounts = ["alice", "bob"];
  const spent: string[] = [];
  for (const a of accounts) {
    const pending = blindCredits(4, 100);
    const signed = s.issuer.issue(a, 100, pending.map((p) => p.blinded));
    transcript.push(...pending.map((p) => p.blinded), ...signed);
    for (const c of finalizeCredits(pending, signed, s.issuer.publicKey(100))) spent.push(encodeCredit(c));
  }
  const all = transcript.join("|");
  for (const tok of spent) {
    const c = decodeCredit(tok)!;
    assert.ok(!all.includes(c.nonce) && !all.includes(c.signature));
  }
  assert.equal(new Set(transcript).size, transcript.length, "no repeated points across accounts");
  // The proxy accepts all of them in any order; nothing in a request names the account.
  for (const tok of spent.reverse()) {
    const r = await s.handle({ headers: { [CREDIT_HEADER]: tok }, body: { jsonrpc: "2.0", id: 1, method: "eth_blockNumber" } });
    assert.equal(r.status, 200);
  }
});

test("double-spend: a credit is accepted once, a replay is rejected and not forwarded", async () => {
  const s = setup();
  const [c] = s.obtain("alice", 1);
  const req: ProxyRequest = { headers: { [CREDIT_HEADER]: encodeCredit(c!) }, body: { jsonrpc: "2.0", id: 1, method: "eth_chainId" } };
  assert.equal((await s.handle(req)).status, 200);
  const replay = await s.handle(req);
  assert.equal(replay.status, 402);
  assert.match(JSON.stringify(replay.body), /double-spend/);
  assert.equal(s.forwarded.length, 1);
  assert.deepEqual(s.verifier.redeem(encodeCredit(c!)), { ok: false, reason: "double-spend" });
});

test("rate limit: quota per account per epoch, client runs dry, old epoch credits expire", async () => {
  const s = setup(3);
  const credits = s.obtain("alice", 3);
  assert.equal(s.issuer.remaining("alice", 100), 0);
  assert.throws(() => s.obtain("alice", 1), /rate limit/);
  assert.throws(() => s.issuer.issue("alice", 100, blindCredits(1, 100).map((p) => p.blinded)), /rate limit/);
  const rpc = createCreditedRpc({ credits, send: s.handle });
  for (let i = 0; i < 3; i++) await rpc.request("eth_blockNumber");
  await assert.rejects(rpc.request("eth_blockNumber"), /out of credits/);
  // Next epoch: fresh quota, and leftover credits from the old epoch are refused.
  const leftover = s.obtain("bob", 1);
  s.setEpoch(101);
  assert.deepEqual(s.verifier.redeem(encodeCredit(leftover[0]!)), { ok: false, reason: "wrong-epoch" });
  assert.equal(s.issuer.remaining("alice", 101), 3);
  assert.equal(s.obtain("alice", 3).length, 3);
});

test("forgery and misuse are rejected without burning anything", async () => {
  const s = setup();
  const [c] = s.obtain("alice", 1);
  const other = createCreditIssuer({ seed: randomBytes(32), perEpochQuota: 5 });
  const p = blindCredits(1, 100);
  const foreign = finalizeCredits(p, other.issue("x", 100, p.map((q) => q.blinded)), other.publicKey(100))[0]!;
  assert.deepEqual(s.verifier.redeem(encodeCredit(foreign)), { ok: false, reason: "bad-signature" });
  const tampered = { ...c!, nonce: Buffer.from(randomBytes(32)).toString("hex") };
  assert.deepEqual(s.verifier.redeem(encodeCredit(tampered)), { ok: false, reason: "bad-signature" });
  assert.deepEqual(s.verifier.redeem("v0.100.zz.zz"), { ok: false, reason: "malformed" });
  // Client refuses issuer answers that do not verify under the pinned key (key tagging).
  const q = blindCredits(1, 100);
  const signed = other.issue("y", 100, q.map((x) => x.blinded));
  assert.throws(() => finalizeCredits(q, signed, s.issuer.publicKey(100)), /pinned key/);
  // Issuer rejects identity / invalid points and does not meter them.
  assert.throws(() => s.issuer.issue("mallory", 100, [G1.ZERO.toHex(true)]));
  assert.equal(s.issuer.remaining("mallory", 100), 5);
  // Proxy: scan-only, no batches, no client headers forwarded, credit kept on refusal.
  const tok = encodeCredit(c!);
  const r1 = await s.handle({ headers: { [CREDIT_HEADER]: tok }, body: { jsonrpc: "2.0", id: 1, method: "eth_sendRawTransaction", params: ["0x"] } });
  assert.equal(r1.status, 403);
  const r2 = await s.handle({ headers: { [CREDIT_HEADER]: tok }, body: { jsonrpc: "2.0", id: 2, method: "eth_getLogs", params: [{ address: "0x0000000000000000000000000000000000000001" }] } });
  assert.equal(r2.status, 403);
  const r3 = await s.handle({ headers: { [CREDIT_HEADER]: tok }, body: [{ jsonrpc: "2.0", id: 3, method: "eth_chainId" }] });
  assert.equal(r3.status, 400);
  const r4 = await s.handle({
    headers: { [CREDIT_HEADER]: tok, "x-api-key": "secret", "x-forwarded-for": "1.2.3.4" },
    body: { jsonrpc: "2.0", id: 4, method: "eth_getLogs", params: [{ address: ANNOUNCER.toLowerCase(), topics: [] }] },
  });
  assert.equal(r4.status, 200, "the credit was still unspent after the refused requests");
  assert.equal(s.forwarded.length, 1);
  assert.ok(!JSON.stringify(s.forwarded).match(/secret|1\.2\.3\.4|x-eph-credit/));
});

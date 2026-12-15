// R-S5: trace rules of the SDK reader: T-2 (an integer above 2^53 - 1 in a trace: warning now, reject from 1.0.0) and the signature alg.
import { test } from "node:test";
import assert from "node:assert/strict";
import { Idemcore, Session, verifyTrace, generateSigningKey } from "../dist/index.js";
import { KEY, mock } from "./mock.mjs";

const clone = (x) => JSON.parse(JSON.stringify(x));
async function signedTrace() {
  const m = mock(), c = new Idemcore({ apiKey: KEY, baseURL: "https://api.test/v1", fetch: m.fetch, maxRetries: 1 });
  const k = await generateSigningKey();
  const s = new Session(c, { meta: { task: "r-s5" } });
  await s.note("first", { n: 1 });
  await s.note("second", { n: 2 });
  return { t: await s.finish({ signWith: k }), k };
}

test("T-2: a trace with an index above 2^53 - 1 is accepted with a warning that names T-2; the same trace within the limit is not", async () => {
  const { t } = await signedTrace();
  assert.equal((await verifyTrace(t, { checkReceipts: false })).ok, true);
  assert.ok(!(await verifyTrace(t, { checkReceipts: false })).warnings.some((w) => w.startsWith("T-2")));
  const big = clone(t);
  big.steps[0].index = 9007199254740992;
  const v = await verifyTrace(big, { checkReceipts: false });
  assert.equal(v.ok, true, v.errors.join("; "));
  assert.deepEqual(v.errors, []);
  assert.ok(v.warnings[0].startsWith("T-2:"), v.warnings.join("|"));
  assert.ok(v.warnings[0].endsWith("(rejected from 1.0.0)"));
  // exactly 2^53 - 1 is inside the limit: its failed hash link stays a rejection (no T-2)
  const edge = clone(t);
  edge.steps[0].index = 9007199254740991;
  const e = await verifyTrace(edge, { checkReceipts: false });
  assert.equal(e.ok, false);
  assert.ok(!e.warnings.some((w) => w.startsWith("T-2")));
  // a huge number anywhere in the trace counts the same way
  const far = clone(t);
  far.steps[1].index = 1e30;
  assert.equal((await verifyTrace(far, { checkReceipts: false })).ok, true);
});

test("T-2 does not hide other failures: tampered note, bad signature, missing pinned signer, hash change without a big number", async () => {
  const { t, k } = await signedTrace();
  const big = (f) => { const x = clone(t); x.steps[0].index = 9007199254740992; f(x); return x; };
  const tampered = big((x) => { x.steps[1].body.data_json = '{"n":99}'; });
  assert.equal((await verifyTrace(tampered, { checkReceipts: false })).ok, false);
  const badSig = big((x) => { x.signatures[0].signature = x.signatures[0].signature.slice(0, 40) + "A".repeat(46); });
  const bs = await verifyTrace(badSig, { checkReceipts: false });
  assert.equal(bs.ok, false);
  assert.ok(bs.errors.some((e) => e.startsWith("signature ")));
  const other = await generateSigningKey();
  assert.equal((await verifyTrace(big(() => {}), { checkReceipts: false, trustedSigners: [other.kid] })).ok, false);
  assert.equal((await verifyTrace(big(() => {}), { checkReceipts: false, trustedSigners: [k.kid] })).ok, true);
  const plain = clone(t);
  plain.steps[0].hash = "0".repeat(64);
  assert.equal((await verifyTrace(plain, { checkReceipts: false })).ok, false);
});

test("trace signature alg: only Ed25519 is accepted", async () => {
  const { t, k } = await signedTrace();
  assert.equal((await verifyTrace(t, { checkReceipts: false, trustedSigners: [k.kid] })).ok, true);
  for (const alg of ["RS256", "ed25519", "ES256", "", null, 5, undefined]) {
    const x = clone(t);
    if (alg === undefined) delete x.signatures[0].alg; else x.signatures[0].alg = alg;
    const v = await verifyTrace(x, { checkReceipts: false });
    assert.equal(v.ok, false, String(alg));
    assert.ok(v.errors.some((e) => e.includes("alg must be Ed25519")), String(alg));
    assert.deepEqual(v.signers, [], String(alg));
  }
});

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { b64u, b64uDecode, checkFormat, DEFAULT_TRUSTED_KEYS, importKeySet, importJwk, logDigests, verifyDisclosure,
  verifyL1, verifyL2, verifyReceipt, loadKeys, RECEIPT_VERSION, RECEIPT_VERSIONS, chainCheckField, receiptField } from "../dist/index.js";
import { V } from "./mock.mjs";
const _dir = dirname(fileURLToPath(import.meta.url));
const V1 = JSON.parse(readFileSync(join(_dir, "fixtures/vectors_r1.json"), "utf8"));
const V2 = JSON.parse(readFileSync(join(_dir, "fixtures/vectors_r2.json"), "utf8"));

test("vector expectations", async () => {
  const keys = await importKeySet(V.keys, "test");
  for (const [name, exp] of Object.entries(V.expect)) {
    const r = name === "bad_log" ? V.receipts.full : V.receipts[name];
    if ("l1" in exp) assert.equal((await verifyL1(r, keys)).ok, exp.l1, name);
    if ("l2" in exp) assert.equal((await verifyL2(r, name === "bad_log" ? V.bad_log_text : V.log_text)).ok, exp.l2, name);
  }
});

test("disclosure", async () => {
  const salt = b64uDecode(V.salt_b64u);
  for (const name of ["hash_only", "hash_only_text", "full", "full_text"]) {
    const d = await verifyDisclosure(V.receipts[name], { messages: V.messages, salt, outputIds: V.output_ids,
      outputText: name.endsWith("_text") ? V.output_text : undefined });
    assert.ok(d.ok, name + " " + d.errors);
  }
  const r = V.receipts.hash_only;
  assert.equal((await verifyDisclosure(r, { messages: V.messages })).ok, false);
  assert.equal((await verifyDisclosure(r, { salt, outputIds: V.output_ids.slice(0, -1) })).ok, false);
  assert.equal((await verifyDisclosure(r, { salt, outputText: "x" })).ok, false);
  const spaced = "  The capital\u00a0of France\n is   Paris. ";
  assert.ok((await verifyDisclosure(V.receipts.hash_only_text, { salt, outputText: spaced })).ok);
});

test("base64url round trip", () => {
  for (let n = 0; n < 40; n++) {
    const b = Uint8Array.from({ length: n }, (_, i) => (i * 37 + n) & 255);
    const s = b64u(b);
    assert.equal(s, Buffer.from(b).toString("base64url"));
    assert.deepEqual(b64uDecode(s), b);
  }
  assert.throws(() => b64uDecode("a+b/"));
});

test("log and format", async () => {
  const d = await logDigests(V.log_text);
  assert.equal(d.chain_digest, V.receipts.full.chain_digest);
  assert.equal("chain_fnv" in d, false);
  const six = V.log_text.replace("\nALL", " 1 2\nALL");
  assert.equal((await verifyL2(V.receipts.full, six)).ok, false);
  assert.ok(checkFormat({ ...V.receipts.full, extra: 1 }).includes("unknown field extra"));
  assert.ok(checkFormat({ ...V.receipts.full, seed: 1.5 }).length > 0);
  await assert.rejects(() => logDigests("FORMAT idemcore-log/v2\n"), /format v2/);
});

test("keys", async () => {
  const ks = await loadKeys();
  assert.equal(ks[0].keyId, DEFAULT_TRUSTED_KEYS[0].kid);
  await assert.rejects(importKeySet([{ ...V.keys[0], kid: "ed25519:0000000000000000" }], "t"));
});

test("verifyReceipt", async () => {
  const ok = await verifyReceipt(V.receipts.full, { keys: V.keys, logText: V.log_text, messages: V.messages, outputTokenIds: V.output_ids });
  assert.ok(ok.ok);
  assert.deepEqual(Object.keys(ok.levels), ["L1", "L2", "disclosure"]);
  assert.equal((await verifyReceipt(V.receipts.tampered, { keys: V.keys })).ok, false);
  const ho = await verifyReceipt(V.receipts.hash_only, { keys: V.keys, messages: V.messages, salt: V.salt_b64u, outputTokenIds: V.output_ids });
  assert.ok(ho.ok, JSON.stringify(ho.levels));
});

test("r1 and r2 reference vectors verify", async () => {
  assert.equal(RECEIPT_VERSION, "r2");
  assert.deepEqual([...RECEIPT_VERSIONS], ["r1", "r2", "r6-draft"]);
  for (const [name, R, jwk] of [["r1", V1.receipt, V1.public_jwk], ["r2", V2.receipt, V2.public_jwk]]) {
    const keys = [await importJwk(jwk, "test")];
    assert.equal(R.receipt_version, name);
    assert.equal(chainCheckField(R), name === "r2" ? "chain_check" : "chain_fnv");
    assert.equal((await verifyL1(R, keys)).ok, true, name + " L1");
    assert.equal((await verifyL2(R, V1.log)).ok, true, name + " L2");
  }
  const r = V2.receipt;
  assert.ok(!("seed" in r) && !("chain_fnv" in r) && !("kernel_version" in r));
  assert.ok(checkFormat({ ...r, seed: 0 }).includes("unknown field seed"));
  assert.ok(checkFormat({ ...r, receipt_version: "r3" }).some((e) => e.includes("unsupported")));
  const keys = [await importJwk(V2.public_jwk, "test")];
  assert.equal((await verifyL1({ ...r, variant: 1 }, keys)).ok, false);
  assert.equal((await verifyL2({ ...r, chain_check: "0".repeat(16) }, V1.log)).ok, true); // L2 checks chain_digest only
  assert.ok((await verifyL2({ ...r, chain_digest: "0".repeat(64) }, V1.log)).errors.includes("chain_digest mismatch"));
  assert.equal(receiptField(r, "variant"), r.variant);
  assert.equal(receiptField(r, "engine_version"), r.engine_version);
});

// ---- F-10: a key object with a private component is rejected, and its content is never echoed ----
async function syntheticKeyPair() {
  const kp = await globalThis.crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  return { priv: await globalThis.crypto.subtle.exportKey("jwk", kp.privateKey), pub: await globalThis.crypto.subtle.exportKey("jwk", kp.publicKey) };
}
const PRIV_MSG = "key object carries a private component; load the public key instead";

test("importJwk rejects a key object with a private component and does not echo it", async () => {
  const { priv, pub } = await syntheticKeyPair();
  assert.ok(typeof priv.d === "string" && priv.d.length > 20, "synthetic key has a private part");
  await assert.rejects(importJwk(priv, "test"), (e) => {
    assert.equal(e.message, PRIV_MSG);
    assert.ok(!String(e.stack).includes(priv.d) && !String(e.message).includes(priv.x), "no key material in the error");
    return true;
  });
  const ok = await importJwk(pub, "test");
  assert.equal(ok.jwk.x, pub.x);
});

test("a private component is rejected whatever the member name or the wrapper", async () => {
  const { priv, pub } = await syntheticKeyPair();
  for (const m of ["d", "p", "q", "dp", "dq", "qi", "oth", "k"]) {
    await assert.rejects(importJwk({ ...pub, [m]: "x" }, "t"), (e) => e.message === PRIV_MSG, m);
  }
  await assert.rejects(importKeySet([pub, priv], "t"), (e) => e.message === PRIV_MSG);
  await assert.rejects(importKeySet({ keys: [priv] }, "t"), (e) => e.message === PRIV_MSG);
  await assert.rejects(importKeySet(priv, "t"), (e) => e.message === PRIV_MSG);
  assert.equal((await importKeySet({ keys: [pub] }, "t")).length, 1);
});

test("verifyReceipt and loadKeys refuse a key list that contains a private key", async () => {
  const { priv } = await syntheticKeyPair();
  await assert.rejects(loadKeys([priv]), (e) => e.message === PRIV_MSG);
  await assert.rejects(verifyReceipt(V.receipts.hash_only, { keys: { keys: [priv] } }), (e) => e.message === PRIV_MSG && !e.message.includes(priv.d));
  // the bundled and public test keys still load
  assert.ok((await loadKeys(undefined)).length > 0);
  assert.ok((await importKeySet(V.keys, "t")).length > 0);
});

// ---- F1: canonical JSON refuses a lone surrogate (it cannot be written as UTF-8) ----
import { canonicalString, canonicalBytes } from "../dist/index.js";
test("canonical JSON rejects a lone surrogate in a value, a key or a nested place", () => {
  for (const bad of ["\ud800", "a\udc00b", "\ud83d", "\ude00\ud83d", { a: "\udfff" }, ["x", ["\ud800"]], { ["k\ud800"]: 1 }]) {
    assert.throws(() => canonicalString(bad), /lone surrogate/);
    assert.throws(() => canonicalBytes(bad), /lone surrogate/);
  }
});
test("canonical JSON still writes valid surrogate pairs and other text", () => {
  assert.equal(canonicalString("\ud83d\ude00"), '"\u{1F600}"');
  assert.equal(canonicalString({ b: "\u00e9", a: "\ud83d\ude00" }), '{"a":"\u{1F600}","b":"\u00e9"}');
  assert.deepEqual([...canonicalBytes("\ud83d\ude00")], [0x22, 0xf0, 0x9f, 0x98, 0x80, 0x22]);
});

// ---- W-02 (F15): with the signature check off, a "format" level reports the receipt format ----
test("checkSignature:false adds a format level (and no L1)", async () => {
  const r = V.receipts.hash_only;
  const res = await verifyReceipt(r, { checkSignature: false });
  assert.deepEqual(Object.keys(res.levels), ["format"]);
  assert.deepEqual(res.levels.format, { level: "format", ok: true, errors: [] });
  assert.equal(res.ok, true);
  const withKeys = await verifyReceipt(r, { keys: V.keys });
  assert.deepEqual(Object.keys(withKeys.levels), ["L1"], "no format level when the signature is checked");
});
test("checkSignature:false still fails a receipt with a bad format, and does not check the signature", async () => {
  const bad = { ...V.receipts.hash_only }; delete bad.receipt_id;
  const res = await verifyReceipt(bad, { checkSignature: false });
  assert.equal(res.ok, false);
  assert.equal(res.levels.format.ok, false);
  assert.ok(res.levels.format.errors.length > 0);
  const forged = { ...V.receipts.hash_only, signature: "A".repeat(86) };
  assert.equal((await verifyReceipt(forged, { checkSignature: false })).ok, true, "a wrong signature is not looked at");
  assert.equal((await verifyReceipt(forged, { keys: V.keys })).ok, false);
});
test("checkSignature:false runs with the other levels", async () => {
  const res = await verifyReceipt(V.receipts.hash_only, { checkSignature: false, logText: V.log_text });
  assert.deepEqual(Object.keys(res.levels), ["format", "L2"]);
});

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { b64u, b64uDecode, checkFormat, DEFAULT_TRUSTED_KEYS, importKeySet, importJwk, logDigests, verifyDisclosure,
  verifyL1, verifyL2, verifyReceipt, loadKeys, RECEIPT_VERSION, RECEIPT_VERSIONS, chainCheckField, receiptField } from "../dist/index.js";
import { V } from "./mock.mjs";
import { webcrypto } from "node:crypto";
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
  const subtle = (globalThis.crypto ?? webcrypto).subtle; // Node 18 has no global WebCrypto
  const kp = await subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  return { priv: await subtle.exportKey("jwk", kp.privateKey), pub: await subtle.exportKey("jwk", kp.publicKey) };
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
  assert.deepEqual(res.levels.format, { level: "format", ok: true, errors: [], warnings: [] });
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

// ---- Transition profile T-1 to T-7: accepted now with a warning that names the id (rejected from 1.0.0) ----
import { formatWarnings, receiptTextWarnings, parseLogV2, logDigestsV2, chainV2, importJwk as _importJwk } from "../dist/index.js";
const ids = (w) => w.map((x) => x.split(":")[0]);
const flipLast = (s) => { const A = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"; return s.slice(0, -1) + A[A.indexOf(s.at(-1)) ^ 1]; };
const H64 = "a".repeat(64), HC64 = "b".repeat(64);
const v2text = async (extra = "", pi = "0") => { const lines = [{ pi: BigInt(pi), j: 0n, h: H64, hc: HC64 }]; return "FORMAT idemcore-log/v2\n" + extra + pi + " 0 " + H64 + " " + HC64 + "\nCHAIN " + await chainV2(lines) + "\n"; };

test("T-1: an empty line in a v2 log gives a warning, not an error; the final LF is not an empty line", async () => {
  const clean = await logDigestsV2(await v2text());
  assert.deepEqual([clean.errors, clean.warnings], [[], []]);
  const d = await logDigestsV2(await v2text("\n"));
  assert.deepEqual(d.errors, []);
  assert.deepEqual(ids(d.warnings), ["T-1"]);
  assert.equal(ids((await logDigestsV2((await v2text()) + "\n")).warnings).join(), "T-1", "a blank line before the end counts, the final LF does not");
  assert.deepEqual(ids((await logDigestsV2(await v2text("\n\n"))).warnings), ["T-1", "T-1"]);
  assert.deepEqual(parseLogV2("# c\n").warnings, []);
});
test("T-2: pi or j above 2^53 - 1 gives a warning; 2^53 - 1 does not", async () => {
  assert.deepEqual((await logDigestsV2(await v2text("", "9007199254740991"))).warnings, []);
  const d = await logDigestsV2(await v2text("", "9007199254740992"));
  assert.deepEqual(d.errors, []);
  assert.deepEqual(ids(d.warnings), ["T-2"]);
  const t = "FORMAT idemcore-log/v2\n0 9007199254740993 " + H64 + " " + HC64 + "\nCHAIN " + "0".repeat(64) + "\n";
  assert.deepEqual(ids(parseLogV2(t).warnings), ["T-2"]);
});
test("T-3: duplicate keys and number literals with a fraction or exponent are found in JSON text", () => {
  assert.deepEqual(receiptTextWarnings('{"a":1,"b":[1,2,{"c":-3}],"d":"x","e":null,"f":true}'), []);
  assert.deepEqual(ids(receiptTextWarnings('{"a":1,"a":2}')), ["T-3"]);
  assert.deepEqual(ids(receiptTextWarnings('{"a":1,"a":2,"a":3}')), ["T-3", "T-3"]);
  assert.deepEqual(ids(receiptTextWarnings('{"x":20.0,"y":2e1,"z":-0.5,"w":1E+2}')), ["T-3", "T-3", "T-3", "T-3"]);
  assert.deepEqual(ids(receiptTextWarnings('{"o":{"k":1},"p":{"k":2}}')), [], "the same key in two objects is not a duplicate");
  assert.deepEqual(ids(receiptTextWarnings('{"o":{"k":1,"k":2}}')), ["T-3"]);
  assert.deepEqual(ids(receiptTextWarnings('[{"a":1,"a":1.5}]')), ["T-3", "T-3"]);
  for (const bad of ["", "{", '{"a":}', '{"a":1,}', "NaN", '{"a":1} x', '{"a" 1}', '"abc']) assert.throws(() => receiptTextWarnings(bad), /not JSON/, bad);
});
test("T-4 and T-5: an empty id string or a negative variant gives a warning in the format level and in L1", async () => {
  const r = V.receipts.hash_only;
  assert.deepEqual(formatWarnings(r), []);
  const f = "variant" in r ? "variant" : "seed";
  for (const [patch, id] of [[{ model_id: "" }, "T-4"], [{ receipt_id: "" }, "T-4"], [{ engine_build: "" }, "T-4"], [{ [f]: -1 }, "T-5"]]) {
    const m = { ...r, ...patch };
    const res = await verifyReceipt(m, { checkSignature: false });
    assert.equal(res.levels.format.ok, true, JSON.stringify(patch));
    assert.deepEqual(ids(res.warnings), [id], JSON.stringify(patch));
    const l1 = await verifyL1(m, await importKeySet(V.keys, "t"));
    assert.deepEqual(ids(l1.warnings), [id], "L1 reports it too, even though the signature no longer matches");
  }
  assert.deepEqual(ids(formatWarnings({ ...r, model_id: "", [f]: -2 })), ["T-4", "T-5"]);
});
test("T-6: a signature or a key value with non-zero unused bits verifies and gives a warning", async () => {
  const keys = await importKeySet(V.keys, "t");
  const r = V.receipts.hash_only;
  assert.equal((await verifyL1(r, keys)).warnings.length, 0);
  const s = { ...r, signature: flipLast(r.signature) };
  assert.notEqual(s.signature, r.signature);
  const res = await verifyReceipt(s, { keys: V.keys });
  assert.equal(res.ok, true);
  assert.deepEqual(ids(res.warnings), ["T-6"]);
  const jwk = V.keys[0], k2 = { ...jwk, x: flipLast(jwk.x) };
  assert.notEqual(k2.x, jwk.x);
  const key = await _importJwk(k2, "t");
  assert.equal(key.keyId, (await _importJwk(jwk, "t")).keyId, "the same key bytes");
  const res2 = await verifyReceipt(r, { keys: [k2] });
  assert.equal(res2.ok, true);
  assert.deepEqual(ids(res2.warnings), ["T-6"]);
  assert.deepEqual(ids((await verifyReceipt(s, { keys: [k2] })).warnings), ["T-6", "T-6"]);
});
test("kid may be absent and must match when present", async () => {
  const { kid: _k, ...noKid } = V.keys[0];
  assert.equal((await _importJwk(noKid, "t")).keyId, (await _importJwk(V.keys[0], "t")).keyId);
  for (const bad of ["", "ed25519:0000000000000000", null]) await assert.rejects(_importJwk({ ...V.keys[0], kid: bad }, "t"), /does not match/);
});
test("T-7: a key set with no key loads and gives a warning (and nothing verifies)", async () => {
  const r = V.receipts.hash_only;
  for (const keys of [[], { keys: [] }]) {
    const res = await verifyReceipt(r, { keys });
    assert.equal(res.ok, false);
    assert.deepEqual(ids(res.warnings), ["T-7"]);
    assert.match(res.levels.L1.errors[0], /unknown key_id/);
  }
  assert.deepEqual((await verifyL1(r, await importKeySet(V.keys, "t"))).warnings, []);
});

// ---- D10: warnings is optional on the result types, and the SDK always fills it ----
test("D10: every result the SDK returns carries a warnings list", async () => {
  const r = V.receipts.hash_only;
  const res = await verifyReceipt(r, { keys: V.keys });
  assert.ok(Array.isArray(res.warnings));
  for (const lv of Object.values(res.levels)) assert.ok(Array.isArray(lv.warnings), lv.level);
  const nosig = await verifyReceipt(r, { checkSignature: false });
  assert.ok(Array.isArray(nosig.levels.format.warnings));
  assert.ok(Array.isArray((await verifyL1(r, await importKeySet(V.keys, "t"))).warnings));
});

// ---- the Node 18 fallback to node:crypto is registered by the main entry, not by the shared byte helpers ----
import { spawnSync } from "node:child_process";
test("without globalThis.crypto the main entry still hashes (node:crypto fallback)", () => {
  const code = 'Object.defineProperty(globalThis, "crypto", { value: undefined, configurable: true });' +
    'const S = await import("./dist/index.js"); console.log(await S.promptHash([{role:"user",content:"x"}], new Uint8Array(16)));';
  const p = spawnSync(process.execPath, ["--input-type=module", "-e", code], { cwd: new URL("..", import.meta.url).pathname, encoding: "utf8" });
  assert.equal(p.status, 0, p.stderr);
  assert.match(p.stdout.trim(), /^[0-9a-f]{64}$/);
});

// ---- D7: the text hash refuses a lone surrogate (it must not become U+FFFD, which would give two texts one hash) ----
import { textHash, promptHash, normalizeText } from "../dist/index.js";
test("D7: textHash rejects a lone surrogate, as canonical JSON and the prompt hash do", async () => {
  const salt = b64uDecode("AAECAwQFBgcICQoLDA0ODw");
  for (const bad of ["a\ud800b", "a\udc00b", "\ud83d", "\ude00\ud83d", "x\udfff"])
    assert.throws(() => textHash(bad, salt), /lone surrogate/, JSON.stringify(bad));
  assert.throws(() => promptHash([{ role: "user", content: "a\ud800b" }], salt), /lone surrogate/);
});
test("D7: textHash is unchanged for valid text (pairs, astral, NUL, BOM, combining marks, the R1 vectors)", async () => {
  const salt = b64uDecode("AAECAwQFBgcICQoLDA0ODw");
  for (const t of V1.text) assert.equal(await textHash(t.text, b64uDecode(b64u(Uint8Array.from(Buffer.from(V1.salt_hex, "hex"))))), t.hash_salted, JSON.stringify(t.text));
  assert.equal(await textHash("\ud83d\ude00", salt), await textHash("\u{1F600}", salt));
  assert.equal(await textHash("e\u0301", salt), await textHash("\u00e9", salt));
  assert.equal(normalizeText("a\ud800b"), "a\ud800b"); // normalizeText itself is not a hash and still returns what it is given
  for (const t of ["a\u0000b", "\ufeffa", "a\r\nb"]) assert.equal(typeof (await textHash(t, salt)), "string");
});

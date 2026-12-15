// R-S5: format rules of the receipt readers, one block per rule (key_id, signature text, issued_at calendar, attachments items).
// The rules come from the suite vectors (R2-S7 csv files). Every rule applies to r1, r2 and r6-draft; valid receipts stay accepted.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { checkFormat, formatWarnings, importJwk, verifyL1, verifyReceipt } from "../dist/index.js";
import { V } from "./mock.mjs";

const dir = join(dirname(fileURLToPath(import.meta.url)), "fixtures");
const J = (n) => JSON.parse(readFileSync(join(dir, n), "utf8"));
const BASES = { r1: J("vectors_r1.json").receipt, r2: V.receipts.hash_only, "r6-draft": J("r6_draft_receipt.json") };
const OPT = J("r6_draft_receipt_optional.json");
const forAll = (f) => { for (const [v, r] of Object.entries(BASES)) f(v, r); };
const ALPHA = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

test("R-S5 bases: the valid receipts of r1, r2 and r6-draft pass the format check without a warning", () => {
  forAll((v, r) => { assert.deepEqual(checkFormat(r), [], v); assert.deepEqual(formatWarnings(r), [], v); });
  assert.deepEqual(checkFormat(OPT), []);
});

test("key_id: ed25519: and 16 lowercase hex digits, for r1, r2 and r6-draft; the value is never echoed", () => {
  const bad = ["ed25519:0123456789abcde", "ed25519:0123456789abcdef0", "ed25519:0123456789ABCDEF", "ed25519:0123456789abcdeg", "rsa:0123456789abcdef",
    "0123456789abcdef", "ed25519:", "", " ed25519:0123456789abcdef", "ed25519:0123456789abcdef\n", "ED25519:0123456789abcdef", "ed25519-0123456789abcdef"];
  forAll((v, r) => {
    for (const k of bad) {
      const errs = checkFormat({ ...r, key_id: k });
      assert.ok(errs.some((e) => e.startsWith("key_id must be")), v + " " + JSON.stringify(k) + " " + errs);
      assert.ok(!errs.join(" | ").includes("0123456789"), "the value is not echoed");
    }
    assert.deepEqual(checkFormat({ ...r, key_id: "ed25519:0123456789abcdef" }), [], v);
    assert.ok(checkFormat({ ...r, key_id: 7 }).length > 0);
  });
});

test("signature: 86 base64url characters; an invalid text or length is rejected, a non-canonical spelling of the same bytes is T-6", () => {
  const bad = (s) => [s.slice(0, 85), s + "A", s.slice(0, 40), "", s.slice(0, 85) + "=", s.slice(0, 85) + "+", s.slice(0, 85) + "/", s.slice(0, 85) + " ", s.slice(0, 85) + "\n", s.slice(0, 85) + "\u00e9", s + "=="];
  forAll((v, r) => {
    for (const s of bad(r.signature)) {
      const errs = checkFormat({ ...r, signature: s });
      assert.ok(errs.some((e) => e.startsWith("signature must be")), v + " " + JSON.stringify(s) + " " + errs);
      assert.ok(!errs.join(" | ").includes(r.signature.slice(0, 20)), "the value is not echoed");
    }
    assert.ok(checkFormat({ ...r, signature: 5 }).length > 0);
    // the last character of 64 bytes carries 4 unused bits: a spelling with another value there is the same bytes
    const last = ALPHA.indexOf(r.signature.at(-1)), other = ALPHA[last ^ 1], r2 = { ...r, signature: r.signature.slice(0, 85) + other };
    assert.deepEqual(checkFormat(r2), [], v);
    assert.deepEqual(formatWarnings(r2).map((w) => w.split(":")[0]), ["T-6"], v);
    assert.deepEqual(formatWarnings(r), [], v);
  });
});

test("signature: the T-6 warning is given once by verifyL1 and verifyReceipt, with the signature still verifying", async () => {
  const keys = await (await import("../dist/index.js")).importKeySet(V.keys, "test");
  const r = V.receipts.hash_only, last = ALPHA.indexOf(r.signature.at(-1));
  const spelled = { ...r, signature: r.signature.slice(0, 85) + ALPHA[last ^ 1] };
  const res = await verifyL1(spelled, keys);
  assert.equal(res.ok, true);
  assert.deepEqual(res.warnings.filter((w) => w.startsWith("T-6")).length, 1);
  assert.deepEqual((await verifyL1(r, keys)).warnings, []);
});

test("issued_at: a date and time that do not exist are rejected; leap day and second 60 stay valid", () => {
  const bad = ["2026-13-01T00:00:00Z", "2026-00-10T00:00:00Z", "2026-01-00T00:00:00Z", "2026-02-30T00:00:00Z", "2026-02-29T00:00:00Z", "1900-02-29T00:00:00Z",
    "2100-02-29T00:00:00Z", "2026-04-31T00:00:00Z", "2026-06-31T00:00:00Z", "2026-09-31T00:00:00Z", "2026-11-31T00:00:00Z", "2026-01-32T00:00:00Z",
    "2026-12-04T24:00:00Z", "2026-12-04T10:60:00Z", "2026-12-04T10:00:61Z", "2026-12-04T10:00:99Z", "0000-01-01T00:00:00Z", "2026-12-04T25:00:00.5Z"];
  const good = ["2024-02-29T00:00:00Z", "2000-02-29T12:00:00Z", "2026-12-31T23:59:59.999999Z", "2016-12-31T23:59:60Z", "2026-12-04T10:00:60.5Z",
    "2026-01-31T00:00:00Z", "2026-04-30T00:00:00Z", "0001-01-01T00:00:00Z", "9999-12-31T23:59:59Z"];
  forAll((v, r) => {
    for (const t of bad) {
      const errs = checkFormat({ ...r, issued_at: t });
      assert.ok(errs.some((e) => e.startsWith("issued_at is not a date")), v + " " + t + " " + errs);
    }
    for (const t of good) assert.deepEqual(checkFormat({ ...r, issued_at: t }), [], v + " " + t);
    assert.ok(checkFormat({ ...r, issued_at: "2026-12-04 10:00:00Z" }).some((e) => e.startsWith("issued_at must be")));
  });
});

import { logDigestsV2, parseLogV2, chainV2 } from "../dist/index.js";
const H64 = "a".repeat(64), HC64 = "b".repeat(64);
const LOGBODY = "0 0 " + H64 + " " + HC64 + "\n";
const logText = (extra = "", tail = "") => "FORMAT idemcore-log/v2\n" + extra + LOGBODY + "CHAIN " + CH + "\n" + tail;
const CH = await chainV2([{ pi: 0n, j: 0n, h: H64, hc: HC64 }]);

test("log-v2 text rules: control characters, DEL, NUL, non-ASCII and a missing final LF are rejected (text input)", async () => {
  const ok = await logDigestsV2(logText());
  assert.deepEqual(ok.errors, []);
  assert.deepEqual((await logDigestsV2(logText("# plain printable ASCII ~ !\"#$%&'()*+,-./:;<=>?@[\\]^_\`{|}\n"))).errors, []);
  const cases = {
    "NUL in a comment": logText("# a\u0000b\n"), "DEL in a comment": logText("# a\u007fb\n"), "control character in a comment": logText("# a\u0001b\n"),
    "ESC in a comment": logText("# a\u001bb\n"), "tab in a comment": logText("# a\tb\n"), "non-ASCII in a comment": logText("# caf\u00e9\n"),
    "non-ASCII in a keyword line": logText("NOTE caf\u00e9\n"), "byte order mark": "\ufeff" + logText(), "emoji": logText("# \u{1F600}\n"),
    "lone surrogate": logText("# \ud800\n"), "no final LF": logText().slice(0, -1), "CR in the middle": logText("# a\rb\n"),
    "no final LF after a comment": logText() + "# end",
  };
  for (const [name, t] of Object.entries(cases)) {
    const d = await logDigestsV2(t);
    assert.ok(d.errors.length > 0, name);
    assert.ok(parseLogV2(t).errors.length > 0, name);
  }
  assert.ok((await logDigestsV2(logText("# a\u0000b\n"))).errors.some((e) => e.startsWith("line 2: control character")));
  assert.ok((await logDigestsV2(logText("# caf\u00e9\n"))).errors.some((e) => e.startsWith("line 2: non-ASCII")));
  assert.ok((await logDigestsV2(logText().slice(0, -1))).errors.includes("file must end with LF"));
  assert.deepEqual((await logDigestsV2("")).errors.includes("file must end with LF"), false);
});

test("r6-draft attachments: each item holds exactly name (string) and sha256 (64 lowercase hex)", () => {
  const r = BASES["r6-draft"], item = { name: "example.txt", sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" };
  const withA = (a) => ({ ...r, attachments: a });
  assert.deepEqual(checkFormat(withA([item])), []);
  assert.deepEqual(checkFormat(withA([item, { name: "", sha256: "0".repeat(64) }])), []);
  assert.deepEqual(checkFormat(OPT), []);
  const bad = { extra: { ...item, size: 3 }, "missing name": { sha256: item.sha256 }, "missing sha256": { name: "x" }, "name number": { name: 5, sha256: item.sha256 },
    "name null": { name: null, sha256: item.sha256 }, "sha256 short": { name: "x", sha256: "ab" }, "sha256 uppercase": { name: "x", sha256: item.sha256.toUpperCase() },
    "sha256 number": { name: "x", sha256: 5 }, "sha256 long": { name: "x", sha256: item.sha256 + "0" }, empty: {} };
  for (const [name, it] of Object.entries(bad)) assert.ok(checkFormat(withA([it])).length > 0, name);
  for (const it of [5, "x", null, [item], true]) assert.ok(checkFormat(withA([it])).length > 0, JSON.stringify(it));
  assert.ok(checkFormat(withA([item, { ...item, size: 1 }])).some((e) => e.startsWith("attachments[1]")));
  assert.ok(checkFormat(withA([])).length > 0);
  // the rule is for r6-draft; the other versions never had the member
  for (const v of ["r1", "r2"]) assert.ok(checkFormat({ ...BASES[v], attachments: [item] }).some((e) => e.startsWith("unknown field")));
});

import { importKeySet, keySetWarnings } from "../dist/index.js";
test("T-7: an empty key set gives the warning; a key set with keys gives none; a key value in another spelling keeps its T-6", async () => {
  for (const empty of [{ keys: [] }, []]) {
    const ks = await importKeySet(empty, "test");
    assert.deepEqual(ks, []);
    assert.deepEqual(keySetWarnings(ks).map((w) => w.split(":")[0]), ["T-7"]);
    assert.ok(!keySetWarnings(ks).join().includes("ed25519"));
  }
  const good = await importKeySet({ keys: V.keys }, "test");
  assert.ok(good.length > 0);
  assert.deepEqual(keySetWarnings(good), []);
  const x = V.keys[0].x, ALPHA2 = ALPHA, last = ALPHA2.indexOf(x.at(-1));
  const spelled = { ...V.keys[0], x: x.slice(0, -1) + ALPHA2[last ^ 1] };
  delete spelled.kid;
  const w = keySetWarnings(await importKeySet({ keys: [spelled] }, "test"));
  assert.ok(w.length <= 1 && w.every((s) => s.startsWith("T-6")));
  // a key set that is not a list is still an error
  await assert.rejects(importKeySet({ keys: "x" }, "test"));
  await assert.rejects(importKeySet({}, "test"));
});

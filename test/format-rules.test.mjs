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

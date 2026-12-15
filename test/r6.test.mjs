// r6-draft receipts (commit to a format v2 log through log_format + log_chain).
// Fixtures: the public test vectors of idemcore-verifier, and r6_chat_vector.json, a synthetic hash_only chat
// receipt with its v2 log and disclosure data, written with the open verifier and signed with a public test key.
// All synthetic; no production data.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { Idemcore, checkFormat, importJwk, logDigestsV2, parseLogV2, verifyL1, verifyL2, verifyReceipt,
  RECEIPT_VERSIONS, R6_DRAFT } from "../dist/index.js";

const dir = join(dirname(fileURLToPath(import.meta.url)), "fixtures");
const J = (n) => JSON.parse(readFileSync(join(dir, n), "utf8"));
const R = J("r6_draft_receipt.json"), RO = J("r6_draft_receipt_optional.json"), SHARE = J("r6_draft_share.json");
const LOG = readFileSync(join(dir, "r6_draft.log"), "utf8");
const KEY = await importJwk(J("r6_draft_test_key.jwk.json"), "test");
const KEY_OPT = await importJwk(J("r6_draft_optional_key.jwk.json"), "test");
const CHAT = J("r6_chat_vector.json");
const KEY_CHAT = await importJwk(CHAT.public_jwk, "test");

test("r6-draft is a supported version", () => {
  assert.ok(RECEIPT_VERSIONS.includes(R6_DRAFT));
  assert.deepEqual([...RECEIPT_VERSIONS], ["r1", "r2", "r6-draft"]);
  assert.deepEqual(checkFormat(R), []);
  assert.deepEqual(checkFormat(RO), []);
});

test("synthetic r6-draft vectors: L1 and L2", async () => {
  for (const [r, k] of [[R, KEY], [RO, KEY_OPT], [SHARE.receipt, KEY]]) {
    assert.equal((await verifyL1(r, [k])).ok, true, r.receipt_id + " L1");
    const log = r === SHARE.receipt ? SHARE.log_text : LOG;
    const l2 = await verifyL2(r, log);
    assert.ok(l2.ok, r.receipt_id + " L2 " + l2.errors);
    assert.equal(l2.positions, r.prompt_tokens + r.output_tokens);
    assert.deepEqual(l2.checked, ["log_chain", "positions"]);
  }
  const all = await verifyReceipt(R, { keys: [KEY], logText: LOG });
  assert.ok(all.ok);
  assert.deepEqual(Object.keys(all.levels), ["L1", "L2"]);
});

test("synthetic r6-draft chat receipt: L1, L2 and disclosure", async () => {
  const r = CHAT.receipt;
  assert.equal(r.receipt_version, "r6-draft");
  const res = await verifyReceipt(r, { keys: [KEY_CHAT], logText: CHAT.log_text, messages: CHAT.messages, salt: CHAT.salt_b64u,
    outputTokenIds: CHAT.output_token_ids, outputText: CHAT.output_text });
  assert.ok(res.ok, JSON.stringify(res.levels));
  assert.deepEqual(Object.keys(res.levels), ["L1", "L2", "disclosure"]);
  assert.equal(res.levels.L2.positions, r.prompt_tokens + r.output_tokens);
  assert.equal((await logDigestsV2(CHAT.log_text)).chain, r.log_chain);
  // Not signed by the bundled production key.
  assert.match((await verifyReceipt(r, { logText: CHAT.log_text })).levels.L1.errors[0], /unknown key_id/);
  // Disclosure catches a different answer text.
  const wrong = await verifyReceipt(r, { keys: [KEY_CHAT], salt: CHAT.salt_b64u, outputText: "Red, green and blue." });
  assert.equal(wrong.ok, false);
});

test("client.verifyLocal accepts a fresh r6-draft receipt and its v2 log (ok: true)", async () => {
  const r = CHAT.receipt;
  const fetch = async (url) => {
    assert.match(new URL(url).pathname, new RegExp(`/v1/receipts/${r.receipt_id}/log$`));
    return new Response(JSON.stringify({ receipt_id: r.receipt_id, receipt: r, log_format: "idemcore-log/v2", log_text: CHAT.log_text }),
      { status: 200, headers: { "content-type": "application/json" } });
  };
  const c = new Idemcore({ apiKey: "ick_" + "A".repeat(43), baseURL: "https://api.test/v1", fetch });
  const chat = { receiptId: r.receipt_id, receipt: r, text: CHAT.output_text, messages: CHAT.messages, salt: CHAT.salt_b64u,
    outputTokenIds: CHAT.output_token_ids };
  const v = await c.verifyLocal(chat, { keys: CHAT.public_jwk });
  assert.equal(v.ok, true, JSON.stringify(v.levels));
  assert.deepEqual(v.levels.disclosure.checked, ["prompt_hash", "output_token_hash", "output_text_hash"]);
  const tampered = await c.verifyLocal({ ...chat, receipt: { ...r, output_tokens: r.output_tokens + 1 } }, { keys: CHAT.public_jwk });
  assert.equal(tampered.ok, false);
  assert.equal(tampered.levels.L1.ok || tampered.levels.L2.ok, false);
});

test("tampered r6-draft receipts fail", async () => {
  const bad = async (patch, level, why) => {
    const r = { ...R, ...patch };
    const res = level === "L1" ? await verifyL1(r, [KEY]) : await verifyL2(r, LOG);
    assert.equal(res.ok, false, why);
  };
  await bad({ output_tokens: R.output_tokens + 1 }, "L1", "token count is signed");
  await bad({ model_id: "other" }, "L1", "model_id is signed");
  await bad({ variant: 1 }, "L1", "variant is signed");
  await bad({ log_chain: "0".repeat(64) }, "L1", "log_chain is signed");
  await bad({ signature: R.signature.slice(0, -2) + "AA" }, "L1", "signature");
  await bad({ log_chain: "0".repeat(64) }, "L2", "log_chain vs log");
  await bad({ output_tokens: R.output_tokens + 1 }, "L2", "positions vs receipt");
  const { request_id: _a, ...noReq } = RO;
  assert.equal((await verifyL1(noReq, [KEY_OPT])).ok, false, "request_id removed");
  assert.equal((await verifyL1({ ...RO, attachments: [{ name: "x.txt", sha256: RO.attachments[0].sha256 }] }, [KEY_OPT])).ok, false, "attachment edited");
  assert.equal((await verifyL1({ ...R, key_id: "ed25519:0000000000000000" }, [KEY])).ok, false, "unknown key");
});

test("r6-draft format rules", () => {
  const has = (patch, text) => assert.ok(checkFormat({ ...R, ...patch }).some((e) => e.includes(text)), JSON.stringify(checkFormat({ ...R, ...patch })));
  has({ log_format: "idemcore-log/r1-public" }, "log_format must be idemcore-log/v2");
  has({ log_chain: "A".repeat(64) }, "log_chain must be 64 lowercase hex");
  has({ chain_digest: "0".repeat(64) }, "unknown field chain_digest");
  has({ chain_check: "0".repeat(16) }, "unknown field chain_check");
  has({ extra: 1 }, "unknown field extra");
  has({ privacy: "x" }, "privacy");
  has({ prompt_tokens: 0 }, "token counts");
  has({ issued_at: "2026-12-04 10:44:30" }, "issued_at");
  has({ attachments: [] }, "attachments must be a non-empty list");
  has({ attachments: "x" }, "attachments must be a non-empty list");
  has({ variant: 0.5 }, "variant");
  const { log_chain: _l, ...missing } = R;
  assert.ok(checkFormat(missing).includes("missing field log_chain"));
  assert.ok(checkFormat({ ...R, receipt_version: "r7" }).some((e) => e.includes("unsupported")));
});

test("format v2 log rules", async () => {
  const d = await logDigestsV2(LOG);
  assert.deepEqual(d.errors, []);
  assert.equal(d.chain, R.log_chain);
  assert.equal(d.claimed_chain, d.chain);
  const bad = async (text, re) => {
    const res = await verifyL2(R, text);
    assert.equal(res.ok, false);
    assert.ok(res.errors.some((e) => re.test(e)), res.errors.join(" | "));
  };
  await bad(LOG.replace(/^(0 0 )./m, "$1f"), /CHAIN mismatch/); // one digest changed
  await bad(LOG.replace(/^CHAIN.*\n?/m, ""), /no CHAIN line/);
  await bad(LOG.replace("FORMAT idemcore-log/v2\n", ""), /not a format v2 log/);
  await bad(LOG.replace("idemcore-log/v2", "idemcore-log/v3"), /unsupported format/);
  await bad(LOG.replace(/\n/g, "\r\n"), /CRLF/);
  await bad(LOG.replace(/^(0 1 .*)$/m, "$1\n$1"), /duplicate position/);
  await bad(LOG.replace(/^(0 1 .*)$/m, ""), /log_chain mismatch|CHAIN mismatch/); // line removed
  await bad(LOG.replace(/^0 1 /m, "0  1 "), /canonical form/);
  await bad(LOG.replace(/^0 1 /m, "0 01 "), /decimal without leading zeros/);
  await bad(LOG + "ALL 0123456789abcdef\n", /ALL lines are not valid/);
  await bad("0 0 " + "a".repeat(64) + " " + "b".repeat(64) + "\n", /not a format v2 log/);
  assert.ok(parseLogV2("FORMAT idemcore-log/v2\nCHAIN " + "0".repeat(64) + "\n").errors.length === 0);
});

test("old receipt versions still use their own log format", async () => {
  // An r6-draft receipt does not accept the earlier log format, and r1/r2 receipts do not accept a v2 log.
  const res = await verifyL2(R, "0 0 1 2\nALL 0123456789abcdef\n");
  assert.equal(res.ok, false);
  const V2 = J("vectors_r2.json");
  const r2 = await verifyL2(V2.receipt, LOG);
  assert.equal(r2.ok, false);
  assert.match(r2.errors[0], /format v2/);
});

// ---- Transition profile: an empty line in the v2 log gives a T-1 warning on the L2 level; the receipt still verifies ----
test("r6-draft: an empty line in the log keeps L2 ok and adds a T-1 warning", async () => {
  const lines = LOG.split("\n");
  const withBlank = [lines[0], "", ...lines.slice(1)].join("\n");
  const clean = await verifyReceipt(R, { keys: [KEY], logText: LOG });
  assert.deepEqual([clean.ok, clean.warnings], [true, []]);
  const res = await verifyReceipt(R, { keys: [KEY], logText: withBlank });
  assert.equal(res.ok, true);
  assert.deepEqual(res.levels.L2.warnings.map((w) => w.split(":")[0]), ["T-1"]);
  assert.deepEqual(res.warnings.map((w) => w.split(":")[0]), ["T-1"]);
});

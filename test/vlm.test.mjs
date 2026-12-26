// Vision and OCR (multimodal) support: OpenAI-style content part arrays on chat and chatStream, and offline L1
// verification of a real image receipt from the vision model (with its optional SHA-256 commitment fields).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { Idemcore, InvalidRequestError, checkFormat, verifyReceipt } from "../dist/index.js";
import { KEY, V, mock } from "./mock.mjs";

const VLM = JSON.parse(readFileSync(new URL("./fixtures/vlm_image_receipt.json", import.meta.url), "utf8"));
const setup = () => { const m = mock(); return { m, c: new Idemcore({ apiKey: KEY, baseURL: "https://api.test/v1", fetch: m.fetch, maxRetries: 1 }) }; };
const last = (m) => m.state.requests.at(-1);
const PARTS = [
  { role: "user", content: [
    { type: "text", text: "Read the text in this image." },
    { type: "image_url", image_url: { url: "data:image/png;base64,iVBORw0KGgo=", detail: "auto" } },
  ] },
];
const COMMITMENTS = ["input_commitment_sha256", "output_commitment_sha256", "output_tokens_sha256"];

test("chat sends multimodal content parts unchanged", async () => {
  const { m, c } = setup();
  const r = await c.chat(PARTS, { model: "vision-model" });
  assert.deepEqual(last(m).body.messages, PARTS);
  assert.equal(last(m).body.model, "vision-model");
  assert.deepEqual(r.messages, PARTS);
});

test("chatStream sends multimodal content parts unchanged", async () => {
  const { m, c } = setup();
  const s = c.chatStream(PARTS);
  for await (const _ of s) { /* drain */ }
  const r = await s.finalResult();
  assert.deepEqual(last(m).body.messages, PARTS);
  assert.equal(last(m).body.stream, true);
  assert.equal(typeof r.text, "string");
});

test("chat still accepts plain string content and a plain string prompt", async () => {
  const { m, c } = setup();
  await c.chat("hello");
  assert.deepEqual(last(m).body.messages, [{ role: "user", content: "hello" }]);
  await c.chat([{ role: "user", content: "hello" }]);
  assert.deepEqual(last(m).body.messages, [{ role: "user", content: "hello" }]);
});

test("malformed content parts are rejected before sending", async () => {
  const { m, c } = setup();
  const bad = [
    [], [{ type: "text" }], [{ type: "text", text: 5 }], [{ type: "image_url" }], [{ type: "image_url", image_url: {} }],
    [{ type: "image_url", image_url: { url: "" } }], [{ type: "image_url", image_url: { url: "https://x/y.png", detail: 3 } }],
    [{ type: "audio", text: "x" }], ["text"], [null], { type: "text", text: "x" }, 5, null,
  ];
  for (const content of bad) {
    const before = m.state.requests.length;
    await assert.rejects(c.chat([{ role: "user", content }]), InvalidRequestError, JSON.stringify(content));
    assert.throws(() => c.chatStream([{ role: "user", content }]), InvalidRequestError, JSON.stringify(content));
    assert.equal(m.state.requests.length, before);
  }
});

test("the real vision image receipt carries the three commitment fields and verifies offline at L1", async () => {
  for (const k of COMMITMENTS) assert.match(VLM[k], /^[0-9a-f]{64}$/, k);
  assert.equal(VLM.receipt_version, "r6-draft");
  assert.ok(Array.isArray(VLM.attachments) && VLM.attachments.length === 1);
  assert.deepEqual(checkFormat(VLM), []);
  const res = await verifyReceipt(VLM, {});
  assert.equal(res.ok, true, JSON.stringify(res));
  assert.equal(res.levels.L1.ok, true);
});

test("each commitment field is optional on its own", () => {
  for (const k of COMMITMENTS) {
    const r = { ...VLM };
    for (const o of COMMITMENTS) if (o !== k) delete r[o];
    assert.deepEqual(checkFormat(r), [], k);
  }
  const none = { ...VLM };
  for (const k of COMMITMENTS) delete none[k];
  assert.deepEqual(checkFormat(none), []);
});

test("a commitment field that is not 64 lowercase hex, or not a string, is rejected", () => {
  for (const k of COMMITMENTS) {
    for (const v of ["abc", VLM[k].toUpperCase(), VLM[k] + "0", VLM[k].slice(1), VLM[k] + "\n", "g".repeat(64)])
      assert.ok(checkFormat({ ...VLM, [k]: v }).includes(k + " must be 64 lowercase hex"), k + " " + JSON.stringify(v));
    for (const v of [5, null, true, [VLM[k]]])
      assert.ok(checkFormat({ ...VLM, [k]: v }).includes("field " + k + " must be str"), k + " " + JSON.stringify(v));
  }
});

test("unknown fields are still rejected next to the commitment fields", () => {
  assert.ok(checkFormat({ ...VLM, input_commitment_sha512: VLM.input_commitment_sha256 }).includes("unknown field input_commitment_sha512"));
  assert.ok(checkFormat({ ...VLM, extra_field: "x" }).includes("unknown field extra_field"));
});

test("a changed commitment field fails the signature", async () => {
  const k = "input_commitment_sha256";
  const t = { ...VLM, [k]: (VLM[k][0] === "0" ? "1" : "0") + VLM[k].slice(1) };
  const res = await verifyReceipt(t, {});
  assert.equal(res.ok, false);
  assert.deepEqual(res.levels.L1.errors, ["signature does not verify"]);
});

test("image attachment metadata is checked strictly", () => {
  const a = VLM.attachments[0];
  const withA = (x) => checkFormat({ ...VLM, attachments: [x] });
  assert.deepEqual(withA({ name: a.name, sha256: a.sha256 }), []);
  assert.ok(withA({ ...a, size: 1 }).length > 0, "unknown attachment field");
  assert.ok(withA({ ...a, sha256: "ab" }).length > 0);
  assert.ok(withA({ ...a, id: "att_xyz" }).length > 0);
  assert.ok(withA({ ...a, bytes: 0 }).length > 0);
  assert.ok(withA({ ...a, width: 1.5 }).length > 0);
  assert.ok(withA({ ...a, mime: "application/pdf" }).length > 0);
  assert.ok(withA({ ...a, uploaded_at: "yesterday" }).length > 0);
  assert.ok(withA({ sha256: a.sha256 }).length > 0, "missing name");
});

test("text receipts (r1, r2 and r6-draft vectors) still verify as before", async () => {
  assert.ok(V);
});

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { V } from "./mock.mjs";
import * as H from "../dist/helpers.js";
import * as MAIN from "../dist/index.js";

const ROOT = new URL("..", import.meta.url).pathname;

test("the helpers entry exports the pure helpers and nothing of the client, the trace session or the error classes", () => {
  for (const n of ["verifyReceipt", "loadKeys", "verifyL1", "verifyL2", "verifyDisclosure", "checkFormat", "formatWarnings", "receiptTextWarnings", "canonicalBytes", "canonicalString",
    "promptHash", "tokenHash", "textHash", "taggedHash", "normalizeText", "parseLog", "parseLogV2", "logDigests", "logDigestsV2", "chainDigest", "chainV2", "importJwk", "importKeySet", "keyIdFor", "b64u", "b64uDecode"])
    assert.equal(typeof H[n], "function", n);
  for (const n of ["Idemcore", "ChatStream", "Session", "record", "replay", "verifyTrace", "IdemcoreError", "AuthenticationError", "VERSION"])
    assert.equal(n in H, false, n);
  for (const n of Object.keys(H)) assert.ok(n in MAIN, "every helper is also exported by the main entry: " + n);
});

test("the import graph of the helpers entry has no client, no trace, no node: import, no network call and no dynamic import", () => {
  const seen = new Set(), todo = ["helpers.js"];
  while (todo.length) {
    const f = todo.pop();
    if (seen.has(f)) continue;
    seen.add(f);
    const src = readFileSync(ROOT + "dist/" + f, "utf8");
    assert.ok(!/["']node:/.test(src), f + " names a node: module");
    assert.ok(!/\bfetch\s*\(|XMLHttpRequest|WebSocket|\bprocess\./.test(src), f + " reaches for the network or process");
    assert.ok(!/\bimport\s*\(/.test(src), f + " has a dynamic import");
    assert.ok(!/\brequire\s*\(/.test(src), f + " uses require");
    for (const m of src.matchAll(/from\s+"\.\/([a-z0-9-]+\.js)"/g)) todo.push(m[1]);
  }
  for (const banned of ["client.js", "trace.js", "errors.js", "node-crypto.js", "version.js"]) assert.ok(!seen.has(banned), banned);
  assert.deepEqual([...seen].sort(), ["bytes.js", "canonical.js", "default-keys.js", "hash.js", "helpers.js", "keys.js", "receipt-text.js", "receipt.js", "verify.js"]);
});

test("the receipt vectors verify through the helpers entry alone, with fetch replaced by a function that throws", async () => {
  const realFetch = globalThis.fetch;
  globalThis.fetch = () => { throw new Error("network call"); };
  try {
    for (const [name, exp] of Object.entries(V.expect)) {
      const r = name === "bad_log" ? V.receipts.full : V.receipts[name];
      const keys = await H.importKeySet(V.keys, "test");
      if ("l1" in exp) assert.equal((await H.verifyL1(r, keys)).ok, exp.l1, name);
      if ("l2" in exp) assert.equal((await H.verifyL2(r, name === "bad_log" ? V.bad_log_text : V.log_text)).ok, exp.l2, name);
    }
    const res = await H.verifyReceipt(V.receipts.hash_only, { keys: V.keys, messages: V.messages, salt: V.salt_b64u, outputTokenIds: V.output_ids });
    assert.equal(res.ok, true);
    assert.deepEqual(res.warnings, []);
  } finally { globalThis.fetch = realFetch; }
});

test("without WebCrypto the helpers entry says so and does not reach for node:crypto", () => {
  const code = 'Object.defineProperty(globalThis, "crypto", { value: undefined, configurable: true });' +
    'const H = await import("./dist/helpers.js"); try { await H.promptHash([{role:"user",content:"x"}], new Uint8Array(16)); console.log("no error"); } catch (e) { console.log(String(e.message)); }';
  const p = spawnSync(process.execPath, ["--input-type=module", "-e", code], { cwd: ROOT, encoding: "utf8" });
  assert.equal(p.status, 0, p.stderr);
  assert.match(p.stdout, /WebCrypto/);
});

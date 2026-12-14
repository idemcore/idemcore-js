import { test } from "node:test";
import assert from "node:assert/strict";
import { writeFileSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { inspect } from "node:util";
import { Idemcore, AuthenticationError } from "../dist/index.js";

const TOK = "idt_" + "T".repeat(43), SA_KEY = "idsa_" + "S".repeat(43), SA_ID = "11111111-2222-4333-8444-555555555555";
const SA = { type: "idemcore_service_account", version: 1, service_account_id: SA_ID, key: SA_KEY };
function api({ revokeFirst = false } = {}) {
  const st = { minted: 0, auth: [], forms: [] };
  const fetch = async (url, init = {}) => {
    const u = new URL(url);
    if (u.pathname === "/v1/oauth/token") {
      st.forms.push(Object.fromEntries(new URLSearchParams(init.body)));
      const f = st.forms.at(-1);
      if (f.client_secret !== SA_KEY) return new Response(JSON.stringify({ error: "invalid_client", error_description: "unknown service-account key" }), { status: 401 });
      st.minted++; return new Response(JSON.stringify({ access_token: "idt_" + String(st.minted).repeat(43).slice(0, 43), token_type: "Bearer", expires_in: 3600 }), { status: 200 });
    }
    const a = init.headers?.Authorization; st.auth.push(a);
    if (revokeFirst && st.auth.length === 1) return new Response(JSON.stringify({ error: { type: "authentication_error", message: "token revoked" } }), { status: 401 });
    return new Response(JSON.stringify({ data: [{ id: "m", object: "model", owned_by: "idemcore" }] }), { status: 200, headers: { "content-type": "application/json" } });
  };
  return { st, fetch };
}

test("accessToken option and IDEMCORE_ACCESS_TOKEN / IDEMCORE_TOKEN env", async () => {
  const { st, fetch } = api();
  await new Idemcore({ accessToken: TOK, baseURL: "https://api.test", fetch }).models();
  assert.equal(st.auth.at(-1), "Bearer " + TOK);
  for (const name of ["IDEMCORE_ACCESS_TOKEN", "IDEMCORE_TOKEN"]) {
    process.env[name] = TOK; process.env.IDEMCORE_API_KEY = "ick_" + "A".repeat(43);
    try {
      const c = new Idemcore({ baseURL: "https://api.test", fetch });
      await c.models(); assert.equal(st.auth.at(-1), "Bearer " + TOK);   // token env wins over the API key, like the CLI
      assert.ok(!JSON.stringify(c).includes(TOK)); assert.ok(!inspect(c, { showHidden: true, depth: 5 }).includes(TOK));
    } finally { delete process.env[name]; delete process.env.IDEMCORE_API_KEY; }
  }
});

test("service-account key: client-credentials exchange, token reused, renewed once on 401", async () => {
  const { st, fetch } = api();
  const c = new Idemcore({ serviceAccountKey: SA, scopes: ["chat", "receipts:read"], baseURL: "https://api.test", fetch });
  await c.models(); await c.models();
  assert.equal(st.minted, 1);
  assert.deepEqual(st.forms[0], { grant_type: "client_credentials", client_id: "sa:" + SA_ID, client_secret: SA_KEY, scope: "chat receipts:read" });
  assert.ok(st.auth.every((a) => a.startsWith("Bearer idt_")));
  assert.ok(!JSON.stringify(c).includes(SA_KEY)); assert.ok(!inspect(c, { showHidden: true, depth: 5 }).includes(SA_KEY));
  const r = api({ revokeFirst: true });
  await new Idemcore({ serviceAccountKey: SA, baseURL: "https://api.test", fetch: r.fetch }).models();
  assert.equal(r.st.minted, 2); assert.equal(r.st.auth.length, 2); assert.notEqual(r.st.auth[0], r.st.auth[1]);
});

test("keyFile and IDEMCORE_CREDENTIALS_FILE (service account or API key file); bad files are refused", async () => {
  const dir = mkdtempSync(join(tmpdir(), "idc-"));
  const saPath = join(dir, "sa.json"), keyPath = join(dir, "key.json"), badPath = join(dir, "bad.json");
  writeFileSync(saPath, JSON.stringify(SA)); writeFileSync(keyPath, JSON.stringify({ type: "idemcore_api_key", key: "ick_" + "K".repeat(43) }));
  writeFileSync(badPath, JSON.stringify({ ...SA, key: "nope" }));
  const { st, fetch } = api();
  await new Idemcore({ keyFile: saPath, baseURL: "https://api.test", fetch }).models();
  assert.equal(st.minted, 1);
  process.env.IDEMCORE_CREDENTIALS_FILE = keyPath;
  try { await new Idemcore({ baseURL: "https://api.test", fetch }).models(); assert.equal(st.auth.at(-1), "Bearer ick_" + "K".repeat(43)); }
  finally { delete process.env.IDEMCORE_CREDENTIALS_FILE; }
  await assert.rejects(new Idemcore({ keyFile: badPath, baseURL: "https://api.test", fetch }).models(), AuthenticationError);
  await assert.rejects(new Idemcore({ keyFile: join(dir, "missing.json"), baseURL: "https://api.test", fetch }).models(), AuthenticationError);
  assert.throws(() => new Idemcore({ serviceAccountKey: { ...SA, version: 2 }, fetch }), AuthenticationError);
  await assert.rejects(new Idemcore({ serviceAccountKey: { ...SA, key: "idsa_" + "X".repeat(43) }, baseURL: "https://api.test", fetch }).models(), /service-account sign-in failed/);
});

test("no credential at all names every option", async () => {
  await assert.rejects(new Idemcore({ baseURL: "https://api.test", fetch: api().fetch }).models(), /IDEMCORE_ACCESS_TOKEN/);
});

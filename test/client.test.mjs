import { test } from "node:test";
import assert from "node:assert/strict";
import { Idemcore, AuthenticationError, InvalidRequestError, NotFoundError, RateLimitError,
  InsufficientQuotaError, ServiceUnavailableError } from "../dist/index.js";
import { KEY, V, mock } from "./mock.mjs";

const setup = () => { const m = mock(); return { m, c: new Idemcore({ apiKey: KEY, baseURL: "https://api.test/v1", fetch: m.fetch, maxRetries: 1 }) }; };
const last = (m) => m.state.requests.at(-1);

test("health needs no key", async () => {
  const m = mock();
  const h = await new Idemcore({ apiKey: "", baseURL: "https://api.test", fetch: m.fetch }).health();
  assert.equal(h.ok, true);
  assert.equal(last(m).headers.authorization, undefined);
});

test("api key from env, never serialised", async () => {
  const m = mock();
  process.env.IDEMCORE_API_KEY = KEY;
  try {
    const c = new Idemcore({ baseURL: "https://api.test", fetch: m.fetch });
    assert.equal((await c.models())[0].id, "qwen2.5-7b-instruct-q4");
    assert.ok(!JSON.stringify(c).includes(KEY));
    assert.ok(!require_inspect(c).includes(KEY));
  } finally { delete process.env.IDEMCORE_API_KEY; }
});
import { inspect } from "node:util";
function require_inspect(o) { return inspect(o, { showHidden: true, depth: 5 }); }

test("missing or wrong key", async () => {
  const m = mock();
  await assert.rejects(new Idemcore({ apiKey: "", baseURL: "https://api.test", fetch: m.fetch }).models(), AuthenticationError);
  await assert.rejects(new Idemcore({ apiKey: "ick_" + "B".repeat(43), baseURL: "https://api.test", fetch: m.fetch }).models(), AuthenticationError);
});

test("chat returns text and receipt", async () => {
  const { m, c } = setup();
  const r = await c.chat("What is the capital of France?", { maxTokens: 64, privacy: "hash_only" });
  const q = last(m);
  assert.equal(q.path, "/v1/chat/completions");
  assert.equal(q.headers["content-type"], "application/json");
  assert.deepEqual(q.body, { messages: [{ role: "user", content: "What is the capital of France?" }], max_tokens: 64, idemcore: { privacy: "hash_only" } });
  assert.equal(r.text, V.output_text);
  assert.match(r.receiptId, /^rcpt_[0-9a-f]{24}$/);
  assert.equal(r.salt, V.salt_b64u);
  assert.deepEqual(r.outputTokenIds, V.output_ids);
  assert.equal(r.usage.total_tokens, 27);
  assert.equal(r.rateLimit["x-ratelimit-limit-requests"], "60");
});

test("chat validates locally", async () => {
  const { m, c } = setup();
  for (const o of [{ temperature: 0.7 }, { maxTokens: 0 }, { maxTokens: 4096 }, { privacy: "public" }])
    await assert.rejects(c.chat("hi", o), InvalidRequestError);
  await assert.rejects(c.chat([]), InvalidRequestError);
  await c.chat("hi", { temperature: 0 });
  assert.equal("temperature" in last(m).body, false);
});

test("verifyLocal: L1 + L2 + disclosure", async () => {
  const { c } = setup();
  const r = await c.chat(V.messages);
  const res = await c.verifyLocal(r, { keys: V.keys });
  assert.ok(res.ok, JSON.stringify(res.levels));
  assert.deepEqual(Object.keys(res.levels), ["L1", "L2", "disclosure"]);
  assert.deepEqual(res.levels.disclosure.checked, ["prompt_hash", "output_token_hash", "output_text_hash"]);
  const bundled = await c.verifyLocal(r);
  assert.equal(bundled.ok, false);
  assert.match(bundled.levels.L1.errors[0], /unknown key_id/);
  r.text = "The capital of France is Lyon.";
  assert.equal((await c.verifyLocal(r, { keys: V.keys, fetchLog: false })).ok, false);
});

test("receipt endpoints", async () => {
  const { m, c } = setup();
  const id = V.receipts.full.receipt_id;
  assert.deepEqual(await c.getReceipt(id), V.receipts.full);
  const log = await c.getReceiptLog(id);
  assert.equal(log.logFormat, "idemcore-log/r1-public");
  assert.equal(log.logText, V.log_text);
  assert.equal(last(m).path, `/v1/receipts/${id}/log`);
  await assert.rejects(c.getReceipt("rcpt_../admin"), InvalidRequestError);
  await assert.rejects(c.getReceipt("rcpt_" + "0".repeat(24)), NotFoundError);
  assert.deepEqual((await c.keys()).keys, V.keys);
});

test("verifyRemote, replay, audit export", async () => {
  const { m, c } = setup();
  const r = await c.chat(V.messages);
  assert.equal((await c.verifyRemote(r.receipt, { messages: r.messages, salt: r.salt, outputTokenIds: r.outputTokenIds })).ok, true);
  assert.equal(last(m).body.disclosure.salt, V.salt_b64u);
  assert.equal((await c.replayResult(r, "alt")).level, "L3");
  assert.equal(last(m).body.receipt_id, r.receiptId);
  const lines = await c.auditExport({ since: "2026-10-01", until: "2026-10-31", includeLogs: true });
  assert.equal(lines[0].type, "header");
  assert.deepEqual(last(m).body, { since: "2026-10-01", until: "2026-10-31", include_logs: true });
  assert.equal((await c.auditExport({ format: "json" })).format, "idemcore-audit-export/r1");
});

test("errors and retries", async () => {
  const { m, c } = setup();
  m.state.failNext = [[429, "rate_limit_error", { "retry-after": "0" }]];
  assert.ok(await c.models());
  m.state.failNext = [[429, "rate_limit_error", { "retry-after": "0" }]];
  const e = await c.chat("hi").catch((x) => x);
  assert.ok(e instanceof RateLimitError);
  assert.equal(e.status, 429);
  assert.equal(e.retryAfter, 0);
  m.state.failNext = [[429, "insufficient_quota", {}]];
  await assert.rejects(c.models(), InsufficientQuotaError);
  m.state.failNext = [[503, "service_unavailable", {}], [503, "service_unavailable", {}]];
  await assert.rejects(c.models(), ServiceUnavailableError);
});

test("streaming", async () => {
  const { m, c } = setup();
  const s = c.chatStream(V.messages);
  let text = "";
  for await (const ch of s) text += ch.delta;
  assert.equal(text, V.output_text);
  const r = await s.finalResult();
  assert.equal(r.text, V.output_text);
  assert.match(r.receiptId, /^rcpt_/);
  assert.equal(r.usage.total_tokens, 27);
  assert.equal(r.salt, V.salt_b64u);
  assert.deepEqual(last(m).body.stream_options, { include_usage: true });
  assert.ok((await c.verifyLocal(r, { keys: V.keys })).ok);
  const r2 = await c.chatStream(V.messages).finalResult();
  assert.equal(r2.receiptId, r.receiptId);
});

test("stream error event", async () => {
  const { c } = setup();
  await assert.rejects(c.chatStream("FAIL").finalResult(), ServiceUnavailableError);
});

test("live /health smoke (IDEMCORE_LIVE=1)", { skip: process.env.IDEMCORE_LIVE !== "1" }, async () => {
  const h = await new Idemcore({ apiKey: "" }).health();
  assert.equal(h.ok, true);
});

// ---- 403 names the scope the endpoint needs (same wording as idemcore-python 0.3.4; chat added) ----
import { PermissionDeniedError, IdemcoreError } from "../dist/index.js";
const RID = V.receipts.hash_only_text.receipt_id;
const hint = (s) => " (this endpoint needs the " + s + " scope; create or sign in with a key or token that has it)";
const SCOPE_CALLS = [
  ["receipts:read", "getReceipt", (c) => c.getReceipt(RID), "GET", "/v1/receipts/" + RID],
  ["receipts:read", "getReceiptLog", (c) => c.getReceiptLog(RID), "GET", "/v1/receipts/" + RID + "/log"],
  ["receipts:verify", "verifyRemote", (c) => c.verifyRemote(V.receipts.hash_only_text), "POST", "/v1/receipts/verify"],
  ["receipts:verify", "replay", (c) => c.replay(RID), "POST", "/v1/receipts/replay"],
  ["audit:export", "auditExport", (c) => c.auditExport(), "POST", "/v1/audit/export"],
  ["chat", "chat", (c) => c.chat("hello"), "POST", "/v1/chat/completions"],
  ["chat", "chatStream", async (c) => { for await (const _ of c.chatStream("hello")) { /* drain */ } }, "POST", "/v1/chat/completions"],
];
for (const [scope, name, call, method, path] of SCOPE_CALLS) {
  test("403 names the " + scope + " scope: " + name, async () => {
    const { m, c } = setup();
    m.state.failNext = [[403, "permission_error"]];
    await assert.rejects(call(c), (e) => {
      assert.ok(e instanceof PermissionDeniedError);
      assert.ok(e instanceof IdemcoreError);
      assert.equal(e.status, 403);
      assert.equal(e.type, "permission_error");
      assert.equal(e.name, "PermissionDeniedError");
      assert.equal(e.message, "injected" + hint(scope));
      return true;
    });
    const q = last(m);
    assert.equal(q.method, method);
    assert.equal(q.path, path);
    assert.equal(m.state.requests.filter((r) => r.path === path).length, 1, "a 403 is not retried");
  });
}

test("403 on an endpoint with no scope keeps the server message", async () => {
  for (const call of [(c) => c.models(), (c) => c.keys()]) {
    const { m, c } = setup();
    m.state.failNext = [[403, "permission_error"]];
    await assert.rejects(call(c), (e) => e instanceof PermissionDeniedError && e.message === "injected");
  }
});

function fixed403(message, type = "permission_error", headers = {}) {
  return async () => new Response(JSON.stringify({ error: { type, message } }), { status: 403, headers: { "content-type": "application/json", ...headers } });
}
const client403 = (message, type, headers) => new Idemcore({ apiKey: KEY, baseURL: "https://api.test", fetch: fixed403(message, type, headers) });

test("403 message that already names the scope is left alone", async () => {
  await assert.rejects(client403("missing scope receipts:read").getReceipt(RID), (e) => e.message === "missing scope receipts:read");
  await assert.rejects(client403("token lacks audit:export, sorry").auditExport(), (e) => e.message === "token lacks audit:export, sorry");
  await assert.rejects(client403("this key needs chat").chat("hi"), (e) => e.message === "this key needs chat");
});

test("a longer scope name or a word containing the scope does not count as naming it", async () => {
  await assert.rejects(client403("missing scope receipts:read:all").getReceipt(RID), (e) => e.message === "missing scope receipts:read:all" + hint("receipts:read"));
  await assert.rejects(client403("scope chatty is not enabled for this key").chat("hi"), (e) => e.message === "scope chatty is not enabled for this key" + hint("chat"));
  await assert.rejects(client403("forbidden").replay(RID), (e) => e.message === "forbidden" + hint("receipts:verify"));
});

test("403 without a JSON message gets the status text plus the scope", async () => {
  const f = async () => new Response("denied", { status: 403 });
  const c = new Idemcore({ apiKey: KEY, baseURL: "https://api.test", fetch: f });
  await assert.rejects(c.getReceipt(RID), (e) => e instanceof PermissionDeniedError && e.message === "HTTP 403" + hint("receipts:read"));
});

test("403 keeps status, type and headers; other statuses get no hint", async () => {
  await assert.rejects(client403("no", "permission_error", { "x-request-id": "abc" }).getReceipt(RID), (e) => e.headers["x-request-id"] === "abc" && e.status === 403 && e.type === "permission_error");
  const { m, c } = setup();
  m.state.failNext = [[401, "authentication_error"]];
  await assert.rejects(c.getReceipt(RID), (e) => e instanceof AuthenticationError && e.message === "injected");
  m.state.failNext = [[404, "not_found_error"]];
  await assert.rejects(c.getReceipt(RID), (e) => e instanceof NotFoundError && e.message === "injected");
});

// ---- F13: replaying a full-privacy result sends no messages, salt or token ids ----
test("replayResult with a full-privacy result sends the receipt id and build, nothing else", async () => {
  const { m, c } = setup();
  const r = await c.chat("hello");
  await c.replayResult({ ...r, privacy: "full" });
  assert.deepEqual(last(m).body, { receipt_id: r.receiptId });
  await c.replayResult({ ...r, privacy: "full" }, "alt");
  assert.deepEqual(last(m).body, { receipt_id: r.receiptId, build: "alt" });
});
test("replayResult with a hash_only result still sends the disclosure", async () => {
  const { m, c } = setup();
  const r = await c.chat("hello");
  assert.equal(r.privacy, "hash_only");
  await c.replayResult(r);
  const b = last(m).body;
  assert.equal(b.receipt_id, r.receiptId);
  assert.deepEqual(b.messages, r.messages);
  assert.equal(b.salt, r.salt);
});

// ---- F8: a 200 answer that is not JSON gives IdemcoreError, not a raw SyntaxError ----
const textClient = (body, headers = {}) => new Idemcore({ apiKey: KEY, baseURL: "https://api.test", fetch: async () => new Response(body, { status: 200, headers }) });
test("a 200 answer that is not JSON raises IdemcoreError with the status", async () => {
  const calls = [(c) => c.models(), (c) => c.keys(), (c) => c.getReceipt(RID), (c) => c.getReceiptLog(RID), (c) => c.verifyRemote(V.receipts.hash_only),
    (c) => c.replay(RID), (c) => c.chat("hi"), (c) => c.auditExport({ format: "json" })];
  for (const call of calls) {
    await assert.rejects(call(textClient("<html>oops</html>", { "x-request-id": "r1" })), (e) =>
      e instanceof IdemcoreError && !(e instanceof SyntaxError) && e.message === "API returned a non-JSON response" && e.status === 200 && e.headers["x-request-id"] === "r1");
  }
});
test("an empty 200 body is also IdemcoreError", async () => {
  await assert.rejects(textClient("").models(), (e) => e instanceof IdemcoreError && e.status === 200);
});

// ---- F10: getReceiptLog fills defaults for a body that lacks fields (same as Python) ----
test("getReceiptLog fills defaults when the body is empty or partial", async () => {
  const empty = await textClient("{}", { "content-type": "application/json" }).getReceiptLog(RID);
  assert.deepEqual(empty, { receiptId: RID, receipt: {}, logFormat: "", logText: null });
  const part = await textClient(JSON.stringify({ receipt_id: RID, log_format: "idemcore-log/r1-public", log_text: "x\n" }), { "content-type": "application/json" }).getReceiptLog(RID);
  assert.deepEqual(part, { receiptId: RID, receipt: {}, logFormat: "idemcore-log/r1-public", logText: "x\n" });
});
test("getReceiptLog still returns a full body unchanged", async () => {
  const { c } = setup();
  const l = await c.getReceiptLog(RID);
  assert.equal(l.receiptId, RID);
  assert.equal(l.logFormat, "idemcore-log/r1-public");
  assert.equal(l.logText, V.log_text);
  assert.equal(l.receipt.receipt_id, RID);
});

// ---- F11: models() returns an empty list when the body has no data field ----
test("models() gives [] when the body has no data field", async () => {
  assert.deepEqual(await textClient("{}", { "content-type": "application/json" }).models(), []);
  assert.deepEqual(await textClient(JSON.stringify({ object: "list" }), { "content-type": "application/json" }).models(), []);
});
test("models() still returns the list", async () => {
  const { c } = setup();
  assert.equal((await c.models())[0].id, "qwen2.5-7b-instruct-q4");
});

// ---- F17: credential errors raised on this machine carry status 401 (as in Python) ----
test("missing credentials: AuthenticationError with status 401, before any request", async () => {
  const m = mock();
  for (const call of [(c) => c.models(), (c) => c.chat("hi")]) {
    const c = new Idemcore({ apiKey: "", baseURL: "https://api.test", fetch: m.fetch });
    await assert.rejects(call(c), (e) => e instanceof AuthenticationError && e.status === 401 && e.type === "authentication_error" && /no credentials/.test(e.message));
  }
  assert.equal(m.state.requests.length, 0);
});
test("bad service-account key shape and unreadable key file: status 401", async () => {
  const m = mock();
  assert.throws(() => new Idemcore({ serviceAccountKey: { type: "nope" }, baseURL: "https://api.test", fetch: m.fetch }), (e) => e instanceof AuthenticationError && e.status === 401);
  const c = new Idemcore({ keyFile: "/nonexistent/path/key.json", baseURL: "https://api.test", fetch: m.fetch });
  await assert.rejects(c.models(), (e) => e instanceof AuthenticationError && e.status === 401 && /cannot read the credentials file/.test(e.message));
});
test("a 401 from the server keeps its status", async () => {
  const m = mock();
  await assert.rejects(new Idemcore({ apiKey: "ick_" + "B".repeat(43), baseURL: "https://api.test", fetch: m.fetch }).models(), (e) => e instanceof AuthenticationError && e.status === 401);
});

// ---- F6: a message role is not checked against a fixed list on this machine (the server validates) ----
test("a role outside system/user/assistant is sent as given", async () => {
  const { m, c } = setup();
  await c.chat([{ role: "system", content: "s" }, { role: "tool", content: "t" }, { role: "developer", content: "d" }]);
  assert.deepEqual(last(m).body.messages.map((x) => x.role), ["system", "tool", "developer"]);
});
test("a message that is not {role: string, content: string} is still rejected", async () => {
  const { m, c } = setup();
  for (const bad of [[{ content: "x" }], [{ role: 1, content: "x" }], [{ role: "user" }], [{ role: "user", content: 5 }], [null], []]) {
    await assert.rejects(c.chat(bad), InvalidRequestError);
  }
  assert.equal(m.state.requests.length, 0);
});

// ---- F7: a status with no class of its own: 4xx gives the base class, 5xx gives InternalServerError ----
import { InternalServerError } from "../dist/index.js";
test("unmapped statuses: base class below 500, InternalServerError from 500", async () => {
  for (const [status, Cls] of [[418, IdemcoreError], [422, IdemcoreError], [451, IdemcoreError], [500, InternalServerError], [502, InternalServerError], [504, InternalServerError]]) {
    const c = new Idemcore({ apiKey: KEY, baseURL: "https://api.test", fetch: async () => new Response(JSON.stringify({ error: { message: "m" } }), { status }), maxRetries: 0 });
    await assert.rejects(c.models(), (e) => e.constructor === Cls && e.status === status && e.message === "m" && e.type === "error", String(status));
  }
});
test("mapped statuses keep their class", async () => {
  const mk = (status, type) => new Idemcore({ apiKey: KEY, baseURL: "https://api.test", maxRetries: 0, fetch: async () => new Response(JSON.stringify({ error: { message: "m", ...(type ? { type } : {}) } }), { status }) });
  for (const [status, Cls] of [[400, InvalidRequestError], [401, AuthenticationError], [403, PermissionDeniedError], [404, NotFoundError], [413, InvalidRequestError], [415, InvalidRequestError], [429, RateLimitError], [503, ServiceUnavailableError]])
    await assert.rejects(mk(status).models(), (e) => e.constructor === Cls, String(status));
  await assert.rejects(mk(500, "server_error").models(), (e) => e.constructor === InternalServerError);
});

// ---- F16: messages given as a plain string become one user message in verifyRemote and replay ----
test("verifyRemote and replay wrap a plain-string messages value into one user message", async () => {
  const { m, c } = setup();
  await c.verifyRemote(V.receipts.hash_only, { messages: "hello", salt: V.salt_b64u });
  assert.deepEqual(last(m).body.disclosure.messages, [{ role: "user", content: "hello" }]);
  await c.replay(RID, { messages: "hello", salt: V.salt_b64u });
  assert.deepEqual(last(m).body.messages, [{ role: "user", content: "hello" }]);
  const list = [{ role: "system", content: "s" }, { role: "user", content: "u" }];
  await c.verifyRemote(V.receipts.hash_only, { messages: list });
  assert.deepEqual(last(m).body.disclosure.messages, list);
});

// ---- F14: the stream yields every chunk as received and exposes the receipt id ----
test("chatStream yields the opening empty-text chunk and every later chunk, in order", async () => {
  const { c } = setup();
  const s = c.chatStream("hello");
  const parts = [];
  for await (const ch of s) parts.push(ch);
  assert.equal(parts[0].delta, "");
  assert.equal(parts[0].finishReason, null);
  assert.equal(parts.map((p) => p.delta).join(""), V.output_text);
  assert.equal(parts.at(-1).finishReason, "stop");
  assert.ok(parts.length >= 4, "opening chunk, two text chunks, final chunk");
  assert.ok((await s.finalResult()).text === V.output_text);
});
test("chatStream.receiptId is null before iteration and the header value after (empty when the response had none)", async () => {
  const { c } = setup();
  const s = c.chatStream("hello");
  assert.equal(s.receiptId, null);
  const fetchWithHeader = new Idemcore({ apiKey: KEY, baseURL: "https://api.test", fetch: async (u, init) => {
    const r = await mock().fetch(u, init);
    return new Response(r.body, { status: r.status, headers: { "content-type": "text/event-stream", "idemcore-receipt-id": RID } });
  } });
  const s2 = fetchWithHeader.chatStream("hello");
  for await (const _ of s2) { /* drain */ }
  assert.equal(s2.receiptId, RID);
  const noHeader = c.chatStream("hello");
  for await (const _ of noHeader) { /* drain */ }
  assert.equal(noHeader.receiptId, "");
});

// ---- D2: the scope counts as named only as a whole token (no letter, digit, "_", ":", "." or "-" next to it) ----
test("D2: a scope name with a neighbouring letter, digit, underscore, colon, dot or hyphen does not count", async () => {
  for (const m of ["needs receipts:read:all", "needs xreceipts:read", "receipts:read_only", "receipts:read-all", "receipts:read.v2", "receipts:readx", "token lacks receipts:read."])
    await assert.rejects(client403(m).getReceipt(RID), (e) => e.message === m + hint("receipts:read"), m);
  for (const m of ["receipts:read", "(receipts:read)", "scope receipts:read, please", "x receipts:read; y", "needs receipts:read"])
    await assert.rejects(client403(m).getReceipt(RID), (e) => e.message === m, m);
});

// ---- Accept header: a stream request asks for text/event-stream, as the Python SDK does; every other request asks for application/json ----
test("Accept: chatStream sends text/event-stream; chat, models and the rest send application/json", async () => {
  const { m, c } = setup();
  for await (const _ of c.chatStream("hello")) { /* drain */ }
  assert.equal(last(m).headers.accept, "text/event-stream");
  await c.chat("hello");
  assert.equal(last(m).headers.accept, "application/json");
  await c.models();
  assert.equal(last(m).headers.accept, "application/json");
});

// ---- D6: the Role type lists the known roles and still takes any string (type level; the run-time behaviour is F6) ----
test("D6: a tool message and an unknown role are sent as given", async () => {
  const { m, c } = setup();
  await c.chat([{ role: "user", content: "a" }, { role: "tool", content: "b" }, { role: "reviewer", content: "c" }]);
  assert.deepEqual(last(m).body.messages.map((x) => x.role), ["user", "tool", "reviewer"]);
});

// ---- POST retries HTTP 503 warming_up only; other POST failures stay single-try ----
import { APIConnectionError } from "../dist/index.js";

const jsonRes = (status, obj, headers = {}) =>
  new Response(JSON.stringify(obj), { status, headers: { "content-type": "application/json", ...headers } });

function warmingBody({ nested = true, code = "warming_up", type = "service_unavailable" } = {}) {
  const error = { type, message: "Nothing was billed. Please retry after the retry-after interval.", ...(nested ? { code } : {}) };
  return nested ? { error } : { code, error: { type, message: error.message } };
}

/** First `n` matching POSTs return the given 503 (or other) response; later calls use the mock API. */
function failThenMock({ n, status = 503, body, headers = {}, match = (u) => u.pathname === "/v1/chat/completions" } = {}) {
  const m = mock();
  let hits = 0;
  const fetch = async (url, init = {}) => {
    const u = new URL(url);
    if (match(u) && hits < n) {
      hits++;
      const reqHeaders = Object.fromEntries(Object.entries(init.headers ?? {}).map(([k, v]) => [k.toLowerCase(), v]));
      m.state.requests.push({ method: init.method, path: u.pathname + u.search, headers: reqHeaders, body: init.body ? JSON.parse(init.body) : null });
      return jsonRes(status, body, headers);
    }
    return m.fetch(url, init);
  };
  return { m, fetch, hits: () => hits };
}

const chatPosts = (m) => m.state.requests.filter((r) => r.path === "/v1/chat/completions").length;

test("POST chat retries HTTP 503 warming_up and then succeeds", async () => {
  const { m, fetch } = failThenMock({
    n: 3,
    body: warmingBody(),
    headers: { "retry-after": "0" },
  });
  const c = new Idemcore({ apiKey: KEY, baseURL: "https://api.test", fetch });
  const r = await c.chat("hi");
  assert.equal(r.text, V.output_text);
  assert.equal(chatPosts(m), 4);
});

test("POST chat retries top-level warming_up code as well as error.code", async () => {
  const { m, fetch } = failThenMock({
    n: 1,
    body: warmingBody({ nested: false }),
    headers: { "retry-after": "0" },
  });
  const c = new Idemcore({ apiKey: KEY, baseURL: "https://api.test", fetch });
  assert.equal((await c.chat("hi")).text, V.output_text);
  assert.equal(chatPosts(m), 2);
});

test("POST chat fails with ServiceUnavailableError when the warming_up wait budget is exhausted", async () => {
  const { m, fetch } = failThenMock({
    n: 100,
    body: warmingBody(),
    headers: { "retry-after": "0.02" },
  });
  const c = new Idemcore({ apiKey: KEY, baseURL: "https://api.test", fetch, warmupTimeout: 30 });
  await assert.rejects(c.chat("hi"), (e) => e instanceof ServiceUnavailableError && e.status === 503);
  assert.ok(chatPosts(m) >= 2, "retried at least once before the budget ran out");
  assert.ok(chatPosts(m) < 10, "stopped instead of retrying without bound");
});

test("POST chat does not retry warming_up when warmupTimeout is 0", async () => {
  const { m, fetch } = failThenMock({
    n: 5,
    body: warmingBody(),
    headers: { "retry-after": "0" },
  });
  const c = new Idemcore({ apiKey: KEY, baseURL: "https://api.test", fetch, warmupTimeout: 0 });
  await assert.rejects(c.chat("hi"), ServiceUnavailableError);
  assert.equal(chatPosts(m), 1);
});

test("AbortSignal aborts during a warming_up wait", async () => {
  const { m, fetch } = failThenMock({
    n: 5,
    body: warmingBody(),
    headers: { "retry-after": "10" },
  });
  const c = new Idemcore({ apiKey: KEY, baseURL: "https://api.test", fetch });
  const ac = new AbortController();
  const t0 = Date.now();
  const pending = c.chat("hi", { signal: ac.signal });
  setTimeout(() => ac.abort(), 40);
  await assert.rejects(pending, (e) => e?.name === "AbortError");
  assert.ok(Date.now() - t0 < 2000, "aborted without waiting for Retry-After");
  assert.equal(chatPosts(m), 1);
});

test("POST chat does not retry generic 503, 429, 500, or connection errors", async () => {
  {
    const { m, fetch } = failThenMock({
      n: 3,
      body: { error: { type: "service_unavailable", code: "model_unavailable", message: "injected" } },
      headers: { "retry-after": "0" },
    });
    const c = new Idemcore({ apiKey: KEY, baseURL: "https://api.test", fetch });
    await assert.rejects(c.chat("hi"), ServiceUnavailableError);
    assert.equal(chatPosts(m), 1);
  }
  {
    const { m, fetch } = failThenMock({
      n: 3,
      body: { error: { type: "service_unavailable", message: "injected" } },
      headers: { "retry-after": "0" },
    });
    const c = new Idemcore({ apiKey: KEY, baseURL: "https://api.test", fetch });
    await assert.rejects(c.chat("hi"), ServiceUnavailableError);
    assert.equal(chatPosts(m), 1);
  }
  {
    const { m, fetch } = failThenMock({
      n: 3,
      status: 429,
      body: { error: { type: "rate_limit_error", message: "injected" } },
      headers: { "retry-after": "0" },
    });
    const c = new Idemcore({ apiKey: KEY, baseURL: "https://api.test", fetch });
    await assert.rejects(c.chat("hi"), RateLimitError);
    assert.equal(chatPosts(m), 1);
  }
  {
    const { m, fetch } = failThenMock({
      n: 3,
      status: 500,
      body: { error: { type: "server_error", message: "injected" } },
    });
    const c = new Idemcore({ apiKey: KEY, baseURL: "https://api.test", fetch });
    await assert.rejects(c.chat("hi"), InternalServerError);
    assert.equal(chatPosts(m), 1);
  }
  {
    let calls = 0;
    const c = new Idemcore({
      apiKey: KEY, baseURL: "https://api.test",
      fetch: async () => { calls++; throw new TypeError("fetch failed"); },
    });
    await assert.rejects(c.chat("hi"), APIConnectionError);
    assert.equal(calls, 1);
  }
});

test("streaming POST retries HTTP 503 warming_up before the stream starts", async () => {
  const { m, fetch } = failThenMock({
    n: 2,
    body: warmingBody(),
    headers: { "retry-after": "0" },
  });
  const c = new Idemcore({ apiKey: KEY, baseURL: "https://api.test", fetch });
  const r = await c.chatStream("hi").finalResult();
  assert.equal(r.text, V.output_text);
  assert.equal(chatPosts(m), 3);
});

test("streaming POST does not retry a generic 503 before the stream starts", async () => {
  const { m, fetch } = failThenMock({
    n: 3,
    body: { error: { type: "service_unavailable", code: "model_unavailable", message: "injected" } },
    headers: { "retry-after": "0" },
  });
  const c = new Idemcore({ apiKey: KEY, baseURL: "https://api.test", fetch });
  await assert.rejects(c.chatStream("hi").finalResult(), ServiceUnavailableError);
  assert.equal(chatPosts(m), 1);
});

test("POST chat uses a short fallback wait when warming_up has no Retry-After", async () => {
  const { m, fetch } = failThenMock({ n: 1, body: warmingBody() });
  const c = new Idemcore({ apiKey: KEY, baseURL: "https://api.test", fetch });
  const t0 = Date.now();
  assert.equal((await c.chat("hi")).text, V.output_text);
  const elapsed = Date.now() - t0;
  assert.ok(elapsed >= 2000 && elapsed < 6000, "fallback wait is a few seconds, got " + elapsed);
  assert.equal(chatPosts(m), 2);
});

test("default warmupTimeout is 120000 and can be set on the client", () => {
  const m = mock();
  assert.equal(new Idemcore({ apiKey: KEY, baseURL: "https://api.test", fetch: m.fetch }).warmupTimeout, 120_000);
  assert.equal(new Idemcore({ apiKey: KEY, baseURL: "https://api.test", fetch: m.fetch, warmupTimeout: 0 }).warmupTimeout, 0);
});

test("GET still retries a generic 503, and POST verify does not", async () => {
  const { m, c } = setup();
  m.state.failNext = [[503, "service_unavailable", { "retry-after": "0" }]];
  assert.ok(await c.models());
  m.state.failNext = [[503, "service_unavailable", { "retry-after": "0" }]];
  await assert.rejects(c.verifyRemote(V.receipts.hash_only), ServiceUnavailableError);
  assert.equal(m.state.requests.filter((r) => r.path === "/v1/receipts/verify").length, 1);
});

test("POST verify retries warming_up the same way as chat", async () => {
  const { m, fetch } = failThenMock({
    n: 1,
    body: warmingBody(),
    headers: { "retry-after": "0" },
    match: (u) => u.pathname === "/v1/receipts/verify",
  });
  const c = new Idemcore({ apiKey: KEY, baseURL: "https://api.test", fetch });
  assert.equal((await c.verifyRemote(V.receipts.hash_only)).ok, true);
  assert.equal(m.state.requests.filter((r) => r.path === "/v1/receipts/verify").length, 2);
});

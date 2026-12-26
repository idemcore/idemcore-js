// Idemcore API client: fetch-based, no dependencies. Node 18+, browsers, Workers, Deno, Bun.
import { APIConnectionError, AuthenticationError, IdemcoreError, InvalidRequestError, errorFrom } from "./errors.js";
import type { Receipt } from "./receipt.js";
import { verifyReceipt, type VerificationResult } from "./verify.js";
import { VERSION } from "./version.js";

/** The API scope an endpoint needs (null when unknown), so a 403 can name it. Same table as idemcore-python 0.3.4, plus chat. */
function neededScope(method: string, path: string): string | null {
  const p = path.split("?", 1)[0];
  if (p.startsWith("/v1/audit/export")) return "audit:export";
  if (p.startsWith("/v1/receipts/verify") || p.startsWith("/v1/receipts/replay")) return "receipts:verify";
  if (method === "GET" && p.startsWith("/v1/receipts/")) return "receipts:read";
  if (method === "POST" && p.startsWith("/v1/chat/completions")) return "chat";
  return null;
}
/** Add the needed scope to a 403 message, unless the message already names it as a whole token: no letter, digit, "_", ":", "." or "-" next to it. */
function withScopeHint(message: string, method: string, path: string): string {
  const scope = neededScope(method, path);
  if (!scope || new RegExp("(^|[^A-Za-z0-9_:.-])" + scope + "($|[^A-Za-z0-9_:.-])").test(message)) return message;
  return message + " (this endpoint needs the " + scope + " scope; create or sign in with a key or token that has it)";
}

/** Contents of a service-account key file (`idemcore service-accounts keys create SA --output-file FILE`). */
export interface ServiceAccountKey { type: "idemcore_service_account"; version: 1; service_account_id: string; key: string; key_id?: string; org_id?: string; base_url?: string }
const SA_KEY_RE = /^idsa_[A-Za-z0-9_-]{43}$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
function checkSaKey(v: unknown, where: string): ServiceAccountKey {
  const k = v as Partial<ServiceAccountKey> | null;
  if (!k || k.type !== "idemcore_service_account" || k.version !== 1 || typeof k.key !== "string" || !SA_KEY_RE.test(k.key) || typeof k.service_account_id !== "string" || !UUID_RE.test(k.service_account_id))
    throw new AuthenticationError(where + " is not an Idemcore service-account key file (type idemcore_service_account, version 1)", { type: "authentication_error", status: 401 });
  return k as ServiceAccountKey;
}
type Cred = { kind: "api_key" | "access_token"; token: string } | { kind: "service_account"; sa: ServiceAccountKey } | { kind: "file"; path: string } | { kind: "none" };
/** Node only: reads a key file without making bundlers pull in node:fs for browser builds. */
async function readKeyFile(path: string): Promise<unknown> {
  const spec = "node:fs/promises";
  let text: string;
  try { const fs = (await import(/* @vite-ignore */ /* webpackIgnore: true */ spec)) as { readFile: (p: string, e: string) => Promise<string> }; text = await fs.readFile(path, "utf8"); }
  catch (e) { throw new AuthenticationError("cannot read the credentials file " + path + ": " + ((e as Error)?.message ?? e), { type: "authentication_error", status: 401 }); }
  try { return JSON.parse(text); } catch { throw new AuthenticationError(path + " is not JSON", { type: "authentication_error", status: 401 }); }
}

/** The roles the API lists, plus any other string: the role is not checked on this machine, the server validates it. */
export type Role = "system" | "user" | "assistant" | "tool" | (string & {});
/** A text part of an OpenAI-style multimodal message. */
export interface TextContentPart { type: "text"; text: string }
/** An image part of an OpenAI-style multimodal message: an https URL or a data: URL (for example data:image/png;base64,...). */
export interface ImageUrlContentPart { type: "image_url"; image_url: { url: string; detail?: string } }
export type ContentPart = TextContentPart | ImageUrlContentPart;
/** Message content: plain text, or a list of text and image parts (vision and OCR models). */
export type MessageContent = string | ContentPart[];
export interface Message { role: Role; content: MessageContent }
export type Privacy = "hash_only" | "full";
export interface Usage { prompt_tokens: number; completion_tokens: number; total_tokens: number }

export interface ClientOptions {
  /** An API key (ick_…). When no credential option is passed, the environment is read in this order:
   *  IDEMCORE_ACCESS_TOKEN (alias IDEMCORE_TOKEN), IDEMCORE_API_KEY, IDEMCORE_CREDENTIALS_FILE (Node), the same order as the CLI. */
  apiKey?: string;
  /** A ready access token (idt_…), for example from `idemcore auth print-access-token` in CI. It is not refreshed. */
  accessToken?: string;
  /** A parsed service-account key file. The client exchanges it for short-lived access tokens (client credentials) and renews them. */
  serviceAccountKey?: ServiceAccountKey;
  /** Path to a credentials file (Node only): a service-account key file or an API key file (type idemcore_api_key). */
  keyFile?: string;
  /** Scopes to request for service-account tokens (default: the account's own scopes). */
  scopes?: string[];
  /** Defaults to IDEMCORE_BASE_URL or https://api.idemcore.net. A trailing /v1 is accepted. */
  baseURL?: string;
  /** Per-request timeout in ms (default 120000). */
  timeout?: number;
  /** Retries for GET requests on 429/503 and network errors (default 2). POST is not retried on those failures. */
  maxRetries?: number;
  /** Max total wait in ms for HTTP 503 `warming_up` retries on POST (default 120000). Set 0 to disable. */
  warmupTimeout?: number;
  /** Custom fetch (tests, proxies). Defaults to globalThis.fetch. */
  fetch?: typeof fetch;
  /** Extra headers sent on every request. */
  headers?: Record<string, string>;
}

export interface ChatOptions {
  model?: string;
  maxTokens?: number;
  privacy?: Privacy;
  /** Decoding is greedy: only undefined, null or 0 are accepted. */
  temperature?: number | null;
  signal?: AbortSignal;
}

export interface ChatResult {
  text: string;
  receiptId: string;
  receipt: Receipt;
  id: string;
  model: string;
  finishReason: string | null;
  usage: Usage | null;
  privacy: Privacy;
  /** base64url salt of a hash_only receipt (keep it private, store it with the conversation). */
  salt: string | null;
  outputTokenIds: number[] | null;
  /** The messages exactly as sent (needed to check prompt_hash). */
  messages: Message[];
  rateLimit: Record<string, string>;
  raw: Record<string, unknown>;
}

export interface StreamChunk { delta: string; finishReason: string | null; raw: Record<string, unknown> }
export interface ReceiptLog { receiptId: string; receipt: Receipt; logFormat: string; logText: string | null }

const RID = /^rcpt_[0-9a-f]{24}$/;
function credFrom(o: ClientOptions): Cred {
  if (o.apiKey !== undefined) return o.apiKey ? { kind: "api_key", token: o.apiKey } : { kind: "none" };
  if (o.accessToken) return { kind: "access_token", token: o.accessToken };
  if (o.serviceAccountKey) return { kind: "service_account", sa: checkSaKey(o.serviceAccountKey, "serviceAccountKey") };
  if (o.keyFile) return { kind: "file", path: o.keyFile };
  const t = (env("IDEMCORE_ACCESS_TOKEN") ?? env("IDEMCORE_TOKEN") ?? "").trim();
  if (t) return { kind: "access_token", token: t };
  const k = env("IDEMCORE_API_KEY");
  if (k) return { kind: "api_key", token: k };
  const f = env("IDEMCORE_CREDENTIALS_FILE");
  if (f) return { kind: "file", path: f };
  return { kind: "none" };
}
const env = (k: string): string | undefined =>
  (globalThis as { process?: { env?: Record<string, string | undefined> } }).process?.env?.[k];

function headerObj(h: Headers): Record<string, string> {
  const o: Record<string, string> = {};
  h.forEach((v, k) => { o[k.toLowerCase()] = v; });
  return o;
}

/** Parse a 200 body as JSON; anything else is an IdemcoreError, not a raw SyntaxError. */
async function jsonBody(res: Response): Promise<any> {
  try { return await res.json(); }
  catch { throw new IdemcoreError("API returned a non-JSON response", { type: "error", status: res.status, headers: headerObj(res.headers) }); }
}

function rid(id: string): string {
  if (typeof id !== "string" || !RID.test(id)) throw new InvalidRequestError(`invalid receipt id: ${String(id)}`, { type: "invalid_request_error" });
  return id;
}

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
/** True for a string, or a non-empty list of {type:"text", text} and {type:"image_url", image_url:{url, detail?}} parts. */
function validContent(c: unknown): boolean {
  if (typeof c === "string") return true;
  if (!Array.isArray(c) || c.length === 0) return false;
  return c.every((p) => {
    if (!isObj(p)) return false;
    if (p.type === "text") return typeof p.text === "string";
    if (p.type === "image_url") return isObj(p.image_url) && typeof p.image_url.url === "string" && p.image_url.url.length > 0
      && (p.image_url.detail === undefined || typeof p.image_url.detail === "string");
    return false;
  });
}

function normMessages(m: string | Message[]): Message[] {
  const list = typeof m === "string" ? [{ role: "user" as Role, content: m }] : m;
  if (!Array.isArray(list) || list.length < 1 || list.length > 64)
    throw new InvalidRequestError("messages must be a non-empty list of at most 64 messages", { type: "invalid_request_error" });
  return list.map((x, i) => {
    // The server owns the list of roles (it can grow, and the docs list "tool" too), so any role string is passed through.
    if (!x || typeof x.role !== "string" || !validContent(x.content))
      throw new InvalidRequestError(`messages[${i}] must be {role: string, content: string | content parts[]}, where each part is {type: "text", text} or {type: "image_url", image_url: {url}}`, { type: "invalid_request_error" });
    return { role: x.role, content: x.content };
  });
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** Per-sleep cap and fallback when Retry-After is missing or invalid, for POST `warming_up` waits. */
const WARMUP_SLEEP_MAX_S = 30;
const WARMUP_SLEEP_FALLBACK_MS = 3_000;
/** Attempt cap so a Retry-After of 0 cannot spin forever inside the wait budget. */
const WARMUP_MAX_ATTEMPTS = 40;

/** True when a 503 JSON body names `warming_up` on `error.code` or, defensively, top-level `code`. */
function isWarmingUp(payload: unknown): boolean {
  if (!payload || typeof payload !== "object") return false;
  const p = payload as { code?: unknown; error?: unknown };
  if (p.code === "warming_up") return true;
  return !!p.error && typeof p.error === "object" && (p.error as { code?: unknown }).code === "warming_up";
}

/** Milliseconds to wait after a `warming_up` 503: Retry-After seconds, clamped to 30 s; 3 s if missing or invalid. */
function warmupDelayMs(headers: Record<string, string>): number {
  const raw = headers["retry-after"];
  const ra = Number(raw);
  if (raw !== undefined && raw !== "" && Number.isFinite(ra) && ra >= 0)
    return Math.min(ra, WARMUP_SLEEP_MAX_S) * 1000;
  return WARMUP_SLEEP_FALLBACK_MS;
}

function abortError(signal: AbortSignal): unknown {
  if (signal.reason !== undefined) return signal.reason;
  return new DOMException("This operation was aborted", "AbortError");
}

/** Sleep that rejects immediately when `signal` aborts, including while the timer is running. */
function sleepOrAbort(ms: number, signal?: AbortSignal): Promise<void> {
  if (signal?.aborted) return Promise.reject(abortError(signal));
  if (ms <= 0) return Promise.resolve();
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      reject(abortError(signal!));
    };
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

export class Idemcore {
  readonly baseURL: string;
  readonly timeout: number;
  readonly maxRetries: number;
  readonly warmupTimeout: number;
  #cred: Cred;
  #scopes?: string[];
  #sa?: { token: string; exp: number };
  #fetch: typeof fetch;
  #headers: Record<string, string>;

  constructor(opts: ClientOptions = {}) {
    this.#cred = credFrom(opts);
    this.#scopes = opts.scopes;
    this.baseURL = (opts.baseURL ?? env("IDEMCORE_BASE_URL") ?? "https://api.idemcore.net").replace(/\/+$/, "").replace(/\/v1$/, "");
    this.timeout = opts.timeout ?? 120_000;
    this.maxRetries = opts.maxRetries ?? 2;
    this.warmupTimeout = opts.warmupTimeout ?? 120_000;
    const f = opts.fetch ?? globalThis.fetch;
    if (typeof f !== "function") throw new IdemcoreError("no fetch implementation available (Node 18+ required)");
    this.#fetch = f.bind(globalThis);
    this.#headers = opts.headers ?? {};
  }

  toJSON() { return { baseURL: this.baseURL, apiKey: this.#cred.kind === "api_key" ? "set" : "missing", credential: this.#cred.kind === "none" ? "missing" : this.#cred.kind }; }

  /** Bearer value for the next request. Service-account tokens are minted on demand and reused until a minute before expiry. */
  async #bearer(force = false): Promise<string> {
    if (this.#cred.kind === "file") {
      const v = (await readKeyFile(this.#cred.path)) as { type?: string; key?: string } | null;
      if (v?.type === "idemcore_api_key" && typeof v.key === "string") this.#cred = { kind: "api_key", token: v.key };
      else this.#cred = { kind: "service_account", sa: checkSaKey(v, this.#cred.path) };
    }
    const c = this.#cred;
    if (c.kind === "none") throw new AuthenticationError("no credentials: pass apiKey, accessToken, serviceAccountKey or keyFile, or set IDEMCORE_ACCESS_TOKEN, IDEMCORE_API_KEY or IDEMCORE_CREDENTIALS_FILE", { type: "authentication_error", status: 401 });
    if (c.kind !== "service_account") return c.token;
    if (!force && this.#sa && Date.now() < this.#sa.exp - 60_000) return this.#sa.token;
    const form = new URLSearchParams({ grant_type: "client_credentials", client_id: "sa:" + c.sa.service_account_id, client_secret: c.sa.key, ...(this.#scopes?.length ? { scope: this.#scopes.join(" ") } : {}) });
    let res: Response;
    try { res = await this.#fetch(this.baseURL + "/v1/oauth/token", { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded", Accept: "application/json", "X-Idemcore-Client": "idemcore-js/" + VERSION }, body: form.toString() }); }
    catch (e) { throw new APIConnectionError("connection failed: " + ((e as Error)?.message ?? e), { type: "connection_error" }); }
    let body: { access_token?: string; expires_in?: number; error?: unknown; error_description?: string } | null = null;
    try { body = await res.json(); } catch { /* not JSON */ }
    if (!res.ok || !body?.access_token) {
      if (res.status === 400 || res.status === 401) throw new AuthenticationError("service-account sign-in failed: " + (body?.error_description ?? (typeof body?.error === "string" ? body.error : "HTTP " + res.status)), { type: "authentication_error", status: res.status });
      throw errorFrom(res.status, body, headerObj(res.headers));
    }
    this.#sa = { token: body.access_token, exp: Date.now() + (Number(body.expires_in) || 300) * 1000 };
    return this.#sa.token;
  }

  async #raw(method: "GET" | "POST", path: string, body?: unknown, auth = true, signal?: AbortSignal, accept = "application/json"): Promise<Response> {
    let bearer = auth ? await this.#bearer() : "";
    let renewed = false;
    const headers: Record<string, string> = { Accept: accept, ...this.#headers };
    // Browsers forbid setting User-Agent; send a separate client header instead.
    headers["X-Idemcore-Client"] = `idemcore-js/${VERSION}`;
    if (auth) headers.Authorization = "Bearer " + bearer;
    if (body !== undefined) headers["Content-Type"] = "application/json";
    const tries = method === "GET" ? this.maxRetries + 1 : 1;
    let warmupWaited = 0;
    for (let attempt = 1; ; attempt++) {
      const ctl = new AbortController();
      const timer = setTimeout(() => ctl.abort(), this.timeout);
      const onAbort = () => ctl.abort();
      signal?.addEventListener("abort", onAbort, { once: true });
      let res: Response;
      try {
        res = await this.#fetch(this.baseURL + path, {
          method, headers, body: body === undefined ? undefined : JSON.stringify(body), signal: ctl.signal,
        });
      } catch (e) {
        clearTimeout(timer);
        signal?.removeEventListener("abort", onAbort);
        if (signal?.aborted) throw e;
        if (attempt < tries) { await sleep(500 * attempt); continue; }
        throw new APIConnectionError(`connection failed: ${(e as Error)?.message ?? e}`, { type: "connection_error" });
      }
      clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
      if (res.ok) return res;
      if (res.status === 401 && auth && this.#cred.kind === "service_account" && !renewed) {   // token revoked or expired early: mint once more
        renewed = true; bearer = await this.#bearer(true); headers.Authorization = "Bearer " + bearer; attempt--; continue;
      }
      const h = headerObj(res.headers);
      let payload: unknown = null;
      try { payload = await res.json(); } catch { /* not JSON */ }
      let err = errorFrom(res.status, payload, h);
      if (res.status === 403) {
        const hinted = withScopeHint(err.message, method, path);
        if (hinted !== err.message) err = new (err.constructor as new (m: string, o: { type: string; status: number | null; headers: Record<string, string> }) => IdemcoreError)(hinted, { type: err.type, status: err.status, headers: err.headers });
      }
      // POST retries only HTTP 503 `warming_up` (nothing billed). Other POST failures stay single-try.
      if (method === "POST" && res.status === 503 && isWarmingUp(payload) && this.warmupTimeout > 0
          && attempt < WARMUP_MAX_ATTEMPTS) {
        const wait = warmupDelayMs(h);
        if (warmupWaited + wait <= this.warmupTimeout) {
          await sleepOrAbort(wait, signal);
          warmupWaited += wait;
          continue;
        }
      }
      const retryable = method === "GET" && ((res.status === 429 && err.type !== "insufficient_quota") || res.status === 503);
      if (retryable && attempt < tries) {
        const ra = Number(h["retry-after"]);
        await sleep(Number.isFinite(ra) && h["retry-after"] !== undefined ? Math.min(ra, 30) * 1000 : 1000 * attempt);
        continue;
      }
      throw err;
    }
  }

  async #json<T = Record<string, unknown>>(method: "GET" | "POST", path: string, body?: unknown, auth = true): Promise<T> {
    const res = await this.#raw(method, path, body, auth);
    return (await jsonBody(res)) as T;
  }

  /** GET /health (no key needed). */
  health() { return this.#json<{ ok: boolean; service: string; version: string }>("GET", "/health", undefined, false); }

  /** GET /v1/models */
  async models(): Promise<Array<{ id: string; object: string; owned_by: string }>> {
    return (await this.#json<{ data?: Array<{ id: string; object: string; owned_by: string }> }>("GET", "/v1/models")).data ?? [];
  }

  /** GET /v1/keys: the live receipt-signing public keys (JWKS). */
  keys() { return this.#json("GET", "/v1/keys"); }

  #chatBody(messages: Message[], o: ChatOptions, stream: boolean) {
    if (o.temperature !== undefined && o.temperature !== null && o.temperature !== 0)
      throw new InvalidRequestError("temperature is fixed at 0 (greedy decoding)", { type: "invalid_request_error" });
    if (o.maxTokens !== undefined && (!(Number.isFinite(o.maxTokens) && Math.floor(o.maxTokens) === o.maxTokens) || o.maxTokens < 1 || o.maxTokens > 2048))
      throw new InvalidRequestError("maxTokens must be a whole number from 1 to 2048", { type: "invalid_request_error" });
    if (o.privacy !== undefined && o.privacy !== "hash_only" && o.privacy !== "full")
      throw new InvalidRequestError("privacy must be hash_only or full", { type: "invalid_request_error" });
    const b: Record<string, unknown> = { messages };
    if (o.model) b.model = o.model;
    if (o.maxTokens !== undefined) b.max_tokens = o.maxTokens;
    if (o.privacy) b.idemcore = { privacy: o.privacy };
    if (stream) { b.stream = true; b.stream_options = { include_usage: true }; }
    return b;
  }

  /** POST /v1/chat/completions. Returns the answer text and its signed receipt. */
  async chat(messages: string | Message[], opts: ChatOptions = {}): Promise<ChatResult> {
    const msgs = normMessages(messages);
    const res = await this.#raw("POST", "/v1/chat/completions", this.#chatBody(msgs, opts, false), true, opts.signal);
    const d = (await jsonBody(res)) as Record<string, any>;
    return toResult(d, msgs, headerObj(res.headers));
  }

  /** Streaming chat. Iterate for text deltas; `await stream.finalResult()` gives the ChatResult with its receipt. */
  chatStream(messages: string | Message[], opts: ChatOptions = {}): ChatStream {
    const msgs = normMessages(messages);
    const body = this.#chatBody(msgs, opts, true);
    return new ChatStream(() => this.#raw("POST", "/v1/chat/completions", body, true, opts.signal, "text/event-stream"), msgs); // the stream:true answer is text/event-stream
  }

  /** GET /v1/receipts/{id} */
  async getReceipt(receiptId: string): Promise<Receipt> {
    return (await this.#json<{ receipt: Receipt }>("GET", `/v1/receipts/${rid(receiptId)}`)).receipt;
  }

  /** GET /v1/receipts/{id}/log: the receipt with its public token log. */
  async getReceiptLog(receiptId: string): Promise<ReceiptLog> {
    const d = await this.#json<Record<string, any>>("GET", `/v1/receipts/${rid(receiptId)}/log`);
    return { receiptId: d.receipt_id ?? receiptId, receipt: d.receipt ?? {}, logFormat: d.log_format ?? "", logText: d.log_text ?? null };
  }

  /** POST /v1/receipts/verify: server-side L1/L2 (+ disclosure when given). */
  verifyRemote(receipt: Receipt, opts: { logText?: string; messages?: string | Message[]; salt?: string | null; outputTokenIds?: number[] | null; outputText?: string } = {}) {
    const b: Record<string, unknown> = { receipt };
    if (opts.logText !== undefined) b.log_text = opts.logText;
    const disc: Record<string, unknown> = {};
    if (opts.messages) disc.messages = typeof opts.messages === "string" ? [{ role: "user", content: opts.messages }] : opts.messages;
    if (opts.salt) disc.salt = opts.salt;
    if (opts.outputTokenIds) disc.output_token_ids = opts.outputTokenIds;
    if (opts.outputText !== undefined) disc.output_text = opts.outputText;
    if (Object.keys(disc).length) b.disclosure = disc;
    return this.#json("POST", "/v1/receipts/verify", b);
  }

  /** POST /v1/receipts/replay: re-run the computation on an independent build (L3). */
  replay(receiptId: string, opts: { messages?: string | Message[]; salt?: string | null; outputTokenIds?: number[] | null; build?: "main" | "alt" } = {}) {
    const b: Record<string, unknown> = { receipt_id: rid(receiptId) };
    if (opts.messages) b.messages = typeof opts.messages === "string" ? [{ role: "user", content: opts.messages }] : opts.messages;
    if (opts.salt) b.salt = opts.salt;
    if (opts.outputTokenIds) b.output_token_ids = opts.outputTokenIds;
    if (opts.build) b.build = opts.build;
    return this.#json("POST", "/v1/receipts/replay", b);
  }

  /** Replay a ChatResult, passing the messages and salt a hash_only receipt needs. */
  replayResult(r: ChatResult, build?: "main" | "alt") {
    if (r.privacy === "full") return this.replay(r.receiptId, { build }); // a full-privacy receipt is replayed from the stored payload: send no content
    return this.replay(r.receiptId, { messages: r.messages, salt: r.salt, outputTokenIds: r.outputTokenIds, build });
  }

  /** POST /v1/audit/export. NDJSON lines by default; `format: "json"` returns one object. Window up to 31 days, `until` exclusive. */
  async auditExport(opts: { since?: string; until?: string; includeLogs?: boolean; format?: "ndjson" | "json" } = {}): Promise<any> {
    const b: Record<string, unknown> = {};
    if (opts.since) b.since = opts.since;
    if (opts.until) b.until = opts.until;
    if (opts.includeLogs) b.include_logs = true;
    if (opts.format === "json") b.format = "json";
    const res = await this.#raw("POST", "/v1/audit/export", b);
    if (opts.format === "json") return jsonBody(res);
    return (await res.text()).split("\n").filter((l) => l.trim()).map((l) => JSON.parse(l));
  }

  /** Verify a ChatResult on this machine: L1 signature, L2 token log (fetched), and disclosure. */
  async verifyLocal(r: ChatResult, opts: { keys?: unknown; fetchLog?: boolean; checkSignature?: boolean; outputText?: string } = {}): Promise<VerificationResult> {
    const logText = opts.fetchLog === false ? undefined : (await this.getReceiptLog(r.receiptId)).logText ?? undefined;
    const hasText = typeof r.receipt.output_text_hash === "string";
    return verifyReceipt(r.receipt, {
      keys: opts.keys, logText, messages: r.messages, salt: r.salt,
      outputTokenIds: r.outputTokenIds ?? undefined,
      outputText: opts.outputText ?? (hasText ? r.text : undefined),
      checkSignature: opts.checkSignature,
    });
  }
}

function toResult(d: Record<string, any>, messages: Message[], headers: Record<string, string>): ChatResult {
  const ch = d.choices?.[0] ?? {};
  const receipt = (d.idemcore_receipt ?? d.idemcore?.receipt) as Receipt;
  if (!receipt || typeof receipt.receipt_id !== "string") throw new IdemcoreError("response carried no receipt", { type: "server_error" });
  const disc = d.idemcore?.disclosure ?? {};
  const rateLimit: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) if (k.startsWith("x-ratelimit-")) rateLimit[k] = v;
  return {
    text: ch.message?.content ?? "",
    receiptId: receipt.receipt_id as string,
    receipt,
    id: d.id,
    model: d.model,
    finishReason: ch.finish_reason ?? null,
    usage: d.usage ?? null,
    privacy: receipt.privacy as Privacy,
    salt: d.idemcore_salt ?? disc.salt ?? null,
    outputTokenIds: disc.output_token_ids ?? null,
    messages,
    rateLimit,
    raw: d,
  };
}

/** A streaming chat response: an async iterable of text chunks. */
export class ChatStream implements AsyncIterable<StreamChunk> {
  #start: () => Promise<Response>;
  #messages: Message[];
  #result: ChatResult | null = null;
  #started = false;
  #done: Promise<void> | null = null;
  #receiptId: string | null = null;

  constructor(start: () => Promise<Response>, messages: Message[]) {
    this.#start = start;
    this.#messages = messages;
  }

  /** The receipt id, from the Idemcore-Receipt-Id response header. null until the response headers have arrived (that is, until iteration starts); after that the header value, or "" when the response had none. */
  get receiptId(): string | null { return this.#receiptId; }

  /** The final result (available once the stream has finished). */
  get result(): ChatResult | null { return this.#result; }

  async *[Symbol.asyncIterator](): AsyncIterator<StreamChunk> {
    if (this.#started) throw new IdemcoreError("a ChatStream can only be iterated once");
    this.#started = true;
    const res = await this.#start();
    const headers = headerObj(res.headers);
    this.#receiptId = headers["idemcore-receipt-id"] ?? "";
    const reader = res.body!.getReader();
    const dec = new TextDecoder();
    let buf = "", text = "", final: Record<string, any> | null = null, usage: Usage | null = null;
    let meta: Record<string, any> = {};
    const handle = (data: string): StreamChunk | null => {
      const ev = JSON.parse(data) as Record<string, any>;
      if (ev.error) throw errorFrom(null, ev, headers);
      if (ev.usage) usage = ev.usage;
      if (ev.id) meta = { id: ev.id, model: ev.model };
      const c = ev.choices?.[0];
      if (!c) return null;
      if (c.finish_reason) final = ev;
      const delta = c.delta?.content ?? "";
      text += delta;
      return { delta, finishReason: c.finish_reason ?? null, raw: ev }; // every chunk with a choice, including the opening empty-text one
    };
    try {
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        buf += dec.decode(value, { stream: true });
        let i: number;
        while ((i = buf.search(/\r?\n\r?\n/)) >= 0) {
          const block = buf.slice(0, i);
          buf = buf.slice(i).replace(/^\r?\n\r?\n/, "");
          const data = block.split(/\r?\n/).filter((l) => l.startsWith("data:")).map((l) => l.slice(5).replace(/^ /, "")).join("\n");
          if (!data) continue; // comments such as ": keep-alive"
          if (data === "[DONE]") { buf = ""; break; }
          const chunk = handle(data);
          if (chunk) yield chunk;
        }
      }
    } finally {
      reader.releaseLock?.();
    }
    if (!final) throw new IdemcoreError("stream ended without a receipt", { type: "server_error" });
    const f = final as Record<string, any>;
    const d = {
      ...meta, ...f, usage: f.usage ?? usage,
      choices: [{ index: 0, message: { role: "assistant", content: text }, finish_reason: f.choices[0].finish_reason }],
    };
    this.#result = toResult(d, this.#messages, headers);
  }

  /** Consume the stream (if not already) and return the final ChatResult. */
  async finalResult(): Promise<ChatResult> {
    if (!this.#started) {
      this.#done = (async () => { for await (const _ of this) { /* drain */ } })();
    }
    if (this.#done) await this.#done;
    if (!this.#result) throw new IdemcoreError("stream has not finished");
    return this.#result;
  }
}

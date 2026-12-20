# @idemcore/sdk

![Install @idemcore/sdk, run the quickstart, get an answer with a signed receipt and verify it](docs/assets/demo.gif)

JavaScript / TypeScript client for the [Idemcore](https://idemcore.net) API. Every chat
answer comes with a signed receipt, and this package can check that receipt locally.

* Chat completions (plain or streaming) that return the answer text **and** its receipt id.
* Fetch a receipt and its public token log.
* Verify receipts locally: Ed25519 signature (L1), token-log chain (L2), and your
  prompt / answer against the receipt's salted commitments (disclosure).
* Server-side checks: remote verify, replay on an independent build (L3), audit export.
* Zero dependencies, `fetch` + WebCrypto only. ESM with TypeScript types.
  Node 18+, Deno, Bun, Cloudflare Workers and other edge runtimes.

Decoding is greedy: **temperature is fixed at 0**. Any other temperature throws
`InvalidRequestError` before a request is made.

## Install

```sh
npm install @idemcore/sdk
```

## Get an API key

1. Sign in to the console at <https://console.idemcore.net/#/login> (the public
   preview is free, with preview limits).
2. Create an API key. New keys start with `idc_live_` (older `ick_` keys keep working) and are shown only once.
3. Export it:

```sh
export IDEMCORE_API_KEY="idc_live_..."
```

On Node the client reads `IDEMCORE_API_KEY` (and optionally `IDEMCORE_BASE_URL`,
default `https://api.idemcore.net`). Elsewhere pass `new Idemcore({ apiKey })`.
Keep keys on the server: the API does not accept browser calls from other sites (CORS),
so call it from your backend or a Worker.

### Other credentials (CI, bots, service accounts)

```js
new Idemcore({ accessToken: process.env.CI_IDEMCORE_TOKEN });          // a ready idt_ token, not refreshed
new Idemcore({ keyFile: "./sa-key.json", scopes: ["chat"] });          // Node: service-account key file
new Idemcore({ serviceAccountKey: JSON.parse(keyJson) });              // a parsed key file (any runtime)
```

With no credential option the client reads, in the same order as the CLI: `IDEMCORE_ACCESS_TOKEN`
(alias `IDEMCORE_TOKEN`), `IDEMCORE_API_KEY`, then `IDEMCORE_CREDENTIALS_FILE` (Node; a service-account or
API key file). Service-account keys are exchanged for short-lived access tokens (OAuth client credentials) that
are reused until a minute before they expire and renewed once if the API answers 401. Create a key with
`idemcore service-accounts keys create SA --output-file sa-key.json`.

## Quickstart

```ts
import { Idemcore } from "@idemcore/sdk";

const client = new Idemcore();
const model = (await client.models())[0].id;   // pass a model id explicitly

const r = await client.chat("Name the three primary colours.", { model, maxTokens: 64 });
console.log(r.text);
console.log(r.receiptId);            // rcpt_...

// Verify on this machine: signature, token-log chain, and that the receipt
// commits to exactly this prompt and this answer.
const v = await client.verifyLocal(r);
console.log(v.ok);                   // true
console.log(v.levels);               // { L1, L2, disclosure }
```

Local verification supports receipt formats `r1`, `r2` and `r6-draft`. An `r6-draft` receipt
(what the API returns now) commits to a format v2 token log through `log_chain`, and L2
recomputes that chain from the log. `r6-draft` support follows the current open verifier
(`idemcore-verify`) and may change until r6 is frozen. `client.verifyRemote()` (server-side
L1/L2 and disclosure) remains the reference check.

`r.receipt` is the full signed receipt and `r.salt` the base64url salt of a
`hash_only` receipt (the default privacy mode). Anyone with the salt and the text can
check the commitments, so store the salt with the conversation.

### Streaming

```ts
const stream = client.chatStream("Write a haiku about receipts.", { model });
for await (const chunk of stream) process.stdout.write(chunk.delta);
const result = await stream.finalResult();   // receipt arrives with the last chunk
// stream.receiptId is null until the response headers have arrived (iteration has started), then the Idemcore-Receipt-Id value ("" if the response had none)
console.log("\n" + result.receiptId);
```

### Receipts, logs and server-side checks

```ts
await client.getReceipt("rcpt_...");                 // GET  /v1/receipts/{id}
const log = await client.getReceiptLog("rcpt_...");  // GET  /v1/receipts/{id}/log
// getReceiptLog has no logFormat / log_format parameter; it returns the log
// the API serves by default (a format v2 log for r6-draft receipts, which
// verifyLocal / verifyReceipt check in L2). The open verifier idemcore-verify
// 0.4.0 or later checks the same logs from the command line.
await client.verifyRemote(r.receipt, { messages: r.messages, salt: r.salt, outputTokenIds: r.outputTokenIds });
await client.replayResult(r);                        // POST /v1/receipts/replay (L3)
await client.auditExport({ since: "2026-10-01", until: "2026-10-31" }); // NDJSON lines
await client.models();                               // GET  /v1/models
await client.keys();                                 // GET  /v1/keys (JWKS)
```

### Offline verification without the client

```ts
import { verifyReceipt } from "@idemcore/sdk";

const res = await verifyReceipt(receipt, { logText, messages, salt, outputTokenIds });
```

The production receipt-signing public key is bundled (`DEFAULT_TRUSTED_KEYS`); pass
`keys: await client.keys()` to use the live key set instead.

## Reproducible agents (record, replay, verify)

Record a whole agent run (model calls with their receipts, tool calls, approvals) as a hash-chained trace,
verify it offline, and replay it with a bit-identical check. Recorded tool results are fed back, so tools never run twice.
Traces are interchangeable with the Python SDK.

```js
import { Session, replay } from "@idemcore/sdk";
const s = new Session(client);
const city = (await s.chat("Which city is the Eiffel Tower in? One word.", { maxTokens: 8 })).text;
const w = await s.tool("get_weather", { city }, getWeather);
const trace = await s.finish();
```

```bash
npx idemcore-trace verify run.trace.json
npx idemcore-trace replay run.trace.json
```

See [docs/agent-replay.md](docs/agent-replay.md) ([Tiếng Việt](docs/agent-replay.vi.md)) and `examples/agent-replay.mjs`.

## Errors

All errors extend `IdemcoreError` with `status`, `type` and `message`:
`AuthenticationError` (401), `PermissionDeniedError` (403), `NotFoundError` (404),
`ConflictError` (409), `InvalidRequestError` (400/415), `RateLimitError` (429,
`.retryAfter`), `InsufficientQuotaError` (429), `ServiceUnavailableError` (503),
`InternalServerError` (5xx), `APIConnectionError` (network). GET requests are retried on
429/503 (`maxRetries`, default 2). POST requests, including chat, retry only when the API
returns HTTP 503 with `code` `warming_up` (the service is starting and nothing was billed).
Those retries honor `Retry-After` and stop after `warmupTimeout` ms (default 120000; set 0
to disable) or when the request `AbortSignal` fires. Other POST failures are not retried,
so a retry never creates a second receipt behind your back.

## Using the OpenAI SDK instead

The API is OpenAI-compatible: `new OpenAI({ baseURL: "https://api.idemcore.net/v1", apiKey })`
works, with the receipt in the response's `idemcore_receipt` field. This package adds
typed receipts and local verification.

## License

Apache-2.0

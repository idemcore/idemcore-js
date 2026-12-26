# Changelog

## 0.5.2

- Client: `chat` and `chatStream` accept OpenAI-style multimodal `content` arrays, so a message can carry text and image parts (`{ type: "text", text }` and `{ type: "image_url", image_url: { url, detail? } }`) for vision and OCR models. Plain string content works as before; malformed parts are rejected before sending. New exported types: `MessageContent`, `ContentPart`, `TextContentPart`, `ImageUrlContentPart`.
- Offline verification: receipts from vision and OCR models carry the optional SHA-256 fields `input_commitment_sha256`, `output_commitment_sha256` and `output_tokens_sha256`. They are accepted when present and must be 64 lowercase hex; unknown fields are still rejected. Their r6-draft `attachments` entries may also carry the image metadata `id`, `bytes`, `mime`, `width`, `height`, `uploaded_at` and `exif`, which is checked when present. Text receipts verify as before.

## 0.5.1

- Client: POST requests, including `/v1/chat/completions` (plain and streaming), retry HTTP 503 responses whose JSON body has `error.code` `warming_up` (or top-level `code` `warming_up`). Retries honor `Retry-After` (clamped per wait, with a short fallback), stop after `warmupTimeout` ms (default 120000; `0` disables), and abort immediately when the request `AbortSignal` fires. Other POST failures (generic 503, 429, 500, network errors) are still not retried. GET retry behavior is unchanged.

## 0.5.0

Verification follows the Idemcore receipt and log specification 1.0.0-rc.1. Rules marked T-1 to T-7 are accepted with a warning now and rejected from 1.0.0. Valid r1, r2 and r6-draft receipts are accepted as before; no key order, hash or receipt format changed.

- Transition profile: verifyReceipt(), verifyL1(), verifyL2() and the log parser accept the inputs listed as T-1 to T-7 with a warning that starts with the id. T-1 an empty line in a v2 log; T-2 an index above 2^53 - 1; T-3 a duplicate key or a number written with a fraction or exponent (receiptTextWarnings(text)); T-4 an empty receipt_id, model_id, engine_build or engine_version; T-5 a negative variant or seed; T-6 a signature or key value that is not canonical base64url; T-7 an empty key set. Result objects carry a warnings list (verifyReceipt() an aggregated list).
- checkFormat(): key_id must be ed25519: followed by 16 lowercase hex digits; signature must be 86 base64url characters (a non-canonical last character gives the T-6 warning); issued_at must exist on the calendar (year 0001 to 9999, leap day and second 60 valid). Rejected in both profiles.
- parseLogV2() / logDigestsV2(), text input: a control character, DEL, NUL, a non-ASCII character, a CR inside a line or a missing final LF is rejected. Pre-split line lists are unchanged.
- checkFormat(): r6-draft attachments items are checked.
- verifyTrace(): a step index above 2^53 - 1 is accepted with the T-2 warning when it is the only cause of failure (rejected from 1.0.0); a trace signature whose alg is not Ed25519 is rejected.
- Key loading (importJwk, importKeySet, and verifyReceipt / verifyTrace with keys) refuses a key object that carries a private component (d, p, q, dp, dq, qi, oth, k); errors never echo key material. kid may be absent; when present it must match the key bytes.
- textHash() refuses a string with a lone surrogate, like canonicalString() and promptHash(); canonicalString() / canonicalBytes() reject a lone surrogate instead of writing an escape. Valid text gives the same hash as before.
- verifyReceipt() with checkSignature: false adds a "format" level (checkFormat).
- New exports: formatWarnings, receiptTextWarnings, keySetWarnings. New subpath @idemcore/sdk/helpers (prototype): the offline helpers only, no client and no network; it needs WebCrypto (browsers, Workers, Deno, Bun, Node 20 and later).
- Client: a 403 (PermissionDeniedError) names the scope the endpoint needs (whole-token match); chatStream() sends Accept: text/event-stream; ChatStream yields every chunk and has a receiptId getter (null until the response headers arrive); a non-JSON 200 answer raises IdemcoreError; getReceiptLog() fills defaults (logText is string | null); models() returns [] when data is absent; local credential errors carry status 401; message roles are validated by the server (the Role type accepts any string and completes the known roles); an unmapped 4xx gives IdemcoreError; verifyRemote() and replay() accept a plain string as messages; replayResult() for a full-privacy result sends only the receipt id and build.
- warnings is optional on the exported Result and VerificationResult types (the SDK always fills it).

## 0.3.3

- Auth: `accessToken` (or `IDEMCORE_ACCESS_TOKEN` / `IDEMCORE_TOKEN`), `serviceAccountKey`, `keyFile` (or
  `IDEMCORE_CREDENTIALS_FILE`, Node) and `scopes` options. Service-account keys are exchanged for short-lived
  access tokens with OAuth client credentials, reused until a minute before expiry and renewed once on 401.
  The environment is read in the CLI's order (access token, API key, credentials file). Keys and tokens are
  never serialised (`toJSON` shows only the credential kind).
- New export: type `ServiceAccountKey`.

## 0.3.2

- Fix: `verifyLocal()` / `verifyReceipt()` now verify fresh production receipts. Receipt format
  **r6-draft** is accepted: L1 checks the Ed25519 signature (signing is unchanged), L2 checks that the
  receipt's `log_chain` equals the `CHAIN` recomputed from its format v2 log and that the log covers
  `prompt_tokens + output_tokens` positions. Before, L1 failed with "unsupported receipt_version
  r6-draft" and L2 failed on the v2 log, so `ok` was `false` while `verifyRemote()` returned `true`.
  r6-draft support follows the current open verifier (`idemcore-verify` 0.4.0+) and may change until
  r6 is frozen; `verifyRemote()` remains the reference check. No spec change.
- New exports: `R6_DRAFT`, `parseLogV2`, `chainV2`, `logDigestsV2`, `LOG_V2`, type `LogLineV2`.
  `RECEIPT_VERSIONS` is now `["r1", "r2", "r6-draft"]`; r1 and r2 receipts verify as before, and an r1/r2 receipt
  given a v2 log still reports a format error.
- Trace replay also compares `log_chain`.
- README: quickstart note on supported receipt formats; the format v2 note is updated.

## 0.3.1 (2026-11-20)

- L2 recomputes the receipt's SHA-256 `chain_digest` from the public log and checks
  the position count. The 16-hex chain check field is no longer recomputed locally,
  and the export of the earlier 64-bit checksum helper is removed.
- Passing a format v2 log (`FORMAT idemcore-log/v2`) to L2 reports that it should be
  checked with the open verifier `idemcore-verify` 0.4.0 or later.
- New `receiptField(receipt, name)` reads an r2 field name from r1 or r2 receipts;
  trace replay uses it to compare receipts across formats.
- Matches the Python SDK (`idemcore` 0.3.1).

## 0.3.0 (2026-11-05)

- Receipt verification accepts format **r2** as well as r1. r2 renames three
  fields (for example `seed`→`variant`); the signing domain and algorithm are
  unchanged. Existing r1 receipts still verify.
- The live API returns r2 receipts to this SDK (User-Agent 0.3.0). SDKs ≤0.2.x still
  receive r1.
- Trace replay compares aliased receipt fields across r1/r2.
- Interchangeable with the Python SDK (`idemcore` 0.3.0).

## 0.2.0 (2026-11-01)

- Reproducible agents: `Session` records a whole agent run (model calls with their signed
  receipts, tool calls, approvals and other notes) as a hash-chained trace
  (`idemcore-trace/r1`), optionally signed with your own Ed25519 key (`generateSigningKey`).
- `verifyTrace()` checks a trace offline: chain, step hashes, receipt signatures and
  commitments, and trace signatures (pin signers with `trustedSigners`).
- `replay()` re-sends the recorded model requests and checks that every answer is
  bit-identical (token ids, text, chain digest). With `agent`, your agent code runs again
  and recorded tool results are fed back, so tools are never executed twice; any change
  in calls or arguments is reported as a divergence.
- CLI: `npx idemcore-trace verify|show|replay FILE`.
- Traces are interchangeable with the Python SDK (`idemcore` 0.2.0).
- Docs: `docs/agent-replay.md`, example `examples/agent-replay.mjs`.

## 0.1.2 (2026-11-01)

- Published with an npm provenance attestation: each version links to the public
  source repository, commit and GitHub Actions run that built it.
- Adds SECURITY.md and CONTRIBUTING.md; package metadata now lists the issue tracker.
- No code changes.

## 0.1.1 (2026-11-01)

- README: the quickstart and streaming examples now pass `model` explicitly
  (read from `client.models()`), since the API requires a model id.
- Release published from GitHub Actions with npm trusted publishing (OIDC, no token).

## 0.1.0 (2026-11-01)

- First release: chat and streaming client, signed receipts and local receipt
  verification. Zero dependencies; Node 18+, browsers, Workers.

# Changelog

## Unreleased

## 0.3.2 (unreleased)

- `verifyLocal()` / `verifyReceipt()` return a clear unsupported result for
  `r6-draft` receipts and format v2 logs, pointing callers to `verifyRemote()`
  or the open verifier `idemcore-verify`. The r6 receipt spec is not frozen, so
  this SDK still verifies r1 and r2 locally only.
- README quickstart no longer claims `verifyLocal()` returns `ok: true` on a
  current production chat receipt; it uses `verifyRemote()` and notes the
  r6-draft limitation.
- README already noted (on main, unpublished) that format v2 logs should be
  checked with `idemcore-verify` 0.4.0 or later, and that `getReceiptLog` has
  no `log_format` parameter.

## 0.3.1 (unreleased)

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

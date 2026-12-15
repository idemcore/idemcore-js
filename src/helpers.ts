// @idemcore/sdk/helpers: the offline, pure helpers (hashes, canonical JSON, log parsing, key loading, receipt verification).
// No client, no trace session, no error classes, no network, no Node-specific import. Needs WebCrypto (globalThis.crypto.subtle):
// browsers, Workers, Deno, Bun and Node 20 or later. On Node 18 use the main entry, which registers the node:crypto fallback.
export { verifyReceipt, loadKeys } from "./verify.js";
export type { VerificationResult, VerifyOptions } from "./verify.js";
export { receiptTextWarnings } from "./receipt-text.js";
export { checkFormat, formatWarnings, signingPayload, verifyDisclosure, verifyL1, verifyL2, RECEIPT_VERSION, RECEIPT_VERSIONS, R6_DRAFT, chainCheckField, receiptField } from "./receipt.js";
export type { Receipt, Result, Disclosure } from "./receipt.js";
export { importJwk, importKeySet, keyIdFor, keySetWarnings } from "./keys.js";
export type { Jwk, TrustedKey } from "./keys.js";
export { DEFAULT_TRUSTED_KEYS } from "./default-keys.js";
export { canonicalString, canonicalBytes } from "./canonical.js";
export { chainDigest, chainV2, logDigests, logDigestsV2, LOG_V2, normalizeText, parseLog, parseLogV2, promptHash, taggedHash, textHash, tokenHash } from "./hash.js";
export type { LogLine, LogLineV2 } from "./hash.js";
export { b64u, b64uDecode } from "./bytes.js";

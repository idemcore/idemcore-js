// Offline verification of Idemcore receipts r1, r2 and r6-draft (L1 signature, L2 chain, disclosure).
// r2 renames three r1 fields (one of them seed→variant); signing is identical.
// r6-draft commits to a format v2 log through log_format + log_chain instead of chain_digest + chain_check;
// signing is identical. The draft rules follow the open verifier (idemcore-verifier, receipt_r6.py).
import { canonicalBytes, canonicalString } from "./canonical.js";
import { b64u, b64uDecode, concat, utf8 } from "./bytes.js";
import { isSafeWhole, LOG_V2, logDigests, logDigestsV2, promptHash, textHash, tokenHash } from "./hash.js";
import { keySetWarnings } from "./keys.js";
import type { TrustedKey } from "./keys.js";

export const RECEIPT_VERSION = "r2";
export const RECEIPT_VERSIONS = ["r1", "r2", "r6-draft"];
/** r6-draft: DRAFT receipt format whose log commitment is `log_chain` over a format v2 log. */
export const R6_DRAFT = "r6-draft";
const SIG_DOMAIN = utf8("idemcore-receipt/r1\n");
const HEX64 = /^[0-9a-f]{64}$/, HEX16 = /^[0-9a-f]{16}$/;
const KEY_ID = /^ed25519:[0-9a-f]{16}$/;
const SIGNATURE = /^[A-Za-z0-9_-]{86}$/; // Ed25519 signature: 64 bytes, base64url without padding
const ISSUED_PARTS = /^(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)/;
/** Calendar check of issued_at (shape already checked): a real date, hour 0-23, minute 0-59, second 0-60 (a leap second stays valid). */
function calendarOk(ts: string): boolean {
  const m = ISSUED_PARTS.exec(ts);
  if (!m) return false;
  const [y, mo, d, h, mi, s] = m.slice(1, 7).map(Number);
  if (y < 1 || mo < 1 || mo > 12 || d < 1) return false;
  const leap = y % 4 === 0 && (y % 100 !== 0 || y % 400 === 0);
  const days = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][mo - 1];
  return d <= days && h <= 23 && mi <= 59 && s <= 60;
}
const COMMON: Record<string, "str" | "int"> = {
  receipt_version: "str", receipt_id: "str", issued_at: "str", tenant_id: "str", model_id: "str",
  weights_hash: "str", engine_build: "str", privacy: "str", prompt_hash: "str",
  params_hash: "str", decoding: "str", prompt_tokens: "int", output_tokens: "int",
  output_token_hash: "str", chain_digest: "str", log_ref: "str", key_id: "str", signature: "str",
};
const REQUIRED_R2: Record<string, "str" | "int"> = { ...COMMON, variant: "int", chain_check: "str", engine_version: "str" };
// r1 receipts carry two more string fields under their earlier names (the r2 chain_check and
// engine_version); they are bound by the signature.
const REQUIRED_R1: Record<string, "str" | "int"> = { ...COMMON, seed: "int" };
const R1_LEGACY_COUNT = 2;
// r6-draft (the draft rules are all in this block): no chain_digest / chain_check; adds log_format and log_chain.
const { chain_digest: _cd, chain_check: _cc, ...COMMON_R6 } = COMMON;
const REQUIRED_R6: Record<string, "str" | "int"> = { ...COMMON_R6, variant: "int", engine_version: "str", log_format: "str", log_chain: "str" };
const HASH_FIELDS_R6 = ["weights_hash", "prompt_hash", "params_hash", "output_token_hash", "log_chain"];
// output_text_hash is a proposed optional field (see EMBED_SPEC in the extension repo).
// input_commitment_sha256, output_commitment_sha256 and output_tokens_sha256: optional SHA-256 commitments on multimodal (vision and OCR) receipts.
const OPTIONAL: Record<string, "str"> = { finish_reason: "str", request_id: "str", output_text_hash: "str",
  input_commitment_sha256: "str", output_commitment_sha256: "str", output_tokens_sha256: "str" };
const COMMITMENTS = ["input_commitment_sha256", "output_commitment_sha256", "output_tokens_sha256"];
const OPTIONAL_LISTS = ["attachments"]; // r6-draft only: a non-empty list when present
// r6-draft attachment entries: name and sha256, plus the image metadata the API signs with vision and OCR receipts.
const ATTACHMENT_META = ["id", "bytes", "mime", "width", "height", "uploaded_at", "exif"];
const ATT_MIMES = ["image/jpeg", "image/png", "image/webp", "image/heic", "image/heif"];
const HASH_FIELDS = ["weights_hash", "prompt_hash", "params_hash", "output_token_hash", "chain_digest"];
const r1Legacy = (r: Record<string, unknown>) => Object.keys(r).filter((k) => !(k in REQUIRED_R1) && !(k in OPTIONAL)).sort();
/** Name of the 16-hex chain check field for this receipt's version (`chain_check` in r2; its earlier name in r1). */
export function chainCheckField(r: Record<string, unknown>): string {
  if (r.receipt_version === "r2" || r.receipt_version === R6_DRAFT)
    return "chain_check";
  for (const k of r1Legacy(r))
    if (typeof r[k] === "string" && HEX16.test(r[k] as string))
      return k;
  return "chain_check";
}
/** Value of an r2 field name, also for r1 receipts (variant, chain_check, engine_version read from their r1 names). */
export function receiptField(r: Record<string, unknown>, name: string): unknown {
  if (name in r || r.receipt_version !== "r1")
    return r[name];
  if (name === "variant")
    return r.seed;
  if (name === "chain_check")
    return r[chainCheckField(r)];
  if (name === "engine_version") {
    const rest = r1Legacy(r).filter((k) => k !== chainCheckField(r));
    return rest.length === 1 ? r[rest[0]] : undefined;
  }
  return undefined;
}

export type Receipt = Record<string, unknown>;
/** One level's verdict. warnings: transition-profile notes (each starts with its id, T-1 to T-7); the artefact is accepted now and rejected from 1.0.0. Optional in the 0.5 line (a hand-built object may leave it out); the SDK always fills it on the results it returns. Required from 1.0.0. */
export interface Result { level: string; ok: boolean; errors: string[]; warnings?: string[]; [k: string]: unknown }
const result = (level: string, errors: string[], extra: Record<string, unknown> = {}): Result =>
  ({ level, ok: errors.length === 0, errors, warnings: [], ...extra });

const SOON = " (rejected from 1.0.0)";
/** Transition-profile warnings for a receipt that already passed checkFormat: T-4 (empty id string), T-5 (negative variant or seed), T-6 (a signature that is not the canonical spelling of its bytes).
 *  T-3 (duplicate key, number written with fraction or exponent) cannot be seen in a parsed object; use receiptTextWarnings on the JSON text. */
export function formatWarnings(r: unknown): string[] {
  const out: string[] = [];
  if (typeof r !== "object" || r === null || Array.isArray(r)) return out;
  const o = r as Record<string, unknown>;
  for (const k of ["receipt_id", "model_id", "engine_build", "engine_version"])
    if (o[k] === "") out.push("T-4: " + k + " is empty" + SOON);
  for (const k of ["variant", "seed"])
    if (typeof o[k] === "number" && (o[k] as number) < 0) out.push("T-5: " + k + " is negative" + SOON);
  if (typeof o.signature === "string" && SIGNATURE.test(o.signature) && b64u(b64uDecode(o.signature)) !== o.signature)
    out.push("T-6: the signature is not canonical base64url" + SOON);
  return out;
}

export function signingPayload(r: Receipt): Uint8Array {
  const { signature: _s, ...body } = r;
  return concat(SIG_DOMAIN, canonicalBytes(body));
}

export function checkFormat(r: unknown): string[] {
  if (typeof r !== "object" || r === null || Array.isArray(r)) return ["receipt is not an object"];
  const o = r as Record<string, unknown>, errs: string[] = [];
  if (!RECEIPT_VERSIONS.includes(o.receipt_version as string)) return [`unsupported receipt_version ${String(o.receipt_version)}`];
  const r6 = o.receipt_version === R6_DRAFT;
  const REQUIRED = r6 ? REQUIRED_R6 : o.receipt_version === "r2" ? REQUIRED_R2 : REQUIRED_R1, CHK = chainCheckField(o);
  for (const [k, t] of Object.entries(REQUIRED)) {
    if (!(k in o))
      errs.push(`missing field ${k}`);
    else if (t === "int" ? !isSafeWhole(o[k]) : typeof o[k] !== "string")
      errs.push(`field ${k} must be ${t}`);
  }
  const extra = Object.keys(o).filter((k) => !(k in REQUIRED) && !(k in OPTIONAL) && !(r6 && OPTIONAL_LISTS.includes(k)));
  if (o.receipt_version === "r1") {
    const strs = extra.filter((k) => typeof o[k] === "string");
    for (const k of extra)
      if (!strs.includes(k))
        errs.push(`unknown field ${k}`);
    if (strs.length !== R1_LEGACY_COUNT)
      errs.push(`r1 receipt must have ${R1_LEGACY_COUNT} more string fields, found ${strs.length}`);
  }
  else
    for (const k of extra)
      errs.push(`unknown field ${k}`);
  for (const k of Object.keys(OPTIONAL))
    if (k in o && typeof o[k] !== "string")
      errs.push(`field ${k} must be str`);
  if (errs.length) return errs;
  if (r6) {
    for (const k of OPTIONAL_LISTS)
      if (k in o && (!Array.isArray(o[k]) || (o[k] as unknown[]).length === 0))
        errs.push(`field ${k} must be a non-empty list`);
    if (Array.isArray(o.attachments))
      (o.attachments as unknown[]).forEach((it, i) => {
        const at = "attachments[" + i + "]";
        if (typeof it !== "object" || it === null || Array.isArray(it)) { errs.push(at + " must be an object"); return; }
        const m = it as Record<string, unknown>, names = Object.keys(m);
        // Text-attachment receipts carry exactly name and sha256; vision and OCR receipts also carry image metadata.
        if (!("name" in m) || !("sha256" in m) || names.some((k) => k !== "name" && k !== "sha256" && !ATTACHMENT_META.includes(k)))
          errs.push(at + " must hold name and sha256, plus the image fields id, bytes, mime, width, height, uploaded_at and exif");
        else {
          if (typeof m.name !== "string") errs.push(at + ".name must be a string");
          if (typeof m.sha256 !== "string" || !HEX64.test(m.sha256)) errs.push(at + ".sha256 must be 64 lowercase hex");
          if ("id" in m && (typeof m.id !== "string" || !/^att_[0-9a-f]{24}$/.test(m.id))) errs.push(at + ".id must be att_ followed by 24 lowercase hex");
          for (const k of ["bytes", "width", "height"]) {
            if (k in m && (!isSafeWhole(m[k]) || (m[k] as number) < 1)) errs.push(at + "." + k + " must be a positive integer");
          }
          if ("mime" in m && (typeof m.mime !== "string" || !ATT_MIMES.includes(m.mime))) errs.push(at + ".mime is not a supported image format");
          if ("uploaded_at" in m && (typeof m.uploaded_at !== "string" || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{1,6})?Z$/.test(m.uploaded_at) || !calendarOk(m.uploaded_at))) {
            errs.push(at + ".uploaded_at must be RFC 3339 UTC (Z)");
          }
          if ("exif" in m) {
            const e = m.exif;
            if (typeof e !== "object" || e === null || Array.isArray(e) || !Object.keys(e).length) errs.push(at + ".exif must be a non-empty object");
            else for (const [k, x] of Object.entries(e)) {
              if (!["datetime_original", "make", "model"].includes(k)) errs.push(at + ".exif: unknown field " + k);
              else if (typeof x !== "string" || !x || x.length > 64) errs.push(at + ".exif." + k + " must be a string (max 64)");
            }
          }
        }
      });
    if (errs.length) return errs;
  }
  for (const k of r6 ? HASH_FIELDS_R6 : HASH_FIELDS) if (!HEX64.test(o[k] as string)) errs.push(`${k} must be 64 lowercase hex`);
  if (r6 && o.log_format !== LOG_V2) errs.push(`log_format must be ${LOG_V2}`);
  if ("output_text_hash" in o && !HEX64.test(o.output_text_hash as string)) errs.push("output_text_hash must be 64 lowercase hex");
  for (const k of COMMITMENTS) if (k in o && !HEX64.test(o[k] as string)) errs.push(k + " must be 64 lowercase hex");
  if (!r6 && (typeof o[CHK] !== "string" || !HEX16.test(o[CHK] as string)))
    errs.push(`${CHK} must be 16 lowercase hex`);
  if (!KEY_ID.test(o.key_id as string)) errs.push("key_id must be ed25519: followed by 16 lowercase hex digits");
  if (!SIGNATURE.test(o.signature as string)) errs.push("signature must be 86 base64url characters (64 bytes, no padding)");
  if (o.privacy !== "hash_only" && o.privacy !== "full") errs.push("privacy must be hash_only or full");
  if ((o.prompt_tokens as number) < 1 || (o.output_tokens as number) < 0) errs.push("token counts out of range");
  if (!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{1,6})?Z$/.test(o.issued_at as string)) errs.push("issued_at must be RFC 3339 UTC (Z)");
  else if (!calendarOk(o.issued_at as string)) errs.push("issued_at is not a date and time that exist on the calendar");
  try { canonicalString(o); } catch (e) { errs.push((e as Error).message); }
  return errs;
}

export async function verifyL1(r: unknown, keys: TrustedKey[]): Promise<Result> {
  const errs = checkFormat(r);
  if (errs.length) return result("L1", errs);
  const rc = r as Receipt;
  const warnings = formatWarnings(rc);
  if (keys.length === 0) warnings.push(...keySetWarnings(keys));
  const pk = keys.find((k) => k.keyId === rc.key_id);
  if (!pk) return result("L1", [`unknown key_id ${String(rc.key_id)} (not in the trusted key set)`], { warnings });
  let sig: Uint8Array;
  try { sig = b64uDecode(rc.signature as string); } catch { return result("L1", ["signature is not base64url"], { warnings }); }
  if (sig.length !== 64 || !(await pk.verify(sig, signingPayload(rc)))) return result("L1", ["signature does not verify"], { warnings });
  warnings.push(...(pk.warnings ?? []));
  return result("L1", [], { key_id: pk.keyId, key_source: pk.source, warnings });
}

export async function verifyL2(r: Receipt, logText: string): Promise<Result> {
  if (r.receipt_version === R6_DRAFT) return verifyL2V2(r, logText);
  let d;
  try { d = await logDigests(logText); } catch (e) { return result("L2", [`log parse error: ${(e as Error).message}`]); }
  const errs: string[] = [];
  if (d.chain_digest !== r.chain_digest) errs.push("chain_digest mismatch");
  const want = Number(r.prompt_tokens ?? 0) + Number(r.output_tokens ?? 0);
  if (d.positions !== want) errs.push(`log covers ${d.positions} positions, receipt says ${want}`);
  return result("L2", errs, { positions: d.positions, checked: ["chain_digest", "positions"] });
}

// r6-draft: the receipt's log_chain must equal the CHAIN recomputed from its format v2 log, and the log must
// cover prompt_tokens + output_tokens positions.
async function verifyL2V2(r: Receipt, logText: string): Promise<Result> {
  const fmt = checkFormat(r);
  if (fmt.length) return result("L2", fmt);
  const d = await logDigestsV2(logText), errs = [...d.errors];
  if (d.chain !== r.log_chain) errs.push(`log_chain mismatch: receipt ${String(r.log_chain)}, log ${d.chain}`);
  const want = Number(r.prompt_tokens) + Number(r.output_tokens);
  if (d.positions !== want) errs.push(`log covers ${d.positions} positions, receipt says ${want}`);
  return result("L2", errs, { positions: d.positions, checked: ["log_chain", "positions"], warnings: d.warnings });
}

export interface Disclosure { messages?: unknown; outputIds?: number[]; outputText?: string; salt?: Uint8Array | null }

export async function verifyDisclosure(r: Receipt, d: Disclosure): Promise<Result> {
  const salt = r.privacy === "full" ? new Uint8Array(0) : d.salt;
  if (salt == null) return result("disclosure", ["salt required for hash_only receipts"]);
  const errs: string[] = [], checked: string[] = [];
  if (d.messages !== undefined) {
    checked.push("prompt_hash");
    if ((await promptHash(d.messages, salt)) !== r.prompt_hash) errs.push("prompt_hash mismatch");
  }
  if (d.outputIds !== undefined) {
    checked.push("output_token_hash");
    if ((await tokenHash(d.outputIds, salt)) !== r.output_token_hash) errs.push("output_token_hash mismatch");
  }
  if (d.outputText !== undefined) {
    if (typeof r.output_text_hash !== "string") {
      errs.push("receipt has no output_text_hash; displayed text cannot be bound (use output token ids instead)");
    } else {
      checked.push("output_text_hash");
      if ((await textHash(d.outputText, salt)) !== r.output_text_hash) errs.push("output_text_hash mismatch");
    }
  }
  return result("disclosure", errs, { checked });
}

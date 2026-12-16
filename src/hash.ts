// Domain-separated hashes and token-log chain digests (receipts r1).
import { assertWellFormed, canonicalBytes } from "./canonical.js";
import { concat, hex, le64, sha256, utf8 } from "./bytes.js";

export async function taggedHash(tag: string, ...parts: Uint8Array[]): Promise<string> {
  const chunks: Uint8Array[] = [utf8(`idemcore/${tag}/r1`), new Uint8Array([0])];
  for (const p of parts) chunks.push(le64(BigInt(p.length)), p);
  return hex(await sha256(concat(...chunks)));
}

/** True for a finite whole number (no fraction). */
export const isWhole = (v: unknown): v is number => typeof v === "number" && Number.isFinite(v) && Math.floor(v) === v;
/** Whole number within the JSON-safe range (|v| <= 2^53 - 1). */
export const isSafeWhole = (v: unknown): v is number => isWhole(v) && Math.abs(v) <= 9007199254740991;
export function tokenBytes(ids: number[]): Uint8Array {
  const b = new Uint8Array(ids.length * 4);
  ids.forEach((id, i) => {
    if (!isWhole(id) || id < 0 || id > 0xffffffff)
      throw new Error(`token id out of range at ${i}`);
    for (let j = 0; j < 4; j++)
      b[i * 4 + j] = Math.floor(id / 2 ** (8 * j)) % 256;
  });
  return b;
}

export const promptHash = (messages: unknown, salt: Uint8Array) => taggedHash("prompt", salt, canonicalBytes(messages));
export const tokenHash = (ids: number[], salt: Uint8Array) => taggedHash("tokens", salt, tokenBytes(ids));
// Display-text normalisation: NFC, every whitespace run becomes one U+0020, trimmed.
const WS = /[\t\n\v\f\r \u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff]+/g;
export const normalizeText = (s: string): string => s.normalize("NFC").replace(WS, " ").replace(/^ | $/g, "");
/** Hash of the displayed answer text (receipt field `output_text_hash`). A lone surrogate is refused (fail closed), as in canonical JSON: it cannot be UTF-8 and must not become U+FFFD, which would give two different texts one hash. */
export const textHash = (text: string, salt: Uint8Array) => taggedHash("text", salt, utf8(normalizeText(assertWellFormed(text, "text"))));

/** One position of the public token log (`idemcore-log/r1-public`): `pi j h hc`.
 * Format v2 logs (`FORMAT idemcore-log/v2`) are parsed by `parseLogV2`. */
export interface LogLine { pi: bigint; j: bigint; h: bigint; hc: bigint }

export function parseLog(text: string): { lines: LogLine[]; all: string | null } {
  const lines: LogLine[] = [];
  let all: string | null = null;
  text.split(/\r?\n/).forEach((raw, n) => {
    const s = raw.trim();
    if (!s || s.startsWith("#")) return;
    const f = s.split(/\s+/);
    if (f[0] === "FORMAT")
      throw new Error("format v2 log: this receipt format commits to the earlier log format; format v2 logs go with r6-draft receipts");
    if (f[0] === "ALL") {
      if (f.length !== 2 || !/^[0-9a-fA-F]{1,16}$/.test(f[1])) throw new Error(`log line ${n + 1}: malformed ALL line`);
      all = f[1].toLowerCase(); return;
    }
    if (!/^\d+$/.test(f[0])) return; // reserved keyword lines
    if (f.length !== 4) throw new Error(`log line ${n + 1}: not a public log line (expected 4 fields: pi j h hc)`);
    if (!/^\d+$/.test(f[1]) || !/^[0-9a-fA-F]{1,16}$/.test(f[2]) || !/^[0-9a-fA-F]{1,16}$/.test(f[3]))
      throw new Error(`log line ${n + 1}: malformed field`);
    const ln: LogLine = { pi: BigInt(f[0]), j: BigInt(f[1]), h: BigInt("0x" + f[2]), hc: BigInt("0x" + f[3]) };
    if (ln.pi >= 2n ** 64n || ln.j >= 2n ** 64n) throw new Error(`log line ${n + 1}: index out of range`);
    lines.push(ln);
  });
  return { lines, all };
}

export async function chainDigest(lines: LogLine[]): Promise<string> {
  let c = await sha256(utf8("idemcore/chain/r1\0"));
  for (const l of lines) c = await sha256(concat(c, le64(l.pi), le64(l.j), le64(l.h), le64(l.hc)));
  return hex(c);
}

export async function logDigests(text: string) {
  const p = parseLog(text);
  return { positions: p.lines.length, chain_digest: await chainDigest(p.lines), all_line: p.all };
}

// ---- Log format v2 (`idemcore-log/v2`), as specified by the open verifier (SPEC.md in idemcore-verifier) ----
export const LOG_V2 = "idemcore-log/v2";
const DEC = /^(0|[1-9][0-9]*)$/, HEX64L = /^[0-9a-f]{64}$/;
const MAX_SAFE_INDEX = 2n ** 53n - 1n;

/** One position line of a format v2 log: `pi j h hc`, with h and hc 64 lowercase hex (SHA-256). */
export interface LogLineV2 { pi: bigint; j: bigint; h: string; hc: string }

/** Parse a single-stream format v2 log. Mirrors the open verifier: canonical lines, one FORMAT line first,
 * one CHAIN line last, no duplicate (pi, j). Returns the errors found (an empty list means well formed). */
export function parseLogV2(text: string): { lines: LogLineV2[]; chain: string | null; errors: string[]; warnings: string[] } {
  const errors: string[] = [], warnings: string[] = [], lines: LogLineV2[] = [], seen = new Set<string>();
  let chain: string | null = null, fmt = false;
  // Text rules (bytes of the file): ASCII only, no control character (NUL, DEL, other), CR only as part of a CRLF end (reported below), and a final LF.
  if (text.length > 0 && !text.endsWith("\n")) errors.push("file must end with LF");
  text.split("\n").forEach((raw0, i, all) => {
    const n = i + 1;
    let raw = raw0;
    let ctl = false, hi = false, cr = false;
    for (let k = 0; k < raw0.length; k++) {
      const c = raw0.charCodeAt(k);
      if (c === 13) { if (k !== raw0.length - 1) cr = true; }
      else if (c < 0x20 || c === 0x7f) ctl = true;
      else if (c > 0x7f) hi = true;
    }
    if (ctl) errors.push("line " + n + ": control character (NUL, DEL or other non-printable)");
    if (hi) errors.push("line " + n + ": non-ASCII character");
    if (cr) errors.push("line " + n + ": CR inside the line (lines end in LF)");
    if (ctl || hi || cr) return; // no further diagnostics on a line that breaks the text rules (the SDKs then give the same list)
    if (raw.endsWith("\r")) { errors.push(`line ${n}: CRLF line ending (lines end in LF)`); raw = raw.slice(0, -1); }
    // Transition profile T-1: an empty line is accepted with a warning (the empty piece after the final LF is not a line).
    if (raw === "" && i < all.length - 1) warnings.push("T-1: line " + n + " is empty (empty lines are rejected from 1.0.0)");
    if (raw === "" || raw.startsWith("#")) return;
    if (raw !== raw.trim() || raw.includes("  ") || raw.includes("\t"))
      errors.push(`line ${n}: not in canonical form (single spaces, no leading/trailing space)`);
    const f = raw.trim().split(/\s+/);
    if (f[0] === "FORMAT") {
      if (fmt) errors.push(`line ${n}: second FORMAT line`);
      else if (lines.length) errors.push(`line ${n}: FORMAT line after position lines`);
      else if (f.length !== 2 || f[1] !== LOG_V2) errors.push(`line ${n}: unsupported format ${f.slice(1).join(" ")}`);
      fmt = true; return;
    }
    if (!fmt && !lines.length) { errors.push("not a format v2 log (no 'FORMAT idemcore-log/v2' line)"); fmt = true; }
    if (f[0] === "CHAIN") {
      if (chain !== null) errors.push(`line ${n}: second CHAIN line`);
      else if (f.length !== 2 || !HEX64L.test(f[1])) errors.push(`line ${n}: malformed CHAIN line`);
      else chain = f[1];
      return;
    }
    if (f[0] === "ALL" || f[0] === "SEAL") { errors.push(`line ${n}: ${f[0]} lines are not valid in a format v2 log`); return; }
    if (!/^[0-9]/.test(f[0])) return; // reserved keyword line
    if (chain !== null) errors.push(`line ${n}: position line after CHAIN`);
    if (f.length !== 4) { errors.push(`line ${n}: expected 4 fields '<pi> <j> <h> <hc>', got ${f.length}`); return; }
    if (!DEC.test(f[0]) || !DEC.test(f[1])) { errors.push(`line ${n}: pi and j must be decimal without leading zeros`); return; }
    if (!HEX64L.test(f[2]) || !HEX64L.test(f[3])) { errors.push(`line ${n}: h and hc must be 64 lowercase hex digits`); return; }
    const ln: LogLineV2 = { pi: BigInt(f[0]), j: BigInt(f[1]), h: f[2], hc: f[3] };
    // Transition profile T-2: an index above 2^53 - 1 is accepted with a warning.
    if (ln.pi > MAX_SAFE_INDEX || ln.j > MAX_SAFE_INDEX) warnings.push("T-2: line " + n + ": pi or j is above 2^53 - 1 (rejected from 1.0.0)");
    const key = `${f[0]} ${f[1]}`;
    if (seen.has(key)) errors.push(`line ${n}: duplicate position (pi ${f[0]}, j ${f[1]})`);
    seen.add(key);
    lines.push(ln);
  });
  if (!fmt) errors.push("not a format v2 log (no 'FORMAT idemcore-log/v2' line)");
  if (chain === null) errors.push("no CHAIN line");
  return { lines, chain, errors, warnings };
}

/** CHAIN of a format v2 log: SHA-256("idemcore-log/v2\n" || L1 || ... || Ln), Li the canonical position lines with their LF. */
export async function chainV2(lines: LogLineV2[]): Promise<string> {
  return hex(await sha256(utf8(LOG_V2 + "\n" + lines.map((l) => `${l.pi} ${l.j} ${l.h} ${l.hc}\n`).join(""))));
}

/** Parse a format v2 log and recompute its CHAIN. `errors` holds parse errors and a CHAIN line that disagrees with the recomputed value. */
export async function logDigestsV2(text: string) {
  const p = parseLogV2(text), errors = [...p.errors];
  const chain = await chainV2(p.lines);
  if (p.chain !== null && p.chain !== chain) errors.push(`CHAIN mismatch: file says ${p.chain}, recomputed ${chain}`);
  if (!p.lines.length) errors.push("no position lines");
  return { positions: p.lines.length, chain, claimed_chain: p.chain, errors, warnings: p.warnings };
}

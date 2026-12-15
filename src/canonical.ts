// Canonical JSON for receipts r1: keys sorted by code point, no whitespace,
// UTF-8, non-ASCII literal, whole numbers only (no fractions).
function cmp(a: string, b: string): number {
  const A = Array.from(a), B = Array.from(b);
  for (let i = 0; i < Math.min(A.length, B.length); i++) {
    const d = A[i].codePointAt(0)! - B[i].codePointAt(0)!;
    if (d) return d;
  }
  return A.length - B.length;
}

const LONE_SURROGATE = /[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/;
/** A string must be encodable as UTF-8, so a lone surrogate is refused (fail closed) instead of written as an escape. */
export function assertWellFormed(s: string, path: string): string {
  if (LONE_SURROGATE.test(s)) throw new Error(path + ": string is not valid Unicode (lone surrogate)");
  return s;
}
function str(s: string, path: string): string {
  return JSON.stringify(assertWellFormed(s, path));
}

function enc(v: unknown, path: string): string {
  if (v === null) return "null";
  if (typeof v === "boolean") return v ? "true" : "false";
  if (typeof v === "string") return str(v, path);
  if (typeof v === "number") {
    if (!(Number.isFinite(v) && Math.floor(v) === v && Math.abs(v) <= 9007199254740991))
      throw new Error(`${path}: only whole numbers are allowed`);
    return String(v);
  }
  if (Array.isArray(v)) return "[" + v.map((x, i) => enc(x, `${path}[${i}]`)).join(",") + "]";
  if (typeof v === "object") {
    const o = v as Record<string, unknown>;
    const keys = Object.keys(o).filter((k) => o[k] !== undefined).sort(cmp);
    return "{" + keys.map((k) => str(k, path) + ":" + enc(o[k], `${path}.${k}`)).join(",") + "}";
  }
  throw new Error(`${path}: unsupported type`);
}

export const canonicalString = (v: unknown): string => enc(v, "$");
export const canonicalBytes = (v: unknown): Uint8Array => new TextEncoder().encode(canonicalString(v));

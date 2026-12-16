// Transition profile T-3 on JSON text: a duplicate key in an object, and a number written with a fraction part or an exponent.
// A parsed object hides both, so this reads the text itself. It reports; it does not decide validity.
// Each warning starts with its id; the list is sorted so two SDKs give the same list for the same text.
const NUMBER = /(-?(?:0|[1-9][0-9]*))(\.[0-9]+)?([eE][+-]?[0-9]+)?/y;

export function receiptTextWarnings(text: string): string[] {
  const out: string[] = [];
  let i = 0;
  const fail = (m: string): never => { throw new Error("not JSON: " + m + " at position " + i); };
  const ws = () => { while (i < text.length && (text[i] === " " || text[i] === "\t" || text[i] === "\n" || text[i] === "\r")) i++; };
  const str = (): string => {
    if (text[i] !== '"') fail("expected a string");
    const start = i++;
    while (i < text.length && text[i] !== '"') { if (text[i] === "\\") i++; i++; }
    if (i >= text.length) fail("unterminated string");
    i++;
    try { return JSON.parse(text.slice(start, i)) as string; } catch { return fail("bad string"); }
  };
  const val = (): void => {
    ws();
    const c = text[i];
    if (c === "{") {
      i++; ws();
      if (text[i] === "}") { i++; return; }
      const seen = new Set<string>();
      for (;;) {
        ws();
        const k = str();
        if (seen.has(k)) out.push("T-3: duplicate key " + JSON.stringify(k) + " in an object (rejected from 1.0.0)");
        seen.add(k);
        ws(); if (text[i] !== ":") fail("expected a colon"); i++;
        val(); ws();
        if (text[i] === ",") { i++; continue; }
        if (text[i] === "}") { i++; return; }
        fail("expected a comma or a closing brace");
      }
    } else if (c === "[") {
      i++; ws();
      if (text[i] === "]") { i++; return; }
      for (;;) {
        val(); ws();
        if (text[i] === ",") { i++; continue; }
        if (text[i] === "]") { i++; return; }
        fail("expected a comma or a closing bracket");
      }
    } else if (c === '"') { str(); }
    else {
      NUMBER.lastIndex = i;
      const m = NUMBER.exec(text);
      if (m) {
        if (m[2] || m[3]) out.push("T-3: a number is written with a fraction part or an exponent: " + m[0] + " (rejected from 1.0.0)");
        i += m[0].length; return;
      }
      for (const lit of ["true", "false", "null"]) if (text.startsWith(lit, i)) { i += lit.length; return; }
      fail("unexpected character");
    }
  };
  val(); ws();
  if (i < text.length) fail("text after the value");
  return out.sort();
}

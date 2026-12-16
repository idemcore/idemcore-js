// API-surface snapshot: every export of the main entry and of the helpers entry, with its declaration text (types included).
// A changed, added or removed export fails this test. After an intended change run:  UPDATE_API_SNAPSHOT=1 node test/api-surface.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, writeFileSync } from "node:fs";
import ts from "typescript";

const ROOT = new URL("..", import.meta.url).pathname;
const SNAP = ROOT + "test/api-surface.snapshot.json";

function surface(entryDts) {
  const program = ts.createProgram([ROOT + "dist/" + entryDts], { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.NodeNext, moduleResolution: ts.ModuleResolutionKind.NodeNext, skipLibCheck: true, types: [], lib: ["lib.es2022.d.ts", "lib.dom.d.ts"] });
  const checker = program.getTypeChecker();
  const sf = program.getSourceFile(ROOT + "dist/" + entryDts);
  const printer = ts.createPrinter({ removeComments: true });
  const out = {};
  for (const sym of checker.getExportsOfModule(checker.getSymbolAtLocation(sf))) {
    const real = sym.flags & ts.SymbolFlags.Alias ? checker.getAliasedSymbol(sym) : sym;
    const parts = (real.declarations ?? []).map((d) => printer.printNode(ts.EmitHint.Unspecified, d, d.getSourceFile()).replace(/\s+/g, " ").trim());
    out[sym.name] = parts.length ? parts.sort().join(" | ") : "(no declaration)";
  }
  return Object.fromEntries(Object.keys(out).sort().map((k) => [k, out[k]]));
}

const current = () => ({ main: surface("index.d.ts"), helpers: surface("helpers.d.ts") });

if (process.env.UPDATE_API_SNAPSHOT) {
  writeFileSync(SNAP, JSON.stringify(current(), null, 1) + "\n");
  console.log("snapshot written");
} else {
  test("the API surface equals the snapshot (a changed, added or removed export fails)", () => {
    const want = JSON.parse(readFileSync(SNAP, "utf8")), got = current();
    for (const entry of Object.keys(want)) {
      const a = want[entry], b = got[entry];
      const added = Object.keys(b).filter((k) => !(k in a)), removed = Object.keys(a).filter((k) => !(k in b)), changed = Object.keys(a).filter((k) => k in b && a[k] !== b[k]);
      assert.deepEqual({ added, removed, changed }, { added: [], removed: [], changed: [] }, entry + " entry");
    }
  });
  test("the snapshot holds the decided names and types (D6 Role, D8 warnings names, D10 optional warnings)", () => {
    const s = JSON.parse(readFileSync(SNAP, "utf8"));
    assert.match(s.main.Role, /"tool" \| \(string & \{\}\)/);
    for (const n of ["formatWarnings", "receiptTextWarnings"]) { assert.ok(n in s.main, n); assert.ok(n in s.helpers, n); }
    assert.match(s.main.Result, /warnings\?: string\[\]/);
    assert.match(s.main.VerificationResult, /warnings\?: string\[\]/);
    assert.match(s.main.TrustedKey, /warnings\?: string\[\]/);
  });
}

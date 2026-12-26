// The Worker's secret names (H-04a): the Env type's secret keys equal the list in docs/secrets.md,
// none is declared in wrangler.jsonc, and the doc carries names only, never a value.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import { ROOT } from "../helpers.ts";

const BINDINGS = ["members", "forget_log"];

/** Property names of the exported `Env` type in src/env.ts, read with the type checker. */
function envKeys(): string[] {
  const file = join(ROOT, "src/env.ts");
  const program = ts.createProgram([file], { strict: true, noEmit: true, allowImportingTsExtensions: true, module: ts.ModuleKind.Preserve, moduleResolution: ts.ModuleResolutionKind.Bundler, target: ts.ScriptTarget.ES2024, types: [] });
  const checker = program.getTypeChecker();
  const sf = program.getSourceFile(file);
  if (!sf) throw new Error("no src/env.ts");
  const sym = checker.getExportsOfModule(checker.getSymbolAtLocation(sf) as ts.Symbol).find((s) => s.name === "Env");
  if (!sym) throw new Error("no Env export");
  return checker.getDeclaredTypeOfSymbol(sym).getProperties().map((p) => p.name).sort();
}

/** Secret names in the first column of the docs/secrets.md table. */
function documented(): string[] {
  const doc = readFileSync(join(ROOT, "docs/secrets.md"), "utf8");
  return [...doc.matchAll(/^\| `([A-Z][A-Z0-9_]+)` \|/gm)].map((m) => m[1] ?? "").sort();
}

describe("Worker secrets", () => {
  it("the Env type's secret keys equal the documented list", () => {
    const secrets = envKeys().filter((k) => !BINDINGS.includes(k));
    expect(secrets.length).toBeGreaterThan(0);
    expect(secrets).toEqual(documented());
    expect(envKeys().filter((k) => BINDINGS.includes(k))).toEqual([...BINDINGS].sort());
  });

  it("no secret is declared in wrangler.jsonc (the owner sets them with wrangler secret put)", () => {
    const wrangler = readFileSync(join(ROOT, "wrangler.jsonc"), "utf8");
    for (const name of documented()) expect(wrangler).not.toContain(name);
  });

  it("the doc lists names, purpose, format and owner, and no value", () => {
    const doc = readFileSync(join(ROOT, "docs/secrets.md"), "utf8");
    expect(doc).toMatch(/\| Name \| Purpose \| Format \| Set by \|/);
    expect(doc).not.toMatch(/[A-Za-z0-9+/]{40,}={0,2}/);
    expect(doc).not.toMatch(/\b\d{17,20}\b/);
  });
});

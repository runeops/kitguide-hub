// Only src/db/tenant.ts (member D1), src/forget/log.ts (forget_log D1) and, since H-07a, src/forget/verify.ts (the
// read-only forget verifier on the member D1: SELECT counts only, pinned by test/integration/forget-verify.test.ts)
// may reach D1's prepare/exec (H-03 packet decision 5). Type-aware so RegExp#exec stays allowed: any other `.prepare` / `.exec` access in
// src/ or discord/ — call, alias, bracket access or destructuring — fails, whatever its receiver's type.
import { mkdirSync, readdirSync, writeFileSync } from "node:fs";
import { join, relative } from "node:path";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import { ROOT, tempDir } from "../helpers.ts";

const BANNED = new Set(["prepare", "exec"]);
export const ALLOWED = ["src/db/tenant.ts", "src/forget/log.ts", "src/forget/verify.ts"];

const tsFiles = (dir: string): string[] =>
  readdirSync(join(ROOT, dir), { recursive: true, withFileTypes: true })
    .filter((e) => e.isFile() && /\.(ts|mts|js|mjs)$/.test(e.name))
    .map((e) => join(e.parentPath, e.name));

/** Pure over a file set: `file:line: …` for each banned access outside `allowed` (paths relative to root). */
export function findDbCalls(root: string, files: string[], allowed: readonly string[]): string[] {
  const program = ts.createProgram(files, {
    target: ts.ScriptTarget.ES2024,
    module: ts.ModuleKind.Preserve,
    moduleResolution: ts.ModuleResolutionKind.Bundler,
    allowImportingTsExtensions: true,
    allowJs: true,
    noEmit: true,
    strict: true,
    types: [],
    lib: ["lib.es2024.d.ts"],
  });
  const checker = program.getTypeChecker();
  const out: string[] = [];
  const isRegExp = (e: ts.Expression) => checker.getTypeAtLocation(e).getSymbol()?.getName() === "RegExp";
  for (const sf of program.getSourceFiles()) {
    const rel = relative(root, sf.fileName).split("\\").join("/");
    if (!files.some((f) => relative(root, f).split("\\").join("/") === rel) || allowed.includes(rel)) continue;
    const report = (node: ts.Node, what: string) => {
      const { line } = sf.getLineAndCharacterOfPosition(node.getStart(sf));
      out.push(`${rel}:${line + 1}: ${what}`);
    };
    const visit = (node: ts.Node): void => {
      if (ts.isPropertyAccessExpression(node) && BANNED.has(node.name.text)) {
        if (!(node.name.text === "exec" && isRegExp(node.expression))) report(node, `.${node.name.text} (only ${ALLOWED.join(" and ")} may use D1 prepare/exec)`);
      } else if (ts.isElementAccessExpression(node) && ts.isStringLiteralLike(node.argumentExpression) && BANNED.has(node.argumentExpression.text)) {
        if (!(node.argumentExpression.text === "exec" && isRegExp(node.expression))) report(node, `["${node.argumentExpression.text}"]`);
      } else if (ts.isBindingElement(node) && ts.isObjectBindingPattern(node.parent)) {
        const key = node.propertyName ?? node.name;
        if ((ts.isIdentifier(key) || ts.isStringLiteralLike(key)) && BANNED.has(key.text)) report(node, `destructured ${key.text}`);
      }
      ts.forEachChild(node, visit);
    };
    visit(sf);
  }
  return out;
}

describe("D1 prepare/exec ban", () => {
  it("src/ and discord/ reach prepare/exec only through tenant.ts, log.ts and verify.ts", () => {
    const files = [...tsFiles("src"), ...tsFiles("discord")];
    expect(files.length).toBeGreaterThan(10);
    expect(findDbCalls(ROOT, files, ALLOWED)).toEqual([]);
  });

  it("the allowed files really do use prepare (the ban is not vacuous)", () => {
    const files = ALLOWED.map((f) => join(ROOT, f));
    expect(findDbCalls(ROOT, files, []).length).toBeGreaterThan(0);
  });

  it("flags every way of reaching prepare/exec, but not RegExp#exec", () => {
    const dir = tempDir();
    mkdirSync(join(dir, "src/routes"), { recursive: true });
    const bad = join(dir, "src/routes/bad.ts");
    writeFileSync(
      bad,
      [
        "interface Db { prepare(sql: string): unknown; exec(sql: string): unknown }",
        "declare const db: Db;",
        "declare const loose: any;",
        "const RE = /x(y)/;",
        "export const ok = [RE.exec('xy'), /z/.exec('z'), new RegExp('q').exec('q'), RE['exec']('xy')];",
        "export const a = db.prepare('SELECT 1');",
        "export const b = db.exec('DELETE FROM section');",
        "export const c = db['prepare']('SELECT 1');",
        "export const d = loose.exec('x');",
        "const { prepare } = db;",
        "const { exec: run } = db;",
        "export const e = [prepare, run, db.prepare];",
      ].join("\n"),
    );
    expect(findDbCalls(dir, [bad], [])).toEqual([
      expect.stringMatching(/^src\/routes\/bad\.ts:6: \.prepare/),
      expect.stringMatching(/^src\/routes\/bad\.ts:7: \.exec/),
      "src/routes/bad.ts:8: [\"prepare\"]",
      expect.stringMatching(/^src\/routes\/bad\.ts:9: \.exec/),
      "src/routes/bad.ts:10: destructured prepare",
      "src/routes/bad.ts:11: destructured exec",
      expect.stringMatching(/^src\/routes\/bad\.ts:12: \.prepare/),
    ]);
    expect(findDbCalls(dir, [bad], ["src/routes/bad.ts"])).toEqual([]);
  });
});

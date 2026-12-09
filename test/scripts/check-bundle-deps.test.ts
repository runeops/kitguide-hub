// scripts/check-bundle-deps.mjs (H-04a; Kitguide Lead's miniflare condition): the Worker bundle's import graph has
// relative imports only, and package.json has no runtime dependencies. Bad fixtures must fail.
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { checkBundleDeps, specifiers } from "../../scripts/check-bundle-deps.mjs";
import { ROOT, runScriptAsync, tempDir } from "../helpers.ts";

/** A tiny repo: package.json plus the two entry points, which import `extra` (lines of src/index.ts). */
function fixture(indexLines: string[], pkg: Record<string, unknown> = { devDependencies: { miniflare: "1.0.0", vitest: "1.0.0" } }, files: Record<string, string> = {}): string {
  const dir = tempDir();
  mkdirSync(join(dir, "src/lib"), { recursive: true });
  mkdirSync(join(dir, "discord"), { recursive: true });
  writeFileSync(join(dir, "package.json"), JSON.stringify(pkg));
  writeFileSync(join(dir, "src/index.ts"), [...indexLines, "export default {};"].join("\n"));
  writeFileSync(join(dir, "src/lib/ok.ts"), "export const ok = 1;\n");
  writeFileSync(join(dir, "discord/index.ts"), 'import { ok } from "../src/lib/ok.ts";\nexport const d = ok;\n');
  for (const [name, text] of Object.entries(files)) writeFileSync(join(dir, name), text);
  return dir;
}

describe("check-bundle-deps", () => {
  it("the repo passes (CLI exit 0)", { timeout: 0 }, async () => {
    expect(checkBundleDeps(ROOT)).toEqual([]);
    const r = await runScriptAsync("check-bundle-deps.mjs");
    expect([r.code, r.output]).toEqual([0, expect.stringContaining("check-bundle-deps: ok")]);
  });

  it("a clean fixture passes", () => {
    expect(checkBundleDeps(fixture(['import { ok } from "./lib/ok.ts";']))).toEqual([]);
  });

  it.each<[string, string[], Record<string, string>, string]>([
    ["a devDependency import", ['import { Miniflare } from "miniflare";'], {}, "src/index.ts:1: imports devDependency miniflare into the Worker bundle"],
    ["a devDependency subpath", ['import { it } from "vitest/config";'], {}, "src/index.ts:1: imports devDependency vitest/config"],
    ["a type-only devDependency import", ['import type { X } from "miniflare";'], {}, "imports devDependency miniflare"],
    ["a node: built-in", ['import { createHash } from "node:crypto";'], {}, "src/index.ts:1: non-relative import node:crypto is not allowlisted"],
    ["an unlisted package", ['export * from "left-pad";'], {}, "non-relative import left-pad is not allowlisted"],
    ["a devDependency reached through a relative file", ['import { x } from "./lib/bad.ts";'], { "src/lib/bad.ts": 'export { x } from "miniflare";\n' }, "src/lib/bad.ts:1: imports devDependency miniflare"],
    ["a dynamic import with a variable", ["const m = 'miniflare';", "await import(m);"], {}, "src/index.ts:2: import() with a non-literal specifier"],
    ["a dynamic import of a devDependency", ['await import("vitest");'], {}, "src/index.ts:1: imports devDependency vitest"],
    ["a require call", ['const m = require("miniflare");'], {}, "src/index.ts:1: imports devDependency miniflare"],
    ["a missing relative file", ['import { y } from "./nope.ts";'], {}, "src/index.ts:1: cannot resolve ./nope.ts"],
    ["a path into node_modules", ['import { z } from "../node_modules/z/index.ts";'], { "node_modules/z/index.ts": "export const z = 1;\n" }, "reaches into node_modules"],
  ])("fails on %s", (_what, lines, files, finding) => {
    const extraDirs = Object.keys(files).filter((f) => f.startsWith("node_modules/"));
    const dir = fixture(lines, undefined, {});
    for (const f of extraDirs) mkdirSync(join(dir, f, ".."), { recursive: true });
    for (const [name, text] of Object.entries(files)) writeFileSync(join(dir, name), text);
    expect(checkBundleDeps(dir)).toContainEqual(expect.stringContaining(finding));
  });

  it("fails on a relative import that leaves the repository", () => {
    // A repo nested in a clean fixture, importing a real file of the outer one.
    const dir = join(fixture([]), "inner");
    mkdirSync(join(dir, "src"), { recursive: true });
    mkdirSync(join(dir, "discord"), { recursive: true });
    writeFileSync(join(dir, "package.json"), "{}");
    writeFileSync(join(dir, "src/index.ts"), 'import { ok } from "../../src/lib/ok.ts";\n');
    writeFileSync(join(dir, "discord/index.ts"), "export {};\n");
    expect(checkBundleDeps(dir)).toEqual(["src/index.ts:1: ../../src/lib/ok.ts leaves the repository"]);
  });

  it("fails on a missing entry point", () => {
    const dir = fixture([]);
    rmSync(join(dir, "discord/index.ts"));
    expect(checkBundleDeps(dir)).toEqual(["discord/index.ts: entry point missing"]);
  });

  it("fails on a package.json runtime dependency", () => {
    const dir = fixture([], { dependencies: { hono: "4.0.0" }, devDependencies: {} });
    expect(checkBundleDeps(dir)).toEqual(["package.json: dependency hono is not allowlisted (Worker code may only use platform globals)"]);
  });

  it("the CLI exits 1 on a bad fixture and names the import", { timeout: 0 }, async () => {
    const dir = fixture(['import { Miniflare } from "miniflare";']);
    const r = await runScriptAsync("check-bundle-deps.mjs", ["--root", dir]);
    expect(r.code).toBe(1);
    expect(r.output).toContain("check-bundle-deps: src/index.ts:1: imports devDependency miniflare into the Worker bundle");
  });

  it("finds every specifier form", () => {
    const text = ['import a from "./a.ts";', 'export { b } from "./b.ts";', 'import type { C } from "./c.ts";', 'const d = await import("./d.ts");', 'type E = import("./e.ts").E;'].join("\n");
    expect(specifiers("x.ts", text).map((s) => s.spec)).toEqual(["./a.ts", "./b.ts", "./c.ts", "./d.ts", "./e.ts"]);
  });
});

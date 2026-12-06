#!/usr/bin/env node
// Bundle dependency check (H-04a; Kitguide Lead's miniflare condition). Walks the static import graph from the
// Worker entry points (src/index.ts, discord/index.ts) and fails closed on:
//   * any import that is not relative (a bare package, `node:` built-in or URL), unless allowlisted (the
//     allowlist is empty), so no devDependency (miniflare, vitest, typescript, …) can reach the Worker bundle;
//   * a dynamic import() or require() whose argument is not a string literal (it could load anything);
//   * a relative import that is missing, leaves the repo, or points into node_modules;
//   * any package.json `dependencies` entry not in the dependency allowlist (empty).
// Type-only imports are checked too: fail closed, simpler than proving them erased.
//   node scripts/check-bundle-deps.mjs [--root DIR]
// Re-run `npm audit` on any miniflare bump (docs/adr/0001-d1-schema-and-local-d1.md); this check proves miniflare
// is test-only.
import { existsSync, readFileSync, statSync } from "node:fs";
import { dirname, join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";

export const ENTRIES = ["src/index.ts", "discord/index.ts"];
/** Non-relative imports the Worker may use. Empty: the Worker uses platform globals only. */
export const ALLOWED_IMPORTS = /** @type {string[]} */ ([]);
/** package.json `dependencies` allowed. Empty: everything is a devDependency (test/CI only). */
export const ALLOWED_DEPENDENCIES = /** @type {string[]} */ ([]);

const EXTS = ["", ".ts", ".mts", ".js", ".mjs", "/index.ts", "/index.js"];

/**
 * Every module specifier in one file, with whether it is a static string. Pure over the text.
 * @param {string} file @param {string} text @returns {{ spec: string | null, line: number, kind: string }[]}
 */
export function specifiers(file, text) {
  const sf = ts.createSourceFile(file, text, ts.ScriptTarget.ES2024, true);
  /** @type {{ spec: string | null, line: number, kind: string }[]} */
  const out = [];
  const add = (/** @type {ts.Node} */ node, /** @type {ts.Node | undefined} */ arg, /** @type {string} */ kind) => {
    const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1;
    out.push({ spec: arg && ts.isStringLiteralLike(arg) ? arg.text : null, line, kind });
  };
  const visit = (/** @type {ts.Node} */ node) => {
    if ((ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) && node.moduleSpecifier) add(node, node.moduleSpecifier, "import");
    else if (ts.isImportEqualsDeclaration(node) && ts.isExternalModuleReference(node.moduleReference)) add(node, node.moduleReference.expression, "import =");
    else if (ts.isImportTypeNode(node)) add(node, ts.isLiteralTypeNode(node.argument) ? node.argument.literal : undefined, "import()");
    else if (ts.isCallExpression(node) && (node.expression.kind === ts.SyntaxKind.ImportKeyword || (ts.isIdentifier(node.expression) && node.expression.text === "require"))) {
      add(node, node.arguments[0], node.expression.kind === ts.SyntaxKind.ImportKeyword ? "import()" : "require()");
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
  return out;
}

/** @param {string} root @param {string} from @param {string} spec @returns {string | null} */
function resolveRelative(root, from, spec) {
  const base = resolve(dirname(from), spec);
  for (const ext of EXTS) {
    const p = base + ext;
    if (existsSync(p) && statSync(p).isFile()) return p;
  }
  return null;
}

/**
 * Findings for the import graph under `root` and its package.json. Empty means pass.
 * @param {string} root
 * @param {{ entries?: string[], allowImports?: string[], allowDependencies?: string[] }} [opts]
 * @returns {string[]}
 */
export function checkBundleDeps(root, opts = {}) {
  const entries = opts.entries ?? ENTRIES;
  const allowImports = opts.allowImports ?? ALLOWED_IMPORTS;
  const allowDeps = opts.allowDependencies ?? ALLOWED_DEPENDENCIES;
  const out = [];
  const absRoot = resolve(root);
  const rel = (/** @type {string} */ p) => relative(absRoot, p).split(sep).join("/");

  const pkg = JSON.parse(readFileSync(join(absRoot, "package.json"), "utf8"));
  const dev = Object.keys(pkg.devDependencies ?? {});
  for (const name of Object.keys(pkg.dependencies ?? {})) {
    if (!allowDeps.includes(name)) out.push(`package.json: dependency ${name} is not allowlisted (Worker code may only use platform globals)`);
  }

  const seen = new Set();
  const queue = [];
  for (const e of entries) {
    const p = join(absRoot, e);
    if (!existsSync(p)) out.push(`${e}: entry point missing`);
    else queue.push(p);
  }
  while (queue.length) {
    const file = /** @type {string} */ (queue.shift());
    if (seen.has(file)) continue;
    seen.add(file);
    for (const { spec, line, kind } of specifiers(file, readFileSync(file, "utf8"))) {
      const at = `${rel(file)}:${line}`;
      if (spec === null) { out.push(`${at}: ${kind} with a non-literal specifier`); continue; }
      if (spec.startsWith("./") || spec.startsWith("../")) {
        const target = resolveRelative(absRoot, file, spec);
        if (!target) out.push(`${at}: cannot resolve ${spec}`);
        else if (rel(target).startsWith("../")) out.push(`${at}: ${spec} leaves the repository`);
        else if (rel(target).split("/").includes("node_modules")) out.push(`${at}: ${spec} reaches into node_modules`);
        else queue.push(target);
        continue;
      }
      if (allowImports.includes(spec)) continue;
      const name = spec.startsWith("@") ? spec.split("/").slice(0, 2).join("/") : spec.split("/")[0];
      if (dev.includes(name ?? "")) out.push(`${at}: imports devDependency ${spec} into the Worker bundle`);
      else out.push(`${at}: non-relative import ${spec} is not allowlisted`);
    }
  }
  return out;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  try {
    const argv = process.argv.slice(2);
    const i = argv.indexOf("--root");
    const root = i >= 0 ? argv[i + 1] : fileURLToPath(new URL("..", import.meta.url));
    if (!root) throw new Error("--root needs a value");
    const findings = checkBundleDeps(root);
    for (const f of findings) console.error(`check-bundle-deps: ${f}`);
    if (findings.length) process.exitCode = 1;
    else console.log(`check-bundle-deps: ok (${ENTRIES.join(", ")}: relative imports only; no runtime dependencies)`);
  } catch (e) {
    console.error(`check-bundle-deps: error: ${e instanceof Error ? e.message : "unknown"}`);
    process.exitCode = 1;
  }
}

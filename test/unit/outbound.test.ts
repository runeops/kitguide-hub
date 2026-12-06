// Clock and outbound network are confined (H-04a; H-04c adds the outbound adapter): src/runtime.ts is the only
// file in src/ or discord/ that calls Date.now or names the global fetch, and its fetch adapter reaches only
// HttpDiscordIdP, which only src/index.ts constructs. No test constructs HttpDiscordIdP. eslint enforces part of
// this; this test also catches what a lint-disable comment would hide.
import { readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import { ROOT } from "../helpers.ts";

const files = ["src", "discord"].flatMap((d) =>
  readdirSync(join(ROOT, d), { recursive: true, withFileTypes: true })
    .filter((e) => e.isFile() && e.name.endsWith(".ts"))
    .map((e) => relative(ROOT, join(e.parentPath, e.name)).split("\\").join("/")),
);
const text = (f: string) => readFileSync(join(ROOT, f), "utf8");

/** True when `hit` matches any node of file `f`. */
function anyNode(f: string, hit: (n: ts.Node) => boolean): boolean {
  let found = false;
  const visit = (n: ts.Node): void => {
    if (hit(n)) found = true;
    ts.forEachChild(n, visit);
  };
  visit(ts.createSourceFile(f, text(f), ts.ScriptTarget.ES2024, true));
  return found;
}

/** An identifier `fetch` used as a value (not a property name), or globalThis/self/window.fetch. */
function usesGlobalFetch(n: ts.Node): boolean {
  if (ts.isIdentifier(n) && n.text === "fetch") {
    const p = n.parent;
    const isName = (ts.isPropertyAccessExpression(p) && p.name === n) || ((ts.isPropertyAssignment(p) || ts.isMethodDeclaration(p) || ts.isPropertySignature(p)) && p.name === n);
    return !isName;
  }
  return ts.isPropertyAccessExpression(n) && n.name.text === "fetch" && ts.isIdentifier(n.expression) && ["globalThis", "self", "window"].includes(n.expression.text);
}

/** `new HttpDiscordIdP(…)`. */
const constructsHttpIdp = (n: ts.Node): boolean => ts.isNewExpression(n) && ts.isIdentifier(n.expression) && n.expression.text === "HttpDiscordIdP";

/** Date.now or Date["now"]. */
function usesDateNow(n: ts.Node): boolean {
  const named = (ts.isPropertyAccessExpression(n) && n.name.text === "now") || (ts.isElementAccessExpression(n) && ts.isStringLiteralLike(n.argumentExpression) && n.argumentExpression.text === "now");
  return named && ts.isIdentifier(n.expression) && n.expression.text === "Date";
}

describe("clock and outbound network", () => {
  it("scans the Worker sources", () => {
    expect(files).toContain("src/index.ts");
    expect(files).toContain("discord/index.ts");
    expect(files.length).toBeGreaterThan(20);
  });

  it("only src/runtime.ts calls Date.now", () => {
    expect(files.filter((f) => anyNode(f, usesDateNow))).toEqual(["src/runtime.ts"]);
  });

  it("only src/runtime.ts uses the global fetch, once", () => {
    expect(files.filter((f) => anyNode(f, usesGlobalFetch))).toEqual(["src/runtime.ts"]);
    let n = 0;
    anyNode("src/runtime.ts", (x) => (usesGlobalFetch(x) && n++, false));
    expect(n).toBe(1);
  });

  it("the Worker's hub factory runs on systemClock and hands outboundFetch only to HttpDiscordIdP", () => {
    expect(text("src/index.ts")).toMatch(/hubDeps\(env, systemClock, httpIdp, LIMITS\)/);
    expect(text("src/index.ts")).toMatch(/const httpIdp: IdpFactory = \(cfg\) => new HttpDiscordIdP\(cfg, outboundFetch\);/);
    expect(files.filter((f) => f !== "src/runtime.ts" && text(f).includes("systemClock"))).toEqual(["src/index.ts"]);
    const isAdapter = (n: ts.Node) => ts.isIdentifier(n) && n.text === "outboundFetch";
    expect(files.filter((f) => f !== "src/runtime.ts" && anyNode(f, isAdapter))).toEqual(["src/index.ts"]);
    let uses = 0;
    anyNode("src/index.ts", (n) => (isAdapter(n) && uses++, false));
    expect(uses).toBe(2); // the import and the one use
  });

  it("HttpDiscordIdP is constructed only in src/index.ts, and never by a test", () => {
    const testFiles = readdirSync(join(ROOT, "test"), { recursive: true, withFileTypes: true })
      .filter((e) => e.isFile() && e.name.endsWith(".ts"))
      .map((e) => relative(ROOT, join(e.parentPath, e.name)).split("\\").join("/"));
    expect(testFiles.length).toBeGreaterThan(30);
    expect([...files, ...testFiles].filter((f) => anyNode(f, constructsHttpIdp))).toEqual(["src/index.ts"]);
  });
});

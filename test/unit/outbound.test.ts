// Clock and outbound network are confined (H-04a; H-04c adds the outbound adapter): src/runtime.ts is the only
// file in src/ or discord/ that calls Date.now or names the global fetch, and its fetch adapter reaches only
// HttpDiscordIdP and (hub-v-bnet-adapter, E1 + P1 (a)) HttpBnetIdP, which in src/ only src/index.ts constructs. No test
// constructs HttpDiscordIdP; only test/unit/bnet.test.ts, (hub-v-proof-forget-raw, E12, Lead option (a))
// test/integration/verify-bnet-proof-forget-raw.test.ts and (hub-v-proof-isolation-leak, E13)
// test/integration/verify-bnet-proof-isolation-leak.test.ts construct HttpBnetIdP, on the fake Blizzard fetcher, never outboundFetch. eslint enforces part of this; this test also catches what a lint-disable comment would hide.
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

/** `new HttpDiscordIdP(…)` or `new HttpBnetIdP(…)` (or only the named adapters). */
const constructsHttpIdp = (n: ts.Node, names = ["HttpDiscordIdP", "HttpBnetIdP"]): boolean => ts.isNewExpression(n) && ts.isIdentifier(n.expression) && names.includes(n.expression.text);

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

  it("the Worker's hub factory runs on systemClock and hands outboundFetch only to HttpDiscordIdP and HttpBnetIdP", () => {
    expect(text("src/index.ts")).toMatch(/hubDeps\(env, systemClock, httpIdp, LIMITS\)/);
    expect(text("src/index.ts")).toMatch(/const httpIdp: IdpFactory = \(cfg\) => new HttpDiscordIdP\(cfg, outboundFetch\);/);
    expect(text("src/index.ts")).toMatch(/const httpBnet: BnetFactory = \(cfg\) => new HttpBnetIdP\(cfg, outboundFetch\);/);
    expect(files.filter((f) => f !== "src/runtime.ts" && text(f).includes("systemClock"))).toEqual(["src/index.ts"]);
    const isAdapter = (n: ts.Node) => ts.isIdentifier(n) && n.text === "outboundFetch";
    expect(files.filter((f) => f !== "src/runtime.ts" && anyNode(f, isAdapter))).toEqual(["src/index.ts"]);
    let uses = 0;
    anyNode("src/index.ts", (n) => (isAdapter(n) && uses++, false));
    expect(uses).toBe(3); // the import and the two constructions
    const misplaced = (n: ts.Node) => isAdapter(n) && !ts.isImportSpecifier(n.parent) && !(constructsHttpIdp(n.parent) && (n.parent as ts.NewExpression).arguments?.[1] === n);
    expect(anyNode("src/index.ts", misplaced)).toBe(false);
  });

  it("in src/ and discord/ only src/index.ts constructs an HTTP adapter; in test/ only the three fake-Blizzard files construct HttpBnetIdP, never on outboundFetch, and no test constructs HttpDiscordIdP", () => {
    const testFiles = readdirSync(join(ROOT, "test"), { recursive: true, withFileTypes: true })
      .filter((e) => e.isFile() && e.name.endsWith(".ts"))
      .map((e) => relative(ROOT, join(e.parentPath, e.name)).split("\\").join("/"));
    expect(testFiles.length).toBeGreaterThan(30);
    expect(files.filter((f) => anyNode(f, constructsHttpIdp))).toEqual(["src/index.ts"]);
    for (const name of ["HttpDiscordIdP", "HttpBnetIdP"]) expect(anyNode("src/index.ts", (n) => constructsHttpIdp(n, [name]))).toBe(true);
    const fakeBlizzardFiles = ["test/unit/bnet.test.ts", "test/integration/verify-bnet-proof-forget-raw.test.ts", "test/integration/verify-bnet-proof-isolation-leak.test.ts"]; // E12 (Lead option (a)), E13
    expect(testFiles.filter((f) => anyNode(f, (n) => constructsHttpIdp(n, ["HttpBnetIdP"]))).every((f) => fakeBlizzardFiles.includes(f))).toBe(true);
    expect(testFiles.filter((f) => anyNode(f, (n) => constructsHttpIdp(n, ["HttpDiscordIdP"])))).toEqual([]);
    for (const f of fakeBlizzardFiles) expect(text(f)).not.toContain("outboundFetch");
  });
});

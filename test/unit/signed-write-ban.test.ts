// W1, statically (H-04b acceptance 1; H-04c): a mounted signed route writes only through signedBatch, and an
// OAuth start only through its reservation and its one state batch. Over src/routes/, src/auth/ and src/index.ts,
// this fails on
//   * any `.batch(` call, except inside device-key.ts's signedBatch and its freeze-refusal audit, rate-limit.ts's
//     reserveAttempts (the named W1 exception) and its once-a-day lockout audit (H-04d fixup 2), enroll.ts's beginOAuth (the start's one guarded state batch), and
//     (H-04d) oauth-callback.ts's takeState (the state take, the other named W1 exception) and commitCallback (the
//     callback's one guarded batch), and (H-04e) pair.ts's commitPair (the pair's one guarded batch), and (H-05b2)
//     device-key.ts's guardFirst (the replay probe: the guard row in a batch that always rolls back, writing nothing);
//   * any `.query(` whose statement is not a string literal naming a SELECT in src/db/queries.ts;
//   * a SIGNED_ROUTES handler that does not call signedBatch exactly once, directly or (H-05b2) through exactly one
//     call of its named commit function, which itself calls signedBatch exactly once (DELEGATES: uploadShare ->
//     commitUpload; H-05c: postHeartbeat -> commitHeartbeat, both commit functions in src/routes/upload.ts).
// test/integration/signed-routes.test.ts and oauth-start.test.ts check the same at run time.
import { mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, relative } from "node:path";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import { QUERIES } from "../../src/db/queries.ts";
import { SIGNED_ROUTES } from "../../src/index.ts";
import { ROOT, tempDir } from "../helpers.ts";

const ALLOWED_BATCH = new Set(["src/auth/device-key.ts:signedBatch", "src/auth/device-key.ts:auditFrozenRefusal", "src/auth/device-key.ts:guardFirst", "src/auth/rate-limit.ts:reserveAttempts", "src/auth/rate-limit.ts:auditLockout", "src/routes/enroll.ts:beginOAuth", "src/routes/oauth-callback.ts:takeState", "src/routes/oauth-callback.ts:commitCallback", "src/routes/pair.ts:commitPair", "src/routes/verify-bnet.ts:takeBnetState", "src/routes/verify-bnet.ts:commitBnetVerify"]);
/**
 * H-05b2: a mounted handler that writes through one named commit function instead of signedBatch: handler -> the
 * commit function's file and name. H-05c: the heartbeat route (src/routes/heartbeat.ts) mounts commitHeartbeat from
 * src/routes/upload.ts unchanged.
 */
const DELEGATES: Readonly<Record<string, string>> = { uploadShare: "src/routes/upload.ts:commitUpload", postHeartbeat: "src/routes/upload.ts:commitHeartbeat" };
const delegateName = (d: string): string => d.slice(d.indexOf(":") + 1);
const SELECTS = new Set(Object.entries(QUERIES).filter(([, q]) => q.sql.startsWith("SELECT ")).map(([n]) => n));

const enclosingFunction = (n: ts.Node): string => {
  for (let p: ts.Node | undefined = n.parent; p; p = p.parent) {
    if ((ts.isFunctionDeclaration(p) || ts.isMethodDeclaration(p)) && p.name && ts.isIdentifier(p.name)) return p.name.text;
    if ((ts.isArrowFunction(p) || ts.isFunctionExpression(p)) && ts.isVariableDeclaration(p.parent) && ts.isIdentifier(p.parent.name)) return p.parent.name.text;
  }
  return "<top>";
};

/** Pure over files (paths relative to `root`): findings for writes outside signedBatch, and signedBatch calls per function. */
export function scan(root: string, files: readonly string[]): { findings: string[]; signedBatchCalls: Map<string, number>; delegateCalls: Map<string, number> } {
  const findings: string[] = [];
  const signedBatchCalls = new Map<string, number>();
  const delegateCalls = new Map<string, number>();
  const delegates = new Set(Object.values(DELEGATES).map(delegateName));
  for (const rel of files) {
    const sf = ts.createSourceFile(rel, readFileSync(join(root, rel), "utf8"), ts.ScriptTarget.ES2024, true);
    const at = (n: ts.Node) => `${rel}:${sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1}`;
    const visit = (n: ts.Node): void => {
      if (ts.isCallExpression(n)) {
        const callee = n.expression;
        const fn = enclosingFunction(n);
        if (ts.isIdentifier(callee) && callee.text === "signedBatch") signedBatchCalls.set(`${rel}:${fn}`, (signedBatchCalls.get(`${rel}:${fn}`) ?? 0) + 1);
        if (ts.isIdentifier(callee) && delegates.has(callee.text)) delegateCalls.set(`${rel}:${fn}->${callee.text}`, (delegateCalls.get(`${rel}:${fn}->${callee.text}`) ?? 0) + 1);
        if (ts.isPropertyAccessExpression(callee) && callee.name.text === "batch" && !ALLOWED_BATCH.has(`${rel}:${fn}`)) findings.push(`${at(n)}: .batch( outside signedBatch (in ${fn})`);
        if (ts.isPropertyAccessExpression(callee) && callee.name.text === "query") {
          const name = n.arguments[1];
          if (!name || !ts.isStringLiteralLike(name)) findings.push(`${at(n)}: .query( with a non-literal statement`);
          else if (!SELECTS.has(name.text)) findings.push(`${at(n)}: .query( of ${name.text}, which is not a SELECT (writes go through signedBatch)`);
        }
      }
      ts.forEachChild(n, visit);
    };
    visit(sf);
  }
  return { findings, signedBatchCalls, delegateCalls };
}

const filesIn = (root: string, dir: string) =>
  readdirSync(join(root, dir), { withFileTypes: true })
    .filter((e) => e.isFile() && e.name.endsWith(".ts"))
    .map((e) => relative(root, join(e.parentPath, e.name)).split("\\").join("/"));

describe("signed routes write only through signedBatch", () => {
  const files = [...filesIn(ROOT, "src/routes"), ...filesIn(ROOT, "src/auth"), "src/index.ts"];

  it("scans the route and auth modules", () => {
    expect(files).toEqual(expect.arrayContaining(["src/routes/admin.ts", "src/routes/enroll.ts", "src/routes/oauth-callback.ts", "src/auth/device-key.ts", "src/auth/rate-limit.ts", "src/index.ts"]));
  });

  it("no .batch( outside signedBatch, no .query( of a write", () => {
    expect(scan(ROOT, files).findings).toEqual([]);
  });

  it("every mounted signed route handler calls signedBatch exactly once (directly, or through its one named commit function)", () => {
    const { signedBatchCalls, delegateCalls } = scan(ROOT, files);
    const handlers = Object.values(SIGNED_ROUTES).map(([, h]) => h.name);
    expect(handlers.length).toBeGreaterThan(0);
    expect(handlers).toEqual(expect.arrayContaining(Object.keys(DELEGATES)));
    for (const h of handlers) {
      const hits = [...signedBatchCalls].filter(([k]) => k.startsWith("src/routes/") && k.endsWith(`:${h}`));
      const d = DELEGATES[h];
      if (!d) {
        expect([h, hits.map(([, c]) => c)]).toEqual([h, [1]]);
        continue;
      }
      // The handler: no signedBatch of its own, exactly one call of its delegate, in one file; the delegate (in its
      // named file): one signedBatch.
      expect([h, hits]).toEqual([h, []]);
      const via = [...delegateCalls].filter(([k]) => k.startsWith("src/routes/") && k.endsWith(`:${h}->${delegateName(d)}`));
      expect([h, via.map(([, c]) => c)]).toEqual([h, [1]]);
      expect([d, [...signedBatchCalls].filter(([k]) => k === d).map(([, c]) => c)]).toEqual([d, [1]]);
    }
  });

  it("each allowed batch site holds exactly one batch call (H-04d: reserveAttempts has no refusal cleanup any more)", () => {
    const counts = new Map<string, number>();
    for (const rel of files) {
      const sf = ts.createSourceFile(rel, readFileSync(join(ROOT, rel), "utf8"), ts.ScriptTarget.ES2024, true);
      const visit = (n: ts.Node): void => {
        if (ts.isCallExpression(n) && ts.isPropertyAccessExpression(n.expression) && n.expression.name.text === "batch") {
          const k = `${rel}:${enclosingFunction(n)}`;
          counts.set(k, (counts.get(k) ?? 0) + 1);
        }
        ts.forEachChild(n, visit);
      };
      visit(sf);
    }
    expect(Object.fromEntries([...counts].sort())).toEqual({
      "src/auth/device-key.ts:auditFrozenRefusal": 1,
      "src/auth/device-key.ts:guardFirst": 1,
      "src/auth/device-key.ts:signedBatch": 1,
      "src/auth/rate-limit.ts:auditLockout": 1,
      "src/auth/rate-limit.ts:reserveAttempts": 1,
      "src/routes/enroll.ts:beginOAuth": 1,
      "src/routes/oauth-callback.ts:commitCallback": 1,
      "src/routes/oauth-callback.ts:takeState": 1,
      "src/routes/pair.ts:commitPair": 1,
      "src/routes/verify-bnet.ts:commitBnetVerify": 1,
      "src/routes/verify-bnet.ts:takeBnetState": 1,
    });
  });

  it("flags a route that writes in a separate round trip (planted fixture)", () => {
    const dir = tempDir();
    mkdirSync(join(dir, "src/routes"), { recursive: true });
    writeFileSync(
      join(dir, "src/routes/bad.ts"),
      [
        "declare const hub: { tenant: { batch(...a: unknown[]): unknown; query(...a: unknown[]): unknown } };",
        "declare const name: string;",
        "export async function badInvite() {",
        "  await hub.tenant.query({}, 'deviceFind', {});",
        "  await hub.tenant.batch({}, [['inviteInsert', {}]]);",
        "  await hub.tenant.query({}, 'auditInsert', {});",
        "  await hub.tenant.query({}, name, {});",
        "}",
      ].join("\n"),
    );
    expect(scan(dir, ["src/routes/bad.ts"]).findings).toEqual([
      "src/routes/bad.ts:5: .batch( outside signedBatch (in badInvite)",
      "src/routes/bad.ts:6: .query( of auditInsert, which is not a SELECT (writes go through signedBatch)",
      "src/routes/bad.ts:7: .query( with a non-literal statement",
    ]);
  });
});

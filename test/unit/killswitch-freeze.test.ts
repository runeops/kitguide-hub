// H-08b: the hub-wide unsigned upload freeze (src/killswitch/freeze.ts), read from the HUB_UPLOAD_FREEZE env var.
// Pure and read-only: only the exact string "off" allows uploads; "on" and every other input (missing, empty,
// whitespace, other casing or spelling, booleans, numbers, non-strings) fails closed (frozen). The var is not a secret
// and not a binding: it is in neither type, nor docs/secrets.md, nor wrangler.jsonc. hubDeps carries the raw value and
// never throws for it. docs/MODULE.md documents it (the officer sentence pinned verbatim). All values are synthetic.
import { randomBytes } from "node:crypto";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import type { D1Database } from "../../src/db/d1.ts";
import { CALLBACK_ROUTES, hubDeps, PAIR_ROUTES, SIGNED_READ_ROUTES, SIGNED_ROUTES, START_ROUTES, workerHubDeps } from "../../src/index.ts";
import * as freeze from "../../src/killswitch/freeze.ts";
import { UPLOAD_FREEZE_VAR, uploadsFrozen } from "../../src/killswitch/freeze.ts";
import { FakeDiscordIdP } from "../fake-discord.ts";
import { ROOT } from "../helpers.ts";
import { FAIL_CLOSED_STRINGS } from "../helpers-hub.ts";
import { LANDED_FORGET_LOG_MIGRATIONS, LANDED_MEMBER_MIGRATIONS, migrationNames } from "../helpers-migrations.ts";

const FREEZE_SRC = "src/killswitch/freeze.ts";
const read = (rel: string): string => readFileSync(join(ROOT, rel), "utf8");
/** Source text with every comment removed (so a doc comment's words never count as code). */
const code = (rel: string): string => ts.createPrinter({ removeComments: true }).printFile(ts.createSourceFile(rel, read(rel), ts.ScriptTarget.ES2024, true));


describe("uploadsFrozen: only the exact string off allows uploads", () => {
  it("off allows; on freezes", () => {
    expect(uploadsFrozen("off")).toBe(false);
    expect(uploadsFrozen("on")).toBe(true);
  });

  it("every other string fails closed (frozen)", () => {
    for (const v of FAIL_CLOSED_STRINGS) expect([v.slice(0, 20), uploadsFrozen(v)]).toEqual([v.slice(0, 20), true]);
  });

  it("missing and non-string values fail closed (frozen), a boxed \"off\" included", () => {
    const boxed: unknown = new String("off");
    for (const v of [undefined, null, 0, 1, false, true, NaN, {}, [], ["off"], { off: true }, boxed, Symbol("off"), 0n, () => "off"]) {
      expect(uploadsFrozen(v)).toBe(true);
    }
  });

  it("names the env var HUB_UPLOAD_FREEZE", () => {
    expect(UPLOAD_FREEZE_VAR).toBe("HUB_UPLOAD_FREEZE");
  });
});

describe("freeze.ts is read-only: no write path, no I/O", () => {
  it("exports only the var name and the pure check", () => {
    expect(Object.keys(freeze).sort()).toEqual(["UPLOAD_FREEZE_VAR", "uploadsFrozen"]);
  });

  it("imports nothing and has no write, I/O, signing, clock or global access", () => {
    const src = code(FREEZE_SRC);
    expect(src).not.toMatch(/\bimport\b|\brequire\s*\(/);
    expect(src).not.toMatch(/\.(batch|query|prepare|run|all|exec|put|delete|set)\s*\(/);
    expect(src).not.toMatch(/\b(INSERT|UPDATE|DELETE|REPLACE|UPSERT)\b/i);
    expect(src).not.toMatch(/\b(fetch|crypto|subtle|globalThis|process|Date|setTimeout|console)\b/);
    expect(src).not.toMatch(/\b(let|var)\s/);
    // No mutation of the env or anything else: no assignment to a property, no delete.
    expect(src).not.toMatch(/[\w\])]\s*\.\s*\w+\s*=[^=>]|\[[^\]]*\]\s*=[^=>]|\bdelete\b/);
    // No function that sets, clears, lifts or unfreezes anything.
    expect(src).not.toMatch(/\b(set|clear|write|lift|unfreeze|thaw|enable|allow)\w*\s*[(:=]/i);
  });
});

/** Declared property names of an exported interface or type alias in src/env.ts, read with the type checker. */
function typeKeys(name: string): string[] {
  const file = join(ROOT, "src/env.ts");
  const program = ts.createProgram([file], { strict: true, noEmit: true, allowImportingTsExtensions: true, module: ts.ModuleKind.Preserve, moduleResolution: ts.ModuleResolutionKind.Bundler, target: ts.ScriptTarget.ES2024, types: [] });
  const checker = program.getTypeChecker();
  const sf = program.getSourceFile(file);
  if (!sf) throw new Error("no src/env.ts");
  const sym = checker.getExportsOfModule(checker.getSymbolAtLocation(sf) as ts.Symbol).find((s) => s.name === name);
  if (!sym) throw new Error(`no ${name} export`);
  return checker.getDeclaredTypeOfSymbol(sym).getProperties().map((p) => p.name).sort();
}

describe("storage: an env var, not a secret, not a binding, not a D1 row", () => {
  it("is a Vars key only: not in Bindings, Secrets or Env (so the secrets pin is unchanged); WorkerEnv carries it", () => {
    expect(typeKeys("Vars")).toEqual(["HUB_UPLOAD_FREEZE"]);
    for (const t of ["Bindings", "Secrets", "Env"]) expect([t, typeKeys(t).includes("HUB_UPLOAD_FREEZE")]).toEqual([t, false]);
    expect(typeKeys("WorkerEnv")).toEqual([...typeKeys("Env"), "HUB_UPLOAD_FREEZE"].sort());
  });

  it("is not in docs/secrets.md, not declared in wrangler.jsonc, and not in any migration or queries.ts", () => {
    expect(read("docs/secrets.md")).not.toContain("HUB_UPLOAD_FREEZE");
    expect(read("wrangler.jsonc")).not.toContain("HUB_UPLOAD_FREEZE");
    expect(read("src/db/queries.ts")).not.toMatch(/upload_freeze|HUB_UPLOAD_FREEZE/i);
    for (const dir of ["migrations/members", "migrations/forget-log"]) {
      for (const f of readdirSync(join(ROOT, dir))) expect([f, read(`${dir}/${f}`)]).not.toEqual([f, expect.stringMatching(/upload_freeze|HUB_UPLOAD_FREEZE/i)]);
    }
  });

  it("adds no migration for H-08b: the landed migration files are unchanged (a later migration appends)", () => {
    expect(migrationNames(join(ROOT, "migrations/members")).slice(0, LANDED_MEMBER_MIGRATIONS.length)).toEqual([...LANDED_MEMBER_MIGRATIONS]);
    expect(migrationNames(join(ROOT, "migrations/forget-log")).slice(0, LANDED_FORGET_LOG_MIGRATIONS.length)).toEqual([...LANDED_FORGET_LOG_MIGRATIONS]);
  });

  it("mounts no new route but the per-guild freeze pair (hub-h-guild-freeze-routes): no other path names a freeze, kill or meta", () => {
    expect(Object.entries(SIGNED_ROUTES).map(([p, [m]]) => `${m} ${p}`)).toEqual([
      "POST /v1/admin/invites", "POST /v1/admin/approve", "POST /v1/upload", "POST /v1/consent/grant", "POST /v1/heartbeat",
      "POST /v1/consent/revoke", "POST /v1/me/forget", "POST /v1/admin/members/remove", "POST /v1/admin/freeze", "POST /v1/admin/unfreeze",
      "POST /v1/verify/bnet/claim", "POST /v1/verify/bnet/unlink", "POST /v1/admin/characters/decide", "POST /v1/verify/bnet/start",
    ]);
    const all = [SIGNED_ROUTES, START_ROUTES, CALLBACK_ROUTES, PAIR_ROUTES, SIGNED_READ_ROUTES].flatMap((t) => Object.keys(t));
    expect(all.length).toBe(24);
    expect(all.filter((p) => /freeze|kill|meta/i.test(p))).toEqual(["/v1/admin/freeze", "/v1/admin/unfreeze"]);
  });
});

const srcFiles = (dir: string): string[] =>
  readdirSync(dir).flatMap((name) => {
    const p = join(dir, name);
    return statSync(p).isDirectory() ? srcFiles(p) : p.endsWith(".ts") ? [p] : [];
  });

describe("no production default of off", () => {
  it("the only \"off\" literal in src is freeze.ts's comparison; hubDeps passes the raw env value", () => {
    const withOff = srcFiles(join(ROOT, "src")).map((f) => relative(ROOT, f)).filter((rel) => /["'`]off["'`]/.test(code(rel)));
    expect(withOff).toEqual([FREEZE_SRC]);
    const index = code("src/index.ts");
    expect(index).toContain("uploadFreeze: env.HUB_UPLOAD_FREEZE");
    expect(index).not.toMatch(/HUB_UPLOAD_FREEZE\s*(\?\?|\|\|)/);
    // Only upload.ts asks whether uploads are frozen; no other route reads the flag (env.ts declares it, index.ts and
    // deps.ts carry it).
    const readers = srcFiles(join(ROOT, "src")).map((f) => relative(ROOT, f)).filter((rel) => /uploadsFrozen|uploadFreeze|HUB_UPLOAD_FREEZE/.test(code(rel)));
    expect(readers.sort()).toEqual(["src/env.ts", "src/index.ts", FREEZE_SRC, "src/routes/deps.ts", "src/routes/upload.ts"].sort());
  });
});

const b64Key = (): string => randomBytes(32).toString("base64");
const unusedD1: D1Database = {
  prepare: () => {
    throw new Error("not used here");
  },
  batch: () => Promise.reject(new Error("not used here")),
};
const env = () => ({ members: unusedD1, HUB_DATA_KEY: b64Key(), HUB_LOOKUP_KEY: b64Key() });

describe("hubDeps: fail closed never takes the Worker down", () => {
  it("builds with the var missing, carrying undefined (frozen)", async () => {
    for (const deps of [await hubDeps(env(), { now: () => 1_800_000_000_000 }, new FakeDiscordIdP().factory), await workerHubDeps(env())]) {
      expect("uploadFreeze" in deps).toBe(true);
      expect(deps.uploadFreeze).toBeUndefined();
      expect(uploadsFrozen(deps.uploadFreeze)).toBe(true);
    }
  });

  it("builds with every invalid value and carries it raw (never throws ConfigError, never rewrites it)", async () => {
    for (const v of ["on", "off", ...FAIL_CLOSED_STRINGS]) {
      const deps = await hubDeps({ ...env(), HUB_UPLOAD_FREEZE: v }, { now: () => 1_800_000_000_000 }, new FakeDiscordIdP().factory);
      expect(deps.uploadFreeze).toBe(v);
      expect(uploadsFrozen(deps.uploadFreeze)).toBe(v !== "off");
    }
  });

  it("builds with a non-string value (a misconfigured env), which is frozen", async () => {
    for (const v of [0, false, null, {}, ["off"]]) {
      const deps = await hubDeps({ ...env(), HUB_UPLOAD_FREEZE: v as unknown as string }, { now: () => 1_800_000_000_000 }, new FakeDiscordIdP().factory);
      expect(uploadsFrozen(deps.uploadFreeze)).toBe(true);
    }
  });
});

describe("docs/MODULE.md documents the hub-wide upload freeze", () => {
  const doc = read("docs/MODULE.md");
  it("pins the officer sentence verbatim", () => {
    expect(doc).toContain("Officers can't lift the hub-wide freeze; that's on purpose, since it's the operator's kill switch.");
  });

  it("names the var, the exact values, env-var storage with no D1 row, fail closed, operator-only set and clear", () => {
    expect(doc).toContain("`HUB_UPLOAD_FREEZE`");
    expect(doc).toContain("The flag lives in an env var, with no D1 row and no migration, and fails closed if it is unreadable");
    expect(doc).toMatch(/exactly `on` or `off`/);
    expect(doc).toContain("Only the exact value `off` allows uploads");
    expect(doc).toContain("missing, empty or any other value (other casing, surrounding whitespace, `true`, `false`, `1`, `0`) freezes uploads");
    expect(doc).toContain("The Worker stays up: reads and forget keep working");
    expect(doc).toContain("503 `upload_frozen`");
    expect(doc).toContain("Only the operator sets and clears it, at deploy");
    expect(doc).toContain("not a secret");
  });

  it("carries no account id, hostname or key material", () => {
    expect(doc).not.toMatch(/\b\d{17,20}\b/);
    expect(doc).not.toMatch(/[A-Za-z0-9+/]{40,}={0,2}/);
    expect(doc).not.toMatch(/\b[0-9a-f]{32}\b/);
    expect(doc).not.toMatch(/workers\.dev/);
  });
});

import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { checkBindings, MAX_CRONS } from "../../scripts/check-bindings.mjs";
import { SCHEDULED_CRON } from "../../src/forget/purge.ts";
import { ROOT, runScriptAsync, tempDir } from "../helpers.ts";

const FIXTURES = join(ROOT, "test/fixtures/bindings");
const badFixtures = readdirSync(FIXTURES).filter((f) => f.endsWith(".jsonc"));

const D1 = [
  { binding: "members", database_name: "m" },
  { binding: "forget_log", database_name: "f" },
];
const D1_DIRS = ["migrations/members", "migrations/forget-log"];
const base = () => ({ name: "kitguide-hub", main: "src/index.ts", compatibility_date: "2026-12-01", d1_databases: D1 });
// Id keys are assembled at run time so no committed file carries one.
const ID = (kind: string) => `${kind}_` + "id";
const FAKE = "0".repeat(32);

describe("check-bindings", () => {
  it("passes the repo wrangler.jsonc (comments and all)", { timeout: 0 }, async () => {
    expect(checkBindings(readFileSync(join(ROOT, "wrangler.jsonc"), "utf8"))).toEqual([]);
    expect((await runScriptAsync("check-bindings.mjs")).code).toBe(0);
  });

  it("H-07c: the repo config declares exactly one cron, the scheduled purge and replay's, and no other trigger", () => {
    const text = readFileSync(join(ROOT, "wrangler.jsonc"), "utf8");
    expect(text).toContain(`"triggers": { "crons": ["${SCHEDULED_CRON}"] }`);
    expect(MAX_CRONS).toBe(5);
  });

  it("H-07c: passes triggers with up to 5 crons, and an empty cron list", () => {
    const crons = ["*/15 * * * *", "0 * * * *", "0 0 * * *", "30 2 * * 1-5", "0,30 6 1 * *"];
    expect(checkBindings(JSON.stringify({ ...base(), triggers: { crons } }))).toEqual([]);
    expect(checkBindings(JSON.stringify({ ...base(), triggers: { crons: [] } }))).toEqual([]);
  });

  it("H-09: the repo config's one rules entry bundles .css as Text; only Text css/html/txt rules pass", () => {
    const text = readFileSync(join(ROOT, "wrangler.jsonc"), "utf8");
    expect(text).toContain(`"rules": [{ "type": "Text", "globs": ["**/*.css"], "fallthrough": true }]`);
    const rule = { type: "Text", globs: ["**/*.css", "**/*.html"], fallthrough: true };
    expect(checkBindings(JSON.stringify({ ...base(), rules: [rule, { type: "Text", globs: ["**/*.txt"] }] }))).toEqual([]);
    for (const [bad, finding] of [
      [{ ...rule, type: "ESModule" }, "$.rules[0].type: only Text"],
      [{ ...rule, type: "Data" }, "$.rules[0].type: only Text"],
      [{ ...rule, globs: ["**/*.js"] }, "$.rules[0].globs[0]: only"],
      [{ ...rule, globs: [] }, "$.rules[0].globs: must be a non-empty array"],
      [{ ...rule, extra: 1 }, "$.rules[0].extra: key not allowed"],
    ] as const) {
      expect(checkBindings(JSON.stringify({ ...base(), rules: [bad] }))).toContainEqual(expect.stringContaining(finding));
    }
    expect(checkBindings(JSON.stringify({ ...base(), rules: {} }))).toContainEqual(expect.stringContaining("$.rules: must be an array"));
    const env = { ...base(), env: { production: { d1_databases: D1, rules: [rule] } } };
    expect(checkBindings(JSON.stringify(env))).toContainEqual(expect.stringContaining("$.env.production.rules: key not allowed"));
  });

  it("H-10b: the repo config points each D1 at its own migrations_dir; the key is optional, in the root and in an env", () => {
    const text = readFileSync(join(ROOT, "wrangler.jsonc"), "utf8");
    for (const [b, db, dir] of [["members", "members", D1_DIRS[0]], ["forget_log", "forget-log", D1_DIRS[1]]]) expect(text).toContain(`{ "binding": "${b}", "database_name": "kitguide-hub-${db}", "migrations_dir": "${dir}" }`);
    const dirs = [{ ...D1[0], migrations_dir: "migrations/members" }, { ...D1[1], migrations_dir: "migrations/forget-log" }];
    expect(checkBindings(JSON.stringify({ ...base(), d1_databases: dirs }))).toEqual([]);
    expect(checkBindings(JSON.stringify({ ...base(), d1_databases: [dirs[0], D1[1]], env: { prod: { d1_databases: [D1[0], dirs[1]] } } }))).toEqual([]);
  });

  it("passes a minimal good config, a narrowing env override, several full envs, and an empty env map", () => {
    expect(checkBindings(JSON.stringify(base()))).toEqual([]);
    expect(checkBindings(JSON.stringify({ ...base(), env: { staging: { name: "s", d1_databases: D1 } } }))).toEqual([]);
    expect(checkBindings(JSON.stringify({ ...base(), env: { staging: { d1_databases: D1 }, production: { d1_databases: D1 } } }))).toEqual([]);
    expect(checkBindings(JSON.stringify({ ...base(), env: {} }))).toEqual([]);
  });

  it.each(badFixtures)("CLI exits 1 on committed bad fixture %s", { timeout: 0 }, async (file) => {
    const { code, output } = await runScriptAsync("check-bindings.mjs", [join(FIXTURES, file)]);
    expect(code).toBe(1);
    expect(output).toContain(file);
  });

  // [case, config, expected finding substring]
  it.each<[string, () => unknown, string]>([
    ["top-level account id", () => ({ ...base(), [ID("account")]: FAKE }), "ids must never be committed"],
    ["database id on a D1", () => ({ ...base(), d1_databases: [{ ...D1[0], [ID("database")]: FAKE }, D1[1]] }), "ids must never be committed"],
    ["preview database id", () => ({ ...base(), d1_databases: [{ ...D1[0], [ID("preview_database")]: FAKE }, D1[1]] }), "ids must never be committed"],
    ["account id inside env", () => ({ ...base(), env: { prod: { [ID("account")]: FAKE } } }), "ids must never be committed"],
    ["vars", () => ({ ...base(), vars: { MODE: "x" } }), "$.vars: key not allowed"],
    ["durable objects", () => ({ ...base(), durable_objects: { bindings: [] } }), "$.durable_objects: key not allowed"],
    ["services in env", () => ({ ...base(), env: { prod: { services: [] } } }), "$.env.prod.services: key not allowed"],
    ["extra D1", () => ({ ...base(), d1_databases: [...D1, { binding: "cache", database_name: "c" }] }), "[2].binding: only members, forget_log"],
    ["duplicate D1", () => ({ ...base(), d1_databases: [D1[0], D1[0], D1[1]] }), "members must appear exactly once (found 2)"],
    ["missing members", () => ({ ...base(), d1_databases: [D1[1]] }), "members must appear exactly once (found 0)"],
    ["no d1_databases", () => ({ name: "kitguide-hub" }), "$.d1_databases: required"],
    // Wrangler envs do not inherit bindings: each env must declare both D1s itself.
    ["env with no d1_databases", () => ({ ...base(), env: { production: { name: "p" } } }), "$.env.production.d1_databases: required"],
    ["empty env scope", () => ({ ...base(), env: { production: {} } }), "$.env.production.d1_databases: required"],
    ["env with only members", () => ({ ...base(), env: { production: { d1_databases: [D1[0]] } } }), "$.env.production.d1_databases: binding forget_log must appear exactly once (found 0)"],
    ["env with empty d1_databases", () => ({ ...base(), env: { production: { d1_databases: [] } } }), "$.env.production.d1_databases: binding members must appear exactly once (found 0)"],
    ["second env missing D1", () => ({ ...base(), env: { staging: { d1_databases: D1 }, production: {} } }), "$.env.production.d1_databases: required"],
    ["null env scope", () => ({ ...base(), env: { production: null } }), "$.env.production: must be an object"],
    ["null env", () => ({ ...base(), env: null }), "$.env: must be an object"],
    ["null d1_databases in env", () => ({ ...base(), env: { production: { d1_databases: null } } }), "$.env.production.d1_databases: must be an array"],
    ["D1 without database_name", () => ({ ...base(), d1_databases: [{ binding: "members" }, D1[1]] }), "[0].database_name: required"],
    ["d1_databases not an array", () => ({ ...base(), d1_databases: {} }), "must be an array"],
    ["env not an object", () => ({ ...base(), env: [] }), "$.env: must be an object"],
    ["root not an object", () => [], "root must be an object"],
    // H-07c: triggers holds crons only, at most 5 (Workers Free), each a five-field cron string; still no ids, no env triggers.
    ["six crons", () => ({ ...base(), triggers: { crons: ["0 * * * *", "1 * * * *", "2 * * * *", "3 * * * *", "4 * * * *", "5 * * * *"] } }), "$.triggers.crons: at most 5 crons"],
    ["a trigger key other than crons", () => ({ ...base(), triggers: { crons: ["0 * * * *"], queues: [] } }), "$.triggers.queues: key not allowed"],
    ["triggers not an object", () => ({ ...base(), triggers: ["0 * * * *"] }), "$.triggers: must be an object"],
    ["triggers without crons", () => ({ ...base(), triggers: {} }), "$.triggers.crons: required"],
    ["crons not an array", () => ({ ...base(), triggers: { crons: "0 * * * *" } }), "$.triggers.crons: must be an array"],
    ["a non-string cron", () => ({ ...base(), triggers: { crons: [15] } }), "$.triggers.crons[0]: must be a five-field cron string"],
    ["a cron with a seconds field", () => ({ ...base(), triggers: { crons: ["0 */15 * * * *"] } }), "$.triggers.crons[0]: must be a five-field cron string"],
    ["a cron shorthand", () => ({ ...base(), triggers: { crons: ["@daily"] } }), "$.triggers.crons[0]: must be a five-field cron string"],
    ["a duplicate cron", () => ({ ...base(), triggers: { crons: ["0 * * * *", "0 * * * *"] } }), "$.triggers.crons: duplicate cron"],
    ["an id inside triggers", () => ({ ...base(), triggers: { crons: [], [ID("account")]: FAKE } }), "ids must never be committed"],
    ["triggers inside an env", () => ({ ...base(), env: { production: { d1_databases: D1, triggers: { crons: ["0 * * * *"] } } } }), "$.env.production.triggers: key not allowed"],
    // H-10b: migrations_dir is exactly that binding's own directory, in every scope; nothing else passes.
    ...([
      ["another migrations_dir", "migrations", 0], ["an absolute migrations_dir", "/migrations/members", 0], ["a .. migrations_dir", "migrations/../migrations/members", 0],
      ["a trailing-slash migrations_dir", "migrations/members/", 0], ["a backslash migrations_dir", "migrations\\members", 0], ["the other D1's migrations_dir", "migrations/forget-log", 0],
      ["the other D1's migrations_dir on forget_log", "migrations/members", 1], ["a numeric migrations_dir", 1, 1], ["a null migrations_dir", null, 1],
    ] as const).map(([name, dir, i]): [string, () => unknown, string] => [name, () => ({ ...base(), d1_databases: D1.map((d, j) => (j === i ? { ...d, migrations_dir: dir } : d)) }), `$.d1_databases[${i}].migrations_dir: must be exactly ${D1_DIRS[i]}`]),
    ["a wrong migrations_dir in an env", () => ({ ...base(), env: { prod: { d1_databases: [D1[0], { ...D1[1], migrations_dir: "migrations/members" }] } } }), "$.env.prod.d1_databases[1].migrations_dir: must be exactly migrations/forget-log"],
    ["a migrations_dir on a refused binding", () => ({ ...base(), d1_databases: [...D1, { binding: "constructor", database_name: "c", migrations_dir: "migrations/members" }] }), "$.d1_databases[2].migrations_dir: must be exactly"],
  ])("flags %s", (_name, make, expected) => {
    expect(checkBindings(JSON.stringify(make()))).toContainEqual(expect.stringContaining(expected));
  });

  it("flags a duplicate key that would hide a binding", () => {
    const text = JSON.stringify(base()).replace(/}$/, ',"d1_databases":' + JSON.stringify(D1) + "}");
    expect(checkBindings(text)).toContainEqual(expect.stringContaining("duplicate key d1_databases"));
  });

  // JSON.stringify drops __proto__ keys, so these are written as text.
  it.each([
    ["root", `{"name":"x","__proto__":{"d1_databases":${JSON.stringify(D1)}}}`],
    ["env", JSON.stringify(base()).replace(/}$/, ',"env":{"__proto__":{"kv_namespaces":[]}}}')],
    ["D1 entry", JSON.stringify(base()).replace('"database_name":"m"', '"database_name":"m","__proto__":{"x":1}')],
  ])("flags a __proto__ key at %s that would hide config from the checker", (_where, text) => {
    expect(checkBindings(text)).toContainEqual(expect.stringContaining("key __proto__ not allowed"));
  });

  it("flags unparseable JSONC", () => {
    expect(checkBindings("{ name: ").length).toBeGreaterThan(0);
  });

  it("CLI exits 1 on an id planted at run time, and on a missing file", { timeout: 0 }, async () => {
    const file = join(tempDir(), "wrangler.jsonc");
    writeFileSync(file, JSON.stringify({ ...base(), [ID("account")]: FAKE }));
    expect((await runScriptAsync("check-bindings.mjs", [file])).code).toBe(1);
    expect((await runScriptAsync("check-bindings.mjs", [join(tempDir(), "missing.jsonc")])).code).toBe(1);
  });
});

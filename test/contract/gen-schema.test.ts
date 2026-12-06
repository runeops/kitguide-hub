// scripts/gen-schema.mjs: catalog lint, deterministic generation, and the --check CLI (npm run check-schema).
import { mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { CATALOG_PATH, SCHEMA_PATH, generate, isBoundedPattern, lintCatalog } from "../../scripts/gen-schema.mjs";
import { ROOT, runScript, tempDir } from "../helpers.ts";

const CATALOG_TEXT = readFileSync(join(ROOT, CATALOG_PATH), "utf8");
const SCHEMA_TEXT = readFileSync(join(ROOT, SCHEMA_PATH), "utf8");

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Cat = any;
const fresh = (): Cat => JSON.parse(CATALOG_TEXT);
// eslint-disable-next-line @typescript-eslint/no-explicit-any
const field = (c: Cat, path: string): any => [...c.envelope, ...c.sections[0].fields].find((f: { path: string }) => f.path === path);

/** Temp root holding the catalog and (optionally) the schema. */
function root(catalog: string, schema: string | null): string {
  const dir = tempDir();
  mkdirSync(join(dir, "formats/guildhub/v1"), { recursive: true });
  writeFileSync(join(dir, CATALOG_PATH), catalog);
  if (schema !== null) writeFileSync(join(dir, SCHEMA_PATH), schema);
  return dir;
}

const BAD: Array<[string, (c: Cat) => void]> = [
  ["unknown top-level key", (c) => { c.extra = 1; }],
  ["unknown field key", (c) => { field(c, "sections[].entries[].family").description = "x"; }],
  ["field without a label", (c) => { delete field(c, "generated_by").label; }],
  ["field without retention", (c) => { delete field(c, "sections[].entries[].managed").retention; }],
  ["audience outside vocab", (c) => { field(c, "sections[].source").audience = "public"; }],
  ["group not the section's consent group", (c) => { field(c, "sections[].entries[].family").group = "envelope"; }],
  ["unbounded pattern (+)", (c) => { field(c, "sections[].entries[].family").pattern = "^[a-z0-9_-]+$"; }],
  ["unbounded pattern (*)", (c) => { field(c, "sections[].entries[].version").pattern = "^[A-Za-z0-9.]*$"; }],
  ["unbounded pattern ({1,})", (c) => { field(c, "sections[].entries[].family").pattern = "^[a-z]{1,}$"; }],
  ["unanchored pattern", (c) => { field(c, "sections[].entries[].family").pattern = "[a-z0-9_-]{1,80}"; }],
  ["open string without max_length", (c) => { delete field(c, "sections[].entries[].family").max_length; }],
  ["array without max_items", (c) => { delete field(c, "sections[].entries").max_items; }],
  ["example failing its pattern", (c) => { field(c, "sections[].entries[].family").example = "Not A Key"; }],
  ["example outside enum", (c) => { field(c, "sections[].confidence").example = "certain"; }],
  ["format const not the catalog format", (c) => { field(c, "format").const = "guildhub-other"; }],
  ["non-guildhub format", (c) => { c.format = "addon-checks"; c.catalog = "addon-checks"; }],
  ["schema_version const mismatch", (c) => { field(c, "schema_version").const = 2; }],
  ["kind const mismatch", (c) => { field(c, "sections[].kind").const = "items.tracked"; }],
  ["consent_group ids mismatch", (c) => { field(c, "sections[].consent_group").ids = ["addons.inventory", "items.tracked"]; }],
  ["present_iff_null naming a non-nullable sibling", (c) => { field(c, "sections[].entries[].unknown_reason").present_iff_null = "managed"; }],
  ["nullable with an enum", (c) => { field(c, "sections[].confidence").nullable = true; }],
  ["unique_by naming no child", (c) => { field(c, "sections[].entries").unique_by = "name"; }],
  ["duplicate path", (c) => { c.sections[0].fields.push({ ...field(c, "sections[].entries[].managed") }); }],
  ["child before its parent", (c) => { const fs = c.sections[0].fields; const i = fs.findIndex((f: { path: string }) => f.path === "sections[].entries"); fs.push(fs.splice(i, 1)[0]); }],
  ["section without observed_at", (c) => { c.sections[0].fields = c.sections[0].fields.filter((f: { path: string }) => f.path !== "sections[].observed_at"); }],
  ["section without confidence", (c) => { c.sections[0].fields = c.sections[0].fields.filter((f: { path: string }) => f.path !== "sections[].confidence"); }],
  ["max_bytes changed", (c) => { c.max_bytes = 1_000_000; }],
  ["duplicate section kind", (c) => { c.sections.push(structuredClone(c.sections[0])); }],
];

describe("gen-schema", () => {
  it("the real catalog lints clean, and generation is deterministic and matches the committed schema", () => {
    expect(lintCatalog(fresh())).toEqual([]);
    expect(generate(CATALOG_TEXT)).toBe(generate(CATALOG_TEXT));
    expect(generate(CATALOG_TEXT)).toBe(SCHEMA_TEXT);
    expect(runScript("gen-schema.mjs", ["--check"]).code).toBe(0);
  });

  it.each(BAD)("lint flags %s, and both modes exit 1", (_name, mutate) => {
    const c = fresh();
    mutate(c);
    expect(lintCatalog(c).length).toBeGreaterThan(0);
    const text = JSON.stringify(c, null, 2) + "\n";
    expect(() => generate(text)).toThrow(/catalog lint failed/);
    const dir = root(text, SCHEMA_TEXT);
    expect(runScript("gen-schema.mjs", ["--check", dir]).code).toBe(1);
    expect(runScript("gen-schema.mjs", [dir]).code).toBe(1);
  });

  it("--check exits 0 on a matching copy, 1 when the catalog changed without regenerating, 1 when the schema is missing", () => {
    expect(runScript("gen-schema.mjs", ["--check", root(CATALOG_TEXT, SCHEMA_TEXT)]).code).toBe(0);
    const edited = CATALOG_TEXT.replace("Whether the app manages", "Whether Kitguide manages");
    expect(edited).not.toBe(CATALOG_TEXT);
    const r = runScript("gen-schema.mjs", ["--check", root(edited, SCHEMA_TEXT)]);
    expect(r.code).toBe(1);
    expect(r.output).toMatch(/differs from catalog\.json/);
    expect(runScript("gen-schema.mjs", ["--check", root(CATALOG_TEXT, null)]).code).toBe(1);
    expect(runScript("gen-schema.mjs", ["--check", root(CATALOG_TEXT, SCHEMA_TEXT + " ")]).code).toBe(1);
  });

  it("write mode regenerates the schema, after which --check passes", () => {
    const edited = CATALOG_TEXT.replace("Whether the app manages", "Whether Kitguide manages");
    const dir = root(edited, SCHEMA_TEXT);
    expect(runScript("gen-schema.mjs", [dir]).code).toBe(0);
    expect(readFileSync(join(dir, SCHEMA_PATH), "utf8")).toBe(generate(edited));
    expect(runScript("gen-schema.mjs", ["--check", dir]).code).toBe(0);
  });

  it("--check exits 1 when the catalog is missing or not JSON", () => {
    const dir = root("{", SCHEMA_TEXT);
    expect(runScript("gen-schema.mjs", ["--check", dir]).code).toBe(1);
    rmSync(join(dir, CATALOG_PATH));
    expect(runScript("gen-schema.mjs", ["--check", dir]).code).toBe(1);
  });

  it.each([
    ["^[a-z0-9_-]{1,80}$", true],
    ["^[A-Za-z0-9][A-Za-z0-9._+-]{0,31}$", true],
    ["^[0-9]{4}-[0-9]{2}(\\.[0-9]{1,9})?Z$", true],
    ["^[a-z]+$", false],
    ["^[a-z]*$", false],
    ["^[a-z]{2,}$", false],
    ["[a-z]{1,3}$", false],
    ["^[a-z]{1,3}", false],
    ["^[a-z]{1,3}\\$", false],
    ["^(a|b)\\+{1,2}[+*]$", true],
  ] as const)("isBoundedPattern(%s) is %s", (p, want) => {
    expect(isBoundedPattern(p)).toBe(want);
  });
});

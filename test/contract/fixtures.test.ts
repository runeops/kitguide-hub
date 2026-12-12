// Contract: catalog ↔ generated schema ↔ fixtures ↔ validator agree, and every fixture's expected result holds.
import { createHash } from "node:crypto";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { generate, lintCatalog } from "../../scripts/gen-schema.mjs";
import { CATALOG } from "../../src/validate/catalog.ts";
import { REASON_CODES, validateShare, type Reason } from "../../src/validate/envelope.ts";
import { ROOT } from "../helpers.ts";
import { keywords, makeValidator } from "./mini-schema.ts";

const TREE = join(ROOT, "formats/guildhub/v1");
const FIX = join(TREE, "fixtures");
const KINDS = ["valid", "invalid", "canary", "refuse-family"] as const;

const catalogText = readFileSync(join(TREE, "catalog.json"), "utf8");
const schemaText = readFileSync(join(TREE, "envelope.schema.json"), "utf8");
const schema = JSON.parse(schemaText) as Record<string, unknown>;
const schemaAccepts = makeValidator(schema);

type Expected = { ok: true } | { ok: false; reasons: Reason[] };
const EXPECTED = (JSON.parse(readFileSync(join(FIX, "EXPECTED.json"), "utf8")) as { fixtures: Record<string, Expected> }).fixtures;

const fixtureFiles = (kind: string): string[] => readdirSync(join(FIX, kind)).filter((f) => f.endsWith(".json")).sort();
const ALL = KINDS.flatMap((k) => fixtureFiles(k).map((f) => `${k}/${f}`));
const read = (rel: string): Buffer => readFileSync(join(FIX, rel));

/** Codes JSON Schema cannot express; the schema verdict is not compared for these. */
const VALIDATOR_ONLY = new Set(["too_large", "bad_json", "duplicate_key", "duplicate_entry", "canary"]);

const EXCHANGE_EXAMPLES = ["addon-checks.json", "feature-owner-map.json", "feature-plan-proposals.json", "waypoint-suggestions.json"];

describe("catalog ↔ schema", () => {
  it("the catalog lints clean and the committed schema is exactly what it generates", () => {
    expect(lintCatalog(JSON.parse(catalogText))).toEqual([]);
    expect(generate(catalogText)).toBe(schemaText);
  });

  it("v1 publishes exactly two section kinds, addons.inventory (D-013) and core.confirmation (F1, D-022), at catalog_version 1", () => {
    expect(CATALOG.sections.map((s) => s.kind)).toEqual(["addons.inventory", "core.confirmation"]);
    expect(CATALOG.catalog_version).toBe(1);
    expect(CATALOG.format).toBe("guildhub-share");
    expect(CATALOG.schema_version).toBe(1);
    expect(CATALOG.max_bytes).toBe(262_144);
  });

  it("every catalog field carries path, type, label, example, group, audience and retention", () => {
    const fields = [...CATALOG.envelope, ...CATALOG.sections.flatMap((s) => s.fields)];
    for (const f of fields) {
      for (const k of ["path", "type", "label", "example", "group", "audience", "retention"] as const) expect(f[k], `${f.path}.${k}`).toBeDefined();
      const bounded = f.type === "boolean" || f.const !== undefined || f.enum !== undefined || (f.pattern !== undefined && f.max_length !== undefined) || f.max_items !== undefined
        || (f.type === "integer" && f.minimum !== undefined && f.maximum !== undefined);
      expect(bounded, f.path).toBe(true);
    }
  });

  it("schema paths are exactly the catalog paths, with additionalProperties false on every object", () => {
    const paths: string[] = [];
    const walk = (s: Record<string, unknown>, prefix: string) => {
      if (s.type === "object") expect(s.additionalProperties, prefix || "root").toBe(false);
      for (const [name, sub] of Object.entries((s.properties ?? {}) as Record<string, Record<string, unknown>>)) {
        const p = prefix + name;
        paths.push(p);
        const items = sub.items as Record<string, unknown> | undefined;
        if (items?.oneOf) {
          for (const ref of items.oneOf as Array<{ $ref: string }>) {
            const def = (schema.$defs as Record<string, Record<string, unknown>>)[ref.$ref.replace("#/$defs/", "")];
            walk(def as Record<string, unknown>, `${p}[].`);
          }
        } else if (items) walk(items, `${p}[].`);
      }
    };
    walk(schema, "");
    const catalogPaths = [...CATALOG.envelope, ...CATALOG.sections.flatMap((s) => s.fields)].map((f) => f.path);
    expect(paths.sort()).toEqual([...catalogPaths].sort());
    expect(schema.additionalProperties).toBe(false);
  });

  it("the test evaluator understands every keyword the schema uses", () => {
    const unknown = [...keywords(schema)].filter((k) => !["$schema", "$id", "$comment", "title", "description", "examples", "format", "$defs", "$ref", "type", "const", "enum", "pattern", "maxLength", "minimum", "maximum", "minItems", "maxItems", "items", "required", "properties", "additionalProperties", "oneOf", "allOf", "if", "then", "else", "not"].includes(k));
    expect(unknown).toEqual([]);
  });

  it("every catalog example passes the generated schema at its own path", () => {
    expect(schemaAccepts(JSON.parse(read("valid/share.json").toString("utf8")))).toBe(true);
    const sectionsField = CATALOG.envelope.find((f) => f.path === "sections");
    const doc = { format: "guildhub-share", schema_version: 1, generated_by: "addonwell", generated_at: "2026-12-15T23:10:00Z", sections: sectionsField?.example };
    expect(schemaAccepts(doc)).toBe(true);
    expect(validateShare(JSON.stringify(doc)).ok).toBe(true);
  });
});

describe("fixtures", () => {
  it("EXPECTED.json lists exactly the fixture files", () => {
    expect(Object.keys(EXPECTED).sort()).toEqual([...ALL].sort());
  });

  it.each(ALL)("%s gives exactly its expected result", (rel) => {
    const want = EXPECTED[rel];
    const got = validateShare(read(rel));
    if (want?.ok) expect(got.ok).toBe(true);
    else expect(got).toEqual({ ok: false, reasons: want?.reasons });
  });

  it("three valid fixtures (addons only, addons with core observed, core pending alone); each passes", () => {
    expect(fixtureFiles("valid")).toEqual(["core_observed.json", "core_pending.json", "share.json"]);
    for (const f of fixtureFiles("valid")) expect(EXPECTED[`valid/${f}`], f).toEqual({ ok: true });
    expect(validateShare(read("valid/core_observed.json"))).toMatchObject({ ok: true, doc: { sections: [{ kind: "addons.inventory" }, { kind: "core.confirmation", core_revision: 1, result: "observed" }] } });
  });

  it("additive (Lead 5a*): the trunk addons-only fixture still passes; an unknown kind is still refused whole, never dropped, even next to core.confirmation", () => {
    expect(validateShare(read("valid/share.json")).ok).toBe(true);
    expect(validateShare(read("invalid/unknown_section_kind.json"))).toEqual({ ok: false, reasons: [{ code: "unknown_section_kind", path: "/sections/0/kind" }] });
    const doc = JSON.parse(read("valid/core_pending.json").toString("utf8")) as { sections: Record<string, unknown>[] };
    doc.sections.push({ ...doc.sections[0], kind: "core.manifest", consent_group: "core.manifest" });
    expect(validateShare(JSON.stringify(doc))).toEqual({ ok: false, reasons: [{ code: "unknown_section_kind", path: "/sections/1/kind" }] });
  });

  it("there is one invalid fixture per reason code, and each fails with exactly that code", () => {
    // <code>.json for every code, plus named variants <code>_<variant>.json that also fail with exactly that code.
    const variants = ["enum_mismatch_core_result.json", "missing_field_core_result.json", "out_of_range_core_revision_max.json", "out_of_range_core_revision_zero.json", "pattern_mismatch_digit_family.json"];
    expect(fixtureFiles("invalid")).toEqual([...REASON_CODES.map((c) => `${c}.json`), ...variants].sort());
    for (const code of REASON_CODES) {
      const want = EXPECTED[`invalid/${code}.json`];
      expect(want?.ok, code).toBe(false);
      if (want && !want.ok) expect(want.reasons.map((r) => r.code), code).toEqual([code]);
    }
    for (const f of variants) {
      const code = REASON_CODES.find((c) => f.startsWith(`${c}_`));
      const want = EXPECTED[`invalid/${f}`];
      expect(code, f).toBeDefined();
      expect(want?.ok, f).toBe(false);
      if (want && !want.ok) expect(want.reasons.map((r) => r.code), f).toEqual([code]);
    }
  });

  // H-02 fixup 3: a family key with no letter was accepted before (pattern ^[a-z0-9_-]{1,80}$). Ten digits is
  // under the long_number canary, so only the catalog pattern refuses it, in the validator and in the schema.
  it("a family key with no letter is refused by the catalog pattern, in the validator and the generated schema", () => {
    const rel = "invalid/pattern_mismatch_digit_family.json";
    expect(validateShare(read(rel))).toEqual({ ok: false, reasons: [{ code: "pattern_mismatch", path: "/sections/0/entries/0/family" }] });
    expect(schemaAccepts(JSON.parse(read(rel).toString("utf8")))).toBe(false);
    // An all-digit family long enough to be an id is refused by both layers: canary first in the validator.
    expect(schemaAccepts(JSON.parse(read("canary/long_number_family.json").toString("utf8")))).toBe(false);
    expect(validateShare(read("canary/long_number_family.json"))).toEqual({ ok: false, reasons: [{ code: "canary", path: "/sections/0/entries/0/family" }] });
  });

  it("there is a canary fixture per canary shape (both slashes for WTF\\Account), per representative game GUID type, per long-number field and per widened variant, each refused only as canary", () => {
    expect(fixtureFiles("canary")).toEqual([
      "battletag.json", "battletag_combining_mark.json", "email.json", "email_idn.json", "email_long_label.json",
      "game_guid_battlepet.json", "game_guid_cast.json", "game_guid_creature.json", "game_guid_gameobject_upper_case.json",
      "game_guid_item.json", "game_guid_pet_mixed_case.json", "game_guid_vignette.json",
      "long_number_family.json", "long_number_family_suffix.json", "long_number_version.json",
      "player_guid.json", "player_guid_long_server.json", "player_guid_long_server_mixed_case.json",
      "windows_path_drive.json", "windows_path_glued_drive.json", "windows_path_nt_unc.json", "windows_path_unc.json", "windows_path_unc_slash.json",
      "wtf_account_backslash.json", "wtf_account_no_folder.json", "wtf_account_slash.json", "wtf_account_tripled_slash.json",
    ]);
    for (const f of fixtureFiles("canary")) {
      const got = validateShare(read(`canary/${f}`));
      expect(got.ok).toBe(false);
      if (!got.ok) expect(got.reasons.map((r) => r.code), f).toEqual(["canary"]);
    }
  });

  it("refuse-family holds the four exchange examples, byte copies matching SOURCE.txt, each refused as wrong_family", () => {
    expect(fixtureFiles("refuse-family")).toEqual(EXCHANGE_EXAMPLES);
    const source = readFileSync(join(FIX, "refuse-family/SOURCE.txt"), "utf8");
    expect(source).toContain("kitguide-data@bd34e4486688981458ed70c6b7c722a1ca90e1d2");
    const lines = [...source.matchAll(/^([0-9a-f]{64}) {2}examples\/([a-z-]+\.json)$/gm)].map((m) => [m[2], m[1]]);
    expect(lines.map(([name]) => name).sort()).toEqual(EXCHANGE_EXAMPLES);
    for (const [name, hex] of lines) {
      expect(createHash("sha256").update(read(`refuse-family/${name}`)).digest("hex"), name).toBe(hex);
      expect(validateShare(read(`refuse-family/${name}`))).toEqual({ ok: false, reasons: [{ code: "wrong_family", path: "/format" }] });
    }
  });

  it("where JSON Schema can express the rule, the generated schema agrees with the validator", () => {
    for (const rel of ALL) {
      const want = EXPECTED[rel];
      if (!want || (!want.ok && want.reasons.some((r) => VALIDATOR_ONLY.has(r.code)))) continue;
      expect(schemaAccepts(JSON.parse(read(rel).toString("utf8"))), rel).toBe(want.ok);
    }
  });

  it("the schema alone would accept some validator-only refusals (why the validator is the gate)", () => {
    for (const rel of ["invalid/duplicate_entry.json", "invalid/canary.json", "canary/player_guid.json", "canary/player_guid_long_server.json", "canary/player_guid_long_server_mixed_case.json",
      ...["battlepet", "cast", "creature", "gameobject_upper_case", "item", "pet_mixed_case", "vignette"].map((t) => `canary/game_guid_${t}.json`),
      "canary/long_number_family_suffix.json", "canary/long_number_version.json"]) {
      expect(schemaAccepts(JSON.parse(read(rel).toString("utf8"))), rel).toBe(true);
      expect(validateShare(read(rel)).ok, rel).toBe(false);
    }
  });

  it("fixtures are synthetic: no Discord-ID-like digit runs, and reason paths hold only catalog names and indexes", () => {
    for (const rel of ALL) {
      expect(read(rel).toString("utf8"), rel).not.toMatch(/[0-9]{17,20}/);
      const got = validateShare(read(rel));
      if (!got.ok) for (const r of got.reasons) expect(r.path, rel).toMatch(/^(\/([a-z_]{1,40}|[0-9]{1,4}))*$/);
    }
  });

  it("the tree README lists exactly the validator's reason codes, in order", () => {
    const readme = readFileSync(join(TREE, "README.md"), "utf8");
    const table = [...readme.matchAll(/^\| `([a-z_]+)` \|/gm)].map((m) => m[1]);
    expect(table).toEqual([...REASON_CODES]);
  });
});

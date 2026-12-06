// Family refusal, both ways (KITGUIDE §6; hub MODULE rule 1).
// (a) The hub validator refuses every exchange-family example with wrong_family.
// (b) Reverse: a minimal exchange-family check, built only from the `format` and `schema_version` consts of the
//     vendored kitguide-data contract/v1 schemas, refuses every guildhub fixture. The App and Coach importers own
//     the real reverse test; this is a stand-in that proves the two families cannot be confused.
import { createHash } from "node:crypto";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { validateShare } from "../../src/validate/envelope.ts";
import { ROOT } from "../helpers.ts";

const EX = join(ROOT, "test/fixtures/exchange-v1");
const FIX = join(ROOT, "formats/guildhub/v1/fixtures");
const SCHEMA_FILES = readdirSync(join(EX, "schemas")).filter((f) => f.endsWith(".schema.json")).sort();

interface ExchangeSchema {
  properties: { format: { const?: string; enum?: string[] }; schema_version: { const?: number } };
}

/** format → accepted schema_version, read from the vendored exchange schemas. */
const EXCHANGE = new Map<string, number | undefined>();
for (const f of SCHEMA_FILES) {
  const s = JSON.parse(readFileSync(join(EX, "schemas", f), "utf8")) as ExchangeSchema;
  const formats = s.properties.format.const !== undefined ? [s.properties.format.const] : (s.properties.format.enum ?? []);
  for (const fmt of formats) EXCHANGE.set(fmt, s.properties.schema_version.const);
}

/** Minimal exchange-family importer gate: right format and schema_version, or refuse. */
function exchangeAccepts(text: string): boolean {
  let doc: unknown;
  try {
    doc = JSON.parse(text);
  } catch {
    return false;
  }
  if (typeof doc !== "object" || doc === null || Array.isArray(doc)) return false;
  const { format, schema_version } = doc as Record<string, unknown>;
  return typeof format === "string" && EXCHANGE.has(format) && EXCHANGE.get(format) === schema_version;
}

const guildhubFixtures = ["valid", "invalid", "canary"].flatMap((d) =>
  readdirSync(join(FIX, d)).filter((f) => f.endsWith(".json")).map((f) => `${d}/${f}`),
);
const exchangeExamples = readdirSync(join(FIX, "refuse-family")).filter((f) => f.endsWith(".json")).sort();

describe("exchange family (kitguide-data contract/v1 @99b6786)", () => {
  it("vendored schemas are byte copies matching SOURCE.txt, and name the four exchange formats", () => {
    const source = readFileSync(join(EX, "SOURCE.txt"), "utf8");
    expect(source).toContain("kitguide-data@99b67869fa777f28fb70196b2df151ccb6dda702");
    const lines = [...source.matchAll(/^([0-9a-f]{64}) {2}schemas\/([a-z-]+\.schema\.json)$/gm)];
    expect(lines.map((m) => m[2]).sort()).toEqual(SCHEMA_FILES);
    for (const m of lines) {
      expect(createHash("sha256").update(readFileSync(join(EX, "schemas", m[2] as string))).digest("hex"), m[2]).toBe(m[1]);
    }
    expect([...EXCHANGE.keys()].sort()).toEqual(["addon-checks", "feature-owner-map", "feature-plan-proposals", "waypoint-suggestions"]);
    for (const fmt of EXCHANGE.keys()) expect(fmt.startsWith("guildhub-")).toBe(false);
  });

  it.each(exchangeExamples)("(a) hub validator refuses exchange example %s with wrong_family", (f) => {
    expect(validateShare(readFileSync(join(FIX, "refuse-family", f)))).toEqual({ ok: false, reasons: [{ code: "wrong_family", path: "/format" }] });
  });

  it.each(exchangeExamples)("the minimal exchange check accepts its own example %s (it is not vacuous)", (f) => {
    expect(exchangeAccepts(readFileSync(join(FIX, "refuse-family", f), "utf8"))).toBe(true);
  });

  it("(b) the minimal exchange check refuses the valid guildhub-share fixture", () => {
    const text = readFileSync(join(FIX, "valid/share.json"), "utf8");
    expect(validateShare(text).ok).toBe(true);
    expect(exchangeAccepts(text)).toBe(false);
  });

  it.each(guildhubFixtures)("(b) the minimal exchange check refuses guildhub fixture %s", (rel) => {
    expect(exchangeAccepts(readFileSync(join(FIX, rel), "utf8"))).toBe(false);
  });
});

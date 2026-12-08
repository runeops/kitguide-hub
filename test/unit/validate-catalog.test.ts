import { describe, expect, it } from "vitest";
import { isBoundedPattern } from "../../scripts/gen-schema.mjs";
import { CATALOG, ENVELOPE, SECTIONS, type LeafNode, type Node, type ObjectNode } from "../../src/validate/catalog.ts";

function leaves(n: Node, path: string, out: Array<[string, LeafNode]> = []): Array<[string, LeafNode]> {
  if (n.node === "leaf") out.push([path, n]);
  else if (n.node === "object") for (const [k, c] of n.props) leaves(c, `${path}.${k}`, out);
  else if (n.item !== "section") leaves(n.item, `${path}[]`, out);
  return out;
}

const inventory = SECTIONS.get("addons.inventory");
const entries = inventory?.node.props.get("entries");
const entryNode = entries?.node === "array" && entries.item !== "section" ? entries.item : undefined;

describe("catalog compile", () => {
  it("envelope: format, schema_version, generated_by, generated_at, sections, all required", () => {
    expect([...ENVELOPE.props.keys()]).toEqual(["format", "schema_version", "generated_by", "generated_at", "sections"]);
    expect(ENVELOPE.required).toEqual([...ENVELOPE.props.keys()]);
    expect(ENVELOPE.props.get("sections")).toMatchObject({ node: "array", min: 1, max: 8, item: "section" });
  });

  it("v1 has two section kinds, addons.inventory v1 and core.confirmation v1, with source, observed_at and confidence required", () => {
    expect([...SECTIONS.keys()]).toEqual(["addons.inventory", "core.confirmation"]);
    expect(inventory?.version).toBe(1);
    for (const k of ["kind", "section_version", "consent_group", "observed_at", "source", "confidence", "entries"]) {
      expect(inventory?.node.required, k).toContain(k);
    }
  });

  it("core.confirmation (F1): every field required; core_revision an integer 1..9999; result observed or pending; source saved_variables; no other field", () => {
    const core = SECTIONS.get("core.confirmation");
    const leaf = (k: string) => core?.node.props.get(k) as LeafNode;
    expect(core?.version).toBe(1);
    expect([...(core?.node.props.keys() ?? [])]).toEqual(["kind", "section_version", "consent_group", "observed_at", "source", "confidence", "core_revision", "result"]);
    expect(core?.node.required).toEqual([...(core?.node.props.keys() ?? [])]);
    expect(leaf("core_revision")).toMatchObject({ type: "integer", nullable: false, minimum: 1, maximum: 9999 });
    expect(leaf("result").enumValues).toEqual(new Set(["observed", "pending"]));
    expect(leaf("source").enumValues).toEqual(new Set(["saved_variables"]));
    expect(leaf("confidence").enumValues).toEqual(new Set(["verified", "likely", "unverified"]));
    const section = CATALOG.sections.find((s) => s.kind === "core.confirmation");
    expect([section?.consent_group, section?.audience, section?.retention]).toEqual(["core.confirmation", "self", "latest_only_30d"]);
    expect(section?.fields.map((f) => [f.audience, f.group])).toEqual(Array.from({ length: 8 }, () => ["self", "core.confirmation"]));
    expect(section?.fields.find((f) => f.path === "sections[].consent_group")?.ids).toEqual(["core.confirmation"]);
  });

  it("entries: at most 500, one per family; reason fields present only when their value is null", () => {
    expect(entries).toMatchObject({ node: "array", min: 0, max: 500, uniqueBy: "family" });
    expect(entryNode?.required).toEqual(["family", "version", "managed", "forever_compatible"]);
    expect(entryNode?.iffNull).toEqual([["version_unknown_reason", "version"], ["unknown_reason", "forever_compatible"]]);
  });

  it("family is the exchange key style; version is a bounded token; forever_compatible is a nullable boolean", () => {
    const leaf = (k: string) => (entryNode as ObjectNode).props.get(k) as LeafNode;
    expect(leaf("family").pattern?.source).toBe("^[0-9_-]{0,79}[a-z][a-z0-9_-]{0,79}$");
    expect(leaf("family").maxLength).toBe(80);
    // H-02 fixup 3: at least one letter, so an all-digit (id-shaped) family never matches.
    const family = leaf("family").pattern as RegExp;
    for (const ok of ["a", "sample-raid-timers", "sample_unit_frames", "1-a", "9z", "item-3", "-x-", "a".repeat(80)]) expect(family.test(ok), ok).toBe(true);
    for (const bad of ["", "1", "1234567890", "0".repeat(80), "-", "_-_", "12-34_56", "A", "Sample"]) expect(family.test(bad), bad).toBe(false);
    expect(leaf("version")).toMatchObject({ type: "string", nullable: true, maxLength: 32 });
    expect(leaf("managed")).toMatchObject({ type: "boolean", nullable: false });
    expect(leaf("forever_compatible")).toMatchObject({ type: "boolean", nullable: true });
  });

  it("every string leaf is closed (const/enum) or has an anchored, bounded pattern and a max length", () => {
    const all = [...leaves(ENVELOPE, ""), ...[...SECTIONS.values()].flatMap((s) => leaves(s.node, "sections[]"))];
    expect(all.length).toBeGreaterThan(10);
    for (const [path, n] of all) {
      if (n.type !== "string") continue;
      const closed = n.constValue !== undefined || n.enumValues !== undefined;
      expect(closed || (n.pattern !== undefined && n.maxLength !== undefined), path).toBe(true);
      if (n.pattern) expect(isBoundedPattern(n.pattern.source), path).toBe(true);
    }
  });

  it("compiled leaves accept their catalog examples", () => {
    const fields = [...CATALOG.envelope, ...CATALOG.sections.flatMap((s) => s.fields)];
    for (const f of fields) {
      if (f.type === "array" || typeof f.example !== "string" || !f.pattern) continue;
      expect(new RegExp(f.pattern, "u").test(f.example), f.path).toBe(true);
    }
  });

  it("names are held in Maps, so a __proto__ key can never resolve to a catalog node", () => {
    expect(ENVELOPE.props.has("__proto__")).toBe(false);
    expect(SECTIONS.has("__proto__")).toBe(false);
    expect(SECTIONS.has("constructor")).toBe(false);
  });
});

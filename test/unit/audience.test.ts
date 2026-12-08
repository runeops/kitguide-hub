// H-06b: the guild addon matrix's audience rule (src/routes/read.ts audienceVisible, visibleCatalog; MODULE rule 11
// "audience-limited sections never leave their audience"). Catalog v1 has only "guild", "hub" and "self" audiences, so the
// officers rule is pinned here on a test catalog built from v1 at run time (formats/guildhub/v1/catalog.json is not
// changed): an officers-audience section, an officers-audience field, a hub field and a hidden parent field.
import { describe, expect, it } from "vitest";
import { RETENTION_MS } from "../../src/db/columns.ts";
import { FULL_VIEW, serveSection } from "../../src/routes/me.ts";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { AUDIENCE_ROLES, audienceVisible, matrixKinds, visibleCatalog, type ViewerRole } from "../../src/routes/read.ts";
import { CATALOG, type Catalog, type CatalogField, type CatalogSection } from "../../src/validate/catalog.ts";
import { ROOT } from "../helpers.ts";

const ROLES: readonly ViewerRole[] = ["member", "officer", "owner"];
const T = 1_800_000_000_000;
const INVENTORY = CATALOG.sections.find((s) => s.kind === "addons.inventory");
if (!INVENTORY) throw new Error("catalog v1 has no addons.inventory");

/** A copy of addons.inventory under another kind and audience, with `fieldAudience(path)` deciding each field's audience. */
function sectionLike(kind: string, audience: string, fieldAudience: (path: string) => string): CatalogSection {
  const inv = structuredClone(INVENTORY) as CatalogSection;
  const fields: CatalogField[] = inv.fields.map((f) => ({ ...f, audience: fieldAudience(f.path), group: kind, ...(f.path === "sections[].kind" ? { const: kind, example: kind } : {}) }));
  return { ...inv, kind, consent_group: kind, audience, fields };
}

/**
 * The test catalog: addons.inventory with `managed` officers-only and `forever_compatible` hub-only (its reason field
 * stays guild); an officers-audience section; and a guild section whose `entries` field (the parent) is officers-only.
 */
const TEST_CATALOG: Catalog = {
  ...structuredClone(CATALOG),
  sections: [
    sectionLike("addons.inventory", "guild", (p) => (p === "sections[].entries[].managed" ? "officers" : p === "sections[].entries[].forever_compatible" ? "hub" : "guild")),
    sectionLike("addons.officer_view", "officers", () => "officers"),
    sectionLike("addons.parent_hidden", "guild", (p) => (p === "sections[].entries" ? "officers" : "guild")),
  ],
};

const ENTRY = { family: "audience-mark", version: "1.2.3", managed: true, forever_compatible: null, unknown_reason: "not_scanned" };
const row = (kind: string) => ({
  kind, section_version: 1, catalog_version: 1, consent_group: kind, observed_at: T - 60_000, received_at: T, refreshed_at: T, expires_at: T + RETENTION_MS,
  body: JSON.stringify({ kind, section_version: 1, consent_group: kind, observed_at: new Date(T - 60_000).toISOString(), source: "addon_files", confidence: "verified", entries: [ENTRY] }),
});

const core = {
  ...row("core.confirmation"),
  body: JSON.stringify({ kind: "core.confirmation", section_version: 1, consent_group: "core.confirmation", observed_at: new Date(T - 60_000).toISOString(), source: "saved_variables", confidence: "verified", core_revision: 3, result: "observed" }),
};

describe("audienceVisible", () => {
  it.each<[string, readonly boolean[]]>([
    ["guild", [true, true, true]],
    ["officers", [false, true, true]],
    ["hub", [false, false, false]],
    ["self", [false, false, false]],
    ["public", [false, false, false]],
    ["", [false, false, false]],
    ["__proto__", [false, false, false]],
    ["constructor", [false, false, false]],
    ["toString", [false, false, false]],
  ])("%s is seen by member / officer / owner: %j", (audience, want) => {
    expect(ROLES.map((r) => audienceVisible(audience, r))).toEqual(want);
  });

  it("names only guild and officers; hub and self are never shown to other members", () => {
    expect(Object.keys(AUDIENCE_ROLES).sort()).toEqual(["guild", "officers"]);
    expect(Object.hasOwn(AUDIENCE_ROLES, "hub")).toBe(false);
    expect(ROLES.map((r) => audienceVisible("self", r))).toEqual([false, false, false]);
  });

  it("catalog v1 uses exactly the audiences its vocab names (hub, guild, self): addons.inventory is guild, core.confirmation is self", () => {
    const used = new Set([...CATALOG.envelope, ...CATALOG.sections.flatMap((s) => [s, ...s.fields])].map((x) => x.audience));
    expect([...used].sort()).toEqual(Object.keys(CATALOG.vocab.audience).sort());
    expect(Object.keys(CATALOG.vocab.audience)).toEqual(["hub", "guild", "self"]);
    expect(CATALOG.sections.map((s) => [s.kind, s.audience])).toEqual([["addons.inventory", "guild"], ["core.confirmation", "self"]]);
  });
});

describe("visibleCatalog", () => {
  it("an officers-audience section is invisible to a plain member and visible to officers and owners", () => {
    expect(ROLES.map((r) => [r, [...visibleCatalog(TEST_CATALOG, r).sections.keys()].sort()])).toEqual([
      ["member", ["addons.inventory", "addons.parent_hidden"]],
      ["officer", ["addons.inventory", "addons.officer_view", "addons.parent_hidden"]],
      ["owner", ["addons.inventory", "addons.officer_view", "addons.parent_hidden"]],
    ]);
  });

  it("field level: an officers field is served to officers and owners only; a hub field to nobody", () => {
    const entries = (r: ViewerRole) => (serveSection(row("addons.inventory"), T, visibleCatalog(TEST_CATALOG, r))["data"] as { entries: unknown[] }).entries;
    expect(entries("member")).toEqual([{ family: "audience-mark", version: "1.2.3", unknown_reason: "not_scanned" }]);
    expect(entries("officer")).toEqual([{ family: "audience-mark", version: "1.2.3", managed: true, unknown_reason: "not_scanned" }]);
    expect(entries("owner")).toEqual(entries("officer"));
  });

  it("a hidden parent field hides its sub-fields: no entries at all for a plain member", () => {
    const served = (r: ViewerRole) => serveSection(row("addons.parent_hidden"), T, visibleCatalog(TEST_CATALOG, r));
    expect(served("member")).toMatchObject({ kind: "addons.parent_hidden", source: "addon_files", data: {} });
    expect(JSON.stringify(served("member"))).not.toContain("audience-mark");
    expect(served("officer")).toMatchObject({ data: { entries: [{ family: "audience-mark", managed: true }] } });
  });

  it("an officers section served through a member's view would be unknown, never its data (the route drops it before serving)", () => {
    const s = serveSection(row("addons.officer_view"), T, visibleCatalog(TEST_CATALOG, "member"));
    expect(s).toMatchObject({ audience: null, data: null, unknown_reason: "not_in_catalog" });
    expect(JSON.stringify(s)).not.toContain("audience-mark");
  });

  it("catalog v1 serves every role exactly what GET /v1/me serves the member (all guild fields)", () => {
    const r = row("addons.inventory");
    for (const role of ROLES) expect(serveSection(r, T, visibleCatalog(CATALOG, role))).toEqual(serveSection(r, T, FULL_VIEW));
  });
});

describe("matrixKinds: the matrix's kind list comes from the catalog audience only", () => {
  const withInventory = (audience: string): Catalog => ({
    ...structuredClone(CATALOG),
    sections: [sectionLike("addons.inventory", audience, () => "guild"), sectionLike("core.confirmation", "guild", () => "guild"), sectionLike("addons.officer_view", "officers", () => "officers")],
  });

  it.each(["self", "hub", "unknown", ""])("a section's name never decides: core.confirmation (guild) is listed, addons.inventory (%j) is not", (audience) => {
    expect(ROLES.map((r) => [r, matrixKinds(r, withInventory(audience))])).toEqual([
      ["member", ["core.confirmation"]],
      ["officer", ["core.confirmation", "addons.officer_view"]],
      ["owner", ["core.confirmation", "addons.officer_view"]],
    ]);
  });

  it("the real catalog gives addons.inventory to every role, the same list the route's default reads", () => {
    for (const role of ROLES) {
      expect([matrixKinds(role), matrixKinds(role, structuredClone(CATALOG))], role).toEqual([["addons.inventory"], ["addons.inventory"]]);
      expect(matrixKinds(role), role).toEqual([...visibleCatalog(CATALOG, role).sections.keys()]);
    }
  });

  it("R1: a section whose audience is outside the vocab (\"public\") or is \"hub\" is in no role's matrixKinds or visibleCatalog", () => {
    const odd: Catalog = { ...structuredClone(CATALOG), sections: [sectionLike("addons.public", "public", () => "guild"), sectionLike("addons.hub", "hub", () => "guild")] };
    for (const role of ROLES) expect([role, matrixKinds(role, odd), [...visibleCatalog(odd, role).sections.keys()]]).toEqual([role, [], []]);
  });

  it("R2: the real catalog's core.confirmation (audience self) is in no role's matrixKinds or visibleCatalog; FULL_VIEW (own /kit, own GET /v1/me) holds it", () => {
    for (const role of ROLES) {
      expect([matrixKinds(role).includes("core.confirmation"), visibleCatalog(CATALOG, role).sections.has("core.confirmation")], role).toEqual([false, false]);
      expect(serveSection(core, T, visibleCatalog(CATALOG, role)), role).toMatchObject({ audience: null, data: null, unknown_reason: "not_in_catalog" });
    }
    expect(FULL_VIEW.sections.get("core.confirmation")?.audience).toBe("self");
    expect(serveSection(core, T, FULL_VIEW)).toMatchObject({ kind: "core.confirmation", audience: "self", data: { core_revision: 3, result: "observed" } });
  });

  it("the matrix read and its query name no section kind and no named kind set", () => {
    const kinds = [...CATALOG.sections.map((s) => s.kind), "core.confirmation", "addons.other"];
    for (const f of ["src/routes/read.ts", "src/db/queries.ts"]) {
      const src = readFileSync(join(ROOT, f), "utf8");
      expect([f, kinds.filter((k) => src.includes(k)), /SELF_ONLY|(?<!TOMBSTONE)_KINDS\b/.test(src)]).toEqual([f, [], false]);
    }
  });
});

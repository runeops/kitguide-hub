import { describe, expect, it } from "vitest";
import { QUERIES } from "../../src/db/queries.ts";
import { audienceVisible, MATRIX_LIMIT, matrixKinds, requireComplete, SELF_ONLY_KINDS, type ViewerRole } from "../../src/routes/read.ts";
import { CATALOG } from "../../src/validate/catalog.ts";

describe("requireComplete (H-06b matrix cap)", () => {
  it("returns the rows when short of the cap, including an empty list and cap minus one", () => {
    expect(requireComplete([])).toEqual([]);
    const almost = Array.from({ length: MATRIX_LIMIT - 1 }, (_, i) => i);
    expect(requireComplete(almost)).toBe(almost);
  });

  it("throws 500 matrix_too_large at the cap and above, so a 200 cannot silently omit a sharer", () => {
    const at = Array.from({ length: MATRIX_LIMIT }, (_, i) => i);
    const over = [...at, MATRIX_LIMIT];
    expect(() => requireComplete(at)).toThrow(expect.objectContaining({ name: "HttpError", status: 500, code: "matrix_too_large" }));
    expect(() => requireComplete(over)).toThrow(expect.objectContaining({ name: "HttpError", status: 500, code: "matrix_too_large" }));
  });
});

describe("matrixKinds (F1 review 1: self-only kinds never enter the guild read)", () => {
  it("each role reads only the catalog kinds its audience shows, never a self-only kind", () => {
    for (const role of ["member", "officer", "owner"] as const satisfies readonly ViewerRole[]) {
      const fromCatalog = CATALOG.sections.filter((s) => audienceVisible(s.audience, role) && !SELF_ONLY_KINDS.has(s.kind)).map((s) => s.kind);
      expect([matrixKinds(role), fromCatalog], role).toEqual([["addons.inventory"], ["addons.inventory"]]);
      expect(matrixKinds(role), role).not.toContain("core.confirmation");
    }
  });

  it("sectionMatrixGuild binds the kind (never a literal or string-built kind list)", () => {
    expect(QUERIES.sectionMatrixGuild.binds).toEqual(["guild_id", "kind", "now", "limit"]);
    expect(QUERIES.sectionMatrixGuild.sql).toContain(" WHERE guild_id = ? AND kind = ? AND expires_at > ? AND ");
    expect(QUERIES.sectionMatrixGuild.sql).not.toMatch(/'|core\.confirmation|addons\.inventory|\bIN\b|\bNOT\b/);
  });
});

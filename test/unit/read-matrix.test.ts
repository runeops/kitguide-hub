import { describe, expect, it } from "vitest";
import { MATRIX_LIMIT, requireComplete } from "../../src/routes/read.ts";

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

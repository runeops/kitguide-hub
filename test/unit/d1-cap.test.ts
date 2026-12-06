// Budget (MODULE rule 16, D-011): the hub uses exactly two D1 databases (members, forget_log), well inside
// the Workers Free cap of 10. Counts distinct database_name values across the root and every env.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { parse } from "jsonc-parser";
import { describe, expect, it } from "vitest";
import { ROOT } from "../helpers.ts";

const FREE_D1_CAP = 10;

describe("D1 count", () => {
  it("wrangler.jsonc declares exactly 2 D1 databases, within the Free cap of 10", () => {
    const cfg = parse(readFileSync(join(ROOT, "wrangler.jsonc"), "utf8")) as {
      d1_databases?: { binding: string; database_name: string }[];
      env?: Record<string, { d1_databases?: { binding: string; database_name: string }[] }>;
    };
    const scopes = [cfg.d1_databases ?? [], ...Object.values(cfg.env ?? {}).map((e) => e.d1_databases ?? [])];
    const names = new Set(scopes.flat().map((d) => d.database_name));
    expect(cfg.d1_databases?.map((d) => d.binding)).toEqual(["members", "forget_log"]);
    expect(names.size).toBe(2);
    expect(names.size).toBeLessThanOrEqual(FREE_D1_CAP);
  });
});

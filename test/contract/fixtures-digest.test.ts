// scripts/fixtures-digest.mjs: DIGESTS.txt pins every file in formats/guildhub/v1 (npm run check-digests).
import { appendFileSync, cpSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { DIGESTS, TREE, checkDigests, listTree, renderDigests } from "../../scripts/fixtures-digest.mjs";
import { ROOT, runScript, tempDir } from "../helpers.ts";

const REAL = join(ROOT, TREE);
const DIGEST_TEXT = readFileSync(join(REAL, DIGESTS), "utf8");

/** A temp root holding a copy of the real tree. */
function copy(): string {
  const dir = tempDir();
  cpSync(REAL, join(dir, TREE), { recursive: true });
  return dir;
}

const entries = (dir: string): Array<[string, Buffer]> => listTree(join(dir, TREE)).map((p) => [p, readFileSync(join(dir, TREE, p))]);

const BAD: Array<[string, (tree: string) => void]> = [
  ["a fixture added", (t) => writeFileSync(join(t, "fixtures/valid/extra.json"), "{}\n")],
  ["a fixture removed", (t) => rmSync(join(t, "fixtures/canary/email.json"))],
  ["a fixture changed", (t) => appendFileSync(join(t, "fixtures/valid/share.json"), " ")],
  ["an exchange copy changed", (t) => appendFileSync(join(t, "fixtures/refuse-family/addon-checks.json"), "\n")],
  ["the catalog changed", (t) => appendFileSync(join(t, "catalog.json"), "\n")],
  ["the README changed", (t) => appendFileSync(join(t, "README.md"), "x")],
  ["a dotfile added", (t) => writeFileSync(join(t, ".hidden"), "x")],
  ["DIGESTS.txt unsorted", (t) => {
    const lines = DIGEST_TEXT.trimEnd().split("\n");
    writeFileSync(join(t, DIGESTS), [lines[1], lines[0], ...lines.slice(2)].join("\n") + "\n");
  }],
  ["DIGESTS.txt line malformed", (t) => writeFileSync(join(t, DIGESTS), DIGEST_TEXT.replace("  ", " "))],
  ["DIGESTS.txt uppercase hex", (t) => writeFileSync(join(t, DIGESTS), DIGEST_TEXT.replace(/^[0-9a-f]{64}/, (h) => h.toUpperCase()))],
  ["DIGESTS.txt CRLF", (t) => writeFileSync(join(t, DIGESTS), DIGEST_TEXT.replace(/\n/g, "\r\n"))],
  ["DIGESTS.txt missing final newline", (t) => writeFileSync(join(t, DIGESTS), DIGEST_TEXT.trimEnd())],
  ["DIGESTS.txt duplicate line", (t) => writeFileSync(join(t, DIGESTS), DIGEST_TEXT + DIGEST_TEXT.split("\n")[0] + "\n")],
  ["DIGESTS.txt missing", (t) => rmSync(join(t, DIGESTS))],
];

describe("fixtures-digest", () => {
  it("the committed DIGESTS.txt matches the tree, in canonical form, and excludes itself", () => {
    const list = listTree(REAL);
    expect(list).not.toContain(DIGESTS);
    expect(list).toEqual([...list].sort());
    expect(list).toEqual(expect.arrayContaining(["catalog.json", "envelope.schema.json", "README.md", ".gitattributes", "fixtures/EXPECTED.json", "fixtures/valid/share.json", "fixtures/refuse-family/SOURCE.txt"]));
    expect(checkDigests(DIGEST_TEXT, entries(ROOT))).toEqual([]);
    expect(DIGEST_TEXT).toBe(renderDigests(entries(ROOT)));
    expect(runScript("fixtures-digest.mjs", ["--check"]).code).toBe(0);
  });

  it.each(BAD)("--check exits 1 when %s", (_name, mutate) => {
    const dir = copy();
    expect(runScript("fixtures-digest.mjs", ["--check", dir]).code).toBe(0);
    mutate(join(dir, TREE));
    const r = runScript("fixtures-digest.mjs", ["--check", dir]);
    expect(r.code).toBe(1);
    expect(r.output).toMatch(/check-digests: /);
  });

  it("write mode repairs DIGESTS.txt after a change, and --check then passes", () => {
    const dir = copy();
    writeFileSync(join(dir, TREE, "fixtures/valid/extra.json"), "{}\n");
    expect(runScript("fixtures-digest.mjs", ["--check", dir]).code).toBe(1);
    expect(runScript("fixtures-digest.mjs", [dir]).code).toBe(0);
    expect(runScript("fixtures-digest.mjs", ["--check", dir]).code).toBe(0);
    expect(readFileSync(join(dir, TREE, DIGESTS), "utf8")).toContain("  fixtures/valid/extra.json\n");
  });

  it("refuses a symlink in the tree (both modes)", () => {
    const dir = copy();
    symlinkSync(join(dir, TREE, "catalog.json"), join(dir, TREE, "fixtures/link.json"));
    expect(runScript("fixtures-digest.mjs", ["--check", dir]).code).toBe(1);
    expect(runScript("fixtures-digest.mjs", [dir]).code).toBe(1);
  });

  it("findings name paths and line numbers, never file contents", () => {
    const findings = checkDigests(DIGEST_TEXT.replace(/^[0-9a-f]{64}/, "0".repeat(64)), entries(ROOT));
    expect(findings).toEqual([".gitattributes: changed (sha256 differs from DIGESTS.txt)"]);
  });
});

// scripts/fixtures-digest.mjs: each published tree's DIGESTS.txt pins every file in that tree (npm run check-digests):
// formats/guildhub/v1 (H-02) and formats/guildhub-config/v1 (H-08-docs).
import { appendFileSync, cpSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { CONFIG_TREE, DIGESTS, TREE, TREES, VERIFY_TREE, checkDigests, listTree, renderDigests } from "../../scripts/fixtures-digest.mjs";
import { ROOT, runScript, tempDir } from "../helpers.ts";

const REAL = join(ROOT, TREE);
const DIGEST_TEXT = readFileSync(join(REAL, DIGESTS), "utf8");
const CONFIG_REAL = join(ROOT, CONFIG_TREE);
const CONFIG_DIGEST_TEXT = readFileSync(join(CONFIG_REAL, DIGESTS), "utf8");

/** A temp root holding a copy of every real published tree. */
function copy(): string {
  const dir = tempDir();
  for (const t of TREES) cpSync(join(ROOT, t), join(dir, t), { recursive: true });
  return dir;
}

const entries = (dir: string, tree: string = TREE): Array<[string, Buffer]> => listTree(join(dir, tree), tree).map((p) => [p, readFileSync(join(dir, tree, p))]);

type Mutation = [string, (tree: string) => void];

/** Mutations that break any tree, given that tree's committed DIGESTS.txt text. */
const generic = (text: string): Mutation[] => [
  ["the README changed", (t) => appendFileSync(join(t, "README.md"), "x")],
  ["a dotfile added", (t) => writeFileSync(join(t, ".hidden"), "x")],
  ["DIGESTS.txt unsorted", (t) => {
    const lines = text.trimEnd().split("\n");
    writeFileSync(join(t, DIGESTS), [lines[1], lines[0], ...lines.slice(2)].join("\n") + "\n");
  }],
  ["DIGESTS.txt line malformed", (t) => writeFileSync(join(t, DIGESTS), text.replace("  ", " "))],
  ["DIGESTS.txt uppercase hex", (t) => writeFileSync(join(t, DIGESTS), text.replace(/^[0-9a-f]{64}/, (h) => h.toUpperCase()))],
  ["DIGESTS.txt CRLF", (t) => writeFileSync(join(t, DIGESTS), text.replace(/\n/g, "\r\n"))],
  ["DIGESTS.txt missing final newline", (t) => writeFileSync(join(t, DIGESTS), text.trimEnd())],
  ["DIGESTS.txt duplicate line", (t) => writeFileSync(join(t, DIGESTS), text + text.split("\n")[0] + "\n")],
  ["DIGESTS.txt missing", (t) => rmSync(join(t, DIGESTS))],
];

const BAD: Mutation[] = [
  ["a fixture added", (t) => writeFileSync(join(t, "fixtures/valid/extra.json"), "{}\n")],
  ["a fixture removed", (t) => rmSync(join(t, "fixtures/canary/email.json"))],
  ["a fixture changed", (t) => appendFileSync(join(t, "fixtures/valid/share.json"), " ")],
  ["an exchange copy changed", (t) => appendFileSync(join(t, "fixtures/refuse-family/addon-checks.json"), "\n")],
  ["the catalog changed", (t) => appendFileSync(join(t, "catalog.json"), "\n")],
  ...generic(DIGEST_TEXT),
];

const CONFIG_BAD: Mutation[] = [
  ["a valid fixture added", (t) => writeFileSync(join(t, "fixtures/valid/extra.json"), "{}\n")],
  ["an invalid fixture added", (t) => writeFileSync(join(t, "fixtures/invalid/schema_extra.json"), "{}\n")],
  ["a fixture added in a new folder", (t) => {
    cpSync(join(t, "fixtures/valid"), join(t, "fixtures/other"), { recursive: true });
  }],
  ["a valid fixture removed", (t) => rmSync(join(t, "fixtures/valid/config.json"))],
  ["an invalid fixture removed", (t) => rmSync(join(t, "fixtures/invalid/schema_unknown_field.json"))],
  ["a valid fixture changed", (t) => appendFileSync(join(t, "fixtures/valid/config.json"), " ")],
  ["a refuse-family copy changed", (t) => appendFileSync(join(t, "fixtures/refuse-family/addon-checks.json"), "\n")],
  ["SOURCE.txt changed", (t) => appendFileSync(join(t, "fixtures/refuse-family/SOURCE.txt"), "\n")],
  ["EXPECTED.json changed", (t) => appendFileSync(join(t, "fixtures/EXPECTED.json"), "\n")],
  ["the payload schema changed", (t) => appendFileSync(join(t, "payload.schema.json"), "\n")],
  ["the wire schema changed", (t) => appendFileSync(join(t, "wire.schema.json"), "\n")],
  [".gitattributes changed", (t) => appendFileSync(join(t, ".gitattributes"), "\n")],
  ...generic(CONFIG_DIGEST_TEXT),
];

describe("fixtures-digest", () => {
  it("publishes exactly three trees, the share tree first, and keeps TREE as the share tree", () => {
    expect(TREE).toBe("formats/guildhub/v1");
    expect(CONFIG_TREE).toBe("formats/guildhub-config/v1");
    expect(TREES).toEqual([TREE, CONFIG_TREE, VERIFY_TREE]);
    expect(Object.isFrozen(TREES)).toBe(true);
    // Siblings, not nested: neither tree's listing holds the other's files.
    expect(CONFIG_TREE.startsWith(`${TREE}/`)).toBe(false);
    expect(TREE.startsWith(`${CONFIG_TREE}/`)).toBe(false);
    expect(listTree(REAL).filter((p) => /payload\.schema|wire\.schema|guildhub-config/.test(p))).toEqual([]);
  });

  it("the committed DIGESTS.txt matches the tree, in canonical form, and excludes itself", () => {
    const list = listTree(REAL);
    expect(list).not.toContain(DIGESTS);
    expect(list).toEqual([...list].sort());
    expect(list).toEqual(expect.arrayContaining(["catalog.json", "envelope.schema.json", "README.md", ".gitattributes", "fixtures/EXPECTED.json", "fixtures/valid/share.json", "fixtures/refuse-family/SOURCE.txt"]));
    expect(checkDigests(DIGEST_TEXT, entries(ROOT))).toEqual([]);
    expect(DIGEST_TEXT).toBe(renderDigests(entries(ROOT)));
    expect(runScript("fixtures-digest.mjs", ["--check"]).code).toBe(0);
  });

  it("the committed config DIGESTS.txt matches the config tree, in canonical form, and excludes itself", () => {
    const list = listTree(CONFIG_REAL, CONFIG_TREE);
    expect(list).not.toContain(DIGESTS);
    expect(list).toEqual([...list].sort());
    expect(list).toEqual(expect.arrayContaining(["README.md", ".gitattributes", "payload.schema.json", "wire.schema.json", "fixtures/EXPECTED.json", "fixtures/valid/config.json", "fixtures/refuse-family/SOURCE.txt"]));
    // Every listed path appears exactly once in DIGESTS.txt, so a new file can never be left unpinned.
    expect(CONFIG_DIGEST_TEXT.trimEnd().split("\n").map((l) => l.slice(66))).toEqual(list);
    expect(checkDigests(CONFIG_DIGEST_TEXT, entries(ROOT, CONFIG_TREE))).toEqual([]);
    expect(CONFIG_DIGEST_TEXT).toBe(renderDigests(entries(ROOT, CONFIG_TREE)));
  });

  it("--check on the repo reports a match for both trees", () => {
    const r = runScript("fixtures-digest.mjs", ["--check"]);
    expect(r.code).toBe(0);
    expect(r.output).toContain(`match ${TREE}/${DIGESTS}`);
    expect(r.output).toContain(`match ${CONFIG_TREE}/${DIGESTS}`);
  });

  it.each(BAD)("--check exits 1 when %s", (_name, mutate) => {
    const dir = copy();
    expect(runScript("fixtures-digest.mjs", ["--check", dir]).code).toBe(0);
    mutate(join(dir, TREE));
    const r = runScript("fixtures-digest.mjs", ["--check", dir]);
    expect(r.code).toBe(1);
    expect(r.output).toMatch(/check-digests: /);
    expect(r.output).toContain(`check-digests: ${TREE}: `);
    expect(r.output).not.toContain(`check-digests: ${CONFIG_TREE}: `);
  });

  it.each(CONFIG_BAD)("--check exits 1 when, in the config tree, %s", (_name, mutate) => {
    const dir = copy();
    expect(runScript("fixtures-digest.mjs", ["--check", dir]).code).toBe(0);
    mutate(join(dir, CONFIG_TREE));
    const r = runScript("fixtures-digest.mjs", ["--check", dir]);
    expect(r.code).toBe(1);
    expect(r.output).toContain(`check-digests: ${CONFIG_TREE}: `);
    // The share tree is still checked and still passes: a stale config tree does not stop the share check.
    expect(r.output).toContain(`match ${TREE}/${DIGESTS}`);
  });

  it("a stale share tree does not hide a stale config tree", () => {
    const dir = copy();
    writeFileSync(join(dir, TREE, "fixtures/valid/extra.json"), "{}\n");
    writeFileSync(join(dir, CONFIG_TREE, "fixtures/valid/extra.json"), "{}\n");
    const r = runScript("fixtures-digest.mjs", ["--check", dir]);
    expect(r.code).toBe(1);
    expect(r.output).toContain(`check-digests: ${TREE}: fixtures/valid/extra.json: added without a ${DIGESTS} line`);
    expect(r.output).toContain(`check-digests: ${CONFIG_TREE}: fixtures/valid/extra.json: added without a ${DIGESTS} line`);
  });

  it("a missing config tree fails --check and write mode, while the share tree still checks", () => {
    const dir = copy();
    rmSync(join(dir, CONFIG_TREE), { recursive: true });
    const r = runScript("fixtures-digest.mjs", ["--check", dir]);
    expect(r.code).toBe(1);
    expect(r.output).toContain(`check-digests: ${CONFIG_TREE}: error: `);
    expect(r.output).toContain(`match ${TREE}/${DIGESTS}`);
    expect(runScript("fixtures-digest.mjs", [dir]).code).toBe(1);
  });

  it("write mode repairs DIGESTS.txt after a change, and --check then passes", () => {
    const dir = copy();
    writeFileSync(join(dir, TREE, "fixtures/valid/extra.json"), "{}\n");
    expect(runScript("fixtures-digest.mjs", ["--check", dir]).code).toBe(1);
    expect(runScript("fixtures-digest.mjs", [dir]).code).toBe(0);
    expect(runScript("fixtures-digest.mjs", ["--check", dir]).code).toBe(0);
    expect(readFileSync(join(dir, TREE, DIGESTS), "utf8")).toContain("  fixtures/valid/extra.json\n");
  });

  it("write mode repairs the config tree's DIGESTS.txt, leaves the share DIGESTS.txt byte-identical, and is idempotent", () => {
    const dir = copy();
    writeFileSync(join(dir, CONFIG_TREE, "fixtures/invalid/schema_extra.json"), "{}\n");
    rmSync(join(dir, CONFIG_TREE, "fixtures/valid/config.json"));
    expect(runScript("fixtures-digest.mjs", ["--check", dir]).code).toBe(1);
    const w = runScript("fixtures-digest.mjs", [dir]);
    expect(w.code).toBe(0);
    expect(w.output).toContain(`wrote ${TREE}/${DIGESTS}`);
    expect(w.output).toContain(`wrote ${CONFIG_TREE}/${DIGESTS}`);
    expect(runScript("fixtures-digest.mjs", ["--check", dir]).code).toBe(0);
    const repaired = readFileSync(join(dir, CONFIG_TREE, DIGESTS), "utf8");
    expect(repaired).toContain("  fixtures/invalid/schema_extra.json\n");
    expect(repaired).not.toContain("  fixtures/valid/config.json\n");
    expect(readFileSync(join(dir, TREE, DIGESTS), "utf8")).toBe(DIGEST_TEXT);
    expect(runScript("fixtures-digest.mjs", [dir]).code).toBe(0);
    expect(readFileSync(join(dir, CONFIG_TREE, DIGESTS), "utf8")).toBe(repaired);
  });

  it("write mode on a clean copy reproduces both committed DIGESTS.txt files byte for byte", () => {
    const dir = copy();
    expect(runScript("fixtures-digest.mjs", [dir]).code).toBe(0);
    expect(readFileSync(join(dir, TREE, DIGESTS), "utf8")).toBe(DIGEST_TEXT);
    expect(readFileSync(join(dir, CONFIG_TREE, DIGESTS), "utf8")).toBe(CONFIG_DIGEST_TEXT);
  });

  it("refuses a symlink in the tree (both modes)", () => {
    const dir = copy();
    symlinkSync(join(dir, TREE, "catalog.json"), join(dir, TREE, "fixtures/link.json"));
    expect(runScript("fixtures-digest.mjs", ["--check", dir]).code).toBe(1);
    expect(runScript("fixtures-digest.mjs", [dir]).code).toBe(1);
  });

  it("refuses a symlink in the config tree (both modes), naming that tree", () => {
    const dir = copy();
    symlinkSync(join(dir, CONFIG_TREE, "payload.schema.json"), join(dir, CONFIG_TREE, "fixtures/link.json"));
    const r = runScript("fixtures-digest.mjs", ["--check", dir]);
    expect(r.code).toBe(1);
    expect(r.output).toContain(`${CONFIG_TREE}/fixtures/link.json: not a regular file`);
    expect(runScript("fixtures-digest.mjs", [dir]).code).toBe(1);
  });

  it("findings name paths and line numbers, never file contents", () => {
    const findings = checkDigests(DIGEST_TEXT.replace(/^[0-9a-f]{64}/, "0".repeat(64)), entries(ROOT));
    expect(findings).toEqual([".gitattributes: changed (sha256 differs from DIGESTS.txt)"]);
  });
});

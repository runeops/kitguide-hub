import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { checkTokens, parseDigest } from "../../scripts/check-tokens.mjs";
import { ROOT, runScriptAsync, tempDir } from "../helpers.ts";

const CSS = readFileSync(join(ROOT, "web/tokens.css"));
const DIGEST = readFileSync(join(ROOT, "web/TOKENS.sha256"), "utf8");
const HEX = parseDigest(DIGEST) ?? "";
const cssText = CSS.toString("utf8");

/** Writes whichever of web/tokens.css and web/TOKENS.sha256 are given under a temp root. */
function root(css: string | Buffer | null, digest: string | null): string {
  const dir = tempDir();
  mkdirSync(join(dir, "web"));
  if (css !== null) writeFileSync(join(dir, "web/tokens.css"), css);
  if (digest !== null) writeFileSync(join(dir, "web/TOKENS.sha256"), digest);
  return dir;
}

const BAD: Array<[string, string, string]> = [
  ["edited copy", cssText.replace("--bg:", "--bg-edited:"), DIGEST],
  ["appended copy", cssText + "/* edit */\n", DIGEST],
  ["CRLF copy", cssText.replace(/\n/g, "\r\n"), DIGEST],
  ["digest for another file", cssText, DIGEST.replace(HEX, "0".repeat(64))],
  ["digest empty", cssText, ""],
  ["digest short", cssText, DIGEST.replace(HEX, HEX.slice(0, 63))],
  ["digest uppercase", cssText, DIGEST.replace(HEX, HEX.toUpperCase())],
  ["digest wrong path", cssText, DIGEST.replace("web/tokens.css", "tokens.css")],
  ["digest one space", cssText, DIGEST.replace("  ", " ")],
  ["digest CRLF", cssText, DIGEST.replace("\n", "\r\n")],
  ["digest extra line", cssText, DIGEST + DIGEST],
  ["digest leading space", cssText, " " + DIGEST],
];

describe("check-tokens", () => {
  it("the repo copy matches web/TOKENS.sha256, one sha256sum-format line", { timeout: 0 }, async () => {
    expect(DIGEST).toMatch(/^[0-9a-f]{64} {2}web\/tokens\.css\n$/);
    expect(checkTokens(CSS, DIGEST)).toEqual([]);
    expect((await runScriptAsync("check-tokens.mjs")).code).toBe(0);
  });

  it("CLI exits 0 on a matching copy in a temp root", { timeout: 0 }, async () => {
    expect((await runScriptAsync("check-tokens.mjs", [root(CSS, DIGEST)])).code).toBe(0);
  });

  it.each(BAD)("flags %s, and the CLI exits 1", { timeout: 0 }, async (_name, css, digest) => {
    expect(css !== cssText || digest !== DIGEST).toBe(true); // the mutation really changed something
    expect(checkTokens(Buffer.from(css), digest).length).toBeGreaterThan(0);
    expect((await runScriptAsync("check-tokens.mjs", [root(css, digest)])).code).toBe(1);
  });

  it("CLI exits 1 when the digest file is missing", { timeout: 0 }, async () => {
    expect((await runScriptAsync("check-tokens.mjs", [root(CSS, null)])).code).toBe(1);
  });

  it("CLI exits 1 when tokens.css is missing", { timeout: 0 }, async () => {
    expect((await runScriptAsync("check-tokens.mjs", [root(null, DIGEST)])).code).toBe(1);
  });

  it(".gitattributes keeps both pinned files out of line-ending conversion", () => {
    const attrs = readFileSync(join(ROOT, ".gitattributes"), "utf8").split("\n");
    expect(attrs).toContain("docs/KITGUIDE.md -text");
    expect(attrs).toContain("web/tokens.css -text");
  });
});

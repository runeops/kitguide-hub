import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { checkPin } from "../../scripts/check-kitguide-pin.mjs";
import { ROOT, runScriptAsync, tempDir } from "../helpers.ts";

const DOC = readFileSync(join(ROOT, "docs/KITGUIDE.md"));
const PIN = readFileSync(join(ROOT, "docs/KITGUIDE.pin"), "utf8");
const SHA = /^sha=(.*)$/m.exec(PIN)?.[1] ?? "";
const OTHER_SHA = "1".repeat(40);
const docText = DOC.toString("utf8");
const nl = docText.indexOf("\n");

/** Writes docs/KITGUIDE.md and docs/KITGUIDE.pin under a temp root. */
function root(doc: string | Buffer, pin: string): string {
  const dir = tempDir();
  mkdirSync(join(dir, "docs"));
  writeFileSync(join(dir, "docs/KITGUIDE.md"), doc);
  writeFileSync(join(dir, "docs/KITGUIDE.pin"), pin);
  return dir;
}

const BAD: Array<[string, string, string]> = [
  ["header missing", docText.slice(nl + 1), PIN],
  ["header sha older than pin", docText.replace(SHA, OTHER_SHA), PIN],
  ["header repo differs", docText.replace("runeops/kitguide-data:", "someone/fork:"), PIN],
  ["body edited without re-pin", docText + "edit\n", PIN],
  ["CRLF header", docText.replace("\n", "\r\n"), PIN],
  ["pin sha bumped without the copy", docText, PIN.replace(SHA, OTHER_SHA)],
  ["pin sha256 missing", docText, PIN.replace(/^sha256=.*$/m, "")],
  ["pin sha short", docText, PIN.replace(SHA, SHA.slice(0, 7))],
  ["pin unknown key", docText, PIN + "branch=main\n"],
  ["pin duplicate key", docText, PIN + `sha=${SHA}\n`],
  ["pin malformed line", docText, PIN + "sha: nope\n"],
  ["pin empty", docText, ""],
];

describe("check-kitguide-pin", () => {
  it("the repo copy matches its pin and the agreed source digest", { timeout: 0 }, async () => {
    expect(checkPin(DOC, PIN)).toEqual([]);
    expect(PIN).toContain("sha256=70f12e912950de76ff302ea8629b8f39a75f8e66f1da7ef8947c37b11b2b992f");
    expect(PIN).toContain("sha=30130dbf4423a81f67ccd84dad4d7b22ecfb9b0d");
    expect((await runScriptAsync("check-kitguide-pin.mjs")).code).toBe(0);
  });

  it("CLI exits 0 on a good copy in a temp root", { timeout: 0 }, async () => {
    expect((await runScriptAsync("check-kitguide-pin.mjs", [root(DOC, PIN)])).code).toBe(0);
  });

  it.each(BAD)("flags %s, and the CLI exits 1", { timeout: 0 }, async (_name, doc, pin) => {
    expect(checkPin(Buffer.from(doc), pin).length).toBeGreaterThan(0);
    expect((await runScriptAsync("check-kitguide-pin.mjs", [root(doc, pin)])).code).toBe(1);
  });

  it("CLI exits 1 when a file is missing", { timeout: 0 }, async () => {
    expect((await runScriptAsync("check-kitguide-pin.mjs", [tempDir()])).code).toBe(1);
  });
});

import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { RULES, scanText } from "../../scripts/secret-scan.mjs";
import { randomAlnum, runScriptAsync, tempDir } from "../helpers.ts";

const UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

// Every planted value is assembled at run time; no matching literal exists in the repo.
// Each case: [rule, line to plant, the secret part that must never be printed].
function plants(): Array<[string, string, string]> {
  const gh = "gh" + "p_" + randomAlnum(36);
  const aws = "AK" + "IA" + randomAlnum(16, UPPER);
  const discord = "M" + randomAlnum(25) + "." + randomAlnum(6) + "." + randomAlnum(38);
  const slack = "xo" + "xb-" + randomAlnum(12) + "-" + randomAlnum(24);
  const cf = randomAlnum(40);
  const generic = randomAlnum(24);
  const pemBody = randomAlnum(64);
  return [
    ["private-key", "-----BEGIN " + "RSA PRIVATE" + " KEY-----\n" + pemBody, pemBody],
    ["github-token", `token: ${gh}`, gh],
    ["aws-access-key", `id ${aws}`, aws],
    ["discord-bot-token", `bot ${discord}`, discord],
    ["slack-token", `hook ${slack}`, slack],
    ["cloudflare-api-token", "CLOUDFLARE_API" + "_TOKEN=" + cf, cf],
    ["generic-secret", "pass" + 'word = "' + generic + '"', generic],
  ];
}

describe("secret-scan", () => {
  it("has a rule for every planted kind", () => {
    expect(RULES.map(([name]) => name).sort()).toEqual(plants().map(([rule]) => rule).sort());
  });

  it.each(plants())("scanText flags %s on the right line", (rule, line) => {
    expect(scanText(`clean line\n${line}\n`, "f.txt")).toContainEqual({ file: "f.txt", line: 2, rule });
  });

  it("CLI exits 1 on each planted value, names file:line, never prints the value", { timeout: 0 }, async () => {
    for (const [rule, line, value] of plants()) {
      const dir = tempDir();
      mkdirSync(join(dir, "sub"));
      writeFileSync(join(dir, "sub", "planted.txt"), `ok\n${line}\n`);
      const { code, output } = await runScriptAsync("secret-scan.mjs", [dir]);
      expect(code, rule).toBe(1);
      expect(output).toContain(`${join("sub", "planted.txt")}:2: ${rule}`);
      expect(output).not.toContain(value);
      expect(output).not.toContain(value.slice(0, 12));
    }
  });

  it("CLI exits 0 on a clean dir", { timeout: 0 }, async () => {
    const dir = tempDir();
    writeFileSync(join(dir, "readme.md"), "token = short\npassword: see the runbook\n");
    expect((await runScriptAsync("secret-scan.mjs", [dir])).code).toBe(0);
  });

  it("CLI exits 1 on error (missing dir)", { timeout: 0 }, async () => {
    expect((await runScriptAsync("secret-scan.mjs", [join(tempDir(), "missing")])).code).toBe(1);
  });

  it("the repo itself is clean (git-tracked files)", { timeout: 0 }, async () => {
    const { code, output } = await runScriptAsync("secret-scan.mjs");
    expect(output).toMatch(/files clean/);
    expect(code).toBe(0);
  });
});

// docs/runbook.md section 15 (the operator's H-11 rehearsal), docs/rehearsal-evidence.md and the MODULE line (Hub split S7): documents only. Reads the docs and three scripts; imports only EXIT, PHASES and scanText; runs no script, no fetch.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { EXIT as BOOT } from "../../scripts/bootstrap-guild.mjs";
import { EXIT as CLIENT, PHASES } from "../../scripts/rehearsal-client.mjs";
import { EXIT as REPLAY } from "../../scripts/restore-replay.mjs";
import { scanText } from "../../scripts/secret-scan.mjs";
import { ROOT } from "../helpers.ts";
const read = (f: string) => readFileSync(join(ROOT, f), "utf8").replaceAll("\r\n", "\n");
const [runbook, sheet, module] = [read("docs/runbook.md"), read("docs/rehearsal-evidence.md"), read("docs/MODULE.md").trimEnd().split("\n")];
const [h14 = -1, h15 = -1] = ["\n## 14. What is not here\n", "\n## 15. H-11 rehearsal (operator)\n"].map((h) => runbook.indexOf(h));
const next = h15 > 0 ? runbook.indexOf("\n## ", h15 + 1) : -1; // E4: section 15 ends at the next "\n## " heading (section 16)
const [sec, SCRIPTS] = [h14 > 0 && h15 > h14 && next > h15 ? runbook.slice(h15, next) : "", ["scripts/bootstrap-guild.mjs", "scripts/rehearsal-client.mjs", "scripts/restore-replay.mjs"]];
describe("runbook section 15 (H-11 rehearsal), the evidence sheet and the MODULE line", () => {
  it("A, B, C: section 15 is followed only by section 16, once, after section 14 (whose first bullet points to it); it names only scripts, flags, phases and exit codes that exist", () => {
    const bullet = runbook.slice(h14).split("\n").find((l) => l.startsWith("- ")) ?? "";
    expect([runbook.match(/^## 15\. /gm)?.length, runbook.slice(next).startsWith("\n## 16. Battle.net client (the operator)\n") && !runbook.slice(next + 1).includes("\n## "), bullet.includes("H-11") && bullet.includes("section 15"), [...new Set(sec.match(/scripts\/[\w-]+\.mjs/g))].sort()]).toEqual([1, true, true, SCRIPTS]);
    const [src, codes] = [SCRIPTS.map(read).join("\n"), new Set<number>([BOOT, CLIENT, REPLAY].flatMap((e) => Object.values(e)))];
    for (const f of new Set(sec.match(/--[a-z][a-z-]*/g))) expect([f, src.includes(`"${f}"`)]).toEqual([f, true]);
    for (const [, p] of sec.matchAll(/--phase (\w+)/g)) expect([p, Object.hasOwn(PHASES, p ?? "")]).toEqual([p, true]);
    for (const [, c] of sec.matchAll(/\bexit `(\d+)`/gi)) expect([c, codes.has(Number(c))]).toEqual([c, true]);
    expect([BOOT.existing, CLIENT.ok, REPLAY.reopen, REPLAY.keepClosed, REPLAY.keyMismatch]).toEqual([2, 0, 0, 3, 5]);
    for (const s of ["exit `2`", "exit `3`: keep the hub closed", "exit `5`: stop and ask", "one shot", "fresh rehearsal hub", "15 minutes", "10 minutes", "29", "22", "fresh codes", "manual and unverified",
      "unverified until", "https://<hub-host>/v1/login/begin?guild_id=<guild-id>", "--allow-additional-guild", "--persist-root <persist-root> --hub closed --check-only", "rule 18"]) expect([s, sec.includes(s)]).toEqual([s, true]);
  });
  it("D, E: section 15 has no wrangler word and a clean secret scan; the sheet is blank (only ____ in its value cells), names section 15 and is copied outside the repository", () => {
    expect([/wrangler/i.test(sec), scanText(sec, "docs/runbook.md"), scanText(sheet, "docs/rehearsal-evidence.md"), sheet.includes("section 15"), sheet.includes("outside the repository")]).toEqual([false, [], [], true, true]);
    const rows = sheet.split("\n").filter((l) => l.startsWith("|") && !/^\|[\s|:-]*\|$/.test(l) && !l.startsWith("| # |"));
    expect([rows.length > 0, rows.filter((l) => !/^\| [^|]+ \| ____ \|$|^\| \d+ \| [^|]+ \| ____ \| ____ \|$/.test(l)), sheet.trimEnd().endsWith(": ____")]).toEqual([true, [], true]);
    for (const re of [/\d{17,}/, /\b[0-9a-f]{32,}\b/i, /[\w.+-]+@[\w-]+\.\w+/, /https?:\/\//, /(^|[\s`(])(\/[\w.-]+){2,}|~\/|\b[A-Za-z]:\\/]) expect([String(re), sheet.match(re)]).toEqual([String(re), null]);
  });
  it("F: one MODULE line for this slice, after the tenancy-forget line and before the restore-replay entry, which stays last; it ends No rule changed.", () => {
    const at = (p: string) => module.flatMap((l, i) => (l.startsWith(p) ? [i] : []));
    const [mine = [], prev = [], last = []] = ["- 2026-12-11 (hub-h-rehearsal-runbook; docs only): ", "- 2026-12-11 (hub-h-rehearsal-tenancy-forget): ", "- 2026-12-09 (hub-h-restore-replay-entry): "].map(at);
    expect([mine.length, (prev[0] ?? 1e9) < (mine[0] ?? -1), (mine[0] ?? 1e9) < (last[0] ?? -1), last[0] === module.length - 1, module[mine[0] ?? -1]?.endsWith("No rule changed.")]).toEqual([1, true, true, true, true]);
  });
});

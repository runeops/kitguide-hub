// docs/runbook.md section 13, the operator's Discord application setup checklist (Hub split S2; Lead Q5 a, Q-D2..Q-D6): names only; reads files, runs nothing.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { scanText } from "../../scripts/secret-scan.mjs";
import { ROOT } from "../helpers.ts";

const read = (f: string) => readFileSync(join(ROOT, f), "utf8");
const [doc, env, module] = [read("docs/runbook.md").replaceAll("\r\n", "\n"), read("src/env.ts"), read("docs/MODULE.md").trimEnd().split(/\r?\n/)];
const [h12 = -1, h13 = -1, h14 = -1] = ["\n## 12. ", "\n## 13. Discord application setup (the operator)\n", "\n## 14. What is not here\n"].map((h) => doc.indexOf(h));
const [sec, step] = [doc.slice(h13, h14), (n: number) => doc.slice(h13, h14).search(new RegExp(`^${n}\\. `, "m"))] as const;
const NAMES = ["DISCORD_CLIENT_ID", "DISCORD_CLIENT_SECRET", "DISCORD_REDIRECT_URI", "DISCORD_PUBLIC_KEY", "KIT_HUB_GUILD_ID", "KIT_DISCORD_GUILD_ID"];
describe("docs/runbook.md section 13: Discord application setup (the operator)", () => {
  it("sits after section 12 and directly before the renumbered section 14, outside section 6", () => {
    expect([h12 > 0, h12 < h13, h13 < h14, doc.match(/^## 13\. /gm)?.length, doc.includes("## 13. What is not here")]).toEqual([true, true, true, 1, false]);
    expect(doc.slice(doc.indexOf("## 6. "), doc.indexOf("## 7. "))).not.toContain("Discord application setup");
  });
  it.each(NAMES)("names the Worker secret %s, which src/env.ts declares", (n) => expect([sec.includes(`\`${n}\``), env.includes(`readonly ${n}?: string;`)]).toEqual([true, true]));
  it.each(["https://<hub-host>/v1/oauth/callback", "https://<hub-host>/discord/interactions", "`identify`", "`role_connections.write` is only for linked roles", "`applications.commands`", "no bot permissions",
    "one test Discord guild", "`guildId`", "`docs/privacy-note.md`", "`web/consent/index.html`", "Names only", "unverified", "H-11", "rule 18", "rule 14", "Only the operator does this",
    "npx wrangler@4.171.1 secret put <NAME> --config wrangler.deploy.jsonc", "at wrangler's prompt, never on a command line", "not-available reply", "their own data", "section 6"])("states %s", (s) => expect(sec).toContain(s));
  it("steps 1 to 8 ascend; the public key and a deploy come before the endpoint; registration (dry run, then --send) and the smoke check are the last two", () => {
    const at = [1, 2, 3, 4, 5, 6, 7, 8].map(step);
    expect([at.every((v, i) => v > 0 && (i === 0 || v > (at[i - 1] ?? 0))), step(9), sec.match(/^\d+\. /gm)?.length]).toEqual([true, -1, 8]);
    const five = sec.slice(step(5), step(6));
    expect([five.indexOf("`DISCORD_PUBLIC_KEY`") < five.indexOf("deploy"), five.indexOf("deploy") < five.indexOf("/discord/interactions")]).toEqual([true, true]);
    const [seven, eight] = [sec.slice(step(7), step(8)), sec.slice(step(8))];
    expect([sec.indexOf("--send") > step(7), seven.indexOf("dry run") > 0 && seven.indexOf("dry run") < seven.indexOf("`--send`"), seven.includes("Only the operator runs `--send`, by hand; CI, the tests, bots and the pipeline never run it")]).toEqual([true, true, true]);
    expect([eight.includes("/kit"), eight.includes("not enrolled"), eight.includes("shares")]).toEqual([true, true, true]);
  });
  it("is honest about the deployed guild: step 1 says it exists only after the operator applies the emitted file, never from the local path; steps 4 and 8 no longer wait on persisted-emit; the not-enrolled check stays live", () => { const [one, four, eight] = [sec.slice(step(1), step(2)), sec.slice(step(4), step(5)), sec.slice(step(8))];
    expect([one.includes("the guild exists in the deployed hub only after the operator applies the file `--emit-sql` wrote (section 6)"), one.includes("the local `--persist-root` path never creates it there"), four.includes("`guildId` from step 1 (it exists in the deployed hub once step 1 is done)"), /not yet in the deployed hub|blocked until|persisted-emit lands/.test(sec), eight.includes("not enrolled gets the one not-available reply"), eight.includes("The enrolled check needs the applied file from step 1: an enrolled caller who shares gets the reply with their own data"), module.find((l) => l.includes("(hub-h-discord-setup-runbook;"))?.includes("enrolled-caller check is blocked until persisted-emit lands")]).toEqual([true, true, true, false, true, true, true]);
  });
  it("holds no value: no 17+ digit run, no 32+ hex run, only the <hub-host> and <NAME> placeholders, no 'hidden' claim, nothing the secret scan matches", () => {
    expect([sec.match(/\d{17,}/g), sec.match(/[0-9a-f]{32,}/gi), [...new Set(sec.match(/<[^>\s]+>/g))].sort(), /hidden/i.test(sec), scanText(sec, "docs/runbook.md")]).toEqual([null, null, ["<NAME>", "<hub-host>"], false, []]);
  });
  it("the stale pointers are gone: section 5 points to section 13; the last section no longer lists the Discord application", () => {
    expect([doc.includes("which is not in this runbook (section 13)"), doc.includes("The Discord application and its secrets."), doc.includes("belong to the Discord application; its setup is section 13.")]).toEqual([false, false, true]);
  });
  it("docs/MODULE.md gains exactly one Changes line, above the restore-replay entry, which stays last, after the kit-register line", () => {
    const mine = module.flatMap((l, i) => (/^- 2026-12-\d\d \(hub-h-discord-setup-runbook; docs only\): .*section 13/.test(l) ? [i] : []));
    expect([mine.length, module.findIndex((l) => l.includes("(hub-h-kit-register-script)")) < (mine[0] ?? -1), (mine[0] ?? Infinity) < module.length - 1, /^- 2026-12-09 \(hub-h-restore-replay-entry\): /.test(module.at(-1) ?? "")]).toEqual([1, true, true, true]);
  });
});

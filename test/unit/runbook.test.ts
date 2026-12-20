// H-10b: docs/runbook.md is a document; the operator runs every command by hand (Lead Q2 a, Q3 a, Q4 a). Its facts are required phrases;
// every wrangler command (a line in a ``` fence or an `inline span`, split at pipes) is the pinned npx one; no id, path, email, host or secret.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { scanText } from "../../scripts/secret-scan.mjs";
import { ROOT } from "../helpers.ts";

const [WRANGLER, doc] = ["npx wrangler@4.171.1", readFileSync(join(ROOT, "docs/runbook.md"), "utf8")];
const lines = doc.split(/\r?\n/);
const fence = (l: string) => l.trimStart().startsWith("```");
const runs = lines.flatMap((l, i) => (lines.slice(0, i).filter(fence).length % 2 && !fence(l) ? [l.trim()] : [...l.matchAll(/`([^`]+)`/g)].map((m) => m[1] ?? "")))
  .flatMap((c) => c.split("|").map((s) => s.trim())).filter((c) => /(^|\s)(npx\s+)?wrangler(@\S*)?(\s|$)/.test(c));

describe("docs/runbook.md (H-10b)", () => {
  it.each(["dry-run", "sha256sum", "never restore", "forget_log", "replay forgets", "verifier", "kill-switch", "updater key", "no operator entry point", "HUB_UPLOAD_FREEZE:off",
    "HUB_UPLOAD_FREEZE:on", "<account-id>", "<members-db-id>", "<forget-log-db-id>", "<hub-host>", "<rfc3339-time>", "<bundle-dir>", "<version-id>", "unverified", "H-11",
    "signed offline export", "wrangler.deploy.jsonc", "migrations_dir", "00:00 UTC", "docs/budget.md", "restoreReplay", "reopenCheck", "canReopen"])("states %s", (phrase) => {
    expect(doc.toLowerCase()).toContain(phrase.toLowerCase());
    expect(doc).toMatch(/7-day|7 days/i);
  });

  it(`every command that runs wrangler starts with ${WRANGLER}; the operator's commands are all there; none time-travels forget_log`, () => {
    expect(runs.filter((c) => c !== WRANGLER && !c.startsWith(`${WRANGLER} `))).toEqual([]);
    expect(doc.match(/wrangler@[\w.]*/g)?.every((v) => v === "wrangler@4.171.1")).toBe(true);
    for (const sub of ["deploy --dry-run --outdir <bundle-dir>", "login", "d1 create", "d1 migrations apply members --remote", "d1 migrations apply forget_log --remote", "d1 migrations list",
      "secret put", "deploy --config wrangler.deploy.jsonc --var HUB_UPLOAD_FREEZE:on", "rollback", "d1 time-travel info members", "d1 time-travel restore members"]) expect([sub, runs.some((c) => c.startsWith(`${WRANGLER} ${sub}`))]).toEqual([sub, true]);
    expect(runs.filter((c) => / forget_log| kitguide-hub-forget-log/.test(c) && /time-travel|export/.test(c))).toEqual([]);
    expect([lines.findIndex((l) => /^#{2,4} .*close the hub/i.test(l)), lines.findIndex((l) => /time-travel|wrangler\S* .*restore/i.test(l))]).toSatisfy(([close, restore]: [number, number]) => close > -1 && close < restore); // review-1
  });

  it.each<[string, RegExp]>([
    ["a UUID", /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/i], ["a 32-hex string", /\b[0-9a-f]{32,}\b/i], ["a workers.dev name that is not a <placeholder>", /[\w-]\.workers\.dev/i],
    ["a home or workspace path", /\/home\/|\/Users\/|~\/|\/work[s]pace/], ["a Windows drive path", /\b[A-Za-z]:\\/], ["an email address", /[\w.+-]+@[\w-]+(\.[\w-]+)*\.[A-Za-z]{2,}\b/],
    ["an account or database id with a value that is not a <placeholder>", /(account|database)_id"?\s*[:=]\s*"?(?!<[a-z-]+>)[^\s"]/], ["a line that sets an API token", /(api[_-]?token|CLOUDFLARE_[A-Z_]*TOKEN|CF_[A-Z_]*TOKEN)\s*[:=]/i],
  ])("contains no %s, and nothing the secret scan's detectors match", (_what, re) => {
    expect(lines.filter((l) => re.test(l))).toEqual([]);
    expect(scanText(doc, "docs/runbook.md")).toEqual([]);
  });

  // E3 (V12 hub-v-disclosure-runbook; Lead ruling 2026-12-20 3:48 PM CT): section 16, the operator's Battle.net client (plan 3.12).
  const h16 = doc.indexOf("\n## 16. Battle.net client (the operator)\n");
  const s16 = h16 > 0 ? doc.slice(h16 + 1) : "";
  it("section 16 Battle.net client (the operator) is once, after section 15, last; switch-off and rotation run the pinned wrangler", () => {
    expect([doc.match(/^## 16\. /gm)?.length, doc.indexOf("\n## 15. ") > 0 && doc.indexOf("\n## 15. ") < h16, s16.includes("\n## "), runs.some((c) => c.startsWith(`${WRANGLER} secret delete `))]).toEqual([1, true, false, true]);
  });
  it.each(["Battle.net client (the operator)", "Create New Client", "https://<hub-host>/v1/verify/bnet/callback", "Service URL", "`BNET_CLIENT_ID`", "`BNET_CLIENT_SECRET`", "`BNET_REDIRECT_URI`",
    "at wrangler's prompt, never on a command line", "secret put", "secret delete", "503 hub_not_configured", "with an expiry for the old one", "let the old one lapse", "delete the client in the portal",
    "authenticator", "Developer API Terms", "Live check", "counts only", "Calendar", "rule 18"])("section 16 states %s", (s) => {
    expect(s16).toContain(s);
  });
});

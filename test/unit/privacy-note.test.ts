// H-07c: docs/privacy-note.md and docs/restore-policy.md carry the facts MODULE rule 12, D-025 and RULINGS #3, #4 and
// #5 require (the HTML page is H-09's). Each fact is a required substring: deleting or rewording one away fails here.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { ROOT } from "../helpers.ts";

const note = readFileSync(join(ROOT, "docs/privacy-note.md"), "utf8");
const policy = readFileSync(join(ROOT, "docs/restore-policy.md"), "utf8");

describe("docs/privacy-note.md", () => {
  it.each<[string, string]>([
    ["the 7-day Time Travel window", "7-day Time Travel window"],
    ["forgotten rows can return from a backup until replay", "Forgotten rows can return from a backup until replay."],
    ["no claim that backups are erased", "Kitguide does not claim that backups are erased."],
    ["Kitguide cannot recall copies already posted to Discord (board posts or DMs)", "Kitguide cannot recall copies already posted to Discord (board posts or DMs)."],
    ["the raw Discord ID and linked-role connection, encrypted at rest", "the hub stores your raw Discord ID and your linked-role connection. Both are encrypted at rest."],
    ["forget deletes them", "including your encrypted Discord ID and your linked-role connection. Forget deletes them."],
    ["each contact kind is a separate opt-in with a one-step stop", "is a separate opt-in, and each has a one-step stop"],
    ["no unsolicited DM", "never sends you an unsolicited DM"],
    ["the operator can read the database", "The operator can read the database."],
    ["a restore is followed by replaying forgets before reopen", "A member-database restore is followed by replaying forgets before reopen"],
    ["reopen only when the verifier is clean", "reopens the hub only when the verifier is clean"],
    ["30 days after the last successful upload or heartbeat", "30 days after your last successful upload or heartbeat"],
    ["turning a group off deletes that group's data at once", "that group's data is deleted at once"],
    ["a receipt with no member data", "a receipt that holds no member data"],
    // H-07c review 1 Medium 2: the forget log's retention, stated beside the 30-day marker.
    ["the forget log keeps keyed hashes of the guild and member, never raw ids", "the append-only forget log keeps keyed hashes of your guild and of you (never your raw IDs or your Discord ID)"],
    ["the forget log has no expiry, so forgets can be replayed after a restore", "with no expiry, so the forget can be applied again after a restore"],
  ])("states %s", (_fact, text) => {
    expect(note).toContain(text);
  });
});

describe("docs/restore-policy.md (RULINGS #5)", () => {
  it.each<[string, string]>([
    ["Nathan may restore the member D1 only", "Nathan may restore the member D1 only."],
    ["never Time-Travel-restore forget_log", "Never Time-Travel-restore `forget_log`."],
    ["replay forgets after a restore", "Replay forgets from `forget_log`."],
    ["the signed offline export fallback", "replay from Nathan's signed offline export instead"],
    ["run the verifier", "Run the verifier."],
    ["no reopen in the gap", "Do not reopen in the gap where forgotten rows have reappeared"],
    // Kitguide Lead ruling 2026-12-06 2:38 PM CT: H-07c keeps the 15-minute grace on every path.
    ["the hub stays closed until every forget is applied and verified", "Keep the hub closed from the restore until every forget is applied and verified."],
    ["restore-replay always runs before reopen", "Restore-replay always runs before reopen."],
    ["an orphan requested is applied only once older than the 15-minute grace", "every orphan `requested` (no later `completed`) once it is older than the 15-minute grace window"],
    ["restore-replay uses the same 15-minute grace as the live cron", "Restore-replay uses the same 15-minute grace window as the live cron sweep"],
    ["the 15-minute grace window", "older than the 15-minute grace window"],
    ["reopen only on canReopen", "Reopen only when restore-replay reports `canReopen`: every forget applied and verified."],
  ])("states %s", (_fact, text) => {
    expect(policy).toContain(text);
  });
});

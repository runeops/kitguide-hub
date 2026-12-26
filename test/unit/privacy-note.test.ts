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
    // The /kit line (Lead kit-proof ruling Q4; rulings 1a and 5b). Citations, trunk 32e0b17; oauth-callback.ts: trunk 88bb2c6 + hub-h-callback-wire:
    // hash-only lookup: discord/kit/kit.ts:114-115, src/db/queries.ts:128-131, src/db/columns.ts:173; test/discord/kit.test.ts:2-3.
    // stored at enroll, a later login only looks it up: src/routes/oauth-callback.ts:88-94 and :99-104,
    //   migrations/members/0005_oauth_callback.sql:17-20; raw ID only for linked roles: oauth-callback.ts:163-179.
    // caller-only reply (ephemeral, flags 64): discord/kit/kit.ts:28-29, :50-53; test/discord/kit.test.ts:160-172.
    // no posts: discord/index.ts:99-102, :107; test/discord/interactions.test.ts:32, :36-38 (fetch must stay uncalled).
    // writes nothing (SELECTs only): discord/kit/kit.ts:16; test/discord/kit.test.ts:366-392.
    // only your own sections: discord/kit/kit.ts:121, src/db/queries.ts:360-362; test/discord/kit.test.ts:320-325, :174-181.
    // not findable after forget: src/forget/manifest.ts:32-33; test/discord/kit.test.ts:347-362.
    ["/kit is a Discord feature that does not store the raw Discord ID", "/kit is a Discord feature, but it does not store your raw Discord ID."],
    ["/kit finds you only by a keyed hash stored at enroll", "It finds you only by a keyed hash of your Discord account, stored when you enroll through Discord."],
    ["/kit replies only to the caller, ephemerally", "/kit replies only to you, in a reply only you can see."],
    ["/kit posts nothing and writes nothing", "It does not post to the channel, writes nothing"],
    ["/kit shows only your own sections", "shows only your own shared sections, never anyone else's."],
    ["/kit cannot find you after a self-forget or removal", 'After "Leave and forget me" or an officer removal, /kit can no longer find you: its next reply is the same as for someone who never enrolled.'],
    // Fixup 1: the leading clause of a fact is pinned too, so swapping it away (the condition, the trigger) fails.
    ["the raw Discord ID is stored only if you turn on a Discord feature", "If you turn on a Discord feature, the hub stores your raw Discord ID"],
    ["self-forget deletes everything the hub holds about you", '"Leave and forget me" deletes everything the hub holds about you'],
    ["each Discord contact kind is its own opt-in", "Each Discord contact kind (board posts, linked roles, each kind of DM) is a separate opt-in"],
    ["your shared rows are kept for 30 days", "Your shared rows are kept for 30 days after"],
    ["any sharing group can be turned off at any time", "Turn a sharing group off at any time: that group's data is deleted at once."],
    // core.confirmation (Lead Q4 a, 2026-12-08). Citations, trunk 30f457d: shares catalog.json:244-247, :289 observed_at, :299 source (exporter's SavedVariables, read by the app), :309 confidence, formats/guildhub/v1/README.md:62; allowlist catalog.json description, docs/device-auth.md:171;
    // self, own reads: test/integration/me.test.ts:185, test/discord/kit.test.ts:439, test/unit/audience.test.ts:140; never the matrix: src/routes/read.ts:43-51, test/integration/guild-addons.test.ts:135, :251;
    // own group, refused whole: test/integration/upload.test.ts:321, consent-heartbeat.test.ts:91, :125; off/forget: migrations/members/0002_consent_drops_sections.sql:12-24, test/integration/forget-replay.test.ts:288. Each row pins whole sentences, so dropping any clause fails.
    ["core.confirmation is its own group and shares only the revision, its result, source (exporter's saved data), confidence and observed time", "A core revision confirmation (core.confirmation) is its own sharing group. It records only the published core revision number and whether that revision was observed in game or is still pending, with where it came from (the app reads it from the in-game exporter's saved data), how sure the app is and when it was observed."],
    ["core.confirmation holds only catalog fields", "It holds only the fields in the published field catalog for it: no character, account, path, digest, publisher or free text."],
    ["core.confirmation is for you only, on your own reads", "Your core revision confirmation is for you only (catalog audience `self`). Only you see it, on your own reads: your own GET /v1/me and your own Discord /kit."],
    ["core.confirmation is never seen by other members, the guild matrix or a guild view", "Other members never see it, and it never appears in the guild addon matrix or any guild view, for any role, not even in your own row."],
    ["core.confirmation is its own group; an upload without it is refused whole", "Without your consent for that group, an upload that carries it is refused whole and nothing is written."],
    ["core.confirmation: group off and forget delete it", 'This includes your core revision confirmation: turning its sharing group off deletes it at once, and "Leave and forget me" deletes it with the rest of your data.'],
    // V12 hub-v-disclosure-runbook (E1; KG D-034; Lead rulings 2026-12-20 3:48 and 3:54 PM CT): the optional Battle.net verify, (a) to (h).
    ["the lead is kept and the Battle.net verify is the one exception", 'You see the exact data in the app before anything is sent. The one exception is the optional Battle.net verify, described under "Verify with Battle.net (optional)" below. Nothing is collected from other PCs or from the game.'],
    ["(a) the character list is read from Blizzard once, on an explicit click", 'If you choose "Verify with Battle.net" in the app, the hub reads your World of Warcraft character list from Blizzard once, on that explicit click, and at no other time.'],
    ["(b) only the matched names as one key, the flag and its date; US only, no region stored", "It keeps only the matched character's first name and surname, kept as one character key, the verified flag and its date. Only US characters can be verified, and no region is stored. A character you did not claim is never stored."],
    ["(c) no raw Blizzard profile data, nothing Blizzard-derived to AI", "No raw Blizzard profile data is stored: the rest of the list and any Battle.net token are dropped when that request ends. Nothing Blizzard-derived is sent to any AI."],
    ["(d) officers see unresolved claims by name", "Officers of your guild see your unresolved character claims (unverified or contested) by name, so they can approve or reject them."],
    ["(e) the dated badge has no 30-day expiry and ends by untick, Unlink or forget", 'The verified badge is dated and has no 30-day expiry: it stays until you untick that character, use Unlink, or use "Leave and forget me" (or an officer removes you).'],
    ["(f) Blizzard's own account settings revoke access", "You can revoke Kitguide's access in Blizzard's own account settings at any time."],
    ["(g) no BattleTag or Blizzard account id", "No BattleTag or Blizzard account id is requested or stored."],
    ["(h) the 7-day window is forget and restore replay; unlinks are not replayed", 'The 7-day backup window and restore replay apply as stated under "Backups": a forget, which deletes your character claims with the rest, is applied again after a restore. Unlink and unticking are not recorded in the forget log and are not replayed.'],
    ["the officers sentence points to the Battle.net section", 'Officers see only what the catalog marks for officers, and the unresolved character claims of the optional Battle.net verify (see "Verify with Battle.net (optional)" above).'],
  ])("states %s", (_fact, text) => {
    expect(note).toContain(text);
  });

  it("no longer says nothing is collected from Blizzard, and never says a region is stored (E1)", () => {
    expect(note).not.toContain("or from Blizzard");
    expect(note).not.toMatch(/(?<!no )region (us )?is stored|stores? (the |your )?region/i);
  });

  it("puts the /kit line directly after the Discord-feature line and says the hash is stored at enroll, not at log-in", () => {
    const lines = note.split(/\r?\n/);
    const discord = lines.findIndex((l) => l.startsWith("- If you turn on a Discord feature, the hub stores your raw Discord ID"));
    expect(discord).toBeGreaterThan(0);
    expect(lines[discord + 1]).toMatch(/^- Discord \/kit is a Discord feature/);
    expect(note).not.toMatch(/when you log in|made when you/i);
  });
});

describe("docs/restore-policy.md (RULINGS #5)", () => {
  it.each<[string, string]>([
    ["The owner may restore the member D1 only", "The owner may restore the member D1 only."],
    ["never Time-Travel-restore forget_log", "Never Time-Travel-restore `forget_log`."],
    ["replay forgets after a restore", "Replay forgets from `forget_log`."],
    ["the signed offline export fallback", "replay from the owner's signed offline export instead"],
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

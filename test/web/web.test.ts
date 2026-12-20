import { createHash } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { ROOT } from "../helpers.ts";

const WEB = join(ROOT, "web");
const files = readdirSync(WEB, { recursive: true, encoding: "utf8" }).filter((f) => /\.(html|css|js|svg)$/.test(f));
const read = (f: string) => readFileSync(join(WEB, f), "utf8");
const collapse = (s: string) => s.replace(/\s+/g, " ");
/** The page's text as a reader sees it: tags stripped, whitespace collapsed. */
const visible = (html: string) => collapse(html.replace(/<[^>]*>/g, " "));

describe("web", () => {
  it.each(files.filter((f) => f !== "tokens.css"))("%s has no raw color outside tokens.css", (f) => {
    expect(read(f)).not.toMatch(/#[0-9a-f]{3,8}\b|\b(rgba?|hsla?)\(/i);
  });

  it.each(files)("%s loads nothing from a CDN or third party", (f) => {
    const text = read(f);
    expect(text).not.toMatch(/(src|href)\s*=\s*["']?(https?:)?\/\//i);
    expect(text).not.toMatch(/@import\s+(url\()?["']?(https?:)?\/\//i);
    expect(text).not.toMatch(/tailwind|shadcn/i);
  });

  it("consent page publishes the privacy note: script-free, no inline style, CSP and tokens.css kept, no placeholder copy", () => {
    const html = read("consent/index.html");
    expect(html).not.toMatch(/<script|<style|\sstyle\s*=/i);
    expect(html).toContain('href="../tokens.css"');
    expect(html).toContain(`<meta http-equiv="Content-Security-Policy" content="default-src 'self'">`);
    expect(html).toMatch(/^<!doctype html>\s*<html lang="en">/);
    expect(html).toContain("Kitguide, a companion for World of Warcraft: Forever&reg;.");
    expect(visible(html)).not.toMatch(/placeholder/i);
    expect(visible(html)).not.toMatch(/when you log in/i);
  });

  // H-09 OAuth callback landing page (G1-SLICES H-09): served by src/web.ts at /oauth-callback/ (test/web/serve.test.ts). GET /v1/oauth/callback
  // answers JSON, or with Accept text/html the paired.html or error.html template below (hub-h-callback-wire; src/callback-page.ts).
  it("OAuth callback page: consent skeleton, script-free, return to the app, no guild or member records", () => {
    const html = read("oauth-callback/index.html");
    expect(html).not.toMatch(/<script|<style|\sstyle\s*=|<form|<iframe|(https?:)?\/\/|\?/i);
    expect(html).toMatch(/^<!doctype html>\s*<html lang="en">/);
    expect(html).toContain('<meta charset="utf-8">');
    expect(html).toContain('<meta name="viewport" content="width=device-width, initial-scale=1">');
    expect(html).toContain(`<meta http-equiv="Content-Security-Policy" content="default-src 'self'">`);
    expect(html).toContain('<link rel="stylesheet" href="../tokens.css">');
    expect(html).toContain("<h1>Kitguide hub</h1>");
    expect(html).toContain("<p>Kitguide, a companion for World of Warcraft: Forever&reg;. Kitguide is not affiliated with or endorsed by Blizzard Entertainment, Inc.</p>");
    const text = visible(html);
    for (const s of ["Discord sign-in", "return to the Kitguide app", "no guild or member records"]) expect(text).toContain(s);
    expect(text).not.toMatch(/pairing|member_id|placeholder|status|\d{17,20}/i);
  });

  // hub-h-callback-wire (Kitguide Lead ruling 2026-12-08 14:24 (Q3a)): the browser-mode templates of GET /v1/oauth/callback.
  it.each([["oauth-callback/paired.html", ["pairing_code", "ttl_minutes"]], ["oauth-callback/error.html", ["message", "error_code"]], ["oauth-callback/verified.html", ["matched_count", "contested_count", "unmatched_count", "matched_characters"]]])("%s: script-free, meta CSP, disclaimer, /tokens.css once, its placeholders only", (f, names) => {
    const html = read(f);
    expect(html).not.toMatch(/<script|<style|\sstyle\s*=|\son\w+\s*=|javascript:|<form|<iframe|<img|<object|<embed|<base|(https?:)?\/\//i);
    expect([/^<!doctype html>\s*<html lang="en">/.test(html), html.match(/<link\b[^>]*>/g), [...html.matchAll(/\{\{([^}]*)\}\}/g)].map((m) => m[1])]).toEqual([true, ['<link rel="stylesheet" href="/tokens.css">'], names]);
    expect(html).toContain(`<meta http-equiv="Content-Security-Policy" content="default-src 'self'">`);
    expect(html).toContain("<p>Kitguide, a companion for World of Warcraft: Forever&reg;. Kitguide is not affiliated with or endorsed by Blizzard Entertainment, Inc.</p>");
    expect(html.replace(/\{\{\w+\}\}/g, "")).not.toMatch(/[{}]/);
  });

  // Lead ruling 2a: fact-level parity between docs/privacy-note.md and the H-09 page. Kept verbatim with the
  // docs/privacy-note.md rows of test/unit/privacy-note.test.ts, the /kit rows included (their citations live there).
  it.each([
    "7-day Time Travel window",
    "Forgotten rows can return from a backup until replay.",
    "Kitguide does not claim that backups are erased.",
    "Kitguide cannot recall copies already posted to Discord (board posts or DMs).",
    "the hub stores your raw Discord ID and your linked-role connection. Both are encrypted at rest.",
    "including your encrypted Discord ID and your linked-role connection. Forget deletes them.",
    "is a separate opt-in, and each has a one-step stop",
    "never sends you an unsolicited DM",
    "The operator can read the database.",
    "A member-database restore is followed by replaying forgets before reopen",
    "reopens the hub only when the verifier is clean",
    "30 days after your last successful upload or heartbeat",
    "that group's data is deleted at once",
    "a receipt that holds no member data",
    "the append-only forget log keeps keyed hashes of your guild and of you (never your raw IDs or your Discord ID)",
    "with no expiry, so the forget can be applied again after a restore",
    "/kit is a Discord feature, but it does not store your raw Discord ID.",
    "It finds you only by a keyed hash of your Discord account, stored when you enroll through Discord.",
    "/kit replies only to you, in a reply only you can see.",
    "It does not post to the channel, writes nothing",
    "shows only your own shared sections, never anyone else's.",
    'After "Leave and forget me" or an officer removal, /kit can no longer find you: its next reply is the same as for someone who never enrolled.',
    "If you turn on a Discord feature, the hub stores your raw Discord ID",
    '"Leave and forget me" deletes everything the hub holds about you',
    "Each Discord contact kind (board posts, linked roles, each kind of DM) is a separate opt-in",
    "Your shared rows are kept for 30 days after",
    "Turn a sharing group off at any time: that group's data is deleted at once.",
    // core.confirmation rows, verbatim from test/unit/privacy-note.test.ts:54-59 (citations at :51-53).
    "A core revision confirmation (core.confirmation) is its own sharing group. It records only the published core revision number and whether that revision was observed in game or is still pending, with where it came from (the app reads it from the in-game exporter's saved data), how sure the app is and when it was observed.",
    "It holds only the fields in the published field catalog for it: no character, account, path, digest, publisher or free text.",
    "Your core revision confirmation is for you only (catalog audience `self`). Only you see it, on your own reads: your own GET /v1/me and your own Discord /kit.",
    "Other members never see it, and it never appears in the guild addon matrix or any guild view, for any role, not even in your own row.",
    "Without your consent for that group, an upload that carries it is refused whole and nothing is written.",
    'This includes your core revision confirmation: turning its sharing group off deletes it at once, and "Leave and forget me" deletes it with the rest of your data.',
    // Battle.net verify rows (E2), verbatim from test/unit/privacy-note.test.ts (V12 hub-v-disclosure-runbook, (a) to (h)).
    'You see the exact data in the app before anything is sent. The one exception is the optional Battle.net verify, described under "Verify with Battle.net (optional)" below. Nothing is collected from other PCs or from the game.',
    'If you choose "Verify with Battle.net" in the app, the hub reads your World of Warcraft character list from Blizzard once, on that explicit click, and at no other time.',
    "It keeps only the matched character's first name and surname, kept as one character key, the verified flag and its date. Only US characters can be verified, and no region is stored. A character you did not claim is never stored.",
    "No raw Blizzard profile data is stored: the rest of the list and any Battle.net token are dropped when that request ends. Nothing Blizzard-derived is sent to any AI.",
    "Officers of your guild see your unresolved character claims (unverified or contested) by name, so they can approve or reject them.",
    'The verified badge is dated and has no 30-day expiry: it stays until you untick that character, use Unlink, or use "Leave and forget me" (or an officer removes you).',
    "You can revoke Kitguide's access in Blizzard's own account settings at any time.",
    "No BattleTag or Blizzard account id is requested or stored.",
    'The 7-day backup window and restore replay apply as stated under "Backups": a forget, which deletes your character claims with the rest, is applied again after a restore. Unlink and unticking are not recorded in the forget log and are not replayed.',
    'Officers see only what the catalog marks for officers, and the unresolved character claims of the optional Battle.net verify (see "Verify with Battle.net (optional)" above).',
  ])("the privacy note and the consent page both state: %s", (fact) => {
    expect(collapse(readFileSync(join(ROOT, "docs/privacy-note.md"), "utf8"))).toContain(fact);
    expect(visible(read("consent/index.html"))).toContain(fact);
  });

  it("neither the privacy note nor the consent page keeps the stale Blizzard sentence (E2)", () => {
    for (const text of [collapse(readFileSync(join(ROOT, "docs/privacy-note.md"), "utf8")), visible(read("consent/index.html"))]) expect(text).not.toContain("or from Blizzard");
  });

  // Front-door design tokens: runeops/kitguide design/dist-tokens/tokens.css @ 7d47f4d, the same pin as the App.
  it("tokens.css is the pinned front-door file holding named custom properties only", () => {
    const css = read("tokens.css");
    expect(createHash("sha256").update(readFileSync(join(WEB, "tokens.css"))).digest("hex")).toBe("ec5f67ef312dac0495c9caf4da8ec8cae6090ac3311869b595a765dffc031fd5");
    expect(css).not.toMatch(/PLACEHOLDER|--kg-/);
    const declarations = css.replace(/\/\*[\s\S]*?\*\//g, "").match(/[\w-]+\s*:/g) ?? [];
    expect(declarations.length).toBeGreaterThan(0);
    for (const d of declarations) expect(d).toMatch(/^--/);
  });

  // miniflare is allowed only as the exact-pinned, test-only local D1 (H-03 packet decision 1).
  it("no Tailwind, shadcn, wrangler or vitest-pool-workers dependency; miniflare only as a pinned devDependency", () => {
    const lock = JSON.parse(readFileSync(join(ROOT, "package-lock.json"), "utf8")) as { packages: Record<string, unknown> };
    const names = Object.keys(lock.packages);
    expect(names.length).toBeGreaterThan(1);
    expect(names.filter((n) => /tailwind|shadcn|wrangler|vitest-pool-workers/i.test(n))).toEqual([]);
    const pkg = JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8")) as { dependencies?: object; devDependencies: Record<string, string> };
    expect(pkg.dependencies).toBeUndefined();
    expect(pkg.devDependencies.miniflare).toMatch(/^\d+\.\d+\.\d+$/);
  });
});

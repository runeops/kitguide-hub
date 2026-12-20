// hub-v-bnet-result-page (V6; KITGUIDE D-034 / Guild trust G1; Kitguide Lead rulings Q-V2 (a), Q-V10): the Battle.net verify result page
// and its fixed-message error page, src/callback-page.ts bnetResultPage / bnetErrorPage. No route mounts them yet (V7).
import { describe, expect, it } from "vitest";
import { BNET_GENERIC_MESSAGE, BNET_MESSAGES, bnetErrorPage, bnetResultPage, ERROR_MESSAGES } from "../../src/callback-page.ts";

const CSP = "default-src 'self'; script-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
const HEADERS = { "content-type": "text/html; charset=utf-8", "content-security-policy": CSP, "x-content-type-options": "nosniff", "referrer-policy": "no-referrer", "x-frame-options": "DENY", "cache-control": "no-store" };
const DISCLAIMER = "<p>Kitguide, a companion for World of Warcraft: Forever&reg;. Kitguide is not affiliated with or endorsed by Blizzard Entertainment, Inc.</p>";
const BNET_CODES = ["hub_not_configured", "oauth_denied", "oauth_state_invalid", "rate_limited", "bnet_unavailable", "bnet_scope_mismatch", "member_not_active", "member_suspended", "guild_frozen", "guild_closed"];
const DISCORD_CODES = ["oauth_state_invalid", "oauth_denied", "invite_invalid", "guild_frozen", "guild_closed", "not_enrolled", "member_suspended", "already_enrolled", "login_throttled", "discord_unavailable", "discord_scope_mismatch", "hub_not_configured"];
/** The escaping the page must apply, computed here independently: & < > " ' as numeric character references. */
const esc = (s: string) => s.replace(/[&<>"']/g, (c) => `&#${String(c.charCodeAt(0))};`);
const visible = (html: string) => html.replace(/<[^>]*>/g, " ").replace(/\s+/g, " ");
const page = (matched: readonly string[], contested = 0, unmatched = 0) => bnetResultPage({ matched, contested, unmatched });
const pre = (html: string) => /<pre>([\s\S]*?)<\/pre>/.exec(html)?.[1];
const HOSTILE = [`<script>alert(1)</script>&"'`, "$&", "$'", "$`", "$1", "{{matched_count}}", "{{matched_characters}}", "zorvik-plenth\n<b>x</b>", "é<ü>", "x".repeat(10_240)];

describe("bnetResultPage", () => {
  it("answers 200 with exactly the six page headers, the skeleton, the disclaimer and no script", async () => {
    const res = page(["zorvik-plenth"], 1, 2);
    const html = await res.text();
    expect([res.status, Object.fromEntries(res.headers)]).toEqual([200, HEADERS]);
    expect([/^<!doctype html>\s*<html lang="en">/.test(html), html.match(/<link\b[^>]*>/g), html.includes(DISCLAIMER)]).toEqual([true, ['<link rel="stylesheet" href="/tokens.css">'], true]);
    expect(html).not.toMatch(/<script|\{\{|\}\}|Discord/i);
  });

  it("lists the matched keys one per line, in order, inside <pre>; matched_count equals the list", async () => {
    const keys = ["zorvik-plenth", "aldra-quenmoor", "bexi-tarnwick"];
    const html = await page(keys, 3, 4).text();
    expect(pre(html)).toBe(keys.join("\n"));
    expect(visible(html)).toContain("Matched: 3. Waiting for an officer (contested): 3. Not listed on Battle.net: 4.");
  });

  it("an empty matched list renders None and a count of 0", async () => {
    const html = await page([], 0, 5).text();
    expect([pre(html), visible(html).includes("Matched: 0.")]).toEqual(["None", true]);
  });

  it("keeps only string keys: a reply-shaped object or other values in the list never reach the page", async () => {
    const matched = ["zorvik-plenth", { name: "<b>leak</b>", realm: "secret-realm" }, 7, null, "aldra-quenmoor"] as unknown as string[];
    const html = await page(matched).text();
    expect([pre(html), visible(html).includes("Matched: 2."), /leak|secret-realm|\[object/.test(html)]).toEqual(["zorvik-plenth\naldra-quenmoor", true, false]);
  });

  it.each(HOSTILE.map((v) => [v.length > 40 ? `${v.slice(0, 8)}… (${String(v.length)} chars)` : v, v]))("hostile key %j is escaped once and never re-expanded", async (_label, v) => {
    const html = await page([v]).text();
    expect(html).toBe((await page(["SENTINEL"]).text()).split("SENTINEL").join(esc(v)));
    expect([pre(html), visible(html).includes("Matched: 1.")]).toEqual([esc(v), true]);
    expect(html).not.toMatch(/<script|<b>/i);
  });

  it.each([-1, 1.5, Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY, 2 ** 53, -(2 ** 53)])("count %s renders 0", async (n) => {
    expect(visible(await page(["zorvik-plenth"], n, n).text())).toContain("Matched: 1. Waiting for an officer (contested): 0. Not listed on Battle.net: 0.");
  });

  it("valid counts render as decimal text, -0 as 0, the safe maximum in full", async () => {
    expect(visible(await page([], 7, Number.MAX_SAFE_INTEGER).text())).toContain(`(contested): 7. Not listed on Battle.net: ${String(Number.MAX_SAFE_INTEGER)}.`);
    expect(visible(await page([], -0, 0).text())).toContain("(contested): 0. Not listed on Battle.net: 0.");
  });

  it("tells the member how to undo and to return to the app", async () => {
    const text = visible(await page(["zorvik-plenth"]).text());
    for (const s of ["unlink your characters in the Kitguide app", "revoke Kitguide's access in your Battle.net account settings", "return to the Kitguide app"]) expect(text).toContain(s);
  });
});

describe("bnetErrorPage", () => {
  it("BNET_MESSAGES has exactly the ten Battle.net codes; ERROR_MESSAGES keeps exactly the twelve Discord codes", () => {
    expect([Object.keys(BNET_MESSAGES).sort(), Object.keys(ERROR_MESSAGES).sort()]).toEqual([[...BNET_CODES].sort(), [...DISCORD_CODES].sort()]);
  });

  it.each(BNET_CODES)("%s renders its fixed message and the code, with the six headers and the given status", async (code) => {
    const message = BNET_MESSAGES[code] ?? "";
    expect([message.length > 10, message === BNET_GENERIC_MESSAGE, /Discord/.test(message), message.includes(code)]).toEqual([true, false, false, false]);
    const res = bnetErrorPage(418, code);
    expect([res.status, Object.fromEntries(res.headers)]).toEqual([418, HEADERS]);
    expect(await res.text()).toContain(`<p>${esc(message)}</p>\n    <p>Error code: <code>${code}</code></p>`);
  });

  it.each(["internal_error", "not_a_code", "invite_invalid", "toString", "__proto__", "constructor", "hasOwnProperty", "<b>x</b>&\"'", "{{message}}", "$&"])("%s renders the generic message with the code escaped", async (code) => {
    const res = bnetErrorPage(502, code);
    const html = await res.text();
    expect([res.status, html.includes(`<p>${esc(BNET_GENERIC_MESSAGE)}</p>\n    <p>Error code: <code>${esc(code)}</code></p>`), /function|\[object|<b>/.test(html)]).toEqual([502, true, false]);
  });
});

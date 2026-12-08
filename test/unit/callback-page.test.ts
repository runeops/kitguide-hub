// hub-h-callback-wire (Kitguide Lead ruling 2026-12-08 14:24 (Q3a); Lead 15:32 Q1a): src/callback-page.ts negotiation, fill, headers, messages.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { PAIRING_TTL_MS } from "../../src/auth/invite.ts";
import { callbackErrorPage, ERROR_MESSAGES, GENERIC_MESSAGE, pairingPage, prefersHtml } from "../../src/callback-page.ts";
import { PAGE_CSP } from "../../src/web.ts";
import { ROOT } from "../helpers.ts";

const req = (accept?: string) => new Request("https://hub.invalid/v1/oauth/callback", accept === undefined ? {} : { headers: { Accept: accept } });
const CSP = "default-src 'self'; script-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
const HEADERS = { "content-type": "text/html; charset=utf-8", "content-security-policy": CSP, "x-content-type-options": "nosniff", "referrer-policy": "no-referrer", "x-frame-options": "DENY", "cache-control": "no-store" };
/** The callback's stable error codes (docs/device-auth.md), internal_error excepted (it gets the generic message). */
const CODES = ["oauth_state_invalid", "oauth_denied", "invite_invalid", "guild_frozen", "guild_closed", "not_enrolled", "member_suspended", "already_enrolled", "login_throttled", "discord_unavailable", "discord_scope_mismatch", "hub_not_configured"];
const HOSTILE = ["<script>alert(1)</script>", '"><img src=x onerror=1>', "'", "&amp;", "$&", "$'$`$1", "{{error_code}}", "{{message}}", "{{pairing_code}}", "x".repeat(10_240), "é<ü>"].map((v) => [v.length > 40 ? `${v.slice(0, 8)}… (${String(v.length)} chars)` : v, v]);
/** The escaping the pages must apply, computed here independently: & < > " ' as numeric character references. */
const esc = (s: string) => s.replace(/[&<>"']/g, (c) => `&#${String(c.charCodeAt(0))};`);
const META_CSP = /<meta http-equiv="Content-Security-Policy" content="[^"]*">/.exec(readFileSync(join(ROOT, "web/oauth-callback/index.html"), "utf8"))?.[0];

describe("prefersHtml: html only when text/html is named with q > 0 and above application/json's q", () => {
  it.each<[string | undefined, boolean]>([
    ["text/html", true], ["text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8", true], ["TEXT/HTML; q=0.5, application/json; q=0.4", true],
    ["application/json", false], ["application/json, text/html", false], ["text/html, application/json", false],
    ["text/html;q=0", false], ["text/html;q=abc", false], ["text/html;q=1.5", false], ["*/*", false], ["text/*", false], ["", false], [undefined, false],
    ["text/html;q=0.5, application/json;q=0.5", false], ["text/html;q=0.4, application/json;q=0.5", false], ["text/html;q=0.1234", false], ["text/html;q=-1", false],
    ["text/html;q=.5", false], ["text/html;q=1.000", true], ["text/html;q=0.001, application/json;q=0", true], ["text/htmlx, application/xhtml+xml", false], [",;,", false],
    ["text/html; q =0, application/json;q=0.5", false], ["text/html;q", false], ["text/html;q= 1", false], ["text/html;q=1=1", false], ["text/html; Q=0", false], ["text/html;level=1", true],
    ["text/html;bogus", false], ["text/html;q=1;bogus", false], ["text/html, application/json;bogus", false], ["text/html;=1", false], ["text/html;", true], ['text/html;a="b"', true],
  ])("Accept %j -> html %s", (accept, html) => {
    expect(prefersHtml(req(accept))).toBe(html);
  });
});

describe("the pages", () => {
  it("exact headers (the PAGE_CSP constant, no-store; an error adds only its own); the success page holds the code and its lifetime only", async () => {
    const paired = pairingPage("ABCD-EFGH-JKMN");
    expect([PAGE_CSP, paired.status, Object.fromEntries(paired.headers), paired.headers.get("Content-Security-Policy")]).toEqual([CSP, 200, HEADERS, PAGE_CSP]);
    expect([429, 400].map((s) => Object.fromEntries(callbackErrorPage(s, "login_throttled", s === 429 ? { "Retry-After": "42" } : {}).headers))).toEqual([{ ...HEADERS, "retry-after": "42" }, HEADERS]);
    const html = await paired.text();
    expect([PAIRING_TTL_MS / 60_000, html.includes("expires in 10 minutes"), html.match(/<code>[^<]*<\/code>/g)]).toEqual([10, true, ["<code>ABCD-EFGH-JKMN</code>"]]);
    expect(html).not.toMatch(/\{\{|member|status|guild|Error code/i);
  });

  it.each(HOSTILE)("%j is escaped and filled once, on both pages (the error page with the generic message)", async (_label, v) => {
    const [paired, err] = [await pairingPage(v).text(), await callbackErrorPage(500, v).text()];
    expect(paired).toBe((await pairingPage("SENTINEL").text()).split("SENTINEL").join(esc(v)));
    expect(err).toBe((await callbackErrorPage(500, "SENTINEL").text()).split("SENTINEL").join(esc(v)));
    expect([/<code>([\s\S]*)<\/code>/.exec(paired)?.[1], /[<>"']/.test(esc(v)), err.includes(`<p>${esc(GENERIC_MESSAGE)}</p>`)]).toEqual([esc(v), false, true]);
    for (const html of [paired, err]) expect(html).not.toMatch(/<script|<img/i);
  });

  it("the message table covers exactly the callback's stable codes except internal_error", () => expect(Object.keys(ERROR_MESSAGES).sort()).toEqual([...CODES].sort()));

  it.each(CODES)("%s renders its fixed message and the code", async (code) => {
    const message = ERROR_MESSAGES[code] ?? "";
    expect([message.length > 10, message === GENERIC_MESSAGE]).toEqual([true, false]);
    expect(await callbackErrorPage(400, code).text()).toContain(`<p>${esc(message)}</p>\n    <p>Error code: <code>${code}</code></p>`);
  });

  it.each(["internal_error", "not_a_code", "toString", "__proto__", "constructor", "hasOwnProperty"])("%s renders the generic message", async (code) => {
    const html = await callbackErrorPage(500, code).text();
    expect([html.includes(`<p>${GENERIC_MESSAGE}</p>\n    <p>Error code: <code>${code}</code></p>`), /function|\[object/.test(html)]).toEqual([true, false]);
  });

  it("markup: no script, style or external origin; one /tokens.css link; the meta CSP of index.html; the disclaimer", async () => {
    expect([META_CSP, new URL("/tokens.css", "https://hub.invalid/v1/oauth/callback").pathname]).toEqual([`<meta http-equiv="Content-Security-Policy" content="default-src 'self'">`, "/tokens.css"]);
    for (const html of [await pairingPage("ABCD-EFGH-JKMN").text(), ...(await Promise.all([...CODES, "internal_error"].map((c) => callbackErrorPage(400, c).text())))]) {
      expect(html).not.toMatch(/<script|\son\w+\s*=|javascript:|<style|\sstyle\s*=|<form|<iframe|<img|<object|<embed|<base|(https?:)?\/\/|\{\{/i);
      expect([html.match(/<link\b[^>]*>/g), html.match(/<meta http-equiv[^>]*>/g), /^<!doctype html>\s*<html lang="en">/.test(html)]).toEqual([['<link rel="stylesheet" href="/tokens.css">'], [META_CSP], true]);
      expect(html).toContain("<p>Kitguide, a companion for World of Warcraft: Forever&reg;. Kitguide is not affiliated with or endorsed by Blizzard Entertainment, Inc.</p>");
    }
  });
});

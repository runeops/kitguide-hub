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

const H = "text/html";
const JUNK = ["not-a-media-type", "/", "a/b/c", "te xt/html", "text/plain;q", "text/plain;q=abc", "text/plain; q =0", "text/plain;q=1;q=1", 'text/plain;a="b', "application/json;q=abc", "*/*;q=2", ";"];
const FILLERS = ["text/plain", "*/*;q=0.8", 'a/b;c="d,e;f"', ""];
const around = (x: string) => [`${x}, ${H}`, `${H}, ${x}`, `${H}, ${x}, ${H}`];
/** [rule (RFC 9110 sections), html?, Accept headers]: one strict parse of the whole header; anything that fails to parse is JSON. */
const ACCEPT: [string, boolean, (string | undefined)[]][] = [
  ["mandatory: a parameter is name=value, no whitespace around = (5.6.6; reviews 1, 2)", false, ["text/html; q =0, application/json;q=0.5", "text/html;q", "text/html;bogus"]],
  ["mandatory: a media range is type/subtype (12.5.1; review 3)", false, ["text/html,not-a-media-type"]],
  ["mandatory: empty or missing, only */*, q=0", false, ["", undefined, "*/*", "text/html;q=0"]],
  ["malformed element anywhere (12.5.1, 5.6.2, 5.6.3)", false, ["not-a-media-type, text/html", "text/html, /", "text/html, text/", "text/html, /html", "text/html, a/b/c", "text/html, te xt/plain", "text/html, ;", ",;,", "text/html@", "text/html, (x)/y", "text/html\u00a0"]],
  ["malformed weight or parameter on any element (12.4.2, 5.6.6)", false, ["text/html, application/json;q=abc", "text/html, application/json;bogus", "text/html, */*;q=2", "text/html, text/plain;q=1.5", "text/html;q=abc, text/html"]],
  ["weight: not a qvalue (12.4.2)", false, ["text/html;q=abc", "text/html;q=1.5", "text/html;q=-1", "text/html;q=.5", "text/html;q=01", 'text/html;q="1"', "text/html;q=0.1234", "text/html;q=1.0000", "text/html;q=1.001"]],
  ["weight: name=value only, at most one, any case, any position (5.6.6, 12.5.1)", false, ["text/html;q= 1", "text/html;q=1=1", "text/html;q=1;q=0", "text/html;q=0;q=1", "text/html; Q=0", "text/html;level=1;q=0", "text/html;q=0;level=1", "text/html;q=1;bogus", "text/html;=1", "text/html;q=0."]],
  ["weight: a valid qvalue above application/json's (12.4.2)", true, ["text/html;q=1.000", "text/html;q=1.", "Text/Html;Q=1", "text/html;q=0.001, application/json;q=0"]],
  ["comparison: named with q=1, case-insensitive, OWS after ;", true, [H, "TEXT/HTML; q=0.5, application/json; q=0.4"]],
  ["comparison: a tie is JSON (Lead Q2a); json matched by name", false, ["application/json, text/html", "text/html, application/json", "text/html;q=0.5, application/json;q=0.5", "text/html, APPLICATION/JSON", "text/html, application/json;charset=utf-8"]],
  ["comparison: not above, or not named", false, ["text/html;q=0.4, application/json;q=0.5", "application/json", "text/htmlx, application/xhtml+xml"]],
  ["comparison: the highest q when named twice (Lead Q3a)", true, ["text/html;q=0, text/html"]],
  ["parameters and quoted strings: empty parameter ignored, , ; and quoted-pair inside quotes (5.6.4, 5.6.6; Lead Q2a, Q5a)", true, ["text/html;level=1", 'text/html;a="b"', "text/html;", 'text/html;a="x,y"', 'text/html;a="x;q=0"', 'text/html;a="b\\"c"']],
  ["quoted strings: text/html inside a string is not named; unterminated or stray quote (5.6.4)", false, ['text/plain;a=", text/html"', 'text/html;a="x', 'text/html;a="x\\"', 'text/html;a=b"c"']],
  ["list form: OWS around ; and , and empty elements ignored (5.6.3, 5.6.1.2; Lead Q2a)", true, ["text/html ; q=0.5 , application/json ; q=0.4", "text/html;\tq=1", "text/html,", ",text/html", "text/html,,application/json;q=0.5"]],
  ["list form: no whitespace inside a media range or around =; a list that names nothing", false, ["text /html", "text/ html", "text/html;q =1", ",", ", ,"]],
  ["effective q (12.5.1): */* or application/* gives application/json its q; a tie is JSON", false, ["text/html;q=0.1, */*", "text/html, */*", "text/html;q=0.5, */*;q=0.5", "application/*, text/html", "*/*;q=0.2, text/html;q=0.1"]],
  ["effective q (12.5.1): text/html's own q above the wildcard's; an explicit application/json q=0 stops the fallback", true, ["text/html, */*;q=0.1", "text/html;q=0.001, */*;q=0", "application/*;q=0.2, text/html;q=0.5", "application/json;q=0, text/html;q=0.1, */*"]],
  ["effective q (12.5.1): an explicit text/html q=0 is listed, never html", false, ["text/html;q=0, */*", "*/*, text/html;q=0", "text/html;q=0, text/*", "*/*;q=0"]],
  ["effective q (12.5.1): text/* gives text/html its q (Lead Q-A a)", true, ["text/*", "TEXT/*", "text/*;q=0.9, application/json;q=0.5"]],
  ["effective q (12.5.1): ties made by wildcards are JSON", false, ["text/*, application/*", "text/*;q=0, */*"]],
  ["real browser: current Firefox (and Safari)", true, ["text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"]],
  ["real browser: current Chrome (and Edge)", true, ["text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7"]],
  ["real browser: old WebKit", true, ["application/xml,application/xhtml+xml,text/html;q=0.9,text/plain;q=0.8,image/png,*/*;q=0.5"]],
  ["generated: an unparseable element before, after or between good ones", false, JUNK.flatMap(around)],
  ["generated: well-formed neighbours do not change the answer", true, FILLERS.flatMap(around)],
];

describe("prefersHtml: one strict RFC 9110 parse of the whole Accept; html only when text/html's effective q is above application/json's", () => {
  it.each(ACCEPT.flatMap(([rule, html, headers]) => headers.map((h) => [rule, h, html] as const)))("%s: Accept %j -> html %s", (_rule, accept, html) => {
    expect(prefersHtml(req(accept))).toBe(html);
  });

  it("parses in linear time: text/html then 8,000 empty parameters then a bad one is JSON, fast", () => {
    const start = Date.now();
    expect([prefersHtml(req(`${H}${"; ".repeat(8000)}x`)), Date.now() - start < 1000]).toEqual([false, true]);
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

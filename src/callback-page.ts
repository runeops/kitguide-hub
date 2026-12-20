// GET /v1/oauth/callback in a browser (Kitguide Lead ruling 2026-12-08 14:24 (Q3a); MODULE rule 8): the pairing code or a fixed error
// message, filled into web/oauth-callback/paired.html and error.html (escaped values only). No script; the same PAGE_CSP and
// /tokens.css as src/web.ts; no-store (a single-use code). No env, binding, secret, clock or hub; any other Accept stays JSON.
import paired from "../web/oauth-callback/paired.html";
import errorPage from "../web/oauth-callback/error.html";
import verified from "../web/oauth-callback/verified.html";
import { PAIRING_TTL_MS } from "./auth/invite.ts";
import { PAGE_CSP } from "./web.ts";

const HEADERS = {
  "Content-Type": "text/html; charset=utf-8",
  "Content-Security-Policy": PAGE_CSP,
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
  "X-Frame-Options": "DENY",
  "Cache-Control": "no-store",
} as const;

// The Accept header, parsed whole and strictly per RFC 9110 (5.6.1.2 lists, 5.6.2 token, 5.6.4 quoted-string, 5.6.6 parameters,
// 12.4.2 weight, 12.5.1 media-range). Any element, parameter or weight that does not parse makes the whole header JSON.
const TOKEN = "[!#$%&'*+.^_`|~0-9A-Za-z-]+";
const QUOTED = String.raw`"(?:[\t !#-[\]-~\x80-\xFF]|\\[\t -~\x80-\xFF])*"`;
/** One list element, to its comma or the end: OWS [ type "/" subtype *( OWS ";" [ OWS name "=" value ] ) ] OWS ( "," / end ). */
const ELEMENT = `[ \\t]*(?:(${TOKEN}/${TOKEN})((?:[ \\t]*;(?:[ \\t]*${TOKEN}=(?:${TOKEN}|${QUOTED}))?)*))?[ \\t]*(?:,|$)`;
const PARAM = new RegExp(`;[ \\t]*(${TOKEN})=(${TOKEN}|${QUOTED})`, "g");
const QVALUE = /^(?:0(?:\.\d{0,3})?|1(?:\.0{0,3})?)$/;

/** True only when the whole Accept header parses and text/html's effective q is above 0 and above application/json's, each from the most specific matching range (RFC 9110 12.5.1: the type itself, highest if twice, else type/*, else the full wildcard, else 0). */
export function prefersHtml(request: Request): boolean {
  const accept = request.headers.get("Accept") ?? "";
  const element = new RegExp(ELEMENT, "y"); // sticky: one element at a time, per call (no shared lastIndex)
  const q = new Map<string, number>();
  while (element.lastIndex < accept.length) {
    const m = element.exec(accept);
    if (m === null) return false;
    const weights = [...(m[2] ?? "").matchAll(PARAM)].filter((p) => p[1]?.toLowerCase() === "q").map((p) => p[2] ?? "");
    if (weights.length > 1 || !weights.every((w) => QVALUE.test(w))) return false; // one qvalue at most: not a token, quoted string or two
    const range = (m[1] ?? "").toLowerCase();
    if (range !== "") q.set(range, Math.max(q.get(range) ?? 0, Number(weights[0] ?? 1)));
  }
  const html = q.get("text/html") ?? q.get("text/*") ?? q.get("*/*") ?? 0; // ?? not ||: an explicit q=0 is listed and stops the fallback
  return html > 0 && html > (q.get("application/json") ?? q.get("application/*") ?? q.get("*/*") ?? 0);
}

const escapeHtml = (s: string): string => s.replace(/[&<>"']/g, (c) => `&#${String(c.charCodeAt(0))};`);

/** Each {{name}} of `values` replaced by its escaped value, in one pass (a replacer function: "$&" stays literal). */
const fill = (template: string, values: Readonly<Record<string, string>>): string =>
  template.replace(/\{\{(\w+)\}\}/g, (m, k: string) => (Object.hasOwn(values, k) ? escapeHtml(values[k] ?? "") : m));

/** The success page: the pairing code and its lifetime only (Lead 15:32 Q3a: no member id, status or guild data). */
export const pairingPage = (code: string): Response =>
  new Response(fill(paired, { pairing_code: code, ttl_minutes: String(PAIRING_TTL_MS / 60_000) }), { status: 200, headers: HEADERS });

/** The fixed message per stable callback error code (docs/device-auth.md), never a raw error message; GENERIC_MESSAGE otherwise. */
export const ERROR_MESSAGES: Readonly<Record<string, string>> = {
  oauth_state_invalid: "This sign-in link is invalid, expired or already used. Start again from the Kitguide app.",
  oauth_denied: "The Discord sign-in was not completed. Start again from the Kitguide app.",
  invite_invalid: "The invite is no longer valid. Ask an officer for a new one.",
  guild_frozen: "This guild is paused. Ask an officer.",
  guild_closed: "This guild is closed.",
  not_enrolled: "This Discord account is not a member of the guild.",
  member_suspended: "This membership is suspended. Ask an officer.",
  already_enrolled: "This Discord account is already a member of the guild. Sign in from the Kitguide app instead.",
  login_throttled: "Too many sign-ins today. Try again after 00:00 UTC.",
  discord_unavailable: "Discord did not answer. Start again from the Kitguide app.",
  discord_scope_mismatch: "Discord granted other permissions than the hub asked for. Nothing was stored. Start again from the Kitguide app.",
  hub_not_configured: "The hub is not set up yet. Try again later.",
};
export const GENERIC_MESSAGE = "Something went wrong. Start again from the Kitguide app.";

/** The error page for stable code `code`: its fixed message and the code, with the JSON error's status and extra headers. */
export function callbackErrorPage(status: number, code: string, extra: Readonly<Record<string, string>> = {}): Response {
  const message = Object.hasOwn(ERROR_MESSAGES, code) ? (ERROR_MESSAGES[code] ?? GENERIC_MESSAGE) : GENERIC_MESSAGE;
  return new Response(fill(errorPage, { message, error_code: code }), { status, headers: { ...HEADERS, ...extra } });
}

// hub-v-bnet-result-page (V6; KITGUIDE D-034, Lead rulings Q-V2 (a) and Q-V10): the Battle.net verify result page and its fixed-message
// error page. No route mounts them yet (V7). Same HEADERS, fill and escaping as above; ERROR_MESSAGES and the Discord pages are unchanged.

/** What the callback passes: the matched character keys it computed and two counts. Never a Blizzard reply object. */
export interface BnetResult {
  readonly matched: readonly string[];
  readonly contested: number;
  readonly unmatched: number;
}

/** A count as decimal text when it is a non-negative safe integer, else "0". */
const countText = (n: number): string => (Number.isSafeInteger(n) && n >= 0 ? String(n) : "0");

/** The result page: the counts and the matched keys, one per line in <pre> ("None" when empty); every value escaped by fill. */
export function bnetResultPage(input: BnetResult): Response {
  const keys = input.matched.filter((k): k is string => typeof k === "string"); // defensive: string keys only, no other field read
  const values = {
    matched_count: String(keys.length),
    contested_count: countText(input.contested),
    unmatched_count: countText(input.unmatched),
    matched_characters: keys.length > 0 ? keys.join("\n") : "None",
  };
  return new Response(fill(verified, values), { status: 200, headers: HEADERS });
}

/** The fixed message per stable Battle.net verify error code, never a raw error message; BNET_GENERIC_MESSAGE otherwise. */
export const BNET_MESSAGES: Readonly<Record<string, string>> = {
  hub_not_configured: "Battle.net verify is not set up on this hub yet. Try again later.",
  oauth_denied: "The Battle.net sign-in was not completed. Nothing was changed. Start again from the Kitguide app.",
  oauth_state_invalid: "This Battle.net verify link is invalid, expired or already used. Start again from the Kitguide app.",
  rate_limited: "Too many verify attempts. Wait a few minutes, then start again from the Kitguide app.",
  bnet_unavailable: "Battle.net did not answer as expected. Nothing was changed. Start again from the Kitguide app.",
  bnet_scope_mismatch: "Battle.net granted other permissions than the hub asked for. Nothing was stored. Start again from the Kitguide app.",
  member_not_active: "Only active guild members can verify characters. Ask an officer.",
  member_suspended: "This membership is suspended. Ask an officer.",
  guild_frozen: "This guild is paused. Ask an officer.",
  guild_closed: "This guild is closed.",
};
export const BNET_GENERIC_MESSAGE = "Something went wrong. Start again from the Kitguide app.";

/** The Battle.net error page for stable code `code`: its fixed message and the code (escaped), with the given status. */
export function bnetErrorPage(status: number, code: string): Response {
  const message = Object.hasOwn(BNET_MESSAGES, code) ? (BNET_MESSAGES[code] ?? BNET_GENERIC_MESSAGE) : BNET_GENERIC_MESSAGE;
  return new Response(fill(errorPage, { message, error_code: code }), { status, headers: HEADERS });
}

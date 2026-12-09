// hub-h-callback-wire on local D1 (Kitguide Lead ruling 2026-12-08 14:24 (Q3a); Lead 15:32 Q1a, Q3a): Accept text/html gets the page, any other
// Accept the JSON byte for byte; the state take, guards, batch and login throttle are the same in both modes. Fake Discord, no network.
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { normalisePairingCode } from "../../src/auth/invite.ts";
import { CLEAR_STATE_COOKIE, OAUTH_STATE_TTL_MS } from "../../src/auth/oauth-state.ts";
import { DAY_MS, dayEnd } from "../../src/auth/rate-limit.ts";
import { ERROR_MESSAGES, GENERIC_MESSAGE } from "../../src/callback-page.ts";
import { importHubKeys, lookupHash, type HubKeys } from "../../src/crypto/at-rest.ts";
import { toHex } from "../../src/crypto/encoding.ts";
import { QUERIES } from "../../src/db/queries.ts";
import { verifyMemberForgotten } from "../../src/forget/verify.ts";
import { handle, hubDeps } from "../../src/index.ts";
import { fakeSnowflake } from "../fake-discord.ts";
import { newId } from "../helpers-d1.ts";
import { addMember, callbackRequest, createInvite, findLeaks, HOST, MIN, openHub, recordingD1, seedGuild, startFlow, T0, type Hub, type Seeded } from "../helpers-hub.ts";

let hub: Hub;
let keys: HubKeys;
beforeAll(async () => {
  hub = await openHub();
  keys = await importHubKeys(hub.secrets);
});
afterAll(() => hub.dispose());
afterEach(() => {
  hub.now = T0;
  hub.idp.failNext = null;
});

const HTML = "text/html";
const BROWSER = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8";
const CSP = "default-src 'self'; script-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
const COMMON = { "x-content-type-options": "nosniff", "referrer-policy": "no-referrer", "x-frame-options": "DENY", "cache-control": "no-store", "set-cookie": CLEAR_STATE_COOKIE };
/** The page headers (src/callback-page.ts) plus the cookie clearing handle() adds; and what trunk 88bb2c6 answers in JSON (no CSP). */
const PAGE = { ...COMMON, "content-type": "text/html; charset=utf-8", "content-security-policy": CSP };
const JSON_HEADERS = { ...COMMON, "content-type": "application/json" };
const PAIRING_RE = /^[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}$/;

/** `req` again with Accept `accept` (none when undefined), sent through handle(). */
const withAccept = (req: Request, accept?: string, method = req.method) => new Request(req.url, { method, headers: { ...Object.fromEntries(req.headers), ...(accept === undefined ? {} : { Accept: accept }) } });
const send = async (req: Request, accept?: string, db?: Parameters<Hub["call"]>[1]) => {
  const res = await hub.call(withAccept(req, accept), db);
  return { res, text: await res.text(), headers: Object.fromEntries(res.headers) };
};
const codes = (html: string) => [...html.matchAll(/<code>([^<]*)<\/code>/g)].map((m) => m[1] ?? "");

async function startEnroll(g: Seeded, opts: { discordId?: string; scopes?: readonly string[]; linked?: boolean } = {}) {
  const [invite, discordId] = [await createInvite(hub, g), opts.discordId ?? fakeSnowflake()];
  const flow = await startFlow(hub, g.guildId, { inviteCode: invite.code, linkedRoles: opts.linked === true });
  return { invite, flow, discordId, grant: hub.idp.consent(discordId, opts.linked === true ? "identify_linked_roles" : "identify", opts.scopes) };
}
const startLogin = async (g: Seeded, discordId: string, linked = false) => ({ flow: await startFlow(hub, g.guildId, { linkedRoles: linked }), discordId, grant: hub.idp.consent(discordId, linked ? "identify_linked_roles" : "identify") });
type Started = Awaited<ReturnType<typeof startLogin>>;
const reqOf = (s: Started) => callbackRequest({ code: s.grant.code, state: s.flow.state }, s.flow.cookie);
const secretsOf = (s: Started) => [s.discordId, s.grant.code, s.grant.accessToken, s.grant.refreshToken, s.flow.state, s.flow.cookie];
const one = async (sql: string, ...binds: (string | number)[]) => (await hub.d1.members.prepare(sql).bind(...binds).all()).results[0] as Record<string, unknown> | undefined;
/** The member of `g` enrolled through the callback (the seeded owner has no login hash). */
const enrolledId = async (g: Seeded) => String((await one("SELECT member_id FROM member WHERE guild_id = ? AND discord_login_hmac IS NOT NULL", g.guildId))?.["member_id"]);
async function enrollJson(g: Seeded) {
  const s = await startEnroll(g);
  expect((await send(reqOf(s))).res.status).toBe(200);
  return { discordId: s.discordId, memberId: await enrolledId(g) };
}
const pairingHash = async (memberId: string) => toHex(new Uint8Array((await one("SELECT code_hash FROM pairing WHERE member_id = ?", memberId))?.["code_hash"] as number[]));
const codeHash = async (code: string) => toHex(await lookupHash(keys, "pairing-code", normalisePairingCode(code) ?? ""));
/** Row counts a callback can change in `g`: member, pairing, oauth_state, audit, contact_consent, redeemed invites. */
const counts = (g: Seeded) => Promise.all(["member", "pairing", "oauth_state", "audit", "contact_consent", "invite"].map((t) => hub.count(`SELECT count(*) AS n FROM ${t} WHERE guild_id = ?${t === "invite" ? " AND redeemed_at IS NOT NULL" : ""}`, g.guildId)));
const day = (memberId: string) => one("SELECT login_day_n AS n, login_day_end AS end FROM member WHERE member_id = ?", memberId);

describe("a. browser success: the page with the one-time code, nothing else", () => {
  it.each([HTML, BROWSER])("enroll and login with Accept %j: 200, exact page headers, the stored code, no id, status or secret", async (accept) => {
    const g = await seedGuild(hub);
    const e = await startEnroll(g);
    const [enrolled, memberId, l] = [await send(reqOf(e), accept), await enrolledId(g), await startLogin(g, e.discordId, true)];
    expect(await codeHash(codes(enrolled.text)[0] ?? "")).toBe(await pairingHash(memberId)); // the enroll page's code is the live row (a start writes no pairing)
    const login = await send(reqOf(l), accept);
    for (const [r, s] of [[enrolled, e], [login, l]] as const) {
      expect([r.res.status, r.headers, codes(r.text), r.text.includes("expires in 10 minutes")]).toEqual([200, PAGE, [expect.stringMatching(PAIRING_RE)], true]);
      expect(r.text).not.toMatch(/<script|pending|active|member_id|"ok"/i);
      expect(findLeaks([r.text, JSON.stringify(r.headers)], [memberId, g.guildId, ...secretsOf(s)])).toEqual([]);
    }
    // The page's code is the live stored code: its keyed hash is the member's one pairing row (the login replaced the enroll's).
    expect(await pairingHash(memberId)).toBe(await codeHash(codes(login.text)[0] ?? ""));
    expect(await codeHash(codes(enrolled.text)[0] ?? "")).not.toBe(await pairingHash(memberId));
  });

  it("the browser login runs exactly the JSON login's statements (no new read or write)", async () => {
    const sqls: string[][] = [];
    for (const accept of [undefined, HTML]) {
      const g = await seedGuild(hub);
      const rec = recordingD1(hub.d1.members);
      expect((await send(reqOf(await startLogin(g, (await enrollJson(g)).discordId, true)), accept, rec.db)).res.status).toBe(200);
      sqls.push(rec.log.map((r) => `${String(r.batch)} ${r.sql}`));
    }
    expect(sqls[1]).toEqual(sqls[0]);
    expect(sqls[0]?.filter((s) => !s.startsWith("null ")).length).toBeGreaterThan(1);
  });
});

describe("b. any other Accept keeps the trunk JSON, byte for byte", () => {
  it.each(["application/json", "*/*", "application/json, text/html", "text/html; q =0, application/json;q=0.5", "text/html,not-a-media-type", "text/html, application/json;q=abc", undefined])("Accept %j: enroll and login JSON with the trunk headers; errors the trunk JSON error", async (accept) => {
    const g = await seedGuild(hub);
    const e = await startEnroll(g);
    for (const r of [await send(reqOf(e), accept), await send(reqOf(await startLogin(g, e.discordId)), accept)]) {
      expect([r.res.status, r.headers]).toEqual([200, JSON_HEADERS]);
      expect(r.text).toMatch(/^\{"ok":true,"member_id":"[0-9a-f]{32}","pairing_code":"[0-9A-Z]{4}-[0-9A-Z]{4}-[0-9A-Z]{4}","status":"pending"\}$/);
      expect(Object.keys(JSON.parse(r.text) as object)).toEqual(["ok", "member_id", "pairing_code", "status"]);
    }
    const r = await send(callbackRequest({}), accept);
    expect([r.res.status, r.headers, r.text]).toEqual([400, JSON_HEADERS, '{"ok":false,"error":"oauth_state_invalid"}']);
  });
});

type Case = { readonly req: Request; readonly secrets: readonly string[] };
const asCase = (s: Started, extra: readonly string[] = []): Case => ({ req: reqOf(s), secrets: [...secretsOf(s), ...extra] });
/** An enroll start (after `before`), the callback request built by `mk`. */
const enrollCase = (mk: (s: Started) => Request, opts: Parameters<typeof startEnroll>[1] = {}, before?: (s: Awaited<ReturnType<typeof startEnroll>>, g: Seeded) => Promise<unknown>) => async (g: Seeded): Promise<Case> => {
  const s = await startEnroll(g, opts);
  await before?.(s, g);
  return { req: mk(s), secrets: secretsOf(s) };
};
const invite = (sql: string) => enrollCase(reqOf, {}, (s) => ((hub.now = T0 + MIN), hub.raw(sql, hub.now, s.invite.inviteId)));
const guild = (status: string) => enrollCase(reqOf, {}, (_s, g) => hub.raw("UPDATE guild SET status = ? WHERE guild_id = ?", status, g.guildId));
const failing = (at: "exchange" | "me", how: "discord" | "throw") => enrollCase(reqOf, { linked: true }, () => Promise.resolve((hub.idp.failNext = { at, how })));
const CASES: [string, number, string, (g: Seeded) => Promise<Case>][] = [
  ["no state", 400, "oauth_state_invalid", enrollCase((s) => callbackRequest({ code: s.grant.code }, s.flow.cookie))],
  ["no cookie", 400, "oauth_state_invalid", enrollCase((s) => callbackRequest({ code: s.grant.code, state: s.flow.state }))],
  ["another browser's cookie", 400, "oauth_state_invalid", async (g) => {
    const [s, other] = [await startEnroll(g), await startFlow(hub, g.guildId)];
    return { req: callbackRequest({ code: s.grant.code, state: s.flow.state }, other.cookie), secrets: [...secretsOf(s), other.state, other.cookie] };
  }],
  ["an expired state (10 minutes after its start)", 400, "oauth_state_invalid", enrollCase(reqOf, {}, () => Promise.resolve((hub.now = T0 + OAUTH_STATE_TTL_MS)))],
  ["a used state", 400, "oauth_state_invalid", enrollCase(reqOf, {}, async (s) => expect((await send(reqOf(s))).res.status).toBe(200))],
  ["Discord's denial (error=…)", 400, "oauth_denied", enrollCase((s) => callbackRequest({ error: "access_denied", state: s.flow.state }, s.flow.cookie))],
  ["no code", 400, "oauth_denied", enrollCase((s) => callbackRequest({ state: s.flow.state }, s.flow.cookie))],
  ["a revoked invite", 403, "invite_invalid", invite("UPDATE invite SET revoked_at = ? WHERE invite_id = ?")],
  ["an expired invite", 403, "invite_invalid", invite("UPDATE invite SET expires_at = ? WHERE invite_id = ?")],
  ["a used invite", 403, "invite_invalid", invite(`UPDATE invite SET redeemed_at = ?, redeemed_by = '${newId()}' WHERE invite_id = ?`)],
  ["a frozen guild", 403, "guild_frozen", guild("frozen")],
  ["a closed guild", 403, "guild_closed", guild("closed")],
  ["an account that is not enrolled", 403, "not_enrolled", async (g) => asCase(await startLogin(g, fakeSnowflake()))],
  ["a suspended member", 403, "member_suspended", async (g) => {
    const m = await enrollJson(g);
    await hub.raw("UPDATE member SET status = 'suspended' WHERE member_id = ?", m.memberId);
    return asCase(await startLogin(g, m.discordId), [m.memberId]);
  }],
  ["an account already enrolled", 409, "already_enrolled", async (g) => {
    const m = await enrollJson(g);
    return asCase(await startEnroll(g, { discordId: m.discordId }), [m.memberId]);
  }],
  ["the exchange failing at Discord", 502, "discord_unavailable", failing("exchange", "discord")],
  ["@me throwing", 502, "discord_unavailable", failing("me", "throw")],
  ["an extra scope granted", 502, "discord_scope_mismatch", enrollCase(reqOf, { scopes: ["identify", "guilds"] })],
];

describe("c. error and expired states: the same status, headers and writes in both modes; the page shows the code and a fixed message", () => {
  it.each(CASES)("%s: %s %s", async (_what, status, code, arrange) => {
    const out = [];
    for (const accept of [undefined, HTML]) {
      hub.now = T0;
      const g = await seedGuild(hub);
      const c = await arrange(g);
      out.push({ ...(await send(c.req, accept)), counts: await counts(g), secrets: [...c.secrets, g.guildId] });
    }
    const [json, page] = out;
    expect([json?.res.status, json?.headers, json?.text]).toEqual([status, JSON_HEADERS, JSON.stringify({ ok: false, error: code })]);
    expect([page?.res.status, page?.headers, codes(page?.text ?? "")]).toEqual([status, PAGE, [code]]);
    expect([page?.text.includes(`<p>${ERROR_MESSAGES[code] ?? "?"}</p>`), /<script|"ok"|"error"/.test(page?.text ?? "<script")]).toEqual([true, false]);
    expect(page?.counts).toEqual(json?.counts);
    for (const r of out) expect(findLeaks([r.text, JSON.stringify(r.headers)], r.secrets)).toEqual([]);
  });
});

describe("d. 503 and 500 render as pages too, with no error text", () => {
  it("a malformed Discord secret, and no hub dependencies at all: 503 hub_not_configured page, nothing taken", async () => {
    const [g, env] = [await seedGuild(hub), { ...hub.secrets, members: hub.d1.members, DISCORD_CLIENT_SECRET: "" }];
    const s = await startEnroll(g);
    for (const deps of [{ hub: () => hubDeps(env, { now: () => hub.now }, hub.idp.factory) }, {}]) {
      const res = await handle(withAccept(reqOf(s), HTML), deps);
      const text = await res.text();
      expect([res.status, Object.fromEntries(res.headers), codes(text), text.includes(ERROR_MESSAGES["hub_not_configured"] ?? "?")]).toEqual([503, PAGE, ["hub_not_configured"], true]);
      expect((await handle(reqOf(s), deps)).status).toBe(503);
    }
    expect(await hub.count("SELECT count(*) AS n FROM oauth_state WHERE guild_id = ?", g.guildId)).toBe(1);
  });
  it("a D1 failure in the batch: 500 internal_error, the generic page, no error text; nothing written in either mode", async () => {
    for (const [accept, type] of [[undefined, "application/json"], [HTML, "text/html; charset=utf-8"]] as const) {
      const g = await seedGuild(hub);
      const s = await startEnroll(g);
      const db = recordingD1(hub.d1.members, (sqls) => (sqls[0] === QUERIES.memberEnroll.sql ? Promise.reject(new Error("test: D1 unavailable")) : undefined)).db;
      const r = await send(reqOf(s), accept, db);
      expect([r.res.status, r.headers["content-type"], r.headers["set-cookie"]]).toEqual([500, type, CLEAR_STATE_COOKIE]);
      if (accept === HTML) expect([r.headers, codes(r.text), r.text.includes(`<p>${GENERIC_MESSAGE}</p>`)]).toEqual([PAGE, ["internal_error"], true]);
      expect(r.text).not.toMatch(/D1|unavailable|test:/);
      expect((await counts(g)).slice(0, 2)).toEqual([1, 0]);
    }
  });
});

describe("e. the login throttle applies to the browser path (H-10a, Lead Q5 a)", () => {
  it("3 JSON and 3 browser logins pass; the 7th is a 429 page (or 429 JSON), writes nothing; a new UTC day starts at 1; a browser enroll is not counted", async () => {
    const g = await seedGuild(hub);
    const e = await startEnroll(g);
    expect((await send(reqOf(e), HTML)).res.status).toBe(200);
    const [memberId, END] = [await enrolledId(g), dayEnd(T0)];
    expect(await day(memberId)).toEqual({ n: 0, end: 0 });
    for (let i = 1; i <= 6; i++) {
      hub.now = T0 + i * MIN;
      expect([i, (await send(reqOf(await startLogin(g, e.discordId)), i % 2 === 0 ? HTML : undefined)).res.status, await day(memberId)]).toEqual([i, 200, { n: i, end: END }]);
    }
    const rows = () => Promise.all(["member", "pairing", "audit", "contact_consent"].map(async (t) => (await hub.d1.members.prepare(`SELECT * FROM ${t} WHERE guild_id = ?`).bind(g.guildId).all()).results));
    hub.now = T0 + 7 * MIN;
    const [before, retry] = [await rows(), String(Math.ceil((END - hub.now) / 1000))];
    const page = await send(reqOf(await startLogin(g, e.discordId, true)), BROWSER);
    expect([page.res.status, page.headers, codes(page.text), Number(retry) >= 1]).toEqual([429, { ...PAGE, "retry-after": retry }, ["login_throttled"], true]);
    expect(page.text).not.toMatch(/[0-9A-Z]{4}-[0-9A-Z]{4}-[0-9A-Z]{4}/);
    const json = await send(reqOf(await startLogin(g, e.discordId)), "application/json");
    expect([json.res.status, json.headers, json.text]).toEqual([429, { ...JSON_HEADERS, "retry-after": retry }, '{"ok":false,"error":"login_throttled"}']);
    expect(await rows()).toEqual(before);
    hub.now = END;
    expect([(await send(reqOf(await startLogin(g, e.discordId)), HTML)).res.status, await day(memberId)]).toEqual([200, { n: 1, end: END + DAY_MS }]);
  });
});

describe("f. tenant isolation: another guild's or browser's state is refused on the browser path; no page holds another tenant's data", () => {
  it("guild A's state with another browser's cookie, guild B's state with A's cookie: oauth_state_invalid pages, nothing written", async () => {
    const [a, b] = [await seedGuild(hub), await seedGuild(hub)];
    const mb = await enrollJson(b);
    const [sa, otherA, sb] = [await startEnroll(a), await startFlow(hub, a.guildId), await startLogin(b, mb.discordId)];
    const before = [await counts(a), await counts(b)];
    for (const req of [
      callbackRequest({ code: sa.grant.code, state: sa.flow.state }, otherA.cookie),
      callbackRequest({ code: sb.grant.code, state: sb.flow.state }, sa.flow.cookie),
    ]) {
      const r = await send(req, HTML);
      expect([r.res.status, r.headers, codes(r.text)]).toEqual([400, PAGE, ["oauth_state_invalid"]]);
      expect(findLeaks([r.text, JSON.stringify(r.headers)], [a.guildId, b.guildId, mb.memberId, ...secretsOf(sa), ...secretsOf(sb)])).toEqual([]);
    }
    expect([await counts(a), await counts(b)]).toEqual(before);
    // A's own browser finishes, with B's ids in the query too: the page is A's member's code only; B gets no new pairing row.
    const r = await send(callbackRequest({ code: sa.grant.code, state: sa.flow.state, guild_id: b.guildId, member_id: mb.memberId }, sa.flow.cookie), HTML);
    expect([r.res.status, findLeaks([r.text], [b.guildId, mb.memberId, mb.discordId, a.guildId])]).toEqual([200, []]);
    expect(await pairingHash(await enrolledId(a))).toBe(await codeHash(codes(r.text)[0] ?? ""));
    expect(await counts(b)).toEqual(before[1]);
  });
});

describe("g. forget: after the member forgets, a browser login is a not_enrolled page", () => {
  it("403 not_enrolled page, no pairing row, the forget verifier clean, no Discord id or login hash on the page", async () => {
    const g = await seedGuild(hub);
    const [m, discordId] = [await addMember(hub, g.guildId), fakeSnowflake()];
    const loginHmac = await lookupHash(keys, "discord-login", discordId);
    await hub.raw("UPDATE member SET discord_login_hmac = ? WHERE member_id = ?", loginHmac, m.memberId);
    expect((await send(reqOf(await startLogin(g, discordId)), HTML)).res.status).toBe(200);
    expect((await hub.signed(m.device, g.guildId, "POST", "/v1/me/forget", {})).status).toBe(200);
    const s = await startLogin(g, discordId);
    const r = await send(reqOf(s), HTML);
    expect([r.res.status, r.headers, codes(r.text)]).toEqual([403, PAGE, ["not_enrolled"]]);
    expect(await hub.count("SELECT count(*) AS n FROM pairing WHERE guild_id = ?", g.guildId)).toBe(0);
    expect(await verifyMemberForgotten(hub.d1.members, { guildId: g.guildId, memberId: m.memberId })).toEqual({ ok: true, findings: [] });
    expect(findLeaks([r.text, JSON.stringify(r.headers)], [m.memberId, toHex(loginHmac), Buffer.from(loginHmac).toString("base64"), ...secretsOf(s)])).toEqual([]);
  });
});

describe("h. every other method stays the JSON 405, whatever Accept says", () => {
  it.each(["POST", "PUT", "DELETE", "PATCH", "HEAD"])("%s with Accept text/html: 405 JSON, Allow: GET, the cookie cleared", async (method) => {
    const res = await hub.call(withAccept(new Request(`${HOST}/v1/oauth/callback`), HTML, method));
    expect([res.status, Object.fromEntries(res.headers)]).toEqual([405, { ...JSON_HEADERS, allow: "GET" }]);
    if (method !== "HEAD") expect(await res.text()).toBe('{"ok":false,"error":"method not allowed"}');
  });
});

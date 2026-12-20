// hub-h-browser-begin (Kitguide Lead ruling Q1 b): GET /v1/enroll/begin and /v1/login/begin answer 302 to Discord with the
// start's cookie, through the same functions as the POST starts. Local D1, a fake Discord IdP, throwaway keys.
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { BROWSER_RE, STATE_RE } from "../../src/auth/oauth-state.ts";
import { ERROR_MESSAGES, GENERIC_MESSAGE } from "../../src/callback-page.ts";
import { BEGIN_ROUTES, START_ROUTES } from "../../src/index.ts";
import { createInvite, HOST, openHub, post, recordingD1, seedGuild, T0, type Hub, type Seeded } from "../helpers-hub.ts";

let hub: Hub;
beforeAll(async () => {
  hub = await openHub();
});
afterAll(() => hub.dispose());

const ENROLL = "/v1/enroll/begin";
const LOGIN = "/v1/login/begin";
let ipN = 0;
const freshIp = () => `203.0.113.${(++ipN % 250) + 1}`;
const get = (pathAndQuery: string, headers: Record<string, string> = {}, method = "GET") => new Request(`${HOST}${pathAndQuery}`, { method, headers: { "CF-Connecting-IP": freshIp(), ...headers } });
const sqls = (log: { sql: string; batch: number | null }[]) => log.map((r) => [r.batch, r.sql]);
const stateRows = async (g: Seeded) => hub.count("SELECT count(*) AS n FROM oauth_state WHERE guild_id = ?", g.guildId);
const PAGE_HEADERS = { "content-type": "text/html; charset=utf-8", "cache-control": "no-store", "referrer-policy": "no-referrer" };
const corsHeaders = (res: Response) => [...res.headers.keys()].filter((h) => h.startsWith("access-control"));

describe("the two begin routes", () => {
  it("are mounted as GET only, beside (not inside) the POST starts", () => {
    expect(Object.entries(BEGIN_ROUTES).map(([p, [m]]) => [p, m])).toEqual([[ENROLL, "GET"], [LOGIN, "GET"], ["/v1/verify/bnet/begin", "GET"]]);
    expect(Object.entries(START_ROUTES).map(([p, [m]]) => [p, m])).toEqual([["/v1/enroll/start", "POST"], ["/v1/login/start", "POST"]]);
  });

  it.each([[LOGIN, false], [ENROLL, true]])("%s: 302 to the start's authorize url with the start's cookie, no body, the same statements as the POST start", async (path, enroll) => {
    const g = await seedGuild(hub);
    const code = enroll ? (await createInvite(hub, g)).code : "";
    const q = `guild_id=${g.guildId}${enroll ? `&invite_code=${code}` : ""}`;
    const viaGet = recordingD1(hub.d1.members);
    // A client-sent Content-Length on the GET is not the synthetic body's: it must not decide the start's body cap.
    const res = await hub.call(get(`${path}?${q}`, { "Content-Length": "4096" }), viaGet.db);
    const url = new URL(res.headers.get("Location") ?? "");
    expect([res.status, url.origin + url.pathname, STATE_RE.exec(url.searchParams.get("state") ?? "")?.[1], hub.idp.authorizeCalls.at(-1)?.scopes]).toEqual([302, "https://discord.com/oauth2/authorize", g.guildId, ["identify"]]);
    expect(BROWSER_RE.test(/^__Host-kg_oauth=([^;]*); Max-Age=600; /.exec(res.headers.get("Set-Cookie") ?? "")?.[1] ?? "")).toBe(true);
    expect([await res.text(), res.headers.get("Content-Type"), res.headers.get("Content-Security-Policy"), res.headers.get("Cache-Control"), res.headers.get("Referrer-Policy"), res.headers.get("X-Content-Type-Options"), corsHeaders(res)]).toEqual(["", null, null, "no-store", "no-referrer", "nosniff", []]);
    expect(await stateRows(g)).toBe(1);
    const viaPost = recordingD1(hub.d1.members);
    const g2 = await seedGuild(hub);
    const body = { guild_id: g2.guildId, ...(enroll ? { invite_code: (await createInvite(hub, g2)).code } : {}) };
    expect((await hub.call(post(path.replace("begin", "start"), body, { "CF-Connecting-IP": freshIp() }), viaPost.db)).status).toBe(200);
    expect(sqls(viaGet.log)).toEqual(sqls(viaPost.log));
  });

  it("the invite is checked, not redeemed, and its code is in no header, no body and no console line", async () => {
    const g = await seedGuild(hub);
    const { code, inviteId } = await createInvite(hub, g);
    const spies = (["log", "info", "warn", "error", "debug"] as const).map((m) => vi.spyOn(console, m));
    const res = await hub.call(get(`${ENROLL}?guild_id=${g.guildId}&invite_code=${code}`));
    expect(res.status).toBe(302);
    expect([...res.headers.values(), await res.text()].some((v) => v.includes(code))).toBe(false);
    expect(spies.map((s) => s.mock.calls.length)).toEqual([0, 0, 0, 0, 0]);
    spies.forEach((s) => s.mockRestore());
    expect(await hub.count("SELECT count(*) AS n FROM invite WHERE invite_id = ? AND redeemed_at IS NULL", inviteId)).toBe(1);
  });
});

describe("errors: the start's own JSON, or the fixed-message page for a browser", () => {
  const WRONG = "AbCdEfGhIjKlMnOpQrStUv"; // a well-formed invite code no guild has
  const cases = async (): Promise<[string, string, number, string][]> => {
    const g = await seedGuild(hub);
    const frozen = await seedGuild(hub, "frozen");
    const { code } = await createInvite(hub, g);
    const id = g.guildId;
    return [
      ["an unknown key", `${LOGIN}?guild_id=${id}&x=1`, 400, "bad_request"], ["linked_roles", `${LOGIN}?guild_id=${id}&linked_roles=true`, 400, "bad_request"],
      ["a repeated guild_id", `${LOGIN}?guild_id=${id}&guild_id=${id}`, 400, "bad_request"], ["no query", LOGIN, 400, "bad_request"], ["a bare ?", `${LOGIN}?`, 400, "bad_request"],
      ["a repeated invite_code", `${ENROLL}?guild_id=${id}&invite_code=${code}&invite_code=${code}`, 400, "bad_request"], ["an empty guild_id", `${LOGIN}?guild_id=`, 400, "bad_request"],
      ["an invite on a login", `${LOGIN}?guild_id=${id}&invite_code=${code}`, 400, "bad_request"], ["an enroll without an invite", `${ENROLL}?guild_id=${id}`, 400, "bad_request"],
      ["a malformed guild id", `${LOGIN}?guild_id=nope`, 400, "bad_request"], ["an unknown guild", `${LOGIN}?guild_id=${"0".repeat(32)}`, 404, "guild_not_found"],
      ["a frozen guild", `${LOGIN}?guild_id=${frozen.guildId}`, 403, "guild_frozen"], ["a wrong invite", `${ENROLL}?guild_id=${id}&invite_code=${WRONG}`, 403, "invite_invalid"],
      ["a malformed invite", `${ENROLL}?guild_id=${id}&invite_code=short`, 403, "invite_invalid"], ["a huge invite", `${ENROLL}?guild_id=${id}&invite_code=${"x".repeat(2000)}`, 413, "body_too_large"],
    ];
  };

  it("JSON by default, for application/json and for any Accept that does not prefer html: no cookie, no Location", async () => {
    for (const [what, url, status, code] of await cases()) {
      for (const accept of [undefined, "application/json", "text/html;q=0.1, application/json"]) {
        const res = await hub.call(get(url, accept === undefined ? {} : { Accept: accept }));
        expect([what, res.status, await res.json(), res.headers.get("Content-Type"), res.headers.get("Set-Cookie"), res.headers.get("Location")]).toEqual([what, status, { ok: false, error: code }, "application/json", null, null]);
      }
    }
  });

  it("a browser (Accept text/html) gets the fixed-message page with the same status, the code and no-store; no script; the invite is not echoed", async () => {
    for (const [what, url, status, code] of await cases()) {
      const res = await hub.call(get(url, { Accept: "text/html" }));
      const text = await res.text();
      expect([what, res.status, Object.fromEntries([...res.headers].filter(([k]) => k in PAGE_HEADERS)), text.includes(`<code>${code}</code>`), text.includes(`<p>${ERROR_MESSAGES[code] ?? GENERIC_MESSAGE}</p>`), /<script|invite_code|xxxxxxxx/.test(text) || text.includes(WRONG), res.headers.get("Set-Cookie"), res.headers.get("Location")]).toEqual([what, status, PAGE_HEADERS, true, true, false, null, null]);
    }
  });

  it("refusing the query writes nothing: a refused key or shape reaches no write and stores no state", async () => {
    const g = await seedGuild(hub);
    for (const q of [`guild_id=${g.guildId}&x=1`, `guild_id=${g.guildId}&guild_id=${g.guildId}`, `guild_id=${g.guildId}&linked_roles=true`, ""]) {
      const rec = recordingD1(hub.d1.members);
      expect((await hub.call(get(`${LOGIN}?${q}`), rec.db)).status).toBe(400);
      expect(rec.log.filter((r) => r.batch !== null || !/^SELECT /.test(r.sql))).toEqual([]);
    }
    expect(await stateRows(g)).toBe(0);
  });

  it("a prefetch (Sec-Purpose or Purpose naming prefetch, any case) is 400 bad_request before the start: no D1 statement, no cookie", async () => {
    const g = await seedGuild(hub);
    const { code } = await createInvite(hub, g);
    for (const [path, q] of [[LOGIN, `guild_id=${g.guildId}`], [ENROLL, `guild_id=${g.guildId}&invite_code=${code}`]] as const) {
      for (const purpose of [{ "Sec-Purpose": "prefetch" }, { "Sec-Purpose": "prefetch;prerender" }, { Purpose: "Prefetch" }]) {
        for (const accept of ["application/json", "text/html"]) {
          const rec = recordingD1(hub.d1.members);
          const res = await hub.call(get(`${path}?${q}`, { ...purpose, Accept: accept }), rec.db);
          const text = await res.text();
          expect([res.status, accept === "text/html" ? text.includes("<code>bad_request</code>") : JSON.parse(text), res.headers.get("Set-Cookie"), res.headers.get("Location"), rec.log.length]).toEqual([400, accept === "text/html" ? true : { ok: false, error: "bad_request" }, null, null, 0]);
        }
      }
    }
    expect(await stateRows(g)).toBe(0);
  });

  it("the same limiter, keyed by the original client address: the 11th attempt from one client is 429 rate_limited with Retry-After (a page for a browser); another client still starts", async () => {
    const g = await seedGuild(hub);
    const ip = { "CF-Connecting-IP": "198.51.100.77" };
    for (let i = 0; i < hub.limits.oauth.perClient; i++) expect((await hub.call(get(`${LOGIN}?guild_id=${g.guildId}`, ip))).status).toBe(302);
    expect((await hub.call(get(`${LOGIN}?guild_id=${g.guildId}`, { "CF-Connecting-IP": "198.51.100.78" }))).status).toBe(302);
    const [json, page] = await Promise.all([hub.call(get(`${LOGIN}?guild_id=${g.guildId}`, ip)), hub.call(get(`${LOGIN}?guild_id=${g.guildId}`, { ...ip, Accept: "text/html" }))]);
    expect([json.status, await json.json(), json.headers.get("Retry-After") !== null, page.status, page.headers.get("Retry-After") === json.headers.get("Retry-After"), (await page.text()).includes("<code>rate_limited</code>")]).toEqual([429, { ok: false, error: "rate_limited" }, true, 429, true, true]);
  });
});

describe("methods", () => {
  it.each([ENROLL, LOGIN])("%s: HEAD, POST, PUT, DELETE and OPTIONS are 405 Allow GET before any D1 statement, with Accept text/html too", async (path) => {
    const g = await seedGuild(hub);
    for (const method of ["HEAD", "POST", "PUT", "DELETE", "OPTIONS"]) {
      const rec = recordingD1(hub.d1.members);
      const res = await hub.call(get(`${path}?guild_id=${g.guildId}`, { Accept: "text/html" }, method), rec.db);
      expect([method, res.status, res.headers.get("Allow"), corsHeaders(res), rec.log.length]).toEqual([method, 405, "GET", [], 0]);
      if (method !== "HEAD") expect(await res.json()).toEqual({ ok: false, error: "method not allowed" });
    }
    expect([await stateRows(g), hub.now]).toEqual([0, T0]);
  });
});

// hub-v-bnet-start-begin (V5; KITGUIDE D-034, Guild trust G1): the sealed ticket and state (src/auth/bnet-seal.ts), the
// __Host-kg_bnet cookie, POST /v1/verify/bnet/start (signed) and GET /v1/verify/bnet/begin (ticket -> 302 to Battle.net).
// Local D1, throwaway keys, a fake BnetIdP object through the deps (the pure buildBnetAuthorizeUrl): nothing reaches the
// network and HttpBnetIdP is never constructed. The redirect host differs from the request host on purpose.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { buildBnetAuthorizeUrl, type BnetIdP } from "../../src/auth/bnet.ts";
import { openBnetState, openBnetTicket, sealBnetState, sealBnetTicket } from "../../src/auth/bnet-seal.ts";
import { BNET_STATE_COOKIE, bnetStateCookie, CLEAR_BNET_STATE_COOKIE, CLEAR_STATE_COOKIE, OAUTH_STATE_TTL_MS, STATE_COOKIE, stateCookie } from "../../src/auth/oauth-state.ts";
import { bnetErrorPage, callbackErrorPage } from "../../src/callback-page.ts";
import { importHubKeys, lookupHash, type HubKeys } from "../../src/crypto/at-rest.ts";
import { concatBytes, fromBase64, randomBytes, toBase64Url, utf8Bytes } from "../../src/crypto/encoding.ts";
import { QUERIES } from "../../src/db/queries.ts";
import { BEGIN_ROUTES, SIGNED_ROUTES } from "../../src/index.ts";
import { makeValidator } from "../contract/mini-schema.ts";
import { ROOT } from "../helpers.ts";
import { newId } from "../helpers-d1.ts";
import { addMember, b64Key, findLeaks, HOST, MIN, openHub, recordingD1, seedGuild, T0, type Hub, type Seeded, type TestMember } from "../helpers-hub.ts";
import { SCALED } from "../helpers-limits.ts";

const [START, BEGIN, TTL] = ["/v1/verify/bnet/start", "/v1/verify/bnet/begin", OAUTH_STATE_TTL_MS];
const REDIRECT = "https://verify.example.org/v1/verify/bnet/callback";
const fakeBnet: BnetIdP = { authorizeUrl: (state) => buildBnetAuthorizeUrl({ clientId: "test-client", redirectUri: REDIRECT }, state), listCharacters: () => Promise.reject(new Error("unused")) };
const startDoc = makeValidator(JSON.parse(readFileSync(join(ROOT, "formats/guildhub-verify/v1/start.schema.json"), "utf8")) as Record<string, unknown>);
const ALPHA = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

let hub: Hub, keys: HubKeys, configured = true;
beforeAll(async () => {
  hub = await openHub({ limits: SCALED });
  const base = hub.deps.bind(hub);
  hub.deps = async (db, log) => ({ ...(await base(db, log)), ...(configured ? { bnet: () => fakeBnet } : {}) }); // unconfigured: no BNET_* secrets, ConfigError
  keys = (await hub.deps()).keys;
});
afterAll(() => hub.dispose());

let ipN = 0;
const getBegin = (q: string, headers: Record<string, string> = {}, ip = `203.0.113.${(++ipN % 250) + 1}`) => new Request(`${HOST}${BEGIN}${q}`, { headers: { "CF-Connecting-IP": ip, ...headers } });
const ticketOf = async (g: Seeded, m: TestMember = g.owner): Promise<string> => {
  const doc = (await (await hub.signed(m.device, g.guildId, "POST", START)).json()) as { begin_url: string };
  return new URL(doc.begin_url).searchParams.get("t") ?? "";
};
const batched = (log: { sql: string; batch: number | null; meta?: unknown }[]) => log.filter((r) => r.batch !== null && r.meta !== undefined).map((r) => r.sql);
const unconfigured = async <T>(f: () => Promise<T>): Promise<T> => {
  configured = false;
  try {
    return await f();
  } finally {
    configured = true;
  }
};
const flip = (text: string, i: number) => {
  const b = fromBase64(text) ?? new Uint8Array(1);
  b.set([(b.at(i) ?? 0) ^ 1], i < 0 ? b.length + i : i);
  return toBase64Url(b);
};
/** Seal arbitrary bytes under `keys` with a purpose label, as bnet-seal does, to reach the payload checks behind the tag. */
const forge = async (payload: unknown, purpose = "kitguide-hub/bnet-ticket/v1", k: HubKeys = keys) => {
  const iv = randomBytes(12);
  const pt = payload instanceof Uint8Array ? payload : utf8Bytes(typeof payload === "string" ? payload : JSON.stringify(payload));
  return toBase64Url(concatBytes(k.dataKeyId, iv, new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: utf8Bytes(purpose) }, k.data, pt))));
};

describe("A. the sealed ticket", () => {
  const [G, M] = [newId(), newId()];
  it("round trip; key id || IV || ciphertext || tag, unpadded base64url; a fresh IV each time; open until expires_at", async () => {
    const t = await sealBnetTicket(keys, { guild_id: G, member_id: M }, T0);
    const payload = { guild_id: G, member_id: M, expires_at: T0 + TTL };
    const raw = fromBase64(t) ?? new Uint8Array();
    expect([/^[A-Za-z0-9_-]+$/.test(t), [...raw.slice(0, 4)], raw.byteLength]).toEqual([true, [...keys.dataKeyId], 4 + 12 + JSON.stringify(payload).length + 16]);
    expect([await openBnetTicket(keys, t, T0), await openBnetTicket(keys, t, T0 + TTL - 1)]).toEqual([payload, payload]);
    expect(await sealBnetTicket(keys, { guild_id: G, member_id: M }, T0)).not.toBe(t);
  });

  it("every failure is null, never a throw: encoding, length, key, purpose, tag, shape, expiry", async () => {
    const t = await sealBnetTicket(keys, { guild_id: G, member_id: M }, T0);
    const other = await importHubKeys({ HUB_DATA_KEY: b64Key(), HUB_LOOKUP_KEY: b64Key() });
    const ok = { guild_id: G, member_id: M, expires_at: T0 + TTL };
    const state = await sealBnetState(keys, { ...ok, browser_hash: "h".repeat(43) }, T0);
    const cases: [string, unknown][] = [
      ["a number", 42], ["empty", ""], ["padded", `${t}=`], ["a + sign", `+${t.slice(1)}`], ["a space", ` ${t}`], ["short", t.slice(0, 40)], ["huge", "A".repeat(10_000)],
      ["key id flipped", flip(t, 0)], ["IV flipped", flip(t, 6)], ["ciphertext flipped", flip(t, 30)], ["tag flipped", flip(t, -1)],
      ["another data key", await sealBnetTicket(other, { guild_id: G, member_id: M }, T0)], ["the right key id, another key", await forge(ok, undefined, { ...other, dataKeyId: keys.dataKeyId })],
      ["a state's sealed part", state.slice(33)], ["the state purpose", await forge(ok, "kitguide-hub/bnet-state/v1")], ["the at-rest purpose", await forge(ok, "kitguide-hub/at-rest/v1")],
      ["bad JSON", await forge("{")], ["bad UTF-8", await forge(Uint8Array.of(0xff, 0xfe))], ["an array", await forge([G, M])], ["an extra key", await forge({ ...ok, x: 1 })],
      ["a missing key", await forge({ guild_id: G, member_id: M })], ["an upper-case id", await forge({ ...ok, guild_id: G.toUpperCase() })], ["a 31-hex id", await forge({ ...ok, member_id: M.slice(1) })],
      ["a fractional expiry", await forge({ ...ok, expires_at: T0 + 0.5 })], ["a string expiry", await forge({ ...ok, expires_at: String(T0 + TTL) })],
    ];
    for (const [what, v] of cases) expect([what, await openBnetTicket(keys, v as string, T0)]).toEqual([what, null]);
    expect([await openBnetTicket(keys, t, T0 + TTL), await openBnetTicket(keys, t, T0 + TTL + MIN)]).toEqual([null, null]);
  });
});

describe("B. the sealed state", () => {
  const [G, G2, M] = [newId(), newId(), newId()];
  it("<guild>.<sealed>, the browser hash inside; a swapped or malformed prefix, tamper, a ticket, a re-encoding or expiry is null", async () => {
    const binding = toBase64Url(randomBytes(32));
    const browser_hash = toBase64Url(await lookupHash(keys, "bnet-browser", binding));
    const s = await sealBnetState(keys, { guild_id: G, member_id: M, browser_hash }, T0);
    const sealed = s.slice(33);
    expect([s.slice(0, 33), await openBnetState(keys, s, T0)]).toEqual([`${G}.`, { guild_id: G, member_id: M, expires_at: T0 + TTL, browser_hash }]);
    const alt = sealed.slice(0, -1) + (ALPHA[ALPHA.indexOf(sealed.at(-1) ?? "") ^ 1] ?? ""); // the same bytes, a non-canonical last character
    expect(fromBase64(alt)).toEqual(fromBase64(sealed));
    const ticket = await sealBnetTicket(keys, { guild_id: G, member_id: M }, T0);
    const ok = { guild_id: G, member_id: M, expires_at: T0 + TTL };
    const cases: [string, unknown][] = [
      ["another guild's prefix", `${G2}.${sealed}`], ["an upper-case prefix", `${G.toUpperCase()}.${sealed}`], ["no prefix", sealed], ["an empty prefix", `.${sealed}`], ["two dots", `${s}.x`],
      ["tampered", `${G}.${flip(sealed, 40)}`], ["a ticket", `${G}.${ticket}`], ["re-encoded", `${G}.${alt}`], ["undefined", undefined],
      ["a short browser hash", `${G}.${await forge({ ...ok, browser_hash: "x" }, "kitguide-hub/bnet-state/v1")}`], ["no browser hash", `${G}.${await forge(ok, "kitguide-hub/bnet-state/v1")}`],
    ];
    for (const [what, v] of cases) expect([what, await openBnetState(keys, v as string, T0)]).toEqual([what, null]);
    expect(await openBnetTicket(keys, sealed, T0)).toBeNull();
    expect([await openBnetState(keys, s, T0 + TTL - 1) !== null, await openBnetState(keys, s, T0 + TTL)]).toEqual([true, null]);
  });
});

describe("C. the cookie helpers", () => {
  it("__Host-kg_bnet with exactly Path=/; HttpOnly; Secure; SameSite=Lax and Max-Age 600 / 0; the Discord helpers unchanged", () => {
    expect([BNET_STATE_COOKIE, bnetStateCookie("abc"), CLEAR_BNET_STATE_COOKIE]).toEqual(["__Host-kg_bnet", "__Host-kg_bnet=abc; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=600", "__Host-kg_bnet=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0"]);
    expect([STATE_COOKIE, stateCookie("abc"), CLEAR_STATE_COOKIE]).toEqual(["__Host-kg_oauth", "__Host-kg_oauth=abc; Max-Age=600; Path=/; HttpOnly; Secure; SameSite=Lax", "__Host-kg_oauth=; Max-Age=0; Path=/; HttpOnly; Secure; SameSite=Lax"]);
  });
});

describe("D. POST /v1/verify/bnet/start", () => {
  it("is mounted signed, beside the begin route", () => {
    expect([SIGNED_ROUTES[START]?.[0], BEGIN_ROUTES[BEGIN]?.[0]]).toEqual(["POST", "GET"]);
  });

  it("200: the start document on the redirect origin (not the request host), expires_at now + 10 min, no-store; writes only request_nonce + trim", async () => {
    const g = await seedGuild(hub);
    const m = await addMember(hub, g.guildId);
    const signed = await hub.sign(m.device, g.guildId, "POST", START);
    const req = new Request(`https://elsewhere.example.net${START}`, { method: "POST", headers: signed.headers, body: "" });
    req.headers.set("Host", "elsewhere.example.net");
    const rec = recordingD1(hub.d1.members);
    const res = await hub.call(req, rec.db);
    const doc = (await res.json()) as { begin_url: string; expires_at: string };
    const url = new URL(doc.begin_url);
    expect([res.status, res.headers.get("Cache-Control"), startDoc(doc), doc.expires_at, url.origin + url.pathname, [...url.searchParams.keys()]]).toEqual([200, "no-store", true, new Date(T0 + 10 * MIN).toISOString().replace(".000Z", "Z"), `https://verify.example.org${BEGIN}`, ["t"]]);
    expect(await openBnetTicket(keys, url.searchParams.get("t") ?? "", T0)).toEqual({ guild_id: g.guildId, member_id: m.memberId, expires_at: T0 + TTL });
    expect(batched(rec.log)).toEqual([QUERIES.requestNonceInsert.sql, QUERIES.requestNonceTrim.sql]);
    for (const r of rec.log.filter((x) => x.batch === null)) expect(r.sql).toMatch(/^SELECT /);
  });

  it("unconfigured Battle.net: 503 hub_not_configured before any D1 statement", async () => {
    const g = await seedGuild(hub);
    const rec = recordingD1(hub.d1.members);
    const res = await unconfigured(async () => hub.call(await hub.sign(g.owner.device, g.guildId, "POST", START), rec.db));
    expect([res.status, await res.json(), rec.log.length]).toEqual([503, { ok: false, error: "hub_not_configured" }, 0]);
  });

  it("any body (even {}) is 400 bad_request with no batch; the guard refuses pending, suspended, frozen and closed; a replay is 401", async () => {
    const g = await seedGuild(hub);
    for (const rawBody of ["{}", " ", "null"]) {
      const rec = recordingD1(hub.d1.members);
      const res = await hub.call(await hub.sign(g.owner.device, g.guildId, "POST", START, undefined, { rawBody }), rec.db);
      expect([rawBody, res.status, await res.json(), rec.log.filter((r) => r.batch !== null)]).toEqual([rawBody, 400, { ok: false, error: "bad_request" }, []]);
    }
    const [frozen, closed] = [await seedGuild(hub, "frozen"), await seedGuild(hub, "closed")];
    const who: [string, Seeded, TestMember, string][] = [
      ["pending", g, await addMember(hub, g.guildId, "member", "pending"), "member_pending"], ["suspended", g, await addMember(hub, g.guildId, "member", "suspended"), "member_suspended"],
      ["frozen", frozen, frozen.owner, "guild_frozen"], ["closed", closed, closed.owner, "guild_closed"],
    ];
    for (const [what, gg, m, code] of who) {
      const res = await hub.signed(m.device, gg.guildId, "POST", START);
      expect([what, res.status, await res.json()]).toEqual([what, 403, { ok: false, error: code }]);
    }
    const req = await hub.sign(g.owner.device, g.guildId, "POST", START);
    expect([(await hub.call(req.clone())).status, await (await hub.call(req)).json()]).toEqual([200, { ok: false, error: "auth_replayed" }]);
  });
});

describe("E. GET /v1/verify/bnet/begin", () => {
  it("302 to Battle.net (wow.profile, the configured redirect) with the binding cookie and the headers; the state seals the ticket's member and the cookie's hash; only the reservation is written", async () => {
    const g = await seedGuild(hub);
    const t = await ticketOf(g);
    const before = await hub.count("SELECT count(*) AS n FROM request_nonce WHERE guild_id = ?", g.guildId);
    const rec = recordingD1(hub.d1.members);
    const res = await hub.call(getBegin(`?t=${t}`), rec.db);
    const loc = new URL(res.headers.get("Location") ?? "");
    const state = loc.searchParams.get("state") ?? "";
    const binding = /^__Host-kg_bnet=([A-Za-z0-9_-]{43}); Path=\/; HttpOnly; Secure; SameSite=Lax; Max-Age=600$/.exec(res.headers.get("Set-Cookie") ?? "")?.[1] ?? "";
    expect([res.status, loc.origin + loc.pathname, loc.searchParams.get("scope"), loc.searchParams.get("redirect_uri"), state.slice(0, 33), binding.length]).toEqual([302, "https://oauth.battle.net/authorize", "wow.profile", REDIRECT, `${g.guildId}.`, 43]);
    expect(await openBnetState(keys, state, T0)).toEqual({ guild_id: g.guildId, member_id: g.owner.memberId, expires_at: T0 + TTL, browser_hash: toBase64Url(await lookupHash(keys, "bnet-browser", binding)) });
    const cors = [...res.headers.keys()].filter((h) => h.startsWith("access-control"));
    expect([await res.text(), res.headers.get("Content-Type"), res.headers.get("Cache-Control"), res.headers.get("Referrer-Policy"), res.headers.get("X-Content-Type-Options"), cors]).toEqual(["", null, "no-store", "no-referrer", "nosniff", []]);
    const reserve: string[] = [QUERIES.attemptCount.sql, QUERIES.attemptCountTrim.sql];
    expect([new Set(rec.log.map((r) => r.batch).filter((b) => b !== null)).size, batched(rec.log).every((sql) => reserve.includes(sql))]).toEqual([1, true]);
    expect(await hub.count("SELECT count(*) AS n FROM request_nonce WHERE guild_id = ?", g.guildId)).toBe(before);
  });

  it("a prefetch (Sec-Purpose or Purpose, any case) is 400 bad_request before anything: no D1 statement, even unconfigured or with a bad query", async () => {
    const g = await seedGuild(hub);
    const t = await ticketOf(g);
    for (const purpose of [{ "Sec-Purpose": "prefetch" }, { "Sec-Purpose": "prefetch;prerender" }, { Purpose: "Prefetch" }]) {
      for (const [q, cfg] of [[`?t=${t}`, true], [`?t=${t}`, false], ["?x=1", true]] as const) {
        const rec = recordingD1(hub.d1.members);
        const call = () => hub.call(getBegin(q, purpose), rec.db);
        const res = await (cfg ? call() : unconfigured(call));
        expect([res.status, await res.json(), res.headers.get("Set-Cookie"), rec.log.length]).toEqual([400, { ok: false, error: "bad_request" }, null, 0]);
      }
    }
  });

  it("the query is exactly one non-empty t: anything else is 400 bad_request with no D1 statement, before the config check", async () => {
    const t = await ticketOf(await seedGuild(hub));
    for (const q of ["", "?", "?t=", `?t=${t}&t=${t}`, `?t=${t}&x=1`, `?x=1&t=${t}`, "?x=1", `?T=${t}`, `?=${t}`]) {
      for (const cfg of [true, false]) {
        const rec = recordingD1(hub.d1.members);
        const call = () => hub.call(getBegin(q), rec.db);
        const res = await (cfg ? call() : unconfigured(call));
        expect([q, cfg, res.status, await res.json(), rec.log.length]).toEqual([q, cfg, 400, { ok: false, error: "bad_request" }, 0]);
      }
    }
  });

  it("unconfigured is 503 hub_not_configured, and a bad or expired ticket 400 oauth_state_invalid, both with no reservation", async () => {
    const g = await seedGuild(hub);
    const t = await ticketOf(g);
    const rec = recordingD1(hub.d1.members);
    const res = await unconfigured(() => hub.call(getBegin(`?t=${t}`), rec.db));
    expect([res.status, await res.json(), rec.log.length]).toEqual([503, { ok: false, error: "hub_not_configured" }, 0]);
    const state = await sealBnetState(keys, { guild_id: g.guildId, member_id: g.owner.memberId, browser_hash: "h".repeat(43) }, T0);
    for (const [what, bad, at] of [["tampered", flip(t, 30), T0], ["a state", state, T0], ["a state's sealed part", state.slice(33), T0], ["garbage", "x".repeat(5000), T0], ["expired", t, T0 + TTL]] as const) {
      hub.now = at;
      const r = recordingD1(hub.d1.members);
      const out = await hub.call(getBegin(`?t=${encodeURIComponent(bad)}`), r.db);
      hub.now = T0;
      expect([what, out.status, await out.json(), out.headers.get("Set-Cookie"), r.log.length]).toEqual([what, 400, { ok: false, error: "oauth_state_invalid" }, null, 0]);
    }
  });

  it("the oauth limiter: past the client's limit, 429 rate_limited with Retry-After, as JSON and as the Battle.net page", async () => {
    const g = await seedGuild(hub);
    const t = await ticketOf(g);
    const ip = "198.51.100.91";
    for (let i = 0; i < SCALED.oauth.perClient; i++) expect((await hub.call(getBegin(`?t=${t}`, {}, ip))).status).toBe(302);
    const json = await hub.call(getBegin(`?t=${t}`, {}, ip));
    const page = await hub.call(getBegin(`?t=${t}`, { Accept: "text/html" }, ip));
    const retry = json.headers.get("Retry-After");
    expect([json.status, await json.json(), Number(retry) > 0, page.status, page.headers.get("Retry-After"), await page.text()]).toEqual([429, { ok: false, error: "rate_limited" }, true, 429, retry, await bnetErrorPage(429, "rate_limited").text()]);
  });
});

describe("F. browser errors", () => {
  it("begin answers the Battle.net page (status, code, Retry-After kept); enroll and login begin keep the Discord page", async () => {
    const t = await ticketOf(await seedGuild(hub));
    const html = { Accept: "text/html" };
    const cases: [string, Request, number, string, boolean][] = [
      ["bad query", getBegin("?x=1", html), 400, "bad_request", true], ["bad ticket", getBegin(`?t=${flip(t, 30)}`, html), 400, "oauth_state_invalid", true],
      ["prefetch", getBegin(`?t=${t}`, { ...html, "Sec-Purpose": "prefetch" }), 400, "bad_request", true],
      ["login begin", new Request(`${HOST}/v1/login/begin?x=1`, { headers: html }), 400, "bad_request", false], ["enroll begin", new Request(`${HOST}/v1/enroll/begin`, { headers: html }), 400, "bad_request", false],
    ];
    for (const [what, req, status, code, bnet] of cases) {
      const res = await hub.call(req);
      const want = bnet ? bnetErrorPage(status, code) : callbackErrorPage(status, code);
      expect([what, res.status, res.headers.get("Content-Type"), await res.text()]).toEqual([what, status, want.headers.get("Content-Type"), await want.text()]);
    }
    const res = await unconfigured(() => hub.call(getBegin(`?t=${t}`, html)));
    expect([res.status, await res.text()]).toEqual([503, await bnetErrorPage(503, "hub_not_configured").text()]);
  });
});

describe("G. no leak", () => {
  it("no member id, ticket, state or binding in a header (but Location / Set-Cookie), a body or a console line", async () => {
    const spies = (["log", "info", "warn", "error", "debug"] as const).map((m) => vi.spyOn(console, m));
    const g = await seedGuild(hub);
    const start = await hub.signed(g.owner.device, g.guildId, "POST", START);
    const startBody = await start.text();
    const t = new URL((JSON.parse(startBody) as { begin_url: string }).begin_url).searchParams.get("t") ?? "";
    const ok = await hub.call(getBegin(`?t=${t}`));
    const [loc, cookie] = [ok.headers.get("Location") ?? "", ok.headers.get("Set-Cookie") ?? ""];
    const state = new URL(loc).searchParams.get("state") ?? "";
    const binding = cookie.slice(BNET_STATE_COOKIE.length + 1, BNET_STATE_COOKIE.length + 44);
    const texts = [startBody.replace(t, ""), ...start.headers.values(), await ok.text(), ...[...ok.headers].filter(([k]) => k !== "location" && k !== "set-cookie").map(([, v]) => v), loc.replace(state, ""), cookie.replace(binding, "")];
    for (const [q, headers] of [[`?t=${flip(t, 30)}`, {}], [`?t=${t}&x=${g.owner.memberId}`, { Accept: "text/html" }], [`?t=${t}`, { Purpose: "prefetch" }]] as const) {
      const res = await hub.call(getBegin(q, headers));
      texts.push(await res.text(), ...res.headers.values());
    }
    expect(findLeaks(texts, [g.owner.memberId, t, state, state.slice(33), binding])).toEqual([]);
    expect(spies.map((s) => s.mock.calls.length)).toEqual([0, 0, 0, 0, 0]);
    spies.forEach((s) => s.mockRestore());
  });
});

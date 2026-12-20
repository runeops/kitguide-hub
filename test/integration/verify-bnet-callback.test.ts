// hub-v-bnet-callback (V7; KITGUIDE D-034, Guild trust G1): GET /v1/verify/bnet/callback, in order: config (503), the query,
// the sealed state and the __Host-kg_bnet cookie, the single-use take (tombstone bnet_state), Battle.net, one commit batch
// guarded by member migration 0014 with a bnet_verify audit row, then the result page or JSON. Local D1, throwaway keys, a
// fake BnetIdP object through the deps (each listCharacters call stands for the adapter's one token POST and one profile
// GET): nothing reaches the network and HttpBnetIdP is never constructed. Character names are invented.
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { BnetError, buildBnetAuthorizeUrl, type BnetCharacters, type BnetIdP } from "../../src/auth/bnet.ts";
import { sealBnetState, sealBnetTicket } from "../../src/auth/bnet-seal.ts";
import { BNET_STATE_COOKIE, CLEAR_BNET_STATE_COOKIE, CLEAR_STATE_COOKIE, newBrowserBinding, OAUTH_STATE_TTL_MS } from "../../src/auth/oauth-state.ts";
import { bnetErrorPage, bnetResultPage, callbackErrorPage } from "../../src/callback-page.ts";
import { lookupHash, type HubKeys } from "../../src/crypto/at-rest.ts";
import { toBase64Url } from "../../src/crypto/encoding.ts";
import type { D1Database, D1PreparedStatement } from "../../src/db/d1.ts";
import { QUERIES } from "../../src/db/queries.ts";
import { CALLBACK_ROUTES } from "../../src/index.ts";
import { bnetCharacterKey, canonicalKey } from "../../src/verify/names.ts";
import { addMember, findLeaks, HOST, openHub, recordingD1, seedGuild, T0, type Hub, type Seeded } from "../helpers-hub.ts";

const [CB, TTL, T1] = ["/v1/verify/bnet/callback", OAUTH_STATE_TTL_MS, T0 + 1000];
const calls: string[] = [];
let reply: () => Promise<BnetCharacters>, hub: Hub, keys: HubKeys, configured = true;
const fakeBnet: BnetIdP = { authorizeUrl: (s) => buildBnetAuthorizeUrl({ clientId: "test-client", redirectUri: `${HOST}${CB}` }, s), listCharacters: (code) => (calls.push(code), reply()) };
const blizzard = (...ks: string[]) => void (reply = () => Promise.resolve({ granted: true, characters: ks.map((k) => ({ name: k.split("-")[0] ?? "", surname: k.split("-")[1] ?? "" })) }));
beforeAll(async () => {
  hub = await openHub();
  const base = hub.deps.bind(hub);
  hub.deps = async (db, log) => ({ ...(await base(db, log)), ...(configured ? { bnet: () => fakeBnet } : {}) }); // unconfigured: no BNET_* secrets
  keys = (await hub.deps()).keys;
});
beforeEach(() => ((hub.now = T1), (calls.length = 0), blizzard()));
afterAll(() => hub.dispose());

interface Flow { readonly state: string; readonly binding: string; readonly code: string }
const flow = async (g: string, m: string, at = T1): Promise<Flow> => {
  const binding = newBrowserBinding();
  const state = await sealBnetState(keys, { guild_id: g, member_id: m, browser_hash: toBase64Url(await lookupHash(keys, "bnet-browser", binding)) }, at);
  return { state, binding, code: `code-${crypto.randomUUID()}` };
};
const cb = (q: string, cookie?: string, headers: Record<string, string> = {}, method = "GET") => new Request(`${HOST}${CB}${q}`, { method, headers: { ...(cookie === undefined ? {} : { Cookie: cookie }), ...headers } });
const go = (f: Flow, opts: { db?: D1Database; html?: boolean; extra?: string } = {}) =>
  hub.call(cb(`?code=${f.code}&state=${f.state}${opts.extra ?? ""}`, `${BNET_STATE_COOKIE}=${f.binding}`, opts.html ? { Accept: "text/html" } : {}), opts.db);
const claim = (g: string, m: string, key: string, state = "claimed", at = T0 + 5) =>
  hub.raw("INSERT INTO character_claim (guild_id, member_id, char_key, state, claimed_at, verified_at, decided_at) VALUES (?, ?, ?, ?, ?, ?, ?)", g, m, key, state, T0, state === "verified" ? at : null, ["approved", "rejected"].includes(state) ? at : null);
const all = async (sql: string, ...b: string[]) => (await hub.d1.members.prepare(sql).bind(...b).all()).results;
const claims = (g: string) => all("SELECT member_id, char_key, state, verified_at, decided_at FROM character_claim WHERE guild_id = ? ORDER BY member_id, char_key", g);
const audits = (g: string) => all("SELECT at, actor_member_id, action, subject_member_id FROM audit WHERE guild_id = ? AND action = 'bnet_verify'", g);
const taken = (g: string) => hub.count("SELECT count(*) AS n FROM tombstone WHERE guild_id = ? AND kind = 'bnet_state'", g);
const unconfigured = async <T>(f: () => Promise<T>): Promise<T> => {
  configured = false;
  try {
    return await f();
  } finally {
    configured = true;
  }
};
const fail = (code: string) => ({ ok: false, error: code });

describe("A. order and refusals before the take", () => {
  it("unconfigured is 503 hub_not_configured before any statement, the cookie cleared", async () => {
    const g = await seedGuild(hub);
    const rec = recordingD1(hub.d1.members);
    const res = await unconfigured(async () => go(await flow(g.guildId, g.owner.memberId), { db: rec.db }));
    expect([res.status, await res.json(), rec.log.length, calls.length, res.headers.get("Set-Cookie")]).toEqual([503, fail("hub_not_configured"), 0, 0, CLEAR_BNET_STATE_COOKIE]);
  });

  it("error=, a missing, repeated or empty code or state, a NUL or a malformed code: 400 with no statement and no Battle.net call", async () => {
    const g = await seedGuild(hub);
    const f = await flow(g.guildId, g.owner.memberId);
    const s = f.state;
    const cases: [string, string][] = [
      [`?error=access_denied&code=x&state=${s}`, "oauth_denied"], ["?error=access_denied", "oauth_denied"], ["", "oauth_state_invalid"], [`?state=${s}`, "oauth_state_invalid"], ["?code=x", "oauth_state_invalid"],
      [`?code=&state=${s}`, "oauth_state_invalid"], ["?code=x&state=", "oauth_state_invalid"], [`?code=x&code=y&state=${s}`, "oauth_state_invalid"], [`?code=x&state=${s}&state=${s}`, "oauth_state_invalid"],
      [`?code=x%00&state=${s}`, "oauth_denied"], [`?code=x&state=${s}&scope=wow%00`, "oauth_denied"], [`?code=x&state=${s}%00`, "oauth_denied"], [`?code=x&state=${s}&scope%00=x`, "oauth_denied"], [`?code=x&state=${s}&%00=`, "oauth_denied"], [`?code=${"x".repeat(513)}&state=${s}`, "oauth_denied"], [`?code=a%20b&state=${s}`, "oauth_denied"],
    ];
    for (const [q, code] of cases) {
      const rec = recordingD1(hub.d1.members);
      const res = await hub.call(cb(q, `${BNET_STATE_COOKIE}=${f.binding}`), rec.db);
      expect([q, res.status, await res.json(), rec.log.length, calls.length]).toEqual([q, 400, fail(code), 0, 0]);
    }
    expect((await go(f, { extra: "&scope=wow.profile&session_state=x" })).status).toBe(200); // extra parameters are allowed
  });

  it("a tampered, expired, other-guild or ticket state, or a missing, wrong, duplicate or malformed cookie: 400 oauth_state_invalid, nothing written, no call", async () => {
    const [g, g2] = [await seedGuild(hub), await seedGuild(hub)];
    const [f, other] = [await flow(g.guildId, g.owner.memberId), await flow(g.guildId, g.owner.memberId)];
    const ticket = await sealBnetTicket(keys, { guild_id: g.guildId, member_id: g.owner.memberId }, T1);
    const C = `${BNET_STATE_COOKIE}=${f.binding}`;
    const cases: [string, string, string | undefined][] = [
      ["tampered", `${f.state.slice(0, 60)}${f.state[60] === "A" ? "B" : "A"}${f.state.slice(61)}`, C], ["expired", (await flow(g.guildId, g.owner.memberId, T1 - TTL)).state, C],
      ["another guild's prefix", `${g2.guildId}.${f.state.slice(33)}`, C], ["a ticket", `${g.guildId}.${ticket}`, C], ["garbage", "x".repeat(4000), C],
      ["no cookie", f.state, undefined], ["another binding", f.state, `${BNET_STATE_COOKIE}=${other.binding}`], ["the cookie twice", f.state, `${C}; ${C}`],
      ["a short binding", f.state, `${BNET_STATE_COOKIE}=${f.binding.slice(1)}`], ["the Discord cookie", f.state, `__Host-kg_oauth=${f.binding}`],
    ];
    for (const [what, state, cookie] of cases) {
      const rec = recordingD1(hub.d1.members);
      const res = await hub.call(cb(`?code=${f.code}&state=${state}`, cookie), rec.db);
      expect([what, res.status, await res.json(), rec.log.length, calls.length]).toEqual([what, 400, fail("oauth_state_invalid"), 0, 0]);
    }
  });
});

describe("B. single use", () => {
  it("the take is one tombstone keyed by the bnet-state hash, expiring with the state; a replay is 400 with no Battle.net call and no write", async () => {
    const g = await seedGuild(hub);
    await claim(g.guildId, g.owner.memberId, "alpha-one");
    blizzard("alpha-one");
    const f = await flow(g.guildId, g.owner.memberId);
    expect([(await go(f)).status, calls]).toEqual([200, [f.code]]);
    const t = await all("SELECT kind, key_hash, created_at, expires_at FROM tombstone WHERE guild_id = ? AND kind = 'bnet_state'", g.guildId);
    expect(t).toEqual([{ kind: "bnet_state", key_hash: [...(await lookupHash(keys, "bnet-state", f.state))], created_at: T1, expires_at: T1 + TTL }]);
    const [before, rec] = [await claims(g.guildId), recordingD1(hub.d1.members)];
    const res = await go(f, { db: rec.db });
    expect([res.status, await res.json(), calls.length, rec.log.map((r) => r.sql), await claims(g.guildId), (await audits(g.guildId)).length]).toEqual([400, fail("oauth_state_invalid"), 1, [QUERIES.tombstoneAdd.sql], before, 1]);
  });
});

describe("C. Battle.net refusals", () => {
  it("scope not granted is 502 bnet_scope_mismatch, any failure 502 bnet_unavailable; the state is consumed and nothing else stored", async () => {
    const cases: [() => Promise<BnetCharacters>, string][] = [
      [() => Promise.resolve({ granted: false, characters: [] }), "bnet_scope_mismatch"], [() => Promise.reject(new BnetError("status 500")), "bnet_unavailable"],
      [() => Promise.reject(new Error("anything")), "bnet_unavailable"], [() => Promise.resolve({ granted: true, characters: "x" as never }), "bnet_unavailable"],
    ];
    for (const [r, code] of cases) {
      const g = await seedGuild(hub);
      await claim(g.guildId, g.owner.memberId, "alpha-one");
      reply = r;
      const res = await go(await flow(g.guildId, g.owner.memberId));
      expect([code, res.status, await res.json(), (await claims(g.guildId)).map((c) => c["state"]), (await audits(g.guildId)).length, await taken(g.guildId)]).toEqual([code, 502, fail(code), ["claimed"], 0, 1]);
    }
  });
});

describe("D. matching (Q5)", () => {
  it("every transition, one commit batch [audit, updates], unclaimed Battle.net keys never stored, rows not on the account untouched", async () => {
    const g = await seedGuild(hub);
    const [m, r] = [g.owner.memberId, (await addMember(hub, g.guildId)).memberId];
    const mine: [string, string][] = [["alpha-one", "claimed"], ["bravo-one", "claimed"], ["charl-one", "claimed"], ["delta-one", "rejected"], ["echo-one", "rejected"], ["foxtr-one", "contested"],
      ["golf-one", "contested"], ["hotel-one", "verified"], ["india-one", "approved"], ["juliet-one", "claimed"], ["kilo-one", "rejected"]];
    for (const [k, st] of mine) await claim(g.guildId, m, k, st);
    for (const [k, st] of [["bravo-one", "verified"], ["charl-one", "approved"], ["echo-one", "verified"], ["foxtr-one", "claimed"], ["golf-one", "verified"], ["romeo-rival", "claimed"]] as const) await claim(g.guildId, r, k, st);
    reply = () => Promise.resolve({ granted: true, characters: [{ name: "ALPHA", surname: "One" }, ...["bravo", "charl", "delta", "echo", "foxtr", "golf", "hotel", "india"].map((n) => ({ name: n, surname: "one" })), { name: "romeo", surname: "rival" }, { name: "zulu", surname: "stranger" }] });
    const before = (await claims(g.guildId)).filter((c) => c["member_id"] === r);
    const rec = recordingD1(hub.d1.members);
    const res = await go(await flow(g.guildId, m), { db: rec.db });
    expect([res.status, await res.json()]).toEqual([200, { matched: ["alpha-one", "bravo-one", "charl-one", "delta-one", "echo-one", "foxtr-one", "golf-one", "hotel-one", "india-one"], contested: 4, unmatched: 2 }]);
    const row = (k: string, state: string, verified_at: number | null = null, decided_at: number | null = null) => ({ member_id: m, char_key: k, state, verified_at, decided_at });
    expect((await claims(g.guildId)).filter((c) => c["member_id"] === m)).toEqual([
      row("alpha-one", "verified", T1), row("bravo-one", "contested"), row("charl-one", "contested"), row("delta-one", "verified", T1), row("echo-one", "contested"), row("foxtr-one", "verified", T1),
      row("golf-one", "contested"), row("hotel-one", "verified", T0 + 5), row("india-one", "approved", null, T0 + 5), row("juliet-one", "claimed"), row("kilo-one", "rejected", null, T0 + 5),
    ]);
    expect([(await claims(g.guildId)).filter((c) => c["member_id"] === r), await audits(g.guildId)]).toEqual([before, [{ at: T1, actor_member_id: m, action: "bnet_verify", subject_member_id: m }]]);
    const [V, VR] = [QUERIES.characterClaimVerify.sql, QUERIES.characterClaimVerifyRejected.sql];
    expect([rec.log.filter((x) => x.batch === 0).map((x) => x.sql), rec.log.filter((x) => x.batch === 1).map((x) => x.sql), new Set(rec.log.map((x) => x.batch))]).toEqual([[QUERIES.tombstoneAdd.sql], [QUERIES.auditInsert.sql, V, V, V, VR, VR, V, QUERIES.characterClaimList.sql], new Set([null, 0, 1])]);
    for (const x of rec.log.filter((y) => y.batch === null)) expect(x.sql).toMatch(/^SELECT /);
    expect(calls.length).toBe(1);
  });

  it("claims unlinked between the pre-reads and the batch (updated, kept contested, verified, unmatched) are never named or counted; the rest commits as usual", async () => {
    const g = await seedGuild(hub);
    const [m, r] = [g.owner.memberId, (await addMember(hub, g.guildId)).memberId];
    for (const [k, st] of [["alpha-one", "claimed"], ["bravo-one", "claimed"], ["foxtr-one", "claimed"], ["golf-one", "contested"], ["hotel-one", "verified"], ["india-one", "approved"], ["kilo-one", "claimed"], ["lima-one", "claimed"]] as const) await claim(g.guildId, m, k, st);
    for (const k of ["foxtr-one", "golf-one"]) await claim(g.guildId, r, k, "verified");
    blizzard("alpha-one", "bravo-one", "foxtr-one", "golf-one", "hotel-one", "india-one");
    const unlink = "DELETE FROM character_claim WHERE guild_id = ? AND member_id = ? AND char_key IN ('bravo-one', 'golf-one', 'hotel-one', 'kilo-one')";
    const rec = recordingD1(hub.d1.members, (sqls) => (sqls[0] === QUERIES.auditInsert.sql ? hub.raw(unlink, g.guildId, m) : undefined));
    const [res, page] = [await go(await flow(g.guildId, m), { db: rec.db }), await go(await flow(g.guildId, m), { html: true })];
    expect([res.status, await res.json(), (await claims(g.guildId)).filter((c) => c["member_id"] === m).map((c) => [c["char_key"], c["state"]])]).toEqual([200, { matched: ["alpha-one", "foxtr-one", "india-one"], contested: 1, unmatched: 1 }, [["alpha-one", "verified"], ["foxtr-one", "contested"], ["india-one", "approved"], ["lima-one", "claimed"]]]);
    expect([(await audits(g.guildId)).length, await page.text()]).toEqual([2, await bnetResultPage({ matched: ["alpha-one", "foxtr-one", "india-one"], contested: 1, unmatched: 1 }).text()]);
  });

  it("one key's claims at the 1,000-row read cap: 500 before the batch, never a decision on a cut read (holder or own row past the cut)", async () => {
    const many = "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 1000)";
    for (const [own, holder] of [["rejected", false], ["claimed", true]] as const) {
      const g = await seedGuild(hub);
      await claim(g.guildId, g.owner.memberId, "alpha-one", own);
      await hub.raw(`${many} INSERT INTO member (guild_id, member_id, role, status, created_at, updated_at) SELECT ?, printf('%032x', i), 'member', 'active', ?, ? FROM n`, g.guildId, T0, T0);
      await hub.raw(`${many} INSERT INTO character_claim (guild_id, member_id, char_key, state, claimed_at) SELECT ?, printf('%032x', i), 'alpha-one', 'claimed', ? FROM n`, g.guildId, T0);
      if (holder) await claim(g.guildId, (await addMember(hub, g.guildId)).memberId, "alpha-one", "verified"); // random ids sort past the 1,000 zero-led ones
      blizzard("alpha-one");
      const res = await go(await flow(g.guildId, g.owner.memberId));
      const mine = (await claims(g.guildId)).filter((c) => c["member_id"] === g.owner.memberId).map((c) => c["state"]);
      expect([own, res.status, await res.json(), mine, (await audits(g.guildId)).length, await taken(g.guildId)]).toEqual([own, 500, fail("internal_error"), [own], 0, 1]);
    }
  });

  it("0 matches (none listed, or no claims at all) still writes one bnet_verify audit row, actor = subject = the member", async () => {
    for (const [mine, want] of [[["alpha-one"], { matched: [], contested: 0, unmatched: 1 }], [[], { matched: [], contested: 0, unmatched: 0 }]] as const) {
      const g = await seedGuild(hub);
      for (const k of mine) await claim(g.guildId, g.owner.memberId, k);
      blizzard("zulu-stranger");
      const res = await go(await flow(g.guildId, g.owner.memberId));
      expect([res.status, await res.json(), (await claims(g.guildId)).map((c) => c["state"]), await audits(g.guildId)]).toEqual([200, want, mine.map(() => "claimed"), [{ at: T1, actor_member_id: g.owner.memberId, action: "bnet_verify", subject_member_id: g.owner.memberId }]]);
    }
  });
});

describe("E. commit refusals (Q7)", () => {
  const unchanged = async (g: Seeded, m: string, res: Response, status: number, code: string) =>
    expect([code, res.status, await res.json(), (await claims(g.guildId)).filter((c) => c["member_id"] === m).map((c) => c["state"]), (await audits(g.guildId)).length, await taken(g.guildId)]).toEqual([code, status, fail(code), ["claimed"], 0, 1]);

  it("member forgotten, pending or suspended, guild frozen or closed since begin: 403 with the exact code, the state consumed, nothing written", async () => {
    const cases: ["active" | "frozen" | "closed", "active" | "pending" | "suspended", string][] = [["active", "pending", "member_not_active"], ["active", "suspended", "member_suspended"], ["frozen", "active", "guild_frozen"], ["closed", "active", "guild_closed"]];
    for (const [gs, ms, code] of cases) {
      const g = await seedGuild(hub, gs);
      const m = (await addMember(hub, g.guildId, "member", ms)).memberId;
      await claim(g.guildId, m, "alpha-one");
      blizzard("alpha-one");
      await unchanged(g, m, await go(await flow(g.guildId, m)), 403, code);
    }
  });

  it("a member forgotten (POST /v1/me/forget) between a real start/begin and the callback: 403 member_not_active, the state consumed, nothing written", async () => {
    const g = await seedGuild(hub);
    const m = await addMember(hub, g.guildId);
    await claim(g.guildId, m.memberId, "alpha-one");
    blizzard("alpha-one");
    const t = new URL(((await (await hub.signed(m.device, g.guildId, "POST", "/v1/verify/bnet/start")).json()) as { begin_url: string }).begin_url).searchParams.get("t") ?? "";
    const begun = await hub.call(new Request(`${HOST}/v1/verify/bnet/begin?t=${t}`, { headers: { "CF-Connecting-IP": "203.0.113.9" } }));
    const state = new URL(begun.headers.get("Location") ?? "").searchParams.get("state") ?? "";
    const binding = /^__Host-kg_bnet=([A-Za-z0-9_-]{43});/.exec(begun.headers.get("Set-Cookie") ?? "")?.[1] ?? "";
    expect([begun.status, (await hub.signed(m.device, g.guildId, "POST", "/v1/me/forget", {})).status, await claims(g.guildId)]).toEqual([302, 200, []]);
    const res = await go({ state, binding, code: "code-forgotten" });
    expect([res.status, await res.json(), await claims(g.guildId), await audits(g.guildId), await taken(g.guildId), calls]).toEqual([403, fail("member_not_active"), [], [], 1, ["code-forgotten"]]);
    expect((await go({ state, binding, code: "code-forgotten" })).status).toBe(400); // consumed: a retry is a replay
  });

  it("a status change between the pre-reads and the batch: member migration 0014 aborts the whole batch with the same codes", async () => {
    for (const [sql, code] of [["UPDATE member SET status = 'suspended'", "member_suspended"], ["UPDATE member SET status = 'pending'", "member_not_active"], ["UPDATE guild SET status = 'frozen'", "guild_frozen"], ["UPDATE guild SET status = 'closed'", "guild_closed"]] as const) {
      const g = await seedGuild(hub);
      await claim(g.guildId, g.owner.memberId, "alpha-one");
      blizzard("alpha-one");
      const rec = recordingD1(hub.d1.members, (sqls) => (sqls[0] === QUERIES.auditInsert.sql ? hub.raw(`${sql} WHERE guild_id = ?`, g.guildId) : undefined));
      await unchanged(g, g.owner.memberId, await go(await flow(g.guildId, g.owner.memberId), { db: rec.db }), 403, code);
    }
  });

  it("another member verified as holder between the pre-reads and the batch: the holder index rolls everything back, 409 character_taken", async () => {
    const g = await seedGuild(hub);
    const r = await addMember(hub, g.guildId);
    await claim(g.guildId, g.owner.memberId, "alpha-one");
    blizzard("alpha-one");
    const rec = recordingD1(hub.d1.members, (sqls) => (sqls[0] === QUERIES.auditInsert.sql ? claim(g.guildId, r.memberId, "alpha-one", "verified") : undefined));
    await unchanged(g, g.owner.memberId, await go(await flow(g.guildId, g.owner.memberId), { db: rec.db }), 409, "character_taken");
  });
});

describe("F. page, JSON and no leak", () => {
  it("the page and the JSON carry the same values; no unmatched name, code, state or binding in D1, binds, console, body or headers", async () => {
    const spies = (["log", "info", "warn", "error", "debug"] as const).map((k) => vi.spyOn(console, k));
    const word = () => Array.from(crypto.getRandomValues(new Uint8Array(12)), (b) => String.fromCharCode(97 + (b % 26))).join("");
    const [name, surname] = [word(), word()];
    const bound: unknown[] = [];
    const spy = (db: D1Database): D1Database => {
      const raw = new WeakMap<D1PreparedStatement, D1PreparedStatement>();
      const wrap = (s: D1PreparedStatement): D1PreparedStatement => ((w: D1PreparedStatement) => (raw.set(w, s), w))({ bind: (...v) => (bound.push(...v), wrap(s.bind(...v))), run: () => s.run(), all: () => s.all() });
      return { prepare: (sql) => wrap(db.prepare(sql)), batch: (ss) => db.batch(ss.map((s) => raw.get(s) ?? s)) };
    };
    const texts: string[] = [], needles: string[] = [name, surname, `${name}-${surname}`];
    const out: Response[] = [];
    for (const html of [false, true]) {
      const g = await seedGuild(hub);
      const r = await addMember(hub, g.guildId);
      for (const k of ["alpha-one", "bravo-one", "kilo-one"]) await claim(g.guildId, g.owner.memberId, k);
      await claim(g.guildId, r.memberId, "bravo-one", "verified");
      reply = () => Promise.resolve({ granted: true, characters: [{ name: "alpha", surname: "one" }, { name: "bravo", surname: "one" }, { name, surname }] });
      const f = await flow(g.guildId, g.owner.memberId);
      const res = await go(f, { db: spy(hub.d1.members), html });
      out.push(res);
      texts.push(await res.clone().text(), ...res.headers.values());
      needles.push(f.code, f.state, f.state.slice(33), f.binding);
    }
    const [j, page] = out as [Response, Response];
    const body = (await j.json()) as { matched: string[]; contested: number; unmatched: number };
    expect([body, j.headers.get("Content-Type"), j.headers.get("Cache-Control"), page.headers.get("Cache-Control")]).toEqual([{ matched: ["alpha-one", "bravo-one"], contested: 1, unmatched: 1 }, "application/json", "no-store", "no-store"]);
    expect([page.status, page.headers.get("Content-Type"), await page.text()]).toEqual([200, "text/html; charset=utf-8", await bnetResultPage(body).text()]);
    for (const { name: t } of (await all("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_cf_%'")) as { name: string }[]) texts.push(JSON.stringify(await all(`SELECT * FROM "${t}"`)));
    texts.push(JSON.stringify(bound.map((b) => (b instanceof Uint8Array ? [...b] : b))), ...spies.flatMap((s) => s.mock.calls.map((c) => JSON.stringify(c))));
    expect(findLeaks(texts, needles)).toEqual([]);
    expect(spies.map((s) => s.mock.calls.length)).toEqual([0, 0, 0, 0, 0]);
    spies.forEach((s) => s.mockRestore());
  });
});

describe("G. the path: mount, cookie, pages", () => {
  it("is mounted in CALLBACK_ROUTES as GET callbackBnetVerify beside the Discord callback", () => {
    expect(Object.entries(CALLBACK_ROUTES).map(([p, [m, h]]) => [p, m, h.name])).toEqual([["/v1/oauth/callback", "GET", "oauthCallback"], [CB, "GET", "callbackBnetVerify"]]);
  });

  it("every response clears __Host-kg_bnet (200, 400, 403, 405, 409, 500, 502, 503); browser errors are the Battle.net page; the Discord callback is unchanged", async () => {
    const g = await seedGuild(hub, "frozen");
    const boom = recordingD1(hub.d1.members, () => Promise.reject(new Error("boom")));
    const html = { Accept: "text/html" };
    const cases: [string, () => Promise<Response>, number, string][] = [
      ["405", () => hub.call(cb("", undefined, {}, "POST")), 405, "method not allowed"], ["503", () => unconfigured(() => hub.call(cb("", undefined, html))), 503, "hub_not_configured"],
      ["400", () => hub.call(cb("?error=x", undefined, html)), 400, "oauth_denied"], ["403", async () => go(await flow(g.guildId, g.owner.memberId), { html: true }), 403, "guild_frozen"],
      ["500", async () => go(await flow(g.guildId, g.owner.memberId), { db: boom.db, html: true }), 500, "internal_error"],
      ["502", async () => ((reply = () => Promise.reject(new BnetError("x"))), go(await flow(g.guildId, g.owner.memberId), { html: true })), 502, "bnet_unavailable"],
    ];
    for (const [what, call, status, code] of cases) {
      const res = await call();
      const want = what === "405" ? JSON.stringify(fail(code)) : await bnetErrorPage(status, code).text();
      expect([what, res.status, res.headers.get("Set-Cookie"), await res.text()]).toEqual([what, status, CLEAR_BNET_STATE_COOKIE, want]);
    }
    const ok = await seedGuild(hub);
    expect((await go(await flow(ok.guildId, ok.owner.memberId))).headers.get("Set-Cookie")).toBe(CLEAR_BNET_STATE_COOKIE);
    const discord = await hub.call(new Request(`${HOST}/v1/oauth/callback?error=x`, { headers: html }));
    expect([discord.status, discord.headers.get("Set-Cookie"), await discord.text()]).toEqual([400, CLEAR_STATE_COOKIE, await callbackErrorPage(400, "oauth_state_invalid").text()]);
  });
});

describe("H. tenancy", () => {
  it("a state for guild A writes only in A; a state naming a member of B (not of A) is 403 member_not_active and writes nothing anywhere", async () => {
    const [a, b] = [await seedGuild(hub), await seedGuild(hub)];
    for (const g of [a, b]) await claim(g.guildId, g.owner.memberId, "alpha-one");
    blizzard("alpha-one");
    expect((await go(await flow(a.guildId, a.owner.memberId))).status).toBe(200);
    expect([(await claims(a.guildId)).map((c) => c["state"]), (await claims(b.guildId)).map((c) => c["state"]), (await audits(b.guildId)).length, await taken(b.guildId)]).toEqual([["verified"], ["claimed"], 0, 0]);
    const res = await go(await flow(a.guildId, b.owner.memberId));
    expect([res.status, await res.json(), (await audits(a.guildId)).length, (await audits(b.guildId)).length, (await claims(b.guildId)).map((c) => c["state"])]).toEqual([403, fail("member_not_active"), 1, 0, ["claimed"]]);
  });
});

describe("I. Q4: bnetCharacterKey", () => {
  it("joins name and surname with one hyphen after NFC and lower case; an invalid part is null", () => {
    expect([bnetCharacterKey("Alpha", "ONE"), bnetCharacterKey("Álpha", "one"), bnetCharacterKey("alpha", "one")]).toEqual(["alpha-one", "álpha-one", canonicalKey("alpha-one")]);
    for (const [n, s] of [["al-pha", "one"], ["alpha", "o-ne"], ["a", "one"], ["alpha", "o"], ["alpha1", "one"], ["x".repeat(25), "one"], ["alpha", ""], ["", "one"], ["alpha", "one two"], [1, "one"]] as const) {
      expect([n, s, bnetCharacterKey(n as string, s)]).toEqual([n, s, null]);
    }
  });
});

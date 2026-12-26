// hub-v-proof-isolation-leak (V11; KITGUIDE D-034, plan 3.8 T5/T6 and 3.9 T12): proof only, no src change. On the eight
// Battle.net verify routes (claim, unlink, GET /v1/me/characters, the officer queue and decide, start, begin, callback) guild
// A never reads or writes guild B's rows, even for the same character keys, and a ticket or state sealed for A with B's
// prefix fails closed. A run-time sentinel sweep over the eight routes (success, refusal and error paths; the callback on
// the real HttpBnetIdP over the fake Blizzard fetcher only, E13 in test/unit/outbound.test.ts) finds no secret, token,
// code, ticket, state, cookie or request value outside the one response that hands it out. access_token is pinned to the
// OAuth adapter files and bnetConfig errors name the key, never the value. Keys are random invented letter words; ids,
// keys and sentinels are made at run time; nothing reaches the network (openHub's dispose fails the file otherwise).
import { readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
import ts from "typescript";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { bnetConfig, HttpBnetIdP, type BnetIdP } from "../../src/auth/bnet.ts";
import { ConfigError, lookupHash } from "../../src/crypto/at-rest.ts";
import { toHex } from "../../src/crypto/encoding.ts";
import type { D1Database, D1PreparedStatement } from "../../src/db/d1.ts";
import { FakeBlizzard, fakeBnetSecrets, jsonResponse, profileWithSentinels, sentinel } from "../fake-blizzard.ts";
import { addMember, findLeaks, HOST, openHub, recordingD1, seedGuild, T0, type Hub, type TestMember } from "../helpers-hub.ts";
import { ROOT } from "../helpers.ts";

const [CLAIM, UNLINK, MINE, QUEUE, DECIDE, START, BEGIN, CB] = ["/v1/verify/bnet/claim", "/v1/verify/bnet/unlink", "/v1/me/characters", "/v1/admin/characters", "/v1/admin/characters/decide", "/v1/verify/bnet/start", "/v1/verify/bnet/begin", "/v1/verify/bnet/callback"];
const STATES = ["claimed", "verified", "contested", "approved", "rejected"];
const SECRET = sentinel(); // BNET_CLIENT_SECRET for every call of this file
const cfg = bnetConfig({ ...fakeBnetSecrets(HOST), BNET_CLIENT_SECRET: SECRET });
let fb = new FakeBlizzard(), hub: Hub;
const thrown: unknown[] = [], bound: unknown[] = [];
beforeAll(async () => {
  hub = await openHub();
  const base = hub.deps.bind(hub);
  const bnet = (): BnetIdP => {
    const real = new HttpBnetIdP(cfg, (url, init) => fb.fetch(url, init));
    return { authorizeUrl: (s) => real.authorizeUrl(s), listCharacters: (code) => real.listCharacters(code).catch((e: unknown) => ((thrown.push(e), Promise.reject(e as Error)))) };
  };
  hub.deps = async (db, log) => ({ ...(await base(db, log)), bnet });
});
afterAll(() => hub.dispose());

const word = () => Array.from(crypto.getRandomValues(new Uint8Array(10)), (b) => String.fromCharCode(97 + (b % 26))).join("");
const key = () => `${word()}-${word()}`;
const claimDoc = (keys: readonly string[]) => ({ format: "guildhub-verify", schema_version: 1, kind: "claim", characters: keys.map((k) => ({ key: k })) });
const decideDoc = (member_id: string, k: string, decision: string) => ({ format: "guildhub-verify", schema_version: 1, kind: "decide", member_id, key: k, decision });
const fail = (error: string) => ({ ok: false, error });
const rawClaim = (g: string, m: string, k: string, state: string) =>
  hub.raw("INSERT INTO character_claim (guild_id, member_id, char_key, state, claimed_at, verified_at, decided_at) VALUES (?, ?, ?, ?, ?, ?, ?)", g, m, k, state, T0, state === "verified" ? T0 + 1 : null, ["approved", "rejected"].includes(state) ? T0 + 1 : null);
const all = async (db: D1Database, sql: string, ...b: string[]) => (await db.prepare(sql).bind(...b).all()).results;
const tables = async (db: D1Database) => (await all(db, "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_cf_%' ORDER BY name")) as { name: string }[];
const mine = async (g: string, m: string) => (await all(hub.d1.members, "SELECT char_key, state FROM character_claim WHERE guild_id = ? AND member_id = ? ORDER BY char_key", g, m)).map((r) => [r["char_key"], r["state"]]);
/** Every row of guild `g` in every members-D1 table with a guild_id column (the limiter's included), fully ordered; BLOBs as byte arrays. */
const snap = async (g: string): Promise<Record<string, unknown[]>> => {
  const out: Record<string, unknown[]> = {};
  for (const { name } of await tables(hub.d1.members)) {
    const cols = (await all(hub.d1.members, "SELECT name FROM pragma_table_info(?)", name)).map((c) => `"${String(c["name"])}"`);
    if (cols.includes('"guild_id"')) out[name] = await all(hub.d1.members, `SELECT * FROM "${name}" WHERE guild_id = ? ORDER BY ${cols.join(", ")}`, g);
  }
  return out;
};
/** The members D1, recording every bound value into `bound`. */
const spy = (db: D1Database = hub.d1.members): D1Database => {
  const raw = new WeakMap<D1PreparedStatement, D1PreparedStatement>();
  const wrap = (s: D1PreparedStatement): D1PreparedStatement => ((w: D1PreparedStatement) => (raw.set(w, s), w))({ bind: (...v) => (bound.push(...v), wrap(s.bind(...v))), run: () => s.run(), all: () => s.all() });
  return { prepare: (sql) => wrap(db.prepare(sql)), batch: (ss) => db.batch(ss.map((s) => raw.get(s) ?? s)) };
};
const signed = async (who: TestMember, g: string, method: string, path: string, body?: unknown) => hub.call(await hub.sign(who.device, g, method, path, body), spy());
const profile = (keys: readonly string[]) => jsonResponse({ wow_accounts: [{ characters: keys.map((k) => ({ name: k.split("-")[0], surname: k.split("-")[1] })) }] });

interface Flow { readonly state: string; readonly cookie: string; readonly code: string }
let ip = 0;
/** The real start and begin for `m`; the code is a sentinel. */
const begin = async (m: TestMember, g: string): Promise<Flow & { t: string }> => {
  const t = new URL(((await (await hub.signed(m.device, g, "POST", START)).json()) as { begin_url: string }).begin_url).searchParams.get("t") ?? "";
  const res = await hub.call(new Request(`${HOST}${BEGIN}?t=${t}`, { headers: { "CF-Connecting-IP": `198.51.100.${(++ip % 250) + 1}` } }));
  expect(res.status).toBe(302);
  const cookie = /^__Host-kg_bnet=([A-Za-z0-9_-]{43});/.exec(res.headers.get("Set-Cookie") ?? "")?.[1] ?? "";
  return { t, state: new URL(res.headers.get("Location") ?? "").searchParams.get("state") ?? "", cookie, code: sentinel() };
};
const callbackReq = (f: Flow, state = f.state, cookie = f.cookie) => new Request(`${HOST}${CB}?code=${f.code}&state=${state}`, { headers: { Cookie: `__Host-kg_bnet=${cookie}` } });

/** Guilds A and B, each with an owner, officer o and members m and n. The same five keys in both: m holds them in the five
 * states (B's rotated by one), n holds two of them claimed and one key of its own guild (`own`). */
const world = async () => {
  const shared = [key(), key(), key(), key(), key()];
  const make = async (rot: number) => {
    const g = await seedGuild(hub);
    const [o, m, n, own] = [await addMember(hub, g.guildId, "officer"), await addMember(hub, g.guildId), await addMember(hub, g.guildId), key()];
    for (const [i, k] of shared.entries()) await rawClaim(g.guildId, m.memberId, k, STATES[(i + rot) % 5] ?? "");
    for (const k of [shared[0] ?? "", shared[1] ?? "", own]) await rawClaim(g.guildId, n.memberId, k, "claimed");
    return { id: g.guildId, owner: g.owner, o, m, n, own };
  };
  return { shared, A: await make(0), B: await make(1) };
};
type World = Awaited<ReturnType<typeof world>>;
const bIds = (w: World) => [w.B.id, ...[w.B.owner, w.B.o, w.B.m, w.B.n].map((x) => x.memberId)];

describe("A-F. cross-tenant isolation on the eight routes", () => {
  it("A. GET /v1/me/characters: each member sees exactly its own rows, never B's (same keys, other states) or another member's", async () => {
    const w = await world();
    const sorted = (pairs: string[][]) => pairs.sort(([a], [b]) => ((a ?? "") < (b ?? "") ? -1 : 1));
    const want = new Map([[w.A.m, sorted(w.shared.map((k, i) => [k, STATES[i] ?? ""]))], [w.B.m, sorted(w.shared.map((k, i) => [k, STATES[(i + 1) % 5] ?? ""]))]]);
    for (const G of [w.A, w.B]) {
      for (const who of [G.m, G.n]) {
        const res = await signed(who, G.id, "GET", MINE);
        const text = await res.text();
        const got = (JSON.parse(text) as { characters: { key: string; state: string }[] }).characters.map((c) => [c.key, c.state]);
        expect([res.status, got]).toEqual([200, want.get(who) ?? sorted([[w.shared[0] ?? "", "claimed"], [w.shared[1] ?? "", "claimed"], [G.own, "claimed"]])]);
        expect(findLeaks([text], [w.A.own, w.B.own].filter((k) => k !== G.own || who === G.m))).toEqual([]);
      }
    }
  });

  it("B. POST /v1/verify/bnet/claim in A with B's exact keys: B byte-identical, A's other members unchanged, B never bound", async () => {
    const w = await world();
    const [before, others] = [await snap(w.B.id), [await mine(w.A.id, w.A.m.memberId), await mine(w.A.id, w.A.o.memberId)]];
    bound.length = 0;
    const res = await signed(w.A.n, w.A.id, "POST", CLAIM, claimDoc([...w.shared, w.B.own]));
    expect([res.status, await res.json()]).toEqual([200, { ok: true, added: 4, removed: 1 }]);
    expect(await mine(w.A.id, w.A.n.memberId)).toEqual([...w.shared, w.B.own].sort().map((k) => [k, "claimed"]));
    expect([await snap(w.B.id), [await mine(w.A.id, w.A.m.memberId), await mine(w.A.id, w.A.o.memberId)], bound.filter((b) => bIds(w).includes(b as string))]).toEqual([before, others, []]);
  });

  it("C. POST /v1/verify/bnet/unlink in A: B's rows for the same keys and A's other members' rows untouched, B never bound", async () => {
    const w = await world();
    const [before, theirs] = [await snap(w.B.id), await mine(w.A.id, w.A.n.memberId)];
    bound.length = 0;
    const res = await signed(w.A.m, w.A.id, "POST", UNLINK, {});
    expect([res.status, await res.json(), await mine(w.A.id, w.A.m.memberId)]).toEqual([200, { ok: true, removed: 5 }, []]);
    expect([await snap(w.B.id), await mine(w.A.id, w.A.n.memberId), bound.filter((b) => bIds(w).includes(b as string))]).toEqual([before, theirs, []]);
  });

  it("D. start/begin: A's ticket (or state) with B's prefix is 400 oauth_state_invalid with no statement; A signing start for B is 401; B unchanged", async () => {
    const w = await world();
    const before = await snap(w.B.id);
    const crossStart = await signed(w.A.m, w.B.id, "POST", START);
    expect([crossStart.status, await crossStart.json()]).toEqual([401, fail("auth_invalid")]);
    const f = await begin(w.A.m, w.A.id); // positive control: the same ticket opens for A and A's limiter row is written
    for (const [what, t] of [["ticket with B's prefix", `${w.B.id}.${f.t}`], ["A's state re-prefixed with B", `${w.B.id}.${f.state.slice(33)}`], ["A's state as is", f.state]]) {
      const rec = recordingD1(hub.d1.members);
      const res = await hub.call(new Request(`${HOST}${BEGIN}?t=${t}`, { headers: { "CF-Connecting-IP": "192.0.2.7" } }), rec.db);
      expect([what, res.status, await res.json(), rec.log.length]).toEqual([what, 400, fail("oauth_state_invalid"), 0]);
    }
    const a = await snap(w.A.id);
    expect([await snap(w.B.id), (a["attempt"]?.length ?? 0) + (a["attempt_counter"]?.length ?? 0) > 0]).toEqual([before, true]);
  });

  it("E. callback: A's state with B's prefix fails closed (no Blizzard call, no statement); a member who left A and joined B writes nothing in B and nothing in A but the take", async () => {
    const w = await world();
    const f = await begin(w.A.m, w.A.id);
    const rec = recordingD1(hub.d1.members);
    fb = new FakeBlizzard();
    const cross = await hub.call(callbackReq(f, `${w.B.id}.${f.state.slice(33)}`), rec.db);
    expect([cross.status, await cross.json(), fb.calls.length, rec.log.length]).toEqual([400, fail("oauth_state_invalid"), 0, 0]);
    expect((await hub.signed(w.A.m.device, w.A.id, "POST", "/v1/me/forget", {})).status).toBe(200);
    await hub.tenant.query({ guildId: w.B.id, memberId: w.A.m.memberId }, "memberInsert", { role: "member", status: "active", created_at: T0, updated_at: T0 }); // the same member id joins B
    await rawClaim(w.B.id, w.A.m.memberId, w.B.own, "claimed");
    const [a0, b0] = [await snap(w.A.id), await snap(w.B.id)];
    fb = new FakeBlizzard().reply(new FakeBlizzard().token(), profile([...w.shared, w.B.own]));
    const res = await hub.call(callbackReq(f));
    expect([res.status, await res.json()]).toEqual([403, fail("member_not_active")]);
    const [a1, b1] = [await snap(w.A.id), await snap(w.B.id)];
    const was = new Set((a0["tombstone"] ?? []).map((r) => JSON.stringify(r)));
    expect([b1, { ...a1, tombstone: [] }, (a1["tombstone"] ?? []).filter((r) => !was.has(JSON.stringify(r))).map((r) => (r as { kind: string }).kind)]).toEqual([b0, { ...a0, tombstone: [] }, ["bnet_state"]]);
  });

  it("F. GET /v1/admin/characters: A's officer sees only A's unresolved claims; decide on a B member's claim is 404 (or 401 signed for B); B unchanged", async () => {
    const w = await world();
    const res = await signed(w.A.o, w.A.id, "GET", QUEUE);
    const text = await res.text();
    const got = (JSON.parse(text) as { claims: { member_id: string; key: string; state: string }[] }).claims.map((c) => JSON.stringify([c.member_id, c.key, c.state])).sort();
    const [m, n] = [w.A.m.memberId, w.A.n.memberId];
    const want = [[m, w.shared[0], "claimed"], [m, w.shared[2], "contested"], [n, w.shared[0], "claimed"], [n, w.shared[1], "claimed"], [n, w.A.own, "claimed"]].map((x) => JSON.stringify(x)).sort();
    expect([res.status, got, findLeaks([text], bIds(w))]).toEqual([200, want, []]);
    const before = await snap(w.B.id);
    bound.length = 0;
    const d = await signed(w.A.o, w.A.id, "POST", DECIDE, decideDoc(w.B.m.memberId, w.shared[4] ?? "", "approve")); // B's m holds it claimed
    expect([d.status, await d.json(), bound.includes(w.B.id)]).toEqual([404, fail("unknown_character"), false]);
    const d2 = await signed(w.A.o, w.B.id, "POST", DECIDE, decideDoc(w.B.m.memberId, w.shared[4] ?? "", "reject"));
    expect([d2.status, await d2.json()]).toEqual([401, fail("auth_invalid")]);
    expect(await snap(w.B.id)).toEqual(before);
  });
});

describe("G. no-leak sentinel sweep across the eight routes (real HttpBnetIdP on the fake Blizzard)", () => {
  it("no secret, token, code, ticket, state, cookie, Blizzard or request value in either D1, the audit, binds, console, bodies, headers or thrown messages", async () => {
    const spies = (["log", "info", "warn", "error", "debug"] as const).map((k) => vi.spyOn(console, k).mockImplementation(() => undefined));
    [thrown.length, bound.length] = [0, 0];
    type Part = { k: string; v: string; may: string[] }; // one response body ("body") or header (lower-case name); `may`: what it hands out by design
    const [out, sent]: [Part[], string[]] = [[], []]; // every response part; what flowed in
    let parts: Part[] = [];
    const [never, flow, ids]: [string[], string[], string[]] = [[SECRET], [], []]; // nowhere; only where handed out; stored and bound by design
    const g = await seedGuild(hub), gb = await seedGuild(hub);
    const [o, m, x] = [await addMember(hub, g.guildId, "officer"), await addMember(hub, g.guildId), await addMember(hub, g.guildId)];
    ids.push(...[g.owner, o, m, x, gb.owner].flatMap((t) => [t.memberId, t.device.deviceId]));
    const rs = () => ((s) => (never.push(s), s))(sentinel()); // a request value
    const send = async (req: Request | Promise<Request>, db: D1Database = spy()) => {
      const r = await req;
      sent.push(r.url, JSON.stringify([...r.headers.entries()]), await r.clone().text());
      const res = await hub.call(r, db);
      const body = await res.text();
      out.push(...(parts = [{ k: "body", v: body, may: [] }, ...[...res.headers.entries()].map(([k, v]) => ({ k, v, may: [] }))]));
      return { status: res.status, body, headers: res.headers };
    };
    /** The last response hands `may` out in exactly one place: its body or the one named header; everywhere else stays swept. */
    const handOut = (k: string, may: string[]) => {
      const p = parts.find((x) => x.k === k);
      if (!p) throw new Error(`no ${k} to hand out`);
      p.may = may;
    };
    const sign = (who: TestMember, method: string, path: string, body?: unknown, opts = {}, gid = g.guildId) => hub.sign(who.device, gid, method, path, body, opts);
    let copy = new Request(HOST);
    const twice = (mk: () => Promise<Request>) => async () => ((r) => ((copy = r.clone()), r))(await mk()); // the next step replays it
    const [k1, k2] = [key(), key()];
    const steps: [string, () => Promise<Request> | Request, number, boolean?][] = [
      ["claim", twice(() => sign(m, "POST", CLAIM, claimDoc([k1, k2]))), 200], ["claim replay", () => copy, 401], ["claim invalid body", () => sign(m, "POST", CLAIM, claimDoc([rs()])), 422],
      ["claim bad signature", () => sign(m, "POST", CLAIM, claimDoc([k1]), { sendBody: JSON.stringify(claimDoc([rs()])) }), 401], ["claim cross-guild", () => sign(m, "POST", CLAIM, claimDoc([k1]), {}, gb.guildId), 401],
      ["unlink", () => sign(x, "POST", UNLINK, {}), 200], ["unlink invalid body", () => sign(x, "POST", UNLINK, { x: rs() }), 400], ["unlink cross-guild", () => sign(x, "POST", UNLINK, {}, {}, gb.guildId), 401],
      ["mine", () => sign(m, "GET", MINE), 200], ["mine query", () => sign(m, "GET", MINE, undefined, { sendPath: `${MINE}?x=${rs()}` }), 400], ["mine cross-guild", () => sign(m, "GET", MINE, undefined, {}, gb.guildId), 401],
      ["x claims", () => sign(x, "POST", CLAIM, claimDoc([k2])), 200], ["queue", () => sign(o, "GET", QUEUE), 200, true], ["queue plain member", () => sign(m, "GET", QUEUE), 403],
      ["decide invalid body", () => sign(o, "POST", DECIDE, decideDoc(x.memberId, rs(), "approve")), 422], ["decide other guild's member", () => sign(o, "POST", DECIDE, decideDoc(gb.owner.memberId, k2, "approve")), 404],
      ["decide", () => sign(o, "POST", DECIDE, decideDoc(x.memberId, k2, "reject")), 200, true], ["start invalid body", () => sign(m, "POST", START, { x: rs() }), 400],
      ["start", twice(() => sign(m, "POST", START)), 200], ["start replay", () => copy, 401], ["begin bad ticket", () => new Request(`${HOST}${BEGIN}?t=${rs()}`), 400],
    ];
    for (const [what, req, status, names] of steps) {
      const r = await send(req());
      expect([what, r.status]).toEqual([what, status]);
      if (r.status >= 400) expect([what, r.body]).toEqual([what, expect.stringMatching(/^\{"ok":false,"error":"[a-z_]+"(,"reasons":\[\{"code":"[a-z_]+","path":"[^"]*"\}\])?\}$/)]);
      if (what === "start") flow.push(((t) => (handOut("body", [t]), t))(new URL((JSON.parse(r.body) as { begin_url: string }).begin_url).searchParams.get("t") ?? ""));
      else if (names) {
        const may = what === "queue" ? [m.memberId, x.memberId] : [x.memberId]; // the queue's two claimants; the decided member only; never a device or gb id
        expect([what, may.filter((n) => !r.body.includes(n))]).toEqual([what, []]);
        handOut("body", may);
      }
    }
    const begun = async (): Promise<Flow> => {
      const s = await send(sign(m, "POST", START));
      const t = new URL((JSON.parse(s.body) as { begin_url: string }).begin_url).searchParams.get("t") ?? "";
      handOut("body", [t]); // the ticket only in start's JSON body
      const cross = await send(new Request(`${HOST}${BEGIN}?t=${gb.guildId}.${t}`, { headers: { "CF-Connecting-IP": "192.0.2.9" } }));
      const b = await send(new Request(`${HOST}${BEGIN}?t=${t}`, { headers: { "CF-Connecting-IP": `198.51.100.${(++ip % 250) + 1}` } }));
      const cookie = /^__Host-kg_bnet=([A-Za-z0-9_-]{43});/.exec(b.headers.get("Set-Cookie") ?? "")?.[1] ?? "";
      const state = new URL(b.headers.get("Location") ?? "").searchParams.get("state") ?? "";
      handOut("location", [state, state.slice(33)]); // the state only in the Location header
      handOut("set-cookie", [cookie]); // the cookie only in the Set-Cookie header
      expect([s.status, cross.status, b.status, cookie.length, state.length > 80]).toEqual([200, 400, 302, 43, true]);
      flow.push(t, state, state.slice(33), cookie);
      return { state, cookie, code: rs() };
    };
    const reply = (body: string | Error, status = 200) => (sent.push(String(body instanceof Error ? body.message : body)), body instanceof Error ? body : jsonResponse(body, status));
    const err = (status: number) => reply(JSON.stringify({ code: status, detail: rs() }), status);
    let at = "";
    const token = (scope = "wow.profile") => reply(JSON.stringify({ access_token: (at = rs()), token_type: "bearer", expires_in: 86_399, scope }));
    const listed = () => ((p) => (never.push(...p.sentinels), reply(JSON.stringify(p.doc))))(profileWithSentinels([[k1, k2].map((k) => ({ name: k.split("-")[0], surname: k.split("-")[1] }))]));
    const paths: [string, () => (Response | Error)[], number, string, number, (((f: Flow) => Request) | undefined)?, D1Database?][] = [
      ["success", () => [token(), listed()], 200, "", 2], ["scope mismatch", () => [token("openid")], 502, "bnet_scope_mismatch", 1],
      ["token 401", () => [err(401)], 502, "bnet_unavailable", 1], ["token 429", () => [err(429)], 502, "bnet_unavailable", 1], ["profile 500", () => [token(), err(500)], 502, "bnet_unavailable", 2],
      ["malformed JSON", () => [token(), reply(`{"id":"${rs()}","wow_accounts":[`)], 502, "bnet_unavailable", 2], ["oversize", () => [token(), reply(`{"id":"${rs()}","pad":"${" ".repeat(1_100_000)}"}`)], 502, "bnet_unavailable", 2],
      ["timeout", () => [token(), reply(Object.assign(new Error(`timed out ${rs()}`), { name: "TimeoutError" }))], 502, "bnet_unavailable", 2],
      ["wrong cookie", () => [], 400, "oauth_state_invalid", 0, (f) => callbackReq(f, f.state, "A".repeat(43))], ["cross-guild", () => [], 400, "oauth_state_invalid", 0, (f) => callbackReq(f, `${gb.guildId}.${f.state.slice(33)}`)],
      ["internal error", () => [], 500, "internal_error", 0, undefined, recordingD1(spy(), () => Promise.reject(new Error(`boom ${SECRET} ${flow.join(" ")}`))).db],
    ];
    let success: Flow | undefined;
    for (const [what, replies, status, error, calls, req, db] of paths) {
      const f = await begun();
      fb = new FakeBlizzard().reply(...replies());
      const r = await send(req ? req(f) : callbackReq(f), db);
      expect([what, r.status, status === 200 ? (JSON.parse(r.body) as { matched: string[] }).matched.length : JSON.parse(r.body), fb.calls.length]).toEqual([what, status, status === 200 ? 2 : fail(error), calls]);
      for (const c of fb.calls) sent.push(c.url, c.body, ((a) => (a.startsWith("Basic ") ? atob(a.slice(6)) : a))(c.headers.get("Authorization") ?? ""));
      if (what !== "success") continue;
      success = f;
      expect([fb.calls[0]?.body.includes(`code=${f.code}`), atob((fb.calls[0]?.headers.get("Authorization") ?? "").slice(6)).endsWith(`:${SECRET}`), fb.calls[1]?.headers.get("Authorization")]).toEqual([true, true, `Bearer ${at}`]); // positive control: code, secret and token went through the adapter
      const again = await send(callbackReq(f));
      expect(["replay", again.status, fb.calls.length]).toEqual(["replay", 400, 2]);
    }
    console.error("probe"); // positive control: the spies are read before they are restored (restoring clears their calls)
    const logs = spies.flatMap((s) => s.mock.calls.map((c) => JSON.stringify(c)));
    spies.forEach((s) => s.mockRestore());
    const dumped: string[] = [];
    for (const db of [hub.d1.members, hub.d1.forgetLog]) {
      for (const { name } of await tables(db)) {
        for (const row of await all(db, `SELECT * FROM "${name}"`)) {
          for (const v of Object.values(row)) {
            if (!Array.isArray(v) && !(v instanceof ArrayBuffer)) dumped.push(String(v));
            else ((b: Buffer) => dumped.push(b.toString("hex"), b.toString("latin1")))(Buffer.from(v instanceof ArrayBuffer ? new Uint8Array(v) : (v as number[]))); // as no-leak.test.ts:38-40
          }
        }
      }
    }
    const binds = bound.map((b) => (b instanceof Uint8Array ? `${Buffer.from(b).toString("hex")} ${Buffer.from(b).toString("latin1")}` : String(b)));
    const audit = JSON.stringify(await all(hub.d1.members, "SELECT * FROM audit"));
    const errs = thrown.map((e) => (e instanceof Error ? `${e.name} ${e.message} ${String(e.cause)} ${e.stack ?? ""}` : String(e)));
    const stateHash = toHex(await lookupHash((await hub.deps()).keys, "bnet-state", success?.state ?? ""));
    // Positive controls: every needle flowed in, the dump decodes BLOBs (the success take's key hash) and the binds carry bytes.
    const [given, every] = [out.filter((p) => p.may.length > 0), [...never, ...flow, ...ids]];
    expect([findLeaks([...sent, ...given.map((p) => p.v)], [...never, ...flow]).length, never.length + flow.length, never.length > 30, dumped.join("\n").includes(stateHash), binds.some((b) => b.includes(stateHash))]).toEqual([never.length + flow.length, never.length + flow.length, true, true, true]);
    expect([findLeaks([...dumped, audit, ...binds], [...never, ...flow]), findLeaks([...logs, ...errs], every), logs, errs.length]).toEqual([[], [], ['["probe"]'], 6]);
    expect(out.flatMap((p) => findLeaks([p.v], every.filter((n) => !p.may.includes(n))).map((n) => `${p.k}: ${n}`))).toEqual([]); // nothing outside its one place
    expect([given.map((p) => p.k).sort().join(), given.every((p) => p.may.some((n) => p.v.includes(n)))]).toEqual([["body", "body", "body", ...Array<string>(11).fill("body"), ...Array<string>(11).fill("location"), ...Array<string>(11).fill("set-cookie")].sort().join(), true]); // each handed-out value is really there
  });
});

describe("H-J. static pins", () => {
  const files = ["src", "discord"].flatMap((d) => readdirSync(join(ROOT, d), { recursive: true, withFileTypes: true }).filter((e) => e.isFile() && e.name.endsWith(".ts")).map((e) => relative(ROOT, join(e.parentPath, e.name)).split("\\").join("/")));
  const namesToken = (f: string, text = readFileSync(join(ROOT, f), "utf8")) => {
    let hit = false;
    const visit = (n: ts.Node): void => {
      if ((ts.isIdentifier(n) && n.text === "access_token") || ((ts.isStringLiteralLike(n) || ts.isTemplateHead(n) || ts.isTemplateMiddle(n) || ts.isTemplateTail(n)) && n.text.includes("access_token"))) hit = true;
      ts.forEachChild(n, visit);
    };
    visit(ts.createSourceFile(f, text, ts.ScriptTarget.ES2024, true));
    return hit;
  };
  it("H. access_token (identifier or string/template literal) is only in the three OAuth adapter/callback files; src/auth/bnet.ts is the only Battle.net one", () => {
    expect([files.length > 20, ["const { access_token: a } = j;", "f(`x${y}access_token`);", 'g("access_token");', "const access_token_x = 1;"].map((t) => namesToken("x.ts", t))]).toEqual([true, [true, true, true, false]]);
    const hits = files.filter((f) => namesToken(f)).sort();
    expect(hits).toEqual(["src/auth/bnet.ts", "src/auth/discord.ts", "src/routes/oauth-callback.ts"]);
    expect(hits.filter((f) => /battle\.net|blizzard|bnet/i.test(readFileSync(join(ROOT, f), "utf8")))).toEqual(["src/auth/bnet.ts"]);
  });

  it("I. bnetConfig errors name the missing or malformed env var key, never the (sentinel) secret value", () => {
    const [s, good] = [sentinel(), fakeBnetSecrets(HOST)];
    expect(bnetConfig({ ...good, BNET_CLIENT_SECRET: s }).clientSecret).toBe(s); // positive control: the sentinel is a valid secret
    const cases: [string, Record<string, unknown>][] = [
      ["BNET_CLIENT_SECRET", { BNET_CLIENT_SECRET: `${s} ${s}` }], ["BNET_CLIENT_SECRET", { BNET_CLIENT_SECRET: s.slice(0, 15) }], ["BNET_CLIENT_SECRET", { BNET_CLIENT_SECRET: `${s}${"x".repeat(120)}` }], ["BNET_CLIENT_SECRET", { BNET_CLIENT_SECRET: undefined }],
      ["BNET_CLIENT_ID", { BNET_CLIENT_ID: `${s}\n` }], ["BNET_CLIENT_ID", { BNET_CLIENT_ID: undefined }], ["BNET_REDIRECT_URI", { BNET_REDIRECT_URI: `http://${s}.invalid/v1/verify/bnet/callback` }], ["BNET_REDIRECT_URI", { BNET_REDIRECT_URI: undefined }],
    ];
    for (const [name, over] of cases) {
      const secrets = { ...good, BNET_CLIENT_SECRET: s, ...over } as Parameters<typeof bnetConfig>[0];
      let e: unknown;
      try {
        bnetConfig(secrets);
      } catch (x) {
        e = x;
      }
      const text = e instanceof Error ? `${e.message} ${String(e)} ${e.stack ?? ""}` : "";
      expect([name, e instanceof ConfigError, (e as Error | undefined)?.message.startsWith(`hub not configured: ${name} `), findLeaks([text], [s, s.slice(0, 15), good.BNET_CLIENT_ID])]).toEqual([name, true, true, []]);
    }
  });

  it("J. the MODULE Changes line sits above the restore-replay line, which stays last (Q-F5: relative order, never a fixed position)", () => {
    const lines = readFileSync(join(ROOT, "docs/MODULE.md"), "utf8").split(/\r?\n/).filter((l) => l.trim() !== "");
    const at = lines.flatMap((l, i) => (l.startsWith("- 2026-12-20 (hub-v-proof-isolation-leak; test-only): ") ? [i] : []));
    const replay = lines.findIndex((l) => l.startsWith("- 2026-12-09 (hub-h-restore-replay-entry): "));
    expect([at.length, (at[0] ?? Infinity) < replay, replay === lines.length - 1]).toEqual([1, true, true]);
  });
});

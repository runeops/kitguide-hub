// hub-v-proof-forget-raw (V10; KITGUIDE D-034, MODULE rule 13's Q-V1 carve-out, plan 3.10): proof only, no src change.
// Forget, officer removal, restore-replay and unlink remove a member's character_claim rows and audit trail end to end
// (the verifier plus a raw dump of every table of both D1s); no raw Blizzard profile field, access token, code, state or
// cookie is persisted, logged, returned or thrown; nothing Blizzard-derived has an AI path; a verified badge never
// expires. The callback runs through the real HttpBnetIdP on the fake Blizzard fetcher only (Lead option (a), E12 in
// test/unit/outbound.test.ts); nothing reaches the network (openHub's dispose fails the file otherwise). Keys are random
// invented letter words, sentinels and ids random, all made at run time.
import { readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
import ts from "typescript";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { bnetConfig, HttpBnetIdP, type BnetCharacters, type BnetIdP } from "../../src/auth/bnet.ts";
import { importHubKeys } from "../../src/crypto/at-rest.ts";
import type { D1Database, D1PreparedStatement } from "../../src/db/d1.ts";
import { ORPHAN_GRACE_MS, replayAll } from "../../src/forget/replay.ts";
import { verifyMemberForgotten } from "../../src/forget/verify.ts";
import { runScheduled } from "../../src/index.ts";
import { FakeBlizzard, fakeBnetSecrets, jsonResponse, profileWithSentinels, sentinel } from "../fake-blizzard.ts";
import { addMember, findLeaks, HOST, MIN, openHub, seedGuild, T0, type Hub, type TestMember } from "../helpers-hub.ts";
import { restoreMembers, snapshotMembers } from "../helpers-snapshot.ts";
import { ROOT, tempDir } from "../helpers.ts";

const [CLAIM, UNLINK, DECIDE, DAY] = ["/v1/verify/bnet/claim", "/v1/verify/bnet/unlink", "/v1/admin/characters/decide", 24 * 60 * MIN];
const COLS = ["guild_id", "member_id", "char_key", "state", "claimed_at", "verified_at", "decided_at"];
const cfg = bnetConfig(fakeBnetSecrets(HOST));
let fb = new FakeBlizzard(), hub: Hub;
const results: BnetCharacters[] = [], thrown: unknown[] = [];
/** A hub whose deps.bnet is the real adapter on the current fake Blizzard, recording what it returns or throws to the route. */
const open = async (): Promise<Hub> => {
  const h = await openHub();
  const base = h.deps.bind(h);
  const bnet = (): BnetIdP => {
    const real = new HttpBnetIdP(cfg, (url, init) => fb.fetch(url, init));
    return { authorizeUrl: (s) => real.authorizeUrl(s), listCharacters: async (code) => {
      try {
        const r = await real.listCharacters(code);
        results.push(r);
        return r;
      } catch (e) {
        thrown.push(e);
        throw e;
      }
    } };
  };
  h.deps = async (db, log) => ({ ...(await base(db, log)), bnet });
  return h;
};
beforeAll(async () => void (hub = await open()));
afterAll(() => hub.dispose());

const word = () => Array.from(crypto.getRandomValues(new Uint8Array(10)), (b) => String.fromCharCode(97 + (b % 26))).join("");
const key = () => `${word()}-${word()}`;
const keys7 = (): [string, string, string, string, string, string, string] => [key(), key(), key(), key(), key(), key(), key()];
const claimDoc = (keys: readonly string[]) => ({ format: "guildhub-verify", schema_version: 1, kind: "claim", characters: keys.map((k) => ({ key: k })) });
const decideDoc = (member_id: string, k: string, decision: string) => ({ format: "guildhub-verify", schema_version: 1, kind: "decide", member_id, key: k, decision });
const rawClaim = (h: Hub, g: string, m: string, k: string, state: string, at = T0 + 1) =>
  h.raw(`INSERT INTO character_claim (${COLS.join(", ")}) VALUES (?, ?, ?, ?, ?, ?, ?)`, g, m, k, state, T0, state === "verified" ? at : null, ["approved", "rejected"].includes(state) ? at : null);
const all = async (db: D1Database, sql: string, ...b: string[]) => (await db.prepare(sql).bind(...b).all()).results;
const rowsOf = (h: Hub, g: string, m: string) => all(h.d1.members, "SELECT char_key, state, claimed_at, verified_at, decided_at FROM character_claim WHERE guild_id = ? AND member_id = ? ORDER BY char_key", g, m);
const tableNames = async (db: D1Database) => ((await all(db, "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_cf_%'")) as { name: string }[]).map((t) => t.name);
/** A BLOB (byte array, ArrayBuffer or Uint8Array) as hex and latin1 (as no-leak.test.ts:38-40), so raw bytes holding a needle are found; [] otherwise. */
const bytes = (v: unknown): string[] => (Array.isArray(v) || v instanceof ArrayBuffer || v instanceof Uint8Array ? ((b: Buffer) => [b.toString("hex"), b.toString("latin1")])(Buffer.from(v instanceof ArrayBuffer ? new Uint8Array(v) : (v as number[]))) : []);
/** Rows as one JSON text plus every BLOB decoded. */
const swept = (rows: Record<string, unknown>[]) => [JSON.stringify(rows), ...rows.flatMap((r) => Object.values(r).flatMap(bytes))];
/** Every row of every table of both D1s (enumerated from sqlite_master), one JSON text per table plus every BLOB decoded. */
const dump = async (h: Hub): Promise<string[]> => {
  const out: string[] = [];
  for (const db of [h.d1.members, h.d1.forgetLog]) {
    for (const name of await tableNames(db)) out.push(...swept(await all(db, `SELECT * FROM "${name}"`)).map((t) => `${name}:${t}`));
  }
  return out;
};
/** Every row of every table of both D1s holding one of `ids` and none of `not` in any column (BLOBs decoded), as sorted table:JSON texts. */
const rowsWith = async (h: Hub, ids: readonly string[], not: readonly string[] = []): Promise<string[]> => {
  const out: string[] = [];
  for (const db of [h.d1.members, h.d1.forgetLog]) {
    for (const name of await tableNames(db)) {
      for (const row of await all(db, `SELECT * FROM "${name}"`)) if (findLeaks(swept([row]), ids).length > 0 && findLeaks(swept([row]), not).length === 0) out.push(`${name}:${JSON.stringify(row)}`);
    }
  }
  return out.sort();
};
/** A profile whose every field but name and surname is a distinct sentinel, with class, faction, guild, protected and unknown fields added. */
const rich = (keys: readonly string[]) => {
  const { doc, sentinels } = profileWithSentinels([keys.map((k) => ({ name: k.split("-")[0], surname: k.split("-")[1] }))]);
  const s = (): string => ((v) => (sentinels.push(v), v))(sentinel());
  const d = doc as Record<string, unknown> & { wow_accounts: { characters: Record<string, unknown>[] }[] };
  for (const c of d.wow_accounts.flatMap((a) => a.characters)) Object.assign(c, { playable_class: { name: s(), id: s() }, playable_race: { name: s() }, faction: { type: s(), name: s() }, guild: { name: s(), realm: { slug: s() } }, protected_character: { href: s() }, [s()]: s() });
  Object.assign(d, { protected_characters: [{ href: s(), id: s() }], [s()]: { nested: s() } });
  return { body: jsonResponse(d), sentinels };
};

let ip = 0;
interface Flow { readonly state: string; readonly cookie: string; readonly code: string }
/** The real signed POST /v1/verify/bnet/start; returns the begin ticket. */
const start = async (h: Hub, g: string, m: TestMember, db?: D1Database, log?: D1Database): Promise<string> =>
  new URL(((await (await h.call(await h.sign(m.device, g, "POST", "/v1/verify/bnet/start"), db, log)).json()) as { begin_url: string }).begin_url).searchParams.get("t") ?? "";
/** The real GET /v1/verify/bnet/begin on a ticket; the code is a sentinel. */
const visit = async (h: Hub, t: string, db?: D1Database, log?: D1Database): Promise<Flow> => {
  const res = await h.call(new Request(`${HOST}/v1/verify/bnet/begin?t=${t}`, { headers: { "CF-Connecting-IP": `198.51.100.${(++ip % 250) + 1}` } }), db, log);
  expect(res.status).toBe(302);
  const cookie = /^__Host-kg_bnet=([A-Za-z0-9_-]{43});/.exec(res.headers.get("Set-Cookie") ?? "")?.[1] ?? "";
  return { state: new URL(res.headers.get("Location") ?? "").searchParams.get("state") ?? "", cookie, code: sentinel() };
};
/** start then begin. */
const begin = async (h: Hub, g: string, m: TestMember, db?: D1Database, log?: D1Database): Promise<Flow> => visit(h, await start(h, g, m, db, log), db, log);
const callback = (h: Hub, f: Flow, db?: D1Database, log?: D1Database) => h.call(new Request(`${HOST}/v1/verify/bnet/callback?code=${f.code}&state=${f.state}`, { headers: { Cookie: `__Host-kg_bnet=${f.cookie}` } }), db, log);
/** Queue a token reply (its access_token a sentinel) then `then`; returns the token sentinel. */
const blizzard = (scope: string, ...then: (Response | Error)[]): string => {
  const at = sentinel();
  fb = new FakeBlizzard().reply(new FakeBlizzard().token({ access_token: at, scope }), ...then);
  return at;
};

/** A guild whose officer M holds claims in all five states, an audit trail as actor and subject, and decisions on member R. */
const seed = async (h: Hub) => {
  const g = await seedGuild(h);
  const [m, r] = [await addMember(h, g.guildId, "officer"), await addMember(h, g.guildId)];
  const [[kc, kv, ko, ka, kr, r1, r2], r3] = [keys7(), key()];
  for (const [who, keys] of [[m, [kc, kv, ka, kr]], [r, [r1, r2, r3]]] as const) expect((await h.signed(who.device, g.guildId, "POST", CLAIM, claimDoc(keys))).status).toBe(200);
  await rawClaim(h, g.guildId, m.memberId, ko, "contested");
  for (const [by, who, k, d] of [[g.owner, m, ka, "approve"], [g.owner, m, kr, "reject"], [m, r, r1, "approve"], [m, r, r2, "reject"], [g.owner, r, r3, "approve"]] as const) {
    expect((await h.signed(by.device, g.guildId, "POST", DECIDE, decideDoc(who.memberId, k, d))).status).toBe(200);
  }
  blizzard("wow.profile", rich([kv]).body);
  expect((await callback(h, await begin(h, g.guildId, m))).status).toBe(200);
  const want = [[kc, "claimed"], [kv, "verified"], [ko, "contested"], [ka, "approved"], [kr, "rejected"]].sort(([a], [b]) => ((a ?? "") < (b ?? "") ? -1 : 1));
  expect((await rowsOf(h, g.guildId, m.memberId)).map((x) => [x["char_key"], x["state"]])).toEqual(want);
  const trail = await all(h.d1.members, "SELECT action, actor_member_id = ?1 AS actor, subject_member_id = ?1 AS subject FROM audit WHERE guild_id = ?2 AND (actor_member_id = ?1 OR subject_member_id = ?1) ORDER BY action, actor", m.memberId, g.guildId);
  expect(trail).toEqual([{ action: "bnet_verify", actor: 1, subject: 1 }, { action: "character_approve", actor: 0, subject: 1 }, { action: "character_approve", actor: 1, subject: 0 }, { action: "character_reject", actor: 0, subject: 1 }, { action: "character_reject", actor: 1, subject: 0 }]);
  const [rIds, mIds] = [[r.memberId, r.device.deviceId], [m.memberId, m.device.deviceId]];
  const rAll = await rowsWith(h, rIds); // every row of either D1 referencing R, including rows that also reference M
  const rRows = await rowsWith(h, rIds, mIds); // the unaffected subset: every row of R that M's forget must leave byte-identical
  const shared = rAll.filter((x) => !rRows.includes(x)); // the rows R shares with M: they go with M
  const sharedIds = shared.map((x) => (JSON.parse(x.slice(x.indexOf(":") + 1)) as { audit_id: number }).audit_id);
  // Non-trivial: R's member, device, claim and audit (subject of the owner's approve) rows; the only rows R shares with M are M's two decisions on R.
  expect([["member", "device", "character_claim", "audit"].filter((t) => !rRows.some((x) => x.startsWith(`${t}:`))), shared.map((x) => x.split(":")[0])]).toEqual([[], ["audit", "audit"]]);
  expect(await all(h.d1.members, `SELECT action FROM audit WHERE audit_id IN (${sharedIds.join(", ")}) AND actor_member_id = ? AND subject_member_id = ? ORDER BY action`, m.memberId, r.memberId)).toEqual([{ action: "character_approve" }, { action: "character_reject" }]);
  return { g, m, keys: [kc, kv, ko, ka, kr], r, rIds, rAll, rRows, shared, sharedIds };
};
type Seed = Awaited<ReturnType<typeof seed>>;
/** The verifier is clean, the raw dump holds none of M's ids or keys, the member tombstone (a BLOB hash) is the residue; every row of R is accounted for: not shared with M unchanged, shared with M gone, none new. */
const proof = async (h: Hub, s: Seed) => {
  expect(await verifyMemberForgotten(h.d1.members, { guildId: s.g.guildId, memberId: s.m.memberId })).toEqual({ ok: true, findings: [] });
  expect(findLeaks(await dump(h), [s.m.memberId, s.m.device.deviceId, ...s.keys])).toEqual([]);
  expect(await all(h.d1.members, "SELECT typeof(key_hash) AS t FROM tombstone WHERE guild_id = ? AND kind = 'member'", s.g.guildId)).toEqual([{ t: "blob" }]);
  const now = await rowsWith(h, s.rIds);
  const left = await all(h.d1.members, `SELECT audit_id FROM audit WHERE audit_id IN (${s.sharedIds.join(", ")})`);
  // all of R's rows in both D1s: exactly those not shared with M, unchanged; no shared row by bytes or by audit_id; no R row outside the snapshot
  expect([now, s.shared.filter((x) => now.includes(x)), left, now.filter((x) => !s.rAll.includes(x))]).toEqual([s.rRows, [], [], []]);
};

describe("A-C. forget end to end: verifier and raw dump of both D1s", () => {
  it("A. self forget (POST /v1/me/forget) of a member with all five claim states and an audit trail", async () => {
    const s = await seed(hub);
    expect((await hub.signed(s.m.device, s.g.guildId, "POST", "/v1/me/forget", {})).status).toBe(200);
    await proof(hub, s);
  });

  it("B. officer removal (POST /v1/admin/members/remove by the owner): the same proof", async () => {
    const s = await seed(hub);
    expect((await hub.signed(s.g.owner.device, s.g.guildId, "POST", "/v1/admin/members/remove", { member_id: s.m.memberId })).status).toBe(200);
    await proof(hub, s);
  });

  it("C. restore of a pre-forget snapshot, then replayAll: the character_claim deletion re-applied, the same proof", async () => {
    const h = await open();
    try {
      const s = await seed(h);
      const file = join(tempDir(), "members.json");
      await snapshotMembers(h.d1.members, file);
      h.now = T0 + 5 * MIN;
      expect((await h.signed(s.m.device, s.g.guildId, "POST", "/v1/me/forget", {})).status).toBe(200);
      await proof(h, s);
      await restoreMembers(h.d1.members, file);
      expect(findLeaks(await dump(h), [s.m.memberId, s.m.device.deviceId, ...s.keys]).length).toBe(7); // positive control: the dump sees them
      expect((await verifyMemberForgotten(h.d1.members, { guildId: s.g.guildId, memberId: s.m.memberId })).findings).toContain("character_claim.member_id: 5 row(s) still hold the member");
      h.now = T0 + 6 * MIN;
      expect((await replayAll({ tenant: h.tenant, forgetLog: h.d1.forgetLog, keys: await importHubKeys(h.secrets), members: h.d1.members }, h.now, { graceMs: ORPHAN_GRACE_MS })).fullApplied).toBe(1);
      await proof(h, s);
      await h.raw("INSERT INTO tombstone (guild_id, kind, key_hash, created_at, expires_at) VALUES (?, 'probe', ?, ?, ?)", s.g.guildId, new TextEncoder().encode(s.m.memberId), T0, T0 + 1);
      expect([findLeaks([JSON.stringify(await all(h.d1.members, "SELECT * FROM tombstone"))], [s.m.memberId]), findLeaks(await dump(h), [s.m.memberId])]).toEqual([[], [s.m.memberId]]); // positive control: a member id stored as BLOB bytes escapes JSON, the dump decodes it
    } finally {
      await h.dispose();
    }
  });
});

describe("D-F. unlink, a stale write after forget, the bnet_state tombstone", () => {
  it("D. POST /v1/verify/bnet/unlink removes every claim of the signer, one character_unlink row (actor = subject = the signer), 200 {ok, removed}", async () => {
    const g = await seedGuild(hub);
    const [m, r] = [await addMember(hub, g.guildId), await addMember(hub, g.guildId)];
    const [k1, k2, k3, k4] = keys7();
    expect((await hub.signed(m.device, g.guildId, "POST", CLAIM, claimDoc([k1, k2]))).status).toBe(200);
    expect((await hub.signed(r.device, g.guildId, "POST", CLAIM, claimDoc([k4]))).status).toBe(200);
    await rawClaim(hub, g.guildId, m.memberId, k3, "verified");
    const theirs = await rowsOf(hub, g.guildId, r.memberId);
    const res = await hub.signed(m.device, g.guildId, "POST", UNLINK, {});
    expect([res.status, await res.json(), await rowsOf(hub, g.guildId, m.memberId), await rowsOf(hub, g.guildId, r.memberId)]).toEqual([200, { ok: true, removed: 3 }, [], theirs]);
    expect(await all(hub.d1.members, "SELECT actor_member_id AS a, subject_member_id AS s FROM audit WHERE guild_id = ? AND action = 'character_unlink'", g.guildId)).toEqual([{ a: m.memberId, s: m.memberId }]);
  });

  it("E. a stale signed claim or unlink from the forgotten member's device is 401 auth_invalid and recreates no claim", async () => {
    const g = await seedGuild(hub);
    const m = await addMember(hub, g.guildId);
    const k = key();
    expect((await hub.signed(m.device, g.guildId, "POST", CLAIM, claimDoc([k]))).status).toBe(200);
    expect((await hub.signed(m.device, g.guildId, "POST", "/v1/me/forget", {})).status).toBe(200);
    for (const [path, body] of [[CLAIM, claimDoc([k, key()])], [UNLINK, {}]] as const) {
      const res = await hub.signed(m.device, g.guildId, "POST", path, body);
      expect([path, res.status, await res.json()]).toEqual([path, 401, { ok: false, error: "auth_invalid" }]);
    }
    expect([await hub.count("SELECT count(*) AS n FROM character_claim WHERE guild_id = ? AND (member_id = ? OR char_key = ?)", g.guildId, m.memberId, k)]).toEqual([0]);
  });

  it("F. after a real start, begin and callback the tombstone table holds no member id and no device id (bnet_state is a keyed hash)", async () => {
    const g = await seedGuild(hub);
    const k = key();
    await rawClaim(hub, g.guildId, g.owner.memberId, k, "claimed");
    blizzard("wow.profile", rich([k]).body);
    expect((await callback(hub, await begin(hub, g.guildId, g.owner))).status).toBe(200);
    const tomb = await all(hub.d1.members, "SELECT * FROM tombstone WHERE guild_id = ?", g.guildId);
    expect([tomb.map((t) => [t["kind"], Array.isArray(t["key_hash"])]), findLeaks(swept(await all(hub.d1.members, "SELECT * FROM tombstone")), [g.owner.memberId, g.owner.device.deviceId])]).toEqual([[["bnet_state", true]], []]);
  });
});

describe("G. no raw profile column; the adapter's return shape", () => {
  it("character_claim is exactly the seven 0011 columns; no table of either D1 has a Blizzard profile column", async () => {
    expect((await all(hub.d1.members, "SELECT name FROM pragma_table_info('character_claim')")).map((c) => c["name"])).toEqual(COLS);
    const columns: string[] = [];
    for (const db of [hub.d1.members, hub.d1.forgetLog]) {
      for (const { name } of (await all(db, "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_cf_%'")) as { name: string }[]) {
        for (const c of await all(db, "SELECT name FROM pragma_table_info(?)", name)) columns.push(`${name}.${String(c["name"])}`);
      }
    }
    expect(columns.length).toBeGreaterThan(60);
    expect(columns.filter((c) => /realm|level|class|faction|race|gender|profile|battle|bnet|blizzard|access|token|wow|href|account|surname|character_id|guild_name|raw/i.test(c))).toEqual([]);
  });

  it("src/auth/bnet.ts returns only { granted, characters } with each item exactly { name, surname }", () => {
    const src = readFileSync(join(ROOT, "src/auth/bnet.ts"), "utf8");
    expect(src).toContain("export interface BnetCharacter { readonly name: string; readonly surname: string }");
    expect(src).toContain("export interface BnetCharacters { readonly granted: boolean; readonly characters: readonly BnetCharacter[] }");
    expect([src.match(/characters\.push\(/g), src.match(/return \{ granted[^}]*\}/g)]).toEqual([["characters.push("], ["return { granted: false, characters: [] }", "return { granted: true, characters }"]]);
    expect(src).toContain("characters.push({ name, surname });");
  });
});

describe("H-I. the live callback through the real HttpBnetIdP on the fake Blizzard: sentinel sweep and calls", () => {
  it("nine paths: no profile sentinel, access token, code, state or cookie in D1, binds, console, bodies, headers or thrown messages", async () => {
    const spies = (["log", "info", "warn", "error", "debug"] as const).map((k) => vi.spyOn(console, k));
    const bound: unknown[] = [];
    const spy = (db: D1Database): D1Database => {
      const raw = new WeakMap<D1PreparedStatement, D1PreparedStatement>();
      const wrap = (s: D1PreparedStatement): D1PreparedStatement => ((w: D1PreparedStatement) => (raw.set(w, s), w))({ bind: (...v) => (bound.push(...v), wrap(s.bind(...v))), run: () => s.run(), all: () => s.all() });
      return { prepare: (sql) => wrap(db.prepare(sql)), batch: (ss) => db.batch(ss.map((s) => raw.get(s) ?? s)) };
    };
    const [mem, fl] = [spy(hub.d1.members), spy(hub.d1.forgetLog)]; // both D1s of every claim, start, begin, callback and replay (tenant calls included)
    [results.length, thrown.length] = [0, 0];
    const [texts, needles]: [string[], string[]] = [[], []];
    const [TOKEN, PROFILE] = ["POST oauth.battle.net", "GET us.api.blizzard.com"];
    const err = (status: number) => ((s) => (needles.push(s), jsonResponse({ code: status, detail: s }, status)))(sentinel());
    type Path = [string, (k: readonly string[], r: TestMember, g: string) => Promise<(Response | Error)[]>, number, unknown, string[]];
    const listed = (ks: readonly string[]) => ((p) => (needles.push(...p.sentinels), [p.body]))(rich(ks));
    const paths: Path[] = [
      ["success", async (k) => listed(k.slice(0, 2)), 200, [2, 0, 1], [TOKEN, PROFILE]],
      ["partial match", async (k) => listed([k[0] ?? "", key()]), 200, [1, 0, 2], [TOKEN, PROFILE]],
      ["contested", async (k, r, g) => (await rawClaim(hub, g, r.memberId, k[0] ?? "", "verified"), listed(k.slice(0, 1))), 200, [1, 1, 2], [TOKEN, PROFILE]],
      ["scope mismatch", async () => [], 502, "bnet_scope_mismatch", [TOKEN]],
      ["token error", async () => [], 502, "bnet_unavailable", [TOKEN]],
      ["profile error", async () => [err(500)], 502, "bnet_unavailable", [TOKEN, PROFILE]],
      ["malformed", async () => ((s) => (needles.push(s), [jsonResponse(`{"id":"${s}","wow_accounts":{"x":"${s}"}`)]))(sentinel()), 502, "bnet_unavailable", [TOKEN, PROFILE]],
      ["oversize", async () => ((s) => (needles.push(s), [jsonResponse(`{"id":"${s}","pad":"${" ".repeat(1_100_000)}"}`)]))(sentinel()), 502, "bnet_unavailable", [TOKEN, PROFILE]],
      ["timeout", async () => ((s) => (needles.push(s), [Object.assign(new Error(`timed out ${s}`), { name: "TimeoutError" })]))(sentinel()), 502, "bnet_unavailable", [TOKEN, PROFILE]],
    ];
    for (const [what, replies, status, want, calls] of paths) {
      const gid = (await seedGuild(hub)).guildId;
      const [m, r] = [await addMember(hub, gid), await addMember(hub, gid)];
      const keys = [key(), key(), key()];
      expect((await hub.call(await hub.sign(m.device, gid, "POST", CLAIM, claimDoc(keys)), mem, fl)).status).toBe(200);
      const queued = await replies(keys, r, gid);
      const at = what === "token error" ? ((fb = new FakeBlizzard().reply(err(503))), sentinel()) : blizzard(what === "scope mismatch" ? "openid" : "wow.profile", ...queued);
      const n0 = bound.length;
      const t = await start(hub, gid, m, mem, fl);
      const n1 = bound.length;
      const f = await visit(hub, t, mem, fl);
      // positive controls, each on its own: start's binds (the device id) and begin's binds alone (its oauth reservation for the guild)
      expect([what, n1 > n0, bound.slice(n0, n1).includes(m.device.deviceId), bound.length > n1, bound.slice(n1).includes(gid)]).toEqual([what, true, true, true, true]);
      needles.push(at, f.code, f.state, f.state.slice(33), f.cookie);
      const res = await callback(hub, f, mem, fl);
      const body = await res.text();
      texts.push(body, ...res.headers.values());
      const j = JSON.parse(body) as { matched: string[]; contested: number; unmatched: number; error: string };
      const got = status === 200 ? [j.matched.length, j.contested, j.unmatched] : j.error;
      expect([what, res.status, got, fb.calls.map((c) => `${c.method} ${new URL(c.url).host}`)]).toEqual([what, status, want, calls]);
      if (what === "success") {
        expect(fb.calls[1]?.headers.get("Authorization")).toBe(`Bearer ${at}`); // positive control: the sentinel token really went through the adapter
        const again = await callback(hub, f, mem, fl);
        texts.push(await again.text(), ...again.headers.values());
        expect(["replay", again.status, fb.calls.length]).toEqual(["replay", 400, 2]); // zero further Blizzard calls
      }
    }
    texts.push(...(await dump(hub)), JSON.stringify(bound.map((b) => (b instanceof Uint8Array ? [...b] : b))), ...bound.flatMap(bytes), ...spies.flatMap((s) => s.mock.calls.map((c) => JSON.stringify(c))));
    const [probe, u] = ((p) => [p, new TextEncoder().encode(`\u0000${p}`)] as const)(sentinel());
    expect([findLeaks([JSON.stringify([...u])], [probe]), findLeaks(bytes(u), [probe]), findLeaks(bytes(u.buffer), [probe])]).toEqual([[], [probe], [probe]]); // positive control: bind bytes are decoded
    texts.push(...thrown.map((e) => (e instanceof Error ? `${e.name} ${e.message} ${String(e.cause)} ${e.stack ?? ""}` : String(e))));
    expect([needles.length > 100, thrown.length, findLeaks(texts, needles)]).toEqual([true, 5, []]);
    expect(spies.map((s) => s.mock.calls.length)).toEqual([0, 0, 0, 0, 0]);
    spies.forEach((s) => s.mockRestore());
    // G at run time: what the real adapter handed the route is exactly { granted, characters }, each item exactly { name, surname }.
    expect(results.length).toBe(4);
    for (const r of results) expect([Object.keys(r).sort(), ...r.characters.map((c) => Object.keys(c).sort())]).toEqual([["characters", "granted"], ...r.characters.map(() => ["name", "surname"])]);
  });

  it("I. no AI path in src/ or discord/: relative imports only, no AI provider name, host or SDK, no runtime dependency; hosts only Discord's and Blizzard's", () => {
    const files = ["src", "discord"].flatMap((d) => readdirSync(join(ROOT, d), { recursive: true, withFileTypes: true }).filter((e) => e.isFile() && e.name.endsWith(".ts")).map((e) => relative(ROOT, join(e.parentPath, e.name)).split("\\").join("/")));
    expect(files.length).toBeGreaterThan(20);
    const specifiers: string[] = [], hosts = new Map<string, Set<string>>();
    for (const f of files) {
      const text = readFileSync(join(ROOT, f), "utf8");
      const visit = (n: ts.Node): void => {
        if ((ts.isImportDeclaration(n) || ts.isExportDeclaration(n)) && n.moduleSpecifier && ts.isStringLiteral(n.moduleSpecifier)) specifiers.push(n.moduleSpecifier.text);
        if (ts.isCallExpression(n) && (n.expression.kind === ts.SyntaxKind.ImportKeyword || (ts.isIdentifier(n.expression) && n.expression.text === "require"))) specifiers.push(n.arguments[0]?.getText() ?? "?");
        ts.forEachChild(n, visit);
      };
      visit(ts.createSourceFile(f, text, ts.ScriptTarget.ES2024, true));
      expect([f, text.match(/openai|anthropic|claude|gemini|mistral|cohere|ollama|\bllm\b|langchain|chatgpt|huggingface|bedrock|vertex|replicate\.com|\bgpt-?\d/gi)]).toEqual([f, null]);
      for (const [, h] of text.matchAll(/https?:\/\/([a-z0-9.-]+)/gi)) hosts.set(h ?? "", (hosts.get(h ?? "") ?? new Set()).add(f));
    }
    expect([specifiers.length > 100, specifiers.filter((s) => !s.startsWith("./") && !s.startsWith("../"))]).toEqual([true, []]);
    expect(new Map([...hosts].map(([h, fs]) => [h, [...fs].sort()]))).toEqual(new Map([["discord.com", ["src/auth/discord.ts"]], ["oauth.battle.net", ["src/auth/bnet.ts"]], ["us.api.blizzard.com", ["src/auth/bnet.ts"]]]));
    expect((JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8")) as { dependencies?: unknown }).dependencies).toBeUndefined();
  });
});

describe("J. a verified badge has no expiry", () => {
  it("verified rows keep verified_at through +30, +90 and +400 days of cron ticks; each goes only by untick, unlink or forget", async () => {
    const h = await open();
    try {
      const g = await seedGuild(h);
      const ms = [await addMember(h, g.guildId), await addMember(h, g.guildId), await addMember(h, g.guildId)];
      const keys = ms.map(key);
      for (const [i, m] of ms.entries()) await rawClaim(h, g.guildId, m.memberId, keys[i] ?? "", "verified");
      const before = await Promise.all(ms.map((m) => rowsOf(h, g.guildId, m.memberId)));
      const env = { members: h.d1.members, forget_log: h.d1.forgetLog, ...h.secrets };
      for (const days of [30, 90, 400]) {
        h.now = T0 + days * DAY;
        await runScheduled(env, { now: () => h.now });
        expect([days, await Promise.all(ms.map((m) => rowsOf(h, g.guildId, m.memberId)))]).toEqual([days, before]);
      }
      const [a, b, c] = ms as [TestMember, TestMember, TestMember];
      const iso = new Date(T0).toISOString().slice(0, 19) + "Z"; // verified_at T0 + 1 truncates to the same second
      expect(((await (await h.signed(a.device, g.guildId, "GET", "/v1/me/characters")).json()) as { characters: unknown }).characters).toEqual([{ key: keys[0], state: "verified", claimed_at: iso, verified_at: iso }]);
      const steps: [TestMember, string, unknown, unknown][] = [[a, CLAIM, claimDoc([]), { ok: true, added: 0, removed: 1 }], [b, UNLINK, {}, { ok: true, removed: 1 }], [c, "/v1/me/forget", {}, expect.objectContaining({ ok: true, kind: "self_forget" })]];
      for (const [i, [m, path, body, want]] of steps.entries()) {
        const res = await h.signed(m.device, g.guildId, "POST", path, body);
        expect([path, res.status, await res.json()]).toEqual([path, 200, want]);
        expect(await Promise.all(ms.map((x) => rowsOf(h, g.guildId, x.memberId)))).toEqual(before.map((r, j) => (j <= i ? [] : r)));
      }
    } finally {
      await h.dispose();
    }
  });
});

describe("K. the MODULE Changes line", () => {
  it("sits above the restore-replay line, which stays last (Q-F5: relative order, E14)", () => {
    const lines = readFileSync(join(ROOT, "docs/MODULE.md"), "utf8").split(/\r?\n/).filter((l) => l.trim() !== "");
    const at = lines.findIndex((l) => l.startsWith("- 2026-12-20 (hub-v-proof-forget-raw; test-only): "));
    expect([at >= 0, at < lines.length - 1, lines.at(-1)?.startsWith("- 2026-12-09 (hub-h-restore-replay-entry): ")]).toEqual([true, true, true]);
  });
});

// hub-v-officer-queue acceptance A-F: GET /v1/admin/characters (src/routes/characters.ts readCharacterQueue), the
// officer queue of the guild's unresolved character claims, through handle() on local D1. Keys are the invented fixture
// keys of character-claim.test.ts and generated variants of one of them; ids and device keys are random, made at run
// time. Nothing reaches a network (openHub's fetch spy fails the file on any call). G lives in budget.test.ts and
// budget-rows.test.ts; the query-string sweep in no-query.test.ts.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { readCharacterQueue } from "../../src/routes/characters.ts";
import { makeValidator } from "../contract/mini-schema.ts";
import { ROOT } from "../helpers.ts";
import { addMember, MIN, openHub, recordingD1, seedGuild, type Hub, type SignOpts, type TestMember } from "../helpers-hub.ts";
import { expectNoFindings, isolationFindings, probeAll, seedIsolationWorld, SHARER_FORBIDDEN_KEYS, type Identity, type IsolationWorld, type ReadProbe } from "../helpers-isolation.ts";

const QUEUE = "/v1/admin/characters";
const [K1, K2, K3, K4] = ["kelvan-doru", "mirel-tosk", "ōrin-vael", "kelvan-daru"];
const VALID = makeValidator(JSON.parse(readFileSync(join(ROOT, "formats/guildhub-verify/v1/queue.schema.json"), "utf8")) as Parameters<typeof makeValidator>[0]);
const sec = (ms: number) => new Date(ms - (ms % 1000)).toISOString().replace(".000Z", "Z");

let hub: Hub;
beforeAll(async () => { hub = await openHub(); });
afterAll(() => hub.dispose());

type Entry = { member_id: string; key: string; state: string; claimed_at: string; rivals: number };
type Queue = { served_at: string; truncated: boolean; claims: Entry[] };
const out = async (res: Response): Promise<[number, unknown]> => [res.status, await res.json()];
const fail = (status: number, error: string) => [status, { ok: false, error }];
/** One signed request, a minute after the last. */
const send = async (who: TestMember, guildId: string, method = "GET", body?: unknown, opts?: SignOpts) => {
  hub.now += MIN;
  return out(await hub.signed(who.device, guildId, method, QUEUE, body, opts));
};
const read = async (who: TestMember, guildId: string) => {
  const [status, body] = await send(who, guildId);
  expect(status).toBe(200);
  return body as Queue;
};
/** One stored claim, seeded directly (verified, approved and rejected rows carry the dates their CHECKs require). */
const claim = (g: string, m: string, key: string, state: string, at: number) =>
  hub.raw("INSERT INTO character_claim (guild_id, member_id, char_key, state, claimed_at, verified_at, decided_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
    g, m, key, state, at, state === "verified" ? at : null, state === "approved" || state === "rejected" ? at : null);
/** n members of guild g (ids 1..n as 32-hex), each claiming `key` (claimed) at T0 + (200 - i) s: member n is the oldest. */
const crowd = async (g: string, n: number, key: string) => {
  const cte = "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?)";
  await hub.raw(`INSERT INTO member (guild_id, member_id, role, status, created_at, updated_at) ${cte} SELECT ?, printf('%032x', i), 'member', 'active', ?, ? FROM n`, n, g, hub.now, hub.now);
  await hub.raw(`INSERT INTO character_claim (guild_id, member_id, char_key, state, claimed_at) ${cte} SELECT ?, printf('%032x', i), ?, 'claimed', ? + (200 - i) * 1000 FROM n`, n, g, key, hub.now);
};
/** Rows of the guild a signed request could touch: [character_claim, request_nonce, audit]. */
const footprint = (guildId: string) => Promise.all(["character_claim", "request_nonce", "audit"].map((t) => hub.count(`SELECT count(*) AS n FROM ${t} WHERE guild_id = ?`, guildId)));

describe("A: an active officer or owner reads the queue document", () => {
  it("lists only claimed and contested rows, ordered claimed_at (whole seconds, as shown), key, member_id; rivals = other non-rejected holders; schema-valid", async () => {
    const g = await seedGuild(hub);
    const officer = await addMember(hub, g.guildId, "officer");
    const ms = [await addMember(hub, g.guildId), await addMember(hub, g.guildId), await addMember(hub, g.guildId), await addMember(hub, g.guildId)];
    const [a = "", b = ""] = [ms[0]?.memberId ?? "", ms[1]?.memberId ?? ""].sort();
    const [c, d] = [ms[2]?.memberId ?? "", ms[3]?.memberId ?? ""];
    expect([await read(officer, g.guildId)].map((q) => [q.truncated, q.claims])).toEqual([[false, []]]);
    const t = hub.now - (hub.now % 1000) + 999;
    await claim(g.guildId, b, K1, "contested", t);
    await claim(g.guildId, a, K1, "claimed", t);
    await claim(g.guildId, c, K1, "verified", t - 5000);
    await claim(g.guildId, d, K1, "rejected", t);
    await claim(g.guildId, b, K3, "claimed", t - 1000);
    await claim(g.guildId, b, K2, "claimed", t - 999);
    await claim(g.guildId, a, K2, "claimed", t);
    await claim(g.guildId, c, K2, "approved", t);
    await claim(g.guildId, d, K2, "rejected", t);
    await claim(g.guildId, officer.memberId, K4, "verified", t);
    await claim(g.guildId, g.owner.memberId, K4, "claimed", t + 2000);
    hub.now += 999 - (hub.now % 1000);
    for (const who of [officer, g.owner]) {
      const body = await read(who, g.guildId);
      expect(body).toEqual({ format: "guildhub-verify", schema_version: 1, kind: "queue", served_at: sec(hub.now), truncated: false, claims: [
        { member_id: b, key: K3, state: "claimed", claimed_at: sec(t - 1000), rivals: 0 },
        { member_id: a, key: K1, state: "claimed", claimed_at: sec(t), rivals: 2 },
        { member_id: b, key: K1, state: "contested", claimed_at: sec(t), rivals: 2 },
        { member_id: a, key: K2, state: "claimed", claimed_at: sec(t), rivals: 2 },
        { member_id: b, key: K2, state: "claimed", claimed_at: sec(t), rivals: 2 },
        { member_id: g.owner.memberId, key: K4, state: "claimed", claimed_at: sec(t + 2000), rivals: 1 },
      ] });
      expect([Object.keys(body), [...new Set(body.claims.map((e) => Object.keys(e).join()))], VALID(body)]).toEqual([
        ["format", "schema_version", "kind", "served_at", "truncated", "claims"], ["member_id,key,state,claimed_at,rivals"], true]);
    }
  });
});

describe("B: at most 100 claims; truncated exactly when more exist; MAX_LIMIT fails closed", () => {
  it("101 unresolved claims give the oldest 100 and truncated true; 100 give all and false; rivals caps at 99", async () => {
    const g = await seedGuild(hub);
    await crowd(g.guildId, 101, K1);
    const ids = (from: number, to: number) => Array.from({ length: from - to + 1 }, (_, i) => (from - i).toString(16).padStart(32, "0"));
    const q = await read(g.owner, g.guildId);
    expect([q.truncated, q.claims.length, q.claims.map((e) => e.member_id), [...new Set(q.claims.map((e) => e.rivals))], VALID(q)]).toEqual([true, 100, ids(101, 2), [99], true]);
    await hub.raw("DELETE FROM character_claim WHERE guild_id = ? AND member_id = ?", g.guildId, (101).toString(16).padStart(32, "0"));
    const r = await read(g.owner, g.guildId);
    expect([r.truncated, r.claims.length, r.claims.map((e) => e.member_id), [...new Set(r.claims.map((e) => e.rivals))]]).toEqual([false, 100, ids(100, 1), [99]]);
  });

  it("a guild read that returns MAX_LIMIT (1000) rows is 500, never a silently incomplete queue; 999 rows serve", async () => {
    const g = await seedGuild(hub);
    const m = await addMember(hub, g.guildId);
    const letter = (e: string) => `char(97 + ${e} % 26)`;
    await hub.raw(`INSERT INTO character_claim (guild_id, member_id, char_key, state, claimed_at) WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i < 999)
      SELECT ?, ?, 'kelvan-' || ${letter("i / 676")} || ${letter("i / 26")} || ${letter("i")}, 'claimed', ? FROM n`, g.guildId, m.memberId, hub.now);
    expect(await hub.count("SELECT count(*) AS n FROM character_claim WHERE guild_id = ?", g.guildId)).toBe(1000);
    const [status, body] = await send(g.owner, g.guildId);
    expect([status, JSON.stringify(body).includes("kelvan")]).toEqual([500, false]);
    await hub.raw("DELETE FROM character_claim WHERE guild_id = ? AND char_key = 'kelvan-aaa'", g.guildId);
    const q = await read(g.owner, g.guildId);
    expect([q.truncated, q.claims.length, q.claims[0]?.key]).toEqual([true, 100, "kelvan-aab"]);
  });
});

describe("C: only an active officer or owner", () => {
  it("plain member 403 forbidden_role; pending 403 member_pending; suspended 403 member_suspended (officer or not); removed or revoked 401", async () => {
    const g = await seedGuild(hub);
    await claim(g.guildId, g.owner.memberId, K1, "claimed", hub.now);
    expect(await send(await addMember(hub, g.guildId), g.guildId)).toEqual(fail(403, "forbidden_role"));
    for (const role of ["member", "officer"] as const) {
      expect(await send(await addMember(hub, g.guildId, role, "pending"), g.guildId)).toEqual(fail(403, "member_pending"));
      expect(await send(await addMember(hub, g.guildId, role, "suspended"), g.guildId)).toEqual(fail(403, "member_suspended"));
    }
    const [revoked, removed] = [await addMember(hub, g.guildId, "officer"), await addMember(hub, g.guildId, "officer")];
    expect((await read(revoked, g.guildId)).claims.length).toBe(1);
    await hub.raw("UPDATE device SET revoked_at = ? WHERE guild_id = ? AND device_id = ?", hub.now, g.guildId, revoked.device.deviceId);
    await hub.raw("DELETE FROM member WHERE guild_id = ? AND member_id = ?", g.guildId, removed.memberId);
    for (const who of [revoked, removed]) expect(await send(who, g.guildId)).toEqual(fail(401, "auth_invalid"));
  });
});

describe("D: a signed read", () => {
  it("a query or a body is 400 bad_request; other methods 405; frozen serves 200; closed is 403 guild_closed", async () => {
    const g = await seedGuild(hub);
    await claim(g.guildId, g.owner.memberId, K1, "claimed", hub.now);
    expect(await send(g.owner, g.guildId, "GET", undefined, { sendPath: `${QUEUE}?state=claimed` })).toEqual(fail(400, "bad_request"));
    hub.now += MIN;
    await expect(readCharacterQueue(await hub.sign(g.owner.device, g.guildId, "POST", QUEUE, {}), await hub.deps())).rejects.toMatchObject({ status: 400, code: "bad_request" });
    for (const method of ["POST", "PUT", "DELETE"]) expect([method, (await send(g.owner, g.guildId, method, {}))[0]]).toEqual([method, 405]);
    await hub.raw("UPDATE guild SET status = 'frozen' WHERE guild_id = ?", g.guildId);
    expect((await read(g.owner, g.guildId)).claims.map((e) => e.key)).toEqual([K1]);
    await hub.raw("UPDATE guild SET status = 'closed' WHERE guild_id = ?", g.guildId);
    expect(await send(g.owner, g.guildId)).toEqual(fail(403, "guild_closed"));
  });
});

describe("E: reads write nothing", () => {
  it("only SELECTs, no batch; character_claim, request_nonce and audit counts unchanged", async () => {
    const g = await seedGuild(hub);
    const m = await addMember(hub, g.guildId);
    await claim(g.guildId, m.memberId, K1, "claimed", hub.now);
    const before = await footprint(g.guildId);
    hub.now += MIN;
    const rec = recordingD1(hub.d1.members);
    expect((await hub.call(await hub.sign(g.owner.device, g.guildId, "GET", QUEUE), rec.db)).status).toBe(200);
    expect([rec.log.length > 0, rec.log.filter((r) => r.batch !== null), rec.log.filter((r) => !r.sql.startsWith("SELECT ")), rec.log.filter((r) => (r.meta?.rows_written ?? 0) > 0)]).toEqual([true, [], [], []]);
    expect(await footprint(g.guildId)).toEqual(before);
  });
});

describe("F: cross-tenant (helpers-isolation)", () => {
  /** A owner K1 claimed, A member K1 contested, A officer K1 verified; B owner K1 claimed (the same key in another guild). */
  const seedClaims = async (world: IsolationWorld) => {
    const who = (label: string) => world.identities.find((i) => i.label === label)?.member?.memberId ?? "";
    const [A, B] = [world.guilds.A.guildId, world.guilds.B.guildId];
    await claim(A, who("A owner"), K1, "claimed", world.hub.now);
    await claim(A, who("A member"), K1, "contested", world.hub.now);
    await claim(A, who("A officer"), K1, "verified", world.hub.now);
    await claim(B, who("B owner"), K1, "claimed", world.hub.now);
    return { A: [[who("A owner"), 2], [who("A member"), 2]] as const, B: [[who("B owner"), 0]] as const };
  };
  const probeFor = (queues: { A: readonly (readonly [string, number])[]; B: readonly (readonly [string, number])[] }): ReadProbe => ({
    method: "GET",
    path: QUEUE,
    expected(world: IsolationWorld, id: Identity) {
      if (id.kind === "unauthenticated") return [401, "auth_missing"];
      if (["revoked_device", "removed_member", "unknown_device", "other_guild", "header_guild_mismatch"].includes(id.kind)) return [401, "auth_invalid"];
      if (id.home && world.guilds[id.home].status === "closed") return [403, "guild_closed"];
      if (id.kind === "pending") return [403, "member_pending"];
      if (id.kind === "suspended") return [403, "member_suspended"];
      return id.kind === "owner" || id.kind === "officer" ? [200, null] : [403, "forbidden_role"];
    },
    visible: () => [],
    complete: true,
    forbiddenKeys: SHARER_FORBIDDEN_KEYS,
    allowedIds: (_world, id) => (id.home === "A" || id.home === "B" ? queues[id.home].map(([m]) => m) : []),
  });

  it("every identity of two guilds (plus a frozen and a closed one) gets its own guild's queue or the stated refusal; no other guild's claim", async () => {
    const world = await seedIsolationWorld(hub);
    const queues = await seedClaims(world);
    const probe = probeFor(queues);
    const probed = await probeAll(world, probe);
    expectNoFindings(isolationFindings(world, probe, probed));
    for (const p of probed.filter((x) => x.status === 200)) {
      const home = p.id.home as "A" | "B";
      const got = (JSON.parse(p.text) as Queue).claims.map((e) => [e.member_id, e.rivals]);
      expect([p.id.label, got.sort()]).toEqual([p.id.label, queues[home].map(([m, r]) => [m, r]).sort()]);
    }
    expect(probed.filter((x) => x.status === 200).map((x) => x.id.label)).toEqual(["A owner", "A officer", "B owner", "B officer"]);
  });
});

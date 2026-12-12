// hub-v-claim-routes acceptance A-F: POST /v1/verify/bnet/claim, POST /v1/verify/bnet/unlink and GET /v1/me/characters
// (src/routes/characters.ts) through handle() on local D1. Keys are the invented fixture keys of character-claim.test.ts
// and generated variants of one of them; ids and device keys are random, made at run time. Nothing reaches a network
// (openHub's fetch spy fails the file on any call). G lives in budget.test.ts, budget-rows.test.ts and no-query.test.ts.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { readCharacters } from "../../src/routes/characters.ts";
import { VERIFY_CODES } from "../../src/verify/documents.ts";
import { makeValidator } from "../contract/mini-schema.ts";
import { ROOT } from "../helpers.ts";
import { addMember, MIN, openHub, recordingD1, seedGuild, type Hub, type SignOpts, type TestMember } from "../helpers-hub.ts";

const [CLAIM, UNLINK, MINE] = ["/v1/verify/bnet/claim", "/v1/verify/bnet/unlink", "/v1/me/characters"];
const [K1, K2, K3] = ["kelvan-doru", "mirel-tosk", "ōrin-vael"];
const doc = (...keys: string[]) => ({ format: "guildhub-verify", schema_version: 1, kind: "claim", characters: keys.map((key) => ({ key })) });
/** n distinct canonical keys made from one fixture key (kelvan-daru, kelvan-dbru, …; the 15th is K1). */
const many = (n: number) => Array.from({ length: n }, (_, i) => `kelvan-d${String.fromCharCode(97 + i)}ru`);
const CHARACTERS = makeValidator(JSON.parse(readFileSync(join(ROOT, "formats/guildhub-verify/v1/characters.schema.json"), "utf8")) as Parameters<typeof makeValidator>[0]);
const sec = (ms: number) => new Date(ms - (ms % 1000)).toISOString().replace(".000Z", "Z");

let hub: Hub;
beforeAll(async () => { hub = await openHub(); });
afterAll(() => hub.dispose());

const out = async (res: Response): Promise<[number, unknown]> => [res.status, await res.json()];
const fail = (status: number, error: string) => [status, { ok: false, error }];
/** One signed request, a minute after the last. */
const send = async (who: TestMember, guildId: string, method: string, path: string, body?: unknown, opts?: SignOpts) => {
  hub.now += MIN;
  return out(await hub.signed(who.device, guildId, method, path, body, opts));
};
const claims = async (guildId: string, memberId: string) =>
  (await hub.d1.members.prepare("SELECT char_key, state, claimed_at FROM character_claim WHERE guild_id = ? AND member_id = ? ORDER BY char_key").bind(guildId, memberId).all()).results;
/** Rows of the guild a claim route may touch: [character_claim, request_nonce, audit, tombstone]. */
const footprint = (guildId: string) => Promise.all(["character_claim", "request_nonce", "audit", "tombstone"].map((t) => hub.count(`SELECT count(*) AS n FROM ${t} WHERE guild_id = ?`, guildId)));
const member = async () => {
  const g = await seedGuild(hub);
  return { g: g.guildId, m: await addMember(hub, g.guildId) };
};

describe("A: the claim list is the member's whole claim set", () => {
  it("adds new keys as claimed, keeps listed keys untouched (a verified one too), drops unlisted keys whatever their state", async () => {
    const { g, m } = await member();
    expect(await send(m, g, "POST", CLAIM, doc(K1, K2))).toEqual([200, { ok: true, added: 2, removed: 0 }]);
    const first = hub.now;
    await hub.raw("UPDATE character_claim SET state = 'verified', verified_at = claimed_at WHERE guild_id = ? AND member_id = ? AND char_key = ?", g, m.memberId, K1);
    expect(await send(m, g, "POST", CLAIM, doc(K3, K1))).toEqual([200, { ok: true, added: 1, removed: 1 }]);
    expect(await claims(g, m.memberId)).toEqual([{ char_key: K1, state: "verified", claimed_at: first }, { char_key: K3, state: "claimed", claimed_at: hub.now }]);
    expect(await send(m, g, "POST", CLAIM, doc(K2))).toEqual([200, { ok: true, added: 1, removed: 2 }]);
    expect(await claims(g, m.memberId)).toEqual([{ char_key: K2, state: "claimed", claimed_at: hub.now }]);
    expect(await send(m, g, "POST", CLAIM, doc())).toEqual([200, { ok: true, added: 0, removed: 1 }]);
    expect(await claims(g, m.memberId)).toEqual([]);
  });

  it("an unchanged list (any order) writes only its replay row; the same request again is 401 auth_replayed and writes nothing", async () => {
    const { g, m } = await member();
    await send(m, g, "POST", CLAIM, doc(K1, K2));
    hub.now += MIN;
    const req = await hub.sign(m.device, g, "POST", CLAIM, doc(K2, K1));
    const [rec, before] = [recordingD1(hub.d1.members), await footprint(g)];
    expect(await out(await hub.call(req.clone(), rec.db))).toEqual([200, { ok: true, added: 0, removed: 0 }]);
    expect(rec.log.filter((r) => (r.meta?.rows_written ?? 0) > 0).map((r) => r.sql.slice(0, 25))).toEqual(["INSERT INTO request_nonce"]);
    const after = [before[0], (before[1] ?? 0) + 1, before[2], before[3]];
    expect(await footprint(g)).toEqual(after);
    expect(await out(await hub.call(req.clone()))).toEqual(fail(401, "auth_replayed"));
    expect(await footprint(g)).toEqual(after);
  });

  it("20 keys are accepted; a later claim deletes every key it does not list, however many are stored (it converges past a race)", async () => {
    const { g, m } = await member();
    expect(await send(m, g, "POST", CLAIM, doc(...many(20)))).toEqual([200, { ok: true, added: 20, removed: 0 }]);
    for (const k of many(25).slice(20)) await hub.raw("INSERT INTO character_claim (guild_id, member_id, char_key, state, claimed_at) VALUES (?, ?, ?, 'claimed', ?)", g, m.memberId, k, hub.now);
    expect(await send(m, g, "POST", CLAIM, doc(K2))).toEqual([200, { ok: true, added: 1, removed: 25 }]);
    expect((await claims(g, m.memberId)).map((r) => r["char_key"])).toEqual([K2]);
  });
});

describe("B: a document the reader refuses is 422 invalid_claim with its code and pointer; nothing written", () => {
  const base = doc(K1);
  const CASES: [string, string, string][] = [
    ["malformed", '{"format":', ""],
    ["wrong_family", JSON.stringify({ ...base, format: "waypoint-suggestions" }), "/format"],
    ["unknown_format", JSON.stringify({ ...base, format: "guildhub-share" }), "/format"],
    ["schema_version", JSON.stringify({ ...base, schema_version: 2 }), "/schema_version"],
    ["wrong_kind", JSON.stringify({ ...base, kind: "decide" }), "/kind"],
    ["schema", JSON.stringify({ ...base, note: "x" }), ""],
    ["too_many_characters", JSON.stringify(doc(...many(21))), "/characters"],
    ["duplicate_character", JSON.stringify(doc(K1, K1)), "/characters/1"],
    ["key_invalid", JSON.stringify(doc("kelvan doru")), "/characters/0/key"],
    ["key_not_canonical", JSON.stringify(doc("Kelvan-doru")), "/characters/0/key"],
  ];

  it("covers every reader code but too_large, which the 4096-byte body cap answers first (413)", () => {
    expect(CASES.map(([c]) => c).sort()).toEqual(VERIFY_CODES.filter((c) => c !== "too_large").sort());
  });

  it("each code: 422 {ok:false, error:invalid_claim, reasons:[{code, path}]}, never a value; no claim, replay or audit row", async () => {
    const { g, m } = await member();
    await send(m, g, "POST", CLAIM, doc(K2));
    const before = await footprint(g);
    for (const [code, body, path] of CASES) {
      expect([code, ...(await send(m, g, "POST", CLAIM, undefined, { rawBody: body }))]).toEqual([code, 422, { ok: false, error: "invalid_claim", reasons: [{ code, path }] }]);
    }
    expect([...(await send(m, g, "POST", CLAIM, undefined, { rawBody: " ".repeat(4097) }))]).toEqual(fail(413, "body_too_large"));
    expect(await footprint(g)).toEqual(before);
    expect(await claims(g, m.memberId)).toEqual([{ char_key: K2, state: "claimed", claimed_at: expect.any(Number) as unknown }]);
  });
});

describe("C: who may claim and unlink", () => {
  it("pending and suspended members: claim is 403 member_pending / member_suspended (before the reader); unlink and the read pass", async () => {
    const g = (await seedGuild(hub)).guildId;
    const [p, s] = [await addMember(hub, g, "member", "pending"), await addMember(hub, g, "member", "suspended")];
    const before = await footprint(g);
    for (const [who, code] of [[p, "member_pending"], [s, "member_suspended"]] as const) {
      expect(await send(who, g, "POST", CLAIM, doc(K1))).toEqual(fail(403, code));
      expect(await send(who, g, "POST", CLAIM, doc("Kelvan-doru"))).toEqual(fail(403, code));
    }
    expect(await footprint(g)).toEqual(before);
    for (const who of [p, s]) expect(await send(who, g, "POST", UNLINK, {})).toEqual([200, { ok: true, removed: 0 }]);
    expect((await send(p, g, "GET", MINE))[0]).toBe(200);
  });

  it("frozen: claim is 403 guild_frozen, audited once per request (a bad document too); unlink passes; the read still answers", async () => {
    const { g, m } = await member();
    await send(m, g, "POST", CLAIM, doc(K1, K2));
    await hub.raw("UPDATE guild SET status = 'frozen' WHERE guild_id = ?", g);
    const refused = () => hub.count("SELECT count(*) AS n FROM audit WHERE guild_id = ? AND action = 'frozen_write_refused'", g);
    hub.now += MIN;
    const req = await hub.sign(m.device, g, "POST", CLAIM, doc(K3));
    for (let i = 0; i < 2; i++) expect(await out(await hub.call(req.clone()))).toEqual(fail(403, "guild_frozen"));
    expect(await refused()).toBe(1);
    expect(await send(m, g, "POST", CLAIM, doc("Kelvan-doru"))).toEqual(fail(403, "guild_frozen"));
    expect(await refused()).toBe(2);
    const [status, body] = await send(m, g, "GET", MINE);
    expect([status, (body as { characters: unknown[] }).characters.length]).toEqual([200, 2]);
    expect(await send(m, g, "POST", UNLINK, {})).toEqual([200, { ok: true, removed: 2 }]);
    expect([await claims(g, m.memberId), await refused()]).toEqual([[], 2]);
  });

  it("closed: claim, unlink and the read are 403 guild_closed; nothing written", async () => {
    const { g, m } = await member();
    await send(m, g, "POST", CLAIM, doc(K1));
    await hub.raw("UPDATE guild SET status = 'closed' WHERE guild_id = ?", g);
    const before = await footprint(g);
    for (const [method, path, body] of [["POST", CLAIM, doc(K2)], ["POST", UNLINK, {}], ["GET", MINE, undefined]] as const) {
      expect([path, ...(await send(m, g, method, path, body))]).toEqual([path, ...fail(403, "guild_closed")]);
    }
    expect(await footprint(g)).toEqual(before);
  });
});

describe("D: unlink", () => {
  it("deletes every own claim (any state), one character_unlink row (actor = subject = the member); a replay is 401; forget removes both", async () => {
    const { g, m } = await member();
    const other = await addMember(hub, g);
    await send(m, g, "POST", CLAIM, doc(K1, K2));
    await send(other, g, "POST", CLAIM, doc(K1));
    await hub.raw("UPDATE character_claim SET state = 'verified', verified_at = claimed_at WHERE guild_id = ? AND member_id = ? AND char_key = ?", g, m.memberId, K2);
    hub.now += MIN;
    const req = await hub.sign(m.device, g, "POST", UNLINK, {});
    expect(await out(await hub.call(req.clone()))).toEqual([200, { ok: true, removed: 2 }]);
    expect(await out(await hub.call(req.clone()))).toEqual(fail(401, "auth_replayed"));
    const audit = async () => (await hub.d1.members.prepare("SELECT actor_member_id, subject_member_id FROM audit WHERE guild_id = ? AND action = 'character_unlink'").bind(g).all()).results;
    expect(await audit()).toEqual([{ actor_member_id: m.memberId, subject_member_id: m.memberId }]);
    expect([(await claims(g, m.memberId)).length, (await claims(g, other.memberId)).length]).toEqual([0, 1]);
    await send(m, g, "POST", CLAIM, doc(K3));
    expect((await send(m, g, "POST", "/v1/me/forget", {}))[0]).toBe(200);
    expect([await claims(g, m.memberId), await audit(), (await claims(g, other.memberId)).length]).toEqual([[], [], 1]);
  });

  it("the body must be exactly {}: anything else is 400 bad_request and writes nothing", async () => {
    const { g, m } = await member();
    await send(m, g, "POST", CLAIM, doc(K1));
    const before = await footprint(g);
    for (const rawBody of ["", "{ }", '{"a":1}', "[]", "{}\n"]) expect([rawBody, ...(await send(m, g, "POST", UNLINK, undefined, { rawBody }))]).toEqual([rawBody, ...fail(400, "bad_request")]);
    expect(await footprint(g)).toEqual(before);
  });
});

describe("E: GET /v1/me/characters", () => {
  it("serves only the member's own rows as the characters document: keys sorted, whole seconds, verified_at only when verified; reads only", async () => {
    const { g, m } = await member();
    const [other, x] = [await addMember(hub, g), await member()];
    hub.now += 999 - (hub.now % 1000);
    await send(m, g, "POST", CLAIM, doc(K3, K1));
    const t = hub.now;
    await hub.raw("UPDATE character_claim SET state = 'verified', verified_at = ? WHERE guild_id = ? AND member_id = ? AND char_key = ?", t + 1500, g, m.memberId, K1);
    await send(other, g, "POST", CLAIM, doc(K2));
    await send(x.m, x.g, "POST", CLAIM, doc(K2));
    hub.now += MIN;
    const rec = recordingD1(hub.d1.members);
    const [status, body] = await out(await hub.call(await hub.sign(m.device, g, "GET", MINE), rec.db));
    expect([status, body]).toEqual([200, { format: "guildhub-verify", schema_version: 1, kind: "characters", served_at: sec(hub.now), characters: [
      { key: K1, state: "verified", claimed_at: sec(t), verified_at: sec(t + 1500) }, { key: K3, state: "claimed", claimed_at: sec(t), verified_at: null }] }]);
    const b = body as { served_at: string; characters: Record<string, unknown>[] };
    expect([Object.keys(b), b.characters.map((c) => Object.keys(c)), Date.parse(b.served_at), CHARACTERS(b)]).toEqual([
      ["format", "schema_version", "kind", "served_at", "characters"], [["key", "state", "claimed_at", "verified_at"], ["key", "state", "claimed_at", "verified_at"]], hub.now - 999, true]);
    expect([rec.log.filter((r) => r.batch !== null), rec.log.filter((r) => !r.sql.startsWith("SELECT "))]).toEqual([[], []]);
    const [, theirs] = await send(other, g, "GET", MINE);
    expect((theirs as { characters: { key: string }[] }).characters.map((c) => c.key)).toEqual([K2]);
  });

  it("a query or a body is 400 bad_request; a POST is 405; a member without a row is 401 auth_invalid", async () => {
    const { g, m } = await member();
    expect(await send(m, g, "GET", MINE, undefined, { sendPath: `${MINE}?x=1` })).toEqual(fail(400, "bad_request"));
    hub.now += MIN;
    await expect(readCharacters(await hub.sign(m.device, g, "POST", MINE, {}), await hub.deps())).rejects.toMatchObject({ status: 400, code: "bad_request" });
    expect((await send(m, g, "POST", MINE, {}))[0]).toBe(405);
    await hub.raw("DELETE FROM member WHERE guild_id = ? AND member_id = ?", g, m.memberId);
    expect(await send(m, g, "GET", MINE)).toEqual(fail(401, "auth_invalid"));
  });
});

describe("F: another guild's device", () => {
  it.each([["POST", CLAIM, doc(K1)], ["POST", UNLINK, {}], ["GET", MINE, undefined]] as const)("%s %s is 401 auth_invalid and touches no row in either guild", async (method, path, body) => {
    const [a, b] = [await member(), await member()];
    await send(a.m, a.g, "POST", CLAIM, doc(K1));
    await send(b.m, b.g, "POST", CLAIM, doc(K2));
    const before = [await footprint(a.g), await footprint(b.g)];
    expect(await send(a.m, b.g, method, path, body)).toEqual(fail(401, "auth_invalid"));
    expect(await send(b.m, a.g, method, path, body)).toEqual(fail(401, "auth_invalid"));
    expect([await footprint(a.g), await footprint(b.g)]).toEqual(before);
  });
});

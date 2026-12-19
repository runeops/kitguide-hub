// hub-v-officer-decide acceptance A-H: POST /v1/admin/characters/decide (src/routes/characters.ts decideCharacter), the
// officer decision on one character claim, through handle() on local D1. Keys are the invented fixture keys of
// character-claim.test.ts; ids and device keys are random, made at run time. Nothing reaches a network (openHub's fetch
// spy fails the file on any call). I lives in budget.test.ts and budget-rows.test.ts; the query sweep in no-query.test.ts,
// the NUL sweep in nul-bind.test.ts, the 4096 cap in upload.test.ts.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { QUERIES } from "../../src/db/queries.ts";
import { verifyMemberForgotten } from "../../src/forget/verify.ts";
import { addMember, MIN, openHub, recordingD1, seedGuild, type Hub, type SignOpts, type TestMember } from "../helpers-hub.ts";

const DECIDE = "/v1/admin/characters/decide";
const [K1, K2, K3] = ["kelvan-doru", "ōrin-vael", "mirel-tosk"];
const decide = (member_id: string, key: string, decision: string) => ({ format: "guildhub-verify", schema_version: 1, kind: "decide", member_id, key, decision });

let hub: Hub;
beforeAll(async () => { hub = await openHub(); });
afterAll(() => hub.dispose());

const out = async (res: Response): Promise<[number, unknown]> => [res.status, await res.json()];
const fail = (status: number, error: string) => [status, { ok: false, error }];
const ok = (member_id: string, key: string, state: string) => [200, { ok: true, member_id, key, state }];
/** One signed request, a minute after the last. */
const send = async (who: TestMember, guildId: string, body?: unknown, opts?: SignOpts, method = "POST") => {
  hub.now += MIN;
  return out(await hub.signed(who.device, guildId, method, DECIDE, body, opts));
};
/** One stored claim, seeded directly (verified, approved and rejected rows carry the dates their CHECKs require). */
const claim = (g: string, m: string, key: string, state: string, at = hub.now) =>
  hub.raw("INSERT INTO character_claim (guild_id, member_id, char_key, state, claimed_at, verified_at, decided_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
    g, m, key, state, at, state === "verified" ? at : null, state === "approved" || state === "rejected" ? at : null);
const all = async (sql: string, ...binds: string[]) => (await hub.d1.members.prepare(sql).bind(...binds).all()).results;
const row = async (g: string, m: string, key: string) => (await all("SELECT state, verified_at, decided_at FROM character_claim WHERE guild_id = ? AND member_id = ? AND char_key = ?", g, m, key))[0];
const rows = (g: string) => all("SELECT member_id, char_key, state, verified_at, decided_at FROM character_claim WHERE guild_id = ? ORDER BY member_id, char_key", g);
const audits = (g: string) => all("SELECT action, actor_member_id AS actor, subject_member_id AS subject, at FROM audit WHERE guild_id = ? AND action <> 'guild_create' ORDER BY at, action", g);
/** Rows of the guild a decide may touch: [character_claim, request_nonce, audit, tombstone]. */
const footprint = (g: string) => Promise.all(["character_claim", "request_nonce", "audit", "tombstone"].map((t) => hub.count(`SELECT count(*) AS n FROM ${t} WHERE guild_id = ?`, g)));
const crew = async (n: number) => {
  const g = await seedGuild(hub);
  const officer = await addMember(hub, g.guildId, "officer");
  const ms: TestMember[] = [];
  for (let i = 0; i < n; i++) ms.push(await addMember(hub, g.guildId));
  return { g: g.guildId, owner: g.owner, officer, ms: ms.map((m) => m.memberId), members: ms };
};
const pick = (ms: string[], i: number) => ms[i] ?? "";

describe("A: approve", () => {
  it("an officer approves a claimed row, the owner a contested one: 200, approved, decided_at now, one character_approve row (actor the officer, subject the claimant); reads [claimant's rows, key's rows], one batch [guard, decide, audit, trim]", async () => {
    const { g, owner, officer, ms } = await crew(2);
    const [a, b] = [pick(ms, 0), pick(ms, 1)];
    await claim(g, a, K1, "claimed");
    await claim(g, b, K2, "contested");
    hub.now += MIN;
    const rec = recordingD1(hub.d1.members);
    expect(await out(await hub.call(await hub.sign(officer.device, g, "POST", DECIDE, decide(a, K1, "approve")), rec.db))).toEqual(ok(a, K1, "approved"));
    expect(rec.log.filter((r) => r.batch !== null).map((r) => r.sql)).toEqual([QUERIES.requestNonceInsert.sql, QUERIES.characterClaimDecide.sql, QUERIES.auditInsert.sql, QUERIES.requestNonceTrim.sql]);
    expect(rec.log.filter((r) => r.sql.includes("character_claim") && r.batch === null).map((r) => r.sql)).toEqual([QUERIES.characterClaimList.sql, QUERIES.characterClaimKey.sql]);
    expect(rec.log.filter((r) => r.batch === null && !r.sql.startsWith("SELECT "))).toEqual([]);
    const t1 = hub.now;
    expect(await send(owner, g, decide(b, K2, "approve"))).toEqual(ok(b, K2, "approved"));
    expect([await row(g, a, K1), await row(g, b, K2)]).toEqual([{ state: "approved", verified_at: null, decided_at: t1 }, { state: "approved", verified_at: null, decided_at: hub.now }]);
    expect(await audits(g)).toEqual([{ action: "character_approve", actor: officer.memberId, subject: a, at: t1 }, { action: "character_approve", actor: owner.memberId, subject: b, at: hub.now }]);
  });
});

describe("B: reject", () => {
  it("a claimed and a contested row become rejected with decided_at and one character_reject row each; reject is never character_taken", async () => {
    const { g, officer, ms } = await crew(3);
    const [a, b, c] = [pick(ms, 0), pick(ms, 1), pick(ms, 2)];
    await claim(g, a, K1, "claimed");
    await claim(g, b, K1, "contested");
    await claim(g, c, K1, "verified");
    expect(await send(officer, g, decide(a, K1, "reject"))).toEqual(ok(a, K1, "rejected"));
    const t1 = hub.now;
    expect(await send(officer, g, decide(b, K1, "reject"))).toEqual(ok(b, K1, "rejected"));
    expect([await row(g, a, K1), await row(g, b, K1), (await row(g, c, K1))?.["state"]]).toEqual([{ state: "rejected", verified_at: null, decided_at: t1 }, { state: "rejected", verified_at: null, decided_at: hub.now }, "verified"]);
    expect(await audits(g)).toEqual([{ action: "character_reject", actor: officer.memberId, subject: a, at: t1 }, { action: "character_reject", actor: officer.memberId, subject: b, at: hub.now }]);
  });
});

describe("C: character_taken", () => {
  it("approving a key another member holds verified or approved is 409 and changes no row; the holder is not decidable (404); once the holder unlinks, the approve succeeds", async () => {
    const { g, officer, ms, members } = await crew(4);
    const [a, b, c, d] = [pick(ms, 0), pick(ms, 1), pick(ms, 2), pick(ms, 3)];
    await claim(g, a, K1, "claimed");
    await claim(g, b, K1, "approved");
    await claim(g, c, K2, "contested");
    await claim(g, d, K2, "verified");
    const before = [await rows(g), await footprint(g)];
    expect(await send(officer, g, decide(a, K1, "approve"))).toEqual(fail(409, "character_taken"));
    expect(await send(officer, g, decide(c, K2, "approve"))).toEqual(fail(409, "character_taken"));
    expect(await send(officer, g, decide(b, K1, "reject"))).toEqual(fail(404, "unknown_character"));
    expect([await rows(g), await footprint(g)]).toEqual(before);
    const holder = members[1];
    if (!holder) throw new Error("no holder");
    hub.now += MIN;
    expect((await hub.signed(holder.device, g, "POST", "/v1/verify/bnet/unlink", {})).status).toBe(200);
    expect(await send(officer, g, decide(a, K1, "approve"))).toEqual(ok(a, K1, "approved"));
  });
});

describe("D: unknown_character", () => {
  it("no row for (member_id, key), an unknown member id, or a row already verified, approved or rejected: 404 for approve and reject, nothing written", async () => {
    const { g, officer, ms } = await crew(4);
    const [a, b, c, d] = [pick(ms, 0), pick(ms, 1), pick(ms, 2), pick(ms, 3)];
    await claim(g, a, K1, "claimed");
    await claim(g, b, K3, "verified");
    await claim(g, c, K2, "approved");
    await claim(g, d, K1, "rejected");
    const before = [await rows(g), await footprint(g)];
    for (const [m, k] of [[a, K2], ["0".repeat(32), K1], [b, K3], [c, K2], [d, K1]] as const) {
      for (const decision of ["approve", "reject"]) expect([m, k, decision, await send(officer, g, decide(m, k, decision))]).toEqual([m, k, decision, fail(404, "unknown_character")]);
    }
    expect([await rows(g), await footprint(g)]).toEqual(before);
  });
});

describe("E: concurrency (the conditional UPDATE and the holder index)", () => {
  /** A recording D1 that runs `change` once, just before the first batch (between the pre-read and the write). */
  const racing = (change: () => Promise<unknown>) => {
    let done = false;
    return recordingD1(hub.d1.members, async () => { if (!done) { done = true; await change(); } }).db;
  };

  it("decided between the pre-read and the batch (also at the same instant): approve 409, reject 404; the other decision stays; nothing in the batch is written, no audit row (migration 0012)", async () => {
    const { g, officer, ms } = await crew(3);
    const [a, b, c] = [pick(ms, 0), pick(ms, 1), pick(ms, 2)];
    for (const m of [a, b, c]) await claim(g, m, K1, "claimed");
    const flip = (m: string, state: string) => () => hub.raw("UPDATE character_claim SET state = ?, decided_at = ? WHERE guild_id = ? AND member_id = ? AND char_key = ?", state, hub.now, g, m, K1);
    const before = await footprint(g);
    // c: decided approved at the request's own instant, so only changes() (the UPDATE applied nothing) refuses the audit row.
    for (const [m, decision, state, want] of [[a, "approve", "rejected", fail(409, "character_taken")], [b, "reject", "approved", fail(404, "unknown_character")], [c, "approve", "approved", fail(409, "character_taken")]] as const) {
      hub.now += MIN;
      expect([m, await out(await hub.call(await hub.sign(officer.device, g, "POST", DECIDE, decide(m, K1, decision)), racing(flip(m, state))))]).toEqual([m, want]);
      expect((await row(g, m, K1))?.["state"]).toBe(state);
      if (state === "approved") await flip(m, "rejected")(); // one holder of K1 at a time (the holder index)
    }
    expect([await audits(g), await footprint(g)]).toEqual([[], before]);
  });

  it("the claimant forgets themselves between the pre-read and the batch: 404 unknown_character, no audit row names them, the forget verifier is clean (migration 0012)", async () => {
    const { g, officer, ms, members } = await crew(2);
    for (const m of ms) await claim(g, m, K1, "claimed");
    for (const [i, decision] of [[0, "approve"], [1, "reject"]] as const) {
      const who = members[i];
      if (!who) throw new Error("no member");
      hub.now += MIN;
      const forgetFirst = racing(async () => expect((await hub.signed(who.device, g, "POST", "/v1/me/forget", {})).status).toBe(200));
      expect(await out(await hub.call(await hub.sign(officer.device, g, "POST", DECIDE, decide(who.memberId, K1, decision)), forgetFirst))).toEqual(fail(404, "unknown_character"));
      expect(await verifyMemberForgotten(hub.d1.members, { guildId: g, memberId: who.memberId })).toEqual({ ok: true, findings: [] });
    }
    expect([await audits(g), await hub.count("SELECT count(*) AS n FROM request_nonce WHERE guild_id = ? AND member_id = ?", g, officer.memberId)]).toEqual([[{ action: "forget_complete", actor: null, subject: null, at: hub.now - MIN }, { action: "forget_complete", actor: null, subject: null, at: hub.now }], 0]);
  });

  it("another member approved between the pre-read and the batch: the holder index aborts it, 409 character_taken, nothing in the batch written", async () => {
    const { g, officer, ms } = await crew(2);
    const [a, b] = [pick(ms, 0), pick(ms, 1)];
    await claim(g, a, K1, "claimed");
    await claim(g, b, K1, "claimed");
    const before = await footprint(g);
    hub.now += MIN;
    const db = racing(() => hub.raw("UPDATE character_claim SET state = 'approved', decided_at = claimed_at WHERE guild_id = ? AND member_id = ?", g, b));
    expect(await out(await hub.call(await hub.sign(officer.device, g, "POST", DECIDE, decide(a, K1, "approve")), db))).toEqual(fail(409, "character_taken"));
    expect([(await row(g, a, K1))?.["state"], await footprint(g)]).toEqual(["claimed", before]);
  });

  it("two officers approving two rivals of one key at once leave exactly one approved holder; the other is 409", async () => {
    const { g, owner, officer, ms } = await crew(2);
    const [a, b] = [pick(ms, 0), pick(ms, 1)];
    await claim(g, a, K1, "claimed");
    await claim(g, b, K1, "claimed");
    hub.now += MIN;
    const got = await Promise.all([hub.signed(officer.device, g, "POST", DECIDE, decide(a, K1, "approve")), hub.signed(owner.device, g, "POST", DECIDE, decide(b, K1, "approve"))].map(async (p) => (await p).status));
    expect(got.sort()).toEqual([200, 409]);
    expect((await rows(g)).map((r) => r["state"]).sort()).toEqual(["approved", "claimed"]);
  });
});

describe("a guild of more than 1000 claims (review 1: no read is bounded by the guild's size)", () => {
  it("1001 members claim one key, one holds it approved: reject and another key's approve are 200; approving a rival is 409 even if the key read is truncated (the holder index); nothing else changes", async () => {
    const { g, officer } = await crew(0);
    const p = "0".repeat(24); // generated member ids p + 8 hex digits, in primary-key order; the last one holds K1
    await hub.raw("INSERT INTO member (guild_id, member_id, role, status, created_at, updated_at) WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 1001) SELECT ?, ? || printf('%08x', i), 'member', 'active', ?, ? FROM n", g, p, hub.now, hub.now);
    await hub.raw("INSERT INTO character_claim (guild_id, member_id, char_key, state, claimed_at) SELECT guild_id, member_id, ?, 'claimed', ? FROM member WHERE guild_id = ? AND role = 'member'", K1, hub.now, g);
    const id = (i: number) => p + i.toString(16).padStart(8, "0");
    await hub.raw("UPDATE character_claim SET state = 'approved', decided_at = claimed_at WHERE guild_id = ? AND member_id = ?", g, id(1001));
    await claim(g, id(2), K2, "contested");
    const before = [await rows(g), await footprint(g)];
    expect(await send(officer, g, decide(id(1), K1, "approve"))).toEqual(fail(409, "character_taken"));
    expect([await rows(g), await footprint(g)]).toEqual(before);
    expect(await send(officer, g, decide(id(1), K1, "reject"))).toEqual(ok(id(1), K1, "rejected"));
    expect(await send(officer, g, decide(id(2), K2, "approve"))).toEqual(ok(id(2), K2, "approved"));
    expect(await hub.count("SELECT count(*) AS n FROM character_claim WHERE guild_id = ? AND decided_at = ?", g, hub.now)).toBe(1);
  });
});

describe("F: the body is a decide document, checked before any write (KH-45)", () => {
  const body = (m: string) => JSON.stringify(decide(m, K1, "approve"));
  const BAD = (m: string): [string, string, string][] => [
    ["{", "malformed", ""], ["", "malformed", ""], ["{}", "wrong_family", "/format"],
    [body(m).replace('"decide"', '"claim"'), "wrong_kind", "/kind"],
    [body(m).replace(K1, "Kelvan-doru"), "key_not_canonical", "/key"],
    [body(m).replace(m, m.slice(1)), "schema", "/member_id"],
    [body(m).replace(m, m.toUpperCase()), "schema", "/member_id"],
    [body(m).replace('"approve"', '"approved"'), "schema", "/decision"],
    [body(m).replace("}", ',"note":1}'), "schema", ""],
    [body(m).replace("{", `{${" ".repeat(1025 - body(m).length)}`), "too_large", ""],
  ];

  it.each(["active", "frozen"] as const)("in a %s guild: 422 invalid_decide [{code, path}] (never a value), NUL 400; no batch, no write, no freeze audit", async (status) => {
    const g = await seedGuild(hub, status);
    await claim(g.guildId, g.owner.memberId, K1, "claimed");
    const m = g.owner.memberId;
    const before = await footprint(g.guildId);
    const nul = [body(m).replace(K1, "kelvan\\u0000doru"), body(m).replace(K1, "kelvan\0doru")];
    for (const [raw, code, path] of [...BAD(m), ...nul.map((n): [string, string, string] => [n, "", ""])]) {
      hub.now += MIN;
      const rec = recordingD1(hub.d1.members);
      const got = await out(await hub.call(await hub.sign(g.owner.device, g.guildId, "POST", DECIDE, undefined, { rawBody: raw }), rec.db));
      expect([raw, got]).toEqual([raw, code ? [422, { ok: false, error: "invalid_decide", reasons: [{ code, path }] }] : fail(400, "bad_request")]);
      expect([raw, rec.log.filter((r) => r.batch !== null || !r.sql.startsWith("SELECT "))]).toEqual([raw, []]);
    }
    expect(await footprint(g.guildId)).toEqual(before);
  });

  it("a query is 400 bad_request; over 4096 bytes 413; other methods 405", async () => {
    const { g, officer, ms } = await crew(1);
    await claim(g, pick(ms, 0), K1, "claimed");
    const before = await footprint(g);
    expect(await send(officer, g, decide(pick(ms, 0), K1, "approve"), { sendPath: `${DECIDE}?x=1` })).toEqual(fail(400, "bad_request"));
    expect(await send(officer, g, undefined, { rawBody: " ".repeat(4097) })).toEqual(fail(413, "body_too_large"));
    for (const method of ["GET", "PUT", "DELETE"]) expect([method, (await send(officer, g, undefined, undefined, method))[0]]).toEqual([method, 405]);
    expect(await footprint(g)).toEqual(before);
  });
});

describe("G: the guard answers first; an officer may decide their own claim", () => {
  it("plain member 403 forbidden_role, pending 403 member_pending, suspended 403 member_suspended, before any 404; nothing written", async () => {
    const { g, ms, members } = await crew(1);
    await claim(g, pick(ms, 0), K1, "claimed");
    const before = await footprint(g);
    const plain = members[0];
    if (!plain) throw new Error("no member");
    for (const key of [K1, K2]) expect(await send(plain, g, decide(pick(ms, 0), key, "approve"))).toEqual(fail(403, "forbidden_role"));
    expect(await send(await addMember(hub, g, "officer", "pending"), g, decide(pick(ms, 0), K1, "approve"))).toEqual(fail(403, "member_pending"));
    expect(await send(await addMember(hub, g, "officer", "suspended"), g, decide(pick(ms, 0), K2, "reject"))).toEqual(fail(403, "member_suspended"));
    expect(await footprint(g)).toEqual(before);
  });

  it("own claim: 200 and audited (actor = subject = the officer); the same request again is 401 auth_replayed", async () => {
    const { g, officer } = await crew(0);
    await claim(g, officer.memberId, K1, "claimed");
    hub.now += MIN;
    const req = await hub.sign(officer.device, g, "POST", DECIDE, decide(officer.memberId, K1, "approve"));
    expect(await out(await hub.call(req.clone()))).toEqual(ok(officer.memberId, K1, "approved"));
    const after = await footprint(g);
    expect(await out(await hub.call(req))).toEqual(fail(401, "auth_replayed"));
    expect([await footprint(g), await audits(g)]).toEqual([after, [{ action: "character_approve", actor: officer.memberId, subject: officer.memberId, at: hub.now }]]);
  });

  it("frozen 403 guild_frozen (one frozen_write_refused row, the claim unchanged); closed 403 guild_closed", async () => {
    const { g, officer, ms } = await crew(1);
    await claim(g, pick(ms, 0), K1, "claimed");
    await hub.raw("UPDATE guild SET status = 'frozen' WHERE guild_id = ?", g);
    expect(await send(officer, g, decide(pick(ms, 0), K1, "approve"))).toEqual(fail(403, "guild_frozen"));
    expect([(await row(g, pick(ms, 0), K1))?.["state"], (await audits(g)).map((r) => [r["action"], r["actor"]])]).toEqual(["claimed", [["frozen_write_refused", officer.memberId]]]);
    await hub.raw("UPDATE guild SET status = 'closed' WHERE guild_id = ?", g);
    expect(await send(officer, g, decide(pick(ms, 0), K1, "approve"))).toEqual(fail(403, "guild_closed"));
  });
});

describe("H: own guild only", () => {
  it("an officer of guild A signing over guild B is 401; A's decide naming B's claimant is 404; B is unchanged", async () => {
    const A = await crew(0);
    const B = await crew(1);
    await claim(B.g, pick(B.ms, 0), K1, "claimed");
    const before = [await rows(B.g), await footprint(B.g)];
    expect(await send(A.officer, B.g, decide(pick(B.ms, 0), K1, "approve"))).toEqual(fail(401, "auth_invalid"));
    expect(await send(A.officer, A.g, decide(pick(B.ms, 0), K1, "approve"), { headerGuildId: B.g })).toEqual(fail(401, "auth_invalid"));
    expect(await send(A.officer, A.g, decide(pick(B.ms, 0), K1, "approve"))).toEqual(fail(404, "unknown_character"));
    expect([await rows(B.g), await footprint(B.g)]).toEqual(before);
  });
});

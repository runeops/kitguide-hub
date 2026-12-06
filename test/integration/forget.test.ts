// H-07b acceptance: POST /v1/me/forget (self_forget) and POST /v1/admin/members/remove (member_remove), both a
// full-member forget. One guarded batch deletes every row naming the member in every FORGET_MANIFEST delete_rows table
// (audit actor and subject, invites created and redeemed, consents, contact opt-ins, sections, devices, pairing, replay
// rows, the member row with its encrypted Discord ID, hashes and linked-role token) and leaves one hashed member
// tombstone with a 30-day lifetime; verifyMemberForgotten is clean. Kitguide Lead option B on both D1s, strict
// write-ahead (H-07b High ruling, 2026-12-06 4:32 AM CT): forget_log `requested` (consent_group NULL, keyed hashes)
// before the members batch and `completed` only after it commits. A failed batch leaves the member (and their device)
// in place, so a retry appends no second `requested`, re-runs the batch and appends `completed` once. A failed
// `completed` append leaves an orphan `requested` after the data is gone: a self-forget retry is 401 and confirms
// nothing; a removal of that id heals it; otherwise it is a log gap until H-07c's replay. The lookup is SELECT-only and
// binds only the two keyed hashes. request_nonce_guard v2 (member migration 0008) lets self_forget
// through a closed guild; every other action stays guild_closed. The receipt holds no member data. All data is
// synthetic; every key is made at run time.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { SIGNED_ACTIONS, SIGNED_BODY_LIMIT } from "../../src/auth/device-key.ts";
import { importHubKeys, lookupHash } from "../../src/crypto/at-rest.ts";
import { toHex } from "../../src/crypto/encoding.ts";
import { RETENTION_MS, TOMBSTONE_KINDS } from "../../src/db/columns.ts";
import type { D1Database, D1Value } from "../../src/db/d1.ts";
import { QUERIES } from "../../src/db/queries.ts";
import { appendForgetEvent, LATEST_MEMBER_EVENT_SQL } from "../../src/forget/log.ts";
import { memberForgetCalls } from "../../src/forget/member.ts";
import { FORGET_MANIFEST } from "../../src/forget/manifest.ts";
import { verifyMemberForgotten } from "../../src/forget/verify.ts";
import { handle, hubDeps, SIGNED_ROUTES } from "../../src/index.ts";
import { forgetMe, removeMember } from "../../src/routes/forget.ts";
import { ROOT } from "../helpers.ts";
import { newId } from "../helpers-d1.ts";
import { addMember, MIN, openHub, recordingD1, seedGuild, T0, type Hub, type Role, type Seeded, type Status, type TestMember } from "../helpers-hub.ts";
import { byteForms, leaks, linkDiscord, surfaceOf, textForms } from "../helpers-isolation.ts";

const FORGET = "/v1/me/forget";
const REMOVE = "/v1/admin/members/remove";
const KIND = "addons.inventory";
const VALID = JSON.parse(readFileSync(join(ROOT, "formats/guildhub/v1/fixtures/valid/share.json"), "utf8")) as { generated_at: string; sections: { observed_at: string }[] };

let hub: Hub;
beforeAll(async () => {
  hub = await openHub();
});
afterAll(() => hub.dispose());
beforeEach(() => {
  hub.now = T0;
});

const out = async (res: Response) => [res.status, await res.json()] as const;
const fail = (status: number, error: string) => [status, { ok: false, error }] as const;
const setGuild = (g: Seeded, status: "active" | "frozen" | "closed") => hub.raw("UPDATE guild SET status = ? WHERE guild_id = ?", status, g.guildId);
const setMember = (g: Seeded, m: TestMember, status: Status) => hub.raw("UPDATE member SET status = ? WHERE guild_id = ? AND member_id = ?", status, g.guildId, m.memberId);
const forget = (m: TestMember, g: Seeded, body: unknown = {}, opts = {}) => hub.signed(m.device, g.guildId, "POST", FORGET, body, opts);
const remove = (actor: TestMember, g: Seeded, subject: string, opts = {}) => hub.signed(actor.device, g.guildId, "POST", REMOVE, { member_id: subject }, opts);
function share() {
  const d = structuredClone(VALID);
  d.generated_at = new Date(hub.now).toISOString();
  for (const s of d.sections) s.observed_at = d.generated_at;
  return d;
}

/** Every row of the guild that names `memberId` in any member key of the manifest (the forget's whole target). */
async function holding(guildId: string, memberId: string): Promise<Record<string, number>> {
  const out: Record<string, number> = {};
  for (const [table, entry] of Object.entries(FORGET_MANIFEST)) {
    for (const key of entry.memberKeys) out[`${table}.${key}`] = await hub.count(`SELECT count(*) AS n FROM ${table} WHERE guild_id = ? AND ${key} = ?`, guildId, memberId);
  }
  return out;
}
const total = (h: Record<string, number>) => Object.values(h).reduce((a, b) => a + b, 0);
/** Every row of a guild, per table (for "nothing else changed"). */
async function guildRows(guildId: string): Promise<Record<string, number>> {
  const out: Record<string, number> = {};
  for (const t of Object.keys(FORGET_MANIFEST).filter((x) => x !== "guard_policy")) out[t] = await hub.count(`SELECT count(*) AS n FROM ${t} WHERE guild_id = ?`, guildId);
  return out;
}

/** Every forget_log event, oldest first (hashes in hex). */
const events = async () => (await hub.d1.forgetLog.prepare("SELECT receipt_id, hex(guild_key_hash) AS g, hex(member_key_hash) AS m, action, at, consent_group FROM forget_event ORDER BY event_id").all<{ receipt_id: string; g: string; m: string; action: string; at: number; consent_group: string | null }>()).results;
const eventCount = async () => (await events()).length;
async function hashes(g: Seeded, memberId: string) {
  const keys = await importHubKeys(hub.secrets);
  return { gh: await lookupHash(keys, "forget-guild", g.guildId), mh: await lookupHash(keys, "forget-member", memberId), tomb: await lookupHash(keys, "member-tombstone", memberId) };
}
/** The full-member (consent_group NULL) events of one member of one guild, oldest first. */
async function memberCycle(g: Seeded, memberId: string) {
  const { gh, mh } = await hashes(g, memberId);
  return (await events()).filter((e) => e.g === toHex(gh).toUpperCase() && e.m === toHex(mh).toUpperCase() && e.consent_group === null);
}
const actions = async (g: Seeded, memberId: string) => (await memberCycle(g, memberId)).map((e) => e.action);

/** A forget_log statement as the route ran it. */
interface Stmt { sql: string; binds: D1Value[]; via: "run" | "all" | "batch"; rows?: Record<string, unknown>[] }
/** A forget_log D1 that records every statement; `failWrite(n)` makes the n-th `.run()` throw before it lands. */
function forgetLogD1(failWrite: (n: number) => boolean = () => false): { db: D1Database; log: Stmt[] } {
  const log: Stmt[] = [];
  const real = hub.d1.forgetLog;
  let writes = 0;
  const wrap = (sql: string, binds: D1Value[]): ReturnType<D1Database["prepare"]> => ({
    bind: (...v) => wrap(sql, v),
    run: async () => {
      log.push({ sql, binds, via: "run" });
      if (failWrite(++writes)) throw new Error("forget_log unavailable");
      return real.prepare(sql).bind(...binds).run() as never;
    },
    all: async () => {
      const r = await real.prepare(sql).bind(...binds).all();
      log.push({ sql, binds, via: "all", rows: r.results });
      return r as never;
    },
  });
  return { db: { prepare: (sql) => wrap(sql, []), batch: () => { log.push({ sql: "", binds: [], via: "batch" }); return Promise.reject(new Error("no batch on forget_log")); } }, log };
}
/** A members D1 whose forget batch fails (every other statement, the guard probe included, runs). */
const membersBatchFails = () => recordingD1(hub.d1.members, (sqls) => (sqls.includes(QUERIES.memberForget.sql) ? Promise.reject(new Error("members unavailable")) : undefined)).db;

/**
 * A member with something in every table a forget walks: a granted consent and an uploaded section, a linked Discord ID
 * and role connection (and login hash), two contact opt-ins, a live pairing code, an invite they created and one they
 * redeemed, audit rows naming them as actor and as subject, and replay rows. Seeded while the guild is active and the
 * member active; callers change either afterwards.
 */
async function richMember(g: Seeded, role: Role = "member") {
  const m = await addMember(hub, g.guildId, role);
  const ctx = { guildId: g.guildId, memberId: m.memberId };
  expect((await hub.signed(m.device, g.guildId, "POST", "/v1/consent/grant", { consent_group: KIND, catalog_version: 1, section_version: 1 })).status).toBe(200);
  expect((await hub.signed(m.device, g.guildId, "POST", "/v1/upload", share())).status).toBe(200);
  const discord = await linkDiscord(hub, g.guildId, m.memberId);
  await hub.tenant.query(ctx, "contactOptIn", { kind: "linked_role", opted_in_at: hub.now });
  await hub.tenant.query(ctx, "contactOptIn", { kind: "board", opted_in_at: hub.now });
  await hub.tenant.query(ctx, "pairingPut", { code_hash: new Uint8Array(crypto.getRandomValues(new Uint8Array(32))), expires_at: hub.now + 10 * MIN });
  await hub.tenant.query({ guildId: g.guildId }, "inviteInsert", { invite_id: newId(), code_hash: crypto.getRandomValues(new Uint8Array(32)), role: "member", created_by: m.memberId, created_at: hub.now, expires_at: hub.now + 86_400_000 });
  const redeemed = newId();
  await hub.tenant.query({ guildId: g.guildId }, "inviteInsert", { invite_id: redeemed, code_hash: crypto.getRandomValues(new Uint8Array(32)), role: "member", created_by: g.owner.memberId, created_at: hub.now, expires_at: hub.now + 86_400_000 });
  await hub.tenant.query({ guildId: g.guildId }, "inviteRedeem", { invite_id: redeemed, redeemed_by: m.memberId });
  await hub.tenant.query({ guildId: g.guildId }, "auditInsert", { at: hub.now, actor_member_id: g.owner.memberId, action: "member_suspend", subject_member_id: m.memberId });
  await hub.tenant.query({ guildId: g.guildId }, "auditInsert", { at: hub.now, actor_member_id: m.memberId, action: "invite_create", subject_member_id: null });
  const before = await holding(g.guildId, m.memberId);
  for (const k of ["member.member_id", "device.member_id", "invite.created_by", "invite.redeemed_by", "consent.member_id", "contact_consent.member_id", "section.member_id", "request_nonce.member_id", "pairing.member_id", "audit.actor_member_id", "audit.subject_member_id"]) expect([k, (before[k] ?? 0) > 0]).toEqual([k, true]);
  return { member: m, discord };
}

/** The forgotten member's every residue check: verifier clean, no row in any member key, one hashed tombstone. */
async function expectForgotten(g: Seeded, memberId: string, at: number) {
  expect(await verifyMemberForgotten(hub.d1.members, { guildId: g.guildId, memberId })).toEqual({ ok: true, findings: [] });
  expect(total(await holding(g.guildId, memberId))).toBe(0);
  const { tomb } = await hashes(g, memberId);
  const rows = (await hub.d1.members.prepare("SELECT kind, created_at, expires_at FROM tombstone WHERE guild_id = ? AND key_hash = ?").bind(g.guildId, tomb).all()).results;
  expect(rows).toEqual([{ kind: "member", created_at: at, expires_at: at + RETENTION_MS }]);
  // The tombstone never holds the raw id (keyed hash only).
  expect(await hub.count("SELECT count(*) AS n FROM tombstone WHERE guild_id = ? AND (instr(lower(hex(key_hash)), ?) > 0 OR instr(lower(hex(key_hash)), lower(hex(?))) > 0)", g.guildId, memberId, memberId)).toBe(0);
}

describe("mounting", () => {
  it("both routes are mounted signed writes with their action kinds; member tombstones and forget audits already exist", () => {
    expect(SIGNED_ROUTES[FORGET]).toEqual(["POST", forgetMe]);
    expect(SIGNED_ROUTES[REMOVE]).toEqual(["POST", removeMember]);
    expect(SIGNED_ACTIONS.self_forget).toEqual({ minRole: "member", memberStatuses: "active_pending_suspended", onFreeze: "allow" });
    expect(SIGNED_ACTIONS.member_remove).toEqual({ minRole: "officer", memberStatuses: "active", onFreeze: "refuse" });
    expect(TOMBSTONE_KINDS).toContain("member");
    expect(RETENTION_MS).toBe(30 * 24 * 60 * MIN);
  });

  it("memberForgetCalls deletes in every member key of every delete_rows table, the member row last, then the tombstone and the hub audit row", () => {
    const calls = memberForgetCalls(newId(), T0, new Uint8Array(32));
    const names = calls.map(([n]) => n);
    expect(names.indexOf("memberForget")).toBe(names.length - 3);
    expect(names.slice(-2)).toEqual(["tombstonePut", "auditInsert"]);
    expect(calls.at(-1)?.[1]).toEqual({ at: T0, actor_member_id: null, action: "forget_complete", subject_member_id: null });
    expect(calls.at(-2)?.[1]).toMatchObject({ kind: "member", created_at: T0, expires_at: T0 + RETENTION_MS });
  });
});

describe("POST /v1/me/forget", () => {
  it("forgets everything of the member: 200 receipt {ok, kind, receipt_id, at}; the verifier is clean; one hashed tombstone (30 days); Discord ID and linked role gone; other members untouched", async () => {
    const g = await seedGuild(hub);
    const { member: m } = await richMember(g);
    const other = await richMember(g);
    const otherBefore = await holding(g.guildId, other.member.memberId);
    hub.now += MIN;
    const res = await forget(m, g);
    const j = (await res.json()) as Record<string, unknown>;
    expect([res.status, j]).toEqual([200, { ok: true, kind: "self_forget", receipt_id: expect.stringMatching(/^[0-9a-f]{32}$/) as unknown, at: hub.now }]);
    await expectForgotten(g, m.memberId, hub.now);
    expect(await hub.count("SELECT count(*) AS n FROM member WHERE guild_id = ? AND discord_id_enc IS NOT NULL AND member_id = ?", g.guildId, m.memberId)).toBe(0);
    // The other member keeps everything, except the rows that named the forgotten member (none here).
    expect(await holding(g.guildId, other.member.memberId)).toEqual(otherBefore);
    // Audit: one hub row (action and time only), and no row naming the member.
    expect((await hub.d1.members.prepare("SELECT at, actor_member_id, subject_member_id FROM audit WHERE guild_id = ? AND action = 'forget_complete'").bind(g.guildId).all()).results).toEqual([{ at: hub.now, actor_member_id: null, subject_member_id: null }]);
    expect(await hub.count("SELECT count(*) AS n FROM audit WHERE guild_id = ? AND action IN ('forget_request', 'member_remove')", g.guildId)).toBe(0);
    // forget_log: requested then completed, consent_group NULL, the receipt on completed, at the request clock.
    const cyc = await memberCycle(g, m.memberId);
    expect(cyc.map((e) => [e.action, e.at, e.consent_group])).toEqual([["requested", hub.now, null], ["completed", hub.now, null]]);
    expect(cyc[1]?.receipt_id).toBe(j["receipt_id"]);
    expect(cyc[0]?.receipt_id).not.toBe(j["receipt_id"]);
  });

  it.each<["active" | "frozen" | "closed", Status]>([
    ["active", "active"], ["active", "pending"], ["active", "suspended"],
    ["frozen", "active"], ["frozen", "pending"], ["frozen", "suspended"],
    ["closed", "active"], ["closed", "pending"], ["closed", "suspended"],
  ])("end to end in the %s guild for a %s member: 200, verifier clean (request_nonce_guard v2)", async (guild, status) => {
    const g = await seedGuild(hub);
    const { member: m } = await richMember(g);
    await setMember(g, m, status);
    await setGuild(g, guild);
    const auditBefore = await hub.count("SELECT count(*) AS n FROM audit WHERE guild_id = ? AND action = 'frozen_write_refused'", g.guildId);
    hub.now += MIN;
    expect(await out(await forget(m, g))).toEqual([200, { ok: true, kind: "self_forget", receipt_id: expect.stringMatching(/^[0-9a-f]{32}$/) as unknown, at: hub.now }]);
    await expectForgotten(g, m.memberId, hub.now);
    expect(await actions(g, m.memberId)).toEqual(["requested", "completed"]);
    // Never a freeze refusal: self_forget is freeze-exempt; and the guild row stays as it was.
    expect(await hub.count("SELECT count(*) AS n FROM audit WHERE guild_id = ? AND action = 'frozen_write_refused'", g.guildId)).toBe(auditBefore);
    expect(await hub.count("SELECT count(*) AS n FROM guild WHERE guild_id = ? AND status = ?", g.guildId, guild)).toBe(1);
  });

  it("in a closed guild every other signed write stays 403 guild_closed, nothing written", async () => {
    const g = await seedGuild(hub);
    const { member: m } = await richMember(g);
    const officer = await addMember(hub, g.guildId, "officer");
    await setGuild(g, "closed");
    const before = await guildRows(g.guildId);
    hub.now += 16 * MIN;
    for (const [path, body, who] of [
      ["/v1/consent/grant", { consent_group: KIND, catalog_version: 1, section_version: 1 }, m],
      ["/v1/consent/revoke", { consent_group: KIND, catalog_version: 1, section_version: 1 }, m],
      ["/v1/upload", share(), m],
      ["/v1/heartbeat", undefined, m],
      ["/v1/admin/invites", {}, officer],
      [REMOVE, { member_id: m.memberId }, officer],
    ] as const) {
      expect([path, ...(await out(await hub.signed(who.device, g.guildId, "POST", path, body)))]).toEqual([path, ...fail(403, "guild_closed")]);
    }
    expect(await guildRows(g.guildId)).toEqual(before);
    expect(await actions(g, m.memberId)).toEqual([]);
  });

  it("the last owner may self-forget: the guild row stays (no member data), with no member left", async () => {
    const g = await seedGuild(hub);
    hub.now += MIN;
    expect((await forget(g.owner, g)).status).toBe(200);
    await expectForgotten(g, g.owner.memberId, hub.now);
    expect(await hub.count("SELECT count(*) AS n FROM guild WHERE guild_id = ? AND status = 'active'", g.guildId)).toBe(1);
    expect(await hub.count("SELECT count(*) AS n FROM member WHERE guild_id = ?", g.guildId)).toBe(0);
  });

  it("the body must be exactly {}: anything else is 400 bad_request (never echoed), 4,097 bytes is 413; nothing written, no event", async () => {
    const g = await seedGuild(hub);
    const { member: m } = await richMember(g);
    const before = await guildRows(g.guildId);
    const n = await eventCount();
    for (const raw of ["", "null", "[]", '{"x":1}', `{"member_id":"${m.memberId}"}`, "{", "ÿ"]) {
      hub.now += MIN;
      const res = await forget(m, g, undefined, { rawBody: raw });
      const text = await res.text();
      expect([raw, res.status, text]).toEqual([raw, 400, '{"ok":false,"error":"bad_request"}']);
    }
    expect(await out(await forget(m, g, undefined, { rawBody: Uint8Array.of(0xc3, 0x28) }))).toEqual(fail(400, "bad_request"));
    expect(await out(await forget(m, g, undefined, { rawBody: " ".repeat(SIGNED_BODY_LIMIT + 1) }))).toEqual(fail(413, "body_too_large"));
    expect(await guildRows(g.guildId)).toEqual(before);
    expect(await eventCount()).toBe(n);
  });

  it("a revoked, unknown or another guild's device is 401 auth_invalid; nothing written, no event", async () => {
    const g = await seedGuild(hub);
    const other = await seedGuild(hub);
    const { member: m } = await richMember(g);
    const n = await eventCount();
    expect(await out(await forget(m, other))).toEqual(fail(401, "auth_invalid"));
    expect(await out(await forget(m, g, {}, { headerGuildId: other.guildId }))).toEqual(fail(401, "auth_invalid"));
    await hub.raw("UPDATE device SET revoked_at = ? WHERE guild_id = ? AND member_id = ?", hub.now, g.guildId, m.memberId);
    expect(await out(await forget(m, g))).toEqual(fail(401, "auth_invalid"));
    expect(await hub.count("SELECT count(*) AS n FROM member WHERE guild_id = ? AND member_id = ?", g.guildId, m.memberId)).toBe(1);
    expect(await eventCount()).toBe(n);
  });

  it("any query string is 400 and is never read; no forget_log binding is 503 before any read or write", async () => {
    const g = await seedGuild(hub);
    const m = await addMember(hub, g.guildId);
    const n = await eventCount();
    expect(await out(await forget(m, g, {}, { sendPath: `${FORGET}?member_id=${m.memberId}` }))).toEqual(fail(400, "bad_request"));
    const rec = recordingD1(hub.d1.members);
    const noLog = await hubDeps({ members: rec.db, ...hub.secrets }, { now: () => hub.now }, hub.idp.factory);
    const res = await handle(await hub.sign(m.device, g.guildId, "POST", FORGET, {}), { hub: () => Promise.resolve(noLog) });
    expect(await out(res)).toEqual(fail(503, "hub_not_configured"));
    expect(rec.log).toEqual([]);
    expect(await hub.count("SELECT count(*) AS n FROM member WHERE guild_id = ? AND member_id = ?", g.guildId, m.memberId)).toBe(1);
    expect(await eventCount()).toBe(n);
  });

  it("the guard probe, then forget_log [lookup, requested], then ONE batch [guard, every forget delete, member row last, tombstone, hub audit, trim], then forget_log completed; only SELECTs outside the batch", async () => {
    const g = await seedGuild(hub);
    const { member: m } = await richMember(g);
    hub.now += MIN;
    const fl = forgetLogD1();
    // What forget_log held when the members forget batch started: `requested` only (write-ahead).
    let atBatch: unknown[] | null = null;
    const rec = recordingD1(hub.d1.members, (sqls) => {
      if (sqls.includes(QUERIES.memberForget.sql)) atBatch = fl.log.filter((x) => x.via === "run").map((x) => x.binds[3]);
      return undefined;
    });
    expect((await hub.call(await hub.sign(m.device, g.guildId, "POST", FORGET, {}), rec.db, fl.db)).status).toBe(200);
    const batches = [...new Set(rec.log.map((r) => r.batch).filter((b) => b !== null))];
    expect(batches.length).toBe(2);
    const sqls = (b: number | undefined) => rec.log.filter((r) => r.batch === b).map((r) => r.sql);
    expect(sqls(batches[0])).toEqual([QUERIES.requestNonceInsert.sql, QUERIES.tombstoneAdd.sql, QUERIES.tombstoneAdd.sql]);
    const calls = memberForgetCalls(m.memberId, hub.now, new Uint8Array(32));
    expect(sqls(batches[1])).toEqual([QUERIES.requestNonceInsert.sql, ...calls.map(([n]) => QUERIES[n].sql), QUERIES.requestNonceTrim.sql]);
    for (const r of rec.log.filter((x) => x.batch === null)) expect(r.sql).toMatch(/^SELECT /);
    expect(fl.log.map((x) => [x.via, x.via === "run" ? x.binds[3] : x.sql])).toEqual([["all", LATEST_MEMBER_EVENT_SQL], ["run", "requested"], ["run", "completed"]]);
    expect(atBatch).toEqual(["requested"]);
  });

  it("a replay of an accepted forget is 401 auth_invalid (the device is gone; nothing says a forget happened); nothing written", async () => {
    const g = await seedGuild(hub);
    const { member: m } = await richMember(g);
    hub.now += MIN;
    const req = await hub.sign(m.device, g.guildId, "POST", FORGET, {});
    expect((await hub.call(req.clone())).status).toBe(200);
    const before = await guildRows(g.guildId);
    const n = await eventCount();
    expect(await out(await hub.call(req))).toEqual(fail(401, "auth_invalid"));
    expect(await guildRows(g.guildId)).toEqual(before);
    expect(await eventCount()).toBe(n);
  });
});

describe("after a forget: the old device is refused, and nobody sees the member", () => {
  it("every signed request from the forgotten member's device is 401 auth_invalid (the same as an unknown device); nothing written", async () => {
    const g = await seedGuild(hub);
    const { member: m } = await richMember(g);
    hub.now += MIN;
    expect((await forget(m, g)).status).toBe(200);
    const before = await guildRows(g.guildId);
    const n = await eventCount();
    hub.now += 16 * MIN;
    const probes: [string, string, unknown][] = [
      ["POST", "/v1/upload", share()],
      ["POST", "/v1/heartbeat", undefined],
      ["POST", "/v1/consent/grant", { consent_group: KIND, catalog_version: 1, section_version: 1 }],
      ["POST", "/v1/consent/revoke", { consent_group: KIND, catalog_version: 1, section_version: 1 }],
      ["POST", FORGET, {}],
      ["POST", "/v1/admin/invites", {}],
      ["GET", "/v1/me", undefined],
      ["GET", "/v1/guild/addons", undefined],
      ["GET", "/v1/devices/me", undefined],
    ];
    const unknown = await addMember(hub, (await seedGuild(hub)).guildId);
    for (const [method, path, body] of probes) {
      const stale = await out(await hub.signed(m.device, g.guildId, method, path, body));
      // An unknown device of this guild gets the very same answer.
      const never = await out(await hub.signed(unknown.device, g.guildId, method, path, body));
      expect([path, ...stale]).toEqual([path, ...fail(401, "auth_invalid")]);
      expect([path, ...never]).toEqual([path, ...stale]);
    }
    expect(await guildRows(g.guildId)).toEqual(before);
    expect(await eventCount()).toBe(n);
  });

  it("another member's GET /v1/me and GET /v1/guild/addons show nothing of the forgotten member, in any common encoding", async () => {
    const g = await seedGuild(hub);
    const { member: m, discord } = await richMember(g);
    const viewer = (await richMember(g, "officer")).member;
    const matrix = () => hub.signed(viewer.device, g.guildId, "GET", "/v1/guild/addons");
    const me = () => hub.signed(viewer.device, g.guildId, "GET", "/v1/me");
    expect(await surfaceOf(await matrix())).toContain(m.memberId);
    hub.now += MIN;
    expect((await forget(m, g)).status).toBe(200);
    const forms = [...textForms("member id", m.memberId), ...textForms("device id", m.device.deviceId), ...byteForms("device key", m.device.publicKey), ...discord.forms];
    for (const read of [matrix, me]) {
      const res = await read();
      expect(res.status).toBe(200);
      expect(leaks(await surfaceOf(res), forms)).toEqual([]);
    }
  });
});

describe("POST /v1/admin/members/remove", () => {
  it("an officer removes a plain member; an owner removes an officer: 200 receipt (kind member_remove); the subject is forgotten; the remover keeps everything; forget_log names the subject's hashes, never the remover's", async () => {
    const g = await seedGuild(hub);
    const officer = await richMember(g, "officer");
    const { member: sub } = await richMember(g);
    const officerBefore = await holding(g.guildId, officer.member.memberId);
    hub.now += MIN;
    const r1 = await remove(officer.member, g, sub.memberId);
    const j1 = (await r1.json()) as Record<string, unknown>;
    expect([r1.status, j1]).toEqual([200, { ok: true, kind: "member_remove", receipt_id: expect.stringMatching(/^[0-9a-f]{32}$/) as unknown, at: hub.now }]);
    await expectForgotten(g, sub.memberId, hub.now);
    // The officer keeps all of theirs but one guard row more (the removal's own replay row).
    expect(await holding(g.guildId, officer.member.memberId)).toEqual({ ...officerBefore, "request_nonce.member_id": (officerBefore["request_nonce.member_id"] ?? 0) + 1 });
    expect(await hub.count("SELECT count(*) AS n FROM audit WHERE guild_id = ? AND action = 'member_remove'", g.guildId)).toBe(0);
    expect(await actions(g, sub.memberId)).toEqual(["requested", "completed"]);
    expect((await memberCycle(g, sub.memberId))[1]?.receipt_id).toBe(j1["receipt_id"]);
    expect(await actions(g, officer.member.memberId)).toEqual([]);
    hub.now += MIN;
    expect(await out(await remove(g.owner, g, officer.member.memberId))).toEqual([200, { ok: true, kind: "member_remove", receipt_id: expect.stringMatching(/^[0-9a-f]{32}$/) as unknown, at: hub.now }]);
    await expectForgotten(g, officer.member.memberId, hub.now);
  });

  it("a removed member's pending, suspended or active status does not matter", async () => {
    const g = await seedGuild(hub);
    for (const status of ["pending", "suspended", "active"] as const) {
      const { member: sub } = await richMember(g);
      await setMember(g, sub, status);
      hub.now += MIN;
      expect([status, (await remove(g.owner, g, sub.memberId)).status]).toEqual([status, 200]);
      await expectForgotten(g, sub.memberId, hub.now);
    }
  });

  it.each<[string, Role, Role | "self", [number, string]]>([
    ["an officer removing an officer", "officer", "officer", [403, "forbidden_role"]],
    ["an officer removing the owner", "officer", "owner", [403, "forbidden_role"]],
    ["an owner removing another owner", "owner", "owner", [403, "forbidden_role"]],
    ["an owner removing themselves", "owner", "self", [403, "forbidden_self"]],
    ["an officer removing themselves", "officer", "self", [403, "forbidden_self"]],
    ["a plain member removing a member", "member", "member", [403, "forbidden_role"]],
  ])("%s is refused; nothing written, no forget_log event", async (_what, actorRole, subjectRole, [status, code]) => {
    const g = await seedGuild(hub);
    const actor = actorRole === "owner" ? g.owner : await addMember(hub, g.guildId, actorRole);
    const subject = subjectRole === "self" ? actor : subjectRole === "owner" && actorRole !== "owner" ? g.owner : (await richMember(g, subjectRole)).member;
    const before = await guildRows(g.guildId);
    const n = await eventCount();
    hub.now += MIN;
    expect(await out(await remove(actor, g, subject.memberId))).toEqual(fail(status, code));
    expect(await guildRows(g.guildId)).toEqual(before);
    expect(await eventCount()).toBe(n);
  });

  it("a missing subject, a member of another guild, or one already forgotten is 404 member_not_found; nothing written in either guild, no forget_log event", async () => {
    const g = await seedGuild(hub);
    const other = await seedGuild(hub);
    const { member: elsewhere } = await richMember(other);
    const { member: gone } = await richMember(g);
    hub.now += MIN;
    expect((await forget(gone, g)).status).toBe(200);
    const before = [await guildRows(g.guildId), await guildRows(other.guildId), await holding(other.guildId, elsewhere.memberId)];
    const n = await eventCount();
    for (const subject of [newId(), elsewhere.memberId, gone.memberId]) {
      hub.now += MIN;
      expect(await out(await remove(g.owner, g, subject))).toEqual(fail(404, "member_not_found"));
    }
    expect([await guildRows(g.guildId), await guildRows(other.guildId), await holding(other.guildId, elsewhere.memberId)]).toEqual(before);
    expect(await eventCount()).toBe(n);
  });

  it("guild scoping: the same member id in another guild (synthetic) keeps every row there when it is removed here", async () => {
    const g = await seedGuild(hub);
    const other = await seedGuild(hub);
    const { member: sub } = await richMember(g);
    // The same hub id as a member of the other guild (ids are random, so only a direct insert can make this).
    const twin = { guildId: other.guildId, memberId: sub.memberId };
    await hub.tenant.query(twin, "memberInsert", { role: "member", status: "active", created_at: T0, updated_at: T0 });
    await hub.tenant.query(twin, "consentGrant", { consent_group: KIND, audience: "guild", catalog_version: 1, section_version: 1, granted_at: T0 });
    await hub.tenant.query(twin, "contactOptIn", { kind: "board", opted_in_at: T0 });
    await hub.tenant.query({ guildId: other.guildId }, "auditInsert", { at: T0, actor_member_id: sub.memberId, action: "invite_create", subject_member_id: sub.memberId });
    await hub.tenant.query({ guildId: other.guildId }, "inviteInsert", { invite_id: newId(), code_hash: crypto.getRandomValues(new Uint8Array(32)), role: "member", created_by: sub.memberId, created_at: T0, expires_at: T0 + 86_400_000 });
    const twinBefore = await holding(other.guildId, sub.memberId);
    const otherBefore = await guildRows(other.guildId);
    hub.now += MIN;
    expect((await remove(g.owner, g, sub.memberId)).status).toBe(200);
    await expectForgotten(g, sub.memberId, hub.now);
    expect(await holding(other.guildId, sub.memberId)).toEqual(twinBefore);
    expect(await guildRows(other.guildId)).toEqual(otherBefore);
    expect((await verifyMemberForgotten(hub.d1.members, twin)).ok).toBe(false);
  });

  it("frozen: 403 guild_frozen, audited once per request; closed: 403 guild_closed; a pending or suspended officer gets the guard's code; nothing of the subject changes, no event", async () => {
    const g = await seedGuild(hub);
    const officer = await addMember(hub, g.guildId, "officer");
    const { member: sub } = await richMember(g);
    const subBefore = await holding(g.guildId, sub.memberId);
    const n = await eventCount();
    hub.now += MIN;
    await setGuild(g, "frozen");
    expect(await out(await remove(officer, g, sub.memberId))).toEqual(fail(403, "guild_frozen"));
    expect(await hub.count("SELECT count(*) AS n FROM audit WHERE guild_id = ? AND action = 'frozen_write_refused' AND actor_member_id = ?", g.guildId, officer.memberId)).toBe(1);
    await setGuild(g, "closed");
    expect(await out(await remove(officer, g, sub.memberId))).toEqual(fail(403, "guild_closed"));
    await setGuild(g, "active");
    await setMember(g, officer, "suspended");
    expect(await out(await remove(officer, g, sub.memberId))).toEqual(fail(403, "member_suspended"));
    await setMember(g, officer, "pending");
    expect(await out(await remove(officer, g, sub.memberId))).toEqual(fail(403, "member_pending"));
    expect(await holding(g.guildId, sub.memberId)).toEqual(subBefore);
    expect(await eventCount()).toBe(n);
  });

  it("the body must be exactly {\"member_id\": 32 lowercase hex}: anything else is 400 (never echoed); the guard answers first", async () => {
    const g = await seedGuild(hub);
    const { member: sub } = await richMember(g);
    const member = await addMember(hub, g.guildId);
    const before = await guildRows(g.guildId);
    const n = await eventCount();
    for (const raw of ["", "{}", "[]", `{"member_id":"${sub.memberId.toUpperCase()}"}`, `{"member_id":"${sub.memberId}","x":1}`, `{"member_id":${JSON.stringify(sub.memberId.slice(1))}}`, `{"member_id":1}`]) {
      hub.now += MIN;
      const res = await hub.signed(g.owner.device, g.guildId, "POST", REMOVE, undefined, { rawBody: raw });
      expect([raw, res.status, await res.text()]).toEqual([raw, 400, '{"ok":false,"error":"bad_request"}']);
    }
    // A plain member with a bad body: the guard's forbidden_role, not the body's 400.
    expect(await out(await hub.signed(member.device, g.guildId, "POST", REMOVE, undefined, { rawBody: "{}" }))).toEqual(fail(403, "forbidden_role"));
    expect(await guildRows(g.guildId)).toEqual(before);
    expect(await eventCount()).toBe(n);
  });

  it("race: the subject becomes an officer after an officer's pre-read; the batch's carrier refuses (403 forbidden_role) and the subject keeps everything with one requested and no completed; an owner's retry appends no second requested and completes once", async () => {
    const g = await seedGuild(hub);
    const officer = await addMember(hub, g.guildId, "officer");
    const { member: sub } = await richMember(g);
    const subBefore = await holding(g.guildId, sub.memberId);
    hub.now += MIN;
    const racing = recordingD1(hub.d1.members, (sqls) => (sqls.includes(QUERIES.memberForget.sql) ? hub.raw("UPDATE member SET role = 'officer' WHERE guild_id = ? AND member_id = ?", g.guildId, sub.memberId) : undefined));
    expect(await out(await hub.call(await hub.sign(officer.device, g.guildId, "POST", REMOVE, { member_id: sub.memberId }), racing.db))).toEqual(fail(403, "forbidden_role"));
    expect(await holding(g.guildId, sub.memberId)).toEqual(subBefore);
    // Write-ahead: `requested` landed before the batch the carrier refused; it stays (append-only). H-07c's replay
    // treats an orphan `requested` older than its grace window whose member is still present as a forget to finish.
    expect(await actions(g, sub.memberId)).toEqual(["requested"]);
    // The officer may no longer remove an officer (refused at the pre-read, nothing written); the owner may.
    hub.now += MIN;
    expect(await out(await remove(officer, g, sub.memberId))).toEqual(fail(403, "forbidden_role"));
    expect(await actions(g, sub.memberId)).toEqual(["requested"]);
    const j = (await (await remove(g.owner, g, sub.memberId)).json()) as Record<string, unknown>;
    expect(j).toEqual({ ok: true, kind: "member_remove", receipt_id: expect.stringMatching(/^[0-9a-f]{32}$/) as unknown, at: hub.now });
    await expectForgotten(g, sub.memberId, hub.now);
    expect(await actions(g, sub.memberId)).toEqual(["requested", "completed"]);
    expect((await memberCycle(g, sub.memberId))[1]?.receipt_id).toBe(j["receipt_id"]);
  });

  it("race: the subject is forgotten by another request after the pre-read; the batch is 404 member_not_found and heals this request's requested with one completed; a retry is 404 and writes nothing", async () => {
    const g = await seedGuild(hub);
    const { member: sub } = await richMember(g);
    hub.now += MIN;
    const racing = recordingD1(hub.d1.members, (sqls) => (sqls.includes(QUERIES.memberForget.sql) ? hub.raw("DELETE FROM member WHERE guild_id = ? AND member_id = ?", g.guildId, sub.memberId) : undefined));
    expect(await out(await hub.call(await hub.sign(g.owner.device, g.guildId, "POST", REMOVE, { member_id: sub.memberId }), racing.db))).toEqual(fail(404, "member_not_found"));
    expect(await actions(g, sub.memberId)).toEqual(["requested", "completed"]);
    const n = await eventCount();
    hub.now += MIN;
    expect(await out(await remove(g.owner, g, sub.memberId))).toEqual(fail(404, "member_not_found"));
    expect(await eventCount()).toBe(n);
  });
});

describe("option B, strict write-ahead, on the full-member forget (both routes)", () => {
  it("the requested append fails: 500 with a bare code; the member is untouched; no event", async () => {
    const g = await seedGuild(hub);
    const { member: m } = await richMember(g);
    const { member: sub } = await richMember(g);
    const before = await guildRows(g.guildId);
    const n = await eventCount();
    for (const req of [await hub.sign(m.device, g.guildId, "POST", FORGET, {}), await hub.sign(g.owner.device, g.guildId, "POST", REMOVE, { member_id: sub.memberId })]) {
      hub.now += MIN;
      const fl = forgetLogD1(() => true);
      const res = await hub.call(req, undefined, fl.db);
      expect([res.status, await res.text()]).toEqual([500, '{"ok":false,"error":"internal_error"}']);
      expect(fl.log.filter((x) => x.via === "run").map((x) => x.binds[3])).toEqual(["requested"]);
    }
    expect(await guildRows(g.guildId)).toEqual(before);
    expect(await eventCount()).toBe(n);
  });

  it("(1) self-forget: requested lands, then the members batch fails: 500, the member is intact, one requested and no completed; a second failure adds nothing; the retry (auth still valid) appends no second requested, re-runs the batch and appends completed once; a third call is 401 and writes nothing", async () => {
    const g = await seedGuild(hub);
    const { member: m } = await richMember(g);
    const before = await holding(g.guildId, m.memberId);
    for (let i = 0; i < 2; i++) {
      hub.now += MIN;
      expect(await out(await hub.call(await hub.sign(m.device, g.guildId, "POST", FORGET, {}), membersBatchFails()))).toEqual(fail(500, "internal_error"));
      expect(await holding(g.guildId, m.memberId)).toEqual(before);
      expect(await actions(g, m.memberId)).toEqual(["requested"]);
    }
    hub.now += MIN;
    const j = (await (await forget(m, g)).json()) as Record<string, unknown>;
    expect(j).toEqual({ ok: true, kind: "self_forget", receipt_id: expect.stringMatching(/^[0-9a-f]{32}$/) as unknown, at: hub.now });
    await expectForgotten(g, m.memberId, hub.now);
    expect(await actions(g, m.memberId)).toEqual(["requested", "completed"]);
    expect((await memberCycle(g, m.memberId))[1]?.receipt_id).toBe(j["receipt_id"]);
    const n = await eventCount();
    hub.now += MIN;
    expect(await out(await forget(m, g))).toEqual(fail(401, "auth_invalid"));
    expect(await eventCount()).toBe(n);
  });

  it("(1) removal: requested lands, then the members batch fails: 500, the subject is intact, one requested and no completed; the retry appends no second requested, re-runs the batch and appends completed once; a third call is 404 and writes nothing", async () => {
    const g = await seedGuild(hub);
    const { member: sub } = await richMember(g);
    const before = await holding(g.guildId, sub.memberId);
    hub.now += MIN;
    expect(await out(await hub.call(await hub.sign(g.owner.device, g.guildId, "POST", REMOVE, { member_id: sub.memberId }), membersBatchFails()))).toEqual(fail(500, "internal_error"));
    expect(await holding(g.guildId, sub.memberId)).toEqual(before);
    expect(await actions(g, sub.memberId)).toEqual(["requested"]);
    hub.now += MIN;
    const j = (await (await remove(g.owner, g, sub.memberId)).json()) as Record<string, unknown>;
    expect(j).toEqual({ ok: true, kind: "member_remove", receipt_id: expect.stringMatching(/^[0-9a-f]{32}$/) as unknown, at: hub.now });
    await expectForgotten(g, sub.memberId, hub.now);
    expect(await actions(g, sub.memberId)).toEqual(["requested", "completed"]);
    expect((await memberCycle(g, sub.memberId))[1]?.receipt_id).toBe(j["receipt_id"]);
    const n = await eventCount();
    hub.now += MIN;
    expect(await out(await remove(g.owner, g, sub.memberId))).toEqual(fail(404, "member_not_found"));
    expect(await eventCount()).toBe(n);
  });

  it("(2) self-forget: the batch commits, then the completed append fails: 500, the member is already gone, one requested and no completed; the retry is 401 auth_invalid and confirms nothing; a removal of that id is 404 and heals with one completed; a further call writes nothing", async () => {
    const g = await seedGuild(hub);
    const { member: m } = await richMember(g);
    hub.now += MIN;
    const at = hub.now;
    const fl = forgetLogD1((n) => n === 2);
    expect(await out(await hub.call(await hub.sign(m.device, g.guildId, "POST", FORGET, {}), undefined, fl.db))).toEqual(fail(500, "internal_error"));
    expect(fl.log.filter((x) => x.via === "run").map((x) => x.binds[3])).toEqual(["requested", "completed"]);
    await expectForgotten(g, m.memberId, at);
    expect(await actions(g, m.memberId)).toEqual(["requested"]);
    // The member cannot heal it and is not asked to: their device went with the batch, so the retry is the unknown-device 401.
    const n = await eventCount();
    hub.now += MIN;
    expect(await out(await forget(m, g))).toEqual(fail(401, "auth_invalid"));
    expect(await eventCount()).toBe(n);
    for (let i = 0; i < 2; i++) {
      hub.now += MIN;
      expect(await out(await remove(g.owner, g, m.memberId))).toEqual(fail(404, "member_not_found"));
      expect(await actions(g, m.memberId)).toEqual(["requested", "completed"]);
    }
    await expectForgotten(g, m.memberId, at);
  });

  it("(2) self-forget by the guild's last member (an owner nobody can remove): the completed append fails after the batch: 500, the data is already gone, one orphan requested; the retry is 401 and writes nothing; the orphan stays a log gap until H-07c's replay", async () => {
    const g = await seedGuild(hub);
    const m = g.owner;
    expect(await hub.count("SELECT count(*) AS n FROM member WHERE guild_id = ?", g.guildId)).toBe(1);
    hub.now += MIN;
    const at = hub.now;
    expect(await out(await hub.call(await hub.sign(m.device, g.guildId, "POST", FORGET, {}), undefined, forgetLogD1((n) => n === 2).db))).toEqual(fail(500, "internal_error"));
    await expectForgotten(g, m.memberId, at);
    expect(await hub.count("SELECT count(*) AS n FROM member WHERE guild_id = ?", g.guildId)).toBe(0);
    expect(await actions(g, m.memberId)).toEqual(["requested"]);
    const n = await eventCount();
    hub.now += MIN;
    expect(await out(await forget(m, g))).toEqual(fail(401, "auth_invalid"));
    expect(await eventCount()).toBe(n);
    expect(await actions(g, m.memberId)).toEqual(["requested"]);
  });

  it("(2) removal: the batch commits, then the completed append fails: 500, the subject is already gone, one requested and no completed; the retry is 404 and heals with one completed; a further call writes nothing", async () => {
    const g = await seedGuild(hub);
    const { member: sub } = await richMember(g);
    hub.now += MIN;
    const at = hub.now;
    expect(await out(await hub.call(await hub.sign(g.owner.device, g.guildId, "POST", REMOVE, { member_id: sub.memberId }), undefined, forgetLogD1((n) => n === 2).db))).toEqual(fail(500, "internal_error"));
    await expectForgotten(g, sub.memberId, at);
    expect(await actions(g, sub.memberId)).toEqual(["requested"]);
    hub.now += MIN;
    expect(await out(await remove(g.owner, g, sub.memberId))).toEqual(fail(404, "member_not_found"));
    expect(await actions(g, sub.memberId)).toEqual(["requested", "completed"]);
    const n = await eventCount();
    hub.now += MIN;
    expect(await out(await remove(g.owner, g, sub.memberId))).toEqual(fail(404, "member_not_found"));
    expect(await eventCount()).toBe(n);
  });

  it("a member still present under a cycle whose latest event is completed (should not happen in this order): the batch runs, no event is appended, the receipt is that completed event's", async () => {
    const g = await seedGuild(hub);
    const { member: m } = await richMember(g);
    const { member: sub } = await richMember(g);
    for (const [who, call, kind] of [[m, () => forget(m, g), "self_forget"], [sub, () => remove(g.owner, g, sub.memberId), "member_remove"]] as const) {
      const { gh, mh } = await hashes(g, who.memberId);
      const done = newId();
      await appendForgetEvent(hub.d1.forgetLog, { receiptId: newId(), guildKeyHash: gh, memberKeyHash: mh, action: "requested", at: hub.now, consentGroup: null });
      await appendForgetEvent(hub.d1.forgetLog, { receiptId: done, guildKeyHash: gh, memberKeyHash: mh, action: "completed", at: hub.now, consentGroup: null });
      const n = await eventCount();
      hub.now += MIN;
      expect(await out(await call())).toEqual([200, { ok: true, kind, receipt_id: done, at: hub.now }]);
      await expectForgotten(g, who.memberId, hub.now);
      expect(await eventCount()).toBe(n);
    }
  });

  it("heal: a gone subject whose latest full-member event is a lone requested (a forget whose batch committed but whose completed append failed) gets one completed and a 404; a completed cycle writes nothing", async () => {
    const g = await seedGuild(hub);
    const gone = newId();
    const { gh, mh } = await hashes(g, gone);
    await appendForgetEvent(hub.d1.forgetLog, { receiptId: newId(), guildKeyHash: gh, memberKeyHash: mh, action: "requested", at: hub.now, consentGroup: null });
    for (let i = 0; i < 2; i++) {
      hub.now += MIN;
      expect(await out(await remove(g.owner, g, gone))).toEqual(fail(404, "member_not_found"));
      expect(await actions(g, gone)).toEqual(["requested", "completed"]);
    }
  });

  it("(3) every forget_log statement binds only keyed hashes (and the action, receipt id, time and NULL group); every read is the SELECT-only full-member lookup on the forgotten member's two 32-byte hashes; no raw id anywhere", async () => {
    const g = await seedGuild(hub);
    const officer = await addMember(hub, g.guildId, "officer");
    const { member: m, discord } = await richMember(g);
    const { member: sub, discord: subDiscord } = await richMember(g);
    const all: Stmt[] = [];
    const call = async (req: Request, fl: ReturnType<typeof forgetLogD1>, members?: D1Database) => {
      hub.now += MIN;
      const res = await hub.call(req, members, fl.db);
      all.push(...fl.log);
      return res.status;
    };
    // Self-forget: its members batch fails (500: requested), the retry (200: completed only), a third call (401: no
    // forget_log statement at all).
    expect(await call(await hub.sign(m.device, g.guildId, "POST", FORGET, {}), forgetLogD1(), membersBatchFails())).toBe(500);
    expect(await call(await hub.sign(m.device, g.guildId, "POST", FORGET, {}), forgetLogD1())).toBe(200);
    expect(await call(await hub.sign(m.device, g.guildId, "POST", FORGET, {}), forgetLogD1())).toBe(401);
    // Removal: its completed fails after the batch (500), the retry heals (404: completed), a completed cycle (404, read only).
    expect(await call(await hub.sign(officer.device, g.guildId, "POST", REMOVE, { member_id: sub.memberId }), forgetLogD1((n) => n === 2))).toBe(500);
    expect(await call(await hub.sign(officer.device, g.guildId, "POST", REMOVE, { member_id: sub.memberId }), forgetLogD1())).toBe(404);
    expect(await call(await hub.sign(officer.device, g.guildId, "POST", REMOVE, { member_id: sub.memberId }), forgetLogD1())).toBe(404);
    const reads = all.filter((x) => x.via !== "run");
    expect(all.some((x) => x.via === "batch")).toBe(false);
    const h = { m: await hashes(g, m.memberId), sub: await hashes(g, sub.memberId) };
    expect(reads.map((r) => r.binds)).toEqual([[h.m.mh, h.m.gh], [h.m.mh, h.m.gh], [h.sub.mh, h.sub.gh], [h.sub.mh, h.sub.gh], [h.sub.mh, h.sub.gh]]);
    for (const r of reads) {
      expect([r.sql, r.via]).toEqual([LATEST_MEMBER_EVENT_SQL, "all"]);
      for (const row of r.rows ?? []) expect(Object.keys(row).sort()).toEqual(["action", "at", "receipt_id"]);
    }
    const writes = all.filter((x) => x.via === "run");
    expect(writes.map((w) => w.binds[3])).toEqual(["requested", "completed", "requested", "completed", "completed"]);
    for (const w of writes) {
      expect(w.binds[5]).toBeNull();
      const own = [h.m, h.sub].find((x) => toHex(x.mh) === toHex(w.binds[2] as Uint8Array));
      expect(own && toHex(w.binds[1] as Uint8Array) === toHex(own.gh)).toBe(true);
    }
    const raws = [g.guildId, m.memberId, sub.memberId, officer.memberId, m.device.deviceId, sub.device.deviceId, discord.raw, subDiscord.raw];
    for (const x of all) {
      const text = [x.sql, ...x.binds.map((v) => (v instanceof Uint8Array ? toHex(v) : String(v)))].join(" ").toLowerCase();
      for (const raw of raws) expect(text).not.toContain(raw.toLowerCase());
    }
  });
});

describe("the receipt", () => {
  it("holds no member, guild, device or Discord id, no hash of one, no section body, in any common encoding, in the body or the headers; JSON, no-store; a fresh receipt id per forget", async () => {
    const g = await seedGuild(hub);
    const officer = await addMember(hub, g.guildId, "officer");
    const a = await richMember(g);
    const b = await richMember(g);
    const receipts: string[] = [];
    for (const [req, who] of [[await hub.sign(a.member.device, g.guildId, "POST", FORGET, {}), a], [await hub.sign(officer.device, g.guildId, "POST", REMOVE, { member_id: b.member.memberId }), b]] as const) {
      hub.now += MIN;
      const res = await hub.call(req);
      expect(res.status).toBe(200);
      expect([res.headers.get("Content-Type"), res.headers.get("Cache-Control")]).toEqual(["application/json", "no-store"]);
      const h = await hashes(g, who.member.memberId);
      const forms = [
        ...textForms("guild id", g.guildId), ...textForms("member id", who.member.memberId), ...textForms("officer id", officer.memberId), ...textForms("device id", who.member.device.deviceId),
        ...byteForms("device key", who.member.device.publicKey), ...byteForms("forget-guild hash", h.gh), ...byteForms("forget-member hash", h.mh), ...byteForms("tombstone hash", h.tomb), ...who.discord.forms,
      ];
      const surface = await surfaceOf(res.clone());
      expect(leaks(surface, forms)).toEqual([]);
      expect(surface).not.toMatch(/"(member_id|guild_id|device_id|discord|section|body|entries)"/);
      const j = (await res.json()) as Record<string, unknown>;
      expect(Object.keys(j).sort()).toEqual(["at", "kind", "ok", "receipt_id"]);
      receipts.push(String(j["receipt_id"]));
    }
    expect(new Set(receipts).size).toBe(2);
  });
});

describe("contract: docs/device-auth.md", () => {
  const doc = readFileSync(join(ROOT, "docs/device-auth.md"), "utf8");
  const section = (title: string) => {
    const at = doc.indexOf(title);
    return at < 0 ? "" : doc.slice(at, doc.indexOf("\n## ", at + 1));
  };

  it('has "Forget me (H-07b)" and "Remove a member (H-07b)" sections with the bodies, the receipt, every code (each in the error table), and the producer rule', () => {
    const me = section("## Forget me (H-07b)");
    const rm = section("## Remove a member (H-07b)");
    expect(me.length).toBeGreaterThan(500);
    expect(rm.length).toBeGreaterThan(500);
    expect(me).toContain("`{}`");
    expect(rm).toContain('{"member_id":"');
    expect(me).toContain('{"ok":true,"kind":"self_forget","receipt_id":"');
    expect(rm).toContain('{"ok":true,"kind":"member_remove","receipt_id":"');
    const table = doc.slice(doc.indexOf("## Error codes"));
    for (const [status, code, where] of [[400, "bad_request", me], [413, "body_too_large", me], [401, "auth_invalid", me], [403, "guild_closed", rm], [403, "guild_frozen", rm], [403, "forbidden_role", rm], [403, "forbidden_self", rm], [404, "member_not_found", rm], [503, "hub_not_configured", me]] as const) {
      expect([code, where.includes(code)]).toEqual([code, true]);
      expect([code, table.includes(`| ${String(status)} | \`${code}\` |`)]).toEqual([code, true]);
    }
    expect(doc).toMatch(/App producer may turn on only after H-07b lands/);
  });
});

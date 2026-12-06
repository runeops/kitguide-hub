// H-07a acceptance: POST /v1/consent/revoke, a member's signed turn-off of their own consent group. Same body and
// body refusals as the grant; the same guard (an active member of an active guild; refused while frozen, audited once
// per request). One guarded batch [guard, consentRevoke, auditInsert, trim]: the soft revoke keeps the consent row and
// member migration 0002's trigger drops that group's sections in the same statement; nothing else of the member is
// touched. Only after that batch commits, one forget_log event (action completed, the catalog key, hashed keys, a
// receipt id). A second revoke is 200 already_revoked and writes nothing; a never-granted group is 404. The verifier
// (src/forget/verify.ts verifyGroupOff) checks each group-off. All data is synthetic; every key is made at run time.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { SIGNED_ACTIONS, SIGNED_BODY_LIMIT } from "../../src/auth/device-key.ts";
import { importHubKeys, lookupHash } from "../../src/crypto/at-rest.ts";
import { toHex } from "../../src/crypto/encoding.ts";
import type { D1Database } from "../../src/db/d1.ts";
import { AUDIT_ACTIONS, RETENTION_MS, SIGNED_ACTION_KINDS } from "../../src/db/columns.ts";
import { QUERIES } from "../../src/db/queries.ts";
import { memberFootprint, verifyGroupOff } from "../../src/forget/verify.ts";
import { handle, hubDeps, SIGNED_ROUTES } from "../../src/index.ts";
import { UPLOAD_SLOT_MS } from "../../src/routes/upload.ts";
import { ROOT } from "../helpers.ts";
import { addMember, MIN, openHub, recordingD1, seedGuild, T0, TestDevice, type Hub, type Seeded, type Status, type TestMember } from "../helpers-hub.ts";
import { linkDiscord } from "../helpers-isolation.ts";

const REVOKE = "/v1/consent/revoke";
const GRANT = "/v1/consent/grant";
const UPLOAD = "/v1/upload";
const KIND = "addons.inventory";
const OTHER = "synth.other";
const VALID = JSON.parse(readFileSync(join(ROOT, "formats/guildhub/v1/fixtures/valid/share.json"), "utf8")) as { generated_at: string; sections: { observed_at: string }[] };

let hub: Hub;
beforeAll(async () => {
  hub = await openHub();
});
afterAll(() => hub.dispose());
beforeEach(() => {
  hub.now = T0;
});

function share() {
  const d = structuredClone(VALID);
  d.generated_at = new Date(hub.now).toISOString();
  for (const s of d.sections) s.observed_at = d.generated_at;
  return d;
}
const body = (o: Record<string, unknown> = {}) => ({ consent_group: KIND, catalog_version: 1, section_version: 1, ...o });
const member = (g: Seeded, status: Status = "active") => addMember(hub, g.guildId, "member", status);
const revoke = (m: TestMember, g: Seeded, b: unknown = body(), opts = {}) => hub.signed(m.device, g.guildId, "POST", REVOKE, b, opts);
const grant = (m: TestMember, g: Seeded) => hub.signed(m.device, g.guildId, "POST", GRANT, body());
const upload = (m: TestMember, g: Seeded) => hub.signed(m.device, g.guildId, "POST", UPLOAD, share());
const out = async (res: Response) => [res.status, await res.json()] as const;
const fail = (status: number, error: string) => [status, { ok: false, error }] as const;
const alreadyRevoked = [200, { ok: true, consent_group: KIND, already_revoked: true }] as const;
const freeze = (g: Seeded) => hub.raw("UPDATE guild SET status = 'frozen' WHERE guild_id = ?", g.guildId);
const ts = (req: Request) => Number(req.headers.get("Kitguide-Timestamp"));

/** Every forget_log event, oldest first, as stored (hashes in hex). */
const events = async () => (await hub.d1.forgetLog.prepare("SELECT receipt_id, hex(guild_key_hash) AS g, hex(member_key_hash) AS m, action, at, consent_group FROM forget_event ORDER BY event_id").all<{ receipt_id: string; g: string; m: string; action: string; at: number; consent_group: string | null }>()).results;
const eventCount = async () => (await events()).length;

/** Everything the revoke can write in a guild's member D1. */
const footprint = async (g: string) => ({
  consents: await hub.count("SELECT count(*) AS n FROM consent WHERE guild_id = ?", g),
  revoked: await hub.count("SELECT count(*) AS n FROM consent WHERE guild_id = ? AND revoked_at IS NOT NULL", g),
  sections: await hub.count("SELECT count(*) AS n FROM section WHERE guild_id = ?", g),
  nonces: await hub.count("SELECT count(*) AS n FROM request_nonce WHERE guild_id = ?", g),
  audit: await hub.count("SELECT count(*) AS n FROM audit WHERE guild_id = ?", g),
  tombstones: await hub.count("SELECT count(*) AS n FROM tombstone WHERE guild_id = ?", g),
});
/** One signed request on a recording members D1: [status, error code or "ok", rows written to members]. */
async function measured(req: Request): Promise<[number, string, number]> {
  const rec = recordingD1(hub.d1.members);
  const res = await hub.call(req, rec.db);
  const b = (await res.json()) as { error?: string };
  return [res.status, b.error ?? "ok", rec.log.reduce((n, r) => n + (r.meta?.rows_written ?? 0), 0)];
}
interface ConsentRow { consent_group: string; catalog_version: number; section_version: number; granted_at: number; revoked_at: number | null }
const consents = async (g: string, m: string) => (await hub.d1.members.prepare("SELECT consent_group, catalog_version, section_version, granted_at, revoked_at FROM consent WHERE guild_id = ? AND member_id = ? ORDER BY consent_group").bind(g, m).all<ConsentRow>()).results;
const sectionKinds = async (g: string, m: string) => (await hub.d1.members.prepare("SELECT kind FROM section WHERE guild_id = ? AND member_id = ? ORDER BY kind").bind(g, m).all<{ kind: string }>()).results.map((r) => r.kind);
const audits = async (g: string, action: string) => (await hub.d1.members.prepare("SELECT at, actor_member_id, subject_member_id FROM audit WHERE guild_id = ? AND action = ?").bind(g, action).all()).results;

/**
 * A sharer: granted and uploaded (one live addons.inventory section), plus a second consent group with its own section
 * inserted directly (no catalog group yet has two), a linked Discord ID and role connection, and two contact opt-ins.
 */
async function sharer(g: Seeded, m?: TestMember) {
  const x = m ?? (await member(g));
  expect((await grant(x, g)).status).toBe(200);
  expect((await upload(x, g)).status).toBe(200);
  const ctx = { guildId: g.guildId, memberId: x.memberId };
  await hub.tenant.query(ctx, "consentGrant", { consent_group: OTHER, audience: "guild", catalog_version: 1, section_version: 1, granted_at: hub.now });
  await hub.raw("INSERT INTO section (guild_id, member_id, kind, section_version, catalog_version, consent_group, observed_at, received_at, refreshed_at, expires_at, content_hash, body) VALUES (?, ?, ?, 1, 1, ?, ?, ?, ?, ?, ?, '{}')", g.guildId, x.memberId, OTHER, OTHER, hub.now, hub.now, hub.now, hub.now + RETENTION_MS, new Uint8Array(32));
  const discord = await linkDiscord(hub, g.guildId, x.memberId);
  await hub.tenant.query(ctx, "contactOptIn", { kind: "linked_role", opted_in_at: hub.now });
  await hub.tenant.query(ctx, "contactOptIn", { kind: "board", opted_in_at: hub.now });
  return { member: x, discord };
}

describe("mounting", () => {
  it("POST /v1/consent/revoke is a mounted signed write; consent_revoke is a new action kind with the grant's requirements; the audit already allows it", () => {
    expect(SIGNED_ROUTES[REVOKE]?.[0]).toBe("POST");
    expect(SIGNED_ACTION_KINDS).toContain("consent_revoke");
    expect(SIGNED_ACTIONS.consent_revoke).toEqual(SIGNED_ACTIONS.consent_grant);
    expect(SIGNED_ACTIONS.consent_revoke).toEqual({ minRole: "member", memberStatuses: "active", onFreeze: "refuse" });
    expect(AUDIT_ACTIONS).toContain("consent_revoke");
  });
});

describe("POST /v1/consent/revoke", () => {
  it("turns the group off: 200 {ok, consent_group, receipt_id, revoked_at}; the consent row stays, revoked; the group's sections go; everything else of the member stays (verifyGroupOff)", async () => {
    const g = await seedGuild(hub);
    const { member: m } = await sharer(g);
    const before = await memberFootprint(hub.d1.members, { guildId: g.guildId, memberId: m.memberId });
    expect(before.consents).toEqual({ [KIND]: "active", [OTHER]: "active" });
    expect(before.sections).toEqual({ [KIND]: 1, [OTHER]: 1 });
    expect((await verifyGroupOff(hub.d1.members, { guildId: g.guildId, memberId: m.memberId, consentGroup: KIND })).ok).toBe(false);
    const eventsBefore = await eventCount();
    hub.now += MIN;
    const res = await revoke(m, g);
    const j = (await res.json()) as Record<string, unknown>;
    expect(res.status).toBe(200);
    expect(Object.keys(j)).toEqual(["ok", "consent_group", "receipt_id", "revoked_at"]);
    expect(j).toEqual({ ok: true, consent_group: KIND, receipt_id: expect.stringMatching(/^[0-9a-f]{32}$/) as unknown, revoked_at: hub.now });
    expect((await consents(g.guildId, m.memberId)).map((c) => [c.consent_group, c.revoked_at])).toEqual([[KIND, hub.now], [OTHER, null]]);
    expect(await sectionKinds(g.guildId, m.memberId)).toEqual([OTHER]);
    const v = await verifyGroupOff(hub.d1.members, { guildId: g.guildId, memberId: m.memberId, consentGroup: KIND }, before);
    expect(v).toEqual({ ok: true, findings: [] });
    expect(await eventCount()).toBe(eventsBefore + 1);
  });

  it("audited once as consent_revoke (actor = subject = the signer); one consent_revoke guard row; one forget_log event: completed, the catalog key, keyed hashes, the response's receipt id", async () => {
    const g = await seedGuild(hub);
    const { member: m } = await sharer(g);
    const auditBefore = await hub.count("SELECT count(*) AS n FROM audit WHERE guild_id = ?", g.guildId);
    hub.now += MIN;
    const j = (await (await revoke(m, g)).json()) as { receipt_id: string; revoked_at: number };
    expect(await audits(g.guildId, "consent_revoke")).toEqual([{ at: hub.now, actor_member_id: m.memberId, subject_member_id: m.memberId }]);
    expect(await hub.count("SELECT count(*) AS n FROM audit WHERE guild_id = ?", g.guildId)).toBe(auditBefore + 1);
    expect(await hub.count("SELECT count(*) AS n FROM request_nonce WHERE guild_id = ? AND member_id = ? AND action = 'consent_revoke' AND created_at = ?", g.guildId, m.memberId, hub.now)).toBe(1);
    const keys = await importHubKeys(hub.secrets);
    const gh = toHex(await lookupHash(keys, "forget-guild", g.guildId)).toUpperCase();
    const mh = toHex(await lookupHash(keys, "forget-member", m.memberId)).toUpperCase();
    const mine = (await events()).filter((e) => e.receipt_id === j.receipt_id);
    expect(mine).toEqual([{ receipt_id: j.receipt_id, g: gh, m: mh, action: "completed", at: hub.now, consent_group: KIND }]);
    // Domain-separated: neither hash is the other domain's, the signed-request domain's, or a raw id.
    expect(gh).not.toBe(toHex(await lookupHash(keys, "forget-member", g.guildId)).toUpperCase());
    expect(mh).not.toBe(toHex(await lookupHash(keys, "forget-guild", m.memberId)).toUpperCase());
    // forget_log holds no hub id, device id or Discord value in any column, as text or bytes.
    const dump = JSON.stringify(await events()).toLowerCase();
    for (const raw of [g.guildId, m.memberId, m.device.deviceId]) expect(dump).not.toContain(raw);
  });

  it("the receipt holds no member data: no hub, device or Discord id, no hash, no Discord value; the receipt id is fresh per revoke", async () => {
    const g = await seedGuild(hub);
    const { member: m, discord } = await sharer(g);
    hub.now += MIN;
    const text = await (await revoke(m, g)).text();
    for (const v of [g.guildId, m.memberId, m.device.deviceId, discord.raw, discord.token, toHex(discord.hmac), toHex(discord.login)]) expect(text).not.toContain(v);
    expect(text).not.toMatch(/member|device|discord|hash|guild_id/);
    hub.now += MIN;
    expect((await grant(m, g)).status).toBe(200);
    hub.now += MIN;
    const again = (await (await revoke(m, g)).json()) as { receipt_id: string };
    expect(again.receipt_id).not.toBe((JSON.parse(text) as { receipt_id: string }).receipt_id);
  });

  it("a second revoke is 200 already_revoked: no receipt, no second forget_log event, no audit, nothing written", async () => {
    const g = await seedGuild(hub);
    const { member: m } = await sharer(g);
    hub.now += MIN;
    expect((await revoke(m, g)).status).toBe(200);
    const after = await footprint(g.guildId);
    const n = await eventCount();
    const consentAfter = await consents(g.guildId, m.memberId);
    hub.now += MIN;
    expect(await measured(await hub.sign(m.device, g.guildId, "POST", REVOKE, body()))).toEqual([200, "ok", 0]);
    expect(await out(await revoke(m, g))).toEqual(alreadyRevoked);
    expect(await eventCount()).toBe(n);
    expect(await footprint(g.guildId)).toEqual(after);
    expect(await consents(g.guildId, m.memberId)).toEqual(consentAfter);
    expect(await audits(g.guildId, "consent_revoke")).toHaveLength(1);
  });

  it("revoke, re-grant, revoke: each accepted revoke appends one event; upload works again after the re-grant", async () => {
    const g = await seedGuild(hub);
    const { member: m } = await sharer(g);
    const n = await eventCount();
    hub.now += MIN;
    expect((await revoke(m, g)).status).toBe(200);
    hub.now += MIN;
    expect((await grant(m, g)).status).toBe(200);
    hub.now += UPLOAD_SLOT_MS;
    expect((await upload(m, g)).status).toBe(200);
    expect(await sectionKinds(g.guildId, m.memberId)).toEqual([KIND, OTHER]);
    hub.now += MIN;
    expect((await revoke(m, g)).status).toBe(200);
    expect(await sectionKinds(g.guildId, m.memberId)).toEqual([OTHER]);
    expect(await eventCount()).toBe(n + 2);
    expect(await audits(g.guildId, "consent_revoke")).toHaveLength(2);
  });

  it("never granted: 404 consent_not_granted; nothing written, no forget_log event", async () => {
    const g = await seedGuild(hub);
    const m = await member(g);
    const n = await eventCount();
    const before = await footprint(g.guildId);
    expect(await measured(await hub.sign(m.device, g.guildId, "POST", REVOKE, body()))).toEqual([404, "consent_not_granted", 0]);
    expect(await footprint(g.guildId)).toEqual(before);
    expect(await eventCount()).toBe(n);
  });

  it("an officer or the owner revokes their own consent only (any role may share)", async () => {
    const g = await seedGuild(hub);
    const officer = await addMember(hub, g.guildId, "officer");
    const plain = await sharer(g);
    await sharer(g, officer);
    await sharer(g, g.owner);
    hub.now += MIN;
    expect((await revoke(officer, g)).status).toBe(200);
    expect((await revoke(g.owner, g)).status).toBe(200);
    expect((await consents(g.guildId, plain.member.memberId)).map((c) => c.revoked_at)).toEqual([null, null]);
    expect(await sectionKinds(g.guildId, plain.member.memberId)).toEqual([KIND, OTHER]);
    expect((await audits(g.guildId, "consent_revoke")).map((a) => a["actor_member_id"] === a["subject_member_id"])).toEqual([true, true]);
  });

  it.each([
    ["an unknown group", body({ consent_group: "addons.nope" }), 422, "unknown_consent_group"],
    ["a group only stored, not in the catalog", body({ consent_group: OTHER }), 422, "unknown_consent_group"],
    ["a prototype key as the group", body({ consent_group: "__proto__" }), 422, "unknown_consent_group"],
    ["a newer catalog version", body({ catalog_version: 2 }), 409, "consent_version_mismatch"],
    ["an older section version", body({ section_version: 0 }), 409, "consent_version_mismatch"],
    ["a string version", body({ catalog_version: "1" }), 400, "bad_request"],
    ["a null group", body({ consent_group: null }), 400, "bad_request"],
    ["a missing key", { consent_group: KIND, catalog_version: 1 }, 400, "bad_request"],
    ["a member id in the body", body({ member_id: "0".repeat(32) }), 400, "bad_request"],
    ["an array", [body()], 400, "bad_request"],
  ] as const)("%s: refused with a bare code, nothing written, the group stays on, no forget_log event", async (_what, b, status, code) => {
    const g = await seedGuild(hub);
    const { member: m } = await sharer(g);
    const before = await footprint(g.guildId);
    const n = await eventCount();
    const res = await hub.call(await hub.sign(m.device, g.guildId, "POST", REVOKE, b));
    const text = await res.text();
    expect([res.status, JSON.parse(text)]).toEqual([status, { ok: false, error: code }]);
    expect(text).not.toContain("nope");
    expect(await footprint(g.guildId)).toEqual(before);
    expect(await eventCount()).toBe(n);
    expect(await sectionKinds(g.guildId, m.memberId)).toEqual([KIND, OTHER]);
  });

  it("an empty body, a non-JSON body, invalid UTF-8 are 400; 4,097 bytes is 413 body_too_large; nothing written", async () => {
    const g = await seedGuild(hub);
    const { member: m } = await sharer(g);
    const before = await footprint(g.guildId);
    for (const raw of ["", "revoke", new Uint8Array([0x7b, 0xff, 0x7d])]) expect(await out(await revoke(m, g, undefined, { rawBody: raw }))).toEqual(fail(400, "bad_request"));
    expect(await out(await revoke(m, g, undefined, { rawBody: " ".repeat(SIGNED_BODY_LIMIT + 1) }))).toEqual(fail(413, "body_too_large"));
    expect(await footprint(g.guildId)).toEqual(before);
  });

  it("any query string, a bare trailing ? included, is 400 bad_request and is never read; nothing written", async () => {
    const g = await seedGuild(hub);
    const { member: m } = await sharer(g);
    const before = await footprint(g.guildId);
    for (const q of [`?member_id=${m.memberId}`, `?guild_id=${g.guildId}`, "?x", "?"]) {
      expect([q, ...(await out(await hub.signed(m.device, g.guildId, "POST", `${REVOKE}${q}`, body())))]).toEqual([q, ...fail(400, "bad_request")]);
    }
    expect(await out(await hub.signed(m.device, g.guildId, "POST", REVOKE, body(), { sendPath: `${REVOKE}?` }))).toEqual(fail(400, "bad_request"));
    expect(await footprint(g.guildId)).toEqual(before);
  });

  it("check order: a replay of an accepted revoke is auth_replayed (never already_revoked, never audited); the guard outranks the body and the consent pre-read", async () => {
    const g = await seedGuild(hub);
    const { member: m } = await sharer(g);
    hub.now += MIN;
    const req = await hub.sign(m.device, g.guildId, "POST", REVOKE, body());
    const copy = req.clone();
    expect((await hub.call(req)).status).toBe(200);
    const after = await footprint(g.guildId);
    expect(await measured(copy)).toEqual([401, "auth_replayed", 0]);
    expect(await measured(await hub.sign(m.device, g.guildId, "POST", REVOKE, body({ consent_group: "addons.nope" }), { timestamp: ts(copy) }))).toEqual([401, "auth_replayed", 0]);
    await freeze(g);
    expect(await measured(await hub.sign(m.device, g.guildId, "POST", REVOKE, body(), { timestamp: ts(copy) }))).toEqual([401, "auth_replayed", 0]);
    expect(await footprint(g.guildId)).toEqual(after);
    // Frozen: guild_frozen, not 422, not already_revoked, not 404.
    expect(await measured(await hub.sign(m.device, g.guildId, "POST", REVOKE, body({ consent_group: "addons.nope" })))).toEqual([403, "guild_frozen", 4]);
    expect(await measured(await hub.sign(m.device, g.guildId, "POST", REVOKE, body()))).toEqual([403, "guild_frozen", 4]);
    const fresh = await member(g);
    expect(await measured(await hub.sign(fresh.device, g.guildId, "POST", REVOKE, body()))).toEqual([403, "guild_frozen", 4]);
  });

  it("frozen guild: 403 guild_frozen, audited once per distinct request; the group stays on; no forget_log event", async () => {
    const g = await seedGuild(hub);
    const { member: m } = await sharer(g);
    await freeze(g);
    const n = await eventCount();
    const req = await hub.sign(m.device, g.guildId, "POST", REVOKE, body());
    const copy = req.clone();
    expect(await measured(req)).toEqual([403, "guild_frozen", 4]);
    expect(await measured(copy)).toEqual([403, "guild_frozen", 0]);
    hub.now += MIN;
    expect(await measured(await hub.sign(m.device, g.guildId, "POST", REVOKE, body()))).toEqual([403, "guild_frozen", 4]);
    expect((await audits(g.guildId, "frozen_write_refused")).map((a) => [a["actor_member_id"], a["subject_member_id"]])).toEqual([[m.memberId, null], [m.memberId, null]]);
    expect(await audits(g.guildId, "consent_revoke")).toEqual([]);
    expect((await consents(g.guildId, m.memberId)).map((c) => c.revoked_at)).toEqual([null, null]);
    expect(await sectionKinds(g.guildId, m.memberId)).toEqual([KIND, OTHER]);
    expect(await eventCount()).toBe(n);
  });

  it("closed guild: 403 guild_closed; pending and suspended members: the grant's codes; with or without a consent row; nothing written, no event", async () => {
    const n = await eventCount();
    const closed = await seedGuild(hub, "closed");
    const c = await member(closed);
    await hub.tenant.query({ guildId: closed.guildId, memberId: c.memberId }, "consentGrant", { consent_group: KIND, audience: "guild", catalog_version: 1, section_version: 1, granted_at: hub.now });
    expect(await measured(await hub.sign(c.device, closed.guildId, "POST", REVOKE, body()))).toEqual([403, "guild_closed", 0]);
    const c2 = await member(closed);
    expect(await measured(await hub.sign(c2.device, closed.guildId, "POST", REVOKE, body()))).toEqual([403, "guild_closed", 0]);
    const g = await seedGuild(hub);
    for (const [status, code] of [["pending", "member_pending"], ["suspended", "member_suspended"]] as const) {
      const withRow = await member(g, status);
      await hub.tenant.query({ guildId: g.guildId, memberId: withRow.memberId }, "consentGrant", { consent_group: KIND, audience: "guild", catalog_version: 1, section_version: 1, granted_at: hub.now });
      expect(await measured(await hub.sign(withRow.device, g.guildId, "POST", REVOKE, body()))).toEqual([403, code, 0]);
      expect((await consents(g.guildId, withRow.memberId))[0]?.revoked_at).toBeNull();
      const without = await member(g, status);
      expect(await measured(await hub.sign(without.device, g.guildId, "POST", REVOKE, body()))).toEqual([403, code, 0]);
    }
    expect(await eventCount()).toBe(n);
    expect(await audits(g.guildId, "consent_revoke")).toEqual([]);
  });

  it("a revoked, unknown or replaced device is 401 auth_invalid; nothing written", async () => {
    const g = await seedGuild(hub);
    const { member: m } = await sharer(g);
    const before = await footprint(g.guildId);
    expect(await out(await hub.signed(await TestDevice.create(), g.guildId, "POST", REVOKE, body()))).toEqual(fail(401, "auth_invalid"));
    await hub.raw("UPDATE device SET revoked_at = ? WHERE guild_id = ? AND device_id = ?", hub.now, g.guildId, m.device.deviceId);
    expect(await out(await revoke(m, g))).toEqual(fail(401, "auth_invalid"));
    expect(await footprint(g.guildId)).toEqual(before);
  });

  it("one guarded batch [guard, consentRevoke, auditInsert, trim]; only SELECTs outside it; one clock read", async () => {
    const g = await seedGuild(hub);
    const { member: m } = await sharer(g);
    hub.now += MIN;
    const names = new Map<string, string>(Object.entries(QUERIES).map(([n, q]) => [q.sql, n]));
    const rec = recordingD1(hub.d1.members);
    const req = await hub.sign(m.device, g.guildId, "POST", REVOKE, body());
    const [reads, res] = await countingClock(() => hub.call(req, rec.db));
    expect([res.status, reads]).toEqual([200, 1]);
    expect(rec.log.filter((r) => r.batch === null).map((r) => names.get(r.sql))).toEqual(["deviceFind", "consentList"]);
    const batches = [...new Set(rec.log.map((r) => r.batch).filter((x) => x !== null))].map((b) => rec.log.filter((r) => r.batch === b).map((r) => names.get(r.sql)));
    expect(batches).toEqual([["requestNonceInsert", "consentRevoke", "auditInsert", "requestNonceTrim"]]);
    const j = (await res.json()) as { revoked_at: number };
    expect((await consents(g.guildId, m.memberId))[0]?.revoked_at).toBe(j.revoked_at);
    expect((await audits(g.guildId, "consent_revoke"))[0]?.["at"]).toBe(j.revoked_at);
    expect((await events()).at(-1)?.at).toBe(j.revoked_at);
  });

  it("no forget_log binding: 503 hub_not_configured before any read or write; the other routes still work without it", async () => {
    const g = await seedGuild(hub);
    const { member: m } = await sharer(g);
    const rec = recordingD1(hub.d1.members);
    const env = { members: rec.db, ...hub.secrets };
    const call = async (req: Request) => handle(req, { hub: () => hubDeps(env, { now: () => hub.now }, hub.idp.factory, hub.limits) });
    hub.now += MIN;
    expect(await out(await call(await hub.sign(m.device, g.guildId, "POST", REVOKE, body())))).toEqual(fail(503, "hub_not_configured"));
    expect(rec.log).toEqual([]);
    expect((await call(await hub.sign(m.device, g.guildId, "POST", GRANT, body()))).status).toBe(200);
    expect((await consents(g.guildId, m.memberId)).map((c) => c.revoked_at)).toEqual([null, null]);
  });

  it("the two D1s share no transaction: if the forget_log append fails after the members batch commits, the request is a 500 with a bare code and the group is already off", async () => {
    const g = await seedGuild(hub);
    const { member: m } = await sharer(g);
    const n = await eventCount();
    const broken: D1Database = {
      prepare: () => ({ bind: () => { throw new Error("forget_log unavailable"); }, run: () => Promise.reject(new Error("x")), all: () => Promise.reject(new Error("x")) }),
      batch: () => Promise.reject(new Error("x")),
    };
    hub.now += MIN;
    const res = await hub.call(await hub.sign(m.device, g.guildId, "POST", REVOKE, body()), undefined, broken);
    const text = await res.text();
    expect(res.status).toBe(500);
    expect(text).not.toContain("forget_log");
    expect(await sectionKinds(g.guildId, m.memberId)).toEqual([OTHER]);
    expect(await eventCount()).toBe(n);
  });
});

describe("isolation: a signer revokes only their own consent, in their own guild", () => {
  it("A's revoke leaves B (same guild) and C (another guild) untouched; a device cannot revoke for another member or into another guild", async () => {
    const g = await seedGuild(hub);
    const other = await seedGuild(hub);
    const a = await sharer(g);
    const b = await sharer(g);
    const c = await sharer(other);
    const target = (x: TestMember, s: Seeded) => ({ guildId: s.guildId, memberId: x.memberId });
    const bBefore = await memberFootprint(hub.d1.members, target(b.member, g));
    const cBefore = await memberFootprint(hub.d1.members, target(c.member, other));
    const otherBefore = await footprint(other.guildId);
    hub.now += MIN;
    // B signs with its own key but names A's device: the signature does not verify against A's key.
    expect(await out(await revoke(b.member, g, body(), { headerDeviceId: a.member.device.deviceId }))).toEqual(fail(401, "auth_invalid"));
    // A's device signing for the other guild (or naming it in the header): no such device there.
    expect(await out(await revoke(a.member, other))).toEqual(fail(401, "auth_invalid"));
    expect(await out(await revoke(a.member, g, body(), { headerGuildId: other.guildId }))).toEqual(fail(401, "auth_invalid"));
    expect((await consents(g.guildId, a.member.memberId)).map((x) => x.revoked_at)).toEqual([null, null]);
    expect(await revoke(a.member, g).then(out)).toEqual([200, expect.objectContaining({ ok: true, consent_group: KIND }) as unknown]);
    expect(await memberFootprint(hub.d1.members, target(b.member, g))).toEqual(bBefore);
    expect(await memberFootprint(hub.d1.members, target(c.member, other))).toEqual(cBefore);
    expect(await footprint(other.guildId)).toEqual(otherBefore);
    expect(await sectionKinds(g.guildId, b.member.memberId)).toEqual([KIND, OTHER]);
    const groupOff = await verifyGroupOff(hub.d1.members, { ...target(a.member, g), consentGroup: KIND });
    expect(groupOff).toEqual({ ok: true, findings: [] });
    // B's own revoke is B's alone; A's second is already_revoked.
    expect((await revoke(b.member, g)).status).toBe(200);
    expect(await out(await revoke(a.member, g))).toEqual(alreadyRevoked);
    expect((await verifyGroupOff(hub.d1.members, { ...target(c.member, other), consentGroup: KIND })).ok).toBe(false);
  });
});

describe("contract: docs/device-auth.md", () => {
  const doc = readFileSync(join(ROOT, "docs/device-auth.md"), "utf8");
  const between = (from: string, to: string) => doc.slice(doc.indexOf(from), doc.indexOf(to, doc.indexOf(from) + 1));

  it('has a "Consent revoke (H-07a)" section with the body, both 200 shapes, every code (each in the error table), and the producer staying off until H-07b', () => {
    const section = between("## Consent revoke (H-07a)", "## Heartbeat (H-05c)");
    expect(section.length).toBeGreaterThan(500);
    expect(section).toContain('{"consent_group":"addons.inventory","catalog_version":1,"section_version":1}');
    expect(section).toContain('{"ok":true,"consent_group":"addons.inventory","receipt_id":"');
    expect(section).toContain('"revoked_at":1800000000000}');
    expect(section).toContain('{"ok":true,"consent_group":"addons.inventory","already_revoked":true}');
    const table = doc.slice(doc.indexOf("## Error codes"));
    for (const [status, code] of [[400, "bad_request"], [422, "unknown_consent_group"], [409, "consent_version_mismatch"], [404, "consent_not_granted"], [413, "body_too_large"], [401, "auth_replayed"], [403, "guild_frozen"], [403, "guild_closed"], [503, "hub_not_configured"]] as const) {
      expect([code, section.includes(code)]).toEqual([code, true]);
      expect([code, table.includes(`| ${String(status)} | \`${code}\` |`)]).toEqual([code, true]);
    }
    expect(section).toMatch(/producer stays \*\*off\*\* until H-07b/);
    expect(doc).not.toContain("there is no revoke route yet");
  });
});

/** Run `fn` with a hub clock that moves 1 s on every read; returns the number of reads and fn's result. */
async function countingClock<R>(fn: () => Promise<R>): Promise<[number, R]> {
  const saved = hub.now;
  let t = saved;
  let reads = 0;
  Object.defineProperty(hub, "now", { configurable: true, enumerable: true, get: () => (reads++, (t += 1000)), set: (v: number) => (t = v) });
  try {
    const r = await fn();
    return [reads, r];
  } finally {
    Object.defineProperty(hub, "now", { configurable: true, enumerable: true, writable: true, value: saved });
  }
}
